package importer

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"evertrace/core/security"
	"evertrace/hosts/adapter"
	"evertrace/hosts/ingest"
	"evertrace/storage/store"

	"github.com/ncruces/go-sqlite3"
)

func durableWatermarkEnd(wm *store.SourceWatermark) int64 {
	if wm == nil {
		return 0
	}
	return wm.SourceSequence
}

func sessionInstanceID(sess store.Session) string {
	if id := derefStr(sess.SourceInstanceID); id != "" {
		return id
	}
	return sess.SourceKey
}

func candidateSourceKey(cand adapter.SessionCandidate) string {
	if cand.SourceInstanceID != "" {
		return cand.SourceInstanceID
	}
	return cand.SessionID
}

func loadWatermarkForSession(conn *sqlite3.Conn, sess store.Session) (*store.SourceWatermark, error) {
	return ingest.LoadSourceWatermark(conn, sessionInstanceID(sess), sess.SourceRevision)
}

func getLiveSessionTx(tx *store.Tx, sourceKey string) (*store.Session, error) {
	return getSessionOpt(tx.ReadTx, sourceKey)
}

func getLiveJobTx(tx *store.Tx, jobID string) (*store.Job, error) {
	j, err := tx.GetJob(jobID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	return j, err
}

func isActiveJob(j *store.Job) bool {
	return j != nil && (j.State == "queued" || j.State == "leased")
}

func isTerminalJobState(state string) bool {
	return state == "succeeded" || state == "failed"
}

func failJobIfActiveTx(tx *store.Tx, job store.Job, reason string) error {
	if liveJob, err := getLiveJobTx(tx, job.JobID); err != nil {
		return err
	} else if liveJob != nil {
		if isTerminalJobState(liveJob.State) {
			return nil
		}
		job = *liveJob
	}
	term := fmt.Sprintf(`{"outcome":"failed","reason":%q,"result_ref":%q}`, reason, job.IdempotencyKey)
	job.State, job.LeaseUntilUS, job.TerminalJSON, job.UpdatedSeq = "failed", nil, &term, tx.Seq()
	return tx.UpsertJob(job)
}

func isSessionRevoked(s store.Session) bool {
	return s.AccessDecision != nil && *s.AccessDecision == AccessDecisionRevoked
}

func isSessionApproved(s store.Session) bool {
	return s.AccessDecision != nil && *s.AccessDecision == AccessDecisionApproved
}

func normalizeRevokedBodyState(bodyState string) string {
	switch bodyState {
	case BodyStateQueued, BodyStateImporting, BodyStateImported, BodyStatePartial, BodyStateNotImported:
		return BodyStateBlockedUnapproved
	default:
		return bodyState
	}
}

func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneProspectiveOrigin(p *ProspectiveOrigin) *ProspectiveOrigin {
	if p == nil {
		return nil
	}
	cp := *p
	cp.SnapshotRef = clonePtr(p.SnapshotRef)
	cp.RecordStart = clonePtr(p.RecordStart)
	return &cp
}

func mergeRepositoryReadRestrictions(a, b []string) []string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(a)+len(b))
	for _, list := range [][]string{a, b} {
		for _, s := range list {
			if s != "" {
				set[s] = struct{}{}
			}
		}
	}
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

type liveFileReconcile struct {
	sourceRevision    string
	sourceFingerprint string
	fileSize          int64
	fileMtimeUS       int64
	sourcePath        string
	revRotated        bool
}

func reconcileCandWithLive(old *store.Session, live store.Session, cand adapter.SessionCandidate) liveFileReconcile {
	candMtimeUS := identityMtimeUS(cand.FileID)
	keepLive := liveFileReconcile{
		sourceRevision: live.SourceRevision, sourceFingerprint: live.SourceFingerprint,
		fileSize: live.FileSize, fileMtimeUS: live.FileMtimeUS, sourcePath: live.SourcePath,
	}
	if old != nil &&
		live.SourceRevision == old.SourceRevision && live.SourceFingerprint == old.SourceFingerprint &&
		live.FileSize == old.FileSize && live.FileMtimeUS == old.FileMtimeUS && live.SourcePath == old.SourcePath {
		return liveFileReconcile{
			sourceRevision: cand.SourceRevision, sourceFingerprint: cand.Fingerprint,
			fileSize: cand.FileID.Size, fileMtimeUS: candMtimeUS, sourcePath: cand.RelPath,
			revRotated: cand.SourceRevision != live.SourceRevision,
		}
	}
	if (cand.Fingerprint == live.SourceFingerprint && cand.RelPath == live.SourcePath) ||
		(candMtimeUS <= live.FileMtimeUS && (cand.FileID.Size < live.FileSize ||
			(cand.FileID.Size == live.FileSize && cand.Fingerprint != live.SourceFingerprint) ||
			(old != nil && live.SourceRevision != old.SourceRevision && cand.FileID.Size <= live.FileSize))) {
		return keepLive
	}
	reconciled := cand
	reconciled.SourceRevision = adapter.SessionSourceRevision(cand.FileID)
	ReconcileSourceRevision(live, &reconciled)
	return liveFileReconcile{
		sourceRevision: reconciled.SourceRevision, sourceFingerprint: reconciled.Fingerprint,
		fileSize: reconciled.FileID.Size, fileMtimeUS: candMtimeUS, sourcePath: reconciled.RelPath,
		revRotated: reconciled.SourceRevision != live.SourceRevision,
	}
}

func applyLiveFileReconcile(sess *store.Session, rec liveFileReconcile) {
	sess.SourceRevision = rec.sourceRevision
	sess.SourceFingerprint = rec.sourceFingerprint
	sess.FileSize = rec.fileSize
	sess.FileMtimeUS = rec.fileMtimeUS
	sess.SourcePath = rec.sourcePath
	sess.UpdatedAtUS = store.ComputeSessionUpdatedAtUS(sess.StartedAtUS, sess.EndedAtUS, sess.FileMtimeUS)
}

func checkLiveSessionRepoBlockTx(tx *store.Tx, live store.Session, liveMeta SessionMetadataBlob) (purged, blocked bool, err error) {
	ids := make([]string, 0, 1+len(liveMeta.RepositoryReadRestrictions))
	if live.ResolvedRepositoryID != nil && *live.ResolvedRepositoryID != "" {
		ids = append(ids, *live.ResolvedRepositoryID)
	}
	ids = append(ids, liveMeta.RepositoryReadRestrictions...)

	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		if isPurged, err := tx.IsRepositoryPurged(id); err != nil {
			return false, false, err
		} else if isPurged {
			return true, true, nil
		}
		if repoRow, err := tx.GetRepository(id); err != nil && !errors.Is(err, store.ErrNotFound) {
			return false, false, err
		} else if repoRow != nil && (repoRow.UserDisabled || repoRow.TrustRevoked) {
			blocked = true
		}
	}
	return false, blocked, nil
}

func mapConfinedErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, security.ErrChanged):
		return ErrChanged
	case errors.Is(err, security.ErrDeadline), errors.Is(err, security.ErrLimitExceeded), errors.Is(err, context.DeadlineExceeded):
		return ErrBudget
	default:
		return ErrUnavailable
	}
}
