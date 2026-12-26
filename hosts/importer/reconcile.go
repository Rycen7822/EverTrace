package importer

import (
	"errors"
	"fmt"
	"slices"

	"evertrace/hosts/adapter"
	"evertrace/hosts/ingest"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
)

func durableWatermarkEnd(wm *store.SourceWatermark, meta SessionMetadataBlob) int64 {
	if wm == nil {
		if meta.ProspectiveOrigin != nil && meta.ProspectiveOrigin.RecordStart != nil {
			return *meta.ProspectiveOrigin.RecordStart
		}
		return 0
	}
	if meta.ProspectiveOrigin != nil && meta.ProspectiveOrigin.RecordStart != nil {
		fence := *meta.ProspectiveOrigin.RecordStart
		if wm.ConfirmedPrefixDigest != nil {
			if wm.SourceSequence > fence {
				return wm.SourceSequence
			}
		}
		return fence
	}
	return wm.SourceSequence
}

func durablePrefixEnd(wm *store.SourceWatermark, fence int64) int64 {
	if wm == nil || wm.EarlierFenceByte == nil || wm.EarlierThroughByte == nil {
		return 0
	}
	if *wm.EarlierFenceByte != fence {
		return 0
	}
	return *wm.EarlierThroughByte
}

func loadWatermarkForSession(conn *sqlite3.Conn, sess store.Session) (*store.SourceWatermark, error) {
	instID := derefStr(sess.SourceInstanceID)
	if instID == "" {
		instID = sess.SourceKey
	}
	return ingest.LoadSourceWatermark(conn, instID, sess.SourceRevision)
}

func getLiveSessionTx(tx *store.Tx, sourceKey string) (*store.Session, error) {
	return getSessionOpt(tx.ReadTx, sourceKey)
}

func getLiveJobTx(tx *store.Tx, jobID string) (*store.Job, error) {
	j, err := tx.GetJob(jobID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return j, nil
}

func isTerminalJobState(state string) bool {
	return state == "succeeded" || state == "failed"
}

func failJobIfActiveTx(tx *store.Tx, job store.Job, reason string) error {
	liveJob, err := getLiveJobTx(tx, job.JobID)
	if err != nil {
		return err
	}
	if liveJob != nil {
		if isTerminalJobState(liveJob.State) {
			return nil
		}
		job = *liveJob
	}
	term := fmt.Sprintf(`{"outcome":"failed","reason":%q,"result_ref":%q}`, reason, job.IdempotencyKey)
	job.State = "failed"
	job.LeaseUntilUS = nil
	job.TerminalJSON = &term
	job.UpdatedSeq = tx.Seq()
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

func hasUnfinishedPrefix(meta SessionMetadataBlob, wm *store.SourceWatermark) bool {
	if meta.ProspectiveOrigin == nil || meta.ProspectiveOrigin.RecordStart == nil {
		return false
	}
	fence := *meta.ProspectiveOrigin.RecordStart
	return fence > 0 && durablePrefixEnd(wm, fence) < fence
}

func isDurablyImportedThrough(meta SessionMetadataBlob, wm *store.SourceWatermark, fileSize int64) bool {
	return durableWatermarkEnd(wm, meta) >= fileSize && !hasUnfinishedPrefix(meta, wm)
}

func cloneStringPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneBoolPtr(p *bool) *bool {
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
	cp.SnapshotRef = cloneStringPtr(p.SnapshotRef)
	if p.RecordStart != nil {
		v := *p.RecordStart
		cp.RecordStart = &v
	}
	return &cp
}

func mergeRepositoryReadRestrictions(a, b []string) []string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(a)+len(b))
	for _, s := range a {
		if s != "" {
			set[s] = struct{}{}
		}
	}
	for _, s := range b {
		if s != "" {
			set[s] = struct{}{}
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
	staleProbe        bool
}

func reconcileCandWithLive(old *store.Session, live store.Session, cand adapter.SessionCandidate) liveFileReconcile {
	candMtimeUS := identityMtimeUS(cand.FileID)

	if old != nil &&
		live.SourceRevision == old.SourceRevision &&
		live.SourceFingerprint == old.SourceFingerprint &&
		live.FileSize == old.FileSize &&
		live.FileMtimeUS == old.FileMtimeUS &&
		live.SourcePath == old.SourcePath {
		return liveFileReconcile{
			sourceRevision:    cand.SourceRevision,
			sourceFingerprint: cand.Fingerprint,
			fileSize:          cand.FileID.Size,
			fileMtimeUS:       candMtimeUS,
			sourcePath:        cand.RelPath,
			revRotated:        cand.SourceRevision != live.SourceRevision,
		}
	}

	if cand.Fingerprint == live.SourceFingerprint && cand.RelPath == live.SourcePath {
		return liveFileReconcile{
			sourceRevision:    live.SourceRevision,
			sourceFingerprint: live.SourceFingerprint,
			fileSize:          live.FileSize,
			fileMtimeUS:       live.FileMtimeUS,
			sourcePath:        live.SourcePath,
		}
	}

	stale := false
	if cand.FileID.Size < live.FileSize && candMtimeUS <= live.FileMtimeUS {
		stale = true
	} else if cand.FileID.Size == live.FileSize && cand.Fingerprint != live.SourceFingerprint && candMtimeUS <= live.FileMtimeUS {
		stale = true
	} else if old != nil && live.SourceRevision != old.SourceRevision && candMtimeUS <= live.FileMtimeUS && cand.FileID.Size <= live.FileSize {
		stale = true
	}
	if stale {
		return liveFileReconcile{
			sourceRevision:    live.SourceRevision,
			sourceFingerprint: live.SourceFingerprint,
			fileSize:          live.FileSize,
			fileMtimeUS:       live.FileMtimeUS,
			sourcePath:        live.SourcePath,
			staleProbe:        true,
		}
	}

	reconciled := cand
	reconciled.SourceRevision = adapter.SessionSourceRevision(cand.FileID)
	ReconcileSourceRevision(live, &reconciled)
	return liveFileReconcile{
		sourceRevision:    reconciled.SourceRevision,
		sourceFingerprint: reconciled.Fingerprint,
		fileSize:          reconciled.FileID.Size,
		fileMtimeUS:       candMtimeUS,
		sourcePath:        reconciled.RelPath,
		revRotated:        reconciled.SourceRevision != live.SourceRevision,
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

func checkLiveSessionRepoBlockTx(tx *store.Tx, live store.Session, liveMeta SessionMetadataBlob) (purged bool, blocked bool, err error) {
	seen := make(map[string]struct{}, 1+len(liveMeta.RepositoryReadRestrictions))
	checkID := func(id string) error {
		if id == "" {
			return nil
		}
		if _, dup := seen[id]; dup {
			return nil
		}
		seen[id] = struct{}{}
		isPurged, err := tx.IsRepositoryPurged(id)
		if err != nil {
			return err
		}
		if isPurged {
			purged = true
			blocked = true
			return nil
		}
		repoRow, err := tx.GetRepository(id)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil
			}
			return err
		}
		if repoRow != nil && (repoRow.UserDisabled || repoRow.TrustRevoked) {
			blocked = true
		}
		return nil
	}
	if live.ResolvedRepositoryID != nil {
		if err := checkID(*live.ResolvedRepositoryID); err != nil {
			return false, false, err
		}
		if purged {
			return true, true, nil
		}
	}
	for _, id := range liveMeta.RepositoryReadRestrictions {
		if err := checkID(id); err != nil {
			return false, false, err
		}
		if purged {
			return true, true, nil
		}
	}
	return purged, blocked, nil
}
