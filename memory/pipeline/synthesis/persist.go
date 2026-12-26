package synthesis

import (
	"errors"
	"fmt"
	"strings"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
)

func persistDigestTx(tx *store.Tx, digest model.SemanticDigest, occurredAtUS int64) error {
	raw, err := codec.MarshalCanonical(digest)
	if err != nil {
		return err
	}
	var epID, repoID, wtID, taskID *string
	if digest.EpisodeID != nil {
		s := digest.EpisodeID.String()
		epID = &s
	}
	if digest.RepositoryID != nil {
		s := digest.RepositoryID.String()
		repoID = &s
	}
	if digest.WorktreeID != nil {
		s := digest.WorktreeID.String()
		wtID = &s
	}
	if digest.TaskID != nil {
		s := digest.TaskID.String()
		taskID = &s
	}
	if err := tx.UpsertSemanticDigest(store.SemanticDigest{
		SemanticDigestID: digest.SemanticDigestID.String(),
		EpisodeID:        epID,
		Status:           string(digest.Status),
		TriggerKind:      string(digest.Trigger),
		FromWatermark:    int64(digest.FromWatermark),
		ToWatermark:      int64(digest.ToWatermark),
		RepositoryID:     repoID,
		WorktreeID:       wtID,
		TaskID:           taskID,
		CreatedAtUS:      digest.CreatedAtUS,
		OccurredAtUS:     occurredAtUS,
		IngestedAtUS:     occurredAtUS,
		PayloadJSON:      string(raw),
	}); err != nil {
		return err
	}

	if digest.Status == model.DigestStatusRejectedInvalid {
		return nil
	}

	digID := digest.SemanticDigestID.String()
	srcKind := "object_projection"
	objKind := "semantic_digest"
	cur := "current"
	lifecycle := "active"
	epistemic := "derived"
	authority := "agent_inferred"
	timeDomain := "none"
	if occurredAtUS > 0 {
		timeDomain = "event_time"
	}
	_, err = tx.UpsertSearchDoc(store.SearchDoc{
		DocID:                 digID,
		RowVariant:            "object",
		CandidateID:           &digID,
		SourceRef:             &digID,
		SourceKind:            &srcKind,
		ObjectKind:            &objKind,
		Currentness:           &cur,
		Lifecycle:             &lifecycle,
		Epistemic:             &epistemic,
		Authority:             &authority,
		InstructionAuthority:  string(model.InstructionAuthorityNone),
		TaskID:                taskID,
		RepositoryID:          repoID,
		WorktreeID:            wtID,
		EventTimeUS:           occurredAtUS,
		RecordedAtUS:          occurredAtUS,
		SourceSequence:        int64(digest.ToWatermark),
		TimeDomain:            timeDomain,
		RetrievalCompleteness: "complete",
		Text:                  buildDigestSearchText(digest),
	})
	return err
}

func persistDerivationRunTx(tx *store.Tx, run model.SemanticDerivationRun) error {
	raw, err := codec.MarshalCanonical(run)
	if err != nil {
		return err
	}
	usageRaw, err := codec.MarshalCanonical(run.QuotaUsage)
	if err != nil {
		return err
	}
	var epID, epRevID *string
	if run.EpisodeID != nil {
		s := run.EpisodeID.String()
		epID = &s
	}
	if run.EpisodeRevisionID != nil {
		s := run.EpisodeRevisionID.String()
		epRevID = &s
	}
	return tx.UpsertDerivationRun(store.DerivationRun{
		DerivationRunID:   run.DerivationRunID.String(),
		EpisodeID:         epID,
		EpisodeRevisionID: epRevID,
		ToWatermark:       int64(run.ToWatermark),
		Status:            string(run.Status),
		Fingerprint:       run.JobFingerprint[:],
		CreatedAtUS:       run.CreatedAtUS,
		UsageJSON:         string(usageRaw),
		PayloadJSON:       string(raw),
	})
}

func persistEpisodeSuccessorTx(
	tx *store.Tx,
	prev model.WorkEpisode,
	succ model.WorkEpisode,
	digest model.SemanticDigest,
	occurredAtUS int64,
) error {
	raw, err := codec.MarshalCanonical(succ)
	if err != nil {
		return err
	}
	var repoID, wtID *string
	if succ.RepositoryInstanceID != nil {
		s := succ.RepositoryInstanceID.String()
		repoID = &s
	}
	if succ.WorktreeInstanceID != nil {
		s := succ.WorktreeInstanceID.String()
		wtID = &s
	}
	var startedAt, endedAt *int64
	_, _ = sqlite.QueryOne(tx.Conn(), `SELECT started_at_us, ended_at_us FROM work_episodes WHERE revision_id = ?`,
		func(stmt *sqlite3.Stmt) (struct{}, error) {
			startedAt = sqlite.ScanNullInt64(stmt, 0)
			endedAt = sqlite.ScanNullInt64(stmt, 1)
			return struct{}{}, nil
		}, prev.RevisionID.String())

	if err := tx.UpsertWorkEpisode(store.WorkEpisode{
		RevisionID:        succ.RevisionID.String(),
		EpisodeID:         succ.EpisodeID.String(),
		IsCurrent:         true,
		TaskID:            succ.TaskID.String(),
		WorkstreamID:      succ.WorkstreamID.String(),
		RepositoryID:      repoID,
		WorktreeID:        wtID,
		LifecycleStatus:   string(succ.LifecycleStatus),
		BoundaryStatus:    string(succ.BoundaryStatus),
		SourceWatermark:   int64(succ.SourceWatermark),
		SemanticWatermark: int64(succ.SemanticWatermark),
		HasOpenLoops:      len(succ.OpenLoops) > 0,
		OpenLoopCount:     int64(len(succ.OpenLoops)),
		Actionable:        false,
		StartedAtUS:       startedAt,
		EndedAtUS:         endedAt,
		OccurredAtUS:      occurredAtUS,
		IngestedAtUS:      occurredAtUS,
		PayloadJSON:       string(raw),
	}, succ.SessionIDs...); err != nil {
		return err
	}

	if err := markEpisodePredecessorSearchDocsHistorical(
		tx, prev.RevisionID.String(), succ.EpisodeID.String(), succ.RevisionID.String(),
	); err != nil {
		return err
	}
	if succ.LifecycleStatus == model.EpisodeClosed {
		epID := succ.EpisodeID.String()
		objKind := "work_episode"
		cur := "current"
		lifecycle := "terminal"
		taskStr := succ.TaskID.String()
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID:                 succ.RevisionID.String(),
			RowVariant:            "object",
			CandidateID:           &epID,
			SourceRef:             &epID,
			ObjectKind:            &objKind,
			Currentness:           &cur,
			Lifecycle:             &lifecycle,
			InstructionAuthority:  string(model.InstructionAuthorityNone),
			TaskID:                &taskStr,
			RepositoryID:          repoID,
			WorktreeID:            wtID,
			EventTimeUS:           occurredAtUS,
			RecordedAtUS:          occurredAtUS,
			SourceSequence:        int64(succ.SourceWatermark),
			TimeDomain:            "source_sequence",
			RetrievalCompleteness: "complete",
			Text:                  buildEpisodeSearchText(succ, digest),
		})
		return err
	}
	return nil
}

func findPredecessorEpisodeSearchDocIDs(r store.Reader, prevRevID, episodeID, succRevID string) ([]string, error) {
	ids, err := sqlite.QueryAll(r.Conn(), `
		SELECT doc_id
		FROM search_docs
		WHERE (doc_id = ?
		       OR candidate_id = ?
		       OR (object_kind = 'work_episode' AND source_ref = ? AND currentness = 'current'))
		  AND doc_id <> ?
		  AND (candidate_id IS NULL OR candidate_id <> ?)
		ORDER BY doc_id ASC
	`, func(stmt *sqlite3.Stmt) (string, error) {
		return stmt.ColumnText(0), nil
	}, prevRevID, prevRevID, episodeID, succRevID, succRevID)
	if err != nil {
		return nil, fmt.Errorf("%w: query episode search_docs lookup: %v", ErrStore, err)
	}
	return ids, nil
}

func markEpisodePredecessorSearchDocsHistorical(tx *store.Tx, prevRevID, episodeID, succRevID string) error {
	docIDs, err := findPredecessorEpisodeSearchDocIDs(tx, prevRevID, episodeID, succRevID)
	if err != nil {
		return err
	}
	for _, docID := range docIDs {
		prevDoc, err := tx.GetSearchDoc(docID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			return err
		}
		hist := "historical"
		prevDoc.Currentness = &hist
		prevDoc.UpdatedSeq = tx.Seq()
		if _, err := tx.UpsertSearchDoc(*prevDoc); err != nil {
			return err
		}
	}
	return nil
}

func appendDigestSearchLines(parts []string, d model.SemanticDigest) []string {
	if d.Application.KeyInsight != nil && *d.Application.KeyInsight != "" {
		parts = append(parts, *d.Application.KeyInsight)
	}
	for _, list := range [][]model.SemanticStructuredDelta{
		d.Application.DecisionDelta,
		d.Application.FailedRoutes,
		d.Application.OutcomeDelta,
		d.Application.OpenLoops,
		d.Application.ResolvedItems,
		d.Application.ProgressDelta,
	} {
		for _, item := range list {
			parts = append(parts, item.Label+": "+item.Value)
		}
	}
	if d.Application.Approach != nil && *d.Application.Approach != "" {
		parts = append(parts, *d.Application.Approach)
	}
	return parts
}

func buildDigestSearchText(d model.SemanticDigest) string {
	parts := appendDigestSearchLines([]string{d.SemanticDigestID.String()}, d)
	return strings.TrimSpace(strings.Join(parts, "\n"))
}

func buildEpisodeSearchText(ep model.WorkEpisode, d model.SemanticDigest) string {
	parts := []string{
		ep.EpisodeID.String(),
		ep.PhaseContract.PhaseLabel,
		ep.PhaseContract.LocalGoal,
		"digest:" + d.SemanticDigestID.String(),
	}
	parts = appendDigestSearchLines(parts, d)
	parts = append(parts, ep.OpenLoops...)
	return strings.TrimSpace(strings.Join(parts, "\n"))
}
