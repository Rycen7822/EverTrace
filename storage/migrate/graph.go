package migrate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"evertrace/storage/store"
)

func (m *migrator) migrateEpisodesDigestsAndGraph() error {
	epRows, err := m.queryPrefixRows("object:work:work_episode:")
	if err != nil {
		return err
	}
	type epEntry struct {
		info       migratedEpisodeInfo
		sessionIDs []string
	}
	var parsedEps []epEntry
	purgedEpCandidates := make(map[string]bool)
	for _, r := range epRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var ep struct {
			EpisodeID         string   `json:"episode_id"`
			RevisionID        string   `json:"revision_id"`
			TaskID            string   `json:"task_id"`
			WorkstreamID      string   `json:"workstream_id"`
			RepositoryID      *string  `json:"repository_instance_id"`
			WorktreeID        *string  `json:"worktree_instance_id"`
			WorktreeIDs       []string `json:"worktree_instance_ids"`
			LifecycleStatus   string   `json:"lifecycle_status"`
			BoundaryStatus    string   `json:"boundary_status"`
			SourceWatermark   int64    `json:"source_watermark"`
			SemanticWatermark int64    `json:"semantic_watermark"`
			SessionIDs        []string `json:"session_ids"`
			OpenLoops         []string `json:"open_loops"`
			FailureRefs       []string `json:"failure_refs"`
			InterruptionRefs  []string `json:"interruption_refs"`
			CompletedRefs     []string `json:"completed_outcome_refs"`
			SelectedRefs      []string `json:"selected_outcome_refs"`
			VerificationRefs  []string `json:"verification_refs"`
			DigestRefs        []string `json:"semantic_digest_refs"`
			PhaseContract     struct {
				LocalGoal               string   `json:"local_goal"`
				PhaseLabel              string   `json:"phase_label"`
				PrimaryTargets          []string `json:"primary_targets"`
				AcceptanceBoundary      string   `json:"acceptance_boundary"`
				ExpectedStateTransition string   `json:"expected_state_transition"`
			} `json:"phase_contract"`
		}
		if err := json.Unmarshal(rawVal, &ep); err != nil {
			return fmt.Errorf("migrate: parse work_episode %q: %w", r.RowID, err)
		}
		if m.isRepoPurged(ep.RepositoryID) || m.isRepoPurged(r.RepositoryID) ||
			m.isWorktreePurged(ep.WorktreeID) || m.isWorktreePurged(r.WorktreeID) ||
			m.anyWorktreePurged(ep.WorktreeIDs) ||
			m.purgedTasks[ep.TaskID] || m.isTaskPurged(r.TaskID) ||
			m.purgedWorkstreams[ep.WorkstreamID] || m.isWorkstreamPurged(r.WorkstreamID) {
			m.purgedRevs[ep.RevisionID] = true
			if ep.EpisodeID != "" {
				purgedEpCandidates[ep.EpisodeID] = true
			}
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		occ, ing := m.timesForSeq(r.Seq, 0)
		row := store.WorkEpisode{
			RevisionID:        ep.RevisionID,
			EpisodeID:         ep.EpisodeID,
			TaskID:            ep.TaskID,
			WorkstreamID:      ep.WorkstreamID,
			RepositoryID:      ep.RepositoryID,
			WorktreeID:        ep.WorktreeID,
			LifecycleStatus:   ep.LifecycleStatus,
			BoundaryStatus:    ep.BoundaryStatus,
			SourceWatermark:   ep.SourceWatermark,
			SemanticWatermark: ep.SemanticWatermark,
			HasOpenLoops:      len(ep.OpenLoops) > 0,
			OpenLoopCount:     int64(len(ep.OpenLoops)),
			Actionable:        len(ep.OpenLoops) > 0,
			OccurredAtUS:      occ,
			IngestedAtUS:      ing,
			UpdatedSeq:        r.Seq,
			PayloadJSON:       string(rawVal),
		}
		parsedEps = append(parsedEps, epEntry{
			info: migratedEpisodeInfo{
				Row:        row,
				PhaseGoal:  ep.PhaseContract.LocalGoal,
				PhaseLabel: ep.PhaseContract.PhaseLabel,
				AcceptBnd:  ep.PhaseContract.AcceptanceBoundary,
				ExpectedTr: ep.PhaseContract.ExpectedStateTransition,
				Targets:    ep.PhaseContract.PrimaryTargets,
				OpenLoops:  ep.OpenLoops,
				FailRefs:   ep.FailureRefs,
				IntRefs:    ep.InterruptionRefs,
				CompRefs:   ep.CompletedRefs,
				SelRefs:    ep.SelectedRefs,
				VerRefs:    ep.VerificationRefs,
				DigestRefs: ep.DigestRefs,
			},
			sessionIDs: ep.SessionIDs,
		})
	}
	sortAndMarkCurrent(parsedEps, func(e *epEntry) (string, int64, string) {
		return e.info.Row.EpisodeID, e.info.Row.UpdatedSeq, e.info.Row.RevisionID
	}, func(e *epEntry, cur bool) { e.info.Row.IsCurrent = cur })
	for _, entry := range parsedEps {
		var sessArgs []string
		if entry.info.Row.IsCurrent {
			sessArgs = entry.sessionIDs
		}
		if err := m.tx.UpsertWorkEpisode(entry.info.Row, sessArgs...); err != nil {
			return fmt.Errorf("migrate: upsert work_episode %s: %w", entry.info.Row.RevisionID, err)
		}
		m.searchInputs.episodes = append(m.searchInputs.episodes, entry.info)
		m.liveEntityIDs[entry.info.Row.RevisionID] = true
		m.report.Counts.WorkEpisodesTotal++
		if entry.info.Row.IsCurrent {
			m.liveEntityIDs[entry.info.Row.EpisodeID] = true
			m.report.Counts.WorkEpisodesCurrent++
			if entry.info.Row.LifecycleStatus == "closed" {
				m.report.Counts.WorkEpisodesClosed++
			}
			for _, sid := range entry.sessionIDs {
				if sid != "" {
					m.report.Counts.EpisodeSessions++
				}
			}
		}
	}
	for epID := range purgedEpCandidates {
		if !m.liveEntityIDs[epID] {
			m.purgedEpisodes[epID] = true
		}
	}

	if err := m.migrateWorkCheckpoints(); err != nil {
		return err
	}
	if err := m.migrateWorkAuxTables(); err != nil {
		return err
	}

	digRows, err := m.queryPrefixRows("object:work:semantic_digest:")
	if err != nil {
		return err
	}
	for _, r := range digRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var d struct {
			SemanticDigestID string   `json:"semantic_digest_id"`
			EpisodeID        *string  `json:"episode_id"`
			TaskID           *string  `json:"task_id"`
			RepositoryID     *string  `json:"repository_id"`
			RepositoryInstID *string  `json:"repository_instance_id"`
			WorktreeID       *string  `json:"worktree_id"`
			WorktreeInstID   *string  `json:"worktree_instance_id"`
			FromWatermark    int64    `json:"from_watermark"`
			ToWatermark      int64    `json:"to_watermark"`
			Trigger          string   `json:"trigger"`
			Status           string   `json:"status"`
			CreatedAtUS      int64    `json:"created_at_us"`
			SelectedRefs     []string `json:"selected_direct_refs"`
			SourceTarget     *struct {
				SourceInstanceID string  `json:"source_instance_id"`
				RepositoryID     *string `json:"repository_id"`
			} `json:"source_target"`
			Application struct {
				KeyInsight    *string          `json:"key_insight"`
				Approach      *string          `json:"approach"`
				DecisionDelta []rawDigestDelta `json:"decision_delta"`
				FailedRoutes  []rawDigestDelta `json:"failed_routes"`
				OutcomeDelta  []rawDigestDelta `json:"outcome_delta"`
				OpenLoops     []rawDigestDelta `json:"open_loops"`
				ResolvedItems []rawDigestDelta `json:"resolved_items"`
				ProgressDelta []rawDigestDelta `json:"progress_delta"`
			} `json:"application"`
		}
		if err := json.Unmarshal(rawVal, &d); err != nil {
			return fmt.Errorf("migrate: parse semantic_digest %q: %w", r.RowID, err)
		}
		var srcRepoID *string
		if d.SourceTarget != nil {
			srcRepoID = d.SourceTarget.RepositoryID
		}
		repoID := firstNonEmptyPtr(d.RepositoryID, d.RepositoryInstID, srcRepoID, r.RepositoryID)
		wtID := firstNonEmptyPtr(d.WorktreeID, d.WorktreeInstID, r.WorktreeID)
		taskID := firstNonEmptyPtr(d.TaskID, r.TaskID)
		if m.isRepoPurged(d.RepositoryID) || m.isRepoPurged(d.RepositoryInstID) ||
			m.isRepoPurged(srcRepoID) || m.isRepoPurged(r.RepositoryID) ||
			m.isWorktreePurged(d.WorktreeID) || m.isWorktreePurged(d.WorktreeInstID) || m.isWorktreePurged(r.WorktreeID) ||
			m.isTaskPurged(d.TaskID) || m.isTaskPurged(r.TaskID) ||
			m.isEpisodePurged(d.EpisodeID) {
			if d.SemanticDigestID != "" {
				m.purgedRevs[d.SemanticDigestID] = true
			}
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		var srcInst *string
		if d.SourceTarget != nil && d.SourceTarget.SourceInstanceID != "" {
			srcInst = strPtr(d.SourceTarget.SourceInstanceID)
		}
		occ, ing := m.timesForSeq(r.Seq, d.CreatedAtUS)
		row := store.SemanticDigest{
			SemanticDigestID: d.SemanticDigestID,
			EpisodeID:        d.EpisodeID,
			SourceInstanceID: srcInst,
			Status:           d.Status,
			TriggerKind:      d.Trigger,
			FromWatermark:    d.FromWatermark,
			ToWatermark:      d.ToWatermark,
			RepositoryID:     repoID,
			WorktreeID:       wtID,
			TaskID:           taskID,
			CreatedAtUS:      d.CreatedAtUS,
			OccurredAtUS:     occ,
			IngestedAtUS:     ing,
			UpdatedSeq:       r.Seq,
			PayloadJSON:      string(rawVal),
		}
		if err := m.tx.UpsertSemanticDigest(row); err != nil {
			return fmt.Errorf("migrate: upsert semantic_digest %s: %w", row.SemanticDigestID, err)
		}
		info := migratedDigestInfo{
			Row:        row,
			DirectRefs: d.SelectedRefs,
		}
		if d.Application.KeyInsight != nil {
			info.KeyInsight = *d.Application.KeyInsight
		}
		if d.Application.Approach != nil {
			info.Approach = *d.Application.Approach
		}
		info.Deltas[0] = toDeltaItems(d.Application.DecisionDelta)
		info.Deltas[1] = toDeltaItems(d.Application.FailedRoutes)
		info.Deltas[2] = toDeltaItems(d.Application.OutcomeDelta)
		info.Deltas[3] = toDeltaItems(d.Application.OpenLoops)
		info.Deltas[4] = toDeltaItems(d.Application.ResolvedItems)
		info.Deltas[5] = toDeltaItems(d.Application.ProgressDelta)
		m.searchInputs.digests = append(m.searchInputs.digests, info)
		m.liveEntityIDs[row.SemanticDigestID] = true
		m.report.Counts.SemanticDigests++
		m.report.Counts.SemanticDigestStatuses[row.Status]++
	}

	runRows, err := m.queryPrefixRows("object:work:semantic_derivation_run:")
	if err != nil {
		return err
	}
	for _, r := range runRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var run struct {
			DerivationRunID   string          `json:"derivation_run_id"`
			EpisodeID         *string         `json:"episode_id"`
			EpisodeRevisionID *string         `json:"episode_revision_id"`
			ToWatermark       int64           `json:"to_watermark"`
			Status            string          `json:"status"`
			JobFingerprint    []byte          `json:"job_fingerprint"`
			CreatedAtUS       int64           `json:"created_at_us"`
			QuotaUsage        json.RawMessage `json:"quota_usage"`
			Usage             json.RawMessage `json:"usage"`
			SourceTarget      *struct {
				RepositoryID *string `json:"repository_id"`
			} `json:"source_target"`
		}
		if err := json.Unmarshal(rawVal, &run); err != nil {
			return fmt.Errorf("migrate: parse semantic_derivation_run %q: %w", r.RowID, err)
		}
		if run.Status != "succeeded" {
			m.report.Counts.SkippedFailedDerivationRuns++
			continue
		}
		if m.isRepoPurged(r.RepositoryID) || m.isWorktreePurged(r.WorktreeID) ||
			m.isTaskPurged(r.TaskID) || m.isWorkstreamPurged(r.WorkstreamID) ||
			m.isEpisodePurged(run.EpisodeID) ||
			(run.SourceTarget != nil && m.isRepoPurged(run.SourceTarget.RepositoryID)) ||
			(run.EpisodeRevisionID != nil && m.purgedRevs[*run.EpisodeRevisionID]) {
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		usageJSON := "{}"
		if q := bytes.TrimSpace(run.QuotaUsage); len(q) > 0 && !bytes.Equal(q, []byte("null")) {
			usageJSON = string(q)
		} else if u := bytes.TrimSpace(run.Usage); len(u) > 0 && !bytes.Equal(u, []byte("null")) {
			usageJSON = string(u)
		}
		if err := m.tx.UpsertDerivationRun(store.DerivationRun{
			DerivationRunID:   run.DerivationRunID,
			EpisodeID:         run.EpisodeID,
			EpisodeRevisionID: run.EpisodeRevisionID,
			ToWatermark:       run.ToWatermark,
			Status:            run.Status,
			Fingerprint:       run.JobFingerprint,
			CreatedAtUS:       run.CreatedAtUS,
			UpdatedSeq:        r.Seq,
			UsageJSON:         usageJSON,
			PayloadJSON:       string(rawVal),
		}); err != nil {
			return fmt.Errorf("migrate: upsert derivation_run %s: %w", run.DerivationRunID, err)
		}
		m.liveEntityIDs[run.DerivationRunID] = true
		m.report.Counts.DerivationRunsSucceeded++
	}

	if err := m.migrateRecallAndJobsAndConfig(); err != nil {
		return err
	}

	if err := m.migrateRelations(); err != nil {
		return err
	}

	return nil
}

func (m *migrator) migrateRelations() error {
	if !sqliteTableExists(m.src, "relation_rows") {
		return nil
	}
	stmt, _, err := m.src.Prepare(`
		SELECT relation_kind, source_id, target_id, source_event_seq
		FROM relation_rows
		ORDER BY row_id ASC
	`)
	if err != nil {
		return fmt.Errorf("migrate: prepare relation_rows: %w", err)
	}
	defer stmt.Close()

	for stmt.Step() {
		kind := stmt.ColumnText(0)
		srcID := stmt.ColumnText(1)
		tgtID := stmt.ColumnText(2)
		seq, err := DecodeSeqBlob(stmt.ColumnRawBlob(3))
		if err != nil {
			return fmt.Errorf("migrate: decode relation_rows seq: %w", err)
		}
		if m.isPurgedOrDeletedRelationEndpoint(srcID) || m.isPurgedOrDeletedRelationEndpoint(tgtID) {
			continue
		}
		if kind == "atom_from_source_observation" {
			if !m.liveEntityIDs[srcID] {
				continue
			}
			m.referencedObsIDs[tgtID] = true
		} else {
			if m.isOrphanedRelationEndpoint(srcID) || m.isOrphanedRelationEndpoint(tgtID) {
				continue
			}
		}

		if err := m.tx.UpsertRelation(store.Relation{
			RelationKind: kind,
			SourceID:     srcID,
			TargetID:     tgtID,
			UpdatedSeq:   seq,
		}); err != nil {
			return fmt.Errorf("migrate: upsert relation %s %s->%s: %w", kind, srcID, tgtID, err)
		}
		m.report.Counts.Relations++
		m.report.Counts.RelationKinds[kind]++
	}
	return stmt.Err()
}

func (m *migrator) isOrphanedRelationEndpoint(id string) bool {
	for _, prefix := range []string{
		"ep:", "task:", "ws:", "atom:", "proc:", "coremem:", "repo:", "wt:",
		"wts:", "wtt:", "att:", "art:", "result:", "proposal:", "sdig:", "srun:",
		"puse:", "pneg:", "wb:", "need:",
		"scenario:", "wiki:", "core:",
	} {
		if strings.HasPrefix(id, prefix) {
			return !m.liveEntityIDs[id]
		}
	}
	return false
}
