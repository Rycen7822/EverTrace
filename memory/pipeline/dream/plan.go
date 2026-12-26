package dream

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/ncruces/go-sqlite3"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/memory/llm"
	"evertrace/memory/pipeline/extract"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
)

type repoActivity struct {
	maxSeq   int64
	itemSeqs []int64
}

func (a *repoActivity) record(seq int64) {
	if seq > a.maxSeq {
		a.maxSeq = seq
	}
	a.itemSeqs = append(a.itemSeqs, seq)
}

func (a *repoActivity) deltaSince(lastRunSeq int64) uint32 {
	var count uint32
	for _, seq := range a.itemSeqs {
		if seq > lastRunSeq {
			count++
		}
	}
	return count
}

func JobBudget(cfg config.Config, maxWall time.Duration) (llm.JobBudget, error) {
	wallMs, err := resolveWallTimeMs(cfg, maxWall)
	if err != nil {
		return llm.JobBudget{}, err
	}
	maxItems := uint32(cfg.Dreaming.DeepMaxClustersPerRun)
	if maxItems == 0 {
		maxItems = 1
	}
	maxBytes := MaxJobBytes
	maxIn := cfg.Llm.DailyInputTokenBudget
	if maxIn == 0 {
		maxIn = 1
	}
	if maxIn > MaxInputTokens {
		maxIn = MaxInputTokens
	}
	maxOut := cfg.Llm.DailyOutputTokenBudget
	if maxOut == 0 {
		maxOut = 1
	}
	if maxOut > MaxOutputTokens {
		maxOut = MaxOutputTokens
	}
	maxCalls := uint32(1)
	return llm.JobBudget{
		MaxItems:        &maxItems,
		MaxBytes:        &maxBytes,
		MaxInputTokens:  &maxIn,
		MaxOutputTokens: &maxOut,
		MaxCalls:        &maxCalls,
		MaxWallTimeMs:   wallMs,
	}, nil
}

func collectAllRepoActivity(
	r store.Reader,
) (map[model.RepositoryID]*repoActivity, map[model.RepositoryID]struct{}, map[model.RepositoryID]struct{}, error) {
	conn := r.Conn()
	activity := make(map[model.RepositoryID]*repoActivity)
	known := make(map[model.RepositoryID]struct{})
	blockedDB := make(map[model.RepositoryID]struct{})

	record := func(repoID model.RepositoryID, seq int64) {
		if seq <= 0 {
			seq = 1
		}
		act := activity[repoID]
		if act == nil {
			act = &repoActivity{}
			activity[repoID] = act
		}
		act.record(seq)
	}

	if err := sqlite.ForEach(conn, `SELECT repository_id FROM scope_purges`, func(stmt *sqlite3.Stmt) error {
		if rid, err := model.ParseRepositoryID(stmt.ColumnText(0)); err == nil {
			blockedDB[rid] = struct{}{}
		}
		return nil
	}); err != nil {
		return nil, nil, nil, err
	}

	if err := sqlite.ForEach(conn, `SELECT repository_id, user_disabled, trust_revoked FROM repositories`, func(stmt *sqlite3.Stmt) error {
		rid, err := model.ParseRepositoryID(stmt.ColumnText(0))
		if err != nil {
			return nil
		}
		known[rid] = struct{}{}
		if stmt.ColumnInt64(1) != 0 || stmt.ColumnInt64(2) != 0 {
			blockedDB[rid] = struct{}{}
		}
		return nil
	}); err != nil {
		return nil, nil, nil, err
	}

	if err := sqlite.ForEach(conn, `SELECT DISTINCT repository_id FROM source_records WHERE repository_id IS NOT NULL`, func(stmt *sqlite3.Stmt) error {
		if rid, err := model.ParseRepositoryID(stmt.ColumnText(0)); err == nil {
			known[rid] = struct{}{}
		}
		return nil
	}); err != nil {
		return nil, nil, nil, err
	}

	recordSeqRows := func(query string, args ...any) error {
		return sqlite.ForEach(conn, query, func(stmt *sqlite3.Stmt) error {
			rawRepo := sqlite.ScanNullText(stmt, 0)
			if rawRepo == nil || *rawRepo == "" {
				return nil
			}
			if rid, err := model.ParseRepositoryID(*rawRepo); err == nil {
				record(rid, stmt.ColumnInt64(1))
			}
			return nil
		}, args...)
	}

	if err := recordSeqRows(`
		SELECT repository_id, updated_seq
		FROM atoms
		WHERE is_current = 1
		  AND lifecycle_status = 'active'
		  AND scope_kind IN ('repository', 'worktree')
		  AND repository_id IS NOT NULL
	`); err != nil {
		return nil, nil, nil, err
	}

	if err := recordSeqRows(`
		SELECT repository_id, updated_seq
		FROM procedures
		WHERE is_current = 1
		  AND publication_state IN ('active_probationary', 'active_stable')
		  AND scope_kind IN ('repository', 'worktree')
		  AND repository_id IS NOT NULL
	`); err != nil {
		return nil, nil, nil, err
	}

	if err := recordSeqRows(`
		SELECT
			CASE
				WHEN p.repository_id IS NOT NULL AND (p.scope_kind IS NULL OR p.scope_kind IN ('repository', 'worktree')) THEN p.repository_id
				WHEN p.target_kind = 'atom' AND a.scope_kind IN ('repository', 'worktree') THEN a.repository_id
				WHEN p.target_kind = 'procedure' AND pr.scope_kind IN ('repository', 'worktree') THEN pr.repository_id
			END AS repo_id,
			p.updated_seq
		FROM proposals p
		LEFT JOIN atoms a ON p.repository_id IS NULL AND p.target_kind = 'atom' AND a.revision_id = p.base_revision_id
		LEFT JOIN procedures pr ON p.repository_id IS NULL AND p.target_kind = 'procedure' AND pr.revision_id = p.base_revision_id
		WHERE p.is_current = 1
		  AND p.created_by = 'agent'
		  AND p.status IN ('pending', 'validating')
		  AND p.target_kind IN ('atom', 'procedure')
	`); err != nil {
		return nil, nil, nil, err
	}

	if err := recordSeqRows(`
		SELECT repository_id, updated_seq
		FROM semantic_digests
		WHERE repository_id IS NOT NULL AND status <> ?
	`, string(model.DigestStatusRejectedInvalid)); err != nil {
		return nil, nil, nil, err
	}

	return activity, known, blockedDB, nil
}

func buildQueuedJob(
	idempotencyKey string,
	repoID model.RepositoryID,
	targetWatermark int64,
	priority int64,
	modelID string,
	cfgHash [32]byte,
	budget llm.JobBudget,
	nowUS int64,
) (store.Job, error) {
	budgetBytes, err := codec.MarshalCanonical(budget)
	if err != nil {
		return store.Job{}, err
	}
	return extract.NewQueuedJob(
		idempotencyKey, Kind, repoID.String(), targetWatermark, 1, priority, modelID, cfgHash, string(budgetBytes), nowUS,
	), nil
}

func (s *Service) PlanScheduled(
	ctx context.Context,
	cfg config.Config,
	cfgHash [32]byte,
	nowUS int64,
	limit int,
) ([]store.Job, error) {
	if limit <= 0 || !cfg.Dreaming.DeepEnabled || !cfg.Llm.Enabled || s.client == nil {
		return nil, nil
	}
	budget, err := JobBudget(cfg, cfg.Dreaming.MaxWallTime.Duration())
	if err != nil {
		return nil, nil
	}

	var activity map[model.RepositoryID]*repoActivity
	var blockedDB map[model.RepositoryID]struct{}
	var covered map[string]struct{}
	type repoState struct {
		hasActive       bool
		lastRunSeq      int64
		lastSucceededAt *int64
	}
	states := make(map[model.RepositoryID]repoState)

	err = s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var loadErr error
		activity, _, blockedDB, loadErr = collectAllRepoActivity(rx)
		if loadErr != nil {
			return loadErr
		}
		if len(activity) == 0 {
			return nil
		}
		covered, loadErr = extract.LoadCoveredJobKeys(rx, Kind, cfgHash)
		if loadErr != nil {
			return loadErr
		}
		for rid := range activity {
			rKey := rid.String()
			active, err := repoHasActiveJob(rx.Conn(), rKey)
			if err != nil {
				return err
			}
			lastSeq, lastAt, err := repoLastSucceededRun(rx.Conn(), rKey)
			if err != nil {
				return err
			}
			states[rid] = repoState{
				hasActive:       active,
				lastRunSeq:      lastSeq,
				lastSucceededAt: lastAt,
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(activity) == 0 {
		return nil, nil
	}

	repoIDs := make([]model.RepositoryID, 0, len(activity))
	for rid := range activity {
		repoIDs = append(repoIDs, rid)
	}
	slices.Sort(repoIDs)

	if s.blockedRepos != nil {
		extraBlocked, err := s.blockedRepos(ctx, repoIDs)
		if err != nil {
			return nil, err
		}
		for rid := range extraBlocked {
			blockedDB[rid] = struct{}{}
		}
	}

	intervalUS := int64(cfg.Dreaming.DeepInterval.Seconds()) * 1_000_000
	var planned []store.Job
	for _, rid := range repoIDs {
		if _, isBlocked := blockedDB[rid]; isBlocked {
			continue
		}
		st := states[rid]
		if st.hasActive {
			continue
		}
		if st.lastSucceededAt != nil && nowUS-*st.lastSucceededAt < intervalUS {
			continue
		}
		act := activity[rid]
		if act.deltaSince(st.lastRunSeq) < cfg.Dreaming.DeepMinDelta {
			continue
		}
		wm := act.maxSeq
		if wm < 1 {
			wm = 1
		}
		if wm <= st.lastRunSeq {
			continue
		}
		key := fmt.Sprintf("%s:%s:%d", Kind, rid, wm)
		if _, exists := covered[key]; exists {
			continue
		}
		job, err := buildQueuedJob(key, rid, wm, ScheduledPriority, cfg.Llm.Model, cfgHash, budget, nowUS)
		if err != nil {
			return nil, err
		}
		planned = append(planned, job)
		if len(planned) >= limit {
			break
		}
	}
	return planned, nil
}

func (s *Service) PlanManual(
	ctx context.Context,
	repoID *model.RepositoryID,
	reqID model.RequestID,
	cfg config.Config,
	cfgHash [32]byte,
) (ManualPlanOutcome, error) {
	if !cfg.Llm.Enabled || s.client == nil {
		return ManualPlanOutcome{Status: TriggerLLMUnavailable}, nil
	}
	budget, err := JobBudget(cfg, cfg.Dreaming.MaxWallTime.Duration())
	if err != nil {
		return ManualPlanOutcome{Status: TriggerLLMUnavailable}, nil
	}
	if reqID == "" {
		reqID = model.NewRequestID()
	}

	type candidate struct {
		repoID    model.RepositoryID
		watermark int64
	}
	var candidates []candidate
	var blockedDB map[model.RepositoryID]struct{}
	activeByRepo := make(map[model.RepositoryID]bool)

	err = s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		activity, known, blocked, err := collectAllRepoActivity(rx)
		if err != nil {
			return err
		}
		blockedDB = blocked

		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}

		if repoID != nil {
			_, isKnown := known[*repoID]
			act, hasAct := activity[*repoID]
			if !isKnown && !hasAct {
				return nil
			}
			wm := meta.SeqCounter
			if hasAct && act.maxSeq > 0 {
				wm = act.maxSeq
			}
			if wm < 1 {
				wm = 1
			}
			candidates = append(candidates, candidate{repoID: *repoID, watermark: wm})
		} else {
			ids := make([]model.RepositoryID, 0, len(activity))
			for rid := range activity {
				ids = append(ids, rid)
			}
			slices.Sort(ids)
			for _, rid := range ids {
				wm := activity[rid].maxSeq
				if wm < 1 {
					wm = 1
				}
				candidates = append(candidates, candidate{repoID: rid, watermark: wm})
			}
		}

		for _, c := range candidates {
			hasActive, err := repoHasActiveJob(rx.Conn(), c.repoID.String())
			if err != nil {
				return err
			}
			activeByRepo[c.repoID] = hasActive
		}
		return nil
	})
	if err != nil {
		return ManualPlanOutcome{}, err
	}
	if len(candidates) == 0 {
		return ManualPlanOutcome{Status: TriggerNoEligibleRepositories}, nil
	}

	if s.blockedRepos != nil {
		candIDs := make([]model.RepositoryID, len(candidates))
		for i, c := range candidates {
			candIDs[i] = c.repoID
		}
		extraBlocked, err := s.blockedRepos(ctx, candIDs)
		if err != nil {
			return ManualPlanOutcome{}, err
		}
		for rid := range extraBlocked {
			blockedDB[rid] = struct{}{}
		}
	}

	nowUS := s.clock.NowUS()
	var jobs []store.Job
	var skipped uint32
	var alreadyActive uint32
	for _, c := range candidates {
		if _, isBlocked := blockedDB[c.repoID]; isBlocked {
			skipped++
			continue
		}
		if activeByRepo[c.repoID] {
			alreadyActive++
			skipped++
			continue
		}
		key := fmt.Sprintf("%s%s:%s", ManualKeyPrefix, c.repoID, reqID)
		job, err := buildQueuedJob(key, c.repoID, c.watermark, ManualPriority, cfg.Llm.Model, cfgHash, budget, nowUS)
		if err != nil {
			return ManualPlanOutcome{}, err
		}
		jobs = append(jobs, job)
	}

	status := TriggerNoEligibleRepositories
	switch {
	case len(jobs) > 0:
		status = TriggerQueued
	case alreadyActive > 0:
		status = TriggerAlreadyActive
	}
	return ManualPlanOutcome{
		Jobs:                jobs,
		Status:              status,
		SkippedRepositories: skipped,
	}, nil
}

func (s *Service) TriggerManual(
	ctx context.Context,
	repoID *model.RepositoryID,
	reqID model.RequestID,
	cfg config.Config,
	cfgHash [32]byte,
) (ManualPlanOutcome, error) {
	outcome, err := s.PlanManual(ctx, repoID, reqID, cfg, cfgHash)
	if err != nil || len(outcome.Jobs) == 0 {
		return outcome, err
	}

	var persisted []store.Job
	var alreadyActive uint32
	err = s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, job := range outcome.Jobs {
			active, err := repoHasActiveJob(tx.Conn(), job.TargetRevision)
			if err != nil {
				return err
			}
			if active {
				alreadyActive++
				outcome.SkippedRepositories++
				continue
			}
			if err := tx.UpsertJob(job); err != nil {
				return err
			}
			persisted = append(persisted, job)
		}
		return nil
	})
	if err != nil {
		return ManualPlanOutcome{}, err
	}
	outcome.Jobs = persisted
	if len(persisted) > 0 {
		outcome.Status = TriggerQueued
	} else if alreadyActive > 0 {
		outcome.Status = TriggerAlreadyActive
	} else {
		outcome.Status = TriggerNoEligibleRepositories
	}
	return outcome, nil
}

func repoExistsOrHasActivity(conn *sqlite3.Conn, repoKey string) (bool, error) {
	n, err := sqlite.QuerySingleInt64(conn, `
		SELECT EXISTS (SELECT 1 FROM repositories WHERE repository_id = ?)
		    OR EXISTS (SELECT 1 FROM source_records WHERE repository_id = ?)
		    OR EXISTS (SELECT 1 FROM atoms WHERE is_current = 1 AND lifecycle_status = 'active' AND repository_id = ?)
		    OR EXISTS (SELECT 1 FROM procedures WHERE is_current = 1 AND repository_id = ?
		               AND publication_state IN ('active_probationary', 'active_stable'))
		    OR EXISTS (SELECT 1 FROM proposals WHERE is_current = 1 AND created_by = 'agent'
		               AND status IN ('pending', 'validating') AND repository_id = ?)
		    OR EXISTS (SELECT 1 FROM semantic_digests WHERE repository_id = ? AND status <> ?)
	`, repoKey, repoKey, repoKey, repoKey, repoKey, repoKey, string(model.DigestStatusRejectedInvalid))
	if err != nil || n != 0 {
		return n != 0, err
	}
	n, err = sqlite.QuerySingleInt64(conn, `
		SELECT EXISTS (
			SELECT 1 FROM proposals p
			LEFT JOIN atoms a ON a.revision_id = p.base_revision_id
			LEFT JOIN procedures pr ON pr.revision_id = p.base_revision_id
			WHERE p.is_current = 1
			  AND p.created_by = 'agent'
			  AND p.status IN ('pending', 'validating')
			  AND p.repository_id IS NULL
			  AND (a.repository_id = ? OR pr.repository_id = ?)
		)
	`, repoKey, repoKey)
	return n != 0, err
}

func isCurrentInReader(r store.Reader, job store.Job) (bool, error) {
	if job.Kind != Kind || job.AlgorithmRevision != Kind {
		return false, nil
	}
	repoID, err := model.ParseRepositoryID(job.TargetRevision)
	if err != nil {
		return false, nil
	}
	repoKey := repoID.String()
	blocked, err := store.IsRepositoryBlocked(r, repoKey)
	if err != nil || blocked {
		return false, err
	}
	exists, err := repoExistsOrHasActivity(r.Conn(), repoKey)
	if err != nil || !exists {
		return false, err
	}
	if IsManualJob(job) {
		return true, nil
	}
	lastRunSeq, _, err := repoLastSucceededRun(r.Conn(), job.TargetRevision)
	if err != nil {
		return false, err
	}
	return job.TargetWatermark > lastRunSeq, nil
}

func IsCurrentTx(r store.Reader, job store.Job) (bool, error) {
	return isCurrentInReader(r, job)
}

func (s *Service) IsCurrent(ctx context.Context, job store.Job) (bool, error) {
	var current bool
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		current, err = isCurrentInReader(rx, job)
		return err
	})
	return current, err
}

func (s *Service) TargetRepositoryAndRefs(ctx context.Context, job store.Job) (model.RepositoryID, []string, bool, error) {
	repoID, err := model.ParseRepositoryID(job.TargetRevision)
	if err != nil {
		return "", nil, false, nil
	}
	var obsRefs []string
	var ok bool
	err = s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		cur, err := isCurrentInReader(rx, job)
		if err != nil || !cur {
			return err
		}
		snap, err := loadRepoSnapshot(ctx, rx, repoID, s.forgetting)
		if err != nil {
			return err
		}
		if snap.RepoBlocked {
			return nil
		}
		refSet := make(map[string]struct{})
		for _, entry := range snap.Digests {
			for _, r := range entry.Digest.SelectedDirectRefs {
				if obsID, ok := snap.ResolveDirectObsRef(r); ok {
					refSet[obsID] = struct{}{}
				}
			}
		}
		for _, p := range snap.Proposals {
			if !p.Status.IsOpen() || p.CreatedBy != model.ProposalCreatedByAgent {
				continue
			}
			sc, hasScope := proposalScopedTarget(snap, p)
			if !hasScope || sc.RepoID != repoID {
				continue
			}
			for _, r := range proposalAllCitedRefs(p) {
				if obsID, ok := snap.ResolveDirectObsRef(r); ok {
					refSet[obsID] = struct{}{}
				}
			}
		}
		obsRefs = make([]string, 0, len(refSet))
		for r := range refSet {
			obsRefs = append(obsRefs, r)
		}
		sort.Strings(obsRefs)
		ok = true
		return nil
	})
	return repoID, obsRefs, ok, err
}
