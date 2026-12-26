package dream

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/ncruces/go-sqlite3"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/sqliteutil"
	"evertrace/internal/store"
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

// JobBudget constructs the bounded llm.JobBudget for a deep_dream_v1 job.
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
		act := activity[repoID]
		if act == nil {
			act = &repoActivity{}
			activity[repoID] = act
		}
		act.record(seq)
	}

	// 1. Purged repositories -> blocked.
	pStmt, _, err := conn.Prepare(`SELECT repository_id FROM scope_purges`)
	if err != nil {
		return nil, nil, nil, err
	}
	for pStmt.Step() {
		if rid, err := model.ParseRepositoryID(pStmt.ColumnText(0)); err == nil {
			blockedDB[rid] = struct{}{}
		}
	}
	if err := pStmt.Err(); err != nil {
		pStmt.Close()
		return nil, nil, nil, err
	}
	pStmt.Close()

	// 2. Known repositories & disabled/trust_revoked flags.
	rStmt, _, err := conn.Prepare(`SELECT repository_id, user_disabled, trust_revoked FROM repositories`)
	if err != nil {
		return nil, nil, nil, err
	}
	for rStmt.Step() {
		rid, err := model.ParseRepositoryID(rStmt.ColumnText(0))
		if err != nil {
			continue
		}
		known[rid] = struct{}{}
		if rStmt.ColumnInt64(1) != 0 || rStmt.ColumnInt64(2) != 0 {
			blockedDB[rid] = struct{}{}
		}
	}
	if err := rStmt.Err(); err != nil {
		rStmt.Close()
		return nil, nil, nil, err
	}
	rStmt.Close()

	// Also recognize repos observed in source_records (mirrors Rust distinct_receipt_repository_ids).
	srStmt, _, err := conn.Prepare(`SELECT DISTINCT repository_id FROM source_records WHERE repository_id IS NOT NULL`)
	if err != nil {
		return nil, nil, nil, err
	}
	for srStmt.Step() {
		if rid, err := model.ParseRepositoryID(srStmt.ColumnText(0)); err == nil {
			known[rid] = struct{}{}
		}
	}
	if err := srStmt.Err(); err != nil {
		srStmt.Close()
		return nil, nil, nil, err
	}
	srStmt.Close()

	// Load atom & procedure revisions to resolve scope of Deprecate proposals if needed.
	atomScopeByRev := make(map[model.RevisionID]model.Scope)
	aStmt, _, err := conn.Prepare(`SELECT revision_id, is_current, lifecycle_status, updated_seq, payload_json FROM atoms`)
	if err != nil {
		return nil, nil, nil, err
	}
	for aStmt.Step() {
		isCur := aStmt.ColumnInt64(1) != 0
		life := aStmt.ColumnText(2)
		seq := aStmt.ColumnInt64(3)
		var a model.Atom
		if json.Unmarshal([]byte(aStmt.ColumnText(4)), &a) != nil {
			continue
		}
		atomScopeByRev[a.RevisionID] = a.Scope
		if isCur && life == string(model.AtomLifecycleActive) {
			if rid, _, ok := scopeRepoAndWorktree(a.Scope); ok {
				if seq <= 0 {
					seq = 1
				}
				record(rid, seq)
			}
		}
	}
	if err := aStmt.Err(); err != nil {
		aStmt.Close()
		return nil, nil, nil, err
	}
	aStmt.Close()

	// Active procedures + usage negative signals.
	procScopeByRev := make(map[model.RevisionID]model.Scope)
	type procRec struct {
		rev model.ProcedureRevision
		pub model.ProcedurePublicationState
		seq int64
	}
	latestProcs := make(map[model.ProcedureID]procRec)
	prStmt, _, err := conn.Prepare(`SELECT is_current, publication_state, updated_seq, payload_json FROM procedures`)
	if err != nil {
		return nil, nil, nil, err
	}
	for prStmt.Step() {
		isCur := prStmt.ColumnInt64(0) != 0
		pub := model.ProcedurePublicationState(prStmt.ColumnText(1))
		seq := prStmt.ColumnInt64(2)
		var rev model.ProcedureRevision
		if json.Unmarshal([]byte(prStmt.ColumnText(3)), &rev) != nil {
			continue
		}
		procScopeByRev[rev.RevisionID] = rev.Draft.Scope
		if !isCur {
			continue
		}
		if _, _, ok := scopeRepoAndWorktree(rev.Draft.Scope); !ok {
			continue
		}
		prev, exists := latestProcs[rev.ProcedureID]
		if !exists || rev.RevisionGeneration > prev.rev.RevisionGeneration {
			latestProcs[rev.ProcedureID] = procRec{rev: rev, pub: pub, seq: seq}
		}
	}
	if err := prStmt.Err(); err != nil {
		prStmt.Close()
		return nil, nil, nil, err
	}
	prStmt.Close()

	activePubByRev := make(map[model.RevisionID]model.ProcedurePublicationState)
	for _, pr := range latestProcs {
		if pr.pub == model.ProcedureActiveProbationary || pr.pub == model.ProcedureActiveStable {
			activePubByRev[pr.rev.RevisionID] = pr.pub
		}
	}
	usageSummaries, err := loadProcedureUsageSummaries(r, activePubByRev)
	if err != nil {
		return nil, nil, nil, err
	}
	for _, pr := range latestProcs {
		if pr.pub != model.ProcedureActiveProbationary && pr.pub != model.ProcedureActiveStable {
			continue
		}
		rid, _, ok := scopeRepoAndWorktree(pr.rev.Draft.Scope)
		if !ok {
			continue
		}
		seq := pr.seq
		if seq <= 0 {
			seq = 1
		}
		record(rid, seq)
		if sum := usageSummaries[pr.rev.RevisionID]; sum != nil && sum.HasActiveNegativeSignal() && sum.LatestNegativeSeq > seq {
			record(rid, sum.LatestNegativeSeq)
		}
	}

	// Open Agent proposals.
	propStmt, _, err := conn.Prepare(`
		SELECT updated_seq, payload_json
		FROM proposals
		WHERE is_current = 1 AND created_by = 'agent' AND status IN ('pending', 'validating')
	`)
	if err != nil {
		return nil, nil, nil, err
	}
	for propStmt.Step() {
		seq := propStmt.ColumnInt64(0)
		var p model.RevisionProposal
		if json.Unmarshal([]byte(propStmt.ColumnText(1)), &p) != nil {
			continue
		}
		if !p.Status.IsOpen() || p.CreatedBy != model.ProposalCreatedByAgent {
			continue
		}
		var sc model.Scope
		var hasScope bool
		switch p.Payload.Kind {
		case model.ProposalTargetAtom:
			if p.Payload.Atom != nil && p.Payload.Atom.Draft != nil {
				sc, hasScope = p.Payload.Atom.Draft.Scope, true
			} else if p.BaseRevisionID != nil {
				sc, hasScope = atomScopeByRev[*p.BaseRevisionID]
			}
		case model.ProposalTargetProcedure:
			if p.Payload.Procedure != nil && p.Payload.Procedure.Draft != nil {
				sc, hasScope = p.Payload.Procedure.Draft.Scope, true
			} else if p.BaseRevisionID != nil {
				sc, hasScope = procScopeByRev[*p.BaseRevisionID]
			}
		}
		if !hasScope {
			continue
		}
		if rid, _, ok := scopeRepoAndWorktree(sc); ok {
			if seq <= 0 {
				seq = 1
			}
			record(rid, seq)
		}
	}
	if err := propStmt.Err(); err != nil {
		propStmt.Close()
		return nil, nil, nil, err
	}
	propStmt.Close()

	// Valid non-rejected digests.
	dStmt, _, err := conn.Prepare(`
		SELECT repository_id, updated_seq
		FROM semantic_digests
		WHERE repository_id IS NOT NULL AND status <> ?
	`)
	if err != nil {
		return nil, nil, nil, err
	}
	dStmt.BindText(1, string(model.DigestStatusRejectedInvalid))
	for dStmt.Step() {
		if rid, err := model.ParseRepositoryID(dStmt.ColumnText(0)); err == nil {
			seq := dStmt.ColumnInt64(1)
			if seq <= 0 {
				seq = 1
			}
			record(rid, seq)
		}
	}
	if err := dStmt.Err(); err != nil {
		dStmt.Close()
		return nil, nil, nil, err
	}
	dStmt.Close()

	return activity, known, blockedDB, nil
}

func loadCoveredDeepDreamKeys(conn *sqlite3.Conn, cfgHash [32]byte) (map[string]struct{}, error) {
	covered := make(map[string]struct{})
	err := sqliteutil.ForEach(conn, `SELECT idempotency_key FROM jobs WHERE kind = ? AND config_hash = ?`,
		func(stmt *sqlite3.Stmt) error {
			covered[stmt.ColumnText(0)] = struct{}{}
			return nil
		}, Kind, cfgHash[:])
	return covered, err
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
	mid := modelID
	return store.Job{
		JobID:             model.NewJobID().String(),
		IdempotencyKey:    idempotencyKey,
		Kind:              Kind,
		TargetRevision:    repoID.String(),
		TargetWatermark:   targetWatermark,
		TargetGeneration:  1,
		AlgorithmRevision: Kind,
		ModelID:           &mid,
		Priority:          priority,
		State:             "queued",
		Attempt:           1,
		ConfigHash:        cfgHash,
		BudgetJSON:        string(budgetBytes),
		OccurredAtUS:      nowUS,
	}, nil
}

// PlanScheduled computes scheduled deep_dream_v1 jobs respecting deep_enabled,
// llm.enabled, deep_interval cooldown, deep_min_delta, blocked/purged repos,
// and single active job per repository.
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
		covered, loadErr = loadCoveredDeepDreamKeys(rx.Conn(), cfgHash)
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

// PlanManual plans manual (--deep-dream / WebUI POST /api/trigger-deep-dream)
// AutoDream jobs. Manual triggers bypass idle_enabled, deep_enabled, idle_after,
// deep_interval, and deep_min_delta while STILL honoring llm.enabled, blocked
// repositories, and single-active-job deduplication (AlreadyActive).
// Daily LLM quota is strictly enforced at execution time (Execute/ExecuteWithOptions).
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

// TriggerManual plans manual deep_dream_v1 jobs and atomically persists them in
// the unified SQLite jobs queue, re-checking active-job deduplication inside the
// write transaction.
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
	n, err := sqliteutil.QuerySingleInt64(conn, `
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
	// Fallback for legacy/Deprecate open agent proposals with repository_id IS NULL
	// whose base_revision_id resolves to an atom or procedure in repoKey.
	n, err = sqliteutil.QuerySingleInt64(conn, `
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

// IsCurrentTx reports whether a queued or leased deep_dream_v1 job is still
// valid against the given store.Reader without opening a nested transaction.
func IsCurrentTx(r store.Reader, job store.Job) (bool, error) {
	return isCurrentInReader(r, job)
}

// IsCurrent reports whether a queued or leased deep_dream_v1 job is still valid
// against the current store state.
func (s *Service) IsCurrent(ctx context.Context, job store.Job) (bool, error) {
	var current bool
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		current, err = isCurrentInReader(rx, job)
		return err
	})
	return current, err
}

// TargetRepositoryAndRefs resolves the target repository ID and all observation
// refs referenced by valid repo digests and open Agent proposals.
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
