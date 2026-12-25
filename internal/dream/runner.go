package dream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/ncruces/go-sqlite3"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

type precomputedUsageSource struct {
	usage             llm.Usage
	hasInFlightLeased bool
}

func (p precomputedUsageSource) DailyLLMUsage(_ context.Context, _ int64, _ string) (llm.Usage, bool, error) {
	return p.usage, p.hasInFlightLeased, nil
}

// Execute runs a scheduled or manual deep_dream_v1 job with default ExecuteOptions.
func (s *Service) Execute(ctx context.Context, job store.Job, cfg config.Config) (ExecOutcome, error) {
	return s.ExecuteWithOptions(ctx, job, cfg, ExecuteOptions{})
}

// ExecuteWithOptions runs AutoDream Stage 1 (cleanup + auto-accept) and Stage 2
// (active memory inspection) with strict daily LLM quota enforcement (for both
// scheduled and manual triggers!), zero snapshot retention across HTTP calls,
// pre-/post-HTTP admission checks, strict Accepted-before-AtomRecorded write
// ordering, and unified SQLite persistence of proposal_audits and
// deep_dream_negative_pairs (cap 4096).
func (s *Service) ExecuteWithOptions(
	ctx context.Context,
	job store.Job,
	cfg config.Config,
	opts ExecuteOptions,
) (ExecOutcome, error) {
	if !cfg.Llm.Enabled || s.client == nil {
		return ExecOutcome{}, ErrLLMUnavailable
	}
	if job.Kind != Kind || job.AlgorithmRevision != Kind {
		return ExecOutcome{}, ErrInvalidInput
	}
	repoID, err := model.ParseRepositoryID(job.TargetRevision)
	if err != nil {
		return ExecOutcome{}, ErrInvalidInput
	}

	started := s.clock.Now()
	nowUS := s.clock.NowUS()

	var jobBudget llm.JobBudget
	if job.BudgetJSON != "" {
		_ = json.Unmarshal([]byte(job.BudgetJSON), &jobBudget)
	}
	selfReserved := llm.ClaimReservation(jobBudget)

	// -------------------------------------------------------------------------
	// Phase 1: Bounded read snapshot + daily LLM quota check.
	// Released BEFORE any outbound LLM HTTP call!
	// -------------------------------------------------------------------------
	var (
		stage1Prompts    []preparedCleanupCall
		stage2Prompts    []preparedActiveCall
		allPromptObsRefs []string
		budgetExhausted  bool
		hasOtherInFlight bool
	)

	err = s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		cur, err := isCurrentInConn(rx.Conn(), job)
		if err != nil {
			return err
		}
		if !cur {
			return ErrBaseConflict
		}

		// Check daily LLM quota (enforced for BOTH scheduled AND manual jobs!).
		allowed, remCalls, otherInFlight, err := s.checkDailyQuotaInReadTx(ctx, rx, job, cfg.Llm, nowUS)
		if err != nil {
			return err
		}
		if !allowed || remCalls == 0 {
			budgetExhausted = true
			hasOtherInFlight = otherInFlight
			return nil
		}

		maxClusters := int(cfg.Dreaming.DeepMaxClustersPerRun)
		if uint32(maxClusters) > remCalls {
			maxClusters = int(remCalls)
		}
		if opts.RemainingCalls != nil && int(*opts.RemainingCalls) < maxClusters {
			maxClusters = int(*opts.RemainingCalls)
		}

		snap, err := loadRepoSnapshot(ctx, rx, repoID, s.forgetting)
		if err != nil {
			return err
		}
		if snap.RepoBlocked {
			return ErrBaseConflict
		}

		stage1Clusters := buildPendingClusters(snap, maxClusters)
		stage1Prompts = make([]preparedCleanupCall, 0, len(stage1Clusters))
		for _, cl := range stage1Clusters {
			stage1Prompts = append(stage1Prompts, prepareCleanupCall(snap, cl, cfg.Dreaming.DeepAutoAcceptDescriptive))
		}

		remAfterStage1 := maxClusters - len(stage1Prompts)
		if remAfterStage1 < 0 {
			remAfterStage1 = 0
		}
		stage2Prompts = prepareActiveCalls(snap, remAfterStage1)

		obsSet := make(map[string]struct{})
		for _, call := range stage1Prompts {
			for _, ref := range call.ObsRefs {
				obsSet[ref] = struct{}{}
			}
		}
		for _, call := range stage2Prompts {
			for _, ref := range call.ObsRefs {
				obsSet[ref] = struct{}{}
			}
		}
		allPromptObsRefs = make([]string, 0, len(obsSet))
		for ref := range obsSet {
			allPromptObsRefs = append(allPromptObsRefs, ref)
		}
		slices.Sort(allPromptObsRefs)
		return nil
	})
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ExecOutcome{}, ctxErr
		}
		return ExecOutcome{}, err
	}

	if budgetExhausted {
		outcome := ExecOutcome{DeferredBudget: true}
		if !opts.SkipBudgetDeferral {
			backoff, err := s.deferJobForBudget(ctx, job, hasOtherInFlight, nowUS)
			if err != nil {
				return outcome, err
			}
			outcome.BackoffUntilUS = backoff
		} else if !hasOtherInFlight {
			midnight := llm.NextUTCMidnightUS(nowUS)
			outcome.BackoffUntilUS = &midnight
		}
		return outcome, ErrBudgetExhausted
	}

	// -------------------------------------------------------------------------
	// Phase 2: Outbound LLM calls (ZERO DB snapshot or transaction held!).
	// -------------------------------------------------------------------------
	var spent llm.Usage
	addUsage := func(u llm.Usage) {
		if u.Calls == 0 {
			u.Calls = 1
		}
		spent = llm.AddUsage(spent, u)
	}

	type stage1Result struct {
		cluster pendingCluster
		output  llm.DeepDreamCleanupOutput
	}
	var stage1Results []stage1Result
	for _, call := range stage1Prompts {
		if err := ctx.Err(); err != nil {
			return ExecOutcome{Usage: spent}, err
		}
		obsRefs := call.ObsRefs
		admit := func(callCtx context.Context) error {
			return s.checkRefsAdmissionChunked(callCtx, repoID, obsRefs)
		}
		out, u, callErr := s.client.CleanupDeepDream(ctx, call.Input, admit)
		if callErr != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ExecOutcome{Usage: spent}, ctxErr
			}
			if mapped := classifyProviderCallErr(repoID, "cleanup", callErr); mapped != nil {
				return ExecOutcome{Usage: spent}, mapped
			}
			continue
		}
		addUsage(u)
		stage1Results = append(stage1Results, stage1Result{
			cluster: call.Cluster,
			output:  out,
		})
	}

	type stage2Result struct {
		cluster activeCluster
		output  llm.DeepDreamActiveOutput
	}
	var stage2Results []stage2Result
	for _, call := range stage2Prompts {
		if err := ctx.Err(); err != nil {
			return ExecOutcome{Usage: spent}, err
		}
		obsRefs := call.ObsRefs
		admit := func(callCtx context.Context) error {
			return s.checkRefsAdmissionChunked(callCtx, repoID, obsRefs)
		}
		out, u, callErr := s.client.InspectDeepDreamActive(ctx, call.Input, admit)
		if callErr != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ExecOutcome{Usage: spent}, ctxErr
			}
			if mapped := classifyProviderCallErr(repoID, "active_inspect", callErr); mapped != nil {
				return ExecOutcome{Usage: spent}, mapped
			}
			continue
		}
		addUsage(u)
		stage2Results = append(stage2Results, stage2Result{
			cluster: call.Cluster,
			output:  out,
		})
	}

	// Post-HTTP admission check across all grounded obs refs.
	if err := ctx.Err(); err != nil {
		return ExecOutcome{Usage: spent}, err
	}
	if len(allPromptObsRefs) > 0 {
		if err := s.checkRefsAdmissionChunked(ctx, repoID, allPromptObsRefs); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ExecOutcome{Usage: spent}, ctxErr
			}
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return ExecOutcome{Usage: spent}, err
			}
			return ExecOutcome{Usage: spent}, ErrBaseConflict
		}
	}

	// -------------------------------------------------------------------------
	// Phase 3: Fresh re-validation & single-transaction atomic SQLite commit.
	// -------------------------------------------------------------------------
	var (
		outcome    ExecOutcome
		commitAtUS int64
	)

	err = s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		commitAtUS = s.clock.NowUS()
		if job.LeaseUntilUS == nil || commitAtUS >= *job.LeaseUntilUS {
			return ErrLeaseExpired
		}
		leaseOK, err := liveJobLeaseMatches(tx, job)
		if err != nil {
			return err
		}
		if !leaseOK {
			return ErrLeaseExpired
		}
		cur, err := isCurrentInConn(tx.Conn(), job)
		if err != nil {
			return err
		}
		if !cur {
			return ErrBaseConflict
		}
		if len(allPromptObsRefs) > 0 {
			if _, err := checkRefsAdmissionInReader(tx, repoID, allPromptObsRefs); err != nil {
				return err
			}
		}

		freshSnap, err := loadRepoSnapshot(ctx, tx, repoID, s.forgetting)
		if err != nil {
			return err
		}
		if freshSnap.RepoBlocked {
			return ErrBaseConflict
		}

		var mutations []dreamMutation
		applied := 0
		cleanupRun := &cleanupRunState{}
		cleanupCtx := &cleanupApplyCtx{
			Snap:         freshSnap,
			Job:          job,
			Dreaming:     cfg.Dreaming,
			RepoID:       repoID,
			OccurredAtUS: commitAtUS,
		}
		for _, res := range stage1Results {
			muts, cnt := applyCleanupDecisions(cleanupCtx, res.cluster, res.output, cleanupRun)
			mutations = append(mutations, muts...)
			applied += cnt
		}

		activeRun := newActiveRunState()
		activeCtx := &activeApplyCtx{
			Snap:         freshSnap,
			Job:          job,
			RepoID:       repoID,
			OccurredAtUS: commitAtUS,
		}
		for _, res := range stage2Results {
			muts, cnt := applyActiveOps(activeCtx, res.cluster, res.output, activeRun)
			mutations = append(mutations, muts...)
			applied += cnt
		}

		// Apply mutations in STRICT emitted order: Accepted RevisionProposal BEFORE AtomRecorded!
		for _, m := range mutations {
			switch m.Kind {
			case mutationProposal:
				if m.Proposal == nil {
					continue
				}
				row, err := proposalToStoreRow(freshSnap, *m.Proposal, true, commitAtUS)
				if err != nil {
					return err
				}
				if err := tx.UpsertProposal(row); err != nil {
					return err
				}
			case mutationAtom:
				if m.Atom == nil {
					continue
				}
				row, err := atomToStoreRow(*m.Atom, true, commitAtUS)
				if err != nil {
					return err
				}
				if err := tx.UpsertAtom(row); err != nil {
					return err
				}
				if _, err := tx.UpsertSearchDoc(atomToSearchDoc(*m.Atom, commitAtUS)); err != nil {
					return err
				}
				for _, obsID := range m.Atom.SourceObservationRefs {
					if err := tx.UpsertRelation(store.Relation{
						RelationKind: "atom_from_source_observation",
						SourceID:     m.Atom.RevisionID.String(),
						TargetID:     obsID.String(),
					}); err != nil {
						return err
					}
				}
			}
		}

		// Record Job Succeeded terminal state atomically.
		resultRef := fmt.Sprintf("%s:%d:%d", repoID, commitAtUS, applied)
		termBytes, err := codec.MarshalCanonical(JobTerminalAudit{
			Outcome:   "succeeded",
			Reason:    "completed",
			ResultRef: &resultRef,
		})
		if err != nil {
			return err
		}
		termStr := string(termBytes)
		terminalJob := job
		terminalJob.State = "succeeded"
		terminalJob.LeaseUntilUS = nil
		terminalJob.BackoffUntilUS = nil
		terminalJob.TerminalJSON = &termStr
		terminalJob.OccurredAtUS = commitAtUS
		terminalJob.UpdatedSeq = tx.Seq()
		if err := tx.UpsertJob(terminalJob); err != nil {
			return err
		}

		// Persist proposal_audits & deep_dream_negative_pairs in unified evertrace.sqlite (Decision D8)!
		for _, ref := range cleanupRun.IgnoredProposals {
			if _, err := tx.RecordProposalAudit(ref.ProposalID.String(), ref.RevisionID.String(), 1, 0, commitAtUS); err != nil {
				return err
			}
		}
		for _, ref := range cleanupRun.RevivedProposals {
			if _, err := tx.RecordProposalAudit(ref.ProposalID.String(), ref.RevisionID.String(), 0, 1, commitAtUS); err != nil {
				return err
			}
		}
		allPairs := make([]NegativePair, 0, len(cleanupRun.NegativePairs)+len(activeRun.NegativePairs))
		allPairs = append(allPairs, cleanupRun.NegativePairs...)
		allPairs = append(allPairs, activeRun.NegativePairs...)
		for _, pair := range allPairs {
			if err := tx.UpsertNegativePair(pair.ScopeKind, pair.LeftID, pair.LeftRev, pair.RightID, pair.RightRev, commitAtUS); err != nil {
				return err
			}
		}

		acceptedIDs := make([]model.AtomID, len(cleanupRun.AcceptedAtoms))
		for i, a := range cleanupRun.AcceptedAtoms {
			acceptedIDs[i] = a.AtomID
		}
		outcome = ExecOutcome{
			Applied:           applied,
			Stage1Clusters:    len(stage1Prompts),
			Stage2Clusters:    len(stage2Prompts),
			AutoAcceptedAtoms: acceptedIDs,
			IgnoredProposals:  cleanupRun.IgnoredProposals,
			RevivedProposals:  cleanupRun.RevivedProposals,
			NegativePairs:     allPairs,
			ResultRef:         resultRef,
		}
		return nil
	})
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ExecOutcome{Usage: spent}, ctxErr
		}
		return ExecOutcome{Usage: spent}, err
	}

	elapsed := s.clock.Now().Sub(started)
	if elapsed > 0 {
		elapsedUS := uint64(elapsed.Microseconds())
		if elapsedUS > spent.WallTimeUS {
			spent.WallTimeUS = elapsedUS
		}
	}
	outcome.Usage = spent

	// Settle non-synthesis LLM usage into sidecar quota ledger (prevents quota leak & double-counting).
	if s.quota != nil && !spent.IsZero() {
		if err := llm.SettleNonSynthesisUsage(ctx, s.quota, Kind, "succeeded", "completed", spent, selfReserved, commitAtUS); err != nil {
			slog.Warn("failed to record deep dream llm usage", "job_id", job.JobID, "err", err)
		}
	}
	if hook, ok := s.forgetting.(VitalityNotifyHook); ok {
		if err := hook.OnDreamCommitted(ctx, outcome, commitAtUS); err != nil {
			slog.Warn("forgetting bridge post-commit hook failed", "job_id", job.JobID, "err", err)
		}
	}
	return outcome, nil
}

func (s *Service) checkDailyQuotaInReadTx(
	ctx context.Context,
	rx *store.ReadTx,
	job store.Job,
	llmCfg config.LlmConfig,
	nowUS int64,
) (allowed bool, remainingCalls uint32, hasOtherInFlight bool, err error) {
	rawUsage, otherInFlight, err := rx.ReadDailyLLMUsage(ctx, nowUS, job.JobID)
	if err != nil {
		return false, 0, false, err
	}
	otherSQLiteUsage := llm.UsageFromDerivationQuota(rawUsage)

	needOne := llm.Usage{Calls: 1}
	var currentOther llm.Usage

	if s.quota != nil {
		var ok bool
		ok, otherInFlight, err = s.quota.CanAdmitJobLocked(
			ctx,
			precomputedUsageSource{usage: otherSQLiteUsage, hasInFlightLeased: otherInFlight},
			llmCfg,
			needOne,
			nowUS,
			job.JobID,
		)
		if err != nil {
			return false, 0, false, err
		}
		if !ok {
			return false, 0, otherInFlight, nil
		}
		currentOther = otherSQLiteUsage
		if reader, ok := s.quota.(interactiveUsageReader); ok {
			currentOther = llm.AddUsage(otherSQLiteUsage, reader.InteractiveUsage(nowUS))
		}
	} else {
		currentOther = otherSQLiteUsage
		if !llm.QuotaAllowsAdditional(llmCfg, currentOther, needOne) {
			return false, 0, otherInFlight, nil
		}
	}

	if !llm.QuotaHasPreCallCapacity(llmCfg, currentOther, 0) {
		return false, 0, otherInFlight, nil
	}
	if currentOther.Calls >= llmCfg.DailyCallBudget {
		return false, 0, otherInFlight, nil
	}
	return true, llmCfg.DailyCallBudget - currentOther.Calls, otherInFlight, nil
}

func liveJobLeaseMatches(tx *store.Tx, job store.Job) (bool, error) {
	live, err := tx.GetJob(job.JobID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return true, nil
		}
		return false, err
	}
	if live.State != "leased" {
		return false, nil
	}
	if job.Attempt > 0 && live.Attempt != job.Attempt {
		return false, nil
	}
	if job.LeaseUntilUS != nil && (live.LeaseUntilUS == nil || *live.LeaseUntilUS != *job.LeaseUntilUS) {
		return false, nil
	}
	return true, nil
}

func (s *Service) deferJobForBudget(
	ctx context.Context,
	job store.Job,
	hasOtherInFlight bool,
	nowUS int64,
) (*int64, error) {
	var backoffPtr *int64
	if !hasOtherInFlight {
		// Commit 800d3a56: ONLY write next UTC midnight backoff when NO other LLM job is leased!
		midnight := llm.NextUTCMidnightUS(nowUS)
		backoffPtr = &midnight
	}
	err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		cur, err := tx.GetJob(job.JobID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil
			}
			return err
		}
		if cur.State != "queued" && cur.State != "leased" {
			return nil
		}
		if job.State == "leased" {
			if cur.State != "leased" {
				return nil
			}
			if job.Attempt > 0 && cur.Attempt != job.Attempt {
				return nil
			}
			if job.LeaseUntilUS != nil && (cur.LeaseUntilUS == nil || *cur.LeaseUntilUS != *job.LeaseUntilUS) {
				return nil
			}
		}
		cur.State = "queued"
		cur.LeaseUntilUS = nil
		if backoffPtr != nil {
			cur.BackoffUntilUS = backoffPtr
		}
		cur.UpdatedSeq = tx.Seq()
		return tx.UpsertJob(*cur)
	})
	return backoffPtr, err
}

func (s *Service) checkRefsAdmissionChunked(ctx context.Context, repoID model.RepositoryID, obsRefs []string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var resolvedObs []string
	// Always verify the repository and every cited obs:/src: ref (suppression_hashes,
	// secondary repository/worktree/task blocks, and session body_state/access_decision).
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var txErr error
		resolvedObs, txErr = checkRefsAdmissionInReader(rx, repoID, obsRefs)
		return txErr
	}); err != nil {
		return err
	}

	if s.admission == nil || len(resolvedObs) == 0 {
		return nil
	}
	for start := 0; start < len(resolvedObs); start += MaxDomainRefs {
		if err := ctx.Err(); err != nil {
			return err
		}
		end := min(start+MaxDomainRefs, len(resolvedObs))
		if err := s.admission(ctx, resolvedObs[start:end]); err != nil {
			return err
		}
	}
	return nil
}

func repoIsBlockedInConn(conn *sqlite3.Conn, repoKey string) (bool, error) {
	if repoKey == "" {
		return true, nil
	}
	purged, err := repoIsPurged(conn, repoKey)
	if err != nil || purged {
		return purged, err
	}
	stmt, _, err := conn.Prepare(`SELECT user_disabled, trust_revoked FROM repositories WHERE repository_id = ?`)
	if err != nil {
		return false, err
	}
	defer stmt.Close()
	stmt.BindText(1, repoKey)
	if !stmt.Step() {
		return false, stmt.Err()
	}
	return stmt.ColumnInt64(0) != 0 || stmt.ColumnInt64(1) != 0, nil
}

func checkRefsAdmissionInReader(r store.Reader, repoID model.RepositoryID, obsRefs []string) ([]string, error) {
	conn := r.Conn()
	targetKey := repoID.String()
	blocked, err := repoIsBlockedInConn(conn, targetKey)
	if err != nil {
		return nil, err
	}
	if blocked {
		return nil, ErrBaseConflict
	}
	if len(obsRefs) == 0 {
		return nil, nil
	}

	resolvedSet := make(map[string]struct{}, len(obsRefs))
	repoSet := make(map[string]struct{})
	wtSet := make(map[string]struct{})
	taskSet := make(map[string]struct{})
	instSet := make(map[string]struct{})
	sessSet := make(map[string]struct{})

	stmt, _, err := conn.Prepare(`
		SELECT sr.source_observation_id,
		       sr.source_instance_id,
		       sr.source_session_ref,
		       sr.repository_id,
		       sr.worktree_id,
		       sr.task_id,
		       CASE WHEN sr.suppression_ref_hash IS NOT NULL AND EXISTS (
		           SELECT 1 FROM suppression_hashes sh WHERE sh.ref_hash = sr.suppression_ref_hash
		       ) THEN 1 ELSE 0 END
		FROM source_records sr
		WHERE sr.source_observation_id = ? OR sr.source_receipt_id = ?
		LIMIT 1
	`)
	if err != nil {
		return nil, err
	}
	for _, rawRef := range obsRefs {
		lookup := rawRef
		if ev, parseErr := model.ParseEvidenceCandidateRef(rawRef); parseErr == nil {
			lookup = ev.ObservationID.String()
		}
		stmt.BindText(1, lookup)
		stmt.BindText(2, lookup)
		if !stmt.Step() {
			stepErr := stmt.Err()
			stmt.Close()
			if stepErr != nil {
				return nil, stepErr
			}
			return nil, ErrBaseConflict
		}
		obsID := stmt.ColumnText(0)
		instID := stmt.ColumnText(1)
		sessRef := stmt.ColumnText(2)
		var srRepo, srWt, srTask string
		if stmt.ColumnType(3) != sqlite3.NULL {
			srRepo = stmt.ColumnText(3)
		}
		if stmt.ColumnType(4) != sqlite3.NULL {
			srWt = stmt.ColumnText(4)
		}
		if stmt.ColumnType(5) != sqlite3.NULL {
			srTask = stmt.ColumnText(5)
		}
		suppressed := stmt.ColumnInt64(6) != 0
		if err := stmt.Reset(); err != nil {
			stmt.Close()
			return nil, err
		}
		if suppressed {
			stmt.Close()
			return nil, ErrBaseConflict
		}
		resolvedSet[obsID] = struct{}{}
		if instID != "" {
			instSet[instID] = struct{}{}
		}
		if sessRef != "" {
			sessSet[sessRef] = struct{}{}
		}
		if srRepo != "" {
			if _, parseErr := model.ParseRepositoryID(srRepo); parseErr != nil {
				stmt.Close()
				return nil, ErrBaseConflict
			}
			repoSet[srRepo] = struct{}{}
		}
		if srWt != "" {
			wtSet[srWt] = struct{}{}
		}
		if srTask != "" {
			taskSet[srTask] = struct{}{}
		}
	}
	stmt.Close()

	if err := checkAdmissionSessionsInConn(conn, instSet, sessSet, repoSet, wtSet); err != nil {
		return nil, err
	}
	if err := collectAdmissionWorkstreamScopes(conn, taskSet, repoSet, wtSet); err != nil {
		return nil, err
	}
	if err := collectAdmissionWorktreeRepos(conn, wtSet, repoSet); err != nil {
		return nil, err
	}

	for rKey := range repoSet {
		if rKey == targetKey {
			continue
		}
		if _, parseErr := model.ParseRepositoryID(rKey); parseErr != nil {
			return nil, ErrBaseConflict
		}
		secBlocked, err := repoIsBlockedInConn(conn, rKey)
		if err != nil {
			return nil, err
		}
		if secBlocked {
			return nil, ErrBaseConflict
		}
	}

	resolved := make([]string, 0, len(resolvedSet))
	for obsID := range resolvedSet {
		resolved = append(resolved, obsID)
	}
	slices.Sort(resolved)
	return resolved, nil
}

func checkAdmissionSessionsInConn(
	conn *sqlite3.Conn,
	instSet, sessSet, repoSet, wtSet map[string]struct{},
) error {
	queryByCol := func(col string, keys map[string]struct{}) error {
		if len(keys) == 0 {
			return nil
		}
		q := `SELECT body_state, access_decision, resolved_repository_id, resolved_worktree_id, ` +
			`prospective_repository_id, prospective_worktree_id FROM sessions WHERE ` + col + ` = ?`
		stmt, _, err := conn.Prepare(q)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for k := range keys {
			stmt.BindText(1, k)
			for stmt.Step() {
				bodyState := stmt.ColumnText(0)
				var accDec string
				if stmt.ColumnType(1) != sqlite3.NULL {
					accDec = stmt.ColumnText(1)
				}
				if isDreamSessionBlocked(bodyState, accDec) {
					return ErrBaseConflict
				}
				for _, idx := range []int{2, 4} {
					if stmt.ColumnType(idx) != sqlite3.NULL {
						if rKey := stmt.ColumnText(idx); rKey != "" {
							repoSet[rKey] = struct{}{}
						}
					}
				}
				for _, idx := range []int{3, 5} {
					if stmt.ColumnType(idx) != sqlite3.NULL {
						if wKey := stmt.ColumnText(idx); wKey != "" {
							wtSet[wKey] = struct{}{}
						}
					}
				}
			}
			if stepErr := stmt.Err(); stepErr != nil {
				return stepErr
			}
			if err := stmt.Reset(); err != nil {
				return err
			}
		}
		return nil
	}

	if err := queryByCol("source_key", instSet); err != nil {
		return err
	}
	if err := queryByCol("source_instance_id", instSet); err != nil {
		return err
	}
	if err := queryByCol("session_id", sessSet); err != nil {
		return err
	}
	return queryByCol("source_key", sessSet)
}

func collectAdmissionWorkstreamScopes(conn *sqlite3.Conn, taskSet, repoSet, wtSet map[string]struct{}) error {
	if len(taskSet) == 0 {
		return nil
	}
	stmt, _, err := conn.Prepare(`SELECT repository_id, worktree_id FROM workstreams WHERE task_id = ?`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for taskID := range taskSet {
		stmt.BindText(1, taskID)
		for stmt.Step() {
			if stmt.ColumnType(0) != sqlite3.NULL {
				if rKey := stmt.ColumnText(0); rKey != "" {
					repoSet[rKey] = struct{}{}
				}
			}
			if stmt.ColumnType(1) != sqlite3.NULL {
				if wKey := stmt.ColumnText(1); wKey != "" {
					wtSet[wKey] = struct{}{}
				}
			}
		}
		if stepErr := stmt.Err(); stepErr != nil {
			return stepErr
		}
		if err := stmt.Reset(); err != nil {
			return err
		}
	}
	return nil
}

func collectAdmissionWorktreeRepos(conn *sqlite3.Conn, wtSet, repoSet map[string]struct{}) error {
	if len(wtSet) == 0 {
		return nil
	}
	stmt, _, err := conn.Prepare(`SELECT repository_id FROM worktrees WHERE worktree_id = ?`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for wtID := range wtSet {
		stmt.BindText(1, wtID)
		for stmt.Step() {
			if rKey := stmt.ColumnText(0); rKey != "" {
				repoSet[rKey] = struct{}{}
			}
		}
		if stepErr := stmt.Err(); stepErr != nil {
			return stepErr
		}
		if err := stmt.Reset(); err != nil {
			return err
		}
	}
	return nil
}

func classifyProviderCallErr(repoID model.RepositoryID, stage string, err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if errors.Is(err, llm.ErrDisabled) {
		return ErrBaseConflict
	}
	slog.Warn("deep dream provider call failed",
		"job_kind", Kind,
		"repo", repoID.String(),
		"stage", stage,
		"err", err,
	)
	if errors.Is(err, llm.ErrTimeout) {
		return ErrTimeout
	}
	if errors.Is(err, llm.ErrTransport) {
		return ErrTransport
	}
	// Non-transport/non-timeout errors (e.g. schema/non-2xx) skip this cluster without aborting the run.
	return nil
}
