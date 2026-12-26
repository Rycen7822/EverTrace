package synthesis

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/memory/llm"
	"evertrace/memory/pipeline/extract"
	"evertrace/memory/pipeline/textguard"
	"evertrace/storage/store"
)

func ExecuteJob(
	ctx context.Context,
	st *store.Store,
	client llm.SemanticClient,
	ledger llm.QuotaLedger,
	cfg config.Config,
	job store.Job,
	effectiveConfigHash [32]byte,
	nowUS int64,
	admitCheck AdmissionCheckFunc,
) (ExecuteOutcome, error) {
	return ExecuteJobWithEmbedder(ctx, st, client, nil, ledger, cfg, job, effectiveConfigHash, nowUS, admitCheck)
}

func ExecuteJobWithEmbedder(
	ctx context.Context,
	st *store.Store,
	client llm.SemanticClient,
	embClient llm.EmbeddingClient,
	ledger llm.QuotaLedger,
	cfg config.Config,
	job store.Job,
	effectiveConfigHash [32]byte,
	nowUS int64,
	admitCheck AdmissionCheckFunc,
) (ExecuteOutcome, error) {
	if st == nil || job.State != "leased" || job.Kind != JobKind || job.ConfigHash != effectiveConfigHash {
		return ExecuteOutcome{}, ErrInvalidInput
	}

	promptHash := llm.EpisodeSummaryPromptHash()

	state, err := loadSynthesisState(ctx, st, ledger, cfg, job, promptHash, nowUS)
	if err != nil {
		return ExecuteOutcome{}, err
	}

	if state.prepared == nil || len(state.prepared.Entries) == 0 || len(state.prepared.SelectedDirectRefs) == 0 {
		term, err := commitSimpleTerminalJob(ctx, st, job, state.episode, "failed", "failed", "unsupported")
		if err != nil {
			return ExecuteOutcome{}, err
		}
		return ExecuteOutcome{Job: term, TerminalReason: "unsupported"}, nil
	}

	if state.alreadySucceeded {
		term, err := commitSimpleTerminalJob(ctx, st, job, state.episode, "succeeded", "succeeded", "completed")
		if err != nil {
			return ExecuteOutcome{}, err
		}
		return ExecuteOutcome{Job: term, NoDelta: true, TerminalReason: "completed"}, nil
	}

	episode := state.episode
	prepared := state.prepared
	fingerprint := state.fingerprint

	allEpisodeRefs := make([]string, len(episode.SourceObservationRefs))
	for i, id := range episode.SourceObservationRefs {
		allEpisodeRefs[i] = id.String()
	}
	slices.Sort(allEpisodeRefs)
	allEpisodeRefs = slices.Compact(allEpisodeRefs)

	checkAdmission := makeEpisodeAdmissionChecker(st, episode.RevisionID.String(), allEpisodeRefs, admitCheck)

	if err := ctx.Err(); err != nil {
		return ExecuteOutcome{}, err
	}
	if err := checkAdmission(ctx); err != nil {
		return ExecuteOutcome{}, mapAdmissionErr(ctx, err)
	}

	if prepared.IsTrivialMicroEpisode() {
		return commitTrivialMicroEpisode(ctx, st, cfg, job, prepared, promptHash, fingerprint, nowUS)
	}

	if client == nil {
		return auditProviderErrorDirect(ctx, st, cfg, job, episode, prepared.SelectedDirectRefs,
			promptHash, fingerprint, model.DerivationProviderUnavailable, llm.Usage{}, nowUS)
	}

	touchedArtifacts := ExtractTouchedArtifacts(prepared.Entries, prepared.Episode)
	_ = CompactLowSignalToolEntries(prepared.Entries)
	truncatedRefs := ApplyRoleAwareTrim(prepared.Entries, 1.0)

	started := time.Now()

	maxPreCalls := 0
	if cfg.Llm.DailyCallBudget > state.dailyUsage.Calls+1 {
		rem := cfg.Llm.DailyCallBudget - (state.dailyUsage.Calls + 1)
		maxPreCalls = int(min(uint64(rem), uint64(PreCompressMaxParallel)))
	}
	preUsage, preCompressed := SelectivePreCompressTools(ctx, prepared.Entries, client, maxPreCalls, checkAdmission)
	if err := ctx.Err(); err != nil {
		return ExecuteOutcome{}, err
	}

	trajectory, serializedLen, scaleTrimmed := BuildAndScaleTrajectory(
		prepared.Episode,
		prepared.Entries,
		state.repositoryName,
		state.priorContext,
		touchedArtifacts,
	)

	estimatedInput := uint64((serializedLen + 3) / 4)
	quotaBlocked := cfg.Llm.EpisodeEnrichment == config.EpisodeEnrichmentOff ||
		state.episodeSuccesses >= int(cfg.Llm.MaxEpisodeEnrichments) ||
		!llm.QuotaHasPreCallCapacity(cfg.Llm, state.dailyUsage, codec.SatAddU64(estimatedInput, preUsage.InputTokens))
	if quotaBlocked {
		return auditProviderErrorDirect(ctx, st, cfg, job, episode, prepared.SelectedDirectRefs,
			promptHash, fingerprint, model.DerivationBudgetExhausted, preUsage, nowUS)
	}

	summaryOut, mainUsage, llmErr := client.DeriveEpisodeSummary(ctx, trajectory, checkAdmission)
	elapsedUS := uint64(max(time.Since(started)/time.Microsecond, 1))

	if err := ctx.Err(); err != nil {
		return ExecuteOutcome{}, err
	}
	if errors.Is(llmErr, context.Canceled) || errors.Is(llmErr, context.DeadlineExceeded) {
		return ExecuteOutcome{}, llmErr
	}
	if err := checkAdmission(ctx); err != nil {
		return ExecuteOutcome{}, mapAdmissionErr(ctx, err)
	}

	if llmErr != nil {
		if errors.Is(llmErr, ErrNotAdmitted) {
			return ExecuteOutcome{}, ErrBaseConflict
		}
		status, mainCall := classifyProviderError(llmErr)
		failUsage := llm.Usage{
			InputTokens:  codec.SatAddU64(preUsage.InputTokens, mainUsage.InputTokens),
			OutputTokens: codec.SatAddU64(preUsage.OutputTokens, mainUsage.OutputTokens),
			Calls:        textguard.SatAddU32(preUsage.Calls, mainCall),
			WallTimeUS:   elapsedUS,
		}
		return auditProviderErrorDirect(ctx, st, cfg, job, episode, prepared.SelectedDirectRefs,
			promptHash, fingerprint, status, failUsage, nowUS)
	}

	totalUsage := combineSynthesisUsage(preUsage, mainUsage, elapsedUS)
	if !llm.QuotaAllowsAdditional(cfg.Llm, state.dailyUsage, totalUsage) {
		return auditProviderErrorDirect(ctx, st, cfg, job, episode, prepared.SelectedDirectRefs,
			promptHash, fingerprint, model.DerivationBudgetExhausted, totalUsage, nowUS)
	}

	inputOmission := buildInputBudgetOmission(truncatedRefs, preCompressed, scaleTrimmed)

	app := MaterializeEpisodeSummary(
		summaryOut, episode, prepared.Entries, prepared.SelectedDirectRefs,
		prepared.UserMessageCount, prepared.ToolCallRounds, nowUS, inputOmission,
	)
	digest := buildDigest(episode, state.trigger, prepared.SelectedDirectRefs, app,
		model.DigestStatusLLMEnriched, cfg.Llm.Model, promptHash,
		job.AlgorithmRevision, job.ConfigHash, fingerprint, nowUS)
	if err := digest.Validate(); err != nil {
		slog.Warn("materialized episode digest failed domain validation",
			"episode_id", episode.EpisodeID.String(), "error", err)
		return auditProviderErrorDirect(ctx, st, cfg, job, episode, prepared.SelectedDirectRefs,
			promptHash, fingerprint, model.DerivationSchemaRejected, totalUsage, nowUS)
	}

	var reconcilePlan extract.SingleHopPlan
	if extract.DigestEligibleForAtomReconcile(digest, episode) {
		maxOut := llm.BudgetMaxOutputTokens(job.BudgetJSON, extract.MaxOutputTokens)
		var recAdmit extract.RefsAdmissionFunc
		if admitCheck != nil {
			recAdmit = extract.RefsAdmissionFunc(admitCheck)
		}
		var recErr error
		reconcilePlan, recErr = extract.PrepareSingleHopReconcile(
			ctx, st, client, embClient, cfg.Embedding, episode, digest,
			state.repositoryName, maxOut, nowUS, recAdmit,
		)
		if recErr != nil {
			if errors.Is(recErr, context.Canceled) || errors.Is(recErr, context.DeadlineExceeded) {
				return ExecuteOutcome{}, recErr
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ExecuteOutcome{}, ctxErr
			}
			if errors.Is(recErr, extract.ErrBaseConflict) {
				return ExecuteOutcome{}, ErrBaseConflict
			}
			return auditProviderErrorDirect(ctx, st, cfg, job, episode, prepared.SelectedDirectRefs,
				promptHash, fingerprint, model.DerivationProviderFailed, totalUsage, nowUS)
		}
		if !reconcilePlan.Usage.IsZero() {
			totalUsage = llm.AddUsage(totalUsage, reconcilePlan.Usage)
			if totalUsage.Calls > model.MaxDerivationCalls {
				totalUsage.Calls = model.MaxDerivationCalls
			}
		}
	}

	return commitSynthesisResult(
		ctx, st, cfg, job, state, promptHash, digest, reconcilePlan, totalUsage, preCompressed, scaleTrimmed, nowUS,
	)
}

type synthesisLoadState struct {
	episode          model.WorkEpisode
	trigger          model.SemanticDigestTrigger
	prepared         *PreparedEpisode
	repositoryName   *string
	priorContext     *llm.EpisodePriorContext
	dailyUsage       llm.Usage
	episodeSuccesses int
	fingerprint      [32]byte
	alreadySucceeded bool
}

func loadSynthesisState(
	ctx context.Context,
	st *store.Store,
	ledger llm.QuotaLedger,
	cfg config.Config,
	job store.Job,
	promptHash [32]byte,
	nowUS int64,
) (*synthesisLoadState, error) {
	state := &synthesisLoadState{}
	var staleEpisode bool

	err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		ep, found, isCurrent, err := loadEpisodeByRevision(rx.Conn(), job.TargetRevision)
		if err != nil {
			return err
		}
		if !found || !isCurrent {
			staleEpisode = true
			return nil
		}
		trig, ok := SynthesisTrigger(ep)
		if !ok {
			return ErrInvalidInput
		}
		if job.TargetWatermark != int64(ep.SourceWatermark) || job.TargetGeneration != int64(ep.RevisionGeneration) {
			staleEpisode = true
			return nil
		}
		blocked, err := episodeAccessBlockedInDB(rx, ep)
		if err != nil {
			return err
		}
		if blocked {
			staleEpisode = true
			return nil
		}
		state.episode = ep
		state.trigger = trig

		state.prepared, err = CollectEpisode(rx, ep, trig)
		if err != nil {
			return err
		}
		if len(state.prepared.Entries) == 0 || len(state.prepared.SelectedDirectRefs) == 0 {
			return nil
		}

		state.fingerprint, err = model.JobFingerprint(
			ep.EpisodeID, ep.RevisionID, ep.SemanticWatermark, ep.SourceWatermark,
			state.prepared.SelectedDirectRefs, cfg.Llm.Model, promptHash,
			SingleHopSchemaVersion, job.AlgorithmRevision, job.ConfigHash,
		)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}

		state.alreadySucceeded, err = hasSucceededRunOrDigest(rx.Conn(), ep.EpisodeID.String(), ep.SourceWatermark, state.fingerprint)
		if err != nil {
			return err
		}
		if state.alreadySucceeded || state.prepared.IsTrivialMicroEpisode() {
			return nil
		}

		if ep.RepositoryInstanceID != nil {
			state.repositoryName = store.RepositoryDisplayName(rx, ep.RepositoryInstanceID.String())
		}
		state.priorContext = CollectPriorContext(rx, ep)

		persisted, _, err := rx.ReadDailyLLMUsage(ctx, nowUS, job.JobID)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrStore, err)
		}
		state.dailyUsage = persisted
		if ledger != nil {
			state.dailyUsage = llm.AddUsage(state.dailyUsage, ledger.InteractiveUsage(nowUS))
		}
		state.episodeSuccesses, err = countEpisodeSucceededRuns(rx.Conn(), ep.EpisodeID.String())
		return err
	})
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, err
	}
	if staleEpisode {
		return nil, ErrBaseConflict
	}
	return state, nil
}

func commitSimpleTerminalJob(
	ctx context.Context,
	st *store.Store,
	job store.Job,
	episode model.WorkEpisode,
	state, outcome, reason string,
) (store.Job, error) {
	ref := job.TargetRevision
	term := store.MakeTerminalJob(job, state, outcome, reason, &ref, nil)
	var leaseLost bool
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		ok, err := tx.JobLeaseMatches(job)
		if err != nil {
			return err
		}
		if !ok {
			leaseLost = true
			return nil
		}
		blocked, err := episodeAccessBlockedInDB(tx, episode)
		if err != nil {
			return err
		}
		if blocked {
			leaseLost = true
			return nil
		}
		term.UpdatedSeq = tx.Seq()
		return tx.UpsertJob(term)
	}); err != nil {
		return store.Job{}, err
	}
	if leaseLost {
		return store.Job{}, ErrBaseConflict
	}
	return term, nil
}

func makeEpisodeAdmissionChecker(
	st *store.Store,
	revID string,
	allEpisodeRefs []string,
	admitCheck AdmissionCheckFunc,
) func(context.Context) error {
	return func(admitCtx context.Context) error {
		if err := admitCtx.Err(); err != nil {
			return err
		}
		var denied bool
		err := st.WithReadTx(admitCtx, func(rx *store.ReadTx) error {
			liveEp, found, isCurrent, err := loadEpisodeByRevision(rx.Conn(), revID)
			if err != nil {
				return err
			}
			if !found || !isCurrent {
				denied = true
				return nil
			}
			b, err := episodeAccessBlockedInDB(rx, liveEp)
			if err != nil || b {
				denied = b
				return err
			}
			return nil
		})
		if err != nil {
			return err
		}
		if denied {
			return ErrNotAdmitted
		}
		if admitCheck != nil {
			for i := 0; i < len(allEpisodeRefs); i += AdmissionChunkSize {
				if err := admitCtx.Err(); err != nil {
					return err
				}
				end := min(i+AdmissionChunkSize, len(allEpisodeRefs))
				if err := admitCheck(admitCtx, allEpisodeRefs[i:end]); err != nil {
					if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
						return err
					}
					return ErrNotAdmitted
				}
			}
		}
		return nil
	}
}

func mapAdmissionErr(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return ErrBaseConflict
}

func combineSynthesisUsage(preUsage, mainUsage llm.Usage, elapsedUS uint64) llm.Usage {
	totalCalls := textguard.SatAddU32(preUsage.Calls, max(mainUsage.Calls, 1))
	if totalCalls > model.MaxDerivationCalls {
		totalCalls = model.MaxDerivationCalls
	}
	totalWallUS := codec.SatAddU64(preUsage.WallTimeUS, mainUsage.WallTimeUS)
	if totalWallUS == 0 {
		totalWallUS = elapsedUS
	}
	return llm.Usage{
		InputTokens:  codec.SatAddU64(preUsage.InputTokens, mainUsage.InputTokens),
		OutputTokens: codec.SatAddU64(preUsage.OutputTokens, mainUsage.OutputTokens),
		Calls:        totalCalls,
		WallTimeUS:   totalWallUS,
	}
}

func buildInputBudgetOmission(truncatedRefs []string, preCompressed, scaleTrimmed bool) *model.SemanticOmission {
	if len(truncatedRefs) == 0 && !preCompressed && !scaleTrimmed {
		return nil
	}
	var reason string
	switch {
	case preCompressed && (len(truncatedRefs) > 0 || scaleTrimmed):
		reason = "Large tool-call outputs were pre-compressed and oversized fields were head+tail trimmed within the provider budget."
	case preCompressed:
		reason = "Large tool-call outputs were selectively pre-compressed within the provider budget."
	default:
		reason = "Oversized protected fields were head+tail trimmed within the provider budget."
	}
	return &model.SemanticOmission{
		Category:   "episode_input_budget",
		Reason:     reason,
		DirectRefs: codec.NonNilSlice[string]{},
	}
}

func commitSynthesisResult(
	ctx context.Context,
	st *store.Store,
	cfg config.Config,
	job store.Job,
	state *synthesisLoadState,
	promptHash [32]byte,
	digest model.SemanticDigest,
	reconcilePlan extract.SingleHopPlan,
	totalUsage llm.Usage,
	preCompressed, scaleTrimmed bool,
	nowUS int64,
) (ExecuteOutcome, error) {
	var (
		committedDigest    model.SemanticDigest
		committedRun       model.SemanticDerivationRun
		committedSuccessor model.WorkEpisode
		terminalJob        store.Job
		reconcileRes       extract.ReconcilePlanResult
		conflictOnCommit   bool
	)

	err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		leaseOK, err := tx.JobLeaseMatches(job)
		if err != nil {
			return err
		}
		if !leaseOK {
			conflictOnCommit = true
			return nil
		}
		liveEp, found, isCurrent, err := loadEpisodeByRevision(tx.Conn(), state.episode.RevisionID.String())
		if err != nil {
			return err
		}
		if !found || !isCurrent {
			conflictOnCommit = true
			return nil
		}
		blocked, err := episodeAccessBlockedInDB(tx, liveEp)
		if err != nil {
			return err
		}
		if blocked {
			conflictOnCommit = true
			return nil
		}

		run, err := buildDerivationRun(liveEp, state.prepared.SelectedDirectRefs, model.DerivationSucceeded, totalUsage,
			cfg.Llm.Model, promptHash, job.AlgorithmRevision, job.ConfigHash, state.fingerprint, nowUS)
		if err != nil {
			return err
		}

		successor, err := BuildEpisodeSuccessor(liveEp, digest.SemanticDigestID, digest.Application)
		if err != nil {
			return err
		}

		if err := persistDigestTx(tx, digest, nowUS); err != nil {
			return err
		}
		if err := persistDerivationRunTx(tx, run); err != nil {
			return err
		}
		if err := persistEpisodeSuccessorTx(tx, liveEp, successor, digest, nowUS); err != nil {
			return err
		}
		if len(reconcilePlan.Drafts) > 0 {
			reconcileRes, err = extract.ApplySingleHopReconcileTx(tx, digest.SemanticDigestID, reconcilePlan, nowUS)
			if err != nil {
				return err
			}
		}

		digRef := digest.SemanticDigestID.String()
		terminalJob = store.MakeTerminalJob(job, "succeeded", "succeeded", "completed", &digRef, nil)
		terminalJob.UpdatedSeq = tx.Seq()
		if err := tx.UpsertJob(terminalJob); err != nil {
			return err
		}

		committedDigest = digest
		committedRun = run
		committedSuccessor = successor
		return nil
	})
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ExecuteOutcome{}, ctxErr
		}
		return ExecuteOutcome{}, err
	}
	if conflictOnCommit {
		return ExecuteOutcome{}, ErrBaseConflict
	}

	return ExecuteOutcome{
		Digest:                &committedDigest,
		Run:                   &committedRun,
		Successor:             &committedSuccessor,
		Job:                   terminalJob,
		TotalUsage:            totalUsage,
		CreatedProposals:      reconcileRes.AppliedCount,
		CorroboratedAtoms:     reconcileRes.CorroboratedAtoms,
		CorroboratedProposals: reconcileRes.CorroboratedProposals,
		PreCompressed:         preCompressed,
		ScaleTrimmed:          scaleTrimmed,
		TerminalReason:        "completed",
	}, nil
}

func commitTrivialMicroEpisode(
	ctx context.Context,
	st *store.Store,
	cfg config.Config,
	job store.Job,
	prepared *PreparedEpisode,
	promptHash [32]byte,
	fingerprint [32]byte,
	nowUS int64,
) (ExecuteOutcome, error) {
	summaryText := strings.TrimSpace(prepared.Episode.PhaseContract.LocalGoal)
	if summaryText == "" && len(prepared.Entries) > 0 {
		summaryText = SanitizeMultiline(prepared.Entries[0].Text, MaxDeltaValueBytes)
	}
	if summaryText == "" {
		summaryText = "简短记录"
	}
	falseVal := false
	app := model.SemanticDigestApplication{
		ProgressDelta: codec.NonNilSlice[model.SemanticStructuredDelta]{
			{
				Label:      "简短记录",
				Value:      summaryText,
				DirectRefs: codec.NonNilSlice[string]{},
			},
		},
		DecisionDelta:     codec.NonNilSlice[model.SemanticStructuredDelta]{},
		FailedRoutes:      codec.NonNilSlice[model.SemanticStructuredDelta]{},
		ResolvedItems:     codec.NonNilSlice[model.SemanticStructuredDelta]{},
		OpenLoops:         codec.NonNilSlice[model.SemanticStructuredDelta]{},
		OutcomeDelta:      codec.NonNilSlice[model.SemanticStructuredDelta]{},
		Omissions:         codec.NonNilSlice[model.SemanticOmission]{},
		Candidates:        codec.NonNilSlice[model.SemanticCandidate]{},
		Completeness:      model.CompletenessComplete,
		HasExploration:    &falseVal,
		HasUserCorrection: &falseVal,
	}

	digest := buildDigest(prepared.Episode, prepared.Trigger, prepared.SelectedDirectRefs, app,
		model.DigestStatusDeterministicOnly, cfg.Llm.Model, promptHash, job.AlgorithmRevision, job.ConfigHash, fingerprint, nowUS)
	if err := digest.Validate(); err != nil {
		return ExecuteOutcome{}, fmt.Errorf("%w: micro digest validation: %v", ErrInvalidInput, err)
	}
	successor, err := BuildEpisodeSuccessor(prepared.Episode, digest.SemanticDigestID, digest.Application)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ExecuteOutcome{}, ctxErr
		}
		return ExecuteOutcome{}, err
	}

	digRef := digest.SemanticDigestID.String()
	termJob := store.MakeTerminalJob(job, "succeeded", "succeeded", "completed", &digRef, nil)

	var conflictOnCommit bool
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		leaseOK, err := tx.JobLeaseMatches(job)
		if err != nil {
			return err
		}
		if !leaseOK {
			conflictOnCommit = true
			return nil
		}
		liveEp, found, isCurrent, err := loadEpisodeByRevision(tx.Conn(), prepared.Episode.RevisionID.String())
		if err != nil {
			return err
		}
		if !found || !isCurrent {
			conflictOnCommit = true
			return nil
		}
		blocked, err := episodeAccessBlockedInDB(tx, liveEp)
		if err != nil {
			return err
		}
		if blocked {
			conflictOnCommit = true
			return nil
		}
		if err := persistDigestTx(tx, digest, nowUS); err != nil {
			return err
		}
		if err := persistEpisodeSuccessorTx(tx, prepared.Episode, successor, digest, nowUS); err != nil {
			return err
		}
		termJob.UpdatedSeq = tx.Seq()
		return tx.UpsertJob(termJob)
	}); err != nil {
		return ExecuteOutcome{}, err
	}
	if conflictOnCommit {
		return ExecuteOutcome{}, ErrBaseConflict
	}

	return ExecuteOutcome{
		Digest:             &digest,
		Successor:          &successor,
		Job:                termJob,
		TotalUsage:         llm.Usage{},
		DeterministicMicro: true,
		TerminalReason:     "completed",
	}, nil
}

func auditProviderErrorDirect(
	ctx context.Context,
	st *store.Store,
	cfg config.Config,
	job store.Job,
	ep model.WorkEpisode,
	selectedDirectRefs []string,
	promptHash [32]byte,
	fingerprint [32]byte,
	status model.DerivationRunStatus,
	usage llm.Usage,
	nowUS int64,
) (ExecuteOutcome, error) {
	run, err := buildDerivationRun(ep, selectedDirectRefs, status, usage,
		cfg.Llm.Model, promptHash, job.AlgorithmRevision, job.ConfigHash, fingerprint, nowUS)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ExecuteOutcome{}, ctxErr
		}
		return ExecuteOutcome{}, err
	}
	var reason string
	switch status {
	case model.DerivationBudgetExhausted:
		reason = "budget_exhausted"
	case model.DerivationProviderUnavailable, model.DerivationProviderFailed:
		reason = "source_unavailable"
	case model.DerivationPlannerNotAdmitted, model.DerivationSchemaRejected:
		reason = "unsupported"
	default:
		reason = "integrity_failure"
	}
	backoff := RetryNotBeforeUS(status, run.CreatedAtUS, run.QuotaUsage.WallTimeUS, uint32(max(job.Attempt, 1)))
	runRef := run.DerivationRunID.String()
	termJob := store.MakeTerminalJob(job, "failed", "failed", reason, &runRef, backoff)

	var leaseLost bool
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		leaseOK, err := tx.JobLeaseMatches(job)
		if err != nil {
			return err
		}
		if !leaseOK {
			leaseLost = true
			return nil
		}
		blocked, err := episodeAccessBlockedInDB(tx, ep)
		if err != nil {
			return err
		}
		if blocked {
			leaseLost = true
			return nil
		}
		if err := persistDerivationRunTx(tx, run); err != nil {
			return err
		}
		termJob.UpdatedSeq = tx.Seq()
		return tx.UpsertJob(termJob)
	}); err != nil {
		return ExecuteOutcome{}, err
	}
	if leaseLost {
		return ExecuteOutcome{}, ErrBaseConflict
	}

	return ExecuteOutcome{
		Run:            &run,
		Job:            termJob,
		TotalUsage:     usage,
		TerminalReason: reason,
	}, nil
}

func classifyProviderError(err error) (model.DerivationRunStatus, uint32) {
	switch {
	case errors.Is(err, llm.ErrSchema):
		return model.DerivationSchemaRejected, 1
	case errors.Is(err, llm.ErrBudgetExhausted):
		return model.DerivationBudgetExhausted, 0
	case errors.Is(err, llm.ErrDisabled), errors.Is(err, llm.ErrMissingSecret), errors.Is(err, llm.ErrTransport):
		return model.DerivationProviderUnavailable, 0
	case errors.Is(err, llm.ErrTimeout), errors.Is(err, llm.ErrNonSuccess), errors.Is(err, llm.ErrResponseOversize):
		return model.DerivationProviderFailed, 1
	case errors.Is(err, llm.ErrRequestOversize):
		return model.DerivationPlannerNotAdmitted, 0
	default:
		return model.DerivationProviderFailed, 1
	}
}

func buildDigest(
	ep model.WorkEpisode,
	trigger model.SemanticDigestTrigger,
	selectedDirectRefs []string,
	app model.SemanticDigestApplication,
	status model.SemanticDigestStatus,
	modelID string,
	promptHash [32]byte,
	algorithmRevision string,
	effectiveConfigHash [32]byte,
	fingerprint [32]byte,
	occurredAtUS int64,
) model.SemanticDigest {
	epID := ep.EpisodeID
	epRevID := ep.RevisionID
	taskID := ep.TaskID
	srcWM := ep.SourceWatermark
	confWM := ep.ConfirmationWatermark
	refs := make(codec.NonNilSlice[string], len(selectedDirectRefs))
	copy(refs, selectedDirectRefs)

	return model.SemanticDigest{
		SemanticDigestID:             model.NewSemanticDigestID(),
		EpisodeID:                    &epID,
		EpisodeRevisionID:            &epRevID,
		TaskID:                       &taskID,
		RepositoryID:                 ep.RepositoryInstanceID,
		WorktreeID:                   ep.WorktreeInstanceID,
		FromWatermark:                ep.SemanticWatermark,
		ToWatermark:                  ep.SourceWatermark,
		EpisodeSourceWatermark:       &srcWM,
		EpisodeConfirmationWatermark: &confWM,
		Trigger:                      trigger,
		SelectedDirectRefs:           refs,
		Application:                  app,
		ModelID:                      modelID,
		PromptHash:                   promptHash,
		SchemaVersion:                SingleHopSchemaVersion,
		AlgorithmRevision:            algorithmRevision,
		EffectiveConfigHash:          effectiveConfigHash,
		JobFingerprint:               fingerprint,
		Status:                       status,
		CreatedAtUS:                  occurredAtUS,
	}
}

func buildDerivationRun(
	ep model.WorkEpisode,
	selectedDirectRefs []string,
	status model.DerivationRunStatus,
	usage llm.Usage,
	modelID string,
	promptHash [32]byte,
	algorithmRevision string,
	effectiveConfigHash [32]byte,
	fingerprint [32]byte,
	occurredAtUS int64,
) (model.SemanticDerivationRun, error) {
	epID := ep.EpisodeID
	epRevID := ep.RevisionID
	refs := make(codec.NonNilSlice[string], len(selectedDirectRefs))
	copy(refs, selectedDirectRefs)

	run := model.SemanticDerivationRun{
		DerivationRunID:     model.NewSemanticDerivationRunID(),
		EpisodeID:           &epID,
		EpisodeRevisionID:   &epRevID,
		FromWatermark:       ep.SemanticWatermark,
		ToWatermark:         ep.SourceWatermark,
		SelectedDirectRefs:  refs,
		JobFingerprint:      fingerprint,
		Status:              status,
		QuotaUsage:          usage,
		ModelID:             modelID,
		PromptHash:          promptHash,
		SchemaVersion:       SingleHopSchemaVersion,
		AlgorithmRevision:   algorithmRevision,
		EffectiveConfigHash: effectiveConfigHash,
		CreatedAtUS:         occurredAtUS,
	}
	if err := run.Validate(); err != nil {
		return model.SemanticDerivationRun{}, fmt.Errorf("%w: derivation run invalid: %v", ErrInvalidInput, err)
	}
	return run, nil
}
