package synthesis

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/ncruces/go-sqlite3"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/segment"
	"evertrace/internal/sqliteutil"
	"evertrace/internal/store"
)

// SynthesisTrigger determines whether ep is eligible for semantic synthesis and
// returns its trigger kind (EpisodeFinalization for Closed, BudgetBackstop for Open).
func SynthesisTrigger(ep model.WorkEpisode) (model.SemanticDigestTrigger, bool) {
	if ep.PendingSemanticDelta == nil {
		return "", false
	}
	if ep.LifecycleStatus == model.EpisodeClosed {
		valuable := ep.PendingDeltaStats.HighValueSignalCount != 0 ||
			len(ep.FailureRefs) > 0 ||
			len(ep.CompletedOutcomeRefs) > 0 ||
			len(ep.SelectedOutcomeRefs) > 0 ||
			len(ep.VerificationRefs) > 0 ||
			len(ep.OpenLoops) > 0 ||
			len(ep.SourceObservationRefs) > 0
		if valuable {
			return model.DigestTriggerEpisodeFinal, true
		}
		return "", false
	}
	if ep.LifecycleStatus == model.EpisodeOpen &&
		(ep.PendingDeltaStats.SelectedTokenCount >= 1024 || ep.PendingDeltaStats.MeaningfulBurstCount >= 4) {
		return model.DigestTriggerBudgetBackstop, true
	}
	return "", false
}

// SynthesisBudget builds the durable job budget for semantic_synthesis_v1.
func SynthesisBudget(llmCfg config.LlmConfig, maxWallTime time.Duration) (llm.JobBudget, error) {
	budget, err := llm.BuildLLMJobBudget(
		llmCfg, maxWallTime, 256, 512*1024,
		SynthesisJobMaxInputTokens, SynthesisJobMaxOutputTokens, 1,
	)
	if err != nil {
		return llm.JobBudget{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return budget, nil
}

// RetryNotBeforeUS computes retry backoff for a failed synthesis derivation run:
//   - BudgetExhausted -> next UTC midnight
//   - ProviderUnavailable / ProviderFailed -> createdAt + wallTime + 5s * 2^min(max(attempt/2-1, 0), 4)
func RetryNotBeforeUS(status model.DerivationRunStatus, createdAtUS int64, wallTimeUS uint64, attempt uint32) *int64 {
	switch status {
	case model.DerivationBudgetExhausted:
		next := llm.NextUTCMidnightUS(createdAtUS)
		return &next
	case model.DerivationProviderUnavailable, model.DerivationProviderFailed:
		half := attempt / 2
		var shift uint32
		if half > 1 {
			shift = min(half-1, 4)
		}
		delay := int64(5_000_000) << shift
		wallI64 := int64(min(wallTimeUS, uint64(math.MaxInt64)))
		t := satAddI64(satAddI64(createdAtUS, wallI64), delay)
		return &t
	default:
		return nil
	}
}

// CollectEpisode loads unsuppressed source_records for ep.SourceObservationRefs,
// extracts wrapper-stripped synthesis entries, sorts multi-stream chronologically,
// deduplicates Codex adjacent mirror copies preferring canonical ObservationRole::Message,
// and computes bounded direct_refs and micro-episode metrics.
func CollectEpisode(
	r store.Reader,
	cas segment.CASReader,
	ep model.WorkEpisode,
	trigger model.SemanticDigestTrigger,
) (*PreparedEpisode, error) {
	if len(ep.SourceObservationRefs) == 0 {
		return &PreparedEpisode{
			Episode:            ep,
			Trigger:            trigger,
			Entries:            []TrajectoryEntry{},
			SelectedDirectRefs: []string{},
		}, nil
	}

	obsIDs := make([]string, len(ep.SourceObservationRefs))
	for i, id := range ep.SourceObservationRefs {
		obsIDs[i] = id.String()
	}
	lister, ok := r.(interface {
		ListSourceRecordsByObsIDs([]string) ([]store.SourceRecord, error)
	})
	if !ok {
		return nil, fmt.Errorf("%w: reader does not support ListSourceRecordsByObsIDs", ErrStore)
	}
	records, err := lister.ListSourceRecordsByObsIDs(obsIDs)
	if err != nil {
		return nil, fmt.Errorf("%w: load episode source_records: %v", ErrStore, err)
	}
	suppressed, err := segment.SuppressedObservationSet(r.Conn(), records)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrStore, err)
	}

	type rawEntry struct {
		sourceInstanceID      string
		sourceRevision        string
		sourceSequence        int64
		eventTimeUS           int64
		journalSeq            int64
		obsID                 model.SourceObservationID
		reference             string
		role                  segment.SynthesisRole
		isOtherRole           bool
		hasObjectiveGrounding bool
		text                  string
	}

	rawEntries := make([]rawEntry, 0, len(records))
	for _, rec := range records {
		if rec.HasUnsupportedClass {
			continue
		}
		if _, isSup := suppressed[rec.SourceObservationID]; isSup {
			continue
		}
		role, text, ok := segment.ExtractSynthesisEntry(rec, cas)
		if !ok || strings.TrimSpace(text) == "" {
			continue
		}
		obsID, err := model.ParseSourceObservationID(rec.SourceObservationID)
		if err != nil {
			continue
		}
		ts := rec.EventTimeUS
		if ts <= 0 {
			ts = rec.RecordedAtUS
		}
		srcRole := segment.RecordSourceRole(rec)
		trust := segment.RecordContentTrust(rec)
		obsIsObjective := (srcRole == model.SourceRoleTool || srcRole == model.SourceRoleHost) &&
			trust == model.ContentTrustObserved

		rawEntries = append(rawEntries, rawEntry{
			sourceInstanceID:      rec.SourceInstanceID,
			sourceRevision:        rec.SourceRevision,
			sourceSequence:        rec.SourceSequence,
			eventTimeUS:           ts,
			journalSeq:            rec.UpdatedSeq,
			obsID:                 obsID,
			reference:             rec.SourceObservationID,
			role:                  role,
			isOtherRole:           model.ObservationRole(rec.ObservationRole) == model.ObservationRoleOther,
			hasObjectiveGrounding: role == segment.RoleToolResult || obsIsObjective,
			text:                  text,
		})
	}

	segment.SortSourceChronological(rawEntries, func(e *rawEntry) segment.SourceOrderKey {
		return segment.SourceOrderKey{
			SourceInstanceID: e.sourceInstanceID,
			SourceRevision:   e.sourceRevision,
			SourceSequence:   e.sourceSequence,
			EventTimeUS:      e.eventTimeUS,
			JournalSeq:       e.journalSeq,
			ObsID:            e.obsID,
		}
	})

	// Deduplicate adjacent Codex mirror copies (ObservationRole::Other vs Message),
	// preferring canonical ObservationRole::Message obs: reference (1-to-1 pair).
	entries := make([]TrajectoryEntry, 0, len(rawEntries))
	paired := make([]bool, 0, len(rawEntries))
	for _, raw := range rawEntries {
		if n := len(entries); n > 0 {
			prev := &entries[n-1]
			if !paired[n-1] && prev.Role.IsMessage() && raw.role.IsMessage() &&
				prev.IsOtherRole != raw.isOtherRole && prev.Text == raw.text {
				if prev.IsOtherRole && !raw.isOtherRole {
					*prev = TrajectoryEntry{
						Reference:             raw.reference,
						Role:                  raw.role,
						EventTimeUS:           raw.eventTimeUS,
						Text:                  raw.text,
						IsOtherRole:           raw.isOtherRole,
						HasObjectiveGrounding: prev.HasObjectiveGrounding || raw.hasObjectiveGrounding,
					}
				}
				paired[n-1] = true
				continue
			}
		}
		entries = append(entries, TrajectoryEntry{
			Reference:             raw.reference,
			Role:                  raw.role,
			EventTimeUS:           raw.eventTimeUS,
			Text:                  raw.text,
			IsOtherRole:           raw.isOtherRole,
			HasObjectiveGrounding: raw.hasObjectiveGrounding,
		})
		paired = append(paired, false)
	}

	selectedDirectRefs := SelectBoundedDirectRefs(entries, nil, MaxSelectedDirectRefs)
	userMsgCount := 0
	msgCount := 0
	toolCallRounds := 0
	totalBytes := 0
	for i := range entries {
		if entries[i].Role == segment.RoleUser {
			userMsgCount++
		}
		if entries[i].Role.IsMessage() {
			msgCount++
		}
		if entries[i].Role == segment.RoleToolCall {
			toolCallRounds++
		}
		totalBytes += len(entries[i].Text)
	}

	return &PreparedEpisode{
		Episode:            ep,
		Trigger:            trigger,
		Entries:            entries,
		SelectedDirectRefs: selectedDirectRefs,
		UserMessageCount:   userMsgCount,
		MessageCount:       msgCount,
		ToolCallRounds:     toolCallRounds,
		TotalTextBytes:     totalBytes,
	}, nil
}

// PlanJobs selects up to limit pending WorkEpisodes for semantic_synthesis_v1,
// prioritized by Closed > Open, high_signal, source_watermark DESC, revision_id ASC.
func PlanJobs(
	ctx context.Context,
	st *store.Store,
	cfg config.Config,
	effectiveConfigHash [32]byte,
	maxWallTime time.Duration,
	nowUS int64,
	limit int,
) ([]store.Job, error) {
	if limit <= 0 || limit > 32 {
		return nil, ErrInvalidInput
	}
	budget, err := SynthesisBudget(cfg.Llm, maxWallTime)
	if err != nil {
		return nil, err
	}
	budgetBytes, err := codec.MarshalCanonical(budget)
	if err != nil {
		return nil, err
	}

	type coveredKey struct {
		idem string
		gen  int64
	}
	var episodes []model.WorkEpisode
	covered := make(map[coveredKey]struct{})

	err = st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		// Load existing covered synthesis jobs for this config hash.
		if err := sqliteutil.ForEach(rx.Conn(), `
			SELECT idempotency_key, target_generation, config_hash
			FROM jobs
			WHERE kind = ?
		`, func(stmt *sqlite3.Stmt) error {
			cfgBlob := stmt.ColumnRawBlob(2)
			if len(cfgBlob) == 32 && slices.Equal(cfgBlob, effectiveConfigHash[:]) {
				covered[coveredKey{
					idem: stmt.ColumnText(0),
					gen:  stmt.ColumnInt64(1),
				}] = struct{}{}
			}
			return nil
		}, JobKind); err != nil {
			return fmt.Errorf("%w: query synthesis jobs: %v", ErrStore, err)
		}

		// Load current episodes with pending semantic delta (semantic_watermark < source_watermark),
		// excluding purged, disabled, or trust-revoked repositories (full controlling-repo +
		// suppression closure verified below).
		var candidates []model.WorkEpisode
		if err := sqliteutil.ForEach(rx.Conn(), `
			SELECT e.payload_json
			FROM work_episodes e
			WHERE e.is_current = 1
			  AND e.semantic_watermark < e.source_watermark
			  AND (e.repository_id IS NULL OR (
			      NOT EXISTS (
			          SELECT 1 FROM scope_purges sp WHERE sp.repository_id = e.repository_id
			      )
			      AND NOT EXISTS (
			          SELECT 1 FROM repositories r
			          WHERE r.repository_id = e.repository_id
			            AND (r.user_disabled = 1 OR r.trust_revoked = 1)
			      )
			  ))
		`, func(stmt *sqlite3.Stmt) error {
			var ep model.WorkEpisode
			if json.Unmarshal([]byte(stmt.ColumnText(0)), &ep) != nil {
				return nil
			}
			if _, ok := SynthesisTrigger(ep); !ok {
				return nil
			}
			idem := synthesisIdempotencyKey(ep)
			if _, seen := covered[coveredKey{idem: idem, gen: int64(ep.RevisionGeneration)}]; seen {
				return nil
			}
			candidates = append(candidates, ep)
			return nil
		}); err != nil {
			return fmt.Errorf("%w: query pending episodes: %v", ErrStore, err)
		}
		for _, ep := range candidates {
			blocked, err := episodeAccessBlockedInDB(rx, ep)
			if err != nil {
				return err
			}
			if blocked {
				continue
			}
			episodes = append(episodes, ep)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	slices.SortFunc(episodes, func(a, b model.WorkEpisode) int {
		aClosed := a.LifecycleStatus == model.EpisodeClosed
		bClosed := b.LifecycleStatus == model.EpisodeClosed
		if aClosed != bClosed {
			if aClosed {
				return -1
			}
			return 1
		}
		aHigh := isHighSignalEpisode(a)
		bHigh := isHighSignalEpisode(b)
		if aHigh != bHigh {
			if aHigh {
				return -1
			}
			return 1
		}
		if c := cmp.Compare(b.SourceWatermark, a.SourceWatermark); c != 0 {
			return c
		}
		return cmp.Compare(a.RevisionID.String(), b.RevisionID.String())
	})
	if len(episodes) > limit {
		episodes = episodes[:limit]
	}

	out := make([]store.Job, 0, len(episodes))
	for _, ep := range episodes {
		modelID := cfg.Llm.Model
		var prio int64 = 10
		if ep.LifecycleStatus == model.EpisodeClosed {
			prio = 0
		}
		out = append(out, store.Job{
			JobID:             model.NewJobID().String(),
			IdempotencyKey:    synthesisIdempotencyKey(ep),
			Kind:              JobKind,
			TargetRevision:    ep.RevisionID.String(),
			TargetWatermark:   int64(ep.SourceWatermark),
			TargetGeneration:  int64(ep.RevisionGeneration),
			AlgorithmRevision: JobKind,
			ModelID:           &modelID,
			Priority:          prio,
			State:             "queued",
			Attempt:           1,
			ConfigHash:        effectiveConfigHash,
			BudgetJSON:        string(budgetBytes),
			OccurredAtUS:      nowUS,
		})
	}
	return out, nil
}

// RetryFailedJobs selects failed semantic_synthesis_v1 jobs eligible for retry:
//   - Transient (source_unavailable | budget_exhausted): attempt < 6 and backoff_until_us <= nowUS.
//   - Schema (unsupported): attempt <= 2 and (backoff_until_us == nil || backoff_until_us <= nowUS).
func RetryFailedJobs(
	r store.Reader,
	cfg config.LlmConfig,
	effectiveConfigHash [32]byte,
	maxWallTime time.Duration,
	nowUS int64,
	limit int,
) ([]store.Job, error) {
	if !cfg.Enabled || limit <= 0 {
		return nil, nil
	}
	expectedBudget, err := SynthesisBudget(cfg, maxWallTime)
	if err != nil {
		return nil, err
	}
	expectedBudgetBytes, err := codec.MarshalCanonical(expectedBudget)
	if err != nil {
		return nil, err
	}
	expectedBudgetStr := string(expectedBudgetBytes)

	type retryCandidate struct {
		job store.Job
		ep  model.WorkEpisode
	}
	var candidates []retryCandidate
	if err := sqliteutil.ForEach(r.Conn(), `
		SELECT j.job_id, j.idempotency_key, j.kind, j.target_revision, j.target_watermark, j.target_generation,
		       j.algorithm_revision, j.model_id, j.priority, j.state, j.attempt, j.lease_until_us, j.backoff_until_us,
		       j.config_hash, j.budget_json, j.terminal_json, j.occurred_at_us, j.updated_seq,
		       e.payload_json
		FROM jobs j
		JOIN work_episodes e ON e.revision_id = j.target_revision AND e.is_current = 1
		WHERE j.kind = ?
		  AND j.state = 'failed'
		  AND (e.repository_id IS NULL OR (
		      NOT EXISTS (
		          SELECT 1 FROM scope_purges sp WHERE sp.repository_id = e.repository_id
		      )
		      AND NOT EXISTS (
		          SELECT 1 FROM repositories r
		          WHERE r.repository_id = e.repository_id
		            AND (r.user_disabled = 1 OR r.trust_revoked = 1)
		      )
		  ))
	`, func(stmt *sqlite3.Stmt) error {
		job := store.ScanJob(stmt)
		epJSON := stmt.ColumnText(18)

		if job.ConfigHash != effectiveConfigHash ||
			job.AlgorithmRevision != JobKind ||
			job.ModelID == nil || *job.ModelID != cfg.Model ||
			!strings.HasPrefix(job.IdempotencyKey, JobKind+":") ||
			job.BudgetJSON != expectedBudgetStr {
			return nil
		}
		var reason string
		if audit, ok := store.DecodeTerminalAudit(job.TerminalJSON); ok {
			reason = audit.Reason
		}
		transientOK := (reason == "source_unavailable" || reason == "budget_exhausted") &&
			job.Attempt < MaxTransientRetryAttempts &&
			job.BackoffUntilUS != nil && *job.BackoffUntilUS <= nowUS
		schemaOK := reason == "unsupported" &&
			job.Attempt <= MaxSchemaRetryAttempts &&
			(job.BackoffUntilUS == nil || *job.BackoffUntilUS <= nowUS)
		if !transientOK && !schemaOK {
			return nil
		}

		var ep model.WorkEpisode
		if json.Unmarshal([]byte(epJSON), &ep) != nil {
			return nil
		}
		if len(ep.SourceObservationRefs) == 0 {
			return nil
		}
		if _, ok := SynthesisTrigger(ep); !ok {
			return nil
		}
		if job.TargetWatermark != int64(ep.SourceWatermark) || job.TargetGeneration != int64(ep.RevisionGeneration) {
			return nil
		}
		candidates = append(candidates, retryCandidate{job: job, ep: ep})
		return nil
	}, JobKind); err != nil {
		return nil, fmt.Errorf("%w: query failed synthesis jobs: %v", ErrStore, err)
	}

	var retries []store.Job
	for _, c := range candidates {
		blocked, err := episodeAccessBlockedInDB(r, c.ep)
		if err != nil {
			return nil, err
		}
		if blocked {
			continue
		}
		retry := c.job
		retry.State = "queued"
		retry.Attempt++
		retry.BackoffUntilUS = nil
		retry.LeaseUntilUS = nil
		retry.TerminalJSON = nil
		retry.UpdatedSeq = 0
		retries = append(retries, retry)
	}

	slices.SortFunc(retries, func(a, b store.Job) int {
		if c := cmp.Compare(b.TargetWatermark, a.TargetWatermark); c != 0 {
			return c
		}
		return cmp.Compare(a.JobID, b.JobID)
	})
	if len(retries) > limit {
		retries = retries[:limit]
	}
	return retries, nil
}

// ExecuteJob executes one leased semantic_synthesis_v1 job with the exact 5-step
// high-fidelity single-hop L1+L2 pipeline (SINGLE_HOP_SCHEMA_VERSION = 2):
//   - Releases ReadTx BEFORE any outbound HTTP traffic (zero-snapshot anti-OOM).
//   - Micro-episode skip (0 LLM calls, 0 daily quota consumed).
//   - Exact 5-step preprocessing:
//     (1) ExtractTouchedArtifacts BEFORE compaction
//     (2) CompactLowSignalToolEntries preserving ALL errors verbatim
//     (3) ApplyRoleAwareTrim(1.0)
//     (4) > 192 KiB parallel SelectivePreCompressTools
//     (5) <= 360 KiB proportional scaling (respecting per-role floors)
//   - PriorContext (<= 4 KiB), AGENT_ONLY_MAX_OUTCOME_SCORE = 59,
//     integer evidence_indices -> obs: validation, single-hop Atom candidates,
//     and atomic store persistence.
func ExecuteJob(
	ctx context.Context,
	st *store.Store,
	client llm.SemanticClient,
	ledger llm.QuotaLedger,
	cas segment.CASReader,
	cfg config.Config,
	job store.Job,
	effectiveConfigHash [32]byte,
	maxWallTime time.Duration,
	nowUS int64,
	admitCheck AdmissionCheckFunc,
) (ExecuteOutcome, error) {
	_ = maxWallTime
	if st == nil || job.State != "leased" || job.Kind != JobKind || job.ConfigHash != effectiveConfigHash {
		return ExecuteOutcome{}, ErrInvalidInput
	}

	promptHash := llm.EpisodeSummaryPromptHash()

	// Step A: Short ReadTx to load episode, trajectory, prior context, and quota.
	// Released completely BEFORE any outbound LLM HTTP traffic!
	state, err := loadSynthesisState(ctx, st, ledger, cas, cfg, job, promptHash, nowUS)
	if err != nil {
		return ExecuteOutcome{}, err
	}

	// Empty trajectory -> terminal failed/unsupported without LLM calls.
	if state.prepared == nil || len(state.prepared.Entries) == 0 || len(state.prepared.SelectedDirectRefs) == 0 {
		term, err := commitSimpleTerminalJob(ctx, st, job, state.episode, "failed", "failed", "unsupported")
		if err != nil {
			return ExecuteOutcome{}, err
		}
		return ExecuteOutcome{Job: term, TerminalReason: "unsupported"}, nil
	}

	// Idempotent no-delta when identical fingerprint already succeeded.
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

	// Build sorted unique all-episode obs refs for chunked admission checks.
	allEpisodeRefs := make([]string, len(episode.SourceObservationRefs))
	for i, id := range episode.SourceObservationRefs {
		allEpisodeRefs[i] = id.String()
	}
	slices.Sort(allEpisodeRefs)
	allEpisodeRefs = slices.Compact(allEpisodeRefs)

	checkAdmission := makeEpisodeAdmissionChecker(st, episode.RevisionID.String(), allEpisodeRefs, admitCheck)

	// Enforce full controlling-repo + suppression admission BEFORE micro-episode commit
	// AND BEFORE any outbound LLM HTTP traffic (even when admitCheck == nil).
	if err := ctx.Err(); err != nil {
		return ExecuteOutcome{}, err
	}
	if err := checkAdmission(ctx); err != nil {
		return ExecuteOutcome{}, mapAdmissionErr(ctx, err)
	}

	// Micro-episode deterministic skip: 0 LLM calls, 0 daily quota consumed!
	if prepared.IsTrivialMicroEpisode() {
		return commitTrivialMicroEpisode(ctx, st, cfg, job, prepared, promptHash, fingerprint, nowUS)
	}

	if client == nil {
		return auditProviderErrorDirect(ctx, st, cfg, job, episode, prepared.SelectedDirectRefs,
			promptHash, fingerprint, model.DerivationProviderUnavailable, llm.Usage{}, nowUS)
	}

	// =========================================================================
	// EXACT 5-STEP HIGH-FIDELITY PREPROCESSING PIPELINE
	// =========================================================================
	// Step 1: Extract touched artifacts BEFORE compaction!
	touchedArtifacts := ExtractTouchedArtifacts(prepared.Entries, prepared.Episode)
	// Step 2: Compact 15 read-only tools preserving ALL error results verbatim!
	_ = CompactLowSignalToolEntries(prepared.Entries)
	// Step 3: 5-role head+tail trims!
	truncatedRefs := ApplyRoleAwareTrim(prepared.Entries, 1.0)

	started := time.Now()

	// Step 4: > 192 KiB selective parallel LLM tool pre-compression!
	maxPreCalls := 0
	if cfg.Llm.DailyCallBudget > state.dailyUsage.Calls+1 {
		rem := cfg.Llm.DailyCallBudget - (state.dailyUsage.Calls + 1)
		maxPreCalls = int(min(uint64(rem), uint64(PreCompressMaxParallel)))
	}
	preUsage, preCompressed := SelectivePreCompressTools(ctx, prepared.Entries, client, maxPreCalls, checkAdmission)
	if err := ctx.Err(); err != nil {
		return ExecuteOutcome{}, err
	}

	// Step 5: <= 360 KiB proportional safety scaling (respecting per-role floors)!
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
		!llm.QuotaHasPreCallCapacity(cfg.Llm, state.dailyUsage, satAddU64(estimatedInput, preUsage.InputTokens))
	if quotaBlocked {
		return auditProviderErrorDirect(ctx, st, cfg, job, episode, prepared.SelectedDirectRefs,
			promptHash, fingerprint, model.DerivationBudgetExhausted, preUsage, nowUS)
	}

	// Outbound Stage 2b single-hop summary + Atom LLM call (with pre-HTTP admission!).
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
			InputTokens:  satAddU64(preUsage.InputTokens, mainUsage.InputTokens),
			OutputTokens: satAddU64(preUsage.OutputTokens, mainUsage.OutputTokens),
			Calls:        satAddU32(preUsage.Calls, mainCall),
			WallTimeUS:   elapsedUS,
		}
		// Zero-snapshot failure audit: write directly without reloading full projection!
		return auditProviderErrorDirect(ctx, st, cfg, job, episode, prepared.SelectedDirectRefs,
			promptHash, fingerprint, status, failUsage, nowUS)
	}

	totalUsage := combineSynthesisUsage(preUsage, mainUsage, elapsedUS)
	if !llm.QuotaAllowsAdditional(cfg.Llm, state.dailyUsage, totalUsage) {
		return auditProviderErrorDirect(ctx, st, cfg, job, episode, prepared.SelectedDirectRefs,
			promptHash, fingerprint, model.DerivationBudgetExhausted, totalUsage, nowUS)
	}

	inputOmission := buildInputBudgetOmission(truncatedRefs, preCompressed, scaleTrimmed)

	// Step C: Atomic single-WriteTx commit verifying live episode currency.
	return commitSynthesisResult(
		ctx, st, cfg, job, state, promptHash, summaryOut, inputOmission, totalUsage, preCompressed, scaleTrimmed, nowUS,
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
	cas segment.CASReader,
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

		state.prepared, err = CollectEpisode(rx, cas, ep, trig)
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
		state.priorContext = CollectPriorContext(rx, cas, ep)

		persisted, _, err := rx.ReadDailyLLMUsage(ctx, nowUS, job.JobID)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrStore, err)
		}
		state.dailyUsage = llm.UsageFromDerivationQuota(persisted)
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
		ok, err := tx.JobLeaseMatches(job, true)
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
	totalCalls := satAddU32(preUsage.Calls, max(mainUsage.Calls, 1))
	if totalCalls > model.MaxDerivationCalls {
		totalCalls = model.MaxDerivationCalls
	}
	totalWallUS := satAddU64(preUsage.WallTimeUS, mainUsage.WallTimeUS)
	if totalWallUS == 0 {
		totalWallUS = elapsedUS
	}
	return llm.Usage{
		InputTokens:  satAddU64(preUsage.InputTokens, mainUsage.InputTokens),
		OutputTokens: satAddU64(preUsage.OutputTokens, mainUsage.OutputTokens),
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
	summaryOut llm.EpisodeSummary,
	inputOmission *model.SemanticOmission,
	totalUsage llm.Usage,
	preCompressed, scaleTrimmed bool,
	nowUS int64,
) (ExecuteOutcome, error) {
	var (
		committedDigest    model.SemanticDigest
		committedRun       model.SemanticDerivationRun
		committedSuccessor model.WorkEpisode
		terminalJob        store.Job
		schemaInvalid      bool
		conflictOnCommit   bool
	)

	err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		leaseOK, err := tx.JobLeaseMatches(job, true)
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

		app := MaterializeEpisodeSummary(
			summaryOut, liveEp, state.prepared.Entries, state.prepared.SelectedDirectRefs,
			state.prepared.UserMessageCount, state.prepared.ToolCallRounds, nowUS, inputOmission,
		)
		digest := buildDigest(liveEp, state.trigger, state.prepared.SelectedDirectRefs, app,
			model.DigestStatusLLMEnriched, cfg.Llm.Model, promptHash,
			job.AlgorithmRevision, job.ConfigHash, state.fingerprint, nowUS)
		if err := digest.Validate(); err != nil {
			slog.Warn("materialized episode digest failed domain validation",
				"episode_id", liveEp.EpisodeID.String(), "error", err)
			schemaInvalid = true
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
	if schemaInvalid {
		return auditProviderErrorDirect(ctx, st, cfg, job, state.episode, state.prepared.SelectedDirectRefs,
			promptHash, state.fingerprint, model.DerivationSchemaRejected, totalUsage, nowUS)
	}

	return ExecuteOutcome{
		Digest:         &committedDigest,
		Run:            &committedRun,
		Successor:      &committedSuccessor,
		Job:            terminalJob,
		TotalUsage:     totalUsage,
		PreCompressed:  preCompressed,
		ScaleTrimmed:   scaleTrimmed,
		TerminalReason: "completed",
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

	// Note: intentionally omits derivation_runs row for 0-LLM deterministic micro-episodes
	// so ReadSQLiteDailyLLMUsage consumes literally 0 calls and 0 tokens while the
	// succeeded job releases its SQLite claim reservation and semantic_digests records
	// the DeterministicOnly digest & fingerprint idempotently.
	var conflictOnCommit bool
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		leaseOK, err := tx.JobLeaseMatches(job, true)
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

// auditProviderErrorDirect persists a failed SemanticDerivationRun and terminal Job
// directly without reloading full projection snapshots (zero-snapshot anti-OOM rule).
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
		leaseOK, err := tx.JobLeaseMatches(job, true)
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
		QuotaUsage:          usage.ToDerivationQuotaUsage(),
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

	// Index semantic_digest in search_docs for FTS5 and SQ8 vector backfill.
	// Matches Rust derive.rs:554,748-757,1012-1015: immutable digests normalize
	// to lifecycle="active", epistemic="derived", authority="agent_inferred",
	// and time_domain="event_time" when occurredAtUS > 0.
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
	// Preserve started_at_us / ended_at_us from predecessor row if available.
	var startedAt, endedAt *int64
	_, _ = sqliteutil.QueryOne(tx.Conn(), `SELECT started_at_us, ended_at_us FROM work_episodes WHERE revision_id = ?`,
		func(stmt *sqlite3.Stmt) (struct{}, error) {
			startedAt = sqliteutil.ScanNullInt64(stmt, 0)
			endedAt = sqliteutil.ScanNullInt64(stmt, 1)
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

	// Mark predecessor search_docs rows historical (matching bare doc_id, migrated
	// candidate_id, or any prior current work_episode row for this episode_id) and
	// upsert the enriched current work_episode search doc.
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
	ids, err := sqliteutil.QueryAll(r.Conn(), `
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

// --- Controlling-Repo & Suppression Access Gate ---

// episodeAccessBlockedInDB resolves ALL controlling repositories for ep across:
//   - ep.RepositoryInstanceID and work_episodes.(repository_id, worktree_id),
//   - ep.WorktreeInstanceID -> worktrees.repository_id,
//   - ALL ep.SourceObservationRefs -> source_records.(repository_id, worktree_id,
//     source_session_ref/source_instance_id -> sessions),
//   - ep.TaskID 6-table closure (workstreams, work_episodes, work_attempts,
//     work_bindings, tasks.payload_json.scope_memberships, worktrees),
//
// and fails closed (returns true) whenever ANY controlling repository is
// user_disabled = 1, trust_revoked = 1, or present in scope_purges, ANY linked
// session is blocked/revoked, OR ANY referenced observation (or episode) is
// suppressed in suppression_hashes or object_deletions.
func episodeAccessBlockedInDB(r store.Reader, ep model.WorkEpisode) (bool, error) {
	if r == nil || r.Conn() == nil {
		return true, ErrInvalidInput
	}
	conn := r.Conn()

	repoSet := make(map[string]struct{}, 4)
	wtSet := make(map[string]struct{}, 4)
	taskSet := make(map[string]struct{}, 2)
	wsSet := make(map[string]struct{}, 2)
	sessionSet := make(map[string]struct{}, len(ep.SessionIDs)+2)
	obsRefSet := make(map[string]struct{}, len(ep.SourceObservationRefs)*2)
	suppHashSet := make(map[string]struct{}, len(ep.SourceObservationRefs)*2)

	if ep.RepositoryInstanceID != nil && *ep.RepositoryInstanceID != "" {
		repoSet[ep.RepositoryInstanceID.String()] = struct{}{}
	}
	if ep.WorktreeInstanceID != nil && *ep.WorktreeInstanceID != "" {
		wtSet[ep.WorktreeInstanceID.String()] = struct{}{}
	}
	if ep.TaskID != "" {
		taskSet[ep.TaskID.String()] = struct{}{}
	}
	if ep.WorkstreamID != "" {
		wsSet[ep.WorkstreamID.String()] = struct{}{}
	}
	for _, sid := range ep.SessionIDs {
		addNonEmpty(sessionSet, sid)
	}

	epIDStr := ep.EpisodeID.String()
	revIDStr := ep.RevisionID.String()
	if epIDStr != "" || revIDStr != "" {
		if err := collectEpisodeRowScope(
			conn, epIDStr, revIDStr, repoSet, wtSet, taskSet, wsSet, sessionSet,
		); err != nil {
			return true, err
		}
	}

	obsIDs := make([]string, 0, len(ep.SourceObservationRefs))
	for _, id := range ep.SourceObservationRefs {
		s := id.String()
		if s == "" {
			continue
		}
		obsIDs = append(obsIDs, s)
		obsRefSet[s] = struct{}{}
		suppHashSet[obsSuppressionRefHash(s)] = struct{}{}
	}
	slices.Sort(obsIDs)
	obsIDs = slices.Compact(obsIDs)

	initialSess := slices.Sorted(maps.Keys(sessionSet))
	srcScope, err := store.InspectSourceRefsScope(r, obsIDs, store.SourceRefsScopeOpts{
		ExtraSessionIDs:        initialSess,
		ExtraSourceInstanceIDs: initialSess,
	})
	if err != nil {
		return true, fmt.Errorf("%w: inspect source refs scope: %v", ErrStore, err)
	}
	if srcScope.Blocked {
		return true, nil
	}
	for _, id := range srcScope.Repos {
		addNonEmpty(repoSet, id)
	}
	for _, id := range srcScope.Worktrees {
		addNonEmpty(wtSet, id)
	}
	for _, id := range srcScope.Tasks {
		addNonEmpty(taskSet, id)
	}
	for _, h := range srcScope.SuppressionHashes {
		addNonEmpty(suppHashSet, h)
	}
	// Also check source_key match for newly discovered source_session_ref values.
	instSeen := make(map[string]struct{}, len(srcScope.SourceInstanceIDs))
	for _, id := range srcScope.SourceInstanceIDs {
		instSeen[id] = struct{}{}
	}
	var extraSessKeys []string
	for _, sid := range srcScope.SessionIDs {
		if _, seen := instSeen[sid]; !seen {
			extraSessKeys = append(extraSessKeys, sid)
		}
	}
	if len(extraSessKeys) > 0 {
		extraScope, err := store.InspectSourceRefsScope(r, nil, store.SourceRefsScopeOpts{
			ExtraSourceInstanceIDs: extraSessKeys,
		})
		if err != nil {
			return true, fmt.Errorf("%w: inspect extra session keys: %v", ErrStore, err)
		}
		if extraScope.Blocked {
			return true, nil
		}
		for _, id := range extraScope.Repos {
			addNonEmpty(repoSet, id)
		}
		for _, id := range extraScope.Worktrees {
			addNonEmpty(wtSet, id)
		}
	}

	if len(obsIDs) > 0 {
		if err := collectReceiptAndSearchDocSuppression(conn, obsIDs, obsRefSet, suppHashSet); err != nil {
			return true, err
		}
	}

	taskIDs := slices.Sorted(maps.Keys(taskSet))
	if len(taskIDs) > 0 {
		closures, err := store.ResolveTaskScopeClosures(r.Context(), r, taskIDs)
		if err != nil {
			return true, fmt.Errorf("%w: resolve task scope closures: %v", ErrStore, err)
		}
		for _, cl := range closures {
			for _, id := range cl.Repos {
				addNonEmpty(repoSet, id)
			}
			for _, id := range cl.Worktrees {
				addNonEmpty(wtSet, id)
			}
		}
	}
	if err := collectWorkstreamAndEpisodeClosure(
		conn, epIDStr, taskIDs, slices.Sorted(maps.Keys(wsSet)), repoSet, wtSet,
	); err != nil {
		return true, err
	}

	if len(wtSet) > 0 {
		wtRepos, err := store.ResolveWorktreeReposBatch(r.Context(), r, slices.Sorted(maps.Keys(wtSet)))
		if err != nil {
			return true, fmt.Errorf("%w: resolve worktrees repos: %v", ErrStore, err)
		}
		for _, repos := range wtRepos {
			for _, id := range repos {
				addNonEmpty(repoSet, id)
			}
		}
	}

	repoBlocked, err := store.AnyRepositoryBlocked(r, slices.Sorted(maps.Keys(repoSet)))
	if err != nil {
		return true, fmt.Errorf("%w: check repositories blocked: %v", ErrStore, err)
	}
	if repoBlocked {
		return true, nil
	}

	return anyObservationOrEpisodeSuppressedInDB(conn, epIDStr, revIDStr, obsRefSet, suppHashSet)
}

func collectEpisodeRowScope(
	conn *sqlite3.Conn,
	epIDStr, revIDStr string,
	repoSet, wtSet, taskSet, wsSet, sessionSet map[string]struct{},
) error {
	if err := sqliteutil.ForEach(conn, `
		SELECT repository_id, worktree_id, task_id, workstream_id
		FROM work_episodes
		WHERE episode_id = ? OR revision_id = ?
	`, func(stmt *sqlite3.Stmt) error {
		if v := sqliteutil.ScanNullText(stmt, 0); v != nil {
			addNonEmpty(repoSet, *v)
		}
		if v := sqliteutil.ScanNullText(stmt, 1); v != nil {
			addNonEmpty(wtSet, *v)
		}
		if v := sqliteutil.ScanNullText(stmt, 2); v != nil {
			addNonEmpty(taskSet, *v)
		}
		if v := sqliteutil.ScanNullText(stmt, 3); v != nil {
			addNonEmpty(wsSet, *v)
		}
		return nil
	}, epIDStr, revIDStr); err != nil {
		return fmt.Errorf("%w: query episode scope: %v", ErrStore, err)
	}
	if epIDStr == "" {
		return nil
	}
	if err := sqliteutil.ForEach(conn, `SELECT session_id FROM episode_sessions WHERE episode_id = ?`,
		func(stmt *sqlite3.Stmt) error {
			addNonEmpty(sessionSet, stmt.ColumnText(0))
			return nil
		}, epIDStr); err != nil {
		return fmt.Errorf("%w: query episode_sessions: %v", ErrStore, err)
	}
	return nil
}

func collectReceiptAndSearchDocSuppression(
	conn *sqlite3.Conn,
	obsIDs []string,
	obsRefSet, suppHashSet map[string]struct{},
) error {
	for start := 0; start < len(obsIDs); start += AdmissionChunkSize {
		chunk := obsIDs[start:min(start+AdmissionChunkSize, len(obsIDs))]
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		q := `SELECT source_receipt_id FROM source_records WHERE source_observation_id IN (` +
			sqliteutil.Placeholders(len(chunk)) + `)`
		if err := sqliteutil.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
			addNonEmpty(obsRefSet, stmt.ColumnText(0))
			return nil
		}, args...); err != nil {
			return fmt.Errorf("%w: query source_records receipts: %v", ErrStore, err)
		}
	}

	refs := slices.Sorted(maps.Keys(obsRefSet))
	for start := 0; start < len(refs); start += AdmissionChunkSize {
		chunk := refs[start:min(start+AdmissionChunkSize, len(refs))]
		ph := sqliteutil.Placeholders(len(chunk))
		args := make([]any, 0, len(chunk)*3)
		for range 3 {
			for _, id := range chunk {
				args = append(args, id)
			}
		}
		q := `SELECT DISTINCT suppression_ref_hash FROM search_docs
			WHERE suppression_ref_hash IS NOT NULL
			  AND (doc_id IN (` + ph + `) OR source_ref IN (` + ph + `) OR candidate_id IN (` + ph + `))`
		if err := sqliteutil.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
			addNonEmpty(suppHashSet, stmt.ColumnText(0))
			return nil
		}, args...); err != nil {
			return fmt.Errorf("%w: query search_docs suppression: %v", ErrStore, err)
		}
	}
	return nil
}

func collectWorkstreamAndEpisodeClosure(
	conn *sqlite3.Conn,
	epIDStr string,
	taskIDs, wsIDs []string,
	repoSet, wtSet map[string]struct{},
) error {
	for start := 0; start < len(taskIDs); start += AdmissionChunkSize {
		chunk := taskIDs[start:min(start+AdmissionChunkSize, len(taskIDs))]
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		q := `SELECT payload_json FROM workstreams WHERE task_id IN (` + sqliteutil.Placeholders(len(chunk)) + `)`
		if err := sqliteutil.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
			extractWorkstreamPayloadScope(stmt.ColumnText(0), repoSet, wtSet)
			return nil
		}, args...); err != nil {
			return fmt.Errorf("%w: query workstreams payload scope: %v", ErrStore, err)
		}
	}

	for start := 0; start < len(wsIDs); start += AdmissionChunkSize {
		chunk := wsIDs[start:min(start+AdmissionChunkSize, len(wsIDs))]
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		q := `SELECT repository_id, worktree_id, payload_json FROM workstreams WHERE workstream_id IN (` +
			sqliteutil.Placeholders(len(chunk)) + `)`
		if err := sqliteutil.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
			if v := sqliteutil.ScanNullText(stmt, 0); v != nil {
				addNonEmpty(repoSet, *v)
			}
			if v := sqliteutil.ScanNullText(stmt, 1); v != nil {
				addNonEmpty(wtSet, *v)
			}
			extractWorkstreamPayloadScope(stmt.ColumnText(2), repoSet, wtSet)
			return nil
		}, args...); err != nil {
			return fmt.Errorf("%w: query workstream_id scope: %v", ErrStore, err)
		}
	}

	if epIDStr != "" {
		if err := sqliteutil.ForEach(conn, `
			SELECT repository_id, worktree_id FROM work_attempts WHERE episode_id = ?
			UNION
			SELECT repository_id, worktree_id FROM work_bindings WHERE episode_id = ?
		`, func(stmt *sqlite3.Stmt) error {
			if v := sqliteutil.ScanNullText(stmt, 0); v != nil {
				addNonEmpty(repoSet, *v)
			}
			if v := sqliteutil.ScanNullText(stmt, 1); v != nil {
				addNonEmpty(wtSet, *v)
			}
			return nil
		}, epIDStr, epIDStr); err != nil {
			return fmt.Errorf("%w: query episode work closure: %v", ErrStore, err)
		}
	}
	return nil
}

func extractWorkstreamPayloadScope(raw string, repoSet, wtSet map[string]struct{}) {
	if raw == "" {
		return
	}
	var wp struct {
		RepositoryInstanceID     *string  `json:"repository_instance_id"`
		ActiveWorktreeInstanceID *string  `json:"active_worktree_instance_id"`
		WorktreeInstanceIDs      []string `json:"worktree_instance_ids"`
	}
	if json.Unmarshal([]byte(raw), &wp) != nil {
		return
	}
	if wp.RepositoryInstanceID != nil {
		addNonEmpty(repoSet, *wp.RepositoryInstanceID)
	}
	if wp.ActiveWorktreeInstanceID != nil {
		addNonEmpty(wtSet, *wp.ActiveWorktreeInstanceID)
	}
	for _, w := range wp.WorktreeInstanceIDs {
		addNonEmpty(wtSet, w)
	}
}

func anyObservationOrEpisodeSuppressedInDB(
	conn *sqlite3.Conn,
	epIDStr, revIDStr string,
	obsRefSet, suppHashSet map[string]struct{},
) (bool, error) {
	allSuppSet := make(map[string]struct{}, len(suppHashSet)+len(obsRefSet))
	for h := range suppHashSet {
		allSuppSet[h] = struct{}{}
	}
	obsAndEpSet := make(map[string]struct{}, len(obsRefSet)+2)
	for ref := range obsRefSet {
		allSuppSet[ref] = struct{}{}
		obsAndEpSet[ref] = struct{}{}
	}
	addNonEmpty(obsAndEpSet, epIDStr)
	addNonEmpty(obsAndEpSet, revIDStr)

	checkHashCol := func(col string, keys []string) (bool, error) {
		for start := 0; start < len(keys); start += AdmissionChunkSize {
			chunk := keys[start:min(start+AdmissionChunkSize, len(keys))]
			args := make([]any, len(chunk))
			for i, k := range chunk {
				args[i] = k
			}
			q := `SELECT EXISTS (SELECT 1 FROM suppression_hashes WHERE ` + col +
				` IN (` + sqliteutil.Placeholders(len(chunk)) + `))`
			n, err := sqliteutil.QuerySingleInt64(conn, q, args...)
			if err != nil {
				return true, fmt.Errorf("%w: query suppression_hashes %s: %v", ErrStore, col, err)
			}
			if n != 0 {
				return true, nil
			}
		}
		return false, nil
	}
	if hit, err := checkHashCol("ref_hash", slices.Sorted(maps.Keys(allSuppSet))); err != nil || hit {
		return hit, err
	}
	if hit, err := checkHashCol("target_id", slices.Sorted(maps.Keys(obsAndEpSet))); err != nil || hit {
		return hit, err
	}

	if len(allSuppSet) == 0 && len(obsAndEpSet) == 0 {
		return false, nil
	}
	suppressed := false
	if err := sqliteutil.ForEach(conn, `SELECT target_id, exact_revision_ids_json, payload_json FROM object_deletions`,
		func(stmt *sqlite3.Stmt) error {
			if suppressed {
				return nil
			}
			if _, hit := obsAndEpSet[stmt.ColumnText(0)]; hit {
				suppressed = true
				return nil
			}
			if rawRevs := stmt.ColumnText(1); rawRevs != "" {
				var revs []string
				if json.Unmarshal([]byte(rawRevs), &revs) == nil {
					for _, rv := range revs {
						if _, hit := obsAndEpSet[rv]; hit {
							suppressed = true
							return nil
						}
					}
				}
			}
			if rawPayload := stmt.ColumnText(2); rawPayload != "" {
				var lp struct {
					DefaultRetrievalSuppressionRefHashes []string `json:"default_retrieval_suppression_ref_hashes"`
				}
				if json.Unmarshal([]byte(rawPayload), &lp) == nil {
					for _, h := range lp.DefaultRetrievalSuppressionRefHashes {
						if _, hit := allSuppSet[h]; hit {
							suppressed = true
							return nil
						}
					}
				}
			}
			return nil
		}); err != nil {
		return true, fmt.Errorf("%w: query object_deletions: %v", ErrStore, err)
	}
	return suppressed, nil
}

func obsSuppressionRefHash(obsID string) string {
	sum := sha256.Sum256([]byte("evertrace.suppression_ref.v1:" + obsID))
	return hex.EncodeToString(sum[:])
}

func addNonEmpty(dst map[string]struct{}, val string) {
	if val != "" {
		dst[val] = struct{}{}
	}
}

// --- SQL Query Helpers ---

func loadEpisodeByRevision(conn *sqlite3.Conn, revID string) (model.WorkEpisode, bool, bool, error) {
	type res struct {
		ep        model.WorkEpisode
		isCurrent bool
	}
	r, err := sqliteutil.QueryOne(conn, `SELECT is_current, payload_json FROM work_episodes WHERE revision_id = ?`,
		func(stmt *sqlite3.Stmt) (res, error) {
			var ep model.WorkEpisode
			if err := json.Unmarshal([]byte(stmt.ColumnText(1)), &ep); err != nil {
				return res{}, fmt.Errorf("%w: decode episode payload: %v", ErrStore, err)
			}
			return res{ep: ep, isCurrent: sqliteutil.ScanBool(stmt, 0)}, nil
		}, revID)
	if err != nil {
		if errors.Is(err, sqliteutil.ErrNotFound) {
			return model.WorkEpisode{}, false, false, nil
		}
		if errors.Is(err, ErrStore) {
			return model.WorkEpisode{}, false, false, err
		}
		return model.WorkEpisode{}, false, false, fmt.Errorf("%w: query episode revision: %v", ErrStore, err)
	}
	return r.ep, true, r.isCurrent, nil
}

func loadSemanticDigestByID(conn *sqlite3.Conn, digestID string) *model.SemanticDigest {
	d, err := sqliteutil.QueryOne(conn, `SELECT payload_json FROM semantic_digests WHERE semantic_digest_id = ?`,
		func(stmt *sqlite3.Stmt) (model.SemanticDigest, error) {
			var dig model.SemanticDigest
			if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &dig); err != nil {
				return dig, err
			}
			return dig, nil
		}, digestID)
	if err != nil {
		return nil
	}
	return &d
}

func hasSucceededRunOrDigest(conn *sqlite3.Conn, episodeID string, toWatermark uint64, fingerprint [32]byte) (bool, error) {
	found, err := sqliteutil.QuerySingleInt64(conn, `
		SELECT EXISTS (
			SELECT 1 FROM derivation_runs
			WHERE status = 'succeeded' AND fingerprint = ?
		)
	`, fingerprint[:])
	if err != nil {
		return false, fmt.Errorf("%w: query derivation_runs fingerprint: %v", ErrStore, err)
	}
	if found != 0 {
		return true, nil
	}

	matched := false
	err = sqliteutil.ForEach(conn, `
		SELECT payload_json FROM semantic_digests
		WHERE episode_id = ? AND to_watermark = ? AND status IN ('llm_enriched', 'deterministic_only')
	`, func(stmt *sqlite3.Stmt) error {
		if matched {
			return nil
		}
		var d model.SemanticDigest
		if json.Unmarshal([]byte(stmt.ColumnText(0)), &d) == nil && d.JobFingerprint == fingerprint {
			matched = true
		}
		return nil
	}, episodeID, int64(toWatermark))
	if err != nil {
		return false, fmt.Errorf("%w: query semantic_digests fingerprint: %v", ErrStore, err)
	}
	return matched, nil
}

func countEpisodeSucceededRuns(conn *sqlite3.Conn, episodeID string) (int, error) {
	n, err := sqliteutil.QuerySingleInt64(conn, `
		SELECT COUNT(*) FROM derivation_runs
		WHERE episode_id = ? AND status = 'succeeded'
	`, episodeID)
	if err != nil {
		return 0, fmt.Errorf("%w: count episode runs: %v", ErrStore, err)
	}
	return int(n), nil
}

func synthesisIdempotencyKey(ep model.WorkEpisode) string {
	return fmt.Sprintf("%s:%s:%d:%d", JobKind, ep.RevisionID.String(), ep.SemanticWatermark, ep.SourceWatermark)
}

func isHighSignalEpisode(ep model.WorkEpisode) bool {
	if len(ep.PhaseContract.PrimaryTargets) > 0 || len(ep.OpenLoops) > 0 {
		return true
	}
	switch ep.PhaseContract.PhaseKind {
	case model.PhaseImplement,
		model.PhaseDiagnose,
		model.PhaseVerify,
		model.PhaseDesign,
		model.PhaseRecover,
		model.PhaseDeliver:
		return true
	default:
		return false
	}
}

func satAddU64(a, b uint64) uint64 {
	if math.MaxUint64-a < b {
		return math.MaxUint64
	}
	return a + b
}

func satAddU32(a, b uint32) uint32 {
	if math.MaxUint32-a < b {
		return math.MaxUint32
	}
	return a + b
}

func satAddI64(a, b int64) int64 {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64
	}
	if b < 0 && a < math.MinInt64-b {
		return math.MinInt64
	}
	return a + b
}
