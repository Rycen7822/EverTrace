package synthesis

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ncruces/go-sqlite3"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/segment"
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
	timeoutMs := satMulU64(llmCfg.Timeout.Seconds(), 1_000)
	wallMs := uint64(math.MaxUint64)
	if maxWallTime > 0 {
		wallMs = uint64(maxWallTime / time.Millisecond)
	}
	dailyWallMs := satMulU64(llmCfg.DailyWallTimeBudget.Seconds(), 1_000)
	maxWallTimeMs := min(timeoutMs, min(wallMs, dailyWallMs))
	if maxWallTimeMs == 0 {
		return llm.JobBudget{}, ErrInvalidInput
	}

	maxItems := uint32(256)
	maxBytes := uint64(512 * 1024)
	inTok := clampU64(llmCfg.DailyInputTokenBudget, 1, SynthesisJobMaxInputTokens)
	outTok := clampU64(llmCfg.DailyOutputTokenBudget, 1, SynthesisJobMaxOutputTokens)
	maxCalls := uint32(1)
	return llm.JobBudget{
		MaxItems:        &maxItems,
		MaxBytes:        &maxBytes,
		MaxInputTokens:  &inTok,
		MaxOutputTokens: &outTok,
		MaxCalls:        &maxCalls,
		MaxWallTimeMs:   maxWallTimeMs,
	}, nil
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

	records, err := loadEpisodeSourceRecords(r.Conn(), ep.SourceObservationRefs)
	if err != nil {
		return nil, err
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
		jStmt, _, err := rx.Conn().Prepare(`
			SELECT idempotency_key, target_generation, config_hash
			FROM jobs
			WHERE kind = ?
		`)
		if err != nil {
			return fmt.Errorf("%w: query synthesis jobs: %v", ErrStore, err)
		}
		jStmt.BindText(1, JobKind)
		for jStmt.Step() {
			cfgBlob := jStmt.ColumnRawBlob(2)
			if len(cfgBlob) == 32 && slices.Equal(cfgBlob, effectiveConfigHash[:]) {
				covered[coveredKey{
					idem: jStmt.ColumnText(0),
					gen:  jStmt.ColumnInt64(1),
				}] = struct{}{}
			}
		}
		jErr := jStmt.Err()
		jStmt.Close()
		if jErr != nil {
			return fmt.Errorf("%w: scan synthesis jobs: %v", ErrStore, jErr)
		}

		// Load current episodes with pending semantic delta (semantic_watermark < source_watermark),
		// excluding purged repositories.
		epStmt, _, err := rx.Conn().Prepare(`
			SELECT e.payload_json
			FROM work_episodes e
			WHERE e.is_current = 1
			  AND e.semantic_watermark < e.source_watermark
			  AND (e.repository_id IS NULL OR NOT EXISTS (
			      SELECT 1 FROM scope_purges sp WHERE sp.repository_id = e.repository_id
			  ))
		`)
		if err != nil {
			return fmt.Errorf("%w: query pending episodes: %v", ErrStore, err)
		}
		for epStmt.Step() {
			var ep model.WorkEpisode
			if json.Unmarshal([]byte(epStmt.ColumnText(0)), &ep) != nil {
				continue
			}
			if _, ok := SynthesisTrigger(ep); !ok {
				continue
			}
			idem := synthesisIdempotencyKey(ep)
			if _, seen := covered[coveredKey{idem: idem, gen: int64(ep.RevisionGeneration)}]; seen {
				continue
			}
			episodes = append(episodes, ep)
		}
		epErr := epStmt.Err()
		epStmt.Close()
		if epErr != nil {
			return fmt.Errorf("%w: scan pending episodes: %v", ErrStore, epErr)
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

	stmt, _, err := r.Conn().Prepare(`
		SELECT j.job_id, j.idempotency_key, j.kind, j.target_revision, j.target_watermark, j.target_generation,
		       j.algorithm_revision, j.model_id, j.priority, j.state, j.attempt, j.lease_until_us, j.backoff_until_us,
		       j.config_hash, j.budget_json, j.terminal_json, j.occurred_at_us, j.updated_seq,
		       e.payload_json
		FROM jobs j
		JOIN work_episodes e ON e.revision_id = j.target_revision AND e.is_current = 1
		WHERE j.kind = ?
		  AND j.state = 'failed'
	`)
	if err != nil {
		return nil, fmt.Errorf("%w: query failed synthesis jobs: %v", ErrStore, err)
	}
	defer stmt.Close()
	stmt.BindText(1, JobKind)

	var retries []store.Job
	for stmt.Step() {
		job := scanJobFromStmt(stmt)
		epJSON := stmt.ColumnText(18)

		if job.ConfigHash != effectiveConfigHash ||
			job.AlgorithmRevision != JobKind ||
			job.ModelID == nil || *job.ModelID != cfg.Model ||
			!strings.HasPrefix(job.IdempotencyKey, JobKind+":") ||
			job.BudgetJSON != expectedBudgetStr {
			continue
		}
		var reason string
		if job.TerminalJSON != nil {
			var audit segment.JobTerminalAudit
			if json.Unmarshal([]byte(*job.TerminalJSON), &audit) == nil {
				reason = audit.Reason
			}
		}
		transientOK := (reason == "source_unavailable" || reason == "budget_exhausted") &&
			job.Attempt < MaxTransientRetryAttempts &&
			job.BackoffUntilUS != nil && *job.BackoffUntilUS <= nowUS
		schemaOK := reason == "unsupported" &&
			job.Attempt <= MaxSchemaRetryAttempts &&
			(job.BackoffUntilUS == nil || *job.BackoffUntilUS <= nowUS)
		if !transientOK && !schemaOK {
			continue
		}

		var ep model.WorkEpisode
		if json.Unmarshal([]byte(epJSON), &ep) != nil {
			continue
		}
		if len(ep.SourceObservationRefs) == 0 {
			continue
		}
		if _, ok := SynthesisTrigger(ep); !ok {
			continue
		}
		if job.TargetWatermark != int64(ep.SourceWatermark) || job.TargetGeneration != int64(ep.RevisionGeneration) {
			continue
		}

		retry := job
		retry.State = "queued"
		retry.Attempt++
		retry.BackoffUntilUS = nil
		retry.LeaseUntilUS = nil
		retry.TerminalJSON = nil
		retry.UpdatedSeq = 0
		retries = append(retries, retry)
	}
	if err := stmt.Err(); err != nil {
		return nil, fmt.Errorf("%w: scan failed synthesis jobs: %v", ErrStore, err)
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
	if st == nil || job.State != "leased" || job.Kind != JobKind || job.ConfigHash != effectiveConfigHash {
		return ExecuteOutcome{}, ErrInvalidInput
	}

	var (
		episode          model.WorkEpisode
		trigger          model.SemanticDigestTrigger
		prepared         *PreparedEpisode
		repositoryName   *string
		priorContext     *llm.EpisodePriorContext
		dailyUsage       llm.Usage
		episodeSuccesses int
		alreadySucceeded bool
		staleEpisode     bool
	)

	promptHash := llm.EpisodeSummaryPromptHash()
	var fingerprint [32]byte

	// Step A: Short ReadTx to load episode, collect trajectory, prior context, and quota.
	// Released completely BEFORE any outbound LLM HTTP traffic!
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
		episode = ep
		trigger = trig

		prepared, err = CollectEpisode(rx, cas, ep, trig)
		if err != nil {
			return err
		}
		if len(prepared.Entries) == 0 || len(prepared.SelectedDirectRefs) == 0 {
			return nil
		}

		fingerprint, err = model.JobFingerprint(
			ep.EpisodeID,
			ep.RevisionID,
			ep.SemanticWatermark,
			ep.SourceWatermark,
			prepared.SelectedDirectRefs,
			cfg.Llm.Model,
			promptHash,
			SingleHopSchemaVersion,
			job.AlgorithmRevision,
			job.ConfigHash,
		)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}

		alreadySucceeded, err = hasSucceededRunOrDigest(rx.Conn(), ep.EpisodeID.String(), ep.SourceWatermark, fingerprint)
		if err != nil {
			return err
		}
		if alreadySucceeded || prepared.IsTrivialMicroEpisode() {
			return nil
		}

		if ep.RepositoryInstanceID != nil {
			repositoryName = loadRepositoryDisplayName(rx.Conn(), ep.RepositoryInstanceID.String())
		}
		priorContext = CollectPriorContext(rx, cas, ep)

		persisted, _, err := rx.ReadDailyLLMUsage(ctx, nowUS, job.JobID)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrStore, err)
		}
		dailyUsage = llm.UsageFromDerivationQuota(persisted)
		if fl, ok := ledger.(*llm.FileQuotaLedger); ok && fl != nil {
			dailyUsage = llm.AddUsage(dailyUsage, fl.InteractiveUsage(nowUS))
		}
		episodeSuccesses, err = countEpisodeSucceededRuns(rx.Conn(), ep.EpisodeID.String())
		return err
	})
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ExecuteOutcome{}, ctxErr
		}
		return ExecuteOutcome{}, err
	}
	if staleEpisode {
		return ExecuteOutcome{}, ErrBaseConflict
	}

	// Empty trajectory -> terminal failed/unsupported without LLM calls.
	if prepared == nil || len(prepared.Entries) == 0 || len(prepared.SelectedDirectRefs) == 0 {
		ref := job.TargetRevision
		term := makeTerminalJob(job, "failed", "failed", "unsupported", &ref, nil)
		var leaseLost bool
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			ok, err := liveJobLeaseMatches(tx, job)
			if err != nil {
				return err
			}
			if !ok {
				leaseLost = true
				return nil
			}
			term.UpdatedSeq = tx.Seq()
			return tx.UpsertJob(term)
		}); err != nil {
			return ExecuteOutcome{}, err
		}
		if leaseLost {
			return ExecuteOutcome{}, ErrBaseConflict
		}
		return ExecuteOutcome{Job: term, TerminalReason: "unsupported"}, nil
	}

	// Idempotent no-delta when identical fingerprint already succeeded.
	if alreadySucceeded {
		ref := job.TargetRevision
		term := makeTerminalJob(job, "succeeded", "succeeded", "completed", &ref, nil)
		var leaseLost bool
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			ok, err := liveJobLeaseMatches(tx, job)
			if err != nil {
				return err
			}
			if !ok {
				leaseLost = true
				return nil
			}
			term.UpdatedSeq = tx.Seq()
			return tx.UpsertJob(term)
		}); err != nil {
			return ExecuteOutcome{}, err
		}
		if leaseLost {
			return ExecuteOutcome{}, ErrBaseConflict
		}
		return ExecuteOutcome{Job: term, NoDelta: true, TerminalReason: "completed"}, nil
	}

	// Micro-episode deterministic skip: 0 LLM calls, 0 daily quota consumed!
	if prepared.IsTrivialMicroEpisode() {
		return commitTrivialMicroEpisode(ctx, st, cfg, job, prepared, promptHash, fingerprint, nowUS)
	}

	// Build sorted unique all-episode obs refs for chunked admission checks.
	allEpisodeRefs := make([]string, len(episode.SourceObservationRefs))
	allObsIDs := make([]model.SourceObservationID, len(episode.SourceObservationRefs))
	for i, id := range episode.SourceObservationRefs {
		allEpisodeRefs[i] = id.String()
		allObsIDs[i] = id
	}
	slices.Sort(allEpisodeRefs)
	allEpisodeRefs = slices.Compact(allEpisodeRefs)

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

	checkAdmission := func(admitCtx context.Context) error {
		if err := admitCtx.Err(); err != nil {
			return err
		}
		var denied bool
		err := st.WithReadTx(admitCtx, func(rx *store.ReadTx) error {
			if episode.RepositoryInstanceID != nil {
				b, err := segment.IsRepositoryBlockedInDB(rx.Conn(), episode.RepositoryInstanceID.String())
				if err != nil || b {
					denied = b
					return err
				}
			}
			sup, err := segment.AnyObservationSuppressedInDB(rx.Conn(), allObsIDs)
			if err != nil || sup {
				denied = sup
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

	started := time.Now()
	if err := ctx.Err(); err != nil {
		return ExecuteOutcome{}, err
	}
	if err := checkAdmission(ctx); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ExecuteOutcome{}, ctxErr
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return ExecuteOutcome{}, err
		}
		return ExecuteOutcome{}, ErrBaseConflict
	}

	// Step 4: > 192 KiB selective parallel LLM tool pre-compression!
	maxPreCalls := 0
	if cfg.Llm.DailyCallBudget > dailyUsage.Calls+1 {
		rem := cfg.Llm.DailyCallBudget - (dailyUsage.Calls + 1)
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
		repositoryName,
		priorContext,
		touchedArtifacts,
	)

	estimatedInput := uint64((serializedLen + 3) / 4)
	quotaBlocked := cfg.Llm.EpisodeEnrichment == config.EpisodeEnrichmentOff ||
		episodeSuccesses >= int(cfg.Llm.MaxEpisodeEnrichments) ||
		!llm.QuotaHasPreCallCapacity(cfg.Llm, dailyUsage, satAddU64(estimatedInput, preUsage.InputTokens))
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
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ExecuteOutcome{}, ctxErr
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return ExecuteOutcome{}, err
		}
		return ExecuteOutcome{}, ErrBaseConflict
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

	totalCalls := satAddU32(preUsage.Calls, max(mainUsage.Calls, 1))
	if totalCalls > model.MaxDerivationCalls {
		totalCalls = model.MaxDerivationCalls
	}
	totalWallUS := satAddU64(preUsage.WallTimeUS, mainUsage.WallTimeUS)
	if totalWallUS == 0 {
		totalWallUS = elapsedUS
	}
	totalUsage := llm.Usage{
		InputTokens:  satAddU64(preUsage.InputTokens, mainUsage.InputTokens),
		OutputTokens: satAddU64(preUsage.OutputTokens, mainUsage.OutputTokens),
		Calls:        totalCalls,
		WallTimeUS:   totalWallUS,
	}

	if !llm.QuotaAllowsAdditional(cfg.Llm, dailyUsage, totalUsage) {
		return auditProviderErrorDirect(ctx, st, cfg, job, episode, prepared.SelectedDirectRefs,
			promptHash, fingerprint, model.DerivationBudgetExhausted, totalUsage, nowUS)
	}

	var inputOmission *model.SemanticOmission
	if len(truncatedRefs) > 0 || preCompressed || scaleTrimmed {
		var reason string
		switch {
		case preCompressed && (len(truncatedRefs) > 0 || scaleTrimmed):
			reason = "Large tool-call outputs were pre-compressed and oversized fields were head+tail trimmed within the provider budget."
		case preCompressed:
			reason = "Large tool-call outputs were selectively pre-compressed within the provider budget."
		default:
			reason = "Oversized protected fields were head+tail trimmed within the provider budget."
		}
		inputOmission = &model.SemanticOmission{
			Category:   "episode_input_budget",
			Reason:     reason,
			DirectRefs: codec.NonNilSlice[string]{},
		}
	}

	// Step C: Atomic single-WriteTx commit verifying live episode currency.
	var (
		committedDigest    model.SemanticDigest
		committedRun       model.SemanticDerivationRun
		committedSuccessor model.WorkEpisode
		terminalJob        store.Job
		schemaInvalid      bool
		conflictOnCommit   bool
	)

	err = st.WithWriteTx(ctx, func(tx *store.Tx) error {
		leaseOK, err := liveJobLeaseMatches(tx, job)
		if err != nil {
			return err
		}
		if !leaseOK {
			conflictOnCommit = true
			return nil
		}
		liveEp, found, isCurrent, err := loadEpisodeByRevision(tx.Conn(), episode.RevisionID.String())
		if err != nil {
			return err
		}
		if !found || !isCurrent {
			conflictOnCommit = true
			return nil
		}
		sup, err := segment.AnyObservationSuppressedInDB(tx.Conn(), allObsIDs)
		if err != nil {
			return err
		}
		if sup {
			conflictOnCommit = true
			return nil
		}

		app := MaterializeEpisodeSummary(
			summaryOut,
			liveEp,
			prepared.Entries,
			prepared.SelectedDirectRefs,
			prepared.UserMessageCount,
			prepared.ToolCallRounds,
			nowUS,
			inputOmission,
		)

		digest := buildDigest(liveEp, trigger, prepared.SelectedDirectRefs, app,
			model.DigestStatusLLMEnriched, cfg.Llm.Model, promptHash, job.AlgorithmRevision, job.ConfigHash, fingerprint, nowUS)
		if err := digest.Validate(); err != nil {
			slog.Warn("materialized episode digest failed domain validation",
				"episode_id", liveEp.EpisodeID.String(), "error", err)
			schemaInvalid = true
			return nil
		}

		run, err := buildDerivationRun(liveEp, prepared.SelectedDirectRefs, model.DerivationSucceeded, totalUsage,
			cfg.Llm.Model, promptHash, job.AlgorithmRevision, job.ConfigHash, fingerprint, nowUS)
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
		terminalJob = makeTerminalJob(job, "succeeded", "succeeded", "completed", &digRef, nil)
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
		return auditProviderErrorDirect(ctx, st, cfg, job, episode, prepared.SelectedDirectRefs,
			promptHash, fingerprint, model.DerivationSchemaRejected, totalUsage, nowUS)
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
	termJob := makeTerminalJob(job, "succeeded", "succeeded", "completed", &digRef, nil)

	allObsIDs := make([]model.SourceObservationID, len(prepared.Episode.SourceObservationRefs))
	copy(allObsIDs, prepared.Episode.SourceObservationRefs)

	// Note: intentionally omits derivation_runs row for 0-LLM deterministic micro-episodes
	// so ReadSQLiteDailyLLMUsage consumes literally 0 calls and 0 tokens while the
	// succeeded job releases its SQLite claim reservation and semantic_digests records
	// the DeterministicOnly digest & fingerprint idempotently.
	var conflictOnCommit bool
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		leaseOK, err := liveJobLeaseMatches(tx, job)
		if err != nil {
			return err
		}
		if !leaseOK {
			conflictOnCommit = true
			return nil
		}
		_, found, isCurrent, err := loadEpisodeByRevision(tx.Conn(), prepared.Episode.RevisionID.String())
		if err != nil {
			return err
		}
		if !found || !isCurrent {
			conflictOnCommit = true
			return nil
		}
		sup, err := segment.AnyObservationSuppressedInDB(tx.Conn(), allObsIDs)
		if err != nil {
			return err
		}
		if sup {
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
	termJob := makeTerminalJob(job, "failed", "failed", reason, &runRef, backoff)

	var leaseLost bool
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		leaseOK, err := liveJobLeaseMatches(tx, job)
		if err != nil {
			return err
		}
		if !leaseOK {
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
	if stmt, _, prepErr := tx.Conn().Prepare(`SELECT started_at_us, ended_at_us FROM work_episodes WHERE revision_id = ?`); prepErr == nil {
		stmt.BindText(1, prev.RevisionID.String())
		if stmt.Step() {
			if stmt.ColumnType(0) != sqlite3.NULL {
				v := stmt.ColumnInt64(0)
				startedAt = &v
			}
			if stmt.ColumnType(1) != sqlite3.NULL {
				v := stmt.ColumnInt64(1)
				endedAt = &v
			}
		}
		stmt.Close()
	}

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
	stmt, _, err := r.Conn().Prepare(`
		SELECT doc_id
		FROM search_docs
		WHERE (doc_id = ?
		       OR candidate_id = ?
		       OR (object_kind = 'work_episode' AND source_ref = ? AND currentness = 'current'))
		  AND doc_id <> ?
		  AND (candidate_id IS NULL OR candidate_id <> ?)
		ORDER BY doc_id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("%w: prepare episode search_docs lookup: %v", ErrStore, err)
	}
	defer stmt.Close()
	stmt.BindText(1, prevRevID)
	stmt.BindText(2, prevRevID)
	stmt.BindText(3, episodeID)
	stmt.BindText(4, succRevID)
	stmt.BindText(5, succRevID)
	var ids []string
	for stmt.Step() {
		ids = append(ids, stmt.ColumnText(0))
	}
	if err := stmt.Err(); err != nil {
		return nil, fmt.Errorf("%w: scan episode search_docs lookup: %v", ErrStore, err)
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

func buildDigestSearchText(d model.SemanticDigest) string {
	var parts []string
	parts = append(parts, d.SemanticDigestID.String())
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
	return strings.TrimSpace(strings.Join(parts, "\n"))
}

func buildEpisodeSearchText(ep model.WorkEpisode, d model.SemanticDigest) string {
	var parts []string
	parts = append(parts, ep.EpisodeID.String(), ep.PhaseContract.PhaseLabel, ep.PhaseContract.LocalGoal)
	parts = append(parts, "digest:"+d.SemanticDigestID.String())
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
	parts = append(parts, ep.OpenLoops...)
	return strings.TrimSpace(strings.Join(parts, "\n"))
}

// --- SQL Query Helpers ---

func loadEpisodeSourceRecords(conn *sqlite3.Conn, obsRefs []model.SourceObservationID) ([]store.SourceRecord, error) {
	ids := make([]string, len(obsRefs))
	for i, id := range obsRefs {
		ids[i] = id.String()
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)

	out := make([]store.SourceRecord, 0, len(ids))
	for i := 0; i < len(ids); i += AdmissionChunkSize {
		end := min(i+AdmissionChunkSize, len(ids))
		chunk := ids[i:end]
		stmt, _, err := conn.Prepare(`
			SELECT source_observation_id, source_receipt_id, source_instance_id, source_revision,
			       source_record_identity, source_session_ref, source_kind, observation_role, archive_mode,
			       source_sequence, source_sequence_origin, close_watermark, byte_start, byte_end,
			       cas_ref, protected_length, original_length, event_time_us, recorded_at_us,
			       repository_id, worktree_id, task_id,
			       has_unsupported_class, has_lifecycle, is_weak_session_import,
			       surface_text, surface_span_hash, suppression_ref_hash, surface_seq,
			       updated_seq, receipt_json, observation_json, surface_json
			FROM source_records
			WHERE source_observation_id IN (` + sqlPlaceholders(len(chunk)) + `)
		`)
		if err != nil {
			return nil, fmt.Errorf("%w: prepare episode source_records: %v", ErrStore, err)
		}
		for j, id := range chunk {
			stmt.BindText(j+1, id)
		}
		for stmt.Step() {
			out = append(out, segment.ScanSourceRecordRow(stmt))
		}
		stepErr := stmt.Err()
		stmt.Close()
		if stepErr != nil {
			return nil, fmt.Errorf("%w: scan episode source_records: %v", ErrStore, stepErr)
		}
	}
	return out, nil
}

func loadEpisodeByRevision(conn *sqlite3.Conn, revID string) (model.WorkEpisode, bool, bool, error) {
	stmt, _, err := conn.Prepare(`SELECT is_current, payload_json FROM work_episodes WHERE revision_id = ?`)
	if err != nil {
		return model.WorkEpisode{}, false, false, fmt.Errorf("%w: query episode revision: %v", ErrStore, err)
	}
	defer stmt.Close()
	stmt.BindText(1, revID)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return model.WorkEpisode{}, false, false, fmt.Errorf("%w: scan episode revision: %v", ErrStore, err)
		}
		return model.WorkEpisode{}, false, false, nil
	}
	isCurrent := stmt.ColumnInt64(0) != 0
	var ep model.WorkEpisode
	if err := json.Unmarshal([]byte(stmt.ColumnText(1)), &ep); err != nil {
		return model.WorkEpisode{}, false, false, fmt.Errorf("%w: decode episode payload: %v", ErrStore, err)
	}
	return ep, true, isCurrent, nil
}

func loadSemanticDigestByID(conn *sqlite3.Conn, digestID string) *model.SemanticDigest {
	stmt, _, err := conn.Prepare(`SELECT payload_json FROM semantic_digests WHERE semantic_digest_id = ?`)
	if err != nil {
		return nil
	}
	defer stmt.Close()
	stmt.BindText(1, digestID)
	if !stmt.Step() {
		return nil
	}
	var d model.SemanticDigest
	if json.Unmarshal([]byte(stmt.ColumnText(0)), &d) != nil {
		return nil
	}
	return &d
}

func loadRepositoryDisplayName(conn *sqlite3.Conn, repoID string) *string {
	stmt, _, err := conn.Prepare(`SELECT current_path FROM repositories WHERE repository_id = ?`)
	if err != nil {
		return nil
	}
	defer stmt.Close()
	stmt.BindText(1, repoID)
	if !stmt.Step() {
		return nil
	}
	rawPath := strings.TrimRight(stmt.ColumnText(0), `/\`)
	if rawPath == "" {
		return nil
	}
	base := filepath.Base(rawPath)
	clean := SanitizeSingleLineText(base, 128)
	if clean == "" || clean == "." || clean == "/" {
		return nil
	}
	return &clean
}

func hasSucceededRunOrDigest(conn *sqlite3.Conn, episodeID string, toWatermark uint64, fingerprint [32]byte) (bool, error) {
	rStmt, _, err := conn.Prepare(`
		SELECT 1 FROM derivation_runs
		WHERE status = 'succeeded' AND fingerprint = ?
		LIMIT 1
	`)
	if err != nil {
		return false, fmt.Errorf("%w: query derivation_runs fingerprint: %v", ErrStore, err)
	}
	rStmt.BindBlob(1, fingerprint[:])
	found := rStmt.Step()
	rErr := rStmt.Err()
	rStmt.Close()
	if rErr != nil {
		return false, fmt.Errorf("%w: scan derivation_runs fingerprint: %v", ErrStore, rErr)
	}
	if found {
		return true, nil
	}

	dStmt, _, err := conn.Prepare(`
		SELECT payload_json FROM semantic_digests
		WHERE episode_id = ? AND to_watermark = ? AND status IN ('llm_enriched', 'deterministic_only')
	`)
	if err != nil {
		return false, fmt.Errorf("%w: query semantic_digests fingerprint: %v", ErrStore, err)
	}
	defer dStmt.Close()
	dStmt.BindText(1, episodeID)
	dStmt.BindInt64(2, int64(toWatermark))
	for dStmt.Step() {
		var d model.SemanticDigest
		if json.Unmarshal([]byte(dStmt.ColumnText(0)), &d) == nil && d.JobFingerprint == fingerprint {
			return true, nil
		}
	}
	return false, dStmt.Err()
}

func countEpisodeSucceededRuns(conn *sqlite3.Conn, episodeID string) (int, error) {
	stmt, _, err := conn.Prepare(`
		SELECT COUNT(*) FROM derivation_runs
		WHERE episode_id = ? AND status = 'succeeded'
	`)
	if err != nil {
		return 0, fmt.Errorf("%w: count episode runs: %v", ErrStore, err)
	}
	defer stmt.Close()
	stmt.BindText(1, episodeID)
	if !stmt.Step() {
		return 0, stmt.Err()
	}
	return int(stmt.ColumnInt64(0)), nil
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

func makeTerminalJob(job store.Job, state, outcome, reason string, resultRef *string, backoffUntilUS *int64) store.Job {
	out := job
	out.State = state
	out.LeaseUntilUS = nil
	out.BackoffUntilUS = backoffUntilUS
	out.UpdatedSeq = 0
	raw, _ := codec.MarshalCanonical(segment.JobTerminalAudit{
		Outcome:   outcome,
		Reason:    reason,
		ResultRef: resultRef,
	})
	s := string(raw)
	out.TerminalJSON = &s
	return out
}

func scanJobFromStmt(stmt *sqlite3.Stmt) store.Job {
	var j store.Job
	j.JobID = stmt.ColumnText(0)
	j.IdempotencyKey = stmt.ColumnText(1)
	j.Kind = stmt.ColumnText(2)
	j.TargetRevision = stmt.ColumnText(3)
	j.TargetWatermark = stmt.ColumnInt64(4)
	j.TargetGeneration = stmt.ColumnInt64(5)
	j.AlgorithmRevision = stmt.ColumnText(6)
	if stmt.ColumnType(7) != sqlite3.NULL {
		s := stmt.ColumnText(7)
		j.ModelID = &s
	}
	j.Priority = stmt.ColumnInt64(8)
	j.State = stmt.ColumnText(9)
	j.Attempt = stmt.ColumnInt64(10)
	if stmt.ColumnType(11) != sqlite3.NULL {
		v := stmt.ColumnInt64(11)
		j.LeaseUntilUS = &v
	}
	if stmt.ColumnType(12) != sqlite3.NULL {
		v := stmt.ColumnInt64(12)
		j.BackoffUntilUS = &v
	}
	cfgBlob := stmt.ColumnRawBlob(13)
	if len(cfgBlob) == 32 {
		copy(j.ConfigHash[:], cfgBlob)
	}
	j.BudgetJSON = stmt.ColumnText(14)
	if stmt.ColumnType(15) != sqlite3.NULL {
		s := stmt.ColumnText(15)
		j.TerminalJSON = &s
	}
	j.OccurredAtUS = stmt.ColumnInt64(16)
	j.UpdatedSeq = stmt.ColumnInt64(17)
	return j
}

func sqlPlaceholders(n int) string {
	if n <= 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(n*2 - 1)
	b.WriteByte('?')
	for i := 1; i < n; i++ {
		b.WriteString(",?")
	}
	return b.String()
}

func satMulU64(a, b uint64) uint64 {
	if a == 0 || b == 0 {
		return 0
	}
	if a > math.MaxUint64/b {
		return math.MaxUint64
	}
	return a * b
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

func clampU64(v, lo, hi uint64) uint64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
