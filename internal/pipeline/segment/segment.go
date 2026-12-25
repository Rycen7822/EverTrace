package segment

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/ncruces/go-sqlite3"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

// SegmentationBudget builds the durable job budget for either LLM-backed or
// deterministic-fallback session segmentation.
func SegmentationBudget(llmCfg config.LlmConfig, maxWallTime time.Duration, useLLM bool) (llm.JobBudget, error) {
	maxItems := uint32(64)
	maxBytes := uint64(128 * 1024)
	if !useLLM {
		return llm.JobBudget{
			MaxItems:      &maxItems,
			MaxBytes:      &maxBytes,
			MaxWallTimeMs: DeterministicWallTimeMs,
		}, nil
	}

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

	inTok := clampU64(llmCfg.DailyInputTokenBudget, 1, BoundaryMaxInputTokens)
	outTok := clampU64(llmCfg.DailyOutputTokenBudget, 1, BoundaryMaxOutputTokens)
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

// ForcesDeterministicFallback reports whether buffer must make deterministic
// progress even when LLM is disabled, over daily quota, or backed off.
func ForcesDeterministicFallback(buf *UncutBuffer, cfg config.SessionSegmentationConfig) bool {
	if buf == nil {
		return false
	}
	return buf.IsFinal || buf.TotalUncutMessages >= int(cfg.MaxBufferMessages)
}

// RetryBackoffUS computes exponential retry backoff:
// delay = min(5s * 2^min(max(attempt-1, 0), 6), 300s).
func RetryBackoffUS(attempt uint32, nowUS int64) int64 {
	shift := uint32(0)
	if attempt > 1 {
		shift = min(attempt-1, 6)
	}
	delay := min(int64(5_000_000)<<shift, MaxBackoffUS)
	if math.MaxInt64-nowUS < delay {
		return math.MaxInt64
	}
	return nowUS + delay
}

// JobIdempotencyKey constructs the canonical idempotency key for a segmentation trigger.
func JobIdempotencyKey(sessionID string, firstObs model.SourceObservationID, kind TriggerKind) string {
	return fmt.Sprintf("%s:%s:%s:%s", JobKind, sessionID, firstObs.String(), kind.Tag())
}

// ParseKeyFirstObs parses the expected first obs: ID from a segmentation job's idempotency_key.
func ParseKeyFirstObs(job store.Job) (model.SourceObservationID, bool) {
	prefix := fmt.Sprintf("%s:%s:", JobKind, job.TargetRevision)
	tail, ok := strings.CutPrefix(job.IdempotencyKey, prefix)
	if !ok {
		return "", false
	}
	idx := strings.LastIndexByte(tail, ':')
	if idx <= 0 {
		return "", false
	}
	obsStr := tail[:idx]
	tag := tail[idx+1:]
	if tag != "final" && tag != "batch" && tag != "quiet" {
		return "", false
	}
	obsID, err := model.ParseSourceObservationID(obsStr)
	if err != nil {
		return "", false
	}
	return obsID, true
}

// TriggerForBuffer selects the highest-priority active trigger:
// FinalFlush > BatchThreshold > QuietWindow.
func TriggerForBuffer(buf *UncutBuffer, cfg config.SessionSegmentationConfig, nowUS int64) (TriggerKind, bool) {
	if buf == nil || len(buf.Items) == 0 {
		return 0, false
	}
	if buf.IsFinal {
		return TriggerFinalFlush, true
	}
	if len(buf.BoundaryMessages) == 0 {
		return 0, false
	}
	if buf.TotalUncutMessages >= int(cfg.BatchMessages) {
		return TriggerBatchThreshold, true
	}
	if rem, ok := QuietRemainingUS(buf, cfg, nowUS); ok && rem <= 0 {
		return TriggerQuietWindow, true
	}
	return 0, false
}

// QuietRemainingUS returns microseconds remaining until the quiet window elapses.
func QuietRemainingUS(buf *UncutBuffer, cfg config.SessionSegmentationConfig, nowUS int64) (int64, bool) {
	if buf == nil || len(buf.BoundaryMessages) == 0 || buf.IsFinal {
		return 0, false
	}
	secs := cfg.QuietWindow.Seconds()
	var quietUS int64
	if secs >= uint64(math.MaxInt64/1_000_000) {
		quietUS = math.MaxInt64
	} else {
		quietUS = int64(secs) * 1_000_000
	}
	dueUS := satAddI64(buf.LatestRecordedAtUS, quietUS)
	return dueUS - nowUS, true
}

// BoundaryInputForBuffer builds the LLM boundary detection input.
// CRITICAL: is_final sent to LLM is `buf.IsFinal && !buf.WindowTruncatedByCap`
// so a 96 KiB capped window preserves a rolling tail rather than forcing a mid-topic cut.
func BoundaryInputForBuffer(buf *UncutBuffer) llm.BoundaryInput {
	msgs := make([]llm.BoundaryMessageInput, len(buf.BoundaryMessages))
	copy(msgs, buf.BoundaryMessages)
	return llm.BoundaryInput{
		SessionID: buf.SessionID,
		IsFinal:   buf.IsFinal && !buf.WindowTruncatedByCap,
		Messages:  msgs,
	}
}

func fallbackCutDecision(buf *UncutBuffer, endMsgIdx uint32) llm.BoundaryDecision {
	goal := "Session work segment"
	if len(buf.BoundaryMessages) > 0 {
		clipped, _ := BoundedProtectedTextWithLimit(buf.BoundaryMessages[0].Text, fallbackGoalBytes)
		if strings.TrimSpace(clipped) != "" {
			goal = clipped
		}
	}
	return llm.BoundaryDecision{
		Segments: []llm.SessionBoundarySegment{
			{
				EndMsgIdx:  endMsgIdx,
				PhaseKind:  model.PhaseUnknown,
				PhaseLabel: "session-segment",
				LocalGoal:  goal,
			},
		},
		TailStartMsgIdx: endMsgIdx,
	}
}

// EnsureCappedProgress breaks potential deadlocks when the LLM returns segments=[]
// on a capped buffer (96 KiB cap or >= max_buffer_messages): cuts at the last
// user message index > 0 (leaving the trailing user turn open), or falls back to
// cutting all messages in the window if no user cut exists.
func EnsureCappedProgress(
	buf *UncutBuffer,
	decision llm.BoundaryDecision,
	cfg config.SessionSegmentationConfig,
) llm.BoundaryDecision {
	if buf == nil {
		return decision
	}
	atCap := buf.WindowTruncatedByCap || buf.TotalUncutMessages >= int(cfg.MaxBufferMessages)
	if len(decision.Segments) > 0 || !atCap || len(buf.BoundaryMessages) == 0 {
		return decision
	}
	for i := len(buf.BoundaryMessages) - 1; i > 0; i-- {
		if buf.BoundaryMessages[i].Role == "user" {
			return fallbackCutDecision(buf, uint32(i))
		}
	}
	return DeterministicBoundaryDecision(buf, cfg)
}

// DeterministicBoundaryDecision produces a fallback single-segment cut when the
// buffer is final or capped, or an empty decision otherwise.
func DeterministicBoundaryDecision(buf *UncutBuffer, cfg config.SessionSegmentationConfig) llm.BoundaryDecision {
	if buf == nil {
		return llm.BoundaryDecision{Segments: []llm.SessionBoundarySegment{}}
	}
	msgCount := uint32(len(buf.BoundaryMessages))
	if msgCount > 0 && (buf.IsFinal || buf.WindowTruncatedByCap || buf.TotalUncutMessages >= int(cfg.MaxBufferMessages)) {
		return fallbackCutDecision(buf, msgCount)
	}
	return llm.BoundaryDecision{
		Segments:        []llm.SessionBoundarySegment{},
		TailStartMsgIdx: 0,
	}
}

// ChunkObservations splits items into chunks of at most cap items (default 2048),
// preferring to cut backwards on a "user" message boundary in [3/4*cap .. cap)
// (i.e. [1536..2048) for cap=2048) before falling back to a hard cut at cap.
func ChunkObservations(items []BufferItem, cap int) [][]BufferItem {
	if cap <= 0 {
		cap = MaxEpisodeObservations
	}
	if len(items) <= cap {
		if len(items) == 0 {
			return nil
		}
		return [][]BufferItem{items}
	}
	minSplit := (cap * 3) / 4
	out := make([][]BufferItem, 0, (len(items)+cap-1)/cap)
	start := 0
	for start < len(items) {
		remaining := len(items) - start
		if remaining <= cap {
			out = append(out, items[start:])
			break
		}
		endMax := start + cap
		searchLo := start + minSplit
		cut := endMax
		for idx := endMax - 1; idx >= searchLo; idx-- {
			if items[idx].Kind.IsMessage && items[idx].Kind.Role == "user" {
				cut = idx
				break
			}
		}
		out = append(out, items[start:cut])
		start = cut
	}
	return out
}

func chunkItemsIntoSlices(
	items []BufferItem,
	fallbackWorktree model.WorktreeID,
	phaseKind model.PhaseKind,
	phaseLabel string,
	localGoal string,
) ([]CutSlice, error) {
	chunks := ChunkObservations(items, MaxEpisodeObservations)
	slicesOut := make([]CutSlice, 0, len(chunks))
	for _, chunk := range chunks {
		refs := make([]model.SourceObservationID, 0, len(chunk))
		var maxSeq int64
		var startedAt, endedAt int64
		for i := range chunk {
			refs = append(refs, chunk[i].ObsID)
			if chunk[i].UpdatedSeq > maxSeq {
				maxSeq = chunk[i].UpdatedSeq
			}
			ts := chunk[i].EventTimeUS
			if ts <= 0 {
				ts = chunk[i].RecordedAtUS
			}
			if i == 0 || (ts > 0 && (startedAt == 0 || ts < startedAt)) {
				startedAt = ts
			}
			if ts > endedAt {
				endedAt = ts
			}
		}
		if maxSeq <= 0 {
			return nil, ErrInvalidInput
		}
		slices.Sort(refs)
		refs = slices.Compact(refs)

		wt := fallbackWorktree
		if len(chunk) > 0 {
			wt = chunk[len(chunk)-1].WorktreeID
		}
		slicesOut = append(slicesOut, CutSlice{
			PhaseKind:             phaseKind,
			PhaseLabel:            phaseLabel,
			LocalGoal:             localGoal,
			SourceObservationRefs: refs,
			SourceWatermark:       uint64(maxSeq),
			WorktreeID:            wt,
			StartedAtUS:           startedAt,
			EndedAtUS:             endedAt,
		})
	}
	return slicesOut, nil
}

// ApplyCuts translates a validated BoundaryDecision into episode slices chunked
// to <= 2048 observations, including trailing tool-result flush ("session-tool-remainder").
func ApplyCuts(buf *UncutBuffer, decision llm.BoundaryDecision) ([]CutSlice, error) {
	if buf == nil {
		return nil, ErrInvalidInput
	}
	// Trailing tool-result flush when no conversational messages remain in final buffer.
	if len(buf.BoundaryMessages) == 0 {
		if !buf.IsFinal || len(buf.Items) == 0 || len(decision.Segments) > 0 {
			return nil, ErrInvalidInput
		}
		return chunkItemsIntoSlices(
			buf.Items,
			buf.WorktreeID,
			model.PhaseUnknown,
			"session-tool-remainder",
			"Session tool outputs before close",
		)
	}

	msgCount := uint32(len(buf.BoundaryMessages))
	effectiveFinal := buf.IsFinal && !buf.WindowTruncatedByCap
	if err := decision.Validate(msgCount, effectiveFinal); err != nil {
		return nil, ErrInvalidInput
	}
	if len(decision.Segments) == 0 {
		return nil, nil
	}

	var out []CutSlice
	startPos := 0
	for _, seg := range decision.Segments {
		endMsgIdx := int(seg.EndMsgIdx)
		endPos := len(buf.Items)
		if endMsgIdx < len(buf.MessagePositions) {
			endPos = buf.MessagePositions[endMsgIdx]
		}
		if endPos <= startPos || endPos > len(buf.Items) {
			return nil, ErrInvalidInput
		}
		phaseLabel, _ := BoundedProtectedTextWithLimit(seg.PhaseLabel, maxPhaseLabelBytes)
		localGoal, _ := BoundedProtectedTextWithLimit(seg.LocalGoal, maxLocalGoalBytes)
		if strings.TrimSpace(phaseLabel) == "" || strings.TrimSpace(localGoal) == "" {
			return nil, ErrInvalidInput
		}
		chunkSlices, err := chunkItemsIntoSlices(
			buf.Items[startPos:endPos],
			buf.WorktreeID,
			seg.PhaseKind,
			phaseLabel,
			localGoal,
		)
		if err != nil {
			return nil, err
		}
		out = append(out, chunkSlices...)
		startPos = endPos
	}
	return out, nil
}

// --- Job Planning, Quiet-Window Wake Calculation & Execution ---

type coveredKey struct {
	idempotencyKey string
	generation     int64
}

type coveredJobsState struct {
	activeSessions      map[string]struct{}
	deferredLLMSessions map[string]struct{}
	covered             map[coveredKey]struct{}
}

func loadCoveredSessionJobs(conn *sqlite3.Conn, effectiveConfigHash [32]byte, nowUS int64) (coveredJobsState, error) {
	state := coveredJobsState{
		activeSessions:      make(map[string]struct{}),
		deferredLLMSessions: make(map[string]struct{}),
		covered:             make(map[coveredKey]struct{}),
	}
	stmt, _, err := conn.Prepare(`
		SELECT idempotency_key, target_revision, target_generation, model_id, state, backoff_until_us, config_hash
		FROM jobs
		WHERE kind = ?
	`)
	if err != nil {
		return state, fmt.Errorf("%w: query segmentation jobs: %v", ErrStore, err)
	}
	defer stmt.Close()
	stmt.BindText(1, JobKind)

	for stmt.Step() {
		idem := stmt.ColumnText(0)
		targetSession := stmt.ColumnText(1)
		gen := stmt.ColumnInt64(2)
		hasModel := stmt.ColumnType(3) != sqlite3.NULL
		jobState := stmt.ColumnText(4)
		var hasBackoff bool
		var backoffUntil int64
		if stmt.ColumnType(5) != sqlite3.NULL {
			hasBackoff = true
			backoffUntil = stmt.ColumnInt64(5)
		}
		cfgBlob := stmt.ColumnRawBlob(6)

		isDeferredLLM := jobState == "queued" && hasModel && hasBackoff && backoffUntil > nowUS
		if isDeferredLLM {
			state.deferredLLMSessions[targetSession] = struct{}{}
		} else if jobState == "queued" || jobState == "leased" {
			state.activeSessions[targetSession] = struct{}{}
		}
		if len(cfgBlob) == 32 && slices.Equal(cfgBlob, effectiveConfigHash[:]) {
			state.covered[coveredKey{idempotencyKey: idem, generation: gen}] = struct{}{}
		}
	}
	if err := stmt.Err(); err != nil {
		return state, fmt.Errorf("%w: scan segmentation jobs: %v", ErrStore, err)
	}
	return state, nil
}

func selectTriggerForBuffer(
	buf *UncutBuffer,
	cfg config.SessionSegmentationConfig,
	nowUS int64,
	covered map[coveredKey]struct{},
) (TriggerKind, bool) {
	if buf == nil || len(buf.Items) == 0 {
		return 0, false
	}
	firstObs := buf.Items[0].ObsID
	gen := max(buf.MaxUpdatedSeq(), int64(1))
	primary, ok := TriggerForBuffer(buf, cfg, nowUS)
	if !ok {
		return 0, false
	}
	primaryKey := coveredKey{idempotencyKey: JobIdempotencyKey(buf.SessionID, firstObs, primary), generation: gen}
	if _, already := covered[primaryKey]; !already {
		return primary, true
	}
	// BatchThreshold -> QuietWindow promotion: if BatchThreshold was already tried
	// (e.g. LLM returned segments=[] because task was ongoing) and quiet window has now
	// elapsed, promote to QuietWindow!
	if primary == TriggerBatchThreshold {
		if rem, hasRem := QuietRemainingUS(buf, cfg, nowUS); hasRem && rem <= 0 {
			quietKey := coveredKey{
				idempotencyKey: JobIdempotencyKey(buf.SessionID, firstObs, TriggerQuietWindow),
				generation:     gen,
			}
			if _, alreadyQuiet := covered[quietKey]; !alreadyQuiet {
				return TriggerQuietWindow, true
			}
		}
	}
	return 0, false
}

// NextQuietWakeDelay calculates the soonest wake delay across all uncut sessions
// waiting on a quiet window (including BatchThreshold -> QuietWindow promotions).
func NextQuietWakeDelay(
	r store.Reader,
	cas CASReader,
	cfg config.SessionSegmentationConfig,
	effectiveConfigHash [32]byte,
	nowUS int64,
) (time.Duration, bool, error) {
	sessions, err := listDistinctReceiptSessions(r.Conn())
	if err != nil {
		return 0, false, err
	}
	if len(sessions) == 0 {
		return 0, false, nil
	}
	coveredState, err := loadCoveredSessionJobs(r.Conn(), effectiveConfigHash, nowUS)
	if err != nil {
		return 0, false, err
	}

	var minDelay time.Duration
	hasMin := false
	for _, sid := range sessions {
		if _, active := coveredState.activeSessions[sid]; active {
			continue
		}
		if _, deferred := coveredState.deferredLLMSessions[sid]; deferred {
			continue
		}
		buf, err := DeriveSessionBuffer(r, cas, sid, cfg)
		if err != nil {
			return 0, false, err
		}
		if buf == nil || buf.IsFinal || len(buf.Items) == 0 {
			continue
		}
		firstObs := buf.Items[0].ObsID
		gen := max(buf.MaxUpdatedSeq(), int64(1))
		primary, hasTrigger := TriggerForBuffer(buf, cfg, nowUS)

		waitingForQuiet := false
		if !hasTrigger {
			waitingForQuiet = true
		} else if primary == TriggerBatchThreshold {
			batchKey := coveredKey{idempotencyKey: JobIdempotencyKey(sid, firstObs, TriggerBatchThreshold), generation: gen}
			quietKey := coveredKey{idempotencyKey: JobIdempotencyKey(sid, firstObs, TriggerQuietWindow), generation: gen}
			_, batchCovered := coveredState.covered[batchKey]
			_, quietCovered := coveredState.covered[quietKey]
			waitingForQuiet = batchCovered && !quietCovered
		}
		if !waitingForQuiet {
			continue
		}
		if remUS, ok := QuietRemainingUS(buf, cfg, nowUS); ok && remUS > 0 {
			d := time.Duration(remUS) * time.Microsecond
			if !hasMin || d < minDelay {
				minDelay = d
				hasMin = true
			}
		}
	}
	return minDelay, hasMin, nil
}

// JobTargetIsCurrent checks whether job still matches the current uncut buffer head
// and watermark for its session.
func JobTargetIsCurrent(
	r store.Reader,
	cas CASReader,
	job store.Job,
	cfg config.SessionSegmentationConfig,
	effectiveConfigHash [32]byte,
) (bool, error) {
	if job.Kind != JobKind ||
		job.AlgorithmRevision != JobKind ||
		job.ConfigHash != effectiveConfigHash ||
		job.TargetGeneration != max(job.TargetWatermark, int64(1)) {
		return false, nil
	}
	expectedFirstObs, ok := ParseKeyFirstObs(job)
	if !ok {
		return false, nil
	}
	buf, err := DeriveSessionBuffer(r, cas, job.TargetRevision, cfg)
	if err != nil {
		return false, err
	}
	if buf == nil || len(buf.Items) == 0 {
		return false, nil
	}
	return buf.MaxUpdatedSeq() == job.TargetWatermark && buf.Items[0].ObsID == expectedFirstObs, nil
}

// PlanJobs inspects all sessions with uncut observations and produces up to limit
// queued session_episode_segmentation_v1 jobs (using deterministic fallback on
// final/capped buffers even when LLM is disabled, backed off, or over daily quota).
func PlanJobs(
	ctx context.Context,
	st *store.Store,
	cas CASReader,
	cfg config.Config,
	ledger llm.QuotaLedger,
	effectiveConfigHash [32]byte,
	nowUS int64,
	limit int,
	llmAvailable bool,
	access AccessChecker,
) ([]store.Job, error) {
	if limit <= 0 {
		return nil, nil
	}
	var candidates []*UncutBuffer
	var coveredState coveredJobsState
	var dailyUsage llm.Usage

	err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		sessions, err := listDistinctReceiptSessions(rx.Conn())
		if err != nil {
			return err
		}
		coveredState, err = loadCoveredSessionJobs(rx.Conn(), effectiveConfigHash, nowUS)
		if err != nil {
			return err
		}
		for _, sid := range sessions {
			buf, err := DeriveSessionBuffer(rx, cas, sid, cfg.Segmentation)
			if err != nil {
				return err
			}
			if buf != nil {
				candidates = append(candidates, buf)
			}
		}
		if llmAvailable && cfg.Llm.Enabled {
			persisted, _, err := rx.ReadDailyLLMUsage(ctx, nowUS, "")
			if err != nil {
				return fmt.Errorf("%w: read daily usage: %v", ErrStore, err)
			}
			dailyUsage = llm.UsageFromDerivationQuota(persisted)
			if fl, ok := ledger.(*llm.FileQuotaLedger); ok && fl != nil {
				dailyUsage = llm.AddUsage(dailyUsage, fl.InteractiveUsage(nowUS))
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(candidates) == 0 {
		return nil, nil
	}

	maxWallTime := cfg.Dreaming.MaxWallTime.Duration()
	if maxWallTime <= 0 {
		maxWallTime = 10 * time.Minute
	}
	canUseLLM := llmAvailable && cfg.Llm.Enabled

	planned := make([]store.Job, 0, min(limit, len(candidates)))
	for _, buf := range candidates {
		if _, active := coveredState.activeSessions[buf.SessionID]; active {
			continue
		}
		forcedFallback := ForcesDeterministicFallback(buf, cfg.Segmentation)
		if _, deferred := coveredState.deferredLLMSessions[buf.SessionID]; deferred && !forcedFallback {
			continue
		}
		if len(buf.Items) == 0 {
			continue
		}
		firstObs := buf.Items[0].ObsID
		maxSeq := buf.MaxUpdatedSeq()
		gen := max(maxSeq, int64(1))
		trigger, ok := selectTriggerForBuffer(buf, cfg.Segmentation, nowUS, coveredState.covered)
		if !ok {
			continue
		}
		idemKey := JobIdempotencyKey(buf.SessionID, firstObs, trigger)

		useLLM := canUseLLM && len(buf.BoundaryMessages) > 0
		if useLLM {
			probeBudget, err := SegmentationBudget(cfg.Llm, maxWallTime, true)
			if err != nil {
				return nil, err
			}
			need := llm.ClaimReservation(probeBudget)
			if !llm.QuotaAllowsAdditional(cfg.Llm, dailyUsage, need) {
				if forcedFallback {
					useLLM = false
				} else {
					continue
				}
			}
		}
		if !useLLM && !forcedFallback {
			continue
		}

		// Optional external access policy verification.
		if access != nil {
			repoOK, err := access.RepositoryAllowed(ctx, buf.RepositoryID)
			if err != nil {
				return nil, err
			}
			if !repoOK {
				continue
			}
			obsIDs := make([]model.SourceObservationID, len(buf.Items))
			for i := range buf.Items {
				obsIDs[i] = buf.Items[i].ObsID
			}
			obsOK, err := access.ObservationsAllowed(ctx, obsIDs)
			if err != nil {
				return nil, err
			}
			if !obsOK {
				continue
			}
		}

		budget, err := SegmentationBudget(cfg.Llm, maxWallTime, useLLM)
		if err != nil {
			return nil, err
		}
		budgetBytes, err := codec.MarshalCanonical(budget)
		if err != nil {
			return nil, err
		}
		var modelID *string
		if useLLM {
			m := cfg.Llm.Model
			modelID = &m
			dailyUsage = llm.AddUsage(dailyUsage, llm.ClaimReservation(budget))
		}
		job := store.Job{
			JobID:             model.NewJobID().String(),
			IdempotencyKey:    idemKey,
			Kind:              JobKind,
			TargetRevision:    buf.SessionID,
			TargetWatermark:   maxSeq,
			TargetGeneration:  gen,
			AlgorithmRevision: JobKind,
			ModelID:           modelID,
			Priority:          JobPriority,
			State:             "queued",
			Attempt:           1,
			ConfigHash:        effectiveConfigHash,
			BudgetJSON:        string(budgetBytes),
			OccurredAtUS:      nowUS,
		}
		coveredState.covered[coveredKey{idempotencyKey: idemKey, generation: gen}] = struct{}{}
		coveredState.activeSessions[buf.SessionID] = struct{}{}
		planned = append(planned, job)
		if len(planned) >= limit {
			break
		}
	}
	return planned, nil
}

// ExecuteJob executes one leased session_episode_segmentation_v1 job end-to-end:
//   1. Reads UncutBuffer in a short ReadTx and releases the connection BEFORE HTTP.
//   2. Runs LLM boundary detection (with pre-HTTP admission) or deterministic fallback.
//   3. Enforces EnsureCappedProgress, trailing tool-result flush, and 2048-obs chunking.
//   4. Persists Task, Workstream, closed WorkEpisodes, episode_sessions, search_docs,
//      and terminal Job state atomically in one WriteTx, then settles non-synthesis quota.
func ExecuteJob(
	ctx context.Context,
	st *store.Store,
	client llm.SemanticClient,
	ledger llm.QuotaLedger,
	cas CASReader,
	cfg config.Config,
	job store.Job,
	effectiveConfigHash [32]byte,
	nowUS int64,
	access AccessChecker,
) (ExecuteOutcome, error) {
	if st == nil {
		return ExecuteOutcome{}, ErrInvalidInput
	}

	var buf *UncutBuffer
	var targetCurrent bool
	err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		if job.Kind != JobKind ||
			job.AlgorithmRevision != JobKind ||
			job.ConfigHash != effectiveConfigHash ||
			job.TargetGeneration != max(job.TargetWatermark, int64(1)) {
			targetCurrent = false
			return nil
		}
		expectedFirstObs, ok := ParseKeyFirstObs(job)
		if !ok {
			targetCurrent = false
			return nil
		}
		var err error
		buf, err = DeriveSessionBuffer(rx, cas, job.TargetRevision, cfg.Segmentation)
		if err != nil {
			return err
		}
		if buf == nil || len(buf.Items) == 0 {
			targetCurrent = false
			return nil
		}
		targetCurrent = buf.MaxUpdatedSeq() == job.TargetWatermark && buf.Items[0].ObsID == expectedFirstObs
		return nil
	})
	if err != nil {
		return ExecuteOutcome{}, err
	}
	if !targetCurrent {
		return finishFailedJob(ctx, st, ledger, job, "stale_generation", nil, llm.Usage{}, nowUS)
	}

	obsIDs := make([]model.SourceObservationID, len(buf.Items))
	for i := range buf.Items {
		obsIDs[i] = buf.Items[i].ObsID
	}

	admit := func(admitCtx context.Context) error {
		if err := admitCtx.Err(); err != nil {
			return err
		}
		var blocked bool
		err := st.WithReadTx(admitCtx, func(rx *store.ReadTx) error {
			b, err := IsRepositoryBlockedInDB(rx.Conn(), buf.RepositoryID.String())
			if err != nil || b {
				blocked = b
				return err
			}
			sup, err := AnyObservationSuppressedInDB(rx.Conn(), obsIDs)
			if err != nil || sup {
				blocked = sup
				return err
			}
			return nil
		})
		if err != nil {
			return err
		}
		if blocked {
			return ErrBlocked
		}
		if access != nil {
			ok, err := access.RepositoryAllowed(admitCtx, buf.RepositoryID)
			if err != nil {
				return err
			}
			if !ok {
				return ErrBlocked
			}
			ok, err = access.ObservationsAllowed(admitCtx, obsIDs)
			if err != nil {
				return err
			}
			if !ok {
				return ErrBlocked
			}
		}
		return nil
	}

	// Step 2: Decide segment cuts (LLM or deterministic fallback), with NO SQLite tx held!
	var (
		decision              llm.BoundaryDecision
		usage                 llm.Usage
		usedLLM               bool
		deterministicFallback bool
	)

	if len(buf.BoundaryMessages) == 0 {
		// Tool-only remainder: no LLM call needed.
		decision = llm.BoundaryDecision{Segments: []llm.SessionBoundarySegment{}, TailStartMsgIdx: 0}
	} else if job.ModelID != nil && client != nil {
		boundaryIn := BoundaryInputForBuffer(buf)
		dec, u, llmErr := client.DetectSessionBoundaries(ctx, boundaryIn, BoundaryMaxOutputTokens, admit)
		usage = u
		if err := ctx.Err(); err != nil {
			return ExecuteOutcome{Usage: usage}, err
		}
		if errors.Is(llmErr, context.Canceled) || errors.Is(llmErr, context.DeadlineExceeded) {
			return ExecuteOutcome{Usage: usage}, llmErr
		}
		if llmErr != nil {
			if errors.Is(llmErr, ErrBlocked) {
				return finishFailedJob(ctx, st, ledger, job, "stale_generation", nil, usage, nowUS)
			}
			if errors.Is(llmErr, llm.ErrSchema) {
				// Spec: session_episode_segmentation_v1 falls back deterministically on ErrSchema.
				decision = DeterministicBoundaryDecision(buf, cfg.Segmentation)
				deterministicFallback = true
			} else if ForcesDeterministicFallback(buf, cfg.Segmentation) && (job.Attempt >= MaxRetryAttempts || errors.Is(llmErr, llm.ErrDisabled)) {
				decision = DeterministicBoundaryDecision(buf, cfg.Segmentation)
				deterministicFallback = true
			} else {
				var backoff *int64
				if job.Attempt < MaxRetryAttempts {
					b := RetryBackoffUS(uint32(max(job.Attempt, 1)), nowUS)
					backoff = &b
				}
				return finishFailedJob(ctx, st, ledger, job, "source_unavailable", backoff, usage, nowUS)
			}
		} else {
			usedLLM = true
			decision = EnsureCappedProgress(buf, dec, cfg.Segmentation)
		}
	} else {
		decision = DeterministicBoundaryDecision(buf, cfg.Segmentation)
		deterministicFallback = true
	}

	slicesOut, err := ApplyCuts(buf, decision)
	if err != nil {
		return finishFailedJob(ctx, st, ledger, job, "unsupported", nil, usage, nowUS)
	}

	// Step 3: Commit episodes + containers + terminal job atomically in one WriteTx.
	var committedEpisodes []model.WorkEpisode
	var terminalJob store.Job
	var writeStale bool
	var leaseLost bool

	err = st.WithWriteTx(ctx, func(tx *store.Tx) error {
		leaseOK, err := liveJobLeaseMatches(tx, job)
		if err != nil {
			return err
		}
		if !leaseOK {
			leaseLost = true
			return nil
		}
		// Re-verify target currency & suppression inside the write transaction.
		cur, err := JobTargetIsCurrent(tx, cas, job, cfg.Segmentation, effectiveConfigHash)
		if err != nil {
			return err
		}
		if !cur {
			writeStale = true
			return nil
		}
		blocked, err := IsRepositoryBlockedInDB(tx.Conn(), buf.RepositoryID.String())
		if err != nil {
			return err
		}
		if blocked {
			writeStale = true
			return nil
		}
		sup, err := AnyObservationSuppressedInDB(tx.Conn(), obsIDs)
		if err != nil {
			return err
		}
		if sup {
			writeStale = true
			return nil
		}

		var resultRef string
		if len(slicesOut) > 0 {
			committedEpisodes, err = PersistSessionEpisodesTx(tx, buf, slicesOut, nowUS)
			if err != nil {
				return err
			}
			resultRef = committedEpisodes[len(committedEpisodes)-1].EpisodeID.String()
		} else {
			resultRef = buf.SessionID
		}

		terminalJob = makeTerminalJob(job, "succeeded", "succeeded", "completed", &resultRef, nil)
		terminalJob.UpdatedSeq = tx.Seq()
		return tx.UpsertJob(terminalJob)
	})
	if err != nil {
		return ExecuteOutcome{}, err
	}
	if leaseLost {
		return ExecuteOutcome{}, ErrStaleTarget
	}
	if writeStale {
		return finishFailedJob(ctx, st, ledger, job, "stale_generation", nil, usage, nowUS)
	}

	// Settle non-synthesis LLM usage into sidecar ledger (Commit 800d3a56),
	// including billed HTTP calls whose response failed ErrSchema before fallback.
	if !usage.IsZero() && ledger != nil {
		var budget llm.JobBudget
		_ = json.Unmarshal([]byte(job.BudgetJSON), &budget)
		_ = llm.SettleNonSynthesisUsage(ctx, ledger, JobKind, "succeeded", "completed", usage, llm.ClaimReservation(budget), nowUS)
	}

	return ExecuteOutcome{
		Episodes:              committedEpisodes,
		Job:                   terminalJob,
		Usage:                 usage,
		UsedLLM:               usedLLM,
		DeterministicFallback: deterministicFallback,
		EmptySegments:         len(slicesOut) == 0,
		TerminalReason:        "completed",
	}, nil
}

// PersistSessionEpisodesTx atomically writes/updates the deterministic session
// Task, Workstream, closed WorkEpisodes, episode_sessions links, and search_docs
// inside tx.
func PersistSessionEpisodesTx(
	tx *store.Tx,
	buf *UncutBuffer,
	slicesOut []CutSlice,
	occurredAtUS int64,
) ([]model.WorkEpisode, error) {
	if buf == nil || len(slicesOut) == 0 || occurredAtUS < 0 {
		return nil, ErrInvalidInput
	}
	containers, compatible, err := LoadCompatibleContainers(tx, buf.SessionID, buf.RepositoryID)
	if err != nil {
		return nil, err
	}
	if !compatible {
		return nil, ErrInvalidInput
	}

	minWM := slicesOut[0].SourceWatermark
	maxWM := slicesOut[0].SourceWatermark
	for _, s := range slicesOut[1:] {
		if s.SourceWatermark < minWM {
			minWM = s.SourceWatermark
		}
		if s.SourceWatermark > maxWM {
			maxWM = s.SourceWatermark
		}
	}
	if minWM == 0 || maxWM == 0 {
		return nil, ErrInvalidInput
	}
	firstGoal := slicesOut[0].LocalGoal
	repoID := buf.RepositoryID
	repoStr := repoID.String()

	// 1. Create or update deterministic Task.
	if containers.ExistingTask != nil {
		if containers.ExistingTaskBody != nil {
			updated := *containers.ExistingTaskBody
			changed := false
			for i := range updated.ScopeMemberships {
				m := &updated.ScopeMemberships[i]
				if m.RepositoryInstanceID != nil && *m.RepositoryInstanceID == repoID {
					for _, wt := range buf.WorktreeIDs {
						if !slices.Contains(m.WorktreeInstanceIDs, wt) {
							m.WorktreeInstanceIDs = append(m.WorktreeInstanceIDs, wt)
							changed = true
						}
					}
					if changed {
						slices.Sort(m.WorktreeInstanceIDs)
					}
				}
			}
			if changed {
				prevRev := updated.RevisionID
				updated.RevisionID = model.NewRevisionID()
				updated.PredecessorRevisionID = &prevRev
				updated.SourceWatermark = max(updated.SourceWatermark, maxWM) + 1
				raw, err := codec.MarshalCanonical(updated)
				if err != nil {
					return nil, err
				}
				if err := tx.UpsertTask(store.Task{
					RevisionID:    updated.RevisionID.String(),
					TaskID:        updated.TaskID.String(),
					IsCurrent:     true,
					Lifecycle:     updated.Lifecycle,
					CanonicalGoal: updated.CanonicalGoal,
					CreatedAtUS:   updated.CreatedAtUS,
					OccurredAtUS:  occurredAtUS,
					IngestedAtUS:  occurredAtUS,
					PayloadJSON:   string(raw),
				}); err != nil {
					return nil, err
				}
			}
		}
	} else {
		rootRef := slicesOut[0].SourceObservationRefs[0].String()
		wts := make(codec.NonNilSlice[model.WorktreeID], len(buf.WorktreeIDs))
		copy(wts, buf.WorktreeIDs)
		taskBody := TaskPayload{
			TaskID:          containers.TaskID,
			RevisionID:      model.NewRevisionID(),
			RequestRootRefs: codec.NonNilSlice[string]{rootRef},
			CanonicalGoal:   firstGoal,
			ScopeMemberships: codec.NonNilSlice[TaskScopeMembership]{
				{
					RepositoryInstanceID: &repoID,
					WorktreeInstanceIDs:  wts,
				},
			},
			IdentityConfidence: "provisional",
			Lifecycle:          "active",
			CreatedAtUS:        occurredAtUS,
			SourceWatermark:    minWM,
		}
		raw, err := codec.MarshalCanonical(taskBody)
		if err != nil {
			return nil, err
		}
		if err := tx.UpsertTask(store.Task{
			RevisionID:    taskBody.RevisionID.String(),
			TaskID:        taskBody.TaskID.String(),
			IsCurrent:     true,
			Lifecycle:     taskBody.Lifecycle,
			CanonicalGoal: taskBody.CanonicalGoal,
			CreatedAtUS:   occurredAtUS,
			OccurredAtUS:  occurredAtUS,
			IngestedAtUS:  occurredAtUS,
			PayloadJSON:   string(raw),
		}); err != nil {
			return nil, err
		}
	}

	// 2. Create or update deterministic Workstream.
	if containers.ExistingWorkstream != nil {
		if containers.ExistingWSBody != nil {
			updated := *containers.ExistingWSBody
			changed := false
			for _, wt := range buf.WorktreeIDs {
				if !slices.Contains(updated.WorktreeInstanceIDs, wt) {
					updated.WorktreeInstanceIDs = append(updated.WorktreeInstanceIDs, wt)
					changed = true
				}
			}
			if changed {
				slices.Sort(updated.WorktreeInstanceIDs)
				activeWT := buf.WorktreeID
				prevRev := updated.RevisionID
				updated.ActiveWorktreeInstanceID = &activeWT
				updated.RevisionID = model.NewRevisionID()
				updated.PredecessorRevisionID = &prevRev
				updated.SourceWatermark = max(updated.SourceWatermark, maxWM) + 1
				raw, err := codec.MarshalCanonical(updated)
				if err != nil {
					return nil, err
				}
				wtStr := activeWT.String()
				if err := tx.UpsertWorkstream(store.Workstream{
					RevisionID:   updated.RevisionID.String(),
					WorkstreamID: updated.WorkstreamID.String(),
					IsCurrent:    true,
					TaskID:       updated.TaskID.String(),
					RepositoryID: &repoStr,
					WorktreeID:   &wtStr,
					Status:       updated.Status,
					PayloadJSON:  string(raw),
				}); err != nil {
					return nil, err
				}
			}
		}
	} else {
		wts := make(codec.NonNilSlice[model.WorktreeID], len(buf.WorktreeIDs))
		copy(wts, buf.WorktreeIDs)
		activeWT := buf.WorktreeID
		wsBody := WorkstreamPayload{
			WorkstreamID:              containers.WorkstreamID,
			RevisionID:                model.NewRevisionID(),
			TaskID:                    containers.TaskID,
			RepositoryInstanceID:      &repoID,
			WorktreeInstanceIDs:       wts,
			ActiveWorktreeInstanceID:  &activeWT,
			Status:                    "active",
			RootGoal:                  firstGoal,
			WorkstreamGoal:            firstGoal,
			TargetFamily:              "session_work",
			HypothesisOrFailureFamily: "session_execution",
			AcceptanceBoundary:        "Bounded session workstream",
			PhaseContract: model.PhaseContract{
				LocalGoal:               slicesOut[0].LocalGoal,
				PhaseKind:               slicesOut[0].PhaseKind,
				PhaseLabel:              slicesOut[0].PhaseLabel,
				PrimaryTargets:          codec.NonNilSlice[string]{},
				EntryConditions:         codec.NonNilSlice[string]{},
				AcceptanceBoundary:      "Session segment boundary",
				ExpectedStateTransition: "Segment closed for semantic digest",
			},
			SourceWatermark: minWM,
		}
		raw, err := codec.MarshalCanonical(wsBody)
		if err != nil {
			return nil, err
		}
		wtStr := activeWT.String()
		if err := tx.UpsertWorkstream(store.Workstream{
			RevisionID:   wsBody.RevisionID.String(),
			WorkstreamID: wsBody.WorkstreamID.String(),
			IsCurrent:    true,
			TaskID:       wsBody.TaskID.String(),
			RepositoryID: &repoStr,
			WorktreeID:   &wtStr,
			Status:       wsBody.Status,
			PayloadJSON:  string(raw),
		}); err != nil {
			return nil, err
		}
	}

	// 3. Persist closed WorkEpisodes + episode_sessions + search_docs.
	episodes := make([]model.WorkEpisode, 0, len(slicesOut))
	for _, sl := range slicesOut {
		if len(sl.SourceObservationRefs) == 0 {
			return nil, ErrInvalidInput
		}
		firstObs := sl.SourceObservationRefs[0]
		lastObs := sl.SourceObservationRefs[len(sl.SourceObservationRefs)-1]
		epID, err := DeterministicSessionEpisodeID(buf.SessionID, firstObs, lastObs)
		if err != nil {
			return nil, err
		}
		wt := sl.WorktreeID
		obsRefs := make(codec.NonNilSlice[model.SourceObservationID], len(sl.SourceObservationRefs))
		copy(obsRefs, sl.SourceObservationRefs)

		ep := model.WorkEpisode{
			EpisodeID:                      epID,
			RevisionID:                     model.NewRevisionID(),
			RevisionGeneration:             1,
			TaskID:                         containers.TaskID,
			WorkstreamID:                   containers.WorkstreamID,
			RepositoryInstanceID:           &repoID,
			WorktreeInstanceID:             &wt,
			PhaseContract: model.PhaseContract{
				LocalGoal:               sl.LocalGoal,
				PhaseKind:               sl.PhaseKind,
				PhaseLabel:              sl.PhaseLabel,
				PrimaryTargets:          codec.NonNilSlice[string]{},
				EntryConditions:         codec.NonNilSlice[string]{},
				AcceptanceBoundary:      "Session segment boundary",
				ExpectedStateTransition: "Segment closed for semantic digest",
			},
			LifecycleStatus:                model.EpisodeClosed,
			BoundaryStatus:                 model.BoundaryConfirmed,
			SourceWatermark:                sl.SourceWatermark,
			SemanticWatermark:              0,
			ConfirmationWatermark:          sl.SourceWatermark,
			CaptureWatermark:               0,
			SessionIDs:                     codec.NonNilSlice[string]{buf.SessionID},
			ExecutionLaneIDs:               codec.NonNilSlice[model.ExecutionLaneID]{},
			AttemptIDs:                     codec.NonNilSlice[model.AttemptID]{},
			CompetingAttemptGroupIDs:       codec.NonNilSlice[model.CompetingAttemptGroupID]{},
			OperationBurstRefs:             codec.NonNilSlice[model.OperationBurstID]{},
			WorktreeTransitionRefs:         codec.NonNilSlice[model.WorktreeTransitionID]{},
			FailedAttemptIDs:               codec.NonNilSlice[model.AttemptID]{},
			InterruptedAttemptIDs:          codec.NonNilSlice[model.AttemptID]{},
			ReturnedButUnselectedAttemptID: codec.NonNilSlice[model.AttemptID]{},
			SelectedAttemptIDs:             codec.NonNilSlice[model.AttemptID]{},
			FailureRefs:                    codec.NonNilSlice[string]{},
			InterruptionRefs:               codec.NonNilSlice[string]{},
			CompletedOutcomeRefs:           codec.NonNilSlice[string]{},
			SelectedOutcomeRefs:            codec.NonNilSlice[string]{},
			VerificationRefs:               codec.NonNilSlice[string]{},
			OpenLoops:                      codec.NonNilSlice[string]{},
			CheckpointRefs:                 codec.NonNilSlice[string]{},
			CaptureReceiptRevisionIDs:      codec.NonNilSlice[model.CaptureReceiptID]{},
			CaptureGapRefs:                 codec.NonNilSlice[string]{},
			CaptureOutageRefs:              codec.NonNilSlice[model.CaptureOutageIntervalID]{},
			PendingDeltaStats:              model.PendingDeltaStats{},
			PendingSemanticDelta: &model.PendingSemanticInterval{
				AfterWatermark:   0,
				ThroughWatermark: sl.SourceWatermark,
			},
			CaptureSummary:             model.DefaultCaptureSummary(),
			SegmentationCorrectionRefs: codec.NonNilSlice[model.RevisionID]{},
			WorkArtifactRefs:           codec.NonNilSlice[model.WorkArtifactID]{},
			SemanticDigestRefs:         codec.NonNilSlice[string]{},
			SourceObservationRefs:      obsRefs,
		}
		if err := ep.Validate(); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		raw, err := codec.MarshalCanonical(ep)
		if err != nil {
			return nil, err
		}

		wtStr := wt.String()
		var startedPtr, endedPtr *int64
		if sl.StartedAtUS > 0 {
			v := sl.StartedAtUS
			startedPtr = &v
		}
		if sl.EndedAtUS > 0 {
			v := sl.EndedAtUS
			endedPtr = &v
		}
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID:        ep.RevisionID.String(),
			EpisodeID:         ep.EpisodeID.String(),
			IsCurrent:         true,
			TaskID:            ep.TaskID.String(),
			WorkstreamID:      ep.WorkstreamID.String(),
			RepositoryID:      &repoStr,
			WorktreeID:        &wtStr,
			LifecycleStatus:   string(ep.LifecycleStatus),
			BoundaryStatus:    string(ep.BoundaryStatus),
			SourceWatermark:   int64(ep.SourceWatermark),
			SemanticWatermark: int64(ep.SemanticWatermark),
			HasOpenLoops:      false,
			OpenLoopCount:     0,
			Actionable:        false,
			StartedAtUS:       startedPtr,
			EndedAtUS:         endedPtr,
			OccurredAtUS:      occurredAtUS,
			IngestedAtUS:      occurredAtUS,
			PayloadJSON:       string(raw),
		}, buf.SessionID); err != nil {
			return nil, err
		}

		// Index closed work_episode in search_docs (lifecycle='terminal', currentness='current').
		if err := upsertClosedEpisodeSearchDoc(tx, ep, occurredAtUS); err != nil {
			return nil, err
		}
		episodes = append(episodes, ep)
	}
	return episodes, nil
}

func upsertClosedEpisodeSearchDoc(tx *store.Tx, ep model.WorkEpisode, occurredAtUS int64) error {
	epID := ep.EpisodeID.String()
	objKind := "work_episode"
	cur := "current"
	lifecycle := "terminal"
	taskStr := ep.TaskID.String()
	var repoStr, wtStr *string
	if ep.RepositoryInstanceID != nil {
		s := ep.RepositoryInstanceID.String()
		repoStr = &s
	}
	if ep.WorktreeInstanceID != nil {
		s := ep.WorktreeInstanceID.String()
		wtStr = &s
	}
	text := strings.TrimSpace(ep.EpisodeID.String() + "\n" + ep.PhaseContract.PhaseLabel + "\n" + ep.PhaseContract.LocalGoal)
	_, err := tx.UpsertSearchDoc(store.SearchDoc{
		DocID:                 ep.RevisionID.String(),
		RowVariant:            "object",
		CandidateID:           &epID,
		SourceRef:             &epID,
		ObjectKind:            &objKind,
		Currentness:           &cur,
		Lifecycle:             &lifecycle,
		InstructionAuthority:  string(model.InstructionAuthorityNone),
		TaskID:                &taskStr,
		RepositoryID:          repoStr,
		WorktreeID:            wtStr,
		EventTimeUS:           occurredAtUS,
		RecordedAtUS:          occurredAtUS,
		SourceSequence:        int64(ep.SourceWatermark),
		TimeDomain:            "source_sequence",
		RetrievalCompleteness: "complete",
		Text:                  text,
	})
	return err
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

func finishFailedJob(
	ctx context.Context,
	st *store.Store,
	ledger llm.QuotaLedger,
	job store.Job,
	reason string,
	backoffUntilUS *int64,
	usage llm.Usage,
	nowUS int64,
) (ExecuteOutcome, error) {
	ref := job.TargetRevision
	terminal := makeTerminalJob(job, "failed", "failed", reason, &ref, backoffUntilUS)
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
		terminal.UpdatedSeq = tx.Seq()
		return tx.UpsertJob(terminal)
	}); err != nil {
		return ExecuteOutcome{}, err
	}
	if leaseLost {
		return ExecuteOutcome{}, ErrStaleTarget
	}
	if !usage.IsZero() && ledger != nil {
		var budget llm.JobBudget
		_ = json.Unmarshal([]byte(job.BudgetJSON), &budget)
		_ = llm.SettleNonSynthesisUsage(ctx, ledger, JobKind, "failed", reason, usage, llm.ClaimReservation(budget), nowUS)
	}
	return ExecuteOutcome{
		Job:            terminal,
		Usage:          usage,
		TerminalReason: reason,
	}, nil
}

func makeTerminalJob(job store.Job, state, outcome, reason string, resultRef *string, backoffUntilUS *int64) store.Job {
	out := job
	out.State = state
	out.LeaseUntilUS = nil
	out.BackoffUntilUS = backoffUntilUS
	out.UpdatedSeq = 0
	raw, _ := codec.MarshalCanonical(JobTerminalAudit{
		Outcome:   outcome,
		Reason:    reason,
		ResultRef: resultRef,
	})
	s := string(raw)
	out.TerminalJSON = &s
	return out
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

func clampU64(v, lo, hi uint64) uint64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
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
