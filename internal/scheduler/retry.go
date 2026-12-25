package scheduler

import (
	"encoding/json"
	"math"

	"evertrace/internal/codec"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/segment"
	"evertrace/internal/pipeline/synthesis"
)

// CaptureArtifactRetryDelayUS computes the exact exponential retry delay for
// capture_artifact_reconciliation_v1:
//
//	min(30s * 2^min(max(attempt/2, 1) - 1, 5), 600s) -> 30s, 60s, 120s, 240s, 480s, 600s.
func CaptureArtifactRetryDelayUS(attempt uint32) int64 {
	half := attempt / 2
	if half < 1 {
		half = 1
	}
	exp := min(half-1, 5)
	delay := int64(30_000_000) << exp
	if delay > 600_000_000 {
		return 600_000_000
	}
	return delay
}

// CaptureArtifactNextAttempt validates monotonic attempt advancement bounded by
// uint32 max - 2 (matching capture_recovery.rs:14-19).
func CaptureArtifactNextAttempt(attempt uint32) (uint32, error) {
	if attempt > math.MaxUint32-2 {
		return 0, ErrStoreCorrupt
	}
	return attempt + 1, nil
}

// SynthesisRetryBackoffUS delegates to synthesis.RetryNotBeforeUS:
//   - BudgetExhausted -> next UTC midnight
//   - ProviderUnavailable / ProviderFailed -> createdAt + wallTime + 5s * 2^min(max(attempt/2-1, 0), 4)
func SynthesisRetryBackoffUS(status model.DerivationRunStatus, createdAtUS int64, wallTimeUS uint64, attempt uint32) *int64 {
	return synthesis.RetryNotBeforeUS(status, createdAtUS, wallTimeUS, attempt)
}

// SegmentationRetryBackoffUS delegates to segment.RetryBackoffUS:
//
//	nowUS + min(5s * 2^min(max(attempt-1, 0), 6), 300s)
func SegmentationRetryBackoffUS(attempt uint32, nowUS int64) int64 {
	return segment.RetryBackoffUS(attempt, nowUS)
}

// CaptureStaleRetryBackoffUS returns nowUS + 5s (RetryDelay).
func CaptureStaleRetryBackoffUS(nowUS int64) int64 {
	delayUS := int64(RetryDelay / 1000)
	if math.MaxInt64-nowUS < delayUS {
		return math.MaxInt64
	}
	return nowUS + delayUS
}

// EncodeTerminalAudit canonically encodes a job terminal audit JSON string.
func EncodeTerminalAudit(outcome, reason string, resultRef *string) string {
	raw, err := codec.MarshalCanonical(TerminalAudit{
		Outcome:   outcome,
		Reason:    reason,
		ResultRef: resultRef,
	})
	if err != nil {
		// Fallback valid JSON even on unexpected marshal issue.
		b, _ := json.Marshal(TerminalAudit{Outcome: outcome, Reason: reason, ResultRef: resultRef})
		return string(b)
	}
	return string(raw)
}

// DecodeTerminalAudit decodes jobs.terminal_json if present.
func DecodeTerminalAudit(raw *string) (TerminalAudit, bool) {
	if raw == nil || *raw == "" {
		return TerminalAudit{}, false
	}
	var audit TerminalAudit
	if err := json.Unmarshal([]byte(*raw), &audit); err != nil {
		return TerminalAudit{}, false
	}
	return audit, true
}

// DecodeJobBudget decodes jobs.budget_json into llm.JobBudget.
func DecodeJobBudget(raw string) (llm.JobBudget, error) {
	if raw == "" {
		return llm.JobBudget{}, nil
	}
	var b llm.JobBudget
	if err := json.Unmarshal([]byte(raw), &b); err != nil {
		return llm.JobBudget{}, err
	}
	return b, nil
}
