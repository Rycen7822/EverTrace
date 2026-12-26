package scheduler

import (
	"math"

	"evertrace/core/model"
	"evertrace/memory/pipeline/segment"
	"evertrace/memory/pipeline/synthesis"
	"evertrace/storage/store"
)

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

func CaptureArtifactNextAttempt(attempt uint32) (uint32, error) {
	if attempt > math.MaxUint32-2 {
		return 0, ErrStoreCorrupt
	}
	return attempt + 1, nil
}

func SynthesisRetryBackoffUS(status model.DerivationRunStatus, createdAtUS int64, wallTimeUS uint64, attempt uint32) *int64 {
	return synthesis.RetryNotBeforeUS(status, createdAtUS, wallTimeUS, attempt)
}

func SegmentationRetryBackoffUS(attempt uint32, nowUS int64) int64 {
	return segment.RetryBackoffUS(attempt, nowUS)
}

func EncodeTerminalAudit(outcome, reason string, resultRef *string) string {
	return store.EncodeTerminalAudit(outcome, reason, resultRef)
}

func DecodeTerminalAudit(raw *string) (TerminalAudit, bool) {
	return store.DecodeTerminalAudit(raw)
}
