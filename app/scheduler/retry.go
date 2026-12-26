package scheduler

import (
	"evertrace/core/model"
	"evertrace/memory/pipeline/segment"
	"evertrace/memory/pipeline/synthesis"
	"evertrace/storage/store"
)

func SynthesisRetryBackoffUS(status model.DerivationRunStatus, createdAtUS int64, wallTimeUS uint64, attempt uint32) *int64 {
	return synthesis.RetryNotBeforeUS(status, createdAtUS, wallTimeUS, attempt)
}

func SegmentationRetryBackoffUS(attempt uint32, nowUS int64) int64 {
	return segment.RetryBackoffUS(attempt, nowUS)
}

func DecodeTerminalAudit(raw *string) (TerminalAudit, bool) {
	return store.DecodeTerminalAudit(raw)
}
