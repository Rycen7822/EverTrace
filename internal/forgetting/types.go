package forgetting

import (
	"context"
	"errors"
	"time"

	"evertrace/internal/config"
)

const (
	// JobKind is the canonical job kind identifier for deterministic mechanical forgetting.
	JobKind = "mechanical_forgetting_v1"

	// FullFadeBps represents 100.00% search weight (0% fade penalty).
	FullFadeBps uint16 = 10_000

	// MaxFadePenaltyPct caps the search fade penalty at 50% (5000 bps).
	MaxFadePenaltyPct uint8 = 50

	// MaxProposalExpirationsPerSweep bounds proposal rejections per sweep.
	MaxProposalExpirationsPerSweep = 64

	// DefaultWeakRefreshMaxStreak is the default maximum weak search hit streak.
	DefaultWeakRefreshMaxStreak uint8 = 3

	// ObjectKindAtom identifies atom entries in memory_vitality and object_deletions.
	ObjectKindAtom = "atom"
	// ObjectKindProcedure identifies procedure entries in memory_vitality and object_deletions.
	ObjectKindProcedure = "procedure"

	// Vitality lifecycle states stored in evertrace.sqlite memory_vitality.state.
	StateActive  = "active"
	StateFading  = "fading"
	StateDormant = "dormant"

	// Dormant reasons stored in evertrace.sqlite memory_vitality.dormant_reason.
	ReasonIdleExpired            = "idle_expired"
	ReasonScopeClosed            = "scope_closed"
	ReasonProbationaryIdle       = "probationary_idle"
	ReasonProbationaryNoPositive = "probationary_no_positive"

	// ProbationaryExtraPenaltyStepBps is the per-unverified-execution extra penalty (500 bps).
	ProbationaryExtraPenaltyStepBps uint16 = 500
	// ProbationaryExtraPenaltyCapBps caps the extra unverified-execution penalty at 1500 bps.
	ProbationaryExtraPenaltyCapBps uint16 = 1_500
)

var (
	// ErrMemoryForgotten is returned when any wake or vitality refresh targets a
	// manually forgotten object (Forget > Wake invariant).
	ErrMemoryForgotten = errors.New("memory_forgotten")

	// ErrMemoryNotFound is returned when WakeManual targets an object that does not exist.
	ErrMemoryNotFound = errors.New("memory_not_found")

	// ErrInvalidObjectKind is returned for unsupported vitality object kinds.
	ErrInvalidObjectKind = errors.New("forgetting: invalid object kind")
)

// Clock supplies deterministic wall-clock timestamps for forgetting evaluations.
type Clock = func() time.Time

// Key uniquely identifies a governed vitality entry in memory_vitality.
type Key struct {
	ObjectKind string
	ObjectID   string
}

// Overlay is an immutable point-in-time snapshot of vitality and suppression state
// consumed lock-free by internal/search and internal/dream.
type Overlay struct {
	DormantIDs    map[string]struct{} // key: logical atom_id / proc_id (source_ref)
	FadeBps       map[string]uint16   // fading entries with fade_multiplier_bps < 10000
	SuppressedIDs map[string]struct{} // forgotten object/revision IDs and suppression ref hashes
}

// IsDormant reports whether id is dormant in this snapshot.
func (o Overlay) IsDormant(id string) bool {
	if len(o.DormantIDs) == 0 {
		return false
	}
	_, ok := o.DormantIDs[id]
	return ok
}

// FadeBpsFor returns the fade multiplier in basis points for id (defaults to FullFadeBps).
func (o Overlay) FadeBpsFor(id string) uint16 {
	if len(o.FadeBps) == 0 {
		return FullFadeBps
	}
	if bps, ok := o.FadeBps[id]; ok {
		if bps > FullFadeBps {
			return FullFadeBps
		}
		return bps
	}
	return FullFadeBps
}

// IsSuppressed reports whether id is a forgotten object/revision ID or suppression ref hash.
func (o Overlay) IsSuppressed(id string) bool {
	if len(o.SuppressedIDs) == 0 {
		return false
	}
	_, ok := o.SuppressedIDs[id]
	return ok
}

// ProposalAuditInfo summarizes proposal ignore and recurrence counters for a given revision.
type ProposalAuditInfo struct {
	IgnoreCount      int64
	RecurrenceCount  int64
	LastRecurredAtUS int64
}

// NegativePair represents a symmetric revision-scoped pair excluded from Deep Dream clustering.
type NegativePair struct {
	ScopeKind string
	IDA       string
	RevA      string
	IDB       string
	RevB      string
}

// SweepStats records vitality table mutation counts from a mechanical forgetting sweep.
type SweepStats struct {
	Updated      int
	Pruned       int
	DormantTotal int
	FadingTotal  int
}

// SweepReport summarizes the outcome of EvaluateAndApply.
type SweepReport struct {
	SkippedDisabled     bool
	ExpiredProposals    int
	PrunedAudits        int
	PrunedNegativePairs int
	Sweep               SweepStats
}

// Service is the frozen Go v2 contract for deterministic mechanical forgetting and vitality tracking.
type Service interface {
	EvaluateAndApply(ctx context.Context, cfg config.DreamingConfig, nowUS int64) (SweepReport, error)
	OverlaySnapshot() Overlay
	RecordWeakHits(ctx context.Context, kind string, ids []string, nowUS int64) error
	RecordStrongUse(ctx context.Context, kind, id string, wakeDormant bool, nowUS int64) error
	RecordCorroboration(ctx context.Context, kind, id string, nowUS int64) error
	WakeManual(ctx context.Context, kind, id string, nowUS int64) error
}

func validObjectKind(kind string) bool {
	return kind == ObjectKindAtom || kind == ObjectKindProcedure
}
