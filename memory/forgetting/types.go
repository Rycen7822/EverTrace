package forgetting

import (
	"context"
	"errors"
	"time"

	"evertrace/core/config"
)

const (
	JobKind = "mechanical_forgetting_v1"

	FullFadeBps uint16 = 10_000

	MaxFadePenaltyPct uint8 = 50

	MaxProposalExpirationsPerSweep = 64

	DefaultWeakRefreshMaxStreak uint8 = 3

	ObjectKindAtom      = "atom"
	ObjectKindProcedure = "procedure"

	StateActive  = "active"
	StateFading  = "fading"
	StateDormant = "dormant"

	ReasonIdleExpired            = "idle_expired"
	ReasonScopeClosed            = "scope_closed"
	ReasonProbationaryIdle       = "probationary_idle"
	ReasonProbationaryNoPositive = "probationary_no_positive"

	ProbationaryExtraPenaltyStepBps uint16 = 500
	ProbationaryExtraPenaltyCapBps  uint16 = 1_500
)

var (
	ErrMemoryForgotten = errors.New("memory_forgotten")

	ErrMemoryNotFound = errors.New("memory_not_found")

	ErrInvalidObjectKind = errors.New("forgetting: invalid object kind")
)

type Clock = func() time.Time

type Key struct {
	ObjectKind string
	ObjectID   string
}

type Overlay struct {
	DormantIDs    map[string]struct{} // key: logical atom_id / proc_id (source_ref)
	FadeBps       map[string]uint16   // fading entries with fade_multiplier_bps < 10000
	SuppressedIDs map[string]struct{} // forgotten object/revision IDs and suppression ref hashes
}

func (o Overlay) IsDormant(id string) bool {
	if len(o.DormantIDs) == 0 {
		return false
	}
	_, ok := o.DormantIDs[id]
	return ok
}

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

type ProposalAuditInfo struct {
	IgnoreCount      int64
	RecurrenceCount  int64
	LastRecurredAtUS int64
}

type NegativePair struct {
	ScopeKind string
	IDA       string
	RevA      string
	IDB       string
	RevB      string
}

type SweepStats struct {
	Updated      int
	Pruned       int
	DormantTotal int
	FadingTotal  int
}

type SweepReport struct {
	SkippedDisabled     bool
	ExpiredProposals    int
	PrunedAudits        int
	PrunedNegativePairs int
	Sweep               SweepStats
}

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
