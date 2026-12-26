package dream

import (
	"context"
	"errors"
	"strings"
	"time"

	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/memory/llm"
	"evertrace/storage/store"
)

const (
	Kind            = llm.JobKindDeepDream
	ManualKeyPrefix = "deep_dream_v1:manual:"

	ScheduledPriority int64 = 4
	ManualPriority    int64 = 2

	MaxInputTokens  uint64 = 24_576
	MaxOutputTokens uint64 = 4_096
	MaxJobBytes     uint64 = 256 * 1024

	MaxDigestsPerPrompt   = 6
	MaxSnippetsPerPrompt  = 6
	MaxSnippetBytes       = 600
	MaxActiveContextItems = 6

	MaxDomainRefs         = 256
	MaxProposalSourceRefs = 12

	ClusterLexicalThreshold            = 0.28
	SharedRefLexicalThreshold          = 0.12
	DeferredRecurrenceDigestSimilarity = 0.20
	MaxClusterMembers                  = 8
	MaxRecurrenceDigestsPerProposal    = 4

	ActiveAtomSimilarity              = 0.30
	ActiveProcSimilarity              = 0.25
	StaleDigestSimilarity             = 0.15
	MaxActiveClusterItems             = 6
	MaxActiveOpsPerCluster            = 4
	NormativeConflictLexicalThreshold = 0.45

	MaxNegativePairs = store.MaxNegativePairs

	ReviewReasonAutoAccept = "automatic_acceptance"
	ReviewReasonMerged     = "deep_dream_merged"
)

var (
	ErrInvalidInput    = errors.New("dream: invalid input")
	ErrBaseConflict    = errors.New("dream: target state or job is stale")
	ErrLLMUnavailable  = errors.New("dream: llm provider is disabled or unavailable")
	ErrBudgetExhausted = errors.New("dream: daily llm quota budget exhausted")
	ErrLeaseExpired    = errors.New("dream: job lease expired before commit")
	ErrTransport       = errors.New("dream: llm transport failed")
	ErrTimeout         = errors.New("dream: llm call timed out")
)

type TriggerStatus string

const (
	TriggerQueued                 TriggerStatus = "queued"
	TriggerAlreadyActive          TriggerStatus = "already_active"
	TriggerNoEligibleRepositories TriggerStatus = "no_eligible_repositories"
	TriggerLLMUnavailable         TriggerStatus = "llm_unavailable"
)

func IsManualJob(job store.Job) bool {
	return job.Kind == Kind && strings.HasPrefix(job.IdempotencyKey, ManualKeyPrefix)
}

// ForgettingBridge is optional; when nil, dream queries vitality tables directly from SQLite.
type ForgettingBridge interface {
	DormantIDs(ctx context.Context) (map[string]struct{}, error)
}

type VitalityNotifyHook interface {
	OnDreamCommitted(ctx context.Context, outcome ExecOutcome, nowUS int64) error
}

type BlockedReposFunc func(ctx context.Context, repoIDs []model.RepositoryID) (map[model.RepositoryID]struct{}, error)

type AdmissionFunc func(ctx context.Context, obsRefs []string) error

type ProposalRevRef struct {
	ProposalID model.RevisionProposalID
	RevisionID model.RevisionID
}

type NegativePair struct {
	ScopeKind string
	LeftID    string
	LeftRev   string
	RightID   string
	RightRev  string
}

func NewNegativePair(scopeKind, idA, revA, idB, revB string) (NegativePair, bool) {
	if scopeKind == "" || idA == "" || revA == "" || idB == "" || revB == "" || idA == idB {
		return NegativePair{}, false
	}
	if idA <= idB {
		return NegativePair{
			ScopeKind: scopeKind,
			LeftID:    idA,
			LeftRev:   revA,
			RightID:   idB,
			RightRev:  revB,
		}, true
	}
	return NegativePair{
		ScopeKind: scopeKind,
		LeftID:    idB,
		LeftRev:   revB,
		RightID:   idA,
		RightRev:  revA,
	}, true
}

type ManualPlanOutcome struct {
	Jobs                []store.Job
	Status              TriggerStatus
	SkippedRepositories uint32
}

type ExecOutcome struct {
	Applied           int
	Stage1Clusters    int
	Stage2Clusters    int
	AutoAcceptedAtoms []model.AtomID
	IgnoredProposals  []ProposalRevRef
	RevivedProposals  []ProposalRevRef
	NegativePairs     []NegativePair
	Usage             llm.Usage
	ResultRef         string
	DeferredBudget    bool
	BackoffUntilUS    *int64
}

type ExecuteOptions struct {
	RemainingCalls     *uint32
	SkipBudgetDeferral bool
}

type Options struct {
	Clock        llm.Clock
	Quota        llm.QuotaLedger
	Forgetting   ForgettingBridge
	BlockedRepos BlockedReposFunc
	Admission    AdmissionFunc
}

type Service struct {
	store        *store.Store
	client       llm.SemanticClient
	quota        llm.QuotaLedger
	clock        llm.Clock
	forgetting   ForgettingBridge
	blockedRepos BlockedReposFunc
	admission    AdmissionFunc
}

func NewService(st *store.Store, client llm.SemanticClient, opts Options) *Service {
	clk := opts.Clock
	if clk == nil {
		clk = llm.SystemClock{}
	}
	return &Service{
		store:        st,
		client:       client,
		quota:        opts.Quota,
		clock:        clk,
		forgetting:   opts.Forgetting,
		blockedRepos: opts.BlockedRepos,
		admission:    opts.Admission,
	}
}

type ProcedureUsageSummary struct {
	PublicationState     *string
	RoutedCount          uint32
	ExecutedCount        uint32
	PositiveCount        uint32
	NegativePendingCount uint32
	NegativeUpheldCount  uint32
	IneffectiveCount     uint32
	HarmfulCount         uint32
	QuarantinedContexts  uint32
	LatestNegativeSeq    int64
}

func (s ProcedureUsageSummary) HasActiveNegativeSignal() bool {
	return s.NegativePendingCount > 0 || s.NegativeUpheldCount > 0 || s.QuarantinedContexts > 0
}

func (s ProcedureUsageSummary) ToLLMFeedback() *llm.ProcedureUsageFeedback {
	var pub *string
	if s.PublicationState != nil {
		v := *s.PublicationState
		pub = &v
	}
	return &llm.ProcedureUsageFeedback{
		PublicationState:     pub,
		RoutedCount:          s.RoutedCount,
		ExecutedCount:        s.ExecutedCount,
		PositiveCount:        s.PositiveCount,
		NegativePendingCount: s.NegativePendingCount,
		NegativeUpheldCount:  s.NegativeUpheldCount,
		IneffectiveCount:     s.IneffectiveCount,
		HarmfulCount:         s.HarmfulCount,
		QuarantinedContexts:  s.QuarantinedContexts,
	}
}

func resolveWallTimeMs(cfg config.Config, override time.Duration) (uint64, error) {
	dur := override
	if dur <= 0 {
		dur = cfg.Dreaming.MaxWallTime.Duration()
	}
	if d := cfg.Dreaming.MaxWallTime.Duration(); d > 0 && d < dur {
		dur = d
	}
	if d := cfg.Llm.DailyWallTimeBudget.Duration(); d > 0 && d < dur {
		dur = d
	}
	ms := uint64(dur / time.Millisecond)
	if ms == 0 {
		return 0, ErrInvalidInput
	}
	return ms, nil
}
