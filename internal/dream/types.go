package dream

import (
	"context"
	"errors"
	"strings"
	"time"

	"evertrace/internal/config"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

const (
	// Kind is the canonical durable job kind and algorithm revision for AutoDream.
	Kind = llm.JobKindDeepDream
	// ManualKeyPrefix identifies manually triggered CLI/WebUI deep dream jobs.
	ManualKeyPrefix = "deep_dream_v1:manual:"

	// ScheduledPriority is lower urgency (higher number) than ManualPriority.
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

	MaxNegativePairs = store.MaxNegativePairs // 4096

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

// TriggerStatus mirrors the IPC/WebUI manual Deep Dream trigger status values.
type TriggerStatus string

const (
	TriggerQueued                 TriggerStatus = "queued"
	TriggerAlreadyActive          TriggerStatus = "already_active"
	TriggerNoEligibleRepositories TriggerStatus = "no_eligible_repositories"
	TriggerLLMUnavailable         TriggerStatus = "llm_unavailable"
)

// IsManualJob reports whether job is a manual (--deep-dream / WebUI) AutoDream job.
func IsManualJob(job store.Job) bool {
	return job.Kind == Kind && strings.HasPrefix(job.IdempotencyKey, ManualKeyPrefix)
}

// ForgettingBridge is an optional narrow bridge allowing internal/dream to stay
// decoupled from internal/forgetting while reading dormant overlays or notifying
// an in-memory cache after unified SQLite commits. When nil, internal/dream
// queries memory_vitality, proposal_audits, and deep_dream_negative_pairs
// directly from unified evertrace.sqlite via internal/store.
type ForgettingBridge interface {
	DormantIDs(ctx context.Context) (map[string]struct{}, error)
}

// VitalityNotifyHook is an optional extension hook invoked after a successful
// AutoDream commit to refresh any in-memory vitality overlay.
type VitalityNotifyHook interface {
	OnDreamCommitted(ctx context.Context, outcome ExecOutcome, nowUS int64) error
}

// BlockedReposFunc resolves additional host-trust blocked repositories beyond
// SQLite's repositories.(user_disabled|trust_revoked) and scope_purges checks.
type BlockedReposFunc func(ctx context.Context, repoIDs []model.RepositoryID) (map[model.RepositoryID]struct{}, error)

// AdmissionFunc validates observation refs immediately before and after LLM HTTP
// calls to abort work targeting deleted/revoked/stale observations.
type AdmissionFunc func(ctx context.Context, obsRefs []string) error

// ProposalRevRef identifies a specific revision of a proposal.
type ProposalRevRef struct {
	ProposalID model.RevisionProposalID
	RevisionID model.RevisionID
}

// NegativePair represents a symmetric revision-pinned negative pair recorded in
// unified SQLite table deep_dream_negative_pairs.
type NegativePair struct {
	ScopeKind string // "proposal" | "active_atom" | "active_procedure"
	LeftID    string
	LeftRev   string
	RightID   string
	RightRev  string
}

// NewNegativePair canonicalizes (idA@revA, idB@revB) into left <= right order.
// Returns (zero, false) when scope/ids/revs are empty or idA == idB.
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

// ManualPlanOutcome is returned by Service.PlanManual and Service.TriggerManual.
type ManualPlanOutcome struct {
	Jobs                []store.Job
	Status              TriggerStatus
	SkippedRepositories uint32
}

// ExecOutcome summarizes the committed mutations and usage of a single Execute run.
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

// ExecuteOptions carries optional per-execution overrides (e.g. scheduler call cap).
type ExecuteOptions struct {
	// RemainingCalls optionally caps cluster calls below the daily quota remainder.
	RemainingCalls *uint32
	// SkipBudgetDeferral skips re-queuing the job row on ErrBudgetExhausted (when caller manages deferral).
	SkipBudgetDeferral bool
}

// Options configures a dream.Service instance.
type Options struct {
	Clock        llm.Clock
	Quota        llm.QuotaLedger
	Forgetting   ForgettingBridge
	BlockedRepos BlockedReposFunc
	Admission    AdmissionFunc
}

// Service implements scheduled/manual AutoDream planning and two-stage execution
// backed directly by unified evertrace.sqlite (Decision D8 — zero sidecar DB).
type Service struct {
	store        *store.Store
	client       llm.SemanticClient
	quota        llm.QuotaLedger
	clock        llm.Clock
	forgetting   ForgettingBridge
	blockedRepos BlockedReposFunc
	admission    AdmissionFunc
}

// NewService constructs a clock-injected AutoDream Service.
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

// JobTerminalAudit mirrors the JSON stored in jobs.terminal_json.
type JobTerminalAudit struct {
	Outcome   string  `json:"outcome"`
	Reason    string  `json:"reason"`
	ResultRef *string `json:"result_ref,omitempty"`
}

// ProcedureUsageSummary aggregates procedure usage and negative evidence telemetry
// for Stage 2 active inspection and scheduled repo activity planning.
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

// HasActiveNegativeSignal reports whether the procedure has unresolved negative
// feedback or quarantined local contexts.
func (s ProcedureUsageSummary) HasActiveNegativeSignal() bool {
	return s.NegativePendingCount > 0 || s.NegativeUpheldCount > 0 || s.QuarantinedContexts > 0
}

// ToLLMFeedback converts telemetry into the prompt DTO for Stage 2 active inspection.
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

// interactiveUsageReader is an optional capability implemented by *llm.FileQuotaLedger.
type interactiveUsageReader interface {
	InteractiveUsage(nowUS int64) llm.Usage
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
