package procedure

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
)

const (
	MaxCandidates                    = 64
	MaxStageFrames                   = 256
	MaxUntrackedDeliveries           = 2
	MaxDigestBridgeDirectRefs        = 12
	MaxPromotionUsageScan            = 4096
	MinPromotionThreshold     uint32 = 3
	MaxPromotionThreshold     uint32 = 256
	DefaultPromotionThreshold uint32 = 3

	SearchHardBytes = 4_800
	NextRefLimit    = 8

	AlgorithmRouteV1             = "s34-mcp-procedure-route-v1"
	AlgorithmReturnV1            = "s34-mcp-procedure-return-v1"
	AlgorithmHarmReview          = "s34-procedure-harm-review-v1"
	AlgorithmGlobalOverlapReview = "s34-procedure-global-overlap-review-v1"

	StatusOK                  = "ok"
	StatusNoApplicable        = "no_applicable_procedure"
	StatusHistoryLookupBypass = "history_lookup_bypass"
	StatusInsufficientContext = "insufficient_context"

	ReasonApplicable               = "applicable"
	ReasonInsufficientContext      = "insufficient_context"
	ReasonUnknownCondition         = "unknown_condition"
	ReasonLocalQuarantine          = "local_quarantine"
	ReasonQuarantineContextUnknown = "quarantine_context_unknown"
	ReasonScopeMatchedUntracked    = "scope_matched_untracked"
)

var (
	ErrInvalidInput      = errors.New("procedure: invalid input")
	ErrConflict          = errors.New("procedure: conflict")
	ErrNotFound          = errors.New("procedure: not found")
	ErrUnsupportedTarget = errors.New("procedure: unsupported target")
	ErrStoreCorrupt      = errors.New("procedure: store corrupt")
)

// SearchIntent mirrors Rust query SearchIntent for routing bypasses.
type SearchIntent string

const (
	IntentStageAssistance SearchIntent = "stage_assistance"
	IntentHistoryLookup   SearchIntent = "history_lookup"
	IntentFailureRecovery SearchIntent = "failure_recovery"
	IntentRuleLookup      SearchIntent = "rule_lookup"
)

// GlobalSupportState tracks support contract validation state for global procedures.
type GlobalSupportState string

const (
	GlobalSupportValid               GlobalSupportState = "valid"
	GlobalSupportRevalidationPending GlobalSupportState = "revalidation_pending"
	GlobalSupportInsufficient        GlobalSupportState = "insufficient"
	GlobalSupportInvalidated         GlobalSupportState = "invalidated"
)

// ProcedurePhase represents the typed execution phase relative to a procedure.
type ProcedurePhase string

const (
	PhaseBeforeEntry          ProcedurePhase = "before_entry"
	PhaseAtEntry              ProcedurePhase = "at_entry"
	PhaseInProgress           ProcedurePhase = "in_progress"
	PhaseRecoverableDeviation ProcedurePhase = "recoverable_deviation"
	PhaseAlreadyCompleted     ProcedurePhase = "already_completed"
	PhaseIncompatible         ProcedurePhase = "incompatible"
)

func (p ProcedurePhase) order() int {
	switch p {
	case PhaseBeforeEntry:
		return 1
	case PhaseAtEntry:
		return 2
	case PhaseInProgress:
		return 3
	case PhaseRecoverableDeviation:
		return 4
	case PhaseAlreadyCompleted:
		return 5
	case PhaseIncompatible:
		return 6
	default:
		return 7
	}
}

// ToUsagePhase converts ProcedurePhase into model.ProcedureUsagePhase.
func (p ProcedurePhase) ToUsagePhase() model.ProcedureUsagePhase {
	switch p {
	case PhaseBeforeEntry:
		return model.UsagePhaseBeforeEntry
	case PhaseAtEntry:
		return model.UsagePhaseAtEntry
	case PhaseInProgress:
		return model.UsagePhaseInProgress
	case PhaseRecoverableDeviation:
		return model.UsagePhaseRecoverableDeviation
	case PhaseAlreadyCompleted:
		return model.UsagePhaseAlreadyCompleted
	default:
		return model.UsagePhaseIncompatible
	}
}

// GuidanceMode determines whether action steps or guardrails only are presented.
type GuidanceMode string

const (
	GuidanceNormal        GuidanceMode = "normal"
	GuidanceGuardrailOnly GuidanceMode = "guardrail_only"
)

// Decision is the routing outcome for a procedure candidate.
type Decision string

const (
	DecisionApply  Decision = "apply"
	DecisionDefer  Decision = "defer"
	DecisionReject Decision = "reject"
)

func (d Decision) rank() int {
	switch d {
	case DecisionApply:
		return 0
	case DecisionDefer:
		return 1
	default:
		return 2
	}
}

// RouteContext carries the scope and intent for tracked or untracked procedure selection.
type RouteContext struct {
	Intent       SearchIntent
	TaskID       *model.TaskID
	RepositoryID *model.RepositoryID
	WorktreeID   *model.WorktreeID
}

// Candidate is a procedure revision with publication, support, phase, and lexical rank.
type Candidate struct {
	Revision      model.ProcedureRevision
	Publication   model.ProcedurePublicationState
	GlobalSupport *GlobalSupportState
	Phase         *ProcedurePhase
	LexicalRank   uint32
}

// RouteProof binds a routed decision to its exact context for tracked usage ledgering.
type RouteProof struct {
	ProcedureID      model.ProcedureID
	RevisionID       model.RevisionID
	Decision         Decision
	Publication      model.ProcedurePublicationState
	TaskID           *model.TaskID
	RepositoryID     *model.RepositoryID
	WorktreeID       *model.WorktreeID
	Phase            *ProcedurePhase
	FailureSignature *string
	Eligibility      model.ConstraintTruth
}

// RoutedProcedure is a single selected tracked procedure routing item.
type RoutedProcedure struct {
	ProcedureID model.ProcedureID
	RevisionID  model.RevisionID
	Decision    Decision
	Publication model.ProcedurePublicationState
	Mode        GuidanceMode
	Reason      string
	Phase       *ProcedurePhase
	LexicalRank uint32
	Actions     *model.ProcedureActions
	Avoid       []string
	Done        *model.ProcedureDone
	Excludes    []string
	Pitfalls    []string
	RouteProof  RouteProof
}

// RouteResult is the bounded output of tracked procedure routing.
type RouteResult struct {
	Status string
	Items  []RoutedProcedure
}

// Router is the frozen cross-package interface defined in Go v2 Plan 03 §5.1.
type Router interface {
	RouteTracked(ctx context.Context, req TrackedRouteRequest) (RouteResult, error)
	MatchUntracked(ctx context.Context, req UntrackedMatchRequest) ([]model.ProcedureRevision, error)
	BridgeFromDigests(ctx context.Context, authRevs, digestRefs map[string]struct{}, limit int) []string
	ConfirmReturn(ctx context.Context, originalReqID, ackReqID string, returnedRevs []string) error
}

// TrackedRouteRequest executes tracked procedure routing and records Routed usages.
type TrackedRouteRequest struct {
	RequestID           model.RequestID
	Context             RouteContext
	WorkstreamID        model.WorkstreamID
	EpisodeRevisionID   model.RevisionID
	CandidateRevisions  []string
	Constraints         model.ConstraintState
	PreviousConstraints *model.ConstraintState
	ScenarioFresh       bool
	UnresolvedCompeting bool
	SiblingExploration  bool
	ExplicitReuse       bool
	ActiveAttempt       *AttemptRecord
	RecordUsage         bool // When true, persists Routed usages in SQLite for RequestID.
	NowUS               int64
}

// UntrackedMatchRequest matches procedures without a workstream/episode anchor.
// Independent of search_token_budget=0 tracking cap and writes zero usage rows.
type UntrackedMatchRequest struct {
	Context            RouteContext
	CandidateRevisions []string
}

// --- Structured Store Payload Records for Physical Alignment & Governance ---

type TaskLifecycle string

const (
	TaskLifecycleActive     TaskLifecycle = "active"
	TaskLifecycleCompleted  TaskLifecycle = "completed"
	TaskLifecycleAbandoned  TaskLifecycle = "abandoned"
	TaskLifecycleSuperseded TaskLifecycle = "superseded"
)

type TaskScopeMembership struct {
	RepositoryID *model.RepositoryID `json:"repository_instance_id,omitempty"`
	WorktreeIDs  []model.WorktreeID  `json:"worktree_instance_ids,omitempty"`
}

type TaskRecord struct {
	TaskID               model.TaskID          `json:"task_id"`
	RevisionID           model.RevisionID      `json:"revision_id"`
	Lifecycle            TaskLifecycle         `json:"lifecycle"`
	ContinuationOfTaskID *model.TaskID         `json:"continuation_of_task_id,omitempty"`
	SplitFromTaskID      *model.TaskID         `json:"split_from_task_id,omitempty"`
	RequestRootRefs      []string              `json:"request_root_refs,omitempty"`
	ScopeMemberships     []TaskScopeMembership `json:"scope_memberships,omitempty"`
	SourceWatermark      uint64                `json:"source_watermark"`
}

type WorkstreamStatus string

const (
	WorkstreamActive     WorkstreamStatus = "active"
	WorkstreamPaused     WorkstreamStatus = "paused"
	WorkstreamCompleted  WorkstreamStatus = "completed"
	WorkstreamAbandoned  WorkstreamStatus = "abandoned"
	WorkstreamSuperseded WorkstreamStatus = "superseded"
)

func (s WorkstreamStatus) IsTerminal() bool {
	return s == WorkstreamCompleted || s == WorkstreamAbandoned || s == WorkstreamSuperseded
}

type WorkstreamRecord struct {
	WorkstreamID    model.WorkstreamID   `json:"workstream_id"`
	RevisionID      model.RevisionID     `json:"revision_id"`
	TaskID          model.TaskID         `json:"task_id"`
	RepositoryID    *model.RepositoryID  `json:"repository_instance_id,omitempty"`
	WorktreeID      *model.WorktreeID    `json:"active_worktree_instance_id,omitempty"`
	Status          WorkstreamStatus     `json:"status"`
	ActiveEpisodeID *model.WorkEpisodeID `json:"active_episode_id,omitempty"`
	SourceWatermark uint64               `json:"source_watermark"`
}

type AttemptAdoptionStatus string

const (
	AdoptionCandidate           AttemptAdoptionStatus = "candidate"
	AdoptionSelected            AttemptAdoptionStatus = "selected"
	AdoptionPartiallyIntegrated AttemptAdoptionStatus = "partially_integrated"
	AdoptionIntegrated          AttemptAdoptionStatus = "integrated"
	AdoptionRejected            AttemptAdoptionStatus = "rejected"
)

func (s AttemptAdoptionStatus) IsAdopted() bool {
	return s == AdoptionSelected || s == AdoptionPartiallyIntegrated || s == AdoptionIntegrated
}

type AttemptExecutionStatus string

const (
	ExecRunning     AttemptExecutionStatus = "running"
	ExecCompleted   AttemptExecutionStatus = "completed"
	ExecFailed      AttemptExecutionStatus = "failed"
	ExecInterrupted AttemptExecutionStatus = "interrupted"
)

type AttemptLifecycleStatus string

const (
	AttemptLifecycleActive     AttemptLifecycleStatus = "active"
	AttemptLifecycleClosed     AttemptLifecycleStatus = "closed"
	AttemptLifecycleSuperseded AttemptLifecycleStatus = "superseded"
)

type StrategyContract struct {
	SearchPolicyRef       *string `json:"search_policy_ref,omitempty"`
	AcceptanceBoundaryRef string  `json:"acceptance_boundary_ref"`
	ExpectedEffect        string  `json:"expected_effect"`
}

type AttemptRecord struct {
	AttemptID              model.AttemptID               `json:"attempt_id"`
	RevisionID             model.RevisionID              `json:"revision_id"`
	PredecessorRevisionID  *model.RevisionID             `json:"predecessor_revision_id,omitempty"`
	RevisionGeneration     uint64                        `json:"revision_generation"`
	TaskID                 model.TaskID                  `json:"task_id"`
	WorkstreamID           model.WorkstreamID            `json:"workstream_id"`
	EpisodeID              *model.WorkEpisodeID          `json:"episode_id,omitempty"`
	RepositoryID           *model.RepositoryID           `json:"repository_instance_id,omitempty"`
	WorktreeIDs            []model.WorktreeID            `json:"worktree_instance_ids,omitempty"`
	ExecutionStatus        AttemptExecutionStatus        `json:"execution_status"`
	AdoptionStatus         AttemptAdoptionStatus         `json:"adoption_status"`
	Verification           model.CheckpointVerifierState `json:"verification"`
	LifecycleStatus        AttemptLifecycleStatus        `json:"lifecycle_status"`
	StrategyContract       StrategyContract              `json:"strategy_contract"`
	ParentVerificationRefs []string                      `json:"parent_verification_refs,omitempty"`
	OutcomeRefs            []string                      `json:"outcome_refs,omitempty"`
	FailureSignature       *string                       `json:"failure_signature,omitempty"`
	SourceWatermark        uint64                        `json:"source_watermark"`
}

type VerifierStatus string

const (
	VerifierStatusPassed       VerifierStatus = "passed"
	VerifierStatusFailed       VerifierStatus = "failed"
	VerifierStatusInconclusive VerifierStatus = "inconclusive"
)

type VerifierReceipt struct {
	Status VerifierStatus `json:"status"`
}

type ResultScope string

const (
	ResultScopeComplete ResultScope = "complete"
	ResultScopePartial  ResultScope = "partial"
)

type ResultEvidenceRecord struct {
	ResultEvidenceID model.ResultEvidenceID    `json:"result_evidence_id"`
	RevisionID       model.RevisionID          `json:"revision_id"`
	AttemptID        model.AttemptID           `json:"attempt_id"`
	Completeness     model.CaptureCompleteness `json:"completeness"`
	ResultScope      ResultScope               `json:"result_scope"`
	VerifierReceipt  *VerifierReceipt          `json:"verifier_receipt,omitempty"`
	Failure          *model.ResultFailure      `json:"failure,omitempty"`
	CreatedAtUS      int64                     `json:"created_at_us"`
}

type CheckpointAttemptRef struct {
	AttemptID  model.AttemptID  `json:"attempt_id"`
	RevisionID model.RevisionID `json:"revision_id"`
}

type WorkCheckpointRecord struct {
	EpisodeID                 model.WorkEpisodeID           `json:"episode_id"`
	EpisodeRevisionID         model.RevisionID              `json:"episode_revision_id"`
	SourceWatermark           uint64                        `json:"source_watermark"`
	ActiveAttemptIDs          []model.AttemptID             `json:"active_attempt_ids"`
	AttemptRevisionRefs       []CheckpointAttemptRef        `json:"attempt_revision_refs"`
	PhaseContract             model.PhaseContract           `json:"phase_contract"`
	OpenLoops                 []string                      `json:"open_loops"`
	VerifierState             model.CheckpointVerifierState `json:"verifier_state"`
	VerifierRefs              []string                      `json:"verifier_refs"`
	CurrentWorktreeSnapshotID *model.WorktreeSnapshotID     `json:"current_worktree_snapshot_id,omitempty"`
	CreatedReason             model.CheckpointReason        `json:"created_reason"`
	ContinuationCandidate     bool                          `json:"continuation_candidate"`
	CaptureGapRefs            []string                      `json:"capture_gap_refs,omitempty"`
	CaptureOutageRefs         []string                      `json:"capture_outage_refs,omitempty"`
	AlgorithmRevision         uint32                        `json:"algorithm_revision"`
}

// StableKey returns "<episode_id>:<source_watermark>:<created_reason>:<algorithm_revision>".
func (c WorkCheckpointRecord) StableKey() string {
	return fmt.Sprintf("%s:%d:%s:%d", c.EpisodeID, c.SourceWatermark, c.CreatedReason, c.AlgorithmRevision)
}

func (c WorkCheckpointRecord) Validate() error {
	if err := c.EpisodeID.Validate(); err != nil {
		return err
	}
	if err := c.EpisodeRevisionID.Validate(); err != nil {
		return err
	}
	if err := c.PhaseContract.Validate(); err != nil {
		return err
	}
	if c.SourceWatermark == 0 || c.AlgorithmRevision == 0 || !c.VerifierState.Valid() {
		return ErrInvalidInput
	}
	return nil
}

type PrimaryWorkBinding struct {
	TaskID       *model.TaskID        `json:"task_id,omitempty"`
	WorkstreamID *model.WorkstreamID  `json:"workstream_id,omitempty"`
	AttemptID    *model.AttemptID     `json:"attempt_id,omitempty"`
	EpisodeID    *model.WorkEpisodeID `json:"episode_id,omitempty"`
}

type WorkBindingRecord struct {
	WorkBindingRevisionID model.WorkBindingRevisionID  `json:"work_binding_revision_id"`
	PredecessorRevisionID *model.WorkBindingRevisionID `json:"predecessor_revision_id,omitempty"`
	RevisionGeneration    uint32                       `json:"revision_generation"`
	OperationID           model.OperationID            `json:"operation_id"`
	AssignmentStatus      string                       `json:"assignment_status"` // "resolved" | "provisional" | "conflicted"
	PrimaryBinding        PrimaryWorkBinding           `json:"primary_binding"`
	ScopeEffectRefs       []model.ScopeEffectID        `json:"scope_effect_refs,omitempty"`
	RecordedAtUS          int64                        `json:"recorded_at_us"`
}

type OperationRecord struct {
	OperationID                model.OperationID           `json:"operation_id"`
	OperationRevision          uint32                      `json:"operation_revision"`
	HostOccurrenceID           model.HostOccurrenceID      `json:"host_occurrence_id"`
	PairingState               string                      `json:"pairing_state"` // "paired" | "unpaired"
	CorrelationStrength        model.CorrelationStrength   `json:"correlation_strength"`
	NormalizationState         string                      `json:"normalization_state"` // "normalized" | "normalization_conflicted"
	PossibleDuplicateGroupID   *model.DuplicateGroupID     `json:"possible_duplicate_group_id,omitempty"`
	InputSourceObservationRefs []model.SourceObservationID `json:"input_source_observation_refs,omitempty"`
	ScopeEffectIDs             []model.ScopeEffectID       `json:"scope_effect_ids,omitempty"`
}

type ScopeEffectRecord struct {
	ScopeEffectID model.ScopeEffectID `json:"scope_effect_id"`
	OperationID   model.OperationID   `json:"operation_id"`
	RepositoryID  *model.RepositoryID `json:"repository_instance_id,omitempty"`
	WorktreeID    *model.WorktreeID   `json:"worktree_instance_id,omitempty"`
}

type ProcedureNegativeReviewEvent struct {
	ReviewEventID            model.RevisionID                    `json:"review_event_id"`
	NegativeEvidenceID       model.ProcedureNegativeEvidenceID   `json:"negative_evidence_id"`
	PredecessorReviewEventID *model.RevisionID                   `json:"predecessor_review_event_id,omitempty"`
	ReviewGeneration         uint32                              `json:"review_generation"`
	Status                   model.ProcedureNegativeReviewStatus `json:"status"`
	SuccessorUsageRevisionID *model.RevisionID                   `json:"successor_usage_revision_id,omitempty"`
	Reason                   string                              `json:"reason"`
	EvidenceRefs             codec.NonNilSlice[string]           `json:"evidence_refs"`
	CreatedAtUS              int64                               `json:"created_at_us"`
}

// UsageFeedbackSummary summarizes real routing, execution, and harm telemetry for distillation/dream.
type UsageFeedbackSummary struct {
	PublicationState     *model.ProcedurePublicationState `json:"publication_state,omitempty"`
	RoutedCount          uint32                           `json:"routed_count"`
	ExecutedCount        uint32                           `json:"executed_count"`
	PositiveCount        uint32                           `json:"positive_count"`
	NegativePendingCount uint32                           `json:"negative_pending_count"`
	NegativeUpheldCount  uint32                           `json:"negative_upheld_count"`
	IneffectiveCount     uint32                           `json:"ineffective_count"`
	HarmfulCount         uint32                           `json:"harmful_count"`
	QuarantinedContexts  uint32                           `json:"quarantined_contexts"`
	LatestNegativeSeq    int64                            `json:"latest_negative_seq"`
}

func (s UsageFeedbackSummary) HasActiveNegativeSignal() bool {
	return s.NegativePendingCount > 0 || s.NegativeUpheldCount > 0 || s.QuarantinedContexts > 0
}

// --- Presentation Formatting (Tracked & Untracked 05cdbcfe Contract) ---

type PresentationWhen struct {
	Stage    string   `json:"stage,omitempty"`
	Goals    []string `json:"goals,omitempty"`
	Signals  []string `json:"signals,omitempty"`
	Targets  []string `json:"targets,omitempty"`
	Requires []string `json:"requires,omitempty"`
	Excludes []string `json:"excludes,omitempty"`
}

type ProcedurePresentation struct {
	Title         string                  `json:"title,omitempty"`
	Description   string                  `json:"description,omitempty"`
	Kind          model.ProcedureKind     `json:"kind,omitempty"`
	UpdatedAt     string                  `json:"updated_at,omitempty"`
	When          *PresentationWhen       `json:"when,omitempty"`
	Decision      string                  `json:"decision"`
	Reason        string                  `json:"reason"`
	GuardrailOnly bool                    `json:"guardrail_only"`
	UsageTracked  bool                    `json:"usage_tracked"`
	Compacted     bool                    `json:"compacted,omitempty"`
	Avoid         []string                `json:"avoid"`
	Excludes      []string                `json:"excludes"`
	Pitfalls      []string                `json:"pitfalls"`
	Actions       *model.ProcedureActions `json:"actions,omitempty"`
	Done          *model.ProcedureDone    `json:"done,omitempty"`
}

// FormatPromptTimestamp formats microseconds since Unix epoch as "YYYY-MM-DD HH:MM UTC (Weekday)".
func FormatPromptTimestamp(us int64) string {
	t := time.UnixMicro(us).UTC()
	return t.Format("2006-01-02 15:04 UTC (Monday)")
}

func buildPresentationWhen(w model.ProcedureWhen) *PresentationWhen {
	pw := &PresentationWhen{
		Stage: w.Stage,
	}
	if len(w.Goals) > 0 {
		pw.Goals = slices.Clone(w.Goals)
	}
	if len(w.Signals) > 0 {
		pw.Signals = slices.Clone(w.Signals)
	}
	if len(w.Targets) > 0 {
		pw.Targets = slices.Clone(w.Targets)
	}
	if len(w.Requires) > 0 {
		pw.Requires = slices.Clone(w.Requires)
	}
	if len(w.Excludes) > 0 {
		pw.Excludes = slices.Clone(w.Excludes)
	}
	if pw.Stage == "" && len(pw.Goals) == 0 && len(pw.Signals) == 0 &&
		len(pw.Targets) == 0 && len(pw.Requires) == 0 && len(pw.Excludes) == 0 {
		return nil
	}
	return pw
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return slices.Clone(in)
}

// FormatTrackedPresentation formats a tracked RoutedProcedure into the MCP procedure card payload.
func FormatTrackedPresentation(rev *model.ProcedureRevision, item RoutedProcedure) ProcedurePresentation {
	apply := item.Decision == DecisionApply
	guardrail := item.Mode == GuidanceGuardrailOnly
	decision := "DEFER"
	if apply {
		decision = "APPLY"
	}
	p := ProcedurePresentation{
		Decision:      decision,
		Reason:        item.Reason,
		GuardrailOnly: guardrail,
		UsageTracked:  true,
		Avoid:         nonNilStrings(item.Avoid),
		Excludes:      nonNilStrings(item.Excludes),
		Pitfalls:      nonNilStrings(item.Pitfalls),
	}
	if rev != nil {
		p.Title = rev.Draft.Title
		p.Description = rev.Draft.Summary
		p.Kind = rev.Draft.Kind
		if rev.CreatedAtUS > 0 {
			p.UpdatedAt = FormatPromptTimestamp(rev.CreatedAtUS)
		}
		p.When = buildPresentationWhen(rev.Draft.When)
	}
	if apply && !guardrail {
		if item.Actions != nil {
			cp := *item.Actions
			p.Actions = &cp
		}
		if item.Done != nil {
			cp := *item.Done
			p.Done = &cp
		}
	}
	return p
}

// FormatUntrackedPresentation formats an untracked skill delivery card per commit 05cdbcfe:
// decision="APPLY", reason="scope_matched_untracked", guardrail_only=false, usage_tracked=false.
func FormatUntrackedPresentation(rev model.ProcedureRevision) ProcedurePresentation {
	actions := rev.Draft.Actions
	done := rev.Draft.Done
	p := ProcedurePresentation{
		Title:         rev.Draft.Title,
		Description:   rev.Draft.Summary,
		Kind:          rev.Draft.Kind,
		When:          buildPresentationWhen(rev.Draft.When),
		Decision:      "APPLY",
		Reason:        ReasonScopeMatchedUntracked,
		GuardrailOnly: false,
		UsageTracked:  false,
		Avoid:         nonNilStrings(rev.Draft.Actions.Avoid),
		Excludes:      nonNilStrings(rev.Draft.When.Excludes),
		Pitfalls:      nonNilStrings(rev.Draft.Pitfalls),
		Actions:       &actions,
		Done:          &done,
	}
	if rev.CreatedAtUS > 0 {
		p.UpdatedAt = FormatPromptTimestamp(rev.CreatedAtUS)
	}
	return p
}

// CompactProcedureCard compacts an oversized JSON procedure card into a snippet->get card
// preserving metadata + usage_tracked while dropping actions/done/pitfalls.
func CompactProcedureCard(card *ipc.McpItem) bool {
	if card == nil || card.Text == nil {
		return false
	}
	raw := *card.Text
	var parsed map[string]any
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return false
	}
	if already, ok := parsed["compacted"].(bool); ok && already {
		return false
	}
	compact := make(map[string]any, 10)
	for _, key := range []string{
		"title", "description", "kind", "updated_at", "when",
		"decision", "reason", "guardrail_only", "usage_tracked",
	} {
		if v, exists := parsed[key]; exists {
			compact[key] = v
		}
	}
	if len(compact) == 0 {
		return false
	}
	compact["compacted"] = true
	encoded, err := json.Marshal(compact)
	if err != nil || len(encoded) >= len(raw) {
		return false
	}
	s := string(encoded)
	card.Text = &s
	return true
}

func cardUsageTracked(card ipc.McpItem) bool {
	if card.Text == nil {
		return false
	}
	var meta struct {
		UsageTracked bool `json:"usage_tracked"`
	}
	if err := json.Unmarshal([]byte(*card.Text), &meta); err != nil {
		return false
	}
	return meta.UsageTracked
}

// BoundTrackedProcedures enforces search_token_budget on an MCP search envelope's procedures
// partition and returns ONLY the surviving tracked procedure revision IDs eligible for McpReturned.
//
// Critical contract (05cdbcfe + procedure_usage_harm.rs):
//   - Tracked cards (`usage_tracked: true`) obey `search_token_budget * 4` (capped at SearchHardBytes):
//     when `search_token_budget == 0`, tracked cards are stripped into `next_refs`, `truncated=true`,
//     and NOT returned for McpReturned confirmation.
//   - Untracked skill cards (`usage_tracked: false`) are independent of the `search_token_budget=0`
//     tracking cap and never enter McpReturned confirmation.
func BoundTrackedProcedures(env *ipc.McpResultEnvelope, searchTokenBudget uint32) []model.RevisionID {
	if env == nil {
		return nil
	}
	targetBytes := int(searchTokenBudget) * 4
	if targetBytes > SearchHardBytes {
		targetBytes = SearchHardBytes
	}

	envelopeLen := func() int {
		b, err := json.Marshal(env)
		if err != nil {
			return SearchHardBytes + 1
		}
		return len(b)
	}
	prependNextRef := func(ref string) {
		if ref == "" {
			return
		}
		filtered := make(codec.NonNilSlice[string], 0, len(env.NextRefs)+1)
		filtered = append(filtered, ref)
		for _, existing := range env.NextRefs {
			if existing != ref {
				filtered = append(filtered, existing)
			}
		}
		if len(filtered) > NextRefLimit {
			filtered = filtered[:NextRefLimit]
		}
		env.NextRefs = filtered
	}
	markOmitted := func() {
		env.Truncated = true
		if env.Status == ipc.McpStatusOk {
			env.Status = ipc.McpStatusPartial
		}
		if env.Completeness == "complete" {
			env.Completeness = "partial"
		}
	}

	// Pass 1: compact tracked cards first when over budget.
	if targetBytes > 0 && envelopeLen() > targetBytes {
		for i := len(env.Items.Procedures) - 1; i >= 0; i-- {
			if envelopeLen() <= targetBytes {
				break
			}
			if !cardUsageTracked(env.Items.Procedures[i]) {
				continue
			}
			if CompactProcedureCard(&env.Items.Procedures[i]) {
				ref := cardRef(env.Items.Procedures[i])
				prependNextRef(ref)
				markOmitted()
			}
		}
	}

	// Pass 2: drop tracked cards while over budget (or immediately when search_token_budget == 0).
	for {
		if targetBytes > 0 && envelopeLen() <= targetBytes {
			break
		}
		dropIdx := -1
		for i := len(env.Items.Procedures) - 1; i >= 0; i-- {
			if cardUsageTracked(env.Items.Procedures[i]) {
				dropIdx = i
				break
			}
		}
		if dropIdx < 0 {
			break
		}
		card := env.Items.Procedures[dropIdx]
		env.Items.Procedures = append(env.Items.Procedures[:dropIdx], env.Items.Procedures[dropIdx+1:]...)
		prependNextRef(cardRef(card))
		markOmitted()
	}

	// Collect surviving tracked procedure revision IDs eligible for real-stdout McpReturned.
	var confirmed []model.RevisionID
	for _, card := range env.Items.Procedures {
		if !cardUsageTracked(card) || card.ObjectRevisionRef == nil {
			continue
		}
		if rev, err := model.ParseRevisionID(*card.ObjectRevisionRef); err == nil {
			confirmed = append(confirmed, rev)
		}
	}
	return confirmed
}

func cardRef(card ipc.McpItem) string {
	if card.ObjectRevisionRef != nil && *card.ObjectRevisionRef != "" {
		return *card.ObjectRevisionRef
	}
	if card.ObjectRef != nil {
		return *card.ObjectRef
	}
	return ""
}

// ReferencedFields collects all ConstraintFields referenced recursively by expr.
func ReferencedFields(expr model.ConstraintExpr) map[model.ConstraintField]struct{} {
	out := make(map[model.ConstraintField]struct{})
	collectReferencedFields(expr, out)
	return out
}

func collectReferencedFields(expr model.ConstraintExpr, out map[model.ConstraintField]struct{}) {
	switch expr.Op {
	case model.OpAll, model.OpAny:
		for _, term := range expr.Terms {
			collectReferencedFields(term, out)
		}
	case model.OpNot:
		if expr.Term != nil {
			collectReferencedFields(*expr.Term, out)
		}
	case model.OpEq, model.OpIn, model.OpExists, model.OpChanged, model.OpTransitioned:
		if expr.Field.Valid() {
			out[expr.Field] = struct{}{}
		}
	}
}

func mergeSortedUnique[T ~string](dst *codec.NonNilSlice[T], extra []T) {
	if len(extra) == 0 {
		if *dst == nil {
			*dst = make(codec.NonNilSlice[T], 0)
		}
		return
	}
	combined := append([]T(nil), (*dst)...)
	combined = append(combined, extra...)
	slices.Sort(combined)
	combined = slices.Compact(combined)
	*dst = codec.NonNilSlice[T](combined)
}

func parseNullableString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func strPtr(s string) *string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	v := s
	return &v
}
