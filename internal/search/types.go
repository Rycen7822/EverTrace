package search

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"evertrace/internal/config"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

// Core retrieval, ranking, deadline, and output truncation constants.
const (
	MaxQueryBytes = 8192

	FastSearchDeadline    = 750 * time.Millisecond
	DeepSearchMaxDeadline = 10 * time.Second

	LocalFallbackReserve    = 250 * time.Millisecond
	DeepRewriteSafetyMargin = 500 * time.Millisecond
	RerankTailReserve       = 50 * time.Millisecond

	RRFK               float32 = 60.0
	DeepRRFK           float32 = 60.0
	JointBoostWeight   float32 = 0.25
	MaxFetchMultiplier         = 4
	MinFetchLimit              = 16
	MaxFetchLimit              = 128

	RerankDocMaxBytes = 4_096

	GetPayloadMaxBytes        = 8_192
	GetEvidenceWindowRadius   = 1
	GetMaxEvidenceItems       = 4
	GetEvidenceSnippetBytes   = 800
	GetMaxNextRefs            = 8
	SearchMaxNextRefs         = 32
	DormantFallbackMaxItems   = 3
	CodeEvolutionMaxSteps     = 12
	CodeEvolutionSnippetBytes = 280
	CodeEvolutionMaxNextRefs  = 8

	SearchEvidenceSurface = "evidence_surface"
	AtomSupersedesRel     = "atom_supersedes"
)

var (
	ErrInvalidQuery      = errors.New("search: invalid query")
	ErrStore             = errors.New("search: store error")
	ErrCorrupt           = errors.New("search: corrupt search state")
	ErrDeadlineExhausted = errors.New("search: deadline exhausted")
)

// Clock abstracts wall time for deterministic tests.
type Clock interface {
	Now() time.Time
	NowUS() int64
}

// SystemClock implements Clock using time.Now().
type SystemClock struct{}

func (SystemClock) Now() time.Time { return time.Now() }
func (SystemClock) NowUS() int64   { return time.Now().UnixMicro() }

func resolveClock(c Clock) Clock {
	if c == nil {
		return SystemClock{}
	}
	return c
}

// contextWithClockDeadline derives a wall-clock timeout from the remaining budget
// on clk so an injected/synthetic Clock lagging wall time never expires ctx early.
func contextWithClockDeadline(
	ctx context.Context,
	deadline time.Time,
	clk Clock,
) (context.Context, context.CancelFunc) {
	rem := deadline.Sub(resolveClock(clk).Now())
	if rem <= 0 {
		return context.WithTimeout(ctx, 0)
	}
	return context.WithTimeout(ctx, rem)
}

// --- Query DSL & Facet Enums ---

type SourceBoundary string

const (
	SourceBoundaryUser              SourceBoundary = "user"
	SourceBoundaryAssistant         SourceBoundary = "assistant"
	SourceBoundaryTool              SourceBoundary = "tool"
	SourceBoundaryHost              SourceBoundary = "host"
	SourceBoundaryImported          SourceBoundary = "imported"
	SourceBoundaryProjectPolicy     SourceBoundary = "project_policy"
	SourceBoundaryObjectiveEvidence SourceBoundary = "objective_evidence"
	SourceBoundaryAgentInferred     SourceBoundary = "agent_inferred"
)

func (b SourceBoundary) Valid() bool {
	switch b {
	case SourceBoundaryUser, SourceBoundaryAssistant, SourceBoundaryTool, SourceBoundaryHost,
		SourceBoundaryImported, SourceBoundaryProjectPolicy, SourceBoundaryObjectiveEvidence,
		SourceBoundaryAgentInferred:
		return true
	default:
		return false
	}
}

type StatementRole string

const (
	StatementObservedSymptom    StatementRole = "observed_symptom"
	StatementDesiredOutcome     StatementRole = "desired_outcome"
	StatementHypothesis         StatementRole = "hypothesis"
	StatementDisputedClaim      StatementRole = "disputed_claim"
	StatementExplicitConstraint StatementRole = "explicit_constraint"
	StatementOther              StatementRole = "other"
	StatementUnknown            StatementRole = "unknown"
)

func (r StatementRole) Valid() bool {
	switch r {
	case StatementObservedSymptom, StatementDesiredOutcome, StatementHypothesis,
		StatementDisputedClaim, StatementExplicitConstraint, StatementOther, StatementUnknown:
		return true
	default:
		return false
	}
}

type LifecycleBoundary string

const (
	LifecycleActive   LifecycleBoundary = "active"
	LifecycleTerminal LifecycleBoundary = "terminal"
	LifecycleAny      LifecycleBoundary = "any"
)

func (l LifecycleBoundary) Valid() bool {
	return l == LifecycleActive || l == LifecycleTerminal || l == LifecycleAny
}

type ScopeBoundaryKind string

const (
	ScopeBoundaryTask       ScopeBoundaryKind = "task"
	ScopeBoundaryRepository ScopeBoundaryKind = "repository"
	ScopeBoundaryWorktree   ScopeBoundaryKind = "worktree"
)

type ScopeBoundary struct {
	Kind         ScopeBoundaryKind  `json:"kind"`
	TaskID       model.TaskID       `json:"task_id,omitempty"`
	RepositoryID model.RepositoryID `json:"repository_id,omitempty"`
	WorktreeID   model.WorktreeID   `json:"worktree_id,omitempty"`
}

func (s ScopeBoundary) Valid() bool {
	switch s.Kind {
	case ScopeBoundaryTask:
		return s.TaskID.Validate() == nil
	case ScopeBoundaryRepository:
		return s.RepositoryID.Validate() == nil
	case ScopeBoundaryWorktree:
		return s.WorktreeID.Validate() == nil
	default:
		return false
	}
}

type Polarity string

const (
	PolarityPositive Polarity = "positive"
	PolarityNegative Polarity = "negative"
)

type FacetParseStatus string

const (
	FacetParseComplete FacetParseStatus = "complete"
	FacetParsePartial  FacetParseStatus = "partial"
	FacetParseUnknown  FacetParseStatus = "unknown"
)

type ProtectedFacetKind string

const (
	ProtectedFacetExactIdentifier  ProtectedFacetKind = "exact_identifier"
	ProtectedFacetConditionLiteral ProtectedFacetKind = "condition_literal"
	ProtectedFacetExclusion        ProtectedFacetKind = "exclusion"
	ProtectedFacetRelation         ProtectedFacetKind = "relation"
)

type ProtectedFacet struct {
	Kind     ProtectedFacetKind `json:"kind"`
	Position uint16             `json:"position"`
}

type TemporalMode string

const (
	TemporalCurrent  TemporalMode = "current"
	TemporalAsOf     TemporalMode = "as_of"
	TemporalBefore   TemporalMode = "before"
	TemporalAfter    TemporalMode = "after"
	TemporalInterval TemporalMode = "interval"
	TemporalSequence TemporalMode = "sequence"
	TemporalAny      TemporalMode = "any"
	TemporalUnknown  TemporalMode = "unknown"
)

type TemporalOrdering string

const (
	OrderByValidityStart  TemporalOrdering = "validity_start"
	OrderBySupersession   TemporalOrdering = "supersession"
	OrderBySourceSequence TemporalOrdering = "source_sequence"
	OrderByEventTime      TemporalOrdering = "event_time"
)

type TemporalQualifierKind string

const (
	QualifierSourceSeqAtMost      TemporalQualifierKind = "source_sequence_at_most"
	QualifierSourceSeqBefore      TemporalQualifierKind = "source_sequence_before"
	QualifierSourceSeqAfter       TemporalQualifierKind = "source_sequence_after"
	QualifierEventTimeAsOf        TemporalQualifierKind = "event_time_as_of"
	QualifierEventTimeBefore      TemporalQualifierKind = "event_time_before"
	QualifierEventTimeAfter       TemporalQualifierKind = "event_time_after"
	QualifierEventTimeInterval    TemporalQualifierKind = "event_time_interval"
	QualifierValidityAsOf         TemporalQualifierKind = "validity_as_of"
	QualifierValidityStartsBefore TemporalQualifierKind = "validity_starts_before"
	QualifierValidityStartsAfter  TemporalQualifierKind = "validity_starts_after"
	QualifierValidityInterval     TemporalQualifierKind = "validity_interval"
	QualifierOrderBy              TemporalQualifierKind = "order_by"
)

type TemporalQualifier struct {
	Kind      TemporalQualifierKind     `json:"kind"`
	SourceRef model.SourceObservationID `json:"source_ref,omitempty"`
	Sequence  uint64                    `json:"sequence,omitempty"`
	AtUS      int64                     `json:"at_us,omitempty"`
	StartUS   int64                     `json:"start_us,omitempty"`
	EndUS     int64                     `json:"end_us,omitempty"`
	Domain    TemporalOrdering          `json:"domain,omitempty"`
}

type AnswerShape string

const (
	AnswerSourceSnippet      AnswerShape = "source_snippet"
	AnswerEntityList         AnswerShape = "entity_list"
	AnswerCount              AnswerShape = "count"
	AnswerTemporalComparison AnswerShape = "temporal_comparison"
	AnswerTimeline           AnswerShape = "timeline"
	AnswerLatest             AnswerShape = "latest"
)

type CountUnit string

const (
	CountSourceObservation CountUnit = "source_observation"
	CountObjectRevision    CountUnit = "object_revision"
)

type QuantityConstraintKind string

const (
	QuantityResultLimit   QuantityConstraintKind = "result_limit"
	QuantityDistinctCount QuantityConstraintKind = "distinct_count"
)

type QuantityConstraint struct {
	Kind  QuantityConstraintKind `json:"kind"`
	Limit uint32                 `json:"limit,omitempty"`
	Unit  CountUnit              `json:"unit,omitempty"`
}

type SearchIntent string

const (
	IntentStageAssistance SearchIntent = "stage_assistance"
	IntentFailureRecovery SearchIntent = "failure_recovery"
	IntentHistoryLookup   SearchIntent = "history_lookup"
	IntentNormativeCheck  SearchIntent = "normative_check"
)

type SearchApplicabilityContext struct {
	Current  model.ConstraintState  `json:"current"`
	Previous *model.ConstraintState `json:"previous,omitempty"`
}

type RecordStateFilter struct {
	ApplicabilityContext *SearchApplicabilityContext `json:"applicability_context,omitempty"`
}

// QueryFacetSet captures structured query constraints extracted from the DSL.
type QueryFacetSet struct {
	ObjectKind           string                     `json:"object_kind,omitempty"`
	RecordStates         *RecordStateFilter         `json:"record_states,omitempty"`
	CaptureCompleteness  *model.CaptureCompleteness `json:"capture_completeness,omitempty"`
	StatementRole        StatementRole              `json:"statement_role"`
	ParseStatus          FacetParseStatus           `json:"parse_status"`
	TargetAnchors        []string                   `json:"target_anchors,omitempty"`
	ExactIdentifiers     []string                   `json:"exact_identifiers,omitempty"`
	ConditionLiterals    []string                   `json:"condition_literals,omitempty"`
	RelationRequirements []string                   `json:"relation_requirements,omitempty"`
	Polarity             Polarity                   `json:"polarity"`
	ExplicitExclusions   []string                   `json:"explicit_exclusions,omitempty"`
	TemporalMode         TemporalMode               `json:"temporal_mode"`
	TemporalQualifiers   []TemporalQualifier        `json:"temporal_qualifiers,omitempty"`
	QuantityConstraints  []QuantityConstraint       `json:"quantity_constraints,omitempty"`
	ScopeBoundary        *ScopeBoundary             `json:"scope_boundary,omitempty"`
	SourceBoundary       *SourceBoundary            `json:"source_boundary,omitempty"`
	AnswerShape          *AnswerShape               `json:"answer_shape,omitempty"`
	LifecycleBoundary    LifecycleBoundary          `json:"lifecycle_boundary"`
}

// DefaultQueryFacetSet constructs a valid positive/current/active QueryFacetSet.
func DefaultQueryFacetSet() QueryFacetSet {
	return QueryFacetSet{
		StatementRole:     StatementUnknown,
		ParseStatus:       FacetParseComplete,
		Polarity:          PolarityPositive,
		TemporalMode:      TemporalCurrent,
		LifecycleBoundary: LifecycleActive,
	}
}

func (f QueryFacetSet) Validate() error {
	if f.StatementRole != "" && !f.StatementRole.Valid() {
		return ErrInvalidQuery
	}
	if f.ScopeBoundary != nil && !f.ScopeBoundary.Valid() {
		return ErrInvalidQuery
	}
	if f.SourceBoundary != nil && !f.SourceBoundary.Valid() {
		return ErrInvalidQuery
	}
	if f.LifecycleBoundary != "" && !f.LifecycleBoundary.Valid() {
		return ErrInvalidQuery
	}
	if f.CaptureCompleteness != nil {
		switch *f.CaptureCompleteness {
		case model.CaptureCompletenessComplete, model.CaptureCompletenessPartial, model.CaptureCompletenessOpaque:
		default:
			return ErrInvalidQuery
		}
	}
	if f.RecordStates != nil && f.RecordStates.ApplicabilityContext != nil {
		if err := f.RecordStates.ApplicabilityContext.Current.Validate(); err != nil {
			return ErrInvalidQuery
		}
		if f.RecordStates.ApplicabilityContext.Previous != nil {
			if err := f.RecordStates.ApplicabilityContext.Previous.Validate(); err != nil {
				return ErrInvalidQuery
			}
		}
	}
	return nil
}

// PermitsEvidenceSurfaces reports whether raw evidence_surface rows may be searched.
func (f QueryFacetSet) PermitsEvidenceSurfaces() bool {
	if f.ObjectKind != "" && f.ObjectKind != SearchEvidenceSurface {
		return false
	}
	return f.RecordStates == nil
}

func (f QueryFacetSet) Clone() QueryFacetSet {
	out := f
	if f.CaptureCompleteness != nil {
		v := *f.CaptureCompleteness
		out.CaptureCompleteness = &v
	}
	if f.ScopeBoundary != nil {
		v := *f.ScopeBoundary
		out.ScopeBoundary = &v
	}
	if f.SourceBoundary != nil {
		v := *f.SourceBoundary
		out.SourceBoundary = &v
	}
	if f.AnswerShape != nil {
		v := *f.AnswerShape
		out.AnswerShape = &v
	}
	out.TargetAnchors = append([]string(nil), f.TargetAnchors...)
	out.ExactIdentifiers = append([]string(nil), f.ExactIdentifiers...)
	out.ConditionLiterals = append([]string(nil), f.ConditionLiterals...)
	out.RelationRequirements = append([]string(nil), f.RelationRequirements...)
	out.ExplicitExclusions = append([]string(nil), f.ExplicitExclusions...)
	out.TemporalQualifiers = append([]TemporalQualifier(nil), f.TemporalQualifiers...)
	out.QuantityConstraints = append([]QuantityConstraint(nil), f.QuantityConstraints...)
	return out
}

// --- Suppression, Budget & SearchContext ---

type SuppressionSnapshot struct {
	Available  bool
	Generation int64
	RefHashes  map[string]struct{}
}

func CurrentSuppression(generation int64, hashes map[string]struct{}) SuppressionSnapshot {
	if hashes == nil {
		hashes = map[string]struct{}{}
	}
	return SuppressionSnapshot{
		Available:  true,
		Generation: generation,
		RefHashes:  hashes,
	}
}

func UnavailableSuppression() SuppressionSnapshot {
	return SuppressionSnapshot{Available: false}
}

type RetrievalBudget struct {
	CandidatesRemaining uint32
	TokensRemaining     uint32
	LatencyUSRemaining  uint64
	HopsRemaining       uint8
	FollowUpsRemaining  uint8
}

func (b *RetrievalBudget) ConsumeCandidateText(byteLen int) error {
	cost := estimateTokensLen(byteLen)
	if cost > b.TokensRemaining {
		return ErrDeadlineExhausted
	}
	b.TokensRemaining -= cost
	return nil
}

type BindingStrength string

const (
	BindingExactClaim       BindingStrength = "exact_claim"
	BindingConnectionScoped BindingStrength = "connection_scoped"
	BindingCwdOnly          BindingStrength = "cwd_only"
	BindingUnresolved       BindingStrength = "unresolved"
)

type WorkspaceKind string

const (
	WorkspaceActive     WorkspaceKind = "active"
	WorkspaceRepository WorkspaceKind = "repository"
	WorkspaceWorktree   WorkspaceKind = "worktree"
	WorkspacePathHint   WorkspaceKind = "path_hint"
)

type WorkspaceSpec struct {
	Kind         WorkspaceKind
	RepositoryID *model.RepositoryID
	WorktreeID   *model.WorktreeID
	PathHint     string
}

type QueryAnchor struct {
	Strength          BindingStrength
	SessionID         string
	ExecutionLaneID   *model.ExecutionLaneID
	TaskID            *model.TaskID
	WorkstreamID      *model.WorkstreamID
	EpisodeRevisionID *model.RevisionID
	RepositoryID      *model.RepositoryID
	WorktreeID        *model.WorktreeID
}

type SearchContext struct {
	Anchor          QueryAnchor
	Intent          SearchIntent
	RawQuery        string
	ProtectedQuery  string
	ProtectedFacets []ProtectedFacet
	QueryFacets     QueryFacetSet
	TaskID          *model.TaskID
	RepositoryID    *model.RepositoryID
	WorktreeID      *model.WorktreeID
	Suppression     SuppressionSnapshot
	Budget          RetrievalBudget
}

func (c SearchContext) Validate() error {
	if len(c.RawQuery) == 0 || len(c.RawQuery) > MaxQueryBytes {
		return ErrInvalidQuery
	}
	if len(c.ProtectedQuery) > MaxQueryBytes {
		return ErrInvalidQuery
	}
	return c.QueryFacets.Validate()
}

func (c SearchContext) Clone() SearchContext {
	out := c
	out.QueryFacets = c.QueryFacets.Clone()
	out.ProtectedFacets = append([]ProtectedFacet(nil), c.ProtectedFacets...)
	if c.Suppression.RefHashes != nil {
		cp := make(map[string]struct{}, len(c.Suppression.RefHashes))
		for k := range c.Suppression.RefHashes {
			cp[k] = struct{}{}
		}
		out.Suppression.RefHashes = cp
	}
	return out
}

// --- Candidates & Engine Results ---

type RetrievalCompleteness string

const (
	CompletenessComplete   RetrievalCompleteness = "complete"
	CompletenessPartial    RetrievalCompleteness = "partial"
	CompletenessConflicted RetrievalCompleteness = "conflicted"
	CompletenessUnknown    RetrievalCompleteness = "unknown"
)

type SearchCandidateVariant string

const (
	CandidateObject          SearchCandidateVariant = "object"
	CandidateEvidenceSurface SearchCandidateVariant = "evidence_surface"
)

type SearchCurrentness string

const (
	CurrentnessCurrent    SearchCurrentness = "current"
	CurrentnessHistorical SearchCurrentness = "historical"
)

type NormativeResolutionState string

const (
	NormativeActive               NormativeResolutionState = "active"
	NormativeInapplicable         NormativeResolutionState = "inapplicable"
	NormativeShadowed             NormativeResolutionState = "shadowed"
	NormativeApplicabilityUnknown NormativeResolutionState = "applicability_unknown"
	NormativeSupportUnavailable   NormativeResolutionState = "support_unavailable"
)

type SemanticResolution struct {
	Normative *NormativeResolutionState `json:"normative,omitempty"`
}

type SearchCandidate struct {
	CandidateID          string                  `json:"candidate_id"`
	DocID                string                  `json:"doc_id"`
	SourceSequence       *int64                  `json:"source_sequence,omitempty"`
	SourceTimeUS         *int64                  `json:"source_time_us,omitempty"`
	ValidityInterval     *model.ValidityInterval `json:"validity_interval,omitempty"`
	SourceRef            string                  `json:"source_ref"`
	RowVariant           SearchCandidateVariant  `json:"row_variant"`
	Currentness          *SearchCurrentness      `json:"currentness,omitempty"`
	ObjectKind           string                  `json:"object_kind,omitempty"`
	Text                 string                  `json:"text"`
	SourceRole           string                  `json:"source_role,omitempty"`
	ContentTrust         string                  `json:"content_trust,omitempty"`
	CaptureCompleteness  string                  `json:"capture_completeness,omitempty"`
	Authority            string                  `json:"authority,omitempty"`
	RepositoryID         string                  `json:"repository_id,omitempty"`
	WorktreeID           string                  `json:"worktree_id,omitempty"`
	TaskID               string                  `json:"task_id,omitempty"`
	SuppressionRefHash   string                  `json:"suppression_ref_hash,omitempty"`
	RetrievalOrigins     map[string]struct{}     `json:"retrieval_origins"`
	InstructionAuthority string                  `json:"instruction_authority"`
	Conflicted           bool                    `json:"conflicted"`
	SemanticResolution   *SemanticResolution     `json:"semantic_resolution,omitempty"`
	EventTimeUS          int64                   `json:"-"`
	RecordedAtUS         int64                   `json:"-"`
	TimeDomain           string                  `json:"-"`
}

func (c SearchCandidate) IsExact() bool {
	if c.RetrievalOrigins == nil {
		return false
	}
	_, ex := c.RetrievalOrigins["exact"]
	_, evEx := c.RetrievalOrigins["evidence_exact"]
	return ex || evEx
}

type EngineResult struct {
	Layer                 string
	Completeness          RetrievalCompleteness
	ProjectionFrontier    int64
	AuthoritativeFrontier int64
	DegradedReasons       map[string]struct{}
	Candidates            []SearchCandidate
	OmittedRefs           map[string]struct{}
	Budget                RetrievalBudget
}

// --- High-Level Service DTOs ---

type ServiceStatus string

const (
	StatusOk              ServiceStatus = "ok"
	StatusNoMatch         ServiceStatus = "no_match"
	StatusNotFound        ServiceStatus = "not_found"
	StatusPartial         ServiceStatus = "partial"
	StatusConflict        ServiceStatus = "conflict"
	StatusDegradedIndex   ServiceStatus = "degraded_index"
	StatusInvalidInput    ServiceStatus = "invalid_input"
	StatusScopeUnresolved ServiceStatus = "scope_unresolved"
	StatusUntrusted       ServiceStatus = "untrusted"
	StatusNoRecallNeeded  ServiceStatus = "no_recall_needed"
)

type ItemPartition string

const (
	PartitionMemory    ItemPartition = "memory"
	PartitionProcedure ItemPartition = "procedure"
	PartitionEvidence  ItemPartition = "evidence"
)

type ServiceItem struct {
	Partition            ItemPartition              `json:"partition"`
	Kind                 string                     `json:"kind"`
	ObjectRef            string                     `json:"object_ref,omitempty"`
	ObjectRevisionRef    string                     `json:"object_revision_ref,omitempty"`
	SourceRevisionRef    string                     `json:"source_revision_ref,omitempty"`
	Scope                string                     `json:"scope,omitempty"`
	Applicability        string                     `json:"applicability,omitempty"`
	Authority            string                     `json:"authority,omitempty"`
	ContentTrust         model.ContentTrust         `json:"content_trust"`
	CaptureCompleteness  string                     `json:"capture_completeness,omitempty"`
	InstructionAuthority model.InstructionAuthority `json:"instruction_authority"`
	Text                 string                     `json:"text,omitempty"`
	Conflicted           bool                       `json:"conflicted,omitempty"`
}

type SearchRequest struct {
	RequestID        string
	Workspace        string // defaults to "@active"
	Input            string
	Refs             []string
	Anchor           QueryAnchor
	Intent           SearchIntent // defaults to IntentStageAssistance
	Config           *config.Config
	DeadlineOverride time.Duration // optional test override; 0 uses Fast/Deep defaults
	Cursor           string        // optional 56-hex opaque pagination cursor
	PageSize         int           // optional pagination limit when Cursor or PageSize > 0
}

type SearchResult struct {
	RequestID    string                `json:"request_id"`
	Status       ServiceStatus         `json:"status"`
	Scope        string                `json:"scope"`
	Freshness    string                `json:"freshness"`
	Completeness RetrievalCompleteness `json:"completeness"`
	Items        []ServiceItem         `json:"items"`
	Warnings     []string              `json:"warnings"`
	Truncated    bool                  `json:"truncated"`
	NextRefs     []string              `json:"next_refs"`
	NextCursor   string                `json:"next_cursor,omitempty"`
	Frontier     int64                 `json:"frontier"`
}

type DueRequest struct {
	RequestID string
	Workspace string
	Anchor    QueryAnchor
}

type GetRequest struct {
	RequestID string
	Workspace string
	Input     string // ref or "history:<file>"
	Anchor    QueryAnchor
}

type GetResult struct {
	RequestID    string                `json:"request_id"`
	Status       ServiceStatus         `json:"status"`
	Scope        string                `json:"scope"`
	Freshness    string                `json:"freshness"`
	Completeness RetrievalCompleteness `json:"completeness"`
	Items        []ServiceItem         `json:"items"`
	Warnings     []string              `json:"warnings"`
	Truncated    bool                  `json:"truncated"`
	NextRefs     []string              `json:"next_refs"`
}

// --- Narrow Decoupled Interfaces (zero dependency on internal/forgetting, internal/procedure, internal/recall) ---

// VitalityOverlaySnapshot is a read-only snapshot of dormant logical IDs and
// fade multipliers (0..=10000 bps) keyed by logical atom_id / procedure_id.
type VitalityOverlaySnapshot struct {
	DormantIDs map[string]struct{}
	FadeBps    map[string]uint16
}

// VitalityOverlay provides zero-SQL read access to vitality state on the hot search path.
type VitalityOverlay interface {
	OverlaySnapshot() VitalityOverlaySnapshot
}

// VitalityRecorder records weak search hits (Top-3 active) and strong uses (Get).
type VitalityRecorder interface {
	RecordWeakHits(ctx context.Context, kind string, ids []string, nowUS int64) error
	RecordStrongUse(ctx context.Context, kind, id string, wakeDormant bool, nowUS int64) error
}

// TrackedRouteRequest carries inputs for tracked procedure routing when an
// execution anchor (workstream + episode) is present.
type TrackedRouteRequest struct {
	Frontier            int64
	Anchor              QueryAnchor
	Intent              SearchIntent
	ProtectedQuery      string
	CandidateRevisions  []string
	IncludeProbationary bool
	NowUS               int64
	RequestID           string
}

// RoutedProcedureItem is a single procedure decision emitted by ProcedureRouter.
type RoutedProcedureItem struct {
	ProcedureID   model.ProcedureID
	RevisionID    model.RevisionID
	Decision      string // "APPLY" | "DEFER"
	Reason        string
	GuardrailOnly bool
	UsageTracked  bool
	Draft         *model.ProcedureDraft
	UpdatedAtUS   int64
	Avoid         []string
	Excludes      []string
	Pitfalls      []string
	Actions       *model.ProcedureActions
	Done          *model.ProcedureDone
}

// UntrackedMatchRequest carries inputs for untracked skill delivery when no
// (workstream, episode) execution anchor exists (e.g. cwd_only).
type UntrackedMatchRequest struct {
	Frontier            int64
	RepositoryID        *model.RepositoryID
	WorktreeID          *model.WorktreeID
	Intent              SearchIntent
	CandidateRevisions  []string
	IncludeProbationary bool
}

// ProcedureRouter is the narrow seam into internal/procedure so internal/search
// compiles and tests 100% independently in parallel with w2-proc-recall.
type ProcedureRouter interface {
	BridgeFromDigests(ctx context.Context, r *store.ReadTx, authRevs map[string]struct{}, digestRefs map[string]struct{}, limit int) ([]string, error)
	RouteTracked(ctx context.Context, req TrackedRouteRequest) ([]RoutedProcedureItem, error)
	MatchUntracked(ctx context.Context, req UntrackedMatchRequest) ([]model.ProcedureRevision, error)
}

// RecallValidityKind mirrors recall.RecallNeedValidity.
type RecallValidityKind uint8

const (
	RecallValid RecallValidityKind = iota
	RecallUnavailable
	RecallTerminal
)

// RecallValidationOutcome is returned by RecallNeedValidator.
type RecallValidationOutcome struct {
	Kind          RecallValidityKind
	TerminalState model.RecallObligationState
}

// RecallNeedValidator is the narrow seam into internal/recall for @due delivery.
type RecallNeedValidator interface {
	RevalidateForDelivery(ctx context.Context, r *store.ReadTx, need model.RecallNeed, nowUS int64) (RecallValidationOutcome, error)
}

// RecallAgentResponseOutcome reports the result of a @due recall ledger mutation.
type RecallAgentResponseOutcome uint8

const (
	RecallUpdateCommitted RecallAgentResponseOutcome = iota
	RecallUpdateAlreadyReturned
	RecallUpdateNotClaimable
	RecallUpdateUnavailable
	RecallUpdateRepoRestricted
)

// RecallLedgerWriter is the optional seam implemented by internal/recall adapters
// (wired via Service.RecallLedger or type-asserted on Service.RecallValidator) so
// recall owns recall_needs/recall_ledger_events mutations while keeping
// internal/search acyclic.
type RecallLedgerWriter interface {
	RecordAgentResponse(
		ctx context.Context,
		st *store.Store,
		needID model.RecallNeedID,
		resp model.RecallAgentResponse,
		requestID string,
		nowUS int64,
		checkScopeBlocked func(ctx context.Context, rx *store.ReadTx, live model.RecallNeed) (bool, error),
		revalidate func(ctx context.Context, rx *store.ReadTx, live model.RecallNeed, nowUS int64) (RecallValidationOutcome, error),
	) (model.RecallNeed, RecallAgentResponseOutcome, error)
	TransitionNeedTerminal(
		ctx context.Context,
		st *store.Store,
		needID model.RecallNeedID,
		terminalState model.RecallObligationState,
		nowUS int64,
		revalidate func(ctx context.Context, rx *store.ReadTx, live model.RecallNeed, nowUS int64) (RecallValidationOutcome, error),
	) error
}

// ReadAuthorizer validates repository & source read policies prior to external
// LLM/Rerank egress and output delivery. Deadline expiry MUST return
// ErrDeadlineExhausted (never misclassified as blocked/source_read_restricted).
type ReadAuthorizer interface {
	BlockedRepositories(ctx context.Context, r *store.ReadTx, repoIDs []model.RepositoryID) (map[model.RepositoryID]struct{}, error)
	AuthorizeCandidates(ctx context.Context, r *store.ReadTx, repoCtx *model.RepositoryID, candidates []SearchCandidate) (authorized []SearchCandidate, blockedIDs map[string]struct{}, err error)
	AuthorizeObject(ctx context.Context, r *store.ReadTx, repoCtx *model.RepositoryID, objectKind, objectID, revisionID string, docRepoID *string) (bool, error)
}

// --- Shared UTF-8 / Token Helpers ---

func estimateTokens(text string) uint32 {
	return estimateTokensLen(len(text))
}

func estimateTokensLen(n int) uint32 {
	if n <= 0 {
		return 1
	}
	v := (n + 3) / 4
	if v < 1 {
		return 1
	}
	return uint32(v)
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

func truncateUTF8Snippet(s string, maxBytes int) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) <= maxBytes {
		return trimmed
	}
	prefix := strings.TrimRight(truncateUTF8Bytes(trimmed, maxBytes), " \t\r\n")
	return prefix + "..."
}
