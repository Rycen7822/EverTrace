package llm

import (
	"fmt"
	"strings"
	"unicode"

	"evertrace/internal/codec"
	"evertrace/internal/model"
)

// --- Type aliases matching both frozen contracts (03_pipeline_dream_and_search.md §5.1)
// and Rust provider.rs naming (MANIFEST.md) ---

type (
	BoundaryInput          = SessionBoundaryInput
	BoundaryDecision       = SessionBoundaryDecision
	EpisodeSummary         = ProviderEpisodeSummary
	ProcedureDistillInput  = ProcedureDistillationInput
	ProcedureDistillOutput = ProcedureDistillationOutput
	DeepDreamActiveInput   = DeepDreamActiveInspectInput
	DeepDreamActiveOutput  = DeepDreamActiveInspectOutput
)

// --- Shared Provider Value DTOs ---

type ProviderAtomValue struct {
	Text       string                    `json:"text"`
	Subject    string                    `json:"subject"`
	Predicate  string                    `json:"predicate"`
	Object     *string                   `json:"object"`
	Qualifiers []model.SemanticQualifier `json:"qualifiers"`
}

// ToModelAtomValue converts a provider atom value into a domain model.AtomValue.
func (v ProviderAtomValue) ToModelAtomValue() model.AtomValue {
	quals := make(codec.NonNilSlice[model.SemanticQualifier], len(v.Qualifiers))
	copy(quals, v.Qualifiers)
	var obj *string
	if v.Object != nil {
		s := *v.Object
		obj = &s
	}
	return model.AtomValue{
		Text:                 v.Text,
		Subject:              v.Subject,
		Predicate:            v.Predicate,
		Object:               obj,
		Qualifiers:           quals,
		CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
}

func (v *ProviderAtomValue) UnmarshalJSON(data []byte) error {
	var raw struct {
		Text       *string                            `json:"text"`
		Subject    *string                            `json:"subject"`
		Predicate  *string                            `json:"predicate"`
		Object     *string                            `json:"object"`
		Qualifiers FlexSlice[model.SemanticQualifier] `json:"qualifiers"`
	}
	if err := codec.UnmarshalStrict(data, &raw); err != nil {
		return err
	}
	if raw.Text == nil || raw.Subject == nil || raw.Predicate == nil {
		return fmt.Errorf("%w: atom_value requires text, subject, and predicate", ErrSchema)
	}
	*v = ProviderAtomValue{
		Text:       *raw.Text,
		Subject:    *raw.Subject,
		Predicate:  *raw.Predicate,
		Object:     raw.Object,
		Qualifiers: nonNilSlice([]model.SemanticQualifier(raw.Qualifiers)),
	}
	return nil
}

type ProviderProcedureContent struct {
	Title             string                         `json:"title"`
	Summary           string                         `json:"summary"`
	ProcedureKind     model.ProcedureKind            `json:"procedure_kind"`
	When              model.ProcedureWhen            `json:"when"`
	ApplicabilityExpr model.ConstraintExpr           `json:"applicability_expr"`
	AvoidExpr         model.ConstraintExpr           `json:"avoid_expr"`
	CompletionExpr    model.ConstraintExpr           `json:"completion_expr"`
	StageAlignment    *model.ProcedureStageAlignment `json:"stage_alignment,omitempty"`
	Actions           model.ProcedureActions         `json:"actions"`
	Done              model.ProcedureDone            `json:"done"`
	Pitfalls          []string                       `json:"pitfalls"`
}

func (p *ProviderProcedureContent) UnmarshalJSON(data []byte) error {
	var raw struct {
		Title             *string                        `json:"title"`
		Summary           *string                        `json:"summary"`
		ProcedureKind     *model.ProcedureKind           `json:"procedure_kind"`
		When              *model.ProcedureWhen           `json:"when"`
		ApplicabilityExpr *model.ConstraintExpr          `json:"applicability_expr"`
		AvoidExpr         *model.ConstraintExpr          `json:"avoid_expr"`
		CompletionExpr    *model.ConstraintExpr          `json:"completion_expr"`
		StageAlignment    *model.ProcedureStageAlignment `json:"stage_alignment"`
		Actions           *model.ProcedureActions        `json:"actions"`
		Done              *model.ProcedureDone           `json:"done"`
		Pitfalls          defaultOnNullSlice[string]     `json:"pitfalls"`
	}
	if err := codec.UnmarshalStrict(data, &raw); err != nil {
		return err
	}
	if raw.Title == nil || raw.Summary == nil || raw.ProcedureKind == nil || !raw.ProcedureKind.Valid() ||
		raw.When == nil || raw.ApplicabilityExpr == nil || raw.AvoidExpr == nil ||
		raw.CompletionExpr == nil || raw.Actions == nil || raw.Done == nil {
		return fmt.Errorf("%w: incomplete procedure_content", ErrSchema)
	}
	*p = ProviderProcedureContent{
		Title:             *raw.Title,
		Summary:           *raw.Summary,
		ProcedureKind:     *raw.ProcedureKind,
		When:              *raw.When,
		ApplicabilityExpr: *raw.ApplicabilityExpr,
		AvoidExpr:         *raw.AvoidExpr,
		CompletionExpr:    *raw.CompletionExpr,
		StageAlignment:    raw.StageAlignment,
		Actions:           *raw.Actions,
		Done:              *raw.Done,
		Pitfalls:          nonNilSlice([]string(raw.Pitfalls)),
	}
	return nil
}

// --- Stage 1: Session Boundary Segmentation ---

type BoundaryMessageInput struct {
	Idx       uint32 `json:"idx"`
	Role      string `json:"role"`
	Timestamp string `json:"timestamp"`
	Text      string `json:"text"`
}

type SessionBoundaryInput struct {
	SessionID string                 `json:"session_id"`
	IsFinal   bool                   `json:"is_final"`
	Messages  []BoundaryMessageInput `json:"messages"`
}

type SessionBoundarySegment struct {
	EndMsgIdx  uint32          `json:"end_msg_idx"`
	PhaseKind  model.PhaseKind `json:"phase_kind"`
	PhaseLabel string          `json:"phase_label"`
	LocalGoal  string          `json:"local_goal"`
}

func (s *SessionBoundarySegment) UnmarshalJSON(data []byte) error {
	var raw struct {
		EndMsgIdx  *uint32          `json:"end_msg_idx"`
		PhaseKind  *model.PhaseKind `json:"phase_kind"`
		PhaseLabel *string          `json:"phase_label"`
		LocalGoal  *string          `json:"local_goal"`
	}
	if err := codec.UnmarshalStrict(data, &raw); err != nil {
		return err
	}
	if raw.EndMsgIdx == nil || raw.PhaseKind == nil || !raw.PhaseKind.Valid() ||
		raw.PhaseLabel == nil || raw.LocalGoal == nil {
		return fmt.Errorf("%w: invalid session boundary segment", ErrSchema)
	}
	*s = SessionBoundarySegment{
		EndMsgIdx:  *raw.EndMsgIdx,
		PhaseKind:  *raw.PhaseKind,
		PhaseLabel: *raw.PhaseLabel,
		LocalGoal:  *raw.LocalGoal,
	}
	return nil
}

type SessionBoundaryDecision struct {
	Segments        []SessionBoundarySegment `json:"segments"`
	TailStartMsgIdx uint32                   `json:"tail_start_msg_idx"`
}

func (d *SessionBoundaryDecision) UnmarshalJSON(data []byte) error {
	var raw struct {
		Segments        *[]SessionBoundarySegment `json:"segments"`
		TailStartMsgIdx *uint32                   `json:"tail_start_msg_idx"`
	}
	if err := codec.UnmarshalStrict(data, &raw); err != nil {
		return err
	}
	if raw.Segments == nil || raw.TailStartMsgIdx == nil {
		return fmt.Errorf("%w: invalid session boundary decision", ErrSchema)
	}
	*d = SessionBoundaryDecision{
		Segments:        nonNilSlice(*raw.Segments),
		TailStartMsgIdx: *raw.TailStartMsgIdx,
	}
	return nil
}

// Validate enforces strict monotonicity, tail contiguity, string bounds, and is_final closure.
func (d SessionBoundaryDecision) Validate(msgCount uint32, isFinal bool) error {
	if msgCount == 0 || d.TailStartMsgIdx > msgCount {
		return ErrSchema
	}
	if len(d.Segments) == 0 {
		if !isFinal && d.TailStartMsgIdx == 0 {
			return nil
		}
		return ErrSchema
	}
	var prevEnd uint32
	for _, seg := range d.Segments {
		if seg.EndMsgIdx <= prevEnd ||
			seg.EndMsgIdx > msgCount ||
			!seg.PhaseKind.Valid() ||
			strings.TrimSpace(seg.PhaseLabel) == "" ||
			len(seg.PhaseLabel) > 4096 ||
			hasControlChars(seg.PhaseLabel) ||
			strings.TrimSpace(seg.LocalGoal) == "" ||
			len(seg.LocalGoal) > 4096 ||
			hasControlChars(seg.LocalGoal) {
			return ErrSchema
		}
		prevEnd = seg.EndMsgIdx
	}
	if prevEnd != d.TailStartMsgIdx || (isFinal && d.TailStartMsgIdx != msgCount) {
		return ErrSchema
	}
	return nil
}

// --- Stage 2a: Tool Pre-Compression ---

type ToolPreCompressItem struct {
	Idx  uint32 `json:"idx"`
	Role string `json:"role"`
	Text string `json:"text"`
}

type toolPreCompressRequest struct {
	Items codec.NonNilSlice[ToolPreCompressItem] `json:"items"`
}

type CompressedToolItem struct {
	Idx  uint32 `json:"idx"`
	Text string `json:"text"`
}

func (c *CompressedToolItem) UnmarshalJSON(data []byte) error {
	var raw struct {
		Idx  *uint32 `json:"idx"`
		Text *string `json:"text"`
	}
	if err := codec.UnmarshalStrict(data, &raw); err != nil {
		return err
	}
	if raw.Idx == nil || raw.Text == nil {
		return fmt.Errorf("%w: compressed_item requires idx and text", ErrSchema)
	}
	*c = CompressedToolItem{Idx: *raw.Idx, Text: *raw.Text}
	return nil
}

type toolPreCompressResponse struct {
	CompressedItems *[]CompressedToolItem `json:"compressed_items"`
}

// --- Stage 2b: Episode Summary + Single-Hop Atom Extraction ---

type EpisodeTrajectoryItem struct {
	Idx       uint32 `json:"idx"`
	Role      string `json:"role"`
	Timestamp string `json:"timestamp"`
	Text      string `json:"text"`
}

type EpisodePriorContext struct {
	PreviousEpisodeLabel *string  `json:"previous_episode_label,omitempty"`
	PreviousKeyInsight   *string  `json:"previous_key_insight,omitempty"`
	PreviousOpenLoops    []string `json:"previous_open_loops,omitempty"`
	TrailingTurns        []string `json:"trailing_turns,omitempty"`
}

type EpisodeTouchedArtifacts struct {
	BranchHints          []string `json:"branch_hints,omitempty"`
	EditedPaths          []string `json:"edited_paths,omitempty"`
	VerificationCommands []string `json:"verification_commands,omitempty"`
}

type EpisodeTrajectoryInput struct {
	RepositoryName        *string                  `json:"repository_name,omitempty"`
	EpisodeLabel          *string                  `json:"episode_label,omitempty"`
	EpisodeGoal           *string                  `json:"episode_goal,omitempty"`
	PriorContext          *EpisodePriorContext     `json:"prior_context,omitempty"`
	TouchedArtifacts      *EpisodeTouchedArtifacts `json:"touched_artifacts,omitempty"`
	ConversationStartTime string                   `json:"conversation_start_time"`
	Messages              []EpisodeTrajectoryItem  `json:"messages"`
}

type ProviderSummaryDelta struct {
	Label           string   `json:"label"`
	Value           string   `json:"value"`
	DirectRefs      []string `json:"direct_refs"`
	EvidenceIndices []uint32 `json:"evidence_indices"`
}

func (d *ProviderSummaryDelta) UnmarshalJSON(data []byte) error {
	var raw struct {
		Label           *string           `json:"label"`
		Value           *string           `json:"value"`
		DirectRefs      FlexSlice[string] `json:"direct_refs"`
		EvidenceIndices FlexSlice[uint32] `json:"evidence_indices"`
	}
	if err := codec.UnmarshalStrict(data, &raw); err != nil {
		return err
	}
	if raw.Label == nil || raw.Value == nil {
		return fmt.Errorf("%w: summary delta requires label and value", ErrSchema)
	}
	*d = ProviderSummaryDelta{
		Label:           *raw.Label,
		Value:           *raw.Value,
		DirectRefs:      nonNilSlice([]string(raw.DirectRefs)),
		EvidenceIndices: nonNilSlice([]uint32(raw.EvidenceIndices)),
	}
	return nil
}

type ProviderSummaryOmission struct {
	Category   string   `json:"category"`
	Reason     string   `json:"reason"`
	DirectRefs []string `json:"direct_refs"`
}

func (o *ProviderSummaryOmission) UnmarshalJSON(data []byte) error {
	var raw struct {
		Category   *string           `json:"category"`
		Reason     *string           `json:"reason"`
		DirectRefs FlexSlice[string] `json:"direct_refs"`
	}
	if err := codec.UnmarshalStrict(data, &raw); err != nil {
		return err
	}
	if raw.Category == nil || raw.Reason == nil {
		return fmt.Errorf("%w: summary omission requires category and reason", ErrSchema)
	}
	*o = ProviderSummaryOmission{
		Category:   *raw.Category,
		Reason:     *raw.Reason,
		DirectRefs: nonNilSlice([]string(raw.DirectRefs)),
	}
	return nil
}

type ProviderExtractedAtom struct {
	AtomKind          model.AtomKind          `json:"atom_kind"`
	Value             ProviderAtomValue       `json:"value"`
	ApplicabilityExpr model.ApplicabilityExpr `json:"applicability_expr"`
	SupportingRefs    []string                `json:"supporting_refs"`
	EvidenceIndices   []uint32                `json:"evidence_indices"`
}

func (a *ProviderExtractedAtom) UnmarshalJSON(data []byte) error {
	var raw struct {
		AtomKind          *normalizedAtomKind      `json:"atom_kind"`
		Value             *ProviderAtomValue       `json:"value"`
		ApplicabilityExpr *model.ApplicabilityExpr `json:"applicability_expr"`
		SupportingRefs    FlexSlice[string]        `json:"supporting_refs"`
		EvidenceIndices   FlexSlice[uint32]        `json:"evidence_indices"`
	}
	if err := codec.UnmarshalStrict(data, &raw); err != nil {
		return err
	}
	if raw.AtomKind == nil || raw.Value == nil || raw.ApplicabilityExpr == nil {
		return fmt.Errorf("%w: extracted atom requires atom_kind, value, and applicability_expr", ErrSchema)
	}
	*a = ProviderExtractedAtom{
		AtomKind:          model.AtomKind(*raw.AtomKind),
		Value:             *raw.Value,
		ApplicabilityExpr: *raw.ApplicabilityExpr,
		SupportingRefs:    nonNilSlice([]string(raw.SupportingRefs)),
		EvidenceIndices:   nonNilSlice([]uint32(raw.EvidenceIndices)),
	}
	return nil
}

type ProviderEpisodeSummary struct {
	Approach          *string                    `json:"approach"`
	KeyInsight        *string                    `json:"key_insight"`
	OutcomeScore      *uint8                     `json:"outcome_score"`
	HasExploration    bool                       `json:"has_exploration"`
	HasUserCorrection bool                       `json:"has_user_correction"`
	ProgressDelta     []ProviderSummaryDelta     `json:"progress_delta"`
	DecisionDelta     []ProviderSummaryDelta     `json:"decision_delta"`
	FailedRoutes      []ProviderSummaryDelta     `json:"failed_routes"`
	ResolvedItems     []ProviderSummaryDelta     `json:"resolved_items"`
	OpenLoops         []ProviderSummaryDelta     `json:"open_loops"`
	OutcomeDelta      []ProviderSummaryDelta     `json:"outcome_delta"`
	Omissions         []ProviderSummaryOmission  `json:"omissions"`
	Completeness      model.SemanticCompleteness `json:"completeness"`
	Atoms             []ProviderExtractedAtom    `json:"atoms"`
}

func (s *ProviderEpisodeSummary) UnmarshalJSON(data []byte) error {
	var raw struct {
		Approach          *string                                   `json:"approach"`
		KeyInsight        *string                                   `json:"key_insight"`
		OutcomeScore      normalizedOutcomeScore                    `json:"outcome_score"`
		HasExploration    defaultOnNullBool                         `json:"has_exploration"`
		HasUserCorrection defaultOnNullBool                         `json:"has_user_correction"`
		ProgressDelta     FlexSlice[ProviderSummaryDelta]           `json:"progress_delta"`
		DecisionDelta     FlexSlice[ProviderSummaryDelta]           `json:"decision_delta"`
		FailedRoutes      FlexSlice[ProviderSummaryDelta]           `json:"failed_routes"`
		ResolvedItems     FlexSlice[ProviderSummaryDelta]           `json:"resolved_items"`
		OpenLoops         FlexSlice[ProviderSummaryDelta]           `json:"open_loops"`
		OutcomeDelta      FlexSlice[ProviderSummaryDelta]           `json:"outcome_delta"`
		Omissions         FlexSlice[ProviderSummaryOmission]        `json:"omissions"`
		Completeness      *normalizedCompleteness                   `json:"completeness"`
		Atoms             defaultOnNullSlice[ProviderExtractedAtom] `json:"atoms"`
	}
	if err := codec.UnmarshalStrict(data, &raw); err != nil {
		return err
	}
	comp := model.CompletenessUnknown
	if raw.Completeness != nil {
		comp = model.SemanticCompleteness(*raw.Completeness)
	}
	*s = ProviderEpisodeSummary{
		Approach:          raw.Approach,
		KeyInsight:        raw.KeyInsight,
		OutcomeScore:      raw.OutcomeScore.value,
		HasExploration:    bool(raw.HasExploration),
		HasUserCorrection: bool(raw.HasUserCorrection),
		ProgressDelta:     nonNilSlice([]ProviderSummaryDelta(raw.ProgressDelta)),
		DecisionDelta:     nonNilSlice([]ProviderSummaryDelta(raw.DecisionDelta)),
		FailedRoutes:      nonNilSlice([]ProviderSummaryDelta(raw.FailedRoutes)),
		ResolvedItems:     nonNilSlice([]ProviderSummaryDelta(raw.ResolvedItems)),
		OpenLoops:         nonNilSlice([]ProviderSummaryDelta(raw.OpenLoops)),
		OutcomeDelta:      nonNilSlice([]ProviderSummaryDelta(raw.OutcomeDelta)),
		Omissions:         nonNilSlice([]ProviderSummaryOmission(raw.Omissions)),
		Completeness:      comp,
		Atoms:             nonNilSlice([]ProviderExtractedAtom(raw.Atoms)),
	}
	return nil
}

// --- Stage 3a: Legacy/Fallback Atom Extraction ---

type AssetExtractionInput struct {
	RepositoryName *string                         `json:"repository_name,omitempty"`
	EpisodeLabel   string                          `json:"episode_label"`
	EpisodeGoal    string                          `json:"episode_goal"`
	PrimaryTargets []string                        `json:"primary_targets,omitempty"`
	OutcomeScore   *uint8                          `json:"outcome_score"`
	KeyInsight     *string                         `json:"key_insight"`
	Approach       *string                         `json:"approach"`
	DecisionDelta  []model.SemanticStructuredDelta `json:"decision_delta"`
	FailedRoutes   []model.SemanticStructuredDelta `json:"failed_routes"`
	OutcomeDelta   []model.SemanticStructuredDelta `json:"outcome_delta,omitempty"`
	ResolvedItems  []model.SemanticStructuredDelta `json:"resolved_items"`
}

type AssetExtractionOutput struct {
	Atoms []ProviderExtractedAtom `json:"atoms"`
}

// --- Stage 3b: Atom Deduplication & Reconciliation ---

type AssetReconcileDraft struct {
	DraftIdx      int     `json:"draft_idx"`
	AssetKind     string  `json:"asset_kind"`
	Kind          string  `json:"kind"`
	Title         string  `json:"title"`
	Predicate     *string `json:"predicate,omitempty"`
	Text          string  `json:"text"`
	EpisodeTimeUS int64   `json:"episode_time_us"`
}

type AssetReconcileCandidate struct {
	CandidateID      string   `json:"candidate_id"`
	Source           string   `json:"source"`
	AssetKind        string   `json:"asset_kind"`
	Kind             string   `json:"kind"`
	Title            string   `json:"title"`
	Text             string   `json:"text"`
	CreatedAtUS      int64    `json:"created_at_us"`
	TemporalRelation string   `json:"temporal_relation"`
	EvidenceSnippets []string `json:"evidence_snippets,omitempty"`
}

type AssetReconcileDraftGroup struct {
	Draft      AssetReconcileDraft       `json:"draft"`
	Candidates []AssetReconcileCandidate `json:"candidates"`
}

type AssetReconcileInput struct {
	RepositoryName *string                    `json:"repository_name,omitempty"`
	Groups         []AssetReconcileDraftGroup `json:"groups"`
}

type AssetReconcileAction string

const (
	ReconcileActionAdd       AssetReconcileAction = "add"
	ReconcileActionSkip      AssetReconcileAction = "skip"
	ReconcileActionUpdate    AssetReconcileAction = "update"
	ReconcileActionDeprecate AssetReconcileAction = "deprecate"
)

func (a AssetReconcileAction) Valid() bool {
	switch a {
	case ReconcileActionAdd, ReconcileActionSkip, ReconcileActionUpdate, ReconcileActionDeprecate:
		return true
	default:
		return false
	}
}

type AssetReconcileOp struct {
	DraftIdx    int                  `json:"draft_idx"`
	Action      AssetReconcileAction `json:"action"`
	TargetID    *string              `json:"target_id"`
	MergedValue *ProviderAtomValue   `json:"merged_value"`
	Reason      *string              `json:"reason"`
}

func (op *AssetReconcileOp) UnmarshalJSON(data []byte) error {
	var raw struct {
		DraftIdx    *uint                 `json:"draft_idx"`
		Action      *AssetReconcileAction `json:"action"`
		TargetID    *string               `json:"target_id"`
		MergedValue *ProviderAtomValue    `json:"merged_value"`
		Reason      *string               `json:"reason"`
	}
	if err := codec.UnmarshalStrict(data, &raw); err != nil {
		return err
	}
	if raw.DraftIdx == nil || raw.Action == nil || !raw.Action.Valid() {
		return fmt.Errorf("%w: invalid asset_reconcile op", ErrSchema)
	}
	*op = AssetReconcileOp{
		DraftIdx:    int(*raw.DraftIdx),
		Action:      *raw.Action,
		TargetID:    raw.TargetID,
		MergedValue: raw.MergedValue,
		Reason:      raw.Reason,
	}
	return nil
}

type AssetReconcileOutput struct {
	Ops []AssetReconcileOp `json:"ops"`
}

func (o *AssetReconcileOutput) UnmarshalJSON(data []byte) error {
	var raw struct {
		Ops defaultOnNullSlice[AssetReconcileOp] `json:"ops"`
	}
	if err := codec.UnmarshalStrict(data, &raw); err != nil {
		return err
	}
	*o = AssetReconcileOutput{Ops: nonNilSlice([]AssetReconcileOp(raw.Ops))}
	return nil
}

// --- Stage 4: Cross-Episode Procedure Distillation ---

type ProcedureUsageFeedback struct {
	PublicationState     *string `json:"publication_state,omitempty"`
	RoutedCount          uint32  `json:"routed_count"`
	ExecutedCount        uint32  `json:"executed_count"`
	PositiveCount        uint32  `json:"positive_count"`
	NegativePendingCount uint32  `json:"negative_pending_count"`
	NegativeUpheldCount  uint32  `json:"negative_upheld_count"`
	IneffectiveCount     uint32  `json:"ineffective_count"`
	HarmfulCount         uint32  `json:"harmful_count"`
	QuarantinedContexts  uint32  `json:"quarantined_contexts"`
}

type ProcedureDistillationDigest struct {
	DigestID           string   `json:"digest_id"`
	EpisodeLabel       string   `json:"episode_label"`
	EpisodeGoal        string   `json:"episode_goal"`
	OutcomeScore       *uint8   `json:"outcome_score"`
	IsFailureOnly      bool     `json:"is_failure_only"`
	KeyInsight         *string  `json:"key_insight"`
	Approach           *string  `json:"approach"`
	DecisionHighlights []string `json:"decision_highlights"`
	FailedRoutes       []string `json:"failed_routes"`
	DirectRefs         []string `json:"direct_refs"`
}

type ProcedureDistillationExisting struct {
	CandidateID      string                  `json:"candidate_id"`
	Source           string                  `json:"source"`
	Kind             string                  `json:"kind"`
	Title            string                  `json:"title"`
	Summary          string                  `json:"summary"`
	Stages           []string                `json:"stages"`
	Pitfalls         []string                `json:"pitfalls"`
	EvidenceCount    int                     `json:"evidence_count"`
	CreatedAtUS      int64                   `json:"created_at_us"`
	IsNewerThanBatch bool                    `json:"is_newer_than_batch"`
	Usage            *ProcedureUsageFeedback `json:"usage,omitempty"`
}

type ProcedureDistillationInput struct {
	RepositoryName      *string                         `json:"repository_name,omitempty"`
	LatestEpisodeTimeUS int64                           `json:"latest_episode_time_us"`
	ExistingProcedures  []ProcedureDistillationExisting `json:"existing_procedures"`
	NewDigests          []ProcedureDistillationDigest   `json:"new_digests"`
	SupportingDigests   []ProcedureDistillationDigest   `json:"supporting_digests"`
}

type ProcedureDistillationAction string

const (
	DistillActionAdd    ProcedureDistillationAction = "add"
	DistillActionSkip   ProcedureDistillationAction = "skip"
	DistillActionUpdate ProcedureDistillationAction = "update"
)

func (a ProcedureDistillationAction) Valid() bool {
	return a == DistillActionAdd || a == DistillActionSkip || a == DistillActionUpdate
}

type ProcedurePatchOpKind string

const (
	PatchOpSetDescription ProcedurePatchOpKind = "set_description"
	PatchOpAddWhenGoal    ProcedurePatchOpKind = "add_when_goal"
	PatchOpAddWhenSignal  ProcedurePatchOpKind = "add_when_signal"
	PatchOpAddWhenTarget  ProcedurePatchOpKind = "add_when_target"
	PatchOpAddWhenRequire ProcedurePatchOpKind = "add_when_require"
	PatchOpAddWhenExclude ProcedurePatchOpKind = "add_when_exclude"
	PatchOpReplaceStage   ProcedurePatchOpKind = "replace_stage"
	PatchOpAppendStage    ProcedurePatchOpKind = "append_stage"
	PatchOpAppendPitfall  ProcedurePatchOpKind = "append_pitfall"
	PatchOpAppendAvoid    ProcedurePatchOpKind = "append_avoid"
	PatchOpUpsertBranch   ProcedurePatchOpKind = "upsert_branch"
)

// ProcedurePatchOp models all 11 internally tagged ("op") procedure patch ops.
type ProcedurePatchOp struct {
	Op      ProcedurePatchOpKind `json:"op"`
	Summary string               `json:"summary,omitempty"`
	Value   string               `json:"value,omitempty"`
	Index   int                  `json:"index,omitempty"`
	Stage   string               `json:"stage,omitempty"`
	Pitfall string               `json:"pitfall,omitempty"`
	Item    string               `json:"item,omitempty"`
	Label   string               `json:"label,omitempty"`
	Stages  []string             `json:"stages,omitempty"`
}

func (p *ProcedurePatchOp) UnmarshalJSON(data []byte) error {
	tag, err := codec.PeekTag(data, "op")
	if err != nil {
		return err
	}
	switch ProcedurePatchOpKind(tag) {
	case PatchOpSetDescription:
		var v struct {
			Op      ProcedurePatchOpKind `json:"op"`
			Summary *string              `json:"summary"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		if v.Summary == nil {
			return fmt.Errorf("%w: set_description requires summary", ErrSchema)
		}
		*p = ProcedurePatchOp{Op: v.Op, Summary: *v.Summary}
	case PatchOpAddWhenGoal, PatchOpAddWhenSignal, PatchOpAddWhenTarget,
		PatchOpAddWhenRequire, PatchOpAddWhenExclude:
		var v struct {
			Op    ProcedurePatchOpKind `json:"op"`
			Value *string              `json:"value"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		if v.Value == nil {
			return fmt.Errorf("%w: %s requires value", ErrSchema, v.Op)
		}
		*p = ProcedurePatchOp{Op: v.Op, Value: *v.Value}
	case PatchOpReplaceStage:
		var v struct {
			Op    ProcedurePatchOpKind `json:"op"`
			Index *uint                `json:"index"`
			Stage *string              `json:"stage"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		if v.Index == nil || v.Stage == nil {
			return fmt.Errorf("%w: replace_stage requires index and stage", ErrSchema)
		}
		*p = ProcedurePatchOp{Op: v.Op, Index: int(*v.Index), Stage: *v.Stage}
	case PatchOpAppendStage:
		var v struct {
			Op    ProcedurePatchOpKind `json:"op"`
			Stage *string              `json:"stage"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		if v.Stage == nil {
			return fmt.Errorf("%w: append_stage requires stage", ErrSchema)
		}
		*p = ProcedurePatchOp{Op: v.Op, Stage: *v.Stage}
	case PatchOpAppendPitfall:
		var v struct {
			Op      ProcedurePatchOpKind `json:"op"`
			Pitfall *string              `json:"pitfall"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		if v.Pitfall == nil {
			return fmt.Errorf("%w: append_pitfall requires pitfall", ErrSchema)
		}
		*p = ProcedurePatchOp{Op: v.Op, Pitfall: *v.Pitfall}
	case PatchOpAppendAvoid:
		var v struct {
			Op   ProcedurePatchOpKind `json:"op"`
			Item *string              `json:"item"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		if v.Item == nil {
			return fmt.Errorf("%w: append_avoid requires item", ErrSchema)
		}
		*p = ProcedurePatchOp{Op: v.Op, Item: *v.Item}
	case PatchOpUpsertBranch:
		var v struct {
			Op     ProcedurePatchOpKind `json:"op"`
			Label  *string              `json:"label"`
			Stages *[]string            `json:"stages"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		if v.Label == nil || v.Stages == nil {
			return fmt.Errorf("%w: upsert_branch requires label and stages", ErrSchema)
		}
		*p = ProcedurePatchOp{Op: v.Op, Label: *v.Label, Stages: nonNilSlice(*v.Stages)}
	default:
		return fmt.Errorf("%w: unknown procedure patch op %q", ErrSchema, tag)
	}
	return nil
}

type ProcedureDistillationOp struct {
	Action            ProcedureDistillationAction `json:"action"`
	TargetID          *string                     `json:"target_id"`
	SupportingDigests []string                    `json:"supporting_digests"`
	SupportingRefs    []string                    `json:"supporting_refs"`
	Procedure         *ProviderProcedureContent   `json:"procedure"`
	PatchOps          []ProcedurePatchOp          `json:"patch_ops"`
	Reason            *string                     `json:"reason"`
}

func (op *ProcedureDistillationOp) UnmarshalJSON(data []byte) error {
	var raw struct {
		Action            *ProcedureDistillationAction         `json:"action"`
		TargetID          *string                              `json:"target_id"`
		SupportingDigests defaultOnNullSlice[string]           `json:"supporting_digests"`
		SupportingRefs    defaultOnNullSlice[string]           `json:"supporting_refs"`
		Procedure         *ProviderProcedureContent            `json:"procedure"`
		PatchOps          defaultOnNullSlice[ProcedurePatchOp] `json:"patch_ops"`
		Reason            *string                              `json:"reason"`
	}
	if err := codec.UnmarshalStrict(data, &raw); err != nil {
		return err
	}
	if raw.Action == nil || !raw.Action.Valid() {
		return fmt.Errorf("%w: invalid procedure_distillation op", ErrSchema)
	}
	*op = ProcedureDistillationOp{
		Action:            *raw.Action,
		TargetID:          raw.TargetID,
		SupportingDigests: nonNilSlice([]string(raw.SupportingDigests)),
		SupportingRefs:    nonNilSlice([]string(raw.SupportingRefs)),
		Procedure:         raw.Procedure,
		PatchOps:          nonNilSlice([]ProcedurePatchOp(raw.PatchOps)),
		Reason:            raw.Reason,
	}
	return nil
}

type ProcedureDistillationOutput struct {
	Ops []ProcedureDistillationOp `json:"ops"`
}

// --- AutoDream Stage 1 & Stage 2 ---

type DeepDreamDigestSummary struct {
	DigestID           string   `json:"digest_id"`
	CreatedAtUS        int64    `json:"created_at_us"`
	KeyInsight         *string  `json:"key_insight,omitempty"`
	Approach           *string  `json:"approach,omitempty"`
	OutcomeScore       *uint8   `json:"outcome_score,omitempty"`
	DecisionHighlights []string `json:"decision_highlights"`
	FailedRoutes       []string `json:"failed_routes"`
	DirectRefs         []string `json:"direct_refs"`
}

type DeepDreamEvidenceSnippet struct {
	ObservationID string `json:"observation_id"`
	Text          string `json:"text"`
}

type DeepDreamPendingProposalItem struct {
	ProposalID        string                    `json:"proposal_id"`
	TargetKind        string                    `json:"target_kind"`
	Operation         string                    `json:"operation"`
	Scope             string                    `json:"scope"`
	Kind              string                    `json:"kind"`
	Title             string                    `json:"title"`
	Predicate         *string                   `json:"predicate,omitempty"`
	Text              string                    `json:"text"`
	Procedure         *ProviderProcedureContent `json:"procedure,omitempty"`
	EvidenceRefs      []string                  `json:"evidence_refs"`
	SourceCohortRefs  []string                  `json:"source_cohort_refs"`
	CreatedAtUS       int64                     `json:"created_at_us"`
	PreviouslyAudited bool                      `json:"previously_audited"`
	RecurrenceCount   uint16                    `json:"recurrence_count,omitempty"`
}

type DeepDreamActiveContextItem struct {
	ID          string  `json:"id"`
	TargetKind  string  `json:"target_kind"`
	Kind        string  `json:"kind"`
	Title       string  `json:"title"`
	Predicate   *string `json:"predicate,omitempty"`
	Text        string  `json:"text"`
	CreatedAtUS int64   `json:"created_at_us"`
}

type DeepDreamCleanupInput struct {
	RepositoryName    *string                        `json:"repository_name,omitempty"`
	TargetKind        string                         `json:"target_kind"`
	Proposals         []DeepDreamPendingProposalItem `json:"proposals"`
	RelatedActive     []DeepDreamActiveContextItem   `json:"related_active"`
	Digests           []DeepDreamDigestSummary       `json:"digests"`
	EvidenceSnippets  []DeepDreamEvidenceSnippet     `json:"evidence_snippets"`
	AutoAcceptAllowed bool                           `json:"auto_accept_allowed"`
}

type DeepDreamCleanupAction string

const (
	DreamCleanupKeep   DeepDreamCleanupAction = "keep"
	DreamCleanupRefine DeepDreamCleanupAction = "refine"
	DreamCleanupMerge  DeepDreamCleanupAction = "merge"
	DreamCleanupReject DeepDreamCleanupAction = "reject"
	DreamCleanupDefer  DeepDreamCleanupAction = "defer"
)

func (a DeepDreamCleanupAction) Valid() bool {
	switch a {
	case DreamCleanupKeep, DreamCleanupRefine, DreamCleanupMerge, DreamCleanupReject, DreamCleanupDefer:
		return true
	default:
		return false
	}
}

type DeepDreamDeferReason string

const (
	DreamDeferNewEvidence        DeepDreamDeferReason = "new_evidence"
	DreamDeferConflictResolution DeepDreamDeferReason = "conflict_resolution"
)

func (r DeepDreamDeferReason) Valid() bool {
	return r == DreamDeferNewEvidence || r == DreamDeferConflictResolution
}

type DeepDreamRefinedAtom struct {
	AtomKind          model.AtomKind           `json:"atom_kind"`
	Value             ProviderAtomValue        `json:"value"`
	ApplicabilityExpr *model.ApplicabilityExpr `json:"applicability_expr"`
}

func (a *DeepDreamRefinedAtom) UnmarshalJSON(data []byte) error {
	var raw struct {
		AtomKind          *normalizedAtomKind      `json:"atom_kind"`
		Value             *ProviderAtomValue       `json:"value"`
		ApplicabilityExpr *model.ApplicabilityExpr `json:"applicability_expr"`
	}
	if err := codec.UnmarshalStrict(data, &raw); err != nil {
		return err
	}
	if raw.AtomKind == nil || raw.Value == nil {
		return fmt.Errorf("%w: refined_atom requires atom_kind and value", ErrSchema)
	}
	*a = DeepDreamRefinedAtom{
		AtomKind:          model.AtomKind(*raw.AtomKind),
		Value:             *raw.Value,
		ApplicabilityExpr: raw.ApplicabilityExpr,
	}
	return nil
}

type DeepDreamCleanupDecision struct {
	Action                DeepDreamCleanupAction    `json:"action"`
	ProposalID            string                    `json:"proposal_id"`
	MergedProposalIDs     []string                  `json:"merged_proposal_ids"`
	RefinedAtom           *DeepDreamRefinedAtom     `json:"refined_atom"`
	RefinedProcedure      *ProviderProcedureContent `json:"refined_procedure"`
	DeferWaitingOn        *DeepDreamDeferReason     `json:"defer_waiting_on"`
	AutoAcceptRecommended bool                      `json:"auto_accept_recommended"`
	Reason                *string                   `json:"reason"`
}

func (d *DeepDreamCleanupDecision) UnmarshalJSON(data []byte) error {
	var raw struct {
		Action                *DeepDreamCleanupAction    `json:"action"`
		ProposalID            *string                    `json:"proposal_id"`
		MergedProposalIDs     defaultOnNullSlice[string] `json:"merged_proposal_ids"`
		RefinedAtom           *DeepDreamRefinedAtom      `json:"refined_atom"`
		RefinedProcedure      *ProviderProcedureContent  `json:"refined_procedure"`
		DeferWaitingOn        *DeepDreamDeferReason      `json:"defer_waiting_on"`
		AutoAcceptRecommended defaultOnNullBool          `json:"auto_accept_recommended"`
		Reason                *string                    `json:"reason"`
	}
	if err := codec.UnmarshalStrict(data, &raw); err != nil {
		return err
	}
	if raw.Action == nil || !raw.Action.Valid() || raw.ProposalID == nil {
		return fmt.Errorf("%w: invalid deep_dream_cleanup decision", ErrSchema)
	}
	if raw.DeferWaitingOn != nil && !raw.DeferWaitingOn.Valid() {
		return fmt.Errorf("%w: invalid defer_waiting_on %q", ErrSchema, *raw.DeferWaitingOn)
	}
	*d = DeepDreamCleanupDecision{
		Action:                *raw.Action,
		ProposalID:            *raw.ProposalID,
		MergedProposalIDs:     nonNilSlice([]string(raw.MergedProposalIDs)),
		RefinedAtom:           raw.RefinedAtom,
		RefinedProcedure:      raw.RefinedProcedure,
		DeferWaitingOn:        raw.DeferWaitingOn,
		AutoAcceptRecommended: bool(raw.AutoAcceptRecommended),
		Reason:                raw.Reason,
	}
	return nil
}

type DeepDreamCleanupOutput struct {
	Decisions []DeepDreamCleanupDecision `json:"decisions"`
}

type DeepDreamActiveAssetItem struct {
	ID                        string                    `json:"id"`
	RevisionID                string                    `json:"revision_id"`
	TargetKind                string                    `json:"target_kind"`
	Scope                     string                    `json:"scope"`
	Kind                      string                    `json:"kind"`
	Title                     string                    `json:"title"`
	Predicate                 *string                   `json:"predicate,omitempty"`
	Text                      string                    `json:"text"`
	Procedure                 *ProviderProcedureContent `json:"procedure,omitempty"`
	EvidenceRefs              []string                  `json:"evidence_refs"`
	CreatedAtUS               int64                     `json:"created_at_us"`
	IsNewerThanLatestEvidence bool                      `json:"is_newer_than_latest_evidence"`
	Usage                     *ProcedureUsageFeedback   `json:"usage,omitempty"`
}

type DeepDreamActiveInspectInput struct {
	RepositoryName       *string                    `json:"repository_name,omitempty"`
	TargetKind           string                     `json:"target_kind"`
	Items                []DeepDreamActiveAssetItem `json:"items"`
	RecentDigests        []DeepDreamDigestSummary   `json:"recent_digests"`
	EvidenceSnippets     []DeepDreamEvidenceSnippet `json:"evidence_snippets"`
	LatestEvidenceTimeUS int64                      `json:"latest_evidence_time_us"`
}

type DeepDreamActiveAction string

const (
	DreamActiveNoOp      DeepDreamActiveAction = "no_op"
	DreamActiveReplace   DeepDreamActiveAction = "replace"
	DreamActiveMerge     DeepDreamActiveAction = "merge"
	DreamActiveDeprecate DeepDreamActiveAction = "deprecate"
)

func (a DeepDreamActiveAction) Valid() bool {
	switch a {
	case DreamActiveNoOp, DreamActiveReplace, DreamActiveMerge, DreamActiveDeprecate:
		return true
	default:
		return false
	}
}

type DeepDreamActiveOp struct {
	Action            DeepDreamActiveAction     `json:"action"`
	TargetID          string                    `json:"target_id"`
	MergeTargetIDs    []string                  `json:"merge_target_ids"`
	RefinedAtom       *DeepDreamRefinedAtom     `json:"refined_atom"`
	RefinedProcedure  *ProviderProcedureContent `json:"refined_procedure"`
	SupportingDigests []string                  `json:"supporting_digests"`
	SupportingRefs    []string                  `json:"supporting_refs"`
	Reason            *string                   `json:"reason"`
}

func (op *DeepDreamActiveOp) UnmarshalJSON(data []byte) error {
	var raw struct {
		Action            *DeepDreamActiveAction     `json:"action"`
		TargetID          *string                    `json:"target_id"`
		MergeTargetIDs    defaultOnNullSlice[string] `json:"merge_target_ids"`
		RefinedAtom       *DeepDreamRefinedAtom      `json:"refined_atom"`
		RefinedProcedure  *ProviderProcedureContent  `json:"refined_procedure"`
		SupportingDigests defaultOnNullSlice[string] `json:"supporting_digests"`
		SupportingRefs    defaultOnNullSlice[string] `json:"supporting_refs"`
		Reason            *string                    `json:"reason"`
	}
	if err := codec.UnmarshalStrict(data, &raw); err != nil {
		return err
	}
	if raw.Action == nil || !raw.Action.Valid() || raw.TargetID == nil {
		return fmt.Errorf("%w: invalid deep_dream_active op", ErrSchema)
	}
	*op = DeepDreamActiveOp{
		Action:            *raw.Action,
		TargetID:          *raw.TargetID,
		MergeTargetIDs:    nonNilSlice([]string(raw.MergeTargetIDs)),
		RefinedAtom:       raw.RefinedAtom,
		RefinedProcedure:  raw.RefinedProcedure,
		SupportingDigests: nonNilSlice([]string(raw.SupportingDigests)),
		SupportingRefs:    nonNilSlice([]string(raw.SupportingRefs)),
		Reason:            raw.Reason,
	}
	return nil
}

type DeepDreamActiveInspectOutput struct {
	Ops []DeepDreamActiveOp `json:"ops"`
}

// --- Deep Search Round-2 Rewrite ---

type DeepSearchSnippet struct {
	CandidateID string  `json:"candidate_id"`
	ObjectKind  *string `json:"object_kind,omitempty"`
	Text        string  `json:"text"`
}

type DeepSearchRewriteInput struct {
	Query          string              `json:"query"`
	Round1Snippets []DeepSearchSnippet `json:"round1_snippets"`
}

type DeepSearchRewriteDecision struct {
	Sufficient       bool     `json:"sufficient"`
	RewrittenQueries []string `json:"rewritten_queries"`
}

func (d *DeepSearchRewriteDecision) UnmarshalJSON(data []byte) error {
	var raw struct {
		Sufficient       *bool     `json:"sufficient"`
		RewrittenQueries *[]string `json:"rewritten_queries"`
	}
	if err := codec.UnmarshalStrict(data, &raw); err != nil {
		return err
	}
	if raw.Sufficient == nil || raw.RewrittenQueries == nil {
		return fmt.Errorf("%w: deep_search decision requires sufficient and rewritten_queries", ErrSchema)
	}
	*d = DeepSearchRewriteDecision{
		Sufficient:       *raw.Sufficient,
		RewrittenQueries: nonNilSlice(*raw.RewrittenQueries),
	}
	return nil
}

func (d DeepSearchRewriteDecision) Validate() error {
	if len(d.RewrittenQueries) > DeepSearchMaxRewrites {
		return ErrSchema
	}
	for _, q := range d.RewrittenQueries {
		trimmed := strings.TrimSpace(q)
		if trimmed == "" || len(trimmed) > DeepSearchRewriteMaxBytes || hasControlChars(trimmed) {
			return ErrSchema
		}
	}
	return nil
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func nonNilSlice[T any](s []T) []T {
	if len(s) == 0 {
		return []T{}
	}
	return s
}
