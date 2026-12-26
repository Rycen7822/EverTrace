package model

import (
	"fmt"
	"slices"

	"evertrace/internal/canonical"
	"evertrace/internal/codec"
)

const (
	MaxProcedureTextBytes = 2048
	MaxProcedureItems     = 64
	MaxProcedureRefs      = 256
	MaxUsageRefs          = 64
	MaxUsageTextBytes     = 4096

	ProcedureEligibilityValidatorRevision = "s24-procedure-eligibility-v1"
)

type PromotionLevel string

const (
	PromotionManual   PromotionLevel = "manual"
	PromotionSemiAuto PromotionLevel = "semi_auto"
	PromotionFullAuto PromotionLevel = "full_auto"
)

func (l PromotionLevel) Valid() bool {
	return l == PromotionManual || l == PromotionSemiAuto || l == PromotionFullAuto
}

type ProcedureKind string

const (
	ProcedureKindWorkflow   ProcedureKind = "workflow"
	ProcedureKindDiagnostic ProcedureKind = "diagnostic"
	ProcedureKindGuardrail  ProcedureKind = "guardrail"
)

func (k ProcedureKind) Valid() bool {
	return k == ProcedureKindWorkflow || k == ProcedureKindDiagnostic || k == ProcedureKindGuardrail
}

type ProcedureWhen struct {
	Goals    codec.NonNilSlice[string] `json:"goals"`
	Targets  codec.NonNilSlice[string] `json:"targets"`
	Signals  codec.NonNilSlice[string] `json:"signals"`
	Stage    string                    `json:"stage"`
	Requires codec.NonNilSlice[string] `json:"requires"`
	Excludes codec.NonNilSlice[string] `json:"excludes"`
}

func (w ProcedureWhen) Equal(other ProcedureWhen) bool {
	return w.Stage == other.Stage &&
		slices.Equal(w.Goals, other.Goals) &&
		slices.Equal(w.Targets, other.Targets) &&
		slices.Equal(w.Signals, other.Signals) &&
		slices.Equal(w.Requires, other.Requires) &&
		slices.Equal(w.Excludes, other.Excludes)
}

type ProcedureBranch struct {
	Label     string                    `json:"label"`
	Condition ConstraintExpr            `json:"condition"`
	Stages    codec.NonNilSlice[string] `json:"stages"`
}

func (b ProcedureBranch) Equal(other ProcedureBranch) bool {
	return b.Label == other.Label && b.Condition.Equal(other.Condition) && slices.Equal(b.Stages, other.Stages)
}

type ProcedureActions struct {
	Stages   codec.NonNilSlice[string]          `json:"stages"`
	Branches codec.NonNilSlice[ProcedureBranch] `json:"branches"`
	Avoid    codec.NonNilSlice[string]          `json:"avoid"`
}

func (a ProcedureActions) Equal(other ProcedureActions) bool {
	if !slices.Equal(a.Stages, other.Stages) || !slices.Equal(a.Avoid, other.Avoid) || len(a.Branches) != len(other.Branches) {
		return false
	}
	for i := range a.Branches {
		if !a.Branches[i].Equal(other.Branches[i]) {
			return false
		}
	}
	return true
}

type ProcedureDone struct {
	Success codec.NonNilSlice[string] `json:"success"`
	Abort   codec.NonNilSlice[string] `json:"abort"`
	Verify  codec.NonNilSlice[string] `json:"verify"`
}

func (d ProcedureDone) Equal(other ProcedureDone) bool {
	return slices.Equal(d.Success, other.Success) &&
		slices.Equal(d.Abort, other.Abort) &&
		slices.Equal(d.Verify, other.Verify)
}

type ProcedureStepAlignment struct {
	Entry     ConstraintExpr `json:"entry"`
	Progress  ConstraintExpr `json:"progress"`
	Completed ConstraintExpr `json:"completed"`
}

func (s ProcedureStepAlignment) Equal(other ProcedureStepAlignment) bool {
	return s.Entry.Equal(other.Entry) && s.Progress.Equal(other.Progress) && s.Completed.Equal(other.Completed)
}

type ProcedureBranchAlignment struct {
	AtMainStep int                                       `json:"at_main_step"`
	Steps      codec.NonNilSlice[ProcedureStepAlignment] `json:"steps"`
}

func (b ProcedureBranchAlignment) Equal(other ProcedureBranchAlignment) bool {
	if b.AtMainStep != other.AtMainStep || len(b.Steps) != len(other.Steps) {
		return false
	}
	for i := range b.Steps {
		if !b.Steps[i].Equal(other.Steps[i]) {
			return false
		}
	}
	return true
}

type ProcedureStageAlignment struct {
	Main     codec.NonNilSlice[ProcedureStepAlignment]   `json:"main"`
	Branches codec.NonNilSlice[ProcedureBranchAlignment] `json:"branches"`
}

func (a ProcedureStageAlignment) Equal(other ProcedureStageAlignment) bool {
	if len(a.Main) != len(other.Main) || len(a.Branches) != len(other.Branches) {
		return false
	}
	for i := range a.Main {
		if !a.Main[i].Equal(other.Main[i]) {
			return false
		}
	}
	for i := range a.Branches {
		if !a.Branches[i].Equal(other.Branches[i]) {
			return false
		}
	}
	return true
}

type ProcedureDraft struct {
	Scope               Scope                         `json:"scope"`
	Title               string                        `json:"title"`
	Summary             string                        `json:"summary"`
	Kind                ProcedureKind                 `json:"kind"`
	When                ProcedureWhen                 `json:"when"`
	ConditionIRVersion  uint32                        `json:"condition_ir_version"`
	ApplicabilityExpr   ConstraintExpr                `json:"applicability_expr"`
	AvoidExpr           ConstraintExpr                `json:"avoid_expr"`
	CompletionExpr      ConstraintExpr                `json:"completion_expr"`
	StageAlignment      *ProcedureStageAlignment      `json:"stage_alignment,omitempty"`
	Actions             ProcedureActions              `json:"actions"`
	Done                ProcedureDone                 `json:"done"`
	Pitfalls            codec.NonNilSlice[string]     `json:"pitfalls"`
	EvidenceRefs        codec.NonNilSlice[string]     `json:"evidence_refs"`
	SupportRevisionRefs codec.NonNilSlice[RevisionID] `json:"support_revision_refs"`
}

func (d ProcedureDraft) Equal(other ProcedureDraft) bool {
	if d.Scope != other.Scope || d.Title != other.Title || d.Summary != other.Summary ||
		d.Kind != other.Kind || d.ConditionIRVersion != other.ConditionIRVersion ||
		!d.When.Equal(other.When) || !d.ApplicabilityExpr.Equal(other.ApplicabilityExpr) ||
		!d.AvoidExpr.Equal(other.AvoidExpr) || !d.CompletionExpr.Equal(other.CompletionExpr) ||
		!d.Actions.Equal(other.Actions) || !d.Done.Equal(other.Done) ||
		!slices.Equal(d.Pitfalls, other.Pitfalls) ||
		!slices.Equal(d.EvidenceRefs, other.EvidenceRefs) ||
		!slices.Equal(d.SupportRevisionRefs, other.SupportRevisionRefs) {
		return false
	}
	if (d.StageAlignment == nil) != (other.StageAlignment == nil) {
		return false
	}
	return d.StageAlignment == nil || d.StageAlignment.Equal(*other.StageAlignment)
}

// Clone returns a deep copy of d so mutations never alias slices, pointers, or AST nodes.
func (d ProcedureDraft) Clone() ProcedureDraft {
	out := d
	out.When = ProcedureWhen{
		Goals:    cloneNonNilSlice(d.When.Goals),
		Targets:  cloneNonNilSlice(d.When.Targets),
		Signals:  cloneNonNilSlice(d.When.Signals),
		Stage:    d.When.Stage,
		Requires: cloneNonNilSlice(d.When.Requires),
		Excludes: cloneNonNilSlice(d.When.Excludes),
	}
	out.ApplicabilityExpr = d.ApplicabilityExpr.Clone()
	out.AvoidExpr = d.AvoidExpr.Clone()
	out.CompletionExpr = d.CompletionExpr.Clone()
	if d.StageAlignment != nil {
		sa := ProcedureStageAlignment{
			Main:     make(codec.NonNilSlice[ProcedureStepAlignment], len(d.StageAlignment.Main)),
			Branches: make(codec.NonNilSlice[ProcedureBranchAlignment], len(d.StageAlignment.Branches)),
		}
		for i, st := range d.StageAlignment.Main {
			sa.Main[i] = ProcedureStepAlignment{
				Entry:     st.Entry.Clone(),
				Progress:  st.Progress.Clone(),
				Completed: st.Completed.Clone(),
			}
		}
		for i, br := range d.StageAlignment.Branches {
			steps := make(codec.NonNilSlice[ProcedureStepAlignment], len(br.Steps))
			for j, st := range br.Steps {
				steps[j] = ProcedureStepAlignment{
					Entry:     st.Entry.Clone(),
					Progress:  st.Progress.Clone(),
					Completed: st.Completed.Clone(),
				}
			}
			sa.Branches[i] = ProcedureBranchAlignment{
				AtMainStep: br.AtMainStep,
				Steps:      steps,
			}
		}
		out.StageAlignment = &sa
	}
	branches := make(codec.NonNilSlice[ProcedureBranch], len(d.Actions.Branches))
	for i, b := range d.Actions.Branches {
		branches[i] = ProcedureBranch{
			Label:     b.Label,
			Condition: b.Condition.Clone(),
			Stages:    cloneNonNilSlice(b.Stages),
		}
	}
	out.Actions = ProcedureActions{
		Stages:   cloneNonNilSlice(d.Actions.Stages),
		Branches: branches,
		Avoid:    cloneNonNilSlice(d.Actions.Avoid),
	}
	out.Done = ProcedureDone{
		Success: cloneNonNilSlice(d.Done.Success),
		Abort:   cloneNonNilSlice(d.Done.Abort),
		Verify:  cloneNonNilSlice(d.Done.Verify),
	}
	out.Pitfalls = cloneNonNilSlice(d.Pitfalls)
	out.EvidenceRefs = cloneNonNilSlice(d.EvidenceRefs)
	out.SupportRevisionRefs = cloneNonNilSlice(d.SupportRevisionRefs)
	return out
}

func (d ProcedureDraft) Validate() error {
	if err := d.Scope.ValidateForProcedure(); err != nil {
		return err
	}
	if !d.Kind.Valid() || d.ConditionIRVersion != 1 {
		return NewError(ErrorInvalidInput, "invalid procedure kind or condition_ir_version")
	}
	if !validBoundedText(d.Title, MaxProcedureTextBytes) ||
		!validBoundedText(d.Summary, MaxProcedureTextBytes) ||
		!validBoundedText(d.When.Stage, MaxProcedureTextBytes) {
		return NewError(ErrorInvalidInput, "invalid procedure title, summary, or stage")
	}
	for _, list := range [][]string{
		d.When.Goals, d.When.Targets, d.When.Signals, d.When.Requires, d.When.Excludes,
		d.Actions.Stages, d.Actions.Avoid, d.Done.Success, d.Done.Abort, d.Done.Verify, d.Pitfalls,
	} {
		if !validProcOrderedText(list) {
			return NewError(ErrorInvalidInput, "invalid procedure text list")
		}
	}
	if len(d.Actions.Stages) == 0 || len(d.Actions.Branches) > MaxProcedureItems ||
		len(d.Done.Success) == 0 || len(d.Done.Abort) == 0 || len(d.Done.Verify) == 0 {
		return NewError(ErrorInvalidInput, "procedure requires non-empty stages and done clauses")
	}
	if !validProcSortedRefs(d.EvidenceRefs) {
		return NewError(ErrorInvalidInput, "procedure requires non-empty strictly sorted evidence_refs")
	}
	if len(d.SupportRevisionRefs) > MaxProcedureRefs || !strictlySortedStrings(d.SupportRevisionRefs) {
		return NewError(ErrorInvalidInput, "invalid support_revision_refs")
	}
	for _, r := range d.SupportRevisionRefs {
		if err := r.Validate(); err != nil {
			return err
		}
	}
	if d.Scope.Kind == ScopeGlobal && len(d.SupportRevisionRefs) == 0 {
		return NewError(ErrorInvalidInput, "global procedure requires support_revision_refs")
	}
	for _, branch := range d.Actions.Branches {
		if !validBoundedText(branch.Label, MaxProcedureTextBytes) || len(branch.Stages) == 0 || !validProcOrderedText(branch.Stages) {
			return NewError(ErrorInvalidInput, "invalid procedure branch")
		}
		if err := branch.Condition.Validate(); err != nil {
			return err
		}
	}
	if err := d.ApplicabilityExpr.Validate(); err != nil {
		return err
	}
	if err := d.AvoidExpr.Validate(); err != nil {
		return err
	}
	if err := d.CompletionExpr.Validate(); err != nil {
		return err
	}
	if d.StageAlignment != nil {
		total := len(d.StageAlignment.Main)
		if len(d.StageAlignment.Main) != len(d.Actions.Stages) || len(d.StageAlignment.Branches) != len(d.Actions.Branches) {
			return NewError(ErrorInvalidInput, "stage_alignment cardinality mismatch")
		}
		for i, ba := range d.StageAlignment.Branches {
			total += len(ba.Steps)
			if ba.AtMainStep < 0 || ba.AtMainStep >= len(d.StageAlignment.Main) || len(ba.Steps) != len(d.Actions.Branches[i].Stages) {
				return NewError(ErrorInvalidInput, "branch stage_alignment mismatch")
			}
			for _, st := range ba.Steps {
				if err := st.Entry.Validate(); err != nil {
					return err
				}
				if err := st.Progress.Validate(); err != nil {
					return err
				}
				if err := st.Completed.Validate(); err != nil {
					return err
				}
			}
		}
		if total > 64 {
			return NewError(ErrorInvalidInput, "stage_alignment exceeds 64 steps")
		}
		for _, st := range d.StageAlignment.Main {
			if err := st.Entry.Validate(); err != nil {
				return err
			}
			if err := st.Progress.Validate(); err != nil {
				return err
			}
			if err := st.Completed.Validate(); err != nil {
				return err
			}
		}
	}
	return nil
}

func (d ProcedureDraft) CanonicalValue() canonical.Value {
	branches := make([]canonical.Value, len(d.Actions.Branches))
	for i, b := range d.Actions.Branches {
		branches[i] = canonical.Map(
			canonical.Entry("label", canonical.String(b.Label)),
			canonical.Entry("condition", b.Condition.CanonicalValue()),
			canonical.Entry("stages", canonicalStringSeq(b.Stages)),
		)
	}
	alignVal := canonical.Null()
	if d.StageAlignment != nil {
		mainSteps := make([]canonical.Value, len(d.StageAlignment.Main))
		for i, st := range d.StageAlignment.Main {
			mainSteps[i] = canonical.Map(
				canonical.Entry("entry", st.Entry.CanonicalValue()),
				canonical.Entry("progress", st.Progress.CanonicalValue()),
				canonical.Entry("completed", st.Completed.CanonicalValue()),
			)
		}
		brAligns := make([]canonical.Value, len(d.StageAlignment.Branches))
		for i, ba := range d.StageAlignment.Branches {
			steps := make([]canonical.Value, len(ba.Steps))
			for j, st := range ba.Steps {
				steps[j] = canonical.Map(
					canonical.Entry("entry", st.Entry.CanonicalValue()),
					canonical.Entry("progress", st.Progress.CanonicalValue()),
					canonical.Entry("completed", st.Completed.CanonicalValue()),
				)
			}
			brAligns[i] = canonical.Map(
				canonical.Entry("at_main_step", canonical.Int64(int64(ba.AtMainStep))),
				canonical.Entry("steps", canonical.Seq(steps...)),
			)
		}
		alignVal = canonical.Map(
			canonical.Entry("main", canonical.Seq(mainSteps...)),
			canonical.Entry("branches", canonical.Seq(brAligns...)),
		)
	}
	return canonical.Map(
		canonical.Entry("scope", d.Scope.CanonicalValue()),
		canonical.Entry("title", canonical.String(d.Title)),
		canonical.Entry("summary", canonical.String(d.Summary)),
		canonical.Entry("kind", canonical.String(string(d.Kind))),
		canonical.Entry("when", canonical.Map(
			canonical.Entry("goals", canonicalStringSeq(d.When.Goals)),
			canonical.Entry("targets", canonicalStringSeq(d.When.Targets)),
			canonical.Entry("signals", canonicalStringSeq(d.When.Signals)),
			canonical.Entry("stage", canonical.String(d.When.Stage)),
			canonical.Entry("requires", canonicalStringSeq(d.When.Requires)),
			canonical.Entry("excludes", canonicalStringSeq(d.When.Excludes)),
		)),
		canonical.Entry("condition_ir_version", canonical.Uint64(uint64(d.ConditionIRVersion))),
		canonical.Entry("applicability_expr", d.ApplicabilityExpr.CanonicalValue()),
		canonical.Entry("avoid_expr", d.AvoidExpr.CanonicalValue()),
		canonical.Entry("completion_expr", d.CompletionExpr.CanonicalValue()),
		canonical.Entry("stage_alignment", alignVal),
		canonical.Entry("actions", canonical.Map(
			canonical.Entry("stages", canonicalStringSeq(d.Actions.Stages)),
			canonical.Entry("branches", canonical.Seq(branches...)),
			canonical.Entry("avoid", canonicalStringSeq(d.Actions.Avoid)),
		)),
		canonical.Entry("done", canonical.Map(
			canonical.Entry("success", canonicalStringSeq(d.Done.Success)),
			canonical.Entry("abort", canonicalStringSeq(d.Done.Abort)),
			canonical.Entry("verify", canonicalStringSeq(d.Done.Verify)),
		)),
		canonical.Entry("pitfalls", canonicalStringSeq(d.Pitfalls)),
		canonical.Entry("evidence_refs", canonicalStringSeq(d.EvidenceRefs)),
		canonical.Entry("support_revision_refs", canonicalStringSeq(d.SupportRevisionRefs)),
	)
}

type ProcedureRevision struct {
	ProcedureID        ProcedureID    `json:"procedure_id"`
	RevisionID         RevisionID     `json:"revision_id"`
	ParentRevisionID   *RevisionID    `json:"parent_revision_id"`
	RevisionGeneration uint32         `json:"revision_generation"`
	Draft              ProcedureDraft `json:"draft"`
	SourceWatermark    uint64         `json:"source_watermark"`
	CreatedAtUS        int64          `json:"created_at_us"`
}

func (r ProcedureRevision) Validate() error {
	if err := r.ProcedureID.Validate(); err != nil {
		return err
	}
	if err := r.RevisionID.Validate(); err != nil {
		return err
	}
	if r.ParentRevisionID != nil {
		if err := r.ParentRevisionID.Validate(); err != nil {
			return err
		}
	}
	if err := r.Draft.Validate(); err != nil {
		return err
	}
	if r.RevisionGeneration == 0 || r.SourceWatermark == 0 || r.CreatedAtUS < 0 ||
		(r.ParentRevisionID != nil) != (r.RevisionGeneration > 1) {
		return NewError(ErrorInvalidInput, "invalid procedure revision metadata")
	}
	return nil
}

func (r ProcedureRevision) ValidateSuccessor(next ProcedureRevision) error {
	if err := next.Validate(); err != nil {
		return err
	}
	if next.ProcedureID != r.ProcedureID ||
		next.ParentRevisionID == nil || *next.ParentRevisionID != r.RevisionID ||
		next.RevisionGeneration != r.RevisionGeneration+1 ||
		!r.Draft.Scope.Contains(next.Draft.Scope) ||
		next.CreatedAtUS < r.CreatedAtUS ||
		r.Draft.Equal(next.Draft) {
		return NewError(ErrorConflict, "invalid procedure revision successor")
	}
	return nil
}

// --- Procedure 6-State Publication FSM ---

type ProcedurePublicationState string

const (
	ProcedureActiveProbationary ProcedurePublicationState = "active_probationary"
	ProcedureReviewHold         ProcedurePublicationState = "review_hold"
	ProcedureActiveStable       ProcedurePublicationState = "active_stable"
	ProcedureSuspended          ProcedurePublicationState = "suspended"
	ProcedureRolledBack         ProcedurePublicationState = "rolled_back"
	ProcedureSuperseded         ProcedurePublicationState = "superseded"
)

func (s ProcedurePublicationState) Valid() bool {
	switch s {
	case ProcedureActiveProbationary, ProcedureReviewHold, ProcedureActiveStable,
		ProcedureSuspended, ProcedureRolledBack, ProcedureSuperseded:
		return true
	default:
		return false
	}
}

type ProcedureStateReason string

const (
	ProcReasonAccepted            ProcedureStateReason = "accepted"
	ProcReasonSupportPending      ProcedureStateReason = "support_pending"
	ProcReasonSupportRestored     ProcedureStateReason = "support_restored"
	ProcReasonObjectiveSuccesses  ProcedureStateReason = "objective_successes"
	ProcReasonIRConflict          ProcedureStateReason = "ir_conflict"
	ProcReasonSuspectedHarm       ProcedureStateReason = "suspected_harm"
	ProcReasonConfirmedHarm       ProcedureStateReason = "confirmed_harm"
	ProcReasonEvidenceInvalidated ProcedureStateReason = "evidence_invalidated"
	ProcReasonContractInvalidated ProcedureStateReason = "contract_invalidated"
	ProcReasonManual              ProcedureStateReason = "manual"
	ProcReasonReplaced            ProcedureStateReason = "replaced"
	ProcReasonRollback            ProcedureStateReason = "rollback"
)

func (r ProcedureStateReason) Valid() bool {
	switch r {
	case ProcReasonAccepted, ProcReasonSupportPending, ProcReasonSupportRestored,
		ProcReasonObjectiveSuccesses, ProcReasonIRConflict, ProcReasonSuspectedHarm,
		ProcReasonConfirmedHarm, ProcReasonEvidenceInvalidated, ProcReasonContractInvalidated,
		ProcReasonManual, ProcReasonReplaced, ProcReasonRollback:
		return true
	default:
		return false
	}
}

type ProcedureStateEvent struct {
	StateEventID        RevisionID                 `json:"state_event_id"`
	ProcedureRevisionID RevisionID                 `json:"procedure_revision_id"`
	FromState           *ProcedurePublicationState `json:"from_state"`
	ToState             ProcedurePublicationState  `json:"to_state"`
	Reason              ProcedureStateReason       `json:"reason"`
	ResumeState         *ProcedurePublicationState `json:"resume_state"`
	EvidenceRefs        codec.NonNilSlice[string]  `json:"evidence_refs"`
	CreatedAtUS         int64                      `json:"created_at_us"`
}

func (e ProcedureStateEvent) Validate() error {
	if err := e.StateEventID.Validate(); err != nil {
		return err
	}
	if err := e.ProcedureRevisionID.Validate(); err != nil {
		return err
	}
	if !e.ToState.Valid() || !e.Reason.Valid() || e.CreatedAtUS < 0 || !validProcSortedRefs(e.EvidenceRefs) {
		return NewError(ErrorInvalidInput, "invalid procedure state event")
	}
	if e.FromState == nil {
		if e.ToState != ProcedureActiveProbationary || e.Reason != ProcReasonAccepted || e.ResumeState != nil {
			return NewError(ErrorInvalidInput, "initial procedure state event must enter active_probationary with accepted reason")
		}
		return nil
	}
	from := *e.FromState
	if !from.Valid() {
		return NewError(ErrorInvalidInput, "invalid from_state")
	}
	if !e.transitionAllowed(from) {
		return NewError(ErrorConflict, fmt.Sprintf("invalid procedure FSM transition %s -> %s (%s)", from, e.ToState, e.Reason))
	}
	return nil
}

func (e ProcedureStateEvent) transitionAllowed(from ProcedurePublicationState) bool {
	var allowed bool
	switch from {
	case ProcedureActiveProbationary:
		allowed = e.ToState == ProcedureReviewHold || e.ToState == ProcedureActiveStable ||
			e.ToState == ProcedureSuspended || e.ToState == ProcedureRolledBack || e.ToState == ProcedureSuperseded
	case ProcedureActiveStable:
		allowed = e.ToState == ProcedureReviewHold || e.ToState == ProcedureSuspended ||
			e.ToState == ProcedureRolledBack || e.ToState == ProcedureSuperseded
	case ProcedureReviewHold:
		allowed = e.ToState == ProcedureActiveProbationary || e.ToState == ProcedureSuspended || e.ToState == ProcedureSuperseded
	case ProcedureSuspended:
		allowed = e.ToState == ProcedureActiveProbationary || e.ToState == ProcedureRolledBack || e.ToState == ProcedureSuperseded
	case ProcedureRolledBack:
		allowed = e.ToState == ProcedureSuperseded
	case ProcedureSuperseded:
		allowed = e.ToState == ProcedureActiveProbationary
	}
	confirmsHarmAfterStop := from == ProcedureSuspended && e.ToState == ProcedureSuspended && e.Reason == ProcReasonConfirmedHarm
	resumeOK := (e.ToState == ProcedureReviewHold && e.ResumeState != nil && *e.ResumeState == from) ||
		(e.ToState != ProcedureReviewHold && e.ResumeState == nil)
	rollbackOK := from != ProcedureSuperseded || e.ToState != ProcedureActiveProbationary || e.Reason == ProcReasonRollback
	return (allowed || confirmsHarmAfterStop) && resumeOK && rollbackOK
}

// --- Procedure Usage & Negative Evidence Separation ---

type ProcedureCorrelationState string

const (
	ProcCorrelationResolved   ProcedureCorrelationState = "resolved"
	ProcCorrelationAmbiguous  ProcedureCorrelationState = "ambiguous"
	ProcCorrelationConflicted ProcedureCorrelationState = "conflicted"
)

type ProcedureTruth string

const (
	ProcTruthFalse     ProcedureTruth = "false"
	ProcTruthUnknown   ProcedureTruth = "unknown"
	ProcTruthTrue      ProcedureTruth = "true"
	ProcTruthAmbiguous ProcedureTruth = "ambiguous"
)

type ProcedureUsageStage string

const (
	UsageStageEligible     ProcedureUsageStage = "eligible"
	UsageStageRouted       ProcedureUsageStage = "routed"
	UsageStageReturned     ProcedureUsageStage = "returned"
	UsageStageClaimed      ProcedureUsageStage = "claimed"
	UsageStageAdopted      ProcedureUsageStage = "adopted"
	UsageStageStageAligned ProcedureUsageStage = "stage_aligned"
	UsageStageAction       ProcedureUsageStage = "action"
	UsageStageCompletion   ProcedureUsageStage = "completion"
	UsageStageOutcome      ProcedureUsageStage = "outcome"
)

func (s ProcedureUsageStage) Rank() int {
	switch s {
	case UsageStageEligible:
		return 0
	case UsageStageRouted:
		return 1
	case UsageStageReturned:
		return 2
	case UsageStageClaimed:
		return 3
	case UsageStageAdopted:
		return 4
	case UsageStageStageAligned:
		return 5
	case UsageStageAction:
		return 6
	case UsageStageCompletion:
		return 7
	case UsageStageOutcome:
		return 8
	default:
		return -1
	}
}

type ProcedureUsageRouteDecision string

const (
	RouteDecisionDefer ProcedureUsageRouteDecision = "defer"
	RouteDecisionApply ProcedureUsageRouteDecision = "apply"
)

type ProcedureUsagePhase string

const (
	UsagePhaseBeforeEntry          ProcedureUsagePhase = "before_entry"
	UsagePhaseAtEntry              ProcedureUsagePhase = "at_entry"
	UsagePhaseInProgress           ProcedureUsagePhase = "in_progress"
	UsagePhaseRecoverableDeviation ProcedureUsagePhase = "recoverable_deviation"
	UsagePhaseAlreadyCompleted     ProcedureUsagePhase = "already_completed"
	UsagePhaseIncompatible         ProcedureUsagePhase = "incompatible"
)

type ProcedureLocalContext struct {
	RepositoryID     *RepositoryID       `json:"repository_id"`
	WorktreeID       *WorktreeID         `json:"worktree_id"`
	Phase            ProcedureUsagePhase `json:"phase"`
	FailureSignature *string             `json:"failure_signature"`
}

func (c ProcedureLocalContext) Equal(other ProcedureLocalContext) bool {
	if c.Phase != other.Phase {
		return false
	}
	if (c.RepositoryID == nil) != (other.RepositoryID == nil) || (c.RepositoryID != nil && *c.RepositoryID != *other.RepositoryID) {
		return false
	}
	if (c.WorktreeID == nil) != (other.WorktreeID == nil) || (c.WorktreeID != nil && *c.WorktreeID != *other.WorktreeID) {
		return false
	}
	if (c.FailureSignature == nil) != (other.FailureSignature == nil) || (c.FailureSignature != nil && *c.FailureSignature != *other.FailureSignature) {
		return false
	}
	return true
}

func (c ProcedureLocalContext) Validate() error {
	if c.WorktreeID != nil && c.RepositoryID == nil {
		return NewError(ErrorInvalidInput, "local context worktree requires repository")
	}
	if c.RepositoryID != nil {
		if err := c.RepositoryID.Validate(); err != nil {
			return err
		}
	}
	if c.WorktreeID != nil {
		if err := c.WorktreeID.Validate(); err != nil {
			return err
		}
	}
	if c.FailureSignature != nil && !validTrimmedText(*c.FailureSignature, MaxUsageTextBytes) {
		return NewError(ErrorInvalidInput, "invalid failure signature")
	}
	return nil
}

type ProcedureUsageRevision struct {
	ProcedureUsageID          ProcedureUsageID                         `json:"procedure_usage_id"`
	UsageRevisionID           RevisionID                               `json:"usage_revision_id"`
	PredecessorRevisionID     *RevisionID                              `json:"predecessor_revision_id"`
	RevisionGeneration        uint32                                   `json:"revision_generation"`
	ProcedureRevisionID       RevisionID                               `json:"procedure_revision_id"`
	TaskID                    TaskID                                   `json:"task_id"`
	WorkstreamID              WorkstreamID                             `json:"workstream_id"`
	ExposureEpisodeRevisionID RevisionID                               `json:"exposure_episode_revision_id"`
	DecisionBoundaryRef       string                                   `json:"decision_boundary_ref"`
	RouteDecision             ProcedureUsageRouteDecision              `json:"route_decision"`
	Stage                     ProcedureUsageStage                      `json:"stage"`
	AttemptIDs                codec.NonNilSlice[AttemptID]             `json:"attempt_ids"`
	ActionEpisodeRevisionIDs  codec.NonNilSlice[RevisionID]            `json:"action_episode_revision_ids"`
	VerificationEpisodeRevIDs codec.NonNilSlice[RevisionID]            `json:"verification_episode_revision_ids"`
	ActionOperationRefs       codec.NonNilSlice[OperationID]           `json:"action_operation_refs"`
	VerificationOperationRefs codec.NonNilSlice[OperationID]           `json:"verification_operation_refs"`
	WorkBindingRevisionRefs   codec.NonNilSlice[WorkBindingRevisionID] `json:"work_binding_revision_refs"`
	ScopeEffectRefs           codec.NonNilSlice[ScopeEffectID]         `json:"scope_effect_refs"`
	CorrelationState          ProcedureCorrelationState                `json:"correlation_state"`
	Eligible                  ProcedureTruth                           `json:"eligible"`
	ActionAligned             ProcedureTruth                           `json:"action_aligned"`
	VerifierAligned           ProcedureTruth                           `json:"verifier_aligned"`
	OutcomeSupported          ProcedureTruth                           `json:"outcome_supported"`
	LocalContext              ProcedureLocalContext                    `json:"local_context"`
	SourceWatermark           uint64                                   `json:"source_watermark"`
	EvidenceRefs              codec.NonNilSlice[string]                `json:"evidence_refs"`
	CreatedAtUS               int64                                    `json:"created_at_us"`
}

func (u ProcedureUsageRevision) Validate() error {
	if err := u.ProcedureUsageID.Validate(); err != nil {
		return err
	}
	if err := u.UsageRevisionID.Validate(); err != nil {
		return err
	}
	if u.PredecessorRevisionID != nil {
		if err := u.PredecessorRevisionID.Validate(); err != nil {
			return err
		}
	}
	if err := u.ProcedureRevisionID.Validate(); err != nil {
		return err
	}
	if err := u.TaskID.Validate(); err != nil {
		return err
	}
	if err := u.WorkstreamID.Validate(); err != nil {
		return err
	}
	if err := u.ExposureEpisodeRevisionID.Validate(); err != nil {
		return err
	}
	if u.Stage.Rank() < 0 ||
		u.RevisionGeneration == 0 ||
		(u.RevisionGeneration == 1) != (u.PredecessorRevisionID == nil) ||
		!validTrimmedText(u.DecisionBoundaryRef, MaxUsageTextBytes) ||
		u.SourceWatermark == 0 || u.CreatedAtUS < 0 {
		return NewError(ErrorInvalidInput, "invalid procedure usage revision metadata")
	}
	if err := u.LocalContext.Validate(); err != nil {
		return err
	}
	if len(u.AttemptIDs) > MaxUsageRefs || !strictlySortedStrings(u.AttemptIDs) ||
		len(u.ActionEpisodeRevisionIDs) > MaxUsageRefs || !strictlySortedStrings(u.ActionEpisodeRevisionIDs) ||
		len(u.VerificationEpisodeRevIDs) > MaxUsageRefs || !strictlySortedStrings(u.VerificationEpisodeRevIDs) ||
		len(u.ActionOperationRefs) > MaxUsageRefs || !strictlySortedStrings(u.ActionOperationRefs) ||
		len(u.VerificationOperationRefs) > MaxUsageRefs || !strictlySortedStrings(u.VerificationOperationRefs) ||
		len(u.WorkBindingRevisionRefs) > MaxUsageRefs || !strictlySortedStrings(u.WorkBindingRevisionRefs) ||
		len(u.ScopeEffectRefs) > MaxUsageRefs || !strictlySortedStrings(u.ScopeEffectRefs) ||
		len(u.EvidenceRefs) == 0 || len(u.EvidenceRefs) > MaxUsageRefs || !strictlySortedStrings(u.EvidenceRefs) {
		return NewError(ErrorInvalidInput, "invalid procedure usage reference lists")
	}
	// RouteDecision::Defer is strictly capped at Returned!
	if u.RouteDecision == RouteDecisionDefer && u.Stage.Rank() > UsageStageReturned.Rank() {
		return NewError(ErrorInvalidInput, "deferred procedure usage cannot advance past returned stage")
	}
	if u.Stage.Rank() < UsageStageAction.Rank() && u.ActionAligned == ProcTruthTrue {
		return NewError(ErrorInvalidInput, "action_aligned requires stage >= action")
	}
	if u.Stage.Rank() < UsageStageCompletion.Rank() && u.VerifierAligned == ProcTruthTrue {
		return NewError(ErrorInvalidInput, "verifier_aligned requires stage >= completion")
	}
	if u.Stage != UsageStageOutcome && u.OutcomeSupported == ProcTruthTrue {
		return NewError(ErrorInvalidInput, "outcome_supported requires stage == outcome")
	}
	if u.OutcomeSupported == ProcTruthTrue &&
		(u.ActionAligned != ProcTruthTrue || u.VerifierAligned != ProcTruthTrue || u.CorrelationState != ProcCorrelationResolved) {
		return NewError(ErrorInvalidInput, "outcome_supported requires resolved correlation and aligned action+verifier")
	}
	return nil
}

func (u ProcedureUsageRevision) ValidateSuccessor(next ProcedureUsageRevision) error {
	if err := u.Validate(); err != nil {
		return err
	}
	if err := next.Validate(); err != nil {
		return err
	}
	truthProgress := func(cur, nxt ProcedureTruth) bool {
		return cur != ProcTruthTrue || nxt == ProcTruthTrue
	}
	if u.ProcedureUsageID != next.ProcedureUsageID ||
		u.ProcedureRevisionID != next.ProcedureRevisionID ||
		u.TaskID != next.TaskID ||
		u.WorkstreamID != next.WorkstreamID ||
		u.ExposureEpisodeRevisionID != next.ExposureEpisodeRevisionID ||
		u.DecisionBoundaryRef != next.DecisionBoundaryRef ||
		u.RouteDecision != next.RouteDecision ||
		!u.LocalContext.Equal(next.LocalContext) ||
		next.PredecessorRevisionID == nil || *next.PredecessorRevisionID != u.UsageRevisionID ||
		next.RevisionGeneration != u.RevisionGeneration+1 ||
		next.Stage.Rank() < u.Stage.Rank() ||
		next.SourceWatermark < u.SourceWatermark ||
		next.CreatedAtUS < u.CreatedAtUS ||
		!containsAllStrings(next.AttemptIDs, u.AttemptIDs) ||
		!containsAllStrings(next.ActionEpisodeRevisionIDs, u.ActionEpisodeRevisionIDs) ||
		!containsAllStrings(next.VerificationEpisodeRevIDs, u.VerificationEpisodeRevIDs) ||
		!containsAllStrings(next.ActionOperationRefs, u.ActionOperationRefs) ||
		!containsAllStrings(next.VerificationOperationRefs, u.VerificationOperationRefs) ||
		!containsAllStrings(next.WorkBindingRevisionRefs, u.WorkBindingRevisionRefs) ||
		!containsAllStrings(next.ScopeEffectRefs, u.ScopeEffectRefs) ||
		!containsAllStrings(next.EvidenceRefs, u.EvidenceRefs) ||
		!truthProgress(u.Eligible, next.Eligible) ||
		!truthProgress(u.ActionAligned, next.ActionAligned) ||
		!truthProgress(u.VerifierAligned, next.VerifierAligned) ||
		!truthProgress(u.OutcomeSupported, next.OutcomeSupported) {
		return NewError(ErrorConflict, "invalid procedure usage successor")
	}
	return nil
}

type ProcedureNegativeLevel string

const (
	ProcNegativeIneffective   ProcedureNegativeLevel = "ineffective"
	ProcNegativeSuspectedHarm ProcedureNegativeLevel = "suspected_harm"
	ProcNegativeConfirmedHarm ProcedureNegativeLevel = "confirmed_harm"
)

type ProcedureAttributionBasis string

const (
	AttributionNoAdditionalHarm         ProcedureAttributionBasis = "no_additional_harm"
	AttributionResolvedLocalized        ProcedureAttributionBasis = "resolved_localized"
	AttributionContextUnbounded         ProcedureAttributionBasis = "context_unbounded"
	AttributionCrossContextRepeated     ProcedureAttributionBasis = "cross_context_repeated"
	AttributionReplayInvariantViolation ProcedureAttributionBasis = "replay_invariant_violation"
)

type ProcedureNegativeDecisionSource string

const (
	NegativeSourceAttemptNoSupportedOutcome ProcedureNegativeDecisionSource = "attempt_no_supported_outcome"
	NegativeSourceAdoptedAttemptFailed      ProcedureNegativeDecisionSource = "adopted_attempt_failed"
	NegativeSourceTypedReplayInvariant      ProcedureNegativeDecisionSource = "typed_replay_invariant"
)

type ProcedureNegativeReviewStatus string

const (
	ProcNegReviewPending    ProcedureNegativeReviewStatus = "pending"
	ProcNegReviewUpheld     ProcedureNegativeReviewStatus = "upheld"
	ProcNegReviewDismissed  ProcedureNegativeReviewStatus = "dismissed"
	ProcNegReviewSuperseded ProcedureNegativeReviewStatus = "superseded"
)

type ProcedureNegativeFact string

const (
	NegativeFactIneffective              ProcedureNegativeFact = "ineffective"
	NegativeFactAdoptedAttemptFailed     ProcedureNegativeFact = "adopted_attempt_failed"
	NegativeFactReplayInvariantViolation ProcedureNegativeFact = "replay_invariant_violation"
)

type VerifierFailureCode string

const VerifierFailureDeterministicReparseMismatch VerifierFailureCode = "deterministic_reparse_mismatch"

type ParserFailureCode string

const (
	ParserFailureMetricParseFailed    ParserFailureCode = "metric_parse_failed"
	ParserFailureAmbiguousMetricInput ParserFailureCode = "ambiguous_metric_input"
)

type ResultFailureKind string

const (
	ResultFailureParser   ResultFailureKind = "parser"
	ResultFailureVerifier ResultFailureKind = "verifier"
)

type ResultFailure struct {
	Kind ResultFailureKind `json:"kind"`
	Code string            `json:"code"`
}

func (f ResultFailure) IsDeterministicReparseMismatch() bool {
	return f.Kind == ResultFailureVerifier && VerifierFailureCode(f.Code) == VerifierFailureDeterministicReparseMismatch
}

type ProcedureNegativeClassification struct {
	Level            ProcedureNegativeLevel
	AttributionBasis ProcedureAttributionBasis
	DecisionSource   ProcedureNegativeDecisionSource
	Localized        bool
}

// DeriveNegativeClassification enforces that ConfirmedHarm ONLY originates from
// ReplayInvariantViolation (DeterministicReparseMismatch).
func DeriveNegativeClassification(fact ProcedureNegativeFact, localizable, crossContextRepeated bool) ProcedureNegativeClassification {
	switch fact {
	case NegativeFactReplayInvariantViolation:
		return ProcedureNegativeClassification{
			Level:            ProcNegativeConfirmedHarm,
			AttributionBasis: AttributionReplayInvariantViolation,
			DecisionSource:   NegativeSourceTypedReplayInvariant,
		}
	case NegativeFactIneffective:
		return ProcedureNegativeClassification{
			Level:            ProcNegativeIneffective,
			AttributionBasis: AttributionNoAdditionalHarm,
			DecisionSource:   NegativeSourceAttemptNoSupportedOutcome,
		}
	case NegativeFactAdoptedAttemptFailed:
		if crossContextRepeated {
			return ProcedureNegativeClassification{
				Level:            ProcNegativeSuspectedHarm,
				AttributionBasis: AttributionCrossContextRepeated,
				DecisionSource:   NegativeSourceAdoptedAttemptFailed,
			}
		}
		if localizable {
			return ProcedureNegativeClassification{
				Level:            ProcNegativeSuspectedHarm,
				AttributionBasis: AttributionResolvedLocalized,
				DecisionSource:   NegativeSourceAdoptedAttemptFailed,
				Localized:        true,
			}
		}
		return ProcedureNegativeClassification{
			Level:            ProcNegativeSuspectedHarm,
			AttributionBasis: AttributionContextUnbounded,
			DecisionSource:   NegativeSourceAdoptedAttemptFailed,
		}
	default:
		return ProcedureNegativeClassification{}
	}
}

// ClassifyConfirmedHarmFromFailures returns NegativeFactReplayInvariantViolation
// ONLY when failures is non-empty and every failure is DeterministicReparseMismatch.
func ClassifyConfirmedHarmFromFailures(failures []*ResultFailure) (ProcedureNegativeFact, bool) {
	if len(failures) == 0 {
		return "", false
	}
	for _, f := range failures {
		if f == nil || !f.IsDeterministicReparseMismatch() {
			return "", false
		}
	}
	return NegativeFactReplayInvariantViolation, true
}

type ProcedureNegativeEvidence struct {
	NegativeEvidenceID  ProcedureNegativeEvidenceID     `json:"negative_evidence_id"`
	Level               ProcedureNegativeLevel          `json:"level"`
	ProcedureRevisionID RevisionID                      `json:"procedure_revision_id"`
	ProcedureUsageID    ProcedureUsageID                `json:"procedure_usage_id"`
	TaskID              TaskID                          `json:"task_id"`
	SessionID           string                          `json:"session_id"`
	EvidenceRefs        codec.NonNilSlice[string]       `json:"evidence_refs"`
	ObservedEffect      string                          `json:"observed_effect"`
	ExpectedEffect      string                          `json:"expected_effect"`
	Confounders         codec.NonNilSlice[string]       `json:"confounders"`
	AttributionBasis    ProcedureAttributionBasis       `json:"attribution_basis"`
	DecisionSource      ProcedureNegativeDecisionSource `json:"decision_source"`
	LocalContext        *ProcedureLocalContext          `json:"local_context"`
	CreatedAtUS         int64                           `json:"created_at_us"`
}

func (e ProcedureNegativeEvidence) Validate() error {
	if err := e.NegativeEvidenceID.Validate(); err != nil {
		return err
	}
	if err := e.ProcedureRevisionID.Validate(); err != nil {
		return err
	}
	if err := e.ProcedureUsageID.Validate(); err != nil {
		return err
	}
	if err := e.TaskID.Validate(); err != nil {
		return err
	}
	if !validTrimmedText(e.SessionID, MaxUsageTextBytes) ||
		len(e.EvidenceRefs) == 0 || len(e.EvidenceRefs) > MaxUsageRefs || !strictlySortedStrings(e.EvidenceRefs) ||
		!validTrimmedText(e.ObservedEffect, MaxUsageTextBytes) ||
		!validTrimmedText(e.ExpectedEffect, MaxUsageTextBytes) ||
		len(e.Confounders) > MaxUsageRefs || !strictlySortedStrings(e.Confounders) ||
		e.CreatedAtUS < 0 {
		return NewError(ErrorInvalidInput, "invalid procedure negative evidence")
	}
	if e.LocalContext != nil {
		if err := e.LocalContext.Validate(); err != nil {
			return err
		}
	}
	switch e.Level {
	case ProcNegativeIneffective:
		if e.AttributionBasis != AttributionNoAdditionalHarm ||
			e.DecisionSource != NegativeSourceAttemptNoSupportedOutcome ||
			e.LocalContext != nil || len(e.Confounders) != 0 {
			return NewError(ErrorInvalidInput, "invalid ineffective negative evidence")
		}
	case ProcNegativeSuspectedHarm:
		if (e.AttributionBasis != AttributionResolvedLocalized &&
			e.AttributionBasis != AttributionContextUnbounded &&
			e.AttributionBasis != AttributionCrossContextRepeated) ||
			e.DecisionSource != NegativeSourceAdoptedAttemptFailed ||
			len(e.Confounders) == 0 {
			return NewError(ErrorInvalidInput, "invalid suspected_harm negative evidence")
		}
	case ProcNegativeConfirmedHarm:
		if e.AttributionBasis != AttributionReplayInvariantViolation ||
			e.DecisionSource != NegativeSourceTypedReplayInvariant {
			return NewError(ErrorInvalidInput, "confirmed_harm requires replay_invariant_violation and typed_replay_invariant")
		}
	default:
		return NewError(ErrorInvalidInput, "unknown negative evidence level")
	}
	if (e.AttributionBasis == AttributionResolvedLocalized) != (e.LocalContext != nil) {
		return NewError(ErrorInvalidInput, "resolved_localized requires local_context")
	}
	return nil
}

type ProcedureEligibilityEvidence struct {
	IndependentSuccesses      uint8                `json:"independent_successes"`
	RetrospectiveContrasts    uint8                `json:"retrospective_contrasts"`
	ObjectiveVerifierPresent  bool                 `json:"objective_verifier_present"`
	EvidenceComplete          bool                 `json:"evidence_complete"`
	NonTrivialityPassed       bool                 `json:"non_triviality_passed"`
	WhenDoneContractComplete  bool                 `json:"when_done_contract_complete"`
	UnresolvedContradictions  uint8                `json:"unresolved_contradictions"`
	RedundancyCheckPassed     bool                 `json:"redundancy_check_passed"`
	DistinctApplicabilityCtx  uint8                `json:"distinct_applicability_contexts"`
	ConfirmedHarm             uint8                `json:"confirmed_harm"`
	UnresolvedSuspectedHarm   uint8                `json:"unresolved_suspected_harm"`
	ApplicabilityExprComplete bool                 `json:"applicability_expr_complete"`
	VerifierObservationRef    *SourceObservationID `json:"verifier_observation_ref"`
}

func (e ProcedureEligibilityEvidence) AutoEligibleFull(global, globalFullAuto bool) bool {
	minSuccesses := uint8(2)
	if global {
		minSuccesses = 3
	}
	base := e.IndependentSuccesses >= minSuccesses &&
		e.RetrospectiveContrasts >= 1 &&
		e.ObjectiveVerifierPresent &&
		e.VerifierObservationRef != nil &&
		e.EvidenceComplete &&
		e.NonTrivialityPassed &&
		e.WhenDoneContractComplete &&
		e.UnresolvedContradictions == 0 &&
		e.RedundancyCheckPassed
	if !base {
		return false
	}
	if !global {
		return true
	}
	return globalFullAuto &&
		e.DistinctApplicabilityCtx >= 2 &&
		e.ConfirmedHarm == 0 &&
		e.UnresolvedSuspectedHarm == 0 &&
		e.ApplicabilityExprComplete
}

type ProcedureAutoFullAudit struct {
	ValidatorRevision       string                       `json:"validator_revision"`
	Eligibility             ProcedureEligibilityEvidence `json:"eligibility"`
	ProcedurePromotionLevel PromotionLevel               `json:"procedure_promotion_level"`
	Eligible                bool                         `json:"eligible"`
	CapabilityInventoryRefs []JobID                      `json:"capability_inventory_refs,omitempty"`
}

func (a ProcedureAutoFullAudit) Validate(global bool) error {
	globalFullAuto := a.ProcedurePromotionLevel == PromotionFullAuto
	expected := (!global || globalFullAuto) && a.Eligibility.AutoEligibleFull(global, globalFullAuto)
	if a.ValidatorRevision != ProcedureEligibilityValidatorRevision || a.Eligible != expected || !a.Eligible {
		return NewError(ErrorInvalidInput, "invalid procedure auto_full_audit")
	}
	if a.CapabilityInventoryRefs != nil {
		if len(a.CapabilityInventoryRefs) == 0 || len(a.CapabilityInventoryRefs) > 8 || !strictlySortedStrings(a.CapabilityInventoryRefs) {
			return NewError(ErrorInvalidInput, "invalid capability_inventory_refs")
		}
	}
	return nil
}

func validProcOrderedText(vals []string) bool {
	if len(vals) > MaxProcedureItems {
		return false
	}
	for _, s := range vals {
		if !validBoundedText(s, MaxProcedureTextBytes) {
			return false
		}
	}
	return true
}

func validProcSortedRefs(vals []string) bool {
	if len(vals) == 0 || len(vals) > MaxProcedureRefs || !strictlySortedStrings(vals) {
		return false
	}
	for _, s := range vals {
		if !validBoundedText(s, MaxProcedureTextBytes) {
			return false
		}
	}
	return true
}
