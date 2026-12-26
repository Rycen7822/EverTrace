package model

import (
	"fmt"
	"slices"

	"evertrace/core/canonical"
	"evertrace/core/codec"
)

const (
	MaxProcedureTextBytes = 2048
	MaxProcedureItems     = 64
	MaxProcedureRefs      = 256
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
