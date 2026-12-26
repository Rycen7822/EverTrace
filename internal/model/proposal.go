package model

import (
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"evertrace/internal/canonical"
	"evertrace/internal/codec"
)

const (
	MechanicalForgettingReasonPrefix               = "dream_mechanical_"
	MechanicalForgettingExpiredReason              = "dream_mechanical_expired"
	MechanicalForgettingDeferredLimitReason        = "dream_mechanical_deferred_limit"
	CoreAutomaticGateRevision               uint32 = 2
	MaxProposalRefs                                = 256
	MaxProposalSplitOutputs                        = 16
	MaxProposalReviewText                          = 2048
	MetadataReadLimit                       uint16 = 64
)

func IsMechanicalForgettingReason(reason string) bool {
	return reason == MechanicalForgettingExpiredReason || reason == MechanicalForgettingDeferredLimitReason
}

func IsAssetReconcileReason(reason *string) bool {
	if reason == nil {
		return false
	}
	return *reason == "asset_extraction_v1" || *reason == "deep_dream_v1" || *reason == "procedure_distillation_v1"
}

type ProposalTargetKind string

const (
	ProposalTargetProcedure      ProposalTargetKind = "procedure"
	ProposalTargetAtom           ProposalTargetKind = "atom"
	ProposalTargetCoreMembership ProposalTargetKind = "core_membership"
)

func (k ProposalTargetKind) Valid() bool {
	return k == ProposalTargetProcedure || k == ProposalTargetAtom || k == ProposalTargetCoreMembership
}

// ProposalTargetID is adjacently tagged: {"kind":"atom|procedure|core_membership","id":"..."}.
type ProposalTargetID struct {
	Kind             ProposalTargetKind
	ProcedureID      ProcedureID
	AtomID           AtomID
	CoreMembershipID CoreMembershipID
}

func (t ProposalTargetID) String() string {
	switch t.Kind {
	case ProposalTargetProcedure:
		return t.ProcedureID.String()
	case ProposalTargetAtom:
		return t.AtomID.String()
	case ProposalTargetCoreMembership:
		return t.CoreMembershipID.String()
	default:
		return ""
	}
}

func (t ProposalTargetID) Validate() error {
	switch t.Kind {
	case ProposalTargetProcedure:
		return t.ProcedureID.Validate()
	case ProposalTargetAtom:
		return t.AtomID.Validate()
	case ProposalTargetCoreMembership:
		return t.CoreMembershipID.Validate()
	default:
		return NewError(ErrorInvalidInput, "invalid proposal target id kind")
	}
}

func (t ProposalTargetID) MarshalJSON() ([]byte, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}
	return codec.MarshalAdjacent("kind", string(t.Kind), "id", t.String(), true)
}

func (t *ProposalTargetID) UnmarshalJSON(data []byte) error {
	tag, content, hasContent, err := codec.UnmarshalAdjacent(data, "kind", "id")
	if err != nil {
		return err
	}
	if !hasContent {
		return NewError(ErrorInvalidInput, "proposal target id requires id field")
	}
	switch ProposalTargetKind(tag) {
	case ProposalTargetProcedure:
		var id ProcedureID
		if err := codec.UnmarshalStrict(content, &id); err != nil {
			return err
		}
		*t = ProposalTargetID{Kind: ProposalTargetProcedure, ProcedureID: id}
	case ProposalTargetAtom:
		var id AtomID
		if err := codec.UnmarshalStrict(content, &id); err != nil {
			return err
		}
		*t = ProposalTargetID{Kind: ProposalTargetAtom, AtomID: id}
	case ProposalTargetCoreMembership:
		var id CoreMembershipID
		if err := codec.UnmarshalStrict(content, &id); err != nil {
			return err
		}
		*t = ProposalTargetID{Kind: ProposalTargetCoreMembership, CoreMembershipID: id}
	default:
		return fmt.Errorf("%w: kind=%q", codec.ErrUnknownDiscriminator, tag)
	}
	return nil
}

type ProposalOperation string

const (
	ProposalOpCreate     ProposalOperation = "create"
	ProposalOpReplace    ProposalOperation = "replace"
	ProposalOpMerge      ProposalOperation = "merge"
	ProposalOpSplit      ProposalOperation = "split"
	ProposalOpDeprecate  ProposalOperation = "deprecate"
	ProposalOpReclassify ProposalOperation = "reclassify"
)

type ProposalEligibility string

const (
	EligibilityManualRequired   ProposalEligibility = "manual_required"
	EligibilityAutoEligible     ProposalEligibility = "auto_eligible"
	EligibilityAutoEligibleFull ProposalEligibility = "auto_eligible_full"
)

type ProposalStatus string

const (
	ProposalStatusPending    ProposalStatus = "pending"
	ProposalStatusValidating ProposalStatus = "validating"
	ProposalStatusAccepted   ProposalStatus = "accepted"
	ProposalStatusRejected   ProposalStatus = "rejected"
	ProposalStatusDeferred   ProposalStatus = "deferred"
	ProposalStatusSuperseded ProposalStatus = "superseded"
)

func (s ProposalStatus) IsOpen() bool {
	return s == ProposalStatusPending || s == ProposalStatusValidating
}

func (s ProposalStatus) IsTerminal() bool {
	return s == ProposalStatusAccepted || s == ProposalStatusRejected || s == ProposalStatusDeferred || s == ProposalStatusSuperseded
}

type ProposalWaitingOn string

const (
	WaitingOnNewEvidence          ProposalWaitingOn = "new_evidence"
	WaitingOnTargetRevisionChange ProposalWaitingOn = "target_revision_change"
	WaitingOnObjectiveVerifier    ProposalWaitingOn = "objective_verifier"
	WaitingOnConflictResolution   ProposalWaitingOn = "conflict_resolution"
	WaitingOnManualReview         ProposalWaitingOn = "manual_review"
)

type ProposalCreatedBy string

const (
	ProposalCreatedBySystem ProposalCreatedBy = "system"
	ProposalCreatedByUser   ProposalCreatedBy = "user"
	ProposalCreatedByAgent  ProposalCreatedBy = "agent"
)

// --- Proposal Payloads ---

type AtomProposalPayload struct {
	Operation          ProposalOperation             `json:"operation"`
	Draft              *AtomDraft                    `json:"draft,omitempty"`
	MergedRevisionRefs codec.NonNilSlice[RevisionID] `json:"merged_revision_refs,omitempty"`
	Drafts             codec.NonNilSlice[AtomDraft]  `json:"drafts,omitempty"`
	Reason             string                        `json:"reason,omitempty"`
}

func (p AtomProposalPayload) Equal(other AtomProposalPayload) bool {
	if p.Operation != other.Operation || p.Reason != other.Reason ||
		!slices.Equal(p.MergedRevisionRefs, other.MergedRevisionRefs) ||
		len(p.Drafts) != len(other.Drafts) {
		return false
	}
	if (p.Draft == nil) != (other.Draft == nil) || (p.Draft != nil && !p.Draft.Equal(*other.Draft)) {
		return false
	}
	for i := range p.Drafts {
		if !p.Drafts[i].Equal(other.Drafts[i]) {
			return false
		}
	}
	return true
}

func (p AtomProposalPayload) Validate() error {
	switch p.Operation {
	case ProposalOpCreate, ProposalOpReplace, ProposalOpReclassify:
		if p.Draft == nil {
			return NewError(ErrorInvalidInput, "atom proposal requires draft")
		}
		return p.Draft.ValidateUnprivileged()
	case ProposalOpMerge:
		if p.Draft == nil {
			return NewError(ErrorInvalidInput, "atom merge proposal requires draft")
		}
		if err := p.Draft.ValidateUnprivileged(); err != nil {
			return err
		}
		if len(p.MergedRevisionRefs) < 2 || len(p.MergedRevisionRefs) > MaxProposalRefs || !strictlySortedStrings(p.MergedRevisionRefs) {
			return NewError(ErrorInvalidInput, "atom merge requires >= 2 strictly sorted merged_revision_refs")
		}
		for _, r := range p.MergedRevisionRefs {
			if err := r.Validate(); err != nil {
				return err
			}
		}
		return nil
	case ProposalOpSplit:
		if len(p.Drafts) < 2 || len(p.Drafts) > MaxProposalSplitOutputs {
			return NewError(ErrorInvalidInput, "atom split requires 2..=16 drafts")
		}
		for _, d := range p.Drafts {
			if err := d.ValidateUnprivileged(); err != nil {
				return err
			}
		}
		return nil
	case ProposalOpDeprecate:
		if !validTrimmedText(p.Reason, MaxProposalReviewText) {
			return NewError(ErrorInvalidInput, "atom deprecate requires reason")
		}
		return nil
	default:
		return NewError(ErrorInvalidInput, "unknown atom proposal operation")
	}
}

func (p AtomProposalPayload) CanonicalValue() canonical.Value {
	entries := []canonical.MapEntry{
		canonical.Entry("operation", canonical.String(string(p.Operation))),
	}
	if p.Draft != nil {
		entries = append(entries, canonical.Entry("draft", p.Draft.CanonicalValue()))
	}
	if len(p.MergedRevisionRefs) > 0 {
		entries = append(entries, canonical.Entry("merged_revision_refs", canonicalStringSeq(p.MergedRevisionRefs)))
	}
	if len(p.Drafts) > 0 {
		drafts := make([]canonical.Value, len(p.Drafts))
		for i, d := range p.Drafts {
			drafts[i] = d.CanonicalValue()
		}
		entries = append(entries, canonical.Entry("drafts", canonical.Seq(drafts...)))
	}
	if p.Reason != "" {
		entries = append(entries, canonical.Entry("reason", canonical.String(p.Reason)))
	}
	return canonical.Map(entries...)
}

type ProcedureProposalPayload struct {
	Operation          ProposalOperation             `json:"operation"`
	Draft              *ProcedureDraft               `json:"draft,omitempty"`
	MergedRevisionRefs codec.NonNilSlice[RevisionID] `json:"merged_revision_refs,omitempty"`
	Reason             string                        `json:"reason,omitempty"`
}

func (p ProcedureProposalPayload) Equal(other ProcedureProposalPayload) bool {
	if p.Operation != other.Operation || p.Reason != other.Reason || !slices.Equal(p.MergedRevisionRefs, other.MergedRevisionRefs) {
		return false
	}
	if (p.Draft == nil) != (other.Draft == nil) {
		return false
	}
	return p.Draft == nil || p.Draft.Equal(*other.Draft)
}

func (p ProcedureProposalPayload) Validate() error {
	switch p.Operation {
	case ProposalOpCreate, ProposalOpReplace:
		if p.Draft == nil {
			return NewError(ErrorInvalidInput, "procedure proposal requires draft")
		}
		return p.Draft.Validate()
	case ProposalOpMerge:
		if p.Draft == nil {
			return NewError(ErrorInvalidInput, "procedure merge requires draft")
		}
		if err := p.Draft.Validate(); err != nil {
			return err
		}
		if len(p.MergedRevisionRefs) < 2 || len(p.MergedRevisionRefs) > MaxProposalRefs || !strictlySortedStrings(p.MergedRevisionRefs) {
			return NewError(ErrorInvalidInput, "procedure merge requires >= 2 strictly sorted merged_revision_refs")
		}
		return nil
	case ProposalOpDeprecate:
		if !validTrimmedText(p.Reason, MaxProposalReviewText) {
			return NewError(ErrorInvalidInput, "procedure deprecate requires reason")
		}
		return nil
	default:
		return NewError(ErrorInvalidInput, "unknown procedure proposal operation")
	}
}

func (p ProcedureProposalPayload) CanonicalValue() canonical.Value {
	entries := []canonical.MapEntry{
		canonical.Entry("operation", canonical.String(string(p.Operation))),
	}
	if p.Draft != nil {
		entries = append(entries, canonical.Entry("draft", p.Draft.CanonicalValue()))
	}
	if len(p.MergedRevisionRefs) > 0 {
		entries = append(entries, canonical.Entry("merged_revision_refs", canonicalStringSeq(p.MergedRevisionRefs)))
	}
	if p.Reason != "" {
		entries = append(entries, canonical.Entry("reason", canonical.String(p.Reason)))
	}
	return canonical.Map(entries...)
}

type CoreMembershipAction string

const (
	CoreActionCreate          CoreMembershipAction = "create"
	CoreActionDeprecate       CoreMembershipAction = "deprecate"
	CoreActionReplace         CoreMembershipAction = "replace"
	CoreActionDeclareConflict CoreMembershipAction = "declare_conflict"
	CoreActionResolveConflict CoreMembershipAction = "resolve_conflict"
)

type CoreMembershipProposalPayload struct {
	Action                    CoreMembershipAction `json:"action"`
	AtomRevisionID            RevisionID           `json:"atom_revision_id,omitempty"`
	CurrentAtomRevisionID     RevisionID           `json:"current_atom_revision_id,omitempty"`
	ReplacementAtomRevisionID RevisionID           `json:"replacement_atom_revision_id,omitempty"`
	LeftAtomRevisionID        RevisionID           `json:"left_atom_revision_id,omitempty"`
	RightAtomRevisionID       RevisionID           `json:"right_atom_revision_id,omitempty"`
	ScopeIdentity             CoreScopeIdentity    `json:"scope_identity"`
	Reason                    string               `json:"reason,omitempty"`
}

func (p CoreMembershipProposalPayload) Operation() ProposalOperation {
	switch p.Action {
	case CoreActionDeprecate:
		return ProposalOpDeprecate
	case CoreActionReplace:
		return ProposalOpReplace
	default:
		return ProposalOpCreate
	}
}

func (p CoreMembershipProposalPayload) Validate() error {
	if err := p.ScopeIdentity.Validate(); err != nil {
		return err
	}
	switch p.Action {
	case CoreActionCreate:
		return p.AtomRevisionID.Validate()
	case CoreActionDeprecate:
		if !validTrimmedText(p.Reason, MaxProposalReviewText) {
			return NewError(ErrorInvalidInput, "core deprecate requires reason")
		}
		return p.AtomRevisionID.Validate()
	case CoreActionReplace:
		if p.CurrentAtomRevisionID == p.ReplacementAtomRevisionID || !validTrimmedText(p.Reason, MaxProposalReviewText) {
			return NewError(ErrorInvalidInput, "invalid core replace proposal")
		}
		if err := p.CurrentAtomRevisionID.Validate(); err != nil {
			return err
		}
		return p.ReplacementAtomRevisionID.Validate()
	case CoreActionDeclareConflict:
		if p.LeftAtomRevisionID >= p.RightAtomRevisionID || p.ScopeIdentity.Kind != ScopeGlobal {
			return NewError(ErrorInvalidInput, "declare_conflict requires global scope and left < right")
		}
		if err := p.LeftAtomRevisionID.Validate(); err != nil {
			return err
		}
		return p.RightAtomRevisionID.Validate()
	case CoreActionResolveConflict:
		if p.LeftAtomRevisionID == p.RightAtomRevisionID {
			return NewError(ErrorInvalidInput, "resolve_conflict requires distinct revisions")
		}
		if err := p.LeftAtomRevisionID.Validate(); err != nil {
			return err
		}
		return p.RightAtomRevisionID.Validate()
	default:
		return NewError(ErrorInvalidInput, "unknown core membership action")
	}
}

func (p CoreMembershipProposalPayload) CanonicalValue() canonical.Value {
	return canonical.Map(
		canonical.Entry("action", canonical.String(string(p.Action))),
		canonical.Entry("atom_revision_id", canonical.String(p.AtomRevisionID.String())),
		canonical.Entry("current_atom_revision_id", canonical.String(p.CurrentAtomRevisionID.String())),
		canonical.Entry("replacement_atom_revision_id", canonical.String(p.ReplacementAtomRevisionID.String())),
		canonical.Entry("left_atom_revision_id", canonical.String(p.LeftAtomRevisionID.String())),
		canonical.Entry("right_atom_revision_id", canonical.String(p.RightAtomRevisionID.String())),
		canonical.Entry("scope_identity", p.ScopeIdentity.AsScope().CanonicalValue()),
		canonical.Entry("reason", canonical.String(p.Reason)),
	)
}

type ProposalPayload struct {
	Kind           ProposalTargetKind
	Atom           *AtomProposalPayload
	Procedure      *ProcedureProposalPayload
	CoreMembership *CoreMembershipProposalPayload
}

func (p ProposalPayload) Equal(other ProposalPayload) bool {
	if p.Kind != other.Kind {
		return false
	}
	switch p.Kind {
	case ProposalTargetAtom:
		return p.Atom != nil && other.Atom != nil && p.Atom.Equal(*other.Atom)
	case ProposalTargetProcedure:
		return p.Procedure != nil && other.Procedure != nil && p.Procedure.Equal(*other.Procedure)
	case ProposalTargetCoreMembership:
		return p.CoreMembership != nil && other.CoreMembership != nil && *p.CoreMembership == *other.CoreMembership
	default:
		return false
	}
}

// Clone returns a deep copy of p so mutations never alias nested drafts or slices.
func (p ProposalPayload) Clone() ProposalPayload {
	out := ProposalPayload{Kind: p.Kind}
	switch p.Kind {
	case ProposalTargetAtom:
		if p.Atom != nil {
			cp := *p.Atom
			if p.Atom.Draft != nil {
				d := p.Atom.Draft.Clone()
				cp.Draft = &d
			}
			if p.Atom.MergedRevisionRefs != nil {
				cp.MergedRevisionRefs = cloneNonNilSlice(p.Atom.MergedRevisionRefs)
			}
			if p.Atom.Drafts != nil {
				cp.Drafts = make(codec.NonNilSlice[AtomDraft], len(p.Atom.Drafts))
				for i, d := range p.Atom.Drafts {
					cp.Drafts[i] = d.Clone()
				}
			}
			out.Atom = &cp
		}
	case ProposalTargetProcedure:
		if p.Procedure != nil {
			cp := *p.Procedure
			if p.Procedure.Draft != nil {
				d := p.Procedure.Draft.Clone()
				cp.Draft = &d
			}
			if p.Procedure.MergedRevisionRefs != nil {
				cp.MergedRevisionRefs = cloneNonNilSlice(p.Procedure.MergedRevisionRefs)
			}
			out.Procedure = &cp
		}
	case ProposalTargetCoreMembership:
		if p.CoreMembership != nil {
			cp := *p.CoreMembership
			out.CoreMembership = &cp
		}
	}
	return out
}

func (p ProposalPayload) Operation() ProposalOperation {
	switch p.Kind {
	case ProposalTargetAtom:
		if p.Atom != nil {
			return p.Atom.Operation
		}
	case ProposalTargetProcedure:
		if p.Procedure != nil {
			return p.Procedure.Operation
		}
	case ProposalTargetCoreMembership:
		if p.CoreMembership != nil {
			return p.CoreMembership.Operation()
		}
	}
	return ""
}

func (p ProposalPayload) Validate(targetKind ProposalTargetKind) error {
	if p.Kind != targetKind {
		return NewError(ErrorInvalidInput, "proposal payload kind does not match target_kind")
	}
	switch targetKind {
	case ProposalTargetAtom:
		if p.Atom == nil {
			return NewError(ErrorInvalidInput, "missing atom proposal payload")
		}
		return p.Atom.Validate()
	case ProposalTargetProcedure:
		if p.Procedure == nil {
			return NewError(ErrorInvalidInput, "missing procedure proposal payload")
		}
		return p.Procedure.Validate()
	case ProposalTargetCoreMembership:
		if p.CoreMembership == nil {
			return NewError(ErrorInvalidInput, "missing core membership proposal payload")
		}
		return p.CoreMembership.Validate()
	default:
		return NewError(ErrorInvalidInput, "unknown proposal target_kind")
	}
}

func (p ProposalPayload) CanonicalValue() canonical.Value {
	switch p.Kind {
	case ProposalTargetAtom:
		return canonical.Map(canonical.Entry("kind", canonical.String("atom")), canonical.Entry("value", p.Atom.CanonicalValue()))
	case ProposalTargetProcedure:
		return canonical.Map(canonical.Entry("kind", canonical.String("procedure")), canonical.Entry("value", p.Procedure.CanonicalValue()))
	case ProposalTargetCoreMembership:
		return canonical.Map(canonical.Entry("kind", canonical.String("core_membership")), canonical.Entry("value", p.CoreMembership.CanonicalValue()))
	default:
		return canonical.Null()
	}
}

func (p ProposalPayload) MarshalJSON() ([]byte, error) {
	switch p.Kind {
	case ProposalTargetAtom:
		if p.Atom == nil {
			return nil, NewError(ErrorInvalidInput, "missing atom proposal payload")
		}
		return codec.MarshalAdjacent("kind", "atom", "value", p.Atom, true)
	case ProposalTargetProcedure:
		if p.Procedure == nil {
			return nil, NewError(ErrorInvalidInput, "missing procedure proposal payload")
		}
		return codec.MarshalAdjacent("kind", "procedure", "value", p.Procedure, true)
	case ProposalTargetCoreMembership:
		if p.CoreMembership == nil {
			return nil, NewError(ErrorInvalidInput, "missing core membership proposal payload")
		}
		return codec.MarshalAdjacent("kind", "core_membership", "value", p.CoreMembership, true)
	default:
		return nil, NewError(ErrorInvalidInput, "unknown proposal payload kind")
	}
}

func (p *ProposalPayload) UnmarshalJSON(data []byte) error {
	tag, content, hasContent, err := codec.UnmarshalAdjacent(data, "kind", "value")
	if err != nil {
		return err
	}
	if !hasContent {
		return NewError(ErrorInvalidInput, "proposal payload requires value")
	}
	switch ProposalTargetKind(tag) {
	case ProposalTargetAtom:
		var v AtomProposalPayload
		if err := codec.UnmarshalStrict(content, &v); err != nil {
			return err
		}
		*p = ProposalPayload{Kind: ProposalTargetAtom, Atom: &v}
	case ProposalTargetProcedure:
		var v ProcedureProposalPayload
		if err := codec.UnmarshalStrict(content, &v); err != nil {
			return err
		}
		*p = ProposalPayload{Kind: ProposalTargetProcedure, Procedure: &v}
	case ProposalTargetCoreMembership:
		var v CoreMembershipProposalPayload
		if err := codec.UnmarshalStrict(content, &v); err != nil {
			return err
		}
		*p = ProposalPayload{Kind: ProposalTargetCoreMembership, CoreMembership: &v}
	default:
		return fmt.Errorf("%w: kind=%q", codec.ErrUnknownDiscriminator, tag)
	}
	return nil
}

// --- 5 Proposal Acceptance Authorities ---

type ProposalAcceptanceAuthorityKind string

const (
	AcceptanceAuthorityCurrentTaskExactMessage ProposalAcceptanceAuthorityKind = "current_task_exact_message"
	AcceptanceAuthorityWebAcceptance           ProposalAcceptanceAuthorityKind = "web_acceptance"
	AcceptanceAuthorityObjectiveEvidence       ProposalAcceptanceAuthorityKind = "objective_evidence"
	AcceptanceAuthorityCoreAutomatic           ProposalAcceptanceAuthorityKind = "core_automatic"
	AcceptanceAuthorityDeepDreamDescriptive    ProposalAcceptanceAuthorityKind = "deep_dream_descriptive"
)

type CoreAutomaticGateResults struct {
	ValidationFrontier            uint64 `json:"validation_frontier"`
	CurrentActiveAtom             bool   `json:"current_active_atom"`
	ExactGlobalAuthorization      bool   `json:"exact_global_authorization"`
	ApplicabilityValid            bool   `json:"applicability_valid"`
	ValidityCurrent               bool   `json:"validity_current"`
	ConflictFree                  bool   `json:"conflict_free"`
	NoEquivalentMember            bool   `json:"no_equivalent_member"`
	CurrentSupportValid           bool   `json:"current_support_valid"`
	ProtectedObservationsVerified uint16 `json:"protected_observations_verified"`
}

func (g CoreAutomaticGateResults) AllPassed() bool {
	return g.ValidationFrontier != 0 &&
		g.CurrentActiveAtom &&
		g.ExactGlobalAuthorization &&
		g.ApplicabilityValid &&
		g.ValidityCurrent &&
		g.ConflictFree &&
		g.NoEquivalentMember &&
		g.CurrentSupportValid &&
		g.ProtectedObservationsVerified >= 1 &&
		g.ProtectedObservationsVerified <= MetadataReadLimit
}

type WebAtomEdit struct {
	Text      string  `json:"text"`
	Subject   string  `json:"subject"`
	Predicate string  `json:"predicate"`
	Object    *string `json:"object"`
}

type WebProcedureEdit struct {
	Title   string                    `json:"title"`
	Summary string                    `json:"summary"`
	Stages  codec.NonNilSlice[string] `json:"stages"`
	Done    ProcedureDone             `json:"done"`
}

type WebAcceptanceIntent struct {
	ReviewedFrontier         uint64                    `json:"reviewed_frontier"`
	ReviewDigest             [32]byte                  `json:"review_digest"`
	AtomEdit                 *WebAtomEdit              `json:"atom_edit,omitempty"`
	ProcedureEdit            *WebProcedureEdit         `json:"procedure_edit,omitempty"`
	Reauthorization          *ObjectReauthorizationRef `json:"reauthorization,omitempty"`
	KeepCoreAtom             *RevisionID               `json:"keep_core_atom,omitempty"`
	DeprecatedAtomScope      *Scope                    `json:"deprecated_atom_scope,omitempty"`
	DeprecatedProcedureScope *Scope                    `json:"deprecated_procedure_scope,omitempty"`
}

// ProposalAcceptanceAuthority models the exact 5 acceptance authority variants.
type ProposalAcceptanceAuthority struct {
	Kind                     ProposalAcceptanceAuthorityKind `json:"kind"`
	UserSourceObservationRef SourceObservationID             `json:"user_source_observation_ref,omitempty"`
	AuthorizedScopeCeiling   *Scope                          `json:"authorized_scope_ceiling,omitempty"`
	Intent                   *WebAcceptanceIntent            `json:"intent,omitempty"`
	AtomAcceptanceRevisionID RevisionID                      `json:"atom_acceptance_revision_id,omitempty"`
	SupportValidationRevID   RevisionID                      `json:"support_validation_revision_id,omitempty"`
	ValidatorRevision        uint32                          `json:"validator_revision,omitempty"`
	Ceiling                  PromotionLevel                  `json:"ceiling,omitempty"`
	ValidatorJobID           JobID                           `json:"validator_job_id,omitempty"`
	GateResults              *CoreAutomaticGateResults       `json:"gate_results,omitempty"`
	JobID                    JobID                           `json:"job_id,omitempty"`
	CorroboratingRefs        codec.NonNilSlice[string]       `json:"corroborating_refs,omitempty"`
}

type AcceptedProposalTargetKind string

const (
	AcceptedTargetAtom           AcceptedProposalTargetKind = "atom"
	AcceptedTargetCoreMembership AcceptedProposalTargetKind = "core_membership"
	AcceptedTargetCoreConflict   AcceptedProposalTargetKind = "core_conflict"
	AcceptedTargetProcedure      AcceptedProposalTargetKind = "procedure"
)

type AcceptedProposalTarget struct {
	Kind                 AcceptedProposalTargetKind `json:"kind"`
	AtomID               AtomID                     `json:"atom_id,omitempty"`
	AtomRevisionID       RevisionID                 `json:"atom_revision_id,omitempty"`
	StructureHash        [32]byte                   `json:"structure_hash,omitempty"`
	CoreMembershipID     CoreMembershipID           `json:"core_membership_id,omitempty"`
	MembershipRevisionID RevisionID                 `json:"membership_revision_id,omitempty"`
	ProcedureID          ProcedureID                `json:"procedure_id,omitempty"`
	ProcedureRevisionID  RevisionID                 `json:"procedure_revision_id,omitempty"`
	AutoFullAudit        *ProcedureAutoFullAudit    `json:"auto_full_audit,omitempty"`
}

type ProposalAcceptance struct {
	ReviewerIdentity           string                      `json:"reviewer_identity"`
	AcceptanceEventRef         string                      `json:"acceptance_event_ref"`
	ReviewedProposalRevisionID RevisionID                  `json:"reviewed_proposal_revision_id"`
	ReviewedFingerprint        [32]byte                    `json:"reviewed_fingerprint"`
	AcceptedTarget             AcceptedProposalTarget      `json:"accepted_target"`
	AuthorityBasis             ProposalAcceptanceAuthority `json:"authority_basis"`
	AcceptedAtUS               int64                       `json:"accepted_at_us"`
}

func (a ProposalAcceptance) Validate() error {
	if !validIdentifier(a.ReviewerIdentity, MaxAtomShortTextBytes) ||
		!validIdentifier(a.AcceptanceEventRef, MaxAtomShortTextBytes) ||
		a.ReviewedProposalRevisionID.Validate() != nil ||
		a.AcceptedAtUS < 0 {
		return NewError(ErrorInvalidInput, "invalid proposal acceptance metadata")
	}
	return nil
}

type RevisionProposal struct {
	ProposalID               RevisionProposalID                   `json:"proposal_id"`
	ProposalRevisionID       RevisionID                           `json:"proposal_revision_id"`
	ParentProposalRevisionID *RevisionID                          `json:"parent_proposal_revision_id"`
	TargetKind               ProposalTargetKind                   `json:"target_kind"`
	TargetID                 *ProposalTargetID                    `json:"target_id"`
	BaseRevisionID           *RevisionID                          `json:"base_revision_id"`
	Operation                ProposalOperation                    `json:"operation"`
	Payload                  ProposalPayload                      `json:"payload"`
	EvidenceRefs             codec.NonNilSlice[string]            `json:"evidence_refs"`
	SourceCohortRefs         codec.NonNilSlice[string]            `json:"source_cohort_refs"`
	SourceCohortHash         [32]byte                             `json:"source_cohort_hash"`
	Fingerprint              [32]byte                             `json:"fingerprint"`
	Eligibility              ProposalEligibility                  `json:"eligibility"`
	Status                   ProposalStatus                       `json:"status"`
	WaitingOn                codec.NonNilSlice[ProposalWaitingOn] `json:"waiting_on"`
	ReviewReason             *string                              `json:"review_reason"`
	CreatedBy                ProposalCreatedBy                    `json:"created_by"`
	Acceptance               *ProposalAcceptance                  `json:"acceptance"`
	CreatedAtUS              int64                                `json:"created_at_us"`
	ReviewedAtUS             *int64                               `json:"reviewed_at_us"`
}

func (p RevisionProposal) RecomputeSourceCohortHash() ([32]byte, error) {
	return canonical.SHA256("revision_proposal_source_cohort_v1", 1, canonicalStringSeq(p.SourceCohortRefs))
}

// RecomputeFingerprint computes Go v2 pure structural ETC1 proposal fingerprint
// (replacing Rust toml::to_string payload serialization).
func (p RevisionProposal) RecomputeFingerprint() ([32]byte, error) {
	targetIDVal := canonical.Null()
	if p.TargetID != nil {
		targetIDVal = canonical.String(p.TargetID.String())
	}
	baseRevVal := canonical.Null()
	if p.BaseRevisionID != nil {
		baseRevVal = canonical.String(p.BaseRevisionID.String())
	}
	return canonical.SHA256("revision_proposal_fingerprint_v1", 1, canonical.Map(
		canonical.Entry("target_kind", canonical.String(string(p.TargetKind))),
		canonical.Entry("target_id", targetIDVal),
		canonical.Entry("base_revision_id", baseRevVal),
		canonical.Entry("operation", canonical.String(string(p.Operation))),
		canonical.Entry("payload", p.Payload.CanonicalValue()),
		canonical.Entry("source_cohort_hash", canonical.Bytes(p.SourceCohortHash[:])),
	))
}

// ProposalSuppressionKey is the comparable anti-reproposal suppression key
// for rejected proposals: (Fingerprint, SourceCohortHash, BaseRevisionID).
// An empty BaseRevisionID denotes no base revision ("none" in String()).
type ProposalSuppressionKey struct {
	Fingerprint      [32]byte   `json:"fingerprint"`
	SourceCohortHash [32]byte   `json:"source_cohort_hash"`
	BaseRevisionID   RevisionID `json:"base_revision_id,omitempty"`
}

// String returns the canonical "v2:<fp>:<ch>:<base|none>" encoding.
func (k ProposalSuppressionKey) String() string {
	base := "none"
	if k.BaseRevisionID != "" {
		base = k.BaseRevisionID.String()
	}
	return "v2:" + hex.EncodeToString(k.Fingerprint[:]) + ":" + hex.EncodeToString(k.SourceCohortHash[:]) + ":" + base
}

// SuppressionKey returns the comparable anti-reproposal suppression key for a
// sealed RevisionProposal. Call Seal() first if the proposal is not yet sealed.
func (p RevisionProposal) SuppressionKey() ProposalSuppressionKey {
	var base RevisionID
	if p.BaseRevisionID != nil {
		base = *p.BaseRevisionID
	}
	return ProposalSuppressionKey{
		Fingerprint:      p.Fingerprint,
		SourceCohortHash: p.SourceCohortHash,
		BaseRevisionID:   base,
	}
}

// Seal populates SourceCohortHash and Fingerprint deterministically.
func (p *RevisionProposal) Seal() error {
	ch, err := p.RecomputeSourceCohortHash()
	if err != nil {
		return err
	}
	p.SourceCohortHash = ch
	fp, err := p.RecomputeFingerprint()
	if err != nil {
		return err
	}
	p.Fingerprint = fp
	return nil
}

func (p RevisionProposal) Validate() error {
	if err := p.ProposalID.Validate(); err != nil {
		return err
	}
	if err := p.ProposalRevisionID.Validate(); err != nil {
		return err
	}
	if p.ParentProposalRevisionID != nil {
		if err := p.ParentProposalRevisionID.Validate(); err != nil {
			return err
		}
	}
	if !p.TargetKind.Valid() || p.CreatedAtUS < 0 {
		return NewError(ErrorInvalidInput, "invalid proposal header")
	}
	if p.TargetID != nil {
		if err := p.TargetID.Validate(); err != nil {
			return err
		}
		if p.TargetID.Kind != p.TargetKind {
			return NewError(ErrorInvalidInput, "proposal target_id kind mismatch")
		}
	}
	if p.BaseRevisionID != nil {
		if err := p.BaseRevisionID.Validate(); err != nil {
			return err
		}
	}
	if err := p.Payload.Validate(p.TargetKind); err != nil {
		return err
	}
	if p.Payload.Operation() != p.Operation {
		return NewError(ErrorInvalidInput, "proposal operation mismatch with payload")
	}
	if len(p.EvidenceRefs) == 0 || len(p.EvidenceRefs) > MaxProposalRefs || !strictlySortedStrings(p.EvidenceRefs) ||
		len(p.SourceCohortRefs) == 0 || len(p.SourceCohortRefs) > MaxProposalRefs || !strictlySortedStrings(p.SourceCohortRefs) {
		return NewError(ErrorInvalidInput, "invalid proposal evidence or source cohort refs")
	}
	if p.ParentProposalRevisionID == nil && p.Status != ProposalStatusPending {
		return NewError(ErrorInvalidInput, "initial proposal must start in pending status")
	}
	if p.Operation == ProposalOpCreate {
		if p.TargetID != nil || p.BaseRevisionID != nil {
			return NewError(ErrorInvalidInput, "create proposal must not carry target_id or base_revision_id")
		}
	} else {
		if p.TargetID == nil || p.BaseRevisionID == nil {
			return NewError(ErrorInvalidInput, "non-create proposal requires target_id and base_revision_id")
		}
	}
	if p.TargetKind == ProposalTargetProcedure && p.Payload.Procedure != nil {
		switch p.Payload.Procedure.Operation {
		case ProposalOpMerge:
			if p.Eligibility != EligibilityManualRequired || p.BaseRevisionID == nil ||
				!slices.Contains(p.Payload.Procedure.MergedRevisionRefs, *p.BaseRevisionID) {
				return NewError(ErrorInvalidInput, "procedure merge requires manual_required and base in merged_revision_refs")
			}
		case ProposalOpDeprecate:
			if p.Eligibility != EligibilityManualRequired {
				return NewError(ErrorInvalidInput, "procedure deprecate requires manual_required")
			}
		}
	}
	ch, err := p.RecomputeSourceCohortHash()
	if err != nil || ch != p.SourceCohortHash {
		return NewError(ErrorInvalidInput, "proposal source_cohort_hash mismatch")
	}
	fp, err := p.RecomputeFingerprint()
	if err != nil || fp != p.Fingerprint {
		return NewError(ErrorInvalidInput, "proposal fingerprint mismatch")
	}
	return p.validateStatus()
}

func (p RevisionProposal) validateStatus() error {
	if p.Status == ProposalStatusDeferred {
		if len(p.WaitingOn) == 0 || p.ReviewedAtUS == nil {
			return NewError(ErrorInvalidInput, "deferred proposal requires waiting_on and reviewed_at_us")
		}
	} else if len(p.WaitingOn) != 0 {
		return NewError(ErrorInvalidInput, "waiting_on allowed only for deferred proposals")
	}
	if p.Status.IsTerminal() != (p.ReviewedAtUS != nil) {
		return NewError(ErrorInvalidInput, "reviewed_at_us must be set iff proposal is terminal")
	}
	if (p.Status == ProposalStatusAccepted) != (p.Acceptance != nil) {
		return NewError(ErrorInvalidInput, "acceptance must be set iff proposal is accepted")
	}
	if p.Acceptance == nil {
		return nil
	}
	acc := p.Acceptance
	if err := acc.Validate(); err != nil {
		return err
	}
	if acc.ReviewedFingerprint != p.Fingerprint || acc.ReviewedProposalRevisionID == p.ProposalRevisionID {
		return NewError(ErrorInvalidInput, "proposal acceptance fingerprint or revision mismatch")
	}
	switch acc.AuthorityBasis.Kind {
	case AcceptanceAuthorityCurrentTaskExactMessage, AcceptanceAuthorityObjectiveEvidence:
		if err := acc.AuthorityBasis.UserSourceObservationRef.Validate(); err != nil {
			return err
		}
	case AcceptanceAuthorityWebAcceptance:
		if err := acc.AuthorityBasis.UserSourceObservationRef.Validate(); err != nil {
			return err
		}
		if acc.AuthorityBasis.AuthorizedScopeCeiling == nil || acc.AuthorityBasis.AuthorizedScopeCeiling.Validate() != nil || acc.AuthorityBasis.Intent == nil {
			return NewError(ErrorInvalidInput, "web_acceptance requires ceiling and intent")
		}
	case AcceptanceAuthorityCoreAutomatic:
		if err := acc.AuthorityBasis.UserSourceObservationRef.Validate(); err != nil {
			return err
		}
		gatesOK := (acc.AuthorityBasis.ValidatorRevision == 1 && acc.AuthorityBasis.GateResults == nil) ||
			(acc.AuthorityBasis.ValidatorRevision == CoreAutomaticGateRevision && acc.AuthorityBasis.GateResults != nil && acc.AuthorityBasis.GateResults.AllPassed())
		if !gatesOK || acc.AuthorityBasis.Ceiling != PromotionFullAuto || p.Eligibility != EligibilityAutoEligibleFull ||
			p.Payload.CoreMembership == nil || p.Payload.CoreMembership.Action != CoreActionCreate ||
			p.Payload.CoreMembership.ScopeIdentity.Kind != ScopeGlobal {
			return NewError(ErrorInvalidInput, "invalid core_automatic acceptance")
		}
	case AcceptanceAuthorityDeepDreamDescriptive:
		if err := acc.AuthorityBasis.JobID.Validate(); err != nil {
			return err
		}
		validDraft := p.TargetKind == ProposalTargetAtom && p.Operation == ProposalOpCreate &&
			p.Payload.Atom != nil && p.Payload.Atom.Draft != nil &&
			p.Payload.Atom.Draft.Kind.IsValidAgentInferredDescriptiveEpistemic(p.Payload.Atom.Draft.EpistemicStatus) &&
			(p.Payload.Atom.Draft.Scope.Kind == ScopeRepository || p.Payload.Atom.Draft.Scope.Kind == ScopeWorktree)
		validRefs := len(acc.AuthorityBasis.CorroboratingRefs) >= 2 &&
			len(acc.AuthorityBasis.CorroboratingRefs) <= MaxProposalRefs &&
			strictlySortedStrings(acc.AuthorityBasis.CorroboratingRefs)
		for _, ref := range acc.AuthorityBasis.CorroboratingRefs {
			_, errSD := ParseSemanticDigestID(ref)
			_, errObs := ParseSourceObservationID(ref)
			if errSD != nil && errObs != nil {
				validRefs = false
				break
			}
		}
		if p.CreatedBy == ProposalCreatedByUser ||
			p.Eligibility != EligibilityAutoEligible ||
			!validDraft || !validRefs ||
			acc.ReviewerIdentity != "deep_dream_v1:"+acc.AuthorityBasis.JobID.String() ||
			acc.AcceptanceEventRef != acc.AuthorityBasis.JobID.String() {
			return NewError(ErrorInvalidInput, "invalid deep_dream_descriptive acceptance")
		}
	default:
		return NewError(ErrorInvalidInput, "unknown proposal acceptance authority")
	}
	return nil
}

// ValidateSuccessor enforces proposal FSM transitions, User-created proposal immunity
// from deep_dream_* and dream_mechanical_*, and Deferred -> Pending resurrection rules.
func (p RevisionProposal) ValidateSuccessor(next RevisionProposal) error {
	if err := next.Validate(); err != nil {
		return err
	}
	// Hard User immunity: deep_dream_* and dream_mechanical_* MUST NEVER touch User proposals!
	if p.CreatedBy == ProposalCreatedByUser && next.ReviewReason != nil &&
		(strings.HasPrefix(*next.ReviewReason, "deep_dream_") ||
			strings.HasPrefix(*next.ReviewReason, MechanicalForgettingReasonPrefix)) {
		return NewError(ErrorConflict, "automated dream or mechanical forgetting cannot modify user-created proposals")
	}
	if p.ProposalID != next.ProposalID ||
		next.ParentProposalRevisionID == nil || *next.ParentProposalRevisionID != p.ProposalRevisionID ||
		p.TargetKind != next.TargetKind ||
		(p.TargetID == nil) != (next.TargetID == nil) ||
		(p.TargetID != nil && *p.TargetID != *next.TargetID) ||
		next.CreatedAtUS < p.CreatedAtUS {
		return NewError(ErrorConflict, "proposal lineage mismatch")
	}
	if p.Status == ProposalStatusAccepted || p.Status == ProposalStatusRejected || p.Status == ProposalStatusSuperseded {
		return NewError(ErrorConflict, "terminal proposal cannot advance")
	}

	// Asset reconcile in-place evolution (including Deferred -> Pending resurrection on new corroboration).
	if IsAssetReconcileReason(next.ReviewReason) &&
		((next.Status == p.Status && p.Status.IsOpen()) || (p.Status == ProposalStatusDeferred && next.Status == ProposalStatusPending)) {
		return p.validateAssetReconcileSuccessor(next)
	}

	// Mechanical forgetting expiry rejection (Agent proposals only).
	if p.isMechanicalExpiryReject(next) {
		return nil
	}

	if p.Status == ProposalStatusDeferred {
		baseChanged := (p.BaseRevisionID == nil) != (next.BaseRevisionID == nil) ||
			(p.BaseRevisionID != nil && *p.BaseRevisionID != *next.BaseRevisionID)
		conditionChanged := !slices.Equal(p.WaitingOn, next.WaitingOn) &&
			(baseChanged || p.SourceCohortHash != next.SourceCohortHash || isStrictSupersetStrings(next.EvidenceRefs, p.EvidenceRefs))
		if !conditionChanged ||
			(next.Status != ProposalStatusPending && next.Status != ProposalStatusValidating) ||
			len(next.WaitingOn) != 0 ||
			p.Operation != next.Operation ||
			!p.Payload.Equal(next.Payload) ||
			p.Eligibility != next.Eligibility ||
			p.CreatedBy != next.CreatedBy ||
			!containsAllStrings(next.EvidenceRefs, p.EvidenceRefs) {
			return NewError(ErrorConflict, "deferred proposal may only resurrect to pending/validating on new evidence with cleared waiting_on")
		}
		return nil
	}

	baseSame := (p.BaseRevisionID == nil) == (next.BaseRevisionID == nil) &&
		(p.BaseRevisionID == nil || *p.BaseRevisionID == *next.BaseRevisionID)
	if !baseSame || p.Operation != next.Operation || !p.Payload.Equal(next.Payload) ||
		!slices.Equal(p.SourceCohortRefs, next.SourceCohortRefs) ||
		p.SourceCohortHash != next.SourceCohortHash ||
		p.Fingerprint != next.Fingerprint ||
		p.CreatedBy != next.CreatedBy ||
		!containsAllStrings(next.EvidenceRefs, p.EvidenceRefs) {
		return NewError(ErrorConflict, "proposal successor mutated immutable fields")
	}
	isDeepDreamAccept := next.Status == ProposalStatusAccepted && next.Acceptance != nil &&
		next.Acceptance.AuthorityBasis.Kind == AcceptanceAuthorityDeepDreamDescriptive
	var validStatus bool
	switch p.Status {
	case ProposalStatusPending:
		validStatus = next.Status == ProposalStatusPending || next.Status == ProposalStatusValidating ||
			next.Status == ProposalStatusRejected || next.Status == ProposalStatusDeferred ||
			next.Status == ProposalStatusSuperseded || isDeepDreamAccept
	case ProposalStatusValidating:
		validStatus = next.Status == ProposalStatusValidating || next.Status == ProposalStatusAccepted ||
			next.Status == ProposalStatusRejected || next.Status == ProposalStatusDeferred ||
			next.Status == ProposalStatusSuperseded
	}
	eligibilityOK := !(p.Eligibility == EligibilityManualRequired &&
		next.Eligibility == EligibilityAutoEligible &&
		next.Status == ProposalStatusAccepted) || isDeepDreamAccept
	if !validStatus || !eligibilityOK ||
		(p.Status == next.Status && p.Eligibility == next.Eligibility && !isStrictSupersetStrings(next.EvidenceRefs, p.EvidenceRefs)) {
		return NewError(ErrorConflict, "invalid proposal status transition")
	}
	return nil
}

func (p RevisionProposal) isMechanicalExpiryReject(next RevisionProposal) bool {
	baseSame := (p.BaseRevisionID == nil) == (next.BaseRevisionID == nil) &&
		(p.BaseRevisionID == nil || *p.BaseRevisionID == *next.BaseRevisionID)
	return p.CreatedBy == ProposalCreatedByAgent &&
		next.CreatedBy == ProposalCreatedByAgent &&
		(p.Status == ProposalStatusPending || p.Status == ProposalStatusDeferred) &&
		next.Status == ProposalStatusRejected &&
		next.Acceptance == nil &&
		len(next.WaitingOn) == 0 &&
		next.ReviewReason != nil && IsMechanicalForgettingReason(*next.ReviewReason) &&
		baseSame && p.Operation == next.Operation && p.Payload.Equal(next.Payload) &&
		slices.Equal(p.SourceCohortRefs, next.SourceCohortRefs) &&
		p.SourceCohortHash == next.SourceCohortHash &&
		p.Fingerprint == next.Fingerprint &&
		p.Eligibility == next.Eligibility &&
		containsAllStrings(next.EvidenceRefs, p.EvidenceRefs)
}

func (p RevisionProposal) validateAssetReconcileSuccessor(next RevisionProposal) error {
	var compatible bool
	if p.Payload.Kind == ProposalTargetAtom && next.Payload.Kind == ProposalTargetAtom &&
		p.Payload.Atom != nil && next.Payload.Atom != nil &&
		p.Payload.Atom.Operation == next.Payload.Atom.Operation &&
		(p.Payload.Atom.Operation == ProposalOpCreate || p.Payload.Atom.Operation == ProposalOpReplace) &&
		p.Payload.Atom.Draft != nil && next.Payload.Atom.Draft != nil {
		before, after := p.Payload.Atom.Draft, next.Payload.Atom.Draft
		compatible = before.Scope == after.Scope &&
			!(next.ReviewReason != nil && *next.ReviewReason == "deep_dream_v1" && before.Kind.IsNormative() && !after.Kind.IsNormative())
	} else if p.Payload.Kind == ProposalTargetProcedure && next.Payload.Kind == ProposalTargetProcedure &&
		p.Payload.Procedure != nil && next.Payload.Procedure != nil &&
		p.Payload.Procedure.Operation == next.Payload.Procedure.Operation &&
		(p.Payload.Procedure.Operation == ProposalOpCreate || p.Payload.Procedure.Operation == ProposalOpReplace) &&
		p.Payload.Procedure.Draft != nil && next.Payload.Procedure.Draft != nil {
		before, after := p.Payload.Procedure.Draft, next.Payload.Procedure.Draft
		compatible = before.Scope == after.Scope && slices.Equal(before.SupportRevisionRefs, after.SupportRevisionRefs)
	}
	isDeferredRevival := p.Status == ProposalStatusDeferred && next.Status == ProposalStatusPending
	statusOK := (p.Status.IsOpen() && next.Status == p.Status) || (isDeferredRevival && len(next.WaitingOn) == 0)
	corroborated := isStrictSupersetStrings(next.EvidenceRefs, p.EvidenceRefs) || isStrictSupersetStrings(next.SourceCohortRefs, p.SourceCohortRefs)
	hasDelta := corroborated || (!isDeferredRevival && !p.Payload.Equal(next.Payload))
	baseSame := (p.BaseRevisionID == nil) == (next.BaseRevisionID == nil) &&
		(p.BaseRevisionID == nil || *p.BaseRevisionID == *next.BaseRevisionID)
	if !compatible || !hasDelta || !statusOK || !baseSame ||
		p.ProposalRevisionID == next.ProposalRevisionID ||
		p.Operation != next.Operation ||
		p.CreatedBy != ProposalCreatedByAgent || next.CreatedBy != ProposalCreatedByAgent ||
		!containsAllStrings(next.EvidenceRefs, p.EvidenceRefs) ||
		!containsAllStrings(next.SourceCohortRefs, p.SourceCohortRefs) ||
		next.Eligibility != EligibilityManualRequired {
		return NewError(ErrorConflict, "invalid asset reconcile successor")
	}
	return nil
}
