package model

import (
	"slices"
	"strings"

	"evertrace/internal/canonical"
	"evertrace/internal/codec"
)

const (
	MaxAtomValueTextBytes = 16 * 1024
	MaxAtomShortTextBytes = 1024
	MaxAtomRefs           = 256
	MaxAtomQualifiers     = 64
)

type AtomKind string

const (
	AtomKindFact       AtomKind = "fact"
	AtomKindConstraint AtomKind = "constraint"
	AtomKindDecision   AtomKind = "decision"
	AtomKindFailure    AtomKind = "failure"
	AtomKindOutcome    AtomKind = "outcome"
	AtomKindHypothesis AtomKind = "hypothesis"
	AtomKindResult     AtomKind = "result"
	AtomKindClaim      AtomKind = "claim"
	AtomKindCitation   AtomKind = "citation"
	AtomKindRationale  AtomKind = "rationale"
	AtomKindAnnotation AtomKind = "annotation"
)

func (k AtomKind) Valid() bool {
	return k.IsNormative() || k.IsDescriptive()
}

func (k AtomKind) IsNormative() bool {
	return k == AtomKindConstraint || k == AtomKindDecision
}

func (k AtomKind) IsDescriptive() bool {
	switch k {
	case AtomKindFact, AtomKindFailure, AtomKindOutcome, AtomKindHypothesis,
		AtomKindResult, AtomKindClaim, AtomKindCitation, AtomKindRationale, AtomKindAnnotation:
		return true
	default:
		return false
	}
}

func (k AtomKind) SupportsObjectiveEvidence() bool {
	switch k {
	case AtomKindFact, AtomKindFailure, AtomKindOutcome, AtomKindResult, AtomKindClaim, AtomKindCitation:
		return true
	default:
		return false
	}
}

func (k AtomKind) IsValidAgentInferredDescriptiveEpistemic(ep EpistemicStatus) bool {
	return k.IsDescriptive() && (ep == EpistemicUnverified || (k == AtomKindAnnotation && ep == EpistemicNotApplicable))
}

type EpistemicStatus string

const (
	EpistemicNotApplicable EpistemicStatus = "not_applicable"
	EpistemicUnverified    EpistemicStatus = "unverified"
	EpistemicSupported     EpistemicStatus = "supported"
	EpistemicDisputed      EpistemicStatus = "disputed"
	EpistemicRefuted       EpistemicStatus = "refuted"
)

func (e EpistemicStatus) Valid() bool {
	switch e {
	case EpistemicNotApplicable, EpistemicUnverified, EpistemicSupported, EpistemicDisputed, EpistemicRefuted:
		return true
	default:
		return false
	}
}

type AtomLifecycleStatus string

const (
	AtomLifecycleActive     AtomLifecycleStatus = "active"
	AtomLifecycleSuperseded AtomLifecycleStatus = "superseded"
	AtomLifecycleDeprecated AtomLifecycleStatus = "deprecated"
)

func (s AtomLifecycleStatus) Valid() bool {
	return s == AtomLifecycleActive || s == AtomLifecycleSuperseded || s == AtomLifecycleDeprecated
}

type AtomAuthority string

const (
	AuthorityUserExplicit      AtomAuthority = "user_explicit"
	AuthorityProjectPolicy     AtomAuthority = "project_policy"
	AuthorityObjectiveEvidence AtomAuthority = "objective_evidence"
	AuthorityAgentInferred     AtomAuthority = "agent_inferred"
	AuthorityImportedClaim     AtomAuthority = "imported_claim"
)

func (a AtomAuthority) Valid() bool {
	switch a {
	case AuthorityUserExplicit, AuthorityProjectPolicy, AuthorityObjectiveEvidence, AuthorityAgentInferred, AuthorityImportedClaim:
		return true
	default:
		return false
	}
}

type AtomProvenance string

const (
	ProvenanceObservedExec AtomProvenance = "observed_exec"
	ProvenanceObservedHost AtomProvenance = "observed_host"
	ProvenanceUserAsserted AtomProvenance = "user_asserted"
	ProvenanceAgentClaimed AtomProvenance = "agent_claimed"
	ProvenanceLlmDerived   AtomProvenance = "llm_derived"
)

func (p AtomProvenance) order() int {
	switch p {
	case ProvenanceObservedExec:
		return 0
	case ProvenanceObservedHost:
		return 1
	case ProvenanceUserAsserted:
		return 2
	case ProvenanceAgentClaimed:
		return 3
	case ProvenanceLlmDerived:
		return 4
	default:
		return -1
	}
}

func (p AtomProvenance) Valid() bool { return p.order() >= 0 }

type UserAuthorizationMode string

const (
	UserAuthStatement               UserAuthorizationMode = "user_statement"
	UserAuthCurrentTaskExactMessage UserAuthorizationMode = "current_task_exact_message"
	UserAuthWebAcceptance           UserAuthorizationMode = "web_acceptance"
)

type SemanticQualifier struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func (q SemanticQualifier) Compare(other SemanticQualifier) int {
	if c := strings.Compare(q.Name, other.Name); c != 0 {
		return c
	}
	return strings.Compare(q.Value, other.Value)
}

type AtomValue struct {
	Text                 string                               `json:"text"`
	Subject              string                               `json:"subject"`
	Predicate            string                               `json:"predicate"`
	Object               *string                              `json:"object"`
	Qualifiers           codec.NonNilSlice[SemanticQualifier] `json:"qualifiers"`
	CriticalRevisionRefs codec.NonNilSlice[RevisionID]        `json:"critical_revision_refs"`
}

func (v AtomValue) Equal(other AtomValue) bool {
	if v.Text != other.Text || v.Subject != other.Subject || v.Predicate != other.Predicate {
		return false
	}
	if (v.Object == nil) != (other.Object == nil) {
		return false
	}
	if v.Object != nil && *v.Object != *other.Object {
		return false
	}
	return slices.Equal(v.Qualifiers, other.Qualifiers) && slices.Equal(v.CriticalRevisionRefs, other.CriticalRevisionRefs)
}

// Clone returns a deep copy of v.
func (v AtomValue) Clone() AtomValue {
	out := v
	out.Object = clonePtr(v.Object)
	out.Qualifiers = cloneNonNilSlice(v.Qualifiers)
	out.CriticalRevisionRefs = cloneNonNilSlice(v.CriticalRevisionRefs)
	return out
}

func (v AtomValue) Validate() error {
	if len(v.Text) == 0 || len(v.Text) > MaxAtomValueTextBytes || strings.ContainsRune(v.Text, '\x00') {
		return NewError(ErrorInvalidInput, "invalid atom text")
	}
	if !validBoundedText(v.Subject, MaxAtomShortTextBytes) || !validBoundedText(v.Predicate, MaxAtomShortTextBytes) {
		return NewError(ErrorInvalidInput, "invalid atom subject or predicate")
	}
	if v.Object != nil && !validBoundedText(*v.Object, MaxAtomShortTextBytes) {
		return NewError(ErrorInvalidInput, "invalid atom object")
	}
	if len(v.Qualifiers) > MaxAtomQualifiers {
		return NewError(ErrorInvalidInput, "too many atom qualifiers")
	}
	for i, q := range v.Qualifiers {
		if !validBoundedText(q.Name, MaxAtomShortTextBytes) || !validBoundedText(q.Value, MaxAtomShortTextBytes) {
			return NewError(ErrorInvalidInput, "invalid atom qualifier")
		}
		if i > 0 && v.Qualifiers[i-1].Compare(q) >= 0 {
			return NewError(ErrorInvalidInput, "atom qualifiers must be strictly sorted unique")
		}
	}
	if len(v.CriticalRevisionRefs) > MaxAtomRefs || !strictlySortedStrings(v.CriticalRevisionRefs) {
		return NewError(ErrorInvalidInput, "invalid atom critical_revision_refs")
	}
	for _, ref := range v.CriticalRevisionRefs {
		if err := ref.Validate(); err != nil {
			return err
		}
	}
	return nil
}

func (v AtomValue) CanonicalValue() canonical.Value {
	objVal := canonical.Null()
	if v.Object != nil {
		objVal = canonical.String(*v.Object)
	}
	quals := make([]canonical.Value, len(v.Qualifiers))
	for i, q := range v.Qualifiers {
		quals[i] = canonical.Map(
			canonical.Entry("name", canonical.String(q.Name)),
			canonical.Entry("value", canonical.String(q.Value)),
		)
	}
	refs := make([]canonical.Value, len(v.CriticalRevisionRefs))
	for i, r := range v.CriticalRevisionRefs {
		refs[i] = canonical.String(r.String())
	}
	return canonical.Map(
		canonical.Entry("text", canonical.String(v.Text)),
		canonical.Entry("subject", canonical.String(v.Subject)),
		canonical.Entry("predicate", canonical.String(v.Predicate)),
		canonical.Entry("object", objVal),
		canonical.Entry("qualifiers", canonical.Seq(quals...)),
		canonical.Entry("critical_revision_refs", canonical.Seq(refs...)),
	)
}

// ExactHash computes ETC1("atom_value_v1", 1, ...) byte-for-byte identical to Rust.
func (v AtomValue) ExactHash() ([32]byte, error) {
	if err := v.Validate(); err != nil {
		return [32]byte{}, err
	}
	return canonical.SHA256("atom_value_v1", 1, v.CanonicalValue())
}

type ValidityInterval struct {
	ValidFromUS  int64  `json:"valid_from_us"`
	ValidUntilUS *int64 `json:"valid_until_us"`
}

func (vi ValidityInterval) Equal(other ValidityInterval) bool {
	if vi.ValidFromUS != other.ValidFromUS || (vi.ValidUntilUS == nil) != (other.ValidUntilUS == nil) {
		return false
	}
	return vi.ValidUntilUS == nil || *vi.ValidUntilUS == *other.ValidUntilUS
}

func (vi ValidityInterval) Validate() error {
	if vi.ValidFromUS < 0 {
		return NewError(ErrorInvalidInput, "valid_from_us must be non-negative")
	}
	if vi.ValidUntilUS != nil && *vi.ValidUntilUS <= vi.ValidFromUS {
		return NewError(ErrorInvalidInput, "valid_until_us must exceed valid_from_us")
	}
	return nil
}

func (vi ValidityInterval) Contains(atUS int64) bool {
	return atUS >= vi.ValidFromUS && (vi.ValidUntilUS == nil || atUS < *vi.ValidUntilUS)
}

func (vi ValidityInterval) IsWithin(ceiling ValidityInterval) bool {
	if vi.ValidFromUS < ceiling.ValidFromUS {
		return false
	}
	if ceiling.ValidUntilUS == nil {
		return true
	}
	return vi.ValidUntilUS != nil && *vi.ValidUntilUS <= *ceiling.ValidUntilUS
}

func (vi ValidityInterval) CanonicalValue() canonical.Value {
	until := canonical.Null()
	if vi.ValidUntilUS != nil {
		until = canonical.Int64(*vi.ValidUntilUS)
	}
	return canonical.Map(
		canonical.Entry("valid_from_us", canonical.Int64(vi.ValidFromUS)),
		canonical.Entry("valid_until_us", until),
	)
}

type UserAuthorizationProvenance struct {
	Mode                     UserAuthorizationMode `json:"mode"`
	UserSourceObservationRef SourceObservationID   `json:"user_source_observation_ref"`
	SourceMessageHash        [32]byte              `json:"source_message_hash"`
	ExactValueHash           [32]byte              `json:"exact_value_hash"`
	AuthorizedScopeCeiling   Scope                 `json:"authorized_scope_ceiling"`
	AcceptanceEventRef       *string               `json:"acceptance_event_ref"`
}

type PolicyAuthorityProvenance struct {
	PolicySourceKind        string   `json:"policy_source_kind"`
	PolicySourceRevisionRef string   `json:"policy_source_revision_ref"`
	PolicyContentHash       [32]byte `json:"policy_content_hash"`
	HostResolvedScope       Scope    `json:"host_resolved_scope"`
	AdapterManifestID       string   `json:"adapter_manifest_id"`
}

type FutureCueLifecycleExprs struct {
	SuppressExpr ConstraintExpr `json:"suppress_expr"`
	ResolveExpr  ConstraintExpr `json:"resolve_expr"`
}

func (f FutureCueLifecycleExprs) Equal(other FutureCueLifecycleExprs) bool {
	return f.SuppressExpr.Equal(other.SuppressExpr) && f.ResolveExpr.Equal(other.ResolveExpr)
}

// Clone returns a deep copy of f.
func (f FutureCueLifecycleExprs) Clone() FutureCueLifecycleExprs {
	return FutureCueLifecycleExprs{
		SuppressExpr: f.SuppressExpr.Clone(),
		ResolveExpr:  f.ResolveExpr.Clone(),
	}
}

func (f FutureCueLifecycleExprs) Validate() error {
	if err := f.SuppressExpr.Validate(); err != nil {
		return err
	}
	return f.ResolveExpr.Validate()
}

func (f FutureCueLifecycleExprs) CanonicalValue() canonical.Value {
	return canonical.Map(
		canonical.Entry("suppress_expr", f.SuppressExpr.CanonicalValue()),
		canonical.Entry("resolve_expr", f.ResolveExpr.CanonicalValue()),
	)
}

type AtomDraft struct {
	Kind                    AtomKind                               `json:"kind"`
	EpistemicStatus         EpistemicStatus                        `json:"epistemic_status"`
	Value                   AtomValue                              `json:"value"`
	Scope                   Scope                                  `json:"scope"`
	ApplicabilityExpr       ApplicabilityExpr                      `json:"applicability_expr"`
	FutureCueLifecycleExprs *FutureCueLifecycleExprs               `json:"future_cue_lifecycle_exprs,omitempty"`
	ValidityInterval        ValidityInterval                       `json:"validity_interval"`
	Provenance              codec.NonNilSlice[AtomProvenance]      `json:"provenance"`
	SourceObservationRefs   codec.NonNilSlice[SourceObservationID] `json:"source_observation_refs"`
	EvidenceRefs            codec.NonNilSlice[string]              `json:"evidence_refs"`
	SupersedesRevisionRefs  codec.NonNilSlice[RevisionID]          `json:"supersedes_revision_refs"`
	SupportsRevisionRefs    codec.NonNilSlice[RevisionID]          `json:"supports_revision_refs"`
	ContradictsRevisionRefs codec.NonNilSlice[RevisionID]          `json:"contradicts_revision_refs"`
}

func (d AtomDraft) Equal(other AtomDraft) bool {
	if d.Kind != other.Kind || d.EpistemicStatus != other.EpistemicStatus ||
		!d.Value.Equal(other.Value) || d.Scope != other.Scope ||
		!d.ApplicabilityExpr.Equal(other.ApplicabilityExpr) ||
		!d.ValidityInterval.Equal(other.ValidityInterval) {
		return false
	}
	if (d.FutureCueLifecycleExprs == nil) != (other.FutureCueLifecycleExprs == nil) {
		return false
	}
	if d.FutureCueLifecycleExprs != nil && !d.FutureCueLifecycleExprs.Equal(*other.FutureCueLifecycleExprs) {
		return false
	}
	return slices.Equal(d.Provenance, other.Provenance) &&
		slices.Equal(d.SourceObservationRefs, other.SourceObservationRefs) &&
		slices.Equal(d.EvidenceRefs, other.EvidenceRefs) &&
		slices.Equal(d.SupersedesRevisionRefs, other.SupersedesRevisionRefs) &&
		slices.Equal(d.SupportsRevisionRefs, other.SupportsRevisionRefs) &&
		slices.Equal(d.ContradictsRevisionRefs, other.ContradictsRevisionRefs)
}

// Clone returns a deep copy of d so mutations never alias pointers or slices.
func (d AtomDraft) Clone() AtomDraft {
	out := d
	out.Value = d.Value.Clone()
	out.ApplicabilityExpr = d.ApplicabilityExpr.Clone()
	if d.FutureCueLifecycleExprs != nil {
		fc := d.FutureCueLifecycleExprs.Clone()
		out.FutureCueLifecycleExprs = &fc
	}
	out.ValidityInterval.ValidUntilUS = clonePtr(d.ValidityInterval.ValidUntilUS)
	out.Provenance = cloneNonNilSlice(d.Provenance)
	out.SourceObservationRefs = cloneNonNilSlice(d.SourceObservationRefs)
	out.EvidenceRefs = cloneNonNilSlice(d.EvidenceRefs)
	out.SupersedesRevisionRefs = cloneNonNilSlice(d.SupersedesRevisionRefs)
	out.SupportsRevisionRefs = cloneNonNilSlice(d.SupportsRevisionRefs)
	out.ContradictsRevisionRefs = cloneNonNilSlice(d.ContradictsRevisionRefs)
	return out
}

func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneNonNilSlice[T any](in codec.NonNilSlice[T]) codec.NonNilSlice[T] {
	if len(in) == 0 {
		return codec.NonNilSlice[T]{}
	}
	return codec.NonNilSlice[T](slices.Clone(in))
}

func (d AtomDraft) ValidateUnprivileged() error {
	if !d.Kind.Valid() || !d.EpistemicStatus.Valid() {
		return NewError(ErrorInvalidInput, "invalid atom kind or epistemic status")
	}
	if err := d.Value.Validate(); err != nil {
		return err
	}
	if err := d.Scope.Validate(); err != nil {
		return err
	}
	if err := d.ApplicabilityExpr.Validate(); err != nil {
		return err
	}
	if d.FutureCueLifecycleExprs != nil {
		if !d.Kind.IsNormative() {
			return NewError(ErrorInvalidInput, "future_cue_lifecycle_exprs allowed only for normative atoms")
		}
		if err := d.FutureCueLifecycleExprs.Validate(); err != nil {
			return err
		}
	}
	if err := d.ValidityInterval.Validate(); err != nil {
		return err
	}
	if err := validateUnprivilegedAtomAxes(d.Kind, d.EpistemicStatus, d.Provenance, d.EvidenceRefs); err != nil {
		return err
	}
	return validateAtomReferences(
		d.Provenance, d.SourceObservationRefs, d.EvidenceRefs,
		d.SupersedesRevisionRefs, d.SupportsRevisionRefs, d.ContradictsRevisionRefs,
	)
}

// CanonicalValue encodes AtomDraft into pure structural ETC1 (Go v2, replacing Rust toml::to_string).
func (d AtomDraft) CanonicalValue() canonical.Value {
	lifecycleVal := canonical.Null()
	if d.FutureCueLifecycleExprs != nil {
		lifecycleVal = d.FutureCueLifecycleExprs.CanonicalValue()
	}
	return canonical.Map(
		canonical.Entry("kind", canonical.String(string(d.Kind))),
		canonical.Entry("epistemic_status", canonical.String(string(d.EpistemicStatus))),
		canonical.Entry("value", d.Value.CanonicalValue()),
		canonical.Entry("scope", d.Scope.CanonicalValue()),
		canonical.Entry("applicability_expr", d.ApplicabilityExpr.CanonicalValue()),
		canonical.Entry("future_cue_lifecycle_exprs", lifecycleVal),
		canonical.Entry("validity_interval", d.ValidityInterval.CanonicalValue()),
		canonical.Entry("provenance", canonicalStringSeq(d.Provenance)),
		canonical.Entry("source_observation_refs", canonicalStringSeq(d.SourceObservationRefs)),
		canonical.Entry("evidence_refs", canonicalStringSeq(d.EvidenceRefs)),
		canonical.Entry("supersedes_revision_refs", canonicalStringSeq(d.SupersedesRevisionRefs)),
		canonical.Entry("supports_revision_refs", canonicalStringSeq(d.SupportsRevisionRefs)),
		canonical.Entry("contradicts_revision_refs", canonicalStringSeq(d.ContradictsRevisionRefs)),
	)
}

func (d AtomDraft) SemanticDigest() ([32]byte, error) {
	if err := d.ValidateUnprivileged(); err != nil {
		return [32]byte{}, err
	}
	return canonical.SHA256("atom_draft_v1", 1, d.CanonicalValue())
}

// Atom is an immutable revision of a semantic memory unit.
type Atom struct {
	AtomID                      AtomID                                 `json:"atom_id"`
	RevisionID                  RevisionID                             `json:"revision_id"`
	ParentRevisionID            *RevisionID                            `json:"parent_revision_id"`
	Kind                        AtomKind                               `json:"kind"`
	EpistemicStatus             EpistemicStatus                        `json:"epistemic_status"`
	LifecycleStatus             AtomLifecycleStatus                    `json:"lifecycle_status"`
	Authority                   AtomAuthority                          `json:"authority"`
	Value                       AtomValue                              `json:"value"`
	Scope                       Scope                                  `json:"scope"`
	ConditionIRVersion          uint32                                 `json:"condition_ir_version"`
	ApplicabilityExpr           ApplicabilityExpr                      `json:"applicability_expr"`
	FutureCueLifecycleExprs     *FutureCueLifecycleExprs               `json:"future_cue_lifecycle_exprs,omitempty"`
	ValidityInterval            ValidityInterval                       `json:"validity_interval"`
	Provenance                  codec.NonNilSlice[AtomProvenance]      `json:"provenance"`
	UserAuthorizationProvenance *UserAuthorizationProvenance           `json:"user_authorization_provenance"`
	PolicyAuthorityProvenance   *PolicyAuthorityProvenance             `json:"policy_authority_provenance"`
	SourceObservationRefs       codec.NonNilSlice[SourceObservationID] `json:"source_observation_refs"`
	EvidenceRefs                codec.NonNilSlice[string]              `json:"evidence_refs"`
	SupersedesRevisionRefs      codec.NonNilSlice[RevisionID]          `json:"supersedes_revision_refs"`
	SupportsRevisionRefs        codec.NonNilSlice[RevisionID]          `json:"supports_revision_refs"`
	ContradictsRevisionRefs     codec.NonNilSlice[RevisionID]          `json:"contradicts_revision_refs"`
	AcceptedProposalID          *RevisionProposalID                    `json:"accepted_proposal_id"`
	AcceptedProposalRevisionID  *RevisionID                            `json:"accepted_proposal_revision_id"`
	CreatedAtUS                 int64                                  `json:"created_at_us"`
}

// NormativeKey identifies competing normative atoms WITHOUT natural-language text.
type NormativeKey struct {
	Kind                 AtomKind
	Subject              string
	Predicate            string
	Object               *string
	Qualifiers           []SemanticQualifier
	CriticalRevisionRefs []RevisionID
}

func NormativeKeyFromAtom(a Atom) NormativeKey {
	var obj *string
	if a.Value.Object != nil {
		v := *a.Value.Object
		obj = &v
	}
	return NormativeKey{
		Kind:                 a.Kind,
		Subject:              a.Value.Subject,
		Predicate:            a.Value.Predicate,
		Object:               obj,
		Qualifiers:           slices.Clone(a.Value.Qualifiers),
		CriticalRevisionRefs: slices.Clone(a.Value.CriticalRevisionRefs),
	}
}

func (k NormativeKey) Equal(other NormativeKey) bool {
	if k.Kind != other.Kind || k.Subject != other.Subject || k.Predicate != other.Predicate {
		return false
	}
	if (k.Object == nil) != (other.Object == nil) {
		return false
	}
	if k.Object != nil && *k.Object != *other.Object {
		return false
	}
	return slices.Equal(k.Qualifiers, other.Qualifiers) && slices.Equal(k.CriticalRevisionRefs, other.CriticalRevisionRefs)
}

// NormativeRank returns (scope.Specificity(), authorityRank) for conflict resolution.
func (a Atom) NormativeRank() (uint8, uint8) {
	var authRank uint8
	switch a.Authority {
	case AuthorityUserExplicit:
		authRank = 2
	case AuthorityProjectPolicy:
		authRank = 1
	}
	return a.Scope.Specificity(), authRank
}

func (a Atom) Draft() AtomDraft {
	return AtomDraft{
		Kind:                    a.Kind,
		EpistemicStatus:         a.EpistemicStatus,
		Value:                   a.Value,
		Scope:                   a.Scope,
		ApplicabilityExpr:       a.ApplicabilityExpr,
		FutureCueLifecycleExprs: a.FutureCueLifecycleExprs,
		ValidityInterval:        a.ValidityInterval,
		Provenance:              a.Provenance,
		SourceObservationRefs:   a.SourceObservationRefs,
		EvidenceRefs:            a.EvidenceRefs,
		SupersedesRevisionRefs:  a.SupersedesRevisionRefs,
		SupportsRevisionRefs:    a.SupportsRevisionRefs,
		ContradictsRevisionRefs: a.ContradictsRevisionRefs,
	}
}

func (a Atom) Validate() error {
	if err := a.AtomID.Validate(); err != nil {
		return err
	}
	if err := a.RevisionID.Validate(); err != nil {
		return err
	}
	if a.ParentRevisionID != nil {
		if err := a.ParentRevisionID.Validate(); err != nil {
			return err
		}
	}
	if !a.Kind.Valid() || !a.EpistemicStatus.Valid() || !a.LifecycleStatus.Valid() || !a.Authority.Valid() {
		return NewError(ErrorInvalidInput, "invalid atom enum field")
	}
	if err := a.Value.Validate(); err != nil {
		return err
	}
	if err := a.Scope.Validate(); err != nil {
		return err
	}
	if err := a.ApplicabilityExpr.Validate(); err != nil {
		return err
	}
	if a.FutureCueLifecycleExprs != nil {
		if !a.Kind.IsNormative() {
			return NewError(ErrorInvalidInput, "future_cue_lifecycle_exprs requires normative atom")
		}
		if err := a.FutureCueLifecycleExprs.Validate(); err != nil {
			return err
		}
	}
	if err := a.ValidityInterval.Validate(); err != nil {
		return err
	}
	if err := validateAtomReferences(
		a.Provenance, a.SourceObservationRefs, a.EvidenceRefs,
		a.SupersedesRevisionRefs, a.SupportsRevisionRefs, a.ContradictsRevisionRefs,
	); err != nil {
		return err
	}
	if a.ConditionIRVersion != 1 || a.CreatedAtUS < 0 {
		return NewError(ErrorInvalidInput, "invalid atom condition_ir_version or created_at_us")
	}
	if len(a.SourceObservationRefs) == 0 && len(a.EvidenceRefs) == 0 {
		return NewError(ErrorInvalidInput, "atom requires source_observation_refs or evidence_refs")
	}
	if slices.Contains(a.SupersedesRevisionRefs, a.RevisionID) ||
		slices.Contains(a.SupportsRevisionRefs, a.RevisionID) ||
		slices.Contains(a.ContradictsRevisionRefs, a.RevisionID) {
		return NewError(ErrorInvalidInput, "atom cannot reference its own revision")
	}
	if (a.AcceptedProposalID != nil) != (a.AcceptedProposalRevisionID != nil) {
		return NewError(ErrorInvalidInput, "accepted_proposal_id and accepted_proposal_revision_id must be paired")
	}
	if a.AcceptedProposalID != nil {
		if err := a.AcceptedProposalID.Validate(); err != nil {
			return err
		}
		if err := a.AcceptedProposalRevisionID.Validate(); err != nil {
			return err
		}
	}
	if err := validateUnprivilegedAtomAxes(a.Kind, a.EpistemicStatus, a.Provenance, a.EvidenceRefs); err != nil {
		return err
	}
	if a.EpistemicStatus == EpistemicSupported && (a.Authority == AuthorityAgentInferred || a.Authority == AuthorityImportedClaim) {
		return NewError(ErrorInvalidInput, "agent_inferred and imported_claim atoms cannot be supported")
	}
	return a.validateAuthority()
}

func (a Atom) validateAuthority() error {
	var zeroHash [32]byte
	switch a.Authority {
	case AuthorityUserExplicit:
		user := a.UserAuthorizationProvenance
		if user == nil || a.PolicyAuthorityProvenance != nil {
			return NewError(ErrorInvalidInput, "user_explicit requires user_authorization_provenance only")
		}
		if err := user.UserSourceObservationRef.Validate(); err != nil {
			return err
		}
		if err := user.AuthorizedScopeCeiling.Validate(); err != nil {
			return err
		}
		valHash, err := a.Value.ExactHash()
		if err != nil {
			return err
		}
		if !slices.Contains(a.SourceObservationRefs, user.UserSourceObservationRef) ||
			user.ExactValueHash != valHash ||
			!user.AuthorizedScopeCeiling.Contains(a.Scope) ||
			user.SourceMessageHash == zeroHash ||
			user.ExactValueHash == zeroHash {
			return NewError(ErrorInvalidInput, "user authorization provenance mismatch")
		}
		switch user.Mode {
		case UserAuthStatement:
			if !a.Kind.IsDescriptive() || a.EpistemicStatus != EpistemicUnverified || user.AcceptanceEventRef != nil {
				return NewError(ErrorInvalidInput, "invalid user_statement atom")
			}
		case UserAuthCurrentTaskExactMessage:
			if !a.Kind.IsNormative() ||
				a.Scope.Kind != ScopeTask ||
				user.AuthorizedScopeCeiling != a.Scope ||
				a.ApplicabilityExpr.Kind != ApplicabilityKindAlways ||
				a.ValidityInterval.ValidUntilUS == nil ||
				user.AcceptanceEventRef != nil {
				return NewError(ErrorInvalidInput, "invalid current_task_exact_message atom")
			}
		case UserAuthWebAcceptance:
			if user.AuthorizedScopeCeiling != a.Scope ||
				(!a.Scope.IsLocal() && len(a.SupportsRevisionRefs) == 0) ||
				user.AcceptanceEventRef == nil || !validIdentifier(*user.AcceptanceEventRef, MaxAtomShortTextBytes) ||
				a.AcceptedProposalRevisionID == nil {
				return NewError(ErrorInvalidInput, "invalid web_acceptance atom")
			}
		default:
			return NewError(ErrorInvalidInput, "unknown user authorization mode")
		}
	case AuthorityProjectPolicy:
		pol := a.PolicyAuthorityProvenance
		if pol == nil || a.UserAuthorizationProvenance != nil {
			return NewError(ErrorInvalidInput, "project_policy requires policy_authority_provenance only")
		}
		if !a.Kind.IsNormative() ||
			(a.Scope.Kind != ScopeWorktree && a.Scope.Kind != ScopeRepository) ||
			(pol.HostResolvedScope.Kind != ScopeWorktree && pol.HostResolvedScope.Kind != ScopeRepository) ||
			pol.HostResolvedScope.Validate() != nil ||
			!pol.HostResolvedScope.Contains(a.Scope) ||
			!validIdentifier(pol.PolicySourceKind, MaxAtomShortTextBytes) ||
			!validIdentifier(pol.PolicySourceRevisionRef, MaxAtomShortTextBytes) ||
			!validIdentifier(pol.AdapterManifestID, MaxAtomShortTextBytes) ||
			pol.PolicyContentHash == zeroHash {
			return NewError(ErrorInvalidInput, "invalid project_policy atom")
		}
	case AuthorityObjectiveEvidence:
		if a.UserAuthorizationProvenance != nil || a.PolicyAuthorityProvenance != nil ||
			!a.Kind.SupportsObjectiveEvidence() ||
			a.EpistemicStatus != EpistemicSupported ||
			len(a.EvidenceRefs) == 0 ||
			!hasObservedProvenance(a.Provenance) {
			return NewError(ErrorInvalidInput, "invalid objective_evidence atom")
		}
	case AuthorityAgentInferred, AuthorityImportedClaim:
		if a.UserAuthorizationProvenance != nil || a.PolicyAuthorityProvenance != nil {
			return NewError(ErrorInvalidInput, "unprivileged atom must not carry authorization provenance")
		}
	}

	// Global + Always is strictly restricted to UserExplicit(WebAcceptance, Global).
	if a.Scope.Kind == ScopeGlobal && a.ApplicabilityExpr.Kind == ApplicabilityKindAlways {
		if a.UserAuthorizationProvenance == nil ||
			a.UserAuthorizationProvenance.Mode != UserAuthWebAcceptance ||
			a.UserAuthorizationProvenance.AuthorizedScopeCeiling.Kind != ScopeGlobal {
			return NewError(ErrorInvalidInput, "global always atom requires web_acceptance with global ceiling")
		}
	}
	return nil
}

func (a Atom) ValidateSuccessor(next Atom) error {
	if err := next.Validate(); err != nil {
		return err
	}
	authoritySame := a.Authority == next.Authority
	acceptedAuthorityChange := next.AcceptedProposalRevisionID != nil &&
		(next.Authority == AuthorityObjectiveEvidence ||
			(next.Authority == AuthorityUserExplicit && next.UserAuthorizationProvenance != nil &&
				(next.UserAuthorizationProvenance.Mode == UserAuthCurrentTaskExactMessage ||
					next.UserAuthorizationProvenance.Mode == UserAuthWebAcceptance)))

	supportReplacedGlobal := a.Scope.Kind == ScopeGlobal && next.Scope.Kind == ScopeGlobal &&
		next.LifecycleStatus == AtomLifecycleActive && len(next.SupportsRevisionRefs) > 0 &&
		next.AcceptedProposalID != nil && next.UserAuthorizationProvenance != nil &&
		next.UserAuthorizationProvenance.Mode == UserAuthWebAcceptance &&
		next.UserAuthorizationProvenance.AuthorizedScopeCeiling.Kind == ScopeGlobal

	if a.AtomID != next.AtomID ||
		next.ParentRevisionID == nil || *next.ParentRevisionID != a.RevisionID ||
		a.LifecycleStatus != AtomLifecycleActive ||
		next.CreatedAtUS < a.CreatedAtUS ||
		!a.Scope.Contains(next.Scope) ||
		!next.ValidityInterval.IsWithin(a.ValidityInterval) ||
		(!authoritySame && !acceptedAuthorityChange) ||
		!containsAllStrings(next.SourceObservationRefs, a.SourceObservationRefs) ||
		!containsAllStrings(next.EvidenceRefs, a.EvidenceRefs) ||
		(!containsAllStrings(next.SupportsRevisionRefs, a.SupportsRevisionRefs) && !supportReplacedGlobal) ||
		!containsAllStrings(next.ContradictsRevisionRefs, a.ContradictsRevisionRefs) ||
		!a.hasSemanticChange(next) {
		return NewError(ErrorConflict, "invalid atom successor")
	}
	return nil
}

func (a Atom) hasSemanticChange(next Atom) bool {
	return a.Kind != next.Kind ||
		a.EpistemicStatus != next.EpistemicStatus ||
		a.LifecycleStatus != next.LifecycleStatus ||
		a.Authority != next.Authority ||
		!a.Value.Equal(next.Value) ||
		a.Scope != next.Scope ||
		!a.ApplicabilityExpr.Equal(next.ApplicabilityExpr) ||
		!a.ValidityInterval.Equal(next.ValidityInterval) ||
		!slices.Equal(a.Provenance, next.Provenance) ||
		!slices.Equal(a.SourceObservationRefs, next.SourceObservationRefs) ||
		!slices.Equal(a.EvidenceRefs, next.EvidenceRefs) ||
		!slices.Equal(a.SupersedesRevisionRefs, next.SupersedesRevisionRefs) ||
		!slices.Equal(a.SupportsRevisionRefs, next.SupportsRevisionRefs) ||
		!slices.Equal(a.ContradictsRevisionRefs, next.ContradictsRevisionRefs)
}

func hasObservedProvenance(provs []AtomProvenance) bool {
	for _, p := range provs {
		if p == ProvenanceObservedExec || p == ProvenanceObservedHost {
			return true
		}
	}
	return false
}

func validateUnprivilegedAtomAxes(kind AtomKind, ep EpistemicStatus, prov []AtomProvenance, evidenceRefs []string) error {
	if kind.IsNormative() && ep != EpistemicNotApplicable {
		return NewError(ErrorInvalidInput, "normative atom requires epistemic_status=not_applicable")
	}
	if !kind.IsNormative() && kind != AtomKindAnnotation && ep == EpistemicNotApplicable {
		return NewError(ErrorInvalidInput, "descriptive non-annotation atom cannot have epistemic_status=not_applicable")
	}
	if ep == EpistemicSupported && (!kind.IsDescriptive() || len(evidenceRefs) == 0 || !hasObservedProvenance(prov)) {
		return NewError(ErrorInvalidInput, "supported atom requires descriptive kind, non-empty evidence_refs, and observed provenance")
	}
	return nil
}

func validateAtomReferences(
	prov []AtomProvenance,
	obsRefs []SourceObservationID,
	evidenceRefs []string,
	supersedes, supports, contradicts []RevisionID,
) error {
	if len(prov) == 0 || len(prov) > MaxAtomRefs {
		return NewError(ErrorInvalidInput, "invalid atom provenance")
	}
	for i, p := range prov {
		if !p.Valid() || (i > 0 && prov[i-1].order() >= p.order()) {
			return NewError(ErrorInvalidInput, "atom provenance must be strictly sorted unique")
		}
	}
	if len(obsRefs) > MaxAtomRefs || !strictlySortedStrings(obsRefs) {
		return NewError(ErrorInvalidInput, "invalid source_observation_refs")
	}
	for _, id := range obsRefs {
		if err := id.Validate(); err != nil {
			return err
		}
	}
	if len(evidenceRefs) > MaxAtomRefs || !strictlySortedStrings(evidenceRefs) {
		return NewError(ErrorInvalidInput, "invalid evidence_refs")
	}
	for _, ref := range evidenceRefs {
		if !validIdentifier(ref, MaxAtomShortTextBytes) {
			return NewError(ErrorInvalidInput, "invalid evidence_ref identifier")
		}
	}
	for _, revList := range [][]RevisionID{supersedes, supports, contradicts} {
		if len(revList) > MaxAtomRefs || !strictlySortedStrings(revList) {
			return NewError(ErrorInvalidInput, "revision ref list must be strictly sorted unique and bounded")
		}
		for _, r := range revList {
			if err := r.Validate(); err != nil {
				return err
			}
		}
	}
	return nil
}

func canonicalStringSeq[T ~string](vals []T) canonical.Value {
	items := make([]canonical.Value, len(vals))
	for i, v := range vals {
		items[i] = canonical.String(string(v))
	}
	return canonical.Seq(items...)
}
