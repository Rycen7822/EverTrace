package governance

import (
	"slices"

	"evertrace/internal/canonical"
	"evertrace/internal/model"
)

// PolicyBinding represents a host-verified project policy binding that authorizes
// ProjectPolicy normative atoms at resolution time.
type PolicyBinding struct {
	PolicySourceKind        string
	PolicySourceRevisionRef string
	PolicyContentHash       [32]byte
	HostResolvedScope       model.Scope
	AdapterManifestID       string
	PolicyObservationRef    model.SourceObservationID
	PolicyReceiptRef        model.SourceReceiptID
	PolicyEvidenceRefs      []string
}

// Provenance builds the corresponding PolicyAuthorityProvenance if HostResolvedScope
// is a Repository or Worktree scope.
func (b PolicyBinding) Provenance() (*model.PolicyAuthorityProvenance, bool) {
	if b.HostResolvedScope.Kind != model.ScopeRepository && b.HostResolvedScope.Kind != model.ScopeWorktree {
		return nil, false
	}
	if err := b.HostResolvedScope.Validate(); err != nil {
		return nil, false
	}
	return &model.PolicyAuthorityProvenance{
		PolicySourceKind:        b.PolicySourceKind,
		PolicySourceRevisionRef: b.PolicySourceRevisionRef,
		PolicyContentHash:       b.PolicyContentHash,
		HostResolvedScope:       b.HostResolvedScope,
		AdapterManifestID:       b.AdapterManifestID,
	}, true
}

// SupportsAtom reports whether this active host policy binding currently proves
// the atom's ProjectPolicy authority and evidence references.
func (b PolicyBinding) SupportsAtom(atom model.Atom) bool {
	prov, ok := b.Provenance()
	if !ok || atom.PolicyAuthorityProvenance == nil {
		return false
	}
	if *atom.PolicyAuthorityProvenance != *prov {
		return false
	}
	if !slices.Contains(atom.SourceObservationRefs, b.PolicyObservationRef) {
		return false
	}
	for _, ref := range b.PolicyEvidenceRefs {
		if !slices.Contains(atom.EvidenceRefs, ref) {
			return false
		}
	}
	return true
}

// ResolverContext provides the scope, wall clock, Kleene constraint state, and
// support sets used by ResolveNormative and ResolveDescriptive.
type ResolverContext struct {
	TaskID                     *model.TaskID
	RepositoryID               *model.RepositoryID
	WorktreeID                 *model.WorktreeID
	NowUS                      int64
	CurrentFields              model.ConstraintState
	PreviousFields             *model.ConstraintState
	CurrentPolicyBindings      []PolicyBinding
	GloballySupportedRevisions map[model.RevisionID]struct{}
	UnavailableCoreRevisions   map[model.RevisionID]struct{}
}

// NormativeResolutionState classifies an evaluated normative atom revision.
type NormativeResolutionState string

const (
	NormativeActive               NormativeResolutionState = "active"
	NormativeShadowed             NormativeResolutionState = "shadowed"
	NormativeInapplicable         NormativeResolutionState = "inapplicable"
	NormativeApplicabilityUnknown NormativeResolutionState = "applicability_unknown"
	NormativeSupportUnavailable   NormativeResolutionState = "support_unavailable"
)

// NormativeResolution pairs an atom revision ID with its resolved normative state.
type NormativeResolution struct {
	RevisionID model.RevisionID         `json:"revision_id"`
	State      NormativeResolutionState `json:"state"`
}

// DescriptiveResolutionState classifies an evaluated descriptive atom revision.
type DescriptiveResolutionState string

const (
	DescriptiveSupported       DescriptiveResolutionState = "supported"
	DescriptiveDisputed        DescriptiveResolutionState = "disputed"
	DescriptiveRefuted         DescriptiveResolutionState = "refuted"
	DescriptiveUnderdetermined DescriptiveResolutionState = "underdetermined"
)

// DescriptiveResolution pairs an atom revision ID with its resolved descriptive state.
type DescriptiveResolution struct {
	RevisionID model.RevisionID           `json:"revision_id"`
	State      DescriptiveResolutionState `json:"state"`
}

// ScopeApplies reports whether an atom scope applies to the given ResolverContext.
func ScopeApplies(scope model.Scope, rctx ResolverContext) bool {
	switch scope.Kind {
	case model.ScopeTask:
		return rctx.TaskID != nil && *rctx.TaskID == scope.TaskID
	case model.ScopeWorktree:
		return rctx.RepositoryID != nil && *rctx.RepositoryID == scope.RepositoryID &&
			rctx.WorktreeID != nil && *rctx.WorktreeID == scope.WorktreeID
	case model.ScopeRepository:
		return rctx.RepositoryID != nil && *rctx.RepositoryID == scope.RepositoryID
	case model.ScopeGlobal:
		return true
	default:
		return false
	}
}

// ResolveNormative resolves normative (Constraint/Decision) atoms deterministically:
//   - Only UserExplicit (excluding UserStatement) and currently bound ProjectPolicy
//     atoms may become Active.
//   - Explicit supersedes_revision_refs shadow targeted revisions.
//   - Remaining active atoms grouped by NormativeKey shadow strictly lower
//     NormativeRank() = (scope.Specificity(), authorityRank).
//   - Results preserve input slice order.
func ResolveNormative(atoms []model.Atom, rctx ResolverContext) []NormativeResolution {
	states := make(map[model.RevisionID]NormativeResolutionState, len(atoms))
	eligible := make([]model.Atom, 0, len(atoms))
	for _, atom := range atoms {
		st := revNormativePrecondition(atom, rctx)
		if st == NormativeActive {
			eligible = append(eligible, atom)
		}
		states[atom.RevisionID] = st
	}

	explicitlyShadowed := make(map[model.RevisionID]struct{})
	for _, atom := range eligible {
		for _, sup := range atom.SupersedesRevisionRefs {
			explicitlyShadowed[sup] = struct{}{}
		}
	}

	remaining := eligible[:0]
	for _, atom := range eligible {
		if _, shadowed := explicitlyShadowed[atom.RevisionID]; shadowed {
			if states[atom.RevisionID] == NormativeActive {
				states[atom.RevisionID] = NormativeShadowed
			}
			continue
		}
		remaining = append(remaining, atom)
	}
	for rev := range explicitlyShadowed {
		if states[rev] == NormativeActive {
			states[rev] = NormativeShadowed
		}
	}

	groups := make(map[string][]model.Atom)
	groupOrder := make([]string, 0, len(remaining))
	for _, atom := range remaining {
		key := revNormativeGroupKey(model.NormativeKeyFromAtom(atom))
		if _, exists := groups[key]; !exists {
			groupOrder = append(groupOrder, key)
		}
		groups[key] = append(groups[key], atom)
	}

	for _, key := range groupOrder {
		group := groups[key]
		if len(group) <= 1 {
			continue
		}
		var winSpec, winAuth uint8
		for i, atom := range group {
			sp, au := atom.NormativeRank()
			if i == 0 || revCompareNormativeRank(sp, au, winSpec, winAuth) > 0 {
				winSpec, winAuth = sp, au
			}
		}
		for _, atom := range group {
			sp, au := atom.NormativeRank()
			if revCompareNormativeRank(sp, au, winSpec, winAuth) < 0 {
				states[atom.RevisionID] = NormativeShadowed
			}
		}
	}

	out := make([]NormativeResolution, len(atoms))
	for i, atom := range atoms {
		out[i] = NormativeResolution{
			RevisionID: atom.RevisionID,
			State:      states[atom.RevisionID],
		}
	}
	return out
}

func revNormativePrecondition(atom model.Atom, rctx ResolverContext) NormativeResolutionState {
	if err := atom.Validate(); err != nil || !atom.Kind.IsNormative() {
		return NormativeInapplicable
	}
	switch atom.Authority {
	case model.AuthorityUserExplicit:
		if atom.UserAuthorizationProvenance == nil {
			return NormativeSupportUnavailable
		}
		if atom.UserAuthorizationProvenance.Mode == model.UserAuthStatement {
			return NormativeInapplicable
		}
	case model.AuthorityProjectPolicy:
		if atom.PolicyAuthorityProvenance == nil {
			return NormativeSupportUnavailable
		}
		bound := false
		for _, binding := range rctx.CurrentPolicyBindings {
			if binding.SupportsAtom(atom) {
				bound = true
				break
			}
		}
		if !bound {
			return NormativeSupportUnavailable
		}
	default:
		return NormativeInapplicable
	}

	switch atom.LifecycleStatus {
	case model.AtomLifecycleSuperseded:
		return NormativeShadowed
	case model.AtomLifecycleDeprecated:
		return NormativeInapplicable
	case model.AtomLifecycleActive:
	}

	if !ScopeApplies(atom.Scope, rctx) || !atom.ValidityInterval.Contains(rctx.NowUS) {
		return NormativeInapplicable
	}
	if _, unavailable := rctx.UnavailableCoreRevisions[atom.RevisionID]; unavailable {
		return NormativeSupportUnavailable
	}
	if atom.Scope.Kind == model.ScopeGlobal {
		if _, ok := rctx.GloballySupportedRevisions[atom.RevisionID]; !ok {
			return NormativeSupportUnavailable
		}
	}

	switch atom.ApplicabilityExpr.Evaluate(rctx.CurrentFields, rctx.PreviousFields) {
	case model.TruthTrue:
		return NormativeActive
	case model.TruthFalse:
		return NormativeInapplicable
	default:
		return NormativeApplicabilityUnknown
	}
}

func revCompareNormativeRank(specA, authA, specB, authB uint8) int {
	if specA != specB {
		if specA < specB {
			return -1
		}
		return 1
	}
	if authA != authB {
		if authA < authB {
			return -1
		}
		return 1
	}
	return 0
}

func revNormativeGroupKey(k model.NormativeKey) string {
	objVal := canonical.Null()
	if k.Object != nil {
		objVal = canonical.String(*k.Object)
	}
	quals := make([]canonical.Value, len(k.Qualifiers))
	for i, q := range k.Qualifiers {
		quals[i] = canonical.Map(
			canonical.Entry("name", canonical.String(q.Name)),
			canonical.Entry("value", canonical.String(q.Value)),
		)
	}
	refs := make([]canonical.Value, len(k.CriticalRevisionRefs))
	for i, r := range k.CriticalRevisionRefs {
		refs[i] = canonical.String(r.String())
	}
	b, _ := canonical.Encode("normative_key_v1", 1, canonical.Map(
		canonical.Entry("kind", canonical.String(string(k.Kind))),
		canonical.Entry("subject", canonical.String(k.Subject)),
		canonical.Entry("predicate", canonical.String(k.Predicate)),
		canonical.Entry("object", objVal),
		canonical.Entry("qualifiers", canonical.Seq(quals...)),
		canonical.Entry("critical_revision_refs", canonical.Seq(refs...)),
	))
	return string(b)
}

// ResolveDescriptive resolves descriptive atoms under scope, validity, support,
// Kleene applicability, and symmetric contradiction detection between Supported atoms.
func ResolveDescriptive(atoms []model.Atom, rctx ResolverContext) []DescriptiveResolution {
	applicable := make(map[model.RevisionID]model.Atom, len(atoms))
	supported := make(map[model.RevisionID]struct{}, len(atoms))
	for _, atom := range atoms {
		if revDescriptiveApplicable(atom, rctx) {
			applicable[atom.RevisionID] = atom
			if atom.EpistemicStatus == model.EpistemicSupported {
				supported[atom.RevisionID] = struct{}{}
			}
		}
	}

	disputed := make(map[model.RevisionID]struct{})
	for revID, atom := range applicable {
		if _, ok := supported[revID]; !ok {
			continue
		}
		for _, contra := range atom.ContradictsRevisionRefs {
			if _, ok := supported[contra]; ok {
				disputed[revID] = struct{}{}
				disputed[contra] = struct{}{}
			}
		}
	}

	out := make([]DescriptiveResolution, len(atoms))
	for i, atom := range atoms {
		var st DescriptiveResolutionState
		if _, ok := applicable[atom.RevisionID]; !ok {
			st = DescriptiveUnderdetermined
		} else if _, isDisputed := disputed[atom.RevisionID]; isDisputed || atom.EpistemicStatus == model.EpistemicDisputed {
			st = DescriptiveDisputed
		} else {
			switch atom.EpistemicStatus {
			case model.EpistemicSupported:
				st = DescriptiveSupported
			case model.EpistemicRefuted:
				st = DescriptiveRefuted
			default:
				st = DescriptiveUnderdetermined
			}
		}
		out[i] = DescriptiveResolution{
			RevisionID: atom.RevisionID,
			State:      st,
		}
	}
	return out
}

func revDescriptiveApplicable(atom model.Atom, rctx ResolverContext) bool {
	if err := atom.Validate(); err != nil || !atom.Kind.IsDescriptive() || atom.LifecycleStatus != model.AtomLifecycleActive {
		return false
	}
	if !ScopeApplies(atom.Scope, rctx) || !atom.ValidityInterval.Contains(rctx.NowUS) {
		return false
	}
	if atom.Scope.Kind == model.ScopeGlobal {
		if _, ok := rctx.GloballySupportedRevisions[atom.RevisionID]; !ok {
			return false
		}
	}
	return atom.ApplicabilityExpr.Evaluate(rctx.CurrentFields, rctx.PreviousFields).AllowsEnforcement()
}

// --- Pure Core Membership Eligibility & Conflict Predicates ---

// CoreScopePermitsAtom reports whether an active constraint atom is eligible for
// the given L3 Core scope (Global requires UserExplicit; Repository allows
// UserExplicit or ProjectPolicy).
func CoreScopePermitsAtom(scope model.CoreScopeIdentity, atom model.Atom) bool {
	if atom.Kind != model.AtomKindConstraint ||
		atom.EpistemicStatus != model.EpistemicNotApplicable ||
		atom.LifecycleStatus != model.AtomLifecycleActive ||
		atom.Scope != scope.AsScope() {
		return false
	}
	switch scope.Kind {
	case model.ScopeGlobal:
		return atom.Authority == model.AuthorityUserExplicit
	case model.ScopeRepository:
		return atom.Authority == model.AuthorityUserExplicit || atom.Authority == model.AuthorityProjectPolicy
	default:
		return false
	}
}

// CoreMatchesProtectedConflictPair reports whether two distinct active WebAcceptance
// constraints in the given Core scope form a valid protected conflict or replacement pair.
func CoreMatchesProtectedConflictPair(scope model.CoreScopeIdentity, left, right model.Atom) bool {
	if left.AtomID == right.AtomID {
		return false
	}
	for _, atom := range [2]model.Atom{left, right} {
		if !CoreScopePermitsAtom(scope, atom) || atom.Authority != model.AuthorityUserExplicit {
			return false
		}
		if atom.UserAuthorizationProvenance == nil ||
			atom.UserAuthorizationProvenance.Mode != model.UserAuthWebAcceptance ||
			atom.UserAuthorizationProvenance.AuthorizedScopeCeiling != atom.Scope {
			return false
		}
	}
	return true
}

// CoreAdmitsWebConflict reports whether left and right form a protected conflict
// pair with an explicit contradiction link between them.
func CoreAdmitsWebConflict(scope model.CoreScopeIdentity, left, right model.Atom) bool {
	if !CoreMatchesProtectedConflictPair(scope, left, right) {
		return false
	}
	return slices.Contains(left.ContradictsRevisionRefs, right.RevisionID) ||
		slices.Contains(right.ContradictsRevisionRefs, left.RevisionID)
}

// CoreReviewableAtom returns the current atom matching revID if permitted by scope
// and free of active contradictions against any other current atom.
func CoreReviewableAtom(scope model.CoreScopeIdentity, revID model.RevisionID, currentAtoms []model.Atom) *model.Atom {
	var found *model.Atom
	for i := range currentAtoms {
		if currentAtoms[i].RevisionID == revID && CoreScopePermitsAtom(scope, currentAtoms[i]) {
			a := currentAtoms[i]
			found = &a
			break
		}
	}
	if found == nil {
		return nil
	}
	for _, other := range currentAtoms {
		if other.LifecycleStatus != model.AtomLifecycleActive {
			continue
		}
		if slices.Contains(found.ContradictsRevisionRefs, other.RevisionID) ||
			slices.Contains(other.ContradictsRevisionRefs, revID) {
			return nil
		}
	}
	return found
}
