package governance

import (
	"slices"

	"evertrace/internal/model"
)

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
