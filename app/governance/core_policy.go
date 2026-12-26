package governance

import (
	"slices"

	"evertrace/core/model"
)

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

func CoreAdmitsWebConflict(scope model.CoreScopeIdentity, left, right model.Atom) bool {
	if !CoreMatchesProtectedConflictPair(scope, left, right) {
		return false
	}
	return slices.Contains(left.ContradictsRevisionRefs, right.RevisionID) ||
		slices.Contains(right.ContradictsRevisionRefs, left.RevisionID)
}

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
