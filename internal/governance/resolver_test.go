package governance

import (
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/model"
)

func revTestHash(b byte) [32]byte {
	var h [32]byte
	for i := range h {
		h[i] = b
	}
	return h
}

func revTestObs(b byte) model.SourceObservationID {
	return model.SourceObservationIDFromDigest(revTestHash(b))
}

func revTestUserWebAtom(
	t *testing.T,
	kind model.AtomKind,
	ep model.EpistemicStatus,
	scope model.Scope,
	subj, pred, text string,
	supports []model.RevisionID,
	supersedes []model.RevisionID,
) model.Atom {
	t.Helper()
	obs := revTestObs(0x11)
	val := model.AtomValue{
		Text:                 text,
		Subject:              subj,
		Predicate:            pred,
		Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
		CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
	valHash, err := val.ExactHash()
	if err != nil {
		t.Fatal(err)
	}
	accEvent := "audit:test-event"
	propID := model.NewRevisionProposalID()
	propRev := model.NewRevisionID()
	prov := codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceUserAsserted}
	if ep == model.EpistemicSupported {
		prov = codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceObservedExec, model.ProvenanceUserAsserted}
	}
	a := model.Atom{
		AtomID:             model.NewAtomID(),
		RevisionID:         model.NewRevisionID(),
		Kind:               kind,
		EpistemicStatus:    ep,
		LifecycleStatus:    model.AtomLifecycleActive,
		Authority:          model.AuthorityUserExplicit,
		Value:              val,
		Scope:              scope,
		ConditionIRVersion: 1,
		ApplicabilityExpr:  model.ApplicabilityAlways(),
		ValidityInterval:   model.ValidityInterval{ValidFromUS: 1000},
		Provenance:         prov,
		UserAuthorizationProvenance: &model.UserAuthorizationProvenance{
			Mode:                     model.UserAuthWebAcceptance,
			UserSourceObservationRef: obs,
			SourceMessageHash:        revTestHash(0x22),
			ExactValueHash:           valHash,
			AuthorizedScopeCeiling:   scope,
			AcceptanceEventRef:       &accEvent,
		},
		SourceObservationRefs:      codec.NonNilSlice[model.SourceObservationID]{obs},
		EvidenceRefs:               codec.NonNilSlice[string]{obs.String()},
		SupersedesRevisionRefs:     revNormalizeRevisions(supersedes),
		SupportsRevisionRefs:       revNormalizeRevisions(supports),
		ContradictsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		AcceptedProposalID:         &propID,
		AcceptedProposalRevisionID: &propRev,
		CreatedAtUS:                1000,
	}
	if err := a.Validate(); err != nil {
		t.Fatalf("revTestUserWebAtom validate: %v", err)
	}
	return a
}

func TestCorePredicates(t *testing.T) {
	repoID := model.NewRepositoryID()
	otherRepoID := model.NewRepositoryID()
	repoCore := model.CoreScopeIdentity{Kind: model.ScopeRepository, RepositoryID: repoID}
	globalCore := model.CoreScopeIdentity{Kind: model.ScopeGlobal}

	a1 := revTestUserWebAtom(t, model.AtomKindConstraint, model.EpistemicNotApplicable, model.RepositoryScope(repoID), "build", "requires", "Rule 1", nil, nil)
	a2 := revTestUserWebAtom(t, model.AtomKindConstraint, model.EpistemicNotApplicable, model.RepositoryScope(repoID), "build", "requires", "Rule 2", nil, nil)
	otherRepoAtom := revTestUserWebAtom(t, model.AtomKindConstraint, model.EpistemicNotApplicable, model.RepositoryScope(otherRepoID), "build", "requires", "Other repo", nil, nil)
	globalAtom := revTestUserWebAtom(t, model.AtomKindConstraint, model.EpistemicNotApplicable, model.GlobalScope(), "build", "requires", "Global rule", []model.RevisionID{a1.RevisionID}, nil)

	if !CoreScopePermitsAtom(repoCore, a1) {
		t.Fatal("repoCore should permit same-repo atom")
	}
	if CoreScopePermitsAtom(repoCore, otherRepoAtom) {
		t.Fatal("repoCore must reject other-repo atom")
	}
	if !CoreScopePermitsAtom(globalCore, globalAtom) || CoreScopePermitsAtom(globalCore, a1) {
		t.Fatal("globalCore should permit only Global atoms")
	}
	if !CoreMatchesProtectedConflictPair(repoCore, a1, a2) {
		t.Fatal("same NormativeKey active UserExplicit atoms in same core scope must form protected conflict pair")
	}
	if CoreAdmitsWebConflict(repoCore, a1, a2) {
		t.Fatal("pair without explicit contradicts link must not automatically admit web conflict")
	}
	if CoreReviewableAtom(repoCore, a1.RevisionID, []model.Atom{a1, a2}) == nil {
		t.Fatal("active UserExplicit atom without contradiction should be reviewable for core")
	}

	// Explicit contradiction admits web conflict and blocks plain CoreReviewableAtom!
	a2Contra := a2
	a2Contra.ContradictsRevisionRefs = codec.NonNilSlice[model.RevisionID]{a1.RevisionID}
	if !CoreAdmitsWebConflict(repoCore, a1, a2Contra) {
		t.Fatal("contradicting protected pair should admit web conflict")
	}
	if CoreReviewableAtom(repoCore, a1.RevisionID, []model.Atom{a1, a2Contra}) != nil {
		t.Fatal("contradicted atom must not be reviewable for core")
	}
}
