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

func revTestPolicyAtom(
	t *testing.T,
	scope model.Scope,
	subj, pred, text string,
	sourceRev string,
	contentHash [32]byte,
	obs model.SourceObservationID,
) model.Atom {
	t.Helper()
	a := model.Atom{
		AtomID:             model.NewAtomID(),
		RevisionID:         model.NewRevisionID(),
		Kind:               model.AtomKindConstraint,
		EpistemicStatus:    model.EpistemicNotApplicable,
		LifecycleStatus:    model.AtomLifecycleActive,
		Authority:          model.AuthorityProjectPolicy,
		Value:              model.AtomValue{Text: text, Subject: subj, Predicate: pred, Qualifiers: codec.NonNilSlice[model.SemanticQualifier]{}, CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{}},
		Scope:              scope,
		ConditionIRVersion: 1,
		ApplicabilityExpr:  model.ApplicabilityAlways(),
		ValidityInterval:   model.ValidityInterval{ValidFromUS: 1000},
		Provenance:         codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceObservedHost},
		PolicyAuthorityProvenance: &model.PolicyAuthorityProvenance{
			PolicySourceKind:        "agents_md",
			PolicySourceRevisionRef: sourceRev,
			PolicyContentHash:       contentHash,
			HostResolvedScope:       scope,
			AdapterManifestID:       "adapter-v1",
		},
		SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{obs},
		EvidenceRefs:            codec.NonNilSlice[string]{obs.String()},
		SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		CreatedAtUS:             1000,
	}
	if err := a.Validate(); err != nil {
		t.Fatalf("revTestPolicyAtom validate: %v", err)
	}
	return a
}

func revTestNormMap(items []NormativeResolution) map[model.RevisionID]NormativeResolutionState {
	m := make(map[model.RevisionID]NormativeResolutionState, len(items))
	for _, it := range items {
		m[it.RevisionID] = it.State
	}
	return m
}

func revTestDescMap(items []DescriptiveResolution) map[model.RevisionID]DescriptiveResolutionState {
	m := make(map[model.RevisionID]DescriptiveResolutionState, len(items))
	for _, it := range items {
		m[it.RevisionID] = it.State
	}
	return m
}

func TestResolveNormative(t *testing.T) {
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	taskID := model.NewTaskID()
	repoScope := model.RepositoryScope(repoID)
	wtScope := model.WorktreeScope(repoID, wtID)
	taskScope := model.TaskScope(taskID)

	// 1. UserExplicit(WebAcceptance) active vs AgentInferred excluded.
	repoRule := revTestUserWebAtom(t, model.AtomKindConstraint, model.EpistemicNotApplicable, repoScope, "build", "requires", "Always run go test -race.", nil, nil)
	agentRule := repoRule
	agentRule.AtomID = model.NewAtomID()
	agentRule.RevisionID = model.NewRevisionID()
	agentRule.Authority = model.AuthorityAgentInferred
	agentRule.UserAuthorizationProvenance = nil
	agentRule.AcceptedProposalID = nil
	agentRule.AcceptedProposalRevisionID = nil

	// 2. Worktree-scoped rule with identical NormativeKey shadows Repository-scoped rule!
	wtRule := revTestUserWebAtom(t, model.AtomKindConstraint, model.EpistemicNotApplicable, wtScope, "build", "requires", "Run go test -race -count=1 in worktree.", nil, nil)

	// 3. ProjectPolicy bound vs unbound.
	polHash := revTestHash(0x44)
	polObs := revTestObs(0x33)
	boundPol := revTestPolicyAtom(t, repoScope, "lint", "requires", "Run go vet before commit.", "pol-rev-1", polHash, polObs)
	unboundPol := revTestPolicyAtom(t, repoScope, "format", "requires", "Run gofmt.", "pol-rev-2", revTestHash(0x55), polObs)

	// 4. Explicit SupersedesRevisionRefs shadows target regardless of NormativeKey.
	oldPref := revTestUserWebAtom(t, model.AtomKindDecision, model.EpistemicNotApplicable, repoScope, "editor", "decides", "Use tabs.", nil, nil)
	newPref := revTestUserWebAtom(t, model.AtomKindDecision, model.EpistemicNotApplicable, repoScope, "editor", "decides_modern", "Use spaces.", nil, []model.RevisionID{oldPref.RevisionID})

	// 5. Equal-rank conflicting normative atoms -> both remain Active!
	conflictA := revTestUserWebAtom(t, model.AtomKindConstraint, model.EpistemicNotApplicable, taskScope, "deploy", "uses", "Deploy via blue-green.", nil, nil)
	conflictB := revTestUserWebAtom(t, model.AtomKindConstraint, model.EpistemicNotApplicable, taskScope, "deploy", "uses", "Deploy via canary.", nil, nil)

	// 6. Expired atom -> Inapplicable; Kleene unknown condition -> ApplicabilityUnknown.
	expiredRule := revTestUserWebAtom(t, model.AtomKindConstraint, model.EpistemicNotApplicable, repoScope, "legacy", "requires", "Old expired rule.", nil, nil)
	until := int64(1500)
	expiredRule.ValidityInterval.ValidUntilUS = &until

	unknownCondRule := revTestUserWebAtom(t, model.AtomKindConstraint, model.EpistemicNotApplicable, repoScope, "toolchain", "requires", "Only on go toolchain.", nil, nil)
	unknownCondRule.ApplicabilityExpr = model.ApplicabilityConstraint(model.ConstraintEq(model.FieldToolchain, model.TextValue("go")))

	// 7. Global rule: support valid vs support unavailable vs unavailable core revision.
	globalValid := revTestUserWebAtom(t, model.AtomKindConstraint, model.EpistemicNotApplicable, model.GlobalScope(), "security", "forbids", "Never commit secrets.", []model.RevisionID{repoRule.RevisionID}, nil)
	globalNoSupport := revTestUserWebAtom(t, model.AtomKindConstraint, model.EpistemicNotApplicable, model.GlobalScope(), "security", "requires", "Rotate keys weekly.", []model.RevisionID{repoRule.RevisionID}, nil)
	globalCoreUnavail := revTestUserWebAtom(t, model.AtomKindConstraint, model.EpistemicNotApplicable, model.GlobalScope(), "core", "requires", "Core unavailable.", []model.RevisionID{repoRule.RevisionID}, nil)

	rctx := ResolverContext{
		NowUS:         2000,
		RepositoryID:  &repoID,
		WorktreeID:    &wtID,
		TaskID:        &taskID,
		CurrentFields: model.ConstraintState{}, // FieldToolchain absent -> Kleene TruthUnknown!
		CurrentPolicyBindings: []PolicyBinding{
			{
				PolicySourceKind:        "agents_md",
				PolicySourceRevisionRef: "pol-rev-1",
				PolicyContentHash:       polHash,
				HostResolvedScope:       repoScope,
				AdapterManifestID:       "adapter-v1",
				PolicyObservationRef:    polObs,
				PolicyEvidenceRefs:      []string{polObs.String()},
			},
		},
		GloballySupportedRevisions: map[model.RevisionID]struct{}{
			globalValid.RevisionID:       {},
			globalCoreUnavail.RevisionID: {},
		},
		UnavailableCoreRevisions: map[model.RevisionID]struct{}{
			globalCoreUnavail.RevisionID: {},
		},
	}

	got := revTestNormMap(ResolveNormative([]model.Atom{
		repoRule, agentRule, wtRule,
		boundPol, unboundPol,
		oldPref, newPref,
		conflictA, conflictB,
		expiredRule, unknownCondRule,
		globalValid, globalNoSupport, globalCoreUnavail,
	}, rctx))

	if s := got[agentRule.RevisionID]; s != NormativeInapplicable {
		t.Fatalf("agent_inferred atom must resolve inapplicable in normative resolution: got %s", s)
	}
	if s := got[wtRule.RevisionID]; s != NormativeActive {
		t.Fatalf("wtRule: got %s, want active", s)
	}
	if s := got[repoRule.RevisionID]; s != NormativeShadowed {
		t.Fatalf("repoRule should be shadowed by wtRule: got %s", s)
	}
	if s := got[boundPol.RevisionID]; s != NormativeActive {
		t.Fatalf("boundPol: got %s, want active", s)
	}
	if s := got[unboundPol.RevisionID]; s != NormativeSupportUnavailable {
		t.Fatalf("unboundPol: got %s, want support_unavailable", s)
	}
	if s := got[oldPref.RevisionID]; s != NormativeShadowed {
		t.Fatalf("oldPref should be shadowed by explicit supersedes: got %s", s)
	}
	if s := got[newPref.RevisionID]; s != NormativeActive {
		t.Fatalf("newPref: got %s, want active", s)
	}
	if s := got[conflictA.RevisionID]; s != NormativeActive {
		t.Fatalf("conflictA: got %s, want active", s)
	}
	if s := got[conflictB.RevisionID]; s != NormativeActive {
		t.Fatalf("conflictB: got %s, want active", s)
	}
	if s := got[expiredRule.RevisionID]; s != NormativeInapplicable {
		t.Fatalf("expiredRule: got %s, want inapplicable", s)
	}
	if s := got[unknownCondRule.RevisionID]; s != NormativeApplicabilityUnknown {
		t.Fatalf("unknownCondRule: got %s, want applicability_unknown", s)
	}
	if s := got[globalValid.RevisionID]; s != NormativeActive {
		t.Fatalf("globalValid: got %s, want active", s)
	}
	if s := got[globalNoSupport.RevisionID]; s != NormativeSupportUnavailable {
		t.Fatalf("globalNoSupport: got %s, want support_unavailable", s)
	}
	if s := got[globalCoreUnavail.RevisionID]; s != NormativeSupportUnavailable {
		t.Fatalf("globalCoreUnavail: got %s, want support_unavailable", s)
	}

	// Authority precedence: UserExplicit shadows ProjectPolicy at same scope & NormativeKey!
	userOverridePol := revTestUserWebAtom(t, model.AtomKindConstraint, model.EpistemicNotApplicable, repoScope, "lint", "requires", "User overrides policy lint.", nil, nil)
	got2 := revTestNormMap(ResolveNormative([]model.Atom{boundPol, userOverridePol}, rctx))
	if s := got2[userOverridePol.RevisionID]; s != NormativeActive {
		t.Fatalf("userOverridePol: got %s, want active", s)
	}
	if s := got2[boundPol.RevisionID]; s != NormativeShadowed {
		t.Fatalf("boundPol should be shadowed by UserExplicit: got %s", s)
	}
}

func TestResolveDescriptive(t *testing.T) {
	repoID := model.NewRepositoryID()
	repoScope := model.RepositoryScope(repoID)

	supported := revTestUserWebAtom(t, model.AtomKindFact, model.EpistemicSupported, repoScope, "db", "uses", "Uses WAL mode.", nil, nil)
	refuted := revTestUserWebAtom(t, model.AtomKindClaim, model.EpistemicRefuted, repoScope, "cache", "uses", "Uses memcached.", nil, nil)
	unverified := revTestUserWebAtom(t, model.AtomKindClaim, model.EpistemicUnverified, repoScope, "queue", "uses", "Maybe uses redis.", nil, nil)

	disputedA := revTestUserWebAtom(t, model.AtomKindFact, model.EpistemicSupported, repoScope, "timeout", "is", "Timeout is 5s.", nil, nil)
	disputedB := revTestUserWebAtom(t, model.AtomKindFact, model.EpistemicSupported, repoScope, "timeout", "is", "Timeout is 30s.", nil, nil)
	disputedB.ContradictsRevisionRefs = codec.NonNilSlice[model.RevisionID]{disputedA.RevisionID}

	globalNoSup := revTestUserWebAtom(t, model.AtomKindFact, model.EpistemicSupported, model.GlobalScope(), "global", "states", "Global fact without support.", []model.RevisionID{supported.RevisionID}, nil)

	rctx := ResolverContext{
		NowUS:        2000,
		RepositoryID: &repoID,
	}

	got := revTestDescMap(ResolveDescriptive([]model.Atom{supported, refuted, unverified, disputedA, disputedB, globalNoSup}, rctx))
	if s := got[supported.RevisionID]; s != DescriptiveSupported {
		t.Fatalf("supported: got %s", s)
	}
	if s := got[refuted.RevisionID]; s != DescriptiveRefuted {
		t.Fatalf("refuted: got %s", s)
	}
	if s := got[unverified.RevisionID]; s != DescriptiveUnderdetermined {
		t.Fatalf("unverified: got %s, want underdetermined", s)
	}
	if s := got[disputedA.RevisionID]; s != DescriptiveDisputed {
		t.Fatalf("disputedA must be symmetrically disputed: got %s", s)
	}
	if s := got[disputedB.RevisionID]; s != DescriptiveDisputed {
		t.Fatalf("disputedB must be disputed: got %s", s)
	}
	if s := got[globalNoSup.RevisionID]; s != DescriptiveUnderdetermined {
		t.Fatalf("globalNoSup without valid global support: got %s, want underdetermined", s)
	}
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
