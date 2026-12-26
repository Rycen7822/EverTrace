package search

import (
	"slices"
	"strings"
	"testing"

	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/core/security"
)

func TestExplicitSearchFiltersDSL(t *testing.T) {
	repoID, wtID, taskID := model.NewRepositoryID(), model.NewWorktreeID(), model.NewTaskID()

	q, f, err := ParseExplicitSearchFilters("deadlock fix; filter mode=deep")
	if err != nil || q != "deadlock fix" || f == nil || f.Mode == nil || *f.Mode != config.SearchModeDeep || f.HasNarrowingFilters() {
		t.Fatalf("mode=deep parse mismatch: q=%q f=%+v err=%v", q, f, err)
	}

	raw := "mutex panic; mode=fast source=user scope=" + repoID.String() + " lifecycle=terminal statement=observed_symptom capture=complete"
	q, f, err = ParseExplicitSearchFilters(raw)
	if err != nil || q != "mutex panic" || f == nil || !f.HasNarrowingFilters() ||
		*f.Mode != config.SearchModeFast || *f.Source != SourceBoundaryUser ||
		f.Scope.Kind != ScopeBoundaryRepository || f.Scope.RepositoryID != repoID ||
		*f.Lifecycle != LifecycleTerminal || *f.Statement != StatementObservedSymptom ||
		*f.CaptureCompleteness != model.CaptureCompletenessComplete {
		t.Fatalf("shorthand filter parse mismatch: q=%q f=%+v err=%v", q, f, err)
	}

	for _, tc := range []struct {
		clause string
		kind   ScopeBoundaryKind
	}{
		{"q; filter scope=" + wtID.String(), ScopeBoundaryWorktree},
		{"q; filter scope=" + taskID.String(), ScopeBoundaryTask},
	} {
		if _, parsed, err := ParseExplicitSearchFilters(tc.clause); err != nil || parsed == nil ||
			parsed.Scope == nil || parsed.Scope.Kind != tc.kind {
			t.Fatalf("scope parse %q failed: parsed=%+v err=%v", tc.clause, parsed, err)
		}
	}

	if q, f, err := ParseExplicitSearchFilters("int a = 0; x=1; return a"); err != nil || f != nil || q != "int a = 0; x=1; return a" {
		t.Fatalf("code snippet hijacked: q=%q f=%+v err=%v", q, f, err)
	}

	for _, bad := range []string{
		"q; filter", "q; filter ", "; filter mode=fast", "q; filter mode=turbo",
		"q; filter mode=fast mode=deep", "q; mode=fast mode=deep", "q; mode=turbo",
		"q; filter unknown=1", "q; filter source=bogus", "q; filter scope=mem:1234",
		"q; filter lifecycle=deleted", "q; filter capture=full", "q; filter statement=madeup",
		"q; filter mode=fast source=user source=tool",
	} {
		if _, _, err := ParseExplicitSearchFilters(bad); err == nil {
			t.Errorf("expected ErrInvalidQuery for %q, got nil", bad)
		}
	}
}

func TestExactSlotsRelationsTemporalCountAndEntityDSL(t *testing.T) {
	atomID, rev1, rev2 := model.NewAtomID(), model.NewRevisionID(), model.NewRevisionID()
	taskID, wsID := model.NewTaskID(), model.NewWorkstreamID()
	obs1, obs2 := model.SourceObservationIDFromDigest([32]byte{0x11}), model.SourceObservationIDFromDigest([32]byte{0x22})

	slots := ExplicitExactSlots(
		"find lock; exact `S19_CANARY`; exact `"+atomID.String()+"`; exact `S19_CANARY`", []string{atomID.String()},
	)
	if !slices.Equal(slots, []string{"S19_CANARY", atomID.String()}) {
		t.Fatalf("unexpected exact slots: %v", slots)
	}
	if tooMany := ExplicitExactSlots("q; exact `a1`; exact `a2`; exact `a3`; exact `a4`", []string{"t"}); tooMany != nil {
		t.Fatalf("expected nil for >3 exact slots, got %v", tooMany)
	}
	if noAlnum := ExplicitExactSlots("q; exact `---`", []string{"t"}); noAlnum != nil {
		t.Fatalf("expected nil for non-alnum exact slot, got %v", noAlnum)
	}

	for _, tc := range []struct {
		input   string
		targets []string
		wantOK  bool
		wantOp  string
		wantRel string
	}{
		{"what contradicts?", []string{atomID.String()}, true, atomID.String(), AtomContradictsRelation},
		{"trace atom support " + rev1.String(), nil, true, rev1.String(), AtomSupportsRelation},
		{"trace atom predecessors", []string{atomID.String()}, false, "", ""},
		{"trace atom predecessors", []string{rev1.String()}, true, rev1.String(), AtomSupersedesRel},
	} {
		op, kind, ok := ExplicitAtomRelation(tc.input, tc.targets)
		if ok != tc.wantOK || (tc.wantOK && (op != tc.wantOp || kind != tc.wantRel)) {
			t.Fatalf("ExplicitAtomRelation(%q) = (%q,%q,%v), want (%q,%q,%v)", tc.input, op, kind, ok, tc.wantOp, tc.wantRel, tc.wantOK)
		}
	}

	for _, tc := range []struct {
		input   string
		targets []string
		want    []string
	}{
		{"trace task workstreams", []string{taskID.String()}, []string{TaskWorkstreamRelation}},
		{"trace workstream episode", []string{wsID.String()}, []string{WorkstreamEpisodeRelation}},
	} {
		rel, err := ParseWorkRelation(tc.input, tc.targets)
		if err != nil || rel == nil || !slices.Equal(rel.Kinds(), tc.want) {
			t.Fatalf("ParseWorkRelation(%q) = %v err=%v, want %v", tc.input, rel, err, tc.want)
		}
	}

	if tq, err := ParseExplicitTemporalQuery("source sequence at most 42", []string{obs1.String()}); err != nil || tq == nil ||
		tq.Mode != TemporalSequence || tq.Qualifier.Sequence != 42 {
		t.Fatalf("source sequence parse failed: %+v err=%v", tq, err)
	}
	if tq, err := ParseExplicitTemporalQuery("event time between 2026-01-01T00:00:00Z 2026-01-02T00:00:00Z", []string{obs1.String()}); err != nil ||
		tq == nil || tq.Mode != TemporalInterval || tq.Qualifier.StartUS >= tq.Qualifier.EndUS {
		t.Fatalf("event time between failed: %+v err=%v", tq, err)
	}
	if _, err := ParseExplicitTemporalQuery("event time between 2026-01-02T00:00:00Z 2026-01-01T00:00:00Z", []string{obs1.String()}); err == nil {
		t.Fatalf("expected error when start >= end")
	}
	if tq, err := ParseExplicitTemporalQuery("valid as of 2026-01-01T00:00:00Z", []string{rev1.String()}); err != nil || tq == nil ||
		tq.Qualifier.Kind != QualifierValidityAsOf {
		t.Fatalf("valid as of failed: %+v err=%v", tq, err)
	}
	if tq, err := ParseExplicitTemporalQuery("compare by validity start", []string{rev1.String(), rev2.String()}); err != nil || tq == nil ||
		tq.Shape != AnswerTemporalComparison || tq.Qualifier.Domain != OrderByValidityStart {
		t.Fatalf("compare by validity start failed: %+v err=%v", tq, err)
	}
	if _, err := ParseExplicitTemporalQuery("compare by validity start", []string{rev1.String(), rev1.String()}); err == nil {
		t.Fatalf("compare with duplicate targets must fail")
	}
	if tq, err := ParseExplicitTemporalQuery("timeline by source sequence", []string{obs1.String(), obs2.String()}); err != nil || tq == nil ||
		tq.Shape != AnswerTimeline || tq.Qualifier.Domain != OrderBySourceSequence {
		t.Fatalf("timeline by source sequence failed: %+v err=%v", tq, err)
	}

	if cu, err := ParseExplicitCountUnit("count referenced source observations", []string{obs1.String()}); err != nil ||
		cu == nil || *cu != CountSourceObservation {
		t.Fatalf("count observations failed: %v err=%v", cu, err)
	}
	if cu, err := ParseExplicitCountUnit("count referenced atom revisions", []string{atomID.String(), rev1.String()}); err != nil ||
		cu == nil || *cu != CountObjectRevision {
		t.Fatalf("count atom revisions failed: %v err=%v", cu, err)
	}
	if file, ok := ParseHistoryQuery("history:internal/search/rank.go"); !ok || file != "internal/search/rank.go" {
		t.Fatalf("ParseHistoryQuery failed: %q %v", file, ok)
	}
	if ws, err := ParseWorkspaceSpec("@active"); err != nil || ws.Kind != WorkspaceActive {
		t.Fatalf("@active workspace failed: %+v err=%v", ws, err)
	}
	if !model.ValidTargetReference(atomID.String()) || model.ValidTargetReference("mem:0194b838-1b7c-7000-8000-000000000001") {
		t.Fatalf("ValidTargetReference prefix contract mismatch")
	}
}

func TestQueryRedactionAndVerifyProtectedFilters(t *testing.T) {
	key := mustTestDeviceKey(t, 1)
	secret := "sk_live_topsecret_987654321"
	raw := "debug api_key=" + secret + " and repeated token " + secret + " in logs"
	facets := DefaultQueryFacetSet()
	facets.ExactIdentifiers = []string{"keep_safe", secret}
	facets.ConditionLiterals = []string{"repeated " + secret}

	prep, err := PrepareProtectedQuery(raw, facets, key)
	if err != nil {
		t.Fatalf("PrepareProtectedQuery: %v", err)
	}
	if strings.Contains(prep.Text, secret) || strings.Count(prep.Text, security.RedactionToken) < 2 ||
		!slices.Equal(prep.Facets.ExactIdentifiers, []string{"keep_safe"}) ||
		len(prep.Facets.ConditionLiterals) != 0 || prep.Facets.ParseStatus != FacetParsePartial || len(prep.ProtectedFacets) != 2 {
		t.Fatalf("PrepareProtectedQuery mismatch: %+v", prep)
	}

	badFacets := DefaultQueryFacetSet()
	badFacets.RecordStates = &RecordStateFilter{
		ApplicabilityContext: &SearchApplicabilityContext{
			Current: model.ConstraintState{
				Bindings: []model.ConstraintBinding{{Field: model.FieldPhase, Value: model.TextValue("api_key=" + secret)}},
			},
		},
	}
	if _, err := PrepareProtectedQuery("normal query", badFacets, key); err == nil {
		t.Fatalf("expected ErrInvalidQuery when ApplicabilityContext carries a secret")
	}

	inputOK := "api_key=" + secret + "; filter mode=deep source=user"
	_, declared, err := ParseExplicitSearchFilters(inputOK)
	if err != nil || !VerifyProtectedFilters(inputOK, declared, key) {
		t.Fatalf("VerifyProtectedFilters should pass when filter clause is intact after redaction: err=%v", err)
	}
	wrongMode := config.SearchModeFast
	if VerifyProtectedFilters(inputOK, &ExplicitSearchFilters{Mode: &wrongMode}, key) {
		t.Fatalf("VerifyProtectedFilters must fail closed when declared filter differs")
	}
}
