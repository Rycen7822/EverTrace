package search

import (
	"strings"
	"testing"

	"evertrace/internal/config"
	"evertrace/internal/model"
	"evertrace/internal/security"
)

func TestExplicitSearchFiltersDSL(t *testing.T) {
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	taskID := model.NewTaskID()

	// Canonical `; filter ...` with mode only: HasNarrowingFilters MUST be false!
	q, f, err := ParseExplicitSearchFilters("deadlock fix; filter mode=deep")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if q != "deadlock fix" || f == nil || f.Mode == nil || *f.Mode != config.SearchModeDeep {
		t.Fatalf("unexpected parse: q=%q f=%+v", q, f)
	}
	if f.HasNarrowingFilters() {
		t.Fatalf("mode=deep alone must NOT count as a narrowing filter")
	}

	// Shorthand `; mode=fast source=user scope=repo:<id> lifecycle=terminal statement=observed_symptom capture=complete`
	raw := "mutex panic; mode=fast source=user scope=" + repoID.String() + " lifecycle=terminal statement=observed_symptom capture=complete"
	q, f, err = ParseExplicitSearchFilters(raw)
	if err != nil {
		t.Fatalf("shorthand filter failed: %v", err)
	}
	if q != "mutex panic" || f == nil || !f.HasNarrowingFilters() {
		t.Fatalf("unexpected shorthand parse: q=%q f=%+v", q, f)
	}
	if *f.Mode != config.SearchModeFast || *f.Source != SourceBoundaryUser ||
		f.Scope.Kind != ScopeBoundaryRepository || f.Scope.RepositoryID != repoID ||
		*f.Lifecycle != LifecycleTerminal || *f.Statement != StatementObservedSymptom ||
		*f.CaptureCompleteness != model.CaptureCompletenessComplete {
		t.Fatalf("unexpected filter values: %+v", f)
	}

	// Scope variants: wt: and task:
	for _, tc := range []struct {
		clause string
		kind   ScopeBoundaryKind
	}{
		{"q; filter scope=" + wtID.String(), ScopeBoundaryWorktree},
		{"q; filter scope=" + taskID.String(), ScopeBoundaryTask},
	} {
		_, parsed, err := ParseExplicitSearchFilters(tc.clause)
		if err != nil || parsed == nil || parsed.Scope == nil || parsed.Scope.Kind != tc.kind {
			t.Fatalf("scope parse %q failed: parsed=%+v err=%v", tc.clause, parsed, err)
		}
	}

	// Ordinary code snippets with semicolons MUST NOT be hijacked as filters.
	q, f, err = ParseExplicitSearchFilters("int a = 0; x=1; return a")
	if err != nil || f != nil || q != "int a = 0; x=1; return a" {
		t.Fatalf("code snippet hijacked: q=%q f=%+v err=%v", q, f, err)
	}

	// Fail-closed invalid cases.
	invalids := []string{
		"q; filter",
		"q; filter ",
		"; filter mode=fast",
		"q; filter mode=turbo",
		"q; filter mode=fast mode=deep",
		"q; mode=fast mode=deep",
		"q; mode=turbo",
		"q; filter unknown=1",
		"q; filter source=bogus",
		"q; filter scope=mem:1234", // mem: does NOT exist!
		"q; filter lifecycle=deleted",
		"q; filter capture=full",
		"q; filter statement=madeup",
		"q; filter mode=fast source=user source=tool",
	}
	for _, bad := range invalids {
		if _, _, err := ParseExplicitSearchFilters(bad); err == nil {
			t.Errorf("expected ErrInvalidQuery for %q, got nil", bad)
		}
	}
}

func TestExactSlotsRelationsTemporalCountAndEntityDSL(t *testing.T) {
	atomID := model.NewAtomID()
	rev1 := model.NewRevisionID()
	rev2 := model.NewRevisionID()
	taskID := model.NewTaskID()
	wsID := model.NewWorkstreamID()
	epID := model.NewWorkEpisodeID()
	opID := model.NewOperationID()
	wttID := model.NewWorktreeTransitionID()
	puseID := model.NewProcedureUsageID()
	pnegID := model.NewProcedureNegativeEvidenceID()
	resID := model.NewResultEvidenceID()
	obs1 := model.SourceObservationIDFromDigest([32]byte{0x11})
	obs2 := model.SourceObservationIDFromDigest([32]byte{0x22})

	// Exact slots (up to 3 deduplicated; >3 fails).
	slots := ExplicitExactSlots("find lock; exact `S19_CANARY`; exact `"+atomID.String()+"`; exact `S19_CANARY`", []string{atomID.String()})
	if len(slots) != 2 || slots[0] != "S19_CANARY" || slots[1] != atomID.String() {
		t.Fatalf("unexpected exact slots: %v", slots)
	}
	if tooMany := ExplicitExactSlots("q; exact `a1`; exact `a2`; exact `a3`; exact `a4`", []string{"t"}); tooMany != nil {
		t.Fatalf("expected nil for >3 exact slots, got %v", tooMany)
	}
	if noAlnum := ExplicitExactSlots("q; exact `---`", []string{"t"}); noAlnum != nil {
		t.Fatalf("expected nil for non-alnum exact slot, got %v", noAlnum)
	}

	// Atom relations.
	op, kind, ok := ExplicitAtomRelation("what contradicts?", []string{atomID.String()})
	if !ok || op != atomID.String() || kind != AtomContradictsRelation {
		t.Fatalf("unexpected atom contradicts: ok=%v op=%q kind=%q", ok, op, kind)
	}
	op, kind, ok = ExplicitAtomRelation("trace atom support "+rev1.String(), nil)
	if !ok || op != rev1.String() || kind != AtomSupportsRelation {
		t.Fatalf("unexpected atom support: ok=%v op=%q kind=%q", ok, op, kind)
	}
	// Predecessors requires RevisionID, NOT AtomID.
	if _, _, ok := ExplicitAtomRelation("trace atom predecessors", []string{atomID.String()}); ok {
		t.Fatalf("predecessors must reject AtomID")
	}
	if _, kind, ok := ExplicitAtomRelation("trace atom predecessors", []string{rev1.String()}); !ok || kind != AtomSupersedesRel {
		t.Fatalf("expected atom_supersedes for RevisionID")
	}

	// Global support.
	if rev, ok := ExplicitGlobalSupport("trace global support?", []string{rev1.String()}); !ok || rev != rev1 {
		t.Fatalf("expected global support rev1, got ok=%v rev=%q", ok, rev)
	}

	// All 8 WorkRelation variants.
	workCases := []struct {
		input   string
		targets []string
		want    []string
	}{
		{"trace task workstreams", []string{taskID.String()}, []string{TaskWorkstreamRelation}},
		{"trace workstream episode", []string{wsID.String()}, []string{WorkstreamEpisodeRelation}},
		{"trace episode attempt", []string{epID.String()}, []string{EpisodeAttemptRelation}},
		{"trace workstream attempt", []string{wsID.String()}, []string{WorkstreamEpisodeRelation, EpisodeAttemptRelation}},
		{"trace worktree transition snapshots", []string{wttID.String()}, []string{TransitionFromSnapshotRel, TransitionToSnapshotRel}},
		{"trace operation effects", []string{opID.String() + "@2"}, []string{OperationEffectRelation}},
		{"trace operation binding", []string{opID.String()}, []string{OperationEffectRelation, BindingEffectRelation}},
		{"trace procedure usage", []string{rev1.String(), puseID.String()}, []string{ProcedureUsageRelation}},
		{"trace procedure usage", []string{rev1.String(), puseID.String(), pnegID.String()}, []string{ProcedureUsageRelation, UsageNegativeEvidenceRel}},
		{"trace procedure usage", []string{rev1.String(), puseID.String(), resID.String()}, []string{ProcedureUsageRelation, UsageOutcomeRelation}},
	}
	for _, tc := range workCases {
		rel, err := ParseWorkRelation(tc.input, tc.targets)
		if err != nil || rel == nil {
			t.Fatalf("ParseWorkRelation(%q) failed: rel=%v err=%v", tc.input, rel, err)
		}
		got := rel.Kinds()
		if strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Fatalf("ParseWorkRelation(%q) kinds=%v want=%v", tc.input, got, tc.want)
		}
	}

	// Temporal sub-grammar.
	tq, err := ParseExplicitTemporalQuery("source sequence at most 42", []string{obs1.String()})
	if err != nil || tq == nil || tq.Mode != TemporalSequence || tq.Qualifier.Sequence != 42 {
		t.Fatalf("source sequence parse failed: %+v err=%v", tq, err)
	}
	tq, err = ParseExplicitTemporalQuery("event time between 2026-01-01T00:00:00Z 2026-01-02T00:00:00Z", []string{obs1.String()})
	if err != nil || tq == nil || tq.Mode != TemporalInterval || tq.Qualifier.StartUS >= tq.Qualifier.EndUS {
		t.Fatalf("event time between failed: %+v err=%v", tq, err)
	}
	if _, err := ParseExplicitTemporalQuery("event time between 2026-01-02T00:00:00Z 2026-01-01T00:00:00Z", []string{obs1.String()}); err == nil {
		t.Fatalf("expected error when start >= end")
	}
	tq, err = ParseExplicitTemporalQuery("valid as of 2026-01-01T00:00:00Z", []string{rev1.String()})
	if err != nil || tq == nil || tq.Qualifier.Kind != QualifierValidityAsOf {
		t.Fatalf("valid as of failed: %+v err=%v", tq, err)
	}
	tq, err = ParseExplicitTemporalQuery("compare by validity start", []string{rev1.String(), rev2.String()})
	if err != nil || tq == nil || tq.Shape != AnswerTemporalComparison || tq.Qualifier.Domain != OrderByValidityStart {
		t.Fatalf("compare by validity start failed: %+v err=%v", tq, err)
	}
	if _, err := ParseExplicitTemporalQuery("compare by validity start", []string{rev1.String(), rev1.String()}); err == nil {
		t.Fatalf("compare with duplicate targets must fail")
	}
	tq, err = ParseExplicitTemporalQuery("timeline by source sequence", []string{obs1.String(), obs2.String()})
	if err != nil || tq == nil || tq.Shape != AnswerTimeline || tq.Qualifier.Domain != OrderBySourceSequence {
		t.Fatalf("timeline by source sequence failed: %+v err=%v", tq, err)
	}

	// Count queries.
	cu, err := ParseExplicitCountUnit("count referenced source observations", []string{obs1.String()})
	if err != nil || cu == nil || *cu != CountSourceObservation {
		t.Fatalf("count observations failed: %v err=%v", cu, err)
	}
	cu, err = ParseExplicitCountUnit("count referenced atom revisions", []string{atomID.String(), rev1.String()})
	if err != nil || cu == nil || *cu != CountObjectRevision {
		t.Fatalf("count atom revisions failed: %v err=%v", cu, err)
	}

	// Entity list, @due, history:<file>, @active, workspace specs.
	if topic, ok := EntityListTopic("list entities: sqlite wal"); !ok || topic != "sqlite wal" {
		t.Fatalf("EntityListTopic failed: %q %v", topic, ok)
	}
	if !IsDueQuery(" @due ") {
		t.Fatalf("IsDueQuery failed")
	}
	if file, ok := ParseHistoryQuery("history:internal/search/rank.go"); !ok || file != "internal/search/rank.go" {
		t.Fatalf("ParseHistoryQuery failed: %q %v", file, ok)
	}
	ws, err := ParseWorkspaceSpec("@active")
	if err != nil || ws.Kind != WorkspaceActive {
		t.Fatalf("@active workspace failed: %+v err=%v", ws, err)
	}
	// Canonical prefix check: atom: valid, mem: rejected!
	if !model.ValidTargetReference(atomID.String()) {
		t.Fatalf("atom: prefix must be valid")
	}
	if model.ValidTargetReference("mem:0194b838-1b7c-7000-8000-000000000001") {
		t.Fatalf("mem: prefix MUST NOT be valid (EverTrace uses atom:)")
	}
}

func TestQueryRedactionAndVerifyProtectedFilters(t *testing.T) {
	var rawKey [security.DeviceKeyLength]byte
	rawKey[0] = 1
	key, err := security.DeviceKeyFromBytes(1, rawKey)
	if err != nil {
		t.Fatalf("DeviceKeyFromBytes: %v", err)
	}

	secret := "sk_live_topsecret_987654321"
	raw := "debug api_key=" + secret + " and repeated token " + secret + " in logs"
	facets := DefaultQueryFacetSet()
	facets.ExactIdentifiers = []string{"keep_safe", secret}
	facets.ConditionLiterals = []string{"repeated " + secret}

	prep, err := PrepareProtectedQuery(raw, facets, key)
	if err != nil {
		t.Fatalf("PrepareProtectedQuery: %v", err)
	}
	if strings.Contains(prep.Text, secret) {
		t.Fatalf("secret leaked into protected query: %q", prep.Text)
	}
	if strings.Count(prep.Text, security.RedactionToken) < 2 {
		t.Fatalf("whole-token repeat of secret must also be redacted: %q", prep.Text)
	}
	if len(prep.Facets.ExactIdentifiers) != 1 || prep.Facets.ExactIdentifiers[0] != "keep_safe" {
		t.Fatalf("secret facet was not stripped cleanly: %v", prep.Facets.ExactIdentifiers)
	}
	if len(prep.Facets.ConditionLiterals) != 0 {
		t.Fatalf("secret condition literal should be stripped: %v", prep.Facets.ConditionLiterals)
	}
	if prep.Facets.ParseStatus != FacetParsePartial {
		t.Fatalf("expected ParseStatus=partial when facets protected, got %s", prep.Facets.ParseStatus)
	}
	if len(prep.ProtectedFacets) != 2 {
		t.Fatalf("expected 2 protected facet records, got %+v", prep.ProtectedFacets)
	}

	// Secret inside ApplicabilityContext text binding MUST fail closed.
	badFacets := DefaultQueryFacetSet()
	badFacets.RecordStates = &RecordStateFilter{
		ApplicabilityContext: &SearchApplicabilityContext{
			Current: model.ConstraintState{
				Bindings: []model.ConstraintBinding{
					{Field: model.FieldPhase, Value: model.TextValue("api_key=" + secret)},
				},
			},
		},
	}
	if _, err := PrepareProtectedQuery("normal query", badFacets, key); err == nil {
		t.Fatalf("expected ErrInvalidQuery when ApplicabilityContext carries a secret")
	}

	// VerifyProtectedFilters: secret in query prefix preserves filter clause -> true.
	inputOK := "api_key=" + secret + "; filter mode=deep source=user"
	_, declared, err := ParseExplicitSearchFilters(inputOK)
	if err != nil {
		t.Fatalf("parse inputOK: %v", err)
	}
	if !VerifyProtectedFilters(inputOK, declared, key) {
		t.Fatalf("VerifyProtectedFilters should pass when filter clause is intact after redaction")
	}

	// VerifyProtectedFilters: mismatched declared filter fails closed -> false.
	wrongMode := config.SearchModeFast
	if VerifyProtectedFilters(inputOK, &ExplicitSearchFilters{Mode: &wrongMode}, key) {
		t.Fatalf("VerifyProtectedFilters must fail closed when declared filter differs")
	}
}

func TestDeterministicHexCursorsAndTamperRejection(t *testing.T) {
	binding := CursorBindingHash("evertrace.test.cursor", []byte("query-binding-v1"))

	// 56-char search cursor
	sc := EncodeSearchCursor(42, 12, binding)
	if len(sc) != 56 {
		t.Fatalf("search cursor len=%d want=56", len(sc))
	}
	frontier, offset, bind16, ok := DecodeSearchCursor(sc)
	if !ok || frontier != 42 || offset != 12 || bind16 != [16]byte(binding[:16]) {
		t.Fatalf("search cursor decode mismatch: ok=%v f=%d o=%d", ok, frontier, offset)
	}
	if _, _, _, ok := DecodeSearchCursor(strings.ToUpper(sc)); ok {
		t.Fatalf("uppercase search cursor must be rejected")
	}
	if _, _, _, ok := DecodeSearchCursor(sc[:54]); ok {
		t.Fatalf("short search cursor must be rejected")
	}

	// 128-char usage cursor
	rev, err := model.ParseRevisionID("0194b838-1b7c-7000-8000-000000000001")
	if err != nil {
		t.Fatalf("parse rev: %v", err)
	}
	uc, err := EncodeUsageCursor(99, rev, binding)
	if err != nil {
		t.Fatalf("EncodeUsageCursor: %v", err)
	}
	if len(uc) != 128 {
		t.Fatalf("usage cursor len=%d want=128", len(uc))
	}
	gotRev, ok := DecodeUsageCursor(uc, 99, binding)
	if !ok || gotRev != rev {
		t.Fatalf("usage cursor decode mismatch: ok=%v rev=%q", ok, gotRev)
	}
	if _, ok := DecodeUsageCursor(uc, 100, binding); ok {
		t.Fatalf("frontier tamper must be rejected")
	}
	otherBinding := CursorBindingHash("evertrace.test.cursor", []byte("other"))
	if _, ok := DecodeUsageCursor(uc, 99, otherBinding); ok {
		t.Fatalf("binding hash tamper must be rejected")
	}
	if _, ok := DecodeUsageCursor(strings.ToUpper(uc), 99, binding); ok {
		t.Fatalf("uppercase usage cursor must be rejected")
	}
	// Non-zero trailer byte tamper
	tamperedTrailer := uc[:126] + "01"
	if _, ok := DecodeUsageCursor(tamperedTrailer, 99, binding); ok {
		t.Fatalf("non-zero trailer in usage cursor must be rejected")
	}
}
