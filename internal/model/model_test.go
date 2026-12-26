package model

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"evertrace/internal/codec"
)

func TestAll44IDFamiliesAndStrictValidation(t *testing.T) {
	// Verify all 33 prefixed UUIDv7 IDs generate valid canonical lowercase v7 RFC4122 strings.
	prefixedUUIDs := []struct {
		family string
		val    string
		parse  func(string) error
	}{
		{"cap", NewCaptureReceiptID().String(), func(s string) error { _, e := ParseCaptureReceiptID(s); return e }},
		{"outage", NewCaptureOutageIntervalID().String(), func(s string) error { _, e := ParseCaptureOutageIntervalID(s); return e }},
		{"op", NewOperationID().String(), func(s string) error { _, e := ParseOperationID(s); return e }},
		{"se", NewScopeEffectID().String(), func(s string) error { _, e := ParseScopeEffectID(s); return e }},
		{"wb", NewWorkBindingRevisionID().String(), func(s string) error { _, e := ParseWorkBindingRevisionID(s); return e }},
		{"puse", NewProcedureUsageID().String(), func(s string) error { _, e := ParseProcedureUsageID(s); return e }},
		{"pneg", NewProcedureNegativeEvidenceID().String(), func(s string) error { _, e := ParseProcedureNegativeEvidenceID(s); return e }},
		{"sdig", NewSemanticDigestID().String(), func(s string) error { _, e := ParseSemanticDigestID(s); return e }},
		{"srun", NewSemanticDerivationRunID().String(), func(s string) error { _, e := ParseSemanticDerivationRunID(s); return e }},
		{"repo", NewRepositoryID().String(), func(s string) error { _, e := ParseRepositoryID(s); return e }},
		{"wt", NewWorktreeID().String(), func(s string) error { _, e := ParseWorktreeID(s); return e }},
		{"wts", NewWorktreeSnapshotID().String(), func(s string) error { _, e := ParseWorktreeSnapshotID(s); return e }},
		{"wtt", NewWorktreeTransitionID().String(), func(s string) error { _, e := ParseWorktreeTransitionID(s); return e }},
		{"int", NewIntegrationEventID().String(), func(s string) error { _, e := ParseIntegrationEventID(s); return e }},
		{"recreq", NewRecoveryCaptureRequestID().String(), func(s string) error { _, e := ParseRecoveryCaptureRequestID(s); return e }},
		{"rec", NewRecoveryBundleID().String(), func(s string) error { _, e := ParseRecoveryBundleID(s); return e }},
		{"recapp", NewRecoveryApplicationID().String(), func(s string) error { _, e := ParseRecoveryApplicationID(s); return e }},
		{"task", NewTaskID().String(), func(s string) error { _, e := ParseTaskID(s); return e }},
		{"ws", NewWorkstreamID().String(), func(s string) error { _, e := ParseWorkstreamID(s); return e }},
		{"lane", NewExecutionLaneID().String(), func(s string) error { _, e := ParseExecutionLaneID(s); return e }},
		{"ep", NewWorkEpisodeID().String(), func(s string) error { _, e := ParseWorkEpisodeID(s); return e }},
		{"burst", NewOperationBurstID().String(), func(s string) error { _, e := ParseOperationBurstID(s); return e }},
		{"att", NewAttemptID().String(), func(s string) error { _, e := ParseAttemptID(s); return e }},
		{"cmp", NewCompetingAttemptGroupID().String(), func(s string) error { _, e := ParseCompetingAttemptGroupID(s); return e }},
		{"result", NewResultEvidenceID().String(), func(s string) error { _, e := ParseResultEvidenceID(s); return e }},
		{"atom", NewAtomID().String(), func(s string) error { _, e := ParseAtomID(s); return e }},
		{"proc", NewProcedureID().String(), func(s string) error { _, e := ParseProcedureID(s); return e }},
		{"proposal", NewRevisionProposalID().String(), func(s string) error { _, e := ParseRevisionProposalID(s); return e }},
		{"coremem", NewCoreMembershipID().String(), func(s string) error { _, e := ParseCoreMembershipID(s); return e }},
		{"art", NewWorkArtifactID().String(), func(s string) error { _, e := ParseWorkArtifactID(s); return e }},
		{"dup", NewDuplicateGroupID().String(), func(s string) error { _, e := ParseDuplicateGroupID(s); return e }},
		{"need", NewRecallNeedID().String(), func(s string) error { _, e := ParseRecallNeedID(s); return e }},
		{"present", NewPresentationAttemptID().String(), func(s string) error { _, e := ParsePresentationAttemptID(s); return e }},
	}
	if len(prefixedUUIDs) != 33 {
		t.Fatalf("expected 33 prefixed UUIDv7 families, got %d", len(prefixedUUIDs))
	}
	for _, tc := range prefixedUUIDs {
		if !strings.HasPrefix(tc.val, tc.family+":") {
			t.Fatalf("%s missing prefix: %s", tc.family, tc.val)
		}
		if err := tc.parse(tc.val); err != nil {
			t.Fatalf("parse %s (%s) failed: %v", tc.family, tc.val, err)
		}
		// Uppercase must fail
		if err := tc.parse(tc.family + ":" + strings.ToUpper(strings.TrimPrefix(tc.val, tc.family+":"))); !errors.Is(err, ErrNonCanonicalUUID) {
			t.Fatalf("uppercase %s got %v, want ErrNonCanonicalUUID", tc.family, err)
		}
	}

	// AtomID MUST reject mem: prefix, UUIDv4, and non-RFC variant.
	validU7 := uuid.Must(uuid.NewV7())
	if _, err := ParseAtomID("mem:" + validU7.String()); !errors.Is(err, ErrWrongIDFamily) {
		t.Fatalf("mem: got %v, want ErrWrongIDFamily", err)
	}
	if _, err := ParseAnyPublicID("mem:" + validU7.String()); !errors.Is(err, ErrUnknownIDFamily) {
		t.Fatalf("AnyPublicID mem: got %v, want ErrUnknownIDFamily", err)
	}
	v4 := uuid.New()
	if _, err := ParseAtomID("atom:" + v4.String()); !errors.Is(err, ErrWrongUUIDVersion) {
		t.Fatalf("UUIDv4 got %v, want ErrWrongUUIDVersion", err)
	}
	badVar := validU7
	badVar[8] = (badVar[8] & 0x3f) | 0xc0 // Microsoft variant, not RFC4122
	if _, err := ParseAtomID("atom:" + badVar.String()); !errors.Is(err, ErrWrongUUIDVariant) {
		t.Fatalf("bad variant got %v, want ErrWrongUUIDVariant", err)
	}

	// Active + legacy-public prefixed 64-hex digest IDs.
	d := [32]byte{0xab, 0xcd}
	hex64 := strings.TrimPrefix(SourceObservationIDFromDigest(d).String(), "obs:")
	digests := []struct {
		family string
		val    string
		parse  func(string) error
	}{
		{"obs", SourceObservationIDFromDigest(d).String(), func(s string) error { _, e := ParseSourceObservationID(s); return e }},
		{"occ", HostOccurrenceIDFromDigest(d).String(), func(s string) error { _, e := ParseHostOccurrenceID(s); return e }},
		{"src", SourceReceiptIDFromDigest(d).String(), func(s string) error { _, e := ParseSourceReceiptID(s); return e }},
		{"wiki", "wiki:" + hex64, func(s string) error { _, e := ParseAnyPublicID(s); return e }},
		{"core", "core:" + hex64, func(s string) error { _, e := ParseAnyPublicID(s); return e }},
		{"scenario", "scenario:" + hex64, func(s string) error { _, e := ParseAnyPublicID(s); return e }},
		{"cas", CasIDFromDigest(d).String(), func(s string) error { _, e := ParseCasID(s); return e }},
	}
	if len(digests) != 7 {
		t.Fatalf("expected 7 digest families, got %d", len(digests))
	}
	for _, tc := range digests {
		if err := tc.parse(tc.val); err != nil {
			t.Fatalf("parse digest %s failed: %v", tc.family, err)
		}
		if err := tc.parse(tc.family + ":" + strings.ToUpper(strings.TrimPrefix(tc.val, tc.family+":"))); !errors.Is(err, ErrInvalidDigestID) {
			t.Fatalf("uppercase digest %s got %v, want ErrInvalidDigestID", tc.family, err)
		}
		if _, err := ParseAnyPublicID(tc.val); err != nil {
			t.Fatalf("AnyPublicID(%s) failed: %v", tc.val, err)
		}
	}

	// 3 bare UUIDv7 IDs.
	if err := NewJobID().Validate(); err != nil {
		t.Fatal(err)
	}
	if err := NewRequestID().Validate(); err != nil {
		t.Fatal(err)
	}
	if err := NewRevisionID().Validate(); err != nil {
		t.Fatal(err)
	}

	// Non-public prefixed families excluded from AnyPublicID.
	for _, nonPub := range []string{
		NewProcedureUsageID().String(),
		NewProcedureNegativeEvidenceID().String(),
		NewRecallNeedID().String(),
		NewPresentationAttemptID().String(),
	} {
		if _, err := ParseAnyPublicID(nonPub); !errors.Is(err, ErrUnknownIDFamily) {
			t.Fatalf("non-public %s should fail AnyPublicID, got %v", nonPub, err)
		}
	}
}

func TestCompositeReferences(t *testing.T) {
	op := NewOperationID()
	ref := FormatNumberedRevision(op, 7)
	gotID, gotRev, err := ParseOperationRevision(ref)
	if err != nil || gotID != op || gotRev != 7 {
		t.Fatalf("ParseOperationRevision = (%v, %d, %v)", gotID, gotRev, err)
	}
	if _, _, err := ParseOperationRevision(op.String() + "@0"); err == nil {
		t.Fatal("expected @0 rejected")
	}
	if _, _, err := ParseOperationRevision(op.String() + "@01"); err == nil {
		t.Fatal("expected leading zero @01 rejected")
	}

	obs := SourceObservationIDFromDigest([32]byte{1})
	spanHex := strings.Repeat("a", 64)
	candStr := obs.String() + ":1:" + spanHex
	cand, err := ParseEvidenceCandidateRef(candStr)
	if err != nil || cand.ObservationID != obs || cand.CanonicalizationVersion != 1 || cand.SpanHash != spanHex {
		t.Fatalf("ParseEvidenceCandidateRef = (%+v, %v)", cand, err)
	}
	if _, err := ParseEvidenceCandidateRef(obs.String() + ":01:" + spanHex); err == nil {
		t.Fatal("expected leading zero version rejected")
	}
	if !ValidTargetReference(candStr) {
		t.Fatal("expected candidate ref accepted by ValidTargetReference")
	}

	obs2 := SourceObservationIDFromDigest([32]byte{2})
	srcTarget := SemanticJobTarget{FirstObservationID: obs, LastObservationID: obs2}
	encoded, err := srcTarget.Encode()
	if err != nil || encoded != "source:v1:"+obs.String()+"/"+obs2.String() {
		t.Fatalf("Encode = (%q, %v)", encoded, err)
	}
	parsed, err := ParseSemanticJobTarget(encoded)
	if err != nil || parsed != srcTarget {
		t.Fatalf("ParseSemanticJobTarget = (%+v, %v)", parsed, err)
	}
	rev := NewRevisionID()
	epParsed, err := ParseSemanticJobTarget(rev.String())
	if err != nil || epParsed.EpisodeRevision == nil || *epParsed.EpisodeRevision != rev {
		t.Fatalf("episode target parse = (%+v, %v)", epParsed, err)
	}
}

func TestErrorCodesScopeTrustMcpAndTimestamps(t *testing.T) {
	if len(AllErrorCodes) != 13 {
		t.Fatalf("expected 13 error codes, got %d", len(AllErrorCodes))
	}
	for _, code := range AllErrorCodes {
		if _, err := ParseErrorCode(string(code)); err != nil {
			t.Fatalf("code %q invalid: %v", code, err)
		}
	}
	if _, err := ParseErrorCode("bogus"); err == nil {
		t.Fatal("expected bogus error code rejected")
	}

	repo := NewRepositoryID()
	wt := NewWorktreeID()
	task := NewTaskID()
	g, r, w, tk := GlobalScope(), RepositoryScope(repo), WorktreeScope(repo, wt), TaskScope(task)
	if !(tk.Specificity() > w.Specificity() && w.Specificity() > r.Specificity() && r.Specificity() > g.Specificity()) {
		t.Fatal("scope specificity must be Task(4)>Worktree(3)>Repository(2)>Global(1)")
	}
	if !g.Contains(r) || !r.Contains(w) || w.Contains(r) || r.Contains(tk) {
		t.Fatal("scope containment invariant failed")
	}

	// Scope JSON round-trip
	raw, err := codec.MarshalCanonical(w)
	if err != nil {
		t.Fatal(err)
	}
	var decodedScope Scope
	if err := codec.UnmarshalStrict(raw, &decodedScope); err != nil || decodedScope != w {
		t.Fatalf("scope roundtrip = (%+v, %v)", decodedScope, err)
	}

	// TrustEvidence
	te := TrustEvidence{State: TrustTrusted, CanonicalRepositoryPath: "/home/xu/repo", EvidenceRefs: []string{"ev:1"}}
	if err := te.Validate(); err != nil {
		t.Fatalf("TrustEvidence.Validate: %v", err)
	}
	if err := (TrustEvidence{State: TrustState("bogus")}).Validate(); err == nil {
		t.Fatal("expected invalid trust state rejected")
	}

	// McpToolInput defaults workspace to @active and refs to [], and rejects
	// unknown fields, invalid actions, and explicit JSON nulls.
	var mcp McpToolInput
	if err := codec.UnmarshalStrict([]byte(`{"action":"search","input":"q"}`), &mcp); err != nil {
		t.Fatalf("McpToolInput unmarshal: %v", err)
	}
	if mcp.Workspace != "@active" || mcp.Refs == nil || len(mcp.Refs) != 0 || mcp.Validate() != nil {
		t.Fatalf("unexpected mcp=%+v", mcp)
	}
	for _, bad := range []string{
		`null`,
		`{"action":"forget","input":"q"}`,
		`{"action":null,"input":"q"}`,
		`{"action":"search","input":null}`,
		`{"action":"search","workspace":null,"input":"q"}`,
		`{"action":"search","refs":null,"input":"q"}`,
		`{"action":"search","refs":["atom:1",null],"input":"q"}`,
		`{"action":"search","workspace":123,"input":"q"}`,
		`{"action":"search","refs":"atom:1","input":"q"}`,
		`{"action":"search","input":"q","admin":true}`,
	} {
		var rejected McpToolInput
		if err := codec.UnmarshalStrict([]byte(bad), &rejected); err == nil {
			t.Fatalf("expected McpToolInput unmarshal rejection for %s, got %+v", bad, rejected)
		}
	}
	var emptyWS McpToolInput
	if err := codec.UnmarshalStrict([]byte(`{"action":"search","workspace":"","input":"q"}`), &emptyWS); err != nil {
		t.Fatalf("unmarshal empty workspace: %v", err)
	}
	if emptyWS.Workspace != "" || emptyWS.Validate() == nil {
		t.Fatalf("empty workspace must not default to @active and must fail Validate(), got %+v", emptyWS)
	}

	// Timestamp precision and clock skew
	if err := ValidateTimestampPair(200, 100, nil); err == nil {
		t.Fatal("future event_time_us without provenance must fail")
	}
	prov := &EventTimeProvenance{Kind: EventTimeSourceTimestamp, UTCOffsetSeconds: 28800, PrecisionUS: 1000}
	if err := ValidateTimestampPair(2_000_000, 1_000_000, prov); err != nil {
		t.Fatalf("future event_time_us with provenance should pass: %v", err)
	}
	if err := ValidateTimestampPair(2_000_001, 1_000_000, prov); err == nil {
		t.Fatal("unaligned precision_us must fail")
	}
	if err := ValidateTimestampPair(2_000_000, 1_000_000, &EventTimeProvenance{Kind: EventTimeSourceTimestamp, PrecisionUS: 500}); err == nil {
		t.Fatal("non-power-of-10 precision_us must fail")
	}
	if err := ValidateTimestampPair(1_000, 2_000, &EventTimeProvenance{Kind: EventTimeRecordedAtFallback}); err == nil {
		t.Fatal("recorded_at_fallback with unequal timestamps must fail")
	}
}

func TestConstraintKleene3ValuedAndLLMSanitizer(t *testing.T) {
	empty := ConstraintState{}
	// Exists(missing) MUST evaluate to TruthUnknown!
	if got := ConstraintExists(FieldPhaseKind).Evaluate(empty, nil); got != TruthUnknown || got.AllowsEnforcement() {
		t.Fatalf("Exists(missing) = %v, want TruthUnknown", got)
	}
	// Kleene absorbing values: False && Unknown == False, True || Unknown == True, !Unknown == Unknown
	if TruthFalse.And(TruthUnknown) != TruthFalse {
		t.Fatal("False && Unknown must be False")
	}
	if TruthTrue.Or(TruthUnknown) != TruthTrue {
		t.Fatal("True || Unknown must be True")
	}
	if TruthUnknown.Not() != TruthUnknown {
		t.Fatal("!Unknown must be Unknown")
	}

	cur := ConstraintState{Bindings: []ConstraintBinding{
		{Field: FieldPhaseKind, Value: TextValue("verify")},
		{Field: FieldRevisionActive, Value: BoolValue(true)},
		{Field: FieldVerifierState, Value: TextValue("passed")},
	}}
	prev := ConstraintState{Bindings: []ConstraintBinding{
		{Field: FieldPhaseKind, Value: TextValue("implement")},
		{Field: FieldVerifierState, Value: TextValue("failed")},
	}}
	expr := ConstraintAll(
		ConstraintEq(FieldRevisionActive, BoolValue(true)),
		ConstraintTransitioned(FieldVerifierState, TextValue("failed"), TextValue("passed")),
		ConstraintExists(FieldPhaseKind),
	)
	if got := expr.Evaluate(cur, &prev); got != TruthTrue || !got.AllowsEnforcement() {
		t.Fatalf("expected TruthTrue, got %v", got)
	}

	// RevisionActive only accepts Boolean; other 14 fields only accept Text.
	if ConstraintEq(FieldRevisionActive, TextValue("true")).Validate() == nil {
		t.Fatal("revision_active must reject Text value")
	}
	if ConstraintEq(FieldPhaseKind, BoolValue(true)).Validate() == nil {
		t.Fatal("phase_kind must reject Boolean value")
	}

	// LLM whitelist sanitizer: allows phase_kind, verifier_state, revision_active; downgrades others.
	okApp := ApplicabilityConstraint(ConstraintIn(FieldPhaseKind, TextValue("verify"), TextValue("implement")))
	sanitizedOK := SanitizeLLMApplicability(okApp)
	if sanitizedOK.Kind != ApplicabilityKindConstraint || sanitizedOK.Constraint.Values[0].Text != "implement" {
		t.Fatalf("expected normalized constraint kept, got %+v", sanitizedOK)
	}
	badApp := ApplicabilityConstraint(ConstraintEq(FieldToolchain, TextValue("go")))
	if got := SanitizeLLMApplicability(badApp); got.Kind != ApplicabilityKindAlways {
		t.Fatalf("expected toolchain downgraded to Always, got %+v", got)
	}
	badProc := SanitizeLLMProcedureConstraint(ConstraintEq(FieldPhaseKind, TextValue("invented_phase")), true)
	if !badProc.Equal(DefaultProcedureConstraintExpr(true)) {
		t.Fatalf("expected invalid phase_kind sanitized to revision_active=true, got %+v", badProc)
	}
}

func TestAtomMatrixNormativeKeyAndFutureCue(t *testing.T) {
	obs := SourceObservationIDFromDigest([32]byte{9})
	repo := NewRepositoryID()
	task := NewTaskID()
	propID := NewRevisionProposalID()
	propRev := NewRevisionID()
	supportRev := NewRevisionID()
	accRef := "web-accept-1"

	val := AtomValue{
		Text:      "Always run race tests before committing.",
		Subject:   "testing",
		Predicate: "requires",
	}
	valHash, err := val.ExactHash()
	if err != nil {
		t.Fatal(err)
	}

	// NormativeKey excludes natural-language text.
	a1 := Atom{
		AtomID:                      NewAtomID(),
		RevisionID:                  NewRevisionID(),
		Kind:                        AtomKindConstraint,
		EpistemicStatus:             EpistemicNotApplicable,
		LifecycleStatus:             AtomLifecycleActive,
		Authority:                   AuthorityUserExplicit,
		Value:                       val,
		Scope:                       GlobalScope(),
		ConditionIRVersion:          1,
		ApplicabilityExpr:           ApplicabilityAlways(),
		ValidityInterval:            ValidityInterval{ValidFromUS: 100},
		Provenance:                  codec.NonNilSlice[AtomProvenance]{ProvenanceUserAsserted},
		UserAuthorizationProvenance: &UserAuthorizationProvenance{Mode: UserAuthWebAcceptance, UserSourceObservationRef: obs, SourceMessageHash: [32]byte{1}, ExactValueHash: valHash, AuthorizedScopeCeiling: GlobalScope(), AcceptanceEventRef: &accRef},
		SourceObservationRefs:       codec.NonNilSlice[SourceObservationID]{obs},
		SupportsRevisionRefs:        codec.NonNilSlice[RevisionID]{supportRev},
		AcceptedProposalID:          &propID,
		AcceptedProposalRevisionID:  &propRev,
		CreatedAtUS:                 100,
	}
	if err := a1.Validate(); err != nil {
		t.Fatalf("valid global always web_acceptance atom failed: %v", err)
	}
	a2 := a1
	a2.Value.Text = "Different wording for the exact same normative constraint."
	if !NormativeKeyFromAtom(a1).Equal(NormativeKeyFromAtom(a2)) {
		t.Fatal("NormativeKey must ignore natural-language text")
	}

	// Global + Always rejected for AgentInferred.
	badGlobal := a1
	badGlobal.Authority = AuthorityAgentInferred
	badGlobal.UserAuthorizationProvenance = nil
	if badGlobal.Validate() == nil {
		t.Fatal("Global + Always must fail for AgentInferred")
	}

	// Supported rejected for AgentInferred.
	badSupported := Atom{
		AtomID:                NewAtomID(),
		RevisionID:            NewRevisionID(),
		Kind:                  AtomKindFact,
		EpistemicStatus:       EpistemicSupported,
		LifecycleStatus:       AtomLifecycleActive,
		Authority:             AuthorityAgentInferred,
		Value:                 val,
		Scope:                 RepositoryScope(repo),
		ConditionIRVersion:    1,
		ApplicabilityExpr:     ApplicabilityAlways(),
		ValidityInterval:      ValidityInterval{ValidFromUS: 100},
		Provenance:            codec.NonNilSlice[AtomProvenance]{ProvenanceObservedExec},
		SourceObservationRefs: codec.NonNilSlice[SourceObservationID]{obs},
		EvidenceRefs:          codec.NonNilSlice[string]{"ev:1"},
		CreatedAtUS:           100,
	}
	if badSupported.Validate() == nil {
		t.Fatal("AgentInferred cannot be Supported")
	}
	badSupported.Authority = AuthorityObjectiveEvidence
	if err := badSupported.Validate(); err != nil {
		t.Fatalf("ObjectiveEvidence Supported atom failed: %v", err)
	}

	// FutureCueContract compilation from active normative WebAcceptance atom.
	cueAtom := a1
	cueAtom.Scope = TaskScope(task)
	cueAtom.UserAuthorizationProvenance = &UserAuthorizationProvenance{
		Mode: UserAuthWebAcceptance, UserSourceObservationRef: obs,
		SourceMessageHash: [32]byte{1}, ExactValueHash: valHash,
		AuthorizedScopeCeiling: TaskScope(task), AcceptanceEventRef: &accRef,
	}
	cueAtom.ApplicabilityExpr = ApplicabilityConstraint(ConstraintEq(FieldPhaseKind, TextValue("verify")))
	cueAtom.FutureCueLifecycleExprs = &FutureCueLifecycleExprs{
		SuppressExpr: ConstraintEq(FieldVerifierState, TextValue("passed")),
		ResolveExpr:  ConstraintEq(FieldPhaseKind, TextValue("deliver")),
	}
	cueAtom.SupportsRevisionRefs = nil
	contract, diag, ok := CompileAtomFutureCue(cueAtom, true, nil, 10)
	if !ok || diag != "" {
		t.Fatalf("CompileAtomFutureCue failed: diag=%s", diag)
	}
	if contract.EvaluateMatch(ConstraintState{Bindings: []ConstraintBinding{{Field: FieldPhaseKind, Value: TextValue("verify")}}}, nil) != TruthTrue {
		t.Fatal("expected contract match true")
	}
}

func TestProcedureFSMUsageAndProposalUserImmunity(t *testing.T) {
	// 1. Procedure 6-state FSM
	procRevID := NewRevisionID()
	ev1 := ProcedureStateEvent{
		StateEventID:        NewRevisionID(),
		ProcedureRevisionID: procRevID,
		ToState:             ProcedureActiveProbationary,
		Reason:              ProcReasonAccepted,
		EvidenceRefs:        codec.NonNilSlice[string]{"obs:1"},
		CreatedAtUS:         100,
	}
	if err := ev1.Validate(); err != nil {
		t.Fatalf("initial state event: %v", err)
	}
	fromProb := ProcedureActiveProbationary
	evHoldMissingResume := ProcedureStateEvent{
		StateEventID:        NewRevisionID(),
		ProcedureRevisionID: procRevID,
		FromState:           &fromProb,
		ToState:             ProcedureReviewHold,
		Reason:              ProcReasonSupportPending,
		EvidenceRefs:        codec.NonNilSlice[string]{"obs:1"},
		CreatedAtUS:         200,
	}
	if evHoldMissingResume.Validate() == nil {
		t.Fatal("review_hold without resume_state must fail")
	}
	evHoldMissingResume.ResumeState = &fromProb
	if err := evHoldMissingResume.Validate(); err != nil {
		t.Fatalf("valid review_hold failed: %v", err)
	}

	// 2. Defer capped at Returned
	usage := ProcedureUsageRevision{
		ProcedureUsageID:          NewProcedureUsageID(),
		UsageRevisionID:           NewRevisionID(),
		RevisionGeneration:        1,
		ProcedureRevisionID:       procRevID,
		TaskID:                    NewTaskID(),
		WorkstreamID:              NewWorkstreamID(),
		ExposureEpisodeRevisionID: NewRevisionID(),
		DecisionBoundaryRef:       "boundary:1",
		RouteDecision:             RouteDecisionDefer,
		Stage:                     UsageStageClaimed,
		CorrelationState:          ProcCorrelationResolved,
		Eligible:                  ProcTruthTrue,
		ActionAligned:             ProcTruthUnknown,
		VerifierAligned:           ProcTruthUnknown,
		OutcomeSupported:          ProcTruthUnknown,
		LocalContext:              ProcedureLocalContext{Phase: UsagePhaseAtEntry},
		SourceWatermark:           1,
		EvidenceRefs:              codec.NonNilSlice[string]{"obs:1"},
		CreatedAtUS:               100,
	}
	if usage.Validate() == nil {
		t.Fatal("Defer past Returned must fail")
	}
	usage.Stage = UsageStageReturned
	if err := usage.Validate(); err != nil {
		t.Fatalf("Defer at Returned should pass: %v", err)
	}

	// 3. ConfirmedHarm ONLY on DeterministicReparseMismatch
	if _, ok := ClassifyConfirmedHarmFromFailures([]*ResultFailure{{Kind: ResultFailureParser, Code: string(ParserFailureMetricParseFailed)}}); ok {
		t.Fatal("parser failure must not trigger ConfirmedHarm")
	}
	fact, ok := ClassifyConfirmedHarmFromFailures([]*ResultFailure{{Kind: ResultFailureVerifier, Code: string(VerifierFailureDeterministicReparseMismatch)}})
	if !ok || DeriveNegativeClassification(fact, false, false).Level != ProcNegativeConfirmedHarm {
		t.Fatal("DeterministicReparseMismatch must classify as ConfirmedHarm")
	}

	// 4. Proposal User immunity & Deferred -> Pending resurrection
	repo := NewRepositoryID()
	obs := SourceObservationIDFromDigest([32]byte{5})
	draft := AtomDraft{
		Kind:                  AtomKindFact,
		EpistemicStatus:       EpistemicUnverified,
		Value:                 AtomValue{Text: "User durable observation", Subject: "repo", Predicate: "uses"},
		Scope:                 RepositoryScope(repo),
		ApplicabilityExpr:     ApplicabilityAlways(),
		ValidityInterval:      ValidityInterval{ValidFromUS: 100},
		Provenance:            codec.NonNilSlice[AtomProvenance]{ProvenanceUserAsserted},
		SourceObservationRefs: codec.NonNilSlice[SourceObservationID]{obs},
		EvidenceRefs:          codec.NonNilSlice[string]{"ev:1"},
	}
	userProp := RevisionProposal{
		ProposalID:         NewRevisionProposalID(),
		ProposalRevisionID: NewRevisionID(),
		TargetKind:         ProposalTargetAtom,
		Operation:          ProposalOpCreate,
		Payload:            ProposalPayload{Kind: ProposalTargetAtom, Atom: &AtomProposalPayload{Operation: ProposalOpCreate, Draft: &draft}},
		EvidenceRefs:       codec.NonNilSlice[string]{"ev:1"},
		SourceCohortRefs:   codec.NonNilSlice[string]{"sdig:1"},
		Eligibility:        EligibilityManualRequired,
		Status:             ProposalStatusPending,
		CreatedBy:          ProposalCreatedByUser,
		CreatedAtUS:        100,
	}
	if err := userProp.Seal(); err != nil {
		t.Fatal(err)
	}
	if err := userProp.Validate(); err != nil {
		t.Fatalf("userProp.Validate: %v", err)
	}
	// Strict JSON round-trip of RevisionProposal (including adjacently tagged ProposalPayload).
	propWire, err := codec.MarshalCanonical(userProp)
	if err != nil {
		t.Fatalf("marshal userProp: %v", err)
	}
	var propDecoded RevisionProposal
	if err := codec.UnmarshalStrict(propWire, &propDecoded); err != nil {
		t.Fatalf("unmarshal userProp: %v", err)
	}
	if err := propDecoded.Validate(); err != nil {
		t.Fatalf("decoded userProp.Validate: %v", err)
	}

	// deep_dream_* and dream_mechanical_* MUST be blocked on User proposals!
	for _, reason := range []string{"deep_dream_cleanup", MechanicalForgettingExpiredReason} {
		r := reason
		revTime := int64(200)
		next := userProp
		next.ParentProposalRevisionID = &userProp.ProposalRevisionID
		next.ProposalRevisionID = NewRevisionID()
		next.Status = ProposalStatusRejected
		next.ReviewReason = &r
		next.ReviewedAtUS = &revTime
		if userProp.ValidateSuccessor(next) == nil {
			t.Fatalf("User proposal must be immune to %s", reason)
		}
	}

	// Deferred -> Pending resurrection requires new evidence + cleared waiting_on
	agentProp := userProp
	agentProp.CreatedBy = ProposalCreatedByAgent
	revTime := int64(200)
	deferred := agentProp
	deferred.ParentProposalRevisionID = &agentProp.ProposalRevisionID
	deferred.ProposalRevisionID = NewRevisionID()
	deferred.Status = ProposalStatusDeferred
	deferred.WaitingOn = codec.NonNilSlice[ProposalWaitingOn]{WaitingOnNewEvidence}
	deferred.ReviewedAtUS = &revTime
	if err := agentProp.ValidateSuccessor(deferred); err != nil {
		t.Fatalf("defer failed: %v", err)
	}
	revivedNoNewEv := deferred
	revivedNoNewEv.ParentProposalRevisionID = &deferred.ProposalRevisionID
	revivedNoNewEv.ProposalRevisionID = NewRevisionID()
	revivedNoNewEv.Status = ProposalStatusPending
	revivedNoNewEv.WaitingOn = nil
	revivedNoNewEv.ReviewedAtUS = nil
	if deferred.ValidateSuccessor(revivedNoNewEv) == nil {
		t.Fatal("Deferred -> Pending without new evidence must fail")
	}
	revivedWithEv := revivedNoNewEv
	revivedWithEv.EvidenceRefs = codec.NonNilSlice[string]{"ev:1", "ev:2"}
	if err := deferred.ValidateSuccessor(revivedWithEv); err != nil {
		t.Fatalf("Deferred -> Pending with new evidence should pass: %v", err)
	}
}

func TestWorkEpisode2048AndSemanticDigestV2(t *testing.T) {
	obsRefs := make(codec.NonNilSlice[SourceObservationID], MaxSourceObservationRefs)
	for i := range obsRefs {
		var d [32]byte
		d[0] = byte(i >> 8)
		d[1] = byte(i & 0xff)
		obsRefs[i] = SourceObservationIDFromDigest(d)
	}
	ep := WorkEpisode{
		EpisodeID:          NewWorkEpisodeID(),
		RevisionID:         NewRevisionID(),
		RevisionGeneration: 1,
		TaskID:             NewTaskID(),
		WorkstreamID:       NewWorkstreamID(),
		PhaseContract: PhaseContract{
			LocalGoal:               "Implement Go v2 core",
			PhaseKind:               PhaseImplement,
			PhaseLabel:              "impl",
			AcceptanceBoundary:      "go test -race",
			ExpectedStateTransition: "packages pass",
		},
		LifecycleStatus:       EpisodeOpen,
		BoundaryStatus:        BoundaryProvisional,
		SourceWatermark:       10,
		SemanticWatermark:     0,
		PendingSemanticDelta:  &PendingSemanticInterval{AfterWatermark: 0, ThroughWatermark: 10},
		CaptureSummary:        DefaultCaptureSummary(),
		SourceObservationRefs: obsRefs,
	}
	if err := ep.Validate(); err != nil {
		t.Fatalf("episode with 2048 obs refs failed: %v", err)
	}
	ep.SourceObservationRefs = append(ep.SourceObservationRefs, SourceObservationIDFromDigest([32]byte{0xff}))
	if ep.Validate() == nil {
		t.Fatal("episode with 2049 obs refs must fail")
	}

	// SemanticDigest v2
	epID := ep.EpisodeID
	epRev := ep.RevisionID
	taskID := ep.TaskID
	toWM := uint64(10)
	confWM := uint64(10)
	score := uint8(85)
	approach := "Built packages cleanly"
	sd := SemanticDigest{
		SemanticDigestID:             NewSemanticDigestID(),
		EpisodeID:                    &epID,
		EpisodeRevisionID:            &epRev,
		TaskID:                       &taskID,
		FromWatermark:                0,
		ToWatermark:                  toWM,
		EpisodeSourceWatermark:       &toWM,
		EpisodeConfirmationWatermark: &confWM,
		Trigger:                      DigestTriggerEpisodeFinal,
		SelectedDirectRefs:           codec.NonNilSlice[string]{"obs:1"},
		Application: SemanticDigestApplication{
			ProgressDelta: codec.NonNilSlice[SemanticStructuredDelta]{{Label: "done", Value: "all green", DirectRefs: codec.NonNilSlice[string]{"obs:1"}}},
			Completeness:  CompletenessComplete,
			Approach:      &approach,
			OutcomeScore:  &score,
		},
		ModelID:           "test-model",
		PromptHash:        [32]byte{1},
		SchemaVersion:     SingleHopSchemaVersion,
		AlgorithmRevision: "v2",
		CreatedAtUS:       1000,
		Status:            DigestStatusLLMEnriched,
	}
	fp, err := sd.RecomputeJobFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	sd.JobFingerprint = fp
	if err := sd.Validate(); err != nil {
		t.Fatalf("SemanticDigest v2 Validate: %v", err)
	}
}

func TestSuppressionKeyDeepCloneConstraintOrderAndQuotaIsZero(t *testing.T) {
	// 1. ProposalSuppressionKey comparability and String() format ("v2:<fp>:<ch>:<base|none>").
	baseRev := NewRevisionID()
	pNoBase := RevisionProposal{
		Fingerprint:      [32]byte{0x01},
		SourceCohortHash: [32]byte{0x02},
	}
	pWithBase := pNoBase
	pWithBase.BaseRevisionID = &baseRev
	kNone := pNoBase.SuppressionKey()
	kBase := pWithBase.SuppressionKey()
	if kNone == kBase {
		t.Fatal("suppression keys with different BaseRevisionID must differ")
	}
	if !strings.HasPrefix(kNone.String(), "v2:01") || !strings.HasSuffix(kNone.String(), ":none") {
		t.Fatalf("unexpected kNone.String(): %s", kNone.String())
	}
	if !strings.HasSuffix(kBase.String(), ":"+baseRev.String()) {
		t.Fatalf("unexpected kBase.String(): %s", kBase.String())
	}
	seen := map[ProposalSuppressionKey]struct{}{kNone: {}, kBase: {}}
	if len(seen) != 2 {
		t.Fatalf("expected 2 distinct map keys, got %d", len(seen))
	}

	// 2. Deep Clone on AtomDraft, ProcedureDraft, and ProposalPayload prevents aliasing.
	obj := "orig"
	until := int64(999)
	atomDraft := AtomDraft{
		Kind:            AtomKindConstraint,
		EpistemicStatus: EpistemicNotApplicable,
		Value: AtomValue{
			Text:       "orig text",
			Subject:    "sub",
			Predicate:  "pred",
			Object:     &obj,
			Qualifiers: codec.NonNilSlice[SemanticQualifier]{{Name: "k", Value: "v"}},
		},
		ApplicabilityExpr: ApplicabilityConstraint(ConstraintAll(
			ConstraintIn(FieldPhaseKind, TextValue("plan"), TextValue("verify")),
			ConstraintNot(ConstraintEq(FieldRevisionActive, BoolValue(false))),
		)),
		FutureCueLifecycleExprs: &FutureCueLifecycleExprs{
			SuppressExpr: ConstraintExists(FieldPhase),
			ResolveExpr:  ConstraintChanged(FieldVerifierState),
		},
		ValidityInterval: ValidityInterval{ValidFromUS: 10, ValidUntilUS: &until},
		EvidenceRefs:     codec.NonNilSlice[string]{"obs:1"},
	}
	atomPayload := ProposalPayload{
		Kind: ProposalTargetAtom,
		Atom: &AtomProposalPayload{
			Operation:          ProposalOpMerge,
			Draft:              &atomDraft,
			MergedRevisionRefs: codec.NonNilSlice[RevisionID]{baseRev},
			Drafts:             codec.NonNilSlice[AtomDraft]{atomDraft},
		},
	}
	clonedAtomPayload := atomPayload.Clone()
	*clonedAtomPayload.Atom.Draft.Value.Object = "mutated"
	clonedAtomPayload.Atom.Draft.Value.Qualifiers[0].Value = "mutated"
	clonedAtomPayload.Atom.Draft.ApplicabilityExpr.Constraint.Terms[0].Values[0] = TextValue("mut")
	*clonedAtomPayload.Atom.Draft.ValidityInterval.ValidUntilUS = 123
	clonedAtomPayload.Atom.Draft.EvidenceRefs[0] = "obs:mut"
	clonedAtomPayload.Atom.Draft.FutureCueLifecycleExprs.SuppressExpr.Field = FieldToolchain
	if *atomDraft.Value.Object != "orig" || atomDraft.Value.Qualifiers[0].Value != "v" ||
		atomDraft.ApplicabilityExpr.Constraint.Terms[0].Values[0] != TextValue("plan") ||
		*atomDraft.ValidityInterval.ValidUntilUS != 999 || atomDraft.EvidenceRefs[0] != "obs:1" ||
		atomDraft.FutureCueLifecycleExprs.SuppressExpr.Field != FieldPhase {
		t.Fatalf("AtomDraft/ProposalPayload Clone aliased original: %+v", atomDraft)
	}

	procDraft := ProcedureDraft{
		Title: "proc",
		When: ProcedureWhen{
			Goals:    codec.NonNilSlice[string]{"g1"},
			Requires: codec.NonNilSlice[string]{"r1"},
		},
		ApplicabilityExpr: ConstraintEq(FieldRevisionActive, BoolValue(true)),
		StageAlignment: &ProcedureStageAlignment{
			Main: codec.NonNilSlice[ProcedureStepAlignment]{
				{Entry: ConstraintExists(FieldPhaseKind), Progress: ConstraintExists(FieldPhase), Completed: ConstraintExists(FieldVerifierState)},
			},
			Branches: codec.NonNilSlice[ProcedureBranchAlignment]{
				{AtMainStep: 0, Steps: codec.NonNilSlice[ProcedureStepAlignment]{{Entry: ConstraintExists(FieldToolchain)}}},
			},
		},
		Actions: ProcedureActions{
			Stages: codec.NonNilSlice[string]{"s1"},
			Branches: codec.NonNilSlice[ProcedureBranch]{
				{Label: "b1", Condition: ConstraintIn(FieldPhaseKind, TextValue("verify")), Stages: codec.NonNilSlice[string]{"bs1"}},
			},
		},
		Done:         ProcedureDone{Success: codec.NonNilSlice[string]{"ok"}},
		EvidenceRefs: codec.NonNilSlice[string]{"obs:1"},
	}
	clonedProc := procDraft.Clone()
	clonedProc.When.Goals[0] = "mut"
	clonedProc.Actions.Branches[0].Stages[0] = "mut"
	clonedProc.Actions.Branches[0].Condition.Values[0] = TextValue("mut")
	clonedProc.StageAlignment.Main[0].Entry.Field = FieldAgentKind
	clonedProc.StageAlignment.Branches[0].Steps[0].Entry.Field = FieldAgentKind
	if procDraft.When.Goals[0] != "g1" || procDraft.Actions.Branches[0].Stages[0] != "bs1" ||
		procDraft.Actions.Branches[0].Condition.Values[0] != TextValue("verify") ||
		procDraft.StageAlignment.Main[0].Entry.Field != FieldPhaseKind ||
		procDraft.StageAlignment.Branches[0].Steps[0].Entry.Field != FieldToolchain {
		t.Fatalf("ProcedureDraft Clone aliased original: %+v", procDraft)
	}

	// 3. ConstraintExpr.ReferencedFields + ConstraintFieldOrder + OrderIndex.
	order := ConstraintFieldOrder()
	if len(order) != 15 {
		t.Fatalf("ConstraintFieldOrder len = %d, want 15", len(order))
	}
	for i, f := range order {
		if f.OrderIndex() != i {
			t.Fatalf("%s.OrderIndex() = %d, want %d", f, f.OrderIndex(), i)
		}
	}
	if ConstraintField("bogus").OrderIndex() != -1 {
		t.Fatal("invalid ConstraintField must return OrderIndex() == -1")
	}
	expr := ConstraintAll(
		ConstraintEq(FieldVerifierState, TextValue("passed")),
		ConstraintNot(ConstraintAny(
			ConstraintExists(FieldAgentKind),
			ConstraintChanged(FieldVerifierState),
			ConstraintTransitioned(FieldPhaseKind, TextValue("plan"), TextValue("verify")),
		)),
	)
	gotFields := expr.ReferencedFields()
	wantFields := []ConstraintField{FieldAgentKind, FieldPhaseKind, FieldVerifierState}
	if len(gotFields) != len(wantFields) ||
		gotFields[0] != wantFields[0] || gotFields[1] != wantFields[1] || gotFields[2] != wantFields[2] {
		t.Fatalf("ReferencedFields = %v, want %v", gotFields, wantFields)
	}

	// 4. DerivationQuotaUsage.IsZero.
	if !(DerivationQuotaUsage{}).IsZero() {
		t.Fatal("zero DerivationQuotaUsage must report IsZero() == true")
	}
	if (DerivationQuotaUsage{Calls: 1}).IsZero() || (DerivationQuotaUsage{InputTokens: 1}).IsZero() ||
		(DerivationQuotaUsage{OutputTokens: 1}).IsZero() || (DerivationQuotaUsage{WallTimeUS: 1}).IsZero() {
		t.Fatal("non-zero DerivationQuotaUsage must report IsZero() == false")
	}
}
