package model

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"evertrace/core/codec"
)

func TestIDFamiliesAndStrictValidation(t *testing.T) {
	prefixedUUIDs := []struct {
		family, val string
		parse       func(string) error
	}{
		{"op", NewOperationID().String(), func(s string) error { return OperationID(s).Validate() }},
		{"sdig", NewSemanticDigestID().String(), func(s string) error { _, e := ParseSemanticDigestID(s); return e }},
		{"srun", NewSemanticDerivationRunID().String(), func(s string) error { return SemanticDerivationRunID(s).Validate() }},
		{"repo", NewRepositoryID().String(), func(s string) error { _, e := ParseRepositoryID(s); return e }},
		{"wt", NewWorktreeID().String(), func(s string) error { _, e := ParseWorktreeID(s); return e }},
		{"wts", NewWorktreeSnapshotID().String(), func(s string) error { return WorktreeSnapshotID(s).Validate() }},
		{"task", NewTaskID().String(), func(s string) error { _, e := ParseTaskID(s); return e }},
		{"ws", NewWorkstreamID().String(), func(s string) error { _, e := ParseWorkstreamID(s); return e }},
		{"lane", NewExecutionLaneID().String(), func(s string) error { return ExecutionLaneID(s).Validate() }},
		{"ep", NewWorkEpisodeID().String(), func(s string) error { return WorkEpisodeID(s).Validate() }},
		{"atom", NewAtomID().String(), func(s string) error { _, e := ParseAtomID(s); return e }},
		{"proc", NewProcedureID().String(), func(s string) error { _, e := ParseProcedureID(s); return e }},
		{"proposal", NewRevisionProposalID().String(), func(s string) error { _, e := ParseRevisionProposalID(s); return e }},
		{"coremem", NewCoreMembershipID().String(), func(s string) error { _, e := ParseCoreMembershipID(s); return e }},
	}
	if len(prefixedUUIDs) != 14 {
		t.Fatalf("expected 14 prefixed UUIDv7 families, got %d", len(prefixedUUIDs))
	}
	for _, tc := range prefixedUUIDs {
		if !strings.HasPrefix(tc.val, tc.family+":") || tc.parse(tc.val) != nil {
			t.Fatalf("%s (%s) failed prefix/parse", tc.family, tc.val)
		}
		if err := tc.parse(tc.family + ":" + strings.ToUpper(strings.TrimPrefix(tc.val, tc.family+":"))); !errors.Is(err, ErrNonCanonicalUUID) {
			t.Fatalf("uppercase %s got %v, want ErrNonCanonicalUUID", tc.family, err)
		}
	}

	validU7 := uuid.Must(uuid.NewV7())
	badVar := validU7
	badVar[8] = (badVar[8] & 0x3f) | 0xc0
	for _, tc := range []struct {
		fn   func() error
		want error
	}{
		{func() error { _, e := ParseAtomID("mem:" + validU7.String()); return e }, ErrWrongIDFamily},
		{func() error { _, e := ParseAnyPublicID("mem:" + validU7.String()); return e }, ErrUnknownIDFamily},
		{func() error { _, e := ParseAtomID("atom:" + uuid.New().String()); return e }, ErrWrongUUIDVersion},
		{func() error { _, e := ParseAtomID("atom:" + badVar.String()); return e }, ErrWrongUUIDVariant},
		{func() error { _, e := ParseAnyPublicID("present:" + validU7.String()); return e }, ErrUnknownIDFamily},
	} {
		if err := tc.fn(); !errors.Is(err, tc.want) {
			t.Fatalf("got %v, want %v", err, tc.want)
		}
	}

	d := [32]byte{0xab, 0xcd}
	hex64 := strings.TrimPrefix(SourceObservationIDFromDigest(d).String(), "obs:")
	digests := []struct {
		family, val string
		parse       func(string) error
	}{
		{"obs", SourceObservationIDFromDigest(d).String(), func(s string) error { _, e := ParseSourceObservationID(s); return e }},
		{"src", SourceReceiptIDFromDigest(d).String(), func(s string) error { _, e := ParseSourceReceiptID(s); return e }},
		{"wiki", "wiki:" + hex64, func(s string) error { _, e := ParseAnyPublicID(s); return e }},
		{"core", "core:" + hex64, func(s string) error { _, e := ParseAnyPublicID(s); return e }},
		{"scenario", "scenario:" + hex64, func(s string) error { _, e := ParseAnyPublicID(s); return e }},
		{"cas", "cas:" + hex64, func(s string) error { _, e := ParseAnyPublicID(s); return e }},
	}
	if len(digests) != 6 {
		t.Fatalf("expected 6 digest families, got %d", len(digests))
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
	if NewJobID().Validate() != nil || NewRequestID().Validate() != nil || NewRevisionID().Validate() != nil {
		t.Fatal("generated JobID/RequestID/RevisionID failed Validate()")
	}
}

func TestCompositeReferences(t *testing.T) {
	obs := SourceObservationIDFromDigest([32]byte{1})
	spanHex := strings.Repeat("a", 64)
	candStr := obs.String() + ":1:" + spanHex
	cand, err := ParseEvidenceCandidateRef(candStr)
	if err != nil || cand.ObservationID != obs || cand.CanonicalizationVersion != 1 || cand.SpanHash != spanHex || !ValidTargetReference(candStr) {
		t.Fatalf("ParseEvidenceCandidateRef = (%+v, %v)", cand, err)
	}
	if _, err := ParseEvidenceCandidateRef(obs.String() + ":01:" + spanHex); err == nil {
		t.Fatal("expected leading zero version rejected")
	}
}

func TestErrorCodesScopeTrustMcpAndTimestamps(t *testing.T) {
	if len(AllErrorCodes) != 11 {
		t.Fatalf("expected 11 error codes, got %d", len(AllErrorCodes))
	}
	for _, code := range AllErrorCodes {
		if _, err := ParseErrorCode(string(code)); err != nil {
			t.Fatalf("code %q invalid: %v", code, err)
		}
	}
	if _, err := ParseErrorCode("bogus"); err == nil {
		t.Fatal("expected bogus error code rejected")
	}

	repo, wt, task := NewRepositoryID(), NewWorktreeID(), NewTaskID()
	g, r, w, tk := GlobalScope(), RepositoryScope(repo), WorktreeScope(repo, wt), TaskScope(task)
	if !(tk.Specificity() > w.Specificity() && w.Specificity() > r.Specificity() && r.Specificity() > g.Specificity()) ||
		!g.Contains(r) || !r.Contains(w) || w.Contains(r) || r.Contains(tk) {
		t.Fatal("scope specificity or containment invariant failed")
	}
	raw, err := codec.MarshalCanonical(w)
	if err != nil {
		t.Fatal(err)
	}
	var decodedScope Scope
	if err := codec.UnmarshalStrict(raw, &decodedScope); err != nil || decodedScope != w {
		t.Fatalf("scope roundtrip = (%+v, %v)", decodedScope, err)
	}

	if err := (TrustEvidence{State: TrustTrusted, CanonicalRepositoryPath: "/home/xu/repo", EvidenceRefs: []string{"ev:1"}}).Validate(); err != nil {
		t.Fatalf("TrustEvidence.Validate: %v", err)
	}
	if (TrustEvidence{State: TrustState("bogus")}).Validate() == nil {
		t.Fatal("expected invalid trust state rejected")
	}

	var mcp McpToolInput
	if err := codec.UnmarshalStrict([]byte(`{"action":"search","input":"q"}`), &mcp); err != nil ||
		mcp.Workspace != "@active" || mcp.Refs == nil || len(mcp.Refs) != 0 || mcp.Validate() != nil {
		t.Fatalf("unexpected mcp=(%+v, %v)", mcp, err)
	}
	for _, bad := range []string{
		`null`, `{"action":"forget","input":"q"}`, `{"action":null,"input":"q"}`,
		`{"action":"search","input":null}`, `{"action":"search","workspace":null,"input":"q"}`,
		`{"action":"search","refs":null,"input":"q"}`, `{"action":"search","refs":["atom:1",null],"input":"q"}`,
		`{"action":"search","workspace":123,"input":"q"}`, `{"action":"search","refs":"atom:1","input":"q"}`,
		`{"action":"search","input":"q","admin":true}`,
	} {
		var rejected McpToolInput
		if err := codec.UnmarshalStrict([]byte(bad), &rejected); err == nil {
			t.Fatalf("expected McpToolInput rejection for %s, got %+v", bad, rejected)
		}
	}
	var emptyWS McpToolInput
	if err := codec.UnmarshalStrict([]byte(`{"action":"search","workspace":"","input":"q"}`), &emptyWS); err != nil ||
		emptyWS.Workspace != "" || emptyWS.Validate() == nil {
		t.Fatalf("empty workspace check failed: (%+v, %v)", emptyWS, err)
	}

	prov := &EventTimeProvenance{Kind: EventTimeSourceTimestamp, UTCOffsetSeconds: 28800, PrecisionUS: 1000}
	for _, tc := range []struct {
		ev, rec int64
		prov    *EventTimeProvenance
		wantOK  bool
	}{
		{200, 100, nil, false},
		{2_000_000, 1_000_000, prov, true},
		{2_000_001, 1_000_000, prov, false},
		{2_000_000, 1_000_000, &EventTimeProvenance{Kind: EventTimeSourceTimestamp, PrecisionUS: 500}, false},
		{1_000, 2_000, &EventTimeProvenance{Kind: EventTimeRecordedAtFallback}, false},
	} {
		if err := ValidateTimestampPair(tc.ev, tc.rec, tc.prov); (err == nil) != tc.wantOK {
			t.Fatalf("ValidateTimestampPair(%d,%d,%+v) err=%v wantOK=%v", tc.ev, tc.rec, tc.prov, err, tc.wantOK)
		}
	}
}

func TestConstraintKleene3ValuedAndLLMSanitizer(t *testing.T) {
	if ConstraintExists(FieldPhaseKind).Evaluate(ConstraintState{}, nil) != TruthUnknown ||
		TruthFalse.And(TruthUnknown) != TruthFalse || TruthTrue.Or(TruthUnknown) != TruthTrue || TruthUnknown.Not() != TruthUnknown {
		t.Fatal("Kleene 3-valued truth table failed")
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
		ConstraintExpr{Op: OpTransitioned, Field: FieldVerifierState, From: TextValue("failed"), To: TextValue("passed")},
		ConstraintExists(FieldPhaseKind),
	)
	if got := expr.Evaluate(cur, &prev); got != TruthTrue {
		t.Fatalf("expected TruthTrue, got %v", got)
	}
	if ConstraintEq(FieldRevisionActive, TextValue("true")).Validate() == nil || ConstraintEq(FieldPhaseKind, BoolValue(true)).Validate() == nil {
		t.Fatal("type mismatch in ConstraintEq must fail Validate()")
	}

	okApp := ApplicabilityConstraint(ConstraintIn(FieldPhaseKind, TextValue("verify"), TextValue("implement")))
	if s := SanitizeLLMApplicability(okApp); s.Kind != ApplicabilityKindConstraint || s.Constraint.Values[0].Text != "implement" {
		t.Fatalf("expected normalized constraint kept, got %+v", s)
	}
	if got := SanitizeLLMApplicability(ApplicabilityConstraint(ConstraintEq(FieldPhase, TextValue("custom")))); got.Kind != ApplicabilityKindAlways {
		t.Fatalf("expected non-closed phase downgraded to Always, got %+v", got)
	}
	if badProc := SanitizeLLMProcedureConstraint(ConstraintEq(FieldPhaseKind, TextValue("invented_phase")), true); !badProc.Equal(DefaultProcedureConstraintExpr(true)) {
		t.Fatalf("expected invalid phase_kind sanitized to revision_active=true, got %+v", badProc)
	}
}

func TestAtomMatrixNormativeKeyAndFutureCue(t *testing.T) {
	obs := SourceObservationIDFromDigest([32]byte{9})
	repo, propID, propRev, supportRev := NewRepositoryID(), NewRevisionProposalID(), NewRevisionID(), NewRevisionID()
	accRef := "web-accept-1"
	val := AtomValue{Text: "Always run race tests before committing.", Subject: "testing", Predicate: "requires"}
	valHash, err := val.ExactHash()
	if err != nil {
		t.Fatal(err)
	}

	a1 := Atom{
		AtomID: NewAtomID(), RevisionID: NewRevisionID(), Kind: AtomKindConstraint,
		EpistemicStatus: EpistemicNotApplicable, LifecycleStatus: AtomLifecycleActive, Authority: AuthorityUserExplicit,
		Value: val, Scope: GlobalScope(), ConditionIRVersion: 1, ApplicabilityExpr: ApplicabilityAlways(),
		ValidityInterval: ValidityInterval{ValidFromUS: 100}, Provenance: codec.NonNilSlice[AtomProvenance]{ProvenanceUserAsserted},
		UserAuthorizationProvenance: &UserAuthorizationProvenance{
			Mode: UserAuthWebAcceptance, UserSourceObservationRef: obs, SourceMessageHash: [32]byte{1},
			ExactValueHash: valHash, AuthorizedScopeCeiling: GlobalScope(), AcceptanceEventRef: &accRef,
		},
		SourceObservationRefs: codec.NonNilSlice[SourceObservationID]{obs}, SupportsRevisionRefs: codec.NonNilSlice[RevisionID]{supportRev},
		AcceptedProposalID: &propID, AcceptedProposalRevisionID: &propRev, CreatedAtUS: 100,
	}
	if err := a1.Validate(); err != nil {
		t.Fatalf("valid global always web_acceptance atom failed: %v", err)
	}
	a2 := a1
	a2.Value.Text = "Different wording for the exact same normative constraint."
	if !NormativeKeyFromAtom(a1).Equal(NormativeKeyFromAtom(a2)) {
		t.Fatal("NormativeKey must ignore natural-language text")
	}

	badGlobal := a1
	badGlobal.Authority, badGlobal.UserAuthorizationProvenance = AuthorityAgentInferred, nil
	if badGlobal.Validate() == nil {
		t.Fatal("Global + Always must fail for AgentInferred")
	}

	badSupported := Atom{
		AtomID: NewAtomID(), RevisionID: NewRevisionID(), Kind: AtomKindFact,
		EpistemicStatus: EpistemicSupported, LifecycleStatus: AtomLifecycleActive, Authority: AuthorityAgentInferred,
		Value: val, Scope: RepositoryScope(repo), ConditionIRVersion: 1, ApplicabilityExpr: ApplicabilityAlways(),
		ValidityInterval: ValidityInterval{ValidFromUS: 100}, Provenance: codec.NonNilSlice[AtomProvenance]{ProvenanceObservedExec},
		SourceObservationRefs: codec.NonNilSlice[SourceObservationID]{obs}, EvidenceRefs: codec.NonNilSlice[string]{"ev:1"}, CreatedAtUS: 100,
	}
	if badSupported.Validate() == nil {
		t.Fatal("AgentInferred cannot be Supported")
	}
}

func TestProcedureFSMUsageAndProposalUserImmunity(t *testing.T) {
	procRevID := NewRevisionID()
	ev1 := ProcedureStateEvent{
		StateEventID: NewRevisionID(), ProcedureRevisionID: procRevID, ToState: ProcedureActiveProbationary,
		Reason: ProcReasonAccepted, EvidenceRefs: codec.NonNilSlice[string]{"obs:1"}, CreatedAtUS: 100,
	}
	if err := ev1.Validate(); err != nil {
		t.Fatalf("initial state event: %v", err)
	}
	fromProb := ProcedureActiveProbationary
	evHold := ProcedureStateEvent{
		StateEventID: NewRevisionID(), ProcedureRevisionID: procRevID, FromState: &fromProb,
		ToState: ProcedureReviewHold, Reason: ProcReasonSupportPending, EvidenceRefs: codec.NonNilSlice[string]{"obs:1"}, CreatedAtUS: 200,
	}
	if evHold.Validate() == nil {
		t.Fatal("review_hold without resume_state must fail")
	}
	evHold.ResumeState = &fromProb
	if err := evHold.Validate(); err != nil {
		t.Fatalf("valid review_hold failed: %v", err)
	}

	repo, obs := NewRepositoryID(), SourceObservationIDFromDigest([32]byte{5})
	draft := AtomDraft{
		Kind: AtomKindFact, EpistemicStatus: EpistemicUnverified,
		Value: AtomValue{Text: "User durable observation", Subject: "repo", Predicate: "uses"},
		Scope: RepositoryScope(repo), ApplicabilityExpr: ApplicabilityAlways(), ValidityInterval: ValidityInterval{ValidFromUS: 100},
		Provenance: codec.NonNilSlice[AtomProvenance]{ProvenanceUserAsserted}, SourceObservationRefs: codec.NonNilSlice[SourceObservationID]{obs},
		EvidenceRefs: codec.NonNilSlice[string]{"ev:1"},
	}
	userProp := RevisionProposal{
		ProposalID: NewRevisionProposalID(), ProposalRevisionID: NewRevisionID(), TargetKind: ProposalTargetAtom, Operation: ProposalOpCreate,
		Payload:      ProposalPayload{Kind: ProposalTargetAtom, Atom: &AtomProposalPayload{Operation: ProposalOpCreate, Draft: &draft}},
		EvidenceRefs: codec.NonNilSlice[string]{"ev:1"}, SourceCohortRefs: codec.NonNilSlice[string]{"sdig:1"},
		Eligibility: EligibilityManualRequired, Status: ProposalStatusPending, CreatedBy: ProposalCreatedByUser, CreatedAtUS: 100,
	}
	if err := userProp.Seal(); err != nil {
		t.Fatal(err)
	}
	if err := userProp.Validate(); err != nil {
		t.Fatalf("userProp.Validate: %v", err)
	}
	propWire, err := codec.MarshalCanonical(userProp)
	if err != nil {
		t.Fatalf("marshal userProp: %v", err)
	}
	var propDecoded RevisionProposal
	if err := codec.UnmarshalStrict(propWire, &propDecoded); err != nil || propDecoded.Validate() != nil {
		t.Fatalf("decoded userProp failed: err=%v", err)
	}

	revTime := int64(200)
	for _, reason := range []string{"deep_dream_cleanup", MechanicalForgettingExpiredReason} {
		r := reason
		next := userProp
		next.ParentProposalRevisionID, next.ProposalRevisionID = &userProp.ProposalRevisionID, NewRevisionID()
		next.Status, next.ReviewReason, next.ReviewedAtUS = ProposalStatusRejected, &r, &revTime
		if userProp.ValidateSuccessor(next) == nil {
			t.Fatalf("User proposal must be immune to %s", reason)
		}
	}

	agentProp := userProp
	agentProp.CreatedBy = ProposalCreatedByAgent
	deferred := agentProp
	deferred.ParentProposalRevisionID, deferred.ProposalRevisionID = &agentProp.ProposalRevisionID, NewRevisionID()
	deferred.Status, deferred.WaitingOn, deferred.ReviewedAtUS = ProposalStatusDeferred, codec.NonNilSlice[ProposalWaitingOn]{WaitingOnNewEvidence}, &revTime
	if err := agentProp.ValidateSuccessor(deferred); err != nil {
		t.Fatalf("defer failed: %v", err)
	}
	revived := deferred
	revived.ParentProposalRevisionID, revived.ProposalRevisionID = &deferred.ProposalRevisionID, NewRevisionID()
	revived.Status, revived.WaitingOn, revived.ReviewedAtUS = ProposalStatusPending, nil, nil
	if deferred.ValidateSuccessor(revived) == nil {
		t.Fatal("Deferred -> Pending without new evidence must fail")
	}
	revived.EvidenceRefs = codec.NonNilSlice[string]{"ev:1", "ev:2"}
	if err := deferred.ValidateSuccessor(revived); err != nil {
		t.Fatalf("Deferred -> Pending with new evidence should pass: %v", err)
	}
}

func TestWorkEpisode2048AndSemanticDigestV2(t *testing.T) {
	obsRefs := make(codec.NonNilSlice[SourceObservationID], MaxSourceObservationRefs)
	for i := range obsRefs {
		obsRefs[i] = SourceObservationIDFromDigest([32]byte{byte(i >> 8), byte(i & 0xff)})
	}
	ep := WorkEpisode{
		EpisodeID: NewWorkEpisodeID(), RevisionID: NewRevisionID(), RevisionGeneration: 1,
		TaskID: NewTaskID(), WorkstreamID: NewWorkstreamID(),
		PhaseContract: PhaseContract{
			LocalGoal: "Implement Go v2 core", PhaseKind: PhaseImplement, PhaseLabel: "impl",
			AcceptanceBoundary: "go test -race", ExpectedStateTransition: "packages pass",
		},
		LifecycleStatus: EpisodeOpen, BoundaryStatus: BoundaryProvisional, SourceWatermark: 10,
		PendingSemanticDelta: &PendingSemanticInterval{AfterWatermark: 0, ThroughWatermark: 10}, SourceObservationRefs: obsRefs,
	}
	if err := ep.Validate(); err != nil {
		t.Fatalf("episode with 2048 obs refs failed: %v", err)
	}
	ep.SourceObservationRefs = append(ep.SourceObservationRefs, SourceObservationIDFromDigest([32]byte{0xff}))
	if ep.Validate() == nil {
		t.Fatal("episode with 2049 obs refs must fail")
	}

	epID, epRev, taskID := ep.EpisodeID, ep.RevisionID, ep.TaskID
	toWM, confWM, score, approach := uint64(10), uint64(10), uint8(85), "Built packages cleanly"
	sd := SemanticDigest{
		SemanticDigestID: NewSemanticDigestID(), EpisodeID: &epID, EpisodeRevisionID: &epRev, TaskID: &taskID,
		ToWatermark: toWM, EpisodeSourceWatermark: &toWM, EpisodeConfirmationWatermark: &confWM,
		Trigger: DigestTriggerEpisodeFinal, SelectedDirectRefs: codec.NonNilSlice[string]{"obs:1"},
		Application: SemanticDigestApplication{
			ProgressDelta: codec.NonNilSlice[SemanticStructuredDelta]{{Label: "done", Value: "all green", DirectRefs: codec.NonNilSlice[string]{"obs:1"}}},
			Completeness:  CompletenessComplete, Approach: &approach, OutcomeScore: &score,
		},
		ModelID: "test-model", PromptHash: [32]byte{1}, SchemaVersion: SingleHopSchemaVersion,
		AlgorithmRevision: "v2", CreatedAtUS: 1000, Status: DigestStatusLLMEnriched,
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
	baseRev := NewRevisionID()
	pNoBase := RevisionProposal{Fingerprint: [32]byte{0x01}, SourceCohortHash: [32]byte{0x02}}
	pWithBase := pNoBase
	pWithBase.BaseRevisionID = &baseRev
	kNone, kBase := pNoBase.SuppressionKey(), pWithBase.SuppressionKey()
	if kNone == kBase || !strings.HasPrefix(kNone.String(), "v2:01") || !strings.HasSuffix(kNone.String(), ":none") ||
		!strings.HasSuffix(kBase.String(), ":"+baseRev.String()) || len(map[ProposalSuppressionKey]struct{}{kNone: {}, kBase: {}}) != 2 {
		t.Fatalf("suppression key check failed: none=%s base=%s", kNone, kBase)
	}

	obj, until := "orig", int64(999)
	atomDraft := AtomDraft{
		Kind: AtomKindConstraint, EpistemicStatus: EpistemicNotApplicable,
		Value: AtomValue{
			Text: "orig text", Subject: "sub", Predicate: "pred", Object: &obj,
			Qualifiers: codec.NonNilSlice[SemanticQualifier]{{Name: "k", Value: "v"}},
		},
		ApplicabilityExpr: ApplicabilityConstraint(ConstraintAll(
			ConstraintIn(FieldPhaseKind, TextValue("plan"), TextValue("verify")),
			ConstraintNot(ConstraintEq(FieldRevisionActive, BoolValue(false))),
		)),
		ValidityInterval: ValidityInterval{ValidFromUS: 10, ValidUntilUS: &until},
		EvidenceRefs:     codec.NonNilSlice[string]{"obs:1"},
	}
	atomPayload := ProposalPayload{
		Kind: ProposalTargetAtom,
		Atom: &AtomProposalPayload{
			Operation: ProposalOpMerge, Draft: &atomDraft,
			MergedRevisionRefs: codec.NonNilSlice[RevisionID]{baseRev}, Drafts: codec.NonNilSlice[AtomDraft]{atomDraft},
		},
	}
	cloned := atomPayload.Clone()
	*cloned.Atom.Draft.Value.Object = "mutated"
	cloned.Atom.Draft.Value.Qualifiers[0].Value = "mutated"
	cloned.Atom.Draft.ApplicabilityExpr.Constraint.Terms[0].Values[0] = TextValue("mut")
	*cloned.Atom.Draft.ValidityInterval.ValidUntilUS = 123
	cloned.Atom.Draft.EvidenceRefs[0] = "obs:mut"
	if *atomDraft.Value.Object != "orig" || atomDraft.Value.Qualifiers[0].Value != "v" ||
		atomDraft.ApplicabilityExpr.Constraint.Terms[0].Values[0] != TextValue("plan") ||
		*atomDraft.ValidityInterval.ValidUntilUS != 999 || atomDraft.EvidenceRefs[0] != "obs:1" {
		t.Fatalf("AtomDraft/ProposalPayload Clone aliased original: %+v", atomDraft)
	}

	procDraft := ProcedureDraft{
		Title: "proc", When: ProcedureWhen{Goals: codec.NonNilSlice[string]{"g1"}, Requires: codec.NonNilSlice[string]{"r1"}},
		ApplicabilityExpr: ConstraintEq(FieldRevisionActive, BoolValue(true)),
		Actions: ProcedureActions{
			Stages:   codec.NonNilSlice[string]{"s1"},
			Branches: codec.NonNilSlice[ProcedureBranch]{{Label: "b1", Condition: ConstraintIn(FieldPhaseKind, TextValue("verify")), Stages: codec.NonNilSlice[string]{"bs1"}}},
		},
		Done: ProcedureDone{Success: codec.NonNilSlice[string]{"ok"}}, EvidenceRefs: codec.NonNilSlice[string]{"obs:1"},
	}
	clonedProc := procDraft.Clone()
	clonedProc.When.Goals[0] = "mut"
	clonedProc.Actions.Branches[0].Stages[0] = "mut"
	clonedProc.Actions.Branches[0].Condition.Values[0] = TextValue("mut")
	if procDraft.When.Goals[0] != "g1" || procDraft.Actions.Branches[0].Stages[0] != "bs1" ||
		procDraft.Actions.Branches[0].Condition.Values[0] != TextValue("verify") {
		t.Fatalf("ProcedureDraft Clone aliased original: %+v", procDraft)
	}

	order := ConstraintFieldOrder()
	if len(order) != 4 || ConstraintField("bogus").OrderIndex() != -1 {
		t.Fatalf("ConstraintFieldOrder len=%d", len(order))
	}
	for i, f := range order {
		if f.OrderIndex() != i {
			t.Fatalf("%s.OrderIndex() = %d, want %d", f, f.OrderIndex(), i)
		}
	}
	expr := ConstraintAll(
		ConstraintEq(FieldVerifierState, TextValue("passed")),
		ConstraintNot(ConstraintExpr{
			Op: OpAny,
			Terms: []ConstraintExpr{
				ConstraintExists(FieldPhase),
				{Op: OpChanged, Field: FieldVerifierState},
				{Op: OpTransitioned, Field: FieldPhaseKind, From: TextValue("plan"), To: TextValue("verify")},
			},
		}),
	)
	gotFields := expr.ReferencedFields()
	if len(gotFields) != 3 || gotFields[0] != FieldPhase || gotFields[1] != FieldPhaseKind || gotFields[2] != FieldVerifierState {
		t.Fatalf("ReferencedFields = %v", gotFields)
	}

	if !(DerivationQuotaUsage{}).IsZero() || (DerivationQuotaUsage{Calls: 1}).IsZero() ||
		(DerivationQuotaUsage{InputTokens: 1}).IsZero() || (DerivationQuotaUsage{OutputTokens: 1}).IsZero() ||
		(DerivationQuotaUsage{WallTimeUS: 1}).IsZero() {
		t.Fatal("DerivationQuotaUsage.IsZero check failed")
	}
}

func TestFlattenedUnionJSONRoundTripAndDomainHashes(t *testing.T) {
	atomID, repoID := NewAtomID(), NewRepositoryID()
	target := ProposalTargetID{Kind: ProposalTargetAtom, AtomID: atomID}
	rawTarget, err := codec.MarshalCanonical(target)
	if err != nil {
		t.Fatalf("marshal target: %v", err)
	}
	var gotTarget ProposalTargetID
	if err := codec.UnmarshalStrict(rawTarget, &gotTarget); err != nil || gotTarget != target {
		t.Fatalf("target round-trip = (%+v, %v)", gotTarget, err)
	}

	cs := RepositoryCoreScope(repoID)
	rawCS, err := codec.MarshalCanonical(cs)
	if err != nil {
		t.Fatalf("marshal core scope: %v", err)
	}
	var gotCS CoreScopeIdentity
	if err := codec.UnmarshalStrict(rawCS, &gotCS); err != nil || gotCS != cs {
		t.Fatalf("core scope round-trip = (%+v, %v)", gotCS, err)
	}

	for _, app := range []ApplicabilityExpr{
		ApplicabilityAlways(),
		ApplicabilityConstraint(ConstraintAll(
			ConstraintEq(FieldRevisionActive, BoolValue(false)),
			ConstraintIn(FieldPhaseKind, TextValue("implement"), TextValue("verify")),
		)),
	} {
		raw, err := codec.MarshalCanonical(app)
		if err != nil {
			t.Fatalf("marshal app: %v", err)
		}
		var got ApplicabilityExpr
		if err := codec.UnmarshalStrict(raw, &got); err != nil || !got.Equal(app) {
			t.Fatalf("app round-trip = (%+v, %v), want %+v", got, err, app)
		}
	}

	obs1, err := DeriveSourceObservationID("inst", "rev", "rec")
	obs2, err2 := DeriveSourceObservationID("inst", "rev", "rec")
	rec1, err3 := DeriveSourceReceiptID("inst", "rev", "rec")
	h1, err4 := DeriveEvidenceSpanHash(obs1, 1, "protected text")
	h2, err5 := DeriveEvidenceSpanHash(obs1, 1, "protected text")
	if err != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil ||
		obs1 != obs2 || string(rec1) == string(obs1) || h1 != h2 {
		t.Fatalf("domain hash checks failed: %v %v %v %v %v", err, err2, err3, err4, err5)
	}
}
