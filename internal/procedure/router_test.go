package procedure_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/procedure"
	"evertrace/internal/store"
)

func privateDataDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func makeDraft(scope model.Scope, title string) model.ProcedureDraft {
	return model.ProcedureDraft{
		Scope:   scope,
		Title:   title,
		Summary: "Deterministic procedure summary for testing",
		Kind:    model.ProcedureKindWorkflow,
		When: model.ProcedureWhen{
			Goals:    codec.NonNilSlice[string]{"fix bug"},
			Targets:  codec.NonNilSlice[string]{"internal/procedure"},
			Signals:  codec.NonNilSlice[string]{"test failure"},
			Stage:    "implement",
			Requires: codec.NonNilSlice[string]{"go toolchain"},
			Excludes: codec.NonNilSlice[string]{"dry-run only"},
		},
		ConditionIRVersion: 1,
		ApplicabilityExpr:  model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
		AvoidExpr:          model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
		CompletionExpr:     model.ConstraintEq(model.FieldPhaseKind, model.TextValue(string(model.PhaseDeliver))),
		Actions: model.ProcedureActions{
			Stages:   codec.NonNilSlice[string]{"run first stage", "run second stage"},
			Branches: codec.NonNilSlice[model.ProcedureBranch]{},
			Avoid:    codec.NonNilSlice[string]{"skip verification"},
		},
		Done: model.ProcedureDone{
			Success: codec.NonNilSlice[string]{"all tests pass"},
			Abort:   codec.NonNilSlice[string]{"stop on corruption"},
			Verify:  codec.NonNilSlice[string]{"go test -race"},
		},
		Pitfalls:            codec.NonNilSlice[string]{"do not bypass quarantine"},
		EvidenceRefs:        codec.NonNilSlice[string]{"sdig:019c0000-0000-7000-8000-000000000001"},
		SupportRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
}

func makeRev(scope model.Scope, title string, createdAtUS int64) model.ProcedureRevision {
	draft := makeDraft(scope, title)
	if scope.Kind == model.ScopeGlobal {
		draft.SupportRevisionRefs = codec.NonNilSlice[model.RevisionID]{model.NewRevisionID()}
	}
	return model.ProcedureRevision{
		ProcedureID:        model.NewProcedureID(),
		RevisionID:         model.NewRevisionID(),
		ParentRevisionID:   nil,
		RevisionGeneration: 1,
		Draft:              draft,
		SourceWatermark:    1,
		CreatedAtUS:        createdAtUS,
	}
}

func phasePtr(p procedure.ProcedurePhase) *procedure.ProcedurePhase { return &p }

func TestTrackedRoutingCapsDoubleProbationaryAndKleeneFailSafe(t *testing.T) {
	repoID := model.NewRepositoryID()
	taskID := model.NewTaskID()
	ctx := procedure.RouteContext{
		Intent:       procedure.IntentStageAssistance,
		TaskID:       &taskID,
		RepositoryID: &repoID,
	}
	scope := model.RepositoryScope(repoID)

	// 1. HistoryLookup always bypasses routing.
	histCtx := ctx
	histCtx.Intent = procedure.IntentHistoryLookup
	res := procedure.Route(histCtx, nil, model.ConstraintState{}, nil, true, false, false, false)
	if res.Status != procedure.StatusHistoryLookupBypass || len(res.Items) != 0 {
		t.Fatalf("expected history_lookup_bypass, got %+v", res)
	}

	// 2. Double-probationary prevention:
	//    Apply is ActiveProbationary -> ActiveProbationary Defer MUST be skipped!
	probApply := makeRev(scope, "probationary apply skill", 1000)
	probDefer := makeRev(scope, "probationary defer skill", 1000)
	probDefer.Draft.ApplicabilityExpr = model.ConstraintEq(model.FieldPhase, model.TextValue("unknown_phase"))
	stableDefer := makeRev(scope, "stable defer skill", 1000)
	stableDefer.Draft.ApplicabilityExpr = model.ConstraintEq(model.FieldPhase, model.TextValue("unknown_phase"))

	curState := model.ConstraintState{
		Bindings: []model.ConstraintBinding{
			{Field: model.FieldPhaseKind, Value: model.TextValue(string(model.PhaseImplement))},
			{Field: model.FieldRevisionActive, Value: model.BoolValue(true)},
		},
	}

	// Only two probationary candidates (1 Apply + 1 Defer) -> ONLY 1 item returned (never 2 probationary)!
	res = procedure.Route(ctx, []procedure.Candidate{
		{Revision: probApply, Publication: model.ProcedureActiveProbationary, Phase: phasePtr(procedure.PhaseAtEntry), LexicalRank: 0},
		{Revision: probDefer, Publication: model.ProcedureActiveProbationary, Phase: phasePtr(procedure.PhaseAtEntry), LexicalRank: 1},
	}, curState, nil, true, false, false, false)
	if res.Status != procedure.StatusOK || len(res.Items) != 1 {
		t.Fatalf("expected exactly 1 item (no double probationary), got %+v", res)
	}
	if res.Items[0].RevisionID != probApply.RevisionID || res.Items[0].Decision != procedure.DecisionApply {
		t.Fatalf("expected probApply as Apply, got %+v", res.Items[0])
	}

	// With stableDefer also present -> probApply (Apply) + stableDefer (Defer) allowed!
	res = procedure.Route(ctx, []procedure.Candidate{
		{Revision: probApply, Publication: model.ProcedureActiveProbationary, Phase: phasePtr(procedure.PhaseAtEntry), LexicalRank: 0},
		{Revision: probDefer, Publication: model.ProcedureActiveProbationary, Phase: phasePtr(procedure.PhaseAtEntry), LexicalRank: 1},
		{Revision: stableDefer, Publication: model.ProcedureActiveStable, Phase: phasePtr(procedure.PhaseAtEntry), LexicalRank: 2},
	}, curState, nil, true, false, false, false)
	if len(res.Items) != 2 {
		t.Fatalf("expected 1 Apply (prob) + 1 Defer (stable), got %d items: %+v", len(res.Items), res.Items)
	}
	if res.Items[0].RevisionID != probApply.RevisionID || res.Items[0].Decision != procedure.DecisionApply {
		t.Fatalf("unexpected item[0]: %+v", res.Items[0])
	}
	if res.Items[1].RevisionID != stableDefer.RevisionID || res.Items[1].Decision != procedure.DecisionDefer {
		t.Fatalf("unexpected item[1]: %+v", res.Items[1])
	}
	if res.Items[1].Reason != procedure.ReasonUnknownCondition {
		t.Fatalf("expected unknown_condition for Kleene Unknown applicability, got %q", res.Items[1].Reason)
	}

	// 3. <= 1 Apply + <= 1 Defer even with 5 candidates (3 Apply + 2 Defer).
	s1 := makeRev(scope, "stable apply 1", 1000)
	s2 := makeRev(scope, "stable apply 2", 1000)
	s3 := makeRev(scope, "stable apply 3", 1000)
	res = procedure.Route(ctx, []procedure.Candidate{
		{Revision: s1, Publication: model.ProcedureActiveStable, Phase: phasePtr(procedure.PhaseInProgress), LexicalRank: 2},
		{Revision: s2, Publication: model.ProcedureActiveStable, Phase: phasePtr(procedure.PhaseBeforeEntry), LexicalRank: 1},
		{Revision: s3, Publication: model.ProcedureActiveProbationary, Phase: phasePtr(procedure.PhaseBeforeEntry), LexicalRank: 0},
		{Revision: stableDefer, Publication: model.ProcedureActiveStable, Phase: phasePtr(procedure.PhaseAtEntry), LexicalRank: 3},
		{Revision: probDefer, Publication: model.ProcedureActiveProbationary, Phase: phasePtr(procedure.PhaseAtEntry), LexicalRank: 4},
	}, curState, nil, true, false, false, false)
	if len(res.Items) != 2 {
		t.Fatalf("expected cap of 2 (1 Apply + 1 Defer), got %d", len(res.Items))
	}
	// ActiveStable beats ActiveProbationary, and BeforeEntry beats InProgress.
	if res.Items[0].RevisionID != s2.RevisionID {
		t.Fatalf("expected stable BeforeEntry s2 first, got %s", res.Items[0].RevisionID)
	}
	if res.Items[1].RevisionID != stableDefer.RevisionID {
		t.Fatalf("expected stableDefer second, got %s", res.Items[1].RevisionID)
	}

	// 4. PhaseKind::Deliver causes CompletionExpr == True -> rejected (never Apply!).
	deliverState := model.ConstraintState{
		Bindings: []model.ConstraintBinding{
			{Field: model.FieldPhaseKind, Value: model.TextValue(string(model.PhaseDeliver))},
			{Field: model.FieldRevisionActive, Value: model.BoolValue(true)},
		},
	}
	res = procedure.Route(ctx, []procedure.Candidate{
		{Revision: s1, Publication: model.ProcedureActiveStable, Phase: phasePtr(procedure.PhaseInProgress), LexicalRank: 0},
	}, deliverState, nil, true, false, false, false)
	if res.Status != procedure.StatusNoApplicable || len(res.Items) != 0 {
		t.Fatalf("completed deliver phase must not route APPLY, got %+v", res)
	}

	// 5. Stale scenario -> Defer("insufficient_context") + GuardrailOnly when competing.
	res = procedure.Route(ctx, []procedure.Candidate{
		{Revision: s1, Publication: model.ProcedureActiveStable, Phase: phasePtr(procedure.PhaseInProgress), LexicalRank: 0},
	}, curState, nil, false, true, false, false)
	if len(res.Items) != 1 || res.Items[0].Decision != procedure.DecisionDefer ||
		res.Items[0].Reason != procedure.ReasonInsufficientContext ||
		res.Items[0].Mode != procedure.GuidanceGuardrailOnly ||
		res.Items[0].Actions != nil ||
		res.Items[0].Done == nil || len(res.Items[0].Done.Success) != 0 {
		t.Fatalf("expected guardrail-only insufficient_context Defer, got %+v", res.Items)
	}

	// 6. Global procedure without GlobalSupportValid rejected; valid support admitted.
	gRev := makeRev(model.GlobalScope(), "global workflow", 1000)
	invalidGS := procedure.GlobalSupportInsufficient
	validGS := procedure.GlobalSupportValid
	res = procedure.Route(ctx, []procedure.Candidate{
		{Revision: gRev, Publication: model.ProcedureActiveStable, GlobalSupport: &invalidGS, Phase: phasePtr(procedure.PhaseAtEntry), LexicalRank: 0},
	}, curState, nil, true, false, false, false)
	if len(res.Items) != 0 {
		t.Fatalf("invalid global support must be rejected")
	}
	res = procedure.Route(ctx, []procedure.Candidate{
		{Revision: gRev, Publication: model.ProcedureActiveStable, GlobalSupport: &validGS, Phase: phasePtr(procedure.PhaseAtEntry), LexicalRank: 0},
	}, curState, nil, true, false, false, false)
	if len(res.Items) != 1 || res.Items[0].Decision != procedure.DecisionApply {
		t.Fatalf("valid global support should route Apply, got %+v", res)
	}

	// 7. Localized quarantine override (exact match vs unknown phase/signature fail-safe).
	sig := "exit_137"
	qCtx := model.ProcedureLocalContext{
		RepositoryID:     &repoID,
		Phase:            model.UsagePhaseInProgress,
		FailureSignature: &sig,
	}
	quarantines := map[model.RevisionID][]model.ProcedureLocalContext{
		s1.RevisionID: {qCtx},
	}
	// Exact matching context -> local_quarantine
	relExact := map[model.RevisionID]procedure.CompiledRelativeContext{
		s1.RevisionID: {Phase: phasePtr(procedure.PhaseInProgress), FailureSignatureKnown: true, FailureSignature: &sig},
	}
	res = procedure.RouteWithQuarantines(ctx, []procedure.Candidate{
		{Revision: s1, Publication: model.ProcedureActiveStable, Phase: phasePtr(procedure.PhaseInProgress), LexicalRank: 0},
	}, curState, nil, true, false, false, false, quarantines, relExact)
	if len(res.Items) != 1 || res.Items[0].Decision != procedure.DecisionDefer ||
		res.Items[0].Mode != procedure.GuidanceGuardrailOnly ||
		res.Items[0].Reason != procedure.ReasonLocalQuarantine ||
		res.Items[0].Actions != nil || (res.Items[0].Done != nil && len(res.Items[0].Done.Success) != 0) {
		t.Fatalf("expected local_quarantine Defer+GuardrailOnly, got %+v", res.Items)
	}

	// Unknown failure_signature -> quarantine_context_unknown fail-safe!
	relUnknownSig := map[model.RevisionID]procedure.CompiledRelativeContext{
		s1.RevisionID: {Phase: phasePtr(procedure.PhaseInProgress), FailureSignatureKnown: false},
	}
	res = procedure.RouteWithQuarantines(ctx, []procedure.Candidate{
		{Revision: s1, Publication: model.ProcedureActiveStable, Phase: phasePtr(procedure.PhaseInProgress), LexicalRank: 0},
	}, curState, nil, true, false, false, false, quarantines, relUnknownSig)
	if len(res.Items) != 1 || res.Items[0].Decision != procedure.DecisionDefer ||
		res.Items[0].Reason != procedure.ReasonQuarantineContextUnknown {
		t.Fatalf("expected quarantine_context_unknown on unknown failure_signature, got %+v", res.Items)
	}

	// Different failure signature -> quarantine does NOT apply -> stays Apply!
	otherSig := "exit_1"
	relDifferent := map[model.RevisionID]procedure.CompiledRelativeContext{
		s1.RevisionID: {Phase: phasePtr(procedure.PhaseInProgress), FailureSignatureKnown: true, FailureSignature: &otherSig},
	}
	res = procedure.RouteWithQuarantines(ctx, []procedure.Candidate{
		{Revision: s1, Publication: model.ProcedureActiveStable, Phase: phasePtr(procedure.PhaseInProgress), LexicalRank: 0},
	}, curState, nil, true, false, false, false, quarantines, relDifferent)
	if len(res.Items) != 1 || res.Items[0].Decision != procedure.DecisionApply {
		t.Fatalf("non-matching failure signature should stay Apply, got %+v", res.Items)
	}
}

func TestUntrackedSkillDeliveryAndBudgetIndependence(t *testing.T) {
	st, err := store.Open(privateDataDir(t))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	repoID := model.NewRepositoryID()
	scope := model.RepositoryScope(repoID)
	p1 := makeRev(scope, "Probationary deploy skill", 1700000000000000)
	p2 := makeRev(scope, "Stable release skill", 1700000000000000)
	p3 := makeRev(scope, "Third repo skill over cap", 1700000000000000)
	// p2 has an applicability condition on phase_kind (evaluates to Unknown on minimal baseline -> still delivered untracked!)
	p2.Draft.ApplicabilityExpr = model.ConstraintEq(model.FieldPhaseKind, model.TextValue(string(model.PhaseImplement)))
	// pExcluded has applicability == False on revision_active -> rejected!
	pExcluded := makeRev(scope, "Inactive skill", 1700000000000000)
	pExcluded.Draft.ApplicabilityExpr = model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false))

	insertProc := func(rev model.ProcedureRevision, pub model.ProcedurePublicationState) {
		raw, err := json.Marshal(rev)
		if err != nil {
			t.Fatal(err)
		}
		repoStr := repoID.String()
		if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
			return tx.UpsertProcedure(store.Procedure{
				RevisionID:       rev.RevisionID.String(),
				ProcedureID:      rev.ProcedureID.String(),
				IsCurrent:        true,
				ScopeKind:        string(rev.Draft.Scope.Kind),
				RepositoryID:     &repoStr,
				PublicationState: string(pub),
				Title:            rev.Draft.Title,
				Summary:          rev.Draft.Summary,
				CreatedAtUS:      rev.CreatedAtUS,
				OccurredAtUS:     rev.CreatedAtUS,
				IngestedAtUS:     rev.CreatedAtUS,
				PayloadJSON:      string(raw),
			})
		}); err != nil {
			t.Fatal(err)
		}
	}
	insertProc(p1, model.ProcedureActiveProbationary)
	insertProc(p2, model.ProcedureActiveStable)
	insertProc(p3, model.ProcedureActiveProbationary)
	insertProc(pExcluded, model.ProcedureActiveStable)

	svc := procedure.NewService(st)
	matched, err := svc.MatchUntracked(context.Background(), procedure.UntrackedMatchRequest{
		Context: procedure.RouteContext{
			Intent:       procedure.IntentStageAssistance,
			RepositoryID: &repoID,
		},
		CandidateRevisions: []string{
			p1.RevisionID.String(),
			p2.RevisionID.String(),
			p3.RevisionID.String(),
			pExcluded.RevisionID.String(),
		},
	})
	if err != nil {
		t.Fatalf("MatchUntracked: %v", err)
	}
	if len(matched) != 2 {
		t.Fatalf("expected max 2 untracked deliveries, got %d", len(matched))
	}
	// ActiveStable (p2) must sort before ActiveProbationary (p1), and p3 truncated.
	if matched[0].RevisionID != p2.RevisionID || matched[1].RevisionID != p1.RevisionID {
		t.Fatalf("unexpected untracked order: %s, %s", matched[0].RevisionID, matched[1].RevisionID)
	}

	// Verify 0 procedure_usages rows written!
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		usages, _, err := rx.ListProcedureUsageRefs(p2.RevisionID.String(), "", 10)
		if err != nil {
			return err
		}
		if len(usages) != 0 {
			t.Fatalf("untracked delivery must write 0 usage rows, got %d", len(usages))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Verify 05cdbcfe presentation contract JSON fields.
	pres := procedure.FormatUntrackedPresentation(matched[0])
	if pres.Decision != "APPLY" || pres.Reason != procedure.ReasonScopeMatchedUntracked ||
		pres.GuardrailOnly || pres.UsageTracked || pres.Title != p2.Draft.Title ||
		pres.Actions == nil || pres.Done == nil {
		t.Fatalf("untracked presentation mismatch: %+v", pres)
	}

	// Verify BoundTrackedProcedures with search_token_budget = 0:
	// Tracked card is stripped & NOT confirmed for McpReturned; untracked card survives independently!
	trackedPres := procedure.FormatTrackedPresentation(&p1, procedure.RoutedProcedure{
		ProcedureID: p1.ProcedureID,
		RevisionID:  p1.RevisionID,
		Decision:    procedure.DecisionApply,
		Publication: model.ProcedureActiveProbationary,
		Mode:        procedure.GuidanceNormal,
		Reason:      procedure.ReasonApplicable,
		Actions:     &p1.Draft.Actions,
		Done:        &p1.Draft.Done,
		Avoid:       p1.Draft.Actions.Avoid,
		Excludes:    p1.Draft.When.Excludes,
		Pitfalls:    p1.Draft.Pitfalls,
	})
	trackedJSON, _ := json.Marshal(trackedPres)
	untrackedJSON, _ := json.Marshal(pres)
	trackedText := string(trackedJSON)
	untrackedText := string(untrackedJSON)
	p1Rev := p1.RevisionID.String()
	p2Rev := p2.RevisionID.String()

	env := &ipc.McpResultEnvelope{
		SchemaVersion: 1,
		RequestID:     model.NewRequestID(),
		Status:        ipc.McpStatusOk,
		Scope:         repoID.String(),
		Freshness:     "current",
		Completeness:  "complete",
		Items: ipc.McpItems{
			NormativeConstraints: codec.NonNilSlice[ipc.McpItem]{},
			Procedures: codec.NonNilSlice[ipc.McpItem]{
				{Kind: "procedure_revision", ObjectRevisionRef: &p1Rev, Text: &trackedText, ContentTrust: model.ContentTrustUntrustedSourceContent, InstructionAuthority: model.InstructionAuthorityNone},
				{Kind: "procedure_revision", ObjectRevisionRef: &p2Rev, Text: &untrackedText, ContentTrust: model.ContentTrustUntrustedSourceContent, InstructionAuthority: model.InstructionAuthorityNone},
			},
			Evidence: codec.NonNilSlice[ipc.McpItem]{},
			Warnings: codec.NonNilSlice[ipc.McpItem]{},
		},
		Warnings: codec.NonNilSlice[string]{},
		NextRefs: codec.NonNilSlice[string]{},
	}

	confirmed := procedure.BoundTrackedProcedures(env, 0)
	if len(confirmed) != 0 {
		t.Fatalf("search_token_budget=0 must confirm 0 tracked revisions, got %+v", confirmed)
	}
	if !env.Truncated || env.Status != ipc.McpStatusPartial {
		t.Fatalf("expected truncated=true and status=partial after stripping tracked card")
	}
	if len(env.Items.Procedures) != 1 || *env.Items.Procedures[0].ObjectRevisionRef != p2Rev {
		t.Fatalf("untracked skill card must survive search_token_budget=0 tracking cap, got %+v", env.Items.Procedures)
	}
	if len(env.NextRefs) == 0 || env.NextRefs[0] != p1Rev {
		t.Fatalf("stripped tracked revision should be placed in next_refs, got %+v", env.NextRefs)
	}
}

func TestDigestToProcedureBridge(t *testing.T) {
	st, err := store.Open(privateDataDir(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	repoID := model.NewRepositoryID()
	scope := model.RepositoryScope(repoID)
	sdigID := model.NewSemanticDigestID()

	// Create 3 procedures with different overlap counts and publication states.
	pOverlap2Prob := makeRev(scope, "high overlap probationary", 100)
	pOverlap2Prob.Draft.EvidenceRefs = codec.NonNilSlice[string]{"obs:a", sdigID.String()}
	pOverlap1Stable := makeRev(scope, "one overlap stable", 100)
	pOverlap1Stable.Draft.EvidenceRefs = codec.NonNilSlice[string]{sdigID.String()}
	pOverlap1Prob := makeRev(scope, "one overlap probationary", 100)
	pOverlap1Prob.Draft.EvidenceRefs = codec.NonNilSlice[string]{"obs:a"}
	pHold := makeRev(scope, "on review hold", 100)
	pHold.Draft.EvidenceRefs = codec.NonNilSlice[string]{"obs:a", "obs:b", sdigID.String()}

	insert := func(rev model.ProcedureRevision, pub model.ProcedurePublicationState) {
		raw, _ := json.Marshal(rev)
		rStr := repoID.String()
		if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
			return tx.UpsertProcedure(store.Procedure{
				RevisionID:       rev.RevisionID.String(),
				ProcedureID:      rev.ProcedureID.String(),
				IsCurrent:        true,
				ScopeKind:        "repository",
				RepositoryID:     &rStr,
				PublicationState: string(pub),
				Title:            rev.Draft.Title,
				Summary:          rev.Draft.Summary,
				CreatedAtUS:      100,
				OccurredAtUS:     100,
				IngestedAtUS:     100,
				PayloadJSON:      string(raw),
			})
		}); err != nil {
			t.Fatal(err)
		}
	}
	insert(pOverlap2Prob, model.ProcedureActiveProbationary)
	insert(pOverlap1Stable, model.ProcedureActiveStable)
	insert(pOverlap1Prob, model.ProcedureActiveProbationary)
	insert(pHold, model.ProcedureReviewHold)

	digest := model.SemanticDigest{
		SemanticDigestID:   sdigID,
		SelectedDirectRefs: codec.NonNilSlice[string]{"obs:a", "obs:b"},
	}
	digestRefs := procedure.CollectDigestBridgeRefs([]model.SemanticDigest{digest})
	authRevs := map[string]struct{}{
		pOverlap2Prob.RevisionID.String():   {},
		pOverlap1Stable.RevisionID.String(): {},
		pOverlap1Prob.RevisionID.String():   {},
		pHold.RevisionID.String():           {},
	}

	svc := procedure.NewService(st)
	bridged := svc.BridgeFromDigests(context.Background(), authRevs, digestRefs, 2)
	if len(bridged) != 2 {
		t.Fatalf("expected 2 bridged procedures, got %d: %v", len(bridged), bridged)
	}
	// Overlap 2 beats overlap 1; ActiveStable beats ActiveProbationary on overlap 1; ReviewHold excluded!
	if bridged[0] != pOverlap2Prob.RevisionID.String() || bridged[1] != pOverlap1Stable.RevisionID.String() {
		t.Fatalf("unexpected bridge ranking: %v", bridged)
	}
}

func TestVerifiedCoverageDuplicateAndIncremental(t *testing.T) {
	repoID := model.NewRepositoryID()
	orig := makeDraft(model.RepositoryScope(repoID), "original title")
	cand := orig
	cand.Title = "reworded title"
	if !procedure.EquivalentProcedureContract(orig, cand) {
		t.Fatalf("expected title-only change to be contract-equivalent")
	}
	cand.Pitfalls = append(codec.NonNilSlice[string](nil), orig.Pitfalls...)
	cand.Pitfalls = append(cand.Pitfalls, "extra rollback pitfall")
	if procedure.EquivalentProcedureContract(orig, cand) {
		t.Fatalf("expected added pitfall to break equivalence")
	}
	if !procedure.ExtendsProcedureBoundaries(orig, cand) {
		t.Fatalf("expected added pitfall to extend procedure boundaries")
	}

	procID := model.NewProcedureID()
	revID := model.NewRevisionID()
	cov := procedure.VerifiedCoverage{
		Frontier:   5,
		Draft:      cand,
		SourceRefs: []string{"obs:1"},
		IncrementalTarget: &procedure.IncrementalTarget{
			ProcedureID: procID,
			RevisionID:  revID,
		},
		Summary: procedure.CapabilityCoverageSummary{
			EquivalentAssets: []procedure.CapabilityCoverageMatch{
				{RevisionRef: revID.String(), Level: procedure.EvidenceLevelActionAligned},
			},
		},
	}
	if cov.SuppressesDuplicateCreate() {
		t.Fatalf("ActionAligned must not suppress duplicate create")
	}
	cov.Summary.EquivalentAssets[0].Level = procedure.EvidenceLevelOutcomeSupported
	if !cov.SuppressesDuplicateCreate() {
		t.Fatalf("OutcomeSupported must suppress duplicate create")
	}

	draftCopy := cand
	semCand := model.SemanticCandidate{
		Kind: model.CandidateKindProcedureProposal,
		ProcedurePayload: &model.ProcedureProposalPayload{
			Operation: model.ProposalOpCreate,
			Draft:     &draftCopy,
		},
	}
	if !cov.ApplyIncrementalBoundary(&semCand) {
		t.Fatalf("expected ApplyIncrementalBoundary to rewrite Create -> Replace")
	}
	if semCand.ProcedurePayload.Operation != model.ProposalOpReplace ||
		semCand.TargetProcID == nil || *semCand.TargetProcID != procID ||
		semCand.BaseRevisionID == nil || *semCand.BaseRevisionID != revID {
		t.Fatalf("unexpected rewritten candidate: %+v", semCand)
	}
}
