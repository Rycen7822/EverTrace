//go:build linux

package procedures_and_semantics_test

import (
	"context"
	"encoding/json"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/procedure"
	"evertrace/internal/store"
)

func TestProcedurePromotionIndependentRootTasksAndRejections(t *testing.T) {
	h := newPSHarness(t)
	ctx := context.Background()
	t0 := h.clk.NowUS()
	repoScope := model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID}

	// 1. Validate configurable promotion threshold bounds [3..=256].
	if err := procedure.ValidatePromotionThreshold(2); err == nil {
		t.Fatal("threshold 2 must be rejected")
	}
	if err := procedure.ValidatePromotionThreshold(257); err == nil {
		t.Fatal("threshold 257 must be rejected")
	}
	if err := procedure.ValidatePromotionThreshold(3); err != nil {
		t.Fatalf("threshold 3 must be accepted: %v", err)
	}
	if err := procedure.ValidatePromotionThreshold(256); err != nil {
		t.Fatalf("threshold 256 must be accepted: %v", err)
	}

	proc := h.seedActiveProcedure(
		makeProcedureDraft(repoScope, "Independent Promotion Workflow", "Requires 3 independent root tasks for ActiveStable promotion.", []string{"promote"}, []string{"run tests"}, []string{"all green"}, []string{"obs:prom"}),
		model.ProcedureActiveProbationary, t0,
	)

	curState := model.ConstraintState{
		Bindings: []model.ConstraintBinding{
			{Field: model.FieldPhaseKind, Value: model.TextValue(string(model.PhaseImplement))},
		},
	}

	// Helper: route + confirm return + advance usage for a task.
	runUsage := func(
		taskID model.TaskID,
		wsID model.WorkstreamID,
		ep model.WorkEpisode,
		normState string,
		dupGroup *model.DuplicateGroupID,
		preReturn bool,
		inlinePromote bool,
	) (procedure.AdvanceUsageResult, error) {
		t.Helper()
		reqID := model.NewRequestID()
		h.clk.Advance(10 * 1e6) // 10ms
		rRes, err := h.procSvc.RouteTracked(ctx, procedure.TrackedRouteRequest{
			RequestID:          reqID,
			Context:            procedure.RouteContext{Intent: procedure.IntentStageAssistance, TaskID: &taskID, RepositoryID: &h.repoID, WorktreeID: &h.wtID},
			WorkstreamID:       wsID,
			EpisodeRevisionID:  ep.RevisionID,
			CandidateRevisions: []string{proc.RevisionID.String()},
			Constraints:        curState,
			ScenarioFresh:      true,
			RecordUsage:        true,
			NowUS:              h.clk.NowUS(),
		})
		if err != nil || len(rRes.Items) != 1 {
			t.Fatalf("RouteTracked: res=%+v err=%v", rRes, err)
		}
		h.clk.Advance(10 * 1e6)
		firstRet := h.clk.NowUS()
		if err := h.procSvc.ConfirmReturn(ctx, reqID.String(), model.NewRequestID().String(), []string{proc.RevisionID.String()}); err != nil {
			t.Fatalf("ConfirmReturn: %v", err)
		}
		u, ok := h.latestUsageForTask(proc.RevisionID, taskID)
		if !ok {
			t.Fatalf("missing usage for task %s", taskID)
		}
		h.clk.Advance(10 * 1e6)
		att, res, resSeq := h.seedAttemptAndResult(
			taskID, wsID, ep, proc.RevisionID,
			model.VerifierPassed, procedure.ExecCompleted, nil,
			procedure.VerifierStatusPassed, nil,
		)
		offset := uint64(10)
		if preReturn {
			offset = 0 // opSeq == exposureWM -> violates OperationAfterReturn!
		}
		pctx, opAct, opVer, wbAct, wbVer, seAct := h.buildAlignedPhysicalContext(
			taskID, wsID, ep, att, res, resSeq, u.SourceWatermark, firstRet, offset, normState, dupGroup,
		)
		if preReturn {
			// Also force obs timing <= firstReturnedTimeUS.
			for opID, list := range pctx.InputObsByOp {
				for i := range list {
					list[i].ObsSeq = u.SourceWatermark
					list[i].ReceiptRecordedAtUS = firstRet
				}
				pctx.InputObsByOp[opID] = list
			}
		}
		verConstraints := model.ConstraintState{
			Bindings: []model.ConstraintBinding{
				{Field: model.FieldPhaseKind, Value: model.TextValue(string(model.PhaseVerify))},
			},
		}
		return h.procSvc.AdvanceUsage(ctx, procedure.AdvanceUsageRequest{
			UsageID:                   u.ProcedureUsageID,
			Stage:                     model.UsageStageOutcome,
			AttemptIDs:                []model.AttemptID{att.AttemptID},
			ActionEpisodeRevisionIDs:  []model.RevisionID{ep.RevisionID},
			VerificationEpisodeRevIDs: []model.RevisionID{ep.RevisionID},
			ActionOperationRefs:       []model.OperationID{opAct},
			VerificationOperationRefs: []model.OperationID{opVer},
			WorkBindingRevisionRefs:   []model.WorkBindingRevisionID{wbAct, wbVer},
			ScopeEffectRefs:           []model.ScopeEffectID{seAct},
			EvidenceRefs:              []string{res.RevisionID.String()},
			Physical:                  pctx,
			Constraints:               verConstraints,
			InlinePromotion:           inlinePromote,
			StableMinOutcomeSupported: 3,
			NowUS:                     h.clk.NowUS(),
		})
	}

	// 2. Pre-return operation MUST be rejected by OperationAfterReturn!
	tPre, wsPre, epPre, _ := h.seedTaskWorkstreamEpisode(nil, nil, []string{"root-pre"}, model.PhaseImplement, "impl")
	if _, err := runUsage(tPre, wsPre, epPre, "normalized", nil, true, true); err == nil {
		t.Fatal("pre-return operation MUST be rejected by OperationAfterReturn")
	}

	// 3. Conflicted normalization and possible-duplicate group NEVER yield OutcomeSupported == True!
	tConf, wsConf, epConf, _ := h.seedTaskWorkstreamEpisode(nil, nil, []string{"root-conf"}, model.PhaseImplement, "impl")
	advConf, err := runUsage(tConf, wsConf, epConf, "normalization_conflicted", nil, false, true)
	if err != nil {
		t.Fatalf("AdvanceUsage (conflicted): %v", err)
	}
	if advConf.Usage.OutcomeSupported == model.ProcTruthTrue {
		t.Fatalf("conflicted physical evidence MUST NOT yield OutcomeSupported=True: %+v", advConf.Usage)
	}

	dupID := model.NewDuplicateGroupID()
	tDup, wsDup, epDup, _ := h.seedTaskWorkstreamEpisode(nil, nil, []string{"root-dup"}, model.PhaseImplement, "impl")
	advDup, err := runUsage(tDup, wsDup, epDup, "normalized", &dupID, false, true)
	if err != nil {
		t.Fatalf("AdvanceUsage (possible duplicate): %v", err)
	}
	if advDup.Usage.OutcomeSupported == model.ProcTruthTrue {
		t.Fatalf("possible-duplicate physical evidence MUST NOT yield OutcomeSupported=True: %+v", advDup.Usage)
	}

	// 4. Returned DEFER NEVER counts as usage outcome success!
	deferDraft := makeProcedureDraft(repoScope, "Defer-Only Guardrail", "Deferred procedure check.", []string{"defer"}, []string{"guard"}, []string{"ok"}, []string{"obs:def"})
	deferDraft.ApplicabilityExpr = model.ConstraintEq(model.FieldVerifierState, model.TextValue("passed"))
	deferProc := h.seedActiveProcedure(deferDraft, model.ProcedureActiveProbationary, t0+5)
	tDef, wsDef, epDef, _ := h.seedTaskWorkstreamEpisode(nil, nil, []string{"root-def"}, model.PhaseImplement, "impl")
	defReq := model.NewRequestID()
	defRoute, err := h.procSvc.RouteTracked(ctx, procedure.TrackedRouteRequest{
		RequestID:          defReq,
		Context:            procedure.RouteContext{Intent: procedure.IntentStageAssistance, TaskID: &tDef, RepositoryID: &h.repoID, WorktreeID: &h.wtID},
		WorkstreamID:       wsDef,
		EpisodeRevisionID:  epDef.RevisionID,
		CandidateRevisions: []string{deferProc.RevisionID.String()},
		Constraints:        curState,
		ScenarioFresh:      true,
		RecordUsage:        true,
		NowUS:              h.clk.NowUS(),
	})
	if err != nil || len(defRoute.Items) != 1 || defRoute.Items[0].Decision != procedure.DecisionDefer {
		t.Fatalf("expected DEFER route, got res=%+v err=%v", defRoute, err)
	}
	if err := h.procSvc.ConfirmReturn(ctx, defReq.String(), model.NewRequestID().String(), []string{deferProc.RevisionID.String()}); err != nil {
		t.Fatalf("ConfirmReturn(defer): %v", err)
	}
	cohortsDef, err := h.procSvc.FindPromotionCohorts(ctx, 3, h.clk.NowUS()+1000, &deferProc.RevisionID, 8)
	if err != nil || len(cohortsDef) != 0 {
		t.Fatalf("returned DEFER must never yield promotion cohort: cohorts=%+v err=%v", cohortsDef, err)
	}

	// 5. Independent root tasks gate:
	//    Task 1 (root-A) + Continuation of Task 1 + Split from Task 1 + Overlapping root-A = 4 successes,
	//    yet STILL ONLY 1 independent root task -> MUST stay ActiveProbationary!
	t1, ws1, ep1, _ := h.seedTaskWorkstreamEpisode(nil, nil, []string{"root-A"}, model.PhaseImplement, "impl")
	adv1, err := runUsage(t1, ws1, ep1, "normalized", nil, false, true)
	if err != nil || adv1.Usage.OutcomeSupported != model.ProcTruthTrue || adv1.PromotionEvent != nil {
		t.Fatalf("task 1 outcome failed: adv=%+v err=%v", adv1, err)
	}

	tCont, wsCont, epCont, _ := h.seedTaskWorkstreamEpisode(&t1, nil, []string{"root-cont"}, model.PhaseImplement, "impl")
	advCont, err := runUsage(tCont, wsCont, epCont, "normalized", nil, false, true)
	if err != nil || advCont.Usage.OutcomeSupported != model.ProcTruthTrue || advCont.PromotionEvent != nil {
		t.Fatalf("continuation task must NOT trigger promotion: adv=%+v err=%v", advCont, err)
	}

	tSplit, wsSplit, epSplit, _ := h.seedTaskWorkstreamEpisode(nil, &t1, []string{"root-split"}, model.PhaseImplement, "impl")
	advSplit, err := runUsage(tSplit, wsSplit, epSplit, "normalized", nil, false, true)
	if err != nil || advSplit.Usage.OutcomeSupported != model.ProcTruthTrue || advSplit.PromotionEvent != nil {
		t.Fatalf("split task must NOT trigger promotion: adv=%+v err=%v", advSplit, err)
	}

	tOverlap, wsOverlap, epOverlap, _ := h.seedTaskWorkstreamEpisode(nil, nil, []string{"root-A", "root-extra"}, model.PhaseImplement, "impl")
	advOverlap, err := runUsage(tOverlap, wsOverlap, epOverlap, "normalized", nil, false, true)
	if err != nil || advOverlap.Usage.OutcomeSupported != model.ProcTruthTrue || advOverlap.PromotionEvent != nil {
		t.Fatalf("overlapping request_root_refs task must NOT trigger promotion: adv=%+v err=%v", advOverlap, err)
	}
	if state := h.currentProcedureState(proc.RevisionID); state != model.ProcedureActiveProbationary {
		t.Fatalf("continuation/split/overlap tasks promoted procedure prematurely: state=%s", state)
	}

	// 6. Add Task 2 (disjoint root-B) -> still 2 independent tasks -> stays ActiveProbationary.
	t2, ws2, ep2, _ := h.seedTaskWorkstreamEpisode(nil, nil, []string{"root-B"}, model.PhaseImplement, "impl")
	adv2, err := runUsage(t2, ws2, ep2, "normalized", nil, false, true)
	if err != nil || adv2.Usage.OutcomeSupported != model.ProcTruthTrue || adv2.PromotionEvent != nil {
		t.Fatalf("2nd independent task must not yet promote: adv=%+v err=%v", adv2, err)
	}

	// 7. Add Task 3 (disjoint root-C) -> 3 genuinely independent root tasks -> promotes to ActiveStable!
	t3, ws3, ep3, _ := h.seedTaskWorkstreamEpisode(nil, nil, []string{"root-C"}, model.PhaseImplement, "impl")
	adv3, err := runUsage(t3, ws3, ep3, "normalized", nil, false, true)
	if err != nil || adv3.Usage.OutcomeSupported != model.ProcTruthTrue {
		t.Fatalf("3rd independent task outcome failed: adv=%+v err=%v", adv3, err)
	}
	if adv3.PromotionEvent == nil || adv3.PromotionEvent.ToState != model.ProcedureActiveStable {
		t.Fatalf("3rd independent root task MUST promote to ActiveStable, got event=%+v", adv3.PromotionEvent)
	}
	if state := h.currentProcedureState(proc.RevisionID); state != model.ProcedureActiveStable {
		t.Fatalf("expected persisted state ActiveStable, got %s", state)
	}
}

func TestFourWayHarmClassificationLocalQuarantineAndReviewAdjudication(t *testing.T) {
	h := newPSHarness(t)
	ctx := context.Background()
	t0 := h.clk.NowUS()
	repoScope := model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID}

	curStateWithSig := func(sig *string) model.ConstraintState {
		// Bindings ordered by ConstraintField declaration order: PhaseKind (5) < Phase (10) < FailureSignature (11).
		bindings := []model.ConstraintBinding{
			{Field: model.FieldPhaseKind, Value: model.TextValue(string(model.PhaseImplement))},
			{Field: model.FieldPhase, Value: model.TextValue("impl")},
		}
		if sig != nil {
			bindings = append(bindings, model.ConstraintBinding{Field: model.FieldFailureSignature, Value: model.TextValue(*sig)})
		}
		return model.ConstraintState{Bindings: bindings}
	}

	// Helper to route, return, and align an action+attempt+result for negative recording.
	setupActionAlignedUsage := func(
		proc model.ProcedureRevision,
		rootRef string,
		routeFailSig *string,
		verState model.CheckpointVerifierState,
		execStatus procedure.AttemptExecutionStatus,
		attFailSig *string,
		resStatus procedure.VerifierStatus,
		resFailure *model.ResultFailure,
	) (model.TaskID, model.WorkstreamID, model.WorkEpisode, model.ProcedureUsageRevision, procedure.AttemptRecord, procedure.ResultEvidenceRecord) {
		t.Helper()
		taskID, wsID, ep, _ := h.seedTaskWorkstreamEpisode(nil, nil, []string{rootRef}, model.PhaseImplement, "impl")
		reqID := model.NewRequestID()
		h.clk.Advance(10 * 1e6)
		var routeAtt *procedure.AttemptRecord
		if routeFailSig != nil {
			routeAtt = &procedure.AttemptRecord{FailureSignature: routeFailSig}
		}
		rRes, err := h.procSvc.RouteTracked(ctx, procedure.TrackedRouteRequest{
			RequestID:          reqID,
			Context:            procedure.RouteContext{Intent: procedure.IntentStageAssistance, TaskID: &taskID, RepositoryID: &h.repoID, WorktreeID: &h.wtID},
			WorkstreamID:       wsID,
			EpisodeRevisionID:  ep.RevisionID,
			CandidateRevisions: []string{proc.RevisionID.String()},
			Constraints:        curStateWithSig(routeFailSig),
			ActiveAttempt:      routeAtt,
			ScenarioFresh:      true,
			RecordUsage:        true,
			NowUS:              h.clk.NowUS(),
		})
		if err != nil || len(rRes.Items) != 1 {
			t.Fatalf("RouteTracked: res=%+v err=%v", rRes, err)
		}
		h.clk.Advance(10 * 1e6)
		firstRet := h.clk.NowUS()
		if err := h.procSvc.ConfirmReturn(ctx, reqID.String(), model.NewRequestID().String(), []string{proc.RevisionID.String()}); err != nil {
			t.Fatalf("ConfirmReturn: %v", err)
		}
		u, ok := h.latestUsageForTask(proc.RevisionID, taskID)
		if !ok {
			t.Fatalf("missing usage for task %s", taskID)
		}
		h.clk.Advance(10 * 1e6)
		att, res, resSeq := h.seedAttemptAndResult(taskID, wsID, ep, proc.RevisionID, verState, execStatus, attFailSig, resStatus, resFailure)
		pctx, opAct, opVer, wbAct, wbVer, seAct := h.buildAlignedPhysicalContext(
			taskID, wsID, ep, att, res, resSeq, u.SourceWatermark, firstRet, 10, "normalized", nil,
		)
		adv, err := h.procSvc.AdvanceUsage(ctx, procedure.AdvanceUsageRequest{
			UsageID:                   u.ProcedureUsageID,
			Stage:                     model.UsageStageAction,
			AttemptIDs:                []model.AttemptID{att.AttemptID},
			ActionEpisodeRevisionIDs:  []model.RevisionID{ep.RevisionID},
			VerificationEpisodeRevIDs: []model.RevisionID{ep.RevisionID},
			ActionOperationRefs:       []model.OperationID{opAct},
			VerificationOperationRefs: []model.OperationID{opVer},
			WorkBindingRevisionRefs:   []model.WorkBindingRevisionID{wbAct, wbVer},
			ScopeEffectRefs:           []model.ScopeEffectID{seAct},
			EvidenceRefs:              []string{res.RevisionID.String()},
			Physical:                  pctx,
			Constraints:               curStateWithSig(routeFailSig),
			NowUS:                     h.clk.NowUS(),
		})
		if err != nil || adv.Usage.ActionAligned != model.ProcTruthTrue {
			t.Fatalf("AdvanceUsage(action): adv=%+v err=%v", adv, err)
		}
		return taskID, wsID, ep, adv.Usage, att, res
	}

	// === WAY 1: Ineffective -> NO publication state transition + ResolveAsIneffective ===
	procIneff := h.seedActiveProcedure(
		makeProcedureDraft(repoScope, "Ineffective Test Procedure", "Tests ineffective classification.", []string{"ineff"}, []string{"step 1"}, []string{"ok"}, []string{"obs:i1"}),
		model.ProcedureActiveProbationary, t0,
	)
	_, _, _, uIneff, _, resIneff := setupActionAlignedUsage(
		procIneff, "root-ineff", strPtr("sig-ineff"),
		model.VerifierPassed, procedure.ExecCompleted, nil,
		procedure.VerifierStatusPassed, nil,
	)
	h.clk.Advance(10 * 1e6)
	negIneff, err := h.procSvc.RecordNegative(ctx, procedure.RecordNegativeRequest{
		ProcedureUsageID:  uIneff.ProcedureUsageID,
		SessionID:         "sess-ineff",
		ResultRevisionIDs: []model.RevisionID{resIneff.RevisionID},
		NowUS:             h.clk.NowUS(),
	})
	if err != nil || negIneff.Negative == nil || negIneff.Negative.Level != model.ProcNegativeIneffective {
		t.Fatalf("expected Ineffective negative classification, got res=%+v err=%v", negIneff, err)
	}
	if negIneff.StateEvent != nil || h.currentProcedureState(procIneff.RevisionID) != model.ProcedureActiveProbationary {
		t.Fatalf("Ineffective MUST NOT change publication state: event=%+v state=%s", negIneff.StateEvent, h.currentProcedureState(procIneff.RevisionID))
	}
	h.clk.Advance(10 * 1e6)
	revIneff, err := h.procSvc.ReviewNegative(ctx, procedure.ReviewNegativeRequest{
		NegativeEvidenceID: negIneff.Negative.NegativeEvidenceID,
		Decision:           procedure.ReviewDecisionResolveAsIneffective,
		ResultRevisionIDs:  []model.RevisionID{resIneff.RevisionID},
		NowUS:              h.clk.NowUS(),
	})
	if err != nil || revIneff.Review.Status != model.ProcNegReviewDismissed {
		t.Fatalf("ResolveAsIneffective failed: rev=%+v err=%v", revIneff, err)
	}

	// === WAY 2: Localized SuspectedHarm -> Local quarantine ONLY + unknown-context conservative downgrade + delays promotion until dismissed ===
	// Localizability requires ApplicabilityExpr referencing ONLY {FieldPhase, FieldFailureSignature}.
	localDraft := makeProcedureDraft(repoScope, "Localized Quarantine Procedure", "Tests local quarantine and promotion delay.", []string{"local"}, []string{"apply patch"}, []string{"tests pass"}, []string{"obs:l1"})
	localDraft.ApplicabilityExpr = model.ConstraintEq(model.FieldPhase, model.TextValue("impl"))
	localDraft.AvoidExpr = model.ConstraintEq(model.FieldPhase, model.TextValue("unsafe"))
	localDraft.CompletionExpr = model.ConstraintEq(model.FieldPhase, model.TextValue("done"))
	localDraft.StageAlignment = &model.ProcedureStageAlignment{
		Main: codec.NonNilSlice[model.ProcedureStepAlignment]{{
			Entry:     model.ConstraintEq(model.FieldPhase, model.TextValue("impl")),
			Progress:  model.ConstraintEq(model.FieldPhase, model.TextValue("impl")),
			Completed: model.ConstraintEq(model.FieldPhase, model.TextValue("done")),
		}},
		Branches: codec.NonNilSlice[model.ProcedureBranchAlignment]{},
	}
	procLocal := h.seedActiveProcedure(localDraft, model.ProcedureActiveProbationary, t0+10)
	badSig := "sig-oom-crash"
	otherSig := "sig-other-clean"
	_, _, _, uLoc, attLoc, resLoc := setupActionAlignedUsage(
		procLocal, "root-loc-harm", &badSig,
		model.VerifierFailed, procedure.ExecCompleted, &badSig,
		procedure.VerifierStatusFailed, nil,
	)
	h.clk.Advance(10 * 1e6)
	negLoc, err := h.procSvc.RecordNegative(ctx, procedure.RecordNegativeRequest{
		ProcedureUsageID:  uLoc.ProcedureUsageID,
		SessionID:         "sess-loc",
		ResultRevisionIDs: []model.RevisionID{resLoc.RevisionID},
		NowUS:             h.clk.NowUS(),
	})
	if err != nil || negLoc.Negative == nil || negLoc.Negative.Level != model.ProcNegativeSuspectedHarm {
		t.Fatalf("expected localized SuspectedHarm, got res=%+v err=%v", negLoc, err)
	}
	if negLoc.Negative.LocalContext == nil || negLoc.StateEvent != nil || h.currentProcedureState(procLocal.RevisionID) != model.ProcedureActiveProbationary {
		t.Fatalf("localized SuspectedHarm must quarantine locally WITHOUT global ReviewHold: neg=%+v ev=%+v", negLoc.Negative, negLoc.StateEvent)
	}

	// Route in compatible context (matching uLoc.LocalContext.FailureSignature) -> downgraded APPLY -> guardrail-only DEFER (ReasonLocalQuarantine)!
	tQ1, wsQ1, epQ1, _ := h.seedTaskWorkstreamEpisode(nil, nil, []string{"root-q1"}, model.PhaseImplement, "impl")
	compatAtt := &procedure.AttemptRecord{FailureSignature: negLoc.Negative.LocalContext.FailureSignature}
	routeCompat, err := h.procSvc.RouteTracked(ctx, procedure.TrackedRouteRequest{
		RequestID:          model.NewRequestID(),
		Context:            procedure.RouteContext{Intent: procedure.IntentStageAssistance, TaskID: &tQ1, RepositoryID: &h.repoID, WorktreeID: &h.wtID},
		WorkstreamID:       wsQ1,
		EpisodeRevisionID:  epQ1.RevisionID,
		CandidateRevisions: []string{procLocal.RevisionID.String()},
		Constraints:        curStateWithSig(negLoc.Negative.LocalContext.FailureSignature),
		ActiveAttempt:      compatAtt,
		ScenarioFresh:      true,
		NowUS:              h.clk.NowUS(),
	})
	if err != nil || len(routeCompat.Items) != 1 {
		t.Fatalf("RouteTracked (compatible quarantine): res=%+v err=%v", routeCompat, err)
	}
	if routeCompat.Items[0].Decision != procedure.DecisionDefer ||
		routeCompat.Items[0].Mode != procedure.GuidanceGuardrailOnly ||
		routeCompat.Items[0].Reason != procedure.ReasonLocalQuarantine ||
		routeCompat.Items[0].Actions != nil {
		t.Fatalf("compatible quarantined context must downgrade APPLY -> guardrail-only DEFER(local_quarantine), got %+v", routeCompat.Items[0])
	}

	// Route with unknown failure_signature (None) -> conservatively hits ReasonQuarantineContextUnknown!
	routeUnknown, err := h.procSvc.RouteTracked(ctx, procedure.TrackedRouteRequest{
		RequestID:          model.NewRequestID(),
		Context:            procedure.RouteContext{Intent: procedure.IntentStageAssistance, TaskID: &tQ1, RepositoryID: &h.repoID, WorktreeID: &h.wtID},
		WorkstreamID:       wsQ1,
		EpisodeRevisionID:  epQ1.RevisionID,
		CandidateRevisions: []string{procLocal.RevisionID.String()},
		Constraints:        curStateWithSig(nil),
		ScenarioFresh:      true,
		NowUS:              h.clk.NowUS(),
	})
	if err != nil || len(routeUnknown.Items) != 1 ||
		routeUnknown.Items[0].Decision != procedure.DecisionDefer ||
		routeUnknown.Items[0].Reason != procedure.ReasonQuarantineContextUnknown {
		t.Fatalf("unknown failure_signature under local quarantine MUST conservatively trigger quarantine_context_unknown, got %+v err=%v", routeUnknown, err)
	}

	// Route in disjoint failure_signature context -> still routes APPLY!
	otherAtt := &procedure.AttemptRecord{FailureSignature: &otherSig}
	routeOther, err := h.procSvc.RouteTracked(ctx, procedure.TrackedRouteRequest{
		RequestID:          model.NewRequestID(),
		Context:            procedure.RouteContext{Intent: procedure.IntentStageAssistance, TaskID: &tQ1, RepositoryID: &h.repoID, WorktreeID: &h.wtID},
		WorkstreamID:       wsQ1,
		EpisodeRevisionID:  epQ1.RevisionID,
		CandidateRevisions: []string{procLocal.RevisionID.String()},
		Constraints:        curStateWithSig(&otherSig),
		ActiveAttempt:      otherAtt,
		ScenarioFresh:      true,
		NowUS:              h.clk.NowUS(),
	})
	if err != nil || len(routeOther.Items) != 1 || routeOther.Items[0].Decision != procedure.DecisionApply {
		t.Fatalf("disjoint context must still route APPLY, got %+v err=%v", routeOther, err)
	}

	// Complete 3 independent successful usages in disjoint context while local quarantine is pending -> promotion MUST BE DELAYED!
	for _, rref := range []string{"root-lp-1", "root-lp-2", "root-lp-3"} {
		tk, ws, ep, _ := h.seedTaskWorkstreamEpisode(nil, nil, []string{rref}, model.PhaseImplement, "impl")
		reqID := model.NewRequestID()
		h.clk.Advance(10 * 1e6)
		if _, err := h.procSvc.RouteTracked(ctx, procedure.TrackedRouteRequest{
			RequestID: reqID, Context: procedure.RouteContext{Intent: procedure.IntentStageAssistance, TaskID: &tk, RepositoryID: &h.repoID, WorktreeID: &h.wtID},
			WorkstreamID: ws, EpisodeRevisionID: ep.RevisionID, CandidateRevisions: []string{procLocal.RevisionID.String()},
			Constraints: curStateWithSig(&otherSig), ActiveAttempt: otherAtt, ScenarioFresh: true, RecordUsage: true, NowUS: h.clk.NowUS(),
		}); err != nil {
			t.Fatalf("RouteTracked(%s): %v", rref, err)
		}
		h.clk.Advance(10 * 1e6)
		fRet := h.clk.NowUS()
		if err := h.procSvc.ConfirmReturn(ctx, reqID.String(), model.NewRequestID().String(), []string{procLocal.RevisionID.String()}); err != nil {
			t.Fatalf("ConfirmReturn(%s): %v", rref, err)
		}
		u, _ := h.latestUsageForTask(procLocal.RevisionID, tk)
		h.clk.Advance(10 * 1e6)
		att, res, rSeq := h.seedAttemptAndResult(tk, ws, ep, procLocal.RevisionID, model.VerifierPassed, procedure.ExecCompleted, nil, procedure.VerifierStatusPassed, nil)
		pctx, opA, opV, wbA, wbV, seA := h.buildAlignedPhysicalContext(tk, ws, ep, att, res, rSeq, u.SourceWatermark, fRet, 10, "normalized", nil)
		verDoneState := model.ConstraintState{
			Bindings: []model.ConstraintBinding{
				{Field: model.FieldPhaseKind, Value: model.TextValue(string(model.PhaseVerify))},
				{Field: model.FieldPhase, Value: model.TextValue("done")},
			},
		}
		adv, err := h.procSvc.AdvanceUsage(ctx, procedure.AdvanceUsageRequest{
			UsageID: u.ProcedureUsageID, Stage: model.UsageStageOutcome,
			AttemptIDs: []model.AttemptID{att.AttemptID}, ActionEpisodeRevisionIDs: []model.RevisionID{ep.RevisionID},
			VerificationEpisodeRevIDs: []model.RevisionID{ep.RevisionID}, ActionOperationRefs: []model.OperationID{opA},
			VerificationOperationRefs: []model.OperationID{opV}, WorkBindingRevisionRefs: []model.WorkBindingRevisionID{wbA, wbV},
			ScopeEffectRefs: []model.ScopeEffectID{seA}, EvidenceRefs: []string{res.RevisionID.String()},
			Physical: pctx, Constraints: verDoneState, InlinePromotion: true, StableMinOutcomeSupported: 3, NowUS: h.clk.NowUS(),
		})
		if err != nil || adv.PromotionEvent != nil || adv.Usage.OutcomeSupported != model.ProcTruthTrue {
			t.Fatalf("pending local quarantine MUST record OutcomeSupported=true while delaying promotion on %s: usage=%+v ev=%+v err=%v", rref, adv.Usage, adv.PromotionEvent, err)
		}
	}
	cohortsBlocked, err := h.procSvc.FindPromotionCohorts(ctx, 3, h.clk.NowUS()+1000, &procLocal.RevisionID, 8)
	if err != nil || len(cohortsBlocked) != 0 {
		t.Fatalf("FindPromotionCohorts must return 0 while local quarantine is pending, got %+v err=%v", cohortsBlocked, err)
	}

	// Dismiss local quarantine with uniform passed post-negative replay result -> promotion now succeeds!
	h.clk.Advance(10 * 1e6)
	passedReplay := h.seedPostNegativeReplayResult(attLoc, procedure.VerifierStatusPassed, nil)
	h.clk.Advance(10 * 1e6)
	dismissRes, err := h.procSvc.ReviewNegative(ctx, procedure.ReviewNegativeRequest{
		NegativeEvidenceID: negLoc.Negative.NegativeEvidenceID,
		Decision:           procedure.ReviewDecisionDismissAttribution,
		ResultRevisionIDs:  []model.RevisionID{passedReplay.RevisionID},
		NowUS:              h.clk.NowUS(),
	})
	if err != nil || dismissRes.Review.Status != model.ProcNegReviewDismissed {
		t.Fatalf("DismissAttribution failed: res=%+v err=%v", dismissRes, err)
	}
	cohortsNow, err := h.procSvc.FindPromotionCohorts(ctx, 3, h.clk.NowUS()+1000, &procLocal.RevisionID, 8)
	if err != nil || len(cohortsNow) != 1 {
		t.Fatalf("after dismissing local quarantine, promotion cohort must unlock: cohorts=%+v err=%v", cohortsNow, err)
	}
	promEv, err := h.procSvc.PromoteProcedureFromCohort(ctx, procLocal.RevisionID, 3, cohortsNow[0].UsageRevisionRefs, h.clk.NowUS()+1000)
	if err != nil || promEv == nil || promEv.ToState != model.ProcedureActiveStable {
		t.Fatalf("PromoteProcedureFromCohort after dismissal failed: ev=%+v err=%v", promEv, err)
	}

	// === WAY 3: Unbounded SuspectedHarm -> ReviewHold, accepts later negative without duplicate same-state event, then ConfirmHarm -> Suspended ===
	procHold := h.seedActiveProcedure(
		makeProcedureDraft(repoScope, "ReviewHold Escalation Procedure", "Tests ReviewHold and ConfirmHarm.", []string{"hold"}, []string{"step"}, []string{"ok"}, []string{"obs:h1"}),
		model.ProcedureActiveProbationary, t0+20,
	)
	// Routing with routeFailSig=nil makes LocalContext.FailureSignature=nil (unbounded -> immediate ReviewHold)!
	_, _, _, uH1, attH1, resH1 := setupActionAlignedUsage(
		procHold, "root-hold-1", nil,
		model.VerifierFailed, procedure.ExecCompleted, strPtr("sig-unbounded-1"),
		procedure.VerifierStatusFailed, nil,
	)
	h.clk.Advance(10 * 1e6)
	negH1, err := h.procSvc.RecordNegative(ctx, procedure.RecordNegativeRequest{
		ProcedureUsageID:  uH1.ProcedureUsageID,
		SessionID:         "sess-h1",
		ResultRevisionIDs: []model.RevisionID{resH1.RevisionID},
		NowUS:             h.clk.NowUS(),
	})
	if err != nil || negH1.StateEvent == nil || negH1.StateEvent.ToState != model.ProcedureReviewHold {
		t.Fatalf("unbounded SuspectedHarm MUST transition to ReviewHold, got res=%+v err=%v", negH1, err)
	}
	evCountAtHold := h.countProcedureStateEvents(procHold.RevisionID)

	// Record a second negative result on the SAME usage while already in ReviewHold -> accepted with NO duplicate ReviewHold->ReviewHold event!
	h.clk.Advance(10 * 1e6)
	resH2 := h.seedPostNegativeReplayResult(attH1, procedure.VerifierStatusFailed, nil)
	// Update attempt refs to include resH2 so ClassifyNegativeFact recognizes it.
	attH1.ParentVerificationRefs = append(attH1.ParentVerificationRefs, resH2.RevisionID.String())
	attH1.OutcomeRefs = append(attH1.OutcomeRefs, resH2.RevisionID.String())
	h.updateAttemptRecord(attH1)
	h.clk.Advance(10 * 1e6)
	negH2, err := h.procSvc.RecordNegative(ctx, procedure.RecordNegativeRequest{
		ProcedureUsageID:  uH1.ProcedureUsageID,
		SessionID:         "sess-h2",
		ResultRevisionIDs: []model.RevisionID{resH2.RevisionID},
		NowUS:             h.clk.NowUS(),
	})
	if err != nil || negH2.Negative == nil {
		t.Fatalf("ReviewHold must accept later negative ledger: res=%+v err=%v", negH2, err)
	}
	if negH2.StateEvent != nil || h.countProcedureStateEvents(procHold.RevisionID) != evCountAtHold {
		t.Fatalf("ReviewHold MUST NOT emit duplicate same-state event: ev=%+v count=%d want=%d", negH2.StateEvent, h.countProcedureStateEvents(procHold.RevisionID), evCountAtHold)
	}

	// ConfirmHarm with uniform DeterministicReparseMismatch transitions ReviewHold -> Suspended(ConfirmedHarm)!
	h.clk.Advance(10 * 1e6)
	mismatchFail := &model.ResultFailure{
		Kind: model.ResultFailureVerifier,
		Code: string(model.VerifierFailureDeterministicReparseMismatch),
	}
	mismatchReplay := h.seedPostNegativeReplayResult(attH1, procedure.VerifierStatusFailed, mismatchFail)
	h.clk.Advance(10 * 1e6)
	confirmRes, err := h.procSvc.ReviewNegative(ctx, procedure.ReviewNegativeRequest{
		NegativeEvidenceID: negH1.Negative.NegativeEvidenceID,
		Decision:           procedure.ReviewDecisionConfirmHarm,
		ResultRevisionIDs:  []model.RevisionID{mismatchReplay.RevisionID},
		NowUS:              h.clk.NowUS(),
	})
	if err != nil || confirmRes.Review.Status != model.ProcNegReviewUpheld ||
		confirmRes.StateEvent == nil || confirmRes.StateEvent.ToState != model.ProcedureSuspended ||
		confirmRes.StateEvent.Reason != model.ProcReasonConfirmedHarm {
		t.Fatalf("ConfirmHarm failed: res=%+v err=%v", confirmRes, err)
	}

	// === WAY 4: Direct ConfirmedHarm -> immediate Suspended + accepts later negative without duplicate Suspended->Suspended event ===
	procConf := h.seedActiveProcedure(
		makeProcedureDraft(repoScope, "ConfirmedHarm Direct Procedure", "Tests immediate Suspended on DeterministicReparseMismatch.", []string{"conf"}, []string{"step"}, []string{"ok"}, []string{"obs:c1"}),
		model.ProcedureActiveStable, t0+30,
	)
	_, _, _, uC1, attC1, resC1 := setupActionAlignedUsage(
		procConf, "root-conf-1", strPtr("sig-reparse"),
		model.VerifierFailed, procedure.ExecCompleted, strPtr("sig-reparse"),
		procedure.VerifierStatusFailed, mismatchFail,
	)
	h.clk.Advance(10 * 1e6)
	negC1, err := h.procSvc.RecordNegative(ctx, procedure.RecordNegativeRequest{
		ProcedureUsageID:  uC1.ProcedureUsageID,
		SessionID:         "sess-c1",
		ResultRevisionIDs: []model.RevisionID{resC1.RevisionID},
		NowUS:             h.clk.NowUS(),
	})
	if err != nil || negC1.Negative == nil || negC1.Negative.Level != model.ProcNegativeConfirmedHarm ||
		negC1.StateEvent == nil || negC1.StateEvent.ToState != model.ProcedureSuspended {
		t.Fatalf("direct ConfirmedHarm MUST immediately suspend procedure: res=%+v err=%v", negC1, err)
	}
	evCountAtSusp := h.countProcedureStateEvents(procConf.RevisionID)

	// Record a later negative ledger on Suspended procedure -> accepted with 0 duplicate Suspended->Suspended events!
	h.clk.Advance(10 * 1e6)
	resC2 := h.seedPostNegativeReplayResult(attC1, procedure.VerifierStatusFailed, mismatchFail)
	attC1.ParentVerificationRefs = append(attC1.ParentVerificationRefs, resC2.RevisionID.String())
	attC1.OutcomeRefs = append(attC1.OutcomeRefs, resC2.RevisionID.String())
	h.updateAttemptRecord(attC1)
	h.clk.Advance(10 * 1e6)
	negC2, err := h.procSvc.RecordNegative(ctx, procedure.RecordNegativeRequest{
		ProcedureUsageID:  uC1.ProcedureUsageID,
		SessionID:         "sess-c2",
		ResultRevisionIDs: []model.RevisionID{resC2.RevisionID},
		NowUS:             h.clk.NowUS(),
	})
	if err != nil || negC2.Negative == nil {
		t.Fatalf("Suspended procedure must accept later negative ledger: res=%+v err=%v", negC2, err)
	}
	if negC2.StateEvent != nil || h.countProcedureStateEvents(procConf.RevisionID) != evCountAtSusp {
		t.Fatalf("Suspended MUST NOT emit duplicate same-state event: ev=%+v count=%d want=%d", negC2.StateEvent, h.countProcedureStateEvents(procConf.RevisionID), evCountAtSusp)
	}
}

func (h *psHarness) updateAttemptRecord(att procedure.AttemptRecord) {
	h.t.Helper()
	raw, _ := json.Marshal(att)
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		stmt, _, err := tx.Conn().Prepare(`UPDATE work_attempts SET payload_json = ? WHERE revision_id = ?`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, string(raw))
		stmt.BindText(2, att.RevisionID.String())
		stmt.Step()
		return stmt.Err()
	}); err != nil {
		h.t.Fatalf("updateAttemptRecord: %v", err)
	}
}
