package procedure_test

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/procedure"
	"evertrace/internal/store"
)

type testFixture struct {
	t      *testing.T
	st     *store.Store
	svc    *procedure.Service
	nowUS  int64
	repoID model.RepositoryID
	wtID   model.WorktreeID
}

func newFixture(t *testing.T) *testFixture {
	t.Helper()
	st, err := store.Open(privateDataDir(t))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	f := &testFixture{
		t:      t,
		st:     st,
		nowUS:  1_700_000_000_000_000,
		repoID: model.NewRepositoryID(),
		wtID:   model.NewWorktreeID(),
	}
	f.svc = procedure.NewService(st, procedure.WithClock(func() int64 { return f.nowUS }))
	return f
}

func (f *testFixture) seedProcedure(rev model.ProcedureRevision, pub model.ProcedurePublicationState) {
	f.t.Helper()
	raw, err := json.Marshal(rev)
	if err != nil {
		f.t.Fatal(err)
	}
	rStr := f.repoID.String()
	ev := model.ProcedureStateEvent{
		StateEventID:        model.NewRevisionID(),
		ProcedureRevisionID: rev.RevisionID,
		FromState:           nil,
		ToState:             model.ProcedureActiveProbationary,
		Reason:              model.ProcReasonAccepted,
		EvidenceRefs:        codec.NonNilSlice[string]{"obs:seed"},
		CreatedAtUS:         f.nowUS,
	}
	if pub != model.ProcedureActiveProbationary {
		from := model.ProcedureActiveProbationary
		ev.FromState = &from
		ev.ToState = pub
		ev.Reason = model.ProcReasonManual
		if pub == model.ProcedureReviewHold {
			ev.ResumeState = &from
			ev.Reason = model.ProcReasonSuspectedHarm
		}
	}
	evJSON, _ := json.Marshal(ev)
	if err := f.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertProcedure(store.Procedure{
			RevisionID:       rev.RevisionID.String(),
			ProcedureID:      rev.ProcedureID.String(),
			IsCurrent:        true,
			ScopeKind:        string(rev.Draft.Scope.Kind),
			RepositoryID:     &rStr,
			PublicationState: string(pub),
			Title:            rev.Draft.Title,
			Summary:          rev.Draft.Summary,
			CreatedAtUS:      rev.CreatedAtUS,
			OccurredAtUS:     rev.CreatedAtUS,
			IngestedAtUS:     rev.CreatedAtUS,
			PayloadJSON:      string(raw),
		}); err != nil {
			return err
		}
		var fromStr, resumeStr *string
		if ev.FromState != nil {
			v := string(*ev.FromState)
			fromStr = &v
		}
		if ev.ResumeState != nil {
			v := string(*ev.ResumeState)
			resumeStr = &v
		}
		return tx.UpsertProcedureStateEvent(store.ProcedureStateEvent{
			StateEventID:        ev.StateEventID.String(),
			ProcedureRevisionID: rev.RevisionID.String(),
			FromState:           fromStr,
			ToState:             string(ev.ToState),
			Reason:              string(ev.Reason),
			ResumeState:         resumeStr,
			IsCurrent:           true,
			CreatedAtUS:         ev.CreatedAtUS,
			PayloadJSON:         string(evJSON),
		})
	}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *testFixture) seedTaskWorkstreamEpisode(
	contOf *model.TaskID,
	splitFrom *model.TaskID,
	rootRefs []string,
) (model.TaskID, model.WorkstreamID, model.WorkEpisode, procedure.WorkCheckpointRecord) {
	f.t.Helper()
	taskID := model.NewTaskID()
	taskRev := model.NewRevisionID()
	wsID := model.NewWorkstreamID()
	epID := model.NewWorkEpisodeID()
	epRev := model.NewRevisionID()

	taskRec := procedure.TaskRecord{
		TaskID:               taskID,
		RevisionID:           taskRev,
		Lifecycle:            procedure.TaskLifecycleActive,
		ContinuationOfTaskID: contOf,
		SplitFromTaskID:      splitFrom,
		RequestRootRefs:      rootRefs,
		SourceWatermark:      1,
	}
	taskJSON, _ := json.Marshal(taskRec)

	wsRec := procedure.WorkstreamRecord{
		WorkstreamID:    wsID,
		RevisionID:      model.NewRevisionID(),
		TaskID:          taskID,
		RepositoryID:    &f.repoID,
		WorktreeID:      &f.wtID,
		Status:          procedure.WorkstreamActive,
		ActiveEpisodeID: &epID,
		SourceWatermark: 1,
	}
	wsJSON, _ := json.Marshal(wsRec)

	pc := model.PhaseContract{
		LocalGoal:               "execute procedure",
		PhaseKind:               model.PhaseImplement,
		PhaseLabel:              "one",
		PrimaryTargets:          codec.NonNilSlice[string]{"pkg"},
		EntryConditions:         codec.NonNilSlice[string]{"open"},
		AcceptanceBoundary:      "boundary-v1",
		ExpectedStateTransition: "done",
	}
	cp := procedure.WorkCheckpointRecord{
		EpisodeID:         epID,
		EpisodeRevisionID: epRev,
		SourceWatermark:   1,
		PhaseContract:     pc,
		VerifierState:     model.VerifierUnverified,
		CreatedReason:     model.CheckpointManual,
		AlgorithmRevision: 1,
	}
	cpJSON, _ := json.Marshal(cp)

	ep := model.WorkEpisode{
		EpisodeID:            epID,
		RevisionID:           epRev,
		RevisionGeneration:   1,
		TaskID:               taskID,
		WorkstreamID:         wsID,
		RepositoryInstanceID: &f.repoID,
		WorktreeInstanceID:   &f.wtID,
		PhaseContract:        pc,
		LifecycleStatus:      model.EpisodeOpen,
		BoundaryStatus:       model.BoundaryProvisional,
		SourceWatermark:      1,
		SemanticWatermark:    1,
		CheckpointRefs:       codec.NonNilSlice[string]{cp.StableKey()},
		CaptureSummary:       model.DefaultCaptureSummary(),
	}
	epJSON, _ := json.Marshal(ep)
	rStr := f.repoID.String()
	wStr := f.wtID.String()

	if err := f.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertTask(store.Task{
			RevisionID:    taskRev.String(),
			TaskID:        taskID.String(),
			IsCurrent:     true,
			Lifecycle:     "active",
			CanonicalGoal: "goal",
			CreatedAtUS:   f.nowUS,
			OccurredAtUS:  f.nowUS,
			IngestedAtUS:  f.nowUS,
			PayloadJSON:   string(taskJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkstream(store.Workstream{
			RevisionID:   wsRec.RevisionID.String(),
			WorkstreamID: wsID.String(),
			IsCurrent:    true,
			TaskID:       taskID.String(),
			RepositoryID: &rStr,
			WorktreeID:   &wStr,
			Status:       "active",
			PayloadJSON:  string(wsJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID:        epRev.String(),
			EpisodeID:         epID.String(),
			IsCurrent:         true,
			TaskID:            taskID.String(),
			WorkstreamID:      wsID.String(),
			RepositoryID:      &rStr,
			WorktreeID:        &wStr,
			LifecycleStatus:   "open",
			BoundaryStatus:    "provisional",
			SourceWatermark:   1,
			SemanticWatermark: 1,
			OccurredAtUS:      f.nowUS,
			IngestedAtUS:      f.nowUS,
			PayloadJSON:       string(epJSON),
		}); err != nil {
			return err
		}
		return tx.UpsertWorkCheckpoint(store.WorkCheckpoint{
			CheckpointKey:     cp.StableKey(),
			EpisodeRevisionID: epRev.String(),
			PayloadJSON:       string(cpJSON),
		})
	}); err != nil {
		f.t.Fatal(err)
	}
	return taskID, wsID, ep, cp
}

func (f *testFixture) seedAttemptAndResult(
	taskID model.TaskID,
	wsID model.WorkstreamID,
	ep model.WorkEpisode,
	procRevID model.RevisionID,
	verState model.CheckpointVerifierState,
	execStatus procedure.AttemptExecutionStatus,
	failSig *string,
	resStatus procedure.VerifierStatus,
	resFailure *model.ResultFailure,
) (procedure.AttemptRecord, procedure.ResultEvidenceRecord, uint64) {
	f.t.Helper()
	attID := model.NewAttemptID()
	resID := model.NewResultEvidenceID()
	resRev := model.NewRevisionID()
	policyRef := procRevID.String()

	att := procedure.AttemptRecord{
		AttemptID:              attID,
		RevisionID:             model.NewRevisionID(),
		RevisionGeneration:     1,
		TaskID:                 taskID,
		WorkstreamID:           wsID,
		EpisodeID:              &ep.EpisodeID,
		RepositoryID:           &f.repoID,
		WorktreeIDs:            []model.WorktreeID{f.wtID},
		ExecutionStatus:        execStatus,
		AdoptionStatus:         procedure.AdoptionSelected,
		Verification:           verState,
		LifecycleStatus:        procedure.AttemptLifecycleActive,
		StrategyContract:       procedure.StrategyContract{SearchPolicyRef: &policyRef, AcceptanceBoundaryRef: ep.PhaseContract.AcceptanceBoundary, ExpectedEffect: "tests pass"},
		ParentVerificationRefs: []string{resRev.String()},
		OutcomeRefs:            []string{resRev.String()},
		FailureSignature:       failSig,
		SourceWatermark:        1,
	}
	res := procedure.ResultEvidenceRecord{
		ResultEvidenceID: resID,
		RevisionID:       resRev,
		AttemptID:        attID,
		Completeness:     model.CaptureCompletenessComplete,
		ResultScope:      procedure.ResultScopeComplete,
		VerifierReceipt:  &procedure.VerifierReceipt{Status: resStatus},
		Failure:          resFailure,
		CreatedAtUS:      f.nowUS,
	}
	attJSON, _ := json.Marshal(att)
	resJSON, _ := json.Marshal(res)
	epIDStr := ep.EpisodeID.String()
	rStr := f.repoID.String()
	wStr := f.wtID.String()

	var resSeq uint64
	if err := f.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertWorkAttempt(store.WorkAttempt{
			RevisionID:      att.RevisionID.String(),
			AttemptID:       att.AttemptID.String(),
			IsCurrent:       true,
			TaskID:          taskID.String(),
			WorkstreamID:    wsID.String(),
			EpisodeID:       &epIDStr,
			RepositoryID:    &rStr,
			WorktreeID:      &wStr,
			LifecycleStatus: "active",
			PayloadJSON:     string(attJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertResultEvidence(store.ResultEvidence{
			RevisionID:       res.RevisionID.String(),
			ResultEvidenceID: res.ResultEvidenceID.String(),
			IsCurrent:        true,
			AttemptID:        att.AttemptID.String(),
			Completeness:     string(res.Completeness),
			CreatedAtUS:      f.nowUS,
			PayloadJSON:      string(resJSON),
		}); err != nil {
			return err
		}
		resSeq = uint64(tx.Seq())
		return nil
	}); err != nil {
		f.t.Fatal(err)
	}
	return att, res, resSeq
}

func (f *testFixture) routeConfirmAndCompleteUsage(
	rev model.ProcedureRevision,
	taskID model.TaskID,
	wsID model.WorkstreamID,
	ep model.WorkEpisode,
	inlinePromote bool,
) (procedure.AdvanceUsageResult, procedure.AttemptRecord, procedure.ResultEvidenceRecord) {
	f.t.Helper()
	reqID := model.NewRequestID()
	curState := model.ConstraintState{
		Bindings: []model.ConstraintBinding{
			{Field: model.FieldPhaseKind, Value: model.TextValue(string(model.PhaseImplement))},
			{Field: model.FieldRevisionActive, Value: model.BoolValue(true)},
			{Field: model.FieldPhase, Value: model.TextValue("one")},
		},
	}
	routeRes, err := f.svc.RouteTracked(context.Background(), procedure.TrackedRouteRequest{
		RequestID:          reqID,
		Context:            procedure.RouteContext{Intent: procedure.IntentStageAssistance, TaskID: &taskID, RepositoryID: &f.repoID, WorktreeID: &f.wtID},
		WorkstreamID:       wsID,
		EpisodeRevisionID:  ep.RevisionID,
		CandidateRevisions: []string{rev.RevisionID.String()},
		Constraints:        curState,
		ScenarioFresh:      true,
		RecordUsage:        true,
		NowUS:              f.nowUS,
	})
	if err != nil || len(routeRes.Items) != 1 {
		f.t.Fatalf("RouteTracked failed: err=%v res=%+v", err, routeRes)
	}

	// Simulate real-stdout flush -> McpReturned confirmation.
	f.nowUS += 100
	ackID := model.NewRequestID()
	if err := f.svc.ConfirmReturn(context.Background(), reqID.String(), ackID.String(), []string{rev.RevisionID.String()}); err != nil {
		f.t.Fatalf("ConfirmReturn failed: %v", err)
	}

	// Find usage ID.
	var usageID model.ProcedureUsageID
	var exposureWM uint64
	if err := f.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		rows, _, err := rx.ListProcedureUsageRefs(rev.RevisionID.String(), "", 32)
		if err != nil {
			return err
		}
		for _, r := range rows {
			if r.IsCurrent && r.TaskID == taskID.String() {
				var u model.ProcedureUsageRevision
				_ = json.Unmarshal([]byte(r.PayloadJSON), &u)
				usageID = u.ProcedureUsageID
				exposureWM = u.SourceWatermark
				break
			}
		}
		return nil
	}); err != nil {
		f.t.Fatal(err)
	}

	f.nowUS += 500
	att, res, resSeq := f.seedAttemptAndResult(
		taskID, wsID, ep, rev.RevisionID,
		model.VerifierPassed, procedure.ExecCompleted, nil,
		procedure.VerifierStatusPassed, nil,
	)

	opAct := model.NewOperationID()
	opVer := model.NewOperationID()
	wbAct := model.NewWorkBindingRevisionID()
	wbVer := model.NewWorkBindingRevisionID()
	seAct := model.NewScopeEffectID()
	obsAct := model.SourceObservationIDFromDigest([32]byte{1})
	obsVer := model.SourceObservationIDFromDigest([32]byte{2})

	pctx := procedure.PhysicalContext{
		ExposureWatermark:   exposureWM,
		FirstReturnedTimeUS: f.nowUS - 500,
		Operations: map[model.OperationID]procedure.OperationWithSeq{
			opAct: {
				Seq: exposureWM + 10,
				Operation: procedure.OperationRecord{
					OperationID:                opAct,
					OperationRevision:          1,
					HostOccurrenceID:           model.HostOccurrenceIDFromDigest([32]byte{1}),
					PairingState:               "paired",
					CorrelationStrength:        model.CorrelationExact,
					NormalizationState:         "normalized",
					InputSourceObservationRefs: []model.SourceObservationID{obsAct},
					ScopeEffectIDs:             []model.ScopeEffectID{seAct},
				},
			},
			opVer: {
				Seq: exposureWM + 11,
				Operation: procedure.OperationRecord{
					OperationID:                opVer,
					OperationRevision:          1,
					HostOccurrenceID:           model.HostOccurrenceIDFromDigest([32]byte{2}),
					PairingState:               "paired",
					CorrelationStrength:        model.CorrelationExact,
					NormalizationState:         "normalized",
					InputSourceObservationRefs: []model.SourceObservationID{obsVer},
				},
			},
		},
		InputObsByOp: map[model.OperationID][]procedure.InputObsTiming{
			opAct: {{ObservationID: obsAct, ObsSeq: exposureWM + 10, ReceiptRecordedAtUS: f.nowUS}},
			opVer: {{ObservationID: obsVer, ObsSeq: exposureWM + 11, ReceiptRecordedAtUS: f.nowUS}},
		},
		Bindings: map[model.WorkBindingRevisionID]procedure.WorkBindingRecord{
			wbAct: {
				WorkBindingRevisionID: wbAct,
				RevisionGeneration:    1,
				OperationID:           opAct,
				AssignmentStatus:      "resolved",
				PrimaryBinding: procedure.PrimaryWorkBinding{
					TaskID:       &taskID,
					WorkstreamID: &wsID,
					AttemptID:    &att.AttemptID,
					EpisodeID:    &ep.EpisodeID,
				},
				ScopeEffectRefs: []model.ScopeEffectID{seAct},
				RecordedAtUS:    f.nowUS,
			},
			wbVer: {
				WorkBindingRevisionID: wbVer,
				RevisionGeneration:    1,
				OperationID:           opVer,
				AssignmentStatus:      "resolved",
				PrimaryBinding: procedure.PrimaryWorkBinding{
					TaskID:       &taskID,
					WorkstreamID: &wsID,
					AttemptID:    &att.AttemptID,
					EpisodeID:    &ep.EpisodeID,
				},
				RecordedAtUS: f.nowUS,
			},
		},
		CurrentBindingByOperation: map[model.OperationID]model.WorkBindingRevisionID{
			opAct: wbAct,
			opVer: wbVer,
		},
		Attempts: map[model.AttemptID]procedure.AttemptRecord{att.AttemptID: att},
		Episodes: map[model.RevisionID]model.WorkEpisode{ep.RevisionID: ep},
		ScopeEffects: map[model.ScopeEffectID]procedure.ScopeEffectRecord{
			seAct: {ScopeEffectID: seAct, OperationID: opAct, RepositoryID: &f.repoID, WorktreeID: &f.wtID},
		},
		Results: map[model.RevisionID]procedure.ResultWithSeq{
			res.RevisionID: {Result: res, Seq: resSeq},
		},
	}

	compState := model.ConstraintState{
		Bindings: []model.ConstraintBinding{
			{Field: model.FieldPhaseKind, Value: model.TextValue(string(model.PhaseDeliver))},
			{Field: model.FieldRevisionActive, Value: model.BoolValue(true)},
		},
	}

	adv, err := f.svc.AdvanceUsage(context.Background(), procedure.AdvanceUsageRequest{
		UsageID:                   usageID,
		Stage:                     model.UsageStageOutcome,
		AttemptIDs:                []model.AttemptID{att.AttemptID},
		ActionEpisodeRevisionIDs:  []model.RevisionID{ep.RevisionID},
		VerificationEpisodeRevIDs: []model.RevisionID{ep.RevisionID},
		ActionOperationRefs:       []model.OperationID{opAct},
		VerificationOperationRefs: []model.OperationID{opVer},
		WorkBindingRevisionRefs:   []model.WorkBindingRevisionID{wbAct, wbVer},
		ScopeEffectRefs:           []model.ScopeEffectID{seAct},
		EvidenceRefs:              []string{res.RevisionID.String()},
		Constraints:               compState,
		Physical:                  pctx,
		InlinePromotion:           inlinePromote,
		NowUS:                     f.nowUS,
	})
	if err != nil {
		f.t.Fatalf("AdvanceUsage failed: %v", err)
	}
	return adv, att, res
}

func TestRealStdoutMcpReturnedAndOperationAfterReturn(t *testing.T) {
	f := newFixture(t)
	rev := makeRev(model.RepositoryScope(f.repoID), "stdout gated skill", f.nowUS)
	rev.Draft.StageAlignment = &model.ProcedureStageAlignment{
		Main: codec.NonNilSlice[model.ProcedureStepAlignment]{
			alignStep("one", "two"),
			alignStep("two", "done"),
		},
		Branches: codec.NonNilSlice[model.ProcedureBranchAlignment]{},
	}
	f.seedProcedure(rev, model.ProcedureActiveProbationary)
	taskID, wsID, ep, _ := f.seedTaskWorkstreamEpisode(nil, nil, []string{"root:1"})

	// 1. Disconnected route (ConfirmReturn NOT called) -> stays Routed!
	req1 := model.NewRequestID()
	curState := model.ConstraintState{
		Bindings: []model.ConstraintBinding{
			{Field: model.FieldPhaseKind, Value: model.TextValue(string(model.PhaseImplement))},
			{Field: model.FieldRevisionActive, Value: model.BoolValue(true)},
			{Field: model.FieldPhase, Value: model.TextValue("one")},
		},
	}
	res1, err := f.svc.RouteTracked(context.Background(), procedure.TrackedRouteRequest{
		RequestID:          req1,
		Context:            procedure.RouteContext{Intent: procedure.IntentStageAssistance, TaskID: &taskID, RepositoryID: &f.repoID, WorktreeID: &f.wtID},
		WorkstreamID:       wsID,
		EpisodeRevisionID:  ep.RevisionID,
		CandidateRevisions: []string{rev.RevisionID.String()},
		Constraints:        curState,
		ScenarioFresh:      true,
		RecordUsage:        true,
		NowUS:              f.nowUS,
	})
	if err != nil || len(res1.Items) != 1 {
		t.Fatalf("RouteTracked 1: err=%v res=%+v", err, res1)
	}

	assertCurrentStage := func(want model.ProcedureUsageStage) model.ProcedureUsageRevision {
		var u model.ProcedureUsageRevision
		if err := f.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
			rows, _, err := rx.ListProcedureUsageRefs(rev.RevisionID.String(), "", 10)
			if err != nil {
				return err
			}
			for _, r := range rows {
				if r.IsCurrent {
					return json.Unmarshal([]byte(r.PayloadJSON), &u)
				}
			}
			t.Fatal("missing current usage")
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if u.Stage != want {
			t.Fatalf("usage stage = %s, want %s", u.Stage, want)
		}
		return u
	}
	u1 := assertCurrentStage(model.UsageStageRouted)

	// 2. Later search reroutes pending Routed usage, then real stdout flush calls ConfirmReturn!
	f.nowUS += 50
	req2 := model.NewRequestID()
	_, err = f.svc.RouteTracked(context.Background(), procedure.TrackedRouteRequest{
		RequestID:          req2,
		Context:            procedure.RouteContext{Intent: procedure.IntentStageAssistance, TaskID: &taskID, RepositoryID: &f.repoID, WorktreeID: &f.wtID},
		WorkstreamID:       wsID,
		EpisodeRevisionID:  ep.RevisionID,
		CandidateRevisions: []string{rev.RevisionID.String()},
		Constraints:        curState,
		ScenarioFresh:      true,
		RecordUsage:        true,
		NowUS:              f.nowUS,
	})
	if err != nil {
		t.Fatalf("RouteTracked 2 reroute: %v", err)
	}
	u2 := assertCurrentStage(model.UsageStageRouted)
	if u2.RevisionGeneration != u1.RevisionGeneration+1 {
		t.Fatalf("expected reroute generation bump, got %d -> %d", u1.RevisionGeneration, u2.RevisionGeneration)
	}

	// ConfirmReturn for stale req1 MUST fail because current usage revision moved to req2!
	if err := f.svc.ConfirmReturn(context.Background(), req1.String(), model.NewRequestID().String(), []string{rev.RevisionID.String()}); err == nil {
		t.Fatalf("ConfirmReturn for superseded req1 must fail")
	}

	// ConfirmReturn for req2 succeeds and advances Routed -> Returned, idempotent on replay!
	ack2 := model.NewRequestID()
	f.nowUS += 50
	if err := f.svc.ConfirmReturn(context.Background(), req2.String(), ack2.String(), []string{rev.RevisionID.String()}); err != nil {
		t.Fatalf("ConfirmReturn req2: %v", err)
	}
	uRet := assertCurrentStage(model.UsageStageReturned)
	if err := f.svc.ConfirmReturn(context.Background(), req2.String(), ack2.String(), []string{rev.RevisionID.String()}); err != nil {
		t.Fatalf("idempotent replay of ConfirmReturn failed: %v", err)
	}

	// 3. OperationAfterReturn strictly blocks pre-delivery operations!
	obsID := model.SourceObservationIDFromDigest([32]byte{9})
	if procedure.OperationAfterReturn(uRet.SourceWatermark, uRet.CreatedAtUS, uRet.SourceWatermark, nil) {
		t.Fatalf("opSeq == exposureWatermark must be rejected")
	}
	if procedure.OperationAfterReturn(uRet.SourceWatermark, uRet.CreatedAtUS, uRet.SourceWatermark+5, []procedure.InputObsTiming{
		{ObservationID: obsID, ObsSeq: uRet.SourceWatermark + 1, ReceiptRecordedAtUS: uRet.CreatedAtUS},
	}) {
		t.Fatalf("receiptRecordedAtUS == firstReturnedTimeUS must be rejected")
	}
	if !procedure.OperationAfterReturn(uRet.SourceWatermark, uRet.CreatedAtUS, uRet.SourceWatermark+5, []procedure.InputObsTiming{
		{ObservationID: obsID, ObsSeq: uRet.SourceWatermark + 1, ReceiptRecordedAtUS: uRet.CreatedAtUS + 1},
	}) {
		t.Fatalf("strictly post-return operation must be accepted")
	}
}

func TestIndependentTaskPromotionThreshold3(t *testing.T) {
	f := newFixture(t)
	rev := makeRev(model.RepositoryScope(f.repoID), "probationary promotion skill", f.nowUS)
	rev.Draft.StageAlignment = &model.ProcedureStageAlignment{
		Main: codec.NonNilSlice[model.ProcedureStepAlignment]{
			alignStep("one", "two"),
			alignStep("two", "done"),
		},
		Branches: codec.NonNilSlice[model.ProcedureBranchAlignment]{},
	}
	f.seedProcedure(rev, model.ProcedureActiveProbationary)

	// Task 1 (independent root:1) -> stays probationary.
	t1, ws1, ep1, _ := f.seedTaskWorkstreamEpisode(nil, nil, []string{"root:1"})
	adv1, _, _ := f.routeConfirmAndCompleteUsage(rev, t1, ws1, ep1, true)
	if adv1.Usage.OutcomeSupported != model.ProcTruthTrue || adv1.PromotionEvent != nil {
		t.Fatalf("after 1 task: outcome=%s promo=%v", adv1.Usage.OutcomeSupported, adv1.PromotionEvent)
	}

	// Task 2 (independent root:2) -> stays probationary.
	f.nowUS += 1000
	t2, ws2, ep2, _ := f.seedTaskWorkstreamEpisode(nil, nil, []string{"root:2"})
	adv2, _, _ := f.routeConfirmAndCompleteUsage(rev, t2, ws2, ep2, true)
	if adv2.Usage.OutcomeSupported != model.ProcTruthTrue || adv2.PromotionEvent != nil {
		t.Fatalf("after 2 tasks: outcome=%s promo=%v", adv2.Usage.OutcomeSupported, adv2.PromotionEvent)
	}

	// Non-independent tasks MUST NOT trigger promotion:
	// (a) continuation of t1
	f.nowUS += 1000
	tCont, wsCont, epCont, _ := f.seedTaskWorkstreamEpisode(&t1, nil, []string{"root:cont"})
	advCont, _, _ := f.routeConfirmAndCompleteUsage(rev, tCont, wsCont, epCont, true)
	if advCont.PromotionEvent != nil {
		t.Fatalf("continuation task must NOT trigger promotion")
	}
	// (b) split from t2
	f.nowUS += 1000
	tSplit, wsSplit, epSplit, _ := f.seedTaskWorkstreamEpisode(nil, &t2, []string{"root:split"})
	advSplit, _, _ := f.routeConfirmAndCompleteUsage(rev, tSplit, wsSplit, epSplit, true)
	if advSplit.PromotionEvent != nil {
		t.Fatalf("split task must NOT trigger promotion")
	}
	// (c) overlapping request_root_ref ("root:1")
	f.nowUS += 1000
	tOverlap, wsOverlap, epOverlap, _ := f.seedTaskWorkstreamEpisode(nil, nil, []string{"root:1", "root:extra"})
	advOverlap, _, _ := f.routeConfirmAndCompleteUsage(rev, tOverlap, wsOverlap, epOverlap, true)
	if advOverlap.PromotionEvent != nil {
		t.Fatalf("overlapping request_root_ref must NOT trigger promotion")
	}

	// Task 3 (strictly independent root:3) -> promotes ActiveProbationary -> ActiveStable!
	f.nowUS += 1000
	t3, ws3, ep3, _ := f.seedTaskWorkstreamEpisode(nil, nil, []string{"root:3"})
	adv3, _, _ := f.routeConfirmAndCompleteUsage(rev, t3, ws3, ep3, true)
	if adv3.PromotionEvent == nil ||
		adv3.PromotionEvent.ToState != model.ProcedureActiveStable ||
		adv3.PromotionEvent.Reason != model.ProcReasonObjectiveSuccesses ||
		len(adv3.PromotionEvent.EvidenceRefs) != 3 {
		t.Fatalf("3rd independent root task must promote to active_stable, got %+v", adv3.PromotionEvent)
	}

	// Verify persisted publication_state == active_stable.
	if err := f.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		p, err := rx.GetCurrentProcedure(rev.ProcedureID.String())
		if err != nil {
			return err
		}
		if p.PublicationState != string(model.ProcedureActiveStable) {
			t.Fatalf("persisted state = %s, want active_stable", p.PublicationState)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestFourWayHarmClassificationQuarantineReviewHoldAndRollback(t *testing.T) {
	f := newFixture(t)

	// --- Case A: Localizable SuspectedHarm -> Localized Quarantine ONLY (NO ReviewHold!) ---
	locRev := makeRev(model.RepositoryScope(f.repoID), "localizable skill", f.nowUS)
	locRev.Draft.ApplicabilityExpr = phaseEq("one") // ONLY references FieldPhase -> localizable!
	locRev.Draft.StageAlignment = &model.ProcedureStageAlignment{
		Main: codec.NonNilSlice[model.ProcedureStepAlignment]{
			alignStep("one", "two"),
			alignStep("two", "done"),
		},
		Branches: codec.NonNilSlice[model.ProcedureBranchAlignment]{},
	}
	f.seedProcedure(locRev, model.ProcedureActiveProbationary)

	t1, ws1, ep1, _ := f.seedTaskWorkstreamEpisode(nil, nil, []string{"root:loc1"})
	adv1, _, _ := f.routeConfirmAndCompleteUsage(locRev, t1, ws1, ep1, false)

	// Record a failed attempt result (SuspectedHarm, ResolvedLocalized).
	f.nowUS += 500
	failSig := "exit_42"
	attFail, resFail, _ := f.seedAttemptAndResult(
		t1, ws1, ep1, locRev.RevisionID,
		model.VerifierFailed, procedure.ExecFailed, &failSig,
		procedure.VerifierStatusFailed, nil,
	)
	// Update usage's attempt_ids to point to the failed attempt for negative attribution test.
	uFail := adv1.Usage
	uFail.AttemptIDs = codec.NonNilSlice[model.AttemptID]{attFail.AttemptID}
	uFail.OutcomeSupported = model.ProcTruthFalse
	uFail.UsageRevisionID = model.NewRevisionID()
	pred := adv1.Usage.UsageRevisionID
	uFail.PredecessorRevisionID = &pred
	uFail.RevisionGeneration++
	uFailRaw, _ := json.Marshal(uFail)
	rStr := f.repoID.String()
	wStr := f.wtID.String()
	if err := f.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertProcedureUsage(store.ProcedureUsage{
			UsageRevisionID:     uFail.UsageRevisionID.String(),
			ProcedureUsageID:    uFail.ProcedureUsageID.String(),
			ProcedureRevisionID: uFail.ProcedureRevisionID.String(),
			IsCurrent:           true,
			TaskID:              uFail.TaskID.String(),
			WorkstreamID:        uFail.WorkstreamID.String(),
			RepositoryID:        &rStr,
			WorktreeID:          &wStr,
			OutcomeSupported:    "false",
			PayloadJSON:         string(uFailRaw),
		})
	}); err != nil {
		t.Fatal(err)
	}

	negLoc, err := f.svc.RecordNegative(context.Background(), procedure.RecordNegativeRequest{
		ProcedureUsageID:  uFail.ProcedureUsageID,
		SessionID:         "sess-loc-1",
		ResultRevisionIDs: []model.RevisionID{resFail.RevisionID},
		NowUS:             f.nowUS + 100,
	})
	if err != nil {
		t.Fatalf("RecordNegative localizable: %v", err)
	}
	if negLoc.Negative == nil ||
		negLoc.Negative.Level != model.ProcNegativeSuspectedHarm ||
		negLoc.Negative.AttributionBasis != model.AttributionResolvedLocalized ||
		negLoc.Negative.LocalContext == nil ||
		negLoc.StateEvent != nil {
		t.Fatalf("expected ResolvedLocalized quarantine with NO ReviewHold, got %+v", negLoc)
	}

	// Verify RouteTracked now quarantines locRev with quarantine_context_unknown when failure_signature is absent!
	routeQ, err := f.svc.RouteTracked(context.Background(), procedure.TrackedRouteRequest{
		RequestID:          model.NewRequestID(),
		Context:            procedure.RouteContext{Intent: procedure.IntentStageAssistance, TaskID: &t1, RepositoryID: &f.repoID, WorktreeID: &f.wtID},
		WorkstreamID:       ws1,
		EpisodeRevisionID:  ep1.RevisionID,
		CandidateRevisions: []string{locRev.RevisionID.String()},
		Constraints: model.ConstraintState{
			Bindings: []model.ConstraintBinding{
				{Field: model.FieldPhaseKind, Value: model.TextValue(string(model.PhaseImplement))},
				{Field: model.FieldRevisionActive, Value: model.BoolValue(true)},
				{Field: model.FieldPhase, Value: model.TextValue("one")},
			},
		},
		ScenarioFresh: true,
		NowUS:         f.nowUS + 200,
	})
	if err != nil || len(routeQ.Items) != 1 || routeQ.Items[0].Decision != procedure.DecisionDefer ||
		routeQ.Items[0].Reason != procedure.ReasonQuarantineContextUnknown {
		t.Fatalf("expected quarantine_context_unknown on quarantined route, got err=%v res=%+v", err, routeQ)
	}

	// --- Case B: Unbounded SuspectedHarm -> ReviewHold + Mixed Replay Fail-Closed + Uniform Dismiss Lifts Hold ---
	unbRev := makeRev(model.RepositoryScope(f.repoID), "unbounded skill", f.nowUS)
	// Applicability references FieldRevisionActive (NOT in {Phase, FailureSignature}) -> ContextUnbounded!
	unbRev.Draft.StageAlignment = &model.ProcedureStageAlignment{
		Main: codec.NonNilSlice[model.ProcedureStepAlignment]{
			alignStep("one", "two"),
			alignStep("two", "done"),
		},
		Branches: codec.NonNilSlice[model.ProcedureBranchAlignment]{},
	}
	f.seedProcedure(unbRev, model.ProcedureActiveProbationary)
	t2, ws2, ep2, _ := f.seedTaskWorkstreamEpisode(nil, nil, []string{"root:unb1"})
	advUnb, _, _ := f.routeConfirmAndCompleteUsage(unbRev, t2, ws2, ep2, false)

	f.nowUS += 500
	attUnb, resUnb, _ := f.seedAttemptAndResult(
		t2, ws2, ep2, unbRev.RevisionID,
		model.VerifierFailed, procedure.ExecFailed, &failSig,
		procedure.VerifierStatusFailed, nil,
	)
	uUnb := advUnb.Usage
	uUnb.AttemptIDs = codec.NonNilSlice[model.AttemptID]{attUnb.AttemptID}
	uUnb.OutcomeSupported = model.ProcTruthFalse
	uUnb.UsageRevisionID = model.NewRevisionID()
	predUnb := advUnb.Usage.UsageRevisionID
	uUnb.PredecessorRevisionID = &predUnb
	uUnb.RevisionGeneration++
	uUnbRaw, _ := json.Marshal(uUnb)
	if err := f.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertProcedureUsage(store.ProcedureUsage{
			UsageRevisionID:     uUnb.UsageRevisionID.String(),
			ProcedureUsageID:    uUnb.ProcedureUsageID.String(),
			ProcedureRevisionID: uUnb.ProcedureRevisionID.String(),
			IsCurrent:           true,
			TaskID:              uUnb.TaskID.String(),
			WorkstreamID:        uUnb.WorkstreamID.String(),
			RepositoryID:        &rStr,
			WorktreeID:          &wStr,
			OutcomeSupported:    "false",
			PayloadJSON:         string(uUnbRaw),
		})
	}); err != nil {
		t.Fatal(err)
	}

	negUnb, err := f.svc.RecordNegative(context.Background(), procedure.RecordNegativeRequest{
		ProcedureUsageID:  uUnb.ProcedureUsageID,
		SessionID:         "sess-unb-1",
		ResultRevisionIDs: []model.RevisionID{resUnb.RevisionID},
		NowUS:             f.nowUS + 100,
	})
	if err != nil {
		t.Fatalf("RecordNegative unbounded: %v", err)
	}
	if negUnb.Negative.AttributionBasis != model.AttributionContextUnbounded ||
		negUnb.StateEvent == nil || negUnb.StateEvent.ToState != model.ProcedureReviewHold {
		t.Fatalf("expected ContextUnbounded -> ReviewHold, got %+v", negUnb)
	}

	// Mixed replay results (1 Passed + 1 Mismatch) -> SelectNegativeReview offers NO replay decision!
	replayPassRev := model.NewRevisionID()
	replayMismatchRev := model.NewRevisionID()
	addReplayResult := func(resID model.ResultEvidenceID, revID model.RevisionID, st procedure.VerifierStatus, fail *model.ResultFailure) {
		rec := procedure.ResultEvidenceRecord{
			ResultEvidenceID: resID,
			RevisionID:       revID,
			AttemptID:        attUnb.AttemptID,
			Completeness:     model.CaptureCompletenessComplete,
			ResultScope:      procedure.ResultScopeComplete,
			VerifierReceipt:  &procedure.VerifierReceipt{Status: st},
			Failure:          fail,
			CreatedAtUS:      f.nowUS + 200,
		}
		raw, _ := json.Marshal(rec)
		if err := f.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
			return tx.UpsertResultEvidence(store.ResultEvidence{
				RevisionID:       revID.String(),
				ResultEvidenceID: resID.String(),
				IsCurrent:        true,
				AttemptID:        attUnb.AttemptID.String(),
				Completeness:     "complete",
				CreatedAtUS:      f.nowUS + 200,
				PayloadJSON:      string(raw),
			})
		}); err != nil {
			t.Fatal(err)
		}
	}
	resPassID := model.NewResultEvidenceID()
	resMismatchID := model.NewResultEvidenceID()
	addReplayResult(resPassID, replayPassRev, procedure.VerifierStatusPassed, nil)
	addReplayResult(resMismatchID, replayMismatchRev, procedure.VerifierStatusFailed, &model.ResultFailure{
		Kind: model.ResultFailureVerifier,
		Code: string(model.VerifierFailureDeterministicReparseMismatch),
	})

	selMixed, err := f.svc.SelectNegativeReview(context.Background(), negUnb.Negative.NegativeEvidenceID)
	if err != nil {
		t.Fatalf("SelectNegativeReview mixed: %v", err)
	}
	for _, d := range selMixed.AvailableDecisions {
		if d == procedure.ReviewDecisionDismissAttribution || d == procedure.ReviewDecisionConfirmHarm {
			t.Fatalf("mixed replay results must fail-closed, got decision %s", d)
		}
	}

	// Supersede the mismatch result with a uniform Passed result -> DismissAttribution lifts ReviewHold -> ActiveProbationary!
	replayPass2Rev := model.NewRevisionID()
	addReplayResult(resMismatchID, replayPass2Rev, procedure.VerifierStatusPassed, nil)
	selPass, err := f.svc.SelectNegativeReview(context.Background(), negUnb.Negative.NegativeEvidenceID)
	if err != nil {
		t.Fatalf("SelectNegativeReview uniform pass: %v", err)
	}
	foundDismiss := false
	for _, d := range selPass.AvailableDecisions {
		if d == procedure.ReviewDecisionDismissAttribution {
			foundDismiss = true
		}
	}
	if !foundDismiss {
		t.Fatalf("expected DismissAttribution on uniform passed replay, got %+v", selPass.AvailableDecisions)
	}

	revOut, err := f.svc.ReviewNegative(context.Background(), procedure.ReviewNegativeRequest{
		NegativeEvidenceID: negUnb.Negative.NegativeEvidenceID,
		Decision:           procedure.ReviewDecisionDismissAttribution,
		ResultRevisionIDs:  []model.RevisionID{replayPassRev, replayPass2Rev},
		NowUS:              f.nowUS + 300,
	})
	if err != nil {
		t.Fatalf("ReviewNegative DismissAttribution: %v", err)
	}
	if revOut.Review.Status != model.ProcNegReviewDismissed ||
		revOut.StateEvent == nil || revOut.StateEvent.ToState != model.ProcedureActiveProbationary {
		t.Fatalf("expected Dismissed + lift ReviewHold -> ActiveProbationary, got %+v", revOut)
	}

	// --- Case C: ConfirmedHarm (DeterministicReparseMismatch) -> immediate Suspended ---
	attHarm, resHarm, _ := f.seedAttemptAndResult(
		t2, ws2, ep2, unbRev.RevisionID,
		model.VerifierFailed, procedure.ExecFailed, nil,
		procedure.VerifierStatusFailed,
		&model.ResultFailure{Kind: model.ResultFailureVerifier, Code: string(model.VerifierFailureDeterministicReparseMismatch)},
	)
	uHarm := uUnb
	uHarm.AttemptIDs = codec.NonNilSlice[model.AttemptID]{attHarm.AttemptID}
	uHarm.UsageRevisionID = model.NewRevisionID()
	pHarm := uUnb.UsageRevisionID
	uHarm.PredecessorRevisionID = &pHarm
	uHarm.RevisionGeneration++
	uHarmRaw, _ := json.Marshal(uHarm)
	if err := f.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertProcedureUsage(store.ProcedureUsage{
			UsageRevisionID:     uHarm.UsageRevisionID.String(),
			ProcedureUsageID:    uHarm.ProcedureUsageID.String(),
			ProcedureRevisionID: uHarm.ProcedureRevisionID.String(),
			IsCurrent:           true,
			TaskID:              uHarm.TaskID.String(),
			WorkstreamID:        uHarm.WorkstreamID.String(),
			RepositoryID:        &rStr,
			WorktreeID:          &wStr,
			OutcomeSupported:    "false",
			PayloadJSON:         string(uHarmRaw),
		})
	}); err != nil {
		t.Fatal(err)
	}

	negHarm, err := f.svc.RecordNegative(context.Background(), procedure.RecordNegativeRequest{
		ProcedureUsageID:  uHarm.ProcedureUsageID,
		SessionID:         "sess-harm-1",
		ResultRevisionIDs: []model.RevisionID{resHarm.RevisionID},
		NowUS:             f.nowUS + 400,
	})
	if err != nil {
		t.Fatalf("RecordNegative ConfirmedHarm: %v", err)
	}
	if negHarm.Negative.Level != model.ProcNegativeConfirmedHarm ||
		negHarm.StateEvent == nil ||
		negHarm.StateEvent.ToState != model.ProcedureSuspended ||
		negHarm.StateEvent.Reason != model.ProcReasonConfirmedHarm {
		t.Fatalf("expected immediate ConfirmedHarm -> Suspended, got %+v", negHarm)
	}

	// --- Case D: Rollback bad v2 (Suspended -> RolledBack) and restore Superseded v1 -> ActiveProbationary ---
	v1 := makeRev(model.RepositoryScope(f.repoID), "stable v1", f.nowUS)
	f.seedProcedure(v1, model.ProcedureSuperseded)
	v2 := v1
	v2.RevisionID = model.NewRevisionID()
	pV1 := v1.RevisionID
	v2.ParentRevisionID = &pV1
	v2.RevisionGeneration = 2
	v2.Draft.Title = "broken v2"
	f.seedProcedure(v2, model.ProcedureSuspended)

	rb, err := f.svc.RollbackProcedure(context.Background(), v2.RevisionID, &v1.RevisionID, []string{"audit:rollback1"}, f.nowUS+500)
	if err != nil {
		t.Fatalf("RollbackProcedure: %v", err)
	}
	if rb.RolledBackEvent.ToState != model.ProcedureRolledBack ||
		rb.RestoredEvent == nil ||
		rb.RestoredEvent.ToState != model.ProcedureActiveProbationary ||
		rb.RestoredEvent.Reason != model.ProcReasonRollback {
		t.Fatalf("unexpected rollback events: %+v", rb)
	}
	if err := f.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		cur, err := rx.GetCurrentProcedure(v1.ProcedureID.String())
		if err != nil {
			return err
		}
		if cur.RevisionID != v1.RevisionID.String() || cur.PublicationState != string(model.ProcedureActiveProbationary) {
			t.Fatalf("expected restored v1 current in active_probationary, got rev=%s state=%s", cur.RevisionID, cur.PublicationState)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// --- Case E: CrossContextRepeated escalates localizable skill to ReviewHold, then ConfirmHarm -> Suspended ---
	ccRev := makeRev(model.RepositoryScope(f.repoID), "cross-context repeated skill", f.nowUS)
	ccRev.Draft.ApplicabilityExpr = phaseEq("one") // localizable alone!
	ccRev.Draft.StageAlignment = &model.ProcedureStageAlignment{
		Main: codec.NonNilSlice[model.ProcedureStepAlignment]{
			alignStep("one", "two"),
			alignStep("two", "done"),
		},
		Branches: codec.NonNilSlice[model.ProcedureBranchAlignment]{},
	}
	f.seedProcedure(ccRev, model.ProcedureActiveProbationary)

	// Task A and Task B (independent roots) both execute ccRev before Task A's failure is recorded.
	tA, wsA, epA, _ := f.seedTaskWorkstreamEpisode(nil, nil, []string{"root:ccA"})
	advA, _, _ := f.routeConfirmAndCompleteUsage(ccRev, tA, wsA, epA, false)
	tB, wsB, epB, _ := f.seedTaskWorkstreamEpisode(nil, nil, []string{"root:ccB"})
	advB, _, _ := f.routeConfirmAndCompleteUsage(ccRev, tB, wsB, epB, false)

	// Task A fails with failure_signature "err_a" -> ResolvedLocalized (stays ActiveProbationary).
	sigA := "err_a"
	attA, resA, _ := f.seedAttemptAndResult(tA, wsA, epA, ccRev.RevisionID, model.VerifierFailed, procedure.ExecFailed, &sigA, procedure.VerifierStatusFailed, nil)
	uA := advA.Usage
	uA.AttemptIDs = codec.NonNilSlice[model.AttemptID]{attA.AttemptID}
	uA.OutcomeSupported = model.ProcTruthFalse
	uA.LocalContext.FailureSignature = &sigA
	uA.UsageRevisionID = model.NewRevisionID()
	pA := advA.Usage.UsageRevisionID
	uA.PredecessorRevisionID = &pA
	uA.RevisionGeneration++
	uARaw, _ := json.Marshal(uA)
	if err := f.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertProcedureUsage(store.ProcedureUsage{
			UsageRevisionID: uA.UsageRevisionID.String(), ProcedureUsageID: uA.ProcedureUsageID.String(),
			ProcedureRevisionID: uA.ProcedureRevisionID.String(), IsCurrent: true,
			TaskID: uA.TaskID.String(), WorkstreamID: uA.WorkstreamID.String(),
			RepositoryID: &rStr, WorktreeID: &wStr, OutcomeSupported: "false", PayloadJSON: string(uARaw),
		})
	}); err != nil {
		t.Fatal(err)
	}
	negA, err := f.svc.RecordNegative(context.Background(), procedure.RecordNegativeRequest{
		ProcedureUsageID: uA.ProcedureUsageID, SessionID: "sess-cc-a", ResultRevisionIDs: []model.RevisionID{resA.RevisionID}, NowUS: f.nowUS + 600,
	})
	if err != nil || negA.Negative.AttributionBasis != model.AttributionResolvedLocalized || negA.StateEvent != nil {
		t.Fatalf("first localized failure must stay local quarantine, err=%v got=%+v", err, negA)
	}

	// Task B (independent root) fails in INCOMPATIBLE local context (sigB != sigA) -> CrossContextRepeated -> ReviewHold!
	sigB := "err_b"
	attB, resB, _ := f.seedAttemptAndResult(tB, wsB, epB, ccRev.RevisionID, model.VerifierFailed, procedure.ExecFailed, &sigB, procedure.VerifierStatusFailed, nil)
	uB := advB.Usage
	uB.AttemptIDs = codec.NonNilSlice[model.AttemptID]{attB.AttemptID}
	uB.OutcomeSupported = model.ProcTruthFalse
	uB.LocalContext.FailureSignature = &sigB
	uB.UsageRevisionID = model.NewRevisionID()
	pB := advB.Usage.UsageRevisionID
	uB.PredecessorRevisionID = &pB
	uB.RevisionGeneration++
	uBRaw, _ := json.Marshal(uB)
	if err := f.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertProcedureUsage(store.ProcedureUsage{
			UsageRevisionID: uB.UsageRevisionID.String(), ProcedureUsageID: uB.ProcedureUsageID.String(),
			ProcedureRevisionID: uB.ProcedureRevisionID.String(), IsCurrent: true,
			TaskID: uB.TaskID.String(), WorkstreamID: uB.WorkstreamID.String(),
			RepositoryID: &rStr, WorktreeID: &wStr, OutcomeSupported: "false", PayloadJSON: string(uBRaw),
		})
	}); err != nil {
		t.Fatal(err)
	}
	negB, err := f.svc.RecordNegative(context.Background(), procedure.RecordNegativeRequest{
		ProcedureUsageID: uB.ProcedureUsageID, SessionID: "sess-cc-b", ResultRevisionIDs: []model.RevisionID{resB.RevisionID}, NowUS: f.nowUS + 700,
	})
	if err != nil ||
		negB.Negative.AttributionBasis != model.AttributionCrossContextRepeated ||
		negB.StateEvent == nil || negB.StateEvent.ToState != model.ProcedureReviewHold {
		t.Fatalf("second failure in incompatible context must escalate to CrossContextRepeated + ReviewHold, err=%v got=%+v", err, negB)
	}

	// Uniform post-negative DeterministicReparseMismatch replay -> ConfirmHarm -> Upheld + Suspended!
	confirmMismatchRev := model.NewRevisionID()
	confirmMismatchID := model.NewResultEvidenceID()
	confirmRec := procedure.ResultEvidenceRecord{
		ResultEvidenceID: confirmMismatchID,
		RevisionID:       confirmMismatchRev,
		AttemptID:        attB.AttemptID,
		Completeness:     model.CaptureCompletenessComplete,
		ResultScope:      procedure.ResultScopeComplete,
		VerifierReceipt:  &procedure.VerifierReceipt{Status: procedure.VerifierStatusFailed},
		Failure:          &model.ResultFailure{Kind: model.ResultFailureVerifier, Code: string(model.VerifierFailureDeterministicReparseMismatch)},
		CreatedAtUS:      f.nowUS + 750,
	}
	confirmRaw, _ := json.Marshal(confirmRec)
	if err := f.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertResultEvidence(store.ResultEvidence{
			RevisionID: confirmMismatchRev.String(), ResultEvidenceID: confirmMismatchID.String(),
			IsCurrent: true, AttemptID: attB.AttemptID.String(), Completeness: "complete",
			CreatedAtUS: f.nowUS + 750, PayloadJSON: string(confirmRaw),
		})
	}); err != nil {
		t.Fatal(err)
	}
	confirmOut, err := f.svc.ReviewNegative(context.Background(), procedure.ReviewNegativeRequest{
		NegativeEvidenceID: negB.Negative.NegativeEvidenceID,
		Decision:           procedure.ReviewDecisionConfirmHarm,
		ResultRevisionIDs:  []model.RevisionID{confirmMismatchRev},
		NowUS:              f.nowUS + 800,
	})
	if err != nil || confirmOut.Review.Status != model.ProcNegReviewUpheld ||
		confirmOut.StateEvent == nil || confirmOut.StateEvent.ToState != model.ProcedureSuspended {
		t.Fatalf("ConfirmHarm review must uphold and suspend, err=%v got=%+v", err, confirmOut)
	}

	// --- Case F: Ineffective (passed attempt, outcome_supported != True) -> no FSM change, ResolveAsIneffective -> Dismissed ---
	ineffRev := makeRev(model.RepositoryScope(f.repoID), "ineffective skill", f.nowUS)
	ineffRev.Draft.StageAlignment = &model.ProcedureStageAlignment{
		Main: codec.NonNilSlice[model.ProcedureStepAlignment]{
			alignStep("one", "two"),
			alignStep("two", "done"),
		},
		Branches: codec.NonNilSlice[model.ProcedureBranchAlignment]{},
	}
	f.seedProcedure(ineffRev, model.ProcedureActiveProbationary)
	tI, wsI, epI, _ := f.seedTaskWorkstreamEpisode(nil, nil, []string{"root:ineff"})
	advI, _, _ := f.routeConfirmAndCompleteUsage(ineffRev, tI, wsI, epI, false)
	attI, resI, _ := f.seedAttemptAndResult(tI, wsI, epI, ineffRev.RevisionID, model.VerifierPassed, procedure.ExecCompleted, nil, procedure.VerifierStatusPassed, nil)
	uI := advI.Usage
	uI.AttemptIDs = codec.NonNilSlice[model.AttemptID]{attI.AttemptID}
	uI.OutcomeSupported = model.ProcTruthFalse
	uI.UsageRevisionID = model.NewRevisionID()
	pI := advI.Usage.UsageRevisionID
	uI.PredecessorRevisionID = &pI
	uI.RevisionGeneration++
	uIRaw, _ := json.Marshal(uI)
	if err := f.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertProcedureUsage(store.ProcedureUsage{
			UsageRevisionID: uI.UsageRevisionID.String(), ProcedureUsageID: uI.ProcedureUsageID.String(),
			ProcedureRevisionID: uI.ProcedureRevisionID.String(), IsCurrent: true,
			TaskID: uI.TaskID.String(), WorkstreamID: uI.WorkstreamID.String(),
			RepositoryID: &rStr, WorktreeID: &wStr, OutcomeSupported: "false", PayloadJSON: string(uIRaw),
		})
	}); err != nil {
		t.Fatal(err)
	}
	negI, err := f.svc.RecordNegative(context.Background(), procedure.RecordNegativeRequest{
		ProcedureUsageID: uI.ProcedureUsageID, SessionID: "sess-ineff", ResultRevisionIDs: []model.RevisionID{resI.RevisionID}, NowUS: f.nowUS + 850,
	})
	if err != nil || negI.Negative.Level != model.ProcNegativeIneffective || negI.StateEvent != nil {
		t.Fatalf("expected Ineffective with no state change, err=%v got=%+v", err, negI)
	}
	resIneff, err := f.svc.ReviewNegative(context.Background(), procedure.ReviewNegativeRequest{
		NegativeEvidenceID: negI.Negative.NegativeEvidenceID,
		Decision:           procedure.ReviewDecisionResolveAsIneffective,
		ResultRevisionIDs:  []model.RevisionID{resI.RevisionID},
		NowUS:              f.nowUS + 900,
	})
	if err != nil || resIneff.Review.Status != model.ProcNegReviewDismissed {
		t.Fatalf("ResolveAsIneffective must dismiss, err=%v got=%+v", err, resIneff)
	}
}

func TestProcedureServiceConcurrentRace(t *testing.T) {
	f := newFixture(t)
	rev := makeRev(model.RepositoryScope(f.repoID), "concurrent race skill", f.nowUS)
	f.seedProcedure(rev, model.ProcedureActiveStable)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				matched, err := f.svc.MatchUntracked(context.Background(), procedure.UntrackedMatchRequest{
					Context:            procedure.RouteContext{Intent: procedure.IntentStageAssistance, RepositoryID: &f.repoID},
					CandidateRevisions: []string{rev.RevisionID.String()},
				})
				if err != nil || len(matched) != 1 {
					t.Errorf("concurrent MatchUntracked failed: err=%v len=%d", err, len(matched))
				}
				if _, err := f.svc.UsageFeedbackForRevision(context.Background(), rev.RevisionID); err != nil {
					t.Errorf("concurrent UsageFeedbackForRevision failed: %v", err)
				}
			}
		}()
	}
	wg.Wait()
}

func TestConfirmReturnUntrackedAndUnprovenNoAuditPollution(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	countAuditEvents := func(action string) int {
		t.Helper()
		var n int
		if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			q := `SELECT COUNT(*) FROM governance_audit_events`
			if action != "" {
				q += ` WHERE action = ?`
			}
			stmt, _, err := rx.Conn().Prepare(q)
			if err != nil {
				return err
			}
			defer stmt.Close()
			if action != "" {
				stmt.BindText(1, action)
			}
			if stmt.Step() {
				n = int(stmt.ColumnInt64(0))
			}
			return stmt.Err()
		}); err != nil {
			t.Fatalf("count governance_audit_events(%q): %v", action, err)
		}
		return n
	}

	// 1. Untracked skill search (no proc-route audit row): direct ConfirmReturn
	// must return nil and write ZERO governance_audit_events rows.
	untrackedRev := makeRev(model.RepositoryScope(f.repoID), "untracked skill", f.nowUS)
	f.seedProcedure(untrackedRev, model.ProcedureActiveStable)

	beforeTotal := countAuditEvents("")
	if err := f.svc.ConfirmReturn(
		ctx,
		model.NewRequestID().String(),
		model.NewRequestID().String(),
		[]string{untrackedRev.RevisionID.String()},
	); err != nil {
		t.Fatalf("ConfirmReturn on untracked skill: %v", err)
	}
	if got := countAuditEvents("procedure_return"); got != 0 {
		t.Fatalf("untracked ConfirmReturn inserted %d procedure_return audit rows, want 0", got)
	}
	if got := countAuditEvents(""); got != beforeTotal {
		t.Fatalf("untracked ConfirmReturn changed total governance_audit_events from %d to %d", beforeTotal, got)
	}

	// 2. Unproven-context DEFER (no RouteProof.Phase -> RouteTracked writes 0
	// usages and 0 proc-route audit rows): ConfirmReturn must insert 0 audit rows.
	taskID, wsID, ep, _ := f.seedTaskWorkstreamEpisode(nil, nil, []string{"root:unproven"})
	unprovenReqID := model.NewRequestID()
	unprovenRes, err := f.svc.RouteTracked(ctx, procedure.TrackedRouteRequest{
		RequestID:          unprovenReqID,
		Context:            procedure.RouteContext{Intent: procedure.IntentStageAssistance, TaskID: &taskID, RepositoryID: &f.repoID, WorktreeID: &f.wtID},
		WorkstreamID:       wsID,
		EpisodeRevisionID:  ep.RevisionID,
		CandidateRevisions: []string{untrackedRev.RevisionID.String()},
		Constraints:        model.ConstraintState{},
		ScenarioFresh:      true,
		RecordUsage:        true,
		NowUS:              f.nowUS + 10,
	})
	if err != nil || len(unprovenRes.Items) != 1 || unprovenRes.Items[0].Decision != procedure.DecisionDefer {
		t.Fatalf("expected unproven-context DEFER item, err=%v res=%+v", err, unprovenRes)
	}
	if got := countAuditEvents("procedure_route"); got != 0 {
		t.Fatalf("unproven DEFER unexpectedly wrote %d procedure_route rows", got)
	}
	if err := f.svc.ConfirmReturn(
		ctx,
		unprovenReqID.String(),
		model.NewRequestID().String(),
		[]string{untrackedRev.RevisionID.String()},
	); err != nil {
		t.Fatalf("ConfirmReturn on unproven DEFER: %v", err)
	}
	if got := countAuditEvents("procedure_return"); got != 0 {
		t.Fatalf("unproven DEFER ConfirmReturn inserted %d procedure_return rows, want 0", got)
	}

	// 3. Tracked route for trackedRev: ConfirmReturn naming only an unrelated
	// revision writes 0 procedure_return rows and leaves trackedRev at Routed;
	// ConfirmReturn naming trackedRev writes 1 row and advances Routed -> Returned.
	trackedRev := makeRev(model.RepositoryScope(f.repoID), "tracked skill", f.nowUS+20)
	trackedRev.Draft.StageAlignment = &model.ProcedureStageAlignment{
		Main: codec.NonNilSlice[model.ProcedureStepAlignment]{
			alignStep("one", "two"),
			alignStep("two", "done"),
		},
		Branches: codec.NonNilSlice[model.ProcedureBranchAlignment]{},
	}
	f.seedProcedure(trackedRev, model.ProcedureActiveProbationary)

	trackedReqID := model.NewRequestID()
	curState := model.ConstraintState{
		Bindings: []model.ConstraintBinding{
			{Field: model.FieldPhaseKind, Value: model.TextValue(string(model.PhaseImplement))},
			{Field: model.FieldRevisionActive, Value: model.BoolValue(true)},
			{Field: model.FieldPhase, Value: model.TextValue("one")},
		},
	}
	trackedRes, err := f.svc.RouteTracked(ctx, procedure.TrackedRouteRequest{
		RequestID:          trackedReqID,
		Context:            procedure.RouteContext{Intent: procedure.IntentStageAssistance, TaskID: &taskID, RepositoryID: &f.repoID, WorktreeID: &f.wtID},
		WorkstreamID:       wsID,
		EpisodeRevisionID:  ep.RevisionID,
		CandidateRevisions: []string{trackedRev.RevisionID.String()},
		Constraints:        curState,
		ScenarioFresh:      true,
		RecordUsage:        true,
		NowUS:              f.nowUS + 30,
	})
	if err != nil || len(trackedRes.Items) != 1 {
		t.Fatalf("RouteTracked tracked: err=%v res=%+v", err, trackedRes)
	}
	if err := f.svc.ConfirmReturn(
		ctx,
		trackedReqID.String(),
		model.NewRequestID().String(),
		[]string{untrackedRev.RevisionID.String()},
	); err != nil {
		t.Fatalf("ConfirmReturn unmatched rev: %v", err)
	}
	if got := countAuditEvents("procedure_return"); got != 0 {
		t.Fatalf("unmatched rev ConfirmReturn inserted %d procedure_return rows, want 0", got)
	}

	ackID := model.NewRequestID().String()
	if err := f.svc.ConfirmReturn(ctx, trackedReqID.String(), ackID, []string{trackedRev.RevisionID.String()}); err != nil {
		t.Fatalf("ConfirmReturn tracked rev: %v", err)
	}
	if got := countAuditEvents("procedure_return"); got != 1 {
		t.Fatalf("tracked ConfirmReturn procedure_return rows = %d, want 1", got)
	}
	// Idempotent replay succeeds with still 1 audit row.
	if err := f.svc.ConfirmReturn(ctx, trackedReqID.String(), ackID, []string{trackedRev.RevisionID.String()}); err != nil {
		t.Fatalf("idempotent ConfirmReturn replay: %v", err)
	}
	if got := countAuditEvents("procedure_return"); got != 1 {
		t.Fatalf("after replay procedure_return rows = %d, want 1", got)
	}
}

func TestNegativeReviewTxHelpersAndLegacyDecode(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	rStr, wStr := f.repoID.String(), f.wtID.String()

	// 1. Telemetry-backed unbounded SuspectedHarm -> ReviewHold, adjudicated via Tx helpers.
	procRev := makeRev(model.RepositoryScope(f.repoID), "tx helper review skill", f.nowUS)
	procRev.Draft.ApplicabilityExpr = model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true))
	procRev.Draft.StageAlignment = &model.ProcedureStageAlignment{
		Main: codec.NonNilSlice[model.ProcedureStepAlignment]{
			alignStep("one", "two"),
			alignStep("two", "done"),
		},
		Branches: codec.NonNilSlice[model.ProcedureBranchAlignment]{},
	}
	f.seedProcedure(procRev, model.ProcedureActiveProbationary)

	taskID, wsID, ep, _ := f.seedTaskWorkstreamEpisode(nil, nil, []string{"root:tx-neg"})
	adv, _, _ := f.routeConfirmAndCompleteUsage(procRev, taskID, wsID, ep, false)
	sig := "tx_unb_fail"
	att, resFail, _ := f.seedAttemptAndResult(
		taskID, wsID, ep, procRev.RevisionID,
		model.VerifierFailed, procedure.ExecFailed, &sig, procedure.VerifierStatusFailed, nil,
	)
	u := adv.Usage
	u.AttemptIDs = codec.NonNilSlice[model.AttemptID]{att.AttemptID}
	u.OutcomeSupported = model.ProcTruthFalse
	u.UsageRevisionID = model.NewRevisionID()
	prev := adv.Usage.UsageRevisionID
	u.PredecessorRevisionID = &prev
	u.RevisionGeneration++
	uRaw, _ := json.Marshal(u)
	if err := f.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertProcedureUsage(store.ProcedureUsage{
			UsageRevisionID: u.UsageRevisionID.String(), ProcedureUsageID: u.ProcedureUsageID.String(),
			ProcedureRevisionID: u.ProcedureRevisionID.String(), IsCurrent: true,
			TaskID: u.TaskID.String(), WorkstreamID: u.WorkstreamID.String(),
			RepositoryID: &rStr, WorktreeID: &wStr, OutcomeSupported: "false", PayloadJSON: string(uRaw),
		})
	}); err != nil {
		t.Fatal(err)
	}

	negOut, err := f.svc.RecordNegative(ctx, procedure.RecordNegativeRequest{
		ProcedureUsageID:  u.ProcedureUsageID,
		SessionID:         "sess-tx-neg",
		ResultRevisionIDs: []model.RevisionID{resFail.RevisionID},
		NowUS:             f.nowUS + 100,
	})
	if err != nil || negOut.Negative == nil || negOut.StateEvent == nil || negOut.StateEvent.ToState != model.ProcedureReviewHold {
		t.Fatalf("expected unbounded SuspectedHarm -> ReviewHold, err=%v out=%+v", err, negOut)
	}
	negID := negOut.Negative.NegativeEvidenceID

	// Without post-negative replay: SelectNegativeReviewTx offers RequestRevision ONLY;
	// AdjudicateNegativeReviewTx fails closed with ErrNegativeReviewProofUnavailable.
	if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		sel, err := procedure.SelectNegativeReviewTx(rx, negID)
		if err != nil {
			return err
		}
		if _, ok := sel.ProofResultIDs(procedure.ReviewDecisionDismissAttribution); ok {
			t.Fatalf("unexpected DismissAttribution proof before replay")
		}
		if _, ok := sel.ProofResultIDs(procedure.ReviewDecisionConfirmHarm); ok {
			t.Fatalf("unexpected ConfirmHarm proof before replay")
		}
		if revRefs, ok := sel.ProofResultIDs(procedure.ReviewDecisionRequestRevision); !ok || len(revRefs) != 1 {
			t.Fatalf("expected RequestRevision proof without replay, got ok=%v refs=%v", ok, revRefs)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		_, err := procedure.AdjudicateNegativeReviewTx(tx, procedure.HumanNegativeReviewRequest{
			NegativeEvidenceID: negID,
			Decision:           procedure.ReviewDecisionDismissAttribution,
			NowUS:              f.nowUS + 150,
		})
		if !errors.Is(err, procedure.ErrNegativeReviewProofUnavailable) {
			t.Fatalf("expected ErrNegativeReviewProofUnavailable, got %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Seed uniform Complete+Passed replay -> AdjudicateNegativeReviewTx dismisses and lifts ReviewHold.
	replayResID := model.NewResultEvidenceID()
	replayRevID := model.NewRevisionID()
	replayRec := procedure.ResultEvidenceRecord{
		ResultEvidenceID: replayResID,
		RevisionID:       replayRevID,
		AttemptID:        att.AttemptID,
		Completeness:     model.CaptureCompletenessComplete,
		ResultScope:      procedure.ResultScopeComplete,
		VerifierReceipt:  &procedure.VerifierReceipt{Status: procedure.VerifierStatusPassed},
		CreatedAtUS:      f.nowUS + 200,
	}
	replayRaw, _ := json.Marshal(replayRec)
	if err := f.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertResultEvidence(store.ResultEvidence{
			RevisionID: replayRevID.String(), ResultEvidenceID: replayResID.String(),
			IsCurrent: true, AttemptID: att.AttemptID.String(), Completeness: "complete",
			CreatedAtUS: f.nowUS + 200, PayloadJSON: string(replayRaw),
		})
	}); err != nil {
		t.Fatal(err)
	}

	var adjOut procedure.ReviewNegativeResult
	if err := f.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		var aErr error
		adjOut, aErr = procedure.AdjudicateNegativeReviewTx(tx, procedure.HumanNegativeReviewRequest{
			NegativeEvidenceID: negID,
			Decision:           procedure.ReviewDecisionDismissAttribution,
			NowUS:              f.nowUS + 250,
		})
		return aErr
	}); err != nil {
		t.Fatalf("AdjudicateNegativeReviewTx dismiss: %v", err)
	}
	if err := adjOut.Review.Validate(); err != nil {
		t.Fatalf("canonical review event validate failed: %v", err)
	}
	if adjOut.Review.Status != model.ProcNegReviewDismissed ||
		adjOut.Review.Reason != "dismiss_attribution" ||
		adjOut.Review.ReviewGeneration != 2 ||
		adjOut.Review.PredecessorReviewEventID == nil ||
		*adjOut.Review.PredecessorReviewEventID != negOut.Review.ReviewEventID ||
		adjOut.StateEvent == nil ||
		adjOut.StateEvent.ToState != model.ProcedureActiveProbationary {
		t.Fatalf("unexpected adjudication result: %+v", adjOut)
	}

	// 2. Legacy pre-unification latest_review_json row still decodes cleanly via SelectNegativeReview.
	legacyNegID := model.NewProcedureNegativeEvidenceID()
	legacyRevID := model.NewRevisionID()
	legacyRevStr := legacyRevID.String()
	legacyJSON := `{"decision":"confirm_harm","negative_evidence_id":"` + legacyNegID.String() +
		`","review_event_id":"` + legacyRevStr + `","review_status":"upheld","reviewed_at_us":1700000000500000}`
	if err := f.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertProcedureNegativeEvidence(store.ProcedureNegativeEvidence{
			NegativeEvidenceID:  legacyNegID.String(),
			ProcedureRevisionID: procRev.RevisionID.String(),
			TaskID:              taskID.String(),
			RepositoryID:        &rStr,
			Level:               string(model.ProcNegativeSuspectedHarm),
			ReviewStatus:        string(model.ProcNegReviewUpheld),
			LatestReviewID:      &legacyRevStr,
			PayloadJSON:         `{}`,
			LatestReviewJSON:    &legacyJSON,
		})
	}); err != nil {
		t.Fatal(err)
	}
	legacySel, err := f.svc.SelectNegativeReview(ctx, legacyNegID)
	if err != nil {
		t.Fatalf("SelectNegativeReview legacy row: %v", err)
	}
	if legacySel.ReviewRevisionID != legacyRevID || legacySel.ReviewStatus != model.ProcNegReviewUpheld || len(legacySel.AvailableDecisions) != 0 {
		t.Fatalf("unexpected legacy selection: %+v", legacySel)
	}
}
