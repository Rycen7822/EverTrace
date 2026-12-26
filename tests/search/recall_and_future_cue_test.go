//go:build linux

package search_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/app/mcp"
	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/edge/wire"
	"evertrace/memory/recall"
	"evertrace/storage/store"
	"evertrace/tests/testkit"
)

func TestFutureCueContractCompilationAndKleeneEvaluation(t *testing.T) {
	h := newSearchHarness(t)
	ctx := context.Background()
	nowUS := h.clk.NowUS()

	obsID, err := model.DeriveSourceObservationID("si:fc", "rev:1", "fc-1")
	if err != nil {
		t.Fatal(err)
	}
	taskID := model.NewTaskID()
	matchExpr := model.ConstraintEq(model.FieldPhaseKind, model.TextValue(string(model.PhaseImplement)))
	suppressExpr := model.ConstraintEq(model.FieldVerifierState, model.TextValue(string(model.VerifierPassed)))
	resolveExpr := model.ConstraintEq(model.FieldPhaseKind, model.TextValue(string(model.PhaseDeliver)))

	badDraft := model.AtomDraft{
		Kind:            model.AtomKindFact,
		EpistemicStatus: model.EpistemicUnverified,
		Value: model.AtomValue{
			Text:                 "descriptive fact",
			Subject:              "desc",
			Predicate:            "records",
			Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
			CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		},
		Scope:                   model.TaskScope(taskID),
		ApplicabilityExpr:       model.ApplicabilityAlways(),
		FutureCueLifecycleExprs: &model.FutureCueLifecycleExprs{SuppressExpr: suppressExpr, ResolveExpr: resolveExpr},
		ValidityInterval:        model.ValidityInterval{ValidFromUS: nowUS},
		Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed},
		SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{obsID},
		EvidenceRefs:            codec.NonNilSlice[string]{obsID.String()},
		SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
	if err := badDraft.ValidateUnprivileged(); err == nil {
		t.Fatalf("descriptive atom with FutureCueLifecycleExprs must be rejected")
	}

	atomID := model.NewAtomID()
	revID := model.NewRevisionID()
	propID := model.NewRevisionProposalID()
	propRev := model.NewRevisionID()
	evRef := "accept:fc:" + revID.String()
	val := model.AtomValue{
		Text:                 "Always run race tests during implement phase",
		Subject:              "race-tests",
		Predicate:            "requires",
		Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
		CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
	valHash, err := val.ExactHash()
	if err != nil {
		t.Fatal(err)
	}
	atom := model.Atom{
		AtomID:                  atomID,
		RevisionID:              revID,
		Kind:                    model.AtomKindConstraint,
		EpistemicStatus:         model.EpistemicNotApplicable,
		Value:                   val,
		Scope:                   model.RepositoryScope(h.repoA),
		ConditionIRVersion:      1,
		ApplicabilityExpr:       model.ApplicabilityConstraint(matchExpr),
		FutureCueLifecycleExprs: &model.FutureCueLifecycleExprs{SuppressExpr: suppressExpr, ResolveExpr: resolveExpr},
		ValidityInterval:        model.ValidityInterval{ValidFromUS: nowUS},
		LifecycleStatus:         model.AtomLifecycleActive,
		Authority:               model.AuthorityUserExplicit,
		Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceUserAsserted},
		UserAuthorizationProvenance: &model.UserAuthorizationProvenance{
			Mode:                     model.UserAuthWebAcceptance,
			UserSourceObservationRef: obsID,
			SourceMessageHash:        [32]byte{1},
			ExactValueHash:           valHash,
			AuthorizedScopeCeiling:   model.RepositoryScope(h.repoA),
			AcceptanceEventRef:       &evRef,
		},
		SourceObservationRefs:      codec.NonNilSlice[model.SourceObservationID]{obsID},
		EvidenceRefs:               codec.NonNilSlice[string]{obsID.String()},
		SupersedesRevisionRefs:     codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:       codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		AcceptedProposalID:         &propID,
		AcceptedProposalRevisionID: &propRev,
		CreatedAtUS:                nowUS,
	}

	contract, diag, ok := model.CompileAtomFutureCue(atom, true, nil, 10)
	if !ok {
		t.Fatalf("CompileAtomFutureCue failed: diag=%v", diag)
	}
	if vDiag, vOK := contract.Validate(); !vOK {
		t.Fatalf("compiled contract invalid: %v", vDiag)
	}

	contractJSON, err := codec.MarshalCanonical(contract)
	if err != nil {
		t.Fatal(err)
	}
	repoStr := h.repoA.String()
	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertRecallTrigger(store.RecallTrigger{
			ContractID:       hex.EncodeToString(contract.FutureCueContractID[:]),
			SourceRevisionID: revID.String(),
			RepositoryID:     &repoStr,
			SourceWatermark:  10,
			PayloadJSON:      string(contractJSON),
		})
	}); err != nil {
		t.Fatalf("UpsertRecallTrigger: %v", err)
	}

	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		idx, err := recall.LoadTriggerIndex(rx)
		if err != nil {
			return err
		}
		if _, found := idx.Entry(contract.FutureCueContractID); !found {
			t.Fatalf("compiled contract not found in TriggerIndex")
		}
		conds := idx.Evaluate(model.ConstraintState{
			Bindings: []model.ConstraintBinding{
				{Field: model.FieldPhaseKind, Value: model.TextValue(string(model.PhaseImplement))},
				{Field: model.FieldVerifierState, Value: model.TextValue(string(model.VerifierUnverified))},
			},
		}, nil)
		if len(conds) != 1 || conds[0].MatchTruth != model.TruthTrue || conds[0].SuppressTruth != model.TruthFalse || conds[0].ResolveTruth != model.TruthFalse {
			t.Fatalf("expected (True, False, False), got %+v", conds)
		}
		condsUnknown := idx.Evaluate(model.ConstraintState{
			Bindings: []model.ConstraintBinding{
				{Field: model.FieldPhaseKind, Value: model.TextValue(string(model.PhaseImplement))},
			},
		}, nil)
		if len(condsUnknown) != 1 || condsUnknown[0].SuppressTruth != model.TruthUnknown {
			t.Fatalf("missing field must evaluate to Kleene Unknown, got %+v", condsUnknown)
		}
		condsResolved := idx.Evaluate(model.ConstraintState{
			Bindings: []model.ConstraintBinding{
				{Field: model.FieldPhaseKind, Value: model.TextValue(string(model.PhaseDeliver))},
				{Field: model.FieldVerifierState, Value: model.TextValue(string(model.VerifierUnverified))},
			},
		}, nil)
		if len(condsResolved) != 1 || condsResolved[0].ResolveTruth != model.TruthTrue {
			t.Fatalf("PhaseDeliver must resolve contract, got %+v", condsResolved)
		}
		return nil
	}); err != nil {
		t.Fatalf("TriggerIndex verify: %v", err)
	}
}

func TestRecallCueSnapshotTamperRejectionAndSyncUDSFlow(t *testing.T) {
	env := testkit.NewEnv(t)
	ctx := context.Background()

	cue := model.RecallCueSnapshot{
		SessionID:             "session-s22",
		ExecutionLaneID:       model.NewExecutionLaneID(),
		HostLaneKey:           "lane:s22",
		AdapterManifestID:     "native-hook-v1-generation-1",
		RuntimeGeneration:     1,
		RecallNeedHash:        [32]byte{8, 8, 8},
		PresentationAttemptID: model.NewPresentationAttemptID(),
		ExpiresAtUS:           time.Now().Add(time.Hour).UnixMicro(),
	}
	if err := cue.Seal(); err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if err := cue.Validate(); err != nil {
		t.Fatalf("sealed cue must validate: %v", err)
	}
	tampered := cue
	tampered.SessionID += "-tamper"
	if err := tampered.Validate(); err == nil {
		t.Fatalf("tampered RecallCueSnapshot must fail Validate()")
	}

	var (
		authorized  atomic.Bool
		connMu      sync.Mutex
		authConnID  uint64
		outcomeSeen atomic.Bool
	)
	env.StartMockUDS(t, "s22-test", funcCommandHandler{fn: func(_ context.Context, rc *ipc.ConnContext, _ model.RequestID, cmd ipc.Command) (ipc.Response, error) {
		if cmd.Kind != ipc.CommandRecallCue || cmd.RecallCue == nil {
			return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unexpected command")
		}
		switch cmd.RecallCue.Action {
		case ipc.RecallCueAuthorize:
			if err := cmd.RecallCue.Snapshot.Validate(); err != nil {
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "invalid snapshot")
			}
			connMu.Lock()
			authConnID = rc.ConnID
			connMu.Unlock()
			authorized.Store(true)
			return ipc.Response{
				Kind:      ipc.ResponseRecallCue,
				RecallCue: &ipc.RecallCueResponse{Status: ipc.RecallCueStatusAuthorized},
			}, nil
		case ipc.RecallCueOutcome:
			connMu.Lock()
			expectedConn := authConnID
			connMu.Unlock()
			if rc.ConnID != expectedConn {
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "outcome arrived on different connection")
			}
			if cmd.RecallCue.Outcome != ipc.PresentationEmitted {
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unexpected outcome")
			}
			outcomeSeen.Store(true)
			return ipc.Response{
				Kind:      ipc.ResponseRecallCue,
				RecallCue: &ipc.RecallCueResponse{Status: ipc.RecallCueStatusOutcomeAccepted},
			}, nil
		default:
			return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "bad action")
		}
	}})

	client, err := ipc.Connect(ctx, env.SocketPath, "s22-test", ipc.ClientHook, 2*time.Second)
	if err != nil {
		t.Fatalf("ipc.Connect: %v", err)
	}
	defer client.Close()

	authResp, err := client.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandRecallCue,
		RecallCue: &ipc.RecallCueCommand{
			Action:   ipc.RecallCueAuthorize,
			Snapshot: cue,
		},
	})
	if err != nil || authResp.RecallCue == nil || authResp.RecallCue.Status != ipc.RecallCueStatusAuthorized {
		t.Fatalf("RecallCueAuthorize failed: resp=%+v err=%v", authResp, err)
	}
	if !authorized.Load() {
		t.Fatalf("server authorize fence must commit before emit")
	}

	outResp, err := client.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandRecallCue,
		RecallCue: &ipc.RecallCueCommand{
			Action:   ipc.RecallCueOutcome,
			Snapshot: cue,
			Outcome:  ipc.PresentationEmitted,
		},
	})
	if err != nil || outResp.RecallCue == nil || outResp.RecallCue.Status != ipc.RecallCueStatusOutcomeAccepted {
		t.Fatalf("RecallCueOutcome failed: resp=%+v err=%v", outResp, err)
	}
	if !outcomeSeen.Load() {
		t.Fatalf("expected outcome accepted on same connection")
	}
}

func TestRecallWorkerDetectionDueEmissionAndAtomicEmittedPresentationUnknown(t *testing.T) {
	h := newSearchHarness(t)
	ctx := context.Background()

	const sessionID = "019d0000-0000-7000-8000-000000000s22"
	work := h.seedActiveWorkChain(
		sessionID, "agent-s22", &h.repoA, &h.wtA,
		model.CheckpointCompact, true, []string{"finish s22 proof"},
	)

	baseSnap := h.env.PublishSnapshot(t, testkit.SnapshotOptions{
		Generation:                 1,
		RecallCueGate:              wire.RecallCueGateActive,
		RecallCueAdapterManifestID: "native-hook-v1-generation-1",
	})

	worker, err := recall.NewWorker(recall.WorkerConfig{
		Store:   h.st,
		DataDir: h.env.DataDir,
		Runtime: baseSnap,
		Clock:   h.clk.NowUS,
	})
	if err != nil {
		t.Fatalf("recall.NewWorker: %v", err)
	}

	if err := worker.ProcessBatch(ctx, false); err != nil {
		t.Fatalf("recall.Worker.RunOnce: %v", err)
	}

	published, err := wire.LoadRuntimeSnapshot(h.env.SnapshotPath)
	if err != nil {
		t.Fatalf("LoadRuntimeSnapshot: %v", err)
	}
	if len(published.RecallCues) != 1 {
		t.Fatalf("expected 1 published recall cue, got %d", len(published.RecallCues))
	}
	cue, err := recall.FromWireCue(published.RecallCues[0])
	if err != nil {
		t.Fatalf("FromWireCue: %v", err)
	}
	if cue.SessionID != sessionID {
		t.Fatalf("published cue session=%q want %q", cue.SessionID, sessionID)
	}

	var need model.RecallNeed
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		ctxs, err := recall.LoadCurrentContexts(rx, 32)
		if err != nil {
			return err
		}
		if len(ctxs) != 1 || len(ctxs[0].Needs) != 1 {
			t.Fatalf("expected 1 current context with 1 need, got %+v", ctxs)
		}
		need = ctxs[0].Needs[0]
		return nil
	}); err != nil {
		t.Fatalf("LoadCurrentContexts: %v", err)
	}
	if need.TriggerFamily != model.TriggerExplicitOrRecovery {
		t.Fatalf("trigger_family=%q want explicit_or_recovery", need.TriggerFamily)
	}
	if !slices.Equal([]string(need.RecallPlan.OpenLoops), []string{"finish s22 proof"}) {
		t.Fatalf("open_loops=%v", need.RecallPlan.OpenLoops)
	}

	cueSvc := recall.NewCueService(recall.CueServiceConfig{
		Store:             h.st,
		Gate:              wire.RecallCueGateActive,
		AdapterManifestID: "native-hook-v1-generation-1",
		RuntimeGeneration: 1,
		DataDir:           h.env.DataDir,
		Clock:             h.clk.NowUS,
	})
	var (
		wins   atomic.Int32
		authWG sync.WaitGroup
	)
	for i := 0; i < 4; i++ {
		authWG.Add(1)
		go func() {
			defer authWG.Done()
			res, err := cueSvc.Authorize(ctx, recall.CueAuthorizeRequest{Snapshot: cue})
			if err == nil && res.Status == ipc.RecallCueStatusAuthorized {
				wins.Add(1)
			}
		}()
	}
	authWG.Wait()
	if got := wins.Load(); got != 1 {
		t.Fatalf("concurrent CueService.Authorize must have strictly 1 winner, got %d", got)
	}

	var (
		outWins atomic.Int32
		outWG   sync.WaitGroup
	)
	for i := 0; i < 2; i++ {
		outWG.Add(1)
		go func() {
			defer outWG.Done()
			res, err := cueSvc.RecordOutcome(ctx, recall.CueOutcomeRequest{
				Snapshot: cue,
				Outcome:  ipc.PresentationEmitted,
			})
			if err == nil && res.Status == ipc.RecallCueStatusOutcomeAccepted {
				outWins.Add(1)
			}
		}()
	}
	outWG.Wait()
	if got := outWins.Load(); got != 2 {
		t.Fatalf("concurrent/idempotent RecordOutcome(Emitted) must both succeed, got %d", got)
	}

	var ledgerCountBeforeReplay int64
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		rn, err := rx.GetRecallNeed(need.RecallNeedID.String())
		if err != nil {
			return err
		}
		if rn.DeliveryState != string(model.RecallDeliveryPresentationUnknown) {
			t.Fatalf("after Emitted, final delivery_state must be presentation_unknown, got %q", rn.DeliveryState)
		}

		stmt, _, err := rx.Conn().Prepare(`SELECT payload_json FROM recall_ledger_events WHERE recall_need_id = ? AND event_kind = 'presentation_attempt' ORDER BY event_seq ASC`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, need.RecallNeedID.String())
		var states []ipc.PresentationAttemptState
		for stmt.Step() {
			var ev recall.PresentationAttemptEvent
			if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &ev); err == nil {
				states = append(states, ev.State)
			}
		}
		want := []ipc.PresentationAttemptState{
			ipc.PresentationClaimedForBoundary,
			ipc.PresentationEmitted,
			ipc.PresentationPresentationUnknown,
		}
		if !slices.Equal(states, want) {
			t.Fatalf("presentation_attempt ledger sequence = %v, want %v", states, want)
		}
		if err := stmt.Err(); err != nil {
			return err
		}
		cntStmt, _, err := rx.Conn().Prepare(`SELECT COUNT(*) FROM recall_ledger_events WHERE recall_need_id = ?`)
		if err != nil {
			return err
		}
		defer cntStmt.Close()
		cntStmt.BindText(1, need.RecallNeedID.String())
		if cntStmt.Step() {
			ledgerCountBeforeReplay = cntStmt.ColumnInt64(0)
		}
		return cntStmt.Err()
	}); err != nil {
		t.Fatalf("verify atomic [Emitted, PresentationUnknown]: %v", err)
	}

	if res, err := cueSvc.RecordOutcome(ctx, recall.CueOutcomeRequest{Snapshot: cue, Outcome: ipc.PresentationEmitted}); err != nil || res.Status != ipc.RecallCueStatusOutcomeAccepted {
		t.Fatalf("idempotent Emitted replay failed: %+v err=%v", res, err)
	}
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		cntStmt, _, err := rx.Conn().Prepare(`SELECT COUNT(*) FROM recall_ledger_events WHERE recall_need_id = ?`)
		if err != nil {
			return err
		}
		defer cntStmt.Close()
		cntStmt.BindText(1, need.RecallNeedID.String())
		var after int64
		if cntStmt.Step() {
			after = cntStmt.ColumnInt64(0)
		}
		if after != ledgerCountBeforeReplay {
			t.Fatalf("idempotent replay must not append duplicate recall_ledger_events: %d -> %d", ledgerCountBeforeReplay, after)
		}
		return cntStmt.Err()
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := cueSvc.RecordOutcome(ctx, recall.CueOutcomeRequest{Snapshot: cue, Outcome: ipc.PresentationFailedPreEmit}); err == nil {
		t.Fatalf("conflicting outcome after Emitted must be rejected")
	}

	cfg := config.DefaultConfig()
	mcpSvc, err := mcp.NewService(mcp.ServiceConfig{
		Store:         h.st,
		Bindings:      h.bindings,
		Config:        &cfg,
		DeviceKey:     h.key,
		ReadAuthority: h.auth,
		CueService:    cueSvc,
		Clock:         h.clk.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	unboundDue, err := mcpSvc.Handle(ctx, mcp.Request{
		ConnectionID: "conn-due-unbound",
		RequestID:    model.NewRequestID(),
		Action:       model.McpActionSearch,
		Workspace:    "@active",
		Input:        "@due",
		ClientCwd:    h.repoAPath,
	})
	if err != nil {
		t.Fatalf("unbound @due: %v", err)
	}
	if unboundDue.Envelope.Status != ipc.McpStatusScopeUnresolved {
		t.Fatalf("@due without valid hook binding must return ScopeUnresolved, got %+v", unboundDue.Envelope)
	}

	grant, err := h.bindings.Issue(mcp.BindingIssue{
		SessionID:                sessionID,
		TurnID:                   "turn-s22-due",
		ToolUseID:                "tool-s22-due",
		AgentID:                  strPtr("agent-s22"),
		Action:                   "search",
		Workspace:                "@active",
		Input:                    "@due",
		LauncherProtocolRevision: wire.BindingProtocolRevision,
	})
	if err != nil {
		t.Fatalf("Issue @due binding: %v", err)
	}
	dueOut, err := mcpSvc.Handle(ctx, mcp.Request{
		ConnectionID: "conn-due-bound",
		RequestID:    model.NewRequestID(),
		Action:       model.McpActionSearch,
		Workspace:    grant.BoundWorkspace,
		Input:        "@due",
		ClientCwd:    h.repoAPath,
	})
	if err != nil {
		t.Fatalf("bound @due: %v", err)
	}
	if dueOut.Envelope.Status != ipc.McpStatusOk && dueOut.Envelope.Status != ipc.McpStatusPartial {
		t.Fatalf("bound @due status=%s warnings=%v", dueOut.Envelope.Status, dueOut.Envelope.Warnings)
	}
	if len(dueOut.Envelope.Items.Evidence) == 0 || dueOut.Envelope.Items.Evidence[0].Kind != "recall_brief" {
		t.Fatalf("bound @due must emit recall_brief, got %+v", dueOut.Envelope.Items)
	}
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		rn, err := rx.GetRecallNeed(need.RecallNeedID.String())
		if err != nil {
			return err
		}
		if rn.AgentResponse != string(model.RecallResponseRetrievalReturned) {
			t.Fatalf("expected agent_response=retrieval_returned, got %q", rn.AgentResponse)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	nextEpRev := model.NewRevisionID()
	nextCP := work.cp
	nextCP.EpisodeRevisionID = nextEpRev
	nextCP.SourceWatermark = 20
	nextCP.CreatedReason = model.CheckpointManual
	nextCP.ContinuationCandidate = false
	nextCP.OpenLoops = nil
	nextCPKey := nextCP.StableKey()

	nextEp := work.ep
	prevRev := work.epRevID
	nextEp.RevisionID = nextEpRev
	nextEp.PredecessorRevisionID = &prevRev
	nextEp.RevisionGeneration = 2
	nextEp.SourceWatermark = 20
	nextEp.CheckpointRefs = codec.NonNilSlice[string]{nextCPKey}
	nextEpJSON, _ := json.Marshal(nextEp)
	nextCPJSON, _ := json.Marshal(nextCP)
	repoStr := h.repoA.String()
	wtStr := h.wtA.String()
	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID:      nextEpRev.String(),
			EpisodeID:       work.epID.String(),
			IsCurrent:       true,
			TaskID:          work.taskID.String(),
			WorkstreamID:    work.wsID.String(),
			RepositoryID:    &repoStr,
			WorktreeID:      &wtStr,
			LifecycleStatus: "open",
			BoundaryStatus:  "provisional",
			SourceWatermark: 20,
			Actionable:      true,
			OccurredAtUS:    h.clk.NowUS(),
			IngestedAtUS:    h.clk.NowUS(),
			PayloadJSON:     string(nextEpJSON),
		}, sessionID); err != nil {
			return err
		}
		return tx.UpsertWorkCheckpoint(store.WorkCheckpoint{
			CheckpointKey:     nextCPKey,
			EpisodeRevisionID: nextEpRev.String(),
			PayloadJSON:       string(nextCPJSON),
		})
	}); err != nil {
		t.Fatalf("advance checkpoint: %v", err)
	}
	if err := worker.ProcessBatch(ctx, false); err != nil {
		t.Fatalf("worker.RunOnce(retire): %v", err)
	}
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		rn, err := rx.GetRecallNeed(need.RecallNeedID.String())
		if err != nil {
			return err
		}
		if rn.ObligationState == string(model.RecallObligationActive) {
			t.Fatalf("new checkpoint must retire stale recall need, still active: %+v", rn)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestOfflineRestoreResetsClaimedForBoundaryAndPreservesEmitted(t *testing.T) {
	h := newSearchHarness(t)
	ctx := context.Background()

	const (
		sessClaimed = "019d0000-0000-7000-8000-000000000r01"
		sessEmitted = "019d0000-0000-7000-8000-000000000r02"
	)
	h.seedActiveWorkChain(sessClaimed, "agent-c", &h.repoA, &h.wtA, model.CheckpointCompact, true, []string{"claimed loop"})
	h.seedActiveWorkChain(sessEmitted, "agent-e", &h.repoA, &h.wtA, model.CheckpointCompact, true, []string{"emitted loop"})

	baseSnap := h.env.PublishSnapshot(t, testkit.SnapshotOptions{
		Generation:                 1,
		RecallCueGate:              wire.RecallCueGateActive,
		RecallCueAdapterManifestID: "native-hook-v1-generation-1",
	})
	worker, err := recall.NewWorker(recall.WorkerConfig{
		Store:   h.st,
		DataDir: h.env.DataDir,
		Runtime: baseSnap,
		Clock:   h.clk.NowUS,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.ProcessBatch(ctx, false); err != nil {
		t.Fatalf("worker.RunOnce: %v", err)
	}

	published, err := wire.LoadRuntimeSnapshot(h.env.SnapshotPath)
	if err != nil || len(published.RecallCues) != 2 {
		t.Fatalf("expected 2 published recall cues, got %d err=%v", len(published.RecallCues), err)
	}
	var cueClaimed, cueEmitted model.RecallCueSnapshot
	for _, rawCue := range published.RecallCues {
		c, err := recall.FromWireCue(rawCue)
		if err != nil {
			t.Fatal(err)
		}
		if c.SessionID == sessClaimed {
			cueClaimed = c
		} else if c.SessionID == sessEmitted {
			cueEmitted = c
		}
	}

	cueSvc := recall.NewCueService(recall.CueServiceConfig{
		Store:             h.st,
		Gate:              wire.RecallCueGateActive,
		AdapterManifestID: "native-hook-v1-generation-1",
		RuntimeGeneration: 1,
		DataDir:           h.env.DataDir,
		Clock:             h.clk.NowUS,
	})
	if _, err := cueSvc.Authorize(ctx, recall.CueAuthorizeRequest{Snapshot: cueClaimed}); err != nil {
		t.Fatalf("Authorize(claimed): %v", err)
	}
	if _, err := cueSvc.Authorize(ctx, recall.CueAuthorizeRequest{Snapshot: cueEmitted}); err != nil {
		t.Fatalf("Authorize(emitted): %v", err)
	}
	if _, err := cueSvc.RecordOutcome(ctx, recall.CueOutcomeRequest{Snapshot: cueEmitted, Outcome: ipc.PresentationEmitted}); err != nil {
		t.Fatalf("RecordOutcome(emitted): %v", err)
	}

	bRes, err := h.st.QuiesceForBackup(ctx, store.BackupOptions{
		JobID:                   "restore-recall-test-1",
		SanitizeRuntimeSnapshot: sanitizeSnapshotForBackup,
		ValidateRuntimeSnapshot: validateSnapshotForBackup,
		NowUS:                   h.clk.NowUS(),
	})
	if err != nil {
		t.Fatalf("QuiesceForBackup: %v", err)
	}
	liveAfterBackup, err := wire.LoadRuntimeSnapshot(h.env.SnapshotPath)
	if err != nil || len(liveAfterBackup.RecallCues) != 2 {
		t.Fatalf("live runtime snapshot must keep 2 recall cues after backup, got %d err=%v", len(liveAfterBackup.RecallCues), err)
	}

	if err := h.st.Close(); err != nil {
		t.Fatal(err)
	}
	restRes, err := store.RestoreOffline(ctx, store.RestoreOfflineOptions{
		DataDir:                 h.env.DataDir,
		BackupDir:               bRes.BackupDir,
		JobID:                   "restore-recall-apply-1",
		SanitizeRuntimeSnapshot: sanitizeSnapshotForBackup,
		ValidateRuntimeSnapshot: validateSnapshotForBackup,
	})
	if err != nil {
		t.Fatalf("RestoreOffline: %v", err)
	}
	if restRes.DowngradedRecallBoundaries != 1 {
		t.Fatalf("expected 1 ClaimedForBoundary downgraded to PresentationUnknown, got %d", restRes.DowngradedRecallBoundaries)
	}

	restoredSnap, err := wire.LoadRuntimeSnapshot(h.env.SnapshotPath)
	if err != nil || len(restoredSnap.RecallCues) != 0 {
		t.Fatalf("restored runtime snapshot must have 0 recall_cues, got %d err=%v", len(restoredSnap.RecallCues), err)
	}

	reopened, err := store.Open(h.env.DataDir, store.WithClock(h.clk.Now))
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer reopened.Close()

	reopenedCueSvc := recall.NewCueService(recall.CueServiceConfig{
		Store:             reopened,
		Gate:              wire.RecallCueGateActive,
		AdapterManifestID: "native-hook-v1-generation-1",
		RuntimeGeneration: 1,
		DataDir:           h.env.DataDir,
		Clock:             h.clk.NowUS,
	})
	if _, err := reopenedCueSvc.RecordOutcome(ctx, recall.CueOutcomeRequest{
		Snapshot: cueClaimed,
		Outcome:  ipc.PresentationEmitted,
	}); err == nil {
		t.Fatalf("late Emitted commit for restored ClaimedForBoundary must be rejected")
	}

	if res, err := reopenedCueSvc.RecordOutcome(ctx, recall.CueOutcomeRequest{
		Snapshot: cueEmitted,
		Outcome:  ipc.PresentationEmitted,
	}); err != nil || res.Status != ipc.RecallCueStatusOutcomeAccepted {
		t.Fatalf("already-Emitted evidence must be preserved across offline restore: %+v err=%v", res, err)
	}
}
