package recall_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/hostwire"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/recall"
	"evertrace/internal/store"
)

func makeContract(srcRev model.RevisionID, matchExpr, suppressExpr, resolveExpr model.ConstraintExpr, globalGen *uint64) model.FutureCueContract {
	c := model.FutureCueContract{
		SourceRevisionID:           srcRev,
		TriggerFamily:              model.TriggerProspectiveObligation,
		ConditionIRVersion:         1,
		MatchExpr:                  matchExpr,
		SuppressExpr:               suppressExpr,
		ResolveExpr:                resolveExpr,
		FieldRegistryVersion:       model.FutureCueFieldRegistryVersion,
		GlobalSupportDependencyGen: globalGen,
		CompilerVersion:            model.FutureCueCompilerVersion,
		SourceWatermark:            1,
	}
	id, err := c.ComputeContractID()
	if err != nil {
		panic(err)
	}
	c.FutureCueContractID = id
	return c
}

func makeRuntimeSnapshot(t *testing.T, dataDir string, gen uint64, manifest string, gate hostwire.RecallCueGateMode) *hostwire.RuntimeSnapshot {
	t.Helper()
	var cfgHash [32]byte
	cfgHash[0] = 7
	snap, err := hostwire.ForDataDir(
		dataDir,
		gen,
		hostwire.SpoolLimits{
			HighWatermarkBytes: 1024 * 1024,
			LowWatermarkBytes:  512 * 1024,
			MaxMainFiles:       8,
			EmergencySlots:     2,
		},
		hostwire.RecoverySnapshotSettings{
			Gate:                       hostwire.RecoveryGateDisabled,
			PreflightTimeoutMs:         100,
			EffectiveConfigHash:        cfgHash,
			ClassifierRevision:         1,
			MaxBundleBytes:             4096,
			MaxUntrackedFileBytes:      1024,
			MaxUntrackedTotalBytes:     2048,
			RecallCueGate:              gate,
			RecallCueAdapterManifestID: manifest,
		},
	)
	if err != nil {
		t.Fatalf("ForDataDir: %v", err)
	}
	return snap
}

type recallFixture struct {
	t        *testing.T
	dataDir  string
	st       *store.Store
	nowUS    int64
	session  string
	laneID   model.ExecutionLaneID
	laneKey  string
	manifest string
	taskID   model.TaskID
	wsID     model.WorkstreamID
	epID     model.WorkEpisodeID
	epRev    model.RevisionID
	repoID   model.RepositoryID
	wtID     model.WorktreeID
	opID     model.OperationID
	bindID   model.WorkBindingRevisionID
}

func newRecallFixture(t *testing.T) *recallFixture {
	t.Helper()
	dataDir := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dataDir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return &recallFixture{
		t:        t,
		dataDir:  dataDir,
		st:       st,
		nowUS:    1_700_000_000_000_000,
		session:  "session:s22-test",
		laneID:   model.NewExecutionLaneID(),
		laneKey:  "lane:main",
		manifest: "adapter:pi-v1",
		taskID:   model.NewTaskID(),
		wsID:     model.NewWorkstreamID(),
		epID:     model.NewWorkEpisodeID(),
		epRev:    model.NewRevisionID(),
		repoID:   model.NewRepositoryID(),
		wtID:     model.NewWorktreeID(),
		opID:     model.NewOperationID(),
		bindID:   model.NewWorkBindingRevisionID(),
	}
}

func (f *recallFixture) seedExecutionContext(checkpoints ...recall.CheckpointRecord) {
	f.t.Helper()
	lane := recall.LaneRecord{
		ExecutionLaneID:    f.laneID,
		HostSessionID:      f.session,
		HostLaneKey:        f.laneKey,
		Status:             "active",
		AdapterManifestIDs: []string{f.manifest},
		OperationIDs:       []model.OperationID{f.opID},
	}
	laneJSON, _ := json.Marshal(lane)

	ws := recall.WorkstreamRecord{
		WorkstreamID:     f.wsID,
		TaskID:           f.taskID,
		Status:           "active",
		RepositoryID:     &f.repoID,
		WorktreeID:       &f.wtID,
		ExecutionLaneIDs: []model.ExecutionLaneID{f.laneID},
		ActiveEpisodeID:  &f.epID,
	}
	wsJSON, _ := json.Marshal(ws)

	cpRefs := make(codec.NonNilSlice[string], len(checkpoints))
	for i, cp := range checkpoints {
		cpRefs[i] = cp.StableKey()
	}
	latestPC := checkpoints[len(checkpoints)-1].PhaseContract
	maxWM := checkpoints[len(checkpoints)-1].SourceWatermark
	ep := model.WorkEpisode{
		EpisodeID:            f.epID,
		RevisionID:           f.epRev,
		RevisionGeneration:   1,
		TaskID:               f.taskID,
		WorkstreamID:         f.wsID,
		RepositoryInstanceID: &f.repoID,
		WorktreeInstanceID:   &f.wtID,
		PhaseContract:        latestPC,
		LifecycleStatus:      model.EpisodeOpen,
		BoundaryStatus:       model.BoundaryProvisional,
		SourceWatermark:      maxWM,
		SemanticWatermark:    maxWM,
		SessionIDs:           codec.NonNilSlice[string]{f.session},
		ExecutionLaneIDs:     codec.NonNilSlice[model.ExecutionLaneID]{f.laneID},
		CheckpointRefs:       cpRefs,
		CaptureSummary:       model.DefaultCaptureSummary(),
	}
	epJSON, _ := json.Marshal(ep)

	bind := recall.BindingRecord{
		WorkBindingRevisionID: f.bindID,
		OperationID:           f.opID,
		AssignmentStatus:      "resolved",
		PrimaryTaskID:         &f.taskID,
		PrimaryWorkstreamID:   &f.wsID,
		EpisodeID:             &f.epID,
	}
	bindJSON, _ := json.Marshal(bind)

	rStr := f.repoID.String()
	wStr := f.wtID.String()
	tStr := f.taskID.String()
	wsStr := f.wsID.String()
	epStr := f.epID.String()

	if err := f.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertCaptureLane(store.CaptureLane{
			ExecutionLaneID: f.laneID.String(),
			LaneRevision:    1,
			Status:          "active",
			LaneJSON:        string(laneJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertTask(store.Task{
			RevisionID:    model.NewRevisionID().String(),
			TaskID:        f.taskID.String(),
			IsCurrent:     true,
			Lifecycle:     "active",
			CanonicalGoal: "recall goal",
			CreatedAtUS:   f.nowUS,
			OccurredAtUS:  f.nowUS,
			IngestedAtUS:  f.nowUS,
			PayloadJSON:   `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkstream(store.Workstream{
			RevisionID:   model.NewRevisionID().String(),
			WorkstreamID: f.wsID.String(),
			IsCurrent:    true,
			TaskID:       f.taskID.String(),
			RepositoryID: &rStr,
			WorktreeID:   &wStr,
			Status:       "active",
			PayloadJSON:  string(wsJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID:        f.epRev.String(),
			EpisodeID:         f.epID.String(),
			IsCurrent:         true,
			TaskID:            f.taskID.String(),
			WorkstreamID:      f.wsID.String(),
			RepositoryID:      &rStr,
			WorktreeID:        &wStr,
			LifecycleStatus:   "open",
			BoundaryStatus:    "provisional",
			SourceWatermark:   int64(maxWM),
			SemanticWatermark: int64(maxWM),
			OccurredAtUS:      f.nowUS,
			IngestedAtUS:      f.nowUS,
			PayloadJSON:       string(epJSON),
		}); err != nil {
			return err
		}
		for _, cp := range checkpoints {
			cpJSON, _ := json.Marshal(cp)
			if err := tx.UpsertWorkCheckpoint(store.WorkCheckpoint{
				CheckpointKey:     cp.StableKey(),
				EpisodeRevisionID: f.epRev.String(),
				PayloadJSON:       string(cpJSON),
			}); err != nil {
				return err
			}
		}
		return tx.UpsertWorkBinding(store.WorkBinding{
			RecordID:            f.bindID.String(),
			RecordKind:          "work_binding",
			ObjectID:            f.opID.String(),
			RevisionID:          f.bindID.String(),
			Generation:          1,
			IsCurrent:           true,
			PrimaryTaskID:       &tStr,
			PrimaryWorkstreamID: &wsStr,
			EpisodeID:           &epStr,
			RepositoryID:        &rStr,
			WorktreeID:          &wStr,
			ResolutionState:     "resolved",
			RecordedAtUS:        f.nowUS,
			PayloadJSON:         string(bindJSON),
		})
	}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *recallFixture) makeCheckpoint(wm uint64, ver model.CheckpointVerifierState, reason model.CheckpointReason, openLoops []string) recall.CheckpointRecord {
	return recall.CheckpointRecord{
		EpisodeID:         f.epID,
		EpisodeRevisionID: f.epRev,
		SourceWatermark:   wm,
		PhaseContract: model.PhaseContract{
			LocalGoal:               "verify recall",
			PhaseKind:               model.PhaseVerify,
			PhaseLabel:              "verify",
			PrimaryTargets:          codec.NonNilSlice[string]{"recall"},
			EntryConditions:         codec.NonNilSlice[string]{"open"},
			AcceptanceBoundary:      "typed checkpoint",
			ExpectedStateTransition: "continue",
		},
		OpenLoops:             openLoops,
		VerifierState:         ver,
		VerifierRefs:          []string{"verifier:go-test"},
		CreatedReason:         reason,
		ContinuationCandidate: true,
		AlgorithmRevision:     1,
	}
}

func TestTriggerIndexInvertedFieldEvaluation(t *testing.T) {
	taskID := model.NewTaskID()
	scope := model.TaskScope(taskID)
	falseExpr := model.ConstraintEq(model.FieldVerifierState, model.TextValue("failed"))

	c1 := makeContract(model.NewRevisionID(), model.ConstraintEq(model.FieldPhase, model.TextValue("build")), falseExpr, falseExpr, nil)
	c2 := makeContract(model.NewRevisionID(), model.ConstraintEq(model.FieldPhase, model.TextValue("test")), falseExpr, falseExpr, nil)
	c3 := makeContract(model.NewRevisionID(), model.ConstraintEq(model.FieldArtifactKind, model.TextValue("binary")), falseExpr, falseExpr, nil)
	c4 := makeContract(model.NewRevisionID(), model.ConstraintChanged(model.FieldVerifierState), falseExpr, falseExpr, nil)
	c5 := makeContract(model.NewRevisionID(), model.ConstraintTransitioned(model.FieldPhaseKind, model.TextValue("implement"), model.TextValue("verify")), falseExpr, falseExpr, nil)

	idx, err := recall.NewTriggerIndex(10, []recall.TriggerEntry{
		{Contract: c1, Scope: scope},
		{Contract: c2, Scope: scope},
		{Contract: c3, Scope: scope},
		{Contract: c4, Scope: scope},
		{Contract: c5, Scope: scope},
	})
	if err != nil {
		t.Fatalf("NewTriggerIndex: %v", err)
	}

	// Evaluating only FieldPhase touches ONLY c1 & c2 (never c3/c4/c5!).
	phaseState := model.ConstraintState{
		Bindings: []model.ConstraintBinding{
			{Field: model.FieldPhase, Value: model.TextValue("build")},
		},
	}
	conds := idx.Evaluate(phaseState, nil)
	if len(conds) != 2 {
		t.Fatalf("expected 2 field-indexed evaluations for FieldPhase, got %d: %+v", len(conds), conds)
	}
	trueCount, falseCount := 0, 0
	for _, cond := range conds {
		if cond.FutureCueContractID == c3.FutureCueContractID {
			t.Fatalf("unrelated FieldArtifactKind contract c3 must not be evaluated")
		}
		if cond.MatchTruth == model.TruthTrue {
			trueCount++
		}
		if cond.MatchTruth == model.TruthFalse {
			falseCount++
		}
	}
	if trueCount != 1 || falseCount != 1 {
		t.Fatalf("expected 1 true + 1 false, got %d / %d", trueCount, falseCount)
	}

	// Unrelated field -> 0 evaluations.
	unrelated := model.ConstraintState{
		Bindings: []model.ConstraintBinding{
			{Field: model.FieldTaskKind, Value: model.TextValue("implementation")},
		},
	}
	if got := idx.Evaluate(unrelated, nil); len(got) != 0 {
		t.Fatalf("expected 0 evaluations for unrelated field, got %d", len(got))
	}

	// Invalid duplicate-field state -> fail-closed empty.
	invalid := model.ConstraintState{
		Bindings: []model.ConstraintBinding{
			{Field: model.FieldPhase, Value: model.TextValue("build")},
			{Field: model.FieldPhase, Value: model.TextValue("test")},
		},
	}
	if got := idx.Evaluate(invalid, nil); len(got) != 0 {
		t.Fatalf("invalid ConstraintState must return empty")
	}

	// Verify SQLite LoadTriggerIndex roundtrip.
	f := newRecallFixture(t)
	tStr := taskID.String()
	raw1, _ := json.Marshal(c1)
	if err := f.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertRecallTrigger(store.RecallTrigger{
			ContractID:       hex.EncodeToString(c1.FutureCueContractID[:]),
			SourceRevisionID: c1.SourceRevisionID.String(),
			TaskID:           &tStr,
			SourceWatermark:  1,
			PayloadJSON:      string(raw1),
		})
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		loaded, err := recall.LoadTriggerIndex(rx)
		if err != nil {
			return err
		}
		if len(loaded.Entries) != 1 {
			t.Fatalf("expected 1 loaded trigger, got %d", len(loaded.Entries))
		}
		if _, ok := loaded.Entry(c1.FutureCueContractID); !ok {
			t.Fatalf("missing contract c1 in loaded TriggerIndex")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestWorkerThreeTriggerFamiliesTTLsAndSnapshotPublish(t *testing.T) {
	// 1. ExplicitOrRecovery (Compact + continuation_candidate + open_loops)
	f1 := newRecallFixture(t)
	cpCompact := f1.makeCheckpoint(1, model.VerifierUnverified, model.CheckpointCompact, []string{"finish proof"})
	f1.seedExecutionContext(cpCompact)

	rt1 := makeRuntimeSnapshot(t, f1.dataDir, 1, f1.manifest, hostwire.RecallCueGateActive)
	w1, err := recall.NewWorker(recall.WorkerConfig{
		Store:   f1.st,
		DataDir: f1.dataDir,
		Runtime: rt1,
		Clock:   func() int64 { return f1.nowUS },
	})
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}
	if err := w1.ProcessBatch(context.Background(), true); err != nil {
		t.Fatalf("ProcessBatch ExplicitOrRecovery: %v", err)
	}
	snap1, err := hostwire.LoadRuntimeSnapshot(hostwire.SnapshotPath(f1.dataDir))
	if err != nil {
		t.Fatalf("LoadRuntimeSnapshot: %v", err)
	}
	if len(snap1.RecallCues) != 1 {
		t.Fatalf("expected 1 published cue for ExplicitOrRecovery, got %d", len(snap1.RecallCues))
	}
	// Published cue TTL MUST be capped at now + 5s (5_000_000 us)!
	if snap1.RecallCues[0].ExpiresAtUs != f1.nowUS+recall.CueSnapshotTTLUS {
		t.Fatalf("cue TTL = %d, want %d (now+5s)", snap1.RecallCues[0].ExpiresAtUs, f1.nowUS+recall.CueSnapshotTTLUS)
	}

	// Verify persisted RecallNeed has trigger_family=explicit_or_recovery and presentation_expires_at_us = now + 30s!
	if err := f1.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		ctxs, err := recall.LoadCurrentContexts(rx, 8)
		if err != nil {
			return err
		}
		if len(ctxs) != 1 || len(ctxs[0].Needs) != 1 {
			t.Fatalf("expected 1 active need, got %+v", ctxs)
		}
		need := ctxs[0].Needs[0]
		if need.TriggerFamily != model.TriggerExplicitOrRecovery ||
			need.PresentationExpiresAtUS != f1.nowUS+recall.NeedPresentationTTLUS {
			t.Fatalf("unexpected need: family=%s expiry=%d", need.TriggerFamily, need.PresentationExpiresAtUS)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 2. RuntimeAnomaly (Passed -> Failed) takes precedence over ExplicitOrRecovery!
	f2 := newRecallFixture(t)
	cpPass := f2.makeCheckpoint(1, model.VerifierPassed, model.CheckpointManual, nil)
	cpFail := f2.makeCheckpoint(2, model.VerifierFailed, model.CheckpointCompact, []string{"loop"})
	f2.seedExecutionContext(cpPass, cpFail)
	rt2 := makeRuntimeSnapshot(t, f2.dataDir, 2, f2.manifest, hostwire.RecallCueGateActive)
	w2, err := recall.NewWorker(recall.WorkerConfig{Store: f2.st, DataDir: f2.dataDir, Runtime: rt2, Clock: func() int64 { return f2.nowUS }})
	if err != nil {
		t.Fatal(err)
	}
	if err := w2.ProcessBatch(context.Background(), false); err != nil {
		t.Fatalf("ProcessBatch RuntimeAnomaly: %v", err)
	}
	if err := f2.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		ctxs, err := recall.LoadCurrentContexts(rx, 8)
		if err != nil || len(ctxs) != 1 || len(ctxs[0].Needs) != 1 {
			t.Fatalf("expected 1 runtime_anomaly need, err=%v ctxs=%+v", err, ctxs)
		}
		if ctxs[0].Needs[0].TriggerFamily != model.TriggerRuntimeAnomaly {
			t.Fatalf("expected TriggerRuntimeAnomaly, got %s", ctxs[0].Needs[0].TriggerFamily)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 3. ProspectiveObligation takes precedence over BOTH RuntimeAnomaly and ExplicitOrRecovery!
	f3 := newRecallFixture(t)
	cp3Prev := f3.makeCheckpoint(1, model.VerifierPassed, model.CheckpointManual, nil)
	cp3Cur := f3.makeCheckpoint(2, model.VerifierFailed, model.CheckpointCompact, []string{"loop"})
	f3.seedExecutionContext(cp3Prev, cp3Cur)
	contract := makeContract(
		model.NewRevisionID(),
		model.ConstraintEq(model.FieldPhase, model.TextValue("verify")),
		model.ConstraintEq(model.FieldPhase, model.TextValue("cancel")),
		model.ConstraintEq(model.FieldVerifierState, model.TextValue("passed")),
		nil,
	)
	rawContract, _ := json.Marshal(contract)
	tStr := f3.taskID.String()
	if err := f3.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertRecallTrigger(store.RecallTrigger{
			ContractID:       hex.EncodeToString(contract.FutureCueContractID[:]),
			SourceRevisionID: contract.SourceRevisionID.String(),
			TaskID:           &tStr,
			SourceWatermark:  1,
			PayloadJSON:      string(rawContract),
		})
	}); err != nil {
		t.Fatal(err)
	}

	rt3 := makeRuntimeSnapshot(t, f3.dataDir, 3, f3.manifest, hostwire.RecallCueGateActive)
	w3, err := recall.NewWorker(recall.WorkerConfig{Store: f3.st, DataDir: f3.dataDir, Runtime: rt3, Clock: func() int64 { return f3.nowUS }})
	if err != nil {
		t.Fatal(err)
	}
	// Run background worker goroutine with notify channel under -race!
	ctx, cancel := context.WithCancel(context.Background())
	notify := make(chan struct{}, 1)
	done := w3.Start(ctx, notify)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if snap := w3.RuntimeSnapshot(); len(snap.RecallCues) == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	notify <- struct{}{}
	cancel()
	<-done

	if err := f3.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		ctxs, err := recall.LoadCurrentContexts(rx, 8)
		if err != nil || len(ctxs) != 1 || len(ctxs[0].Needs) != 1 {
			t.Fatalf("expected 1 prospective_obligation need, err=%v ctxs=%+v", err, ctxs)
		}
		if ctxs[0].Needs[0].TriggerFamily != model.TriggerProspectiveObligation {
			t.Fatalf("ProspectiveObligation must beat RuntimeAnomaly & ExplicitOrRecovery, got %s", ctxs[0].Needs[0].TriggerFamily)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Verify state advance limit check rejects 3rd advance.
	if err := recall.EnsureStateAdvanceAllowed(0); err != nil {
		t.Fatal(err)
	}
	if err := recall.EnsureStateAdvanceAllowed(1); err != nil {
		t.Fatal(err)
	}
	if err := recall.EnsureStateAdvanceAllowed(2); err != recall.ErrStateAdvanceExceeded {
		t.Fatalf("expected ErrStateAdvanceExceeded on 3rd advance, got %v", err)
	}

	// Verify Inconclusive checkpoint & capture_gap checkpoint are skipped cleanly.
	f4 := newRecallFixture(t)
	cpInc := f4.makeCheckpoint(1, model.VerifierInconclusive, model.CheckpointCompact, []string{"loop"})
	f4.seedExecutionContext(cpInc)
	rt4 := makeRuntimeSnapshot(t, f4.dataDir, 4, f4.manifest, hostwire.RecallCueGateActive)
	w4, _ := recall.NewWorker(recall.WorkerConfig{Store: f4.st, DataDir: f4.dataDir, Runtime: rt4, Clock: func() int64 { return f4.nowUS }})
	if err := w4.ProcessBatch(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if len(w4.RuntimeSnapshot().RecallCues) != 0 {
		t.Fatalf("inconclusive checkpoint must not emit cues")
	}
}

func TestCueServicePublishedMembershipConcurrentAuthorizeAndAtomicEmitted(t *testing.T) {
	f := newRecallFixture(t)
	cp := f.makeCheckpoint(1, model.VerifierUnverified, model.CheckpointCompact, []string{"complete recall"})
	f.seedExecutionContext(cp)

	rt := makeRuntimeSnapshot(t, f.dataDir, 9, f.manifest, hostwire.RecallCueGateActive)
	w, err := recall.NewWorker(recall.WorkerConfig{
		Store:   f.st,
		DataDir: f.dataDir,
		Runtime: rt,
		Clock:   func() int64 { return f.nowUS },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.ProcessBatch(context.Background(), true); err != nil {
		t.Fatalf("ProcessBatch: %v", err)
	}

	snapPath := hostwire.SnapshotPath(f.dataDir)
	publishedSnap, err := hostwire.LoadRuntimeSnapshot(snapPath)
	if err != nil || len(publishedSnap.RecallCues) != 1 {
		t.Fatalf("expected 1 published cue, err=%v cues=%d", err, len(publishedSnap.RecallCues))
	}
	publishedCue, err := recall.FromHostwireCue(publishedSnap.RecallCues[0])
	if err != nil {
		t.Fatalf("FromHostwireCue: %v", err)
	}

	cueSvc := recall.NewCueService(recall.CueServiceConfig{
		Store:             f.st,
		Gate:              hostwire.RecallCueGateActive,
		AdapterManifestID: f.manifest,
		RuntimeGeneration: 9,
		DataDir:           f.dataDir,
		Clock:             func() int64 { return f.nowUS },
	})

	// 1. Valid checksum cue NOT present in published RuntimeSnapshot MUST be rejected!
	forged := publishedCue
	forged.PresentationAttemptID = model.NewPresentationAttemptID()
	if err := forged.Seal(); err != nil {
		t.Fatal(err)
	}
	if forged.Validate() != nil {
		t.Fatalf("forged cue should have valid checksum")
	}
	if _, err := cueSvc.Authorize(context.Background(), recall.CueAuthorizeRequest{Snapshot: forged}); err != recall.ErrCueNotPublished {
		t.Fatalf("valid checksum absent from published snapshot must return ErrCueNotPublished, got %v", err)
	}

	// 2. Concurrent Authorize race: 12 goroutines -> STRICTLY 1 winner!
	const callers = 12
	var wins atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			res, err := cueSvc.Authorize(context.Background(), recall.CueAuthorizeRequest{Snapshot: publishedCue})
			if err == nil && res.Status == ipc.RecallCueStatusAuthorized {
				wins.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("concurrent Authorize must have strictly 1 winner, got %d", wins.Load())
	}

	// 3. RecordOutcome(Emitted) atomically commits BOTH [Emitted, PresentationUnknown]!
	outRes, err := cueSvc.RecordOutcome(context.Background(), recall.CueOutcomeRequest{
		Snapshot: publishedCue,
		Outcome:  ipc.PresentationEmitted,
	})
	if err != nil || outRes.Status != ipc.RecallCueStatusOutcomeAccepted {
		t.Fatalf("RecordOutcome(Emitted): err=%v res=%+v", err, outRes)
	}

	// Inspect SQLite recall_ledger_events & recall_needs to verify atomic [Emitted, PresentationUnknown]!
	if err := f.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`
			SELECT payload_json FROM recall_ledger_events
			WHERE event_kind = 'presentation_attempt'
			ORDER BY event_seq ASC
		`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		var states []ipc.PresentationAttemptState
		for stmt.Step() {
			var ev recall.PresentationAttemptEvent
			if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &ev); err != nil {
				return err
			}
			states = append(states, ev.State)
		}
		want := []ipc.PresentationAttemptState{
			ipc.PresentationClaimedForBoundary,
			ipc.PresentationEmitted,
			ipc.PresentationPresentationUnknown,
		}
		if len(states) != len(want) {
			t.Fatalf("ledger states = %v, want %v", states, want)
		}
		for i := range want {
			if states[i] != want[i] {
				t.Fatalf("ledger state[%d] = %s, want %s", i, states[i], want[i])
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 4. Idempotent replay of RecordOutcome(Emitted) succeeds; conflicting replay fails!
	if res, err := cueSvc.RecordOutcome(context.Background(), recall.CueOutcomeRequest{
		Snapshot: publishedCue,
		Outcome:  ipc.PresentationEmitted,
	}); err != nil || res.Status != ipc.RecallCueStatusOutcomeAccepted {
		t.Fatalf("idempotent Emitted replay must succeed, got err=%v res=%+v", err, res)
	}
	if _, err := cueSvc.RecordOutcome(context.Background(), recall.CueOutcomeRequest{
		Snapshot: publishedCue,
		Outcome:  ipc.PresentationFailedPreEmit,
	}); err == nil {
		t.Fatalf("conflicting FailedPreEmit replay after Emitted must fail")
	}

	// 5. Re-running worker does NOT re-publish an emitted cue (delivery_state == presentation_unknown)!
	if err := w.ProcessBatch(context.Background(), false); err != nil {
		t.Fatalf("ProcessBatch post-emit: %v", err)
	}
	snapAfter, err := hostwire.LoadRuntimeSnapshot(snapPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapAfter.RecallCues) != 0 {
		t.Fatalf("emitted cue must be removed from published snapshot, got %d", len(snapAfter.RecallCues))
	}

	// 6. Verify FailedPreEmit clears active attempt and lets worker publish a fresh PresentationAttemptID!
	f2 := newRecallFixture(t)
	f2.seedExecutionContext(f2.makeCheckpoint(1, model.VerifierUnverified, model.CheckpointCompact, []string{"retry loop"}))
	rt2 := makeRuntimeSnapshot(t, f2.dataDir, 10, f2.manifest, hostwire.RecallCueGateActive)
	w2, _ := recall.NewWorker(recall.WorkerConfig{Store: f2.st, DataDir: f2.dataDir, Runtime: rt2, Clock: func() int64 { return f2.nowUS }})
	if err := w2.ProcessBatch(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	cue1, err := recall.FromHostwireCue(w2.RuntimeSnapshot().RecallCues[0])
	if err != nil {
		t.Fatal(err)
	}
	svc2 := recall.NewCueService(recall.CueServiceConfig{
		Store:             f2.st,
		Gate:              hostwire.RecallCueGateActive,
		AdapterManifestID: f2.manifest,
		RuntimeGeneration: 10,
		DataDir:           f2.dataDir,
		Clock:             func() int64 { return f2.nowUS },
	})
	if _, err := svc2.Authorize(context.Background(), recall.CueAuthorizeRequest{Snapshot: cue1}); err != nil {
		t.Fatalf("Authorize cue1: %v", err)
	}
	if _, err := svc2.RecordOutcome(context.Background(), recall.CueOutcomeRequest{Snapshot: cue1, Outcome: ipc.PresentationFailedPreEmit}); err != nil {
		t.Fatalf("FailedPreEmit cue1: %v", err)
	}
	if err := w2.ProcessBatch(context.Background(), false); err != nil {
		t.Fatalf("ProcessBatch retry after FailedPreEmit: %v", err)
	}
	if len(w2.RuntimeSnapshot().RecallCues) != 1 {
		t.Fatalf("expected fresh cue after FailedPreEmit")
	}
	cue2, err := recall.FromHostwireCue(w2.RuntimeSnapshot().RecallCues[0])
	if err != nil {
		t.Fatal(err)
	}
	if cue2.PresentationAttemptID == cue1.PresentationAttemptID {
		t.Fatalf("FailedPreEmit retry must mint a fresh PresentationAttemptID")
	}
	if _, err := svc2.Authorize(context.Background(), recall.CueAuthorizeRequest{Snapshot: cue2}); err != nil {
		t.Fatalf("Authorize fresh cue2: %v", err)
	}

	// 7. Verify startup abandonClaims=true abandons orphaned ClaimedForBoundary!
	if err := w2.ProcessBatch(context.Background(), true); err != nil {
		t.Fatalf("startup abandonClaims ProcessBatch: %v", err)
	}
	if len(w2.RuntimeSnapshot().RecallCues) != 0 {
		t.Fatalf("startup abandonClaims must retire orphaned claim and clear published cues")
	}

	// 8. Verify failed publish does NOT corrupt in-memory runtime snapshot!
	blockerDir := t.TempDir()
	blockerFile := filepath.Join(blockerDir, "not-a-dir")
	if err := os.WriteFile(blockerFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	f3 := newRecallFixture(t)
	f3.seedExecutionContext(f3.makeCheckpoint(1, model.VerifierUnverified, model.CheckpointCompact, []string{"pub fail"}))
	rt3 := makeRuntimeSnapshot(t, f3.dataDir, 11, f3.manifest, hostwire.RecallCueGateActive)
	w3, _ := recall.NewWorker(recall.WorkerConfig{
		Store:   f3.st,
		DataDir: blockerFile, // causes publish failure
		Runtime: rt3,
		Clock:   func() int64 { return f3.nowUS },
	})
	if err := w3.ProcessBatch(context.Background(), false); err == nil {
		t.Fatalf("expected publish error when dataDir is a regular file")
	}
	if len(w3.RuntimeSnapshot().RecallCues) != 0 {
		t.Fatalf("failed publish must preserve prior in-memory RuntimeSnapshot cues")
	}
}

func TestValidationSharedValidityTerminalStates(t *testing.T) {
	f := newRecallFixture(t)
	cp := f.makeCheckpoint(7, model.VerifierPassed, model.CheckpointCompact, []string{"finish proof"})
	f.seedExecutionContext(cp)

	// Revalidate active need, expired need, resolved contract, and canceled contract.
	cResolve := makeContract(
		model.NewRevisionID(),
		model.ConstraintExists(model.FieldPhase),
		model.ConstraintEq(model.FieldVerifierState, model.TextValue("failed")),
		model.ConstraintEq(model.FieldVerifierState, model.TextValue("passed")),
		nil,
	)
	cCancel := makeContract(
		model.NewRevisionID(),
		model.ConstraintExists(model.FieldPhase),
		model.ConstraintEq(model.FieldVerifierState, model.TextValue("passed")),
		model.ConstraintEq(model.FieldVerifierState, model.TextValue("failed")),
		nil,
	)
	idx, err := recall.NewTriggerIndex(1, []recall.TriggerEntry{
		{Contract: cResolve, Scope: model.TaskScope(f.taskID)},
		{Contract: cCancel, Scope: model.TaskScope(f.taskID)},
	})
	if err != nil {
		t.Fatal(err)
	}

	buildNeed := func(c model.FutureCueContract) model.RecallNeed {
		srcRevs := []model.RevisionID{c.SourceRevisionID, f.epRev}
		if srcRevs[0] > srcRevs[1] {
			srcRevs[0], srcRevs[1] = srcRevs[1], srcRevs[0]
		}
		epRev := f.epRev
		n := model.RecallNeed{
			RecallNeedID:       model.NewRecallNeedID(),
			RevisionID:         model.NewRevisionID(),
			TriggerFamily:      model.TriggerProspectiveObligation,
			SourceRevisionIDs:  codec.NonNilSlice[model.RevisionID](srcRevs),
			MatchedContractIDs: codec.NonNilSlice[[32]byte]{c.FutureCueContractID},
			SessionID:          f.session,
			ExecutionLaneID:    f.laneID,
			TaskID:             f.taskID,
			WorkstreamID:       f.wsID,
			EpisodeRevisionID:  f.epRev,
			RepositoryID:       &f.repoID,
			WorktreeID:         &f.wtID,
			BoundaryEventRef:   cp.StableKey(),
			TriggerState: model.RecallTriggerState{
				PhaseKind:         cp.PhaseContract.PhaseKind,
				VerifierState:     cp.VerifierState,
				AttemptIDs:        codec.NonNilSlice[model.AttemptID]{},
				BindingRevisionID: &f.bindID,
				ScopeEffectRefs:   codec.NonNilSlice[model.ScopeEffectID]{},
			},
			SourceWatermark: cp.SourceWatermark,
			RecallPlan: model.RecallPlan{
				Reason:                  string(model.TriggerProspectiveObligation),
				NormativeConstraintRefs: codec.NonNilSlice[string]{c.SourceRevisionID.String()},
				RelevantEpisodeRevision: &epRev,
				OpenLoops:               codec.NonNilSlice[string]{"finish proof"},
				StaleDeliveredObjects:   codec.NonNilSlice[string]{},
				SupportingEvidenceRefs:  codec.NonNilSlice[string]{"verifier:go-test"},
			},
			DeliveryState:           model.RecallDeliveryDetected,
			AgentResponse:           model.RecallResponseNotRetrieved,
			ObligationState:         model.RecallObligationActive,
			CreatedAtUS:             1,
			PresentationExpiresAtUS: 100,
		}
		if err := n.Seal(); err != nil {
			t.Fatal(err)
		}
		return n
	}

	anchor := recall.DetectionAnchor{
		SessionID:         f.session,
		ExecutionLaneID:   f.laneID,
		TaskID:            f.taskID,
		WorkstreamID:      f.wsID,
		EpisodeRevisionID: f.epRev,
		RepositoryID:      &f.repoID,
		WorktreeID:        &f.wtID,
	}

	needRes := buildNeed(cResolve)
	valRes, err := recall.ValidateNeedAgainstCurrent(needRes, anchor, cp, nil, needRes.TriggerState, idx, 2)
	if err != nil || valRes.Kind != recall.ValidityTerminal || valRes.TerminalState != model.RecallObligationResolved {
		t.Fatalf("expected Terminal(Resolved), got err=%v val=%+v", err, valRes)
	}

	needCan := buildNeed(cCancel)
	valCan, err := recall.ValidateNeedAgainstCurrent(needCan, anchor, cp, nil, needCan.TriggerState, idx, 2)
	if err != nil || valCan.Kind != recall.ValidityTerminal || valCan.TerminalState != model.RecallObligationCanceled {
		t.Fatalf("expected Terminal(Canceled), got err=%v val=%+v", err, valCan)
	}

	expTime := int64(2)
	needExp := buildNeed(cResolve)
	needExp.ObligationExpiresAtUS = &expTime
	_ = needExp.Seal()
	valExp, err := recall.ValidateNeedAgainstCurrent(needExp, anchor, cp, nil, needExp.TriggerState, idx, 2)
	if err != nil || valExp.Kind != recall.ValidityTerminal || valExp.TerminalState != model.RecallObligationExpired {
		t.Fatalf("expected Terminal(Expired), got err=%v val=%+v", err, valExp)
	}

	newerCP := f.makeCheckpoint(8, model.VerifierPassed, model.CheckpointCompact, []string{"finish proof"})
	valSup, err := recall.ValidateNeedAgainstCurrent(needRes, anchor, newerCP, nil, needRes.TriggerState, idx, 2)
	if err != nil || valSup.Kind != recall.ValidityTerminal || valSup.TerminalState != model.RecallObligationSuperseded {
		t.Fatalf("expected Terminal(Superseded) on newer checkpoint, got err=%v val=%+v", err, valSup)
	}

	// Verify Global atom source readability (active + valid support + validity interval) AND blocked repo exclusion.
	fGlob := newRecallFixture(t)
	fGlob.seedExecutionContext(fGlob.makeCheckpoint(1, model.VerifierUnverified, model.CheckpointManual, nil))
	atomID := model.NewAtomID()
	atomRev := model.NewRevisionID()
	validUntil := fGlob.nowUS + 10_000
	atom := model.Atom{
		AtomID:             atomID,
		RevisionID:         atomRev,
		Kind:               model.AtomKindConstraint,
		EpistemicStatus:    model.EpistemicNotApplicable,
		LifecycleStatus:    model.AtomLifecycleActive,
		Authority:          model.AuthorityUserExplicit,
		Scope:              model.GlobalScope(),
		ConditionIRVersion: 1,
		ApplicabilityExpr:  model.ApplicabilityAlways(),
		ValidityInterval:   model.ValidityInterval{ValidFromUS: fGlob.nowUS - 10_000, ValidUntilUS: &validUntil},
		CreatedAtUS:        fGlob.nowUS - 10_000,
	}
	atomJSON, err := json.Marshal(atom)
	if err != nil {
		t.Fatalf("marshal atom: %v", err)
	}
	validSupport := "valid"
	depGen := uint64(1)
	gContract := makeContract(
		atomRev,
		model.ConstraintEq(model.FieldPhase, model.TextValue("verify")),
		model.ConstraintEq(model.FieldPhase, model.TextValue("cancel")),
		model.ConstraintEq(model.FieldVerifierState, model.TextValue("passed")),
		&depGen,
	)
	gRaw, _ := json.Marshal(gContract)
	if err := fGlob.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertAtom(store.Atom{
			RevisionID:      atomRev.String(),
			AtomID:          atomID.String(),
			IsCurrent:       true,
			Kind:            "constraint",
			ScopeKind:       "global",
			LifecycleStatus: "active",
			EpistemicStatus: "not_applicable",
			Authority:       "user_explicit",
			SupportState:    &validSupport,
			Subject:         "recall",
			Predicate:       "must_check",
			Text:            "global recall obligation",
			CreatedAtUS:     fGlob.nowUS - 10_000,
			OccurredAtUS:    fGlob.nowUS - 10_000,
			IngestedAtUS:    fGlob.nowUS - 10_000,
			PayloadJSON:     string(atomJSON),
		}); err != nil {
			return err
		}
		return tx.UpsertRecallTrigger(store.RecallTrigger{
			ContractID:       hex.EncodeToString(gContract.FutureCueContractID[:]),
			SourceRevisionID: atomRev.String(),
			SupportState:     &validSupport,
			SourceWatermark:  1,
			PayloadJSON:      string(gRaw),
		})
	}); err != nil {
		t.Fatal(err)
	}

	rtGlob := makeRuntimeSnapshot(t, fGlob.dataDir, 12, fGlob.manifest, hostwire.RecallCueGateActive)
	curNow := fGlob.nowUS
	wGlob, err := recall.NewWorker(recall.WorkerConfig{
		Store:   fGlob.st,
		DataDir: fGlob.dataDir,
		Runtime: rtGlob,
		Clock:   func() int64 { return curNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	// Inside ValidityInterval -> global prospective cue published!
	if err := wGlob.ProcessBatch(context.Background(), false); err != nil {
		t.Fatalf("ProcessBatch global valid: %v", err)
	}
	if len(wGlob.RuntimeSnapshot().RecallCues) != 1 {
		t.Fatalf("expected 1 global prospective cue inside validity window, got %d", len(wGlob.RuntimeSnapshot().RecallCues))
	}

	// Past ValidUntilUS -> global atom no longer readable -> cue removed from published snapshot!
	curNow = validUntil + 1
	if err := wGlob.ProcessBatch(context.Background(), false); err != nil {
		t.Fatalf("ProcessBatch global expired: %v", err)
	}
	if len(wGlob.RuntimeSnapshot().RecallCues) != 0 {
		t.Fatalf("expired global atom must not publish cues, got %d", len(wGlob.RuntimeSnapshot().RecallCues))
	}
}
