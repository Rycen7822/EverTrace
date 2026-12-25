package recall_test

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/hostwire"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/recall"
	"evertrace/internal/search"
	"evertrace/internal/store"
)

func seedBackgroundOpenEpisodes(
	t *testing.T,
	st *store.Store,
	nowUS int64,
	manifest string,
	count int,
	triggerCompact bool,
) {
	t.Helper()
	err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		for i := 0; i < count; i++ {
			sessID := fmt.Sprintf("session:bg-r2-%03d", i)
			laneID := model.NewExecutionLaneID()
			taskID := model.NewTaskID()
			wsID := model.NewWorkstreamID()
			epID := model.NewWorkEpisodeID()
			epRev := model.NewRevisionID()
			repoID := model.NewRepositoryID()
			wtID := model.NewWorktreeID()
			opID := model.NewOperationID()
			bindID := model.NewWorkBindingRevisionID()

			lane := recall.LaneRecord{
				ExecutionLaneID:    laneID,
				HostSessionID:      sessID,
				HostLaneKey:        "lane:main",
				Status:             "active",
				AdapterManifestIDs: []string{manifest},
				OperationIDs:       []model.OperationID{opID},
			}
			laneJSON, err := json.Marshal(lane)
			if err != nil {
				return err
			}

			ws := recall.WorkstreamRecord{
				WorkstreamID:     wsID,
				TaskID:           taskID,
				Status:           "active",
				RepositoryID:     &repoID,
				WorktreeID:       &wtID,
				ExecutionLaneIDs: []model.ExecutionLaneID{laneID},
				ActiveEpisodeID:  &epID,
			}
			wsJSON, err := json.Marshal(ws)
			if err != nil {
				return err
			}

			reason := model.CheckpointManual
			cont := false
			var loops []string
			if triggerCompact {
				reason = model.CheckpointCompact
				cont = true
				loops = []string{fmt.Sprintf("bg-loop-%03d", i)}
			}
			cp := recall.CheckpointRecord{
				EpisodeID:         epID,
				EpisodeRevisionID: epRev,
				SourceWatermark:   1,
				PhaseContract: model.PhaseContract{
					LocalGoal:               fmt.Sprintf("bg goal %d", i),
					PhaseKind:               model.PhaseImplement,
					PhaseLabel:              "implement",
					PrimaryTargets:          codec.NonNilSlice[string]{"bg"},
					EntryConditions:         codec.NonNilSlice[string]{"open"},
					AcceptanceBoundary:      "typed checkpoint",
					ExpectedStateTransition: "continue",
				},
				OpenLoops:             loops,
				VerifierState:         model.VerifierPassed,
				VerifierRefs:          []string{"verifier:bg"},
				CreatedReason:         reason,
				ContinuationCandidate: cont,
				AlgorithmRevision:     1,
			}
			cpJSON, err := json.Marshal(cp)
			if err != nil {
				return err
			}

			ep := model.WorkEpisode{
				EpisodeID:            epID,
				RevisionID:           epRev,
				RevisionGeneration:   1,
				TaskID:               taskID,
				WorkstreamID:         wsID,
				RepositoryInstanceID: &repoID,
				WorktreeInstanceID:   &wtID,
				PhaseContract:        cp.PhaseContract,
				LifecycleStatus:      model.EpisodeOpen,
				BoundaryStatus:       model.BoundaryProvisional,
				SourceWatermark:      1,
				SemanticWatermark:    1,
				SessionIDs:           codec.NonNilSlice[string]{sessID},
				ExecutionLaneIDs:     codec.NonNilSlice[model.ExecutionLaneID]{laneID},
				CheckpointRefs:       codec.NonNilSlice[string]{cp.StableKey()},
				CaptureSummary:       model.DefaultCaptureSummary(),
			}
			epJSON, err := json.Marshal(ep)
			if err != nil {
				return err
			}

			bind := recall.BindingRecord{
				WorkBindingRevisionID: bindID,
				OperationID:           opID,
				AssignmentStatus:      "resolved",
				PrimaryTaskID:         &taskID,
				PrimaryWorkstreamID:   &wsID,
				EpisodeID:             &epID,
			}
			bindJSON, err := json.Marshal(bind)
			if err != nil {
				return err
			}

			rStr := repoID.String()
			wStr := wtID.String()
			tStr := taskID.String()
			wsStr := wsID.String()
			epStr := epID.String()

			if err := tx.UpsertCaptureLane(store.CaptureLane{
				ExecutionLaneID: laneID.String(),
				LaneRevision:    1,
				Status:          "active",
				LaneJSON:        string(laneJSON),
			}); err != nil {
				return err
			}
			if err := tx.UpsertTask(store.Task{
				RevisionID:    model.NewRevisionID().String(),
				TaskID:        tStr,
				IsCurrent:     true,
				Lifecycle:     "active",
				CanonicalGoal: fmt.Sprintf("bg goal %d", i),
				CreatedAtUS:   nowUS,
				OccurredAtUS:  nowUS,
				IngestedAtUS:  nowUS,
				PayloadJSON:   `{}`,
			}); err != nil {
				return err
			}
			if err := tx.UpsertWorkstream(store.Workstream{
				RevisionID:   model.NewRevisionID().String(),
				WorkstreamID: wsStr,
				IsCurrent:    true,
				TaskID:       tStr,
				RepositoryID: &rStr,
				WorktreeID:   &wStr,
				Status:       "active",
				PayloadJSON:  string(wsJSON),
			}); err != nil {
				return err
			}
			if err := tx.UpsertWorkEpisode(store.WorkEpisode{
				RevisionID:        epRev.String(),
				EpisodeID:         epStr,
				IsCurrent:         true,
				TaskID:            tStr,
				WorkstreamID:      wsStr,
				RepositoryID:      &rStr,
				WorktreeID:        &wStr,
				LifecycleStatus:   "open",
				BoundaryStatus:    "provisional",
				SourceWatermark:   1,
				SemanticWatermark: 1,
				OccurredAtUS:      nowUS,
				IngestedAtUS:      nowUS,
				PayloadJSON:       string(epJSON),
			}); err != nil {
				return err
			}
			if err := tx.UpsertWorkCheckpoint(store.WorkCheckpoint{
				CheckpointKey:     cp.StableKey(),
				EpisodeRevisionID: epRev.String(),
				PayloadJSON:       string(cpJSON),
			}); err != nil {
				return err
			}
			if err := tx.UpsertWorkBinding(store.WorkBinding{
				RecordID:            bindID.String(),
				RecordKind:          "work_binding",
				ObjectID:            opID.String(),
				RevisionID:          bindID.String(),
				Generation:          1,
				IsCurrent:           true,
				PrimaryTaskID:       &tStr,
				PrimaryWorkstreamID: &wsStr,
				EpisodeID:           &epStr,
				RepositoryID:        &rStr,
				WorktreeID:          &wStr,
				ResolutionState:     "resolved",
				RecordedAtUS:        nowUS,
				PayloadJSON:         string(bindJSON),
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seedBackgroundOpenEpisodes(%d): %v", count, err)
	}
}

// TestManyOpenEpisodesRevalidateSearchDueAndCueLifecycle verifies R2-BUG-029:
// with >64 newer open episodes (higher updated_seq than slot 0), slot 0's live
// active RecallNeed must stay valid in RevalidateNeedForDelivery / SearchDue
// (never falsely superseded) and CueService.Authorize + RecordOutcome must succeed.
func TestManyOpenEpisodesRevalidateSearchDueAndCueLifecycle(t *testing.T) {
	ctx := context.Background()
	f := newRecallFixture(t)
	cp0 := f.makeCheckpoint(1, model.VerifierPassed, model.CheckpointCompact, []string{"slot0 active loop"})
	f.seedExecutionContext(cp0)
	seedSupplementalDoc(t, f.st, "slot0-doc", f.repoID)

	const gen uint64 = 201
	rt := makeRuntimeSnapshot(t, f.dataDir, gen, f.manifest, hostwire.RecallCueGateActive)
	w, err := recall.NewWorker(recall.WorkerConfig{
		Store:   f.st,
		DataDir: f.dataDir,
		Runtime: rt,
		Clock:   func() int64 { return f.nowUS },
	})
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}
	if err := w.ProcessBatch(ctx, true); err != nil {
		t.Fatalf("initial ProcessBatch: %v", err)
	}

	var need0 model.RecallNeed
	if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		cur, ok, err := recall.LoadContextForSession(rx, f.session, f.laneID, f.epRev)
		if err != nil || !ok || len(cur.Needs) != 1 {
			t.Fatalf("LoadContextForSession initial: ok=%v err=%v needs=%d", ok, err, len(cur.Needs))
		}
		need0 = cur.Needs[0]
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Create 70 newer open episodes with higher updated_seq than slot 0 (>64 and >32).
	seedBackgroundOpenEpisodes(t, f.st, f.nowUS, f.manifest, 70, false)

	// Confirm global LoadCurrentContexts(..., 64) genuinely truncates slot 0,
	// while LoadContextForNeed and RevalidateNeedForDelivery find slot 0 directly.
	if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		top64, err := recall.LoadCurrentContexts(rx, 64)
		if err != nil {
			return err
		}
		if len(top64) != 64 {
			t.Fatalf("LoadCurrentContexts(64) len = %d, want 64", len(top64))
		}
		for _, c := range top64 {
			if c.Episode.RevisionID == f.epRev {
				t.Fatalf("expected slot 0 to be outside top-64 newest episodes")
			}
		}

		cur, ok, err := recall.LoadContextForNeed(rx, need0)
		if err != nil || !ok {
			t.Fatalf("LoadContextForNeed(slot0): ok=%v err=%v", ok, err)
		}
		if cur.Episode.RevisionID != f.epRev || cur.Lane.ExecutionLaneID != f.laneID {
			t.Fatalf("LoadContextForNeed returned wrong context: epRev=%s lane=%s",
				cur.Episode.RevisionID, cur.Lane.ExecutionLaneID)
		}

		val, err := recall.RevalidateNeedForDelivery(
			ctx, rx, need0, recall.DefaultSourceReadabilityChecker{}, f.nowUS,
		)
		if err != nil {
			return err
		}
		if val.Kind != recall.ValidityValid {
			t.Fatalf("RevalidateNeedForDelivery(slot0) = %+v, want ValidityValid", val)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Concurrent [ProcessBatch | ProcessBatch | SearchDue] matching #901 shrunk steps.
	searchSvc := &search.Service{
		Store:           f.st,
		Authorizer:      &pauseReadAuthorizer{},
		RecallValidator: &recallDeliveryValidator{},
		Clock:           staticSearchClock{nowUS: f.nowUS},
	}
	var (
		wg        sync.WaitGroup
		batchErr1 error
		batchErr2 error
		dueRes    *search.SearchResult
		dueErr    error
	)
	wg.Add(3)
	go func() {
		defer wg.Done()
		batchErr1 = w.ProcessBatch(ctx, false)
	}()
	go func() {
		defer wg.Done()
		batchErr2 = w.ProcessBatch(ctx, false)
	}()
	go func() {
		defer wg.Done()
		dueRes, dueErr = searchSvc.SearchDue(ctx, search.DueRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: "@active",
			Anchor: search.QueryAnchor{
				Strength:          search.BindingExactClaim,
				SessionID:         f.session,
				ExecutionLaneID:   &f.laneID,
				TaskID:            &f.taskID,
				WorkstreamID:      &f.wsID,
				EpisodeRevisionID: &f.epRev,
				RepositoryID:      &f.repoID,
				WorktreeID:        &f.wtID,
			},
		})
	}()
	wg.Wait()

	if batchErr1 != nil {
		t.Fatalf("concurrent ProcessBatch #1: %v", batchErr1)
	}
	if batchErr2 != nil {
		t.Fatalf("concurrent ProcessBatch #2: %v", batchErr2)
	}
	if dueErr != nil {
		t.Fatalf("concurrent SearchDue: %v", dueErr)
	}
	if dueRes == nil || dueRes.Status != search.StatusOk {
		t.Fatalf("SearchDue status = %+v, want StatusOk (must not falsely supersede slot 0)", dueRes)
	}

	// Slot 0's need must remain active (NOT superseded) and its published cue preserved.
	if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		row, err := rx.GetRecallNeed(need0.RecallNeedID.String())
		if err != nil {
			return err
		}
		if row.ObligationState != string(model.RecallObligationActive) {
			t.Fatalf("slot 0 obligation_state = %q, want active", row.ObligationState)
		}
		if row.AgentResponse != string(model.RecallResponseRetrievalReturned) {
			t.Fatalf("slot 0 agent_response = %q, want retrieval_returned", row.AgentResponse)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	snap, err := hostwire.LoadRuntimeSnapshot(hostwire.SnapshotPath(f.dataDir))
	if err != nil {
		t.Fatalf("LoadRuntimeSnapshot: %v", err)
	}
	if len(snap.RecallCues) != 1 || snap.RecallCues[0].SessionID != f.session {
		t.Fatalf("expected slot 0 cue preserved in snapshot despite 70 idle bg episodes, got %+v",
			snap.RecallCues)
	}
	cue0, err := recall.FromHostwireCue(snap.RecallCues[0])
	if err != nil {
		t.Fatalf("FromHostwireCue: %v", err)
	}

	// CueService.Authorize and CueService.RecordOutcome must succeed on slot 0
	// despite 70 newer open episodes (>32).
	cueSvc := recall.NewCueService(recall.CueServiceConfig{
		Store:             f.st,
		Gate:              hostwire.RecallCueGateActive,
		AdapterManifestID: f.manifest,
		RuntimeGeneration: gen,
		DataDir:           f.dataDir,
		Clock:             func() int64 { return f.nowUS },
	})
	authRes, err := cueSvc.Authorize(ctx, recall.CueAuthorizeRequest{Snapshot: cue0})
	if err != nil || authRes.Status != ipc.RecallCueStatusAuthorized {
		t.Fatalf("Authorize(slot0 with 70 bg episodes): res=%+v err=%v", authRes, err)
	}
	outRes, err := cueSvc.RecordOutcome(ctx, recall.CueOutcomeRequest{
		Snapshot: cue0,
		Outcome:  ipc.PresentationEmitted,
	})
	if err != nil || outRes.Status != ipc.RecallCueStatusOutcomeAccepted {
		t.Fatalf("RecordOutcome(slot0 with 70 bg episodes): res=%+v err=%v", outRes, err)
	}
	// Idempotent replay of RecordOutcome also succeeds.
	if replayRes, err := cueSvc.RecordOutcome(ctx, recall.CueOutcomeRequest{
		Snapshot: cue0,
		Outcome:  ipc.PresentationEmitted,
	}); err != nil || replayRes.Status != ipc.RecallCueStatusOutcomeAccepted {
		t.Fatalf("RecordOutcome replay: res=%+v err=%v", replayRes, err)
	}

	assertRecallLedgerConsistent(t, f.st)
}

// TestManyOpenEpisodesAllTriggeringWorkerMaintenanceAndRecordOutcome verifies that
// even when 70+ newer open episodes ALL trigger active recall needs (>MaxPublishedCues):
//  1. Worker.ProcessBatch succeeds and caps published RuntimeSnapshot cues at 32.
//  2. Slot 0's active need outside top-32 still gets TTL refresh and orphan-claim cleanup.
//  3. An already-authorized slot 0 cue still succeeds in CueService.RecordOutcome.
//  4. A legitimately superseded slot 0 need outside top-32 is retired by ProcessBatch.
func TestManyOpenEpisodesAllTriggeringWorkerMaintenanceAndRecordOutcome(t *testing.T) {
	ctx := context.Background()

	t.Run("ttl_refresh_and_record_outcome_with_70_triggering_episodes", func(t *testing.T) {
		f := newRecallFixture(t)
		nowUS := f.nowUS
		cp0 := f.makeCheckpoint(1, model.VerifierPassed, model.CheckpointCompact, []string{"slot0 ttl"})
		f.seedExecutionContext(cp0)

		const gen uint64 = 202
		rt := makeRuntimeSnapshot(t, f.dataDir, gen, f.manifest, hostwire.RecallCueGateActive)
		w, err := recall.NewWorker(recall.WorkerConfig{
			Store:   f.st,
			DataDir: f.dataDir,
			Runtime: rt,
			Clock:   func() int64 { return nowUS },
		})
		if err != nil {
			t.Fatalf("NewWorker: %v", err)
		}
		if err := w.ProcessBatch(ctx, true); err != nil {
			t.Fatalf("initial ProcessBatch: %v", err)
		}

		var need0 model.RecallNeed
		if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			cur, ok, err := recall.LoadContextForSession(rx, f.session, f.laneID, f.epRev)
			if err != nil || !ok || len(cur.Needs) != 1 {
				t.Fatalf("initial slot 0 need missing: ok=%v err=%v", ok, err)
			}
			need0 = cur.Needs[0]
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		initialExp := need0.PresentationExpiresAtUS

		// Spawn 70 newer open episodes that ALL trigger active RecallNeeds.
		seedBackgroundOpenEpisodes(t, f.st, nowUS, f.manifest, 70, true)

		// ProcessBatch must detect all 70 new needs and cap published cues at MaxPublishedCues (32),
		// while preserving slot 0's already-published unexpired cue.
		if err := w.ProcessBatch(ctx, false); err != nil {
			t.Fatalf("ProcessBatch with 71 triggering episodes: %v", err)
		}
		snap, err := hostwire.LoadRuntimeSnapshot(hostwire.SnapshotPath(f.dataDir))
		if err != nil {
			t.Fatalf("LoadRuntimeSnapshot: %v", err)
		}
		if len(snap.RecallCues) != recall.MaxPublishedCues {
			t.Fatalf("published cue count = %d, want %d", len(snap.RecallCues), recall.MaxPublishedCues)
		}
		foundSlot0Cue := false
		for _, c := range snap.RecallCues {
			if c.SessionID == f.session && c.ExecutionLaneID == f.laneID.String() {
				foundSlot0Cue = true
				break
			}
		}
		if !foundSlot0Cue {
			t.Fatalf("expected slot 0 already-published unexpired cue to remain in snapshot")
		}
		if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			stmt, _, err := rx.Conn().Prepare(`
				SELECT COUNT(*) FROM recall_needs WHERE obligation_state = 'active'
			`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			if !stmt.Step() {
				return stmt.Err()
			}
			if got := stmt.ColumnInt64(0); got != 71 {
				t.Fatalf("active recall_needs count = %d, want 71", got)
			}
			return stmt.Err()
		}); err != nil {
			t.Fatal(err)
		}

		// Advance clock past presentation TTL (+35s) and run ProcessBatch:
		// slot 0 (oldest of 71 episodes) MUST still receive its +30s TTL refresh.
		nowUS += recall.NeedPresentationTTLUS + 5_000_000
		if err := w.ProcessBatch(ctx, false); err != nil {
			t.Fatalf("ProcessBatch TTL refresh: %v", err)
		}
		if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			row, err := rx.GetRecallNeed(need0.RecallNeedID.String())
			if err != nil {
				return err
			}
			var refreshed model.RecallNeed
			if err := json.Unmarshal([]byte(row.PayloadJSON), &refreshed); err != nil {
				return err
			}
			if refreshed.ObligationState != model.RecallObligationActive {
				t.Fatalf("slot 0 obligation_state = %q, want active", refreshed.ObligationState)
			}
			if refreshed.PresentationExpiresAtUS <= initialExp {
				t.Fatalf("slot 0 presentation TTL was NOT refreshed outside top-32: got %d <= %d",
					refreshed.PresentationExpiresAtUS, initialExp)
			}
			val, err := recall.RevalidateNeedForDelivery(
				ctx, rx, refreshed, recall.DefaultSourceReadabilityChecker{}, nowUS,
			)
			if err != nil {
				return err
			}
			if val.Kind != recall.ValidityValid {
				t.Fatalf("RevalidateNeedForDelivery(slot0 refreshed) = %+v, want ValidityValid", val)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("claimed_record_outcome_and_orphan_abandon_outside_top32", func(t *testing.T) {
		f := newRecallFixture(t)
		cp0 := f.makeCheckpoint(1, model.VerifierPassed, model.CheckpointCompact, []string{"slot0 claimed"})
		f.seedExecutionContext(cp0)

		const gen uint64 = 203
		rt := makeRuntimeSnapshot(t, f.dataDir, gen, f.manifest, hostwire.RecallCueGateActive)
		w, err := recall.NewWorker(recall.WorkerConfig{
			Store:   f.st,
			DataDir: f.dataDir,
			Runtime: rt,
			Clock:   func() int64 { return f.nowUS },
		})
		if err != nil {
			t.Fatalf("NewWorker: %v", err)
		}
		if err := w.ProcessBatch(ctx, true); err != nil {
			t.Fatalf("initial ProcessBatch: %v", err)
		}
		snap, err := hostwire.LoadRuntimeSnapshot(hostwire.SnapshotPath(f.dataDir))
		if err != nil || len(snap.RecallCues) != 1 {
			t.Fatalf("expected 1 initial cue, err=%v cues=%d", err, len(snap.RecallCues))
		}
		cue0, err := recall.FromHostwireCue(snap.RecallCues[0])
		if err != nil {
			t.Fatal(err)
		}
		cueSvc := recall.NewCueService(recall.CueServiceConfig{
			Store:             f.st,
			Gate:              hostwire.RecallCueGateActive,
			AdapterManifestID: f.manifest,
			RuntimeGeneration: gen,
			DataDir:           f.dataDir,
			Clock:             func() int64 { return f.nowUS },
		})
		if _, err := cueSvc.Authorize(ctx, recall.CueAuthorizeRequest{Snapshot: cue0}); err != nil {
			t.Fatalf("Authorize(slot0): %v", err)
		}

		// Spawn 70 newer triggering episodes AFTER slot 0 was claimed.
		seedBackgroundOpenEpisodes(t, f.st, f.nowUS, f.manifest, 70, true)
		if err := w.ProcessBatch(ctx, false); err != nil {
			t.Fatalf("ProcessBatch with 70 newer triggering episodes: %v", err)
		}

		// RecordOutcome(FailedPreEmit) on slot 0 MUST succeed despite 70 newer active episodes.
		if _, err := cueSvc.RecordOutcome(ctx, recall.CueOutcomeRequest{
			Snapshot: cue0,
			Outcome:  ipc.PresentationFailedPreEmit,
		}); err != nil {
			t.Fatalf("RecordOutcome(FailedPreEmit) outside top-32: %v", err)
		}

		// Re-publish slot 0 cue? No: spawn fresh fixture with claimed slot 0 outside top-32
		// to also verify abandonClaims=true cleans up orphaned ClaimedForBoundary outside top-32.
		f2 := newRecallFixture(t)
		cp2 := f2.makeCheckpoint(1, model.VerifierPassed, model.CheckpointCompact, []string{"slot0 orphan"})
		f2.seedExecutionContext(cp2)
		const gen2 uint64 = 204
		rt2 := makeRuntimeSnapshot(t, f2.dataDir, gen2, f2.manifest, hostwire.RecallCueGateActive)
		w2, err := recall.NewWorker(recall.WorkerConfig{
			Store:   f2.st,
			DataDir: f2.dataDir,
			Runtime: rt2,
			Clock:   func() int64 { return f2.nowUS },
		})
		if err != nil {
			t.Fatalf("NewWorker f2: %v", err)
		}
		if err := w2.ProcessBatch(ctx, true); err != nil {
			t.Fatalf("f2 initial ProcessBatch: %v", err)
		}
		snap2, err := hostwire.LoadRuntimeSnapshot(hostwire.SnapshotPath(f2.dataDir))
		if err != nil || len(snap2.RecallCues) != 1 {
			t.Fatalf("f2 expected 1 cue, err=%v cues=%d", err, len(snap2.RecallCues))
		}
		cue2, err := recall.FromHostwireCue(snap2.RecallCues[0])
		if err != nil {
			t.Fatal(err)
		}
		cueSvc2 := recall.NewCueService(recall.CueServiceConfig{
			Store:             f2.st,
			Gate:              hostwire.RecallCueGateActive,
			AdapterManifestID: f2.manifest,
			RuntimeGeneration: gen2,
			DataDir:           f2.dataDir,
			Clock:             func() int64 { return f2.nowUS },
		})
		if _, err := cueSvc2.Authorize(ctx, recall.CueAuthorizeRequest{Snapshot: cue2}); err != nil {
			t.Fatalf("f2 Authorize: %v", err)
		}
		seedBackgroundOpenEpisodes(t, f2.st, f2.nowUS, f2.manifest, 70, false)
		if err := w2.ProcessBatch(ctx, true); err != nil {
			t.Fatalf("f2 abandonClaims ProcessBatch outside top-32: %v", err)
		}
		if err := f2.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			cur, ok, err := recall.LoadContextForSession(rx, f2.session, f2.laneID, f2.epRev)
			if err != nil || !ok || len(cur.Needs) != 1 {
				t.Fatalf("f2 LoadContextForSession: ok=%v err=%v", ok, err)
			}
			if cur.Needs[0].DeliveryState != model.RecallDeliveryPresentationUnknown {
				t.Fatalf("orphaned slot 0 outside top-32 delivery_state = %q, want presentation_unknown",
					cur.Needs[0].DeliveryState)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		assertRecallLedgerConsistent(t, f2.st)

		// Now supersede slot 0 BEFORE spawning another 40 newer episodes (so slot 0 is
		// superseded AND outside top-32) and verify ProcessBatch still retires slot 0's need.
		cp1 := f.makeCheckpoint(2, model.VerifierPassed, model.CheckpointManual, nil)
		if _, err := supersedeEpisodeConcurrent(f, f.epRev, 2, cp0, cp1); err != nil {
			t.Fatalf("supersede slot 0: %v", err)
		}
		seedBackgroundOpenEpisodes(t, f.st, f.nowUS, f.manifest, 40, false)

		if err := w.ProcessBatch(ctx, false); err != nil {
			t.Fatalf("ProcessBatch retire slot 0 outside top-32: %v", err)
		}
		if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			stmt, _, err := rx.Conn().Prepare(`
				SELECT obligation_state FROM recall_needs WHERE session_id = ? AND execution_lane_id = ?
			`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			stmt.BindText(1, f.session)
			stmt.BindText(2, f.laneID.String())
			if !stmt.Step() {
				t.Fatalf("slot 0 recall_need missing")
			}
			if got := stmt.ColumnText(0); got != string(model.RecallObligationSuperseded) {
				t.Fatalf("superseded slot 0 outside top-32 obligation_state = %q, want superseded", got)
			}
			return stmt.Err()
		}); err != nil {
			t.Fatal(err)
		}
		assertRecallLedgerConsistent(t, f.st)
	})
}
