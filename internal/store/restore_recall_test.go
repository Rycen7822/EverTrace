package store_test

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/hostwire"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/recall"
	"evertrace/internal/search"
	"evertrace/internal/store"
)

func copyBackupTree(t *testing.T, srcRoot, dstRoot string) {
	t.Helper()
	err := filepath.Walk(srcRoot, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcRoot, path)
		if err != nil {
			return err
		}
		dst := filepath.Join(dstRoot, rel)
		if info.IsDir() {
			return os.MkdirAll(dst, 0o700)
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			_ = out.Close()
			return err
		}
		return out.Close()
	})
	if err != nil {
		t.Fatalf("copyBackupTree: %v", err)
	}
}

func makeRecallRuntimeSnapshot(t *testing.T, dataDir string, gen uint64, manifest string) *hostwire.RuntimeSnapshot {
	t.Helper()
	var cfgHash [32]byte
	cfgHash[0] = 0x42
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
			RecallCueGate:              hostwire.RecallCueGateActive,
			RecallCueAdapterManifestID: manifest,
		},
	)
	if err != nil {
		t.Fatalf("ForDataDir: %v", err)
	}
	return snap
}

func TestOfflineRestoreDowngradesClaimedRecallPayloadLedgerAndRejectsLateEmit(t *testing.T) {
	ctx := context.Background()
	parent := t.TempDir()
	dataDir := filepath.Join(parent, "data")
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

	const (
		nowUS    int64  = 1_700_000_000_000_000
		session         = "session:restore-recall"
		laneKey         = "lane:main"
		manifest        = "adapter:pi-v1"
		gen      uint64 = 7
	)
	laneID := model.NewExecutionLaneID()
	taskID := model.NewTaskID()
	wsID := model.NewWorkstreamID()
	epID := model.NewWorkEpisodeID()
	epRev := model.NewRevisionID()
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	opID := model.NewOperationID()
	bindID := model.NewWorkBindingRevisionID()

	cp := recall.CheckpointRecord{
		EpisodeID:         epID,
		EpisodeRevisionID: epRev,
		SourceWatermark:   1,
		ActiveAttemptIDs:  []model.AttemptID{},
		PhaseContract: model.PhaseContract{
			LocalGoal:               "verify recall restore",
			PhaseKind:               model.PhaseVerify,
			PhaseLabel:              "verify",
			PrimaryTargets:          codec.NonNilSlice[string]{"recall"},
			EntryConditions:         codec.NonNilSlice[string]{"open"},
			AcceptanceBoundary:      "typed checkpoint",
			ExpectedStateTransition: "continue",
		},
		OpenLoops:             []string{"finish restore verification"},
		VerifierState:         model.VerifierUnverified,
		VerifierRefs:          []string{"verifier:go-test"},
		CreatedReason:         model.CheckpointCompact,
		ContinuationCandidate: true,
		AlgorithmRevision:     1,
	}

	// Seed active execution context (lane, task, workstream, episode, checkpoint, binding).
	laneJSON, _ := json.Marshal(recall.LaneRecord{
		ExecutionLaneID:    laneID,
		HostSessionID:      session,
		HostLaneKey:        laneKey,
		Status:             "active",
		AdapterManifestIDs: []string{manifest},
		OperationIDs:       []model.OperationID{opID},
	})
	wsJSON, _ := json.Marshal(recall.WorkstreamRecord{
		WorkstreamID:     wsID,
		TaskID:           taskID,
		Status:           "active",
		RepositoryID:     &repoID,
		WorktreeID:       &wtID,
		ExecutionLaneIDs: []model.ExecutionLaneID{laneID},
		ActiveEpisodeID:  &epID,
	})
	epJSON, _ := json.Marshal(model.WorkEpisode{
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
		SessionIDs:           codec.NonNilSlice[string]{session},
		ExecutionLaneIDs:     codec.NonNilSlice[model.ExecutionLaneID]{laneID},
		CheckpointRefs:       codec.NonNilSlice[string]{cp.StableKey()},
		CaptureSummary:       model.DefaultCaptureSummary(),
	})
	cpJSON, _ := json.Marshal(cp)
	bindJSON, _ := json.Marshal(recall.BindingRecord{
		WorkBindingRevisionID: bindID,
		OperationID:           opID,
		AssignmentStatus:      "resolved",
		PrimaryTaskID:         &taskID,
		PrimaryWorkstreamID:   &wsID,
		EpisodeID:             &epID,
	})

	rStr, wStr, tStr, wsStr, epStr := repoID.String(), wtID.String(), taskID.String(), wsID.String(), epID.String()
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertCaptureLane(store.CaptureLane{
			ExecutionLaneID: laneID.String(), LaneRevision: 1, Status: "active", LaneJSON: string(laneJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertTask(store.Task{
			RevisionID: model.NewRevisionID().String(), TaskID: tStr, IsCurrent: true,
			Lifecycle: "active", CanonicalGoal: "verify restore recall",
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkstream(store.Workstream{
			RevisionID: model.NewRevisionID().String(), WorkstreamID: wsStr, IsCurrent: true,
			TaskID: tStr, RepositoryID: &rStr, WorktreeID: &wStr, Status: "active", PayloadJSON: string(wsJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: epRev.String(), EpisodeID: epStr, IsCurrent: true,
			TaskID: tStr, WorkstreamID: wsStr, RepositoryID: &rStr, WorktreeID: &wStr,
			LifecycleStatus: "open", BoundaryStatus: "provisional",
			SourceWatermark: 1, SemanticWatermark: 1,
			OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(epJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkCheckpoint(store.WorkCheckpoint{
			CheckpointKey: cp.StableKey(), EpisodeRevisionID: epRev.String(), PayloadJSON: string(cpJSON),
		}); err != nil {
			return err
		}
		return tx.UpsertWorkBinding(store.WorkBinding{
			RecordID: bindID.String(), RecordKind: "work_binding", ObjectID: opID.String(),
			RevisionID: bindID.String(), Generation: 1, IsCurrent: true,
			PrimaryTaskID: &tStr, PrimaryWorkstreamID: &wsStr, EpisodeID: &epStr,
			RepositoryID: &rStr, WorktreeID: &wStr, ResolutionState: "resolved",
			RecordedAtUS: nowUS, PayloadJSON: string(bindJSON),
		})
	}); err != nil {
		t.Fatalf("seed execution context: %v", err)
	}

	// 1. Run recall Worker -> publishes cue for the ExplicitOrRecovery need, then Authorize -> ClaimedForBoundary.
	rt := makeRecallRuntimeSnapshot(t, dataDir, gen, manifest)
	w, err := recall.NewWorker(recall.WorkerConfig{
		Store:   st,
		DataDir: dataDir,
		Runtime: rt,
		Clock:   func() int64 { return nowUS },
	})
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}
	if err := w.ProcessBatch(ctx, false); err != nil {
		t.Fatalf("ProcessBatch: %v", err)
	}
	snapPath := hostwire.SnapshotPath(dataDir)
	publishedSnap, err := hostwire.LoadRuntimeSnapshot(snapPath)
	if err != nil {
		t.Fatalf("LoadRuntimeSnapshot(%s): %v", snapPath, err)
	}
	if len(publishedSnap.RecallCues) != 1 {
		t.Fatalf("expected 1 published cue, got %d", len(publishedSnap.RecallCues))
	}
	claimedCue, err := recall.FromHostwireCue(publishedSnap.RecallCues[0])
	if err != nil {
		t.Fatalf("FromHostwireCue: %v", err)
	}

	cueSvc := recall.NewCueService(recall.CueServiceConfig{
		Store:             st,
		Gate:              hostwire.RecallCueGateActive,
		AdapterManifestID: manifest,
		RuntimeGeneration: gen,
		DataDir:           dataDir,
		Clock:             func() int64 { return nowUS },
	})
	if res, err := cueSvc.Authorize(ctx, recall.CueAuthorizeRequest{Snapshot: claimedCue}); err != nil || res.Status != ipc.RecallCueStatusAuthorized {
		t.Fatalf("Authorize: err=%v res=%+v", err, res)
	}

	// Load the newly claimed need so we can also clone two sibling needs:
	//   - emittedNeed: delivery_state="emitted", agent_response="not_retrieved" (must be preserved!)
	//   - retrievalClaimedNeed: delivery_state="emitted", agent_response="retrieval_claimed"
	//     (delivery_state must stay "emitted"; agent_response -> "retrieval_unknown" in SQL + payload_json + ledger!)
	var claimedNeed model.RecallNeed
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		ctxs, err := recall.LoadCurrentContexts(rx, 8)
		if err != nil {
			return err
		}
		if len(ctxs) != 1 || len(ctxs[0].Needs) != 1 {
			t.Fatalf("expected 1 context with 1 need, got ctxs=%d", len(ctxs))
		}
		claimedNeed = ctxs[0].Needs[0]
		return nil
	}); err != nil {
		t.Fatalf("load claimed need: %v", err)
	}
	if claimedNeed.DeliveryState != model.RecallDeliveryClaimedForBoundary || claimedNeed.ActivePresentationAttemptID == nil {
		t.Fatalf("expected ClaimedForBoundary with active attempt, got %+v", claimedNeed)
	}

	emittedAttID := model.NewPresentationAttemptID()
	emittedNeed := claimedNeed
	emittedNeed.RecallNeedID = model.NewRecallNeedID()
	emittedNeed.RevisionID = model.NewRevisionID()
	emittedNeed.BoundaryEventRef = cp.StableKey() + ":emitted"
	emittedNeed.DeliveryState = model.RecallDeliveryEmitted
	emittedNeed.AgentResponse = model.RecallResponseNotRetrieved
	emittedNeed.ActivePresentationAttemptID = &emittedAttID
	emittedNeed.ActiveRetrievalRequestID = nil
	if err := emittedNeed.Seal(); err != nil {
		t.Fatalf("seal emittedNeed: %v", err)
	}
	if err := emittedNeed.Validate(); err != nil {
		t.Fatalf("validate emittedNeed: %v", err)
	}

	retAttID := model.NewPresentationAttemptID()
	retReqID := "req:in-flight-due-1"
	retClaimedNeed := claimedNeed
	retClaimedNeed.RecallNeedID = model.NewRecallNeedID()
	retClaimedNeed.RevisionID = model.NewRevisionID()
	retClaimedNeed.BoundaryEventRef = cp.StableKey() + ":retrieval-claimed"
	retClaimedNeed.DeliveryState = model.RecallDeliveryEmitted
	retClaimedNeed.AgentResponse = model.RecallResponseRetrievalClaimed
	retClaimedNeed.ActivePresentationAttemptID = &retAttID
	retClaimedNeed.ActiveRetrievalRequestID = &retReqID
	if err := retClaimedNeed.Seal(); err != nil {
		t.Fatalf("seal retClaimedNeed: %v", err)
	}
	if err := retClaimedNeed.Validate(); err != nil {
		t.Fatalf("validate retClaimedNeed: %v", err)
	}

	upsertFullNeed := func(tx *store.Tx, n model.RecallNeed) error {
		raw, err := json.Marshal(n)
		if err != nil {
			return err
		}
		var attStr *string
		if n.ActivePresentationAttemptID != nil {
			v := n.ActivePresentationAttemptID.String()
			attStr = &v
		}
		return tx.UpsertRecallNeed(store.RecallNeed{
			RecallNeedID:                n.RecallNeedID.String(),
			RevisionID:                  n.RevisionID.String(),
			SessionID:                   n.SessionID,
			ExecutionLaneID:             n.ExecutionLaneID.String(),
			TaskID:                      n.TaskID.String(),
			WorkstreamID:                n.WorkstreamID.String(),
			EpisodeRevisionID:           n.EpisodeRevisionID.String(),
			RepositoryID:                &rStr,
			WorktreeID:                  &wStr,
			ObligationState:             string(n.ObligationState),
			DeliveryState:               string(n.DeliveryState),
			AgentResponse:               string(n.AgentResponse),
			ActivePresentationAttemptID: attStr,
			ActiveRetrievalRequestID:    n.ActiveRetrievalRequestID,
			PayloadJSON:                 string(raw),
		})
	}
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := upsertFullNeed(tx, emittedNeed); err != nil {
			return err
		}
		return upsertFullNeed(tx, retClaimedNeed)
	}); err != nil {
		t.Fatalf("seed sibling needs: %v", err)
	}

	// 2. Take quiesced backup, copy outside dataDir, close store, and execute RestoreOffline.
	sanitizeSnap := func(raw []byte) ([]byte, error) {
		snap, err := hostwire.DecodeSnapshot(raw)
		if err != nil {
			return nil, err
		}
		sanitized, err := snap.SanitizedForBackup()
		if err != nil {
			return nil, err
		}
		return sanitized.Encode()
	}
	bakRes, err := st.QuiesceForBackup(ctx, store.BackupOptions{
		JobID:                   "bak-recall-restore",
		SanitizeRuntimeSnapshot: sanitizeSnap,
	})
	if err != nil {
		t.Fatalf("QuiesceForBackup: %v", err)
	}
	extBackup := filepath.Join(parent, "external-backup")
	copyBackupTree(t, bakRes.BackupDir, extBackup)

	if err := st.Close(); err != nil {
		t.Fatalf("st.Close: %v", err)
	}

	restoreRes, err := store.RestoreOffline(ctx, store.RestoreOfflineOptions{
		DataDir:                 dataDir,
		BackupDir:               extBackup,
		JobID:                   "restore-recall-1",
		SanitizeRuntimeSnapshot: sanitizeSnap,
	})
	if err != nil {
		t.Fatalf("RestoreOffline: %v", err)
	}
	if restoreRes.DowngradedRecallBoundaries != 1 {
		t.Fatalf("DowngradedRecallBoundaries = %d, want 1", restoreRes.DowngradedRecallBoundaries)
	}

	// 3. Reopen restored store and verify SQL columns, payload_json, model.Validate(),
	//    recall_ledger_events, recall.LoadCurrentContexts, recall.CueService.RecordOutcome,
	//    and search.Service.SearchDue!
	restored, err := store.Open(dataDir)
	if err != nil {
		t.Fatalf("reopen restored store: %v", err)
	}
	defer restored.Close()

	if err := restored.WithReadTx(ctx, func(rx *store.ReadTx) error {
		// 3a. ClaimedForBoundary -> PresentationUnknown in BOTH SQL and payload_json,
		//     preserving active_presentation_attempt_id and passing model.RecallNeed.Validate()!
		rowClaimed, err := rx.GetRecallNeed(claimedNeed.RecallNeedID.String())
		if err != nil {
			return err
		}
		if rowClaimed.DeliveryState != string(model.RecallDeliveryPresentationUnknown) {
			t.Fatalf("SQL delivery_state = %q, want presentation_unknown", rowClaimed.DeliveryState)
		}
		if rowClaimed.ActivePresentationAttemptID == nil || *rowClaimed.ActivePresentationAttemptID != claimedCue.PresentationAttemptID.String() {
			t.Fatalf("SQL active_presentation_attempt_id = %v, want %s", rowClaimed.ActivePresentationAttemptID, claimedCue.PresentationAttemptID)
		}
		var decClaimed model.RecallNeed
		if err := json.Unmarshal([]byte(rowClaimed.PayloadJSON), &decClaimed); err != nil {
			t.Fatalf("unmarshal claimed payload_json: %v", err)
		}
		if decClaimed.DeliveryState != model.RecallDeliveryPresentationUnknown {
			t.Fatalf("payload_json delivery_state = %q, want presentation_unknown", decClaimed.DeliveryState)
		}
		if decClaimed.ActivePresentationAttemptID == nil || *decClaimed.ActivePresentationAttemptID != claimedCue.PresentationAttemptID {
			t.Fatalf("payload_json active_presentation_attempt_id = %v, want %s", decClaimed.ActivePresentationAttemptID, claimedCue.PresentationAttemptID)
		}
		if err := decClaimed.Validate(); err != nil {
			t.Fatalf("restored ClaimedForBoundary need failed model.RecallNeed.Validate(): %v", err)
		}

		// 3b. Matching presentation_unknown event appended to recall_ledger_events!
		stmt, _, err := rx.Conn().Prepare(`
			SELECT payload_json FROM recall_ledger_events
			WHERE recall_need_id = ? AND event_kind = 'presentation_attempt'
			ORDER BY event_seq ASC
		`)
		if err != nil {
			return err
		}
		stmt.BindText(1, claimedNeed.RecallNeedID.String())
		var events []recall.PresentationAttemptEvent
		for stmt.Step() {
			var ev recall.PresentationAttemptEvent
			if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &ev); err != nil {
				_ = stmt.Close()
				t.Fatalf("unmarshal presentation_attempt ledger event: %v", err)
			}
			events = append(events, ev)
		}
		sErr := stmt.Err()
		_ = stmt.Close()
		if sErr != nil {
			return sErr
		}
		if len(events) != 2 ||
			events[0].State != ipc.PresentationClaimedForBoundary ||
			events[1].State != ipc.PresentationPresentationUnknown ||
			events[1].PresentationAttemptID != claimedCue.PresentationAttemptID ||
			events[1].RecallNeedID != claimedNeed.RecallNeedID ||
			events[1].RecallNeedHash != claimedNeed.RecallNeedHash ||
			events[1].BoundaryEventRef != claimedNeed.BoundaryEventRef {
			t.Fatalf("unexpected presentation_attempt ledger events for claimed need: %+v", events)
		}

		// 3c. Emitted need is preserved intact in BOTH SQL and payload_json!
		rowEmitted, err := rx.GetRecallNeed(emittedNeed.RecallNeedID.String())
		if err != nil {
			return err
		}
		var decEmitted model.RecallNeed
		if err := json.Unmarshal([]byte(rowEmitted.PayloadJSON), &decEmitted); err != nil {
			t.Fatalf("unmarshal emitted payload_json: %v", err)
		}
		if rowEmitted.DeliveryState != string(model.RecallDeliveryEmitted) ||
			decEmitted.DeliveryState != model.RecallDeliveryEmitted ||
			decEmitted.ActivePresentationAttemptID == nil ||
			*decEmitted.ActivePresentationAttemptID != emittedAttID {
			t.Fatalf("already-emitted need modified on restore: row=%+v payload=%+v", rowEmitted, decEmitted)
		}
		if err := decEmitted.Validate(); err != nil {
			t.Fatalf("restored emitted need failed Validate(): %v", err)
		}

		// 3d. RetrievalClaimed need: delivery_state="emitted" preserved, agent_response="retrieval_unknown"
		//     in BOTH SQL and payload_json, active_retrieval_request_id preserved, retrieval_outcome appended!
		rowRet, err := rx.GetRecallNeed(retClaimedNeed.RecallNeedID.String())
		if err != nil {
			return err
		}
		var decRet model.RecallNeed
		if err := json.Unmarshal([]byte(rowRet.PayloadJSON), &decRet); err != nil {
			t.Fatalf("unmarshal retClaimed payload_json: %v", err)
		}
		if rowRet.DeliveryState != string(model.RecallDeliveryEmitted) ||
			decRet.DeliveryState != model.RecallDeliveryEmitted ||
			rowRet.AgentResponse != string(model.RecallResponseRetrievalUnknown) ||
			decRet.AgentResponse != model.RecallResponseRetrievalUnknown ||
			rowRet.ActiveRetrievalRequestID == nil || *rowRet.ActiveRetrievalRequestID != retReqID ||
			decRet.ActiveRetrievalRequestID == nil || *decRet.ActiveRetrievalRequestID != retReqID {
			t.Fatalf("retrieval_claimed downgrade mismatch: row=%+v payload=%+v", rowRet, decRet)
		}
		if err := decRet.Validate(); err != nil {
			t.Fatalf("restored retrieval_claimed need failed Validate(): %v", err)
		}
		retStmt, _, err := rx.Conn().Prepare(`
			SELECT payload_json FROM recall_ledger_events
			WHERE recall_need_id = ? AND event_kind = 'retrieval_outcome'
			ORDER BY event_seq ASC
		`)
		if err != nil {
			return err
		}
		retStmt.BindText(1, retClaimedNeed.RecallNeedID.String())
		var retEvents []struct {
			RequestID     string `json:"request_id"`
			RecallNeedID  string `json:"recall_need_id"`
			AgentResponse string `json:"agent_response"`
			State         string `json:"state"`
		}
		for retStmt.Step() {
			var ev struct {
				RequestID     string `json:"request_id"`
				RecallNeedID  string `json:"recall_need_id"`
				AgentResponse string `json:"agent_response"`
				State         string `json:"state"`
			}
			if err := json.Unmarshal([]byte(retStmt.ColumnText(0)), &ev); err != nil {
				_ = retStmt.Close()
				t.Fatalf("unmarshal retrieval_outcome event: %v", err)
			}
			retEvents = append(retEvents, ev)
		}
		rErr := retStmt.Err()
		_ = retStmt.Close()
		if rErr != nil {
			return rErr
		}
		if len(retEvents) != 1 || retEvents[0].RequestID != retReqID ||
			retEvents[0].RecallNeedID != retClaimedNeed.RecallNeedID.String() ||
			retEvents[0].AgentResponse != string(model.RecallResponseRetrievalUnknown) ||
			retEvents[0].State != "unknown" {
			t.Fatalf("unexpected retrieval_outcome events: %+v", retEvents)
		}

		// 3e. recall.LoadCurrentContexts observes presentation_unknown from payload_json!
		ctxs, err := recall.LoadCurrentContexts(rx, 8)
		if err != nil {
			return err
		}
		if len(ctxs) != 1 {
			t.Fatalf("expected 1 context after restore, got %d", len(ctxs))
		}
		byID := make(map[model.RecallNeedID]model.RecallNeed, len(ctxs[0].Needs))
		for _, n := range ctxs[0].Needs {
			byID[n.RecallNeedID] = n
		}
		if byID[claimedNeed.RecallNeedID].DeliveryState != model.RecallDeliveryPresentationUnknown {
			t.Fatalf("LoadCurrentContexts claimed need delivery_state = %q, want presentation_unknown", byID[claimedNeed.RecallNeedID].DeliveryState)
		}
		if byID[emittedNeed.RecallNeedID].DeliveryState != model.RecallDeliveryEmitted {
			t.Fatalf("LoadCurrentContexts emitted need delivery_state = %q, want emitted", byID[emittedNeed.RecallNeedID].DeliveryState)
		}

		// 3f. RevalidateNeedForDelivery succeeds on the restored PresentationUnknown need
		//     (verifying preserving active_presentation_attempt_id keeps Validate() & @due healthy!).
		val, err := recall.RevalidateNeedForDelivery(ctx, rx, decClaimed, recall.DefaultSourceReadabilityChecker{}, nowUS+100)
		if err != nil || val.Kind != recall.ValidityValid {
			t.Fatalf("RevalidateNeedForDelivery(restored presentation_unknown) = %+v err=%v, want ValidityValid", val, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("post-restore DB verification: %v", err)
	}

	// 4. Late RecordOutcome(Emitted) and RecordOutcome(FailedPreEmit) for the restored
	//    ClaimedForBoundary cue MUST be rejected!
	restoredCueSvc := recall.NewCueService(recall.CueServiceConfig{
		Store:             restored,
		Gate:              hostwire.RecallCueGateActive,
		AdapterManifestID: manifest,
		RuntimeGeneration: gen,
		DataDir:           dataDir,
		Clock:             func() int64 { return nowUS + 100 },
	})
	if _, err := restoredCueSvc.RecordOutcome(ctx, recall.CueOutcomeRequest{
		Snapshot: claimedCue,
		Outcome:  ipc.PresentationEmitted,
	}); err == nil {
		t.Fatalf("late RecordOutcome(Emitted) after offline restore MUST be rejected")
	}
	if _, err := restoredCueSvc.RecordOutcome(ctx, recall.CueOutcomeRequest{
		Snapshot: claimedCue,
		Outcome:  ipc.PresentationFailedPreEmit,
	}); err == nil {
		t.Fatalf("late RecordOutcome(FailedPreEmit) after offline restore MUST be rejected")
	}

	// 4b. Re-running recall.Worker.ProcessBatch must NOT re-publish the restored cue!
	restoredRT := makeRecallRuntimeSnapshot(t, dataDir, gen+1, manifest)
	restoredWorker, err := recall.NewWorker(recall.WorkerConfig{
		Store:   restored,
		DataDir: dataDir,
		Runtime: restoredRT,
		Clock:   func() int64 { return nowUS + 100 },
	})
	if err != nil {
		t.Fatalf("NewWorker post-restore: %v", err)
	}
	if err := restoredWorker.ProcessBatch(ctx, false); err != nil {
		t.Fatalf("ProcessBatch post-restore: %v", err)
	}
	if len(restoredWorker.RuntimeSnapshot().RecallCues) != 0 {
		t.Fatalf("restored PresentationUnknown need must not re-publish cues, got %d", len(restoredWorker.RuntimeSnapshot().RecallCues))
	}

	// 5. Verify SearchDue observes retrieval_unknown from payload_json (does NOT match
	//    retClaimedNeed even on retry with the original retReqID!).
	if err := restored.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, id := range []model.RecallNeedID{claimedNeed.RecallNeedID, emittedNeed.RecallNeedID} {
			row, err := tx.GetRecallNeed(id.String())
			if err != nil {
				return err
			}
			var n model.RecallNeed
			if err := json.Unmarshal([]byte(row.PayloadJSON), &n); err != nil {
				return err
			}
			n.ObligationState = model.RecallObligationResolved
			raw, _ := json.Marshal(n)
			row.ObligationState = string(model.RecallObligationResolved)
			row.PayloadJSON = string(raw)
			row.UpdatedSeq = 0
			if err := tx.UpsertRecallNeed(*row); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("retire sibling needs for SearchDue check: %v", err)
	}

	searchSvc := &search.Service{Store: restored}
	dueRes, err := searchSvc.SearchDue(ctx, search.DueRequest{
		RequestID: retReqID,
		Anchor: search.QueryAnchor{
			Strength:          search.BindingExactClaim,
			SessionID:         session,
			ExecutionLaneID:   &laneID,
			TaskID:            &taskID,
			WorkstreamID:      &wsID,
			EpisodeRevisionID: &epRev,
			RepositoryID:      &repoID,
			WorktreeID:        &wtID,
		},
	})
	if err != nil {
		t.Fatalf("SearchDue: %v", err)
	}
	if dueRes.Status != search.StatusNoRecallNeeded {
		t.Fatalf("SearchDue on restored retrieval_unknown need = %q, want %q", dueRes.Status, search.StatusNoRecallNeeded)
	}
}
