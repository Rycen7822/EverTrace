package recall_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/hostwire"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/recall"
	"evertrace/internal/search"
	"evertrace/internal/store"
)

type recallDeliveryValidator struct {
	onRevalidate func(ctx context.Context, need model.RecallNeed, out search.RecallValidationOutcome)
}

func (v *recallDeliveryValidator) RevalidateForDelivery(
	ctx context.Context,
	r *store.ReadTx,
	need model.RecallNeed,
	nowUS int64,
) (search.RecallValidationOutcome, error) {
	val, err := recall.RevalidateNeedForDelivery(ctx, r, need, recall.DefaultSourceReadabilityChecker{}, nowUS)
	if err != nil {
		return search.RecallValidationOutcome{}, err
	}
	var out search.RecallValidationOutcome
	switch val.Kind {
	case recall.ValidityValid:
		out = search.RecallValidationOutcome{Kind: search.RecallValid}
	case recall.ValidityTerminal:
		out = search.RecallValidationOutcome{Kind: search.RecallTerminal, TerminalState: val.TerminalState}
	default:
		out = search.RecallValidationOutcome{Kind: search.RecallUnavailable}
	}
	if v.onRevalidate != nil {
		v.onRevalidate(ctx, need, out)
	}
	return out, nil
}

type pauseReadAuthorizer struct {
	onAuthorizeCandidates func(ctx context.Context)
}

func (a *pauseReadAuthorizer) BlockedRepositories(
	_ context.Context,
	_ *store.ReadTx,
	_ []model.RepositoryID,
) (map[model.RepositoryID]struct{}, error) {
	return map[model.RepositoryID]struct{}{}, nil
}

func (a *pauseReadAuthorizer) AuthorizeCandidates(
	ctx context.Context,
	_ *store.ReadTx,
	_ *model.RepositoryID,
	candidates []search.SearchCandidate,
) ([]search.SearchCandidate, map[string]struct{}, error) {
	if a.onAuthorizeCandidates != nil {
		a.onAuthorizeCandidates(ctx)
	}
	return candidates, nil, nil
}

func (a *pauseReadAuthorizer) AuthorizeObject(_ context.Context, _ *store.ReadTx, _ *model.RepositoryID, _, _, _ string, _ *string) (bool, error) {
	return true, nil
}

type hookBlockedRepoChecker struct {
	onCheck func()
}

func (h *hookBlockedRepoChecker) BlockedRepositories(
	ctx context.Context,
	r *store.ReadTx,
	repoIDs []model.RepositoryID,
) (map[model.RepositoryID]struct{}, error) {
	if h.onCheck != nil {
		h.onCheck()
	}
	return recall.DefaultBlockedRepoChecker{}.BlockedRepositories(ctx, r, repoIDs)
}

type staticSearchClock struct {
	nowUS int64
}

func (c staticSearchClock) Now() time.Time { return time.UnixMicro(c.nowUS) }
func (c staticSearchClock) NowUS() int64   { return c.nowUS }

func seedSupplementalDoc(t *testing.T, st *store.Store, docID string, repoID model.RepositoryID) {
	t.Helper()
	repoStr := repoID.String()
	strPtr := func(s string) *string { return &s }
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID:                 "search:object:" + docID,
			RowVariant:            "object",
			CandidateID:           strPtr(docID),
			SourceRef:             strPtr(docID),
			SourceKind:            strPtr("object_projection"),
			ObjectKind:            strPtr("atom_revision"),
			Currentness:           strPtr("current"),
			Lifecycle:             strPtr("active"),
			InstructionAuthority:  "none",
			RepositoryID:          &repoStr,
			EventTimeUS:           1_000,
			RecordedAtUS:          1_000,
			SourceSequence:        1,
			TimeDomain:            "recorded",
			RetrievalCompleteness: "complete",
			Text:                  docID + " recall supplemental evidence",
		})
		return err
	}); err != nil {
		t.Fatalf("seedSupplementalDoc: %v", err)
	}
}

func supersedeEpisodeConcurrent(
	f *recallFixture,
	prevRev model.RevisionID,
	gen uint64,
	cp1 recall.CheckpointRecord,
	cp2 recall.CheckpointRecord,
) (model.RevisionID, error) {
	nextRev := model.NewRevisionID()
	cp2.EpisodeRevisionID = nextRev
	cpRefs := codec.NonNilSlice[string]{cp1.StableKey(), cp2.StableKey()}
	ep := model.WorkEpisode{
		EpisodeID:             f.epID,
		RevisionID:            nextRev,
		PredecessorRevisionID: &prevRev,
		RevisionGeneration:    gen,
		TaskID:                f.taskID,
		WorkstreamID:          f.wsID,
		RepositoryInstanceID:  &f.repoID,
		WorktreeInstanceID:    &f.wtID,
		PhaseContract:         cp2.PhaseContract,
		LifecycleStatus:       model.EpisodeOpen,
		BoundaryStatus:        model.BoundaryProvisional,
		SourceWatermark:       cp2.SourceWatermark,
		SemanticWatermark:     cp2.SourceWatermark,
		SessionIDs:            codec.NonNilSlice[string]{f.session},
		ExecutionLaneIDs:      codec.NonNilSlice[model.ExecutionLaneID]{f.laneID},
		CheckpointRefs:        cpRefs,
		CaptureSummary:        model.DefaultCaptureSummary(),
	}
	epJSON, err := json.Marshal(ep)
	if err != nil {
		return "", err
	}
	cpJSON, err := json.Marshal(cp2)
	if err != nil {
		return "", err
	}
	rStr := f.repoID.String()
	wStr := f.wtID.String()

	err = f.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID:        nextRev.String(),
			EpisodeID:         f.epID.String(),
			IsCurrent:         true,
			TaskID:            f.taskID.String(),
			WorkstreamID:      f.wsID.String(),
			RepositoryID:      &rStr,
			WorktreeID:        &wStr,
			LifecycleStatus:   "open",
			BoundaryStatus:    "provisional",
			SourceWatermark:   int64(cp2.SourceWatermark),
			SemanticWatermark: int64(cp2.SourceWatermark),
			OccurredAtUS:      f.nowUS,
			IngestedAtUS:      f.nowUS,
			PayloadJSON:       string(epJSON),
		}); err != nil {
			return err
		}
		return tx.UpsertWorkCheckpoint(store.WorkCheckpoint{
			CheckpointKey:     cp2.StableKey(),
			EpisodeRevisionID: nextRev.String(),
			PayloadJSON:       string(cpJSON),
		})
	})
	return nextRev, err
}

// assertRecallLedgerConsistent checks both BUG-036 (no terminal resurrection / no
// post-terminal mutations) and BUG-067 (recall-delivery-monotonic: once a presentation
// attempt records emitted/host_presented/presentation_unknown in recall_ledger_events,
// recall_needs.delivery_state and payload_json must never regress back to claimed_for_boundary
// or any earlier delivery state).
func assertRecallLedgerConsistent(t *testing.T, st *store.Store) {
	t.Helper()
	err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`
			SELECT recall_need_id, event_kind, retirement_reason, payload_json
			FROM recall_ledger_events
			ORDER BY event_seq ASC
		`)
		if err != nil {
			return err
		}
		defer stmt.Close()

		terminalByNeed := make(map[string]string)
		lastPresentationByNeed := make(map[string]recall.PresentationAttemptEvent)
		for stmt.Step() {
			needID := stmt.ColumnText(0)
			kind := stmt.ColumnText(1)
			var reason string
			if stmt.ColumnType(2) != 5 {
				reason = stmt.ColumnText(2)
			}
			payloadJSON := stmt.ColumnText(3)
			if prior, retired := terminalByNeed[needID]; retired {
				t.Fatalf("need %s had event (%s, %q) appended AFTER terminal retirement %q", needID, kind, reason, prior)
			}
			switch kind {
			case "need_recorded":
				if reason != "" {
					terminalByNeed[needID] = reason
				}
			case "presentation_attempt":
				var ev recall.PresentationAttemptEvent
				if err := json.Unmarshal([]byte(payloadJSON), &ev); err != nil {
					t.Fatalf("unmarshal presentation_attempt for %s: %v", needID, err)
				}
				lastPresentationByNeed[needID] = ev
			}
		}
		if err := stmt.Err(); err != nil {
			return err
		}

		for needID, wantTerminal := range terminalByNeed {
			row, err := rx.GetRecallNeed(needID)
			if err != nil {
				t.Fatalf("GetRecallNeed(%s): %v", needID, err)
			}
			if row.ObligationState != wantTerminal {
				t.Fatalf("need %s had terminal ledger state %q but recall_needs resurrected/diverged to %q", needID, wantTerminal, row.ObligationState)
			}
			var decoded model.RecallNeed
			if err := json.Unmarshal([]byte(row.PayloadJSON), &decoded); err != nil {
				t.Fatalf("unmarshal need %s: %v", needID, err)
			}
			if string(decoded.ObligationState) != wantTerminal {
				t.Fatalf("need %s payload_json obligation_state = %q, want %q", needID, decoded.ObligationState, wantTerminal)
			}
			if err := decoded.Validate(); err != nil {
				t.Fatalf("need %s failed Validate(): %v", needID, err)
			}
		}

		for needID, lastEv := range lastPresentationByNeed {
			row, err := rx.GetRecallNeed(needID)
			if err != nil {
				t.Fatalf("GetRecallNeed(%s): %v", needID, err)
			}
			var decoded model.RecallNeed
			if err := json.Unmarshal([]byte(row.PayloadJSON), &decoded); err != nil {
				t.Fatalf("unmarshal need %s: %v", needID, err)
			}
			wantState := string(lastEv.State)
			if row.DeliveryState != wantState || string(decoded.DeliveryState) != wantState {
				t.Fatalf("recall-delivery-monotonic violated for %s: ledger last=%q (%s) but row=%q payload=%q",
					needID, wantState, lastEv.PresentationAttemptID, row.DeliveryState, decoded.DeliveryState)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("assertRecallLedgerConsistent: %v", err)
	}
}

func TestProcessBatchSearchDueEpisodeSupersessionNoResurrection(t *testing.T) {
	t.Run("deterministic_phase2_overlap_matches_bug036_repro", func(t *testing.T) {
		f := newRecallFixture(t)
		ctx := context.Background()
		epRev1 := f.epRev
		cp1 := f.makeCheckpoint(1, model.VerifierPassed, model.CheckpointCompact, []string{"keep bug036 fixed"})
		f.seedExecutionContext(cp1)
		seedSupplementalDoc(t, f.st, epRev1.String(), f.repoID)

		rt := makeRuntimeSnapshot(t, f.dataDir, 31, f.manifest, hostwire.RecallCueGateActive)
		w, err := recall.NewWorker(recall.WorkerConfig{
			Store:   f.st,
			DataDir: f.dataDir,
			Runtime: rt,
			Clock:   func() int64 { return f.nowUS },
		})
		if err != nil {
			t.Fatalf("NewWorker: %v", err)
		}

		// Step 1: ProcessBatch detects active need1 on epRev1 and publishes cue.
		if err := w.ProcessBatch(ctx, true); err != nil {
			t.Fatalf("ProcessBatch step1: %v", err)
		}
		var need1 model.RecallNeed
		if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			ctxs, err := recall.LoadCurrentContexts(rx, 8)
			if err != nil || len(ctxs) != 1 || len(ctxs[0].Needs) != 1 {
				t.Fatalf("expected 1 active need on epRev1, err=%v ctxs=%+v", err, ctxs)
			}
			need1 = ctxs[0].Needs[0]
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		// Step 2: Authorize cue for need1 -> ClaimedForBoundary.
		publishedSnap, err := hostwire.LoadRuntimeSnapshot(hostwire.SnapshotPath(f.dataDir))
		if err != nil || len(publishedSnap.RecallCues) != 1 {
			t.Fatalf("expected 1 published cue, err=%v cues=%d", err, len(publishedSnap.RecallCues))
		}
		cue1, err := recall.FromHostwireCue(publishedSnap.RecallCues[0])
		if err != nil {
			t.Fatalf("FromHostwireCue: %v", err)
		}
		cueSvc := recall.NewCueService(recall.CueServiceConfig{
			Store:             f.st,
			Gate:              hostwire.RecallCueGateActive,
			AdapterManifestID: f.manifest,
			RuntimeGeneration: 31,
			DataDir:           f.dataDir,
			Clock:             func() int64 { return f.nowUS },
		})
		if _, err := cueSvc.Authorize(ctx, recall.CueAuthorizeRequest{Snapshot: cue1}); err != nil {
			t.Fatalf("Authorize: %v", err)
		}

		// Step 3: Start SearchDue on epRev1 and pause right after Phase 1 (Claimed),
		// before Phase 2 (Returned); supersede episode + run ProcessBatch; then resume SearchDue.
		enteredSupp := make(chan struct{})
		releaseSupp := make(chan struct{})
		var suppOnce sync.Once

		searchSvc := &search.Service{
			Store:           f.st,
			Clock:           staticSearchClock{nowUS: f.nowUS},
			RecallValidator: &recallDeliveryValidator{},
			Authorizer: &pauseReadAuthorizer{
				onAuthorizeCandidates: func(_ context.Context) {
					suppOnce.Do(func() {
						close(enteredSupp)
						<-releaseSupp
					})
				},
			},
		}

		dueReqID := model.NewRequestID().String()
		dueResCh := make(chan *search.SearchResult, 1)
		dueErrCh := make(chan error, 1)
		go func() {
			res, err := searchSvc.SearchDue(ctx, search.DueRequest{
				RequestID: dueReqID,
				Workspace: "@active",
				Anchor: search.QueryAnchor{
					Strength:          search.BindingExactClaim,
					SessionID:         f.session,
					ExecutionLaneID:   &f.laneID,
					TaskID:            &f.taskID,
					WorkstreamID:      &f.wsID,
					EpisodeRevisionID: &epRev1,
					RepositoryID:      &f.repoID,
				},
			})
			dueResCh <- res
			dueErrCh <- err
		}()

		<-enteredSupp

		// Supersede epRev1 -> epRev2 (compact trigger) and run ProcessBatch!
		cp2 := f.makeCheckpoint(2, model.VerifierPassed, model.CheckpointCompact, []string{"carry into epRev2"})
		epRev2, err := supersedeEpisodeConcurrent(f, epRev1, 2, cp1, cp2)
		if err != nil {
			t.Fatalf("supersedeEpisodeConcurrent: %v", err)
		}
		if err := w.ProcessBatch(ctx, false); err != nil {
			t.Fatalf("ProcessBatch step3 failed (must not hit state advance limit): %v", err)
		}

		// Release SearchDue Phase 2; it MUST abort and NEVER resurrect need1!
		close(releaseSupp)

		dueRes := <-dueResCh
		if err := <-dueErrCh; err != nil {
			t.Fatalf("SearchDue error: %v", err)
		}
		if dueRes.Status != search.StatusNoRecallNeeded {
			t.Fatalf("SearchDue status = %q, want %q after concurrent supersession", dueRes.Status, search.StatusNoRecallNeeded)
		}

		// Verify need1 stayed superseded and preserved both CueService and Phase 1 retrieval state!
		if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			row1, err := rx.GetRecallNeed(need1.RecallNeedID.String())
			if err != nil {
				return err
			}
			if row1.ObligationState != string(model.RecallObligationSuperseded) {
				t.Fatalf("need1 obligation_state = %q, want superseded", row1.ObligationState)
			}
			if row1.DeliveryState != string(model.RecallDeliveryClaimedForBoundary) ||
				row1.ActivePresentationAttemptID == nil || *row1.ActivePresentationAttemptID != cue1.PresentationAttemptID.String() {
				t.Fatalf("need1 delivery state clobbered: delivery=%q att=%v", row1.DeliveryState, row1.ActivePresentationAttemptID)
			}
			if row1.AgentResponse != string(model.RecallResponseRetrievalClaimed) ||
				row1.ActiveRetrievalRequestID == nil || *row1.ActiveRetrievalRequestID != dueReqID {
				t.Fatalf("need1 retrieval state clobbered: response=%q req=%v", row1.AgentResponse, row1.ActiveRetrievalRequestID)
			}

			ctxs, err := recall.LoadCurrentContexts(rx, 8)
			if err != nil || len(ctxs) != 1 || ctxs[0].Episode.RevisionID != epRev2 || len(ctxs[0].Needs) != 1 {
				t.Fatalf("expected 1 active need on epRev2, err=%v ctxs=%+v", err, ctxs)
			}
			if ctxs[0].Needs[0].RecallNeedID == need1.RecallNeedID {
				t.Fatalf("need1 resurrected into epRev2 active needs")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		assertRecallLedgerConsistent(t, f.st)
	})

	t.Run("concurrent_3way_race_stress_supersede_process_batch_search_due", func(t *testing.T) {
		ctx := context.Background()
		for iter := 0; iter < 20; iter++ {
			f := newRecallFixture(t)
			epRev1 := f.epRev
			cp1 := f.makeCheckpoint(1, model.VerifierPassed, model.CheckpointCompact, []string{"stress bug036"})
			f.seedExecutionContext(cp1)
			seedSupplementalDoc(t, f.st, epRev1.String(), f.repoID)

			rt := makeRuntimeSnapshot(t, f.dataDir, uint64(40+iter), f.manifest, hostwire.RecallCueGateActive)
			w, err := recall.NewWorker(recall.WorkerConfig{
				Store:   f.st,
				DataDir: f.dataDir,
				Runtime: rt,
				Clock:   func() int64 { return f.nowUS },
			})
			if err != nil {
				t.Fatalf("iter %d NewWorker: %v", iter, err)
			}
			if err := w.ProcessBatch(ctx, true); err != nil {
				t.Fatalf("iter %d ProcessBatch init: %v", iter, err)
			}
			var need1 model.RecallNeed
			if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
				ctxs, err := recall.LoadCurrentContexts(rx, 8)
				if err != nil || len(ctxs) != 1 || len(ctxs[0].Needs) != 1 {
					t.Fatalf("iter %d expected 1 active need, err=%v ctxs=%+v", iter, err, ctxs)
				}
				need1 = ctxs[0].Needs[0]
				return nil
			}); err != nil {
				t.Fatal(err)
			}

			publishedSnap, err := hostwire.LoadRuntimeSnapshot(hostwire.SnapshotPath(f.dataDir))
			if err != nil || len(publishedSnap.RecallCues) != 1 {
				t.Fatalf("iter %d expected 1 published cue", iter)
			}
			cue1, err := recall.FromHostwireCue(publishedSnap.RecallCues[0])
			if err != nil {
				t.Fatal(err)
			}
			cueSvc := recall.NewCueService(recall.CueServiceConfig{
				Store:             f.st,
				Gate:              hostwire.RecallCueGateActive,
				AdapterManifestID: f.manifest,
				RuntimeGeneration: uint64(40 + iter),
				DataDir:           f.dataDir,
				Clock:             func() int64 { return f.nowUS },
			})
			if _, err := cueSvc.Authorize(ctx, recall.CueAuthorizeRequest{Snapshot: cue1}); err != nil {
				t.Fatalf("iter %d Authorize: %v", iter, err)
			}

			searchSvc := &search.Service{
				Store:           f.st,
				Clock:           staticSearchClock{nowUS: f.nowUS},
				RecallValidator: &recallDeliveryValidator{},
			}

			cp2 := f.makeCheckpoint(2, model.VerifierPassed, model.CheckpointCompact, []string{"stress ep2"})
			start := make(chan struct{})
			var (
				wg       sync.WaitGroup
				supErr   error
				batchErr error
				dueErr   error
			)
			wg.Add(3)
			go func() {
				defer wg.Done()
				<-start
				_, supErr = supersedeEpisodeConcurrent(f, epRev1, 2, cp1, cp2)
			}()
			go func() {
				defer wg.Done()
				<-start
				batchErr = w.ProcessBatch(ctx, false)
			}()
			go func() {
				defer wg.Done()
				<-start
				_, dueErr = searchSvc.SearchDue(ctx, search.DueRequest{
					RequestID: model.NewRequestID().String(),
					Workspace: "@active",
					Anchor: search.QueryAnchor{
						Strength:          search.BindingExactClaim,
						SessionID:         f.session,
						ExecutionLaneID:   &f.laneID,
						TaskID:            &f.taskID,
						WorkstreamID:      &f.wsID,
						EpisodeRevisionID: &epRev1,
						RepositoryID:      &f.repoID,
					},
				})
			}()
			close(start)
			wg.Wait()

			if supErr != nil {
				t.Fatalf("iter %d supersede error: %v", iter, supErr)
			}
			if batchErr != nil {
				t.Fatalf("iter %d concurrent ProcessBatch error: %v", iter, batchErr)
			}
			if dueErr != nil {
				t.Fatalf("iter %d concurrent SearchDue error: %v", iter, dueErr)
			}

			// Quiescent ProcessBatch converges cleanly in <= 2 advances.
			if err := w.ProcessBatch(ctx, false); err != nil {
				t.Fatalf("iter %d post-race ProcessBatch error: %v", iter, err)
			}
			if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
				row1, err := rx.GetRecallNeed(need1.RecallNeedID.String())
				if err != nil {
					return err
				}
				if row1.ObligationState != string(model.RecallObligationSuperseded) {
					t.Fatalf("iter %d need1 obligation_state = %q, want superseded", iter, row1.ObligationState)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			assertRecallLedgerConsistent(t, f.st)
		}
	})
}

func TestProcessBatchCommitActionsPreservesConcurrentSearchDueAndCueService(t *testing.T) {
	t.Run("retire_preserves_concurrent_cue_outcome_and_search_due", func(t *testing.T) {
		f := newRecallFixture(t)
		ctx := context.Background()
		epRev1 := f.epRev
		cp1 := f.makeCheckpoint(1, model.VerifierPassed, model.CheckpointCompact, []string{"preserve live fields on retire"})
		f.seedExecutionContext(cp1)

		paused := make(chan struct{})
		release := make(chan struct{})
		var armPause atomic.Bool
		var pauseOnce sync.Once

		rt := makeRuntimeSnapshot(t, f.dataDir, 71, f.manifest, hostwire.RecallCueGateActive)
		w, err := recall.NewWorker(recall.WorkerConfig{
			Store:   f.st,
			DataDir: f.dataDir,
			Runtime: rt,
			Clock:   func() int64 { return f.nowUS },
			BlockedRepos: &hookBlockedRepoChecker{
				onCheck: func() {
					if armPause.Load() {
						pauseOnce.Do(func() {
							close(paused)
							<-release
						})
					}
				},
			},
		})
		if err != nil {
			t.Fatalf("NewWorker: %v", err)
		}
		if err := w.ProcessBatch(ctx, true); err != nil {
			t.Fatalf("ProcessBatch init: %v", err)
		}

		var need1 model.RecallNeed
		if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			ctxs, err := recall.LoadCurrentContexts(rx, 8)
			if err != nil || len(ctxs) != 1 || len(ctxs[0].Needs) != 1 {
				t.Fatalf("expected 1 active need, err=%v ctxs=%+v", err, ctxs)
			}
			need1 = ctxs[0].Needs[0]
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		snap, err := hostwire.LoadRuntimeSnapshot(hostwire.SnapshotPath(f.dataDir))
		if err != nil || len(snap.RecallCues) != 1 {
			t.Fatalf("expected 1 published cue")
		}
		cue1, err := recall.FromHostwireCue(snap.RecallCues[0])
		if err != nil {
			t.Fatal(err)
		}
		cueSvc := recall.NewCueService(recall.CueServiceConfig{
			Store:             f.st,
			Gate:              hostwire.RecallCueGateActive,
			AdapterManifestID: f.manifest,
			RuntimeGeneration: 71,
			DataDir:           f.dataDir,
			Clock:             func() int64 { return f.nowUS },
		})
		if _, err := cueSvc.Authorize(ctx, recall.CueAuthorizeRequest{Snapshot: cue1}); err != nil {
			t.Fatalf("Authorize: %v", err)
		}

		// Supersede epRev1 -> epRev2 (manual checkpoint so ProcessBatch retires need1).
		cp2 := f.makeCheckpoint(2, model.VerifierPassed, model.CheckpointManual, []string{"done"})
		if _, err := supersedeEpisodeConcurrent(f, epRev1, 2, cp1, cp2); err != nil {
			t.Fatalf("supersede: %v", err)
		}

		// Pause ProcessBatch right AFTER LoadCurrentContexts loaded stale need1
		// (ClaimedForBoundary, NotRetrieved), BEFORE commitActions retires it.
		armPause.Store(true)
		batchErrCh := make(chan error, 1)
		go func() {
			batchErrCh <- w.ProcessBatch(ctx, false)
		}()

		<-paused
		// Concurrently finish RecordOutcome(Emitted) and SearchDue (without RecallValidator) on need1!
		if _, err := cueSvc.RecordOutcome(ctx, recall.CueOutcomeRequest{
			Snapshot: cue1,
			Outcome:  ipc.PresentationEmitted,
		}); err != nil {
			t.Fatalf("RecordOutcome(Emitted): %v", err)
		}
		dueReqID := model.NewRequestID().String()
		searchSvc := &search.Service{
			Store: f.st,
			Clock: staticSearchClock{nowUS: f.nowUS},
		}
		dueRes, err := searchSvc.SearchDue(ctx, search.DueRequest{
			RequestID: dueReqID,
			Workspace: "@active",
			Anchor: search.QueryAnchor{
				Strength:          search.BindingExactClaim,
				SessionID:         f.session,
				ExecutionLaneID:   &f.laneID,
				TaskID:            &f.taskID,
				WorkstreamID:      &f.wsID,
				EpisodeRevisionID: &epRev1,
				RepositoryID:      &f.repoID,
			},
		})
		if err != nil || (dueRes.Status != search.StatusOk && dueRes.Status != search.StatusPartial) {
			t.Fatalf("SearchDue during pause: status=%+v err=%v", dueRes, err)
		}
		close(release)

		if err := <-batchErrCh; err != nil {
			t.Fatalf("ProcessBatch retire: %v", err)
		}

		if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			row, err := rx.GetRecallNeed(need1.RecallNeedID.String())
			if err != nil {
				return err
			}
			var retired model.RecallNeed
			if err := json.Unmarshal([]byte(row.PayloadJSON), &retired); err != nil {
				return err
			}
			if row.ObligationState != string(model.RecallObligationSuperseded) || retired.ObligationState != model.RecallObligationSuperseded {
				t.Fatalf("retired obligation_state = (%q, %q), want superseded", row.ObligationState, retired.ObligationState)
			}
			if row.DeliveryState != string(model.RecallDeliveryPresentationUnknown) || retired.DeliveryState != model.RecallDeliveryPresentationUnknown {
				t.Fatalf("ProcessBatch clobbered CueService delivery_state: row=%q live=%q", row.DeliveryState, retired.DeliveryState)
			}
			if row.ActivePresentationAttemptID == nil || *row.ActivePresentationAttemptID != cue1.PresentationAttemptID.String() {
				t.Fatalf("ProcessBatch clobbered ActivePresentationAttemptID: %v", row.ActivePresentationAttemptID)
			}
			if row.AgentResponse != string(model.RecallResponseRetrievalReturned) || retired.AgentResponse != model.RecallResponseRetrievalReturned ||
				row.ActiveRetrievalRequestID == nil || *row.ActiveRetrievalRequestID != dueReqID {
				t.Fatalf("ProcessBatch clobbered SearchDue agent_response: row=(%q,%v) live=(%q,%v)",
					row.AgentResponse, row.ActiveRetrievalRequestID, retired.AgentResponse, retired.ActiveRetrievalRequestID)
			}
			return retired.Validate()
		}); err != nil {
			t.Fatal(err)
		}
		assertRecallLedgerConsistent(t, f.st)
	})

	t.Run("contract_update_skips_when_cue_authorized_concurrently", func(t *testing.T) {
		f := newRecallFixture(t)
		ctx := context.Background()
		cp1 := f.makeCheckpoint(1, model.VerifierPassed, model.CheckpointCompact, []string{"preserve authorized cue"})
		f.seedExecutionContext(cp1)

		paused := make(chan struct{})
		release := make(chan struct{})
		var armPause atomic.Bool
		var pauseOnce sync.Once

		rt := makeRuntimeSnapshot(t, f.dataDir, 72, f.manifest, hostwire.RecallCueGateActive)
		w, err := recall.NewWorker(recall.WorkerConfig{
			Store:   f.st,
			DataDir: f.dataDir,
			Runtime: rt,
			Clock:   func() int64 { return f.nowUS },
			BlockedRepos: &hookBlockedRepoChecker{
				onCheck: func() {
					if armPause.Load() {
						pauseOnce.Do(func() {
							close(paused)
							<-release
						})
					}
				},
			},
		})
		if err != nil {
			t.Fatalf("NewWorker: %v", err)
		}
		if err := w.ProcessBatch(ctx, true); err != nil {
			t.Fatalf("ProcessBatch init: %v", err)
		}

		snap, err := hostwire.LoadRuntimeSnapshot(hostwire.SnapshotPath(f.dataDir))
		if err != nil || len(snap.RecallCues) != 1 {
			t.Fatalf("expected 1 published cue")
		}
		cue1, err := recall.FromHostwireCue(snap.RecallCues[0])
		if err != nil {
			t.Fatal(err)
		}
		cueSvc := recall.NewCueService(recall.CueServiceConfig{
			Store:             f.st,
			Gate:              hostwire.RecallCueGateActive,
			AdapterManifestID: f.manifest,
			RuntimeGeneration: 72,
			DataDir:           f.dataDir,
			Clock:             func() int64 { return f.nowUS },
		})

		// Add a matching ProspectiveObligation trigger so DetectCurrentContext produces a revision update for need1.
		srcAtomRev := model.NewRevisionID()
		contract := makeContract(
			srcAtomRev,
			model.ConstraintEq(model.FieldPhaseKind, model.TextValue(string(model.PhaseVerify))),
			model.ConstraintEq(model.FieldPhase, model.TextValue("never")),
			model.ConstraintEq(model.FieldPhase, model.TextValue("done")),
			nil,
		)
		cJSON, _ := json.Marshal(contract)
		taskStr := f.taskID.String()
		if err := f.st.WithWriteTx(ctx, func(tx *store.Tx) error {
			return tx.UpsertRecallTrigger(store.RecallTrigger{
				ContractID:       hex.EncodeToString(contract.FutureCueContractID[:]),
				SourceRevisionID: srcAtomRev.String(),
				TaskID:           &taskStr,
				SourceWatermark:  1,
				PayloadJSON:      string(cJSON),
			})
		}); err != nil {
			t.Fatalf("UpsertRecallTrigger: %v", err)
		}

		// Pause ProcessBatch after LoadCurrentContexts saw need1 unclaimed; authorize cue1 concurrently.
		armPause.Store(true)
		batchErrCh := make(chan error, 1)
		go func() {
			batchErrCh <- w.ProcessBatch(ctx, false)
		}()

		<-paused
		if _, err := cueSvc.Authorize(ctx, recall.CueAuthorizeRequest{Snapshot: cue1}); err != nil {
			t.Fatalf("Authorize during ProcessBatch pause: %v", err)
		}
		close(release)

		if err := <-batchErrCh; err != nil {
			t.Fatalf("ProcessBatch after concurrent Authorize: %v", err)
		}

		// CueService.RecordOutcome MUST still succeed because commitActions skipped clobbering
		// the authorized cue's DeliveryState, ActivePresentationAttemptID, and RecallNeedHash!
		if _, err := cueSvc.RecordOutcome(ctx, recall.CueOutcomeRequest{
			Snapshot: cue1,
			Outcome:  ipc.PresentationEmitted,
		}); err != nil {
			t.Fatalf("RecordOutcome failed because ProcessBatch clobbered authorized cue: %v", err)
		}
		assertRecallLedgerConsistent(t, f.st)
	})

	t.Run("orphan_abandon_skips_when_record_outcome_already_resolved", func(t *testing.T) {
		f := newRecallFixture(t)
		ctx := context.Background()
		cp1 := f.makeCheckpoint(1, model.VerifierPassed, model.CheckpointCompact, []string{"preserve failed_pre_emit"})
		f.seedExecutionContext(cp1)

		paused := make(chan struct{})
		release := make(chan struct{})
		var armPause atomic.Bool
		var pauseOnce sync.Once

		rt := makeRuntimeSnapshot(t, f.dataDir, 73, f.manifest, hostwire.RecallCueGateActive)
		w, err := recall.NewWorker(recall.WorkerConfig{
			Store:   f.st,
			DataDir: f.dataDir,
			Runtime: rt,
			Clock:   func() int64 { return f.nowUS },
			BlockedRepos: &hookBlockedRepoChecker{
				onCheck: func() {
					if armPause.Load() {
						pauseOnce.Do(func() {
							close(paused)
							<-release
						})
					}
				},
			},
		})
		if err != nil {
			t.Fatalf("NewWorker: %v", err)
		}
		if err := w.ProcessBatch(ctx, true); err != nil {
			t.Fatalf("ProcessBatch init: %v", err)
		}

		var need1 model.RecallNeed
		if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			ctxs, err := recall.LoadCurrentContexts(rx, 8)
			if err != nil || len(ctxs) != 1 || len(ctxs[0].Needs) != 1 {
				t.Fatalf("expected 1 active need, err=%v ctxs=%+v", err, ctxs)
			}
			need1 = ctxs[0].Needs[0]
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		snap, err := hostwire.LoadRuntimeSnapshot(hostwire.SnapshotPath(f.dataDir))
		if err != nil || len(snap.RecallCues) != 1 {
			t.Fatalf("expected 1 published cue")
		}
		cue1, err := recall.FromHostwireCue(snap.RecallCues[0])
		if err != nil {
			t.Fatal(err)
		}
		cueSvc := recall.NewCueService(recall.CueServiceConfig{
			Store:             f.st,
			Gate:              hostwire.RecallCueGateActive,
			AdapterManifestID: f.manifest,
			RuntimeGeneration: 73,
			DataDir:           f.dataDir,
			Clock:             func() int64 { return f.nowUS },
		})
		if _, err := cueSvc.Authorize(ctx, recall.CueAuthorizeRequest{Snapshot: cue1}); err != nil {
			t.Fatalf("Authorize: %v", err)
		}

		// Pause ProcessBatch(abandonClaims=true) after it saw ClaimedForBoundary,
		// then resolve the attempt via RecordOutcome(FailedPreEmit).
		armPause.Store(true)
		batchErrCh := make(chan error, 1)
		go func() {
			batchErrCh <- w.ProcessBatch(ctx, true)
		}()

		<-paused
		if _, err := cueSvc.RecordOutcome(ctx, recall.CueOutcomeRequest{
			Snapshot: cue1,
			Outcome:  ipc.PresentationFailedPreEmit,
		}); err != nil {
			t.Fatalf("RecordOutcome(FailedPreEmit): %v", err)
		}
		close(release)

		if err := <-batchErrCh; err != nil {
			t.Fatalf("ProcessBatch(abandonClaims=true): %v", err)
		}

		if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			row, err := rx.GetRecallNeed(need1.RecallNeedID.String())
			if err != nil {
				return err
			}
			if row.DeliveryState != string(model.RecallDeliveryFailedPreEmit) || row.ActivePresentationAttemptID != nil {
				t.Fatalf("abandonOrphanPresentationAttemptTx clobbered FailedPreEmit: delivery=%q att=%v",
					row.DeliveryState, row.ActivePresentationAttemptID)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("ttl_refresh_preserves_search_due_and_never_resurrects_terminal", func(t *testing.T) {
		f := newRecallFixture(t)
		ctx := context.Background()
		epRev1 := f.epRev
		cp1 := f.makeCheckpoint(1, model.VerifierPassed, model.CheckpointCompact, []string{"ttl refresh toctou"})
		f.seedExecutionContext(cp1)

		var curNow atomic.Int64
		curNow.Store(f.nowUS)

		paused := make(chan struct{})
		release := make(chan struct{})
		var armPause atomic.Bool
		var pauseOnce sync.Once

		rt := makeRuntimeSnapshot(t, f.dataDir, 74, f.manifest, hostwire.RecallCueGateActive)
		w, err := recall.NewWorker(recall.WorkerConfig{
			Store:   f.st,
			DataDir: f.dataDir,
			Runtime: rt,
			Clock:   func() int64 { return curNow.Load() },
			BlockedRepos: &hookBlockedRepoChecker{
				onCheck: func() {
					if armPause.Load() {
						pauseOnce.Do(func() {
							close(paused)
							<-release
						})
					}
				},
			},
		})
		if err != nil {
			t.Fatalf("NewWorker: %v", err)
		}
		if err := w.ProcessBatch(ctx, true); err != nil {
			t.Fatalf("ProcessBatch init: %v", err)
		}

		var need1 model.RecallNeed
		if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			ctxs, err := recall.LoadCurrentContexts(rx, 8)
			if err != nil || len(ctxs) != 1 || len(ctxs[0].Needs) != 1 {
				t.Fatalf("expected 1 active need, err=%v ctxs=%+v", err, ctxs)
			}
			need1 = ctxs[0].Needs[0]
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		// Advance clock past presentation TTL so ProcessBatch queues a TTL refresh action.
		curNow.Store(f.nowUS + recall.NeedPresentationTTLUS + 1)
		armPause.Store(true)
		batchErrCh := make(chan error, 1)
		go func() {
			batchErrCh <- w.ProcessBatch(ctx, false)
		}()

		<-paused
		// While ProcessBatch holds stale not_retrieved snapshot, run SearchDue to completion.
		dueReqID := model.NewRequestID().String()
		searchSvc := &search.Service{
			Store:           f.st,
			Clock:           staticSearchClock{nowUS: curNow.Load()},
			RecallValidator: &recallDeliveryValidator{},
		}
		dueRes, err := searchSvc.SearchDue(ctx, search.DueRequest{
			RequestID: dueReqID,
			Workspace: "@active",
			Anchor: search.QueryAnchor{
				Strength:          search.BindingExactClaim,
				SessionID:         f.session,
				ExecutionLaneID:   &f.laneID,
				TaskID:            &f.taskID,
				WorkstreamID:      &f.wsID,
				EpisodeRevisionID: &epRev1,
				RepositoryID:      &f.repoID,
			},
		})
		if err != nil || (dueRes.Status != search.StatusOk && dueRes.Status != search.StatusPartial) {
			t.Fatalf("SearchDue during TTL refresh pause: res=%+v err=%v", dueRes, err)
		}
		close(release)

		if err := <-batchErrCh; err != nil {
			t.Fatalf("ProcessBatch TTL refresh: %v", err)
		}

		var refreshedRev model.RevisionID
		if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			row, err := rx.GetRecallNeed(need1.RecallNeedID.String())
			if err != nil {
				return err
			}
			var live model.RecallNeed
			if err := json.Unmarshal([]byte(row.PayloadJSON), &live); err != nil {
				return err
			}
			if live.PresentationExpiresAtUS <= curNow.Load() {
				t.Fatalf("expected TTL to be refreshed beyond %d, got %d", curNow.Load(), live.PresentationExpiresAtUS)
			}
			if row.AgentResponse != string(model.RecallResponseRetrievalReturned) || live.AgentResponse != model.RecallResponseRetrievalReturned ||
				row.ActiveRetrievalRequestID == nil || *row.ActiveRetrievalRequestID != dueReqID {
				t.Fatalf("TTL refresh clobbered SearchDue state: row=(%q,%v) live=(%q,%v)",
					row.AgentResponse, row.ActiveRetrievalRequestID, live.AgentResponse, live.ActiveRetrievalRequestID)
			}
			refreshedRev = live.RevisionID
			return live.Validate()
		}); err != nil {
			t.Fatal(err)
		}
		if refreshedRev == need1.RevisionID {
			t.Fatalf("expected TTL refresh to advance RevisionID beyond %s", need1.RevisionID)
		}

		// Second TTL expiry: pause ProcessBatch again, then concurrently retire need1 to superseded
		// BEFORE commitActions runs; TTL refresh MUST NOT resurrect the terminal need!
		paused2 := make(chan struct{})
		release2 := make(chan struct{})
		var armPause2 atomic.Bool
		var pauseOnce2 sync.Once
		w2, err := recall.NewWorker(recall.WorkerConfig{
			Store:   f.st,
			DataDir: f.dataDir,
			Runtime: rt,
			Clock:   func() int64 { return curNow.Load() },
			BlockedRepos: &hookBlockedRepoChecker{
				onCheck: func() {
					if armPause2.Load() {
						pauseOnce2.Do(func() {
							close(paused2)
							<-release2
						})
					}
				},
			},
		})
		if err != nil {
			t.Fatalf("NewWorker2: %v", err)
		}
		curNow.Store(curNow.Load() + recall.NeedPresentationTTLUS + 1)
		armPause2.Store(true)
		batchErrCh2 := make(chan error, 1)
		go func() {
			batchErrCh2 <- w2.ProcessBatch(ctx, false)
		}()

		<-paused2
		// Retire need1 via episode supersession + separate worker commit before w2 commits TTL refresh.
		cp2 := f.makeCheckpoint(2, model.VerifierPassed, model.CheckpointManual, []string{"done"})
		if _, err := supersedeEpisodeConcurrent(f, epRev1, 2, cp1, cp2); err != nil {
			t.Fatalf("supersede epRev2: %v", err)
		}
		w3, err := recall.NewWorker(recall.WorkerConfig{
			Store:   f.st,
			DataDir: f.dataDir,
			Runtime: rt,
			Clock:   func() int64 { return curNow.Load() },
		})
		if err != nil {
			t.Fatalf("NewWorker3: %v", err)
		}
		if err := w3.ProcessBatch(ctx, false); err != nil {
			t.Fatalf("w3.ProcessBatch retire: %v", err)
		}
		close(release2)

		if err := <-batchErrCh2; err != nil {
			t.Fatalf("w2.ProcessBatch after concurrent retirement: %v", err)
		}
		if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			row, err := rx.GetRecallNeed(need1.RecallNeedID.String())
			if err != nil {
				return err
			}
			if row.ObligationState != string(model.RecallObligationSuperseded) {
				t.Fatalf("TTL refresh resurrected superseded need to %q", row.ObligationState)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		assertRecallLedgerConsistent(t, f.st)
	})
}

func TestSearchDueConcurrentWithCueServiceAuthorizeAndRecordOutcome(t *testing.T) {
	t.Run("deterministic_interleaving", func(t *testing.T) {
		f := newRecallFixture(t)
		ctx := context.Background()
		epRev1 := f.epRev
		cp1 := f.makeCheckpoint(1, model.VerifierPassed, model.CheckpointCompact, []string{"preserve cue + due"})
		f.seedExecutionContext(cp1)
		seedSupplementalDoc(t, f.st, epRev1.String(), f.repoID)

		rt := makeRuntimeSnapshot(t, f.dataDir, 81, f.manifest, hostwire.RecallCueGateActive)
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
			t.Fatalf("ProcessBatch: %v", err)
		}

		var need1 model.RecallNeed
		if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			ctxs, err := recall.LoadCurrentContexts(rx, 8)
			if err != nil || len(ctxs) != 1 || len(ctxs[0].Needs) != 1 {
				t.Fatalf("expected 1 active need, err=%v ctxs=%+v", err, ctxs)
			}
			need1 = ctxs[0].Needs[0]
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		snap, err := hostwire.LoadRuntimeSnapshot(hostwire.SnapshotPath(f.dataDir))
		if err != nil || len(snap.RecallCues) != 1 {
			t.Fatalf("expected 1 published cue")
		}
		cue1, err := recall.FromHostwireCue(snap.RecallCues[0])
		if err != nil {
			t.Fatal(err)
		}
		cueSvc := recall.NewCueService(recall.CueServiceConfig{
			Store:             f.st,
			Gate:              hostwire.RecallCueGateActive,
			AdapterManifestID: f.manifest,
			RuntimeGeneration: 81,
			DataDir:           f.dataDir,
			Clock:             func() int64 { return f.nowUS },
		})

		enteredRead := make(chan struct{})
		releaseRead := make(chan struct{})
		enteredSupp := make(chan struct{})
		releaseSupp := make(chan struct{})
		var valCalls atomic.Int32
		var suppOnce sync.Once

		searchSvc := &search.Service{
			Store: f.st,
			Clock: staticSearchClock{nowUS: f.nowUS},
			RecallValidator: &recallDeliveryValidator{
				onRevalidate: func(_ context.Context, _ model.RecallNeed, _ search.RecallValidationOutcome) {
					if valCalls.Add(1) == 1 {
						close(enteredRead)
						<-releaseRead
					}
				},
			},
			Authorizer: &pauseReadAuthorizer{
				onAuthorizeCandidates: func(_ context.Context) {
					suppOnce.Do(func() {
						close(enteredSupp)
						<-releaseSupp
					})
				},
			},
		}

		dueReqID := model.NewRequestID().String()
		dueResCh := make(chan *search.SearchResult, 1)
		dueErrCh := make(chan error, 1)
		go func() {
			res, err := searchSvc.SearchDue(ctx, search.DueRequest{
				RequestID: dueReqID,
				Workspace: "@active",
				Anchor: search.QueryAnchor{
					Strength:          search.BindingExactClaim,
					SessionID:         f.session,
					ExecutionLaneID:   &f.laneID,
					TaskID:            &f.taskID,
					WorkstreamID:      &f.wsID,
					EpisodeRevisionID: &epRev1,
					RepositoryID:      &f.repoID,
				},
			})
			dueResCh <- res
			dueErrCh <- err
		}()

		// Authorize cue1 BEFORE SearchDue Phase 1 writes retrieval_claimed.
		<-enteredRead
		if _, err := cueSvc.Authorize(ctx, recall.CueAuthorizeRequest{Snapshot: cue1}); err != nil {
			t.Fatalf("Authorize: %v", err)
		}
		close(releaseRead)

		// RecordOutcome(Emitted) BETWEEN SearchDue Phase 1 and Phase 2.
		<-enteredSupp
		if _, err := cueSvc.RecordOutcome(ctx, recall.CueOutcomeRequest{
			Snapshot: cue1,
			Outcome:  ipc.PresentationEmitted,
		}); err != nil {
			t.Fatalf("RecordOutcome(Emitted): %v", err)
		}
		close(releaseSupp)

		dueRes := <-dueResCh
		if err := <-dueErrCh; err != nil {
			t.Fatalf("SearchDue error: %v", err)
		}
		if dueRes.Status != search.StatusOk && dueRes.Status != search.StatusPartial {
			t.Fatalf("SearchDue status = %q, want ok/partial", dueRes.Status)
		}

		if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			row, err := rx.GetRecallNeed(need1.RecallNeedID.String())
			if err != nil {
				return err
			}
			var live model.RecallNeed
			if err := json.Unmarshal([]byte(row.PayloadJSON), &live); err != nil {
				return err
			}
			if row.ObligationState != string(model.RecallObligationActive) || live.ObligationState != model.RecallObligationActive {
				t.Fatalf("obligation_state = (%q, %q), want active", row.ObligationState, live.ObligationState)
			}
			if row.DeliveryState != string(model.RecallDeliveryPresentationUnknown) || live.DeliveryState != model.RecallDeliveryPresentationUnknown {
				t.Fatalf("DeliveryState clobbered: row=%q live=%q", row.DeliveryState, live.DeliveryState)
			}
			if row.ActivePresentationAttemptID == nil || *row.ActivePresentationAttemptID != cue1.PresentationAttemptID.String() ||
				live.ActivePresentationAttemptID == nil || *live.ActivePresentationAttemptID != cue1.PresentationAttemptID {
				t.Fatalf("ActivePresentationAttemptID clobbered: row=%v live=%v", row.ActivePresentationAttemptID, live.ActivePresentationAttemptID)
			}
			if row.AgentResponse != string(model.RecallResponseRetrievalReturned) || live.AgentResponse != model.RecallResponseRetrievalReturned ||
				row.ActiveRetrievalRequestID == nil || *row.ActiveRetrievalRequestID != dueReqID ||
				live.ActiveRetrievalRequestID == nil || *live.ActiveRetrievalRequestID != dueReqID {
				t.Fatalf("AgentResponse clobbered: row=(%q,%v) live=(%q,%v)",
					row.AgentResponse, row.ActiveRetrievalRequestID, live.AgentResponse, live.ActiveRetrievalRequestID)
			}
			return live.Validate()
		}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("concurrent_stress_cue_lifecycle_and_search_due", func(t *testing.T) {
		ctx := context.Background()
		for iter := 0; iter < 15; iter++ {
			f := newRecallFixture(t)
			epRev1 := f.epRev
			cp1 := f.makeCheckpoint(1, model.VerifierPassed, model.CheckpointCompact, []string{"stress cue + due"})
			f.seedExecutionContext(cp1)
			seedSupplementalDoc(t, f.st, epRev1.String(), f.repoID)

			gen := uint64(90 + iter)
			rt := makeRuntimeSnapshot(t, f.dataDir, gen, f.manifest, hostwire.RecallCueGateActive)
			w, err := recall.NewWorker(recall.WorkerConfig{
				Store:   f.st,
				DataDir: f.dataDir,
				Runtime: rt,
				Clock:   func() int64 { return f.nowUS },
			})
			if err != nil {
				t.Fatalf("iter %d NewWorker: %v", iter, err)
			}
			if err := w.ProcessBatch(ctx, true); err != nil {
				t.Fatalf("iter %d ProcessBatch: %v", iter, err)
			}
			var need1 model.RecallNeed
			if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
				ctxs, err := recall.LoadCurrentContexts(rx, 8)
				if err != nil || len(ctxs) != 1 || len(ctxs[0].Needs) != 1 {
					t.Fatalf("iter %d expected 1 active need", iter)
				}
				need1 = ctxs[0].Needs[0]
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			snap, err := hostwire.LoadRuntimeSnapshot(hostwire.SnapshotPath(f.dataDir))
			if err != nil || len(snap.RecallCues) != 1 {
				t.Fatalf("iter %d expected 1 cue", iter)
			}
			cue1, err := recall.FromHostwireCue(snap.RecallCues[0])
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
			searchSvc := &search.Service{
				Store:           f.st,
				Clock:           staticSearchClock{nowUS: f.nowUS},
				RecallValidator: &recallDeliveryValidator{},
			}

			dueReqID := model.NewRequestID().String()
			start := make(chan struct{})
			var (
				wg     sync.WaitGroup
				cueErr error
				dueRes *search.SearchResult
				dueErr error
			)
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				if _, err := cueSvc.Authorize(ctx, recall.CueAuthorizeRequest{Snapshot: cue1}); err != nil {
					cueErr = err
					return
				}
				_, cueErr = cueSvc.RecordOutcome(ctx, recall.CueOutcomeRequest{
					Snapshot: cue1,
					Outcome:  ipc.PresentationEmitted,
				})
			}()
			go func() {
				defer wg.Done()
				<-start
				dueRes, dueErr = searchSvc.SearchDue(ctx, search.DueRequest{
					RequestID: dueReqID,
					Workspace: "@active",
					Anchor: search.QueryAnchor{
						Strength:          search.BindingExactClaim,
						SessionID:         f.session,
						ExecutionLaneID:   &f.laneID,
						TaskID:            &f.taskID,
						WorkstreamID:      &f.wsID,
						EpisodeRevisionID: &epRev1,
						RepositoryID:      &f.repoID,
					},
				})
			}()
			close(start)
			wg.Wait()

			if cueErr != nil {
				t.Fatalf("iter %d cue lifecycle error: %v", iter, cueErr)
			}
			if dueErr != nil || (dueRes.Status != search.StatusOk && dueRes.Status != search.StatusPartial) {
				t.Fatalf("iter %d SearchDue: res=%+v err=%v", iter, dueRes, dueErr)
			}

			if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
				row, err := rx.GetRecallNeed(need1.RecallNeedID.String())
				if err != nil {
					return err
				}
				var live model.RecallNeed
				if err := json.Unmarshal([]byte(row.PayloadJSON), &live); err != nil {
					return err
				}
				if row.DeliveryState != string(model.RecallDeliveryPresentationUnknown) ||
					live.DeliveryState != model.RecallDeliveryPresentationUnknown ||
					row.ActivePresentationAttemptID == nil || *row.ActivePresentationAttemptID != cue1.PresentationAttemptID.String() {
					t.Fatalf("iter %d delivery state clobbered: row=(%q,%v) live=(%q,%v)",
						iter, row.DeliveryState, row.ActivePresentationAttemptID, live.DeliveryState, live.ActivePresentationAttemptID)
				}
				if row.AgentResponse != string(model.RecallResponseRetrievalReturned) ||
					live.AgentResponse != model.RecallResponseRetrievalReturned ||
					row.ActiveRetrievalRequestID == nil || *row.ActiveRetrievalRequestID != dueReqID {
					t.Fatalf("iter %d retrieval state clobbered: row=(%q,%v) live=(%q,%v)",
						iter, row.AgentResponse, row.ActiveRetrievalRequestID, live.AgentResponse, live.ActiveRetrievalRequestID)
				}
				return live.Validate()
			}); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// TestProcessBatchVsRecordOutcomeEmittedDeliveryMonotonic reproduces BUG-067 (#773):
// Worker.ProcessBatch racing with CueService.RecordOutcome(Emitted) after episode
// supersession must never regress delivery_state from presentation_unknown back to
// claimed_for_boundary (checked both deterministically and under concurrent -race stress).
func TestProcessBatchVsRecordOutcomeEmittedDeliveryMonotonic(t *testing.T) {
	t.Run("deterministic_record_outcome_emitted_during_process_batch_retire", func(t *testing.T) {
		f := newRecallFixture(t)
		ctx := context.Background()
		epRev1 := f.epRev
		cp1 := f.makeCheckpoint(1, model.VerifierPassed, model.CheckpointCompact, []string{"bug067 monotonic"})
		f.seedExecutionContext(cp1)

		paused := make(chan struct{})
		release := make(chan struct{})
		var armPause atomic.Bool
		var pauseOnce sync.Once

		rt := makeRuntimeSnapshot(t, f.dataDir, 121, f.manifest, hostwire.RecallCueGateActive)
		w, err := recall.NewWorker(recall.WorkerConfig{
			Store:   f.st,
			DataDir: f.dataDir,
			Runtime: rt,
			Clock:   func() int64 { return f.nowUS },
			BlockedRepos: &hookBlockedRepoChecker{
				onCheck: func() {
					if armPause.Load() {
						pauseOnce.Do(func() {
							close(paused)
							<-release
						})
					}
				},
			},
		})
		if err != nil {
			t.Fatalf("NewWorker: %v", err)
		}
		if err := w.ProcessBatch(ctx, true); err != nil {
			t.Fatalf("step1 ProcessBatch: %v", err)
		}

		var need1 model.RecallNeed
		if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			ctxs, err := recall.LoadCurrentContexts(rx, 8)
			if err != nil || len(ctxs) != 1 || len(ctxs[0].Needs) != 1 {
				t.Fatalf("expected 1 active need, err=%v ctxs=%+v", err, ctxs)
			}
			need1 = ctxs[0].Needs[0]
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		snap, err := hostwire.LoadRuntimeSnapshot(hostwire.SnapshotPath(f.dataDir))
		if err != nil || len(snap.RecallCues) != 1 {
			t.Fatalf("expected 1 published cue")
		}
		cue1, err := recall.FromHostwireCue(snap.RecallCues[0])
		if err != nil {
			t.Fatal(err)
		}
		cueSvc := recall.NewCueService(recall.CueServiceConfig{
			Store:             f.st,
			Gate:              hostwire.RecallCueGateActive,
			AdapterManifestID: f.manifest,
			RuntimeGeneration: 121,
			DataDir:           f.dataDir,
			Clock:             func() int64 { return f.nowUS },
		})
		// Step 2: authorize_cue -> claimed_for_boundary.
		if _, err := cueSvc.Authorize(ctx, recall.CueAuthorizeRequest{Snapshot: cue1}); err != nil {
			t.Fatalf("step2 Authorize: %v", err)
		}

		// Step 3: supersede_episode (compact) -> epRev2.
		cp2 := f.makeCheckpoint(2, model.VerifierPassed, model.CheckpointCompact, []string{"bug067 ep2"})
		if _, err := supersedeEpisodeConcurrent(f, epRev1, 2, cp1, cp2); err != nil {
			t.Fatalf("step3 supersede: %v", err)
		}

		// Step 4: Pause ProcessBatch right after LoadCurrentContexts read claimed_for_boundary,
		// commit RecordOutcome(Emitted) -> [Emitted, PresentationUnknown], then let commitActions run.
		armPause.Store(true)
		batchErrCh := make(chan error, 1)
		go func() {
			batchErrCh <- w.ProcessBatch(ctx, false)
		}()

		<-paused
		if _, err := cueSvc.RecordOutcome(ctx, recall.CueOutcomeRequest{
			Snapshot: cue1,
			Outcome:  ipc.PresentationEmitted,
		}); err != nil {
			t.Fatalf("step4 RecordOutcome(Emitted): %v", err)
		}
		close(release)

		if err := <-batchErrCh; err != nil {
			t.Fatalf("step4 ProcessBatch: %v", err)
		}

		if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			row, err := rx.GetRecallNeed(need1.RecallNeedID.String())
			if err != nil {
				return err
			}
			if row.ObligationState != string(model.RecallObligationSuperseded) {
				t.Fatalf("need1 obligation_state = %q, want superseded", row.ObligationState)
			}
			if row.DeliveryState != string(model.RecallDeliveryPresentationUnknown) {
				t.Fatalf("BUG-067 regression: delivery_state regressed to %q, want presentation_unknown", row.DeliveryState)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		assertRecallLedgerConsistent(t, f.st)
	})

	t.Run("concurrent_stress_4step_bug067_repro", func(t *testing.T) {
		ctx := context.Background()
		for iter := 0; iter < 20; iter++ {
			f := newRecallFixture(t)
			epRev1 := f.epRev
			cp1 := f.makeCheckpoint(1, model.VerifierPassed, model.CheckpointCompact, []string{"bug067 stress"})
			f.seedExecutionContext(cp1)

			gen := uint64(130 + iter)
			rt := makeRuntimeSnapshot(t, f.dataDir, gen, f.manifest, hostwire.RecallCueGateActive)
			w, err := recall.NewWorker(recall.WorkerConfig{
				Store:   f.st,
				DataDir: f.dataDir,
				Runtime: rt,
				Clock:   func() int64 { return f.nowUS },
			})
			if err != nil {
				t.Fatalf("iter %d NewWorker: %v", iter, err)
			}
			if err := w.ProcessBatch(ctx, true); err != nil {
				t.Fatalf("iter %d step1 ProcessBatch: %v", iter, err)
			}
			snap, err := hostwire.LoadRuntimeSnapshot(hostwire.SnapshotPath(f.dataDir))
			if err != nil || len(snap.RecallCues) != 1 {
				t.Fatalf("iter %d expected 1 published cue", iter)
			}
			cue1, err := recall.FromHostwireCue(snap.RecallCues[0])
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
			if _, err := cueSvc.Authorize(ctx, recall.CueAuthorizeRequest{Snapshot: cue1}); err != nil {
				t.Fatalf("iter %d step2 Authorize: %v", iter, err)
			}

			// Step 3: [process_batch | supersede_episode(compact)]
			cp2 := f.makeCheckpoint(2, model.VerifierPassed, model.CheckpointCompact, []string{"bug067 ep2"})
			start3 := make(chan struct{})
			var wg3 sync.WaitGroup
			var supErr, batch3Err error
			wg3.Add(2)
			go func() {
				defer wg3.Done()
				<-start3
				_, supErr = supersedeEpisodeConcurrent(f, epRev1, 2, cp1, cp2)
			}()
			go func() {
				defer wg3.Done()
				<-start3
				batch3Err = w.ProcessBatch(ctx, false)
			}()
			close(start3)
			wg3.Wait()
			if supErr != nil || batch3Err != nil {
				t.Fatalf("iter %d step3 errors: sup=%v batch=%v", iter, supErr, batch3Err)
			}

			// Step 4: [record_outcome(emitted) | process_batch]
			start4 := make(chan struct{})
			var wg4 sync.WaitGroup
			var batch4Err error
			wg4.Add(2)
			go func() {
				defer wg4.Done()
				<-start4
				// RecordOutcome may legitimately succeed (before retire) or fail with ErrStore (after retire).
				_, _ = cueSvc.RecordOutcome(ctx, recall.CueOutcomeRequest{
					Snapshot: cue1,
					Outcome:  ipc.PresentationEmitted,
				})
			}()
			go func() {
				defer wg4.Done()
				<-start4
				batch4Err = w.ProcessBatch(ctx, false)
			}()
			close(start4)
			wg4.Wait()
			if batch4Err != nil {
				t.Fatalf("iter %d step4 ProcessBatch error: %v", iter, batch4Err)
			}
			if err := w.ProcessBatch(ctx, false); err != nil {
				t.Fatalf("iter %d quiescent ProcessBatch error: %v", iter, err)
			}
			assertRecallLedgerConsistent(t, f.st)
		}
	})
}
