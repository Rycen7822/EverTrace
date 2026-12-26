package search

import (
	"context"
	"encoding/json"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

type hookRecallValidator struct {
	fn func(ctx context.Context, r *store.ReadTx, need model.RecallNeed, nowUS int64) (RecallValidationOutcome, error)
}

func (h *hookRecallValidator) RevalidateForDelivery(
	ctx context.Context,
	r *store.ReadTx,
	need model.RecallNeed,
	nowUS int64,
) (RecallValidationOutcome, error) {
	return h.fn(ctx, r, need, nowUS)
}

type hookReadAuthorizer struct {
	onAuthorizeCandidates func(ctx context.Context, candidates []SearchCandidate)
}

func (h *hookReadAuthorizer) BlockedRepositories(
	_ context.Context,
	_ *store.ReadTx,
	_ []model.RepositoryID,
) (map[model.RepositoryID]struct{}, error) {
	return map[model.RepositoryID]struct{}{}, nil
}

func (h *hookReadAuthorizer) AuthorizeCandidates(
	ctx context.Context,
	_ *store.ReadTx,
	_ *model.RepositoryID,
	candidates []SearchCandidate,
) ([]SearchCandidate, map[string]struct{}, error) {
	if h.onAuthorizeCandidates != nil {
		h.onAuthorizeCandidates(ctx, candidates)
	}
	return candidates, nil, nil
}

func (h *hookReadAuthorizer) AuthorizeObject(_ context.Context, _ *store.ReadTx, _ *model.RepositoryID, _, _, _ string, _ *string) (bool, error) {
	return true, nil
}

type fixedTestClock struct {
	nowUS int64
}

func (c fixedTestClock) Now() time.Time { return time.UnixMicro(c.nowUS) }
func (c fixedTestClock) NowUS() int64   { return c.nowUS }

type dueTestFixture struct {
	st      *store.Store
	repoID  model.RepositoryID
	laneID  model.ExecutionLaneID
	taskID  model.TaskID
	wsID    model.WorkstreamID
	epRevID model.RevisionID
	srcRev  model.RevisionID
	need    model.RecallNeed
	nowUS   int64
}

func seedDueTOCTOUFixture(t *testing.T) *dueTestFixture {
	t.Helper()
	st, _ := openTestStore(t)
	ctx := context.Background()
	repoID := model.NewRepositoryID()
	repoStr := repoID.String()
	seedRepo(t, st, repoID, false, false)

	laneID := model.NewExecutionLaneID()
	taskID := model.NewTaskID()
	wsID := model.NewWorkstreamID()
	epRevID := model.NewRevisionID()
	srcRev := model.NewRevisionID()
	nowUS := int64(1_700_000_000_000_000)

	need := model.RecallNeed{
		RecallNeedID:       model.NewRecallNeedID(),
		RevisionID:         model.NewRevisionID(),
		TriggerFamily:      model.TriggerExplicitOrRecovery,
		SourceRevisionIDs:  codec.NonNilSlice[model.RevisionID]{srcRev},
		MatchedContractIDs: codec.NonNilSlice[[32]byte]{},
		SessionID:          "sess-toctou",
		ExecutionLaneID:    laneID,
		TaskID:             taskID,
		WorkstreamID:       wsID,
		EpisodeRevisionID:  epRevID,
		RepositoryID:       &repoID,
		BoundaryEventRef:   "ep:1:compact:1",
		TriggerState: model.RecallTriggerState{
			PhaseKind:       model.PhaseImplement,
			VerifierState:   model.VerifierPassed,
			AttemptIDs:      codec.NonNilSlice[model.AttemptID]{},
			ScopeEffectRefs: codec.NonNilSlice[model.ScopeEffectID]{},
		},
		SourceWatermark: 1,
		RecallPlan: model.RecallPlan{
			Reason:                  string(model.TriggerExplicitOrRecovery),
			NormativeConstraintRefs: codec.NonNilSlice[string]{},
			RelevantEpisodeRevision: &epRevID,
			OpenLoops:               codec.NonNilSlice[string]{"finish toctou fix"},
			StaleDeliveredObjects:   codec.NonNilSlice[string]{},
			SupportingEvidenceRefs:  codec.NonNilSlice[string]{"obs:1"},
		},
		DeliveryState:           model.RecallDeliveryDetected,
		AgentResponse:           model.RecallResponseNotRetrieved,
		ObligationState:         model.RecallObligationActive,
		CreatedAtUS:             nowUS - 1000,
		PresentationExpiresAtUS: nowUS + 30_000_000,
	}
	if err := need.Seal(); err != nil {
		t.Fatalf("seal need: %v", err)
	}
	if err := need.Validate(); err != nil {
		t.Fatalf("validate need: %v", err)
	}
	needJSON, err := json.Marshal(need)
	if err != nil {
		t.Fatalf("marshal need: %v", err)
	}

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertRecallNeed(store.RecallNeed{
			RecallNeedID:      need.RecallNeedID.String(),
			RevisionID:        need.RevisionID.String(),
			SessionID:         need.SessionID,
			ExecutionLaneID:   need.ExecutionLaneID.String(),
			TaskID:            need.TaskID.String(),
			WorkstreamID:      need.WorkstreamID.String(),
			EpisodeRevisionID: need.EpisodeRevisionID.String(),
			RepositoryID:      &repoStr,
			ObligationState:   string(need.ObligationState),
			DeliveryState:     string(need.DeliveryState),
			AgentResponse:     string(need.AgentResponse),
			PayloadJSON:       string(needJSON),
		}); err != nil {
			return err
		}
		if _, err := tx.AppendRecallLedgerEvent(store.RecallLedgerEvent{
			RecallNeedID: need.RecallNeedID.String(),
			EventKind:    "need_recorded",
			OccurredAtUS: nowUS - 1000,
			PayloadJSON:  string(needJSON),
		}); err != nil {
			return err
		}
		// Seed a matching supplemental search doc so supplemental search invokes AuthorizeCandidates.
		_, err := tx.UpsertSearchDoc(makeSearchDoc(srcRev.String(), "atom_revision", "WAL recall supplemental context", &repoStr, nil))
		return err
	}); err != nil {
		t.Fatalf("seed fixture: %v", err)
	}

	return &dueTestFixture{
		st:      st,
		repoID:  repoID,
		laneID:  laneID,
		taskID:  taskID,
		wsID:    wsID,
		epRevID: epRevID,
		srcRev:  srcRev,
		need:    need,
		nowUS:   nowUS,
	}
}

func (f *dueTestFixture) anchor() QueryAnchor {
	return QueryAnchor{
		Strength:          BindingExactClaim,
		SessionID:         f.need.SessionID,
		ExecutionLaneID:   &f.laneID,
		TaskID:            &f.taskID,
		WorkstreamID:      &f.wsID,
		EpisodeRevisionID: &f.epRevID,
		RepositoryID:      &f.repoID,
	}
}

type ledgerEventRow struct {
	Seq              int64
	EventKind        string
	RetirementReason *string
	PayloadJSON      string
}

func loadLedgerEvents(t *testing.T, st *store.Store, needID model.RecallNeedID) []ledgerEventRow {
	t.Helper()
	var events []ledgerEventRow
	err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`
			SELECT event_seq, event_kind, retirement_reason, payload_json
			FROM recall_ledger_events
			WHERE recall_need_id = ?
			ORDER BY event_seq ASC
		`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, needID.String())
		for stmt.Step() {
			var reason *string
			if stmt.ColumnType(2) != 5 { // SQLITE_NULL == 5
				v := stmt.ColumnText(2)
				reason = &v
			}
			events = append(events, ledgerEventRow{
				Seq:              stmt.ColumnInt64(0),
				EventKind:        stmt.ColumnText(1),
				RetirementReason: reason,
				PayloadJSON:      stmt.ColumnText(3),
			})
		}
		return stmt.Err()
	})
	if err != nil {
		t.Fatalf("loadLedgerEvents: %v", err)
	}
	return events
}

func retireNeedDirectly(t *testing.T, st *store.Store, needID model.RecallNeedID, state model.RecallObligationState, nowUS int64) model.RecallNeed {
	t.Helper()
	var retired model.RecallNeed
	err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		row, err := tx.GetRecallNeed(needID.String())
		if err != nil {
			return err
		}
		var live model.RecallNeed
		if err := json.Unmarshal([]byte(row.PayloadJSON), &live); err != nil {
			return err
		}
		parent := live.RevisionID
		live.ParentRevisionID = &parent
		live.RevisionID = model.NewRevisionID()
		live.ObligationState = state
		if err := live.Seal(); err != nil {
			return err
		}
		raw, err := json.Marshal(live)
		if err != nil {
			return err
		}
		updated := *row
		updated.RevisionID = live.RevisionID.String()
		updated.ObligationState = string(state)
		updated.UpdatedSeq = 0
		updated.PayloadJSON = string(raw)
		if err := tx.UpsertRecallNeed(updated); err != nil {
			return err
		}
		reason := string(state)
		if _, err := tx.AppendRecallLedgerEvent(store.RecallLedgerEvent{
			RecallNeedID:     needID.String(),
			EventKind:        "need_recorded",
			RetirementReason: &reason,
			OccurredAtUS:     nowUS,
			PayloadJSON:      string(raw),
		}); err != nil {
			return err
		}
		retired = live
		return nil
	})
	if err != nil {
		t.Fatalf("retireNeedDirectly: %v", err)
	}
	return retired
}

func TestSearchDueNeverResurrectsSupersededNeed(t *testing.T) {
	t.Run("phase1_aborts_when_retired_after_read_tx", func(t *testing.T) {
		f := seedDueTOCTOUFixture(t)
		ctx := context.Background()

		enteredRead := make(chan struct{})
		releaseRead := make(chan struct{})
		var calls atomic.Int32

		svc := &Service{
			Store: f.st,
			Clock: fixedTestClock{nowUS: f.nowUS},
			RecallValidator: &hookRecallValidator{
				fn: func(_ context.Context, _ *store.ReadTx, _ model.RecallNeed, _ int64) (RecallValidationOutcome, error) {
					if calls.Add(1) == 1 {
						close(enteredRead)
						<-releaseRead
					}
					return RecallValidationOutcome{Kind: RecallValid}, nil
				},
			},
		}

		resCh := make(chan *SearchResult, 1)
		errCh := make(chan error, 1)
		go func() {
			res, err := svc.SearchDue(ctx, DueRequest{
				RequestID: "req-phase1-race",
				Workspace: "@active",
				Anchor:    f.anchor(),
			})
			resCh <- res
			errCh <- err
		}()

		<-enteredRead
		retireNeedDirectly(t, f.st, f.need.RecallNeedID, model.RecallObligationSuperseded, f.nowUS+10)
		close(releaseRead)

		res := <-resCh
		if err := <-errCh; err != nil {
			t.Fatalf("SearchDue returned unexpected error: %v", err)
		}
		if res.Status != StatusNoRecallNeeded {
			t.Fatalf("SearchDue status = %q, want %q", res.Status, StatusNoRecallNeeded)
		}

		var row *store.RecallNeed
		if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			var err error
			row, err = rx.GetRecallNeed(f.need.RecallNeedID.String())
			return err
		}); err != nil {
			t.Fatalf("GetRecallNeed: %v", err)
		}
		if row.ObligationState != string(model.RecallObligationSuperseded) {
			t.Fatalf("recall_needs resurrected to obligation_state=%q, want superseded", row.ObligationState)
		}
		var live model.RecallNeed
		if err := json.Unmarshal([]byte(row.PayloadJSON), &live); err != nil {
			t.Fatalf("unmarshal live: %v", err)
		}
		if live.ObligationState != model.RecallObligationSuperseded || live.AgentResponse != model.RecallResponseNotRetrieved {
			t.Fatalf("live payload corrupted: obligation=%q response=%q", live.ObligationState, live.AgentResponse)
		}

		events := loadLedgerEvents(t, f.st, f.need.RecallNeedID)
		for _, ev := range events {
			if ev.EventKind == "retrieval_outcome" {
				t.Fatalf("unexpected retrieval_outcome event appended after retirement: %+v", ev)
			}
		}
	})

	t.Run("phase2_aborts_when_retired_between_claim_and_return", func(t *testing.T) {
		f := seedDueTOCTOUFixture(t)
		ctx := context.Background()

		enteredSupp := make(chan struct{})
		releaseSupp := make(chan struct{})
		var once sync.Once

		svc := &Service{
			Store: f.st,
			Clock: fixedTestClock{nowUS: f.nowUS},
			Authorizer: &hookReadAuthorizer{
				onAuthorizeCandidates: func(_ context.Context, _ []SearchCandidate) {
					once.Do(func() {
						close(enteredSupp)
						<-releaseSupp
					})
				},
			},
		}

		resCh := make(chan *SearchResult, 1)
		errCh := make(chan error, 1)
		go func() {
			res, err := svc.SearchDue(ctx, DueRequest{
				RequestID: "req-phase2-race",
				Workspace: "@active",
				Anchor:    f.anchor(),
			})
			resCh <- res
			errCh <- err
		}()

		<-enteredSupp
		// Phase 1 has committed retrieval_claimed; now supersede & retire before Phase 2.
		retired := retireNeedDirectly(t, f.st, f.need.RecallNeedID, model.RecallObligationSuperseded, f.nowUS+20)
		if retired.AgentResponse != model.RecallResponseRetrievalClaimed {
			t.Fatalf("expected retirement to observe retrieval_claimed, got %q", retired.AgentResponse)
		}
		close(releaseSupp)

		res := <-resCh
		if err := <-errCh; err != nil {
			t.Fatalf("SearchDue returned unexpected error: %v", err)
		}
		if res.Status != StatusNoRecallNeeded {
			t.Fatalf("SearchDue status = %q, want %q", res.Status, StatusNoRecallNeeded)
		}

		var row *store.RecallNeed
		if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			var err error
			row, err = rx.GetRecallNeed(f.need.RecallNeedID.String())
			return err
		}); err != nil {
			t.Fatalf("GetRecallNeed: %v", err)
		}
		if row.ObligationState != string(model.RecallObligationSuperseded) {
			t.Fatalf("Phase 2 resurrected recall_needs to %q, want superseded", row.ObligationState)
		}
		if row.AgentResponse != string(model.RecallResponseRetrievalClaimed) {
			t.Fatalf("Phase 2 mutated retired agent_response to %q, want retrieval_claimed", row.AgentResponse)
		}
		var live model.RecallNeed
		if err := json.Unmarshal([]byte(row.PayloadJSON), &live); err != nil {
			t.Fatalf("unmarshal live: %v", err)
		}
		if live.ObligationState != model.RecallObligationSuperseded {
			t.Fatalf("live payload_json obligation_state = %q, want superseded", live.ObligationState)
		}

		events := loadLedgerEvents(t, f.st, f.need.RecallNeedID)
		last := events[len(events)-1]
		if last.EventKind != "need_recorded" || last.RetirementReason == nil || *last.RetirementReason != string(model.RecallObligationSuperseded) {
			t.Fatalf("ledger tail after retirement = %+v, want need_recorded(superseded)", last)
		}
	})

	t.Run("phase2_rejects_when_active_retrieval_request_id_changed", func(t *testing.T) {
		f := seedDueTOCTOUFixture(t)
		ctx := context.Background()

		enteredSupp := make(chan struct{})
		releaseSupp := make(chan struct{})
		var once sync.Once

		svc := &Service{
			Store: f.st,
			Clock: fixedTestClock{nowUS: f.nowUS},
			Authorizer: &hookReadAuthorizer{
				onAuthorizeCandidates: func(_ context.Context, _ []SearchCandidate) {
					once.Do(func() {
						close(enteredSupp)
						<-releaseSupp
					})
				},
			},
		}

		resCh := make(chan *SearchResult, 1)
		errCh := make(chan error, 1)
		go func() {
			res, err := svc.SearchDue(ctx, DueRequest{
				RequestID: "req-original-owner",
				Workspace: "@active",
				Anchor:    f.anchor(),
			})
			resCh <- res
			errCh <- err
		}()

		<-enteredSupp
		otherReq := "req-different-owner"
		if err := f.st.WithWriteTx(ctx, func(tx *store.Tx) error {
			row, err := tx.GetRecallNeed(f.need.RecallNeedID.String())
			if err != nil {
				return err
			}
			var live model.RecallNeed
			if err := json.Unmarshal([]byte(row.PayloadJSON), &live); err != nil {
				return err
			}
			live.ActiveRetrievalRequestID = &otherReq
			raw, _ := json.Marshal(live)
			updated := *row
			updated.ActiveRetrievalRequestID = &otherReq
			updated.UpdatedSeq = 0
			updated.PayloadJSON = string(raw)
			return tx.UpsertRecallNeed(updated)
		}); err != nil {
			t.Fatalf("mutate active_retrieval_request_id: %v", err)
		}
		close(releaseSupp)

		res := <-resCh
		if err := <-errCh; err != nil {
			t.Fatalf("SearchDue error: %v", err)
		}
		if res.Status != StatusNoRecallNeeded {
			t.Fatalf("SearchDue status = %q, want %q when claim ownership changed", res.Status, StatusNoRecallNeeded)
		}

		var row *store.RecallNeed
		if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			var err error
			row, err = rx.GetRecallNeed(f.need.RecallNeedID.String())
			return err
		}); err != nil {
			t.Fatalf("GetRecallNeed: %v", err)
		}
		if row.ActiveRetrievalRequestID == nil ||
			*row.ActiveRetrievalRequestID != otherReq ||
			row.AgentResponse != string(model.RecallResponseRetrievalClaimed) {
			t.Fatalf("Phase 2 clobbered foreign claim: req=%v resp=%q", row.ActiveRetrievalRequestID, row.AgentResponse)
		}
	})

	t.Run("transition_terminal_does_not_overwrite_already_terminal_need", func(t *testing.T) {
		f := seedDueTOCTOUFixture(t)
		ctx := context.Background()

		enteredRead := make(chan struct{})
		releaseRead := make(chan struct{})
		var calls atomic.Int32

		svc := &Service{
			Store: f.st,
			Clock: fixedTestClock{nowUS: f.nowUS},
			RecallValidator: &hookRecallValidator{
				fn: func(_ context.Context, _ *store.ReadTx, _ model.RecallNeed, _ int64) (RecallValidationOutcome, error) {
					if calls.Add(1) == 1 {
						close(enteredRead)
						<-releaseRead
					}
					return RecallValidationOutcome{Kind: RecallTerminal, TerminalState: model.RecallObligationSuperseded}, nil
				},
			},
		}

		resCh := make(chan *SearchResult, 1)
		errCh := make(chan error, 1)
		go func() {
			res, err := svc.SearchDue(ctx, DueRequest{
				RequestID: "req-terminal-race",
				Workspace: "@active",
				Anchor:    f.anchor(),
			})
			resCh <- res
			errCh <- err
		}()

		<-enteredRead
		attID := model.NewPresentationAttemptID()
		attStr := attID.String()
		// Concurrently advance delivery state and retire as resolved.
		if err := f.st.WithWriteTx(ctx, func(tx *store.Tx) error {
			row, err := tx.GetRecallNeed(f.need.RecallNeedID.String())
			if err != nil {
				return err
			}
			var live model.RecallNeed
			if err := json.Unmarshal([]byte(row.PayloadJSON), &live); err != nil {
				return err
			}
			live.DeliveryState = model.RecallDeliveryPresentationUnknown
			live.ActivePresentationAttemptID = &attID
			raw, _ := json.Marshal(live)
			updated := *row
			updated.DeliveryState = string(live.DeliveryState)
			updated.ActivePresentationAttemptID = &attStr
			updated.UpdatedSeq = 0
			updated.PayloadJSON = string(raw)
			return tx.UpsertRecallNeed(updated)
		}); err != nil {
			t.Fatalf("update delivery state: %v", err)
		}
		retireNeedDirectly(t, f.st, f.need.RecallNeedID, model.RecallObligationResolved, f.nowUS+5)
		close(releaseRead)

		res := <-resCh
		if err := <-errCh; err != nil {
			t.Fatalf("SearchDue error: %v", err)
		}
		if res.Status != StatusNoRecallNeeded {
			t.Fatalf("SearchDue status = %q, want %q", res.Status, StatusNoRecallNeeded)
		}

		var row *store.RecallNeed
		if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			var err error
			row, err = rx.GetRecallNeed(f.need.RecallNeedID.String())
			return err
		}); err != nil {
			t.Fatalf("GetRecallNeed: %v", err)
		}
		if row.ObligationState != string(model.RecallObligationResolved) {
			t.Fatalf("transitionRecallNeedTerminal overwrote resolved with %q", row.ObligationState)
		}
		if row.DeliveryState != string(model.RecallDeliveryPresentationUnknown) ||
			row.ActivePresentationAttemptID == nil || *row.ActivePresentationAttemptID != attStr {
			t.Fatalf("transitionRecallNeedTerminal clobbered delivery state: delivery=%q att=%v", row.DeliveryState, row.ActivePresentationAttemptID)
		}
		events := loadLedgerEvents(t, f.st, f.need.RecallNeedID)
		terminalEvents := 0
		for _, ev := range events {
			if ev.EventKind == "need_recorded" && ev.RetirementReason != nil {
				terminalEvents++
			}
		}
		if terminalEvents != 1 {
			t.Fatalf("expected strictly 1 terminal need_recorded event, got %d", terminalEvents)
		}
	})
}

func TestSearchDueConcurrentDifferentRequestIDsNeverDoubleClaim(t *testing.T) {
	runCase := func(t *testing.T, workers int, barrierInReadTx bool) {
		t.Helper()
		f := seedDueTOCTOUFixture(t)
		ctx := context.Background()

		var arrived atomic.Int32
		allReady := make(chan struct{})
		var validator RecallNeedValidator
		if barrierInReadTx {
			validator = &hookRecallValidator{
				fn: func(_ context.Context, _ *store.ReadTx, _ model.RecallNeed, _ int64) (RecallValidationOutcome, error) {
					// Synchronize the initial WithReadTx pass of all N workers (N <= DefaultReaderPoolCap)
					// so all observe not_retrieved before ANY enters Phase 1 WithWriteTx.
					n := arrived.Add(1)
					if n <= int32(workers) {
						if n == int32(workers) {
							close(allReady)
						} else {
							<-allReady
						}
					}
					return RecallValidationOutcome{Kind: RecallValid}, nil
				},
			}
		}

		svc := &Service{
			Store:           f.st,
			Clock:           fixedTestClock{nowUS: f.nowUS},
			RecallValidator: validator,
		}

		type callResult struct {
			reqID string
			res   *SearchResult
			err   error
		}
		results := make([]callResult, workers)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				reqID := model.NewRequestID().String()
				res, err := svc.SearchDue(ctx, DueRequest{
					RequestID: reqID,
					Workspace: "@active",
					Anchor:    f.anchor(),
				})
				results[idx] = callResult{reqID: reqID, res: res, err: err}
			}(i)
		}
		close(start)
		wg.Wait()

		var winners []string
		noRecallCount := 0
		for _, r := range results {
			if r.err != nil {
				t.Fatalf("SearchDue(%s) failed: %v", r.reqID, r.err)
			}
			switch r.res.Status {
			case StatusOk, StatusPartial:
				if len(r.res.Items) == 0 || r.res.Items[0].Kind != "recall_brief" {
					t.Fatalf("winner %s missing recall_brief: %+v", r.reqID, r.res)
				}
				winners = append(winners, r.reqID)
			case StatusNoRecallNeeded:
				noRecallCount++
			default:
				t.Fatalf("unexpected status for %s: %q", r.reqID, r.res.Status)
			}
		}
		if len(winners) != 1 || noRecallCount != workers-1 {
			t.Fatalf("expected strictly 1 winner and %d no_recall_needed, got winners=%v no_recall=%d", workers-1, winners, noRecallCount)
		}
		winnerReqID := winners[0]

		var row *store.RecallNeed
		if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			var err error
			row, err = rx.GetRecallNeed(f.need.RecallNeedID.String())
			return err
		}); err != nil {
			t.Fatalf("GetRecallNeed: %v", err)
		}
		if row.AgentResponse != string(model.RecallResponseRetrievalReturned) ||
			row.ActiveRetrievalRequestID == nil || *row.ActiveRetrievalRequestID != winnerReqID {
			t.Fatalf("row retrieval state = (%q, %v), want (retrieval_returned, %q)", row.AgentResponse, row.ActiveRetrievalRequestID, winnerReqID)
		}

		events := loadLedgerEvents(t, f.st, f.need.RecallNeedID)
		claimedCount, returnedCount := 0, 0
		for _, ev := range events {
			if ev.EventKind != "retrieval_outcome" {
				continue
			}
			var body struct {
				RequestID     string `json:"request_id"`
				AgentResponse string `json:"agent_response"`
			}
			if err := json.Unmarshal([]byte(ev.PayloadJSON), &body); err != nil {
				t.Fatalf("unmarshal retrieval_outcome: %v", err)
			}
			if body.RequestID != winnerReqID {
				t.Fatalf("double-claim detected: retrieval_outcome for losing request %q (winner=%q)", body.RequestID, winnerReqID)
			}
			switch body.AgentResponse {
			case string(model.RecallResponseRetrievalClaimed):
				claimedCount++
			case string(model.RecallResponseRetrievalReturned):
				returnedCount++
			default:
				t.Fatalf("unexpected retrieval_outcome response %q", body.AgentResponse)
			}
		}
		if claimedCount != 1 || returnedCount != 1 {
			t.Fatalf("expected exactly 1 claimed and 1 returned event, got claimed=%d returned=%d", claimedCount, returnedCount)
		}
	}

	t.Run("synchronized_read_barrier_4_callers", func(t *testing.T) {
		runCase(t, 4, true)
	})
	t.Run("concurrent_storm_12_callers", func(t *testing.T) {
		runCase(t, 12, false)
	})
}

func TestSearchDueConcurrentDeliveryStateNeverClobbered(t *testing.T) {
	f := seedDueTOCTOUFixture(t)
	ctx := context.Background()

	enteredRead := make(chan struct{})
	releaseRead := make(chan struct{})
	enteredSupp := make(chan struct{})
	releaseSupp := make(chan struct{})
	var readCalls atomic.Int32
	var suppOnce sync.Once

	svc := &Service{
		Store: f.st,
		Clock: fixedTestClock{nowUS: f.nowUS},
		RecallValidator: &hookRecallValidator{
			fn: func(_ context.Context, _ *store.ReadTx, _ model.RecallNeed, _ int64) (RecallValidationOutcome, error) {
				if readCalls.Add(1) == 1 {
					close(enteredRead)
					<-releaseRead
				}
				return RecallValidationOutcome{Kind: RecallValid}, nil
			},
		},
		Authorizer: &hookReadAuthorizer{
			onAuthorizeCandidates: func(_ context.Context, _ []SearchCandidate) {
				suppOnce.Do(func() {
					close(enteredSupp)
					<-releaseSupp
				})
			},
		},
	}

	reqID := model.NewRequestID().String()
	resCh := make(chan *SearchResult, 1)
	errCh := make(chan error, 1)
	go func() {
		res, err := svc.SearchDue(ctx, DueRequest{
			RequestID: reqID,
			Workspace: "@active",
			Anchor:    f.anchor(),
		})
		resCh <- res
		errCh <- err
	}()

	// Stage 1: Before Phase 1 commits, concurrently advance RevisionID and CueService.Authorize state.
	<-enteredRead
	attID := model.NewPresentationAttemptID()
	attStr := attID.String()
	refreshedRev := model.NewRevisionID()
	if err := f.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		row, err := tx.GetRecallNeed(f.need.RecallNeedID.String())
		if err != nil {
			return err
		}
		var live model.RecallNeed
		if err := json.Unmarshal([]byte(row.PayloadJSON), &live); err != nil {
			return err
		}
		parent := live.RevisionID
		live.ParentRevisionID = &parent
		live.RevisionID = refreshedRev
		live.DeliveryState = model.RecallDeliveryClaimedForBoundary
		live.ActivePresentationAttemptID = &attID
		raw, _ := json.Marshal(live)
		updated := *row
		updated.RevisionID = refreshedRev.String()
		updated.DeliveryState = string(live.DeliveryState)
		updated.ActivePresentationAttemptID = &attStr
		updated.UpdatedSeq = 0
		updated.PayloadJSON = string(raw)
		return tx.UpsertRecallNeed(updated)
	}); err != nil {
		t.Fatalf("simulate authorize + revision update: %v", err)
	}
	close(releaseRead)

	// Stage 2: Between Phase 1 and Phase 2, simulate CueService.RecordOutcome(Emitted -> PresentationUnknown).
	<-enteredSupp
	if err := f.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		row, err := tx.GetRecallNeed(f.need.RecallNeedID.String())
		if err != nil {
			return err
		}
		var live model.RecallNeed
		if err := json.Unmarshal([]byte(row.PayloadJSON), &live); err != nil {
			return err
		}
		// Verify Phase 1 preserved ClaimedForBoundary + attID + refreshedRev!
		if live.DeliveryState != model.RecallDeliveryClaimedForBoundary ||
			live.ActivePresentationAttemptID == nil || *live.ActivePresentationAttemptID != attID ||
			live.RevisionID != refreshedRev {
			t.Fatalf("Phase 1 clobbered concurrent delivery/revision state: delivery=%q att=%v rev=%s",
				live.DeliveryState, live.ActivePresentationAttemptID, live.RevisionID)
		}
		live.DeliveryState = model.RecallDeliveryPresentationUnknown
		raw, _ := json.Marshal(live)
		updated := *row
		updated.DeliveryState = string(live.DeliveryState)
		updated.UpdatedSeq = 0
		updated.PayloadJSON = string(raw)
		return tx.UpsertRecallNeed(updated)
	}); err != nil {
		t.Fatalf("simulate record outcome: %v", err)
	}
	close(releaseSupp)

	res := <-resCh
	if err := <-errCh; err != nil {
		t.Fatalf("SearchDue error: %v", err)
	}
	if res.Status != StatusOk && res.Status != StatusPartial {
		t.Fatalf("SearchDue status = %q, want ok/partial", res.Status)
	}
	if len(res.Items) == 0 || res.Items[0].ObjectRevisionRef != refreshedRev.String() {
		t.Fatalf("recall_brief revision ref = %+v, want %s", res.Items, refreshedRev)
	}

	var row *store.RecallNeed
	if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		row, err = rx.GetRecallNeed(f.need.RecallNeedID.String())
		return err
	}); err != nil {
		t.Fatalf("GetRecallNeed: %v", err)
	}
	var live model.RecallNeed
	if err := json.Unmarshal([]byte(row.PayloadJSON), &live); err != nil {
		t.Fatalf("unmarshal live: %v", err)
	}
	if row.RevisionID != refreshedRev.String() || live.RevisionID != refreshedRev {
		t.Fatalf("Phase 2 clobbered RevisionID: row=%q live=%s want=%s", row.RevisionID, live.RevisionID, refreshedRev)
	}
	if row.DeliveryState != string(model.RecallDeliveryPresentationUnknown) || live.DeliveryState != model.RecallDeliveryPresentationUnknown {
		t.Fatalf("Phase 2 clobbered DeliveryState: row=%q live=%q", row.DeliveryState, live.DeliveryState)
	}
	if row.ActivePresentationAttemptID == nil || *row.ActivePresentationAttemptID != attStr ||
		live.ActivePresentationAttemptID == nil || *live.ActivePresentationAttemptID != attID {
		t.Fatalf("Phase 2 clobbered ActivePresentationAttemptID: row=%v live=%v", row.ActivePresentationAttemptID, live.ActivePresentationAttemptID)
	}
	if row.AgentResponse != string(model.RecallResponseRetrievalReturned) || live.AgentResponse != model.RecallResponseRetrievalReturned ||
		row.ActiveRetrievalRequestID == nil || *row.ActiveRetrievalRequestID != reqID ||
		live.ActiveRetrievalRequestID == nil || *live.ActiveRetrievalRequestID != reqID {
		t.Fatalf("Phase 2 retrieval fields mismatch: row=(%q,%v) live=(%q,%v)",
			row.AgentResponse, row.ActiveRetrievalRequestID, live.AgentResponse, live.ActiveRetrievalRequestID)
	}
	if err := live.Validate(); err != nil {
		t.Fatalf("final live RecallNeed failed Validate(): %v", err)
	}
}

type delegatingValidatorLedger struct {
	hookRecallValidator
	responses []model.RecallAgentResponse
	terminals []model.RecallObligationState
}

func (d *delegatingValidatorLedger) RecordAgentResponse(
	_ context.Context,
	_ *store.Store,
	_ model.RecallNeedID,
	resp model.RecallAgentResponse,
	_ string,
	_ int64,
	_ func(context.Context, *store.ReadTx, model.RecallNeed) (bool, error),
	_ func(context.Context, *store.ReadTx, model.RecallNeed, int64) (RecallValidationOutcome, error),
) (model.RecallNeed, RecallAgentResponseOutcome, error) {
	d.responses = append(d.responses, resp)
	return model.RecallNeed{
		RecallNeedID: model.NewRecallNeedID(),
		RevisionID:   model.NewRevisionID(),
		RecallPlan:   model.RecallPlan{},
	}, RecallUpdateCommitted, nil
}

func (d *delegatingValidatorLedger) TransitionNeedTerminal(
	_ context.Context,
	_ *store.Store,
	_ model.RecallNeedID,
	terminalState model.RecallObligationState,
	_ int64,
	_ func(context.Context, *store.ReadTx, model.RecallNeed, int64) (RecallValidationOutcome, error),
) error {
	d.terminals = append(d.terminals, terminalState)
	return nil
}

func TestSearchDueDelegatesToRecallLedgerWriterViaValidator(t *testing.T) {
	f := seedDueTOCTOUFixture(t)
	ctx := context.Background()
	vl := &delegatingValidatorLedger{
		hookRecallValidator: hookRecallValidator{
			fn: func(context.Context, *store.ReadTx, model.RecallNeed, int64) (RecallValidationOutcome, error) {
				return RecallValidationOutcome{Kind: RecallValid}, nil
			},
		},
	}
	svc := &Service{
		Store:           f.st,
		Clock:           fixedTestClock{nowUS: f.nowUS},
		RecallValidator: vl,
	}
	res, err := svc.SearchDue(ctx, DueRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: "@active",
		Anchor:    f.anchor(),
	})
	if err != nil {
		t.Fatalf("SearchDue: %v", err)
	}
	if res.Status != StatusOk && res.Status != StatusPartial {
		t.Fatalf("status = %q, want ok/partial", res.Status)
	}
	want := []model.RecallAgentResponse{
		model.RecallResponseRetrievalClaimed,
		model.RecallResponseRetrievalReturned,
	}
	if len(vl.responses) != 2 || vl.responses[0] != want[0] || vl.responses[1] != want[1] {
		t.Fatalf("delegated responses = %v, want %v", vl.responses, want)
	}
}
