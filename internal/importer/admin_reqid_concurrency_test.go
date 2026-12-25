package importer

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/internal/repo"
	"evertrace/internal/store"
)

type sessionSnapshot struct {
	BodyState      string
	AccessDecision string
	Revision       int64
	JobState       string
	JobID          string
}

func readSessionSnapshot(t *testing.T, ctx context.Context, st *store.Store, sourceKey string) sessionSnapshot {
	t.Helper()
	var snap sessionSnapshot
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(sourceKey, true)
		if err != nil {
			return err
		}
		snap.BodyState = s.BodyState
		snap.AccessDecision = derefStr(s.AccessDecision)
		snap.Revision = s.Revision
		j, err := rx.LatestJobByIdempotencyKey(JobKindSessionImport, sessionImportIdempotencyKey(sourceKey))
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if j != nil {
			snap.JobState = j.State
			snap.JobID = j.JobID
		}
		return nil
	}); err != nil {
		t.Fatalf("readSessionSnapshot(%s): %v", sourceKey, err)
	}
	return snap
}

func seedAdminTestSession(t *testing.T, h *testHarness, ws, tid string) string {
	t.Helper()
	writeCodexRollout(t, h.codexRoot, "2026/06/01", tid, ws, nil,
		`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"admin reqid test"}}`,
	)
	return fmt.Sprintf("session-rollout:%s:%s", tid, tid)
}

func countGovernanceAuditEvents(t *testing.T, ctx context.Context, st *store.Store) int {
	t.Helper()
	var count int
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`SELECT COUNT(*) FROM governance_audit_events`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		if stmt.Step() {
			count = stmt.ColumnInt(0)
		}
		return stmt.Err()
	}); err != nil {
		t.Fatalf("countGovernanceAuditEvents: %v", err)
	}
	return count
}

func TestAdminConcurrentConflictingRequestIDSerializesWithoutLeakingMutations(t *testing.T) {
	t.Run("deterministic_in_flight_block_prevents_conflicting_mutation", func(t *testing.T) {
		h := newTestHarness(t)
		ctx := context.Background()

		ws := filepath.Join(h.homeDir, "ws-admin-clash-det")
		if err := os.MkdirAll(ws, 0o700); err != nil {
			t.Fatalf("mkdir ws: %v", err)
		}
		h.deps.Policy.AutoTrackActive = false

		keyA := seedAdminTestSession(t, h, ws, "f1000000-0000-4000-8000-000000000001")
		keyB := seedAdminTestSession(t, h, ws, "f1000000-0000-4000-8000-000000000002")
		if _, err := h.catalog.Refresh(ctx); err != nil {
			t.Fatalf("Refresh: %v", err)
		}

		// Pre-queue keyB so RevokeAccess(keyB) would mutate SQLite if allowed to run.
		if res, err := h.admin.QueueImport(ctx, "req-seed-keyB", []string{keyB}); err != nil || res.Status != AdminStatusQueued {
			t.Fatalf("seed QueueImport(keyB): (%+v, %v)", res, err)
		}
		beforeB := readSessionSnapshot(t, ctx, h.store, keyB)

		enteredLocate := make(chan struct{})
		releaseLocate := make(chan struct{})
		var locateCalls atomic.Int32
		h.deps.GitProbe = &hookGitProbe{
			GitProbe: repo.DefaultGitProbe{},
			onLocate: func(_ context.Context, _ string) {
				if locateCalls.Add(1) == 1 {
					close(enteredLocate)
					<-releaseLocate
				}
			},
		}

		const clashReqID = "req-clash-deterministic"
		var (
			qRes   AdminBatchResult
			qErr   error
			rRes   AdminBatchResult
			rErr   error
			qDone  = make(chan struct{})
			rDone  = make(chan struct{})
			rStart = make(chan struct{})
		)

		go func() {
			defer close(qDone)
			qRes, qErr = h.admin.QueueImport(ctx, clashReqID, []string{keyA})
		}()

		<-enteredLocate

		go func() {
			defer close(rDone)
			close(rStart)
			rRes, rErr = h.admin.RevokeAccess(ctx, clashReqID, []string{keyB})
		}()
		<-rStart

		// Confirm RevokeAccess is blocked behind the in-flight QueueImport and has not mutated keyB.
		select {
		case <-rDone:
			t.Fatalf("RevokeAccess returned prematurely while QueueImport was in-flight: res=%+v err=%v", rRes, rErr)
		case <-time.After(30 * time.Millisecond):
		}
		midB := readSessionSnapshot(t, ctx, h.store, keyB)
		if midB != beforeB {
			t.Fatalf("RevokeAccess mutated keyB while blocked on in-flight requestID: before=%+v mid=%+v", beforeB, midB)
		}

		close(releaseLocate)
		<-qDone
		<-rDone

		if qErr != nil || qRes.Status != AdminStatusQueued || !slices.Equal(qRes.Changed, []string{keyA}) {
			t.Fatalf("expected QueueImport success, got (%+v, %v)", qRes, qErr)
		}
		if !errors.Is(rErr, ErrConflict) {
			t.Fatalf("expected ErrConflict for conflicting RevokeAccess, got (%+v, %v)", rRes, rErr)
		}

		afterA := readSessionSnapshot(t, ctx, h.store, keyA)
		afterB := readSessionSnapshot(t, ctx, h.store, keyB)
		if afterA.BodyState != BodyStateQueued || afterA.AccessDecision != AccessDecisionApproved || afterA.JobState != "queued" {
			t.Fatalf("expected keyA queued/approved, got %+v", afterA)
		}
		if afterB != beforeB {
			t.Fatalf("rejected RevokeAccess leaked SQLite mutation on keyB: before=%+v after=%+v", beforeB, afterB)
		}
	})

	t.Run("unhooked_race_strictly_one_wins_with_zero_leaked_mutation", func(t *testing.T) {
		h := newTestHarness(t)
		ctx := context.Background()

		ws := filepath.Join(h.homeDir, "ws-admin-clash-race")
		if err := os.MkdirAll(ws, 0o700); err != nil {
			t.Fatalf("mkdir ws: %v", err)
		}
		h.deps.Policy.AutoTrackActive = false

		const rounds = 12
		keysA := make([]string, rounds)
		keysB := make([]string, rounds)
		for i := 0; i < rounds; i++ {
			keysA[i] = seedAdminTestSession(t, h, ws, fmt.Sprintf("f2000000-0000-4000-8000-%012d", i*2))
			keysB[i] = seedAdminTestSession(t, h, ws, fmt.Sprintf("f2000000-0000-4000-8000-%012d", i*2+1))
		}
		if _, err := h.catalog.Refresh(ctx); err != nil {
			t.Fatalf("Refresh: %v", err)
		}
		if _, err := h.admin.QueueImport(ctx, "req-seed-race-keyB", keysB); err != nil {
			t.Fatalf("seed keysB: %v", err)
		}

		for i := 0; i < rounds; i++ {
			keyA := keysA[i]
			keyB := keysB[i]
			beforeA := readSessionSnapshot(t, ctx, h.store, keyA)
			beforeB := readSessionSnapshot(t, ctx, h.store, keyB)
			reqID := fmt.Sprintf("req-clash-race-%d", i)

			// Exercise both same-Admin and cross-Admin-on-same-Store contention.
			adminA := h.admin
			adminB := h.admin
			if i%2 == 1 {
				adminB = NewAdmin(h.deps)
			}

			start := make(chan struct{})
			var (
				qRes AdminBatchResult
				qErr error
				rRes AdminBatchResult
				rErr error
				wg   sync.WaitGroup
			)
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				qRes, qErr = adminA.QueueImport(ctx, reqID, []string{keyA})
			}()
			go func() {
				defer wg.Done()
				<-start
				rRes, rErr = adminB.RevokeAccess(ctx, reqID, []string{keyB})
			}()
			close(start)
			wg.Wait()

			afterA := readSessionSnapshot(t, ctx, h.store, keyA)
			afterB := readSessionSnapshot(t, ctx, h.store, keyB)

			switch {
			case qErr == nil && errors.Is(rErr, ErrConflict):
				if qRes.Status != AdminStatusQueued || !slices.Equal(qRes.Changed, []string{keyA}) {
					t.Fatalf("round %d: unexpected winning QueueImport result: %+v", i, qRes)
				}
				if afterA.BodyState != BodyStateQueued || afterA.AccessDecision != AccessDecisionApproved {
					t.Fatalf("round %d: keyA not queued after QueueImport win: %+v", i, afterA)
				}
				if afterB != beforeB {
					t.Fatalf("round %d: rejected RevokeAccess leaked mutation on keyB: before=%+v after=%+v", i, beforeB, afterB)
				}
			case rErr == nil && errors.Is(qErr, ErrConflict):
				if rRes.Status != AdminStatusRevoked || !slices.Equal(rRes.Changed, []string{keyB}) {
					t.Fatalf("round %d: unexpected winning RevokeAccess result: %+v", i, rRes)
				}
				if afterB.BodyState != BodyStateBlockedUnapproved || afterB.AccessDecision != AccessDecisionRevoked {
					t.Fatalf("round %d: keyB not revoked after RevokeAccess win: %+v", i, afterB)
				}
				if afterA != beforeA {
					t.Fatalf("round %d: rejected QueueImport leaked mutation on keyA: before=%+v after=%+v", i, beforeA, afterA)
				}
			default:
				t.Fatalf("round %d: expected strictly one success and one ErrConflict, got queue=(%+v, %v) revoke=(%+v, %v)",
					i, qRes, qErr, rRes, rErr)
			}
		}
	})
}

func TestAdminConcurrentIdenticalQueueImportReturnsQueuedWithoutConflict(t *testing.T) {
	t.Run("four_concurrent_identical_calls_and_ctx_cancel_waiter", func(t *testing.T) {
		h := newTestHarness(t)
		ctx := context.Background()

		ws := filepath.Join(h.homeDir, "ws-admin-same-det")
		if err := os.MkdirAll(ws, 0o700); err != nil {
			t.Fatalf("mkdir ws: %v", err)
		}
		h.deps.Policy.AutoTrackActive = false

		keyA := seedAdminTestSession(t, h, ws, "f3000000-0000-4000-8000-000000000001")
		if _, err := h.catalog.Refresh(ctx); err != nil {
			t.Fatalf("Refresh: %v", err)
		}

		enteredLocate := make(chan struct{})
		releaseLocate := make(chan struct{})
		var locateCalls atomic.Int32
		h.deps.GitProbe = &hookGitProbe{
			GitProbe: repo.DefaultGitProbe{},
			onLocate: func(_ context.Context, _ string) {
				if locateCalls.Add(1) == 1 {
					close(enteredLocate)
					<-releaseLocate
				}
			},
		}

		const reqID = "req-same-x4-det"
		const workers = 4
		results := make([]AdminBatchResult, workers)
		errs := make([]error, workers)
		var wg sync.WaitGroup

		// Launch caller 0 and pause it mid-flight before SQLite commit.
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[0], errs[0] = h.admin.QueueImport(ctx, reqID, []string{keyA})
		}()
		<-enteredLocate

		// Launch a waiter with a cancelable ctx and verify it aborts cleanly without affecting the owner.
		cancelCtx, cancel := context.WithCancel(ctx)
		cancelDone := make(chan error, 1)
		go func() {
			_, err := h.admin.QueueImport(cancelCtx, reqID, []string{keyA})
			cancelDone <- err
		}()
		time.Sleep(15 * time.Millisecond)
		cancel()
		if err := <-cancelDone; !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled for canceled waiter, got %v", err)
		}

		// Launch callers 1..3 (including normalized duplicate keys) while caller 0 is still in-flight.
		for i := 1; i < workers; i++ {
			idx := i
			wg.Add(1)
			go func() {
				defer wg.Done()
				keys := []string{keyA}
				if idx == workers-1 {
					keys = []string{keyA, keyA}
				}
				results[idx], errs[idx] = h.admin.QueueImport(ctx, reqID, keys)
			}()
		}
		time.Sleep(25 * time.Millisecond)

		close(releaseLocate)
		wg.Wait()

		if got := locateCalls.Load(); got != 1 {
			t.Fatalf("expected queueOne/LocateWorkspace to execute strictly once via singleflight, got %d", got)
		}

		replayedCount := 0
		for i := 0; i < workers; i++ {
			if errs[i] != nil {
				t.Fatalf("caller %d got unexpected error: %v", i, errs[i])
			}
			if results[i].Status != AdminStatusQueued ||
				!slices.Equal(results[i].Changed, []string{keyA}) ||
				len(results[i].Unavailable) != 0 ||
				len(results[i].Remaining) != 0 {
				t.Fatalf("caller %d got unexpected result: %+v", i, results[i])
			}
			if results[i].Replayed {
				replayedCount++
			}
		}
		if replayedCount != workers-1 {
			t.Fatalf("expected %d replayed results and 1 original, got %d replayed", workers-1, replayedCount)
		}
	})

	t.Run("unhooked_four_way_and_cross_instance_retries", func(t *testing.T) {
		h := newTestHarness(t)
		ctx := context.Background()

		ws := filepath.Join(h.homeDir, "ws-admin-same-race")
		if err := os.MkdirAll(ws, 0o700); err != nil {
			t.Fatalf("mkdir ws: %v", err)
		}
		h.deps.Policy.AutoTrackActive = false

		const rounds = 10
		keys := make([]string, rounds)
		for i := 0; i < rounds; i++ {
			keys[i] = seedAdminTestSession(t, h, ws, fmt.Sprintf("f4000000-0000-4000-8000-%012d", i))
		}
		if _, err := h.catalog.Refresh(ctx); err != nil {
			t.Fatalf("Refresh: %v", err)
		}

		for i := 0; i < rounds; i++ {
			reqID := fmt.Sprintf("req-same-x4-round-%d", i)
			key := keys[i]
			const workers = 4
			results := make([]AdminBatchResult, workers)
			errs := make([]error, workers)
			start := make(chan struct{})
			var wg sync.WaitGroup
			for w := 0; w < workers; w++ {
				idx := w
				adm := h.admin
				if i%2 == 1 && idx%2 == 1 {
					adm = NewAdmin(h.deps)
				}
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					results[idx], errs[idx] = adm.QueueImport(ctx, reqID, []string{key})
				}()
			}
			close(start)
			wg.Wait()

			for w := 0; w < workers; w++ {
				if errs[w] != nil {
					t.Fatalf("round %d worker %d unexpected error: %v", i, w, errs[w])
				}
				if results[w].Status != AdminStatusQueued || !slices.Equal(results[w].Changed, []string{key}) {
					t.Fatalf("round %d worker %d unexpected result: %+v", i, w, results[w])
				}
			}
		}
	})
}

func TestAdminCrossActionAuditCollisionFailsClosedWithoutMutation(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	ws := filepath.Join(h.homeDir, "ws-admin-cross-action")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}
	h.deps.Policy.AutoTrackActive = false

	keyA := seedAdminTestSession(t, h, ws, "f5000000-0000-4000-8000-000000000001")
	keyB := seedAdminTestSession(t, h, ws, "f5000000-0000-4000-8000-000000000002")
	if _, err := h.catalog.Refresh(ctx); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if res, err := h.admin.QueueImport(ctx, "req-seed-cross-keyB", []string{keyB}); err != nil || res.Status != AdminStatusQueued {
		t.Fatalf("seed keyB: (%+v, %v)", res, err)
	}

	// Pre-populate governance_audit_events with foreign actions, including non-object JSON payload.
	foreignEvents := []store.GovernanceAuditEvent{
		{
			AuditID:      "audit:cross-reload",
			RequestID:    "req-foreign-config-reload",
			Actor:        "cli_admin",
			Action:       "reload",
			TargetKind:   "config",
			TargetID:     "config.toml",
			OccurredAtUS: h.now.UnixMicro(),
			PayloadJSON:  `{"outcome":"applied"}`,
		},
		{
			AuditID:      "audit:cross-dream",
			RequestID:    "req-foreign-deep-dream",
			Actor:        "cli_admin",
			Action:       "trigger_deep_dream",
			TargetKind:   "deep_dream",
			TargetID:     "scope:global",
			OccurredAtUS: h.now.UnixMicro(),
			PayloadJSON:  `{"triggered":true}`,
		},
		{
			AuditID:      "audit:cross-recovery",
			RequestID:    "req-foreign-recovery-array",
			Actor:        "cli_admin",
			Action:       "request_recovery",
			TargetKind:   "recovery_bundle",
			TargetID:     "rec:1",
			OccurredAtUS: h.now.UnixMicro(),
			PayloadJSON:  `["non-object-payload"]`,
		},
	}
	if err := h.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, ev := range foreignEvents {
			if _, err := tx.InsertGovernanceAuditEvent(ev); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed foreign governance_audit_events: %v", err)
	}

	beforeA := readSessionSnapshot(t, ctx, h.store, keyA)
	beforeB := readSessionSnapshot(t, ctx, h.store, keyB)
	beforeAuditCount := countGovernanceAuditEvents(t, ctx, h.store)

	for _, ev := range foreignEvents {
		if res, err := h.admin.QueueImport(ctx, ev.RequestID, []string{keyA}); !errors.Is(err, ErrConflict) {
			t.Fatalf("QueueImport(%s) expected ErrConflict, got (%+v, %v)", ev.RequestID, res, err)
		}
		if res, err := h.admin.RevokeAccess(ctx, ev.RequestID, []string{keyB}); !errors.Is(err, ErrConflict) {
			t.Fatalf("RevokeAccess(%s) expected ErrConflict, got (%+v, %v)", ev.RequestID, res, err)
		}
	}

	if afterA := readSessionSnapshot(t, ctx, h.store, keyA); afterA != beforeA {
		t.Fatalf("cross-action collision mutated keyA: before=%+v after=%+v", beforeA, afterA)
	}
	if afterB := readSessionSnapshot(t, ctx, h.store, keyB); afterB != beforeB {
		t.Fatalf("cross-action collision mutated keyB: before=%+v after=%+v", beforeB, afterB)
	}
	if got := countGovernanceAuditEvents(t, ctx, h.store); got != beforeAuditCount {
		t.Fatalf("cross-action collision mutated governance_audit_events count: %d -> %d", beforeAuditCount, got)
	}

	// Mid-flight cross-action insertion right before QueueImport enters WithWriteTx
	// must still fail closed with ErrConflict and zero session/job mutation.
	const midFlightReqID = "req-foreign-midflight"
	var injected atomic.Bool
	h.deps.GitProbe = &hookGitProbe{
		GitProbe: repo.DefaultGitProbe{},
		onLocate: func(cbCtx context.Context, _ string) {
			if injected.CompareAndSwap(false, true) {
				err := h.store.WithWriteTx(cbCtx, func(tx *store.Tx) error {
					_, err := tx.InsertGovernanceAuditEvent(store.GovernanceAuditEvent{
						AuditID:      "audit:cross-midflight",
						RequestID:    midFlightReqID,
						Actor:        "cli_admin",
						Action:       "trigger_deep_dream",
						TargetKind:   "deep_dream",
						TargetID:     "scope:global",
						OccurredAtUS: h.now.UnixMicro(),
						PayloadJSON:  `{"triggered":true}`,
					})
					return err
				})
				if err != nil {
					t.Errorf("inject mid-flight foreign audit event: %v", err)
				}
			}
		},
	}

	if res, err := h.admin.QueueImport(ctx, midFlightReqID, []string{keyA}); !errors.Is(err, ErrConflict) {
		t.Fatalf("mid-flight cross-action QueueImport expected ErrConflict, got (%+v, %v)", res, err)
	}
	if afterA := readSessionSnapshot(t, ctx, h.store, keyA); afterA != beforeA {
		t.Fatalf("mid-flight cross-action collision mutated keyA: before=%+v after=%+v", beforeA, afterA)
	}
}
