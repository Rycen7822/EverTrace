package importer

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"evertrace/hosts/repo"
	"evertrace/storage/store"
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
	h := newTestHarness(t)
	ctx := context.Background()
	ws := h.mkdir(t, "ws-admin-clash")
	h.deps.Policy.AutoTrackActive = false

	const rounds = 8
	keysA, keysB := make([]string, rounds), make([]string, rounds)
	for i := 0; i < rounds; i++ {
		keysA[i] = seedAdminTestSession(t, h, ws, fmt.Sprintf("f2000000-0000-4000-8000-%012d", i*2))
		keysB[i] = seedAdminTestSession(t, h, ws, fmt.Sprintf("f2000000-0000-4000-8000-%012d", i*2+1))
	}
	if _, err := h.catalog.Refresh(ctx); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if _, err := h.admin.QueueImport(ctx, "req-seed-keyB", keysB); err != nil {
		t.Fatalf("seed keysB: %v", err)
	}

	for i := 0; i < rounds; i++ {
		keyA, keyB := keysA[i], keysB[i]
		beforeA := readSessionSnapshot(t, ctx, h.store, keyA)
		beforeB := readSessionSnapshot(t, ctx, h.store, keyB)
		reqID := fmt.Sprintf("req-clash-%d", i)
		adminB := h.admin
		if i%2 == 1 {
			adminB = NewAdmin(h.deps)
		}

		start := make(chan struct{})
		var qRes, rRes AdminBatchResult
		var qErr, rErr error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); <-start; qRes, qErr = h.admin.QueueImport(ctx, reqID, []string{keyA}) }()
		go func() { defer wg.Done(); <-start; rRes, rErr = adminB.RevokeAccess(ctx, reqID, []string{keyB}) }()
		close(start)
		wg.Wait()

		afterA := readSessionSnapshot(t, ctx, h.store, keyA)
		afterB := readSessionSnapshot(t, ctx, h.store, keyB)
		switch {
		case qErr == nil && errors.Is(rErr, ErrConflict):
			if qRes.Status != AdminStatusQueued || !slices.Equal(qRes.Changed, []string{keyA}) || afterB != beforeB {
				t.Fatalf("round %d queue-win violation: res=%+v afterB=%+v beforeB=%+v", i, qRes, afterB, beforeB)
			}
		case rErr == nil && errors.Is(qErr, ErrConflict):
			if rRes.Status != AdminStatusRevoked || !slices.Equal(rRes.Changed, []string{keyB}) || afterA != beforeA {
				t.Fatalf("round %d revoke-win violation: res=%+v afterA=%+v beforeA=%+v", i, rRes, afterA, beforeA)
			}
		default:
			t.Fatalf("round %d expected 1 win + 1 ErrConflict, got q=(%+v,%v) r=(%+v,%v)", i, qRes, qErr, rRes, rErr)
		}
	}
}

func TestAdminConcurrentIdenticalQueueImportReturnsQueuedWithoutConflict(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()
	ws := h.mkdir(t, "ws-admin-same")
	h.deps.Policy.AutoTrackActive = false

	const rounds = 6
	keys := make([]string, rounds)
	for i := 0; i < rounds; i++ {
		keys[i] = seedAdminTestSession(t, h, ws, fmt.Sprintf("f4000000-0000-4000-8000-%012d", i))
	}
	if _, err := h.catalog.Refresh(ctx); err != nil {
		t.Fatalf("Refresh: %v", err)
	}

	for i := 0; i < rounds; i++ {
		const workers = 4
		reqID, key := fmt.Sprintf("req-same-round-%d", i), keys[i]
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

		replayed := 0
		for w := 0; w < workers; w++ {
			if errs[w] != nil || results[w].Status != AdminStatusQueued || !slices.Equal(results[w].Changed, []string{key}) {
				t.Fatalf("round %d worker %d unexpected (%+v, %v)", i, w, results[w], errs[w])
			}
			if results[w].Replayed {
				replayed++
			}
		}
		if replayed != workers-1 {
			t.Fatalf("round %d expected %d replayed, got %d", i, workers-1, replayed)
		}
	}
}

func TestAdminCrossActionAuditCollisionFailsClosedWithoutMutation(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()
	ws := h.mkdir(t, "ws-admin-cross")
	h.deps.Policy.AutoTrackActive = false

	keyA := seedAdminTestSession(t, h, ws, "f5000000-0000-4000-8000-000000000001")
	keyB := seedAdminTestSession(t, h, ws, "f5000000-0000-4000-8000-000000000002")
	if _, err := h.catalog.Refresh(ctx); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if res, err := h.admin.QueueImport(ctx, "req-seed-cross-B", []string{keyB}); err != nil || res.Status != AdminStatusQueued {
		t.Fatalf("seed keyB: (%+v, %v)", res, err)
	}

	foreignEvents := []store.GovernanceAuditEvent{
		{
			AuditID: "audit:cross-reload", RequestID: "req-foreign-reload", Actor: "cli_admin",
			Action: "reload", TargetKind: "config", TargetID: "config.toml",
			OccurredAtUS: h.now.UnixMicro(), PayloadJSON: `{"outcome":"applied"}`,
		},
		{
			AuditID: "audit:cross-dream", RequestID: "req-foreign-dream", Actor: "cli_admin",
			Action: "trigger_deep_dream", TargetKind: "deep_dream", TargetID: "scope:global",
			OccurredAtUS: h.now.UnixMicro(), PayloadJSON: `{"triggered":true}`,
		},
		{
			AuditID: "audit:cross-array", RequestID: "req-foreign-array", Actor: "cli_admin",
			Action: "other", TargetKind: "other", TargetID: "x",
			OccurredAtUS: h.now.UnixMicro(), PayloadJSON: `["non-object"]`,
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
		t.Fatalf("seed foreign audit: %v", err)
	}

	beforeA := readSessionSnapshot(t, ctx, h.store, keyA)
	beforeB := readSessionSnapshot(t, ctx, h.store, keyB)
	beforeCount := countGovernanceAuditEvents(t, ctx, h.store)

	for _, ev := range foreignEvents {
		if _, err := h.admin.QueueImport(ctx, ev.RequestID, []string{keyA}); !errors.Is(err, ErrConflict) {
			t.Fatalf("QueueImport(%s) want ErrConflict, got %v", ev.RequestID, err)
		}
		if _, err := h.admin.RevokeAccess(ctx, ev.RequestID, []string{keyB}); !errors.Is(err, ErrConflict) {
			t.Fatalf("RevokeAccess(%s) want ErrConflict, got %v", ev.RequestID, err)
		}
	}
	if readSessionSnapshot(t, ctx, h.store, keyA) != beforeA ||
		readSessionSnapshot(t, ctx, h.store, keyB) != beforeB ||
		countGovernanceAuditEvents(t, ctx, h.store) != beforeCount {
		t.Fatalf("cross-action collision leaked state")
	}

	const midReqID = "req-foreign-midflight"
	var injected atomic.Bool
	h.deps.GitProbe = &hookGitProbe{
		GitProbe: repo.DefaultGitProbe{},
		onLocate: func(cbCtx context.Context, _ string) {
			if injected.CompareAndSwap(false, true) {
				_ = h.store.WithWriteTx(cbCtx, func(tx *store.Tx) error {
					_, err := tx.InsertGovernanceAuditEvent(store.GovernanceAuditEvent{
						AuditID: "audit:cross-midflight", RequestID: midReqID, Actor: "cli_admin",
						Action: "trigger_deep_dream", TargetKind: "deep_dream", TargetID: "scope:global",
						OccurredAtUS: h.now.UnixMicro(), PayloadJSON: `{"triggered":true}`,
					})
					return err
				})
			}
		},
	}
	if _, err := h.admin.QueueImport(ctx, midReqID, []string{keyA}); !errors.Is(err, ErrConflict) {
		t.Fatalf("mid-flight collision want ErrConflict, got %v", err)
	}
	if readSessionSnapshot(t, ctx, h.store, keyA) != beforeA {
		t.Fatalf("mid-flight collision mutated keyA")
	}
}
