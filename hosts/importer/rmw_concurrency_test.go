package importer

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"evertrace/hosts/adapter"
	"evertrace/hosts/repo"
	"evertrace/storage/store"
)

type hookGitProbe struct {
	repo.GitProbe
	onLocate func(ctx context.Context, cwd string)
}

func (p *hookGitProbe) LocateWorkspace(ctx context.Context, cwd string) (repo.WorkspaceGitLocation, error) {
	if p.onLocate != nil {
		p.onLocate(ctx, cwd)
	}
	return p.GitProbe.LocateWorkspace(ctx, cwd)
}

type hookHostAdapter struct {
	adapter.HostAdapter
	onTailScanCap    func()
	onClassifyRecord func(line []byte)
}

func (a *hookHostAdapter) TailScanCap() int64 {
	if a.onTailScanCap != nil {
		a.onTailScanCap()
	}
	return a.HostAdapter.TailScanCap()
}

func (a *hookHostAdapter) ClassifyRecord(line []byte) (adapter.ClassifiedRecord, error) {
	if a.onClassifyRecord != nil {
		a.onClassifyRecord(line)
	}
	return a.HostAdapter.ClassifyRecord(line)
}

func assertRevokedSessionState(t *testing.T, ctx context.Context, st *store.Store, sourceKey string, minRevision int64) {
	t.Helper()
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(sourceKey, true)
		if err != nil {
			return fmt.Errorf("get session %s: %w", sourceKey, err)
		}
		if derefStr(s.AccessDecision) != AccessDecisionRevoked || s.BodyState != BodyStateBlockedUnapproved {
			return fmt.Errorf("revoked state violated: decision=%q body=%q", derefStr(s.AccessDecision), s.BodyState)
		}
		if s.Revision < minRevision {
			return fmt.Errorf("revision regressed: %d < %d", s.Revision, minRevision)
		}
		if meta := decodeSessionMetadata(s.MetadataJSON); meta.ProspectiveOrigin != nil && !meta.ProspectiveOrigin.Closed {
			return fmt.Errorf("prospective_origin reopened: %+v", meta.ProspectiveOrigin)
		}
		if s.ProspectiveOriginClosed != nil && !*s.ProspectiveOriginClosed {
			return fmt.Errorf("prospective_origin_closed=false")
		}
		j, err := rx.LatestJobByIdempotencyKey(JobKindSessionImport, sessionImportIdempotencyKey(sourceKey))
		if err != nil && err != store.ErrNotFound {
			return err
		}
		if isActiveJob(j) {
			return fmt.Errorf("revoked session has active job: %s", j.State)
		}
		return nil
	}); err != nil {
		t.Fatalf("revoked invariant violated: %v", err)
	}
}

func TestCatalogRMWDoesNotClobberConcurrentRevokeAccess(t *testing.T) {
	runCase := func(
		t *testing.T, name, tid string, importFirst bool,
		installHook func(h *testHarness, ws string, pause func()),
		runOp func(h *testHarness, ctx context.Context, path, ws string) error,
	) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			h := newTestHarness(t)
			ctx := context.Background()
			ws := h.mkdir(t, "ws-"+name)
			p := writeCodexRollout(t, h.codexRoot, "2026/06/01", tid, ws, nil,
				`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"initial"}}`,
			)
			obs := h.mustObserve(t, ObserveSourceReq{HostKind: adapter.HostCodex, SessionID: tid, TranscriptPath: p, Cwd: ws})
			if importFirst {
				if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
					t.Fatalf("initial import: %v", err)
				}
			}
			h.appendFile(t, p, `{"timestamp":"2026-06-01T10:00:02Z","type":"event_msg","payload":{"type":"user_message","message":"growth"}}`+"\n")

			inHook, release := make(chan struct{}), make(chan struct{})
			var armed atomic.Bool
			armed.Store(true)
			installHook(h, ws, func() {
				if armed.CompareAndSwap(true, false) {
					close(inHook)
					<-release
				}
			})

			errCh := make(chan error, 1)
			go func() { errCh <- runOp(h, ctx, p, ws) }()
			<-inHook

			revRes, err := h.admin.RevokeAccess(ctx, "req-revoke-"+name, []string{obs.SourceKey})
			if err != nil || revRes.Status != AdminStatusRevoked {
				close(release)
				t.Fatalf("RevokeAccess: (%+v, %v)", revRes, err)
			}
			revokedRev := h.getSession(t, obs.SourceKey, true).Revision
			close(release)
			if err := <-errCh; err != nil {
				t.Fatalf("%s error: %v", name, err)
			}
			assertRevokedSessionState(t, ctx, h.store, obs.SourceKey, revokedRev)
		})
	}

	runCase(t, "refresh", "e1000000-0000-4000-8000-000000000001", true,
		func(h *testHarness, ws string, pause func()) {
			h.deps.GitProbe = &hookGitProbe{GitProbe: repo.DefaultGitProbe{}, onLocate: func(_ context.Context, cwd string) {
				if cwd == ws {
					pause()
				}
			}}
		},
		func(h *testHarness, ctx context.Context, _, _ string) error {
			st, err := h.catalog.Refresh(ctx)
			if err == nil && st.Queued != 0 {
				return fmt.Errorf("Refresh queued %d for revoked session", st.Queued)
			}
			return err
		},
	)
	runCase(t, "refresh_active", "e2000000-0000-4000-8000-000000000001", true,
		func(h *testHarness, _ string, pause func()) {
			h.deps.Adapters[adapter.HostCodex] = &hookHostAdapter{HostAdapter: h.codexAd, onTailScanCap: pause}
		},
		func(h *testHarness, ctx context.Context, _, _ string) error {
			st, err := h.catalog.RefreshActive(ctx)
			if err == nil && st.Queued != 0 {
				return fmt.Errorf("RefreshActive queued %d for revoked session", st.Queued)
			}
			return err
		},
	)
	runCase(t, "observe_source", "e3000000-0000-4000-8000-000000000001", false,
		func(h *testHarness, ws string, pause func()) {
			h.deps.GitProbe = &hookGitProbe{GitProbe: repo.DefaultGitProbe{}, onLocate: func(_ context.Context, cwd string) {
				if cwd == ws {
					pause()
				}
			}}
		},
		func(h *testHarness, ctx context.Context, p, ws string) error {
			res, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
				HostKind: adapter.HostCodex, SessionID: "e3000000-0000-4000-8000-000000000001", TranscriptPath: p, Cwd: ws,
			})
			if err == nil && (res.Status != ObservePassive || res.Queued || res.BodyState != BodyStateBlockedUnapproved) {
				return fmt.Errorf("unexpected observe result after revoke: %+v", res)
			}
			return err
		},
	)
}

func TestImportWorkerDoesNotClobberOrCommitAfterConcurrentRevokeAccess(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()
	ws := h.mkdir(t, "ws-worker-revoke")

	tid := "e4000000-0000-4000-8000-000000000001"
	const marker = "MUST_NOT_BE_IMPORTED_AFTER_REVOKE"
	p := writeCodexRollout(t, h.codexRoot, "2026/06/01", tid, ws, nil,
		`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"`+marker+`"}}`,
	)
	obs := h.mustObserve(t, ObserveSourceReq{HostKind: adapter.HostCodex, SessionID: tid, TranscriptPath: p, Cwd: ws})
	if !obs.Queued {
		t.Fatalf("expected queued: %+v", obs)
	}

	inParse, release := make(chan struct{}), make(chan struct{})
	var armed atomic.Bool
	armed.Store(true)
	h.deps.Adapters[adapter.HostCodex] = &hookHostAdapter{
		HostAdapter: h.codexAd,
		onClassifyRecord: func(line []byte) {
			if strings.Contains(string(line), marker) && armed.CompareAndSwap(true, false) {
				close(inParse)
				<-release
			}
		},
	}

	errCh := make(chan error, 1)
	go func() { _, err := h.worker.ProcessQueuedOnce(ctx, 4); errCh <- err }()
	<-inParse

	revRes, err := h.admin.RevokeAccess(ctx, "req-revoke-worker", []string{obs.SourceKey})
	if err != nil || revRes.Status != AdminStatusRevoked {
		close(release)
		t.Fatalf("RevokeAccess: (%+v, %v)", revRes, err)
	}
	revokedRev := h.getSession(t, obs.SourceKey, true).Revision
	close(release)
	if err := <-errCh; err != nil {
		t.Fatalf("ProcessQueuedOnce error: %v", err)
	}

	assertRevokedSessionState(t, ctx, h.store, obs.SourceKey, revokedRev)
	if recs := h.listRecords(t, obs.SourceKey); len(recs) != 0 {
		t.Fatalf("expected ZERO source_records after revoke, got %d", len(recs))
	}
	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, _ := rx.GetSession(obs.SourceKey, true)
		if wm, err := loadWatermarkForSession(rx.Conn(), *s); err != nil || wm != nil {
			return fmt.Errorf("expected nil watermark, got (%+v, %v)", wm, err)
		}
		j, err := rx.LatestJobByIdempotencyKey(JobKindSessionImport, sessionImportIdempotencyKey(obs.SourceKey))
		if err != nil || j.State != "failed" || !strings.Contains(derefStr(j.TerminalJSON), "revoked") {
			return fmt.Errorf("expected failed(revoked) job, got (%+v, %v)", j, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify zero post-revoke commits: %v", err)
	}
}

func TestCatalogRefreshPreservesConcurrentImportCompletionAndQueueImport(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	wsA := h.mkdir(t, "ws-refresh-import")
	tidA := "e5000000-0000-4000-8000-000000000001"
	pA := writeCodexRollout(t, h.codexRoot, "2026/06/01", tidA, wsA, nil,
		`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"concurrent import"}}`,
	)
	obsA := h.mustObserve(t, ObserveSourceReq{HostKind: adapter.HostCodex, SessionID: tidA, TranscriptPath: pA, Cwd: wsA})

	pauseOnLocate := func(ws string) (chan struct{}, chan struct{}) {
		in, rel := make(chan struct{}), make(chan struct{})
		var armed atomic.Bool
		armed.Store(true)
		h.deps.GitProbe = &hookGitProbe{GitProbe: repo.DefaultGitProbe{}, onLocate: func(_ context.Context, cwd string) {
			if cwd == ws && armed.CompareAndSwap(true, false) {
				close(in)
				<-rel
			}
		}}
		return in, rel
	}

	inA, relA := pauseOnLocate(wsA)
	stCh := make(chan RefreshStats, 1)
	errCh := make(chan error, 1)
	go func() { st, err := h.catalog.Refresh(ctx); stCh <- st; errCh <- err }()

	<-inA
	if n, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil || n != 1 {
		close(relA)
		t.Fatalf("ProcessQueuedOnce A: (%d, %v)", n, err)
	}
	importedRevA := h.getSession(t, obsA.SourceKey, false).Revision
	close(relA)
	if err := <-errCh; err != nil {
		t.Fatalf("Refresh A: %v", err)
	}
	if stA := <-stCh; stA.Queued != 0 {
		t.Fatalf("Refresh re-queued already imported session: %+v", stA)
	}
	if s := h.getSession(t, obsA.SourceKey, false); s.BodyState != BodyStateImported || s.Revision <= importedRevA {
		t.Fatalf("Case A violated: body=%s rev=%d (want >%d)", s.BodyState, s.Revision, importedRevA)
	}

	h.deps.Policy.AutoTrackActive = false
	wsB := h.mkdir(t, "ws-refresh-queue")
	tidB := "e5000000-0000-4000-8000-000000000002"
	writeCodexRollout(t, h.codexRoot, "2026/06/01", tidB, wsB, nil,
		`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"concurrent queue"}}`,
	)
	keyB := fmt.Sprintf("session-rollout:%s:%s", tidB, tidB)
	h.deps.GitProbe = repo.DefaultGitProbe{}
	if _, err := h.catalog.Refresh(ctx); err != nil {
		t.Fatalf("seed Refresh B: %v", err)
	}

	inB, relB := pauseOnLocate(wsB)
	go func() { _, err := h.catalog.Refresh(ctx); errCh <- err }()
	<-inB
	if qRes, err := h.admin.QueueImport(ctx, "req-queue-during-refresh", []string{keyB}); err != nil || qRes.Status != AdminStatusQueued {
		close(relB)
		t.Fatalf("QueueImport B: (%+v, %v)", qRes, err)
	}
	queuedRevB := h.getSession(t, keyB, false).Revision
	close(relB)
	if err := <-errCh; err != nil {
		t.Fatalf("Refresh B: %v", err)
	}
	if s := h.getSession(t, keyB, false); derefStr(s.AccessDecision) != AccessDecisionApproved ||
		s.BodyState != BodyStateQueued || s.Revision <= queuedRevB {
		t.Fatalf("Case B violated: dec=%q body=%s rev=%d", derefStr(s.AccessDecision), s.BodyState, s.Revision)
	}
}

func TestConcurrentCatalogWorkerAdminRevokeRaceStress(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()
	ws := h.mkdir(t, "ws-stress-revoke")

	for i := 0; i < 12; i++ {
		tid := fmt.Sprintf("e6000000-0000-4000-8000-%012d", i)
		p := writeCodexRollout(t, h.codexRoot, "2026/06/01", tid, ws, nil,
			fmt.Sprintf(`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"stress-%d-line1"}}`, i),
		)
		obs := h.mustObserve(t, ObserveSourceReq{HostKind: adapter.HostCodex, SessionID: tid, TranscriptPath: p, Cwd: ws})
		h.appendFile(t, p, fmt.Sprintf(
			`{"timestamp":"2026-06-01T10:00:02Z","type":"event_msg","payload":{"type":"user_message","message":"stress-%d-line2"}}`+"\n", i,
		))

		var wg sync.WaitGroup
		var revRes AdminBatchResult
		var revErr error
		wg.Add(4)
		go func() { defer wg.Done(); _, _ = h.catalog.Refresh(ctx) }()
		go func() { defer wg.Done(); _, _ = h.catalog.RefreshActive(ctx) }()
		go func() { defer wg.Done(); _, _ = h.worker.ProcessQueuedOnce(ctx, 4) }()
		go func() {
			defer wg.Done()
			revRes, revErr = h.admin.RevokeAccess(ctx, fmt.Sprintf("req-stress-revoke-%d", i), []string{obs.SourceKey})
		}()
		wg.Wait()

		if revErr != nil || revRes.Status != AdminStatusRevoked {
			t.Fatalf("iter %d RevokeAccess: (%+v, %v)", i, revRes, revErr)
		}
		assertRevokedSessionState(t, ctx, h.store, obs.SourceKey, 1)
	}
}
