package importer

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"evertrace/internal/adapter"
	"evertrace/internal/repo"
	"evertrace/internal/store"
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
		if derefStr(s.AccessDecision) != AccessDecisionRevoked {
			return fmt.Errorf("revoked session resurrected: access_decision=%q (want %q), body_state=%q",
				derefStr(s.AccessDecision), AccessDecisionRevoked, s.BodyState)
		}
		if s.BodyState != BodyStateBlockedUnapproved {
			return fmt.Errorf("revoked session body_state=%q, want %q", s.BodyState, BodyStateBlockedUnapproved)
		}
		if s.Revision < minRevision {
			return fmt.Errorf("session revision regressed: got %d, want >= %d", s.Revision, minRevision)
		}
		meta := decodeSessionMetadata(s.MetadataJSON)
		if meta.ProspectiveOrigin != nil && !meta.ProspectiveOrigin.Closed {
			return fmt.Errorf("revoked session prospective_origin reopened: %+v", meta.ProspectiveOrigin)
		}
		if s.ProspectiveOriginClosed != nil && !*s.ProspectiveOriginClosed {
			return fmt.Errorf("revoked session prospective_origin_closed=false, want true")
		}
		j, err := rx.LatestJobByIdempotencyKey(JobKindSessionImport, sessionImportIdempotencyKey(sourceKey))
		if err != nil && err != store.ErrNotFound {
			return err
		}
		if j != nil && (j.State == "queued" || j.State == "leased") {
			return fmt.Errorf("revoked session has active session_import_v1 job: state=%s job_id=%s", j.State, j.JobID)
		}
		return nil
	}); err != nil {
		t.Fatalf("revoked invariant violated: %v", err)
	}
}

func TestCatalogRefreshDoesNotClobberConcurrentRevokeAccess(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	ws := filepath.Join(h.homeDir, "ws-refresh-revoke")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}

	tid := "e1000000-0000-4000-8000-000000000001"
	p := writeCodexRollout(t, h.codexRoot, "2026/06/01", tid, ws, nil,
		`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"initial msg"}}`,
	)
	obs, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostCodex,
		SessionID:      tid,
		TranscriptPath: p,
		Cwd:            ws,
	})
	if err != nil || obs.Status != ObserveTracked {
		t.Fatalf("ObserveSource: (%+v, %v)", obs, err)
	}
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("initial import: %v", err)
	}

	// Append a complete newline-terminated record so Refresh sees file growth and wants to auto-queue.
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open rollout append: %v", err)
	}
	if _, err := f.WriteString(
		`{"timestamp":"2026-06-01T10:00:02Z","type":"event_msg","payload":{"type":"user_message","message":"appended before revoke"}}` + "\n",
	); err != nil {
		_ = f.Close()
		t.Fatalf("append rollout: %v", err)
	}
	_ = f.Close()

	// Deterministically pause CatalogService.Refresh AFTER WithReadTx and BEFORE WithWriteTx!
	inProbe := make(chan struct{})
	releaseProbe := make(chan struct{})
	var armed atomic.Bool
	armed.Store(true)
	h.deps.GitProbe = &hookGitProbe{
		GitProbe: repo.DefaultGitProbe{},
		onLocate: func(_ context.Context, cwd string) {
			if cwd == ws && armed.CompareAndSwap(true, false) {
				close(inProbe)
				<-releaseProbe
			}
		},
	}

	refreshErrCh := make(chan error, 1)
	refreshStatsCh := make(chan RefreshStats, 1)
	go func() {
		st, err := h.catalog.Refresh(ctx)
		refreshStatsCh <- st
		refreshErrCh <- err
	}()

	<-inProbe

	// Run Admin.RevokeAccess while Refresh holds stale unrevoked snapshot.
	revRes, err := h.admin.RevokeAccess(ctx, "req-revoke-during-refresh", []string{obs.SourceKey})
	if err != nil || revRes.Status != AdminStatusRevoked {
		close(releaseProbe)
		t.Fatalf("RevokeAccess: (%+v, %v)", revRes, err)
	}
	var revokedRev int64
	_ = h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(obs.SourceKey, true)
		if err == nil {
			revokedRev = s.Revision
		}
		return err
	})

	close(releaseProbe)
	if err := <-refreshErrCh; err != nil {
		t.Fatalf("Refresh error: %v", err)
	}
	st := <-refreshStatsCh
	if st.Queued != 0 {
		t.Fatalf("Refresh MUST NOT enqueue session_import_v1 for revoked session, got Queued=%d", st.Queued)
	}

	assertRevokedSessionState(t, ctx, h.store, obs.SourceKey, revokedRev)
}

func TestCatalogRefreshActiveDoesNotClobberConcurrentRevokeAccess(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	ws := filepath.Join(h.homeDir, "ws-active-revoke")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}

	tid := "e2000000-0000-4000-8000-000000000001"
	p := writeCodexRollout(t, h.codexRoot, "2026/06/01", tid, ws, nil,
		`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"initial active"}}`,
	)
	obs, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostCodex,
		SessionID:      tid,
		TranscriptPath: p,
		Cwd:            ws,
	})
	if err != nil || obs.Status != ObserveTracked {
		t.Fatalf("ObserveSource: (%+v, %v)", obs, err)
	}
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("initial import: %v", err)
	}

	f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open rollout append: %v", err)
	}
	if _, err := f.WriteString(
		`{"timestamp":"2026-06-01T10:00:02Z","type":"event_msg","payload":{"type":"user_message","message":"active growth before revoke"}}` + "\n",
	); err != nil {
		_ = f.Close()
		t.Fatalf("append rollout: %v", err)
	}
	_ = f.Close()

	// Pause RefreshActive inside TailScanCap() AFTER WithReadTx and BEFORE WithWriteTx.
	inTail := make(chan struct{})
	releaseTail := make(chan struct{})
	var armed atomic.Bool
	armed.Store(true)
	h.deps.Adapters[adapter.HostCodex] = &hookHostAdapter{
		HostAdapter: h.codexAd,
		onTailScanCap: func() {
			if armed.CompareAndSwap(true, false) {
				close(inTail)
				<-releaseTail
			}
		},
	}

	errCh := make(chan error, 1)
	statsCh := make(chan RefreshStats, 1)
	go func() {
		st, err := h.catalog.RefreshActive(ctx)
		statsCh <- st
		errCh <- err
	}()

	<-inTail

	revRes, err := h.admin.RevokeAccess(ctx, "req-revoke-during-refresh-active", []string{obs.SourceKey})
	if err != nil || revRes.Status != AdminStatusRevoked {
		close(releaseTail)
		t.Fatalf("RevokeAccess: (%+v, %v)", revRes, err)
	}
	var revokedRev int64
	_ = h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(obs.SourceKey, true)
		if err == nil {
			revokedRev = s.Revision
		}
		return err
	})

	close(releaseTail)
	if err := <-errCh; err != nil {
		t.Fatalf("RefreshActive error: %v", err)
	}
	st := <-statsCh
	if st.Queued != 0 {
		t.Fatalf("RefreshActive MUST NOT enqueue session_import_v1 for revoked session, got Queued=%d", st.Queued)
	}

	assertRevokedSessionState(t, ctx, h.store, obs.SourceKey, revokedRev)
}

func TestCatalogObserveSourceDoesNotClobberConcurrentRevokeAccess(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	ws := filepath.Join(h.homeDir, "ws-observe-revoke")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}

	tid := "e3000000-0000-4000-8000-000000000001"
	p := writeCodexRollout(t, h.codexRoot, "2026/06/01", tid, ws, nil,
		`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"observe initial"}}`,
	)
	obs1, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostCodex,
		SessionID:      tid,
		TranscriptPath: p,
		Cwd:            ws,
	})
	if err != nil || obs1.Status != ObserveTracked {
		t.Fatalf("initial ObserveSource: (%+v, %v)", obs1, err)
	}

	// Append new line so second ObserveSource misses short-circuit and enters discoverWorkspace.
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open rollout append: %v", err)
	}
	if _, err := f.WriteString(
		`{"timestamp":"2026-06-01T10:00:02Z","type":"event_msg","payload":{"type":"user_message","message":"observe second hook"}}` + "\n",
	); err != nil {
		_ = f.Close()
		t.Fatalf("append rollout: %v", err)
	}
	_ = f.Close()

	inProbe := make(chan struct{})
	releaseProbe := make(chan struct{})
	var armed atomic.Bool
	armed.Store(true)
	h.deps.GitProbe = &hookGitProbe{
		GitProbe: repo.DefaultGitProbe{},
		onLocate: func(_ context.Context, cwd string) {
			if cwd == ws && armed.CompareAndSwap(true, false) {
				close(inProbe)
				<-releaseProbe
			}
		},
	}

	resCh := make(chan ObserveSourceResult, 1)
	errCh := make(chan error, 1)
	go func() {
		res, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
			HostKind:       adapter.HostCodex,
			SessionID:      tid,
			TranscriptPath: p,
			Cwd:            ws,
		})
		resCh <- res
		errCh <- err
	}()

	<-inProbe

	revRes, err := h.admin.RevokeAccess(ctx, "req-revoke-during-observe", []string{obs1.SourceKey})
	if err != nil || revRes.Status != AdminStatusRevoked {
		close(releaseProbe)
		t.Fatalf("RevokeAccess: (%+v, %v)", revRes, err)
	}
	var revokedRev int64
	_ = h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(obs1.SourceKey, true)
		if err == nil {
			revokedRev = s.Revision
		}
		return err
	})

	close(releaseProbe)
	if err := <-errCh; err != nil {
		t.Fatalf("ObserveSource error: %v", err)
	}
	obs2 := <-resCh
	if obs2.Status != ObservePassive || obs2.Queued || obs2.BodyState != BodyStateBlockedUnapproved {
		t.Fatalf("expected passive non-queued blocked_unapproved after concurrent revoke, got %+v", obs2)
	}

	assertRevokedSessionState(t, ctx, h.store, obs1.SourceKey, revokedRev)
}

func TestImportWorkerDoesNotClobberOrCommitAfterConcurrentRevokeAccess(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	ws := filepath.Join(h.homeDir, "ws-worker-revoke")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}

	tid := "e4000000-0000-4000-8000-000000000001"
	secretAfterRevoke := "MUST_NOT_BE_IMPORTED_AFTER_REVOKE"
	p := writeCodexRollout(t, h.codexRoot, "2026/06/01", tid, ws, nil,
		`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"`+secretAfterRevoke+`"}}`,
	)
	obs, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostCodex,
		SessionID:      tid,
		TranscriptPath: p,
		Cwd:            ws,
	})
	if err != nil || !obs.Queued {
		t.Fatalf("ObserveSource: (%+v, %v)", obs, err)
	}

	// Pause ImportWorker mid-parse inside ClassifyRecord BEFORE WithWriteTx commits observations!
	inParse := make(chan struct{})
	releaseParse := make(chan struct{})
	var armed atomic.Bool
	armed.Store(true)
	h.deps.Adapters[adapter.HostCodex] = &hookHostAdapter{
		HostAdapter: h.codexAd,
		onClassifyRecord: func(line []byte) {
			if strings.Contains(string(line), secretAfterRevoke) && armed.CompareAndSwap(true, false) {
				close(inParse)
				<-releaseParse
			}
		},
	}

	errCh := make(chan error, 1)
	go func() {
		_, err := h.worker.ProcessQueuedOnce(ctx, 4)
		errCh <- err
	}()

	<-inParse

	// Revoke while ImportWorker is actively parsing the transcript!
	revRes, err := h.admin.RevokeAccess(ctx, "req-revoke-during-worker", []string{obs.SourceKey})
	if err != nil || revRes.Status != AdminStatusRevoked {
		close(releaseParse)
		t.Fatalf("RevokeAccess: (%+v, %v)", revRes, err)
	}
	var revokedRev int64
	_ = h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(obs.SourceKey, true)
		if err == nil {
			revokedRev = s.Revision
		}
		return err
	})

	close(releaseParse)
	if err := <-errCh; err != nil {
		t.Fatalf("ProcessQueuedOnce error: %v", err)
	}

	// Verify session stayed revoked, job stayed failed(revoked), AND ZERO observations were committed!
	assertRevokedSessionState(t, ctx, h.store, obs.SourceKey, revokedRev)
	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(obs.SourceKey, true)
		if err != nil {
			return err
		}
		recs, _, err := rx.ListSourceArchiveRecords(store.SourceArchiveRecordsQuery{
			SourceInstanceID: obs.SourceKey,
			SourceRevision:   s.SourceRevision,
			Limit:            20,
		})
		if err != nil {
			return err
		}
		if len(recs) != 0 {
			return fmt.Errorf("expected ZERO source_records committed after revoke, got %d", len(recs))
		}
		wm, err := loadWatermarkForSession(rx.Conn(), *s)
		if err != nil {
			return err
		}
		if wm != nil {
			return fmt.Errorf("expected nil source_watermark after aborted revoked import, got %+v", wm)
		}
		j, err := rx.LatestJobByIdempotencyKey(JobKindSessionImport, sessionImportIdempotencyKey(obs.SourceKey))
		if err != nil {
			return err
		}
		if j.State != "failed" || !strings.Contains(derefStr(j.TerminalJSON), "revoked") {
			return fmt.Errorf("expected job to stay failed(revoked), got state=%s term=%v", j.State, j.TerminalJSON)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify zero post-revoke observations: %v", err)
	}
}

func TestCatalogRefreshPreservesConcurrentImportCompletionAndQueueImport(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	// Case A: ImportWorker finishes importing while CatalogService.Refresh holds a stale
	// pre-import snapshot -> Refresh MUST preserve BodyStateImported & NOT enqueue a duplicate job.
	wsA := filepath.Join(h.homeDir, "ws-refresh-import")
	if err := os.MkdirAll(wsA, 0o700); err != nil {
		t.Fatalf("mkdir wsA: %v", err)
	}
	tidA := "e5000000-0000-4000-8000-000000000001"
	pA := writeCodexRollout(t, h.codexRoot, "2026/06/01", tidA, wsA, nil,
		`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"concurrent import"}}`,
	)
	obsA, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostCodex,
		SessionID:      tidA,
		TranscriptPath: pA,
		Cwd:            wsA,
	})
	if err != nil || !obsA.Queued {
		t.Fatalf("ObserveSource A: (%+v, %v)", obsA, err)
	}

	inProbeA := make(chan struct{})
	releaseProbeA := make(chan struct{})
	var armedA atomic.Bool
	armedA.Store(true)
	h.deps.GitProbe = &hookGitProbe{
		GitProbe: repo.DefaultGitProbe{},
		onLocate: func(_ context.Context, cwd string) {
			if cwd == wsA && armedA.CompareAndSwap(true, false) {
				close(inProbeA)
				<-releaseProbeA
			}
		},
	}

	refreshErrA := make(chan error, 1)
	refreshStatsA := make(chan RefreshStats, 1)
	go func() {
		st, err := h.catalog.Refresh(ctx)
		refreshStatsA <- st
		refreshErrA <- err
	}()

	<-inProbeA
	if n, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil || n != 1 {
		close(releaseProbeA)
		t.Fatalf("ProcessQueuedOnce A: (%d, %v)", n, err)
	}
	var importedRevA int64
	_ = h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(obsA.SourceKey, false)
		if err == nil {
			importedRevA = s.Revision
		}
		return err
	})

	close(releaseProbeA)
	if err := <-refreshErrA; err != nil {
		t.Fatalf("Refresh A error: %v", err)
	}
	stA := <-refreshStatsA
	if stA.Queued != 0 {
		t.Fatalf("Refresh MUST NOT re-queue already imported session, got Queued=%d", stA.Queued)
	}
	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(obsA.SourceKey, false)
		if err != nil {
			return err
		}
		if s.BodyState != BodyStateImported {
			return fmt.Errorf("expected BodyStateImported preserved, got %s", s.BodyState)
		}
		if s.Revision <= importedRevA {
			return fmt.Errorf("expected monotonic revision > %d, got %d", importedRevA, s.Revision)
		}
		j, err := rx.LatestJobByIdempotencyKey(JobKindSessionImport, sessionImportIdempotencyKey(obsA.SourceKey))
		if err != nil {
			return err
		}
		if j.State != "succeeded" {
			return fmt.Errorf("expected latest job state=succeeded, got %s", j.State)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify Case A: %v", err)
	}

	// Case B: Admin.QueueImport approves & queues a NotImported session while Refresh holds a stale
	// unapproved snapshot -> Refresh MUST preserve AccessDecision=approved and BodyStateQueued!
	h.deps.Policy.AutoTrackActive = false
	wsB := filepath.Join(h.homeDir, "ws-refresh-queue")
	if err := os.MkdirAll(wsB, 0o700); err != nil {
		t.Fatalf("mkdir wsB: %v", err)
	}
	tidB := "e5000000-0000-4000-8000-000000000002"
	writeCodexRollout(t, h.codexRoot, "2026/06/01", tidB, wsB, nil,
		`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"concurrent queue"}}`,
	)
	keyB := fmt.Sprintf("session-rollout:%s:%s", tidB, tidB)
	h.deps.GitProbe = repo.DefaultGitProbe{}
	if _, err := h.catalog.Refresh(ctx); err != nil {
		t.Fatalf("seed Refresh B: %v", err)
	}

	inProbeB := make(chan struct{})
	releaseProbeB := make(chan struct{})
	var armedB atomic.Bool
	armedB.Store(true)
	h.deps.GitProbe = &hookGitProbe{
		GitProbe: repo.DefaultGitProbe{},
		onLocate: func(_ context.Context, cwd string) {
			if cwd == wsB && armedB.CompareAndSwap(true, false) {
				close(inProbeB)
				<-releaseProbeB
			}
		},
	}

	refreshErrB := make(chan error, 1)
	go func() {
		_, err := h.catalog.Refresh(ctx)
		refreshErrB <- err
	}()

	<-inProbeB
	qRes, err := h.admin.QueueImport(ctx, "req-queue-during-refresh", []string{keyB})
	if err != nil || qRes.Status != AdminStatusQueued {
		close(releaseProbeB)
		t.Fatalf("QueueImport B: (%+v, %v)", qRes, err)
	}
	var queuedRevB int64
	_ = h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(keyB, false)
		if err == nil {
			queuedRevB = s.Revision
		}
		return err
	})

	close(releaseProbeB)
	if err := <-refreshErrB; err != nil {
		t.Fatalf("Refresh B error: %v", err)
	}
	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(keyB, false)
		if err != nil {
			return err
		}
		if derefStr(s.AccessDecision) != AccessDecisionApproved {
			return fmt.Errorf("expected AccessDecision=approved preserved, got %q", derefStr(s.AccessDecision))
		}
		if s.BodyState != BodyStateQueued {
			return fmt.Errorf("expected BodyStateQueued preserved, got %s", s.BodyState)
		}
		if s.Revision <= queuedRevB {
			return fmt.Errorf("expected monotonic revision > %d, got %d", queuedRevB, s.Revision)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify Case B: %v", err)
	}
}

func TestConcurrentCatalogWorkerAdminRevokeRaceStress(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	ws := filepath.Join(h.homeDir, "ws-stress-revoke")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}

	const iterations = 15
	for i := 0; i < iterations; i++ {
		tid := fmt.Sprintf("e6000000-0000-4000-8000-%012d", i)
		p := writeCodexRollout(t, h.codexRoot, "2026/06/01", tid, ws, nil,
			fmt.Sprintf(`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"stress-%d-line1"}}`, i),
		)
		obs, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
			HostKind:       adapter.HostCodex,
			SessionID:      tid,
			TranscriptPath: p,
			Cwd:            ws,
		})
		if err != nil || obs.Status != ObserveTracked {
			t.Fatalf("iter %d ObserveSource: (%+v, %v)", i, obs, err)
		}
		// Append a second line so Refresh / RefreshActive / Worker all have active work to contend on.
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			t.Fatalf("iter %d open append: %v", i, err)
		}
		_, _ = f.WriteString(fmt.Sprintf(
			`{"timestamp":"2026-06-01T10:00:02Z","type":"event_msg","payload":{"type":"user_message","message":"stress-%d-line2"}}`,
			i,
		) + "\n")
		_ = f.Close()

		var wg sync.WaitGroup
		wg.Add(4)
		go func() {
			defer wg.Done()
			_, _ = h.catalog.Refresh(ctx)
		}()
		go func() {
			defer wg.Done()
			_, _ = h.catalog.RefreshActive(ctx)
		}()
		go func() {
			defer wg.Done()
			_, _ = h.worker.ProcessQueuedOnce(ctx, 4)
		}()
		var revRes AdminBatchResult
		var revErr error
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
