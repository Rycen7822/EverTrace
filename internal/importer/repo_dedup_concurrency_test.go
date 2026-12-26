package importer

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"evertrace/internal/adapter"
	"evertrace/internal/repo"
	"evertrace/internal/sqliteutil"
	"evertrace/internal/store"
)

func trustRepoPathForTest(t *testing.T, h *testHarness, repoDir string) {
	t.Helper()
	codexCfg := fmt.Sprintf("[projects.%q]\ntrust_level = \"trusted\"\n", repoDir)
	if err := os.WriteFile(filepath.Join(h.codexHome, "config.toml"), []byte(codexCfg), 0o600); err != nil {
		t.Fatalf("write codex config.toml: %v", err)
	}
	piTrust, err := json.Marshal(map[string]any{repoDir: true})
	if err != nil {
		t.Fatalf("marshal pi trust.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(h.piAgentDir, "trust.json"), piTrust, 0o600); err != nil {
		t.Fatalf("write pi trust.json: %v", err)
	}
	repo.ResetTrustCaches()
}

func initGitRepoWithInitialCommit(t *testing.T, repoDir string) {
	t.Helper()
	if err := os.MkdirAll(repoDir, 0o700); err != nil {
		t.Fatalf("mkdir repoDir: %v", err)
	}
	runGitCmd(t, repoDir, "init")
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("initial\n"), 0o600); err != nil {
		t.Fatalf("write README.md: %v", err)
	}
	runGitCmd(t, repoDir, "add", "README.md")
	runGitCmd(t, repoDir, "commit", "-m", "initial commit")
}

func assertSingleCanonicalRepoAndResolvable(t *testing.T, ctx context.Context, st *store.Store, repoDir string) (string, string) {
	t.Helper()

	var (
		canonicalRepoID string
		canonicalWTID   string
		view            *repo.RepositoryCurrentView
	)
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		type repoRow struct {
			id  string
			dev int64
			ino int64
		}
		rStmt, _, err := rx.Conn().Prepare(`SELECT repository_id, common_dir_dev, common_dir_ino FROM repositories ORDER BY repository_id ASC`)
		if err != nil {
			return err
		}
		var repos []repoRow
		for rStmt.Step() {
			repos = append(repos, repoRow{
				id:  rStmt.ColumnText(0),
				dev: rStmt.ColumnInt64(1),
				ino: rStmt.ColumnInt64(2),
			})
		}
		rErr := rStmt.Err()
		_ = rStmt.Close()
		if rErr != nil {
			return rErr
		}
		if len(repos) != 1 {
			return fmt.Errorf("expected strictly 1 repositories row, got %d (%+v)", len(repos), repos)
		}
		canonicalRepoID = repos[0].id

		dupStmt, _, err := rx.Conn().Prepare(`
			SELECT common_dir_dev, common_dir_ino, COUNT(*)
			FROM repositories
			GROUP BY common_dir_dev, common_dir_ino
			HAVING COUNT(*) > 1
		`)
		if err != nil {
			return err
		}
		hasDup := dupStmt.Step()
		dupErr := dupStmt.Err()
		_ = dupStmt.Close()
		if dupErr != nil {
			return dupErr
		}
		if hasDup {
			return fmt.Errorf("found duplicate repositories rows for same (common_dir_dev, common_dir_ino)")
		}

		wStmt, _, err := rx.Conn().Prepare(`
			SELECT worktree_id, repository_id, current_snapshot_id
			FROM worktrees
			WHERE is_current = 1
			ORDER BY worktree_id ASC
		`)
		if err != nil {
			return err
		}
		type wtRow struct {
			wtID   string
			repoID string
			snapID *string
		}
		var wts []wtRow
		for wStmt.Step() {
			wts = append(wts, wtRow{
				wtID:   wStmt.ColumnText(0),
				repoID: wStmt.ColumnText(1),
				snapID: sqliteutil.ScanNullText(wStmt, 2),
			})
		}
		wErr := wStmt.Err()
		_ = wStmt.Close()
		if wErr != nil {
			return wErr
		}
		if len(wts) != 1 {
			return fmt.Errorf("expected strictly 1 current worktrees row, got %d (%+v)", len(wts), wts)
		}
		if wts[0].repoID != canonicalRepoID {
			return fmt.Errorf("worktree %s points to repository_id=%s, want canonical %s", wts[0].wtID, wts[0].repoID, canonicalRepoID)
		}
		canonicalWTID = wts[0].wtID

		sessions, err := rx.ListAllSessions()
		if err != nil {
			return err
		}
		for _, s := range sessions {
			if derefStr(s.WorkspaceHint) != repoDir {
				continue
			}
			if s.ResolvedRepositoryID != nil && *s.ResolvedRepositoryID != canonicalRepoID {
				return fmt.Errorf("session %s resolved_repository_id=%s, want canonical %s", s.SourceKey, *s.ResolvedRepositoryID, canonicalRepoID)
			}
			if s.ResolvedWorktreeID != nil && *s.ResolvedWorktreeID != canonicalWTID {
				return fmt.Errorf("session %s resolved_worktree_id=%s, want canonical %s", s.SourceKey, *s.ResolvedWorktreeID, canonicalWTID)
			}
			if s.ProspectiveRepositoryID != nil && *s.ProspectiveRepositoryID != canonicalRepoID {
				return fmt.Errorf("session %s prospective_repository_id=%s, want canonical %s", s.SourceKey, *s.ProspectiveRepositoryID, canonicalRepoID)
			}
			if s.ProspectiveWorktreeID != nil && *s.ProspectiveWorktreeID != canonicalWTID {
				return fmt.Errorf("session %s prospective_worktree_id=%s, want canonical %s", s.SourceKey, *s.ProspectiveWorktreeID, canonicalWTID)
			}
			meta := decodeSessionMetadata(s.MetadataJSON)
			if len(meta.RepositoryReadRestrictions) > 0 {
				if !slices.Equal(meta.RepositoryReadRestrictions, []string{canonicalRepoID}) {
					return fmt.Errorf("session %s repository_read_restrictions=%v, want [%s]",
						s.SourceKey, meta.RepositoryReadRestrictions, canonicalRepoID)
				}
			}
		}

		view, err = loadRepositoryCurrentView(rx.Conn())
		return err
	}); err != nil {
		t.Fatalf("canonical repository invariant violated: %v", err)
	}

	// Verify subsequent ResolveRepository succeeds cleanly (NOT ResolutionAmbiguous!).
	ev, err := repo.ProbeRepository(
		ctx,
		repoDir,
		repo.HostTrustTrusted,
		[]string{"verify:post-race"},
		1_700_000_000_000_000,
		repo.DefaultProbeLimits(),
		view.KnownAdminPaths(),
		view.KnownHeadOids(),
	)
	if err != nil {
		t.Fatalf("post-race ProbeRepository: %v", err)
	}
	res, err := repo.ResolveRepository(repo.RepositoryResolveInput{
		View:     view,
		Evidence: &ev,
	})
	if err != nil {
		t.Fatalf("post-race ResolveRepository error: %v", err)
	}
	if res.Kind == repo.ResolutionAmbiguous || res.Kind == repo.ResolutionUnavailable {
		t.Fatalf("post-race ResolveRepository degraded to %s (%s); duplicate repo poisoned resolution!", res.Kind, res.Detail)
	}
	if res.Kind != repo.ResolutionNoDelta {
		t.Fatalf("post-race ResolveRepository expected ResolutionNoDelta, got %s (%s)", res.Kind, res.Detail)
	}
	return canonicalRepoID, canonicalWTID
}

func TestConcurrentAdminQueueImportX4DeduplicatesRepository(t *testing.T) {
	t.Run("same_session_late_git_x4", func(t *testing.T) {
		h := newTestHarness(t)
		ctx := context.Background()

		// Mirror BUG-041 (#705): catalog session before git init (NonRepository),
		// then initialize Git in the workspace and fire 4 concurrent QueueImport calls!
		ws := filepath.Join(h.homeDir, "ws2-late-git-same")
		if err := os.MkdirAll(ws, 0o700); err != nil {
			t.Fatalf("mkdir ws: %v", err)
		}
		tid := "f1000000-0000-4000-8000-000000000001"
		writeCodexRollout(t, h.codexRoot, "2026/06/01", tid, ws, nil,
			`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"late git same session"}}`,
		)
		sourceKey := fmt.Sprintf("session-rollout:%s:%s", tid, tid)
		if _, err := h.catalog.Refresh(ctx); err != nil {
			t.Fatalf("initial Refresh: %v", err)
		}

		initGitRepoWithInitialCommit(t, ws)
		trustRepoPathForTest(t, h, ws)

		// Synchronize all 4 QueueImport goroutines AFTER WithReadTx (all 4 see empty view)
		// and BEFORE WithWriteTx so all 4 simultaneously race discoverWorkspace -> ResolveRepository!
		const workers = 4
		var arrived atomic.Int32
		allArrived := make(chan struct{})
		release := make(chan struct{})
		h.deps.GitProbe = &hookGitProbe{
			GitProbe: repo.DefaultGitProbe{},
			onLocate: func(_ context.Context, cwd string) {
				if cwd != ws {
					return
				}
				if arrived.Add(1) == workers {
					close(allArrived)
				}
				<-release
			},
		}

		type callResult struct {
			res AdminBatchResult
			err error
		}
		results := make([]callResult, workers)
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				res, err := h.admin.QueueImport(ctx, fmt.Sprintf("req-same-x4-%d", idx), []string{sourceKey})
				results[idx] = callResult{res: res, err: err}
			}(i)
		}

		<-allArrived
		close(release)
		wg.Wait()

		queuedCount := 0
		noDeltaCount := 0
		for i, cr := range results {
			if cr.err != nil {
				t.Fatalf("worker %d QueueImport error: %v", i, cr.err)
			}
			switch cr.res.Status {
			case AdminStatusQueued:
				queuedCount++
			case AdminStatusNoDelta:
				noDeltaCount++
			default:
				t.Fatalf("worker %d unexpected status %s (%+v)", i, cr.res.Status, cr.res)
			}
		}
		if queuedCount != 1 || noDeltaCount != workers-1 {
			t.Fatalf("expected 1 queued + %d no_delta, got queued=%d no_delta=%d", workers-1, queuedCount, noDeltaCount)
		}

		canonicalRepoID, _ := assertSingleCanonicalRepoAndResolvable(t, ctx, h.store, ws)
		// Verify late-git NonRepository session retained canonical repo in repository_read_restrictions!
		if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			s, err := rx.GetSession(sourceKey, false)
			if err != nil {
				return err
			}
			meta := decodeSessionMetadata(s.MetadataJSON)
			if !slices.Equal(meta.RepositoryReadRestrictions, []string{canonicalRepoID}) {
				return fmt.Errorf("expected repository_read_restrictions=[%s], got %v", canonicalRepoID, meta.RepositoryReadRestrictions)
			}
			return nil
		}); err != nil {
			t.Fatalf("verify late-git session restrictions: %v", err)
		}
	})

	t.Run("distinct_sessions_resolved_pointers_x4", func(t *testing.T) {
		h := newTestHarness(t)
		ctx := context.Background()

		// Initialize the Git repo, then run initial Refresh with an unavailable host trust
		// authority so all 4 sessions are cataloged as WorkspaceResolutionUnavailable with
		// ZERO repositories rows yet. Then restore trust authority and fire 4 concurrent
		// Admin.QueueImport calls -> ALL 4 transition to WorkspaceResolutionRepository and
		// MUST bind ResolvedRepositoryID, ResolvedWorktreeID, and RepositoryReadRestrictions
		// to the single canonical RepositoryID / WorktreeID!
		ws := filepath.Join(h.homeDir, "ws2-new-git-distinct")
		initGitRepoWithInitialCommit(t, ws)
		trustRepoPathForTest(t, h, ws)

		const workers = 4
		keys := make([]string, workers)
		for i := 0; i < workers; i++ {
			tid := fmt.Sprintf("f2000000-0000-4000-8000-%012d", i+1)
			writeCodexRollout(t, h.codexRoot, "2026/06/01", tid, ws, nil,
				fmt.Sprintf(
					`{"timestamp":"2026-06-01T10:00:%02dZ","type":"event_msg",`+
						`"payload":{"type":"user_message","message":"distinct session %d"}}`,
					i+1, i+1,
				),
			)
			keys[i] = fmt.Sprintf("session-rollout:%s:%s", tid, tid)
		}
		origAuth := h.deps.Authority
		h.deps.Authority = repo.NewUnavailableAuthority()
		if _, err := h.catalog.Refresh(ctx); err != nil {
			t.Fatalf("initial Refresh: %v", err)
		}
		h.deps.Authority = origAuth

		var arrived atomic.Int32
		allArrived := make(chan struct{})
		release := make(chan struct{})
		h.deps.GitProbe = &hookGitProbe{
			GitProbe: repo.DefaultGitProbe{},
			onLocate: func(_ context.Context, cwd string) {
				if cwd != ws {
					return
				}
				if arrived.Add(1) == workers {
					close(allArrived)
				}
				<-release
			},
		}

		type callResult struct {
			res AdminBatchResult
			err error
		}
		results := make([]callResult, workers)
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				res, err := h.admin.QueueImport(ctx, fmt.Sprintf("req-distinct-x4-%d", idx), []string{keys[idx]})
				results[idx] = callResult{res: res, err: err}
			}(i)
		}

		<-allArrived
		close(release)
		wg.Wait()

		for i, cr := range results {
			if cr.err != nil {
				t.Fatalf("worker %d QueueImport error: %v", i, cr.err)
			}
			if cr.res.Status != AdminStatusQueued {
				t.Fatalf("worker %d expected status=queued, got %+v", i, cr.res)
			}
		}

		// Reset GitProbe so post-race checks & worker run normally.
		h.deps.GitProbe = repo.DefaultGitProbe{}
		canonicalRepoID, canonicalWTID := assertSingleCanonicalRepoAndResolvable(t, ctx, h.store, ws)

		// Verify ALL 4 sessions explicitly point to the canonical RepositoryID & WorktreeID!
		if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			for _, k := range keys {
				s, err := rx.GetSession(k, false)
				if err != nil {
					return err
				}
				if s.WorkspaceResolutionKind != WorkspaceResolutionRepository {
					return fmt.Errorf("session %s kind=%s, want repository", k, s.WorkspaceResolutionKind)
				}
				if derefStr(s.ResolvedRepositoryID) != canonicalRepoID {
					return fmt.Errorf("session %s resolved_repository_id=%q, want %q", k, derefStr(s.ResolvedRepositoryID), canonicalRepoID)
				}
				if derefStr(s.ResolvedWorktreeID) != canonicalWTID {
					return fmt.Errorf("session %s resolved_worktree_id=%q, want %q", k, derefStr(s.ResolvedWorktreeID), canonicalWTID)
				}
				meta := decodeSessionMetadata(s.MetadataJSON)
				if !slices.Equal(meta.RepositoryReadRestrictions, []string{canonicalRepoID}) {
					return fmt.Errorf("session %s restrictions=%v, want [%s]", k, meta.RepositoryReadRestrictions, canonicalRepoID)
				}
			}
			return nil
		}); err != nil {
			t.Fatalf("verify session pointers: %v", err)
		}

		// Confirm ImportWorker imports all 4 sessions cleanly against the canonical repo!
		if n, err := h.worker.ProcessQueuedOnce(ctx, 8); err != nil || n != workers {
			t.Fatalf("ProcessQueuedOnce: (%d, %v), want %d", n, err, workers)
		}
	})
}

func TestConcurrentAdminQueueImportRefreshAndObserveSourceDeduplicatesRepository(t *testing.T) {
	t.Run("admin_refresh_and_observe_barrier", func(t *testing.T) {
		h := newTestHarness(t)
		ctx := context.Background()

		ws := filepath.Join(h.homeDir, "ws-admin-refresh-observe")
		initGitRepoWithInitialCommit(t, ws)
		trustRepoPathForTest(t, h, ws)

		// Seed session 1 as WorkspaceResolutionUnavailable (with 0 repositories rows)
		// using an unavailable trust authority, then restore authority before the 3-way race.
		tidAdmin := "f3000000-0000-4000-8000-000000000001"
		writeCodexRollout(t, h.codexRoot, "2026/06/01", tidAdmin, ws, nil,
			`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"admin target"}}`,
		)
		adminKey := fmt.Sprintf("session-rollout:%s:%s", tidAdmin, tidAdmin)
		origAuth := h.deps.Authority
		h.deps.Authority = repo.NewUnavailableAuthority()
		if _, err := h.catalog.Refresh(ctx); err != nil {
			t.Fatalf("seed Refresh: %v", err)
		}
		h.deps.Authority = origAuth

		// Write two additional sessions: one picked up by Refresh and one observed live via ObserveSource!

		tidRefresh := "f3000000-0000-4000-8000-000000000002"
		writeCodexRollout(t, h.codexRoot, "2026/06/01", tidRefresh, ws, nil,
			`{"timestamp":"2026-06-01T10:00:02Z","type":"event_msg","payload":{"type":"user_message","message":"refresh target"}}`,
		)
		tidObserve := "f3000000-0000-4000-8000-000000000003"
		obsPath := writeCodexRollout(t, h.codexRoot, "2026/06/01", tidObserve, ws, nil,
			`{"timestamp":"2026-06-01T10:00:03Z","type":"event_msg","payload":{"type":"user_message","message":"observe target"}}`,
		)

		// Use a second CatalogService sharing the same Store so Admin.QueueImport,
		// CatalogService.Refresh, and CatalogService.ObserveSource ALL enter discoverWorkspace
		// simultaneously against an empty repositories table!
		observeCatalog := NewCatalogService(h.deps)
		t.Cleanup(func() { _ = observeCatalog.Close() })

		var arrived atomic.Int32
		allArrived := make(chan struct{})
		release := make(chan struct{})
		var gateActive atomic.Bool
		gateActive.Store(true)
		h.deps.GitProbe = &hookGitProbe{
			GitProbe: repo.DefaultGitProbe{},
			onLocate: func(_ context.Context, cwd string) {
				if cwd != ws || !gateActive.Load() {
					return
				}
				n := arrived.Add(1)
				if n <= 3 {
					if n == 3 {
						close(allArrived)
					}
					<-release
				}
			},
		}

		var (
			wg         sync.WaitGroup
			adminRes   AdminBatchResult
			adminErr   error
			refreshSt  RefreshStats
			refreshErr error
			obsRes     ObserveSourceResult
			obsErr     error
		)
		wg.Add(3)
		go func() {
			defer wg.Done()
			adminRes, adminErr = h.admin.QueueImport(ctx, "req-tri-race-admin", []string{adminKey})
		}()
		go func() {
			defer wg.Done()
			refreshSt, refreshErr = h.catalog.Refresh(ctx)
		}()
		go func() {
			defer wg.Done()
			obsRes, obsErr = observeCatalog.ObserveSource(ctx, ObserveSourceReq{
				HostKind:       adapter.HostCodex,
				SessionID:      tidObserve,
				TranscriptPath: obsPath,
				Cwd:            ws,
			})
		}()

		<-allArrived
		gateActive.Store(false)
		close(release)
		wg.Wait()

		if adminErr != nil {
			t.Fatalf("Admin.QueueImport error: %v", adminErr)
		}
		if adminRes.Status != AdminStatusQueued && adminRes.Status != AdminStatusNoDelta {
			t.Fatalf("unexpected Admin.QueueImport status: %+v", adminRes)
		}
		if refreshErr != nil {
			t.Fatalf("CatalogService.Refresh error: %v (stats=%+v)", refreshErr, refreshSt)
		}
		if obsErr != nil || obsRes.Status != ObserveTracked {
			t.Fatalf("CatalogService.ObserveSource: (%+v, %v)", obsRes, obsErr)
		}

		h.deps.GitProbe = repo.DefaultGitProbe{}
		canonicalRepoID, canonicalWTID := assertSingleCanonicalRepoAndResolvable(t, ctx, h.store, ws)

		// Verify the ObserveSource session bound its resolved & prospective pointers to the canonical repo/worktree.
		if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			for _, key := range []string{adminKey, fmt.Sprintf("session-rollout:%s:%s", tidRefresh, tidRefresh), obsRes.SourceKey} {
				s, err := rx.GetSession(key, false)
				if err != nil {
					return err
				}
				if s.WorkspaceResolutionKind != WorkspaceResolutionRepository {
					return fmt.Errorf("session %s kind=%s, want repository", key, s.WorkspaceResolutionKind)
				}
				if derefStr(s.ResolvedRepositoryID) != canonicalRepoID {
					return fmt.Errorf("session %s resolved_repository_id=%q, want %q", key, derefStr(s.ResolvedRepositoryID), canonicalRepoID)
				}
				if derefStr(s.ResolvedWorktreeID) != canonicalWTID {
					return fmt.Errorf("session %s resolved_worktree_id=%q, want %q", key, derefStr(s.ResolvedWorktreeID), canonicalWTID)
				}
			}
			obsSess, err := rx.GetSession(obsRes.SourceKey, false)
			if err != nil {
				return err
			}
			if derefStr(obsSess.ProspectiveRepositoryID) != canonicalRepoID || derefStr(obsSess.ProspectiveWorktreeID) != canonicalWTID {
				return fmt.Errorf("observe session prospective=(%q,%q), want (%q,%q)",
					derefStr(obsSess.ProspectiveRepositoryID), derefStr(obsSess.ProspectiveWorktreeID),
					canonicalRepoID, canonicalWTID)
			}
			return nil
		}); err != nil {
			t.Fatalf("verify tri-race session bindings: %v", err)
		}
	})

	t.Run("same_catalog_service_admin_refresh_observe_stress", func(t *testing.T) {
		const iterations = 6
		for iter := 0; iter < iterations; iter++ {
			h := newTestHarness(t)
			ctx := context.Background()

			ws := filepath.Join(h.homeDir, fmt.Sprintf("ws-stress-%d", iter))
			if err := os.MkdirAll(ws, 0o700); err != nil {
				t.Fatalf("iter %d mkdir ws: %v", iter, err)
			}
			tid1 := fmt.Sprintf("f4000000-0000-4000-8000-%012d", iter*10+1)
			tid2 := fmt.Sprintf("f4000000-0000-4000-8000-%012d", iter*10+2)
			tid3 := fmt.Sprintf("f4000000-0000-4000-8000-%012d", iter*10+3)
			writeCodexRollout(t, h.codexRoot, "2026/06/01", tid1, ws, nil,
				`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"stress admin 1"}}`,
			)
			writeCodexRollout(t, h.codexRoot, "2026/06/01", tid2, ws, nil,
				`{"timestamp":"2026-06-01T10:00:02Z","type":"event_msg","payload":{"type":"user_message","message":"stress admin 2"}}`,
			)
			if _, err := h.catalog.Refresh(ctx); err != nil {
				t.Fatalf("iter %d initial Refresh: %v", iter, err)
			}

			// Retroactively git-init ws and add a 3rd live rollout for ObserveSource.
			initGitRepoWithInitialCommit(t, ws)
			trustRepoPathForTest(t, h, ws)
			p3 := writeCodexRollout(t, h.codexRoot, "2026/06/01", tid3, ws, nil,
				`{"timestamp":"2026-06-01T10:00:03Z","type":"event_msg","payload":{"type":"user_message","message":"stress observe 3"}}`,
			)

			key1 := fmt.Sprintf("session-rollout:%s:%s", tid1, tid1)
			key2 := fmt.Sprintf("session-rollout:%s:%s", tid2, tid2)

			var wg sync.WaitGroup
			wg.Add(5)
			go func() {
				defer wg.Done()
				_, _ = h.admin.QueueImport(ctx, fmt.Sprintf("req-s1-%d", iter), []string{key1})
			}()
			go func() {
				defer wg.Done()
				_, _ = h.admin.QueueImport(ctx, fmt.Sprintf("req-s2-%d", iter), []string{key2})
			}()
			go func() {
				defer wg.Done()
				_, _ = h.catalog.Refresh(ctx)
			}()
			go func() {
				defer wg.Done()
				_, _ = h.catalog.ObserveSource(ctx, ObserveSourceReq{
					HostKind:       adapter.HostCodex,
					SessionID:      tid3,
					TranscriptPath: p3,
					Cwd:            ws,
				})
			}()
			go func() {
				defer wg.Done()
				_, _ = h.catalog.RefreshActive(ctx)
			}()
			wg.Wait()

			assertSingleCanonicalRepoAndResolvable(t, ctx, h.store, ws)
		}
	})
}

func TestConcurrentAdminQueueImportWithHeadAdvanceRetriesWithoutDuplicateRepo(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	// Verify the stale-KnownHeadOids retry path:
	// Both G1 and G2 load an empty pre-tx RepositoryCurrentView; G1 commits R1 at commit H1;
	// then a second git commit advances HEAD to H2 before G2 probes with its stale empty
	// knownHeadOids. Inside WithWriteTx, G2 detects liveView gained R1/H1, rolls back with
	// errRepoViewStale, re-probes with KnownHeadOids=[H1], proves ancestry H1->H2, and reuses R1/W1!
	ws := filepath.Join(h.homeDir, "ws-head-advance-race")
	initGitRepoWithInitialCommit(t, ws)
	trustRepoPathForTest(t, h, ws)

	tid1 := "f5000000-0000-4000-8000-000000000001"
	tid2 := "f5000000-0000-4000-8000-000000000002"
	writeCodexRollout(t, h.codexRoot, "2026/06/01", tid1, ws, nil,
		`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"head H1"}}`,
	)
	writeCodexRollout(t, h.codexRoot, "2026/06/01", tid2, ws, nil,
		`{"timestamp":"2026-06-01T10:00:02Z","type":"event_msg","payload":{"type":"user_message","message":"head H2"}}`,
	)
	key1 := fmt.Sprintf("session-rollout:%s:%s", tid1, tid1)
	key2 := fmt.Sprintf("session-rollout:%s:%s", tid2, tid2)
	origAuth := h.deps.Authority
	h.deps.Authority = repo.NewUnavailableAuthority()
	if _, err := h.catalog.Refresh(ctx); err != nil {
		t.Fatalf("seed Refresh: %v", err)
	}
	h.deps.Authority = origAuth

	g1Arrived := make(chan struct{})
	g2Arrived := make(chan struct{})
	releaseG1 := make(chan struct{})
	releaseG2 := make(chan struct{})
	var callNum atomic.Int32

	h.deps.GitProbe = &hookGitProbe{
		GitProbe: repo.DefaultGitProbe{},
		onLocate: func(_ context.Context, cwd string) {
			if cwd != ws {
				return
			}
			switch callNum.Add(1) {
			case 1:
				close(g1Arrived)
				<-releaseG1
			case 2:
				close(g2Arrived)
				<-releaseG2
			}
		},
	}

	g1Done := make(chan error, 1)
	g2Done := make(chan error, 1)
	go func() {
		res, err := h.admin.QueueImport(ctx, "req-head-adv-1", []string{key1})
		if err == nil && res.Status != AdminStatusQueued {
			err = fmt.Errorf("g1 unexpected status %+v", res)
		}
		g1Done <- err
	}()
	<-g1Arrived

	go func() {
		res, err := h.admin.QueueImport(ctx, "req-head-adv-2", []string{key2})
		if err == nil && res.Status != AdminStatusQueued {
			err = fmt.Errorf("g2 unexpected status %+v", res)
		}
		g2Done <- err
	}()
	<-g2Arrived

	// Both G1 and G2 have already completed WithReadTx and hold stale empty views!
	// Let G1 complete first (committing R1, W1, S1 at H1).
	close(releaseG1)
	if err := <-g1Done; err != nil {
		close(releaseG2)
		t.Fatalf("g1 failed: %v", err)
	}

	// Advance HEAD to H2 before releasing G2!
	if err := os.WriteFile(filepath.Join(ws, "second.txt"), []byte("commit 2\n"), 0o600); err != nil {
		close(releaseG2)
		t.Fatalf("write second.txt: %v", err)
	}
	runGitCmd(t, ws, "add", "second.txt")
	runGitCmd(t, ws, "commit", "-m", "second commit H2")

	// Release G2: its first probe sees H2 with stale empty knownHeadOids, hits errRepoViewStale
	// inside WithWriteTx, retries with fresh view containing R1/H1, and reuses R1 & W1!
	close(releaseG2)
	if err := <-g2Done; err != nil {
		t.Fatalf("g2 failed: %v", err)
	}

	h.deps.GitProbe = repo.DefaultGitProbe{}
	canonicalRepoID, canonicalWTID := assertSingleCanonicalRepoAndResolvable(t, ctx, h.store, ws)

	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		wt, err := rx.GetCurrentWorktree(canonicalWTID)
		if err != nil {
			return err
		}
		if wt.WorktreeRevision < 2 {
			return fmt.Errorf("expected canonical worktree %s to advance to revision >= 2 on H2, got %d", canonicalWTID, wt.WorktreeRevision)
		}
		for _, k := range []string{key1, key2} {
			s, err := rx.GetSession(k, false)
			if err != nil {
				return err
			}
			if derefStr(s.ResolvedRepositoryID) != canonicalRepoID || derefStr(s.ResolvedWorktreeID) != canonicalWTID {
				return fmt.Errorf("session %s bound to (%q,%q), want (%q,%q)",
					k, derefStr(s.ResolvedRepositoryID), derefStr(s.ResolvedWorktreeID), canonicalRepoID, canonicalWTID)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("verify head-advance retry state: %v", err)
	}
}
