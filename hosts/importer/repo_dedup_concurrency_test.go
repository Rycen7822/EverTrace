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

	"evertrace/hosts/adapter"
	"evertrace/hosts/repo"
	"evertrace/storage/store"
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
		repos, _, err := rx.ListRepositories("", 16)
		if err != nil {
			return err
		}
		if len(repos) != 1 {
			return fmt.Errorf("expected strictly 1 repositories row, got %d", len(repos))
		}
		canonicalRepoID = repos[0].RepositoryID

		wts, _, err := rx.ListWorktrees("", "", 16)
		if err != nil {
			return err
		}
		if len(wts) != 1 || wts[0].RepositoryID != canonicalRepoID {
			return fmt.Errorf("expected strictly 1 current worktree for %s, got %+v", canonicalRepoID, wts)
		}
		canonicalWTID = wts[0].WorktreeID

		sessions, err := rx.ListAllSessions()
		if err != nil {
			return err
		}
		for _, s := range sessions {
			if derefStr(s.WorkspaceHint) != repoDir {
				continue
			}
			for _, pair := range [][2]string{
				{derefStr(s.ResolvedRepositoryID), canonicalRepoID},
				{derefStr(s.ResolvedWorktreeID), canonicalWTID},
				{derefStr(s.ProspectiveRepositoryID), canonicalRepoID},
				{derefStr(s.ProspectiveWorktreeID), canonicalWTID},
			} {
				if pair[0] != "" && pair[0] != pair[1] {
					return fmt.Errorf("session %s bound to %q, want %q", s.SourceKey, pair[0], pair[1])
				}
			}
			meta := decodeSessionMetadata(s.MetadataJSON)
			if len(meta.RepositoryReadRestrictions) > 0 && !slices.Equal(meta.RepositoryReadRestrictions, []string{canonicalRepoID}) {
				return fmt.Errorf("session %s restrictions=%v, want [%s]", s.SourceKey, meta.RepositoryReadRestrictions, canonicalRepoID)
			}
		}
		view, err = loadRepositoryCurrentView(rx.Conn())
		return err
	}); err != nil {
		t.Fatalf("canonical repository invariant violated: %v", err)
	}

	ev, err := repo.ProbeRepository(ctx, repoDir, repo.HostTrustTrusted, []string{"verify:post-race"}, 1_700_000_000_000_000, repo.DefaultProbeLimits())
	if err != nil {
		t.Fatalf("post-race ProbeRepository: %v", err)
	}
	res, err := repo.ResolveRepository(repo.RepositoryResolveInput{View: view, Evidence: &ev})
	if err != nil || res.Kind != repo.ResolutionNoDelta {
		t.Fatalf("post-race ResolveRepository expected ResolutionNoDelta, got kind=%s detail=%s err=%v", res.Kind, res.Detail, err)
	}
	return canonicalRepoID, canonicalWTID
}

func TestConcurrentSingleTxRepoUpsertDeduplicatesAcrossAdminRefreshAndObserve(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	ws := filepath.Join(h.homeDir, "ws-concurrent-upsert")
	initGitRepoWithInitialCommit(t, ws)
	trustRepoPathForTest(t, h, ws)

	const adminWorkers = 3
	adminKeys := make([]string, adminWorkers)
	for i := 0; i < adminWorkers; i++ {
		tid := fmt.Sprintf("f2000000-0000-4000-8000-%012d", i+1)
		writeCodexRollout(t, h.codexRoot, "2026/06/01", tid, ws, nil,
			fmt.Sprintf(`{"timestamp":"2026-06-01T10:00:%02dZ","type":"event_msg","payload":{"type":"user_message","message":"admin %d"}}`, i+1, i+1),
		)
		adminKeys[i] = fmt.Sprintf("session-rollout:%s:%s", tid, tid)
	}
	origAuth := h.deps.Authority
	h.deps.Authority = repo.NewUnavailableAuthority()
	if _, err := h.catalog.Refresh(ctx); err != nil {
		t.Fatalf("seed Refresh: %v", err)
	}
	h.deps.Authority = origAuth

	tidRefresh := "f3000000-0000-4000-8000-000000000001"
	writeCodexRollout(t, h.codexRoot, "2026/06/01", tidRefresh, ws, nil,
		`{"timestamp":"2026-06-01T10:00:10Z","type":"event_msg","payload":{"type":"user_message","message":"refresh target"}}`,
	)
	tidObserve := "f3000000-0000-4000-8000-000000000002"
	obsPath := writeCodexRollout(t, h.codexRoot, "2026/06/01", tidObserve, ws, nil,
		`{"timestamp":"2026-06-01T10:00:11Z","type":"event_msg","payload":{"type":"user_message","message":"observe target"}}`,
	)
	observeCatalog := NewCatalogService(h.deps)

	const totalParties = adminWorkers + 2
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
			if n := arrived.Add(1); n <= totalParties {
				if n == totalParties {
					close(allArrived)
				}
				<-release
			}
		},
	}

	var (
		wg     sync.WaitGroup
		errs   = make([]error, totalParties)
		obsRes ObserveSourceResult
	)
	for i := 0; i < adminWorkers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			res, err := h.admin.QueueImport(ctx, fmt.Sprintf("req-upsert-%d", idx), []string{adminKeys[idx]})
			if err == nil && res.Status != AdminStatusQueued && res.Status != AdminStatusNoDelta {
				err = fmt.Errorf("unexpected status %+v", res)
			}
			errs[idx] = err
		}(i)
	}
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, errs[adminWorkers] = h.catalog.Refresh(ctx)
	}()
	go func() {
		defer wg.Done()
		var err error
		obsRes, err = observeCatalog.ObserveSource(ctx, ObserveSourceReq{
			HostKind:       adapter.HostCodex,
			SessionID:      tidObserve,
			TranscriptPath: obsPath,
			Cwd:            ws,
		})
		if err == nil && obsRes.Status != ObserveTracked {
			err = fmt.Errorf("unexpected ObserveSource: %+v", obsRes)
		}
		errs[adminWorkers+1] = err
	}()

	<-allArrived
	gateActive.Store(false)
	close(release)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("party %d failed: %v", i, err)
		}
	}

	h.deps.GitProbe = repo.DefaultGitProbe{}
	canonicalRepoID, canonicalWTID := assertSingleCanonicalRepoAndResolvable(t, ctx, h.store, ws)

	if err := os.WriteFile(filepath.Join(ws, "second.txt"), []byte("commit 2\n"), 0o600); err != nil {
		t.Fatalf("write second.txt: %v", err)
	}
	runGitCmd(t, ws, "add", "second.txt")
	runGitCmd(t, ws, "commit", "-m", "second commit")
	if _, err := h.catalog.Refresh(ctx); err != nil {
		t.Fatalf("post-commit Refresh: %v", err)
	}

	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		wt, err := rx.GetCurrentWorktree(canonicalWTID)
		if err != nil {
			return err
		}
		if wt.WorktreeRevision < 2 {
			return fmt.Errorf("expected worktree %s revision >= 2 after commit, got %d", canonicalWTID, wt.WorktreeRevision)
		}
		for _, key := range append(adminKeys, fmt.Sprintf("session-rollout:%s:%s", tidRefresh, tidRefresh), obsRes.SourceKey) {
			s, err := rx.GetSession(key, false)
			if err != nil {
				return err
			}
			if derefStr(s.ResolvedRepositoryID) != canonicalRepoID || derefStr(s.ResolvedWorktreeID) != canonicalWTID {
				return fmt.Errorf("session %s bound to (%q,%q), want (%q,%q)",
					key, derefStr(s.ResolvedRepositoryID), derefStr(s.ResolvedWorktreeID), canonicalRepoID, canonicalWTID)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("verify bindings after commit: %v", err)
	}
}
