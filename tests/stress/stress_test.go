//go:build linux

package stress_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/daemon"
	"evertrace/internal/hostwire"
	hwcodex "evertrace/internal/hostwire/codex"
	"evertrace/internal/ipc"
	"evertrace/internal/llm"
	"evertrace/internal/mcpsvc"
	"evertrace/internal/model"
	"evertrace/internal/recall"
	"evertrace/internal/scheduler"
	"evertrace/internal/security"
	"evertrace/internal/sqliteutil"
	"evertrace/internal/store"
	"evertrace/internal/testkit"
)

func stressIsSQLiteBusy(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToUpper(err.Error())
	return strings.Contains(msg, "SQLITE_BUSY") || strings.Contains(msg, "DATABASE IS LOCKED")
}

func stressWaitGoroutinesSettled(t testing.TB, baseline int, tolerance int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		runtime.GC()
		cur := runtime.NumGoroutine()
		if cur <= baseline+tolerance {
			return
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 128*1024)
			n := runtime.Stack(buf, true)
			t.Fatalf("goroutine leak detected: baseline=%d current=%d (tolerance=+%d)\n%s",
				baseline, cur, tolerance, string(buf[:n]))
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func stressSeedRepoAndAtom(t testing.TB, st *store.Store, repoDir string) (model.RepositoryID, model.WorktreeID, model.AtomID, model.RevisionID) {
	t.Helper()
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	atomID := model.NewAtomID()
	atomRev := model.NewRevisionID()
	obsID, err := model.DeriveSourceObservationID("src:stress", "rev:1", atomID.String())
	if err != nil {
		t.Fatal(err)
	}
	nowUS := time.Now().UTC().UnixMicro()
	text := "stress_canary_memory concurrent SQLite WAL and UDS search resilience"

	atomRec := model.Atom{
		AtomID:                  atomID,
		RevisionID:              atomRev,
		Kind:                    model.AtomKindFact,
		EpistemicStatus:         model.EpistemicUnverified,
		Authority:               model.AuthorityUserExplicit,
		LifecycleStatus:         model.AtomLifecycleActive,
		Value:                   model.AtomValue{Text: text, Subject: "stress", Predicate: "verifies", Qualifiers: codec.NonNilSlice[model.SemanticQualifier]{}, CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{}},
		Scope:                   model.RepositoryScope(repoID),
		ApplicabilityExpr:       model.ApplicabilityAlways(),
		ValidityInterval:        model.ValidityInterval{ValidFromUS: nowUS - 1000},
		Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceUserAsserted},
		SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{obsID},
		EvidenceRefs:            codec.NonNilSlice[string]{obsID.String()},
		SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		CreatedAtUS:             nowUS,
	}

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		repoStr := repoID.String()
		wtStr := wtID.String()
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repoStr,
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CommonDirDev:       1,
			CommonDirIno:       9001,
			CurrentPath:        repoDir,
			RecordedAtUS:       nowUS,
			PayloadJSON:        `{"repository_id":"` + repoStr + `"}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorktree(store.Worktree{
			WorktreeID:       wtStr,
			WorktreeRevision: 1,
			IsCurrent:        true,
			RepositoryID:     repoStr,
			Kind:             "main",
			Lifecycle:        "active",
			CurrentPath:      &repoDir,
			RecordedAtUS:     nowUS,
			PayloadJSON:      `{"worktree_id":"` + wtStr + `"}`,
		}); err != nil {
			return err
		}
		atomJSON, _ := json.Marshal(atomRec)
		if err := tx.UpsertAtom(store.Atom{
			RevisionID:      atomRev.String(),
			AtomID:          atomID.String(),
			IsCurrent:       true,
			Kind:            string(model.AtomKindFact),
			EpistemicStatus: string(model.EpistemicUnverified),
			Authority:       string(model.AuthorityUserExplicit),
			LifecycleStatus: "active",
			ScopeKind:       "repository",
			RepositoryID:    &repoStr,
			Subject:         "stress",
			Predicate:       "verifies",
			Text:            text,
			CreatedAtUS:     nowUS,
			OccurredAtUS:    nowUS,
			IngestedAtUS:    nowUS,
			PayloadJSON:     string(atomJSON),
		}); err != nil {
			return err
		}
		candID := atomRev.String()
		srcRef := atomID.String()
		objKind := "atom_revision"
		cur := "current"
		lc := "active"
		ep := string(model.EpistemicUnverified)
		auth := string(model.AuthorityUserExplicit)
		trust := string(model.ContentTrustUserStatement)
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID:                 "obj:" + atomRev.String(),
			RowVariant:            "object",
			CandidateID:           &candID,
			SourceRef:             &srcRef,
			ObjectKind:            &objKind,
			Currentness:           &cur,
			Lifecycle:             &lc,
			Epistemic:             &ep,
			Authority:             &auth,
			InstructionAuthority:  string(model.InstructionAuthorityNone),
			ContentTrust:          &trust,
			RepositoryID:          &repoStr,
			EventTimeUS:           nowUS,
			RecordedAtUS:          nowUS,
			SourceSequence:        1,
			TimeDomain:            "event_time",
			RetrievalCompleteness: "complete",
			Text:                  text,
		})
		return err
	}); err != nil {
		t.Fatalf("seed repo/atom: %v", err)
	}
	return repoID, wtID, atomID, atomRev
}

// Stress Suite #1:
// Simultaneous UDS MCP + 4-way LLM pool + WebUI/OpsService RO readers +
// background Codex/Pi importer + QuiesceForBackup + WAL-pinned non-fatal busy +
// 0 SQLITE_BUSY + 0 goroutine leaks!
func TestStressConcurrentUDSMcpWebUIReadersImporterAndQuiesceBackup(t *testing.T) {
	runtime.GC()
	baselineGoroutines := runtime.NumGoroutine()

	env := testkit.NewEnv(t)
	env.WriteConfig(t, "[llm]\nenabled = false\n")

	repoDir := filepath.Join(env.Root, "stress-repo")
	gitRepo := testkit.InitGitRepo(t, repoDir)
	head := gitRepo.CommitFile(t, "main.go", []byte("package main\n"), "init")

	codexRoot := testkit.NewCodexFixtureRoot(t, env.HomeDir)
	testkit.WriteFile600(t, filepath.Join(codexRoot.CodexHome, "config.toml"),
		[]byte(fmt.Sprintf("[projects.%q]\ntrust_level = \"trusted\"\n", repoDir)))
	piRoot := testkit.NewPiFixtureRoot(t, env.HomeDir)
	piRoot.WriteTrustJSON(t, map[string]*bool{repoDir: testkit.BoolPtr(true)})

	envMap := map[string]string{
		"HOME":                env.HomeDir,
		"CODEX_HOME":          codexRoot.CodexHome,
		"PI_CODING_AGENT_DIR": piRoot.AgentDir,
	}
	sigCh := make(chan os.Signal, 4)
	d, err := daemon.Open(context.Background(), daemon.Options{
		ConfigPath:         env.ConfigPath,
		BuildVersion:       "stress-v2",
		LookupEnv:          func(k string) (string, bool) { v, ok := envMap[k]; return v, ok },
		SignalCh:           sigCh,
		ConfigPollInterval: 200 * time.Millisecond,
		ShutdownGrace:      2 * time.Second,
	})
	if err != nil {
		t.Fatalf("daemon.Open: %v", err)
	}

	repoID, _, atomID, _ := stressSeedRepoAndAtom(t, d.Store(), repoDir)

	serveDone := make(chan error, 1)
	go func() {
		serveDone <- d.Serve(context.Background())
	}()

	// Wait until UDS accepts connections.
	readyDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(readyDeadline) {
		c, cErr := ipc.Connect(context.Background(), d.SocketPath(), "stress-v2", ipc.ClientCLI, time.Second)
		if cErr == nil {
			_ = c.Close()
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	var (
		sqliteBusyCount atomic.Int64
		mcpSuccesses    atomic.Int64
		webReadSuccess  atomic.Int64
		importObserved  atomic.Int64
		wg              sync.WaitGroup
	)
	recordErr := func(err error) {
		if stressIsSQLiteBusy(err) {
			sqliteBusyCount.Add(1)
		}
	}

	loadCtx, cancelLoad := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancelLoad()

	// Workload A: 6 concurrent UDS MCP callers issuing search/get calls on persistent connections.
	for worker := 0; worker < 6; worker++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			client, cErr := ipc.Connect(loadCtx, d.SocketPath(), "stress-v2", ipc.ClientMCP, 3*time.Second)
			if cErr != nil {
				recordErr(cErr)
				return
			}
			defer client.Close()
			for i := 0; i < 12; i++ {
				action := model.McpActionSearch
				input := "stress_canary_memory"
				if i%2 == 1 {
					action = model.McpActionGet
					input = atomID.String()
				}
				resp, rErr := client.Call(loadCtx, model.NewRequestID(), ipc.Command{
					Kind: ipc.CommandMcpCall,
					McpCall: &ipc.McpCallCommand{
						Input: model.McpToolInput{
							Action:    action,
							Workspace: repoID.String(),
							Input:     input,
							Refs:      codec.NonNilSlice[string]{},
						},
						ClientCwd: repoDir,
					},
				})
				if rErr != nil {
					recordErr(rErr)
					// MaintenanceMode is expected transiently while QuiesceForBackup holds the barrier!
					continue
				}
				if resp.Kind == ipc.ResponseMcpResult && resp.McpResult != nil {
					mcpSuccesses.Add(1)
				}
			}
		}(worker)
	}

	// Workload B: 6 concurrent WebUI / OpsService readers hammering pooled RO SQLite connections.
	for reader := 0; reader < 6; reader++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 16; i++ {
				if _, err := d.OpsService().ReadState(loadCtx); err != nil {
					recordErr(err)
				} else {
					webReadSuccess.Add(1)
				}
				if err := d.Store().WithReadTx(loadCtx, func(rx *store.ReadTx) error {
					_, err := rx.SearchFTS(store.FTSSearchRequest{
						Query: "stress_canary_memory",
						Limit: 8,
					})
					return err
				}); err != nil {
					recordErr(err)
				} else {
					webReadSuccess.Add(1)
				}
			}
		}()
	}

	// Workload C: Concurrent background importer observing Codex + Pi transcripts via UDS ClientHook.
	now := time.Now().UTC().Add(-time.Minute)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			var sessionID, transcriptPath string
			if idx%2 == 0 {
				r := codexRoot.WriteRollout(t, testkit.CodexRolloutSpec{
					Timestamp: now.Add(time.Duration(idx) * time.Second),
					Cwd:       repoDir,
					Git:       &testkit.CodexGitMeta{CommitHash: head},
					Records: []testkit.CodexRecord{
						testkit.CodexUserMessage(now.Add(time.Duration(idx+1)*time.Second), fmt.Sprintf("stress codex msg %d", idx)),
					},
				})
				sessionID, transcriptPath = r.ThreadID, r.AbsPath
			} else {
				p := piRoot.WriteSession(t, testkit.PiSessionSpec{
					Timestamp: now.Add(time.Duration(idx) * time.Second),
					Cwd:       repoDir,
					Records: []testkit.PiRecord{
						testkit.PiUserMessage(fmt.Sprintf("u-%d", idx), now.Add(time.Duration(idx+1)*time.Second), fmt.Sprintf("stress pi msg %d", idx)),
					},
				})
				sessionID, transcriptPath = p.SessionID, p.AbsPath
			}
			hc, err := ipc.Connect(loadCtx, d.SocketPath(), "stress-v2", ipc.ClientHook, 3*time.Second)
			if err != nil {
				recordErr(err)
				return
			}
			defer hc.Close()
			if _, err := hc.ObserveSessionSource(loadCtx, ipc.ObserveSessionSourceCommand{
				SessionID:      sessionID,
				TranscriptPath: transcriptPath,
			}); err != nil {
				recordErr(err)
			} else {
				importObserved.Add(1)
			}
		}(i)
	}

	// Workload D: Concurrent 4-way LLM worker pool executing against local httptest stub.
	var (
		llmMu       sync.Mutex
		llmActive   int
		llmPeak     int
		llmCalls    atomic.Int32
		fourReached = make(chan struct{})
		fourOnce    sync.Once
	)
	stub := testkit.NewDynamicProviderStub(t, func(req testkit.CapturedRequest, stop <-chan struct{}) testkit.StubResponse {
		llmMu.Lock()
		llmActive++
		if llmActive > llmPeak {
			llmPeak = llmActive
		}
		if llmActive == 4 {
			fourOnce.Do(func() { close(fourReached) })
		}
		llmMu.Unlock()

		select {
		case <-fourReached:
		case <-time.After(150 * time.Millisecond):
		case <-stop:
		}

		llmMu.Lock()
		llmActive--
		llmMu.Unlock()
		llmCalls.Add(1)
		return testkit.OpenAIChatResponse(`{"ok":true}`, 40, 10, 0)
	})
	llmSem := llm.NewDynamicSemaphore(4)
	wg.Add(1)
	go func() {
		defer wg.Done()
		var llmWG sync.WaitGroup
		httpClient := &http.Client{Timeout: 3 * time.Second}
		for i := 0; i < 8; i++ {
			llmWG.Add(1)
			go func() {
				defer llmWG.Done()
				permit, err := llmSem.Acquire(loadCtx)
				if err != nil {
					return
				}
				defer permit.Release()
				resp, err := httpClient.Post(stub.BaseURL("/v1/chat/completions"), "application/json", strings.NewReader(`{"model":"test"}`))
				if err == nil {
					_ = resp.Body.Close()
				}
			}()
		}
		llmWG.Wait()
	}()

	// Workload E: Execute QuiesceForBackup right in the middle of live concurrent traffic!
	time.Sleep(15 * time.Millisecond)
	bkJobID := model.NewJobID().String()
	bkRes, bkErr := d.Barrier().RunQuiescedBackup(
		loadCtx,
		d.Store(),
		store.BackupOptions{
			JobID:                   bkJobID,
			SanitizeRuntimeSnapshot: daemon.SanitizeRuntimeSnapshotForBackup,
			ValidateRuntimeSnapshot: daemon.ValidateRuntimeSnapshotForBackup,
			NowUS:                   time.Now().UTC().UnixMicro(),
		},
		scheduler.MaintenanceHooks{},
	)
	if bkErr != nil {
		recordErr(bkErr)
		t.Fatalf("QuiesceForBackup failed under concurrent load: %v", bkErr)
	}
	if _, err := store.VerifyBackup(bkRes.BackupDir, store.VerifyBackupOptions{
		ValidateRuntimeSnapshot: daemon.ValidateRuntimeSnapshotForBackup,
	}); err != nil {
		t.Fatalf("VerifyBackup failed: %v", err)
	}

	wg.Wait()

	if got := sqliteBusyCount.Load(); got != 0 {
		t.Fatalf("observed %d SQLITE_BUSY errors under concurrent stress, want 0", got)
	}
	if mcpSuccesses.Load() == 0 || webReadSuccess.Load() == 0 || importObserved.Load() == 0 {
		t.Fatalf("expected non-zero progress across workloads: mcp=%d web=%d import=%d",
			mcpSuccesses.Load(), webReadSuccess.Load(), importObserved.Load())
	}
	if llmCalls.Load() != 8 || llmPeak != 4 || llmSem.InUse() != 0 {
		t.Fatalf("4-way LLM pool anomaly: calls=%d peak=%d inUse=%d", llmCalls.Load(), llmPeak, llmSem.InUse())
	}

	// Workload F: External RO reader holding WAL transaction -> non-fatal ErrBackupWALBusy,
	// zero leftover .staging-* dirs, and writer stays 100% healthy!
	dbPath := filepath.Join(env.StoreDir, "evertrace.sqlite")
	extRO, err := sqliteutil.OpenReadOnlyNoFollow(dbPath, 1000)
	if err != nil {
		t.Fatalf("open external RO: %v", err)
	}
	if err := extRO.Exec(`BEGIN DEFERRED`); err != nil {
		_ = extRO.Close()
		t.Fatal(err)
	}
	stmt, _, err := extRO.Prepare(`SELECT COUNT(*) FROM atoms`)
	if err != nil {
		_ = extRO.Close()
		t.Fatal(err)
	}
	_ = stmt.Step()
	_ = stmt.Close()
	// Perform one write so WAL has uncheckpointed frames pinned by extRO.
	if err := d.Store().WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertWorkCheckpoint(store.WorkCheckpoint{
			CheckpointKey:     "stress-wal-pin-" + model.NewRevisionID().String(),
			EpisodeRevisionID: model.NewRevisionID().String(),
			PayloadJSON:       `{}`,
		})
	}); err != nil {
		_ = extRO.Close()
		t.Fatal(err)
	}
	_, walBusyErr := d.Store().QuiesceForBackup(context.Background(), store.BackupOptions{
		JobID: model.NewJobID().String(),
		NowUS: time.Now().UTC().UnixMicro(),
	})
	_ = extRO.Exec(`COMMIT`)
	_ = extRO.Close()
	if !errors.Is(walBusyErr, store.ErrBackupWALBusy) {
		t.Fatalf("expected ErrBackupWALBusy while external RO pins WAL, got %v", walBusyErr)
	}
	// Verify 0 leftover .staging-* directories and writer stays healthy.
	if entries, err := os.ReadDir(filepath.Join(env.DataDir, "backups")); err == nil {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".staging-") {
				t.Fatalf("leftover staging dir after ErrBackupWALBusy: %s", e.Name())
			}
		}
	}
	if err := d.Store().WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertWorkCheckpoint(store.WorkCheckpoint{
			CheckpointKey:     "stress-post-wal-busy-" + model.NewRevisionID().String(),
			EpisodeRevisionID: model.NewRevisionID().String(),
			PayloadJSON:       `{}`,
		})
	}); err != nil {
		t.Fatalf("writer unhealthy after ErrBackupWALBusy: %v", err)
	}

	// Clean SIGTERM shutdown + 0 goroutine leaks!
	sigCh <- syscall.SIGTERM
	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("daemon.Serve returned error on SIGTERM: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("daemon did not exit within 5s after SIGTERM")
	}
	stub.Close()
	stressWaitGoroutinesSettled(t, baselineGoroutines, 2, 3*time.Second)
}

// Stress Suite #2:
// Subprocess compiled `evertraced` under concurrent UDS traffic receives SIGTERM ->
// clean exit, socket unlinked, integrity_check + FK + FTS5 parity clean, restart succeeds!
func TestStressSIGTERMSubprocessRestartRecoveryAndIntegrity(t *testing.T) {
	env := testkit.NewEnv(t)
	env.WriteConfig(t, "[llm]\nenabled = false\n")

	repoDir := filepath.Join(env.Root, "sigterm-repo")
	gitRepo := testkit.InitGitRepo(t, repoDir)
	head := gitRepo.CommitFile(t, "lib.go", []byte("package lib\n"), "init")

	codexRoot := testkit.NewCodexFixtureRoot(t, env.HomeDir)
	testkit.WriteFile600(t, filepath.Join(codexRoot.CodexHome, "config.toml"),
		[]byte(fmt.Sprintf("[projects.%q]\ntrust_level = \"trusted\"\n", repoDir)))

	// Seed repo + atom before starting subprocess daemon.
	st, err := store.OpenWriter(env.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	repoID, _, atomID, _ := stressSeedRepoAndAtom(t, st, repoDir)
	_ = st.Close()

	now := time.Now().UTC().Add(-time.Minute)
	rollout := codexRoot.WriteRollout(t, testkit.CodexRolloutSpec{
		Timestamp: now,
		Cwd:       repoDir,
		Git:       &testkit.CodexGitMeta{CommitHash: head},
		Records: []testkit.CodexRecord{
			testkit.CodexUserMessage(now.Add(time.Second), "SIGTERM_RECOVERY_MARKER"),
		},
	})

	dp := testkit.StartDaemon(t, env, testkit.DaemonOptions{
		Env: []string{"CODEX_HOME=" + codexRoot.CodexHome},
	})

	// Hammer the live compiled daemon with concurrent MCP + CLI + Hook calls, then SIGTERM mid-flight!
	stopTraffic := make(chan struct{})
	var trafficWG sync.WaitGroup
	for i := 0; i < 4; i++ {
		trafficWG.Add(1)
		go func(id int) {
			defer trafficWG.Done()
			c, err := dp.Dial(context.Background(), ipc.ClientMCP)
			if err != nil {
				return
			}
			defer c.Close()
			for {
				select {
				case <-stopTraffic:
					return
				default:
				}
				_, err := c.Call(context.Background(), model.NewRequestID(), ipc.Command{
					Kind: ipc.CommandMcpCall,
					McpCall: &ipc.McpCallCommand{
						Input: model.McpToolInput{
							Action:    model.McpActionSearch,
							Workspace: repoID.String(),
							Input:     "stress_canary_memory",
							Refs:      codec.NonNilSlice[string]{},
						},
						ClientCwd: repoDir,
					},
				})
				if err != nil {
					return
				}
			}
		}(i)
	}

	// Trigger session observation while MCP traffic is running.
	if hc, err := dp.Dial(context.Background(), ipc.ClientHook); err == nil {
		_, _ = hc.ObserveSessionSource(context.Background(), ipc.ObserveSessionSourceCommand{
			SessionID:      rollout.ThreadID,
			TranscriptPath: rollout.AbsPath,
		})
		_ = hc.Close()
	}

	time.Sleep(80 * time.Millisecond)
	if err := dp.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM: %v", err)
	}
	close(stopTraffic)
	trafficWG.Wait()

	if err := dp.Wait(); err != nil {
		t.Fatalf("evertraced did not exit cleanly after SIGTERM: %v\nstderr=%s", err, dp.Stderr())
	}
	if _, err := os.Lstat(env.SocketPath); !os.IsNotExist(err) {
		t.Fatalf("socket not unlinked on SIGTERM: %v", err)
	}

	// Verify SQLite integrity, FK integrity, and FTS5 parity offline!
	dbPath := filepath.Join(env.StoreDir, "evertrace.sqlite")
	conn, err := sqliteutil.OpenReadOnlyNoFollow(dbPath, 1000)
	if err != nil {
		t.Fatalf("open DB after SIGTERM: %v", err)
	}
	checkSingleText := func(q, want string) {
		t.Helper()
		s, _, err := conn.Prepare(q)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if !s.Step() || strings.ToLower(s.ColumnText(0)) != want {
			t.Fatalf("%s = %q, want %q", q, s.ColumnText(0), want)
		}
	}
	checkSingleText(`PRAGMA integrity_check`, "ok")
	if fk, _, err := conn.Prepare(`PRAGMA foreign_key_check`); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	} else {
		if fk.Step() {
			_ = fk.Close()
			_ = conn.Close()
			t.Fatal("foreign_key_check found violations after SIGTERM")
		}
		_ = fk.Close()
	}
	var docsCnt, ftsCnt int64
	if s, _, err := conn.Prepare(`SELECT COUNT(*) FROM search_docs`); err == nil {
		if s.Step() {
			docsCnt = s.ColumnInt64(0)
		}
		_ = s.Close()
	}
	if s, _, err := conn.Prepare(`SELECT COUNT(*) FROM search_fts_docsize`); err == nil {
		if s.Step() {
			ftsCnt = s.ColumnInt64(0)
		}
		_ = s.Close()
	}
	_ = conn.Close()
	if docsCnt == 0 || docsCnt != ftsCnt {
		t.Fatalf("FTS5 parity mismatch after SIGTERM: search_docs=%d search_fts_docsize=%d", docsCnt, ftsCnt)
	}

	// Restart fresh compiled `evertraced` on same data_dir and verify healthy serving!
	dp2 := testkit.StartDaemon(t, env, testkit.DaemonOptions{
		Env: []string{"CODEX_HOME=" + codexRoot.CodexHome},
	})
	defer func() { _ = dp2.Stop(3 * time.Second) }()

	c2, err := dp2.Dial(context.Background(), ipc.ClientMCP)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	resp, err := c2.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandMcpCall,
		McpCall: &ipc.McpCallCommand{
			Input: model.McpToolInput{
				Action:    model.McpActionGet,
				Workspace: repoID.String(),
				Input:     atomID.String(),
				Refs:      codec.NonNilSlice[string]{},
			},
			ClientCwd: repoDir,
		},
	})
	if err != nil || resp.McpResult == nil || resp.McpResult.Status != ipc.McpStatusOk || len(resp.McpResult.Items.Evidence) == 0 {
		t.Fatalf("post-restart MCP get failed: resp=%+v err=%v", resp, err)
	}
}

// Stress Suite #3:
// Quota-exhaustion HTTP 401/402/403/429 zero-retry-storm & flat-RSS check (`runtime.MemStats`, commit 642e259f)!
func TestStressQuotaExhaustion401402403429ZeroRetryStormAndFlatRSS(t *testing.T) {
	statuses := []struct {
		code       int
		retryAfter string
		minCool    time.Duration
	}{
		{http.StatusUnauthorized, "", 300 * time.Second},
		{http.StatusPaymentRequired, "", 300 * time.Second},
		{http.StatusForbidden, "", 300 * time.Second},
		{http.StatusTooManyRequests, "120", 120 * time.Second},
	}

	for _, tc := range statuses {
		tc := tc
		t.Run(fmt.Sprintf("HTTP_%d", tc.code), func(t *testing.T) {
			clk := testkit.NewFakeClock(time.Date(2026, 12, 25, 14, 0, 0, 0, time.UTC))
			env := testkit.NewEnv(t)
			st, err := store.OpenWriter(env.DataDir, store.WithClock(clk.Now))
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()

			var failMode atomic.Bool
			failMode.Store(true)
			stub := testkit.NewDynamicProviderStub(t, func(_ testkit.CapturedRequest, _ <-chan struct{}) testkit.StubResponse {
				if failMode.Load() {
					return testkit.FaultResponse(tc.code, tc.retryAfter)
				}
				return testkit.OpenAIChatResponse(`{"compressed_items":[{"idx":0,"text":"ok"}]}`, 10, 5, 0)
			})

			cfg := config.DefaultConfig()
			u, err := config.ParseBaseURL(stub.BaseURL("/v1"))
			if err != nil {
				t.Fatal(err)
			}
			cfg.Llm.Enabled = true
			cfg.Llm.Provider = "openai_compatible"
			cfg.Llm.BaseURL = u
			cfg.Llm.Model = "stress-model"
			cfg.Llm.APIKeyEnv = "EVERTRACE_STRESS_KEY"
			cfg.Llm.MaxConcurrency = 4
			cfg.Dreaming.ForgettingEnabled = false
			effCfg, err := config.NewEffectiveConfig(cfg)
			if err != nil {
				t.Fatal(err)
			}

			cb := llm.NewCircuitBreaker(clk)
			sem := llm.NewDynamicSemaphore(4)
			client, err := llm.NewSemanticClient(
				cfg.Llm,
				llm.WithClock(clk),
				llm.WithCircuitBreaker(cb),
				llm.WithSemaphore(sem),
				llm.WithEnvLookup(func(k string) (string, bool) {
					if k == "EVERTRACE_STRESS_KEY" {
						return "sk-stress-dummy-key", true
					}
					return "", false
				}),
			)
			if err != nil {
				t.Fatalf("NewSemanticClient: %v", err)
			}

			sched, err := scheduler.New(scheduler.Options{
				Store:          st,
				Config:         effCfg,
				Clock:          clk,
				LLMClient:      client,
				CircuitBreaker: cb,
				Semaphore:      sem,
			})
			if err != nil {
				t.Fatalf("scheduler.New: %v", err)
			}

			// First provider call trips circuit IMMEDIATELY on single 401/402/403/429!
			probeItems := []llm.ToolPreCompressItem{{Idx: 0, Role: "tool", Text: "ping"}}
			_, _, callErr := client.CompressToolChunk(context.Background(), probeItems, nil)
			if callErr == nil {
				t.Fatalf("HTTP %d expected error", tc.code)
			}
			if stub.RequestCount() != 1 {
				t.Fatalf("HTTP %d expected exactly 1 HTTP request before trip, got %d", tc.code, stub.RequestCount())
			}
			endpoint, ok := llm.LLMEndpointForConfig(cfg.Llm)
			if !ok {
				t.Fatal("LLMEndpointForConfig failed")
			}
			if rem := cb.CooldownRemaining(endpoint); rem < tc.minCool {
				t.Fatalf("HTTP %d cooldown=%v < min %v", tc.code, rem, tc.minCool)
			}

			// Seed 12 queued LLM jobs to verify scheduler does ZERO retries and holds flat RSS across 25 ticks!
			cfgHash := effCfg.Hash()
			modelName := cfg.Llm.Model
			if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
				for i := 0; i < 12; i++ {
					if err := tx.UpsertJob(store.Job{
						JobID:             model.NewJobID().String(),
						IdempotencyKey:    fmt.Sprintf("stress-quota-%d-%d", tc.code, i),
						Kind:              scheduler.JobKindSemanticSynthesis,
						TargetRevision:    model.NewRevisionID().String(),
						TargetWatermark:   1,
						TargetGeneration:  1,
						AlgorithmRevision: "v1",
						ModelID:           &modelName,
						Priority:          0,
						State:             "queued",
						Attempt:           1,
						ConfigHash:        cfgHash,
						BudgetJSON:        `{"max_input_tokens":1000,"max_output_tokens":200,"max_calls":1,"max_wall_time_ms":5000}`,
						OccurredAtUS:      clk.NowUS(),
					}); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}

			// Baseline heap allocation before repeated cooldown ticks.
			runtime.GC()
			var mBefore runtime.MemStats
			runtime.ReadMemStats(&mBefore)

			for tick := 0; tick < 25; tick++ {
				clk.Advance(2 * time.Second)
				// Direct client calls during cooldown MUST fail fast without touching HTTP!
				_, _, _ = client.CompressToolChunk(context.Background(), probeItems, nil)
				if _, err := sched.RunOnce(context.Background()); err != nil {
					t.Fatalf("tick %d RunOnce: %v", tick, err)
				}
			}

			// ZERO retry storm: HTTP request count MUST STILL BE 1!
			if got := stub.RequestCount(); got != 1 {
				t.Fatalf("HTTP %d RETRY STORM: expected 1 total HTTP call during cooldown, got %d", tc.code, got)
			}

			// Flat-RSS check: HeapAlloc growth must stay tiny (< 16 MiB, zero 300MB+ snapshot leak!).
			runtime.GC()
			var mAfter runtime.MemStats
			runtime.ReadMemStats(&mAfter)
			var deltaBytes int64
			if mAfter.HeapAlloc > mBefore.HeapAlloc {
				deltaBytes = int64(mAfter.HeapAlloc - mBefore.HeapAlloc)
			}
			const maxHeapDelta = 16 << 20
			if deltaBytes > maxHeapDelta {
				t.Fatalf("HTTP %d RSS/HeapAlloc grew by %d bytes (> %d ceiling)", tc.code, deltaBytes, maxHeapDelta)
			}

			// Config hot-reload clears breaker immediately so recovery succeeds when quota returns!
			failMode.Store(false)
			sched.OnConfigReload(effCfg)
			if cb.EntryCount() != 0 {
				t.Fatalf("expected circuit breaker cleared on reload, got %d entries", cb.EntryCount())
			}
			res, _, err := client.CompressToolChunk(context.Background(), probeItems, nil)
			if err != nil || len(res) == 0 || res[0].Text != "ok" {
				t.Fatalf("post-reload recovery call failed: res=%+v err=%v", res, err)
			}
			if stub.RequestCount() != 2 {
				t.Fatalf("expected 2 total HTTP calls (1 initial fail + 1 post-reload recovery), got %d", stub.RequestCount())
			}
		})
	}
}

// Stress Suite #4:
// Concurrent single-use `@bound:v1:` claim race (24 goroutines -> 1 winner),
// concurrent `CueAuthorize` race (16 goroutines -> 1 winner, 0 SQLITE_BUSY),
// concurrent `DeviceKeyStore.LoadOrCreate` convergence (16 goroutines -> identical key)!
func TestStressConcurrentSingleUseBindingCueAuthorizeAndDeviceKey(t *testing.T) {
	// A. Concurrent DeviceKeyStore.LoadOrCreate convergence (16 goroutines).
	t.Run("DeviceKeyLoadOrCreateRace", func(t *testing.T) {
		keyDir := filepath.Join(testkit.TempDir(t), "keys")
		ks := security.NewDeviceKeyStore(keyDir)
		const workers = 16
		keys := make([]*security.DeviceKey, workers)
		errs := make([]error, workers)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				k, err := ks.LoadOrCreate()
				errs[idx] = err
				if err == nil {
					keys[idx] = k
				}
			}(i)
		}
		close(start)
		wg.Wait()
		for i := 0; i < workers; i++ {
			if errs[i] != nil {
				t.Fatalf("worker %d LoadOrCreate failed: %v", i, errs[i])
			}
			if keys[i] == nil || !keys[i].Equal(keys[0]) {
				t.Fatalf("worker %d key diverged from worker 0", i)
			}
		}
		st, err := os.Stat(filepath.Join(keyDir, "active.key"))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("active.key perm=%o err=%v", st.Mode().Perm(), err)
		}
	})

	// B. Concurrent single-use `@bound:v1:` claim race (24 goroutines -> strictly 1 winner).
	t.Run("SingleUseBoundClaimRace", func(t *testing.T) {
		keyDir := filepath.Join(testkit.TempDir(t), "keys")
		key, err := security.NewDeviceKeyStore(keyDir).LoadOrCreate()
		if err != nil {
			t.Fatal(err)
		}
		clk := testkit.NewFakeClock(time.Unix(1_700_000_000, 0).UTC())
		auth, err := mcpsvc.NewBindingAuthority(key, mcpsvc.WithBindingClock(clk.Now))
		if err != nil {
			t.Fatal(err)
		}
		ref := "atom:019c0000-0000-7000-8000-000000000001"
		grant, err := auth.Issue(mcpsvc.BindingIssue{
			SessionID:                "stress-sess",
			TurnID:                   "turn-1",
			ToolUseID:                "tool-1",
			Action:                   "search",
			Workspace:                "@active",
			Input:                    "concurrent-needle",
			Refs:                     []string{ref},
			LauncherProtocolRevision: hwcodex.BindingProtocolRevision,
		})
		if err != nil {
			t.Fatal(err)
		}

		const workers = 24
		call := hwcodex.CanonicalBindingCall{
			Action:    "search",
			Workspace: grant.BoundWorkspace,
			Input:     "concurrent-needle",
			Refs:      []string{ref},
		}
		var (
			wg      sync.WaitGroup
			winners atomic.Int32
		)
		start := make(chan struct{})
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if _, err := auth.Resolve(call); err == nil {
					winners.Add(1)
				}
			}()
		}
		close(start)
		wg.Wait()
		if got := winners.Load(); got != 1 {
			t.Fatalf("single-use @bound:v1: race winners=%d, want strictly 1", got)
		}
	})

	// C. Concurrent CueAuthorize race (16 goroutines -> strictly 1 winner, 0 SQLITE_BUSY).
	t.Run("CueAuthorizeSingleWinnerRace", func(t *testing.T) {
		env := testkit.NewEnv(t)
		st, err := store.OpenWriter(env.DataDir)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()

		nowUS := int64(1_700_000_000_000_000)
		manifest := "adapter:stress-v1"
		sessionID := "session:stress-cue"
		laneID := model.NewExecutionLaneID()
		laneKey := "lane:main"
		taskID := model.NewTaskID()
		wsID := model.NewWorkstreamID()
		epID := model.NewWorkEpisodeID()
		epRev := model.NewRevisionID()
		repoID := model.NewRepositoryID()
		wtID := model.NewWorktreeID()
		opID := model.NewOperationID()
		bindID := model.NewWorkBindingRevisionID()
		srcRev := model.NewRevisionID()

		contract := model.FutureCueContract{
			SourceRevisionID:     srcRev,
			TriggerFamily:        model.TriggerProspectiveObligation,
			ConditionIRVersion:   1,
			MatchExpr:            model.ConstraintEq(model.FieldPhaseKind, model.TextValue(string(model.PhaseVerify))),
			SuppressExpr:         model.ConstraintEq(model.FieldVerifierState, model.TextValue("failed")),
			ResolveExpr:          model.ConstraintEq(model.FieldVerifierState, model.TextValue("passed")),
			FieldRegistryVersion: model.FutureCueFieldRegistryVersion,
			CompilerVersion:      model.FutureCueCompilerVersion,
			SourceWatermark:      1,
		}
		cid, err := contract.ComputeContractID()
		if err != nil {
			t.Fatal(err)
		}
		contract.FutureCueContractID = cid

		cp := recall.CheckpointRecord{
			EpisodeID:         epID,
			EpisodeRevisionID: epRev,
			SourceWatermark:   1,
			PhaseContract: model.PhaseContract{
				LocalGoal:               "verify stress cue",
				PhaseKind:               model.PhaseVerify,
				PhaseLabel:              "verify",
				PrimaryTargets:          codec.NonNilSlice[string]{"stress"},
				EntryConditions:         codec.NonNilSlice[string]{"open"},
				AcceptanceBoundary:      "typed checkpoint",
				ExpectedStateTransition: "continue",
			},
			OpenLoops:             []string{"check race"},
			VerifierState:         model.VerifierUnverified,
			VerifierRefs:          []string{"verifier:go-test"},
			CreatedReason:         model.CheckpointManual,
			ContinuationCandidate: true,
			AlgorithmRevision:     1,
		}

		// Seed execution context + contract + active RecallNeed.
		if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
			tStr, wsStr, epStr, rStr, wStr := taskID.String(), wsID.String(), epID.String(), repoID.String(), wtID.String()
			laneJSON, _ := json.Marshal(recall.LaneRecord{
				ExecutionLaneID: laneID, HostSessionID: sessionID, HostLaneKey: laneKey,
				Status: "active", AdapterManifestIDs: []string{manifest}, OperationIDs: []model.OperationID{opID},
			})
			if err := tx.UpsertCaptureLane(store.CaptureLane{ExecutionLaneID: laneID.String(), LaneRevision: 1, Status: "active", LaneJSON: string(laneJSON)}); err != nil {
				return err
			}
			taskJSON, _ := json.Marshal(map[string]any{"task_id": tStr, "lifecycle": "active", "canonical_goal": "stress cue"})
			if err := tx.UpsertTask(store.Task{RevisionID: model.NewRevisionID().String(), TaskID: tStr, IsCurrent: true, Lifecycle: "active", CanonicalGoal: "stress cue", CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(taskJSON)}); err != nil {
				return err
			}
			wsJSON, _ := json.Marshal(recall.WorkstreamRecord{WorkstreamID: wsID, TaskID: taskID, Status: "active", ExecutionLaneIDs: []model.ExecutionLaneID{laneID}, ActiveEpisodeID: &epID, RepositoryID: &repoID, WorktreeID: &wtID})
			if err := tx.UpsertWorkstream(store.Workstream{RevisionID: model.NewRevisionID().String(), WorkstreamID: wsStr, IsCurrent: true, TaskID: tStr, RepositoryID: &rStr, WorktreeID: &wStr, Status: "active", PayloadJSON: string(wsJSON)}); err != nil {
				return err
			}
			epJSON, _ := json.Marshal(model.WorkEpisode{
				EpisodeID: epID, RevisionID: epRev, RevisionGeneration: 1, TaskID: taskID, WorkstreamID: wsID,
				RepositoryInstanceID: &repoID, WorktreeInstanceID: &wtID, PhaseContract: cp.PhaseContract,
				SessionIDs: codec.NonNilSlice[string]{sessionID}, ExecutionLaneIDs: codec.NonNilSlice[model.ExecutionLaneID]{laneID},
				LifecycleStatus: model.EpisodeOpen, BoundaryStatus: model.BoundaryProvisional,
				SelectedAttemptIDs: codec.NonNilSlice[model.AttemptID]{}, CompetingAttemptGroupIDs: codec.NonNilSlice[model.CompetingAttemptGroupID]{},
				CheckpointRefs: codec.NonNilSlice[string]{cp.StableKey()}, SegmentationCorrectionRefs: codec.NonNilSlice[model.RevisionID]{},
				SourceWatermark: 1,
			})
			if err := tx.UpsertWorkEpisode(store.WorkEpisode{
				RevisionID: epRev.String(), EpisodeID: epStr, IsCurrent: true, TaskID: tStr, WorkstreamID: wsStr,
				RepositoryID: &rStr, WorktreeID: &wStr, LifecycleStatus: "open", BoundaryStatus: "provisional",
				SourceWatermark: 1, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(epJSON),
			}, sessionID); err != nil {
				return err
			}
			cpJSON, _ := json.Marshal(cp)
			if err := tx.UpsertWorkCheckpoint(store.WorkCheckpoint{CheckpointKey: cp.StableKey(), EpisodeRevisionID: epRev.String(), PayloadJSON: string(cpJSON)}); err != nil {
				return err
			}
			bindJSON, _ := json.Marshal(map[string]any{
				"work_binding_revision_id": bindID.String(), "operation_id": opID.String(), "assignment_status": "resolved",
				"task_id": tStr, "workstream_id": wsStr, "episode_id": epStr, "scope_effect_refs": []string{},
			})
			if err := tx.UpsertWorkBinding(store.WorkBinding{
				RecordID: bindID.String(), RecordKind: "work_binding", ObjectID: opID.String(), RevisionID: bindID.String(),
				Generation: 1, IsCurrent: true, PrimaryTaskID: &tStr, PrimaryWorkstreamID: &wsStr, EpisodeID: &epStr,
				RepositoryID: &rStr, WorktreeID: &wStr, ResolutionState: "resolved", RecordedAtUS: nowUS, PayloadJSON: string(bindJSON),
			}); err != nil {
				return err
			}
			contractJSON, _ := json.Marshal(contract)
			if err := tx.UpsertRecallTrigger(store.RecallTrigger{
				ContractID:       hex.EncodeToString(cid[:]),
				SourceRevisionID: srcRev.String(),
				TaskID:           &tStr,
				SourceWatermark:  1,
				PayloadJSON:      string(contractJSON),
			}); err != nil {
				return err
			}
			return nil
		}); err != nil {
			t.Fatalf("seed cue context: %v", err)
		}

		snap := env.PublishSnapshot(t, testkit.SnapshotOptions{
			Generation:                 1,
			RecoveryGate:               hostwire.RecoveryGateDisabled,
			RecallCueGate:              hostwire.RecallCueGateActive,
			RecallCueAdapterManifestID: manifest,
		})
		worker, err := recall.NewWorker(recall.WorkerConfig{
			Store:   st,
			DataDir: env.DataDir,
			Runtime: snap,
			Clock:   func() int64 { return nowUS },
		})
		if err != nil {
			t.Fatalf("recall.NewWorker: %v", err)
		}
		if err := worker.ProcessBatch(context.Background(), false); err != nil {
			t.Fatalf("worker.ProcessBatch: %v", err)
		}
		pubSnap, err := hostwire.LoadRuntimeSnapshot(env.SnapshotPath)
		if err != nil || len(pubSnap.RecallCues) != 1 {
			t.Fatalf("expected 1 published recall cue, got %+v err=%v", pubSnap, err)
		}
		modelCue, err := recall.FromHostwireCue(pubSnap.RecallCues[0])
		if err != nil {
			t.Fatalf("FromHostwireCue: %v", err)
		}

		cueSvc := recall.NewCueService(recall.CueServiceConfig{
			Store:             st,
			Gate:              hostwire.RecallCueGateActive,
			AdapterManifestID: manifest,
			RuntimeGeneration: 1,
			DataDir:           env.DataDir,
			Clock:             func() int64 { return nowUS + 1000 },
		})

		const racers = 16
		var (
			wg        sync.WaitGroup
			winners   atomic.Int32
			busyCount atomic.Int32
		)
		start := make(chan struct{})
		for i := 0; i < racers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				res, err := cueSvc.Authorize(context.Background(), recall.CueAuthorizeRequest{Snapshot: modelCue})
				if stressIsSQLiteBusy(err) {
					busyCount.Add(1)
				}
				if err == nil && res.Status == ipc.RecallCueStatusAuthorized {
					winners.Add(1)
				}
			}()
		}
		close(start)
		wg.Wait()
		if busyCount.Load() != 0 {
			t.Fatalf("CueAuthorize race saw %d SQLITE_BUSY errors", busyCount.Load())
		}
		if got := winners.Load(); got != 1 {
			t.Fatalf("CueAuthorize race winners=%d, want strictly 1", got)
		}
	})
}

// Stress Suite #5:
// UDS Slowloris partial-frame timeout vs healthy concurrent clients + idle interactive survival + 0 goroutine leaks!
func TestStressUDSSlowlorisPartialFrameTimeoutAndIdleIsolation(t *testing.T) {
	runtime.GC()
	baselineGoroutines := runtime.NumGoroutine()

	env := testkit.NewEnv(t)
	opts := ipc.DefaultServerOptions("stress-uds")
	opts.FrameTimeout = 150 * time.Millisecond
	opts.ShutdownGrace = time.Second

	srv, err := ipc.BindServer(env.DataDir, opts)
	if err != nil {
		t.Fatalf("BindServer: %v", err)
	}
	srvCtx, cancelSrv := context.WithCancel(context.Background())
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Serve(srvCtx, ipc.Handlers{
			Handle: func(_ context.Context, _ *ipc.ConnContext, _ model.RequestID, cmd ipc.Command) (ipc.Response, error) {
				if cmd.Kind == ipc.CommandHealth {
					return ipc.Response{
						Kind: ipc.ResponseHealth,
						Health: &ipc.HealthResponse{
							ProtocolVersion:     ipc.ProtocolVersion,
							Mode:                ipc.HealthModeNormal,
							ConfigVersion:       1,
							EffectiveConfigHash: strings.Repeat("a", 64),
							AlgorithmRevision:   1,
						},
					}, nil
				}
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unexpected")
			},
		})
	}()

	// 1. Open 1 interactive CLI connection that stays IDLE across >2 * FrameTimeout!
	idleClient, err := ipc.Connect(context.Background(), env.SocketPath, "stress-uds", ipc.ClientCLI, time.Second)
	if err != nil {
		t.Fatalf("connect idle client: %v", err)
	}
	defer idleClient.Close()

	// 2. Launch 4 slowloris connections that complete handshake, send 1 byte of frame length, and stall!
	var slowWG sync.WaitGroup
	var slowClosed atomic.Int32
	for i := 0; i < 4; i++ {
		slowWG.Add(1)
		go func() {
			defer slowWG.Done()
			conn, err := net.DialTimeout("unix", env.SocketPath, time.Second)
			if err != nil {
				return
			}
			defer conn.Close()
			hs := ipc.ClientEnvelope{
				Kind: ipc.ClientEnvelopeHandshake,
				Handshake: &ipc.Handshake{
					ProtocolVersion: ipc.ProtocolVersion,
					ClientKind:      ipc.ClientCLI,
					BuildID:         "slowloris",
					MaxFrame:        uint32(ipc.MaxFrameBytes),
				},
			}
			if err := ipc.WriteFrameDeadline(conn, hs, ipc.MaxFrameBytes, time.Second); err != nil {
				return
			}
			var ack ipc.ServerEnvelope
			if err := ipc.ReadFrameDeadline(conn, ipc.MaxFrameBytes, time.Second, &ack); err != nil {
				return
			}
			// Send only 1 byte of a 4-byte length prefix and stall!
			_, _ = conn.Write([]byte{0x00})
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 256)
			// Server MUST time out the started partial frame and close the connection cleanly.
			for {
				_, rErr := conn.Read(buf)
				if rErr != nil {
					slowClosed.Add(1)
					return
				}
			}
		}()
	}

	// 3. Concurrently run 8 healthy clients doing 25 Health RPCs each (200 total)!
	var (
		healthyWG sync.WaitGroup
		healthyOK atomic.Int32
	)
	for i := 0; i < 8; i++ {
		healthyWG.Add(1)
		go func() {
			defer healthyWG.Done()
			c, err := ipc.Connect(context.Background(), env.SocketPath, "stress-uds", ipc.ClientCLI, 2*time.Second)
			if err != nil {
				return
			}
			defer c.Close()
			for j := 0; j < 25; j++ {
				if h, err := c.Health(context.Background()); err == nil && h.Validate() {
					healthyOK.Add(1)
				}
			}
		}()
	}

	// Wait >2 * FrameTimeout to confirm idle interactive connection survives while slowloris connections close!
	time.Sleep(350 * time.Millisecond)
	healthyWG.Wait()
	slowWG.Wait()

	if got := healthyOK.Load(); got != 200 {
		t.Fatalf("healthy clients completed %d/200 RPCs", got)
	}
	if got := slowClosed.Load(); got != 4 {
		t.Fatalf("slowloris connections closed=%d, want 4", got)
	}
	if h, err := idleClient.Health(context.Background()); err != nil || !h.Validate() {
		t.Fatalf("idle interactive client failed after >2*FrameTimeout: h=%+v err=%v", h, err)
	}

	_ = idleClient.Close()
	cancelSrv()
	select {
	case <-srvDone:
	case <-time.After(3 * time.Second):
		t.Fatal("UDS server did not shut down cleanly")
	}
	stressWaitGoroutinesSettled(t, baselineGoroutines, 2, 3*time.Second)
}
