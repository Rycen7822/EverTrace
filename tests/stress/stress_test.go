//go:build linux

package stress_test

import (
	"context"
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

	"evertrace/app/daemon"
	"evertrace/app/scheduler"
	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/edge/wire"
	"evertrace/memory/llm"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"evertrace/tests/memtest"
	"evertrace/tests/testkit"
)

func stressIsSQLiteBusy(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToUpper(err.Error())
	return strings.Contains(msg, "SQLITE_BUSY") || strings.Contains(msg, "DATABASE IS LOCKED")
}

func stressWaitGoroutinesSettled(t testing.TB, baseline, tolerance int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		runtime.GC()
		if cur := runtime.NumGoroutine(); cur <= baseline+tolerance {
			return
		} else if time.Now().After(deadline) {
			buf := make([]byte, 128*1024)
			n := runtime.Stack(buf, true)
			t.Fatalf("goroutine leak detected: baseline=%d current=%d (tolerance=+%d)\n%s",
				baseline, cur, tolerance, string(buf[:n]))
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func TestStressConcurrentUDSMcpWebUIReadersImporterAndQuiesceBackup(t *testing.T) {
	runtime.GC()
	baselineGoroutines := runtime.NumGoroutine()

	env := testkit.NewEnv(t)
	env.WriteConfig(t, "[llm]\nenabled = false\n")

	repoDir := filepath.Join(env.Root, "stress-repo")
	head := testkit.InitGitRepo(t, repoDir).CommitFile(t, "main.go", []byte("package main\n"), "init")

	codexRoot := testkit.NewCodexFixtureRoot(t, env.HomeDir)
	testkit.WriteFile600(t, filepath.Join(codexRoot.CodexHome, "config.toml"),
		[]byte(fmt.Sprintf("[projects.%q]\ntrust_level = \"trusted\"\n", repoDir)))
	piRoot := testkit.NewPiFixtureRoot(t, env.HomeDir)
	piRoot.WriteTrustJSON(t, map[string]*bool{repoDir: testkit.BoolPtr(true)})

	envMap := map[string]string{
		"HOME": env.HomeDir, "CODEX_HOME": codexRoot.CodexHome, "PI_CODING_AGENT_DIR": piRoot.AgentDir,
	}
	sigCh := make(chan os.Signal, 4)
	d, err := daemon.Open(context.Background(), daemon.Options{
		ConfigPath: env.ConfigPath, BuildVersion: "stress-v2",
		LookupEnv:          func(k string) (string, bool) { v, ok := envMap[k]; return v, ok },
		SignalCh:           sigCh,
		ConfigPollInterval: 200 * time.Millisecond,
		ShutdownGrace:      2 * time.Second,
	})
	if err != nil {
		t.Fatalf("daemon.Open: %v", err)
	}

	repoID, wtID, atomID, atomRev := model.NewRepositoryID(), model.NewWorktreeID(), model.NewAtomID(), model.NewRevisionID()
	nowUS := time.Now().UTC().UnixMicro()
	memtest.SeedRepository(t, d.Store(), repoID, repoDir, 9001, nowUS)
	memtest.SeedWorktree(t, d.Store(), wtID, repoID, repoDir, nowUS)
	memtest.SeedAtomWithSearchDoc(
		t, d.Store(), atomID, atomRev, "repository", &repoID,
		"stress", "stress_canary_memory concurrent SQLite WAL and UDS search resilience", nowUS,
	)

	serveDone := make(chan error, 1)
	go func() { serveDone <- d.Serve(context.Background()) }()

	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(15 * time.Millisecond) {
		if c, cErr := ipc.Connect(context.Background(), d.SocketPath(), "stress-v2", ipc.ClientCLI, time.Second); cErr == nil {
			_ = c.Close()
			break
		}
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

	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			client, cErr := ipc.Connect(loadCtx, d.SocketPath(), "stress-v2", ipc.ClientMCP, 3*time.Second)
			if cErr != nil {
				recordErr(cErr)
				return
			}
			defer client.Close()
			for i := range 12 {
				action, input := model.McpActionSearch, "stress_canary_memory"
				if i%2 == 1 {
					action, input = model.McpActionGet, atomID.String()
				}
				resp, rErr := client.Call(loadCtx, model.NewRequestID(), ipc.Command{
					Kind: ipc.CommandMcpCall,
					McpCall: &ipc.McpCallCommand{
						Input: model.McpToolInput{
							Action: action, Workspace: repoID.String(), Input: input, Refs: codec.NonNilSlice[string]{},
						},
						ClientCwd: repoDir,
					},
				})
				if rErr != nil {
					recordErr(rErr)
					continue
				}
				if resp.Kind == ipc.ResponseMcpResult && resp.McpResult != nil {
					mcpSuccesses.Add(1)
				}
			}
		}()
	}

	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 16 {
				if _, err := d.OpsService().ReadState(loadCtx); err != nil {
					recordErr(err)
				} else {
					webReadSuccess.Add(1)
				}
				if err := d.Store().WithReadTx(loadCtx, func(rx *store.ReadTx) error {
					_, err := rx.SearchFTS(store.FTSSearchRequest{Query: "stress_canary_memory", Limit: 8})
					return err
				}); err != nil {
					recordErr(err)
				} else {
					webReadSuccess.Add(1)
				}
			}
		}()
	}

	now := time.Now().UTC().Add(-time.Minute)
	for i := range 4 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			var sessionID, transcriptPath string
			if idx%2 == 0 {
				r := codexRoot.WriteRollout(t, testkit.CodexRolloutSpec{
					Timestamp: now.Add(time.Duration(idx) * time.Second), Cwd: repoDir,
					Git: &testkit.CodexGitMeta{CommitHash: head},
					Records: []testkit.CodexRecord{
						testkit.CodexUserMessage(now.Add(time.Duration(idx+1)*time.Second), fmt.Sprintf("stress codex msg %d", idx)),
					},
				})
				sessionID, transcriptPath = r.ThreadID, r.AbsPath
			} else {
				p := piRoot.WriteSession(t, testkit.PiSessionSpec{
					Timestamp: now.Add(time.Duration(idx) * time.Second), Cwd: repoDir,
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
				SessionID: sessionID, TranscriptPath: transcriptPath,
			}); err != nil {
				recordErr(err)
			} else {
				importObserved.Add(1)
			}
		}(i)
	}

	var (
		llmMu       sync.Mutex
		llmActive   int
		llmPeak     int
		llmCalls    atomic.Int32
		fourReached = make(chan struct{})
		fourOnce    sync.Once
	)
	stub := testkit.NewDynamicProviderStub(t, func(_ testkit.CapturedRequest, stop <-chan struct{}) testkit.StubResponse {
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
		for range 8 {
			llmWG.Add(1)
			go func() {
				defer llmWG.Done()
				permit, err := llmSem.Acquire(loadCtx)
				if err != nil {
					return
				}
				defer permit.Release()
				if resp, err := httpClient.Post(stub.BaseURL("/v1/chat/completions"), "application/json", strings.NewReader(`{"model":"test"}`)); err == nil {
					_ = resp.Body.Close()
				}
			}()
		}
		llmWG.Wait()
	}()

	time.Sleep(15 * time.Millisecond)
	bkRes, bkErr := d.Barrier().RunQuiescedBackup(
		loadCtx, d.Store(),
		store.BackupOptions{
			JobID:                   model.NewJobID().String(),
			SanitizeRuntimeSnapshot: wire.SanitizeSnapshotBytes,
			ValidateRuntimeSnapshot: wire.ValidateSnapshotBytes,
			NowUS:                   time.Now().UTC().UnixMicro(),
		},
		scheduler.MaintenanceHooks{},
	)
	if bkErr != nil {
		t.Fatalf("QuiesceForBackup failed under concurrent load: %v", bkErr)
	}
	if _, err := store.VerifyBackup(bkRes.BackupDir, store.VerifyBackupOptions{
		ValidateRuntimeSnapshot: wire.ValidateSnapshotBytes,
	}); err != nil {
		t.Fatalf("VerifyBackup failed: %v", err)
	}
	wg.Wait()

	if got := sqliteBusyCount.Load(); got != 0 {
		t.Fatalf("observed %d SQLITE_BUSY errors under concurrent stress, want 0", got)
	}
	if mcpSuccesses.Load() == 0 || webReadSuccess.Load() == 0 || importObserved.Load() == 0 {
		t.Fatalf("expected non-zero progress: mcp=%d web=%d import=%d", mcpSuccesses.Load(), webReadSuccess.Load(), importObserved.Load())
	}
	if llmCalls.Load() != 8 || llmPeak != 4 || llmSem.InUse() != 0 {
		t.Fatalf("4-way LLM pool anomaly: calls=%d peak=%d inUse=%d", llmCalls.Load(), llmPeak, llmSem.InUse())
	}

	extRO, err := sqlite.OpenReadOnlyNoFollow(filepath.Join(env.StoreDir, "evertrace.sqlite"), 1000)
	if err != nil {
		t.Fatalf("open external RO: %v", err)
	}
	if err := extRO.Exec(`BEGIN DEFERRED`); err != nil {
		_ = extRO.Close()
		t.Fatal(err)
	}
	if stmt, _, err := extRO.Prepare(`SELECT COUNT(*) FROM atoms`); err == nil {
		_ = stmt.Step()
		_ = stmt.Close()
	}
	_ = d.Store().WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertTask(store.Task{
			RevisionID: model.NewRevisionID().String(), TaskID: model.NewTaskID().String(),
			IsCurrent: true, Lifecycle: "active", CanonicalGoal: "stress-wal-pin", PayloadJSON: `{}`,
		})
	})
	_, walBusyErr := d.Store().QuiesceForBackup(context.Background(), store.BackupOptions{
		JobID: model.NewJobID().String(), NowUS: time.Now().UTC().UnixMicro(),
	})
	_ = extRO.Exec(`COMMIT`)
	_ = extRO.Close()
	if !errors.Is(walBusyErr, store.ErrBackupWALBusy) {
		t.Fatalf("expected ErrBackupWALBusy while external RO pins WAL, got %v", walBusyErr)
	}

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
							ProtocolVersion: ipc.ProtocolVersion, Mode: ipc.HealthModeNormal,
							ConfigVersion: 1, EffectiveConfigHash: strings.Repeat("a", 64), AlgorithmRevision: 1,
						},
					}, nil
				}
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unexpected")
			},
		})
	}()

	idleClient, err := ipc.Connect(context.Background(), env.SocketPath, "stress-uds", ipc.ClientCLI, time.Second)
	if err != nil {
		t.Fatalf("connect idle client: %v", err)
	}
	defer idleClient.Close()

	var (
		slowWG     sync.WaitGroup
		healthyWG  sync.WaitGroup
		slowClosed atomic.Int32
		healthyOK  atomic.Int32
	)
	for range 4 {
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
					ProtocolVersion: ipc.ProtocolVersion, ClientKind: ipc.ClientCLI,
					BuildID: "slowloris", MaxFrame: uint32(ipc.MaxFrameBytes),
				},
			}
			if err := ipc.WriteFrameDeadline(conn, hs, ipc.MaxFrameBytes, time.Second); err != nil {
				return
			}
			var ack ipc.ServerEnvelope
			if err := ipc.ReadFrameDeadline(conn, ipc.MaxFrameBytes, time.Second, &ack); err != nil {
				return
			}
			_, _ = conn.Write([]byte{0x00})
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 256)
			for {
				if _, rErr := conn.Read(buf); rErr != nil {
					slowClosed.Add(1)
					return
				}
			}
		}()
	}

	for range 8 {
		healthyWG.Add(1)
		go func() {
			defer healthyWG.Done()
			c, err := ipc.Connect(context.Background(), env.SocketPath, "stress-uds", ipc.ClientCLI, 2*time.Second)
			if err != nil {
				return
			}
			defer c.Close()
			for range 25 {
				if h, err := c.Health(context.Background()); err == nil && h.Validate() {
					healthyOK.Add(1)
				}
			}
		}()
	}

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
