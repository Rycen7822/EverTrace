//go:build linux

package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/edge/wire"
	"evertrace/storage/store"
)

func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "et-cli-*")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func mapLookupEnv(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func runCLICmd(argv []string, deps Deps) (int, string, string) {
	var out, errBuf bytes.Buffer
	if deps.Stdout == nil {
		deps.Stdout = &out
	}
	if deps.Stderr == nil {
		deps.Stderr = &errBuf
	}
	code := Run(context.Background(), argv, deps)
	return code, out.String(), errBuf.String()
}

func writeTestConfig(t *testing.T, dir, dataDir string) string {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.Runtime.DataDir = dataDir
	cfg.Llm.Enabled = false
	eff, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := eff.ToTOML()
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath
}

func writeExecScript(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func startMockIPCServer(t *testing.T, dataDir, buildID string, handler ipc.CommandHandler) (*ipc.LocalServer, context.CancelFunc, <-chan error) {
	t.Helper()
	srv, err := ipc.BindServer(dataDir, ipc.DefaultServerOptions(buildID))
	if err != nil {
		t.Fatalf("BindServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ctx, handler) }()
	t.Cleanup(func() {
		cancel()
		<-serveErr
		_ = srv.Close()
	})
	return srv, cancel, serveErr
}

type mockWebLeaseState struct {
	receivedPort atomic.Uint32
	receivedHash atomic.Value
	leaseActive  atomic.Bool
	tcpAddr      atomic.Value
	tornDown     chan struct{}
}

func newMockWebLeaseHandler(wantHash string) (ipc.Handlers, *mockWebLeaseState) {
	st := &mockWebLeaseState{tornDown: make(chan struct{}, 32)}
	return ipc.Handlers{
		WebLease: func(_ context.Context, cc *ipc.ConnContext, req ipc.WebLeaseCommand, release <-chan struct{}) (ipc.WebLeaseReadyResponse, error) {
			if cc.ClientKind != ipc.ClientWeb || !cc.VerifiedWeb {
				return ipc.WebLeaseReadyResponse{}, model.NewError(model.ErrorUntrusted, "not verified web")
			}
			if req.ConfigHash != wantHash {
				return ipc.WebLeaseReadyResponse{}, model.NewError(model.ErrorConflict, "config hash mismatch")
			}
			st.receivedPort.Store(uint32(req.Port))
			st.receivedHash.Store(req.ConfigHash)
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				return ipc.WebLeaseReadyResponse{}, err
			}
			st.tcpAddr.Store(ln.Addr().String())
			st.leaseActive.Store(true)
			go func() {
				<-release
				_ = ln.Close()
				st.leaseActive.Store(false)
				st.tornDown <- struct{}{}
			}()
			return ipc.WebLeaseReadyResponse{
				Port: uint16(ln.Addr().(*net.TCPAddr).Port),
				URL:  "http://" + ln.Addr().String() + "/",
			}, nil
		},
	}, st
}

func TestDaemonCompanionVersionProbeAndExec(t *testing.T) {
	const testVer = "2.1.0-test"
	makePkg := func(t *testing.T) (dir, cliPath, daemonPath string) {
		t.Helper()
		dir = shortTempDir(t)
		binDir := filepath.Join(dir, "bin")
		cliPath = filepath.Join(binDir, "evertrace")
		daemonPath = filepath.Join(binDir, "evertraced")
		writeExecScript(t, cliPath, "#!/bin/sh\nexit 0\n", 0o700)
		return dir, cliPath, daemonPath
	}

	t.Run("success_and_exit_propagation", func(t *testing.T) {
		_, cliPath, daemonPath := makePkg(t)
		writeExecScript(t, daemonPath, "#!/bin/sh\necho 'evertraced "+testVer+"'\n", 0o700)
		var gotArgv0 string
		var gotArgv []string
		code, _, errStr := runCLICmd([]string{"--config", "/etc/et.toml", "--daemon", "--maintenance"}, Deps{
			BuildVersion:   testVer,
			ExecutablePath: func() (string, error) { return cliPath, nil },
			Exec: func(argv0 string, argv, _ []string) (int, error) {
				gotArgv0, gotArgv = argv0, append([]string(nil), argv...)
				return 0, nil
			},
		})
		wantArgv := daemonPath + "|--config|/etc/et.toml|--maintenance"
		if code != 0 || gotArgv0 != daemonPath || strings.Join(gotArgv, "|") != wantArgv {
			t.Fatalf("code=%d err=%q argv0=%q argv=%v", code, errStr, gotArgv0, gotArgv)
		}
		code, _, _ = runCLICmd([]string{"--daemon"}, Deps{
			BuildVersion:   testVer,
			ExecutablePath: func() (string, error) { return cliPath, nil },
			Exec:           func(string, []string, []string) (int, error) { return 1, nil },
		})
		if code != 1 {
			t.Fatalf("child exit 1 propagated as %d", code)
		}
	})

	rejectCases := []struct {
		name  string
		setup func(t *testing.T, dir, cliPath, daemonPath string) string
	}{
		{"symlink_daemon", func(t *testing.T, dir, cliPath, daemonPath string) string {
			realDaemon := filepath.Join(dir, "real-evertraced")
			writeExecScript(t, realDaemon, "#!/bin/sh\nexit 0\n", 0o700)
			if err := os.Symlink(realDaemon, daemonPath); err != nil {
				t.Fatal(err)
			}
			return cliPath
		}},
		{"symlink_current_exe", func(t *testing.T, dir, cliPath, daemonPath string) string {
			writeExecScript(t, daemonPath, "#!/bin/sh\nexit 0\n", 0o700)
			sym := filepath.Join(dir, "bin", "evertrace-link")
			if err := os.Symlink(cliPath, sym); err != nil {
				t.Fatal(err)
			}
			return sym
		}},
		{"no_PATH_fallback", func(t *testing.T, dir, cliPath, _ string) string {
			pathDir := filepath.Join(dir, "pathbin")
			writeExecScript(t, filepath.Join(pathDir, "evertraced"), "#!/bin/sh\nexit 0\n", 0o700)
			t.Setenv("PATH", pathDir+":"+os.Getenv("PATH"))
			return cliPath
		}},
		{"group_writable_daemon", func(t *testing.T, _, cliPath, daemonPath string) string {
			writeExecScript(t, daemonPath, "#!/bin/sh\nexit 0\n", 0o775)
			return cliPath
		}},
	}
	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			dir, cliPath, daemonPath := makePkg(t)
			exe := tc.setup(t, dir, cliPath, daemonPath)
			code, _, _ := runCLICmd([]string{"--daemon"}, Deps{
				BuildVersion:   testVer,
				ExecutablePath: func() (string, error) { return exe, nil },
				Exec:           func(string, []string, []string) (int, error) { t.Fatal("must not exec"); return 0, nil },
			})
			if code != 2 {
				t.Fatalf("%s: code=%d want 2", tc.name, code)
			}
		})
	}
}

func TestWebLeaseBlocksUntilSignalAndTriggersDaemonEOFTeardown(t *testing.T) {
	const testVer = "2.1.0-web"
	root := shortTempDir(t)
	dataDir := filepath.Join(root, "data")
	cfgPath := writeTestConfig(t, root, dataDir)
	eff, _, err := LoadEffectiveConfig(cfgPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	handler, st := newMockWebLeaseHandler(eff.HashHex())
	_, stopServer, _ := startMockIPCServer(t, dataDir, testVer, handler)

	startWeb := func(argv []string, sigCh <-chan os.Signal) (string, <-chan int, *bytes.Buffer) {
		t.Helper()
		pr, pw := io.Pipe()
		var errBuf bytes.Buffer
		done := make(chan int, 1)
		go func() {
			done <- Run(context.Background(), argv, Deps{Stdout: pw, Stderr: &errBuf, BuildVersion: testVer, Signals: sigCh})
			_ = pw.Close()
		}()
		line, err := bufio.NewReader(pr).ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "http://127.0.0.1:") {
			t.Fatalf("read URL line=%q err=%v stderr=%q", line, err, errBuf.String())
		}
		return line, done, &errBuf
	}

	sigCh := make(chan os.Signal, 1)
	_, doneCLI, errBuf := startWeb([]string{"--config", cfgPath, "--web"}, sigCh)
	if st.receivedPort.Load() != uint32(DefaultWebPort) || st.receivedHash.Load().(string) != eff.HashHex() {
		t.Fatalf("unexpected port/hash: %d", st.receivedPort.Load())
	}
	addr := st.tcpAddr.Load().(string)
	if c, err := net.DialTimeout("tcp", addr, time.Second); err != nil {
		t.Fatalf("expected active listener at %s: %v", addr, err)
	} else {
		_ = c.Close()
	}
	sigCh <- syscall.SIGTERM
	select {
	case code := <-doneCLI:
		if code != 0 {
			t.Fatalf("--web exited %d (stderr=%q)", code, errBuf.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("--web did not exit after SIGTERM")
	}
	select {
	case <-st.tornDown:
	case <-time.After(3 * time.Second):
		t.Fatal("daemon did not tear down TCP listener")
	}
	if st.leaseActive.Load() {
		t.Fatal("lease still active after teardown")
	}
	if c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
		_ = c.Close()
		t.Fatalf("TCP listener %s still open after UDS EOF", addr)
	}

	_, doneCLI2, errBuf2 := startWeb([]string{"--config", cfgPath, "--web", "--port", "0"}, make(chan os.Signal, 1))
	if st.receivedPort.Load() != 0 {
		t.Fatalf("ephemeral port=%d want 0", st.receivedPort.Load())
	}
	stopServer()
	select {
	case code := <-doneCLI2:
		if code != 0 {
			t.Fatalf("--web on daemon stop exited %d (stderr=%q)", code, errBuf2.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("--web did not exit on daemon shutdown")
	}
}

func TestWebLeaseErrorsConflictAndMaintenance(t *testing.T) {
	const testVer = "2.1.0-weberr"
	root := shortTempDir(t)
	dataDir := filepath.Join(root, "data")
	cfgPath := writeTestConfig(t, root, dataDir)

	var returnErr atomic.Value
	returnErr.Store(model.NewError(model.ErrorConflict, "address in use"))
	startMockIPCServer(t, dataDir, testVer, ipc.Handlers{
		WebLease: func(context.Context, *ipc.ConnContext, ipc.WebLeaseCommand, <-chan struct{}) (ipc.WebLeaseReadyResponse, error) {
			return ipc.WebLeaseReadyResponse{}, returnErr.Load().(error)
		},
	})

	for _, tc := range []struct {
		err     error
		ver     string
		wantErr string
	}{
		{model.NewError(model.ErrorConflict, "address in use"), testVer, "--port 0"},
		{model.NewError(model.ErrorMaintenanceMode, "quiesced backup"), testVer, "maintenance"},
		{model.NewError(model.ErrorConflict, "unused"), "9.9.9-mismatched", "evertrace: "},
	} {
		returnErr.Store(tc.err)
		code, _, errStr := runCLICmd([]string{"--config", cfgPath, "--web"}, Deps{BuildVersion: tc.ver})
		if code != 2 || !strings.Contains(errStr, tc.wantErr) {
			t.Fatalf("ver=%s code=%d stderr=%q want %q", tc.ver, code, errStr, tc.wantErr)
		}
	}
}

func TestOperationalIPCCommandsConfigReloadBackupExportAdminDeepDream(t *testing.T) {
	const testVer = "2.1.0-ops"
	root := shortTempDir(t)
	dataDir := filepath.Join(root, "data")
	cfgPath := writeTestConfig(t, root, dataDir)
	eff, _, err := LoadEffectiveConfig(cfgPath, nil)
	if err != nil {
		t.Fatal(err)
	}

	repoID, wtID, jobID := model.NewRepositoryID(), model.NewWorktreeID(), model.NewJobID()
	auditRef, jobRef := "audit:1", string(jobID)
	exportPath := filepath.Join(dataDir, "exports", "exp-1")
	var (
		reloadOutcome = ipc.ConfigReloadApplied
		reloadPending *[32]byte
		exportStatus  = ipc.HumanExportPublished
		repoStatus    = ipc.HumanActionApplied
	)

	srv, _, _ := startMockIPCServer(t, dataDir, testVer, ipc.Handlers{
		Handle: func(_ context.Context, cc *ipc.ConnContext, _ model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			if cc.ClientKind != ipc.ClientCLI {
				return ipc.Response{}, model.NewError(model.ErrorUntrusted, "cli only")
			}
			switch cmd.Kind {
			case ipc.CommandConfigReload:
				return ipc.Response{
					Kind:         ipc.ResponseConfigReload,
					ConfigReload: &ipc.ConfigReloadResponse{ActiveHash: eff.Hash(), PendingHash: reloadPending, Outcome: reloadOutcome},
				}, nil
			case ipc.CommandHumanGovernance:
				req := cmd.HumanGovernance
				switch req.Operation {
				case ipc.HumanGovernanceRead:
					return ipc.Response{
						Kind: ipc.ResponseHumanGovernance,
						HumanGovernance: &ipc.HumanGovernanceResponse{
							Kind:  ipc.HumanGovRespState,
							State: &ipc.ObjectReadState{Frontier: 42, EffectiveConfigHash: eff.HashHex()},
						},
					}, nil
				case ipc.HumanGovernanceAct:
					switch req.Action.Kind {
					case ipc.HumanActionCreateBackup, ipc.HumanActionVerifyBackup:
						return ipc.Response{
							Kind: ipc.ResponseHumanGovernance,
							HumanGovernance: &ipc.HumanGovernanceResponse{
								Kind:   ipc.HumanGovRespAction,
								Action: &ipc.HumanActionResult{Status: ipc.HumanActionApplied, CurrentRevisionRef: &jobRef, AuditEventRef: &auditRef},
							},
						}, nil
					case ipc.HumanActionRepositoryAccess:
						return ipc.Response{
							Kind: ipc.ResponseHumanGovernance,
							HumanGovernance: &ipc.HumanGovernanceResponse{
								Kind:   ipc.HumanGovRespAction,
								Action: &ipc.HumanActionResult{Status: repoStatus, AuditEventRef: &auditRef},
							},
						}, nil
					}
				case ipc.HumanGovernanceExport:
					return ipc.Response{
						Kind: ipc.ResponseHumanGovernance,
						HumanGovernance: &ipc.HumanGovernanceResponse{
							Kind: ipc.HumanGovRespExport,
							Export: &ipc.HumanExportResult{
								Status: exportStatus, Path: &exportPath, Frontier: 42,
								ObjectCount: uint16(len(req.Selections)), TotalBytes: 128,
							},
						},
					}, nil
				}
			case ipc.CommandSessionImportAdmin:
				if cmd.SessionImportAdmin.Action == ipc.SessionImportQueueImport {
					return ipc.Response{
						Kind:               ipc.ResponseSessionImportAdmin,
						SessionImportAdmin: &ipc.SessionImportAdminResponse{Status: ipc.SessionImportQueued},
					}, nil
				}
				return ipc.Response{
					Kind: ipc.ResponseSessionImportAdmin,
					SessionImportAdmin: &ipc.SessionImportAdminResponse{
						Status:  ipc.SessionImportPartial,
						Partial: &ipc.SessionImportAdminPartial{Changed: 1, Unavailable: 2, Remaining: 3},
					},
				}, nil
			case ipc.CommandTriggerDeepDream:
				return ipc.Response{
					Kind:               ipc.ResponseDeepDreamTriggered,
					DeepDreamTriggered: &ipc.DeepDreamTriggerResponse{Status: ipc.DeepDreamQueued, QueuedJobIDs: codec.NonNilSlice[model.JobID]{jobID}},
				}, nil
			}
			return ipc.Response{}, errors.New("unexpected command")
		},
	})

	pendingHash := eff.Hash()
	cases := []struct {
		name     string
		setup    func()
		argv     []string
		wantCode int
		wantOut  []string
		wantErr  string
	}{
		{"version", nil, []string{"--version"}, 0, []string{"evertrace " + testVer}, ""},
		{"reload_applied", nil, []string{"--config", cfgPath, "--config-reload"}, 0, []string{"reload=Applied", eff.HashHex(), "pending=none"}, ""},
		{
			"reload_restart",
			func() { reloadOutcome, reloadPending = ipc.ConfigReloadRestartRequired, &pendingHash },
			[]string{"--config-reload", "--socket", srv.SocketPath()}, 0,
			[]string{"reload=RestartRequired", "pending=" + eff.HashHex()}, "",
		},
		{
			"reload_rejected",
			func() { reloadOutcome, reloadPending = ipc.ConfigReloadRejected, nil },
			[]string{"--config", cfgPath, "--config-reload"}, 2, []string{"reload=Rejected"}, "",
		},
		{"backup_create", nil, []string{"--config", cfgPath, "--backup", "create"}, 0, []string{`"status":"queued"`}, "Job queued"},
		{"backup_verify", nil, []string{"--config", cfgPath, "--backup", "verify", string(jobID)}, 0, []string{`"status":"queued"`}, ""},
		{"export_published", nil, []string{"--config", cfgPath, "--export", "atom:1", "proc:2"}, 0, []string{`"status":"published"`}, ""},
		{
			"export_denied", func() { exportStatus = ipc.HumanExportDenied },
			[]string{"--config", cfgPath, "--export", "atom:1"}, 2, []string{`"status":"denied"`}, "",
		},
		{"admin_sess_queue", nil, []string{"--config", cfgPath, "--admin", "session", "queue", "sess_1"}, 0, []string{"queued"}, ""},
		{
			"admin_sess_revoke", nil, []string{"--config", cfgPath, "--admin", "session", "revoke", "sess_1"},
			0, []string{"partial changed=1 unavailable=2 remaining=3"}, "",
		},
		{
			"admin_repo_enable", nil, []string{"--config", cfgPath, "--admin", "repository", "enable", string(repoID), "3", string(wtID)},
			0, []string{`"status":"applied"`}, "",
		},
		{
			"admin_repo_conflict", func() { repoStatus = ipc.HumanActionConflict },
			[]string{"--config", cfgPath, "--admin", "repository", "disable", string(repoID), "3"}, 2, []string{`"status":"conflict"`}, "",
		},
		{"deep_dream", nil, []string{"--config", cfgPath, "--deep-dream", "--repo", string(repoID)}, 0, []string{`"status":"queued"`}, ""},
	}
	for _, tc := range cases {
		if tc.setup != nil {
			tc.setup()
		}
		code, out, errStr := runCLICmd(tc.argv, Deps{BuildVersion: testVer})
		if code != tc.wantCode {
			t.Fatalf("%s: code=%d want %d (out=%q err=%q)", tc.name, code, tc.wantCode, out, errStr)
		}
		for _, needle := range tc.wantOut {
			if !strings.Contains(out, needle) {
				t.Fatalf("%s: out=%q missing %q", tc.name, out, needle)
			}
		}
		if tc.wantErr != "" && !strings.Contains(errStr, tc.wantErr) {
			t.Fatalf("%s: err=%q missing %q", tc.name, errStr, tc.wantErr)
		}
	}
}

func TestOfflineCompactAndRestore(t *testing.T) {
	root := shortTempDir(t)
	dataDir, binDir := filepath.Join(root, "data"), filepath.Join(root, "bin")
	cliPath, hookPath := filepath.Join(binDir, "evertrace"), filepath.Join(binDir, "evertrace-hook")
	writeExecScript(t, cliPath, "#!/bin/sh\nexit 0\n", 0o700)
	writeExecScript(t, hookPath, "#!/bin/sh\nexit 0\n", 0o700)
	cfgPath := writeTestConfig(t, root, dataDir)
	eff, _, err := LoadEffectiveConfig(cfgPath, nil)
	if err != nil {
		t.Fatal(err)
	}

	st, err := store.OpenWriter(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := wire.ForDataDir(dataDir, 1, eff.Hash())
	if err != nil || snap.Publish(wire.SnapshotPath(dataDir)) != nil {
		_ = st.Close()
		t.Fatalf("publish snapshot failed: %v", err)
	}
	bRes, err := st.CreateBackup(context.Background(), store.BackupOptions{})
	if err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	deps := Deps{ExecutablePath: func() (string, error) { return cliPath, nil }}
	if code, out, errStr := runCLICmd([]string{"--config", cfgPath, "--compact"}, deps); code != 0 ||
		!strings.Contains(out, "before_sqlite_bytes=") || !strings.Contains(out, "after_sqlite_bytes=") {
		t.Fatalf("compact: code=%d out=%q err=%q", code, out, errStr)
	}

	externalBackup := filepath.Join(root, "backup-copy")
	if err := copyDirForTest(bRes.BackupDir, externalBackup); err != nil {
		t.Fatal(err)
	}
	if code, out, errStr := runCLICmd([]string{"--config", cfgPath, "--restore", externalBackup}, deps); code != 0 ||
		!strings.Contains(out, "restored="+dataDir) || !strings.Contains(out, "previous_root=") {
		t.Fatalf("restore: code=%d out=%q err=%q", code, out, errStr)
	}

	in := strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":` +
			`{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}` + "\n" +
			`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n" +
			`{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n",
	)
	code, out, errStr := runCLICmd([]string{"--config", cfgPath, "--mcp"}, Deps{Stdin: in})
	lines := strings.Split(strings.TrimSpace(out), "\n")
	var resp map[string]any
	if code != 0 || len(lines) != 2 || json.Unmarshal([]byte(lines[1]), &resp) != nil {
		t.Fatalf("--mcp: code=%d lines=%d err=%q out=%q", code, len(lines), errStr, out)
	}
}

func copyDirForTest(src, dst string) error {
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return err
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, de := range entries {
		sp, dp := filepath.Join(src, de.Name()), filepath.Join(dst, de.Name())
		if de.IsDir() {
			if err := copyDirForTest(sp, dp); err != nil {
				return err
			}
			continue
		}
		raw, err := os.ReadFile(sp)
		if err != nil {
			return err
		}
		if err := os.WriteFile(dp, raw, 0o600); err != nil {
			return err
		}
	}
	return nil
}
