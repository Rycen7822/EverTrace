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

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/hostwire"
	hwcodex "evertrace/internal/hostwire/codex"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/store"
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
	go func() {
		serveErr <- srv.Serve(ctx, handler)
	}()
	t.Cleanup(func() {
		cancel()
		<-serveErr
		_ = srv.Close()
	})
	return srv, cancel, serveErr
}

func TestDaemonCompanionVersionProbeAndExec(t *testing.T) {
	const testVer = "2.1.0-test"

	makePkg := func(t *testing.T) (dir, cliPath, daemonPath string) {
		t.Helper()
		dir = shortTempDir(t)
		binDir := filepath.Join(dir, "bin")
		if err := os.MkdirAll(binDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cliPath = filepath.Join(binDir, "evertrace")
		daemonPath = filepath.Join(binDir, "evertraced")
		writeExecScript(t, cliPath, "#!/bin/sh\nexit 0\n", 0o700)
		return dir, cliPath, daemonPath
	}

	t.Run("success_cleared_env_and_exact_exec_exit_codes", func(t *testing.T) {
		_, cliPath, daemonPath := makePkg(t)
		// Verify companion probe runs with cleared env (SECRET_LEAK must be absent!).
		writeExecScript(t, daemonPath, "#!/bin/sh\nif [ -n \"$SECRET_LEAK\" ]; then echo leaked; exit 1; fi\necho 'evertraced "+testVer+"'\n", 0o700)
		t.Setenv("SECRET_LEAK", "must-not-be-inherited")

		var gotArgv0 string
		var gotArgv []string
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{"--config", "/etc/et.toml", "--daemon", "--maintenance"}, Deps{
			Stdout:         &stdout,
			Stderr:         &stderr,
			BuildVersion:   testVer,
			ExecutablePath: func() (string, error) { return cliPath, nil },
			Exec: func(argv0 string, argv, _ []string) (int, error) {
				gotArgv0 = argv0
				gotArgv = append([]string(nil), argv...)
				return 0, nil
			},
		})
		if code != 0 {
			t.Fatalf("code=%d stderr=%q", code, stderr.String())
		}
		if gotArgv0 != daemonPath {
			t.Fatalf("argv0=%q want %q", gotArgv0, daemonPath)
		}
		wantArgv := []string{daemonPath, "--config", "/etc/et.toml", "--maintenance"}
		if strings.Join(gotArgv, "|") != strings.Join(wantArgv, "|") {
			t.Fatalf("argv=%v want %v", gotArgv, wantArgv)
		}

		// Propagate child exit code 1 from daemon exec cleanly.
		code = Run(context.Background(), []string{"--daemon"}, Deps{
			Stdout:         &stdout,
			Stderr:         &stderr,
			BuildVersion:   testVer,
			ExecutablePath: func() (string, error) { return cliPath, nil },
			Exec: func(_ string, _, _ []string) (int, error) {
				return 1, nil
			},
		})
		if code != 1 {
			t.Fatalf("daemon child exit 1 propagated as %d", code)
		}
	})

	t.Run("rejects_symlink_daemon", func(t *testing.T) {
		dir, cliPath, daemonPath := makePkg(t)
		realDaemon := filepath.Join(dir, "real-evertraced")
		writeExecScript(t, realDaemon, "#!/bin/sh\necho 'evertraced "+testVer+"'\n", 0o700)
		if err := os.Symlink(realDaemon, daemonPath); err != nil {
			t.Fatal(err)
		}
		var stderr bytes.Buffer
		code := Run(context.Background(), []string{"--daemon"}, Deps{
			Stderr:         &stderr,
			BuildVersion:   testVer,
			ExecutablePath: func() (string, error) { return cliPath, nil },
			Exec:           func(string, []string, []string) (int, error) { t.Fatal("must not exec symlink"); return 0, nil },
		})
		if code != 2 {
			t.Fatalf("symlink daemon code=%d want 2 (stderr=%q)", code, stderr.String())
		}
	})

	t.Run("rejects_symlink_current_exe", func(t *testing.T) {
		dir, cliPath, daemonPath := makePkg(t)
		writeExecScript(t, daemonPath, "#!/bin/sh\necho 'evertraced "+testVer+"'\n", 0o700)
		symCLI := filepath.Join(dir, "bin", "evertrace-link")
		if err := os.Symlink(cliPath, symCLI); err != nil {
			t.Fatal(err)
		}
		var stderr bytes.Buffer
		code := Run(context.Background(), []string{"--daemon"}, Deps{
			Stderr:         &stderr,
			BuildVersion:   testVer,
			ExecutablePath: func() (string, error) { return symCLI, nil },
			Exec:           func(string, []string, []string) (int, error) { t.Fatal("must not exec"); return 0, nil },
		})
		if code != 2 {
			t.Fatalf("symlink exe code=%d want 2", code)
		}
	})

	t.Run("never_falls_back_to_PATH", func(t *testing.T) {
		dir, cliPath, _ := makePkg(t)
		pathDir := filepath.Join(dir, "pathbin")
		writeExecScript(t, filepath.Join(pathDir, "evertraced"), "#!/bin/sh\necho 'evertraced "+testVer+"'\n", 0o700)
		t.Setenv("PATH", pathDir+":"+os.Getenv("PATH"))

		var stderr bytes.Buffer
		code := Run(context.Background(), []string{"--daemon"}, Deps{
			Stderr:         &stderr,
			BuildVersion:   testVer,
			ExecutablePath: func() (string, error) { return cliPath, nil },
		})
		if code != 2 {
			t.Fatalf("missing sibling should not fall back to PATH: code=%d stderr=%q", code, stderr.String())
		}
	})

	t.Run("rejects_group_writable_daemon", func(t *testing.T) {
		_, cliPath, daemonPath := makePkg(t)
		writeExecScript(t, daemonPath, "#!/bin/sh\necho 'evertraced "+testVer+"'\n", 0o775)
		var stderr bytes.Buffer
		code := Run(context.Background(), []string{"--daemon"}, Deps{
			Stderr:         &stderr,
			BuildVersion:   testVer,
			ExecutablePath: func() (string, error) { return cliPath, nil },
		})
		if code != 2 {
			t.Fatalf("group-writable daemon code=%d want 2", code)
		}
	})

	t.Run("rejects_version_mismatch_non_utf8_nonzero_and_oversized_stdout", func(t *testing.T) {
		_, cliPath, daemonPath := makePkg(t)
		writeExecScript(t, daemonPath, "#!/bin/sh\necho 'evertraced 9.9.9'\n", 0o700)
		var stderr bytes.Buffer
		if code := Run(context.Background(), []string{"--daemon"}, Deps{
			Stderr:         &stderr,
			BuildVersion:   testVer,
			ExecutablePath: func() (string, error) { return cliPath, nil },
		}); code != 2 {
			t.Fatalf("version mismatch code=%d want 2", code)
		}

		// Non-zero exit code from probe must be rejected.
		writeExecScript(t, daemonPath, "#!/bin/sh\necho 'evertraced "+testVer+"'\nexit 1\n", 0o700)
		stderr.Reset()
		if code := Run(context.Background(), []string{"--daemon"}, Deps{
			Stderr:         &stderr,
			BuildVersion:   testVer,
			ExecutablePath: func() (string, error) { return cliPath, nil },
		}); code != 2 {
			t.Fatalf("nonzero probe code=%d want 2", code)
		}

		// Non-UTF-8 stdout must be rejected.
		writeExecScript(t, daemonPath, "#!/bin/sh\nprintf '\\377\\376'\n", 0o700)
		stderr.Reset()
		if code := Run(context.Background(), []string{"--daemon"}, Deps{
			Stderr:         &stderr,
			BuildVersion:   testVer,
			ExecutablePath: func() (string, error) { return cliPath, nil },
		}); code != 2 || !strings.Contains(stderr.String(), "UTF-8") {
			t.Fatalf("non-UTF-8 stdout code=%d stderr=%q", code, stderr.String())
		}

		// >128 bytes stdout must be rejected.
		writeExecScript(t, daemonPath, "#!/bin/sh\nprintf '%200s\\n' x\n", 0o700)
		stderr.Reset()
		if code := Run(context.Background(), []string{"--daemon"}, Deps{
			Stderr:         &stderr,
			BuildVersion:   testVer,
			ExecutablePath: func() (string, error) { return cliPath, nil },
		}); code != 2 || !strings.Contains(stderr.String(), "128 bytes") {
			t.Fatalf("oversized stdout code=%d stderr=%q", code, stderr.String())
		}
	})

	t.Run("rejects_timeout_promptly", func(t *testing.T) {
		_, cliPath, daemonPath := makePkg(t)
		writeExecScript(t, daemonPath, "#!/bin/sh\nsleep 10\n", 0o700)
		var stderr bytes.Buffer
		started := time.Now()
		code := Run(context.Background(), []string{"--daemon"}, Deps{
			Stderr:         &stderr,
			BuildVersion:   testVer,
			ProbeTimeout:   150 * time.Millisecond,
			ExecutablePath: func() (string, error) { return cliPath, nil },
		})
		if code != 2 {
			t.Fatalf("timeout code=%d want 2", code)
		}
		if elapsed := time.Since(started); elapsed > 2*time.Second {
			t.Fatalf("timeout probe took too long: %v", elapsed)
		}
	})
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
	wantHash := eff.HashHex()

	var (
		receivedPort atomic.Uint32
		receivedHash atomic.Value
		leaseActive  atomic.Bool
		tornDown     = make(chan struct{}, 4)
		tcpAddr      atomic.Value
	)

	handler := ipc.Handlers{
		WebLease: func(_ context.Context, cc *ipc.ConnContext, req ipc.WebLeaseCommand, release <-chan struct{}) (ipc.WebLeaseReadyResponse, error) {
			if cc.ClientKind != ipc.ClientWeb || !cc.VerifiedWeb {
				return ipc.WebLeaseReadyResponse{}, model.NewError(model.ErrorUntrusted, "not verified web")
			}
			if req.ConfigHash != wantHash {
				return ipc.WebLeaseReadyResponse{}, model.NewError(model.ErrorConflict, "config hash mismatch")
			}
			receivedPort.Store(uint32(req.Port))
			receivedHash.Store(req.ConfigHash)

			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				return ipc.WebLeaseReadyResponse{}, err
			}
			boundPort := uint16(ln.Addr().(*net.TCPAddr).Port)
			tcpAddr.Store(ln.Addr().String())
			leaseActive.Store(true)

			go func() {
				<-release
				_ = ln.Close()
				leaseActive.Store(false)
				tornDown <- struct{}{}
			}()

			return ipc.WebLeaseReadyResponse{
				Port: boundPort,
				URL:  "http://" + ln.Addr().String() + "/",
			}, nil
		},
	}

	_, stopServer, _ := startMockIPCServer(t, dataDir, testVer, handler)

	// 1. Default port 18473 requested; SIGINT closes UDS -> daemon tears down loopback TCP listener!
	pr, pw := io.Pipe()
	sigCh := make(chan os.Signal, 1)
	var errBuf bytes.Buffer
	doneCLI := make(chan int, 1)
	go func() {
		doneCLI <- Run(context.Background(), []string{"--config", cfgPath, "--web"}, Deps{
			Stdout:       pw,
			Stderr:       &errBuf,
			BuildVersion: testVer,
			Signals:      sigCh,
		})
		_ = pw.Close()
	}()

	urlLine, err := bufio.NewReader(pr).ReadString('\n')
	if err != nil {
		t.Fatalf("read URL line: %v (stderr=%q)", err, errBuf.String())
	}
	if !strings.HasPrefix(urlLine, "http://127.0.0.1:") {
		t.Fatalf("unexpected printed URL: %q", urlLine)
	}
	if gotPort := receivedPort.Load(); gotPort != uint32(DefaultWebPort) {
		t.Fatalf("requested port=%d want %d", gotPort, DefaultWebPort)
	}
	if receivedHash.Load().(string) != wantHash {
		t.Fatalf("config hash mismatch")
	}
	// Verify loopback TCP listener is currently open.
	addr := tcpAddr.Load().(string)
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("expected active web listener at %s: %v", addr, err)
	}
	_ = conn.Close()

	// Send SIGTERM -> CLI closes UDS -> daemon receives EOF and closes TCP listener cleanly!
	sigCh <- syscall.SIGTERM
	select {
	case code := <-doneCLI:
		if code != 0 {
			t.Fatalf("--web exited with %d, want 0 (stderr=%q)", code, errBuf.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("--web did not exit after SIGTERM")
	}
	select {
	case <-tornDown:
	case <-time.After(3 * time.Second):
		t.Fatal("daemon did not observe UDS EOF and tear down TCP listener")
	}
	if leaseActive.Load() {
		t.Fatal("lease still marked active after teardown")
	}
	if c, dialErr := net.DialTimeout("tcp", addr, 200*time.Millisecond); dialErr == nil {
		_ = c.Close()
		t.Fatalf("expected TCP listener %s to be closed after UDS EOF", addr)
	}

	// 2. --web --port 0 + daemon shutdown (ServerStopping / EOF) exits cleanly with code 0.
	pr2, pw2 := io.Pipe()
	errBuf.Reset()
	doneCLI2 := make(chan int, 1)
	go func() {
		doneCLI2 <- Run(context.Background(), []string{"--config", cfgPath, "--web", "--port", "0"}, Deps{
			Stdout:       pw2,
			Stderr:       &errBuf,
			BuildVersion: testVer,
			Signals:      make(chan os.Signal, 1),
		})
		_ = pw2.Close()
	}()
	if _, err := bufio.NewReader(pr2).ReadString('\n'); err != nil {
		t.Fatalf("read ephemeral URL line: %v", err)
	}
	if gotPort := receivedPort.Load(); gotPort != 0 {
		t.Fatalf("ephemeral requested port=%d want 0", gotPort)
	}
	stopServer()
	select {
	case code := <-doneCLI2:
		if code != 0 {
			t.Fatalf("--web on daemon stop exited %d, want 0 (stderr=%q)", code, errBuf.String())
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
		WebLease: func(_ context.Context, _ *ipc.ConnContext, _ ipc.WebLeaseCommand, _ <-chan struct{}) (ipc.WebLeaseReadyResponse, error) {
			return ipc.WebLeaseReadyResponse{}, returnErr.Load().(error)
		},
	})

	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{"--config", cfgPath, "--web"}, Deps{
		Stdout:       &stdout,
		Stderr:       &stderr,
		BuildVersion: testVer,
	})
	if code != 2 || !strings.Contains(stderr.String(), "--port 0") {
		t.Fatalf("conflict code=%d stderr=%q", code, stderr.String())
	}

	returnErr.Store(model.NewError(model.ErrorMaintenanceMode, "quiesced backup"))
	stderr.Reset()
	code = Run(context.Background(), []string{"--config", cfgPath, "--web"}, Deps{
		Stdout:       &stdout,
		Stderr:       &stderr,
		BuildVersion: testVer,
	})
	if code != 2 || !strings.Contains(stderr.String(), "maintenance") {
		t.Fatalf("maintenance code=%d stderr=%q", code, stderr.String())
	}

	// Build ID mismatch on ClientWeb handshake must be rejected with exit 2.
	stderr.Reset()
	code = Run(context.Background(), []string{"--config", cfgPath, "--web"}, Deps{
		Stdout:       &stdout,
		Stderr:       &stderr,
		BuildVersion: "9.9.9-mismatched",
	})
	if code != 2 {
		t.Fatalf("build_id mismatch code=%d want 2 (stderr=%q)", code, stderr.String())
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

	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	jobID := model.NewJobID()
	auditRef := "audit:1"
	jobRef := string(jobID)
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
					Kind: ipc.ResponseConfigReload,
					ConfigReload: &ipc.ConfigReloadResponse{
						ActiveHash:  eff.Hash(),
						PendingHash: reloadPending,
						Outcome:     reloadOutcome,
					},
				}, nil
			case ipc.CommandHumanGovernance:
				req := cmd.HumanGovernance
				switch req.Operation {
				case ipc.HumanGovernanceRead:
					return ipc.Response{
						Kind: ipc.ResponseHumanGovernance,
						HumanGovernance: &ipc.HumanGovernanceResponse{
							Kind: ipc.HumanGovRespState,
							State: &ipc.ObjectReadState{
								Frontier:            42,
								EffectiveConfigHash: eff.HashHex(),
							},
						},
					}, nil
				case ipc.HumanGovernanceAct:
					switch req.Action.Kind {
					case ipc.HumanActionCreateBackup, ipc.HumanActionVerifyBackup:
						return ipc.Response{
							Kind: ipc.ResponseHumanGovernance,
							HumanGovernance: &ipc.HumanGovernanceResponse{
								Kind: ipc.HumanGovRespAction,
								Action: &ipc.HumanActionResult{
									Status:             ipc.HumanActionApplied,
									CurrentRevisionRef: &jobRef,
									AuditEventRef:      &auditRef,
								},
							},
						}, nil
					case ipc.HumanActionRepositoryAccess:
						return ipc.Response{
							Kind: ipc.ResponseHumanGovernance,
							HumanGovernance: &ipc.HumanGovernanceResponse{
								Kind: ipc.HumanGovRespAction,
								Action: &ipc.HumanActionResult{
									Status:        repoStatus,
									AuditEventRef: &auditRef,
								},
							},
						}, nil
					}
				case ipc.HumanGovernanceExport:
					return ipc.Response{
						Kind: ipc.ResponseHumanGovernance,
						HumanGovernance: &ipc.HumanGovernanceResponse{
							Kind: ipc.HumanGovRespExport,
							Export: &ipc.HumanExportResult{
								Status:      exportStatus,
								Path:        &exportPath,
								Frontier:    42,
								ObjectCount: uint16(len(req.Selections)),
								TotalBytes:  128,
							},
						},
					}, nil
				}
			case ipc.CommandSessionImportAdmin:
				switch cmd.SessionImportAdmin.Action {
				case ipc.SessionImportQueueImport:
					return ipc.Response{
						Kind:               ipc.ResponseSessionImportAdmin,
						SessionImportAdmin: &ipc.SessionImportAdminResponse{Status: ipc.SessionImportQueued},
					}, nil
				case ipc.SessionImportRevokeAccess:
					return ipc.Response{
						Kind: ipc.ResponseSessionImportAdmin,
						SessionImportAdmin: &ipc.SessionImportAdminResponse{
							Status:  ipc.SessionImportPartial,
							Partial: &ipc.SessionImportAdminPartial{Changed: 1, Unavailable: 2, Remaining: 3},
						},
					}, nil
				}
			case ipc.CommandTriggerDeepDream:
				return ipc.Response{
					Kind: ipc.ResponseDeepDreamTriggered,
					DeepDreamTriggered: &ipc.DeepDreamTriggerResponse{
						Status:       ipc.DeepDreamQueued,
						QueuedJobIDs: codec.NonNilSlice[model.JobID]{jobID},
					},
				}, nil
			}
			return ipc.Response{}, errors.New("unexpected command")
		},
	})

	runCLI := func(argv ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := Run(context.Background(), argv, Deps{
			Stdout:       &out,
			Stderr:       &errBuf,
			BuildVersion: testVer,
		})
		return code, out.String(), errBuf.String()
	}

	// --version prints exact "evertrace <ver>\n" and exits 0.
	code, out, errStr := runCLI("--version")
	if code != 0 || out != "evertrace "+testVer+"\n" || errStr != "" {
		t.Fatalf("--version: code=%d out=%q err=%q", code, out, errStr)
	}

	// --config-reload (Applied -> 0, RestartRequired -> 0, Rejected -> 2, --socket override -> 0)
	code, out, errStr = runCLI("--config", cfgPath, "--config-reload")
	if code != 0 || !strings.Contains(out, "reload=Applied") || !strings.Contains(out, eff.HashHex()) || !strings.Contains(out, "pending=none") {
		t.Fatalf("config-reload applied: code=%d out=%q err=%q", code, out, errStr)
	}
	pendingHash := eff.Hash()
	reloadOutcome = ipc.ConfigReloadRestartRequired
	reloadPending = &pendingHash
	code, out, errStr = runCLI("--config-reload", "--socket", srv.SocketPath())
	if code != 0 || !strings.Contains(out, "reload=RestartRequired") || !strings.Contains(out, "pending="+eff.HashHex()) {
		t.Fatalf("config-reload restart_required: code=%d out=%q err=%q", code, out, errStr)
	}
	reloadOutcome = ipc.ConfigReloadRejected
	reloadPending = nil
	code, out, _ = runCLI("--config", cfgPath, "--config-reload")
	if code != 2 || !strings.Contains(out, "reload=Rejected") {
		t.Fatalf("config-reload rejected: code=%d out=%q", code, out)
	}

	// --backup create & --backup verify
	code, out, errStr = runCLI("--config", cfgPath, "--backup", "create")
	if code != 0 || !strings.Contains(out, `"status":"queued"`) || !strings.Contains(errStr, "Job queued") {
		t.Fatalf("backup create: code=%d out=%q err=%q", code, out, errStr)
	}
	code, out, _ = runCLI("--config", cfgPath, "--backup", "verify", string(jobID))
	if code != 0 || !strings.Contains(out, `"status":"queued"`) {
		t.Fatalf("backup verify: code=%d out=%q", code, out)
	}

	// --export (Published -> 0, Denied -> 2)
	code, out, errStr = runCLI("--config", cfgPath, "--export", "atom:1", "proc:2")
	if code != 0 || !strings.Contains(out, `"status":"published"`) {
		t.Fatalf("export published: code=%d out=%q err=%q", code, out, errStr)
	}
	exportStatus = ipc.HumanExportDenied
	code, out, _ = runCLI("--config", cfgPath, "--export", "atom:1")
	if code != 2 || !strings.Contains(out, `"status":"denied"`) {
		t.Fatalf("export denied: code=%d out=%q", code, out)
	}

	// --admin session queue|revoke
	code, out, errStr = runCLI("--config", cfgPath, "--admin", "session", "queue", "sess_1")
	if code != 0 || strings.TrimSpace(out) != "queued" {
		t.Fatalf("admin session queue: code=%d out=%q err=%q", code, out, errStr)
	}
	code, out, _ = runCLI("--config", cfgPath, "--admin", "session", "revoke", "sess_1")
	if code != 0 || !strings.Contains(out, "partial changed=1 unavailable=2 remaining=3") {
		t.Fatalf("admin session revoke: code=%d out=%q", code, out)
	}

	// --admin repository disable|enable
	code, out, errStr = runCLI("--config", cfgPath, "--admin", "repository", "enable", string(repoID), "3", string(wtID))
	if code != 0 || !strings.Contains(out, `"status":"applied"`) {
		t.Fatalf("admin repo enable: code=%d out=%q err=%q", code, out, errStr)
	}
	repoStatus = ipc.HumanActionConflict
	code, out, _ = runCLI("--config", cfgPath, "--admin", "repository", "disable", string(repoID), "3")
	if code != 2 || !strings.Contains(out, `"status":"conflict"`) {
		t.Fatalf("admin repo conflict: code=%d out=%q", code, out)
	}

	// --deep-dream
	code, out, errStr = runCLI("--config", cfgPath, "--deep-dream", "--repo", string(repoID))
	if code != 0 || !strings.Contains(out, `"status":"queued"`) {
		t.Fatalf("deep-dream: code=%d out=%q err=%q", code, out, errStr)
	}
}

func TestOfflineUpgradeCompactAndRestore(t *testing.T) {
	root := shortTempDir(t)
	dataDir := filepath.Join(root, "data")
	binDir := filepath.Join(root, "bin")
	cliPath := filepath.Join(binDir, "evertrace")
	hookPath := filepath.Join(binDir, "evertrace-hook")
	writeExecScript(t, cliPath, "#!/bin/sh\nexit 0\n", 0o700)
	writeExecScript(t, hookPath, "#!/bin/sh\nexit 0\n", 0o700)
	cfgPath := writeTestConfig(t, root, dataDir)
	eff, _, err := LoadEffectiveConfig(cfgPath, nil)
	if err != nil {
		t.Fatal(err)
	}

	// 1. --upgrade on empty store reports noop reason=empty_store.
	var out, errBuf bytes.Buffer
	code := Run(context.Background(), []string{"--config", cfgPath, "--upgrade"}, Deps{
		Stdout:         &out,
		Stderr:         &errBuf,
		ExecutablePath: func() (string, error) { return cliPath, nil },
	})
	if code != 0 || !strings.Contains(out.String(), "reason=empty_store") {
		t.Fatalf("upgrade empty: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// 2. Initialize store + runtime snapshot + create a real backup.
	st, err := store.OpenWriter(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := hostwire.ForDataDir(dataDir, 1, hostwire.SpoolLimits{
		HighWatermarkBytes: 64 << 20,
		LowWatermarkBytes:  16 << 20,
		MaxMainFiles:       64,
		EmergencySlots:     4,
	}, hostwire.RecoverySnapshotSettings{
		Gate:                   hostwire.RecoveryGateDisabled,
		PreflightTimeoutMs:     10_000,
		EffectiveConfigHash:    eff.Hash(),
		ClassifierRevision:     hwcodex.RecoveryClassifierRevision,
		MaxBundleBytes:         256 << 20,
		MaxUntrackedFileBytes:  16 << 20,
		MaxUntrackedTotalBytes: 128 << 20,
		RecallCueGate:          hostwire.RecallCueGateDisabled,
	})
	if err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	if err := snap.Publish(hostwire.SnapshotPath(dataDir)); err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	bRes, err := st.CreateBackup(context.Background(), store.BackupOptions{
		SanitizeRuntimeSnapshot: func(raw []byte) ([]byte, error) {
			s, err := hostwire.DecodeSnapshot(raw)
			if err != nil {
				return nil, err
			}
			san, err := s.SanitizedForBackup()
			if err != nil {
				return nil, err
			}
			return san.Encode()
		},
		ValidateRuntimeSnapshot: func(raw []byte) error {
			_, err := hostwire.DecodeSnapshot(raw)
			return err
		},
	})
	if err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// 3. --upgrade on populated store verifies EVS2 cleanly.
	out.Reset()
	errBuf.Reset()
	code = Run(context.Background(), []string{"--config", cfgPath, "--upgrade"}, Deps{
		Stdout:         &out,
		Stderr:         &errBuf,
		ExecutablePath: func() (string, error) { return cliPath, nil },
	})
	if code != 0 || !strings.Contains(out.String(), "profile=EVS2") {
		t.Fatalf("upgrade EVS2: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// 4. --compact compacts SQLite offline cleanly.
	out.Reset()
	errBuf.Reset()
	code = Run(context.Background(), []string{"--config", cfgPath, "--compact"}, Deps{
		Stdout:         &out,
		Stderr:         &errBuf,
		ExecutablePath: func() (string, error) { return cliPath, nil },
	})
	if code != 0 || !strings.Contains(out.String(), "before_sqlite_bytes=") || !strings.Contains(out.String(), "after_sqlite_bytes=") {
		t.Fatalf("compact: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// 5. --restore restores verified backup and prints restored=... previous_root=...
	// Copy backup outside dataDir first because active dataDir will be swapped to rollback!
	externalBackup := filepath.Join(root, "backup-copy")
	if err := copyDirForTest(bRes.BackupDir, externalBackup); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = Run(context.Background(), []string{"--config", cfgPath, "--restore", externalBackup}, Deps{
		Stdout:         &out,
		Stderr:         &errBuf,
		ExecutablePath: func() (string, error) { return cliPath, nil },
	})
	if code != 0 || !strings.Contains(out.String(), "restored="+dataDir) || !strings.Contains(out.String(), "previous_root=") {
		t.Fatalf("restore: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// 6. --mcp stdio initialize + tools/list works through internal/mcp.
	in := strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}` + "\n" +
			`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n" +
			`{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n",
	)
	out.Reset()
	errBuf.Reset()
	code = Run(context.Background(), []string{"--config", cfgPath, "--mcp"}, Deps{
		Stdin:  in,
		Stdout: &out,
		Stderr: &errBuf,
	})
	if code != 0 {
		t.Fatalf("--mcp failed: code=%d err=%q", code, errBuf.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("--mcp expected 2 JSON-RPC lines, got %d: %q", len(lines), out.String())
	}
	var resp map[string]any
	if err := json.Unmarshal([]byte(lines[1]), &resp); err != nil {
		t.Fatalf("invalid JSON-RPC line: %v", err)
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
		sp := filepath.Join(src, de.Name())
		dp := filepath.Join(dst, de.Name())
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
