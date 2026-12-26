//go:build linux

package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"evertrace/app/daemon"
	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/edge/ipc"
)

func makeDoctorDirs(t *testing.T, root string, extra ...string) (homeDir, dataDir, cfgPath, cfgHash string) {
	t.Helper()
	homeDir, dataDir = filepath.Join(root, "home"), filepath.Join(root, "data")
	dirs := append([]string{
		homeDir, dataDir,
		filepath.Join(dataDir, "store"), filepath.Join(dataDir, "spool"), filepath.Join(dataDir, "cas"),
	}, extra...)
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	cfgPath = writeTestConfig(t, root, dataDir)
	eff, _, err := LoadEffectiveConfig(cfgPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	return homeDir, dataDir, cfgPath, eff.HashHex()
}

func TestDoctorSideEffectFreeAndZeroSecretLeak(t *testing.T) {
	const testVer = "2.1.0-doc"
	root := shortTempDir(t)
	codexHome, agyHome := filepath.Join(root, "home", ".codex"), filepath.Join(root, "custom-gemini")
	homeDir, dataDir, cfgPath, cfgHash := makeDoctorDirs(t, root, codexHome, agyHome)

	marker := filepath.Join(root, "host-probe-called")
	writeExecScript(t, filepath.Join(root, "bin", "codex"), "#!/bin/sh\ntouch '"+marker+"'\necho unsupported\n", 0o700)

	boolTrue, v1, zero, limit200 := true, uint64(1), uint64(0), uint64(200)
	_, stopServer, _ := startMockIPCServer(t, dataDir, testVer, ipc.Handlers{
		Handle: func(_ context.Context, _ *ipc.ConnContext, _ model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			switch cmd.Kind {
			case ipc.CommandHealth:
				return ipc.Response{
					Kind: ipc.ResponseHealth,
					Health: &ipc.HealthResponse{
						ProtocolVersion: ipc.ProtocolVersion, Mode: ipc.HealthModeNormal,
						ConfigVersion: 1, EffectiveConfigHash: cfgHash, AlgorithmRevision: 1,
					},
				}, nil
			case ipc.CommandHumanGovernance:
				tbl := ipc.HumanTableDiagnostic{SchemaMatches: &boolTrue, Version: &v1, Checkpoint: &zero}
				return ipc.Response{
					Kind: ipc.ResponseHumanGovernance,
					HumanGovernance: &ipc.HumanGovernanceResponse{
						Kind: ipc.HumanGovRespDiagnostics, Frontier: 10,
						Diagnostics: &ipc.HumanDiagnostics{
							ConfigVersion: 1, AlgorithmRevision: 1, ConfigHash: cfgHash, ObservedAtUS: 1700000000000000,
							Tables: codec.NonNilSlice[ipc.HumanTableDiagnostic]{tbl, tbl, tbl, tbl},
							Checks: codec.NonNilSlice[ipc.HumanDiagnosticCheck]{
								{Name: "fts_metadata", State: ipc.HumanDiagChecked},
								{Name: "journal_content", State: ipc.HumanDiagNotChecked},
								{Name: "acceptance_a_f", State: ipc.HumanDiagNotRun},
								{Name: "llm_daily_calls", State: ipc.HumanDiagDisabled, Count: &zero, Limit: &limit200},
							},
						},
						RegisteredHosts: codec.NonNilSlice[ipc.RegisteredHostInfo]{
							{HostID: "codex_installed", Label: "Codex", WiringVerified: true},
						},
					},
				}, nil
			default:
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unexpected")
			}
		},
	})

	deps := Deps{
		BuildVersion: testVer,
		LookupEnv:    mapLookupEnv(map[string]string{"HOME": homeDir, "CODEX_HOME": codexHome, "EVERTRACE_AGY_HOME": agyHome}),
	}
	code, out, errStr := runCLICmd([]string{"--config", cfgPath, "--doctor"}, deps)
	if code != 0 {
		t.Fatalf("plain --doctor failed: code=%d err=%q out=%q", code, errStr, out)
	}
	for _, needle := range []string{
		"config=valid", "registered_host=codex_installed label=Codex wiring_verified=true",
		"journal: schema=Some(true)", "fts_metadata=Checked", "journal_content=NotChecked",
		"acceptance_a_f=NotRun", "llm_daily_calls=Disabled recorded=Some(0) limit=Some(200) remaining=Some(200)",
	} {
		if !strings.Contains(out, needle) {
			t.Errorf("plain --doctor missing %q in:\n%s", needle, out)
		}
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Fatal("plain --doctor must NEVER execute host binary")
	}

	stopServer()
	for _, sub := range []string{"cas", "spool"} {
		p := filepath.Join(dataDir, sub)
		if err := os.Chmod(p, 0o770); err != nil {
			t.Fatal(err)
		}
		code, out, _ = runCLICmd([]string{"--config", cfgPath, "--doctor"}, deps)
		st, err := os.Lstat(p)
		if code != 2 || err != nil || st.Mode().Perm() != 0o770 ||
			!strings.Contains(out, sub+"_metadata: expected_type=true private=false") || !strings.Contains(out, "daemon=unavailable") {
			t.Fatalf("daemon-down --doctor (%s): code=%d perm=%#o out=%q", sub, code, st.Mode().Perm(), out)
		}
		_ = os.Chmod(p, 0o700)
	}

	const secretBody = "not valid = [toml\nDOCTOR_SECRET_MARKER_XYZ\n"
	if err := os.WriteFile(cfgPath, []byte(secretBody), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errStr = runCLICmd([]string{"--config", cfgPath, "--doctor"}, deps)
	if code != 2 || !strings.Contains(out+errStr, "config=invalid_or_unreadable") || strings.Contains(out+errStr, "DOCTOR_SECRET_MARKER_XYZ") {
		t.Fatalf("invalid config --doctor: code=%d out=%q err=%q", code, out, errStr)
	}
	if afterRaw, err := os.ReadFile(cfgPath); err != nil || string(afterRaw) != secretBody {
		t.Fatalf("--doctor mutated invalid config: %q err=%v", string(afterRaw), err)
	}

	symCfg := filepath.Join(root, "sym-config.toml")
	if err := os.Symlink(cfgPath, symCfg); err != nil {
		t.Fatal(err)
	}
	code, out, errStr = runCLICmd([]string{"--config", symCfg, "--doctor"}, deps)
	if code != 2 || !strings.Contains(out, "config_metadata: expected_type=false") || strings.Contains(out+errStr, "DOCTOR_SECRET_MARKER_XYZ") {
		t.Fatalf("symlink config --doctor: code=%d out=%q err=%q", code, out, errStr)
	}
}

func TestDoctorMaintenanceModeReportsLiveHealthInsteadOfUnavailable(t *testing.T) {
	const testVer = "2.1.0-maint-doc"
	ctx := context.Background()

	liveRoot := shortTempDir(t)
	liveHome, _, liveCfg, liveHash := makeDoctorDirs(t, liveRoot)
	liveLookup := mapLookupEnv(map[string]string{"HOME": liveHome})

	sigCh := make(chan os.Signal, 2)
	dMaint, err := daemon.Open(ctx, daemon.Options{
		ConfigPath: liveCfg, BuildVersion: testVer, Maintenance: true, SignalCh: sigCh, LookupEnv: liveLookup,
	})
	if err != nil {
		t.Fatalf("daemon.Open(--maintenance): %v", err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- dMaint.Serve(ctx) }()
	t.Cleanup(func() {
		select {
		case sigCh <- syscall.SIGTERM:
		default:
		}
		<-serveDone
	})

	ready := false
	for dl := time.Now().Add(4 * time.Second); time.Now().Before(dl); {
		if h, hErr := daemonHealthAnyMode(ctx, dMaint.SocketPath(), testVer); hErr == nil && h.Mode == ipc.HealthModeMaintenance {
			ready = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !ready {
		t.Fatal("timed out waiting for live --maintenance daemon health")
	}

	code, out, errStr := runCLICmd([]string{"--config", liveCfg, "--doctor"}, Deps{BuildVersion: testVer, LookupEnv: liveLookup})
	if code != 0 || errStr != "" {
		t.Fatalf("live --maintenance --doctor: code=%d err=%q out=%q", code, errStr, out)
	}
	wantHealth := "protocol_version=1 mode=Maintenance config_version=1 config_hash=" + liveHash + " algorithm_revision=1"
	for _, needle := range []string{"config=valid", wantHealth, "current_diagnostics=deferred", "maintenance mode"} {
		if !strings.Contains(out, needle) {
			t.Errorf("live --maintenance missing %q in:\n%s", needle, out)
		}
	}
	for _, bad := range []string{"daemon=unavailable", "protocol=unavailable"} {
		if strings.Contains(out, bad) {
			t.Errorf("live --maintenance must not print %q", bad)
		}
	}

	mockRoot := shortTempDir(t)
	mockHome, mockData, mockCfg, mockHash := makeDoctorDirs(t, mockRoot)
	var scenario, healthN, govN atomic.Int32
	startMockIPCServer(t, mockData, testVer, ipc.Handlers{
		Handle: func(_ context.Context, _ *ipc.ConnContext, _ model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			if cmd.Kind == ipc.CommandHumanGovernance {
				govN.Add(1)
				return ipc.Response{}, model.NewError(model.ErrorMaintenanceMode, "quiesced backup active")
			}
			n := healthN.Add(1)
			mode, hash := ipc.HealthModeMaintenance, mockHash
			switch scenario.Load() {
			case 1:
				if n == 1 {
					mode = ipc.HealthModeNormal
				}
			case 2:
				hash = "bad-hash"
			}
			return ipc.Response{
				Kind: ipc.ResponseHealth,
				Health: &ipc.HealthResponse{
					ProtocolVersion: ipc.ProtocolVersion, Mode: mode,
					ConfigVersion: 1, EffectiveConfigHash: hash, AlgorithmRevision: 1,
				},
			}, nil
		},
	})

	mockDeps := Deps{BuildVersion: testVer, LookupEnv: mapLookupEnv(map[string]string{"HOME": mockHome})}
	for _, tc := range []struct {
		name     string
		scen     int32
		wantCode int
		wantGovN int32
		wantOut  string
		forbid   string
	}{
		{"direct_maintenance", 0, 0, 0, "mode=Maintenance", "daemon=unavailable"},
		{"toctou_maintenance", 1, 0, 1, "mode=Maintenance", "daemon=unavailable"},
		{"corrupt_maintenance", 2, 2, 0, "daemon=unavailable", ""},
	} {
		scenario.Store(tc.scen)
		healthN.Store(0)
		govN.Store(0)
		code, out, errStr := runCLICmd([]string{"--config", mockCfg, "--doctor"}, mockDeps)
		if code != tc.wantCode || govN.Load() != tc.wantGovN || !strings.Contains(out, tc.wantOut) ||
			(tc.forbid != "" && strings.Contains(out, tc.forbid)) {
			t.Fatalf("%s: code=%d govN=%d err=%q out=%q", tc.name, code, govN.Load(), errStr, out)
		}
	}
}
