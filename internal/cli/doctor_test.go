//go:build linux

package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
)

func TestDoctorSideEffectFreeZeroSecretLeakAndRefreshHost(t *testing.T) {
	const testVer = "2.1.0-doc"
	root := shortTempDir(t)
	homeDir := filepath.Join(root, "home")
	codexHome := filepath.Join(homeDir, ".codex")
	agyHome := filepath.Join(root, "custom-gemini")
	dataDir := filepath.Join(root, "data")
	for _, d := range []string{homeDir, codexHome, agyHome, dataDir, filepath.Join(dataDir, "store"), filepath.Join(dataDir, "spool"), filepath.Join(dataDir, "cas")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	cfgPath := writeTestConfig(t, root, dataDir)
	eff, _, err := LoadEffectiveConfig(cfgPath, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Host executable that drops a marker if EVER executed!
	marker := filepath.Join(root, "host-probe-called")
	hostExe := filepath.Join(root, "bin", "codex")
	writeExecScript(t, hostExe, "#!/bin/sh\ntouch '"+marker+"'\necho unsupported\n", 0o700)

	var (
		canaryRuns           atomic.Int32
		registeredCanaryRuns atomic.Int32
		lastRegisteredHost   atomic.Value
		lastRegisteredCfg    atomic.Value
		currentCanary        atomic.Pointer[ipc.HostCanaryDiagnostic]
	)
	boolTrue := true
	v1 := uint64(1)
	zero := uint64(0)
	limit200 := uint64(200)

	_, stopServer, _ := startMockIPCServer(t, dataDir, testVer, ipc.Handlers{
		Handle: func(_ context.Context, cc *ipc.ConnContext, _ model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			switch cmd.Kind {
			case ipc.CommandHealth:
				return ipc.Response{
					Kind: ipc.ResponseHealth,
					Health: &ipc.HealthResponse{
						ProtocolVersion:     ipc.ProtocolVersion,
						Mode:                ipc.HealthModeNormal,
						ConfigVersion:       1,
						EffectiveConfigHash: eff.HashHex(),
						AlgorithmRevision:   1,
					},
				}, nil
			case ipc.CommandHumanGovernance:
				return ipc.Response{
					Kind: ipc.ResponseHumanGovernance,
					HumanGovernance: &ipc.HumanGovernanceResponse{
						Kind:     ipc.HumanGovRespDiagnostics,
						Frontier: 10,
						Diagnostics: &ipc.HumanDiagnostics{
							ConfigVersion:     1,
							AlgorithmRevision: 1,
							ConfigHash:        eff.HashHex(),
							ObservedAtUS:      1700000000000000,
							Tables: codec.NonNilSlice[ipc.HumanTableDiagnostic]{
								{SchemaMatches: &boolTrue, Version: &v1, Checkpoint: &zero},
								{SchemaMatches: &boolTrue, Version: &v1, Checkpoint: &zero},
								{SchemaMatches: &boolTrue, Version: &v1, Checkpoint: &zero},
								{SchemaMatches: &boolTrue, Version: &v1, Checkpoint: &zero},
							},
							Checks: codec.NonNilSlice[ipc.HumanDiagnosticCheck]{
								{Name: "fts_metadata", State: ipc.HumanDiagChecked},
								{Name: "journal_content", State: ipc.HumanDiagNotChecked},
								{Name: "acceptance_a_f", State: ipc.HumanDiagNotRun},
								{Name: "llm_daily_calls", State: ipc.HumanDiagDisabled, Count: &zero, Limit: &limit200},
							},
							Host: currentCanary.Load(),
						},
						RegisteredHosts: codec.NonNilSlice[ipc.RegisteredHostInfo]{
							{HostID: "codex_installed", Label: "Codex", WiringVerified: true},
						},
					},
				}, nil
			case ipc.CommandRunHostCanary:
				canaryRuns.Add(1)
				diag := ipc.HostCanaryDiagnostic{Status: ipc.HostCanaryUnavailable}
				currentCanary.Store(&diag)
				return ipc.Response{Kind: ipc.ResponseHostCanary, HostCanary: &diag}, nil
			case ipc.CommandRunRegisteredHostCanary:
				registeredCanaryRuns.Add(1)
				lastRegisteredHost.Store(cmd.RunRegisteredHostCanary.HostID)
				if cmd.RunRegisteredHostCanary.HostConfig != nil {
					lastRegisteredCfg.Store(*cmd.RunRegisteredHostCanary.HostConfig)
				}
				diag := ipc.HostCanaryDiagnostic{
					Status:                 ipc.HostCanaryObserved,
					NativeDeliveryObserved: true,
					McpClaimConsumed:       true,
					SimulatedLocalSmoke:    cmd.RunRegisteredHostCanary.HostID == "agy_installed",
				}
				currentCanary.Store(&diag)
				return ipc.Response{Kind: ipc.ResponseHostCanary, HostCanary: &diag}, nil
			default:
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unexpected")
			}
		},
	})

	envMap := map[string]string{
		"HOME":               homeDir,
		"CODEX_HOME":         codexHome,
		"EVERTRACE_AGY_HOME": agyHome,
	}
	lookupEnv := func(k string) (string, bool) {
		v, ok := envMap[k]
		return v, ok
	}

	// 1. Plain --doctor must NOT execute host executable or invoke host canary.
	var out, errBuf bytes.Buffer
	code := Run(context.Background(), []string{"--config", cfgPath, "--doctor"}, Deps{
		Stdout:       &out,
		Stderr:       &errBuf,
		BuildVersion: testVer,
		LookupEnv:    lookupEnv,
	})
	if code != 0 {
		t.Fatalf("plain --doctor failed: code=%d err=%q out=%q", code, errBuf.String(), out.String())
	}
	for _, needle := range []string{
		"config=valid",
		"host_canary=not_run",
		"registered_host=codex_installed label=Codex wiring_verified=true",
		"journal: schema=Some(true)",
		"fts_metadata=Checked",
		"journal_content=NotChecked",
		"acceptance_a_f=NotRun",
		"llm_daily_calls=Disabled recorded=Some(0) limit=Some(200) remaining=Some(200)",
	} {
		if !strings.Contains(out.String(), needle) {
			t.Errorf("plain --doctor missing %q in:\n%s", needle, out.String())
		}
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Fatal("plain --doctor must NEVER execute host binary")
	}
	if canaryRuns.Load() != 0 || registeredCanaryRuns.Load() != 0 {
		t.Fatal("plain --doctor must NEVER trigger canary RPCs")
	}

	// 2. Explicit --doctor --refresh-host --host agy invokes RunRegisteredHostCanary with EVERTRACE_AGY_HOME override.
	out.Reset()
	errBuf.Reset()
	code = Run(context.Background(), []string{"--config", cfgPath, "--doctor", "--refresh-host", "--host", "agy"}, Deps{
		Stdout:       &out,
		Stderr:       &errBuf,
		BuildVersion: testVer,
		LookupEnv:    lookupEnv,
	})
	if code != 0 {
		t.Fatalf("--doctor --refresh-host --host agy failed: code=%d err=%q", code, errBuf.String())
	}
	if registeredCanaryRuns.Load() != 1 || lastRegisteredHost.Load().(string) != "agy_installed" {
		t.Fatalf("expected agy_installed canary call, got runs=%d host=%v", registeredCanaryRuns.Load(), lastRegisteredHost.Load())
	}
	wantAgyCfg := filepath.Join(agyHome, "config", "plugins", "evertrace", "mcp_config.json")
	if lastRegisteredCfg.Load().(string) != wantAgyCfg {
		t.Fatalf("agy override cfg=%v want %q", lastRegisteredCfg.Load(), wantAgyCfg)
	}
	if !strings.Contains(out.String(), "mode=simulated_local_smoke") || !strings.Contains(errBuf.String(), "simulated local smoke") {
		t.Fatalf("missing AGY simulated smoke diagnostics: out=%q err=%q", out.String(), errBuf.String())
	}

	// 3. Explicit --doctor --refresh-host --host codex <hostExe> invokes RunHostCanary.
	out.Reset()
	errBuf.Reset()
	code = Run(context.Background(), []string{"--config", cfgPath, "--doctor", "--refresh-host", "--host", "codex", hostExe}, Deps{
		Stdout:       &out,
		Stderr:       &errBuf,
		BuildVersion: testVer,
		LookupEnv:    lookupEnv,
	})
	if code != 0 || canaryRuns.Load() != 1 || !strings.Contains(out.String(), "host_canary=Unavailable") {
		t.Fatalf("refresh executable failed: code=%d runs=%d out=%q err=%q", code, canaryRuns.Load(), out.String(), errBuf.String())
	}

	// 4. Stop daemon and widen cas/spool to 0770: --doctor MUST report private=false and MUST NOT chmod!
	stopServer()
	for _, sub := range []string{"cas", "spool"} {
		p := filepath.Join(dataDir, sub)
		if err := os.Chmod(p, 0o770); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errBuf.Reset()
		code = Run(context.Background(), []string{"--config", cfgPath, "--doctor"}, Deps{
			Stdout:       &out,
			Stderr:       &errBuf,
			BuildVersion: testVer,
			LookupEnv:    lookupEnv,
		})
		if code != 2 {
			t.Fatalf("--doctor with daemon down got code=%d want 2", code)
		}
		if !strings.Contains(out.String(), sub+"_metadata: expected_type=true private=false") {
			t.Fatalf("expected private=false for %s, got:\n%s", sub, out.String())
		}
		if !strings.Contains(out.String(), "daemon=unavailable") {
			t.Fatalf("expected daemon=unavailable, got:\n%s", out.String())
		}
		st, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o770 {
			t.Fatalf("--doctor modified %s permissions from 0770 to %#o!", sub, st.Mode().Perm())
		}
		_ = os.Chmod(p, 0o700)
	}

	// 5. Malformed config containing secret marker: ZERO secret leak to stdout OR stderr, file untouched!
	const secretBody = "not valid = [toml\nDOCTOR_SECRET_MARKER_XYZ\n"
	if err := os.WriteFile(cfgPath, []byte(secretBody), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = Run(context.Background(), []string{"--config", cfgPath, "--doctor"}, Deps{
		Stdout:       &out,
		Stderr:       &errBuf,
		BuildVersion: testVer,
		LookupEnv:    lookupEnv,
	})
	if code != 2 {
		t.Fatalf("invalid config --doctor got code=%d want 2", code)
	}
	combined := out.String() + errBuf.String()
	if !strings.Contains(combined, "config=invalid_or_unreadable") {
		t.Fatalf("missing config=invalid_or_unreadable in %q", combined)
	}
	if strings.Contains(combined, "DOCTOR_SECRET_MARKER_XYZ") {
		t.Fatalf("SECRET LEAKED in --doctor output: %q", combined)
	}
	afterRaw, err := os.ReadFile(cfgPath)
	if err != nil || string(afterRaw) != secretBody {
		t.Fatalf("--doctor mutated invalid config file: got %q err=%v", string(afterRaw), err)
	}

	// 6. Symlink config is rejected cleanly without following or leaking.
	symCfg := filepath.Join(root, "sym-config.toml")
	if err := os.Symlink(cfgPath, symCfg); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = Run(context.Background(), []string{"--config", symCfg, "--doctor"}, Deps{
		Stdout:       &out,
		Stderr:       &errBuf,
		BuildVersion: testVer,
		LookupEnv:    lookupEnv,
	})
	if code != 2 || !strings.Contains(out.String(), "config_metadata: expected_type=false") || strings.Contains(out.String()+errBuf.String(), "DOCTOR_SECRET_MARKER_XYZ") {
		t.Fatalf("symlink config --doctor: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}
