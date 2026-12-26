//go:build linux

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"evertrace/internal/adapter"
	"evertrace/internal/config"
	"evertrace/internal/hostwire"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
)

type installFixture struct {
	root     string
	env      *HostInstallEnv
	codexExe string
	piExe    string
	agyExe   string
}

func makeInstallFixture(t *testing.T) *installFixture {
	t.Helper()
	root := shortTempDir(t)
	binDir := filepath.Join(root, "bin")
	codexHome := filepath.Join(root, "codex")
	piAgent := filepath.Join(root, "pi-agent")
	geminiDir := filepath.Join(root, ".gemini")
	geminiCfg := filepath.Join(geminiDir, "config")
	for _, d := range []string{binDir, codexHome, piAgent, geminiDir, geminiCfg} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	codexExe := filepath.Join(binDir, "codex")
	writeExecScript(t, codexExe, "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'codex-cli 0.154.0'; else echo 'codex_hooks true'; fi\n", 0o700)
	piExe := filepath.Join(binDir, "pi")
	writeExecScript(t, piExe, "#!/bin/sh\necho '1.8.0'\n", 0o700)
	agyExe := filepath.Join(binDir, "agy")
	writeExecScript(t, agyExe, "#!/bin/sh\nif [ \"$1\" = --version ]; then echo '1.5.20'; else echo 'agy antigravity --conversation'; fi\n", 0o700)
	for _, name := range []string{"evertrace", "evertrace-mcp", "evertrace-hook", "evertraced"} {
		writeExecScript(t, filepath.Join(binDir, name), "#!/bin/sh\nexit 0\n", 0o700)
	}

	env := &HostInstallEnv{
		DataRoot: filepath.Join(root, "data"),
		Homes: HostHomeRoots{
			CodexHome:       codexHome,
			PiAgentDir:      piAgent,
			GeminiConfigDir: geminiCfg,
		},
		Unit:      filepath.Join(root, "systemd", "evertraced.service"),
		Config:    filepath.Join(root, "evertrace", "config.toml"),
		CLI:       filepath.Join(binDir, "evertrace"),
		MCP:       filepath.Join(binDir, "evertrace-mcp"),
		Hook:      filepath.Join(binDir, "evertrace-hook"),
		Daemon:    filepath.Join(binDir, "evertraced"),
		Systemctl: filepath.Join(root, "no-systemctl"),
	}
	return &installFixture{
		root:     root,
		env:      env,
		codexExe: codexExe,
		piExe:    piExe,
		agyExe:   agyExe,
	}
}

func writeFakeSystemctl(t *testing.T, path, body string) {
	t.Helper()
	script := "#!/bin/sh\n" +
		"if [ \"$2\" = is-enabled ]; then echo disabled; exit 1; fi\n" +
		"if [ \"$2\" = is-active ]; then echo inactive; exit 3; fi\n" +
		body + "\n"
	writeExecScript(t, path, script, 0o700)
}

func TestSystemdUnitRenderEscapingAndOwnership(t *testing.T) {
	unit, err := RenderSystemdUnit(`/opt/my dir/evertraced`, `/home/u/100%$a"b\c/config.toml`)
	if err != nil {
		t.Fatal(err)
	}
	text := string(unit)
	if !IsManagedSystemdUnit(unit) {
		t.Fatalf("missing managed header: %q", text)
	}
	for _, line := range []string{
		"# EverTrace managed user unit v1",
		`ExecStart="/opt/my dir/evertraced" --config "/home/u/100%%$$a\"b\\c/config.toml"`,
		"UMask=0077",
		"CPUQuota=200%",
		"CPUWeight=20",
		"Nice=10",
		"Restart=on-failure",
		"RestartSec=2s",
		"TimeoutStopSec=10s",
		"WantedBy=default.target",
	} {
		if !strings.Contains(text, line) {
			t.Errorf("unit missing %q:\n%s", line, text)
		}
	}
	if _, err := QuoteSystemdPath("relative/path"); err == nil {
		t.Fatal("expected relative path rejection")
	}
	if _, err := QuoteSystemdPath("/abs/\nctrl"); err == nil {
		t.Fatal("expected control char rejection")
	}
	if IsManagedSystemdUnit([]byte("[Unit]\nDescription=custom\n")) {
		t.Fatal("custom unit must not match managed header")
	}
}

func TestHostDetectionAutoAndFailClosed(t *testing.T) {
	fx := makeInstallFixture(t)
	ctx := context.Background()

	got, err := DetectHostTarget(ctx, fx.codexExe, fx.env.Homes, nil)
	if err != nil || got != HostCodex {
		t.Fatalf("codex detect: got=%v err=%v", got, err)
	}
	got, err = DetectHostTarget(ctx, fx.piExe, fx.env.Homes, nil)
	if err != nil || got != HostPi {
		t.Fatalf("pi detect: got=%v err=%v", got, err)
	}
	got, err = DetectHostTarget(ctx, fx.agyExe, fx.env.Homes, nil)
	if err != nil || got != HostAgy {
		t.Fatalf("agy detect: got=%v err=%v", got, err)
	}

	piTarget := HostPi
	codexTarget := HostCodex
	agyTarget := HostAgy
	if _, err := DetectHostTarget(ctx, fx.piExe, fx.env.Homes, &codexTarget); err == nil {
		t.Fatal("expected codex/pi mismatch error")
	}
	if _, err := DetectHostTarget(ctx, fx.codexExe, fx.env.Homes, &piTarget); err == nil {
		t.Fatal("expected pi/codex mismatch error")
	}
	if _, err := DetectHostTarget(ctx, fx.codexExe, fx.env.Homes, &agyTarget); err == nil {
		t.Fatal("expected agy/codex mismatch error")
	}

	unknown := filepath.Join(fx.root, "bin", "npm")
	writeExecScript(t, unknown, "#!/bin/sh\necho '10.8.2'\n", 0o700)
	if _, err := DetectHostTarget(ctx, unknown, fx.env.Homes, nil); err == nil {
		t.Fatal("expected unknown host failure")
	}
}

func TestMultiHostCoexistenceAndSharedServicePreservation(t *testing.T) {
	fx := makeInstallFixture(t)
	ctx := context.Background()

	// Install Codex, Pi, and AGY.
	if _, err := InstallHostOffline(ctx, fx.env, HostCodex, fx.codexExe); err != nil {
		t.Fatalf("install codex: %v", err)
	}
	if _, err := InstallHostOffline(ctx, fx.env, HostPi, fx.piExe); err != nil {
		t.Fatalf("install pi: %v", err)
	}
	if _, err := InstallHostOffline(ctx, fx.env, HostAgy, fx.agyExe); err != nil {
		t.Fatalf("install agy: %v", err)
	}

	// Verify ETRUN001 v4 runtime snapshot & managed systemd unit exist with 0600 permissions.
	snapPath := hostwire.SnapshotPath(fx.env.DataRoot)
	if _, err := hostwire.LoadRuntimeSnapshot(snapPath); err != nil {
		t.Fatalf("runtime snapshot invalid: %v", err)
	}
	if _, err := os.Lstat(fx.env.Unit); err != nil {
		t.Fatalf("expected managed systemd unit at %s: %v", fx.env.Unit, err)
	}

	// 1. Uninstall AGY only -> Codex + Pi + shared systemd unit stay intact.
	outAgy, err := UninstallHostOffline(ctx, fx.env, UninstallAgy)
	if err != nil {
		t.Fatalf("uninstall agy: %v", err)
	}
	if !outAgy.ServicePreserved {
		t.Fatal("expected service_preserved=true when Codex and Pi remain wired")
	}
	if _, err := os.Lstat(fx.env.Unit); err != nil {
		t.Fatal("shared systemd unit was unexpectedly removed")
	}

	// 2. Uninstall Pi only -> Codex + shared systemd unit stay intact.
	outPi, err := UninstallHostOffline(ctx, fx.env, UninstallPi)
	if err != nil {
		t.Fatalf("uninstall pi: %v", err)
	}
	if !outPi.ServicePreserved {
		t.Fatal("expected service_preserved=true when Codex remains wired")
	}
	if _, err := os.Lstat(fx.env.Unit); err != nil {
		t.Fatal("shared systemd unit was unexpectedly removed")
	}

	// 3. Re-install AGY, uninstall Codex only -> AGY + shared service stay intact.
	if _, err := InstallHostOffline(ctx, fx.env, HostAgy, fx.agyExe); err != nil {
		t.Fatalf("reinstall agy: %v", err)
	}
	outCodex, err := UninstallHostOffline(ctx, fx.env, UninstallCodex)
	if err != nil {
		t.Fatalf("uninstall codex: %v", err)
	}
	if !outCodex.ServicePreserved {
		t.Fatal("expected service_preserved=true when AGY remains wired")
	}
	if _, err := os.Lstat(fx.env.Unit); err != nil {
		t.Fatal("shared systemd unit was unexpectedly removed")
	}

	// 4. Re-install Codex + Pi, then --uninstall --host all -> all 3 removed AND unit deleted.
	if _, err := InstallHostOffline(ctx, fx.env, HostCodex, fx.codexExe); err != nil {
		t.Fatalf("reinstall codex: %v", err)
	}
	if _, err := InstallHostOffline(ctx, fx.env, HostPi, fx.piExe); err != nil {
		t.Fatalf("reinstall pi: %v", err)
	}
	outAll, err := UninstallHostOffline(ctx, fx.env, UninstallAll)
	if err != nil {
		t.Fatalf("uninstall all: %v", err)
	}
	if outAll.ServicePreserved {
		t.Fatal("expected service_preserved=false on --uninstall --host all")
	}
	if _, err := os.Lstat(fx.env.Unit); !os.IsNotExist(err) {
		t.Fatalf("expected systemd unit deleted on --uninstall --host all, err=%v", err)
	}

	// 5. Disabled Pi entry (`"enabled": false`) still preserves shared service on Codex-only uninstall!
	if _, err := InstallHostOffline(ctx, fx.env, HostCodex, fx.codexExe); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallHostOffline(ctx, fx.env, HostPi, fx.piExe); err != nil {
		t.Fatal(err)
	}
	piCfg, _ := hostConfigPath(HostPi, fx.env.Homes)
	rawPi, err := os.ReadFile(piCfg)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(rawPi, &parsed); err != nil {
		t.Fatal(err)
	}
	parsed["mcpServers"].(map[string]any)["evertrace"].(map[string]any)["enabled"] = false
	patched, err := json.MarshalIndent(parsed, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(piCfg, patched, 0o600); err != nil {
		t.Fatal(err)
	}
	codexOnly, err := UninstallHostOffline(ctx, fx.env, UninstallCodex)
	if err != nil {
		t.Fatalf("uninstall codex with disabled pi: %v", err)
	}
	if !codexOnly.ServicePreserved {
		t.Fatal("disabled Pi entry must preserve shared systemd service")
	}
	if _, err := os.Lstat(fx.env.Unit); err != nil {
		t.Fatal("shared systemd unit must stay when Pi entry is disabled")
	}

	// 6. Unknown other-host status (invalid EVERTRACE_AGY_HOME) preserves shared service fail-closed!
	badAgyEnv := *fx.env
	badAgyEnv.Homes.GeminiConfigErr = adapter.ErrInstallInvalidType
	piUninst, err := UninstallHostOffline(ctx, &badAgyEnv, UninstallPi)
	if err != nil {
		t.Fatalf("uninstall pi with unknown agy status: %v", err)
	}
	if !piUninst.ServicePreserved || len(piUninst.UnknownHosts) != 1 || piUninst.UnknownHosts[0].Host != HostAgy {
		t.Fatalf("expected AGY unknown to preserve service: %+v", piUninst)
	}
	if _, err := os.Lstat(fx.env.Unit); err != nil {
		t.Fatal("unit must be preserved when another host status is unknown")
	}

	// 7. Bad permissions (0666) on another host's config preserves shared service fail-closed!
	if _, err := InstallHostOffline(ctx, fx.env, HostPi, fx.piExe); err != nil {
		t.Fatal(err)
	}
	codexCfg, _ := hostConfigPath(HostCodex, fx.env.Homes)
	if err := os.WriteFile(codexCfg, []byte("model = \"gpt-5\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(codexCfg, 0o666); err != nil {
		t.Fatal(err)
	}
	piWithBadCodex, err := UninstallHostOffline(ctx, fx.env, UninstallPi)
	if err != nil {
		t.Fatalf("uninstall pi with unsafe codex perms: %v", err)
	}
	if !piWithBadCodex.ServicePreserved || len(piWithBadCodex.UnknownHosts) != 1 || piWithBadCodex.UnknownHosts[0].Host != HostCodex {
		t.Fatalf("expected unsafe codex config perms to preserve service: %+v", piWithBadCodex)
	}
	if _, err := os.Lstat(fx.env.Unit); err != nil {
		t.Fatal("unit must be preserved when codex config has unsafe permissions")
	}
	_ = os.Chmod(codexCfg, 0o600)
}

func TestUninstallAllSkipsUninstalledHostWithUserFiles(t *testing.T) {
	fx := makeInstallFixture(t)
	ctx := context.Background()
	if _, err := InstallHostOffline(ctx, fx.env, HostCodex, fx.codexExe); err != nil {
		t.Fatal(err)
	}
	userPiFile := filepath.Join(fx.env.Homes.PiAgentDir, "settings.json")
	if err := os.WriteFile(userPiFile, []byte(`{"theme":"dark"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := UninstallHostOffline(ctx, fx.env, UninstallAll); err != nil {
		t.Fatalf("uninstall all failed: %v", err)
	}
	got, err := os.ReadFile(userPiFile)
	if err != nil || string(got) != `{"theme":"dark"}` {
		t.Fatalf("unrelated user Pi file disturbed: %q err=%v", string(got), err)
	}
}

func TestHandEditedSystemdUnitIsNeverOverwrittenOrDeleted(t *testing.T) {
	fx := makeInstallFixture(t)
	ctx := context.Background()
	if err := os.MkdirAll(filepath.Dir(fx.env.Unit), 0o700); err != nil {
		t.Fatal(err)
	}
	const handEdited = "# User custom unit\n[Unit]\nDescription=Custom\n"
	if err := os.WriteFile(fx.env.Unit, []byte(handEdited), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallHostOffline(ctx, fx.env, HostCodex, fx.codexExe); err == nil {
		t.Fatal("expected install to refuse overwriting hand-edited systemd unit")
	}
	after, err := os.ReadFile(fx.env.Unit)
	if err != nil || string(after) != handEdited {
		t.Fatalf("hand-edited unit was modified: %q err=%v", string(after), err)
	}
	if _, err := UninstallHostOffline(ctx, fx.env, UninstallCodex); err == nil {
		t.Fatal("expected uninstall to refuse deleting hand-edited systemd unit")
	}
	after, err = os.ReadFile(fx.env.Unit)
	if err != nil || string(after) != handEdited {
		t.Fatalf("hand-edited unit was removed/modified on uninstall: %q err=%v", string(after), err)
	}
}

func TestFailedSystemdUnitRollbackNeverRestartsAndPreservesConcurrentEdit(t *testing.T) {
	ctx := context.Background()

	// 1. Failed owned systemd unit uninstall rollback MUST NEVER invoke `systemctl start`!
	t.Run("failed_unit_never_restarted_on_rollback", func(t *testing.T) {
		fx := makeInstallFixture(t)
		fx.env.Systemctl = filepath.Join(fx.root, "bin", "systemctl")
		writeFakeSystemctl(t, fx.env.Systemctl, "exit 0")

		if _, err := InstallHostOffline(ctx, fx.env, HostCodex, fx.codexExe); err != nil {
			t.Fatalf("initial install: %v", err)
		}
		codexCfg, _ := hostConfigPath(HostCodex, fx.env.Homes)
		installedCfg, err := os.ReadFile(codexCfg)
		if err != nil {
			t.Fatal(err)
		}
		installedUnit, err := os.ReadFile(fx.env.Unit)
		if err != nil {
			t.Fatal(err)
		}

		unexpectedStart := filepath.Join(fx.env.DataRoot, "unexpected-start")
		failedScript := "#!/bin/sh\n" +
			"if [ \"$2\" = is-enabled ]; then echo disabled; exit 1; fi\n" +
			"if [ \"$2\" = is-active ]; then echo failed; exit 3; fi\n" +
			"if [ \"$2\" = start ]; then touch '" + unexpectedStart + "'; fi\n" +
			"if [ \"$2\" = daemon-reload ]; then exit 1; fi\n" +
			"exit 0\n"
		writeExecScript(t, fx.env.Systemctl, failedScript, 0o700)

		if _, err := UninstallHostOffline(ctx, fx.env, UninstallCodex); err == nil {
			t.Fatal("expected uninstall to fail when daemon-reload exits 1")
		}
		if got, _ := os.ReadFile(codexCfg); !bytes.Equal(got, installedCfg) {
			t.Fatal("host config was not rolled back cleanly")
		}
		if got, _ := os.ReadFile(fx.env.Unit); !bytes.Equal(got, installedUnit) {
			t.Fatal("unit was not rolled back cleanly")
		}
		if _, err := os.Lstat(unexpectedStart); !os.IsNotExist(err) {
			t.Fatal("rollback MUST NEVER restart a failed systemd unit!")
		}

		// Now let daemon-reload succeed -> uninstall removes unit & wiring without starting!
		writeExecScript(t, fx.env.Systemctl, strings.ReplaceAll(failedScript, "then exit 1; fi", "then exit 0; fi"), 0o700)
		if _, err := UninstallHostOffline(ctx, fx.env, UninstallCodex); err != nil {
			t.Fatalf("clean uninstall failed: %v", err)
		}
		if _, err := os.Lstat(fx.env.Unit); !os.IsNotExist(err) {
			t.Fatal("unit should be deleted after clean uninstall")
		}
		if _, err := os.Lstat(unexpectedStart); !os.IsNotExist(err) {
			t.Fatal("uninstall must never start failed unit")
		}
		afterCfg, _ := os.ReadFile(codexCfg)
		if strings.Contains(string(afterCfg), "BEGIN EverTrace") {
			t.Fatalf("wiring not removed: %s", string(afterCfg))
		}
	})

	// 2. Service failure rolls back cleanly without clobbering concurrent user edit!
	t.Run("rollback_never_clobbers_concurrent_user_edit", func(t *testing.T) {
		for _, concurrent := range []bool{false, true} {
			fx := makeInstallFixture(t)
			fx.env.Systemctl = filepath.Join(fx.root, "bin", "systemctl")
			codexCfg, _ := hostConfigPath(HostCodex, fx.env.Homes)
			if err := os.WriteFile(codexCfg, []byte("# original\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			editCmd := ":"
			if concurrent {
				editCmd = "printf '# concurrent user edit\\n' >> '" + codexCfg + "'"
			}
			writeFakeSystemctl(t, fx.env.Systemctl, "if [ \"$2\" = enable ]; then "+editCmd+"; exit 1; fi\nexit 0")

			_, err := InstallHostOffline(ctx, fx.env, HostCodex, fx.codexExe)
			if err == nil {
				t.Fatalf("concurrent=%t: expected install error on systemctl enable failure", concurrent)
			}
			var mErr *ManagedInstallError
			if !errors.As(err, &mErr) {
				t.Fatalf("expected *ManagedInstallError, got %T: %v", err, err)
			}
			gotCfg, err := os.ReadFile(codexCfg)
			if err != nil {
				t.Fatal(err)
			}
			if concurrent {
				if !strings.Contains(string(gotCfg), "# concurrent user edit") {
					t.Fatalf("concurrent user edit was CLOBBERED: %q", string(gotCfg))
				}
				if !slices.Contains(mErr.Preserved, codexCfg) {
					t.Fatalf("expected %s in Preserved, got %v", codexCfg, mErr.Preserved)
				}
			} else {
				if string(gotCfg) != "# original\n" {
					t.Fatalf("non-concurrent rollback got %q want %q", string(gotCfg), "# original\n")
				}
			}
			if _, err := os.Lstat(fx.env.Unit); !os.IsNotExist(err) {
				t.Fatal("unit must be rolled back on enable failure")
			}
		}

		// Concurrent edit during `systemctl show` before write must abort without writing!
		fx := makeInstallFixture(t)
		fx.env.Systemctl = filepath.Join(fx.root, "bin", "systemctl")
		codexCfg, _ := hostConfigPath(HostCodex, fx.env.Homes)
		if err := os.WriteFile(codexCfg, []byte("# before\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		writeFakeSystemctl(t, fx.env.Systemctl, "if [ \"$2\" = show ]; then printf '# concurrent before write\\n' >> '"+codexCfg+"'; fi\nexit 0")
		if _, err := InstallHostOffline(ctx, fx.env, HostCodex, fx.codexExe); err == nil {
			t.Fatal("expected concurrent edit during systemctl show to abort install")
		}
		gotCfg, _ := os.ReadFile(codexCfg)
		if string(gotCfg) != "# before\n# concurrent before write\n" {
			t.Fatalf("concurrent pre-write edit clobbered: %q", string(gotCfg))
		}
		if _, err := os.Lstat(fx.env.Unit); !os.IsNotExist(err) {
			t.Fatal("unit must not be written when pre-write TOCTOU detects concurrent edit")
		}
	})

	// 3. Unsupported host & bounded service probe timeout never publish wiring.
	t.Run("unsupported_host_and_bounded_service_probe", func(t *testing.T) {
		fx := makeInstallFixture(t)
		writeExecScript(t, fx.codexExe, "#!/bin/sh\necho unsupported\n", 0o700)
		codexCfg, _ := hostConfigPath(HostCodex, fx.env.Homes)
		if _, err := InstallHostOffline(ctx, fx.env, HostCodex, fx.codexExe); err == nil {
			t.Fatal("expected unsupported host failure")
		}
		if _, err := os.Lstat(codexCfg); !os.IsNotExist(err) {
			t.Fatal("unsupported host must not create host_config")
		}

		fx2 := makeInstallFixture(t)
		fx2.env.Systemctl = filepath.Join(fx2.root, "bin", "systemctl")
		writeFakeSystemctl(t, fx2.env.Systemctl, "sleep 10")
		started := time.Now()
		_, err := InstallHostOffline(ctx, fx2.env, HostCodex, fx2.codexExe)
		if !errors.Is(err, adapter.ErrInstallResourceExhausted) {
			t.Fatalf("hanging systemctl err=%v want ErrInstallResourceExhausted", err)
		}
		if time.Since(started) > 6*time.Second {
			t.Fatalf("service probe did not enforce 3s bound: took %v", time.Since(started))
		}
		codexCfg2, _ := hostConfigPath(HostCodex, fx2.env.Homes)
		if _, err := os.Lstat(codexCfg2); !os.IsNotExist(err) {
			t.Fatal("hanging systemctl must not publish host_config")
		}
		if _, err := os.Lstat(fx2.env.Unit); !os.IsNotExist(err) {
			t.Fatal("hanging systemctl must not publish unit")
		}
	})
}

func TestCLIInstallUninstallLiveCanaryEndToEnd(t *testing.T) {
	const testVer = "2.1.0-inst"
	fx := makeInstallFixture(t)
	homeDir := filepath.Join(fx.root, "home")
	xdgDir := filepath.Join(fx.root, "xdg")
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(xdgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(fx.env.Config), 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := writeTestConfig(t, filepath.Dir(fx.env.Config), fx.env.DataRoot)
	eff, _, err := LoadEffectiveConfig(cfgPath, nil)
	if err != nil {
		t.Fatal(err)
	}

	envMap := map[string]string{
		"HOME":                homeDir,
		"XDG_CONFIG_HOME":     xdgDir,
		"CODEX_HOME":          fx.env.Homes.CodexHome,
		"PI_CODING_AGENT_DIR": fx.env.Homes.PiAgentDir,
		"EVERTRACE_AGY_HOME":  filepath.Dir(fx.env.Homes.GeminiConfigDir),
	}
	lookupEnv := func(k string) (string, bool) {
		v, ok := envMap[k]
		return v, ok
	}

	// 1. Offline install via CLI without --live-canary (creates runtime snapshot before daemon starts).
	var out, errBuf bytes.Buffer
	code := Run(context.Background(), []string{"--config", cfgPath, "--install", "--host", "codex", fx.codexExe}, Deps{
		Stdout:         &out,
		Stderr:         &errBuf,
		BuildVersion:   testVer,
		LookupEnv:      lookupEnv,
		ExecutablePath: func() (string, error) { return fx.env.CLI, nil },
		SystemctlPath:  fx.env.Systemctl,
	})
	if code != 0 {
		t.Fatalf("CLI --install failed: code=%d err=%q out=%q", code, errBuf.String(), out.String())
	}
	for _, needle := range []string{
		"install: host=codex",
		"systemd_available=false",
		"data_preserved=" + fx.env.DataRoot,
		"host_canary=not_run",
	} {
		if !strings.Contains(out.String(), needle) {
			t.Errorf("CLI --install missing %q in:\n%s", needle, out.String())
		}
	}

	// 2. Re-install with --live-canary against mock daemon.
	startMockIPCServer(t, fx.env.DataRoot, testVer, ipc.Handlers{
		Handle: func(_ context.Context, _ *ipc.ConnContext, _ model.RequestID, cmd ipc.Command) (ipc.Response, error) {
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
			case ipc.CommandRunHostCanary:
				return ipc.Response{
					Kind: ipc.ResponseHostCanary,
					HostCanary: &ipc.HostCanaryDiagnostic{
						Status:                 ipc.HostCanaryObserved,
						NativeDeliveryObserved: true,
						McpClaimConsumed:       true,
					},
				}, nil
			default:
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unexpected")
			}
		},
	})

	out.Reset()
	errBuf.Reset()
	code = Run(context.Background(), []string{"--config", cfgPath, "--install", "--host", "codex", fx.codexExe, "--live-canary"}, Deps{
		Stdout:         &out,
		Stderr:         &errBuf,
		BuildVersion:   testVer,
		LookupEnv:      lookupEnv,
		ExecutablePath: func() (string, error) { return fx.env.CLI, nil },
		SystemctlPath:  fx.env.Systemctl,
	})
	if code != 0 || !strings.Contains(out.String(), "host_canary=Observed") {
		t.Fatalf("CLI --install --live-canary failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// 3. Uninstall via CLI.
	out.Reset()
	errBuf.Reset()
	code = Run(context.Background(), []string{"--config", cfgPath, "--uninstall", "--host", "codex"}, Deps{
		Stdout:         &out,
		Stderr:         &errBuf,
		BuildVersion:   testVer,
		LookupEnv:      lookupEnv,
		ExecutablePath: func() (string, error) { return fx.env.CLI, nil },
		SystemctlPath:  fx.env.Systemctl,
	})
	if code != 0 || !strings.Contains(out.String(), "uninstall: host=codex hook=unwired") || !strings.Contains(out.String(), "service_preserved=false") {
		t.Fatalf("CLI --uninstall failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}

func TestEnsureRuntimeSnapshotAndInstallClampUntrackedBudget(t *testing.T) {
	const (
		testVer    = "2.1.0-clamp"
		mib        = uint64(1 << 20)
		wantBundle = 32 * mib
		wantFile   = 20 * mib
		wantTotal  = 20 * mib
	)

	makeClampedConfig := func(t *testing.T, dataRoot string) (*config.EffectiveConfig, string) {
		t.Helper()
		cfg := config.DefaultConfig()
		cfg.Runtime.DataDir = dataRoot
		cfg.Llm.Enabled = false
		cfg.Recovery.MaxBundleMiB = 32
		cfg.Recovery.MaxUntrackedFileMiB = 24
		cfg.Recovery.MaxUntrackedTotalMiB = 20
		eff, err := config.NewEffectiveConfig(cfg)
		if err != nil {
			t.Fatalf("NewEffectiveConfig: %v", err)
		}
		raw, err := eff.ToTOML()
		if err != nil {
			t.Fatalf("ToTOML: %v", err)
		}
		return eff, raw
	}

	assertClampedSnapshot := func(t *testing.T, dataRoot string, wantHash [32]byte) {
		t.Helper()
		snap, err := hostwire.LoadRuntimeSnapshot(hostwire.SnapshotPath(dataRoot))
		if err != nil {
			t.Fatalf("LoadRuntimeSnapshot: %v", err)
		}
		if snap.RecoveryMaxBundleBytes != wantBundle ||
			snap.RecoveryMaxUntrackedFileBytes != wantFile ||
			snap.RecoveryMaxUntrackedTotalBytes != wantTotal {
			t.Fatalf(
				"snapshot recovery budget got=%d/%d/%d want=%d/%d/%d",
				snap.RecoveryMaxBundleBytes,
				snap.RecoveryMaxUntrackedFileBytes,
				snap.RecoveryMaxUntrackedTotalBytes,
				wantBundle,
				wantFile,
				wantTotal,
			)
		}
		if snap.EffectiveConfigHash != wantHash {
			t.Fatalf("snapshot effective_config_hash mismatch")
		}
	}

	t.Run("ensure_runtime_snapshot", func(t *testing.T) {
		dataRoot := filepath.Join(shortTempDir(t), "data")
		eff, _ := makeClampedConfig(t, dataRoot)
		if err := EnsureRuntimeSnapshot(dataRoot, eff); err != nil {
			t.Fatalf("EnsureRuntimeSnapshot failed on valid clamped config: %v", err)
		}
		assertClampedSnapshot(t, dataRoot, eff.Hash())
	})

	t.Run("cli_install", func(t *testing.T) {
		fx := makeInstallFixture(t)
		homeDir := filepath.Join(fx.root, "home")
		xdgDir := filepath.Join(fx.root, "xdg")
		for _, dir := range []string{homeDir, xdgDir, filepath.Dir(fx.env.Config)} {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		eff, raw := makeClampedConfig(t, fx.env.DataRoot)
		if err := os.WriteFile(fx.env.Config, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}

		envMap := map[string]string{
			"HOME":                homeDir,
			"XDG_CONFIG_HOME":     xdgDir,
			"CODEX_HOME":          fx.env.Homes.CodexHome,
			"PI_CODING_AGENT_DIR": fx.env.Homes.PiAgentDir,
			"EVERTRACE_AGY_HOME":  filepath.Dir(fx.env.Homes.GeminiConfigDir),
		}
		deps := func(out, errBuf *bytes.Buffer) Deps {
			return Deps{
				Stdout:         out,
				Stderr:         errBuf,
				BuildVersion:   testVer,
				LookupEnv:      func(k string) (string, bool) { v, ok := envMap[k]; return v, ok },
				ExecutablePath: func() (string, error) { return fx.env.CLI, nil },
				SystemctlPath:  fx.env.Systemctl,
			}
		}

		var out, errBuf bytes.Buffer
		code := Run(
			context.Background(),
			[]string{"--config", fx.env.Config, "--config-check"},
			deps(&out, &errBuf),
		)
		if code != 0 {
			t.Fatalf("CLI --config-check failed: code=%d err=%q out=%q", code, errBuf.String(), out.String())
		}

		out.Reset()
		errBuf.Reset()
		code = Run(
			context.Background(),
			[]string{"--config", fx.env.Config, "--install", "--host", "codex", fx.codexExe},
			deps(&out, &errBuf),
		)
		if code != 0 {
			t.Fatalf("CLI --install failed: code=%d err=%q out=%q", code, errBuf.String(), out.String())
		}
		if !strings.Contains(out.String(), "install: host=codex") {
			t.Fatalf("CLI --install output missing host=codex: %q", out.String())
		}
		assertClampedSnapshot(t, fx.env.DataRoot, eff.Hash())
	})
}
