//go:build linux

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"evertrace/edge/wire"
	"evertrace/hosts/adapter"
	"evertrace/hosts/adapter/pi"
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
	return &installFixture{
		root: root, codexExe: codexExe, piExe: piExe, agyExe: agyExe,
		env: &HostInstallEnv{
			DataRoot:  filepath.Join(root, "data"),
			Homes:     HostHomeRoots{CodexHome: codexHome, PiAgentDir: piAgent, GeminiConfigDir: geminiCfg},
			Unit:      filepath.Join(root, "systemd", "evertraced.service"),
			Config:    filepath.Join(root, "evertrace", "config.toml"),
			CLI:       filepath.Join(binDir, "evertrace"),
			MCP:       filepath.Join(binDir, "evertrace-mcp"),
			Hook:      filepath.Join(binDir, "evertrace-hook"),
			Daemon:    filepath.Join(binDir, "evertraced"),
			Systemctl: filepath.Join(root, "no-systemctl"),
		},
	}
}

func TestSystemdUnitRenderEscapingAndOwnership(t *testing.T) {
	unit, err := RenderSystemdUnit(`/opt/my dir/evertraced`, `/home/u/100%$a"b\c/config.toml`)
	if err != nil || !IsManagedSystemdUnit(unit) {
		t.Fatalf("RenderSystemdUnit failed: err=%v unit=%q", err, string(unit))
	}
	text := string(unit)
	for _, line := range []string{
		ManagedUnitHeader,
		`ExecStart="/opt/my dir/evertraced" --config "/home/u/100%%$$a\"b\\c/config.toml"`,
		"UMask=0077", "CPUQuota=200%", "CPUWeight=20", "Nice=10",
		"Restart=on-failure", "RestartSec=2s", "TimeoutStopSec=10s", "WantedBy=default.target",
	} {
		if !strings.Contains(text, line) {
			t.Errorf("unit missing %q:\n%s", line, text)
		}
	}
	for _, bad := range []string{"relative/path", "/abs/\nctrl"} {
		if _, err := QuoteSystemdPath(bad); err == nil {
			t.Fatalf("QuoteSystemdPath(%q) should fail", bad)
		}
	}
	if IsManagedSystemdUnit([]byte("[Unit]\nDescription=custom\n")) {
		t.Fatal("custom unit must not match managed header")
	}
}

func TestHostDetectionAutoAndFailClosed(t *testing.T) {
	fx := makeInstallFixture(t)
	ctx := context.Background()
	unknown := filepath.Join(fx.root, "bin", "npm")
	writeExecScript(t, unknown, "#!/bin/sh\necho '10.8.2'\n", 0o700)

	ptr := func(h HostTarget) *HostTarget { return &h }
	for _, tc := range []struct {
		exe     string
		req     *HostTarget
		want    HostTarget
		wantErr bool
	}{
		{fx.codexExe, nil, HostCodex, false},
		{fx.piExe, nil, HostPi, false},
		{fx.agyExe, nil, HostAgy, false},
		{fx.piExe, ptr(HostCodex), "", true},
		{fx.codexExe, ptr(HostPi), "", true},
		{fx.codexExe, ptr(HostAgy), "", true},
		{unknown, nil, "", true},
	} {
		got, err := DetectHostTarget(ctx, tc.exe, fx.env.Homes, tc.req)
		if tc.wantErr && err == nil {
			t.Fatalf("DetectHostTarget(%s, %v) expected error", tc.exe, tc.req)
		}
		if !tc.wantErr && (err != nil || got != tc.want) {
			t.Fatalf("DetectHostTarget(%s) got=%v err=%v want=%v", tc.exe, got, err, tc.want)
		}
	}
}

func TestMultiHostCoexistenceAndSharedServicePreservation(t *testing.T) {
	fx := makeInstallFixture(t)
	ctx := context.Background()
	mustInstall := func(h HostTarget, exe string) {
		t.Helper()
		if _, err := InstallHostOffline(ctx, fx.env, h, exe); err != nil {
			t.Fatalf("install %s: %v", h, err)
		}
	}
	mustStat := func(path string, wantExist bool) {
		t.Helper()
		_, err := os.Lstat(path)
		if wantExist && err != nil {
			t.Fatalf("expected %s to exist: %v", path, err)
		}
		if !wantExist && !os.IsNotExist(err) {
			t.Fatalf("expected %s deleted, err=%v", path, err)
		}
	}

	mustInstall(HostCodex, fx.codexExe)
	mustInstall(HostPi, fx.piExe)
	mustInstall(HostAgy, fx.agyExe)
	if _, err := wire.LoadRuntimeSnapshot(wire.SnapshotPath(fx.env.DataRoot)); err != nil {
		t.Fatalf("runtime snapshot invalid: %v", err)
	}
	mustStat(fx.env.Unit, true)

	for _, step := range []struct {
		target        UninstallHostTarget
		reinstallHost HostTarget
		reinstallExe  string
		wantPreserved bool
	}{
		{UninstallAgy, "", "", true},
		{UninstallPi, HostAgy, fx.agyExe, true},
		{UninstallCodex, "", "", true},
	} {
		if step.reinstallHost != "" {
			mustInstall(step.reinstallHost, step.reinstallExe)
		}
		out, err := UninstallHostOffline(ctx, fx.env, step.target)
		if err != nil || out.ServicePreserved != step.wantPreserved {
			t.Fatalf("uninstall %s: out=%+v err=%v", step.target, out, err)
		}
		mustStat(fx.env.Unit, step.wantPreserved)
	}

	// --uninstall --host all removes unit and leaves unrelated user Pi files untouched.
	mustInstall(HostCodex, fx.codexExe)
	userPiFile := filepath.Join(fx.env.Homes.PiAgentDir, "settings.json")
	if err := os.WriteFile(userPiFile, []byte(`{"theme":"dark"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := UninstallHostOffline(ctx, fx.env, UninstallAll); err != nil || out.ServicePreserved {
		t.Fatalf("uninstall all: out=%+v err=%v", out, err)
	}
	mustStat(fx.env.Unit, false)
	if got, err := os.ReadFile(userPiFile); err != nil || string(got) != `{"theme":"dark"}` {
		t.Fatalf("unrelated user Pi file disturbed: %q err=%v", string(got), err)
	}

	// Disabled Pi entry preserves shared service when uninstalling Codex.
	mustInstall(HostCodex, fx.codexExe)
	mustInstall(HostPi, fx.piExe)
	piCfg, _ := hostConfigPath(HostPi, fx.env.Homes)
	var parsed map[string]any
	rawPi, _ := os.ReadFile(piCfg)
	if err := json.Unmarshal(rawPi, &parsed); err != nil {
		t.Fatal(err)
	}
	parsed["mcpServers"].(map[string]any)["evertrace"].(map[string]any)["enabled"] = false
	patched, _ := json.MarshalIndent(parsed, "", "  ")
	if err := os.WriteFile(piCfg, patched, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := UninstallHostOffline(ctx, fx.env, UninstallCodex); err != nil || !out.ServicePreserved {
		t.Fatalf("disabled Pi must preserve service: out=%+v err=%v", out, err)
	}
	mustStat(fx.env.Unit, true)

	// Unknown AGY status preserves shared service when uninstalling Pi.
	badAgyEnv := *fx.env
	badAgyEnv.Homes.GeminiConfigErr = adapter.ErrInstallInvalidType
	if out, err := UninstallHostOffline(ctx, &badAgyEnv, UninstallPi); err != nil || !out.ServicePreserved ||
		len(out.UnknownHosts) != 1 || out.UnknownHosts[0].Host != HostAgy {
		t.Fatalf("unknown AGY must preserve service: out=%+v err=%v", out, err)
	}
	mustStat(fx.env.Unit, true)

	// Unsafe Codex config perms preserve shared service when uninstalling Pi.
	mustInstall(HostPi, fx.piExe)
	codexCfg, _ := hostConfigPath(HostCodex, fx.env.Homes)
	if err := os.WriteFile(codexCfg, []byte("model = \"gpt-5\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(codexCfg, 0o666); err != nil {
		t.Fatal(err)
	}
	if out, err := UninstallHostOffline(ctx, fx.env, UninstallPi); err != nil || !out.ServicePreserved ||
		len(out.UnknownHosts) != 1 || out.UnknownHosts[0].Host != HostCodex {
		t.Fatalf("unsafe codex perms must preserve service: out=%+v err=%v", out, err)
	}
	mustStat(fx.env.Unit, true)
	_ = os.Chmod(codexCfg, 0o600)
}

func TestManagedUnitPiSHA256AndSystemctlGuards(t *testing.T) {
	ctx := context.Background()

	t.Run("hand_edited_unit_refused", func(t *testing.T) {
		fx := makeInstallFixture(t)
		if err := os.MkdirAll(filepath.Dir(fx.env.Unit), 0o700); err != nil {
			t.Fatal(err)
		}
		const handEdited = "# User custom unit\n[Unit]\nDescription=Custom\n"
		if err := os.WriteFile(fx.env.Unit, []byte(handEdited), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := InstallHostOffline(ctx, fx.env, HostCodex, fx.codexExe); err == nil {
			t.Fatal("expected install to refuse hand-edited unit")
		}
		if _, err := UninstallHostOffline(ctx, fx.env, UninstallCodex); err == nil {
			t.Fatal("expected uninstall to refuse hand-edited unit")
		}
		if after, err := os.ReadFile(fx.env.Unit); err != nil || string(after) != handEdited {
			t.Fatalf("hand-edited unit modified: %q err=%v", string(after), err)
		}
	})

	t.Run("tampered_pi_extension_sha256_refused", func(t *testing.T) {
		fx := makeInstallFixture(t)
		if _, err := InstallHostOffline(ctx, fx.env, HostPi, fx.piExe); err != nil {
			t.Fatalf("install pi: %v", err)
		}
		piCfg, _ := hostConfigPath(HostPi, fx.env.Homes)
		extPath, err := pi.ManagedExtensionPath(piCfg)
		if err != nil {
			t.Fatal(err)
		}
		orig, err := os.ReadFile(extPath)
		if err != nil {
			t.Fatal(err)
		}
		tampered := append(orig, []byte("\n// hand edit\n")...)
		if err := os.WriteFile(extPath, tampered, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := UninstallHostOffline(ctx, fx.env, UninstallPi); err == nil {
			t.Fatal("expected Pi uninstall to reject tampered extension SHA-256")
		}
		if _, err := InstallHostOffline(ctx, fx.env, HostPi, fx.piExe); err == nil {
			t.Fatal("expected Pi reinstall to reject tampered extension SHA-256")
		}
		if got, _ := os.ReadFile(extPath); string(got) != string(tampered) {
			t.Fatal("tampered Pi extension was overwritten or deleted")
		}
	})

	t.Run("systemctl_lifecycle_and_bounded_probe", func(t *testing.T) {
		fx := makeInstallFixture(t)
		logPath := filepath.Join(fx.root, "systemctl.log")
		fx.env.Systemctl = filepath.Join(fx.root, "bin", "systemctl")
		writeExecScript(t, fx.env.Systemctl, "#!/bin/sh\necho \"$*\" >> '"+logPath+"'\nexit 0\n", 0o700)

		res, err := InstallHostOffline(ctx, fx.env, HostCodex, fx.codexExe)
		if err != nil || !res.ServiceAvailable {
			t.Fatalf("install with systemctl: res=%+v err=%v", res, err)
		}
		if _, err := UninstallHostOffline(ctx, fx.env, UninstallCodex); err != nil {
			t.Fatalf("uninstall with systemctl: %v", err)
		}
		logRaw, _ := os.ReadFile(logPath)
		for _, want := range []string{"--user daemon-reload", "--user enable --now evertraced.service", "--user disable --now evertraced.service"} {
			if !strings.Contains(string(logRaw), want) {
				t.Errorf("systemctl log missing %q:\n%s", want, string(logRaw))
			}
		}

		// Unsupported host and hanging systemctl must abort before creating files.
		fxBad := makeInstallFixture(t)
		writeExecScript(t, fxBad.codexExe, "#!/bin/sh\necho unsupported\n", 0o700)
		codexCfg, _ := hostConfigPath(HostCodex, fxBad.env.Homes)
		if _, err := InstallHostOffline(ctx, fxBad.env, HostCodex, fxBad.codexExe); err == nil {
			t.Fatal("expected unsupported host failure")
		}
		if _, err := os.Lstat(codexCfg); !os.IsNotExist(err) {
			t.Fatal("unsupported host must not create host_config")
		}

		fxHang := makeInstallFixture(t)
		fxHang.env.Systemctl = filepath.Join(fxHang.root, "bin", "systemctl")
		writeExecScript(t, fxHang.env.Systemctl, "#!/bin/sh\nsleep 10\n", 0o700)
		started := time.Now()
		_, err = InstallHostOffline(ctx, fxHang.env, HostCodex, fxHang.codexExe)
		if !errors.Is(err, adapter.ErrInstallResourceExhausted) || time.Since(started) > 6*time.Second {
			t.Fatalf("hanging systemctl: err=%v took=%v", err, time.Since(started))
		}
		if _, err := os.Lstat(fxHang.env.Unit); !os.IsNotExist(err) {
			t.Fatal("hanging systemctl must not publish unit")
		}
	})
}

func TestCLIInstallUninstallEndToEnd(t *testing.T) {
	fx := makeInstallFixture(t)
	homeDir, xdgDir := filepath.Join(fx.root, "home"), filepath.Join(fx.root, "xdg")
	for _, d := range []string{homeDir, xdgDir, filepath.Dir(fx.env.Config)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	cfgPath := writeTestConfig(t, filepath.Dir(fx.env.Config), fx.env.DataRoot)
	deps := Deps{
		BuildVersion: "2.1.0-inst",
		LookupEnv: mapLookupEnv(map[string]string{
			"HOME": homeDir, "XDG_CONFIG_HOME": xdgDir,
			"CODEX_HOME": fx.env.Homes.CodexHome, "PI_CODING_AGENT_DIR": fx.env.Homes.PiAgentDir,
			"EVERTRACE_AGY_HOME": filepath.Dir(fx.env.Homes.GeminiConfigDir),
		}),
		ExecutablePath: func() (string, error) { return fx.env.CLI, nil },
		SystemctlPath:  fx.env.Systemctl,
	}

	code, out, errStr := runCLICmd([]string{"--config", cfgPath, "--install", "--host", "codex", fx.codexExe}, deps)
	if code != 0 {
		t.Fatalf("CLI --install failed: code=%d err=%q out=%q", code, errStr, out)
	}
	for _, needle := range []string{"install: host=codex", "systemd_available=false", "data_preserved=" + fx.env.DataRoot} {
		if !strings.Contains(out, needle) {
			t.Errorf("CLI --install missing %q in:\n%s", needle, out)
		}
	}

	code, out, errStr = runCLICmd([]string{"--config", cfgPath, "--uninstall", "--host", "codex"}, deps)
	if code != 0 || !strings.Contains(out, "uninstall: host=codex hook=unwired") || !strings.Contains(out, "service_preserved=false") {
		t.Fatalf("CLI --uninstall failed: code=%d out=%q err=%q", code, out, errStr)
	}
}
