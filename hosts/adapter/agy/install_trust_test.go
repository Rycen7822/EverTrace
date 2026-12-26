package agy

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"evertrace/edge/wire"
	"evertrace/hosts/adapter"
)

var (
	agyCLIStub = []byte("#!/bin/sh\n" +
		"if [ \"$1\" = \"--version\" ]; then echo '1.5.26'; exit 0; fi\n" +
		"if [ \"$1\" = \"--help\" ]; then echo 'Usage of agy:\n  --conversation' >&2; exit 0; fi\nexit 1\n")

	languageServerStub = []byte("#!/bin/sh\n" +
		"if [ \"$1\" = \"--help\" ]; then\n  echo 'Usage of language_server:\n  -app_data_dir=\"antigravity-ide\": GeminiDir' >&2\n  exit 2\nfi\nexit 1\n")
)

func makeInstallFixture(t *testing.T, useLanguageServer bool) (string, adapter.ManagedInstallPaths) {
	t.Helper()
	root := t.TempDir()
	mkdir700(t, root)
	binDir, cfgDir := filepath.Join(root, "bin"), filepath.Join(root, ".gemini", "config")
	mkdir700(t, binDir)
	mkdir700(t, cfgDir)

	var hostExe string
	if useLanguageServer {
		verDir := filepath.Join(root, ".antigravity-server", "bin", "2.37.0")
		mkdir700(t, verDir)
		hostExe = filepath.Join(verDir, "language_server")
		writeExec700(t, hostExe, languageServerStub)
	} else {
		hostExe = filepath.Join(binDir, "agy")
		writeExec700(t, hostExe, agyCLIStub)
	}
	for _, name := range []string{"evertrace", "evertrace-mcp", "evertrace-hook", "evertraced"} {
		writeExec700(t, filepath.Join(binDir, name), []byte("#!/bin/sh\nexit 0\n"))
	}
	return root, adapter.ManagedInstallPaths{
		DataRoot: filepath.Join(root, "data"), ConfigPath: filepath.Join(root, "evertrace", "config.toml"),
		HostExecutable: hostExe, HostConfigDir: ManagedMCPConfigPath(cfgDir),
		HookBinary: filepath.Join(binDir, "evertrace-hook"), McpBinary: filepath.Join(binDir, "evertrace-mcp"), DaemonBinary: filepath.Join(binDir, "evertraced"),
	}
}

func applyAgyInstall(p adapter.ManagedInstallPaths, uninstall bool, post func() error) error {
	if !uninstall {
		dir, err := ManagedPluginDir(p.HostConfigDir)
		if err != nil {
			return err
		}
		for _, d := range []string{dir, filepath.Join(dir, "rules")} {
			if err := adapter.EnsureInstallParent(d); err != nil {
				return err
			}
		}
	}
	plan, err := PlanInstall(p, uninstall)
	if err != nil {
		return err
	}
	var files []*adapter.InstallFile
	defer func() {
		for _, f := range files {
			_ = f.Close()
		}
	}()
	rollback := func() {
		for i := len(files) - 1; i >= 0; i-- {
			_ = files[i].Rollback()
		}
	}
	for _, pf := range plan.Files {
		if !pf.Delete {
			if err := adapter.EnsureInstallParent(filepath.Dir(pf.Path)); err != nil {
				return err
			}
		}
		f, err := adapter.OpenInstallFile(pf.Path)
		if err != nil {
			return err
		}
		if pf.Delete {
			f.SetDelete()
		} else {
			f.SetDesired(pf.Content)
			if pf.Mode != 0 {
				f.SetMode(pf.Mode)
			}
		}
		files = append(files, f)
	}
	for _, f := range files {
		if err := f.Publish(); err != nil {
			rollback()
			return err
		}
	}
	if post != nil {
		if err := post(); err != nil {
			rollback()
			return err
		}
	}
	return nil
}

func TestProbeHostAndManagedLanguageServerResolution(t *testing.T) {
	root, paths := makeInstallFixture(t, false)
	cfgDir, binDir := filepath.Join(root, ".gemini", "config"), filepath.Join(root, "bin")
	a := New()
	defer a.Close()

	if probe, err := a.ProbeHost(context.Background(), paths.HostExecutable, cfgDir); err != nil || probe.Version != "1.5.26" || probe.Capabilities["agy_host_kind"] != string(HostKindCLI) {
		t.Fatalf("CLI probe = (%+v, %v)", probe, err)
	}

	piBin, agyToPi := filepath.Join(binDir, "pi_custom"), filepath.Join(binDir, "agy-pi-link")
	writeExec700(t, piBin, agyCLIStub)
	if err := os.Symlink(piBin, agyToPi); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ProbeHost(context.Background(), agyToPi, cfgDir); !errors.Is(err, adapter.ErrInstallInvalidType) {
		t.Fatalf("agy->pi symlink got %v, want ErrInstallInvalidType", err)
	}

	srvBin := filepath.Join(root, ".antigravity-server", "bin")
	for _, ver := range []string{"2.9.0", "2.38.0-rc.1", "2.38.0", "not-semver"} {
		vd := filepath.Join(srvBin, ver)
		mkdir700(t, vd)
		writeExec700(t, filepath.Join(vd, "language_server"), languageServerStub)
	}
	unsafeExe := filepath.Join(srvBin, "9.0.0", "language_server")
	mkdir700(t, filepath.Dir(unsafeExe))
	writeExec700(t, unsafeExe, languageServerStub)
	_ = os.Chmod(unsafeExe, 0o777)
	mkdir700(t, filepath.Join(srvBin, "8.0.0"))
	_ = os.Symlink(filepath.Join(srvBin, "2.38.0", "language_server"), filepath.Join(srvBin, "8.0.0", "language_server"))

	pinned, uid := filepath.Join(srvBin, "2.9.0", "language_server"), currentUID()
	resolved := ResolveManagedLanguageServers(pinned, uid)
	want := []string{
		filepath.Join(srvBin, "2.38.0", "language_server"),
		filepath.Join(srvBin, "2.38.0-rc.1", "language_server"),
		filepath.Join(srvBin, "2.9.0", "language_server"),
	}
	if strings.Join(resolved, ",") != strings.Join(want, ",") ||
		!IsManagedLanguageServerMatch(pinned, resolved[0], uid) || IsManagedLanguageServerMatch(pinned, unsafeExe, uid) {
		t.Fatalf("ResolveManagedLanguageServers = %v, want %v", resolved, want)
	}
	if lsProbe, err := a.ProbeHost(context.Background(), resolved[0], cfgDir); err != nil || lsProbe.Version != "2.38.0" || lsProbe.Capabilities["agy_host_kind"] != string(HostKindLanguageServer) {
		t.Fatalf("LS probe = (%+v, %v)", lsProbe, err)
	}
}

func TestFourFilePluginInstallRollbackTamperAndSemverUpgrade(t *testing.T) {
	root, paths := makeInstallFixture(t, false)
	cfgDir := filepath.Join(root, ".gemini", "config")
	a := New()
	defer a.Close()

	globalCfg, globalCfgBytes := filepath.Join(cfgDir, "config.json"), []byte("{\"plugins\":{\"other\":{\"enabled\":true}}}\n")
	write600(t, globalCfg, globalCfgBytes)
	siblingManifest := filepath.Join(cfgDir, "plugins", "other", "plugin.json")
	mkdir700(t, filepath.Dir(siblingManifest))
	write600(t, siblingManifest, []byte("{\"name\":\"other\"}\n"))

	if err := applyAgyInstall(paths, false, nil); err != nil {
		t.Fatalf("install: %v", err)
	}
	pluginDir, err := ManagedPluginDir(paths.HostConfigDir)
	if err != nil {
		t.Fatal(err)
	}
	files := []string{
		filepath.Join(pluginDir, "plugin.json"), filepath.Join(pluginDir, "mcp_config.json"),
		filepath.Join(pluginDir, "hooks.json"), filepath.Join(pluginDir, "rules", "AGENTS.md"),
	}
	for _, f := range files {
		if fi, err := os.Lstat(f); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s stat = (%v, %v), want 0600", f, fi, err)
		}
	}

	hooksRaw, _ := os.ReadFile(files[2])
	var hooksDoc map[string]any
	if !strings.Contains(string(hooksRaw), wire.SnapshotRelPath) || strings.Contains(string(hooksRaw), "hook-runtime-v1.bin") ||
		json.Unmarshal(hooksRaw, &hooksDoc) != nil || hooksDoc[ManagedHookKey].(map[string]any)["PostToolUse"] != nil {
		t.Fatalf("invalid hooks.json: %s", hooksRaw)
	}

	if wt, err := a.VerifyWiring(paths.DataRoot, paths.ConfigPath, paths.HostConfigDir); err != nil || !wt.Verified || len(wt.Files) != 4 ||
		!HasServiceManagedWiring(paths.DataRoot, paths.ConfigPath, paths.HostConfigDir) || !a.HasRemovableManagedWiring(paths.DataRoot, paths.ConfigPath, paths.HostConfigDir) {
		t.Fatalf("VerifyWiring = (%+v, %v)", wt, err)
	}
	det1, err := InstalledWiringTargets(paths.DataRoot, paths.ConfigPath, paths.HostConfigDir)
	if err != nil || len(det1.WiringHash) != 64 {
		t.Fatalf("InstalledWiringTargets = (%+v, %v)", det1, err)
	}
	if err := applyAgyInstall(paths, false, nil); err != nil {
		t.Fatalf("idempotent reinstall: %v", err)
	}
	if det2, err := InstalledWiringTargets(paths.DataRoot, paths.ConfigPath, paths.HostConfigDir); err != nil || det1.WiringHash != det2.WiringHash {
		t.Fatalf("reinstall changed wiring hash: %q vs %q (%v)", det1.WiringHash, det2.WiringHash, err)
	}

	sentinelErr := errors.New("simulated post-publish failure")
	if err := applyAgyInstall(paths, true, func() error { return sentinelErr }); !errors.Is(err, sentinelErr) {
		t.Fatalf("expected sentinelErr, got %v", err)
	}
	if _, err := a.VerifyWiring(paths.DataRoot, paths.ConfigPath, paths.HostConfigDir); err != nil {
		t.Fatalf("rollback failed to restore 4 plugin files: %v", err)
	}

	write600(t, files[3], []byte("<!-- evertrace-managed-rule-v1 -->\nCustom user edit.\n"))
	if _, err := a.VerifyWiring(paths.DataRoot, paths.ConfigPath, paths.HostConfigDir); !errors.Is(err, adapter.ErrInstallInvalidType) {
		t.Fatalf("tampered VerifyWiring got %v", err)
	}
	for _, un := range []bool{false, true} {
		if err := applyAgyInstall(paths, un, nil); !errors.Is(err, adapter.ErrInstallInvalidType) {
			t.Fatalf("tampered apply(uninstall=%v) got %v", un, err)
		}
	}
	write600(t, files[3], []byte(managedRuleAgentsMD))
	if err := applyAgyInstall(paths, true, nil); err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	for _, f := range files {
		if _, err := os.Lstat(f); !os.IsNotExist(err) {
			t.Fatalf("expected %s removed after uninstall", f)
		}
	}
	if gotGlobal, _ := os.ReadFile(globalCfg); string(gotGlobal) != string(globalCfgBytes) {
		t.Fatalf("global config modified: %s", gotGlobal)
	}
	if _, err := os.Lstat(siblingManifest); err != nil {
		t.Fatalf("sibling plugin modified: %v", err)
	}

	lsRoot, lsPaths := makeInstallFixture(t, true)
	if err := applyAgyInstall(lsPaths, false, nil); err != nil {
		t.Fatalf("install LS: %v", err)
	}
	srvBin := filepath.Join(lsRoot, ".antigravity-server", "bin")
	newDir := filepath.Join(srvBin, "2.38.0")
	mkdir700(t, newDir)
	newLS := filepath.Join(newDir, "language_server")
	writeExec700(t, newLS, languageServerStub)

	_ = os.Chmod(lsPaths.HostExecutable, 0o777)
	if _, err := InstalledWiringTargets(lsPaths.DataRoot, lsPaths.ConfigPath, lsPaths.HostConfigDir); err == nil {
		t.Fatal("expected fail-closed when pinned language_server has 0777 perms")
	}
	_ = os.RemoveAll(filepath.Join(srvBin, "2.37.0"))
	if detail, err := InstalledWiringTargets(lsPaths.DataRoot, lsPaths.ConfigPath, lsPaths.HostConfigDir); err != nil || detail.HostExecutable != newLS {
		t.Fatalf("upgraded LS = (%+v, %v), want %s", detail, err, newLS)
	}
	_ = os.RemoveAll(newDir)
	if _, err := InstalledWiringTargets(lsPaths.DataRoot, lsPaths.ConfigPath, lsPaths.HostConfigDir); err == nil {
		t.Fatal("expected error when no valid language_server versions remain")
	}

	pRoot, pPaths := makeInstallFixture(t, false)
	pDir, err := ManagedPluginDir(pPaths.HostConfigDir)
	if err != nil {
		t.Fatal(err)
	}
	mkdir700(t, pDir)
	cmd, err := adapter.FormatHookCommand(pPaths.HookBinary, pPaths.DataRoot)
	if err != nil {
		t.Fatal(err)
	}
	stopOnly, _ := json.Marshal(map[string]any{ManagedHookKey: map[string]any{"Stop": []map[string]any{{"type": "command", "command": cmd, "timeout": hookTimeoutSecs}}}})
	write600(t, filepath.Join(pDir, "hooks.json"), stopOnly)
	if !HasServiceManagedWiring(pPaths.DataRoot, pPaths.ConfigPath, pPaths.HostConfigDir) ||
		HasServiceManagedWiring(filepath.Join(pRoot, "other-data"), pPaths.ConfigPath, pPaths.HostConfigDir) {
		t.Fatal("HasServiceManagedWiring mismatch on partial Stop-only hooks.json")
	}
	if _, err := InstalledWiringTargets(pPaths.DataRoot, pPaths.ConfigPath, pPaths.HostConfigDir); !errors.Is(err, adapter.ErrInstallInvalidType) {
		t.Fatalf("partial hooks.json got %v, want ErrInstallInvalidType", err)
	}
	for _, bad := range []string{filepath.Join(pRoot, ".gemini", "config", "mcp_config.json"), "/plugins/evertrace/mcp_config.json"} {
		if _, err := ManagedPluginDir(bad); !errors.Is(err, adapter.ErrInstallInvalidType) {
			t.Fatalf("ManagedPluginDir(%s) got %v, want ErrInstallInvalidType", bad, err)
		}
	}
}
