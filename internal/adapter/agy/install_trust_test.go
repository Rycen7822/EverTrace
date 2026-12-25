package agy

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"evertrace/internal/adapter"
	"evertrace/internal/hostwire"
	"evertrace/internal/model"
)

var (
	agyCLIStub = []byte("#!/bin/sh\n" +
		"if [ \"$1\" = \"--version\" ]; then echo '1.5.26'; exit 0; fi\n" +
		"if [ \"$1\" = \"--help\" ]; then echo 'Usage of agy:\n  --conversation' >&2; exit 0; fi\n" +
		"exit 1\n")

	languageServerStub = []byte("#!/bin/sh\n" +
		"if [ \"$1\" = \"--help\" ]; then\n" +
		"  echo 'Usage of language_server:\n  -app_data_dir=\"antigravity-ide\": GeminiDir' >&2\n" +
		"  exit 2\n" +
		"fi\n" +
		"exit 1\n")
)

func makeInstallFixture(t *testing.T, useLanguageServer bool) (string, adapter.ManagedInstallPaths) {
	t.Helper()
	root := t.TempDir()
	mkdir700(t, root)
	binDir := filepath.Join(root, "bin")
	gemini := filepath.Join(root, ".gemini")
	cfgDir := filepath.Join(gemini, "config")
	mkdir700(t, binDir)
	mkdir700(t, gemini)
	mkdir700(t, cfgDir)

	var hostExe string
	if useLanguageServer {
		srv := filepath.Join(root, ".antigravity-server")
		srvBin := filepath.Join(srv, "bin")
		verDir := filepath.Join(srvBin, "2.37.0")
		mkdir700(t, srv)
		mkdir700(t, srvBin)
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
		DataRoot:       filepath.Join(root, "data"),
		ConfigPath:     filepath.Join(root, "evertrace", "config.toml"),
		HostExecutable: hostExe,
		HostConfigDir:  ManagedMCPConfigPath(cfgDir),
		HookBinary:     filepath.Join(binDir, "evertrace-hook"),
		McpBinary:      filepath.Join(binDir, "evertrace-mcp"),
		DaemonBinary:   filepath.Join(binDir, "evertraced"),
	}
}

func TestProbeHostAndManagedLanguageServerResolution(t *testing.T) {
	root, paths := makeInstallFixture(t, false)
	cfgDir := filepath.Join(root, ".gemini", "config")
	binDir := filepath.Join(root, "bin")
	a := New()
	defer a.Close()

	// CLI probe succeeds.
	probe, err := a.ProbeHost(context.Background(), paths.HostExecutable, cfgDir)
	if err != nil || probe.Version != "1.5.26" || probe.Capabilities["agy_host_kind"] != string(HostKindCLI) {
		t.Fatalf("unexpected CLI probe: %+v err=%v", probe, err)
	}

	// Symlink named agy pointing to Pi basename must be rejected.
	piBin := filepath.Join(binDir, "pi_custom")
	writeExec700(t, piBin, agyCLIStub)
	agyToPi := filepath.Join(binDir, "agy-pi-link")
	if err := os.Symlink(piBin, agyToPi); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := a.ProbeHost(context.Background(), agyToPi, cfgDir); !errors.Is(err, adapter.ErrInstallInvalidType) {
		t.Fatalf("expected ErrInstallInvalidType for agy->pi symlink, got %v", err)
	}

	// Managed language_server resolution + SemVer sorting + skipping unsafe/symlinked versions.
	srv := filepath.Join(root, ".antigravity-server")
	srvBin := filepath.Join(srv, "bin")
	mkdir700(t, srv)
	mkdir700(t, srvBin)
	for _, ver := range []string{"2.9.0", "2.38.0-rc.1", "2.38.0", "not-semver"} {
		vd := filepath.Join(srvBin, ver)
		mkdir700(t, vd)
		writeExec700(t, filepath.Join(vd, "language_server"), languageServerStub)
	}
	unsafeVD := filepath.Join(srvBin, "9.0.0")
	mkdir700(t, unsafeVD)
	unsafeExe := filepath.Join(unsafeVD, "language_server")
	writeExec700(t, unsafeExe, languageServerStub)
	_ = os.Chmod(unsafeExe, 0o777)

	linkVD := filepath.Join(srvBin, "8.0.0")
	mkdir700(t, linkVD)
	_ = os.Symlink(filepath.Join(srvBin, "2.38.0", "language_server"), filepath.Join(linkVD, "language_server"))

	pinned := filepath.Join(srvBin, "2.9.0", "language_server")
	uid := currentUID()
	resolved := ResolveManagedLanguageServers(pinned, uid)
	want := []string{
		filepath.Join(srvBin, "2.38.0", "language_server"),
		filepath.Join(srvBin, "2.38.0-rc.1", "language_server"),
		filepath.Join(srvBin, "2.9.0", "language_server"),
	}
	if len(resolved) != len(want) {
		t.Fatalf("resolved=%v, want %v", resolved, want)
	}
	for i := range want {
		if resolved[i] != want[i] {
			t.Fatalf("resolved[%d]=%s, want %s", i, resolved[i], want[i])
		}
	}
	if !IsManagedLanguageServerMatch(pinned, resolved[0], uid) || IsManagedLanguageServerMatch(pinned, unsafeExe, uid) {
		t.Fatal("unexpected IsManagedLanguageServerMatch result")
	}

	// Language server probe succeeds.
	lsProbe, err := a.ProbeHost(context.Background(), resolved[0], cfgDir)
	if err != nil || lsProbe.Version != "2.38.0" || lsProbe.Capabilities["agy_host_kind"] != string(HostKindLanguageServer) {
		t.Fatalf("unexpected LS probe: %+v err=%v", lsProbe, err)
	}
}

func TestFourFilePluginInstallRollbackTamperAndSemverUpgrade(t *testing.T) {
	root, paths := makeInstallFixture(t, false)
	cfgDir := filepath.Join(root, ".gemini", "config")
	a := New()
	defer a.Close()

	// Seed global config.json and sibling plugin to prove they are never touched.
	globalCfg := filepath.Join(cfgDir, "config.json")
	globalCfgBytes := []byte("{\"plugins\":{\"other\":{\"enabled\":true}}}\n")
	write600(t, globalCfg, globalCfgBytes)
	siblingDir := filepath.Join(cfgDir, "plugins", "other")
	mkdir700(t, filepath.Join(cfgDir, "plugins"))
	mkdir700(t, siblingDir)
	siblingManifest := filepath.Join(siblingDir, "plugin.json")
	write600(t, siblingManifest, []byte("{\"name\":\"other\"}\n"))

	// 1. Install succeeds and creates 4 0600 files inside 0700 dirs.
	if _, err := ExecuteInstall(context.Background(), paths, nil); err != nil {
		t.Fatalf("ExecuteInstall: %v", err)
	}
	files, err := ManagedPluginFiles(paths.HostConfigDir)
	if err != nil || len(files) != 4 {
		t.Fatalf("ManagedPluginFiles: %v err=%v", files, err)
	}
	for _, f := range files {
		fi, err := os.Lstat(f)
		if err != nil {
			t.Fatalf("stat %s: %v", f, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode=%o, want 0600", f, fi.Mode().Perm())
		}
	}

	// Verify hooks.json references runtime/hook-runtime-v1.json (NOT .bin!) per cross_audit D2.
	hooksRaw, _ := os.ReadFile(files[2])
	if !strings.Contains(string(hooksRaw), hostwire.SnapshotRelPath) || strings.Contains(string(hooksRaw), "hook-runtime-v1.bin") {
		t.Fatalf("hooks.json must reference %s, got %s", hostwire.SnapshotRelPath, hooksRaw)
	}
	var hooksDoc map[string]any
	if err := json.Unmarshal(hooksRaw, &hooksDoc); err != nil {
		t.Fatalf("unmarshal hooks.json: %v", err)
	}
	if _, hasPost := hooksDoc[ManagedHookKey].(map[string]any)["PostToolUse"]; hasPost {
		t.Fatal("managed hooks.json must omit PostToolUse")
	}

	// Verify wiring & idempotent reinstall.
	wt, err := a.VerifyWiring(paths.DataRoot, paths.ConfigPath, paths.HostConfigDir)
	if err != nil || !wt.Verified || len(wt.Files) != 4 {
		t.Fatalf("VerifyWiring: %+v err=%v", wt, err)
	}
	if !HasServiceManagedWiring(paths.DataRoot, paths.ConfigPath, paths.HostConfigDir) || !a.HasRemovableManagedWiring(paths.DataRoot, paths.ConfigPath, paths.HostConfigDir) {
		t.Fatal("expected managed wiring detection true")
	}
	_, hash1, err := InstalledWiringHash(paths.DataRoot, paths.ConfigPath, paths.HostConfigDir)
	if err != nil || len(hash1) != 64 {
		t.Fatalf("InstalledWiringHash: %q err=%v", hash1, err)
	}
	if _, err := ExecuteInstall(context.Background(), paths, nil); err != nil {
		t.Fatalf("idempotent reinstall: %v", err)
	}
	_, hash2, err := InstalledWiringHash(paths.DataRoot, paths.ConfigPath, paths.HostConfigDir)
	if err != nil || hash1 != hash2 {
		t.Fatalf("reinstall changed wiring hash: %q vs %q", hash1, hash2)
	}

	// 2. Rollback on postPublish error restores cleanly!
	sentinelErr := errors.New("simulated post-publish failure")
	if _, err := ExecuteUninstall(paths, func() error { return sentinelErr }); !errors.Is(err, sentinelErr) {
		t.Fatalf("expected sentinelErr from failed uninstall, got %v", err)
	}
	// All 4 files must be rolled back intact!
	if _, err := a.VerifyWiring(paths.DataRoot, paths.ConfigPath, paths.HostConfigDir); err != nil {
		t.Fatalf("rollback failed to restore 4 plugin files: %v", err)
	}

	// 3. Hand-edited managed file fails closed on VerifyWiring, reinstall, and uninstall.
	tampered := []byte("<!-- evertrace-managed-rule-v1 -->\nCustom user edit.\n")
	write600(t, files[3], tampered)
	if _, err := a.VerifyWiring(paths.DataRoot, paths.ConfigPath, paths.HostConfigDir); !errors.Is(err, adapter.ErrInstallInvalidType) {
		t.Fatalf("expected ErrInstallInvalidType on tampered rule, got %v", err)
	}
	if _, err := ExecuteInstall(context.Background(), paths, nil); !errors.Is(err, adapter.ErrInstallInvalidType) {
		t.Fatalf("expected reinstall refusal on tampered rule, got %v", err)
	}
	if _, err := ExecuteUninstall(paths, nil); !errors.Is(err, adapter.ErrInstallInvalidType) {
		t.Fatalf("expected uninstall refusal on tampered rule, got %v", err)
	}
	// Restore original rule and uninstall cleanly.
	write600(t, files[3], []byte(managedRuleAgentsMD))
	if _, err := ExecuteUninstall(paths, nil); err != nil {
		t.Fatalf("ExecuteUninstall: %v", err)
	}
	for _, f := range files {
		if _, err := os.Lstat(f); !os.IsNotExist(err) {
			t.Fatalf("expected %s removed after uninstall", f)
		}
	}
	// Global config.json and sibling plugin untouched!
	gotGlobal, _ := os.ReadFile(globalCfg)
	if string(gotGlobal) != string(globalCfgBytes) {
		t.Fatalf("global config modified: %s", gotGlobal)
	}
	if _, err := os.Lstat(siblingManifest); err != nil {
		t.Fatalf("sibling plugin modified: %v", err)
	}

	// 4. Managed language_server upgrade resolution + tampered pinned fail-closed.
	lsRoot, lsPaths := makeInstallFixture(t, true)
	if _, err := ExecuteInstall(context.Background(), lsPaths, nil); err != nil {
		t.Fatalf("ExecuteInstall LS: %v", err)
	}
	srvBin := filepath.Join(lsRoot, ".antigravity-server", "bin")
	newDir := filepath.Join(srvBin, "2.38.0")
	mkdir700(t, newDir)
	newLS := filepath.Join(newDir, "language_server")
	writeExec700(t, newLS, languageServerStub)

	// Tampered pinned 2.37.0 (0777) MUST fail closed instead of falling back to 2.38.0!
	_ = os.Chmod(lsPaths.HostExecutable, 0o777)
	if _, err := InstalledWiringTargets(lsPaths.DataRoot, lsPaths.ConfigPath, lsPaths.HostConfigDir); err == nil {
		t.Fatal("expected fail-closed when pinned language_server still exists with 0777 perms")
	}

	// Deleting old 2.37.0 triggers automatic upgrade resolution to newest safe SemVer 2.38.0!
	_ = os.RemoveAll(filepath.Join(srvBin, "2.37.0"))
	detail, err := InstalledWiringTargets(lsPaths.DataRoot, lsPaths.ConfigPath, lsPaths.HostConfigDir)
	if err != nil || detail.HostExecutable != newLS {
		t.Fatalf("expected upgraded language_server %s, got %+v err=%v", newLS, detail, err)
	}

	// Deleting all managed language_server versions fails closed.
	_ = os.RemoveAll(newDir)
	if _, err := InstalledWiringTargets(lsPaths.DataRoot, lsPaths.ConfigPath, lsPaths.HostConfigDir); err == nil {
		t.Fatal("expected error when no valid language_server versions remain")
	}

	// 5. Partial hooks.json detected for HasServiceManagedWiring while strict verification rejects it;
	// global mcp_config.json and root /plugins/evertrace/mcp_config.json rejected fail-closed.
	pRoot, pPaths := makeInstallFixture(t, false)
	pDir, err := ManagedPluginDir(pPaths.HostConfigDir)
	if err != nil {
		t.Fatalf("ManagedPluginDir: %v", err)
	}
	mkdir700(t, pDir)
	cmd, err := FormatHookCommand(pPaths.HookBinary, pPaths.DataRoot)
	if err != nil {
		t.Fatalf("FormatHookCommand: %v", err)
	}
	stopOnly, _ := json.Marshal(map[string]any{
		ManagedHookKey: map[string]any{
			"Stop": []map[string]any{{"type": "command", "command": cmd, "timeout": hookTimeoutSecs}},
		},
	})
	write600(t, filepath.Join(pDir, "hooks.json"), stopOnly)
	if !HasServiceManagedWiring(pPaths.DataRoot, pPaths.ConfigPath, pPaths.HostConfigDir) {
		t.Fatal("expected partial Stop-only hooks.json detected by HasServiceManagedWiring")
	}
	if HasServiceManagedWiring(filepath.Join(pRoot, "other-data"), pPaths.ConfigPath, pPaths.HostConfigDir) {
		t.Fatal("expected wrong dataRoot NOT to match HasServiceManagedWiring")
	}
	if _, err := InstalledWiringTargets(pPaths.DataRoot, pPaths.ConfigPath, pPaths.HostConfigDir); !errors.Is(err, adapter.ErrInstallInvalidType) {
		t.Fatalf("expected strict wiring check to reject partial hooks.json, got %v", err)
	}
	if _, err := ManagedPluginDir(filepath.Join(pRoot, ".gemini", "config", "mcp_config.json")); !errors.Is(err, adapter.ErrInstallInvalidType) {
		t.Fatal("expected global mcp_config.json rejected")
	}
	if _, err := ManagedConfigDir("/plugins/evertrace/mcp_config.json"); !errors.Is(err, adapter.ErrInstallInvalidType) {
		t.Fatal("expected root /plugins/evertrace/mcp_config.json rejected")
	}
}

func TestReadTrustReturnsValidatedTrustEvidenceAndStamps(t *testing.T) {
	base := t.TempDir()
	mkdir700(t, base)
	gemini := filepath.Join(base, ".gemini")
	cli := filepath.Join(gemini, "antigravity-cli")
	cfg := filepath.Join(gemini, "config")
	projects := filepath.Join(cfg, "projects")
	for _, d := range []string{gemini, cli, cfg, projects} {
		mkdir700(t, d)
	}

	settings := filepath.Join(cli, "settings.json")
	write600(t, settings, []byte(`{"trustedWorkspaces":["/work/root/","C:\\win\\ignored","file:///work/uri%20repo"]}`))
	write600(t, filepath.Join(projects, "p1.json"), []byte(`{
		"id":"p1",
		"projectResources":{
			"resources":[
				{"gitFolder":{"folderUri":"file:///work/root/evertrace"}},
				{"folderUri":"file:///work/other"},
				{"folderUri":"file:///work/../escape"}
			]
		}
	}`))

	a := New()
	defer a.Close()

	ev, err := a.ReadTrust(context.Background(), adapter.TrustRoots{
		HostConfigDir: cfg,
		WorkspacePath: "/work/root/evertrace/internal/adapter",
	})
	if err != nil {
		t.Fatalf("ReadTrust trusted: %v", err)
	}
	if err := ev.Validate(); err != nil {
		t.Fatalf("TrustEvidence.Validate: %v", err)
	}
	if ev.State != model.TrustTrusted ||
		ev.CanonicalRepositoryPath != "/work/root/evertrace" ||
		ev.HostKind != "agy" ||
		len(ev.ContentDigest) != 64 ||
		len(ev.EvidenceRefs) != 2 {
		t.Fatalf("unexpected TrustEvidence: %+v", ev)
	}

	evUnknown, err := a.ReadTrust(context.Background(), adapter.TrustRoots{
		HostConfigDir: cfg,
		WorkspacePath: "/untrusted/repo",
	})
	if err != nil || evUnknown.State != model.TrustUnknown {
		t.Fatalf("expected TrustUnknown, got %+v err=%v", evUnknown, err)
	}

	// Explicit override with empty HostConfigDir must NEVER fall back to HomeDir ~/.gemini!
	evOverride, err := a.ReadTrust(context.Background(), adapter.TrustRoots{
		HomeDir:          base,
		HostConfigDir:    "",
		WorkspacePath:    "/work/root/evertrace",
		ExplicitOverride: true,
	})
	if err != nil || evOverride.State != model.TrustUnknown {
		t.Fatalf("expected ExplicitOverride isolation to return TrustUnknown, got %+v err=%v", evOverride, err)
	}

	// Stamp detects edits and rejects symlinks.
	stamp1, _, err := ProbeTrustStamp(context.Background(), cli, cfg)
	if err != nil {
		t.Fatalf("ProbeTrustStamp 1: %v", err)
	}
	write600(t, settings, []byte(`{"trustedWorkspaces":["/work/changed"]}`))
	stamp2, _, err := ProbeTrustStamp(context.Background(), cli, cfg)
	if err != nil || stamp1.Equal(stamp2) {
		t.Fatalf("expected stamp change on edit, err=%v", err)
	}

	outside := filepath.Join(base, "outside.json")
	write600(t, outside, []byte(`{"trustedWorkspaces":["/work"]}`))
	_ = os.Remove(settings)
	_ = os.Symlink(outside, settings)
	if _, err := a.ReadTrust(context.Background(), adapter.TrustRoots{HostConfigDir: cfg, WorkspacePath: "/work"}); !errors.Is(err, ErrTrustUnsafePath) {
		t.Fatalf("expected ErrTrustUnsafePath on symlink settings.json, got %v", err)
	}

	// Malformed settings JSON and unsafe lookup paths fail closed.
	_ = os.Remove(settings)
	write600(t, settings, []byte(`{"trustedWorkspaces":"not-array"}`))
	if _, err := a.ReadTrust(context.Background(), adapter.TrustRoots{HostConfigDir: cfg, WorkspacePath: "/work"}); !errors.Is(err, ErrTrustInvalidFormat) {
		t.Fatalf("expected ErrTrustInvalidFormat on malformed settings.json, got %v", err)
	}
	write600(t, settings, []byte(`{"trustedWorkspaces":["/work"]}`))
	for _, badPath := range []string{"relative", "/work/../escape"} {
		if _, err := a.ReadTrust(context.Background(), adapter.TrustRoots{HostConfigDir: cfg, WorkspacePath: badPath}); !errors.Is(err, ErrTrustUnsafePath) {
			t.Fatalf("expected ErrTrustUnsafePath for %q, got %v", badPath, err)
		}
	}
}
