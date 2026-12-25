package codex

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"evertrace/internal/adapter"
)

func TestEmbeddedTemplatesMatchPackagingByteForByte(t *testing.T) {
	t.Parallel()

	hooksDisk, err := os.ReadFile(filepath.Join("..", "..", "..", "packaging", "codex", "hooks.v1.template.json"))
	if err != nil {
		t.Fatalf("read packaging hooks template: %v", err)
	}
	if !bytes.Equal(hooksV1TemplateJSON, hooksDisk) {
		t.Fatalf("embedded hooks.v1.template.json drifted from packaging/codex/hooks.v1.template.json")
	}

	mcpDisk, err := os.ReadFile(filepath.Join("..", "..", "..", "packaging", "codex", "mcp.v1.template.toml"))
	if err != nil {
		t.Fatalf("read packaging mcp template: %v", err)
	}
	if !bytes.Equal(mcpV1TemplateTOML, mcpDisk) {
		t.Fatalf("embedded mcp.v1.template.toml drifted from packaging/codex/mcp.v1.template.toml")
	}
}

func TestCodexSurgicalTOMLInstallPreserveHostStateUpgradeUninstallAndRollback(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(root, "bin")
	hostDir := filepath.Join(root, "codex")
	dataRoot := filepath.Join(root, "data")
	cfgPath := filepath.Join(root, "evertrace", "config.toml")
	for _, d := range []string{binDir, hostDir, dataRoot, filepath.Dir(cfgPath)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	writeExec := func(name, content string) string {
		p := filepath.Join(binDir, name)
		if err := os.WriteFile(p, []byte(content), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	codexExe := writeExec("codex", "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'codex-cli 0.154.0'; else echo 'codex_hooks true'; fi\n")
	mcpBin := writeExec("evertrace-mcp", "#!/bin/sh\nexit 0\n")
	hookBin := writeExec("evertrace-hook", "#!/bin/sh\nexit 0\n")
	daemonBin := writeExec("evertraced", "#!/bin/sh\nexit 0\n")

	hostConfig := filepath.Join(hostDir, "config.toml")
	original := "# user comment\nmodel = 'user-choice'\n[mcp_servers.other]\ncommand = 'other'\n[hooks]\n[[hooks.SessionStart]]\nmatcher = '*'\nhooks = [{type = 'command', command = 'user-hook'}]\n"
	if err := os.WriteFile(hostConfig, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}

	paths := adapter.ManagedInstallPaths{
		DataRoot:       dataRoot,
		ConfigPath:     cfgPath,
		HostExecutable: codexExe,
		HostConfigDir:  hostDir,
		HookBinary:     hookBin,
		McpBinary:      mcpBin,
		DaemonBinary:   daemonBin,
	}

	a := New()
	defer a.Close()

	// 1. Fresh install preserves original comments, other MCP servers, and user hooks.
	plan, err := a.PlanInstall(paths, false)
	if err != nil {
		t.Fatalf("PlanInstall failed: %v", err)
	}
	if _, err := ApplyInstallPlan(plan, nil); err != nil {
		t.Fatalf("ApplyInstallPlan failed: %v", err)
	}
	installedBytes, err := os.ReadFile(hostConfig)
	if err != nil {
		t.Fatal(err)
	}
	installedText := string(installedBytes)
	if !strings.HasPrefix(installedText, original) {
		t.Fatalf("install did not preserve original prefix verbatim:\n%s", installedText)
	}
	if strings.Count(installedText, "[[hooks.SessionStart]]") != 2 {
		t.Fatalf("expected user + managed SessionStart hooks, got:\n%s", installedText)
	}
	if !strings.Contains(installedText, "--runtime-snapshot") || !strings.Contains(installedText, "^mcp__evertrace__evertrace$") {
		t.Fatalf("missing expected managed hook wiring:\n%s", installedText)
	}

	// 2. VerifyWiring and canonical wiring hash.
	targets, err := a.VerifyWiring(dataRoot, cfgPath, hostConfig)
	if err != nil || !targets.Verified {
		t.Fatalf("VerifyWiring failed: targets=%+v err=%v", targets, err)
	}
	info, err := InstalledWiringTargets(dataRoot, cfgPath, hostConfig)
	if err != nil {
		t.Fatalf("InstalledWiringTargets failed: %v", err)
	}
	if info.CLI != mcpBin || info.Hook != hookBin || info.HostExecutable != codexExe || len(info.WiringHash) != 64 {
		t.Fatalf("unexpected wiring info: %+v", info)
	}
	hash := info.WiringHash

	// 3. Adding unrelated comment does not change wiring hash.
	if err := os.WriteFile(hostConfig, append(append([]byte(nil), installedBytes...), []byte("\n# unrelated user comment\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	info2, err := InstalledWiringTargets(dataRoot, cfgPath, hostConfig)
	if err != nil || info2.WiringHash != hash {
		t.Fatalf("comment should not change wiring hash: got %q want %q err=%v", info2.WiringHash, hash, err)
	}

	// 4. Codex writes [hooks.state.*], [projects.*], and [mcp_servers.evertrace.tools.evertrace] approval_mode
	// INSIDE the managed markers (T-25 pitfall).
	hostState := "\n[hooks.state.\"private:pre_tool_use:0:0\"]\ntrusted_hash = 'sha256:review-state' # keep exact\n[projects.\"/private/work\"]\ntrust_level = 'trusted'\n[mcp_servers.evertrace.tools.evertrace]\napproval_mode = 'approve'\n"
	withState := strings.Replace(installedText, "# END EverTrace managed wiring v1", hostState+"# END EverTrace managed wiring v1", 1)
	if err := os.WriteFile(hostConfig, []byte(withState), 0o600); err != nil {
		t.Fatal(err)
	}
	info3, err := InstalledWiringTargets(dataRoot, cfgPath, hostConfig)
	if err != nil || info3.WiringHash != hash {
		t.Fatalf("host state inside markers must preserve wiring hash: got %q want %q err=%v", info3.WiringHash, hash, err)
	}

	// Idempotent reinstall creates zero backups and keeps withState byte-for-byte.
	rePlan, err := a.PlanInstall(paths, false)
	if err != nil {
		t.Fatalf("idempotent PlanInstall failed: %v", err)
	}
	reRes, err := ApplyInstallPlan(rePlan, nil)
	if err != nil {
		t.Fatalf("idempotent ApplyInstallPlan failed: %v", err)
	}
	if len(reRes.Backups) != 0 {
		t.Fatalf("expected zero backups on idempotent reinstall, got %v", reRes.Backups)
	}
	afterReinstall, _ := os.ReadFile(hostConfig)
	if string(afterReinstall) != withState {
		t.Fatalf("idempotent reinstall altered config:\ngot:\n%s\nwant:\n%s", string(afterReinstall), withState)
	}

	// 5. Surgical upgrade (change host_executable) updates ONLY changed value spans and keeps hostState verbatim.
	codexExe2 := writeExec("codex-v2", "#!/bin/sh\necho 'codex-cli 0.155.0'\n")
	upgradePaths := paths
	upgradePaths.HostExecutable = codexExe2
	upPlan, err := a.PlanInstall(upgradePaths, false)
	if err != nil {
		t.Fatalf("upgrade PlanInstall failed: %v", err)
	}
	if _, err := ApplyInstallPlan(upPlan, nil); err != nil {
		t.Fatalf("upgrade ApplyInstallPlan failed: %v", err)
	}
	upgradedBytes, _ := os.ReadFile(hostConfig)
	upgradedText := string(upgradedBytes)
	if !strings.Contains(upgradedText, hostState) || !strings.Contains(upgradedText, codexExe2) {
		t.Fatalf("surgical upgrade lost hostState or did not update host executable:\n%s", upgradedText)
	}

	// 6. Uninstall strips ONLY owned wiring and preserves hostState + original user config verbatim.
	unPlan, err := a.PlanInstall(upgradePaths, true)
	if err != nil {
		t.Fatalf("uninstall PlanInstall failed: %v", err)
	}
	if _, err := ApplyInstallPlan(unPlan, nil); err != nil {
		t.Fatalf("uninstall ApplyInstallPlan failed: %v", err)
	}
	uninstalledBytes, _ := os.ReadFile(hostConfig)
	uninstalledText := string(uninstalledBytes)
	if !strings.Contains(uninstalledText, hostState) {
		t.Fatalf("uninstall lost hostState:\n%s", uninstalledText)
	}
	if strings.Contains(uninstalledText, "--runtime-snapshot") || strings.Contains(uninstalledText, OwnedWiringBegin) {
		t.Fatalf("uninstall left managed wiring behind:\n%s", uninstalledText)
	}

	// 7. Reinstall after uninstall succeeds with approval_mode already present outside markers.
	re2Plan, err := a.PlanInstall(paths, false)
	if err != nil {
		t.Fatalf("reinstall-after-uninstall PlanInstall failed: %v", err)
	}
	if _, err := ApplyInstallPlan(re2Plan, nil); err != nil {
		t.Fatalf("reinstall-after-uninstall ApplyInstallPlan failed: %v", err)
	}
	re2Bytes, _ := os.ReadFile(hostConfig)
	if !strings.Contains(string(re2Bytes), hostState) {
		t.Fatalf("reinstall after uninstall lost hostState:\n%s", string(re2Bytes))
	}
	info4, err := InstalledWiringTargets(dataRoot, cfgPath, hostConfig)
	if err != nil || info4.WiringHash != hash {
		t.Fatalf("reinstall wiring hash mismatch: got %q want %q err=%v", info4.WiringHash, hash, err)
	}

	// 8. Reject unknown owner, tampered args, duplicate markers, and pre-existing user [mcp_servers.evertrace].
	badOwner := strings.ReplaceAll(installedText, mcpBin, "/tmp/unknown-mcp")
	if err := os.WriteFile(hostConfig, []byte(badOwner), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.PlanInstall(paths, false); err == nil {
		t.Fatal("expected unknown mcp command owner to be rejected")
	}

	tamperedArgs := strings.ReplaceAll(installedText, cfgPath, "/tmp/tampered.toml")
	if err := os.WriteFile(hostConfig, []byte(tamperedArgs), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.PlanInstall(paths, false); err == nil {
		t.Fatal("expected tampered args to be rejected")
	}

	dupMarkers := withState + OwnedWiringBegin
	if err := os.WriteFile(hostConfig, []byte(dupMarkers), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.PlanInstall(paths, false); err == nil {
		t.Fatal("expected duplicate markers to be rejected")
	}

	userOwned := "[mcp_servers.evertrace]\ncommand = 'user-owned'\n"
	if err := os.WriteFile(hostConfig, []byte(userOwned), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.PlanInstall(paths, false); err == nil {
		t.Fatal("expected pre-existing user-owned [mcp_servers.evertrace] to be rejected")
	}

	// 9. Transactional rollback on postPublish failure restores original config cleanly
	// and never clobbers a concurrent user edit!
	if err := os.WriteFile(hostConfig, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	rbPlan, err := a.PlanInstall(paths, false)
	if err != nil {
		t.Fatal(err)
	}
	_, err = ApplyInstallPlan(rbPlan, func() error {
		return errors.New("simulated systemctl failure")
	})
	if err == nil {
		t.Fatal("expected ApplyInstallPlan to fail on postPublish error")
	}
	afterRB, _ := os.ReadFile(hostConfig)
	if string(afterRB) != original {
		t.Fatalf("rollback did not restore original file:\ngot:\n%s\nwant:\n%s", string(afterRB), original)
	}

	// Concurrent user edit during postPublish MUST NOT be clobbered by rollback.
	concurrentEdit := "# user edited concurrently\nmodel = 'gpt-5'\n"
	rbPlan2, err := a.PlanInstall(paths, false)
	if err != nil {
		t.Fatal(err)
	}
	_, err = ApplyInstallPlan(rbPlan2, func() error {
		if werr := os.WriteFile(hostConfig, []byte(concurrentEdit), 0o600); werr != nil {
			t.Fatal(werr)
		}
		return errors.New("simulated post-publish failure")
	})
	var txErr *adapter.TxError
	if !errors.As(err, &txErr) || len(txErr.Preserved) == 0 {
		t.Fatalf("expected TxError with preserved path on concurrent edit, got %v", err)
	}
	afterConcurrent, _ := os.ReadFile(hostConfig)
	if string(afterConcurrent) != concurrentEdit {
		t.Fatalf("rollback clobbered concurrent user edit! got:\n%s", string(afterConcurrent))
	}

	// 10. HasRemovableManagedWiring works even when binaries were deleted.
	if err := os.WriteFile(hostConfig, installedBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(mcpBin); err != nil {
		t.Fatal(err)
	}
	if _, err := a.VerifyWiring(dataRoot, cfgPath, hostConfig); err == nil {
		t.Fatal("VerifyWiring must fail when binary is missing")
	}
	if !a.HasRemovableManagedWiring(dataRoot, cfgPath, hostConfig) {
		t.Fatal("HasRemovableManagedWiring must return true even when binary is deleted")
	}
	staleUnPlan, err := a.PlanInstall(paths, true)
	if err != nil {
		t.Fatalf("stale uninstall PlanInstall failed: %v", err)
	}
	if _, err := ApplyInstallPlan(staleUnPlan, nil); err != nil {
		t.Fatalf("stale uninstall ApplyInstallPlan failed: %v", err)
	}
	afterStale, _ := os.ReadFile(hostConfig)
	if !strings.HasPrefix(string(afterStale), original) || strings.TrimSpace(string(afterStale)[len(original):]) != "" {
		t.Fatalf("stale uninstall left unexpected residue:\n%q", string(afterStale))
	}
}

func TestManagedHooksJSONMergeAndUninstall(t *testing.T) {
	t.Parallel()

	hookBin := "/opt/evertrace/bin/evertrace-hook"
	dataRoot := "/var/lib/evertrace"

	existing := []byte(`{
		"custom_key": true,
		"hooks": {
			"SessionStart": [
				{"matcher": "*", "hooks": [{"type": "command", "command": "/usr/local/bin/user-hook", "timeout": 5}]}
			]
		}
	}`)

	merged, err := MergeManagedHooksJSON(existing, hookBin, dataRoot, false)
	if err != nil {
		t.Fatalf("MergeManagedHooksJSON install failed: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(merged, &doc); err != nil {
		t.Fatalf("merged hooks.json invalid JSON: %v", err)
	}
	if doc["custom_key"] != true {
		t.Fatal("lost custom_key in hooks.json")
	}
	hooks := doc["hooks"].(map[string]any)
	ss := hooks["SessionStart"].([]any)
	if len(ss) != 2 {
		t.Fatalf("expected user + managed SessionStart entries, got %d", len(ss))
	}
	for _, ev := range managedHookEvents {
		if _, ok := hooks[ev]; !ok {
			t.Fatalf("missing managed event %q in hooks.json", ev)
		}
	}

	// Idempotent re-merge keeps count == 2 for SessionStart.
	merged2, err := MergeManagedHooksJSON(merged, hookBin, dataRoot, false)
	if err != nil {
		t.Fatalf("idempotent MergeManagedHooksJSON failed: %v", err)
	}
	if !bytes.Equal(merged, merged2) {
		t.Fatalf("MergeManagedHooksJSON not idempotent:\n%s\nvs\n%s", merged, merged2)
	}

	// Uninstall removes only EverTrace entries and preserves user hook + custom_key.
	unmerged, err := MergeManagedHooksJSON(merged, hookBin, dataRoot, true)
	if err != nil {
		t.Fatalf("uninstall MergeManagedHooksJSON failed: %v", err)
	}
	var docAfter map[string]any
	if err := json.Unmarshal(unmerged, &docAfter); err != nil {
		t.Fatal(err)
	}
	if docAfter["custom_key"] != true {
		t.Fatal("uninstall lost custom_key")
	}
	hooksAfter := docAfter["hooks"].(map[string]any)
	if len(hooksAfter) != 1 || len(hooksAfter["SessionStart"].([]any)) != 1 {
		t.Fatalf("expected only user SessionStart hook after uninstall, got %+v", hooksAfter)
	}
	if strings.Contains(string(unmerged), "evertrace-hook") {
		t.Fatalf("evertrace-hook remained in hooks.json after uninstall:\n%s", unmerged)
	}

	// Uninstall on pure-managed hooks.json returns nil (file eligible for deletion).
	pure, err := MergeManagedHooksJSON(nil, hookBin, dataRoot, false)
	if err != nil {
		t.Fatal(err)
	}
	empty, err := MergeManagedHooksJSON(pure, hookBin, dataRoot, true)
	if err != nil || empty != nil {
		t.Fatalf("expected nil on uninstall of pure managed hooks.json, got (%q, %v)", empty, err)
	}

	// End-to-end PlanInstall + ApplyInstallPlan rolls back BOTH config.toml and hooks.json together on error.
	tmp := t.TempDir()
	if err := os.Chmod(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	hostDir := filepath.Join(tmp, "codex")
	if err := os.MkdirAll(hostDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgFile := filepath.Join(hostDir, "config.toml")
	hooksFile := filepath.Join(hostDir, "hooks.json")
	origTOML := "model = \"gpt-5\"\n"
	origHooks := `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"/usr/bin/user-stop","timeout":2}]}]}}`
	if err := os.WriteFile(cfgFile, []byte(origTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hooksFile, []byte(origHooks), 0o600); err != nil {
		t.Fatal(err)
	}
	a := New()
	defer a.Close()
	plan, err := a.PlanInstall(adapter.ManagedInstallPaths{
		DataRoot:      dataRoot,
		ConfigPath:    "/etc/evertrace/config.toml",
		HostConfigDir: hostDir,
		HookBinary:    hookBin,
		McpBinary:     "/opt/evertrace/bin/evertrace-mcp",
	}, false)
	if err != nil || len(plan.Files) != 2 {
		t.Fatalf("expected 2 planned files (config.toml + hooks.json), got %+v err=%v", plan, err)
	}
	if _, err := ApplyInstallPlan(plan, func() error { return errors.New("boom") }); err == nil {
		t.Fatal("expected rollback error")
	}
	gotTOML, _ := os.ReadFile(cfgFile)
	gotHooks, _ := os.ReadFile(hooksFile)
	if string(gotTOML) != origTOML || string(gotHooks) != origHooks {
		t.Fatalf("multi-file rollback failed:\ntoml=%q\nhooks=%q", string(gotTOML), string(gotHooks))
	}
}
