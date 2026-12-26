package codex

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"evertrace/hosts/adapter"
)

func TestRenderedWiringMatchesPackagingTemplates(t *testing.T) {
	t.Parallel()

	hooksDisk, err := os.ReadFile(filepath.Join("..", "..", "..", "packaging", "codex", "hooks.v1.template.json"))
	if err != nil {
		t.Fatalf("read packaging hooks template: %v", err)
	}
	var hooksDoc struct {
		Hooks map[string][]struct {
			Matcher string `json:"matcher"`
			Hooks   []struct {
				Type    string `json:"type"`
				Timeout int64  `json:"timeout"`
			} `json:"hooks"`
		} `json:"hooks"`
	}
	if err := json.Unmarshal(hooksDisk, &hooksDoc); err != nil {
		t.Fatalf("parse packaging hooks template: %v", err)
	}
	if len(hooksDoc.Hooks) != len(managedHookSpecs) {
		t.Fatalf("hook spec count mismatch: got %d want %d", len(managedHookSpecs), len(hooksDoc.Hooks))
	}
	for _, spec := range managedHookSpecs {
		entries := hooksDoc.Hooks[spec.Event]
		if len(entries) != 1 || len(entries[0].Hooks) != 1 ||
			entries[0].Matcher != spec.Matcher || entries[0].Hooks[0].Timeout != spec.Timeout || entries[0].Hooks[0].Type != "command" {
			t.Fatalf("managedHookSpecs drifted from packaging template for %s", spec.Event)
		}
	}
}

func applyPlanForTest(plan *adapter.InstallPlan, postPublish func() error) (backups []string, rbErrs []error, err error) {
	var files []*adapter.InstallFile
	defer func() {
		for _, f := range files {
			_ = f.Close()
		}
	}()
	rollback := func() []error {
		var errs []error
		for i := len(files) - 1; i >= 0; i-- {
			if rerr := files[i].Rollback(); rerr != nil {
				errs = append(errs, rerr)
			}
		}
		return errs
	}
	for _, pf := range plan.Files {
		if !pf.Delete {
			if err := adapter.EnsureInstallParent(filepath.Dir(pf.Path)); err != nil {
				return nil, nil, err
			}
		}
		f, err := adapter.OpenInstallFile(pf.Path)
		if err != nil {
			return nil, nil, err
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
			return nil, rollback(), err
		}
	}
	if postPublish != nil {
		if err := postPublish(); err != nil {
			return nil, rollback(), err
		}
	}
	for _, f := range files {
		if bp := f.BackupPath(); bp != "" {
			backups = append(backups, bp)
		}
	}
	return backups, nil, nil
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

	plan, err := a.PlanInstall(paths, false)
	if err != nil {
		t.Fatalf("PlanInstall failed: %v", err)
	}
	if _, _, err := applyPlanForTest(plan, nil); err != nil {
		t.Fatalf("applyPlanForTest failed: %v", err)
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

	if err := os.WriteFile(hostConfig, append(append([]byte(nil), installedBytes...), []byte("\n# unrelated user comment\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	info2, err := InstalledWiringTargets(dataRoot, cfgPath, hostConfig)
	if err != nil || info2.WiringHash != hash {
		t.Fatalf("comment should not change wiring hash: got %q want %q err=%v", info2.WiringHash, hash, err)
	}

	hostState := "\n[hooks.state.\"private:pre_tool_use:0:0\"]\ntrusted_hash = 'sha256:review-state' # keep exact\n[projects.\"/private/work\"]\ntrust_level = 'trusted'\n[mcp_servers.evertrace.tools.evertrace]\napproval_mode = 'approve'\n"
	withState := strings.Replace(installedText, "# END EverTrace managed wiring v1", hostState+"# END EverTrace managed wiring v1", 1)
	if err := os.WriteFile(hostConfig, []byte(withState), 0o600); err != nil {
		t.Fatal(err)
	}
	info3, err := InstalledWiringTargets(dataRoot, cfgPath, hostConfig)
	if err != nil || info3.WiringHash != hash {
		t.Fatalf("host state inside markers must preserve wiring hash: got %q want %q err=%v", info3.WiringHash, hash, err)
	}

	rePlan, err := a.PlanInstall(paths, false)
	if err != nil {
		t.Fatalf("idempotent PlanInstall failed: %v", err)
	}
	reBackups, _, err := applyPlanForTest(rePlan, nil)
	if err != nil {
		t.Fatalf("idempotent applyPlanForTest failed: %v", err)
	}
	if len(reBackups) != 0 {
		t.Fatalf("expected zero backups on idempotent reinstall, got %v", reBackups)
	}
	afterReinstall, _ := os.ReadFile(hostConfig)
	if string(afterReinstall) != withState {
		t.Fatalf("idempotent reinstall altered config:\ngot:\n%s\nwant:\n%s", string(afterReinstall), withState)
	}

	codexExe2 := writeExec("codex-v2", "#!/bin/sh\necho 'codex-cli 0.155.0'\n")
	upgradePaths := paths
	upgradePaths.HostExecutable = codexExe2
	upPlan, err := a.PlanInstall(upgradePaths, false)
	if err != nil {
		t.Fatalf("upgrade PlanInstall failed: %v", err)
	}
	if _, _, err := applyPlanForTest(upPlan, nil); err != nil {
		t.Fatalf("upgrade applyPlanForTest failed: %v", err)
	}
	upgradedBytes, _ := os.ReadFile(hostConfig)
	upgradedText := string(upgradedBytes)
	if !strings.Contains(upgradedText, hostState) || !strings.Contains(upgradedText, codexExe2) {
		t.Fatalf("surgical upgrade lost hostState or did not update host executable:\n%s", upgradedText)
	}

	unPlan, err := a.PlanInstall(upgradePaths, true)
	if err != nil {
		t.Fatalf("uninstall PlanInstall failed: %v", err)
	}
	if _, _, err := applyPlanForTest(unPlan, nil); err != nil {
		t.Fatalf("uninstall applyPlanForTest failed: %v", err)
	}
	uninstalledBytes, _ := os.ReadFile(hostConfig)
	uninstalledText := string(uninstalledBytes)
	if !strings.Contains(uninstalledText, hostState) {
		t.Fatalf("uninstall lost hostState:\n%s", uninstalledText)
	}
	if strings.Contains(uninstalledText, "--runtime-snapshot") || strings.Contains(uninstalledText, OwnedWiringBegin) {
		t.Fatalf("uninstall left managed wiring behind:\n%s", uninstalledText)
	}

	re2Plan, err := a.PlanInstall(paths, false)
	if err != nil {
		t.Fatalf("reinstall-after-uninstall PlanInstall failed: %v", err)
	}
	if _, _, err := applyPlanForTest(re2Plan, nil); err != nil {
		t.Fatalf("reinstall-after-uninstall applyPlanForTest failed: %v", err)
	}
	re2Bytes, _ := os.ReadFile(hostConfig)
	if !strings.Contains(string(re2Bytes), hostState) {
		t.Fatalf("reinstall after uninstall lost hostState:\n%s", string(re2Bytes))
	}
	info4, err := InstalledWiringTargets(dataRoot, cfgPath, hostConfig)
	if err != nil || info4.WiringHash != hash {
		t.Fatalf("reinstall wiring hash mismatch: got %q want %q err=%v", info4.WiringHash, hash, err)
	}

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

	if err := os.WriteFile(hostConfig, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	rbPlan, err := a.PlanInstall(paths, false)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = applyPlanForTest(rbPlan, func() error {
		return errors.New("simulated systemctl failure")
	})
	if err == nil {
		t.Fatal("expected applyPlanForTest to fail on postPublish error")
	}
	afterRB, _ := os.ReadFile(hostConfig)
	if string(afterRB) != original {
		t.Fatalf("rollback did not restore original file:\ngot:\n%s\nwant:\n%s", string(afterRB), original)
	}

	concurrentEdit := "# user edited concurrently\nmodel = 'gpt-5'\n"
	rbPlan2, err := a.PlanInstall(paths, false)
	if err != nil {
		t.Fatal(err)
	}
	_, rbErrs, err := applyPlanForTest(rbPlan2, func() error {
		if werr := os.WriteFile(hostConfig, []byte(concurrentEdit), 0o600); werr != nil {
			t.Fatal(werr)
		}
		return errors.New("simulated post-publish failure")
	})
	if err == nil || len(rbErrs) == 0 {
		t.Fatalf("expected rollback conflict error on concurrent edit, got err=%v rbErrs=%v", err, rbErrs)
	}
	afterConcurrent, _ := os.ReadFile(hostConfig)
	if string(afterConcurrent) != concurrentEdit {
		t.Fatalf("rollback clobbered concurrent user edit! got:\n%s", string(afterConcurrent))
	}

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
	if _, _, err := applyPlanForTest(staleUnPlan, nil); err != nil {
		t.Fatalf("stale uninstall applyPlanForTest failed: %v", err)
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

	merged2, err := MergeManagedHooksJSON(merged, hookBin, dataRoot, false)
	if err != nil {
		t.Fatalf("idempotent MergeManagedHooksJSON failed: %v", err)
	}
	if !bytes.Equal(merged, merged2) {
		t.Fatalf("MergeManagedHooksJSON not idempotent:\n%s\nvs\n%s", merged, merged2)
	}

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

	pure, err := MergeManagedHooksJSON(nil, hookBin, dataRoot, false)
	if err != nil {
		t.Fatal(err)
	}
	empty, err := MergeManagedHooksJSON(pure, hookBin, dataRoot, true)
	if err != nil || empty != nil {
		t.Fatalf("expected nil on uninstall of pure managed hooks.json, got (%q, %v)", empty, err)
	}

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
	if _, _, err := applyPlanForTest(plan, func() error { return errors.New("boom") }); err == nil {
		t.Fatal("expected rollback error")
	}
	gotTOML, _ := os.ReadFile(cfgFile)
	gotHooks, _ := os.ReadFile(hooksFile)
	if string(gotTOML) != origTOML || string(gotHooks) != origHooks {
		t.Fatalf("multi-file rollback failed:\ntoml=%q\nhooks=%q", string(gotTOML), string(gotHooks))
	}
}
