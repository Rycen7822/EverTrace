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
	if err := json.Unmarshal(hooksDisk, &hooksDoc); err != nil || len(hooksDoc.Hooks) != len(managedHookSpecs) {
		t.Fatalf("packaging hooks template mismatch: len=%d err=%v", len(hooksDoc.Hooks), err)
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
	_ = os.Chmod(root, 0o700)
	binDir, hostDir, dataRoot, cfgPath := filepath.Join(root, "bin"), filepath.Join(root, "codex"), filepath.Join(root, "data"), filepath.Join(root, "evertrace", "config.toml")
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
	_ = os.WriteFile(hostConfig, []byte(original), 0o600)

	paths := adapter.ManagedInstallPaths{
		DataRoot: dataRoot, ConfigPath: cfgPath, HostExecutable: codexExe, HostConfigDir: hostDir,
		HookBinary: hookBin, McpBinary: mcpBin, DaemonBinary: daemonBin,
	}
	a := New()
	defer a.Close()

	runPlan := func(p adapter.ManagedInstallPaths, uninstall bool, post func() error) ([]string, []error, error) {
		plan, err := a.PlanInstall(p, uninstall)
		if err != nil {
			t.Fatalf("PlanInstall(uninstall=%v): %v", uninstall, err)
		}
		return applyPlanForTest(plan, post)
	}

	if _, _, err := runPlan(paths, false, nil); err != nil {
		t.Fatalf("install failed: %v", err)
	}
	installedBytes, _ := os.ReadFile(hostConfig)
	installedText := string(installedBytes)
	if !strings.HasPrefix(installedText, original) || strings.Count(installedText, "[[hooks.SessionStart]]") != 2 ||
		!strings.Contains(installedText, "--runtime-snapshot") || !strings.Contains(installedText, "^mcp__evertrace__evertrace$") {
		t.Fatalf("unexpected installed config:\n%s", installedText)
	}

	if targets, err := a.VerifyWiring(dataRoot, cfgPath, hostConfig); err != nil || !targets.Verified {
		t.Fatalf("VerifyWiring = (%+v, %v)", targets, err)
	}
	info, err := InstalledWiringTargets(dataRoot, cfgPath, hostConfig)
	if err != nil || info.CLI != mcpBin || info.Hook != hookBin || info.HostExecutable != codexExe || len(info.WiringHash) != 64 {
		t.Fatalf("InstalledWiringTargets = (%+v, %v)", info, err)
	}
	hash := info.WiringHash

	_ = os.WriteFile(hostConfig, append(append([]byte(nil), installedBytes...), []byte("\n# unrelated user comment\n")...), 0o600)
	if info2, err := InstalledWiringTargets(dataRoot, cfgPath, hostConfig); err != nil || info2.WiringHash != hash {
		t.Fatalf("comment changed wiring hash: %q vs %q (%v)", info2.WiringHash, hash, err)
	}

	hostState := "\n[hooks.state.\"private:pre_tool_use:0:0\"]\ntrusted_hash = 'sha256:review-state' # keep exact\n[projects.\"/private/work\"]\ntrust_level = 'trusted'\n[mcp_servers.evertrace.tools.evertrace]\napproval_mode = 'approve'\n"
	withState := strings.Replace(installedText, "# END EverTrace managed wiring v1", hostState+"# END EverTrace managed wiring v1", 1)
	_ = os.WriteFile(hostConfig, []byte(withState), 0o600)
	if info3, err := InstalledWiringTargets(dataRoot, cfgPath, hostConfig); err != nil || info3.WiringHash != hash {
		t.Fatalf("host state changed wiring hash: %q vs %q (%v)", info3.WiringHash, hash, err)
	}

	reBackups, _, err := runPlan(paths, false, nil)
	if err != nil || len(reBackups) != 0 {
		t.Fatalf("idempotent reinstall = (backups=%v, err=%v)", reBackups, err)
	}
	if afterReinstall, _ := os.ReadFile(hostConfig); string(afterReinstall) != withState {
		t.Fatalf("idempotent reinstall altered config")
	}

	codexExe2 := writeExec("codex-v2", "#!/bin/sh\necho 'codex-cli 0.155.0'\n")
	upgradePaths := paths
	upgradePaths.HostExecutable = codexExe2
	if _, _, err := runPlan(upgradePaths, false, nil); err != nil {
		t.Fatalf("upgrade failed: %v", err)
	}
	if upgraded, _ := os.ReadFile(hostConfig); !strings.Contains(string(upgraded), hostState) || !strings.Contains(string(upgraded), codexExe2) {
		t.Fatalf("upgrade lost hostState or exe:\n%s", upgraded)
	}

	if _, _, err := runPlan(upgradePaths, true, nil); err != nil {
		t.Fatalf("uninstall failed: %v", err)
	}
	if un, _ := os.ReadFile(hostConfig); !strings.Contains(string(un), hostState) || strings.Contains(string(un), "--runtime-snapshot") || strings.Contains(string(un), OwnedWiringBegin) {
		t.Fatalf("uninstall state mismatch:\n%s", un)
	}

	if _, _, err := runPlan(paths, false, nil); err != nil {
		t.Fatalf("reinstall-after-uninstall failed: %v", err)
	}
	if re2, _ := os.ReadFile(hostConfig); !strings.Contains(string(re2), hostState) {
		t.Fatalf("reinstall lost hostState")
	}
	if info4, err := InstalledWiringTargets(dataRoot, cfgPath, hostConfig); err != nil || info4.WiringHash != hash {
		t.Fatalf("reinstall hash mismatch: %q vs %q (%v)", info4.WiringHash, hash, err)
	}

	for _, tc := range []struct{ name, content string }{
		{"bad_owner", strings.ReplaceAll(installedText, mcpBin, "/tmp/unknown-mcp")},
		{"tampered_args", strings.ReplaceAll(installedText, cfgPath, "/tmp/tampered.toml")},
		{"dup_markers", withState + OwnedWiringBegin},
		{"user_owned", "[mcp_servers.evertrace]\ncommand = 'user-owned'\n"},
	} {
		_ = os.WriteFile(hostConfig, []byte(tc.content), 0o600)
		if _, err := a.PlanInstall(paths, false); err == nil {
			t.Fatalf("expected %s to be rejected", tc.name)
		}
	}

	_ = os.WriteFile(hostConfig, []byte(original), 0o600)
	if _, _, err := runPlan(paths, false, func() error { return errors.New("simulated systemctl failure") }); err == nil {
		t.Fatal("expected postPublish failure")
	}
	if afterRB, _ := os.ReadFile(hostConfig); string(afterRB) != original {
		t.Fatalf("rollback did not restore original")
	}

	concurrentEdit := "# user edited concurrently\nmodel = 'gpt-5'\n"
	_, rbErrs, err := runPlan(paths, false, func() error {
		_ = os.WriteFile(hostConfig, []byte(concurrentEdit), 0o600)
		return errors.New("simulated post-publish failure")
	})
	if err == nil || len(rbErrs) == 0 {
		t.Fatalf("expected rollback conflict, got err=%v rbErrs=%v", err, rbErrs)
	}
	if afterConcurrent, _ := os.ReadFile(hostConfig); string(afterConcurrent) != concurrentEdit {
		t.Fatalf("rollback clobbered concurrent user edit")
	}

	_ = os.WriteFile(hostConfig, installedBytes, 0o600)
	_ = os.Remove(mcpBin)
	if _, err := a.VerifyWiring(dataRoot, cfgPath, hostConfig); err == nil {
		t.Fatal("VerifyWiring must fail when binary is missing")
	}
	if !a.HasRemovableManagedWiring(dataRoot, cfgPath, hostConfig) {
		t.Fatal("HasRemovableManagedWiring must return true even when binary is deleted")
	}
	if _, _, err := runPlan(paths, true, nil); err != nil {
		t.Fatalf("stale uninstall failed: %v", err)
	}
	if afterStale, _ := os.ReadFile(hostConfig); !strings.HasPrefix(string(afterStale), original) || strings.TrimSpace(string(afterStale)[len(original):]) != "" {
		t.Fatalf("stale uninstall left residue: %q", string(afterStale))
	}
}

func TestManagedHooksJSONMergeAndUninstall(t *testing.T) {
	t.Parallel()
	hookBin, dataRoot := "/opt/evertrace/bin/evertrace-hook", "/var/lib/evertrace"
	existing := []byte(`{"custom_key":true,"hooks":{"SessionStart":[{"matcher":"*","hooks":[{"type":"command","command":"/usr/local/bin/user-hook","timeout":5}]}]}}`)

	merged, err := MergeManagedHooksJSON(existing, hookBin, dataRoot, false)
	if err != nil {
		t.Fatalf("MergeManagedHooksJSON install: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(merged, &doc); err != nil || doc["custom_key"] != true {
		t.Fatalf("merged hooks.json invalid: %s (%v)", merged, err)
	}
	hooks := doc["hooks"].(map[string]any)
	if len(hooks["SessionStart"].([]any)) != 2 {
		t.Fatalf("expected user + managed SessionStart entries")
	}
	for _, ev := range managedHookEvents {
		if _, ok := hooks[ev]; !ok {
			t.Fatalf("missing managed event %q", ev)
		}
	}
	if merged2, err := MergeManagedHooksJSON(merged, hookBin, dataRoot, false); err != nil || !bytes.Equal(merged, merged2) {
		t.Fatalf("MergeManagedHooksJSON not idempotent: err=%v", err)
	}

	unmerged, err := MergeManagedHooksJSON(merged, hookBin, dataRoot, true)
	var docAfter map[string]any
	if err != nil || json.Unmarshal(unmerged, &docAfter) != nil || docAfter["custom_key"] != true ||
		len(docAfter["hooks"].(map[string]any)) != 1 || len(docAfter["hooks"].(map[string]any)["SessionStart"].([]any)) != 1 ||
		strings.Contains(string(unmerged), "evertrace-hook") {
		t.Fatalf("uninstall MergeManagedHooksJSON failed: %s (%v)", unmerged, err)
	}

	pure, err := MergeManagedHooksJSON(nil, hookBin, dataRoot, false)
	if err != nil {
		t.Fatal(err)
	}
	if empty, err := MergeManagedHooksJSON(pure, hookBin, dataRoot, true); err != nil || empty != nil {
		t.Fatalf("uninstall pure managed hooks.json = (%q, %v), want nil", empty, err)
	}

	tmp := t.TempDir()
	_ = os.Chmod(tmp, 0o700)
	hostDir := filepath.Join(tmp, "codex")
	_ = os.MkdirAll(hostDir, 0o700)
	cfgFile, hooksFile := filepath.Join(hostDir, "config.toml"), filepath.Join(hostDir, "hooks.json")
	origTOML := "model = \"gpt-5\"\n"
	origHooks := `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"/usr/bin/user-stop","timeout":2}]}]}}`
	_ = os.WriteFile(cfgFile, []byte(origTOML), 0o600)
	_ = os.WriteFile(hooksFile, []byte(origHooks), 0o600)

	a := New()
	defer a.Close()
	plan, err := a.PlanInstall(adapter.ManagedInstallPaths{
		DataRoot: dataRoot, ConfigPath: "/etc/evertrace/config.toml", HostConfigDir: hostDir,
		HookBinary: hookBin, McpBinary: "/opt/evertrace/bin/evertrace-mcp",
	}, false)
	if err != nil || len(plan.Files) != 2 {
		t.Fatalf("expected 2 planned files, got %+v err=%v", plan, err)
	}
	if _, _, err := applyPlanForTest(plan, func() error { return errors.New("boom") }); err == nil {
		t.Fatal("expected rollback error")
	}
	gotTOML, _ := os.ReadFile(cfgFile)
	gotHooks, _ := os.ReadFile(hooksFile)
	if string(gotTOML) != origTOML || string(gotHooks) != origHooks {
		t.Fatalf("multi-file rollback failed")
	}
}
