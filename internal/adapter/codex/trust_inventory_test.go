package codex

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"evertrace/internal/adapter"
	"evertrace/internal/model"

	"golang.org/x/sys/unix"
)

func TestTrustPolicyReadbackAndPrivateOwnerAncestor(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	if err := os.Chmod(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	codexHome := filepath.Join(tmp, "codex")
	sessions := filepath.Join(codexHome, "sessions")
	repoPath := filepath.Join(tmp, "repo")
	for _, d := range []string{sessions, repoPath} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Relaxed 0755 sessions dir inside 0700 private ancestor MUST be accepted.
	if err := os.Chmod(codexHome, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sessions, 0o755); err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Geteuid())
	if !HasPrivateOwnerAncestor(sessions, uid) {
		t.Fatal("expected HasPrivateOwnerAncestor true for 0755 dir inside 0700 ancestor")
	}

	var st unix.Stat_t
	if err := unix.Fstatat(unix.AT_FDCWD, sessions, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		t.Fatal(err)
	}
	q, err := QualifySessionRoot(sessions, LayoutRevision, st.Dev, st.Ino)
	if err != nil {
		t.Fatalf("QualifySessionRoot failed: %v", err)
	}
	if err := q.Revalidate(); err != nil {
		t.Fatalf("Revalidate failed: %v", err)
	}

	// Symlinked session root rejected.
	link := filepath.Join(tmp, "sessions-link")
	if err := os.Symlink(sessions, link); err != nil {
		t.Fatal(err)
	}
	if _, err := QualifySessionRoot(link, LayoutRevision, st.Dev, st.Ino); err != ErrUnsafeRoot {
		t.Fatalf("expected ErrUnsafeRoot for symlink root, got %v", err)
	}

	// ReadTrust lifecycle: trusted -> untrusted -> malformed -> symlink (fail-closed Unknown).
	a := New()
	defer a.Close()
	cfgPath := filepath.Join(codexHome, "config.toml")
	roots := adapter.TrustRoots{
		HomeDir:       tmp,
		HostConfigDir: codexHome,
		WorkspacePath: repoPath,
	}

	if err := os.WriteFile(cfgPath, []byte("[projects.\""+repoPath+"\"]\ntrust_level = \"trusted\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ev, err := a.ReadTrust(context.Background(), roots)
	if err != nil || ev.Validate() != nil || ev.State != model.TrustTrusted || len(ev.ContentDigest) != 64 {
		t.Fatalf("expected TrustTrusted evidence, got %+v err=%v", ev, err)
	}

	if err := os.WriteFile(cfgPath, []byte("[projects.\""+repoPath+"\"]\ntrust_level = \"untrusted\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ev, err = a.ReadTrust(context.Background(), roots)
	if err != nil || ev.State != model.TrustUntrusted {
		t.Fatalf("expected TrustUntrusted, got %+v err=%v", ev, err)
	}

	// Unrelated path returns TrustUnknown.
	evOther, err := a.ReadTrust(context.Background(), adapter.TrustRoots{
		HomeDir:       tmp,
		HostConfigDir: codexHome,
		WorkspacePath: filepath.Join(tmp, "other-repo"),
	})
	if err != nil || evOther.State != model.TrustUnknown {
		t.Fatalf("expected TrustUnknown for unlisted repo, got %+v err=%v", evOther, err)
	}

	// Malformed TOML fails closed to TrustUnknown.
	if err := os.WriteFile(cfgPath, []byte("not valid toml = ["), 0o600); err != nil {
		t.Fatal(err)
	}
	ev, err = a.ReadTrust(context.Background(), roots)
	if err != nil || ev.State != model.TrustUnknown {
		t.Fatalf("expected malformed config.toml to fail closed to TrustUnknown, got %+v err=%v", ev, err)
	}

	// Symlinked config.toml fails closed to TrustUnknown.
	_ = os.Remove(cfgPath)
	realCfg := filepath.Join(tmp, "real-config.toml")
	if err := os.WriteFile(realCfg, []byte("[projects.\""+repoPath+"\"]\ntrust_level = \"trusted\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realCfg, cfgPath); err != nil {
		t.Fatal(err)
	}
	ev, err = a.ReadTrust(context.Background(), roots)
	if err != nil || ev.State != model.TrustUnknown {
		t.Fatalf("expected symlinked config.toml to fail closed to TrustUnknown, got %+v err=%v", ev, err)
	}

	// Replacing sessions root with a new directory invalidates QualifiedSessionRoot.
	if err := os.Rename(sessions, filepath.Join(tmp, "old-sessions")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(sessions, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := q.Revalidate(); err != ErrUnsafeRoot {
		t.Fatalf("expected ErrUnsafeRoot after directory replacement, got %v", err)
	}
}

func TestCodexInventorySelectionFrontmatterAndAgentPluginRejection(t *testing.T) {
	t.Parallel()

	// 1. ParseSourceSelection rules, defaults, profiles, last-wins skills.config.
	sel, err := ParseSourceSelection([]byte(`
api_key = "unrelated-secret"
project_doc_max_bytes = 0
[plugins."local@private"]
enabled = true
[plugins."off@private"]
enabled = false
[plugins."default@private"]
[features]
plugins = false
[[skills.config]]
path = "/actual/skill/SKILL.md"
enabled = false
[[skills.config]]
name = " example "
enabled = true
[[skills.config]]
path = "/actual/skill/SKILL.md"
enabled = false
`), "")
	if err != nil {
		t.Fatalf("ParseSourceSelection failed: %v", err)
	}
	if !sel.Observed || !sel.SourceOverridesPresent || sel.PluginsEnabled || sel.ProjectDocMaxBytes != 0 {
		t.Fatalf("unexpected selection: %+v", sel)
	}
	if !sel.EnabledPlugins["local@private"] || sel.EnabledPlugins["off@private"] || !sel.EnabledPlugins["default@private"] {
		t.Fatalf("unexpected enabled_plugins: %+v", sel.EnabledPlugins)
	}
	if sel.SkillEnabled("/actual/skill/SKILL.md", "example") {
		t.Fatal("expected last-matching path rule to disable skill")
	}
	if !sel.SkillEnabled("/other/SKILL.md", "example") {
		t.Fatal("expected name rule to keep other skill enabled")
	}

	defaults, err := ParseSourceSelection([]byte(""), "")
	if err != nil || !defaults.Observed || !defaults.PluginsEnabled || defaults.ProjectDocMaxBytes != DefaultProjectDocMaxBytes {
		t.Fatalf("unexpected defaults: %+v err=%v", defaults, err)
	}

	// Profile override allowed ONLY for model_instructions_file; other selectors set observed=false.
	profOK, err := ParseSourceSelection([]byte("profile = 'work'\n[profiles.work]\nmodel_instructions_file = '/home/u/AGENTS.md'\n"), "")
	if err != nil || !profOK.Observed || profOK.UserInstructionFile != "/home/u/AGENTS.md" {
		t.Fatalf("unexpected profile model_instructions_file result: %+v err=%v", profOK, err)
	}
	profFail, err := ParseSourceSelection([]byte("profile = 'work'\n[profiles.work.features]\nplugins = false\n"), "")
	if err != nil || profFail.Observed {
		t.Fatalf("expected profile features override to set observed=false, got %+v err=%v", profFail, err)
	}
	if s, err := ParseSourceSelection([]byte("[skills]\nextra_roots = ['/x']\n"), ""); err != nil || s.Observed {
		t.Fatalf("expected unknown [skills] key to set observed=false, got %+v err=%v", s, err)
	}
	if _, err := ParseSourceSelection([]byte("project_doc_max_bytes = -1\n"), ""); err == nil {
		t.Fatal("expected negative project_doc_max_bytes to fail")
	}
	if _, err := ParseSourceSelection([]byte(""), "missing"); err == nil {
		t.Fatal("expected missing requested profile to fail")
	}

	// 2. PluginSkillPaths and IsAgentPluginManifest.
	if paths, err := PluginSkillPaths([]byte(`{"skills":["./skills"]}`), "/plugin"); err != nil || len(paths) != 1 || paths[0] != "/plugin/skills" {
		t.Fatalf("unexpected PluginSkillPaths: %v err=%v", paths, err)
	}
	if _, err := PluginSkillPaths([]byte(`{"skills":"./../escape"}`), "/plugin"); !errors.Is(err, ErrAssetUnsupported) {
		t.Fatalf("expected ErrAssetUnsupported on escape path, got %v", err)
	}
	if !IsAgentPluginManifest([]byte(`{"$schema":"https://agent-plugins.org/schemas/v1/plugin.json"}`)) {
		t.Fatal("expected IsAgentPluginManifest true")
	}
	if IsAgentPluginManifest([]byte(`{"$schema":"https://example.com/other.json"}`)) {
		t.Fatal("expected IsAgentPluginManifest false")
	}

	// 3. AuthoredSkillFields closed YAML subset.
	name, desc, err := AuthoredSkillFields([]byte(" --- \r\ndescription:  bounded   authored text\r\n---\r\nbody"), "fallback")
	if err != nil || name != "fallback" || desc != "bounded authored text" {
		t.Fatalf("got (%q, %q, %v)", name, desc, err)
	}
	for _, nullLit := range []string{"", "null", "Null", "NULL", "~"} {
		n, d, err := AuthoredSkillFields([]byte("---\nname: "+nullLit+"\ndescription: authored text\n---\n"), "fallback")
		if err != nil || n != "fallback" || d != "authored text" {
			t.Fatalf("null name %q: got (%q, %q, %v)", nullLit, n, d, err)
		}
		if _, _, err := AuthoredSkillFields([]byte("---\ndescription: "+nullLit+"\n---\n"), "fallback"); !errors.Is(err, ErrAssetInvalid) {
			t.Fatalf("null description %q: expected ErrAssetInvalid, got %v", nullLit, err)
		}
	}
	if _, _, err := AuthoredSkillFields([]byte("---\nname: Null\nname: dup\ndescription: ok\n---\n"), "fallback"); !errors.Is(err, ErrAssetInvalid) {
		t.Fatalf("expected duplicate name ErrAssetInvalid, got %v", err)
	}
	if _, _, err := AuthoredSkillFields([]byte("---\nmetadata: x\ndescription: ok\n---\n"), "fallback"); !errors.Is(err, ErrAssetUnsupported) {
		t.Fatalf("expected metadata key ErrAssetUnsupported, got %v", err)
	}
	if _, _, err := AuthoredSkillFields([]byte("---\ndescription: |\n  block\n---\n"), "fallback"); !errors.Is(err, ErrAssetUnsupported) {
		t.Fatalf("expected block scalar ErrAssetUnsupported, got %v", err)
	}

	// 4. PlanInventory end-to-end: discovers skills, repo docs, DevInoOnly .git marker proofs,
	// and rejects Agent Plugin manifests fail-closed!
	home := t.TempDir()
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	codexDir := filepath.Join(home, ".codex")
	wtRoot := filepath.Join(home, "repo")
	cwd := filepath.Join(wtRoot, "sub")
	for _, d := range []string{
		filepath.Join(codexDir, "skills", "my-skill"),
		filepath.Join(wtRoot, ".git"),
		filepath.Join(wtRoot, ".agents", "skills", "repo-skill"),
		cwd,
	} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(codexDir, "skills", "my-skill", "SKILL.md"), []byte("---\ndescription: user skill\n---\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtRoot, ".agents", "skills", "repo-skill", "SKILL.md"), []byte("---\ndescription: repo skill\n---\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	a := New()
	defer a.Close()

	// DynamicCLIFlag forces fail-closed SelectionsObserved=false.
	dynPlan, err := a.PlanInventory(context.Background(), adapter.InventoryPlanReq{
		HostKind:       adapter.HostCodex,
		HomeDir:        home,
		HostConfigDir:  codexDir,
		WorktreeRoot:   wtRoot,
		Cwd:            cwd,
		DynamicCLIFlag: true,
	}, nil)
	if err != nil || dynPlan.SelectionsObserved {
		t.Fatalf("expected DynamicCLIFlag fail-closed, got %+v err=%v", dynPlan, err)
	}

	// Normal inventory plan succeeds with DevInoOnly .git marker proof & discovered skills.
	plan, err := a.PlanInventory(context.Background(), adapter.InventoryPlanReq{
		HostKind:      adapter.HostCodex,
		HomeDir:       home,
		HostConfigDir: codexDir,
		WorktreeRoot:  wtRoot,
		Cwd:           cwd,
	}, &adapter.PlanBudget{MaxItems: 500, MaxBytes: 512 * 1024})
	if err != nil || !plan.SelectionsObserved {
		t.Fatalf("PlanInventory failed: plan=%+v err=%v", plan, err)
	}
	foundGitMarker := false
	for _, mp := range plan.MarkerProofs {
		if mp.Path == filepath.Join(wtRoot, ".git") && mp.DevInoOnly {
			foundGitMarker = true
		}
	}
	if !foundGitMarker {
		t.Fatalf("expected DevInoOnly .git marker proof, got %+v", plan.MarkerProofs)
	}
	skillCount := 0
	for _, asset := range plan.Assets {
		if asset.Kind == adapter.AssetKindSkill {
			skillCount++
		}
	}
	if skillCount != 2 {
		t.Fatalf("expected 2 discovered skills, got %d (%+v)", skillCount, plan.Assets)
	}

	// Enable an Agent Plugin in config.toml -> PlanInventory MUST fail-closed (SelectionsObserved=false)!
	pluginDir := filepath.Join(codexDir, "plugins", "cache", "mkt", "agentp", "local")
	if err := os.MkdirAll(filepath.Join(pluginDir, ".codex-plugin"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pluginDir, ".codex-plugin", "plugin.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pluginDir, "plugin.json"), []byte(`{"$schema":"https://agent-plugins.org/schemas/v1/plugin.json"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(codexDir, "config.toml"), []byte("[plugins.\"agentp@mkt\"]\nenabled = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	apPlan, err := a.PlanInventory(context.Background(), adapter.InventoryPlanReq{
		HostKind:      adapter.HostCodex,
		HomeDir:       home,
		HostConfigDir: codexDir,
		WorktreeRoot:  wtRoot,
		Cwd:           cwd,
	}, nil)
	if err != nil || apPlan.SelectionsObserved {
		t.Fatalf("expected Agent Plugin to fail-closed SelectionsObserved=false, got %+v err=%v", apPlan, err)
	}
}

func TestCodexHookAndRecoveryAdapters(t *testing.T) {
	t.Parallel()

	a := New()
	defer a.Close()

	// PreToolUse targeting EverTrace MCP.
	prePayload := []byte(`{
		"cwd": "/work/repo",
		"hook_event_name": "PreToolUse",
		"model": "gpt-5",
		"permission_mode": "default",
		"session_id": "019d0000-0000-7000-8000-000000000001",
		"tool_input": {"action":"search","input":"test"},
		"tool_name": "mcp__evertrace__evertrace",
		"tool_use_id": "call_1",
		"transcript_path": null,
		"turn_id": "turn_1"
	}`)
	env, matched, err := a.ParseHookPayload(prePayload, false)
	if err != nil || !matched || env.EventKind != adapter.HookEventPreToolUse || !env.IsEvertraceMCP {
		t.Fatalf("unexpected PreToolUse envelope: env=%+v matched=%v err=%v", env, matched, err)
	}

	// PostToolUse with tool_response: null MUST succeed (null counts as present).
	postPayload := []byte(`{
		"cwd": "/work/repo",
		"hook_event_name": "PostToolUse",
		"model": "gpt-5",
		"permission_mode": "default",
		"session_id": "019d0000-0000-7000-8000-000000000001",
		"tool_input": {},
		"tool_response": null,
		"tool_name": "shell",
		"tool_use_id": "call_2",
		"transcript_path": null,
		"turn_id": "turn_1"
	}`)
	env2, matched2, err2 := a.ParseHookPayload(postPayload, false)
	if err2 != nil || !matched2 || env2.EventKind != adapter.HookEventPostToolUse {
		t.Fatalf("unexpected PostToolUse envelope: env=%+v matched=%v err=%v", env2, matched2, err2)
	}

	// AGY payload returns (zero, false, nil).
	_, agyMatched, agyErr := a.ParseHookPayload([]byte(`{"hookEventName":"Stop","conversationId":"c1"}`), false)
	if agyMatched || agyErr != nil {
		t.Fatalf("expected AGY payload not matched by Codex adapter, got matched=%v err=%v", agyMatched, agyErr)
	}

	// Oversized PreToolUse salvage identifies EverTrace MCP call.
	oversizedEnv, ok, err := a.ParseHookPayload([]byte(`{"hook_event_name":"PreToolUse","tool_name":"mcp__evertrace__evertrace","session_id":"s1","cwd":"/repo","big":"`), true)
	if err != nil || !ok || !oversizedEnv.Oversized || !oversizedEnv.IsEvertraceMCP {
		t.Fatalf("unexpected oversized salvage: env=%+v ok=%v err=%v", oversizedEnv, ok, err)
	}

	// RecoveryAdapter: git reset --hard -> matched; bash wrapper -> unknown (FailClosed=true).
	res, err := a.ClassifyToolMutation(
		"exec",
		[]byte(`{"program":"git","args":["reset","--hard","HEAD~1"],"cwd":"/work/repo"}`),
		"/work/repo",
		"/work/repo",
		[]string{"/work/repo"},
		nil,
	)
	if err != nil || res.DetectionStatus != "matched" || res.DestructiveClass != "git_reset_hard" || res.FailClosed {
		t.Fatalf("unexpected git reset assessment: %+v err=%v", res, err)
	}
	resShell, err := a.ClassifyToolMutation(
		"exec",
		[]byte(`{"program":"bash","args":["-c","rm -rf ."],"cwd":"/work/repo"}`),
		"/work/repo",
		"/work/repo",
		[]string{"/work/repo"},
		nil,
	)
	if err != nil || resShell.DetectionStatus != "unknown" || !resShell.FailClosed {
		t.Fatalf("expected fail-closed unknown for bash wrapper, got %+v err=%v", resShell, err)
	}
}
