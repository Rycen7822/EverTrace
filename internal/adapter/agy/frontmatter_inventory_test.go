package agy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"evertrace/internal/adapter"
)

func TestParseSkillFrontmatterYAML12Boundaries(t *testing.T) {
	name, desc, err := ParseSkillFrontmatter(
		[]byte("---\nname: block-skill\ndescription: |-\n  Line one\n  Line two\nmetadata:\n  tags:\n  - a\n  - b\n---\nBody\n"),
		"fallback",
	)
	if err != nil || name != "block-skill" || desc != "Line one Line two" {
		t.Fatalf("block scalar failed: name=%q desc=%q err=%v", name, desc, err)
	}

	// Indented `---` inside block scalar must NOT close frontmatter.
	_, indentedDelim, err := ParseSkillFrontmatter(
		[]byte("---\ndescription: |\n  First line\n  ---\n  Last line\n---\n"),
		"fb",
	)
	if err != nil || indentedDelim != "First line --- Last line" {
		t.Fatalf("indented delim failed: %q err=%v", indentedDelim, err)
	}

	// Double/single quoted strings + trailing comments.
	_, dQuoted, err := ParseSkillFrontmatter([]byte("---\ndescription: \"Review #1 changes\" # rationale\n---\n"), "fb")
	if err != nil || dQuoted != "Review #1 changes" {
		t.Fatalf("double-quoted failed: %q err=%v", dQuoted, err)
	}
	_, sQuoted, err := ParseSkillFrontmatter([]byte("---\ndescription: 'It''s #2' # comment\n---\n"), "fb")
	if err != nil || sQuoted != "It's #2" {
		t.Fatalf("single-quoted failed: %q err=%v", sQuoted, err)
	}

	// Quoted "true" and YAML 1.2 bare `inf`/`nan` are valid strings!
	if _, d, err := ParseSkillFrontmatter([]byte("---\ndescription: \"true\"\n---\n"), "fb"); err != nil || d != "true" {
		t.Fatalf("quoted true failed: %q err=%v", d, err)
	}
	for _, bare := range []string{"inf", "nan"} {
		if _, d, err := ParseSkillFrontmatter([]byte("---\ndescription: "+bare+"\n---\n"), "fb"); err != nil || d != bare {
			t.Fatalf("YAML 1.2 bare %s failed: %q err=%v", bare, d, err)
		}
	}

	// Explicit block scalar indentation (root and nested) + `...` terminator + BOM.
	_, rootExp, err := ParseSkillFrontmatter(
		[]byte("\uFEFF---\ndescription: |2\n      six spaces\n    four spaces\n...\n"),
		"fb",
	)
	if err != nil || rootExp != "six spaces four spaces" {
		t.Fatalf("root explicit indent failed: %q err=%v", rootExp, err)
	}
	_, nestedExp, err := ParseSkillFrontmatter(
		[]byte("---\ndescription: ok\nmetadata:\n  notes: |2\n      six spaces\n    four spaces\n---\n"),
		"fb",
	)
	if err != nil || nestedExp != "ok" {
		t.Fatalf("nested explicit indent failed: %q err=%v", nestedExp, err)
	}

	// Invalid (missing delimiter, empty description, >64 rune name).
	for _, inv := range [][]byte{
		[]byte("no frontmatter\n"),
		[]byte("---\n---\n"),
		[]byte("---\nname: only-name\n---\n"),
		[]byte("---\nname: " + string(makeRuneSlice('a', 65)) + "\ndescription: ok\n---\n"),
	} {
		if _, _, err := ParseSkillFrontmatter(inv, "fb"); !errors.Is(err, ErrInventoryInvalid) {
			t.Fatalf("expected ErrInventoryInvalid for %q, got %v", inv, err)
		}
	}

	// Unsupported (fail-closed per ADR-0001 #4).
	for _, bad := range [][]byte{
		[]byte("---\ndescription: |-\n\ttabbed\n---\n"),
		[]byte("---\ndescription: unclosed\n"),
		[]byte("---\ndescription: true\n---\n"),
		[]byte("---\ndescription: 42\n---\n"),
		[]byte("---\ndescription: 3.14\n---\n"),
		[]byte("---\ndescription: 0x1a\n---\n"),
		[]byte("---\ndescription: 0o77\n---\n"),
		[]byte("---\ndescription: .inf\n---\n"),
		[]byte("---\ndescription: .NaN\n---\n"),
		[]byte("---\nname: false\ndescription: ok\n---\n"),
		[]byte("---\ndescription: |2\n one space\n---\n"),
		[]byte("---\ndescription: ok\nmetadata:\n  notes: |2\n   three spaces\n---\n"),
		[]byte("---\ndescription: |0\n  zero indicator\n---\n"),
		[]byte("---\ndescription: valid skill\nmetadata: [unterminated\n---\n"),
		[]byte("---\ndescription: valid skill\nmetadata: \"unclosed\n---\n"),
		[]byte("---\ndescription: valid skill\nmetadata:\n  broken line\n---\n"),
		[]byte("---\ndescription: &anchor ok\n---\n"),
		[]byte("---\ndescription: !tag ok\n---\n"),
		[]byte("---\ndescription: ok\ndescription: dup\n---\n"),
	} {
		if _, _, err := ParseSkillFrontmatter(bad, "fb"); !errors.Is(err, ErrInventoryUnsupported) {
			t.Fatalf("expected ErrInventoryUnsupported for %q, got %v", bad, err)
		}
	}

	// Single-line flow collections: valid vs unsupported.
	for _, validFlow := range []string{
		"---\ndescription: ok\nmetadata:\n  hosts: [codex, pi, hermes-agent]\n---\n",
		"---\ndescription: ok\nmetadata: [don't, can't]\n---\n",
		"---\ndescription: ok\nmetadata: [don\"t, foo \"bar\"]\n---\n",
		"---\ndescription: ok\nmetadata: [https://example.com, v1:2]\n---\n",
		"---\ndescription: ok\nmetadata: [one,]\n---\n",
		"---\ndescription: ok\nmetadata: {a: 1, b: 2}\n---\n",
		"---\ndescription: ok\nmetadata: {a: 1,}\n---\n",
		"---\ndescription: ok\nmetadata: [a: 1, b: 2]\n---\n",
		"---\ndescription: ok\nmetadata: {\"a\":1,\"b\":2}\n---\n",
		"---\ndescription: ok\nmetadata: ['a, b', \"c\\\"d\"]\n---\n",
		"---\ndescription: ok\nmetadata: {a: [1, 2], b: {c: 3}}\n---\n",
		"---\ndescription: ok\nmetadata: {a: ?foo}\n---\n",
		"---\ndescription: ok\nmetadata: {a: why? yes}\n---\n",
	} {
		if _, _, err := ParseSkillFrontmatter([]byte(validFlow), "fb"); err != nil {
			t.Fatalf("expected valid flow for %q, got %v", validFlow, err)
		}
	}

	for _, badFlow := range []string{
		"---\ndescription: ok\nmetadata: [one, , two]\n---\n",
		"---\ndescription: ok\nmetadata: [, one]\n---\n",
		"---\ndescription: ok\nmetadata: [\"a\" b]\n---\n",
		"---\ndescription: ok\nmetadata: [\"a\" \"b\"]\n---\n",
		"---\ndescription: ok\nmetadata: [[1] [2]]\n---\n",
		"---\ndescription: ok\nmetadata: {a: 1, , b: 2}\n---\n",
		"---\ndescription: ok\nmetadata: {, a: 1}\n---\n",
		"---\ndescription: ok\nmetadata: [: 1]\n---\n",
		"---\ndescription: ok\nmetadata: {: 1}\n---\n",
		"---\ndescription: ok\nmetadata: {a: 1 b: 2}\n---\n",
		"---\ndescription: ok\nmetadata: {a: \"b\" c}\n---\n",
		"---\ndescription: ok\nmetadata: [don't, 'unclosed]\n---\n",
		"---\ndescription: ok\nmetadata: [a, b]\n  unexpected: x\n---\n",
		"---\ndescription: ok\nmetadata: [1, # hi\n  2]\n---\n",
		"---\ndescription: ok\nmetadata: [1\n  2]\n---\n",
		"---\ndescription: ok\nmetadata: {? one\n  two\n  : three}\n---\n",
		"---\ndescription: ok\nmetadata: {? one, a: 2}\n---\n",
		"---\ndescription: ok\nmetadata: {?}\n---\n",
		"---\ndescription: ok\nmetadata: {a: ? b}\n---\n",
		"---\ndescription: ok\nmetadata: {a: ?}\n---\n",
		"---\ndescription: ok\nmetadata: {one\n  two: three}\n---\n",
	} {
		if _, _, err := ParseSkillFrontmatter([]byte(badFlow), "fb"); !errors.Is(err, ErrInventoryUnsupported) {
			t.Fatalf("expected ErrInventoryUnsupported for flow %q, got %v", badFlow, err)
		}
	}
}

func TestParseSkillFrontmatterFlowDuplicateKeys(t *testing.T) {
	// Duplicate keys in YAML flow mappings must fail closed at every nesting level.
	for _, dup := range []string{
		"---\ndescription: ok\nmetadata: {a: 1, a: 2}\n---\n",
		"---\ndescription: ok\nmetadata: {a : 1, a: 2}\n---\n",
		"---\ndescription: ok\nmetadata: {\"a\": 1, \"a\": 2}\n---\n",
		"---\ndescription: ok\nmetadata: {'a': 1, 'a': 2}\n---\n",
		"---\ndescription: ok\nmetadata: {\"a\": 1, a: 2}\n---\n",
		"---\ndescription: ok\nmetadata: {'a': 1, a: 2}\n---\n",
		"---\ndescription: ok\nmetadata: {\"a\": 1, 'a': 2}\n---\n",
		"---\ndescription: ok\nmetadata: {\"a\":1,\"a\":2}\n---\n",
		"---\ndescription: ok\nmetadata: {\"\\u0061\": 1, a: 2}\n---\n",
		"---\ndescription: ok\nmetadata: {\"\\uD83D\\uDE00\": 1, \"😀\": 2}\n---\n",
		"---\ndescription: ok\nmetadata: {'it''s': 1, \"it's\": 2}\n---\n",
		"---\ndescription: ok\nmetadata: {'it''s': 1, it's: 2}\n---\n",
		"---\ndescription: ok\nmetadata: {\"\": 1, \"\": 2}\n---\n",
		"---\ndescription: ok\nmetadata: {\"\": 1, '': 2}\n---\n",
		"---\ndescription: ok\nmetadata: {a, a}\n---\n",
		"---\ndescription: ok\nmetadata: {a, a: 1}\n---\n",
		"---\ndescription: ok\nmetadata: {a: 1, a}\n---\n",
		"---\ndescription: ok\nmetadata: {\"a\", a}\n---\n",
		"---\ndescription: ok\nmetadata: {a:, a: 1}\n---\n",
		"---\ndescription: ok\nmetadata: {outer: {k: 1, k: 2}}\n---\n",
		"---\ndescription: ok\nmetadata: {a: 1, b: {c: {d: 1, \"d\": 2}}}\n---\n",
		"---\ndescription: ok\nmetadata: [{a: 1, a: 2}]\n---\n",
		"---\ndescription: ok\nmetadata: [{ok: 1}, {dup: 1, 'dup': 2}]\n---\n",
		"---\ndescription: ok\nmetadata: [outer: {k: 1, k: 2}]\n---\n",
		"---\ndescription: ok\nmetadata: {[1, 2]: a, [1, 2]: b}\n---\n",
		"---\ndescription: ok\nmetadata: {{k: 1}: a}\n---\n",
		"---\ndescription: ok\nmetadata: [[1]: a]\n---\n",
	} {
		if _, _, err := ParseSkillFrontmatter([]byte(dup), "fb"); !errors.Is(err, ErrInventoryUnsupported) {
			t.Fatalf("expected ErrInventoryUnsupported for %q, got %v", dup, err)
		}
	}

	// Distinct keys (and repeated keys across distinct maps or list items) remain valid.
	for _, valid := range []string{
		"---\ndescription: ok\nmetadata: {a: 1, b: 2}\n---\n",
		"---\ndescription: ok\nmetadata: {\"a\": 1, 'b': 2, c: 3}\n---\n",
		"---\ndescription: ok\nmetadata: {a: 1, A: 2}\n---\n",
		"---\ndescription: ok\nmetadata: {\"\": 1, a: 2}\n---\n",
		"---\ndescription: ok\nmetadata: {a, b}\n---\n",
		"---\ndescription: ok\nmetadata: {a: {a: 1}, b: {a: 2}}\n---\n",
		"---\ndescription: ok\nmetadata: [{a: 1}, {a: 2}]\n---\n",
		"---\ndescription: ok\nmetadata: [a, a, \"a\", 'a']\n---\n",
		"---\ndescription: ok\nmetadata: [a: 1, a: 2]\n---\n",
		"---\ndescription: ok\nmetadata: {a: 1, b: 1}\n---\n",
	} {
		if _, _, err := ParseSkillFrontmatter([]byte(valid), "fb"); err != nil {
			t.Fatalf("expected valid flow for %q, got %v", valid, err)
		}
	}
}

func TestParseSkillFrontmatterDoubleQuotedSurrogates(t *testing.T) {
	// Lone/unpaired UTF-16 surrogate escapes must fail closed rather than coercing to U+FFFD.
	for _, bad := range []string{
		"---\ndescription: \"bad \\uD800 surrogate\"\n---\n",
		"---\ndescription: \"bad \\uDBFF\"\n---\n",
		"---\ndescription: \"bad \\uDC00 surrogate\"\n---\n",
		"---\nname: \"bad-\\uDFFF\"\ndescription: ok\n---\n",
		"---\ndescription: \"rev \\uDE00\\uD83D\"\n---\n",
		"---\ndescription: \"two \\uD800\\uD801\"\n---\n",
		"---\ndescription: \"bmp \\uD800\\u0041\"\n---\n",
		"---\ndescription: \"ok \\uD83D\\uDE00 bad \\uD800\"\n---\n",
		"---\ndescription: \"lower \\ud800\"\n---\n",
		"---\ndescription: ok\nmetadata:\n  note: \"bad \\uD800\"\n---\n",
		"---\ndescription: ok\nmetadata: {k: \"bad \\uD800\"}\n---\n",
		"---\ndescription: ok\nmetadata: {\"bad \\uDC00\": 1}\n---\n",
		"---\ndescription: ok\nmetadata: [\"bad \\uDFFF\"]\n---\n",
	} {
		if _, _, err := ParseSkillFrontmatter([]byte(bad), "fb"); !errors.Is(err, ErrInventoryUnsupported) {
			t.Fatalf("expected ErrInventoryUnsupported for %q, got %v", bad, err)
		}
	}

	// Valid UTF-16 surrogate pairs, boundary non-surrogates, and escaped backslashes decode cleanly.
	validSurrogateDoc := "---\n" +
		"name: \"emoji-\\uD83D\\uDE00\"\n" +
		"description: \"pair \\uD83D\\uDE00 bounds \\uD800\\uDC00 \\uDBFF\\uDFFF \\uD7FF \\uE000 literal \\\\uD800\"\n" +
		"metadata: {\"\\uD83D\\uDE00\": \"\\uD83D\\uDE01\", items: [\"\\uD83D\\uDE02\"]}\n" +
		"---\n"
	name, desc, err := ParseSkillFrontmatter([]byte(validSurrogateDoc), "fb")
	if err != nil {
		t.Fatalf("expected valid surrogate pair frontmatter, got %v", err)
	}
	wantName := "emoji-😀"
	wantDesc := "pair 😀 bounds \U00010000 \U0010FFFF \uD7FF \uE000 literal \\uD800"
	if name != wantName || desc != wantDesc {
		t.Fatalf("decoded mismatch: name=%q (want %q) desc=%q (want %q)", name, wantName, desc, wantDesc)
	}
}

func makeRuneSlice(r rune, n int) []rune {
	out := make([]rune, n)
	for i := range out {
		out[i] = r
	}
	return out
}

func TestInventoryFiniteAssetPlanExclusionsFailClosedAndBudget(t *testing.T) {
	base := t.TempDir()
	mkdir700(t, base)
	gemini := filepath.Join(base, ".gemini")
	cfg := filepath.Join(gemini, "config")
	plugins := filepath.Join(cfg, "plugins")
	repo := filepath.Join(base, "repo")
	sub := filepath.Join(repo, "crates", "app")

	for _, d := range []string{
		gemini, cfg, filepath.Join(cfg, "rules"), filepath.Join(cfg, "skills"), plugins,
		repo, filepath.Join(repo, "crates"), sub,
		filepath.Join(repo, ".agents"), filepath.Join(repo, ".agents", "rules"),
		filepath.Join(repo, ".agents", "skills"), filepath.Join(repo, ".agents", "plugins"),
		filepath.Join(sub, "_agent"), filepath.Join(sub, "_agent", "skills"),
		filepath.Join(repo, "shared-skills"),
	} {
		mkdir700(t, d)
	}

	write600(t, filepath.Join(cfg, "config.json"), []byte(`{
		"plugins": {
			"off-by-cfg": {"enabled": false},
			"on-by-cfg": {"enabled": true},
			"evertrace": {"enabled": true}
		}
	}`))

	for _, p := range [][2]string{
		{"evertrace", `{"name":"evertrace"}`},
		{"evertrace-copy", `{"name":"evertrace"}`},
		{"off-by-cfg", `{"name":"off-by-cfg"}`},
		{"off-by-manifest", `{"name":"off-by-manifest","disabled":true}`},
		{"on-by-cfg", `{"name":"on-by-cfg","disabled":true}`},
		{"alpha", `{"name":"alpha"}`},
	} {
		mkdir700(t, filepath.Join(plugins, p[0]))
		write600(t, filepath.Join(plugins, p[0], "plugin.json"), []byte(p[1]))
	}

	mkdir700(t, filepath.Join(repo, ".agents", "plugins", "team-kit"))
	write600(t, filepath.Join(repo, ".agents", "plugins", "team-kit", "plugin.json"), []byte(`{"name":"team-kit"}`))

	// Outer disabled plugin blocks inner enabled plugin + direct SKILL.md + node_modules symlink skipped.
	mkdir700(t, filepath.Join(sub, "direct-skill"))
	directSkill := filepath.Join(sub, "direct-skill", "SKILL.md")
	write600(t, directSkill, []byte("---\nname: direct\ndescription: ok\n---\n"))
	mkdir700(t, filepath.Join(sub, "outer", "inner", "skills", "review"))
	write600(t, filepath.Join(sub, "outer", "plugin.json"), []byte(`{"disabled":true}`))
	write600(t, filepath.Join(sub, "outer", "inner", "plugin.json"), []byte(`{}`))
	nestedBlocked := filepath.Join(sub, "outer", "inner", "skills", "review", "SKILL.md")
	write600(t, nestedBlocked, []byte("---\ndescription: blocked\n---\n"))
	mkdir700(t, filepath.Join(sub, "shared", "node_modules"))
	if err := os.Symlink(cfg, filepath.Join(sub, "shared", "node_modules", "pkg-link")); err != nil {
		t.Fatalf("symlink node_modules: %v", err)
	}
	mkdir700(t, filepath.Join(sub, "shared", "enabled_p", "skills", "s1"))
	write600(t, filepath.Join(sub, "shared", "enabled_p", "plugin.json"), []byte(`{}`))

	write600(t, filepath.Join(repo, ".agents", "skills.json"), []byte(`{"entries":[{"path":"shared-skills"}]}`))
	write600(t, filepath.Join(sub, "_agent", "skills.json"), []byte(`{"entries":[{"path":"direct-skill/SKILL.md"},{"path":"shared"},{"path":"outer/inner/skills/review/SKILL.md"}]}`))

	plan, err := BuildFiniteAssetPlan(context.Background(), cfg, repo, sub, nil)
	if err != nil {
		t.Fatalf("BuildFiniteAssetPlan: %v", err)
	}
	if !plan.SelectionsObserved {
		t.Fatal("expected SelectionsObserved == true")
	}

	hasRoot := func(scope, root string) bool {
		for _, r := range plan.Roots {
			if r.Scope == scope && r.Root == root {
				return true
			}
		}
		return false
	}
	if !hasRoot("global", filepath.Join(cfg, "rules")) ||
		!hasRoot("plugin:alpha", filepath.Join(plugins, "alpha", "skills")) ||
		!hasRoot("plugin:on-by-cfg", filepath.Join(plugins, "on-by-cfg", "rules")) ||
		!hasRoot("plugin:team-kit", filepath.Join(repo, ".agents", "plugins", "team-kit", "skills")) ||
		!hasRoot("repository", filepath.Join(repo, "shared-skills")) {
		t.Fatalf("missing expected roots in %+v", plan.Roots)
	}
	for _, excluded := range []string{"evertrace", "evertrace-copy", "off-by-cfg", "off-by-manifest"} {
		for _, r := range plan.Roots {
			if r.PluginID == excluded {
				t.Fatalf("excluded plugin %q unexpectedly included: %+v", excluded, r)
			}
		}
	}
	if !IsEvertracePluginDir(filepath.Join(plugins, "evertrace", "rules", "AGENTS.md"), cfg) {
		t.Fatal("expected IsEvertracePluginDir true")
	}
	if plan.PluginDirScopes[filepath.Join(sub, "shared", "enabled_p")] != "enabled_p" {
		t.Fatalf("expected enabled_p in PluginDirScopes, got %+v", plan.PluginDirScopes)
	}
	if !slices.Contains(plan.ExcludedPluginDirs, filepath.Join(sub, "outer")) {
		t.Fatalf("expected outer in ExcludedPluginDirs, got %v", plan.ExcludedPluginDirs)
	}
	for _, sf := range plan.SkillFiles {
		if sf.Path == nestedBlocked {
			t.Fatal("outer disabled plugin must block nested direct SKILL.md")
		}
	}

	// Adapter PlanInventory projection + DynamicCLIFlag fail-closed.
	a := New()
	defer a.Close()
	aPlan, err := a.PlanInventory(context.Background(), adapter.InventoryPlanReq{
		HostKind:       adapter.HostAgy,
		HostConfigDir:  cfg,
		WorktreeRoot:   repo,
		Cwd:            sub,
		DynamicCLIFlag: true,
	}, &adapter.PlanBudget{MaxItems: 4096, MaxBytes: 2 * 1024 * 1024, Deadline: time.Now().Add(5 * time.Second)})
	if err != nil {
		t.Fatalf("PlanInventory: %v", err)
	}
	if aPlan.SelectionsObserved {
		t.Fatal("expected DynamicCLIFlag to force SelectionsObserved=false")
	}

	// Fail-closed cases: malformed config.json, external manifest path, non-empty rules.json, alt plugin dir.
	badBase := t.TempDir()
	mkdir700(t, badBase)
	badCfg := filepath.Join(badBase, ".gemini", "config")
	badRepo := filepath.Join(badBase, "repo")
	mkdir700(t, filepath.Join(badBase, ".gemini"))
	mkdir700(t, badCfg)
	mkdir700(t, badRepo)
	mkdir700(t, filepath.Join(badRepo, ".agents"))
	write600(t, filepath.Join(badRepo, ".agents", "skills.json"), []byte(`{"entries":[{"path":"../escape"}]}`))
	badPlan, err := BuildFiniteAssetPlan(context.Background(), badCfg, badRepo, badRepo, nil)
	if err != nil || badPlan.SelectionsObserved {
		t.Fatalf("expected fail-closed SelectionsObserved=false on ../escape, got observed=%v err=%v", badPlan.SelectionsObserved, err)
	}

	// Budget exhaustion returns ErrPlanBudget.
	crowded := filepath.Join(sub, "crowded")
	mkdir700(t, crowded)
	for i := 0; i < 20; i++ {
		write600(t, filepath.Join(crowded, fmt.Sprintf("f%d.txt", i)), []byte("x"))
	}
	write600(t, filepath.Join(sub, "_agent", "skills.json"), []byte(`{"entries":[{"path":"crowded"}]}`))
	tight := adapter.PlanBudget{MaxItems: 10, MaxBytes: 1024 * 1024, Deadline: time.Now().Add(5 * time.Second)}
	if _, err := BuildFiniteAssetPlan(context.Background(), cfg, repo, sub, &tight); !errors.Is(err, ErrPlanBudget) {
		t.Fatalf("expected ErrPlanBudget, got %v", err)
	}
}

func TestPlanInventoryWalksDirectoryRootsConcreteFilesAndFailClosedSymlinks(t *testing.T) {
	base := t.TempDir()
	mkdir700(t, base)
	gemini := filepath.Join(base, ".gemini")
	cfg := filepath.Join(gemini, "config")
	repoDir := filepath.Join(base, "repo")
	for _, d := range []string{
		gemini, cfg,
		filepath.Join(cfg, "rules"),
		filepath.Join(cfg, "rules", "nested"),
		filepath.Join(cfg, "rules", ".hidden"),
		filepath.Join(cfg, "rules", "node_modules"),
		filepath.Join(cfg, "skills", "global-skill"),
		repoDir,
		filepath.Join(repoDir, ".agents", "skills", "my-skill"),
		filepath.Join(repoDir, ".agents", "rules"),
		filepath.Join(repoDir, "manifest-skills", "deep", "sub-skill"),
		filepath.Join(repoDir, "manifest-skills", "disabled-plugin", "skills", "blocked"),
	} {
		mkdir700(t, d)
	}

	globalRule := filepath.Join(cfg, "rules", "custom.md")
	nestedRule := filepath.Join(cfg, "rules", "nested", "extra.md")
	hiddenRule := filepath.Join(cfg, "rules", ".hidden", "skip.md")
	globalSkill := filepath.Join(cfg, "skills", "global-skill", "SKILL.md")
	repoSkill := filepath.Join(repoDir, ".agents", "skills", "my-skill", "SKILL.md")
	repoRule := filepath.Join(repoDir, ".agents", "rules", "repo-rule.md")
	manifestSkill := filepath.Join(repoDir, "manifest-skills", "deep", "sub-skill", "SKILL.md")
	blockedSkill := filepath.Join(repoDir, "manifest-skills", "disabled-plugin", "skills", "blocked", "SKILL.md")

	write600(t, globalRule, []byte("# Global custom rule\n"))
	write600(t, nestedRule, []byte("# Nested rule\n"))
	write600(t, hiddenRule, []byte("# Hidden rule must be skipped\n"))
	write600(t, globalSkill, []byte("---\nname: global-skill\ndescription: global\n---\n"))
	write600(t, repoSkill, []byte("---\nname: my-skill\ndescription: repo\n---\n"))
	write600(t, repoRule, []byte("# Repo rule\n"))
	write600(t, manifestSkill, []byte("---\nname: sub-skill\ndescription: manifest\n---\n"))
	write600(t, filepath.Join(repoDir, "manifest-skills", "disabled-plugin", "plugin.json"), []byte(`{"disabled":true}`))
	write600(t, blockedSkill, []byte("---\nname: blocked\ndescription: blocked\n---\n"))
	write600(t, filepath.Join(repoDir, ".agents", "skills.json"), []byte(`{"entries":[{"path":"manifest-skills"}]}`))

	// Symlink inside skipped node_modules must NOT trip fail-closed.
	if err := os.Symlink(globalRule, filepath.Join(cfg, "rules", "node_modules", "ignored-link.md")); err != nil {
		t.Fatalf("symlink node_modules: %v", err)
	}

	a := New()
	defer a.Close()

	plan, err := a.PlanInventory(context.Background(), adapter.InventoryPlanReq{
		HostKind:      adapter.HostAgy,
		HostConfigDir: cfg,
		WorktreeRoot:  repoDir,
		Cwd:           repoDir,
	}, &adapter.PlanBudget{MaxItems: 2048, MaxBytes: 2 * 1024 * 1024, Deadline: time.Now().Add(5 * time.Second)})
	if err != nil {
		t.Fatalf("PlanInventory: %v", err)
	}
	if !plan.SelectionsObserved {
		t.Fatal("expected SelectionsObserved == true")
	}

	gotAssets := make(map[string]adapter.PlannedAsset)
	for _, asset := range plan.Assets {
		if asset.RelPath == "." || asset.RelPath == "" {
			t.Fatalf("PlanInventory emitted directory placeholder asset: %+v", asset)
		}
		gotAssets[filepath.Join(asset.RootDir, asset.RelPath)] = asset
	}

	wantConcrete := map[string]struct {
		kind  adapter.AssetKind
		scope string
	}{
		globalRule:    {kind: adapter.AssetKindRule, scope: "global"},
		nestedRule:    {kind: adapter.AssetKindRule, scope: "global"},
		globalSkill:   {kind: adapter.AssetKindSkill, scope: "global"},
		repoSkill:     {kind: adapter.AssetKindSkill, scope: "repository"},
		repoRule:      {kind: adapter.AssetKindRule, scope: "repository"},
		manifestSkill: {kind: adapter.AssetKindSkill, scope: "repository"},
	}
	for absPath, want := range wantConcrete {
		got, ok := gotAssets[absPath]
		if !ok {
			t.Fatalf("missing concrete asset %s; got=%v", absPath, gotAssets)
		}
		if got.Kind != want.kind || got.Scope != want.scope || got.Optional {
			t.Fatalf("asset %s = %+v, want kind=%s scope=%s optional=false", absPath, got, want.kind, want.scope)
		}
	}
	for _, excluded := range []string{hiddenRule, blockedSkill} {
		if _, found := gotAssets[excluded]; found {
			t.Fatalf("excluded asset %s must not be emitted", excluded)
		}
	}

	// Symlinked rule file fails closed (SelectionsObserved = false) and is not emitted.
	outside := filepath.Join(base, "outside.md")
	write600(t, outside, []byte("# Outside\n"))
	symRule := filepath.Join(cfg, "rules", "link.md")
	if err := os.Symlink(outside, symRule); err != nil {
		t.Fatalf("symlink rule: %v", err)
	}
	symPlan, err := a.PlanInventory(context.Background(), adapter.InventoryPlanReq{
		HostKind:      adapter.HostAgy,
		HostConfigDir: cfg,
		WorktreeRoot:  repoDir,
		Cwd:           repoDir,
	}, &adapter.PlanBudget{MaxItems: 2048, MaxBytes: 2 * 1024 * 1024, Deadline: time.Now().Add(5 * time.Second)})
	if err != nil {
		t.Fatalf("PlanInventory with symlink rule: %v", err)
	}
	if symPlan.SelectionsObserved {
		t.Fatal("expected symlinked rule to force SelectionsObserved = false")
	}
	for _, asset := range symPlan.Assets {
		if filepath.Join(asset.RootDir, asset.RelPath) == symRule {
			t.Fatalf("symlinked rule %s must not be emitted", symRule)
		}
	}
}
