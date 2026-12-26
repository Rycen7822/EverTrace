package pi_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"evertrace/internal/adapter"
	"evertrace/internal/adapter/pi"
	"evertrace/internal/model"
)

func TestTrustStoreNearestAncestorNullInheritanceAndValidation(t *testing.T) {
	store, err := pi.ParseTrustStore([]byte(`{
		"/work": true,
		"/work/denied": false,
		"/work/inherited/": null,
		"/solo-null": null
	}`))
	if err != nil {
		t.Fatalf("ParseTrustStore: %v", err)
	}

	exact, err := store.Lookup("/work")
	if err != nil || exact.Decision != pi.TrustExplicitTrue || !exact.Decision.IsTrusted() || exact.MatchedPath != "/work" {
		t.Fatalf("exact lookup: %+v err=%v", exact, err)
	}
	child, err := store.Lookup("/work/repo/sub")
	if err != nil || child.Decision != pi.TrustExplicitTrue || child.MatchedPath != "/work" {
		t.Fatalf("child lookup: %+v err=%v", child, err)
	}
	denied, err := store.Lookup("/work/denied/nested")
	if err != nil || denied.Decision != pi.TrustExplicitFalse || denied.Decision.IsTrusted() || denied.MatchedPath != "/work/denied" {
		t.Fatalf("denied lookup: %+v err=%v", denied, err)
	}
	// Pi "Trust parent folder" writes parent=true and child=null; null defers to parent!
	inherited, err := store.Lookup("/work/inherited")
	if err != nil || inherited.Decision != pi.TrustExplicitTrue || !inherited.Decision.IsTrusted() || inherited.MatchedPath != "/work" {
		t.Fatalf("null inheritance lookup: %+v err=%v", inherited, err)
	}
	// Solo null with no decided ancestor stays ExplicitNull and untrusted.
	soloNull, err := store.Lookup("/solo-null/sub")
	if err != nil || soloNull.Decision != pi.TrustExplicitNull || soloNull.Decision.IsTrusted() || soloNull.MatchedPath != "/solo-null" {
		t.Fatalf("solo null lookup: %+v err=%v", soloNull, err)
	}
	absent, err := store.Lookup("/other/repo")
	if err != nil || absent.Decision != pi.TrustAbsent || absent.Decision.IsTrusted() || absent.MatchedPath != "" {
		t.Fatalf("absent lookup: %+v err=%v", absent, err)
	}

	// UTF-8 BOM tolerance.
	bomStore, err := pi.ParseTrustStore([]byte("\xef\xbb\xbf" + `{"/repo": true}`))
	if err != nil {
		t.Fatalf("BOM parse failed: %v", err)
	}
	if ev, err := bomStore.Lookup("/repo"); err != nil || !ev.Decision.IsTrusted() {
		t.Fatalf("BOM lookup: %+v err=%v", ev, err)
	}

	// Malformed or conflicting trust.json entries rejected.
	for _, bad := range [][]byte{
		[]byte(`[]`),
		[]byte(`{"/repo": "yes"}`),
		[]byte(`{"/repo": 1}`),
		[]byte(`{"relative/repo": true}`),
		[]byte(`{"/repo/../escape": true}`),
		[]byte(`{"/repo": true, "/repo/": false}`),
		[]byte(`{"/repo": true, "/repo/": null}`),
		[]byte(`{"/repo": true, "/repo": false}`),
		[]byte(`{invalid`),
	} {
		if _, err := pi.ParseTrustStore(bad); !errors.Is(err, pi.ErrTrustInvalidFormat) {
			t.Errorf("expected ErrTrustInvalidFormat for %s, got %v", bad, err)
		}
	}
	if _, err := store.Lookup("relative/path"); !errors.Is(err, pi.ErrTrustUnsafePath) {
		t.Fatalf("expected ErrTrustUnsafePath for relative lookup, got %v", err)
	}
	if _, err := store.Lookup("/repo/../other"); !errors.Is(err, pi.ErrTrustUnsafePath) {
		t.Fatalf("expected ErrTrustUnsafePath for traversal lookup, got %v", err)
	}
}

func TestReadTrustReturnsValidModelTrustEvidenceAndRejectsSymlinks(t *testing.T) {
	tmp := makePrivateTempDir(t)
	agent := filepath.Join(tmp, "agent")
	mkdirMode0700(t, agent)
	a := pi.New()
	ctx := context.Background()

	// Absent trust.json -> TrustUnknown.
	ev, err := a.ReadTrust(ctx, adapter.TrustRoots{
		HostConfigDir: agent,
		WorkspacePath: "/work/repo",
	})
	if err != nil || ev.Validate() != nil || ev.State != model.TrustUnknown || len(ev.EvidenceRefs) != 0 {
		t.Fatalf("absent ReadTrust: %+v err=%v", ev, err)
	}

	trustPath := filepath.Join(agent, "trust.json")
	writeFile0600(t, trustPath, []byte(`{
		"/work": true,
		"/work/denied": false,
		"/work/inherited": null,
		"/solo-null": null
	}`))

	cases := []struct {
		ws   string
		want model.TrustState
	}{
		{"/work/repo", model.TrustTrusted},
		{"/work/inherited/sub", model.TrustTrusted},
		{"/work/denied/sub", model.TrustUntrusted},
		{"/solo-null/sub", model.TrustUnknown},
		{"/elsewhere", model.TrustUnknown},
	}
	for _, tc := range cases {
		got, err := a.ReadTrust(ctx, adapter.TrustRoots{HostConfigDir: agent, WorkspacePath: tc.ws})
		if err != nil {
			t.Fatalf("ReadTrust(%s): %v", tc.ws, err)
		}
		if err := got.Validate(); err != nil {
			t.Fatalf("TrustEvidence.Validate(%s): %v", tc.ws, err)
		}
		if got.State != tc.want || got.HostKind != "pi" || len(got.ContentDigest) != 64 || len(got.EvidenceRefs) != 1 || !strings.HasPrefix(got.EvidenceRefs[0], "pi_trust:") {
			t.Fatalf("ReadTrust(%s) = %+v, want state=%s", tc.ws, got, tc.want)
		}
	}

	// Group/world-writable trust.json must be rejected.
	if err := os.Chmod(trustPath, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ReadTrust(ctx, adapter.TrustRoots{HostConfigDir: agent, WorkspacePath: "/work"}); !errors.Is(err, pi.ErrTrustUnsafePath) {
		t.Fatalf("expected ErrTrustUnsafePath for 0666 trust.json, got %v", err)
	}

	// Symlink trust.json must be rejected.
	_ = os.Remove(trustPath)
	outside := filepath.Join(tmp, "outside.json")
	writeFile0600(t, outside, []byte(`{"/work": true}`))
	if err := os.Symlink(outside, trustPath); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ReadTrust(ctx, adapter.TrustRoots{HostConfigDir: agent, WorkspacePath: "/work"}); !errors.Is(err, pi.ErrTrustUnsafePath) {
		t.Fatalf("expected ErrTrustUnsafePath for symlink trust.json, got %v", err)
	}
}

func TestPlanInventoryUntrustedSubdirShortCircuitsBeforeMalformedSettings(t *testing.T) {
	tmp := makePrivateTempDir(t)
	home := filepath.Join(tmp, "home")
	agent := filepath.Join(home, ".pi", "agent")
	repo := filepath.Join(tmp, "repo")
	untrustedSub := filepath.Join(repo, "untrusted")
	inheritedSub := filepath.Join(repo, "inherited")
	trustedSub := filepath.Join(repo, "sub")
	for _, d := range []string{home, filepath.Join(home, ".pi"), agent, repo, untrustedSub, inheritedSub, trustedSub} {
		mkdirMode0700(t, d)
	}

	trustJSON, _ := json.Marshal(map[string]any{
		repo:         true,
		untrustedSub: false,
		inheritedSub: nil,
	})
	writeFile0600(t, filepath.Join(agent, "trust.json"), trustJSON)
	writeFile0600(t, filepath.Join(agent, "settings.json"), []byte(`{"prompts":["-prompts/draft.md"]}`))

	// Deliberately malformed `.pi/settings.json` in BOTH untrusted subdir AND ancestor repo!
	writeFile0600(t, filepath.Join(untrustedSub, ".pi", "settings.json"), []byte(`{invalid`))
	writeFile0600(t, filepath.Join(repo, ".pi", "settings.json"), []byte(`{invalid`))
	writeFile0600(t, filepath.Join(untrustedSub, ".pi", "skills", "secret", "SKILL.md"), []byte("---\nname: secret\n---\n"))
	writeFile0600(t, filepath.Join(untrustedSub, ".pi", "APPEND_SYSTEM.md"), []byte("blocked\n"))
	writeFile0600(t, filepath.Join(untrustedSub, "CLAUDE.md"), []byte("allowed context doc\n"))

	// Valid settings in trustedSub and inheritedSub + concrete regular assets.
	writeFile0600(t, filepath.Join(trustedSub, ".pi", "settings.json"), []byte(`{"skills":["custom-skills"]}`))
	writeFile0600(t, filepath.Join(inheritedSub, ".pi", "settings.json"), []byte(`{"skills":["inherited-skills"]}`))

	skillDoc := []byte("---\nname: sample\ndescription: sample skill\n---\nInstructions.\n")
	writeFile0600(t, filepath.Join(trustedSub, ".pi", "skills", "deploy", "SKILL.md"), skillDoc)
	writeFile0600(t, filepath.Join(trustedSub, ".pi", "custom-skills", "extra", "SKILL.md"), skillDoc)
	writeFile0600(t, filepath.Join(trustedSub, ".pi", "prompts", "review.md"), []byte("review prompt\n"))
	writeFile0600(t, filepath.Join(trustedSub, ".pi", "extensions", "helper", "index.ts"), []byte("export default {}\n"))
	writeFile0600(t, filepath.Join(trustedSub, ".pi", "APPEND_SYSTEM.md"), []byte("trusted append\n"))
	writeFile0600(t, filepath.Join(repo, ".pi", "skills", "ancestor-ignored", "SKILL.md"), skillDoc)
	writeFile0600(t, filepath.Join(repo, ".agents", "skills", "repo-skill", "SKILL.md"), skillDoc)
	writeFile0600(t, filepath.Join(trustedSub, ".agents", "skills", "sub-skill", "SKILL.md"), skillDoc)
	writeFile0600(t, filepath.Join(inheritedSub, ".pi", "inherited-skills", "inh", "SKILL.md"), skillDoc)
	writeFile0600(t, filepath.Join(agent, "prompts", "draft.md"), []byte("excluded by global settings\n"))
	writeFile0600(t, filepath.Join(agent, "prompts", "keep.md"), []byte("kept prompt\n"))
	writeFile0600(t, filepath.Join(agent, "extensions", "evertrace", "index.ts"), []byte("managed evertrace extension\n"))

	a := pi.New()
	ctx := context.Background()

	// Case 1: Untrusted subdir (repo=true, untrusted=false) MUST short-circuit BEFORE
	// reading malformed `<untrustedSub>/.pi/settings.json`!
	untrustedPlan, err := a.PlanInventory(ctx, adapter.InventoryPlanReq{
		HostKind:      adapter.HostPi,
		HomeDir:       home,
		HostConfigDir: agent,
		WorktreeRoot:  repo,
		Cwd:           untrustedSub,
		// Even if caller passes repo-level TrustTrusted, trust.json cwd=false MUST gate!
		TrustEvidence: model.TrustEvidence{State: model.TrustTrusted},
	}, &adapter.PlanBudget{MaxItems: 128, Deadline: time.Now().Add(5 * time.Second)})
	if err != nil {
		t.Fatalf("PlanInventory on untrusted subdir MUST NOT fail on malformed .pi/settings.json, got: %v", err)
	}
	if !untrustedPlan.SelectionsObserved {
		t.Fatal("expected SelectionsObserved=true for untrusted subdir plan")
	}
	for _, asset := range untrustedPlan.Assets {
		full := filepath.Join(asset.RootDir, asset.RelPath)
		if asset.Scope != "global" && (strings.Contains(full, "/.pi/") || strings.Contains(full, "/.agents/")) {
			t.Fatalf("untrusted subdir plan must NOT scan repo .pi/ or .agents/: %+v", asset)
		}
	}
	for _, m := range untrustedPlan.MarkerProofs {
		if strings.Contains(m.Path, untrustedSub+"/.pi/settings.json") {
			t.Fatalf("untrusted subdir .pi/settings.json must not be in MarkerProofs: %+v", untrustedPlan.MarkerProofs)
		}
	}
	if len(untrustedPlan.Warnings) == 0 {
		t.Fatal("expected trust_gated_excluded warnings for untrusted subdir")
	}
	// Context doc CLAUDE.md in untrustedSub MUST still be planned.
	foundClaude := false
	for _, asset := range untrustedPlan.Assets {
		if asset.Kind == adapter.AssetKindContextDoc && asset.RootDir == untrustedSub && asset.RelPath == "CLAUDE.md" {
			foundClaude = true
		}
	}
	if !foundClaude {
		t.Fatalf("expected CLAUDE.md context doc to remain planned: %+v", untrustedPlan.Assets)
	}

	// Case 2: Trusted subdir (`cwd = repo/sub`, `repo = true`):
	//   - Reads ONLY `<cwd>/.pi/settings.json` (never ancestor malformed `<repo>/.pi/settings.json`!)
	//   - Enumerates concrete regular files under `<cwd>/.pi/{skills,prompts,extensions,custom-skills}` (NEVER `RelPath: "."`!)
	//   - Applies selector exclusions (`-prompts/draft.md`) and excludes managed EverTrace extension
	//   - NEVER includes `<repo>/.pi/*`
	//   - DOES walk ancestors `<repo>/.agents/skills` and `<cwd>/.agents/skills`.
	trustedPlan, err := a.PlanInventory(ctx, adapter.InventoryPlanReq{
		HostKind:      adapter.HostPi,
		HomeDir:       home,
		HostConfigDir: agent,
		WorktreeRoot:  repo,
		Cwd:           trustedSub,
	}, nil)
	if err != nil {
		t.Fatalf("PlanInventory on trusted subdir failed (must ignore ancestor malformed repo/.pi/settings.json): %v", err)
	}
	var hasDeploySkill, hasCustomSkills, hasSubPrompt, hasSubExt, hasSubAppend, hasRepoAgents, hasSubAgents, hasUserPrompt bool
	for _, asset := range trustedPlan.Assets {
		if asset.RelPath == "." {
			t.Fatalf("PlanInventory MUST NOT emit directory stub RelPath=\".\": %+v", asset)
		}
		if strings.HasPrefix(asset.RootDir, filepath.Join(repo, ".pi")) {
			t.Fatalf("trusted subdir plan must NOT scan ancestor repo/.pi: %+v", asset)
		}
		full := filepath.Join(asset.RootDir, asset.RelPath)
		if full == filepath.Join(agent, "prompts", "draft.md") {
			t.Fatalf("excluded global prompt draft.md must NOT be planned: %+v", asset)
		}
		if strings.Contains(full, filepath.Join(agent, "extensions", "evertrace")) {
			t.Fatalf("managed evertrace extension must NOT be planned: %+v", asset)
		}
		switch {
		case asset.Kind == adapter.AssetKindSkill && asset.RootDir == filepath.Join(trustedSub, ".pi", "skills") && asset.RelPath == "deploy/SKILL.md" && asset.Scope == "cwd":
			hasDeploySkill = true
		case asset.Kind == adapter.AssetKindSkill && asset.RootDir == filepath.Join(trustedSub, ".pi", "custom-skills") && asset.RelPath == "extra/SKILL.md" && asset.Scope == "cwd":
			hasCustomSkills = true
		case asset.Kind == adapter.AssetKindPrompt && asset.RootDir == filepath.Join(trustedSub, ".pi", "prompts") && asset.RelPath == "review.md" && asset.Scope == "cwd":
			hasSubPrompt = true
		case asset.Kind == adapter.AssetKindExtension && asset.RootDir == filepath.Join(trustedSub, ".pi", "extensions") && asset.RelPath == "helper/index.ts" && asset.Scope == "cwd":
			hasSubExt = true
		case asset.RootDir == filepath.Join(trustedSub, ".pi") && asset.RelPath == "APPEND_SYSTEM.md":
			hasSubAppend = true
		case asset.Kind == adapter.AssetKindSkill && asset.RootDir == filepath.Join(repo, ".agents", "skills") && asset.RelPath == "repo-skill/SKILL.md" && asset.Scope == "repository":
			hasRepoAgents = true
		case asset.Kind == adapter.AssetKindSkill && asset.RootDir == filepath.Join(trustedSub, ".agents", "skills") && asset.RelPath == "sub-skill/SKILL.md" && asset.Scope == "repository":
			hasSubAgents = true
		case asset.Kind == adapter.AssetKindPrompt && asset.RootDir == filepath.Join(agent, "prompts") && asset.RelPath == "keep.md" && asset.Scope == "global":
			hasUserPrompt = true
		}
	}
	if !hasDeploySkill || !hasCustomSkills || !hasSubPrompt || !hasSubExt || !hasSubAppend || !hasRepoAgents || !hasSubAgents || !hasUserPrompt {
		t.Fatalf("missing expected trusted subdir assets: deploy=%v custom=%v prompt=%v ext=%v append=%v repoAgents=%v subAgents=%v userPrompt=%v",
			hasDeploySkill, hasCustomSkills, hasSubPrompt, hasSubExt, hasSubAppend, hasRepoAgents, hasSubAgents, hasUserPrompt)
	}

	// Case 3: `null` ancestor inheritance (`repo = true`, `inheritedSub = null`) trusts inheritedSub!
	inheritedPlan, err := a.PlanInventory(ctx, adapter.InventoryPlanReq{
		HostKind:      adapter.HostPi,
		HomeDir:       home,
		HostConfigDir: agent,
		WorktreeRoot:  repo,
		Cwd:           inheritedSub,
	}, nil)
	if err != nil {
		t.Fatalf("PlanInventory on null-inherited subdir failed: %v", err)
	}
	foundInheritedExtra := false
	for _, asset := range inheritedPlan.Assets {
		if asset.RelPath == "." {
			t.Fatalf("inherited plan MUST NOT emit directory stub RelPath=\".\": %+v", asset)
		}
		if asset.RootDir == filepath.Join(inheritedSub, ".pi", "inherited-skills") && asset.RelPath == "inh/SKILL.md" {
			foundInheritedExtra = true
		}
	}
	if !foundInheritedExtra {
		t.Fatalf("expected null-inherited subdir to load .pi/inherited-skills/inh/SKILL.md: %+v", inheritedPlan.Assets)
	}

	// Case 4: DynamicCLIFlag fails closed (SelectionsObserved = false).
	dynPlan, err := a.PlanInventory(ctx, adapter.InventoryPlanReq{
		HostKind:       adapter.HostPi,
		HomeDir:        home,
		HostConfigDir:  agent,
		WorktreeRoot:   repo,
		Cwd:            trustedSub,
		DynamicCLIFlag: true,
	}, nil)
	if err != nil || dynPlan.SelectionsObserved {
		t.Fatalf("DynamicCLIFlag got observed=%v err=%v, want observed=false", dynPlan.SelectionsObserved, err)
	}

	// Case 5: Budget MaxItems, MaxBytes & expired deadline fail with ErrInventoryBudget.
	if _, err := a.PlanInventory(ctx, adapter.InventoryPlanReq{
		HostKind:      adapter.HostPi,
		HomeDir:       home,
		HostConfigDir: agent,
		WorktreeRoot:  repo,
		Cwd:           trustedSub,
	}, &adapter.PlanBudget{MaxItems: 2}); !errors.Is(err, pi.ErrInventoryBudget) {
		t.Fatalf("expected ErrInventoryBudget for tight MaxItems, got %v", err)
	}
	if _, err := a.PlanInventory(ctx, adapter.InventoryPlanReq{
		HostKind:      adapter.HostPi,
		HomeDir:       home,
		HostConfigDir: agent,
		WorktreeRoot:  repo,
		Cwd:           trustedSub,
	}, &adapter.PlanBudget{MaxBytes: 10}); !errors.Is(err, pi.ErrInventoryBudget) {
		t.Fatalf("expected ErrInventoryBudget for tight MaxBytes, got %v", err)
	}
	if _, err := a.PlanInventory(ctx, adapter.InventoryPlanReq{
		HostKind:      adapter.HostPi,
		HomeDir:       home,
		HostConfigDir: agent,
		WorktreeRoot:  repo,
		Cwd:           trustedSub,
	}, &adapter.PlanBudget{Deadline: time.Now().Add(-time.Second)}); !errors.Is(err, pi.ErrInventoryBudget) {
		t.Fatalf("expected ErrInventoryBudget for expired deadline, got %v", err)
	}

	// Case 6: Solo null (no trusted parent) and absent trust.json BOTH short-circuit
	// BEFORE reading malformed `<cwd>/.pi/settings.json`.
	soloNullRepo := filepath.Join(tmp, "solo-null-repo")
	mkdirMode0700(t, soloNullRepo)
	writeFile0600(t, filepath.Join(soloNullRepo, ".pi", "settings.json"), []byte(`{invalid`))
	soloTrustJSON, _ := json.Marshal(map[string]any{soloNullRepo: nil})
	writeFile0600(t, filepath.Join(agent, "trust.json"), soloTrustJSON)
	if soloPlan, err := a.PlanInventory(ctx, adapter.InventoryPlanReq{
		HostKind:      adapter.HostPi,
		HomeDir:       home,
		HostConfigDir: agent,
		WorktreeRoot:  soloNullRepo,
		Cwd:           soloNullRepo,
	}, nil); err != nil || len(soloPlan.Warnings) == 0 {
		t.Fatalf("solo null must short-circuit before malformed settings.json: plan=%+v err=%v", soloPlan, err)
	}
	_ = os.Remove(filepath.Join(agent, "trust.json"))
	if absentPlan, err := a.PlanInventory(ctx, adapter.InventoryPlanReq{
		HostKind:      adapter.HostPi,
		HomeDir:       home,
		HostConfigDir: agent,
		WorktreeRoot:  soloNullRepo,
		Cwd:           soloNullRepo,
	}, nil); err != nil || len(absentPlan.Warnings) == 0 {
		t.Fatalf("absent trust.json must short-circuit before malformed settings.json: plan=%+v err=%v", absentPlan, err)
	}

	// Case 7: Confined no-follow walk fails closed on symlinks inside allowed roots and on >6 skill depth.
	symRepo := filepath.Join(tmp, "sym-repo")
	mkdirMode0700(t, symRepo)
	symTrustJSON, _ := json.Marshal(map[string]any{symRepo: true})
	writeFile0600(t, filepath.Join(agent, "trust.json"), symTrustJSON)
	outside := filepath.Join(tmp, "outside-secret.md")
	writeFile0600(t, outside, skillDoc)
	mkdirMode0700(t, filepath.Join(symRepo, ".pi", "skills", "escaped"))
	if err := os.Symlink(outside, filepath.Join(symRepo, ".pi", "skills", "escaped", "SKILL.md")); err != nil {
		t.Fatal(err)
	}
	if _, err := a.PlanInventory(ctx, adapter.InventoryPlanReq{
		HostKind:      adapter.HostPi,
		HomeDir:       home,
		HostConfigDir: agent,
		WorktreeRoot:  symRepo,
		Cwd:           symRepo,
	}, nil); !errors.Is(err, pi.ErrInventoryParse) {
		t.Fatalf("expected ErrInventoryParse for symlinked SKILL.md, got %v", err)
	}

	deepRepo := filepath.Join(tmp, "deep-repo")
	mkdirMode0700(t, deepRepo)
	deepTrustJSON, _ := json.Marshal(map[string]any{deepRepo: true})
	writeFile0600(t, filepath.Join(agent, "trust.json"), deepTrustJSON)
	writeFile0600(t, filepath.Join(deepRepo, ".pi", "skills", "a", "b", "c", "d", "e", "f", "g", "SKILL.md"), skillDoc)
	if _, err := a.PlanInventory(ctx, adapter.InventoryPlanReq{
		HostKind:      adapter.HostPi,
		HomeDir:       home,
		HostConfigDir: agent,
		WorktreeRoot:  deepRepo,
		Cwd:           deepRepo,
	}, nil); !errors.Is(err, pi.ErrInventoryBudget) {
		t.Fatalf("expected ErrInventoryBudget for skill depth > 6, got %v", err)
	}
}

func TestSettingsSelectorsGlobPrecedenceScopeIsolationAndFlags(t *testing.T) {
	home := "/home/u"
	agent := "/home/u/.pi/agent"
	repo := "/work/repo"

	// Override precedence: !pattern -> +exact -> -exact; packages -> Observed=false.
	layer, err := pi.ParseSettingsLayer([]byte(`{
		"skills": ["!skills/wip/*", "+skills/wip/keep/SKILL.md", "-skills/off/SKILL.md", "./extra-skills"],
		"prompts": ["-prompts/draft.md"],
		"extensions": ["-builtin:mcp", "-extensions/noisy.ts"]
	}`), agent, home)
	if err != nil || !layer.Observed {
		t.Fatalf("ParseSettingsLayer: %+v err=%v", layer, err)
	}
	if len(layer.Skills.ExtraPaths) != 1 || layer.Skills.ExtraPaths[0] != agent+"/extra-skills" {
		t.Fatalf("extra paths = %v", layer.Skills.ExtraPaths)
	}
	if layer.Skills.PathEnabled(agent+"/skills/wip/drop/SKILL.md", agent) {
		t.Fatal("wip/drop should be excluded")
	}
	if !layer.Skills.PathEnabled(agent+"/skills/wip/keep/SKILL.md", agent) {
		t.Fatal("wip/keep should be force-included")
	}
	if layer.Skills.PathEnabled(agent+"/skills/off/SKILL.md", agent) {
		t.Fatal("off should be force-excluded")
	}

	// Packages mark layer unobserved.
	pkgLayer, err := pi.ParseSettingsLayer([]byte(`{"packages":["npm:@acme/pi-pack"]}`), agent, home)
	if err != nil || !pkgLayer.HasPackages || pkgLayer.Observed {
		t.Fatalf("packages layer: %+v err=%v", pkgLayer, err)
	}

	// Global vs project isolation + EverTrace managed extension exclusion.
	globalAllOff, _ := pi.ParseSettingsLayer([]byte(`{"skills":["!**"]}`), agent, home)
	projKeep, _ := pi.ParseSettingsLayer([]byte(`{"skills":["+skills/user-keep/SKILL.md"]}`), repo+"/.pi", home)
	sel := pi.NewSourceSelection(
		&globalAllOff,
		&projKeep,
		pi.ProjectTrustEvidence{Decision: pi.TrustExplicitTrue, MatchedPath: repo},
		pi.ResourceFlags{SelectionsObserved: true},
	)
	if sel.AssetEnabled(pi.InventoryScopeUser, pi.ResourceSkills, agent+"/skills/user-keep/SKILL.md", agent, agent) {
		t.Fatal("project +include must not revive globally excluded user skill")
	}
	if !sel.AssetEnabled(pi.InventoryScopeRepository, pi.ResourceSkills, repo+"/.pi/skills/proj/SKILL.md", repo+"/.pi", agent) {
		t.Fatal("global !** must not hide trusted project skill")
	}
	if sel.AssetEnabled(pi.InventoryScopeUser, pi.ResourceExtensions, agent+"/extensions/evertrace/index.ts", agent, agent) {
		t.Fatal("managed evertrace extension must always be excluded")
	}
	if !sel.AssetEnabled(pi.InventoryScopeUser, pi.ResourceExtensions, agent+"/extensions/evertrace-custom/index.ts", agent, agent) {
		t.Fatal("evertrace-custom extension must NOT be excluded")
	}

	// Minimatch glob semantics and unsupported fail-closed patterns.
	if !pi.GlobMatch("skills/[ab]*/SKILL.md", "skills/alpha/SKILL.md") ||
		pi.GlobMatch("skills/[ab]*/SKILL.md", "skills/charlie/SKILL.md") ||
		pi.GlobMatch("skills/*/SKILL.md", "skills/group/alpha/SKILL.md") ||
		!pi.GlobMatch("skills/**/SKILL.md", "skills/group/alpha/SKILL.md") ||
		pi.GlobMatch("skills/**/SKILL.md", "skills/.hidden/SKILL.md") {
		t.Fatal("GlobMatch semantics mismatch")
	}
	for _, unsup := range []string{
		`{"skills":["!skills/{a,b}/SKILL.md"]}`,
		`{"skills":["!skills/+(a|b)/SKILL.md"]}`,
		`{"skills":["!skills/a\\*b/SKILL.md"]}`,
		`{"skills":["!skills/a**b/SKILL.md"]}`,
		`{"skills":["!skills/[unclosed/SKILL.md"]}`,
	} {
		p, err := pi.ParseSettingsLayer([]byte(unsup), agent, home)
		if err != nil || p.Observed {
			t.Errorf("unsupported glob %s expected Observed=false, got (%+v, %v)", unsup, p, err)
		}
	}

	// CLI flag observer.
	clean := pi.ParseHostArgs([]string{"pi", "--no-skills", "-np", "-nc", "--", "--extension", "prompt-text"})
	if !clean.NoSkills || !clean.NoPrompts || clean.NoExtensions || !clean.NoContextFiles || !clean.SelectionsObserved {
		t.Fatalf("clean flags = %+v", clean)
	}
	dyn := pi.ParseHostArgs([]string{"pi", "--extension", "/tmp/custom.ts"})
	if dyn.SelectionsObserved {
		t.Fatalf("dynamic flag must mark SelectionsObserved=false: %+v", dyn)
	}
}
