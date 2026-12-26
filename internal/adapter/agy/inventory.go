package agy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"evertrace/internal/adapter"
	"evertrace/internal/hostwire"
	"evertrace/internal/security"

	"golang.org/x/sys/unix"
)

const (
	agyGlobalConfigFile    = "config.json"
	agyPluginManifestFile  = "plugin.json"
	agySkillsManifestFile  = "skills.json"
	agyPluginsManifestFile = "plugins.json"
	agyRulesManifestFile   = "rules.json"

	maxManifestBytes     int64 = 256 * 1024
	maxManifestEntries         = 64
	maxPluginsPerDir           = 128
	maxSkillSubtreeDepth       = 6
	maxAncestorDepth           = 128
	maxPluginIDRunes           = 256
)

var (
	agyContextFilenames    = [2]string{"GEMINI.md", "AGENTS.md"}
	agyWorkspaceAgentDirs  = [4]string{".agents", ".agent", "_agents", "_agent"}
	altPluginDirs          = [2]string{".antigravity-plugin", ".gemini-plugin"}
	disallowedManifestURLs = []string{"http:", "https:", "git:", "ssh:", "npm:", "github:", "file:"}
)

var (
	ErrPlanInvalid = errors.New("agy: invalid inventory plan request")
	ErrPlanBudget  = fmt.Errorf("%w: agy inventory planning budget exhausted", adapter.ErrInventoryBudget)
)

// IsSkippedScanEntryName reports whether an entry name is skipped during AGY
// manifest planning and directory scanning (hidden dot-entries and `node_modules`).
func IsSkippedScanEntryName(name string) bool {
	return strings.HasPrefix(name, ".") || name == "node_modules"
}

// IsEvertracePluginDir reports whether path lies inside `<configDir>/plugins/evertrace`.
func IsEvertracePluginDir(path, configDir string) bool {
	target := filepath.Join(configDir, "plugins", PluginName)
	return path == target || strings.HasPrefix(path, target+"/")
}

// ResourceKind distinguishes AGY rule/skill directory scanning modes.
type ResourceKind uint8

const (
	ResourceRules ResourceKind = iota + 1
	// ResourceSkills checks immediate `<root>/<skill>/SKILL.md` children.
	ResourceSkills
	// ResourceManifestSkills recursively discovers `SKILL.md` up to depth 6.
	ResourceManifestSkills
)

// AssetRootDescriptor identifies one bounded AGY customization directory root.
type AssetRootDescriptor struct {
	Scope        string // "global" | "repository" | "plugin:<id>"
	PluginID     string
	AssetKind    adapter.AssetKind
	ResourceKind ResourceKind
	Root         string
}

// ScopedFile pairs a scope label (`"global"`, `"repository"`, or `"plugin:<id>"`)
// with a canonical absolute file path.
type ScopedFile struct {
	Scope    string
	PluginID string
	Path     string
}

// InspectedPath records a path inspected during inventory planning together
// with its observed FileIdentity (nil when absent) for TOCTOU proof verification.
type InspectedPath struct {
	Path     string
	Identity *security.FileIdentity
}

// DetailedAssetPlan is the complete AGY finite inventory plan matching
// `evertrace-agy/src/inventory/mod.rs::AgyFiniteAssetPlan`.
type DetailedAssetPlan struct {
	GeminiDir          string
	ConfigDir          string
	InstructionFiles   []ScopedFile
	SkillFiles         []ScopedFile
	Roots              []AssetRootDescriptor
	ExcludedPluginDirs []string
	PluginDirScopes    map[string]string // dir -> plugin_id
	InspectedFiles     []InspectedPath
	InspectedDirs      []InspectedPath
	SelectionsObserved bool
}

// PlanInventory implements adapter.TrustInventoryAdapter by running the
// bounded AGY finite asset planner and projecting it into adapter.FiniteAssetPlan.
func (a *Adapter) PlanInventory(
	ctx context.Context,
	req adapter.InventoryPlanReq,
	budget *adapter.PlanBudget,
) (adapter.FiniteAssetPlan, error) {
	if ctx != nil && ctx.Err() != nil {
		return adapter.FiniteAssetPlan{}, ErrPlanBudget
	}
	configDir := req.HostConfigDir
	if configDir == "" && req.HomeDir != "" {
		gemini, err := GeminiDirFromEnv(req.HomeDir, "")
		if err != nil {
			return adapter.FiniteAssetPlan{}, ErrPlanInvalid
		}
		configDir = filepath.Join(gemini, "config")
	}

	hasItemCap := budget != nil && budget.MaxItems > 0
	hasByteCap := budget != nil && budget.MaxBytes > 0
	detailed, err := BuildFiniteAssetPlan(ctx, configDir, req.WorktreeRoot, req.Cwd, budget)
	if err != nil {
		return adapter.FiniteAssetPlan{}, err
	}
	if req.DynamicCLIFlag {
		detailed.SelectionsObserved = false
	}

	b := initPlanBudget(budget)
	if hasItemCap {
		b.remainingItems = budget.MaxItems
	}
	if hasByteCap {
		b.remainingBytes = budget.MaxBytes
	}
	plan, err := projectToAdapterPlan(ctx, detailed, req.WorktreeRoot, &b)
	if err != nil {
		return adapter.FiniteAssetPlan{}, err
	}
	writeBackPlanBudget(budget, b)
	return plan, nil
}

// BuildFiniteAssetPlan runs the full bounded AGY customization planner and
// returns the rich DetailedAssetPlan (including TOCTOU inspected files/dirs,
// excluded_plugin_dirs, and plugin_dir_scopes).
func BuildFiniteAssetPlan(
	ctx context.Context,
	configDir, worktreeRoot, cwd string,
	budget *adapter.PlanBudget,
) (DetailedAssetPlan, error) {
	b := initPlanBudget(budget)
	detailed, err := buildFiniteAssetPlan(ctx, configDir, worktreeRoot, cwd, &b)
	if err != nil {
		return DetailedAssetPlan{}, err
	}
	writeBackPlanBudget(budget, b)
	return detailed, nil
}

func initPlanBudget(budget *adapter.PlanBudget) planBudgetState {
	b := planBudgetState{
		remainingItems: 8192,
		remainingBytes: 32 * 1024 * 1024,
	}
	if budget != nil {
		if budget.MaxItems > 0 {
			b.remainingItems = budget.MaxItems
		}
		if budget.MaxBytes > 0 {
			b.remainingBytes = budget.MaxBytes
		}
		b.deadline = budget.Deadline
	}
	return b
}

func writeBackPlanBudget(budget *adapter.PlanBudget, b planBudgetState) {
	if budget == nil {
		return
	}
	if budget.MaxItems > 0 {
		budget.MaxItems = b.remainingItems
	}
	if budget.MaxBytes > 0 {
		budget.MaxBytes = b.remainingBytes
	}
}

type assetDedupKey struct {
	kind    adapter.AssetKind
	absPath string
}

func toAdapterScope(scope string) string {
	if scope == "global" || strings.HasPrefix(scope, "plugin:") {
		return "global"
	}
	return "repository"
}

func isExcludedPluginPath(path string, excluded []string) bool {
	for _, ex := range excluded {
		if path == ex || strings.HasPrefix(path, ex+"/") {
			return true
		}
	}
	return false
}

func projectToAdapterPlan(
	ctx context.Context,
	d DetailedAssetPlan,
	worktreeRoot string,
	b *planBudgetState,
) (adapter.FiniteAssetPlan, error) {
	plan := adapter.FiniteAssetPlan{
		HostKind:           adapter.HostAgy,
		SelectionsObserved: d.SelectionsObserved,
		Assets:             make([]adapter.PlannedAsset, 0, len(d.InstructionFiles)+len(d.SkillFiles)+len(d.Roots)),
		MarkerProofs:       make([]adapter.MarkerProofSpec, 0, len(d.InspectedFiles)+len(d.InspectedDirs)+len(d.Roots)+1),
	}
	seenAssets := make(map[assetDedupKey]struct{}, len(d.InstructionFiles)+len(d.SkillFiles))
	seenProofs := make(map[string]struct{}, len(d.InspectedFiles)+len(d.InspectedDirs)+len(d.Roots)+1)
	addProof := func(path string, devInoOnly bool) {
		if _, dup := seenProofs[path]; dup {
			return
		}
		seenProofs[path] = struct{}{}
		plan.MarkerProofs = append(plan.MarkerProofs, adapter.MarkerProofSpec{
			Path:       path,
			DevInoOnly: devInoOnly,
		})
	}
	addAsset := func(asset adapter.PlannedAsset) {
		key := assetDedupKey{kind: asset.Kind, absPath: filepath.Join(asset.RootDir, asset.RelPath)}
		if _, dup := seenAssets[key]; dup {
			return
		}
		seenAssets[key] = struct{}{}
		plan.Assets = append(plan.Assets, asset)
	}

	for _, f := range d.InstructionFiles {
		addAsset(adapter.PlannedAsset{
			Kind:     adapter.AssetKindContextDoc,
			RootDir:  filepath.Dir(f.Path),
			RelPath:  filepath.Base(f.Path),
			Scope:    toAdapterScope(f.Scope),
			Optional: true,
		})
	}
	for _, f := range d.SkillFiles {
		addAsset(adapter.PlannedAsset{
			Kind:     adapter.AssetKindSkill,
			RootDir:  filepath.Dir(f.Path),
			RelPath:  filepath.Base(f.Path),
			Scope:    toAdapterScope(f.Scope),
			Optional: false,
		})
	}

	allowedUIDs := []uint32{currentUID()}
	walkCtx := ctx
	if walkCtx == nil {
		walkCtx = context.Background()
	}
	var cancel context.CancelFunc
	if !b.deadline.IsZero() {
		walkCtx, cancel = context.WithDeadline(walkCtx, b.deadline)
		defer cancel()
	}

	for _, r := range d.Roots {
		if err := b.checkTime(walkCtx); err != nil {
			return adapter.FiniteAssetPlan{}, err
		}
		if isExcludedPluginPath(r.Root, d.ExcludedPluginDirs) {
			continue
		}
		if _, err := safeCheckDir(r.Root, allowedUIDs); err != nil {
			if errors.Is(err, errSafeNotFound) {
				addProof(r.Root, false)
			} else {
				plan.SelectionsObserved = false
			}
			continue
		}
		addProof(r.Root, false)

		root, err := security.OpenExternalSource(r.Root)
		if err != nil {
			plan.SelectionsObserved = false
			continue
		}
		walkErr := walkRootAssets(walkCtx, root, r, d, b, &plan, addAsset)
		_ = root.Close()
		if walkErr != nil {
			return adapter.FiniteAssetPlan{}, walkErr
		}
	}

	if worktreeRoot != "" {
		if normWT, ok := hostwire.NormalizeLexicalAbsolute(worktreeRoot); ok {
			addProof(filepath.Join(normWT, ".git"), true)
		}
	}
	for _, f := range d.InspectedFiles {
		addProof(f.Path, false)
	}
	for _, dir := range d.InspectedDirs {
		addProof(dir.Path, false)
	}
	return plan, nil
}

func walkRootAssets(
	ctx context.Context,
	root *security.ConfinedRoot,
	r AssetRootDescriptor,
	d DetailedAssetPlan,
	b *planBudgetState,
	plan *adapter.FiniteAssetPlan,
	addAsset func(adapter.PlannedAsset),
) error {
	effectiveScope := func(absDir string) string {
		scope := r.Scope
		if r.ResourceKind == ResourceManifestSkills && len(d.PluginDirScopes) > 0 {
			for cur := absDir; ; {
				if pid, ok := d.PluginDirScopes[cur]; ok {
					scope = "plugin:" + pid
					break
				}
				if cur == r.Root || cur == "/" {
					break
				}
				parent := filepath.Dir(cur)
				if parent == cur {
					break
				}
				cur = parent
			}
		}
		return toAdapterScope(scope)
	}

	include := func(name string) bool { return !IsSkippedScanEntryName(name) }
	type walkFrame struct {
		rel   string
		depth int
	}
	stack := []walkFrame{{rel: "", depth: 0}}

	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		var childDirs []string
		after := ""
		for {
			if err := b.checkTime(ctx); err != nil {
				return err
			}
			winLimit := min(256, max(1, b.remainingItems))
			entries, hasMore, err := root.ListDirectoryWindow(ctx, cur.rel, after, winLimit, include)
			if err != nil {
				if errors.Is(err, security.ErrDeadline) {
					return ErrPlanBudget
				}
				plan.SelectionsObserved = false
				return nil
			}
			for _, e := range entries {
				if err := b.consumeItem(ctx); err != nil {
					return err
				}
				childRel := e.Name
				if cur.rel != "" {
					childRel = cur.rel + "/" + e.Name
				}
				childAbs := filepath.Join(r.Root, childRel)
				if isExcludedPluginPath(childAbs, d.ExcludedPluginDirs) {
					continue
				}
				if !utf8.ValidString(e.Name) || e.Type == security.EntryUnsupported {
					plan.SelectionsObserved = false
					continue
				}
				switch r.ResourceKind {
				case ResourceRules:
					switch e.Type {
					case security.EntryFile:
						if err := b.consumeBytes(e.Identity.Size); err != nil {
							return err
						}
						addAsset(adapter.PlannedAsset{
							Kind:     adapter.AssetKindRule,
							RootDir:  r.Root,
							RelPath:  childRel,
							Scope:    effectiveScope(filepath.Dir(childAbs)),
							Optional: false,
						})
					case security.EntryDirectory:
						if cur.depth >= maxSkillSubtreeDepth {
							return ErrPlanBudget
						}
						childDirs = append(childDirs, childRel)
					}
				case ResourceSkills:
					if e.Type != security.EntryDirectory {
						continue
					}
					if err := b.consumeItem(ctx); err != nil {
						return err
					}
					skillRel := childRel + "/SKILL.md"
					id, pErr := root.ProbeRegularFile(ctx, skillRel)
					if pErr != nil {
						if errors.Is(pErr, security.ErrDeadline) {
							return ErrPlanBudget
						}
						plan.SelectionsObserved = false
						continue
					}
					if id != nil {
						if err := b.consumeBytes(id.Size); err != nil {
							return err
						}
						addAsset(adapter.PlannedAsset{
							Kind:     adapter.AssetKindSkill,
							RootDir:  r.Root,
							RelPath:  skillRel,
							Scope:    effectiveScope(childAbs),
							Optional: false,
						})
					}
				case ResourceManifestSkills:
					switch e.Type {
					case security.EntryFile:
						if e.Name != "SKILL.md" {
							continue
						}
						if err := b.consumeBytes(e.Identity.Size); err != nil {
							return err
						}
						addAsset(adapter.PlannedAsset{
							Kind:     adapter.AssetKindSkill,
							RootDir:  r.Root,
							RelPath:  childRel,
							Scope:    effectiveScope(filepath.Dir(childAbs)),
							Optional: false,
						})
					case security.EntryDirectory:
						if cur.depth >= maxSkillSubtreeDepth {
							return ErrPlanBudget
						}
						childDirs = append(childDirs, childRel)
					}
				}
			}
			if !hasMore || len(entries) == 0 {
				break
			}
			after = entries[len(entries)-1].Name
		}

		for i := len(childDirs) - 1; i >= 0; i-- {
			stack = append(stack, walkFrame{rel: childDirs[i], depth: cur.depth + 1})
		}
	}
	return nil
}

type planBudgetState struct {
	remainingItems int
	remainingBytes int64
	deadline       time.Time
}

func (b *planBudgetState) checkTime(ctx context.Context) error {
	if ctx != nil && ctx.Err() != nil {
		return ErrPlanBudget
	}
	if !b.deadline.IsZero() && !time.Now().Before(b.deadline) {
		return ErrPlanBudget
	}
	return nil
}

func (b *planBudgetState) consumeItem(ctx context.Context) error {
	if err := b.checkTime(ctx); err != nil {
		return err
	}
	if b.remainingItems <= 0 {
		return ErrPlanBudget
	}
	b.remainingItems--
	return nil
}

func (b *planBudgetState) consumeBytes(n int64) error {
	if n > b.remainingBytes {
		return ErrPlanBudget
	}
	b.remainingBytes -= n
	return nil
}

type globalPluginConfig struct {
	plugins map[string]bool
}

func parseGlobalPluginConfig(raw []byte) (globalPluginConfig, bool) {
	obj, ok := parseJSONObjectBytes(raw)
	if !ok {
		return globalPluginConfig{}, false
	}
	cfg := globalPluginConfig{plugins: make(map[string]bool)}
	rawPlugins, exists := obj["plugins"]
	if !exists {
		return cfg, true
	}
	pluginsObj, ok := parseJSONObjectBytes(rawPlugins)
	if !ok || len(pluginsObj) > maxPluginsPerDir*2 {
		return globalPluginConfig{}, false
	}
	for dirName, entryRaw := range pluginsObj {
		if !validPluginID(dirName) {
			return globalPluginConfig{}, false
		}
		entryObj, ok := parseJSONObjectBytes(entryRaw)
		if !ok {
			return globalPluginConfig{}, false
		}
		if enRaw, hasEn := entryObj["enabled"]; hasEn {
			var enabled bool
			if err := json.Unmarshal(enRaw, &enabled); err != nil {
				return globalPluginConfig{}, false
			}
			cfg.plugins[dirName] = enabled
		}
	}
	return cfg, true
}

func (c globalPluginConfig) enabledOverride(dirName string) (bool, bool) {
	v, ok := c.plugins[dirName]
	return v, ok
}

type pluginManifest struct {
	name     string
	hasName  bool
	disabled bool
}

func parsePluginManifest(raw []byte) (pluginManifest, bool) {
	obj, ok := parseJSONObjectBytes(raw)
	if !ok {
		return pluginManifest{}, false
	}
	var m pluginManifest
	if rawName, exists := obj["name"]; exists {
		var name string
		if err := json.Unmarshal(rawName, &name); err != nil || !validPluginID(name) {
			return pluginManifest{}, false
		}
		m.name = name
		m.hasName = true
	}
	if rawDis, exists := obj["disabled"]; exists {
		var disabled bool
		if err := json.Unmarshal(rawDis, &disabled); err != nil {
			return pluginManifest{}, false
		}
		m.disabled = disabled
	}
	return m, true
}

func (m pluginManifest) isEnabled(dirName string, global globalPluginConfig) bool {
	if dirName == PluginName || (m.hasName && m.name == PluginName) {
		return false
	}
	if override, ok := global.enabledOverride(dirName); ok {
		return override
	}
	return !m.disabled
}

type pathManifestSelection struct {
	paths    []string
	observed bool
}

func parsePathManifest(raw []byte, baseDir, boundaryRoot string) (pathManifestSelection, bool) {
	baseNorm, ok1 := hostwire.NormalizeLexicalAbsolute(baseDir)
	boundNorm, ok2 := hostwire.NormalizeLexicalAbsolute(boundaryRoot)
	if !ok1 || !ok2 || !hostwire.PathHasPrefix(baseNorm, boundNorm) {
		return pathManifestSelection{}, false
	}
	obj, ok := parseJSONObjectBytes(raw)
	if !ok {
		return pathManifestSelection{}, false
	}
	sel := pathManifestSelection{observed: true}

	for _, key := range []string{"inherits", "exclude", "include_only"} {
		if v, exists := obj[key]; exists {
			var arr []json.RawMessage
			if err := json.Unmarshal(v, &arr); err != nil {
				return pathManifestSelection{}, false
			}
			if len(arr) > 0 {
				sel.observed = false
			}
		}
	}

	if rawEntries, exists := obj["entries"]; exists {
		var entries []json.RawMessage
		if err := json.Unmarshal(rawEntries, &entries); err != nil || len(entries) > maxManifestEntries {
			return pathManifestSelection{}, false
		}
		for _, entryRaw := range entries {
			entryObj, ok := parseJSONObjectBytes(entryRaw)
			if !ok {
				return pathManifestSelection{}, false
			}
			for _, fKey := range []string{"include_only", "exclude"} {
				if v, has := entryObj[fKey]; has {
					var arr []json.RawMessage
					if err := json.Unmarshal(v, &arr); err != nil {
						return pathManifestSelection{}, false
					}
					if len(arr) > 0 {
						sel.observed = false
					}
				}
			}
			rawPathVal, hasPath := entryObj["path"]
			if !hasPath {
				return pathManifestSelection{}, false
			}
			var rawPath string
			if err := json.Unmarshal(rawPathVal, &rawPath); err != nil {
				return pathManifestSelection{}, false
			}
			if rawPath == "" || len(rawPath) > 1024 || hasControlRune(rawPath) {
				return pathManifestSelection{}, false
			}
			if resolved, ok := resolveBoundedManifestPath(rawPath, baseNorm, boundNorm); ok {
				if !slices.Contains(sel.paths, resolved) {
					sel.paths = append(sel.paths, resolved)
				}
			} else {
				sel.observed = false
			}
		}
	}
	return sel, true
}

func resolveBoundedManifestPath(raw, baseDir, boundaryRoot string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" ||
		strings.HasPrefix(trimmed, "/") ||
		trimmed == "~" ||
		strings.HasPrefix(trimmed, "~/") ||
		strings.ContainsAny(trimmed, `\*?[{`) {
		return "", false
	}
	for _, prefix := range disallowedManifestURLs {
		if strings.HasPrefix(trimmed, prefix) {
			return "", false
		}
	}
	var relParts []string
	for _, seg := range strings.Split(trimmed, "/") {
		switch seg {
		case "", ".":
			continue
		case "..":
			return "", false
		default:
			relParts = append(relParts, seg)
		}
	}
	if len(relParts) == 0 {
		return "", false
	}
	joined := filepath.Join(append([]string{baseDir}, relParts...)...)
	norm, ok := hostwire.NormalizeLexicalAbsolute(joined)
	if !ok || !hostwire.PathHasPrefix(norm, boundaryRoot) {
		return "", false
	}
	return norm, true
}

type pluginBoundaryKind uint8

const (
	boundaryNotPlugin pluginBoundaryKind = iota
	boundaryEnabled
	boundaryExcludedWithManifest
	boundaryExcludedNoManifest
	boundaryInvalid
)

type agyPlanBuilder struct {
	ctx         context.Context
	allowedUIDs []uint32
	globalCfg   globalPluginConfig
	plan        DetailedAssetPlan
	budget      *planBudgetState
}

func buildFiniteAssetPlan(
	ctx context.Context,
	configDir, worktreeRoot, cwd string,
	budget *planBudgetState,
) (DetailedAssetPlan, error) {
	if err := budget.checkTime(ctx); err != nil {
		return DetailedAssetPlan{}, err
	}
	cfgNorm, ok1 := hostwire.NormalizeLexicalAbsolute(configDir)
	wtNorm, ok2 := hostwire.NormalizeLexicalAbsolute(worktreeRoot)
	cwdNorm, ok3 := hostwire.NormalizeLexicalAbsolute(cwd)
	if !ok1 || !ok2 || !ok3 || !hostwire.PathHasPrefix(cwdNorm, wtNorm) {
		return DetailedAssetPlan{}, ErrPlanInvalid
	}
	geminiDir := filepath.Dir(cfgNorm)
	if geminiDir == "/" || geminiDir == cfgNorm || filepath.Base(geminiDir) == "" {
		return DetailedAssetPlan{}, ErrPlanInvalid
	}

	var ancestorDirs []string
	cur := cwdNorm
	for {
		ancestorDirs = append(ancestorDirs, cur)
		if len(ancestorDirs) > maxAncestorDepth {
			return DetailedAssetPlan{}, ErrPlanInvalid
		}
		if cur == wtNorm {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return DetailedAssetPlan{}, ErrPlanInvalid
		}
		cur = parent
	}
	slices.Reverse(ancestorDirs)

	b := &agyPlanBuilder{
		ctx:         ctx,
		allowedUIDs: []uint32{currentUID()},
		globalCfg:   globalPluginConfig{plugins: make(map[string]bool)},
		plan: DetailedAssetPlan{
			GeminiDir:          geminiDir,
			ConfigDir:          cfgNorm,
			ExcludedPluginDirs: []string{filepath.Join(cfgNorm, "plugins", PluginName)},
			PluginDirScopes:    make(map[string]string),
			SelectionsObserved: true,
		},
		budget: budget,
	}

	realCfgAnc, err := ancestorsAreRealDirs(cfgNorm, true)
	if err != nil || !realCfgAnc {
		b.plan.SelectionsObserved = false
		return b.plan, nil
	}
	_, cfgErr := safeCheckDir(cfgNorm, b.allowedUIDs)
	switch {
	case cfgErr == nil:
		if _, gErr := safeCheckDir(geminiDir, b.allowedUIDs); gErr != nil {
			b.plan.SelectionsObserved = false
			return b.plan, nil
		}
		b.pushInstruction("global", "", filepath.Join(geminiDir, "AGENTS.md"))
		b.addRulesAndSkillsRoots("global", "", cfgNorm)

		rawCfg, err := b.inspectOptionalFile(filepath.Join(cfgNorm, agyGlobalConfigFile))
		if err != nil {
			return DetailedAssetPlan{}, err
		}
		if rawCfg != nil {
			if parsed, ok := parseGlobalPluginConfig(rawCfg); ok {
				b.globalCfg = parsed
			} else {
				b.plan.SelectionsObserved = false
			}
		}

		if err := b.discoverPluginsDir(filepath.Join(cfgNorm, "plugins")); err != nil {
			return DetailedAssetPlan{}, err
		}
		if err := b.inspectManifestFiles(cfgNorm, cfgNorm, cfgNorm, "global"); err != nil {
			return DetailedAssetPlan{}, err
		}
	case errors.Is(cfgErr, errSafeNotFound):
		_, gErr := safeCheckDir(geminiDir, b.allowedUIDs)
		switch {
		case gErr == nil:
			b.pushInstruction("global", "", filepath.Join(geminiDir, "AGENTS.md"))
			b.recordInspectedDir(cfgNorm, nil)
		case errors.Is(gErr, errSafeNotFound):
			b.recordInspectedDir(geminiDir, nil)
		default:
			b.plan.SelectionsObserved = false
			return b.plan, nil
		}
	default:
		b.plan.SelectionsObserved = false
		return b.plan, nil
	}

	realCwdAnc, err := ancestorsAreRealDirs(cwdNorm, false)
	if err != nil || !realCwdAnc {
		b.plan.SelectionsObserved = false
		return b.plan, nil
	}

	for _, dir := range ancestorDirs {
		if err := b.budget.checkTime(b.ctx); err != nil {
			return DetailedAssetPlan{}, err
		}
		if _, err := safeCheckDir(dir, b.allowedUIDs); err != nil {
			b.plan.SelectionsObserved = false
			return b.plan, nil
		}
		for _, fn := range agyContextFilenames {
			b.pushInstruction("repository", "", filepath.Join(dir, fn))
		}
		for _, dotName := range agyWorkspaceAgentDirs {
			if err := b.budget.checkTime(b.ctx); err != nil {
				return DetailedAssetPlan{}, err
			}
			dotDir := filepath.Join(dir, dotName)
			if b.probeAndRecordDir(dotDir) != nil {
				b.addRulesAndSkillsRoots("repository", "", dotDir)
				if err := b.discoverPluginsDir(filepath.Join(dotDir, "plugins")); err != nil {
					return DetailedAssetPlan{}, err
				}
				if err := b.inspectManifestFiles(dotDir, dir, wtNorm, "repository"); err != nil {
					return DetailedAssetPlan{}, err
				}
			}
		}
	}

	return b.plan, nil
}

func (b *agyPlanBuilder) recordInspectedDir(path string, id *security.FileIdentity) {
	pushInspected(&b.plan.InspectedDirs, path, id, &b.plan.SelectionsObserved)
}

func (b *agyPlanBuilder) recordInspectedFile(path string, id *security.FileIdentity) {
	pushInspected(&b.plan.InspectedFiles, path, id, &b.plan.SelectionsObserved)
}

func (b *agyPlanBuilder) recordInspectedTarget(path string, isFile bool, id *security.FileIdentity) {
	if isFile {
		b.recordInspectedFile(path, id)
	} else {
		b.recordInspectedDir(path, id)
	}
}

func pushInspected(list *[]InspectedPath, path string, id *security.FileIdentity, observed *bool) {
	for _, existing := range *list {
		if existing.Path == path {
			if !sameOptIdentity(existing.Identity, id) {
				*observed = false
			}
			return
		}
	}
	var cp *security.FileIdentity
	if id != nil {
		v := *id
		cp = &v
	}
	*list = append(*list, InspectedPath{Path: path, Identity: cp})
}

func sameOptIdentity(a, b *security.FileIdentity) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.SameStamp(*b)
}

func (b *agyPlanBuilder) pushExcludedPluginDir(path string) {
	if !slices.Contains(b.plan.ExcludedPluginDirs, path) {
		b.plan.ExcludedPluginDirs = append(b.plan.ExcludedPluginDirs, path)
	}
}

func (b *agyPlanBuilder) pushInstruction(scope, pluginID, path string) {
	for _, existing := range b.plan.InstructionFiles {
		if existing.Path == path {
			return
		}
	}
	b.plan.InstructionFiles = append(b.plan.InstructionFiles, ScopedFile{
		Scope:    scope,
		PluginID: pluginID,
		Path:     path,
	})
}

func (b *agyPlanBuilder) pushSkillFile(scope, pluginID, path string) {
	for _, existing := range b.plan.SkillFiles {
		if existing.Path == path {
			return
		}
	}
	b.plan.SkillFiles = append(b.plan.SkillFiles, ScopedFile{
		Scope:    scope,
		PluginID: pluginID,
		Path:     path,
	})
}

func (b *agyPlanBuilder) addCheckedRoot(scope, pluginID string, assetKind adapter.AssetKind, resKind ResourceKind, root string) {
	_, err := safeCheckDir(root, b.allowedUIDs)
	if err != nil && !errors.Is(err, errSafeNotFound) {
		b.plan.SelectionsObserved = false
		return
	}
	desc := AssetRootDescriptor{
		Scope:        scope,
		PluginID:     pluginID,
		AssetKind:    assetKind,
		ResourceKind: resKind,
		Root:         root,
	}
	if !slices.Contains(b.plan.Roots, desc) {
		b.plan.Roots = append(b.plan.Roots, desc)
	}
}

func (b *agyPlanBuilder) addRulesAndSkillsRoots(scope, pluginID, baseDir string) {
	b.addCheckedRoot(scope, pluginID, adapter.AssetKindRule, ResourceRules, filepath.Join(baseDir, "rules"))
	b.addCheckedRoot(scope, pluginID, adapter.AssetKindSkill, ResourceSkills, filepath.Join(baseDir, "skills"))
}

func (b *agyPlanBuilder) probeAndRecordDir(dir string) *security.FileIdentity {
	id, err := safeCheckDir(dir, b.allowedUIDs)
	if errors.Is(err, errSafeNotFound) {
		b.recordInspectedDir(dir, nil)
		return nil
	}
	if err != nil {
		b.plan.SelectionsObserved = false
		return nil
	}
	b.recordInspectedDir(dir, &id)
	return &id
}

func (b *agyPlanBuilder) inspectOptionalFile(path string) ([]byte, error) {
	if err := b.budget.consumeItem(b.ctx); err != nil {
		return nil, err
	}
	limit := min(maxManifestBytes, b.budget.remainingBytes)
	raw, id, exists, err := readSafeOptionalBoundedFile(path, b.allowedUIDs, limit)
	if err != nil {
		if errors.Is(err, errSafeOversize) && b.budget.remainingBytes < maxManifestBytes {
			st, stErr := lstatNoFollow(path)
			if stErr == nil && st.Mode&unix.S_IFMT == unix.S_IFREG && st.Size <= maxManifestBytes {
				return nil, ErrPlanBudget
			}
		}
		b.plan.SelectionsObserved = false
		return nil, nil
	}
	if !exists {
		b.recordInspectedFile(path, nil)
		return nil, nil
	}
	if err := b.budget.consumeBytes(int64(len(raw))); err != nil {
		return nil, err
	}
	b.recordInspectedFile(path, &id)
	return raw, nil
}

func (b *agyPlanBuilder) inspectAlternatePluginManifest(dir string) bool {
	for _, rel := range altPluginDirs {
		alt := filepath.Join(dir, rel)
		if pathPresentOrError(alt) {
			return true
		}
		b.recordInspectedDir(alt, nil)
	}
	return false
}

func (b *agyPlanBuilder) classifyPluginDirBoundary(dir string, isPluginsChild bool) (pluginBoundaryKind, string, error) {
	dirName := filepath.Base(dir)
	inPluginsScope := isPluginsChild || filepath.Base(filepath.Dir(dir)) == "plugins"
	if inPluginsScope && dirName == PluginName {
		b.pushExcludedPluginDir(dir)
		return boundaryExcludedWithManifest, "", nil
	}
	manifestPath := filepath.Join(dir, agyPluginManifestFile)
	raw, err := b.inspectOptionalFile(manifestPath)
	if err != nil {
		return boundaryInvalid, "", err
	}
	if raw != nil {
		if !validPluginID(dirName) {
			b.plan.SelectionsObserved = false
			return boundaryInvalid, "", nil
		}
		manifest, ok := parsePluginManifest(raw)
		if !ok {
			b.plan.SelectionsObserved = false
			return boundaryInvalid, "", nil
		}
		if !manifest.isEnabled(dirName, b.globalCfg) {
			b.pushExcludedPluginDir(dir)
			return boundaryExcludedWithManifest, "", nil
		}
		return boundaryEnabled, dirName, nil
	}
	if b.inspectAlternatePluginManifest(dir) {
		b.plan.SelectionsObserved = false
		return boundaryInvalid, "", nil
	}
	if inPluginsScope {
		if en, hasOverride := b.globalCfg.enabledOverride(dirName); hasOverride && !en {
			b.pushExcludedPluginDir(dir)
			return boundaryExcludedNoManifest, "", nil
		}
	}
	return boundaryNotPlugin, "", nil
}

func (b *agyPlanBuilder) discoverPluginsDir(pluginsDir string) error {
	if err := b.budget.consumeItem(b.ctx); err != nil {
		return err
	}
	if b.probeAndRecordDir(pluginsDir) == nil {
		return nil
	}
	entries, err := os.ReadDir(pluginsDir)
	if err != nil {
		b.plan.SelectionsObserved = false
		return nil
	}
	if len(entries) > maxPluginsPerDir {
		b.plan.SelectionsObserved = false
		return nil
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	for _, entry := range entries {
		if err := b.budget.consumeItem(b.ctx); err != nil {
			return err
		}
		name := entry.Name()
		if !utf8.ValidString(name) {
			b.plan.SelectionsObserved = false
			continue
		}
		if strings.HasPrefix(name, ".") {
			continue
		}
		mode := entry.Type()
		if mode&os.ModeSymlink != 0 {
			b.plan.SelectionsObserved = false
			continue
		}
		if !mode.IsDir() {
			continue
		}
		if !validPluginID(name) {
			b.plan.SelectionsObserved = false
			continue
		}
		pluginDir := filepath.Join(pluginsDir, name)
		if name == PluginName {
			b.pushExcludedPluginDir(pluginDir)
			continue
		}
		pluginDirID, err := safeCheckDir(pluginDir, b.allowedUIDs)
		if err != nil {
			b.plan.SelectionsObserved = false
			continue
		}
		kind, pluginID, err := b.classifyPluginDirBoundary(pluginDir, true)
		if err != nil {
			return err
		}
		switch kind {
		case boundaryEnabled:
			b.addRulesAndSkillsRoots("plugin:"+pluginID, pluginID, pluginDir)
		case boundaryNotPlugin, boundaryExcludedNoManifest:
			b.recordInspectedDir(pluginDir, &pluginDirID)
		}
	}
	return nil
}

func (b *agyPlanBuilder) resolveWithBoundaryFallback(
	candidate string,
	mayBeFile bool,
	baseDir, boundaryRoot string,
) (string, bool, bool) {
	isFile, id, present, ok := probeManifestTarget(candidate, mayBeFile, b.allowedUIDs)
	if !ok {
		return "", false, false
	}
	if present {
		if baseDir != boundaryRoot {
			b.recordInspectedTarget(candidate, isFile, &id)
		}
		return candidate, isFile, true
	}
	if baseDir == boundaryRoot {
		return candidate, mayBeFile, true
	}
	rel, err := filepath.Rel(baseDir, candidate)
	if err != nil || strings.HasPrefix(rel, "..") {
		return "", false, false
	}
	fallback := filepath.Join(boundaryRoot, rel)
	fbIsFile, _, fbPresent, fbOK := probeManifestTarget(fallback, mayBeFile, b.allowedUIDs)
	if !fbOK {
		return "", false, false
	}
	if fbPresent {
		b.recordInspectedTarget(candidate, fbIsFile, nil)
		return fallback, fbIsFile, true
	}
	b.recordInspectedTarget(fallback, mayBeFile, nil)
	return candidate, mayBeFile, true
}

func (b *agyPlanBuilder) inspectPathManifest(
	manifestPath string,
	allowSkillFile bool,
	baseDir, boundaryRoot string,
	onResolved func(resolved string, isFile bool) error,
) error {
	raw, err := b.inspectOptionalFile(manifestPath)
	if err != nil || raw == nil {
		return err
	}
	sel, ok := parsePathManifest(raw, baseDir, boundaryRoot)
	if !ok {
		b.plan.SelectionsObserved = false
		return nil
	}
	if !sel.observed {
		b.plan.SelectionsObserved = false
	}
	for _, candidate := range sel.paths {
		if err := b.budget.checkTime(b.ctx); err != nil {
			return err
		}
		mayBeFile := allowSkillFile && filepath.Base(candidate) == "SKILL.md"
		resolved, isFile, ok := b.resolveWithBoundaryFallback(candidate, mayBeFile, baseDir, boundaryRoot)
		if !ok {
			b.plan.SelectionsObserved = false
			continue
		}
		if !targetDirsAreReal(resolved, isFile) {
			b.plan.SelectionsObserved = false
			continue
		}
		if err := onResolved(resolved, isFile); err != nil {
			return err
		}
	}
	return nil
}

func (b *agyPlanBuilder) inspectManifestSkillSubtreePlugins(root string) error {
	if err := b.budget.consumeItem(b.ctx); err != nil {
		return err
	}
	type frame struct {
		dir   string
		depth int
	}
	stack := []frame{{dir: root, depth: 0}}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		if cur.depth == 0 {
			if b.probeAndRecordDir(cur.dir) == nil {
				return nil
			}
		} else {
			dirID, err := safeCheckDir(cur.dir, b.allowedUIDs)
			if err != nil {
				b.plan.SelectionsObserved = false
				return nil
			}
			b.recordInspectedDir(cur.dir, &dirID)
			kind, pluginID, err := b.classifyPluginDirBoundary(cur.dir, false)
			if err != nil {
				return err
			}
			switch kind {
			case boundaryNotPlugin:
			case boundaryEnabled:
				b.plan.PluginDirScopes[cur.dir] = pluginID
			default:
				continue
			}
		}

		entries, err := os.ReadDir(cur.dir)
		if err != nil {
			b.plan.SelectionsObserved = false
			return nil
		}
		var children []string
		for _, entry := range entries {
			if err := b.budget.consumeItem(b.ctx); err != nil {
				return err
			}
			name := entry.Name()
			if !utf8.ValidString(name) {
				b.plan.SelectionsObserved = false
				return nil
			}
			if IsSkippedScanEntryName(name) {
				continue
			}
			ft := entry.Type()
			if ft&os.ModeSymlink != 0 {
				b.plan.SelectionsObserved = false
				return nil
			}
			if ft.IsDir() {
				if cur.depth >= maxSkillSubtreeDepth {
					return ErrPlanBudget
				}
				children = append(children, filepath.Join(cur.dir, name))
			}
		}
		sort.Strings(children)
		for i := len(children) - 1; i >= 0; i-- {
			stack = append(stack, frame{dir: children[i], depth: cur.depth + 1})
		}
	}
	return nil
}

func (b *agyPlanBuilder) resolveManifestSkillScope(
	resolved, boundaryRoot, defaultScope string,
) (scope, pluginID string, allowed bool, err error) {
	var (
		candidateScope  string
		candidatePlugin string
	)
	cur := resolved
	for cur != "" && cur != boundaryRoot && hostwire.PathHasPrefix(cur, boundaryRoot) {
		kind, pid, err := b.classifyPluginDirBoundary(cur, false)
		if err != nil {
			return "", "", false, err
		}
		switch kind {
		case boundaryNotPlugin:
		case boundaryEnabled:
			if candidateScope == "" {
				candidateScope = "plugin:" + pid
				candidatePlugin = pid
			}
		default:
			return "", "", false, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	if candidateScope != "" {
		return candidateScope, candidatePlugin, true, nil
	}
	return defaultScope, "", true, nil
}

func (b *agyPlanBuilder) inspectManifestFiles(manifestDir, baseDir, boundaryRoot, scope string) error {
	if err := b.inspectPathManifest(
		filepath.Join(manifestDir, agySkillsManifestFile),
		true,
		baseDir,
		boundaryRoot,
		func(resolved string, isSkillFile bool) error {
			scopeRoot := resolved
			if isSkillFile {
				scopeRoot = filepath.Dir(resolved)
			}
			effScope, pluginID, allowed, err := b.resolveManifestSkillScope(scopeRoot, boundaryRoot, scope)
			if err != nil || !allowed {
				return err
			}
			if isSkillFile {
				id, sErr := safeCheckFile(resolved, b.allowedUIDs)
				switch {
				case sErr == nil:
					b.recordInspectedFile(resolved, &id)
					b.pushSkillFile(effScope, pluginID, resolved)
				case errors.Is(sErr, errSafeNotFound):
					b.recordInspectedFile(resolved, nil)
				default:
					b.plan.SelectionsObserved = false
				}
			} else {
				if err := b.inspectManifestSkillSubtreePlugins(resolved); err != nil {
					return err
				}
				b.addCheckedRoot(effScope, pluginID, adapter.AssetKindSkill, ResourceManifestSkills, resolved)
			}
			return nil
		},
	); err != nil {
		return err
	}

	if err := b.inspectPathManifest(
		filepath.Join(manifestDir, agyPluginsManifestFile),
		false,
		baseDir,
		boundaryRoot,
		func(resolved string, _ bool) error {
			idBefore := b.probeAndRecordDir(resolved)
			if idBefore == nil {
				return nil
			}
			if pathPresentOrError(filepath.Join(resolved, agyPluginManifestFile)) ||
				b.inspectAlternatePluginManifest(resolved) {
				b.plan.SelectionsObserved = false
				return nil
			}
			if err := b.discoverPluginsDir(resolved); err != nil {
				return err
			}
			idAfter, err := safeCheckDir(resolved, b.allowedUIDs)
			if err != nil || !idAfter.SameStamp(*idBefore) {
				b.plan.SelectionsObserved = false
			}
			return nil
		},
	); err != nil {
		return err
	}

	rawRules, err := b.inspectOptionalFile(filepath.Join(manifestDir, agyRulesManifestFile))
	if err != nil {
		return err
	}
	if rawRules != nil && !isEmptyRulesManifest(rawRules) {
		b.plan.SelectionsObserved = false
	}
	return nil
}

func isEmptyRulesManifest(raw []byte) bool {
	obj, ok := parseJSONObjectBytes(raw)
	if !ok {
		return false
	}
	for key, val := range obj {
		if key != "entries" && key != "inherits" && key != "rules" {
			return false
		}
		var arr []json.RawMessage
		if err := json.Unmarshal(val, &arr); err != nil || len(arr) != 0 {
			return false
		}
	}
	return true
}

func targetDirsAreReal(path string, isFileCandidate bool) bool {
	check := path
	if isFileCandidate {
		check = filepath.Dir(path)
	}
	ok, err := ancestorsAreRealDirs(check, true)
	return err == nil && ok
}

func probeManifestTarget(
	path string,
	mayBeFile bool,
	allowedUIDs []uint32,
) (isFile bool, id security.FileIdentity, present bool, ok bool) {
	st, err := lstatNoFollow(path)
	if errors.Is(err, errSafeNotFound) {
		if !targetDirsAreReal(path, true) {
			return false, security.FileIdentity{}, false, false
		}
		return false, security.FileIdentity{}, false, true
	}
	if err != nil {
		return false, security.FileIdentity{}, false, false
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		if !targetDirsAreReal(path, false) {
			return false, security.FileIdentity{}, false, false
		}
		if err := validateSafeDirStat(&st, allowedUIDs); err != nil {
			return false, security.FileIdentity{}, false, false
		}
		return false, security.FileIdentityFromStat(&st), true, true
	case unix.S_IFREG:
		if !mayBeFile || !targetDirsAreReal(path, true) {
			return false, security.FileIdentity{}, false, false
		}
		if err := validateSafeFileStat(&st, allowedUIDs); err != nil {
			return false, security.FileIdentity{}, false, false
		}
		return true, security.FileIdentityFromStat(&st), true, true
	default:
		return false, security.FileIdentity{}, false, false
	}
}

func pathPresentOrError(path string) bool {
	_, err := lstatNoFollow(path)
	return !errors.Is(err, errSafeNotFound)
}

func validPluginID(value string) bool {
	if value == "" || value == "." || value == ".." || utf8.RuneCountInString(value) > maxPluginIDRunes {
		return false
	}
	if strings.ContainsAny(value, `/\`) || hasControlRune(value) {
		return false
	}
	return true
}

func hasControlRune(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}
