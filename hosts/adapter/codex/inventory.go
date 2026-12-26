package codex

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"evertrace/core/security"
	"evertrace/edge/wire"
	"evertrace/hosts/adapter"
	"github.com/pelletier/go-toml/v2"
	"golang.org/x/sys/unix"
)

const (
	MaxTrustConfigBytes       int64  = 256 * 1024
	DefaultProjectDocMaxBytes uint64 = 32 * 1024
	MaxSkillDepth                    = 6
	maxAncestorWalk                  = 128
)

var (
	ErrInventoryParse   = errors.New("codex: finite host source selection is unavailable")
	ErrInventoryBudget  = fmt.Errorf("%w: %w", adapter.ErrInventoryBudget, security.ErrLimitExceeded)
	ErrAssetInvalid     = fmt.Errorf("%w: codex invalid finite asset", adapter.ErrInventoryInvalid)
	ErrAssetUnsupported = fmt.Errorf("%w: codex unsupported finite asset syntax", adapter.ErrInventoryUnsupported)
)

type SkillSelectorKind uint8

const (
	SkillSelectorPath SkillSelectorKind = iota + 1
	SkillSelectorName
)

type SkillSelectionRule struct {
	Kind    SkillSelectorKind
	Value   string
	Enabled bool
}

type FiniteSourceSelection struct {
	InstructionFallbackNames []string
	RootMarkers              []string
	UserInstructionFile      string
	EnabledPlugins           map[string]bool
	PluginsEnabled           bool
	ProjectDocMaxBytes       uint64
	SkillRules               []SkillSelectionRule
	SourceOverridesPresent   bool
	Observed                 bool
}

func (s *FiniteSourceSelection) SkillEnabled(path, name string) bool {
	for i := len(s.SkillRules) - 1; i >= 0; i-- {
		r := s.SkillRules[i]
		switch r.Kind {
		case SkillSelectorPath:
			if r.Value == path {
				return r.Enabled
			}
		case SkillSelectorName:
			if r.Value == name {
				return r.Enabled
			}
		}
	}
	return true
}

func selectedProfileFromMap(base map[string]any, requested string) (string, error) {
	selected := requested
	if selected == "" {
		if raw, exists := base["profile"]; exists {
			s, ok := raw.(string)
			if !ok {
				return "", ErrInventoryParse
			}
			selected = s
		}
	}
	if selected == "" {
		return "", nil
	}
	if len(selected) > 128 || hasControlRune(selected) {
		return "", ErrInventoryParse
	}
	profiles, ok := base["profiles"].(map[string]any)
	if !ok {
		return "", ErrInventoryParse
	}
	if _, ok := profiles[selected].(map[string]any); !ok {
		return "", ErrInventoryParse
	}
	return selected, nil
}

func ParseSourceSelection(data []byte, requestedProfile string) (FiniteSourceSelection, error) {
	if !utf8.Valid(data) {
		return FiniteSourceSelection{}, ErrInventoryParse
	}
	var base map[string]any
	if err := toml.Unmarshal(data, &base); err != nil {
		return FiniteSourceSelection{}, ErrInventoryParse
	}
	if base == nil {
		base = make(map[string]any)
	}
	profileName, err := selectedProfileFromMap(base, requestedProfile)
	if err != nil {
		return FiniteSourceSelection{}, err
	}
	var selected map[string]any
	if profileName != "" {
		profiles, _ := base["profiles"].(map[string]any)
		selected, _ = profiles[profileName].(map[string]any)
		if selected == nil {
			return FiniteSourceSelection{}, ErrInventoryParse
		}
	}

	get := func(key string) (any, bool) {
		if key == "model_instructions_file" && selected != nil {
			if v, ok := selected[key]; ok {
				return v, true
			}
		}
		v, ok := base[key]
		return v, ok
	}

	parseNames := func(key string, def []string) ([]string, error) {
		raw, ok := get(key)
		if !ok {
			return def, nil
		}
		arr, ok := raw.([]any)
		if !ok || len(arr) > 32 {
			return nil, ErrInventoryParse
		}
		out := make([]string, len(arr))
		for i, item := range arr {
			name, ok := item.(string)
			if !ok || name == "" || len(name) > 255 ||
				strings.ContainsAny(name, `/\`) ||
				name == "." || name == ".." || hasControlRune(name) {
				return nil, ErrInventoryParse
			}
			out[i] = name
		}
		return out, nil
	}

	fallbacks, err := parseNames("project_doc_fallback_filenames", nil)
	if err != nil {
		return FiniteSourceSelection{}, err
	}
	markers, err := parseNames("project_root_markers", []string{".git"})
	if err != nil {
		return FiniteSourceSelection{}, err
	}

	enabledPlugins := make(map[string]bool)
	if rawPlugins, ok := get("plugins"); ok {
		pm, ok := rawPlugins.(map[string]any)
		if !ok {
			return FiniteSourceSelection{}, ErrInventoryParse
		}
		for id, rawPlugin := range pm {
			name, mkt, hasAt := strings.Cut(id, "@")
			if !hasAt || !safeInventoryComponent(name) || !safeInventoryComponent(mkt) {
				return FiniteSourceSelection{}, ErrInventoryParse
			}
			pt, ok := rawPlugin.(map[string]any)
			if !ok {
				return FiniteSourceSelection{}, ErrInventoryParse
			}
			enabled := true
			if rawEn, exists := pt["enabled"]; exists {
				b, ok := rawEn.(bool)
				if !ok {
					return FiniteSourceSelection{}, ErrInventoryParse
				}
				enabled = b
			}
			enabledPlugins[id] = enabled
		}
	}

	observed := true
	if selected != nil {
		for _, k := range []string{
			"plugins", "skills", "features", "project_doc_max_bytes",
			"project_root_markers", "project_doc_fallback_filenames",
			"developer_instructions", "instructions", "skill_roots",
		} {
			if _, exists := selected[k]; exists {
				observed = false
				break
			}
		}
	}

	var skillRules []SkillSelectionRule
	if rawSkills, ok := get("skills"); ok {
		sm, ok := rawSkills.(map[string]any)
		if !ok {
			return FiniteSourceSelection{}, ErrInventoryParse
		}
		for k := range sm {
			if k != "config" {
				observed = false
			}
		}
		if rawCfg, exists := sm["config"]; exists {
			arr, ok := rawCfg.([]any)
			if !ok {
				return FiniteSourceSelection{}, ErrInventoryParse
			}
			for _, item := range arr {
				rm, ok := item.(map[string]any)
				if !ok {
					return FiniteSourceSelection{}, ErrInventoryParse
				}
				en, ok := rm["enabled"].(bool)
				if !ok {
					return FiniteSourceSelection{}, ErrInventoryParse
				}
				var pathVal string
				hasPath := false
				if rp, exists := rm["path"]; exists {
					s, ok := rp.(string)
					if !ok {
						return FiniteSourceSelection{}, ErrInventoryParse
					}
					pathVal = s
					hasPath = true
				}
				var nameVal string
				hasName := false
				if rn, exists := rm["name"]; exists {
					s, ok := rn.(string)
					if !ok {
						return FiniteSourceSelection{}, ErrInventoryParse
					}
					nameVal = s
					hasName = true
				}
				var rule SkillSelectionRule
				switch {
				case hasPath && !hasName:
					if !wire.ValidLexicalAbsolutePath(pathVal) {
						return FiniteSourceSelection{}, ErrInventoryParse
					}
					rule = SkillSelectionRule{Kind: SkillSelectorPath, Value: pathVal, Enabled: en}
				case !hasPath && hasName && strings.TrimSpace(nameVal) != "":
					rule = SkillSelectionRule{Kind: SkillSelectorName, Value: strings.TrimSpace(nameVal), Enabled: en}
				default:
					continue
				}
				filtered := skillRules[:0]
				for _, prev := range skillRules {
					if prev.Kind != rule.Kind || prev.Value != rule.Value {
						filtered = append(filtered, prev)
					}
				}
				skillRules = append(filtered, rule)
			}
		}
	}

	userInstr := ""
	if rawInstr, ok := get("model_instructions_file"); ok {
		s, ok := rawInstr.(string)
		if !ok || !wire.ValidLexicalAbsolutePath(s) {
			return FiniteSourceSelection{}, ErrInventoryParse
		}
		userInstr = s
	}

	for _, k := range []string{"developer_instructions", "instructions", "skill_roots"} {
		if _, exists := get(k); exists {
			observed = false
		}
	}

	pluginsEnabled := true
	if rawFeat, exists := base["features"]; exists {
		fm, ok := rawFeat.(map[string]any)
		if !ok {
			return FiniteSourceSelection{}, ErrInventoryParse
		}
		if rawPE, exists := fm["plugins"]; exists {
			b, ok := rawPE.(bool)
			if !ok {
				return FiniteSourceSelection{}, ErrInventoryParse
			}
			pluginsEnabled = b
		}
	}

	docMaxBytes := DefaultProjectDocMaxBytes
	if rawMax, ok := get("project_doc_max_bytes"); ok {
		n, ok := rawMax.(int64)
		if !ok || n < 0 {
			return FiniteSourceSelection{}, ErrInventoryParse
		}
		docMaxBytes = uint64(n)
	}

	overridesPresent := false
	for _, k := range []string{
		"project_doc_max_bytes", "project_doc_fallback_filenames", "project_root_markers",
		"model_instructions_file", "plugins", "skills", "skill_roots",
		"instructions", "developer_instructions", "profile",
	} {
		if _, exists := base[k]; exists {
			overridesPresent = true
			break
		}
	}
	if !overridesPresent {
		if fm, ok := base["features"].(map[string]any); ok {
			if _, exists := fm["plugins"]; exists {
				overridesPresent = true
			}
		}
	}

	return FiniteSourceSelection{
		InstructionFallbackNames: fallbacks,
		RootMarkers:              markers,
		UserInstructionFile:      userInstr,
		EnabledPlugins:           enabledPlugins,
		PluginsEnabled:           pluginsEnabled,
		ProjectDocMaxBytes:       docMaxBytes,
		SkillRules:               skillRules,
		SourceOverridesPresent:   overridesPresent,
		Observed:                 observed,
	}, nil
}

func PluginSkillPaths(data []byte, pluginRoot string) ([]string, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil || raw == nil {
		return nil, ErrAssetInvalid
	}
	skillsRaw, exists := raw["skills"]
	if !exists || strings.TrimSpace(string(skillsRaw)) == "null" {
		return []string{filepath.Join(pluginRoot, "skills")}, nil
	}
	var values []string
	trimmed := strings.TrimSpace(string(skillsRaw))
	if strings.HasPrefix(trimmed, `"`) {
		var single string
		if err := json.Unmarshal(skillsRaw, &single); err != nil {
			return nil, ErrAssetUnsupported
		}
		values = []string{single}
	} else if strings.HasPrefix(trimmed, "[") {
		var list []json.RawMessage
		if err := json.Unmarshal(skillsRaw, &list); err != nil {
			return nil, ErrAssetUnsupported
		}
		for _, item := range list {
			var s string
			if err := json.Unmarshal(item, &s); err != nil {
				return nil, ErrAssetUnsupported
			}
			values = append(values, s)
		}
	} else {
		return nil, ErrAssetUnsupported
	}
	if len(values) == 0 {
		return []string{filepath.Join(pluginRoot, "skills")}, nil
	}
	out := make([]string, 0, len(values))
	for _, v := range values {
		rel, ok := strings.CutPrefix(v, "./")
		if !ok || rel == "" {
			return nil, ErrAssetUnsupported
		}
		if _, err := security.ValidateStrictRelativePath(rel); err != nil {
			return nil, ErrAssetUnsupported
		}
		out = append(out, filepath.Join(pluginRoot, rel))
	}
	sort.Strings(out)
	return slices.Compact(out), nil
}

func IsAgentPluginManifest(data []byte) bool {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return false
	}
	raw, ok := doc["$schema"]
	if !ok {
		return false
	}
	var schema string
	if err := json.Unmarshal(raw, &schema); err != nil {
		return false
	}
	return strings.HasPrefix(schema, "https://agent-plugins.org/schemas/")
}

func AuthoredSkillFields(data []byte, fallbackName string) (name, description string, err error) {
	name, description, err = adapter.ParseScalarSkillFrontmatter(data, fallbackName)
	if err != nil {
		if errors.Is(err, adapter.ErrInventoryUnsupported) {
			return "", "", ErrAssetUnsupported
		}
		return "", "", ErrAssetInvalid
	}
	return name, description, nil
}

func (*Adapter) ParseSkillFrontmatter(protected []byte, fallbackName string) (string, string, error) {
	return AuthoredSkillFields(protected, fallbackName)
}

func (*Adapter) PlanInventory(
	ctx context.Context,
	req adapter.InventoryPlanReq,
	budget *adapter.PlanBudget,
) (adapter.FiniteAssetPlan, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	plan := adapter.FiniteAssetPlan{
		HostKind: adapter.HostCodex,
	}
	if req.DynamicCLIFlag {
		return plan, nil
	}
	if !wire.ValidLexicalAbsolutePath(req.HomeDir) ||
		!wire.ValidLexicalAbsolutePath(req.HostConfigDir) ||
		!wire.ValidLexicalAbsolutePath(req.WorktreeRoot) ||
		!wire.ValidLexicalAbsolutePath(req.Cwd) ||
		!wire.PathHasPrefix(req.Cwd, req.WorktreeRoot) {
		return plan, ErrInventoryParse
	}

	b := planBudgetState{
		maxItems: 4096,
		maxBytes: 2 * 1024 * 1024,
	}
	if budget != nil {
		if budget.MaxItems > 0 {
			b.maxItems = budget.MaxItems
		}
		if budget.MaxBytes > 0 {
			b.maxBytes = budget.MaxBytes
		}
		b.deadline = budget.Deadline
	}
	if !b.deadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, b.deadline)
		defer cancel()
	}

	configRoot, err := security.OpenExternalSource(req.HostConfigDir)
	if err != nil {
		return plan, nil
	}
	defer configRoot.Close()

	var sel FiniteSourceSelection
	cfgID, err := configRoot.ProbeRegularFile(ctx, "config.toml")
	if err != nil {
		return plan, nil
	}
	if cfgID != nil {
		if !b.consumeItem() || !b.consumeBytes(cfgID.Size) {
			return plan, ErrInventoryBudget
		}
		cfgBytes, _, err := configRoot.ReadFileBounded(ctx, "config.toml", MaxTrustConfigBytes, security.LimitSingleFile)
		if err != nil {
			return plan, nil
		}
		sel, err = ParseSourceSelection(cfgBytes, "")
		if err != nil || !sel.Observed {
			return plan, nil
		}
	} else {
		sel, _ = ParseSourceSelection(nil, "")
	}

	if err := collectSkillAssets(ctx, filepath.Join(req.HostConfigDir, "skills"), "global", &sel, &b, &plan); err != nil {
		return plan, err
	}
	if err := collectSkillAssets(ctx, filepath.Join(req.HomeDir, ".agents", "skills"), "global", &sel, &b, &plan); err != nil {
		return plan, err
	}
	if sel.UserInstructionFile != "" {
		plan.Assets = append(plan.Assets, adapter.PlannedAsset{
			Kind:     adapter.AssetKindContextDoc,
			RootDir:  filepath.Dir(sel.UserInstructionFile),
			RelPath:  filepath.Base(sel.UserInstructionFile),
			Scope:    "global",
			Optional: true,
		})
	}

	ancestors := collectAncestors(req.Cwd, req.WorktreeRoot)
	if len(ancestors) > maxAncestorWalk {
		return plan, ErrInventoryBudget
	}
	boundary := req.Cwd
	foundBoundary := false
	for _, dir := range ancestors {
		for _, marker := range sel.RootMarkers {
			if !b.consumeItem() {
				return plan, ErrInventoryBudget
			}
			markerPath := filepath.Join(dir, marker)
			plan.MarkerProofs = append(plan.MarkerProofs, adapter.MarkerProofSpec{
				Path:       markerPath,
				DevInoOnly: true,
			})
			var st unix.Stat_t
			if err := unix.Fstatat(unix.AT_FDCWD, markerPath, &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
				if st.Mode&unix.S_IFMT == unix.S_IFDIR || st.Mode&unix.S_IFMT == unix.S_IFREG {
					boundary = dir
					foundBoundary = true
					break
				}
				return plan, nil
			}
		}
		if foundBoundary {
			break
		}
	}

	var repoDirs []string
	for i := len(ancestors) - 1; i >= 0; i-- {
		if wire.PathHasPrefix(ancestors[i], boundary) {
			repoDirs = append(repoDirs, ancestors[i])
		}
	}
	docNames := append([]string{"AGENTS.override.md", "AGENTS.md"}, sel.InstructionFallbackNames...)
	for _, dir := range repoDirs {
		hasRepoCodexCfg := false
		if dirRoot, err := security.OpenExternalSource(dir); err == nil {
			if id, err := dirRoot.ProbeRegularFile(ctx, ".codex/config.toml"); err == nil && id != nil {
				hasRepoCodexCfg = true
				if !b.consumeItem() || !b.consumeBytes(id.Size) {
					_ = dirRoot.Close()
					return plan, ErrInventoryBudget
				}
				raw, _, err := dirRoot.ReadFileBounded(ctx, ".codex/config.toml", MaxTrustConfigBytes, security.LimitSingleFile)
				if err != nil {
					_ = dirRoot.Close()
					return plan, nil
				}
				repoSel, err := ParseSourceSelection(raw, "")
				if err != nil || repoSel.SourceOverridesPresent || !repoSel.Observed {
					_ = dirRoot.Close()
					return plan, nil
				}
			}
			_ = dirRoot.Close()
		}

		if sel.ProjectDocMaxBytes > 0 {
			for _, name := range docNames {
				plan.Assets = append(plan.Assets, adapter.PlannedAsset{
					Kind:     adapter.AssetKindContextDoc,
					RootDir:  dir,
					RelPath:  name,
					Scope:    "repository",
					Optional: true,
				})
			}
		}
		if err := collectSkillAssets(ctx, filepath.Join(dir, ".agents", "skills"), "repository", &sel, &b, &plan); err != nil {
			return plan, err
		}
		if hasRepoCodexCfg {
			if err := collectSkillAssets(ctx, filepath.Join(dir, ".codex", "skills"), "repository", &sel, &b, &plan); err != nil {
				return plan, err
			}
		}
	}

	if sel.PluginsEnabled && len(sel.EnabledPlugins) > 0 {
		pluginIDs := make([]string, 0, len(sel.EnabledPlugins))
		for id, en := range sel.EnabledPlugins {
			if en {
				pluginIDs = append(pluginIDs, id)
			}
		}
		sort.Strings(pluginIDs)
		for _, pluginID := range pluginIDs {
			ok, err := planCachedPlugin(ctx, req.HostConfigDir, pluginID, &sel, &b, &plan)
			if err != nil {
				return plan, err
			}
			if !ok {
				return adapter.FiniteAssetPlan{
					HostKind:           adapter.HostCodex,
					SelectionsObserved: false,
					Warnings:           plan.Warnings,
				}, nil
			}
		}
	}

	plan.SelectionsObserved = true
	return plan, nil
}

type planBudgetState struct {
	maxItems int
	maxBytes int64
	deadline time.Time
}

func (b *planBudgetState) consumeItem() bool {
	if !b.deadline.IsZero() && time.Now().After(b.deadline) {
		return false
	}
	if b.maxItems <= 0 {
		return false
	}
	b.maxItems--
	return true
}

func (b *planBudgetState) consumeBytes(n int64) bool {
	if n < 0 || n > b.maxBytes {
		return false
	}
	b.maxBytes -= n
	return true
}

func planCachedPlugin(
	ctx context.Context,
	hostConfigDir, pluginID string,
	sel *FiniteSourceSelection,
	b *planBudgetState,
	plan *adapter.FiniteAssetPlan,
) (bool, error) {
	name, marketplace, ok := strings.Cut(pluginID, "@")
	if !ok {
		return false, nil
	}
	versionsDir := filepath.Join(hostConfigDir, "plugins", "cache", marketplace, name)
	vRoot, err := security.OpenExternalSource(versionsDir)
	if err != nil {
		return false, nil
	}
	defer vRoot.Close()

	selected := ""
	var localSt unix.Stat_t
	if err := unix.Fstatat(unix.AT_FDCWD, filepath.Join(versionsDir, "local"), &localSt, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		if localSt.Mode&unix.S_IFMT == unix.S_IFDIR {
			selected = "local"
		} else {
			return false, nil
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return false, nil
	} else {
		entries, err := vRoot.ListDirectory(ctx, "", b.maxItems)
		if err != nil {
			return false, nil
		}
		var verDirs []string
		for _, e := range entries {
			if !b.consumeItem() {
				return false, ErrInventoryBudget
			}
			if e.Type == security.EntryDirectory && safeVersionDir(e.Name) {
				verDirs = append(verDirs, e.Name)
			}
		}
		if len(verDirs) != 1 {
			return false, nil
		}
		selected = verDirs[0]
	}

	pluginDir := filepath.Join(versionsDir, selected)
	pRoot, err := security.OpenExternalSource(pluginDir)
	if err != nil {
		return false, nil
	}
	defer pRoot.Close()

	if apID, err := pRoot.ProbeRegularFile(ctx, "plugin.json"); err == nil && apID != nil {
		if !b.consumeItem() || !b.consumeBytes(apID.Size) {
			return false, ErrInventoryBudget
		}
		apBytes, _, err := pRoot.ReadFileBounded(ctx, "plugin.json", MaxTrustConfigBytes, security.LimitSingleFile)
		if err != nil {
			return false, nil
		}
		if IsAgentPluginManifest(apBytes) {
			plan.Warnings = append(plan.Warnings, fmt.Sprintf("agent_plugin_rejected:%s", pluginID))
			return false, nil
		}
	} else if err != nil {
		return false, nil
	}

	manID, err := pRoot.ProbeRegularFile(ctx, ".codex-plugin/plugin.json")
	if err != nil || manID == nil {
		return false, nil
	}
	if !b.consumeItem() || !b.consumeBytes(manID.Size) {
		return false, ErrInventoryBudget
	}
	manBytes, _, err := pRoot.ReadFileBounded(ctx, ".codex-plugin/plugin.json", MaxTrustConfigBytes, security.LimitSingleFile)
	if err != nil {
		return false, nil
	}

	plan.Assets = append(plan.Assets, adapter.PlannedAsset{
		Kind:    adapter.AssetKindPluginConfig,
		RootDir: pluginDir,
		RelPath: ".codex-plugin/plugin.json",
		Scope:   "global",
	})

	skillRoots, err := PluginSkillPaths(manBytes, pluginDir)
	if errors.Is(err, ErrAssetInvalid) {
		return true, nil
	}
	if err != nil {
		return false, nil
	}
	migrated := filepath.Join(pluginDir, ".codex-plugin", "migrated-command-skills")
	var migSt unix.Stat_t
	if err := unix.Fstatat(unix.AT_FDCWD, migrated, &migSt, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		if migSt.Mode&unix.S_IFMT == unix.S_IFDIR {
			skillRoots = append(skillRoots, migrated)
		} else {
			return false, nil
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	sort.Strings(skillRoots)
	skillRoots = slices.Compact(skillRoots)
	for _, sr := range skillRoots {
		if err := collectSkillAssets(ctx, sr, "global", sel, b, plan); err != nil {
			return false, err
		}
	}
	return true, nil
}

func collectSkillAssets(
	ctx context.Context,
	skillRoot, scope string,
	sel *FiniteSourceSelection,
	b *planBudgetState,
	plan *adapter.FiniteAssetPlan,
) error {
	var st unix.Stat_t
	if err := unix.Fstatat(unix.AT_FDCWD, skillRoot, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return ErrInventoryParse
	}
	root, err := security.OpenExternalSource(skillRoot)
	if err != nil {
		return nil
	}
	defer root.Close()

	var walk func(rel string, depth int) error
	walk = func(rel string, depth int) error {
		entries, err := root.ListDirectory(ctx, rel, b.maxItems)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if !b.consumeItem() {
				return ErrInventoryBudget
			}
			childRel := e.Name
			if rel != "" {
				childRel = rel + "/" + e.Name
			}
			switch e.Type {
			case security.EntryDirectory:
				if depth >= MaxSkillDepth {
					return ErrInventoryBudget
				}
				if err := walk(childRel, depth+1); err != nil {
					return err
				}
			case security.EntryFile:
				if e.Name == "SKILL.md" {
					absPath := filepath.Join(skillRoot, filepath.FromSlash(childRel))
					fallback := filepath.Base(filepath.Dir(absPath))
					if sel.SkillEnabled(absPath, fallback) {
						plan.Assets = append(plan.Assets, adapter.PlannedAsset{
							Kind:    adapter.AssetKindSkill,
							RootDir: skillRoot,
							RelPath: childRel,
							Scope:   scope,
						})
					}
				}
			}
		}
		return nil
	}
	return walk("", 0)
}

func collectAncestors(cwd, worktreeRoot string) []string {
	var out []string
	cur := cwd
	for {
		if !wire.PathHasPrefix(cur, worktreeRoot) {
			break
		}
		out = append(out, cur)
		if cur == worktreeRoot || cur == "/" {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return out
}

func safeInventoryComponent(s string) bool {
	if s == "" || len(s) > 128 || s == "." || s == ".." {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alnum := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if !alnum && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func safeVersionDir(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alnum := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if !alnum && c != '.' && c != '+' && c != '-' && c != '_' {
			return false
		}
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
