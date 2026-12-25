package codex

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"evertrace/internal/adapter"
	hwcodex "evertrace/internal/hostwire/codex"
	"evertrace/internal/model"
	"evertrace/internal/security"

	"github.com/pelletier/go-toml/v2"
	"golang.org/x/sys/unix"
)

const (
	// MaxTrustConfigBytes caps `<codex_home>/config.toml` reads during trust inspection.
	MaxTrustConfigBytes int64 = 256 * 1024

	// DefaultProjectDocMaxBytes matches Codex's default instruction byte budget.
	DefaultProjectDocMaxBytes uint64 = 32 * 1024

	// MaxSkillDepth caps recursive Codex skill directory scanning.
	MaxSkillDepth = 6

	maxAncestorWalk = 128
)

var (
	ErrTrustInvalidPath = errors.New("codex: repository path is invalid")
	ErrTrustMalformed   = errors.New("codex: trust configuration is malformed")
	ErrUnsafeRoot       = errors.New("codex: session root identity is unsafe or stale")
	ErrInventoryParse   = errors.New("codex: finite host source selection is unavailable")
	ErrAssetInvalid     = errors.New("codex: invalid finite asset")
	ErrAssetUnsupported = errors.New("codex: unsupported finite asset syntax")
)

// ---- Trust Policy & Root Qualification ----

// ParseRepositoryTrust extracts only `[projects."<canonicalRepoPath>"].trust_level`
// from Codex config.toml bytes, never returning unrelated config keys.
func ParseRepositoryTrust(configBytes []byte, canonicalRepoPath string) (model.TrustState, error) {
	if canonicalRepoPath == "" || len(canonicalRepoPath) > hwcodex.MaxPathBytes ||
		!hwcodex.ValidLexicalAbsolutePath(canonicalRepoPath) {
		return model.TrustUnknown, ErrTrustInvalidPath
	}
	if !utf8.Valid(configBytes) {
		return model.TrustUnknown, ErrTrustMalformed
	}
	var doc map[string]any
	if err := toml.Unmarshal(configBytes, &doc); err != nil {
		return model.TrustUnknown, ErrTrustMalformed
	}
	projects, ok := doc["projects"].(map[string]any)
	if !ok {
		return model.TrustUnknown, nil
	}
	project, ok := projects[canonicalRepoPath].(map[string]any)
	if !ok {
		return model.TrustUnknown, nil
	}
	level, ok := project["trust_level"].(string)
	if !ok {
		return model.TrustUnknown, nil
	}
	switch level {
	case "trusted":
		return model.TrustTrusted, nil
	case "untrusted":
		return model.TrustUntrusted, nil
	default:
		return model.TrustUnknown, nil
	}
}

// HasPrivateOwnerAncestor reports whether path has at least one real directory
// ancestor owned by owner with mode&0o077 == 0 (0700 private), with no symlinks,
// only root/owner sticky-protected ancestors above it, and owner-only
// descendants below it. Matches evertrace-codex/src/capabilities.rs:437-462.
func HasPrivateOwnerAncestor(path string, owner uint32) bool {
	parts, err := security.ValidateLexicalAbsolutePath(path)
	if err != nil {
		return false
	}
	private := false
	checkDir := func(p string) bool {
		var st unix.Stat_t
		if err := unix.Fstatat(unix.AT_FDCWD, p, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return false
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return false
		}
		if private {
			if st.Uid != owner {
				return false
			}
		} else {
			if (st.Uid != 0 && st.Uid != owner) || (st.Mode&0o022 != 0 && st.Mode&0o1000 == 0) {
				return false
			}
		}
		if st.Uid == owner && st.Mode&0o077 == 0 {
			private = true
		}
		return true
	}
	if !checkDir("/") {
		return false
	}
	cur := ""
	for _, comp := range parts {
		cur += "/" + comp
		if !checkDir(cur) {
			return false
		}
	}
	return private
}

// ValidateRootIdentity verifies a session root directory matches (expectedDev,
// expectedIno), is non-symlink, owned by EUID, and satisfies either
// mode&0o022 == 0 or HasPrivateOwnerAncestor across pre-open, pinned-fd, and
// post-open stat checks.
func ValidateRootIdentity(path string, expectedDev, expectedIno uint64) error {
	if _, err := security.ValidateLexicalAbsolutePath(path); err != nil {
		return ErrUnsafeRoot
	}
	owner := uint32(os.Geteuid())
	allowRelaxed := HasPrivateOwnerAncestor(path, owner)

	var before unix.Stat_t
	if err := unix.Fstatat(unix.AT_FDCWD, path, &before, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return ErrUnsafeRoot
	}
	if before.Mode&unix.S_IFMT != unix.S_IFDIR ||
		before.Dev != expectedDev || before.Ino != expectedIno ||
		before.Uid != owner ||
		(!allowRelaxed && before.Mode&0o022 != 0) {
		return ErrUnsafeRoot
	}

	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return ErrUnsafeRoot
	}
	var pinned unix.Stat_t
	fstatErr := unix.Fstat(fd, &pinned)
	_ = unix.Close(fd)
	if fstatErr != nil {
		return ErrUnsafeRoot
	}

	var after unix.Stat_t
	if err := unix.Fstatat(unix.AT_FDCWD, path, &after, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return ErrUnsafeRoot
	}
	if pinned.Mode&unix.S_IFMT != unix.S_IFDIR || after.Mode&unix.S_IFMT != unix.S_IFDIR ||
		pinned.Dev != expectedDev || pinned.Ino != expectedIno ||
		after.Dev != expectedDev || after.Ino != expectedIno ||
		pinned.Uid != owner || after.Uid != owner ||
		(!allowRelaxed && (pinned.Mode&0o022 != 0 || after.Mode&0o022 != 0)) {
		return ErrUnsafeRoot
	}
	return nil
}

// QualifiedSessionRoot holds a verified Codex sessions root identity.
type QualifiedSessionRoot struct {
	Path           string
	Dev            uint64
	Ino            uint64
	LayoutRevision string
}

// Revalidate re-verifies that the qualified root still points to the same safe directory.
func (q QualifiedSessionRoot) Revalidate() error {
	return ValidateRootIdentity(q.Path, q.Dev, q.Ino)
}

// QualifySessionRoot validates a candidate Codex sessions root directory.
func QualifySessionRoot(path, layoutRevision string, expectedDev, expectedIno uint64) (QualifiedSessionRoot, error) {
	if layoutRevision != LayoutRevision {
		return QualifiedSessionRoot{}, ErrUnsafeRoot
	}
	if err := ValidateRootIdentity(path, expectedDev, expectedIno); err != nil {
		return QualifiedSessionRoot{}, err
	}
	return QualifiedSessionRoot{
		Path:           path,
		Dev:            expectedDev,
		Ino:            expectedIno,
		LayoutRevision: layoutRevision,
	}, nil
}

// ReadTrust implements adapter.TrustInventoryAdapter, returning Layer-0
// model.TrustEvidence with zero dependency on internal/repo.
// Unsafe roots, symlinks, missing files, or malformed TOML fail closed to TrustUnknown.
func (*Adapter) ReadTrust(ctx context.Context, roots adapter.TrustRoots) (model.TrustEvidence, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	canonicalRepo := roots.WorkspacePath
	if canonicalRepo == "" || !hwcodex.ValidLexicalAbsolutePath(canonicalRepo) {
		return model.TrustEvidence{
			State:    model.TrustUnknown,
			HostKind: string(adapter.HostCodex),
		}, ErrTrustInvalidPath
	}

	codexHome := roots.HostConfigDir
	if codexHome == "" && !roots.ExplicitOverride && roots.HomeDir != "" {
		codexHome = filepath.Join(roots.HomeDir, ".codex")
	}
	unknown := model.TrustEvidence{
		State:                   model.TrustUnknown,
		CanonicalRepositoryPath: canonicalRepo,
		HostKind:                string(adapter.HostCodex),
		PolicySourceKind:        "codex_project_policy",
	}
	if codexHome == "" || !hwcodex.ValidLexicalAbsolutePath(codexHome) {
		return unknown, nil
	}

	root, err := security.OpenExternalSource(codexHome)
	if err != nil {
		return unknown, nil
	}
	defer root.Close()

	id, err := root.ProbeRegularFile(ctx, "config.toml")
	if err != nil || id == nil {
		return unknown, nil
	}
	uid := uint32(os.Geteuid())
	if id.UID != uid || id.Mode&0o022 != 0 {
		return unknown, nil
	}

	raw, readID, err := root.ReadFileBounded(ctx, "config.toml", MaxTrustConfigBytes, security.LimitSingleFile)
	if err != nil {
		return unknown, nil
	}
	if readID.UID != uid || readID.Mode&0o022 != 0 {
		return unknown, nil
	}
	state, err := ParseRepositoryTrust(raw, canonicalRepo)
	if err != nil {
		return unknown, nil
	}
	digest := sha256.Sum256(raw)
	return model.TrustEvidence{
		State:                   state,
		CanonicalRepositoryPath: canonicalRepo,
		HostKind:                string(adapter.HostCodex),
		PolicySourceKind:        "codex_project_policy",
		SourceRevision:          SessionSourceFingerprint(readID),
		ContentDigest:           hex.EncodeToString(digest[:]),
		EvidenceRefs:            []string{"codex:config.toml"},
	}, nil
}

// ---- Codex Finite-Assets Inventory ----

// SkillSelectorKind distinguishes path-based and name-based `[[skills.config]]` rules.
type SkillSelectorKind uint8

const (
	SkillSelectorPath SkillSelectorKind = iota + 1
	SkillSelectorName
)

// SkillSelectionRule is one entry in `[[skills.config]]`.
type SkillSelectionRule struct {
	Kind    SkillSelectorKind
	Value   string
	Enabled bool
}

// FiniteSourceSelection is the closed Codex config.toml source selection projection.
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

// SkillEnabled evaluates `[[skills.config]]` with last-matching-rule-wins semantics
// (default enabled = true).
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

// SelectedProfile resolves the active profile name from requested or config.toml's `profile` key.
func SelectedProfile(data []byte, requested string) (string, error) {
	if !utf8.Valid(data) {
		return "", ErrInventoryParse
	}
	var base map[string]any
	if err := toml.Unmarshal(data, &base); err != nil {
		return "", ErrInventoryParse
	}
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

// ParseSourceSelection parses only Codex inventory source selectors from one
// config.toml layer (exact parity with evertrace-codex/src/inventory.rs:116-288).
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
	profileName, err := SelectedProfile(data, requestedProfile)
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
					if !hwcodex.ValidLexicalAbsolutePath(pathVal) {
						return FiniteSourceSelection{}, ErrInventoryParse
					}
					rule = SkillSelectionRule{Kind: SkillSelectorPath, Value: pathVal, Enabled: en}
				case !hasPath && hasName && strings.TrimSpace(nameVal) != "":
					rule = SkillSelectionRule{Kind: SkillSelectorName, Value: strings.TrimSpace(nameVal), Enabled: en}
				default:
					continue // Ambiguous or empty selector ignored.
				}
				// Retain order with latest selector winning.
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
		if !ok || !hwcodex.ValidLexicalAbsolutePath(s) {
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

// PluginSkillPaths parses `.codex-plugin/plugin.json` `skills` entries and
// resolves safe `./`-relative paths beneath pluginRoot.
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

// IsAgentPluginManifest reports whether plugin.json declares an Agent Plugin
// schema (`https://agent-plugins.org/schemas/...`), which Codex legacy finite
// asset scanning explicitly rejects.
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

// AuthoredSkillFields parses Codex's closed scalar-only YAML frontmatter subset
// from SKILL.md bytes (matching evertrace-codex/src/inventory.rs:362-447).
func AuthoredSkillFields(data []byte, fallbackName string) (name, description string, err error) {
	if !utf8.Valid(data) {
		return "", "", ErrAssetInvalid
	}
	text := string(data)
	lines := splitLines(text)
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != "---" {
		return "", "", ErrAssetInvalid
	}
	fields := make(map[string]*string)
	closed := false
	for _, line := range lines[1:] {
		if strings.TrimSpace(line) == "---" {
			closed = true
			break
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if r, _ := utf8.DecodeRuneInString(line); unicode.IsSpace(r) {
			return "", "", ErrAssetUnsupported
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok || !validFrontmatterKey(key) {
			return "", "", ErrAssetUnsupported
		}
		if val != "" {
			if r, _ := utf8.DecodeRuneInString(val); !unicode.IsSpace(r) {
				return "", "", ErrAssetUnsupported
			}
		}
		v := strings.TrimSpace(val)
		var scalar *string
		switch {
		case strings.HasPrefix(v, `"`):
			var decoded string
			if err := json.Unmarshal([]byte(v), &decoded); err != nil {
				return "", "", ErrAssetUnsupported
			}
			scalar = &decoded
		case v == "" || v == "null" || v == "Null" || v == "NULL" || v == "~":
			if key != "name" && key != "description" {
				return "", "", ErrAssetUnsupported
			}
			scalar = nil
		default:
			if strings.ContainsAny(v, "#[]{}&*!|>'\"%@`") ||
				strings.Contains(v, ": ") ||
				strings.HasPrefix(v, "-") || strings.HasPrefix(v, "?") || strings.HasPrefix(v, ":") ||
				v == "true" || v == "false" || v == "yes" || v == "no" {
				return "", "", ErrAssetUnsupported
			}
			if _, err := strconv.ParseFloat(v, 64); err == nil {
				return "", "", ErrAssetUnsupported
			}
			cp := v
			scalar = &cp
		}
		if _, dup := fields[key]; dup {
			if key == "name" || key == "description" {
				return "", "", ErrAssetInvalid
			}
			return "", "", ErrAssetUnsupported
		}
		fields[key] = scalar
	}
	if !closed || len(fields) == 0 {
		return "", "", ErrAssetInvalid
	}
	if _, hasMeta := fields["metadata"]; hasMeta {
		return "", "", ErrAssetUnsupported
	}
	cleanWS := func(s string) string {
		return strings.Join(strings.Fields(s), " ")
	}
	resolvedName := fallbackName
	if np := fields["name"]; np != nil {
		if c := cleanWS(*np); c != "" {
			resolvedName = c
		}
	}
	dp := fields["description"]
	if dp == nil {
		return "", "", ErrAssetInvalid
	}
	resolvedDesc := cleanWS(*dp)
	if resolvedName == "" || utf8.RuneCountInString(resolvedName) > 64 || resolvedDesc == "" {
		return "", "", ErrAssetInvalid
	}
	return resolvedName, resolvedDesc, nil
}

// PlanInventory implements adapter.TrustInventoryAdapter for Codex finite assets.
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
	if !hwcodex.ValidLexicalAbsolutePath(req.HomeDir) ||
		!hwcodex.ValidLexicalAbsolutePath(req.HostConfigDir) ||
		!hwcodex.ValidLexicalAbsolutePath(req.WorktreeRoot) ||
		!hwcodex.ValidLexicalAbsolutePath(req.Cwd) ||
		!hwcodex.PathHasPrefix(req.Cwd, req.WorktreeRoot) {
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
			return plan, security.ErrLimitExceeded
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

	// 1. User-level skill directories & optional model_instructions_file.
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

	// 2. Repository boundary via root_markers (recording DevInoOnly MarkerProofs).
	ancestors := collectAncestors(req.Cwd, req.WorktreeRoot)
	if len(ancestors) > maxAncestorWalk {
		return plan, security.ErrLimitExceeded
	}
	boundary := req.Cwd
	foundBoundary := false
	for _, dir := range ancestors {
		for _, marker := range sel.RootMarkers {
			if !b.consumeItem() {
				return plan, security.ErrLimitExceeded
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

	// Order repository directories top-down from boundary to cwd.
	var repoDirs []string
	for i := len(ancestors) - 1; i >= 0; i-- {
		if hwcodex.PathHasPrefix(ancestors[i], boundary) {
			repoDirs = append(repoDirs, ancestors[i])
		}
	}
	docNames := append([]string{"AGENTS.override.md", "AGENTS.md"}, sel.InstructionFallbackNames...)
	for _, dir := range repoDirs {
		// Check for repo-level .codex/config.toml (must not declare unsupported source overrides).
		hasRepoCodexCfg := false
		if dirRoot, err := security.OpenExternalSource(dir); err == nil {
			if id, err := dirRoot.ProbeRegularFile(ctx, ".codex/config.toml"); err == nil && id != nil {
				hasRepoCodexCfg = true
				if !b.consumeItem() || !b.consumeBytes(id.Size) {
					_ = dirRoot.Close()
					return plan, security.ErrLimitExceeded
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

	// 3. Enabled cached plugins (with strict Agent Plugin rejection).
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
				// Fail closed when an enabled plugin is missing, ambiguous, or an Agent Plugin.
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
				return false, security.ErrLimitExceeded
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

	// Reject Agent Plugin manifests (fail-closed!).
	if apID, err := pRoot.ProbeRegularFile(ctx, "plugin.json"); err == nil && apID != nil {
		if !b.consumeItem() || !b.consumeBytes(apID.Size) {
			return false, security.ErrLimitExceeded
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
		return false, security.ErrLimitExceeded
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
				return security.ErrLimitExceeded
			}
			childRel := e.Name
			if rel != "" {
				childRel = rel + "/" + e.Name
			}
			switch e.Type {
			case security.EntryDirectory:
				if depth >= MaxSkillDepth {
					return security.ErrLimitExceeded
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
		if !hwcodex.PathHasPrefix(cur, worktreeRoot) {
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

func validFrontmatterKey(k string) bool {
	if k == "" {
		return false
	}
	first := k[0]
	if !((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || first == '_') {
		return false
	}
	for i := 1; i < len(k); i++ {
		c := k[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
		if !ok {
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

func splitLines(s string) []string {
	raw := strings.Split(s, "\n")
	for i := range raw {
		raw[i] = strings.TrimSuffix(raw[i], "\r")
	}
	return raw
}
