package pi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"evertrace/internal/adapter"
	hwcodex "evertrace/internal/hostwire/codex"
	"evertrace/internal/model"
	"evertrace/internal/security"

	"golang.org/x/sys/unix"
)

const (
	maxSettingsFileBytes     int64 = 256 * 1024
	maxSettingsArrayLen            = 256
	maxSettingsEntryLen            = 1024
	maxSkillDepth                  = 6
	defaultMaxInventoryItems       = 4096
)

var (
	ErrInventoryParse  = errors.New("pi: invalid inventory settings or paths")
	ErrInventoryBudget = fmt.Errorf("%w: pi inventory planning budget exceeded", adapter.ErrInventoryBudget)
)

// ContextFilenames lists Pi's context documentation files walked from
// worktree_root..=cwd and inside `<agent_dir>`.
var ContextFilenames = []string{
	"AGENTS.override.md",
	"AGENTS.md",
	"AGENTS.MD",
	"CLAUDE.md",
	"CLAUDE.MD",
}

// SystemPromptFilenames lists Pi's system prompt files in `<agent_dir>` and
// trusted `<cwd>/.pi/`.
var SystemPromptFilenames = []string{
	"SYSTEM.md",
	"APPEND_SYSTEM.md",
}

// ResourceKind classifies Pi's selectable resource directories.
type ResourceKind uint8

const (
	ResourceSkills ResourceKind = iota + 1
	ResourcePrompts
	ResourceExtensions
)

// InventoryScope separates global/user vs project/repository Pi settings.
type InventoryScope string

const (
	InventoryScopeUser       InventoryScope = "global"
	InventoryScopeRepository InventoryScope = "repository"
)

// ResourceFlags captures static Pi CLI flags affecting asset discovery.
type ResourceFlags struct {
	NoSkills           bool
	NoPrompts          bool
	NoExtensions       bool
	NoContextFiles     bool
	SelectionsObserved bool
}

// ParseHostArgs parses Pi process argv for static resource toggles. Dynamic
// resource override flags (`-e`/`--extension`, `--skill`, `--prompt-template`,
// `--system-prompt`, `--append-system-prompt`, `--session-dir`, `--agent-dir`)
// mark SelectionsObserved = false fail-closed. Stops parsing at `--`.
func ParseHostArgs(args []string) ResourceFlags {
	flags := ResourceFlags{SelectionsObserved: true}
	for i := 1; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "--":
			return flags
		case "--no-skills", "-ns":
			flags.NoSkills = true
		case "--no-prompt-templates", "-np":
			flags.NoPrompts = true
		case "--no-extensions", "-ne":
			flags.NoExtensions = true
		case "--no-context-files", "-nc":
			flags.NoContextFiles = true
		case "-e", "--extension", "--skill", "--prompt-template",
			"--system-prompt", "--append-system-prompt",
			"--session-dir", "--agent-dir":
			flags.SelectionsObserved = false
			i++
		default:
			for _, prefix := range []string{
				"--extension=", "--skill=", "--prompt-template=",
				"--system-prompt=", "--append-system-prompt=",
				"--session-dir=", "--agent-dir=",
			} {
				if strings.HasPrefix(arg, prefix) {
					flags.SelectionsObserved = false
					break
				}
			}
		}
	}
	return flags
}

// ResourceSelectorSet holds parsed selectors for one Pi resource kind.
type ResourceSelectorSet struct {
	ExtraPaths    []string
	Excludes      []string
	ForceIncludes []string
	ForceExcludes []string
}

// IsEmpty reports whether no selector overrides or extra paths are configured.
func (s ResourceSelectorSet) IsEmpty() bool {
	return len(s.ExtraPaths) == 0 &&
		len(s.Excludes) == 0 &&
		len(s.ForceIncludes) == 0 &&
		len(s.ForceExcludes) == 0
}

// PathEnabled evaluates Pi's `isEnabledByOverrides` precedence:
// `!pattern` -> `+path` -> `-path`.
func (s ResourceSelectorSet) PathEnabled(filePath, baseDir string) bool {
	enabled := true
	if len(s.Excludes) > 0 && matchesAnyPattern(filePath, s.Excludes, baseDir) {
		enabled = false
	}
	if len(s.ForceIncludes) > 0 && matchesAnyExact(filePath, s.ForceIncludes, baseDir) {
		enabled = true
	}
	if len(s.ForceExcludes) > 0 && matchesAnyExact(filePath, s.ForceExcludes, baseDir) {
		enabled = false
	}
	return enabled
}

// SettingsLayer holds parsed resource selectors from one Pi `settings.json`.
type SettingsLayer struct {
	Skills      ResourceSelectorSet
	Prompts     ResourceSelectorSet
	Extensions  ResourceSelectorSet
	HasPackages bool
	Observed    bool
}

// ParseSettingsLayer parses one already-authorized Pi `settings.json` layer
// (global `<agent_dir>/settings.json` with baseDir = agentDir, or trusted
// project `<cwd>/.pi/settings.json` with baseDir = `<cwd>/.pi`).
func ParseSettingsLayer(data []byte, baseDir, home string) (SettingsLayer, error) {
	normBase, okBase := hwcodex.NormalizeLexicalAbsolute(baseDir)
	normHome, okHome := hwcodex.NormalizeLexicalAbsolute(home)
	if !okBase || !okHome || !utf8.Valid(data) {
		return SettingsLayer{}, ErrInventoryParse
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})

	var root map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&root); err != nil || root == nil {
		return SettingsLayer{}, ErrInventoryParse
	}
	var trailing any
	if dec.Decode(&trailing) == nil {
		return SettingsLayer{}, ErrInventoryParse
	}

	layer := SettingsLayer{Observed: true}

	if rawSkills, exists := root["skills"]; exists {
		entries, err := extractSkillsEntries(rawSkills)
		if err != nil {
			return SettingsLayer{}, err
		}
		layer.Skills = parseSelectorEntries(entries, normBase, normHome, &layer.Observed)
	}
	if rawPrompts, exists := root["prompts"]; exists {
		entries, err := extractStringArray(rawPrompts)
		if err != nil {
			return SettingsLayer{}, err
		}
		layer.Prompts = parseSelectorEntries(entries, normBase, normHome, &layer.Observed)
	}
	if rawExt, exists := root["extensions"]; exists {
		entries, err := extractStringArray(rawExt)
		if err != nil {
			return SettingsLayer{}, err
		}
		layer.Extensions = parseSelectorEntries(entries, normBase, normHome, &layer.Observed)
	}
	if rawPkg, exists := root["packages"]; exists {
		var pkgs []json.RawMessage
		if err := json.Unmarshal(rawPkg, &pkgs); err != nil {
			return SettingsLayer{}, ErrInventoryParse
		}
		if len(pkgs) > 0 {
			layer.HasPackages = true
			// External npm/git packages cannot be statically observed locally.
			layer.Observed = false
		}
	}
	return layer, nil
}

// ScopedSelectors groups selectors for one scope (global User vs Repository).
type ScopedSelectors struct {
	Skills     ResourceSelectorSet
	Prompts    ResourceSelectorSet
	Extensions ResourceSelectorSet
}

// SelectorFor returns the selector set for kind.
func (s ScopedSelectors) SelectorFor(kind ResourceKind) ResourceSelectorSet {
	switch kind {
	case ResourceSkills:
		return s.Skills
	case ResourcePrompts:
		return s.Prompts
	case ResourceExtensions:
		return s.Extensions
	default:
		return ResourceSelectorSet{}
	}
}

// SourceSelection keeps global and project selectors strictly isolated and
// enforces Pi trust.json gating for project settings.
type SourceSelection struct {
	Flags          ResourceFlags
	User           ScopedSelectors
	Project        ScopedSelectors
	ProjectTrusted bool
	Observed       bool
}

// NewSourceSelection combines optional global/project settings layers, Pi
// project trust evidence, and host CLI flags.
func NewSourceSelection(
	global *SettingsLayer,
	project *SettingsLayer,
	trust ProjectTrustEvidence,
	flags ResourceFlags,
) SourceSelection {
	projectTrusted := trust.Decision.IsTrusted()
	sel := SourceSelection{
		Flags:          flags,
		ProjectTrusted: projectTrusted,
		Observed:       flags.SelectionsObserved,
	}
	if global != nil {
		sel.Observed = sel.Observed && global.Observed
		sel.User = ScopedSelectors{
			Skills:     global.Skills,
			Prompts:    global.Prompts,
			Extensions: global.Extensions,
		}
	}
	if projectTrusted && project != nil {
		sel.Observed = sel.Observed && project.Observed
		sel.Project = ScopedSelectors{
			Skills:     project.Skills,
			Prompts:    project.Prompts,
			Extensions: project.Extensions,
		}
	}
	return sel
}

// SelectorFor returns the scope-isolated selector set for (scope, kind).
func (s SourceSelection) SelectorFor(scope InventoryScope, kind ResourceKind) ResourceSelectorSet {
	if scope == InventoryScopeRepository {
		return s.Project.SelectorFor(kind)
	}
	return s.User.SelectorFor(kind)
}

// KindEnabled reports whether kind is enabled by CLI flags.
func (s SourceSelection) KindEnabled(kind ResourceKind) bool {
	switch kind {
	case ResourceSkills:
		return !s.Flags.NoSkills
	case ResourcePrompts:
		return !s.Flags.NoPrompts
	case ResourceExtensions:
		return !s.Flags.NoExtensions
	default:
		return false
	}
}

// AssetEnabled reports whether filePath is enabled in (scope, kind), always
// excluding EverTrace's own managed Pi extension.
func (s SourceSelection) AssetEnabled(
	scope InventoryScope,
	kind ResourceKind,
	filePath string,
	baseDir string,
	agentDir string,
) bool {
	if !s.KindEnabled(kind) {
		return false
	}
	if kind == ResourceExtensions && IsManagedEvertraceExtension(filePath, agentDir) {
		return false
	}
	return s.SelectorFor(scope, kind).PathEnabled(filePath, baseDir)
}

// IsManagedEvertraceExtension reports whether path is EverTrace's own managed
// Pi extension (`<agent_dir>/extensions/evertrace[/index.ts]`).
func IsManagedEvertraceExtension(path, agentDir string) bool {
	managed := filepath.Join(agentDir, "extensions", "evertrace")
	return hwcodex.PathHasPrefix(path, managed)
}

// InstructionFileDescriptor identifies a candidate context or system-prompt doc.
type InstructionFileDescriptor struct {
	Scope InventoryScope
	Path  string
}

// AssetRootDescriptor identifies one Pi asset discovery root and its trust gate.
type AssetRootDescriptor struct {
	Scope              InventoryScope
	AssetKind          adapter.AssetKind
	ResourceKind       ResourceKind
	Root               string
	SelectorBaseDir    string
	ScanAllowed        bool
	TrustGatedExcluded bool
}

// PiAssetPlan is the detailed Pi-specific finite asset discovery plan.
type PiAssetPlan struct {
	InstructionFiles   []InstructionFileDescriptor
	Roots              []AssetRootDescriptor
	ProjectTrusted     bool
	SelectionsObserved bool
}

// BuildFiniteAssetPlan constructs the exact Pi finite asset plan:
//   - `<cwd>/.pi/{skills,prompts,extensions,SYSTEM.md,APPEND_SYSTEM.md}` live
//     STRICTLY at `<cwd>/.pi` (NEVER ancestor `.pi/` directories!) and are
//     gated on `selection.ProjectTrusted`.
//   - `.agents/skills` and context docs walk `worktree_root..=cwd`.
//   - Untrusted project roots are emitted with `ScanAllowed=false` and
//     `TrustGatedExcluded=true`.
func BuildFiniteAssetPlan(
	home string,
	agentDir string,
	worktreeRoot string,
	cwd string,
	selection SourceSelection,
) (PiAssetPlan, error) {
	normHome, ok1 := hwcodex.NormalizeLexicalAbsolute(home)
	normAgent, ok2 := hwcodex.NormalizeLexicalAbsolute(agentDir)
	normWT, ok3 := hwcodex.NormalizeLexicalAbsolute(worktreeRoot)
	normCwd, ok4 := hwcodex.NormalizeLexicalAbsolute(cwd)
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return PiAssetPlan{}, ErrInventoryParse
	}
	if !hwcodex.PathHasPrefix(normCwd, normWT) {
		return PiAssetPlan{}, ErrInventoryParse
	}

	trusted := selection.ProjectTrusted

	var ancestorDirs []string
	cur := normCwd
	for {
		ancestorDirs = append(ancestorDirs, cur)
		if cur == normWT {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	for i, j := 0, len(ancestorDirs)-1; i < j; i, j = i+1, j-1 {
		ancestorDirs[i], ancestorDirs[j] = ancestorDirs[j], ancestorDirs[i]
	}

	var instructionFiles []InstructionFileDescriptor
	seenInstr := make(map[string]struct{})
	pushInstr := func(scope InventoryScope, path string) {
		if _, dup := seenInstr[path]; dup {
			return
		}
		seenInstr[path] = struct{}{}
		instructionFiles = append(instructionFiles, InstructionFileDescriptor{
			Scope: scope,
			Path:  path,
		})
	}

	if !selection.Flags.NoContextFiles {
		for _, fn := range ContextFilenames {
			pushInstr(InventoryScopeUser, filepath.Join(normAgent, fn))
		}
		for _, dir := range ancestorDirs {
			for _, fn := range ContextFilenames {
				pushInstr(InventoryScopeRepository, filepath.Join(dir, fn))
			}
		}
	}

	for _, fn := range SystemPromptFilenames {
		pushInstr(InventoryScopeUser, filepath.Join(normAgent, fn))
		if trusted {
			pushInstr(InventoryScopeRepository, filepath.Join(normCwd, ".pi", fn))
		}
	}

	var roots []AssetRootDescriptor
	pushRoot := func(desc AssetRootDescriptor) {
		for _, existing := range roots {
			if existing.Scope == desc.Scope &&
				existing.AssetKind == desc.AssetKind &&
				existing.Root == desc.Root {
				return
			}
		}
		roots = append(roots, desc)
	}

	userAgentsDir := filepath.Join(normHome, ".agents")
	userAgentsSkills := filepath.Join(userAgentsDir, "skills")

	// User-scope roots.
	pushRoot(AssetRootDescriptor{
		Scope:           InventoryScopeUser,
		AssetKind:       adapter.AssetKindSkill,
		ResourceKind:    ResourceSkills,
		Root:            filepath.Join(normAgent, "skills"),
		SelectorBaseDir: normAgent,
		ScanAllowed:     selection.KindEnabled(ResourceSkills),
	})
	pushRoot(AssetRootDescriptor{
		Scope:           InventoryScopeUser,
		AssetKind:       adapter.AssetKindSkill,
		ResourceKind:    ResourceSkills,
		Root:            userAgentsSkills,
		SelectorBaseDir: userAgentsDir,
		ScanAllowed:     selection.KindEnabled(ResourceSkills),
	})
	pushRoot(AssetRootDescriptor{
		Scope:           InventoryScopeUser,
		AssetKind:       adapter.AssetKindPrompt,
		ResourceKind:    ResourcePrompts,
		Root:            filepath.Join(normAgent, "prompts"),
		SelectorBaseDir: normAgent,
		ScanAllowed:     selection.KindEnabled(ResourcePrompts),
	})
	pushRoot(AssetRootDescriptor{
		Scope:           InventoryScopeUser,
		AssetKind:       adapter.AssetKindExtension,
		ResourceKind:    ResourceExtensions,
		Root:            filepath.Join(normAgent, "extensions"),
		SelectorBaseDir: normAgent,
		ScanAllowed:     selection.KindEnabled(ResourceExtensions),
	})

	// Project-scope `.pi/` roots live ONLY at `<cwd>/.pi` (strictly trust-gated).
	piDir := filepath.Join(normCwd, ".pi")
	for _, spec := range []struct {
		subdir   string
		asset    adapter.AssetKind
		resource ResourceKind
	}{
		{"skills", adapter.AssetKindSkill, ResourceSkills},
		{"prompts", adapter.AssetKindPrompt, ResourcePrompts},
		{"extensions", adapter.AssetKindExtension, ResourceExtensions},
	} {
		pushRoot(AssetRootDescriptor{
			Scope:              InventoryScopeRepository,
			AssetKind:          spec.asset,
			ResourceKind:       spec.resource,
			Root:               filepath.Join(piDir, spec.subdir),
			SelectorBaseDir:    piDir,
			ScanAllowed:        trusted && selection.KindEnabled(spec.resource),
			TrustGatedExcluded: !trusted,
		})
	}

	// Project-scope ancestor `.agents/skills` across worktree_root..=cwd (trust-gated).
	for _, dir := range ancestorDirs {
		agentsDir := filepath.Join(dir, ".agents")
		skillsRoot := filepath.Join(agentsDir, "skills")
		if skillsRoot == userAgentsSkills {
			continue
		}
		pushRoot(AssetRootDescriptor{
			Scope:              InventoryScopeRepository,
			AssetKind:          adapter.AssetKindSkill,
			ResourceKind:       ResourceSkills,
			Root:               skillsRoot,
			SelectorBaseDir:    agentsDir,
			ScanAllowed:        trusted && selection.KindEnabled(ResourceSkills),
			TrustGatedExcluded: !trusted,
		})
	}

	// Extra local paths declared in global and trusted project settings.json.
	for _, layer := range []struct {
		scope   InventoryScope
		scoped  ScopedSelectors
		baseDir string
	}{
		{InventoryScopeUser, selection.User, normAgent},
		{InventoryScopeRepository, selection.Project, piDir},
	} {
		for _, kindSpec := range []struct {
			resource ResourceKind
			asset    adapter.AssetKind
		}{
			{ResourceSkills, adapter.AssetKindSkill},
			{ResourcePrompts, adapter.AssetKindPrompt},
			{ResourceExtensions, adapter.AssetKindExtension},
		} {
			for _, extra := range layer.scoped.SelectorFor(kindSpec.resource).ExtraPaths {
				trustBlocked := layer.scope == InventoryScopeRepository && !trusted
				pushRoot(AssetRootDescriptor{
					Scope:              layer.scope,
					AssetKind:          kindSpec.asset,
					ResourceKind:       kindSpec.resource,
					Root:               extra,
					SelectorBaseDir:    layer.baseDir,
					ScanAllowed:        !trustBlocked && selection.KindEnabled(kindSpec.resource),
					TrustGatedExcluded: trustBlocked,
				})
			}
		}
	}

	return PiAssetPlan{
		InstructionFiles:   instructionFiles,
		Roots:              roots,
		ProjectTrusted:     trusted,
		SelectionsObserved: selection.Observed,
	}, nil
}

// PlanInventory implements adapter.TrustInventoryAdapter.PlanInventory for Pi.
//
// CRITICAL INVARIANT: evaluates `<agent_dir>/trust.json` at `req.Cwd` FIRST and
// short-circuits BEFORE opening or parsing `<cwd>/.pi/settings.json` whenever
// `req.Cwd` is untrusted (ExplicitFalse, ExplicitNull, Absent, or
// req.TrustEvidence.State == TrustUntrusted). A malformed `<cwd>/.pi/settings.json`
// on an untrusted subdir is NEVER touched!
func (*Adapter) PlanInventory(
	ctx context.Context,
	req adapter.InventoryPlanReq,
	budget *adapter.PlanBudget,
) (adapter.FiniteAssetPlan, error) {
	return PlanInventoryWithFlags(ctx, req, ResourceFlags{
		SelectionsObserved: !req.DynamicCLIFlag,
	}, budget)
}

// PlanInventoryWithFlags executes Pi inventory planning with explicit CLI
// ResourceFlags.
func PlanInventoryWithFlags(
	ctx context.Context,
	req adapter.InventoryPlanReq,
	flags ResourceFlags,
	budget *adapter.PlanBudget,
) (adapter.FiniteAssetPlan, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return adapter.FiniteAssetPlan{}, ctx.Err()
	}
	if budget != nil && !budget.Deadline.IsZero() && time.Now().After(budget.Deadline) {
		return adapter.FiniteAssetPlan{}, ErrInventoryBudget
	}
	walkCtx := ctx
	if budget != nil && !budget.Deadline.IsZero() {
		var cancel context.CancelFunc
		walkCtx, cancel = context.WithDeadline(ctx, budget.Deadline)
		defer cancel()
	}
	if req.DynamicCLIFlag {
		flags.SelectionsObserved = false
	}

	normHome, okHome := hwcodex.NormalizeLexicalAbsolute(req.HomeDir)
	normWT, okWT := hwcodex.NormalizeLexicalAbsolute(req.WorktreeRoot)
	normCwd, okCwd := hwcodex.NormalizeLexicalAbsolute(req.Cwd)
	if !okHome || !okWT || !okCwd || !hwcodex.PathHasPrefix(normCwd, normWT) {
		return adapter.FiniteAssetPlan{}, ErrInventoryParse
	}

	agentDir := req.HostConfigDir
	if agentDir == "" {
		resolved, err := DefaultAgentDir(normHome, "")
		if err != nil {
			return adapter.FiniteAssetPlan{}, ErrInventoryParse
		}
		agentDir = resolved
	}
	normAgent, okAgent := hwcodex.NormalizeLexicalAbsolute(agentDir)
	if !okAgent {
		return adapter.FiniteAssetPlan{}, ErrInventoryParse
	}

	maxBytes := int64(0)
	if budget != nil && budget.MaxBytes > 0 {
		maxBytes = budget.MaxBytes
	}
	var bytesRead int64
	chargeBytes := func(n int) error {
		if maxBytes <= 0 {
			return nil
		}
		bytesRead += int64(n)
		if bytesRead > maxBytes {
			return ErrInventoryBudget
		}
		return nil
	}

	// Step 1: Read <agent_dir>/trust.json and evaluate trust at exact req.Cwd.
	trustStore, trustID, trustBytes, err := ReadTrustStore(normAgent)
	if err != nil {
		return adapter.FiniteAssetPlan{}, err
	}
	if err := chargeBytes(len(trustBytes)); err != nil {
		return adapter.FiniteAssetPlan{}, err
	}
	trustEvidence, err := trustStore.Lookup(normCwd)
	if err != nil {
		return adapter.FiniteAssetPlan{}, err
	}
	// Caller-supplied explicit Untrusted always dominates (fail-closed).
	if req.TrustEvidence.State == model.TrustUntrusted && trustEvidence.Decision.IsTrusted() {
		trustEvidence = ProjectTrustEvidence{
			Decision:    TrustExplicitFalse,
			MatchedPath: normCwd,
		}
	}

	// Step 2: Read optional global <agent_dir>/settings.json.
	var (
		globalLayer *SettingsLayer
		markers     []adapter.MarkerProofSpec
	)
	markers = append(markers, adapter.MarkerProofSpec{
		Path:       filepath.Join(normWT, ".git"),
		DevInoOnly: true,
	})
	if trustID != nil {
		markers = append(markers, adapter.MarkerProofSpec{
			Path: filepath.Join(normAgent, "trust.json"),
		})
	}
	globalBytes, _, hasGlobal, err := readSafeOptionalOwnedFile(normAgent, "settings.json", maxSettingsFileBytes)
	if err != nil {
		return adapter.FiniteAssetPlan{}, err
	}
	if hasGlobal {
		if err := chargeBytes(len(globalBytes)); err != nil {
			return adapter.FiniteAssetPlan{}, err
		}
		parsed, err := ParseSettingsLayer(globalBytes, normAgent, normHome)
		if err != nil {
			return adapter.FiniteAssetPlan{}, err
		}
		globalLayer = &parsed
		markers = append(markers, adapter.MarkerProofSpec{
			Path: filepath.Join(normAgent, "settings.json"),
		})
	}

	// Step 3: SHORT-CIRCUIT on untrusted cwd BEFORE ever opening <cwd>/.pi/settings.json!
	var projectLayer *SettingsLayer
	if trustEvidence.Decision.IsTrusted() {
		piDir := filepath.Join(normCwd, ".pi")
		projBytes, _, hasProj, err := readSafeOptionalOwnedFile(piDir, "settings.json", maxSettingsFileBytes)
		if err != nil {
			return adapter.FiniteAssetPlan{}, err
		}
		if hasProj {
			if err := chargeBytes(len(projBytes)); err != nil {
				return adapter.FiniteAssetPlan{}, err
			}
			parsed, err := ParseSettingsLayer(projBytes, piDir, normHome)
			if err != nil {
				return adapter.FiniteAssetPlan{}, err
			}
			projectLayer = &parsed
			markers = append(markers, adapter.MarkerProofSpec{
				Path: filepath.Join(piDir, "settings.json"),
			})
		}
	}

	selection := NewSourceSelection(globalLayer, projectLayer, trustEvidence, flags)
	detailed, err := BuildFiniteAssetPlan(normHome, normAgent, normWT, normCwd, selection)
	if err != nil {
		return adapter.FiniteAssetPlan{}, err
	}

	out := adapter.FiniteAssetPlan{
		HostKind:           adapter.HostPi,
		SelectionsObserved: detailed.SelectionsObserved,
		MarkerProofs:       markers,
	}

	remainingItems := defaultMaxInventoryItems
	if budget != nil && budget.MaxItems > 0 {
		remainingItems = budget.MaxItems
	}
	consumeItem := func() error {
		if ctx.Err() != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return ErrInventoryBudget
			}
			return ctx.Err()
		}
		if budget != nil && !budget.Deadline.IsZero() && !time.Now().Before(budget.Deadline) {
			return ErrInventoryBudget
		}
		if remainingItems <= 0 {
			return ErrInventoryBudget
		}
		remainingItems--
		return nil
	}

	type assetDedupKey struct {
		scope   string
		absPath string
		kind    adapter.AssetKind
	}
	seenAssets := make(map[assetDedupKey]struct{})
	appendUniqueAsset := func(a adapter.PlannedAsset) {
		key := assetDedupKey{
			scope:   a.Scope,
			absPath: filepath.Join(a.RootDir, filepath.FromSlash(a.RelPath)),
			kind:    a.Kind,
		}
		if _, dup := seenAssets[key]; dup {
			return
		}
		seenAssets[key] = struct{}{}
		out.Assets = append(out.Assets, a)
	}

	for _, instr := range detailed.InstructionFiles {
		if err := consumeItem(); err != nil {
			return adapter.FiniteAssetPlan{}, err
		}
		kind := adapter.AssetKindContextDoc
		base := filepath.Base(instr.Path)
		if base == "SYSTEM.md" || base == "APPEND_SYSTEM.md" {
			kind = adapter.AssetKindPrompt
		}
		appendUniqueAsset(adapter.PlannedAsset{
			Kind:     kind,
			RootDir:  filepath.Dir(instr.Path),
			RelPath:  base,
			Scope:    string(instr.Scope),
			Optional: true,
		})
	}

	for _, r := range detailed.Roots {
		if !r.ScanAllowed {
			if r.TrustGatedExcluded {
				out.Warnings = append(out.Warnings, "trust_gated_excluded:"+r.Root)
			}
			continue
		}
		scope := string(r.Scope)
		if r.Scope == InventoryScopeRepository && hwcodex.PathHasPrefix(r.Root, filepath.Join(normCwd, ".pi")) {
			scope = "cwd"
		}
		if err := collectPiRootAssets(
			walkCtx,
			ctx,
			r,
			scope,
			normAgent,
			selection,
			&remainingItems,
			consumeItem,
			appendUniqueAsset,
		); err != nil {
			return adapter.FiniteAssetPlan{}, err
		}
	}

	return out, nil
}

func collectPiRootAssets(
	walkCtx context.Context,
	parentCtx context.Context,
	r AssetRootDescriptor,
	scope string,
	normAgent string,
	selection SourceSelection,
	remainingItems *int,
	consumeItem func() error,
	appendUniqueAsset func(adapter.PlannedAsset),
) error {
	if r.ResourceKind == ResourceExtensions && IsManagedEvertraceExtension(r.Root, normAgent) {
		return nil
	}

	var st unix.Stat_t
	if err := unix.Fstatat(unix.AT_FDCWD, r.Root, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return checkAncestorsNoSymlink(r.Root)
		}
		return ErrInventoryParse
	}

	mapWalkErr := func(err error) error {
		if errors.Is(err, security.ErrDeadline) || errors.Is(err, context.DeadlineExceeded) {
			if parentCtx.Err() != nil && !errors.Is(parentCtx.Err(), context.DeadlineExceeded) {
				return parentCtx.Err()
			}
			return ErrInventoryBudget
		}
		if errors.Is(err, security.ErrLimitExceeded) {
			return ErrInventoryBudget
		}
		return ErrInventoryParse
	}

	switch st.Mode & unix.S_IFMT {
	case unix.S_IFREG:
		parentDir := filepath.Dir(r.Root)
		base := filepath.Base(r.Root)
		parentRoot, err := security.OpenExternalSource(parentDir)
		if err != nil {
			return mapWalkErr(err)
		}
		defer parentRoot.Close()

		fileID, err := parentRoot.ProbeRegularFile(walkCtx, base)
		if err != nil {
			return mapWalkErr(err)
		}
		if fileID == nil {
			return nil
		}
		if err := consumeItem(); err != nil {
			return err
		}
		if !selection.AssetEnabled(r.Scope, r.ResourceKind, r.Root, r.SelectorBaseDir, normAgent) {
			return nil
		}
		appendUniqueAsset(adapter.PlannedAsset{
			Kind:     r.AssetKind,
			RootDir:  parentDir,
			RelPath:  base,
			Scope:    scope,
			Optional: false,
		})
		return nil

	case unix.S_IFDIR:
		root, err := security.OpenExternalSource(r.Root)
		if err != nil {
			return mapWalkErr(err)
		}
		defer root.Close()

		var walk func(rel string, depth int) error
		walk = func(rel string, depth int) error {
			include := func(name string) bool {
				if strings.HasPrefix(name, ".") || name == "node_modules" {
					return false
				}
				if r.ResourceKind == ResourceExtensions {
					childRel := name
					if rel != "" {
						childRel = rel + "/" + name
					}
					absPath := filepath.Join(r.Root, filepath.FromSlash(childRel))
					if IsManagedEvertraceExtension(absPath, normAgent) {
						return false
					}
				}
				return true
			}

			windowLimit := *remainingItems
			if windowLimit <= 0 {
				windowLimit = 1
			}
			entries, hasMore, err := root.ListDirectoryWindow(walkCtx, rel, "", windowLimit, include)
			if err != nil {
				return mapWalkErr(err)
			}

			for _, e := range entries {
				if err := consumeItem(); err != nil {
					return err
				}
				childRel := e.Name
				if rel != "" {
					childRel = rel + "/" + e.Name
				}
				absPath := filepath.Join(r.Root, filepath.FromSlash(childRel))

				switch e.Type {
				case security.EntryUnsupported:
					return ErrInventoryParse
				case security.EntryDirectory:
					switch r.ResourceKind {
					case ResourceSkills:
						if depth >= maxSkillDepth {
							return ErrInventoryBudget
						}
						if err := walk(childRel, depth+1); err != nil {
							return err
						}
					case ResourceExtensions:
						if depth == 0 {
							if err := walk(childRel, 1); err != nil {
								return err
							}
						}
					case ResourcePrompts:
						// Pi prompts only scan depth-0 regular .md files.
					}
				case security.EntryFile:
					matched := false
					switch r.ResourceKind {
					case ResourceSkills:
						matched = e.Name == "SKILL.md" || (depth == 0 && strings.HasSuffix(e.Name, ".md"))
					case ResourcePrompts:
						matched = depth == 0 && strings.HasSuffix(e.Name, ".md")
					case ResourceExtensions:
						if depth == 0 {
							matched = strings.HasSuffix(e.Name, ".ts") || strings.HasSuffix(e.Name, ".js")
						} else if depth == 1 {
							matched = e.Name == "index.ts" || e.Name == "index.js"
						}
					}
					if !matched {
						continue
					}
					if !selection.AssetEnabled(r.Scope, r.ResourceKind, absPath, r.SelectorBaseDir, normAgent) {
						continue
					}
					appendUniqueAsset(adapter.PlannedAsset{
						Kind:     r.AssetKind,
						RootDir:  r.Root,
						RelPath:  childRel,
						Scope:    scope,
						Optional: false,
					})
				}
			}
			if hasMore {
				return ErrInventoryBudget
			}
			return nil
		}

		if err := walk("", 0); err != nil {
			return err
		}
		if err := root.Revalidate(); err != nil {
			return mapWalkErr(err)
		}
		return nil

	default:
		return ErrInventoryParse
	}
}

func checkAncestorsNoSymlink(path string) error {
	cur := filepath.Dir(path)
	for {
		var st unix.Stat_t
		err := unix.Fstatat(unix.AT_FDCWD, cur, &st, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil {
			if st.Mode&unix.S_IFMT != unix.S_IFDIR {
				return ErrInventoryParse
			}
		} else if !errors.Is(err, unix.ENOENT) {
			return ErrInventoryParse
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return nil
}

// IsSupportedGlobPattern validates that pattern uses only the minimatch subset
// faithfully implemented by GlobMatch. Unsupported syntax fails closed.
func IsSupportedGlobPattern(pattern string) bool {
	if strings.ContainsAny(pattern, `{}\`) {
		return false
	}
	for i := 0; i+1 < len(pattern); i++ {
		if pattern[i+1] == '(' {
			switch pattern[i] {
			case '@', '!', '+', '*', '?':
				return false
			}
		}
	}
	for _, seg := range strings.Split(pattern, "/") {
		if strings.Contains(seg, "**") && seg != "**" {
			return false
		}
		for i := 0; i < len(seg); {
			switch seg[i] {
			case '[':
				j := i + 1
				if j < len(seg) && (seg[j] == '!' || seg[j] == '^') {
					j++
				}
				start := j
				for j < len(seg) && seg[j] != ']' {
					if seg[j] == '[' {
						return false
					}
					j++
				}
				if j >= len(seg) || j == start {
					return false
				}
				i = j + 1
			case ']':
				return false
			default:
				i++
			}
		}
	}
	return true
}

// GlobMatch is a segment-aware glob matcher faithful to Pi's default minimatch
// (`dot: false`): `*`, `?`, and `[...]` never cross `/`, and `**` matches 0+
// non-dot segments.
func GlobMatch(pattern, text string) bool {
	pSegs := strings.Split(pattern, "/")
	tSegs := strings.Split(text, "/")
	dp := make([]bool, len(tSegs)+1)
	dp[0] = true
	for _, pSeg := range pSegs {
		next := make([]bool, len(tSegs)+1)
		if pSeg == "**" {
			next[0] = dp[0]
			for ti, tSeg := range tSegs {
				next[ti+1] = dp[ti+1] || (next[ti] && !strings.HasPrefix(tSeg, "."))
			}
		} else {
			for ti, tSeg := range tSegs {
				if dp[ti] && segmentGlobMatch(pSeg, tSeg) {
					next[ti+1] = true
				}
			}
		}
		dp = next
	}
	return dp[len(tSegs)]
}

func segmentGlobMatch(pattern, text string) bool {
	if strings.HasPrefix(text, ".") && !strings.HasPrefix(pattern, ".") {
		return false
	}
	p := []rune(pattern)
	t := []rune(text)
	dp := make([]bool, len(t)+1)
	dp[0] = true
	for pi := 0; pi < len(p); {
		next := make([]bool, len(t)+1)
		switch p[pi] {
		case '*':
			next[0] = dp[0]
			for ti := range t {
				next[ti+1] = dp[ti+1] || next[ti]
			}
			pi++
		case '?':
			copy(next[1:], dp[:len(t)])
			pi++
		case '[':
			end := pi + 1
			if end < len(p) && (p[end] == '!' || p[end] == '^') {
				end++
			}
			for end < len(p) && p[end] != ']' {
				end++
			}
			if end >= len(p) {
				return false
			}
			class := p[pi+1 : end]
			for ti, ch := range t {
				if dp[ti] && charClassMatches(class, ch) {
					next[ti+1] = true
				}
			}
			pi = end + 1
		default:
			lit := p[pi]
			for ti, ch := range t {
				if dp[ti] && ch == lit {
					next[ti+1] = true
				}
			}
			pi++
		}
		dp = next
	}
	return dp[len(t)]
}

func charClassMatches(class []rune, ch rune) bool {
	negated := false
	body := class
	if len(class) > 0 && (class[0] == '!' || class[0] == '^') {
		negated = true
		body = class[1:]
	}
	matched := false
	for i := 0; i < len(body); {
		if i+2 < len(body) && body[i+1] == '-' {
			if ch >= body[i] && ch <= body[i+2] {
				matched = true
				break
			}
			i += 3
		} else {
			if ch == body[i] {
				matched = true
				break
			}
			i++
		}
	}
	if negated {
		return !matched
	}
	return matched
}

func extractStringArray(raw json.RawMessage) ([]string, error) {
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, ErrInventoryParse
	}
	if len(items) > maxSettingsArrayLen {
		return nil, ErrInventoryParse
	}
	out := make([]string, len(items))
	for i, item := range items {
		var s string
		if err := json.Unmarshal(item, &s); err != nil {
			return nil, ErrInventoryParse
		}
		if s == "" || len(s) > maxSettingsEntryLen || hasControlChars(s) {
			return nil, ErrInventoryParse
		}
		out[i] = s
	}
	return out, nil
}

func extractSkillsEntries(raw json.RawMessage) ([]string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		return extractStringArray(trimmed)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
		return nil, ErrInventoryParse
	}
	if dirs, exists := obj["customDirectories"]; exists {
		return extractStringArray(dirs)
	}
	return nil, nil
}

func parseSelectorEntries(entries []string, baseDir, home string, observed *bool) ResourceSelectorSet {
	var set ResourceSelectorSet
	for _, entry := range entries {
		switch {
		case strings.HasPrefix(entry, "!"):
			pattern := entry[1:]
			if pattern != "" {
				norm := strings.TrimPrefix(pattern, "./")
				if IsSupportedGlobPattern(norm) {
					set.Excludes = append(set.Excludes, pattern)
				} else {
					*observed = false
				}
			}
		case strings.HasPrefix(entry, "+"):
			p := entry[1:]
			if p != "" {
				set.ForceIncludes = append(set.ForceIncludes, normalizeExactPattern(p, home))
			}
		case strings.HasPrefix(entry, "-"):
			p := entry[1:]
			if p != "" {
				set.ForceExcludes = append(set.ForceExcludes, normalizeExactPattern(p, home))
			}
		case strings.HasPrefix(entry, "builtin:"):
			continue
		case strings.ContainsAny(entry, "*?[{"):
			*observed = false
		default:
			if resolved, ok := resolveLocalSettingPath(entry, baseDir, home); ok {
				if !sliceContains(set.ExtraPaths, resolved) {
					set.ExtraPaths = append(set.ExtraPaths, resolved)
				}
			} else {
				*observed = false
			}
		}
	}
	return set
}

func resolveLocalSettingPath(raw, baseDir, home string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}
	for _, prefix := range []string{"npm:", "git:", "github:", "http:", "https:", "ssh:"} {
		if strings.HasPrefix(trimmed, prefix) {
			return "", false
		}
	}
	var candidate string
	switch {
	case trimmed == "~":
		candidate = home
	case strings.HasPrefix(trimmed, "~/"):
		candidate = filepath.Join(home, trimmed[2:])
	case strings.HasPrefix(trimmed, "/"):
		candidate = trimmed
	default:
		candidate = filepath.Join(baseDir, trimmed)
	}
	return hwcodex.NormalizeAbsolutePath(candidate)
}

func normalizeExactPattern(pattern, home string) string {
	stripped := strings.TrimPrefix(pattern, "./")
	if stripped == "~" {
		return home
	}
	if strings.HasPrefix(stripped, "~/") {
		return filepath.Join(home, stripped[2:])
	}
	return stripped
}

func matchesAnyExact(filePath string, patterns []string, baseDir string) bool {
	rel, hasRel := relPathStrict(baseDir, filePath)
	isSkill := filepath.Base(filePath) == "SKILL.md"
	var parentDir, parentRel string
	var hasParentRel bool
	if isSkill {
		parentDir = filepath.Dir(filePath)
		parentRel, hasParentRel = relPathStrict(baseDir, parentDir)
	}
	for _, pattern := range patterns {
		norm := strings.TrimPrefix(pattern, "./")
		if (hasRel && rel == norm) || filePath == norm {
			return true
		}
		if isSkill && ((hasParentRel && parentRel == norm) || parentDir == norm) {
			return true
		}
	}
	return false
}

func matchesAnyPattern(filePath string, patterns []string, baseDir string) bool {
	rel, hasRel := relPathStrict(baseDir, filePath)
	name := filepath.Base(filePath)
	isSkill := name == "SKILL.md"
	var parentDir, parentRel, parentName string
	var hasParentRel bool
	if isSkill {
		parentDir = filepath.Dir(filePath)
		parentName = filepath.Base(parentDir)
		parentRel, hasParentRel = relPathStrict(baseDir, parentDir)
	}
	for _, pattern := range patterns {
		norm := strings.TrimPrefix(pattern, "./")
		if (hasRel && GlobMatch(norm, rel)) || GlobMatch(norm, name) || GlobMatch(norm, filePath) {
			return true
		}
		if isSkill && ((hasParentRel && GlobMatch(norm, parentRel)) || GlobMatch(norm, parentName) || GlobMatch(norm, parentDir)) {
			return true
		}
	}
	return false
}

func relPathStrict(baseDir, target string) (string, bool) {
	if !hwcodex.PathHasPrefix(target, baseDir) || target == baseDir {
		return "", false
	}
	if baseDir == "/" {
		return strings.TrimPrefix(target, "/"), true
	}
	return strings.TrimPrefix(target, baseDir+"/"), true
}

func sliceContains(vals []string, target string) bool {
	for _, v := range vals {
		if v == target {
			return true
		}
	}
	return false
}
