package agy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"evertrace/internal/adapter"
	"evertrace/internal/buildinfo"
	"evertrace/internal/hostwire"
	"evertrace/internal/hostwire/codex"
)

const (
	pluginSchemaURL   = "https://antigravity.google/schemas/plugin.json"
	pluginDisplayName = "EverTrace"
	pluginDescription = "Local-first engineering memory for Antigravity."
	hookTimeoutSecs   = 10
)

var (
	pluginSuggestedPrompts = [3]string{
		"Search EverTrace memory for prior decisions and context on this repository.",
		"Check EverTrace @due reminders for this workspace.",
		"Save our current decision and verification results to EverTrace memory.",
	}
	flatHookEvents = [3]string{"SessionStart", "PreInvocation", "Stop"}
)

const managedRuleAgentsMD = ManagedRuleMarker + "\n" +
	"# EverTrace Local Memory\n\n" +
	"Use the `evertrace` tool on MCP server `evertrace_memory` (via `call_mcp_tool`, " +
	"`workspace` optional, defaults to `@active` or `/abs/path`):\n\n" +
	"- Search past decisions, root causes, and work episodes before guessing history.\n" +
	"- Save verified durable conclusions/preferences via `action: \"add\"` " +
	"(concise, queued for review).\n" +
	"- On an EverTrace `@due` notice, check pending reminders and act on or update them.\n"

type managedPluginLayout struct {
	configDir   string
	pluginDir   string
	pluginJSON  string
	mcpConfig   string
	hooksJSON   string
	rulesDir    string
	rulesAgents string
}

func resolveManagedPluginLayout(hostConfig string) (managedPluginLayout, error) {
	norm, ok := codex.NormalizeLexicalAbsolute(hostConfig)
	if !ok || filepath.Base(norm) != "mcp_config.json" {
		return managedPluginLayout{}, adapter.ErrInstallInvalidType
	}
	pluginDir := filepath.Dir(norm)
	if filepath.Base(pluginDir) != PluginName {
		return managedPluginLayout{}, adapter.ErrInstallInvalidType
	}
	pluginsDir := filepath.Dir(pluginDir)
	if filepath.Base(pluginsDir) != "plugins" {
		return managedPluginLayout{}, adapter.ErrInstallInvalidType
	}
	configDir := filepath.Dir(pluginsDir)
	if configDir == "/" || configDir == pluginsDir || filepath.Base(configDir) == "" {
		return managedPluginLayout{}, adapter.ErrInstallInvalidType
	}
	rulesDir := filepath.Join(pluginDir, "rules")
	return managedPluginLayout{
		configDir:   configDir,
		pluginDir:   pluginDir,
		pluginJSON:  filepath.Join(pluginDir, "plugin.json"),
		mcpConfig:   norm,
		hooksJSON:   filepath.Join(pluginDir, "hooks.json"),
		rulesDir:    rulesDir,
		rulesAgents: filepath.Join(rulesDir, "AGENTS.md"),
	}, nil
}

// ManagedMCPConfigPath returns `<configDir>/plugins/evertrace/mcp_config.json`.
func ManagedMCPConfigPath(configDir string) string {
	return filepath.Join(configDir, "plugins", PluginName, "mcp_config.json")
}

// ManagedConfigDir returns the parent `<gemini_config_dir>` for a validated
// managed `.../plugins/evertrace/mcp_config.json` path.
func ManagedConfigDir(hostConfig string) (string, error) {
	layout, err := resolveManagedPluginLayout(hostConfig)
	if err != nil {
		return "", err
	}
	return layout.configDir, nil
}

// ManagedPluginDir returns `<gemini_config_dir>/plugins/evertrace` for a
// validated managed `mcp_config.json` path.
func ManagedPluginDir(hostConfig string) (string, error) {
	layout, err := resolveManagedPluginLayout(hostConfig)
	if err != nil {
		return "", err
	}
	return layout.pluginDir, nil
}

// ManagedPluginFiles returns the 4 managed AGY plugin files in canonical order:
// `[plugin.json, mcp_config.json, hooks.json, rules/AGENTS.md]`.
func ManagedPluginFiles(hostConfig string) ([]string, error) {
	layout, err := resolveManagedPluginLayout(hostConfig)
	if err != nil {
		return nil, err
	}
	return []string{
		layout.pluginJSON,
		layout.mcpConfig,
		layout.hooksJSON,
		layout.rulesAgents,
	}, nil
}

// InstalledWiringDetail captures full verified AGY plugin wiring metadata,
// including ordered host executable candidates after `language_server` SemVer
// upgrade resolution and the canonical wiring hash.
type InstalledWiringDetail struct {
	ConfigDir      string
	CLI            string
	Hook           string
	HostExecutable string
	HostCandidates []string
	WiringHash     string
	Files          []adapter.WiringTarget
}

// VerifyWiring implements adapter.InstallAdapter by validating all 4 managed
// AGY plugin files, resolving any upgraded `language_server` SemVer sibling,
// verifying binary metadata, and revalidating TOCTOU FileIdentity stamps.
func (a *Adapter) VerifyWiring(dataRoot, configPath, hostConfig string) (adapter.WiringTargets, error) {
	detail, err := InstalledWiringTargets(dataRoot, configPath, hostConfig)
	if err != nil {
		return adapter.WiringTargets{}, err
	}
	sessionRoots := discoverSessionRootsForConfigDir(detail.ConfigDir)
	return adapter.WiringTargets{
		HostKind:       adapter.HostAgy,
		ConfigDir:      detail.ConfigDir,
		SessionRoots:   sessionRoots,
		HostExecutable: detail.HostExecutable,
		WiringHash:     detail.WiringHash,
		HostCandidates: detail.HostCandidates,
		Files:          detail.Files,
		Verified:       true,
	}, nil
}

func discoverSessionRootsForConfigDir(configDir string) []string {
	geminiDir := filepath.Dir(configDir)
	if geminiDir == "/" || geminiDir == configDir {
		return nil
	}
	var roots []string
	for _, app := range worktreeAppDirs {
		brain := filepath.Join(geminiDir, app, "brain")
		if ok, err := adapter.DirExistsNoSymlink(brain); err == nil && ok {
			roots = append(roots, brain)
		}
	}
	if len(roots) == 0 {
		roots = append(roots, filepath.Join(geminiDir, "antigravity", "brain"))
	}
	return roots
}

// InstalledWiringTargets validates all 4 managed AGY plugin files and returns
// the verified binaries, resolved `language_server` candidates, wiring hash,
// and file identities.
func InstalledWiringTargets(dataRoot, configPath, hostConfig string) (InstalledWiringDetail, error) {
	layout, err := resolveManagedPluginLayout(hostConfig)
	if err != nil {
		return InstalledWiringDetail{}, err
	}
	if !validLexAbs(dataRoot) || !validLexAbs(configPath) {
		return InstalledWiringDetail{}, adapter.ErrInstallInvalidType
	}

	pluginFile, err := openRequiredInstallFile(layout.pluginJSON)
	if err != nil {
		return InstalledWiringDetail{}, err
	}
	defer pluginFile.Close()
	mcpFile, err := openRequiredInstallFile(layout.mcpConfig)
	if err != nil {
		return InstalledWiringDetail{}, err
	}
	defer mcpFile.Close()
	hooksFile, err := openRequiredInstallFile(layout.hooksJSON)
	if err != nil {
		return InstalledWiringDetail{}, err
	}
	defer hooksFile.Close()
	rulesFile, err := openRequiredInstallFile(layout.rulesAgents)
	if err != nil {
		return InstalledWiringDetail{}, err
	}
	defer rulesFile.Close()

	pluginBytes, _ := pluginFile.Original()
	mcpBytes, _ := mcpFile.Original()
	hooksBytes, _ := hooksFile.Original()
	rulesBytes, _ := rulesFile.Original()

	if err := validateManagedPluginJSON(pluginBytes); err != nil {
		return InstalledWiringDetail{}, err
	}
	cli, pinnedHostExe, err := parseManagedMCPConfig(mcpBytes, configPath, layout.mcpConfig)
	if err != nil {
		return InstalledWiringDetail{}, err
	}
	if err := verifyManagedMCPCommand(cli); err != nil {
		return InstalledWiringDetail{}, err
	}
	hostCandidates, err := resolveInstalledHostCandidates(pinnedHostExe)
	if err != nil {
		return InstalledWiringDetail{}, err
	}
	hookExe, err := parseManagedHooksJSON(hooksBytes, dataRoot)
	if err != nil {
		return InstalledWiringDetail{}, err
	}
	if _, err := packageMetadata(hookExe); err != nil {
		return InstalledWiringDetail{}, err
	}
	if err := validateManagedRuleBytes(rulesBytes); err != nil {
		return InstalledWiringDetail{}, err
	}

	wiringHash := computeWiringHash(pluginBytes, mcpBytes, hooksBytes, rulesBytes)

	openFiles := []*adapter.InstallFile{pluginFile, mcpFile, hooksFile, rulesFile}
	targets := make([]adapter.WiringTarget, 0, 4)
	for _, f := range openFiles {
		id, ok := f.OriginalIdentity()
		if !ok {
			return InstalledWiringDetail{}, adapter.ErrInstallInvalidType
		}
		idCopy := id
		if err := f.Revalidate(&idCopy); err != nil {
			return InstalledWiringDetail{}, err
		}
		targets = append(targets, adapter.WiringTarget{
			Path:   f.Path(),
			Mode:   id.Mode & 0o777,
			Exists: true,
			FileID: id,
		})
	}

	return InstalledWiringDetail{
		ConfigDir:      layout.configDir,
		CLI:            cli,
		Hook:           hookExe,
		HostExecutable: hostCandidates[0],
		HostCandidates: hostCandidates,
		WiringHash:     wiringHash,
		Files:          targets,
	}, nil
}

// RegisteredCanaryHostCandidates returns candidate AGY host executables for a
// registered canary refresh, ordered newest SemVer first when a pinned managed
// `language_server` was upgraded and deleted.
func RegisteredCanaryHostCandidates(dataRoot, configPath, hostConfig string) ([]string, error) {
	detail, err := InstalledWiringTargets(dataRoot, configPath, hostConfig)
	if err != nil {
		return nil, err
	}
	return detail.HostCandidates, nil
}

// InstalledWiringHash validates the 4-file AGY plugin installation and returns
// `(mcpBinary, wiringHash)`.
func InstalledWiringHash(dataRoot, configPath, hostConfig string) (string, string, error) {
	detail, err := InstalledWiringTargets(dataRoot, configPath, hostConfig)
	if err != nil {
		return "", "", err
	}
	return detail.CLI, detail.WiringHash, nil
}

// HasServiceManagedWiring reports whether the managed AGY plugin has active
// service-using wiring (either a valid `mcp_config.json` wired to `configPath`
// with a verified EverTrace MCP binary, or a `hooks.json` containing any
// recognized event wired to `dataRoot` and a verified `evertrace-hook`).
func HasServiceManagedWiring(dataRoot, configPath, hostConfig string) bool {
	layout, err := resolveManagedPluginLayout(hostConfig)
	if err != nil {
		return false
	}
	if f, err := adapter.OpenInstallFile(layout.mcpConfig); err == nil {
		raw, exists := f.Original()
		_ = f.Close()
		if exists {
			if cli, _, err := parseManagedMCPConfig(raw, configPath, layout.mcpConfig); err == nil {
				if verifyManagedMCPCommand(cli) == nil {
					return true
				}
			}
		}
	}
	if f, err := adapter.OpenInstallFile(layout.hooksJSON); err == nil {
		raw, exists := f.Original()
		_ = f.Close()
		if exists && hasAnyManagedHookBinary(raw, dataRoot) {
			return true
		}
	}
	return false
}

// HasRemovableManagedWiring implements adapter.InstallAdapter.
// Returns true when the managed plugin directory exists without symlinks and
// contains at least one of the 4 recognized managed plugin files (allowing
// partial installs to be cleaned up while ignoring directories with only user files).
func (a *Adapter) HasRemovableManagedWiring(dataRoot, configPath, hostConfig string) bool {
	_ = dataRoot
	_ = configPath
	return HasRemovableManagedFiles(hostConfig)
}

// HasRemovableManagedFiles checks whether `<config_dir>/plugins/evertrace`
// exists without symlinks and contains at least one recognized managed file.
func HasRemovableManagedFiles(hostConfig string) bool {
	layout, err := resolveManagedPluginLayout(hostConfig)
	if err != nil {
		return false
	}
	exists, err := adapter.DirExistsNoSymlink(layout.pluginDir)
	if err != nil || !exists {
		return false
	}
	for _, p := range []string{layout.pluginJSON, layout.mcpConfig, layout.hooksJSON, layout.rulesAgents} {
		if _, err := lstatNoFollow(p); err == nil {
			return true
		}
	}
	return false
}

// PlanInstall implements adapter.InstallAdapter by validating existing managed
// files (fail-closed on tampered files) and constructing the ordered 4-file
// install or uninstall plan.
func (a *Adapter) PlanInstall(paths adapter.ManagedInstallPaths, uninstall bool) (*adapter.InstallPlan, error) {
	return PlanInstall(paths, uninstall)
}

// PlanInstall builds the ordered 4-file InstallPlan for AGY plugin install or
// uninstall. `paths.HostConfigDir` may be either `<gemini>/config` or
// `<gemini>/config/plugins/evertrace/mcp_config.json`.
func PlanInstall(paths adapter.ManagedInstallPaths, uninstall bool) (*adapter.InstallPlan, error) {
	hostConfig := resolveHostConfigPath(paths.HostConfigDir)
	layout, err := resolveManagedPluginLayout(hostConfig)
	if err != nil {
		return nil, err
	}
	if !validLexAbs(paths.DataRoot) || !validLexAbs(paths.ConfigPath) {
		return nil, adapter.ErrInstallInvalidType
	}

	if uninstall {
		dirExists, err := adapter.DirExistsNoSymlink(layout.pluginDir)
		if err != nil {
			return nil, err
		}
		if !dirExists {
			return &adapter.InstallPlan{HostKind: adapter.HostAgy}, nil
		}
		plan := &adapter.InstallPlan{HostKind: adapter.HostAgy}
		addDelete := func(p string, validate func([]byte) error) error {
			f, err := adapter.OpenInstallFile(p)
			if err != nil {
				return err
			}
			defer f.Close()
			orig, exists := f.Original()
			if !exists {
				return nil
			}
			if err := validate(orig); err != nil {
				return err
			}
			plan.Files = append(plan.Files, adapter.InstallPlanFile{
				Path:   p,
				Mode:   0o600,
				Delete: true,
			})
			return nil
		}
		if err := addDelete(layout.pluginJSON, validateManagedPluginJSON); err != nil {
			return nil, err
		}
		if err := addDelete(layout.mcpConfig, func(b []byte) error {
			return verifyOwnedMCPConfig(b, paths, layout.mcpConfig)
		}); err != nil {
			return nil, err
		}
		if err := addDelete(layout.hooksJSON, func(b []byte) error {
			return verifyOwnedHooksJSON(b, paths)
		}); err != nil {
			return nil, err
		}
		rulesExists, err := adapter.DirExistsNoSymlink(layout.rulesDir)
		if err != nil {
			return nil, err
		}
		if rulesExists {
			if err := addDelete(layout.rulesAgents, validateManagedRuleBytes); err != nil {
				return nil, err
			}
		}
		return plan, nil
	}

	pluginBytes, err := renderPluginJSON()
	if err != nil {
		return nil, err
	}
	mcpBytes, err := renderMCPConfigJSON(paths, layout.mcpConfig)
	if err != nil {
		return nil, err
	}
	hooksBytes, err := renderHooksJSON(paths.HookBinary, paths.DataRoot)
	if err != nil {
		return nil, err
	}
	ruleBytes := []byte(managedRuleAgentsMD)

	// If managed files already exist, fail closed if hand-edited / tampered!
	if dirExists, err := adapter.DirExistsNoSymlink(layout.pluginDir); err != nil {
		return nil, err
	} else if dirExists {
		if err := verifyExistingIfPresent(layout.pluginJSON, validateManagedPluginJSON); err != nil {
			return nil, err
		}
		if err := verifyExistingIfPresent(layout.mcpConfig, func(b []byte) error {
			return verifyOwnedMCPConfig(b, paths, layout.mcpConfig)
		}); err != nil {
			return nil, err
		}
		if err := verifyExistingIfPresent(layout.hooksJSON, func(b []byte) error {
			return verifyOwnedHooksJSON(b, paths)
		}); err != nil {
			return nil, err
		}
		if rulesExists, err := adapter.DirExistsNoSymlink(layout.rulesDir); err != nil {
			return nil, err
		} else if rulesExists {
			if err := verifyExistingIfPresent(layout.rulesAgents, validateManagedRuleBytes); err != nil {
				return nil, err
			}
		}
	}

	return &adapter.InstallPlan{
		HostKind: adapter.HostAgy,
		Files: []adapter.InstallPlanFile{
			{Path: layout.pluginJSON, Mode: 0o600, Content: pluginBytes},
			{Path: layout.mcpConfig, Mode: 0o600, Content: mcpBytes},
			{Path: layout.hooksJSON, Mode: 0o600, Content: hooksBytes},
			{Path: layout.rulesAgents, Mode: 0o600, Content: ruleBytes},
		},
	}, nil
}

// ExecuteInstall performs full transactional 4-file AGY plugin installation
// via `adapter.Tx` / `adapter.InstallFile` with host probing, 0700 parent
// creation, 0600 file publication, TOCTOU revalidation, and automatic
// reverse-order rollback on any error (including postPublish failures).
func ExecuteInstall(
	ctx context.Context,
	paths adapter.ManagedInstallPaths,
	postPublish func() error,
) (*adapter.TxResult, error) {
	hostConfig := resolveHostConfigPath(paths.HostConfigDir)
	layout, err := resolveManagedPluginLayout(hostConfig)
	if err != nil {
		return nil, err
	}
	if _, err := ProbeAgyHost(ctx, paths.HostExecutable, layout.configDir); err != nil {
		return nil, err
	}
	for _, dir := range []string{layout.pluginDir, layout.rulesDir} {
		if err := adapter.EnsureInstallParent(dir); err != nil {
			return nil, err
		}
	}
	plan, err := PlanInstall(paths, false)
	if err != nil {
		return nil, err
	}
	return applyInstallPlan(plan, postPublish, nil)
}

// ExecuteUninstall performs full transactional 4-file AGY plugin removal via
// `adapter.Tx` / `adapter.InstallFile`, failing closed on tampered managed
// files, rolling back cleanly on postPublish failure, and removing empty
// `rules/` and `plugins/evertrace/` directories on success.
func ExecuteUninstall(
	paths adapter.ManagedInstallPaths,
	postPublish func() error,
) (*adapter.TxResult, error) {
	hostConfig := resolveHostConfigPath(paths.HostConfigDir)
	layout, err := resolveManagedPluginLayout(hostConfig)
	if err != nil {
		return nil, err
	}
	plan, err := PlanInstall(paths, true)
	if err != nil {
		return nil, err
	}
	cleanup := func() {
		_ = os.Remove(layout.rulesDir)
		_ = os.Remove(layout.pluginDir)
	}
	return applyInstallPlan(plan, postPublish, cleanup)
}

func applyInstallPlan(
	plan *adapter.InstallPlan,
	postPublish func() error,
	onSuccess func(),
) (*adapter.TxResult, error) {
	tx := adapter.NewTx()
	defer tx.Close()

	for _, pf := range plan.Files {
		var (
			f   *adapter.InstallFile
			err error
		)
		if pf.Delete {
			f, err = tx.StageDelete(pf.Path)
		} else {
			f, err = tx.Stage(pf.Path, pf.Content)
		}
		if err != nil {
			return nil, err
		}
		if pf.Mode != 0 {
			f.SetMode(pf.Mode)
		}
	}

	res, err := tx.Commit(postPublish)
	if err != nil {
		return nil, err
	}
	if onSuccess != nil {
		onSuccess()
	}
	return res, nil
}

func resolveHostConfigPath(hostConfigOrDir string) string {
	if filepath.Base(hostConfigOrDir) == "mcp_config.json" {
		return hostConfigOrDir
	}
	return ManagedMCPConfigPath(hostConfigOrDir)
}

func openRequiredInstallFile(path string) (*adapter.InstallFile, error) {
	f, err := adapter.OpenInstallFile(path)
	if err != nil {
		return nil, err
	}
	if _, exists := f.Original(); !exists {
		_ = f.Close()
		return nil, adapter.ErrInstallInvalidType
	}
	return f, nil
}

func verifyExistingIfPresent(path string, validate func([]byte) error) error {
	f, err := adapter.OpenInstallFile(path)
	if err != nil {
		return err
	}
	defer f.Close()
	orig, exists := f.Original()
	if !exists {
		return nil
	}
	return validate(orig)
}

func renderPluginJSON() ([]byte, error) {
	version := buildinfo.Version
	if !ValidVersion(version) {
		version = "0.0.0"
	}
	payload := struct {
		Schema           string    `json:"$schema"`
		Name             string    `json:"name"`
		DisplayName      string    `json:"displayName"`
		Version          string    `json:"version"`
		Description      string    `json:"description"`
		SuggestedPrompts [3]string `json:"suggestedPrompts"`
	}{
		Schema:           pluginSchemaURL,
		Name:             PluginName,
		DisplayName:      pluginDisplayName,
		Version:          version,
		Description:      pluginDescription,
		SuggestedPrompts: pluginSuggestedPrompts,
	}
	return renderPrettyJSON(payload)
}

func renderMCPConfigJSON(paths adapter.ManagedInstallPaths, hostConfig string) ([]byte, error) {
	if !validLexAbs(paths.McpBinary) ||
		!validLexAbs(paths.ConfigPath) ||
		!validLexAbs(paths.HostExecutable) ||
		!validLexAbs(hostConfig) {
		return nil, adapter.ErrInstallInvalidType
	}
	args := []string{
		"--config", paths.ConfigPath,
		"--mcp",
		"--host-executable", paths.HostExecutable,
		"--host-config", hostConfig,
	}
	payload := map[string]any{
		"mcpServers": map[string]any{
			MCPServerKey: map[string]any{
				"command": paths.McpBinary,
				"args":    args,
			},
		},
	}
	return renderPrettyJSON(payload)
}

// FormatHookCommand formats `<hook_abs> --runtime-snapshot <data_root>/runtime/hook-runtime-v1.json`
// with POSIX single-quoting matching Rust `format_hook_command` and cross_audit D2.
func FormatHookCommand(hookExe, dataRoot string) (string, error) {
	if !validLexAbs(hookExe) || !validLexAbs(dataRoot) {
		return "", adapter.ErrInstallInvalidType
	}
	qHook, err := adapter.ShellQuotePath(hookExe)
	if err != nil {
		return "", err
	}
	snapPath := filepath.Join(dataRoot, hostwire.SnapshotRelPath)
	qSnap, err := adapter.ShellQuotePath(snapPath)
	if err != nil {
		return "", err
	}
	return qHook + " --runtime-snapshot " + qSnap, nil
}

// ParseHookCommand validates and extracts the hook binary path from a managed
// hook command string wired to `<dataRoot>/runtime/hook-runtime-v1.json`.
func ParseHookCommand(command, dataRoot string) (string, error) {
	snapPath := filepath.Join(dataRoot, hostwire.SnapshotRelPath)
	qSnap, err := adapter.ShellQuotePath(snapPath)
	if err != nil {
		return "", err
	}
	rawSuffix := " --runtime-snapshot " + qSnap
	quoted, ok := strings.CutSuffix(command, rawSuffix)
	if !ok {
		normRoot, valid := codex.NormalizeLexicalAbsolute(dataRoot)
		if !valid {
			return "", adapter.ErrInstallInvalidType
		}
		qNorm, err := adapter.ShellQuotePath(filepath.Join(normRoot, hostwire.SnapshotRelPath))
		if err != nil {
			return "", err
		}
		quoted, ok = strings.CutSuffix(command, " --runtime-snapshot "+qNorm)
		if !ok {
			return "", adapter.ErrInstallInvalidType
		}
	}
	if !strings.HasPrefix(quoted, "'") || !strings.HasSuffix(quoted, "'") || len(quoted) < 2 {
		return "", adapter.ErrInstallInvalidType
	}
	inner := quoted[1 : len(quoted)-1]
	raw := strings.ReplaceAll(inner, `'\''`, "'")
	norm, valid := codex.NormalizeLexicalAbsolute(raw)
	if !valid {
		return "", adapter.ErrInstallInvalidType
	}
	reQuoted, err := adapter.ShellQuotePath(raw)
	if err != nil || reQuoted != quoted {
		return "", adapter.ErrInstallInvalidType
	}
	return norm, nil
}

func renderHooksJSON(hookExe, dataRoot string) ([]byte, error) {
	cmd, err := FormatHookCommand(hookExe, dataRoot)
	if err != nil {
		return nil, err
	}
	handler := map[string]any{
		"type":    "command",
		"command": cmd,
		"timeout": hookTimeoutSecs,
	}
	group := make(map[string]any, len(flatHookEvents)+1)
	for _, ev := range flatHookEvents {
		group[ev] = []any{handler}
	}
	group["PreToolUse"] = []any{
		map[string]any{
			"matcher": PreToolUseMatcher,
			"hooks":   []any{handler},
		},
	}
	return renderPrettyJSON(map[string]any{
		ManagedHookKey: group,
	})
}

func renderPrettyJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, adapter.ErrInstallInvalidType
	}
	out := buf.Bytes()
	if int64(len(out)) > adapter.MaxInstallFileBytes {
		return nil, adapter.ErrInstallResourceExhausted
	}
	return out, nil
}

func unmarshalStrictSingle(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return adapter.ErrInstallInvalidType
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return adapter.ErrInstallInvalidType
	}
	return nil
}

type managedPluginJSON struct {
	Schema           *string  `json:"$schema"`
	Name             *string  `json:"name"`
	DisplayName      *string  `json:"displayName"`
	Version          *string  `json:"version"`
	Description      *string  `json:"description"`
	SuggestedPrompts []string `json:"suggestedPrompts"`
}

func validateManagedPluginJSON(raw []byte) error {
	var parsed managedPluginJSON
	if err := unmarshalStrictSingle(raw, &parsed); err != nil {
		return err
	}
	if parsed.Schema == nil || *parsed.Schema != pluginSchemaURL ||
		parsed.Name == nil || *parsed.Name != PluginName ||
		parsed.DisplayName == nil || *parsed.DisplayName != pluginDisplayName ||
		parsed.Description == nil || *parsed.Description != pluginDescription ||
		parsed.Version == nil || !ValidVersion(*parsed.Version) ||
		len(parsed.SuggestedPrompts) != len(pluginSuggestedPrompts) {
		return adapter.ErrInstallInvalidType
	}
	for i, exp := range pluginSuggestedPrompts {
		if parsed.SuggestedPrompts[i] != exp {
			return adapter.ErrInstallInvalidType
		}
	}
	return nil
}

type managedMCPConfigJSON struct {
	MCPServers map[string]managedMCPEntryJSON `json:"mcpServers"`
}

type managedMCPEntryJSON struct {
	Command *string  `json:"command"`
	Args    []string `json:"args"`
}

func parseManagedMCPConfig(raw []byte, expectedConfig, expectedHostConfig string) (command, hostExe string, err error) {
	var parsed managedMCPConfigJSON
	if err := unmarshalStrictSingle(raw, &parsed); err != nil {
		return "", "", err
	}
	if len(parsed.MCPServers) != 1 {
		return "", "", adapter.ErrInstallInvalidType
	}
	entry, ok := parsed.MCPServers[MCPServerKey]
	if !ok || entry.Command == nil || len(entry.Args) != 7 {
		return "", "", adapter.ErrInstallInvalidType
	}
	cmdNorm, ok := codex.NormalizeLexicalAbsolute(*entry.Command)
	if !ok {
		return "", "", adapter.ErrInstallInvalidType
	}
	if entry.Args[0] != "--config" ||
		entry.Args[2] != "--mcp" ||
		entry.Args[3] != "--host-executable" ||
		entry.Args[5] != "--host-config" {
		return "", "", adapter.ErrInstallInvalidType
	}
	cfgNorm, ok1 := codex.NormalizeLexicalAbsolute(entry.Args[1])
	exeNorm, ok2 := codex.NormalizeLexicalAbsolute(entry.Args[4])
	hostCfgNorm, ok3 := codex.NormalizeLexicalAbsolute(entry.Args[6])
	if !ok1 || !ok2 || !ok3 {
		return "", "", adapter.ErrInstallInvalidType
	}
	if expectedConfig != "" {
		expCfgNorm, ok := codex.NormalizeLexicalAbsolute(expectedConfig)
		if !ok || expCfgNorm != cfgNorm {
			return "", "", adapter.ErrInstallInvalidType
		}
	}
	if expectedHostConfig != "" {
		expHostNorm, ok := codex.NormalizeLexicalAbsolute(expectedHostConfig)
		if !ok || expHostNorm != hostCfgNorm {
			return "", "", adapter.ErrInstallInvalidType
		}
	}
	return cmdNorm, exeNorm, nil
}

func verifyManagedMCPCommand(command string) error {
	base := filepath.Base(command)
	if base != "evertrace-mcp" && base != "evertrace" {
		return adapter.ErrInstallInvalidType
	}
	_, err := packageMetadata(command)
	return err
}

func verifyOwnedMCPConfig(raw []byte, paths adapter.ManagedInstallPaths, hostConfig string) error {
	command, _, err := parseManagedMCPConfig(raw, paths.ConfigPath, hostConfig)
	if err != nil {
		return err
	}
	mcpNorm, okMcp := codex.NormalizeLexicalAbsolute(paths.McpBinary)
	if okMcp && command == mcpNorm {
		return nil
	}
	// Also tolerate sibling `evertrace` binary if installed by legacy CLI path.
	if okMcp && filepath.Dir(command) == filepath.Dir(mcpNorm) && filepath.Base(command) == "evertrace" {
		return nil
	}
	return adapter.ErrInstallInvalidType
}

type managedHookHandlerJSON struct {
	Type    *string `json:"type"`
	Command *string `json:"command"`
	Timeout *uint64 `json:"timeout"`
}

type managedPreToolUseEntryJSON struct {
	Matcher *string                  `json:"matcher"`
	Hooks   []managedHookHandlerJSON `json:"hooks"`
}

func parseHookHandler(h managedHookHandlerJSON, dataRoot string) (string, error) {
	if h.Type == nil || *h.Type != "command" ||
		h.Command == nil ||
		h.Timeout == nil || *h.Timeout != hookTimeoutSecs {
		return "", adapter.ErrInstallInvalidType
	}
	return ParseHookCommand(*h.Command, dataRoot)
}

func parseManagedHooksJSON(raw []byte, dataRoot string) (string, error) {
	root, ok := parseJSONObjectBytes(raw)
	if !ok || len(root) != 1 {
		return "", adapter.ErrInstallInvalidType
	}
	groupRaw, ok := root[ManagedHookKey]
	if !ok {
		return "", adapter.ErrInstallInvalidType
	}
	group, ok := parseJSONObjectBytes(groupRaw)
	if !ok || len(group) != len(flatHookEvents)+1 {
		return "", adapter.ErrInstallInvalidType
	}

	preRaw, ok := group["PreToolUse"]
	if !ok {
		return "", adapter.ErrInstallInvalidType
	}
	var preEntries []managedPreToolUseEntryJSON
	if err := unmarshalStrictSingle(preRaw, &preEntries); err != nil {
		return "", err
	}
	if len(preEntries) != 1 ||
		preEntries[0].Matcher == nil ||
		*preEntries[0].Matcher != PreToolUseMatcher ||
		len(preEntries[0].Hooks) != 1 {
		return "", adapter.ErrInstallInvalidType
	}
	hookExe, err := parseHookHandler(preEntries[0].Hooks[0], dataRoot)
	if err != nil {
		return "", err
	}

	for _, ev := range flatHookEvents {
		evRaw, ok := group[ev]
		if !ok {
			return "", adapter.ErrInstallInvalidType
		}
		var handlers []managedHookHandlerJSON
		if err := unmarshalStrictSingle(evRaw, &handlers); err != nil {
			return "", err
		}
		if len(handlers) != 1 {
			return "", adapter.ErrInstallInvalidType
		}
		evHook, err := parseHookHandler(handlers[0], dataRoot)
		if err != nil || evHook != hookExe {
			return "", adapter.ErrInstallInvalidType
		}
	}
	return hookExe, nil
}

func verifyOwnedHooksJSON(raw []byte, paths adapter.ManagedInstallPaths) error {
	hookExe, err := parseManagedHooksJSON(raw, paths.DataRoot)
	if err != nil {
		return err
	}
	expectedHook, ok := codex.NormalizeLexicalAbsolute(paths.HookBinary)
	if !ok || hookExe != expectedHook {
		return adapter.ErrInstallInvalidType
	}
	return nil
}

func isVerifiedEvertraceHook(hook string) bool {
	if filepath.Base(hook) != "evertrace-hook" {
		return false
	}
	_, err := packageMetadata(hook)
	return err == nil
}

func hasAnyManagedHookBinary(raw []byte, dataRoot string) bool {
	root, ok := parseJSONObjectBytes(raw)
	if !ok {
		return false
	}
	groupRaw, ok := root[ManagedHookKey]
	if !ok {
		return false
	}
	group, ok := parseJSONObjectBytes(groupRaw)
	if !ok {
		return false
	}
	matchesHandler := func(hRaw json.RawMessage) bool {
		var h managedHookHandlerJSON
		if err := unmarshalStrictSingle(hRaw, &h); err != nil {
			return false
		}
		exe, err := parseHookHandler(h, dataRoot)
		return err == nil && isVerifiedEvertraceHook(exe)
	}

	for _, ev := range flatHookEvents {
		evRaw, exists := group[ev]
		if !exists {
			continue
		}
		var arr []json.RawMessage
		if json.Unmarshal(evRaw, &arr) == nil {
			for _, item := range arr {
				if matchesHandler(item) {
					return true
				}
			}
		}
	}
	if preRaw, exists := group["PreToolUse"]; exists {
		var entries []json.RawMessage
		if json.Unmarshal(preRaw, &entries) == nil {
			for _, entryRaw := range entries {
				obj, ok := parseJSONObjectBytes(entryRaw)
				if !ok {
					continue
				}
				hooksRaw, exists := obj["hooks"]
				if !exists {
					continue
				}
				var hooks []json.RawMessage
				if json.Unmarshal(hooksRaw, &hooks) == nil {
					for _, h := range hooks {
						if matchesHandler(h) {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

func validateManagedRuleBytes(raw []byte) error {
	if bytes.Equal(raw, []byte(managedRuleAgentsMD)) {
		return nil
	}
	return adapter.ErrInstallInvalidType
}

// resolveInstalledHostCandidates validates a pinned host executable and, for
// managed `language_server` paths, automatically resolves the newest safe
// SemVer sibling when the pinned version was deleted by an upgrade, while
// failing closed if the pinned binary still exists with tampered permissions.
func resolveInstalledHostCandidates(pinned string) ([]string, error) {
	if _, _, _, isLS := parseManagedLanguageServerPath(pinned); isLS {
		uid := currentUID()
		_, err := lstatNoFollow(pinned)
		switch {
		case err == nil:
			canonical, err := validateHostExecutable(pinned)
			if err != nil {
				return nil, err
			}
			if canonical != pinned {
				return nil, adapter.ErrInstallInvalidType
			}
			if !IsManagedLanguageServerMatch(pinned, pinned, uid) {
				return nil, adapter.ErrInstallInvalidPermissions
			}
			return []string{pinned}, nil
		case errors.Is(err, errSafeNotFound):
			all := ResolveManagedLanguageServers(pinned, uid)
			candidates := make([]string, 0, len(all))
			for _, cand := range all {
				if canonical, err := validateHostExecutable(cand); err == nil && canonical == cand {
					candidates = append(candidates, cand)
				}
			}
			if len(candidates) == 0 {
				return nil, adapter.ErrInstallIO
			}
			return candidates, nil
		default:
			return nil, adapter.ErrInstallIO
		}
	}
	if _, err := validateHostExecutable(pinned); err != nil {
		return nil, err
	}
	return []string{pinned}, nil
}

func computeWiringHash(pluginBytes, mcpBytes, hooksBytes, rulesBytes []byte) string {
	h := sha256.New()
	h.Write([]byte("evertrace-agy-wiring-v1\x00"))
	var lenBuf [8]byte
	for _, part := range [][]byte{pluginBytes, mcpBytes, hooksBytes, rulesBytes} {
		binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(part)))
		h.Write(lenBuf[:])
		h.Write(part)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func validLexAbs(path string) bool {
	_, ok := codex.NormalizeLexicalAbsolute(path)
	return ok
}
