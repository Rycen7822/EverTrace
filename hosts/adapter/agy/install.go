package agy

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"

	"evertrace/core/buildinfo"
	"evertrace/edge/wire"
	"evertrace/hosts/adapter"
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
	norm, ok := wire.NormalizeLexicalAbsolute(hostConfig)
	if !ok || filepath.Base(norm) != "mcp_config.json" {
		return managedPluginLayout{}, adapter.ErrInstallInvalidType
	}
	pluginDir := filepath.Dir(norm)
	pluginsDir := filepath.Dir(pluginDir)
	configDir := filepath.Dir(pluginsDir)
	if filepath.Base(pluginDir) != PluginName ||
		filepath.Base(pluginsDir) != "plugins" ||
		configDir == "/" || configDir == pluginsDir || filepath.Base(configDir) == "" {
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

func ManagedMCPConfigPath(configDir string) string {
	return filepath.Join(configDir, "plugins", PluginName, "mcp_config.json")
}

func ManagedPluginDir(hostConfig string) (string, error) {
	layout, err := resolveManagedPluginLayout(hostConfig)
	if err != nil {
		return "", err
	}
	return layout.pluginDir, nil
}

type InstalledWiringDetail struct {
	ConfigDir      string
	CLI            string
	Hook           string
	HostExecutable string
	HostCandidates []string
	WiringHash     string
	Files          []adapter.WiringTarget
}

func (a *Adapter) VerifyWiring(dataRoot, configPath, hostConfig string) (adapter.WiringTargets, error) {
	detail, err := InstalledWiringTargets(dataRoot, configPath, hostConfig)
	if err != nil {
		return adapter.WiringTargets{}, err
	}
	return adapter.WiringTargets{
		HostKind:       adapter.HostAgy,
		ConfigDir:      detail.ConfigDir,
		SessionRoots:   discoverSessionRootsForConfigDir(detail.ConfigDir),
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

func InstalledWiringTargets(dataRoot, configPath, hostConfig string) (InstalledWiringDetail, error) {
	layout, err := resolveManagedPluginLayout(hostConfig)
	if err != nil {
		return InstalledWiringDetail{}, err
	}
	if !validLexAbs(dataRoot) || !validLexAbs(configPath) {
		return InstalledWiringDetail{}, adapter.ErrInstallInvalidType
	}

	paths := [4]string{layout.pluginJSON, layout.mcpConfig, layout.hooksJSON, layout.rulesAgents}
	var (
		openFiles [4]*adapter.InstallFile
		raws      [4][]byte
	)
	defer func() {
		for _, f := range openFiles {
			if f != nil {
				_ = f.Close()
			}
		}
	}()
	for i, p := range paths {
		f, err := adapter.OpenInstallFile(p)
		if err != nil {
			return InstalledWiringDetail{}, err
		}
		openFiles[i] = f
		raw, exists := f.Original()
		if !exists {
			return InstalledWiringDetail{}, adapter.ErrInstallInvalidType
		}
		raws[i] = raw
	}

	if err := validateManagedPluginJSON(raws[0]); err != nil {
		return InstalledWiringDetail{}, err
	}
	cli, pinnedHostExe, err := parseManagedMCPConfig(raws[1], configPath, layout.mcpConfig)
	if err != nil || verifyManagedMCPCommand(cli) != nil {
		if err != nil {
			return InstalledWiringDetail{}, err
		}
		return InstalledWiringDetail{}, adapter.ErrInstallInvalidType
	}
	hostCandidates, err := resolveInstalledHostCandidates(pinnedHostExe)
	if err != nil {
		return InstalledWiringDetail{}, err
	}
	hookExe, err := parseManagedHooksJSON(raws[2], dataRoot)
	if err != nil {
		return InstalledWiringDetail{}, err
	}
	if _, err := adapter.ValidatePackageBinary(hookExe); err != nil {
		return InstalledWiringDetail{}, err
	}
	if err := validateManagedRuleBytes(raws[3]); err != nil {
		return InstalledWiringDetail{}, err
	}

	targets := make([]adapter.WiringTarget, 0, 4)
	for _, f := range openFiles {
		id, ok := f.OriginalIdentity()
		if !ok {
			return InstalledWiringDetail{}, adapter.ErrInstallInvalidType
		}
		if err := f.Revalidate(&id); err != nil {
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
		WiringHash:     computeWiringHash(raws[0], raws[1], raws[2], raws[3]),
		Files:          targets,
	}, nil
}

func HasServiceManagedWiring(dataRoot, configPath, hostConfig string) bool {
	layout, err := resolveManagedPluginLayout(hostConfig)
	if err != nil {
		return false
	}
	if raw, ok := readExistingInstallBytes(layout.mcpConfig); ok {
		if cli, _, err := parseManagedMCPConfig(raw, configPath, layout.mcpConfig); err == nil && verifyManagedMCPCommand(cli) == nil {
			return true
		}
	}
	if raw, ok := readExistingInstallBytes(layout.hooksJSON); ok {
		for _, exe := range collectManagedHookBinaries(raw, dataRoot) {
			if filepath.Base(exe) == "evertrace-hook" {
				if _, err := adapter.ValidatePackageBinary(exe); err == nil {
					return true
				}
			}
		}
	}
	return false
}

func (a *Adapter) HasRemovableManagedWiring(_, _, hostConfig string) bool {
	return HasRemovableManagedFiles(hostConfig)
}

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

func (a *Adapter) PlanInstall(paths adapter.ManagedInstallPaths, uninstall bool) (*adapter.InstallPlan, error) {
	return PlanInstall(paths, uninstall)
}

func PlanInstall(paths adapter.ManagedInstallPaths, uninstall bool) (*adapter.InstallPlan, error) {
	hostConfig := paths.HostConfigDir
	if filepath.Base(hostConfig) != "mcp_config.json" {
		hostConfig = ManagedMCPConfigPath(hostConfig)
	}
	layout, err := resolveManagedPluginLayout(hostConfig)
	if err != nil {
		return nil, err
	}
	if !validLexAbs(paths.DataRoot) || !validLexAbs(paths.ConfigPath) {
		return nil, adapter.ErrInstallInvalidType
	}

	type managedSpec struct {
		path      string
		needRules bool
		validate  func([]byte) error
	}
	specs := []managedSpec{
		{path: layout.pluginJSON, validate: validateManagedPluginJSON},
		{path: layout.mcpConfig, validate: func(b []byte) error { return verifyOwnedMCPConfig(b, paths, layout.mcpConfig) }},
		{path: layout.hooksJSON, validate: func(b []byte) error { return verifyOwnedHooksJSON(b, paths) }},
		{path: layout.rulesAgents, needRules: true, validate: validateManagedRuleBytes},
	}

	dirExists, err := adapter.DirExistsNoSymlink(layout.pluginDir)
	if err != nil {
		return nil, err
	}
	var rulesExists bool
	if dirExists {
		rulesExists, err = adapter.DirExistsNoSymlink(layout.rulesDir)
		if err != nil {
			return nil, err
		}
	}

	if uninstall {
		plan := &adapter.InstallPlan{HostKind: adapter.HostAgy}
		if !dirExists {
			return plan, nil
		}
		for _, sp := range specs {
			if sp.needRules && !rulesExists {
				continue
			}
			f, err := adapter.OpenInstallFile(sp.path)
			if err != nil {
				return nil, err
			}
			orig, exists := f.Original()
			_ = f.Close()
			if !exists {
				continue
			}
			if err := sp.validate(orig); err != nil {
				return nil, err
			}
			plan.Files = append(plan.Files, adapter.InstallPlanFile{Path: sp.path, Mode: 0o600, Delete: true})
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

	if dirExists {
		for _, sp := range specs {
			if sp.needRules && !rulesExists {
				continue
			}
			f, err := adapter.OpenInstallFile(sp.path)
			if err != nil {
				return nil, err
			}
			orig, exists := f.Original()
			_ = f.Close()
			if exists {
				if err := sp.validate(orig); err != nil {
					return nil, err
				}
			}
		}
	}

	return &adapter.InstallPlan{
		HostKind: adapter.HostAgy,
		Files: []adapter.InstallPlanFile{
			{Path: layout.pluginJSON, Mode: 0o600, Content: pluginBytes},
			{Path: layout.mcpConfig, Mode: 0o600, Content: mcpBytes},
			{Path: layout.hooksJSON, Mode: 0o600, Content: hooksBytes},
			{Path: layout.rulesAgents, Mode: 0o600, Content: []byte(managedRuleAgentsMD)},
		},
	}, nil
}

func readExistingInstallBytes(path string) ([]byte, bool) {
	f, err := adapter.OpenInstallFile(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	return f.Original()
}

func renderPluginJSON() ([]byte, error) {
	version := buildinfo.Version
	if !ValidVersion(version) {
		version = "0.0.0"
	}
	return adapter.MarshalPrettyJSON(managedPluginJSON{
		Schema:           pluginSchemaURL,
		Name:             PluginName,
		DisplayName:      pluginDisplayName,
		Version:          version,
		Description:      pluginDescription,
		SuggestedPrompts: pluginSuggestedPrompts[:],
	})
}

func renderMCPConfigJSON(paths adapter.ManagedInstallPaths, hostConfig string) ([]byte, error) {
	if !validLexAbs(paths.McpBinary) || !validLexAbs(paths.ConfigPath) ||
		!validLexAbs(paths.HostExecutable) || !validLexAbs(hostConfig) {
		return nil, adapter.ErrInstallInvalidType
	}
	args, err := adapter.FormatMCPLocatorArgs(paths.ConfigPath, paths.HostExecutable, hostConfig)
	if err != nil {
		return nil, err
	}
	return adapter.MarshalPrettyJSON(map[string]any{
		"mcpServers": map[string]any{
			MCPServerKey: map[string]any{"command": paths.McpBinary, "args": args},
		},
	})
}

func renderHooksJSON(hookExe, dataRoot string) ([]byte, error) {
	if !validLexAbs(hookExe) || !validLexAbs(dataRoot) {
		return nil, adapter.ErrInstallInvalidType
	}
	cmd, err := adapter.FormatHookCommand(hookExe, dataRoot)
	if err != nil {
		return nil, err
	}
	handler := map[string]any{"type": "command", "command": cmd, "timeout": hookTimeoutSecs}
	group := make(map[string]any, len(flatHookEvents)+1)
	for _, ev := range flatHookEvents {
		group[ev] = []any{handler}
	}
	group["PreToolUse"] = []any{map[string]any{"matcher": PreToolUseMatcher, "hooks": []any{handler}}}
	return adapter.MarshalPrettyJSON(map[string]any{ManagedHookKey: group})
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
	Schema           string   `json:"$schema"`
	Name             string   `json:"name"`
	DisplayName      string   `json:"displayName"`
	Version          string   `json:"version"`
	Description      string   `json:"description"`
	SuggestedPrompts []string `json:"suggestedPrompts"`
}

func validateManagedPluginJSON(raw []byte) error {
	var parsed managedPluginJSON
	if err := unmarshalStrictSingle(raw, &parsed); err != nil {
		return err
	}
	if parsed.Schema != pluginSchemaURL || parsed.Name != PluginName ||
		parsed.DisplayName != pluginDisplayName || parsed.Description != pluginDescription ||
		!ValidVersion(parsed.Version) || len(parsed.SuggestedPrompts) != len(pluginSuggestedPrompts) {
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
	MCPServers map[string]struct {
		Command string   `json:"command"`
		Args    []string `json:"args"`
	} `json:"mcpServers"`
}

func parseManagedMCPConfig(raw []byte, expectedConfig, expectedHostConfig string) (command, hostExe string, err error) {
	var parsed managedMCPConfigJSON
	if err := unmarshalStrictSingle(raw, &parsed); err != nil || len(parsed.MCPServers) != 1 {
		return "", "", adapter.ErrInstallInvalidType
	}
	entry, ok := parsed.MCPServers[MCPServerKey]
	if !ok || entry.Command == "" {
		return "", "", adapter.ErrInstallInvalidType
	}
	cmdNorm, ok := wire.NormalizeLexicalAbsolute(entry.Command)
	if !ok {
		return "", "", adapter.ErrInstallInvalidType
	}
	expCfgNorm, expHostNorm := "", ""
	if expectedConfig != "" {
		if expCfgNorm, ok = wire.NormalizeLexicalAbsolute(expectedConfig); !ok {
			return "", "", adapter.ErrInstallInvalidType
		}
	}
	if expectedHostConfig != "" {
		if expHostNorm, ok = wire.NormalizeLexicalAbsolute(expectedHostConfig); !ok {
			return "", "", adapter.ErrInstallInvalidType
		}
	}
	_, exeNorm, _, hasHost, err := adapter.ParseMCPLocatorArgs(entry.Args, expCfgNorm, expHostNorm, false)
	if err != nil || !hasHost {
		return "", "", adapter.ErrInstallInvalidType
	}
	return cmdNorm, exeNorm, nil
}

func verifyManagedMCPCommand(command string) error {
	if base := filepath.Base(command); base != "evertrace-mcp" && base != "evertrace" {
		return adapter.ErrInstallInvalidType
	}
	_, err := adapter.ValidatePackageBinary(command)
	return err
}

func verifyOwnedMCPConfig(raw []byte, paths adapter.ManagedInstallPaths, hostConfig string) error {
	command, _, err := parseManagedMCPConfig(raw, paths.ConfigPath, hostConfig)
	if err != nil {
		return err
	}
	mcpNorm, ok := wire.NormalizeLexicalAbsolute(paths.McpBinary)
	if ok && (command == mcpNorm || (filepath.Dir(command) == filepath.Dir(mcpNorm) && filepath.Base(command) == "evertrace")) {
		return nil
	}
	return adapter.ErrInstallInvalidType
}

type managedHookHandlerJSON struct {
	Type    string `json:"type"`
	Command string `json:"command"`
	Timeout uint64 `json:"timeout"`
}

type managedPreToolUseEntryJSON struct {
	Matcher string                   `json:"matcher"`
	Hooks   []managedHookHandlerJSON `json:"hooks"`
}

func parseHookHandler(h managedHookHandlerJSON, dataRoot string) (string, error) {
	if h.Type != "command" || h.Command == "" || h.Timeout != hookTimeoutSecs {
		return "", adapter.ErrInstallInvalidType
	}
	return adapter.ParseHookCommand(h.Command, dataRoot)
}

func parseManagedHooksJSON(raw []byte, dataRoot string) (string, error) {
	root, ok := parseJSONObjectBytes(raw)
	if !ok || len(root) != 1 {
		return "", adapter.ErrInstallInvalidType
	}
	group, ok := parseJSONObjectBytes(root[ManagedHookKey])
	if !ok || len(group) != len(flatHookEvents)+1 {
		return "", adapter.ErrInstallInvalidType
	}

	var preEntries []managedPreToolUseEntryJSON
	if err := unmarshalStrictSingle(group["PreToolUse"], &preEntries); err != nil {
		return "", err
	}
	if len(preEntries) != 1 || preEntries[0].Matcher != PreToolUseMatcher || len(preEntries[0].Hooks) != 1 {
		return "", adapter.ErrInstallInvalidType
	}
	hookExe, err := parseHookHandler(preEntries[0].Hooks[0], dataRoot)
	if err != nil {
		return "", err
	}

	for _, ev := range flatHookEvents {
		var handlers []managedHookHandlerJSON
		if err := unmarshalStrictSingle(group[ev], &handlers); err != nil || len(handlers) != 1 {
			return "", adapter.ErrInstallInvalidType
		}
		if evHook, err := parseHookHandler(handlers[0], dataRoot); err != nil || evHook != hookExe {
			return "", adapter.ErrInstallInvalidType
		}
	}
	return hookExe, nil
}

func collectManagedHookBinaries(raw []byte, dataRoot string) []string {
	root, ok := parseJSONObjectBytes(raw)
	if !ok {
		return nil
	}
	group, ok := parseJSONObjectBytes(root[ManagedHookKey])
	if !ok {
		return nil
	}
	var out []string
	check := func(h managedHookHandlerJSON) {
		if exe, err := parseHookHandler(h, dataRoot); err == nil {
			out = append(out, exe)
		}
	}
	for _, ev := range flatHookEvents {
		var handlers []managedHookHandlerJSON
		if json.Unmarshal(group[ev], &handlers) == nil {
			for _, h := range handlers {
				check(h)
			}
		}
	}
	var preEntries []managedPreToolUseEntryJSON
	if json.Unmarshal(group["PreToolUse"], &preEntries) == nil {
		for _, e := range preEntries {
			for _, h := range e.Hooks {
				check(h)
			}
		}
	}
	return out
}

func verifyOwnedHooksJSON(raw []byte, paths adapter.ManagedInstallPaths) error {
	hookExe, err := parseManagedHooksJSON(raw, paths.DataRoot)
	if err != nil {
		return err
	}
	expectedHook, ok := wire.NormalizeLexicalAbsolute(paths.HookBinary)
	if !ok || hookExe != expectedHook {
		return adapter.ErrInstallInvalidType
	}
	return nil
}

func validateManagedRuleBytes(raw []byte) error {
	if bytes.Equal(raw, []byte(managedRuleAgentsMD)) {
		return nil
	}
	return adapter.ErrInstallInvalidType
}

func resolveInstalledHostCandidates(pinned string) ([]string, error) {
	if _, _, _, isLS := parseManagedLanguageServerPath(pinned); isLS {
		uid := currentUID()
		_, err := lstatNoFollow(pinned)
		switch {
		case err == nil:
			canonical, err := adapter.ValidateHostExecutable(pinned)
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
				if canonical, err := adapter.ValidateHostExecutable(cand); err == nil && canonical == cand {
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
	if _, err := adapter.ValidateHostExecutable(pinned); err != nil {
		return nil, err
	}
	return []string{pinned}, nil
}

func computeWiringHash(parts ...[]byte) string {
	h := sha256.New()
	h.Write([]byte("evertrace-agy-wiring-v1\x00"))
	var lenBuf [8]byte
	for _, part := range parts {
		binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(part)))
		h.Write(lenBuf[:])
		h.Write(part)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func validLexAbs(path string) bool {
	_, ok := wire.NormalizeLexicalAbsolute(path)
	return ok
}
