package pi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"evertrace/internal/adapter"
	"evertrace/internal/hostwire"
	hwcodex "evertrace/internal/hostwire/codex"
	hwpi "evertrace/internal/hostwire/pi"
)

const (
	maxConfigBytes      = adapter.MaxInstallFileBytes
	maxDescriptionChars = 250
)

// MCPExposure classifies Pi's effective visibility mode for `mcpServers.evertrace`.
type MCPExposure uint8

const (
	ExposureDeferred MCPExposure = iota + 1
	ExposureCodemode
	ExposureDirect
	ExposureHidden
	ExposureDisabled
)

// IsActive reports whether EverTrace's MCP server is reachable by Pi.
func (e MCPExposure) IsActive() bool {
	return e == ExposureDeferred || e == ExposureCodemode || e == ExposureDirect
}

// String returns Pi's canonical exposure mode name.
func (e MCPExposure) String() string {
	switch e {
	case ExposureDeferred:
		return "deferred"
	case ExposureCodemode:
		return "codemode"
	case ExposureDirect:
		return "direct"
	case ExposureHidden:
		return "hidden"
	case ExposureDisabled:
		return "disabled"
	default:
		return "unknown"
	}
}

// WiringDetails reports the verified Pi managed wiring executables, exposure,
// wiring hash, and file identities.
type WiringDetails struct {
	CLI            string
	Hook           string
	HostExecutable string
	WiringHash     string
	Exposure       MCPExposure
	Targets        adapter.WiringTargets
}

// ManagedExtensionPath maps `<agent_dir>/mcp.json` to
// `<agent_dir>/extensions/evertrace/index.ts`.
func ManagedExtensionPath(hostConfig string) (string, error) {
	if _, ok := hwcodex.NormalizeLexicalAbsolute(hostConfig); !ok {
		return "", adapter.ErrInstallInvalidType
	}
	if filepath.Base(hostConfig) != "mcp.json" {
		return "", adapter.ErrInstallInvalidType
	}
	agentDir := filepath.Dir(hostConfig)
	if agentDir == "" || agentDir == "." {
		return "", adapter.ErrInstallInvalidType
	}
	return filepath.Join(agentDir, "extensions", "evertrace", "index.ts"), nil
}

// InspectMCPExposure reads `<agent_dir>/mcp.json` via adapter.OpenInstallFile
// and classifies `mcpServers.evertrace` visibility. Note that missing `exposure`
// defaults to ExposureCodemode because Pi `/mcp` deletes the key on default.
func InspectMCPExposure(hostConfig string) (MCPExposure, error) {
	if _, err := ManagedExtensionPath(hostConfig); err != nil {
		return 0, err
	}
	f, err := adapter.OpenInstallFile(hostConfig)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	orig, ok := f.Original()
	if !ok {
		return 0, adapter.ErrInstallInvalidType
	}
	root, err := decodeJSONObject(orig)
	if err != nil {
		return 0, adapter.ErrInstallInvalidType
	}
	entry, ok := lookupEvertraceEntry(root)
	if !ok {
		return 0, adapter.ErrInstallInvalidType
	}
	return classifyEntryExposure(entry)
}

// VerifyWiring validates `<agent_dir>/mcp.json` and
// `<agent_dir>/extensions/evertrace/index.ts` including TOCTOU identity checks.
func (a *Adapter) VerifyWiring(dataRoot, configPath, hostConfig string) (adapter.WiringTargets, error) {
	details, err := VerifyWiringDetailed(dataRoot, configPath, resolveMCPConfigPath(hostConfig))
	if err != nil {
		return adapter.WiringTargets{}, err
	}
	return details.Targets, nil
}

// VerifyWiringDetailed validates both managed Pi wiring files and returns the
// verified executables, SHA-256 wiring hash, exposure mode, and WiringTargets.
func VerifyWiringDetailed(dataRoot, configPath, hostConfig string) (WiringDetails, error) {
	extPath, err := ManagedExtensionPath(hostConfig)
	if err != nil {
		return WiringDetails{}, err
	}
	if _, ok := hwcodex.NormalizeLexicalAbsolute(dataRoot); !ok {
		return WiringDetails{}, adapter.ErrInstallInvalidType
	}
	if _, ok := hwcodex.NormalizeLexicalAbsolute(configPath); !ok {
		return WiringDetails{}, adapter.ErrInstallInvalidType
	}

	mcpFile, err := adapter.OpenInstallFile(hostConfig)
	if err != nil {
		return WiringDetails{}, err
	}
	defer mcpFile.Close()
	mcpBytes, ok := mcpFile.Original()
	if !ok {
		return WiringDetails{}, adapter.ErrInstallInvalidType
	}
	root, err := decodeJSONObject(mcpBytes)
	if err != nil {
		return WiringDetails{}, adapter.ErrInstallInvalidType
	}
	entry, ok := lookupEvertraceEntry(root)
	if !ok {
		return WiringDetails{}, adapter.ErrInstallInvalidType
	}
	if _, hasURL := entry["url"]; hasURL {
		return WiringDetails{}, adapter.ErrInstallInvalidType
	}
	exposure, err := classifyEntryExposure(entry)
	if err != nil || !exposure.IsActive() {
		return WiringDetails{}, adapter.ErrInstallInvalidType
	}
	if err := validateOptionalDescription(entry); err != nil {
		return WiringDetails{}, err
	}

	cliPath, ok := entry["command"].(string)
	if !ok || !hwcodex.ValidLexicalAbsolutePath(cliPath) {
		return WiringDetails{}, adapter.ErrInstallInvalidType
	}
	if err := ValidatePackageBinary(cliPath); err != nil {
		return WiringDetails{}, err
	}

	args, ok := stringSliceField(entry, "args")
	if !ok {
		return WiringDetails{}, adapter.ErrInstallInvalidType
	}
	_, locExe, _, hasLoc, err := ParseMCPLocatorArgs(args, configPath, hostConfig)
	if err != nil {
		return WiringDetails{}, err
	}
	var hostExe string
	if hasLoc {
		normalizedExe, err := NormalizeExecutablePath(locExe)
		if err != nil {
			return WiringDetails{}, err
		}
		if _, err := ValidateHostExecutable(normalizedExe); err != nil {
			return WiringDetails{}, err
		}
		hostExe = normalizedExe
	}

	extFile, err := adapter.OpenInstallFile(extPath)
	if err != nil {
		return WiringDetails{}, err
	}
	defer extFile.Close()
	extBytes, ok := extFile.Original()
	if !ok {
		return WiringDetails{}, adapter.ErrInstallInvalidType
	}
	expectedSnapshot := filepath.Join(dataRoot, hostwire.SnapshotRelPath)
	extMeta, err := hwpi.ParseManagedExtension(extBytes)
	if err != nil || extMeta.RuntimeSnapshot != expectedSnapshot {
		return WiringDetails{}, adapter.ErrInstallInvalidType
	}
	if err := ValidatePackageBinary(extMeta.HookExecutable); err != nil {
		return WiringDetails{}, err
	}

	wiringHash, err := computeWiringHash(entry, extBytes)
	if err != nil {
		return WiringDetails{}, err
	}

	mcpID, _ := mcpFile.OriginalIdentity()
	extID, _ := extFile.OriginalIdentity()
	if err := mcpFile.Revalidate(&mcpID); err != nil {
		return WiringDetails{}, err
	}
	if err := extFile.Revalidate(&extID); err != nil {
		return WiringDetails{}, err
	}

	agentDir := filepath.Dir(hostConfig)
	var candidates []string
	if hostExe != "" {
		candidates = []string{hostExe}
	}
	targets := adapter.WiringTargets{
		HostKind:       adapter.HostPi,
		ConfigDir:      agentDir,
		SessionRoots:   []string{filepath.Join(agentDir, "sessions")},
		HostExecutable: hostExe,
		WiringHash:     wiringHash,
		HostCandidates: candidates,
		Files: []adapter.WiringTarget{
			{Path: hostConfig, Mode: mcpID.Mode & 0o777, Exists: true, FileID: mcpID},
			{Path: extPath, Mode: extID.Mode & 0o777, Exists: true, FileID: extID},
		},
		Verified: true,
	}
	return WiringDetails{
		CLI:            cliPath,
		Hook:           extMeta.HookExecutable,
		HostExecutable: hostExe,
		WiringHash:     wiringHash,
		Exposure:       exposure,
		Targets:        targets,
	}, nil
}

// HasRemovableManagedWiring reports whether managed Pi wiring exists on disk
// (even if previously installed binaries have already been deleted).
func (*Adapter) HasRemovableManagedWiring(dataRoot, configPath, hostConfig string) bool {
	mcpPath := resolveMCPConfigPath(hostConfig)
	extPath, err := ManagedExtensionPath(mcpPath)
	if err != nil {
		return false
	}
	if f, err := adapter.OpenInstallFile(mcpPath); err == nil {
		orig, ok := f.Original()
		_ = f.Close()
		if ok {
			if root, err := decodeJSONObject(orig); err == nil {
				if entry, ok := lookupEvertraceEntry(root); ok {
					if _, hasURL := entry["url"]; !hasURL {
						if args, ok := stringSliceField(entry, "args"); ok {
							if _, _, _, _, err := ParseMCPLocatorArgs(args, configPath, mcpPath); err == nil {
								return true
							}
						}
					}
				}
			}
		}
	}
	if f, err := adapter.OpenInstallFile(extPath); err == nil {
		orig, ok := f.Original()
		_ = f.Close()
		if ok && hwpi.HasManagedExtensionMarker(orig) {
			if dataRoot == "" {
				return true
			}
			if meta, err := hwpi.ParseManagedExtension(orig); err == nil {
				return meta.RuntimeSnapshot == filepath.Join(dataRoot, hostwire.SnapshotRelPath)
			}
		}
	}
	return false
}

// PlanInstall produces a deterministic InstallPlan for installing or
// uninstalling Pi's managed `mcp.json` entry and embedded
// `evertrace_pi_extension.ts` without touching sibling servers or user choices.
func (*Adapter) PlanInstall(paths adapter.ManagedInstallPaths, uninstall bool) (*adapter.InstallPlan, error) {
	if _, ok := hwcodex.NormalizeLexicalAbsolute(paths.DataRoot); !ok {
		return nil, adapter.ErrInstallInvalidType
	}
	if _, ok := hwcodex.NormalizeLexicalAbsolute(paths.ConfigPath); !ok {
		return nil, adapter.ErrInstallInvalidType
	}
	if _, ok := hwcodex.NormalizeLexicalAbsolute(paths.HookBinary); !ok {
		return nil, adapter.ErrInstallInvalidType
	}
	if _, ok := hwcodex.NormalizeLexicalAbsolute(paths.McpBinary); !ok {
		return nil, adapter.ErrInstallInvalidType
	}

	mcpPath := resolveMCPConfigPath(paths.HostConfigDir)
	extPath, err := ManagedExtensionPath(mcpPath)
	if err != nil {
		return nil, err
	}
	agentDir := filepath.Dir(mcpPath)
	extDir := filepath.Dir(extPath)
	snapshotPath := filepath.Join(paths.DataRoot, hostwire.SnapshotRelPath)

	plan := &adapter.InstallPlan{HostKind: adapter.HostPi}

	// 1. Plan mcp.json non-destructive merge or removal.
	agentExists, err := adapter.DirExistsNoSymlink(agentDir)
	if err != nil {
		return nil, err
	}
	if !uninstall || agentExists {
		var origMCP []byte
		var hasOrigMCP bool
		if agentExists {
			f, err := adapter.OpenInstallFile(mcpPath)
			if err != nil {
				return nil, err
			}
			origMCP, hasOrigMCP = f.Original()
			_ = f.Close()
		}
		if uninstall {
			if hasOrigMCP {
				updated, err := removeFromMCPJSON(origMCP, paths, mcpPath)
				if err != nil {
					return nil, err
				}
				plan.Files = append(plan.Files, adapter.InstallPlanFile{
					Path:    mcpPath,
					Mode:    0o600,
					Content: updated,
				})
			}
		} else {
			var origPtr []byte
			if hasOrigMCP {
				origPtr = origMCP
			}
			merged, err := mergeMCPJSON(origPtr, paths, mcpPath)
			if err != nil {
				return nil, err
			}
			plan.Files = append(plan.Files, adapter.InstallPlanFile{
				Path:    mcpPath,
				Mode:    0o600,
				Content: merged,
			})
		}
	}

	// 2. Plan extensions/evertrace/index.ts install or verified removal.
	extDirExists, err := adapter.DirExistsNoSymlink(extDir)
	if err != nil {
		return nil, err
	}
	if !uninstall || extDirExists {
		var origExt []byte
		var hasOrigExt bool
		if extDirExists {
			f, err := adapter.OpenInstallFile(extPath)
			if err != nil {
				return nil, err
			}
			origExt, hasOrigExt = f.Original()
			_ = f.Close()
		}
		if uninstall {
			if hasOrigExt {
				if !hwpi.HasManagedExtensionMarker(origExt) {
					return nil, adapter.ErrInstallInvalidType
				}
				if _, err := hwpi.VerifyManagedExtension(origExt, paths.HookBinary, snapshotPath); err != nil {
					return nil, adapter.ErrInstallInvalidType
				}
				plan.Files = append(plan.Files, adapter.InstallPlanFile{
					Path:   extPath,
					Mode:   0o600,
					Delete: true,
				})
			}
		} else {
			if hasOrigExt {
				// Refuse to overwrite a user-authored or user-edited extension.
				if _, err := hwpi.ParseManagedExtension(origExt); err != nil {
					return nil, adapter.ErrInstallInvalidType
				}
			}
			rendered, err := hwpi.RenderManagedExtension(paths.HookBinary, snapshotPath)
			if err != nil {
				return nil, adapter.ErrInstallInvalidType
			}
			plan.Files = append(plan.Files, adapter.InstallPlanFile{
				Path:    extPath,
				Mode:    0o600,
				Content: rendered,
			})
		}
	}

	return plan, nil
}

// ApplyInstallPlan executes a planned Pi installation or uninstallation
// transactionally using adapter.Tx / adapter.InstallFile with automatic
// reverse-order rollback on any publication or postPublish failure.
func ApplyInstallPlan(plan *adapter.InstallPlan, postPublish func() error) (*adapter.TxResult, error) {
	if plan == nil || plan.HostKind != adapter.HostPi {
		return nil, adapter.ErrInstallInvalidType
	}
	tx := adapter.NewTx()
	defer tx.Close()

	var deletedExtDirs []string
	for _, spec := range plan.Files {
		if !spec.Delete {
			if err := adapter.EnsureInstallParent(filepath.Dir(spec.Path)); err != nil {
				return nil, err
			}
			f, err := tx.Stage(spec.Path, spec.Content)
			if err != nil {
				return nil, err
			}
			mode := spec.Mode
			if mode == 0 {
				mode = 0o600
			}
			f.SetMode(mode)
		} else {
			if _, err := tx.StageDelete(spec.Path); err != nil {
				return nil, err
			}
			if filepath.Base(spec.Path) == "index.ts" && filepath.Base(filepath.Dir(spec.Path)) == "evertrace" {
				deletedExtDirs = append(deletedExtDirs, filepath.Dir(spec.Path))
			}
		}
	}

	res, err := tx.Commit(postPublish)
	if err != nil {
		return nil, err
	}
	for _, dir := range deletedExtDirs {
		_ = os.Remove(dir)
	}
	return res, nil
}

// Install probes the Pi host, plans non-destructive `mcp.json` + extension
// installation, and commits transactionally via adapter.Tx.
func (a *Adapter) Install(ctx context.Context, paths adapter.ManagedInstallPaths, postPublish func() error) (*adapter.TxResult, error) {
	agentDir := filepath.Dir(resolveMCPConfigPath(paths.HostConfigDir))
	if _, err := a.ProbeHost(ctx, paths.HostExecutable, agentDir); err != nil {
		return nil, err
	}
	plan, err := a.PlanInstall(paths, false)
	if err != nil {
		return nil, err
	}
	return ApplyInstallPlan(plan, postPublish)
}

// Uninstall removes EverTrace's managed `mcpServers.evertrace` entry and
// verified managed extension transactionally via adapter.Tx.
func (a *Adapter) Uninstall(paths adapter.ManagedInstallPaths, postPublish func() error) (*adapter.TxResult, error) {
	plan, err := a.PlanInstall(paths, true)
	if err != nil {
		return nil, err
	}
	return ApplyInstallPlan(plan, postPublish)
}

// FormatMCPLocatorArgs builds the canonical EverTrace MCP argv slice.
func FormatMCPLocatorArgs(configPath, hostExe, hostConfig string) ([]string, error) {
	if _, ok := hwcodex.NormalizeLexicalAbsolute(configPath); !ok {
		return nil, adapter.ErrInstallInvalidType
	}
	args := []string{"--config", configPath, "--mcp"}
	if hostExe != "" || hostConfig != "" {
		if _, ok := hwcodex.NormalizeLexicalAbsolute(hostExe); !ok {
			return nil, adapter.ErrInstallInvalidType
		}
		if _, ok := hwcodex.NormalizeLexicalAbsolute(hostConfig); !ok {
			return nil, adapter.ErrInstallInvalidType
		}
		args = append(args, "--host-executable", hostExe, "--host-config", hostConfig)
	}
	return args, nil
}

// ParseMCPLocatorArgs validates EverTrace's MCP argv slice and optional
// expected config/host-config paths. Accepts legacy interior `/./` segments in
// `--host-executable`.
func ParseMCPLocatorArgs(args []string, expectedConfig, expectedHostConfig string) (cfg, hostExe, hostCfg string, hasHost bool, err error) {
	switch len(args) {
	case 3:
		if args[0] != "--config" || args[2] != "--mcp" {
			return "", "", "", false, adapter.ErrInstallInvalidType
		}
		if _, ok := normalizeLexicalAllowDot(args[1]); !ok {
			return "", "", "", false, adapter.ErrInstallInvalidType
		}
		if expectedConfig != "" && args[1] != expectedConfig {
			return "", "", "", false, adapter.ErrInstallInvalidType
		}
		return args[1], "", "", false, nil
	case 7:
		if args[0] != "--config" || args[2] != "--mcp" || args[3] != "--host-executable" || args[5] != "--host-config" {
			return "", "", "", false, adapter.ErrInstallInvalidType
		}
		if _, ok := normalizeLexicalAllowDot(args[1]); !ok {
			return "", "", "", false, adapter.ErrInstallInvalidType
		}
		if _, ok := normalizeLexicalAllowDot(args[4]); !ok {
			return "", "", "", false, adapter.ErrInstallInvalidType
		}
		if _, ok := normalizeLexicalAllowDot(args[6]); !ok {
			return "", "", "", false, adapter.ErrInstallInvalidType
		}
		if expectedConfig != "" && args[1] != expectedConfig {
			return "", "", "", false, adapter.ErrInstallInvalidType
		}
		if expectedHostConfig != "" && args[6] != expectedHostConfig {
			return "", "", "", false, adapter.ErrInstallInvalidType
		}
		return args[1], args[4], args[6], true, nil
	default:
		return "", "", "", false, adapter.ErrInstallInvalidType
	}
}

func mergeMCPJSON(original []byte, paths adapter.ManagedInstallPaths, mcpPath string) ([]byte, error) {
	var root map[string]any
	if len(bytes.TrimSpace(original)) > 0 {
		parsed, err := decodeJSONObject(original)
		if err != nil {
			return nil, adapter.ErrInstallInvalidType
		}
		root = parsed
	} else {
		root = make(map[string]any)
	}

	var servers map[string]any
	if rawServers, exists := root["mcpServers"]; exists {
		m, ok := rawServers.(map[string]any)
		if !ok {
			return nil, adapter.ErrInstallInvalidType
		}
		servers = m
	} else {
		servers = make(map[string]any)
		root["mcpServers"] = servers
	}

	var entry map[string]any
	if rawExisting, exists := servers["evertrace"]; exists {
		m, ok := rawExisting.(map[string]any)
		if !ok {
			return nil, adapter.ErrInstallInvalidType
		}
		if err := verifyOwnedMCPEntry(m, paths, mcpPath); err != nil {
			return nil, err
		}
		if _, err := classifyEntryExposure(m); err != nil {
			return nil, err
		}
		if err := validateOptionalDescription(m); err != nil {
			return nil, err
		}
		entry = m
	} else {
		entry = map[string]any{
			"exposure": DefaultMCPExposure,
		}
	}

	normalizedHostExe, err := NormalizeExecutablePath(paths.HostExecutable)
	if err != nil {
		return nil, err
	}
	formattedArgs, err := FormatMCPLocatorArgs(paths.ConfigPath, normalizedHostExe, mcpPath)
	if err != nil {
		return nil, err
	}

	entry["command"] = paths.McpBinary
	entry["args"] = formattedArgs
	if _, hasDesc := entry["description"]; !hasDesc {
		entry["description"] = MCPServerDescription
	}
	servers["evertrace"] = entry

	rendered, err := marshalPrettyJSON(root)
	if err != nil {
		return nil, adapter.ErrInstallInvalidType
	}
	if int64(len(rendered)) > maxConfigBytes {
		return nil, adapter.ErrInstallResourceExhausted
	}
	return rendered, nil
}

func removeFromMCPJSON(original []byte, paths adapter.ManagedInstallPaths, mcpPath string) ([]byte, error) {
	if len(bytes.TrimSpace(original)) == 0 {
		return append([]byte(nil), original...), nil
	}
	root, err := decodeJSONObject(original)
	if err != nil {
		return nil, adapter.ErrInstallInvalidType
	}
	rawServers, exists := root["mcpServers"]
	if !exists {
		return append([]byte(nil), original...), nil
	}
	servers, ok := rawServers.(map[string]any)
	if !ok {
		return nil, adapter.ErrInstallInvalidType
	}
	rawExisting, exists := servers["evertrace"]
	if !exists {
		return append([]byte(nil), original...), nil
	}
	entry, ok := rawExisting.(map[string]any)
	if !ok {
		return nil, adapter.ErrInstallInvalidType
	}
	if err := verifyOwnedMCPEntry(entry, paths, mcpPath); err != nil {
		return nil, err
	}
	delete(servers, "evertrace")
	rendered, err := marshalPrettyJSON(root)
	if err != nil {
		return nil, adapter.ErrInstallInvalidType
	}
	return rendered, nil
}

func verifyOwnedMCPEntry(entry map[string]any, paths adapter.ManagedInstallPaths, mcpPath string) error {
	if _, hasURL := entry["url"]; hasURL {
		return adapter.ErrInstallInvalidType
	}
	cmd, ok := entry["command"].(string)
	if !ok {
		return adapter.ErrInstallInvalidType
	}
	// Accept either evertrace-mcp or legacy sibling evertrace CLI binary.
	siblingCLI := filepath.Join(filepath.Dir(paths.McpBinary), "evertrace")
	if cmd != paths.McpBinary && cmd != siblingCLI {
		return adapter.ErrInstallInvalidType
	}
	args, ok := stringSliceField(entry, "args")
	if !ok {
		return adapter.ErrInstallInvalidType
	}
	if _, _, _, _, err := ParseMCPLocatorArgs(args, paths.ConfigPath, mcpPath); err != nil {
		return err
	}
	return nil
}

func parseExposureStr(value string) (MCPExposure, error) {
	switch value {
	case "deferred":
		return ExposureDeferred, nil
	case "codemode", "codemode-deferred":
		return ExposureCodemode, nil
	case "direct":
		return ExposureDirect, nil
	case "hidden":
		return ExposureHidden, nil
	default:
		return 0, adapter.ErrInstallInvalidType
	}
}

func classifyEntryExposure(entry map[string]any) (MCPExposure, error) {
	if rawEnabled, exists := entry["enabled"]; exists {
		flag, ok := rawEnabled.(bool)
		if !ok {
			return 0, adapter.ErrInstallInvalidType
		}
		if !flag {
			return ExposureDisabled, nil
		}
	}

	exposure := ExposureCodemode // Missing `exposure` defaults to codemode (Pi `/mcp` deletes default).
	if rawExp, exists := entry["exposure"]; exists {
		s, ok := rawExp.(string)
		if !ok {
			return 0, adapter.ErrInstallInvalidType
		}
		parsed, err := parseExposureStr(s)
		if err != nil {
			return 0, err
		}
		exposure = parsed
	}

	if rawOverrides, exists := entry["toolExposure"]; exists {
		overrides, ok := rawOverrides.(map[string]any)
		if !ok {
			return 0, adapter.ErrInstallInvalidType
		}
		for _, v := range overrides {
			s, ok := v.(string)
			if !ok {
				return 0, adapter.ErrInstallInvalidType
			}
			if _, err := parseExposureStr(s); err != nil {
				return 0, err
			}
		}
		if exact, ok := overrides["evertrace"].(string); ok {
			return parseExposureStr(exact)
		}
		if wildcard, ok := overrides["*"].(string); ok {
			return parseExposureStr(wildcard)
		}
	}
	return exposure, nil
}

func validateOptionalDescription(entry map[string]any) error {
	raw, exists := entry["description"]
	if !exists {
		return nil
	}
	s, ok := raw.(string)
	if !ok || s == "" || utf8.RuneCountInString(s) > maxDescriptionChars || hasControlChars(s) {
		return adapter.ErrInstallInvalidType
	}
	return nil
}

func computeWiringHash(entry map[string]any, extensionBytes []byte) (string, error) {
	canonicalMCP, err := marshalCompactJSON(entry)
	if err != nil {
		return "", adapter.ErrInstallInvalidType
	}
	h := sha256.New()
	h.Write([]byte("evertrace-pi-wiring-v1\x00"))
	h.Write(canonicalMCP)
	h.Write([]byte{0})
	h.Write(extensionBytes)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func resolveMCPConfigPath(pathOrDir string) string {
	if strings.HasSuffix(pathOrDir, "/mcp.json") || pathOrDir == "mcp.json" {
		return pathOrDir
	}
	return filepath.Join(pathOrDir, "mcp.json")
}

func lookupEvertraceEntry(root map[string]any) (map[string]any, bool) {
	servers, ok := root["mcpServers"].(map[string]any)
	if !ok {
		return nil, false
	}
	entry, ok := servers["evertrace"].(map[string]any)
	return entry, ok
}

func stringSliceField(obj map[string]any, key string) ([]string, bool) {
	raw, exists := obj[key]
	if !exists {
		return nil, false
	}
	arr, ok := raw.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, len(arr))
	for i, item := range arr {
		s, ok := item.(string)
		if !ok {
			return nil, false
		}
		out[i] = s
	}
	return out, true
}

func decodeJSONObject(data []byte) (map[string]any, error) {
	if !utf8.Valid(data) {
		return nil, adapter.ErrInstallInvalidType
	}
	var root any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		return nil, adapter.ErrInstallInvalidType
	}
	var trailing any
	if dec.Decode(&trailing) == nil {
		return nil, adapter.ErrInstallInvalidType
	}
	obj, ok := root.(map[string]any)
	if !ok {
		return nil, adapter.ErrInstallInvalidType
	}
	return obj, nil
}

func marshalPrettyJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func marshalCompactJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	out := buf.Bytes()
	if len(out) > 0 && out[len(out)-1] == '\n' {
		out = out[:len(out)-1]
	}
	return out, nil
}
