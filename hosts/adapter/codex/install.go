package codex

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"evertrace/core/security"
	"evertrace/edge/wire"
	"evertrace/hosts/adapter"

	"github.com/pelletier/go-toml/v2"
)

const (
	OwnedWiringBegin = "# BEGIN EverTrace managed wiring v1\n"
	OwnedWiringEnd   = "# END EverTrace managed wiring v1\n"
)

type hookEventSpec struct {
	Event   string
	Matcher string
	Timeout int64
}

var managedHookSpecs = []hookEventSpec{
	{Event: "PostToolUse", Matcher: ".*", Timeout: 3},
	{Event: "PreToolUse", Matcher: "^mcp__evertrace__evertrace$", Timeout: 3},
	{Event: "SessionStart", Matcher: "startup", Timeout: 3},
	{Event: "Stop", Timeout: 3},
	{Event: "UserPromptSubmit", Timeout: 3},
}

var managedHookEvents = []string{
	"PostToolUse",
	"PreToolUse",
	"SessionStart",
	"Stop",
	"UserPromptSubmit",
}

func isManagedHookEvent(name string) bool {
	switch name {
	case "SessionStart", "PreToolUse", "PostToolUse", "UserPromptSubmit", "Stop":
		return true
	default:
		return false
	}
}

type InstalledWiringInfo struct {
	CLI            string
	Hook           string
	HostExecutable string
	WiringHash     string
	FileID         security.FileIdentity
}

type managedBlockData struct {
	canonical      []byte
	mcpCommand     string
	mcpArgs        []string
	preToolHookCmd string
	preservedExtra string
	beginStart     int
	endEnd         int
}

func RenderManagedWiring(dataRoot, hookBin, mcpBin, configPath, hostExe, hostConfig string) ([]byte, error) {
	if !wire.ValidLexicalAbsolutePath(mcpBin) {
		return nil, adapter.ErrInstallInvalidType
	}
	hookCmd, err := adapter.FormatHookCommand(hookBin, dataRoot)
	if err != nil {
		return nil, err
	}
	mcpArgs, err := adapter.FormatMCPLocatorArgs(configPath, hostExe, hostConfig)
	if err != nil {
		return nil, err
	}
	return formatCanonicalWiringBlock(hookCmd, mcpBin, mcpArgs, []string{"evertrace"}), nil
}

func formatCanonicalWiringBlock(hookCmd, mcpBin string, mcpArgs, enabledTools []string) []byte {
	var b strings.Builder
	b.WriteString(OwnedWiringBegin)
	for _, spec := range managedHookSpecs {
		b.WriteString("[[hooks.")
		b.WriteString(spec.Event)
		b.WriteString("]]\n")
		if spec.Matcher != "" {
			b.WriteString("matcher = ")
			b.WriteString(strconv.Quote(spec.Matcher))
			b.WriteByte('\n')
		}
		b.WriteString("\n[[hooks.")
		b.WriteString(spec.Event)
		b.WriteString(".hooks]]\n")
		b.WriteString("command = ")
		b.WriteString(strconv.Quote(hookCmd))
		b.WriteByte('\n')
		b.WriteString("timeout = ")
		b.WriteString(strconv.FormatInt(spec.Timeout, 10))
		b.WriteString("\ntype = \"command\"\n\n")
	}
	b.WriteString("[mcp_servers.evertrace]\n")
	b.WriteString("args = ")
	b.WriteString(formatTOMLStringArray(mcpArgs))
	b.WriteString("\ncommand = ")
	b.WriteString(strconv.Quote(mcpBin))
	b.WriteString("\nenabled_tools = ")
	b.WriteString(formatTOMLStringArray(enabledTools))
	b.WriteByte('\n')
	b.WriteString(OwnedWiringEnd)
	return []byte(b.String())
}

func formatTOMLStringArray(items []string) string {
	var b strings.Builder
	b.WriteByte('[')
	for i, item := range items {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(strconv.Quote(item))
	}
	b.WriteByte(']')
	return b.String()
}

func findWiringMarkers(text string) (beginStart, beginEnd, endStart, endEnd int, err error) {
	beginStart = strings.Index(text, OwnedWiringBegin)
	if beginStart < 0 {
		return 0, 0, 0, 0, adapter.ErrInstallInvalidType
	}
	beginEnd = beginStart + len(OwnedWiringBegin)
	relEnd := strings.Index(text[beginEnd:], OwnedWiringEnd)
	if relEnd < 0 {
		return 0, 0, 0, 0, adapter.ErrInstallInvalidType
	}
	endStart = beginEnd + relEnd
	endEnd = endStart + len(OwnedWiringEnd)
	if strings.Contains(text[:beginStart], OwnedWiringEnd) ||
		strings.Contains(text[beginEnd:endStart], OwnedWiringBegin) ||
		strings.Contains(text[endEnd:], OwnedWiringBegin) ||
		strings.Contains(text[endEnd:], OwnedWiringEnd) {
		return 0, 0, 0, 0, adapter.ErrInstallInvalidType
	}
	return beginStart, beginEnd, endStart, endEnd, nil
}

func isManagedSectionHeader(trimmedLine string) bool {
	hdr := trimmedLine
	if idx := strings.IndexByte(hdr, '#'); idx >= 0 {
		hdr = strings.TrimSpace(hdr[:idx])
	}
	if hdr == "[mcp_servers.evertrace]" {
		return true
	}
	if strings.HasPrefix(hdr, "[[hooks.") && strings.HasSuffix(hdr, "]]") {
		inner := hdr[len("[[hooks.") : len(hdr)-2]
		if isManagedHookEvent(inner) {
			return true
		}
		if strings.HasSuffix(inner, ".hooks") && isManagedHookEvent(strings.TrimSuffix(inner, ".hooks")) {
			return true
		}
	}
	return false
}

// splitManagedBlock separates EverTrace-managed TOML sections from Codex-appended tables
// (e.g. [hooks.state.*], [projects.*], [mcp_servers.evertrace.tools.*]) inside the markers.
func splitManagedBlock(block string) (managedPart, extraPart string) {
	var managed, extra strings.Builder
	inManaged := true
	for len(block) > 0 {
		nl := strings.IndexByte(block, '\n')
		var line string
		if nl >= 0 {
			line = block[:nl+1]
			block = block[nl+1:]
		} else {
			line = block
			block = ""
		}
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "[") {
			inManaged = isManagedSectionHeader(trim)
		}
		if inManaged {
			managed.WriteString(line)
		} else {
			extra.WriteString(line)
		}
	}
	return managed.String(), extra.String()
}

func parseManagedBlock(data []byte) (*managedBlockData, error) {
	text := string(data)
	bStart, bEnd, eStart, eEnd, err := findWiringMarkers(text)
	if err != nil {
		return nil, err
	}

	var fullDoc map[string]any
	if err := toml.Unmarshal(data, &fullDoc); err != nil {
		return nil, adapter.ErrInstallInvalidType
	}

	managedPart, extraPart := splitManagedBlock(text[bEnd:eStart])
	var doc map[string]any
	if err := toml.Unmarshal([]byte(managedPart), &doc); err != nil || doc == nil {
		return nil, adapter.ErrInstallInvalidType
	}
	for k := range doc {
		if k != "hooks" && k != "mcp_servers" {
			return nil, adapter.ErrInstallInvalidType
		}
	}

	hooksMap, ok := doc["hooks"].(map[string]any)
	if !ok || len(hooksMap) != len(managedHookSpecs) {
		return nil, adapter.ErrInstallInvalidType
	}
	var hookCmd string
	for _, spec := range managedHookSpecs {
		arr, ok := hooksMap[spec.Event].([]any)
		if !ok || len(arr) != 1 {
			return nil, adapter.ErrInstallInvalidType
		}
		entry, ok := arr[0].(map[string]any)
		if !ok {
			return nil, adapter.ErrInstallInvalidType
		}
		matcher, _ := entry["matcher"].(string)
		if matcher != spec.Matcher {
			return nil, adapter.ErrInstallInvalidType
		}
		sub, ok := entry["hooks"].([]any)
		if !ok || len(sub) != 1 {
			return nil, adapter.ErrInstallInvalidType
		}
		cmdObj, ok := sub[0].(map[string]any)
		if !ok || len(cmdObj) != 3 {
			return nil, adapter.ErrInstallInvalidType
		}
		tStr, ok1 := cmdObj["type"].(string)
		cStr, ok2 := cmdObj["command"].(string)
		toVal, ok3 := cmdObj["timeout"].(int64)
		if !ok1 || !ok2 || !ok3 || tStr != "command" || toVal != spec.Timeout {
			return nil, adapter.ErrInstallInvalidType
		}
		if hookCmd == "" {
			hookCmd = cStr
		} else if hookCmd != cStr {
			return nil, adapter.ErrInstallInvalidType
		}
	}

	servers, ok := doc["mcp_servers"].(map[string]any)
	if !ok || len(servers) != 1 {
		return nil, adapter.ErrInstallInvalidType
	}
	et, ok := servers["evertrace"].(map[string]any)
	if !ok {
		return nil, adapter.ErrInstallInvalidType
	}
	for k, v := range et {
		if k == "tools" {
			if err := validateMCPApprovalState(v); err != nil {
				return nil, err
			}
			continue
		}
		if k != "command" && k != "args" && k != "enabled_tools" {
			return nil, adapter.ErrInstallInvalidType
		}
	}
	mcpCmd, ok1 := et["command"].(string)
	mcpArgs, ok2 := toStringSlice(et["args"])
	mcpTools, ok3 := toStringSlice(et["enabled_tools"])
	if !ok1 || !ok2 || !ok3 {
		return nil, adapter.ErrInstallInvalidType
	}

	if extraPart != "" {
		var extraDoc map[string]any
		if err := toml.Unmarshal([]byte(extraPart), &extraDoc); err != nil {
			return nil, adapter.ErrInstallInvalidType
		}
		if s, ok := extraDoc["mcp_servers"].(map[string]any); ok {
			if e, ok := s["evertrace"].(map[string]any); ok {
				if len(e) != 1 {
					return nil, adapter.ErrInstallInvalidType
				}
				if err := validateMCPApprovalState(e["tools"]); err != nil {
					return nil, err
				}
			}
		}
	}

	return &managedBlockData{
		canonical:      formatCanonicalWiringBlock(hookCmd, mcpCmd, mcpArgs, mcpTools),
		mcpCommand:     mcpCmd,
		mcpArgs:        mcpArgs,
		preToolHookCmd: hookCmd,
		preservedExtra: extraPart,
		beginStart:     bStart,
		endEnd:         eEnd,
	}, nil
}

func toStringSlice(v any) ([]string, bool) {
	arr, ok := v.([]any)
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

func validateMCPApprovalState(v any) error {
	tools, ok := v.(map[string]any)
	if !ok || len(tools) != 1 {
		return adapter.ErrInstallInvalidType
	}
	tool, ok := tools["evertrace"].(map[string]any)
	if !ok || len(tool) != 1 {
		return adapter.ErrInstallInvalidType
	}
	if _, ok := tool["approval_mode"].(string); !ok {
		return adapter.ErrInstallInvalidType
	}
	return nil
}

// ReplaceWiring replaces or removes the marker-delimited EverTrace managed TOML block,
// preserving user config, comments, and Codex-written [hooks.state.*], [projects.*], and approval_mode.
func ReplaceWiring(original, expected, replacement []byte) ([]byte, error) {
	text := string(original)
	var parsed map[string]any
	if err := toml.Unmarshal(original, &parsed); err != nil {
		return nil, adapter.ErrInstallInvalidType
	}
	expectedBlock, err := parseManagedBlock(expected)
	if err != nil {
		return nil, err
	}

	var result string
	if strings.Contains(text, OwnedWiringBegin) {
		actual, err := parseManagedBlock(original)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(actual.canonical, expectedBlock.canonical) {
			return nil, adapter.ErrInstallInvalidType
		}
		if replacement != nil {
			target, err := parseManagedBlock(replacement)
			if err != nil {
				return nil, err
			}
			if bytes.Equal(actual.canonical, target.canonical) {
				return append([]byte(nil), original...), nil
			}
			var block strings.Builder
			block.Write(replacement)
			if actual.preservedExtra != "" {
				block.WriteByte('\n')
				block.WriteString(actual.preservedExtra)
			}
			result = text[:actual.beginStart] + block.String() + text[actual.endEnd:]
		} else {
			var extra string
			if actual.preservedExtra != "" {
				extra = "\n" + actual.preservedExtra
			}
			result = text[:actual.beginStart] + extra + text[actual.endEnd:]
		}
	} else {
		if strings.Contains(text, OwnedWiringEnd) {
			return nil, adapter.ErrInstallInvalidType
		}
		if servers, ok := parsed["mcp_servers"].(map[string]any); ok {
			if srv, exists := servers["evertrace"]; exists {
				srvMap, ok := srv.(map[string]any)
				if !ok || len(srvMap) != 1 {
					return nil, adapter.ErrInstallInvalidType
				}
				if err := validateMCPApprovalState(srvMap["tools"]); err != nil {
					return nil, err
				}
			}
		}
		result = text
		if replacement != nil {
			result = text + "\n" + string(replacement)
		}
	}

	if int64(len(result)) > adapter.MaxInstallFileBytes {
		return nil, adapter.ErrInstallResourceExhausted
	}
	var roundTrip map[string]any
	if err := toml.Unmarshal([]byte(result), &roundTrip); err != nil {
		return nil, fmt.Errorf("%w: %v", adapter.ErrInstallInvalidType, err)
	}
	if replacement != nil {
		if _, err := parseManagedBlock([]byte(result)); err != nil {
			return nil, err
		}
	}
	return []byte(result), nil
}

func MergeManagedHooksJSON(existing []byte, hookBin, dataRoot string, uninstall bool) ([]byte, error) {
	hookCmd := ""
	if !uninstall {
		var err error
		hookCmd, err = adapter.FormatHookCommand(hookBin, dataRoot)
		if err != nil {
			return nil, err
		}
	}
	var root map[string]any
	if len(bytes.TrimSpace(existing)) == 0 {
		if uninstall {
			return nil, nil
		}
		root = make(map[string]any)
	} else if err := json.Unmarshal(existing, &root); err != nil || root == nil {
		return nil, adapter.ErrInstallInvalidType
	}

	var hooksMap map[string]any
	if rawHooks, ok := root["hooks"]; ok {
		hm, ok := rawHooks.(map[string]any)
		if !ok {
			return nil, adapter.ErrInstallInvalidType
		}
		hooksMap = hm
	} else if !uninstall {
		hooksMap = make(map[string]any)
		root["hooks"] = hooksMap
	}

	isManagedEntry := func(raw any) bool {
		m, ok := raw.(map[string]any)
		if !ok {
			return false
		}
		arr, ok := m["hooks"].([]any)
		if !ok || len(arr) != 1 {
			return false
		}
		cmdObj, ok := arr[0].(map[string]any)
		if !ok {
			return false
		}
		cmdStr, ok := cmdObj["command"].(string)
		if !ok {
			return false
		}
		_, err := adapter.ParseHookCommand(cmdStr, dataRoot)
		return err == nil
	}

	if hooksMap != nil {
		for _, spec := range managedHookSpecs {
			var kept []any
			if rawEv, ok := hooksMap[spec.Event]; ok {
				arr, ok := rawEv.([]any)
				if !ok {
					return nil, adapter.ErrInstallInvalidType
				}
				for _, item := range arr {
					if !isManagedEntry(item) {
						kept = append(kept, item)
					}
				}
			}
			if !uninstall {
				entryObj := map[string]any{
					"hooks": []any{
						map[string]any{
							"type":    "command",
							"command": hookCmd,
							"timeout": spec.Timeout,
						},
					},
				}
				if spec.Matcher != "" {
					entryObj["matcher"] = spec.Matcher
				}
				kept = append(kept, entryObj)
			}
			if len(kept) == 0 {
				delete(hooksMap, spec.Event)
			} else {
				hooksMap[spec.Event] = kept
			}
		}
		if len(hooksMap) == 0 {
			delete(root, "hooks")
		}
	}

	if uninstall && len(root) == 0 {
		return nil, nil
	}
	return adapter.MarshalPrettyJSON(root)
}

func InstalledWiringTargets(dataRoot, configPath, hostConfig string) (InstalledWiringInfo, error) {
	f, err := adapter.OpenInstallFile(hostConfig)
	if err != nil {
		return InstalledWiringInfo{}, err
	}
	defer f.Close()

	raw, exists := f.Original()
	if !exists || !strings.Contains(string(raw), OwnedWiringBegin) {
		return InstalledWiringInfo{}, adapter.ErrInstallInvalidType
	}
	blk, err := parseManagedBlock(raw)
	if err != nil {
		return InstalledWiringInfo{}, err
	}
	hookPath, err := adapter.ParseHookCommand(blk.preToolHookCmd, dataRoot)
	if err != nil {
		return InstalledWiringInfo{}, err
	}
	if _, err := adapter.ValidatePackageBinary(blk.mcpCommand); err != nil {
		return InstalledWiringInfo{}, err
	}
	if _, err := adapter.ValidatePackageBinary(hookPath); err != nil {
		return InstalledWiringInfo{}, err
	}
	_, hostExe, locHostCfg, _, err := adapter.ParseMCPLocatorArgs(blk.mcpArgs, configPath, hostConfig, false)
	if err != nil {
		return InstalledWiringInfo{}, err
	}
	expected, err := RenderManagedWiring(dataRoot, hookPath, blk.mcpCommand, configPath, hostExe, locHostCfg)
	if err != nil {
		return InstalledWiringInfo{}, err
	}
	if !bytes.Equal(blk.canonical, expected) {
		return InstalledWiringInfo{}, adapter.ErrInstallInvalidType
	}
	origID, _ := f.OriginalIdentity()
	if err := f.Revalidate(&origID); err != nil {
		return InstalledWiringInfo{}, err
	}
	sum := sha256.Sum256(blk.canonical)
	return InstalledWiringInfo{
		CLI:            blk.mcpCommand,
		Hook:           hookPath,
		HostExecutable: hostExe,
		WiringHash:     hex.EncodeToString(sum[:]),
		FileID:         origID,
	}, nil
}

func (*Adapter) VerifyWiring(dataRoot, configPath, hostConfig string) (adapter.WiringTargets, error) {
	info, err := InstalledWiringTargets(dataRoot, configPath, hostConfig)
	if err != nil {
		return adapter.WiringTargets{HostKind: adapter.HostCodex}, err
	}
	configDir := filepath.Dir(hostConfig)
	var candidates []string
	if info.HostExecutable != "" {
		candidates = []string{info.HostExecutable}
	}
	return adapter.WiringTargets{
		HostKind:       adapter.HostCodex,
		ConfigDir:      configDir,
		SessionRoots:   []string{filepath.Join(configDir, "sessions")},
		HostExecutable: info.HostExecutable,
		WiringHash:     info.WiringHash,
		HostCandidates: candidates,
		Files: []adapter.WiringTarget{{
			Path:   hostConfig,
			Mode:   info.FileID.Mode & 0o777,
			Exists: true,
			FileID: info.FileID,
		}},
		Verified: true,
	}, nil
}

func (*Adapter) HasRemovableManagedWiring(_, _, hostConfig string) bool {
	f, err := adapter.OpenInstallFile(hostConfig)
	if err != nil {
		return false
	}
	defer f.Close()
	raw, exists := f.Original()
	return exists && strings.Contains(string(raw), OwnedWiringBegin)
}

func (*Adapter) PlanInstall(paths adapter.ManagedInstallPaths, uninstall bool) (*adapter.InstallPlan, error) {
	if !wire.ValidLexicalAbsolutePath(paths.HostConfigDir) ||
		!wire.ValidLexicalAbsolutePath(paths.DataRoot) ||
		!wire.ValidLexicalAbsolutePath(paths.ConfigPath) ||
		!wire.ValidLexicalAbsolutePath(paths.HookBinary) ||
		!wire.ValidLexicalAbsolutePath(paths.McpBinary) {
		return nil, adapter.ErrInstallInvalidType
	}
	hostConfig := filepath.Join(paths.HostConfigDir, "config.toml")

	var (
		originalBytes []byte
		exists        bool
	)
	dirExists, err := adapter.DirExistsNoSymlink(paths.HostConfigDir)
	if err != nil {
		return nil, err
	}
	if dirExists {
		f, err := adapter.OpenInstallFile(hostConfig)
		if err != nil {
			return nil, err
		}
		originalBytes, exists = f.Original()
		_ = f.Close()
	}

	var prevHostExe, prevHostCfg string
	if strings.Contains(string(originalBytes), OwnedWiringBegin) {
		blk, err := parseManagedBlock(originalBytes)
		if err != nil {
			return nil, err
		}
		if blk.mcpCommand != paths.McpBinary {
			return nil, adapter.ErrInstallInvalidType
		}
		_, prevHostExe, prevHostCfg, _, err = adapter.ParseMCPLocatorArgs(blk.mcpArgs, "", "", false)
		if err != nil {
			return nil, err
		}
	}

	expected, err := RenderManagedWiring(
		paths.DataRoot,
		paths.HookBinary,
		paths.McpBinary,
		paths.ConfigPath,
		prevHostExe,
		prevHostCfg,
	)
	if err != nil {
		return nil, err
	}

	var replacement []byte
	if !uninstall {
		if paths.HostExecutable != "" && !wire.ValidLexicalAbsolutePath(paths.HostExecutable) {
			return nil, adapter.ErrInstallInvalidType
		}
		hostExe := paths.HostExecutable
		hostCfg := ""
		if hostExe != "" {
			hostCfg = hostConfig
		}
		replacement, err = RenderManagedWiring(
			paths.DataRoot,
			paths.HookBinary,
			paths.McpBinary,
			paths.ConfigPath,
			hostExe,
			hostCfg,
		)
		if err != nil {
			return nil, err
		}
	}

	merged, err := ReplaceWiring(originalBytes, expected, replacement)
	if err != nil {
		return nil, err
	}

	plan := &adapter.InstallPlan{HostKind: adapter.HostCodex}
	if exists || !uninstall {
		plan.Files = append(plan.Files, adapter.InstallPlanFile{
			Path:    hostConfig,
			Mode:    0o600,
			Content: merged,
		})
	}

	hooksJSONPath := filepath.Join(paths.HostConfigDir, "hooks.json")
	if dirExists {
		hf, err := adapter.OpenInstallFile(hooksJSONPath)
		if err != nil {
			return nil, err
		}
		hOrig, hExists := hf.Original()
		_ = hf.Close()
		if hExists {
			hMerged, err := MergeManagedHooksJSON(hOrig, paths.HookBinary, paths.DataRoot, uninstall)
			if err != nil {
				return nil, err
			}
			if hMerged == nil {
				plan.Files = append(plan.Files, adapter.InstallPlanFile{
					Path:   hooksJSONPath,
					Delete: true,
				})
			} else {
				plan.Files = append(plan.Files, adapter.InstallPlanFile{
					Path:    hooksJSONPath,
					Mode:    0o600,
					Content: hMerged,
				})
			}
		}
	}

	return plan, nil
}
