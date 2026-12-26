package codex

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"evertrace/internal/adapter"
	hwcodex "evertrace/internal/hostwire/codex"
	"evertrace/internal/security"

	"github.com/pelletier/go-toml/v2"
	"github.com/pelletier/go-toml/v2/unstable"
	"golang.org/x/sys/unix"
)

const (
	// OwnedWiringBegin delimits the start of EverTrace's managed TOML block.
	OwnedWiringBegin = "# BEGIN EverTrace managed wiring v1\n"

	// OwnedWiringEnd delimits the end of EverTrace's managed TOML block.
	OwnedWiringEnd = "# END EverTrace managed wiring v1\n"

	// SnapshotRelativePath is the authoritative ETRUN001 v4 runtime snapshot path
	// relative to data_root.
	SnapshotRelativePath = "runtime/hook-runtime-v1.json"
)

var (
	//go:embed templates/hooks.v1.template.json
	hooksV1TemplateJSON []byte

	//go:embed templates/mcp.v1.template.toml
	mcpV1TemplateTOML []byte
)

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

// InstalledWiringInfo reports the verified binaries, canonical wiring hash,
// and pinned file identity extracted from a Codex config.toml.
type InstalledWiringInfo struct {
	CLI            string
	Hook           string
	HostExecutable string
	WiringHash     string
	FileID         security.FileIdentity
}

// FormatHookCommand formats the managed hook command string:
// `'<hook_abs>' --runtime-snapshot '<data_root>/runtime/hook-runtime-v1.json'`.
func FormatHookCommand(hookPath, dataRoot string) (string, error) {
	qHook, err := adapter.ShellQuotePath(hookPath)
	if err != nil {
		return "", err
	}
	qSnap, err := adapter.ShellQuotePath(filepath.Join(dataRoot, SnapshotRelativePath))
	if err != nil {
		return "", err
	}
	return qHook + " --runtime-snapshot " + qSnap, nil
}

// ParseHookCommand validates a managed hook command against dataRoot and returns
// the normalized absolute hook executable path.
func ParseHookCommand(command, dataRoot string) (string, error) {
	rawSnap := filepath.Join(dataRoot, SnapshotRelativePath)
	qRawSnap, err := adapter.ShellQuotePath(rawSnap)
	if err != nil {
		return "", err
	}
	rawSuffix := " --runtime-snapshot " + qRawSnap
	quoted, ok := strings.CutSuffix(command, rawSuffix)
	if !ok {
		normRoot, okNorm := hwcodex.NormalizeLexicalAbsolute(dataRoot)
		if !okNorm {
			return "", adapter.ErrInstallInvalidType
		}
		qNormSnap, err := adapter.ShellQuotePath(filepath.Join(normRoot, SnapshotRelativePath))
		if err != nil {
			return "", err
		}
		quoted, ok = strings.CutSuffix(command, " --runtime-snapshot "+qNormSnap)
		if !ok {
			return "", adapter.ErrInstallInvalidType
		}
	}
	if len(quoted) < 2 || quoted[0] != '\'' || quoted[len(quoted)-1] != '\'' {
		return "", adapter.ErrInstallInvalidType
	}
	rawHook := strings.ReplaceAll(quoted[1:len(quoted)-1], `'\''`, "'")
	normHook, ok := hwcodex.NormalizeLexicalAbsolute(rawHook)
	if !ok {
		return "", adapter.ErrInstallInvalidType
	}
	reQuoted, err := adapter.ShellQuotePath(rawHook)
	if err != nil || reQuoted != quoted {
		return "", adapter.ErrInstallInvalidType
	}
	return normHook, nil
}

// FormatMCPLocatorArgs builds the managed `[mcp_servers.evertrace].args` slice.
func FormatMCPLocatorArgs(configPath, hostExecutable, hostConfig string) ([]string, error) {
	if !hwcodex.ValidLexicalAbsolutePath(configPath) {
		return nil, adapter.ErrInstallInvalidType
	}
	args := []string{"--config", configPath, "--mcp"}
	if hostExecutable != "" || hostConfig != "" {
		if !hwcodex.ValidLexicalAbsolutePath(hostExecutable) || !hwcodex.ValidLexicalAbsolutePath(hostConfig) {
			return nil, adapter.ErrInstallInvalidType
		}
		args = append(args, "--host-executable", hostExecutable, "--host-config", hostConfig)
	}
	return args, nil
}

// ParseMCPLocatorArgs validates `[mcp_servers.evertrace].args`.
func ParseMCPLocatorArgs(args []string, expectedConfig, expectedHostConfig string) (cfgPath, hostExe, hostCfg string, err error) {
	switch len(args) {
	case 3:
		if args[0] != "--config" || args[2] != "--mcp" || !hwcodex.ValidLexicalAbsolutePath(args[1]) {
			return "", "", "", adapter.ErrInstallInvalidType
		}
		if expectedConfig != "" && args[1] != expectedConfig {
			return "", "", "", adapter.ErrInstallInvalidType
		}
		return args[1], "", "", nil
	case 7:
		if args[0] != "--config" || args[2] != "--mcp" ||
			args[3] != "--host-executable" || args[5] != "--host-config" ||
			!hwcodex.ValidLexicalAbsolutePath(args[1]) ||
			!hwcodex.ValidLexicalAbsolutePath(args[4]) ||
			!hwcodex.ValidLexicalAbsolutePath(args[6]) {
			return "", "", "", adapter.ErrInstallInvalidType
		}
		if (expectedConfig != "" && args[1] != expectedConfig) ||
			(expectedHostConfig != "" && args[6] != expectedHostConfig) {
			return "", "", "", adapter.ErrInstallInvalidType
		}
		return args[1], args[4], args[6], nil
	default:
		return "", "", "", adapter.ErrInstallInvalidType
	}
}

type templateHookCommand struct {
	Type    string `json:"type"`
	Command string `json:"command"`
	Timeout int64  `json:"timeout"`
}

type templateHookEntry struct {
	Matcher string                `json:"matcher,omitempty"`
	Hooks   []templateHookCommand `json:"hooks"`
}

type templateHooksDoc struct {
	Hooks map[string][]templateHookEntry `json:"hooks"`
}

type templateMCPServer struct {
	Command      string   `toml:"command"`
	Args         []string `toml:"args"`
	EnabledTools []string `toml:"enabled_tools"`
}

type templateMCPDoc struct {
	MCPServers map[string]templateMCPServer `toml:"mcp_servers"`
}

// RenderManagedWiring renders the canonical `# BEGIN/END EverTrace managed wiring v1`
// TOML block from the embedded `mcp.v1.template.toml` and `hooks.v1.template.json`.
func RenderManagedWiring(dataRoot, hookBin, mcpBin, configPath, hostExe, hostConfig string) ([]byte, error) {
	if !hwcodex.ValidLexicalAbsolutePath(mcpBin) {
		return nil, adapter.ErrInstallInvalidType
	}
	hookCmd, err := FormatHookCommand(hookBin, dataRoot)
	if err != nil {
		return nil, err
	}
	mcpArgs, err := FormatMCPLocatorArgs(configPath, hostExe, hostConfig)
	if err != nil {
		return nil, err
	}

	var mcpDoc templateMCPDoc
	if err := toml.Unmarshal(mcpV1TemplateTOML, &mcpDoc); err != nil {
		return nil, adapter.ErrInstallInvalidType
	}
	srv, ok := mcpDoc.MCPServers["evertrace"]
	if !ok || len(srv.EnabledTools) == 0 {
		return nil, adapter.ErrInstallInvalidType
	}
	srv.Command = mcpBin
	srv.Args = mcpArgs

	var hooksDoc templateHooksDoc
	if err := json.Unmarshal(hooksV1TemplateJSON, &hooksDoc); err != nil {
		return nil, adapter.ErrInstallInvalidType
	}
	for _, ev := range managedHookEvents {
		entries := hooksDoc.Hooks[ev]
		if len(entries) != 1 || len(entries[0].Hooks) != 1 {
			return nil, adapter.ErrInstallInvalidType
		}
		entries[0].Hooks[0].Command = hookCmd
		hooksDoc.Hooks[ev] = entries
	}
	return formatCanonicalWiringBlock(hooksDoc.Hooks, srv)
}

func formatCanonicalWiringBlock(hooks map[string][]templateHookEntry, srv templateMCPServer) ([]byte, error) {
	var b strings.Builder
	b.WriteString(OwnedWiringBegin)
	for _, ev := range managedHookEvents {
		entries := hooks[ev]
		if len(entries) != 1 || len(entries[0].Hooks) != 1 {
			return nil, adapter.ErrInstallInvalidType
		}
		entry := entries[0]
		cmd := entry.Hooks[0]
		b.WriteString("[[hooks.")
		b.WriteString(ev)
		b.WriteString("]]\n")
		if entry.Matcher != "" {
			b.WriteString("matcher = ")
			b.WriteString(formatTOMLString(entry.Matcher))
			b.WriteByte('\n')
		}
		b.WriteByte('\n')
		b.WriteString("[[hooks.")
		b.WriteString(ev)
		b.WriteString(".hooks]]\n")
		b.WriteString("command = ")
		b.WriteString(formatTOMLString(cmd.Command))
		b.WriteByte('\n')
		b.WriteString("timeout = ")
		b.WriteString(strconv.FormatInt(cmd.Timeout, 10))
		b.WriteByte('\n')
		b.WriteString("type = ")
		b.WriteString(formatTOMLString(cmd.Type))
		b.WriteString("\n\n")
	}
	b.WriteString("[mcp_servers.evertrace]\n")
	b.WriteString("args = ")
	b.WriteString(formatTOMLStringArray(srv.Args))
	b.WriteByte('\n')
	b.WriteString("command = ")
	b.WriteString(formatTOMLString(srv.Command))
	b.WriteByte('\n')
	b.WriteString("enabled_tools = ")
	b.WriteString(formatTOMLStringArray(srv.EnabledTools))
	b.WriteByte('\n')
	b.WriteString(OwnedWiringEnd)
	return []byte(b.String()), nil
}

func formatTOMLString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\b':
			b.WriteString(`\b`)
		case '\t':
			b.WriteString(`\t`)
		case '\n':
			b.WriteString(`\n`)
		case '\f':
			b.WriteString(`\f`)
		case '\r':
			b.WriteString(`\r`)
		default:
			if r < 0x20 || r == 0x7f {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func formatTOMLStringArray(items []string) string {
	var b strings.Builder
	b.WriteByte('[')
	for i, item := range items {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(formatTOMLString(item))
	}
	b.WriteByte(']')
	return b.String()
}

// ---- Surgical TOML AST Engine (pelletier/go-toml/v2/unstable) ----

type byteSpan struct {
	start int
	end   int
}

type valueSpan struct {
	span  byteSpan
	value any
	toml  string
}

type wiringDeclarations struct {
	canonical []byte
	unowned   map[string]any
	values    map[string]valueSpan
	removals  []byteSpan
}

func findWiringMarkers(text string) (beginSpan, endSpan byteSpan, err error) {
	start := strings.Index(text, OwnedWiringBegin)
	if start < 0 {
		return byteSpan{}, byteSpan{}, adapter.ErrInstallInvalidType
	}
	afterBegin := start + len(OwnedWiringBegin)
	relEnd := strings.Index(text[afterBegin:], OwnedWiringEnd)
	if relEnd < 0 {
		return byteSpan{}, byteSpan{}, adapter.ErrInstallInvalidType
	}
	endStart := afterBegin + relEnd
	endEnd := endStart + len(OwnedWiringEnd)

	if strings.Contains(text[:start], OwnedWiringEnd) ||
		strings.Contains(text[afterBegin:endStart], OwnedWiringBegin) ||
		strings.Contains(text[endEnd:], OwnedWiringBegin) ||
		strings.Contains(text[endEnd:], OwnedWiringEnd) {
		return byteSpan{}, byteSpan{}, adapter.ErrInstallInvalidType
	}
	return byteSpan{start: start, end: afterBegin}, byteSpan{start: endStart, end: endEnd}, nil
}

func parseWiringDeclarations(data []byte) (*wiringDeclarations, error) {
	text := string(data)
	begin, end, err := findWiringMarkers(text)
	if err != nil {
		return nil, err
	}
	within := func(sp byteSpan) bool {
		return sp.start >= begin.end && sp.end <= end.start
	}

	// Parse semantic document for unowned tree verification.
	var unowned map[string]any
	if err := toml.Unmarshal(data, &unowned); err != nil {
		return nil, adapter.ErrInstallInvalidType
	}
	if unowned == nil {
		unowned = make(map[string]any)
	}

	// Walk exact AST byte spans with pelletier/go-toml/v2/unstable.
	var p unstable.Parser
	p.KeepComments = true
	p.Reset(data)

	type ownedEventState struct {
		arrayIdx          int
		seen              bool
		headerSpan        byteSpan
		hasMatcher        bool
		matcherVal        string
		matcherSpan       byteSpan
		matcherLine       byteSpan
		hookSubCount      int
		hookSubHeaderSpan byteSpan
		hookInline        bool
		hookFields        map[string]valueSpan
		hookLines         []byteSpan
	}
	events := make(map[string]*ownedEventState, len(managedHookEvents))
	eventArrayCounts := make(map[string]int, len(managedHookEvents))

	type mcpState struct {
		seen          bool
		headerSpan    byteSpan
		hasInlineTool bool
		fields        map[string]valueSpan
		lines         []byteSpan
	}
	mcp := &mcpState{fields: make(map[string]valueSpan)}

	var (
		curSection        []string
		curOwnedEvent     string
		curOwnedEventSub  bool
		curOwnedMCP       bool
		curMCPTools       bool
		curMCPToolsDirect bool
	)

	for p.NextExpression() {
		expr := p.Expression()
		switch expr.Kind {
		case unstable.Comment:
			continue
		case unstable.Table, unstable.ArrayTable:
			keys := collectKeys(expr.Key())
			hdrSpan, ok := computeTableHeaderLineSpan(data, expr)
			if !ok {
				return nil, adapter.ErrInstallInvalidType
			}
			curSection = keys
			curOwnedEvent = ""
			curOwnedEventSub = false
			curOwnedMCP = false
			curMCPTools = false
			curMCPToolsDirect = false

			inOwned := within(hdrSpan)

			if expr.Kind == unstable.ArrayTable && len(keys) == 2 && keys[0] == "hooks" && isManagedHookEvent(keys[1]) {
				ev := keys[1]
				idx := eventArrayCounts[ev]
				eventArrayCounts[ev] = idx + 1
				if inOwned {
					if events[ev] != nil {
						return nil, adapter.ErrInstallInvalidType
					}
					events[ev] = &ownedEventState{
						arrayIdx:   idx,
						seen:       true,
						headerSpan: hdrSpan,
						hookFields: make(map[string]valueSpan),
					}
					curOwnedEvent = ev
				}
			} else if expr.Kind == unstable.ArrayTable && len(keys) == 3 && keys[0] == "hooks" && isManagedHookEvent(keys[1]) && keys[2] == "hooks" {
				ev := keys[1]
				st := events[ev]
				if inOwned {
					// Must attach to the owned event currently being defined (latest array entry).
					if st == nil || eventArrayCounts[ev]-1 != st.arrayIdx {
						return nil, adapter.ErrInstallInvalidType
					}
					st.hookSubCount++
					if st.hookSubCount > 1 {
						return nil, adapter.ErrInstallInvalidType
					}
					st.hookSubHeaderSpan = hdrSpan
					curOwnedEvent = ev
					curOwnedEventSub = true
				} else if st != nil && eventArrayCounts[ev]-1 == st.arrayIdx {
					// Owned event entry modified outside markers is forbidden.
					return nil, adapter.ErrInstallInvalidType
				}
			} else if expr.Kind == unstable.Table && len(keys) == 2 && keys[0] == "mcp_servers" && keys[1] == "evertrace" {
				if !inOwned || mcp.seen {
					return nil, adapter.ErrInstallInvalidType
				}
				mcp.seen = true
				mcp.headerSpan = hdrSpan
				curOwnedMCP = true
			} else if expr.Kind == unstable.Table && len(keys) >= 3 && keys[0] == "mcp_servers" && keys[1] == "evertrace" {
				// Only [mcp_servers.evertrace.tools] / [mcp_servers.evertrace.tools.evertrace]
				// carrying Codex approval_mode is permitted.
				if keys[2] != "tools" {
					return nil, adapter.ErrInstallInvalidType
				}
				curMCPTools = true
			}

		case unstable.KeyValue:
			keys := collectKeys(expr.Key())
			kvLine, valSpan, ok := computeKeyValueSpans(data, expr)
			if !ok {
				return nil, adapter.ErrInstallInvalidType
			}
			inOwned := within(kvLine)

			switch {
			case curOwnedEvent != "" && !curOwnedEventSub:
				if !inOwned {
					return nil, adapter.ErrInstallInvalidType
				}
				st := events[curOwnedEvent]
				if len(keys) != 1 {
					return nil, adapter.ErrInstallInvalidType
				}
				switch keys[0] {
				case "matcher":
					s, err := decodeTOMLStringValue(data[valSpan.start:valSpan.end])
					if err != nil || st.hasMatcher {
						return nil, adapter.ErrInstallInvalidType
					}
					st.hasMatcher = true
					st.matcherVal = s
					st.matcherSpan = valSpan
					st.matcherLine = kvLine
				default:
					return nil, adapter.ErrInstallInvalidType
				}

			case curOwnedEvent != "" && curOwnedEventSub:
				if !inOwned {
					return nil, adapter.ErrInstallInvalidType
				}
				st := events[curOwnedEvent]
				if len(keys) != 1 {
					return nil, adapter.ErrInstallInvalidType
				}
				k := keys[0]
				if k != "type" && k != "command" && k != "timeout" {
					return nil, adapter.ErrInstallInvalidType
				}
				if _, dup := st.hookFields[k]; dup {
					return nil, adapter.ErrInstallInvalidType
				}
				val, err := decodeTOMLScalarOrArray(data[valSpan.start:valSpan.end])
				if err != nil {
					return nil, adapter.ErrInstallInvalidType
				}
				st.hookFields[k] = valueSpan{
					span:  valSpan,
					value: val,
					toml:  string(data[valSpan.start:valSpan.end]),
				}
				st.hookLines = append(st.hookLines, kvLine)

			case curOwnedMCP:
				if !inOwned {
					return nil, adapter.ErrInstallInvalidType
				}
				if len(keys) >= 1 && keys[0] == "tools" {
					// Inline tools.evertrace.approval_mode directly under [mcp_servers.evertrace].
					mcp.hasInlineTool = true
					curMCPToolsDirect = true
					continue
				}
				if len(keys) != 1 {
					return nil, adapter.ErrInstallInvalidType
				}
				k := keys[0]
				if k != "command" && k != "args" && k != "enabled_tools" {
					return nil, adapter.ErrInstallInvalidType
				}
				if _, dup := mcp.fields[k]; dup {
					return nil, adapter.ErrInstallInvalidType
				}
				val, err := decodeTOMLScalarOrArray(data[valSpan.start:valSpan.end])
				if err != nil {
					return nil, adapter.ErrInstallInvalidType
				}
				mcp.fields[k] = valueSpan{
					span:  valSpan,
					value: val,
					toml:  string(data[valSpan.start:valSpan.end]),
				}
				mcp.lines = append(mcp.lines, kvLine)

			case curMCPTools || curMCPToolsDirect:
				// Preserved verbatim as Codex approval state; validated semantically below.
			default:
				// Unowned user/host section (including [hooks.state.*], [projects.*], etc.).
				// Reject dotted keys that sneak into mcp_servers.evertrace outside owned block.
				if len(curSection) == 0 && len(keys) >= 2 && keys[0] == "mcp_servers" && keys[1] == "evertrace" {
					if len(keys) < 3 || keys[2] != "tools" {
						return nil, adapter.ErrInstallInvalidType
					}
				}
			}
		}
	}
	if err := p.Error(); err != nil {
		return nil, adapter.ErrInstallInvalidType
	}

	// Validate all 5 managed hook events and [mcp_servers.evertrace] were present inside markers.
	if !mcp.seen {
		return nil, adapter.ErrInstallInvalidType
	}
	values := make(map[string]valueSpan)
	removals := []byteSpan{begin, end}

	extractedHooks := make(map[string][]templateHookEntry, len(managedHookEvents))
	hooksMap, _ := unowned["hooks"].(map[string]any)
	if hooksMap == nil {
		return nil, adapter.ErrInstallInvalidType
	}
	for _, ev := range managedHookEvents {
		st := events[ev]
		if st == nil || !st.seen || st.hookSubCount != 1 {
			return nil, adapter.ErrInstallInvalidType
		}
		typeField, okT := st.hookFields["type"]
		cmdField, okC := st.hookFields["command"]
		toField, okTo := st.hookFields["timeout"]
		if !okT || !okC || !okTo || len(st.hookFields) != 3 {
			return nil, adapter.ErrInstallInvalidType
		}
		typeStr, ok1 := typeField.value.(string)
		cmdStr, ok2 := cmdField.value.(string)
		timeoutVal, ok3 := toField.value.(int64)
		if !ok1 || !ok2 || !ok3 {
			return nil, adapter.ErrInstallInvalidType
		}

		// Remove the owned array element from unowned["hooks"][ev].
		evSlice, ok := hooksMap[ev].([]any)
		if !ok || st.arrayIdx < 0 || st.arrayIdx >= len(evSlice) {
			return nil, adapter.ErrInstallInvalidType
		}
		evSlice = append(evSlice[:st.arrayIdx], evSlice[st.arrayIdx+1:]...)
		if len(evSlice) == 0 {
			delete(hooksMap, ev)
		} else {
			hooksMap[ev] = evSlice
		}

		extractedHooks[ev] = []templateHookEntry{{
			Matcher: st.matcherVal,
			Hooks: []templateHookCommand{{
				Type:    typeStr,
				Command: cmdStr,
				Timeout: timeoutVal,
			}},
		}}

		removals = append(removals, st.headerSpan, st.hookSubHeaderSpan)
		if st.hasMatcher {
			removals = append(removals, st.matcherLine)
			values[ev+".matcher"] = valueSpan{
				span:  st.matcherSpan,
				value: st.matcherVal,
				toml:  formatTOMLString(st.matcherVal),
			}
		}
		removals = append(removals, st.hookLines...)
		values[ev+".type"] = valueSpan{span: typeField.span, value: typeStr, toml: formatTOMLString(typeStr)}
		values[ev+".command"] = valueSpan{span: cmdField.span, value: cmdStr, toml: formatTOMLString(cmdStr)}
		values[ev+".timeout"] = valueSpan{span: toField.span, value: timeoutVal, toml: strconv.FormatInt(timeoutVal, 10)}
	}

	// Validate [mcp_servers.evertrace] owned keys and optional Codex approval_mode.
	serversMap, _ := unowned["mcp_servers"].(map[string]any)
	evertraceMap, _ := serversMap["evertrace"].(map[string]any)
	if evertraceMap == nil {
		return nil, adapter.ErrInstallInvalidType
	}
	for k, v := range evertraceMap {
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
	cmdF, okCmd := mcp.fields["command"]
	argsF, okArgs := mcp.fields["args"]
	toolsF, okTools := mcp.fields["enabled_tools"]
	if !okCmd || !okArgs || !okTools {
		return nil, adapter.ErrInstallInvalidType
	}
	mcpCmd, ok1 := cmdF.value.(string)
	mcpArgs, ok2 := argsF.value.([]string)
	mcpTools, ok3 := toolsF.value.([]string)
	if !ok1 || !ok2 || !ok3 {
		return nil, adapter.ErrInstallInvalidType
	}
	if !mcp.hasInlineTool {
		removals = append(removals, mcp.headerSpan)
	}
	removals = append(removals, mcp.lines...)
	values["mcp.command"] = valueSpan{span: cmdF.span, value: mcpCmd, toml: formatTOMLString(mcpCmd)}
	values["mcp.args"] = valueSpan{span: argsF.span, value: mcpArgs, toml: formatTOMLStringArray(mcpArgs)}
	values["mcp.enabled_tools"] = valueSpan{span: toolsF.span, value: mcpTools, toml: formatTOMLStringArray(mcpTools)}

	delete(evertraceMap, "command")
	delete(evertraceMap, "args")
	delete(evertraceMap, "enabled_tools")
	trimEmptyWiringTables(unowned)

	// Every owned span after markers must lie strictly within [begin.end, end.start].
	for _, sp := range removals[2:] {
		if !within(sp) {
			return nil, adapter.ErrInstallInvalidType
		}
	}

	canonical, err := formatCanonicalWiringBlock(extractedHooks, templateMCPServer{
		Command:      mcpCmd,
		Args:         mcpArgs,
		EnabledTools: mcpTools,
	})
	if err != nil {
		return nil, err
	}
	return &wiringDeclarations{
		canonical: canonical,
		unowned:   unowned,
		values:    values,
		removals:  removals,
	}, nil
}

func collectKeys(it unstable.Iterator) []string {
	var keys []string
	for it.Next() {
		keys = append(keys, string(it.Node().Data))
	}
	return keys
}

// computeTableHeaderLineSpan derives the exact byte span of a `[table]` or
// `[[array.table]]` line from the unstable AST key node ranges.
func computeTableHeaderLineSpan(data []byte, expr *unstable.Node) (byteSpan, bool) {
	it := expr.Key()
	if !it.Next() {
		return byteSpan{}, false
	}
	first := it.Node().Raw
	last := first
	for it.Next() {
		last = it.Node().Raw
	}
	brackets := 1
	if expr.Kind == unstable.ArrayTable {
		brackets = 2
	}
	start := int(first.Offset)
	for start > 0 && (data[start-1] == ' ' || data[start-1] == '\t') {
		start--
	}
	if start < brackets {
		return byteSpan{}, false
	}
	for i := 0; i < brackets; i++ {
		start--
		if data[start] != '[' {
			return byteSpan{}, false
		}
	}
	// Include leading horizontal indentation on the same line.
	lineStart := start
	for lineStart > 0 && (data[lineStart-1] == ' ' || data[lineStart-1] == '\t') {
		lineStart--
	}
	if lineStart > 0 && data[lineStart-1] != '\n' {
		return byteSpan{}, false
	}

	end := int(last.Offset + last.Length)
	for end < len(data) && (data[end] == ' ' || data[end] == '\t') {
		end++
	}
	for i := 0; i < brackets; i++ {
		if end >= len(data) || data[end] != ']' {
			return byteSpan{}, false
		}
		end++
	}
	for end < len(data) && (data[end] == ' ' || data[end] == '\t') {
		end++
	}
	// Do not swallow trailing inline comment on header; consume EOL only if clean.
	if end < len(data) && data[end] == '\r' && end+1 < len(data) && data[end+1] == '\n' {
		end += 2
	} else if end < len(data) && data[end] == '\n' {
		end++
	}
	return byteSpan{start: lineStart, end: end}, true
}

// computeKeyValueSpans derives the full line span and exact value byte span
// from an unstable.KeyValue node's Raw ranges.
func computeKeyValueSpans(data []byte, expr *unstable.Node) (lineSpan, valSpan byteSpan, ok bool) {
	rawStart := int(expr.Raw.Offset)
	rawEnd := int(expr.Raw.Offset + expr.Raw.Length)
	if rawStart < 0 || rawEnd <= rawStart || rawEnd > len(data) {
		return byteSpan{}, byteSpan{}, false
	}
	it := expr.Key()
	if !it.Next() {
		return byteSpan{}, byteSpan{}, false
	}
	lastKey := it.Node().Raw
	for it.Next() {
		lastKey = it.Node().Raw
	}
	eqPos := int(lastKey.Offset + lastKey.Length)
	for eqPos < rawEnd && (data[eqPos] == ' ' || data[eqPos] == '\t') {
		eqPos++
	}
	if eqPos >= rawEnd || data[eqPos] != '=' {
		return byteSpan{}, byteSpan{}, false
	}
	valStart := eqPos + 1
	for valStart < rawEnd && (data[valStart] == ' ' || data[valStart] == '\t') {
		valStart++
	}
	if valStart >= rawEnd {
		return byteSpan{}, byteSpan{}, false
	}
	valSpan = byteSpan{start: valStart, end: rawEnd}

	lineStart := rawStart
	for lineStart > 0 && (data[lineStart-1] == ' ' || data[lineStart-1] == '\t') {
		lineStart--
	}
	lineEnd := rawEnd
	for lineEnd < len(data) && (data[lineEnd] == ' ' || data[lineEnd] == '\t') {
		lineEnd++
	}
	if lineEnd < len(data) && data[lineEnd] == '\r' && lineEnd+1 < len(data) && data[lineEnd+1] == '\n' {
		lineEnd += 2
	} else if lineEnd < len(data) && data[lineEnd] == '\n' {
		lineEnd++
	}
	return byteSpan{start: lineStart, end: lineEnd}, valSpan, true
}

func decodeTOMLStringValue(raw []byte) (string, error) {
	var wrapper struct {
		V string `toml:"v"`
	}
	buf := append([]byte("v = "), raw...)
	if err := toml.Unmarshal(buf, &wrapper); err != nil {
		return "", err
	}
	return wrapper.V, nil
}

func decodeTOMLScalarOrArray(raw []byte) (any, error) {
	var m map[string]any
	buf := append([]byte("v = "), raw...)
	if err := toml.Unmarshal(buf, &m); err != nil {
		return nil, err
	}
	v := m["v"]
	if slice, ok := v.([]any); ok {
		strs := make([]string, len(slice))
		for i, item := range slice {
			s, ok := item.(string)
			if !ok {
				return nil, adapter.ErrInstallInvalidType
			}
			strs[i] = s
		}
		return strs, nil
	}
	return v, nil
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

func trimEmptyWiringTables(doc map[string]any) {
	if servers, ok := doc["mcp_servers"].(map[string]any); ok {
		if et, ok := servers["evertrace"].(map[string]any); ok && len(et) == 0 {
			delete(servers, "evertrace")
		}
		if len(servers) == 0 {
			delete(doc, "mcp_servers")
		}
	}
	if hooks, ok := doc["hooks"].(map[string]any); ok && len(hooks) == 0 {
		delete(doc, "hooks")
	}
}

type spanEdit struct {
	span        byteSpan
	replacement string
}

// ReplaceWiring performs lossless surgical TOML editing on original using
// pelletier/go-toml/v2/unstable byte spans.
//   - On install/upgrade (`replacement != nil`), preserves all user comments,
//     formatting, `[hooks.state.*]`, `[projects.*]`, and Codex's
//     `[mcp_servers.evertrace.tools.evertrace] approval_mode`.
//   - On uninstall (`replacement == nil`), removes only EverTrace's markers and
//     owned keys while preserving every unowned table and comment verbatim.
//   - Verifies post-edit structural equality of the entire unowned TOML tree.
func ReplaceWiring(original, expected, replacement []byte) ([]byte, error) {
	text := string(original)
	var parsed map[string]any
	if err := toml.Unmarshal(original, &parsed); err != nil {
		return nil, adapter.ErrInstallInvalidType
	}
	if parsed == nil {
		parsed = make(map[string]any)
	}
	expectedDecls, err := parseWiringDeclarations(expected)
	if err != nil {
		return nil, err
	}

	var (
		edits   []spanEdit
		unowned map[string]any
	)
	if strings.Contains(text, OwnedWiringBegin) {
		actual, err := parseWiringDeclarations(original)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(actual.canonical, expectedDecls.canonical) {
			return nil, adapter.ErrInstallInvalidType
		}
		unowned = actual.unowned
		if replacement != nil {
			target, err := parseWiringDeclarations(replacement)
			if err != nil {
				return nil, err
			}
			for key, cur := range actual.values {
				desired, ok := target.values[key]
				if !ok {
					return nil, adapter.ErrInstallInvalidType
				}
				if !reflect.DeepEqual(cur.value, desired.value) {
					edits = append(edits, spanEdit{span: cur.span, replacement: desired.toml})
				}
			}
		} else {
			for _, sp := range actual.removals {
				edits = append(edits, spanEdit{span: sp, replacement: ""})
			}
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
		trimEmptyWiringTables(parsed)
		unowned = parsed
		if replacement != nil {
			edits = append(edits, spanEdit{
				span:        byteSpan{start: len(text), end: len(text)},
				replacement: "\n" + string(replacement),
			})
		}
	}

	sort.Slice(edits, func(i, j int) bool {
		if edits[i].span.start != edits[j].span.start {
			return edits[i].span.start < edits[j].span.start
		}
		return edits[i].span.end < edits[j].span.end
	})
	for i := 1; i < len(edits); i++ {
		if edits[i-1].span.end > edits[i].span.start {
			return nil, adapter.ErrInstallInvalidType
		}
	}

	result := text
	for i := len(edits) - 1; i >= 0; i-- {
		e := edits[i]
		result = result[:e.span.start] + e.replacement + result[e.span.end:]
	}
	if int64(len(result)) > adapter.MaxInstallFileBytes {
		return nil, adapter.ErrInstallResourceExhausted
	}

	var remaining map[string]any
	if replacement != nil {
		after, err := parseWiringDeclarations([]byte(result))
		if err != nil {
			return nil, err
		}
		target, err := parseWiringDeclarations(replacement)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(after.canonical, target.canonical) {
			return nil, adapter.ErrInstallInvalidType
		}
		remaining = after.unowned
	} else {
		if err := toml.Unmarshal([]byte(result), &remaining); err != nil {
			return nil, adapter.ErrInstallInvalidType
		}
		if remaining == nil {
			remaining = make(map[string]any)
		}
		trimEmptyWiringTables(remaining)
	}
	if !reflect.DeepEqual(remaining, unowned) {
		return nil, adapter.ErrInstallInvalidType
	}
	return []byte(result), nil
}

// ---- hooks.json Managed Merge ----

// MergeManagedHooksJSON merges (or removes when uninstall==true) EverTrace's
// 5 managed hook entries inside a Codex hooks.json document while preserving
// all user-defined hooks and top-level keys.
func MergeManagedHooksJSON(existing []byte, hookBin, dataRoot string, uninstall bool) ([]byte, error) {
	hookCmd := ""
	if !uninstall {
		var err error
		hookCmd, err = FormatHookCommand(hookBin, dataRoot)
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
	} else {
		if err := json.Unmarshal(existing, &root); err != nil || root == nil {
			return nil, adapter.ErrInstallInvalidType
		}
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

	var tmpl templateHooksDoc
	if err := json.Unmarshal(hooksV1TemplateJSON, &tmpl); err != nil {
		return nil, adapter.ErrInstallInvalidType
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
		_, err := ParseHookCommand(cmdStr, dataRoot)
		return err == nil
	}

	if hooksMap != nil {
		for _, ev := range managedHookEvents {
			var kept []any
			if rawEv, ok := hooksMap[ev]; ok {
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
				entry := tmpl.Hooks[ev][0]
				entryObj := map[string]any{
					"hooks": []any{
						map[string]any{
							"type":    entry.Hooks[0].Type,
							"command": hookCmd,
							"timeout": entry.Hooks[0].Timeout,
						},
					},
				}
				if entry.Matcher != "" {
					entryObj["matcher"] = entry.Matcher
				}
				kept = append(kept, entryObj)
			}
			if len(kept) == 0 {
				delete(hooksMap, ev)
			} else {
				hooksMap[ev] = kept
			}
		}
		if len(hooksMap) == 0 {
			delete(root, "hooks")
		}
	}

	if uninstall && len(root) == 0 {
		return nil, nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(root); err != nil {
		return nil, adapter.ErrInstallIO
	}
	if int64(buf.Len()) > adapter.MaxInstallFileBytes {
		return nil, adapter.ErrInstallResourceExhausted
	}
	return buf.Bytes(), nil
}

// ---- Verification, Planning, and Transactional Execution ----

func validateExecAncestors(path string) (uint32, unix.Stat_t, error) {
	parts, err := security.ValidateLexicalAbsolutePath(path)
	if err != nil || len(parts) == 0 {
		return 0, unix.Stat_t{}, adapter.ErrInstallInvalidType
	}
	uid := uint32(os.Geteuid())
	cur := "/"
	for _, comp := range parts[:len(parts)-1] {
		cur = filepath.Join(cur, comp)
		var st unix.Stat_t
		if err := unix.Fstatat(unix.AT_FDCWD, cur, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return 0, unix.Stat_t{}, adapter.ErrInstallIO
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return 0, unix.Stat_t{}, adapter.ErrInstallInvalidType
		}
	}
	var parentSt unix.Stat_t
	if err := unix.Fstatat(unix.AT_FDCWD, filepath.Dir(path), &parentSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return 0, unix.Stat_t{}, adapter.ErrInstallIO
	}
	if (parentSt.Uid != 0 && parentSt.Uid != uid) || parentSt.Mode&0o022 != 0 {
		return 0, unix.Stat_t{}, adapter.ErrInstallInvalidPermissions
	}
	var st unix.Stat_t
	if err := unix.Fstatat(unix.AT_FDCWD, path, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return 0, unix.Stat_t{}, adapter.ErrInstallIO
	}
	return uid, st, nil
}

// PackageMetadata verifies that path is a non-symlink regular executable file
// owned by root or the current user, non-group/world-writable, with safe
// non-symlink ancestor directories.
func PackageMetadata(path string) (unix.Stat_t, error) {
	uid, st, err := validateExecAncestors(path)
	if err != nil {
		return unix.Stat_t{}, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG ||
		(st.Uid != 0 && st.Uid != uid) ||
		st.Mode&0o022 != 0 ||
		st.Mode&0o111 == 0 {
		return unix.Stat_t{}, adapter.ErrInstallInvalidType
	}
	return st, nil
}

// ValidateHostExecutable validates a host CLI binary (permitting a root/user-owned
// symlink whose canonical target satisfies PackageMetadata).
func ValidateHostExecutable(path string) (string, error) {
	uid, st, err := validateExecAncestors(path)
	if err != nil {
		return "", err
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		if st.Uid != 0 && st.Uid != uid {
			return "", adapter.ErrInstallInvalidPermissions
		}
		canonical, err := filepath.EvalSymlinks(path)
		if err != nil {
			return "", adapter.ErrInstallIO
		}
		if _, err := PackageMetadata(canonical); err != nil {
			return "", err
		}
		return canonical, nil
	}
	if _, err := PackageMetadata(path); err != nil {
		return "", err
	}
	return path, nil
}

// InstalledWiringTargets validates Codex's config.toml managed wiring, checks
// referenced executables, round-trip verifies the owned block, and computes the
// deterministic canonical wiring SHA-256 hash (ignoring comments and host state).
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
	decls, err := parseWiringDeclarations(raw)
	if err != nil {
		return InstalledWiringInfo{}, err
	}
	cli, ok1 := decls.values["mcp.command"].value.(string)
	args, ok2 := decls.values["mcp.args"].value.([]string)
	hookCmd, ok3 := decls.values["PreToolUse.command"].value.(string)
	if !ok1 || !ok2 || !ok3 {
		return InstalledWiringInfo{}, adapter.ErrInstallInvalidType
	}
	hookPath, err := ParseHookCommand(hookCmd, dataRoot)
	if err != nil {
		return InstalledWiringInfo{}, err
	}
	if _, err := PackageMetadata(cli); err != nil {
		return InstalledWiringInfo{}, err
	}
	if _, err := PackageMetadata(hookPath); err != nil {
		return InstalledWiringInfo{}, err
	}
	_, hostExe, locHostCfg, err := ParseMCPLocatorArgs(args, configPath, hostConfig)
	if err != nil {
		return InstalledWiringInfo{}, err
	}
	expected, err := RenderManagedWiring(dataRoot, hookPath, cli, configPath, hostExe, locHostCfg)
	if err != nil {
		return InstalledWiringInfo{}, err
	}
	roundTripped, err := ReplaceWiring(raw, expected, expected)
	if err != nil || !bytes.Equal(roundTripped, raw) {
		return InstalledWiringInfo{}, adapter.ErrInstallInvalidType
	}
	origID, _ := f.OriginalIdentity()
	if err := f.Revalidate(&origID); err != nil {
		return InstalledWiringInfo{}, err
	}
	sum := sha256.Sum256(decls.canonical)
	return InstalledWiringInfo{
		CLI:            cli,
		Hook:           hookPath,
		HostExecutable: hostExe,
		WiringHash:     hex.EncodeToString(sum[:]),
		FileID:         origID,
	}, nil
}

// VerifyWiring implements adapter.InstallAdapter.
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

// HasRemovableManagedWiring implements adapter.InstallAdapter.
// Does NOT require installed binaries to still exist on disk so stale wiring
// can always be uninstalled cleanly.
func (*Adapter) HasRemovableManagedWiring(_, _, hostConfig string) bool {
	f, err := adapter.OpenInstallFile(hostConfig)
	if err != nil {
		return false
	}
	defer f.Close()
	raw, exists := f.Original()
	return exists && strings.Contains(string(raw), OwnedWiringBegin)
}

// PlanInstall implements adapter.InstallAdapter, computing the lossless
// config.toml (and optional existing hooks.json) file mutations without
// modifying disk.
func (*Adapter) PlanInstall(paths adapter.ManagedInstallPaths, uninstall bool) (*adapter.InstallPlan, error) {
	if !hwcodex.ValidLexicalAbsolutePath(paths.HostConfigDir) ||
		!hwcodex.ValidLexicalAbsolutePath(paths.DataRoot) ||
		!hwcodex.ValidLexicalAbsolutePath(paths.ConfigPath) ||
		!hwcodex.ValidLexicalAbsolutePath(paths.HookBinary) ||
		!hwcodex.ValidLexicalAbsolutePath(paths.McpBinary) {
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
	expectedMCP := paths.McpBinary
	if strings.Contains(string(originalBytes), OwnedWiringBegin) {
		decls, err := parseWiringDeclarations(originalBytes)
		if err != nil {
			return nil, err
		}
		if cmd, ok := decls.values["mcp.command"].value.(string); ok {
			if cmd == paths.McpBinary {
				expectedMCP = paths.McpBinary
			} else {
				return nil, adapter.ErrInstallInvalidType
			}
		} else {
			return nil, adapter.ErrInstallInvalidType
		}
		if args, ok := decls.values["mcp.args"].value.([]string); ok {
			_, prevHostExe, prevHostCfg, err = ParseMCPLocatorArgs(args, "", "")
			if err != nil {
				return nil, err
			}
		} else {
			return nil, adapter.ErrInstallInvalidType
		}
	}

	expected, err := RenderManagedWiring(
		paths.DataRoot,
		paths.HookBinary,
		expectedMCP,
		paths.ConfigPath,
		prevHostExe,
		prevHostCfg,
	)
	if err != nil {
		return nil, err
	}

	var replacement []byte
	if !uninstall {
		if paths.HostExecutable != "" && !hwcodex.ValidLexicalAbsolutePath(paths.HostExecutable) {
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

	// If Codex hooks.json already exists in HostConfigDir, include managed merge/removal.
	hooksJSONPath := filepath.Join(paths.HostConfigDir, "hooks.json")
	if dirExists {
		hf, err := adapter.OpenInstallFile(hooksJSONPath)
		if err == nil {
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
		} else if !errors.Is(err, io.EOF) {
			return nil, err
		}
	}

	return plan, nil
}

// ApplyInstallPlan executes a planned Codex installation or uninstallation
// transactionally via adapter.Tx and adapter.InstallFile with automatic
// reverse-order rollback on any publication or postPublish failure.
func ApplyInstallPlan(plan *adapter.InstallPlan, postPublish func() error) (*adapter.TxResult, error) {
	if plan == nil {
		return nil, adapter.ErrInstallInvalidType
	}
	tx := adapter.NewTx()
	defer tx.Close()

	for _, pf := range plan.Files {
		if !pf.Delete {
			if err := adapter.EnsureInstallParent(filepath.Dir(pf.Path)); err != nil {
				return nil, err
			}
			f, err := tx.Stage(pf.Path, pf.Content)
			if err != nil {
				return nil, err
			}
			if pf.Mode != 0 {
				f.SetMode(pf.Mode)
			}
		} else {
			if _, err := tx.StageDelete(pf.Path); err != nil {
				return nil, err
			}
		}
	}
	return tx.Commit(postPublish)
}
