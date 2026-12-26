package agy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"evertrace/internal/hostwire"
	"evertrace/internal/hostwire/jsonscan"
	"evertrace/internal/hostwire/pi"
	"evertrace/internal/hostwire/shelllex"
)

// ReadOnlyTools lists the conservative allowlist of strictly read-only AGY
// built-in tools (excluding run_command, edit_file, write_file, manage_task, etc.).
var ReadOnlyTools = []string{
	"read_file",
	"search_web",
	"update_focus",
	"update_steps",
	"read_board",
	"ask_question",
	"list_resources",
	"read_resource",
	"list_plugin_accounts",
}

// IsReadOnlyTool reports whether toolName/toolArgs is strictly read-only or
// targets EverTrace MCP.
func IsReadOnlyTool(toolName string, toolArgs json.RawMessage) bool {
	for _, t := range ReadOnlyTools {
		if t == toolName {
			return true
		}
	}
	return IsEvertraceMCPToolCall(toolName, toolArgs)
}

// PretoolPayloadKind identifies the classified AGY PreToolUse payload form.
type PretoolPayloadKind uint8

const (
	PretoolRunCommand PretoolPayloadKind = iota + 1
	PretoolMutationTool
	PretoolReadOnly
)

// PretoolPayload holds fields extracted from an AGY PreToolUse payload in one JSON pass.
type PretoolPayload struct {
	Kind       PretoolPayloadKind
	Command    string
	Cwd        string
	HasCwd     bool
	CommandCwd string // normalized absolute Cwd override from run_command args.Cwd, if any
	ToolName   string
	TargetPath string // normalized absolute Path for edit_file / write_file, if any
}

// ParsePretoolPayload parses an AGY camelCase PreToolUse envelope (`toolCall`),
// a snake_case NativeToolUse envelope (`tool_name`/`tool_input`), or a raw
// `{"CommandLine": "..."}` object in a single JSON pass.
func ParsePretoolPayload(payload string) (PretoolPayload, bool) {
	obj, err := jsonscan.DecodeExactJSONObject([]byte(payload))
	if err != nil {
		return PretoolPayload{}, false
	}
	var (
		cwd    string
		hasCwd bool
	)
	if rawCwd, exists := obj["cwd"]; exists {
		if s, ok := jsonscan.DecodeJSONStringExact(rawCwd); ok {
			cwd = s
			hasCwd = true
		}
	}

	if rawToolCall, exists := obj["toolCall"]; exists {
		tcObj, err := jsonscan.DecodeExactJSONObject(rawToolCall)
		if err != nil {
			return PretoolPayload{}, false
		}
		rawName, exists := tcObj["name"]
		if !exists {
			return PretoolPayload{}, false
		}
		name, ok := jsonscan.DecodeJSONStringExact(rawName)
		if !ok {
			return PretoolPayload{}, false
		}
		return classifyParsedTool(name, tcObj["args"], cwd, hasCwd)
	}

	if rawName, exists := obj["tool_name"]; exists {
		name, ok := jsonscan.DecodeJSONStringExact(rawName)
		if !ok {
			return PretoolPayload{}, false
		}
		return classifyParsedTool(name, obj["tool_input"], cwd, hasCwd)
	}

	rawCmd, exists := obj["CommandLine"]
	if !exists {
		return PretoolPayload{}, false
	}
	cmd, ok := jsonscan.DecodeJSONStringExact(rawCmd)
	if !ok {
		return PretoolPayload{}, false
	}
	cmdCwd, ok := parseOptionalCommandCwd(obj)
	if !ok {
		return PretoolPayload{}, false
	}
	return PretoolPayload{
		Kind:       PretoolRunCommand,
		Command:    cmd,
		Cwd:        cwd,
		HasCwd:     hasCwd,
		CommandCwd: cmdCwd,
	}, true
}

func classifyParsedTool(toolName string, toolArgs json.RawMessage, cwd string, hasCwd bool) (PretoolPayload, bool) {
	if toolName == "" {
		return PretoolPayload{}, false
	}
	if IsReadOnlyTool(toolName, toolArgs) {
		return PretoolPayload{Kind: PretoolReadOnly}, true
	}
	if toolName == "run_command" {
		argsObj, err := jsonscan.DecodeExactJSONObject(toolArgs)
		if err != nil {
			return PretoolPayload{}, false
		}
		rawCmd, exists := argsObj["CommandLine"]
		if !exists {
			return PretoolPayload{}, false
		}
		cmd, ok := jsonscan.DecodeJSONStringExact(rawCmd)
		if !ok {
			return PretoolPayload{}, false
		}
		cmdCwd, ok := parseOptionalCommandCwd(argsObj)
		if !ok {
			return PretoolPayload{}, false
		}
		return PretoolPayload{
			Kind:       PretoolRunCommand,
			Command:    cmd,
			Cwd:        cwd,
			HasCwd:     hasCwd,
			CommandCwd: cmdCwd,
		}, true
	}
	var targetPath string
	if isFileTargetMutationTool(toolName) {
		argsObj, err := jsonscan.DecodeExactJSONObject(toolArgs)
		if err != nil {
			return PretoolPayload{}, false
		}
		rawPath, exists := argsObj["Path"]
		if !exists {
			return PretoolPayload{}, false
		}
		p, ok := jsonscan.DecodeJSONStringExact(rawPath)
		if !ok {
			return PretoolPayload{}, false
		}
		norm, ok := hostwire.NormalizeLexicalAbsolute(p)
		if !ok {
			return PretoolPayload{}, false
		}
		targetPath = norm
	}
	return PretoolPayload{
		Kind:       PretoolMutationTool,
		ToolName:   toolName,
		Cwd:        cwd,
		HasCwd:     hasCwd,
		TargetPath: targetPath,
	}, true
}

func parseOptionalCommandCwd(obj map[string]json.RawMessage) (string, bool) {
	raw, exists := obj["Cwd"]
	if !exists {
		return "", true
	}
	opt, ok := jsonscan.DecodeJSONOptStringExact(raw)
	if !ok {
		return "", false
	}
	if opt == nil || *opt == "" {
		return "", true
	}
	norm, ok := hostwire.NormalizeLexicalAbsolute(*opt)
	if !ok {
		return "", false
	}
	return norm, true
}

func isFileTargetMutationTool(toolName string) bool {
	return toolName == "edit_file" || toolName == "write_file"
}

// ClassifyMutationTool authoritatively classifies non-read-only AGY mutation
// tools (`write_file`, `edit_file`, etc.). When targetPath is non-empty,
// worktreeRoot must cover targetPath rather than merely cwd.
func ClassifyMutationTool(toolName, cwd, targetPath, worktreeRoot string) hostwire.DestructiveClassification {
	fp := agyToolFingerprint(toolName, cwd, targetPath)
	if toolName == "" || toolName == "run_command" || IsReadOnlyTool(toolName, nil) {
		return hostwire.UnsupportedClassification(fp, "read_only_tool")
	}
	effectiveTarget := cwd
	if targetPath != "" {
		effectiveTarget = targetPath
	}
	normCwd, okCwd := hostwire.NormalizeLexicalAbsolute(cwd)
	normTarget, okTarget := hostwire.NormalizeLexicalAbsolute(effectiveTarget)
	normWT, okWT := hostwire.NormalizeLexicalAbsolute(worktreeRoot)
	if !okCwd || !okTarget || !okWT || !hostwire.PathHasPrefix(normTarget, normWT) {
		_ = normCwd
		return hostwire.UnknownClassification(fp, "ambiguous_worktree")
	}
	var targetPaths []string
	if targetPath != "" {
		targetPaths = []string{targetPath}
	}
	return hostwire.DestructiveClassification{
		DetectionStatus:       hostwire.DetectionMatched,
		DestructiveClass:      hostwire.ClassUnclassifiedToolMutation,
		UntrackedCaptureScope: hostwire.ScopeStandard,
		TargetWorktree:        worktreeRoot,
		TargetPaths:           targetPaths,
		CommandFingerprint:    fp,
		ReasonCode:            "unclassified_tool_mutation",
	}
}

// ClassifyPretoolCandidate performs hook-side pre-screening for AGY PreToolUse.
func ClassifyPretoolCandidate(payload, observedCwd string) hostwire.DestructiveClassification {
	fp := agyPayloadFingerprint(payload)
	parsed, ok := ParsePretoolPayload(payload)
	if !ok {
		return hostwire.UnknownClassification(fp, "untyped_or_complex_host_payload")
	}
	if parsed.Kind == PretoolReadOnly {
		return hostwire.UnsupportedClassification(fp, "read_only_tool")
	}
	if parsed.HasCwd && parsed.Cwd != observedCwd {
		return hostwire.UnknownClassification(fp, "host_cwd_mismatch")
	}
	switch parsed.Kind {
	case PretoolRunCommand:
		effectiveCwd := observedCwd
		if parsed.CommandCwd != "" {
			effectiveCwd = parsed.CommandCwd
		}
		return shelllex.ClassifyBashPretoolCommand(fp, parsed.Command, "", false, effectiveCwd)
	case PretoolMutationTool:
		normCwd, ok := hostwire.NormalizeLexicalAbsolute(observedCwd)
		if !ok {
			return hostwire.UnknownClassification(fp, "ambiguous_worktree")
		}
		return ClassifyMutationTool(parsed.ToolName, normCwd, parsed.TargetPath, "/")
	default:
		return hostwire.UnknownClassification(fp, "untyped_or_complex_host_payload")
	}
}

// CheckRunCommandBudget validates that an AGY `run_command` payload carries a
// `CommandLine` string within the 64 KiB classifier cap.
func CheckRunCommandBudget(payload string) pi.BashInputCheck {
	parsed, ok := ParsePretoolPayload(payload)
	if !ok || parsed.Kind != PretoolRunCommand {
		return pi.BashInputMissingOrTruncated
	}
	return shelllex.CheckCommandBudget(parsed.Command)
}

// ResolveFileTargetWorktree resolves Probe vs NotAdmitted vs Matched for AGY
// `edit_file` / `write_file` targets against activeWorktreeRoots, matching
// evertrace-engine/src/recovery/barrier.rs:212-239.
func ResolveFileTargetWorktree(fileTarget, observedCwd string, activeWorktreeRoots []string) shelllex.WorktreeDecision {
	normTarget, ok := hostwire.NormalizeLexicalAbsolute(fileTarget)
	if !ok {
		return shelllex.WorktreeDecision{Outcome: shelllex.OutcomeProbe}
	}
	if wt, ok := shelllex.ResolveActiveWorktreeForPath(normTarget, activeWorktreeRoots); ok {
		return shelllex.WorktreeDecision{
			Outcome:        shelllex.OutcomeMatched,
			WorktreeRoot:   wt,
			MatchedTargets: true,
		}
	}
	_, cwdTracked := shelllex.ResolveActiveWorktreeForPath(observedCwd, activeWorktreeRoots)
	normCwd, okCwd := hostwire.NormalizeLexicalAbsolute(observedCwd)
	if cwdTracked || !okCwd || !hostwire.PathHasPrefix(normTarget, normCwd) {
		return shelllex.WorktreeDecision{Outcome: shelllex.OutcomeProbe}
	}
	return shelllex.WorktreeDecision{Outcome: shelllex.OutcomeNotAdmitted}
}

// AllowAbsentTargets reports whether the AGY mutation tool may legitimately
// create a brand-new file (`write_file`) that does not exist before execution.
func AllowAbsentTargets(toolName string) bool {
	return toolName == "write_file"
}

func agyToolFingerprint(toolName, cwd, targetPath string) string {
	h := sha256.New()
	h.Write([]byte("agy-tool-v1\x00"))
	h.Write([]byte(toolName))
	h.Write([]byte{0})
	h.Write([]byte(cwd))
	if targetPath != "" {
		h.Write([]byte{0})
		h.Write([]byte(targetPath))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func agyPayloadFingerprint(payload string) string {
	h := sha256.New()
	h.Write([]byte("agy-payload-v1\x00"))
	h.Write([]byte(payload))
	return hex.EncodeToString(h.Sum(nil))
}
