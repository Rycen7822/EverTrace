package agy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"evertrace/edge/jsonscan"
	"evertrace/edge/shelllex"
	"evertrace/edge/wire"
)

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

func IsReadOnlyTool(toolName string, toolArgs json.RawMessage) bool {
	for _, t := range ReadOnlyTools {
		if t == toolName {
			return true
		}
	}
	return IsEvertraceMCPToolCall(toolName, toolArgs)
}

type PretoolPayloadKind uint8

const (
	PretoolRunCommand PretoolPayloadKind = iota + 1
	PretoolMutationTool
	PretoolReadOnly
)

type PretoolPayload struct {
	Kind       PretoolPayloadKind
	Command    string
	Cwd        string
	HasCwd     bool
	CommandCwd string
	ToolName   string
	TargetPath string
}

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
		norm, ok := wire.NormalizeLexicalAbsolute(p)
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
	norm, ok := wire.NormalizeLexicalAbsolute(*opt)
	if !ok {
		return "", false
	}
	return norm, true
}

func isFileTargetMutationTool(toolName string) bool {
	return toolName == "edit_file" || toolName == "write_file"
}

func ClassifyMutationTool(toolName, cwd, targetPath, worktreeRoot string) wire.DestructiveClassification {
	fp := agyToolFingerprint(toolName, cwd, targetPath)
	if toolName == "" || toolName == "run_command" || IsReadOnlyTool(toolName, nil) {
		return wire.UnsupportedClassification(fp, "read_only_tool")
	}
	effectiveTarget := cwd
	if targetPath != "" {
		effectiveTarget = targetPath
	}
	normCwd, okCwd := wire.NormalizeLexicalAbsolute(cwd)
	normTarget, okTarget := wire.NormalizeLexicalAbsolute(effectiveTarget)
	normWT, okWT := wire.NormalizeLexicalAbsolute(worktreeRoot)
	if !okCwd || !okTarget || !okWT || !wire.PathHasPrefix(normTarget, normWT) {
		_ = normCwd
		return wire.UnknownClassification(fp, "ambiguous_worktree")
	}
	var targetPaths []string
	if targetPath != "" {
		targetPaths = []string{targetPath}
	}
	return wire.DestructiveClassification{
		DetectionStatus:       wire.DetectionMatched,
		DestructiveClass:      wire.ClassUnclassifiedToolMutation,
		UntrackedCaptureScope: wire.ScopeStandard,
		TargetWorktree:        worktreeRoot,
		TargetPaths:           targetPaths,
		CommandFingerprint:    fp,
		ReasonCode:            "unclassified_tool_mutation",
	}
}

func ClassifyPretoolCandidate(payload, observedCwd string) wire.DestructiveClassification {
	fp := agyPayloadFingerprint(payload)
	parsed, ok := ParsePretoolPayload(payload)
	if !ok {
		return wire.UnknownClassification(fp, "untyped_or_complex_host_payload")
	}
	if parsed.Kind == PretoolReadOnly {
		return wire.UnsupportedClassification(fp, "read_only_tool")
	}
	if parsed.HasCwd && parsed.Cwd != observedCwd {
		return wire.UnknownClassification(fp, "host_cwd_mismatch")
	}
	switch parsed.Kind {
	case PretoolRunCommand:
		effectiveCwd := observedCwd
		if parsed.CommandCwd != "" {
			effectiveCwd = parsed.CommandCwd
		}
		return shelllex.ClassifyBashPretoolCommand(fp, parsed.Command, "", false, effectiveCwd)
	case PretoolMutationTool:
		normCwd, ok := wire.NormalizeLexicalAbsolute(observedCwd)
		if !ok {
			return wire.UnknownClassification(fp, "ambiguous_worktree")
		}
		return ClassifyMutationTool(parsed.ToolName, normCwd, parsed.TargetPath, "/")
	default:
		return wire.UnknownClassification(fp, "untyped_or_complex_host_payload")
	}
}

func CheckRunCommandBudget(payload string) shelllex.BashInputCheck {
	parsed, ok := ParsePretoolPayload(payload)
	if !ok || parsed.Kind != PretoolRunCommand {
		return shelllex.BashInputMissingOrTruncated
	}
	return shelllex.CheckCommandBudget(parsed.Command)
}

func ResolveFileTargetWorktree(fileTarget, observedCwd string, activeWorktreeRoots []string) shelllex.WorktreeDecision {
	normTarget, ok := wire.NormalizeLexicalAbsolute(fileTarget)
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
	normCwd, okCwd := wire.NormalizeLexicalAbsolute(observedCwd)
	if cwdTracked || !okCwd || !wire.PathHasPrefix(normTarget, normCwd) {
		return shelllex.WorktreeDecision{Outcome: shelllex.OutcomeProbe}
	}
	return shelllex.WorktreeDecision{Outcome: shelllex.OutcomeNotAdmitted}
}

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
