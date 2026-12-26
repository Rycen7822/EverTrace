package pi

import (
	"bytes"
	"encoding/json"

	"evertrace/edge/jsonscan"
	"evertrace/edge/shelllex"
	"evertrace/edge/wire"
)

const (
	MaxCommandBytes = shelllex.MaxCommandBytes

	MaxActiveBashBytes = 256 * 1024

	MaxToolInputBytes = 16 * 1024

	DenyReasonCommandTooLarge = "Blocked by EverTrace recovery barrier: command_too_large (exceeds 64 KiB classifier limit)"

	DenyReasonTransportTooLarge = "Blocked by EverTrace recovery barrier: bash input exceeds preflight size limit"

	DenyReasonTruncatedOrMissing = "Blocked by EverTrace recovery barrier: missing or truncated tool input"
)

var ReadOnlyTools = []string{
	"read",
	"grep",
	"find",
	"ls",
	wire.EvertraceToolName,
}

func IsReadOnlyTool(toolName string) bool {
	for _, t := range ReadOnlyTools {
		if t == toolName {
			return true
		}
	}
	return false
}

type BashInputCheck = shelllex.BashInputCheck

const (
	BashInputClassifiable            = shelllex.BashInputClassifiable
	BashInputMissingOrTruncated      = shelllex.BashInputMissingOrTruncated
	BashInputExceedsClassifierBudget = shelllex.BashInputExceedsClassifierBudget
)

type PretoolPayloadKind uint8

const (
	PretoolBash PretoolPayloadKind = iota + 1
	PretoolCustomTool
	PretoolReadOnly
)

type PretoolPayload struct {
	Kind     PretoolPayloadKind
	Command  string
	ToolName string
	Cwd      string
	HasCwd   bool
}

func ParsePretoolPayload(payload string) (PretoolPayload, bool) {
	obj, err := jsonscan.DecodeExactJSONObject([]byte(payload))
	if err != nil {
		return PretoolPayload{}, false
	}
	if rawToolName, hasToolName := obj["tool_name"]; hasToolName {
		toolName, ok := jsonscan.DecodeJSONStringExact(rawToolName)
		if !ok || toolName == "" {
			return PretoolPayload{}, false
		}
		if IsReadOnlyTool(toolName) {
			return PretoolPayload{Kind: PretoolReadOnly}, true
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
		if toolName == "bash" {
			rawInput, exists := obj["tool_input"]
			if !exists {
				return PretoolPayload{}, false
			}
			inputObj, err := jsonscan.DecodeExactJSONObject(rawInput)
			if err != nil {
				return PretoolPayload{}, false
			}
			rawCmd, exists := inputObj["command"]
			if !exists {
				return PretoolPayload{}, false
			}
			cmd, ok := jsonscan.DecodeJSONStringExact(rawCmd)
			if !ok {
				return PretoolPayload{}, false
			}
			return PretoolPayload{
				Kind:    PretoolBash,
				Command: cmd,
				Cwd:     cwd,
				HasCwd:  hasCwd,
			}, true
		}
		return PretoolPayload{
			Kind:     PretoolCustomTool,
			ToolName: toolName,
			Cwd:      cwd,
			HasCwd:   hasCwd,
		}, true
	}

	rawCmd, exists := obj["command"]
	if !exists {
		return PretoolPayload{}, false
	}
	cmd, ok := jsonscan.DecodeJSONStringExact(rawCmd)
	if !ok {
		return PretoolPayload{}, false
	}
	return PretoolPayload{
		Kind:    PretoolBash,
		Command: cmd,
	}, true
}

func ParseBashPayload(payload string) (string, string, bool, bool) {
	parsed, ok := ParsePretoolPayload(payload)
	if !ok || parsed.Kind != PretoolBash {
		return "", "", false, false
	}
	return parsed.Command, parsed.Cwd, parsed.HasCwd, true
}

func CheckBashCommandBudget(payload string) BashInputCheck {
	cmd, _, _, ok := ParseBashPayload(payload)
	if !ok {
		return BashInputMissingOrTruncated
	}
	return shelllex.CheckCommandBudget(cmd)
}

func IsTruncatedToolInput(toolInput json.RawMessage) bool {
	obj, err := jsonscan.DecodeExactJSONObject(toolInput)
	if err != nil {
		return false
	}
	raw, exists := obj["_truncated"]
	if !exists {
		return false
	}
	return bytes.Equal(bytes.TrimSpace(raw), []byte("true"))
}

func ClassifyBashCommand(input shelllex.BashCommandInput) wire.DestructiveClassification {
	return shelllex.ClassifyBashCommand(input)
}

func ClassifyCustomTool(toolName, cwd, worktreeRoot string) wire.DestructiveClassification {
	fp := shelllex.ChainFingerprint("pi_tool:"+toolName, cwd)
	if toolName == "" || toolName == "bash" || IsReadOnlyTool(toolName) {
		return wire.UnsupportedClassification(fp, "read_only_tool")
	}
	normCwd, okCwd := wire.NormalizeAbsolutePath(cwd)
	normWT, okWT := wire.NormalizeAbsolutePath(worktreeRoot)
	if !okCwd || normCwd != cwd || !okWT || normWT != worktreeRoot || !wire.PathHasPrefix(cwd, worktreeRoot) {
		return wire.UnknownClassification(fp, "ambiguous_worktree")
	}
	return wire.DestructiveClassification{
		DetectionStatus:       wire.DetectionMatched,
		DestructiveClass:      wire.ClassUnclassifiedToolMutation,
		UntrackedCaptureScope: wire.ScopeStandard,
		TargetWorktree:        worktreeRoot,
		CommandFingerprint:    fp,
		ReasonCode:            "unclassified_tool_mutation",
	}
}

func ClassifyPretoolCandidate(payload, observedCwd string) wire.DestructiveClassification {
	fp := shelllex.PayloadFingerprint(payload)
	parsed, ok := ParsePretoolPayload(payload)
	if !ok {
		return wire.UnknownClassification(fp, "untyped_or_complex_host_payload")
	}
	switch parsed.Kind {
	case PretoolBash:
		return shelllex.ClassifyBashPretoolCommand(fp, parsed.Command, parsed.Cwd, parsed.HasCwd, observedCwd)
	case PretoolCustomTool:
		if parsed.HasCwd && parsed.Cwd != observedCwd {
			return wire.UnknownClassification(fp, "host_cwd_mismatch")
		}
		normCwd, ok := wire.NormalizeAbsolutePath(observedCwd)
		if !ok {
			return wire.UnknownClassification(fp, "ambiguous_worktree")
		}
		return ClassifyCustomTool(parsed.ToolName, normCwd, "/")
	case PretoolReadOnly:
		return wire.UnsupportedClassification(fp, "read_only_tool")
	default:
		return wire.UnknownClassification(fp, "untyped_or_complex_host_payload")
	}
}

type ShellChainTargets = shelllex.ShellChainTargets

func ExtractShellChainTargets(command, startCwd string, knownWorktreeRoots []string) ShellChainTargets {
	return shelllex.ExtractShellChainTargets(command, startCwd, knownWorktreeRoots)
}

func RenderPreToolUseAllow() []byte {
	return []byte(`{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}`)
}

func RenderPreToolUseDeny(reason string) ([]byte, error) {
	if reason == "" {
		reason = "Blocked by EverTrace recovery barrier"
	}
	return wire.NativePreToolUseOutput{
		HookSpecificOutput: wire.NativeHookSpecificOutput{
			HookEventName:            wire.EventPreToolUse,
			PermissionDecision:       wire.DecisionDeny,
			PermissionDecisionReason: reason,
		},
	}.ToJSON()
}
