package pi

import (
	"bytes"
	"encoding/json"

	"evertrace/internal/hostwire/codex"
	"evertrace/internal/hostwire/jsonscan"
	"evertrace/internal/hostwire/shelllex"
)

const (
	// MaxCommandBytes is the 64 KiB classifier cap on decoded bash command text.
	// Commands > 64 KiB MUST return deny (`command_too_large`) when recovery is Active.
	MaxCommandBytes = shelllex.MaxCommandBytes

	// MaxActiveBashBytes is the 256 KiB active-recovery JSON transport limit
	// matching MAX_ACTIVE_BASH_BYTES in evertrace_pi_extension.ts:10.
	// Allows e.g. 40 KiB of backslashes (~80 KiB JSON) to reach the 64 KiB classifier intact.
	MaxActiveBashBytes = 256 * 1024

	// MaxToolInputBytes is the 16 KiB non-bash bounded tool input limit
	// matching MAX_TOOL_INPUT_BYTES in evertrace_pi_extension.ts:11.
	MaxToolInputBytes = 16 * 1024

	// DenyReasonCommandTooLarge is the explicit fail-closed reason emitted when
	// a Pi bash command exceeds the 64 KiB classifier budget under active recovery.
	DenyReasonCommandTooLarge = "Blocked by EverTrace recovery barrier: command_too_large (exceeds 64 KiB classifier limit)"

	// DenyReasonTransportTooLarge is emitted when raw active bash hook payload exceeds 256 KiB.
	DenyReasonTransportTooLarge = "Blocked by EverTrace recovery barrier: bash input exceeds preflight size limit"

	// DenyReasonTruncatedOrMissing is emitted when bash input is missing or `_truncated: true`.
	DenyReasonTruncatedOrMissing = "Blocked by EverTrace recovery barrier: missing or truncated tool input"
)

// ReadOnlyTools lists the closed Pi read-only tool allowlist (matching PI_READ_ONLY_TOOLS).
var ReadOnlyTools = []string{
	"read",
	"grep",
	"find",
	"ls",
	codex.EvertraceToolName,
}

// IsReadOnlyTool reports whether toolName is in the Pi read-only allowlist.
func IsReadOnlyTool(toolName string) bool {
	for _, t := range ReadOnlyTools {
		if t == toolName {
			return true
		}
	}
	return false
}

// BashInputCheck aliases shelllex.BashInputCheck for ergonomic Pi callers.
type BashInputCheck = shelllex.BashInputCheck

const (
	BashInputClassifiable            = shelllex.BashInputClassifiable
	BashInputMissingOrTruncated      = shelllex.BashInputMissingOrTruncated
	BashInputExceedsClassifierBudget = shelllex.BashInputExceedsClassifierBudget
)

// PretoolPayloadKind identifies a single-pass parsed Pi PreToolUse payload.
type PretoolPayloadKind uint8

const (
	PretoolBash PretoolPayloadKind = iota + 1
	PretoolCustomTool
	PretoolReadOnly
)

// PretoolPayload holds parsed Pi PreToolUse fields from one JSON parse.
type PretoolPayload struct {
	Kind     PretoolPayloadKind
	Command  string
	ToolName string
	Cwd      string
	HasCwd   bool
}

// ParsePretoolPayload parses either a full Pi NativeToolUse JSON envelope or a
// raw `{"command":"..."}` object in a single JSON pass.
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

// ParseBashPayload extracts (command, cwd, hasCwd) from either a Pi NativeToolUse
// envelope (`tool_name == "bash"`) or a raw `{"command":"..."}` payload.
func ParseBashPayload(payload string) (string, string, bool, bool) {
	parsed, ok := ParsePretoolPayload(payload)
	if !ok || parsed.Kind != PretoolBash {
		return "", "", false, false
	}
	return parsed.Command, parsed.Cwd, parsed.HasCwd, true
}

// CheckBashCommandBudget validates that a Pi `bash` PreToolUse payload carries
// a decoded string `command` within MaxCommandBytes (64 KiB) so active recovery
// never silently degrades `command_too_large` to allow.
func CheckBashCommandBudget(payload string) BashInputCheck {
	cmd, _, _, ok := ParseBashPayload(payload)
	if !ok {
		return BashInputMissingOrTruncated
	}
	return shelllex.CheckCommandBudget(cmd)
}

// CheckActiveBashPayload enforces BOTH the 256 KiB active transport budget and
// the 64 KiB classifier command budget. Returns (denyReason, true) whenever
// active recovery MUST fail closed with a deny response (never allow!).
func CheckActiveBashPayload(rawPayload []byte) (string, bool) {
	if len(rawPayload) > MaxActiveBashBytes {
		return DenyReasonTransportTooLarge, true
	}
	switch CheckBashCommandBudget(string(rawPayload)) {
	case BashInputExceedsClassifierBudget:
		return DenyReasonCommandTooLarge, true
	case BashInputMissingOrTruncated:
		return DenyReasonTruncatedOrMissing, true
	default:
		return "", false
	}
}

// IsTruncatedToolInput reports whether toolInput is a JSON object carrying
// `"_truncated": true` (emitted by evertrace_pi_extension.ts when a non-bash
// tool input exceeds 16 KiB).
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

// ClassifyBashCommand delegates authoritative bash chain classification to shelllex.
func ClassifyBashCommand(input shelllex.BashCommandInput) codex.DestructiveClassification {
	return shelllex.ClassifyBashCommand(input)
}

// ClassifyBashPretoolCandidate produces a hook-side lexical candidate for Pi `bash`.
func ClassifyBashPretoolCandidate(payload, observedCwd string) codex.DestructiveClassification {
	fp := shelllex.PayloadFingerprint(payload)
	cmd, envCwd, hasEnvCwd, ok := ParseBashPayload(payload)
	if !ok {
		return codex.UnknownClassification(fp, "untyped_or_complex_host_payload")
	}
	return shelllex.ClassifyBashPretoolCommand(fp, cmd, envCwd, hasEnvCwd, observedCwd)
}

// ClassifyCustomTool authoritatively classifies a non-read-only Pi custom/mutation tool.
func ClassifyCustomTool(toolName, cwd, worktreeRoot string) codex.DestructiveClassification {
	fp := shelllex.ChainFingerprint("pi_tool:"+toolName, cwd)
	if toolName == "" || toolName == "bash" || IsReadOnlyTool(toolName) {
		return codex.UnsupportedClassification(fp, "read_only_tool")
	}
	normCwd, okCwd := codex.NormalizeAbsolutePath(cwd)
	normWT, okWT := codex.NormalizeAbsolutePath(worktreeRoot)
	if !okCwd || normCwd != cwd || !okWT || normWT != worktreeRoot || !codex.PathHasPrefix(cwd, worktreeRoot) {
		return codex.UnknownClassification(fp, "ambiguous_worktree")
	}
	return codex.DestructiveClassification{
		DetectionStatus:       codex.DetectionMatched,
		DestructiveClass:      codex.ClassUnclassifiedToolMutation,
		UntrackedCaptureScope: codex.ScopeStandard,
		TargetWorktree:        worktreeRoot,
		CommandFingerprint:    fp,
		ReasonCode:            "unclassified_tool_mutation",
	}
}

// ClassifyPretoolCandidate is the hook-side candidate classifier for any Pi PreToolUse.
func ClassifyPretoolCandidate(payload, observedCwd string) codex.DestructiveClassification {
	fp := shelllex.PayloadFingerprint(payload)
	parsed, ok := ParsePretoolPayload(payload)
	if !ok {
		return codex.UnknownClassification(fp, "untyped_or_complex_host_payload")
	}
	switch parsed.Kind {
	case PretoolBash:
		return shelllex.ClassifyBashPretoolCommand(fp, parsed.Command, parsed.Cwd, parsed.HasCwd, observedCwd)
	case PretoolCustomTool:
		if parsed.HasCwd && parsed.Cwd != observedCwd {
			return codex.UnknownClassification(fp, "host_cwd_mismatch")
		}
		normCwd, ok := codex.NormalizeAbsolutePath(observedCwd)
		if !ok {
			return codex.UnknownClassification(fp, "ambiguous_worktree")
		}
		return ClassifyCustomTool(parsed.ToolName, normCwd, "/")
	case PretoolReadOnly:
		return codex.UnsupportedClassification(fp, "read_only_tool")
	default:
		return codex.UnknownClassification(fp, "untyped_or_complex_host_payload")
	}
}

// ShellChainTargets aliases shelllex.ShellChainTargets for Pi and hook callers.
type ShellChainTargets = shelllex.ShellChainTargets

// ExtractShellChainTargets delegates shell chain target and unknown-CWD extraction to shelllex.
func ExtractShellChainTargets(command, startCwd string, knownWorktreeRoots []string) ShellChainTargets {
	return shelllex.ExtractShellChainTargets(command, startCwd, knownWorktreeRoots)
}

// ExtractMatchedSegmentTargets delegates matched shell target extraction to shelllex.
func ExtractMatchedSegmentTargets(command, startCwd string, knownWorktreeRoots []string) []string {
	return shelllex.ExtractMatchedSegmentTargets(command, startCwd, knownWorktreeRoots)
}

// RenderPreToolUseAllow returns the exact Pi PreToolUse allow JSON required by
// evertrace_pi_extension.ts:recoveryDecision.
func RenderPreToolUseAllow() []byte {
	return []byte(`{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}`)
}

// RenderPreToolUseDeny returns the exact Pi PreToolUse deny JSON required by
// evertrace_pi_extension.ts:recoveryDecision.
func RenderPreToolUseDeny(reason string) ([]byte, error) {
	if reason == "" {
		reason = "Blocked by EverTrace recovery barrier"
	}
	return codex.NativePreToolUseOutput{
		HookSpecificOutput: codex.NativeHookSpecificOutput{
			HookEventName:            codex.EventPreToolUse,
			PermissionDecision:       codex.DecisionDeny,
			PermissionDecisionReason: reason,
		},
	}.ToJSON()
}

// RenderPreToolUseUpdatedInput renders a Pi PreToolUse EverTrace MCP rewrite response.
func RenderPreToolUseUpdatedInput(updated any) ([]byte, error) {
	return codex.RenderPreToolUseUpdatedInput(updated)
}
