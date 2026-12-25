// Package pi implements the EverTrace host adapter for Pi: standard and flat
// JSONL session discovery, v1-v3 header parsing, bounded head+tail title
// scanning, cross-directory subagent vs same-directory /fork detection,
// zero-DOM record classification, non-destructive mcp.json + embedded
// extension installation, trust.json nearest-ancestor evaluation, trust-gated
// <cwd>/.pi/ inventory planning, and sibling JS runtime host probing.
package pi

import (
	"encoding/json"
	"errors"

	"evertrace/internal/adapter"
	"evertrace/internal/hostwire"
	hwcodex "evertrace/internal/hostwire/codex"
	hwpi "evertrace/internal/hostwire/pi"
	"evertrace/internal/hostwire/shelllex"
	"evertrace/internal/security"
)

const (
	LocalManifestID       = hwpi.LocalManifestID
	EligibleEventManifest = hwpi.EligibleEventManifest
	SessionLayoutRevision = hwpi.SessionLayoutRevision
	SourceFormat          = hwpi.SourceFormat
	IdentityDomain        = hwpi.IdentityDomain
	HookIdentityDomain    = hwpi.HookIdentityDomain
	DefaultMCPExposure    = hwpi.DefaultMCPExposure
	MCPServerDescription  = hwpi.MCPServerDescription
	SnapshotRelPath       = hostwire.SnapshotRelPath

	// OversizedRecordCapBytes is Pi's 16 MiB oversized single-line scan cap.
	OversizedRecordCapBytes int64 = 16 * 1024 * 1024
	// TailScanCapBytes is Pi's 16 MiB + 1 tail newline-probe cap.
	TailScanCapBytes int64 = 16*1024*1024 + 1
)

// Adapter implements adapter.HostAdapter, adapter.HookAdapter, and
// adapter.RecoveryAdapter for Pi with zero SQLite dependency.
type Adapter struct{}

// New returns a stateless Pi host adapter instance.
func New() *Adapter {
	return &Adapter{}
}

var (
	_ adapter.HostAdapter           = (*Adapter)(nil)
	_ adapter.SessionAdapter        = (*Adapter)(nil)
	_ adapter.InstallAdapter        = (*Adapter)(nil)
	_ adapter.TrustInventoryAdapter = (*Adapter)(nil)
	_ adapter.HookAdapter           = (*Adapter)(nil)
	_ adapter.RecoveryAdapter       = (*Adapter)(nil)
)

func (*Adapter) Kind() adapter.HostKind     { return adapter.HostPi }
func (*Adapter) SourceFormat() string       { return SourceFormat }
func (*Adapter) LayoutRevision() string     { return SessionLayoutRevision }
func (*Adapter) AllowCorruptLineGaps() bool { return true }
func (*Adapter) OversizedRecordCap() int64  { return OversizedRecordCapBytes }
func (*Adapter) TailScanCap() int64         { return TailScanCapBytes }

// SanitizeForSurface removes thinking blocks, signature fields, and image.data
// fields (regardless of key order) from a protected Pi record, returning
// (nil, changed) without compacting if the result exceeds maxBytes.
func (*Adapter) SanitizeForSurface(protected []byte, maxBytes int) ([]byte, bool) {
	return security.SanitizePiSurface(protected, maxBytes)
}

// IsReadOnlyTool reports whether toolName is in Pi's closed read-only allowlist.
func (*Adapter) IsReadOnlyTool(toolName string) bool {
	return hwpi.IsReadOnlyTool(toolName)
}

// DefaultStopOutput returns nil for Pi (only AGY requires {"decision":""}).
func (*Adapter) DefaultStopOutput() []byte {
	return nil
}

// ParseHookPayload recognizes and validates Pi native hook envelopes
// (PreToolUse, PostToolUse, SessionStart, UserPromptSubmit, Stop).
func (*Adapter) ParseHookPayload(raw []byte, oversized bool) (adapter.HookEnvelope, bool, error) {
	if oversized {
		if parsed, ok := hwpi.ParsePretoolPayload(string(raw)); ok {
			env := adapter.HookEnvelope{
				HostKind:       adapter.HostPi,
				EventKind:      adapter.HookEventPreToolUse,
				Cwd:            parsed.Cwd,
				ToolName:       parsed.ToolName,
				IsReadOnlyTool: parsed.Kind == hwpi.PretoolReadOnly,
				IsEvertraceMCP: parsed.ToolName == hwcodex.EvertraceToolName,
				Oversized:      true,
				RawPayload:     append([]byte(nil), raw...),
			}
			if parsed.Kind == hwpi.PretoolBash {
				env.ToolName = "bash"
			}
			return env, true, nil
		}
		return adapter.HookEnvelope{
			HostKind:   adapter.HostPi,
			Oversized:  true,
			RawPayload: append([]byte(nil), raw...),
		}, false, nil
	}

	if tu, err := hwcodex.ParseNativeToolUse(raw); err == nil {
		if tu.HostKind != hwcodex.HostPi {
			return adapter.HookEnvelope{}, false, nil
		}
		if err := tu.ValidateHostFields(); err != nil {
			return adapter.HookEnvelope{}, true, err
		}
		evKind := adapter.HookEventPreToolUse
		if tu.HookEventName == hwcodex.EventPostToolUse {
			evKind = adapter.HookEventPostToolUse
		}
		var transcript, agentID string
		if tu.TranscriptPath != nil {
			transcript = *tu.TranscriptPath
		}
		if tu.AgentID != nil {
			agentID = *tu.AgentID
		}
		return adapter.HookEnvelope{
			HostKind:       adapter.HostPi,
			EventKind:      evKind,
			SessionID:      tu.SessionID,
			TurnID:         tu.TurnID,
			ToolUseID:      tu.ToolUseID,
			ToolName:       tu.ToolName,
			AgentID:        agentID,
			Cwd:            tu.Cwd,
			TranscriptPath: transcript,
			IsReadOnlyTool: hwpi.IsReadOnlyTool(tu.ToolName),
			IsEvertraceMCP: tu.TargetsEvertrace(),
			RawPayload:     append([]byte(nil), raw...),
		}, true, nil
	}

	if ss, err := hwcodex.ParseNativeSessionStart(raw); err == nil {
		if ss.HostKind != hwcodex.HostPi {
			return adapter.HookEnvelope{}, false, nil
		}
		var transcript string
		if ss.TranscriptPath != nil {
			transcript = *ss.TranscriptPath
		}
		return adapter.HookEnvelope{
			HostKind:       adapter.HostPi,
			EventKind:      adapter.HookEventSessionStart,
			SessionID:      ss.SessionID,
			Cwd:            ss.Cwd,
			TranscriptPath: transcript,
			RawPayload:     append([]byte(nil), raw...),
		}, true, nil
	}

	if sub, err := hwcodex.ParseNativeInputSubmission(raw); err == nil {
		if sub.HostKind != hwcodex.HostPi {
			return adapter.HookEnvelope{}, false, nil
		}
		var transcript, agentID string
		if sub.TranscriptPath != nil {
			transcript = *sub.TranscriptPath
		}
		if sub.AgentID != nil {
			agentID = *sub.AgentID
		}
		return adapter.HookEnvelope{
			HostKind:       adapter.HostPi,
			EventKind:      adapter.HookEventInputSubmit,
			SessionID:      sub.SessionID,
			TurnID:         sub.TurnID,
			AgentID:        agentID,
			Cwd:            sub.Cwd,
			TranscriptPath: transcript,
			RawPayload:     append([]byte(nil), raw...),
		}, true, nil
	}

	if st, err := hwcodex.ParseNativeStop(raw); err == nil {
		if st.HostKind != hwcodex.HostPi {
			return adapter.HookEnvelope{}, false, nil
		}
		var transcript, turnID string
		if st.TranscriptPath != nil {
			transcript = *st.TranscriptPath
		}
		if st.TurnID != nil {
			turnID = *st.TurnID
		}
		return adapter.HookEnvelope{
			HostKind:       adapter.HostPi,
			EventKind:      adapter.HookEventStop,
			SessionID:      st.SessionID,
			TurnID:         turnID,
			Cwd:            st.Cwd,
			TranscriptPath: transcript,
			RawPayload:     append([]byte(nil), raw...),
		}, true, nil
	}

	return adapter.HookEnvelope{}, false, nil
}

// ClassifyToolMutation classifies a Pi tool invocation for the recovery barrier
// using hostwire/pi and hostwire/shelllex.
func (*Adapter) ClassifyToolMutation(
	toolName string,
	toolInput []byte,
	cwd string,
	worktreeRoot string,
	knownWorktrees []string,
	protectedPaths []string,
) (adapter.RecoveryAssessment, error) {
	if toolName == "" {
		return adapter.RecoveryAssessment{
			DetectionStatus: "unknown",
			ReasonCode:      "missing_tool_name",
			FailClosed:      true,
		}, errors.New("pi: missing tool name")
	}
	if hwpi.IsReadOnlyTool(toolName) {
		return adapter.RecoveryAssessment{
			DetectionStatus: "unsupported",
			ReasonCode:      "read_only_tool",
			FailClosed:      false,
		}, nil
	}
	if hwpi.IsTruncatedToolInput(json.RawMessage(toolInput)) {
		return adapter.RecoveryAssessment{
			DetectionStatus: "unknown",
			ReasonCode:      "truncated_tool_input",
			FailClosed:      true,
		}, nil
	}

	var cls hwcodex.DestructiveClassification
	if toolName == "bash" {
		if len(toolInput) > hwpi.MaxActiveBashBytes {
			return adapter.RecoveryAssessment{
				DetectionStatus: "unknown",
				ReasonCode:      "transport_too_large",
				FailClosed:      true,
			}, nil
		}
		cmd, _, _, ok := hwpi.ParseBashPayload(string(toolInput))
		if !ok {
			return adapter.RecoveryAssessment{
				DetectionStatus: "unknown",
				ReasonCode:      "missing_or_invalid_command",
				FailClosed:      true,
			}, nil
		}
		if shelllex.CheckCommandBudget(cmd) == shelllex.BashInputExceedsClassifierBudget {
			return adapter.RecoveryAssessment{
				DetectionStatus: "unknown",
				ReasonCode:      "command_too_large",
				FailClosed:      true,
			}, nil
		}
		protected := make([]hwcodex.ProtectedPath, len(protectedPaths))
		for i, p := range protectedPaths {
			protected[i] = hwcodex.ProtectedPath{
				Path: p,
				Kind: hwcodex.ProtectedTracked,
			}
		}
		cls = hwpi.ClassifyBashCommand(shelllex.BashCommandInput{
			Command:            cmd,
			Cwd:                cwd,
			WorktreeRoot:       worktreeRoot,
			KnownWorktreeRoots: knownWorktrees,
			ProtectedPaths:     protected,
		})
	} else {
		cls = hwpi.ClassifyCustomTool(toolName, cwd, worktreeRoot)
	}

	return adapter.RecoveryAssessment{
		DetectionStatus:       string(cls.DetectionStatus),
		DestructiveClass:      string(cls.DestructiveClass),
		UntrackedCaptureScope: string(cls.UntrackedCaptureScope),
		TargetWorktree:        cls.TargetWorktree,
		TargetPaths:           append([]string(nil), cls.TargetPaths...),
		CommandFingerprint:    cls.CommandFingerprint,
		ReasonCode:            cls.ReasonCode,
		FailClosed:            cls.DetectionStatus == hwcodex.DetectionUnknown,
	}, nil
}
