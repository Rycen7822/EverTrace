//go:build linux

package hook

import (
	"context"
	"errors"
	"time"
	"unicode/utf8"

	"evertrace/core/buildinfo"
	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/edge/wire"
	"evertrace/edge/wire/pi"
)

func handleNativeToolUse(
	snap *wire.RuntimeSnapshot,
	native *wire.NativeToolUse,
	rawBytes []byte,
	started time.Time,
	out flushWriter,
) error {
	if native.TargetsEvertrace() {
		return bindingRewrite(snap, rawBytes, started, out)
	}
	if err := native.ValidateHostFields(); err != nil {
		return err
	}
	switch native.HookEventName {
	case wire.EventPreToolUse:
		if native.HostKind == wire.HostPi && snap.RecoveryGate == wire.RecoveryGateActive {
			if pi.IsReadOnlyTool(native.ToolName) {
				return emitRecoveryAllow(wire.HostPi, out)
			}
			if pi.IsTruncatedToolInput(native.ToolInput) {
				reason := denyReasonPiToolTrunc
				if native.ToolName == "bash" {
					reason = denyReasonPiBashTrunc
				}
				return emitRecoveryBlock(wire.HostPi, out, reason)
			}
			if !utf8.Valid(rawBytes) {
				return emitRecoveryBlock(wire.HostPi, out, denyReasonInvalidTool)
			}
			return blockingRecoveryPretool(
				wire.HostPi,
				snap,
				string(rawBytes),
				native.Cwd,
				native.ToolName == "bash",
				started,
				out,
			)
		}

		return nil

	case wire.EventPostToolUse:
		var freshCwd *string
		if native.HostKind == wire.HostPi {
			c := native.Cwd
			freshCwd = &c
		}
		return notifySessionSource(snap, started, native.SessionID, native.TranscriptPath, native.AgentID, freshCwd, nil)

	default:
		return errors.New("unsupported native tool event")
	}
}

func dispatchNativeSubmission(snap *wire.RuntimeSnapshot, started time.Time, sub *wire.NativeInputSubmission) error {
	var freshCwd *string
	if sub.HostKind == wire.HostPi {
		c := sub.Cwd
		freshCwd = &c
	}
	return notifySessionSource(snap, started, sub.SessionID, sub.TranscriptPath, sub.AgentID, freshCwd, nil)
}

func isPiFreshSessionSource(source string) bool {
	return source == "startup" || source == "new" || source == "fork"
}

func dispatchNativeSessionStart(snap *wire.RuntimeSnapshot, started time.Time, ss *wire.NativeSessionStart) error {
	var freshCwd *string
	if ss.HostKind == wire.HostPi && isPiFreshSessionSource(ss.Source) {
		c := ss.Cwd
		freshCwd = &c
	}
	return notifySessionSource(snap, started, ss.SessionID, ss.TranscriptPath, nil, freshCwd, nil)
}

func dispatchNativeStop(snap *wire.RuntimeSnapshot, started time.Time, st *wire.NativeStop) error {
	return notifySessionSource(snap, started, st.SessionID, st.TranscriptPath, nil, nil, nil)
}

func notifySessionSource(
	snap *wire.RuntimeSnapshot,
	started time.Time,
	sessionID string,
	transcriptPath *string,
	agentID *string,
	freshSessionCwd *string,
	hasParentSession *bool,
) error {
	if transcriptPath == nil || *transcriptPath == "" {
		return nil
	}
	req := ipc.ObserveSessionSourceCommand{
		SessionID:        sessionID,
		TranscriptPath:   *transcriptPath,
		AgentID:          agentID,
		FreshSessionCwd:  freshSessionCwd,
		HasParentSession: hasParentSession,
	}
	if !req.Validate() {
		return nil
	}
	sendSessionSourceObservation(snap, started, req)
	return nil
}

func sendSessionSourceObservation(
	snap *wire.RuntimeSnapshot,
	started time.Time,
	req ipc.ObserveSessionSourceCommand,
) {
	remaining := childTimeout - time.Since(started)
	if remaining < time.Millisecond {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), remaining)
	defer cancel()
	client, err := ipc.Connect(ctx, snap.RecoverySocketPath, buildinfo.Version, ipc.ClientHook, remaining)
	if err != nil {
		return
	}
	defer client.Close()
	_, _ = client.ObserveSessionSource(ctx, req)
}

func bindingRewrite(
	snap *wire.RuntimeSnapshot,
	rawBytes []byte,
	started time.Time,
	out flushWriter,
) error {
	native, err := wire.ParseNativeToolUse(rawBytes)
	if err != nil {
		return err
	}
	if err := native.ValidateHostFields(); err != nil {
		return err
	}
	if !native.TargetsEvertrace() {
		return nil
	}
	var toolInput model.McpToolInput
	if err := codec.UnmarshalStrict(native.ToolInput, &toolInput); err != nil || toolInput.Validate() != nil {
		return nil
	}
	if _, err := wire.ParsePublicWorkspace(toolInput.Workspace); err != nil {
		return err
	}
	remaining := childTimeout - time.Since(started)
	if remaining < time.Millisecond {
		return errors.New("timeout")
	}
	origCall := wire.CanonicalBindingCall{
		Action:    string(toolInput.Action),
		Workspace: toolInput.Workspace,
		Input:     toolInput.Input,
		Refs:      []string(toolInput.Refs),
	}

	ctx, cancel := context.WithTimeout(context.Background(), remaining)
	defer cancel()
	client, err := ipc.Connect(ctx, snap.RecoverySocketPath, buildinfo.Version, ipc.ClientHook, remaining)
	if err != nil {
		return err
	}
	defer client.Close()

	issued, err := client.RequestMcpBinding(ctx, ipc.McpBindingIssueCommand{
		SessionID:                native.SessionID,
		TurnID:                   native.TurnID,
		ToolUseID:                native.ToolUseID,
		AgentID:                  native.AgentID,
		TranscriptPath:           native.TranscriptPath,
		BoundCwd:                 nil,
		OriginalInput:            toolInput,
		LauncherProtocolRevision: wire.BindingProtocolRevision,
	})
	if err != nil {
		return err
	}
	bound, err := wire.ValidatedBoundWorkspace(origCall, issued.BoundWorkspace)
	if err != nil {
		return err
	}
	toolInput.Workspace = bound
	rendered, err := wire.RenderPreToolUseUpdatedInput(toolInput)
	if err != nil {
		return err
	}
	return writeAndFlush(out, rendered)
}
