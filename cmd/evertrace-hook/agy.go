//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"evertrace/internal/buildinfo"
	"evertrace/internal/codec"
	"evertrace/internal/hostwire"
	"evertrace/internal/hostwire/agy"
	"evertrace/internal/hostwire/codex"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
)

var (
	agyAllowOutput = []byte(`{"decision":"allow"}`)
	agyEmptyOutput = agy.RenderEmptyOutput()
	agyStopOutput  = agy.RenderStopOutput()
)

func notifyAgySessionSource(
	snap *hostwire.RuntimeSnapshot,
	started time.Time,
	common *agy.HookCommon,
	includeFreshCwd bool,
) {
	var transcriptPtr *string
	if canonical := common.CanonicalTranscriptPath(); canonical != "" {
		transcriptPtr = &canonical
	}
	var freshCwd *string
	if includeFreshCwd && common.Cwd != "" {
		c := common.Cwd
		freshCwd = &c
	}
	_ = notifySessionSource(
		snap,
		started,
		common.ConversationID,
		transcriptPtr,
		nil,
		freshCwd,
		common.HasParentSession(),
	)
}

func dispatchAgyFallback(
	snap *hostwire.RuntimeSnapshot,
	data []byte,
	oversized bool,
	out flushWriter,
) (error, bool) {
	rendered, ok := agy.RenderFallbackOutput(snap.RecoveryGate == hostwire.RecoveryGateActive, data, oversized)
	if !ok {
		return nil, false
	}
	return writeAndFlush(out, rendered), true
}

func dispatchAgy(
	snap *hostwire.RuntimeSnapshot,
	ev *agy.HookEvent,
	started time.Time,
	out flushWriter,
) error {
	switch ev.Kind {
	case agy.EventPreToolUse:
		if ev.ToolCall == nil {
			return writeAndFlush(out, agyAllowOutput)
		}
		evertraceCall, err := ev.ToolCall.ExtractEvertraceCall()
		if err != nil {
			return writeAndFlush(out, agyAllowOutput)
		}
		if evertraceCall != nil {
			return agyBindingRewrite(snap, &ev.Common, ev.ToolCall, ev.StepIdx, evertraceCall, started, out)
		}
		if snap.RecoveryGate != hostwire.RecoveryGateActive ||
			agy.IsReadOnlyTool(ev.ToolCall.Name, ev.ToolCall.Args) {
			return writeAndFlush(out, agyAllowOutput)
		}
		return agyRecoveryPretool(snap, ev, started, out)

	case agy.EventSessionStart:
		notifyAgySessionSource(snap, started, &ev.Common, true)
		return writeAndFlush(out, agyEmptyOutput)

	case agy.EventPreInvocation:
		if ev.InvocationNum == 0 {
			stdoutWritten := false
			if snap.RecallCueGate == hostwire.RecallCueGateActive && len(snap.RecallCues) > 0 {
				cues := selectAgyRecallCues(snap, ev.Common.ConversationID)
				if len(cues) > 0 {
					if cueBytes, err := agy.RenderPreInvocationOutput(codex.RecallCueMessage); err == nil {
						for _, cue := range cues {
							remaining := recallCueTimeout - time.Since(started)
							if remaining < time.Millisecond {
								break
							}
							modelCue, err := ipc.FromHostwireCue(cue)
							if err != nil {
								continue
							}
							emitAttempted := false
							ctx, cancel := context.WithTimeout(context.Background(), remaining)
							client, err := ipc.Connect(ctx, snap.RecoverySocketPath, buildinfo.Version, ipc.ClientHook, remaining)
							if err == nil {
								_, _ = client.RecallCueSession(ctx, modelCue, func(model.RecallCueSnapshot) ipc.PresentationAttemptState {
									emitAttempted = true
									state := emitRecallBytes(out, cueBytes)
									if state != ipc.PresentationFailedPreEmit {
										stdoutWritten = true
									}
									return state
								})
								_ = client.Close()
							}
							cancel()
							if emitAttempted {
								break
							}
						}
					}
				}
			}
			notifyAgySessionSource(snap, started, &ev.Common, true)
			if stdoutWritten {
				return nil
			}
		}
		return writeAndFlush(out, agyEmptyOutput)

	case agy.EventPostToolUse:
		if ev.ToolCall != nil && !agy.IsReadOnlyTool(ev.ToolCall.Name, ev.ToolCall.Args) {
			notifyAgySessionSource(snap, started, &ev.Common, false)
		}
		return writeAndFlush(out, agyEmptyOutput)

	case agy.EventPostInvocation:
		return writeAndFlush(out, agyEmptyOutput)

	case agy.EventStop:
		notifyAgySessionSource(snap, started, &ev.Common, false)
		return writeAndFlush(out, agyStopOutput)

	default:
		return errors.New("unsupported agy event")
	}
}

func agyBindingRewrite(
	snap *hostwire.RuntimeSnapshot,
	common *agy.HookCommon,
	toolCall *agy.ToolCall,
	stepIdx uint64,
	evertraceCall *agy.EvertraceCall,
	started time.Time,
	out flushWriter,
) error {
	origInput, ok := mcpToolInputFromCanonical(evertraceCall.Call)
	if !ok {
		return writeAndFlush(out, agyAllowOutput)
	}
	parsedWS, err := codex.ParsePublicWorkspace(origInput.Workspace)
	if err != nil {
		return writeAndFlush(out, agyAllowOutput)
	}
	fallback := func() []byte {
		if parsedWS.Kind == codex.WorkspaceActive {
			if b, err := agy.DenyOutput(
				"Blocked by EverTrace: unable to bind @active workspace to current session cwd.",
			).ToJSON(); err == nil {
				return b
			}
			return []byte(`{"decision":"deny"}`)
		}
		return agyAllowOutput
	}

	remaining := childTimeout - time.Since(started)
	if remaining < time.Millisecond {
		return writeAndFlush(out, fallback())
	}

	var transcriptPtr *string
	if canonical := common.CanonicalTranscriptPath(); canonical != "" {
		transcriptPtr = &canonical
	}
	boundCwd := common.Cwd

	ctx, cancel := context.WithTimeout(context.Background(), remaining)
	defer cancel()
	client, err := ipc.Connect(ctx, snap.RecoverySocketPath, buildinfo.Version, ipc.ClientHook, remaining)
	if err != nil {
		return writeAndFlush(out, fallback())
	}
	defer client.Close()

	grant, err := client.RequestMcpBinding(ctx, ipc.McpBindingIssueCommand{
		SessionID:                common.ConversationID,
		TurnID:                   fmt.Sprintf("step-%d", stepIdx),
		ToolUseID:                toolCall.ID,
		AgentID:                  nil,
		TranscriptPath:           transcriptPtr,
		BoundCwd:                 &boundCwd,
		OriginalInput:            origInput,
		LauncherProtocolRevision: codex.BindingProtocolRevision,
	})
	if err != nil {
		return writeAndFlush(out, fallback())
	}
	rewritten, err := agy.AllowWithBoundWorkspace(evertraceCall, grant.BoundWorkspace)
	if err != nil {
		return writeAndFlush(out, fallback())
	}
	rendered, err := rewritten.ToJSON()
	if err != nil {
		return writeAndFlush(out, fallback())
	}
	return writeAndFlush(out, rendered)
}

func mcpToolInputFromCanonical(call codex.CanonicalBindingCall) (model.McpToolInput, bool) {
	action := model.McpAction(call.Action)
	if !action.Valid() {
		return model.McpToolInput{}, false
	}
	refs := codec.NonNilSlice[string](call.Refs)
	if refs == nil {
		refs = make(codec.NonNilSlice[string], 0)
	}
	input := model.McpToolInput{
		Action:    action,
		Workspace: call.Workspace,
		Input:     call.Input,
		Refs:      refs,
	}
	if input.Validate() != nil {
		return model.McpToolInput{}, false
	}
	return input, true
}

func agyRecoveryPretool(
	snap *hostwire.RuntimeSnapshot,
	ev *agy.HookEvent,
	started time.Time,
	out flushWriter,
) error {
	native, ok := ev.ToNativeToolUse()
	if !ok || native.ValidateHostFields() != nil {
		return emitRecoveryBlock(codex.HostAgy, out, denyReasonInvalidTool)
	}
	payloadBytes, err := json.Marshal(native)
	if err != nil {
		return emitRecoveryBlock(codex.HostAgy, out, denyReasonInvalidTool)
	}
	return blockingRecoveryPretool(
		codex.HostAgy,
		snap,
		string(payloadBytes),
		ev.Common.Cwd,
		ev.ToolCall != nil && ev.ToolCall.Name == "run_command",
		started,
		out,
	)
}

func selectAgyRecallCues(snap *hostwire.RuntimeSnapshot, conversationID string) []hostwire.RecallCueSnapshot {
	cues := eligibleRecallCues(snap, conversationID, "")
	sort.Slice(cues, func(i, j int) bool {
		a, b := cues[i], cues[j]
		if a.ExpiresAtUs != b.ExpiresAtUs {
			return a.ExpiresAtUs < b.ExpiresAtUs
		}
		if c := strings.Compare(a.ExecutionLaneID, b.ExecutionLaneID); c != 0 {
			return c < 0
		}
		if c := strings.Compare(a.PresentationAttemptID, b.PresentationAttemptID); c != 0 {
			return c < 0
		}
		return bytes.Compare(a.RecallNeedHash[:], b.RecallNeedHash[:]) < 0
	})
	return cues
}
