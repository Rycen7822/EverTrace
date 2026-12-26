//go:build linux

package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"time"
	"unicode/utf8"

	"evertrace/core/buildinfo"
	"evertrace/edge/ipc"
	"evertrace/edge/jsonscan"
	"evertrace/core/model"
	"evertrace/edge/shelllex"
	"evertrace/edge/wire"
	"evertrace/edge/wire/agy"
	"evertrace/edge/wire/pi"
)

type captureHookLifecycle struct {
	HostLaneKey string `json:"host_lane_key"`
}

type captureHookInput struct {
	InputVersion       uint16                `json:"input_version"`
	SourceKind         string                `json:"source_kind"`
	AdapterManifestRef string                `json:"adapter_manifest_ref"`
	SessionID          string                `json:"session_id"`
	EventKind          string                `json:"event_kind"`
	Lifecycle          *captureHookLifecycle `json:"lifecycle"`
	Payload            string                `json:"payload"`
}

func parseCaptureHookInput(data []byte) (*captureHookInput, bool) {
	if !utf8.Valid(data) {
		return nil, false
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, false
	}
	if _, ok := raw["input_version"]; !ok {
		return nil, false
	}
	if _, hasNative := raw["hook_event_name"]; hasNative {
		return nil, false
	}
	var v captureHookInput
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	if v.InputVersion != wire.CaptureHookInputVersion || v.SessionID == "" || v.EventKind == "" {
		return nil, false
	}
	return &v, true
}

func hostKindForSource(sourceKind string) wire.NativeHostKind {
	switch sourceKind {
	case "pi_hook", "pi_session_jsonl":
		return wire.HostPi
	case "agy_hook", "agy_session_jsonl":
		return wire.HostAgy
	default:
		return wire.HostCodex
	}
}

func dispatchCaptureInput(
	snap *wire.RuntimeSnapshot,
	input *captureHookInput,
	started time.Time,
	out flushWriter,
) error {
	hostKind := hostKindForSource(input.SourceKind)
	isPreTool := input.EventKind == "pre_tool_use"
	if (hostKind == wire.HostPi || hostKind == wire.HostAgy) && isPreTool && snap.RecoveryGate == wire.RecoveryGateActive {
		return dispatchCapturePretoolRecovery(hostKind, snap, input.Payload, started, out)
	}
	if hostKind == wire.HostCodex && isPreTool && input.Lifecycle != nil {
		if cue, ok := selectCodexRecallCue(
			snap,
			hostKind,
			input.SessionID,
			input.Lifecycle.HostLaneKey,
			input.AdapterManifestRef,
			true,
		); ok {
			modelCue, err := ipc.FromWireCue(cue)
			if err == nil {
				remaining := recallCueTimeout - time.Since(started)
				if remaining >= time.Millisecond {
					cueBytes, err := wire.RenderRecallCueContext()
					if err == nil {
						ctx, cancel := context.WithTimeout(context.Background(), remaining)
						defer cancel()
						if client, err := ipc.Connect(ctx, snap.RecoverySocketPath, buildinfo.Version, ipc.ClientHook, remaining); err == nil {
							defer client.Close()
							_, _ = client.RecallCueSession(ctx, modelCue, func(model.RecallCueSnapshot) ipc.PresentationAttemptState {
								return emitRecallBytes(out, cueBytes)
							})
						}
					}
				}
			}
		}
	}
	return nil
}

func dispatchCapturePretoolRecovery(
	hostKind wire.NativeHostKind,
	snap *wire.RuntimeSnapshot,
	payload string,
	started time.Time,
	out flushWriter,
) error {
	obj, objErr := jsonscan.DecodeExactJSONObject([]byte(payload))
	if objErr != nil {
		return emitRecoveryBlock(hostKind, out, denyReasonInvalidTool)
	}

	var (
		readOnly, isCmd, hasCwd bool
		command, parsedCwd      string
		truncReason             = denyReasonInvalidTool
		cmdTruncReason          = denyReasonAgyCmdTrunc
		cmdBudgetReason         = denyReasonAgyCmdBudget
	)
	if hostKind == wire.HostPi {
		truncReason = denyReasonPiToolTrunc
		cmdTruncReason = denyReasonPiBashTrunc
		cmdBudgetReason = denyReasonPiBashBudget
		parsed, ok := pi.ParsePretoolPayload(payload)
		if !ok {
			if extractPayloadToolName(obj, false) == "bash" {
				return emitRecoveryBlock(hostKind, out, denyReasonPiBashTrunc)
			}
			return emitRecoveryBlock(hostKind, out, denyReasonInvalidTool)
		}
		readOnly = parsed.Kind == pi.PretoolReadOnly
		isCmd = parsed.Kind == pi.PretoolBash
		command, parsedCwd, hasCwd = parsed.Command, parsed.Cwd, parsed.HasCwd
	} else {
		parsed, ok := agy.ParsePretoolPayload(payload)
		if !ok {
			switch extractPayloadToolName(obj, true) {
			case "run_command":
				return emitRecoveryBlock(hostKind, out, denyReasonAgyCmdTrunc)
			case "edit_file", "write_file":
				return emitRecoveryBlock(hostKind, out, denyReasonAgyFileBad)
			default:
				return emitRecoveryBlock(hostKind, out, denyReasonInvalidTool)
			}
		}
		readOnly = parsed.Kind == agy.PretoolReadOnly
		isCmd = parsed.Kind == agy.PretoolRunCommand
		command, parsedCwd, hasCwd = parsed.Command, parsed.Cwd, parsed.HasCwd
	}

	if hasInvalidPayloadCwd(obj) {
		return emitRecoveryBlock(hostKind, out, denyReasonInvalidTool)
	}
	if readOnly {
		return emitRecoveryAllow(hostKind, out)
	}
	if payloadHasTruncatedToolInput(obj) {
		if isCmd {
			return emitRecoveryBlock(hostKind, out, cmdTruncReason)
		}
		return emitRecoveryBlock(hostKind, out, truncReason)
	}
	if isCmd && len(command) > shelllex.MaxCommandBytes {
		return emitRecoveryBlock(hostKind, out, cmdBudgetReason)
	}
	cwd, ok := resolveCapturePayloadCwd(obj, parsedCwd, hasCwd)
	if !ok {
		return emitRecoveryBlock(hostKind, out, denyReasonInvalidTool)
	}
	if !recoveryCandidateMatches(hostKind, snap, payload, cwd) {
		return emitRecoveryAllow(hostKind, out)
	}
	target, ok := extractRecoveryTargetHint(hostKind, payload, cwd)
	if !ok {
		return emitRecoveryBlock(hostKind, out, denyReasonInvalidTool)
	}
	return executeRecoveryBarrier(hostKind, snap, target, started, out)
}

func extractPayloadToolName(obj map[string]json.RawMessage, checkToolCall bool) string {
	if checkToolCall {
		if rawTC, exists := obj["toolCall"]; exists {
			if tcObj, err := jsonscan.DecodeExactJSONObject(rawTC); err == nil {
				if rawName, ok := tcObj["name"]; ok {
					if name, ok := jsonscan.DecodeJSONStringExact(rawName); ok {
						return name
					}
				}
			}
		}
	}
	if rawName, exists := obj["tool_name"]; exists {
		if name, ok := jsonscan.DecodeJSONStringExact(rawName); ok {
			return name
		}
	}
	return ""
}

func hasInvalidPayloadCwd(obj map[string]json.RawMessage) bool {
	rawCwd, exists := obj["cwd"]
	if !exists {
		return false
	}
	cwd, ok := jsonscan.DecodeJSONStringExact(rawCwd)
	return !ok || !wire.ValidLexicalAbsolutePath(cwd)
}

func resolveCapturePayloadCwd(obj map[string]json.RawMessage, parsedCwd string, hasParsedCwd bool) (string, bool) {
	if hasInvalidPayloadCwd(obj) {
		return "", false
	}
	if hasParsedCwd {
		return parsedCwd, true
	}
	cwd, err := os.Getwd()
	if err != nil || !wire.ValidLexicalAbsolutePath(cwd) {
		return "", false
	}
	return cwd, true
}

func payloadHasTruncatedToolInput(obj map[string]json.RawMessage) bool {
	if rawInput, exists := obj["tool_input"]; exists && pi.IsTruncatedToolInput(rawInput) {
		return true
	}
	if rawTC, exists := obj["toolCall"]; exists {
		if tcObj, err := jsonscan.DecodeExactJSONObject(rawTC); err == nil {
			if rawArgs, exists := tcObj["args"]; exists && pi.IsTruncatedToolInput(rawArgs) {
				return true
			}
		}
	}
	return false
}
