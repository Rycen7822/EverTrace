//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"
	"unicode/utf8"

	"evertrace/internal/buildinfo"
	"evertrace/internal/codec"
	"evertrace/internal/hostwire"
	"evertrace/internal/hostwire/agy"
	"evertrace/internal/hostwire/jsonscan"
	"evertrace/internal/hostwire/pi"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
)

const (
	childTimeout           = 2 * time.Second
	recoveryCleanupReserve = 25 * time.Millisecond
	recallCueTimeout       = 250 * time.Millisecond

	denyReasonOversizedMCP = "Blocked by EverTrace: hook input exceeded size limit."
	denyReasonOversizedPi  = "Blocked by EverTrace recovery barrier: hook input exceeded size limit."
	denyReasonPiBashTrunc  = "Blocked by EverTrace recovery barrier: bash command missing or truncated"
	denyReasonPiBashBudget = "Blocked by EverTrace recovery barrier: bash command exceeds classifier budget (command_too_large)"
	denyReasonPiToolTrunc  = "Blocked by EverTrace recovery barrier: missing or truncated tool input"
	denyReasonAgyCmdTrunc  = "Blocked by EverTrace recovery barrier: run_command command missing or truncated"
	denyReasonAgyCmdBudget = "Blocked by EverTrace recovery barrier: run_command command exceeds classifier budget (command_too_large)"
	denyReasonAgyFileBad   = "Blocked by EverTrace recovery barrier: invalid or untargeted file mutation payload"
	denyReasonNotComplete  = "Blocked by EverTrace recovery barrier: recovery snapshot did not complete"
	denyReasonUnavailable  = "Blocked by EverTrace recovery barrier: recovery snapshot unavailable"
	denyReasonInvalidTool  = "Blocked by EverTrace recovery barrier: invalid tool payload"
)

type pretoolBudgetMode uint8

const (
	budgetKnownShell pretoolBudgetMode = iota
	budgetKnownNonShell
)

type flushWriter interface {
	io.Writer
	Flush() error
}

type passthroughWriter struct {
	io.Writer
}

func (passthroughWriter) Flush() error { return nil }

func main() {
	log.SetOutput(io.Discard)
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	signal.Ignore(syscall.SIGPIPE)

	args := os.Args[1:]
	if len(args) == 1 && args[0] == "--version" {
		_, _ = fmt.Fprintf(os.Stdout, "evertrace-hook %s\n", buildinfo.Version)
		return
	}

	_ = runHook(args, os.Stdin, passthroughWriter{os.Stdout})
}

func runHook(args []string, stdin io.Reader, out flushWriter) error {
	started := time.Now()
	if len(args) != 2 || args[0] != "--runtime-snapshot" || args[1] == "" {
		return errors.New("invalid arguments")
	}
	raw, oversized, err := readHookInput(stdin)
	if err != nil {
		return err
	}
	snap, err := hostwire.LoadRuntimeSnapshot(args[1])
	if err != nil {
		return err
	}
	var tail io.Reader
	if oversized {
		tail = stdin
	}
	return dispatchToWithTail(snap, raw, tail, oversized, started, out)
}

func readHookInput(r io.Reader) ([]byte, bool, error) {
	limit := int64(hostwire.MaxCaptureHookInput) + 1
	data, err := io.ReadAll(io.LimitReader(r, limit))
	if err != nil {
		return nil, false, err
	}
	oversized := len(data) > hostwire.MaxCaptureHookInput
	return data, oversized, nil
}

func dispatchTo(
	snap *hostwire.RuntimeSnapshot,
	data []byte,
	oversized bool,
	started time.Time,
	out flushWriter,
) error {
	return dispatchToWithTail(snap, data, nil, oversized, started, out)
}

func dispatchToWithTail(
	snap *hostwire.RuntimeSnapshot,
	data []byte,
	tail io.Reader,
	oversized bool,
	started time.Time,
	out flushWriter,
) error {
	if oversized {
		var stream io.Reader = bytes.NewReader(data)
		if tail != nil {
			stream = io.MultiReader(bytes.NewReader(data), tail)
		}
		return dispatchOversizedReader(snap, stream, started, out)
	}

	switch hostwire.ProbeHookPayloadRoute(data) {
	case hostwire.RouteCaptureInput:
		if input, ok := parseCaptureHookInput(data); ok {
			return dispatchCaptureInput(snap, input, started, out)
		}
	case hostwire.RouteNativeMCPPreToolUse:
		return bindingRewrite(snap, data, started, out)
	case hostwire.RouteNativeToolUse:
		if native, err := hostwire.ParseNativeToolUse(data); err == nil {
			return handleNativeToolUse(snap, native, data, started, out)
		}
	case hostwire.RouteNativeSubmission:
		if sub, err := hostwire.ParseNativeInputSubmission(data); err == nil {
			return dispatchNativeSubmission(snap, started, sub)
		}
	case hostwire.RouteNativeSessionStart:
		if ss, err := hostwire.ParseNativeSessionStart(data); err == nil {
			return dispatchNativeSessionStart(snap, started, ss)
		}
	case hostwire.RouteNativeStop:
		if st, err := hostwire.ParseNativeStop(data); err == nil {
			return dispatchNativeStop(snap, started, st)
		}
	case hostwire.RouteAgy, hostwire.RouteFallback:
		// Fall through to AGY parser and unambiguous fallback decoders.
	}

	agyEv, agyErr := agy.ParseHookInput(data)
	if agyErr == nil {
		return dispatchAgy(snap, agyEv, started, out)
	}
	if !errors.Is(agyErr, agy.ErrNotAgyEvent) {
		if err, handled := dispatchAgyFallback(snap, data, false, out); handled {
			return err
		}
		return agyErr
	}

	// Unambiguous single-type fallback (e.g., escaped JSON keys like \u0068ook_event_name).
	var (
		matches     int
		capInput    *captureHookInput
		nativeTool  *hostwire.NativeToolUse
		nativeSub   *hostwire.NativeInputSubmission
		nativeStart *hostwire.NativeSessionStart
		nativeStop  *hostwire.NativeStop
	)
	if v, ok := parseCaptureHookInput(data); ok {
		capInput = v
		matches++
	}
	if v, err := hostwire.ParseNativeToolUse(data); err == nil {
		nativeTool = v
		matches++
	}
	if v, err := hostwire.ParseNativeInputSubmission(data); err == nil {
		nativeSub = v
		matches++
	}
	if v, err := hostwire.ParseNativeSessionStart(data); err == nil {
		nativeStart = v
		matches++
	}
	if v, err := hostwire.ParseNativeStop(data); err == nil {
		nativeStop = v
		matches++
	}
	if matches != 1 {
		return errors.New("unrecognized hook payload")
	}
	switch {
	case capInput != nil:
		return dispatchCaptureInput(snap, capInput, started, out)
	case nativeTool != nil:
		return handleNativeToolUse(snap, nativeTool, data, started, out)
	case nativeSub != nil:
		return dispatchNativeSubmission(snap, started, nativeSub)
	case nativeStart != nil:
		return dispatchNativeSessionStart(snap, started, nativeStart)
	default:
		return dispatchNativeStop(snap, started, nativeStop)
	}
}

func dispatchOversizedReader(
	snap *hostwire.RuntimeSnapshot,
	r io.Reader,
	started time.Time,
	out flushWriter,
) error {
	agyProbe, fields, ok := probeOversizedPayloadReader(r, hostwire.MaxOversizedScanBytes)
	if rendered, handled := agyProbe.RenderFallbackOutput(
		snap.RecoveryGate == hostwire.RecoveryGateActive,
		true,
	); handled {
		return writeAndFlush(out, rendered)
	}
	if !ok || fields.HasInputVersion {
		return errors.New("invalid oversized native payload")
	}
	return dispatchOversizedNativeFields(snap, fields, started, out)
}

func probeOversizedPayloadReader(
	r io.Reader,
	maxBytes int64,
) (agy.TopLevelEventProbe, hostwire.OversizedNativeFields, bool) {
	var (
		agyProbe    agy.TopLevelEventProbe
		nativeProbe = hostwire.OversizedNativeProbe{ContinueOnInvalid: true}
	)
	outcome := jsonscan.ScanTopLevelObjectStream(
		r,
		maxBytes,
		func(key string, keyTooLong bool, stream *jsonscan.TopLevelStream) jsonscan.FieldStep {
			if keyTooLong {
				return stream.SkipFieldValue()
			}
			if step, consumed := agyProbe.ScanField(key, false, stream); consumed {
				return step
			}
			return nativeProbe.ScanField(key, false, stream)
		},
	)
	fields, ok := nativeProbe.Fields(outcome)
	return agyProbe, fields, ok
}

func dispatchOversizedNativeFields(
	snap *hostwire.RuntimeSnapshot,
	fields hostwire.OversizedNativeFields,
	started time.Time,
	out flushWriter,
) error {
	hostKind := hostwire.HostCodex
	if fields.HasHostKind {
		hostKind = fields.HostKind
	}
	sessionOK := hostwire.ValidBoundedText(fields.SessionID, 512)

	eventName := fields.HookEventName
	if fields.HookEventConflict {
		if fields.SawPreToolUse {
			eventName = "PreToolUse"
		} else {
			return errors.New("conflicting oversized hook_event_name")
		}
	}
	if eventName == "" && fields.HasToolInput && !fields.HasToolResponse && fields.Truncated {
		if hostKind == hostwire.HostPi && snap.RecoveryGate == hostwire.RecoveryGateActive {
			return emitRecoveryBlock(hostwire.HostPi, out, denyReasonOversizedPi)
		}
		return emitRecoveryBlock(hostKind, out, denyReasonOversizedMCP)
	}

	switch eventName {
	case "PreToolUse":
		if fields.SawEvertraceTool || fields.ToolName == hostwire.EvertraceToolName {
			return emitRecoveryBlock(hostKind, out, denyReasonOversizedMCP)
		}
		cwdOK := hostwire.ValidLexicalAbsolutePath(fields.Cwd)
		if hostKind == hostwire.HostPi && snap.RecoveryGate == hostwire.RecoveryGateActive {
			if fields.HasToolName && !fields.ToolNameConflict && fields.ToolName != "" && pi.IsReadOnlyTool(fields.ToolName) {
				if sessionOK && cwdOK {
					return emitRecoveryAllow(hostwire.HostPi, out)
				}
				return errors.New("invalid oversized pi read-only pretooluse")
			}
			return emitRecoveryBlock(hostwire.HostPi, out, denyReasonOversizedPi)
		}
		if !fields.HasToolName || fields.ToolName == "" || fields.ToolNameConflict {
			return emitRecoveryBlock(hostKind, out, denyReasonOversizedMCP)
		}
		if sessionOK && cwdOK {
			return nil
		}
		return errors.New("invalid oversized pretooluse")

	case "PostToolUse", "UserPromptSubmit", "SessionStart", "Stop":
		if !sessionOK {
			return errors.New("missing oversized session_id")
		}
		if fields.TranscriptPath != nil && !hostwire.ValidBoundedText(*fields.TranscriptPath, hostwire.MaxPathBytes) {
			return errors.New("invalid oversized transcript_path")
		}
		var agentID *string
		if eventName == "PostToolUse" || eventName == "UserPromptSubmit" {
			if fields.AgentID != nil && !hostwire.ValidBoundedText(*fields.AgentID, 512) {
				return errors.New("invalid oversized agent_id")
			}
			agentID = fields.AgentID
		}
		requirePiCwd := false
		switch eventName {
		case "PostToolUse", "UserPromptSubmit":
			requirePiCwd = hostKind == hostwire.HostPi
		case "SessionStart":
			requirePiCwd = hostKind == hostwire.HostPi && isPiFreshSessionSource(fields.Source)
		}
		var freshCwd *string
		if requirePiCwd {
			if !hostwire.ValidLexicalAbsolutePath(fields.Cwd) {
				return errors.New("invalid oversized pi cwd")
			}
			c := fields.Cwd
			freshCwd = &c
		}
		return notifySessionSource(snap, started, fields.SessionID, fields.TranscriptPath, agentID, freshCwd, nil)

	default:
		return errors.New("unsupported oversized event")
	}
}

func handleNativeToolUse(
	snap *hostwire.RuntimeSnapshot,
	native *hostwire.NativeToolUse,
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
	case hostwire.EventPreToolUse:
		if native.HostKind == hostwire.HostPi && snap.RecoveryGate == hostwire.RecoveryGateActive {
			if pi.IsReadOnlyTool(native.ToolName) {
				return emitRecoveryAllow(hostwire.HostPi, out)
			}
			if pi.IsTruncatedToolInput(native.ToolInput) {
				reason := denyReasonPiToolTrunc
				if native.ToolName == "bash" {
					reason = denyReasonPiBashTrunc
				}
				return emitRecoveryBlock(hostwire.HostPi, out, reason)
			}
			if !utf8.Valid(rawBytes) {
				return emitRecoveryBlock(hostwire.HostPi, out, denyReasonInvalidTool)
			}
			return blockingRecoveryPretool(
				hostwire.HostPi,
				snap,
				string(rawBytes),
				native.Cwd,
				native.ToolName == "bash",
				started,
				out,
			)
		}
		// Non-EverTrace Codex PreToolUse (or Pi with recovery disabled): 0 IPC fast exit.
		return nil

	case hostwire.EventPostToolUse:
		var freshCwd *string
		if native.HostKind == hostwire.HostPi {
			c := native.Cwd
			freshCwd = &c
		}
		return notifySessionSource(snap, started, native.SessionID, native.TranscriptPath, native.AgentID, freshCwd, nil)

	default:
		return errors.New("unsupported native tool event")
	}
}

func dispatchNativeSubmission(snap *hostwire.RuntimeSnapshot, started time.Time, sub *hostwire.NativeInputSubmission) error {
	var freshCwd *string
	if sub.HostKind == hostwire.HostPi {
		c := sub.Cwd
		freshCwd = &c
	}
	return notifySessionSource(snap, started, sub.SessionID, sub.TranscriptPath, sub.AgentID, freshCwd, nil)
}

func isPiFreshSessionSource(source string) bool {
	return source == "startup" || source == "new" || source == "fork"
}

func dispatchNativeSessionStart(snap *hostwire.RuntimeSnapshot, started time.Time, ss *hostwire.NativeSessionStart) error {
	var freshCwd *string
	if ss.HostKind == hostwire.HostPi && isPiFreshSessionSource(ss.Source) {
		c := ss.Cwd
		freshCwd = &c
	}
	return notifySessionSource(snap, started, ss.SessionID, ss.TranscriptPath, nil, freshCwd, nil)
}

func dispatchNativeStop(snap *hostwire.RuntimeSnapshot, started time.Time, st *hostwire.NativeStop) error {
	return notifySessionSource(snap, started, st.SessionID, st.TranscriptPath, nil, nil, nil)
}

func notifySessionSource(
	snap *hostwire.RuntimeSnapshot,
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
	snap *hostwire.RuntimeSnapshot,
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
	snap *hostwire.RuntimeSnapshot,
	rawBytes []byte,
	started time.Time,
	out flushWriter,
) error {
	native, err := hostwire.ParseNativeToolUse(rawBytes)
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
	if _, err := hostwire.ParsePublicWorkspace(toolInput.Workspace); err != nil {
		return err
	}
	remaining := childTimeout - time.Since(started)
	if remaining < time.Millisecond {
		return errors.New("timeout")
	}
	origCall := hostwire.CanonicalBindingCall{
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
		LauncherProtocolRevision: hostwire.BindingProtocolRevision,
	})
	if err != nil {
		return err
	}
	bound, err := hostwire.ValidatedBoundWorkspace(origCall, issued.BoundWorkspace)
	if err != nil {
		return err
	}
	toolInput.Workspace = bound
	rendered, err := hostwire.RenderPreToolUseUpdatedInput(toolInput)
	if err != nil {
		return err
	}
	return writeAndFlush(out, rendered)
}

func checkPretoolBudgetOrBlock(
	hostKind hostwire.NativeHostKind,
	payload string,
	mode pretoolBudgetMode,
	out flushWriter,
) bool {
	var check pi.BashInputCheck
	switch mode {
	case budgetKnownShell:
		if hostKind == hostwire.HostAgy {
			check = agy.CheckRunCommandBudget(payload)
		} else {
			check = pi.CheckBashCommandBudget(payload)
		}
	case budgetKnownNonShell:
		if hostKind == hostwire.HostAgy {
			if _, ok := agy.ParsePretoolPayload(payload); !ok {
				_ = emitRecoveryBlock(hostKind, out, denyReasonAgyFileBad)
				return false
			}
		}
		return true
	}

	if check == pi.BashInputClassifiable {
		return true
	}
	var reason string
	switch {
	case hostKind == hostwire.HostAgy && check == pi.BashInputMissingOrTruncated:
		reason = denyReasonAgyCmdTrunc
	case hostKind == hostwire.HostAgy && check == pi.BashInputExceedsClassifierBudget:
		reason = denyReasonAgyCmdBudget
	case check == pi.BashInputMissingOrTruncated:
		reason = denyReasonPiBashTrunc
	default:
		reason = denyReasonPiBashBudget
	}
	_ = emitRecoveryBlock(hostKind, out, reason)
	return false
}

type recoveryTargetHint struct {
	targetPath       string
	targetPaths      []string
	toolName         string
	protectedTargets []string
}

func sanitizeLocatorToolName(name string) string {
	if !hostwire.ValidBoundedText(name, 512) {
		return ""
	}
	return name
}

func sanitizeNonFileToolName(name string) string {
	clean := sanitizeLocatorToolName(name)
	switch clean {
	case "edit_file", "write_file", "edit", "write":
		return ""
	default:
		return clean
	}
}

func blockingRecoveryPretool(
	hostKind hostwire.NativeHostKind,
	snap *hostwire.RuntimeSnapshot,
	payload string,
	observedCwd string,
	isShellTool bool,
	started time.Time,
	out flushWriter,
) error {
	mode := budgetKnownNonShell
	if isShellTool {
		mode = budgetKnownShell
	}
	if !checkPretoolBudgetOrBlock(hostKind, payload, mode, out) {
		return nil
	}
	if !recoveryCandidateMatches(hostKind, snap, payload, observedCwd) {
		return emitRecoveryAllow(hostKind, out)
	}
	target, ok := extractRecoveryTargetHint(hostKind, payload, observedCwd)
	if !ok {
		return emitRecoveryBlock(hostKind, out, denyReasonInvalidTool)
	}
	return executeRecoveryBarrier(hostKind, snap, target, started, out)
}

func extractRecoveryTargetHint(
	hostKind hostwire.NativeHostKind,
	payload string,
	observedCwd string,
) (recoveryTargetHint, bool) {
	normCwd, ok := hostwire.NormalizeLexicalAbsolute(observedCwd)
	if !ok {
		return recoveryTargetHint{}, false
	}
	switch hostKind {
	case hostwire.HostPi:
		parsed, ok := pi.ParsePretoolPayload(payload)
		if !ok {
			return recoveryTargetHint{}, false
		}
		switch parsed.Kind {
		case pi.PretoolBash:
			hint, ok := shellTargetHint(parsed.Command, normCwd)
			if !ok {
				return recoveryTargetHint{}, false
			}
			hint.toolName = "bash"
			return hint, true
		case pi.PretoolCustomTool:
			return piCustomToolTargetHint(payload, parsed.ToolName, normCwd)
		default:
			return recoveryTargetHint{targetPath: normCwd}, true
		}
	case hostwire.HostAgy:
		parsed, ok := agy.ParsePretoolPayload(payload)
		if !ok {
			return recoveryTargetHint{}, false
		}
		switch parsed.Kind {
		case agy.PretoolRunCommand:
			effectiveCwd := normCwd
			if parsed.CommandCwd != "" {
				effectiveCwd = parsed.CommandCwd
			}
			hint, ok := shellTargetHint(parsed.Command, effectiveCwd)
			if !ok {
				return recoveryTargetHint{}, false
			}
			hint.toolName = "run_command"
			return hint, true
		case agy.PretoolMutationTool:
			if parsed.TargetPath != "" {
				return recoveryTargetHint{
					targetPath:       parsed.TargetPath,
					toolName:         sanitizeLocatorToolName(parsed.ToolName),
					protectedTargets: []string{parsed.TargetPath},
				}, true
			}
			return recoveryTargetHint{
				targetPath: normCwd,
				toolName:   sanitizeNonFileToolName(parsed.ToolName),
			}, true
		default:
			return recoveryTargetHint{targetPath: normCwd}, true
		}
	default:
		return recoveryTargetHint{targetPath: normCwd}, true
	}
}

func shellTargetHint(command, effectiveCwd string) (recoveryTargetHint, bool) {
	extracted := pi.ExtractShellChainTargets(command, effectiveCwd, nil)
	if extracted.HasUnknownCwd {
		return recoveryTargetHint{}, false
	}
	rawTargets := extracted.Targets
	if len(rawTargets) == 0 {
		return recoveryTargetHint{targetPath: effectiveCwd}, true
	}
	seen := make(map[string]struct{}, len(rawTargets))
	unique := make([]string, 0, len(rawTargets))
	for _, raw := range rawTargets {
		norm, ok := hostwire.NormalizeLexicalAbsolute(raw)
		if !ok || norm == "/" {
			return recoveryTargetHint{}, false
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		unique = append(unique, norm)
	}
	if len(unique) == 0 {
		return recoveryTargetHint{targetPath: effectiveCwd}, true
	}
	if len(unique) == 1 {
		return recoveryTargetHint{targetPath: unique[0]}, true
	}
	if len(unique) > ipc.MaxRecoveryBarrierTargetPaths {
		return recoveryTargetHint{}, false
	}
	return recoveryTargetHint{
		targetPath:  unique[0],
		targetPaths: unique,
	}, true
}

func piCustomToolTargetHint(payload, toolName, normCwd string) (recoveryTargetHint, bool) {
	switch toolName {
	case "edit", "write", "edit_file", "write_file":
	default:
		return recoveryTargetHint{
			targetPath: normCwd,
			toolName:   sanitizeNonFileToolName(toolName),
		}, true
	}
	obj, err := jsonscan.DecodeExactJSONObject([]byte(payload))
	if err != nil {
		return recoveryTargetHint{}, false
	}
	rawInput, exists := obj["tool_input"]
	if !exists {
		return recoveryTargetHint{targetPath: normCwd}, true
	}
	inputObj, err := jsonscan.DecodeExactJSONObject(rawInput)
	if err != nil {
		return recoveryTargetHint{}, false
	}
	seen := make(map[string]struct{}, 4)
	unique := make([]string, 0, 4)
	for _, key := range []string{"path", "Path", "file_path", "target_path"} {
		rawPath, ok := inputObj[key]
		if !ok {
			continue
		}
		p, ok := jsonscan.DecodeJSONStringExact(rawPath)
		if !ok || p == "" {
			return recoveryTargetHint{}, false
		}
		resolved, ok := hostwire.ResolvePath(normCwd, p)
		if !ok {
			return recoveryTargetHint{}, false
		}
		norm, ok := hostwire.NormalizeLexicalAbsolute(resolved)
		if !ok {
			return recoveryTargetHint{}, false
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		unique = append(unique, norm)
	}
	if len(unique) == 0 {
		return recoveryTargetHint{targetPath: normCwd}, true
	}
	if len(unique) == 1 {
		return recoveryTargetHint{
			targetPath:       unique[0],
			toolName:         toolName,
			protectedTargets: unique,
		}, true
	}
	return recoveryTargetHint{
		targetPath:       unique[0],
		targetPaths:      unique,
		toolName:         toolName,
		protectedTargets: unique,
	}, true
}

func recoveryCandidateMatches(
	hostKind hostwire.NativeHostKind,
	snap *hostwire.RuntimeSnapshot,
	payload string,
	observedCwd string,
) bool {
	if snap.RecoveryGate != hostwire.RecoveryGateActive || snap.RecoveryAdapterManifestID == "" {
		return false
	}
	if !hostwire.ValidLexicalAbsolutePath(observedCwd) {
		return false
	}
	switch hostKind {
	case hostwire.HostPi:
		return pi.ClassifyPretoolCandidate(payload, observedCwd).DetectionStatus == hostwire.DetectionMatched
	case hostwire.HostAgy:
		return agy.ClassifyPretoolCandidate(payload, observedCwd).DetectionStatus == hostwire.DetectionMatched
	default:
		return false
	}
}

func executeRecoveryBarrier(
	hostKind hostwire.NativeHostKind,
	snap *hostwire.RuntimeSnapshot,
	target recoveryTargetHint,
	started time.Time,
	out flushWriter,
) error {
	configured := time.Duration(snap.RecoveryPreflightTimeoutMs) * time.Millisecond
	remaining, ok := recoveryBarrierBudget(configured, time.Since(started), recoveryCleanupReserve)
	if !ok || remaining < time.Millisecond {
		return emitRecoveryBlock(hostKind, out, denyReasonUnavailable)
	}

	ctx, cancel := context.WithTimeout(context.Background(), remaining)
	defer cancel()
	client, err := ipc.Connect(ctx, snap.RecoverySocketPath, buildinfo.Version, ipc.ClientHook, remaining)
	if err != nil {
		return emitRecoveryBlock(hostKind, out, denyReasonUnavailable)
	}
	defer client.Close()

	loc := ipc.RecoveryBarrierLocator{
		SpoolRecordID:            model.NewCaptureReceiptID().String(),
		RecoveryCaptureRequestID: model.NewRecoveryCaptureRequestID(),
		PendingRevisionID:        model.NewRevisionID(),
		TargetPath:               target.targetPath,
		TargetPaths:              target.targetPaths,
		ToolName:                 target.toolName,
		ProtectedTargets:         target.protectedTargets,
	}
	term, err := client.RequestRecoveryBarrier(ctx, loc)
	if err != nil {
		if errors.Is(err, ipc.ErrNotAdmitted) {
			return emitRecoveryAllow(hostKind, out)
		}
		return emitRecoveryBlock(hostKind, out, denyReasonUnavailable)
	}
	if term.Status == ipc.RecoveryRequestComplete || term.Status == ipc.RecoveryRequestSkipped {
		return emitRecoveryAllow(hostKind, out)
	}
	return emitRecoveryBlock(hostKind, out, denyReasonNotComplete)
}

func recoveryBarrierBudget(configured, elapsed, reserve time.Duration) (time.Duration, bool) {
	if elapsed >= configured {
		return 0, false
	}
	rem := configured - elapsed
	if rem <= reserve {
		return 0, false
	}
	return rem - reserve, true
}

func emitRecoveryAllow(hostKind hostwire.NativeHostKind, out flushWriter) error {
	if hostKind == hostwire.HostAgy {
		return writeAndFlush(out, agyAllowOutput)
	}
	return writeAndFlush(out, pi.RenderPreToolUseAllow())
}

func emitRecoveryBlock(hostKind hostwire.NativeHostKind, out flushWriter, reason string) error {
	var payload []byte
	var err error
	if hostKind == hostwire.HostAgy {
		payload, err = agy.DenyOutput(reason).ToJSON()
		if err != nil {
			payload = []byte(`{"decision":"deny"}`)
		}
	} else {
		payload, err = pi.RenderPreToolUseDeny(reason)
		if err != nil {
			payload = []byte(`{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny"}}`)
		}
	}
	return writeAndFlush(out, payload)
}

func writeAndFlush(out flushWriter, data []byte) error {
	if _, err := out.Write(data); err != nil {
		return err
	}
	return out.Flush()
}

// --- Recall Cue Helpers (Codex v5 PreToolUse + AGY PreInvocation) ---

func eligibleRecallCues(snap *hostwire.RuntimeSnapshot, sessionID string, requiredManifest string) []hostwire.RecallCueSnapshot {
	if snap.RecallCueGate != hostwire.RecallCueGateActive || snap.RecallCueAdapterManifestID == "" {
		return nil
	}
	if requiredManifest != "" && requiredManifest != snap.RecallCueAdapterManifestID {
		return nil
	}
	nowUS := time.Now().UnixMicro()
	var out []hostwire.RecallCueSnapshot
	for _, cue := range snap.RecallCues {
		if cue.SessionID == sessionID &&
			cue.AdapterManifestID == snap.RecallCueAdapterManifestID &&
			cue.RuntimeGeneration == snap.Generation &&
			cue.ExpiresAtUs > nowUS {
			out = append(out, cue)
		}
	}
	return out
}

func selectCodexRecallCue(
	snap *hostwire.RuntimeSnapshot,
	hostKind hostwire.NativeHostKind,
	sessionID string,
	hostLaneKey string,
	adapterManifestID string,
	cueBoundary bool,
) (hostwire.RecallCueSnapshot, bool) {
	if hostKind != hostwire.HostCodex || !cueBoundary || hostLaneKey == "" {
		return hostwire.RecallCueSnapshot{}, false
	}
	eligible := eligibleRecallCues(snap, sessionID, adapterManifestID)
	var matched hostwire.RecallCueSnapshot
	count := 0
	for _, cue := range eligible {
		if cue.HostLaneKey == hostLaneKey {
			matched = cue
			count++
			if count > 1 {
				return hostwire.RecallCueSnapshot{}, false
			}
		}
	}
	if count != 1 {
		return hostwire.RecallCueSnapshot{}, false
	}
	return matched, true
}

func emitRecallBytes(out flushWriter, data []byte) ipc.PresentationAttemptState {
	written := 0
	for written < len(data) {
		n, err := out.Write(data[written:])
		if n == 0 || err != nil {
			if written == 0 {
				return ipc.PresentationFailedPreEmit
			}
			return ipc.PresentationPresentationUnknown
		}
		written += n
	}
	if err := out.Flush(); err != nil {
		return ipc.PresentationPresentationUnknown
	}
	return ipc.PresentationEmitted
}

// --- Zero-Spool v5 CaptureHookInput Minimal Support (Codex Recall Cue / Pi-AGY Recovery) ---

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
	if v.InputVersion != hostwire.CaptureHookInputVersion || v.SessionID == "" || v.EventKind == "" {
		return nil, false
	}
	return &v, true
}

func hostKindForSource(sourceKind string) hostwire.NativeHostKind {
	switch sourceKind {
	case "pi_hook", "pi_session_jsonl":
		return hostwire.HostPi
	case "agy_hook", "agy_session_jsonl":
		return hostwire.HostAgy
	default:
		return hostwire.HostCodex
	}
}

func dispatchCaptureInput(
	snap *hostwire.RuntimeSnapshot,
	input *captureHookInput,
	started time.Time,
	out flushWriter,
) error {
	hostKind := hostKindForSource(input.SourceKind)
	isPreTool := input.EventKind == "pre_tool_use"
	if (hostKind == hostwire.HostPi || hostKind == hostwire.HostAgy) && isPreTool && snap.RecoveryGate == hostwire.RecoveryGateActive {
		return dispatchCapturePretoolRecovery(hostKind, snap, input.Payload, started, out)
	}
	if hostKind == hostwire.HostCodex && isPreTool && input.Lifecycle != nil {
		if cue, ok := selectCodexRecallCue(
			snap,
			hostKind,
			input.SessionID,
			input.Lifecycle.HostLaneKey,
			input.AdapterManifestRef,
			true,
		); ok {
			modelCue, err := ipc.FromHostwireCue(cue)
			if err == nil {
				remaining := recallCueTimeout - time.Since(started)
				if remaining >= time.Millisecond {
					cueBytes, err := hostwire.RenderRecallCueContext()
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
	hostKind hostwire.NativeHostKind,
	snap *hostwire.RuntimeSnapshot,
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
	if hostKind == hostwire.HostPi {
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
	if isCmd && len(command) > pi.MaxCommandBytes {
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
	return !ok || !hostwire.ValidLexicalAbsolutePath(cwd)
}

func resolveCapturePayloadCwd(obj map[string]json.RawMessage, parsedCwd string, hasParsedCwd bool) (string, bool) {
	if hasInvalidPayloadCwd(obj) {
		return "", false
	}
	if hasParsedCwd {
		return parsedCwd, true
	}
	cwd, err := os.Getwd()
	if err != nil || !hostwire.ValidLexicalAbsolutePath(cwd) {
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
