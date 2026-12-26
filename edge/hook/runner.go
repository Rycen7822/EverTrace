//go:build linux

package hook

import (
	"bytes"
	"errors"
	"io"
	"time"

	"evertrace/edge/jsonscan"
	"evertrace/edge/wire"
	"evertrace/edge/wire/agy"
	"evertrace/edge/wire/pi"
)

const (
	childTimeout     = 2 * time.Second
	recallCueTimeout = 250 * time.Millisecond

	denyReasonOversizedMCP = "Blocked by EverTrace: hook input exceeded size limit."
)

type flushWriter interface {
	io.Writer
	Flush() error
}

type FlushWriter = flushWriter

type PassthroughWriter struct {
	io.Writer
}

func (PassthroughWriter) Flush() error { return nil }

type passthroughWriter = PassthroughWriter

func Run(args []string, stdin io.Reader, out FlushWriter) error {
	return runHook(args, stdin, out)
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
	snap, err := wire.LoadRuntimeSnapshot(args[1])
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
	limit := int64(wire.MaxCaptureHookInput) + 1
	data, err := io.ReadAll(io.LimitReader(r, limit))
	if err != nil {
		return nil, false, err
	}
	oversized := len(data) > wire.MaxCaptureHookInput
	return data, oversized, nil
}

func dispatchTo(
	snap *wire.RuntimeSnapshot,
	data []byte,
	oversized bool,
	started time.Time,
	out flushWriter,
) error {
	return dispatchToWithTail(snap, data, nil, oversized, started, out)
}

func dispatchToWithTail(
	snap *wire.RuntimeSnapshot,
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

	switch wire.ProbeHookPayloadRoute(data) {
	case wire.RouteNativeMCPPreToolUse:
		return bindingRewrite(snap, data, started, out)
	case wire.RouteNativeToolUse:
		if native, err := wire.ParseNativeToolUse(data); err == nil {
			return handleNativeToolUse(snap, native, data, started, out)
		}
	case wire.RouteNativeSubmission:
		if sub, err := wire.ParseNativeInputSubmission(data); err == nil {
			return dispatchNativeSubmission(snap, started, sub)
		}
	case wire.RouteNativeSessionStart:
		if ss, err := wire.ParseNativeSessionStart(data); err == nil {
			return dispatchNativeSessionStart(snap, started, ss)
		}
	case wire.RouteNativeStop:
		if st, err := wire.ParseNativeStop(data); err == nil {
			return dispatchNativeStop(snap, started, st)
		}
	case wire.RouteAgy, wire.RouteFallback:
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

	var (
		matches     int
		nativeTool  *wire.NativeToolUse
		nativeSub   *wire.NativeInputSubmission
		nativeStart *wire.NativeSessionStart
		nativeStop  *wire.NativeStop
	)
	if v, err := wire.ParseNativeToolUse(data); err == nil {
		nativeTool = v
		matches++
	}
	if v, err := wire.ParseNativeInputSubmission(data); err == nil {
		nativeSub = v
		matches++
	}
	if v, err := wire.ParseNativeSessionStart(data); err == nil {
		nativeStart = v
		matches++
	}
	if v, err := wire.ParseNativeStop(data); err == nil {
		nativeStop = v
		matches++
	}
	if matches != 1 {
		return errors.New("unrecognized hook payload")
	}
	switch {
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
	snap *wire.RuntimeSnapshot,
	r io.Reader,
	started time.Time,
	out flushWriter,
) error {
	agyProbe, fields, ok := probeOversizedPayloadReader(r, wire.MaxOversizedScanBytes)
	if rendered, handled := agyProbe.RenderFallbackOutput(true); handled {
		return writeAndFlush(out, rendered)
	}
	if !ok {
		return errors.New("invalid oversized native payload")
	}
	return dispatchOversizedNativeFields(snap, fields, started, out)
}

func probeOversizedPayloadReader(
	r io.Reader,
	maxBytes int64,
) (agy.TopLevelEventProbe, wire.OversizedNativeFields, bool) {
	var (
		agyProbe    agy.TopLevelEventProbe
		nativeProbe = wire.OversizedNativeProbe{ContinueOnInvalid: true}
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
	snap *wire.RuntimeSnapshot,
	fields wire.OversizedNativeFields,
	started time.Time,
	out flushWriter,
) error {
	hostKind := wire.HostCodex
	if fields.HasHostKind {
		hostKind = fields.HostKind
	}
	sessionOK := wire.ValidBoundedText(fields.SessionID, 512)

	eventName := fields.HookEventName
	if fields.HookEventConflict {
		if fields.SawPreToolUse {
			eventName = "PreToolUse"
		} else {
			return errors.New("conflicting oversized hook_event_name")
		}
	}
	if eventName == "" && fields.HasToolInput && !fields.HasToolResponse && fields.Truncated {
		return emitBlock(hostKind, out, denyReasonOversizedMCP)
	}

	switch eventName {
	case "PreToolUse":
		if fields.SawEvertraceTool || fields.ToolName == wire.EvertraceToolName {
			return emitBlock(hostKind, out, denyReasonOversizedMCP)
		}
		cwdOK := wire.ValidLexicalAbsolutePath(fields.Cwd)
		if !fields.HasToolName || fields.ToolName == "" || fields.ToolNameConflict {
			return emitBlock(hostKind, out, denyReasonOversizedMCP)
		}
		if sessionOK && cwdOK {
			return nil
		}
		return errors.New("invalid oversized pretooluse")

	case "PostToolUse", "UserPromptSubmit", "SessionStart", "Stop":
		if !sessionOK {
			return errors.New("missing oversized session_id")
		}
		if fields.TranscriptPath != nil && !wire.ValidBoundedText(*fields.TranscriptPath, wire.MaxPathBytes) {
			return errors.New("invalid oversized transcript_path")
		}
		var agentID *string
		if eventName == "PostToolUse" || eventName == "UserPromptSubmit" {
			if fields.AgentID != nil && !wire.ValidBoundedText(*fields.AgentID, 512) {
				return errors.New("invalid oversized agent_id")
			}
			agentID = fields.AgentID
		}
		requirePiCwd := false
		switch eventName {
		case "PostToolUse", "UserPromptSubmit":
			requirePiCwd = hostKind == wire.HostPi
		case "SessionStart":
			requirePiCwd = hostKind == wire.HostPi && isPiFreshSessionSource(fields.Source)
		}
		var freshCwd *string
		if requirePiCwd {
			if !wire.ValidLexicalAbsolutePath(fields.Cwd) {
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

func emitBlock(hostKind wire.NativeHostKind, out flushWriter, reason string) error {
	var payload []byte
	var err error
	if hostKind == wire.HostAgy {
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
