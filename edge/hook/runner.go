//go:build linux

package hook

import (
	"errors"
	"io"
	"time"

	"evertrace/edge/wire"
	"evertrace/edge/wire/agy"
)

const childTimeout = 2 * time.Second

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
	return dispatchTo(snap, raw, oversized, started, out)
}

func readHookInput(r io.Reader) ([]byte, bool, error) {
	limit := int64(wire.MaxCaptureHookInput) + 1
	data, err := io.ReadAll(io.LimitReader(r, limit))
	if err != nil {
		return nil, false, err
	}
	return data, len(data) > wire.MaxCaptureHookInput, nil
}

func dispatchTo(
	snap *wire.RuntimeSnapshot,
	data []byte,
	oversized bool,
	started time.Time,
	out flushWriter,
) error {
	if oversized {
		if err, handled := dispatchAgyFallback(data, out); handled {
			return err
		}
		return nil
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
		if err, handled := dispatchAgyFallback(data, out); handled {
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

func writeAndFlush(out flushWriter, data []byte) error {
	if _, err := out.Write(data); err != nil {
		return err
	}
	return out.Flush()
}
