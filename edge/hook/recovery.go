//go:build linux

package hook

import (
	"context"
	"errors"
	"time"

	"evertrace/core/buildinfo"
	"evertrace/edge/ipc"
	"evertrace/edge/jsonscan"
	"evertrace/core/model"
	"evertrace/edge/shelllex"
	"evertrace/edge/wire"
	"evertrace/edge/wire/agy"
	"evertrace/edge/wire/pi"
)

type pretoolBudgetMode uint8

const (
	budgetKnownShell pretoolBudgetMode = iota
	budgetKnownNonShell
)

func checkPretoolBudgetOrBlock(
	hostKind wire.NativeHostKind,
	payload string,
	mode pretoolBudgetMode,
	out flushWriter,
) bool {
	var check shelllex.BashInputCheck
	switch mode {
	case budgetKnownShell:
		if hostKind == wire.HostAgy {
			check = agy.CheckRunCommandBudget(payload)
		} else {
			check = pi.CheckBashCommandBudget(payload)
		}
	case budgetKnownNonShell:
		if hostKind == wire.HostAgy {
			if _, ok := agy.ParsePretoolPayload(payload); !ok {
				_ = emitRecoveryBlock(hostKind, out, denyReasonAgyFileBad)
				return false
			}
		}
		return true
	}

	if check == shelllex.BashInputClassifiable {
		return true
	}
	var reason string
	switch {
	case hostKind == wire.HostAgy && check == shelllex.BashInputMissingOrTruncated:
		reason = denyReasonAgyCmdTrunc
	case hostKind == wire.HostAgy && check == shelllex.BashInputExceedsClassifierBudget:
		reason = denyReasonAgyCmdBudget
	case check == shelllex.BashInputMissingOrTruncated:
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
	if !wire.ValidBoundedText(name, 512) {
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
	hostKind wire.NativeHostKind,
	snap *wire.RuntimeSnapshot,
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
	hostKind wire.NativeHostKind,
	payload string,
	observedCwd string,
) (recoveryTargetHint, bool) {
	normCwd, ok := wire.NormalizeLexicalAbsolute(observedCwd)
	if !ok {
		return recoveryTargetHint{}, false
	}
	switch hostKind {
	case wire.HostPi:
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
	case wire.HostAgy:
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
		norm, ok := wire.NormalizeLexicalAbsolute(raw)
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
		resolved, ok := wire.ResolvePath(normCwd, p)
		if !ok {
			return recoveryTargetHint{}, false
		}
		norm, ok := wire.NormalizeLexicalAbsolute(resolved)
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
	hostKind wire.NativeHostKind,
	snap *wire.RuntimeSnapshot,
	payload string,
	observedCwd string,
) bool {
	if snap.RecoveryGate != wire.RecoveryGateActive || snap.RecoveryAdapterManifestID == "" {
		return false
	}
	if !wire.ValidLexicalAbsolutePath(observedCwd) {
		return false
	}
	switch hostKind {
	case wire.HostPi:
		return pi.ClassifyPretoolCandidate(payload, observedCwd).DetectionStatus == wire.DetectionMatched
	case wire.HostAgy:
		return agy.ClassifyPretoolCandidate(payload, observedCwd).DetectionStatus == wire.DetectionMatched
	default:
		return false
	}
}

func executeRecoveryBarrier(
	hostKind wire.NativeHostKind,
	snap *wire.RuntimeSnapshot,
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

func emitRecoveryAllow(hostKind wire.NativeHostKind, out flushWriter) error {
	if hostKind == wire.HostAgy {
		return writeAndFlush(out, agyAllowOutput)
	}
	return writeAndFlush(out, pi.RenderPreToolUseAllow())
}

func emitRecoveryBlock(hostKind wire.NativeHostKind, out flushWriter, reason string) error {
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
