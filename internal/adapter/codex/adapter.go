// Package codex implements the EverTrace Layer-2 host adapter for Codex,
// covering rollout session discovery, streaming record classification,
// session_index.jsonl and read-only state_5.sqlite enrichment, lossless
// surgical TOML install/uninstall via pelletier/go-toml/v2 unstable spans,
// host capability probing, trust readback, and finite-assets inventory.
package codex

import (
	"errors"
	"sync"

	"evertrace/internal/adapter"
	hwcodex "evertrace/internal/hostwire/codex"
	"evertrace/internal/hostwire/jsonscan"
	"evertrace/internal/sqliteutil"
)

const (
	// SourceFormat is the canonical Codex rollout JSONL source format tag.
	SourceFormat = "codex_rollout_jsonl_v1"

	// LayoutRevision is the canonical Codex sessions directory layout tag.
	LayoutRevision = "codex_session_jsonl_v1"

	// LocalManifestID is the default unobserved Codex adapter manifest ID.
	LocalManifestID = "codex_local_v1"

	// EligibleEventManifest is the eligible event manifest reference for Codex.
	EligibleEventManifest = "codex_host_events_v1"

	// MaxRecordBytes caps single-line header/record reads at 64 KiB.
	MaxRecordBytes = 64 * 1024

	// TailScanCapBytes caps live append newline probing at 16 MiB + 1.
	TailScanCapBytes int64 = 16*1024*1024 + 1

	maxCachedStatePools = 4
)

// Adapter implements adapter.HostAdapter, adapter.HookAdapter, and
// adapter.RecoveryAdapter for Codex. The zero value is ready to use.
type Adapter struct {
	mu        sync.Mutex
	poolOrder []string
	pools     map[string]*sqliteutil.PooledRO
}

var (
	_ adapter.HostAdapter           = (*Adapter)(nil)
	_ adapter.SessionAdapter        = (*Adapter)(nil)
	_ adapter.HookAdapter           = (*Adapter)(nil)
	_ adapter.RecoveryAdapter       = (*Adapter)(nil)
	_ adapter.InstallAdapter        = (*Adapter)(nil)
	_ adapter.TrustInventoryAdapter = (*Adapter)(nil)
)

// New constructs a Codex HostAdapter.
func New() *Adapter {
	return &Adapter{}
}

// Close releases any cached read-only SQLite pools held for state_5.sqlite.
func (a *Adapter) Close() error {
	a.mu.Lock()
	pools := a.pools
	a.pools = nil
	a.poolOrder = nil
	a.mu.Unlock()

	var firstErr error
	for _, p := range pools {
		if err := p.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (a *Adapter) stateDBPool(dbPath string) (*sqliteutil.PooledRO, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pools == nil {
		a.pools = make(map[string]*sqliteutil.PooledRO, maxCachedStatePools)
	}
	if p, ok := a.pools[dbPath]; ok {
		return p, nil
	}
	p, err := sqliteutil.OpenPooledRO(dbPath, 4, stateDBBusyTimeoutMs)
	if err != nil {
		return nil, err
	}
	if len(a.poolOrder) >= maxCachedStatePools {
		evict := a.poolOrder[0]
		a.poolOrder = a.poolOrder[1:]
		if old := a.pools[evict]; old != nil {
			_ = old.Close()
		}
		delete(a.pools, evict)
	}
	a.pools[dbPath] = p
	a.poolOrder = append(a.poolOrder, dbPath)
	return p, nil
}

// Kind implements adapter.SessionAdapter / InstallAdapter / TrustInventoryAdapter / HookAdapter / RecoveryAdapter.
func (*Adapter) Kind() adapter.HostKind { return adapter.HostCodex }

// SourceFormat implements adapter.SessionAdapter.
func (*Adapter) SourceFormat() string { return SourceFormat }

// LayoutRevision implements adapter.SessionAdapter.
func (*Adapter) LayoutRevision() string { return LayoutRevision }

// AllowCorruptLineGaps implements adapter.SessionAdapter (Codex fails closed on corrupt lines).
func (*Adapter) AllowCorruptLineGaps() bool { return false }

// OversizedRecordCap implements adapter.SessionAdapter (Codex oversized scanning is uncapped).
func (*Adapter) OversizedRecordCap() int64 { return 0 }

// TailScanCap implements adapter.SessionAdapter.
func (*Adapter) TailScanCap() int64 { return TailScanCapBytes }

// ExtractEntryID implements adapter.SessionAdapter (Codex rollouts do not use Pi entry IDs).
func (*Adapter) ExtractEntryID([]byte) (string, bool) { return "", false }

// SanitizeForSurface implements adapter.SessionAdapter.
// Codex records require no host-specific stripping; oversized surfaces are dropped unchanged.
func (*Adapter) SanitizeForSurface(protected []byte, maxBytes int) ([]byte, bool) {
	if maxBytes <= 0 || len(protected) == 0 || len(protected) > maxBytes {
		return nil, false
	}
	return protected, false
}

// IsReadOnlyTool implements adapter.HookAdapter.
func (*Adapter) IsReadOnlyTool(string) bool { return false }

// DefaultStopOutput implements adapter.HookAdapter (Codex Stop emits no stdout JSON).
func (*Adapter) DefaultStopOutput() []byte { return nil }

// ParseHookPayload implements adapter.HookAdapter using zero-SQLite internal/hostwire/codex.
// Returns (zero, false, nil) when raw belongs to a different host (AGY, Pi, legacy capture).
func (*Adapter) ParseHookPayload(raw []byte, oversized bool) (adapter.HookEnvelope, bool, error) {
	if oversized {
		return parseOversizedCodexHook(raw)
	}
	route := hwcodex.ProbeHookPayloadRoute(raw)
	switch route {
	case hwcodex.RouteAgy, hwcodex.RouteCaptureInput:
		return adapter.HookEnvelope{}, false, nil
	case hwcodex.RouteNativeMCPPreToolUse, hwcodex.RouteNativeToolUse:
		return parseCodexToolUse(raw)
	case hwcodex.RouteNativeSessionStart:
		return parseCodexSessionStart(raw)
	case hwcodex.RouteNativeSubmission:
		return parseCodexSubmission(raw)
	case hwcodex.RouteNativeStop:
		return parseCodexStop(raw)
	default:
		// Fallback for escaped keys (e.g. \u0068ook_event_name) or ambiguous route:
		// attempt unambiguous single-type native parse.
		return parseCodexFallback(raw)
	}
}

func parseCodexToolUse(raw []byte) (adapter.HookEnvelope, bool, error) {
	tu, err := hwcodex.ParseNativeToolUse(raw)
	if err != nil {
		return adapter.HookEnvelope{}, true, err
	}
	if !tu.HostKind.IsCodex() {
		return adapter.HookEnvelope{}, false, nil
	}
	if err := tu.ValidateHostFields(); err != nil {
		return adapter.HookEnvelope{}, true, err
	}
	ev := adapter.HookEventPreToolUse
	if tu.HookEventName == hwcodex.EventPostToolUse {
		ev = adapter.HookEventPostToolUse
	}
	return adapter.HookEnvelope{
		HostKind:       adapter.HostCodex,
		EventKind:      ev,
		SessionID:      tu.SessionID,
		TurnID:         tu.TurnID,
		ToolUseID:      tu.ToolUseID,
		ToolName:       tu.ToolName,
		AgentID:        derefStr(tu.AgentID),
		Cwd:            tu.Cwd,
		TranscriptPath: derefStr(tu.TranscriptPath),
		IsEvertraceMCP: tu.TargetsEvertrace(),
		RawPayload:     raw,
	}, true, nil
}

func parseCodexSessionStart(raw []byte) (adapter.HookEnvelope, bool, error) {
	ss, err := hwcodex.ParseNativeSessionStart(raw)
	if err != nil {
		return adapter.HookEnvelope{}, true, err
	}
	if !ss.HostKind.IsCodex() {
		return adapter.HookEnvelope{}, false, nil
	}
	return adapter.HookEnvelope{
		HostKind:       adapter.HostCodex,
		EventKind:      adapter.HookEventSessionStart,
		SessionID:      ss.SessionID,
		Cwd:            ss.Cwd,
		TranscriptPath: derefStr(ss.TranscriptPath),
		RawPayload:     raw,
	}, true, nil
}

func parseCodexSubmission(raw []byte) (adapter.HookEnvelope, bool, error) {
	sub, err := hwcodex.ParseNativeInputSubmission(raw)
	if err != nil {
		return adapter.HookEnvelope{}, true, err
	}
	if !sub.HostKind.IsCodex() {
		return adapter.HookEnvelope{}, false, nil
	}
	return adapter.HookEnvelope{
		HostKind:       adapter.HostCodex,
		EventKind:      adapter.HookEventInputSubmit,
		SessionID:      sub.SessionID,
		TurnID:         sub.TurnID,
		AgentID:        derefStr(sub.AgentID),
		Cwd:            sub.Cwd,
		TranscriptPath: derefStr(sub.TranscriptPath),
		RawPayload:     raw,
	}, true, nil
}

func parseCodexStop(raw []byte) (adapter.HookEnvelope, bool, error) {
	st, err := hwcodex.ParseNativeStop(raw)
	if err != nil {
		return adapter.HookEnvelope{}, true, err
	}
	if !st.HostKind.IsCodex() {
		return adapter.HookEnvelope{}, false, nil
	}
	return adapter.HookEnvelope{
		HostKind:       adapter.HostCodex,
		EventKind:      adapter.HookEventStop,
		SessionID:      st.SessionID,
		TurnID:         derefStr(st.TurnID),
		Cwd:            st.Cwd,
		TranscriptPath: derefStr(st.TranscriptPath),
		RawPayload:     raw,
	}, true, nil
}

func parseCodexFallback(raw []byte) (adapter.HookEnvelope, bool, error) {
	type result struct {
		env     adapter.HookEnvelope
		matched bool
	}
	var matches []result
	try := func(fn func([]byte) (adapter.HookEnvelope, bool, error)) {
		env, matched, err := fn(raw)
		if err == nil && matched {
			matches = append(matches, result{env: env, matched: true})
		}
	}
	try(parseCodexToolUse)
	try(parseCodexSessionStart)
	try(parseCodexSubmission)
	try(parseCodexStop)
	if len(matches) == 1 {
		return matches[0].env, true, nil
	}
	return adapter.HookEnvelope{}, false, nil
}

func parseOversizedCodexHook(raw []byte) (adapter.HookEnvelope, bool, error) {
	var (
		hasAgyOrLegacy bool
		hostKind       string
		eventName      string
		toolName       string
		sessionID      string
		turnID         string
		toolUseID      string
		agentID        string
		cwd            string
		transcript     string
	)
	outcome := jsonscan.ScanTopLevelObject(raw, func(keySpan jsonscan.RawStr, buf []byte, pos *int) jsonscan.FieldStep {
		key, ok := jsonscan.DecodeStringBounded(buf, keySpan, 64)
		if !ok {
			return jsonscan.SkipFieldValue(buf, pos)
		}
		switch key {
		case "hookEventName", "conversationId", "toolCall", "input_version":
			hasAgyOrLegacy = true
			return jsonscan.StepStop
		case "host_kind", "hook_event_name", "tool_name", "session_id", "turn_id", "tool_use_id", "agent_id", "cwd", "transcript_path":
			s, isNull, ok := jsonscan.ScanOptStringField(buf, pos)
			if !ok {
				return jsonscan.SkipFieldValue(buf, pos)
			}
			if !isNull {
				switch key {
				case "host_kind":
					hostKind = s
				case "hook_event_name":
					eventName = s
				case "tool_name":
					toolName = s
				case "session_id":
					sessionID = s
				case "turn_id":
					turnID = s
				case "tool_use_id":
					toolUseID = s
				case "agent_id":
					agentID = s
				case "cwd":
					cwd = s
				case "transcript_path":
					transcript = s
				}
			}
			return jsonscan.StepContinue
		default:
			return jsonscan.SkipFieldValue(buf, pos)
		}
	})
	if outcome == jsonscan.ScanMalformed || hasAgyOrLegacy {
		return adapter.HookEnvelope{}, false, nil
	}
	if hostKind != "" && hostKind != string(hwcodex.HostCodex) {
		return adapter.HookEnvelope{}, false, nil
	}
	var ev adapter.HookEventKind
	switch eventName {
	case "PreToolUse":
		ev = adapter.HookEventPreToolUse
	case "PostToolUse":
		ev = adapter.HookEventPostToolUse
	case "SessionStart":
		ev = adapter.HookEventSessionStart
	case "UserPromptSubmit":
		ev = adapter.HookEventInputSubmit
	case "Stop":
		ev = adapter.HookEventStop
	default:
		return adapter.HookEnvelope{}, false, nil
	}
	return adapter.HookEnvelope{
		HostKind:       adapter.HostCodex,
		EventKind:      ev,
		SessionID:      sessionID,
		TurnID:         turnID,
		ToolUseID:      toolUseID,
		ToolName:       toolName,
		AgentID:        agentID,
		Cwd:            cwd,
		TranscriptPath: transcript,
		IsEvertraceMCP: ev == adapter.HookEventPreToolUse && toolName == hwcodex.EvertraceToolName,
		Oversized:      true,
		RawPayload:     raw,
	}, true, nil
}

// ClassifyToolMutation implements adapter.RecoveryAdapter using the closed
// 7-class deterministic Codex local command classifier in internal/hostwire/codex.
func (*Adapter) ClassifyToolMutation(
	_ string,
	toolInput []byte,
	cwd string,
	worktreeRoot string,
	knownWorktrees []string,
	protectedPaths []string,
) (adapter.RecoveryAssessment, error) {
	if len(toolInput) == 0 {
		return adapter.RecoveryAssessment{}, errors.New("codex: empty tool input")
	}
	cmd, ok := hwcodex.ParseCodexPretoolPayload(string(toolInput))
	if !ok {
		c := hwcodex.ClassifyCodexPretoolCandidate(string(toolInput), cwd)
		return toRecoveryAssessment(c), nil
	}
	if cwd != "" && cmd.Cwd != cwd {
		c := hwcodex.ClassifyCodexPretoolCandidate(string(toolInput), cwd)
		return toRecoveryAssessment(c), nil
	}
	protected := make([]hwcodex.ProtectedPath, 0, len(protectedPaths))
	for _, p := range protectedPaths {
		protected = append(protected, hwcodex.ProtectedPath{
			Path: p,
			Kind: hwcodex.ProtectedTracked,
		})
	}
	if worktreeRoot == "" {
		worktreeRoot = cmd.Cwd
	}
	c := hwcodex.ClassifyDestructiveCommand(hwcodex.DestructiveCommandInput{
		Program:            cmd.Program,
		Args:               cmd.Args,
		Cwd:                cmd.Cwd,
		WorktreeRoot:       worktreeRoot,
		KnownWorktreeRoots: knownWorktrees,
		ProtectedPaths:     protected,
	})
	return toRecoveryAssessment(c), nil
}

func toRecoveryAssessment(c hwcodex.DestructiveClassification) adapter.RecoveryAssessment {
	return adapter.RecoveryAssessment{
		DetectionStatus:       string(c.DetectionStatus),
		DestructiveClass:      string(c.DestructiveClass),
		UntrackedCaptureScope: string(c.UntrackedCaptureScope),
		TargetWorktree:        c.TargetWorktree,
		TargetPaths:           c.TargetPaths,
		CommandFingerprint:    c.CommandFingerprint,
		ReasonCode:            c.ReasonCode,
		FailClosed:            c.DetectionStatus == hwcodex.DetectionUnknown,
	}
}

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
