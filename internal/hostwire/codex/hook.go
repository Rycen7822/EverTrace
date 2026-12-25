package codex

import (
	"bytes"
	"encoding/json"
	"path/filepath"

	"evertrace/internal/hostwire/jsonscan"
)

const (
	// CaptureHookInputVersion matches Rust CAPTURE_HOOK_INPUT_VERSION.
	CaptureHookInputVersion uint16 = 5

	// MaxCaptureHookInput is the 1 MiB hook stdin cap.
	MaxCaptureHookInput = 1_048_576

	// RecallCueMessage is the exact recall prompt injected on Codex PreToolUse / AGY PreInvocation.
	RecallCueMessage = "EverTrace recall is due. Call evertrace with action=search and input=@due before continuing."
)

// NativeHostKind identifies the host emitting a native snake_case hook envelope.
type NativeHostKind string

const (
	HostCodex NativeHostKind = "codex"
	HostPi    NativeHostKind = "pi"
	HostAgy   NativeHostKind = "agy"
)

// IsCodex reports whether k is the default Codex host kind (or unset).
func (k NativeHostKind) IsCodex() bool {
	return k == "" || k == HostCodex
}

// Valid reports whether k is a known host kind.
func (k NativeHostKind) Valid() bool {
	switch k {
	case HostCodex, HostPi, HostAgy:
		return true
	default:
		return false
	}
}

// HostKindFromConfigPath infers NativeHostKind from the host config filename.
func HostKindFromConfigPath(path string) (NativeHostKind, bool) {
	switch filepath.Base(path) {
	case "config.toml":
		return HostCodex, true
	case "mcp.json":
		return HostPi, true
	case "mcp_config.json":
		return HostAgy, true
	default:
		return "", false
	}
}

// NativePermissionMode enumerates closed host permission modes.
type NativePermissionMode string

const (
	PermissionDefault           NativePermissionMode = "default"
	PermissionAcceptEdits       NativePermissionMode = "acceptEdits"
	PermissionPlan              NativePermissionMode = "plan"
	PermissionDontAsk           NativePermissionMode = "dontAsk"
	PermissionBypassPermissions NativePermissionMode = "bypassPermissions"
)

// Valid reports whether m is a recognized NativePermissionMode.
func (m NativePermissionMode) Valid() bool {
	switch m {
	case PermissionDefault, PermissionAcceptEdits, PermissionPlan, PermissionDontAsk, PermissionBypassPermissions:
		return true
	default:
		return false
	}
}

// NativeToolUseEvent enumerates native tool-use hook event names.
type NativeToolUseEvent string

const (
	EventPreToolUse  NativeToolUseEvent = "PreToolUse"
	EventPostToolUse NativeToolUseEvent = "PostToolUse"
)

// NativeToolUse represents a strict Codex/Pi/AGY native PreToolUse or
// PostToolUse hook envelope.
//
// Presence invariant:
//   - PostToolUse MUST contain the `tool_response` key (JSON `null` counts as present).
//   - PreToolUse MUST NOT contain the `tool_response` key (even `null` is rejected).
type NativeToolUse struct {
	HostKind        NativeHostKind       `json:"host_kind,omitempty"`
	Cwd             string               `json:"cwd"`
	HookEventName   NativeToolUseEvent   `json:"hook_event_name"`
	Model           string               `json:"model"`
	PermissionMode  NativePermissionMode `json:"permission_mode"`
	SessionID       string               `json:"session_id"`
	ToolInput       json.RawMessage      `json:"tool_input"`
	ToolResponse    json.RawMessage      `json:"tool_response,omitempty"`
	HasToolResponse bool                 `json:"-"`
	ToolName        string               `json:"tool_name"`
	ToolUseID       string               `json:"tool_use_id"`
	TranscriptPath  *string              `json:"transcript_path"`
	TurnID          string               `json:"turn_id"`
	AgentID         *string              `json:"agent_id,omitempty"`
	AgentType       *string              `json:"agent_type,omitempty"`
}

// ParseNativeToolUse strictly parses a NativeToolUse JSON envelope, enforcing
// exact field names, unknown/duplicate field rejection, and the strict
// `tool_response` presence invariant.
func ParseNativeToolUse(data []byte) (*NativeToolUse, error) {
	fields, err := decodeExactJSONObject(data)
	if err != nil {
		return nil, ErrInvalidCall
	}
	out := &NativeToolUse{HostKind: HostCodex}
	var (
		hasCwd, hasEvent, hasModel, hasPerm, hasSession bool
		hasInput, hasName, hasUseID, hasTurn            bool
	)
	for k, raw := range fields {
		switch k {
		case "host_kind":
			var s string
			if err := decodeStrictString(raw, &s); err != nil {
				return nil, ErrInvalidCall
			}
			hk := NativeHostKind(s)
			if !hk.Valid() {
				return nil, ErrInvalidCall
			}
			out.HostKind = hk
		case "cwd":
			if err := decodeStrictString(raw, &out.Cwd); err != nil {
				return nil, ErrInvalidCall
			}
			hasCwd = true
		case "hook_event_name":
			var s string
			if err := decodeStrictString(raw, &s); err != nil {
				return nil, ErrInvalidCall
			}
			ev := NativeToolUseEvent(s)
			if ev != EventPreToolUse && ev != EventPostToolUse {
				return nil, ErrInvalidCall
			}
			out.HookEventName = ev
			hasEvent = true
		case "model":
			if err := decodeStrictString(raw, &out.Model); err != nil {
				return nil, ErrInvalidCall
			}
			hasModel = true
		case "permission_mode":
			var s string
			if err := decodeStrictString(raw, &s); err != nil {
				return nil, ErrInvalidCall
			}
			pm := NativePermissionMode(s)
			if !pm.Valid() {
				return nil, ErrInvalidCall
			}
			out.PermissionMode = pm
			hasPerm = true
		case "session_id":
			if err := decodeStrictString(raw, &out.SessionID); err != nil {
				return nil, ErrInvalidCall
			}
			hasSession = true
		case "tool_input":
			out.ToolInput = append(json.RawMessage(nil), bytes.TrimSpace(raw)...)
			hasInput = true
		case "tool_response":
			out.ToolResponse = append(json.RawMessage(nil), bytes.TrimSpace(raw)...)
			out.HasToolResponse = true
		case "tool_name":
			if err := decodeStrictString(raw, &out.ToolName); err != nil {
				return nil, ErrInvalidCall
			}
			hasName = true
		case "tool_use_id":
			if err := decodeStrictString(raw, &out.ToolUseID); err != nil {
				return nil, ErrInvalidCall
			}
			hasUseID = true
		case "transcript_path":
			opt, err := decodeStrictOptString(raw)
			if err != nil {
				return nil, ErrInvalidCall
			}
			out.TranscriptPath = opt
		case "turn_id":
			if err := decodeStrictString(raw, &out.TurnID); err != nil {
				return nil, ErrInvalidCall
			}
			hasTurn = true
		case "agent_id":
			opt, err := decodeStrictOptString(raw)
			if err != nil {
				return nil, ErrInvalidCall
			}
			out.AgentID = opt
		case "agent_type":
			opt, err := decodeStrictOptString(raw)
			if err != nil {
				return nil, ErrInvalidCall
			}
			out.AgentType = opt
		default:
			return nil, ErrInvalidCall
		}
	}
	if !hasCwd || !hasEvent || !hasModel || !hasPerm || !hasSession || !hasInput || !hasName || !hasUseID || !hasTurn {
		return nil, ErrInvalidCall
	}
	if (out.HookEventName == EventPostToolUse) != out.HasToolResponse {
		return nil, ErrInvalidCall
	}
	return out, nil
}

// MarshalJSON serializes NativeToolUse preserving host_kind omission for Codex
// and tool_response presence when HasToolResponse is true.
func (n NativeToolUse) MarshalJSON() ([]byte, error) {
	type wire struct {
		HostKind       NativeHostKind       `json:"host_kind,omitempty"`
		Cwd            string               `json:"cwd"`
		HookEventName  NativeToolUseEvent   `json:"hook_event_name"`
		Model          string               `json:"model"`
		PermissionMode NativePermissionMode `json:"permission_mode"`
		SessionID      string               `json:"session_id"`
		ToolInput      json.RawMessage      `json:"tool_input"`
		ToolResponse   *json.RawMessage     `json:"tool_response,omitempty"`
		ToolName       string               `json:"tool_name"`
		ToolUseID      string               `json:"tool_use_id"`
		TranscriptPath *string              `json:"transcript_path"`
		TurnID         string               `json:"turn_id"`
		AgentID        *string              `json:"agent_id"`
		AgentType      *string              `json:"agent_type"`
	}
	hk := n.HostKind
	if hk.IsCodex() {
		hk = ""
	}
	ti := n.ToolInput
	if len(ti) == 0 {
		ti = json.RawMessage("null")
	}
	var tr *json.RawMessage
	if n.HasToolResponse {
		resp := n.ToolResponse
		if len(resp) == 0 {
			resp = json.RawMessage("null")
		}
		tr = &resp
	}
	return marshalCompactNoEscapeHTML(wire{
		HostKind:       hk,
		Cwd:            n.Cwd,
		HookEventName:  n.HookEventName,
		Model:          n.Model,
		PermissionMode: n.PermissionMode,
		SessionID:      n.SessionID,
		ToolInput:      ti,
		ToolResponse:   tr,
		ToolName:       n.ToolName,
		ToolUseID:      n.ToolUseID,
		TranscriptPath: n.TranscriptPath,
		TurnID:         n.TurnID,
		AgentID:        n.AgentID,
		AgentType:      n.AgentType,
	})
}

// TargetsEvertrace reports whether this is a PreToolUse targeting EverTrace MCP.
func (n *NativeToolUse) TargetsEvertrace() bool {
	return n.HookEventName == EventPreToolUse && n.ToolName == EvertraceToolName
}

// ValidateHostFields validates cwd, model, session_id, turn_id, tool_use_id, and transcript_path.
func (n *NativeToolUse) ValidateHostFields() error {
	if err := validateNativeHostFields(n.Cwd, n.Model, n.SessionID, n.TurnID, n.TranscriptPath); err != nil {
		return err
	}
	if !validBoundedText(n.ToolUseID, 512) {
		return ErrInvalidAnchor
	}
	return nil
}

// NativeSessionStart represents a native SessionStart hook envelope.
type NativeSessionStart struct {
	HostKind       NativeHostKind       `json:"host_kind,omitempty"`
	Cwd            string               `json:"cwd"`
	HookEventName  string               `json:"hook_event_name"`
	Model          string               `json:"model"`
	PermissionMode NativePermissionMode `json:"permission_mode"`
	SessionID      string               `json:"session_id"`
	Source         string               `json:"source"`
	TranscriptPath *string              `json:"transcript_path"`
}

// ParseNativeSessionStart strictly parses and validates a NativeSessionStart envelope.
func ParseNativeSessionStart(data []byte) (*NativeSessionStart, error) {
	fields, err := decodeExactJSONObject(data)
	if err != nil {
		return nil, ErrInvalidCall
	}
	out := &NativeSessionStart{HostKind: HostCodex}
	var hasCwd, hasEvent, hasModel, hasPerm, hasSession, hasSource bool
	for k, raw := range fields {
		switch k {
		case "host_kind":
			var s string
			if err := decodeStrictString(raw, &s); err != nil {
				return nil, ErrInvalidCall
			}
			hk := NativeHostKind(s)
			if !hk.Valid() {
				return nil, ErrInvalidCall
			}
			out.HostKind = hk
		case "cwd":
			if err := decodeStrictString(raw, &out.Cwd); err != nil {
				return nil, ErrInvalidCall
			}
			hasCwd = true
		case "hook_event_name":
			if err := decodeStrictString(raw, &out.HookEventName); err != nil {
				return nil, ErrInvalidCall
			}
			hasEvent = true
		case "model":
			if err := decodeStrictString(raw, &out.Model); err != nil {
				return nil, ErrInvalidCall
			}
			hasModel = true
		case "permission_mode":
			var s string
			if err := decodeStrictString(raw, &s); err != nil {
				return nil, ErrInvalidCall
			}
			pm := NativePermissionMode(s)
			if !pm.Valid() {
				return nil, ErrInvalidCall
			}
			out.PermissionMode = pm
			hasPerm = true
		case "session_id":
			if err := decodeStrictString(raw, &out.SessionID); err != nil {
				return nil, ErrInvalidCall
			}
			hasSession = true
		case "source":
			if err := decodeStrictString(raw, &out.Source); err != nil {
				return nil, ErrInvalidCall
			}
			hasSource = true
		case "transcript_path":
			opt, err := decodeStrictOptString(raw)
			if err != nil {
				return nil, ErrInvalidCall
			}
			out.TranscriptPath = opt
		default:
			return nil, ErrInvalidCall
		}
	}
	if !hasCwd || !hasEvent || !hasModel || !hasPerm || !hasSession || !hasSource {
		return nil, ErrInvalidCall
	}
	if err := out.ValidateHostFields(); err != nil {
		return nil, err
	}
	return out, nil
}

// ValidateHostFields enforces host-specific SessionStart `source` constraints.
func (s *NativeSessionStart) ValidateHostFields() error {
	var validSource bool
	switch s.HostKind {
	case "", HostCodex:
		validSource = s.Source == "startup"
	case HostPi:
		switch s.Source {
		case "startup", "new", "resume", "fork", "reload":
			validSource = true
		}
	case HostAgy:
		switch s.Source {
		case "startup", "new", "resume", "fork":
			validSource = true
		}
	}
	if s.HookEventName != "SessionStart" ||
		!validSource ||
		!ValidLexicalAbsolutePath(s.Cwd) ||
		!validBoundedText(s.Model, 512) ||
		!validBoundedText(s.SessionID, 512) ||
		(s.TranscriptPath != nil && !validBoundedText(*s.TranscriptPath, MaxPathBytes)) {
		return ErrInvalidAnchor
	}
	return nil
}

// NativeInputSubmission represents a native UserPromptSubmit hook envelope.
type NativeInputSubmission struct {
	HostKind       NativeHostKind       `json:"host_kind,omitempty"`
	Cwd            string               `json:"cwd"`
	HookEventName  string               `json:"hook_event_name"`
	Model          string               `json:"model"`
	PermissionMode NativePermissionMode `json:"permission_mode"`
	SessionID      string               `json:"session_id"`
	TurnID         string               `json:"turn_id"`
	TranscriptPath *string              `json:"transcript_path"`
	AgentID        *string              `json:"agent_id,omitempty"`
	AgentType      *string              `json:"agent_type,omitempty"`
	Prompt         string               `json:"prompt"`
}

// ParseNativeInputSubmission strictly parses and validates UserPromptSubmit.
func ParseNativeInputSubmission(data []byte) (*NativeInputSubmission, error) {
	fields, err := decodeExactJSONObject(data)
	if err != nil {
		return nil, ErrInvalidCall
	}
	out := &NativeInputSubmission{HostKind: HostCodex}
	var hasCwd, hasEvent, hasModel, hasPerm, hasSession, hasTurn, hasPrompt bool
	for k, raw := range fields {
		switch k {
		case "host_kind":
			var s string
			if err := decodeStrictString(raw, &s); err != nil {
				return nil, ErrInvalidCall
			}
			hk := NativeHostKind(s)
			if !hk.Valid() {
				return nil, ErrInvalidCall
			}
			out.HostKind = hk
		case "cwd":
			if err := decodeStrictString(raw, &out.Cwd); err != nil {
				return nil, ErrInvalidCall
			}
			hasCwd = true
		case "hook_event_name":
			if err := decodeStrictString(raw, &out.HookEventName); err != nil {
				return nil, ErrInvalidCall
			}
			hasEvent = true
		case "model":
			if err := decodeStrictString(raw, &out.Model); err != nil {
				return nil, ErrInvalidCall
			}
			hasModel = true
		case "permission_mode":
			var s string
			if err := decodeStrictString(raw, &s); err != nil {
				return nil, ErrInvalidCall
			}
			pm := NativePermissionMode(s)
			if !pm.Valid() {
				return nil, ErrInvalidCall
			}
			out.PermissionMode = pm
			hasPerm = true
		case "session_id":
			if err := decodeStrictString(raw, &out.SessionID); err != nil {
				return nil, ErrInvalidCall
			}
			hasSession = true
		case "turn_id":
			if err := decodeStrictString(raw, &out.TurnID); err != nil {
				return nil, ErrInvalidCall
			}
			hasTurn = true
		case "transcript_path":
			opt, err := decodeStrictOptString(raw)
			if err != nil {
				return nil, ErrInvalidCall
			}
			out.TranscriptPath = opt
		case "agent_id":
			opt, err := decodeStrictOptString(raw)
			if err != nil {
				return nil, ErrInvalidCall
			}
			out.AgentID = opt
		case "agent_type":
			opt, err := decodeStrictOptString(raw)
			if err != nil {
				return nil, ErrInvalidCall
			}
			out.AgentType = opt
		case "prompt":
			if err := decodeStrictString(raw, &out.Prompt); err != nil {
				return nil, ErrInvalidCall
			}
			hasPrompt = true
		default:
			return nil, ErrInvalidCall
		}
	}
	if !hasCwd || !hasEvent || !hasModel || !hasPerm || !hasSession || !hasTurn || !hasPrompt || out.HookEventName != "UserPromptSubmit" {
		return nil, ErrInvalidCall
	}
	if err := out.ValidateHostFields(); err != nil {
		return nil, err
	}
	return out, nil
}

// ValidateHostFields validates cwd, model, session_id, turn_id, and transcript_path.
func (s *NativeInputSubmission) ValidateHostFields() error {
	return validateNativeHostFields(s.Cwd, s.Model, s.SessionID, s.TurnID, s.TranscriptPath)
}

// NativeStop represents a native Stop hook envelope.
type NativeStop struct {
	HostKind       NativeHostKind       `json:"host_kind,omitempty"`
	Cwd            string               `json:"cwd"`
	HookEventName  string               `json:"hook_event_name"`
	Model          string               `json:"model"`
	PermissionMode NativePermissionMode `json:"permission_mode"`
	SessionID      string               `json:"session_id"`
	TurnID         *string              `json:"turn_id,omitempty"`
	TranscriptPath *string              `json:"transcript_path"`
	Reason         *string              `json:"reason,omitempty"`
}

// ParseNativeStop strictly parses and validates a NativeStop envelope.
func ParseNativeStop(data []byte) (*NativeStop, error) {
	fields, err := decodeExactJSONObject(data)
	if err != nil {
		return nil, ErrInvalidCall
	}
	out := &NativeStop{HostKind: HostCodex}
	var hasCwd, hasEvent, hasModel, hasPerm, hasSession bool
	for k, raw := range fields {
		switch k {
		case "host_kind":
			var s string
			if err := decodeStrictString(raw, &s); err != nil {
				return nil, ErrInvalidCall
			}
			hk := NativeHostKind(s)
			if !hk.Valid() {
				return nil, ErrInvalidCall
			}
			out.HostKind = hk
		case "cwd":
			if err := decodeStrictString(raw, &out.Cwd); err != nil {
				return nil, ErrInvalidCall
			}
			hasCwd = true
		case "hook_event_name":
			if err := decodeStrictString(raw, &out.HookEventName); err != nil {
				return nil, ErrInvalidCall
			}
			hasEvent = true
		case "model":
			if err := decodeStrictString(raw, &out.Model); err != nil {
				return nil, ErrInvalidCall
			}
			hasModel = true
		case "permission_mode":
			var s string
			if err := decodeStrictString(raw, &s); err != nil {
				return nil, ErrInvalidCall
			}
			pm := NativePermissionMode(s)
			if !pm.Valid() {
				return nil, ErrInvalidCall
			}
			out.PermissionMode = pm
			hasPerm = true
		case "session_id":
			if err := decodeStrictString(raw, &out.SessionID); err != nil {
				return nil, ErrInvalidCall
			}
			hasSession = true
		case "turn_id":
			opt, err := decodeStrictOptString(raw)
			if err != nil {
				return nil, ErrInvalidCall
			}
			out.TurnID = opt
		case "transcript_path":
			opt, err := decodeStrictOptString(raw)
			if err != nil {
				return nil, ErrInvalidCall
			}
			out.TranscriptPath = opt
		case "reason":
			opt, err := decodeStrictOptString(raw)
			if err != nil {
				return nil, ErrInvalidCall
			}
			out.Reason = opt
		default:
			return nil, ErrInvalidCall
		}
	}
	if !hasCwd || !hasEvent || !hasModel || !hasPerm || !hasSession {
		return nil, ErrInvalidCall
	}
	if err := out.ValidateHostFields(); err != nil {
		return nil, err
	}
	return out, nil
}

// ValidateHostFields validates NativeStop fields.
func (s *NativeStop) ValidateHostFields() error {
	if s.HookEventName != "Stop" ||
		!ValidLexicalAbsolutePath(s.Cwd) ||
		!validBoundedText(s.Model, 512) ||
		!validBoundedText(s.SessionID, 512) ||
		(s.TurnID != nil && !validBoundedText(*s.TurnID, 512)) ||
		(s.TranscriptPath != nil && !validBoundedText(*s.TranscriptPath, MaxPathBytes)) ||
		(s.Reason != nil && !validBoundedText(*s.Reason, 128)) {
		return ErrInvalidAnchor
	}
	return nil
}

func validateNativeHostFields(cwd, model, sessionID, turnID string, transcript *string) error {
	if !ValidLexicalAbsolutePath(cwd) ||
		!validBoundedText(model, 512) ||
		!validBoundedText(sessionID, 512) ||
		!validBoundedText(turnID, 512) ||
		(transcript != nil && !validBoundedText(*transcript, MaxPathBytes)) {
		return ErrInvalidAnchor
	}
	return nil
}

// NativePermissionDecision is the camelCase hookSpecificOutput permissionDecision.
type NativePermissionDecision string

const (
	DecisionAllow NativePermissionDecision = "allow"
	DecisionDeny  NativePermissionDecision = "deny"
)

// NativeHookSpecificOutput is the inner camelCase hookSpecificOutput payload.
type NativeHookSpecificOutput struct {
	HookEventName            NativeToolUseEvent       `json:"hookEventName"`
	PermissionDecision       NativePermissionDecision `json:"permissionDecision,omitempty"`
	PermissionDecisionReason string                   `json:"permissionDecisionReason,omitempty"`
	UpdatedInput             any                      `json:"updatedInput,omitempty"`
	AdditionalContext        string                   `json:"additionalContext,omitempty"`
}

// NativePreToolUseOutput is the stdout JSON emitted by evertrace-hook for Codex/Pi PreToolUse.
type NativePreToolUseOutput struct {
	HookSpecificOutput NativeHookSpecificOutput `json:"hookSpecificOutput"`
}

// ToJSON encodes NativePreToolUseOutput as compact JSON without HTML escaping.
func (o NativePreToolUseOutput) ToJSON() ([]byte, error) {
	if o.HookSpecificOutput.HookEventName != EventPreToolUse {
		return nil, ErrInvalidCall
	}
	return marshalCompactNoEscapeHTML(o)
}

// RenderPreToolUseUpdatedInput renders a Codex/Pi PreToolUse rewrite response.
func RenderPreToolUseUpdatedInput(updated any) ([]byte, error) {
	return NativePreToolUseOutput{
		HookSpecificOutput: NativeHookSpecificOutput{
			HookEventName:      EventPreToolUse,
			PermissionDecision: DecisionAllow,
			UpdatedInput:       updated,
		},
	}.ToJSON()
}

// RenderRecallCueContext renders the fixed Codex PreToolUse recall cue JSON.
func RenderRecallCueContext() ([]byte, error) {
	return NativePreToolUseOutput{
		HookSpecificOutput: NativeHookSpecificOutput{
			HookEventName:     EventPreToolUse,
			AdditionalContext: RecallCueMessage,
		},
	}.ToJSON()
}

// ValidRef validates standard ASCII identifiers `[A-Za-z0-9-_:.]` within 1..=256 bytes.
func ValidRef(value string) bool {
	if value == "" || len(value) > 256 {
		return false
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		isAlnum := (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
		if !isAlnum && b != '-' && b != '_' && b != ':' && b != '.' {
			return false
		}
	}
	return true
}

// ValidToolRef validates tool call IDs permitting `[A-Za-z0-9-_:. /|+=]` (without spaces)
// within 1..=256 bytes to support Pi nested codemode tool IDs such as `call_1|fc_2+x=/0`.
func ValidToolRef(value string) bool {
	if value == "" || len(value) > 256 {
		return false
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		isAlnum := (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
		if !isAlnum && b != '-' && b != '_' && b != ':' && b != '.' && b != '/' && b != '|' && b != '+' && b != '=' {
			return false
		}
	}
	return true
}

// HookPayloadRoute classifies hook stdin payloads in a single zero-DOM scan.
type HookPayloadRoute uint8

const (
	RouteFallback HookPayloadRoute = iota
	RouteAgy
	RouteCaptureInput
	RouteNativeMCPPreToolUse
	RouteNativeToolUse
	RouteNativeSubmission
	RouteNativeSessionStart
	RouteNativeStop
)

type nativeEventRoute uint8

const (
	nativeEventNone nativeEventRoute = iota
	nativeEventPreToolUse
	nativeEventPostToolUse
	nativeEventSubmission
	nativeEventSessionStart
	nativeEventStop
	nativeEventOther
)

// ProbeHookPayloadRoute determines the fast-path route for hook stdin bytes
// without allocating a JSON DOM, matching evertrace-hook/src/main.rs:106-176.
func ProbeHookPayloadRoute(data []byte) HookPayloadRoute {
	var (
		hasAgyMarker        bool
		hasInputVersion     bool
		nativeEvent         nativeEventRoute
		toolNameIsEvertrace bool
	)
	outcome := jsonscan.ScanTopLevelObject(data, func(keySpan jsonscan.RawStr, buf []byte, pos *int) jsonscan.FieldStep {
		if keySpan.Escaped {
			return jsonscan.StepAbort
		}
		key := string(keySpan.RawSlice(buf))
		switch key {
		case "hookEventName", "conversationId", "toolCall":
			hasAgyMarker = true
		case "input_version":
			hasInputVersion = true
		case "hook_event_name":
			if *pos < len(buf) && buf[*pos] == '"' {
				vSpan, ok := jsonscan.ScanJSONString(buf, pos)
				if !ok || vSpan.Escaped {
					return jsonscan.StepAbort
				}
				switch string(vSpan.RawSlice(buf)) {
				case "PreToolUse":
					nativeEvent = nativeEventPreToolUse
				case "PostToolUse":
					nativeEvent = nativeEventPostToolUse
				case "UserPromptSubmit":
					nativeEvent = nativeEventSubmission
				case "SessionStart":
					nativeEvent = nativeEventSessionStart
				case "Stop":
					nativeEvent = nativeEventStop
				default:
					nativeEvent = nativeEventOther
				}
				return jsonscan.StepContinue
			}
			nativeEvent = nativeEventOther
		case "tool_name":
			if *pos < len(buf) && buf[*pos] == '"' {
				vSpan, ok := jsonscan.ScanJSONString(buf, pos)
				if !ok || vSpan.Escaped {
					return jsonscan.StepAbort
				}
				toolNameIsEvertrace = string(vSpan.RawSlice(buf)) == EvertraceToolName
				return jsonscan.StepContinue
			}
		}
		if jsonscan.SkipJSONValue(buf, pos) {
			return jsonscan.StepContinue
		}
		return jsonscan.StepAbort
	})
	if outcome != jsonscan.ScanClosed {
		return RouteFallback
	}
	if hasAgyMarker {
		return RouteAgy
	}
	if hasInputVersion && nativeEvent == nativeEventNone {
		return RouteCaptureInput
	}
	if !hasInputVersion {
		switch nativeEvent {
		case nativeEventPreToolUse:
			if toolNameIsEvertrace {
				return RouteNativeMCPPreToolUse
			}
			return RouteNativeToolUse
		case nativeEventPostToolUse:
			return RouteNativeToolUse
		case nativeEventSubmission:
			return RouteNativeSubmission
		case nativeEventSessionStart:
			return RouteNativeSessionStart
		case nativeEventStop:
			return RouteNativeStop
		}
	}
	return RouteFallback
}

// OversizedNativeFields holds top-level fields salvaged from a truncated (>1 MiB)
// native hook payload without building a DOM.
type OversizedNativeFields struct {
	HasInputVersion bool
	HostKind        NativeHostKind
	HasHostKind     bool
	HookEventName   string
	SessionID       string
	TranscriptPath  *string
	AgentID         *string
	Cwd             string
	ToolName        string
	Source          string
}

// ProbeOversizedNativeFields extracts key top-level routing fields from an
// oversized/truncated native hook payload, matching evertrace-hook/src/main.rs:222-272.
func ProbeOversizedNativeFields(data []byte) (OversizedNativeFields, bool) {
	var f OversizedNativeFields
	outcome := jsonscan.ScanTopLevelObject(data, func(keySpan jsonscan.RawStr, buf []byte, pos *int) jsonscan.FieldStep {
		key, ok := jsonscan.DecodeString(buf, keySpan)
		if !ok {
			if *pos >= len(buf) {
				return jsonscan.StepStop
			}
			return jsonscan.StepAbort
		}
		switch key {
		case "input_version":
			f.HasInputVersion = true
			return jsonscan.StepStop
		case "host_kind":
			val, isNull, ok := jsonscan.ScanOptStringField(buf, pos)
			if !ok || isNull {
				return jsonscan.StepAbort
			}
			hk := NativeHostKind(val)
			if !hk.Valid() {
				return jsonscan.StepAbort
			}
			f.HostKind = hk
			f.HasHostKind = true
			return jsonscan.StepContinue
		case "hook_event_name":
			return scanReqStringInto(buf, pos, &f.HookEventName)
		case "session_id":
			return scanReqStringInto(buf, pos, &f.SessionID)
		case "transcript_path":
			val, isNull, ok := jsonscan.ScanOptStringField(buf, pos)
			if !ok {
				return jsonscan.StepAbort
			}
			if isNull {
				f.TranscriptPath = nil
			} else {
				v := val
				f.TranscriptPath = &v
			}
			return jsonscan.StepContinue
		case "agent_id":
			val, isNull, ok := jsonscan.ScanOptStringField(buf, pos)
			if !ok {
				return jsonscan.SkipFieldValue(buf, pos)
			}
			if isNull {
				f.AgentID = nil
			} else {
				v := val
				f.AgentID = &v
			}
			return jsonscan.StepContinue
		case "cwd":
			return scanReqStringInto(buf, pos, &f.Cwd)
		case "tool_name":
			return scanReqStringInto(buf, pos, &f.ToolName)
		case "source":
			return scanReqStringInto(buf, pos, &f.Source)
		default:
			return jsonscan.SkipFieldValue(buf, pos)
		}
	})
	if outcome == jsonscan.ScanMalformed {
		return OversizedNativeFields{}, false
	}
	return f, true
}

func scanReqStringInto(buf []byte, pos *int, dst *string) jsonscan.FieldStep {
	val, isNull, ok := jsonscan.ScanOptStringField(buf, pos)
	if !ok || isNull {
		return jsonscan.StepAbort
	}
	*dst = val
	return jsonscan.StepContinue
}
