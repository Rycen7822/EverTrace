package codex

import (
	"bytes"
	"encoding/json"
	"io"
	"path/filepath"

	"evertrace/internal/hostwire/jsonscan"
)

const (
	// CaptureHookInputVersion matches Rust CAPTURE_HOOK_INPUT_VERSION.
	CaptureHookInputVersion uint16 = 5

	// MaxCaptureHookInput is the 1 MiB hook stdin cap.
	MaxCaptureHookInput = 1_048_576

	// MaxOversizedScanBytes caps bounded-memory streaming scan when stdin exceeds
	// MaxCaptureHookInput so large payloads (e.g. >1 MiB tool_input preceding
	// tool_name) are accurately classified without OOM or unbounded reads.
	MaxOversizedScanBytes int64 = 32 << 20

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

type nativeCommonFields struct {
	hostKind       NativeHostKind
	cwd            string
	hookEventName  string
	model          string
	permissionMode NativePermissionMode
	sessionID      string
	transcriptPath *string
}

func takeRequiredString(fields map[string]json.RawMessage, key string) (string, bool) {
	raw, exists := fields[key]
	if !exists {
		return "", false
	}
	delete(fields, key)
	return jsonscan.DecodeJSONStringExact(raw)
}

func takeOptionalString(fields map[string]json.RawMessage, key string) (*string, bool) {
	raw, exists := fields[key]
	if !exists {
		return nil, true
	}
	delete(fields, key)
	return jsonscan.DecodeJSONOptStringExact(raw)
}

func takeOptionalAgentFields(fields map[string]json.RawMessage) (*string, *string, bool) {
	agentID, ok := takeOptionalString(fields, "agent_id")
	if !ok {
		return nil, nil, false
	}
	agentType, ok := takeOptionalString(fields, "agent_type")
	if !ok {
		return nil, nil, false
	}
	return agentID, agentType, true
}

func parseNativeCommon(data []byte) (nativeCommonFields, map[string]json.RawMessage, error) {
	fields, err := jsonscan.DecodeUniqueJSONObject(data)
	if err != nil {
		return nativeCommonFields{}, nil, ErrInvalidCall
	}
	c := nativeCommonFields{hostKind: HostCodex}
	if raw, exists := fields["host_kind"]; exists {
		delete(fields, "host_kind")
		s, ok := jsonscan.DecodeJSONStringExact(raw)
		if !ok || !NativeHostKind(s).Valid() {
			return nativeCommonFields{}, nil, ErrInvalidCall
		}
		c.hostKind = NativeHostKind(s)
	}
	var ok bool
	if c.cwd, ok = takeRequiredString(fields, "cwd"); !ok {
		return nativeCommonFields{}, nil, ErrInvalidCall
	}
	if c.hookEventName, ok = takeRequiredString(fields, "hook_event_name"); !ok {
		return nativeCommonFields{}, nil, ErrInvalidCall
	}
	if c.model, ok = takeRequiredString(fields, "model"); !ok {
		return nativeCommonFields{}, nil, ErrInvalidCall
	}
	permStr, ok := takeRequiredString(fields, "permission_mode")
	if !ok || !NativePermissionMode(permStr).Valid() {
		return nativeCommonFields{}, nil, ErrInvalidCall
	}
	c.permissionMode = NativePermissionMode(permStr)
	if c.sessionID, ok = takeRequiredString(fields, "session_id"); !ok {
		return nativeCommonFields{}, nil, ErrInvalidCall
	}
	if c.transcriptPath, ok = takeOptionalString(fields, "transcript_path"); !ok {
		return nativeCommonFields{}, nil, ErrInvalidCall
	}
	return c, fields, nil
}

// ParseNativeToolUse strictly parses a NativeToolUse JSON envelope, enforcing
// exact field names, unknown/duplicate field rejection, and the strict
// `tool_response` presence invariant.
func ParseNativeToolUse(data []byte) (*NativeToolUse, error) {
	common, fields, err := parseNativeCommon(data)
	if err != nil {
		return nil, ErrInvalidCall
	}
	ev := NativeToolUseEvent(common.hookEventName)
	if ev != EventPreToolUse && ev != EventPostToolUse {
		return nil, ErrInvalidCall
	}
	rawInput, hasInput := fields["tool_input"]
	if !hasInput {
		return nil, ErrInvalidCall
	}
	delete(fields, "tool_input")

	out := &NativeToolUse{
		HostKind:       common.hostKind,
		Cwd:            common.cwd,
		HookEventName:  ev,
		Model:          common.model,
		PermissionMode: common.permissionMode,
		SessionID:      common.sessionID,
		ToolInput:      append(json.RawMessage(nil), bytes.TrimSpace(rawInput)...),
		TranscriptPath: common.transcriptPath,
	}
	if rawResp, hasResp := fields["tool_response"]; hasResp {
		delete(fields, "tool_response")
		out.ToolResponse = append(json.RawMessage(nil), bytes.TrimSpace(rawResp)...)
		out.HasToolResponse = true
	}
	var ok bool
	if out.ToolName, ok = takeRequiredString(fields, "tool_name"); !ok {
		return nil, ErrInvalidCall
	}
	if out.ToolUseID, ok = takeRequiredString(fields, "tool_use_id"); !ok {
		return nil, ErrInvalidCall
	}
	if out.TurnID, ok = takeRequiredString(fields, "turn_id"); !ok {
		return nil, ErrInvalidCall
	}
	if out.AgentID, out.AgentType, ok = takeOptionalAgentFields(fields); !ok {
		return nil, ErrInvalidCall
	}
	if len(fields) != 0 || (out.HookEventName == EventPostToolUse) != out.HasToolResponse {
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
	return jsonscan.MarshalCompactNoEscape(wire{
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
	if !ValidBoundedText(n.ToolUseID, 512) {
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
	common, fields, err := parseNativeCommon(data)
	if err != nil {
		return nil, ErrInvalidCall
	}
	source, ok := takeRequiredString(fields, "source")
	if !ok || len(fields) != 0 {
		return nil, ErrInvalidCall
	}
	out := &NativeSessionStart{
		HostKind:       common.hostKind,
		Cwd:            common.cwd,
		HookEventName:  common.hookEventName,
		Model:          common.model,
		PermissionMode: common.permissionMode,
		SessionID:      common.sessionID,
		Source:         source,
		TranscriptPath: common.transcriptPath,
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
		!ValidBoundedText(s.Model, 512) ||
		!ValidBoundedText(s.SessionID, 512) ||
		(s.TranscriptPath != nil && !ValidBoundedText(*s.TranscriptPath, MaxPathBytes)) {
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
	common, fields, err := parseNativeCommon(data)
	if err != nil || common.hookEventName != "UserPromptSubmit" {
		return nil, ErrInvalidCall
	}
	turnID, ok := takeRequiredString(fields, "turn_id")
	if !ok {
		return nil, ErrInvalidCall
	}
	prompt, ok := takeRequiredString(fields, "prompt")
	if !ok {
		return nil, ErrInvalidCall
	}
	agentID, agentType, ok := takeOptionalAgentFields(fields)
	if !ok || len(fields) != 0 {
		return nil, ErrInvalidCall
	}
	out := &NativeInputSubmission{
		HostKind:       common.hostKind,
		Cwd:            common.cwd,
		HookEventName:  common.hookEventName,
		Model:          common.model,
		PermissionMode: common.permissionMode,
		SessionID:      common.sessionID,
		TurnID:         turnID,
		TranscriptPath: common.transcriptPath,
		AgentID:        agentID,
		AgentType:      agentType,
		Prompt:         prompt,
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
	common, fields, err := parseNativeCommon(data)
	if err != nil {
		return nil, ErrInvalidCall
	}
	turnID, ok := takeOptionalString(fields, "turn_id")
	if !ok {
		return nil, ErrInvalidCall
	}
	reason, ok := takeOptionalString(fields, "reason")
	if !ok || len(fields) != 0 {
		return nil, ErrInvalidCall
	}
	out := &NativeStop{
		HostKind:       common.hostKind,
		Cwd:            common.cwd,
		HookEventName:  common.hookEventName,
		Model:          common.model,
		PermissionMode: common.permissionMode,
		SessionID:      common.sessionID,
		TurnID:         turnID,
		TranscriptPath: common.transcriptPath,
		Reason:         reason,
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
		!ValidBoundedText(s.Model, 512) ||
		!ValidBoundedText(s.SessionID, 512) ||
		(s.TurnID != nil && !ValidBoundedText(*s.TurnID, 512)) ||
		(s.TranscriptPath != nil && !ValidBoundedText(*s.TranscriptPath, MaxPathBytes)) ||
		(s.Reason != nil && !ValidBoundedText(*s.Reason, 128)) {
		return ErrInvalidAnchor
	}
	return nil
}

func validateNativeHostFields(cwd, model, sessionID, turnID string, transcript *string) error {
	if !ValidLexicalAbsolutePath(cwd) ||
		!ValidBoundedText(model, 512) ||
		!ValidBoundedText(sessionID, 512) ||
		!ValidBoundedText(turnID, 512) ||
		(transcript != nil && !ValidBoundedText(*transcript, MaxPathBytes)) {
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
	return jsonscan.MarshalCompactNoEscape(o)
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

// OversizedNativeFields holds top-level fields salvaged from an oversized
// (>1 MiB) or truncated native hook payload without building a DOM.
type OversizedNativeFields struct {
	HasInputVersion   bool
	HostKind          NativeHostKind
	HasHostKind       bool
	HookEventName     string
	HasHookEventName  bool
	HookEventConflict bool
	SawPreToolUse     bool
	SessionID         string
	TranscriptPath    *string
	AgentID           *string
	Cwd               string
	ToolName          string
	HasToolName       bool
	ToolNameConflict  bool
	SawEvertraceTool  bool
	HasToolInput      bool
	HasToolResponse   bool
	Source            string
	Truncated         bool
}

const (
	oversizedMaxSmallFieldRaw = 128
	oversizedMaxIDFieldRaw    = 4096
	oversizedMaxPathFieldRaw  = 32768
	oversizedInvalidSentinel  = "\x00"
)

// OversizedNativeProbe incrementally accumulates top-level routing fields from
// a streaming JSON object scan (jsonscan.ScanTopLevelObjectStream).
//
// When ContinueOnInvalid is false (standalone native scan), invalid native
// field types/values abort scanning immediately and `input_version` stops early.
// When ContinueOnInvalid is true (combined AGY + native scan), invalid native
// fields are marked invalid and skipped so trailing AGY markers in the same
// stream remain observable.
type OversizedNativeProbe struct {
	ContinueOnInvalid bool
	fields            OversizedNativeFields
	invalid           bool
}

// ScanField inspects one top-level JSON field from stream, advancing past its
// value in O(1) memory.
func (p *OversizedNativeProbe) ScanField(
	key string,
	keyTooLong bool,
	stream *jsonscan.TopLevelStream,
) jsonscan.FieldStep {
	if keyTooLong {
		return stream.SkipFieldValue()
	}
	switch key {
	case "input_version":
		p.fields.HasInputVersion = true
		if p.ContinueOnInvalid {
			return stream.SkipFieldValue()
		}
		return jsonscan.StepStop
	case "host_kind":
		c, ok := stream.PeekByte()
		if !ok {
			return jsonscan.StepStop
		}
		if c != '"' {
			return p.failOrSkip(stream)
		}
		val, st := stream.ReadOptString(oversizedMaxSmallFieldRaw)
		switch st {
		case jsonscan.StreamFieldTruncated:
			return jsonscan.StepStop
		case jsonscan.StreamFieldTooLong:
			return p.failOrContinue()
		case jsonscan.StreamFieldString:
			hk := NativeHostKind(val)
			if !hk.Valid() {
				return p.failOrContinue()
			}
			p.fields.HostKind = hk
			p.fields.HasHostKind = true
			return jsonscan.StepContinue
		default:
			return jsonscan.StepAbort
		}
	case "hook_event_name":
		c, ok := stream.PeekByte()
		if !ok {
			return jsonscan.StepStop
		}
		if c != '"' {
			return p.failOrSkip(stream)
		}
		val, st := stream.ReadOptString(oversizedMaxSmallFieldRaw)
		switch st {
		case jsonscan.StreamFieldTruncated:
			return jsonscan.StepStop
		case jsonscan.StreamFieldTooLong:
			return p.failOrContinue()
		case jsonscan.StreamFieldString:
			if val == string(EventPreToolUse) {
				p.fields.SawPreToolUse = true
			}
			if p.fields.HasHookEventName {
				p.fields.HookEventConflict = true
			}
			p.fields.HookEventName = val
			p.fields.HasHookEventName = true
			return jsonscan.StepContinue
		default:
			return jsonscan.StepAbort
		}
	case "session_id":
		return p.scanReqStringInto(stream, oversizedMaxIDFieldRaw, &p.fields.SessionID)
	case "transcript_path":
		return p.scanOptStringInto(stream, oversizedMaxPathFieldRaw, &p.fields.TranscriptPath, true)
	case "agent_id":
		return p.scanOptStringInto(stream, oversizedMaxIDFieldRaw, &p.fields.AgentID, false)
	case "cwd":
		return p.scanReqStringInto(stream, oversizedMaxPathFieldRaw, &p.fields.Cwd)
	case "tool_name":
		c, ok := stream.PeekByte()
		if !ok {
			return jsonscan.StepStop
		}
		if c != '"' {
			return p.failOrSkip(stream)
		}
		val, st := stream.ReadOptString(oversizedMaxIDFieldRaw)
		switch st {
		case jsonscan.StreamFieldTruncated:
			return jsonscan.StepStop
		case jsonscan.StreamFieldTooLong:
			if p.fields.HasToolName {
				p.fields.ToolNameConflict = true
			}
			p.fields.HasToolName = true
			p.fields.ToolName = ""
			return jsonscan.StepContinue
		case jsonscan.StreamFieldString:
			if val == EvertraceToolName {
				p.fields.SawEvertraceTool = true
			}
			if p.fields.HasToolName {
				p.fields.ToolNameConflict = true
			}
			p.fields.HasToolName = true
			p.fields.ToolName = val
			return jsonscan.StepContinue
		default:
			return jsonscan.StepAbort
		}
	case "source":
		return p.scanReqStringInto(stream, oversizedMaxSmallFieldRaw, &p.fields.Source)
	case "tool_input":
		p.fields.HasToolInput = true
		return stream.SkipFieldValue()
	case "tool_response":
		p.fields.HasToolResponse = true
		return stream.SkipFieldValue()
	default:
		return stream.SkipFieldValue()
	}
}

// Fields resolves the probed native fields after ScanTopLevelObjectStream
// completes. Returns (zero, false) if the stream was malformed or any native
// field failed validation.
func (p *OversizedNativeProbe) Fields(outcome jsonscan.ScanOutcome) (OversizedNativeFields, bool) {
	if outcome == jsonscan.ScanMalformed || p.invalid {
		return OversizedNativeFields{}, false
	}
	f := p.fields
	f.Truncated = outcome != jsonscan.ScanClosed
	return f, true
}

func (p *OversizedNativeProbe) failOrSkip(stream *jsonscan.TopLevelStream) jsonscan.FieldStep {
	if !p.ContinueOnInvalid {
		return jsonscan.StepAbort
	}
	p.invalid = true
	return stream.SkipFieldValue()
}

func (p *OversizedNativeProbe) failOrContinue() jsonscan.FieldStep {
	if !p.ContinueOnInvalid {
		return jsonscan.StepAbort
	}
	p.invalid = true
	return jsonscan.StepContinue
}

func (p *OversizedNativeProbe) scanReqStringInto(
	stream *jsonscan.TopLevelStream,
	maxRaw int,
	dst *string,
) jsonscan.FieldStep {
	c, ok := stream.PeekByte()
	if !ok {
		return jsonscan.StepStop
	}
	if c != '"' {
		return p.failOrSkip(stream)
	}
	val, st := stream.ReadOptString(maxRaw)
	switch st {
	case jsonscan.StreamFieldTruncated:
		return jsonscan.StepStop
	case jsonscan.StreamFieldTooLong:
		*dst = ""
		return jsonscan.StepContinue
	case jsonscan.StreamFieldString:
		*dst = val
		return jsonscan.StepContinue
	default:
		return jsonscan.StepAbort
	}
}

func (p *OversizedNativeProbe) scanOptStringInto(
	stream *jsonscan.TopLevelStream,
	maxRaw int,
	dst **string,
	failOnWrongType bool,
) jsonscan.FieldStep {
	c, ok := stream.PeekByte()
	if !ok {
		return jsonscan.StepStop
	}
	if c != '"' && c != 'n' {
		if failOnWrongType {
			return p.failOrSkip(stream)
		}
		return stream.SkipFieldValue()
	}
	val, st := stream.ReadOptString(maxRaw)
	switch st {
	case jsonscan.StreamFieldTruncated:
		return jsonscan.StepStop
	case jsonscan.StreamFieldNull:
		*dst = nil
		return jsonscan.StepContinue
	case jsonscan.StreamFieldTooLong:
		bad := oversizedInvalidSentinel
		*dst = &bad
		return jsonscan.StepContinue
	case jsonscan.StreamFieldString:
		v := val
		*dst = &v
		return jsonscan.StepContinue
	default:
		return jsonscan.StepAbort
	}
}

// ProbeOversizedNativeFields extracts key top-level routing fields from an
// oversized/truncated native hook payload buffer without building a DOM.
func ProbeOversizedNativeFields(data []byte) (OversizedNativeFields, bool) {
	return ProbeOversizedNativeFieldsReader(bytes.NewReader(data), 0)
}

// ProbeOversizedNativeFieldsReader streams key top-level routing fields from an
// oversized native hook payload in O(1) memory, skipping large values such as
// tool_input/tool_response up to maxBytes (unlimited if <= 0) so trailing keys
// like tool_name and transcript_path are recovered regardless of JSON key order.
func ProbeOversizedNativeFieldsReader(r io.Reader, maxBytes int64) (OversizedNativeFields, bool) {
	var probe OversizedNativeProbe
	outcome := jsonscan.ScanTopLevelObjectStream(r, maxBytes, probe.ScanField)
	return probe.Fields(outcome)
}
