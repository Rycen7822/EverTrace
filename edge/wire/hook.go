package wire

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"unicode/utf8"

	"evertrace/edge/jsonscan"
)

const MaxCaptureHookInput = 1_048_576

type NativeHostKind string

const (
	HostCodex NativeHostKind = "codex"
	HostPi    NativeHostKind = "pi"
	HostAgy   NativeHostKind = "agy"
)

func (k NativeHostKind) IsCodex() bool { return k == "" || k == HostCodex }

func (k NativeHostKind) Valid() bool {
	return k == HostCodex || k == HostPi || k == HostAgy
}

type NativePermissionMode string

const (
	PermissionDefault           NativePermissionMode = "default"
	PermissionAcceptEdits       NativePermissionMode = "acceptEdits"
	PermissionPlan              NativePermissionMode = "plan"
	PermissionDontAsk           NativePermissionMode = "dontAsk"
	PermissionBypassPermissions NativePermissionMode = "bypassPermissions"
)

func (m NativePermissionMode) Valid() bool {
	switch m {
	case PermissionDefault, PermissionAcceptEdits, PermissionPlan, PermissionDontAsk, PermissionBypassPermissions:
		return true
	default:
		return false
	}
}

type NativeToolUseEvent string

const (
	EventPreToolUse  NativeToolUseEvent = "PreToolUse"
	EventPostToolUse NativeToolUseEvent = "PostToolUse"
)

// NativeToolUse is a Codex/Pi/AGY PreToolUse or PostToolUse hook envelope.
// PostToolUse requires tool_response (JSON null counts as present; set HasToolResponse); PreToolUse forbids it.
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

var strictWireOpts = jsonv2.JoinOptions(
	json.DefaultOptionsV1(),
	jsonv2.RejectUnknownMembers(true),
	jsonv2.MatchCaseInsensitiveNames(false),
	json.MatchCaseSensitiveDelimiter(false),
	json.ReportErrorsWithLegacySemantics(false),
	jsontext.AllowDuplicateNames(false),
	jsontext.AllowInvalidUTF8(false),
)

func unmarshalStrictWire(data []byte, dst any) error {
	if !utf8.Valid(data) {
		return ErrInvalidCall
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return ErrInvalidCall
	}
	dec := jsontext.NewDecoder(bytes.NewReader(trimmed), jsontext.AllowDuplicateNames(false), jsontext.AllowInvalidUTF8(false))
	if err := jsonv2.UnmarshalDecode(dec, dst, strictWireOpts); err != nil {
		return ErrInvalidCall
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return ErrInvalidCall
	}
	return nil
}

type reqStr struct {
	val string
	set bool
}

func (s *reqStr) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	tok, err := dec.ReadToken()
	if err != nil || tok.Kind() != '"' {
		return ErrInvalidCall
	}
	s.val, s.set = tok.String(), true
	return nil
}

type reqRaw struct {
	val json.RawMessage
	set bool
}

func (r *reqRaw) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	v, err := dec.ReadValue()
	if err != nil {
		return err
	}
	r.val = append(json.RawMessage(nil), bytes.TrimSpace(v)...)
	r.set = true
	return nil
}

type reqStrSlice struct {
	val []string
	set bool
}

func (s *reqStrSlice) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	tok, err := dec.ReadToken()
	if err != nil || tok.Kind() != '[' {
		return ErrInvalidCall
	}
	out := make([]string, 0)
	for dec.PeekKind() != ']' {
		it, err := dec.ReadToken()
		if err != nil || it.Kind() != '"' {
			return ErrInvalidCall
		}
		out = append(out, it.String())
	}
	if _, err := dec.ReadToken(); err != nil {
		return ErrInvalidCall
	}
	s.val, s.set = out, true
	return nil
}

type nativeCommonWire struct {
	HostKind       reqStr  `json:"host_kind"`
	Cwd            reqStr  `json:"cwd"`
	HookEventName  reqStr  `json:"hook_event_name"`
	Model          reqStr  `json:"model"`
	PermissionMode reqStr  `json:"permission_mode"`
	SessionID      reqStr  `json:"session_id"`
	TranscriptPath *string `json:"transcript_path"`
}

func (c nativeCommonWire) resolve() (NativeHostKind, NativePermissionMode, bool) {
	hk := HostCodex
	if c.HostKind.set {
		hk = NativeHostKind(c.HostKind.val)
		if !hk.Valid() {
			return "", "", false
		}
	}
	pm := NativePermissionMode(c.PermissionMode.val)
	if !c.Cwd.set || !c.HookEventName.set || !c.Model.set || !c.PermissionMode.set || !pm.Valid() || !c.SessionID.set {
		return "", "", false
	}
	return hk, pm, true
}

func ParseNativeToolUse(data []byte) (*NativeToolUse, error) {
	var w struct {
		nativeCommonWire
		ToolInput    reqRaw  `json:"tool_input"`
		ToolResponse reqRaw  `json:"tool_response"`
		ToolName     reqStr  `json:"tool_name"`
		ToolUseID    reqStr  `json:"tool_use_id"`
		TurnID       reqStr  `json:"turn_id"`
		AgentID      *string `json:"agent_id"`
		AgentType    *string `json:"agent_type"`
	}
	if err := unmarshalStrictWire(data, &w); err != nil {
		return nil, ErrInvalidCall
	}
	hk, pm, ok := w.resolve()
	if !ok || !w.ToolInput.set || !w.ToolName.set || !w.ToolUseID.set || !w.TurnID.set {
		return nil, ErrInvalidCall
	}
	ev := NativeToolUseEvent(w.HookEventName.val)
	if (ev != EventPreToolUse && ev != EventPostToolUse) || (ev == EventPostToolUse) != w.ToolResponse.set {
		return nil, ErrInvalidCall
	}
	return &NativeToolUse{
		HostKind:        hk,
		Cwd:             w.Cwd.val,
		HookEventName:   ev,
		Model:           w.Model.val,
		PermissionMode:  pm,
		SessionID:       w.SessionID.val,
		ToolInput:       w.ToolInput.val,
		ToolResponse:    w.ToolResponse.val,
		HasToolResponse: w.ToolResponse.set,
		ToolName:        w.ToolName.val,
		ToolUseID:       w.ToolUseID.val,
		TranscriptPath:  w.TranscriptPath,
		TurnID:          w.TurnID.val,
		AgentID:         w.AgentID,
		AgentType:       w.AgentType,
	}, nil
}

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
		HostKind: hk, Cwd: n.Cwd, HookEventName: n.HookEventName, Model: n.Model,
		PermissionMode: n.PermissionMode, SessionID: n.SessionID, ToolInput: ti,
		ToolResponse: tr, ToolName: n.ToolName, ToolUseID: n.ToolUseID,
		TranscriptPath: n.TranscriptPath, TurnID: n.TurnID, AgentID: n.AgentID, AgentType: n.AgentType,
	})
}

func (n *NativeToolUse) TargetsEvertrace() bool {
	return n.HookEventName == EventPreToolUse && n.ToolName == EvertraceToolName
}

func (n *NativeToolUse) ValidateHostFields() error {
	if err := validateNativeHostFields(n.Cwd, n.Model, n.SessionID, n.TurnID, n.TranscriptPath); err != nil {
		return err
	}
	if !ValidBoundedText(n.ToolUseID, 512) {
		return ErrInvalidAnchor
	}
	return nil
}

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

func ParseNativeSessionStart(data []byte) (*NativeSessionStart, error) {
	var w struct {
		nativeCommonWire
		Source reqStr `json:"source"`
	}
	if err := unmarshalStrictWire(data, &w); err != nil {
		return nil, ErrInvalidCall
	}
	hk, pm, ok := w.resolve()
	if !ok || !w.Source.set {
		return nil, ErrInvalidCall
	}
	out := &NativeSessionStart{
		HostKind: hk, Cwd: w.Cwd.val, HookEventName: w.HookEventName.val, Model: w.Model.val,
		PermissionMode: pm, SessionID: w.SessionID.val, Source: w.Source.val, TranscriptPath: w.TranscriptPath,
	}
	if err := out.ValidateHostFields(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *NativeSessionStart) ValidateHostFields() error {
	var validSource bool
	switch s.HostKind {
	case "", HostCodex:
		validSource = s.Source == "startup"
	case HostPi:
		validSource = s.Source == "startup" || s.Source == "new" || s.Source == "resume" || s.Source == "fork" || s.Source == "reload"
	case HostAgy:
		validSource = s.Source == "startup" || s.Source == "new" || s.Source == "resume" || s.Source == "fork"
	}
	if s.HookEventName != "SessionStart" || !validSource ||
		!ValidLexicalAbsolutePath(s.Cwd) || !ValidBoundedText(s.Model, 512) || !ValidBoundedText(s.SessionID, 512) ||
		(s.TranscriptPath != nil && !ValidBoundedText(*s.TranscriptPath, MaxPathBytes)) {
		return ErrInvalidAnchor
	}
	return nil
}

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

func ParseNativeInputSubmission(data []byte) (*NativeInputSubmission, error) {
	var w struct {
		nativeCommonWire
		TurnID    reqStr  `json:"turn_id"`
		Prompt    reqStr  `json:"prompt"`
		AgentID   *string `json:"agent_id"`
		AgentType *string `json:"agent_type"`
	}
	if err := unmarshalStrictWire(data, &w); err != nil {
		return nil, ErrInvalidCall
	}
	hk, pm, ok := w.resolve()
	if !ok || w.HookEventName.val != "UserPromptSubmit" || !w.TurnID.set || !w.Prompt.set {
		return nil, ErrInvalidCall
	}
	out := &NativeInputSubmission{
		HostKind: hk, Cwd: w.Cwd.val, HookEventName: w.HookEventName.val, Model: w.Model.val,
		PermissionMode: pm, SessionID: w.SessionID.val, TurnID: w.TurnID.val,
		TranscriptPath: w.TranscriptPath, AgentID: w.AgentID, AgentType: w.AgentType, Prompt: w.Prompt.val,
	}
	if err := out.ValidateHostFields(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *NativeInputSubmission) ValidateHostFields() error {
	return validateNativeHostFields(s.Cwd, s.Model, s.SessionID, s.TurnID, s.TranscriptPath)
}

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

func ParseNativeStop(data []byte) (*NativeStop, error) {
	var w struct {
		nativeCommonWire
		TurnID *string `json:"turn_id"`
		Reason *string `json:"reason"`
	}
	if err := unmarshalStrictWire(data, &w); err != nil {
		return nil, ErrInvalidCall
	}
	hk, pm, ok := w.resolve()
	if !ok {
		return nil, ErrInvalidCall
	}
	out := &NativeStop{
		HostKind: hk, Cwd: w.Cwd.val, HookEventName: w.HookEventName.val, Model: w.Model.val,
		PermissionMode: pm, SessionID: w.SessionID.val, TurnID: w.TurnID,
		TranscriptPath: w.TranscriptPath, Reason: w.Reason,
	}
	if err := out.ValidateHostFields(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *NativeStop) ValidateHostFields() error {
	if s.HookEventName != "Stop" ||
		!ValidLexicalAbsolutePath(s.Cwd) || !ValidBoundedText(s.Model, 512) || !ValidBoundedText(s.SessionID, 512) ||
		(s.TurnID != nil && !ValidBoundedText(*s.TurnID, 512)) ||
		(s.TranscriptPath != nil && !ValidBoundedText(*s.TranscriptPath, MaxPathBytes)) ||
		(s.Reason != nil && !ValidBoundedText(*s.Reason, 128)) {
		return ErrInvalidAnchor
	}
	return nil
}

func validateNativeHostFields(cwd, model, sessionID, turnID string, transcript *string) error {
	if !ValidLexicalAbsolutePath(cwd) || !ValidBoundedText(model, 512) ||
		!ValidBoundedText(sessionID, 512) || !ValidBoundedText(turnID, 512) ||
		(transcript != nil && !ValidBoundedText(*transcript, MaxPathBytes)) {
		return ErrInvalidAnchor
	}
	return nil
}

type NativePermissionDecision string

const (
	DecisionAllow NativePermissionDecision = "allow"
	DecisionDeny  NativePermissionDecision = "deny"
)

type NativeHookSpecificOutput struct {
	HookEventName            NativeToolUseEvent       `json:"hookEventName"`
	PermissionDecision       NativePermissionDecision `json:"permissionDecision,omitempty"`
	PermissionDecisionReason string                   `json:"permissionDecisionReason,omitempty"`
	UpdatedInput             any                      `json:"updatedInput,omitempty"`
	AdditionalContext        string                   `json:"additionalContext,omitempty"`
}

type NativePreToolUseOutput struct {
	HookSpecificOutput NativeHookSpecificOutput `json:"hookSpecificOutput"`
}

func (o NativePreToolUseOutput) ToJSON() ([]byte, error) {
	if o.HookSpecificOutput.HookEventName != EventPreToolUse {
		return nil, ErrInvalidCall
	}
	return jsonscan.MarshalCompactNoEscape(o)
}

func RenderPreToolUseUpdatedInput(updated any) ([]byte, error) {
	return NativePreToolUseOutput{
		HookSpecificOutput: NativeHookSpecificOutput{
			HookEventName:      EventPreToolUse,
			PermissionDecision: DecisionAllow,
			UpdatedInput:       updated,
		},
	}.ToJSON()
}

func ValidRef(value string) bool {
	if value == "" || len(value) > 256 {
		return false
	}
	for i := range len(value) {
		b := value[i]
		isAlnum := (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
		if !isAlnum && b != '-' && b != '_' && b != ':' && b != '.' {
			return false
		}
	}
	return true
}

// ValidToolRef validates tool call IDs ([A-Za-z0-9-_:.\/|+=], 1..=256 B), permitting Pi nested codemode IDs like "call_1|fc_2+x=/0".
func ValidToolRef(value string) bool {
	if value == "" || len(value) > 256 {
		return false
	}
	for i := range len(value) {
		b := value[i]
		isAlnum := (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
		if !isAlnum && b != '-' && b != '_' && b != ':' && b != '.' && b != '/' && b != '|' && b != '+' && b != '=' {
			return false
		}
	}
	return true
}

type HookPayloadRoute uint8

const (
	RouteFallback HookPayloadRoute = iota
	RouteAgy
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

func ProbeHookPayloadRoute(data []byte) HookPayloadRoute {
	var (
		hasAgyMarker        bool
		nativeEvent         nativeEventRoute
		toolNameIsEvertrace bool
	)
	outcome := jsonscan.ScanTopLevelObject(data, func(keySpan jsonscan.RawStr, buf []byte, pos *int) jsonscan.FieldStep {
		if keySpan.Escaped {
			return jsonscan.StepAbort
		}
		switch string(keySpan.RawSlice(buf)) {
		case "hookEventName", "conversationId", "toolCall":
			hasAgyMarker = true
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
	return RouteFallback
}
