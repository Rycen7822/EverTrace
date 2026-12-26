package agy

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"evertrace/edge/jsonscan"
	"evertrace/edge/wire"
)

const (
	maxIDBytes    = 256
	maxModelBytes = 512
	maxPathBytes  = 4096
)

var (
	ErrNotAgyEvent         = errors.New("agy: not an AGY hook event")
	ErrInvalidJSON         = errors.New("agy: invalid JSON")
	ErrUnsupportedEvent    = errors.New("agy: unsupported hook event")
	ErrInvalidField        = errors.New("agy: invalid hook field")
	ErrInvalidMCPArguments = errors.New("agy: invalid EverTrace MCP arguments")
	ErrOversize            = errors.New("agy: hook input exceeds size limit")
)

type HookEventKind string

const (
	EventSessionStart   HookEventKind = "SessionStart"
	EventPreToolUse     HookEventKind = "PreToolUse"
	EventPostToolUse    HookEventKind = "PostToolUse"
	EventPreInvocation  HookEventKind = "PreInvocation"
	EventPostInvocation HookEventKind = "PostInvocation"
	EventStop           HookEventKind = "Stop"
)

type HookCommon struct {
	HookEventName         string
	ConversationID        string
	RootConversationID    string
	Cwd                   string
	WorkspacePaths        []string
	TranscriptPath        string
	ArtifactDirectoryPath string
	ModelName             string
	LastUserInput         string
}

// CanonicalTranscriptPath returns the sibling `transcript.jsonl` path when
// TranscriptPath matches AGY's brain layout, falling back to raw TranscriptPath.
func (c HookCommon) CanonicalTranscriptPath() string {
	if c.TranscriptPath == "" {
		return ""
	}
	if canonical, err := CanonicalTranscriptPath(c.TranscriptPath); err == nil {
		return canonical
	}
	return c.TranscriptPath
}

func (c HookCommon) EffectiveModel() string {
	if c.ModelName != "" {
		return c.ModelName
	}
	return "unknown"
}

func (c HookCommon) HasParentSession() *bool {
	if c.RootConversationID == "" {
		return nil
	}
	isChild := c.RootConversationID != c.ConversationID
	return &isChild
}

type ToolCall struct {
	ID   string          `json:"id"`
	Name string          `json:"name"`
	Args json.RawMessage `json:"args"`
}

type EvertraceCallMode uint8

const (
	CallModeLazy EvertraceCallMode = iota + 1
	CallModeEager
)

type EvertraceCall struct {
	Mode       EvertraceCallMode
	ServerName string
	Call       wire.CanonicalBindingCall
}

type HookEvent struct {
	Kind   HookEventKind
	Common HookCommon

	ToolCall *ToolCall
	StepIdx  uint64
	Result   string

	InvocationNum   uint64
	InitialNumSteps uint64
	FinalNumSteps   uint64

	ExecutionNum       uint64
	TerminationReason  string
	FullyIdle          bool
	ContinuationActive bool

	Error string
}

// ToNativeToolUse converts AGY PreToolUse/PostToolUse into wire.NativeToolUse,
// preserving raw transcriptPath (e.g. transcript_full.jsonl) and mapping stepIdx to "step-<idx>".
func (e *HookEvent) ToNativeToolUse() (*wire.NativeToolUse, bool) {
	if e == nil || e.ToolCall == nil {
		return nil, false
	}
	var (
		ev           wire.NativeToolUseEvent
		toolResponse json.RawMessage
		hasResp      bool
	)
	switch e.Kind {
	case EventPreToolUse:
		ev = wire.EventPreToolUse
	case EventPostToolUse:
		ev = wire.EventPostToolUse
		hasResp = true
		var errVal any
		if e.Error != "" {
			errVal = e.Error
		}
		respBytes, err := jsonscan.MarshalCompactNoEscape(map[string]any{"error": errVal})
		if err != nil {
			return nil, false
		}
		toolResponse = respBytes
	default:
		return nil, false
	}
	var tp *string
	if e.Common.TranscriptPath != "" {
		v := e.Common.TranscriptPath
		tp = &v
	}
	args := e.ToolCall.Args
	if len(args) == 0 {
		args = json.RawMessage("null")
	}
	return &wire.NativeToolUse{
		HostKind: wire.HostAgy, Cwd: e.Common.Cwd, HookEventName: ev,
		Model: e.Common.EffectiveModel(), PermissionMode: wire.PermissionDefault,
		SessionID: e.Common.ConversationID, ToolInput: append(json.RawMessage(nil), args...),
		ToolResponse: toolResponse, HasToolResponse: hasResp, ToolName: e.ToolCall.Name,
		ToolUseID: e.ToolCall.ID, TranscriptPath: tp, TurnID: fmt.Sprintf("step-%d", e.StepIdx),
	}, true
}

func IsEvertraceServerName(serverName string) bool {
	return serverName == MCPServerName || serverName == PluginName || serverName == MCPServerNameAlt
}

func EagerEvertraceServerName(toolName string) (string, bool) {
	rest, ok := strings.CutPrefix(toolName, "mcp_")
	if !ok {
		return "", false
	}
	server, ok := strings.CutSuffix(rest, "_evertrace")
	if !ok || !IsEvertraceServerName(server) {
		return "", false
	}
	return server, true
}

type lazyCallWire struct {
	ServerName agyReqStr  `json:"ServerName"`
	ToolName   agyReqStr  `json:"ToolName"`
	Arguments  rawPresent `json:"Arguments"`
}

func decodeLazyCall(args json.RawMessage) (lazyCallWire, bool) {
	trimmed := bytes.TrimSpace(args)
	if len(trimmed) == 0 || trimmed[0] != '{' || !utf8.Valid(trimmed) {
		return lazyCallWire{}, false
	}
	var w lazyCallWire
	if err := jsonv2.Unmarshal(trimmed, &w, agyDecodeOpts); err != nil {
		return lazyCallWire{}, false
	}
	if !w.ServerName.set || !IsEvertraceServerName(w.ServerName.val) || !w.ToolName.set || w.ToolName.val != "evertrace" {
		return lazyCallWire{}, false
	}
	return w, true
}

func IsEvertraceMCPToolCall(toolName string, toolArgs json.RawMessage) bool {
	if _, ok := EagerEvertraceServerName(toolName); ok {
		return true
	}
	if toolName == "call_mcp_tool" && len(toolArgs) > 0 {
		_, ok := decodeLazyCall(toolArgs)
		return ok
	}
	return false
}

// ExtractEvertraceCall extracts a validated Lazy/Eager EverTrace MCP call, or (nil, nil) for other tools.
// Per AGY wire format, Eager mode strips optional string/null toolSummary; Lazy mode rejects it inside Arguments.
func (tc ToolCall) ExtractEvertraceCall() (*EvertraceCall, error) {
	if tc.Name == "call_mcp_tool" {
		w, ok := decodeLazyCall(tc.Args)
		if !ok {
			return nil, nil
		}
		if !w.Arguments.set {
			return nil, ErrInvalidMCPArguments
		}
		call, err := parseCanonicalBindingCall(w.Arguments.raw, false)
		if err != nil {
			return nil, err
		}
		return &EvertraceCall{Mode: CallModeLazy, ServerName: w.ServerName.val, Call: call}, nil
	}
	if server, ok := EagerEvertraceServerName(tc.Name); ok {
		call, err := parseCanonicalBindingCall(tc.Args, true)
		if err != nil {
			return nil, err
		}
		return &EvertraceCall{Mode: CallModeEager, ServerName: server, Call: call}, nil
	}
	return nil, nil
}

func parseCanonicalBindingCall(raw json.RawMessage, stripToolSummary bool) (wire.CanonicalBindingCall, error) {
	obj, err := jsonscan.DecodeExactJSONObject(raw)
	if err != nil {
		return wire.CanonicalBindingCall{}, ErrInvalidMCPArguments
	}
	if stripToolSummary {
		if rawSummary, exists := obj["toolSummary"]; exists {
			if _, ok := jsonscan.DecodeJSONOptStringExact(rawSummary); !ok {
				return wire.CanonicalBindingCall{}, ErrInvalidMCPArguments
			}
			delete(obj, "toolSummary")
		}
	}
	cleanedBytes, err := jsonscan.MarshalCompactNoEscape(obj)
	if err != nil {
		return wire.CanonicalBindingCall{}, ErrInvalidMCPArguments
	}
	var call wire.CanonicalBindingCall
	if err := json.Unmarshal(cleanedBytes, &call); err != nil || call.ValidateTransport() != nil {
		return wire.CanonicalBindingCall{}, ErrInvalidMCPArguments
	}
	return call, nil
}

var agyDecodeOpts = jsonv2.JoinOptions(
	json.DefaultOptionsV1(),
	jsonv2.MatchCaseInsensitiveNames(false),
	json.MatchCaseSensitiveDelimiter(false),
	json.ReportErrorsWithLegacySemantics(false),
	jsontext.AllowDuplicateNames(true),
	jsontext.AllowInvalidUTF8(false),
)

type rawPresent struct {
	raw json.RawMessage
	set bool
}

func (r *rawPresent) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	v, err := dec.ReadValue()
	if err != nil {
		return err
	}
	r.raw = append(json.RawMessage(nil), bytes.TrimSpace(v)...)
	r.set = true
	return nil
}

type agyReqStr struct {
	val string
	set bool
}

func (s *agyReqStr) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	tok, err := dec.ReadToken()
	if err != nil || tok.Kind() != '"' {
		return ErrInvalidField
	}
	s.val, s.set = tok.String(), true
	return nil
}

type agyOptStr struct {
	val string
}

func (s *agyOptStr) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	tok, err := dec.ReadToken()
	if err != nil {
		return ErrInvalidField
	}
	switch tok.Kind() {
	case 'n':
		s.val = ""
	case '"':
		s.val = tok.String()
	default:
		return ErrInvalidField
	}
	return nil
}

type agyU64 uint64

func (u *agyU64) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	v, err := dec.ReadValue()
	if err != nil {
		return ErrInvalidField
	}
	trimmed := bytes.TrimSpace(v)
	if len(trimmed) == 0 {
		return ErrInvalidField
	}
	for _, b := range trimmed {
		if b < '0' || b > '9' {
			return ErrInvalidField
		}
	}
	n, err := strconv.ParseUint(string(trimmed), 10, 64)
	if err != nil {
		return ErrInvalidField
	}
	*u = agyU64(n)
	return nil
}

type agyBool bool

func (b *agyBool) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	tok, err := dec.ReadToken()
	if err != nil || (tok.Kind() != 't' && tok.Kind() != 'f') {
		return ErrInvalidField
	}
	*b = agyBool(tok.Bool())
	return nil
}

type agyStrSlice []string

func (s *agyStrSlice) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	tok, err := dec.ReadToken()
	if err != nil || tok.Kind() != '[' {
		return ErrInvalidField
	}
	out := make([]string, 0)
	for dec.PeekKind() != ']' {
		it, err := dec.ReadToken()
		if err != nil || it.Kind() != '"' {
			return ErrInvalidField
		}
		out = append(out, it.String())
	}
	if _, err := dec.ReadToken(); err != nil {
		return ErrInvalidField
	}
	*s = out
	return nil
}

type agyToolCallWire struct {
	ID   agyReqStr  `json:"id"`
	Name agyReqStr  `json:"name"`
	Args rawPresent `json:"args"`
}

func (w *agyToolCallWire) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if dec.PeekKind() != '{' {
		return ErrInvalidField
	}
	type alias agyToolCallWire
	var a alias
	if err := jsonv2.UnmarshalDecode(dec, &a, agyDecodeOpts); err != nil {
		return ErrInvalidField
	}
	*w = agyToolCallWire(a)
	return nil
}

func (w *agyToolCallWire) toToolCall() (*ToolCall, error) {
	if w == nil || !w.ID.set || !wire.ValidToolRef(w.ID.val) || !w.Name.set || !wire.ValidBoundedText(w.Name.val, maxIDBytes) {
		return nil, ErrInvalidField
	}
	args := json.RawMessage("null")
	if w.Args.set {
		args = w.Args.raw
	}
	return &ToolCall{ID: w.ID.val, Name: w.Name.val, Args: args}, nil
}

func ParseHookInput(data []byte) (*HookEvent, error) {
	if len(data) > wire.MaxCaptureHookInput {
		return nil, ErrOversize
	}
	if !utf8.Valid(data) {
		return nil, ErrInvalidJSON
	}
	dec := jsontext.NewDecoder(bytes.NewReader(data), jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(false))
	val, err := dec.ReadValue()
	if err != nil {
		return nil, ErrInvalidJSON
	}
	trimmed := append([]byte(nil), bytes.TrimSpace(val)...)
	if len(trimmed) == 0 {
		return nil, ErrInvalidJSON
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, ErrInvalidJSON
	}
	if trimmed[0] != '{' {
		return nil, ErrNotAgyEvent
	}

	var probe struct {
		HookEventName rawPresent `json:"hookEventName"`
		ConvID        rawPresent `json:"conversationId"`
		ToolCall      rawPresent `json:"toolCall"`
		Foreign1      rawPresent `json:"hook_event_name"`
		Foreign2      rawPresent `json:"event_kind"`
		Foreign3      rawPresent `json:"tool_name"`
		Foreign4      rawPresent `json:"tool_input"`
		Foreign5      rawPresent `json:"session_id"`
	}
	if err := jsonv2.Unmarshal(trimmed, &probe, agyDecodeOpts); err != nil {
		return nil, ErrInvalidJSON
	}
	hasExplicitEvent := probe.HookEventName.set && len(probe.HookEventName.raw) >= 2 && probe.HookEventName.raw[0] == '"'
	hasForeign := probe.Foreign1.set || probe.Foreign2.set || probe.Foreign3.set || probe.Foreign4.set || probe.Foreign5.set
	if !hasExplicitEvent && hasForeign {
		return nil, ErrNotAgyEvent
	}
	if !probe.HookEventName.set && !(probe.ConvID.set && probe.ToolCall.set) {
		return nil, ErrNotAgyEvent
	}

	var cw struct {
		HookEventName         agyReqStr   `json:"hookEventName"`
		ConversationID        agyReqStr   `json:"conversationId"`
		RootConversationID    agyOptStr   `json:"rootConversationId"`
		Cwd                   agyReqStr   `json:"cwd"`
		WorkspacePaths        agyStrSlice `json:"workspacePaths"`
		TranscriptPath        agyOptStr   `json:"transcriptPath"`
		ArtifactDirectoryPath agyOptStr   `json:"artifactDirectoryPath"`
		ModelName             agyOptStr   `json:"modelName"`
		LastUserInput         agyOptStr   `json:"lastUserInput"`
	}
	if err := jsonv2.Unmarshal(trimmed, &cw, agyDecodeOpts); err != nil {
		return nil, ErrInvalidField
	}
	normCwd, ok := wire.NormalizeLexicalAbsolute(cw.Cwd.val)
	if !cw.HookEventName.set || !cw.ConversationID.set || !wire.ValidRef(cw.ConversationID.val) || !cw.Cwd.set || !ok {
		return nil, ErrInvalidField
	}
	if (cw.RootConversationID.val != "" && !wire.ValidRef(cw.RootConversationID.val)) ||
		(cw.TranscriptPath.val != "" && !wire.ValidBoundedText(cw.TranscriptPath.val, maxPathBytes)) ||
		(cw.ArtifactDirectoryPath.val != "" && !wire.ValidBoundedText(cw.ArtifactDirectoryPath.val, maxPathBytes)) ||
		(cw.ModelName.val != "" && !wire.ValidBoundedText(cw.ModelName.val, maxModelBytes)) {
		return nil, ErrInvalidField
	}
	common := HookCommon{
		HookEventName: cw.HookEventName.val, ConversationID: cw.ConversationID.val,
		RootConversationID: cw.RootConversationID.val, Cwd: normCwd, WorkspacePaths: cw.WorkspacePaths,
		TranscriptPath: cw.TranscriptPath.val, ArtifactDirectoryPath: cw.ArtifactDirectoryPath.val,
		ModelName: cw.ModelName.val, LastUserInput: cw.LastUserInput.val,
	}

	switch HookEventKind(common.HookEventName) {
	case EventSessionStart:
		return &HookEvent{Kind: EventSessionStart, Common: common}, nil
	case EventPreToolUse:
		var ev struct {
			ToolCall *agyToolCallWire `json:"toolCall"`
			StepIdx  agyU64           `json:"stepIdx"`
		}
		if err := jsonv2.Unmarshal(trimmed, &ev, agyDecodeOpts); err != nil {
			return nil, ErrInvalidField
		}
		tc, err := ev.ToolCall.toToolCall()
		if err != nil {
			return nil, err
		}
		return &HookEvent{Kind: EventPreToolUse, Common: common, ToolCall: tc, StepIdx: uint64(ev.StepIdx)}, nil
	case EventPostToolUse:
		var ev struct {
			ToolCall *agyToolCallWire `json:"toolCall"`
			StepIdx  agyU64           `json:"stepIdx"`
			Error    agyOptStr        `json:"error"`
			Result   agyOptStr        `json:"result"`
		}
		if err := jsonv2.Unmarshal(trimmed, &ev, agyDecodeOpts); err != nil {
			return nil, ErrInvalidField
		}
		tc, err := ev.ToolCall.toToolCall()
		if err != nil {
			return nil, err
		}
		return &HookEvent{
			Kind: EventPostToolUse, Common: common, ToolCall: tc,
			StepIdx: uint64(ev.StepIdx), Error: ev.Error.val, Result: ev.Result.val,
		}, nil
	case EventPreInvocation:
		var ev struct {
			InvocationNum   agyU64 `json:"invocationNum"`
			InitialNumSteps agyU64 `json:"initialNumSteps"`
		}
		if err := jsonv2.Unmarshal(trimmed, &ev, agyDecodeOpts); err != nil {
			return nil, ErrInvalidField
		}
		return &HookEvent{
			Kind: EventPreInvocation, Common: common,
			InvocationNum: uint64(ev.InvocationNum), InitialNumSteps: uint64(ev.InitialNumSteps),
		}, nil
	case EventPostInvocation:
		var ev struct {
			InvocationNum   agyU64 `json:"invocationNum"`
			InitialNumSteps agyU64 `json:"initialNumSteps"`
			FinalNumSteps   agyU64 `json:"finalNumSteps"`
		}
		if err := jsonv2.Unmarshal(trimmed, &ev, agyDecodeOpts); err != nil {
			return nil, ErrInvalidField
		}
		return &HookEvent{
			Kind: EventPostInvocation, Common: common,
			InvocationNum: uint64(ev.InvocationNum), InitialNumSteps: uint64(ev.InitialNumSteps),
			FinalNumSteps: uint64(ev.FinalNumSteps),
		}, nil
	case EventStop:
		var ev struct {
			ExecutionNum       agyU64    `json:"executionNum"`
			TerminationReason  agyOptStr `json:"terminationReason"`
			FullyIdle          agyBool   `json:"fullyIdle"`
			ContinuationActive agyBool   `json:"continuationActive"`
			Error              agyOptStr `json:"error"`
		}
		if err := jsonv2.Unmarshal(trimmed, &ev, agyDecodeOpts); err != nil {
			return nil, ErrInvalidField
		}
		return &HookEvent{
			Kind: EventStop, Common: common, ExecutionNum: uint64(ev.ExecutionNum),
			TerminationReason: ev.TerminationReason.val, FullyIdle: bool(ev.FullyIdle),
			ContinuationActive: bool(ev.ContinuationActive), Error: ev.Error.val,
		}, nil
	default:
		return nil, ErrUnsupportedEvent
	}
}

type PreToolUseDecision string

const (
	DecisionAllow PreToolUseDecision = "allow"
	DecisionDeny  PreToolUseDecision = "deny"
)

type PreToolUseOutput struct {
	Decision  PreToolUseDecision `json:"decision"`
	Reason    string             `json:"reason,omitempty"`
	Overwrite map[string]any     `json:"overwrite,omitempty"`
}

func DenyOutput(reason string) PreToolUseOutput {
	return PreToolUseOutput{Decision: DecisionDeny, Reason: reason}
}

// AllowWithBoundWorkspace returns an AGY allow response using AGY's shallow-merge overwrite:
// Lazy call_mcp_tool replaces the entire "Arguments" object; Eager mode overwrites only "workspace".
func AllowWithBoundWorkspace(call *EvertraceCall, issuedWorkspace string) (PreToolUseOutput, error) {
	if call == nil {
		return PreToolUseOutput{}, ErrInvalidMCPArguments
	}
	bound, err := wire.ValidatedBoundWorkspace(call.Call, issuedWorkspace)
	if err != nil {
		return PreToolUseOutput{}, ErrInvalidMCPArguments
	}
	overwrite := make(map[string]any, 1)
	switch call.Mode {
	case CallModeLazy:
		rewritten := call.Call
		rewritten.Workspace = bound
		if rewritten.Refs == nil {
			rewritten.Refs = []string{}
		}
		overwrite["Arguments"] = rewritten
	case CallModeEager:
		overwrite["workspace"] = bound
	default:
		return PreToolUseOutput{}, ErrInvalidMCPArguments
	}
	return PreToolUseOutput{Decision: DecisionAllow, Overwrite: overwrite}, nil
}

func (o PreToolUseOutput) ToJSON() ([]byte, error) {
	out, err := jsonscan.MarshalCompactNoEscape(o)
	if err != nil {
		return nil, ErrInvalidJSON
	}
	return out, nil
}

func RenderEmptyOutput() []byte { return []byte("{}") }

// RenderStopOutput returns `{"decision":""}` (AGY Stop MUST NOT emit `{}`).
func RenderStopOutput() []byte { return []byte(`{"decision":""}`) }

// RenderFallbackOutput inspects a <=1 MiB prefix of a malformed or oversized AGY payload
// and returns the fail-open AGY JSON response when AGY markers are detected.
func RenderFallbackOutput(data []byte) ([]byte, bool) {
	var (
		hasForeign   bool
		hasHookEvent bool
		hookEvent    string
		hasToolCall  bool
		hasResultErr bool
		hasAgyMarker bool
	)
	jsonscan.ScanTopLevelObject(data, func(keySpan jsonscan.RawStr, buf []byte, pos *int) jsonscan.FieldStep {
		key, ok := jsonscan.DecodeStringBounded(buf, keySpan, 64)
		if !ok {
			return jsonscan.SkipFieldValue(buf, pos)
		}
		switch key {
		case "hook_event_name", "event_kind", "tool_name", "tool_input", "session_id":
			hasForeign = true
		case "hookEventName":
			hasHookEvent = true
			if *pos < len(buf) && buf[*pos] == '"' {
				if vSpan, ok := jsonscan.ScanJSONString(buf, pos); ok {
					if v, ok := jsonscan.DecodeStringBounded(buf, vSpan, 64); ok {
						hookEvent = v
					}
					return jsonscan.StepContinue
				}
				return jsonscan.StepStop
			}
		case "toolCall":
			if *pos < len(buf) && buf[*pos] == '{' {
				hasToolCall = true
			}
		case "result", "error":
			hasResultErr = true
		case "conversationId", "artifactDirectoryPath", "executionNum", "terminationReason":
			hasAgyMarker = true
		}
		return jsonscan.SkipFieldValue(buf, pos)
	})
	if hookEvent != "" {
		switch hookEvent {
		case "PreToolUse":
			return []byte(`{"decision":"allow"}`), true
		case "Stop":
			return RenderStopOutput(), true
		default:
			return RenderEmptyOutput(), true
		}
	}
	if hasForeign {
		return nil, false
	}
	if hasToolCall {
		if hasResultErr {
			return RenderEmptyOutput(), true
		}
		return []byte(`{"decision":"allow"}`), true
	}
	if hasHookEvent || hasAgyMarker {
		return RenderEmptyOutput(), true
	}
	return nil, false
}
