package agy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"evertrace/internal/hostwire/codex"
	"evertrace/internal/hostwire/jsonscan"
)

const (
	maxIDBytes    = 256
	maxModelBytes = 512
	maxPathBytes  = 4096

	// OversizedDenyReason is the fail-closed AGY PreToolUse deny reason for >1 MiB inputs.
	OversizedDenyReason = "Blocked by EverTrace recovery barrier: hook input exceeded size limit."

	// InvalidPreToolUseDenyReason is the fail-closed AGY PreToolUse deny reason for malformed inputs.
	InvalidPreToolUseDenyReason = "Blocked by EverTrace recovery barrier: invalid PreToolUse hook payload."
)

var (
	// ErrNotAgyEvent indicates the JSON payload is not an AGY camelCase envelope
	// (e.g., a Codex/Pi snake_case payload).
	ErrNotAgyEvent         = errors.New("agy: not an AGY hook event")
	ErrInvalidJSON         = errors.New("agy: invalid JSON")
	ErrUnsupportedEvent    = errors.New("agy: unsupported hook event")
	ErrInvalidField        = errors.New("agy: invalid hook field")
	ErrInvalidMCPArguments = errors.New("agy: invalid EverTrace MCP arguments")
	ErrOversize            = errors.New("agy: hook input exceeds size limit")
)

// HookEventKind identifies the parsed AGY camelCase hook lifecycle event.
type HookEventKind string

const (
	EventSessionStart   HookEventKind = "SessionStart"
	EventPreToolUse     HookEventKind = "PreToolUse"
	EventPostToolUse    HookEventKind = "PostToolUse"
	EventPreInvocation  HookEventKind = "PreInvocation"
	EventPostInvocation HookEventKind = "PostInvocation"
	EventStop           HookEventKind = "Stop"
)

// HookCommon holds validated common fields shared across all AGY hook events.
type HookCommon struct {
	HookEventName         string
	ConversationID        string
	RootConversationID    string
	Cwd                   string
	WorkspacePaths        []string
	TranscriptPath        string // exact path reported by AGY (often transcript_full.jsonl)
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

// WitnessTranscriptPath returns the exact transcript path reported by AGY
// (preserving `transcript_full.jsonl`) for witness stat probes.
func (c HookCommon) WitnessTranscriptPath() string {
	return c.TranscriptPath
}

// EffectiveModel returns ModelName or `"unknown"` when absent.
func (c HookCommon) EffectiveModel() string {
	if c.ModelName != "" {
		return c.ModelName
	}
	return "unknown"
}

// HasParentSession returns a pointer to (RootConversationID != ConversationID)
// when RootConversationID is present, or nil when absent.
func (c HookCommon) HasParentSession() *bool {
	if c.RootConversationID == "" {
		return nil
	}
	isChild := c.RootConversationID != c.ConversationID
	return &isChild
}

// ToolCall represents AGY's camelCase `toolCall` object.
type ToolCall struct {
	ID   string          `json:"id"`
	Name string          `json:"name"`
	Args json.RawMessage `json:"args"`
}

// EvertraceCallMode distinguishes AGY Lazy vs Eager EverTrace MCP calls.
type EvertraceCallMode uint8

const (
	CallModeLazy EvertraceCallMode = iota + 1
	CallModeEager
)

// EvertraceCall is a validated EverTrace MCP tool call extracted from AGY PreToolUse.
type EvertraceCall struct {
	Mode       EvertraceCallMode
	ServerName string
	Call       codex.CanonicalBindingCall
}

// HookEvent is a parsed AGY camelCase hook event.
type HookEvent struct {
	Kind   HookEventKind
	Common HookCommon

	// PreToolUse / PostToolUse
	ToolCall *ToolCall
	StepIdx  uint64
	Result   string

	// PreInvocation / PostInvocation
	InvocationNum   uint64
	InitialNumSteps uint64
	FinalNumSteps   uint64

	// Stop
	ExecutionNum       uint64
	TerminationReason  string
	FullyIdle          bool
	ContinuationActive bool

	// PostToolUse / Stop
	Error string
}

// ToNativeToolUse converts AGY PreToolUse / PostToolUse into EverTrace's
// canonical codex.NativeToolUse, preserving the exact witness transcriptPath
// (e.g., `transcript_full.jsonl`) while mapping stepIdx -> `"step-<idx>"`.
func (e *HookEvent) ToNativeToolUse() (*codex.NativeToolUse, bool) {
	if e == nil || e.ToolCall == nil {
		return nil, false
	}
	var (
		ev           codex.NativeToolUseEvent
		toolResponse json.RawMessage
		hasResp      bool
	)
	switch e.Kind {
	case EventPreToolUse:
		ev = codex.EventPreToolUse
	case EventPostToolUse:
		ev = codex.EventPostToolUse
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
	return &codex.NativeToolUse{
		HostKind:        codex.HostAgy,
		Cwd:             e.Common.Cwd,
		HookEventName:   ev,
		Model:           e.Common.EffectiveModel(),
		PermissionMode:  codex.PermissionDefault,
		SessionID:       e.Common.ConversationID,
		ToolInput:       append(json.RawMessage(nil), args...),
		ToolResponse:    toolResponse,
		HasToolResponse: hasResp,
		ToolName:        e.ToolCall.Name,
		ToolUseID:       e.ToolCall.ID,
		TranscriptPath:  tp,
		TurnID:          fmt.Sprintf("step-%d", e.StepIdx),
	}, true
}

// IsEvertraceServerName checks the closed set of EverTrace AGY MCP server names.
func IsEvertraceServerName(serverName string) bool {
	switch serverName {
	case MCPServerName, PluginName, MCPServerNameAlt:
		return true
	default:
		return false
	}
}

// EagerEvertraceServerName extracts the EverTrace server name from an Eager AGY
// MCP tool name (`mcp_<server>_evertrace`).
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

func evertraceLazyServerName(args json.RawMessage) (string, bool) {
	obj, err := jsonscan.DecodeExactJSONObject(args)
	if err != nil {
		return "", false
	}
	rawServer, exists := obj["ServerName"]
	if !exists {
		return "", false
	}
	server, ok := jsonscan.DecodeJSONStringExact(rawServer)
	if !ok || !IsEvertraceServerName(server) {
		return "", false
	}
	rawTool, exists := obj["ToolName"]
	if !exists {
		return "", false
	}
	toolName, ok := jsonscan.DecodeJSONStringExact(rawTool)
	if !ok || toolName != "evertrace" {
		return "", false
	}
	return server, true
}

// IsEvertraceMCPToolCall reports whether a tool invocation targets EverTrace MCP
// in either Lazy (`call_mcp_tool`) or Eager (`mcp_<server>_evertrace`) mode.
func IsEvertraceMCPToolCall(toolName string, toolArgs json.RawMessage) bool {
	if _, ok := EagerEvertraceServerName(toolName); ok {
		return true
	}
	if toolName == "call_mcp_tool" && len(toolArgs) > 0 {
		_, ok := evertraceLazyServerName(toolArgs)
		return ok
	}
	return false
}

// ExtractEvertraceCall extracts a validated EverTrace MCP call from Lazy
// `call_mcp_tool` or Eager `mcp_<server>_evertrace`. Returns (nil, nil) for
// non-EverTrace tools.
//
// Critical contract:
//   - Eager mode accepts and strips optional string/null `toolSummary` while rejecting other unknown keys.
//   - Lazy mode rejects `toolSummary` inside `Arguments`.
func (tc ToolCall) ExtractEvertraceCall() (*EvertraceCall, error) {
	if tc.Name == "call_mcp_tool" {
		server, ok := evertraceLazyServerName(tc.Args)
		if !ok {
			return nil, nil
		}
		obj, err := jsonscan.DecodeExactJSONObject(tc.Args)
		if err != nil {
			return nil, ErrInvalidMCPArguments
		}
		rawArguments, exists := obj["Arguments"]
		if !exists {
			return nil, ErrInvalidMCPArguments
		}
		call, err := parseCanonicalBindingCall(rawArguments, false)
		if err != nil {
			return nil, err
		}
		return &EvertraceCall{
			Mode:       CallModeLazy,
			ServerName: server,
			Call:       call,
		}, nil
	}
	if server, ok := EagerEvertraceServerName(tc.Name); ok {
		call, err := parseCanonicalBindingCall(tc.Args, true)
		if err != nil {
			return nil, err
		}
		return &EvertraceCall{
			Mode:       CallModeEager,
			ServerName: server,
			Call:       call,
		}, nil
	}
	return nil, nil
}

func parseCanonicalBindingCall(raw json.RawMessage, stripToolSummary bool) (codex.CanonicalBindingCall, error) {
	obj, err := jsonscan.DecodeExactJSONObject(raw)
	if err != nil {
		return codex.CanonicalBindingCall{}, ErrInvalidMCPArguments
	}
	if stripToolSummary {
		if rawSummary, exists := obj["toolSummary"]; exists {
			if _, ok := jsonscan.DecodeJSONOptStringExact(rawSummary); !ok {
				return codex.CanonicalBindingCall{}, ErrInvalidMCPArguments
			}
			delete(obj, "toolSummary")
		}
	}
	cleanedBytes, err := jsonscan.MarshalCompactNoEscape(obj)
	if err != nil {
		return codex.CanonicalBindingCall{}, ErrInvalidMCPArguments
	}
	var call codex.CanonicalBindingCall
	if err := json.Unmarshal(cleanedBytes, &call); err != nil {
		return codex.CanonicalBindingCall{}, ErrInvalidMCPArguments
	}
	if err := call.ValidateTransport(); err != nil {
		return codex.CanonicalBindingCall{}, ErrInvalidMCPArguments
	}
	return call, nil
}

// ParseHookInput parses an AGY camelCase hook payload from stdin bytes,
// matching evertrace-agy/src/hook_protocol.rs:265-336.
func ParseHookInput(data []byte) (*HookEvent, error) {
	if len(data) > codex.MaxCaptureHookInput {
		return nil, ErrOversize
	}
	if !utf8.Valid(data) {
		return nil, ErrInvalidJSON
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, ErrInvalidJSON
	}
	// Distinguish invalid JSON vs valid non-object JSON (which returns ErrNotAgyEvent).
	var probe any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&probe); err != nil {
		return nil, ErrInvalidJSON
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, ErrInvalidJSON
	}
	if trimmed[0] != '{' {
		return nil, ErrNotAgyEvent
	}
	fields, err := jsonscan.DecodeExactJSONObject(trimmed)
	if err != nil {
		return nil, ErrInvalidJSON
	}

	hasExplicitAgyEvent := false
	if rawEv, exists := fields["hookEventName"]; exists {
		if _, ok := jsonscan.DecodeJSONStringExact(rawEv); ok {
			hasExplicitAgyEvent = true
		}
	}
	if !hasExplicitAgyEvent && isForeignNativeObject(fields) {
		return nil, ErrNotAgyEvent
	}
	_, hasHookEventKey := fields["hookEventName"]
	_, hasConvIDKey := fields["conversationId"]
	_, hasToolCallKey := fields["toolCall"]
	if !hasHookEventKey && !(hasConvIDKey && hasToolCallKey) {
		return nil, ErrNotAgyEvent
	}

	common, err := takeAndValidateCommon(fields)
	if err != nil {
		return nil, err
	}

	switch HookEventKind(common.HookEventName) {
	case EventSessionStart:
		return &HookEvent{Kind: EventSessionStart, Common: common}, nil
	case EventPreToolUse:
		tc, err := takeToolCall(fields)
		if err != nil {
			return nil, err
		}
		stepIdx, err := takeDefaultU64(fields, "stepIdx")
		if err != nil {
			return nil, err
		}
		return &HookEvent{
			Kind:     EventPreToolUse,
			Common:   common,
			ToolCall: tc,
			StepIdx:  stepIdx,
		}, nil
	case EventPostToolUse:
		tc, err := takeToolCall(fields)
		if err != nil {
			return nil, err
		}
		stepIdx, err := takeDefaultU64(fields, "stepIdx")
		if err != nil {
			return nil, err
		}
		errStr, err := takeOptionalStr(fields, "error")
		if err != nil {
			return nil, err
		}
		resStr, err := takeOptionalStr(fields, "result")
		if err != nil {
			return nil, err
		}
		return &HookEvent{
			Kind:     EventPostToolUse,
			Common:   common,
			ToolCall: tc,
			StepIdx:  stepIdx,
			Error:    errStr,
			Result:   resStr,
		}, nil
	case EventPreInvocation:
		invNum, err := takeDefaultU64(fields, "invocationNum")
		if err != nil {
			return nil, err
		}
		initSteps, err := takeDefaultU64(fields, "initialNumSteps")
		if err != nil {
			return nil, err
		}
		return &HookEvent{
			Kind:            EventPreInvocation,
			Common:          common,
			InvocationNum:   invNum,
			InitialNumSteps: initSteps,
		}, nil
	case EventPostInvocation:
		invNum, err := takeDefaultU64(fields, "invocationNum")
		if err != nil {
			return nil, err
		}
		initSteps, err := takeDefaultU64(fields, "initialNumSteps")
		if err != nil {
			return nil, err
		}
		finalSteps, err := takeDefaultU64(fields, "finalNumSteps")
		if err != nil {
			return nil, err
		}
		return &HookEvent{
			Kind:            EventPostInvocation,
			Common:          common,
			InvocationNum:   invNum,
			InitialNumSteps: initSteps,
			FinalNumSteps:   finalSteps,
		}, nil
	case EventStop:
		execNum, err := takeDefaultU64(fields, "executionNum")
		if err != nil {
			return nil, err
		}
		termReason, err := takeOptionalStr(fields, "terminationReason")
		if err != nil {
			return nil, err
		}
		fullyIdle, err := takeDefaultBool(fields, "fullyIdle")
		if err != nil {
			return nil, err
		}
		contActive, err := takeDefaultBool(fields, "continuationActive")
		if err != nil {
			return nil, err
		}
		errStr, err := takeOptionalStr(fields, "error")
		if err != nil {
			return nil, err
		}
		return &HookEvent{
			Kind:               EventStop,
			Common:             common,
			ExecutionNum:       execNum,
			TerminationReason:  termReason,
			FullyIdle:          fullyIdle,
			ContinuationActive: contActive,
			Error:              errStr,
		}, nil
	default:
		return nil, ErrUnsupportedEvent
	}
}

const maxHookEventNameRaw = 128

// TopLevelEventProbe incrementally accumulates top-level AGY camelCase markers
// from a streaming JSON object scan (jsonscan.ScanTopLevelObjectStream).
type TopLevelEventProbe struct {
	hasForeignSnake   bool
	hasHookEventKey   bool
	hasHookEventName  bool
	hookEventConflict bool
	sawPreToolUse     bool
	hookEventName     string
	hasToolCallObj    bool
	hasResult         bool
	hasError          bool
	hasStopMarker     bool
	hasAgyMarker      bool
	hasConversationID bool
	hasArtifactDir    bool
}

// ScanField inspects one top-level JSON field from stream. If the key is an
// AGY-specific field (or result/error), ScanField consumes/skips its value and
// returns (step, true). For foreign snake_case keys it records the foreign
// marker without consuming the value and returns (StepContinue, false) so a
// combined scanner can still read native Codex/Pi fields in the same pass.
func (p *TopLevelEventProbe) ScanField(
	key string,
	keyTooLong bool,
	stream *jsonscan.TopLevelStream,
) (jsonscan.FieldStep, bool) {
	if keyTooLong {
		return jsonscan.StepContinue, false
	}
	switch key {
	case "hook_event_name", "event_kind", "tool_name", "tool_input", "session_id":
		p.hasForeignSnake = true
		return jsonscan.StepContinue, false
	case "hookEventName":
		p.hasHookEventKey = true
		c, ok := stream.PeekByte()
		if !ok {
			return jsonscan.StepStop, true
		}
		if c == '"' {
			val, st := stream.ReadOptString(maxHookEventNameRaw)
			switch st {
			case jsonscan.StreamFieldTruncated:
				return jsonscan.StepStop, true
			case jsonscan.StreamFieldTooLong:
				p.recordHookEventName("")
				return jsonscan.StepContinue, true
			case jsonscan.StreamFieldString:
				p.recordHookEventName(val)
				return jsonscan.StepContinue, true
			default:
				return jsonscan.StepAbort, true
			}
		}
		if p.hasHookEventName {
			p.hookEventConflict = true
		}
		return stream.SkipFieldValue(), true
	case "toolCall":
		c, ok := stream.PeekByte()
		if !ok {
			return jsonscan.StepStop, true
		}
		if c == '{' {
			p.hasToolCallObj = true
		}
		return stream.SkipFieldValue(), true
	case "result":
		p.hasResult = true
		return stream.SkipFieldValue(), true
	case "error":
		p.hasError = true
		return stream.SkipFieldValue(), true
	case "conversationId":
		p.hasAgyMarker = true
		p.hasConversationID = true
		return stream.SkipFieldValue(), true
	case "artifactDirectoryPath":
		p.hasAgyMarker = true
		p.hasArtifactDir = true
		return stream.SkipFieldValue(), true
	case "executionNum", "terminationReason", "fullyIdle", "continuationActive":
		p.hasAgyMarker = true
		p.hasStopMarker = true
		return stream.SkipFieldValue(), true
	case "workspacePaths", "transcriptPath", "lastUserInput", "stepIdx",
		"invocationNum", "initialNumSteps", "finalNumSteps",
		"rootConversationId", "modelName":
		p.hasAgyMarker = true
		return stream.SkipFieldValue(), true
	default:
		return jsonscan.StepContinue, false
	}
}

func (p *TopLevelEventProbe) recordHookEventName(val string) {
	if val == string(EventPreToolUse) {
		p.sawPreToolUse = true
	}
	if p.hasHookEventName && p.hookEventName != val {
		p.hookEventConflict = true
	}
	p.hookEventName = val
	p.hasHookEventName = true
}

// ConsumeField scans one top-level JSON field for standalone AGY streaming
// scans, skipping any value not consumed by ScanField in O(1) memory.
func (p *TopLevelEventProbe) ConsumeField(
	key string,
	keyTooLong bool,
	stream *jsonscan.TopLevelStream,
) jsonscan.FieldStep {
	if step, consumed := p.ScanField(key, keyTooLong, stream); consumed {
		return step
	}
	return stream.SkipFieldValue()
}

// EventName resolves the canonical AGY event name from accumulated top-level
// markers, returning ("", false) when the payload is not an AGY envelope.
func (p *TopLevelEventProbe) EventName(oversized bool) (string, bool) {
	if p.hasHookEventName {
		if p.hookEventConflict {
			if p.sawPreToolUse {
				return "PreToolUse", true
			}
			return "Unknown", true
		}
		return canonicalEventName(p.hookEventName), true
	}
	if p.hasForeignSnake {
		return "", false
	}
	if p.hasToolCallObj && (p.hasAgyMarker || p.hasHookEventKey || oversized) {
		if p.hasResult || p.hasError {
			return "PostToolUse", true
		}
		return "PreToolUse", true
	}
	if p.hasStopMarker && (p.hasHookEventKey || p.hasConversationID || oversized) {
		return "Stop", true
	}
	if p.hasHookEventKey ||
		(p.hasConversationID && p.hasArtifactDir) ||
		(oversized && p.hasAgyMarker) {
		return "Unknown", true
	}
	return "", false
}

// RenderFallbackOutput renders the contract-valid AGY fallback stdout JSON for
// the probed event, or (nil, false) when the probed payload is not AGY.
func (p *TopLevelEventProbe) RenderFallbackOutput(recoveryActive bool, oversized bool) ([]byte, bool) {
	eventName, ok := p.EventName(oversized)
	if !ok {
		return nil, false
	}
	return renderFallbackOutputForEvent(recoveryActive, eventName, oversized)
}

// DetectEventNameReader streams top-level JSON keys from r (bounded by
// maxBytes when > 0) in O(1) memory to identify an AGY camelCase event even on
// oversized (>1 MiB) payloads regardless of JSON key order.
func DetectEventNameReader(r io.Reader, maxBytes int64, oversized bool) (string, bool) {
	var probe TopLevelEventProbe
	jsonscan.ScanTopLevelObjectStream(r, maxBytes, probe.ConsumeField)
	return probe.EventName(oversized)
}

// DetectEventName performs a zero-DOM top-level JSON scan to identify an AGY
// camelCase event even on oversized/truncated or field-invalid payloads,
// ignoring nested `"hookEventName"` keys inside Pi/Codex payloads.
func DetectEventName(data []byte, oversized bool) (string, bool) {
	return DetectEventNameReader(bytes.NewReader(data), 0, oversized)
}

func canonicalEventName(name string) string {
	switch name {
	case "PreToolUse", "PostToolUse", "SessionStart", "PreInvocation", "PostInvocation", "Stop":
		return name
	default:
		return "Unknown"
	}
}

func isForeignNativeObject(fields map[string]json.RawMessage) bool {
	for _, k := range []string{"hook_event_name", "event_kind", "tool_name", "tool_input", "session_id"} {
		if _, exists := fields[k]; exists {
			return true
		}
	}
	return false
}

// PreToolUseDecision is the AGY PreToolUse stdout decision enum.
type PreToolUseDecision string

const (
	DecisionAllow PreToolUseDecision = "allow"
	DecisionDeny  PreToolUseDecision = "deny"
)

// PreToolUseOutput is the AGY camelCase PreToolUse stdout JSON payload.
type PreToolUseOutput struct {
	Decision  PreToolUseDecision `json:"decision"`
	Reason    string             `json:"reason,omitempty"`
	Overwrite map[string]any     `json:"overwrite,omitempty"`
}

// AllowOutput constructs `{"decision":"allow"}`.
func AllowOutput() PreToolUseOutput {
	return PreToolUseOutput{Decision: DecisionAllow}
}

// DenyOutput constructs `{"decision":"deny","reason":"..."}`.
func DenyOutput(reason string) PreToolUseOutput {
	return PreToolUseOutput{
		Decision: DecisionDeny,
		Reason:   reason,
	}
}

// AllowWithBoundWorkspace constructs an AGY `allow` response carrying AGY's
// top-level shallow-merge `overwrite`:
//   - Lazy `call_mcp_tool`: replaces the ENTIRE `"Arguments"` object with rewritten `workspace`.
//   - Eager `mcp_<server>_evertrace`: overwrites only `"workspace"`.
func AllowWithBoundWorkspace(call *EvertraceCall, issuedWorkspace string) (PreToolUseOutput, error) {
	if call == nil {
		return PreToolUseOutput{}, ErrInvalidMCPArguments
	}
	bound, err := codex.ValidatedBoundWorkspace(call.Call, issuedWorkspace)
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
	return PreToolUseOutput{
		Decision:  DecisionAllow,
		Overwrite: overwrite,
	}, nil
}

// ToJSON encodes PreToolUseOutput as compact JSON without HTML escaping.
func (o PreToolUseOutput) ToJSON() ([]byte, error) {
	out, err := jsonscan.MarshalCompactNoEscape(o)
	if err != nil {
		return nil, ErrInvalidJSON
	}
	return out, nil
}

// RenderEmptyOutput returns `{}` for AGY lifecycle events that return an empty object.
func RenderEmptyOutput() []byte {
	return []byte("{}")
}

// RenderStopOutput returns `{"decision":""}` (AGY Stop MUST NOT emit `{}`).
func RenderStopOutput() []byte {
	return []byte(`{"decision":""}`)
}

// RenderPreInvocationOutput returns `{}` when systemMessage is empty, or AGY's
// `injectSteps` systemMessage envelope otherwise.
func RenderPreInvocationOutput(systemMessage string) ([]byte, error) {
	if systemMessage == "" {
		return RenderEmptyOutput(), nil
	}
	payload := map[string]any{
		"injectSteps": []map[string]any{
			{
				"systemMessage": map[string]string{
					"systemMessage": systemMessage,
				},
			},
		},
	}
	out, err := jsonscan.MarshalCompactNoEscape(payload)
	if err != nil {
		return nil, ErrInvalidJSON
	}
	return out, nil
}

// RenderFallbackOutputReader streams top-level JSON keys from r (bounded by
// maxBytes when > 0) in O(1) memory and computes the contract-valid AGY stdout
// JSON for oversized or field-invalid AGY payloads. Returns (nil, false) for
// non-AGY payloads.
func RenderFallbackOutputReader(
	recoveryActive bool,
	r io.Reader,
	maxBytes int64,
	oversized bool,
) ([]byte, bool) {
	eventName, ok := DetectEventNameReader(r, maxBytes, oversized)
	if !ok {
		return nil, false
	}
	return renderFallbackOutputForEvent(recoveryActive, eventName, oversized)
}

// RenderFallbackOutput computes the contract-valid AGY stdout JSON for
// oversized or field-invalid AGY payloads (matching evertrace-hook/src/agy.rs:55-86).
// Returns (nil, false) for non-AGY payloads.
func RenderFallbackOutput(recoveryActive bool, data []byte, oversized bool) ([]byte, bool) {
	return RenderFallbackOutputReader(recoveryActive, bytes.NewReader(data), 0, oversized)
}

func renderFallbackOutputForEvent(recoveryActive bool, eventName string, oversized bool) ([]byte, bool) {
	switch eventName {
	case "PreToolUse":
		if !recoveryActive {
			out, _ := AllowOutput().ToJSON()
			return out, true
		}
		reason := InvalidPreToolUseDenyReason
		if oversized {
			reason = OversizedDenyReason
		}
		out, err := DenyOutput(reason).ToJSON()
		if err != nil {
			return nil, false
		}
		return out, true
	case "Stop":
		return RenderStopOutput(), true
	case "SessionStart", "PreInvocation", "PostToolUse", "PostInvocation":
		return RenderEmptyOutput(), true
	default:
		if oversized && recoveryActive {
			out, err := DenyOutput(OversizedDenyReason).ToJSON()
			if err != nil {
				return nil, false
			}
			return out, true
		}
		return RenderEmptyOutput(), true
	}
}

func takeAndValidateCommon(fields map[string]json.RawMessage) (HookCommon, error) {
	eventName, err := takeRequiredStr(fields, "hookEventName")
	if err != nil {
		return HookCommon{}, err
	}
	convID, err := takeRequiredStr(fields, "conversationId")
	if err != nil || !codex.ValidRef(convID) {
		return HookCommon{}, ErrInvalidField
	}
	cwdRaw, err := takeRequiredStr(fields, "cwd")
	if err != nil {
		return HookCommon{}, ErrInvalidField
	}
	normCwd, ok := codex.NormalizeLexicalAbsolute(cwdRaw)
	if !ok {
		return HookCommon{}, ErrInvalidField
	}
	rootConvID, err := takeOptionalStr(fields, "rootConversationId")
	if err != nil {
		return HookCommon{}, ErrInvalidField
	}
	if rootConvID != "" && !codex.ValidRef(rootConvID) {
		return HookCommon{}, ErrInvalidField
	}
	wsPaths, err := takeDefaultStrSlice(fields, "workspacePaths")
	if err != nil {
		return HookCommon{}, ErrInvalidField
	}
	transcriptPath, err := takeOptionalBoundedStr(fields, "transcriptPath", maxPathBytes)
	if err != nil {
		return HookCommon{}, ErrInvalidField
	}
	artifactDir, err := takeOptionalBoundedStr(fields, "artifactDirectoryPath", maxPathBytes)
	if err != nil {
		return HookCommon{}, ErrInvalidField
	}
	modelName, err := takeOptionalBoundedStr(fields, "modelName", maxModelBytes)
	if err != nil {
		return HookCommon{}, ErrInvalidField
	}
	lastUserInput, err := takeOptionalStr(fields, "lastUserInput")
	if err != nil {
		return HookCommon{}, ErrInvalidField
	}
	return HookCommon{
		HookEventName:         eventName,
		ConversationID:        convID,
		RootConversationID:    rootConvID,
		Cwd:                   normCwd,
		WorkspacePaths:        wsPaths,
		TranscriptPath:        transcriptPath,
		ArtifactDirectoryPath: artifactDir,
		ModelName:             modelName,
		LastUserInput:         lastUserInput,
	}, nil
}

func takeToolCall(fields map[string]json.RawMessage) (*ToolCall, error) {
	raw, exists := fields["toolCall"]
	if !exists {
		return nil, ErrInvalidField
	}
	delete(fields, "toolCall")
	tcFields, err := jsonscan.DecodeExactJSONObject(raw)
	if err != nil {
		return nil, ErrInvalidField
	}
	id, err := takeRequiredStr(tcFields, "id")
	if err != nil || !codex.ValidToolRef(id) {
		return nil, ErrInvalidField
	}
	name, err := takeRequiredStr(tcFields, "name")
	if err != nil || !validBoundedText(name, maxIDBytes) {
		return nil, ErrInvalidField
	}
	args := json.RawMessage("null")
	if rawArgs, exists := tcFields["args"]; exists {
		args = append(json.RawMessage(nil), bytes.TrimSpace(rawArgs)...)
	}
	return &ToolCall{
		ID:   id,
		Name: name,
		Args: args,
	}, nil
}

func takeRequiredStr(fields map[string]json.RawMessage, key string) (string, error) {
	raw, exists := fields[key]
	if !exists {
		return "", ErrInvalidField
	}
	delete(fields, key)
	s, ok := jsonscan.DecodeJSONStringExact(raw)
	if !ok {
		return "", ErrInvalidField
	}
	return s, nil
}

func takeOptionalStr(fields map[string]json.RawMessage, key string) (string, error) {
	raw, exists := fields[key]
	if !exists {
		return "", nil
	}
	delete(fields, key)
	opt, ok := jsonscan.DecodeJSONOptStringExact(raw)
	if !ok {
		return "", ErrInvalidField
	}
	if opt == nil {
		return "", nil
	}
	return *opt, nil
}

func takeOptionalBoundedStr(fields map[string]json.RawMessage, key string, maxBytes int) (string, error) {
	val, err := takeOptionalStr(fields, key)
	if err != nil {
		return "", err
	}
	if val != "" && !validBoundedText(val, maxBytes) {
		return "", ErrInvalidField
	}
	return val, nil
}

func takeDefaultU64(fields map[string]json.RawMessage, key string) (uint64, error) {
	raw, exists := fields[key]
	if !exists {
		return 0, nil
	}
	delete(fields, key)
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] < '0' || trimmed[0] > '9' {
		return 0, ErrInvalidField
	}
	for _, b := range trimmed {
		if b < '0' || b > '9' {
			return 0, ErrInvalidField
		}
	}
	v, err := strconv.ParseUint(string(trimmed), 10, 64)
	if err != nil {
		return 0, ErrInvalidField
	}
	return v, nil
}

func takeDefaultBool(fields map[string]json.RawMessage, key string) (bool, error) {
	raw, exists := fields[key]
	if !exists {
		return false, nil
	}
	delete(fields, key)
	trimmed := bytes.TrimSpace(raw)
	switch string(trimmed) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, ErrInvalidField
	}
}

func takeDefaultStrSlice(fields map[string]json.RawMessage, key string) ([]string, error) {
	raw, exists := fields[key]
	if !exists {
		return nil, nil
	}
	delete(fields, key)
	out, ok := jsonscan.DecodeJSONStringSliceExact(raw)
	if !ok {
		return nil, ErrInvalidField
	}
	return out, nil
}

func validBoundedText(value string, maxBytes int) bool {
	if value == "" || len(value) > maxBytes || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
