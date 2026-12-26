package agy

import (
	"bytes"
	"encoding/json"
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

	OversizedDenyReason = "Blocked by EverTrace recovery barrier: hook input exceeded size limit."

	InvalidPreToolUseDenyReason = "Blocked by EverTrace recovery barrier: invalid PreToolUse hook payload."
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
		HostKind:        wire.HostAgy,
		Cwd:             e.Common.Cwd,
		HookEventName:   ev,
		Model:           e.Common.EffectiveModel(),
		PermissionMode:  wire.PermissionDefault,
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

func IsEvertraceServerName(serverName string) bool {
	switch serverName {
	case MCPServerName, PluginName, MCPServerNameAlt:
		return true
	default:
		return false
	}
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

// ExtractEvertraceCall extracts a validated Lazy/Eager EverTrace MCP call, or (nil, nil) for other tools.
// Per AGY wire format, Eager mode strips optional string/null toolSummary; Lazy mode rejects it inside Arguments.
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
	if err := json.Unmarshal(cleanedBytes, &call); err != nil {
		return wire.CanonicalBindingCall{}, ErrInvalidMCPArguments
	}
	if err := call.ValidateTransport(); err != nil {
		return wire.CanonicalBindingCall{}, ErrInvalidMCPArguments
	}
	return call, nil
}

func ParseHookInput(data []byte) (*HookEvent, error) {
	if len(data) > wire.MaxCaptureHookInput {
		return nil, ErrOversize
	}
	if !utf8.Valid(data) {
		return nil, ErrInvalidJSON
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, ErrInvalidJSON
	}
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

// ScanField consumes AGY-specific fields and returns (step, true);
// for foreign snake_case keys it marks foreign without consuming the value and returns (StepContinue, false).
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

func (p *TopLevelEventProbe) RenderFallbackOutput(recoveryActive bool, oversized bool) ([]byte, bool) {
	eventName, ok := p.EventName(oversized)
	if !ok {
		return nil, false
	}
	return renderFallbackOutputForEvent(recoveryActive, eventName, oversized)
}

func DetectEventNameReader(r io.Reader, maxBytes int64, oversized bool) (string, bool) {
	var probe TopLevelEventProbe
	jsonscan.ScanTopLevelObjectStream(r, maxBytes, probe.ConsumeField)
	return probe.EventName(oversized)
}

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

func AllowOutput() PreToolUseOutput {
	return PreToolUseOutput{Decision: DecisionAllow}
}

func DenyOutput(reason string) PreToolUseOutput {
	return PreToolUseOutput{
		Decision: DecisionDeny,
		Reason:   reason,
	}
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
	return PreToolUseOutput{
		Decision:  DecisionAllow,
		Overwrite: overwrite,
	}, nil
}

func (o PreToolUseOutput) ToJSON() ([]byte, error) {
	out, err := jsonscan.MarshalCompactNoEscape(o)
	if err != nil {
		return nil, ErrInvalidJSON
	}
	return out, nil
}

func RenderEmptyOutput() []byte {
	return []byte("{}")
}

// RenderStopOutput returns `{"decision":""}` (AGY Stop MUST NOT emit `{}`).
func RenderStopOutput() []byte {
	return []byte(`{"decision":""}`)
}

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
	if err != nil || !wire.ValidRef(convID) {
		return HookCommon{}, ErrInvalidField
	}
	cwdRaw, err := takeRequiredStr(fields, "cwd")
	if err != nil {
		return HookCommon{}, ErrInvalidField
	}
	normCwd, ok := wire.NormalizeLexicalAbsolute(cwdRaw)
	if !ok {
		return HookCommon{}, ErrInvalidField
	}
	rootConvID, err := takeOptionalStr(fields, "rootConversationId")
	if err != nil {
		return HookCommon{}, ErrInvalidField
	}
	if rootConvID != "" && !wire.ValidRef(rootConvID) {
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
	if err != nil || !wire.ValidToolRef(id) {
		return nil, ErrInvalidField
	}
	name, err := takeRequiredStr(tcFields, "name")
	if err != nil || !wire.ValidBoundedText(name, maxIDBytes) {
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
	if val != "" && !wire.ValidBoundedText(val, maxBytes) {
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
