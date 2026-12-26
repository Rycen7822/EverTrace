package agy_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"evertrace/edge/wire"
	"evertrace/edge/wire/agy"
)

const (
	testConvID = "1ef42da6-2578-4c43-856c-b2f85c301c23"
	testBound  = "@bound:v1:01234567890123456789012345678901"
)

func TestTranscriptCanonicalizationVsWitnessPathPreservation(t *testing.T) {
	brain := "/home/u/.gemini/antigravity/brain"
	fullPath := brain + "/" + testConvID + "/.system_generated/logs/transcript_full.jsonl"
	compactPath := brain + "/" + testConvID + "/.system_generated/logs/transcript.jsonl"
	wantRel := testConvID + "/.system_generated/logs/transcript.jsonl"

	if got, err := agy.CanonicalTranscriptPath(fullPath); err != nil || got != compactPath {
		t.Fatalf("CanonicalTranscriptPath = (%q, %v), want %q", got, err, compactPath)
	}
	if root, rel, err := agy.SessionPath(fullPath); err != nil || root != brain || rel != wantRel {
		t.Fatalf("SessionPath = (%q, %q, %v)", root, rel, err)
	}
	if root, rel, err := agy.TranscriptWitnessPath(fullPath); err != nil || root != brain || rel != testConvID+"/.system_generated/logs/transcript_full.jsonl" {
		t.Fatalf("TranscriptWitnessPath(full) = (%q, %q, %v)", root, rel, err)
	}
	if _, rel, err := agy.TranscriptWitnessPath(compactPath); err != nil || rel != wantRel {
		t.Fatalf("TranscriptWitnessPath(compact) = (%q, %v)", rel, err)
	}
	if convID, err := agy.ConversationIDFromRelative(wantRel); err != nil || convID != testConvID {
		t.Fatalf("ConversationIDFromRelative = (%q, %v)", convID, err)
	}

	for _, bad := range []string{
		brain + "/1EF42DA6-2578-4C43-856C-B2F85C301C23/.system_generated/logs/transcript.jsonl",
		brain + "/tempmediaStorage/.system_generated/logs/transcript.jsonl",
		"/brain/" + testConvID + "/.system_generated/logs/transcript.jsonl",
		brain + "/" + testConvID + "/../x/.system_generated/logs/transcript.jsonl",
		brain + "/" + testConvID + "/.system_generated/logs/other.jsonl",
	} {
		if _, err := agy.CanonicalTranscriptPath(bad); err == nil {
			t.Errorf("expected CanonicalTranscriptPath(%q) to fail", bad)
		}
	}
}

func TestLazyShallowMergeVsEagerToolSummaryStripAndStopOutput(t *testing.T) {
	fullTranscript := "/home/u/.gemini/antigravity/brain/" + testConvID + "/.system_generated/logs/transcript_full.jsonl"

	lazyRaw, _ := json.Marshal(map[string]any{
		"hookEventName": "PreToolUse", "conversationId": testConvID, "rootConversationId": testConvID,
		"cwd": "/work/evertrace", "transcriptPath": fullTranscript, "modelName": "gemini-4", "stepIdx": 3,
		"toolCall": map[string]any{
			"id": "call_1", "name": "call_mcp_tool",
			"args": map[string]any{"ServerName": "evertrace_memory", "ToolName": "evertrace", "Arguments": map[string]any{"action": "search", "workspace": "@active", "input": "needle"}},
		},
	})
	event, err := agy.ParseHookInput(lazyRaw)
	if err != nil || event.Kind != agy.EventPreToolUse || event.StepIdx != 3 {
		t.Fatalf("ParseHookInput lazy = (%+v, %v)", event, err)
	}
	if hp := event.Common.HasParentSession(); hp == nil || *hp {
		t.Fatalf("HasParentSession = %v, want false", hp)
	}
	extracted, err := event.ToolCall.ExtractEvertraceCall()
	if err != nil || extracted == nil || extracted.Mode != agy.CallModeLazy || extracted.ServerName != "evertrace_memory" {
		t.Fatalf("ExtractEvertraceCall lazy = (%+v, %v)", extracted, err)
	}
	out, err := agy.AllowWithBoundWorkspace(extracted, testBound)
	if err != nil {
		t.Fatalf("AllowWithBoundWorkspace lazy: %v", err)
	}
	outJSON, err := out.ToJSON()
	if err != nil {
		t.Fatal(err)
	}
	var outMap map[string]any
	if err := json.Unmarshal(outJSON, &outMap); err != nil {
		t.Fatal(err)
	}
	argsObj := outMap["overwrite"].(map[string]any)["Arguments"].(map[string]any)
	if outMap["decision"] != "allow" || argsObj["workspace"] != testBound || argsObj["action"] != "search" || argsObj["input"] != "needle" {
		t.Fatalf("lazy overwrite = %#v", outMap)
	}
	if native, ok := event.ToNativeToolUse(); !ok || native.HostKind != wire.HostAgy || native.TurnID != "step-3" ||
		native.TranscriptPath == nil || !strings.HasSuffix(*native.TranscriptPath, "/transcript_full.jsonl") ||
		!strings.HasSuffix(event.Common.CanonicalTranscriptPath(), "/transcript.jsonl") {
		t.Fatalf("ToNativeToolUse = (%+v, %v)", native, ok)
	}

	eagerRaw, _ := json.Marshal(map[string]any{
		"hookEventName": "PreToolUse", "conversationId": testConvID, "cwd": "/work/evertrace", "stepIdx": 4,
		"toolCall": map[string]any{
			"id": "call_2", "name": "mcp_evertrace_memory_evertrace",
			"args": map[string]any{"action": "search", "workspace": "@active", "input": "needle", "toolSummary": "Search EverTrace memory"},
		},
	})
	eagerEvent, err := agy.ParseHookInput(eagerRaw)
	if err != nil {
		t.Fatalf("ParseHookInput eager: %v", err)
	}
	eagerCall, err := eagerEvent.ToolCall.ExtractEvertraceCall()
	if err != nil || eagerCall == nil || eagerCall.Mode != agy.CallModeEager {
		t.Fatalf("ExtractEvertraceCall eager = (%+v, %v)", eagerCall, err)
	}
	eagerOut, err := agy.AllowWithBoundWorkspace(eagerCall, testBound)
	if err != nil {
		t.Fatal(err)
	}
	if eagerOutJSON, _ := eagerOut.ToJSON(); string(eagerOutJSON) != `{"decision":"allow","overwrite":{"workspace":"`+testBound+`"}}` {
		t.Fatalf("eager output JSON = %s", eagerOutJSON)
	}

	for _, badTC := range []agy.ToolCall{
		{ID: "c3", Name: "call_mcp_tool", Args: json.RawMessage(`{"ServerName":"evertrace_memory","ToolName":"evertrace","Arguments":{"action":"search","workspace":"@active","input":"x","toolSummary":"forbidden"}}`)},
		{ID: "c4", Name: "mcp_evertrace_memory_evertrace", Args: json.RawMessage(`{"action":"search","workspace":"@active","input":"x","toolSummary":123}`)},
	} {
		if _, err := badTC.ExtractEvertraceCall(); !errors.Is(err, agy.ErrInvalidMCPArguments) {
			t.Fatalf("%s: got %v, want ErrInvalidMCPArguments", badTC.ID, err)
		}
	}

	if string(agy.RenderStopOutput()) != `{"decision":""}` || string(agy.RenderEmptyOutput()) != `{}` {
		t.Fatalf("RenderStopOutput/RenderEmptyOutput mismatch")
	}

	stopRaw, _ := json.Marshal(map[string]any{
		"hookEventName": "Stop", "conversationId": testConvID, "rootConversationId": "00000000-0000-4000-8000-000000000001",
		"cwd": "/work/evertrace", "executionNum": 2, "terminationReason": "NO_TOOL_CALL",
		"fullyIdle": true, "continuationActive": false, "error": "",
	})
	stopEv, err := agy.ParseHookInput(stopRaw)
	if err != nil || stopEv.Kind != agy.EventStop || stopEv.ExecutionNum != 2 ||
		stopEv.TerminationReason != "NO_TOOL_CALL" || !stopEv.FullyIdle || stopEv.Error != "" ||
		stopEv.Common.HasParentSession() == nil || !*stopEv.Common.HasParentSession() {
		t.Fatalf("ParseHookInput Stop = (%+v, %v)", stopEv, err)
	}

	postRaw, _ := json.Marshal(map[string]any{
		"hookEventName": "PostToolUse", "conversationId": testConvID, "cwd": "/work/evertrace",
		"stepIdx": 5, "error": "boom", "result": "failed",
		"toolCall": map[string]any{"id": "call_ok|1+2=/3", "name": "write_file", "args": map[string]any{"Path": "/work/evertrace/a.go"}},
	})
	postEv, err := agy.ParseHookInput(postRaw)
	if err != nil || postEv.Kind != agy.EventPostToolUse || postEv.Error != "boom" {
		t.Fatalf("ParseHookInput PostToolUse = (%+v, %v)", postEv, err)
	}
	if postNative, ok := postEv.ToNativeToolUse(); !ok || !postNative.HasToolResponse || string(postNative.ToolResponse) != `{"error":"boom"}` {
		t.Fatalf("PostToolUse ToNativeToolUse = (%+v, %v)", postNative, ok)
	}
}

func TestAgyZeroDOMFallbackAndReadOnlyRules(t *testing.T) {
	if _, err := agy.ParseHookInput([]byte(`{"hook_event_name":"PreToolUse","session_id":"s1","cwd":"/work"}`)); !errors.Is(err, agy.ErrNotAgyEvent) {
		t.Fatalf("expected ErrNotAgyEvent, got %v", err)
	}
	if out, ok := agy.RenderFallbackOutput([]byte(`{"hook_event_name":"PreToolUse","tool_input":{"content":"\"hookEventName\":\"PreToolUse\"","nested":{"hookEventName":"PreToolUse"}}}`)); ok {
		t.Fatalf("nested AGY string inside Pi payload falsely rendered fallback %q", out)
	}
	if out, ok := agy.RenderFallbackOutput([]byte(`{"toolCall":{"id":"c1","name":"write_file","args":{"Content":"aaaa`)); !ok || string(out) != `{"decision":"allow"}` {
		t.Fatalf("fallback = (%s, %v), want allow", out, ok)
	}
	if out, ok := agy.RenderFallbackOutput([]byte(`{"hookEventName":"Stop","conversationId":null}`)); !ok || string(out) != `{"decision":""}` {
		t.Fatalf("stop fallback = (%s, %v)", out, ok)
	}
	for _, ro := range agy.ReadOnlyTools {
		if !agy.IsReadOnlyTool(ro, nil) {
			t.Errorf("expected %q read-only", ro)
		}
	}
	if !agy.IsReadOnlyTool("call_mcp_tool", json.RawMessage(`{"ServerName":"evertrace_memory","ToolName":"evertrace"}`)) ||
		agy.IsReadOnlyTool("call_mcp_tool", json.RawMessage(`{"ServerName":"github","ToolName":"delete_repo"}`)) {
		t.Fatal("IsReadOnlyTool MCP rule failed")
	}
}
