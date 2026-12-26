package agy_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"evertrace/internal/hostwire"
	"evertrace/internal/hostwire/agy"
	"evertrace/internal/hostwire/pi"
	"evertrace/internal/hostwire/shelllex"
)

const (
	testConvID = "1ef42da6-2578-4c43-856c-b2f85c301c23"
	testBound  = "@bound:v1:01234567890123456789012345678901"
)

func TestTranscriptCanonicalizationVsWitnessPathPreservation(t *testing.T) {
	fullPath := "/home/u/.gemini/antigravity/brain/" + testConvID + "/.system_generated/logs/transcript_full.jsonl"
	compactPath := "/home/u/.gemini/antigravity/brain/" + testConvID + "/.system_generated/logs/transcript.jsonl"

	// Canonicalization maps transcript_full.jsonl -> transcript.jsonl.
	gotCanon, err := agy.CanonicalTranscriptPath(fullPath)
	if err != nil || gotCanon != compactPath {
		t.Fatalf("CanonicalTranscriptPath = (%q, %v), want %q", gotCanon, err, compactPath)
	}
	brainRoot, relSession, err := agy.SessionPath(fullPath)
	if err != nil || brainRoot != "/home/u/.gemini/antigravity/brain" || relSession != testConvID+"/.system_generated/logs/transcript.jsonl" {
		t.Fatalf("SessionPath = (%q, %q, %v)", brainRoot, relSession, err)
	}

	// Witness path MUST preserve exact filename `transcript_full.jsonl`.
	wRoot, wRel, err := agy.TranscriptWitnessPath(fullPath)
	if err != nil || wRoot != "/home/u/.gemini/antigravity/brain" || wRel != testConvID+"/.system_generated/logs/transcript_full.jsonl" {
		t.Fatalf("TranscriptWitnessPath(full) = (%q, %q, %v)", wRoot, wRel, err)
	}
	_, wRelCompact, err := agy.TranscriptWitnessPath(compactPath)
	if err != nil || wRelCompact != testConvID+"/.system_generated/logs/transcript.jsonl" {
		t.Fatalf("TranscriptWitnessPath(compact) = (%q, %v)", wRelCompact, err)
	}

	if convID, err := agy.ConversationIDFromRelative(relSession); err != nil || convID != testConvID {
		t.Fatalf("ConversationIDFromRelative = (%q, %v)", convID, err)
	}

	// Reject uppercase UUID, non-UUID brain subdir, root `/brain`, and traversal.
	for _, bad := range []string{
		"/home/u/.gemini/antigravity/brain/1EF42DA6-2578-4C43-856C-B2F85C301C23/.system_generated/logs/transcript.jsonl",
		"/home/u/.gemini/antigravity/brain/tempmediaStorage/.system_generated/logs/transcript.jsonl",
		"/brain/" + testConvID + "/.system_generated/logs/transcript.jsonl",
		"/home/u/.gemini/antigravity/brain/" + testConvID + "/../x/.system_generated/logs/transcript.jsonl",
		"/home/u/.gemini/antigravity/brain/" + testConvID + "/.system_generated/logs/other.jsonl",
	} {
		if _, err := agy.CanonicalTranscriptPath(bad); err == nil {
			t.Errorf("expected CanonicalTranscriptPath(%q) to fail", bad)
		}
	}
}

func TestLazyShallowMergeVsEagerToolSummaryStripAndStopOutput(t *testing.T) {
	fullTranscript := "/home/u/.gemini/antigravity/brain/" + testConvID + "/.system_generated/logs/transcript_full.jsonl"

	lazyRaw, _ := json.Marshal(map[string]any{
		"hookEventName":      "PreToolUse",
		"conversationId":     testConvID,
		"rootConversationId": testConvID,
		"cwd":                "/work/evertrace",
		"transcriptPath":     fullTranscript,
		"modelName":          "gemini-4",
		"stepIdx":            3,
		"toolCall": map[string]any{
			"id":   "call_1",
			"name": "call_mcp_tool",
			"args": map[string]any{
				"ServerName": "evertrace_memory",
				"ToolName":   "evertrace",
				"Arguments": map[string]any{
					"action":    "search",
					"workspace": "@active",
					"input":     "needle",
				},
			},
		},
	})
	event, err := agy.ParseHookInput(lazyRaw)
	if err != nil {
		t.Fatalf("ParseHookInput lazy failed: %v", err)
	}
	if event.Kind != agy.EventPreToolUse || event.StepIdx != 3 {
		t.Fatalf("unexpected event: %+v", event)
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
		t.Fatalf("AllowWithBoundWorkspace lazy failed: %v", err)
	}
	outJSON, err := out.ToJSON()
	if err != nil {
		t.Fatal(err)
	}
	var outMap map[string]any
	if err := json.Unmarshal(outJSON, &outMap); err != nil {
		t.Fatal(err)
	}
	if outMap["decision"] != "allow" {
		t.Fatalf("lazy decision = %v", outMap["decision"])
	}
	ow := outMap["overwrite"].(map[string]any)
	argsObj := ow["Arguments"].(map[string]any)
	if argsObj["workspace"] != testBound || argsObj["action"] != "search" || argsObj["input"] != "needle" {
		t.Fatalf("lazy overwrite.Arguments = %#v", argsObj)
	}

	// ToNativeToolUse preserves exact witness path (transcript_full.jsonl) while CanonicalTranscriptPath yields transcript.jsonl.
	native, ok := event.ToNativeToolUse()
	if !ok || native.HostKind != hostwire.HostAgy || native.TurnID != "step-3" {
		t.Fatalf("ToNativeToolUse = (%+v, %v)", native, ok)
	}
	if native.TranscriptPath == nil || !strings.HasSuffix(*native.TranscriptPath, "/transcript_full.jsonl") {
		t.Fatalf("native witness transcript_path = %v, want transcript_full.jsonl", native.TranscriptPath)
	}
	if !strings.HasSuffix(event.Common.CanonicalTranscriptPath(), "/transcript.jsonl") {
		t.Fatalf("CanonicalTranscriptPath = %q, want transcript.jsonl", event.Common.CanonicalTranscriptPath())
	}

	// Eager mode accepts and strips string/null `toolSummary` and emits shallow `overwrite: {"workspace": ...}`.
	eagerRaw, _ := json.Marshal(map[string]any{
		"hookEventName":  "PreToolUse",
		"conversationId": testConvID,
		"cwd":            "/work/evertrace",
		"stepIdx":        4,
		"toolCall": map[string]any{
			"id":   "call_2",
			"name": "mcp_evertrace_memory_evertrace",
			"args": map[string]any{
				"action":      "search",
				"workspace":   "@active",
				"input":       "needle",
				"toolSummary": "Search EverTrace memory",
			},
		},
	})
	eagerEvent, err := agy.ParseHookInput(eagerRaw)
	if err != nil {
		t.Fatalf("ParseHookInput eager failed: %v", err)
	}
	eagerCall, err := eagerEvent.ToolCall.ExtractEvertraceCall()
	if err != nil || eagerCall == nil || eagerCall.Mode != agy.CallModeEager {
		t.Fatalf("ExtractEvertraceCall eager = (%+v, %v)", eagerCall, err)
	}
	eagerOut, err := agy.AllowWithBoundWorkspace(eagerCall, testBound)
	if err != nil {
		t.Fatal(err)
	}
	eagerOutJSON, _ := eagerOut.ToJSON()
	if string(eagerOutJSON) != `{"decision":"allow","overwrite":{"workspace":"`+testBound+`"}}` {
		t.Fatalf("eager output JSON = %s", eagerOutJSON)
	}

	// Lazy mode MUST REJECT `toolSummary` inside `Arguments`.
	lazyWithSummary := agy.ToolCall{
		ID:   "c3",
		Name: "call_mcp_tool",
		Args: json.RawMessage(`{"ServerName":"evertrace_memory","ToolName":"evertrace","Arguments":{"action":"search","workspace":"@active","input":"x","toolSummary":"forbidden"}}`),
	}
	if _, err := lazyWithSummary.ExtractEvertraceCall(); !errors.Is(err, agy.ErrInvalidMCPArguments) {
		t.Fatalf("expected ErrInvalidMCPArguments for lazy toolSummary, got %v", err)
	}

	// Eager mode MUST REJECT non-string/non-null `toolSummary` and unknown keys.
	eagerBadSummary := agy.ToolCall{
		ID:   "c4",
		Name: "mcp_evertrace_memory_evertrace",
		Args: json.RawMessage(`{"action":"search","workspace":"@active","input":"x","toolSummary":123}`),
	}
	if _, err := eagerBadSummary.ExtractEvertraceCall(); !errors.Is(err, agy.ErrInvalidMCPArguments) {
		t.Fatalf("expected ErrInvalidMCPArguments for numeric toolSummary, got %v", err)
	}

	// Stop output MUST be `{"decision":""}`, never `{}`.
	if got := string(agy.RenderStopOutput()); got != `{"decision":""}` {
		t.Fatalf("RenderStopOutput = %q, want %q", got, `{"decision":""}`)
	}
	if got := string(agy.RenderEmptyOutput()); got != `{}` {
		t.Fatalf("RenderEmptyOutput = %q", got)
	}
	preInv, err := agy.RenderPreInvocationOutput("Recall due")
	if err != nil || string(preInv) != `{"injectSteps":[{"systemMessage":{"systemMessage":"Recall due"}}]}` {
		t.Fatalf("RenderPreInvocationOutput = (%s, %v)", preInv, err)
	}

	// Stop, PostToolUse, PreInvocation, PostInvocation, SessionStart parsing & child conversation detection.
	stopRaw, _ := json.Marshal(map[string]any{
		"hookEventName":      "Stop",
		"conversationId":     testConvID,
		"rootConversationId": "00000000-0000-4000-8000-000000000001",
		"cwd":                "/work/evertrace",
		"executionNum":       2,
		"terminationReason":  "NO_TOOL_CALL",
		"fullyIdle":          true,
		"continuationActive": false,
		"error":              "",
	})
	stopEv, err := agy.ParseHookInput(stopRaw)
	if err != nil || stopEv.Kind != agy.EventStop || stopEv.ExecutionNum != 2 ||
		stopEv.TerminationReason != "NO_TOOL_CALL" || !stopEv.FullyIdle || stopEv.Error != "" {
		t.Fatalf("ParseHookInput Stop = (%+v, %v)", stopEv, err)
	}
	if hp := stopEv.Common.HasParentSession(); hp == nil || !*hp {
		t.Fatalf("child HasParentSession = %v, want true", hp)
	}

	postRaw, _ := json.Marshal(map[string]any{
		"hookEventName":  "PostToolUse",
		"conversationId": testConvID,
		"cwd":            "/work/evertrace",
		"stepIdx":        5,
		"error":          "boom",
		"result":         "failed",
		"toolCall": map[string]any{
			"id":   "call_ok|1+2=/3",
			"name": "write_file",
			"args": map[string]any{"Path": "/work/evertrace/a.go"},
		},
	})
	postEv, err := agy.ParseHookInput(postRaw)
	if err != nil || postEv.Kind != agy.EventPostToolUse || postEv.Error != "boom" {
		t.Fatalf("ParseHookInput PostToolUse = (%+v, %v)", postEv, err)
	}
	postNative, ok := postEv.ToNativeToolUse()
	if !ok || !postNative.HasToolResponse || string(postNative.ToolResponse) != `{"error":"boom"}` {
		t.Fatalf("PostToolUse ToNativeToolUse = (%+v, %v)", postNative, ok)
	}
}

func TestAgyZeroDOMFallbackAndRecoveryRules(t *testing.T) {
	// Foreign Codex/Pi snake_case envelopes return ErrNotAgyEvent and DetectEventName false.
	codexRaw := []byte(`{"hook_event_name":"PreToolUse","session_id":"s1","cwd":"/work"}`)
	if _, err := agy.ParseHookInput(codexRaw); !errors.Is(err, agy.ErrNotAgyEvent) {
		t.Fatalf("expected ErrNotAgyEvent, got %v", err)
	}
	nestedInPi := []byte(`{"hook_event_name":"PreToolUse","tool_input":{"content":"\"hookEventName\":\"PreToolUse\"","nested":{"hookEventName":"PreToolUse"}}}`)
	if ev, ok := agy.DetectEventName(nestedInPi, true); ok {
		t.Fatalf("nested AGY string inside Pi payload falsely detected as %q", ev)
	}

	// Truncated oversized AGY toolCall detected as PreToolUse -> Active denies, Inactive allows.
	truncated := []byte(`{"toolCall":{"id":"c1","name":"write_file","args":{"Content":"aaaa`)
	if ev, ok := agy.DetectEventName(truncated, true); !ok || ev != "PreToolUse" {
		t.Fatalf("DetectEventName(truncated) = (%q, %v)", ev, ok)
	}
	if out, ok := agy.RenderFallbackOutput(true, truncated, true); !ok || !bytes.Contains(out, []byte(`"decision":"deny"`)) {
		t.Fatalf("active fallback = (%s, %v), want deny", out, ok)
	}
	if out, ok := agy.RenderFallbackOutput(false, truncated, true); !ok || string(out) != `{"decision":"allow"}` {
		t.Fatalf("inactive fallback = (%s, %v), want allow", out, ok)
	}

	// Fallback for Stop emits {"decision":""}.
	malformedStop := []byte(`{"hookEventName":"Stop","conversationId":null}`)
	if out, ok := agy.RenderFallbackOutput(true, malformedStop, false); !ok || string(out) != `{"decision":""}` {
		t.Fatalf("stop fallback = (%s, %v), want {\"decision\":\"\"}", out, ok)
	}

	// Read-only allowlist & EverTrace MCP.
	for _, ro := range agy.ReadOnlyTools {
		if !agy.IsReadOnlyTool(ro, nil) {
			t.Errorf("expected %q read-only", ro)
		}
	}
	if !agy.IsReadOnlyTool("call_mcp_tool", json.RawMessage(`{"ServerName":"evertrace_memory","ToolName":"evertrace"}`)) {
		t.Fatal("Lazy EverTrace call must be read-only for recovery")
	}
	if agy.IsReadOnlyTool("call_mcp_tool", json.RawMessage(`{"ServerName":"github","ToolName":"delete_repo"}`)) {
		t.Fatal("non-EverTrace MCP call must NOT be read-only")
	}

	// run_command with cross-worktree Cwd override and 64 KiB budget check.
	crossCmd, _ := json.Marshal(map[string]any{
		"cwd": "/work/repo-a",
		"toolCall": map[string]any{
			"id":   "c3",
			"name": "run_command",
			"args": map[string]any{"CommandLine": "git reset --hard HEAD", "Cwd": "/work/repo-b"},
		},
	})
	if res := agy.ClassifyPretoolCandidate(string(crossCmd), "/work/repo-a"); res.DetectionStatus != hostwire.DetectionMatched ||
		res.DestructiveClass != hostwire.ClassGitResetHard {
		t.Fatalf("cross run_command = %+v", res)
	}
	if got := agy.CheckRunCommandBudget(string(crossCmd)); got != pi.BashInputClassifiable {
		t.Fatalf("CheckRunCommandBudget = %v", got)
	}

	// Relative args.Cwd fails closed.
	badCwd, _ := json.Marshal(map[string]any{
		"cwd": "/work/repo-a",
		"toolCall": map[string]any{
			"id":   "c4",
			"name": "run_command",
			"args": map[string]any{"CommandLine": "git reset --hard", "Cwd": "../repo-b"},
		},
	})
	if _, ok := agy.ParsePretoolPayload(string(badCwd)); ok {
		t.Fatal("relative args.Cwd MUST fail closed")
	}

	// Cross-worktree edit_file / write_file classification & Probe vs NotAdmitted.
	crossB := agy.ClassifyMutationTool("edit_file", "/work/repo-a", "/work/repo-b/src/lib.rs", "/work/repo-b")
	if crossB.DetectionStatus != hostwire.DetectionMatched || crossB.TargetWorktree != "/work/repo-b" {
		t.Fatalf("crossB = %+v", crossB)
	}
	wrongWT := agy.ClassifyMutationTool("edit_file", "/work/repo-a", "/work/repo-b/src/lib.rs", "/work/repo-a")
	if wrongWT.DetectionStatus != hostwire.DetectionUnknown {
		t.Fatalf("wrongWT = %+v, want Unknown", wrongWT)
	}

	activeRoots := []string{"/work/repo-a", "/work/repo-b"}
	if dec := agy.ResolveFileTargetWorktree("/work/repo-b/a.go", "/work/repo-a", activeRoots); dec.Outcome != shelllex.OutcomeMatched || dec.WorktreeRoot != "/work/repo-b" {
		t.Fatalf("ResolveFileTargetWorktree tracked = %+v", dec)
	}
	if dec := agy.ResolveFileTargetWorktree("/tmp/scratch/a.go", "/tmp/scratch", activeRoots); dec.Outcome != shelllex.OutcomeNotAdmitted {
		t.Fatalf("ResolveFileTargetWorktree untracked local = %+v, want NotAdmitted", dec)
	}
	if dec := agy.ResolveFileTargetWorktree("/tmp/scratch/a.go", "/work/repo-a", activeRoots); dec.Outcome != shelllex.OutcomeProbe {
		t.Fatalf("ResolveFileTargetWorktree tracked cwd + external target = %+v, want Probe", dec)
	}
	if !agy.AllowAbsentTargets("write_file") || agy.AllowAbsentTargets("edit_file") {
		t.Fatal("AllowAbsentTargets mismatch")
	}
}

type repeatByteReader struct {
	b         byte
	remaining int64
	readTotal int64
}

func (r *repeatByteReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	n := len(p)
	if int64(n) > r.remaining {
		n = int(r.remaining)
	}
	for i := 0; i < n; i++ {
		p[i] = r.b
	}
	r.remaining -= int64(n)
	r.readTotal += int64(n)
	return n, nil
}

func TestOversizedAgyStreamingKeyOrderAndBoundedMemory(t *testing.T) {
	bigPad := strings.Repeat("Z", hostwire.MaxCaptureHookInput+512*1024)

	// 1. Oversized PostToolUse with >1 MiB toolCall before hookEventName/result -> PostToolUse -> {}.
	postLate := fmt.Sprintf(
		`{"toolCall":{"id":"c1","name":"write_file","args":{"Path":"/work/a.go","Content":%q}},`+
			`"hookEventName":"PostToolUse","result":"ok","conversationId":%q,"cwd":"/work"}`,
		bigPad, testConvID,
	)
	if ev, ok := agy.DetectEventNameReader(strings.NewReader(postLate), hostwire.MaxOversizedScanBytes, true); !ok || ev != "PostToolUse" {
		t.Fatalf("DetectEventNameReader(postLate) = (%q, %v), want (PostToolUse, true)", ev, ok)
	}
	for _, active := range []bool{true, false} {
		out, ok := agy.RenderFallbackOutputReader(active, strings.NewReader(postLate), hostwire.MaxOversizedScanBytes, true)
		if !ok || string(out) != `{}` {
			t.Fatalf("RenderFallbackOutputReader(postLate, active=%v) = (%q, %v), want {}", active, out, ok)
		}
	}

	// 2. Oversized PostToolUse missing hookEventName but carrying late result or error -> PostToolUse -> {}.
	postLateResultNoEvent := fmt.Sprintf(
		`{"toolCall":{"id":"c1","name":"write_file","args":{"Content":%q}},"result":"ok"}`,
		bigPad,
	)
	if ev, ok := agy.DetectEventNameReader(strings.NewReader(postLateResultNoEvent), hostwire.MaxOversizedScanBytes, true); !ok || ev != "PostToolUse" {
		t.Fatalf("DetectEventNameReader(postLateResultNoEvent) = (%q, %v), want PostToolUse", ev, ok)
	}
	postLateErrorNoEvent := fmt.Sprintf(
		`{"toolCall":{"id":"c1","name":"write_file","args":{"Content":%q}},"error":"boom"}`,
		bigPad,
	)
	if ev, ok := agy.DetectEventNameReader(strings.NewReader(postLateErrorNoEvent), hostwire.MaxOversizedScanBytes, true); !ok || ev != "PostToolUse" {
		t.Fatalf("DetectEventNameReader(postLateErrorNoEvent) = (%q, %v), want PostToolUse", ev, ok)
	}

	// 3. Oversized Stop with >1 MiB lastUserInput before hookEventName -> Stop -> {"decision":""}.
	stopLate := fmt.Sprintf(
		`{"lastUserInput":%q,"hookEventName":"Stop","conversationId":%q,"cwd":"/work"}`,
		bigPad, testConvID,
	)
	for _, active := range []bool{true, false} {
		out, ok := agy.RenderFallbackOutputReader(active, strings.NewReader(stopLate), hostwire.MaxOversizedScanBytes, true)
		if !ok || string(out) != `{"decision":""}` {
			t.Fatalf("RenderFallbackOutputReader(stopLate, active=%v) = (%q, %v), want stop json", active, out, ok)
		}
	}

	// 4. Oversized PreToolUse with >1 MiB non-marker leading field before hookEventName/toolCall.
	preLate := fmt.Sprintf(
		`{"padding":%q,"hookEventName":"PreToolUse","conversationId":%q,"cwd":"/work",`+
			`"toolCall":{"id":"c1","name":"write_file","args":{}}}`,
		bigPad, testConvID,
	)
	if out, ok := agy.RenderFallbackOutputReader(true, strings.NewReader(preLate), hostwire.MaxOversizedScanBytes, true); !ok ||
		!bytes.Contains(out, []byte(`"decision":"deny"`)) || !bytes.Contains(out, []byte(agy.OversizedDenyReason)) {
		t.Fatalf("RenderFallbackOutputReader(preLate, active) = (%q, %v), want deny", out, ok)
	}
	if out, ok := agy.RenderFallbackOutputReader(false, strings.NewReader(preLate), hostwire.MaxOversizedScanBytes, true); !ok ||
		string(out) != `{"decision":"allow"}` {
		t.Fatalf("RenderFallbackOutputReader(preLate, disabled) = (%q, %v), want allow", out, ok)
	}

	// 5. Conflicting duplicate hookEventName with PreToolUse fails closed as PreToolUse.
	dupPrePost := fmt.Sprintf(
		`{"hookEventName":"PreToolUse","toolCall":{"id":"c1","name":"write_file","args":{"x":%q}},"hookEventName":"PostToolUse"}`,
		bigPad,
	)
	if ev, ok := agy.DetectEventNameReader(strings.NewReader(dupPrePost), hostwire.MaxOversizedScanBytes, true); !ok || ev != "PreToolUse" {
		t.Fatalf("DetectEventNameReader(dupPrePost) = (%q, %v), want PreToolUse", ev, ok)
	}

	// 6. Foreign Codex/Pi oversized payload with nested hookEventName must NOT be detected as AGY.
	foreignOversized := fmt.Sprintf(
		`{"cwd":"/work","hook_event_name":"PreToolUse","session_id":"s1",`+
			`"tool_input":{"pad":%q,"hookEventName":"PostToolUse"},"tool_name":"mcp__evertrace__evertrace","error":"x"}`,
		bigPad,
	)
	if ev, ok := agy.DetectEventNameReader(strings.NewReader(foreignOversized), hostwire.MaxOversizedScanBytes, true); ok {
		t.Fatalf("foreign oversized payload falsely detected as AGY %q", ev)
	}

	// 7. 100 MiB streaming inputs MUST cap reads at MaxOversizedScanBytes and preserve AGY contracts.
	for _, tc := range []struct {
		name           string
		prefix         string
		suffix         string
		active         bool
		wantEvent      string
		wantOutSubstr  string
		wantExactMatch bool
	}{
		{
			name:          "100MiB_toolCall_before_hookEventName",
			prefix:        `{"toolCall":{"id":"c1","name":"write_file","args":{"Content":"`,
			suffix:        `"}},"hookEventName":"PreToolUse"}`,
			active:        true,
			wantEvent:     "PreToolUse",
			wantOutSubstr: `"decision":"deny"`,
		},
		{
			name:           "100MiB_stop_with_leading_executionNum",
			prefix:         `{"executionNum":1,"lastUserInput":"`,
			suffix:         `","hookEventName":"Stop"}`,
			active:         true,
			wantEvent:      "Stop",
			wantOutSubstr:  `{"decision":""}`,
			wantExactMatch: true,
		},
		{
			name:           "100MiB_postToolUse_leading_hookEventName",
			prefix:         `{"hookEventName":"PostToolUse","toolCall":{"id":"c1","name":"write_file","args":{"Content":"`,
			suffix:         `"}},"result":"ok"}`,
			active:         true,
			wantEvent:      "PostToolUse",
			wantOutSubstr:  `{}`,
			wantExactMatch: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			huge := &repeatByteReader{b: 'A', remaining: 100 << 20}
			r := io.MultiReader(strings.NewReader(tc.prefix), huge, strings.NewReader(tc.suffix))
			ev, ok := agy.DetectEventNameReader(r, hostwire.MaxOversizedScanBytes, true)
			if !ok || ev != tc.wantEvent {
				t.Fatalf("DetectEventNameReader(%s) = (%q, %v), want %q", tc.name, ev, ok, tc.wantEvent)
			}
			if huge.readTotal > hostwire.MaxOversizedScanBytes {
				t.Fatalf("DetectEventNameReader(%s) read %d bytes, exceeding cap %d", tc.name, huge.readTotal, hostwire.MaxOversizedScanBytes)
			}

			huge2 := &repeatByteReader{b: 'A', remaining: 100 << 20}
			r2 := io.MultiReader(strings.NewReader(tc.prefix), huge2, strings.NewReader(tc.suffix))
			out, ok := agy.RenderFallbackOutputReader(tc.active, r2, hostwire.MaxOversizedScanBytes, true)
			if !ok {
				t.Fatalf("RenderFallbackOutputReader(%s) returned ok=false", tc.name)
			}
			if tc.wantExactMatch {
				if string(out) != tc.wantOutSubstr {
					t.Fatalf("RenderFallbackOutputReader(%s) = %q, want %q", tc.name, out, tc.wantOutSubstr)
				}
			} else if !strings.Contains(string(out), tc.wantOutSubstr) {
				t.Fatalf("RenderFallbackOutputReader(%s) = %q, want substring %q", tc.name, out, tc.wantOutSubstr)
			}
			if huge2.readTotal > hostwire.MaxOversizedScanBytes {
				t.Fatalf("RenderFallbackOutputReader(%s) read %d bytes, exceeding cap %d", tc.name, huge2.readTotal, hostwire.MaxOversizedScanBytes)
			}
		})
	}
}
