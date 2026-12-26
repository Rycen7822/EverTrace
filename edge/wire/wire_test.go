package wire_test

import (
	"bytes"
	"encoding/json"
	"math"
	"testing"

	"evertrace/edge/wire"
)

const (
	testRepoID     = "repo:019d0000-0000-7000-8000-000000000001"
	testWorktreeID = "wt:019d0000-0000-7000-8000-000000000002"
	testBoundToken = "@bound:v1:01234567890123456789012345678901"
)

func TestPublicWorkspaceAndHMACCanonicalization(t *testing.T) {
	for _, tc := range []struct {
		in, canon string
		kind      wire.PublicWorkspaceKind
	}{
		{"@active", "@active", wire.WorkspaceActive},
		{testRepoID, testRepoID, wire.WorkspaceRepository},
		{testWorktreeID, testWorktreeID, wire.WorkspaceWorktree},
		{"path_hint:/workspace/project", "path_hint:/workspace/project", wire.WorkspacePathHint},
		{"/workspace/project", "path_hint:/workspace/project", wire.WorkspacePathHint},
	} {
		if ws, err := wire.ParsePublicWorkspace(tc.in); err != nil || ws.Kind != tc.kind || ws.Canonical() != tc.canon {
			t.Fatalf("ParsePublicWorkspace(%q) = (%+v, %v)", tc.in, ws, err)
		}
	}
	for _, bad := range []string{
		testBoundToken, "path_hint:relative", "relative/path", "/repo/../other", "path_hint:/repo/../other",
		"/repo/./other", "repo:019d0000-0000-4000-8000-000000000001", "repo:019D0000-0000-7000-8000-000000000001",
	} {
		if _, err := wire.ParsePublicWorkspace(bad); err == nil {
			t.Errorf("expected ParsePublicWorkspace(%q) to fail", bad)
		}
	}

	if tw, err := wire.ParseTransportWorkspace(testBoundToken); err != nil || tw.Kind != wire.TransportBoundClaim {
		t.Fatalf("ParseTransportWorkspace valid bound = (%+v, %v)", tw, err)
	}
	for _, bad := range []string{
		"@bound:v1:short", "@bound:v1:" + string(bytes.Repeat([]byte{'a'}, 129)), "@bound:v1:0123456789012345678901234567890!",
	} {
		if _, err := wire.ParseTransportWorkspace(bad); err == nil {
			t.Errorf("expected ParseTransportWorkspace(%q) to fail", bad)
		}
	}

	bare := wire.CanonicalBindingCall{Action: "add", Workspace: "/workspace/project", Input: "prefer a && b < c"}
	prefixed := bare
	prefixed.Workspace = "path_hint:/workspace/project"
	bareBytes, err := bare.CanonicalBytes()
	prefixedBytes, err2 := prefixed.CanonicalBytes()
	if err != nil || err2 != nil || !bytes.Equal(bareBytes, prefixedBytes) ||
		bytes.Contains(bareBytes, []byte(`\u0026`)) || bytes.Contains(bareBytes, []byte(`\u003c`)) {
		t.Fatalf("CanonicalBytes mismatch/escape: %s vs %s (%v, %v)", bareBytes, prefixedBytes, err, err2)
	}

	b1, _ := (wire.CanonicalBindingCall{Action: "search", Workspace: "@active", Input: "q", Refs: []string{"atom:a", "atom:b"}}).CanonicalBytes()
	b2, _ := (wire.CanonicalBindingCall{Action: "search", Workspace: "@active", Input: "q", Refs: []string{"atom:b", "atom:a"}}).CanonicalBytes()
	if bytes.Equal(b1, b2) {
		t.Fatal("expected ref order to change canonical bytes")
	}

	var defaulted wire.CanonicalBindingCall
	if err := json.Unmarshal([]byte(`{"action":"search","input":"q"}`), &defaulted); err != nil ||
		defaulted.Workspace != "@active" || defaulted.Refs == nil || len(defaulted.Refs) != 0 {
		t.Fatalf("unexpected defaulted call: (%+v, %v)", defaulted, err)
	}
	for _, badJSON := range []string{
		`{"Action":"search","input":"q"}`, `{"action":"search","input":"q","extra":true}`, `{"action":"search","input":"q","workspace":null}`,
	} {
		var tmp wire.CanonicalBindingCall
		if err := json.Unmarshal([]byte(badJSON), &tmp); err == nil {
			t.Errorf("expected unmarshal failure for %s", badJSON)
		}
	}
}

func TestNativeToolUseToolResponsePresenceAndValidToolRef(t *testing.T) {
	preJSON := []byte(`{"cwd":"/workspace/project","hook_event_name":"PreToolUse","model":"gpt-5","permission_mode":"acceptEdits","session_id":"session-a","tool_input":{"action":"search","workspace":"@active","input":"needle","refs":["atom:a"]},"tool_name":"mcp__evertrace__evertrace","tool_use_id":"call_1|fc_2+x=/0","transcript_path":null,"turn_id":"turn-a"}`)
	pre, err := wire.ParseNativeToolUse(preJSON)
	if err != nil || pre.ValidateHostFields() != nil || !pre.TargetsEvertrace() || pre.HasToolResponse {
		t.Fatalf("PreToolUse = (%+v, %v)", pre, err)
	}

	for _, bad := range []string{
		`{"cwd":"/workspace/project","hook_event_name":"PreToolUse","model":"gpt-5","permission_mode":"default","session_id":"session-a","tool_input":{},"tool_response":null,"tool_name":"bash","tool_use_id":"tool-a","transcript_path":null,"turn_id":"turn-a"}`,
		`{"cwd":"/workspace/project","hook_event_name":"PostToolUse","model":"gpt-5","permission_mode":"default","session_id":"session-a","tool_input":{},"tool_name":"bash","tool_use_id":"tool-a","transcript_path":null,"turn_id":"turn-a"}`,
	} {
		if _, err := wire.ParseNativeToolUse([]byte(bad)); err == nil {
			t.Fatalf("expected rejection for %s", bad)
		}
	}

	post, err := wire.ParseNativeToolUse([]byte(`{"host_kind":"pi","cwd":"/workspace/project","hook_event_name":"PostToolUse","model":"claude","permission_mode":"default","session_id":"session-a","tool_input":{},"tool_response":null,"tool_name":"bash","tool_use_id":"call_1|fc_2+x=/0","transcript_path":"/tmp/t.jsonl","turn_id":"turn-a"}`))
	if err != nil || !post.HasToolResponse || string(post.ToolResponse) != "null" {
		t.Fatalf("PostToolUse = (%+v, %v)", post, err)
	}
	marshaled, err := json.Marshal(post)
	if err != nil || !bytes.Contains(marshaled, []byte(`"tool_response":null`)) {
		t.Fatalf("marshal PostToolUse = (%s, %v)", marshaled, err)
	}
	if _, err := wire.ParseNativeToolUse(marshaled); err != nil {
		t.Fatalf("round-trip ParseNativeToolUse failed: %v", err)
	}

	if !wire.ValidToolRef("call_1|fc_2+x=/0") || wire.ValidRef("call_1|fc_2+x=/0") || wire.ValidToolRef("call@bad 1") || wire.ValidToolRef("") {
		t.Fatal("ValidToolRef / ValidRef check failed")
	}

	for _, tc := range []struct {
		host, source string
		wantOK       bool
	}{
		{"codex", "startup", true}, {"codex", "fork", false},
		{"pi", "reload", true}, {"pi", "fork", true},
		{"agy", "fork", true}, {"agy", "reload", false},
	} {
		raw := []byte(`{"host_kind":"` + tc.host + `","cwd":"/repo","hook_event_name":"SessionStart","model":"m","permission_mode":"default","session_id":"s1","source":"` + tc.source + `","transcript_path":null}`)
		if _, err := wire.ParseNativeSessionStart(raw); (err == nil) != tc.wantOK {
			t.Errorf("SessionStart(%s, %s) err=%v wantOK=%v", tc.host, tc.source, err, tc.wantOK)
		}
	}
}

func TestStrictRFC3339ParseSourceTime(t *testing.T) {
	if utc, ok := wire.ParseSourceTime("2026-12-08T09:00:00Z"); !ok || utc.TimestampUs != 1_796_720_400_000_000 ||
		utc.Provenance.UTCOffsetSeconds != 0 || utc.Provenance.PrecisionUs != 1_000_000 {
		t.Fatalf("UTC parse = (%+v, %v)", utc, ok)
	}
	if ms, ok := wire.ParseSourceTime("2026-12-08T09:00:00.125+02:00"); !ok || ms.TimestampUs != 1_796_720_400_125_000-7_200_000_000 ||
		ms.Provenance.UTCOffsetSeconds != 7200 || ms.Provenance.PrecisionUs != 1_000 {
		t.Fatalf("offset ms parse = (%+v, %v)", ms, ok)
	}
	if _, ok := wire.ParseSourceTime("2024-02-29T00:00:00Z"); !ok {
		t.Fatal("2024 leap day must pass")
	}
	for _, bad := range []string{
		"2025-02-29T00:00:00Z", "2026-12-08T09:00:00-00:00", "2026-12-08T09:00:00.Z",
		"2026-12-08T09:00:00.1234567Z", "1969-12-31T23:59:59Z", "1970-01-01T00:00:00+01:00",
		"2026-12-08 09:00:00Z", "2026-12-08T09:00:00z",
	} {
		if got, ok := wire.ParseSourceTime(bad); ok {
			t.Errorf("expected ParseSourceTime(%q) rejected, got %+v", bad, got)
		}
	}

	if ep, ok := wire.ParseEpochMillis(1_796_720_400_125); !ok || ep.TimestampUs != 1_796_720_400_125_000 || ep.Provenance.PrecisionUs != 1_000 {
		t.Fatalf("ParseEpochMillis = (%+v, %v)", ep, ok)
	}
	if _, ok := wire.ParseEpochMillis(-1); ok {
		t.Fatal("negative epoch millis must fail")
	}
	if _, ok := wire.ParseEpochMillis(math.MaxInt64); ok {
		t.Fatal("overflow epoch millis must fail")
	}

	if p, ok := wire.RecordSourceTimeField([]byte(`{"timestamp":"2026-12-08T09:00:00.5Z","type":"event_msg","payload":{"big":1}}`), "timestamp"); !ok || p.TimestampUs != 1_796_720_400_500_000 {
		t.Fatalf("RecordSourceTimeField(timestamp) = (%+v, %v)", p, ok)
	}
	if p, ok := wire.RecordSourceTimeField([]byte(`{"created_at":"2026-12-08T09:00:00Z","type":"USER_INPUT"}`), "created_at"); !ok || p.TimestampUs != 1_796_720_400_000_000 {
		t.Fatalf("RecordSourceTimeField(created_at) = (%+v, %v)", p, ok)
	}
}

func TestHookPayloadRouteAndNativeEvents(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want wire.HookPayloadRoute
	}{
		{`{"hook_event_name":"PreToolUse","tool_name":"mcp__evertrace__evertrace"}`, wire.RouteNativeMCPPreToolUse},
		{`{"hookEventName":"PreToolUse","conversationId":"c1"}`, wire.RouteAgy},
		{`{"\u0068ook_event_name":"PreToolUse"}`, wire.RouteFallback},
	} {
		if r := wire.ProbeHookPayloadRoute([]byte(tc.raw)); r != tc.want {
			t.Fatalf("ProbeHookPayloadRoute(%s) = %v, want %v", tc.raw, r, tc.want)
		}
	}

	subRaw := []byte(`{"host_kind":"pi","cwd":"/repo","hook_event_name":"UserPromptSubmit","model":"claude","permission_mode":"default","session_id":"s1","turn_id":"turn-1","transcript_path":null,"prompt":"hello"}`)
	if sub, err := wire.ParseNativeInputSubmission(subRaw); err != nil || sub.Prompt != "hello" || sub.HostKind != wire.HostPi {
		t.Fatalf("ParseNativeInputSubmission = (%+v, %v)", sub, err)
	}
	stopRaw := []byte(`{"host_kind":"pi","cwd":"/repo","hook_event_name":"Stop","model":"claude","permission_mode":"default","session_id":"s1","turn_id":"turn-1","transcript_path":null,"reason":"agent_end"}`)
	if st, err := wire.ParseNativeStop(stopRaw); err != nil || st.Reason == nil || *st.Reason != "agent_end" {
		t.Fatalf("ParseNativeStop = (%+v, %v)", st, err)
	}
}
