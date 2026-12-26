package codex_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math"
	"strings"
	"testing"

	"evertrace/internal/hostwire/codex"
	"evertrace/internal/hostwire/jsonscan"
)

const (
	testRepoID     = "repo:019d0000-0000-7000-8000-000000000001"
	testWorktreeID = "wt:019d0000-0000-7000-8000-000000000002"
	testBoundToken = "@bound:v1:01234567890123456789012345678901"
)

func TestPublicWorkspaceAndHMACCanonicalization(t *testing.T) {
	if ws, err := codex.ParsePublicWorkspace("@active"); err != nil || ws.Kind != codex.WorkspaceActive || ws.Canonical() != "@active" {
		t.Fatalf("@active parse = (%+v, %v)", ws, err)
	}
	if ws, err := codex.ParsePublicWorkspace(testRepoID); err != nil || ws.Kind != codex.WorkspaceRepository || ws.Canonical() != testRepoID {
		t.Fatalf("repo parse = (%+v, %v)", ws, err)
	}
	if ws, err := codex.ParsePublicWorkspace(testWorktreeID); err != nil || ws.Kind != codex.WorkspaceWorktree || ws.Canonical() != testWorktreeID {
		t.Fatalf("wt parse = (%+v, %v)", ws, err)
	}
	if ws, err := codex.ParsePublicWorkspace("path_hint:/workspace/project"); err != nil || ws.Kind != codex.WorkspacePathHint || ws.Canonical() != "path_hint:/workspace/project" {
		t.Fatalf("path_hint parse = (%+v, %v)", ws, err)
	}
	if ws, err := codex.ParsePublicWorkspace("/workspace/project"); err != nil || ws.Kind != codex.WorkspacePathHint || ws.Canonical() != "path_hint:/workspace/project" {
		t.Fatalf("bare abs path parse = (%+v, %v)", ws, err)
	}

	// Reject internal claims, relative paths, traversal, bad UUIDs.
	for _, bad := range []string{
		testBoundToken,
		"path_hint:relative",
		"relative/path",
		"/repo/../other",
		"path_hint:/repo/../other",
		"/repo/./other",
		"repo:019d0000-0000-4000-8000-000000000001", // v4 not v7
		"repo:019D0000-0000-7000-8000-000000000001", // uppercase
	} {
		if _, err := codex.ParsePublicWorkspace(bad); err == nil {
			t.Errorf("expected ParsePublicWorkspace(%q) to fail", bad)
		}
	}

	// TransportWorkspace accepts valid @bound:v1:<32..=128>, rejects short/bad tokens.
	if tw, err := codex.ParseTransportWorkspace(testBoundToken); err != nil || tw.Kind != codex.TransportBoundClaim {
		t.Fatalf("ParseTransportWorkspace valid bound = (%+v, %v)", tw, err)
	}
	for _, bad := range []string{
		"@bound:v1:short",
		"@bound:v1:" + string(bytes.Repeat([]byte{'a'}, 129)),
		"@bound:v1:0123456789012345678901234567890!",
	} {
		if _, err := codex.ParseTransportWorkspace(bad); err == nil {
			t.Errorf("expected ParseTransportWorkspace(%q) to fail", bad)
		}
	}

	// Bare /abs/path and path_hint:/abs/path MUST canonicalize to identical bytes and HMAC-SHA256!
	bare := codex.CanonicalBindingCall{
		Action:    "add",
		Workspace: "/workspace/project",
		Input:     "prefer a && b < c",
		Refs:      nil,
	}
	prefixed := bare
	prefixed.Workspace = "path_hint:/workspace/project"

	bareBytes, err := bare.CanonicalBytes()
	if err != nil {
		t.Fatalf("bare.CanonicalBytes failed: %v", err)
	}
	prefixedBytes, err := prefixed.CanonicalBytes()
	if err != nil {
		t.Fatalf("prefixed.CanonicalBytes failed: %v", err)
	}
	if !bytes.Equal(bareBytes, prefixedBytes) {
		t.Fatalf("canonical bytes differ:\nbare:     %s\nprefixed: %s", bareBytes, prefixedBytes)
	}
	// Verify HTML characters are NOT escaped (\u0026 / \u003c must NOT appear).
	if bytes.Contains(bareBytes, []byte(`\u0026`)) || bytes.Contains(bareBytes, []byte(`\u003c`)) {
		t.Fatalf("canonical JSON unexpectedly HTML-escaped: %s", bareBytes)
	}

	key := bytes.Repeat([]byte{0x42}, 32)
	tagBare, err := codex.MCPCallAuthTag(bare, key)
	if err != nil {
		t.Fatal(err)
	}
	tagPrefixed, err := codex.MCPCallAuthTag(prefixed, key)
	if err != nil {
		t.Fatal(err)
	}
	if tagBare != tagPrefixed {
		t.Fatalf("HMAC tags differ between bare abs path and path_hint:")
	}
	if ok, err := codex.VerifyMCPCallAuthTag(prefixed, key, tagBare); err != nil || !ok {
		t.Fatalf("VerifyMCPCallAuthTag failed: (%v, %v)", ok, err)
	}
	tampered := tagBare
	tampered[0] ^= 1
	if ok, err := codex.VerifyMCPCallAuthTag(prefixed, key, tampered); err != nil || ok {
		t.Fatalf("expected tampered tag rejected: (%v, %v)", ok, err)
	}

	// Byte-exact parity against Rust golden mcp_call_auth_tag vector from fixtures/parity/fts5_cjk_and_protect_golden.json.
	goldenKey, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	goldenInput := []byte(`{"action":"search","input":"needle","workspace":"@active"}`)
	goldenTag := codex.MCPCallAuthTagBytes(goldenInput, goldenKey)
	if got := hex.EncodeToString(goldenTag[:]); got != "fa421e956dae764d4d6bd14c2adc0089f4e4f319ebe939a2fd0964ea20cae4c2" {
		t.Fatalf("MCPCallAuthTagBytes Rust golden mismatch: got %s", got)
	}

	// Ref order changes canonical bytes and HMAC.
	c1 := codex.CanonicalBindingCall{Action: "search", Workspace: "@active", Input: "q", Refs: []string{"atom:a", "atom:b"}}
	c2 := codex.CanonicalBindingCall{Action: "search", Workspace: "@active", Input: "q", Refs: []string{"atom:b", "atom:a"}}
	b1, _ := c1.CanonicalBytes()
	b2, _ := c2.CanonicalBytes()
	if bytes.Equal(b1, b2) {
		t.Fatal("expected ref order to change canonical bytes")
	}

	// Default workspace when omitted in JSON; reject case-mismatched / unknown keys.
	var defaulted codex.CanonicalBindingCall
	if err := json.Unmarshal([]byte(`{"action":"search","input":"q"}`), &defaulted); err != nil {
		t.Fatalf("unmarshal defaulted failed: %v", err)
	}
	if defaulted.Workspace != "@active" || defaulted.Refs == nil || len(defaulted.Refs) != 0 {
		t.Fatalf("unexpected defaulted call: %+v", defaulted)
	}
	for _, badJSON := range []string{
		`{"Action":"search","input":"q"}`,
		`{"action":"search","input":"q","extra":true}`,
		`{"action":"search","input":"q","workspace":null}`,
	} {
		var tmp codex.CanonicalBindingCall
		if err := json.Unmarshal([]byte(badJSON), &tmp); err == nil {
			t.Errorf("expected unmarshal failure for %s", badJSON)
		}
	}
}

func TestNativeToolUseToolResponsePresenceAndValidToolRef(t *testing.T) {
	preJSON := []byte(`{
		"cwd": "/workspace/project",
		"hook_event_name": "PreToolUse",
		"model": "gpt-5",
		"permission_mode": "acceptEdits",
		"session_id": "session-a",
		"tool_input": {"action":"search","workspace":"@active","input":"needle","refs":["atom:a"]},
		"tool_name": "mcp__evertrace__evertrace",
		"tool_use_id": "call_1|fc_2+x=/0",
		"transcript_path": null,
		"turn_id": "turn-a"
	}`)
	pre, err := codex.ParseNativeToolUse(preJSON)
	if err != nil {
		t.Fatalf("ParseNativeToolUse PreToolUse failed: %v", err)
	}
	if err := pre.ValidateHostFields(); err != nil {
		t.Fatalf("ValidateHostFields failed: %v", err)
	}
	if !pre.TargetsEvertrace() || pre.HasToolResponse {
		t.Fatalf("unexpected pre: targets=%v hasResp=%v", pre.TargetsEvertrace(), pre.HasToolResponse)
	}

	// PreToolUse MUST reject tool_response even when JSON null.
	preWithNullResp := []byte(`{
		"cwd": "/workspace/project",
		"hook_event_name": "PreToolUse",
		"model": "gpt-5",
		"permission_mode": "default",
		"session_id": "session-a",
		"tool_input": {},
		"tool_response": null,
		"tool_name": "bash",
		"tool_use_id": "tool-a",
		"transcript_path": null,
		"turn_id": "turn-a"
	}`)
	if _, err := codex.ParseNativeToolUse(preWithNullResp); err == nil {
		t.Fatal("PreToolUse with tool_response: null MUST be rejected")
	}

	// PostToolUse MUST accept tool_response: null and MUST reject absent tool_response.
	postWithNullResp := []byte(`{
		"host_kind": "pi",
		"cwd": "/workspace/project",
		"hook_event_name": "PostToolUse",
		"model": "claude",
		"permission_mode": "default",
		"session_id": "session-a",
		"tool_input": {},
		"tool_response": null,
		"tool_name": "bash",
		"tool_use_id": "call_1|fc_2+x=/0",
		"transcript_path": "/tmp/t.jsonl",
		"turn_id": "turn-a"
	}`)
	post, err := codex.ParseNativeToolUse(postWithNullResp)
	if err != nil {
		t.Fatalf("PostToolUse with tool_response: null failed: %v", err)
	}
	if !post.HasToolResponse || string(post.ToolResponse) != "null" {
		t.Fatalf("post tool_response = (%v, %q)", post.HasToolResponse, post.ToolResponse)
	}
	// Round-trip marshal keeps `"tool_response":null`.
	marshaled, err := json.Marshal(post)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(marshaled, []byte(`"tool_response":null`)) {
		t.Fatalf("marshaled PostToolUse lost tool_response:null: %s", marshaled)
	}
	if _, err := codex.ParseNativeToolUse(marshaled); err != nil {
		t.Fatalf("round-trip ParseNativeToolUse failed: %v", err)
	}

	postMissingResp := []byte(`{
		"cwd": "/workspace/project",
		"hook_event_name": "PostToolUse",
		"model": "gpt-5",
		"permission_mode": "default",
		"session_id": "session-a",
		"tool_input": {},
		"tool_name": "bash",
		"tool_use_id": "tool-a",
		"transcript_path": null,
		"turn_id": "turn-a"
	}`)
	if _, err := codex.ParseNativeToolUse(postMissingResp); err == nil {
		t.Fatal("PostToolUse without tool_response MUST be rejected")
	}

	// ValidRef vs ValidToolRef.
	if !codex.ValidToolRef("call_1|fc_2+x=/0") {
		t.Fatal("ValidToolRef must accept /|+=")
	}
	if codex.ValidRef("call_1|fc_2+x=/0") {
		t.Fatal("ValidRef must reject /|+=")
	}
	if codex.ValidToolRef("call@bad 1") || codex.ValidToolRef("") {
		t.Fatal("ValidToolRef must reject @, space, empty")
	}

	// SessionStart host-specific source validation.
	for _, tc := range []struct {
		host   string
		source string
		wantOK bool
	}{
		{"codex", "startup", true},
		{"codex", "fork", false},
		{"pi", "reload", true},
		{"pi", "fork", true},
		{"agy", "fork", true},
		{"agy", "reload", false},
	} {
		raw := []byte(`{"host_kind":"` + tc.host + `","cwd":"/repo","hook_event_name":"SessionStart","model":"m","permission_mode":"default","session_id":"s1","source":"` + tc.source + `","transcript_path":null}`)
		_, err := codex.ParseNativeSessionStart(raw)
		if (err == nil) != tc.wantOK {
			t.Errorf("SessionStart(%s, %s) err=%v wantOK=%v", tc.host, tc.source, err, tc.wantOK)
		}
	}
}

func TestStrictRFC3339ParseSourceTime(t *testing.T) {
	utc, ok := codex.ParseSourceTime("2026-12-08T09:00:00Z")
	if !ok || utc.TimestampUs != 1_796_720_400_000_000 || utc.Provenance.UTCOffsetSeconds != 0 || utc.Provenance.PrecisionUs != 1_000_000 {
		t.Fatalf("UTC parse = (%+v, %v)", utc, ok)
	}

	ms, ok := codex.ParseSourceTime("2026-12-08T09:00:00.125+02:00")
	if !ok || ms.TimestampUs != 1_796_720_400_125_000-7_200_000_000 || ms.Provenance.UTCOffsetSeconds != 7200 || ms.Provenance.PrecisionUs != 1_000 {
		t.Fatalf("offset ms parse = (%+v, %v)", ms, ok)
	}

	if _, ok := codex.ParseSourceTime("2024-02-29T00:00:00Z"); !ok {
		t.Fatal("2024 leap day must pass")
	}

	for _, bad := range []string{
		"2025-02-29T00:00:00Z",         // non-leap year
		"2026-12-08T09:00:00-00:00",    // -00:00 rejected
		"2026-12-08T09:00:00.Z",        // empty fraction rejected
		"2026-12-08T09:00:00.1234567Z", // >6 fractional digits rejected
		"1969-12-31T23:59:59Z",         // pre-1970 rejected
		"1970-01-01T00:00:00+01:00",    // negative epoch us rejected
		"2026-12-08 09:00:00Z",         // space instead of T
		"2026-12-08T09:00:00z",         // lowercase z
	} {
		if got, ok := codex.ParseSourceTime(bad); ok {
			t.Errorf("expected ParseSourceTime(%q) rejected, got %+v", bad, got)
		}
	}

	ep, ok := codex.ParseEpochMillis(1_796_720_400_125)
	if !ok || ep.TimestampUs != 1_796_720_400_125_000 || ep.Provenance.PrecisionUs != 1_000 {
		t.Fatalf("ParseEpochMillis = (%+v, %v)", ep, ok)
	}
	if _, ok := codex.ParseEpochMillis(-1); ok {
		t.Fatal("negative epoch millis must fail")
	}
	if _, ok := codex.ParseEpochMillis(math.MaxInt64); ok {
		t.Fatal("overflow epoch millis must fail")
	}

	codexRec := []byte(`{"timestamp":"2026-12-08T09:00:00.5Z","type":"event_msg","payload":{"big":1}}`)
	if parsed, ok := codex.RecordSourceTimeField(codexRec, "timestamp"); !ok || parsed.TimestampUs != 1_796_720_400_500_000 {
		t.Fatalf("RecordSourceTimeField(timestamp) = (%+v, %v)", parsed, ok)
	}
	agyRec := []byte(`{"created_at":"2026-12-08T09:00:00Z","type":"USER_INPUT"}`)
	if parsed, ok := codex.RecordSourceTimeField(agyRec, "created_at"); !ok || parsed.TimestampUs != 1_796_720_400_000_000 {
		t.Fatalf("RecordSourceTimeField = (%+v, %v)", parsed, ok)
	}
}

func TestCodexDestructiveClassifierAndRouteProbe(t *testing.T) {
	base := codex.DestructiveCommandInput{
		Cwd:                "/repo",
		WorktreeRoot:       "/repo",
		KnownWorktreeRoots: []string{"/repo", "/wt-b"},
		ProtectedPaths: []codex.ProtectedPath{
			{Path: "/repo/a.go", Kind: codex.ProtectedTracked},
			{Path: "/repo/anchor.txt", Kind: codex.ProtectedAttemptAnchor},
		},
	}

	in := base
	in.Program, in.Args = "git", []string{"reset", "--hard"}
	if res := codex.ClassifyDestructiveCommand(in); res.DetectionStatus != codex.DetectionMatched || res.DestructiveClass != codex.ClassGitResetHard {
		t.Fatalf("git reset --hard = %+v", res)
	}

	in.Program, in.Args = "git", []string{"clean", "-fdx"}
	if res := codex.ClassifyDestructiveCommand(in); res.DetectionStatus != codex.DetectionMatched || res.UntrackedCaptureScope != codex.ScopeStandardAndIgnored {
		t.Fatalf("git clean -fdx = %+v", res)
	}

	in.Program, in.Args = "git", []string{"clean", "-fX"}
	if res := codex.ClassifyDestructiveCommand(in); res.DetectionStatus != codex.DetectionMatched || res.UntrackedCaptureScope != codex.ScopeIgnoredOnly {
		t.Fatalf("git clean -fX = %+v", res)
	}

	in.Program, in.Args = "git", []string{"-C", "/other", "reset", "--hard"}
	if res := codex.ClassifyDestructiveCommand(in); res.DetectionStatus != codex.DetectionUnsupported {
		t.Fatalf("git -C = %+v", res)
	}

	in.Program, in.Args = "bash", []string{"-c", "git reset --hard"}
	if res := codex.ClassifyDestructiveCommand(in); res.DetectionStatus != codex.DetectionUnknown || res.ReasonCode != "complex_shell" {
		t.Fatalf("bash = %+v", res)
	}

	in.Program, in.Args = "rm", []string{"a.go", "anchor.txt"}
	if res := codex.ClassifyDestructiveCommand(in); res.DetectionStatus != codex.DetectionUnknown || res.ReasonCode != "mixed_destructive_classes" {
		t.Fatalf("mixed rm = %+v", res)
	}

	in.Program, in.Args = "rm", []string{"./a.go"}
	if res := codex.ClassifyDestructiveCommand(in); res.DetectionStatus != codex.DetectionUnknown || res.ReasonCode != "non_strict_file_target" {
		t.Fatalf("non-strict rm = %+v", res)
	}

	// Route probing.
	if r := codex.ProbeHookPayloadRoute([]byte(`{"hook_event_name":"PreToolUse","tool_name":"mcp__evertrace__evertrace"}`)); r != codex.RouteNativeMCPPreToolUse {
		t.Fatalf("route = %v, want RouteNativeMCPPreToolUse", r)
	}
	if r := codex.ProbeHookPayloadRoute([]byte(`{"hookEventName":"PreToolUse","conversationId":"c1"}`)); r != codex.RouteAgy {
		t.Fatalf("route = %v, want RouteAgy", r)
	}
	if r := codex.ProbeHookPayloadRoute([]byte(`{"\u0068ook_event_name":"PreToolUse"}`)); r != codex.RouteFallback {
		t.Fatalf("escaped key route = %v, want RouteFallback", r)
	}

	// Oversized native field salvaging (truncated mid-payload).
	truncPost := []byte(`{"host_kind":"pi","hook_event_name":"PostToolUse","session_id":"s1","cwd":"/repo","transcript_path":"/tmp/t.jsonl","tool_name":"bash","tool_response":{"output":"aaaa`)
	fields, ok := codex.ProbeOversizedNativeFields(truncPost)
	if !ok || fields.HostKind != codex.HostPi || fields.HookEventName != "PostToolUse" ||
		fields.SessionID != "s1" || fields.Cwd != "/repo" || fields.ToolName != "bash" ||
		fields.TranscriptPath == nil || *fields.TranscriptPath != "/tmp/t.jsonl" || !fields.Truncated {
		t.Fatalf("ProbeOversizedNativeFields = (%+v, %v)", fields, ok)
	}

	// Oversized NativeToolUse serialized in standard alphabetical order puts
	// tool_input BEFORE tool_name and transcript_path: streaming probe must
	// recover trailing tool_name and transcript_path despite >1 MiB tool_input.
	trPath := "/tmp/sessions/s1.jsonl"
	alphaMCP := codex.NativeToolUse{
		Cwd:            "/workspace/project",
		HookEventName:  codex.EventPreToolUse,
		Model:          "gpt-5",
		PermissionMode: codex.PermissionDefault,
		SessionID:      "s1",
		ToolInput: json.RawMessage(
			`{"action":"add","workspace":"@active","tool_name":"read_file","input":"` +
				strings.Repeat("Z", codex.MaxCaptureHookInput+256) + `"}`,
		),
		ToolName:       codex.EvertraceToolName,
		ToolUseID:      "call-big",
		TranscriptPath: &trPath,
		TurnID:         "turn-1",
	}
	alphaRaw, err := json.Marshal(alphaMCP)
	if err != nil {
		t.Fatalf("marshal oversized NativeToolUse: %v", err)
	}
	if bytes.Index(alphaRaw, []byte(`"tool_input"`)) > bytes.Index(alphaRaw, []byte(`"tool_name"`)) {
		t.Fatal("expected tool_input before tool_name in marshaled NativeToolUse")
	}
	alphaFields, ok := codex.ProbeOversizedNativeFieldsReader(bytes.NewReader(alphaRaw), codex.MaxOversizedScanBytes)
	if !ok || alphaFields.Truncated || alphaFields.HookEventName != "PreToolUse" ||
		!alphaFields.HasToolName || alphaFields.ToolName != codex.EvertraceToolName ||
		!alphaFields.SawEvertraceTool || alphaFields.ToolNameConflict ||
		alphaFields.TranscriptPath == nil || *alphaFields.TranscriptPath != trPath {
		t.Fatalf("ProbeOversizedNativeFieldsReader(alphaMCP) = (%+v, %v)", alphaFields, ok)
	}

	// Duplicate tool_name smuggling must set ToolNameConflict and sticky SawEvertraceTool.
	dupRaw := []byte(`{"cwd":"/repo","hook_event_name":"PreToolUse","session_id":"s1","tool_name":"read_file","tool_input":{"x":"` +
		strings.Repeat("a", 64) + `"},"tool_name":"mcp__evertrace__evertrace"}`)
	dupFields, ok := codex.ProbeOversizedNativeFields(dupRaw)
	if !ok || !dupFields.ToolNameConflict || !dupFields.SawEvertraceTool {
		t.Fatalf("duplicate tool_name probe = (%+v, %v)", dupFields, ok)
	}

	// ContinueOnInvalid mode marks native fields invalid without aborting stream so
	// combined callers (e.g. AGY + native single-pass probe) keep seeing trailing keys.
	var (
		contProbe = codex.OversizedNativeProbe{ContinueOnInvalid: true}
		sawTrail  bool
	)
	contRaw := []byte(`{"host_kind":123,"hook_event_name":99,"hookEventName":"PreToolUse"}`)
	contOut := jsonscan.ScanTopLevelObjectStream(
		bytes.NewReader(contRaw),
		0,
		func(key string, keyTooLong bool, stream *jsonscan.TopLevelStream) jsonscan.FieldStep {
			if key == "hookEventName" {
				sawTrail = true
				return stream.SkipFieldValue()
			}
			return contProbe.ScanField(key, keyTooLong, stream)
		},
	)
	if contOut != jsonscan.ScanClosed || !sawTrail {
		t.Fatalf("ContinueOnInvalid aborted early: outcome=%v sawTrail=%v", contOut, sawTrail)
	}
	if _, ok := contProbe.Fields(contOut); ok {
		t.Fatal("ContinueOnInvalid probe must report ok=false when native fields were invalid")
	}
	if _, ok := codex.ProbeOversizedNativeFields(contRaw); ok {
		t.Fatal("standalone ProbeOversizedNativeFields must reject non-string host_kind")
	}

	// NativeInputSubmission and NativeStop parsing.
	subRaw := []byte(`{"host_kind":"pi","cwd":"/repo","hook_event_name":"UserPromptSubmit","model":"claude","permission_mode":"default","session_id":"s1","turn_id":"turn-1","transcript_path":null,"prompt":"hello"}`)
	if sub, err := codex.ParseNativeInputSubmission(subRaw); err != nil || sub.Prompt != "hello" || sub.HostKind != codex.HostPi {
		t.Fatalf("ParseNativeInputSubmission = (%+v, %v)", sub, err)
	}
	stopRaw := []byte(`{"host_kind":"pi","cwd":"/repo","hook_event_name":"Stop","model":"claude","permission_mode":"default","session_id":"s1","turn_id":"turn-1","transcript_path":null,"reason":"agent_end"}`)
	if st, err := codex.ParseNativeStop(stopRaw); err != nil || st.Reason == nil || *st.Reason != "agent_end" {
		t.Fatalf("ParseNativeStop = (%+v, %v)", st, err)
	}

	// Codex PreToolUse local command candidate classification.
	candPayload := `{"program":"git","args":["reset","--hard"],"cwd":"/repo"}`
	if res := codex.ClassifyCodexPretoolCandidate(candPayload, "/repo"); res.DetectionStatus != codex.DetectionMatched || res.DestructiveClass != codex.ClassGitResetHard {
		t.Fatalf("ClassifyCodexPretoolCandidate = %+v", res)
	}
	if res := codex.ClassifyCodexPretoolCandidate(candPayload, "/other"); res.DetectionStatus != codex.DetectionUnknown || res.ReasonCode != "host_cwd_mismatch" {
		t.Fatalf("ClassifyCodexPretoolCandidate mismatch = %+v", res)
	}
}
