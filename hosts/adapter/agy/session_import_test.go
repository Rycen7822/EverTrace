package agy

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/edge/jsonscan"
	"evertrace/hosts/adapter"
)

const (
	testConvA = "1ef42da6-2578-4c43-856c-b2f85c301c23"
	testConvB = "55596d41-aaed-438c-ae68-69543d44cdca"
	testConvC = "66696d41-aaed-438c-ae68-69543d44cdcb"
)

func mkdir700(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(p, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", p, err)
	}
	_ = os.Chmod(p, 0o700)
}

func write600(t *testing.T, p string, data []byte) {
	t.Helper()
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	_ = os.Chmod(p, 0o600)
}

func writeExec700(t *testing.T, p string, data []byte) {
	t.Helper()
	if err := os.WriteFile(p, data, 0o700); err != nil {
		t.Fatalf("write exec %s: %v", p, err)
	}
	_ = os.Chmod(p, 0o700)
}

func TestDecodeFileURI(t *testing.T) {
	for _, tc := range [][2]string{
		{"file:///home/u/repo/", "/home/u/repo"},
		{"file://localhost/home/u/my%20repo", "/home/u/my repo"},
		{"file:///home/u/%E4%B8%AD%E6%96%87/.agents", "/home/u/中文/.agents"},
	} {
		if got, ok := DecodeFileURI(tc[0]); !ok || got != tc[1] {
			t.Fatalf("DecodeFileURI(%q) = (%q, %v), want (%q, true)", tc[0], got, ok, tc[1])
		}
	}
	for _, bad := range []string{
		"", "/home/u/repo", "http://example.com/home/u/repo", "file://evil.example/home/u/repo",
		"file:///home/u/../secret", "file:///home/u/%2e%2e/secret", "file:///home/u/%2E./secret",
		"file:///home/u/./repo", "file:///home/u/a%2fb", "file:///home/u/a%5cb",
		`file:///home/u/..\secret`, "file:///home/u/a%00b", "file:///home/u/repo?query=1",
		"file:///home/u/repo#frag", "file:///home/u/repo%2",
	} {
		if got, ok := DecodeFileURI(bad); ok {
			t.Fatalf("DecodeFileURI(%q) unexpectedly succeeded: %q", bad, got)
		}
	}
}

func TestDualTranscriptCanonicalizationWitnessAndWalkPage(t *testing.T) {
	a := New()
	defer a.Close()

	brainPrefix := "/home/u/.gemini/antigravity/brain"
	wantRel := testConvA + "/.system_generated/logs/transcript.jsonl"
	wantWitnessFull := testConvA + "/.system_generated/logs/transcript_full.jsonl"
	loc1, err := a.CanonicalizeTranscript(brainPrefix + "/" + wantRel)
	loc2, err2 := a.CanonicalizeTranscript(brainPrefix + "/" + wantWitnessFull)
	if err != nil || err2 != nil || loc1.RootDir != brainPrefix || loc2.RootDir != brainPrefix ||
		loc1.RelPath != wantRel || loc2.RelPath != wantRel ||
		loc1.WitnessRelPath != wantRel || loc2.WitnessRelPath != wantWitnessFull ||
		loc1.SessionID != testConvA || loc2.SessionID != testConvA {
		t.Fatalf("CanonicalizeTranscript mismatch: loc1=(%+v,%v) loc2=(%+v,%v)", loc1, err, loc2, err2)
	}

	for _, bad := range []string{
		"relative/brain/" + wantRel, "/brain/" + wantRel,
		brainPrefix + "/tempmediaStorage/.system_generated/logs/transcript.jsonl",
		brainPrefix + "/" + strings.ToUpper(testConvA) + "/.system_generated/logs/transcript.jsonl",
		brainPrefix + "/" + testConvA + "/../x/.system_generated/logs/transcript.jsonl",
		brainPrefix + "/" + testConvA + "/.system_generated/logs/other.jsonl",
	} {
		if _, err := a.CanonicalizeTranscript(bad); err == nil {
			t.Fatalf("expected error for invalid transcript path %q", bad)
		}
	}

	base := t.TempDir()
	mkdir700(t, base)
	brain := filepath.Join(base, ".gemini", "antigravity", "brain")
	mkdir700(t, filepath.Join(brain, "tempmediaStorage", ".system_generated", "logs"))
	mkdir700(t, filepath.Join(brain, strings.ToUpper(testConvA), ".system_generated", "logs"))
	mkdir700(t, filepath.Join(brain, testConvC))

	for _, cid := range []string{testConvA, testConvB} {
		logs := filepath.Join(brain, cid, ".system_generated", "logs")
		mkdir700(t, logs)
		line := `{"step_index":0,"type":"USER_INPUT","created_at":"2026-12-08T09:35:26Z","content":"hello"}` + "\n"
		write600(t, filepath.Join(logs, "transcript.jsonl"), []byte(line))
		write600(t, filepath.Join(logs, "transcript_full.jsonl"), []byte(line))
	}

	root, err := security.OpenExternalSource(brain)
	if err != nil {
		t.Fatalf("OpenExternalSource: %v", err)
	}
	defer root.Close()
	budget := adapter.WalkBudget{MaxEntries: 64, Deadline: time.Now().Add(5 * time.Second)}

	page1, err := a.WalkPage(root, brain, "", 1, budget)
	if err != nil || len(page1.Entries) != 1 || page1.Entries[0].RelPath != wantRel || page1.Exhausted || page1.NextCursor == "" {
		t.Fatalf("page1 = (%+v, %v)", page1, err)
	}
	page2, err := a.WalkPage(root, brain, page1.NextCursor, 1, budget)
	if err != nil || len(page2.Entries) != 1 || page2.Entries[0].RelPath != testConvB+"/.system_generated/logs/transcript.jsonl" {
		t.Fatalf("page2 = (%+v, %v)", page2, err)
	}
	if !page2.Exhausted {
		if page3, err := a.WalkPage(root, brain, page2.NextCursor, 1, budget); err != nil || len(page3.Entries) != 0 || !page3.Exhausted || page3.NextCursor != "" {
			t.Fatalf("page3 = (%+v, %v)", page3, err)
		}
	}

	cand, err := a.ReadHeader(root, brain, page1.Entries[0].RelPath, page1.Entries[0].FileID)
	if err != nil || cand.SessionID != testConvA || cand.SourceInstanceID != "session-agy:"+testConvA ||
		cand.SourceFormat != SourceFormat || cand.LayoutRevision != SessionLayoutRevision || cand.MetadataLength != 1 ||
		cand.StartedAtUS == nil || *cand.StartedAtUS <= 0 || len(cand.Fingerprint) != 64 || len(cand.SourceRevision) != 64 {
		t.Fatalf("ReadHeader = (%+v, %v)", cand, err)
	}

	outsideTx := filepath.Join(base, "outside_tx.jsonl")
	write600(t, outsideTx, []byte(`{"step_index":0,"type":"USER_INPUT","created_at":"2026-12-08T09:35:26Z","content":"x"}`+"\n"))
	symLogs := filepath.Join(brain, testConvC, ".system_generated", "logs")
	mkdir700(t, symLogs)
	if err := os.Symlink(outsideTx, filepath.Join(symLogs, "transcript.jsonl")); err != nil {
		t.Fatal(err)
	}
	if symPage, err := a.WalkPage(root, brain, "", 16, budget); err != nil || !symPage.Unavailable || len(symPage.Entries) != 2 {
		t.Fatalf("WalkPage symlink = (%+v, %v)", symPage, err)
	}
}

func TestClassifyRecordAndNormalizeUserInput(t *testing.T) {
	rawUser := "<ADDITIONAL_METADATA>\nLeading host metadata\n</ADDITIONAL_METADATA>\n" +
		"<USER_REQUEST>\nExplain the literal <ADDITIONAL_METADATA> tag and <USER_SETTINGS_CHANGE>.\n</USER_REQUEST>\n" +
		"<ADDITIONAL_METADATA>\nTruncated host tail without close"
	if got, want := NormalizeUserInput(rawUser), "Explain the literal <ADDITIONAL_METADATA> tag and <USER_SETTINGS_CHANGE>."; got != want {
		t.Fatalf("NormalizeUserInput = %q, want %q", got, want)
	}

	for _, tc := range []struct {
		name, line         string
		role               model.ObservationRole
		supp, surf, wantTS bool
		reason             adapter.UnsupportedRecordReason
	}{
		{"user_input_visible", `{"step_index":0,"type":"USER_INPUT","created_at":"2026-12-08T09:35:26Z","content":"<USER_REQUEST>Fix AGY</USER_REQUEST>"}`, model.ObservationRoleMessage, false, true, true, ""},
		{"user_input_meta_only", `{"step_index":0,"type":"USER_INPUT","content":"<ADDITIONAL_METADATA>time</ADDITIONAL_METADATA>"}`, model.ObservationRoleMessage, false, false, false, ""},
		{"planner_content_wins", `{"step_index":1,"type":"PLANNER_RESPONSE","content":"Done.","tool_calls":[{"name":"read_file"}],"thinking":"secret","error":"err"}`, model.ObservationRoleMessage, false, true, false, ""},
		{"planner_tool_calls", `{"step_index":2,"type":"PLANNER_RESPONSE","content":"   ","tool_calls":[{"name":"write_file"}],"thinking":"secret"}`, model.ObservationRoleIntent, false, true, false, ""},
		{"planner_thinking_only", `{"step_index":3,"type":"PLANNER_RESPONSE","thinking":"internal reasoning only"}`, model.ObservationRoleOther, true, false, false, adapter.UnsupportedReasoning},
		{"planner_error_only", `{"step_index":4,"type":"PLANNER_RESPONSE","error":"rate limited"}`, model.ObservationRoleLifecycle, false, false, false, ""},
		{"planner_empty", `{"step_index":5,"type":"PLANNER_RESPONSE"}`, model.ObservationRoleOther, true, false, false, adapter.UnsupportedUnknownRecordType},
		{"generic_result", `{"step_index":6,"type":"GENERIC","content":"output"}`, model.ObservationRoleResult, false, true, false, ""},
		{"checkpoint", `{"step_index":7,"type":"CHECKPOINT"}`, model.ObservationRoleStateProbe, false, false, false, ""},
		{"system_message", `{"step_index":8,"type":"SYSTEM_MESSAGE"}`, model.ObservationRoleStateProbe, false, false, false, ""},
		{"error_message", `{"step_index":9,"type":"ERROR_MESSAGE","error":"boom"}`, model.ObservationRoleLifecycle, false, false, false, ""},
		{"unknown_type", `{"step_index":10,"type":"FUTURE_TYPE"}`, model.ObservationRoleOther, true, false, false, adapter.UnsupportedUnknownRecordType},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ClassifyRecord([]byte(tc.line))
			if err != nil || got.Role != tc.role || got.Unsupported != tc.supp || got.UnsupportedReason != tc.reason || got.SurfaceEligible != tc.surf {
				t.Fatalf("got (%+v, %v)", got, err)
			}
			if tc.wantTS && (got.EventTimeUS == nil || got.EventTimeProv == nil) {
				t.Fatalf("expected timestamp provenance, got %+v", got)
			}
		})
	}
	for _, bad := range []string{`{"content":"no type"}`, `{not-json`} {
		if _, err := ClassifyRecord([]byte(bad)); err == nil {
			t.Fatalf("expected error for %s", bad)
		}
	}
}

func TestSanitizeForSurfaceCompactionRedactionAndAdversarialJSON(t *testing.T) {
	planner, _ := json.Marshal(map[string]any{
		"step_index": 3, "type": "PLANNER_RESPONSE", "created_at": "2026-12-08T09:35:30Z",
		"thinking":   "PRIVATE_THINKING_MUST_NOT_APPEAR",
		"content":    "HEAD_MARKER " + strings.Repeat("a", 20*1024) + " TAIL_MARKER",
		"tool_calls": []map[string]any{{"name": "write_file", "args": map[string]any{"Content": strings.Repeat("z", 8*1024)}}},
	})
	bounded, changed := SanitizeForSurface(planner, 16*1024)
	if !changed || len(bounded) == 0 || len(bounded) > 16*1024 || strings.Contains(string(bounded), "PRIVATE_THINKING_MUST_NOT_APPEAR") {
		t.Fatalf("SanitizeForSurface planner failed: changed=%v len=%d", changed, len(bounded))
	}
	var parsed map[string]any
	if err := json.Unmarshal(bounded, &parsed); err != nil {
		t.Fatal(err)
	}
	contentStr := parsed["content"].(string)
	tc0 := parsed["tool_calls"].([]any)[0].(map[string]any)
	if parsed["type"] != "PLANNER_RESPONSE" || !strings.HasPrefix(contentStr, "HEAD_MARKER") || !strings.HasSuffix(contentStr, "...") ||
		tc0["name"] != "write_file" || tc0["args"] != nil {
		t.Fatalf("unexpected compacted planner: type=%v tc0=%+v", parsed["type"], tc0)
	}

	for _, tc := range []struct {
		name, raw, wantContent string
	}{
		{"padded", `{"type":"PLANNER_RESPONSE",` + strings.Repeat(" ", 17*1024) + `"content":"short answer"}`, "short answer"},
		{"escaped", `{"type":"PLANNER_RESPONSE","content":"` + strings.Repeat(`\u0061`, 3000) + `"}`, strings.Repeat("a", 3000)},
		{"shuffled_user", `{"content":"<ADDITIONAL_METADATA>m</ADDITIONAL_METADATA>hi","type":"USER_INPUT"}`, "hi"},
		{"esc_tags_user", `{"type":"USER_INPUT","content":"\u003cADDITIONAL_METADATA\u003ex\u003c/ADDITIONAL_METADATA\u003e\u003cUSER_REQUEST\u003eHi\u003c/USER_REQUEST\u003e"}`, "Hi"},
	} {
		out, ch := SanitizeForSurface([]byte(tc.raw), 16*1024)
		var m map[string]any
		if !ch || len(out) > 16*1024 || json.Unmarshal(out, &m) != nil || m["content"] != tc.wantContent {
			t.Fatalf("%s failed: changed=%v len=%d m=%+v", tc.name, ch, len(out), m)
		}
	}

	redactedContent := "prefix \"quoted\"\n" + strings.Repeat("x", 60) + "[REDACTED]tail"
	redactedRec, _ := json.Marshal(map[string]any{"type": "PLANNER_RESPONSE", "content": redactedContent})
	midBudget := len(redactedRec) - len("CTED]tail") + len("...")
	boundedRedacted, ch := SanitizeForSurface(redactedRec, midBudget)
	var rMap map[string]any
	wantRedacted := "prefix \"quoted\"\n" + strings.Repeat("x", 60) + "..."
	if !ch || len(boundedRedacted) > midBudget || json.Unmarshal(boundedRedacted, &rMap) != nil || rMap["content"] != wantRedacted {
		t.Fatalf("redacted compaction failed: ch=%v len=%d got=%v", ch, len(boundedRedacted), rMap["content"])
	}

	small := []byte(`{"type":"PLANNER_RESPONSE","content":"hi"}`)
	if same, ch := SanitizeForSurface(small, math.MaxInt); ch || string(same) != string(small) {
		t.Fatalf("small clean record mutated: ch=%v %s", ch, same)
	}
	advEsc := `{"\u0074ype":"PLANNER_RESPONSE","\u0063reated_at":"2026-12-08T01:00:06Z","\u0074hinking":"secret","\u006dedia":[1],"\u0063ontent":"ok [REDACTED]"}`
	if cls, err := ClassifyRecord([]byte(advEsc)); err != nil || cls.Role != model.ObservationRoleMessage || !cls.SurfaceEligible || cls.EventTimeUS == nil {
		t.Fatalf("adversarial escaped keys classify = (%+v, %v)", cls, err)
	}
	if sanAdv, ch := SanitizeForSurface([]byte(advEsc), 16*1024); !ch || strings.Contains(string(sanAdv), "thinking") || strings.Contains(string(sanAdv), "media") {
		t.Fatalf("adversarial escaped keys sanitize = (%v, %s)", ch, sanAdv)
	}
	if _, dupCh := SanitizeForSurface([]byte(`{"type":"USER_INPUT","content":"<ADDITIONAL_METADATA>x</ADDITIONAL_METADATA>hi","type":"PLANNER_RESPONSE"}`), 16*1024); dupCh {
		t.Fatal("duplicate type last-wins PLANNER_RESPONSE should not normalize USER_INPUT tags")
	}

	repro := []byte(`{"type":"PLANNER_RESPONSE","tool_calls":[{"name":"read_file"}],"content":"` + strings.Repeat("x", 200) + `"}`)
	gotRepro, reproCh := SanitizeForSurface(repro, 128)
	var parsedRepro struct {
		Type      string `json:"type"`
		ToolCalls []struct {
			Name string `json:"name"`
		} `json:"tool_calls"`
	}
	if !reproCh || len(gotRepro) == 0 || len(gotRepro) > 128 || !json.Valid(gotRepro) || !utf8.Valid(gotRepro) ||
		json.Unmarshal(gotRepro, &parsedRepro) != nil || parsedRepro.Type != "PLANNER_RESPONSE" ||
		len(parsedRepro.ToolCalls) != 1 || parsedRepro.ToolCalls[0].Name != "read_file" {
		t.Fatalf("tight-budget 128B reproducer failed: ch=%v len=%d %q", reproCh, len(gotRepro), gotRepro)
	}

	for _, tc := range []struct{ name, toolName, wantName string }{
		{"len_1", "x", "x"},
		{"len_127", strings.Repeat("a", 127), strings.Repeat("a", 127)},
		{"len_128", strings.Repeat("a", 128), strings.Repeat("a", 128)},
		{"len_129", strings.Repeat("a", 129), strings.Repeat("a", 128)},
		{"utf8_cjk_straddle_128", strings.Repeat("a", 127) + "界z", strings.Repeat("a", 127)},
		{"utf8_emoji_straddle_128", strings.Repeat("a", 126) + "😀z", strings.Repeat("a", 126)},
		{"redacted_straddle_128", strings.Repeat("a", 124) + "[REDACTED]z", strings.Repeat("a", 124)},
	} {
		t.Run("tool_name/"+tc.name, func(t *testing.T) {
			raw, err := jsonscan.MarshalCompactNoEscape(map[string]any{
				"type": "PLANNER_RESPONSE", "tool_calls": []map[string]any{{"name": tc.toolName}}, "content": strings.Repeat("c", 600),
			})
			if err != nil {
				t.Fatal(err)
			}
			compacted, ch := SanitizeForSurface(raw, 384)
			var out struct {
				ToolCalls []struct {
					Name string `json:"name"`
				} `json:"tool_calls"`
			}
			if !ch || len(compacted) == 0 || len(compacted) > 384 || !json.Valid(compacted) || !utf8.Valid(compacted) ||
				json.Unmarshal(compacted, &out) != nil || len(out.ToolCalls) != 1 || out.ToolCalls[0].Name != tc.wantName {
				t.Fatalf("got ch=%v len=%d tool_calls=%+v, want %q", ch, len(compacted), out.ToolCalls, tc.wantName)
			}
		})
	}
}
