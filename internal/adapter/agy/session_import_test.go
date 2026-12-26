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

	"evertrace/internal/adapter"
	"evertrace/internal/hostwire/jsonscan"
	"evertrace/internal/model"
	"evertrace/internal/security"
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
	if err := os.Chmod(p, 0o700); err != nil {
		t.Fatalf("chmod 0700 %s: %v", p, err)
	}
}

func write600(t *testing.T, p string, data []byte) {
	t.Helper()
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatalf("chmod 0600 %s: %v", p, err)
	}
}

func writeExec700(t *testing.T, p string, data []byte) {
	t.Helper()
	if err := os.WriteFile(p, data, 0o700); err != nil {
		t.Fatalf("write exec %s: %v", p, err)
	}
	if err := os.Chmod(p, 0o700); err != nil {
		t.Fatalf("chmod 0700 %s: %v", p, err)
	}
}

func TestDecodeFileURI(t *testing.T) {
	valid := [][2]string{
		{"file:///home/u/repo/", "/home/u/repo"},
		{"file://localhost/home/u/my%20repo", "/home/u/my repo"},
		{"file:///home/u/%E4%B8%AD%E6%96%87/.agents", "/home/u/中文/.agents"},
	}
	for _, tc := range valid {
		got, ok := DecodeFileURI(tc[0])
		if !ok || got != tc[1] {
			t.Fatalf("DecodeFileURI(%q) = (%q, %v), want (%q, true)", tc[0], got, ok, tc[1])
		}
	}

	rejected := []string{
		"",
		"/home/u/repo",
		"http://example.com/home/u/repo",
		"file://evil.example/home/u/repo",
		"file:///home/u/../secret",
		"file:///home/u/%2e%2e/secret",
		"file:///home/u/%2E./secret",
		"file:///home/u/./repo",
		"file:///home/u/a%2fb",
		"file:///home/u/a%5cb",
		`file:///home/u/..\secret`,
		"file:///home/u/a%00b",
		"file:///home/u/repo?query=1",
		"file:///home/u/repo#frag",
		"file:///home/u/repo%2",
	}
	for _, bad := range rejected {
		if got, ok := DecodeFileURI(bad); ok {
			t.Fatalf("DecodeFileURI(%q) unexpectedly succeeded: %q", bad, got)
		}
	}
}

func TestDualTranscriptCanonicalizationWitnessAndWalkPage(t *testing.T) {
	a := New()
	defer a.Close()

	compact := "/home/u/.gemini/antigravity/brain/" + testConvA + "/.system_generated/logs/transcript.jsonl"
	full := "/home/u/.gemini/antigravity/brain/" + testConvA + "/.system_generated/logs/transcript_full.jsonl"
	wantRel := testConvA + "/.system_generated/logs/transcript.jsonl"
	wantWitnessFull := testConvA + "/.system_generated/logs/transcript_full.jsonl"

	loc1, err := a.CanonicalizeTranscript(compact)
	if err != nil {
		t.Fatalf("CanonicalizeTranscript(compact): %v", err)
	}
	loc2, err := a.CanonicalizeTranscript(full)
	if err != nil {
		t.Fatalf("CanonicalizeTranscript(full): %v", err)
	}
	if loc1.RootDir != "/home/u/.gemini/antigravity/brain" || loc2.RootDir != loc1.RootDir {
		t.Fatalf("unexpected root dirs: %+v vs %+v", loc1, loc2)
	}
	if loc1.RelPath != wantRel || loc2.RelPath != wantRel {
		t.Fatalf("expected canonical RelPath %q, got %q and %q", wantRel, loc1.RelPath, loc2.RelPath)
	}
	if loc1.WitnessRelPath != wantRel || loc2.WitnessRelPath != wantWitnessFull {
		t.Fatalf("expected witness paths (%q, %q), got (%q, %q)", wantRel, wantWitnessFull, loc1.WitnessRelPath, loc2.WitnessRelPath)
	}
	if loc1.SessionID != testConvA || loc2.SessionID != testConvA {
		t.Fatalf("unexpected session IDs: %+v %+v", loc1, loc2)
	}

	for _, bad := range []string{
		"relative/brain/" + testConvA + "/.system_generated/logs/transcript.jsonl",
		"/brain/" + testConvA + "/.system_generated/logs/transcript.jsonl",
		"/home/u/.gemini/antigravity/brain/tempmediaStorage/.system_generated/logs/transcript.jsonl",
		"/home/u/.gemini/antigravity/brain/" + strings.ToUpper(testConvA) + "/.system_generated/logs/transcript.jsonl",
		"/home/u/.gemini/antigravity/brain/" + testConvA + "/../x/.system_generated/logs/transcript.jsonl",
		"/home/u/.gemini/antigravity/brain/" + testConvA + "/.system_generated/logs/other.jsonl",
	} {
		if _, err := a.CanonicalizeTranscript(bad); err == nil {
			t.Fatalf("expected error for invalid transcript path %q", bad)
		}
	}

	// Namespace witness checks (metadata_length = 1, file_length > 1, preserves exact transcript_full path).
	w, err := NamespaceFromTranscript(testConvA, "", full, 11, 22, 512)
	if err != nil {
		t.Fatalf("NamespaceFromTranscript valid: %v", err)
	}
	if w.RootSession != testConvA || w.TranscriptPath != full || w.MetadataLength != 1 {
		t.Fatalf("unexpected witness: %+v", w)
	}
	if _, err := NamespaceFromTranscript(testConvA, "", full, 11, 22, 1); err == nil {
		t.Fatal("expected fileLength==1 witness to fail")
	}
	if _, err := NamespaceFromTranscript(testConvB, "", full, 11, 22, 512); err == nil {
		t.Fatal("expected mismatched sessionID witness to fail")
	}

	// WalkPage discovery + pagination + non-UUID filtering + ReadHeader.
	base := t.TempDir()
	mkdir700(t, base)
	brain := filepath.Join(base, ".gemini", "antigravity", "brain")
	mkdir700(t, brain)
	mkdir700(t, filepath.Join(brain, "tempmediaStorage", ".system_generated", "logs"))
	mkdir700(t, filepath.Join(brain, strings.ToUpper(testConvA), ".system_generated", "logs"))
	mkdir700(t, filepath.Join(brain, testConvC)) // valid UUID dir with no transcript yet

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

	// Paginate with limit=1 across the 2 transcripts + 1 empty UUID dir.
	page1, err := a.WalkPage(root, brain, "", 1, adapter.WalkBudget{MaxEntries: 64, Deadline: time.Now().Add(5 * time.Second)})
	if err != nil {
		t.Fatalf("WalkPage 1: %v", err)
	}
	if len(page1.Entries) != 1 || page1.Entries[0].RelPath != testConvA+"/.system_generated/logs/transcript.jsonl" || page1.Exhausted || page1.NextCursor == "" {
		t.Fatalf("unexpected page1: %+v", page1)
	}

	page2, err := a.WalkPage(root, brain, page1.NextCursor, 1, adapter.WalkBudget{MaxEntries: 64, Deadline: time.Now().Add(5 * time.Second)})
	if err != nil {
		t.Fatalf("WalkPage 2: %v", err)
	}
	if len(page2.Entries) != 1 || page2.Entries[0].RelPath != testConvB+"/.system_generated/logs/transcript.jsonl" {
		t.Fatalf("unexpected page2: %+v", page2)
	}

	if !page2.Exhausted {
		page3, err := a.WalkPage(root, brain, page2.NextCursor, 1, adapter.WalkBudget{MaxEntries: 64, Deadline: time.Now().Add(5 * time.Second)})
		if err != nil {
			t.Fatalf("WalkPage 3: %v", err)
		}
		if len(page3.Entries) != 0 || !page3.Exhausted || page3.NextCursor != "" {
			t.Fatalf("unexpected page3: %+v", page3)
		}
	}

	// ReadHeader verifies SessionCandidate identity and timestamp.
	cand, err := a.ReadHeader(root, brain, page1.Entries[0].RelPath, page1.Entries[0].FileID)
	if err != nil {
		t.Fatalf("ReadHeader: %v", err)
	}
	if cand.SessionID != testConvA ||
		cand.SourceInstanceID != "session-agy:"+testConvA ||
		cand.SourceFormat != SourceFormat ||
		cand.LayoutRevision != SessionLayoutRevision ||
		cand.MetadataLength != 1 ||
		cand.StartedAtUS == nil || *cand.StartedAtUS <= 0 ||
		len(cand.Fingerprint) != 64 || len(cand.SourceRevision) != 64 {
		t.Fatalf("unexpected ReadHeader candidate: %+v", cand)
	}

	// Symlinked transcript inside a valid UUID dir marks WalkPage Unavailable without crashing.
	outsideTx := filepath.Join(base, "outside_tx.jsonl")
	write600(t, outsideTx, []byte(`{"step_index":0,"type":"USER_INPUT","created_at":"2026-12-08T09:35:26Z","content":"x"}`+"\n"))
	symLogs := filepath.Join(brain, testConvC, ".system_generated", "logs")
	mkdir700(t, symLogs)
	if err := os.Symlink(outsideTx, filepath.Join(symLogs, "transcript.jsonl")); err != nil {
		t.Fatalf("symlink transcript: %v", err)
	}
	symPage, err := a.WalkPage(root, brain, "", 16, adapter.WalkBudget{MaxEntries: 64, Deadline: time.Now().Add(5 * time.Second)})
	if err != nil {
		t.Fatalf("WalkPage with symlinked transcript: %v", err)
	}
	if !symPage.Unavailable || len(symPage.Entries) != 2 {
		t.Fatalf("expected Unavailable=true and 2 valid entries, got %+v", symPage)
	}
}

func TestClassifyRecordAndNormalizeUserInput(t *testing.T) {
	// Literal host metadata tags inside <USER_REQUEST> must be preserved verbatim.
	rawUser := "<ADDITIONAL_METADATA>\nLeading host metadata\n</ADDITIONAL_METADATA>\n" +
		"<USER_REQUEST>\nExplain the literal <ADDITIONAL_METADATA> tag and <USER_SETTINGS_CHANGE>.\n</USER_REQUEST>\n" +
		"<ADDITIONAL_METADATA>\nTruncated host tail without close"
	got := NormalizeUserInput(rawUser)
	want := "Explain the literal <ADDITIONAL_METADATA> tag and <USER_SETTINGS_CHANGE>."
	if got != want {
		t.Fatalf("NormalizeUserInput = %q, want %q", got, want)
	}

	// Classification matrix covering all 5 PLANNER_RESPONSE branches + all other record types.
	cases := []struct {
		name     string
		line     string
		wantRole model.ObservationRole
		wantSupp bool
		wantReas adapter.UnsupportedRecordReason
		wantSurf bool
		wantTS   bool
	}{
		{
			name:     "user_input_visible",
			line:     `{"step_index":0,"type":"USER_INPUT","created_at":"2026-12-08T09:35:26Z","content":"<USER_REQUEST>Fix AGY</USER_REQUEST>"}`,
			wantRole: model.ObservationRoleMessage,
			wantSurf: true,
			wantTS:   true,
		},
		{
			name:     "user_input_only_metadata_not_surface",
			line:     `{"step_index":0,"type":"USER_INPUT","content":"<ADDITIONAL_METADATA>time</ADDITIONAL_METADATA>"}`,
			wantRole: model.ObservationRoleMessage,
			wantSurf: false,
		},
		{
			name:     "planner_content_wins",
			line:     `{"step_index":1,"type":"PLANNER_RESPONSE","content":"Done.","tool_calls":[{"name":"read_file"}],"thinking":"secret","error":"err"}`,
			wantRole: model.ObservationRoleMessage,
			wantSurf: true,
		},
		{
			name:     "planner_tool_calls_intent",
			line:     `{"step_index":2,"type":"PLANNER_RESPONSE","content":"   ","tool_calls":[{"name":"write_file"}],"thinking":"secret"}`,
			wantRole: model.ObservationRoleIntent,
			wantSurf: true,
		},
		{
			name:     "planner_thinking_only_reasoning",
			line:     `{"step_index":3,"type":"PLANNER_RESPONSE","thinking":"internal reasoning only"}`,
			wantRole: model.ObservationRoleOther,
			wantSupp: true,
			wantReas: adapter.UnsupportedReasoning,
			wantSurf: false,
		},
		{
			name:     "planner_error_only_lifecycle",
			line:     `{"step_index":4,"type":"PLANNER_RESPONSE","error":"rate limited"}`,
			wantRole: model.ObservationRoleLifecycle,
			wantSurf: false,
		},
		{
			name:     "planner_empty_unknown",
			line:     `{"step_index":5,"type":"PLANNER_RESPONSE"}`,
			wantRole: model.ObservationRoleOther,
			wantSupp: true,
			wantReas: adapter.UnsupportedUnknownRecordType,
			wantSurf: false,
		},
		{
			name:     "generic_result",
			line:     `{"step_index":6,"type":"GENERIC","content":"output"}`,
			wantRole: model.ObservationRoleResult,
			wantSurf: true,
		},
		{
			name:     "checkpoint_state_probe",
			line:     `{"step_index":7,"type":"CHECKPOINT"}`,
			wantRole: model.ObservationRoleStateProbe,
			wantSurf: false,
		},
		{
			name:     "system_message_state_probe",
			line:     `{"step_index":8,"type":"SYSTEM_MESSAGE"}`,
			wantRole: model.ObservationRoleStateProbe,
			wantSurf: false,
		},
		{
			name:     "error_message_lifecycle",
			line:     `{"step_index":9,"type":"ERROR_MESSAGE","error":"boom"}`,
			wantRole: model.ObservationRoleLifecycle,
			wantSurf: false,
		},
		{
			name:     "unknown_type",
			line:     `{"step_index":10,"type":"FUTURE_TYPE"}`,
			wantRole: model.ObservationRoleOther,
			wantSupp: true,
			wantReas: adapter.UnsupportedUnknownRecordType,
			wantSurf: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ClassifyRecord([]byte(tc.line))
			if err != nil {
				t.Fatalf("ClassifyRecord err: %v", err)
			}
			if got.Role != tc.wantRole || got.Unsupported != tc.wantSupp || got.UnsupportedReason != tc.wantReas || got.SurfaceEligible != tc.wantSurf {
				t.Fatalf("got %+v, want role=%s unsupp=%v reason=%s surf=%v",
					got, tc.wantRole, tc.wantSupp, tc.wantReas, tc.wantSurf)
			}
			if tc.wantTS && (got.EventTimeUS == nil || got.EventTimeProv == nil) {
				t.Fatalf("expected timestamp provenance, got %+v", got)
			}
		})
	}

	// Missing type or malformed JSON must return error.
	if _, err := ClassifyRecord([]byte(`{"content":"no type"}`)); err == nil {
		t.Fatal("expected error for missing type")
	}
	if _, err := ClassifyRecord([]byte(`{not-json`)); err == nil {
		t.Fatal("expected error for malformed JSON")
	}
}

func TestSanitizeForSurfaceCompactionRedactionAndAdversarialJSON(t *testing.T) {
	// 1. Oversized PLANNER_RESPONSE compacts <=16 KiB without leaking thinking.
	bigContent := "HEAD_MARKER " + strings.Repeat("a", 20*1024) + " TAIL_MARKER"
	planner, _ := json.Marshal(map[string]any{
		"step_index": 3,
		"type":       "PLANNER_RESPONSE",
		"created_at": "2026-12-08T09:35:30Z",
		"thinking":   "PRIVATE_THINKING_MUST_NOT_APPEAR",
		"content":    bigContent,
		"tool_calls": []map[string]any{{"name": "write_file", "args": map[string]any{"Content": strings.Repeat("z", 8*1024)}}},
	})
	if len(planner) <= 16*1024 {
		t.Fatalf("expected >16 KiB input")
	}
	bounded, changed := SanitizeForSurface(planner, 16*1024)
	if !changed || len(bounded) == 0 || len(bounded) > 16*1024 {
		t.Fatalf("SanitizeForSurface failed: changed=%v len=%d", changed, len(bounded))
	}
	if strings.Contains(string(bounded), "PRIVATE_THINKING_MUST_NOT_APPEAR") {
		t.Fatal("thinking leaked into compacted surface")
	}
	var parsed map[string]any
	if err := json.Unmarshal(bounded, &parsed); err != nil {
		t.Fatalf("invalid compacted JSON: %v", err)
	}
	if parsed["type"] != "PLANNER_RESPONSE" {
		t.Fatalf("unexpected type: %v", parsed["type"])
	}
	contentStr := parsed["content"].(string)
	if !strings.HasPrefix(contentStr, "HEAD_MARKER") || !strings.HasSuffix(contentStr, "...") {
		t.Fatalf("unexpected compacted content: %q", contentStr[:min(40, len(contentStr))])
	}
	tcs := parsed["tool_calls"].([]any)
	tc0 := tcs[0].(map[string]any)
	if tc0["name"] != "write_file" || tc0["args"] != nil {
		t.Fatalf("expected write_file with oversized args stripped, got %+v", tc0)
	}

	// 2. >16 KiB whitespace-padded and \u0061-escaped JSON shrink <=16 KiB cleanly.
	padded := `{"type":"PLANNER_RESPONSE",` + strings.Repeat(" ", 17*1024) + `"content":"short answer"}`
	compactPadded, changed := SanitizeForSurface([]byte(padded), 16*1024)
	if !changed || len(compactPadded) > 16*1024 {
		t.Fatalf("expected whitespace shrink, changed=%v len=%d", changed, len(compactPadded))
	}
	var pMap map[string]any
	if err := json.Unmarshal(compactPadded, &pMap); err != nil || pMap["content"] != "short answer" {
		t.Fatalf("unexpected compacted padded JSON: %s err=%v", compactPadded, err)
	}

	escaped := `{"type":"PLANNER_RESPONSE","content":"` + strings.Repeat(`\u0061`, 3000) + `"}`
	compactEsc, changed := SanitizeForSurface([]byte(escaped), 16*1024)
	if !changed || len(compactEsc) > 16*1024 {
		t.Fatalf("expected \\u0061 shrink, changed=%v len=%d", changed, len(compactEsc))
	}
	var eMap map[string]any
	if err := json.Unmarshal(compactEsc, &eMap); err != nil || eMap["content"] != strings.Repeat("a", 3000) {
		t.Fatalf("unexpected compacted escaped JSON: len=%d err=%v", len(compactEsc), err)
	}

	// 3. NEVER bisects [REDACTED] mid-token!
	redactedContent := "prefix \"quoted\"\n" + strings.Repeat("x", 60) + "[REDACTED]tail"
	redactedRec, _ := json.Marshal(map[string]any{
		"type":    "PLANNER_RESPONSE",
		"content": redactedContent,
	})
	midBudget := len(redactedRec) - len("CTED]tail") + len("...")
	boundedRedacted, changed := SanitizeForSurface(redactedRec, midBudget)
	if !changed || len(boundedRedacted) > midBudget {
		t.Fatalf("expected redacted compaction <= %d, got changed=%v len=%d", midBudget, changed, len(boundedRedacted))
	}
	var rMap map[string]any
	if err := json.Unmarshal(boundedRedacted, &rMap); err != nil {
		t.Fatalf("invalid redacted JSON: %v", err)
	}
	gotRedacted := rMap["content"].(string)
	wantRedacted := "prefix \"quoted\"\n" + strings.Repeat("x", 60) + "..."
	if gotRedacted != wantRedacted || strings.Contains(gotRedacted, "[REDACT") {
		t.Fatalf("bisected [REDACTED]: got %q, want %q", gotRedacted, wantRedacted)
	}

	// 4. Near-16 KiB 1e1 float expansion guarded by 1024B margin!
	var floatArr strings.Builder
	floatArr.WriteString(`{"type":"PLANNER_RESPONSE","nums":[`)
	for floatArr.Len() < 16000 {
		floatArr.WriteString("1e1,")
	}
	floatArr.WriteString(`1e1],"content":"ok"}`)
	floatBytes := []byte(floatArr.String())
	if len(floatBytes) < 16020 || len(floatBytes) > 16025 {
		t.Fatalf("unexpected float array len %d", len(floatBytes))
	}
	sanFloat, changed := SanitizeForSurface(floatBytes, 16*1024)
	if !changed || len(sanFloat) > 16*1024 {
		t.Fatalf("near-16k float expansion failed: changed=%v len=%d", changed, len(sanFloat))
	}
	var fMap map[string]any
	if err := json.Unmarshal(sanFloat, &fMap); err != nil || fMap["content"] != "ok" || fMap["nums"] != nil {
		t.Fatalf("expected compacted float record without nums, got %s", sanFloat)
	}

	// Small clean record with math.MaxInt maxBytes must fast-path unchanged (no overflow!).
	small := []byte(`{"type":"PLANNER_RESPONSE","content":"hi"}`)
	same, changed := SanitizeForSurface(small, math.MaxInt)
	if changed || string(same) != string(small) {
		t.Fatalf("expected fast-path unchanged for small clean record, got changed=%v %s", changed, same)
	}

	// 5. Adversarial JSON: \uXXXX keys, duplicate keys (last-value-wins), shuffled order, escaped XML tags.
	advEsc := `{"\u0074ype":"PLANNER_RESPONSE","\u0063reated_at":"2026-12-08T01:00:06Z","\u0074hinking":"secret","\u006dedia":[1],"\u0063ontent":"ok [REDACTED]"}`
	cls, err := ClassifyRecord([]byte(advEsc))
	if err != nil || cls.Role != model.ObservationRoleMessage || !cls.SurfaceEligible || cls.EventTimeUS == nil {
		t.Fatalf("adversarial escaped keys classify failed: %+v err=%v", cls, err)
	}
	sanAdv, changed := SanitizeForSurface([]byte(advEsc), 16*1024)
	if !changed || strings.Contains(string(sanAdv), "thinking") || strings.Contains(string(sanAdv), "media") {
		t.Fatalf("adversarial escaped keys sanitize failed: changed=%v %s", changed, sanAdv)
	}

	dup := `{"type":"USER_INPUT","content":"<ADDITIONAL_METADATA>x</ADDITIONAL_METADATA>hi","type":"PLANNER_RESPONSE"}`
	if _, dupChanged := SanitizeForSurface([]byte(dup), 16*1024); dupChanged {
		t.Fatal("duplicate type last-wins PLANNER_RESPONSE should not normalize USER_INPUT tags")
	}

	shuffledUser := `{"content":"<ADDITIONAL_METADATA>m</ADDITIONAL_METADATA>hi","type":"USER_INPUT"}`
	sanShuf, changed := SanitizeForSurface([]byte(shuffledUser), 16*1024)
	var shufMap map[string]any
	if !changed || json.Unmarshal(sanShuf, &shufMap) != nil || shufMap["content"] != "hi" {
		t.Fatalf("shuffled USER_INPUT failed: changed=%v %s", changed, sanShuf)
	}

	escTags := `{"type":"USER_INPUT","content":"\u003cADDITIONAL_METADATA\u003ex\u003c/ADDITIONAL_METADATA\u003e\u003cUSER_REQUEST\u003eHi\u003c/USER_REQUEST\u003e"}`
	sanTags, changed := SanitizeForSurface([]byte(escTags), 16*1024)
	var tagMap map[string]any
	if !changed || json.Unmarshal(sanTags, &tagMap) != nil || tagMap["content"] != "Hi" {
		t.Fatalf("escaped tags USER_INPUT failed: changed=%v %s", changed, sanTags)
	}

	// 6. Tight-budget 128B reproducer & tool_calls[].name UTF-8 / [REDACTED]-straddle vectors (A09).
	repro := []byte(`{"type":"PLANNER_RESPONSE","tool_calls":[{"name":"read_file"}],"content":"` + strings.Repeat("x", 200) + `"}`)
	gotRepro, reproChanged := SanitizeForSurface(repro, 128)
	if !reproChanged || gotRepro == nil || len(gotRepro) > 128 {
		t.Fatalf("tight-budget 128B reproducer failed: changed=%v len=%d (%q)", reproChanged, len(gotRepro), gotRepro)
	}
	if !json.Valid(gotRepro) || !utf8.Valid(gotRepro) {
		t.Fatalf("tight-budget 128B reproducer produced invalid JSON/UTF-8: %q", gotRepro)
	}
	var parsedRepro struct {
		Type      string `json:"type"`
		ToolCalls []struct {
			Name string `json:"name"`
		} `json:"tool_calls"`
	}
	if err := json.Unmarshal(gotRepro, &parsedRepro); err != nil {
		t.Fatalf("unmarshal compacted reproducer: %v", err)
	}
	if parsedRepro.Type != "PLANNER_RESPONSE" || len(parsedRepro.ToolCalls) != 1 || parsedRepro.ToolCalls[0].Name != "read_file" {
		t.Fatalf("unexpected compacted reproducer payload: %+v (%s)", parsedRepro, gotRepro)
	}

	toolNameCases := []struct {
		name     string
		toolName string
		wantName string
	}{
		{name: "len_1", toolName: "x", wantName: "x"},
		{name: "len_127", toolName: strings.Repeat("a", 127), wantName: strings.Repeat("a", 127)},
		{name: "len_128", toolName: strings.Repeat("a", 128), wantName: strings.Repeat("a", 128)},
		{name: "len_129", toolName: strings.Repeat("a", 129), wantName: strings.Repeat("a", 128)},
		{name: "utf8_cjk_straddle_128", toolName: strings.Repeat("a", 127) + "界z", wantName: strings.Repeat("a", 127)},
		{name: "utf8_emoji_straddle_128", toolName: strings.Repeat("a", 126) + "😀z", wantName: strings.Repeat("a", 126)},
		{name: "redacted_straddle_128", toolName: strings.Repeat("a", 124) + "[REDACTED]z", wantName: strings.Repeat("a", 124)},
	}
	for _, tc := range toolNameCases {
		t.Run("tool_name/"+tc.name, func(t *testing.T) {
			raw, err := jsonscan.MarshalCompactNoEscape(map[string]any{
				"type":       "PLANNER_RESPONSE",
				"tool_calls": []map[string]any{{"name": tc.toolName}},
				"content":    strings.Repeat("c", 600),
			})
			if err != nil {
				t.Fatalf("marshal test input: %v", err)
			}
			compacted, compChanged := SanitizeForSurface(raw, 384)
			if !compChanged || compacted == nil || len(compacted) > 384 {
				t.Fatalf("compaction failed: changed=%v len=%d", compChanged, len(compacted))
			}
			if !json.Valid(compacted) || !utf8.Valid(compacted) {
				t.Fatalf("invalid compacted output: %q", compacted)
			}
			var out struct {
				ToolCalls []struct {
					Name string `json:"name"`
				} `json:"tool_calls"`
			}
			if err := json.Unmarshal(compacted, &out); err != nil {
				t.Fatalf("unmarshal compacted output: %v", err)
			}
			if len(out.ToolCalls) != 1 || out.ToolCalls[0].Name != tc.wantName {
				t.Fatalf("got tool_calls=%+v, want single name %q", out.ToolCalls, tc.wantName)
			}
		})
	}
}

func TestStepIndexRewindAndCorruptLineGaps(t *testing.T) {
	// Append-only step_index rewind (step_index 2 -> 1) produces unique byte-range
	// RecordIdentities and never collides or fails classification.
	transcript := strings.Join([]string{
		`{"step_index":0,"type":"USER_INPUT","created_at":"2026-12-08T09:00:00Z","content":"<USER_REQUEST>Initial prompt</USER_REQUEST>"}`,
		`{"step_index":1,"type":"PLANNER_RESPONSE","created_at":"2026-12-08T09:00:01Z","content":"Initial reply","thinking":"secret1"}`,
		`{"step_index":2,"type":"PLANNER_RESPONSE","created_at":"2026-12-08T09:00:02Z","tool_calls":[{"name":"read_file"}]}`,
		`{corrupt json line mid-stream`,
		`{"step_index":1,"type":"USER_INPUT","created_at":"2026-12-08T09:05:00Z","content":"<USER_REQUEST>Rewind prompt</USER_REQUEST>"}`,
		`{"step_index":2,"type":"PLANNER_RESPONSE","created_at":"2026-12-08T09:05:01Z","content":"Rewind reply","thinking":"secret2"}`,
	}, "\n") + "\n"

	var recs []StreamedRecord
	seenIDs := make(map[string]struct{})
	err := StreamTranscript(strings.NewReader(transcript), StreamOptions{
		BuildSurface: true,
	}, func(r StreamedRecord) error {
		recs = append(recs, r)
		if _, dup := seenIDs[r.RecordIdentity]; dup {
			t.Fatalf("duplicate RecordIdentity on step_index rewind: %s", r.RecordIdentity)
		}
		seenIDs[r.RecordIdentity] = struct{}{}
		return nil
	})
	if err != nil {
		t.Fatalf("StreamTranscript: %v", err)
	}
	if len(recs) != 6 {
		t.Fatalf("expected 6 records, got %d", len(recs))
	}
	if !recs[3].Classified.CorruptGap || recs[3].Classified.UnsupportedReason != adapter.UnsupportedCorruptJSON {
		t.Fatalf("expected corrupt line gap at index 3, got %+v", recs[3])
	}
	for _, r := range recs {
		if strings.Contains(string(r.Surface), "secret1") || strings.Contains(string(r.Surface), "secret2") {
			t.Fatalf("thinking leaked in surface: %s", r.Surface)
		}
	}
	if !strings.Contains(string(recs[4].Surface), "Rewind prompt") || !strings.Contains(string(recs[5].Surface), "Rewind reply") {
		t.Fatalf("expected rewound surfaces preserved, got %q and %q", recs[4].Surface, recs[5].Surface)
	}
}
