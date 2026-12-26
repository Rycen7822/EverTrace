package web

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"evertrace/storage/store"
)

func TestMultiHostHookInlineDirectoryExtractionAndRejection(t *testing.T) {
	env := newTestEnv(t, nil)

	piPayload := `{"host_kind":"pi","session_id":"sess-pi-01","cwd":"/workspace/pi-app","tool_name":"mcp__evertrace__evertrace"}`
	agyPayload := `{"host_kind":"agy","session_id":"sess-agy-01","cwd":"/workspace/agy-app","tool_name":"call_mcp_tool"}`

	cases := []struct {
		sourceKind, payload, sessionRef, expectedDir string
	}{
		{"pi_hook", piPayload, "sess-pi-01", "/workspace/pi-app"},
		{"codex_hook", piPayload, "sess-pi-01", "/workspace/pi-app"},
		{"agy_hook", agyPayload, "sess-agy-01", "/workspace/agy-app"},
	}
	for i, tc := range cases {
		obsID := "obs:" + strings.Repeat(string(rune('1'+i)), 64)
		srcID := "src:" + strings.Repeat(string(rune('a'+i)), 64)
		pCopy := tc.payload
		if err := env.store.WithWriteTx(context.Background(), func(tx *store.Tx) error {
			return tx.UpsertSourceRecord(store.SourceRecord{
				SourceObservationID: obsID, SourceReceiptID: srcID, SourceInstanceID: "hook:" + tc.sessionRef,
				SourceRevision: strings.Repeat("b", 64), SourceRecordIdentity: "hook-delivery:1",
				SourceSessionRef: tc.sessionRef, SourceKind: tc.sourceKind, ObservationRole: "tool_call",
				ArchiveMode: "exact", SourceSequence: int64(i + 1), ProtectedLength: int64(len(tc.payload)),
				OriginalLength: int64(len(tc.payload)), EventTimeUS: 1_700_000_000_000_000, RecordedAtUS: 1_700_000_000_000_000,
				SurfaceText: &pCopy, ReceiptJSON: "{}", ObservationJSON: `{"source_role":"host","content_trust":"observed","completeness":"complete"}`,
			})
		}); err != nil {
			t.Fatalf("seed source record %s: %v", tc.sourceKind, err)
		}

		resp := env.mustPostOK("/api/read", map[string]any{
			"kind": "detail", "surface": "explorer", "object_kind": "source_observation", "reference": obsID, "revision": obsID,
		})
		if resp["source_preview"] != tc.payload {
			t.Errorf("%s preview mismatch", tc.sourceKind)
		}
		ev := resp["evidence"].(map[string]any)
		sc := resp["source_context"].(map[string]any)
		if ev["source_kind"] != tc.sourceKind || sc["directory_path"] != tc.expectedDir {
			t.Errorf("%s detail mismatch: ev=%v sc=%v", tc.sourceKind, ev, sc)
		}
	}

	for _, tc := range []struct{ kind, payload string }{
		{"pi_session_jsonl", `{"session_id":"sess-pi-01","cwd":"/workspace/pi-app"}`},
		{"agy_session_jsonl", `{"session_id":"sess-pi-01","cwd":"/workspace/pi-app"}`},
		{"pi_hook", `{"session_id":"sess-other","cwd":"/workspace/pi-app"}`},
		{"agy_hook", `{"session_id":"sess-other","cwd":"/workspace/pi-app"}`},
		{"pi_hook", `{"session_id":"sess-pi-01","cwd":"/workspace/../etc"}`},
		{"agy_hook", `{"session_id":"sess-pi-01","cwd":"/workspace/../etc"}`},
	} {
		if got := ExtractInlineDirectory(tc.payload, tc.kind, "inline", "sess-pi-01", int64(len(tc.payload))); got != "" {
			t.Errorf("ExtractInlineDirectory(%s) should be empty, got %q", tc.kind, got)
		}
	}
}

func TestMultiHostAll11AGYJSONLCasesAndNonArrayToolCalls(t *testing.T) {
	mustJSON := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		return string(b)
	}
	cases := []struct {
		name, raw, wantRole, wantLabel, wantText string
		sanitized                                bool
		checkMeta, checkRaw                      *bool
		mustContain, mustExclude                 []string
	}{
		{
			name: "user_request_strips_metadata",
			raw: mustJSON(map[string]any{
				"type":    "USER_INPUT",
				"content": "<USER_REQUEST>\nFix AGY\n</USER_REQUEST>\n<ADDITIONAL_METADATA>\nSECRET_META\n</ADDITIONAL_METADATA>",
			}),
			wantRole: "user", wantText: "Fix AGY", mustExclude: []string{"SECRET_META"},
		},
		{
			name: "planner_with_tool_calls_hides_thinking",
			raw: mustJSON(map[string]any{
				"type": "PLANNER_RESPONSE", "thinking": "PRIVATE_CHAIN", "content": "Done.",
				"tool_calls": []map[string]any{{"name": "read_file", "args": map[string]any{"Path": "a.rs"}}},
			}),
			wantRole: "assistant", mustContain: []string{"Done.", "[调用工具 read_file]"}, mustExclude: []string{"PRIVATE_CHAIN"},
		},
		{
			name:      "thinking_only_is_meta",
			raw:       mustJSON(map[string]any{"type": "PLANNER_RESPONSE", "thinking": "HIDDEN"}),
			checkMeta: ptrBool(true), mustExclude: []string{"HIDDEN"},
		},
		{
			name: "generic_tool_error",
			raw: mustJSON(map[string]any{
				"type":    "GENERIC",
				"content": "Created At: 2026-12-08T09:00:03Z\nCompleted At: 2026-12-08T09:00:04Z\ncmd failed",
				"error":   "exit status 1",
			}),
			wantRole: "tool", wantLabel: "工具返回 · 失败", wantText: "cmd failed",
		},
		{
			name: "meta_only_user_hides_media_and_metadata",
			raw: mustJSON(map[string]any{
				"type":    "USER_INPUT",
				"content": "<ADDITIONAL_METADATA>\nINTERNAL_ONLY\n</ADDITIONAL_METADATA>",
				"media":   []map[string]any{{"mime": "image/png", "data": "AAAA"}},
			}),
			checkMeta: ptrBool(true), checkRaw: ptrBool(false), mustExclude: []string{"INTERNAL_ONLY", "AAAA"},
		},
		{
			name:      "truncated_thinking_is_filtered",
			raw:       `{"type":"PLANNER_RESPONSE","created_at":"2026-12-08T09:00:05Z","thinking":"LONG_SECRET_CHAIN`,
			wantLabel: "助手思考（已过滤）", checkMeta: ptrBool(true), mustExclude: []string{"LONG_SECRET_CHAIN"},
		},
		{
			name: "truncated_tool_only_does_not_leak_nested_content",
			raw: `{"type":"PLANNER_RESPONSE","created_at":"2026-12-08T09:00:06Z",` +
				`"content":"","tool_calls":[{"name":"write_file","args":{"content":"NESTED_FILE_BODY`,
			wantRole: "tool", wantLabel: "工具调用", mustExclude: []string{"NESTED_FILE_BODY"},
		},
		{
			name:     "planner_error_renders_visibly",
			raw:      mustJSON(map[string]any{"type": "PLANNER_RESPONSE", "error": "RESOURCE_EXHAUSTED"}),
			wantRole: "assistant", wantLabel: "助手 · 错误", wantText: "RESOURCE_EXHAUSTED", checkMeta: ptrBool(false),
		},
		{
			name:     "truncated_planner_error_renders_visibly",
			raw:      `{"type":"PLANNER_RESPONSE","created_at":"2026-12-08T09:00:08Z","error":"RESOURCE_EXHAUSTED","thinking":"IGNORED`,
			wantRole: "assistant", wantText: "RESOURCE_EXHAUSTED", checkMeta: ptrBool(false),
		},
		{
			name: "literal_metadata_inside_user_request",
			raw: mustJSON(map[string]any{
				"type":    "USER_INPUT",
				"content": "<USER_REQUEST>\nExplain the literal <ADDITIONAL_METADATA> tag.\n</USER_REQUEST>\n<ADDITIONAL_METADATA>\nTAIL_HOST_META",
			}),
			wantRole: "user", wantText: "Explain the literal <ADDITIONAL_METADATA> tag.",
		},
		{
			name:      "already_sanitized_preserves_literal_tag",
			raw:       mustJSON(map[string]any{"type": "USER_INPUT", "content": "Explain <ADDITIONAL_METADATA> literally."}),
			sanitized: true, wantRole: "user", wantText: "Explain <ADDITIONAL_METADATA> literally.",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			turn := ParseHumanJSONL(tc.raw, tc.sanitized)
			if tc.wantRole != "" && turn.Role != tc.wantRole {
				t.Errorf("role: got %q want %q", turn.Role, tc.wantRole)
			}
			if tc.wantLabel != "" && turn.Label != tc.wantLabel {
				t.Errorf("label: got %q want %q", turn.Label, tc.wantLabel)
			}
			if tc.wantText != "" && turn.Text != tc.wantText {
				t.Errorf("text: got %q want %q", turn.Text, tc.wantText)
			}
			if tc.checkMeta != nil && turn.IsMeta != *tc.checkMeta {
				t.Errorf("is_meta: got %v want %v", turn.IsMeta, *tc.checkMeta)
			}
			if tc.checkRaw != nil && turn.IsRaw != *tc.checkRaw {
				t.Errorf("is_raw: got %v want %v", turn.IsRaw, *tc.checkRaw)
			}
			for _, s := range tc.mustContain {
				if !strings.Contains(turn.Text, s) {
					t.Errorf("missing %q in %q", s, turn.Text)
				}
			}
			for _, s := range tc.mustExclude {
				if strings.Contains(turn.Text, s) {
					t.Errorf("leaked %q in %q", s, turn.Text)
				}
			}
		})
	}

	turn := ParseHumanJSONL(`{"type":"PLANNER_RESPONSE","content":"Done","tool_calls":true}`, false)
	if turn.Role != "assistant" || turn.Text != "Done" {
		t.Errorf("non-array tool_calls failed: %+v", turn)
	}
	if FormatUUID7Time(testJobID, true) == "" {
		t.Errorf("FormatUUID7Time returned empty for valid UUIDv7")
	}
}
