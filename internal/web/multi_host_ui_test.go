package web

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"evertrace/internal/ipc"
	"evertrace/internal/store"
)

// Faithful Go port of evertrace-r/webui/tests/test_multi_host_ui.py.

func TestMultiHostHookInlineDirectoryExtractionAndRejection(t *testing.T) {
	env := newTestEnv(t, nil)
	cookie, csrf := env.login()

	piPayload := `{"host_kind":"pi","session_id":"sess-pi-01","cwd":"/workspace/pi-app","tool_name":"mcp__evertrace__evertrace"}`
	agyPayload := `{"host_kind":"agy","session_id":"sess-agy-01","cwd":"/workspace/agy-app","tool_name":"call_mcp_tool"}`

	cases := []struct {
		sourceKind  string
		payload     string
		sessionRef  string
		expectedDir string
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
				SourceObservationID:  obsID,
				SourceReceiptID:      srcID,
				SourceInstanceID:     "hook:" + tc.sessionRef,
				SourceRevision:       strings.Repeat("b", 64),
				SourceRecordIdentity: "hook-delivery:1",
				SourceSessionRef:     tc.sessionRef,
				SourceKind:           tc.sourceKind,
				ObservationRole:      "tool_call",
				ArchiveMode:          "exact",
				SourceSequence:       int64(i + 1),
				ProtectedLength:      int64(len(tc.payload)),
				OriginalLength:       int64(len(tc.payload)),
				EventTimeUS:          1_700_000_000_000_000,
				RecordedAtUS:         1_700_000_000_000_000,
				SurfaceText:          &pCopy,
				ReceiptJSON:          "{}",
				ObservationJSON:      `{"source_role":"host","content_trust":"observed","completeness":"complete"}`,
			})
		}); err != nil {
			t.Fatalf("seed source record %s: %v", tc.sourceKind, err)
		}

		code, resp, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
			"kind":        "detail",
			"surface":     "explorer",
			"object_kind": "source_observation",
			"reference":   obsID,
			"revision":    obsID,
			"frontier":    "1",
		})
		if code != 200 {
			t.Fatalf("%s source_detail failed: %d %v", tc.sourceKind, code, resp)
		}
		if resp["source_preview"] != tc.payload {
			t.Errorf("%s preview mismatch: got %v", tc.sourceKind, resp["source_preview"])
		}
		html, _ := resp["html"].(string)
		if !strings.Contains(html, "来源格式："+tc.sourceKind) || !strings.Contains(html, "目录："+tc.expectedDir) {
			t.Errorf("%s detail HTML missing format or dir: %s", tc.sourceKind, html)
		}
	}

	// Reject non-hook kinds, mismatched session_id, and .. traversal.
	rejectCases := []struct {
		kind    string
		payload string
	}{
		{"pi_session_jsonl", `{"session_id":"sess-pi-01","cwd":"/workspace/pi-app"}`},
		{"agy_session_jsonl", `{"session_id":"sess-pi-01","cwd":"/workspace/pi-app"}`},
		{"pi_hook", `{"session_id":"sess-other","cwd":"/workspace/pi-app"}`},
		{"agy_hook", `{"session_id":"sess-other","cwd":"/workspace/pi-app"}`},
		{"pi_hook", `{"session_id":"sess-pi-01","cwd":"/workspace/../etc"}`},
		{"agy_hook", `{"session_id":"sess-pi-01","cwd":"/workspace/../etc"}`},
	}
	for _, tc := range rejectCases {
		if got := ExtractInlineDirectory(tc.payload, tc.kind, "inline", "sess-pi-01", int64(len(tc.payload))); got != "" {
			t.Errorf("ExtractInlineDirectory(%s, %s) should be empty, got %q", tc.kind, tc.payload, got)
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
		name        string
		raw         string
		sanitized   bool
		wantRole    string
		wantLabel   string
		wantText    string
		checkMeta   *bool
		checkRaw    *bool
		mustContain []string
		mustExclude []string
	}{
		{
			name: "user_request_strips_metadata",
			raw: mustJSON(map[string]any{
				"type":       "USER_INPUT",
				"created_at": "2026-12-08T09:00:00Z",
				"content":    "<USER_REQUEST>\nFix AGY\n</USER_REQUEST>\n<ADDITIONAL_METADATA>\nSECRET_META\n</ADDITIONAL_METADATA>",
			}),
			wantRole:    "user",
			wantText:    "Fix AGY",
			mustExclude: []string{"SECRET_META"},
		},
		{
			name: "planner_with_tool_calls_hides_thinking",
			raw: mustJSON(map[string]any{
				"type":       "PLANNER_RESPONSE",
				"created_at": "2026-12-08T09:00:01Z",
				"thinking":   "PRIVATE_CHAIN",
				"content":    "Done.",
				"tool_calls": []map[string]any{{"name": "read_file", "args": map[string]any{"Path": "a.rs"}}},
			}),
			wantRole:    "assistant",
			mustContain: []string{"Done.", "[调用工具 read_file]"},
			mustExclude: []string{"PRIVATE_CHAIN"},
		},
		{
			name:        "thinking_only_is_meta",
			raw:         mustJSON(map[string]any{"type": "PLANNER_RESPONSE", "created_at": "2026-12-08T09:00:02Z", "thinking": "HIDDEN"}),
			checkMeta:   ptrBool(true),
			mustExclude: []string{"HIDDEN"},
		},
		{
			name: "generic_tool_error",
			raw: mustJSON(map[string]any{
				"type":       "GENERIC",
				"created_at": "2026-12-08T09:00:03Z",
				"content":    "Created At: 2026-12-08T09:00:03Z\nCompleted At: 2026-12-08T09:00:04Z\ncmd failed",
				"error":      "exit status 1",
			}),
			wantRole:  "tool",
			wantLabel: "工具返回 · 失败",
			wantText:  "cmd failed",
		},
		{
			name: "meta_only_user_hides_media_and_metadata",
			raw: mustJSON(map[string]any{
				"type":       "USER_INPUT",
				"created_at": "2026-12-08T09:00:04Z",
				"content":    "<ADDITIONAL_METADATA>\nINTERNAL_ONLY\n</ADDITIONAL_METADATA>",
				"media":      []map[string]any{{"mime": "image/png", "data": "AAAA"}},
			}),
			checkMeta:   ptrBool(true),
			checkRaw:    ptrBool(false),
			mustExclude: []string{"INTERNAL_ONLY", "AAAA"},
		},
		{
			name:        "truncated_thinking_is_filtered",
			raw:         `{"type":"PLANNER_RESPONSE","created_at":"2026-12-08T09:00:05Z","thinking":"LONG_SECRET_CHAIN`,
			wantLabel:   "助手思考（已过滤）",
			checkMeta:   ptrBool(true),
			mustExclude: []string{"LONG_SECRET_CHAIN"},
		},
		{
			name:        "truncated_tool_only_does_not_leak_nested_content",
			raw:         `{"type":"PLANNER_RESPONSE","created_at":"2026-12-08T09:00:06Z","content":"","tool_calls":[{"name":"write_file","args":{"content":"NESTED_FILE_BODY`,
			wantRole:    "tool",
			wantLabel:   "工具调用",
			mustExclude: []string{"NESTED_FILE_BODY"},
		},
		{
			name:      "planner_error_renders_visibly",
			raw:       mustJSON(map[string]any{"type": "PLANNER_RESPONSE", "created_at": "2026-12-08T09:00:07Z", "error": "RESOURCE_EXHAUSTED"}),
			wantRole:  "assistant",
			wantLabel: "助手 · 错误",
			wantText:  "RESOURCE_EXHAUSTED",
			checkMeta: ptrBool(false),
		},
		{
			name:      "truncated_planner_error_renders_visibly",
			raw:       `{"type":"PLANNER_RESPONSE","created_at":"2026-12-08T09:00:08Z","error":"RESOURCE_EXHAUSTED","thinking":"IGNORED`,
			wantRole:  "assistant",
			wantText:  "RESOURCE_EXHAUSTED",
			checkMeta: ptrBool(false),
		},
		{
			name: "literal_metadata_inside_user_request",
			raw: mustJSON(map[string]any{
				"type":       "USER_INPUT",
				"created_at": "2026-12-08T09:00:09Z",
				"content":    "<USER_REQUEST>\nExplain the literal <ADDITIONAL_METADATA> tag.\n</USER_REQUEST>\n<ADDITIONAL_METADATA>\nTAIL_HOST_META",
			}),
			wantRole: "user",
			wantText: "Explain the literal <ADDITIONAL_METADATA> tag.",
		},
		{
			name: "already_sanitized_preserves_literal_tag",
			raw: mustJSON(map[string]any{
				"type":       "USER_INPUT",
				"created_at": "2026-12-08T09:00:10Z",
				"content":    "Explain <ADDITIONAL_METADATA> literally.",
			}),
			sanitized: true,
			wantRole:  "user",
			wantText:  "Explain <ADDITIONAL_METADATA> literally.",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			turn := ParseHumanJSONL(tc.raw, tc.sanitized)
			if tc.wantRole != "" && turn.Role != tc.wantRole {
				t.Errorf("role: got %q, want %q", turn.Role, tc.wantRole)
			}
			if tc.wantLabel != "" && turn.Label != tc.wantLabel {
				t.Errorf("label: got %q, want %q", turn.Label, tc.wantLabel)
			}
			if tc.wantText != "" && turn.Text != tc.wantText {
				t.Errorf("text: got %q, want %q", turn.Text, tc.wantText)
			}
			if tc.checkMeta != nil && turn.IsMeta != *tc.checkMeta {
				t.Errorf("is_meta: got %v, want %v", turn.IsMeta, *tc.checkMeta)
			}
			if tc.checkRaw != nil && turn.IsRaw != *tc.checkRaw {
				t.Errorf("is_raw: got %v, want %v", turn.IsRaw, *tc.checkRaw)
			}
			for _, needle := range tc.mustContain {
				if !strings.Contains(turn.Text, needle) {
					t.Errorf("text missing %q: %q", needle, turn.Text)
				}
			}
			for _, forbidden := range tc.mustExclude {
				if strings.Contains(turn.Text, forbidden) {
					t.Errorf("text leaked forbidden %q: %q", forbidden, turn.Text)
				}
			}
		})
	}

	// Non-array tool_calls: true is ignored cleanly.
	turn := ParseHumanJSONL(`{"type":"PLANNER_RESPONSE","content":"Done","tool_calls":true}`, false)
	if turn.Role != "assistant" || turn.Text != "Done" {
		t.Errorf("non-array tool_calls failed: %+v", turn)
	}

	// Search result HTML escapes literal <ADDITIONAL_METADATA> cleanly.
	env := newTestEnv(t, nil)
	turn11 := ParseHumanJSONL(cases[10].raw, true)
	searchHTML, err := env.srv.renderTemplate("search_results.html", SearchResultsData{
		Status:     "complete",
		Projection: "1",
		Authority:  "1",
		Hits: []SearchHitView{{
			CandidateID:  "c1",
			SourceRef:    "src:1",
			PillLabel:    "原始对话",
			HasCandidate: true,
			SnippetText:  turn11.Text,
		}},
	})
	if err != nil {
		t.Fatalf("render search_results.html: %v", err)
	}
	if !strings.Contains(searchHTML, "Explain &lt;ADDITIONAL_METADATA&gt; literally.") {
		t.Errorf("search_results.html did not escape literal tag: %s", searchHTML)
	}
}

func TestMultiHostCanarySystemOverviewBrowseOnlyAndUUID7Timestamps(t *testing.T) {
	var canaryCalls []string
	env := newTestEnv(t, func(o *Options) {
		o.RunRegisteredHostCanary = func(_ context.Context, hostID string) (*ipc.HostCanaryDiagnostic, error) {
			canaryCalls = append(canaryCalls, hostID)
			return &ipc.HostCanaryDiagnostic{
				Status:                 ipc.HostCanaryObserved,
				NativeDeliveryObserved: true,
				McpClaimConsumed:       true,
				CaptureReceiptObserved: true,
			}, nil
		}
	})
	cookie, csrf := env.login()

	// System overview renders Codex/Pi/AGY buttons, 自动集成 labels, no (余 None), no 历史失败 0 次.
	code, sysResp, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{"kind": "system_diagnostics"})
	if code != 200 {
		t.Fatalf("system_diagnostics failed: %d %v", code, sysResp)
	}
	sysHTML, _ := sysResp["html"].(string)
	for _, must := range []string{
		`data-run-host-check="codex_installed"`,
		`data-run-host-check="pi_installed"`,
		`data-run-host-check="agy_installed"`,
		"Pi (自动集成)",
		"Antigravity (自动集成)",
	} {
		if !strings.Contains(sysHTML, must) {
			t.Errorf("system overview missing %q", must)
		}
	}
	for _, forbidden := range []string{"（余 None）", "历史失败 0 次"} {
		if strings.Contains(sysHTML, forbidden) {
			t.Errorf("system overview must not contain %q", forbidden)
		}
	}

	// Simulated local smoke diagnostic copy.
	env.ops.SetHostCanary(&ipc.HostCanaryDiagnostic{
		Status:                 ipc.HostCanaryObserved,
		NativeDeliveryObserved: true,
		McpClaimConsumed:       true,
		CaptureReceiptObserved: true,
		SimulatedLocalSmoke:    true,
	})
	codeSim, simResp, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{"kind": "system_diagnostics"})
	if codeSim != 200 {
		t.Fatalf("sim diagnostics failed: %d", codeSim)
	}
	simHTML := simResp["html"].(string)
	if !strings.Contains(simHTML, "最近模拟冒烟（非实际宿主投递）") || !strings.Contains(simHTML, "需在新 Antigravity 会话中验证") {
		t.Errorf("missing simulated local smoke copy: %s", simHTML)
	}

	// /api/host-check allows ONLY codex_installed, pi_installed, agy_installed.
	for _, hostID := range []string{"pi_installed", "agy_installed", "codex_installed"} {
		c, r, _ := env.postJSON(cookie, csrf, "/api/host-check", map[string]any{"host_id": hostID})
		if c != 200 || r["host_id"] != hostID || r["status_label"] != "通信链路正常" || r["paid_provider_authorized"] != false {
			t.Errorf("host-check %s failed: %d %v", hostID, c, r)
		}
	}
	if strings.Join(canaryCalls, ",") != "pi_installed,agy_installed,codex_installed" {
		t.Errorf("unexpected canaryCalls: %v", canaryCalls)
	}
	for _, bad := range []map[string]any{
		{"host_id": "other_host"},
		{"host_id": []string{"pi_installed"}},
		{"host_id": "pi_installed", "extra": true},
		{},
	} {
		c, r, _ := env.postJSON(cookie, csrf, "/api/host-check", bad)
		if c != 400 || r["error"] != "invalid_input" {
			t.Errorf("bad host-check %v expected 400, got %d %v", bad, c, r)
		}
	}

	// Browse-only paused scheduler + primary vs normalization job split.
	env.ops.SetSchedulerPaused(true)
	if err := env.store.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertJob(store.Job{
			JobID: newUUIDv7String(), IdempotencyKey: "p1", Kind: "deep_dream_v1",
			TargetRevision: testRepoID, AlgorithmRevision: "1", State: "queued", BudgetJSON: "{}",
		}); err != nil {
			return err
		}
		return tx.UpsertJob(store.Job{
			JobID: newUUIDv7String(), IdempotencyKey: "n1", Kind: "physical_normalization",
			TargetRevision: "obs:1", AlgorithmRevision: "1", State: "queued", BudgetJSON: "{}",
		})
	}); err != nil {
		t.Fatalf("seed jobs: %v", err)
	}
	codePaused, pausedResp, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{"kind": "system_diagnostics"})
	if codePaused != 200 {
		t.Fatalf("paused diagnostics failed: %d", codePaused)
	}
	pHTML := pausedResp["html"].(string)
	for _, must := range []string{
		"运行中（仅浏览）",
		"调度已暂停",
		"待处理 1 项",
		"格式整理 1 条",
		`data-active-jobs="0"`,
		`data-scheduler-paused="1"`,
	} {
		if !strings.Contains(pHTML, must) {
			t.Errorf("browse-only paused HTML missing %q", must)
		}
	}

	// Expired lease labels on jobs list & job detail + UUIDv7 timestamps.
	expiredLease := int64(1_000)
	revokedJSON := `{"reason":"revoked","result_ref":null}`
	j1 := "019d0000-0000-7000-8000-0000000000f1"
	j2 := "019d0000-0000-7000-8000-0000000000f2"
	if err := env.store.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertJob(store.Job{
			JobID: j1, IdempotencyKey: "mf1", Kind: "mechanical_forgetting_v1",
			TargetRevision: testRepoID, AlgorithmRevision: "1", State: "leased", Attempt: 1,
			LeaseUntilUS: &expiredLease, BudgetJSON: "{}",
		}); err != nil {
			return err
		}
		return tx.UpsertJob(store.Job{
			JobID: j2, IdempotencyKey: "pn2", Kind: "physical_normalization",
			TargetRevision: "obs:1", AlgorithmRevision: "1", State: "failed", Attempt: 2,
			TerminalJSON: &revokedJSON, BudgetJSON: "{}",
		})
	}); err != nil {
		t.Fatalf("seed expired/revoked jobs: %v", err)
	}

	cJobs, jobsResp, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{"kind": "jobs"})
	if cJobs != 200 {
		t.Fatalf("read jobs failed: %d", cJobs)
	}
	jHTML := jobsResp["html"].(string)
	expectedMin := FormatUUID7Time(j1, false)
	expectedSec := FormatUUID7Time(j1, true)
	if expectedMin == "" || !strings.HasPrefix(expectedSec, expectedMin) {
		t.Fatalf("UUIDv7 time helper failed: min=%q sec=%q", expectedMin, expectedSec)
	}
	if FormatUUID7Time("not-a-uuid7", false) != "" {
		t.Errorf("invalid UUIDv7 should return empty string")
	}
	for _, must := range []string{"记忆自动休眠巡检", "消息格式整理", "租约已过期", expectedMin} {
		if !strings.Contains(jHTML, must) {
			t.Errorf("jobs.html missing %q", must)
		}
	}

	cJD, jdResp, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{"kind": "job", "job_id": j1, "frontier": "1"})
	if cJD != 200 {
		t.Fatalf("read job j1 failed: %d", cJD)
	}
	jdHTML := jdResp["html"].(string)
	for _, must := range []string{"<h2>记忆自动休眠巡检</h2>", "租约已过期（等待后台调度恢复）", "创建时间", expectedSec} {
		if !strings.Contains(jdHTML, must) {
			t.Errorf("job_detail j1 missing %q", must)
		}
	}

	cJD2, jd2Resp, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{"kind": "job", "job_id": j2, "frontier": "1"})
	if cJD2 != 200 || !strings.Contains(jd2Resp["html"].(string), "已撤销") {
		t.Errorf("job_detail j2 missing 已撤销: %d %v", cJD2, jd2Resp)
	}

	// Source catalog titles, include_subagents default false, updated_short fallback.
	if _, err := normalizeSourceQueryInput(map[string]any{"include_subagents": "yes"}); err == nil {
		t.Errorf("non-bool include_subagents must fail")
	}
	if _, err := normalizeSourceQueryInput(map[string]any{"imported_only": "yes"}); err == nil {
		t.Errorf("non-bool imported_only must fail")
	}
	defQ, err := normalizeSourceQueryInput(nil)
	if err != nil || defQ.IncludeSubagents || defQ.ImportedOnly {
		t.Fatalf("unexpected default source query: %+v %v", defQ, err)
	}

	started := int64(1_796_700_000_000_000)
	title := "EverTrace开发 · browser"
	wsHint := "/home/xu/project/harness/EverTrace"
	entry := buildSourceCatalogEntryView(store.Session{
		SourceKey:               "session-agy:001dbc6c",
		SessionID:               "001dbc6c-cf8f-44ea-aaa2-19f6601006b7",
		SourceRevision:          strings.Repeat("a", 64),
		SourceFormat:            "agy_transcript_jsonl_v1",
		BodyState:               "not_imported",
		WorkspaceResolutionKind: "repository",
		WorkspaceHint:           &wsHint,
		Title:                   &title,
		IsSubagent:              true,
		StartedAtUS:             &started,
		FileMtimeUS:             1_796_786_400_000_000,
		FileSize:                120_000,
	})
	catHTML, err := env.srv.renderTemplate("source_catalog.html", SourceCatalogData{
		State:  "ready",
		Groups: []SourceCatalogGroupView{{SessionID: entry.SessionID, Entries: []SourceCatalogEntryView{entry}}},
	})
	if err != nil {
		t.Fatalf("render source_catalog.html: %v", err)
	}
	if !strings.Contains(catHTML, "EverTrace开发 · browser") ||
		!strings.Contains(catHTML, "更新于 "+entry.UpdatedShort) ||
		entry.UpdatedShort == entry.StartedShort ||
		!strings.Contains(catHTML, "AGY · 子会话 · EverTrace") {
		t.Errorf("source_catalog.html mismatch: %s", catHTML)
	}
	fallback := buildSourceCatalogEntryView(store.Session{
		SourceKey:               "session-agy:001dbc6d",
		SessionID:               "001dbc6d-cf8f-44ea-aaa2-19f6601006b7",
		SourceRevision:          strings.Repeat("a", 64),
		SourceFormat:            "agy_transcript_jsonl_v1",
		BodyState:               "not_imported",
		WorkspaceResolutionKind: "repository",
		WorkspaceHint:           &wsHint,
		StartedAtUS:             &started,
	})
	if fallback.UpdatedShort != fallback.StartedShort || fallback.IsSubagent {
		t.Errorf("fallback entry updated_short mismatch: %+v", fallback)
	}
}

func ptrBool(b bool) *bool { return &b }
