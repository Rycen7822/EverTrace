package segment_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/memory/llm"
	"evertrace/memory/pipeline/segment"
	"evertrace/storage/store"
)

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir store dir: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod store dir: %v", err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func makeObsID(t *testing.T, instance, rev, ident string) (model.SourceObservationID, model.SourceReceiptID) {
	t.Helper()
	obsID, err := model.DeriveSourceObservationID(instance, rev, ident)
	if err != nil {
		t.Fatalf("derive obs id: %v", err)
	}
	srcID, err := model.DeriveSourceReceiptID(instance, rev, ident)
	if err != nil {
		t.Fatalf("derive src id: %v", err)
	}
	return obsID, srcID
}

func strPtr(s string) *string { return &s }
func i64Ptr(v int64) *int64   { return &v }
func boolPtr(b bool) *bool    { return &b }

func leaseTestJob(t *testing.T, st *store.Store, job store.Job) store.Job {
	t.Helper()
	job.State = "leased"
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error { return tx.UpsertJob(job) }); err != nil {
		t.Fatalf("leaseTestJob(%s): %v", job.JobID, err)
	}
	return job
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func codexEventUserJSON(text string) string {
	return mustJSON(map[string]any{"type": "event_msg", "payload": map[string]any{"type": "user_message", "message": text}})
}
func codexEventAgentJSON(text string) string {
	return mustJSON(map[string]any{"type": "event_msg", "payload": map[string]any{"type": "agent_message", "message": text}})
}
func codexResponseMsgJSON(role, text string) string {
	return mustJSON(map[string]any{"type": "response_item", "payload": map[string]any{
		"type": "message", "role": role, "content": []map[string]any{{"type": "input_text", "text": text}},
	}})
}
func codexToolCallJSON(name, args string) string {
	return mustJSON(map[string]any{"type": "response_item", "payload": map[string]any{
		"type": "function_call", "name": name, "arguments": args,
	}})
}
func codexToolOutputJSON(out string) string {
	return mustJSON(map[string]any{"type": "response_item", "payload": map[string]any{"type": "function_call_output", "output": out}})
}

func insertCodexRecord(
	t *testing.T, tx *store.Tx, sessionID, instance, rev string, seq, eventUS, recUS int64,
	repoID *model.RepositoryID, wtID *model.WorktreeID, obsRole model.ObservationRole,
	surfaceText string, closeWM *int64,
) model.SourceObservationID {
	t.Helper()
	obsID, srcID := makeObsID(t, instance, rev, fmt.Sprintf("seq:%d:%s:%s", seq, obsRole, surfaceText[:min(16, len(surfaceText))]))
	var repoStr, wtStr *string
	if repoID != nil {
		s := repoID.String()
		repoStr = &s
	}
	if wtID != nil {
		s := wtID.String()
		wtStr = &s
	}
	if err := tx.UpsertSourceRecord(store.SourceRecord{
		SourceObservationID: obsID.String(), SourceReceiptID: srcID.String(),
		SourceInstanceID: instance, SourceRevision: rev, SourceRecordIdentity: fmt.Sprintf("bytes:%d", seq),
		SourceSessionRef: sessionID, SourceKind: string(model.EvidenceSourceCodexSessionJSONL),
		ObservationRole: string(obsRole), ArchiveMode: "external_indexed", SourceSequence: seq,
		CloseWatermark: closeWM, CasRef: "cas:dummy", ProtectedLength: int64(len(surfaceText)),
		OriginalLength: int64(len(surfaceText)), EventTimeUS: eventUS, RecordedAtUS: recUS,
		RepositoryID: repoStr, WorktreeID: wtStr, SurfaceText: strPtr(surfaceText),
		ReceiptJSON: `{}`, ObservationJSON: `{}`,
	}); err != nil {
		t.Fatalf("upsert source record: %v", err)
	}
	return obsID
}

func seedClosedCodexSession(t *testing.T, st *store.Store, sess string) {
	t.Helper()
	repoID, wtID := model.NewRepositoryID(), model.NewWorktreeID()
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertSession(store.Session{
			SourceKey: "src-" + sess, SessionID: sess, Revision: 1,
			SourcePath: "/p/" + sess, SourceFormat: "codex", SourceRevision: "r1", SourceFingerprint: "fp-" + sess,
			MetadataState: "ready", BodyState: "partial", ProspectiveOriginClosed: boolPtr(true),
			WorkspaceResolutionKind: "resolved", MetadataJSON: `{}`,
		}); err != nil {
			return err
		}
		insertCodexRecord(t, tx, sess, "inst-"+sess, "r1", 1, 1_000_000, 1_000_000,
			&repoID, &wtID, model.ObservationRoleMessage, codexEventUserJSON("Build module cleanly"), nil)
		insertCodexRecord(t, tx, sess, "inst-"+sess, "r1", 2, 2_000_000, 2_000_000,
			&repoID, &wtID, model.ObservationRoleMessage, codexEventAgentJSON("Built and verified"), nil)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func newMockLLMClient(t *testing.T, handler func(w http.ResponseWriter, r *http.Request)) (llm.SemanticClient, config.Config) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(handler))
	t.Cleanup(srv.Close)

	cfg := config.DefaultConfig()
	baseURL, err := config.ParseBaseURL(srv.URL)
	if err != nil {
		t.Fatalf("parse mock url: %v", err)
	}
	cfg.Llm.Enabled, cfg.Llm.Provider, cfg.Llm.BaseURL = true, "openai_compatible", baseURL
	cfg.Llm.Model, cfg.Llm.APIKeyEnv, cfg.Llm.MaxConcurrency, cfg.Llm.UnlimitedTokenBudget = "mock-seg-model", "MOCK_API_KEY", 4, true

	client, err := llm.NewSemanticClient(cfg.Llm, llm.WithEnvLookup(func(k string) (string, bool) {
		if k == "MOCK_API_KEY" {
			return "test-secret", true
		}
		return "", false
	}))
	if err != nil {
		t.Fatalf("new semantic client: %v", err)
	}
	return client, cfg
}

func writeChatJSONResponse(w http.ResponseWriter, contentJSON string, inTok, outTok int) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": contentJSON}}},
		"usage":   map[string]any{"prompt_tokens": inTok, "completion_tokens": outTok},
	})
}

func TestDeterministicContainerIDs(t *testing.T) {
	t1, err := segment.DeterministicSessionTaskID("sess-alpha")
	if err != nil || t1.Validate() != nil {
		t.Fatalf("task id invalid: %q err=%v", t1, err)
	}
	if t2, _ := segment.DeterministicSessionTaskID("sess-alpha"); t1 != t2 {
		t.Fatalf("non-deterministic task id: %s != %s", t1, t2)
	}
	if ws1, err := segment.DeterministicSessionWorkstreamID("sess-alpha"); err != nil || ws1.Validate() != nil {
		t.Fatalf("workstream id invalid: %q err=%v", ws1, err)
	}

	obs1, _ := makeObsID(t, "inst-1", "rev-1", "1")
	obs2, _ := makeObsID(t, "inst-1", "rev-1", "2")
	ep1, err := segment.DeterministicSessionEpisodeID("sess-alpha", obs1, obs2)
	if err != nil || ep1.Validate() != nil {
		t.Fatalf("episode id invalid: %q err=%v", ep1, err)
	}
	if ep2, _ := segment.DeterministicSessionEpisodeID("sess-alpha", obs1, obs2); ep1 != ep2 {
		t.Fatalf("non-deterministic episode id: %s != %s", ep1, ep2)
	}
	if epDiff, _ := segment.DeterministicSessionEpisodeID("sess-beta", obs1, obs2); ep1 == epDiff {
		t.Fatalf("distinct sessions collided on episode id")
	}
}

func TestSortSourceChronologicalAndPerStreamHWM(t *testing.T) {
	st, ctx := openTestStore(t), context.Background()
	repoID, wtID, cfg := model.NewRepositoryID(), model.NewWorktreeID(), config.DefaultConfig().Segmentation

	var obsA1, obsA2, obsB1, obsA3 model.SourceObservationID
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		obsA1 = insertCodexRecord(t, tx, "sess-multi", "stream-A", "r1", 1, 100_000_000, 100_000_000, &repoID, &wtID,
			model.ObservationRoleMessage, codexEventUserJSON("A1"), nil)
		obsA2 = insertCodexRecord(t, tx, "sess-multi", "stream-A", "r1", 2, 90_000_000, 101_000_000, &repoID, &wtID,
			model.ObservationRoleMessage, codexEventAgentJSON("A2"), nil)
		obsA3 = insertCodexRecord(t, tx, "sess-multi", "stream-A", "r1", 3, 300_000_000, 300_000_000, &repoID, &wtID,
			model.ObservationRoleMessage, codexEventUserJSON("A3"), nil)
		obsB1 = insertCodexRecord(t, tx, "sess-multi", "stream-B", "r1", 1, 200_000_000, 200_000_000, &repoID, &wtID,
			model.ObservationRoleMessage, codexEventUserJSON("B1"), nil)
		insertCodexRecord(t, tx, "sess-multi", "stream-B", "r1", 2, 400_000_000, 400_000_000, &repoID, &wtID,
			model.ObservationRoleMessage, codexEventAgentJSON("B2"), nil)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var buf *segment.UncutBuffer
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		buf, err = segment.DeriveSessionBuffer(rx, nil, "sess-multi", cfg)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if buf == nil || len(buf.BoundaryMessages) != 5 {
		t.Fatalf("expected 5 boundary messages, got %+v", buf)
	}
	gotTexts := make([]string, len(buf.BoundaryMessages))
	for i, m := range buf.BoundaryMessages {
		gotTexts[i] = m.Text
	}
	if got := strings.Join(gotTexts, ","); got != "A1,A2,B1,A3,B2" {
		t.Fatalf("multi-stream order = %s, want A1,A2,B1,A3,B2", got)
	}

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		refs := []model.SourceObservationID{obsA1, obsA2, obsA3}
		slices.Sort(refs)
		_, err := segment.PersistSessionEpisodesTx(tx, buf, []segment.CutSlice{{
			PhaseKind: model.PhaseInspect, PhaseLabel: "Stream A work", LocalGoal: "Finish stream A",
			SourceObservationRefs: refs, SourceWatermark: 10, WorktreeID: wtID,
		}}, 500_000_000)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	var buf2 *segment.UncutBuffer
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		buf2, err = segment.DeriveSessionBuffer(rx, nil, "sess-multi", cfg)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if buf2 == nil || len(buf2.BoundaryMessages) != 2 ||
		buf2.BoundaryMessages[0].Text != "B1" || buf2.BoundaryMessages[1].Text != "B2" || buf2.Items[0].ObsID != obsB1 {
		t.Fatalf("stream-B messages mismatch: %+v", buf2)
	}
}

func TestCrossRepoFailClosedAndUnattributedPrefixSkipped(t *testing.T) {
	st, ctx := openTestStore(t), context.Background()
	repoA, repoB := model.NewRepositoryID(), model.NewRepositoryID()
	wtA, wtB := model.NewWorktreeID(), model.NewWorktreeID()
	cfg := config.DefaultConfig().Segmentation

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		insertCodexRecord(t, tx, "sess-prefix", "inst-1", "r1", 1, 100, 100, nil, nil,
			model.ObservationRoleMessage, codexEventUserJSON("unattributed intro"), nil)
		insertCodexRecord(t, tx, "sess-prefix", "inst-1", "r1", 2, 200, 200, &repoA, &wtA,
			model.ObservationRoleMessage, codexEventUserJSON("real repo A task"), nil)
		insertCodexRecord(t, tx, "sess-cross", "inst-2", "r1", 1, 100, 100, &repoA, &wtA,
			model.ObservationRoleMessage, codexEventUserJSON("repo A msg"), nil)
		insertCodexRecord(t, tx, "sess-cross", "inst-2", "r1", 2, 200, 200, &repoB, &wtB,
			model.ObservationRoleMessage, codexEventUserJSON("repo B msg"), nil)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		bufPrefix, err := segment.DeriveSessionBuffer(rx, nil, "sess-prefix", cfg)
		if err != nil || bufPrefix == nil || bufPrefix.RepositoryID != repoA ||
			len(bufPrefix.BoundaryMessages) != 1 || bufPrefix.BoundaryMessages[0].Text != "real repo A task" {
			t.Fatalf("unattributed prefix should be skipped; got %+v err=%v", bufPrefix, err)
		}
		if bufCross, err := segment.DeriveSessionBuffer(rx, nil, "sess-cross", cfg); err != nil || bufCross != nil {
			t.Fatalf("cross-repo session must fail closed (nil), got %+v err=%v", bufCross, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestThreeHostParsingMirrorDedupAndInjectedWrappers(t *testing.T) {
	wrappedUser := `<evertrace_memory scope="repo">echo1</evertrace_memory>` +
		`<hindsight_memory>echo2</hindsight_memory><hindsight_memories>echo3</hindsight_memories>` +
		`<system-reminder>echo4</system-reminder><task-notification id="7">echo5</task-notification>` +
		`  Fix the race detector failure in store.go  `
	if cleaned := segment.StripInjectedTransportWrappers(wrappedUser); cleaned != "Fix the race detector failure in store.go" {
		t.Fatalf("StripInjectedTransportWrappers = %q", cleaned)
	}

	agyUserInline := mustJSON(map[string]any{"protected_presentation": map[string]any{
		"kind": "inline",
		"text": `{"type":"USER_INPUT","content":"<ADDITIONAL_METADATA>meta</ADDITIONAL_METADATA>` +
			`<USER_REQUEST><hindsight_memory>old</hindsight_memory>Deploy v2</USER_REQUEST>"}`,
	}})

	parseCases := []struct {
		name         string
		rec          store.SourceRecord
		wantOK       bool
		wantRole     segment.SynthesisRole
		wantExact    string
		wantContains string
		wantExcludes string
	}{
		{
			name: "codex_assistant_preserves_wrapper",
			rec: store.SourceRecord{
				SourceKind: string(model.EvidenceSourceCodexSessionJSONL), ObservationRole: string(model.ObservationRoleMessage),
				SurfaceText: strPtr(codexEventAgentJSON("I stripped <evertrace_memory>foo</evertrace_memory> tags.")),
			},
			wantOK: true, wantRole: segment.RoleAssistant, wantContains: "<evertrace_memory>foo</evertrace_memory>",
		},
		{
			name: "codex_wrapper_only_user_dropped",
			rec: store.SourceRecord{
				SourceKind: string(model.EvidenceSourceCodexSessionJSONL), ObservationRole: string(model.ObservationRoleMessage),
				SurfaceText: strPtr(codexEventUserJSON("<system-reminder>pure reminder</system-reminder>")),
			},
			wantOK: false,
		},
		{
			name: "codex_reasoning_dropped",
			rec: store.SourceRecord{
				SourceKind: string(model.EvidenceSourceCodexSessionJSONL), ObservationRole: string(model.ObservationRoleOther),
				SurfaceText: strPtr(`{"type":"response_item","payload":{"type":"reasoning","summary":[{"text":"secret thoughts"}]}}`),
			},
			wantOK: false,
		},
		{
			name: "codex_developer_context",
			rec: store.SourceRecord{
				SourceKind: string(model.EvidenceSourceCodexSessionJSONL), ObservationRole: string(model.ObservationRoleOther),
				SurfaceText: strPtr(`{"type":"response_item","payload":{"type":"message","role":"developer",` +
					`"content":[{"text":"<evertrace_memory>old</evertrace_memory> Follow repo rules"}]}}`),
			},
			wantOK: true, wantRole: segment.RoleContext, wantExact: "[context] Follow repo rules",
		},
		{
			name: "pi_assistant_strips_thinking",
			rec: store.SourceRecord{
				SourceKind: string(model.EvidenceSourcePiSessionJSONL), ObservationRole: string(model.ObservationRoleMessage),
				SurfaceText: strPtr(`{"type":"message","message":{"role":"assistant","content":[` +
					`{"type":"thinking","thinking":"internal monologue"},{"type":"text","text":"Checking build"},` +
					`{"type":"toolCall","name":"run_command","arguments":{"CommandLine":"go test ./..."}}]}}`),
			},
			wantOK: true, wantRole: segment.RoleAssistant, wantContains: "[tool_call:run_command]", wantExcludes: "internal monologue",
		},
		{
			name: "pi_tool_err",
			rec: store.SourceRecord{
				SourceKind: string(model.EvidenceSourcePiSessionJSONL), ObservationRole: string(model.ObservationRoleResult),
				SurfaceText: strPtr(`{"type":"message","message":{"role":"toolResult","toolName":"bash",` +
					`"isError":true,"content":[{"type":"text","text":"exit 1"}]}}`),
			},
			wantOK: true, wantRole: segment.RoleToolResult, wantExact: "[tool_output:bash:err] exit 1",
		},
		{
			name: "pi_bash_excluded",
			rec: store.SourceRecord{
				SourceKind: string(model.EvidenceSourcePiSessionJSONL), ObservationRole: string(model.ObservationRoleResult),
				SurfaceText: strPtr(`{"type":"message","message":{"role":"bashExecution","excludeFromContext":true,` +
					`"command":"ls","output":"a","exitCode":0}}`),
			},
			wantOK: false,
		},
		{
			name: "pi_bash_included",
			rec: store.SourceRecord{
				SourceKind: string(model.EvidenceSourcePiSessionJSONL), ObservationRole: string(model.ObservationRoleResult),
				SurfaceText: strPtr(`{"type":"message","message":{"role":"bashExecution","excludeFromContext":false,` +
					`"command":"go test","output":"PASS","exitCode":0}}`),
			},
			wantOK: true, wantRole: segment.RoleToolResult, wantExact: "[bash exit=0] $ go test\nPASS",
		},
		{
			name: "agy_user_input",
			rec: store.SourceRecord{
				SourceKind: string(model.EvidenceSourceAgySessionJSONL), ObservationRole: string(model.ObservationRoleMessage),
				ReceiptJSON: agyUserInline,
			},
			wantOK: true, wantRole: segment.RoleUser, wantExact: "Deploy v2",
		},
		{
			name: "agy_generic_error",
			rec: store.SourceRecord{
				SourceKind: string(model.EvidenceSourceAgySessionJSONL), ObservationRole: string(model.ObservationRoleResult),
				SurfaceText: strPtr(`{"type":"GENERIC","content":"Created At: 2026-01-01\nCompleted At: 2026-01-02\n",` +
					`"error":"timeout waiting for rpc"}`),
			},
			wantOK: true, wantRole: segment.RoleToolResult, wantExact: "[tool_output:err] timeout waiting for rpc",
		},
	}

	for _, tc := range parseCases {
		role, text, ok := segment.ExtractSynthesisEntry(tc.rec, nil)
		if ok != tc.wantOK {
			t.Fatalf("%s: ok=%v want=%v (role=%v text=%q)", tc.name, ok, tc.wantOK, role, text)
		}
		if !tc.wantOK {
			continue
		}
		if role != tc.wantRole {
			t.Fatalf("%s: role=%v want=%v", tc.name, role, tc.wantRole)
		}
		if tc.wantExact != "" && text != tc.wantExact {
			t.Fatalf("%s: text=%q want=%q", tc.name, text, tc.wantExact)
		}
		if tc.wantContains != "" && !strings.Contains(text, tc.wantContains) {
			t.Fatalf("%s: text=%q missing %q", tc.name, text, tc.wantContains)
		}
		if tc.wantExcludes != "" && strings.Contains(text, tc.wantExcludes) {
			t.Fatalf("%s: text=%q must not contain %q", tc.name, text, tc.wantExcludes)
		}
	}

	st, ctx := openTestStore(t), context.Background()
	repoID, wtID := model.NewRepositoryID(), model.NewWorktreeID()
	var canonicalObs1, canonicalObs2 model.SourceObservationID
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		insertCodexRecord(t, tx, "sess-mirror", "inst-m", "r1", 1, 100, 100, &repoID, &wtID,
			model.ObservationRoleOther, codexResponseMsgJSON("user", "<evertrace_memory>m</evertrace_memory>Run tests"), nil)
		canonicalObs1 = insertCodexRecord(t, tx, "sess-mirror", "inst-m", "r1", 2, 100, 100, &repoID, &wtID,
			model.ObservationRoleMessage, codexEventUserJSON("<evertrace_memory>m</evertrace_memory>Run tests"), nil)
		canonicalObs2 = insertCodexRecord(t, tx, "sess-mirror", "inst-m", "r1", 3, 200, 200, &repoID, &wtID,
			model.ObservationRoleMessage, codexEventAgentJSON("Tests passed"), nil)
		insertCodexRecord(t, tx, "sess-mirror", "inst-m", "r1", 4, 200, 200, &repoID, &wtID,
			model.ObservationRoleOther, codexResponseMsgJSON("assistant", "Tests passed"), nil)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		buf, err := segment.DeriveSessionBuffer(rx, nil, "sess-mirror", config.DefaultConfig().Segmentation)
		if err != nil {
			t.Fatal(err)
		}
		if buf == nil || len(buf.BoundaryMessages) != 2 ||
			buf.BoundaryMessages[0].Text != "Run tests" || buf.CanonicalMessageObs[0] != canonicalObs1 ||
			buf.BoundaryMessages[1].Text != "Tests passed" || buf.CanonicalMessageObs[1] != canonicalObs2 {
			t.Fatalf("mirror dedup failed: %+v want=(%s,%s)", buf, canonicalObs1, canonicalObs2)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestNinetySixKiBWindowCapAndAntiDeadlockEnsureCappedProgress(t *testing.T) {
	st, ctx := openTestStore(t), context.Background()
	repoID, wtID := model.NewRepositoryID(), model.NewWorktreeID()

	const totalMsgs = 120
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for i := 0; i < totalMsgs; i++ {
			var closeWM *int64
			if i == totalMsgs-1 {
				closeWM = i64Ptr(int64(i + 1))
			}
			body := fmt.Sprintf("msg-%03d %s", i, strings.Repeat("x", 920))
			payload := codexEventAgentJSON(body)
			if i%2 == 0 {
				payload = codexEventUserJSON(body)
			}
			ts := int64((i + 1) * 1_000_000)
			insertCodexRecord(t, tx, "sess-cap", "inst-cap", "r1", int64(i+1), ts, ts,
				&repoID, &wtID, model.ObservationRoleMessage, payload, closeWM)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var observedIsFinal []bool
	var mu sync.Mutex
	client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var in llm.BoundaryInput
		if err := json.Unmarshal([]byte(req.Messages[1].Content), &in); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		observedIsFinal = append(observedIsFinal, in.IsFinal)
		mu.Unlock()
		if !in.IsFinal {
			writeChatJSONResponse(w, `{"segments":[],"tail_start_msg_idx":0}`, 500, 20)
			return
		}
		resp := fmt.Sprintf(
			`{"segments":[{"end_msg_idx":%d,"phase_kind":"deliver","phase_label":"Final capped tail","local_goal":"Finish remaining turns"}],`+
				`"tail_start_msg_idx":%d}`, len(in.Messages), len(in.Messages),
		)
		writeChatJSONResponse(w, resp, 300, 40)
	})
	cfg.Segmentation.MaxBufferMessages, cfg.Segmentation.BatchMessages = 200, 8
	cfgHash, nowUS := [32]byte{0xAB}, int64(200_000_000)

	var buf1 *segment.UncutBuffer
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		buf1, err = segment.DeriveSessionBuffer(rx, nil, "sess-cap", cfg.Segmentation)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if buf1 == nil || !buf1.IsFinal || !buf1.WindowTruncatedByCap || segment.BoundaryInputForBuffer(buf1).IsFinal {
		t.Fatalf("unexpected capped buffer state: %+v", buf1)
	}

	jobs1, err := segment.PlanJobs(ctx, st, nil, cfg, nil, cfgHash, nowUS, 4, true, nil)
	if err != nil || len(jobs1) != 1 {
		t.Fatalf("PlanJobs pass 1 failed: len=%d err=%v", len(jobs1), err)
	}
	out1, err := segment.ExecuteJob(ctx, st, client, nil, nil, cfg, leaseTestJob(t, st, jobs1[0]), cfgHash, nowUS, nil)
	if err != nil || len(out1.Episodes) != 1 || out1.EmptySegments || len(out1.Episodes[0].SourceObservationRefs) >= len(buf1.Items) {
		t.Fatalf("EnsureCappedProgress pass 1 mismatch: out=%+v err=%v", out1, err)
	}

	jobs2, err := segment.PlanJobs(ctx, st, nil, cfg, nil, cfgHash, nowUS+1_000, 4, true, nil)
	if err != nil || len(jobs2) != 1 {
		t.Fatalf("PlanJobs pass 2 failed: len=%d err=%v", len(jobs2), err)
	}
	if out2, err := segment.ExecuteJob(ctx, st, client, nil, nil, cfg, leaseTestJob(t, st, jobs2[0]), cfgHash, nowUS+1_000, nil); err != nil ||
		len(out2.Episodes) != 1 {
		t.Fatalf("ExecuteJob pass 2 failed: out=%+v err=%v", out2, err)
	}
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		if buf3, err := segment.DeriveSessionBuffer(rx, nil, "sess-cap", cfg.Segmentation); err != nil || buf3 != nil {
			t.Fatalf("expected drained buffer after pass 2, got %+v err=%v", buf3, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(observedIsFinal) != 2 || observedIsFinal[0] || !observedIsFinal[1] {
		t.Fatalf("expected LLM is_final sequence [false, true], got %v", observedIsFinal)
	}
}

func TestChunkObservations2048PreferringUserTurn(t *testing.T) {
	items := make([]segment.BufferItem, 2600)
	for i := range items {
		items[i] = segment.BufferItem{SourceSequence: int64(i + 1), UpdatedSeq: int64(i + 1)}
	}
	items[0].Kind = segment.BufferItemKind{IsMessage: true, Role: "user", Text: "start"}
	items[1600].Kind = segment.BufferItemKind{IsMessage: true, Role: "user", Text: "earlier user"}
	items[1800].Kind = segment.BufferItemKind{IsMessage: true, Role: "user", Text: "preferred user cut"}
	items[2048].Kind = segment.BufferItemKind{IsMessage: true, Role: "user", Text: "at cap"}

	chunks := segment.ChunkObservations(items, segment.MaxEpisodeObservations)
	if len(chunks) != 2 || len(chunks[0]) != 1800 || len(chunks[1]) != 800 {
		t.Fatalf("expected user-turn chunk split [1800, 800], got lens [%d, %d]", len(chunks[0]), len(chunks[1]))
	}

	items[1600].Kind, items[1800].Kind = segment.BufferItemKind{}, segment.BufferItemKind{}
	items[1200].Kind = segment.BufferItemKind{IsMessage: true, Role: "user", Text: "too early"}
	chunks2 := segment.ChunkObservations(items, segment.MaxEpisodeObservations)
	if len(chunks2) != 2 || len(chunks2[0]) != 2048 || len(chunks2[1]) != 552 {
		t.Fatalf("expected hard chunk split [2048, 552], got lens [%d, %d]", len(chunks2[0]), len(chunks2[1]))
	}
}

func TestTrailingToolResultFlushAndTriggersAndBatchToQuietPromotion(t *testing.T) {
	st, ctx := openTestStore(t), context.Background()
	repoID, wtID := model.NewRepositoryID(), model.NewWorktreeID()
	cfg := config.DefaultConfig()
	cfg.Segmentation.BatchMessages, cfg.Segmentation.MaxBufferMessages = 2, 32
	cfg.Segmentation.QuietWindow, _ = config.ParseDuration("3m")

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		insertCodexRecord(t, tx, "sess-tools", "inst-t", "r1", 1, 1000, 1000, &repoID, &wtID,
			model.ObservationRoleOther, codexToolCallJSON("bash", `{"command":"ls"}`), nil)
		insertCodexRecord(t, tx, "sess-tools", "inst-t", "r1", 2, 2000, 2000, &repoID, &wtID,
			model.ObservationRoleOther, codexToolOutputJSON("file1.go"), i64Ptr(2))
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	cfgHash := [32]byte{0x55}
	var llmCalls atomic.Int32
	client, _ := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
		llmCalls.Add(1)
		writeChatJSONResponse(w, `{"segments":[],"tail_start_msg_idx":0}`, 10, 10)
	})

	jobs, err := segment.PlanJobs(ctx, st, nil, cfg, nil, cfgHash, 3000, 4, true, nil)
	if err != nil || len(jobs) != 1 || jobs[0].ModelID != nil {
		t.Fatalf("PlanJobs tool-only session mismatch: jobs=%+v err=%v", jobs, err)
	}
	out, err := segment.ExecuteJob(ctx, st, client, nil, nil, cfg, leaseTestJob(t, st, jobs[0]), cfgHash, 3000, nil)
	if err != nil || len(out.Episodes) != 1 || out.Episodes[0].PhaseContract.PhaseLabel != "session-tool-remainder" || llmCalls.Load() != 0 {
		t.Fatalf("tool-only remainder mismatch: out=%+v calls=%d err=%v", out, llmCalls.Load(), err)
	}

	var firstObs model.SourceObservationID
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		firstObs = insertCodexRecord(t, tx, "sess-quiet", "inst-q", "r1", 1, 10_000_000, 10_000_000, &repoID, &wtID,
			model.ObservationRoleMessage, codexEventUserJSON("Start work"), nil)
		insertCodexRecord(t, tx, "sess-quiet", "inst-q", "r1", 2, 20_000_000, 20_000_000, &repoID, &wtID,
			model.ObservationRoleMessage, codexEventAgentJSON("Working on it"), nil)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	jobsQ, err := segment.PlanJobs(ctx, st, nil, cfg, nil, cfgHash, 30_000_000, 4, true, nil)
	if err != nil || len(jobsQ) != 1 || !strings.HasSuffix(jobsQ[0].IdempotencyKey, ":batch") {
		t.Fatalf("expected :batch trigger job, got %+v err=%v", jobsQ, err)
	}
	if outEmpty, err := segment.ExecuteJob(ctx, st, client, nil, nil, cfg, leaseTestJob(t, st, jobsQ[0]), cfgHash, 30_000_000, nil); err != nil ||
		!outEmpty.EmptySegments || len(outEmpty.Episodes) != 0 {
		t.Fatalf("expected empty ongoing cut, got out=%+v err=%v", outEmpty, err)
	}

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		delay, ok, err := segment.NextQuietWakeDelay(rx, nil, cfg.Segmentation, cfgHash, 50_000_000)
		if err != nil || !ok || delay != 150*time.Second {
			t.Fatalf("expected 150s quiet wake delay after batch covered, got delay=%v ok=%v err=%v", delay, ok, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	jobsQuiet, err := segment.PlanJobs(ctx, st, nil, cfg, nil, cfgHash, 205_000_000, 4, true, nil)
	if err != nil || len(jobsQuiet) != 1 ||
		jobsQuiet[0].IdempotencyKey != segment.JobIdempotencyKey("sess-quiet", firstObs, segment.TriggerQuietWindow) {
		t.Fatalf("expected promoted :quiet job, got %+v err=%v", jobsQuiet, err)
	}
}

func TestImportGateQuotaSettlementAndSchemaFallback(t *testing.T) {
	st, ctx := openTestStore(t), context.Background()
	repoID, wtID := model.NewRepositoryID(), model.NewWorktreeID()
	ledger, err := llm.NewQuotaLedger(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertSession(store.Session{
			SourceKey: "src-blocked", SessionID: "sess-blocked", Revision: 1,
			SourcePath: "/p", SourceFormat: "codex", SourceRevision: "r1", SourceFingerprint: "fp",
			MetadataState: "ready", BodyState: "blocked_untrusted", WorkspaceResolutionKind: "resolved", MetadataJSON: `{}`,
		}); err != nil {
			return err
		}
		insertCodexRecord(t, tx, "sess-blocked", "inst-b", "r1", 1, 100, 100, &repoID, &wtID,
			model.ObservationRoleMessage, codexEventUserJSON("blocked"), nil)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	seedClosedCodexSession(t, st, "sess-schema")

	client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
		writeChatJSONResponse(w, `{"segments":[{"end_msg_idx":2,"phase_kind":"implement","phase_label":"ok",`+
			`"local_goal":"ok","extra_bad":true}],"tail_start_msg_idx":2}`, 100, 30)
	})
	cfgHash, nowUS := [32]byte{0x77}, int64(5_000_000)

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		if buf, err := segment.DeriveSessionBuffer(rx, nil, "sess-blocked", cfg.Segmentation); err != nil || buf != nil {
			t.Fatalf("blocked session must return nil buffer, got %+v err=%v", buf, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	jobs, err := segment.PlanJobs(ctx, st, nil, cfg, ledger, cfgHash, nowUS, 4, true, nil)
	if err != nil || len(jobs) != 1 || jobs[0].TargetRevision != "sess-schema" {
		t.Fatalf("expected 1 job for sess-schema, got %+v err=%v", jobs, err)
	}
	out, err := segment.ExecuteJob(ctx, st, client, ledger, nil, cfg, leaseTestJob(t, st, jobs[0]), cfgHash, nowUS, nil)
	if err != nil || !out.DeterministicFallback || len(out.Episodes) != 1 {
		t.Fatalf("expected deterministic fallback with 1 episode, got out=%+v err=%v", out, err)
	}
	if settled := ledger.InteractiveUsage(nowUS); settled.InputTokens != 100 || settled.OutputTokens != 30 || settled.Calls != 1 {
		t.Fatalf("expected settled schema-fallback usage (100/30/1), got %+v", settled)
	}

	noUserBuf := &segment.UncutBuffer{
		SessionID: "sess-no-user-cut", WindowTruncatedByCap: true, TotalUncutMessages: 3,
		BoundaryMessages: []llm.BoundaryMessageInput{
			{Idx: 0, Role: "user", Text: "start"},
			{Idx: 1, Role: "assistant", Text: strings.Repeat("a", 50_000)},
			{Idx: 2, Role: "assistant", Text: strings.Repeat("b", 50_000)},
		},
	}
	forced := segment.EnsureCappedProgress(noUserBuf, llm.BoundaryDecision{Segments: []llm.SessionBoundarySegment{}}, cfg.Segmentation)
	if len(forced.Segments) != 1 || forced.Segments[0].EndMsgIdx != 3 {
		t.Fatalf("expected EnsureCappedProgress full-window fallback end_msg_idx=3, got %+v", forced)
	}

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		if docs, fts, ok, err := rx.CheckFTSParity(); err != nil || !ok || docs == 0 {
			t.Fatalf("FTS parity check failed: docs=%d fts=%d ok=%v err=%v", docs, fts, ok, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestExecuteJob_ContextCancelAndStaleAttemptFencing(t *testing.T) {
	ctx, nowUS, cfgHash := context.Background(), int64(5_000_000), [32]byte{0x88}

	t.Run("MidHTTPCancelReturnsContextCanceledWithoutMutatingJob", func(t *testing.T) {
		st := openTestStore(t)
		seedClosedCodexSession(t, st, "sess-seg-cancel")

		started, unblock := make(chan struct{}), make(chan struct{})
		client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
			close(started)
			select {
			case <-r.Context().Done():
			case <-unblock:
			}
		})
		defer close(unblock)
		jobs, err := segment.PlanJobs(ctx, st, nil, cfg, nil, cfgHash, nowUS, 4, true, nil)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("PlanJobs: len=%d err=%v", len(jobs), err)
		}
		leased := jobs[0]
		leased.State, leased.Attempt = "leased", 2
		leased.LeaseUntilUS = i64Ptr(nowUS + int64(time.Minute/time.Microsecond))
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error { return tx.UpsertJob(leased) }); err != nil {
			t.Fatal(err)
		}

		callCtx, cancel := context.WithCancel(ctx)
		go func() {
			<-started
			cancel()
		}()

		if _, err = segment.ExecuteJob(callCtx, st, client, nil, nil, cfg, leased, cfgHash, nowUS, nil); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			got, err := rx.GetJob(leased.JobID)
			if err != nil {
				return err
			}
			if got.State != "leased" || got.TerminalJSON != nil {
				t.Fatalf("segment.ExecuteJob must not mark canceled job failed: state=%q term=%v", got.State, got.TerminalJSON)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("StaleAttemptCannotOverwriteReclaimedLiveJobOnSuccessOrFailure", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			failHTTP bool
		}{{"SuccessCommit", false}, {"FailureCommit", true}} {
			t.Run(tc.name, func(t *testing.T) {
				st := openTestStore(t)
				seedClosedCodexSession(t, st, "sess-seg-stale-"+tc.name)

				var liveWorkerB store.Job
				client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
					if err := st.WithWriteTx(ctx, func(tx *store.Tx) error { return tx.UpsertJob(liveWorkerB) }); err != nil {
						t.Errorf("seed liveWorkerB: %v", err)
					}
					if tc.failHTTP {
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					writeChatJSONResponse(w, `{"segments":[{"end_msg_idx":2,"phase_kind":"implement",`+
						`"phase_label":"ok","local_goal":"ok"}],"tail_start_msg_idx":2}`, 50, 20)
				})
				jobs, err := segment.PlanJobs(ctx, st, nil, cfg, nil, cfgHash, nowUS, 4, true, nil)
				if err != nil || len(jobs) != 1 {
					t.Fatalf("PlanJobs: len=%d err=%v", len(jobs), err)
				}
				workerA := jobs[0]
				workerA.State, workerA.Attempt = "leased", 2
				workerA.LeaseUntilUS = i64Ptr(nowUS + int64(time.Minute/time.Microsecond))
				liveWorkerB = workerA
				leaseB := nowUS + int64(2*time.Minute/time.Microsecond)
				liveWorkerB.Attempt, liveWorkerB.LeaseUntilUS = 4, &leaseB

				if err := st.WithWriteTx(ctx, func(tx *store.Tx) error { return tx.UpsertJob(workerA) }); err != nil {
					t.Fatal(err)
				}
				if _, err = segment.ExecuteJob(ctx, st, client, nil, nil, cfg, workerA, cfgHash, nowUS, nil); !errors.Is(err, segment.ErrStaleTarget) {
					t.Fatalf("expected ErrStaleTarget for stale worker A, got %v", err)
				}
				if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
					got, err := rx.GetJob(workerA.JobID)
					if err != nil {
						return err
					}
					if got.State != "leased" || got.Attempt != 4 || got.LeaseUntilUS == nil || *got.LeaseUntilUS != leaseB {
						t.Fatalf("stale worker A clobbered live Worker B: state=%q attempt=%d lease=%v", got.State, got.Attempt, got.LeaseUntilUS)
					}
					stmt, _, err := rx.Conn().Prepare(`SELECT COUNT(*) FROM work_episodes`)
					if err != nil {
						return err
					}
					defer stmt.Close()
					if stmt.Step() && stmt.ColumnInt64(0) != 0 {
						t.Fatalf("stale worker A must commit 0 episodes, got %d", stmt.ColumnInt64(0))
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			})
		}
	})
}

func TestExecuteJob_TerminalUpdatedSeqAdvancesPastClaimSeq(t *testing.T) {
	ctx, nowUS, cfgHash := context.Background(), int64(5_000_000), [32]byte{0x89}

	for _, tc := range []struct {
		name     string
		failHTTP bool
	}{{"Succeeded", false}, {"Failed", true}} {
		t.Run(tc.name, func(t *testing.T) {
			st := openTestStore(t)
			seedClosedCodexSession(t, st, "sess-seg-seq-"+tc.name)

			client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
				if tc.failHTTP {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				writeChatJSONResponse(w, `{"segments":[{"end_msg_idx":2,"phase_kind":"implement",`+
					`"phase_label":"ok","local_goal":"ok"}],"tail_start_msg_idx":2}`, 50, 20)
			})
			jobs, err := segment.PlanJobs(ctx, st, nil, cfg, nil, cfgHash, nowUS, 4, true, nil)
			if err != nil || len(jobs) != 1 {
				t.Fatalf("PlanJobs: len=%d err=%v", len(jobs), err)
			}
			leaseUntil := nowUS + int64(time.Minute/time.Microsecond)
			if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
				j := jobs[0]
				j.State, j.LeaseUntilUS, j.UpdatedSeq = "leased", &leaseUntil, tx.Seq()
				return tx.UpsertJob(j)
			}); err != nil {
				t.Fatal(err)
			}
			var claimed store.Job
			if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
				got, err := rx.GetJob(jobs[0].JobID)
				if err != nil {
					return err
				}
				claimed = *got
				return nil
			}); err != nil || claimed.UpdatedSeq <= 0 {
				t.Fatalf("reload claimed job: seq=%d err=%v", claimed.UpdatedSeq, err)
			}

			out, err := segment.ExecuteJob(ctx, st, client, nil, nil, cfg, claimed, cfgHash, nowUS, nil)
			if err != nil || out.Job.UpdatedSeq <= claimed.UpdatedSeq {
				t.Fatalf("ExecuteJob seq mismatch: outSeq=%d claimedSeq=%d err=%v", out.Job.UpdatedSeq, claimed.UpdatedSeq, err)
			}
			if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
				got, err := rx.GetJob(claimed.JobID)
				if err != nil {
					return err
				}
				if got.UpdatedSeq != out.Job.UpdatedSeq || got.UpdatedSeq <= claimed.UpdatedSeq {
					t.Fatalf("DB terminal job updated_seq=%d (out=%d) must advance past claimed_seq=%d",
						got.UpdatedSeq, out.Job.UpdatedSeq, claimed.UpdatedSeq)
				}
				if !tc.failHTTP {
					stmt, _, err := rx.Conn().Prepare(`SELECT COALESCE(MAX(updated_seq), 0) FROM work_episodes`)
					if err != nil {
						return err
					}
					defer stmt.Close()
					if stmt.Step() && got.UpdatedSeq < stmt.ColumnInt64(0) {
						t.Fatalf("succeeded job updated_seq=%d < max episode updated_seq=%d", got.UpdatedSeq, stmt.ColumnInt64(0))
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
