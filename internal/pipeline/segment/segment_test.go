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
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/internal/config"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/segment"
	"evertrace/internal/store"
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

func codexEventUserJSON(text string) string {
	b, _ := json.Marshal(map[string]any{
		"type": "event_msg",
		"payload": map[string]any{
			"type":    "user_message",
			"message": text,
		},
	})
	return string(b)
}

func codexEventAgentJSON(text string) string {
	b, _ := json.Marshal(map[string]any{
		"type": "event_msg",
		"payload": map[string]any{
			"type":    "agent_message",
			"message": text,
		},
	})
	return string(b)
}

func codexResponseMsgJSON(role, text string) string {
	b, _ := json.Marshal(map[string]any{
		"type": "response_item",
		"payload": map[string]any{
			"type":    "message",
			"role":    role,
			"content": []map[string]any{{"type": "input_text", "text": text}},
		},
	})
	return string(b)
}

func codexToolCallJSON(name, args string) string {
	b, _ := json.Marshal(map[string]any{
		"type": "response_item",
		"payload": map[string]any{
			"type":      "function_call",
			"name":      name,
			"arguments": args,
		},
	})
	return string(b)
}

func codexToolOutputJSON(out string) string {
	b, _ := json.Marshal(map[string]any{
		"type": "response_item",
		"payload": map[string]any{
			"type":   "function_call_output",
			"output": out,
		},
	})
	return string(b)
}

func insertCodexRecord(
	t *testing.T,
	tx *store.Tx,
	sessionID, instance, rev string,
	seq int64,
	eventUS, recUS int64,
	repoID *model.RepositoryID,
	wtID *model.WorktreeID,
	obsRole model.ObservationRole,
	surfaceText string,
	closeWM *int64,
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
	err := tx.UpsertSourceRecord(store.SourceRecord{
		SourceObservationID:  obsID.String(),
		SourceReceiptID:      srcID.String(),
		SourceInstanceID:     instance,
		SourceRevision:       rev,
		SourceRecordIdentity: fmt.Sprintf("bytes:%d", seq),
		SourceSessionRef:     sessionID,
		SourceKind:           string(model.EvidenceSourceCodexSessionJSONL),
		ObservationRole:      string(obsRole),
		ArchiveMode:          "external_indexed",
		SourceSequence:       seq,
		CloseWatermark:       closeWM,
		CasRef:               "cas:dummy",
		ProtectedLength:      int64(len(surfaceText)),
		OriginalLength:       int64(len(surfaceText)),
		EventTimeUS:          eventUS,
		RecordedAtUS:         recUS,
		RepositoryID:         repoStr,
		WorktreeID:           wtStr,
		SurfaceText:          strPtr(surfaceText),
		ReceiptJSON:          `{}`,
		ObservationJSON:      `{}`,
	})
	if err != nil {
		t.Fatalf("upsert source record: %v", err)
	}
	return obsID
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
	cfg.Llm.Enabled = true
	cfg.Llm.Provider = "openai_compatible"
	cfg.Llm.BaseURL = baseURL
	cfg.Llm.Model = "mock-seg-model"
	cfg.Llm.APIKeyEnv = "MOCK_API_KEY"
	cfg.Llm.MaxConcurrency = 4
	cfg.Llm.UnlimitedTokenBudget = true

	client, err := llm.NewSemanticClient(
		cfg.Llm,
		llm.WithEnvLookup(func(k string) (string, bool) {
			if k == "MOCK_API_KEY" {
				return "test-secret", true
			}
			return "", false
		}),
	)
	if err != nil {
		t.Fatalf("new semantic client: %v", err)
	}
	return client, cfg
}

func writeChatJSONResponse(w http.ResponseWriter, contentJSON string, inTok, outTok int) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"choices": []map[string]any{
			{
				"finish_reason": "stop",
				"message": map[string]any{
					"role":    "assistant",
					"content": contentJSON,
				},
			},
		},
		"usage": map[string]any{
			"prompt_tokens":     inTok,
			"completion_tokens": outTok,
		},
	})
}

func TestDeterministicContainerIDs(t *testing.T) {
	t1, err := segment.DeterministicSessionTaskID("sess-alpha")
	if err != nil || t1.Validate() != nil {
		t.Fatalf("task id invalid: %q err=%v", t1, err)
	}
	t2, _ := segment.DeterministicSessionTaskID("sess-alpha")
	if t1 != t2 {
		t.Fatalf("non-deterministic task id: %s != %s", t1, t2)
	}

	ws1, err := segment.DeterministicSessionWorkstreamID("sess-alpha")
	if err != nil || ws1.Validate() != nil {
		t.Fatalf("workstream id invalid: %q err=%v", ws1, err)
	}

	obs1, _ := makeObsID(t, "inst-1", "rev-1", "1")
	obs2, _ := makeObsID(t, "inst-1", "rev-1", "2")
	ep1, err := segment.DeterministicSessionEpisodeID("sess-alpha", obs1, obs2)
	if err != nil || ep1.Validate() != nil {
		t.Fatalf("episode id invalid: %q err=%v", ep1, err)
	}
	ep2, _ := segment.DeterministicSessionEpisodeID("sess-alpha", obs1, obs2)
	if ep1 != ep2 {
		t.Fatalf("non-deterministic episode id: %s != %s", ep1, ep2)
	}
	epDiff, _ := segment.DeterministicSessionEpisodeID("sess-beta", obs1, obs2)
	if ep1 == epDiff {
		t.Fatalf("distinct sessions collided on episode id")
	}
}

func TestSortSourceChronologicalAndPerStreamHWM(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	cfg := config.DefaultConfig().Segmentation

	// Two streams: stream-A has seq 1@t=100, seq 2@t=90 (clock dip!), seq 3@t=300;
	// stream-B has seq 1@t=200, seq 2@t=400.
	// Expected chronological order preserving per-stream seq:
	// A1(100), A2(running=100), B1(200), A3(300), B2(400).
	var obsA1, obsA2, obsB1, obsA3, obsB2 model.SourceObservationID
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		obsA1 = insertCodexRecord(t, tx, "sess-multi", "stream-A", "r1", 1, 100_000_000, 100_000_000, &repoID, &wtID, model.ObservationRoleMessage, codexEventUserJSON("A1"), nil)
		obsA2 = insertCodexRecord(t, tx, "sess-multi", "stream-A", "r1", 2, 90_000_000, 101_000_000, &repoID, &wtID, model.ObservationRoleMessage, codexEventAgentJSON("A2"), nil)
		obsA3 = insertCodexRecord(t, tx, "sess-multi", "stream-A", "r1", 3, 300_000_000, 300_000_000, &repoID, &wtID, model.ObservationRoleMessage, codexEventUserJSON("A3"), nil)
		obsB1 = insertCodexRecord(t, tx, "sess-multi", "stream-B", "r1", 1, 200_000_000, 200_000_000, &repoID, &wtID, model.ObservationRoleMessage, codexEventUserJSON("B1"), nil)
		obsB2 = insertCodexRecord(t, tx, "sess-multi", "stream-B", "r1", 2, 400_000_000, 400_000_000, &repoID, &wtID, model.ObservationRoleMessage, codexEventAgentJSON("B2"), nil)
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
	want := []string{"A1", "A2", "B1", "A3", "B2"}
	if strings.Join(gotTexts, ",") != strings.Join(want, ",") {
		t.Fatalf("multi-stream order = %v, want %v", gotTexts, want)
	}
	_ = obsB2

	// Commit an episode covering ONLY stream-A up to seq 3 (A1, A2, A3), NOT stream-B!
	// Per-stream HWM must advance stream-A to 3 while leaving stream-B (seq 1, 2) UNCUT!
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		slice := []segment.CutSlice{{
			PhaseKind:             model.PhaseInspect,
			PhaseLabel:            "Stream A work",
			LocalGoal:             "Finish stream A",
			SourceObservationRefs: []model.SourceObservationID{obsA1, obsA2, obsA3},
			SourceWatermark:       10,
			WorktreeID:            wtID,
		}}
		// Sort refs as required by WorkEpisode.Validate().
		if slice[0].SourceObservationRefs[0] > slice[0].SourceObservationRefs[1] ||
			slice[0].SourceObservationRefs[1] > slice[0].SourceObservationRefs[2] {
			// Use DeriveSessionBuffer's ApplyCuts or sort explicitly.
			for i := 0; i < len(slice[0].SourceObservationRefs); i++ {
				for j := i + 1; j < len(slice[0].SourceObservationRefs); j++ {
					if slice[0].SourceObservationRefs[i] > slice[0].SourceObservationRefs[j] {
						slice[0].SourceObservationRefs[i], slice[0].SourceObservationRefs[j] = slice[0].SourceObservationRefs[j], slice[0].SourceObservationRefs[i]
					}
				}
			}
		}
		_, err := segment.PersistSessionEpisodesTx(tx, buf, slice, 500_000_000)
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
	if buf2 == nil || len(buf2.BoundaryMessages) != 2 {
		t.Fatalf("expected only stream-B (2 msgs) remaining, got %+v", buf2)
	}
	if buf2.BoundaryMessages[0].Text != "B1" || buf2.BoundaryMessages[1].Text != "B2" || buf2.Items[0].ObsID != obsB1 {
		t.Fatalf("stream-B messages mismatch: %+v", buf2.BoundaryMessages)
	}
}

func TestCrossRepoFailClosedAndUnattributedPrefixSkipped(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	repoA := model.NewRepositoryID()
	repoB := model.NewRepositoryID()
	wtA := model.NewWorktreeID()
	wtB := model.NewWorktreeID()
	cfg := config.DefaultConfig().Segmentation

	// Session 1: unattributed prefix followed by attributed repoA records -> MUST succeed!
	// Session 2: records spanning repoA and repoB -> MUST fail-closed (nil)!
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		insertCodexRecord(t, tx, "sess-prefix", "inst-1", "r1", 1, 100, 100, nil, nil, model.ObservationRoleMessage, codexEventUserJSON("unattributed intro"), nil)
		insertCodexRecord(t, tx, "sess-prefix", "inst-1", "r1", 2, 200, 200, &repoA, &wtA, model.ObservationRoleMessage, codexEventUserJSON("real repo A task"), nil)

		insertCodexRecord(t, tx, "sess-cross", "inst-2", "r1", 1, 100, 100, &repoA, &wtA, model.ObservationRoleMessage, codexEventUserJSON("repo A msg"), nil)
		insertCodexRecord(t, tx, "sess-cross", "inst-2", "r1", 2, 200, 200, &repoB, &wtB, model.ObservationRoleMessage, codexEventUserJSON("repo B msg"), nil)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		bufPrefix, err := segment.DeriveSessionBuffer(rx, nil, "sess-prefix", cfg)
		if err != nil {
			t.Fatalf("derive sess-prefix: %v", err)
		}
		if bufPrefix == nil || bufPrefix.RepositoryID != repoA || len(bufPrefix.BoundaryMessages) != 1 || bufPrefix.BoundaryMessages[0].Text != "real repo A task" {
			t.Fatalf("unattributed prefix should be skipped; got %+v", bufPrefix)
		}

		bufCross, err := segment.DeriveSessionBuffer(rx, nil, "sess-cross", cfg)
		if err != nil {
			t.Fatalf("derive sess-cross: %v", err)
		}
		if bufCross != nil {
			t.Fatalf("cross-repo session must fail closed (nil), got %+v", bufCross)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestThreeHostParsingMirrorDedupAndInjectedWrappers(t *testing.T) {
	// 1. Verify all 5 INJECTED_WRAPPER_TAGS stripped from User & Context, preserved in Assistant.
	wrappedUser := `<evertrace_memory scope="repo">echo1</evertrace_memory>` +
		`<hindsight_memory>echo2</hindsight_memory>` +
		`<hindsight_memories>echo3</hindsight_memories>` +
		`<system-reminder>echo4</system-reminder>` +
		`<task-notification id="7">echo5</task-notification>` +
		`  Fix the race detector failure in store.go  `
	cleaned := segment.StripInjectedTransportWrappers(wrappedUser)
	if cleaned != "Fix the race detector failure in store.go" {
		t.Fatalf("StripInjectedTransportWrappers = %q", cleaned)
	}

	// Verify Assistant keeps literal wrapper tag mentions intact!
	assistRec := store.SourceRecord{
		SourceKind:      string(model.EvidenceSourceCodexSessionJSONL),
		ObservationRole: string(model.ObservationRoleMessage),
		SurfaceText:     strPtr(codexEventAgentJSON("I stripped <evertrace_memory>foo</evertrace_memory> tags.")),
	}
	role, text, ok := segment.ExtractSynthesisEntry(assistRec, nil)
	if !ok || role != segment.RoleAssistant || !strings.Contains(text, "<evertrace_memory>foo</evertrace_memory>") {
		t.Fatalf("assistant wrapper preservation failed: ok=%v role=%v text=%q", ok, role, text)
	}

	// Wrapper-only user message -> dropped!
	wrapperOnlyUser := store.SourceRecord{
		SourceKind:      string(model.EvidenceSourceCodexSessionJSONL),
		ObservationRole: string(model.ObservationRoleMessage),
		SurfaceText:     strPtr(codexEventUserJSON("<system-reminder>pure reminder</system-reminder>")),
	}
	if _, _, ok := segment.ExtractSynthesisEntry(wrapperOnlyUser, nil); ok {
		t.Fatalf("wrapper-only user entry must be dropped")
	}

	// 2. Verify Codex response_item reasoning dropped, function_call / function_call_output / developer context parsed.
	codexReasoning := store.SourceRecord{
		SourceKind:      string(model.EvidenceSourceCodexSessionJSONL),
		ObservationRole: string(model.ObservationRoleOther),
		SurfaceText:     strPtr(`{"type":"response_item","payload":{"type":"reasoning","summary":[{"text":"secret thoughts"}]}}`),
	}
	if _, _, ok := segment.ExtractSynthesisEntry(codexReasoning, nil); ok {
		t.Fatalf("codex reasoning must be dropped")
	}
	codexDev := store.SourceRecord{
		SourceKind:      string(model.EvidenceSourceCodexSessionJSONL),
		ObservationRole: string(model.ObservationRoleOther),
		SurfaceText:     strPtr(`{"type":"response_item","payload":{"type":"message","role":"developer","content":[{"text":"<evertrace_memory>old</evertrace_memory> Follow repo rules"}]}}`),
	}
	role, text, ok = segment.ExtractSynthesisEntry(codexDev, nil)
	if !ok || role != segment.RoleContext || text != "[context] Follow repo rules" {
		t.Fatalf("codex developer context mismatch: ok=%v role=%v text=%q", ok, role, text)
	}

	// 3. Verify Pi parsing (branch_summary, custom_message, user/assistant without thinking + toolCall, toolResult:err, bashExecution).
	piAssistant := store.SourceRecord{
		SourceKind:      string(model.EvidenceSourcePiSessionJSONL),
		ObservationRole: string(model.ObservationRoleMessage),
		SurfaceText: strPtr(`{"type":"message","message":{"role":"assistant","content":[` +
			`{"type":"thinking","thinking":"internal monologue"},` +
			`{"type":"text","text":"Checking build"},` +
			`{"type":"toolCall","name":"run_command","arguments":{"CommandLine":"go test ./..."}}` +
			`]}}`),
	}
	role, text, ok = segment.ExtractSynthesisEntry(piAssistant, nil)
	if !ok || role != segment.RoleAssistant || strings.Contains(text, "internal monologue") || !strings.Contains(text, "[tool_call:run_command]") {
		t.Fatalf("pi assistant parse mismatch: ok=%v role=%v text=%q", ok, role, text)
	}
	piToolErr := store.SourceRecord{
		SourceKind:      string(model.EvidenceSourcePiSessionJSONL),
		ObservationRole: string(model.ObservationRoleResult),
		SurfaceText:     strPtr(`{"type":"message","message":{"role":"toolResult","toolName":"bash","isError":true,"content":[{"type":"text","text":"exit 1"}]}}`),
	}
	role, text, ok = segment.ExtractSynthesisEntry(piToolErr, nil)
	if !ok || role != segment.RoleToolResult || text != "[tool_output:bash:err] exit 1" {
		t.Fatalf("pi toolResult parse mismatch: ok=%v role=%v text=%q", ok, role, text)
	}
	piBashExcluded := store.SourceRecord{
		SourceKind:      string(model.EvidenceSourcePiSessionJSONL),
		ObservationRole: string(model.ObservationRoleResult),
		SurfaceText:     strPtr(`{"type":"message","message":{"role":"bashExecution","excludeFromContext":true,"command":"ls","output":"a","exitCode":0}}`),
	}
	if _, _, ok := segment.ExtractSynthesisEntry(piBashExcluded, nil); ok {
		t.Fatalf("pi bashExecution with excludeFromContext=true must be dropped")
	}
	piBashIncluded := store.SourceRecord{
		SourceKind:      string(model.EvidenceSourcePiSessionJSONL),
		ObservationRole: string(model.ObservationRoleResult),
		SurfaceText:     strPtr(`{"type":"message","message":{"role":"bashExecution","excludeFromContext":false,"command":"go test","output":"PASS","exitCode":0}}`),
	}
	role, text, ok = segment.ExtractSynthesisEntry(piBashIncluded, nil)
	if !ok || role != segment.RoleToolResult || text != "[bash exit=0] $ go test\nPASS" {
		t.Fatalf("pi bashExecution mismatch: ok=%v role=%v text=%q", ok, role, text)
	}

	// 4. Verify AGY parsing (USER_INPUT inline normalization, PLANNER_RESPONSE, GENERIC timestamp stripping + error fallback).
	agyUserInline, _ := json.Marshal(map[string]any{
		"protected_presentation": map[string]any{
			"kind": "inline",
			"text": `{"type":"USER_INPUT","content":"<ADDITIONAL_METADATA>meta</ADDITIONAL_METADATA><USER_REQUEST><hindsight_memory>old</hindsight_memory>Deploy v2</USER_REQUEST>"}`,
		},
	})
	agyUserRec := store.SourceRecord{
		SourceKind:      string(model.EvidenceSourceAgySessionJSONL),
		ObservationRole: string(model.ObservationRoleMessage),
		ReceiptJSON:     string(agyUserInline),
	}
	role, text, ok = segment.ExtractSynthesisEntry(agyUserRec, nil)
	if !ok || role != segment.RoleUser || text != "Deploy v2" {
		t.Fatalf("agy USER_INPUT parse mismatch: ok=%v role=%v text=%q", ok, role, text)
	}
	agyGeneric := store.SourceRecord{
		SourceKind:      string(model.EvidenceSourceAgySessionJSONL),
		ObservationRole: string(model.ObservationRoleResult),
		SurfaceText:     strPtr(`{"type":"GENERIC","content":"Created At: 2026-01-01\nCompleted At: 2026-01-02\n","error":"timeout waiting for rpc"}`),
	}
	role, text, ok = segment.ExtractSynthesisEntry(agyGeneric, nil)
	if !ok || role != segment.RoleToolResult || text != "[tool_output:err] timeout waiting for rpc" {
		t.Fatalf("agy GENERIC parse mismatch: ok=%v role=%v text=%q", ok, role, text)
	}

	// 5. Codex adjacent mirror dedup inside DeriveSessionBuffer (prefer canonical ObservationRole::Message).
	st := openTestStore(t)
	ctx := context.Background()
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	var canonicalObs1, canonicalObs2 model.SourceObservationID
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		// Pair 1: Other first, then Message -> canonical obs must be the Message obs!
		insertCodexRecord(t, tx, "sess-mirror", "inst-m", "r1", 1, 100, 100, &repoID, &wtID, model.ObservationRoleOther, codexResponseMsgJSON("user", "<evertrace_memory>m</evertrace_memory>Run tests"), nil)
		canonicalObs1 = insertCodexRecord(t, tx, "sess-mirror", "inst-m", "r1", 2, 100, 100, &repoID, &wtID, model.ObservationRoleMessage, codexEventUserJSON("<evertrace_memory>m</evertrace_memory>Run tests"), nil)
		// Pair 2: Message first, then Other -> canonical obs must stay the Message obs!
		canonicalObs2 = insertCodexRecord(t, tx, "sess-mirror", "inst-m", "r1", 3, 200, 200, &repoID, &wtID, model.ObservationRoleMessage, codexEventAgentJSON("Tests passed"), nil)
		insertCodexRecord(t, tx, "sess-mirror", "inst-m", "r1", 4, 200, 200, &repoID, &wtID, model.ObservationRoleOther, codexResponseMsgJSON("assistant", "Tests passed"), nil)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		buf, err := segment.DeriveSessionBuffer(rx, nil, "sess-mirror", config.DefaultConfig().Segmentation)
		if err != nil {
			t.Fatal(err)
		}
		if buf == nil || len(buf.BoundaryMessages) != 2 {
			t.Fatalf("expected 2 deduplicated messages, got %+v", buf)
		}
		if buf.BoundaryMessages[0].Text != "Run tests" || buf.CanonicalMessageObs[0] != canonicalObs1 {
			t.Fatalf("pair 1 mirror dedup failed: msg=%+v obs=%s want=%s", buf.BoundaryMessages[0], buf.CanonicalMessageObs[0], canonicalObs1)
		}
		if buf.BoundaryMessages[1].Text != "Tests passed" || buf.CanonicalMessageObs[1] != canonicalObs2 {
			t.Fatalf("pair 2 mirror dedup failed: msg=%+v obs=%s want=%s", buf.BoundaryMessages[1], buf.CanonicalMessageObs[1], canonicalObs2)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestNinetySixKiBWindowCapAndAntiDeadlockEnsureCappedProgress(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()

	// Insert 120 messages x ~950B each (~114 KiB > 96 KiB cap) on a FINAL session!
	const totalMsgs = 120
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for i := 0; i < totalMsgs; i++ {
			var closeWM *int64
			if i == totalMsgs-1 {
				closeWM = i64Ptr(int64(i + 1))
			}
			body := fmt.Sprintf("msg-%03d %s", i, strings.Repeat("x", 920))
			if i%2 == 0 {
				insertCodexRecord(t, tx, "sess-cap", "inst-cap", "r1", int64(i+1), int64((i+1)*1_000_000), int64((i+1)*1_000_000), &repoID, &wtID, model.ObservationRoleMessage, codexEventUserJSON(body), closeWM)
			} else {
				insertCodexRecord(t, tx, "sess-cap", "inst-cap", "r1", int64(i+1), int64((i+1)*1_000_000), int64((i+1)*1_000_000), &repoID, &wtID, model.ObservationRoleMessage, codexEventAgentJSON(body), closeWM)
			}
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
				Role    string `json:"role"`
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
			// Simulate LLM refusing to cut an ongoing capped window (segments=[]):
			// EnsureCappedProgress MUST break the deadlock at last_user_idx > 0!
			writeChatJSONResponse(w, `{"segments":[],"tail_start_msg_idx":0}`, 500, 20)
			return
		}
		// Final uncapped remainder: close all remaining messages.
		resp := fmt.Sprintf(`{"segments":[{"end_msg_idx":%d,"phase_kind":"deliver","phase_label":"Final capped tail","local_goal":"Finish remaining turns"}],"tail_start_msg_idx":%d}`, len(in.Messages), len(in.Messages))
		writeChatJSONResponse(w, resp, 300, 40)
	})
	cfg.Segmentation.MaxBufferMessages = 200
	cfg.Segmentation.BatchMessages = 8

	var cfgHash [32]byte
	cfgHash[0] = 0xAB
	nowUS := int64(200_000_000)

	// Pass 1: Buffer MUST be truncated by 96 KiB cap -> LLM sees is_final=false, returns segments=[],
	// EnsureCappedProgress cuts at last_user_idx > 0!
	var buf1 *segment.UncutBuffer
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		buf1, err = segment.DeriveSessionBuffer(rx, nil, "sess-cap", cfg.Segmentation)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if buf1 == nil || !buf1.IsFinal || !buf1.WindowTruncatedByCap {
		t.Fatalf("expected IsFinal=true && WindowTruncatedByCap=true, got %+v", buf1)
	}
	if segment.BoundaryInputForBuffer(buf1).IsFinal {
		t.Fatalf("is_final sent to LLM must be false when WindowTruncatedByCap=true")
	}

	jobs1, err := segment.PlanJobs(ctx, st, nil, cfg, nil, cfgHash, nowUS, 4, true, nil)
	if err != nil || len(jobs1) != 1 {
		t.Fatalf("PlanJobs pass 1 failed: len=%d err=%v", len(jobs1), err)
	}
	jobs1[0].State = "leased"
	out1, err := segment.ExecuteJob(ctx, st, client, nil, nil, cfg, jobs1[0], cfgHash, nowUS, nil)
	if err != nil {
		t.Fatalf("ExecuteJob pass 1 failed: %v", err)
	}
	if len(out1.Episodes) != 1 || out1.EmptySegments {
		t.Fatalf("EnsureCappedProgress must make forward progress on empty segments, got %+v", out1)
	}
	// Verify cut left at least the last user message in the uncut tail for pass 2.
	if len(out1.Episodes[0].SourceObservationRefs) >= len(buf1.Items) {
		t.Fatalf("expected cut at last_user_idx < len(items), got %d of %d", len(out1.Episodes[0].SourceObservationRefs), len(buf1.Items))
	}

	// Pass 2: Remaining messages fit under 96 KiB -> LLM receives is_final=true and closes the rest!
	jobs2, err := segment.PlanJobs(ctx, st, nil, cfg, nil, cfgHash, nowUS+1_000, 4, true, nil)
	if err != nil || len(jobs2) != 1 {
		t.Fatalf("PlanJobs pass 2 failed: len=%d err=%v", len(jobs2), err)
	}
	jobs2[0].State = "leased"
	out2, err := segment.ExecuteJob(ctx, st, client, nil, nil, cfg, jobs2[0], cfgHash, nowUS+1_000, nil)
	if err != nil || len(out2.Episodes) != 1 {
		t.Fatalf("ExecuteJob pass 2 failed: out=%+v err=%v", out2, err)
	}

	// Pass 3: Buffer must now be completely drained!
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		buf3, err := segment.DeriveSessionBuffer(rx, nil, "sess-cap", cfg.Segmentation)
		if err != nil {
			return err
		}
		if buf3 != nil {
			t.Fatalf("expected drained buffer after pass 2, got %d items remaining", len(buf3.Items))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(observedIsFinal) != 2 || observedIsFinal[0] != false || observedIsFinal[1] != true {
		t.Fatalf("expected LLM is_final sequence [false, true], got %v", observedIsFinal)
	}
}

func TestChunkObservations2048PreferringUserTurn(t *testing.T) {
	// Case 1: 2600 items with a user message at index 1800 (in [1536..2048)) -> cut at 1800!
	items := make([]segment.BufferItem, 2600)
	for i := range items {
		items[i] = segment.BufferItem{
			SourceSequence: int64(i + 1),
			UpdatedSeq:     int64(i + 1),
			Kind:           segment.BufferItemKind{IsMessage: false},
		}
	}
	items[0].Kind = segment.BufferItemKind{IsMessage: true, Role: "user", Text: "start"}
	items[1600].Kind = segment.BufferItemKind{IsMessage: true, Role: "user", Text: "earlier user"}
	items[1800].Kind = segment.BufferItemKind{IsMessage: true, Role: "user", Text: "preferred user cut"}
	items[2048].Kind = segment.BufferItemKind{IsMessage: true, Role: "user", Text: "at cap"}

	chunks := segment.ChunkObservations(items, segment.MaxEpisodeObservations)
	if len(chunks) != 2 || len(chunks[0]) != 1800 || len(chunks[1]) != 800 {
		t.Fatalf("expected user-turn chunk split [1800, 800], got lens [%d, %d] (count=%d)", len(chunks[0]), len(chunks[1]), len(chunks))
	}

	// Case 2: No user message in [1536..2048) -> hard cut at 2048!
	items[1600].Kind = segment.BufferItemKind{IsMessage: false}
	items[1800].Kind = segment.BufferItemKind{IsMessage: false}
	items[1200].Kind = segment.BufferItemKind{IsMessage: true, Role: "user", Text: "too early"}
	chunks2 := segment.ChunkObservations(items, segment.MaxEpisodeObservations)
	if len(chunks2) != 2 || len(chunks2[0]) != 2048 || len(chunks2[1]) != 552 {
		t.Fatalf("expected hard chunk split [2048, 552], got lens [%d, %d]", len(chunks2[0]), len(chunks2[1]))
	}
}

func TestTrailingToolResultFlushAndTriggersAndBatchToQuietPromotion(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	cfg := config.DefaultConfig()
	cfg.Segmentation.BatchMessages = 2
	cfg.Segmentation.MaxBufferMessages = 32
	quietDur, _ := config.ParseDuration("3m")
	cfg.Segmentation.QuietWindow = quietDur

	// 1. Trailing tool-result flush: session has only tool outputs and close_watermark != nil.
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		insertCodexRecord(t, tx, "sess-tools", "inst-t", "r1", 1, 1000, 1000, &repoID, &wtID, model.ObservationRoleOther, codexToolCallJSON("bash", `{"command":"ls"}`), nil)
		insertCodexRecord(t, tx, "sess-tools", "inst-t", "r1", 2, 2000, 2000, &repoID, &wtID, model.ObservationRoleOther, codexToolOutputJSON("file1.go"), i64Ptr(2))
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var cfgHash [32]byte
	cfgHash[0] = 0x55
	var llmCalls atomic.Int32
	client, _ := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
		llmCalls.Add(1)
		writeChatJSONResponse(w, `{"segments":[],"tail_start_msg_idx":0}`, 10, 10)
	})

	jobs, err := segment.PlanJobs(ctx, st, nil, cfg, nil, cfgHash, 3000, 4, true, nil)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("PlanJobs for tool-only final session failed: len=%d err=%v", len(jobs), err)
	}
	if jobs[0].ModelID != nil {
		t.Fatalf("tool-only remainder must not schedule LLM model_id")
	}
	jobs[0].State = "leased"
	out, err := segment.ExecuteJob(ctx, st, client, nil, nil, cfg, jobs[0], cfgHash, 3000, nil)
	if err != nil || len(out.Episodes) != 1 {
		t.Fatalf("ExecuteJob tool-only remainder failed: out=%+v err=%v", out, err)
	}
	if out.Episodes[0].PhaseContract.PhaseLabel != "session-tool-remainder" {
		t.Fatalf("expected session-tool-remainder, got %q", out.Episodes[0].PhaseContract.PhaseLabel)
	}
	if llmCalls.Load() != 0 {
		t.Fatalf("tool-only remainder must make 0 LLM calls, got %d", llmCalls.Load())
	}

	// 2. BatchThreshold -> QuietWindow promotion + NextQuietWakeDelay!
	var firstObs model.SourceObservationID
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		firstObs = insertCodexRecord(t, tx, "sess-quiet", "inst-q", "r1", 1, 10_000_000, 10_000_000, &repoID, &wtID, model.ObservationRoleMessage, codexEventUserJSON("Start work"), nil)
		insertCodexRecord(t, tx, "sess-quiet", "inst-q", "r1", 2, 20_000_000, 20_000_000, &repoID, &wtID, model.ObservationRoleMessage, codexEventAgentJSON("Working on it"), nil)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Trigger is BatchThreshold (2 >= 2) at t=30s.
	jobsQ, err := segment.PlanJobs(ctx, st, nil, cfg, nil, cfgHash, 30_000_000, 4, true, nil)
	if err != nil || len(jobsQ) != 1 || !strings.HasSuffix(jobsQ[0].IdempotencyKey, ":batch") {
		t.Fatalf("expected :batch trigger job, got %+v err=%v", jobsQ, err)
	}
	// Execute batch job where LLM returns segments=[] (topic ongoing) -> marks batch job succeeded with 0 episodes.
	jobsQ[0].State = "leased"
	outEmpty, err := segment.ExecuteJob(ctx, st, client, nil, nil, cfg, jobsQ[0], cfgHash, 30_000_000, nil)
	if err != nil || !outEmpty.EmptySegments || len(outEmpty.Episodes) != 0 {
		t.Fatalf("expected empty ongoing cut, got out=%+v err=%v", outEmpty, err)
	}

	// Before quiet window elapses (latest_recorded_at=20s, quiet=180s => due=200s; at t=50s delay=150s):
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		delay, ok, err := segment.NextQuietWakeDelay(rx, nil, cfg.Segmentation, cfgHash, 50_000_000)
		if err != nil || !ok || delay != 150*time.Second {
			t.Fatalf("expected 150s quiet wake delay after batch covered, got delay=%v ok=%v err=%v", delay, ok, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Once quiet window elapses (t=205s >= 200s), PlanJobs MUST promote to :quiet!
	jobsQuiet, err := segment.PlanJobs(ctx, st, nil, cfg, nil, cfgHash, 205_000_000, 4, true, nil)
	if err != nil || len(jobsQuiet) != 1 {
		t.Fatalf("expected promoted :quiet job, got %+v err=%v", jobsQuiet, err)
	}
	wantKey := segment.JobIdempotencyKey("sess-quiet", firstObs, segment.TriggerQuietWindow)
	if jobsQuiet[0].IdempotencyKey != wantKey {
		t.Fatalf("promoted key = %q, want %q", jobsQuiet[0].IdempotencyKey, wantKey)
	}
}

func TestImportGateQuotaSettlementAndSchemaFallback(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	ledger, err := llm.NewQuotaLedger(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		// Blocked session -> MUST be rejected!
		if err := tx.UpsertSession(store.Session{
			SourceKey: "src-blocked", SessionID: "sess-blocked", Revision: 1,
			SourcePath: "/p", SourceFormat: "codex", SourceRevision: "r1", SourceFingerprint: "fp",
			MetadataState: "ready", BodyState: "blocked_untrusted", WorkspaceResolutionKind: "resolved",
			MetadataJSON: `{}`,
		}); err != nil {
			return err
		}
		insertCodexRecord(t, tx, "sess-blocked", "inst-b", "r1", 1, 100, 100, &repoID, &wtID, model.ObservationRoleMessage, codexEventUserJSON("blocked"), nil)

		// Partial closed session with NO active import -> ImportedAndIdle == true -> FinalFlush!
		if err := tx.UpsertSession(store.Session{
			SourceKey: "src-ok", SessionID: "sess-schema", Revision: 1,
			SourcePath: "/p2", SourceFormat: "codex", SourceRevision: "r1", SourceFingerprint: "fp2",
			MetadataState: "ready", BodyState: "partial", ProspectiveOriginClosed: boolPtr(true),
			WorkspaceResolutionKind: "resolved", MetadataJSON: `{}`,
		}); err != nil {
			return err
		}
		insertCodexRecord(t, tx, "sess-schema", "inst-s", "r1", 1, 1_000_000, 1_000_000, &repoID, &wtID, model.ObservationRoleMessage, codexEventUserJSON("Build module"), nil)
		insertCodexRecord(t, tx, "sess-schema", "inst-s", "r1", 2, 2_000_000, 2_000_000, &repoID, &wtID, model.ObservationRoleMessage, codexEventAgentJSON("Done"), nil)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Mock LLM returning invalid schema (unknown field) -> MUST deterministically fallback!
	client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
		writeChatJSONResponse(w, `{"segments":[{"end_msg_idx":2,"phase_kind":"implement","phase_label":"ok","local_goal":"ok","extra_bad":true}],"tail_start_msg_idx":2}`, 100, 30)
	})
	var cfgHash [32]byte
	cfgHash[0] = 0x77
	nowUS := int64(5_000_000)

	// Blocked session yields nil buffer.
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		buf, err := segment.DeriveSessionBuffer(rx, nil, "sess-blocked", cfg.Segmentation)
		if err != nil || buf != nil {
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
	jobs[0].State = "leased"
	out, err := segment.ExecuteJob(ctx, st, client, ledger, nil, cfg, jobs[0], cfgHash, nowUS, nil)
	if err != nil {
		t.Fatalf("ExecuteJob schema fallback failed: %v", err)
	}
	if !out.DeterministicFallback || len(out.Episodes) != 1 {
		t.Fatalf("expected deterministic fallback with 1 episode, got %+v", out)
	}
	// Verify billed tokens from ErrSchema HTTP 200 were settled into sidecar quota ledger!
	settled := ledger.InteractiveUsage(nowUS)
	if settled.InputTokens != 100 || settled.OutputTokens != 30 || settled.Calls != 1 {
		t.Fatalf("expected settled schema-fallback usage (100/30/1), got %+v", settled)
	}

	// Verify EnsureCappedProgress falls back to cutting all messages when NO user turn exists at idx > 0.
	noUserBuf := &segment.UncutBuffer{
		SessionID:            "sess-no-user-cut",
		WindowTruncatedByCap: true,
		TotalUncutMessages:   3,
		BoundaryMessages: []llm.BoundaryMessageInput{
			{Idx: 0, Role: "user", Text: "start"},
			{Idx: 1, Role: "assistant", Text: strings.Repeat("a", 50_000)},
			{Idx: 2, Role: "assistant", Text: strings.Repeat("b", 50_000)},
		},
	}
	forced := segment.EnsureCappedProgress(noUserBuf, llm.BoundaryDecision{Segments: []llm.SessionBoundarySegment{}}, cfg.Segmentation)
	if len(forced.Segments) != 1 || forced.Segments[0].EndMsgIdx != 3 {
		t.Fatalf("expected EnsureCappedProgress full-window fallback end_msg_idx=3 when no user turn > 0, got %+v", forced)
	}

	// Check FTS parity after persisting closed episode.
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		docs, fts, ok, err := rx.CheckFTSParity()
		if err != nil || !ok || docs == 0 {
			t.Fatalf("FTS parity check failed: docs=%d fts=%d ok=%v err=%v", docs, fts, ok, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestExecuteJob_ContextCancelAndStaleAttemptFencing(t *testing.T) {
	ctx := context.Background()
	nowUS := int64(5_000_000)
	var cfgHash [32]byte
	cfgHash[0] = 0x88

	seedClosedSession := func(t *testing.T, st *store.Store, sess string) {
		t.Helper()
		repoID := model.NewRepositoryID()
		wtID := model.NewWorktreeID()
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			if err := tx.UpsertSession(store.Session{
				SourceKey: "src-" + sess, SessionID: sess, Revision: 1,
				SourcePath: "/p/" + sess, SourceFormat: "codex", SourceRevision: "r1", SourceFingerprint: "fp-" + sess,
				MetadataState: "ready", BodyState: "partial", ProspectiveOriginClosed: boolPtr(true),
				WorkspaceResolutionKind: "resolved", MetadataJSON: `{}`,
			}); err != nil {
				return err
			}
			insertCodexRecord(
				t, tx, sess, "inst-"+sess, "r1", 1, 1_000_000, 1_000_000,
				&repoID, &wtID, model.ObservationRoleMessage, codexEventUserJSON("Build module cleanly"), nil,
			)
			insertCodexRecord(
				t, tx, sess, "inst-"+sess, "r1", 2, 2_000_000, 2_000_000,
				&repoID, &wtID, model.ObservationRoleMessage, codexEventAgentJSON("Built and verified"), nil,
			)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("MidHTTPCancelReturnsContextCanceledWithoutMutatingJob", func(t *testing.T) {
		st := openTestStore(t)
		seedClosedSession(t, st, "sess-seg-cancel")

		started := make(chan struct{})
		unblock := make(chan struct{})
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
		leased.State = "leased"
		leased.Attempt = 2
		leaseUntil := nowUS + int64(time.Minute/time.Microsecond)
		leased.LeaseUntilUS = &leaseUntil
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error { return tx.UpsertJob(leased) }); err != nil {
			t.Fatal(err)
		}

		callCtx, cancel := context.WithCancel(ctx)
		go func() {
			<-started
			cancel()
		}()

		_, err = segment.ExecuteJob(callCtx, st, client, nil, nil, cfg, leased, cfgHash, nowUS, nil)
		if !errors.Is(err, context.Canceled) {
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
		for _, failHTTP := range []bool{false, true} {
			name := "SuccessCommit"
			if failHTTP {
				name = "FailureCommit"
			}
			t.Run(name, func(t *testing.T) {
				st := openTestStore(t)
				sess := "sess-seg-stale-" + name
				seedClosedSession(t, st, sess)

				var liveWorkerB store.Job
				client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
					if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
						return tx.UpsertJob(liveWorkerB)
					}); err != nil {
						t.Errorf("seed liveWorkerB: %v", err)
					}
					if failHTTP {
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					respBody := `{"segments":[{"end_msg_idx":2,"phase_kind":"implement",` +
						`"phase_label":"ok","local_goal":"ok"}],"tail_start_msg_idx":2}`
					writeChatJSONResponse(w, respBody, 50, 20)
				})
				jobs, err := segment.PlanJobs(ctx, st, nil, cfg, nil, cfgHash, nowUS, 4, true, nil)
				if err != nil || len(jobs) != 1 {
					t.Fatalf("PlanJobs: len=%d err=%v", len(jobs), err)
				}
				workerA := jobs[0]
				workerA.State = "leased"
				workerA.Attempt = 2
				leaseA := nowUS + int64(time.Minute/time.Microsecond)
				workerA.LeaseUntilUS = &leaseA

				liveWorkerB = workerA
				liveWorkerB.Attempt = 4
				leaseB := nowUS + int64(2*time.Minute/time.Microsecond)
				liveWorkerB.LeaseUntilUS = &leaseB

				if err := st.WithWriteTx(ctx, func(tx *store.Tx) error { return tx.UpsertJob(workerA) }); err != nil {
					t.Fatal(err)
				}

				_, err = segment.ExecuteJob(ctx, st, client, nil, nil, cfg, workerA, cfgHash, nowUS, nil)
				if !errors.Is(err, segment.ErrStaleTarget) {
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
					var epCount int
					stmt, _, err := rx.Conn().Prepare(`SELECT COUNT(*) FROM work_episodes`)
					if err != nil {
						return err
					}
					defer stmt.Close()
					if stmt.Step() {
						epCount = int(stmt.ColumnInt64(0))
					}
					if epCount != 0 {
						t.Fatalf("stale worker A must commit 0 episodes, got %d", epCount)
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
	ctx := context.Background()
	nowUS := int64(5_000_000)
	var cfgHash [32]byte
	cfgHash[0] = 0x89

	for _, failHTTP := range []bool{false, true} {
		name := "Succeeded"
		if failHTTP {
			name = "Failed"
		}
		t.Run(name, func(t *testing.T) {
			st := openTestStore(t)
			sess := "sess-seg-seq-" + name
			repoID := model.NewRepositoryID()
			wtID := model.NewWorktreeID()
			if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
				if err := tx.UpsertSession(store.Session{
					SourceKey: "src-" + sess, SessionID: sess, Revision: 1,
					SourcePath: "/p/" + sess, SourceFormat: "codex", SourceRevision: "r1", SourceFingerprint: "fp-" + sess,
					MetadataState: "ready", BodyState: "partial", ProspectiveOriginClosed: boolPtr(true),
					WorkspaceResolutionKind: "resolved", MetadataJSON: `{}`,
				}); err != nil {
					return err
				}
				insertCodexRecord(
					t, tx, sess, "inst-"+sess, "r1", 1, 1_000_000, 1_000_000,
					&repoID, &wtID, model.ObservationRoleMessage, codexEventUserJSON("Build module cleanly"), nil,
				)
				insertCodexRecord(
					t, tx, sess, "inst-"+sess, "r1", 2, 2_000_000, 2_000_000,
					&repoID, &wtID, model.ObservationRoleMessage, codexEventAgentJSON("Built and verified"), nil,
				)
				return nil
			}); err != nil {
				t.Fatal(err)
			}

			client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
				if failHTTP {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				respBody := `{"segments":[{"end_msg_idx":2,"phase_kind":"implement",` +
					`"phase_label":"ok","local_goal":"ok"}],"tail_start_msg_idx":2}`
				writeChatJSONResponse(w, respBody, 50, 20)
			})
			jobs, err := segment.PlanJobs(ctx, st, nil, cfg, nil, cfgHash, nowUS, 4, true, nil)
			if err != nil || len(jobs) != 1 {
				t.Fatalf("PlanJobs: len=%d err=%v", len(jobs), err)
			}
			leaseUntil := nowUS + int64(time.Minute/time.Microsecond)
			if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
				j := jobs[0]
				j.State = "leased"
				j.LeaseUntilUS = &leaseUntil
				j.UpdatedSeq = tx.Seq()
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
			}); err != nil {
				t.Fatal(err)
			}
			if claimed.UpdatedSeq <= 0 {
				t.Fatalf("expected non-zero claimed UpdatedSeq, got %d", claimed.UpdatedSeq)
			}

			out, err := segment.ExecuteJob(ctx, st, client, nil, nil, cfg, claimed, cfgHash, nowUS, nil)
			if err != nil {
				t.Fatalf("ExecuteJob: %v", err)
			}
			if out.Job.UpdatedSeq <= claimed.UpdatedSeq {
				t.Fatalf("returned terminal job retained stale updated_seq=%d <= claimed_seq=%d",
					out.Job.UpdatedSeq, claimed.UpdatedSeq)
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
				if !failHTTP {
					stmt, _, err := rx.Conn().Prepare(`SELECT COALESCE(MAX(updated_seq), 0) FROM work_episodes`)
					if err != nil {
						return err
					}
					defer stmt.Close()
					if stmt.Step() && got.UpdatedSeq < stmt.ColumnInt64(0) {
						t.Fatalf("succeeded job updated_seq=%d < max episode updated_seq=%d",
							got.UpdatedSeq, stmt.ColumnInt64(0))
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
