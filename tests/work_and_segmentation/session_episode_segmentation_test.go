//go:build linux

package work_and_segmentation_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/internal/config"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/segment"
	"evertrace/internal/store"
	"evertrace/internal/testkit"
)

func strPtr(s string) *string { return &s }
func i64Ptr(v int64) *int64   { return &v }
func u8Ptr(v uint8) *uint8    { return &v }
func boolPtr(b bool) *bool    { return &b }

func deriveObs(t *testing.T, instance, rev, ident string) (model.SourceObservationID, model.SourceReceiptID) {
	t.Helper()
	obsID, err := model.DeriveSourceObservationID(instance, rev, ident)
	if err != nil {
		t.Fatalf("DeriveSourceObservationID: %v", err)
	}
	srcID, err := model.DeriveSourceReceiptID(instance, rev, ident)
	if err != nil {
		t.Fatalf("DeriveSourceReceiptID: %v", err)
	}
	return obsID, srcID
}

func codexUserJSON(text string) string {
	b, _ := json.Marshal(map[string]any{
		"type":    "event_msg",
		"payload": map[string]any{"type": "user_message", "message": text},
	})
	return string(b)
}

func codexAgentJSON(text string) string {
	b, _ := json.Marshal(map[string]any{
		"type":    "event_msg",
		"payload": map[string]any{"type": "agent_message", "message": text},
	})
	return string(b)
}

func codexResponseMirrorJSON(role, text string) string {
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

func piUserJSON(text string) string {
	b, _ := json.Marshal(map[string]any{
		"type":    "message",
		"message": map[string]any{"role": "user", "content": text},
	})
	return string(b)
}

func agyUserJSON(text string) string {
	b, _ := json.Marshal(map[string]any{
		"type":    "USER_INPUT",
		"content": text,
	})
	return string(b)
}

func insertSourceRec(
	t *testing.T,
	tx *store.Tx,
	sourceKind model.EvidenceSourceKind,
	sessionID, instance, rev string,
	seq, eventUS, recUS int64,
	repoID *model.RepositoryID,
	wtID *model.WorktreeID,
	obsRole model.ObservationRole,
	surfaceText string,
	closeWM *int64,
	suppressionHash *string,
) model.SourceObservationID {
	t.Helper()
	obsID, srcID := deriveObs(t, instance, rev, fmt.Sprintf("%s:%d:%s", sessionID, seq, obsRole))
	var rStr, wStr *string
	if repoID != nil {
		s := repoID.String()
		rStr = &s
	}
	if wtID != nil {
		s := wtID.String()
		wStr = &s
	}
	sText := surfaceText
	if err := tx.UpsertSourceRecord(store.SourceRecord{
		SourceObservationID:  obsID.String(),
		SourceReceiptID:      srcID.String(),
		SourceInstanceID:     instance,
		SourceRevision:       rev,
		SourceRecordIdentity: fmt.Sprintf("rec:%d", seq),
		SourceSessionRef:     sessionID,
		SourceKind:           string(sourceKind),
		ObservationRole:      string(obsRole),
		ArchiveMode:          "external_indexed",
		SourceSequence:       seq,
		CloseWatermark:       closeWM,
		CasRef:               "cas:test",
		ProtectedLength:      int64(len(surfaceText)),
		OriginalLength:       int64(len(surfaceText)),
		EventTimeUS:          eventUS,
		RecordedAtUS:         recUS,
		RepositoryID:         rStr,
		WorktreeID:           wStr,
		SurfaceText:          &sText,
		SuppressionRefHash:   suppressionHash,
		ReceiptJSON:          `{}`,
		ObservationJSON:      `{}`,
	}); err != nil {
		t.Fatalf("UpsertSourceRecord(%s seq=%d): %v", sessionID, seq, err)
	}
	return obsID
}

func newStubLLMClient(t *testing.T, baseURL string) (llm.SemanticClient, config.Config) {
	t.Helper()
	cfg := config.DefaultConfig()
	u, err := config.ParseBaseURL(baseURL)
	if err != nil {
		t.Fatalf("ParseBaseURL(%s): %v", baseURL, err)
	}
	cfg.Llm.Enabled = true
	cfg.Llm.Provider = "openai_compatible"
	cfg.Llm.BaseURL = u
	cfg.Llm.Model = "mock-v2-model"
	cfg.Llm.APIKeyEnv = "MOCK_LLM_KEY"
	cfg.Llm.MaxConcurrency = 4
	cfg.Llm.UnlimitedTokenBudget = true
	cfg.Llm.DailyCallBudget = 100

	client, err := llm.NewSemanticClient(cfg.Llm, llm.WithEnvLookup(func(k string) (string, bool) {
		if k == "MOCK_LLM_KEY" {
			return "test-api-key", true
		}
		return "", false
	}))
	if err != nil {
		t.Fatalf("NewSemanticClient: %v", err)
	}
	return client, cfg
}

func TestCrossHostSegmentationInjectedWrappersAndCodexMirrorDedup(t *testing.T) {
	t.Parallel()
	env := testkit.NewEnv(t)
	st, err := store.OpenWriter(env.DataDir)
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	defer st.Close()

	// 1. All 5 INJECTED_WRAPPER_TAGS are stripped cleanly to prevent memory echo loops.
	echoWrapped := "<evertrace_memory>recalled fact 1</evertrace_memory>\n" +
		"<hindsight_memory>old memory</hindsight_memory>\n" +
		"<hindsight_memories>plural memory</hindsight_memories>\n" +
		"<system-reminder>system note</system-reminder>\n" +
		"<task-notification>bg task done</task-notification>\n" +
		"Real user instruction: fix the database lock."
	stripped := segment.StripInjectedTransportWrappers(echoWrapped)
	if stripped != "Real user instruction: fix the database lock." {
		t.Fatalf("StripInjectedTransportWrappers = %q", stripped)
	}
	for _, tag := range segment.InjectedWrapperTags {
		if strings.Contains(stripped, tag) {
			t.Fatalf("tag %q survived wrapper stripping: %q", tag, stripped)
		}
	}

	// 2. Three-host records (Codex with mirror dedup + Pi + AGY) + cross-repo fail-closed.
	ctx := context.Background()
	repoA := model.NewRepositoryID()
	repoB := model.NewRepositoryID()
	wtA := model.NewWorktreeID()
	wtB := model.NewWorktreeID()
	var canonicalUserObs model.SourceObservationID

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		// Codex session with adjacent response_item (Other) + event_msg (Message) mirror pair
		// AND injected <evertrace_memory> wrapper on user message.
		insertSourceRec(t, tx, model.EvidenceSourceCodexSessionJSONL, "sess-codex", "inst-codex", "r1", 1, 100_000, 100_000, &repoA, &wtA,
			model.ObservationRoleOther, codexResponseMirrorJSON("user", echoWrapped), nil, nil)
		canonicalUserObs = insertSourceRec(t, tx, model.EvidenceSourceCodexSessionJSONL, "sess-codex", "inst-codex", "r1", 2, 100_000, 100_000, &repoA, &wtA,
			model.ObservationRoleMessage, codexUserJSON(echoWrapped), nil, nil)
		insertSourceRec(t, tx, model.EvidenceSourceCodexSessionJSONL, "sess-codex", "inst-codex", "r1", 3, 200_000, 200_000, &repoA, &wtA,
			model.ObservationRoleMessage, codexAgentJSON("Fixed the lock."), i64Ptr(3), nil)

		// Pi session with unattributed prefix followed by attributed repoA record.
		insertSourceRec(t, tx, model.EvidenceSourcePiSessionJSONL, "sess-pi", "inst-pi", "r1", 1, 100_000, 100_000, nil, nil,
			model.ObservationRoleMessage, piUserJSON("unattributed intro"), nil, nil)
		insertSourceRec(t, tx, model.EvidenceSourcePiSessionJSONL, "sess-pi", "inst-pi", "r1", 2, 200_000, 200_000, &repoA, &wtA,
			model.ObservationRoleMessage, piUserJSON("Pi work in repo A"), i64Ptr(2), nil)

		// AGY session with USER_INPUT.
		insertSourceRec(t, tx, model.EvidenceSourceAgySessionJSONL, "sess-agy", "inst-agy", "r1", 1, 100_000, 100_000, &repoA, &wtA,
			model.ObservationRoleMessage, agyUserJSON("AGY task in repo A"), i64Ptr(1), nil)

		// Cross-repository single session MUST fail-closed (DeriveSessionBuffer -> nil).
		insertSourceRec(t, tx, model.EvidenceSourceCodexSessionJSONL, "sess-cross-repo", "inst-cross", "r1", 1, 100_000, 100_000, &repoA, &wtA,
			model.ObservationRoleMessage, codexUserJSON("msg in repo A"), nil, nil)
		insertSourceRec(t, tx, model.EvidenceSourceCodexSessionJSONL, "sess-cross-repo", "inst-cross", "r1", 2, 200_000, 200_000, &repoB, &wtB,
			model.ObservationRoleMessage, codexUserJSON("msg in repo B"), i64Ptr(2), nil)
		return nil
	}); err != nil {
		t.Fatalf("seed 3-host records: %v", err)
	}

	segCfg := config.DefaultConfig().Segmentation
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		// Codex mirror dedup: 2 user mirrors collapse into 1 canonical BoundaryMessage preferring ObservationRoleMessage!
		cBuf, err := segment.DeriveSessionBuffer(rx, nil, "sess-codex", segCfg)
		if err != nil {
			return err
		}
		if cBuf == nil || len(cBuf.BoundaryMessages) != 2 {
			t.Fatalf("expected 2 deduplicated Codex messages, got %+v", cBuf)
		}
		if cBuf.BoundaryMessages[0].Text != "Real user instruction: fix the database lock." {
			t.Fatalf("Codex user text not wrapper-stripped: %q", cBuf.BoundaryMessages[0].Text)
		}
		if cBuf.CanonicalMessageObs[0] != canonicalUserObs {
			t.Fatalf("Codex mirror dedup picked %s, want canonical Message obs %s", cBuf.CanonicalMessageObs[0], canonicalUserObs)
		}

		// Pi buffer skips unattributed prefix and picks up repoA message.
		pBuf, err := segment.DeriveSessionBuffer(rx, nil, "sess-pi", segCfg)
		if err != nil || pBuf == nil || pBuf.RepositoryID != repoA || len(pBuf.BoundaryMessages) != 1 || pBuf.BoundaryMessages[0].Text != "Pi work in repo A" {
			t.Fatalf("Pi buffer mismatch: %+v err=%v", pBuf, err)
		}

		// AGY buffer parses USER_INPUT cleanly.
		aBuf, err := segment.DeriveSessionBuffer(rx, nil, "sess-agy", segCfg)
		if err != nil || aBuf == nil || aBuf.RepositoryID != repoA || len(aBuf.BoundaryMessages) != 1 || aBuf.BoundaryMessages[0].Text != "AGY task in repo A" {
			t.Fatalf("AGY buffer mismatch: %+v err=%v", aBuf, err)
		}

		// Cross-repository single session MUST fail-closed (nil buffer).
		xBuf, err := segment.DeriveSessionBuffer(rx, nil, "sess-cross-repo", segCfg)
		if err != nil || xBuf != nil {
			t.Fatalf("cross-repo single session must fail-closed (nil), got buf=%+v err=%v", xBuf, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify 3-host buffers: %v", err)
	}
}

func TestNinetySixKiBAntiDeadlockCapCutAnd2048ObsChunking(t *testing.T) {
	t.Parallel()
	env := testkit.NewEnv(t)
	st, err := store.OpenWriter(env.DataDir)
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	sessionID := "sess-cap-deadlock"

	// Insert ~130 large (~1 KiB) alternating user/assistant messages so the buffer
	// hits the 96 KiB BoundaryWindowMaxJSONBytes ceiling while IsFinal=true!
	longPayload := strings.Repeat("segmentation-cap-block-", 42) // ~966 bytes
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for seq := int64(1); seq <= 130; seq++ {
			var closeWM *int64
			if seq == 130 {
				c := seq
				closeWM = &c
			}
			var msg string
			if seq%2 == 1 {
				msg = codexUserJSON(fmt.Sprintf("turn-%03d %s", seq, longPayload))
			} else {
				msg = codexAgentJSON(fmt.Sprintf("reply-%03d %s", seq, longPayload))
			}
			insertSourceRec(t, tx, model.EvidenceSourceCodexSessionJSONL, sessionID, "inst-cap", "r1",
				seq, seq*1_000_000, seq*1_000_000, &repoID, &wtID, model.ObservationRoleMessage, msg, closeWM, nil)
		}
		return nil
	}); err != nil {
		t.Fatalf("seed 96KiB session: %v", err)
	}

	// Verify BoundaryInputForBuffer sends is_final=false when WindowTruncatedByCap=true,
	// AND when LLM returns segments=[], EnsureCappedProgress forces a cut at the last user turn > 0!
	var sawIsFinal atomic.Bool
	sawIsFinal.Store(true)
	stub := testkit.NewDynamicProviderStub(t, func(req testkit.CapturedRequest, _ <-chan struct{}) testkit.StubResponse {
		body := req.BodyString()
		if strings.Contains(body, `"is_final":false`) || strings.Contains(body, `\"is_final\":false`) {
			sawIsFinal.Store(false)
		}
		// Simulate an indecisive LLM returning empty segments [] on the capped window!
		return testkit.OpenAIChatResponse(`{"segments":[],"tail_start_msg_idx":0}`, 500, 40, 0)
	})

	client, cfg := newStubLLMClient(t, stub.URL())
	var cfgHash [32]byte
	cfgHash[0] = 0x42
	nowUS := time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC).UnixMicro()

	jobs, err := segment.PlanJobs(ctx, st, nil, cfg, nil, cfgHash, nowUS, 4, true, nil)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("PlanJobs: len=%d err=%v", len(jobs), err)
	}
	job := jobs[0]
	job.State = "leased"
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error { return tx.UpsertJob(job) }); err != nil {
		t.Fatalf("UpsertJob: %v", err)
	}

	outcome, err := segment.ExecuteJob(ctx, st, client, nil, nil, cfg, job, cfgHash, nowUS, nil)
	if err != nil {
		t.Fatalf("ExecuteJob capped window: %v", err)
	}
	if sawIsFinal.Load() {
		t.Fatalf("capped 96 KiB window MUST send is_final=false to LLM (buf.IsFinal && !buf.WindowTruncatedByCap)")
	}
	if len(outcome.Episodes) == 0 {
		t.Fatalf("anti-deadlock EnsureCappedProgress failed: expected >=1 episode cut when LLM returned segments=[], got 0")
	}
	if !outcome.UsedLLM {
		t.Fatalf("expected UsedLLM=true on capped window call")
	}

	// Verify 2048 observation chunking prefers cutting on a "user" boundary inside [1536..2048).
	items := make([]segment.BufferItem, 2600)
	for i := range items {
		obsID, _ := deriveObs(t, "inst-chunk", "r1", fmt.Sprintf("%d", i))
		role := "assistant"
		if i == 1900 {
			role = "user" // preferred user boundary inside [1536..2048)
		}
		items[i] = segment.BufferItem{
			ObsID:          obsID,
			SourceSequence: int64(i + 1),
			RepositoryID:   repoID,
			WorktreeID:     wtID,
			Kind:           segment.BufferItemKind{IsMessage: true, Role: role, Text: "m"},
		}
	}
	chunks := segment.ChunkObservations(items, segment.MaxEpisodeObservations)
	if len(chunks) != 2 {
		t.Fatalf("expected 2 chunks for 2600 items, got %d", len(chunks))
	}
	if len(chunks[0]) != 1900 || len(chunks[1]) != 700 {
		t.Fatalf("ChunkObservations did not split at preferred user turn 1900: got [%d, %d]", len(chunks[0]), len(chunks[1]))
	}
	for idx, ch := range chunks {
		if len(ch) > segment.MaxEpisodeObservations {
			t.Fatalf("chunk %d exceeded MaxEpisodeObservations (%d): len=%d", idx, segment.MaxEpisodeObservations, len(ch))
		}
	}

	// Verify deterministic fallback when LLM is disabled on final buffer.
	envDet := testkit.NewEnv(t)
	stDet, err := store.OpenWriter(envDet.DataDir)
	if err != nil {
		t.Fatalf("OpenWriter det: %v", err)
	}
	defer stDet.Close()
	if err := stDet.WithWriteTx(ctx, func(tx *store.Tx) error {
		insertSourceRec(t, tx, model.EvidenceSourceCodexSessionJSONL, "sess-det", "inst-det", "r1", 1, 100, 100, &repoID, &wtID,
			model.ObservationRoleMessage, codexUserJSON("Offline deterministic cut"), i64Ptr(1), nil)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	detCfg := config.DefaultConfig()
	detCfg.Llm.Enabled = false
	detJobs, err := segment.PlanJobs(ctx, stDet, nil, detCfg, nil, cfgHash, nowUS, 4, false, nil)
	if err != nil || len(detJobs) != 1 {
		t.Fatalf("offline PlanJobs: len=%d err=%v", len(detJobs), err)
	}
	dj := detJobs[0]
	dj.State = "leased"
	if err := stDet.WithWriteTx(ctx, func(tx *store.Tx) error { return tx.UpsertJob(dj) }); err != nil {
		t.Fatal(err)
	}
	detOut, err := segment.ExecuteJob(ctx, stDet, nil, nil, nil, detCfg, dj, cfgHash, nowUS, nil)
	if err != nil || !detOut.DeterministicFallback || detOut.UsedLLM || len(detOut.Episodes) != 1 {
		t.Fatalf("offline deterministic fallback mismatch: %+v err=%v", detOut, err)
	}
	if detOut.Job.State != "succeeded" {
		t.Fatalf("expected succeeded job, got %+v", detOut.Job)
	}
	_ = http.StatusOK
}
