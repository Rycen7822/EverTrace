package synthesis_test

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

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/segment"
	"evertrace/internal/pipeline/synthesis"
	"evertrace/internal/search"
	"evertrace/internal/security"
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

func strPtr(s string) *string { return &s }
func i64Ptr(v int64) *int64   { return &v }

func deriveObs(t *testing.T, inst, rev, ident string) (model.SourceObservationID, model.SourceReceiptID) {
	t.Helper()
	obs, err := model.DeriveSourceObservationID(inst, rev, ident)
	if err != nil {
		t.Fatal(err)
	}
	src, err := model.DeriveSourceReceiptID(inst, rev, ident)
	if err != nil {
		t.Fatal(err)
	}
	return obs, src
}

func codexUserJSON(text string) string {
	b, _ := json.Marshal(map[string]any{
		"type": "event_msg",
		"payload": map[string]any{
			"type":    "user_message",
			"message": text,
		},
	})
	return string(b)
}

func codexAgentJSON(text string) string {
	b, _ := json.Marshal(map[string]any{
		"type": "event_msg",
		"payload": map[string]any{
			"type":    "agent_message",
			"message": text,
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

func codexToolOutJSON(out string) string {
	b, _ := json.Marshal(map[string]any{
		"type": "response_item",
		"payload": map[string]any{
			"type":   "function_call_output",
			"output": out,
		},
	})
	return string(b)
}

func seedRecord(
	t *testing.T,
	tx *store.Tx,
	sessionID, inst string,
	seq int64,
	tsUS int64,
	repoID model.RepositoryID,
	wtID model.WorktreeID,
	obsRole model.ObservationRole,
	text string,
	obsJSON string,
	closeWM *int64,
) model.SourceObservationID {
	t.Helper()
	obsID, srcID := deriveObs(t, inst, "r1", fmt.Sprintf("%s:%d:%s", sessionID, seq, obsRole))
	if obsJSON == "" {
		obsJSON = `{}`
	}
	rStr := repoID.String()
	wStr := wtID.String()
	if err := tx.UpsertSourceRecord(store.SourceRecord{
		SourceObservationID:  obsID.String(),
		SourceReceiptID:      srcID.String(),
		SourceInstanceID:     inst,
		SourceRevision:       "r1",
		SourceRecordIdentity: fmt.Sprintf("rec:%d", seq),
		SourceSessionRef:     sessionID,
		SourceKind:           string(model.EvidenceSourceCodexSessionJSONL),
		ObservationRole:      string(obsRole),
		ArchiveMode:          "external_indexed",
		SourceSequence:       seq,
		CloseWatermark:       closeWM,
		CasRef:               "cas:test",
		ProtectedLength:      int64(len(text)),
		OriginalLength:       int64(len(text)),
		EventTimeUS:          tsUS,
		RecordedAtUS:         tsUS,
		RepositoryID:         &rStr,
		WorktreeID:           &wStr,
		SurfaceText:          strPtr(text),
		ReceiptJSON:          `{}`,
		ObservationJSON:      obsJSON,
	}); err != nil {
		t.Fatalf("seed record: %v", err)
	}
	return obsID
}

func seedClosedEpisode(
	t *testing.T,
	tx *store.Tx,
	sessionID string,
	taskID model.TaskID,
	wsID model.WorkstreamID,
	repoID model.RepositoryID,
	wtID model.WorktreeID,
	wm uint64,
	label, goal string,
	primaryTargets []string,
	obsRefs []model.SourceObservationID,
	occurredUS int64,
) model.WorkEpisode {
	t.Helper()
	sorted := append([]model.SourceObservationID(nil), obsRefs...)
	for i := 0; i < len(sorted); i++ {
		for j := i + 1; j < len(sorted); j++ {
			if sorted[i] > sorted[j] {
				sorted[i], sorted[j] = sorted[j], sorted[i]
			}
		}
	}
	epID, err := segment.DeterministicSessionEpisodeID(sessionID, sorted[0], sorted[len(sorted)-1])
	if err != nil {
		t.Fatal(err)
	}
	targets := codec.NonNilSlice[string](primaryTargets)
	if targets == nil {
		targets = codec.NonNilSlice[string]{}
	}
	ep := model.WorkEpisode{
		EpisodeID:             epID,
		RevisionID:            model.NewRevisionID(),
		RevisionGeneration:    1,
		TaskID:                taskID,
		WorkstreamID:          wsID,
		RepositoryInstanceID:  &repoID,
		WorktreeInstanceID:    &wtID,
		PhaseContract: model.PhaseContract{
			LocalGoal:               goal,
			PhaseKind:               model.PhaseImplement,
			PhaseLabel:              label,
			PrimaryTargets:          targets,
			EntryConditions:         codec.NonNilSlice[string]{},
			AcceptanceBoundary:      "done",
			ExpectedStateTransition: "done",
		},
		LifecycleStatus:       model.EpisodeClosed,
		BoundaryStatus:        model.BoundaryConfirmed,
		SourceWatermark:       wm,
		SemanticWatermark:     0,
		ConfirmationWatermark: wm,
		SessionIDs:            codec.NonNilSlice[string]{sessionID},
		PendingSemanticDelta: &model.PendingSemanticInterval{
			AfterWatermark:   0,
			ThroughWatermark: wm,
		},
		CaptureSummary:        model.DefaultCaptureSummary(),
		SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID](sorted),
	}
	if err := ep.Validate(); err != nil {
		t.Fatalf("seed episode validate: %v", err)
	}
	raw, err := codec.MarshalCanonical(ep)
	if err != nil {
		t.Fatal(err)
	}
	rStr := repoID.String()
	wStr := wtID.String()
	if err := tx.UpsertWorkEpisode(store.WorkEpisode{
		RevisionID:        ep.RevisionID.String(),
		EpisodeID:         ep.EpisodeID.String(),
		IsCurrent:         true,
		TaskID:            ep.TaskID.String(),
		WorkstreamID:      ep.WorkstreamID.String(),
		RepositoryID:      &rStr,
		WorktreeID:        &wStr,
		LifecycleStatus:   string(ep.LifecycleStatus),
		BoundaryStatus:    string(ep.BoundaryStatus),
		SourceWatermark:   int64(ep.SourceWatermark),
		SemanticWatermark: 0,
		OccurredAtUS:      occurredUS,
		IngestedAtUS:      occurredUS,
		PayloadJSON:       string(raw),
	}, sessionID); err != nil {
		t.Fatalf("upsert episode: %v", err)
	}
	return ep
}

func newMockLLMClient(t *testing.T, handler func(w http.ResponseWriter, r *http.Request)) (llm.SemanticClient, config.Config) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(handler))
	t.Cleanup(srv.Close)

	cfg := config.DefaultConfig()
	baseURL, err := config.ParseBaseURL(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Llm.Enabled = true
	cfg.Llm.Provider = "openai_compatible"
	cfg.Llm.BaseURL = baseURL
	cfg.Llm.Model = "mock-synth-model"
	cfg.Llm.APIKeyEnv = "MOCK_SYNTH_KEY"
	cfg.Llm.MaxConcurrency = 4
	cfg.Llm.UnlimitedTokenBudget = true
	cfg.Llm.DailyCallBudget = 100

	client, err := llm.NewSemanticClient(
		cfg.Llm,
		llm.WithEnvLookup(func(k string) (string, bool) {
			if k == "MOCK_SYNTH_KEY" {
				return "secret-token", true
			}
			return "", false
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	return client, cfg
}

func writeChatJSON(w http.ResponseWriter, contentJSON string, inTok, outTok int) {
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

func TestMicroEpisodeZeroLLMSkip(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	taskID := model.NewTaskID()
	wsID := model.NewWorkstreamID()

	var ep model.WorkEpisode
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		o1 := seedRecord(t, tx, "sess-micro", "inst-1", 1, 1_000_000, repoID, wtID, model.ObservationRoleMessage, codexUserJSON("Hi there"), "", nil)
		o2 := seedRecord(t, tx, "sess-micro", "inst-1", 2, 2_000_000, repoID, wtID, model.ObservationRoleMessage, codexAgentJSON("Hello! How can I help?"), "", nil)
		ep = seedClosedEpisode(t, tx, "sess-micro", taskID, wsID, repoID, wtID, 10, "Greeting", "Short greeting", nil, []model.SourceObservationID{o1, o2}, 3_000_000)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var httpCalls atomic.Int32
	client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
		httpCalls.Add(1)
		http.Error(w, "should never be called for micro-episode", http.StatusInternalServerError)
	})

	var cfgHash [32]byte
	cfgHash[0] = 0x11
	nowUS := int64(10_000_000)

	jobs, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, 5*time.Minute, nowUS, 8)
	if err != nil || len(jobs) != 1 || jobs[0].Priority != 0 {
		t.Fatalf("PlanJobs micro-episode failed: jobs=%+v err=%v", jobs, err)
	}
	jobs[0].State = "leased"

	out, err := synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, jobs[0], cfgHash, 5*time.Minute, nowUS, nil)
	if err != nil {
		t.Fatalf("ExecuteJob micro-episode failed: %v", err)
	}
	if !out.DeterministicMicro {
		t.Fatalf("expected DeterministicMicro=true")
	}
	if httpCalls.Load() != 0 {
		t.Fatalf("micro-episode MUST make 0 HTTP LLM calls, got %d", httpCalls.Load())
	}
	if out.Digest == nil || out.Digest.Status != model.DigestStatusDeterministicOnly || out.Digest.SchemaVersion != synthesis.SingleHopSchemaVersion {
		t.Fatalf("unexpected micro digest: %+v", out.Digest)
	}
	if len(out.Digest.Application.ProgressDelta) != 1 || out.Digest.Application.ProgressDelta[0].Label != "简短记录" || out.Digest.Application.ProgressDelta[0].Value != "Short greeting" {
		t.Fatalf("unexpected micro progress_delta: %+v", out.Digest.Application.ProgressDelta)
	}
	if out.Successor == nil || out.Successor.SemanticWatermark != ep.SourceWatermark || out.Successor.PendingSemanticDelta != nil {
		t.Fatalf("expected episode semantic_watermark advanced and pending cleared, got %+v", out.Successor)
	}

	// Verify 0 daily LLM calls & tokens charged in SQLite main ledger!
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		raw, _, err := rx.ReadDailyLLMUsage(ctx, nowUS, "")
		if err != nil {
			return err
		}
		usage := llm.UsageFromDerivationQuota(raw)
		if !usage.IsZero() {
			t.Fatalf("micro-episode must consume 0 daily LLM usage, got %+v", usage)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestFiveStepCompactionArtifactsErrorsAndRoleFloors(t *testing.T) {
	ep := model.WorkEpisode{
		PhaseContract: model.PhaseContract{
			PrimaryTargets: codec.NonNilSlice[string]{"cmd/evertraced/main.go"},
		},
	}

	bigReadOutput := strings.Repeat("line of source code 0123456789\n", 20) // > 240B
	bigErrOutput := "[tool_output:read_file:err] " + strings.Repeat("permission denied detail ", 20)
	exitCodeErr := "compiling...\nexit_code=1\n" + strings.Repeat("error: undefined symbol ", 20)

	entries := []synthesis.TrajectoryEntry{
		{Reference: "obs:0", Role: segment.RoleUser, Text: "Fix auth bug and run tests"},
		// Edit tool (Step 1 MUST capture before compaction)
		{Reference: "obs:1", Role: segment.RoleToolCall, Text: `[tool_call:edit_file] {"path":"internal/auth/token.go","old":"a","new":"b"}`},
		{Reference: "obs:2", Role: segment.RoleToolResult, Text: "[tool_output] ok"},
		// Read-only tool with large non-error result -> Step 2 compacts both!
		{Reference: "obs:3", Role: segment.RoleToolCall, Text: `[tool_call:mcp:read_file] {"AbsolutePath":"/repo/internal/store/store.go","StartLine":1,"EndLine":200}`},
		{Reference: "obs:4", Role: segment.RoleToolResult, Text: "[tool_output] " + bigReadOutput},
		// Read-only tool with ERROR result -> Step 2 MUST preserve error verbatim!
		{Reference: "obs:5", Role: segment.RoleToolCall, Text: `[tool_call:grep_search] {"Query":"VerifyToken","SearchPath":"/repo/internal"}`},
		{Reference: "obs:6", Role: segment.RoleToolResult, Text: bigErrOutput},
		// Shell branch switch + failing cargo test + passing pytest + unobserved git push
		{Reference: "obs:7", Role: segment.RoleToolCall, Text: `[tool_call:run_command] {"CommandLine":"git checkout -b fix/auth-token"}`},
		{Reference: "obs:8", Role: segment.RoleToolResult, Text: "Switched to a new branch 'fix/auth-token'"},
		{Reference: "obs:9", Role: segment.RoleToolCall, Text: `[tool_call:bash] {"command":"cargo test --workspace"}`},
		{Reference: "obs:10", Role: segment.RoleToolResult, Text: exitCodeErr},
		{Reference: "obs:11", Role: segment.RoleToolCall, Text: `[tool_call:shell] {"command":"pytest tests/auth"}`},
		{Reference: "obs:12", Role: segment.RoleToolResult, Text: "exit_code=0 12 passed"},
		{Reference: "obs:13", Role: segment.RoleToolCall, Text: `[tool_call:exec] {"command":"git push origin fix/auth-token"}`},
	}

	// Step 1: ExtractTouchedArtifacts BEFORE compaction.
	artifacts := synthesis.ExtractTouchedArtifacts(entries, ep)
	if artifacts == nil {
		t.Fatalf("expected non-nil touched artifacts")
	}
	if strings.Join(artifacts.BranchHints, ",") != "fix/auth-token" {
		t.Fatalf("branch_hints = %v, want [fix/auth-token]", artifacts.BranchHints)
	}
	if strings.Join(artifacts.EditedPaths, ",") != "cmd/evertraced/main.go,internal/auth/token.go" {
		t.Fatalf("edited_paths = %v", artifacts.EditedPaths)
	}
	wantVerify := []string{
		"cargo test --workspace [failed]",
		"pytest tests/auth [ok]",
		"git push origin fix/auth-token [unobserved]",
	}
	if strings.Join(artifacts.VerificationCommands, "|") != strings.Join(wantVerify, "|") {
		t.Fatalf("verification_commands = %v, want %v", artifacts.VerificationCommands, wantVerify)
	}

	// Verify all 15 read-only tool names recognized.
	for _, ro := range []string{
		"read", "read_file", "view_file", "view_file_outline", "view_code_item",
		"list_dir", "ls", "glob", "find_by_name", "find_files",
		"rg", "grep", "grep_search", "search_files", "ripgrep",
	} {
		if !synthesis.IsReadOnlyToolName("ns:" + ro) {
			t.Fatalf("expected %q to be recognized as read-only tool", ro)
		}
	}

	// Step 2: CompactLowSignalToolEntries preserves ALL errors verbatim!
	compacted := synthesis.CompactLowSignalToolEntries(entries)
	if compacted < 2 {
		t.Fatalf("expected at least 2 read-only compactions, got %d", compacted)
	}
	if !strings.HasPrefix(entries[3].Text, "[action] mcp:read_file /repo/internal/store/store.go") {
		t.Fatalf("read_file call not compacted: %q", entries[3].Text)
	}
	if !strings.HasPrefix(entries[4].Text, "[action_ok] mcp:read_file /repo/internal/store/store.go (") {
		t.Fatalf("read_file ok result not compacted: %q", entries[4].Text)
	}
	if entries[6].Text != bigErrOutput {
		t.Fatalf("error tool result MUST be preserved verbatim; got %q", entries[6].Text)
	}
	if entries[10].Text != exitCodeErr {
		t.Fatalf("exit_code=1 tool result MUST be preserved verbatim; got %q", entries[10].Text)
	}

	// Step 3 + Step 5: Role-aware head+tail trim & proportional scaling respecting per-role floors!
	longUser := "USER_HEAD_" + strings.Repeat("中", 10_000) + "_USER_TAIL" // > 30 KiB UTF-8
	longTool := "TOOL_HEAD_" + strings.Repeat("z", 10_000) + "_TOOL_TAIL" // > 10 KiB
	trimEntries := []synthesis.TrajectoryEntry{
		{Reference: "obs:u", Role: segment.RoleUser, Text: longUser},
		{Reference: "obs:t", Role: segment.RoleToolResult, Text: longTool},
	}
	truncRefs := synthesis.ApplyRoleAwareTrim(trimEntries, 1.0)
	if len(truncRefs) != 2 {
		t.Fatalf("expected both entries trimmed, got %v", truncRefs)
	}
	if len(trimEntries[0].Text) > synthesis.UserItemMaxBytes || !strings.Contains(trimEntries[0].Text, "USER_HEAD_") || !strings.Contains(trimEntries[0].Text, "_USER_TAIL") || !strings.Contains(trimEntries[0].Text, "... [omitted middle] ...") {
		t.Fatalf("user role trim failed: len=%d", len(trimEntries[0].Text))
	}
	if len(trimEntries[1].Text) > synthesis.ToolResultItemMaxBytes || !strings.Contains(trimEntries[1].Text, "TOOL_HEAD_") || !strings.Contains(trimEntries[1].Text, "_TOOL_TAIL") {
		t.Fatalf("tool_result role trim failed: len=%d", len(trimEntries[1].Text))
	}

	// Tiny scale (0.05) MUST clamp at per-role floors (User 8 KiB, ToolResult 2 KiB)!
	floorEntries := []synthesis.TrajectoryEntry{
		{Reference: "obs:u", Role: segment.RoleUser, Text: strings.Repeat("a", 20_000)},
		{Reference: "obs:a", Role: segment.RoleAssistant, Text: strings.Repeat("b", 15_000)},
		{Reference: "obs:c", Role: segment.RoleToolCall, Text: strings.Repeat("c", 4_000)},
		{Reference: "obs:r", Role: segment.RoleToolResult, Text: strings.Repeat("d", 6_000)},
		{Reference: "obs:x", Role: segment.RoleContext, Text: strings.Repeat("e", 4_000)},
	}
	synthesis.ApplyRoleAwareTrim(floorEntries, 0.05)
	if len(floorEntries[0].Text) < synthesis.UserItemFloorBytes-64 || len(floorEntries[0].Text) > synthesis.UserItemFloorBytes {
		t.Fatalf("user floor violated: len=%d", len(floorEntries[0].Text))
	}
	if len(floorEntries[1].Text) < synthesis.AssistantItemFloorBytes-64 || len(floorEntries[1].Text) > synthesis.AssistantItemFloorBytes {
		t.Fatalf("assistant floor violated: len=%d", len(floorEntries[1].Text))
	}
	if len(floorEntries[2].Text) < synthesis.ToolCallItemFloorBytes-64 || len(floorEntries[2].Text) > synthesis.ToolCallItemFloorBytes {
		t.Fatalf("tool_call floor violated: len=%d", len(floorEntries[2].Text))
	}
	if len(floorEntries[3].Text) < synthesis.ToolResultItemFloorBytes-64 || len(floorEntries[3].Text) > synthesis.ToolResultItemFloorBytes {
		t.Fatalf("tool_result floor violated: len=%d", len(floorEntries[3].Text))
	}
	if len(floorEntries[4].Text) < synthesis.ContextItemFloorBytes-64 || len(floorEntries[4].Text) > synthesis.ContextItemFloorBytes {
		t.Fatalf("context floor violated: len=%d", len(floorEntries[4].Text))
	}
}

func TestParallelToolPreCompressOver192KiBAndScaleOver360KiB(t *testing.T) {
	// Create 45 tool groups of ~5.5 KiB each (~248 KiB > 192 KiB) so SelectivePreCompressTools
	// packs multiple <= 96 KiB chunks and executes them IN PARALLEL!
	entries := make([]synthesis.TrajectoryEntry, 0, 92)
	entries = append(entries, synthesis.TrajectoryEntry{
		Reference: "obs:user",
		Role:      segment.RoleUser,
		Text:      "Analyze all build logs and summarize the root cause",
	})
	// Short tool item (< 200B) that MUST be skipped by pre-compression.
	entries = append(entries, synthesis.TrajectoryEntry{
		Reference: "obs:short-call",
		Role:      segment.RoleToolCall,
		Text:      `[tool_call:run_command] {"command":"echo hi"}`,
	})
	entries = append(entries, synthesis.TrajectoryEntry{
		Reference: "obs:short-res",
		Role:      segment.RoleToolResult,
		Text:      "hi",
	})
	for i := 0; i < 75; i++ {
		entries = append(entries,
			synthesis.TrajectoryEntry{
				Reference: fmt.Sprintf("obs:tc:%d", i),
				Role:      segment.RoleToolCall,
				Text:      fmt.Sprintf(`[tool_call:run_command] {"command":"go test ./pkg%d %s"}`, i, strings.Repeat("a", 220)),
			},
			synthesis.TrajectoryEntry{
				Reference: fmt.Sprintf("obs:tr:%d", i),
				Role:      segment.RoleToolResult,
				Text:      fmt.Sprintf("[tool_output] pkg%d log: %s", i, strings.Repeat("logline0123456789\n", 300)), // ~5.4 KiB
			},
		)
	}

	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	var chunkCalls atomic.Int32
	var seenToolPrompt atomic.Bool

	client, _ := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer inFlight.Add(-1)
		time.Sleep(40 * time.Millisecond) // allow parallel chunks to overlap cleanly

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
		if req.Messages[0].Content == llm.PromptToolPreCompress {
			seenToolPrompt.Store(true)
		}
		var payload struct {
			Items []llm.ToolPreCompressItem `json:"items"`
		}
		if err := json.Unmarshal([]byte(req.Messages[1].Content), &payload); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		chunkCalls.Add(1)
		compressed := make([]llm.CompressedToolItem, 0, len(payload.Items))
		for _, item := range payload.Items {
			compressed = append(compressed, llm.CompressedToolItem{
				Idx:  item.Idx,
				Text: fmt.Sprintf("compressed item %d", item.Idx),
			})
		}
		respBytes, _ := json.Marshal(map[string]any{"compressed_items": compressed})
		writeChatJSON(w, string(respBytes), 400, 80)
	})

	usage, anyCompressed := synthesis.SelectivePreCompressTools(context.Background(), entries, client, 4, nil)
	if !anyCompressed {
		t.Fatalf("expected SelectivePreCompressTools to compress > 192 KiB tool outputs")
	}
	if !seenToolPrompt.Load() {
		t.Fatalf("expected embedded PromptToolPreCompress to be sent verbatim")
	}
	if chunkCalls.Load() < 2 {
		t.Fatalf("expected multiple <=96KiB chunks, got %d calls", chunkCalls.Load())
	}
	if maxInFlight.Load() < 2 {
		t.Fatalf("expected parallel chunk execution (maxInFlight >= 2), got %d", maxInFlight.Load())
	}
	if usage.Calls < 2 || usage.InputTokens == 0 {
		t.Fatalf("expected non-zero pre-compress usage across chunks, got %+v", usage)
	}
	// User message (idx 0) and short tool item (< 200B, idx 2) MUST remain untouched.
	if entries[0].Text != "Analyze all build logs and summarize the root cause" {
		t.Fatalf("user message must not be overwritten, got %q", entries[0].Text)
	}
	if entries[2].Text != "hi" {
		t.Fatalf("short item (<200B) must not be compressed, got %q", entries[2].Text)
	}

	// Verify graceful fallback when a chunk returns mismatched idx (ErrSchema):
	// failed chunk silently preserves original text without aborting pre-compression.
	var failOnce atomic.Bool
	failOnce.Store(true)
	entriesPartial := make([]synthesis.TrajectoryEntry, 0, 152)
	entriesPartial = append(entriesPartial, synthesis.TrajectoryEntry{
		Reference: "obs:u0", Role: segment.RoleUser, Text: "keep user intact",
	})
	for i := 0; i < 75; i++ {
		entriesPartial = append(entriesPartial,
			synthesis.TrajectoryEntry{
				Reference: fmt.Sprintf("obs:ptc:%d", i),
				Role:      segment.RoleToolCall,
				Text:      fmt.Sprintf(`[tool_call:run_command] {"command":"go test ./p%d %s"}`, i, strings.Repeat("b", 220)),
			},
			synthesis.TrajectoryEntry{
				Reference: fmt.Sprintf("obs:ptr:%d", i),
				Role:      segment.RoleToolResult,
				Text:      fmt.Sprintf("[tool_output] p%d original log: %s", i, strings.Repeat("line0123456789\n", 360)),
			},
		)
	}
	partialClient, _ := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		var payload struct {
			Items []llm.ToolPreCompressItem `json:"items"`
		}
		_ = json.Unmarshal([]byte(req.Messages[1].Content), &payload)
		if failOnce.CompareAndSwap(true, false) {
			// Return hallucinated idx 0 (user msg) -> rejected by parser & guard.
			writeChatJSON(w, `{"compressed_items":[{"idx":0,"text":"BAD"}]}`, 300, 20)
			return
		}
		out := make([]llm.CompressedToolItem, len(payload.Items))
		for i, it := range payload.Items {
			out[i] = llm.CompressedToolItem{Idx: it.Idx, Text: fmt.Sprintf("ok %d", it.Idx)}
		}
		b, _ := json.Marshal(map[string]any{"compressed_items": out})
		writeChatJSON(w, string(b), 300, 50)
	})
	pUsage, pCompressed := synthesis.SelectivePreCompressTools(context.Background(), entriesPartial, partialClient, 4, nil)
	if !pCompressed || pUsage.Calls < 2 {
		t.Fatalf("expected partial fallback compression with billed usage, got compressed=%v usage=%+v", pCompressed, pUsage)
	}
	if entriesPartial[0].Text != "keep user intact" {
		t.Fatalf("user entry must never be modified on hallucinated idx, got %q", entriesPartial[0].Text)
	}
	preservedOriginal := 0
	compressedCount := 0
	for i := 1; i < len(entriesPartial); i++ {
		if strings.HasPrefix(entriesPartial[i].Text, "ok ") {
			compressedCount++
		} else if strings.Contains(entriesPartial[i].Text, "original log:") {
			preservedOriginal++
		}
	}
	if compressedCount == 0 || preservedOriginal == 0 {
		t.Fatalf("expected both compressed (%d) and gracefully preserved (%d) tool entries", compressedCount, preservedOriginal)
	}

	// Verify Step 5 proportional scaling triggers when serialized JSON > 360 KiB.
	hugeEntries := make([]synthesis.TrajectoryEntry, 0, 25)
	for i := 0; i < 25; i++ {
		hugeEntries = append(hugeEntries, synthesis.TrajectoryEntry{
			Reference: fmt.Sprintf("obs:u:%d", i),
			Role:      segment.RoleUser,
			Text:      strings.Repeat("u", 20*1024), // 25 * 20 KiB = 500 KiB > 360 KiB
		})
	}
	_, afterLen, scaled := synthesis.BuildAndScaleTrajectory(model.WorkEpisode{}, hugeEntries, nil, nil, nil)
	if !scaled {
		t.Fatalf("expected BuildAndScaleTrajectory to scale > 360 KiB payload")
	}
	if afterLen >= 500*1024 {
		t.Fatalf("expected scaled payload significantly smaller than 500 KiB, got %d", afterLen)
	}
}

func TestAgentOnlyOutcomeScoreCap59AndEvidenceIndicesGrounding(t *testing.T) {
	repoID := model.NewRepositoryID()
	ep := model.WorkEpisode{
		EpisodeID:            model.NewWorkEpisodeID(),
		RevisionID:           model.NewRevisionID(),
		TaskID:               model.NewTaskID(),
		WorkstreamID:         model.NewWorkstreamID(),
		RepositoryInstanceID: &repoID,
	}

	obs0, _ := deriveObs(t, "inst-1", "r1", "0")
	obs1, _ := deriveObs(t, "inst-1", "r1", "1")
	obs2, _ := deriveObs(t, "inst-1", "r1", "2")
	obsExcluded, _ := deriveObs(t, "inst-1", "r1", "excluded")

	highScore := uint8(95)
	badConstraint := model.ApplicabilityConstraint(model.ConstraintEq(model.FieldToolchain, model.TextValue("rust")))
	goodConstraint := model.ApplicabilityConstraint(model.ConstraintEq(model.FieldPhaseKind, model.TextValue("verify")))

	summary := llm.EpisodeSummary{
		Approach:          strPtr("1. Updated config.\n2. Claimed tests pass."),
		KeyInsight:        strPtr("Always check config hash."),
		OutcomeScore:      &highScore,
		HasExploration:    false,
		HasUserCorrection: true,
		DecisionDelta: []llm.ProviderSummaryDelta{
			{
				Label:           "Config reload",
				Value:           "Use atomic rename",
				EvidenceIndices: []uint32{0, 999, 2}, // 999 out-of-range, 2 excluded from allowed!
			},
		},
		Completeness: model.CompletenessComplete,
		Atoms: []llm.ProviderExtractedAtom{
			{
				AtomKind: model.AtomKindConstraint,
				Value: llm.ProviderAtomValue{
					Subject:   "EverTrace config reload",
					Predicate: "requires atomic rename",
					Text:      "In EverTrace, update config.toml via temp file + atomic rename so readers never observe partial writes.",
				},
				ApplicabilityExpr: badConstraint, // fabricated toolchain -> MUST sanitize to Always!
				EvidenceIndices:   []uint32{0, 999},
			},
			{
				AtomKind: model.AtomKindFailure,
				Value: llm.ProviderAtomValue{
					Subject:   "EverTrace test harness",
					Predicate: "warns against unverified claims",
					Text:      "Verify test commands via tool execution before marking a verification phase complete.",
				},
				ApplicabilityExpr: goodConstraint, // closed phase_kind=verify -> MUST keep!
				EvidenceIndices:   []uint32{999},  // all invalid -> MUST fall back to user obs0!
			},
			{
				AtomKind: model.AtomKindFact,
				Value: llm.ProviderAtomValue{
					Subject:   "Third atom",
					Predicate: "must be truncated",
					Text:      "Single-hop emits at most 2 atoms.",
				},
				ApplicabilityExpr: model.ApplicabilityAlways(),
				EvidenceIndices:   []uint32{0},
			},
		},
	}

	// Case A: Agent-only [User, Assistant] -> outcome_score MUST be capped to 59!
	agentOnlyEntries := []synthesis.TrajectoryEntry{
		{Reference: obs0.String(), Role: segment.RoleUser, Text: "Please fix config reload"},
		{Reference: obs1.String(), Role: segment.RoleAssistant, Text: "Fixed! All tests pass!"},
		{Reference: obsExcluded.String(), Role: segment.RoleAssistant, Text: "Not in allowed set"},
	}
	allowed := []string{obs0.String(), obs1.String()}
	appAgentOnly := synthesis.MaterializeEpisodeSummary(summary, ep, agentOnlyEntries, allowed, 1, 0, 100_000, nil)
	if appAgentOnly.OutcomeScore == nil || *appAgentOnly.OutcomeScore != synthesis.AgentOnlyMaxOutcomeScore {
		t.Fatalf("agent-only outcome_score = %v, want %d", appAgentOnly.OutcomeScore, synthesis.AgentOnlyMaxOutcomeScore)
	}
	// has_user_correction requires userMessageCount >= 2!
	if appAgentOnly.HasUserCorrection == nil || *appAgentOnly.HasUserCorrection {
		t.Fatalf("has_user_correction must be false with only 1 user message")
	}
	// Verify evidence_indices -> obs: strict whitelist grounding (only obs0 survives, 999 & obsExcluded dropped!).
	if len(appAgentOnly.DecisionDelta) != 1 || len(appAgentOnly.DecisionDelta[0].DirectRefs) != 1 || appAgentOnly.DecisionDelta[0].DirectRefs[0] != obs0.String() {
		t.Fatalf("decision_delta evidence_indices grounding failed: %+v", appAgentOnly.DecisionDelta)
	}
	// Verify single-hop v2 Atom materialization: max 2 atoms, Repository scope, sanitized applicability, fallback user refs.
	if len(appAgentOnly.Candidates) != 2 {
		t.Fatalf("expected 2 single-hop atom candidates (3rd truncated), got %d", len(appAgentOnly.Candidates))
	}
	c0 := appAgentOnly.Candidates[0].AtomPayload.Draft
	if c0.Scope.Kind != model.ScopeRepository || c0.Scope.RepositoryID != repoID {
		t.Fatalf("expected Repository scope, got %+v", c0.Scope)
	}
	if c0.ApplicabilityExpr.Kind != model.ApplicabilityKindAlways {
		t.Fatalf("fabricated toolchain constraint must sanitize to Always, got %+v", c0.ApplicabilityExpr)
	}
	if len(c0.EvidenceRefs) != 1 || c0.EvidenceRefs[0] != obs0.String() {
		t.Fatalf("atom 0 evidence_refs = %v, want [%s]", c0.EvidenceRefs, obs0)
	}
	c1 := appAgentOnly.Candidates[1].AtomPayload.Draft
	if c1.ApplicabilityExpr.Kind != model.ApplicabilityKindConstraint {
		t.Fatalf("closed phase_kind=verify constraint must be preserved, got %+v", c1.ApplicabilityExpr)
	}
	if len(c1.EvidenceRefs) != 1 || c1.EvidenceRefs[0] != obs0.String() {
		t.Fatalf("atom 1 invalid evidence_indices must fall back to user obs0, got %v", c1.EvidenceRefs)
	}

	// Case B: ToolResult present -> outcome_score 95 preserved!
	withTool := []synthesis.TrajectoryEntry{
		{Reference: obs0.String(), Role: segment.RoleUser, Text: "Fix bug"},
		{Reference: obs1.String(), Role: segment.RoleAssistant, Text: "Running tests"},
		{Reference: obs2.String(), Role: segment.RoleToolResult, Text: "[tool_output] PASS", HasObjectiveGrounding: true},
	}
	appWithTool := synthesis.MaterializeEpisodeSummary(summary, ep, withTool, []string{obs0.String(), obs1.String(), obs2.String()}, 1, 21, 100_000, nil)
	if appWithTool.OutcomeScore == nil || *appWithTool.OutcomeScore != 95 {
		t.Fatalf("tool-grounded outcome_score = %v, want 95", appWithTool.OutcomeScore)
	}
	if appWithTool.HasExploration == nil || !*appWithTool.HasExploration {
		t.Fatalf("tool_call_rounds > 20 must set has_exploration = true")
	}

	// Case C: Post-action User message strictly AFTER Assistant -> outcome_score 95 preserved & has_user_correction = true!
	withFollowupUser := []synthesis.TrajectoryEntry{
		{Reference: obs0.String(), Role: segment.RoleUser, Text: "Fix bug"},
		{Reference: obs1.String(), Role: segment.RoleAssistant, Text: "Here is the patch"},
		{Reference: obs2.String(), Role: segment.RoleUser, Text: "No, use atomic rename instead — verified it works now"},
	}
	appFollowup := synthesis.MaterializeEpisodeSummary(summary, ep, withFollowupUser, []string{obs0.String(), obs1.String(), obs2.String()}, 2, 0, 100_000, nil)
	if appFollowup.OutcomeScore == nil || *appFollowup.OutcomeScore != 95 {
		t.Fatalf("post-action user confirmation outcome_score = %v, want 95", appFollowup.OutcomeScore)
	}
	if appFollowup.HasUserCorrection == nil || !*appFollowup.HasUserCorrection {
		t.Fatalf("has_user_correction must be true with >= 2 user messages")
	}
}

func TestEndToEndSegmentThenSynthesizeWithPriorContextAndConcurrency(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	taskID := model.NewTaskID()
	wsID := model.NewWorkstreamID()

	var ep1, ep2 model.WorkEpisode
	var ep2Obs0, ep2Obs2 model.SourceObservationID
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		// Seed repository so repository_name resolves to "evertrace-go".
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repoID.String(),
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CommonDirDev:       1,
			CommonDirIno:       2,
			CurrentPath:        "/home/dev/evertrace-go",
			RecordedAtUS:       1_000,
			PayloadJSON:        `{}`,
		}); err != nil {
			return err
		}

		// Episode 1 (earlier closed episode in same workstream, to verify PriorContext injection into Episode 2).
		e1o1 := seedRecord(t, tx, "sess-e2e", "inst-e2e", 1, 10_000_000, repoID, wtID, model.ObservationRoleMessage, codexUserJSON("Set up SQLite WAL mode with PRAGMA synchronous=FULL for our single writer"), "", nil)
		e1o2 := seedRecord(t, tx, "sess-e2e", "inst-e2e", 2, 11_000_000, repoID, wtID, model.ObservationRoleMessage, codexAgentJSON("Configured WAL + synchronous=FULL in internal/store/store.go and verified pragmas."), "", nil)
		e1o3 := seedRecord(t, tx, "sess-e2e", "inst-e2e", 3, 12_000_000, repoID, wtID, model.ObservationRoleOther, codexToolOutJSON("PRAGMA synchronous=2 PASS"), `{"source_role":"tool","content_trust":"observed"}`, nil)
		ep1 = seedClosedEpisode(t, tx, "sess-e2e", taskID, wsID, repoID, wtID, 10, "SQLite WAL Setup", "Configure SQLite WAL pragmas", nil, []model.SourceObservationID{e1o1, e1o2, e1o3}, 12_000_000)

		// Episode 2 (later closed episode in same workstream, referencing edit_file + pytest).
		ep2Obs0 = seedRecord(t, tx, "sess-e2e", "inst-e2e", 4, 20_000_000, repoID, wtID, model.ObservationRoleMessage, codexUserJSON("Implement single-hop v2 synthesis and add race tests covering 5-step compaction"), "", nil)
		ep2Obs1 := seedRecord(t, tx, "sess-e2e", "inst-e2e", 5, 21_000_000, repoID, wtID, model.ObservationRoleOther, codexToolCallJSON("edit_file", `{"path":"internal/pipeline/synthesis/synthesis.go"}`), "", nil)
		ep2Obs2 = seedRecord(t, tx, "sess-e2e", "inst-e2e", 6, 22_000_000, repoID, wtID, model.ObservationRoleOther, codexToolCallJSON("run_command", `{"CommandLine":"pytest tests/synthesis"}`), "", nil)
		ep2Obs3 := seedRecord(t, tx, "sess-e2e", "inst-e2e", 7, 23_000_000, repoID, wtID, model.ObservationRoleOther, codexToolOutJSON("exit_code=0 15 passed"), `{"source_role":"tool","content_trust":"observed"}`, nil)
		ep2 = seedClosedEpisode(t, tx, "sess-e2e", taskID, wsID, repoID, wtID, 20, "Synthesis Pipeline", "Build 5-step single-hop synthesis", []string{"internal/pipeline/synthesis/preprocess.go"}, []model.SourceObservationID{ep2Obs0, ep2Obs1, ep2Obs2, ep2Obs3}, 24_000_000)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var capturedInputs []llm.EpisodeTrajectoryInput
	var sawEpisodeSummaryPrompt atomic.Bool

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
		if req.Messages[0].Content == llm.PromptEpisodeSummary {
			sawEpisodeSummaryPrompt.Store(true)
		}
		var traj llm.EpisodeTrajectoryInput
		if err := json.Unmarshal([]byte(req.Messages[1].Content), &traj); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		capturedInputs = append(capturedInputs, traj)
		mu.Unlock()

		// Return single-hop v2 JSON with lenient coercions ("preference" -> "constraint", "0.92" -> 92).
		resp := `{
			"approach": "1. Configured WAL and built single-hop v2 synthesis.\n2. Verified tests pass.",
			"key_insight": "Extract touched artifacts before read-only compaction so anchors survive.",
			"outcome_score": 0.92,
			"has_exploration": true,
			"has_user_correction": false,
			"decision_delta": [{"label":"Single-hop v2","value":"Emit up to 2 atoms directly","evidence_indices":[0,2]}],
			"failed_routes": [],
			"outcome_delta": [{"label":"Tests","value":"15 passed","evidence_indices":[2]}],
			"open_loops": [{"label":"Next step","value":"Wire scheduler lane 4"}],
			"resolved_items": [{"label":"Compaction","value":"Errors preserved verbatim","evidence_indices":[0]}],
			"progress_delta": [{"label":"Pipeline","value":"Completed synthesis","evidence_indices":[0]}],
			"omissions": [],
			"completeness": "complete",
			"atoms": [
				{
					"atom_kind": "preference",
					"value": {
						"subject": "evertrace-go synthesis pipeline",
						"predicate": "extracts touched artifacts before compaction",
						"text": "In evertrace-go internal/pipeline/synthesis, always run ExtractTouchedArtifacts before CompactLowSignalToolEntries so edited paths and verification commands are never lost.",
						"object": null,
						"qualifiers": []
					},
					"applicability_expr": {"kind":"always"},
					"evidence_indices": [0, 2]
				}
			]
		}`
		writeChatJSON(w, resp, 600, 180)
	})

	var cfgHash [32]byte
	cfgHash[0] = 0x99
	nowUS := int64(30_000_000)

	// PlanJobs sorts newest source_watermark DESC (ep2 before ep1).
	planned, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, 5*time.Minute, nowUS, 8)
	if err != nil || len(planned) != 2 {
		t.Fatalf("expected 2 planned synthesis jobs, got %d err=%v", len(planned), err)
	}
	if planned[0].TargetRevision != ep2.RevisionID.String() || planned[1].TargetRevision != ep1.RevisionID.String() {
		t.Fatalf("expected newest watermark first (ep2 then ep1), got %s then %s", planned[0].TargetRevision, planned[1].TargetRevision)
	}

	// Synthesize Episode 1 first so Episode 2 receives its digest key_insight + open_loops in PriorContext!
	ep1Job := planned[1]
	ep1Job.State = "leased"
	out1, err := synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, ep1Job, cfgHash, 5*time.Minute, nowUS, nil)
	if err != nil {
		t.Fatalf("ExecuteJob ep1 failed: %v", err)
	}
	if out1.Digest == nil || out1.Digest.Status != model.DigestStatusLLMEnriched || out1.Digest.SchemaVersion != 2 {
		t.Fatalf("unexpected ep1 digest: %+v", out1.Digest)
	}

	// Now synthesize Episode 2!
	ep2Job := planned[0]
	ep2Job.State = "leased"
	out2, err := synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, ep2Job, cfgHash, 5*time.Minute, nowUS+1_000, nil)
	if err != nil {
		t.Fatalf("ExecuteJob ep2 failed: %v", err)
	}
	if !sawEpisodeSummaryPrompt.Load() {
		t.Fatalf("expected embedded PromptEpisodeSummary to be sent verbatim")
	}
	if out2.Digest == nil || out2.Digest.Application.OutcomeScore == nil || *out2.Digest.Application.OutcomeScore != 92 {
		t.Fatalf("expected fractional 0.92 normalized to 92 on tool-grounded ep2, got %+v", out2.Digest)
	}
	if len(out2.Digest.Application.Candidates) != 1 || out2.Digest.Application.Candidates[0].AtomPayload.Draft.Kind != model.AtomKindConstraint {
		t.Fatalf("expected 1 single-hop constraint atom (normalized from preference), got %+v", out2.Digest.Application.Candidates)
	}
	// Verify evidence_indices [0, 2] mapped to [ep2Obs0, ep2Obs2] (sorted).
	gotRefs := out2.Digest.Application.Candidates[0].AtomPayload.Draft.EvidenceRefs
	if len(gotRefs) != 2 {
		t.Fatalf("expected 2 grounded obs: refs on atom, got %v", gotRefs)
	}
	has0, has2 := false, false
	for _, r := range gotRefs {
		if r == ep2Obs0.String() {
			has0 = true
		}
		if r == ep2Obs2.String() {
			has2 = true
		}
	}
	if !has0 || !has2 {
		t.Fatalf("expected grounded refs containing %s and %s, got %v", ep2Obs0, ep2Obs2, gotRefs)
	}
	// Verify episode successor merged open_loops and cleared pending_semantic_delta!
	if out2.Successor == nil || out2.Successor.RevisionGeneration != 2 || len(out2.Successor.OpenLoops) != 1 || out2.Successor.OpenLoops[0] != "Next step: Wire scheduler lane 4" {
		t.Fatalf("unexpected ep2 successor: %+v", out2.Successor)
	}

	// Verify Episode 2 received RepositoryName="evertrace-go", PriorContext from ep1 (<= 4KiB), and TouchedArtifacts!
	mu.Lock()
	ep2Input := capturedInputs[1]
	mu.Unlock()
	if ep2Input.RepositoryName == nil || *ep2Input.RepositoryName != "evertrace-go" {
		t.Fatalf("expected repository_name=evertrace-go, got %v", ep2Input.RepositoryName)
	}
	if ep2Input.PriorContext == nil || ep2Input.PriorContext.PreviousEpisodeLabel == nil || *ep2Input.PriorContext.PreviousEpisodeLabel != "SQLite WAL Setup" {
		t.Fatalf("expected prior_context from ep1, got %+v", ep2Input.PriorContext)
	}
	if ep2Input.PriorContext.PreviousKeyInsight == nil || !strings.Contains(*ep2Input.PriorContext.PreviousKeyInsight, "touched artifacts") {
		t.Fatalf("expected prior_context key_insight from ep1 digest, got %+v", ep2Input.PriorContext)
	}
	if len(ep2Input.PriorContext.TrailingTurns) == 0 {
		t.Fatalf("expected trailing_turns in prior_context")
	}
	priorBytes, _ := json.Marshal(ep2Input.PriorContext)
	if len(priorBytes) > synthesis.PriorContextMaxBytes+256 {
		t.Fatalf("prior_context exceeded 4 KiB budget: %d bytes", len(priorBytes))
	}
	if ep2Input.TouchedArtifacts == nil || len(ep2Input.TouchedArtifacts.EditedPaths) != 2 || len(ep2Input.TouchedArtifacts.VerificationCommands) != 1 {
		t.Fatalf("expected touched_artifacts (2 edited_paths + 1 verify cmd), got %+v", ep2Input.TouchedArtifacts)
	}

	// Verify FTS parity in store!
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		docs, fts, ok, err := rx.CheckFTSParity()
		if err != nil || !ok || docs < 4 {
			t.Fatalf("FTS parity check failed: docs=%d fts=%d ok=%v err=%v", docs, fts, ok, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestFailureAuditRetryPolicyAndConcurrentExecutionRace(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	taskID := model.NewTaskID()
	wsID := model.NewWorkstreamID()

	var epA, epB model.WorkEpisode
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		a1 := seedRecord(t, tx, "sess-race-a", "inst-a", 1, 10_000_000, repoID, wtID, model.ObservationRoleMessage, codexUserJSON("Investigate deadlock in worker pool semaphore under high load and verify the fix with go test -race across all packages"), "", nil)
		a2 := seedRecord(t, tx, "sess-race-a", "inst-a", 2, 10_500_000, repoID, wtID, model.ObservationRoleOther, codexToolCallJSON("run_command", `{"command":"go test -race ./..."}`), `{"source_role":"tool","content_trust":"observed"}`, nil)
		a3 := seedRecord(t, tx, "sess-race-a", "inst-a", 3, 11_000_000, repoID, wtID, model.ObservationRoleOther, codexToolOutJSON("exit_code=0 race test passed cleanly"), `{"source_role":"tool","content_trust":"observed"}`, nil)
		epA = seedClosedEpisode(t, tx, "sess-race-a", taskID, wsID, repoID, wtID, 10, "Fix Semaphore", "Resolve semaphore deadlock", nil, []model.SourceObservationID{a1, a2, a3}, 12_000_000)

		b1 := seedRecord(t, tx, "sess-race-b", "inst-b", 1, 20_000_000, repoID, wtID, model.ObservationRoleMessage, codexUserJSON("Optimize SQ8 arena scan loop with bounds check elimination and run full benchmark suite to verify speedup"), "", nil)
		b2 := seedRecord(t, tx, "sess-race-b", "inst-b", 2, 20_500_000, repoID, wtID, model.ObservationRoleOther, codexToolCallJSON("run_command", `{"command":"go test -bench=SQ8 ./internal/vector"}`), `{"source_role":"tool","content_trust":"observed"}`, nil)
		b3 := seedRecord(t, tx, "sess-race-b", "inst-b", 3, 21_000_000, repoID, wtID, model.ObservationRoleOther, codexToolOutJSON("exit_code=0 bench improved 2x"), `{"source_role":"tool","content_trust":"observed"}`, nil)
		epB = seedClosedEpisode(t, tx, "sess-race-b", taskID, wsID, repoID, wtID, 20, "Optimize Vector", "Eliminate bounds checks in SQ8 dot", nil, []model.SourceObservationID{b1, b2, b3}, 22_000_000)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var failFirst atomic.Bool
	failFirst.Store(true)
	client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
		if failFirst.CompareAndSwap(true, false) {
			http.Error(w, "upstream 503", http.StatusServiceUnavailable)
			return
		}
		writeChatJSON(w, `{"approach":"1. Fixed and verified.","key_insight":"Clean fix.","outcome_score":88,"has_exploration":false,"has_user_correction":false,"decision_delta":[],"failed_routes":[],"outcome_delta":[],"open_loops":[],"resolved_items":[],"progress_delta":[{"label":"Done","value":"Verified","evidence_indices":[0]}],"omissions":[],"completeness":"complete","atoms":[]}`, 200, 60)
	})

	var cfgHash [32]byte
	cfgHash[0] = 0x33
	nowUS := int64(50_000_000)

	jobs, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, 5*time.Minute, nowUS, 8)
	if err != nil || len(jobs) != 2 {
		t.Fatalf("expected 2 jobs, got %d err=%v", len(jobs), err)
	}

	// Execute epA first -> hits 503 -> audited as failed/source_unavailable with backoff!
	var jobA, jobB store.Job
	for _, j := range jobs {
		if j.TargetRevision == epA.RevisionID.String() {
			jobA = j
		} else if j.TargetRevision == epB.RevisionID.String() {
			jobB = j
		}
	}
	jobA.State = "leased"
	failOut, err := synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, jobA, cfgHash, 5*time.Minute, nowUS, nil)
	if err != nil {
		t.Fatalf("ExecuteJob 503 audit failed: %v", err)
	}
	if failOut.Job.State != "failed" || failOut.TerminalReason != "source_unavailable" || failOut.Job.BackoffUntilUS == nil {
		t.Fatalf("expected failed/source_unavailable with backoff, got %+v", failOut)
	}

	// RetryFailedJobs picks up jobA once backoff elapses!
	var retries []store.Job
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		retries, err = synthesis.RetryFailedJobs(rx, cfg.Llm, cfgHash, 5*time.Minute, *failOut.Job.BackoffUntilUS+1, 4)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(retries) != 1 || retries[0].Attempt != 2 || retries[0].State != "queued" {
		t.Fatalf("expected 1 retry with attempt=2, got %+v", retries)
	}

	// Run retried jobA and jobB CONCURRENTLY under -race!
	// Persist retries[0] as leased just like Scheduler.planLLMJobs + ClaimJob do.
	retries[0].State = "leased"
	jobB.State = "leased"
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertJob(retries[0])
	}); err != nil {
		t.Fatalf("persist leased retry jobA: %v", err)
	}
	var wg sync.WaitGroup
	errs := make([]error, 2)
	outs := make([]synthesis.ExecuteOutcome, 2)
	for i, j := range []store.Job{retries[0], jobB} {
		wg.Add(1)
		go func(slot int, job store.Job) {
			defer wg.Done()
			outs[slot], errs[slot] = synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, job, cfgHash, 5*time.Minute, nowUS+60_000_000, nil)
		}(i, j)
	}
	wg.Wait()

	for i := range errs {
		if errs[i] != nil {
			t.Fatalf("concurrent ExecuteJob[%d] failed: %v", i, errs[i])
		}
		if outs[i].Digest == nil || outs[i].Job.State != "succeeded" {
			t.Fatalf("concurrent ExecuteJob[%d] unexpected outcome: %+v", i, outs[i])
		}
	}
}

func TestFullPipelineSegmentToSynthesisAndFingerprintIdempotency(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	nowUS := int64(100_000_000)

	// Seed raw session source_records (no pre-built WorkEpisode) so segment creates it!
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repoID.String(),
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CommonDirDev:       1,
			CommonDirIno:       2,
			CurrentPath:        "/home/dev/evertrace-e2e",
			RecordedAtUS:       1_000_000,
			PayloadJSON:        `{}`,
		}); err != nil {
			return err
		}
		seedRecord(t, tx, "sess-full-pipe", "inst-fp", 1, 10_000_000, repoID, wtID, model.ObservationRoleMessage,
			codexUserJSON("Implement session segmentation and 5-step single-hop synthesis in internal/pipeline and verify with race tests"), "", nil)
		seedRecord(t, tx, "sess-full-pipe", "inst-fp", 2, 11_000_000, repoID, wtID, model.ObservationRoleOther,
			codexToolCallJSON("edit_file", `{"path":"internal/pipeline/segment/segment.go"}`), `{"source_role":"tool","content_trust":"observed"}`, nil)
		seedRecord(t, tx, "sess-full-pipe", "inst-fp", 3, 12_000_000, repoID, wtID, model.ObservationRoleOther,
			codexToolCallJSON("run_command", `{"command":"go test -race ./internal/pipeline/..."}`), `{"source_role":"tool","content_trust":"observed"}`, nil)
		seedRecord(t, tx, "sess-full-pipe", "inst-fp", 4, 13_000_000, repoID, wtID, model.ObservationRoleOther,
			codexToolOutJSON("exit_code=0 ok evertrace/internal/pipeline/segment ok evertrace/internal/pipeline/synthesis"), `{"source_role":"tool","content_trust":"observed"}`, nil)
		seedRecord(t, tx, "sess-full-pipe", "inst-fp", 5, 14_000_000, repoID, wtID, model.ObservationRoleMessage,
			codexAgentJSON("Implemented both packages and all race tests passed."), `{}`, i64Ptr(5))
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var segCalls, synCalls atomic.Int32
	client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req.Messages[0].Content {
		case llm.PromptSessionBoundary:
			segCalls.Add(1)
			writeChatJSON(w, `{"segments":[{"end_msg_idx":2,"phase_kind":"implement","phase_label":"Pipeline v2","local_goal":"Implement segment and synthesis"}],"tail_start_msg_idx":2}`, 120, 40)
		case llm.PromptEpisodeSummary:
			synCalls.Add(1)
			writeChatJSON(w, `{"approach":"1. Implemented segment and synthesis.\n2. Verified with race tests.","key_insight":"Single-hop v2 pipeline connects segment directly to synthesis.","outcome_score":94,"has_exploration":false,"has_user_correction":false,"decision_delta":[],"failed_routes":[],"outcome_delta":[{"label":"Race Tests","value":"All passed","evidence_indices":[3]}],"open_loops":[],"resolved_items":[],"progress_delta":[{"label":"Pipeline","value":"Implemented","evidence_indices":[0,1]}],"omissions":[],"completeness":"complete","atoms":[]}`, 280, 90)
		default:
			http.Error(w, "unexpected prompt", http.StatusBadRequest)
		}
	})

	var cfgHash [32]byte
	cfgHash[0] = 0x55

	// Stage 1: segment.PlanJobs + segment.ExecuteJob
	segJobs, err := segment.PlanJobs(ctx, st, nil, cfg, nil, cfgHash, nowUS, 4, true, nil)
	if err != nil || len(segJobs) != 1 {
		t.Fatalf("segment.PlanJobs: jobs=%d err=%v", len(segJobs), err)
	}
	segJobs[0].State = "leased"
	segOut, err := segment.ExecuteJob(ctx, st, client, nil, nil, cfg, segJobs[0], cfgHash, nowUS, nil)
	if err != nil || len(segOut.Episodes) != 1 || segCalls.Load() != 1 {
		t.Fatalf("segment.ExecuteJob: out=%+v err=%v calls=%d", segOut, err, segCalls.Load())
	}

	// Stage 2: synthesis.PlanJobs + synthesis.ExecuteJob on the episode produced by segment!
	synJobs, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, 5*time.Minute, nowUS+1000, 4)
	if err != nil || len(synJobs) != 1 {
		t.Fatalf("synthesis.PlanJobs: jobs=%d err=%v", len(synJobs), err)
	}
	synJobs[0].State = "leased"
	synOut, err := synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, synJobs[0], cfgHash, 5*time.Minute, nowUS+2000, nil)
	if err != nil || synOut.Digest == nil || synOut.Successor == nil || synCalls.Load() != 1 {
		t.Fatalf("synthesis.ExecuteJob: out=%+v err=%v calls=%d", synOut, err, synCalls.Load())
	}
	if synOut.Digest.SchemaVersion != synthesis.SingleHopSchemaVersion {
		t.Fatalf("schema version = %d, want %d", synOut.Digest.SchemaVersion, synthesis.SingleHopSchemaVersion)
	}
	if synOut.Successor.SemanticWatermark != synOut.Successor.SourceWatermark {
		t.Fatalf("successor watermark not advanced: %+v", synOut.Successor)
	}

	// Stage 3: Idempotent re-planning must return 0 jobs (episode already caught up).
	synJobs2, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, 5*time.Minute, nowUS+3000, 4)
	if err != nil || len(synJobs2) != 0 {
		t.Fatalf("expected 0 jobs after synthesis caught up, got %d err=%v", len(synJobs2), err)
	}

	// Verify FTS parity across the full segment -> synthesis pipeline!
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		docs, fts, ok, err := rx.CheckFTSParity()
		if err != nil || !ok || docs < 3 {
			t.Fatalf("FTS parity check failed: docs=%d fts=%d ok=%v err=%v", docs, fts, ok, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSemanticDigestSearchDocLifecycleAndDefaultSearchHit(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	taskID := model.NewTaskID()
	wsID := model.NewWorkstreamID()

	var llmEp, microEp model.WorkEpisode
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repoID.String(),
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CommonDirDev:       1,
			CommonDirIno:       2,
			CurrentPath:        "/home/dev/evertrace-digest-search",
			RecordedAtUS:       1_000_000,
			PayloadJSON:        `{}`,
		}); err != nil {
			return err
		}

		// Episode 1: full LLM-synthesized episode with CJK symptom ("显存爆了")
		o1 := seedRecord(t, tx, "sess-dig-llm", "inst-dig", 1, 10_000_000, repoID, wtID, model.ObservationRoleMessage,
			codexUserJSON("训练脚本跑到第 12 步显存爆了，需要定位 CUDA OOM 原因并调整梯度累积步数"), "", nil)
		o2 := seedRecord(t, tx, "sess-dig-llm", "inst-dig", 2, 11_000_000, repoID, wtID, model.ObservationRoleOther,
			codexToolCallJSON("run_command", `{"command":"python train.py --grad-accum 4"}`), `{"source_role":"tool","content_trust":"observed"}`, nil)
		o3 := seedRecord(t, tx, "sess-dig-llm", "inst-dig", 3, 12_000_000, repoID, wtID, model.ObservationRoleOther,
			codexToolOutJSON("exit_code=0 peak_vram=18.2GB PASS"), `{"source_role":"tool","content_trust":"observed"}`, nil)
		llmEp = seedClosedEpisode(t, tx, "sess-dig-llm", taskID, wsID, repoID, wtID, 10, "Fix CUDA OOM", "Resolve training GPU memory spike", []string{"train.py"}, []model.SourceObservationID{o1, o2, o3}, 12_000_000)

		// Episode 2: deterministic micro-episode (<= 2 messages, <= 120B)
		m1 := seedRecord(t, tx, "sess-dig-micro", "inst-dig", 4, 20_000_000, repoID, wtID, model.ObservationRoleMessage,
			codexUserJSON("ok"), "", nil)
		m2 := seedRecord(t, tx, "sess-dig-micro", "inst-dig", 5, 21_000_000, repoID, wtID, model.ObservationRoleMessage,
			codexAgentJSON("done"), "", nil)
		microEp = seedClosedEpisode(t, tx, "sess-dig-micro", taskID, wsID, repoID, wtID, 20, "Quick Check", "micro_digest_canary_token", nil, []model.SourceObservationID{m1, m2}, 21_000_000)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
		writeChatJSON(w, `{
			"approach": "1. 开启梯度累积后峰值显存降到 18.2GB。",
			"key_insight": "第 12 步显存爆了由 batch_size 过大导致，改为 grad_accum=4 后稳定通过。",
			"outcome_score": 91,
			"has_exploration": false,
			"has_user_correction": false,
			"decision_delta": [{"label":"显存优化","value":"使用 grad_accum=4 避免显存爆了","evidence_indices":[0,2]}],
			"failed_routes": [{"label":"大 batch","value":"step 12 触发 CUDA OOM 显存爆了","evidence_indices":[0]}],
			"outcome_delta": [{"label":"VRAM","value":"peak_vram=18.2GB PASS","evidence_indices":[2]}],
			"open_loops": [],
			"resolved_items": [],
			"progress_delta": [{"label":"修复","value":"解决显存爆了问题","evidence_indices":[0]}],
			"omissions": [],
			"completeness": "complete",
			"atoms": []
		}`, 320, 120)
	})

	var cfgHash [32]byte
	cfgHash[0] = 0x77
	nowUS := int64(30_000_000)

	jobs, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, 5*time.Minute, nowUS, 8)
	if err != nil || len(jobs) != 2 {
		t.Fatalf("PlanJobs expected 2 jobs, got %d err=%v", len(jobs), err)
	}

	var llmDigestID, microDigestID string
	for _, j := range jobs {
		j.State = "leased"
		out, err := synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, j, cfgHash, 5*time.Minute, nowUS, nil)
		if err != nil || out.Digest == nil {
			t.Fatalf("ExecuteJob(%s) failed: out=%+v err=%v", j.TargetRevision, out, err)
		}
		switch j.TargetRevision {
		case llmEp.RevisionID.String():
			llmDigestID = out.Digest.SemanticDigestID.String()
		case microEp.RevisionID.String():
			microDigestID = out.Digest.SemanticDigestID.String()
		}
	}
	if llmDigestID == "" || microDigestID == "" {
		t.Fatalf("expected both llm (%q) and micro (%q) digests synthesized", llmDigestID, microDigestID)
	}

	// 1. Inspect persisted search_docs metadata for both semantic_digest rows.
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		for label, id := range map[string]string{"llm": llmDigestID, "micro": microDigestID} {
			doc, err := rx.GetSearchDoc(id)
			if err != nil || doc == nil {
				t.Fatalf("%s semantic_digest search_doc missing: id=%s err=%v", label, id, err)
			}
			if doc.ObjectKind == nil || *doc.ObjectKind != "semantic_digest" {
				t.Fatalf("%s object_kind = %v, want semantic_digest", label, doc.ObjectKind)
			}
			if doc.Currentness == nil || *doc.Currentness != "current" {
				t.Fatalf("%s currentness = %v, want current", label, doc.Currentness)
			}
			if doc.Lifecycle == nil || *doc.Lifecycle != "active" {
				t.Fatalf("%s lifecycle = %v, want active", label, doc.Lifecycle)
			}
			if doc.Epistemic == nil || *doc.Epistemic != "derived" {
				t.Fatalf("%s epistemic = %v, want derived", label, doc.Epistemic)
			}
			if doc.Authority == nil || *doc.Authority != "agent_inferred" {
				t.Fatalf("%s authority = %v, want agent_inferred", label, doc.Authority)
			}
			if doc.SourceKind == nil || *doc.SourceKind != "object_projection" {
				t.Fatalf("%s source_kind = %v, want object_projection", label, doc.SourceKind)
			}
			if doc.TimeDomain != "event_time" || doc.EventTimeUS != nowUS {
				t.Fatalf("%s time_domain=%q event_time_us=%d, want event_time/%d", label, doc.TimeDomain, doc.EventTimeUS, nowUS)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 2. Verify immediate hit via default internal/search (DefaultQueryFacetSet -> LifecycleActive).
	key, err := security.LoadOrCreateDeviceKey(filepath.Join(t.TempDir(), "keys"))
	if err != nil {
		t.Fatalf("load device key: %v", err)
	}
	searchCfg := config.DefaultConfig()
	searchCfg.Search.FastCandidateLimit = 10
	svc := &search.Service{
		Store:     st,
		Config:    &searchCfg,
		DeviceKey: key,
	}

	assertDigestHit := func(query, wantID string) {
		t.Helper()
		res, err := svc.Search(ctx, search.SearchRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: repoID.String(),
			Input:     query,
		})
		if err != nil {
			t.Fatalf("search %q error: %v", query, err)
		}
		if res.Status != search.StatusOk {
			t.Fatalf("search %q status = %q, want %q (warnings=%v)", query, res.Status, search.StatusOk, res.Warnings)
		}
		for _, it := range res.Items {
			if it.Kind == "semantic_digest" && (it.ObjectRef == wantID || it.ObjectRevisionRef == wantID) {
				return
			}
		}
		t.Fatalf("search %q did not return semantic_digest %s under default LifecycleActive; got items=%+v", query, wantID, res.Items)
	}

	assertDigestHit("显存爆了", llmDigestID)
	assertDigestHit("source:agent_inferred 显存爆了", llmDigestID)
	assertDigestHit("micro_digest_canary_token", microDigestID)
}

// TestExecuteJobNoSelfBudgetStarvation is a regression test for BUG-032:
// an already-leased semantic_synthesis_v1 job must NOT count its own worst-case
// SQLite claim reservation when checking daily quota (avoiding self-starvation at
// daily_call_budget=1, daily_input_token_budget=100_000, daily_output_token_budget=8_192,
// daily_wall_time_budget=60s), while a SECOND concurrent leased job IS counted properly.
func TestExecuteJobNoSelfBudgetStarvation(t *testing.T) {
	ctx := context.Background()
	nowUS := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC).UnixMicro()
	var cfgHash [32]byte
	cfgHash[0] = 0x32

	seedRichEpisode := func(t *testing.T, st *store.Store, sess string) model.WorkEpisode {
		t.Helper()
		repoID := model.NewRepositoryID()
		wtID := model.NewWorktreeID()
		taskID := model.NewTaskID()
		wsID := model.NewWorkstreamID()
		var ep model.WorkEpisode
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			o1 := seedRecord(t, tx, sess, "inst-quota", 1, nowUS-30_000_000, repoID, wtID, model.ObservationRoleMessage,
				codexUserJSON("Investigate and fix the daily LLM quota self-starvation regression in synthesis execution"), "", nil)
			o2 := seedRecord(t, tx, sess, "inst-quota", 2, nowUS-20_000_000, repoID, wtID, model.ObservationRoleOther,
				codexToolCallJSON("run_command", `{"command":"go test ./internal/store/... ./internal/pipeline/synthesis/..."}`),
				`{"source_role":"tool","content_trust":"observed"}`, nil)
			o3 := seedRecord(t, tx, sess, "inst-quota", 3, nowUS-10_000_000, repoID, wtID, model.ObservationRoleOther,
				codexToolOutJSON("exit_code=0 ok evertrace/internal/store"), `{"source_role":"tool","content_trust":"observed"}`, nil)
			ep = seedClosedEpisode(
				t, tx, sess, taskID, wsID, repoID, wtID, 10,
				"Fix quota exclusion", "Exclude leased job own reservation",
				[]string{"internal/store/jobs_quota.go"}, []model.SourceObservationID{o1, o2, o3}, nowUS-10_000_000,
			)
			return nil
		}); err != nil {
			t.Fatalf("seed rich episode: %v", err)
		}
		return ep
	}

	t.Run("SingleLeasedJobExecutesWithExactBudget", func(t *testing.T) {
		st := openTestStore(t)
		_ = seedRichEpisode(t, st, "sess-no-starve")

		var httpCalls atomic.Int32
		client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
			httpCalls.Add(1)
			writeChatJSON(w, `{
				"approach": "1. Excluded self leased job from ReadDailyLLMUsage.",
				"key_insight": "Leased jobs must not double-count their own worst-case reservation.",
				"outcome_score": 95,
				"has_exploration": false,
				"has_user_correction": false,
				"decision_delta": [{"label":"Quota","value":"Exclude excludeJobID leased row","evidence_indices":[0,2]}],
				"failed_routes": [],
				"outcome_delta": [{"label":"Tests","value":"ok evertrace/internal/store","evidence_indices":[2]}],
				"open_loops": [],
				"resolved_items": [],
				"progress_delta": [{"label":"Fix","value":"Synthesis completes under daily_call_budget=1","evidence_indices":[0]}],
				"omissions": [],
				"completeness": "complete",
				"atoms": []
			}`, 250, 120)
		})
		cfg.Llm.UnlimitedTokenBudget = false
		cfg.Llm.DailyCallBudget = 1
		cfg.Llm.DailyInputTokenBudget = 100_000
		cfg.Llm.DailyOutputTokenBudget = 8_192
		if d, ok := config.DurationFromSeconds(60); ok {
			cfg.Llm.DailyWallTimeBudget = d
		}

		jobs, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, time.Minute, nowUS, 8)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("PlanJobs failed: jobs=%d err=%v", len(jobs), err)
		}

		// Persist the job in SQLite as 'leased' (matching Scheduler.ClaimJob!).
		leased := jobs[0]
		leased.State = "leased"
		leaseUntil := nowUS + int64(time.Minute/time.Microsecond)
		leased.LeaseUntilUS = &leaseUntil
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			return tx.UpsertJob(leased)
		}); err != nil {
			t.Fatalf("persist leased job: %v", err)
		}

		out, err := synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, leased, cfgHash, time.Minute, nowUS, nil)
		if err != nil {
			t.Fatalf("ExecuteJob failed unexpectedly: %v", err)
		}
		if out.TerminalReason != "completed" || out.Job.State != "succeeded" || out.Digest == nil {
			t.Fatalf("expected clean synthesis completion without self-budget-starvation, got reason=%q state=%q digest=%v",
				out.TerminalReason, out.Job.State, out.Digest != nil)
		}
		if got := httpCalls.Load(); got != 1 {
			t.Fatalf("expected 1 LLM HTTP call, got %d", got)
		}
	})

	t.Run("SecondConcurrentLeasedJobIsCounted", func(t *testing.T) {
		st := openTestStore(t)
		_ = seedRichEpisode(t, st, "sess-peer-counted")

		var httpCalls atomic.Int32
		client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
			httpCalls.Add(1)
			http.Error(w, "must not call LLM when concurrent peer already holds the daily budget", http.StatusInternalServerError)
		})
		cfg.Llm.UnlimitedTokenBudget = false
		cfg.Llm.DailyCallBudget = 1
		cfg.Llm.DailyInputTokenBudget = 100_000
		cfg.Llm.DailyOutputTokenBudget = 8_192

		jobs, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, time.Minute, nowUS, 8)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("PlanJobs failed: jobs=%d err=%v", len(jobs), err)
		}

		leased := jobs[0]
		leased.State = "leased"
		leaseUntil := nowUS + int64(time.Minute/time.Microsecond)
		leased.LeaseUntilUS = &leaseUntil

		peerModel := cfg.Llm.Model
		peerJob := store.Job{
			JobID:             model.NewJobID().String(),
			IdempotencyKey:    "syn:concurrent-peer",
			Kind:              synthesis.JobKind,
			TargetRevision:    "rev:concurrent-peer",
			TargetWatermark:   1,
			TargetGeneration:  1,
			AlgorithmRevision: synthesis.JobKind,
			ModelID:           &peerModel,
			State:             "leased",
			Attempt:           1,
			LeaseUntilUS:      &leaseUntil,
			BudgetJSON:        `{"max_input_tokens":100000,"max_output_tokens":8192,"max_calls":1,"max_wall_time_ms":60000}`,
			OccurredAtUS:      nowUS,
		}
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			if err := tx.UpsertJob(leased); err != nil {
				return err
			}
			return tx.UpsertJob(peerJob)
		}); err != nil {
			t.Fatalf("persist leased job and concurrent peer: %v", err)
		}

		out, err := synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, leased, cfgHash, time.Minute, nowUS, nil)
		if err != nil {
			t.Fatalf("ExecuteJob returned unexpected error: %v", err)
		}
		if out.TerminalReason != "budget_exhausted" || out.Job.State != "failed" {
			t.Fatalf("expected budget_exhausted when concurrent leased peer holds daily budget, got reason=%q state=%q",
				out.TerminalReason, out.Job.State)
		}
		if got := httpCalls.Load(); got != 0 {
			t.Fatalf("expected 0 LLM HTTP calls when concurrent peer holds budget, got %d", got)
		}
	})
}

func TestExecuteJob_ContextCancelTimeoutAndStaleAttemptFencing(t *testing.T) {
	ctx := context.Background()
	nowUS := int64(250_000_000)
	var cfgHash [32]byte
	cfgHash[0] = 0x55

	seedRich := func(t *testing.T, st *store.Store, sess string) model.WorkEpisode {
		t.Helper()
		repoID := model.NewRepositoryID()
		wtID := model.NewWorktreeID()
		taskID := model.NewTaskID()
		wsID := model.NewWorkstreamID()
		var ep model.WorkEpisode
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			o1 := seedRecord(t, tx, sess, "inst-b55", 1, nowUS-30_000_000, repoID, wtID, model.ObservationRoleMessage,
				codexUserJSON("Investigate synthesis cancel, timeout, and stale attempt fencing invariants"), "", nil)
			o2 := seedRecord(t, tx, sess, "inst-b55", 2, nowUS-20_000_000, repoID, wtID, model.ObservationRoleOther,
				codexToolCallJSON("run_command", `{"command":"go test -race ./internal/pipeline/synthesis/..."}`),
				`{"source_role":"tool","content_trust":"observed"}`, nil)
			o3 := seedRecord(t, tx, sess, "inst-b55", 3, nowUS-10_000_000, repoID, wtID, model.ObservationRoleOther,
				codexToolOutJSON("ok evertrace/internal/pipeline/synthesis"), `{"source_role":"tool","content_trust":"observed"}`, nil)
			ep = seedClosedEpisode(
				t, tx, sess, taskID, wsID, repoID, wtID, 10,
				"Verify cancel/timeout/fencing", "Preserve context errors and fence stale attempts",
				[]string{"internal/pipeline/synthesis/synthesis.go"}, []model.SourceObservationID{o1, o2, o3}, nowUS-10_000_000,
			)
			return nil
		}); err != nil {
			t.Fatalf("seed rich episode: %v", err)
		}
		return ep
	}

	t.Run("MidHTTPCancelReturnsContextCanceledNotBaseConflict", func(t *testing.T) {
		st := openTestStore(t)
		_ = seedRich(t, st, "sess-cancel")

		reqStarted := make(chan struct{})
		unblock := make(chan struct{})
		client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
			close(reqStarted)
			select {
			case <-r.Context().Done():
			case <-unblock:
			}
		})
		defer close(unblock)
		jobs, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, time.Minute, nowUS, 4)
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
			<-reqStarted
			cancel()
		}()

		_, err = synthesis.ExecuteJob(callCtx, st, client, nil, nil, cfg, leased, cfgHash, time.Minute, nowUS, nil)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if errors.Is(err, synthesis.ErrBaseConflict) {
			t.Fatalf("context.Canceled must NOT be swallowed into ErrBaseConflict: %v", err)
		}
	})

	t.Run("MidHTTPDeadlineExceededReturnsDeadlineExceededNotBaseConflict", func(t *testing.T) {
		st := openTestStore(t)
		_ = seedRich(t, st, "sess-timeout")

		unblock := make(chan struct{})
		client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-unblock:
			}
		})
		defer close(unblock)
		jobs, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, time.Minute, nowUS, 4)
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

		callCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
		defer cancel()

		_, err = synthesis.ExecuteJob(callCtx, st, client, nil, nil, cfg, leased, cfgHash, time.Minute, nowUS, nil)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
		if errors.Is(err, synthesis.ErrBaseConflict) {
			t.Fatalf("context.DeadlineExceeded must NOT be swallowed into ErrBaseConflict: %v", err)
		}
	})

	t.Run("StaleAttemptCannotOverwriteReclaimedLiveJob", func(t *testing.T) {
		st := openTestStore(t)
		ep := seedRich(t, st, "sess-stale-fence")

		var liveWorkerB store.Job
		client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
			// Simulate lease expiry + recovery + Worker B claiming attempt=4 mid-HTTP!
			if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
				return tx.UpsertJob(liveWorkerB)
			}); err != nil {
				t.Errorf("seed liveWorkerB: %v", err)
			}
			writeChatJSON(w, `{
				"approach": "1. Stale worker finished slowly.",
				"key_insight": "Must not clobber Worker B.",
				"outcome_score": 90,
				"has_exploration": false,
				"has_user_correction": false,
				"decision_delta": [],
				"failed_routes": [],
				"outcome_delta": [{"label":"Result","value":"ok","evidence_indices":[2]}],
				"open_loops": [],
				"resolved_items": [],
				"progress_delta": [{"label":"Work","value":"done","evidence_indices":[0]}],
				"omissions": [],
				"completeness": "complete",
				"atoms": []
			}`, 200, 80)
		})

		jobs, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, time.Minute, nowUS, 4)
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

		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			return tx.UpsertJob(workerA)
		}); err != nil {
			t.Fatal(err)
		}

		_, err = synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, workerA, cfgHash, time.Minute, nowUS, nil)
		if !errors.Is(err, synthesis.ErrBaseConflict) {
			t.Fatalf("expected ErrBaseConflict for stale worker A, got %v", err)
		}

		if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			got, err := rx.GetJob(workerA.JobID)
			if err != nil {
				return err
			}
			if got.State != "leased" || got.Attempt != 4 || got.LeaseUntilUS == nil || *got.LeaseUntilUS != leaseB {
				t.Fatalf("stale worker A clobbered live Worker B: got state=%q attempt=%d lease=%v", got.State, got.Attempt, got.LeaseUntilUS)
			}
			var digestCount int
			stmt, _, err := rx.Conn().Prepare(`SELECT COUNT(*) FROM semantic_digests WHERE episode_id = ?`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			stmt.BindText(1, ep.EpisodeID.String())
			if stmt.Step() {
				digestCount = int(stmt.ColumnInt64(0))
			}
			if digestCount != 0 {
				t.Fatalf("stale worker A must commit 0 digests, got %d", digestCount)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})
}

func TestExecuteJob_TerminalAndRetryUpdatedSeqAdvancesPastClaimSeq(t *testing.T) {
	ctx := context.Background()
	nowUS := int64(260_000_000)
	var cfgHash [32]byte
	cfgHash[0] = 0x56

	claimAndReload := func(t *testing.T, st *store.Store, job store.Job) store.Job {
		t.Helper()
		leaseUntil := nowUS + int64(time.Minute/time.Microsecond)
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			j := job
			j.State = "leased"
			j.LeaseUntilUS = &leaseUntil
			j.UpdatedSeq = tx.Seq()
			return tx.UpsertJob(j)
		}); err != nil {
			t.Fatalf("persist claimed job: %v", err)
		}
		var claimed store.Job
		if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			got, err := rx.GetJob(job.JobID)
			if err != nil {
				return err
			}
			claimed = *got
			return nil
		}); err != nil {
			t.Fatalf("reload claimed job: %v", err)
		}
		if claimed.UpdatedSeq <= 0 {
			t.Fatalf("expected non-zero claimed UpdatedSeq, got %d", claimed.UpdatedSeq)
		}
		return claimed
	}

	seedRich := func(t *testing.T, st *store.Store, sess string) {
		t.Helper()
		repoID := model.NewRepositoryID()
		wtID := model.NewWorktreeID()
		taskID := model.NewTaskID()
		wsID := model.NewWorkstreamID()
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			o1 := seedRecord(t, tx, sess, "inst-seq", 1, nowUS-30_000_000, repoID, wtID, model.ObservationRoleMessage,
				codexUserJSON("Verify synthesis terminal job updated_seq advances past claim sequence"), "", nil)
			o2 := seedRecord(t, tx, sess, "inst-seq", 2, nowUS-20_000_000, repoID, wtID, model.ObservationRoleOther,
				codexToolCallJSON("run_command", `{"command":"go test -race ./internal/pipeline/synthesis/..."}`),
				`{"source_role":"tool","content_trust":"observed"}`, nil)
			o3 := seedRecord(t, tx, sess, "inst-seq", 3, nowUS-10_000_000, repoID, wtID, model.ObservationRoleOther,
				codexToolOutJSON("ok evertrace/internal/pipeline/synthesis"), `{"source_role":"tool","content_trust":"observed"}`, nil)
			_ = seedClosedEpisode(
				t, tx, sess, taskID, wsID, repoID, wtID, 10,
				"Check seq", "Stamp terminal job updated_seq cleanly",
				[]string{"internal/pipeline/synthesis/synthesis.go"}, []model.SourceObservationID{o1, o2, o3}, nowUS-10_000_000,
			)
			return nil
		}); err != nil {
			t.Fatalf("seed rich episode: %v", err)
		}
	}

	t.Run("SucceededMainCommit", func(t *testing.T) {
		st := openTestStore(t)
		seedRich(t, st, "sess-synth-seq-ok")
		client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
			writeChatJSON(w, `{"approach":"1. Verified.","key_insight":"Stamped seq.","outcome_score":90,`+
				`"has_exploration":false,"has_user_correction":false,"decision_delta":[],"failed_routes":[],`+
				`"outcome_delta":[{"label":"Result","value":"ok","evidence_indices":[2]}],"open_loops":[],`+
				`"resolved_items":[],"progress_delta":[{"label":"Work","value":"done","evidence_indices":[0]}],`+
				`"omissions":[],"completeness":"complete","atoms":[]}`, 180, 60)
		})
		jobs, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, time.Minute, nowUS, 4)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("PlanJobs: len=%d err=%v", len(jobs), err)
		}
		claimed := claimAndReload(t, st, jobs[0])

		out, err := synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, claimed, cfgHash, time.Minute, nowUS, nil)
		if err != nil {
			t.Fatalf("ExecuteJob: %v", err)
		}
		if out.Job.State != "succeeded" || out.Job.UpdatedSeq <= claimed.UpdatedSeq {
			t.Fatalf("returned job updated_seq=%d must advance past claimed_seq=%d",
				out.Job.UpdatedSeq, claimed.UpdatedSeq)
		}
		if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			got, err := rx.GetJob(claimed.JobID)
			if err != nil {
				return err
			}
			if got.UpdatedSeq != out.Job.UpdatedSeq {
				t.Fatalf("DB updated_seq=%d != out.Job.UpdatedSeq=%d", got.UpdatedSeq, out.Job.UpdatedSeq)
			}
			stmt, _, err := rx.Conn().Prepare(`
				SELECT MAX(seq) FROM (
					SELECT COALESCE(MAX(updated_seq), 0) AS seq FROM semantic_digests
					UNION ALL
					SELECT COALESCE(MAX(updated_seq), 0) AS seq FROM derivation_runs
					UNION ALL
					SELECT COALESCE(MAX(updated_seq), 0) AS seq FROM work_episodes
				)
			`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			if stmt.Step() && got.UpdatedSeq < stmt.ColumnInt64(0) {
				t.Fatalf("succeeded job updated_seq=%d < max written seq=%d", got.UpdatedSeq, stmt.ColumnInt64(0))
			}
			return stmt.Err()
		}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("FailedAndRetryClearsStaleSeq", func(t *testing.T) {
		st := openTestStore(t)
		seedRich(t, st, "sess-synth-seq-fail")
		client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "upstream 503", http.StatusServiceUnavailable)
		})
		jobs, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, time.Minute, nowUS, 4)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("PlanJobs: len=%d err=%v", len(jobs), err)
		}
		claimed := claimAndReload(t, st, jobs[0])

		failOut, err := synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, claimed, cfgHash, time.Minute, nowUS, nil)
		if err != nil {
			t.Fatalf("ExecuteJob 503: %v", err)
		}
		if failOut.Job.State != "failed" || failOut.Job.UpdatedSeq <= claimed.UpdatedSeq {
			t.Fatalf("failed job updated_seq=%d must advance past claimed_seq=%d",
				failOut.Job.UpdatedSeq, claimed.UpdatedSeq)
		}

		var retries []store.Job
		if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			got, err := rx.GetJob(claimed.JobID)
			if err != nil {
				return err
			}
			if got.UpdatedSeq != failOut.Job.UpdatedSeq {
				t.Fatalf("DB failed updated_seq=%d != out=%d", got.UpdatedSeq, failOut.Job.UpdatedSeq)
			}
			retries, err = synthesis.RetryFailedJobs(rx, cfg.Llm, cfgHash, time.Minute, *failOut.Job.BackoffUntilUS+1, 4)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if len(retries) != 1 || retries[0].UpdatedSeq != 0 {
			t.Fatalf("RetryFailedJobs must reset UpdatedSeq=0, got %+v", retries)
		}
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			return tx.UpsertJob(retries[0])
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			got, err := rx.GetJob(claimed.JobID)
			if err != nil {
				return err
			}
			if got.UpdatedSeq <= failOut.Job.UpdatedSeq {
				t.Fatalf("retried job updated_seq=%d must advance past failed_seq=%d",
					got.UpdatedSeq, failOut.Job.UpdatedSeq)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("MicroEpisodeAndEmptyTrajectoryAdvanceSeq", func(t *testing.T) {
		st := openTestStore(t)
		repoID := model.NewRepositoryID()
		wtID := model.NewWorktreeID()
		taskID := model.NewTaskID()
		wsID := model.NewWorkstreamID()
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			o1 := seedRecord(t, tx, "sess-synth-micro", "inst-m", 1, nowUS-5_000_000, repoID, wtID,
				model.ObservationRoleMessage, codexUserJSON("ok"), "", nil)
			_ = seedClosedEpisode(
				t, tx, "sess-synth-micro", taskID, wsID, repoID, wtID, 10,
				"Micro", "Short note", nil, []model.SourceObservationID{o1}, nowUS-5_000_000,
			)
			missingObs := model.SourceObservationID("obs:0000000000000000000000000000000000000000000000000000000000000099")
			_ = seedClosedEpisode(
				t, tx, "sess-synth-empty", taskID, wsID, repoID, wtID, 11,
				"Empty", "Missing obs", nil, []model.SourceObservationID{missingObs}, nowUS-4_000_000,
			)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
			t.Errorf("unexpected HTTP call for micro/empty episode")
		})
		jobs, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, time.Minute, nowUS, 4)
		if err != nil || len(jobs) != 2 {
			t.Fatalf("PlanJobs: len=%d err=%v", len(jobs), err)
		}
		for _, job := range jobs {
			claimed := claimAndReload(t, st, job)
			out, err := synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, claimed, cfgHash, time.Minute, nowUS, nil)
			if err != nil {
				t.Fatalf("ExecuteJob(%s): %v", job.JobID, err)
			}
			if out.Job.UpdatedSeq <= claimed.UpdatedSeq {
				t.Fatalf("job %s (%s) retained stale updated_seq=%d <= claimed_seq=%d",
					job.JobID, out.TerminalReason, out.Job.UpdatedSeq, claimed.UpdatedSeq)
			}
			if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
				got, err := rx.GetJob(claimed.JobID)
				if err != nil {
					return err
				}
				if got.UpdatedSeq != out.Job.UpdatedSeq {
					t.Fatalf("DB updated_seq=%d != out=%d", got.UpdatedSeq, out.Job.UpdatedSeq)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}
	})
}
