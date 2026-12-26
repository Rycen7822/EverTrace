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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/memory/llm"
	"evertrace/memory/pipeline/segment"
	"evertrace/memory/pipeline/synthesis"
	"evertrace/memory/search"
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

func strPtr(s string) *string { return &s }
func i64Ptr(v int64) *int64   { return &v }

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func leaseTestJob(t *testing.T, st *store.Store, job store.Job) store.Job {
	t.Helper()
	job.State = "leased"
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error { return tx.UpsertJob(job) }); err != nil {
		t.Fatalf("leaseTestJob(%s): %v", job.JobID, err)
	}
	return job
}

func leaseJobAt(t *testing.T, st *store.Store, job store.Job, attempt int64, leaseUntil int64) store.Job {
	t.Helper()
	job.State = "leased"
	if attempt > 0 {
		job.Attempt = attempt
	}
	job.LeaseUntilUS = &leaseUntil
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error { return tx.UpsertJob(job) }); err != nil {
		t.Fatalf("leaseJobAt(%s): %v", job.JobID, err)
	}
	return job
}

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
	return mustJSON(map[string]any{"type": "event_msg", "payload": map[string]any{"type": "user_message", "message": text}})
}
func codexAgentJSON(text string) string {
	return mustJSON(map[string]any{"type": "event_msg", "payload": map[string]any{"type": "agent_message", "message": text}})
}
func codexToolCallJSON(name, args string) string {
	return mustJSON(map[string]any{"type": "response_item", "payload": map[string]any{
		"type": "function_call", "name": name, "arguments": args,
	}})
}
func codexToolOutJSON(out string) string {
	return mustJSON(map[string]any{"type": "response_item", "payload": map[string]any{"type": "function_call_output", "output": out}})
}

func seedNullableRecord(
	t *testing.T, tx *store.Tx, sessionID, inst string, seq, tsUS int64,
	repoID *model.RepositoryID, wtID *model.WorktreeID, taskID *model.TaskID, suppHash *string,
	obsRole model.ObservationRole, text, obsJSON string, closeWM *int64,
) model.SourceObservationID {
	t.Helper()
	obsID, srcID := deriveObs(t, inst, "r1", fmt.Sprintf("%s:%d:%s", sessionID, seq, obsRole))
	if obsJSON == "" {
		obsJSON = `{}`
	}
	var rStr, wStr, tStr *string
	if repoID != nil {
		s := repoID.String()
		rStr = &s
	}
	if wtID != nil {
		s := wtID.String()
		wStr = &s
	}
	if taskID != nil {
		s := taskID.String()
		tStr = &s
	}
	if err := tx.UpsertSourceRecord(store.SourceRecord{
		SourceObservationID: obsID.String(), SourceReceiptID: srcID.String(), SourceInstanceID: inst,
		SourceRevision: "r1", SourceRecordIdentity: fmt.Sprintf("rec:%d", seq), SourceSessionRef: sessionID,
		SourceKind: string(model.EvidenceSourceCodexSessionJSONL), ObservationRole: string(obsRole),
		ArchiveMode: "external_indexed", SourceSequence: seq, CloseWatermark: closeWM, CasRef: "cas:test",
		ProtectedLength: int64(len(text)), OriginalLength: int64(len(text)), EventTimeUS: tsUS, RecordedAtUS: tsUS,
		RepositoryID: rStr, WorktreeID: wStr, TaskID: tStr, SurfaceText: strPtr(text),
		SuppressionRefHash: suppHash, ReceiptJSON: `{}`, ObservationJSON: obsJSON,
	}); err != nil {
		t.Fatalf("seed record: %v", err)
	}
	return obsID
}

func seedRecord(
	t *testing.T, tx *store.Tx, sessionID, inst string, seq, tsUS int64,
	repoID model.RepositoryID, wtID model.WorktreeID, obsRole model.ObservationRole,
	text, obsJSON string, closeWM *int64,
) model.SourceObservationID {
	t.Helper()
	return seedNullableRecord(t, tx, sessionID, inst, seq, tsUS, &repoID, &wtID, nil, nil, obsRole, text, obsJSON, closeWM)
}

func seedNullableClosedEpisode(
	t *testing.T, tx *store.Tx, sessionID string, taskID model.TaskID, wsID model.WorkstreamID,
	repoID *model.RepositoryID, wtID *model.WorktreeID, wm uint64, label, goal string,
	primaryTargets []string, obsRefs []model.SourceObservationID, occurredUS int64,
) model.WorkEpisode {
	t.Helper()
	sorted := slices.Clone(obsRefs)
	slices.Sort(sorted)
	epID, err := segment.DeterministicSessionEpisodeID(sessionID, sorted[0], sorted[len(sorted)-1])
	if err != nil {
		t.Fatal(err)
	}
	targets := codec.NonNilSlice[string](primaryTargets)
	if targets == nil {
		targets = codec.NonNilSlice[string]{}
	}
	ep := model.WorkEpisode{
		EpisodeID: epID, RevisionID: model.NewRevisionID(), RevisionGeneration: 1,
		TaskID: taskID, WorkstreamID: wsID, RepositoryInstanceID: repoID, WorktreeInstanceID: wtID,
		PhaseContract: model.PhaseContract{
			LocalGoal: goal, PhaseKind: model.PhaseImplement, PhaseLabel: label,
			PrimaryTargets: targets, EntryConditions: codec.NonNilSlice[string]{},
			AcceptanceBoundary: "done", ExpectedStateTransition: "done",
		},
		LifecycleStatus: model.EpisodeClosed, BoundaryStatus: model.BoundaryConfirmed,
		SourceWatermark: wm, SemanticWatermark: 0, ConfirmationWatermark: wm,
		SessionIDs:            codec.NonNilSlice[string]{sessionID},
		PendingSemanticDelta:  &model.PendingSemanticInterval{AfterWatermark: 0, ThroughWatermark: wm},
		SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID](sorted),
	}
	if err := ep.Validate(); err != nil {
		t.Fatalf("episode validate: %v", err)
	}
	raw, err := codec.MarshalCanonical(ep)
	if err != nil {
		t.Fatal(err)
	}
	var rStr, wStr *string
	if repoID != nil {
		s := repoID.String()
		rStr = &s
	}
	if wtID != nil {
		s := wtID.String()
		wStr = &s
	}
	if err := tx.UpsertWorkEpisode(store.WorkEpisode{
		RevisionID: ep.RevisionID.String(), EpisodeID: ep.EpisodeID.String(), IsCurrent: true,
		TaskID: ep.TaskID.String(), WorkstreamID: ep.WorkstreamID.String(), RepositoryID: rStr, WorktreeID: wStr,
		LifecycleStatus: string(ep.LifecycleStatus), BoundaryStatus: string(ep.BoundaryStatus),
		SourceWatermark: int64(ep.SourceWatermark), SemanticWatermark: 0,
		OccurredAtUS: occurredUS, IngestedAtUS: occurredUS, PayloadJSON: string(raw),
	}, sessionID); err != nil {
		t.Fatalf("upsert episode: %v", err)
	}
	return ep
}

func seedClosedEpisode(
	t *testing.T, tx *store.Tx, sessionID string, taskID model.TaskID, wsID model.WorkstreamID,
	repoID model.RepositoryID, wtID model.WorktreeID, wm uint64, label, goal string,
	primaryTargets []string, obsRefs []model.SourceObservationID, occurredUS int64,
) model.WorkEpisode {
	t.Helper()
	return seedNullableClosedEpisode(t, tx, sessionID, taskID, wsID, &repoID, &wtID, wm, label, goal, primaryTargets, obsRefs, occurredUS)
}

func seedRichEpisode(t *testing.T, st *store.Store, sess, inst, prompt, label, goal, target string, nowUS int64) model.WorkEpisode {
	t.Helper()
	repoID, wtID, taskID, wsID := model.NewRepositoryID(), model.NewWorktreeID(), model.NewTaskID(), model.NewWorkstreamID()
	var ep model.WorkEpisode
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		o1 := seedRecord(t, tx, sess, inst, 1, nowUS-30_000_000, repoID, wtID, model.ObservationRoleMessage, codexUserJSON(prompt), "", nil)
		o2 := seedRecord(t, tx, sess, inst, 2, nowUS-20_000_000, repoID, wtID, model.ObservationRoleOther,
			codexToolCallJSON("run_command", `{"command":"go test -race ./internal/pipeline/synthesis/..."}`),
			`{"source_role":"tool","content_trust":"observed"}`, nil)
		o3 := seedRecord(t, tx, sess, inst, 3, nowUS-10_000_000, repoID, wtID, model.ObservationRoleOther,
			codexToolOutJSON("exit_code=0 ok evertrace/memory/pipeline/synthesis"),
			`{"source_role":"tool","content_trust":"observed"}`, nil)
		ep = seedClosedEpisode(t, tx, sess, taskID, wsID, repoID, wtID, 10, label, goal, []string{target},
			[]model.SourceObservationID{o1, o2, o3}, nowUS-10_000_000)
		return nil
	}); err != nil {
		t.Fatalf("seed rich episode: %v", err)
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
	cfg.Llm.Enabled, cfg.Llm.Provider, cfg.Llm.BaseURL = true, "openai_compatible", baseURL
	cfg.Llm.Model, cfg.Llm.APIKeyEnv = "mock-synth-model", "MOCK_SYNTH_KEY"
	cfg.Llm.MaxConcurrency, cfg.Llm.UnlimitedTokenBudget, cfg.Llm.DailyCallBudget = 4, true, 100

	client, err := llm.NewSemanticClient(cfg.Llm, llm.WithEnvLookup(func(k string) (string, bool) {
		if k == "MOCK_SYNTH_KEY" {
			return "secret-token", true
		}
		return "", false
	}))
	if err != nil {
		t.Fatal(err)
	}
	return client, cfg
}

func writeChatJSON(w http.ResponseWriter, contentJSON string, inTok, outTok int) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": contentJSON}}},
		"usage":   map[string]any{"prompt_tokens": inTok, "completion_tokens": outTok},
	})
}

func TestMicroEpisodeZeroLLMSkip(t *testing.T) {
	st, ctx := openTestStore(t), context.Background()
	repoID, wtID, taskID, wsID := model.NewRepositoryID(), model.NewWorktreeID(), model.NewTaskID(), model.NewWorkstreamID()

	var ep model.WorkEpisode
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		o1 := seedRecord(t, tx, "sess-micro", "inst-1", 1, 1_000_000, repoID, wtID,
			model.ObservationRoleMessage, codexUserJSON("Hi there"), "", nil)
		o2 := seedRecord(t, tx, "sess-micro", "inst-1", 2, 2_000_000, repoID, wtID,
			model.ObservationRoleMessage, codexAgentJSON("Hello! How can I help?"), "", nil)
		ep = seedClosedEpisode(t, tx, "sess-micro", taskID, wsID, repoID, wtID, 10,
			"Greeting", "Short greeting", nil, []model.SourceObservationID{o1, o2}, 3_000_000)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var httpCalls atomic.Int32
	client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
		httpCalls.Add(1)
		http.Error(w, "should never be called for micro-episode", http.StatusInternalServerError)
	})
	cfgHash, nowUS := [32]byte{0x11}, int64(10_000_000)

	jobs, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, 5*time.Minute, nowUS, 8)
	if err != nil || len(jobs) != 1 || jobs[0].Priority != 0 {
		t.Fatalf("PlanJobs micro-episode failed: jobs=%+v err=%v", jobs, err)
	}
	out, err := synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, leaseTestJob(t, st, jobs[0]), cfgHash, nowUS, nil)
	if err != nil || !out.DeterministicMicro || httpCalls.Load() != 0 {
		t.Fatalf("micro-episode mismatch: out=%+v calls=%d err=%v", out, httpCalls.Load(), err)
	}
	if out.Digest == nil || out.Digest.Status != model.DigestStatusDeterministicOnly ||
		out.Digest.SchemaVersion != synthesis.SingleHopSchemaVersion ||
		len(out.Digest.Application.ProgressDelta) != 1 ||
		out.Digest.Application.ProgressDelta[0].Label != "简短记录" ||
		out.Digest.Application.ProgressDelta[0].Value != "Short greeting" {
		t.Fatalf("unexpected micro digest: %+v", out.Digest)
	}
	if out.Successor == nil || out.Successor.SemanticWatermark != ep.SourceWatermark || out.Successor.PendingSemanticDelta != nil {
		t.Fatalf("expected episode semantic_watermark advanced and pending cleared, got %+v", out.Successor)
	}
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		if usage, _, err := rx.ReadDailyLLMUsage(ctx, nowUS, ""); err != nil || !usage.IsZero() {
			t.Fatalf("micro-episode must consume 0 daily LLM usage, got %+v err=%v", usage, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestFiveStepCompactionArtifactsErrorsAndRoleFloors(t *testing.T) {
	ep := model.WorkEpisode{PhaseContract: model.PhaseContract{PrimaryTargets: codec.NonNilSlice[string]{"cmd/evertraced/main.go"}}}
	bigReadOutput := strings.Repeat("line of source code 0123456789\n", 20)
	bigErrOutput := "[tool_output:read_file:err] " + strings.Repeat("permission denied detail ", 20)
	exitCodeErr := "compiling...\nexit_code=1\n" + strings.Repeat("error: undefined symbol ", 20)

	entries := []synthesis.TrajectoryEntry{
		{Reference: "obs:0", Role: segment.RoleUser, Text: "Fix auth bug and run tests"},
		{Reference: "obs:1", Role: segment.RoleToolCall, Text: `[tool_call:edit_file] {"path":"internal/auth/token.go","old":"a","new":"b"}`},
		{Reference: "obs:2", Role: segment.RoleToolResult, Text: "[tool_output] ok"},
		{Reference: "obs:3", Role: segment.RoleToolCall,
			Text: `[tool_call:mcp:read_file] {"AbsolutePath":"/repo/internal/store/store.go","StartLine":1,"EndLine":200}`},
		{Reference: "obs:4", Role: segment.RoleToolResult, Text: "[tool_output] " + bigReadOutput},
		{Reference: "obs:5", Role: segment.RoleToolCall, Text: `[tool_call:grep_search] {"Query":"VerifyToken","SearchPath":"/repo/internal"}`},
		{Reference: "obs:6", Role: segment.RoleToolResult, Text: bigErrOutput},
		{Reference: "obs:7", Role: segment.RoleToolCall, Text: `[tool_call:run_command] {"CommandLine":"git checkout -b fix/auth-token"}`},
		{Reference: "obs:8", Role: segment.RoleToolResult, Text: "Switched to a new branch 'fix/auth-token'"},
		{Reference: "obs:9", Role: segment.RoleToolCall, Text: `[tool_call:bash] {"command":"cargo test --workspace"}`},
		{Reference: "obs:10", Role: segment.RoleToolResult, Text: exitCodeErr},
		{Reference: "obs:11", Role: segment.RoleToolCall, Text: `[tool_call:shell] {"command":"pytest tests/auth"}`},
		{Reference: "obs:12", Role: segment.RoleToolResult, Text: "exit_code=0 12 passed"},
		{Reference: "obs:13", Role: segment.RoleToolCall, Text: `[tool_call:exec] {"command":"git push origin fix/auth-token"}`},
	}

	artifacts := synthesis.ExtractTouchedArtifacts(entries, ep)
	if artifacts == nil ||
		strings.Join(artifacts.BranchHints, ",") != "fix/auth-token" ||
		strings.Join(artifacts.EditedPaths, ",") != "cmd/evertraced/main.go,internal/auth/token.go" ||
		strings.Join(artifacts.VerificationCommands, "|") !=
			"cargo test --workspace [failed]|pytest tests/auth [ok]|git push origin fix/auth-token [unobserved]" {
		t.Fatalf("unexpected touched artifacts: %+v", artifacts)
	}

	for _, ro := range []string{
		"read", "read_file", "view_file", "view_file_outline", "view_code_item",
		"list_dir", "ls", "glob", "find_by_name", "find_files",
		"rg", "grep", "grep_search", "search_files", "ripgrep",
	} {
		if !synthesis.IsReadOnlyToolName("ns:" + ro) {
			t.Fatalf("expected %q to be recognized as read-only tool", ro)
		}
	}

	if compacted := synthesis.CompactLowSignalToolEntries(entries); compacted < 2 ||
		!strings.HasPrefix(entries[3].Text, "[action] mcp:read_file /repo/internal/store/store.go") ||
		!strings.HasPrefix(entries[4].Text, "[action_ok] mcp:read_file /repo/internal/store/store.go (") ||
		entries[6].Text != bigErrOutput || entries[10].Text != exitCodeErr {
		t.Fatalf("compaction mismatch: count=%d e3=%q e4=%q", compacted, entries[3].Text, entries[4].Text)
	}

	trimEntries := []synthesis.TrajectoryEntry{
		{Reference: "obs:u", Role: segment.RoleUser, Text: "USER_HEAD_" + strings.Repeat("中", 10_000) + "_USER_TAIL"},
		{Reference: "obs:t", Role: segment.RoleToolResult, Text: "TOOL_HEAD_" + strings.Repeat("z", 10_000) + "_TOOL_TAIL"},
	}
	if truncRefs := synthesis.ApplyRoleAwareTrim(trimEntries, 1.0); len(truncRefs) != 2 ||
		len(trimEntries[0].Text) > synthesis.UserItemMaxBytes || !strings.Contains(trimEntries[0].Text, "USER_HEAD_") ||
		!strings.Contains(trimEntries[0].Text, "_USER_TAIL") || !strings.Contains(trimEntries[0].Text, "... [omitted middle] ...") ||
		len(trimEntries[1].Text) > synthesis.ToolResultItemMaxBytes || !strings.Contains(trimEntries[1].Text, "TOOL_HEAD_") ||
		!strings.Contains(trimEntries[1].Text, "_TOOL_TAIL") {
		t.Fatalf("role-aware trim failed: refs=%v lens=(%d,%d)", truncRefs, len(trimEntries[0].Text), len(trimEntries[1].Text))
	}

	floorSpecs := []struct {
		name  string
		role  segment.SynthesisRole
		text  string
		floor int
	}{
		{"user", segment.RoleUser, strings.Repeat("a", 20_000), synthesis.UserItemFloorBytes},
		{"assistant", segment.RoleAssistant, strings.Repeat("b", 15_000), synthesis.AssistantItemFloorBytes},
		{"tool_call", segment.RoleToolCall, strings.Repeat("c", 4_000), synthesis.ToolCallItemFloorBytes},
		{"tool_result", segment.RoleToolResult, strings.Repeat("d", 6_000), synthesis.ToolResultItemFloorBytes},
		{"context", segment.RoleContext, strings.Repeat("e", 4_000), synthesis.ContextItemFloorBytes},
	}
	floorEntries := make([]synthesis.TrajectoryEntry, len(floorSpecs))
	for i, sp := range floorSpecs {
		floorEntries[i] = synthesis.TrajectoryEntry{Reference: "obs:" + sp.name, Role: sp.role, Text: sp.text}
	}
	synthesis.ApplyRoleAwareTrim(floorEntries, 0.05)
	for i, sp := range floorSpecs {
		if n := len(floorEntries[i].Text); n < sp.floor-64 || n > sp.floor {
			t.Fatalf("%s floor violated: len=%d want=[%d,%d]", sp.name, n, sp.floor-64, sp.floor)
		}
	}
}

func TestParallelToolPreCompressOver192KiBAndScaleOver360KiB(t *testing.T) {
	entries := []synthesis.TrajectoryEntry{
		{Reference: "obs:user", Role: segment.RoleUser, Text: "Analyze all build logs and summarize the root cause"},
		{Reference: "obs:short-call", Role: segment.RoleToolCall, Text: `[tool_call:run_command] {"command":"echo hi"}`},
		{Reference: "obs:short-res", Role: segment.RoleToolResult, Text: "hi"},
	}
	for i := 0; i < 75; i++ {
		entries = append(entries,
			synthesis.TrajectoryEntry{
				Reference: fmt.Sprintf("obs:tc:%d", i), Role: segment.RoleToolCall,
				Text: fmt.Sprintf(`[tool_call:run_command] {"command":"go test ./pkg%d %s"}`, i, strings.Repeat("a", 220)),
			},
			synthesis.TrajectoryEntry{
				Reference: fmt.Sprintf("obs:tr:%d", i), Role: segment.RoleToolResult,
				Text: fmt.Sprintf("[tool_output] pkg%d log: %s", i, strings.Repeat("logline0123456789\n", 300)),
			},
		)
	}

	var inFlight, maxInFlight, chunkCalls atomic.Int32
	var seenToolPrompt atomic.Bool
	client, _ := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
		cur := inFlight.Add(1)
		for prev := maxInFlight.Load(); cur > prev && !maxInFlight.CompareAndSwap(prev, cur); prev = maxInFlight.Load() {
		}
		defer inFlight.Add(-1)
		time.Sleep(40 * time.Millisecond)

		var req struct {
			Messages []struct {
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
		compressed := make([]llm.CompressedToolItem, len(payload.Items))
		for i, item := range payload.Items {
			compressed[i] = llm.CompressedToolItem{Idx: item.Idx, Text: fmt.Sprintf("compressed item %d", item.Idx)}
		}
		writeChatJSON(w, mustJSON(map[string]any{"compressed_items": compressed}), 400, 80)
	})

	usage, anyCompressed := synthesis.SelectivePreCompressTools(context.Background(), entries, client, 4, nil)
	if !anyCompressed || !seenToolPrompt.Load() || chunkCalls.Load() < 2 || maxInFlight.Load() < 2 ||
		usage.Calls < 2 || usage.InputTokens == 0 ||
		entries[0].Text != "Analyze all build logs and summarize the root cause" || entries[2].Text != "hi" {
		t.Fatalf("parallel pre-compress failed: compressed=%v prompt=%v chunks=%d maxInFlight=%d usage=%+v",
			anyCompressed, seenToolPrompt.Load(), chunkCalls.Load(), maxInFlight.Load(), usage)
	}

	var failOnce atomic.Bool
	failOnce.Store(true)
	entriesPartial := []synthesis.TrajectoryEntry{{Reference: "obs:u0", Role: segment.RoleUser, Text: "keep user intact"}}
	for i := 0; i < 75; i++ {
		entriesPartial = append(entriesPartial,
			synthesis.TrajectoryEntry{
				Reference: fmt.Sprintf("obs:ptc:%d", i), Role: segment.RoleToolCall,
				Text: fmt.Sprintf(`[tool_call:run_command] {"command":"go test ./p%d %s"}`, i, strings.Repeat("b", 220)),
			},
			synthesis.TrajectoryEntry{
				Reference: fmt.Sprintf("obs:ptr:%d", i), Role: segment.RoleToolResult,
				Text: fmt.Sprintf("[tool_output] p%d original log: %s", i, strings.Repeat("line0123456789\n", 360)),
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
			writeChatJSON(w, `{"compressed_items":[{"idx":0,"text":"BAD"}]}`, 300, 20)
			return
		}
		out := make([]llm.CompressedToolItem, len(payload.Items))
		for i, it := range payload.Items {
			out[i] = llm.CompressedToolItem{Idx: it.Idx, Text: fmt.Sprintf("ok %d", it.Idx)}
		}
		writeChatJSON(w, mustJSON(map[string]any{"compressed_items": out}), 300, 50)
	})
	pUsage, pCompressed := synthesis.SelectivePreCompressTools(context.Background(), entriesPartial, partialClient, 4, nil)
	if !pCompressed || pUsage.Calls < 2 || entriesPartial[0].Text != "keep user intact" {
		t.Fatalf("partial fallback mismatch: compressed=%v usage=%+v u0=%q", pCompressed, pUsage, entriesPartial[0].Text)
	}
	preservedOriginal, compressedCount := 0, 0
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

	hugeEntries := make([]synthesis.TrajectoryEntry, 25)
	for i := range hugeEntries {
		hugeEntries[i] = synthesis.TrajectoryEntry{
			Reference: fmt.Sprintf("obs:u:%d", i), Role: segment.RoleUser, Text: strings.Repeat("u", 20*1024),
		}
	}
	if _, afterLen, scaled := synthesis.BuildAndScaleTrajectory(model.WorkEpisode{}, hugeEntries, nil, nil, nil); !scaled || afterLen >= 500*1024 {
		t.Fatalf("expected scaled payload < 500 KiB, got scaled=%v len=%d", scaled, afterLen)
	}
}

func TestAgentOnlyOutcomeScoreCap59AndEvidenceIndicesGrounding(t *testing.T) {
	repoID := model.NewRepositoryID()
	ep := model.WorkEpisode{
		EpisodeID: model.NewWorkEpisodeID(), RevisionID: model.NewRevisionID(),
		TaskID: model.NewTaskID(), WorkstreamID: model.NewWorkstreamID(), RepositoryInstanceID: &repoID,
	}
	obs0, _ := deriveObs(t, "inst-1", "r1", "0")
	obs1, _ := deriveObs(t, "inst-1", "r1", "1")
	obs2, _ := deriveObs(t, "inst-1", "r1", "2")
	obsExcluded, _ := deriveObs(t, "inst-1", "r1", "excluded")

	highScore := uint8(95)
	summary := llm.EpisodeSummary{
		Approach: strPtr("1. Updated config.\n2. Claimed tests pass."), KeyInsight: strPtr("Always check config hash."),
		OutcomeScore: &highScore, HasExploration: false, HasUserCorrection: true,
		DecisionDelta: []llm.ProviderSummaryDelta{{Label: "Config reload", Value: "Use atomic rename", EvidenceIndices: []uint32{0, 999, 2}}},
		Completeness:  model.CompletenessComplete,
		Atoms: []llm.ProviderExtractedAtom{
			{
				AtomKind: model.AtomKindConstraint,
				Value: llm.ProviderAtomValue{
					Subject: "EverTrace config reload", Predicate: "requires atomic rename",
					Text: "In EverTrace, update config.toml via temp file + atomic rename so readers never observe partial writes.",
				},
				ApplicabilityExpr: model.ApplicabilityConstraint(model.ConstraintEq(model.FieldPhase, model.TextValue("rust"))),
				EvidenceIndices:   []uint32{0, 999},
			},
			{
				AtomKind: model.AtomKindFailure,
				Value: llm.ProviderAtomValue{
					Subject: "EverTrace test harness", Predicate: "warns against unverified claims",
					Text: "Verify test commands via tool execution before marking a verification phase complete.",
				},
				ApplicabilityExpr: model.ApplicabilityConstraint(model.ConstraintEq(model.FieldPhaseKind, model.TextValue("verify"))),
				EvidenceIndices:   []uint32{999},
			},
			{
				AtomKind: model.AtomKindFact,
				Value: llm.ProviderAtomValue{
					Subject: "Third atom", Predicate: "must be truncated", Text: "Single-hop emits at most 2 atoms.",
				},
				ApplicabilityExpr: model.ApplicabilityAlways(), EvidenceIndices: []uint32{0},
			},
		},
	}

	agentOnlyEntries := []synthesis.TrajectoryEntry{
		{Reference: obs0.String(), Role: segment.RoleUser, Text: "Please fix config reload"},
		{Reference: obs1.String(), Role: segment.RoleAssistant, Text: "Fixed! All tests pass!"},
		{Reference: obsExcluded.String(), Role: segment.RoleAssistant, Text: "Not in allowed set"},
	}
	appAgentOnly := synthesis.MaterializeEpisodeSummary(summary, ep, agentOnlyEntries,
		[]string{obs0.String(), obs1.String()}, 1, 0, 100_000, nil)
	if appAgentOnly.OutcomeScore == nil || *appAgentOnly.OutcomeScore != synthesis.AgentOnlyMaxOutcomeScore ||
		appAgentOnly.HasUserCorrection == nil || *appAgentOnly.HasUserCorrection ||
		len(appAgentOnly.DecisionDelta) != 1 || len(appAgentOnly.DecisionDelta[0].DirectRefs) != 1 ||
		appAgentOnly.DecisionDelta[0].DirectRefs[0] != obs0.String() || len(appAgentOnly.Candidates) != 2 {
		t.Fatalf("agent-only materialization mismatch: %+v", appAgentOnly)
	}
	c0, c1 := appAgentOnly.Candidates[0].AtomPayload.Draft, appAgentOnly.Candidates[1].AtomPayload.Draft
	if c0.Scope.Kind != model.ScopeRepository || c0.Scope.RepositoryID != repoID ||
		c0.ApplicabilityExpr.Kind != model.ApplicabilityKindAlways || len(c0.EvidenceRefs) != 1 || c0.EvidenceRefs[0] != obs0.String() ||
		c1.ApplicabilityExpr.Kind != model.ApplicabilityKindConstraint || len(c1.EvidenceRefs) != 1 || c1.EvidenceRefs[0] != obs0.String() {
		t.Fatalf("atom candidate grounding/sanitization mismatch: c0=%+v c1=%+v", c0, c1)
	}

	allAllowed := []string{obs0.String(), obs1.String(), obs2.String()}
	withTool := []synthesis.TrajectoryEntry{
		{Reference: obs0.String(), Role: segment.RoleUser, Text: "Fix bug"},
		{Reference: obs1.String(), Role: segment.RoleAssistant, Text: "Running tests"},
		{Reference: obs2.String(), Role: segment.RoleToolResult, Text: "[tool_output] PASS", HasObjectiveGrounding: true},
	}
	if appWithTool := synthesis.MaterializeEpisodeSummary(summary, ep, withTool, allAllowed, 1, 21, 100_000, nil); appWithTool.OutcomeScore == nil ||
		*appWithTool.OutcomeScore != 95 || appWithTool.HasExploration == nil || !*appWithTool.HasExploration {
		t.Fatalf("tool-grounded mismatch: %+v", appWithTool)
	}

	withFollowupUser := []synthesis.TrajectoryEntry{
		{Reference: obs0.String(), Role: segment.RoleUser, Text: "Fix bug"},
		{Reference: obs1.String(), Role: segment.RoleAssistant, Text: "Here is the patch"},
		{Reference: obs2.String(), Role: segment.RoleUser, Text: "No, use atomic rename instead — verified it works now"},
	}
	appFollowup := synthesis.MaterializeEpisodeSummary(summary, ep, withFollowupUser, allAllowed, 2, 0, 100_000, nil)
	if appFollowup.OutcomeScore == nil ||
		*appFollowup.OutcomeScore != 95 || appFollowup.HasUserCorrection == nil || !*appFollowup.HasUserCorrection {
		t.Fatalf("followup user mismatch: %+v", appFollowup)
	}
}

func TestEndToEndSegmentThenSynthesizeWithPriorContextAndConcurrency(t *testing.T) {
	st, ctx := openTestStore(t), context.Background()
	repoID, wtID, taskID, wsID := model.NewRepositoryID(), model.NewWorktreeID(), model.NewTaskID(), model.NewWorkstreamID()

	var ep1, ep2 model.WorkEpisode
	var ep2Obs0, ep2Obs2 model.SourceObservationID
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID: repoID.String(), RepositoryRevision: 1, ObjectFormat: "sha1",
			CommonDirDev: 1, CommonDirIno: 2, CurrentPath: "/home/dev/evertrace-go", RecordedAtUS: 1_000, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		e1o1 := seedRecord(t, tx, "sess-e2e", "inst-e2e", 1, 10_000_000, repoID, wtID, model.ObservationRoleMessage,
			codexUserJSON("Set up SQLite WAL mode with PRAGMA synchronous=FULL for our single writer"), "", nil)
		e1o2 := seedRecord(t, tx, "sess-e2e", "inst-e2e", 2, 11_000_000, repoID, wtID, model.ObservationRoleMessage,
			codexAgentJSON("Configured WAL + synchronous=FULL in internal/store/store.go and verified pragmas."), "", nil)
		e1o3 := seedRecord(t, tx, "sess-e2e", "inst-e2e", 3, 12_000_000, repoID, wtID, model.ObservationRoleOther,
			codexToolOutJSON("PRAGMA synchronous=2 PASS"), `{"source_role":"tool","content_trust":"observed"}`, nil)
		ep1 = seedClosedEpisode(t, tx, "sess-e2e", taskID, wsID, repoID, wtID, 10, "SQLite WAL Setup",
			"Configure SQLite WAL pragmas", nil, []model.SourceObservationID{e1o1, e1o2, e1o3}, 12_000_000)

		ep2Obs0 = seedRecord(t, tx, "sess-e2e", "inst-e2e", 4, 20_000_000, repoID, wtID, model.ObservationRoleMessage,
			codexUserJSON("Implement single-hop v2 synthesis and add race tests covering 5-step compaction"), "", nil)
		ep2Obs1 := seedRecord(t, tx, "sess-e2e", "inst-e2e", 5, 21_000_000, repoID, wtID, model.ObservationRoleOther,
			codexToolCallJSON("edit_file", `{"path":"internal/pipeline/synthesis/synthesis.go"}`), "", nil)
		ep2Obs2 = seedRecord(t, tx, "sess-e2e", "inst-e2e", 6, 22_000_000, repoID, wtID, model.ObservationRoleOther,
			codexToolCallJSON("run_command", `{"CommandLine":"pytest tests/synthesis"}`), "", nil)
		ep2Obs3 := seedRecord(t, tx, "sess-e2e", "inst-e2e", 7, 23_000_000, repoID, wtID, model.ObservationRoleOther,
			codexToolOutJSON("exit_code=0 15 passed"), `{"source_role":"tool","content_trust":"observed"}`, nil)
		ep2 = seedClosedEpisode(t, tx, "sess-e2e", taskID, wsID, repoID, wtID, 20, "Synthesis Pipeline",
			"Build 5-step single-hop synthesis", []string{"internal/pipeline/synthesis/preprocess.go"},
			[]model.SourceObservationID{ep2Obs0, ep2Obs1, ep2Obs2, ep2Obs3}, 24_000_000)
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
		writeChatJSON(w, `{
			"approach":"1. Configured WAL and built single-hop v2 synthesis.\n2. Verified tests pass.",
			"key_insight":"Extract touched artifacts before read-only compaction so anchors survive.",
			"outcome_score":0.92,"has_exploration":true,"has_user_correction":false,
			"decision_delta":[{"label":"Single-hop v2","value":"Emit up to 2 atoms directly","evidence_indices":[0,2]}],
			"failed_routes":[],"outcome_delta":[{"label":"Tests","value":"15 passed","evidence_indices":[2]}],
			"open_loops":[{"label":"Next step","value":"Wire scheduler lane 4"}],
			"resolved_items":[{"label":"Compaction","value":"Errors preserved verbatim","evidence_indices":[0]}],
			"progress_delta":[{"label":"Pipeline","value":"Completed synthesis","evidence_indices":[0]}],
			"omissions":[],"completeness":"complete",
			"atoms":[{"atom_kind":"preference","value":{"subject":"evertrace-go synthesis pipeline",
			"predicate":"extracts touched artifacts before compaction",
			"text":"In evertrace-go internal/pipeline/synthesis, always run ExtractTouchedArtifacts before `+
			`CompactLowSignalToolEntries so edited paths and verification commands are never lost.",
			"object":null,"qualifiers":[]},"applicability_expr":{"kind":"always"},"evidence_indices":[0,2]}]
		}`, 600, 180)
	})
	cfgHash, nowUS := [32]byte{0x99}, int64(30_000_000)

	planned, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, 5*time.Minute, nowUS, 8)
	if err != nil || len(planned) != 2 ||
		planned[0].TargetRevision != ep2.RevisionID.String() || planned[1].TargetRevision != ep1.RevisionID.String() {
		t.Fatalf("expected newest-first [ep2, ep1], got %+v err=%v", planned, err)
	}

	out1, err := synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, leaseTestJob(t, st, planned[1]), cfgHash, nowUS, nil)
	if err != nil || out1.Digest == nil || out1.Digest.Status != model.DigestStatusLLMEnriched || out1.Digest.SchemaVersion != 2 {
		t.Fatalf("unexpected ep1 digest: out=%+v err=%v", out1, err)
	}
	out2, err := synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, leaseTestJob(t, st, planned[0]), cfgHash, nowUS+1_000, nil)
	if err != nil || !sawEpisodeSummaryPrompt.Load() ||
		out2.Digest == nil || out2.Digest.Application.OutcomeScore == nil || *out2.Digest.Application.OutcomeScore != 92 {
		t.Fatalf("unexpected ep2 outcome: out=%+v prompt=%v err=%v", out2, sawEpisodeSummaryPrompt.Load(), err)
	}
	if len(out2.Digest.Application.Candidates) != 1 ||
		out2.Digest.Application.Candidates[0].AtomPayload.Draft.Kind != model.AtomKindConstraint {
		t.Fatalf("expected 1 constraint atom candidate, got %+v", out2.Digest.Application.Candidates)
	}
	gotRefs := out2.Digest.Application.Candidates[0].AtomPayload.Draft.EvidenceRefs
	if len(gotRefs) != 2 || !slices.Contains(gotRefs, ep2Obs0.String()) || !slices.Contains(gotRefs, ep2Obs2.String()) {
		t.Fatalf("expected grounded refs [%s, %s], got %v", ep2Obs0, ep2Obs2, gotRefs)
	}
	if out2.Successor == nil || out2.Successor.RevisionGeneration != 2 ||
		len(out2.Successor.OpenLoops) != 1 || out2.Successor.OpenLoops[0] != "Next step: Wire scheduler lane 4" {
		t.Fatalf("unexpected ep2 successor: %+v", out2.Successor)
	}

	mu.Lock()
	ep2Input := capturedInputs[1]
	mu.Unlock()
	priorBytes, _ := json.Marshal(ep2Input.PriorContext)
	if ep2Input.RepositoryName == nil || *ep2Input.RepositoryName != "evertrace-go" ||
		ep2Input.PriorContext == nil || ep2Input.PriorContext.PreviousEpisodeLabel == nil ||
		*ep2Input.PriorContext.PreviousEpisodeLabel != "SQLite WAL Setup" ||
		ep2Input.PriorContext.PreviousKeyInsight == nil || !strings.Contains(*ep2Input.PriorContext.PreviousKeyInsight, "touched artifacts") ||
		len(ep2Input.PriorContext.TrailingTurns) == 0 || len(priorBytes) > synthesis.PriorContextMaxBytes+256 ||
		ep2Input.TouchedArtifacts == nil || len(ep2Input.TouchedArtifacts.EditedPaths) != 2 ||
		len(ep2Input.TouchedArtifacts.VerificationCommands) != 1 {
		t.Fatalf("unexpected ep2Input: %+v (priorBytes=%d)", ep2Input, len(priorBytes))
	}
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		if docs, fts, ok, err := rx.CheckFTSParity(); err != nil || !ok || docs < 4 {
			t.Fatalf("FTS parity check failed: docs=%d fts=%d ok=%v err=%v", docs, fts, ok, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestFailureAuditRetryPolicyAndConcurrentExecutionRace(t *testing.T) {
	st, ctx := openTestStore(t), context.Background()
	repoID, wtID, taskID, wsID := model.NewRepositoryID(), model.NewWorktreeID(), model.NewTaskID(), model.NewWorkstreamID()

	var epA, epB model.WorkEpisode
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		a1 := seedRecord(t, tx, "sess-race-a", "inst-a", 1, 10_000_000, repoID, wtID, model.ObservationRoleMessage,
			codexUserJSON("Investigate deadlock in worker pool semaphore under high load and verify the fix with go test -race"), "", nil)
		a2 := seedRecord(t, tx, "sess-race-a", "inst-a", 2, 10_500_000, repoID, wtID, model.ObservationRoleOther,
			codexToolCallJSON("run_command", `{"command":"go test -race ./..."}`), `{"source_role":"tool","content_trust":"observed"}`, nil)
		a3 := seedRecord(t, tx, "sess-race-a", "inst-a", 3, 11_000_000, repoID, wtID, model.ObservationRoleOther,
			codexToolOutJSON("exit_code=0 race test passed cleanly"), `{"source_role":"tool","content_trust":"observed"}`, nil)
		epA = seedClosedEpisode(t, tx, "sess-race-a", taskID, wsID, repoID, wtID, 10,
			"Fix Semaphore", "Resolve semaphore deadlock", nil, []model.SourceObservationID{a1, a2, a3}, 12_000_000)

		b1 := seedRecord(t, tx, "sess-race-b", "inst-b", 1, 20_000_000, repoID, wtID, model.ObservationRoleMessage,
			codexUserJSON("Optimize SQ8 arena scan loop with bounds check elimination and run full benchmark suite"), "", nil)
		b2 := seedRecord(t, tx, "sess-race-b", "inst-b", 2, 20_500_000, repoID, wtID, model.ObservationRoleOther,
			codexToolCallJSON("run_command", `{"command":"go test -bench=SQ8 ./internal/vector"}`),
			`{"source_role":"tool","content_trust":"observed"}`, nil)
		b3 := seedRecord(t, tx, "sess-race-b", "inst-b", 3, 21_000_000, repoID, wtID, model.ObservationRoleOther,
			codexToolOutJSON("exit_code=0 bench improved 2x"), `{"source_role":"tool","content_trust":"observed"}`, nil)
		epB = seedClosedEpisode(t, tx, "sess-race-b", taskID, wsID, repoID, wtID, 20,
			"Optimize Vector", "Eliminate bounds checks in SQ8 dot", nil, []model.SourceObservationID{b1, b2, b3}, 22_000_000)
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
		writeChatJSON(w, validSummaryResponseJSON(), 200, 60)
	})
	cfgHash, nowUS := [32]byte{0x33}, int64(50_000_000)

	jobs, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, 5*time.Minute, nowUS, 8)
	if err != nil || len(jobs) != 2 {
		t.Fatalf("expected 2 jobs, got %d err=%v", len(jobs), err)
	}
	var jobA, jobB store.Job
	for _, j := range jobs {
		if j.TargetRevision == epA.RevisionID.String() {
			jobA = j
		} else if j.TargetRevision == epB.RevisionID.String() {
			jobB = j
		}
	}
	failOut, err := synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, leaseTestJob(t, st, jobA), cfgHash, nowUS, nil)
	if err != nil || failOut.Job.State != "failed" || failOut.TerminalReason != "source_unavailable" || failOut.Job.BackoffUntilUS == nil {
		t.Fatalf("expected failed/source_unavailable with backoff, got out=%+v err=%v", failOut, err)
	}

	var retries []store.Job
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		retries, err = synthesis.RetryFailedJobs(rx, cfg.Llm, cfgHash, 5*time.Minute, *failOut.Job.BackoffUntilUS+1, 4)
		return err
	}); err != nil || len(retries) != 1 || retries[0].Attempt != 2 || retries[0].State != "queued" {
		t.Fatalf("expected 1 retry with attempt=2, got %+v err=%v", retries, err)
	}

	var wg sync.WaitGroup
	errs := make([]error, 2)
	outs := make([]synthesis.ExecuteOutcome, 2)
	for i, j := range []store.Job{leaseTestJob(t, st, retries[0]), leaseTestJob(t, st, jobB)} {
		wg.Add(1)
		go func(slot int, job store.Job) {
			defer wg.Done()
			outs[slot], errs[slot] = synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, job, cfgHash, nowUS+60_000_000, nil)
		}(i, j)
	}
	wg.Wait()
	for i := range errs {
		if errs[i] != nil || outs[i].Digest == nil || outs[i].Job.State != "succeeded" {
			t.Fatalf("concurrent ExecuteJob[%d] failed: out=%+v err=%v", i, outs[i], errs[i])
		}
	}
}

func TestFullPipelineSegmentToSynthesisAndFingerprintIdempotency(t *testing.T) {
	st, ctx := openTestStore(t), context.Background()
	repoID, wtID, nowUS := model.NewRepositoryID(), model.NewWorktreeID(), int64(100_000_000)

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID: repoID.String(), RepositoryRevision: 1, ObjectFormat: "sha1",
			CommonDirDev: 1, CommonDirIno: 2, CurrentPath: "/home/dev/evertrace-e2e", RecordedAtUS: 1_000_000, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		seedRecord(t, tx, "sess-full-pipe", "inst-fp", 1, 10_000_000, repoID, wtID, model.ObservationRoleMessage,
			codexUserJSON("Implement session segmentation and 5-step single-hop synthesis in internal/pipeline and verify with race tests"), "", nil)
		seedRecord(t, tx, "sess-full-pipe", "inst-fp", 2, 11_000_000, repoID, wtID, model.ObservationRoleOther,
			codexToolCallJSON("edit_file", `{"path":"internal/pipeline/segment/segment.go"}`),
			`{"source_role":"tool","content_trust":"observed"}`, nil)
		seedRecord(t, tx, "sess-full-pipe", "inst-fp", 3, 12_000_000, repoID, wtID, model.ObservationRoleOther,
			codexToolCallJSON("run_command", `{"command":"go test -race ./internal/pipeline/..."}`),
			`{"source_role":"tool","content_trust":"observed"}`, nil)
		seedRecord(t, tx, "sess-full-pipe", "inst-fp", 4, 13_000_000, repoID, wtID, model.ObservationRoleOther,
			codexToolOutJSON("exit_code=0 ok evertrace/memory/pipeline/segment ok evertrace/memory/pipeline/synthesis"),
			`{"source_role":"tool","content_trust":"observed"}`, nil)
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
			writeChatJSON(w, `{"segments":[{"end_msg_idx":2,"phase_kind":"implement","phase_label":"Pipeline v2",`+
				`"local_goal":"Implement segment and synthesis"}],"tail_start_msg_idx":2}`, 120, 40)
		case llm.PromptEpisodeSummary:
			synCalls.Add(1)
			writeChatJSON(w, validSummaryResponseJSON(), 280, 90)
		default:
			http.Error(w, "unexpected prompt", http.StatusBadRequest)
		}
	})
	cfgHash := [32]byte{0x55}

	segJobs, err := segment.PlanJobs(ctx, st, nil, cfg, nil, cfgHash, nowUS, 4, true, nil)
	if err != nil || len(segJobs) != 1 {
		t.Fatalf("segment.PlanJobs: jobs=%d err=%v", len(segJobs), err)
	}
	if segOut, err := segment.ExecuteJob(ctx, st, client, nil, nil, cfg, leaseTestJob(t, st, segJobs[0]), cfgHash, nowUS, nil); err != nil ||
		len(segOut.Episodes) != 1 || segCalls.Load() != 1 {
		t.Fatalf("segment.ExecuteJob: out=%+v err=%v calls=%d", segOut, err, segCalls.Load())
	}

	synJobs, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, 5*time.Minute, nowUS+1000, 4)
	if err != nil || len(synJobs) != 1 {
		t.Fatalf("synthesis.PlanJobs: jobs=%d err=%v", len(synJobs), err)
	}
	synOut, err := synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, leaseTestJob(t, st, synJobs[0]), cfgHash, nowUS+2000, nil)
	if err != nil || synOut.Digest == nil || synOut.Successor == nil || synCalls.Load() != 1 ||
		synOut.Digest.SchemaVersion != synthesis.SingleHopSchemaVersion ||
		synOut.Successor.SemanticWatermark != synOut.Successor.SourceWatermark {
		t.Fatalf("synthesis.ExecuteJob: out=%+v err=%v calls=%d", synOut, err, synCalls.Load())
	}
	if synJobs2, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, 5*time.Minute, nowUS+3000, 4); err != nil || len(synJobs2) != 0 {
		t.Fatalf("expected 0 jobs after synthesis caught up, got %d err=%v", len(synJobs2), err)
	}
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		if docs, fts, ok, err := rx.CheckFTSParity(); err != nil || !ok || docs < 3 {
			t.Fatalf("FTS parity check failed: docs=%d fts=%d ok=%v err=%v", docs, fts, ok, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSemanticDigestSearchDocLifecycleAndDefaultSearchHit(t *testing.T) {
	st, ctx := openTestStore(t), context.Background()
	repoID, wtID, taskID, wsID := model.NewRepositoryID(), model.NewWorktreeID(), model.NewTaskID(), model.NewWorkstreamID()

	var llmEp, microEp model.WorkEpisode
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID: repoID.String(), RepositoryRevision: 1, ObjectFormat: "sha1",
			CommonDirDev: 1, CommonDirIno: 2, CurrentPath: "/home/dev/evertrace-digest-search",
			RecordedAtUS: 1_000_000, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		o1 := seedRecord(t, tx, "sess-dig-llm", "inst-dig", 1, 10_000_000, repoID, wtID, model.ObservationRoleMessage,
			codexUserJSON("训练脚本跑到第 12 步显存爆了，需要定位 CUDA OOM 原因并调整梯度累积步数"), "", nil)
		o2 := seedRecord(t, tx, "sess-dig-llm", "inst-dig", 2, 11_000_000, repoID, wtID, model.ObservationRoleOther,
			codexToolCallJSON("run_command", `{"command":"python train.py --grad-accum 4"}`),
			`{"source_role":"tool","content_trust":"observed"}`, nil)
		o3 := seedRecord(t, tx, "sess-dig-llm", "inst-dig", 3, 12_000_000, repoID, wtID, model.ObservationRoleOther,
			codexToolOutJSON("exit_code=0 peak_vram=18.2GB PASS"), `{"source_role":"tool","content_trust":"observed"}`, nil)
		llmEp = seedClosedEpisode(t, tx, "sess-dig-llm", taskID, wsID, repoID, wtID, 10,
			"Fix CUDA OOM", "Resolve training GPU memory spike", []string{"train.py"},
			[]model.SourceObservationID{o1, o2, o3}, 12_000_000)

		m1 := seedRecord(t, tx, "sess-dig-micro", "inst-dig", 4, 20_000_000, repoID, wtID,
			model.ObservationRoleMessage, codexUserJSON("ok"), "", nil)
		m2 := seedRecord(t, tx, "sess-dig-micro", "inst-dig", 5, 21_000_000, repoID, wtID,
			model.ObservationRoleMessage, codexAgentJSON("done"), "", nil)
		microEp = seedClosedEpisode(t, tx, "sess-dig-micro", taskID, wsID, repoID, wtID, 20,
			"Quick Check", "micro_digest_canary_token", nil, []model.SourceObservationID{m1, m2}, 21_000_000)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
		writeChatJSON(w, `{
			"approach":"1. 开启梯度累积后峰值显存降到 18.2GB。",
			"key_insight":"第 12 步显存爆了由 batch_size 过大导致，改为 grad_accum=4 后稳定通过。",
			"outcome_score":91,"has_exploration":false,"has_user_correction":false,
			"decision_delta":[{"label":"显存优化","value":"使用 grad_accum=4 避免显存爆了","evidence_indices":[0,2]}],
			"failed_routes":[{"label":"大 batch","value":"step 12 触发 CUDA OOM 显存爆了","evidence_indices":[0]}],
			"outcome_delta":[{"label":"VRAM","value":"peak_vram=18.2GB PASS","evidence_indices":[2]}],
			"open_loops":[],"resolved_items":[],
			"progress_delta":[{"label":"修复","value":"解决显存爆了问题","evidence_indices":[0]}],
			"omissions":[],"completeness":"complete","atoms":[]
		}`, 320, 120)
	})
	cfgHash, nowUS := [32]byte{0x77}, int64(30_000_000)

	jobs, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, 5*time.Minute, nowUS, 8)
	if err != nil || len(jobs) != 2 {
		t.Fatalf("PlanJobs expected 2 jobs, got %d err=%v", len(jobs), err)
	}
	var llmDigestID, microDigestID string
	for _, j := range jobs {
		out, err := synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, leaseTestJob(t, st, j), cfgHash, nowUS, nil)
		if err != nil || out.Digest == nil {
			t.Fatalf("ExecuteJob(%s) failed: out=%+v err=%v", j.TargetRevision, out, err)
		}
		if j.TargetRevision == llmEp.RevisionID.String() {
			llmDigestID = out.Digest.SemanticDigestID.String()
		} else if j.TargetRevision == microEp.RevisionID.String() {
			microDigestID = out.Digest.SemanticDigestID.String()
		}
	}
	if llmDigestID == "" || microDigestID == "" {
		t.Fatalf("expected both llm (%q) and micro (%q) digests synthesized", llmDigestID, microDigestID)
	}

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		for label, id := range map[string]string{"llm": llmDigestID, "micro": microDigestID} {
			doc, err := rx.GetSearchDoc(id)
			if err != nil || doc == nil {
				t.Fatalf("%s semantic_digest search_doc missing: id=%s err=%v", label, id, err)
			}
			if doc.ObjectKind == nil || *doc.ObjectKind != "semantic_digest" ||
				doc.Currentness == nil || *doc.Currentness != "current" ||
				doc.Lifecycle == nil || *doc.Lifecycle != "active" ||
				doc.Epistemic == nil || *doc.Epistemic != "derived" ||
				doc.Authority == nil || *doc.Authority != "agent_inferred" ||
				doc.SourceKind == nil || *doc.SourceKind != "object_projection" ||
				doc.TimeDomain != "event_time" || doc.EventTimeUS != nowUS {
				t.Fatalf("%s search_doc metadata mismatch: %+v", label, doc)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	key, err := security.LoadOrCreateDeviceKey(filepath.Join(t.TempDir(), "keys"))
	if err != nil {
		t.Fatalf("load device key: %v", err)
	}
	searchCfg := config.DefaultConfig()
	searchCfg.Search.FastCandidateLimit = 10
	svc := &search.Service{Store: st, Config: &searchCfg, DeviceKey: key}

	for _, tc := range []struct{ query, wantID string }{
		{"显存爆了", llmDigestID},
		{"source:agent_inferred 显存爆了", llmDigestID},
		{"micro_digest_canary_token", microDigestID},
	} {
		res, err := svc.Search(ctx, search.SearchRequest{
			RequestID: model.NewRequestID().String(), Workspace: repoID.String(), Input: tc.query,
		})
		if err != nil || res.Status != search.StatusOk {
			t.Fatalf("search %q failed: status=%q err=%v warnings=%v", tc.query, res.Status, err, res.Warnings)
		}
		found := false
		for _, it := range res.Items {
			if it.Kind == "semantic_digest" && (it.ObjectRef == tc.wantID || it.ObjectRevisionRef == tc.wantID) {
				found = true
			}
		}
		if !found {
			t.Fatalf("search %q did not return semantic_digest %s; got items=%+v", tc.query, tc.wantID, res.Items)
		}
	}
}

func TestExecuteJobNoSelfBudgetStarvation(t *testing.T) {
	ctx := context.Background()
	nowUS := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC).UnixMicro()
	cfgHash := [32]byte{0x32}

	t.Run("SingleLeasedJobExecutesWithExactBudget", func(t *testing.T) {
		st := openTestStore(t)
		seedRichEpisode(t, st, "sess-no-starve", "inst-quota",
			"Investigate and fix the daily LLM quota self-starvation regression in synthesis execution",
			"Fix quota exclusion", "Exclude leased job own reservation", "internal/store/jobs_quota.go", nowUS)

		var httpCalls atomic.Int32
		client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
			httpCalls.Add(1)
			writeChatJSON(w, validSummaryResponseJSON(), 250, 120)
		})
		cfg.Llm.UnlimitedTokenBudget, cfg.Llm.DailyCallBudget = false, 1
		cfg.Llm.DailyInputTokenBudget, cfg.Llm.DailyOutputTokenBudget = 100_000, 8_192
		if d, ok := config.DurationFromSeconds(60); ok {
			cfg.Llm.DailyWallTimeBudget = d
		}

		jobs, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, time.Minute, nowUS, 8)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("PlanJobs failed: jobs=%d err=%v", len(jobs), err)
		}
		leased := leaseJobAt(t, st, jobs[0], 0, nowUS+int64(time.Minute/time.Microsecond))
		out, err := synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, leased, cfgHash, nowUS, nil)
		if err != nil || out.TerminalReason != "completed" || out.Job.State != "succeeded" || out.Digest == nil || httpCalls.Load() != 1 {
			t.Fatalf("single leased job mismatch: out=%+v calls=%d err=%v", out, httpCalls.Load(), err)
		}
	})

	t.Run("SecondConcurrentLeasedJobIsCounted", func(t *testing.T) {
		st := openTestStore(t)
		seedRichEpisode(t, st, "sess-peer-counted", "inst-quota",
			"Investigate and fix the daily LLM quota self-starvation regression in synthesis execution",
			"Fix quota exclusion", "Exclude leased job own reservation", "internal/store/jobs_quota.go", nowUS)

		var httpCalls atomic.Int32
		client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
			httpCalls.Add(1)
			http.Error(w, "must not call LLM when concurrent peer already holds the daily budget", http.StatusInternalServerError)
		})
		cfg.Llm.UnlimitedTokenBudget, cfg.Llm.DailyCallBudget = false, 1
		cfg.Llm.DailyInputTokenBudget, cfg.Llm.DailyOutputTokenBudget = 100_000, 8_192

		jobs, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, time.Minute, nowUS, 8)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("PlanJobs failed: jobs=%d err=%v", len(jobs), err)
		}
		leaseUntil := nowUS + int64(time.Minute/time.Microsecond)
		leased := leaseJobAt(t, st, jobs[0], 0, leaseUntil)
		peerModel := cfg.Llm.Model
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			return tx.UpsertJob(store.Job{
				JobID: model.NewJobID().String(), IdempotencyKey: "syn:concurrent-peer", Kind: synthesis.JobKind,
				TargetRevision: "rev:concurrent-peer", TargetWatermark: 1, TargetGeneration: 1,
				AlgorithmRevision: synthesis.JobKind, ModelID: &peerModel, State: "leased", Attempt: 1,
				LeaseUntilUS: &leaseUntil,
				BudgetJSON:   `{"max_input_tokens":100000,"max_output_tokens":8192,"max_calls":1,"max_wall_time_ms":60000}`,
				OccurredAtUS: nowUS,
			})
		}); err != nil {
			t.Fatalf("persist concurrent peer: %v", err)
		}

		out, err := synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, leased, cfgHash, nowUS, nil)
		if err != nil || out.TerminalReason != "budget_exhausted" || out.Job.State != "failed" || httpCalls.Load() != 0 {
			t.Fatalf("concurrent peer budget mismatch: out=%+v calls=%d err=%v", out, httpCalls.Load(), err)
		}
	})
}

func TestExecuteJob_ContextCancelTimeoutAndStaleAttemptFencing(t *testing.T) {
	ctx, nowUS, cfgHash := context.Background(), int64(250_000_000), [32]byte{0x55}
	seedB55 := func(t *testing.T, st *store.Store, sess string) model.WorkEpisode {
		return seedRichEpisode(t, st, sess, "inst-b55",
			"Investigate synthesis cancel, timeout, and stale attempt fencing invariants",
			"Verify cancel/timeout/fencing", "Preserve context errors and fence stale attempts",
			"internal/pipeline/synthesis/synthesis.go", nowUS)
	}

	for _, tc := range []struct {
		name    string
		sess    string
		wantErr error
	}{
		{"MidHTTPCancelReturnsContextCanceledNotBaseConflict", "sess-cancel", context.Canceled},
		{"MidHTTPDeadlineExceededReturnsDeadlineExceededNotBaseConflict", "sess-timeout", context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := openTestStore(t)
			seedB55(t, st, tc.sess)
			reqStarted, unblock := make(chan struct{}), make(chan struct{})
			client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
				if errors.Is(tc.wantErr, context.Canceled) {
					close(reqStarted)
				}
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
			leased := leaseJobAt(t, st, jobs[0], 2, nowUS+int64(time.Minute/time.Microsecond))

			callCtx := ctx
			if errors.Is(tc.wantErr, context.Canceled) {
				var cancel context.CancelFunc
				callCtx, cancel = context.WithCancel(ctx)
				go func() {
					<-reqStarted
					cancel()
				}()
			} else {
				var cancel context.CancelFunc
				callCtx, cancel = context.WithTimeout(ctx, 250*time.Millisecond)
				defer cancel()
			}
			_, err = synthesis.ExecuteJob(callCtx, st, client, nil, nil, cfg, leased, cfgHash, nowUS, nil)
			if !errors.Is(err, tc.wantErr) || errors.Is(err, synthesis.ErrBaseConflict) {
				t.Fatalf("expected raw %v without ErrBaseConflict, got %v", tc.wantErr, err)
			}
		})
	}

	t.Run("StaleAttemptCannotOverwriteReclaimedLiveJob", func(t *testing.T) {
		st := openTestStore(t)
		ep := seedB55(t, st, "sess-stale-fence")

		var liveWorkerB store.Job
		client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
			if err := st.WithWriteTx(ctx, func(tx *store.Tx) error { return tx.UpsertJob(liveWorkerB) }); err != nil {
				t.Errorf("seed liveWorkerB: %v", err)
			}
			writeChatJSON(w, validSummaryResponseJSON(), 200, 80)
		})
		jobs, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, time.Minute, nowUS, 4)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("PlanJobs: len=%d err=%v", len(jobs), err)
		}
		workerA := leaseJobAt(t, st, jobs[0], 2, nowUS+int64(time.Minute/time.Microsecond))
		leaseB := nowUS + int64(2*time.Minute/time.Microsecond)
		liveWorkerB = workerA
		liveWorkerB.Attempt, liveWorkerB.LeaseUntilUS = 4, &leaseB

		if _, err = synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, workerA, cfgHash, nowUS, nil); !errors.Is(err, synthesis.ErrBaseConflict) {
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
			stmt, _, err := rx.Conn().Prepare(`SELECT COUNT(*) FROM semantic_digests WHERE episode_id = ?`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			stmt.BindText(1, ep.EpisodeID.String())
			if stmt.Step() && stmt.ColumnInt64(0) != 0 {
				t.Fatalf("stale worker A must commit 0 digests, got %d", stmt.ColumnInt64(0))
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})
}

func TestExecuteJob_TerminalAndRetryUpdatedSeqAdvancesPastClaimSeq(t *testing.T) {
	ctx, nowUS, cfgHash := context.Background(), int64(260_000_000), [32]byte{0x56}

	claimAndReload := func(t *testing.T, st *store.Store, job store.Job) store.Job {
		t.Helper()
		leaseUntil := nowUS + int64(time.Minute/time.Microsecond)
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			j := job
			j.State, j.LeaseUntilUS, j.UpdatedSeq = "leased", &leaseUntil, tx.Seq()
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
		}); err != nil || claimed.UpdatedSeq <= 0 {
			t.Fatalf("reload claimed job: seq=%d err=%v", claimed.UpdatedSeq, err)
		}
		return claimed
	}

	t.Run("SucceededMainCommit", func(t *testing.T) {
		st := openTestStore(t)
		seedRichEpisode(t, st, "sess-synth-seq-ok", "inst-seq",
			"Verify synthesis terminal job updated_seq advances past claim sequence",
			"Check seq", "Stamp terminal job updated_seq cleanly", "internal/pipeline/synthesis/synthesis.go", nowUS)
		client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
			writeChatJSON(w, validSummaryResponseJSON(), 180, 60)
		})
		jobs, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, time.Minute, nowUS, 4)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("PlanJobs: len=%d err=%v", len(jobs), err)
		}
		claimed := claimAndReload(t, st, jobs[0])
		out, err := synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, claimed, cfgHash, nowUS, nil)
		if err != nil || out.Job.State != "succeeded" || out.Job.UpdatedSeq <= claimed.UpdatedSeq {
			t.Fatalf("ExecuteJob seq mismatch: out=%+v claimedSeq=%d err=%v", out.Job, claimed.UpdatedSeq, err)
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
					UNION ALL SELECT COALESCE(MAX(updated_seq), 0) AS seq FROM derivation_runs
					UNION ALL SELECT COALESCE(MAX(updated_seq), 0) AS seq FROM work_episodes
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
		seedRichEpisode(t, st, "sess-synth-seq-fail", "inst-seq",
			"Verify synthesis terminal job updated_seq advances past claim sequence",
			"Check seq", "Stamp terminal job updated_seq cleanly", "internal/pipeline/synthesis/synthesis.go", nowUS)
		client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "upstream 503", http.StatusServiceUnavailable)
		})
		jobs, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, time.Minute, nowUS, 4)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("PlanJobs: len=%d err=%v", len(jobs), err)
		}
		claimed := claimAndReload(t, st, jobs[0])
		failOut, err := synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, claimed, cfgHash, nowUS, nil)
		if err != nil || failOut.Job.State != "failed" || failOut.Job.UpdatedSeq <= claimed.UpdatedSeq {
			t.Fatalf("failed job seq mismatch: out=%+v claimedSeq=%d err=%v", failOut.Job, claimed.UpdatedSeq, err)
		}

		var retries []store.Job
		if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			got, err := rx.GetJob(claimed.JobID)
			if err != nil || got.UpdatedSeq != failOut.Job.UpdatedSeq {
				t.Fatalf("DB failed updated_seq=%v != out=%d err=%v", got, failOut.Job.UpdatedSeq, err)
			}
			retries, err = synthesis.RetryFailedJobs(rx, cfg.Llm, cfgHash, time.Minute, *failOut.Job.BackoffUntilUS+1, 4)
			return err
		}); err != nil || len(retries) != 1 || retries[0].UpdatedSeq != 0 {
			t.Fatalf("RetryFailedJobs must reset UpdatedSeq=0, got %+v err=%v", retries, err)
		}
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error { return tx.UpsertJob(retries[0]) }); err != nil {
			t.Fatal(err)
		}
		if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			if got, err := rx.GetJob(claimed.JobID); err != nil || got.UpdatedSeq <= failOut.Job.UpdatedSeq {
				t.Fatalf("retried job updated_seq=%v must advance past failed_seq=%d err=%v", got, failOut.Job.UpdatedSeq, err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("MicroEpisodeAndEmptyTrajectoryAdvanceSeq", func(t *testing.T) {
		st := openTestStore(t)
		repoID, wtID, taskID, wsID := model.NewRepositoryID(), model.NewWorktreeID(), model.NewTaskID(), model.NewWorkstreamID()
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			o1 := seedRecord(t, tx, "sess-synth-micro", "inst-m", 1, nowUS-5_000_000, repoID, wtID,
				model.ObservationRoleMessage, codexUserJSON("ok"), "", nil)
			seedClosedEpisode(t, tx, "sess-synth-micro", taskID, wsID, repoID, wtID, 10,
				"Micro", "Short note", nil, []model.SourceObservationID{o1}, nowUS-5_000_000)
			missingObs := model.SourceObservationID("obs:0000000000000000000000000000000000000000000000000000000000000099")
			seedClosedEpisode(t, tx, "sess-synth-empty", taskID, wsID, repoID, wtID, 11,
				"Empty", "Missing obs", nil, []model.SourceObservationID{missingObs}, nowUS-4_000_000)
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
			out, err := synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, claimed, cfgHash, nowUS, nil)
			if err != nil || out.Job.UpdatedSeq <= claimed.UpdatedSeq {
				t.Fatalf("job %s (%s) seq mismatch: outSeq=%d claimedSeq=%d err=%v",
					job.JobID, out.TerminalReason, out.Job.UpdatedSeq, claimed.UpdatedSeq, err)
			}
			if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
				if got, err := rx.GetJob(claimed.JobID); err != nil || got.UpdatedSeq != out.Job.UpdatedSeq {
					t.Fatalf("DB updated_seq=%v != out=%d err=%v", got, out.Job.UpdatedSeq, err)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}
	})
}
