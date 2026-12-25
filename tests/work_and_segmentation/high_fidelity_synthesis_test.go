//go:build linux

package work_and_segmentation_test

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/segment"
	"evertrace/internal/pipeline/synthesis"
	"evertrace/internal/store"
	"evertrace/internal/testkit"
)

func seedClosedEpisodeRow(
	t *testing.T,
	tx *store.Tx,
	sessionID string,
	taskID model.TaskID,
	wsID model.WorkstreamID,
	repoID model.RepositoryID,
	wtID model.WorktreeID,
	wm uint64,
	label, goal string,
	obsRefs []model.SourceObservationID,
	occurredUS int64,
) model.WorkEpisode {
	t.Helper()
	sorted := append([]model.SourceObservationID(nil), obsRefs...)
	slices.Sort(sorted)
	ep := model.WorkEpisode{
		EpisodeID:             model.NewWorkEpisodeID(),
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
			PrimaryTargets:          codec.NonNilSlice[string]{},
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
		t.Fatalf("seedClosedEpisodeRow validate: %v", err)
	}
	raw, err := codec.MarshalCanonical(ep)
	if err != nil {
		t.Fatalf("MarshalCanonical episode: %v", err)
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
		t.Fatalf("UpsertWorkEpisode: %v", err)
	}
	return ep
}

func TestSingleHopV2SynthesisMicroSkipAgentOnlyCap59AndEvidenceGrounding(t *testing.T) {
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
	taskID := model.NewTaskID()
	wsID := model.NewWorkstreamID()
	nowUS := time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC).UnixMicro()
	var cfgHash [32]byte
	cfgHash[0] = 0x55

	// 1. Micro-episode (< 120 B, <= 2 msgs, 0 tool calls) MUST commit deterministically with ZERO LLM calls!
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		o1 := insertSourceRec(t, tx, model.EvidenceSourceCodexSessionJSONL, "sess-micro", "inst-m", "r1",
			1, 1000, 1000, &repoID, &wtID, model.ObservationRoleMessage, codexUserJSON("hi"), nil, nil)
		o2 := insertSourceRec(t, tx, model.EvidenceSourceCodexSessionJSONL, "sess-micro", "inst-m", "r1",
			2, 2000, 2000, &repoID, &wtID, model.ObservationRoleMessage, codexAgentJSON("hello"), i64Ptr(2), nil)
		seedClosedEpisodeRow(t, tx, "sess-micro", taskID, wsID, repoID, wtID, 10, "Greet", "Quick greeting",
			[]model.SourceObservationID{o1, o2}, 3000)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	stub := testkit.NewProviderStub(t) // empty queue -> any HTTP call fails with 500
	client, cfg := newStubLLMClient(t, stub.URL())

	jobs, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, time.Minute, nowUS, 8)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("PlanJobs micro: len=%d err=%v", len(jobs), err)
	}
	microJob := jobs[0]
	microJob.State = "leased"
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error { return tx.UpsertJob(microJob) }); err != nil {
		t.Fatal(err)
	}
	microOut, err := synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, microJob, cfgHash, time.Minute, nowUS, nil)
	if err != nil {
		t.Fatalf("ExecuteJob micro: %v", err)
	}
	if !microOut.DeterministicMicro || stub.RequestCount() != 0 {
		t.Fatalf("micro-episode must skip LLM completely: deterministic=%v calls=%d", microOut.DeterministicMicro, stub.RequestCount())
	}
	if microOut.Digest == nil || microOut.Digest.Status != model.DigestStatusDeterministicOnly || microOut.Successor.SemanticWatermark != 10 {
		t.Fatalf("micro-episode digest/watermark mismatch: %+v", microOut)
	}

	// 2. Agent-only non-micro episode (> 120 B, 0 tool results, 1 user turn):
	//    LLM claims outcome_score=95 + fabricated toolchain constraint + invalid evidence_index 999.
	//    Go v2 MUST cap outcome_score to AGENT_ONLY_MAX_OUTCOME_SCORE=59, sanitize constraint,
	//    and ground evidence_indices strictly against allowed obs: refs!
	var agentObs0, agentObs1 model.SourceObservationID
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		agentObs0 = insertSourceRec(t, tx, model.EvidenceSourceCodexSessionJSONL, "sess-agent-only", "inst-ao", "r1",
			1, 10_000, 10_000, &repoID, &wtID, model.ObservationRoleMessage,
			codexUserJSON("Please refactor the retry loop so 429 responses honor Retry-After and do not spin."), nil, nil)
		agentObs1 = insertSourceRec(t, tx, model.EvidenceSourceCodexSessionJSONL, "sess-agent-only", "inst-ao", "r1",
			2, 20_000, 20_000, &repoID, &wtID, model.ObservationRoleMessage,
			codexAgentJSON("Done! I refactored the retry loop and verified everything passes perfectly with zero issues."), i64Ptr(2), nil)
		seedClosedEpisodeRow(t, tx, "sess-agent-only", taskID, wsID, repoID, wtID, 20, "Refactor retry", "Honor Retry-After",
			[]model.SourceObservationID{agentObs0, agentObs1}, 30_000)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	badAppBytes, err := codec.MarshalCanonical(model.ApplicabilityConstraint(model.ConstraintEq(model.FieldToolchain, model.TextValue("rust"))))
	if err != nil {
		t.Fatalf("marshal bad applicability: %v", err)
	}
	synthRespJSON := fmt.Sprintf(`{
		"approach": "Refactored retry loop to check Retry-After header.",
		"key_insight": "Honor Retry-After on HTTP 429 responses.",
		"outcome_score": 95,
		"has_exploration": true,
		"has_user_correction": true,
		"decision_delta": [{"label":"HTTP 429 backoff","value":"Parse Retry-After header","evidence_indices":[0, 999]}],
		"completeness": "complete",
		"atoms": [
			{
				"atom_kind": "constraint",
				"value": {"subject":"HTTP 429 retry","predicate":"must respect Retry-After","text":"Always honor Retry-After header on 429 responses before retrying."},
				"applicability_expr": %s,
				"evidence_indices": [0, 999]
			}
		]
	}`, string(badAppBytes))
	stub.Enqueue(testkit.OpenAIChatResponse(synthRespJSON, 800, 220, 0))

	jobs2, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, time.Minute, nowUS, 8)
	if err != nil || len(jobs2) != 1 {
		t.Fatalf("PlanJobs agent-only: len=%d err=%v", len(jobs2), err)
	}
	aoJob := jobs2[0]
	aoJob.State = "leased"
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error { return tx.UpsertJob(aoJob) }); err != nil {
		t.Fatal(err)
	}
	aoOut, err := synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, aoJob, cfgHash, time.Minute, nowUS, nil)
	if err != nil {
		t.Fatalf("ExecuteJob agent-only: %v", err)
	}
	if aoOut.Digest == nil || aoOut.Digest.SchemaVersion != synthesis.SingleHopSchemaVersion {
		t.Fatalf("expected v2 single-hop digest, got %+v", aoOut.Digest)
	}
	if aoOut.Digest.Application.OutcomeScore == nil || *aoOut.Digest.Application.OutcomeScore != synthesis.AgentOnlyMaxOutcomeScore {
		t.Fatalf("agent-only outcome_score = %v, want capped %d", aoOut.Digest.Application.OutcomeScore, synthesis.AgentOnlyMaxOutcomeScore)
	}
	if aoOut.Digest.Application.HasUserCorrection == nil || *aoOut.Digest.Application.HasUserCorrection {
		t.Fatalf("has_user_correction must be false with only 1 user turn, got %v", aoOut.Digest.Application.HasUserCorrection)
	}
	if len(aoOut.Digest.Application.DecisionDelta) != 1 || len(aoOut.Digest.Application.DecisionDelta[0].DirectRefs) != 1 ||
		aoOut.Digest.Application.DecisionDelta[0].DirectRefs[0] != agentObs0.String() {
		t.Fatalf("evidence_indices whitelist grounding failed: %+v", aoOut.Digest.Application.DecisionDelta)
	}
	if len(aoOut.Digest.Application.Candidates) != 1 || aoOut.Digest.Application.Candidates[0].AtomPayload == nil {
		t.Fatalf("expected 1 single-hop atom candidate, got %+v", aoOut.Digest.Application.Candidates)
	}
	// Fabricated `toolchain="rust"` applicability MUST have been sanitized to Always.
	candExpr := aoOut.Digest.Application.Candidates[0].AtomPayload.Draft.ApplicabilityExpr
	if candExpr.Kind != model.ApplicabilityKindAlways {
		t.Fatalf("fabricated toolchain applicability was not sanitized to Always: %+v", candExpr)
	}

	// 3. Contrast: episode WITH objective tool result output preserves full outcome_score=95!
	epWithTool := model.WorkEpisode{
		EpisodeID:            model.NewWorkEpisodeID(),
		RevisionID:           model.NewRevisionID(),
		TaskID:               taskID,
		WorkstreamID:         wsID,
		RepositoryInstanceID: &repoID,
	}
	toolEntries := []synthesis.TrajectoryEntry{
		{Reference: agentObs0.String(), Role: segment.RoleUser, Text: "Run go test"},
		{Reference: agentObs1.String(), Role: segment.RoleToolResult, Text: "[tool_output] PASS ok ./...", HasObjectiveGrounding: true},
	}
	appWithTool := synthesis.MaterializeEpisodeSummary(
		llm.EpisodeSummary{
			Approach:     strPtr("Ran unit tests."),
			OutcomeScore: u8Ptr(95),
			Completeness: model.CompletenessComplete,
		},
		epWithTool, toolEntries, []string{agentObs0.String(), agentObs1.String()}, 1, 1, 100_000, nil,
	)
	if appWithTool.OutcomeScore == nil || *appWithTool.OutcomeScore != 95 {
		t.Fatalf("tool-grounded episode outcome_score = %v, want uncapped 95", appWithTool.OutcomeScore)
	}
}

func TestHighFidelitySynthesisOver192KiBParallelPreCompressAndArtifactAnchors(t *testing.T) {
	t.Parallel()

	// Build a trajectory with:
	// - edited file & git branch + verification command (Step 1 ExtractTouchedArtifacts)
	// - read-only tool output vs error tool output (Step 2 preserves errors verbatim)
	// - > 192 KiB of tool outputs (Step 4 triggers parallel SelectivePreCompressTools)
	// - short < 200B tool output skipped by pre-compression
	entries := make([]synthesis.TrajectoryEntry, 0, 160)
	entries = append(entries,
		synthesis.TrajectoryEntry{Reference: "obs:u1", Role: segment.RoleUser, Text: "Fix checkout branch and run tests"},
		synthesis.TrajectoryEntry{Reference: "obs:tc-edit", Role: segment.RoleToolCall, Text: `[tool_call:edit_file] {"Path":"internal/store/backup.go"}`},
		synthesis.TrajectoryEntry{Reference: "obs:tc-git", Role: segment.RoleToolCall, Text: `[tool_call:run_command] {"CommandLine":"git checkout -b fix/wal-busy && go test ./internal/store/..."}`},
		synthesis.TrajectoryEntry{Reference: "obs:tr-err", Role: segment.RoleToolResult, Text: "[tool_output:err] FAIL internal/store: exit_code=1 panic: wal busy"},
		synthesis.TrajectoryEntry{Reference: "obs:tc-short", Role: segment.RoleToolCall, Text: `[tool_call:run_command] {"command":"echo ok"}`},
		synthesis.TrajectoryEntry{Reference: "obs:tr-short", Role: segment.RoleToolResult, Text: "ok"},
	)
	for i := 0; i < 75; i++ {
		entries = append(entries,
			synthesis.TrajectoryEntry{
				Reference: fmt.Sprintf("obs:tc-%d", i),
				Role:      segment.RoleToolCall,
				Text:      fmt.Sprintf(`[tool_call:run_command] {"command":"go test ./pkg%d %s"}`, i, strings.Repeat("x", 220)),
			},
			synthesis.TrajectoryEntry{
				Reference: fmt.Sprintf("obs:tr-%d", i),
				Role:      segment.RoleToolResult,
				Text:      fmt.Sprintf("[tool_output] pkg%d verbose log: %s", i, strings.Repeat("line0123456789\n", 360)), // ~5.4 KiB each -> >400 KiB total -> >=2 parallel chunks!
			},
		)
	}

	// Step 1: ExtractTouchedArtifacts BEFORE compaction captures branch, edited path, and failed verification command.
	artifacts := synthesis.ExtractTouchedArtifacts(entries, model.WorkEpisode{})
	if artifacts == nil || len(artifacts.EditedPaths) == 0 || !slices.Contains(artifacts.EditedPaths, "internal/store/backup.go") {
		t.Fatalf("ExtractTouchedArtifacts missed edited path: %+v", artifacts)
	}
	if len(artifacts.BranchHints) == 0 || !slices.Contains(artifacts.BranchHints, "fix/wal-busy") {
		t.Fatalf("ExtractTouchedArtifacts missed branch hint: %+v", artifacts)
	}

	// Step 4: SelectivePreCompressTools triggers parallel HTTP calls when tool bytes > 192 KiB.
	var inFlight, maxInFlight, totalChunks atomic.Int32
	stub := testkit.NewDynamicProviderStub(t, func(req testkit.CapturedRequest, _ <-chan struct{}) testkit.StubResponse {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer inFlight.Add(-1)
		time.Sleep(35 * time.Millisecond)

		bodyMap := req.BodyJSON(t)
		msgs, _ := bodyMap["messages"].([]any)
		userMsg, _ := msgs[1].(map[string]any)
		var payload struct {
			Items []llm.ToolPreCompressItem `json:"items"`
		}
		_ = json.Unmarshal([]byte(userMsg["content"].(string)), &payload)
		totalChunks.Add(1)
		out := make([]llm.CompressedToolItem, len(payload.Items))
		for i, it := range payload.Items {
			out[i] = llm.CompressedToolItem{Idx: it.Idx, Text: fmt.Sprintf("summary-%d", it.Idx)}
		}
		respBytes, _ := json.Marshal(map[string]any{"compressed_items": out})
		return testkit.OpenAIChatResponse(string(respBytes), 300, 60, 0)
	})

	client, _ := newStubLLMClient(t, stub.URL())
	usage, preCompressed := synthesis.SelectivePreCompressTools(context.Background(), entries, client, 4, nil)
	if !preCompressed || totalChunks.Load() < 2 {
		t.Fatalf("expected >192 KiB trajectory to trigger >=2 pre-compress chunks, preCompressed=%v chunks=%d", preCompressed, totalChunks.Load())
	}
	if maxInFlight.Load() < 2 {
		t.Fatalf("expected parallel pre-compress execution (maxInFlight>=2), got %d", maxInFlight.Load())
	}
	if usage.Calls != uint32(totalChunks.Load()) {
		t.Fatalf("pre-compress usage calls=%d want %d", usage.Calls, totalChunks.Load())
	}
	// Short tool result (<200B) MUST remain untouched.
	if entries[5].Text != "ok" {
		t.Fatalf("short tool item (<200B) was unexpectedly compressed: %q", entries[5].Text)
	}
}

func TestEndToEndSegmentThenSynthesizeWithPriorContext(t *testing.T) {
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
	sessionID := "sess-e2e-prior"
	nowUS := time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC).UnixMicro()
	var cfgHash [32]byte
	cfgHash[0] = 0x77

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		insertSourceRec(t, tx, model.EvidenceSourceCodexSessionJSONL, sessionID, "inst-e2e", "r1", 1, 10_000, 10_000, &repoID, &wtID,
			model.ObservationRoleMessage, codexUserJSON("Episode 1: inspect the WAL checkpoint behavior under backup load and document the busy return path."), nil, nil)
		insertSourceRec(t, tx, model.EvidenceSourceCodexSessionJSONL, sessionID, "inst-e2e", "r1", 2, 20_000, 20_000, &repoID, &wtID,
			model.ObservationRoleMessage, codexAgentJSON("Episode 1 done: documented ErrBackupWALBusy and verified non-fatal handling in store/backup.go."), nil, nil)
		insertSourceRec(t, tx, model.EvidenceSourceCodexSessionJSONL, sessionID, "inst-e2e", "r1", 3, 30_000, 30_000, &repoID, &wtID,
			model.ObservationRoleMessage, codexUserJSON("Episode 2: now implement the offline restore tombstone merge so forgotten atoms never resurrect."), nil, nil)
		insertSourceRec(t, tx, model.EvidenceSourceCodexSessionJSONL, sessionID, "inst-e2e", "r1", 4, 40_000, 40_000, &repoID, &wtID,
			model.ObservationRoleMessage, codexAgentJSON("Episode 2 done: implemented CurrentLedger merge inside prepareCandidateDB before atomic swap."), i64Ptr(4), nil)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var sawPriorContext atomic.Bool
	stub := testkit.NewDynamicProviderStub(t, func(req testkit.CapturedRequest, _ <-chan struct{}) testkit.StubResponse {
		body := req.BodyString()
		// Boundary segmentation request asks for segments.
		if strings.Contains(body, "tail_start_msg_idx") || strings.Contains(body, "Episode 1: inspect") && strings.Contains(body, "Episode 2: now implement") {
			return testkit.OpenAIChatResponse(`{
				"segments": [
					{"end_msg_idx": 2, "phase_kind": "inspect", "phase_label": "WAL backup audit", "local_goal": "Audit WAL busy handling"},
					{"end_msg_idx": 4, "phase_kind": "implement", "phase_label": "Offline restore merge", "local_goal": "Merge live tombstones"}
				],
				"tail_start_msg_idx": 4
			}`, 400, 90, 0)
		}
		if strings.Contains(body, "prior_context") && strings.Contains(body, "WAL backup audit") {
			sawPriorContext.Store(true)
		}
		return testkit.OpenAIChatResponse(`{
			"approach": "Completed phase work cleanly.",
			"key_insight": "Keep backup and restore invariants orthogonal.",
			"outcome_score": 80,
			"has_exploration": true,
			"has_user_correction": false,
			"completeness": "complete",
			"atoms": []
		}`, 500, 120, 0)
	})

	client, cfg := newStubLLMClient(t, stub.URL())

	// Step 1: Segment the session into 2 closed WorkEpisodes.
	segJobs, err := segment.PlanJobs(ctx, st, nil, cfg, nil, cfgHash, nowUS, 4, true, nil)
	if err != nil || len(segJobs) != 1 {
		t.Fatalf("segment.PlanJobs: len=%d err=%v", len(segJobs), err)
	}
	sj := segJobs[0]
	sj.State = "leased"
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error { return tx.UpsertJob(sj) }); err != nil {
		t.Fatal(err)
	}
	segOut, err := segment.ExecuteJob(ctx, st, client, nil, nil, cfg, sj, cfgHash, nowUS, nil)
	if err != nil || len(segOut.Episodes) != 2 {
		t.Fatalf("segment.ExecuteJob expected 2 episodes, got %d err=%v", len(segOut.Episodes), err)
	}

	// Step 2: Synthesize Episode 1 first, then Episode 2 -> Episode 2 MUST receive PriorContext from Episode 1!
	synJobs, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, time.Minute, nowUS, 8)
	if err != nil || len(synJobs) != 2 {
		t.Fatalf("synthesis.PlanJobs expected 2 jobs, got %d err=%v", len(synJobs), err)
	}
	// Execute Episode 1 (lower watermark) before Episode 2 (higher watermark).
	slices.SortFunc(synJobs, func(a, b store.Job) int {
		if a.TargetWatermark < b.TargetWatermark {
			return -1
		}
		if a.TargetWatermark > b.TargetWatermark {
			return 1
		}
		return 0
	})
	for i := range synJobs {
		j := synJobs[i]
		j.State = "leased"
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error { return tx.UpsertJob(j) }); err != nil {
			t.Fatal(err)
		}
		out, err := synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, j, cfgHash, time.Minute, nowUS+int64(i+1)*1000, nil)
		if err != nil || out.Digest == nil {
			t.Fatalf("synthesis.ExecuteJob[%d]: out=%+v err=%v", i, out, err)
		}
	}
	if !sawPriorContext.Load() {
		t.Fatalf("Episode 2 synthesis prompt did not receive PriorContext from preceding closed Episode 1")
	}
}
