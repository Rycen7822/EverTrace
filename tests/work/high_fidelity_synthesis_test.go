//go:build linux

package work_test

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/memory/llm"
	"evertrace/memory/pipeline/segment"
	"evertrace/memory/pipeline/synthesis"
	"evertrace/storage/store"
	"evertrace/tests/memtest"
	"evertrace/tests/testkit"
)

func codexMsgJSON(msgType, text string) string {
	b, _ := json.Marshal(map[string]any{
		"type":    "event_msg",
		"payload": map[string]any{"type": msgType, "message": text},
	})
	return string(b)
}

func newStubLLMClient(t *testing.T, baseURL string) (llm.SemanticClient, config.Config) {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.Llm.Enabled = true
	cfg.Llm.Provider = "openai_compatible"
	cfg.Llm.BaseURL = memtest.MustBaseURL(t, baseURL)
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

func TestEndToEndSegmentThenSynthesizeWithPriorContext(t *testing.T) {
	t.Parallel()
	env := testkit.NewEnv(t)
	st := memtest.OpenWriter(t, env.DataDir)

	ctx := context.Background()
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	sessionID := "sess-e2e-prior"
	nowUS := time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC).UnixMicro()
	var cfgHash [32]byte
	cfgHash[0] = 0x77

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		memtest.InsertCodexSourceRec(t, tx, sessionID, "inst-e2e", "r1", 1, 10_000, &repoID, &wtID,
			codexMsgJSON("user_message", "Episode 1: inspect WAL checkpoint behavior under backup load and document the busy return path."), nil, "")
		memtest.InsertCodexSourceRec(t, tx, sessionID, "inst-e2e", "r1", 2, 20_000, &repoID, &wtID,
			codexMsgJSON("agent_message", "Episode 1 done: documented ErrBackupWALBusy and verified non-fatal handling in store/backup.go."), nil, "")
		memtest.InsertCodexSourceRec(t, tx, sessionID, "inst-e2e", "r1", 3, 30_000, &repoID, &wtID,
			codexMsgJSON("user_message", "Episode 2: now implement offline restore tombstone merge so forgotten atoms never resurrect."), nil, "")
		memtest.InsertCodexSourceRec(t, tx, sessionID, "inst-e2e", "r1", 4, 40_000, &repoID, &wtID,
			codexMsgJSON("agent_message", "Episode 2 done: implemented CurrentLedger merge inside prepareCandidateDB before swap."),
			memtest.Int64Ptr(4), "")
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var sawPriorContext atomic.Bool
	stub := testkit.NewDynamicProviderStub(t, func(req testkit.CapturedRequest, _ <-chan struct{}) testkit.StubResponse {
		body := req.BodyString()
		if strings.Contains(body, "tail_start_msg_idx") ||
			(strings.Contains(body, "Episode 1: inspect") && strings.Contains(body, "Episode 2: now implement")) {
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

	synJobs, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, time.Minute, nowUS, 8)
	if err != nil || len(synJobs) != 2 {
		t.Fatalf("synthesis.PlanJobs expected 2 jobs, got %d err=%v", len(synJobs), err)
	}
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
		out, err := synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, j, cfgHash, nowUS+int64(i+1)*1000, nil)
		if err != nil || out.Digest == nil {
			t.Fatalf("synthesis.ExecuteJob[%d]: out=%+v err=%v", i, out, err)
		}
	}
	if !sawPriorContext.Load() {
		t.Fatalf("Episode 2 synthesis prompt did not receive PriorContext from preceding closed Episode 1")
	}
}

func TestSurfaceOnlySynthesisNeverLeaksObservationJSON(t *testing.T) {
	t.Parallel()
	env := testkit.NewEnv(t)
	st := memtest.OpenWriter(t, env.DataDir)
	ctx := context.Background()
	nowUS := time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC).UnixMicro()

	const artifactCanary = "ARTIFACT_RAW_PAYLOAD_CANARY_NEVER_SEND_TO_LLM_9988"
	const surfaceText = "Validated surface text: switched retry loop to exponential backoff with bounded jitter, " +
		"verified deterministic retry scheduling under race detector, and confirmed zero leaked artifact payloads."

	var mu sync.Mutex
	var prompts []string
	stub := testkit.NewDynamicProviderStub(t, func(req testkit.CapturedRequest, _ <-chan struct{}) testkit.StubResponse {
		mu.Lock()
		prompts = append(prompts, req.BodyString())
		mu.Unlock()
		return testkit.OpenAIChatResponse(`{
			"approach":"exponential backoff retry loop",
			"key_insight":"switched retry loop to exponential backoff",
			"outcome_score":80,
			"has_exploration":false,
			"has_user_correction":false,
			"decision_delta":[{"label":"backoff","value":"use exponential backoff","evidence_indices":[0]}],
			"completeness":"complete",
			"atoms":[]
		}`, 40, 25, 0)
	})

	client, cfg := newStubLLMClient(t, stub.URL())
	effCfg, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	repoID, wtID := model.NewRepositoryID(), model.NewWorktreeID()
	taskID, wsID := model.NewTaskID(), model.NewWorkstreamID()
	epID, epRev := model.NewWorkEpisodeID(), model.NewRevisionID()

	codexMsg, _ := json.Marshal(map[string]any{
		"type":    "response_item",
		"payload": map[string]any{"type": "message", "role": "user", "content": []map[string]any{{"type": "input_text", "text": surfaceText}}},
	})
	obsJSON := fmt.Sprintf(`{"external_reference":"ext-ref-secret","secret_payload":%q}`, artifactCanary)

	var obsID model.SourceObservationID
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		obsID = memtest.InsertCodexSourceRec(t, tx, "sess-surf", "si:surf", "rev:1", 1, nowUS, &repoID, &wtID, string(codexMsg), nil, obsJSON)
		ep := model.WorkEpisode{
			EpisodeID: epID, RevisionID: epRev, RevisionGeneration: 1,
			TaskID: taskID, WorkstreamID: wsID, RepositoryInstanceID: &repoID, WorktreeInstanceID: &wtID,
			PhaseContract: model.PhaseContract{
				LocalGoal: "surface-only", PhaseKind: model.PhaseImplement, PhaseLabel: "surface",
				PrimaryTargets: codec.NonNilSlice[string]{}, EntryConditions: codec.NonNilSlice[string]{},
				AcceptanceBoundary: "done", ExpectedStateTransition: "done",
			},
			LifecycleStatus: model.EpisodeClosed, BoundaryStatus: model.BoundaryConfirmed,
			SourceWatermark: 1, SemanticWatermark: 0, ConfirmationWatermark: 1,
			SessionIDs:            codec.NonNilSlice[string]{"sess-surf"},
			PendingSemanticDelta:  &model.PendingSemanticInterval{AfterWatermark: 0, ThroughWatermark: 1},
			SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{obsID},
		}
		raw, err := codec.MarshalCanonical(ep)
		if err != nil {
			return err
		}
		rStr, wStr := repoID.String(), wtID.String()
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: epRev.String(), EpisodeID: epID.String(), IsCurrent: true,
			TaskID: taskID.String(), WorkstreamID: wsID.String(), RepositoryID: &rStr, WorktreeID: &wStr,
			LifecycleStatus: "closed", BoundaryStatus: "confirmed", SourceWatermark: 1,
			OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(raw),
		}, "sess-surf"); err != nil {
			return err
		}
		sBudget, err := synthesis.SynthesisBudget(cfg.Llm, cfg.Dreaming.MaxWallTime.Duration())
		if err != nil {
			return err
		}
		sbBytes, _ := codec.MarshalCanonical(sBudget)
		leaseUntil := nowUS + 30_000_000
		return tx.UpsertJob(store.Job{
			JobID: model.NewJobID().String(), IdempotencyKey: "syn:surface-only",
			Kind: synthesis.JobKind, TargetRevision: epRev.String(), TargetWatermark: 1, TargetGeneration: 1,
			AlgorithmRevision: synthesis.JobKind, Priority: 0, State: "leased", Attempt: 1,
			ConfigHash: effCfg.Hash(), ModelID: memtest.StrPtr(cfg.Llm.Model),
			LeaseUntilUS: &leaseUntil, BudgetJSON: string(sbBytes), OccurredAtUS: nowUS,
		})
	}); err != nil {
		t.Fatal(err)
	}

	var job store.Job
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		j, err := rx.LatestJobByIdempotencyKey(synthesis.JobKind, "syn:surface-only")
		if err != nil || j == nil {
			return fmt.Errorf("load job: %v", err)
		}
		job = *j
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, job, effCfg.Hash(), nowUS, nil); err != nil {
		t.Fatalf("synthesis.ExecuteJob: %v", err)
	}
	mu.Lock()
	joined := strings.Join(prompts, "\n")
	mu.Unlock()
	if !strings.Contains(joined, surfaceText) {
		t.Fatalf("synthesis prompt missing validated evidence_surface text: %s", joined)
	}
	if strings.Contains(joined, artifactCanary) || strings.Contains(joined, "ext-ref-secret") {
		t.Fatalf("SECURITY VIOLATION: ObservationJSON leaked into synthesis LLM prompt")
	}
}
