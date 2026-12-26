package scheduler

import (
	"context"
	"sync"
	"testing"
	"time"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/memory/pipeline/dream"
	"evertrace/memory/pipeline/synthesis"
	"evertrace/storage/store"
)

func TestSelectJobs_LanePriorityAndRetiredExclusion(t *testing.T) {
	nowUS := int64(10_000_000)
	var cfgHash [32]byte
	cfgHash[0] = 0xAA
	m := "gpt-test"

	jobs := []store.Job{
		makeQueuedJob("unknown_retired_kind", "phase:1", "rev:1", 0, 10, 1, cfgHash, &m, ""),
		makeQueuedJob(JobKindQuiescedBackup, "bak:1", "backup:1", 10, 5, 1, cfgHash, nil, ""),
		makeQueuedJob(JobKindSemanticSynthesis, "synth:lowwm", "rev:low", 0, 10, 1, cfgHash, &m, ""),
		makeQueuedJob(JobKindSemanticSynthesis, "synth:highwm", "rev:high", 0, 50, 1, cfgHash, &m, ""),
		makeQueuedJob(JobKindSemanticSynthesis, "synth:backstop", "rev:backstop", 10, 99, 1, cfgHash, &m, ""),
		makeQueuedJob(JobKindDeepDream, dream.ManualKeyPrefix+"repo:1:req1", "repo:1", dream.ManualPriority, 12, 1, cfgHash, &m, ""),
		makeQueuedJob(JobKindDeepDream, "deep_dream_v1:repo:2:12", "repo:2", dream.ScheduledPriority, 12, 1, cfgHash, &m, ""),
		makeQueuedJob(JobKindSessionImport, "session_import:s1", "src:1", 1, 5, 1, cfgHash, nil, ""),
		makeQueuedJob(JobKindCoreAutomatic, "core:1", "core:1", 0, 5, 1, cfgHash, nil, ""),
		makeQueuedJob(JobKindCoreAutomatic, "core:2", "core:2", 1, 5, 1, cfgHash, nil, ""),
		makeQueuedJob(JobKindQuiescedBackup, "bk:same", "t1", 0, 5, 1, cfgHash, nil, ""),
		makeQueuedJob(JobKindQuiescedBackup, "bk:same", "t1", 0, 9, 2, cfgHash, nil, ""),
	}

	selected, err := SelectJobs(jobs, nowUS)
	if err != nil {
		t.Fatalf("SelectJobs: %v", err)
	}

	bkCount := 0
	var synthOrder []store.Job
	for _, s := range selected {
		if !IsExecutableJobKind(s.Job.Kind) {
			t.Fatalf("non-executable job %q leaked", s.Job.Kind)
		}
		if s.Job.IdempotencyKey == "bk:same" {
			bkCount++
			if s.Job.TargetGeneration != 2 {
				t.Fatalf("expected gen 2, got %d", s.Job.TargetGeneration)
			}
		}
		if s.Lane == LaneSynthesis {
			synthOrder = append(synthOrder, s.Job)
		}
	}
	if bkCount != 1 || selected[0].Job.IdempotencyKey != "core:1" || selected[1].Job.IdempotencyKey != "core:2" {
		t.Fatalf("unexpected critical/dedup selection: bkCount=%d first=%+v second=%+v", bkCount, selected[0], selected[1])
	}
	if len(synthOrder) != 5 || !dream.IsManualJob(synthOrder[0]) || dream.IsManualJob(synthOrder[1]) ||
		synthOrder[2].IdempotencyKey != "synth:highwm" || synthOrder[3].IdempotencyKey != "synth:lowwm" ||
		synthOrder[4].IdempotencyKey != "synth:backstop" {
		t.Fatalf("unexpected synthesis ordering: %+v", synthOrder)
	}

	dup := []store.Job{
		makeQueuedJob(JobKindCoreAutomatic, "dup:key", "t1", 0, 1, 3, cfgHash, nil, ""),
		makeQueuedJob(JobKindCoreAutomatic, "dup:key", "t1", 0, 1, 3, cfgHash, nil, ""),
	}
	if _, err := SelectJobs(dup, nowUS); err != ErrStoreCorrupt {
		t.Fatalf("expected ErrStoreCorrupt on duplicate generation, got %v", err)
	}
}

func TestSelectJobs_SynthesisRoundRobinAntiStarvationAndSerialBeforeParallel(t *testing.T) {
	nowUS := int64(10_000_000)
	var cfgHash [32]byte
	m := "gpt-test"

	var jobs []store.Job
	for i := range 10 {
		jobs = append(jobs, makeQueuedJob(JobKindSemanticSynthesis, "synth:"+string(rune('a'+i)),
			model.NewRevisionID().String(), 0, int64(100-i), 1, cfgHash, &m, ""))
	}
	jobs = append(jobs,
		makeQueuedJob(JobKindProcedureDistillation, "distill:1", "repo:1", 3, 12, 1, cfgHash, &m, ""),
		makeQueuedJob(JobKindDeepDream, "dream:1", "repo:1", 4, 13, 1, cfgHash, &m, ""),
		makeQueuedJob(JobKindSessionSegmentation, "seg:1", "sess:1", 8, 14, 1, cfgHash, &m, ""),
	)

	selected, err := SelectJobs(jobs, nowUS)
	if err != nil || len(selected) != PerLaneLimit {
		t.Fatalf("SelectJobs: len=%d err=%v", len(selected), err)
	}

	kindCounts := make(map[string]int)
	seenParallel := false
	for _, s := range selected {
		kindCounts[s.Job.Kind]++
		if seenParallel && !IsParallelSynthesisJob(s.Job) {
			t.Fatalf("serial synthesis job %q appeared after parallel job", s.Job.Kind)
		}
		if IsParallelSynthesisJob(s.Job) {
			seenParallel = true
		}
	}
	for _, k := range allLLMPoolKinds {
		if kindCounts[k] == 0 {
			t.Fatalf("synthesis kind %q starved: counts=%v", k, kindCounts)
		}
	}
}

func TestIdleTracker_PerRepoActivityAndClosedEpisodeImmediate(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	cfg := config.DefaultConfig().Dreaming
	cfg.IdleEnabled = true
	nowUS := clk.NowUS()

	repoID, wtID := model.NewRepositoryID(), model.NewWorktreeID()
	repoStr, wtStr := repoID.String(), wtID.String()
	closedEp := makeClosedEpisode(&repoID, &wtID, "", nil, nil, 5, 0, nil, "closed", "c")
	openEp := makeClosedEpisode(&repoID, &wtID, "", nil, nil, 6, 0, nil, "open", "o")
	openEp.LifecycleStatus = model.EpisodeOpen

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := seedSourceRecTx(tx, newTestObsID("idle-src"), "inst-idle", "rec-idle", "sess-idle",
			model.ObservationRoleMessage, 1, nowUS-5_000_000, &repoStr, &wtStr, nil, nil, "active", "", ""); err != nil {
			return err
		}
		if err := seedEpisodeTx(tx, closedEp, nowUS); err != nil {
			return err
		}
		return seedEpisodeTx(tx, openEp, nowUS)
	}); err != nil {
		t.Fatal(err)
	}

	tracker := NewIdleTracker()
	if err := tracker.Refresh(context.Background(), st); err != nil {
		t.Fatalf("Refresh: %v", err)
	}

	if !tracker.JobReady(store.Job{Kind: JobKindSemanticSynthesis, TargetRevision: closedEp.RevisionID.String()}, cfg, nowUS) {
		t.Fatalf("expected closed episode immediately ready even in active repo")
	}
	if tracker.JobReady(store.Job{Kind: JobKindSemanticSynthesis, TargetRevision: openEp.RevisionID.String()}, cfg, nowUS) {
		t.Fatalf("expected open episode gated while repo active")
	}
	if delay, ok := tracker.NextIdleDelay(cfg, nowUS); !ok || delay < 29*time.Minute {
		t.Fatalf("expected NextIdleDelay ~29m55s, got (%v, %v)", delay, ok)
	}
	// After IdleAfter elapses, open episode becomes ready.
	afterIdleUS := nowUS + int64(cfg.IdleAfter.Duration()/time.Microsecond)
	if !tracker.JobReady(store.Job{Kind: JobKindSemanticSynthesis, TargetRevision: openEp.RevisionID.String()}, cfg, afterIdleUS) {
		t.Fatalf("expected open episode ready after IdleAfter elapsed")
	}

	disabledCfg := cfg
	disabledCfg.IdleEnabled, disabledCfg.DeepEnabled = false, false
	manualJob := store.Job{Kind: JobKindDeepDream, IdempotencyKey: dream.ManualKeyPrefix + repoStr + ":req1", TargetRevision: repoStr}
	schedJob := store.Job{Kind: JobKindDeepDream, IdempotencyKey: "deep_dream_v1:" + repoStr + ":10", TargetRevision: repoStr}
	if !tracker.JobReady(manualJob, disabledCfg, nowUS) {
		t.Fatalf("manual deep_dream_v1 must bypass idle/deep disabled gating")
	}
	if tracker.JobReady(schedJob, cfg, nowUS) {
		t.Fatalf("scheduled deep_dream_v1 must wait for repo idle_after")
	}
}

type fakeOrderImporter struct {
	mu      sync.Mutex
	order   *[]string
	hasMore bool
}

func (f *fakeOrderImporter) HasRunnableJob(_ context.Context) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hasMore, nil
}

func (f *fakeOrderImporter) ProcessQueuedOnce(_ context.Context, _ int) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	*f.order = append(*f.order, "import")
	f.hasMore = false
	return 1, nil
}

func TestScheduler_SynthesisDispatchedBeforeImport(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	effCfg := config.DefaultEffectiveConfig()
	cfg, cfgHash := effCfg.Config(), effCfg.Hash()

	ep := seedClosedEpisode(t, st, model.NewRepositoryID(), model.NewWorktreeID(), newTestObsID("synth-before-import"), clk.NowUS())
	synthBudget, _ := synthesis.SynthesisBudget(cfg.Llm, cfg.Dreaming.MaxWallTime.Duration())
	budgetBytes, _ := codec.MarshalCanonical(synthBudget)
	m := cfg.Llm.Model

	impJob := makeQueuedJob(JobKindSessionImport, "session_import:codex:s1", "src:1", 1, 1, 1, cfgHash, nil,
		`{"max_items":16,"max_bytes":262144,"max_wall_time_ms":250}`)
	impJob.AlgorithmRevision = "session_import_v2"
	upsertJobsTx(t, st,
		makeQueuedJob(JobKindSemanticSynthesis, "semantic_synthesis_v1:"+ep.RevisionID.String()+":0:1",
			ep.RevisionID.String(), 0, 1, 1, cfgHash, &m, string(budgetBytes)),
		impJob,
	)

	var (
		orderMu   sync.Mutex
		execOrder []string
	)
	sched, err := New(Options{
		Store: st, Config: effCfg, Clock: clk, Importer: &fakeOrderImporter{order: &execOrder, hasMore: true},
		LLMJobOverride: func(ctx context.Context, job store.Job, _ config.Config, _ [32]byte, _ time.Duration, _ int64) (Progress, error) {
			orderMu.Lock()
			execOrder = append(execOrder, "synthesis:"+job.Kind)
			orderMu.Unlock()
			_ = st.WithWriteTx(ctx, func(tx *store.Tx) error {
				term := store.MakeTerminalJob(job, "succeeded", "succeeded", "completed", nil, nil)
				return tx.UpsertJob(term)
			})
			return Progress{Completed: 1}, nil
		},
	})
	if err != nil {
		t.Fatalf("New scheduler: %v", err)
	}
	if _, err := sched.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if len(execOrder) != 2 || execOrder[0] != "synthesis:semantic_synthesis_v1" || execOrder[1] != "import" {
		t.Fatalf("expected Synthesis strictly BEFORE Import, got %v", execOrder)
	}
}
