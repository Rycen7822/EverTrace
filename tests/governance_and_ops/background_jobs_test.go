//go:build linux

package governance_and_ops_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/dream"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/synthesis"
	"evertrace/internal/scheduler"
	"evertrace/internal/store"
	"evertrace/internal/testkit"
)

func TestSchedulerFiveLanePriorityBackpressureAndRoundRobin(t *testing.T) {
	nowUS := int64(10_000_000)
	var cfgHash [32]byte
	cfgHash[0] = 0x5A
	m := "gpt-test"

	// 1. Five-lane priority ASC, generation dedup, duplicate generation corruption, retired exclusion.
	jobs := []store.Job{
		// Retired legacy job kinds MUST be excluded completely.
		makeQueuedJob(scheduler.JobKindRetiredPhaseRefinement, "phase:1", "rev:p1", 0, 10, 1, cfgHash, &m, "", nowUS),
		makeQueuedJob(scheduler.JobKindRetiredProcedureReview, "review:1", "rev:p2", 0, 10, 1, cfgHash, nil, "", nowUS),
		// Lane 5: Maintenance
		makeQueuedJob(scheduler.JobKindCapabilityInventory, "inv:1", "repo:1@1", 10, 5, 1, cfgHash, nil, "", nowUS),
		// Lane 4: Synthesis (manual deep_dream -> scheduled deep_dream -> parallel semantic_synthesis by watermark/priority)
		makeQueuedJob(scheduler.JobKindSemanticSynthesis, "synth:lowwm", "rev:low", 0, 10, 1, cfgHash, &m, "", nowUS),
		makeQueuedJob(scheduler.JobKindSemanticSynthesis, "synth:highwm", "rev:high", 0, 50, 1, cfgHash, &m, "", nowUS),
		makeQueuedJob(scheduler.JobKindSemanticSynthesis, "synth:backstop", "rev:backstop", 10, 99, 1, cfgHash, &m, "", nowUS),
		makeQueuedJob(scheduler.JobKindDeepDream, dream.ManualKeyPrefix+"repo:1:req1", "repo:1", dream.ManualPriority, 12, 1, cfgHash, &m, "", nowUS),
		makeQueuedJob(scheduler.JobKindDeepDream, "deep_dream_v1:repo:2:12", "repo:2", dream.ScheduledPriority, 12, 1, cfgHash, &m, "", nowUS),
		// Lane 3: Import
		makeQueuedJob(scheduler.JobKindSessionImport, "session_import:s1", "src:1", 1, 5, 1, cfgHash, nil, "", nowUS),
		// Lane 2: Deterministic (with generation dedup: gen 2 supersedes gen 1)
		makeQueuedJob(scheduler.JobKindPhysicalNormalization, "norm:1", "obs:1", 2, 5, 1, cfgHash, nil, "", nowUS),
		makeQueuedJob(scheduler.JobKindProcedureUsage, "usage:same", "t1", 0, 5, 1, cfgHash, nil, "", nowUS),
		makeQueuedJob(scheduler.JobKindProcedureUsage, "usage:same", "t1", 0, 9, 2, cfgHash, nil, "", nowUS),
		// Lane 1: Critical
		makeQueuedJob(scheduler.JobKindCaptureArtifact, "capture_artifact_reconciliation_v1:art1", "art1", 0, 5, 1, cfgHash, nil, "", nowUS),
		makeQueuedJob(scheduler.JobKindSupportClosure, "support:1", "sc:1", 1, 5, 1, cfgHash, nil, "", nowUS),
	}

	selected, err := scheduler.SelectJobs(jobs, scheduler.CaptureNormal, false, nowUS)
	if err != nil {
		t.Fatalf("SelectJobs: %v", err)
	}
	if selected[0].Lane != scheduler.LaneCritical || selected[0].Job.Kind != scheduler.JobKindCaptureArtifact {
		t.Fatalf("expected LaneCritical capture_artifact first, got %+v", selected[0])
	}
	if selected[1].Lane != scheduler.LaneCritical || selected[1].Job.Kind != scheduler.JobKindSupportClosure {
		t.Fatalf("expected LaneCritical support_closure second, got %+v", selected[1])
	}
	dedupCount := 0
	var synthJobs []store.Job
	for _, s := range selected {
		if scheduler.IsRetiredJobKind(s.Job.Kind) {
			t.Fatalf("retired job %q leaked into selection", s.Job.Kind)
		}
		if s.Job.IdempotencyKey == "usage:same" {
			dedupCount++
			if s.Job.TargetGeneration != 2 {
				t.Fatalf("generation dedup kept gen=%d, want 2", s.Job.TargetGeneration)
			}
		}
		if s.Lane == scheduler.LaneSynthesis {
			synthJobs = append(synthJobs, s.Job)
		}
	}
	if dedupCount != 1 {
		t.Fatalf("expected 1 deduplicated job, got %d", dedupCount)
	}
	if len(synthJobs) != 5 || !dream.IsManualJob(synthJobs[0]) || synthJobs[1].Kind != scheduler.JobKindDeepDream ||
		synthJobs[2].IdempotencyKey != "synth:highwm" || synthJobs[3].IdempotencyKey != "synth:lowwm" || synthJobs[4].IdempotencyKey != "synth:backstop" {
		t.Fatalf("unexpected synthesis ordering: %+v", synthJobs)
	}

	// Duplicate queued identical generation => ErrStoreCorrupt.
	dupJobs := []store.Job{
		makeQueuedJob(scheduler.JobKindSupportClosure, "dup:k", "t1", 0, 1, 3, cfgHash, nil, "", nowUS),
		makeQueuedJob(scheduler.JobKindSupportClosure, "dup:k", "t1", 0, 1, 3, cfgHash, nil, "", nowUS),
	}
	if _, err := scheduler.SelectJobs(dupJobs, scheduler.CaptureNormal, false, nowUS); err != scheduler.ErrStoreCorrupt {
		t.Fatalf("expected ErrStoreCorrupt on duplicate generation, got %v", err)
	}

	// 2. Under spool Pressure / CaptureRecovering + ordinaryPending=true: ONLY Critical + backup/verify run;
	//    normalization, Import, Synthesis, and RepoScopePurge are skipped!
	pressureJobs := []store.Job{
		makeQueuedJob(scheduler.JobKindSupportClosure, "sc:p", "t1", 0, 1, 1, cfgHash, nil, "", nowUS),
		makeQueuedJob(scheduler.JobKindCaptureReconciliation, "cap:p", "t2", 0, 1, 1, cfgHash, nil, "", nowUS),
		makeQueuedJob(scheduler.JobKindPhysicalNormalization, "norm:p", "t3", 0, 1, 1, cfgHash, nil, "", nowUS),
		makeQueuedJob(scheduler.JobKindSessionImport, "imp:p", "t4", 0, 1, 1, cfgHash, nil, "", nowUS),
		makeQueuedJob(scheduler.JobKindSemanticSynthesis, "syn:p", "t5", 0, 1, 1, cfgHash, &m, "", nowUS),
		makeQueuedJob(scheduler.JobKindRepoScopePurge, "purge:p", "t6", 0, 1, 1, cfgHash, nil, "", nowUS),
		makeQueuedJob(scheduler.JobKindQuiescedBackup, "bk:p", "t7", 0, 1, 1, cfgHash, nil, "", nowUS),
	}
	underPressure, err := scheduler.SelectJobs(pressureJobs, scheduler.CaptureRecovering, true, nowUS)
	if err != nil {
		t.Fatalf("SelectJobs under pressure: %v", err)
	}
	for _, s := range underPressure {
		switch s.Job.Kind {
		case scheduler.JobKindSupportClosure, scheduler.JobKindCaptureReconciliation, scheduler.JobKindQuiescedBackup:
		default:
			t.Fatalf("optional job %q ran under spool pressure", s.Job.Kind)
		}
	}
	if len(underPressure) != 3 {
		t.Fatalf("expected exactly 3 critical/backup jobs under pressure, got %d", len(underPressure))
	}

	// 3. Round-robin anti-starvation across all 5 synthesis kinds + serial-before-parallel invariant.
	var rrJobs []store.Job
	for i := 0; i < 10; i++ {
		rrJobs = append(rrJobs, makeQueuedJob(scheduler.JobKindSemanticSynthesis, fmt.Sprintf("syn:%d", i), model.NewRevisionID().String(), 0, int64(100-i), 1, cfgHash, &m, "", nowUS))
	}
	rrJobs = append(rrJobs,
		makeQueuedJob(scheduler.JobKindAssetExtraction, "ext:1", "rev:e1", 2, 10, 1, cfgHash, &m, "", nowUS),
		makeQueuedJob(scheduler.JobKindProcedureDistillation, "dist:1", "repo:1", 3, 11, 1, cfgHash, &m, "", nowUS),
		makeQueuedJob(scheduler.JobKindDeepDream, "dream:1", "repo:1", 4, 12, 1, cfgHash, &m, "", nowUS),
		makeQueuedJob(scheduler.JobKindSessionSegmentation, "seg:1", "sess:1", 8, 13, 1, cfgHash, &m, "", nowUS),
	)
	rrSel, err := scheduler.SelectJobs(rrJobs, scheduler.CaptureNormal, false, nowUS)
	if err != nil {
		t.Fatalf("SelectJobs round-robin: %v", err)
	}
	if len(rrSel) != scheduler.PerLaneLimit {
		t.Fatalf("expected PerLaneLimit=%d synthesis jobs, got %d", scheduler.PerLaneLimit, len(rrSel))
	}
	seenKinds := make(map[string]int)
	seenParallel := false
	for _, s := range rrSel {
		seenKinds[s.Job.Kind]++
		isPar := scheduler.IsParallelSynthesisJob(s.Job)
		if seenParallel && !isPar {
			t.Fatalf("serial synthesis job %q ordered after parallel job", s.Job.Kind)
		}
		if isPar {
			seenParallel = true
		}
	}
	for _, k := range []string{
		scheduler.JobKindSemanticSynthesis,
		scheduler.JobKindAssetExtraction,
		scheduler.JobKindProcedureDistillation,
		scheduler.JobKindDeepDream,
		scheduler.JobKindSessionSegmentation,
	} {
		if seenKinds[k] == 0 {
			t.Fatalf("synthesis kind %q starved in round-robin selection: %v", k, seenKinds)
		}
	}
}

func TestLLMPoolFourConcurrencySameTargetSerializationAndLiveResize(t *testing.T) {
	h := newGovHarness(t)
	ctx := context.Background()
	effCfg := makeLLMEffectiveConfig(t, h.env.DataDir, "http://127.0.0.1:19999/v1", 4)
	cfg := effCfg.Config()
	cfgHash := effCfg.Hash()
	sem := llm.NewDynamicSemaphore(4)

	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	m := cfg.Llm.Model

	synthBudget, _ := synthesis.SynthesisBudget(cfg.Llm, cfg.Dreaming.MaxWallTime.Duration())
	budgetBytes, _ := codec.MarshalCanonical(synthBudget)

	var eps [4]model.WorkEpisode
	for i := range eps {
		sum := sha256.Sum256([]byte(fmt.Sprintf("pool-obs-%d", i)))
		obsID := model.SourceObservationID("obs:" + hex.EncodeToString(sum[:]))
		eps[i] = seedClosedEpisodeWithPendingDelta(t, h.st, repoID, wtID, obsID, h.clk.NowUS())
	}

	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		ddBudget, _ := dream.JobBudget(cfg, cfg.Dreaming.MaxWallTime.Duration())
		ddBytes, _ := codec.MarshalCanonical(ddBudget)
		if err := tx.UpsertJob(makeQueuedJob(
			scheduler.JobKindDeepDream, dream.ManualKeyPrefix+repoID.String()+":serial",
			repoID.String(), dream.ManualPriority, 10, 1, cfgHash, &m, string(ddBytes), h.clk.NowUS(),
		)); err != nil {
			return err
		}
		for _, ep := range eps {
			if err := tx.UpsertJob(makeQueuedJob(
				scheduler.JobKindSemanticSynthesis, fmt.Sprintf("syn:%s:1", ep.RevisionID),
				ep.RevisionID.String(), 0, 1, 1, cfgHash, &m, string(budgetBytes), h.clk.NowUS(),
			)); err != nil {
				return err
			}
		}
		// Second synthesis job sharing eps[0].RevisionID -> MUST serialize strictly!
		return tx.UpsertJob(makeQueuedJob(
			scheduler.JobKindSemanticSynthesis, fmt.Sprintf("syn:%s:2", eps[0].RevisionID),
			eps[0].RevisionID.String(), 0, 1, 1, cfgHash, &m, string(budgetBytes), h.clk.NowUS(),
		))
	}); err != nil {
		t.Fatalf("seed pool jobs: %v", err)
	}

	var (
		mu                  sync.Mutex
		activeParallel      int
		peakParallel        int
		activeByTarget      = make(map[string]int)
		sameTargetCollision bool
		serialSawParallel   bool
		fourWayReached      = make(chan struct{})
		fourWayOnce         sync.Once
		completed           atomic.Int32
	)

	sched, err := scheduler.New(scheduler.Options{
		Store:     h.st,
		Config:    effCfg,
		Clock:     h.clk,
		Semaphore: sem,
		LLMJobOverride: func(ctx context.Context, job store.Job, _ config.Config, _ [32]byte, _ time.Duration, _ int64) (scheduler.Progress, error) {
			if job.Kind == scheduler.JobKindDeepDream {
				mu.Lock()
				if activeParallel != 0 {
					serialSawParallel = true
				}
				mu.Unlock()
			} else {
				permit, err := sem.Acquire(ctx)
				if err != nil {
					return scheduler.Progress{}, err
				}
				defer permit.Release()

				mu.Lock()
				activeParallel++
				if activeParallel > peakParallel {
					peakParallel = activeParallel
				}
				activeByTarget[job.TargetRevision]++
				if activeByTarget[job.TargetRevision] > 1 {
					sameTargetCollision = true
				}
				if activeParallel == 4 {
					fourWayOnce.Do(func() { close(fourWayReached) })
				}
				mu.Unlock()

				select {
				case <-fourWayReached:
				case <-time.After(200 * time.Millisecond):
				}

				mu.Lock()
				activeByTarget[job.TargetRevision]--
				activeParallel--
				mu.Unlock()
			}

			completed.Add(1)
			_ = h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
				done := job
				done.State = "succeeded"
				done.LeaseUntilUS = nil
				term := scheduler.EncodeTerminalAudit("succeeded", "completed", nil)
				done.TerminalJSON = &term
				return tx.UpsertJob(done)
			})
			return scheduler.Progress{Completed: 1}, nil
		},
	})
	if err != nil {
		t.Fatalf("scheduler.New: %v", err)
	}
	if _, err := sched.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if peakParallel != 4 {
		t.Fatalf("expected 4-way LLM pool concurrency, got peak=%d", peakParallel)
	}
	if sameTargetCollision {
		t.Fatal("same target_revision executed concurrently across LLM workers")
	}
	if serialSawParallel {
		t.Fatal("serial deep_dream_v1 overlapped parallel LLM workers")
	}
	if got := completed.Load(); got != 6 {
		t.Fatalf("expected 6 jobs completed, got %d", got)
	}

	// Verify live DynamicSemaphore resize 4 -> 1 -> 4 via OnConfigReload.
	p1, err := sem.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := sem.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sched.OnConfigReload(makeLLMEffectiveConfig(t, h.env.DataDir, "http://127.0.0.1:19999/v1", 1))
	if sem.Limit() != 1 {
		t.Fatalf("expected semaphore resized to 1, got %d", sem.Limit())
	}
	got3 := make(chan *llm.Permit, 1)
	go func() {
		if p, err := sem.Acquire(ctx); err == nil {
			got3 <- p
		}
	}()
	p1.Release()
	select {
	case <-got3:
		t.Fatal("3rd acquirer must block while 1 permit still held at limit=1")
	case <-time.After(35 * time.Millisecond):
	}
	p2.Release()
	var p3 *llm.Permit
	select {
	case p3 = <-got3:
	case <-time.After(time.Second):
		t.Fatal("3rd acquirer did not wake after in-flight permits drained")
	}
	sched.OnConfigReload(effCfg)
	if sem.Limit() != 4 {
		t.Fatalf("expected semaphore resized back to 4, got %d", sem.Limit())
	}
	p3.Release()
	if sem.InUse() != 0 {
		t.Fatalf("permit leak: InUse=%d", sem.InUse())
	}
}

func TestDeferLLMBudget800d3a56InFlightLeasedAndNonSynthesisQuotaRelease(t *testing.T) {
	h := newGovHarness(t)
	ctx := context.Background()

	// Budget = 150k input tokens: fits ONE worst-case 100k reservation, NOT two!
	cfg := config.DefaultConfig()
	cfg.Runtime.DataDir = h.env.DataDir
	cfg.Llm.Enabled = true
	cfg.Llm.Model = "test-model"
	cfg.Llm.DailyInputTokenBudget = 150_000
	cfg.Llm.DailyOutputTokenBudget = 50_000
	cfg.Llm.DailyCallBudget = 50
	cfg.Dreaming.ForgettingEnabled = false
	effCfg, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgHash := effCfg.Hash()

	ledger, err := llm.NewQuotaLedger(h.env.DataDir, llm.WithQuotaClock(h.clk))
	if err != nil {
		t.Fatal(err)
	}

	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	mkObs := func(tag string) model.SourceObservationID {
		s := sha256.Sum256([]byte(tag))
		return model.SourceObservationID("obs:" + hex.EncodeToString(s[:]))
	}
	epA := seedClosedEpisodeWithPendingDelta(t, h.st, repoID, wtID, mkObs("b-A"), h.clk.NowUS())
	epB := seedClosedEpisodeWithPendingDelta(t, h.st, repoID, wtID, mkObs("b-B"), h.clk.NowUS())
	epC := seedClosedEpisodeWithPendingDelta(t, h.st, repoID, wtID, mkObs("b-C"), h.clk.NowUS())

	synthBudget, _ := synthesis.SynthesisBudget(cfg.Llm, cfg.Dreaming.MaxWallTime.Duration())
	budgetBytes, _ := codec.MarshalCanonical(synthBudget)
	m := cfg.Llm.Model

	jobA := makeQueuedJob(scheduler.JobKindSemanticSynthesis, "syn:budget:A", epA.RevisionID.String(), 0, 1, 1, cfgHash, &m, string(budgetBytes), h.clk.NowUS())
	jobB := makeQueuedJob(scheduler.JobKindSemanticSynthesis, "syn:budget:B", epB.RevisionID.String(), 0, 1, 1, cfgHash, &m, string(budgetBytes), h.clk.NowUS())
	jobC := makeQueuedJob(scheduler.JobKindSemanticSynthesis, "syn:budget:C", epC.RevisionID.String(), 0, 1, 1, cfgHash, &m, string(budgetBytes), h.clk.NowUS())

	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, j := range []store.Job{jobA, jobB, jobC} {
			if err := tx.UpsertJob(j); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	sched, err := scheduler.New(scheduler.Options{
		Store:       h.st,
		Config:      effCfg,
		Clock:       h.clk,
		QuotaLedger: ledger,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sched.IdleTracker().Refresh(ctx, h.st); err != nil {
		t.Fatal(err)
	}

	// 1. Job A claims (holds 100k worst-case reservation in Leased).
	claimedA, err := sched.ClaimJob(ctx, jobA, cfg, cfgHash, sched.IdleTracker(), h.clk.NowUS())
	if err != nil || claimedA == nil || claimedA.State != "leased" {
		t.Fatalf("expected Job A leased, got (%+v, %v)", claimedA, err)
	}

	// 2. Commit 800d3a56 invariant: while Job A is Leased, Job B MUST yield silently WITHOUT UTC-midnight backoff!
	claimedB, err := sched.ClaimJob(ctx, jobB, cfg, cfgHash, sched.IdleTracker(), h.clk.NowUS())
	if err != nil || claimedB != nil {
		t.Fatalf("expected Job B deferred while Job A is Leased, got (%+v, %v)", claimedB, err)
	}
	var liveB *store.Job
	_ = h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		liveB, err = rx.GetJob(jobB.JobID)
		return err
	})
	if liveB.State != "queued" || liveB.BackoffUntilUS != nil {
		t.Fatalf("800d3a56 REGRESSION: Job B parked with backoff=%v while Job A is Leased", liveB.BackoffUntilUS)
	}

	// 3. Job A completes using 2,000 actual tokens -> Job B claims immediately!
	settleSynth := func(j store.Job, ep model.WorkEpisode, inTok int64) {
		t.Helper()
		if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
			epID := ep.EpisodeID.String()
			epRev := ep.RevisionID.String()
			if err := tx.UpsertDerivationRun(store.DerivationRun{
				DerivationRunID:   model.NewSemanticDerivationRunID().String(),
				EpisodeID:         &epID,
				EpisodeRevisionID: &epRev,
				ToWatermark:       1,
				Status:            "succeeded",
				Fingerprint:       make([]byte, 32),
				CreatedAtUS:       h.clk.NowUS(),
				UsageJSON:         fmt.Sprintf(`{"input_tokens":%d,"output_tokens":300,"calls":1,"wall_time_us":50000}`, inTok),
				PayloadJSON:       `{}`,
			}); err != nil {
				return err
			}
			done := j
			done.State = "succeeded"
			done.LeaseUntilUS = nil
			term := scheduler.EncodeTerminalAudit("succeeded", "completed", nil)
			done.TerminalJSON = &term
			return tx.UpsertJob(done)
		}); err != nil {
			t.Fatal(err)
		}
	}
	settleSynth(*claimedA, epA, 2_000)

	claimedB, err = sched.ClaimJob(ctx, jobB, cfg, cfgHash, sched.IdleTracker(), h.clk.NowUS())
	if err != nil || claimedB == nil || claimedB.State != "leased" {
		t.Fatalf("expected Job B to claim immediately once Job A settled, got (%+v, %v)", claimedB, err)
	}

	// 4. Job B consumes 140,000 actual tokens (total 142k, NO job Leased) -> Job C IS parked until NextUTCMidnightUS!
	settleSynth(*claimedB, epB, 140_000)
	claimedC, err := sched.ClaimJob(ctx, jobC, cfg, cfgHash, sched.IdleTracker(), h.clk.NowUS())
	if err != nil || claimedC != nil {
		t.Fatalf("expected Job C deferred to UTC midnight, got (%+v, %v)", claimedC, err)
	}
	var liveC *store.Job
	_ = h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		liveC, err = rx.GetJob(jobC.JobID)
		return err
	})
	wantMidnight := llm.NextUTCMidnightUS(h.clk.NowUS())
	if liveC.State != "queued" || liveC.BackoffUntilUS == nil || *liveC.BackoffUntilUS != wantMidnight {
		t.Fatalf("expected Job C parked until UTC midnight %d, got state=%q backoff=%v", wantMidnight, liveC.State, liveC.BackoffUntilUS)
	}

	// 5. Non-synthesis LLM job (asset_extraction_v1) releases reservation on terminal succeeded & never double-counts!
	inMax := uint64(100_000)
	outMax := uint64(4_096)
	calls := uint32(2)
	nonSynBudget := llm.JobBudget{MaxInputTokens: &inMax, MaxOutputTokens: &outMax, MaxCalls: &calls, MaxWallTimeMs: 30_000}
	bBytes, _ := codec.MarshalCanonical(nonSynBudget)
	reserved := llm.ClaimReservation(nonSynBudget)
	extJob := makeQueuedJob(scheduler.JobKindAssetExtraction, "ext:rel", "rev:1", 2, 1, 1, cfgHash, &m, string(bBytes), h.clk.NowUS())
	extJob.State = "succeeded"
	termOK := scheduler.EncodeTerminalAudit("succeeded", "completed", nil)
	extJob.TerminalJSON = &termOK
	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error { return tx.UpsertJob(extJob) }); err != nil {
		t.Fatal(err)
	}
	spent := llm.Usage{InputTokens: 1_200, OutputTokens: 200, Calls: 1, WallTimeUS: 40_000}
	if err := llm.SettleNonSynthesisUsage(ctx, ledger, scheduler.JobKindAssetExtraction, "succeeded", "completed", spent, reserved, h.clk.NowUS()); err != nil {
		t.Fatalf("SettleNonSynthesisUsage succeeded: %v", err)
	}
	beforeInter := ledger.InteractiveUsage(h.clk.NowUS())
	// Failed with source_unavailable keeps claim charged -> SettleNonSynthesisUsage must NOT double-count!
	if err := llm.SettleNonSynthesisUsage(ctx, ledger, scheduler.JobKindProcedureDistillation, "failed", "source_unavailable", spent, reserved, h.clk.NowUS()); err != nil {
		t.Fatalf("SettleNonSynthesisUsage failed: %v", err)
	}
	if afterInter := ledger.InteractiveUsage(h.clk.NowUS()); afterInter != beforeInter {
		t.Fatalf("double-count regression on non-synthesis failed claim: before=%+v after=%+v", beforeInter, afterInter)
	}
}

func TestCircuitBreaker642e259fZeroRetryStormFlatRSSAndCaptureLiveness(t *testing.T) {
	cases := []struct {
		name          string
		statusCode    int
		retryAfter    string
		minCooldown   time.Duration
	}{
		{name: "401_Auth", statusCode: http.StatusUnauthorized, minCooldown: 300 * time.Second},
		{name: "402_QuotaExhausted", statusCode: http.StatusPaymentRequired, minCooldown: 300 * time.Second},
		{name: "403_Forbidden", statusCode: http.StatusForbidden, minCooldown: 300 * time.Second},
		{name: "429_RateLimit_RetryAfter", statusCode: http.StatusTooManyRequests, retryAfter: "120", minCooldown: 120 * time.Second},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var httpHits atomic.Int64
			stub := testkit.NewDynamicProviderStub(t, func(_ testkit.CapturedRequest, _ <-chan struct{}) testkit.StubResponse {
				httpHits.Add(1)
				hdrs := map[string]string{"Content-Type": "application/json"}
				if tc.retryAfter != "" {
					hdrs["Retry-After"] = tc.retryAfter
				}
				return testkit.StubResponse{
					StatusCode: tc.statusCode,
					Headers:    hdrs,
					Body:       []byte(`{"error":{"message":"quota or auth failure"}}`),
				}
			})

			h := newGovHarness(t)
			ctx := context.Background()
			effCfg := makeLLMEffectiveConfig(t, h.env.DataDir, stub.BaseURL("/v1"), 4)
			cfg := effCfg.Config()
			cfgHash := effCfg.Hash()

			cb := llm.NewCircuitBreaker(h.clk)
			sem := llm.NewDynamicSemaphore(4)
			client, err := llm.NewSemanticClient(
				cfg.Llm,
				llm.WithClock(h.clk),
				llm.WithCircuitBreaker(cb),
				llm.WithSemaphore(sem),
				llm.WithEnvLookup(func(string) (string, bool) { return "sk-circuit-test", true }),
			)
			if err != nil {
				t.Fatal(err)
			}

			repoID := model.NewRepositoryID()
			wtID := model.NewWorktreeID()
			for i := 0; i < 10; i++ {
				sum := sha256.Sum256([]byte(fmt.Sprintf("%s-ep-%d", tc.name, i)))
				seedClosedEpisodeWithPendingDelta(t, h.st, repoID, wtID, model.SourceObservationID("obs:"+hex.EncodeToString(sum[:])), h.clk.NowUS())
			}

			sched, err := scheduler.New(scheduler.Options{
				Store:          h.st,
				Config:         effCfg,
				Clock:          h.clk,
				LLMClient:      client,
				CircuitBreaker: cb,
				Semaphore:      sem,
			})
			if err != nil {
				t.Fatal(err)
			}

			out1, err := sched.RunOnce(ctx)
			if err != nil {
				t.Fatalf("tick 1: %v", err)
			}
			hitsAfterTick1 := httpHits.Load()
			if hitsAfterTick1 == 0 || hitsAfterTick1 > 4 {
				t.Fatalf("expected 1..4 initial HTTP hits before circuit trip, got %d", hitsAfterTick1)
			}
			if out1.CooldownRem < tc.minCooldown {
				t.Fatalf("expected cooldown >= %v, got %v", tc.minCooldown, out1.CooldownRem)
			}
			if out1.Progress.Retryable {
				t.Fatal("642e259f REGRESSION: open circuit returned Retryable=true (5s retry storm)")
			}

			// 100 consecutive ticks while circuit is open -> ZERO extra HTTP hits + flat HeapAlloc!
			runtime.GC()
			var memBefore runtime.MemStats
			runtime.ReadMemStats(&memBefore)

			for i := 0; i < 100; i++ {
				out, err := sched.RunOnce(ctx)
				if err != nil {
					t.Fatalf("tick %d: %v", i, err)
				}
				if out.Progress.Retryable {
					t.Fatalf("tick %d returned Retryable=true under open circuit", i)
				}
				if out.NextWakeAt == nil || out.NextWakeAt.Sub(h.clk.Now()) < tc.minCooldown-time.Second {
					t.Fatalf("tick %d scheduled short wake %v instead of cooldown %v", i, out.NextWakeAt, tc.minCooldown)
				}
			}
			if gotHits := httpHits.Load(); gotHits != hitsAfterTick1 {
				t.Fatalf("642e259f REGRESSION: expected 0 retries during open circuit, got %d extra HTTP hits", gotHits-hitsAfterTick1)
			}

			runtime.GC()
			var memAfter runtime.MemStats
			runtime.ReadMemStats(&memAfter)
			if memAfter.HeapAlloc > memBefore.HeapAlloc && memAfter.HeapAlloc-memBefore.HeapAlloc > 16*1024*1024 {
				t.Fatalf("642e259f REGRESSION: heap grew by %d bytes over 100 ticks", memAfter.HeapAlloc-memBefore.HeapAlloc)
			}

			// Non-LLM capture backoff stays alive (wakes in 5s, NOT starved behind 300s LLM cooldown)!
			capBackoff := h.clk.NowUS() + 5_000_000
			capJob := makeQueuedJob(scheduler.JobKindCaptureReconciliation, "cap:live", "obs:live", 0, 1, 1, cfgHash, nil, "", h.clk.NowUS())
			capJob.BackoffUntilUS = &capBackoff
			if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error { return tx.UpsertJob(capJob) }); err != nil {
				t.Fatal(err)
			}
			wakeAt, err := sched.ComputeNextWakeAt(ctx, false)
			if err != nil {
				t.Fatal(err)
			}
			if d := wakeAt.Sub(h.clk.Now()); d > 6*time.Second {
				t.Fatalf("capture backoff starved behind LLM circuit cooldown: wake=%v", d)
			}

			// Config reload resets circuit breaker immediately!
			sched.OnConfigReload(effCfg)
			epURL, _ := llm.LLMEndpointForConfig(cfg.Llm)
			if rem := cb.CooldownRemaining(epURL); rem != 0 {
				t.Fatalf("expected circuit breaker cleared on config reload, got %v", rem)
			}
		})
	}
}

func TestPlanIncompatibleJobsEvictionRestartBackoffZeroTasksAndSurfaceOnlySynthesis(t *testing.T) {
	h := newGovHarness(t)
	ctx := context.Background()

	// Part 1: plan_incompatible_jobs evicts old-config queued jobs WITHOUT leasing (attempt == 1)
	//         and replaces session_import_v1 with new config_hash.
	cfgPath := filepath.Join(h.env.Root, "sched-config.toml")
	cfg1 := config.DefaultConfig()
	cfg1.Runtime.DataDir = h.env.DataDir
	cfg1.Llm.Enabled = true
	cfg1.Llm.Model = "model-v1"
	cfg1.Llm.MaxConcurrency = 2
	cfg1.Dreaming.ForgettingEnabled = false
	eff1, err := config.NewEffectiveConfig(cfg1)
	if err != nil {
		t.Fatal(err)
	}
	toml1, _ := eff1.ToTOML()
	testkit.WriteFile600(t, cfgPath, []byte(toml1))

	cfgMgr, err := config.NewManager(cfgPath, eff1, config.ManagerHooks{})
	if err != nil {
		t.Fatal(err)
	}
	cb := llm.NewCircuitBreaker(h.clk)
	sem := llm.NewDynamicSemaphore(2)

	oldHash := eff1.Hash()
	m1 := cfg1.Llm.Model
	futureBackoff := h.clk.NowUS() + 3_600_000_000
	ddOld := makeQueuedJob(scheduler.JobKindDeepDream, "deep_dream_v1:repo:old:1", model.NewRepositoryID().String(), 4, 1, 1, oldHash, &m1, "", h.clk.NowUS())
	ddOld.BackoffUntilUS = &futureBackoff
	extOld := makeQueuedJob(scheduler.JobKindAssetExtraction, "asset_extraction_v1:old", model.NewRevisionID().String(), 2, 1, 1, oldHash, &m1, "", h.clk.NowUS())
	retPhase := makeQueuedJob(scheduler.JobKindRetiredPhaseRefinement, "phase:old", "rev:p1", 1, 1, 1, oldHash, &m1, "", h.clk.NowUS())
	impOld := makeQueuedJob(scheduler.JobKindSessionImport, "session_import:codex:evict-test", "src:ev1", 1, 1, 1, oldHash, nil, `{"max_items":16,"max_bytes":262144,"max_wall_time_ms":250}`, h.clk.NowUS())
	impOld.AlgorithmRevision = "session_import_v2"

	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, j := range []store.Job{ddOld, extOld, retPhase, impOld} {
			if err := tx.UpsertJob(j); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Verify restart preserves backoff_until_us BEFORE config reload!
	if err := h.st.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.Open(h.env.DataDir, store.WithClock(h.clk.Now))
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	h.st = reopened
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		j, err := rx.GetJob(ddOld.JobID)
		if err != nil || j.BackoffUntilUS == nil || *j.BackoffUntilUS != futureBackoff {
			t.Fatalf("restart waived backoff_until_us: got %+v err=%v", j, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Reload config changing model v1 -> v2 and run one tick -> all old jobs evicted atomically with attempt==1!
	_, rawSHA, err := cfgMgr.ReadEditable(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cfg2 := cfg1
	cfg2.Llm.Model = "model-v2"
	cfg2.Llm.MaxConcurrency = 4
	eff2, err := config.NewEffectiveConfig(cfg2)
	if err != nil {
		t.Fatal(err)
	}
	toml2, _ := eff2.ToTOML()
	if res, err := cfgMgr.WriteOptimistic(ctx, toml2, rawSHA); err != nil || res.Outcome != config.ReloadOutcomeApplied {
		t.Fatalf("WriteOptimistic v2: res=%+v err=%v", res, err)
	}

	sched, err := scheduler.New(scheduler.Options{
		Store:          h.st,
		ConfigManager:  cfgMgr,
		Clock:          h.clk,
		CircuitBreaker: cb,
		Semaphore:      sem,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sched.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce eviction: %v", err)
	}

	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		for _, id := range []string{ddOld.JobID, extOld.JobID, retPhase.JobID, impOld.JobID} {
			j, err := rx.GetJob(id)
			if err != nil {
				return err
			}
			if j.State != "failed" || j.Attempt != 1 {
				t.Fatalf("job %s (%s) must be failed without leasing (attempt==1), got state=%q attempt=%d", j.JobID, j.Kind, j.State, j.Attempt)
			}
			audit, ok := scheduler.DecodeTerminalAudit(j.TerminalJSON)
			if !ok || audit.Reason != "unsupported" {
				t.Fatalf("job %s expected failed(unsupported) audit, got %+v", j.JobID, audit)
			}
		}
		impNew, err := rx.LatestJobByIdempotencyKey(scheduler.JobKindSessionImport, impOld.IdempotencyKey)
		if err != nil || impNew == nil || impNew.JobID == impOld.JobID || impNew.ConfigHash != eff2.Hash() {
			t.Fatalf("expected replacement session_import_v1 under new config_hash, got %+v err=%v", impNew, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Part 2: max_llm_tasks_per_run = 0 NEVER leases automatic synthesis jobs or calls LLM provider!
	var zeroTaskHits atomic.Int32
	zeroStub := testkit.NewDynamicProviderStub(t, func(_ testkit.CapturedRequest, _ <-chan struct{}) testkit.StubResponse {
		zeroTaskHits.Add(1)
		return testkit.OpenAIChatResponse(`{}`, 10, 5, 0)
	})
	cfgZero := config.DefaultConfig()
	cfgZero.Runtime.DataDir = h.env.DataDir
	cfgZero.Llm.Enabled = true
	cfgZero.Llm.Provider = "openai_compatible"
	cfgZero.Llm.BaseURL = mustBaseURL(t, zeroStub.BaseURL("/v1"))
	cfgZero.Llm.Model = "zero-model"
	cfgZero.Llm.APIKeyEnv = "TEST_KEY"
	cfgZero.Dreaming.MaxLlmTasksPerRun = 0
	cfgZero.Dreaming.ForgettingEnabled = false
	effZero, err := config.NewEffectiveConfig(cfgZero)
	if err != nil {
		t.Fatal(err)
	}
	zeroClient, err := llm.NewSemanticClient(cfgZero.Llm, llm.WithClock(h.clk), llm.WithEnvLookup(func(string) (string, bool) { return "sk-zero", true }))
	if err != nil {
		t.Fatal(err)
	}
	repoZ := model.NewRepositoryID()
	wtZ := model.NewWorktreeID()
	sumZ := sha256.Sum256([]byte("zero-task-obs"))
	epZ := seedClosedEpisodeWithPendingDelta(t, h.st, repoZ, wtZ, model.SourceObservationID("obs:"+hex.EncodeToString(sumZ[:])), h.clk.NowUS())
	schedZero, err := scheduler.New(scheduler.Options{
		Store:     h.st,
		Config:    effZero,
		Clock:     h.clk,
		LLMClient: zeroClient,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := schedZero.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce max_llm_tasks_per_run=0: %v", err)
	}
	if zeroTaskHits.Load() != 0 {
		t.Fatalf("max_llm_tasks_per_run=0 MUST make 0 LLM HTTP calls, got %d", zeroTaskHits.Load())
	}
	// Verify epZ remained un-leased (0 leased synthesis jobs).
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		leased := countSQLRows(t, rx.Conn(), `SELECT COUNT(*) FROM jobs WHERE target_revision = ? AND state = 'leased'`, epZ.RevisionID.String())
		if leased != 0 {
			t.Fatalf("max_llm_tasks_per_run=0 leased %d jobs", leased)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Part 3: Synthesis sends ONLY validated evidence_surface text (NEVER work_artifact.payload_json!).
	const artifactCanary = "ARTIFACT_RAW_PAYLOAD_CANARY_NEVER_SEND_TO_LLM_9988"
	const surfaceText = "Validated surface text: switched retry loop to exponential backoff with bounded jitter, verified deterministic retry scheduling under race detector, and confirmed zero leaked artifact payloads."
	var seenPromptMu sync.Mutex
	var capturedPrompts []string

	surfStub := testkit.NewDynamicProviderStub(t, func(req testkit.CapturedRequest, _ <-chan struct{}) testkit.StubResponse {
		seenPromptMu.Lock()
		capturedPrompts = append(capturedPrompts, req.BodyString())
		seenPromptMu.Unlock()
		return testkit.OpenAIChatResponse(`{
			"approach":"exponential backoff retry loop",
			"key_insight":"switched retry loop to exponential backoff",
			"outcome_score":80,
			"has_exploration":false,
			"has_user_correction":false,
			"progress_delta":[],
			"decision_delta":[{"label":"backoff","value":"use exponential backoff","evidence_indices":[0]}],
			"failed_routes":[],
			"resolved_items":[],
			"open_loops":[],
			"outcome_delta":[],
			"omissions":[],
			"completeness":"complete",
			"atoms":[]
		}`, 40, 25, 0)
	})

	cfgSurf := config.DefaultConfig()
	cfgSurf.Runtime.DataDir = h.env.DataDir
	cfgSurf.Llm.Enabled = true
	cfgSurf.Llm.Provider = "openai_compatible"
	cfgSurf.Llm.BaseURL = mustBaseURL(t, surfStub.BaseURL("/v1"))
	cfgSurf.Llm.Model = "surf-model"
	cfgSurf.Llm.APIKeyEnv = "TEST_KEY"
	effSurf, err := config.NewEffectiveConfig(cfgSurf)
	if err != nil {
		t.Fatal(err)
	}
	surfClient, err := llm.NewSemanticClient(cfgSurf.Llm, llm.WithClock(h.clk), llm.WithEnvLookup(func(string) (string, bool) { return "sk-surf", true }))
	if err != nil {
		t.Fatal(err)
	}

	repoS := model.NewRepositoryID()
	wtS := model.NewWorktreeID()
	obsS := model.SourceObservationID("obs:" + hex.EncodeToString(func() []byte { s := sha256.Sum256([]byte("surf-obs")); return s[:] }()))
	epS := seedClosedEpisodeWithPendingDelta(t, h.st, repoS, wtS, obsS, h.clk.NowUS())

	codexMsg, _ := json.Marshal(map[string]any{
		"type":    "response_item",
		"payload": map[string]any{"type": "message", "role": "user", "content": []map[string]any{{"type": "input_text", "text": surfaceText}}},
	})
	repoSStr := repoS.String()
	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID:  obsS.String(),
			SourceReceiptID:      "src:" + strings.TrimPrefix(obsS.String(), "obs:"),
			SourceInstanceID:     "si:surf",
			SourceRevision:       "rev:1",
			SourceRecordIdentity: "msg:1",
			SourceSessionRef:     "sess-surf",
			SourceKind:           "codex_session_jsonl",
			ObservationRole:      "message",
			ArchiveMode:          "external_indexed",
			SourceSequence:       1,
			CasRef:               "cas:surf",
			EventTimeUS:          h.clk.NowUS(),
			RecordedAtUS:         h.clk.NowUS(),
			RepositoryID:         &repoSStr,
			SurfaceText:          strPtr(string(codexMsg)),
			ReceiptJSON:          `{}`,
			ObservationJSON:      `{}`,
		}); err != nil {
			return err
		}
		// Seed a work_artifact containing a raw payload_json canary that MUST NEVER be sent to LLM!
		stmt, _, err := tx.Conn().Prepare(`
			INSERT INTO work_artifacts (revision_id, work_artifact_id, is_current, payload_status, content_blob_ref, repository_id, worktree_id, task_id, created_at_us, updated_seq, payload_json)
			VALUES (?, ?, 1, 'inline', NULL, ?, ?, ?, ?, ?, ?)
		`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, model.NewRevisionID().String())
		stmt.BindText(2, model.NewWorkArtifactID().String())
		stmt.BindText(3, repoSStr)
		stmt.BindText(4, wtS.String())
		stmt.BindText(5, epS.TaskID.String())
		stmt.BindInt64(6, h.clk.NowUS())
		stmt.BindInt64(7, tx.Seq())
		stmt.BindText(8, fmt.Sprintf(`{"external_reference":"ext-ref-secret","secret_payload":%q}`, artifactCanary))
		stmt.Step()
		return stmt.Err()
	}); err != nil {
		// If work_artifacts schema differs slightly, insert via minimal check below.
		t.Fatalf("seed surface + work_artifact: %v", err)
	}

	sBudget, _ := synthesis.SynthesisBudget(cfgSurf.Llm, cfgSurf.Dreaming.MaxWallTime.Duration())
	sbBytes, _ := codec.MarshalCanonical(sBudget)
	sm := cfgSurf.Llm.Model
	surfJob := makeQueuedJob(scheduler.JobKindSemanticSynthesis, "syn:surface-only", epS.RevisionID.String(), 0, 1, 1, effSurf.Hash(), &sm, string(sbBytes), h.clk.NowUS())
	surfJob.State = "leased"
	leaseUntil := h.clk.NowUS() + 30_000_000
	surfJob.LeaseUntilUS = &leaseUntil
	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error { return tx.UpsertJob(surfJob) }); err != nil {
		t.Fatal(err)
	}
	if _, err := synthesis.ExecuteJob(ctx, h.st, surfClient, nil, nil, cfgSurf, surfJob, effSurf.Hash(), 30*time.Second, h.clk.NowUS(), nil); err != nil {
		t.Fatalf("synthesis.ExecuteJob: %v", err)
	}

	seenPromptMu.Lock()
	joinedPrompts := strings.Join(capturedPrompts, "\n")
	seenPromptMu.Unlock()
	if !strings.Contains(joinedPrompts, surfaceText) {
		t.Fatalf("synthesis prompt missing validated evidence_surface text: %s", joinedPrompts)
	}
	if strings.Contains(joinedPrompts, artifactCanary) || strings.Contains(joinedPrompts, "ext-ref-secret") {
		t.Fatalf("SECURITY VIOLATION: work_artifact payload_json/external_reference leaked into synthesis LLM prompt!")
	}
}

// Verify daily wall-time budget counts prior failed runs toward the daily wall-time ceiling (Trap #19).
func TestDailyWallTimeBudgetCountsPriorFailedRuns(t *testing.T) {
	h := newGovHarness(t)
	ctx := context.Background()

	ledger, err := llm.NewQuotaLedger(h.env.DataDir, llm.WithQuotaClock(h.clk))
	if err != nil {
		t.Fatal(err)
	}
	// Seed a prior failed derivation_run that already burned 55s of wall time today!
	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		epID := model.NewWorkEpisodeID().String()
		epRev := model.NewRevisionID().String()
		return tx.UpsertDerivationRun(store.DerivationRun{
			DerivationRunID:   model.NewSemanticDerivationRunID().String(),
			EpisodeID:         &epID,
			EpisodeRevisionID: &epRev,
			ToWatermark:       1,
			Status:            "failed",
			Fingerprint:       make([]byte, 32),
			CreatedAtUS:       h.clk.NowUS(),
			UsageJSON:         `{"input_tokens":500,"output_tokens":0,"calls":1,"wall_time_us":55000000}`,
			PayloadJSON:       `{"error":"provider_timeout"}`,
		})
	}); err != nil {
		t.Fatal(err)
	}

	var todayWallUS uint64
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		u, _, err := rx.ReadDailyLLMUsage(ctx, h.clk.NowUS(), "")
		if err != nil {
			return err
		}
		todayWallUS = u.WallTimeUS
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if todayWallUS < 55_000_000 {
		t.Fatalf("prior failed derivation_run wall time must be counted in daily total, got %d us", todayWallUS)
	}
	_ = ledger
}
