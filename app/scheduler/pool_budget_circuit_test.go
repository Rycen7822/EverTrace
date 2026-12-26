package scheduler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/memory/forgetting"
	"evertrace/memory/llm"
	"evertrace/memory/pipeline/dream"
	"evertrace/memory/pipeline/synthesis"
	"evertrace/storage/store"
)

func completeJobWithUsageTx(ctx context.Context, st *store.Store, job store.Job, epID, usageJSON string, nowUS int64) error {
	return st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if usageJSON != "" {
			epRev := job.TargetRevision
			var epIDPtr *string
			if epID != "" {
				epIDPtr = &epID
			}
			if err := tx.UpsertDerivationRun(store.DerivationRun{
				DerivationRunID: model.NewSemanticDerivationRunID().String(), EpisodeID: epIDPtr, EpisodeRevisionID: &epRev,
				ToWatermark: 1, Status: "succeeded", Fingerprint: make([]byte, 32), CreatedAtUS: nowUS,
				UsageJSON: usageJSON, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
		}
		return tx.UpsertJob(store.MakeTerminalJob(job, "succeeded", "succeeded", "completed", nil, nil))
	})
}

func TestLLMPool_FourWayConcurrencyAndSameTargetSerialization(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	effCfg := makeTestEffectiveConfig(t, "http://127.0.0.1:9999/v1", 4)
	cfg, cfgHash := effCfg.Config(), effCfg.Hash()
	sem := llm.NewDynamicSemaphore(4)
	repoID, wtID, m := model.NewRepositoryID(), model.NewWorktreeID(), cfg.Llm.Model

	synthBudget, _ := synthesis.SynthesisBudget(cfg.Llm, cfg.Dreaming.MaxWallTime.Duration())
	budgetBytes, _ := codec.MarshalCanonical(synthBudget)
	ddBudget, _ := dream.JobBudget(cfg, cfg.Dreaming.MaxWallTime.Duration())
	ddBytes, _ := codec.MarshalCanonical(ddBudget)

	var eps [4]model.WorkEpisode
	jobs := []store.Job{makeQueuedJob(JobKindDeepDream, dream.ManualKeyPrefix+repoID.String()+":req-serial",
		repoID.String(), dream.ManualPriority, 10, 1, cfgHash, &m, string(ddBytes))}
	for i := range eps {
		eps[i] = seedClosedEpisode(t, st, repoID, wtID, newTestObsID(fmt.Sprintf("pool-%d", i)), clk.NowUS())
		jobs = append(jobs, makeQueuedJob(JobKindSemanticSynthesis, fmt.Sprintf("semantic_synthesis_v1:%s:0:1", eps[i].RevisionID),
			eps[i].RevisionID.String(), 0, 1, 1, cfgHash, &m, string(budgetBytes)))
	}
	jobs = append(jobs, makeQueuedJob(JobKindSemanticSynthesis, fmt.Sprintf("semantic_synthesis_v1:%s:second", eps[0].RevisionID),
		eps[0].RevisionID.String(), 0, 1, 1, cfgHash, &m, string(budgetBytes)))
	upsertJobsTx(t, st, jobs...)

	var (
		mu                                     sync.Mutex
		activeParallel, peakParallel           int
		activeByTarget                         = make(map[string]int)
		sameTargetCollision, serialSawParallel bool
		fourWayReached                         = make(chan struct{})
		fourWayOnce                            sync.Once
		completedCount                         atomic.Int32
	)
	sched, err := New(Options{
		Store: st, Config: effCfg, Clock: clk, Semaphore: sem,
		LLMJobOverride: func(ctx context.Context, job store.Job, _ config.Config, _ [32]byte, _ time.Duration, _ int64) (Progress, error) {
			if job.Kind == JobKindDeepDream {
				mu.Lock()
				serialSawParallel = serialSawParallel || activeParallel != 0
				mu.Unlock()
			} else {
				permit, pErr := sem.Acquire(ctx)
				if pErr != nil {
					return Progress{}, pErr
				}
				defer permit.Release()
				mu.Lock()
				activeParallel++
				peakParallel = max(peakParallel, activeParallel)
				activeByTarget[job.TargetRevision]++
				sameTargetCollision = sameTargetCollision || activeByTarget[job.TargetRevision] > 1
				if activeParallel == 4 {
					fourWayOnce.Do(func() { close(fourWayReached) })
				}
				mu.Unlock()
				select {
				case <-fourWayReached:
				case <-time.After(150 * time.Millisecond):
				}
				mu.Lock()
				activeByTarget[job.TargetRevision]--
				activeParallel--
				mu.Unlock()
			}
			completedCount.Add(1)
			_ = completeJobWithUsageTx(ctx, st, job, "", "", clk.NowUS())
			return Progress{Completed: 1}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sched.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if peakParallel != 4 || sameTargetCollision || serialSawParallel || completedCount.Load() != 6 {
		t.Fatalf("pool invariants failed: peak=%d collision=%v serialOverlap=%v completed=%d",
			peakParallel, sameTargetCollision, serialSawParallel, completedCount.Load())
	}
}

func TestLLMPool_DynamicConcurrencyResizeLive(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 25, 11, 30, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	eff4, eff1 := makeTestEffectiveConfig(t, "http://127.0.0.1:9999/v1", 4), makeTestEffectiveConfig(t, "http://127.0.0.1:9999/v1", 1)
	sem := llm.NewDynamicSemaphore(4)
	sched, _ := New(Options{Store: st, Config: eff4, Clock: clk, Semaphore: sem})

	p1, _ := sem.Acquire(context.Background())
	p2, _ := sem.Acquire(context.Background())
	sched.OnConfigReload(eff1)
	if sem.Limit() != 1 {
		t.Fatalf("want limit=1, got %d", sem.Limit())
	}

	acquired3 := make(chan *llm.Permit, 1)
	go func() {
		if p3, err := sem.Acquire(context.Background()); err == nil {
			acquired3 <- p3
		}
	}()
	for _, rel := range []*llm.Permit{nil, p1} {
		if rel != nil {
			rel.Release()
		}
		select {
		case <-acquired3:
			t.Fatalf("3rd acquirer woke before permits drained below limit=1")
		case <-time.After(35 * time.Millisecond):
		}
	}
	p2.Release()
	var p3 *llm.Permit
	select {
	case p3 = <-acquired3:
	case <-time.After(time.Second):
		t.Fatalf("3rd acquirer did not wake after drain")
	}

	sched.OnConfigReload(eff4)
	extras := make([]*llm.Permit, 3)
	for i := range extras {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		p, err := sem.Acquire(ctx)
		cancel()
		if err != nil {
			t.Fatalf("acquire after resize 1->4: %v", err)
		}
		extras[i] = p
	}
	p3.Release()
	for _, p := range extras {
		p.Release()
	}
	if sem.InUse() != 0 {
		t.Fatalf("permit leak: InUse=%d", sem.InUse())
	}
}

func TestDeferLLMBudget_800d3a56_InFlightLeasedNeverParksToMidnight(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	cfg := config.DefaultConfig()
	cfg.Llm.Enabled, cfg.Llm.Model = true, "test-model"
	cfg.Llm.DailyInputTokenBudget, cfg.Llm.DailyOutputTokenBudget, cfg.Llm.DailyCallBudget = 150_000, 50_000, 50
	cfg.Dreaming.ForgettingEnabled = false
	effCfg, _ := config.NewEffectiveConfig(cfg)
	cfgHash, m := effCfg.Hash(), cfg.Llm.Model
	ledger, _ := llm.NewQuotaLedger(st.DataDir(), llm.WithQuotaClock(clk))

	repoID, wtID := model.NewRepositoryID(), model.NewWorktreeID()
	epA := seedClosedEpisode(t, st, repoID, wtID, newTestObsID("budget-A"), clk.NowUS())
	epB := seedClosedEpisode(t, st, repoID, wtID, newTestObsID("budget-B"), clk.NowUS())
	epC := seedClosedEpisode(t, st, repoID, wtID, newTestObsID("budget-C"), clk.NowUS())
	synthBudget, _ := synthesis.SynthesisBudget(cfg.Llm, cfg.Dreaming.MaxWallTime.Duration())
	budgetBytes, _ := codec.MarshalCanonical(synthBudget)

	jobA := makeQueuedJob(JobKindSemanticSynthesis, "syn:A", epA.RevisionID.String(), 0, 1, 1, cfgHash, &m, string(budgetBytes))
	jobB := makeQueuedJob(JobKindSemanticSynthesis, "syn:B", epB.RevisionID.String(), 0, 1, 1, cfgHash, &m, string(budgetBytes))
	jobC := makeQueuedJob(JobKindSemanticSynthesis, "syn:C", epC.RevisionID.String(), 0, 1, 1, cfgHash, &m, string(budgetBytes))
	upsertJobsTx(t, st, jobA, jobB, jobC)

	sched, _ := New(Options{Store: st, Config: effCfg, Clock: clk, QuotaLedger: ledger})
	_ = sched.IdleTracker().Refresh(context.Background(), st)

	claimedA, err := sched.ClaimJob(context.Background(), jobA, cfg, cfgHash, sched.IdleTracker(), clk.NowUS())
	if err != nil || claimedA == nil || claimedA.State != "leased" {
		t.Fatalf("claim A: (%+v, %v)", claimedA, err)
	}
	if claimedB, err := sched.ClaimJob(context.Background(), jobB, cfg, cfgHash, sched.IdleTracker(), clk.NowUS()); err != nil || claimedB != nil {
		t.Fatalf("expected B deferred while A leased: (%+v, %v)", claimedB, err)
	}
	if liveB := mustGetJob(t, st, jobB.JobID); liveB.State != "queued" || liveB.BackoffUntilUS != nil {
		t.Fatalf("Job B must not park to midnight while A is leased: %+v", liveB)
	}

	_ = completeJobWithUsageTx(context.Background(), st, *claimedA, epA.EpisodeID.String(),
		`{"input_tokens":2000,"output_tokens":500,"calls":1,"wall_time_us":100000}`, clk.NowUS())
	claimedB, err := sched.ClaimJob(context.Background(), jobB, cfg, cfgHash, sched.IdleTracker(), clk.NowUS())
	if err != nil || claimedB == nil || claimedB.State != "leased" {
		t.Fatalf("expected B claimed immediately after A settled: (%+v, %v)", claimedB, err)
	}

	_ = completeJobWithUsageTx(context.Background(), st, *claimedB, epB.EpisodeID.String(),
		`{"input_tokens":140000,"output_tokens":500,"calls":1,"wall_time_us":100000}`, clk.NowUS())
	if claimedC, err := sched.ClaimJob(context.Background(), jobC, cfg, cfgHash, sched.IdleTracker(), clk.NowUS()); err != nil || claimedC != nil {
		t.Fatalf("expected C deferred to UTC midnight: (%+v, %v)", claimedC, err)
	}
	wantMidnight := llm.NextUTCMidnightUS(clk.NowUS())
	if liveC := mustGetJob(t, st, jobC.JobID); liveC.State != "queued" || liveC.BackoffUntilUS == nil || *liveC.BackoffUntilUS != wantMidnight {
		t.Fatalf("expected Job C parked until midnight %d, got %+v", wantMidnight, liveC)
	}
}

func TestNonSynthesisClaimSettlement_NoLeakNoDoubleCount(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 25, 13, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	ledger := llm.NewStoreQuotaLedger(st)
	cfg := config.DefaultConfig().Llm
	cfg.DailyInputTokenBudget, cfg.DailyCallBudget = 120_000, 10
	inMax, outMax, calls := uint64(100_000), uint64(4_096), uint32(2)
	reserved := llm.ClaimReservation(llm.JobBudget{MaxInputTokens: &inMax, MaxOutputTokens: &outMax, MaxCalls: &calls, MaxWallTimeMs: 30_000})
	spent := llm.Usage{InputTokens: 1_500, OutputTokens: 300, Calls: 1, WallTimeUS: 50_000}

	if err := ledger.RecordExtraUsage(context.Background(), spent, clk.NowUS()); err != nil {
		t.Fatal(err)
	}
	allowed, hasLeased, err := ledger.CanAdmitJobLocked(context.Background(),
		llm.DailyUsageFunc(st.ReadDailyLLMUsage), cfg, reserved, clk.NowUS(), "")
	if err != nil || !allowed || hasLeased {
		t.Fatalf("expected admission allowed: allowed=%v hasLeased=%v err=%v", allowed, hasLeased, err)
	}
}

func TestCircuitBreaker_642e259f_QuotaExhaustionAntiSpikeAndFlatMemory(t *testing.T) {
	cases := []struct {
		name            string
		statusCode      int
		retryAfterHdr   string
		minCooldownSecs time.Duration
	}{
		{"HTTP_401_Auth", http.StatusUnauthorized, "", 300 * time.Second},
		{"HTTP_402_QuotaExhausted", http.StatusPaymentRequired, "", 300 * time.Second},
		{"HTTP_403_Forbidden", http.StatusForbidden, "", 300 * time.Second},
		{"HTTP_429_RateLimit_RetryAfter", http.StatusTooManyRequests, "120", 120 * time.Second},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var httpHits atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				httpHits.Add(1)
				if tc.retryAfterHdr != "" {
					w.Header().Set("Retry-After", tc.retryAfterHdr)
				}
				w.WriteHeader(tc.statusCode)
				_, _ = w.Write([]byte(`{"error":{"message":"quota exhausted"}}`))
			}))
			defer srv.Close()

			clk := newFakeClock(time.Date(2026, 12, 25, 14, 0, 0, 0, time.UTC))
			st := openTestStore(t, clk)
			effCfg := makeTestEffectiveConfig(t, srv.URL+"/v1", 4)
			cb, sem := llm.NewCircuitBreaker(clk), llm.NewDynamicSemaphore(4)
			client, err := llm.NewSemanticClient(effCfg.Config().Llm, llm.WithClock(clk), llm.WithCircuitBreaker(cb),
				llm.WithSemaphore(sem), llm.WithEnvLookup(func(string) (string, bool) { return "sk-test-token", true }))
			if err != nil {
				t.Fatal(err)
			}
			repoID, wtID := model.NewRepositoryID(), model.NewWorktreeID()
			for i := range 12 {
				seedClosedEpisode(t, st, repoID, wtID, newTestObsID(fmt.Sprintf("circuit-%d", i)), clk.NowUS())
			}
			sched, _ := New(Options{Store: st, Config: effCfg, Clock: clk, LLMClient: client, CircuitBreaker: cb, Semaphore: sem})

			out1, err := sched.RunOnce(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			hitsAfterTick1 := httpHits.Load()
			if hitsAfterTick1 == 0 || hitsAfterTick1 > 4 || out1.CooldownRem < tc.minCooldownSecs || out1.Progress.Retryable {
				t.Fatalf("tick 1 unexpected: hits=%d cooldown=%v retryable=%v", hitsAfterTick1, out1.CooldownRem, out1.Progress.Retryable)
			}

			runtime.GC()
			var memBefore, memAfter runtime.MemStats
			runtime.ReadMemStats(&memBefore)
			for i := range 100 {
				out, err := sched.RunOnce(context.Background())
				if err != nil || out.Progress.Retryable || out.NextWakeAt == nil || out.NextWakeAt.Sub(clk.Now()) < tc.minCooldownSecs-time.Second {
					t.Fatalf("stress tick %d failed: out=%+v err=%v", i, out, err)
				}
			}
			if httpHits.Load() != hitsAfterTick1 {
				t.Fatalf("expected 0 retries during open circuit, got %d extra", httpHits.Load()-hitsAfterTick1)
			}
			runtime.GC()
			runtime.ReadMemStats(&memAfter)
			if memAfter.HeapAlloc > memBefore.HeapAlloc && memAfter.HeapAlloc-memBefore.HeapAlloc > 16*1024*1024 {
				t.Fatalf("heap grew by %d bytes over 100 cooldown ticks", memAfter.HeapAlloc-memBefore.HeapAlloc)
			}
		})
	}
}

func TestPlanIncompatibleJobs_ConfigReloadEvictionAndImmediateWakeup(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 25, 15, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	cfgPath := filepath.Join(t.TempDir(), "config.toml")

	cfg1 := config.DefaultConfig()
	cfg1.Runtime.DataDir, cfg1.Llm.Enabled, cfg1.Llm.Model, cfg1.Llm.MaxConcurrency = st.DataDir(), true, "model-v1", 2
	cfg1.Dreaming.ForgettingEnabled = false
	eff1, _ := config.NewEffectiveConfig(cfg1)
	toml1, _ := eff1.ToTOML()
	_ = os.WriteFile(cfgPath, []byte(toml1), 0o600)
	cfgMgr, _ := config.NewManager(cfgPath, eff1, config.ManagerHooks{})

	cb, sem := llm.NewCircuitBreaker(clk), llm.NewDynamicSemaphore(2)
	endpoint, _ := llm.LLMEndpointForConfig(cfg1.Llm)
	cb.RecordHTTPFailure(endpoint, http.StatusPaymentRequired, 0)

	oldHash, m1, futureBackoff := eff1.Hash(), cfg1.Llm.Model, clk.NowUS()+3_600_000_000
	ddOld := makeQueuedJob(JobKindDeepDream, "deep_dream_v1:repo:old:1", model.NewRepositoryID().String(), 4, 1, 1, oldHash, &m1, "")
	ddOld.BackoffUntilUS = &futureBackoff
	extOld := makeQueuedJob(JobKindProcedureDistillation, "procedure_distillation_v1:old", model.NewRepositoryID().String(), 3, 1, 1, oldHash, &m1, "")
	impOld := makeQueuedJob(JobKindSessionImport, "session_import:codex:reload-test", "src:r1",
		1, 1, 1, oldHash, nil, `{"max_items":16,"max_bytes":262144,"max_wall_time_ms":250}`)
	impOld.AlgorithmRevision = "session_import_v2"
	upsertJobsTx(t, st, ddOld, extOld, impOld)

	sched, _ := New(Options{Store: st, ConfigManager: cfgMgr, Clock: clk, CircuitBreaker: cb, Semaphore: sem})
	runCtx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()
	loopDone := sched.Start(runCtx)
	defer func() { _ = sched.Stop(context.Background()); <-loopDone }()
	time.Sleep(80 * time.Millisecond)

	_, rawSHA, _ := cfgMgr.ReadEditable(context.Background())
	cfg2 := cfg1
	cfg2.Llm.Model, cfg2.Llm.MaxConcurrency = "model-v2", 4
	eff2, _ := config.NewEffectiveConfig(cfg2)
	toml2, _ := eff2.ToTOML()

	reloadStart := time.Now()
	if res, err := cfgMgr.WriteOptimistic(context.Background(), toml2, rawSHA); err != nil || res.Outcome != config.ReloadOutcomeApplied {
		t.Fatalf("WriteOptimistic: res=%+v err=%v", res, err)
	}
	if cb.CooldownRemaining(endpoint) != 0 || sem.Limit() != 4 {
		t.Fatalf("reload did not reset circuit/sem: cooldown=%v limit=%d", cb.CooldownRemaining(endpoint), sem.Limit())
	}

	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(15 * time.Millisecond) {
		ddCur, extCur, impCur := mustGetJob(t, st, ddOld.JobID), mustGetJob(t, st, extOld.JobID), mustGetJob(t, st, impOld.JobID)
		var impLatest *store.Job
		_ = st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
			impLatest, _ = rx.LatestJobByIdempotencyKey(JobKindSessionImport, impOld.IdempotencyKey)
			return nil
		})
		if ddCur.State == "failed" && extCur.State == "failed" && impCur.State == "failed" &&
			impLatest != nil && impLatest.JobID != impOld.JobID && impLatest.ConfigHash == eff2.Hash() {
			audit, ok := store.DecodeTerminalAudit(ddCur.TerminalJSON)
			if ddCur.Attempt != 1 || extCur.Attempt != 1 || impCur.Attempt != 1 ||
				!ok || audit.Reason != "unsupported" || time.Since(reloadStart) > 1500*time.Millisecond {
				t.Fatalf("reload eviction invariant violated: dd=%+v audit=%+v elapsed=%v", ddCur, audit, time.Since(reloadStart))
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for reload eviction: dd=%+v ext=%+v imp=%+v latest=%+v", ddCur, extCur, impCur, impLatest)
		}
	}
}

func TestScheduler_ManualDeepDreamBypassAndForgettingWhenLLMDisabled(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 25, 15, 30, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	cfg := config.DefaultConfig()
	cfg.Llm.Enabled, cfg.Llm.Model = true, "test-model"
	cfg.Dreaming.IdleEnabled, cfg.Dreaming.DeepEnabled, cfg.Dreaming.MaxLlmTasksPerRun, cfg.Dreaming.ForgettingEnabled = false, false, 0, false
	effCfg, _ := config.NewEffectiveConfig(cfg)

	cb := llm.NewCircuitBreaker(clk)
	endpoint, _ := llm.LLMEndpointForConfig(cfg.Llm)
	cb.RecordHTTPFailure(endpoint, http.StatusPaymentRequired, 0)

	repoID, m := model.NewRepositoryID(), cfg.Llm.Model
	ddBudget, _ := dream.JobBudget(cfg, cfg.Dreaming.MaxWallTime.Duration())
	ddBytes, _ := codec.MarshalCanonical(ddBudget)
	upsertJobsTx(t, st, makeQueuedJob(JobKindDeepDream, dream.ManualKeyPrefix+repoID.String()+":req-bypass",
		repoID.String(), dream.ManualPriority, 1, 1, effCfg.Hash(), &m, string(ddBytes)))

	var ranManual atomic.Bool
	sched, _ := New(Options{
		Store: st, Config: effCfg, Clock: clk, CircuitBreaker: cb,
		LLMJobOverride: func(ctx context.Context, job store.Job, _ config.Config, _ [32]byte, _ time.Duration, _ int64) (Progress, error) {
			if dream.IsManualJob(job) {
				ranManual.Store(true)
			}
			_ = completeJobWithUsageTx(ctx, st, job, "", "", clk.NowUS())
			return Progress{Completed: 1}, nil
		},
	})
	if _, err := sched.RunOnce(context.Background()); err != nil || !ranManual.Load() {
		t.Fatalf("manual deep_dream_v1 bypass failed: ran=%v err=%v", ranManual.Load(), err)
	}

	cfgNoLLM := config.DefaultConfig()
	cfgNoLLM.Llm.Enabled, cfgNoLLM.Dreaming.ForgettingEnabled = false, true
	effNoLLM, _ := config.NewEffectiveConfig(cfgNoLLM)
	forgEngine, _ := forgetting.New(st, forgetting.WithClock(clk.Now))
	schedNoLLM, _ := New(Options{Store: st, Config: effNoLLM, Clock: clk, Forgetting: forgEngine})
	if _, err := schedNoLLM.RunOnce(context.Background()); err != nil || forgEngine.LastSweepAtUS() != clk.NowUS() {
		t.Fatalf("forgetting sweep with llm disabled failed: lastSweep=%d err=%v", forgEngine.LastSweepAtUS(), err)
	}
}

func TestDeferLLMBudget_800d3a56_SameTickConcurrentSettle(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 25, 12, 30, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	cfg := config.DefaultConfig()
	cfg.Llm.Enabled, cfg.Llm.Model, cfg.Llm.MaxConcurrency = true, "test-model", 4
	cfg.Llm.DailyInputTokenBudget, cfg.Llm.DailyOutputTokenBudget, cfg.Llm.DailyCallBudget = 150_000, 50_000, 50
	cfg.Dreaming.MaxLlmTasksPerRun, cfg.Dreaming.ForgettingEnabled = 4, false
	effCfg, _ := config.NewEffectiveConfig(cfg)
	ledger, _ := llm.NewQuotaLedger(st.DataDir(), llm.WithQuotaClock(clk))

	repoID, wtID, m := model.NewRepositoryID(), model.NewWorktreeID(), cfg.Llm.Model
	ep1 := seedClosedEpisode(t, st, repoID, wtID, newTestObsID("sametick-1"), clk.NowUS())
	ep2 := seedClosedEpisode(t, st, repoID, wtID, newTestObsID("sametick-2"), clk.NowUS())
	synthBudget, _ := synthesis.SynthesisBudget(cfg.Llm, cfg.Dreaming.MaxWallTime.Duration())
	budgetBytes, _ := codec.MarshalCanonical(synthBudget)
	upsertJobsTx(t, st,
		makeQueuedJob(JobKindSemanticSynthesis, "syn:sametick:1", ep1.RevisionID.String(), 0, 1, 1, effCfg.Hash(), &m, string(budgetBytes)),
		makeQueuedJob(JobKindSemanticSynthesis, "syn:sametick:2", ep2.RevisionID.String(), 0, 1, 1, effCfg.Hash(), &m, string(budgetBytes)),
	)

	var ranCount atomic.Int32
	sched, _ := New(Options{
		Store: st, Config: effCfg, Clock: clk, QuotaLedger: ledger, Semaphore: llm.NewDynamicSemaphore(4),
		LLMJobOverride: func(ctx context.Context, job store.Job, _ config.Config, _ [32]byte, _ time.Duration, nowUS int64) (Progress, error) {
			time.Sleep(25 * time.Millisecond)
			ranCount.Add(1)
			_ = completeJobWithUsageTx(ctx, st, job, "", `{"input_tokens":2000,"output_tokens":300,"calls":1,"wall_time_us":50000}`, nowUS)
			return Progress{Completed: 1}, nil
		},
	})
	if _, err := sched.RunOnce(context.Background()); err != nil || ranCount.Load() != 2 {
		t.Fatalf("expected both jobs completed in same tick: count=%d err=%v", ranCount.Load(), err)
	}
}

func TestRemainingDailyWallTime_ExcludesSelfCountsPeer(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 25, 14, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	cfg := config.DefaultConfig()
	cfg.Llm.Enabled, cfg.Llm.Model = true, "test-model"
	cfg.Llm.DailyWallTimeBudget, _ = config.DurationFromSeconds(90)
	effCfg, _ := config.NewEffectiveConfig(cfg)
	sched, _ := New(Options{Store: st, Config: effCfg, Clock: clk})

	m := cfg.Llm.Model
	leaseUntil := clk.NowUS() + int64(time.Minute/time.Microsecond)
	selfJob := makeQueuedJob(JobKindSemanticSynthesis, "syn:self-wall", "rev:self-wall", 0, 1, 1, effCfg.Hash(), &m,
		`{"max_input_tokens":100000,"max_output_tokens":8192,"max_calls":1,"max_wall_time_ms":60000}`)
	selfJob.JobID, selfJob.State, selfJob.LeaseUntilUS, selfJob.OccurredAtUS = "job:self-wall", "leased", &leaseUntil, clk.NowUS()
	upsertJobsTx(t, st, selfJob)

	if rem := sched.remainingDailyWallTime(context.Background(), cfg.Llm, clk.NowUS(), selfJob.JobID); rem != 90*time.Second {
		t.Fatalf("remainingDailyWallTime(self only) = %v, want 90s", rem)
	}
	peerJob := selfJob
	peerJob.JobID, peerJob.IdempotencyKey, peerJob.TargetRevision = "job:peer-wall", "syn:peer-wall", "rev:peer-wall"
	peerJob.BudgetJSON = `{"max_input_tokens":50000,"max_output_tokens":4096,"max_calls":1,"max_wall_time_ms":40000}`
	upsertJobsTx(t, st, peerJob)
	if rem := sched.remainingDailyWallTime(context.Background(), cfg.Llm, clk.NowUS(), selfJob.JobID); rem != 50*time.Second {
		t.Fatalf("remainingDailyWallTime(with 40s peer) = %v, want 50s", rem)
	}
}
