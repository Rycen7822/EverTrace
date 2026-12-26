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

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/dream"
	"evertrace/internal/forgetting"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/synthesis"
	"evertrace/internal/store"
)

func makeTestEffectiveConfig(t *testing.T, baseURL string, maxConc uint8) *config.EffectiveConfig {
	t.Helper()
	cfg := config.DefaultConfig()
	if baseURL != "" {
		u, err := config.ParseBaseURL(baseURL)
		if err != nil {
			t.Fatalf("parse base url %q: %v", baseURL, err)
		}
		cfg.Llm.BaseURL = u
	}
	cfg.Llm.Enabled = true
	cfg.Llm.Provider = "openai_compatible"
	cfg.Llm.Model = "test-model"
	cfg.Llm.APIKeyEnv = "TEST_EVERTRACE_LLM_KEY"
	cfg.Llm.MaxConcurrency = maxConc
	cfg.Dreaming.MaxLlmTasksPerRun = 8
	cfg.Dreaming.ForgettingEnabled = false
	eff, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig: %v", err)
	}
	return eff
}

func TestLLMPool_FourWayConcurrencyAndSameTargetSerialization(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)

	effCfg := makeTestEffectiveConfig(t, "http://127.0.0.1:9999/v1", 4)
	cfg := effCfg.Config()
	cfgHash := effCfg.Hash()
	sem := llm.NewDynamicSemaphore(4)

	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	m := cfg.Llm.Model

	synthBudget, _ := synthesis.SynthesisBudget(cfg.Llm, cfg.Dreaming.MaxWallTime.Duration())
	budgetBytes, _ := codec.MarshalCanonical(synthBudget)

	// Seed 4 distinct closed episodes (for 4-way concurrency) + 2 jobs sharing ep0's revision
	// (same target_revision -> MUST serialize!) + 1 serial deep_dream_v1 job.
	var eps [4]model.WorkEpisode
	for i := range eps {
		eps[i] = seedClosedEpisode(t, st, repoID, wtID, newTestObsID(fmt.Sprintf("pool-%d", i)), clk.NowUS())
	}

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		// Serial manual deep dream (runs BEFORE parallel batch!).
		ddBudget, _ := dream.JobBudget(cfg, cfg.Dreaming.MaxWallTime.Duration())
		ddBytes, _ := codec.MarshalCanonical(ddBudget)
		if err := tx.UpsertJob(makeQueuedJob(
			JobKindDeepDream,
			dream.ManualKeyPrefix+repoID.String()+":req-serial",
			repoID.String(),
			dream.ManualPriority, 10, 1, cfgHash, &m, string(ddBytes),
		)); err != nil {
			return err
		}

		// 4 parallel synthesis jobs on distinct targets (matching ep.SourceWatermark = 1).
		for _, ep := range eps {
			if err := tx.UpsertJob(makeQueuedJob(
				JobKindSemanticSynthesis,
				fmt.Sprintf("semantic_synthesis_v1:%s:0:1", ep.RevisionID),
				ep.RevisionID.String(),
				0, 1, 1, cfgHash, &m, string(budgetBytes),
			)); err != nil {
				return err
			}
		}

		// Second parallel job targeting eps[0].RevisionID (asset_extraction_v1 on same target_revision!).
		extJob := makeQueuedJob(
			JobKindAssetExtraction,
			"asset_extraction_v1:"+model.NewSemanticDigestID().String(),
			eps[0].RevisionID.String(),
			2, 1, 1, cfgHash, &m, string(budgetBytes),
		)
		return tx.UpsertJob(extJob)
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
		completedCount      atomic.Int32
	)

	// Make sure asset_extraction target check passes via custom override and direct claim:
	// Use 5 semantic_synthesis_v1 jobs where 2 share eps[0].RevisionID via distinct idempotency keys
	// so jobTargetIsCurrentInReader succeeds for all of them cleanly!
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		// Replace the asset_extraction job (which has no digest row) with a second synthesis job
		// sharing eps[0].RevisionID to test exact inFlightTargets mutual exclusion cleanly.
		if err := tx.Conn().Exec(`DELETE FROM jobs WHERE kind = 'asset_extraction_v1'`); err != nil {
			return err
		}
		return tx.UpsertJob(makeQueuedJob(
			JobKindSemanticSynthesis,
			fmt.Sprintf("semantic_synthesis_v1:%s:second", eps[0].RevisionID),
			eps[0].RevisionID.String(),
			0, 1, 1, cfgHash, &m, string(budgetBytes),
		))
	}); err != nil {
		t.Fatalf("replace same-target job: %v", err)
	}

	sched, err := New(Options{
		Store:     st,
		Config:    effCfg,
		Clock:     clk,
		Semaphore: sem,
		LLMJobOverride: func(ctx context.Context, job store.Job, _ config.Config, _ [32]byte, _ time.Duration, _ int64) (Progress, error) {
			if job.Kind == JobKindDeepDream {
				mu.Lock()
				if activeParallel != 0 {
					serialSawParallel = true
				}
				mu.Unlock()
			} else {
				permit, pErr := sem.Acquire(ctx)
				if pErr != nil {
					return Progress{}, pErr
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

				// Wait briefly so all 4 distinct targets overlap concurrently.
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
			_ = st.WithWriteTx(ctx, func(tx *store.Tx) error {
				done := job
				done.State = "succeeded"
				done.LeaseUntilUS = nil
				term := EncodeTerminalAudit("succeeded", "completed", nil)
				done.TerminalJSON = &term
				return tx.UpsertJob(done)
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

	if peakParallel != 4 {
		t.Fatalf("expected peak 4-way LLM concurrency, got %d", peakParallel)
	}
	if sameTargetCollision {
		t.Fatalf("inFlightTargets failed: same target_revision executed concurrently!")
	}
	if serialSawParallel {
		t.Fatalf("serial synthesis job overlapped with parallel workers!")
	}
	if got := completedCount.Load(); got != 6 {
		t.Fatalf("expected all 6 jobs (1 serial + 4 distinct + 1 serialized same-target) completed, got %d", got)
	}
}

func TestLLMPool_DynamicConcurrencyResizeLive(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 25, 11, 30, 0, 0, time.UTC))
	st := openTestStore(t, clk)

	eff4 := makeTestEffectiveConfig(t, "http://127.0.0.1:9999/v1", 4)
	sem := llm.NewDynamicSemaphore(4)
	sched, err := New(Options{
		Store:     st,
		Config:    eff4,
		Clock:     clk,
		Semaphore: sem,
	})
	if err != nil {
		t.Fatalf("New scheduler: %v", err)
	}

	// Hold 2 permits at limit=4.
	p1, err := sem.Acquire(context.Background())
	if err != nil {
		t.Fatalf("acquire p1: %v", err)
	}
	p2, err := sem.Acquire(context.Background())
	if err != nil {
		t.Fatalf("acquire p2: %v", err)
	}

	// Hot reload lowers max_concurrency 4 -> 1 while 2 permits are in-flight.
	eff1 := makeTestEffectiveConfig(t, "http://127.0.0.1:9999/v1", 1)
	sched.OnConfigReload(eff1)
	if sem.Limit() != 1 {
		t.Fatalf("expected DynamicSemaphore limit=1 after reload, got %d", sem.Limit())
	}

	// Third acquirer MUST block while inUse (2) >= limit (1).
	acquired3 := make(chan *llm.Permit, 1)
	go func() {
		p3, err := sem.Acquire(context.Background())
		if err == nil {
			acquired3 <- p3
		}
	}()

	select {
	case <-acquired3:
		t.Fatalf("3rd acquirer should block while limit=1 and 2 permits held")
	case <-time.After(40 * time.Millisecond):
	}

	// Releasing only p1 leaves inUse=1 == limit=1 -> still blocked!
	p1.Release()
	select {
	case <-acquired3:
		t.Fatalf("3rd acquirer should still block while 1 permit held at limit=1")
	case <-time.After(40 * time.Millisecond):
	}

	// Releasing p2 drops inUse=0 < 1 -> waiter acquires immediately!
	p2.Release()
	var p3 *llm.Permit
	select {
	case p3 = <-acquired3:
	case <-time.After(time.Second):
		t.Fatalf("3rd acquirer failed to wake after in-flight permits drained")
	}

	// Hot reload raises max_concurrency 1 -> 4 while p3 is held -> 3 more acquire immediately!
	sched.OnConfigReload(eff4)
	if sem.Limit() != 4 {
		t.Fatalf("expected DynamicSemaphore limit=4 after reload, got %d", sem.Limit())
	}
	extras := make([]*llm.Permit, 3)
	for i := range extras {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		p, err := sem.Acquire(ctx)
		cancel()
		if err != nil {
			t.Fatalf("acquire extra[%d] after resize 1->4: %v", i, err)
		}
		extras[i] = p
	}
	p3.Release()
	for _, p := range extras {
		p.Release()
	}
	if sem.InUse() != 0 {
		t.Fatalf("permit leak: expected InUse=0, got %d", sem.InUse())
	}
}

func TestDeferLLMBudget_800d3a56_InFlightLeasedNeverParksToMidnight(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)

	// Daily budget = 150,000 input tokens: enough for ONE worst-case 100k reservation, NOT two!
	cfg := config.DefaultConfig()
	cfg.Llm.Enabled = true
	cfg.Llm.Model = "test-model"
	cfg.Llm.DailyInputTokenBudget = 150_000
	cfg.Llm.DailyOutputTokenBudget = 50_000
	cfg.Llm.DailyCallBudget = 50
	cfg.Dreaming.ForgettingEnabled = false
	effCfg, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig: %v", err)
	}
	cfgHash := effCfg.Hash()

	ledger, err := llm.NewQuotaLedger(st.DataDir(), llm.WithQuotaClock(clk))
	if err != nil {
		t.Fatalf("NewQuotaLedger: %v", err)
	}

	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	epA := seedClosedEpisode(t, st, repoID, wtID, newTestObsID("budget-A"), clk.NowUS())
	epB := seedClosedEpisode(t, st, repoID, wtID, newTestObsID("budget-B"), clk.NowUS())
	epC := seedClosedEpisode(t, st, repoID, wtID, newTestObsID("budget-C"), clk.NowUS())

	synthBudget, _ := synthesis.SynthesisBudget(cfg.Llm, cfg.Dreaming.MaxWallTime.Duration())
	budgetBytes, _ := codec.MarshalCanonical(synthBudget)
	m := cfg.Llm.Model

	jobA := makeQueuedJob(JobKindSemanticSynthesis, "syn:A", epA.RevisionID.String(), 0, 1, 1, cfgHash, &m, string(budgetBytes))
	jobB := makeQueuedJob(JobKindSemanticSynthesis, "syn:B", epB.RevisionID.String(), 0, 1, 1, cfgHash, &m, string(budgetBytes))
	jobC := makeQueuedJob(JobKindSemanticSynthesis, "syn:C", epC.RevisionID.String(), 0, 1, 1, cfgHash, &m, string(budgetBytes))

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		for _, j := range []store.Job{jobA, jobB, jobC} {
			if err := tx.UpsertJob(j); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("insert jobs: %v", err)
	}

	sched, err := New(Options{
		Store:       st,
		Config:      effCfg,
		Clock:       clk,
		QuotaLedger: ledger,
	})
	if err != nil {
		t.Fatalf("New scheduler: %v", err)
	}
	if err := sched.IdleTracker().Refresh(context.Background(), st); err != nil {
		t.Fatalf("refresh idle: %v", err)
	}

	// 1. Claim Job A -> succeeds and enters Leased (holding 100k worst-case reservation).
	claimedA, err := sched.ClaimJob(context.Background(), jobA, cfg, cfgHash, sched.IdleTracker(), clk.NowUS())
	if err != nil || claimedA == nil || claimedA.State != "leased" {
		t.Fatalf("expected Job A leased, got (%+v, %v)", claimedA, err)
	}

	// 2. Try to claim Job B while Job A is Leased:
	//    100k + 100k > 150k, BUT Job A is Leased!
	//    CRITICAL (800d3a56): Job B MUST defer silently with backoff_until_us == NULL!
	claimedB, err := sched.ClaimJob(context.Background(), jobB, cfg, cfgHash, sched.IdleTracker(), clk.NowUS())
	if err != nil {
		t.Fatalf("ClaimJob(B): %v", err)
	}
	if claimedB != nil {
		t.Fatalf("expected Job B deferred while Job A holds 100k reservation, got %+v", claimedB)
	}
	var liveB *store.Job
	_ = st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		liveB, err = rx.GetJob(jobB.JobID)
		return err
	})
	if liveB.State != "queued" || liveB.BackoffUntilUS != nil {
		t.Fatalf("800d3a56 REGRESSION: Job B was parked while Job A is Leased! state=%q backoff=%v",
			liveB.State, liveB.BackoffUntilUS)
	}

	// 3. Job A completes using only 2,000 actual tokens -> releases its 100k reservation!
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		epAID := epA.EpisodeID.String()
		epARev := epA.RevisionID.String()
		if err := tx.UpsertDerivationRun(store.DerivationRun{
			DerivationRunID:   model.NewSemanticDerivationRunID().String(),
			EpisodeID:         &epAID,
			EpisodeRevisionID: &epARev,
			ToWatermark:       1,
			Status:            "succeeded",
			Fingerprint:       make([]byte, 32),
			CreatedAtUS:       clk.NowUS(),
			UsageJSON:         `{"input_tokens":2000,"output_tokens":500,"calls":1,"wall_time_us":100000}`,
			PayloadJSON:       `{}`,
		}); err != nil {
			return err
		}
		doneA := *claimedA
		doneA.State = "succeeded"
		doneA.LeaseUntilUS = nil
		term := EncodeTerminalAudit("succeeded", "completed", nil)
		doneA.TerminalJSON = &term
		return tx.UpsertJob(doneA)
	}); err != nil {
		t.Fatalf("complete Job A: %v", err)
	}

	// 4. Now Job B MUST claim immediately (2k + 100k <= 150k)!
	claimedB, err = sched.ClaimJob(context.Background(), jobB, cfg, cfgHash, sched.IdleTracker(), clk.NowUS())
	if err != nil || claimedB == nil || claimedB.State != "leased" {
		t.Fatalf("expected Job B to claim immediately after Job A settled, got (%+v, %v)", claimedB, err)
	}

	// 5. Job B completes consuming 140,000 actual tokens (total = 142,000, NO LLM job Leased).
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		epBID := epB.EpisodeID.String()
		epBRev := epB.RevisionID.String()
		if err := tx.UpsertDerivationRun(store.DerivationRun{
			DerivationRunID:   model.NewSemanticDerivationRunID().String(),
			EpisodeID:         &epBID,
			EpisodeRevisionID: &epBRev,
			ToWatermark:       1,
			Status:            "succeeded",
			Fingerprint:       make([]byte, 32),
			CreatedAtUS:       clk.NowUS(),
			UsageJSON:         `{"input_tokens":140000,"output_tokens":500,"calls":1,"wall_time_us":100000}`,
			PayloadJSON:       `{}`,
		}); err != nil {
			return err
		}
		doneB := *claimedB
		doneB.State = "succeeded"
		doneB.LeaseUntilUS = nil
		term := EncodeTerminalAudit("succeeded", "completed", nil)
		doneB.TerminalJSON = &term
		return tx.UpsertJob(doneB)
	}); err != nil {
		t.Fatalf("complete Job B: %v", err)
	}

	// 6. Now NO LLM job is Leased and daily budget is genuinely exhausted (142k + 100k > 150k):
	//    Job C MUST be parked until next UTC midnight!
	claimedC, err := sched.ClaimJob(context.Background(), jobC, cfg, cfgHash, sched.IdleTracker(), clk.NowUS())
	if err != nil || claimedC != nil {
		t.Fatalf("expected Job C deferred to UTC midnight, got (%+v, %v)", claimedC, err)
	}
	var liveC *store.Job
	_ = st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		liveC, err = rx.GetJob(jobC.JobID)
		return err
	})
	wantMidnight := llm.NextUTCMidnightUS(clk.NowUS())
	if liveC.State != "queued" || liveC.BackoffUntilUS == nil || *liveC.BackoffUntilUS != wantMidnight {
		t.Fatalf("expected Job C parked until UTC midnight %d, got state=%q backoff=%v",
			wantMidnight, liveC.State, liveC.BackoffUntilUS)
	}
}

func TestNonSynthesisClaimSettlement_NoLeakNoDoubleCount(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 25, 13, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	ledger, err := llm.NewQuotaLedger(st.DataDir(), llm.WithQuotaClock(clk))
	if err != nil {
		t.Fatalf("NewQuotaLedger: %v", err)
	}

	cfg := config.DefaultConfig().Llm
	cfg.DailyInputTokenBudget = 120_000
	cfg.DailyCallBudget = 10

	var cfgHash [32]byte
	m := cfg.Model
	inMax := uint64(100_000)
	outMax := uint64(4_096)
	calls := uint32(2)
	bBytes, _ := codec.MarshalCanonical(llm.JobBudget{
		MaxInputTokens:  &inMax,
		MaxOutputTokens: &outMax,
		MaxCalls:        &calls,
		MaxWallTimeMs:   30_000,
	})
	reserved := llm.ClaimReservation(llm.JobBudget{
		MaxInputTokens:  &inMax,
		MaxOutputTokens: &outMax,
		MaxCalls:        &calls,
		MaxWallTimeMs:   30_000,
	})

	// 1. Succeeded asset_extraction_v1 releases its 100k SQLite reservation and settles 1,500 actual tokens.
	extJob := makeQueuedJob(JobKindAssetExtraction, "ext:1", "rev:1", 2, 1, 1, cfgHash, &m, string(bBytes))
	extJob.State = "succeeded"
	termOK := EncodeTerminalAudit("succeeded", "completed", nil)
	extJob.TerminalJSON = &termOK
	extJob.OccurredAtUS = clk.NowUS()
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(extJob)
	}); err != nil {
		t.Fatalf("upsert ext job: %v", err)
	}
	spent := llm.Usage{InputTokens: 1_500, OutputTokens: 300, Calls: 1, WallTimeUS: 50_000}
	if err := llm.SettleNonSynthesisUsage(context.Background(), ledger, JobKindAssetExtraction, "succeeded", "completed", spent, reserved, clk.NowUS()); err != nil {
		t.Fatalf("settle succeeded: %v", err)
	}

	// Verify total daily usage == 1,500 (NOT 100,000 leaked!) so another 100k job is admitted.
	dailySrc := llm.NewDerivationDailyUsageSource(st.ReadDailyLLMUsage)
	allowed, hasLeased, err := ledger.CanAdmitLocked(context.Background(), dailySrc, cfg, reserved, clk.NowUS())
	if err != nil || !allowed || hasLeased {
		t.Fatalf("expected non-synthesis succeeded claim released (allowed=true, hasLeased=false), got (%v, %v, %v)", allowed, hasLeased, err)
	}

	// 2. Failed non-synthesis job with source_unavailable keeps its SQLite reservation -> SettleNonSynthesisUsage
	// records SubUsage(spent, reserved) == 0, preventing double-counting!
	failJob := makeQueuedJob(JobKindProcedureDistillation, "distill:fail", "repo:1", 3, 1, 1, cfgHash, &m, string(bBytes))
	failJob.State = "failed"
	termFail := EncodeTerminalAudit("failed", "source_unavailable", nil)
	failJob.TerminalJSON = &termFail
	failJob.OccurredAtUS = clk.NowUS()
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(failJob)
	}); err != nil {
		t.Fatalf("upsert fail job: %v", err)
	}
	beforeInteractive := ledger.InteractiveUsage(clk.NowUS())
	if err := llm.SettleNonSynthesisUsage(context.Background(), ledger, JobKindProcedureDistillation, "failed", "source_unavailable", spent, reserved, clk.NowUS()); err != nil {
		t.Fatalf("settle failed: %v", err)
	}
	afterInteractive := ledger.InteractiveUsage(clk.NowUS())
	if afterInteractive != beforeInteractive {
		t.Fatalf("double-count regression: interactive usage changed from %+v to %+v when claim remained charged", beforeInteractive, afterInteractive)
	}
}

func TestCircuitBreaker_642e259f_QuotaExhaustionAntiSpikeAndFlatMemory(t *testing.T) {
	cases := []struct {
		name            string
		statusCode      int
		retryAfterHdr   string
		minCooldownSecs time.Duration
	}{
		{name: "HTTP_401_Auth", statusCode: http.StatusUnauthorized, minCooldownSecs: 300 * time.Second},
		{name: "HTTP_402_QuotaExhausted", statusCode: http.StatusPaymentRequired, minCooldownSecs: 300 * time.Second},
		{name: "HTTP_403_Forbidden", statusCode: http.StatusForbidden, minCooldownSecs: 300 * time.Second},
		{name: "HTTP_429_RateLimit_RetryAfter", statusCode: http.StatusTooManyRequests, retryAfterHdr: "120", minCooldownSecs: 120 * time.Second},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var httpHits atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			cfg := effCfg.Config()
			cfgHash := effCfg.Hash()

			cb := llm.NewCircuitBreaker(clk)
			sem := llm.NewDynamicSemaphore(4)
			client, err := llm.NewSemanticClient(
				cfg.Llm,
				llm.WithClock(clk),
				llm.WithCircuitBreaker(cb),
				llm.WithSemaphore(sem),
				llm.WithEnvLookup(func(key string) (string, bool) {
					return "sk-test-token", true
				}),
			)
			if err != nil {
				t.Fatalf("NewSemanticClient: %v", err)
			}

			// Seed 12 closed episodes with pending synthesis deltas.
			repoID := model.NewRepositoryID()
			wtID := model.NewWorktreeID()
			for i := 0; i < 12; i++ {
				seedClosedEpisode(t, st, repoID, wtID, newTestObsID(fmt.Sprintf("circuit-%d", i)), clk.NowUS())
			}

			sched, err := New(Options{
				Store:          st,
				Config:         effCfg,
				Clock:          clk,
				LLMClient:      client,
				CircuitBreaker: cb,
				Semaphore:      sem,
			})
			if err != nil {
				t.Fatalf("New scheduler: %v", err)
			}

			// Tick 1: plans synthesis jobs, dispatches batch -> 1st failure trips circuit breaker immediately!
			out1, err := sched.RunOnce(context.Background())
			if err != nil {
				t.Fatalf("tick 1 RunOnce: %v", err)
			}
			// Under 4-way concurrency, at most 4 in-flight requests could start simultaneously before
			// the first 402 response arrives; once tripped, stopClaiming halts all remaining claims!
			hitsAfterTick1 := httpHits.Load()
			if hitsAfterTick1 == 0 || hitsAfterTick1 > 4 {
				t.Fatalf("expected 1..4 initial HTTP hits before circuit trip, got %d", hitsAfterTick1)
			}
			if out1.CooldownRem < tc.minCooldownSecs {
				t.Fatalf("expected cooldown >= %v, got %v", tc.minCooldownSecs, out1.CooldownRem)
			}
			if out1.Progress.Retryable {
				t.Fatalf("642e259f REGRESSION: synthesis-only tick under open circuit returned Retryable=true (5s retry storm!)")
			}

			// Capture heap baseline BEFORE 100 stress iterations while circuit is open.
			runtime.GC()
			var memBefore runtime.MemStats
			runtime.ReadMemStats(&memBefore)

			// Stress test: 100 consecutive ticks while provider is in quota-exhausted cooldown!
			for i := 0; i < 100; i++ {
				out, err := sched.RunOnce(context.Background())
				if err != nil {
					t.Fatalf("stress tick %d: %v", i, err)
				}
				if out.Progress.Retryable {
					t.Fatalf("stress tick %d set Retryable=true under open circuit", i)
				}
				if out.NextWakeAt == nil {
					t.Fatalf("stress tick %d missing NextWakeAt", i)
				}
				if wakeDur := out.NextWakeAt.Sub(clk.Now()); wakeDur < tc.minCooldownSecs-time.Second {
					t.Fatalf("stress tick %d scheduled short wake %v instead of cooldown %v", i, wakeDur, tc.minCooldownSecs)
				}
			}

			// ZERO additional HTTP calls during all 100 stress ticks!
			if gotHits := httpHits.Load(); gotHits != hitsAfterTick1 {
				t.Fatalf("642e259f REGRESSION: expected 0 retries during open circuit, got %d extra HTTP hits", gotHits-hitsAfterTick1)
			}

			// Verify flat HeapAlloc (no 300MB+ snapshot-reload memory spike!).
			runtime.GC()
			var memAfter runtime.MemStats
			runtime.ReadMemStats(&memAfter)
			var heapGrowth int64
			if memAfter.HeapAlloc > memBefore.HeapAlloc {
				heapGrowth = int64(memAfter.HeapAlloc - memBefore.HeapAlloc)
			}
			const maxAllowedGrowth = 16 * 1024 * 1024 // 16 MiB generous ceiling vs 300MB+ regression
			if heapGrowth > maxAllowedGrowth {
				t.Fatalf("642e259f REGRESSION: heap grew by %d bytes over 100 quota-exhausted ticks (limit %d)", heapGrowth, maxAllowedGrowth)
			}

			// Capture backoff liveness: even while LLM circuit is open for 300s, a capture job
			// with a 5s backoff MUST still wake ComputeNextWakeAt in 5s!
			capBackoff := clk.NowUS() + 5_000_000
			capJob := makeQueuedJob(JobKindCaptureReconciliation, "cap:live", "obs:live", 0, 1, 1, cfgHash, nil, "")
			capJob.BackoffUntilUS = &capBackoff
			if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
				return tx.UpsertJob(capJob)
			}); err != nil {
				t.Fatalf("insert capture job: %v", err)
			}
			wakeAt, err := sched.ComputeNextWakeAt(context.Background(), false)
			if err != nil {
				t.Fatalf("ComputeNextWakeAt: %v", err)
			}
			if d := wakeAt.Sub(clk.Now()); d > 6*time.Second {
				t.Fatalf("capture backoff starved behind LLM cooldown: wake delay=%v", d)
			}
		})
	}
}

func TestPlanIncompatibleJobs_ConfigReloadEvictionAndImmediateWakeup(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 25, 15, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)

	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "config.toml")

	cfg1 := config.DefaultConfig()
	cfg1.Runtime.DataDir = st.DataDir()
	cfg1.Llm.Enabled = true
	cfg1.Llm.Model = "model-v1"
	cfg1.Llm.MaxConcurrency = 2
	cfg1.Dreaming.ForgettingEnabled = false
	eff1, err := config.NewEffectiveConfig(cfg1)
	if err != nil {
		t.Fatalf("NewEffectiveConfig v1: %v", err)
	}
	toml1, err := eff1.ToTOML()
	if err != nil {
		t.Fatalf("ToTOML v1: %v", err)
	}
	if err := os.WriteFile(cfgPath, []byte(toml1), 0o600); err != nil {
		t.Fatalf("write config.toml: %v", err)
	}

	cfgMgr, err := config.NewManager(cfgPath, eff1, config.ManagerHooks{})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	cb := llm.NewCircuitBreaker(clk)
	sem := llm.NewDynamicSemaphore(2)
	endpoint, _ := llm.LLMEndpointForConfig(cfg1.Llm)
	// Trip circuit breaker before reload to prove reload resets it immediately.
	cb.RecordHTTPFailure(endpoint, http.StatusPaymentRequired, 0)
	if cb.CooldownRemaining(endpoint) == 0 {
		t.Fatalf("expected tripped circuit before reload")
	}

	// Seed jobs under old config hash:
	//  - queued deep_dream_v1 with future backoff (must be evicted WITHOUT leasing, attempt stays 1!)
	//  - queued asset_extraction_v1 (must be evicted WITHOUT leasing, attempt stays 1!)
	//  - queued retired phase_refinement_v1 & procedure_review_v1 (must be evicted!)
	//  - queued session_import_v1 (must be evicted AND replaced with new config_hash!)
	oldHash := eff1.Hash()
	m1 := cfg1.Llm.Model
	futureBackoff := clk.NowUS() + 3_600_000_000
	ddOld := makeQueuedJob(JobKindDeepDream, "deep_dream_v1:repo:old:1", model.NewRepositoryID().String(), 4, 1, 1, oldHash, &m1, "")
	ddOld.BackoffUntilUS = &futureBackoff
	extOld := makeQueuedJob(JobKindAssetExtraction, "asset_extraction_v1:old", model.NewRevisionID().String(), 2, 1, 1, oldHash, &m1, "")
	retPhase := makeQueuedJob(JobKindRetiredPhaseRefinement, "phase:old", "rev:p1", 1, 1, 1, oldHash, &m1, "")
	retProc := makeQueuedJob(JobKindRetiredProcedureReview, "proc_rev:old", "rev:p2", 1, 1, 1, oldHash, nil, "")
	impOld := makeQueuedJob(JobKindSessionImport, "session_import:codex:reload-test", "src:r1", 1, 1, 1, oldHash, nil, `{"max_items":16,"max_bytes":262144,"max_wall_time_ms":250}`)
	impOld.AlgorithmRevision = "session_import_v2"

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		for _, j := range []store.Job{ddOld, extOld, retPhase, retProc, impOld} {
			if err := tx.UpsertJob(j); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed old jobs: %v", err)
	}

	sched, err := New(Options{
		Store:          st,
		ConfigManager:  cfgMgr,
		Clock:          clk,
		CircuitBreaker: cb,
		Semaphore:      sem,
	})
	if err != nil {
		t.Fatalf("New scheduler: %v", err)
	}

	// Start scheduler loop; tick 1 will sleep because circuit is open and jobs are current for v1
	// (except retired jobs, which evict immediately on tick 1).
	runCtx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()
	loopDone := sched.Start(runCtx)
	defer func() {
		_ = sched.Stop(context.Background())
		<-loopDone
	}()

	// Wait briefly so tick 1 completes and scheduler parks on its long sleep timer.
	time.Sleep(80 * time.Millisecond)

	// Perform optimistic config write + hot reload changing model & max_concurrency 2 -> 4!
	_, rawSHA, err := cfgMgr.ReadEditable(context.Background())
	if err != nil {
		t.Fatalf("ReadEditable: %v", err)
	}
	cfg2 := cfg1
	cfg2.Llm.Model = "model-v2"
	cfg2.Llm.MaxConcurrency = 4
	eff2, err := config.NewEffectiveConfig(cfg2)
	if err != nil {
		t.Fatalf("NewEffectiveConfig v2: %v", err)
	}
	toml2, err := eff2.ToTOML()
	if err != nil {
		t.Fatalf("ToTOML v2: %v", err)
	}

	reloadStart := time.Now()
	res, err := cfgMgr.WriteOptimistic(context.Background(), toml2, rawSHA)
	if err != nil || res.Outcome != config.ReloadOutcomeApplied {
		t.Fatalf("WriteOptimistic reload failed: res=%+v err=%v", res, err)
	}

	// 1. Circuit breaker MUST be reset immediately and semaphore resized 2 -> 4!
	if cb.CooldownRemaining(endpoint) != 0 {
		t.Fatalf("expected circuit breaker reset immediately on config reload")
	}
	if sem.Limit() != 4 {
		t.Fatalf("expected DynamicSemaphore resized to 4 on reload, got %d", sem.Limit())
	}

	// 2. Scheduler MUST wake immediately (<< 1s debounce) and evict all stale-hash jobs WITHOUT leasing!
	deadline := time.Now().Add(2 * time.Second)
	for {
		var ddCur, extCur, impCur, impLatest *store.Job
		_ = st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
			ddCur, _ = rx.GetJob(ddOld.JobID)
			extCur, _ = rx.GetJob(extOld.JobID)
			impCur, _ = rx.GetJob(impOld.JobID)
			impLatest, _ = rx.LatestJobByIdempotencyKey(JobKindSessionImport, impOld.IdempotencyKey)
			return nil
		})
		if ddCur != nil && ddCur.State == "failed" &&
			extCur != nil && extCur.State == "failed" &&
			impCur != nil && impCur.State == "failed" &&
			impLatest != nil && impLatest.JobID != impOld.JobID && impLatest.ConfigHash == eff2.Hash() {
			// Verify eviction happened WITHOUT holding a lease (attempt stayed 1!) and quickly!
			if ddCur.Attempt != 1 || extCur.Attempt != 1 || impCur.Attempt != 1 {
				t.Fatalf("evicted jobs must NOT hold a lease / increment attempt: dd=%d ext=%d imp=%d",
					ddCur.Attempt, extCur.Attempt, impCur.Attempt)
			}
			if audit, ok := DecodeTerminalAudit(ddCur.TerminalJSON); !ok || audit.Reason != "unsupported" {
				t.Fatalf("expected failed/unsupported audit on ddOld, got %+v", audit)
			}
			if elapsed := time.Since(reloadStart); elapsed > 1500*time.Millisecond {
				t.Fatalf("scheduler wakeup after config reload was too slow: %v", elapsed)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for immediate config-reload eviction (dd=%+v ext=%+v imp=%+v latest=%+v)",
				ddCur, extCur, impCur, impLatest)
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func TestScheduler_ManualDeepDreamBypassAndForgettingWhenLLMDisabled(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 25, 15, 30, 0, 0, time.UTC))
	st := openTestStore(t, clk)

	// Part 1: Manual deep_dream_v1 bypasses max_llm_tasks_per_run == 0 AND open LLM cooldown!
	cfg := config.DefaultConfig()
	cfg.Llm.Enabled = true
	cfg.Llm.Model = "test-model"
	cfg.Dreaming.IdleEnabled = false
	cfg.Dreaming.DeepEnabled = false
	cfg.Dreaming.MaxLlmTasksPerRun = 0
	cfg.Dreaming.ForgettingEnabled = false
	effCfg, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig: %v", err)
	}
	cfgHash := effCfg.Hash()

	cb := llm.NewCircuitBreaker(clk)
	endpoint, _ := llm.LLMEndpointForConfig(cfg.Llm)
	cb.RecordHTTPFailure(endpoint, http.StatusPaymentRequired, 0)
	if cb.CooldownRemaining(endpoint) == 0 {
		t.Fatalf("expected open circuit breaker")
	}

	repoID := model.NewRepositoryID()
	m := cfg.Llm.Model
	ddBudget, _ := dream.JobBudget(cfg, cfg.Dreaming.MaxWallTime.Duration())
	ddBytes, _ := codec.MarshalCanonical(ddBudget)
	manualJob := makeQueuedJob(
		JobKindDeepDream,
		dream.ManualKeyPrefix+repoID.String()+":req-bypass",
		repoID.String(),
		dream.ManualPriority, 1, 1, cfgHash, &m, string(ddBytes),
	)
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(manualJob)
	}); err != nil {
		t.Fatalf("seed manual deep dream: %v", err)
	}

	var ranManual atomic.Bool
	sched, err := New(Options{
		Store:          st,
		Config:         effCfg,
		Clock:          clk,
		CircuitBreaker: cb,
		LLMJobOverride: func(ctx context.Context, job store.Job, _ config.Config, _ [32]byte, _ time.Duration, _ int64) (Progress, error) {
			if dream.IsManualJob(job) {
				ranManual.Store(true)
			}
			_ = st.WithWriteTx(ctx, func(tx *store.Tx) error {
				done := job
				done.State = "succeeded"
				done.LeaseUntilUS = nil
				term := EncodeTerminalAudit("succeeded", "completed", nil)
				done.TerminalJSON = &term
				return tx.UpsertJob(done)
			})
			return Progress{Completed: 1}, nil
		},
	})
	if err != nil {
		t.Fatalf("New scheduler: %v", err)
	}
	if _, err := sched.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce manual bypass: %v", err)
	}
	if !ranManual.Load() {
		t.Fatalf("manual deep_dream_v1 failed to bypass max_llm_tasks_per_run=0 / idle_enabled=false / open cooldown")
	}

	// Part 2: Deterministic mechanical forgetting runs cleanly even when llm.enabled == false!
	cfgNoLLM := config.DefaultConfig()
	cfgNoLLM.Llm.Enabled = false
	cfgNoLLM.Dreaming.ForgettingEnabled = true
	effNoLLM, err := config.NewEffectiveConfig(cfgNoLLM)
	if err != nil {
		t.Fatalf("NewEffectiveConfig no-llm: %v", err)
	}
	forgEngine, err := forgetting.New(st, forgetting.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("forgetting.New: %v", err)
	}
	schedNoLLM, err := New(Options{
		Store:      st,
		Config:     effNoLLM,
		Clock:      clk,
		Forgetting: forgEngine,
	})
	if err != nil {
		t.Fatalf("New scheduler no-llm: %v", err)
	}
	if _, err := schedNoLLM.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce forgetting with llm disabled: %v", err)
	}
	if got := forgEngine.Overlay().LastSweepAtUS(); got != clk.NowUS() {
		t.Fatalf("expected mechanical forgetting sweep at %d with llm.enabled=false, got %d", clk.NowUS(), got)
	}
}

func TestDeferLLMBudget_800d3a56_SameTickConcurrentSettle(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 25, 12, 30, 0, 0, time.UTC))
	st := openTestStore(t, clk)

	cfg := config.DefaultConfig()
	cfg.Llm.Enabled = true
	cfg.Llm.Model = "test-model"
	cfg.Llm.MaxConcurrency = 4
	cfg.Llm.DailyInputTokenBudget = 150_000
	cfg.Llm.DailyOutputTokenBudget = 50_000
	cfg.Llm.DailyCallBudget = 50
	cfg.Dreaming.MaxLlmTasksPerRun = 4
	cfg.Dreaming.ForgettingEnabled = false
	effCfg, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig: %v", err)
	}
	cfgHash := effCfg.Hash()

	ledger, err := llm.NewQuotaLedger(st.DataDir(), llm.WithQuotaClock(clk))
	if err != nil {
		t.Fatalf("NewQuotaLedger: %v", err)
	}

	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	ep1 := seedClosedEpisode(t, st, repoID, wtID, newTestObsID("sametick-1"), clk.NowUS())
	ep2 := seedClosedEpisode(t, st, repoID, wtID, newTestObsID("sametick-2"), clk.NowUS())

	synthBudget, _ := synthesis.SynthesisBudget(cfg.Llm, cfg.Dreaming.MaxWallTime.Duration())
	budgetBytes, _ := codec.MarshalCanonical(synthBudget)
	m := cfg.Llm.Model
	job1 := makeQueuedJob(JobKindSemanticSynthesis, "syn:sametick:1", ep1.RevisionID.String(), 0, 1, 1, cfgHash, &m, string(budgetBytes))
	job2 := makeQueuedJob(JobKindSemanticSynthesis, "syn:sametick:2", ep2.RevisionID.String(), 0, 1, 1, cfgHash, &m, string(budgetBytes))

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertJob(job1); err != nil {
			return err
		}
		return tx.UpsertJob(job2)
	}); err != nil {
		t.Fatalf("seed same-tick jobs: %v", err)
	}

	var ranCount atomic.Int32
	sched, err := New(Options{
		Store:       st,
		Config:      effCfg,
		Clock:       clk,
		QuotaLedger: ledger,
		Semaphore:   llm.NewDynamicSemaphore(4),
		LLMJobOverride: func(ctx context.Context, job store.Job, _ config.Config, _ [32]byte, _ time.Duration, nowUS int64) (Progress, error) {
			time.Sleep(25 * time.Millisecond)
			ranCount.Add(1)
			_ = st.WithWriteTx(ctx, func(tx *store.Tx) error {
				epRev := job.TargetRevision
				if err := tx.UpsertDerivationRun(store.DerivationRun{
					DerivationRunID:   model.NewSemanticDerivationRunID().String(),
					EpisodeRevisionID: &epRev,
					ToWatermark:       1,
					Status:            "succeeded",
					Fingerprint:       make([]byte, 32),
					CreatedAtUS:       nowUS,
					UsageJSON:         `{"input_tokens":2000,"output_tokens":300,"calls":1,"wall_time_us":50000}`,
					PayloadJSON:       `{}`,
				}); err != nil {
					return err
				}
				done := job
				done.State = "succeeded"
				done.LeaseUntilUS = nil
				term := EncodeTerminalAudit("succeeded", "completed", nil)
				done.TerminalJSON = &term
				return tx.UpsertJob(done)
			})
			return Progress{Completed: 1}, nil
		},
	})
	if err != nil {
		t.Fatalf("New scheduler: %v", err)
	}

	// Single RunOnce tick: job1 claims (100k reserved), job2 sees in-flight leased & yields WITHOUT
	// UTC-midnight backoff, drains job1 (settles at 2k), then immediately claims & completes job2!
	if _, err := sched.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if got := ranCount.Load(); got != 2 {
		t.Fatalf("expected both jobs to complete in the same tick without midnight parking, got %d", got)
	}
}

func TestRemainingDailyWallTime_ExcludesSelfCountsPeer(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 25, 14, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)

	cfg := config.DefaultConfig()
	cfg.Llm.Enabled = true
	cfg.Llm.Model = "test-model"
	if d, ok := config.DurationFromSeconds(90); ok {
		cfg.Llm.DailyWallTimeBudget = d
	}
	effCfg, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig: %v", err)
	}
	cfgHash := effCfg.Hash()

	sched, err := New(Options{
		Store:  st,
		Config: effCfg,
		Clock:  clk,
	})
	if err != nil {
		t.Fatalf("New scheduler: %v", err)
	}

	m := cfg.Llm.Model
	leaseUntil := clk.NowUS() + int64(time.Minute/time.Microsecond)
	selfJob := store.Job{
		JobID:             "job:self-wall",
		IdempotencyKey:    "syn:self-wall",
		Kind:              JobKindSemanticSynthesis,
		TargetRevision:    "rev:self-wall",
		TargetWatermark:   1,
		TargetGeneration:  1,
		AlgorithmRevision: JobKindSemanticSynthesis,
		ModelID:           &m,
		State:             "leased",
		Attempt:           1,
		ConfigHash:        cfgHash,
		LeaseUntilUS:      &leaseUntil,
		BudgetJSON:        `{"max_input_tokens":100000,"max_output_tokens":8192,"max_calls":1,"max_wall_time_ms":60000}`,
		OccurredAtUS:      clk.NowUS(),
	}
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(selfJob)
	}); err != nil {
		t.Fatalf("seed self leased job: %v", err)
	}

	// Self leased job (60s) must NOT reduce its own remaining daily wall time (full 90s remains).
	if rem := sched.remainingDailyWallTime(context.Background(), cfg.Llm, clk.NowUS(), selfJob.JobID); rem != 90*time.Second {
		t.Fatalf("remainingDailyWallTime(self only) = %v, want 90s", rem)
	}

	// A second concurrent leased peer (40s) MUST be counted, leaving 50s for self.
	peerJob := selfJob
	peerJob.JobID = "job:peer-wall"
	peerJob.IdempotencyKey = "syn:peer-wall"
	peerJob.TargetRevision = "rev:peer-wall"
	peerJob.BudgetJSON = `{"max_input_tokens":50000,"max_output_tokens":4096,"max_calls":1,"max_wall_time_ms":40000}`
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(peerJob)
	}); err != nil {
		t.Fatalf("seed peer leased job: %v", err)
	}
	if rem := sched.remainingDailyWallTime(context.Background(), cfg.Llm, clk.NowUS(), selfJob.JobID); rem != 50*time.Second {
		t.Fatalf("remainingDailyWallTime(with 40s peer) = %v, want 50s", rem)
	}
}
