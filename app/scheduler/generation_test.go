package scheduler

import (
	"context"
	"sync"
	"testing"
	"time"

	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/storage/store"
)

func TestGeneration_SupersedeOnEnqueueClaimAndRunOnce(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 26, 1, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	effCfg := config.DefaultEffectiveConfig()
	cfg, cfgHash := effCfg.Config(), effCfg.Hash()
	m := cfg.Llm.Model

	// Supersede-on-enqueue marks older queued row failed/stale_generation.
	j1 := makeQueuedJob(JobKindSessionImport, "norm:enq", "obs:1", 5, 1, 1, cfgHash, nil, "")
	j2 := makeQueuedJob(JobKindSessionImport, "norm:enq", "obs:2", 5, 2, 2, cfgHash, nil, "")
	upsertJobsTx(t, st, j1)
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return enqueueJobsTx(tx, []store.Job{j2}, clk.NowUS())
	}); err != nil {
		t.Fatalf("enqueueJobsTx: %v", err)
	}
	assertFailedStaleGeneration(t, mustGetJob(t, st, j1.JobID), "j1 superseded on enqueue")

	// ClaimJob rejects older gen behind queued/leased/succeeded/failed higher gen, scoped by kind.
	sched, err := New(Options{Store: st, Config: effCfg, Clock: clk})
	if err != nil {
		t.Fatalf("New scheduler: %v", err)
	}
	leaseUntil := clk.NowUS() + 5_000_000
	for _, state := range []string{"queued", "leased", "succeeded", "failed"} {
		t.Run("higher_gen_"+state, func(t *testing.T) {
			idem := "norm:state:" + state
			oldJ := makeQueuedJob(JobKindSessionImport, idem, "obs:1", 5, 1, 1, cfgHash, nil, "")
			newJ := makeQueuedJob(JobKindSessionImport, idem, "obs:2", 5, 2, 2, cfgHash, nil, "")
			newJ.State = state
			if state == "leased" {
				newJ.LeaseUntilUS = &leaseUntil
			}
			upsertJobsTx(t, st, oldJ, newJ)
			if got, err := sched.ClaimJob(context.Background(), oldJ, cfg, cfgHash, nil, clk.NowUS()); err != nil || got != nil {
				t.Fatalf("expected nil claim behind %s gen=2, got (%+v, %v)", state, got, err)
			}
			assertFailedStaleGeneration(t, mustGetJob(t, st, oldJ.JobID), "oldJ behind "+state)
		})
	}

	// Cross-kind with same idempotency key does NOT supersede.
	otherKind := makeQueuedJob(JobKindCoreAutomatic, "cross:same", "t1", 1, 2, 2, cfgHash, nil, "")
	otherKind.State, otherKind.LeaseUntilUS = "leased", &leaseUntil
	thisKind := makeQueuedJob(JobKindSessionImport, "cross:same", "t1", 1, 1, 1, cfgHash, nil, "")
	upsertJobsTx(t, st, otherKind, thisKind)
	got, err := sched.ClaimJob(context.Background(), thisKind, cfg, cfgHash, nil, clk.NowUS())
	if err != nil || got == nil || got.JobID != thisKind.JobID {
		t.Fatalf("different kind must not supersede this kind: (%+v, %v)", got, err)
	}

	// SelectJobs filters older gen against non-queued & backed-off higher gen.
	futureBackoff := clk.NowUS() + 60_000_000
	llm1 := makeQueuedJob(JobKindSemanticSynthesis, "syn:backoff", "rev:1", 0, 1, 1, cfgHash, &m, "")
	llm2 := makeQueuedJob(JobKindSemanticSynthesis, "syn:backoff", "rev:2", 0, 2, 2, cfgHash, &m, "")
	llm2.BackoffUntilUS = &futureBackoff
	if sel, err := SelectJobs([]store.Job{llm1, llm2}, clk.NowUS()); err != nil || len(sel) != 0 {
		t.Fatalf("expected 0 selected while gen=2 backed off, got (%+v, %v)", sel, err)
	}

	// RunOnce executes only highest generation and marks older generation stale.
	stRun := openTestStore(t, clk)
	r1 := makeQueuedJob(JobKindCoreAutomatic, "norm:runonce", "obs:1", 5, 1, 1, cfgHash, nil, "")
	r2 := makeQueuedJob(JobKindCoreAutomatic, "norm:runonce", "obs:2", 5, 2, 2, cfgHash, nil, "")
	upsertJobsTx(t, stRun, r1, r2)

	var (
		mu       sync.Mutex
		executed []int64
		runSched *Scheduler
	)
	runSched, err = New(Options{
		Store: stRun, Config: effCfg, Clock: clk,
		CustomHandlers: map[string]JobExecutor{
			JobKindCoreAutomatic: func(ctx context.Context, job store.Job) (Progress, error) {
				mu.Lock()
				executed = append(executed, job.TargetGeneration)
				mu.Unlock()
				_ = runSched.FinishJob(ctx, job, "succeeded", "completed", nil, clk.NowUS())
				return Progress{Completed: 1}, nil
			},
		},
	})
	if err != nil {
		t.Fatalf("New scheduler: %v", err)
	}
	for range 2 {
		if _, err := runSched.RunOnce(context.Background()); err != nil {
			t.Fatalf("RunOnce: %v", err)
		}
	}
	if len(executed) != 1 || executed[0] != 2 {
		t.Fatalf("expected only gen=2 executed, got %v", executed)
	}
	assertFailedStaleGeneration(t, mustGetJob(t, stRun, r1.JobID), "r1 after RunOnce")
	if got := mustGetJob(t, stRun, r2.JobID); got.State != "succeeded" {
		t.Fatalf("expected r2 succeeded, got %q", got.State)
	}
}

func TestRecoverOrphanedLeases_BootResetAndStaleGeneration(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 26, 8, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	cfgHash := config.DefaultEffectiveConfig().Hash()
	expiredAt := clk.NowUS() - 1_000_000
	futureLease := clk.NowUS() + 30_000_000

	// Superseded gen=1 leased + active gen=2 leased (even with future lease_until_us) both recover at boot.
	j1 := makeQueuedJob(JobKindSessionImport, "norm:boot", "obs:1", 5, 1, 1, cfgHash, nil, "")
	j1.State, j1.Attempt, j1.LeaseUntilUS = "leased", 1, &expiredAt
	j2 := makeQueuedJob(JobKindSessionImport, "norm:boot", "obs:2", 5, 2, 2, cfgHash, nil, "")
	j2.State, j2.Attempt, j2.LeaseUntilUS = "leased", 2, &futureLease

	// Different kind with higher gen must NOT supersede this kind.
	otherKind := makeQueuedJob(JobKindCoreAutomatic, "shared:boot", "core:2", 1, 2, 2, cfgHash, nil, "")
	thisKind := makeQueuedJob(JobKindSessionImport, "shared:boot", "obs:1", 5, 1, 1, cfgHash, nil, "")
	thisKind.State, thisKind.Attempt, thisKind.LeaseUntilUS = "leased", 2, &expiredAt

	// Leased gen=1 behind already-succeeded gen=2 is marked failed/stale_generation.
	succTerm := store.EncodeTerminalAudit("succeeded", "completed", nil)
	behindSucc := makeQueuedJob(JobKindDeepDream, "dd:boot", model.NewRepositoryID().String(), 4, 1, 1, cfgHash, nil, "")
	behindSucc.State, behindSucc.Attempt, behindSucc.LeaseUntilUS = "leased", 2, &expiredAt
	newerSucc := makeQueuedJob(JobKindDeepDream, "dd:boot", model.NewRepositoryID().String(), 4, 2, 2, cfgHash, nil, "")
	newerSucc.State, newerSucc.TerminalJSON = "succeeded", &succTerm

	upsertJobsTx(t, st, j1, j2, otherKind, thisKind, behindSucc, newerSucc)

	rec, err := RecoverOrphanedLeases(context.Background(), st, clk.NowUS())
	if err != nil || rec != 4 {
		t.Fatalf("RecoverOrphanedLeases: rec=%d err=%v (want 4)", rec, err)
	}
	assertFailedStaleGeneration(t, mustGetJob(t, st, j1.JobID), "superseded j1")
	assertFailedStaleGeneration(t, mustGetJob(t, st, behindSucc.JobID), "behindSucc")

	if got2 := mustGetJob(t, st, j2.JobID); got2.State != "queued" || got2.Attempt != 3 || got2.LeaseUntilUS != nil {
		t.Fatalf("expected latest j2 requeued at attempt=3, got %+v", got2)
	}
	if gotCross := mustGetJob(t, st, thisKind.JobID); gotCross.State != "queued" || gotCross.Attempt != 3 || gotCross.LeaseUntilUS != nil {
		t.Fatalf("different kind must not supersede this kind; got %+v", gotCross)
	}
}
