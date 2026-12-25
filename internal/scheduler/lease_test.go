package scheduler

import (
	"context"
	"testing"
	"time"

	"evertrace/internal/config"
	"evertrace/internal/store"
)

func TestFinishJob_AttemptAndLeaseFencingPreventsStaleWorkerClobber(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 26, 5, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	effCfg := config.DefaultEffectiveConfig()
	cfg := effCfg.Config()
	cfgHash := effCfg.Hash()

	sched, err := New(Options{
		Store:  st,
		Config: effCfg,
		Clock:  clk,
	})
	if err != nil {
		t.Fatalf("New scheduler: %v", err)
	}

	// Case 1 (BUG-054 exact repro): Worker A claims (attempt=2) -> lease expires ->
	// RecoverExpiredLeases requeues (attempt=3) -> Worker B claims (attempt=4) ->
	// stale Worker A calls FinishJob (failed or succeeded) -> MUST be a no-op!
	job := makeQueuedJob(JobKindCaptureReconciliation, "cap:fence-reclaim", "obs:1", 5, 1, 1, cfgHash, nil, "")
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(job)
	}); err != nil {
		t.Fatalf("seed job: %v", err)
	}

	claimA, err := sched.ClaimJob(context.Background(), job, cfg, cfgHash, nil, clk.NowUS())
	if err != nil || claimA == nil || claimA.Attempt != 2 || claimA.State != "leased" {
		t.Fatalf("expected Worker A claim at attempt=2, got (%+v, %v)", claimA, err)
	}

	// Expire Worker A's lease and recover it (attempt=3, state=queued).
	clk.Advance(10 * time.Second)
	recovered, err := RecoverExpiredLeases(context.Background(), st, clk.NowUS())
	if err != nil || recovered != 1 {
		t.Fatalf("RecoverExpiredLeases: recovered=%d err=%v", recovered, err)
	}

	// Stale Worker A finishing while job is requeued (attempt=3, state=queued) MUST be a no-op!
	if err := sched.FinishJob(context.Background(), *claimA, "failed", "source_unavailable", nil, clk.NowUS()); err != nil {
		t.Fatalf("stale FinishJob while queued: %v", err)
	}
	requeued := mustGetJob(t, st, job.JobID)
	if requeued.State != "queued" || requeued.Attempt != 3 || requeued.TerminalJSON != nil {
		t.Fatalf("stale Worker A clobbered requeued job: %+v", requeued)
	}

	// Worker B claims the recovered job (attempt=4, state=leased, newer lease_until_us).
	claimB, err := sched.ClaimJob(context.Background(), *requeued, cfg, cfgHash, nil, clk.NowUS())
	if err != nil || claimB == nil || claimB.Attempt != 4 || claimB.State != "leased" {
		t.Fatalf("expected Worker B claim at attempt=4, got (%+v, %v)", claimB, err)
	}

	// Stale Worker A attempts BOTH failed and succeeded FinishJob -> MUST NOT clobber Worker B!
	for _, outcome := range []string{"failed", "succeeded"} {
		if err := sched.FinishJob(context.Background(), *claimA, outcome, "source_unavailable", nil, clk.NowUS()); err != nil {
			t.Fatalf("stale Worker A FinishJob(%s): %v", outcome, err)
		}
		live := mustGetJob(t, st, job.JobID)
		if live.State != "leased" || live.Attempt != 4 || live.TerminalJSON != nil ||
			!equalOptionalInt64(live.LeaseUntilUS, claimB.LeaseUntilUS) {
			t.Fatalf("BUG-054 REGRESSION: stale Worker A (%s) clobbered live Worker B lease: %+v", outcome, live)
		}
	}

	// Live Worker B finishes cleanly -> transitions to succeeded.
	if err := sched.FinishJob(context.Background(), *claimB, "succeeded", "completed", nil, clk.NowUS()); err != nil {
		t.Fatalf("Worker B FinishJob: %v", err)
	}
	done := mustGetJob(t, st, job.JobID)
	if done.State != "succeeded" || done.Attempt != 4 || done.LeaseUntilUS != nil {
		t.Fatalf("expected Worker B succeeded terminal row, got %+v", done)
	}

	// Case 2: Same attempt number but different lease_until_us token (e.g. store-level
	// ResetLeasedJobsToQueued + LeaseNextJob preserving attempt) MUST still fence out stale worker!
	job2 := makeQueuedJob(JobKindSupportClosure, "sc:fence-token", "sc:2", 1, 1, 1, cfgHash, nil, "")
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(job2)
	}); err != nil {
		t.Fatalf("seed job2: %v", err)
	}
	claim2A, err := sched.ClaimJob(context.Background(), job2, cfg, cfgHash, nil, clk.NowUS())
	if err != nil || claim2A == nil {
		t.Fatalf("ClaimJob(job2): (%+v, %v)", claim2A, err)
	}

	// Simulate lease token change at the same attempt (ResetLeasedJobsToQueued + LeaseNextJob).
	clk.Advance(1 * time.Second)
	newLeaseUntil := clk.NowUS() + 30_000_000
	var claim2B *store.Job
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if _, err := tx.ResetLeasedJobsToQueued(); err != nil {
			return err
		}
		var err error
		claim2B, err = tx.LeaseNextJob(clk.NowUS(), newLeaseUntil, []string{JobKindSupportClosure})
		return err
	}); err != nil {
		t.Fatalf("reset + re-lease job2: %v", err)
	}
	if claim2B.Attempt != claim2A.Attempt || equalOptionalInt64(claim2B.LeaseUntilUS, claim2A.LeaseUntilUS) {
		t.Fatalf("expected same attempt with distinct lease_until_us; A=%+v B=%+v", claim2A, claim2B)
	}

	if err := sched.FinishJob(context.Background(), *claim2A, "failed", "source_unavailable", nil, clk.NowUS()); err != nil {
		t.Fatalf("stale FinishJob(claim2A): %v", err)
	}
	live2 := mustGetJob(t, st, job2.JobID)
	if live2.State != "leased" || !equalOptionalInt64(live2.LeaseUntilUS, claim2B.LeaseUntilUS) {
		t.Fatalf("stale worker with mismatched lease_until_us clobbered live lease: %+v", live2)
	}

	// Case 3: Queued snapshot FinishJob MUST NOT clobber a job that was concurrently leased.
	job3 := makeQueuedJob(JobKindCaptureReconciliation, "cap:queued-race", "obs:3", 5, 1, 1, cfgHash, nil, "")
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(job3)
	}); err != nil {
		t.Fatalf("seed job3: %v", err)
	}
	claim3, err := sched.ClaimJob(context.Background(), job3, cfg, cfgHash, nil, clk.NowUS())
	if err != nil || claim3 == nil {
		t.Fatalf("ClaimJob(job3): (%+v, %v)", claim3, err)
	}
	if err := sched.FinishJob(context.Background(), job3, "failed", "stale_generation", nil, clk.NowUS()); err != nil {
		t.Fatalf("FinishJob(stale queued snapshot): %v", err)
	}
	live3 := mustGetJob(t, st, job3.JobID)
	if live3.State != "leased" || live3.Attempt != claim3.Attempt {
		t.Fatalf("stale queued snapshot clobbered live lease: %+v", live3)
	}
}
