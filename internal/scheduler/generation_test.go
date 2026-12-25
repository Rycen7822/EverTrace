package scheduler

import (
	"context"
	"sync"
	"testing"
	"time"

	"evertrace/internal/config"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

func mustGetJob(t *testing.T, st *store.Store, jobID string) *store.Job {
	t.Helper()
	var got *store.Job
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		var err error
		got, err = rx.GetJob(jobID)
		return err
	}); err != nil {
		t.Fatalf("GetJob(%s): %v", jobID, err)
	}
	return got
}

func assertFailedStaleGeneration(t *testing.T, job *store.Job, label string) {
	t.Helper()
	if job == nil {
		t.Fatalf("%s: expected job row, got nil", label)
	}
	if job.State != "failed" {
		t.Fatalf("%s: expected state=failed, got state=%q (gen=%d)", label, job.State, job.TargetGeneration)
	}
	audit, ok := DecodeTerminalAudit(job.TerminalJSON)
	if !ok || audit.Outcome != "failed" || audit.Reason != "stale_generation" {
		t.Fatalf("%s: expected terminal failed/stale_generation, got raw=%v audit=%+v", label, job.TerminalJSON, audit)
	}
	if job.LeaseUntilUS != nil || job.BackoffUntilUS != nil {
		t.Fatalf("%s: expected nil lease/backoff on terminal stale job, got lease=%v backoff=%v",
			label, job.LeaseUntilUS, job.BackoffUntilUS)
	}
}

func TestClaimJob_SupersedesOlderGenerationWhenNewerClaimedOrSucceeded(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 26, 1, 0, 0, 0, time.UTC))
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

	// Case 1 (BUG-038 exact repro): gen=1 and gen=2 both queued for same (kind, idempotency_key).
	// SelectJobs + ClaimJob leases gen=2; subsequent claim MUST NOT execute gen=1, and gen=1
	// is transitioned to failed/stale_generation.
	j1 := makeQueuedJob(JobKindCaptureReconciliation, "cap:k2", "obs:1", 5, 1, 1, cfgHash, nil, "")
	j2 := makeQueuedJob(JobKindCaptureReconciliation, "cap:k2", "obs:2", 5, 2, 2, cfgHash, nil, "")
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertJob(j1); err != nil {
			return err
		}
		return tx.UpsertJob(j2)
	}); err != nil {
		t.Fatalf("seed j1/j2: %v", err)
	}

	selected, err := SelectJobs([]store.Job{j1, j2}, CaptureNormal, false, clk.NowUS())
	if err != nil || len(selected) != 1 || selected[0].Job.JobID != j2.JobID {
		t.Fatalf("expected SelectJobs to choose gen=2 (%s), got %+v err=%v", j2.JobID, selected, err)
	}

	claimed2, err := sched.ClaimJob(context.Background(), selected[0].Job, cfg, cfgHash, nil, clk.NowUS())
	if err != nil || claimed2 == nil || claimed2.JobID != j2.JobID || claimed2.State != "leased" {
		t.Fatalf("expected gen=2 leased, got (%+v, %v)", claimed2, err)
	}

	// Next claim attempt on gen=1 MUST NOT lease gen=1, and gen=1 MUST be failed/stale_generation.
	claimed1, err := sched.ClaimJob(context.Background(), j1, cfg, cfgHash, nil, clk.NowUS())
	if err != nil {
		t.Fatalf("ClaimJob(j1): %v", err)
	}
	if claimed1 != nil {
		t.Fatalf("BUG-038 REGRESSION: superseded gen=1 was claimed while gen=2 is leased: %+v", claimed1)
	}
	assertFailedStaleGeneration(t, mustGetJob(t, st, j1.JobID), "j1 after j2 leased")

	// Case 2: gen=2 already leased externally (e.g. store-level lease bypassing ClaimJob),
	// gen=1 still queued -> ClaimJob(gen=1) marks gen=1 failed/stale_generation without leasing.
	extLeaseUntil := clk.NowUS() + 5_000_000
	extJ1 := makeQueuedJob(JobKindCaptureReconciliation, "cap:ext-leased", "obs:1", 5, 1, 1, cfgHash, nil, "")
	extJ2 := makeQueuedJob(JobKindCaptureReconciliation, "cap:ext-leased", "obs:2", 5, 2, 2, cfgHash, nil, "")
	extJ2.State = "leased"
	extJ2.LeaseUntilUS = &extLeaseUntil
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertJob(extJ1); err != nil {
			return err
		}
		return tx.UpsertJob(extJ2)
	}); err != nil {
		t.Fatalf("seed ext leased jobs: %v", err)
	}

	if got, err := sched.ClaimJob(context.Background(), extJ1, cfg, cfgHash, nil, clk.NowUS()); err != nil || got != nil {
		t.Fatalf("expected nil claim for extJ1 behind leased extJ2, got (%+v, %v)", got, err)
	}
	assertFailedStaleGeneration(t, mustGetJob(t, st, extJ1.JobID), "extJ1 behind leased extJ2")

	// Case 3: gen=2 already succeeded, gen=1 queued -> ClaimJob(gen=1) marks gen=1 failed/stale_generation.
	doneTerm := EncodeTerminalAudit("succeeded", "completed", nil)
	succJ1 := makeQueuedJob(JobKindCaptureReconciliation, "cap:succeeded", "obs:1", 5, 1, 1, cfgHash, nil, "")
	succJ2 := makeQueuedJob(JobKindCaptureReconciliation, "cap:succeeded", "obs:2", 5, 2, 2, cfgHash, nil, "")
	succJ2.State = "succeeded"
	succJ2.TerminalJSON = &doneTerm
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertJob(succJ1); err != nil {
			return err
		}
		return tx.UpsertJob(succJ2)
	}); err != nil {
		t.Fatalf("seed succeeded jobs: %v", err)
	}

	if got, err := sched.ClaimJob(context.Background(), succJ1, cfg, cfgHash, nil, clk.NowUS()); err != nil || got != nil {
		t.Fatalf("expected nil claim for succJ1 behind succeeded succJ2, got (%+v, %v)", got, err)
	}
	assertFailedStaleGeneration(t, mustGetJob(t, st, succJ1.JobID), "succJ1 behind succeeded succJ2")

	// Case 4: gen=1 and gen=2 both queued, direct ClaimJob(gen=1) (bypassing SelectJobs)
	// marks gen=1 failed/stale_generation while leaving gen=2 claimable.
	dirJ1 := makeQueuedJob(JobKindSupportClosure, "sc:direct", "sc:1", 1, 1, 1, cfgHash, nil, "")
	dirJ2 := makeQueuedJob(JobKindSupportClosure, "sc:direct", "sc:2", 1, 2, 2, cfgHash, nil, "")
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertJob(dirJ1); err != nil {
			return err
		}
		return tx.UpsertJob(dirJ2)
	}); err != nil {
		t.Fatalf("seed direct jobs: %v", err)
	}

	if got, err := sched.ClaimJob(context.Background(), dirJ1, cfg, cfgHash, nil, clk.NowUS()); err != nil || got != nil {
		t.Fatalf("expected nil claim for dirJ1 behind queued dirJ2, got (%+v, %v)", got, err)
	}
	assertFailedStaleGeneration(t, mustGetJob(t, st, dirJ1.JobID), "dirJ1 behind queued dirJ2")

	claimedDirJ2, err := sched.ClaimJob(context.Background(), dirJ2, cfg, cfgHash, nil, clk.NowUS())
	if err != nil || claimedDirJ2 == nil || claimedDirJ2.State != "leased" {
		t.Fatalf("expected dirJ2 still claimable after dirJ1 marked stale, got (%+v, %v)", claimedDirJ2, err)
	}
}

func TestClaimJob_AllJobKindsRejectSupersededGenerationAndScopeByKind(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 26, 2, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	effCfg := config.DefaultEffectiveConfig()
	cfg := effCfg.Config()
	cfgHash := effCfg.Hash()
	m := cfg.Llm.Model

	sched, err := New(Options{
		Store:  st,
		Config: effCfg,
		Clock:  clk,
	})
	if err != nil {
		t.Fatalf("New scheduler: %v", err)
	}

	leaseUntil := clk.NowUS() + 5_000_000
	repoID := model.NewRepositoryID().String()

	kinds := []struct {
		kind    string
		target  string
		modelID *string
	}{
		{kind: JobKindCaptureReconciliation, target: "obs:1"},
		{kind: JobKindSupportClosure, target: "sc:1"},
		{kind: JobKindCoreAutomatic, target: "core:1"},
		{kind: JobKindObjectsProjection, target: "proj:1"},
		{kind: JobKindPhysicalNormalization, target: "norm:1"},
		{kind: JobKindProcedurePromotion, target: model.NewRevisionID().String()},
		{kind: JobKindProcedureUsage, target: "proc:1"},
		{kind: JobKindSessionImport, target: "src:1"},
		{kind: JobKindCapabilityInventory, target: repoID + "@1"},
		{kind: JobKindRepoScopePurge, target: repoID},
		{kind: JobKindDeepDream, target: repoID, modelID: &m},
	}

	for _, tc := range kinds {
		t.Run(tc.kind, func(t *testing.T) {
			idem := "shared-idem:" + tc.kind
			oldJob := makeQueuedJob(tc.kind, idem, tc.target, 1, 1, 1, cfgHash, tc.modelID, "")
			newJob := makeQueuedJob(tc.kind, idem, tc.target, 1, 2, 2, cfgHash, tc.modelID, "")
			newJob.State = "leased"
			newJob.LeaseUntilUS = &leaseUntil
			if tc.kind == JobKindObjectsProjection {
				// ObjectsProjection is config-agnostic; verify generation check still applies.
				oldJob.ConfigHash = [32]byte{0xFF}
			}

			if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
				if err := tx.UpsertJob(oldJob); err != nil {
					return err
				}
				return tx.UpsertJob(newJob)
			}); err != nil {
				t.Fatalf("seed %s: %v", tc.kind, err)
			}

			claimed, err := sched.ClaimJob(context.Background(), oldJob, cfg, cfgHash, nil, clk.NowUS())
			if err != nil {
				t.Fatalf("ClaimJob(%s): %v", tc.kind, err)
			}
			if claimed != nil {
				t.Fatalf("%s: superseded gen=1 was claimed behind leased gen=2: %+v", tc.kind, claimed)
			}
			assertFailedStaleGeneration(t, mustGetJob(t, st, oldJob.JobID), tc.kind+" gen=1")
		})
	}

	// Verify generation superseding is scoped by (kind, idempotency_key):
	// a higher generation on a DIFFERENT kind with the same idempotency_key MUST NOT block this kind.
	sharedIdem := "cross-kind:same-key"
	otherKindGen2 := makeQueuedJob(JobKindSupportClosure, sharedIdem, "t1", 1, 2, 2, cfgHash, nil, "")
	otherKindGen2.State = "leased"
	otherKindGen2.LeaseUntilUS = &leaseUntil
	thisKindGen1 := makeQueuedJob(JobKindCaptureReconciliation, sharedIdem, "t1", 1, 1, 1, cfgHash, nil, "")
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertJob(otherKindGen2); err != nil {
			return err
		}
		return tx.UpsertJob(thisKindGen1)
	}); err != nil {
		t.Fatalf("seed cross-kind jobs: %v", err)
	}

	claimed, err := sched.ClaimJob(context.Background(), thisKindGen1, cfg, cfgHash, nil, clk.NowUS())
	if err != nil || claimed == nil || claimed.JobID != thisKindGen1.JobID {
		t.Fatalf("different kind with higher gen must not supersede this kind; got (%+v, %v)", claimed, err)
	}
}

func TestClaimJob_FailedHigherGenBlocksOlderGenButAllowsRetryAndNewerGen(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 26, 3, 0, 0, 0, time.UTC))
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

	// 1. Lease gen=1 first, then enqueue and claim gen=2, then fail gen=2.
	j1 := makeQueuedJob(JobKindCaptureReconciliation, "cap:fail-then-recover", "obs:1", 5, 1, 1, cfgHash, nil, "")
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(j1)
	}); err != nil {
		t.Fatalf("seed j1: %v", err)
	}
	claimed1, err := sched.ClaimJob(context.Background(), j1, cfg, cfgHash, nil, clk.NowUS())
	if err != nil || claimed1 == nil {
		t.Fatalf("expected initial j1 claimed, got (%+v, %v)", claimed1, err)
	}

	j2 := makeQueuedJob(JobKindCaptureReconciliation, "cap:fail-then-recover", "obs:2", 5, 2, 2, cfgHash, nil, "")
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(j2)
	}); err != nil {
		t.Fatalf("seed j2: %v", err)
	}
	claimed2, err := sched.ClaimJob(context.Background(), j2, cfg, cfgHash, nil, clk.NowUS())
	if err != nil || claimed2 == nil {
		t.Fatalf("expected j2 claimed, got (%+v, %v)", claimed2, err)
	}
	if err := sched.FinishJob(context.Background(), *claimed2, "failed", "source_unavailable", nil, clk.NowUS()); err != nil {
		t.Fatalf("FinishJob(j2 failed): %v", err)
	}

	// 2. Advance past j1's lease expiry and recover expired leases -> superseded j1 MUST
	// transition directly to failed/stale_generation instead of re-entering queued!
	clk.Advance(10 * time.Second)
	recovered, err := RecoverExpiredLeases(context.Background(), st, clk.NowUS())
	if err != nil || recovered != 1 {
		t.Fatalf("RecoverExpiredLeases: recovered=%d err=%v", recovered, err)
	}
	recoveredJ1 := mustGetJob(t, st, j1.JobID)
	assertFailedStaleGeneration(t, recoveredJ1, "expired j1 after failed j2")
	if recoveredJ1.Attempt != claimed1.Attempt {
		t.Fatalf("superseded expired j1 attempt changed: got %d want %d", recoveredJ1.Attempt, claimed1.Attempt)
	}

	// 3. A queued older gen=1 behind failed j2 (gen=2) MUST still be rejected by ClaimJob!
	queuedOlderJ1 := makeQueuedJob(JobKindCaptureReconciliation, "cap:fail-then-recover", "obs:1b", 5, 1, 1, cfgHash, nil, "")
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(queuedOlderJ1)
	}); err != nil {
		t.Fatalf("seed queuedOlderJ1: %v", err)
	}
	reclaimed1, err := sched.ClaimJob(context.Background(), queuedOlderJ1, cfg, cfgHash, nil, clk.NowUS())
	if err != nil {
		t.Fatalf("ClaimJob(queuedOlderJ1): %v", err)
	}
	if reclaimed1 != nil {
		t.Fatalf("stale gen=1 was claimed after gen=2 was already claimed and failed: %+v", reclaimed1)
	}
	assertFailedStaleGeneration(t, mustGetJob(t, st, queuedOlderJ1.JobID), "queuedOlderJ1 after failed j2")

	// 4. Retrying gen=2 (same generation == max) MUST be allowed.
	retryJ2 := *mustGetJob(t, st, j2.JobID)
	retryJ2.State = "queued"
	retryJ2.Attempt++
	retryJ2.TerminalJSON = nil
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		retryJ2.UpdatedSeq = tx.Seq()
		return tx.UpsertJob(retryJ2)
	}); err != nil {
		t.Fatalf("requeue j2: %v", err)
	}
	claimedRetry2, err := sched.ClaimJob(context.Background(), retryJ2, cfg, cfgHash, nil, clk.NowUS())
	if err != nil || claimedRetry2 == nil || claimedRetry2.State != "leased" {
		t.Fatalf("expected retry of gen=2 claimed, got (%+v, %v)", claimedRetry2, err)
	}
	if err := sched.FinishJob(context.Background(), *claimedRetry2, "failed", "source_unavailable", nil, clk.NowUS()); err != nil {
		t.Fatalf("FinishJob(retryJ2 failed): %v", err)
	}

	// 5. Enqueuing a newer gen=3 after gen=2 failed MUST be allowed.
	j3 := makeQueuedJob(JobKindCaptureReconciliation, "cap:fail-then-recover", "obs:3", 5, 3, 3, cfgHash, nil, "")
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(j3)
	}); err != nil {
		t.Fatalf("seed j3: %v", err)
	}
	claimed3, err := sched.ClaimJob(context.Background(), j3, cfg, cfgHash, nil, clk.NowUS())
	if err != nil || claimed3 == nil || claimed3.JobID != j3.JobID || claimed3.State != "leased" {
		t.Fatalf("expected newer gen=3 claimed after gen=2 failed, got (%+v, %v)", claimed3, err)
	}
}

func TestRunOnce_MultiGenerationNeverExecutesSupersededJob(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 26, 4, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	effCfg := config.DefaultEffectiveConfig()
	cfgHash := effCfg.Hash()

	j1 := makeQueuedJob(JobKindCaptureReconciliation, "cap:runonce", "obs:1", 5, 1, 1, cfgHash, nil, "")
	j2 := makeQueuedJob(JobKindCaptureReconciliation, "cap:runonce", "obs:2", 5, 2, 2, cfgHash, nil, "")
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertJob(j1); err != nil {
			return err
		}
		return tx.UpsertJob(j2)
	}); err != nil {
		t.Fatalf("seed j1/j2: %v", err)
	}

	var (
		mu       sync.Mutex
		executed []int64
	)
	var sched *Scheduler
	var err error
	sched, err = New(Options{
		Store:  st,
		Config: effCfg,
		Clock:  clk,
		CustomHandlers: map[string]JobExecutor{
			JobKindCaptureReconciliation: func(ctx context.Context, job store.Job) (Progress, error) {
				mu.Lock()
				executed = append(executed, job.TargetGeneration)
				mu.Unlock()
				_ = sched.FinishJob(ctx, job, "succeeded", "completed", nil, clk.NowUS())
				return Progress{Completed: 1}, nil
			},
		},
	})
	if err != nil {
		t.Fatalf("New scheduler: %v", err)
	}

	// Run two ticks: only gen=2 executes; gen=1 is cleanly marked failed/stale_generation.
	for i := 0; i < 2; i++ {
		if _, err := sched.RunOnce(context.Background()); err != nil {
			t.Fatalf("RunOnce tick %d: %v", i, err)
		}
	}

	mu.Lock()
	gotExec := append([]int64(nil), executed...)
	mu.Unlock()
	if len(gotExec) != 1 || gotExec[0] != 2 {
		t.Fatalf("expected ONLY gen=2 executed across ticks, got %v", gotExec)
	}
	assertFailedStaleGeneration(t, mustGetJob(t, st, j1.JobID), "j1 after RunOnce")
	if got := mustGetJob(t, st, j2.JobID); got.State != "succeeded" {
		t.Fatalf("expected j2 succeeded, got %q", got.State)
	}

	// Insert a late/out-of-order gen=1 job AFTER gen=2 already succeeded.
	// Next RunOnce MUST sweep it to failed/stale_generation without executing it!
	lateJ1 := makeQueuedJob(JobKindCaptureReconciliation, "cap:runonce", "obs:late", 5, 1, 1, cfgHash, nil, "")
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(lateJ1)
	}); err != nil {
		t.Fatalf("seed lateJ1: %v", err)
	}

	if _, err := sched.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce after lateJ1: %v", err)
	}
	mu.Lock()
	gotExecAfterLate := append([]int64(nil), executed...)
	mu.Unlock()
	if len(gotExecAfterLate) != 1 {
		t.Fatalf("late gen=1 executed after gen=2 succeeded! executed=%v", gotExecAfterLate)
	}
	assertFailedStaleGeneration(t, mustGetJob(t, st, lateJ1.JobID), "lateJ1 after gen=2 succeeded")
}

func TestSelectJobs_FiltersOlderGenerationAgainstNonQueuedAndBackedOffRows(t *testing.T) {
	nowUS := int64(10_000_000)
	var cfgHash [32]byte
	m := "gpt-test"
	futureBackoff := nowUS + 60_000_000

	for _, state := range []string{"leased", "succeeded", "failed"} {
		t.Run("higher_gen_"+state, func(t *testing.T) {
			j1 := makeQueuedJob(JobKindCaptureReconciliation, "cap:sel", "obs:1", 5, 1, 1, cfgHash, nil, "")
			j2 := makeQueuedJob(JobKindCaptureReconciliation, "cap:sel", "obs:2", 5, 2, 2, cfgHash, nil, "")
			j2.State = state
			selected, err := SelectJobs([]store.Job{j1, j2}, CaptureNormal, false, nowUS)
			if err != nil {
				t.Fatalf("SelectJobs: %v", err)
			}
			if len(selected) != 0 {
				t.Fatalf("expected 0 selected when gen=2 is %s, got %+v", state, selected)
			}
		})
	}

	// Queued LLM gen=2 in backoff MUST still suppress stale gen=1 without backoff.
	llm1 := makeQueuedJob(JobKindSemanticSynthesis, "syn:backoff", "rev:1", 0, 1, 1, cfgHash, &m, "")
	llm2 := makeQueuedJob(JobKindSemanticSynthesis, "syn:backoff", "rev:2", 0, 2, 2, cfgHash, &m, "")
	llm2.BackoffUntilUS = &futureBackoff
	selected, err := SelectJobs([]store.Job{llm1, llm2}, CaptureNormal, false, nowUS)
	if err != nil {
		t.Fatalf("SelectJobs(backed-off gen=2): %v", err)
	}
	if len(selected) != 0 {
		t.Fatalf("expected 0 selected while gen=2 is queued in backoff, got %+v", selected)
	}

	// Retry at same gen=2 or newer gen=3 alongside failed gen=2 MUST still be selected.
	failed2 := makeQueuedJob(JobKindCaptureReconciliation, "cap:retry", "obs:2", 5, 2, 2, cfgHash, nil, "")
	failed2.State = "failed"
	retry2 := makeQueuedJob(JobKindCaptureReconciliation, "cap:retry", "obs:2", 5, 2, 2, cfgHash, nil, "")
	selected, err = SelectJobs([]store.Job{failed2, retry2}, CaptureNormal, false, nowUS)
	if err != nil || len(selected) != 1 || selected[0].Job.JobID != retry2.JobID {
		t.Fatalf("expected retry at gen=2 selected alongside failed gen=2, got (%+v, %v)", selected, err)
	}

	newer3 := makeQueuedJob(JobKindCaptureReconciliation, "cap:newer", "obs:3", 5, 3, 3, cfgHash, nil, "")
	failed2b := makeQueuedJob(JobKindCaptureReconciliation, "cap:newer", "obs:2", 5, 2, 2, cfgHash, nil, "")
	failed2b.State = "failed"
	selected, err = SelectJobs([]store.Job{failed2b, newer3}, CaptureNormal, false, nowUS)
	if err != nil || len(selected) != 1 || selected[0].Job.JobID != newer3.JobID {
		t.Fatalf("expected newer gen=3 selected alongside failed gen=2, got (%+v, %v)", selected, err)
	}
}

func TestRecoverExpiredLeases_MarksSupersededGenerationFailedStale(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 26, 8, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	effCfg := config.DefaultEffectiveConfig()
	cfgHash := effCfg.Hash()

	expiredAt := clk.NowUS() - 1_000_000

	// Case 1 (R2-BUG-027 exact repro): BOTH gen=1 and gen=2 are leased and expired.
	// RecoverExpiredLeases MUST mark gen=1 failed/stale_generation (preserving attempt
	// and advancing updated_seq) while re-queuing gen=2 (attempt+1, advancing updated_seq).
	j1 := makeQueuedJob(JobKindCaptureReconciliation, "cap:r2-027", "obs:1", 5, 1, 1, cfgHash, nil, "")
	j1.State = "leased"
	j1.Attempt = 1
	j1.LeaseUntilUS = &expiredAt

	j2 := makeQueuedJob(JobKindCaptureReconciliation, "cap:r2-027", "obs:2", 5, 2, 2, cfgHash, nil, "")
	j2.State = "leased"
	j2.Attempt = 2
	j2.LeaseUntilUS = &expiredAt

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		j1.UpdatedSeq = tx.Seq()
		if err := tx.UpsertJob(j1); err != nil {
			return err
		}
		j2.UpdatedSeq = tx.Seq()
		return tx.UpsertJob(j2)
	}); err != nil {
		t.Fatalf("seed expired j1/j2: %v", err)
	}
	prevSeq1 := mustGetJob(t, st, j1.JobID).UpdatedSeq
	prevSeq2 := mustGetJob(t, st, j2.JobID).UpdatedSeq

	recovered, err := RecoverExpiredLeases(context.Background(), st, clk.NowUS())
	if err != nil || recovered != 2 {
		t.Fatalf("RecoverExpiredLeases(j1+j2): recovered=%d err=%v", recovered, err)
	}

	got1 := mustGetJob(t, st, j1.JobID)
	assertFailedStaleGeneration(t, got1, "expired superseded gen=1")
	if got1.Attempt != 1 {
		t.Fatalf("expected superseded gen=1 attempt preserved at 1, got %d", got1.Attempt)
	}
	if got1.UpdatedSeq <= prevSeq1 {
		t.Fatalf("expected superseded gen=1 updated_seq to advance: prev=%d got=%d", prevSeq1, got1.UpdatedSeq)
	}

	got2 := mustGetJob(t, st, j2.JobID)
	if got2.State != "queued" || got2.Attempt != 3 || got2.LeaseUntilUS != nil || got2.TerminalJSON != nil {
		t.Fatalf("expected latest gen=2 re-queued at attempt=3, got %+v", got2)
	}
	if got2.UpdatedSeq <= prevSeq2 {
		t.Fatalf("expected re-queued gen=2 updated_seq to advance: prev=%d got=%d", prevSeq2, got2.UpdatedSeq)
	}

	// Case 2: Expired gen=1 is marked failed/stale_generation when gen=2 exists in ANY state.
	activeLease := clk.NowUS() + 30_000_000
	for _, newerState := range []string{"queued", "leased", "succeeded", "failed"} {
		t.Run("newer_"+newerState, func(t *testing.T) {
			idem := "cap:r2-027-" + newerState
			oldExpired := makeQueuedJob(JobKindCaptureReconciliation, idem, "obs:old", 5, 1, 1, cfgHash, nil, "")
			oldExpired.State = "leased"
			oldExpired.Attempt = 2
			oldExpired.LeaseUntilUS = &expiredAt

			newer := makeQueuedJob(JobKindCaptureReconciliation, idem, "obs:new", 5, 2, 2, cfgHash, nil, "")
			newer.State = newerState
			if newerState == "leased" {
				newer.LeaseUntilUS = &activeLease
			}
			if newerState == "succeeded" {
				term := EncodeTerminalAudit("succeeded", "completed", nil)
				newer.TerminalJSON = &term
			}
			if newerState == "failed" {
				term := EncodeTerminalAudit("failed", "source_unavailable", nil)
				newer.TerminalJSON = &term
			}

			if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
				oldExpired.UpdatedSeq = tx.Seq()
				if err := tx.UpsertJob(oldExpired); err != nil {
					return err
				}
				newer.UpdatedSeq = tx.Seq()
				return tx.UpsertJob(newer)
			}); err != nil {
				t.Fatalf("seed %s: %v", newerState, err)
			}
			prevSeq := mustGetJob(t, st, oldExpired.JobID).UpdatedSeq

			rec, err := RecoverExpiredLeases(context.Background(), st, clk.NowUS())
			if err != nil || rec != 1 {
				t.Fatalf("RecoverExpiredLeases(%s): rec=%d err=%v", newerState, rec, err)
			}
			got := mustGetJob(t, st, oldExpired.JobID)
			assertFailedStaleGeneration(t, got, "expired gen=1 behind "+newerState+" gen=2")
			if got.Attempt != 2 {
				t.Fatalf("expected attempt preserved at 2, got %d", got.Attempt)
			}
			if got.UpdatedSeq <= prevSeq {
				t.Fatalf("expected updated_seq to advance: prev=%d got=%d", prevSeq, got.UpdatedSeq)
			}
		})
	}

	// Case 3: Cross-kind isolation — higher generation on another kind MUST NOT supersede this kind.
	crossIdem := "shared:r2-027-cross-kind"
	otherKindGen2 := makeQueuedJob(JobKindSupportClosure, crossIdem, "sc:2", 1, 2, 2, cfgHash, nil, "")
	thisKindGen1 := makeQueuedJob(JobKindCaptureReconciliation, crossIdem, "obs:1", 5, 1, 1, cfgHash, nil, "")
	thisKindGen1.State = "leased"
	thisKindGen1.Attempt = 2
	thisKindGen1.LeaseUntilUS = &expiredAt
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertJob(otherKindGen2); err != nil {
			return err
		}
		return tx.UpsertJob(thisKindGen1)
	}); err != nil {
		t.Fatalf("seed cross-kind: %v", err)
	}

	rec, err := RecoverExpiredLeases(context.Background(), st, clk.NowUS())
	if err != nil || rec != 1 {
		t.Fatalf("RecoverExpiredLeases(cross-kind): rec=%d err=%v", rec, err)
	}
	gotCross := mustGetJob(t, st, thisKindGen1.JobID)
	if gotCross.State != "queued" || gotCross.Attempt != 3 || gotCross.LeaseUntilUS != nil {
		t.Fatalf("different kind must not supersede this kind; got %+v", gotCross)
	}
}
