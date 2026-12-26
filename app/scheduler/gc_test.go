package scheduler

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"evertrace/core/config"
	"evertrace/storage/store"
)

func seedGCJob(t *testing.T, st *store.Store, cfgHash [32]byte, nowUS int64) string {
	t.Helper()
	job := makeQueuedJob(JobKindCollectGarbage, "", "", 100, 1, 1, cfgHash, nil, `{"max_items":256,"max_bytes":67108864,"max_wall_time_ms":60000}`)
	job.IdempotencyKey = JobKindCollectGarbage + ":" + job.JobID
	job.TargetRevision = job.JobID
	job.OccurredAtUS = nowUS
	upsertJobsTx(t, st, job)
	return job.JobID
}

func TestScheduler_CollectGarbageTransitionsToSucceededWithTerminalAudit(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 26, 18, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	effCfg := config.DefaultEffectiveConfig()

	dataDir := st.DataDir()
	backupsDir, runtimeDir, keysDir := filepath.Join(dataDir, "backups"), filepath.Join(dataDir, "runtime"), filepath.Join(dataDir, "keys")
	for _, d := range []string{backupsDir, runtimeDir, keysDir} {
		_ = os.MkdirAll(d, 0o700)
	}
	staleStage := filepath.Join(backupsDir, ".staging-stale")
	_ = os.MkdirAll(staleStage, 0o700)

	kept := []string{filepath.Join(runtimeDir, "hook-runtime-v1.json"), filepath.Join(dataDir, "config.toml"), filepath.Join(keysDir, "device.key")}
	for _, p := range kept {
		_ = os.WriteFile(p, []byte("keep"), 0o600)
	}

	jobID := seedGCJob(t, st, effCfg.Hash(), clk.NowUS())
	barrier := NewMaintenanceBarrier()
	var (
		mu     sync.Mutex
		events []string
	)
	sched, _ := New(Options{
		Store: st, Config: effCfg, Clock: clk, MaintenanceBarrier: barrier,
		MaintenanceHooks: MaintenanceHooks{
			QuiesceRecovery: func(_ context.Context) error { mu.Lock(); events = append(events, "quiesce"); mu.Unlock(); return nil },
			ResumeRecovery:  func(_ context.Context) error { mu.Lock(); events = append(events, "resume"); mu.Unlock(); return nil },
		},
	})

	if outcome, err := sched.RunOnce(context.Background()); err != nil || outcome.Progress.Completed < 1 || barrier.IsMaintenanceActive() {
		t.Fatalf("RunOnce: outcome=%+v active=%v err=%v", outcome, barrier.IsMaintenanceActive(), err)
	}
	if len(events) != 2 || events[0] != "quiesce" || events[1] != "resume" {
		t.Fatalf("unexpected hook order: %v", events)
	}

	got := mustGetJob(t, st, jobID)
	audit, ok := store.DecodeTerminalAudit(got.TerminalJSON)
	if got.State != "succeeded" || !ok || audit.Reason != "completed" || audit.ResultRef == nil || !strings.HasPrefix(*audit.ResultRef, "gc:dirs=1") {
		t.Fatalf("unexpected gc terminal audit: job=%+v audit=%+v", got, audit)
	}
	if _, err := os.Lstat(staleStage); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected %q removed, err=%v", staleStage, err)
	}
	for _, p := range append(kept, st.DBPath()) {
		if _, err := os.Lstat(p); err != nil {
			t.Fatalf("expected %q kept, err=%v", p, err)
		}
	}
}

func TestScheduler_CollectGarbageFailureAndCustomHandlerOverride(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 26, 18, 30, 0, 0, time.UTC))
	effCfg := config.DefaultEffectiveConfig()

	// Failure path transitions to failed/integrity_failure.
	stFail := openTestStore(t, clk)
	failID := seedGCJob(t, stFail, effCfg.Hash(), clk.NowUS())
	schedFail, _ := New(Options{
		Store: stFail, Config: effCfg, Clock: clk,
		MaintenanceHooks: MaintenanceHooks{QuiesceRecovery: func(_ context.Context) error { return errors.New("quiesce failed") }},
	})
	if _, err := schedFail.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	gotFail := mustGetJob(t, stFail, failID)
	if audit, ok := store.DecodeTerminalAudit(gotFail.TerminalJSON); gotFail.State != "failed" || !ok || audit.Reason != "integrity_failure" {
		t.Fatalf("expected failed/integrity_failure, got job=%+v audit=%+v", gotFail, audit)
	}

	// Custom handler override skips default GC.
	stOver := openTestStore(t, clk)
	overID := seedGCJob(t, stOver, effCfg.Hash(), clk.NowUS())
	called := false
	var schedOver *Scheduler
	schedOver, _ = New(Options{
		Store: stOver, Config: effCfg, Clock: clk,
		CustomHandlers: map[string]JobExecutor{
			JobKindCollectGarbage: func(ctx context.Context, job store.Job) (Progress, error) {
				called = true
				_ = schedOver.FinishJob(ctx, job, "succeeded", "completed", nil, clk.NowUS())
				return Progress{Completed: 1}, nil
			},
		},
	})
	if _, err := schedOver.RunOnce(context.Background()); err != nil || !called || mustGetJob(t, stOver, overID).State != "succeeded" {
		t.Fatalf("custom GC handler failed: called=%v err=%v", called, err)
	}
}
