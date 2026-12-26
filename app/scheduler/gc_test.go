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
	"evertrace/core/model"
	"evertrace/storage/store"
)

func seedGCJob(t *testing.T, st *store.Store, cfgHash [32]byte, nowUS int64) string {
	t.Helper()
	jobID := model.NewJobID().String()
	job := store.Job{
		JobID:             jobID,
		IdempotencyKey:    JobKindCollectGarbage + ":" + jobID,
		Kind:              JobKindCollectGarbage,
		TargetRevision:    jobID,
		TargetWatermark:   1,
		TargetGeneration:  1,
		AlgorithmRevision: JobKindCollectGarbage,
		Priority:          100,
		State:             "queued",
		Attempt:           1,
		ConfigHash:        cfgHash,
		BudgetJSON:        `{"max_items":256,"max_bytes":67108864,"max_wall_time_ms":60000}`,
		OccurredAtUS:      nowUS,
	}
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(job)
	}); err != nil {
		t.Fatalf("seed gc job: %v", err)
	}
	return jobID
}

func TestScheduler_CollectGarbageTransitionsToSucceededWithTerminalAudit(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 26, 18, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	effCfg := config.DefaultEffectiveConfig()
	cfgHash := effCfg.Hash()

	dataDir := st.DataDir()
	backupsDir := filepath.Join(dataDir, "backups")
	runtimeDir := filepath.Join(dataDir, "runtime")
	keysDir := filepath.Join(dataDir, "keys")
	for _, d := range []string{backupsDir, runtimeDir, keysDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	oldTime := time.Now().Add(-10 * time.Minute)
	staleRoot := filepath.Join(dataDir, "orphan.tmp")
	staleRuntime := filepath.Join(runtimeDir, ".runtime-snapshot-1-0.tmp")
	staleStage := filepath.Join(backupsDir, ".backup-stage-stale")
	if err := os.WriteFile(staleRoot, []byte("old-root"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staleRuntime, []byte("old-rt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(staleStage, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{staleRoot, staleRuntime, staleStage} {
		if err := os.Chtimes(p, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
	}

	freshTmp := filepath.Join(dataDir, "fresh.tmp")
	runtimeSnap := filepath.Join(dataDir, filepath.FromSlash(store.RuntimeSnapshotRelPath))
	configPath := filepath.Join(dataDir, "config.toml")
	keyFile := filepath.Join(keysDir, "device.key")
	for _, p := range []string{freshTmp, runtimeSnap, configPath, keyFile} {
		if err := os.WriteFile(p, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	jobID := seedGCJob(t, st, cfgHash, clk.NowUS())

	barrier := NewMaintenanceBarrier()
	var (
		mu     sync.Mutex
		events []string
	)
	sched, err := New(Options{
		Store:              st,
		Config:             effCfg,
		Clock:              clk,
		MaintenanceBarrier: barrier,
		MaintenanceHooks: MaintenanceHooks{
			QuiesceRecovery: func(_ context.Context) error {
				mu.Lock()
				events = append(events, "quiesce")
				mu.Unlock()
				return nil
			},
			ResumeRecovery: func(_ context.Context) error {
				mu.Lock()
				events = append(events, "resume")
				mu.Unlock()
				return nil
			},
		},
	})
	if err != nil {
		t.Fatalf("New scheduler: %v", err)
	}

	outcome, err := sched.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if outcome.Progress.Completed < 1 {
		t.Fatalf("expected Completed >= 1, got %+v", outcome.Progress)
	}
	if barrier.IsMaintenanceActive() {
		t.Fatalf("expected maintenance barrier inactive after GC")
	}

	mu.Lock()
	gotEvents := append([]string(nil), events...)
	mu.Unlock()
	if len(gotEvents) != 2 || gotEvents[0] != "quiesce" || gotEvents[1] != "resume" {
		t.Fatalf("unexpected maintenance hooks order: %v", gotEvents)
	}

	got := mustGetJob(t, st, jobID)
	if got.State != "succeeded" || got.LeaseUntilUS != nil || got.BackoffUntilUS != nil {
		t.Fatalf("expected succeeded terminal gc job, got %+v", got)
	}
	audit, ok := store.DecodeTerminalAudit(got.TerminalJSON)
	if !ok || audit.Outcome != "succeeded" || audit.Reason != "completed" || audit.ResultRef == nil {
		t.Fatalf("unexpected gc terminal audit: ok=%v audit=%+v", ok, audit)
	}
	if !strings.HasPrefix(*audit.ResultRef, "gc:files=2,dirs=1,") {
		t.Fatalf("unexpected gc summary ref: %q", *audit.ResultRef)
	}

	for _, removed := range []string{staleRoot, staleRuntime, staleStage} {
		if _, err := os.Lstat(removed); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %q removed, err=%v", removed, err)
		}
	}
	for _, kept := range []string{freshTmp, runtimeSnap, configPath, keyFile, st.DBPath()} {
		if _, err := os.Lstat(kept); err != nil {
			t.Fatalf("expected %q kept, err=%v", kept, err)
		}
	}
}

func TestScheduler_CollectGarbageFailureTransitionsToFailed(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 26, 18, 30, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	effCfg := config.DefaultEffectiveConfig()
	jobID := seedGCJob(t, st, effCfg.Hash(), clk.NowUS())

	sched, err := New(Options{
		Store:  st,
		Config: effCfg,
		Clock:  clk,
		MaintenanceHooks: MaintenanceHooks{
			QuiesceRecovery: func(_ context.Context) error {
				return errors.New("quiesce failed")
			},
		},
	})
	if err != nil {
		t.Fatalf("New scheduler: %v", err)
	}

	if _, err := sched.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}

	got := mustGetJob(t, st, jobID)
	if got.State != "failed" {
		t.Fatalf("expected failed gc job, got %+v", got)
	}
	audit, ok := store.DecodeTerminalAudit(got.TerminalJSON)
	if !ok || audit.Outcome != "failed" || audit.Reason != "integrity_failure" {
		t.Fatalf("unexpected failed gc terminal audit: ok=%v audit=%+v", ok, audit)
	}
}

func TestScheduler_CollectGarbageCustomHandlerOverride(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 26, 19, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	effCfg := config.DefaultEffectiveConfig()
	jobID := seedGCJob(t, st, effCfg.Hash(), clk.NowUS())

	stale := filepath.Join(st.DataDir(), "override-keep.tmp")
	if err := os.WriteFile(stale, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-10 * time.Minute)
	if err := os.Chtimes(stale, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	called := false
	var sched *Scheduler
	var err error
	sched, err = New(Options{
		Store:  st,
		Config: effCfg,
		Clock:  clk,
		CustomHandlers: map[string]JobExecutor{
			JobKindCollectGarbage: func(ctx context.Context, job store.Job) (Progress, error) {
				called = true
				_ = sched.FinishJob(ctx, job, "succeeded", "completed", nil, clk.NowUS())
				return Progress{Completed: 1}, nil
			},
		},
	})
	if err != nil {
		t.Fatalf("New scheduler: %v", err)
	}

	if _, err := sched.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if !called {
		t.Fatalf("expected custom GC handler to be invoked")
	}
	if _, err := os.Lstat(stale); err != nil {
		t.Fatalf("expected default GC not to run when custom handler is set, err=%v", err)
	}
	if got := mustGetJob(t, st, jobID); got.State != "succeeded" {
		t.Fatalf("expected succeeded job, got %+v", got)
	}
}
