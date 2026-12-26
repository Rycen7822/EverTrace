package scheduler

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/storage/store"
)

func TestEmbeddingBackfill_CleanPageFastPathAndModelDimSwitchReset(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 25, 16, 0, 0, 0, time.UTC))
	st := openTestStoreWithVector(t, clk)
	ctx := context.Background()

	repoID := model.NewRepositoryID().String()
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		kinds := []string{"atom_revision", "work_episode", "semantic_digest", "procedure_revision"}
		for i := range 70 {
			seedSearchDocRow(t, tx, fmt.Sprintf("doc-%03d", i), kinds[i%len(kinds)], &repoID, nil, nil, nil, nil, fmt.Sprintf("content %03d", i), clk.NowUS())
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	coord := NewEmbeddingBackfillCoordinator()
	embCfg := config.DefaultConfig().Embedding
	embCfg.Enabled, embCfg.Model, embCfg.Dimensions, embCfg.BatchSize, embCfg.DailyCallBudget = true, "embed-v1", 64, 16, 100
	clientV1 := &fakeEmbeddingClient{model: "embed-v1", dim: 64, batchSize: 16}

	for range 20 {
		prog, err := coord.RunOnce(ctx, embCfg, st, clientV1, clk.NowUS())
		if err != nil {
			t.Fatal(err)
		}
		if !prog.Retryable {
			break
		}
	}
	if coord.Cursor() != "" {
		t.Fatalf("expected empty cursor after completed sweep, got %q", coord.Cursor())
	}

	authBefore := coord.authLoadCount.Load()
	embedBefore, _ := clientV1.snapshot()

	upsertJobsTx(t, st, makeQueuedJob(JobKindQuiescedBackup, "noop:bump", "t1", 0, 1, 1, [32]byte{}, nil, ""))
	for range 10 {
		prog, err := coord.RunOnce(ctx, embCfg, st, clientV1, clk.NowUS())
		if err != nil {
			t.Fatal(err)
		}
		if !prog.Retryable {
			break
		}
	}
	embedAfter, _ := clientV1.snapshot()
	if coord.authLoadCount.Load() != authBefore || embedAfter != embedBefore {
		t.Fatalf("clean-page fast path violated: auth %d->%d embed %d->%d", authBefore, coord.authLoadCount.Load(), embedBefore, embedAfter)
	}

	upsertJobsTx(t, st, makeQueuedJob(JobKindQuiescedBackup, "noop:bump2", "t2", 0, 1, 1, [32]byte{}, nil, ""))
	if progMid, err := coord.RunOnce(ctx, embCfg, st, clientV1, clk.NowUS()); err != nil || !progMid.Retryable || coord.Cursor() == "" {
		t.Fatalf("expected mid-sweep cursor, got prog=%+v cursor=%q err=%v", progMid, coord.Cursor(), err)
	}

	embCfgV2 := embCfg
	embCfgV2.Model, embCfgV2.Dimensions = "embed-v2", 128
	clientV2 := &fakeEmbeddingClient{model: "embed-v2", dim: 128, batchSize: 16}
	var firstV2Batch []string
	coord.BeforeEmbedHook = func(docIDs []string) {
		if firstV2Batch == nil {
			firstV2Batch = append([]string(nil), docIDs...)
		}
	}
	for range 20 {
		prog, err := coord.RunOnce(ctx, embCfgV2, st, clientV2, clk.NowUS())
		if err != nil {
			t.Fatal(err)
		}
		if !prog.Retryable {
			break
		}
	}
	if len(firstV2Batch) == 0 || firstV2Batch[0] != "doc-000" {
		t.Fatalf("model/dim switch did not reset cursor to row 0: %v", firstV2Batch)
	}

	allIDs := make([]string, 70)
	for i := range allIDs {
		allIDs[i] = fmt.Sprintf("doc-%03d", i)
	}
	var hashes map[string]string
	_ = st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		hashes, err = rx.ExistingVectorHashes("embed-v2", 128, allIDs)
		return err
	})
	if len(hashes) != 70 {
		t.Fatalf("expected 70 docs embedded under embed-v2/128, got %d", len(hashes))
	}
}

func TestEmbeddingBackfill_PostHTTPReAuthDropsDeletedAndPurgedRows(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 25, 16, 30, 0, 0, time.UTC))
	st := openTestStoreWithVector(t, clk)
	ctx := context.Background()

	repoKeep, repoPurge := model.NewRepositoryID().String(), model.NewRepositoryID().String()
	atomDel, atomKeep, atomPurge := model.NewAtomID().String(), model.NewAtomID().String(), model.NewAtomID().String()
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		seedSearchDocRow(t, tx, "doc-1-delete", "atom_revision", &repoKeep, &atomDel, &atomDel, nil, nil, "about to be forgotten", clk.NowUS())
		seedSearchDocRow(t, tx, "doc-2-purge", "atom_revision", &repoPurge, &atomPurge, &atomPurge, nil, nil, "about to be purged", clk.NowUS())
		seedSearchDocRow(t, tx, "doc-3-keep", "atom_revision", &repoKeep, &atomKeep, &atomKeep, nil, nil, "surviving authorized", clk.NowUS())
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	coord := NewEmbeddingBackfillCoordinator()
	coord.BeforeEmbedHook = func(_ []string) {
		_, _ = st.ForgetObject(ctx, store.ForgetObjectRequest{TargetKind: "atom", TargetID: atomDel, RecordedAtUS: clk.NowUS()})
		_, _ = st.PurgeRepository(ctx, store.PurgeRepositoryRequest{RepositoryID: repoPurge, RecordedAtUS: clk.NowUS()})
	}
	embCfg := config.DefaultConfig().Embedding
	embCfg.Enabled, embCfg.Model, embCfg.Dimensions, embCfg.BatchSize, embCfg.DailyCallBudget = true, "embed-safe", 64, 16, 100
	client := &fakeEmbeddingClient{model: "embed-safe", dim: 64, batchSize: 16}

	if _, err := coord.RunOnce(ctx, embCfg, st, client, clk.NowUS()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	var hashes map[string]string
	_ = st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		hashes, err = rx.ExistingVectorHashes("embed-safe", 64, []string{"doc-1-delete", "doc-2-purge", "doc-3-keep"})
		return err
	})
	if _, ok := hashes["doc-1-delete"]; ok {
		t.Fatalf("deleted atom resurrected in search_vectors")
	}
	if _, ok := hashes["doc-2-purge"]; ok {
		t.Fatalf("purged repo doc resurrected in search_vectors")
	}
	if _, ok := hashes["doc-3-keep"]; !ok {
		t.Fatalf("surviving authorized doc missing from search_vectors")
	}
}

func TestMaintenanceBarrier_QuiescedBackupAndIPCRejection(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 25, 17, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	effCfg := config.DefaultEffectiveConfig()
	cfgHash := effCfg.Hash()

	barrier := NewMaintenanceBarrier()
	var (
		mu             sync.Mutex
		events         []string
		backupEntered  = make(chan struct{})
		releaseHook    = make(chan struct{})
		recoveryPaused atomic.Bool
	)
	releaseInFlight, err := barrier.EnterDispatch()
	if err != nil {
		t.Fatalf("initial EnterDispatch: %v", err)
	}

	bkJob := makeQueuedJob(JobKindQuiescedBackup, "", "", 100, 1, 1, cfgHash, nil, `{"max_items":100000,"max_wall_time_ms":60000}`)
	bkJob.IdempotencyKey = JobKindQuiescedBackup + ":" + bkJob.JobID
	bkJob.TargetRevision = bkJob.JobID
	bkJob.AlgorithmRevision = BackupAlgorithmRevision
	upsertJobsTx(t, st, bkJob)

	sched, err := New(Options{
		Store: st, Config: effCfg, Clock: clk, MaintenanceBarrier: barrier,
		MaintenanceHooks: MaintenanceHooks{
			QuiesceRecovery: func(_ context.Context) error {
				recoveryPaused.Store(true)
				mu.Lock()
				events = append(events, "quiesce")
				mu.Unlock()
				close(backupEntered)
				<-releaseHook
				return nil
			},
			ResumeRecovery: func(_ context.Context) error {
				recoveryPaused.Store(false)
				mu.Lock()
				events = append(events, "resume")
				mu.Unlock()
				return nil
			},
		},
		BackupOptions: func(job store.Job) store.BackupOptions { return store.BackupOptions{JobID: job.TargetRevision} },
	})
	if err != nil {
		t.Fatal(err)
	}

	tickDone := make(chan error, 1)
	go func() { _, err := sched.RunOnce(context.Background()); tickDone <- err }()

	for deadline := time.Now().Add(2 * time.Second); !barrier.IsMaintenanceActive(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for maintenanceActive")
		}
	}
	select {
	case <-backupEntered:
		t.Fatalf("backup entered before in-flight dispatch drained")
	case <-time.After(30 * time.Millisecond):
	}
	if _, err := barrier.EnterDispatch(); err != ErrMaintenanceMode {
		t.Fatalf("expected ErrMaintenanceMode, got %v", err)
	}

	releaseInFlight()
	select {
	case <-backupEntered:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for backup to enter")
	}
	if !recoveryPaused.Load() {
		t.Fatalf("expected recovery paused during backup")
	}
	close(releaseHook)
	if err := <-tickDone; err != nil {
		t.Fatalf("backup tick failed: %v", err)
	}
	if barrier.IsMaintenanceActive() || recoveryPaused.Load() {
		t.Fatalf("maintenance state not restored")
	}
	if rel, err := barrier.EnterDispatch(); err != nil {
		t.Fatalf("EnterDispatch after backup: %v", err)
	} else {
		rel()
	}
	if len(events) != 2 || events[0] != "quiesce" || events[1] != "resume" {
		t.Fatalf("unexpected hook lifecycle order: %v", events)
	}
	if got := mustGetJob(t, st, bkJob.JobID); got.State != "succeeded" {
		t.Fatalf("expected backup create succeeded, got %+v", got)
	}

	verJob := makeQueuedJob(JobKindQuiescedBackupVer, "", bkJob.JobID, 100, 1, 1, cfgHash, nil, `{"max_items":100000,"max_wall_time_ms":60000}`)
	verJob.IdempotencyKey = JobKindQuiescedBackupVer + ":" + verJob.JobID
	verJob.AlgorithmRevision = BackupAlgorithmRevision
	upsertJobsTx(t, st, verJob)
	if _, err := sched.RunOnce(context.Background()); err != nil {
		t.Fatalf("verify tick: %v", err)
	}
	if got := mustGetJob(t, st, verJob.JobID); got.State != "succeeded" {
		t.Fatalf("expected backup verify succeeded, got %+v", got)
	}
}

func TestScheduler_OutOfBandGracefulShutdownAndBootOrphanRecovery(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 25, 19, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	effCfg := config.DefaultEffectiveConfig()

	expiredLease := clk.NowUS() - 10_000_000
	orphaned := makeQueuedJob(JobKindCoreAutomatic, "core:expired", "core:1", 0, 1, 1, effCfg.Hash(), nil, "")
	orphaned.State, orphaned.Attempt, orphaned.LeaseUntilUS = "leased", 2, &expiredLease
	upsertJobsTx(t, st, orphaned)

	inHandler := make(chan struct{})
	baseGoroutines := runtime.NumGoroutine()
	sched, err := New(Options{
		Store: st, Config: effCfg, Clock: clk,
		CustomHandlers: map[string]JobExecutor{
			JobKindCoreAutomatic: func(ctx context.Context, _ store.Job) (Progress, error) {
				select {
				case <-inHandler:
				default:
					close(inHandler)
				}
				<-ctx.Done()
				return Progress{}, ctx.Err()
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Boot tick automatically recovers orphaned lease and executes it.
	done := sched.Start(context.Background())
	select {
	case <-inHandler:
	case <-time.After(2 * time.Second):
		t.Fatalf("scheduler did not recover and execute orphaned job on boot")
	}
	for range 16 {
		sched.Wake()
		sched.WakeNow()
		sched.NotifyDurable()
	}
	stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := sched.Stop(stopCtx); err != nil {
		t.Fatalf("out-of-band Stop failed: %v", err)
	}
	<-done

	time.Sleep(50 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > baseGoroutines+2 {
		t.Fatalf("goroutine leak after shutdown: before=%d after=%d", baseGoroutines, after)
	}
}
