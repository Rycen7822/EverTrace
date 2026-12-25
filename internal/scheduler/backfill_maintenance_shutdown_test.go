package scheduler

import (
	"context"
	"fmt"
	"math"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/internal/config"
	"evertrace/internal/model"
	"evertrace/internal/store"
	"evertrace/internal/vector"
)

type fakeEmbeddingClient struct {
	model     string
	dim       uint32
	batchSize uint16
	mu        sync.Mutex
	calls     int
	failNext  bool
}

func (f *fakeEmbeddingClient) Model() string      { return f.model }
func (f *fakeEmbeddingClient) Dimensions() uint32 { return f.dim }
func (f *fakeEmbeddingClient) BatchSize() uint16  { return f.batchSize }

func (f *fakeEmbeddingClient) EmbedBatch(_ context.Context, texts []string) ([][]float32, error) {
	f.mu.Lock()
	f.calls++
	fail := f.failNext
	f.failNext = false
	dim := int(f.dim)
	f.mu.Unlock()
	if fail {
		return nil, context.DeadlineExceeded
	}
	out := make([][]float32, len(texts))
	for i, txt := range texts {
		vec := make([]float32, dim)
		for d := 0; d < dim; d++ {
			vec[d] = float32(len(txt)+i+d+1) / float32(dim+10)
		}
		out[i] = vec
	}
	return out, nil
}

func seedSearchDoc(t *testing.T, tx *store.Tx, docID, objKind, repoID, sourceRef, text string, nowUS int64) {
	t.Helper()
	cur := "current"
	life := "active"
	var repoPtr, srcPtr *string
	if repoID != "" {
		r := repoID
		repoPtr = &r
	}
	if sourceRef != "" {
		s := sourceRef
		srcPtr = &s
	}
	if _, err := tx.UpsertSearchDoc(store.SearchDoc{
		DocID:                 docID,
		RowVariant:            "object",
		CandidateID:           srcPtr,
		SourceRef:             srcPtr,
		ObjectKind:            &objKind,
		Currentness:           &cur,
		Lifecycle:             &life,
		InstructionAuthority:  string(model.InstructionAuthorityNone),
		RepositoryID:          repoPtr,
		EventTimeUS:           nowUS,
		RecordedAtUS:          nowUS,
		SourceSequence:        1,
		TimeDomain:            "event_time",
		RetrievalCompleteness: "complete",
		Text:                  text,
	}); err != nil {
		t.Fatalf("seedSearchDoc %q: %v", docID, err)
	}
}

func TestEmbeddingBackfill_CleanPageFastPathAndModelDimSwitchReset(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 25, 16, 0, 0, 0, time.UTC))
	vecIdx := vector.NewIndex(vector.WithClock(clk.Now))
	st, err := store.Open(newPrivateDataDir(t), store.WithClock(clk.Now), store.WithVectorIndex(vecIdx))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	repoID := model.NewRepositoryID().String()
	// Insert 70 eligible search_docs (exceeds min page size 64 so sweep takes 2 pages!).
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		kinds := []string{"atom_revision", "work_episode", "semantic_digest", "procedure_revision"}
		for i := 0; i < 70; i++ {
			seedSearchDoc(t, tx, fmt.Sprintf("doc-%03d", i), kinds[i%len(kinds)], repoID, "", fmt.Sprintf("content for document %03d", i), clk.NowUS())
		}
		return nil
	}); err != nil {
		t.Fatalf("seed search_docs: %v", err)
	}

	coord := NewEmbeddingBackfillCoordinator()
	embCfg := config.DefaultConfig().Embedding
	embCfg.Enabled = true
	embCfg.Model = "embed-v1"
	embCfg.Dimensions = 64
	embCfg.BatchSize = 16
	embCfg.DailyCallBudget = 100

	clientV1 := &fakeEmbeddingClient{model: "embed-v1", dim: 64, batchSize: 16}

	// Drive backfill until full sweep completes.
	for i := 0; i < 20; i++ {
		prog, err := coord.RunOnce(context.Background(), embCfg, st, clientV1, nil, nil, clk.NowUS())
		if err != nil {
			t.Fatalf("RunOnce pass %d: %v", i, err)
		}
		if !prog.Retryable {
			break
		}
	}
	if coord.Cursor() != "" {
		t.Fatalf("expected empty cursor after completed sweep, got %q", coord.Cursor())
	}

	authBeforeClean := coord.AuthLoadCount()
	embedBeforeClean := coord.EmbedCallCount()

	// Advance frontier with an unrelated ineligible write (e.g. store_meta / job row) so
	// completedSweep mismatches frontier and pages are re-scanned!
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(makeQueuedJob(JobKindObjectsProjection, "noop:bump", "t1", 0, 1, 1, [32]byte{}, nil, ""))
	}); err != nil {
		t.Fatalf("bump frontier: %v", err)
	}

	// Re-sweep clean pages: MUST incur ZERO new AuthLoadCount and ZERO EmbedCallCount!
	for i := 0; i < 10; i++ {
		prog, err := coord.RunOnce(context.Background(), embCfg, st, clientV1, nil, nil, clk.NowUS())
		if err != nil {
			t.Fatalf("clean-page RunOnce %d: %v", i, err)
		}
		if !prog.Retryable {
			break
		}
	}
	if coord.AuthLoadCount() != authBeforeClean {
		t.Fatalf("clean-page fast path VIOLATED: auth loads increased %d -> %d", authBeforeClean, coord.AuthLoadCount())
	}
	if coord.EmbedCallCount() != embedBeforeClean {
		t.Fatalf("clean-page fast path VIOLATED: embed calls increased %d -> %d", embedBeforeClean, coord.EmbedCallCount())
	}

	// Now simulate mid-sweep cursor position AND switch model/dimension (embed-v1/64 -> embed-v2/128)!
	// First bump frontier and run 1 page on v1 (advances cursor to doc-063).
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(makeQueuedJob(JobKindObjectsProjection, "noop:bump2", "t2", 0, 1, 1, [32]byte{}, nil, ""))
	}); err != nil {
		t.Fatalf("bump frontier 2: %v", err)
	}
	progMid, err := coord.RunOnce(context.Background(), embCfg, st, clientV1, nil, nil, clk.NowUS())
	if err != nil || !progMid.Retryable || coord.Cursor() == "" {
		t.Fatalf("expected mid-sweep non-empty cursor, got prog=%+v cursor=%q err=%v", progMid, coord.Cursor(), err)
	}

	// Switch model & dimensions mid-sweep!
	embCfgV2 := embCfg
	embCfgV2.Model = "embed-v2"
	embCfgV2.Dimensions = 128
	clientV2 := &fakeEmbeddingClient{model: "embed-v2", dim: 128, batchSize: 16}

	// First tick under v2 MUST reset cursor to row 0 (so doc-000 is embedded in the very first v2 batch!).
	var firstV2Batch []string
	coord.BeforeEmbedHook = func(docIDs []string) {
		if firstV2Batch == nil {
			firstV2Batch = append([]string(nil), docIDs...)
		}
	}
	for i := 0; i < 20; i++ {
		prog, err := coord.RunOnce(context.Background(), embCfgV2, st, clientV2, nil, nil, clk.NowUS())
		if err != nil {
			t.Fatalf("v2 RunOnce %d: %v", i, err)
		}
		if !prog.Retryable {
			break
		}
	}
	if len(firstV2Batch) == 0 || firstV2Batch[0] != "doc-000" {
		t.Fatalf("model/dim switch failed to reset cursor to row 0: first batch started at %v", firstV2Batch)
	}

	// Verify all 70 docs now have v2/128 hashes in search_vectors!
	var hashes map[string]string
	allIDs := make([]string, 70)
	for i := 0; i < 70; i++ {
		allIDs[i] = fmt.Sprintf("doc-%03d", i)
	}
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		hashes, err = rx.ExistingVectorHashes("embed-v2", 128, allIDs)
		return err
	}); err != nil {
		t.Fatalf("ExistingVectorHashes v2: %v", err)
	}
	if len(hashes) != 70 {
		t.Fatalf("expected all 70 docs re-embedded under embed-v2/128, got %d", len(hashes))
	}
}

func TestEmbeddingBackfill_PostHTTPReAuthDropsDeletedAndPurgedRows(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 25, 16, 30, 0, 0, time.UTC))
	vecIdx := vector.NewIndex(vector.WithClock(clk.Now))
	st, err := store.Open(newPrivateDataDir(t), store.WithClock(clk.Now), store.WithVectorIndex(vecIdx))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	repoKeep := model.NewRepositoryID().String()
	repoPurge := model.NewRepositoryID().String()
	atomDel := model.NewAtomID().String()
	atomKeep := model.NewAtomID().String()

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		seedSearchDoc(t, tx, "doc-1-delete", "atom_revision", repoKeep, atomDel, "secret atom about to be forgotten", clk.NowUS())
		seedSearchDoc(t, tx, "doc-2-purge", "atom_revision", repoPurge, model.NewAtomID().String(), "atom in repo about to be purged", clk.NowUS())
		seedSearchDoc(t, tx, "doc-3-keep", "atom_revision", repoKeep, atomKeep, "surviving authorized atom", clk.NowUS())
		return nil
	}); err != nil {
		t.Fatalf("seed docs: %v", err)
	}

	coord := NewEmbeddingBackfillCoordinator()
	// Simulate concurrent ForgetObject + PurgeRepository while HTTP EmbedBatch is in flight!
	coord.BeforeEmbedHook = func(docIDs []string) {
		_, err := st.ForgetObject(context.Background(), store.ForgetObjectRequest{
			TargetKind:   "atom",
			TargetID:     atomDel,
			RecordedAtUS: clk.NowUS(),
		})
		if err != nil {
			t.Errorf("concurrent ForgetObject: %v", err)
		}
		_, err = st.PurgeRepository(context.Background(), store.PurgeRepositoryRequest{
			RepositoryID: repoPurge,
			RecordedAtUS: clk.NowUS(),
		})
		if err != nil {
			t.Errorf("concurrent PurgeRepository: %v", err)
		}
	}

	embCfg := config.DefaultConfig().Embedding
	embCfg.Enabled = true
	embCfg.Model = "embed-safe"
	embCfg.Dimensions = 64
	embCfg.BatchSize = 16
	embCfg.DailyCallBudget = 100
	client := &fakeEmbeddingClient{model: "embed-safe", dim: 64, batchSize: 16}

	if _, err := coord.RunOnce(context.Background(), embCfg, st, client, nil, nil, clk.NowUS()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}

	var hashes map[string]string
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		hashes, err = rx.ExistingVectorHashes("embed-safe", 64, []string{"doc-1-delete", "doc-2-purge", "doc-3-keep"})
		return err
	}); err != nil {
		t.Fatalf("ExistingVectorHashes: %v", err)
	}
	if _, ok := hashes["doc-1-delete"]; ok {
		t.Fatalf("deleted atom resurrected in search_vectors!")
	}
	if _, ok := hashes["doc-2-purge"]; ok {
		t.Fatalf("purged repository doc resurrected in search_vectors!")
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
		recallPaused   atomic.Bool
		recoveryPaused atomic.Bool
	)

	// 1. Start an in-flight normal IPC dispatcher holding EnterDispatch().
	releaseInFlight, err := barrier.EnterDispatch()
	if err != nil {
		t.Fatalf("initial EnterDispatch: %v", err)
	}

	backupJobID := model.NewJobID().String()
	bkJob := store.Job{
		JobID:             backupJobID,
		IdempotencyKey:    JobKindQuiescedBackup + ":" + backupJobID,
		Kind:              JobKindQuiescedBackup,
		TargetRevision:    backupJobID,
		TargetWatermark:   1,
		TargetGeneration:  1,
		AlgorithmRevision: BackupAlgorithmRevision,
		Priority:          100,
		State:             "queued",
		Attempt:           1,
		ConfigHash:        cfgHash,
		BudgetJSON:        `{"max_items":100000,"max_wall_time_ms":60000}`,
		OccurredAtUS:      clk.NowUS(),
	}
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(bkJob)
	}); err != nil {
		t.Fatalf("seed backup job: %v", err)
	}

	var availOverride uint64 = 1024 * 1024 * 1024 // 1 GiB
	sched, err := New(Options{
		Store:              st,
		Config:             effCfg,
		Clock:              clk,
		MaintenanceBarrier: barrier,
		MaintenanceHooks: MaintenanceHooks{
			QuiesceRecovery: func(_ context.Context) error {
				recoveryPaused.Store(true)
				mu.Lock()
				events = append(events, "quiesce_recovery")
				mu.Unlock()
				return nil
			},
			PauseRecall: func(_ context.Context) error {
				recallPaused.Store(true)
				mu.Lock()
				events = append(events, "pause_recall")
				mu.Unlock()
				close(backupEntered)
				<-releaseHook
				return nil
			},
			ResumeRecall: func(_ context.Context) error {
				recallPaused.Store(false)
				mu.Lock()
				events = append(events, "resume_recall")
				mu.Unlock()
				return nil
			},
			ResumeRecovery: func(_ context.Context) error {
				recoveryPaused.Store(false)
				mu.Lock()
				events = append(events, "resume_recovery")
				mu.Unlock()
				return nil
			},
		},
		BackupOptions: func(job store.Job) store.BackupOptions {
			return store.BackupOptions{
				JobID:                  job.TargetRevision,
				NowUS:                  clk.NowUS(),
				SpaceReserveBytes:      1024,
				AvailableSpaceOverride: &availOverride,
			}
		},
	})
	if err != nil {
		t.Fatalf("New scheduler: %v", err)
	}

	// Launch tick executing quiesced_backup_create_v1 in background.
	tickDone := make(chan error, 1)
	go func() {
		_, err := sched.RunOnce(context.Background())
		tickDone <- err
	}()

	// Wait until MaintenanceBarrier sets maintenanceActive=true, but PauseRecall MUST NOT
	// have fired yet while our in-flight EnterDispatch() is still held!
	deadline := time.Now().Add(2 * time.Second)
	for !barrier.IsMaintenanceActive() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for maintenanceActive=true")
		}
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case <-backupEntered:
		t.Fatalf("backup entered before in-flight EnterDispatch drained!")
	case <-time.After(30 * time.Millisecond):
	}

	// New incoming IPC dispatchers MUST immediately fail with ErrMaintenanceMode!
	if _, err := barrier.EnterDispatch(); err != ErrMaintenanceMode {
		t.Fatalf("expected ErrMaintenanceMode during active barrier, got %v", err)
	}

	// Drain in-flight dispatcher -> backup proceeds cleanly!
	releaseInFlight()
	select {
	case <-backupEntered:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for backup to enter after drain")
	}
	if !recallPaused.Load() || !recoveryPaused.Load() {
		t.Fatalf("expected recall & recovery paused during quiesced backup")
	}

	close(releaseHook)
	if err := <-tickDone; err != nil {
		t.Fatalf("backup tick failed: %v", err)
	}

	if barrier.IsMaintenanceActive() || recallPaused.Load() || recoveryPaused.Load() {
		t.Fatalf("maintenance state was not cleanly restored after backup")
	}
	// Normal IPC dispatch resumes cleanly!
	relAfter, err := barrier.EnterDispatch()
	if err != nil {
		t.Fatalf("EnterDispatch after backup: %v", err)
	}
	relAfter()

	// Verify hook order: quiesce_recovery -> pause_recall -> resume_recovery -> resume_recall.
	mu.Lock()
	gotEvents := append([]string(nil), events...)
	mu.Unlock()
	if len(gotEvents) != 4 || gotEvents[0] != "quiesce_recovery" || gotEvents[1] != "pause_recall" ||
		gotEvents[2] != "resume_recovery" || gotEvents[3] != "resume_recall" {
		t.Fatalf("unexpected maintenance hook lifecycle order: %v", gotEvents)
	}

	// Verify backup job succeeded, then run quiesced_backup_verify_v1 against the published backup!
	var bkCur *store.Job
	_ = st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		bkCur, err = rx.GetJob(backupJobID)
		return err
	})
	if bkCur == nil || bkCur.State != "succeeded" {
		t.Fatalf("expected backup create job succeeded, got %+v", bkCur)
	}

	verifyJobID := model.NewJobID().String()
	verJob := store.Job{
		JobID:             verifyJobID,
		IdempotencyKey:    JobKindQuiescedBackupVer + ":" + verifyJobID,
		Kind:              JobKindQuiescedBackupVer,
		TargetRevision:    backupJobID,
		TargetWatermark:   1,
		TargetGeneration:  1,
		AlgorithmRevision: BackupAlgorithmRevision,
		Priority:          100,
		State:             "queued",
		Attempt:           1,
		ConfigHash:        cfgHash,
		BudgetJSON:        `{"max_items":100000,"max_wall_time_ms":60000}`,
		OccurredAtUS:      clk.NowUS(),
	}
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(verJob)
	}); err != nil {
		t.Fatalf("seed verify job: %v", err)
	}
	if _, err := sched.RunOnce(context.Background()); err != nil {
		t.Fatalf("verify tick: %v", err)
	}
	var verCur *store.Job
	_ = st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		verCur, err = rx.GetJob(verifyJobID)
		return err
	})
	if verCur == nil || verCur.State != "succeeded" {
		t.Fatalf("expected backup verify job succeeded, got %+v", verCur)
	}
}

type fakeArtifactHandler struct {
	mu           sync.Mutex
	pending      []CaptureArtifactDescriptor
	failFirst    bool
	reconcileCnt int
}

func (f *fakeArtifactHandler) ListPending(_ context.Context, _ uint64, _ int) ([]CaptureArtifactDescriptor, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]CaptureArtifactDescriptor(nil), f.pending...), nil
}

func (f *fakeArtifactHandler) ReconcileOne(_ context.Context, target string, _ int64) (bool, bool, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reconcileCnt++
	if f.failFirst {
		f.failFirst = false
		return true, false, "source_unavailable", nil
	}
	f.pending = nil
	return false, false, "", nil
}

func TestCaptureArtifactReconciliation_BackoffAndLifecycle(t *testing.T) {
	// Exact retry backoff formula check matching capture_recovery.rs:344-357.
	wantSecs := []int64{30, 60, 120, 240, 480, 600, 600}
	attempts := []uint32{2, 4, 6, 8, 10, 12, math.MaxUint32}
	for i, a := range attempts {
		if got := CaptureArtifactRetryDelayUS(a); got != wantSecs[i]*1_000_000 {
			t.Fatalf("CaptureArtifactRetryDelayUS(%d) = %d, want %d", a, got, wantSecs[i]*1_000_000)
		}
	}
	if _, err := CaptureArtifactNextAttempt(math.MaxUint32 - 2); err != nil {
		t.Fatalf("expected max-2 allowed, got %v", err)
	}
	if _, err := CaptureArtifactNextAttempt(math.MaxUint32 - 1); err != ErrStoreCorrupt {
		t.Fatalf("expected ErrStoreCorrupt at max-1, got %v", err)
	}

	clk := newFakeClock(time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	effCfg := config.DefaultEffectiveConfig()

	artHandler := &fakeArtifactHandler{
		pending:   []CaptureArtifactDescriptor{{Target: "spool-seg-001", TargetWatermark: 7}},
		failFirst: true,
	}
	sched, err := New(Options{
		Store:            st,
		Config:           effCfg,
		Clock:            clk,
		CaptureArtifacts: artHandler,
	})
	if err != nil {
		t.Fatalf("New scheduler: %v", err)
	}

	// Tick 1: seeds and executes artifact job -> transient failure sets 30s backoff!
	if _, err := sched.RunOnce(context.Background()); err != nil {
		t.Fatalf("tick 1: %v", err)
	}
	var cur *store.Job
	_ = st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		cur, err = rx.LatestJobByIdempotencyKey(JobKindCaptureArtifact, JobKindCaptureArtifact+":spool-seg-001")
		return err
	})
	if cur == nil || cur.State != "failed" || cur.BackoffUntilUS == nil {
		t.Fatalf("expected failed capture artifact job with backoff, got %+v", cur)
	}
	if delta := *cur.BackoffUntilUS - clk.NowUS(); delta != 30_000_000 {
		t.Fatalf("expected 30s backoff, got %d us", delta)
	}

	// Advance clock by 31s -> re-seeds and succeeds!
	clk.Advance(31 * time.Second)
	if _, err := sched.RunOnce(context.Background()); err != nil {
		t.Fatalf("tick 2: %v", err)
	}
	_ = st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		cur, err = rx.LatestJobByIdempotencyKey(JobKindCaptureArtifact, JobKindCaptureArtifact+":spool-seg-001")
		return err
	})
	if cur == nil || cur.State != "succeeded" {
		t.Fatalf("expected succeeded capture artifact job after backoff elapsed, got %+v", cur)
	}
}

func TestScheduler_OutOfBandGracefulShutdownAndExpiredLeaseRecovery(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 25, 19, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	effCfg := config.DefaultEffectiveConfig()
	cfgHash := effCfg.Hash()

	// Seed an expired leased job to verify RecoverExpiredLeases.
	expiredLease := clk.NowUS() - 10_000_000
	expiredJob := makeQueuedJob(JobKindSupportClosure, "sc:expired", "sc:1", 0, 1, 1, cfgHash, nil, "")
	expiredJob.State = "leased"
	expiredJob.Attempt = 2
	expiredJob.LeaseUntilUS = &expiredLease
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(expiredJob)
	}); err != nil {
		t.Fatalf("seed expired lease: %v", err)
	}

	recovered, err := RecoverExpiredLeases(context.Background(), st, clk.NowUS())
	if err != nil || recovered != 1 {
		t.Fatalf("RecoverExpiredLeases: recovered=%d err=%v", recovered, err)
	}
	var recJob *store.Job
	_ = st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		recJob, err = rx.GetJob(expiredJob.JobID)
		return err
	})
	if recJob.State != "queued" || recJob.Attempt != 3 || recJob.LeaseUntilUS != nil {
		t.Fatalf("unexpected recovered lease row: %+v", recJob)
	}

	// Verify clean out-of-band shutdown even when wakeup/durable channels are saturated
	// and a slow job is in flight (zero goroutine leaks!).
	inHandler := make(chan struct{})
	baseGoroutines := runtime.NumGoroutine()

	sched, err := New(Options{
		Store:  st,
		Config: effCfg,
		Clock:  clk,
		CustomHandlers: map[string]JobExecutor{
			JobKindSupportClosure: func(ctx context.Context, job store.Job) (Progress, error) {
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
		t.Fatalf("New scheduler: %v", err)
	}

	done := sched.Start(context.Background())

	select {
	case <-inHandler:
	case <-time.After(2 * time.Second):
		t.Fatalf("scheduler did not start executing recovered job")
	}

	// Saturate all inbound wakeup channels before issuing out-of-band Shutdown/Stop!
	for i := 0; i < 16; i++ {
		sched.Wake()
		sched.WakeNow()
		sched.NotifyDurable()
	}

	stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := sched.Stop(stopCtx); err != nil {
		t.Fatalf("out-of-band Stop timed out / failed: %v", err)
	}
	<-done

	// Wait briefly for runtime goroutines to settle and verify zero leaks.
	time.Sleep(50 * time.Millisecond)
	afterGoroutines := runtime.NumGoroutine()
	if afterGoroutines > baseGoroutines+2 {
		t.Fatalf("possible goroutine leak after shutdown: before=%d after=%d", baseGoroutines, afterGoroutines)
	}
}
