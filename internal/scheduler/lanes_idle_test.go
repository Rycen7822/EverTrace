package scheduler

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/dream"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/synthesis"
	"evertrace/internal/store"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(t time.Time) *fakeClock {
	return &fakeClock{now: t.UTC()}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) NowUS() int64 {
	return c.Now().UnixMicro()
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	c.now = t.UTC()
	c.mu.Unlock()
}

func newPrivateDataDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir data dir: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod data dir: %v", err)
	}
	return dir
}

func openTestStore(t *testing.T, clk *fakeClock) *store.Store {
	t.Helper()
	dir := newPrivateDataDir(t)
	var opts []store.Option
	if clk != nil {
		opts = append(opts, store.WithClock(clk.Now))
	}
	st, err := store.Open(dir, opts...)
	if err != nil {
		t.Fatalf("open test store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func makeQueuedJob(kind, idem, target string, prio, wm, gen int64, cfgHash [32]byte, modelID *string, budgetJSON string) store.Job {
	if budgetJSON == "" {
		budgetJSON = `{"max_items":1,"max_wall_time_ms":5000}`
	}
	return store.Job{
		JobID:             model.NewJobID().String(),
		IdempotencyKey:    idem,
		Kind:              kind,
		TargetRevision:    target,
		TargetWatermark:   wm,
		TargetGeneration:  gen,
		AlgorithmRevision: kind,
		ModelID:           modelID,
		Priority:          prio,
		State:             "queued",
		Attempt:           1,
		ConfigHash:        cfgHash,
		BudgetJSON:        budgetJSON,
		OccurredAtUS:      1_000_000,
	}
}

func TestSelectJobs_FiveLanePriorityAndRetiredExclusion(t *testing.T) {
	nowUS := int64(10_000_000)
	var cfgHash [32]byte
	cfgHash[0] = 0xAA
	m := "gpt-test"

	jobs := []store.Job{
		// Retired jobs MUST be excluded completely.
		makeQueuedJob(JobKindRetiredPhaseRefinement, "phase:1", "rev:1", 0, 10, 1, cfgHash, &m, ""),
		makeQueuedJob(JobKindRetiredProcedureReview, "review:1", "rev:2", 0, 10, 1, cfgHash, nil, ""),
		// Maintenance (Lane 5)
		makeQueuedJob(JobKindCapabilityInventory, "inv:1", "repo:1@1", 10, 5, 1, cfgHash, nil, ""),
		// Synthesis (Lane 4) with varied priorities & synthesis watermarks
		makeQueuedJob(JobKindSemanticSynthesis, "synth:lowwm", "rev:low", 0, 10, 1, cfgHash, &m, ""),
		makeQueuedJob(JobKindSemanticSynthesis, "synth:highwm", "rev:high", 0, 50, 1, cfgHash, &m, ""),
		makeQueuedJob(JobKindSemanticSynthesis, "synth:backstop", "rev:backstop", 10, 99, 1, cfgHash, &m, ""),
		makeQueuedJob(JobKindDeepDream, dream.ManualKeyPrefix+"repo:1:req1", "repo:1", dream.ManualPriority, 12, 1, cfgHash, &m, ""),
		makeQueuedJob(JobKindDeepDream, "deep_dream_v1:repo:2:12", "repo:2", dream.ScheduledPriority, 12, 1, cfgHash, &m, ""),
		// Import (Lane 3)
		makeQueuedJob(JobKindSessionImport, "session_import:s1", "src:1", 1, 5, 1, cfgHash, nil, ""),
		// Deterministic (Lane 2)
		makeQueuedJob(JobKindPhysicalNormalization, "norm:1", "obs:1", 2, 5, 1, cfgHash, nil, ""),
		// Critical (Lane 1)
		makeQueuedJob(JobKindCaptureArtifact, "capture_artifact_reconciliation_v1:art1", "art1", 0, 5, 1, cfgHash, nil, ""),
		makeQueuedJob(JobKindSupportClosure, "support:1", "sc:1", 1, 5, 1, cfgHash, nil, ""),
		// Generation dedup: gen 2 supersedes gen 1 for same (kind, idempotency_key).
		makeQueuedJob(JobKindObjectsProjection, "proj:same", "t1", 0, 5, 1, cfgHash, nil, ""),
		makeQueuedJob(JobKindObjectsProjection, "proj:same", "t1", 0, 9, 2, cfgHash, nil, ""),
	}

	selected, err := SelectJobs(jobs, CaptureNormal, false, nowUS)
	if err != nil {
		t.Fatalf("SelectJobs: %v", err)
	}

	// Verify retired jobs are absent and generation dedup kept gen=2 only.
	projCount := 0
	for _, s := range selected {
		if IsRetiredJobKind(s.Job.Kind) {
			t.Fatalf("retired job %q leaked into selection", s.Job.Kind)
		}
		if s.Job.IdempotencyKey == "proj:same" {
			projCount++
			if s.Job.TargetGeneration != 2 {
				t.Fatalf("expected generation 2, got %d", s.Job.TargetGeneration)
			}
		}
	}
	if projCount != 1 {
		t.Fatalf("expected 1 deduplicated objects_projection job, got %d", projCount)
	}

	// Verify lane order: Critical -> Deterministic -> Import -> Maintenance -> Synthesis
	// (Note: SelectJobs appends synthesis at the tail, serial before parallel; dispatchSelected
	// dispatches Synthesis strictly before Import).
	if selected[0].Lane != LaneCritical || selected[0].Job.Kind != JobKindCaptureArtifact {
		t.Fatalf("expected capture_artifact (prio 0) first in Critical lane, got %+v", selected[0])
	}
	if selected[1].Lane != LaneCritical || selected[1].Job.Kind != JobKindSupportClosure {
		t.Fatalf("expected support_closure (prio 1) second in Critical lane, got %+v", selected[1])
	}

	// Check synthesis ordering: serial deep_dream (manual prio 2 before scheduled prio 4)
	// strictly before parallel semantic_synthesis (highwm 50 -> lowwm 10 -> backstop prio 10).
	var synthOrder []store.Job
	for _, s := range selected {
		if s.Lane == LaneSynthesis {
			synthOrder = append(synthOrder, s.Job)
		}
	}
	if len(synthOrder) != 5 {
		t.Fatalf("expected 5 synthesis jobs, got %d", len(synthOrder))
	}
	if synthOrder[0].Kind != JobKindDeepDream || !dream.IsManualJob(synthOrder[0]) {
		t.Fatalf("expected manual deep_dream first among synthesis (serial-before-parallel + prio 2), got %+v", synthOrder[0])
	}
	if synthOrder[1].Kind != JobKindDeepDream || dream.IsManualJob(synthOrder[1]) {
		t.Fatalf("expected scheduled deep_dream second among synthesis, got %+v", synthOrder[1])
	}
	if synthOrder[2].IdempotencyKey != "synth:highwm" || synthOrder[3].IdempotencyKey != "synth:lowwm" || synthOrder[4].IdempotencyKey != "synth:backstop" {
		t.Fatalf("unexpected semantic_synthesis ordering: %q, %q, %q",
			synthOrder[2].IdempotencyKey, synthOrder[3].IdempotencyKey, synthOrder[4].IdempotencyKey)
	}

	// Duplicate queued jobs with identical (kind, idempotency_key, target_generation) => ErrStoreCorrupt.
	dupJobs := []store.Job{
		makeQueuedJob(JobKindSupportClosure, "dup:key", "t1", 0, 1, 3, cfgHash, nil, ""),
		makeQueuedJob(JobKindSupportClosure, "dup:key", "t1", 0, 1, 3, cfgHash, nil, ""),
	}
	if _, err := SelectJobs(dupJobs, CaptureNormal, false, nowUS); err != ErrStoreCorrupt {
		t.Fatalf("expected ErrStoreCorrupt on duplicate generation, got %v", err)
	}
}

func TestSelectJobs_SynthesisRoundRobinAntiStarvationAndSerialBeforeParallel(t *testing.T) {
	nowUS := int64(10_000_000)
	var cfgHash [32]byte
	m := "gpt-test"

	var jobs []store.Job
	// 10 semantic_synthesis_v1 jobs (priority 0) that would starve other kinds without round-robin!
	for i := 0; i < 10; i++ {
		jobs = append(jobs, makeQueuedJob(
			JobKindSemanticSynthesis,
			"synth:"+string(rune('a'+i)),
			model.NewRevisionID().String(),
			0, int64(100-i), 1, cfgHash, &m, "",
		))
	}
	// Plus 2 asset_extraction_v1, 1 procedure_distillation_v1, 1 deep_dream_v1, 1 segmentation.
	jobs = append(jobs,
		makeQueuedJob(JobKindAssetExtraction, "ext:1", "rev:e1", 2, 10, 1, cfgHash, &m, ""),
		makeQueuedJob(JobKindAssetExtraction, "ext:2", "rev:e2", 2, 11, 1, cfgHash, &m, ""),
		makeQueuedJob(JobKindProcedureDistillation, "distill:1", "repo:1", 3, 12, 1, cfgHash, &m, ""),
		makeQueuedJob(JobKindDeepDream, "dream:1", "repo:1", 4, 13, 1, cfgHash, &m, ""),
		makeQueuedJob(JobKindSessionSegmentation, "seg:1", "sess:1", 8, 14, 1, cfgHash, &m, ""),
	)

	selected, err := SelectJobs(jobs, CaptureNormal, false, nowUS)
	if err != nil {
		t.Fatalf("SelectJobs: %v", err)
	}
	if len(selected) != PerLaneLimit {
		t.Fatalf("expected PerLaneLimit=%d synthesis jobs, got %d", PerLaneLimit, len(selected))
	}

	kindCounts := make(map[string]int)
	seenParallel := false
	for _, s := range selected {
		kindCounts[s.Job.Kind]++
		isPar := IsParallelSynthesisJob(s.Job)
		if seenParallel && !isPar {
			t.Fatalf("serial synthesis job %q appeared AFTER parallel job!", s.Job.Kind)
		}
		if isPar {
			seenParallel = true
		}
	}

	// Every single one of the 5 synthesis kinds MUST appear at least once (zero starvation!).
	for _, k := range []string{
		JobKindSemanticSynthesis,
		JobKindAssetExtraction,
		JobKindProcedureDistillation,
		JobKindDeepDream,
		JobKindSessionSegmentation,
	} {
		if kindCounts[k] == 0 {
			t.Fatalf("synthesis kind %q was starved: counts=%v", k, kindCounts)
		}
	}
}

func TestSelectJobs_BackpressureOptionalPause(t *testing.T) {
	nowUS := int64(10_000_000)
	var cfgHash [32]byte
	m := "gpt-test"

	jobs := []store.Job{
		makeQueuedJob(JobKindSupportClosure, "sc:1", "t1", 0, 1, 1, cfgHash, nil, ""),
		makeQueuedJob(JobKindObjectsProjection, "proj:1", "t2", 0, 1, 1, cfgHash, nil, ""),
		makeQueuedJob(JobKindPhysicalNormalization, "norm:1", "t3", 0, 1, 1, cfgHash, nil, ""),
		makeQueuedJob(JobKindSessionImport, "imp:1", "t4", 0, 1, 1, cfgHash, nil, ""),
		makeQueuedJob(JobKindSemanticSynthesis, "syn:1", "t5", 0, 1, 1, cfgHash, &m, ""),
		makeQueuedJob(JobKindQuiescedBackup, "bk:1", "t6", 0, 1, 1, cfgHash, nil, ""),
		makeQueuedJob(JobKindQuiescedBackupVer, "bkv:1", "t7", 0, 1, 1, cfgHash, nil, ""),
		makeQueuedJob(JobKindRepoScopePurge, "purge:1", "t8", 0, 1, 1, cfgHash, nil, ""),
	}

	selected, err := SelectJobs(jobs, CaptureRecovering, true, nowUS)
	if err != nil {
		t.Fatalf("SelectJobs: %v", err)
	}
	allowed := map[string]bool{
		JobKindSupportClosure:    true,
		JobKindObjectsProjection: true,
		JobKindQuiescedBackup:    true,
		JobKindQuiescedBackupVer: true,
	}
	if len(selected) != len(allowed) {
		t.Fatalf("expected %d jobs under backpressure, got %d: %+v", len(allowed), len(selected), selected)
	}
	for _, s := range selected {
		if !allowed[s.Job.Kind] {
			t.Fatalf("optional job %q ran under backpressure", s.Job.Kind)
		}
	}
}

func TestIdleTracker_ClosedEpisodeImmediateEvenInActiveRepo(t *testing.T) {
	tracker := NewIdleTracker()
	cfg := config.DefaultConfig().Dreaming
	cfg.IdleEnabled = true
	nowUS := int64(10_000_000_000) // 10,000s

	repoID := model.NewRepositoryID().String()
	wtID := model.NewWorktreeID().String()
	closedEp := EpisodeIdleInfo{
		EpisodeID:       model.NewWorkEpisodeID().String(),
		RevisionID:      model.NewRevisionID().String(),
		RepositoryID:    repoID,
		WorktreeID:      wtID,
		LifecycleStatus: model.EpisodeClosed,
		SourceWatermark: 5,
	}
	openEp := EpisodeIdleInfo{
		EpisodeID:       model.NewWorkEpisodeID().String(),
		RevisionID:      model.NewRevisionID().String(),
		RepositoryID:    repoID,
		WorktreeID:      wtID,
		LifecycleStatus: model.EpisodeOpen,
		SourceWatermark: 6,
	}

	// Repo had activity just 5 seconds ago (idle_after = 30m).
	tracker.RecordActivity(repoID, wtID, openEp.EpisodeID, nowUS-5_000_000)
	tracker.RegisterEpisode(closedEp)
	tracker.RegisterEpisode(openEp)

	// CRITICAL (800d3a56): Closed episode MUST return delay == 0 even in an active repo!
	closedDelay, ok := tracker.EpisodeDelay(closedEp, cfg, nowUS)
	if !ok || closedDelay != 0 {
		t.Fatalf("expected Closed episode delay=0s, got (%v, %v)", closedDelay, ok)
	}
	// Open episode MUST still wait ~29m55s.
	openDelay, ok := tracker.EpisodeDelay(openEp, cfg, nowUS)
	if !ok || openDelay < 29*time.Minute {
		t.Fatalf("expected Open episode delay ~29m55s, got (%v, %v)", openDelay, ok)
	}

	// Manual deep dream bypasses idle_enabled=false, deep_enabled=false, AND recent repo activity!
	disabledCfg := cfg
	disabledCfg.IdleEnabled = false
	disabledCfg.DeepEnabled = false
	manualJob := store.Job{
		Kind:           JobKindDeepDream,
		IdempotencyKey: dream.ManualKeyPrefix + repoID + ":req1",
		TargetRevision: repoID,
	}
	schedJob := store.Job{
		Kind:           JobKindDeepDream,
		IdempotencyKey: "deep_dream_v1:" + repoID + ":10",
		TargetRevision: repoID,
	}
	if !tracker.JobReady(manualJob, disabledCfg, nowUS) {
		t.Fatalf("manual deep_dream_v1 must bypass idle/deep disabled gating")
	}
	if tracker.JobReady(schedJob, cfg, nowUS) {
		t.Fatalf("scheduled deep_dream_v1 must wait for repo idle_after")
	}
}

type fakeOrderImporter struct {
	mu      sync.Mutex
	order   *[]string
	hasMore bool
}

func (f *fakeOrderImporter) HasRunnableJob(_ context.Context) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hasMore, nil
}

func (f *fakeOrderImporter) ProcessQueuedOnce(_ context.Context, _ int) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	*f.order = append(*f.order, "import")
	f.hasMore = false
	return 1, nil
}

func newTestObsID(seed string) model.SourceObservationID {
	return model.SourceObservationIDFromDigest(sha256.Sum256([]byte(seed + ":" + model.NewRevisionID().String())))
}

func seedClosedEpisode(t *testing.T, st *store.Store, repoID model.RepositoryID, wtID model.WorktreeID, obsID model.SourceObservationID, nowUS int64) model.WorkEpisode {
	t.Helper()
	taskID := model.NewTaskID()
	wsID := model.NewWorkstreamID()
	epID := model.NewWorkEpisodeID()
	revID := model.NewRevisionID()
	delta := model.PendingSemanticInterval{AfterWatermark: 0, ThroughWatermark: 1}
	ep := model.WorkEpisode{
		EpisodeID:             epID,
		RevisionID:            revID,
		TaskID:                taskID,
		WorkstreamID:          wsID,
		RepositoryInstanceID:  &repoID,
		WorktreeInstanceID:    &wtID,
		RevisionGeneration:    1,
		LifecycleStatus:       model.EpisodeClosed,
		BoundaryStatus:        model.BoundaryConfirmed,
		SourceWatermark:       1,
		ConfirmationWatermark: 1,
		SemanticWatermark:     0,
		PendingSemanticDelta:  &delta,
		PendingDeltaStats:     model.PendingDeltaStats{HighValueSignalCount: 1},
		PhaseContract: model.PhaseContract{
			LocalGoal:               "Wire scheduler tests",
			PhaseKind:               model.PhaseImplement,
			PhaseLabel:              "scheduler-test",
			PrimaryTargets:          codec.NonNilSlice[string]{"internal/scheduler/scheduler.go"},
			EntryConditions:         codec.NonNilSlice[string]{},
			AcceptanceBoundary:      "Tests pass",
			ExpectedStateTransition: "Done",
		},
		SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{obsID},
		OpenLoops:             codec.NonNilSlice[string]{},
		CompletedOutcomeRefs:  codec.NonNilSlice[string]{},
		SelectedOutcomeRefs:   codec.NonNilSlice[string]{},
		FailureRefs:           codec.NonNilSlice[string]{},
		VerificationRefs:      codec.NonNilSlice[string]{},
		SemanticDigestRefs:    codec.NonNilSlice[string]{},
	}

	raw, err := codec.MarshalCanonical(ep)
	if err != nil {
		t.Fatalf("marshal episode: %v", err)
	}
	repoStr := repoID.String()
	wtStr := wtID.String()
	taskStr := taskID.String()
	surfText := "User asked to implement the scheduler with 4-way concurrency and verified with go test -race."
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID:  obsID.String(),
			SourceReceiptID:      model.SourceReceiptIDFromDigest(sha256.Sum256([]byte(obsID.String()))).String(),
			SourceInstanceID:     "src:test",
			SourceRevision:       "rev:1",
			SourceRecordIdentity: "rec:" + obsID.String(),
			SourceSessionRef:     "sess:test",
			SourceKind:           string(model.EvidenceSourceCodexSessionJSONL),
			ObservationRole:      string(model.ObservationRoleMessage),
			ArchiveMode:          "exact",
			SourceSequence:       1,
			EventTimeUS:          nowUS - 10_000_000,
			RecordedAtUS:         nowUS - 10_000_000,
			RepositoryID:         &repoStr,
			WorktreeID:           &wtStr,
			TaskID:               &taskStr,
			SurfaceText:          &surfText,
			ReceiptJSON:          `{"source_role":"user","content_trust":"observed"}`,
			ObservationJSON:      `{"role":"user","text":"` + surfText + `"}`,
		}); err != nil {
			return err
		}
		return tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID:        revID.String(),
			EpisodeID:         epID.String(),
			IsCurrent:         true,
			TaskID:            taskStr,
			WorkstreamID:      wsID.String(),
			RepositoryID:      &repoStr,
			WorktreeID:        &wtStr,
			LifecycleStatus:   string(model.EpisodeClosed),
			BoundaryStatus:    string(model.BoundaryConfirmed),
			SourceWatermark:   1,
			SemanticWatermark: 0,
			OccurredAtUS:      nowUS,
			IngestedAtUS:      nowUS,
			PayloadJSON:       string(raw),
		})
	}); err != nil {
		t.Fatalf("seed closed episode: %v", err)
	}
	return ep
}

func TestScheduler_SynthesisDispatchedBeforeImport(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)

	effCfg := config.DefaultEffectiveConfig()
	cfg := effCfg.Config()
	cfgHash := effCfg.Hash()

	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	obsID := newTestObsID("synth-before-import")
	ep := seedClosedEpisode(t, st, repoID, wtID, obsID, clk.NowUS())

	synthBudget, err := synthesis.SynthesisBudget(cfg.Llm, cfg.Dreaming.MaxWallTime.Duration())
	if err != nil {
		t.Fatalf("synthesis budget: %v", err)
	}
	synthBudgetBytes, _ := codec.MarshalCanonical(synthBudget)
	m := cfg.Llm.Model

	var orderMu sync.Mutex
	var execOrder []string

	// Seed both a queued synthesis job and a queued session_import_v1 job.
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertJob(makeQueuedJob(
			JobKindSemanticSynthesis,
			"semantic_synthesis_v1:"+ep.RevisionID.String()+":0:1",
			ep.RevisionID.String(),
			0, 1, 1, cfgHash, &m, string(synthBudgetBytes),
		)); err != nil {
			return err
		}
		impJob := makeQueuedJob(
			JobKindSessionImport,
			"session_import:codex:s1",
			"src:1",
			1, 1, 1, cfgHash, nil, `{"max_items":16,"max_bytes":262144,"max_wall_time_ms":250}`,
		)
		impJob.AlgorithmRevision = "session_import_v2"
		return tx.UpsertJob(impJob)
	}); err != nil {
		t.Fatalf("seed jobs: %v", err)
	}

	fakeImp := &fakeOrderImporter{order: &execOrder, hasMore: true}
	sched, err := New(Options{
		Store:    st,
		Config:   effCfg,
		Clock:    clk,
		Importer: fakeImp,
		LLMJobOverride: func(ctx context.Context, job store.Job, _ config.Config, _ [32]byte, _ time.Duration, nowUS int64) (Progress, error) {
			orderMu.Lock()
			execOrder = append(execOrder, "synthesis:"+job.Kind)
			orderMu.Unlock()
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

	if len(execOrder) != 2 || execOrder[0] != "synthesis:semantic_synthesis_v1" || execOrder[1] != "import" {
		t.Fatalf("expected Synthesis strictly BEFORE Import, got %v", execOrder)
	}
	_ = json.Valid
	_ = llm.UTCDayUS
}
