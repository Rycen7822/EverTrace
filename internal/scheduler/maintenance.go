package scheduler

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

// MaintenanceBarrier coordinates quiesced backups and store compaction across
// the daemon IPC server, capture artifact reconciliation, RecallWorker,
// RecoveryBarrierService, and Store.QuiesceForBackup.
//
// Invariant:
//  1. Normal IPC requests (except Health) and capture_artifact_reconciliation_v1
//     acquire EnterDispatch() (RLock on dispatchGate after checking maintenanceActive).
//  2. RunQuiescedBackup flips maintenanceActive=true -> acquires exclusive
//     dispatchGate.Lock() (draining all in-flight dispatchers) -> pauses Recall
//     and drains Recovery -> calls store.QuiesceForBackup -> ALWAYS resumes
//     Recovery/Recall, clears maintenanceActive=false, and unlocks dispatchGate.
type MaintenanceBarrier struct {
	maintenanceActive atomic.Bool
	dispatchGate      sync.RWMutex
	opMu              sync.Mutex // serializes exclusive maintenance operations
}

// NewMaintenanceBarrier constructs a ready MaintenanceBarrier.
func NewMaintenanceBarrier() *MaintenanceBarrier {
	return &MaintenanceBarrier{}
}

// IsMaintenanceActive reports lock-free whether the daemon is currently quiesced
// in maintenance mode (used by IPC server to reject non-Health commands with
// model.ErrorMaintenanceMode).
func (b *MaintenanceBarrier) IsMaintenanceActive() bool {
	if b == nil {
		return false
	}
	return b.maintenanceActive.Load()
}

// EnterDispatch acquires a shared read guard on dispatchGate for normal IPC
// handlers and capture_artifact_reconciliation_v1. Returns ErrMaintenanceMode
// immediately when maintenance mode is active.
func (b *MaintenanceBarrier) EnterDispatch() (func(), error) {
	if b == nil {
		return func() {}, nil
	}
	if b.maintenanceActive.Load() {
		return nil, ErrMaintenanceMode
	}
	b.dispatchGate.RLock()
	if b.maintenanceActive.Load() {
		b.dispatchGate.RUnlock()
		return nil, ErrMaintenanceMode
	}
	var once sync.Once
	return func() {
		once.Do(b.dispatchGate.RUnlock)
	}, nil
}

// RunExclusive runs fn inside the full maintenance mode barrier:
// maintenanceActive=true -> dispatchGate.Lock() -> PauseRecall + QuiesceRecovery
// -> fn() -> ResumeRecovery + ResumeRecall -> maintenanceActive=false -> Unlock.
func (b *MaintenanceBarrier) RunExclusive(
	ctx context.Context,
	hooks MaintenanceHooks,
	fn func(ctx context.Context) error,
) error {
	if b == nil {
		return fn(ctx)
	}
	b.opMu.Lock()
	defer b.opMu.Unlock()

	b.maintenanceActive.Store(true)
	b.dispatchGate.Lock()

	var (
		recallPaused    bool
		recoveryQuiesce bool
	)
	defer func() {
		resumeCtx := context.Background()
		if recoveryQuiesce && hooks.ResumeRecovery != nil {
			_ = hooks.ResumeRecovery(resumeCtx)
		}
		if recallPaused && hooks.ResumeRecall != nil {
			_ = hooks.ResumeRecall(resumeCtx)
		}
		b.maintenanceActive.Store(false)
		b.dispatchGate.Unlock()
	}()

	if hooks.QuiesceRecovery != nil {
		if err := hooks.QuiesceRecovery(ctx); err != nil {
			return err
		}
		recoveryQuiesce = true
	}
	if hooks.PauseRecall != nil {
		if err := hooks.PauseRecall(ctx); err != nil {
			return err
		}
		recallPaused = true
	}
	return fn(ctx)
}

// RunQuiescedBackup executes Store.QuiesceForBackup inside the full
// MaintenanceBarrier lifecycle.
func (b *MaintenanceBarrier) RunQuiescedBackup(
	ctx context.Context,
	st *store.Store,
	opts store.BackupOptions,
	hooks MaintenanceHooks,
) (*store.BackupResult, error) {
	if st == nil {
		return nil, ErrStoreCorrupt
	}
	if opts.SanitizeRuntimeSnapshot == nil && hooks.SanitizeRuntimeSnapshot != nil {
		opts.SanitizeRuntimeSnapshot = hooks.SanitizeRuntimeSnapshot
	}
	if opts.ValidateRuntimeSnapshot == nil && hooks.ValidateRuntimeSnapshot != nil {
		opts.ValidateRuntimeSnapshot = hooks.ValidateRuntimeSnapshot
	}

	var res *store.BackupResult
	err := b.RunExclusive(ctx, hooks, func(innerCtx context.Context) error {
		var bErr error
		res, bErr = st.QuiesceForBackup(innerCtx, opts)
		return bErr
	})
	return res, err
}

// RunStoreCompact executes Store.Compact inside the full MaintenanceBarrier lifecycle.
func (b *MaintenanceBarrier) RunStoreCompact(
	ctx context.Context,
	st *store.Store,
	hooks MaintenanceHooks,
) error {
	if st == nil {
		return ErrStoreCorrupt
	}
	return b.RunExclusive(ctx, hooks, func(innerCtx context.Context) error {
		return st.Compact(innerCtx)
	})
}

// CaptureArtifactCoordinator manages capture_artifact_reconciliation_v1 polling
// (30s cadence) and retry backoff (30s..=600s).
type CaptureArtifactCoordinator struct {
	mu           sync.Mutex
	nextPollAt   time.Time
	scanCursor   uint64
	hasPending   bool
	handler      CaptureArtifactHandler
	clock        llm.Clock
}

// NewCaptureArtifactCoordinator constructs a coordinator backed by handler.
func NewCaptureArtifactCoordinator(handler CaptureArtifactHandler, clock llm.Clock) *CaptureArtifactCoordinator {
	return &CaptureArtifactCoordinator{
		handler: handler,
		clock:   resolveClock(clock),
	}
}

// NextWakeAt returns the next scheduled artifact poll time when pending artifacts exist.
func (c *CaptureArtifactCoordinator) NextWakeAt() (time.Time, bool) {
	if c == nil || c.handler == nil {
		return time.Time{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.hasPending || c.nextPollAt.IsZero() {
		return time.Time{}, false
	}
	return c.nextPollAt, true
}

func captureArtifactBudgetJSON() string {
	maxItems := uint32(16)
	raw, _ := codec.MarshalCanonical(llm.JobBudget{
		MaxItems:      &maxItems,
		MaxWallTimeMs: 250,
	})
	return string(raw)
}

// SeedJobs polls for pending capture artifacts (throttled to ArtifactPollInterval = 30s
// while pending) and enqueues up to PerLaneLimit (8) capture_artifact_reconciliation_v1 jobs.
func (c *CaptureArtifactCoordinator) SeedJobs(
	ctx context.Context,
	st *store.Store,
	activeConfigHash [32]byte,
	nowUS int64,
) (int, error) {
	if c == nil || c.handler == nil || st == nil {
		return 0, nil
	}

	now := c.clock.Now()
	c.mu.Lock()
	if c.hasPending && now.Before(c.nextPollAt) {
		c.mu.Unlock()
		return 0, nil
	}
	c.nextPollAt = now.Add(ArtifactPollInterval)
	cursor := c.scanCursor
	c.scanCursor++
	c.mu.Unlock()

	descriptors, err := c.handler.ListPending(ctx, cursor, PerLaneLimit)
	if err != nil {
		return 0, err
	}

	c.mu.Lock()
	c.hasPending = len(descriptors) > 0
	c.mu.Unlock()
	if len(descriptors) == 0 {
		return 0, nil
	}

	budgetJSON := captureArtifactBudgetJSON()
	seeded := 0
	err = st.WithWriteTx(ctx, func(tx *store.Tx) error {
		seenTargets := make(map[string]struct{}, len(descriptors))
		for _, desc := range descriptors {
			if desc.Target == "" {
				continue
			}
			if _, dup := seenTargets[desc.Target]; dup {
				continue
			}
			seenTargets[desc.Target] = struct{}{}

			idem := fmt.Sprintf("%s:%s", JobKindCaptureArtifact, desc.Target)
			prior, err := tx.LatestJobByIdempotencyKey(JobKindCaptureArtifact, idem)
			if err != nil && err != store.ErrNotFound {
				return err
			}

			var job store.Job
			if prior != nil &&
				prior.TargetWatermark == desc.TargetWatermark &&
				prior.ConfigHash == activeConfigHash &&
				prior.AlgorithmRevision == JobKindCaptureArtifact {
				if prior.State == "queued" || prior.State == "leased" {
					continue
				}
				audit, _ := DecodeTerminalAudit(prior.TerminalJSON)
				retryOK := prior.State == "succeeded" ||
					(audit.Reason == "unsupported" && !desc.ManifestMissing) ||
					(prior.State == "failed" && prior.BackoffUntilUS != nil && *prior.BackoffUntilUS <= nowUS)
				if !retryOK {
					continue
				}
				nextAttempt, aErr := CaptureArtifactNextAttempt(uint32(max(prior.Attempt, 1)))
				if aErr != nil {
					return aErr
				}
				job = *prior
				job.State = "queued"
				job.Attempt = int64(nextAttempt)
				job.BackoffUntilUS = nil
				job.LeaseUntilUS = nil
				job.TerminalJSON = nil
				job.OccurredAtUS = nowUS
				job.UpdatedSeq = tx.Seq()
			} else {
				if prior != nil && (prior.State == "queued" || prior.State == "leased") {
					continue
				}
				gen := max(desc.TargetWatermark, int64(1))
				job = store.Job{
					JobID:             model.NewJobID().String(),
					IdempotencyKey:    idem,
					Kind:              JobKindCaptureArtifact,
					TargetRevision:    desc.Target,
					TargetWatermark:   desc.TargetWatermark,
					TargetGeneration:  gen,
					AlgorithmRevision: JobKindCaptureArtifact,
					Priority:          0,
					State:             "queued",
					Attempt:           1,
					ConfigHash:        activeConfigHash,
					BudgetJSON:        budgetJSON,
					OccurredAtUS:      nowUS,
					UpdatedSeq:        tx.Seq(),
				}
			}

			if err := tx.UpsertJob(job); err != nil {
				return err
			}
			seeded++
			if seeded >= PerLaneLimit {
				break
			}
		}
		return nil
	})
	return seeded, err
}

// ExecuteJob runs one leased capture_artifact_reconciliation_v1 job while holding
// MaintenanceBarrier.EnterDispatch() so quiesced backups cleanly drain it.
func (c *CaptureArtifactCoordinator) ExecuteJob(
	ctx context.Context,
	st *store.Store,
	barrier *MaintenanceBarrier,
	job store.Job,
	nowUS int64,
) (Progress, error) {
	if c == nil || c.handler == nil {
		return Progress{}, nil
	}
	release, err := barrier.EnterDispatch()
	if err != nil {
		// In maintenance mode: leave leased/retryable cleanly without failing.
		return Progress{Retryable: true}, nil
	}
	defer release()

	remaining, manifestMissing, retryReason, err := c.handler.ReconcileOne(ctx, job.TargetRevision, job.TargetWatermark)
	if err != nil {
		return Progress{}, err
	}

	var (
		state          = "succeeded"
		outcome        = "succeeded"
		reason         = "completed"
		backoffUntilUS *int64
	)
	if remaining || retryReason != "" {
		state = "failed"
		outcome = "failed"
		if retryReason != "" {
			reason = retryReason
			b := satAddI64(nowUS, CaptureArtifactRetryDelayUS(uint32(max(job.Attempt, 1))))
			backoffUntilUS = &b
		} else if manifestMissing {
			reason = "unsupported"
		} else {
			reason = "source_unavailable"
			b := satAddI64(nowUS, CaptureArtifactRetryDelayUS(uint32(max(job.Attempt, 1))))
			backoffUntilUS = &b
		}
	}

	ref := job.TargetRevision
	termJSON := EncodeTerminalAudit(outcome, reason, &ref)
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		live, err := tx.GetJob(job.JobID)
		if err != nil {
			if err == store.ErrNotFound {
				return nil
			}
			return err
		}
		if live.State != "leased" || live.Attempt != job.Attempt {
			return nil
		}
		term := *live
		term.State = state
		term.LeaseUntilUS = nil
		term.BackoffUntilUS = backoffUntilUS
		term.TerminalJSON = &termJSON
		term.OccurredAtUS = nowUS
		term.UpdatedSeq = tx.Seq()
		return tx.UpsertJob(term)
	}); err != nil {
		return Progress{}, err
	}
	return Progress{Completed: 1}, nil
}

// executeQuiescedBackupJob runs quiesced_backup_create_v1 through MaintenanceBarrier.
func (s *Scheduler) executeQuiescedBackupJob(ctx context.Context, job store.Job, nowUS int64) (Progress, error) {
	opts := store.BackupOptions{
		JobID: job.TargetRevision,
		NowUS: nowUS,
	}
	if s.backupOptsFn != nil {
		opts = s.backupOptsFn(job)
		if opts.JobID == "" {
			opts.JobID = job.TargetRevision
		}
		if opts.NowUS == 0 {
			opts.NowUS = nowUS
		}
	}
	res, err := s.barrier.RunQuiescedBackup(ctx, s.store, opts, s.maintHooks)
	if err != nil {
		if err == store.ErrBackupWALBusy {
			// Non-fatal WAL busy: mark failed/source_unavailable cleanly, writer stays healthy.
			_ = s.FinishJob(ctx, job, "failed", "source_unavailable", nil, s.clock.NowUS())
			return Progress{Completed: 1, Retryable: true}, nil
		}
		_ = s.FinishJob(ctx, job, "failed", "integrity_failure", nil, s.clock.NowUS())
		return Progress{Completed: 1}, nil
	}
	resultRef := res.JobID
	termJSON := EncodeTerminalAudit("succeeded", "completed", &resultRef)
	_ = s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		live, err := tx.GetJob(job.JobID)
		if err != nil {
			return nil
		}
		term := *live
		term.State = "succeeded"
		term.LeaseUntilUS = nil
		term.TerminalJSON = &termJSON
		term.OccurredAtUS = s.clock.NowUS()
		term.UpdatedSeq = tx.Seq()
		return tx.UpsertJob(term)
	})
	return Progress{Completed: 1}, nil
}

// executeQuiescedBackupVerifyJob runs quiesced_backup_verify_v1 via store.VerifyBackup.
func (s *Scheduler) executeQuiescedBackupVerifyJob(ctx context.Context, job store.Job) (Progress, error) {
	backupDir := filepath.Join(s.store.DataDir(), "backups", "backup-"+job.TargetRevision)
	_, err := store.VerifyBackup(backupDir, store.VerifyBackupOptions{
		ValidateRuntimeSnapshot: s.maintHooks.ValidateRuntimeSnapshot,
	})
	if err != nil {
		_ = s.FinishJob(ctx, job, "failed", "integrity_failure", nil, s.clock.NowUS())
		return Progress{Completed: 1}, nil
	}
	_ = s.FinishJob(ctx, job, "succeeded", "completed", nil, s.clock.NowUS())
	return Progress{Completed: 1}, nil
}

// runPreTickMaintenance executes queued two_pass_gc_v1 and store_compact_v1
// jobs pre-tick (outside select_jobs, mirroring Rust maintenance.rs:run_gc_round).
func (s *Scheduler) runPreTickMaintenance(ctx context.Context, nowUS int64) (int, error) {
	if s.store == nil {
		return 0, nil
	}
	var jobs []store.Job
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`
			SELECT job_id, idempotency_key, kind, target_revision, target_watermark, target_generation,
			       algorithm_revision, model_id, priority, state, attempt, lease_until_us, backoff_until_us,
			       config_hash, budget_json, terminal_json, occurred_at_us, updated_seq
			FROM jobs
			WHERE state = 'queued' AND kind IN (?, ?)
			ORDER BY priority ASC, job_id ASC
			LIMIT 4
		`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, JobKindCollectGarbage)
		stmt.BindText(2, JobKindStoreCompact)
		for stmt.Step() {
			jobs = append(jobs, scanJobRow(stmt))
		}
		return stmt.Err()
	}); err != nil {
		return 0, err
	}

	completed := 0
	for _, job := range jobs {
		switch job.Kind {
		case JobKindStoreCompact:
			if err := s.barrier.RunStoreCompact(ctx, s.store, s.maintHooks); err != nil {
				reason := "integrity_failure"
				if err == store.ErrBackupWALBusy {
					reason = "source_unavailable"
				}
				_ = s.FinishJob(ctx, job, "failed", reason, nil, s.clock.NowUS())
			} else {
				_ = s.FinishJob(ctx, job, "succeeded", "completed", nil, s.clock.NowUS())
			}
			completed++

		case JobKindCollectGarbage:
			if fn, ok := s.customHandlers[JobKindCollectGarbage]; ok && fn != nil {
				prog, err := fn(ctx, job)
				if err != nil {
					_ = s.FinishJob(ctx, job, "failed", "source_unavailable", nil, s.clock.NowUS())
				} else {
					completed += prog.Completed
				}
			}
		}
	}
	_ = nowUS
	return completed, nil
}
