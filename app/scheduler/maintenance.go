package scheduler

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/memory/llm"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
)

type MaintenanceBarrier struct {
	maintenanceActive atomic.Bool
	dispatchGate      sync.RWMutex
	opMu              sync.Mutex
}

func NewMaintenanceBarrier() *MaintenanceBarrier {
	return &MaintenanceBarrier{}
}

func (b *MaintenanceBarrier) IsMaintenanceActive() bool {
	if b == nil {
		return false
	}
	return b.maintenanceActive.Load()
}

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

	var recoveryQuiesce bool
	defer func() {
		resumeCtx := context.Background()
		if recoveryQuiesce && hooks.ResumeRecovery != nil {
			_ = hooks.ResumeRecovery(resumeCtx)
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
	return fn(ctx)
}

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

func (b *MaintenanceBarrier) RunGarbageCollect(
	ctx context.Context,
	st *store.Store,
	hooks MaintenanceHooks,
) (*store.GCResult, error) {
	if st == nil {
		return nil, ErrStoreCorrupt
	}
	var res *store.GCResult
	err := b.RunExclusive(ctx, hooks, func(innerCtx context.Context) error {
		var gcErr error
		res, gcErr = store.CollectOrphanTempFiles(innerCtx, st.DataDir(), store.DefaultGCMinAge)
		return gcErr
	})
	return res, err
}

type CaptureArtifactCoordinator struct {
	mu         sync.Mutex
	nextPollAt time.Time
	scanCursor uint64
	hasPending bool
	handler    CaptureArtifactHandler
	clock      llm.Clock
}

func NewCaptureArtifactCoordinator(handler CaptureArtifactHandler, clock llm.Clock) *CaptureArtifactCoordinator {
	return &CaptureArtifactCoordinator{
		handler: handler,
		clock:   resolveClock(clock),
	}
}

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
				audit, _ := store.DecodeTerminalAudit(prior.TerminalJSON)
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
		term := store.MakeTerminalJob(*live, state, outcome, reason, &ref, backoffUntilUS)
		term.OccurredAtUS = nowUS
		term.UpdatedSeq = tx.Seq()
		return tx.UpsertJob(term)
	}); err != nil {
		return Progress{}, err
	}
	return Progress{Completed: 1}, nil
}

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
			_ = s.FinishJob(ctx, job, "failed", "source_unavailable", nil, s.clock.NowUS())
			return Progress{Completed: 1, Retryable: true}, nil
		}
		_ = s.FinishJob(ctx, job, "failed", "integrity_failure", nil, s.clock.NowUS())
		return Progress{Completed: 1}, nil
	}
	resultRef := res.JobID
	_ = s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		live, err := tx.GetJob(job.JobID)
		if err != nil {
			return nil
		}
		term := store.MakeTerminalJob(*live, "succeeded", "succeeded", "completed", &resultRef, nil)
		term.OccurredAtUS = s.clock.NowUS()
		term.UpdatedSeq = tx.Seq()
		return tx.UpsertJob(term)
	})
	return Progress{Completed: 1}, nil
}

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

func (s *Scheduler) runPreTickMaintenance(ctx context.Context) (int, error) {
	if s.store == nil {
		return 0, nil
	}
	var jobs []store.Job
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var qErr error
		jobs, qErr = sqlite.QueryAll(rx.Conn(), `
			SELECT job_id, idempotency_key, kind, target_revision, target_watermark, target_generation,
			       algorithm_revision, model_id, priority, state, attempt, lease_until_us, backoff_until_us,
			       config_hash, budget_json, terminal_json, occurred_at_us, updated_seq
			FROM jobs
			WHERE state = 'queued' AND kind IN (?, ?)
			ORDER BY priority ASC, job_id ASC
			LIMIT 4
		`, func(stmt *sqlite3.Stmt) (store.Job, error) {
			return store.ScanJob(stmt), nil
		}, JobKindCollectGarbage, JobKindStoreCompact)
		return qErr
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
			} else {
				res, err := s.barrier.RunGarbageCollect(ctx, s.store, s.maintHooks)
				if err != nil {
					reason := "integrity_failure"
					if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
						reason = "source_unavailable"
					}
					_ = s.FinishJob(ctx, job, "failed", reason, nil, s.clock.NowUS())
				} else {
					var summary string
					if res != nil {
						summary = res.SummaryRef()
					}
					_ = s.finishJobWithRef(ctx, job, "succeeded", "completed", &summary, nil, s.clock.NowUS())
				}
				completed++
			}
		}
	}
	return completed, nil
}
