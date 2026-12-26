package scheduler

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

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
	var res *store.BackupResult
	err := b.RunExclusive(ctx, hooks, func(innerCtx context.Context) error {
		var bErr error
		res, bErr = st.CreateBackup(innerCtx, opts)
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
) (string, error) {
	if st == nil {
		return "", ErrStoreCorrupt
	}
	removed := 0
	err := b.RunExclusive(ctx, hooks, func(innerCtx context.Context) error {
		if err := innerCtx.Err(); err != nil {
			return err
		}
		backupsDir := filepath.Join(st.DataDir(), "backups")
		entries, err := os.ReadDir(backupsDir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".staging-") {
				if err := os.RemoveAll(filepath.Join(backupsDir, e.Name())); err == nil {
					removed++
				}
			}
		}
		return nil
	})
	return fmt.Sprintf("gc:dirs=%d", removed), err
}

func (s *Scheduler) executeQuiescedBackupJob(ctx context.Context, job store.Job, nowUS int64) (Progress, error) {
	opts := store.BackupOptions{JobID: job.TargetRevision}
	if s.backupOptsFn != nil {
		opts = s.backupOptsFn(job)
		if opts.JobID == "" {
			opts.JobID = job.TargetRevision
		}
	}
	res, err := s.barrier.RunQuiescedBackup(ctx, s.store, opts, s.maintHooks)
	if err != nil {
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
	if _, err := store.VerifyBackup(backupDir); err != nil {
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
				summary, err := s.barrier.RunGarbageCollect(ctx, s.store, s.maintHooks)
				if err != nil {
					reason := "integrity_failure"
					if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
						reason = "source_unavailable"
					}
					_ = s.FinishJob(ctx, job, "failed", reason, nil, s.clock.NowUS())
				} else {
					_ = s.finishJobWithRef(ctx, job, "succeeded", "completed", &summary, nil, s.clock.NowUS())
				}
				completed++
			}
		}
	}
	return completed, nil
}
