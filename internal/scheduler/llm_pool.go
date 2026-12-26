package scheduler

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"evertrace/internal/config"
	"evertrace/internal/dream"
	"evertrace/internal/forgetting"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/extract"
	"evertrace/internal/pipeline/segment"
	"evertrace/internal/pipeline/synthesis"
	"evertrace/internal/store"
)

const leaseCleanupTimeout = 5 * time.Second

func leaseCleanupCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), leaseCleanupTimeout)
}

// releaseCanceledLease cleanly returns a leased job to state="queued" with
// lease_until_us=NULL when execution is interrupted by context.Canceled (e.g.
// graceful daemon shutdown). Guarded by live.State=="leased", matching attempt,
// and matching lease_until_us so a stale worker can never clobber a reclaimed lease.
func (s *Scheduler) releaseCanceledLease(job store.Job, nowUS int64) error {
	if s.store == nil {
		return nil
	}
	cleanupCtx, cancel := leaseCleanupCtx()
	defer cancel()
	return s.store.WithWriteTx(cleanupCtx, func(tx *store.Tx) error {
		ok, err := tx.JobLeaseMatches(job, false)
		if err != nil || !ok {
			return err
		}
		live, err := tx.GetJob(job.JobID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil
			}
			return err
		}
		requeued := *live
		requeued.State = "queued"
		requeued.LeaseUntilUS = nil
		requeued.OccurredAtUS = nowUS
		requeued.UpdatedSeq = tx.Seq()
		return tx.UpsertJob(requeued)
	})
}

type parallelJobResult struct {
	job      store.Job
	progress Progress
	timedOut bool
	err      error
}

// dispatchSynthesisJobs executes selected LaneSynthesis jobs using a dynamic
// sliding-window worker pool:
//   - Respects live llm.max_concurrency / DynamicSemaphore limit (commonly 4).
//   - Serializes jobs targeting the same target_revision via inFlightTargets.
//   - Drains all in-flight parallel workers before running any serial synthesis
//     job (session_episode_segmentation_v1, procedure_distillation_v1, deep_dream_v1).
//   - Stops claiming new non-manual jobs immediately on batch timeout or open
//     LLM circuit breaker (Commit 642e259f).
//   - Always drains every spawned goroutine before returning (zero goroutine leaks).
func (s *Scheduler) dispatchSynthesisJobs(
	ctx context.Context,
	jobs []store.Job,
	cfg config.Config,
	cfgHash [32]byte,
	idle *IdleTracker,
	maxWallTime time.Duration,
) (Progress, error) {
	if len(jobs) == 0 {
		return Progress{}, nil
	}

	started := s.clock.Now()
	maxParallel := s.effectiveMaxParallel(cfg)
	resultsCh := make(chan parallelJobResult, max(len(jobs), 8))
	inFlightTargets := make(map[string]struct{}, maxParallel)
	inFlightCount := 0

	var (
		total        Progress
		stopClaiming bool
		firstErr     error
	)

	drainOne := func() {
		res := <-resultsCh
		inFlightCount--
		delete(inFlightTargets, res.job.TargetRevision)
		total.Completed += res.progress.Completed
		total.Retryable = total.Retryable || res.progress.Retryable
		if res.err != nil && firstErr == nil {
			firstErr = res.err
		}
		if res.timedOut || s.llmCooldown(cfg.Llm) > 0 {
			stopClaiming = true
		}
	}

	drainAll := func() {
		for inFlightCount > 0 {
			drainOne()
		}
	}

	defer drainAll()

	for _, selected := range jobs {
		if ctx.Err() != nil {
			break
		}
		isManual := dream.IsManualJob(selected)
		if !isManual && s.llmCooldown(cfg.Llm) > 0 {
			stopClaiming = true
			break
		}

		// Serial synthesis job: drain all in-flight parallel workers first.
		if !IsParallelSynthesisJob(selected) {
			drainAll()
			if stopClaiming && !isManual {
				break
			}
			if ctx.Err() != nil {
				break
			}
			remWall := maxWallTime - s.clock.Now().Sub(started)
			if remWall <= 0 {
				total.Retryable = true
				break
			}
			nowUS := s.clock.NowUS()
			claimed, err := s.ClaimJob(ctx, selected, cfg, cfgHash, idle, nowUS)
			if err != nil {
				return total, err
			}
			if claimed == nil {
				total.Retryable = true
				continue
			}
			prog, err := s.runSerialSynthesisJob(ctx, *claimed, cfg, cfgHash, remWall)
			if err != nil {
				return total, err
			}
			total.Completed += prog.Completed
			total.Retryable = total.Retryable || prog.Retryable
			if !isManual && s.llmCooldown(cfg.Llm) > 0 {
				stopClaiming = true
			}
			continue
		}

		// Parallel synthesis job: respect live concurrency cap AND inFlightTargets mutual exclusion.
		for inFlightCount >= s.effectiveMaxParallel(cfg) || hasTarget(inFlightTargets, selected.TargetRevision) {
			if inFlightCount == 0 {
				break
			}
			drainOne()
		}
		if stopClaiming || ctx.Err() != nil {
			break
		}

		remWall := maxWallTime - s.clock.Now().Sub(started)
		if remWall <= 0 {
			total.Retryable = true
			break
		}

		nowUS := s.clock.NowUS()
		claimed, err := s.ClaimJob(ctx, selected, cfg, cfgHash, idle, nowUS)
		if err != nil {
			return total, err
		}
		if claimed == nil {
			// Deferred by deferLLMBudget (e.g. another job is leased) or lost race.
			// If a job is already in flight, drain one completion so we can re-evaluate
			// budget once its worst-case reservation settles!
			if inFlightCount > 0 {
				drainOne()
				if !stopClaiming && ctx.Err() == nil && s.llmCooldown(cfg.Llm) == 0 {
					nowUS = s.clock.NowUS()
					claimed, err = s.ClaimJob(ctx, selected, cfg, cfgHash, idle, nowUS)
					if err != nil {
						return total, err
					}
				}
			}
			if claimed == nil {
				total.Retryable = true
				continue
			}
		}

		job := *claimed
		budget, _ := llm.DecodeJobBudget(job.BudgetJSON)
		jobWall := time.Duration(budget.MaxWallTimeMs) * time.Millisecond
		if jobWall <= 0 {
			jobWall = remWall
		}
		timeoutBudget := min(remWall, jobWall)

		if job.Kind == JobKindSemanticSynthesis {
			if remDaily := s.remainingDailyWallTime(ctx, cfg.Llm, nowUS, job.JobID); remDaily > 0 && remDaily < timeoutBudget {
				timeoutBudget = remDaily
			}
		}

		inFlightTargets[job.TargetRevision] = struct{}{}
		inFlightCount++

		go func(j store.Job, timeout time.Duration, tsUS int64) {
			jobCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()

			prog, timedOut, execErr := s.runParallelSynthesisJob(jobCtx, j, cfg, cfgHash, maxWallTime, tsUS)
			resultsCh <- parallelJobResult{
				job:      j,
				progress: prog,
				timedOut: timedOut,
				err:      execErr,
			}
		}(job, timeoutBudget, nowUS)
	}

	drainAll()
	return total, firstErr
}

func (s *Scheduler) effectiveMaxParallel(cfg config.Config) int {
	limit := int(cfg.Llm.MaxConcurrency)
	if s.sem != nil {
		if semLim := s.sem.Limit(); semLim > 0 {
			limit = semLim
		}
	}
	if limit < 1 {
		limit = 1
	}
	return limit
}

func (s *Scheduler) runParallelSynthesisJob(
	ctx context.Context,
	job store.Job,
	cfg config.Config,
	cfgHash [32]byte,
	maxWallTime time.Duration,
	nowUS int64,
) (Progress, bool, error) {
	if s.llmJobOverride != nil {
		prog, err := s.llmJobOverride(ctx, job, cfg, cfgHash, maxWallTime, nowUS)
		if errors.Is(err, context.DeadlineExceeded) {
			return Progress{Retryable: true}, true, nil
		}
		return prog, false, err
	}

	switch job.Kind {
	case JobKindSemanticSynthesis:
		out, err := synthesis.ExecuteJob(
			ctx,
			s.store,
			s.getLLMClient(),
			s.quota,
			s.cas,
			cfg,
			job,
			cfgHash,
			maxWallTime,
			nowUS,
			s.synthesisAdmission,
		)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
				_ = s.releaseCanceledLease(job, s.clock.NowUS())
				return Progress{}, false, nil
			}
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
				finishNowUS := s.clock.NowUS()
				backoff := SynthesisRetryBackoffUS(
					model.DerivationProviderFailed,
					finishNowUS,
					0,
					uint32(max(job.Attempt, 1)),
				)
				cleanupCtx, cancel := leaseCleanupCtx()
				_ = s.FinishJob(cleanupCtx, job, "failed", "source_unavailable", backoff, finishNowUS)
				cancel()
				return Progress{Retryable: true}, true, nil
			}
			if errors.Is(err, synthesis.ErrBaseConflict) {
				cleanupCtx, cancel := leaseCleanupCtx()
				_ = s.FinishJob(cleanupCtx, job, "failed", "stale_generation", nil, s.clock.NowUS())
				cancel()
				return Progress{Completed: 1}, false, nil
			}
			if errors.Is(err, synthesis.ErrInvalidInput) {
				cleanupCtx, cancel := leaseCleanupCtx()
				_ = s.FinishJob(cleanupCtx, job, "failed", "unsupported", nil, s.clock.NowUS())
				cancel()
				return Progress{Completed: 1}, false, nil
			}
			finishNowUS := s.clock.NowUS()
			backoff := SynthesisRetryBackoffUS(
				model.DerivationProviderUnavailable,
				finishNowUS,
				0,
				uint32(max(job.Attempt, 1)),
			)
			cleanupCtx, cancel := leaseCleanupCtx()
			_ = s.FinishJob(cleanupCtx, job, "failed", "source_unavailable", backoff, finishNowUS)
			cancel()
			return Progress{Retryable: true}, false, nil
		}
		_ = out
		return Progress{Completed: 1}, false, nil

	case JobKindAssetExtraction:
		return s.runAssetExtraction(ctx, job, cfg, nowUS)

	default:
		cleanupCtx, cancel := leaseCleanupCtx()
		_ = s.FinishJob(cleanupCtx, job, "failed", "unsupported", nil, s.clock.NowUS())
		cancel()
		return Progress{Completed: 1}, false, nil
	}
}

func (s *Scheduler) runAssetExtraction(
	ctx context.Context,
	job store.Job,
	cfg config.Config,
	nowUS int64,
) (Progress, bool, error) {
	if s.extract == nil {
		cleanupCtx, cancel := leaseCleanupCtx()
		_ = s.FinishJob(cleanupCtx, job, "failed", "unsupported", nil, s.clock.NowUS())
		cancel()
		return Progress{Completed: 1}, false, nil
	}
	budget, _ := llm.DecodeJobBudget(job.BudgetJSON)
	reserved := llm.ClaimReservation(budget)

	out, err := s.extract.Execute(ctx, job, cfg, nowUS, s.extractAdmission)
	if err != nil {
		timedOut := errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded)
		reason := classifyNonSynthesisErr(err, timedOut, s.llmCooldown(cfg.Llm) > 0)
		prog, to := s.finishNonSynthesisJobErr(ctx, job, out.Usage, reserved, timedOut, reason, err, 1, true)
		return prog, to, nil
	}

	// Settle non-synthesis LLM usage (Commit 800d3a56: releases SQLite claim and records actual usage).
	cleanupCtx, cancel := leaseCleanupCtx()
	if err := llm.SettleNonSynthesisUsage(cleanupCtx, s.quota, job.Kind, "succeeded", "completed", out.Usage, reserved, s.clock.NowUS()); err != nil {
		slog.Warn("failed to settle asset_extraction_v1 llm usage", "job_id", job.JobID, "err", err)
	}
	cancel()
	// Synchronously wake corroborated active atoms in VitalityOverlay.
	if s.forgetting != nil && len(out.CorroboratedAtoms) > 0 {
		corrobAt := s.clock.NowUS()
		for _, atomID := range out.CorroboratedAtoms {
			_ = s.forgetting.RecordCorroboration(ctx, forgetting.ObjectKindAtom, atomID.String(), corrobAt)
		}
	}
	return Progress{Completed: 1}, false, nil
}

func (s *Scheduler) runSerialSynthesisJob(
	ctx context.Context,
	job store.Job,
	cfg config.Config,
	cfgHash [32]byte,
	remainingWall time.Duration,
) (Progress, error) {
	nowUS := s.clock.NowUS()
	budget, _ := llm.DecodeJobBudget(job.BudgetJSON)
	jobWall := time.Duration(budget.MaxWallTimeMs) * time.Millisecond
	if jobWall <= 0 || jobWall > remainingWall {
		jobWall = remainingWall
	}

	jobCtx, cancel := context.WithTimeout(ctx, jobWall)
	defer cancel()

	if s.llmJobOverride != nil {
		return s.llmJobOverride(jobCtx, job, cfg, cfgHash, remainingWall, nowUS)
	}

	reserved := llm.ClaimReservation(budget)

	switch job.Kind {
	case JobKindSessionSegmentation:
		segOut, err := segment.ExecuteJob(
			jobCtx,
			s.store,
			s.getLLMClient(),
			s.quota,
			s.cas,
			cfg,
			job,
			cfgHash,
			nowUS,
			s.accessChecker,
		)
		if err != nil {
			timedOut := errors.Is(err, context.DeadlineExceeded) || errors.Is(jobCtx.Err(), context.DeadlineExceeded)
			canceled := errors.Is(err, context.Canceled) || errors.Is(jobCtx.Err(), context.Canceled)
			if canceled || timedOut {
				prog, _ := s.finishNonSynthesisJobErr(
					jobCtx, job, segOut.Usage, reserved, timedOut, "source_unavailable", err, 0, true,
				)
				return prog, nil
			}
			prog, _ := s.finishNonSynthesisJobErr(
				jobCtx, job, segOut.Usage, reserved, false, "stale_generation", err, 1, false,
			)
			return prog, nil
		}
		return Progress{Completed: 1}, nil

	case JobKindProcedureDistillation:
		if s.distill == nil {
			cleanupCtx, cleanupCancel := leaseCleanupCtx()
			_ = s.FinishJob(cleanupCtx, job, "failed", "unsupported", nil, s.clock.NowUS())
			cleanupCancel()
			return Progress{Completed: 1}, nil
		}
		out, err := s.distill.Execute(jobCtx, job, cfg, nowUS, s.extractAdmission)
		if err != nil {
			timedOut := errors.Is(err, context.DeadlineExceeded) || errors.Is(jobCtx.Err(), context.DeadlineExceeded)
			reason := classifyNonSynthesisErr(err, timedOut, s.llmCooldown(cfg.Llm) > 0)
			prog, _ := s.finishNonSynthesisJobErr(jobCtx, job, out.Usage, reserved, timedOut, reason, err, 1, true)
			return prog, nil
		}
		cleanupCtx, cleanupCancel := leaseCleanupCtx()
		if err := llm.SettleNonSynthesisUsage(cleanupCtx, s.quota, job.Kind, "succeeded", "completed", out.Usage, reserved, s.clock.NowUS()); err != nil {
			slog.Warn("failed to settle procedure_distillation_v1 llm usage", "job_id", job.JobID, "err", err)
		}
		cleanupCancel()
		return Progress{Completed: 1}, nil

	case JobKindDeepDream:
		if s.dream == nil {
			cleanupCtx, cleanupCancel := leaseCleanupCtx()
			_ = s.FinishJob(cleanupCtx, job, "failed", "unsupported", nil, s.clock.NowUS())
			cleanupCancel()
			return Progress{Completed: 1}, nil
		}
		out, err := s.dream.Execute(jobCtx, job, cfg)
		if err != nil {
			if errors.Is(err, dream.ErrBudgetExhausted) {
				// dream.Service already re-queued the job with the 800d3a56 in-flight guard.
				return Progress{Retryable: out.BackoffUntilUS == nil}, nil
			}
			timedOut := errors.Is(err, context.DeadlineExceeded) ||
				errors.Is(jobCtx.Err(), context.DeadlineExceeded) ||
				errors.Is(err, dream.ErrTimeout)
			reason := classifyDreamErr(err, timedOut)
			prog, _ := s.finishNonSynthesisJobErr(jobCtx, job, out.Usage, reserved, timedOut, reason, err, 1, true)
			return prog, nil
		}
		// Refresh forgetting overlay after AutoDream commits proposal_audits & negative_pairs.
		if s.forgetting != nil {
			_ = s.forgetting.Sync(ctx)
		}
		return Progress{Completed: 1}, nil

	default:
		cleanupCtx, cleanupCancel := leaseCleanupCtx()
		_ = s.FinishJob(cleanupCtx, job, "failed", "unsupported", nil, s.clock.NowUS())
		cleanupCancel()
		return Progress{Completed: 1}, nil
	}
}

// finishNonSynthesisJobErr centralizes cancellation lease-release/extra-usage
// accounting and failure backoff/FinishJob/SettleNonSynthesisUsage for
// non-synthesis LLM jobs (extract, distill, dream, segment). Success-path
// settlement stays caller-specific so segment/dream are never double-settled.
func (s *Scheduler) finishNonSynthesisJobErr(
	ctx context.Context,
	job store.Job,
	usage llm.Usage,
	reserved llm.Usage,
	timedOut bool,
	reason string,
	err error,
	completedOnErr int,
	settleFailed bool,
) (Progress, bool) {
	finishNowUS := s.clock.NowUS()
	if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
		_ = s.releaseCanceledLease(job, finishNowUS)
		if !usage.IsZero() && s.quota != nil {
			cleanupCtx, cancel := leaseCleanupCtx()
			_ = s.quota.RecordExtraUsage(cleanupCtx, usage, finishNowUS)
			cancel()
		}
		return Progress{}, false
	}
	var backoff *int64
	if (timedOut || reason == "source_unavailable") && job.Attempt < MaxLLMAttempts {
		b := SegmentationRetryBackoffUS(uint32(max(job.Attempt, 1)), finishNowUS)
		backoff = &b
	}
	cleanupCtx, cancel := leaseCleanupCtx()
	_ = s.FinishJob(cleanupCtx, job, "failed", reason, backoff, finishNowUS)
	if settleFailed && !usage.IsZero() {
		_ = llm.SettleNonSynthesisUsage(
			cleanupCtx, s.quota, job.Kind, "failed", reason, usage, reserved, finishNowUS,
		)
	}
	cancel()
	return Progress{Completed: completedOnErr, Retryable: timedOut}, timedOut
}

func (s *Scheduler) remainingDailyWallTime(ctx context.Context, llmCfg config.LlmConfig, nowUS int64, excludeJobID string) time.Duration {
	budgetUS := llm.DailyWallTimeBudgetUS(llmCfg)
	if budgetUS == 0 {
		return 0
	}
	var used llm.Usage
	_ = s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		u, _, err := rx.ReadDailyLLMUsage(ctx, nowUS, excludeJobID)
		if err == nil {
			used = llm.UsageFromDerivationQuota(u)
		}
		return nil
	})
	if s.quota != nil {
		used = llm.AddUsage(used, s.quota.InteractiveUsage(nowUS))
	}
	if used.WallTimeUS >= budgetUS {
		return 0
	}
	remUS := budgetUS - used.WallTimeUS
	return time.Duration(remUS) * time.Microsecond
}

func classifyNonSynthesisErr(err error, timedOut, cooldownOpen bool) string {
	switch {
	case timedOut || cooldownOpen ||
		errors.Is(err, llm.ErrTransport) ||
		errors.Is(err, llm.ErrNonSuccess) ||
		errors.Is(err, llm.ErrTimeout) ||
		errors.Is(err, llm.ErrDisabled) ||
		errors.Is(err, llm.ErrMissingSecret):
		return "source_unavailable"
	case errors.Is(err, extract.ErrBaseConflict):
		return "stale_generation"
	case errors.Is(err, extract.ErrInvalidInput):
		return "unsupported"
	default:
		return "source_unavailable"
	}
}

func classifyDreamErr(err error, timedOut bool) string {
	switch {
	case timedOut || errors.Is(err, dream.ErrTransport) || errors.Is(err, dream.ErrLLMUnavailable):
		return "source_unavailable"
	case errors.Is(err, dream.ErrBaseConflict) || errors.Is(err, dream.ErrLeaseExpired):
		return "stale_generation"
	case errors.Is(err, dream.ErrInvalidInput):
		return "unsupported"
	default:
		return "source_unavailable"
	}
}

func hasTarget(m map[string]struct{}, target string) bool {
	_, ok := m[target]
	return ok
}
