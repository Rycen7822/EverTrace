package scheduler

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/memory/forgetting"
	"evertrace/memory/llm"
	"evertrace/memory/pipeline/dream"
	"evertrace/memory/pipeline/extract"
	"evertrace/memory/pipeline/segment"
	"evertrace/memory/pipeline/synthesis"
	"evertrace/storage/store"
)

const leaseCleanupTimeout = 5 * time.Second

func leaseCleanupCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), leaseCleanupTimeout)
}

func (s *Scheduler) finishJobCleanup(job store.Job, outcome, reason string, backoff *int64, nowUS int64) {
	cleanupCtx, cancel := leaseCleanupCtx()
	defer cancel()
	_ = s.FinishJob(cleanupCtx, job, outcome, reason, backoff, nowUS)
}

func (s *Scheduler) releaseCanceledLease(job store.Job, nowUS int64) error {
	cleanupCtx, cancel := leaseCleanupCtx()
	defer cancel()
	return s.transitionJob(cleanupCtx, job, func(_ *store.Tx, live store.Job) (store.Job, bool, error) {
		live.State = "queued"
		live.LeaseUntilUS = nil
		live.OccurredAtUS = nowUS
		return live, true, nil
	})
}

func (s *Scheduler) settleSuccessUsage(job store.Job, usage, _ llm.Usage) {
	if s.quota == nil || usage.IsZero() {
		return
	}
	cleanupCtx, cancel := leaseCleanupCtx()
	defer cancel()
	if err := s.quota.RecordExtraUsage(cleanupCtx, usage, s.clock.NowUS()); err != nil {
		slog.Warn("failed to record llm usage", "kind", job.Kind, "job_id", job.JobID, "err", err)
	}
}

type parallelJobResult struct {
	job      store.Job
	progress Progress
	timedOut bool
	err      error
}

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
	resultsCh := make(chan parallelJobResult, max(len(jobs), 8))
	inFlightTargets := make(map[string]bool, s.effectiveMaxParallel(cfg))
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

		if !IsParallelSynthesisJob(selected) {
			drainAll()
			if (stopClaiming && !isManual) || ctx.Err() != nil {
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
			timeout := s.jobTimeoutBudget(ctx, *claimed, cfg.Llm, remWall, nowUS)
			jobCtx, cancel := context.WithTimeout(ctx, timeout)
			prog, _, err := s.executeLLMJob(jobCtx, *claimed, cfg, cfgHash, remWall, nowUS)
			cancel()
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

		for inFlightCount > 0 && (inFlightCount >= s.effectiveMaxParallel(cfg) || inFlightTargets[selected.TargetRevision]) {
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
		if claimed == nil && inFlightCount > 0 {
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

		job := *claimed
		timeout := s.jobTimeoutBudget(ctx, job, cfg.Llm, remWall, nowUS)
		inFlightTargets[job.TargetRevision] = true
		inFlightCount++
		go func(j store.Job, dur time.Duration, tsUS int64) {
			jobCtx, cancel := context.WithTimeout(ctx, dur)
			defer cancel()
			prog, timedOut, execErr := s.executeLLMJob(jobCtx, j, cfg, cfgHash, maxWallTime, tsUS)
			resultsCh <- parallelJobResult{job: j, progress: prog, timedOut: timedOut, err: execErr}
		}(job, timeout, nowUS)
	}

	drainAll()
	return total, firstErr
}

func (s *Scheduler) jobTimeoutBudget(ctx context.Context, job store.Job, llmCfg config.LlmConfig, remWall time.Duration, nowUS int64) time.Duration {
	budget, _ := llm.DecodeJobBudget(job.BudgetJSON)
	jobWall := time.Duration(budget.MaxWallTimeMs) * time.Millisecond
	if jobWall <= 0 {
		jobWall = remWall
	}
	timeout := min(remWall, jobWall)
	if job.Kind == JobKindSemanticSynthesis {
		if remDaily := s.remainingDailyWallTime(ctx, llmCfg, nowUS, job.JobID); remDaily > 0 && remDaily < timeout {
			timeout = remDaily
		}
	}
	return timeout
}

func (s *Scheduler) effectiveMaxParallel(cfg config.Config) int {
	limit := int(cfg.Llm.MaxConcurrency)
	if s.sem != nil {
		if semLim := s.sem.Limit(); semLim > 0 {
			limit = semLim
		}
	}
	return max(limit, 1)
}

func (s *Scheduler) executeLLMJob(
	ctx context.Context,
	job store.Job,
	cfg config.Config,
	cfgHash [32]byte,
	wallWindow time.Duration,
	nowUS int64,
) (Progress, bool, error) {
	if s.llmJobOverride != nil {
		prog, err := s.llmJobOverride(ctx, job, cfg, cfgHash, wallWindow, nowUS)
		if errors.Is(err, context.DeadlineExceeded) {
			return Progress{Retryable: true}, true, nil
		}
		return prog, false, err
	}

	budget, _ := llm.DecodeJobBudget(job.BudgetJSON)
	reserved := llm.ClaimReservation(budget)

	switch job.Kind {
	case JobKindSemanticSynthesis:
		out, err := synthesis.ExecuteJobWithEmbedder(ctx, s.store, s.llmClient, s.embClient, s.quota, cfg, job, cfgHash, nowUS, nil)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
				_ = s.releaseCanceledLease(job, s.clock.NowUS())
				return Progress{}, false, nil
			}
			finishNowUS := s.clock.NowUS()
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
				backoff := synthesis.RetryNotBeforeUS(model.DerivationProviderFailed, finishNowUS, 0, uint32(max(job.Attempt, 1)))
				s.finishJobCleanup(job, "failed", "source_unavailable", backoff, finishNowUS)
				return Progress{Retryable: true}, true, nil
			}
			if errors.Is(err, synthesis.ErrBaseConflict) {
				s.finishJobCleanup(job, "failed", "stale_generation", nil, finishNowUS)
				return Progress{Completed: 1}, false, nil
			}
			if errors.Is(err, synthesis.ErrInvalidInput) {
				s.finishJobCleanup(job, "failed", "unsupported", nil, finishNowUS)
				return Progress{Completed: 1}, false, nil
			}
			backoff := synthesis.RetryNotBeforeUS(model.DerivationProviderUnavailable, finishNowUS, 0, uint32(max(job.Attempt, 1)))
			s.finishJobCleanup(job, "failed", "source_unavailable", backoff, finishNowUS)
			return Progress{Retryable: true}, false, nil
		}
		if s.forgetting != nil && len(out.CorroboratedAtoms) > 0 {
			corrobAt := s.clock.NowUS()
			for _, atomID := range out.CorroboratedAtoms {
				_ = s.forgetting.RecordCorroboration(ctx, forgetting.ObjectKindAtom, atomID.String(), corrobAt)
			}
		}
		return Progress{Completed: 1}, false, nil

	case JobKindSessionSegmentation:
		segOut, err := segment.ExecuteJob(ctx, s.store, s.llmClient, s.quota, cfg, job, cfgHash, nowUS)
		if err != nil {
			timedOut := errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded)
			canceled := errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled)
			if canceled || timedOut {
				prog, to := s.finishNonSynthesisJobErr(ctx, job, segOut.Usage, reserved, timedOut, "source_unavailable", err, 0, true)
				return prog, to, nil
			}
			prog, to := s.finishNonSynthesisJobErr(ctx, job, segOut.Usage, reserved, false, "stale_generation", err, 1, false)
			return prog, to, nil
		}
		return Progress{Completed: 1}, false, nil

	case JobKindProcedureDistillation:
		if s.distill == nil {
			s.finishJobCleanup(job, "failed", "unsupported", nil, s.clock.NowUS())
			return Progress{Completed: 1}, false, nil
		}
		out, err := s.distill.Execute(ctx, job, cfg, nowUS, nil)
		if err != nil {
			timedOut := errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded)
			reason := classifyLLMJobErr(err, timedOut, s.llmCooldown(cfg.Llm) > 0)
			prog, to := s.finishNonSynthesisJobErr(ctx, job, out.Usage, reserved, timedOut, reason, err, 1, true)
			return prog, to, nil
		}
		s.settleSuccessUsage(job, out.Usage, reserved)
		return Progress{Completed: 1}, false, nil

	case JobKindDeepDream:
		if s.dream == nil {
			s.finishJobCleanup(job, "failed", "unsupported", nil, s.clock.NowUS())
			return Progress{Completed: 1}, false, nil
		}
		out, err := s.dream.Execute(ctx, job, cfg)
		if err != nil {
			if errors.Is(err, dream.ErrBudgetExhausted) {
				return Progress{Retryable: out.BackoffUntilUS == nil}, false, nil
			}
			timedOut := errors.Is(err, context.DeadlineExceeded) ||
				errors.Is(ctx.Err(), context.DeadlineExceeded) ||
				errors.Is(err, dream.ErrTimeout)
			reason := classifyLLMJobErr(err, timedOut, false)
			prog, to := s.finishNonSynthesisJobErr(ctx, job, out.Usage, reserved, timedOut, reason, err, 1, true)
			return prog, to, nil
		}
		return Progress{Completed: 1}, false, nil

	default:
		s.finishJobCleanup(job, "failed", "unsupported", nil, s.clock.NowUS())
		return Progress{Completed: 1}, false, nil
	}
}

func (s *Scheduler) finishNonSynthesisJobErr(
	ctx context.Context,
	job store.Job,
	usage, reserved llm.Usage,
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
		b := segment.RetryBackoffUS(uint32(max(job.Attempt, 1)), finishNowUS)
		backoff = &b
	}
	cleanupCtx, cancel := leaseCleanupCtx()
	_ = s.FinishJob(cleanupCtx, job, "failed", reason, backoff, finishNowUS)
	if settleFailed && !usage.IsZero() && s.quota != nil {
		_ = s.quota.RecordExtraUsage(cleanupCtx, usage, finishNowUS)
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
		if u, _, err := rx.ReadDailyLLMUsage(ctx, nowUS, excludeJobID); err == nil {
			used = u
		}
		return nil
	})
	if s.quota != nil {
		used = llm.AddUsage(used, s.quota.InteractiveUsage(nowUS))
	}
	if used.WallTimeUS >= budgetUS {
		return 0
	}
	return time.Duration(budgetUS-used.WallTimeUS) * time.Microsecond
}

func classifyLLMJobErr(err error, timedOut, cooldownOpen bool) string {
	switch {
	case timedOut || cooldownOpen ||
		errors.Is(err, llm.ErrTransport) || errors.Is(err, llm.ErrNonSuccess) ||
		errors.Is(err, llm.ErrTimeout) || errors.Is(err, llm.ErrDisabled) ||
		errors.Is(err, llm.ErrMissingSecret) || errors.Is(err, dream.ErrTransport) ||
		errors.Is(err, dream.ErrLLMUnavailable):
		return "source_unavailable"
	case errors.Is(err, extract.ErrBaseConflict) || errors.Is(err, dream.ErrBaseConflict) || errors.Is(err, dream.ErrLeaseExpired):
		return "stale_generation"
	case errors.Is(err, extract.ErrInvalidInput) || errors.Is(err, dream.ErrInvalidInput):
		return "unsupported"
	default:
		return "source_unavailable"
	}
}
