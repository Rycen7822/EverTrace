package scheduler

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"evertrace/internal/config"
	"evertrace/internal/dream"
	"evertrace/internal/forgetting"
	"evertrace/internal/importer"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/distill"
	"evertrace/internal/pipeline/extract"
	"evertrace/internal/pipeline/segment"
	"evertrace/internal/pipeline/synthesis"
	"evertrace/internal/procedure"
	"evertrace/internal/store"
)

// Scheduler coordinates EverTrace Go v2's 5-lane background jobs, 4-concurrency
// dynamic LLM worker pool, deterministic mechanical forgetting, AutoDream,
// embedding backfill, maintenance barrier, and out-of-band graceful shutdown.
type Scheduler struct {
	store     *store.Store
	cfgMgr    *config.Manager
	activeCfg atomic.Pointer[config.EffectiveConfig]
	clock     llm.Clock

	llmClient llm.SemanticClient
	embClient llm.EmbeddingClient
	circuit   *llm.CircuitBreaker
	sem       *llm.DynamicSemaphore
	quota     llm.QuotaLedger

	forgetting *forgetting.Engine
	dream      *dream.Service
	extract    *extract.Service
	distill    *distill.Service
	catalog    importer.CatalogSyncer
	importer   importer.SessionImporter
	inventory  importer.InventoryScanner
	procedure  *procedure.Service
	cas        segment.CASReader

	captureAdmission   CaptureAdmissionFunc
	accessChecker      segment.AccessChecker
	synthesisAdmission synthesis.AdmissionCheckFunc
	extractAdmission   extract.RefsAdmissionFunc
	backfillAuthorizer BackfillAuthorizer
	backfillReportTag  func() string
	artifacts          *CaptureArtifactCoordinator
	barrier            *MaintenanceBarrier
	maintHooks         MaintenanceHooks
	backupOptsFn       func(job store.Job) store.BackupOptions
	customHandlers     map[string]JobExecutor
	llmJobOverride     LLMJobHook
	recallNotify       chan<- struct{}

	idle     *IdleTracker
	backfill *EmbeddingBackfillCoordinator

	paused           atomic.Bool
	localAdmissionMu sync.Mutex
	tickMu           sync.Mutex

	// Out-of-band signaling channels: shutdownCh is completely decoupled from
	// wakeupCh/reloadCh/durableCh so saturated wakeups NEVER deadlock shutdown!
	wakeupCh     chan struct{}
	reloadCh     chan struct{}
	durableCh    chan struct{}
	shutdownCh   chan struct{}
	shutdownOnce sync.Once

	runMu   sync.Mutex
	running bool
	loopEnd chan struct{}

	lastFrontier atomic.Int64
}

// New constructs a Scheduler wired to the provided store, config, and services.
func New(opts Options) (*Scheduler, error) {
	if opts.Store == nil {
		return nil, ErrInvalidConfig
	}
	clk := resolveClock(opts.Clock)

	effCfg := opts.Config
	if effCfg == nil && opts.ConfigManager != nil {
		effCfg = opts.ConfigManager.Admit()
	}
	if effCfg == nil {
		effCfg = config.DefaultEffectiveConfig()
	}

	barrier := opts.MaintenanceBarrier
	if barrier == nil {
		barrier = NewMaintenanceBarrier()
	}

	custom := make(map[string]JobExecutor, len(opts.CustomHandlers))
	for k, v := range opts.CustomHandlers {
		custom[k] = v
	}

	s := &Scheduler{
		store:              opts.Store,
		cfgMgr:             opts.ConfigManager,
		clock:              clk,
		llmClient:          opts.LLMClient,
		embClient:          opts.EmbeddingClient,
		circuit:            opts.CircuitBreaker,
		sem:                opts.Semaphore,
		quota:              opts.QuotaLedger,
		forgetting:         opts.Forgetting,
		dream:              opts.Dream,
		extract:            opts.Extract,
		distill:            opts.Distill,
		catalog:            opts.Catalog,
		importer:           opts.Importer,
		inventory:          opts.Inventory,
		procedure:          opts.Procedure,
		cas:                opts.CAS,
		captureAdmission:   opts.CaptureAdmission,
		accessChecker:      opts.AccessChecker,
		synthesisAdmission: opts.SynthesisAdmission,
		extractAdmission:   opts.ExtractAdmission,
		backfillAuthorizer: opts.BackfillAuthorizer,
		backfillReportTag:  opts.BackfillReportTag,
		artifacts:          NewCaptureArtifactCoordinator(opts.CaptureArtifacts, clk),
		barrier:            barrier,
		maintHooks:         opts.MaintenanceHooks,
		backupOptsFn:       opts.BackupOptions,
		customHandlers:     custom,
		llmJobOverride:     opts.LLMJobOverride,
		recallNotify:       opts.RecallNotify,
		idle:               NewIdleTracker(),
		backfill:           NewEmbeddingBackfillCoordinator(),
		wakeupCh:           make(chan struct{}, 1),
		reloadCh:           make(chan struct{}, 1),
		durableCh:          make(chan struct{}, 1),
		shutdownCh:         make(chan struct{}),
	}
	s.activeCfg.Store(effCfg)
	s.paused.Store(opts.Paused)

	if opts.ConfigManager != nil {
		opts.ConfigManager.OnReload(s.OnConfigReload)
	}
	return s, nil
}

// IdleTracker exposes the scheduler's IdleTracker (for diagnostics and tests).
func (s *Scheduler) IdleTracker() *IdleTracker { return s.idle }

// Paused reports whether the scheduler is paused (browse-only mode).
func (s *Scheduler) Paused() bool { return s.paused.Load() }

// ActiveConfig returns the current immutable EffectiveConfig snapshot.
func (s *Scheduler) ActiveConfig() *config.EffectiveConfig {
	if s.cfgMgr != nil {
		if admitted := s.cfgMgr.Admit(); admitted != nil {
			s.activeCfg.Store(admitted)
			return admitted
		}
	}
	return s.activeCfg.Load()
}

// OnConfigReload handles hot config reloads:
//  1. Swaps the active config snapshot atomically.
//  2. Live-resizes llm.DynamicSemaphore (and SemanticClient concurrency).
//  3. Immediately resets the LLM circuit breaker (preventing stale cooldowns & key leaks).
//  4. Immediately wakes the scheduler loop (no 1s debounce) so PlanIncompatibleJobs
//     evicts stale config_hash jobs without waiting for restart!
func (s *Scheduler) OnConfigReload(next *config.EffectiveConfig) {
	if next == nil {
		return
	}
	s.activeCfg.Store(next)

	llmCfg := next.Config().Llm
	if s.sem != nil && llmCfg.MaxConcurrency > 0 {
		s.sem.SetLimit(llmCfg.MaxConcurrency)
	}
	if s.llmClient != nil {
		if llmCfg.MaxConcurrency > 0 {
			s.llmClient.SetMaxConcurrency(llmCfg.MaxConcurrency)
		}
		s.llmClient.ResetCircuitForReload()
	}
	if s.circuit != nil {
		s.circuit.Reset()
	}
	s.WakeNow()
}

// Wake notifies the scheduler of new observations (coalesced with 1s debounce).
func (s *Scheduler) Wake() {
	select {
	case s.wakeupCh <- struct{}{}:
	default:
	}
}

// WakeNow immediately wakes the scheduler bypassing observation debounce (used on
// config reload, manual Deep Dream triggers, or unpausing).
func (s *Scheduler) WakeNow() {
	select {
	case s.reloadCh <- struct{}{}:
	default:
	}
}

// NotifyDurable signals that a store write advanced the background frontier.
func (s *Scheduler) NotifyDurable() {
	select {
	case s.durableCh <- struct{}{}:
	default:
	}
}

// Shutdown signals out-of-band termination without blocking on wakeup channels.
func (s *Scheduler) Shutdown() {
	s.shutdownOnce.Do(func() {
		close(s.shutdownCh)
	})
}

// Start launches the scheduler event loop goroutine and returns a channel closed
// when the loop and all in-flight worker goroutines have cleanly exited.
func (s *Scheduler) Start(ctx context.Context) <-chan struct{} {
	if ctx == nil {
		ctx = context.Background()
	}
	s.runMu.Lock()
	if s.running {
		done := s.loopEnd
		s.runMu.Unlock()
		return done
	}
	done := make(chan struct{})
	s.running = true
	s.loopEnd = done
	s.runMu.Unlock()

	go func() {
		defer func() {
			s.runMu.Lock()
			s.running = false
			s.runMu.Unlock()
			close(done)
		}()
		s.runLoop(ctx)
	}()
	return done
}

// Stop triggers out-of-band shutdown and waits until the background event loop
// and all in-flight workers exit (or waitCtx expires).
func (s *Scheduler) Stop(waitCtx context.Context) error {
	s.Shutdown()
	s.runMu.Lock()
	done := s.loopEnd
	s.runMu.Unlock()
	if done == nil {
		return nil
	}
	if waitCtx == nil {
		<-done
		return nil
	}
	select {
	case <-done:
		return nil
	case <-waitCtx.Done():
		return waitCtx.Err()
	}
}

func (s *Scheduler) runLoop(parentCtx context.Context) {
	loopCtx, cancelLoop := context.WithCancel(parentCtx)
	defer cancelLoop()

	// Forward out-of-band shutdownCh directly into loopCtx cancellation so any
	// in-flight HTTP or SQLite operation aborts immediately on Shutdown().
	stopCancelWatcher := make(chan struct{})
	defer close(stopCancelWatcher)
	go func() {
		select {
		case <-s.shutdownCh:
			cancelLoop()
		case <-loopCtx.Done():
		case <-stopCancelWatcher:
		}
	}()

	runAt := time.Now()
	var pendingDebounceAt *time.Time
	timer := time.NewTimer(0)
	defer timer.Stop()

	resetTimer := func(target time.Time) {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		d := time.Until(target)
		if d < 0 {
			d = 0
		}
		timer.Reset(d)
	}

	const (
		wakeReload uint8 = iota + 1
		wakeObserve
		wakeDurable
	)
	applyWake := func(kind uint8) {
		now := time.Now()
		switch kind {
		case wakeReload:
			pendingDebounceAt = nil
			runAt = now
		case wakeObserve:
			deb := now.Add(ObservationDebounceRecheck)
			pendingDebounceAt = &deb
			runAt = now
		case wakeDurable:
			runAt = now
		}
	}

	for {
		effectiveRunAt := runAt
		if pendingDebounceAt != nil && pendingDebounceAt.Before(effectiveRunAt) {
			effectiveRunAt = *pendingDebounceAt
		}
		resetTimer(effectiveRunAt)

		select {
		case <-s.shutdownCh:
			return
		case <-loopCtx.Done():
			return
		case <-s.reloadCh:
			applyWake(wakeReload)
			continue
		case <-s.wakeupCh:
			applyWake(wakeObserve)
			continue
		case <-s.durableCh:
			applyWake(wakeDurable)
			continue
		case <-timer.C:
		}

		if pendingDebounceAt != nil && !time.Now().Before(*pendingDebounceAt) {
			pendingDebounceAt = nil
		}

		outcome, err := s.RunOnce(loopCtx)
		if err != nil && loopCtx.Err() == nil {
			slog.Warn("scheduler tick failed", "err", err)
		}

		// Check out-of-band shutdown or immediate wakeup before computing sleep.
		select {
		case <-s.shutdownCh:
			return
		case <-loopCtx.Done():
			return
		case <-s.reloadCh:
			applyWake(wakeReload)
			continue
		case <-s.wakeupCh:
			applyWake(wakeObserve)
			continue
		case <-s.durableCh:
			applyWake(wakeDurable)
			continue
		default:
		}

		if outcome.NextWakeAt != nil {
			runAt = *outcome.NextWakeAt
		} else if outcome.Progress.Retryable {
			if outcome.Progress.Completed > 0 {
				runAt = time.Now()
			} else {
				runAt = time.Now().Add(RetryDelay)
			}
		} else {
			wake, wErr := s.ComputeNextWakeAt(loopCtx, outcome.Progress.Retryable)
			if wErr != nil {
				runAt = time.Now().Add(RetryDelay)
			} else {
				runAt = wake
			}
		}
	}
}

// RunOnce executes a single deterministic 5-lane scheduler tick.
func (s *Scheduler) RunOnce(ctx context.Context) (TickOutcome, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return TickOutcome{}, err
	}
	select {
	case <-s.shutdownCh:
		return TickOutcome{}, ErrStopped
	default:
	}

	s.tickMu.Lock()
	defer s.tickMu.Unlock()

	if s.paused.Load() || s.barrier.IsMaintenanceActive() {
		wake := s.clock.Now().Add(RetryDelay)
		return TickOutcome{SkippedPaused: true, NextWakeAt: &wake}, nil
	}

	eff := s.ActiveConfig()
	cfg := eff.Config()
	cfgHash := eff.Hash()
	maxWall := cfg.Dreaming.MaxWallTime.Duration()
	if maxWall <= 0 {
		maxWall = 10 * time.Minute
	}

	captureState, ordinaryPending := s.probeCaptureAdmission(ctx)
	optionalAllowed := captureState == CaptureNormal && !ordinaryPending

	var (
		completed int
		retryable bool
	)

	// 1. Pre-tick GC / store compaction round.
	gcDone, err := s.runPreTickMaintenance(ctx)
	if err != nil {
		return TickOutcome{}, err
	}
	completed += gcDone

	// 2. Session catalog refresh (when not under spool backpressure).
	if optionalAllowed && s.catalog != nil {
		if cfg.SessionImport.HistoricalMetadataBackfill {
			stats, err := s.catalog.RefreshActive(ctx)
			if err != nil {
				retryable = true
			} else if stats.Updated > 0 || stats.Queued > 0 {
				completed += stats.Updated + stats.Queued
				retryable = true
			} else {
				fullStats, fullErr := s.catalog.Refresh(ctx)
				if fullErr != nil {
					retryable = true
				} else {
					completed += fullStats.Updated + fullStats.Queued
				}
			}
		} else {
			stats, err := s.catalog.RefreshActive(ctx)
			if err != nil {
				retryable = true
			} else {
				completed += stats.Updated + stats.Queued
			}
		}
	}

	// 3. Deterministic mechanical forgetting sweep (runs even when llm.enabled == false!).
	if cfg.Dreaming.ForgettingEnabled && s.forgetting != nil {
		nowUS := s.clock.NowUS()
		if s.forgetting.ShouldSweep(cfg.Dreaming, nowUS) {
			rep, fErr := s.forgetting.EvaluateAndApply(ctx, cfg.Dreaming, nowUS)
			if fErr != nil {
				slog.Warn("mechanical forgetting sweep failed", "err", fErr)
				retryable = true
			} else if rep.ExpiredProposals > 0 {
				completed++
			}
		}
	}

	// 4. Seed capture_artifact_reconciliation_v1 jobs (Critical lane).
	if s.artifacts != nil {
		seeded, aErr := s.artifacts.SeedJobs(ctx, s.store, cfgHash, s.clock.NowUS())
		if aErr != nil {
			slog.Warn("capture artifact seed failed", "err", aErr)
			retryable = true
		} else if seeded > 0 {
			completed += seeded
		}
	}

	// 5. Expired lease recovery & config-hash incompatible job eviction (WITHOUT leasing!).
	nowUS := s.clock.NowUS()
	if rec, rErr := RecoverExpiredLeases(ctx, s.store, nowUS); rErr != nil {
		return TickOutcome{}, rErr
	} else {
		completed += rec
	}
	if ev, eErr := PlanIncompatibleJobs(ctx, s.store, cfg, cfgHash, maxWall, nowUS); eErr != nil {
		return TickOutcome{}, eErr
	} else {
		completed += ev
	}

	// 6. Refresh IdleTracker BEFORE LaneImport runs in dispatchSelected so
	// already-idle and Closed episodes are evaluated against pre-import timestamps.
	if err := s.idle.Refresh(ctx, s.store); err != nil {
		return TickOutcome{}, err
	}

	// 7. Plan LLM jobs ONLY when circuit breaker is clear (Commit 642e259f anti-spike!).
	selectionNowUS := s.clock.NowUS()
	preCooldown := s.llmCooldown(cfg.Llm)
	if optionalAllowed && preCooldown == 0 {
		if err := s.planLLMJobs(ctx, cfg, cfgHash, maxWall, selectionNowUS); err != nil {
			slog.Warn("llm job planning failed", "err", err)
			retryable = true
		}
	}

	// 8. Load queued jobs and run 5-lane selection.
	var queuedJobs []store.Job
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var qErr error
		queuedJobs, qErr = rx.ListJobsByStates("queued")
		return qErr
	}); err != nil {
		return TickOutcome{}, err
	}

	// Filter Synthesis-lane jobs by IdleTracker readiness before round-robin selection
	// so idle-blocked episodes do not consume PerLaneLimit slots!
	eligibleJobs := make([]store.Job, 0, len(queuedJobs))
	for _, job := range queuedJobs {
		if IsSynthesisLLMJobKind(job.Kind) {
			if job.Kind == JobKindSessionSegmentation {
				if !cfg.Dreaming.IdleEnabled {
					// Still allow forced deterministic fallback sessions through ClaimJob.
					if job.ModelID != nil {
						continue
					}
				}
			} else if !s.idle.JobReady(job, cfg.Dreaming, selectionNowUS) {
				continue
			}
		}
		eligibleJobs = append(eligibleJobs, job)
	}

	selected, err := SelectJobs(eligibleJobs, captureState, ordinaryPending, selectionNowUS)
	if err != nil {
		return TickOutcome{}, err
	}

	// Strip background Synthesis jobs when LLM circuit breaker is open (preserving manual deep_dream_v1!).
	cooldown := s.llmCooldown(cfg.Llm)
	selected = FilterSynthesisForCooldown(selected, cooldown > 0)

	hasManualDeepDream := false
	hasAnySynthesis := false
	for _, item := range selected {
		if item.Lane == LaneSynthesis {
			hasAnySynthesis = true
			if dream.IsManualJob(item.Job) {
				hasManualDeepDream = true
			}
		}
	}
	if (cfg.Dreaming.MaxLlmTasksPerRun != 0 || hasManualDeepDream) && hasAnySynthesis {
		retryable = true
	}
	if !optionalAllowed && hasPausedOptionalPending(queuedJobs) {
		retryable = true
	}

	var nextWakeAt *time.Time
	progress := Progress{Completed: completed, Retryable: retryable}

	if len(selected) == 0 {
		wake, wErr := s.ComputeNextWakeAt(ctx, progress.Retryable)
		if wErr == nil {
			nextWakeAt = &wake
		}
	} else {
		onlySynthesis := true
		hadImport := false
		for _, item := range selected {
			if item.Lane != LaneSynthesis {
				onlySynthesis = false
			}
			if item.Lane == LaneImport {
				hadImport = true
			}
		}

		dispProg, dErr := s.dispatchSelected(ctx, selected, cfg, cfgHash, optionalAllowed, maxWall)
		if dErr != nil {
			return TickOutcome{Progress: progress}, dErr
		}
		progress.Completed += dispProg.Completed
		progress.Retryable = progress.Retryable || dispProg.Retryable

		// CRITICAL (Commit 642e259f): If the tick ONLY dispatched Synthesis jobs and the
		// circuit breaker is now open, clear Retryable so we NEVER enter a 5s retry storm!
		postCooldown := s.llmCooldown(cfg.Llm)
		if onlySynthesis && postCooldown > 0 {
			progress.Retryable = false
			wake, wErr := s.ComputeNextWakeAt(ctx, false)
			if wErr == nil {
				nextWakeAt = &wake
			}
		}
		if hadImport && !progress.Retryable && postCooldown == 0 {
			progress.Retryable = true
		}
	}

	// 9. Tail of tick: Embedding backfill (zero-snapshot clean-page fast path).
	if optionalAllowed && cfg.Embedding.Enabled && s.embClient != nil {
		bfProg, bfErr := s.backfill.RunOnce(
			ctx,
			cfg.Embedding,
			s.store,
			s.embClient,
			s.backfillReportTag,
			s.backfillAuthorizer,
			s.clock.NowUS(),
		)
		if bfErr != nil {
			slog.Warn("embedding backfill failed", "err", bfErr)
		} else {
			progress.Completed += bfProg.Completed
			progress.Retryable = progress.Retryable || bfProg.Retryable
			if bfProg.Retryable {
				nextWakeAt = nil
			}
		}
	}

	// 10. Notify RecallWorker if store frontier advanced during this tick.
	s.notifyRecallIfFrontierAdvanced(ctx)

	return TickOutcome{
		Progress:    progress,
		NextWakeAt:  nextWakeAt,
		CooldownRem: s.llmCooldown(cfg.Llm),
	}, nil
}

func (s *Scheduler) planLLMJobs(
	ctx context.Context,
	cfg config.Config,
	cfgHash [32]byte,
	maxWall time.Duration,
	nowUS int64,
) error {
	var planned []store.Job

	// Retry failed transient/schema LLM jobs whose backoff elapsed.
	if cfg.Llm.Enabled {
		var synthRetries []store.Job
		_ = s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			var err error
			synthRetries, err = synthesis.RetryFailedJobs(rx, cfg.Llm, cfgHash, maxWall, nowUS, PerLaneLimit)
			return err
		})
		planned = append(planned, synthRetries...)

		_, _ = retryFailedNonSynthesisLLMJobs(ctx, s.store, cfg, cfgHash, nowUS, PerLaneLimit)
	}

	// Stage 1: Session episode segmentation.
	if segJobs, err := segment.PlanJobs(
		ctx, s.store, s.cas, cfg, s.quota, cfgHash, nowUS, PerLaneLimit, cfg.Llm.Enabled && s.llmClient != nil, s.accessChecker,
	); err == nil {
		planned = append(planned, segJobs...)
	}

	// Stage 2: Single-hop L1+L2 episode synthesis.
	if cfg.Llm.Enabled && s.llmClient != nil {
		if synthJobs, err := synthesis.PlanJobs(ctx, s.store, cfg, cfgHash, maxWall, nowUS, PerLaneLimit); err == nil {
			planned = append(planned, synthJobs...)
		}
	}

	// Stage 3: Atom extraction / reconciliation.
	if s.extract != nil && cfg.Llm.Enabled {
		if extJobs, err := s.extract.PlanJobs(ctx, cfg, cfgHash, maxWall, PerLaneLimit, nowUS); err == nil {
			planned = append(planned, extJobs...)
		}
	}

	// Stage 4: Cross-episode procedure distillation.
	if s.distill != nil && cfg.Llm.Enabled {
		if distJobs, err := s.distill.PlanJobs(ctx, cfg, cfgHash, maxWall, PerLaneLimit, nowUS); err == nil {
			planned = append(planned, distJobs...)
		}
	}

	// Stage 5: Scheduled AutoDream.
	if s.dream != nil && cfg.Dreaming.DeepEnabled && cfg.Llm.Enabled {
		if dreamJobs, err := s.dream.PlanScheduled(ctx, cfg, cfgHash, nowUS, PerLaneLimit); err == nil {
			planned = append(planned, dreamJobs...)
		}
	}

	if len(planned) == 0 {
		return nil
	}
	return s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, job := range planned {
			job.UpdatedSeq = tx.Seq()
			if err := tx.UpsertJob(job); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Scheduler) dispatchSelected(
	ctx context.Context,
	selected []ScheduledJob,
	cfg config.Config,
	cfgHash [32]byte,
	optionalAllowed bool,
	maxWall time.Duration,
) (Progress, error) {
	var total Progress

	// 1. Dispatch Critical, Deterministic, and Maintenance lanes first.
	for _, item := range selected {
		if item.Lane == LaneSynthesis || item.Lane == LaneImport {
			continue
		}
		if ctx.Err() != nil {
			break
		}
		nowUS := s.clock.NowUS()
		claimed, err := s.ClaimJob(ctx, item.Job, cfg, cfgHash, nil, nowUS)
		if err != nil {
			return total, err
		}
		if claimed == nil {
			total.Retryable = true
			continue
		}
		prog, err := s.executeNonLLMJob(ctx, *claimed, cfg, nowUS)
		if err != nil {
			return total, err
		}
		total.Completed += prog.Completed
		total.Retryable = total.Retryable || prog.Retryable
	}

	// 2. Dispatch LaneSynthesis BEFORE LaneImport!
	// CRITICAL: Dispatching already-idle synthesis jobs before session_import_v1
	// prevents newly imported receipts in the same tick from bumping IdleTracker
	// and deferring ready episodes by another 30m!
	var synthesisJobs []store.Job
	hasManual := false
	for _, item := range selected {
		if item.Lane == LaneSynthesis {
			if dream.IsManualJob(item.Job) {
				hasManual = true
			}
			synthesisJobs = append(synthesisJobs, item.Job)
		}
	}
	if optionalAllowed && len(synthesisJobs) > 0 && (cfg.Dreaming.MaxLlmTasksPerRun != 0 || hasManual) {
		capped := synthesisJobs
		if cfg.Dreaming.MaxLlmTasksPerRun == 0 {
			// Manual deep_dream_v1 bypasses max_llm_tasks_per_run == 0!
			manualOnly := make([]store.Job, 0, len(synthesisJobs))
			for _, j := range synthesisJobs {
				if dream.IsManualJob(j) {
					manualOnly = append(manualOnly, j)
				}
			}
			capped = manualOnly
		} else if len(capped) > int(cfg.Dreaming.MaxLlmTasksPerRun) {
			capped = capped[:cfg.Dreaming.MaxLlmTasksPerRun]
		}
		synthProg, err := s.dispatchSynthesisJobs(ctx, capped, cfg, cfgHash, s.idle, maxWall)
		if err != nil {
			return total, err
		}
		total.Completed += synthProg.Completed
		total.Retryable = total.Retryable || synthProg.Retryable
	}

	// 3. Dispatch LaneImport AFTER LaneSynthesis.
	if optionalAllowed && s.importer != nil {
		hasImport := false
		for _, item := range selected {
			if item.Lane == LaneImport {
				hasImport = true
				break
			}
		}
		if hasImport {
			deadline := s.clock.Now().Add(ImportTickBudget)
			for {
				if ctx.Err() != nil || !s.clock.Now().Before(deadline) {
					break
				}
				state, ordPend := s.probeCaptureAdmission(ctx)
				if state != CaptureNormal || ordPend {
					break
				}
				processed, err := s.importer.ProcessQueuedOnce(ctx, PerLaneLimit)
				if err != nil {
					total.Retryable = true
					break
				}
				total.Completed += processed
				if processed == 0 {
					break
				}
				more, _ := s.importer.HasRunnableJob(ctx)
				if !more {
					break
				}
				total.Retryable = true
			}
		}
	}

	return total, nil
}

func (s *Scheduler) executeNonLLMJob(ctx context.Context, job store.Job, cfg config.Config, nowUS int64) (Progress, error) {
	if fn, ok := s.customHandlers[job.Kind]; ok && fn != nil {
		prog, err := fn(ctx, job)
		if err != nil {
			_ = s.FinishJob(ctx, job, "failed", "source_unavailable", nil, s.clock.NowUS())
			return Progress{Retryable: true}, nil
		}
		return prog, nil
	}

	switch job.Kind {
	case JobKindCaptureArtifact:
		return s.artifacts.ExecuteJob(ctx, s.store, s.barrier, job, nowUS)

	case JobKindQuiescedBackup:
		return s.executeQuiescedBackupJob(ctx, job, nowUS)

	case JobKindQuiescedBackupVer:
		return s.executeQuiescedBackupVerifyJob(ctx, job)

	case JobKindProcedurePromotion:
		return s.executeProcedurePromotion(ctx, job, cfg, nowUS)

	case JobKindCapabilityInventory:
		return s.executeCapabilityInventory(ctx, job, nowUS)

	case JobKindRepoScopePurge:
		if _, err := s.store.PurgeRepository(ctx, store.PurgeRepositoryRequest{
			RepositoryID: job.TargetRevision,
			PurgeJobID:   job.JobID,
			RecordedAtUS: nowUS,
		}); err != nil {
			_ = s.FinishJob(ctx, job, "failed", "source_unavailable", nil, s.clock.NowUS())
			return Progress{Retryable: true}, nil
		}
		_ = s.FinishJob(ctx, job, "succeeded", "completed", nil, s.clock.NowUS())
		return Progress{Completed: 1}, nil

	default:
		// Unwired optional handler: mark terminal unsupported rather than leaving leased.
		_ = s.FinishJob(ctx, job, "failed", "unsupported", nil, s.clock.NowUS())
		return Progress{Completed: 1}, nil
	}
}

func (s *Scheduler) executeProcedurePromotion(ctx context.Context, job store.Job, cfg config.Config, nowUS int64) (Progress, error) {
	if s.procedure == nil {
		_ = s.FinishJob(ctx, job, "failed", "unsupported", nil, s.clock.NowUS())
		return Progress{Completed: 1}, nil
	}
	revID, err := model.ParseRevisionID(job.TargetRevision)
	if err != nil {
		_ = s.FinishJob(ctx, job, "failed", "unsupported", nil, s.clock.NowUS())
		return Progress{Completed: 1}, nil
	}
	threshold := cfg.Procedure.StableMinOutcomeSupported
	cohorts, err := s.procedure.FindPromotionCohorts(ctx, threshold, nowUS, &revID, 1)
	if err != nil {
		_ = s.FinishJob(ctx, job, "failed", "source_unavailable", nil, s.clock.NowUS())
		return Progress{Retryable: true}, nil
	}
	if len(cohorts) > 0 {
		if _, err := s.procedure.PromoteProcedureFromCohort(ctx, revID, threshold, cohorts[0].UsageRevisionRefs, nowUS); err != nil {
			_ = s.FinishJob(ctx, job, "failed", "stale_generation", nil, s.clock.NowUS())
			return Progress{Completed: 1}, nil
		}
	}
	_ = s.FinishJob(ctx, job, "succeeded", "completed", nil, s.clock.NowUS())
	return Progress{Completed: 1}, nil
}

func (s *Scheduler) executeCapabilityInventory(
	ctx context.Context,
	job store.Job,
	nowUS int64,
) (Progress, error) {
	if s.inventory == nil {
		_ = s.FinishJob(ctx, job, "failed", "unsupported", nil, s.clock.NowUS())
		return Progress{Completed: 1}, nil
	}
	runner, ok := s.inventory.(importer.InventoryJobRunner)
	if !ok {
		_ = s.FinishJob(ctx, job, "failed", "unsupported", nil, s.clock.NowUS())
		return Progress{Completed: 1}, nil
	}

	res, err := runner.RunInventoryJob(ctx, job)
	finishNowUS := s.clock.NowUS()
	if finishNowUS < nowUS {
		finishNowUS = nowUS
	}
	if err == nil {
		ref := res.SnapshotID
		if ref == "" {
			ref = job.JobID
		}
		_ = s.finishJobWithRef(ctx, job, "succeeded", "completed", &ref, nil, finishNowUS)
		return Progress{Completed: 1}, nil
	}

	if errors.Is(err, importer.ErrInventoryLeaseLost) {
		return Progress{Retryable: true}, nil
	}
	if ctx.Err() != nil && errors.Is(err, context.Canceled) {
		return Progress{Retryable: true}, nil
	}
	if errors.Is(err, importer.ErrStaleFrontier) || errors.Is(err, importer.ErrBusy) {
		if job.Attempt >= MaxLLMAttempts {
			_ = s.FinishJob(ctx, job, "failed", "source_unavailable", nil, finishNowUS)
			return Progress{Completed: 1}, nil
		}
		backoff := satAddI64(finishNowUS, RetryDelay.Microseconds())
		_ = s.requeueLeasedJob(ctx, job, &backoff, finishNowUS)
		return Progress{Retryable: true}, nil
	}

	reason := mapInventoryFailureReason(err)
	_ = s.FinishJob(ctx, job, "failed", reason, nil, finishNowUS)
	return Progress{Completed: 1}, nil
}

func mapInventoryFailureReason(err error) string {
	switch {
	case errors.Is(err, importer.ErrInventoryRevoked):
		return "revoked"
	case errors.Is(err, importer.ErrInventoryStale):
		return "stale_generation"
	case errors.Is(err, importer.ErrBudget), errors.Is(err, context.DeadlineExceeded):
		return "budget_exhausted"
	case errors.Is(err, importer.ErrChanged):
		return "source_replaced"
	case errors.Is(err, importer.ErrCorrupt), errors.Is(err, store.ErrStoreCorrupt):
		return "integrity_failure"
	case errors.Is(err, importer.ErrInvalidCommand), errors.Is(err, importer.ErrUnsupported):
		return "unsupported"
	default:
		return "source_unavailable"
	}
}

// ComputeNextWakeAt computes the exact earliest wakeup timestamp considering:
//   - integrity_sweep_interval (24h)
//   - capture artifact poll interval (30s when pending)
//   - session segmentation quiet window (suppressed during llm cooldown)
//   - llm circuit cooldown (when open)
//   - idle tracker delays (suppressed during llm cooldown)
//   - job backoffs (capture backoffs ALWAYS active; synthesis backoffs suppressed during llm cooldown!)
//   - RetryDelay (5s) if retryable
//   - earliest lease_until_us of any leased job
//   - forgetting_sweep_interval (6h when enabled)
//   - active session poll interval (20s when prospective active sessions exist)
func (s *Scheduler) ComputeNextWakeAt(ctx context.Context, retryable bool) (time.Time, error) {
	eff := s.ActiveConfig()
	cfg := eff.Config()
	cfgHash := eff.Hash()

	now := s.clock.Now()
	nowUS := s.clock.NowUS()
	cooldown := s.llmCooldown(cfg.Llm)

	next := now.Add(cfg.Dreaming.IntegritySweepInterval.Duration())
	minTime := func(candidate time.Time) {
		if candidate.Before(next) {
			next = candidate
		}
	}

	if artWake, ok := s.artifacts.NextWakeAt(); ok {
		minTime(artWake)
	}

	var (
		activeJobs          []store.Job
		supersededFailedIDs map[string]struct{}
		hasActiveSession    bool
	)
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		activeJobs, err = rx.ListJobsByStates("queued", "leased", "failed")
		if err != nil {
			return err
		}
		if cooldown == 0 {
			for _, job := range activeJobs {
				if job.State != "failed" || job.BackoffUntilUS == nil || *job.BackoffUntilUS <= nowUS {
					continue
				}
				if !isFailedLLMJobRetryableForWake(job, cfg, cfgHash) {
					continue
				}
				superseded, sErr := hasNewerJobGeneration(rx.Conn(), job)
				if sErr != nil {
					return sErr
				}
				if superseded {
					if supersededFailedIDs == nil {
						supersededFailedIDs = make(map[string]struct{})
					}
					supersededFailedIDs[job.JobID] = struct{}{}
				}
			}
		}
		if cfg.Dreaming.IdleEnabled && cfg.Dreaming.MaxLlmTasksPerRun != 0 && cooldown == 0 {
			if delay, ok, qErr := segment.NextQuietWakeDelay(rx, s.cas, cfg.Segmentation, cfgHash, nowUS); qErr == nil && ok {
				minTime(now.Add(delay))
			}
		}
		hasActiveSession, _ = hasProspectiveActiveSession(rx)
		return nil
	}); err != nil {
		return next, err
	}

	if cooldown > 0 {
		// Suppress idle delays & short synthesis backoffs while LLM circuit is open!
		minTime(now.Add(cooldown))
	} else {
		if idleDelay, ok := s.idle.NextIdleDelay(cfg.Dreaming, nowUS); ok {
			minTime(now.Add(idleDelay))
		}
	}

	for _, job := range activeJobs {
		if job.State == "leased" && job.LeaseUntilUS != nil {
			rem := max(*job.LeaseUntilUS-nowUS, int64(0))
			minTime(now.Add(time.Duration(rem) * time.Microsecond))
		}
		if job.BackoffUntilUS == nil || *job.BackoffUntilUS <= nowUS {
			continue
		}
		isCapture := IsCaptureJob(job.Kind) || job.Kind == JobKindCaptureArtifact
		if isCapture && (job.State == "queued" || (job.State == "failed" && job.ConfigHash == cfgHash)) {
			rem := *job.BackoffUntilUS - nowUS
			minTime(now.Add(time.Duration(rem) * time.Microsecond))
			continue
		}
		if job.Kind == JobKindCapabilityInventory && job.State == "queued" {
			rem := *job.BackoffUntilUS - nowUS
			minTime(now.Add(time.Duration(rem) * time.Microsecond))
			continue
		}
		if cooldown == 0 && IsSynthesisLLMJobKind(job.Kind) {
			if job.State == "queued" {
				rem := *job.BackoffUntilUS - nowUS
				minTime(now.Add(time.Duration(rem) * time.Microsecond))
			} else if isFailedLLMJobRetryableForWake(job, cfg, cfgHash) {
				if _, sup := supersededFailedIDs[job.JobID]; !sup {
					rem := *job.BackoffUntilUS - nowUS
					minTime(now.Add(time.Duration(rem) * time.Microsecond))
				}
			}
		}
	}

	if retryable {
		minTime(now.Add(RetryDelay))
	}

	if cfg.Dreaming.ForgettingEnabled && s.forgetting != nil {
		intervalUS := int64(cfg.Dreaming.ForgettingSweepInterval.Seconds()) * 1_000_000
		dueUS := satAddI64(s.forgetting.Overlay().LastSweepAtUS(), intervalUS)
		remUS := max(dueUS-nowUS, int64(0))
		minTime(now.Add(time.Duration(remUS) * time.Microsecond))
	}

	if hasActiveSession {
		minTime(now.Add(ActiveSessionPollInterval))
	}
	return next, nil
}

func (s *Scheduler) llmCooldown(llmCfg config.LlmConfig) time.Duration {
	endpoint, ok := llm.LLMEndpointForConfig(llmCfg)
	if !ok {
		return 0
	}
	var best time.Duration
	if s.circuit != nil {
		if d := s.circuit.CooldownRemaining(endpoint); d > best {
			best = d
		}
	}
	if s.llmClient != nil {
		if d := s.llmClient.CooldownRemaining(endpoint); d > best {
			best = d
		}
		if d := s.llmClient.CooldownRemaining(""); d > best {
			best = d
		}
	}
	return best
}

func (s *Scheduler) probeCaptureAdmission(ctx context.Context) (CaptureAdmissionState, bool) {
	if s.captureAdmission == nil {
		return CaptureNormal, false
	}
	return s.captureAdmission(ctx)
}

func (s *Scheduler) notifyRecallIfFrontierAdvanced(ctx context.Context) {
	if s.recallNotify == nil {
		return
	}
	var seq int64
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		seq = meta.SeqCounter
		return nil
	}); err != nil {
		return
	}
	prev := s.lastFrontier.Swap(seq)
	if seq <= prev {
		return
	}
	select {
	case s.recallNotify <- struct{}{}:
	default:
	}
}

func hasPausedOptionalPending(jobs []store.Job) bool {
	for _, j := range jobs {
		if j.State != "queued" && j.State != "leased" {
			continue
		}
		lane, ok := JobLane(j.Kind)
		if ok && !AllowedUnderBackpressure(lane, j.Kind) {
			return true
		}
	}
	return false
}

func hasProspectiveActiveSession(rx *store.ReadTx) (bool, error) {
	return queryExists(rx.Conn(), `
		SELECT 1 FROM sessions
		WHERE source_missing = 0
		  AND prospective_repository_id IS NOT NULL
		  AND (prospective_origin_closed IS NULL OR prospective_origin_closed = 0)
		LIMIT 1
	`)
}
