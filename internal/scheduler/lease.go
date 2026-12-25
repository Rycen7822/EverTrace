package scheduler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/ncruces/go-sqlite3"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/dream"
	"evertrace/internal/importer"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/distill"
	"evertrace/internal/pipeline/extract"
	"evertrace/internal/pipeline/segment"
	"evertrace/internal/pipeline/synthesis"
	"evertrace/internal/search"
	"evertrace/internal/store"
)

// RecoverExpiredLeases deterministically scans SQLite for leased jobs whose
// lease_until_us <= nowUS and atomically re-queues them with attempt+1, clearing
// lease_until_us, backoff_until_us, and terminal_json. When a strictly newer
// target_generation already exists for (kind, idempotency_key), the expired
// row is transitioned directly to failed/stale_generation instead of re-queued.
func RecoverExpiredLeases(ctx context.Context, st *store.Store, nowUS int64) (int, error) {
	if st == nil {
		return 0, nil
	}
	recovered := 0
	err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		stmt, _, err := tx.Conn().Prepare(`
			SELECT job_id, idempotency_key, kind, target_revision, target_watermark, target_generation,
			       algorithm_revision, model_id, priority, state, attempt, lease_until_us, backoff_until_us,
			       config_hash, budget_json, terminal_json, occurred_at_us, updated_seq
			FROM jobs
			WHERE state = 'leased'
			  AND lease_until_us IS NOT NULL
			  AND lease_until_us <= ?
			ORDER BY lease_until_us ASC, job_id ASC
		`)
		if err != nil {
			return err
		}
		stmt.BindInt64(1, nowUS)
		var expired []store.Job
		for stmt.Step() {
			expired = append(expired, scanJobRow(stmt))
		}
		stepErr := stmt.Err()
		stmt.Close()
		if stepErr != nil {
			return stepErr
		}

		for _, j := range expired {
			superseded, err := hasNewerJobGeneration(tx.Conn(), j)
			if err != nil {
				return err
			}
			if superseded {
				ref := j.TargetRevision
				termJSON := EncodeTerminalAudit("failed", "stale_generation", &ref)
				j.State = "failed"
				j.LeaseUntilUS = nil
				j.BackoffUntilUS = nil
				j.TerminalJSON = &termJSON
				j.OccurredAtUS = nowUS
				j.UpdatedSeq = tx.Seq()
				if err := tx.UpsertJob(j); err != nil {
					return err
				}
				recovered++
				continue
			}
			j.State = "queued"
			j.Attempt++
			j.LeaseUntilUS = nil
			j.BackoffUntilUS = nil
			j.TerminalJSON = nil
			j.OccurredAtUS = nowUS
			j.UpdatedSeq = tx.Seq()
			if err := tx.UpsertJob(j); err != nil {
				return err
			}
			recovered++
		}
		return nil
	})
	return recovered, err
}

// PlanIncompatibleJobs evicts queued/backoff (and where required leased) jobs whose
// config_hash, model, budget, target kind, or retired kind no longer matches active
// configuration — strictly WITHOUT acquiring a lease (attempt is preserved unchanged).
//
// For incompatible session_import_v1 jobs, an atomic replacement queued job with the
// active config_hash is inserted (deduplicated by (idempotency_key, target_generation)).
func PlanIncompatibleJobs(
	ctx context.Context,
	st *store.Store,
	cfg config.Config,
	activeConfigHash [32]byte,
	maxWallTime time.Duration,
	nowUS int64,
) (int, error) {
	if st == nil {
		return 0, nil
	}

	var expectedSynthBudget string
	if b, err := synthesis.SynthesisBudget(cfg.Llm, maxWallTime); err == nil {
		if raw, mErr := codec.MarshalCanonical(b); mErr == nil {
			expectedSynthBudget = string(raw)
		}
	}

	evicted := 0
	err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		jobs, err := loadJobsByStates(tx.Conn(), "queued", "leased")
		if err != nil {
			return err
		}
		if len(jobs) == 0 {
			return nil
		}

		incompatible := make([]store.Job, 0)
		for _, job := range jobs {
			if isJobIncompatible(job, cfg, activeConfigHash, expectedSynthBudget) {
				incompatible = append(incompatible, job)
			}
		}
		if len(incompatible) == 0 {
			return nil
		}

		type replaceKey struct {
			idem string
			gen  int64
		}
		replaced := make(map[replaceKey]struct{})

		for _, job := range incompatible {
			var replacement *store.Job
			if job.Kind == JobKindSessionImport {
				alreadyHasCurrent := false
				for _, cur := range jobs {
					if cur.JobID != job.JobID &&
						cur.Kind == JobKindSessionImport &&
						cur.IdempotencyKey == job.IdempotencyKey &&
						importJobIsCurrent(cur, activeConfigHash) {
						alreadyHasCurrent = true
						break
					}
				}
				rk := replaceKey{idem: job.IdempotencyKey, gen: job.TargetGeneration}
				if !alreadyHasCurrent {
					if _, dup := replaced[rk]; !dup {
						replaced[rk] = struct{}{}
						rep := buildReplacementImportJob(job, activeConfigHash, nowUS)
						replacement = &rep
					}
				}
			}

			ref := job.TargetRevision
			termJSON := EncodeTerminalAudit("failed", "unsupported", &ref)
			failed := job
			failed.State = "failed"
			failed.LeaseUntilUS = nil
			failed.BackoffUntilUS = nil
			failed.TerminalJSON = &termJSON
			failed.OccurredAtUS = nowUS
			failed.UpdatedSeq = tx.Seq()
			if err := tx.UpsertJob(failed); err != nil {
				return err
			}
			evicted++

			if replacement != nil {
				replacement.UpdatedSeq = tx.Seq()
				if err := tx.UpsertJob(*replacement); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return evicted, err
}

func isJobIncompatible(job store.Job, cfg config.Config, activeConfigHash [32]byte, expectedSynthBudget string) bool {
	if IsRetiredJobKind(job.Kind) {
		return true
	}
	switch job.Kind {
	case JobKindSessionImport:
		return !importJobIsCurrent(job, activeConfigHash)

	case JobKindProcedurePromotion,
		JobKindProcedureUsage,
		JobKindDeepDream,
		JobKindAssetExtraction,
		JobKindProcedureDistillation:
		return job.State == "queued" && job.ConfigHash != activeConfigHash

	case JobKindSessionSegmentation:
		if job.State != "queued" {
			return false
		}
		if job.ConfigHash != activeConfigHash {
			return true
		}
		if job.ModelID != nil && *job.ModelID != cfg.Llm.Model {
			return true
		}
		return false

	case JobKindSemanticSynthesis:
		if isRetiredOrLegacyTarget(job) {
			return true
		}
		if job.ConfigHash != activeConfigHash ||
			job.AlgorithmRevision != JobKindSemanticSynthesis ||
			job.ModelID == nil || *job.ModelID != cfg.Llm.Model {
			return true
		}
		if expectedSynthBudget != "" && job.BudgetJSON != expectedSynthBudget {
			return true
		}
		return false

	default:
		// Any other queued job with a stale config_hash (except objects_projection which is config-agnostic).
		if job.State == "queued" && job.Kind != JobKindObjectsProjection && job.ConfigHash != activeConfigHash {
			return true
		}
		return false
	}
}

func importJobIsCurrent(job store.Job, activeConfigHash [32]byte) bool {
	return job.Kind == JobKindSessionImport &&
		(job.AlgorithmRevision == importer.SessionImportAlgoRev || job.AlgorithmRevision == importer.JobKindSessionImport) &&
		job.ModelID == nil &&
		job.ConfigHash == activeConfigHash
}

func buildReplacementImportJob(old store.Job, activeConfigHash [32]byte, nowUS int64) store.Job {
	rep := old
	rep.JobID = model.NewJobID().String()
	rep.ConfigHash = activeConfigHash
	rep.AlgorithmRevision = importer.SessionImportAlgoRev
	rep.ModelID = nil
	rep.State = "queued"
	rep.Attempt = 1
	rep.LeaseUntilUS = nil
	rep.BackoffUntilUS = nil
	rep.TerminalJSON = nil
	rep.OccurredAtUS = nowUS
	return rep
}

// ClaimJob atomically validates currency, idle gating, attempt caps, and daily LLM
// budget (with the Commit 800d3a56 defer_llm_budget in-flight leased guard!) before
// transitioning selected from queued -> leased.
//
// Returns (nil, nil) when the job was skipped, deferred, exhausted, or lost a race.
func (s *Scheduler) ClaimJob(
	ctx context.Context,
	selected store.Job,
	cfg config.Config,
	activeConfigHash [32]byte,
	idle *IdleTracker,
	nowUS int64,
) (*store.Job, error) {
	if s.store == nil {
		return nil, nil
	}

	// 1. Load live job row and verify currency + forced segmentation fallback in a short ReadTx.
	var (
		current        *store.Job
		targetCurrent  bool
		forcedFallback bool
	)
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		j, err := rx.GetJob(selected.JobID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil
			}
			return err
		}
		current = j
		if j.State != "queued" || j.TargetGeneration != selected.TargetGeneration {
			return nil
		}
		cur, err := s.jobTargetIsCurrentInReader(rx, *j, cfg, activeConfigHash)
		if err != nil {
			return err
		}
		targetCurrent = cur
		if cur && j.Kind == JobKindSessionSegmentation {
			if buf, bErr := segment.DeriveSessionBuffer(rx, s.cas, j.TargetRevision, cfg.Segmentation); bErr == nil && buf != nil {
				forcedFallback = segment.ForcesDeterministicFallback(buf, cfg.Segmentation)
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}

	if current == nil || current.State != "queued" || current.TargetGeneration != selected.TargetGeneration {
		return nil, nil
	}
	if !targetCurrent {
		_ = s.FinishJob(ctx, *current, "failed", "stale_generation", nil, nowUS)
		return nil, nil
	}

	// 2. Idle gating for synthesis-lane jobs.
	if idle != nil && IsSynthesisLLMJobKind(current.Kind) {
		if current.Kind == JobKindSessionSegmentation {
			if !cfg.Dreaming.IdleEnabled && !forcedFallback {
				return nil, nil
			}
		} else if !idle.JobReady(*current, cfg.Dreaming, nowUS) {
			return nil, nil
		}
	}

	llmJob := IsSynthesisLLMJobKind(current.Kind)
	if llmJob && current.BackoffUntilUS != nil && *current.BackoffUntilUS > nowUS {
		return nil, nil
	}

	needsModel := llmJob && (current.Kind != JobKindSessionSegmentation || current.ModelID != nil)
	if needsModel && !cfg.Llm.Enabled && !forcedFallback {
		return nil, nil
	}
	if needsModel && current.Attempt >= MaxLLMAttempts && !forcedFallback {
		// Exhausted attempts -> terminal Failed / Unsupported (never leases again).
		_ = s.failExhaustedLLMJob(ctx, *current, nowUS)
		return nil, nil
	}

	budget, err := DecodeJobBudget(current.BudgetJSON)
	if err != nil {
		return nil, ErrStoreCorrupt
	}
	leaseMs := budget.MaxWallTimeMs
	if leaseMs == 0 {
		leaseMs = NonLLMMaxLeaseMs
	}
	if !llmJob && leaseMs > NonLLMMaxLeaseMs {
		leaseMs = NonLLMMaxLeaseMs
	}
	leaseUntilUS := satAddI64(nowUS, satMulI64(int64(min(leaseMs, uint64(math.MaxInt64/1_000))), 1_000))

	// 3. Atomic LLM budget admission + lease transition!
	var claimed *store.Job
	doAdmitAndLease := func() error {
		if needsModel && !forcedFallback {
			deferred, err := s.deferLLMBudgetLocked(ctx, *current, budget, cfg.Llm, nowUS)
			if err != nil || deferred {
				return err
			}
		}
		return s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
			live, err := tx.GetJob(current.JobID)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return nil
				}
				return err
			}
			if live.State != "queued" || live.TargetGeneration != current.TargetGeneration || live.Attempt != current.Attempt {
				return nil
			}
			if llmJob && live.BackoffUntilUS != nil && *live.BackoffUntilUS > nowUS {
				return nil
			}
			superseded, err := hasNewerJobGeneration(tx.Conn(), *live)
			if err != nil {
				return err
			}
			if superseded {
				ref := live.TargetRevision
				termJSON := EncodeTerminalAudit("failed", "stale_generation", &ref)
				stale := *live
				stale.State = "failed"
				stale.LeaseUntilUS = nil
				stale.BackoffUntilUS = nil
				stale.TerminalJSON = &termJSON
				stale.OccurredAtUS = nowUS
				stale.UpdatedSeq = tx.Seq()
				return tx.UpsertJob(stale)
			}
			leased := *live
			leased.State = "leased"
			leased.Attempt = live.Attempt + 1
			leased.LeaseUntilUS = &leaseUntilUS
			leased.BackoffUntilUS = nil
			leased.OccurredAtUS = nowUS
			leased.UpdatedSeq = tx.Seq()
			if err := tx.UpsertJob(leased); err != nil {
				return err
			}
			if err := supersedeOlderQueuedJobs(tx, leased, nowUS); err != nil {
				return err
			}
			claimed = &leased
			return nil
		})
	}

	if needsModel {
		if fl, ok := s.quota.(*llm.FileQuotaLedger); ok && fl != nil {
			if err := fl.WithAdmissionLock(doAdmitAndLease); err != nil {
				return nil, err
			}
		} else {
			s.localAdmissionMu.Lock()
			err := doAdmitAndLease()
			s.localAdmissionMu.Unlock()
			if err != nil {
				return nil, err
			}
		}
	} else {
		if err := doAdmitAndLease(); err != nil {
			return nil, err
		}
	}

	return claimed, nil
}

// deferLLMBudgetLocked implements the Commit 800d3a56 defer_llm_budget guard:
//   - Checks SQLite daily usage + sidecar interactive usage + ClaimReservation(budget)
//     against cfg's daily budget.
//   - If over budget AND ANY OTHER LLM job is currently Leased (hasInFlightLeased==true),
//     defers silently (returns true, nil) WITHOUT writing backoff_until_us = next UTC midnight!
//   - Only when NO other LLM job is Leased and daily budget is exhausted does it park the
//     queued job until llm.NextUTCMidnightUS(nowUS).
func (s *Scheduler) deferLLMBudgetLocked(
	ctx context.Context,
	current store.Job,
	budget llm.JobBudget,
	llmCfg config.LlmConfig,
	nowUS int64,
) (bool, error) {
	if current.BackoffUntilUS != nil && *current.BackoffUntilUS > nowUS {
		return true, nil
	}

	reserved := llm.ClaimReservation(budget)
	var (
		allowed           bool
		hasInFlightLeased bool
	)

	if fl, ok := s.quota.(*llm.FileQuotaLedger); ok && fl != nil {
		// Caller already holds fl.WithAdmissionLock; read SQLite + interactive directly
		// to avoid re-entering admissionMu.
		var persisted llm.Usage
		if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			raw, inFlight, rErr := rx.ReadDailyLLMUsage(ctx, nowUS, current.JobID)
			persisted = llm.UsageFromDerivationQuota(raw)
			hasInFlightLeased = inFlight
			return rErr
		}); err != nil {
			return false, err
		}
		total := llm.AddUsage(persisted, fl.InteractiveUsage(nowUS))
		allowed = llm.QuotaAllowsAdditional(llmCfg, total, reserved)
	} else if s.quota != nil {
		src := storeDailyUsageSource{st: s.store}
		var err error
		allowed, hasInFlightLeased, err = s.quota.CanAdmitJobLocked(ctx, src, llmCfg, reserved, nowUS, current.JobID)
		if err != nil {
			return false, err
		}
	} else {
		var persisted llm.Usage
		if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			raw, inFlight, rErr := rx.ReadDailyLLMUsage(ctx, nowUS, current.JobID)
			persisted = llm.UsageFromDerivationQuota(raw)
			hasInFlightLeased = inFlight
			return rErr
		}); err != nil {
			return false, err
		}
		allowed = llm.QuotaAllowsAdditional(llmCfg, persisted, reserved)
	}

	if allowed {
		return false, nil
	}

	// CRITICAL (Commit 800d3a56): Another in-flight Leased LLM job holds a worst-case
	// reservation that may settle well below budget; yield without parking to UTC midnight!
	if hasInFlightLeased {
		return true, nil
	}

	// No other LLM job is Leased and daily budget is genuinely exhausted -> park to next UTC midnight.
	midnight := llm.NextUTCMidnightUS(nowUS)
	err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		live, err := tx.GetJob(current.JobID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil
			}
			return err
		}
		if live.State != "queued" || live.TargetGeneration != current.TargetGeneration {
			return nil
		}
		waiting := *live
		waiting.BackoffUntilUS = &midnight
		waiting.UpdatedSeq = tx.Seq()
		return tx.UpsertJob(waiting)
	})
	return true, err
}

func (s *Scheduler) failExhaustedLLMJob(ctx context.Context, current store.Job, nowUS int64) error {
	ref := current.TargetRevision
	termJSON := EncodeTerminalAudit("failed", "unsupported", &ref)
	return s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		live, err := tx.GetJob(current.JobID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil
			}
			return err
		}
		if live.State != "queued" || live.Attempt < MaxLLMAttempts {
			return nil
		}
		term := *live
		term.State = "failed"
		term.LeaseUntilUS = nil
		term.BackoffUntilUS = nil
		term.TerminalJSON = &termJSON
		term.OccurredAtUS = nowUS
		term.UpdatedSeq = tx.Seq()
		return tx.UpsertJob(term)
	})
}

// FinishJob writes a lightweight single-row terminal job update WITHOUT reloading
// any full store projection snapshot (Commit 642e259f anti-OOM rule).
func (s *Scheduler) FinishJob(
	ctx context.Context,
	job store.Job,
	outcome string,
	reason string,
	backoffUntilUS *int64,
	nowUS int64,
) error {
	if s.store == nil {
		return nil
	}
	state := "failed"
	if outcome == "succeeded" {
		state = "succeeded"
	}
	ref := job.TargetRevision
	termJSON := EncodeTerminalAudit(outcome, reason, &ref)
	return s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		live, err := tx.GetJob(job.JobID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil
			}
			return err
		}
		// Only update if still active (don't clobber an already-committed terminal job).
		if live.State != "leased" && live.State != "queued" {
			return nil
		}
		// Fencing guard: never let a stale worker clobber a job that was re-queued
		// or reclaimed under a newer attempt or lease token.
		if job.Attempt > 0 && live.Attempt != job.Attempt {
			return nil
		}
		if job.TargetGeneration > 0 && live.TargetGeneration != job.TargetGeneration {
			return nil
		}
		switch job.State {
		case "leased":
			if live.State != "leased" || !equalOptionalInt64(live.LeaseUntilUS, job.LeaseUntilUS) {
				return nil
			}
		case "queued":
			if live.State != "queued" {
				return nil
			}
		}
		wasLeased := live.State == "leased"
		term := *live
		term.State = state
		term.LeaseUntilUS = nil
		term.BackoffUntilUS = backoffUntilUS
		term.TerminalJSON = &termJSON
		term.OccurredAtUS = nowUS
		term.UpdatedSeq = tx.Seq()
		if err := tx.UpsertJob(term); err != nil {
			return err
		}
		if wasLeased {
			return supersedeOlderQueuedJobs(tx, term, nowUS)
		}
		return nil
	})
}

func (s *Scheduler) jobTargetIsCurrentInReader(
	rx *store.ReadTx,
	job store.Job,
	cfg config.Config,
	activeConfigHash [32]byte,
) (bool, error) {
	if IsRetiredJobKind(job.Kind) {
		return false, nil
	}
	if job.Kind != JobKindObjectsProjection && job.ConfigHash != activeConfigHash {
		return false, nil
	}
	superseded, err := hasNewerJobGeneration(rx.Conn(), job)
	if err != nil {
		return false, err
	}
	if superseded {
		return false, nil
	}

	switch job.Kind {
	case JobKindSemanticSynthesis:
		if isRetiredOrLegacyTarget(job) {
			return false, nil
		}
		// Verify current episode revision matches watermark and generation with pending delta.
		stmt, _, err := rx.Conn().Prepare(`
			SELECT lifecycle_status, source_watermark, semantic_watermark, payload_json
			FROM work_episodes
			WHERE revision_id = ? AND is_current = 1
		`)
		if err != nil {
			return false, err
		}
		defer stmt.Close()
		stmt.BindText(1, job.TargetRevision)
		if !stmt.Step() {
			return false, stmt.Err()
		}
		var ep model.WorkEpisode
		if json.Unmarshal([]byte(stmt.ColumnText(3)), &ep) != nil {
			return false, nil
		}
		if _, ok := synthesis.SynthesisTrigger(ep); !ok {
			return false, nil
		}
		if job.TargetWatermark != int64(ep.SourceWatermark) ||
			job.TargetGeneration != int64(ep.RevisionGeneration) {
			return false, nil
		}
		blocked, err := isEpisodeScopeOrSourceBlockedInReader(rx, ep, nil, nil, nil, nil, nil)
		if err != nil || blocked {
			return false, err
		}
		return true, nil

	case JobKindAssetExtraction:
		ok, err := extract.IsCurrentTx(rx, job)
		if err != nil || !ok {
			return ok, err
		}
		blocked, err := isAssetExtractionJobBlockedInReader(rx, job)
		if err != nil || blocked {
			return false, err
		}
		return true, nil

	case JobKindProcedureDistillation:
		ok, err := distill.IsCurrentTx(rx, job)
		if err != nil || !ok {
			return ok, err
		}
		blocked, err := isProcedureDistillationJobBlockedInReader(rx, job)
		if err != nil || blocked {
			return false, err
		}
		return true, nil

	case JobKindDeepDream:
		if s.dream != nil {
			// Check inline without nested ReadTx: verify repo exists and isn't purged/blocked.
			if _, err := model.ParseRepositoryID(job.TargetRevision); err != nil {
				return false, nil
			}
			purged, err := rx.IsRepositoryPurged(job.TargetRevision)
			if err != nil || purged {
				return false, err
			}
			if repoRow, err := rx.GetRepository(job.TargetRevision); err == nil {
				if repoRow.UserDisabled || repoRow.TrustRevoked {
					return false, nil
				}
			}
			return true, nil
		}
		return true, nil

	case JobKindSessionSegmentation:
		return segment.JobTargetIsCurrent(rx, s.cas, job, cfg.Segmentation, activeConfigHash)

	case JobKindQuiescedBackup:
		return job.TargetRevision == job.JobID && job.AlgorithmRevision == BackupAlgorithmRevision, nil

	case JobKindQuiescedBackupVer:
		return job.TargetRevision != "" && job.AlgorithmRevision == BackupAlgorithmRevision, nil

	case JobKindCaptureArtifact:
		return job.AlgorithmRevision == JobKindCaptureArtifact &&
			job.ModelID == nil &&
			job.IdempotencyKey == fmt.Sprintf("%s:%s", JobKindCaptureArtifact, job.TargetRevision), nil

	default:
		return true, nil
	}
}

var nonSynthesisLLMRetryKinds = [...]string{
	JobKindSessionSegmentation,
	JobKindAssetExtraction,
	JobKindProcedureDistillation,
	JobKindDeepDream,
}

func isFailedNonSynthesisLLMJobEligible(job store.Job, cfg config.Config, activeConfigHash [32]byte) bool {
	if !cfg.Llm.Enabled || job.State != "failed" || job.Attempt >= MaxLLMAttempts {
		return false
	}
	if job.ConfigHash != activeConfigHash {
		return false
	}
	if job.ModelID != nil && *job.ModelID != cfg.Llm.Model {
		return false
	}
	switch job.Kind {
	case JobKindSessionSegmentation, JobKindAssetExtraction:
	case JobKindProcedureDistillation:
		if cfg.Dreaming.ProcedureDistillationMode == config.ProcedureDistillationOff {
			return false
		}
	case JobKindDeepDream:
		if !cfg.Dreaming.DeepEnabled && !dream.IsManualJob(job) {
			return false
		}
	default:
		return false
	}
	audit, ok := DecodeTerminalAudit(job.TerminalJSON)
	if !ok {
		return false
	}
	return audit.Reason == "source_unavailable" || audit.Reason == "budget_exhausted"
}

func isFailedLLMJobRetryableForWake(job store.Job, cfg config.Config, activeConfigHash [32]byte) bool {
	if !cfg.Llm.Enabled || job.State != "failed" || job.ConfigHash != activeConfigHash {
		return false
	}
	if job.ModelID != nil && *job.ModelID != cfg.Llm.Model {
		return false
	}
	if cfg.Dreaming.MaxLlmTasksPerRun == 0 && !dream.IsManualJob(job) {
		return false
	}
	if job.Kind == JobKindSemanticSynthesis {
		audit, ok := DecodeTerminalAudit(job.TerminalJSON)
		if !ok {
			return false
		}
		if (audit.Reason == "source_unavailable" || audit.Reason == "budget_exhausted") &&
			job.Attempt < MaxLLMAttempts {
			return true
		}
		return audit.Reason == "unsupported" && job.Attempt <= synthesis.MaxSchemaRetryAttempts
	}
	return isFailedNonSynthesisLLMJobEligible(job, cfg, activeConfigHash)
}

// retryFailedNonSynthesisLLMJobs re-queues failed transient non-synthesis LLM
// jobs (session_episode_segmentation_v1, asset_extraction_v1,
// procedure_distillation_v1, and deep_dream_v1) whose backoff_until_us <= nowUS
// and attempt < MaxLLMAttempts.
func retryFailedNonSynthesisLLMJobs(
	ctx context.Context,
	st *store.Store,
	cfg config.Config,
	activeConfigHash [32]byte,
	nowUS int64,
	perKindLimit int,
) (int, error) {
	if !cfg.Llm.Enabled || perKindLimit <= 0 || st == nil {
		return 0, nil
	}
	requeued := 0
	err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, kind := range nonSynthesisLLMRetryKinds {
			if kind == JobKindProcedureDistillation &&
				cfg.Dreaming.ProcedureDistillationMode == config.ProcedureDistillationOff {
				continue
			}
			n, err := retryFailedLLMKindTx(tx, kind, cfg, activeConfigHash, nowUS, perKindLimit)
			if err != nil {
				return err
			}
			requeued += n
		}
		return nil
	})
	return requeued, err
}

func retryFailedLLMKindTx(
	tx *store.Tx,
	kind string,
	cfg config.Config,
	activeConfigHash [32]byte,
	nowUS int64,
	limit int,
) (int, error) {
	stmt, _, err := tx.Conn().Prepare(`
		SELECT job_id, idempotency_key, kind, target_revision, target_watermark, target_generation,
		       algorithm_revision, model_id, priority, state, attempt, lease_until_us, backoff_until_us,
		       config_hash, budget_json, terminal_json, occurred_at_us, updated_seq
		FROM jobs
		WHERE kind = ?
		  AND state = 'failed'
		  AND config_hash = ?
		  AND attempt < ?
		  AND backoff_until_us IS NOT NULL
		  AND backoff_until_us <= ?
		ORDER BY priority ASC, backoff_until_us ASC, job_id ASC
	`)
	if err != nil {
		return 0, err
	}
	stmt.BindText(1, kind)
	stmt.BindBlob(2, activeConfigHash[:])
	stmt.BindInt64(3, MaxLLMAttempts)
	stmt.BindInt64(4, nowUS)
	var candidates []store.Job
	for stmt.Step() {
		candidates = append(candidates, scanJobRow(stmt))
	}
	stepErr := stmt.Err()
	stmt.Close()
	if stepErr != nil {
		return 0, stepErr
	}

	requeued := 0
	for _, j := range candidates {
		if requeued >= limit {
			break
		}
		if !isFailedNonSynthesisLLMJobEligible(j, cfg, activeConfigHash) {
			continue
		}
		superseded, err := hasNewerJobGeneration(tx.Conn(), j)
		if err != nil {
			return requeued, err
		}
		if superseded {
			continue
		}
		dup, err := hasActiveOrSucceededSameGen(tx.Conn(), j)
		if err != nil {
			return requeued, err
		}
		if dup {
			continue
		}
		if kind == JobKindProcedureDistillation || kind == JobKindDeepDream {
			activeTarget, err := hasActiveJobForTarget(tx.Conn(), kind, j.TargetRevision)
			if err != nil {
				return requeued, err
			}
			if activeTarget {
				continue
			}
		}
		retry := j
		retry.State = "queued"
		retry.Attempt++
		retry.BackoffUntilUS = nil
		retry.LeaseUntilUS = nil
		retry.TerminalJSON = nil
		retry.OccurredAtUS = nowUS
		retry.UpdatedSeq = tx.Seq()
		if err := tx.UpsertJob(retry); err != nil {
			return requeued, err
		}
		requeued++
	}
	return requeued, nil
}

func hasActiveOrSucceededSameGen(conn *sqlite3.Conn, job store.Job) (bool, error) {
	stmt, _, err := conn.Prepare(`
		SELECT 1
		FROM jobs
		WHERE kind = ?
		  AND idempotency_key = ?
		  AND target_generation = ?
		  AND job_id <> ?
		  AND state IN ('queued', 'leased', 'succeeded')
		LIMIT 1
	`)
	if err != nil {
		return false, err
	}
	defer stmt.Close()
	stmt.BindText(1, job.Kind)
	stmt.BindText(2, job.IdempotencyKey)
	stmt.BindInt64(3, job.TargetGeneration)
	stmt.BindText(4, job.JobID)
	found := stmt.Step()
	return found, stmt.Err()
}

func hasActiveJobForTarget(conn *sqlite3.Conn, kind, targetRevision string) (bool, error) {
	stmt, _, err := conn.Prepare(`
		SELECT 1
		FROM jobs
		WHERE kind = ?
		  AND target_revision = ?
		  AND state IN ('queued', 'leased')
		LIMIT 1
	`)
	if err != nil {
		return false, err
	}
	defer stmt.Close()
	stmt.BindText(1, kind)
	stmt.BindText(2, targetRevision)
	found := stmt.Step()
	return found, stmt.Err()
}

// hasNewerJobGeneration reports whether a strictly newer target_generation row
// already exists for (job.Kind, job.IdempotencyKey), backed by covering index
// idx_jobs_idem_gen (kind, idempotency_key, target_generation DESC).
// Once a higher generation exists (queued, leased, succeeded, or failed), older
// generations are permanently superseded while retries at the current generation
// (==) and newer generations (>) remain eligible.
func hasNewerJobGeneration(conn *sqlite3.Conn, job store.Job) (bool, error) {
	stmt, _, err := conn.Prepare(`
		SELECT 1
		FROM jobs
		WHERE kind = ?
		  AND idempotency_key = ?
		  AND target_generation > ?
		LIMIT 1
	`)
	if err != nil {
		return false, err
	}
	defer stmt.Close()
	stmt.BindText(1, job.Kind)
	stmt.BindText(2, job.IdempotencyKey)
	stmt.BindInt64(3, job.TargetGeneration)
	found := stmt.Step()
	return found, stmt.Err()
}

// supersedeOlderQueuedJobs atomically transitions any older queued rows for
// (current.Kind, current.IdempotencyKey) with target_generation < current.TargetGeneration
// to failed/stale_generation so they are never left queued or claimed later.
func supersedeOlderQueuedJobs(tx *store.Tx, current store.Job, nowUS int64) error {
	stmt, _, err := tx.Conn().Prepare(`
		SELECT job_id, idempotency_key, kind, target_revision, target_watermark, target_generation,
		       algorithm_revision, model_id, priority, state, attempt, lease_until_us, backoff_until_us,
		       config_hash, budget_json, terminal_json, occurred_at_us, updated_seq
		FROM jobs
		WHERE kind = ?
		  AND idempotency_key = ?
		  AND target_generation < ?
		  AND state = 'queued'
	`)
	if err != nil {
		return err
	}
	stmt.BindText(1, current.Kind)
	stmt.BindText(2, current.IdempotencyKey)
	stmt.BindInt64(3, current.TargetGeneration)
	var staleJobs []store.Job
	for stmt.Step() {
		staleJobs = append(staleJobs, scanJobRow(stmt))
	}
	stepErr := stmt.Err()
	stmt.Close()
	if stepErr != nil {
		return stepErr
	}

	for _, stale := range staleJobs {
		ref := stale.TargetRevision
		termJSON := EncodeTerminalAudit("failed", "stale_generation", &ref)
		stale.State = "failed"
		stale.LeaseUntilUS = nil
		stale.BackoffUntilUS = nil
		stale.TerminalJSON = &termJSON
		stale.OccurredAtUS = nowUS
		stale.UpdatedSeq = tx.Seq()
		if err := tx.UpsertJob(stale); err != nil {
			return err
		}
	}
	return nil
}

func equalOptionalInt64(a, b *int64) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

type storeDailyUsageSource struct {
	st *store.Store
}

func (s storeDailyUsageSource) DailyLLMUsage(ctx context.Context, nowUS int64, excludeJobID string) (llm.Usage, bool, error) {
	raw, inFlight, err := s.st.ReadDailyLLMUsage(ctx, nowUS, excludeJobID)
	return llm.UsageFromDerivationQuota(raw), inFlight, err
}

func loadJobsByStates(conn *sqlite3.Conn, states ...string) ([]store.Job, error) {
	if len(states) == 0 {
		return nil, nil
	}
	ph := make([]string, len(states))
	for i := range states {
		ph[i] = "?"
	}
	stmt, _, err := conn.Prepare(`
		SELECT job_id, idempotency_key, kind, target_revision, target_watermark, target_generation,
		       algorithm_revision, model_id, priority, state, attempt, lease_until_us, backoff_until_us,
		       config_hash, budget_json, terminal_json, occurred_at_us, updated_seq
		FROM jobs
		WHERE state IN (` + strings.Join(ph, ",") + `)
		ORDER BY priority ASC, job_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	for i, st := range states {
		stmt.BindText(i+1, st)
	}
	out := make([]store.Job, 0)
	for stmt.Step() {
		out = append(out, scanJobRow(stmt))
	}
	return out, stmt.Err()
}

func scanJobRow(stmt *sqlite3.Stmt) store.Job {
	var j store.Job
	j.JobID = stmt.ColumnText(0)
	j.IdempotencyKey = stmt.ColumnText(1)
	j.Kind = stmt.ColumnText(2)
	j.TargetRevision = stmt.ColumnText(3)
	j.TargetWatermark = stmt.ColumnInt64(4)
	j.TargetGeneration = stmt.ColumnInt64(5)
	j.AlgorithmRevision = stmt.ColumnText(6)
	if stmt.ColumnType(7) != sqlite3.NULL {
		v := stmt.ColumnText(7)
		j.ModelID = &v
	}
	j.Priority = stmt.ColumnInt64(8)
	j.State = stmt.ColumnText(9)
	j.Attempt = stmt.ColumnInt64(10)
	if stmt.ColumnType(11) != sqlite3.NULL {
		v := stmt.ColumnInt64(11)
		j.LeaseUntilUS = &v
	}
	if stmt.ColumnType(12) != sqlite3.NULL {
		v := stmt.ColumnInt64(12)
		j.BackoffUntilUS = &v
	}
	if blob := stmt.ColumnRawBlob(13); len(blob) == 32 {
		copy(j.ConfigHash[:], blob)
	}
	j.BudgetJSON = stmt.ColumnText(14)
	if stmt.ColumnType(15) != sqlite3.NULL {
		v := stmt.ColumnText(15)
		j.TerminalJSON = &v
	}
	j.OccurredAtUS = stmt.ColumnInt64(16)
	j.UpdatedSeq = stmt.ColumnInt64(17)
	return j
}

func satAddI64(a, b int64) int64 {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64
	}
	if b < 0 && a < math.MinInt64-b {
		return math.MinInt64
	}
	return a + b
}

func satMulI64(a, b int64) int64 {
	if a == 0 || b == 0 {
		return 0
	}
	if a > 0 && b > 0 && a > math.MaxInt64/b {
		return math.MaxInt64
	}
	return a * b
}

func isAssetExtractionJobBlockedInReader(rx *store.ReadTx, job store.Job) (bool, error) {
	conn := rx.Conn()
	var (
		epRepo, epWt, epTask *string
		epPayload            string
		found                bool
	)
	stmt, _, err := conn.Prepare(
		`SELECT repository_id, worktree_id, task_id, payload_json ` +
			`FROM work_episodes WHERE revision_id = ? AND is_current = 1 LIMIT 1`,
	)
	if err != nil {
		return false, err
	}
	stmt.BindText(1, job.TargetRevision)
	if stmt.Step() {
		found = true
		epRepo = scanNullText(stmt, 0)
		epWt = scanNullText(stmt, 1)
		epTask = scanNullText(stmt, 2)
		epPayload = stmt.ColumnText(3)
	}
	stepErr := stmt.Err()
	stmt.Close()
	if stepErr != nil {
		return false, stepErr
	}
	if !found {
		return true, nil
	}

	var ep model.WorkEpisode
	if json.Unmarshal([]byte(epPayload), &ep) != nil {
		return true, nil
	}
	var extraRepos, extraWts, extraTasks, extraRefs, extraInsts []string
	if epRepo != nil && *epRepo != "" {
		extraRepos = append(extraRepos, *epRepo)
	}
	if epWt != nil && *epWt != "" {
		extraWts = append(extraWts, *epWt)
	}
	if epTask != nil && *epTask != "" {
		extraTasks = append(extraTasks, *epTask)
	}

	if digestID, ok := extract.ParseDigestID(job); ok {
		dStmt, _, dErr := conn.Prepare(
			`SELECT repository_id, worktree_id, task_id, source_instance_id, payload_json ` +
				`FROM semantic_digests WHERE semantic_digest_id = ? LIMIT 1`,
		)
		if dErr != nil {
			return false, dErr
		}
		dStmt.BindText(1, digestID.String())
		if dStmt.Step() {
			if r := scanNullText(dStmt, 0); r != nil && *r != "" {
				extraRepos = append(extraRepos, *r)
			}
			if w := scanNullText(dStmt, 1); w != nil && *w != "" {
				extraWts = append(extraWts, *w)
			}
			if t := scanNullText(dStmt, 2); t != nil && *t != "" {
				extraTasks = append(extraTasks, *t)
			}
			if si := scanNullText(dStmt, 3); si != nil && *si != "" {
				extraInsts = append(extraInsts, *si)
			}
			var dp struct {
				SelectedDirectRefs []string `json:"selected_direct_refs"`
				SourceTarget       *struct {
					SourceInstanceID string `json:"source_instance_id"`
					RepositoryID     string `json:"repository_id"`
					WorktreeID       string `json:"worktree_id"`
				} `json:"source_target"`
			}
			if json.Unmarshal([]byte(dStmt.ColumnText(4)), &dp) == nil {
				extraRefs = append(extraRefs, dp.SelectedDirectRefs...)
				if dp.SourceTarget != nil {
					if dp.SourceTarget.RepositoryID != "" {
						extraRepos = append(extraRepos, dp.SourceTarget.RepositoryID)
					}
					if dp.SourceTarget.WorktreeID != "" {
						extraWts = append(extraWts, dp.SourceTarget.WorktreeID)
					}
					if dp.SourceTarget.SourceInstanceID != "" {
						extraInsts = append(extraInsts, dp.SourceTarget.SourceInstanceID)
					}
				}
			}
		}
		dStepErr := dStmt.Err()
		dStmt.Close()
		if dStepErr != nil {
			return false, dStepErr
		}
	}

	return isEpisodeScopeOrSourceBlockedInReader(
		rx, ep, extraRefs, extraRepos, extraWts, extraTasks, extraInsts,
	)
}

func isProcedureDistillationJobBlockedInReader(rx *store.ReadTx, job store.Job) (bool, error) {
	blocked, err := segment.IsRepositoryBlockedInDB(rx.Conn(), job.TargetRevision)
	if err != nil || blocked {
		return blocked, err
	}
	repoID, refs, ok, err := distill.TargetRepositoryAndRefs(rx, job)
	if err != nil {
		return false, err
	}
	if !ok {
		return true, nil
	}
	if repoID.String() != job.TargetRevision {
		blocked, err = segment.IsRepositoryBlockedInDB(rx.Conn(), repoID.String())
		if err != nil || blocked {
			return blocked, err
		}
	}
	return isScopeOrSourceRefsBlockedInReader(
		rx, []string{repoID.String()}, nil, nil, refs, nil, nil,
	)
}

func isEpisodeScopeOrSourceBlockedInReader(
	rx *store.ReadTx,
	ep model.WorkEpisode,
	extraRefs, extraRepos, extraWts, extraTasks, extraInsts []string,
) (bool, error) {
	repos := append([]string(nil), extraRepos...)
	wts := append([]string(nil), extraWts...)
	tasks := append([]string(nil), extraTasks...)
	if ep.RepositoryInstanceID != nil && *ep.RepositoryInstanceID != "" {
		repos = append(repos, ep.RepositoryInstanceID.String())
	}
	if ep.WorktreeInstanceID != nil && *ep.WorktreeInstanceID != "" {
		wts = append(wts, ep.WorktreeInstanceID.String())
	}
	if ep.TaskID != "" {
		tasks = append(tasks, ep.TaskID.String())
	}
	if ep.WorkstreamID != "" {
		stmt, _, err := rx.Conn().Prepare(
			`SELECT repository_id, worktree_id, task_id FROM workstreams WHERE workstream_id = ?`,
		)
		if err != nil {
			return false, err
		}
		stmt.BindText(1, ep.WorkstreamID.String())
		for stmt.Step() {
			if r := scanNullText(stmt, 0); r != nil && *r != "" {
				repos = append(repos, *r)
			}
			if w := scanNullText(stmt, 1); w != nil && *w != "" {
				wts = append(wts, *w)
			}
			if t := scanNullText(stmt, 2); t != nil && *t != "" {
				tasks = append(tasks, *t)
			}
		}
		stepErr := stmt.Err()
		stmt.Close()
		if stepErr != nil {
			return false, stepErr
		}
	}

	refs := make([]string, 0, len(ep.SourceObservationRefs)+len(extraRefs))
	for _, id := range ep.SourceObservationRefs {
		refs = append(refs, id.String())
	}
	refs = append(refs, extraRefs...)
	return isScopeOrSourceRefsBlockedInReader(
		rx, repos, wts, tasks, refs, extraInsts, ep.SessionIDs,
	)
}

func isScopeOrSourceRefsBlockedInReader(
	rx *store.ReadTx,
	repos, wts, tasks, refs, sourceInsts, sessionIDs []string,
) (bool, error) {
	conn := rx.Conn()
	repoSet := make(map[string]struct{}, len(repos))
	wtSet := make(map[string]struct{}, len(wts))
	taskSet := make(map[string]struct{}, len(tasks))
	obsSet := make(map[string]struct{}, len(refs))
	instSet := make(map[string]struct{}, len(sourceInsts))
	supHashSet := make(map[string]struct{})

	add := func(dst map[string]struct{}, v string) {
		if v != "" {
			dst[v] = struct{}{}
		}
	}
	for _, r := range repos {
		add(repoSet, r)
	}
	for _, w := range wts {
		add(wtSet, w)
	}
	for _, t := range tasks {
		add(taskSet, t)
	}
	for _, si := range sourceInsts {
		add(instSet, si)
	}
	for _, ref := range refs {
		if ref == "" {
			continue
		}
		if ev, err := model.ParseEvidenceCandidateRef(ref); err == nil {
			obsSet[ev.ObservationID.String()] = struct{}{}
			continue
		}
		if strings.HasPrefix(ref, "obs:") || strings.HasPrefix(ref, "src:") {
			obsSet[ref] = struct{}{}
		}
	}

	// Inspect linked source_records for suppression_ref_hash and controlling scopes.
	if len(obsSet) > 0 {
		obsIDs := sortedStringKeys(obsSet)
		const batchSize = 64
		for start := 0; start < len(obsIDs); start += batchSize {
			chunk := obsIDs[start:min(start+batchSize, len(obsIDs))]
			ph := sqlPlaceholders(len(chunk))
			q := `SELECT source_instance_id, repository_id, worktree_id, task_id, suppression_ref_hash ` +
				`FROM source_records WHERE source_observation_id IN (` + ph + `) OR source_receipt_id IN (` + ph + `)`
			stmt, _, err := conn.Prepare(q)
			if err != nil {
				return false, err
			}
			for i, id := range chunk {
				stmt.BindText(i+1, id)
				stmt.BindText(len(chunk)+i+1, id)
			}
			for stmt.Step() {
				add(instSet, stmt.ColumnText(0))
				if r := scanNullText(stmt, 1); r != nil {
					add(repoSet, *r)
				}
				if w := scanNullText(stmt, 2); w != nil {
					add(wtSet, *w)
				}
				if t := scanNullText(stmt, 3); t != nil {
					add(taskSet, *t)
				}
				if sh := scanNullText(stmt, 4); sh != nil {
					add(supHashSet, *sh)
				}
			}
			stepErr := stmt.Err()
			stmt.Close()
			if stepErr != nil {
				return false, stepErr
			}
		}
		if len(supHashSet) > 0 {
			hashes := sortedStringKeys(supHashSet)
			for start := 0; start < len(hashes); start += batchSize {
				chunk := hashes[start:min(start+batchSize, len(hashes))]
				stmt, _, err := conn.Prepare(
					`SELECT 1 FROM suppression_hashes WHERE ref_hash IN (` + sqlPlaceholders(len(chunk)) + `) LIMIT 1`,
				)
				if err != nil {
					return false, err
				}
				for i, h := range chunk {
					stmt.BindText(i+1, h)
				}
				hit := stmt.Step()
				stepErr := stmt.Err()
				stmt.Close()
				if stepErr != nil {
					return false, stepErr
				}
				if hit {
					return true, nil
				}
			}
		}
	}

	// Inspect linked sessions for revoked/blocked status and controlling repository/worktree scopes.
	if len(instSet) > 0 || len(sessionIDs) > 0 {
		if blocked, err := inspectLeaseSessions(
			conn, sortedStringKeys(instSet), dedupStrings(sessionIDs), repoSet, wtSet,
		); err != nil || blocked {
			return blocked, err
		}
	}

	cl, err := search.ResolveScopeClosure(
		context.Background(),
		rx,
		sortedStringKeys(repoSet),
		sortedStringKeys(wtSet),
		sortedStringKeys(taskSet),
	)
	if err != nil {
		return false, err
	}
	if cl.InvalidRepo {
		return true, nil
	}
	for rid := range cl.AllRepos {
		blocked, bErr := segment.IsRepositoryBlockedInDB(conn, rid.String())
		if bErr != nil || blocked {
			return blocked, bErr
		}
	}
	return false, nil
}

func inspectLeaseSessions(
	conn *sqlite3.Conn,
	instIDs, sessionIDs []string,
	repoSet, wtSet map[string]struct{},
) (bool, error) {
	querySessions := func(col string, keys []string) (bool, error) {
		const batchSize = 64
		for start := 0; start < len(keys); start += batchSize {
			chunk := keys[start:min(start+batchSize, len(keys))]
			q := `SELECT body_state, access_decision, resolved_repository_id, resolved_worktree_id, ` +
				`prospective_repository_id, prospective_worktree_id FROM sessions WHERE ` +
				col + ` IN (` + sqlPlaceholders(len(chunk)) + `)`
			stmt, _, err := conn.Prepare(q)
			if err != nil {
				return false, err
			}
			for i, k := range chunk {
				stmt.BindText(i+1, k)
			}
			for stmt.Step() {
				bodyState := stmt.ColumnText(0)
				accDec := derefString(scanNullText(stmt, 1))
				if isBackfillSessionBlocked(bodyState, accDec) {
					stmt.Close()
					return true, nil
				}
				for _, colIdx := range []int{2, 4} {
					if r := scanNullText(stmt, colIdx); r != nil && *r != "" {
						repoSet[*r] = struct{}{}
					}
				}
				for _, colIdx := range []int{3, 5} {
					if w := scanNullText(stmt, colIdx); w != nil && *w != "" {
						wtSet[*w] = struct{}{}
					}
				}
			}
			stepErr := stmt.Err()
			stmt.Close()
			if stepErr != nil {
				return false, stepErr
			}
		}
		return false, nil
	}

	if len(instIDs) > 0 {
		if blocked, err := querySessions("source_key", instIDs); err != nil || blocked {
			return blocked, err
		}
		if blocked, err := querySessions("source_instance_id", instIDs); err != nil || blocked {
			return blocked, err
		}
	}
	if len(sessionIDs) > 0 {
		if blocked, err := querySessions("session_id", sessionIDs); err != nil || blocked {
			return blocked, err
		}
	}
	return false, nil
}
