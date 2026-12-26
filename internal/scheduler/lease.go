package scheduler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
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
	"evertrace/internal/sqliteutil"
	"evertrace/internal/store"
)

type admissionLocker interface {
	WithAdmissionLock(fn func() error) error
}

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
		expired, err := sqliteutil.QueryAll(tx.Conn(), `
			SELECT job_id, idempotency_key, kind, target_revision, target_watermark, target_generation,
			       algorithm_revision, model_id, priority, state, attempt, lease_until_us, backoff_until_us,
			       config_hash, budget_json, terminal_json, occurred_at_us, updated_seq
			FROM jobs
			WHERE state = 'leased'
			  AND lease_until_us IS NOT NULL
			  AND lease_until_us <= ?
			ORDER BY lease_until_us ASC, job_id ASC
		`, func(stmt *sqlite3.Stmt) (store.Job, error) {
			return store.ScanJob(stmt), nil
		}, nowUS)
		if err != nil {
			return err
		}

		for _, j := range expired {
			superseded, err := hasNewerJobGeneration(tx.Conn(), j)
			if err != nil {
				return err
			}
			if superseded {
				ref := j.TargetRevision
				term := store.MakeTerminalJob(j, "failed", "failed", "stale_generation", &ref, nil)
				term.OccurredAtUS = nowUS
				term.UpdatedSeq = tx.Seq()
				if err := tx.UpsertJob(term); err != nil {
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
		jobs, err := tx.ListJobsByStates("queued", "leased")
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
			failed := store.MakeTerminalJob(job, "failed", "failed", "unsupported", &ref, nil)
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
	respectsBackoff := llmJob || current.Kind == JobKindCapabilityInventory
	if respectsBackoff && current.BackoffUntilUS != nil && *current.BackoffUntilUS > nowUS {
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

	budget, err := llm.DecodeJobBudget(current.BudgetJSON)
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
			if respectsBackoff && live.BackoffUntilUS != nil && *live.BackoffUntilUS > nowUS {
				return nil
			}
			superseded, err := hasNewerJobGeneration(tx.Conn(), *live)
			if err != nil {
				return err
			}
			if superseded {
				ref := live.TargetRevision
				stale := store.MakeTerminalJob(*live, "failed", "failed", "stale_generation", &ref, nil)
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
		if locker, ok := s.quota.(admissionLocker); ok && locker != nil {
			if err := locker.WithAdmissionLock(doAdmitAndLease); err != nil {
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
		persisted         llm.Usage
		hasInFlightLeased bool
	)
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var rErr error
		persisted, hasInFlightLeased, rErr = rx.ReadDailyLLMUsage(ctx, nowUS, current.JobID)
		return rErr
	}); err != nil {
		return false, err
	}
	total := persisted
	if s.quota != nil {
		total = llm.AddUsage(total, s.quota.InteractiveUsage(nowUS))
	}
	allowed := llm.QuotaAllowsAdditional(llmCfg, total, reserved)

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
		term := store.MakeTerminalJob(*live, "failed", "failed", "unsupported", &ref, nil)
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
	ref := job.TargetRevision
	return s.finishJobWithRef(ctx, job, outcome, reason, &ref, backoffUntilUS, nowUS)
}

func (s *Scheduler) finishJobWithRef(
	ctx context.Context,
	job store.Job,
	outcome string,
	reason string,
	resultRef *string,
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
		term := store.MakeTerminalJob(*live, state, outcome, reason, resultRef, backoffUntilUS)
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

func (s *Scheduler) requeueLeasedJob(
	ctx context.Context,
	job store.Job,
	backoffUntilUS *int64,
	nowUS int64,
) error {
	if s.store == nil {
		return nil
	}
	return s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		live, err := tx.GetJob(job.JobID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil
			}
			return err
		}
		if live.State != "leased" {
			return nil
		}
		if job.Attempt > 0 && live.Attempt != job.Attempt {
			return nil
		}
		if job.TargetGeneration > 0 && live.TargetGeneration != job.TargetGeneration {
			return nil
		}
		if !equalOptionalInt64(live.LeaseUntilUS, job.LeaseUntilUS) {
			return nil
		}
		superseded, err := hasNewerJobGeneration(tx.Conn(), *live)
		if err != nil {
			return err
		}
		if superseded {
			ref := live.TargetRevision
			stale := store.MakeTerminalJob(*live, "failed", "failed", "stale_generation", &ref, nil)
			stale.OccurredAtUS = nowUS
			stale.UpdatedSeq = tx.Seq()
			return tx.UpsertJob(stale)
		}
		retry := *live
		retry.State = "queued"
		retry.LeaseUntilUS = nil
		retry.BackoffUntilUS = backoffUntilUS
		retry.TerminalJSON = nil
		retry.OccurredAtUS = nowUS
		retry.UpdatedSeq = tx.Seq()
		return tx.UpsertJob(retry)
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
		rawPayload, err := sqliteutil.QueryOne(rx.Conn(), `
			SELECT payload_json
			FROM work_episodes
			WHERE revision_id = ? AND is_current = 1
		`, func(stmt *sqlite3.Stmt) (string, error) {
			return stmt.ColumnText(0), nil
		}, job.TargetRevision)
		if err != nil {
			if errors.Is(err, sqliteutil.ErrNotFound) {
				return false, nil
			}
			return false, err
		}
		var ep model.WorkEpisode
		if json.Unmarshal([]byte(rawPayload), &ep) != nil {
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
		if job.AlgorithmRevision != distill.Kind {
			return false, nil
		}
		blocked, err := store.IsRepositoryBlocked(rx, job.TargetRevision)
		if err != nil || blocked {
			return false, err
		}
		repoID, refs, ok, err := distill.TargetRepositoryAndRefs(rx, job)
		if err != nil || !ok {
			return false, err
		}
		blocked, err = isScopeOrSourceRefsBlockedInReader(
			rx, []string{repoID.String()}, nil, nil, refs, nil, nil,
		)
		if err != nil || blocked {
			return false, err
		}
		return true, nil

	case JobKindDeepDream:
		if job.AlgorithmRevision != dream.Kind {
			return false, nil
		}
		if _, err := model.ParseRepositoryID(job.TargetRevision); err != nil {
			return false, nil
		}
		blocked, err := store.IsRepositoryBlocked(rx, job.TargetRevision)
		if err != nil || blocked {
			return false, err
		}
		if s.dream != nil {
			ok, err := dream.IsCurrentTx(rx, job)
			if err != nil || !ok {
				return ok, err
			}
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
	audit, ok := store.DecodeTerminalAudit(job.TerminalJSON)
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
		audit, ok := store.DecodeTerminalAudit(job.TerminalJSON)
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
	candidates, err := sqliteutil.QueryAll(tx.Conn(), `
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
	`, func(stmt *sqlite3.Stmt) (store.Job, error) {
		return store.ScanJob(stmt), nil
	}, kind, activeConfigHash[:], MaxLLMAttempts, nowUS)
	if err != nil {
		return 0, err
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

func queryExists(conn *sqlite3.Conn, q string, args ...any) (bool, error) {
	_, err := sqliteutil.QueryOne(conn, q, func(*sqlite3.Stmt) (struct{}, error) {
		return struct{}{}, nil
	}, args...)
	if errors.Is(err, sqliteutil.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

func hasActiveOrSucceededSameGen(conn *sqlite3.Conn, job store.Job) (bool, error) {
	return queryExists(conn, `
		SELECT 1
		FROM jobs
		WHERE kind = ?
		  AND idempotency_key = ?
		  AND target_generation = ?
		  AND job_id <> ?
		  AND state IN ('queued', 'leased', 'succeeded')
		LIMIT 1
	`, job.Kind, job.IdempotencyKey, job.TargetGeneration, job.JobID)
}

func hasActiveJobForTarget(conn *sqlite3.Conn, kind, targetRevision string) (bool, error) {
	return queryExists(conn, `
		SELECT 1
		FROM jobs
		WHERE kind = ?
		  AND target_revision = ?
		  AND state IN ('queued', 'leased')
		LIMIT 1
	`, kind, targetRevision)
}

// hasNewerJobGeneration reports whether a strictly newer target_generation row
// already exists for (job.Kind, job.IdempotencyKey), backed by covering index
// idx_jobs_idem_gen (kind, idempotency_key, target_generation DESC).
// Once a higher generation exists (queued, leased, succeeded, or failed), older
// generations are permanently superseded while retries at the current generation
// (==) and newer generations (>) remain eligible.
func hasNewerJobGeneration(conn *sqlite3.Conn, job store.Job) (bool, error) {
	return queryExists(conn, `
		SELECT 1
		FROM jobs
		WHERE kind = ?
		  AND idempotency_key = ?
		  AND target_generation > ?
		LIMIT 1
	`, job.Kind, job.IdempotencyKey, job.TargetGeneration)
}

// supersedeOlderQueuedJobs atomically transitions any older queued rows for
// (current.Kind, current.IdempotencyKey) with target_generation < current.TargetGeneration
// to failed/stale_generation so they are never left queued or claimed later.
func supersedeOlderQueuedJobs(tx *store.Tx, current store.Job, nowUS int64) error {
	staleJobs, err := sqliteutil.QueryAll(tx.Conn(), `
		SELECT job_id, idempotency_key, kind, target_revision, target_watermark, target_generation,
		       algorithm_revision, model_id, priority, state, attempt, lease_until_us, backoff_until_us,
		       config_hash, budget_json, terminal_json, occurred_at_us, updated_seq
		FROM jobs
		WHERE kind = ?
		  AND idempotency_key = ?
		  AND target_generation < ?
		  AND state = 'queued'
	`, func(stmt *sqlite3.Stmt) (store.Job, error) {
		return store.ScanJob(stmt), nil
	}, current.Kind, current.IdempotencyKey, current.TargetGeneration)
	if err != nil {
		return err
	}

	for _, stale := range staleJobs {
		ref := stale.TargetRevision
		term := store.MakeTerminalJob(stale, "failed", "failed", "stale_generation", &ref, nil)
		term.OccurredAtUS = nowUS
		term.UpdatedSeq = tx.Seq()
		if err := tx.UpsertJob(term); err != nil {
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
	type epRow struct {
		repo, wt, task *string
		payload        string
	}
	row, err := sqliteutil.QueryOne(conn,
		`SELECT repository_id, worktree_id, task_id, payload_json `+
			`FROM work_episodes WHERE revision_id = ? AND is_current = 1 LIMIT 1`,
		func(stmt *sqlite3.Stmt) (epRow, error) {
			return epRow{
				repo:    sqliteutil.ScanNullText(stmt, 0),
				wt:      sqliteutil.ScanNullText(stmt, 1),
				task:    sqliteutil.ScanNullText(stmt, 2),
				payload: stmt.ColumnText(3),
			}, nil
		},
		job.TargetRevision,
	)
	if err != nil {
		if errors.Is(err, sqliteutil.ErrNotFound) {
			return true, nil
		}
		return false, err
	}

	var ep model.WorkEpisode
	if json.Unmarshal([]byte(row.payload), &ep) != nil {
		return true, nil
	}
	var extraRepos, extraWts, extraTasks, extraRefs, extraInsts []string
	if row.repo != nil && *row.repo != "" {
		extraRepos = append(extraRepos, *row.repo)
	}
	if row.wt != nil && *row.wt != "" {
		extraWts = append(extraWts, *row.wt)
	}
	if row.task != nil && *row.task != "" {
		extraTasks = append(extraTasks, *row.task)
	}

	if digestID, ok := extract.ParseDigestID(job); ok {
		type digRow struct {
			repo, wt, task, inst *string
			payload              string
		}
		dr, dErr := sqliteutil.QueryOne(conn,
			`SELECT repository_id, worktree_id, task_id, source_instance_id, payload_json `+
				`FROM semantic_digests WHERE semantic_digest_id = ? LIMIT 1`,
			func(stmt *sqlite3.Stmt) (digRow, error) {
				return digRow{
					repo:    sqliteutil.ScanNullText(stmt, 0),
					wt:      sqliteutil.ScanNullText(stmt, 1),
					task:    sqliteutil.ScanNullText(stmt, 2),
					inst:    sqliteutil.ScanNullText(stmt, 3),
					payload: stmt.ColumnText(4),
				}, nil
			},
			digestID.String(),
		)
		if dErr != nil && !errors.Is(dErr, sqliteutil.ErrNotFound) {
			return false, dErr
		}
		if dErr == nil {
			if dr.repo != nil && *dr.repo != "" {
				extraRepos = append(extraRepos, *dr.repo)
			}
			if dr.wt != nil && *dr.wt != "" {
				extraWts = append(extraWts, *dr.wt)
			}
			if dr.task != nil && *dr.task != "" {
				extraTasks = append(extraTasks, *dr.task)
			}
			if dr.inst != nil && *dr.inst != "" {
				extraInsts = append(extraInsts, *dr.inst)
			}
			var dp struct {
				SelectedDirectRefs []string `json:"selected_direct_refs"`
				SourceTarget       *struct {
					SourceInstanceID string `json:"source_instance_id"`
					RepositoryID     string `json:"repository_id"`
					WorktreeID       string `json:"worktree_id"`
				} `json:"source_target"`
			}
			if json.Unmarshal([]byte(dr.payload), &dp) == nil {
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
	}

	return isEpisodeScopeOrSourceBlockedInReader(
		rx, ep, extraRefs, extraRepos, extraWts, extraTasks, extraInsts,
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
		if err := sqliteutil.ForEach(
			rx.Conn(),
			`SELECT repository_id, worktree_id, task_id FROM workstreams WHERE workstream_id = ?`,
			func(stmt *sqlite3.Stmt) error {
				if r := sqliteutil.ScanNullText(stmt, 0); r != nil && *r != "" {
					repos = append(repos, *r)
				}
				if w := sqliteutil.ScanNullText(stmt, 1); w != nil && *w != "" {
					wts = append(wts, *w)
				}
				if t := sqliteutil.ScanNullText(stmt, 2); t != nil && *t != "" {
					tasks = append(tasks, *t)
				}
				return nil
			},
			ep.WorkstreamID.String(),
		); err != nil {
			return false, err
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
	repoSet := make(map[string]struct{}, len(repos))
	wtSet := make(map[string]struct{}, len(wts))
	taskSet := make(map[string]struct{}, len(tasks))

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

	if len(refs) > 0 || len(sourceInsts) > 0 || len(sessionIDs) > 0 {
		srcScope, err := store.InspectSourceRefsScope(rx, refs, store.SourceRefsScopeOpts{
			ExtraSourceInstanceIDs: sourceInsts,
			ExtraSessionIDs:        sessionIDs,
		})
		if err != nil {
			return false, err
		}
		if srcScope.Blocked {
			return true, nil
		}
		for _, r := range srcScope.Repos {
			add(repoSet, r)
		}
		for _, w := range srcScope.Worktrees {
			add(wtSet, w)
		}
		for _, t := range srcScope.Tasks {
			add(taskSet, t)
		}
	}

	if len(taskSet) > 0 {
		closures, err := store.ResolveTaskScopeClosures(
			rx.Context(), rx, slices.Sorted(maps.Keys(taskSet)),
		)
		if err != nil {
			return false, err
		}
		for _, cl := range closures {
			for _, r := range cl.Repos {
				add(repoSet, r)
			}
			for _, w := range cl.Worktrees {
				add(wtSet, w)
			}
		}
	}

	if len(wtSet) > 0 {
		wtRepos, err := store.ResolveWorktreeReposBatch(
			rx.Context(), rx, slices.Sorted(maps.Keys(wtSet)),
		)
		if err != nil {
			return false, err
		}
		for _, rlist := range wtRepos {
			for _, r := range rlist {
				add(repoSet, r)
			}
		}
	}

	if len(repoSet) == 0 {
		return false, nil
	}
	allRepos := slices.Sorted(maps.Keys(repoSet))
	for _, r := range allRepos {
		if _, err := model.ParseRepositoryID(r); err != nil {
			return true, nil
		}
	}
	return store.AnyRepositoryBlocked(rx, allRepos)
}
