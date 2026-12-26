package scheduler

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/ncruces/go-sqlite3"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/hosts/importer"
	"evertrace/memory/llm"
	"evertrace/memory/pipeline/distill"
	"evertrace/memory/pipeline/dream"
	"evertrace/memory/pipeline/segment"
	"evertrace/memory/pipeline/synthesis"
	"evertrace/memory/search"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
)

type admissionLocker interface {
	WithAdmissionLock(fn func() error) error
}

// RecoverOrphanedLeases resets any leased jobs left behind by a crashed prior daemon process.
// Called once on scheduler boot (single-process writer guarantees no live peer holds a lease).
func RecoverOrphanedLeases(ctx context.Context, st *store.Store, nowUS int64) (int, error) {
	if st == nil {
		return 0, nil
	}
	recovered := 0
	err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		leased, err := tx.ListJobsByStates("leased")
		if err != nil || len(leased) == 0 {
			return err
		}
		maxGen := make(map[jobDedupKey]int64, len(leased))
		if err := sqlite.ForEach(tx.Conn(), `
			SELECT kind, idempotency_key, MAX(target_generation) FROM jobs GROUP BY kind, idempotency_key
		`, func(stmt *sqlite3.Stmt) error {
			maxGen[jobDedupKey{kind: stmt.ColumnText(0), idempotencyKey: stmt.ColumnText(1)}] = stmt.ColumnInt64(2)
			return nil
		}); err != nil {
			return err
		}
		for _, j := range leased {
			key := jobDedupKey{kind: j.Kind, idempotencyKey: j.IdempotencyKey}
			if mg, ok := maxGen[key]; ok && j.TargetGeneration < mg {
				ref := j.TargetRevision
				j = store.MakeTerminalJob(j, "failed", "failed", "stale_generation", &ref, nil)
			} else {
				j.State = "queued"
				j.Attempt++
				j.LeaseUntilUS = nil
				j.BackoffUntilUS = nil
				j.TerminalJSON = nil
			}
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
		if err != nil || len(jobs) == 0 {
			return err
		}
		hasCurrentImport := make(map[string]bool)
		for _, j := range jobs {
			if importJobIsCurrent(j, activeConfigHash) {
				hasCurrentImport[j.IdempotencyKey] = true
			}
		}
		type replaceKey struct {
			idem string
			gen  int64
		}
		replaced := make(map[replaceKey]bool)
		for _, job := range jobs {
			if !isJobIncompatible(job, cfg, activeConfigHash, expectedSynthBudget) {
				continue
			}
			ref := job.TargetRevision
			failed := store.MakeTerminalJob(job, "failed", "failed", "unsupported", &ref, nil)
			failed.OccurredAtUS = nowUS
			failed.UpdatedSeq = tx.Seq()
			if err := tx.UpsertJob(failed); err != nil {
				return err
			}
			evicted++

			rk := replaceKey{idem: job.IdempotencyKey, gen: job.TargetGeneration}
			if job.Kind == JobKindSessionImport && !hasCurrentImport[job.IdempotencyKey] && !replaced[rk] {
				replaced[rk] = true
				rep := job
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
				rep.UpdatedSeq = tx.Seq()
				if err := tx.UpsertJob(rep); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return evicted, err
}

func isJobIncompatible(job store.Job, cfg config.Config, activeConfigHash [32]byte, expectedSynthBudget string) bool {
	switch job.Kind {
	case JobKindSessionImport:
		return !importJobIsCurrent(job, activeConfigHash)
	case JobKindSessionSegmentation:
		return job.State == "queued" &&
			(job.ConfigHash != activeConfigHash || (job.ModelID != nil && *job.ModelID != cfg.Llm.Model))
	case JobKindSemanticSynthesis:
		return isLegacySynthesisTarget(job) ||
			job.ConfigHash != activeConfigHash ||
			job.AlgorithmRevision != JobKindSemanticSynthesis ||
			job.ModelID == nil || *job.ModelID != cfg.Llm.Model ||
			(expectedSynthBudget != "" && job.BudgetJSON != expectedSynthBudget)
	default:
		return job.State == "queued" && job.ConfigHash != activeConfigHash
	}
}

func importJobIsCurrent(job store.Job, activeConfigHash [32]byte) bool {
	return job.Kind == JobKindSessionImport &&
		(job.AlgorithmRevision == importer.SessionImportAlgoRev || job.AlgorithmRevision == importer.JobKindSessionImport) &&
		job.ModelID == nil && job.ConfigHash == activeConfigHash
}

func enqueueJobsTx(tx *store.Tx, jobs []store.Job, nowUS int64) error {
	for _, job := range jobs {
		if err := supersedeOlderQueuedTx(tx, job, nowUS); err != nil {
			return err
		}
		job.UpdatedSeq = tx.Seq()
		if err := tx.UpsertJob(job); err != nil {
			return err
		}
	}
	return nil
}

func supersedeOlderQueuedTx(tx *store.Tx, current store.Job, nowUS int64) error {
	staleTerm := store.EncodeTerminalAudit("failed", "stale_generation", nil)
	return sqlite.Exec(tx.Conn(), `
		UPDATE jobs
		SET state = 'failed', lease_until_us = NULL, backoff_until_us = NULL,
		    terminal_json = ?, occurred_at_us = ?, updated_seq = ?
		WHERE kind = ? AND idempotency_key = ? AND target_generation < ? AND state = 'queued'
	`, staleTerm, nowUS, tx.Seq(), current.Kind, current.IdempotencyKey, current.TargetGeneration)
}

func (s *Scheduler) transitionJob(
	ctx context.Context,
	job store.Job,
	mutate func(tx *store.Tx, live store.Job) (store.Job, bool, error),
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
		if (live.State != "leased" && live.State != "queued") ||
			(job.Attempt > 0 && live.Attempt != job.Attempt) ||
			(job.TargetGeneration > 0 && live.TargetGeneration != job.TargetGeneration) ||
			(job.State != "" && live.State != job.State) ||
			(job.State == "leased" && !equalOptionalInt64(live.LeaseUntilUS, job.LeaseUntilUS)) {
			return nil
		}
		next, ok, err := mutate(tx, *live)
		if err != nil || !ok {
			return err
		}
		next.UpdatedSeq = tx.Seq()
		return tx.UpsertJob(next)
	})
}

func (s *Scheduler) withAdmissionLock(needsModel bool, fn func() error) error {
	if !needsModel {
		return fn()
	}
	if locker, ok := s.quota.(admissionLocker); ok && locker != nil {
		return locker.WithAdmissionLock(fn)
	}
	s.localAdmissionMu.Lock()
	defer s.localAdmissionMu.Unlock()
	return fn()
}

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
	llmJob := IsSynthesisLLMJobKind(selected.Kind)
	needsModel := llmJob && (selected.Kind != JobKindSessionSegmentation || selected.ModelID != nil)

	var claimed *store.Job
	err := s.withAdmissionLock(needsModel, func() error {
		return s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
			live, err := tx.GetJob(selected.JobID)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return nil
				}
				return err
			}
			if live.State != "queued" || live.TargetGeneration != selected.TargetGeneration {
				return nil
			}
			superseded, err := queryExists(tx.Conn(),
				`SELECT 1 FROM jobs WHERE kind = ? AND idempotency_key = ? AND target_generation > ? LIMIT 1`,
				live.Kind, live.IdempotencyKey, live.TargetGeneration)
			if err != nil {
				return err
			}
			targetOK := !superseded
			if targetOK {
				if targetOK, err = s.jobTargetIsCurrentInReader(tx.ReadTx, *live, cfg, activeConfigHash); err != nil {
					return err
				}
			}
			if !targetOK {
				ref := live.TargetRevision
				stale := store.MakeTerminalJob(*live, "failed", "failed", "stale_generation", &ref, nil)
				stale.OccurredAtUS = nowUS
				stale.UpdatedSeq = tx.Seq()
				return tx.UpsertJob(stale)
			}

			forcedFallback := false
			if live.Kind == JobKindSessionSegmentation {
				if buf, bErr := segment.DeriveSessionBuffer(tx.ReadTx, live.TargetRevision, cfg.Segmentation); bErr == nil && buf != nil {
					forcedFallback = segment.ForcesDeterministicFallback(buf, cfg.Segmentation)
				}
			}
			if idle != nil && llmJob {
				if live.Kind == JobKindSessionSegmentation {
					if !cfg.Dreaming.IdleEnabled && !forcedFallback {
						return nil
					}
				} else if !idle.JobReady(*live, cfg.Dreaming, nowUS) {
					return nil
				}
			}
			if (llmJob && live.BackoffUntilUS != nil && *live.BackoffUntilUS > nowUS) || (needsModel && !cfg.Llm.Enabled && !forcedFallback) {
				return nil
			}
			if needsModel && live.Attempt >= MaxLLMAttempts && !forcedFallback {
				ref := live.TargetRevision
				term := store.MakeTerminalJob(*live, "failed", "failed", "unsupported", &ref, nil)
				term.OccurredAtUS = nowUS
				term.UpdatedSeq = tx.Seq()
				return tx.UpsertJob(term)
			}

			budget, err := llm.DecodeJobBudget(live.BudgetJSON)
			if err != nil {
				return ErrStoreCorrupt
			}
			if needsModel && !forcedFallback {
				total, hasInFlight, err := tx.ReadDailyLLMUsage(ctx, nowUS, live.JobID)
				if err != nil {
					return err
				}
				if s.quota != nil {
					total = llm.AddUsage(total, s.quota.InteractiveUsage(nowUS))
				}
				if !llm.QuotaAllowsAdditional(cfg.Llm, total, llm.ClaimReservation(budget)) {
					if hasInFlight {
						return nil
					}
					midnight := llm.NextUTCMidnightUS(nowUS)
					waiting := *live
					waiting.BackoffUntilUS = &midnight
					waiting.UpdatedSeq = tx.Seq()
					return tx.UpsertJob(waiting)
				}
			}

			leaseMs := budget.MaxWallTimeMs
			if leaseMs == 0 || (!llmJob && leaseMs > NonLLMMaxLeaseMs) {
				leaseMs = NonLLMMaxLeaseMs
			}
			leaseUntilUS := satAddI64(nowUS, satMulI64(int64(min(leaseMs, uint64(math.MaxInt64/1_000))), 1_000))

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
			if err := supersedeOlderQueuedTx(tx, leased, nowUS); err != nil {
				return err
			}
			claimed = &leased
			return nil
		})
	})
	return claimed, err
}

func (s *Scheduler) FinishJob(ctx context.Context, job store.Job, outcome, reason string, backoffUntilUS *int64, nowUS int64) error {
	ref := job.TargetRevision
	return s.finishJobWithRef(ctx, job, outcome, reason, &ref, backoffUntilUS, nowUS)
}

func (s *Scheduler) finishJobWithRef(
	ctx context.Context,
	job store.Job,
	outcome, reason string,
	resultRef *string,
	backoffUntilUS *int64,
	nowUS int64,
) error {
	state := "failed"
	if outcome == "succeeded" {
		state = "succeeded"
	}
	return s.transitionJob(ctx, job, func(_ *store.Tx, live store.Job) (store.Job, bool, error) {
		term := store.MakeTerminalJob(live, state, outcome, reason, resultRef, backoffUntilUS)
		term.OccurredAtUS = nowUS
		return term, true, nil
	})
}

func (s *Scheduler) jobTargetIsCurrentInReader(
	rx *store.ReadTx,
	job store.Job,
	cfg config.Config,
	activeConfigHash [32]byte,
) (bool, error) {
	if job.ConfigHash != activeConfigHash {
		return false, nil
	}
	switch job.Kind {
	case JobKindSemanticSynthesis:
		if isLegacySynthesisTarget(job) {
			return false, nil
		}
		raw, err := sqlite.QueryOne(rx.Conn(), `SELECT payload_json FROM work_episodes WHERE revision_id = ? AND is_current = 1`,
			func(stmt *sqlite3.Stmt) (string, error) { return stmt.ColumnText(0), nil }, job.TargetRevision)
		if err != nil {
			if errors.Is(err, sqlite.ErrNotFound) {
				return false, nil
			}
			return false, err
		}
		var ep model.WorkEpisode
		if json.Unmarshal([]byte(raw), &ep) != nil {
			return false, nil
		}
		if _, ok := synthesis.SynthesisTrigger(ep); !ok ||
			job.TargetWatermark != int64(ep.SourceWatermark) ||
			job.TargetGeneration != int64(ep.RevisionGeneration) {
			return false, nil
		}
		blocked, err := isEpisodeBlocked(rx.Context(), rx, ep, nil, nil, nil, nil, nil)
		return !blocked && err == nil, err

	case JobKindProcedureDistillation:
		if job.AlgorithmRevision != distill.Kind {
			return false, nil
		}
		if blocked, err := store.IsRepositoryBlocked(rx, job.TargetRevision); err != nil || blocked {
			return false, err
		}
		repoID, refs, ok, err := distill.TargetRepositoryAndRefs(rx, job)
		if err != nil || !ok {
			return false, err
		}
		blocked, err := isScopeOrSourceRefsBlocked(rx.Context(), rx, []string{repoID.String()}, nil, nil, refs, nil, nil)
		return !blocked && err == nil, err

	case JobKindDeepDream:
		if job.AlgorithmRevision != dream.Kind {
			return false, nil
		}
		if _, err := model.ParseRepositoryID(job.TargetRevision); err != nil {
			return false, nil
		}
		if blocked, err := store.IsRepositoryBlocked(rx, job.TargetRevision); err != nil || blocked {
			return false, err
		}
		if s.dream != nil {
			return dream.IsCurrentTx(rx, job)
		}
		return true, nil

	case JobKindSessionSegmentation:
		return segment.JobTargetIsCurrent(rx, job, cfg.Segmentation, activeConfigHash)
	case JobKindQuiescedBackup:
		return job.TargetRevision == job.JobID && job.AlgorithmRevision == BackupAlgorithmRevision, nil
	case JobKindQuiescedBackupVer:
		return job.TargetRevision != "" && job.AlgorithmRevision == BackupAlgorithmRevision, nil
	default:
		return true, nil
	}
}

func isFailedNonSynthesisLLMJobEligible(job store.Job, cfg config.Config, activeConfigHash [32]byte) bool {
	if !cfg.Llm.Enabled || job.State != "failed" || job.Attempt >= MaxLLMAttempts || job.ConfigHash != activeConfigHash {
		return false
	}
	if job.ModelID != nil && *job.ModelID != cfg.Llm.Model {
		return false
	}
	switch job.Kind {
	case JobKindSessionSegmentation:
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
	return ok && (audit.Reason == "source_unavailable" || audit.Reason == "budget_exhausted")
}

func isFailedLLMJobRetryableForWake(job store.Job, cfg config.Config, activeConfigHash [32]byte) bool {
	if cfg.Dreaming.MaxLlmTasksPerRun == 0 && !dream.IsManualJob(job) {
		return false
	}
	if job.Kind == JobKindSemanticSynthesis {
		if !cfg.Llm.Enabled || job.State != "failed" || job.ConfigHash != activeConfigHash ||
			(job.ModelID != nil && *job.ModelID != cfg.Llm.Model) {
			return false
		}
		audit, ok := store.DecodeTerminalAudit(job.TerminalJSON)
		if !ok {
			return false
		}
		return ((audit.Reason == "source_unavailable" || audit.Reason == "budget_exhausted") && job.Attempt < MaxLLMAttempts) ||
			(audit.Reason == "unsupported" && job.Attempt <= synthesis.MaxSchemaRetryAttempts)
	}
	return isFailedNonSynthesisLLMJobEligible(job, cfg, activeConfigHash)
}

var nonSynthesisLLMRetryKinds = [...]string{
	JobKindSessionSegmentation, JobKindProcedureDistillation, JobKindDeepDream,
}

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
			if kind == JobKindProcedureDistillation && cfg.Dreaming.ProcedureDistillationMode == config.ProcedureDistillationOff {
				continue
			}
			candidates, err := sqlite.QueryAll(tx.Conn(), `
				SELECT j.job_id, j.idempotency_key, j.kind, j.target_revision, j.target_watermark, j.target_generation,
				       j.algorithm_revision, j.model_id, j.priority, j.state, j.attempt, j.lease_until_us, j.backoff_until_us,
				       j.config_hash, j.budget_json, j.terminal_json, j.occurred_at_us, j.updated_seq
				FROM jobs j
				WHERE j.kind = ? AND j.state = 'failed' AND j.config_hash = ? AND j.attempt < ?
				  AND j.backoff_until_us IS NOT NULL AND j.backoff_until_us <= ?
				  AND NOT EXISTS (
				    SELECT 1 FROM jobs j2
				    WHERE j2.kind = j.kind AND j2.idempotency_key = j.idempotency_key
				      AND (j2.target_generation > j.target_generation
				        OR (j2.target_generation = j.target_generation AND j2.job_id <> j.job_id AND j2.state IN ('queued','leased','succeeded')))
				  )
				ORDER BY j.priority ASC, j.backoff_until_us ASC, j.job_id ASC
			`, func(stmt *sqlite3.Stmt) (store.Job, error) { return store.ScanJob(stmt), nil },
				kind, activeConfigHash[:], MaxLLMAttempts, nowUS)
			if err != nil {
				return err
			}
			n := 0
			for _, j := range candidates {
				if n >= perKindLimit {
					break
				}
				if !isFailedNonSynthesisLLMJobEligible(j, cfg, activeConfigHash) {
					continue
				}
				if kind == JobKindProcedureDistillation || kind == JobKindDeepDream {
					if busy, err := queryExists(tx.Conn(),
						`SELECT 1 FROM jobs WHERE kind = ? AND target_revision = ? AND state IN ('queued','leased') LIMIT 1`,
						kind, j.TargetRevision); err != nil || busy {
						if err != nil {
							return err
						}
						continue
					}
				}
				j.State = "queued"
				j.Attempt++
				j.BackoffUntilUS = nil
				j.LeaseUntilUS = nil
				j.TerminalJSON = nil
				j.OccurredAtUS = nowUS
				j.UpdatedSeq = tx.Seq()
				if err := tx.UpsertJob(j); err != nil {
					return err
				}
				n++
				requeued++
			}
		}
		return nil
	})
	return requeued, err
}

func appendNullText(dst *[]string, stmt *sqlite3.Stmt, col int) {
	if v := sqlite.ScanNullText(stmt, col); v != nil && *v != "" {
		*dst = append(*dst, *v)
	}
}

func isEpisodeBlocked(
	ctx context.Context,
	rx *store.ReadTx,
	ep model.WorkEpisode,
	extraRefs, repos, wts, tasks, sourceInsts []string,
) (bool, error) {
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
		if err := sqlite.ForEach(rx.Conn(),
			`SELECT repository_id, worktree_id, task_id FROM work_episodes WHERE episode_id = ? AND boundary_status = 'workstream'`,
			func(stmt *sqlite3.Stmt) error {
				appendNullText(&repos, stmt, 0)
				appendNullText(&wts, stmt, 1)
				appendNullText(&tasks, stmt, 2)
				return nil
			}, ep.WorkstreamID.String(),
		); err != nil {
			return false, err
		}
	}
	refs := make([]string, 0, len(ep.SourceObservationRefs)+len(extraRefs))
	for _, id := range ep.SourceObservationRefs {
		refs = append(refs, id.String())
	}
	refs = append(refs, extraRefs...)
	return isScopeOrSourceRefsBlocked(ctx, rx, repos, wts, tasks, refs, sourceInsts, ep.SessionIDs)
}

func isScopeOrSourceRefsBlocked(
	ctx context.Context,
	rx *store.ReadTx,
	repos, wts, tasks, refs, sourceInsts, sessionIDs []string,
) (bool, error) {
	if len(refs) > 0 || len(sourceInsts) > 0 || len(sessionIDs) > 0 {
		srcScope, err := store.InspectSourceRefsScope(rx, refs, store.SourceRefsScopeOpts{
			ExtraSourceInstanceIDs: sourceInsts,
			ExtraSessionIDs:        sessionIDs,
		})
		if err != nil || srcScope.Blocked {
			return srcScope != nil && srcScope.Blocked, err
		}
		repos = append(repos, srcScope.Repos...)
		wts = append(wts, srcScope.Worktrees...)
		tasks = append(tasks, srcScope.Tasks...)
	}
	if len(repos) == 0 && len(wts) == 0 && len(tasks) == 0 {
		return false, nil
	}
	cl, err := search.ResolveScopeClosure(ctx, rx, repos, wts, tasks)
	if err != nil || cl.InvalidRepo {
		return cl.InvalidRepo, err
	}
	if len(cl.AllRepos) == 0 {
		return false, nil
	}
	allRepos := make([]string, 0, len(cl.AllRepos))
	for rid := range cl.AllRepos {
		allRepos = append(allRepos, rid.String())
	}
	return store.AnyRepositoryBlocked(rx, allRepos)
}

func queryExists(conn *sqlite3.Conn, q string, args ...any) (bool, error) {
	_, err := sqlite.QueryOne(conn, q, func(*sqlite3.Stmt) (struct{}, error) { return struct{}{}, nil }, args...)
	if errors.Is(err, sqlite.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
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
	if a > 0 && b > 0 && a > math.MaxInt64/b {
		return math.MaxInt64
	}
	return a * b
}
