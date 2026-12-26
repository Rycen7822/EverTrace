package scheduler

import (
	"cmp"
	"slices"

	"evertrace/internal/dream"
	"evertrace/internal/llm"
	"evertrace/internal/store"
)

// IsRetiredJobKind reports whether kind is an explicitly retired legacy job kind
// that MUST never execute and MUST be evicted as failed/unsupported.
func IsRetiredJobKind(kind string) bool {
	return kind == JobKindRetiredPhaseRefinement || kind == JobKindRetiredProcedureReview
}

// IsExecutableJobKind reports whether kind belongs to the active 5-lane
// scheduler executable set (retired phase_refinement_v1 and procedure_review_v1
// are excluded).
func IsExecutableJobKind(kind string) bool {
	_, ok := JobLane(kind)
	return ok
}

// JobLane maps an active executable job kind to its priority lane.
func JobLane(kind string) (Lane, bool) {
	switch kind {
	case JobKindSupportClosure,
		JobKindCaptureReconciliation,
		JobKindCaptureArtifact,
		JobKindCoreAutomatic:
		return LaneCritical, true

	case JobKindObjectsProjection,
		JobKindPhysicalNormalization,
		JobKindProcedurePromotion,
		JobKindProcedureUsage:
		return LaneDeterministic, true

	case JobKindSessionImport:
		return LaneImport, true

	case JobKindSemanticSynthesis,
		JobKindDeepDream,
		JobKindAssetExtraction,
		JobKindProcedureDistillation,
		JobKindSessionSegmentation:
		return LaneSynthesis, true

	case JobKindCapabilityInventory,
		JobKindQuiescedBackup,
		JobKindQuiescedBackupVer,
		JobKindRepoScopePurge:
		return LaneMaintenance, true

	default:
		return 0, false
	}
}

// IsSynthesisLLMJobKind reports whether kind is one of the 5 active LLM job kinds.
func IsSynthesisLLMJobKind(kind string) bool {
	return llm.IsLLMJobKind(kind)
}

// IsParallelSynthesisJob reports whether job may execute concurrently inside the
// 4-concurrency LLM sliding-window pool.
// Only semantic_synthesis_v1 and asset_extraction_v1 run in parallel;
// session_episode_segmentation_v1, procedure_distillation_v1, and deep_dream_v1
// are strictly serial and ordered before parallel synthesis jobs.
func IsParallelSynthesisJob(job store.Job) bool {
	return job.Kind == JobKindSemanticSynthesis || job.Kind == JobKindAssetExtraction
}

// IsCaptureJob reports whether kind is a capture normalization/reconciliation job.
func IsCaptureJob(kind string) bool {
	return kind == JobKindPhysicalNormalization || kind == JobKindCaptureReconciliation
}

// AllowedUnderBackpressure reports whether a job may run when optional work is
// paused (!optionalAllowed: spool pressure, gap markers, quarantine, or ordinary backlog).
func AllowedUnderBackpressure(lane Lane, kind string) bool {
	if lane == LaneCritical {
		return true
	}
	switch kind {
	case JobKindObjectsProjection, JobKindQuiescedBackup, JobKindQuiescedBackupVer:
		return true
	default:
		return false
	}
}

type jobDedupKey struct {
	kind           string
	idempotencyKey string
}

// SelectJobs implements EverTrace's 5-lane job selector with:
//   - Active job kind filtering (retired phase_refinement_v1 & procedure_review_v1 excluded)
//   - LLM backoff filtering (backoff_until_us <= nowUS)
//   - (kind, idempotency_key) deduplication keeping highest target_generation
//     (duplicate queued jobs at the SAME generation => ErrStoreCorrupt)
//   - Backpressure filtering (!optionalAllowed keeps Critical + objects_projection + backups)
//   - Priority ordering: (lane ASC, priority ASC, synthesis target_watermark DESC,
//     idempotency_key ASC, job_id ASC)
//   - Per-lane cap (PerLaneLimit = 8) & total cap (TotalLimit = 32)
//   - Anti-starvation round-robin across LaneSynthesis kinds
//   - Serial-before-parallel partition within LaneSynthesis
func SelectJobs(
	jobs []store.Job,
	capture CaptureAdmissionState,
	ordinaryPending bool,
	nowUS int64,
) ([]ScheduledJob, error) {
	optionalAllowed := capture == CaptureNormal && !ordinaryPending

	maxGen := make(map[jobDedupKey]int64, len(jobs))
	for _, job := range jobs {
		if !IsExecutableJobKind(job.Kind) {
			continue
		}
		key := jobDedupKey{kind: job.Kind, idempotencyKey: job.IdempotencyKey}
		if prev, exists := maxGen[key]; !exists || job.TargetGeneration > prev {
			maxGen[key] = job.TargetGeneration
		}
	}

	active := make(map[jobDedupKey]store.Job, len(jobs))
	for _, job := range jobs {
		if job.State != "queued" {
			continue
		}
		if !IsExecutableJobKind(job.Kind) {
			continue
		}
		key := jobDedupKey{kind: job.Kind, idempotencyKey: job.IdempotencyKey}
		if mg, exists := maxGen[key]; exists && job.TargetGeneration < mg {
			continue
		}
		if (IsSynthesisLLMJobKind(job.Kind) || job.Kind == JobKindCapabilityInventory) &&
			job.BackoffUntilUS != nil && *job.BackoffUntilUS > nowUS {
			continue
		}
		if existing, exists := active[key]; exists {
			if existing.TargetGeneration == job.TargetGeneration {
				return nil, ErrStoreCorrupt
			}
			if existing.TargetGeneration > job.TargetGeneration {
				continue
			}
		}
		active[key] = job
	}

	candidates := make([]ScheduledJob, 0, len(active))
	for _, job := range active {
		lane, ok := JobLane(job.Kind)
		if !ok {
			continue
		}
		if !optionalAllowed && !AllowedUnderBackpressure(lane, job.Kind) {
			continue
		}
		candidates = append(candidates, ScheduledJob{Lane: lane, Job: job})
	}

	slices.SortFunc(candidates, func(left, right ScheduledJob) int {
		if c := cmp.Compare(left.Lane, right.Lane); c != 0 {
			return c
		}
		if c := cmp.Compare(left.Job.Priority, right.Job.Priority); c != 0 {
			return c
		}
		if left.Job.Kind == JobKindSemanticSynthesis && right.Job.Kind == JobKindSemanticSynthesis {
			if c := cmp.Compare(right.Job.TargetWatermark, left.Job.TargetWatermark); c != 0 {
				return c
			}
		}
		if c := cmp.Compare(left.Job.IdempotencyKey, right.Job.IdempotencyKey); c != 0 {
			return c
		}
		return cmp.Compare(left.Job.JobID, right.Job.JobID)
	})

	type synthBucket struct {
		kind  string
		queue []ScheduledJob
	}
	var (
		laneCounts      [5]int
		selected        = make([]ScheduledJob, 0, min(len(candidates), TotalLimit))
		synthesisBucket = make([]synthBucket, 0, 5)
	)

	for _, cand := range candidates {
		if cand.Lane == LaneSynthesis {
			found := false
			for i := range synthesisBucket {
				if synthesisBucket[i].kind == cand.Job.Kind {
					synthesisBucket[i].queue = append(synthesisBucket[i].queue, cand)
					found = true
					break
				}
			}
			if !found {
				synthesisBucket = append(synthesisBucket, synthBucket{
					kind:  cand.Job.Kind,
					queue: []ScheduledJob{cand},
				})
			}
			continue
		}
		if laneCounts[cand.Lane] >= PerLaneLimit {
			continue
		}
		laneCounts[cand.Lane]++
		selected = append(selected, cand)
		if len(selected) >= TotalLimit {
			break
		}
	}

	// Round-robin across synthesis kinds so a large backlog of semantic_synthesis_v1
	// never starves asset_extraction_v1, deep_dream_v1, procedure_distillation_v1,
	// or session_episode_segmentation_v1.
	synthesisSelected := make([]ScheduledJob, 0, PerLaneLimit)
	for len(synthesisSelected) < PerLaneLimit && len(selected)+len(synthesisSelected) < TotalLimit {
		progressed := false
		for i := range synthesisBucket {
			if len(synthesisSelected) >= PerLaneLimit || len(selected)+len(synthesisSelected) >= TotalLimit {
				break
			}
			if len(synthesisBucket[i].queue) == 0 {
				continue
			}
			synthesisSelected = append(synthesisSelected, synthesisBucket[i].queue[0])
			synthesisBucket[i].queue = synthesisBucket[i].queue[1:]
			progressed = true
		}
		if !progressed {
			break
		}
	}

	// Partition synthesis jobs: serial kinds first, parallel kinds second.
	serial := make([]ScheduledJob, 0, len(synthesisSelected))
	parallel := make([]ScheduledJob, 0, len(synthesisSelected))
	for _, cand := range synthesisSelected {
		if IsParallelSynthesisJob(cand.Job) {
			parallel = append(parallel, cand)
		} else {
			serial = append(serial, cand)
		}
	}
	selected = append(selected, serial...)
	selected = append(selected, parallel...)
	return selected, nil
}

// FilterSynthesisForCooldown strips background LaneSynthesis jobs when the LLM
// circuit breaker is open, while preserving manual deep_dream_v1 triggers.
func FilterSynthesisForCooldown(selected []ScheduledJob, cooldownActive bool) []ScheduledJob {
	if !cooldownActive || len(selected) == 0 {
		return selected
	}
	out := make([]ScheduledJob, 0, len(selected))
	for _, item := range selected {
		if item.Lane == LaneSynthesis && !dream.IsManualJob(item.Job) {
			continue
		}
		out = append(out, item)
	}
	return out
}
