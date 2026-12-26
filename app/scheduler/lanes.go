package scheduler

import (
	"cmp"
	"slices"

	"evertrace/memory/llm"
	"evertrace/memory/pipeline/dream"
	"evertrace/storage/store"
)

func IsRetiredJobKind(kind string) bool {
	return kind == JobKindRetiredPhaseRefinement || kind == JobKindRetiredProcedureReview
}

func IsExecutableJobKind(kind string) bool {
	_, ok := JobLane(kind)
	return ok
}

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

func IsSynthesisLLMJobKind(kind string) bool {
	return llm.IsLLMJobKind(kind)
}

func IsParallelSynthesisJob(job store.Job) bool {
	return job.Kind == JobKindSemanticSynthesis || job.Kind == JobKindAssetExtraction
}

func IsCaptureJob(kind string) bool {
	return kind == JobKindPhysicalNormalization || kind == JobKindCaptureReconciliation
}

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
