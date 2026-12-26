package scheduler

import (
	"cmp"
	"slices"

	"evertrace/memory/llm"
	"evertrace/memory/pipeline/dream"
	"evertrace/storage/store"
)

func IsExecutableJobKind(kind string) bool {
	_, ok := JobLane(kind)
	return ok
}

func JobLane(kind string) (Lane, bool) {
	switch kind {
	case JobKindCoreAutomatic:
		return LaneCritical, true
	case JobKindSessionImport:
		return LaneImport, true
	case JobKindSemanticSynthesis,
		JobKindDeepDream,
		JobKindProcedureDistillation,
		JobKindSessionSegmentation:
		return LaneSynthesis, true
	case JobKindQuiescedBackup,
		JobKindQuiescedBackupVer:
		return LaneMaintenance, true
	default:
		return 0, false
	}
}

func IsSynthesisLLMJobKind(kind string) bool {
	return llm.IsLLMJobKind(kind)
}

func IsParallelSynthesisJob(job store.Job) bool {
	return job.Kind == JobKindSemanticSynthesis
}

type jobDedupKey struct {
	kind           string
	idempotencyKey string
}

func SelectJobs(jobs []store.Job, nowUS int64) ([]ScheduledJob, error) {
	maxGen := make(map[jobDedupKey]int64, len(jobs))
	for _, job := range jobs {
		if !IsExecutableJobKind(job.Kind) {
			continue
		}
		key := jobDedupKey{kind: job.Kind, idempotencyKey: job.IdempotencyKey}
		if prev, ok := maxGen[key]; !ok || job.TargetGeneration > prev {
			maxGen[key] = job.TargetGeneration
		}
	}

	active := make(map[jobDedupKey]store.Job, len(jobs))
	for _, job := range jobs {
		if job.State != "queued" || !IsExecutableJobKind(job.Kind) {
			continue
		}
		key := jobDedupKey{kind: job.Kind, idempotencyKey: job.IdempotencyKey}
		if job.TargetGeneration < maxGen[key] {
			continue
		}
		if IsSynthesisLLMJobKind(job.Kind) && job.BackoffUntilUS != nil && *job.BackoffUntilUS > nowUS {
			continue
		}
		if existing, exists := active[key]; exists {
			if existing.TargetGeneration == job.TargetGeneration {
				return nil, ErrStoreCorrupt
			}
			continue
		}
		active[key] = job
	}

	candidates := make([]ScheduledJob, 0, len(active))
	for _, job := range active {
		if lane, ok := JobLane(job.Kind); ok {
			candidates = append(candidates, ScheduledJob{Lane: lane, Job: job})
		}
	}

	slices.SortFunc(candidates, func(a, b ScheduledJob) int {
		if c := cmp.Compare(a.Lane, b.Lane); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Job.Priority, b.Job.Priority); c != 0 {
			return c
		}
		if a.Job.Kind == JobKindSemanticSynthesis && b.Job.Kind == JobKindSemanticSynthesis {
			if c := cmp.Compare(b.Job.TargetWatermark, a.Job.TargetWatermark); c != 0 {
				return c
			}
		}
		if c := cmp.Compare(a.Job.IdempotencyKey, b.Job.IdempotencyKey); c != 0 {
			return c
		}
		return cmp.Compare(a.Job.JobID, b.Job.JobID)
	})

	var (
		laneCounts [4]int
		selected   = make([]ScheduledJob, 0, min(len(candidates), TotalLimit))
		synthOrder = make([]string, 0, 5)
		synthByKnd = make(map[string][]ScheduledJob, 5)
	)
	for _, cand := range candidates {
		if cand.Lane == LaneSynthesis {
			if _, ok := synthByKnd[cand.Job.Kind]; !ok {
				synthOrder = append(synthOrder, cand.Job.Kind)
			}
			synthByKnd[cand.Job.Kind] = append(synthByKnd[cand.Job.Kind], cand)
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

	var serial, parallel []ScheduledJob
	for len(serial)+len(parallel) < PerLaneLimit && len(selected)+len(serial)+len(parallel) < TotalLimit {
		progressed := false
		for _, k := range synthOrder {
			q := synthByKnd[k]
			if len(q) == 0 || len(serial)+len(parallel) >= PerLaneLimit || len(selected)+len(serial)+len(parallel) >= TotalLimit {
				continue
			}
			cand := q[0]
			synthByKnd[k] = q[1:]
			if IsParallelSynthesisJob(cand.Job) {
				parallel = append(parallel, cand)
			} else {
				serial = append(serial, cand)
			}
			progressed = true
		}
		if !progressed {
			break
		}
	}
	return append(append(selected, serial...), parallel...), nil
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
