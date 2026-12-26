package distill

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/memory/llm"
	"evertrace/memory/pipeline/extract"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
)

func JobBudget(cfg config.LlmConfig, maxWallTime time.Duration) (llm.JobBudget, error) {
	budget, err := llm.BuildLLMJobBudget(
		cfg, maxWallTime, MaxBatchDigests, MaxJobBytes, MaxInputTokens, MaxOutputTokens, MaxCalls,
	)
	if err != nil {
		return llm.JobBudget{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return budget, nil
}

func IdempotencyKey(repoID model.RepositoryID, watermark uint64) string {
	return Kind + ":" + repoID.String() + ":" + strconv.FormatUint(watermark, 10)
}

func repoLastSucceededWatermark(r store.Reader, repoKey string, cfgHash [32]byte) (uint64, error) {
	v, err := sqlite.QuerySingleInt64(r.Conn(), `
		SELECT COALESCE(MAX(target_watermark), 0)
		FROM jobs
		WHERE kind = ? AND config_hash = ? AND target_revision = ? AND state = 'succeeded'
	`, Kind, cfgHash[:], repoKey)
	if err != nil {
		return 0, err
	}
	if v < 0 {
		return 0, nil
	}
	return uint64(v), nil
}

func repoHasActiveJob(r store.Reader, repoKey string, cfgHash [32]byte) (bool, error) {
	n, err := sqlite.QuerySingleInt64(r.Conn(), `
		SELECT EXISTS (
			SELECT 1 FROM jobs
			WHERE kind = ? AND config_hash = ? AND target_revision = ? AND state IN ('queued', 'leased')
		)
	`, Kind, cfgHash[:], repoKey)
	return n != 0, err
}

func loadCoveredDistillKeys(r store.Reader, cfgHash [32]byte) (map[string]struct{}, error) {
	out := make(map[string]struct{})
	err := sqlite.ForEach(r.Conn(), `SELECT idempotency_key FROM jobs WHERE kind = ? AND config_hash = ?`,
		func(stmt *sqlite3.Stmt) error {
			out[stmt.ColumnText(0)] = struct{}{}
			return nil
		}, Kind, cfgHash[:])
	return out, err
}

func PlanJobsTx(
	r store.Reader,
	cfg config.Config,
	effectiveConfigHash [32]byte,
	maxWallTime time.Duration,
	limit int,
	nowUS int64,
) ([]store.Job, error) {
	mode := cfg.Dreaming.ProcedureDistillationMode
	if limit <= 0 || !cfg.Llm.Enabled || mode == config.ProcedureDistillationOff {
		return nil, nil
	}
	budget, err := JobBudget(cfg.Llm, maxWallTime)
	if err != nil {
		return nil, nil
	}
	budgetBytes, err := json.Marshal(budget)
	if err != nil {
		return nil, err
	}
	budgetJSON := string(budgetBytes)

	byRepo, err := CollectRepoDigests(r)
	if err != nil {
		return nil, err
	}
	if len(byRepo) == 0 {
		return nil, nil
	}
	covered, err := loadCoveredDistillKeys(r, effectiveConfigHash)
	if err != nil {
		return nil, err
	}

	repoIDs := make([]model.RepositoryID, 0, len(byRepo))
	for repoID := range byRepo {
		repoIDs = append(repoIDs, repoID)
	}
	slices.Sort(repoIDs)

	modelID := cfg.Llm.Model
	planned := make([]store.Job, 0, min(limit, len(repoIDs)))
	for _, repoID := range repoIDs {
		blocked, err := extract.IsRepositoryBlocked(r, repoID)
		if err != nil {
			return nil, err
		}
		if blocked {
			continue
		}
		entries := byRepo[repoID]
		repoKey := repoID.String()

		active, err := repoHasActiveJob(r, repoKey, effectiveConfigHash)
		if err != nil {
			return nil, err
		}
		if active {
			continue
		}
		lastWM, err := repoLastSucceededWatermark(r, repoKey, effectiveConfigHash)
		if err != nil {
			return nil, err
		}
		newItems := make([]RepoDigestEntry, 0, MaxBatchDigests)
		for _, entry := range entries {
			if entry.Seq > lastWM {
				newItems = append(newItems, entry)
				if len(newItems) >= MaxBatchDigests {
					break
				}
			}
		}
		if len(newItems) == 0 {
			continue
		}

		existingProcs, err := CollectExistingProcedures(r, repoID, false)
		if err != nil {
			return nil, err
		}
		hasExisting := len(existingProcs) > 0

		var eligible bool
		if hasExisting {
			eligible = len(newItems) >= MinNewDigestsIncremental
		} else if mode == config.ProcedureDistillationSeededOnly {
			eligible = false
		} else {
			successCount := 0
			for _, e := range newItems {
				if !e.IsFailureOnly {
					successCount++
				}
			}
			eligible = len(newItems) >= MinNewDigestsInitial && successCount >= MinSuccessDigestsInitial
		}
		if !eligible {
			continue
		}

		batchWM := max(newItems[len(newItems)-1].Seq, 1)
		key := IdempotencyKey(repoID, batchWM)
		if _, exists := covered[key]; exists {
			continue
		}
		covered[key] = struct{}{}
		mCopy := modelID
		planned = append(planned, store.Job{
			JobID:             model.NewJobID().String(),
			IdempotencyKey:    key,
			Kind:              Kind,
			TargetRevision:    repoKey,
			TargetWatermark:   int64(batchWM),
			TargetGeneration:  1,
			AlgorithmRevision: Kind,
			ModelID:           &mCopy,
			Priority:          Priority,
			State:             "queued",
			Attempt:           1,
			ConfigHash:        effectiveConfigHash,
			BudgetJSON:        budgetJSON,
			OccurredAtUS:      nowUS,
		})
		if len(planned) >= limit {
			break
		}
	}
	return planned, nil
}

func selectBatchAndHistory(r store.Reader, job store.Job) (model.RepositoryID, []RepoDigestEntry, []RepoDigestEntry, bool, error) {
	repoID, err := model.ParseRepositoryID(job.TargetRevision)
	if err != nil {
		return "", nil, nil, false, nil
	}
	blocked, err := extract.IsRepositoryBlocked(r, repoID)
	if err != nil {
		return "", nil, nil, false, err
	}
	if blocked {
		return "", nil, nil, false, nil
	}
	byRepo, err := CollectRepoDigests(r, repoID)
	if err != nil {
		return "", nil, nil, false, err
	}
	entries := byRepo[repoID]
	if len(entries) == 0 {
		return "", nil, nil, false, nil
	}
	targetWM := uint64(max(job.TargetWatermark, 0))
	prevWM, err := repoLastSucceededWatermark(r, job.TargetRevision, job.ConfigHash)
	if err != nil {
		return "", nil, nil, false, err
	}

	var newBatch, history []RepoDigestEntry
	for _, entry := range entries {
		if entry.Seq > targetWM {
			continue
		}
		if entry.Seq > prevWM {
			newBatch = append(newBatch, entry)
		} else {
			history = append(history, entry)
		}
	}
	if len(newBatch) == 0 {
		return "", nil, nil, false, nil
	}
	if len(newBatch) > MaxBatchDigests {
		newBatch = newBatch[:MaxBatchDigests]
	}
	existingProcs, err := CollectExistingProcedures(r, repoID, false)
	if err != nil {
		return "", nil, nil, false, err
	}
	if len(existingProcs) > 0 {
		if len(newBatch) < MinNewDigestsIncremental {
			return "", nil, nil, false, nil
		}
	} else {
		successCount := 0
		for _, e := range newBatch {
			if !e.IsFailureOnly {
				successCount++
			}
		}
		if len(newBatch) < MinNewDigestsInitial || successCount < MinSuccessDigestsInitial {
			return "", nil, nil, false, nil
		}
	}
	return repoID, newBatch, history, true, nil
}

func IsCurrentTx(r store.Reader, job store.Job) (bool, error) {
	if job.Kind != Kind || job.AlgorithmRevision != Kind {
		return false, nil
	}
	_, _, _, ok, err := selectBatchAndHistory(r, job)
	return ok, err
}

func TargetRepositoryAndRefs(r store.Reader, job store.Job) (model.RepositoryID, []string, bool, error) {
	repoID, newBatch, history, ok, err := selectBatchAndHistory(r, job)
	if err != nil || !ok {
		return "", nil, false, err
	}
	return repoID, collectSourceRefs(newBatch, history), true, nil
}

func collectSourceRefs(groups ...[]RepoDigestEntry) []string {
	set := make(map[string]struct{})
	for _, g := range groups {
		for _, entry := range g {
			for _, ref := range entry.Digest.SelectedDirectRefs {
				set[ref] = struct{}{}
			}
		}
	}
	return slices.Sorted(maps.Keys(set))
}

func pushUniqueCapped(list *codec.NonNilSlice[string], value string, capN int) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || len(*list) >= capN || slices.Contains(*list, trimmed) {
		return
	}
	*list = append(*list, trimmed)
}
