package ops

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/hosts/repo"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
)

type RepoAccessWorktree struct {
	WorktreeID       model.WorktreeID `json:"worktree_id"`
	WorktreeRevision uint32           `json:"worktree_revision"`
	Kind             string           `json:"kind"`
	Label            *string          `json:"label"`
	HasPath          bool             `json:"has_path"`
}

type RepoInventoryRef struct {
	JobID              model.JobID      `json:"job_id"`
	WorktreeID         model.WorktreeID `json:"worktree_id"`
	RepositoryRevision uint32           `json:"repository_revision"`
	RecordedAtUS       int64            `json:"recorded_at_us"`
}

type RepoAccessEntry struct {
	RepositoryID            model.RepositoryID   `json:"repository_id"`
	RepositoryRevision      uint32               `json:"repository_revision"`
	DisplayName             *string              `json:"display_name"`
	UserDisabled            bool                 `json:"user_disabled"`
	TrustRevoked            bool                 `json:"trust_revoked"`
	ReadAllowed             bool                 `json:"read_allowed"`
	Purged                  bool                 `json:"purged"`
	RevalidatedInventoryRef *model.JobID         `json:"revalidated_inventory_ref"`
	Worktrees               []RepoAccessWorktree `json:"worktrees"`
	LatestInventoryRefs     []RepoInventoryRef   `json:"latest_inventory_refs"`
	ActiveInventoryJobs     []model.JobID        `json:"active_inventory_jobs"`
}

type RepoAccessOverview struct {
	Frontier   uint64              `json:"frontier"`
	Items      []RepoAccessEntry   `json:"items"`
	NextCursor *model.RepositoryID `json:"next_cursor"`
}

type RepoAccessRequest struct {
	RequestID                  model.RequestID            `json:"request_id"`
	ExpectedFrontier           uint64                     `json:"expected_frontier"`
	RepositoryID               model.RepositoryID         `json:"repository_id"`
	ExpectedRepositoryRevision uint32                     `json:"expected_repository_revision"`
	Action                     ipc.RepositoryAccessAction `json:"action"`
	WorktreeID                 *model.WorktreeID          `json:"worktree_id"`
	InventoryRef               *model.JobID               `json:"inventory_ref"`
	Actor                      string                     `json:"-"`
}

func (s *Service) RepositoryAccessOverview(ctx context.Context, after *model.RepositoryID, limit int) (*RepoAccessOverview, error) {
	if limit <= 0 || limit > opsMaxPageLimit {
		return nil, model.NewError(model.ErrorInvalidInput, "limit must be in 1..64")
	}
	afterStr := ""
	if after != nil {
		if err := after.Validate(); err != nil {
			return nil, model.NewError(model.ErrorInvalidInput, "invalid after repository_id")
		}
		afterStr = after.String()
	}

	var (
		frontier uint64
		items    []RepoAccessEntry
		nextCur  *model.RepositoryID
	)
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		frontier = opsUint64(meta.SeqCounter)

		repos, hasMore, err := rx.ListRepositories(afterStr, limit)
		if err != nil {
			return err
		}

		items = make([]RepoAccessEntry, 0, len(repos))
		for _, r := range repos {
			repoID, parseErr := model.ParseRepositoryID(r.RepositoryID)
			if parseErr != nil {
				return store.ErrStoreCorrupt
			}
			purged, err := rx.IsRepositoryPurged(r.RepositoryID)
			if err != nil {
				return err
			}

			wts, _, err := rx.ListWorktrees(r.RepositoryID, "", 256)
			if err != nil {
				return err
			}
			activeWTs := make([]RepoAccessWorktree, 0, len(wts))
			for _, wt := range wts {
				if maintIsTerminalWorktreeLifecycle(wt.Lifecycle) {
					continue
				}
				wtID, wtErr := model.ParseWorktreeID(wt.WorktreeID)
				if wtErr != nil {
					continue
				}
				var label *string
				hasPath := wt.CurrentPath != nil && *wt.CurrentPath != ""
				if hasPath {
					label = opsPathBasename(*wt.CurrentPath)
				}
				activeWTs = append(activeWTs, RepoAccessWorktree{
					WorktreeID:       wtID,
					WorktreeRevision: uint32(max(wt.WorktreeRevision, 1)),
					Kind:             wt.Kind,
					Label:            label,
					HasPath:          hasPath,
				})
			}

			invs, err := rx.ListCapabilityInventories(r.RepositoryID, "", "", 8)
			if err != nil {
				return err
			}
			invRefs := make([]RepoInventoryRef, 0, len(invs))
			for _, inv := range invs {
				jid, jErr := model.ParseJobID(inv.JobID)
				wtID, wErr := model.ParseWorktreeID(inv.WorktreeID)
				if jErr != nil || wErr != nil {
					continue
				}
				invRefs = append(invRefs, RepoInventoryRef{
					JobID:              jid,
					WorktreeID:         wtID,
					RepositoryRevision: uint32(max(inv.RepositoryRevision, 1)),
					RecordedAtUS:       inv.RecordedAtUS,
				})
			}

			activeJobStrs, err := opsQueryStrings(rx.Conn(), `
				SELECT job_id FROM jobs
				WHERE kind = ? AND state IN ('queued', 'leased') AND substr(target_revision, 1, ?) = ?
				ORDER BY updated_seq DESC, job_id DESC
			`, opsJobKindCapabilityInventory, len(r.RepositoryID)+1, r.RepositoryID+"@")
			if err != nil {
				return err
			}
			activeJobs := make([]model.JobID, 0, len(activeJobStrs))
			for _, js := range activeJobStrs {
				if jid, jErr := model.ParseJobID(js); jErr == nil {
					activeJobs = append(activeJobs, jid)
				}
			}

			var revalRef *model.JobID
			if r.RevalidatedInventoryID != nil {
				if jid, jErr := model.ParseJobID(*r.RevalidatedInventoryID); jErr == nil {
					revalRef = &jid
				}
			}
			inst := repo.RepositoryInstance{
				RepositoryID: repoID,
				UserDisabled: r.UserDisabled,
			}
			if r.TrustRevoked {
				inst.CapabilityState = &repo.RepositoryCapabilityState{TrustRevoked: true}
			}

			items = append(items, RepoAccessEntry{
				RepositoryID:            repoID,
				RepositoryRevision:      uint32(max(r.RepositoryRevision, 1)),
				DisplayName:             opsPathBasename(r.CurrentPath),
				UserDisabled:            r.UserDisabled,
				TrustRevoked:            r.TrustRevoked,
				ReadAllowed:             repo.RepositoryReadGate(inst, purged),
				Purged:                  purged,
				RevalidatedInventoryRef: revalRef,
				Worktrees:               activeWTs,
				LatestInventoryRefs:     invRefs,
				ActiveInventoryJobs:     activeJobs,
			})
		}

		if hasMore && len(items) > 0 {
			lastID := items[len(items)-1].RepositoryID
			nextCur = &lastID
		}
		return nil
	})
	if err != nil {
		return nil, opsMapStoreErr(err)
	}
	return &RepoAccessOverview{
		Frontier:   frontier,
		Items:      items,
		NextCursor: nextCur,
	}, nil
}

func (s *Service) SetRepositoryAccess(ctx context.Context, req RepoAccessRequest) (*ipc.HumanActionResult, error) {
	if err := req.RequestID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	if err := req.RepositoryID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid repository_id")
	}
	if req.ExpectedRepositoryRevision == 0 || !req.Action.Valid() {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid repository_revision or action")
	}
	if (req.Action == ipc.RepositoryAccessDisable) != (req.WorktreeID == nil) {
		return nil, model.NewError(model.ErrorInvalidInput, "worktree_id required iff action is enable/rescan")
	}
	if req.Action == ipc.RepositoryAccessDisable && req.InventoryRef != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "disable must not specify inventory_ref")
	}
	if req.WorktreeID != nil {
		if err := req.WorktreeID.Validate(); err != nil {
			return nil, model.NewError(model.ErrorInvalidInput, "invalid worktree_id")
		}
	}
	if req.InventoryRef != nil {
		if err := req.InventoryRef.Validate(); err != nil {
			return nil, model.NewError(model.ErrorInvalidInput, "invalid inventory_ref")
		}
	}

	contextRef := "root"
	if req.InventoryRef != nil {
		contextRef = req.InventoryRef.String()
	}
	var cfgHash [32]byte
	if req.Action != ipc.RepositoryAccessDisable {
		cfgHash = s.activeConfigHashBytes()
	}
	return s.opsRunAuditedTx(ctx, req.RequestID, req.Actor, "repo_access_"+string(req.Action), "repository", req.RepositoryID.String(), map[string]any{
		"repository_id":     req.RepositoryID.String(),
		"expected_revision": req.ExpectedRepositoryRevision,
		"action":            string(req.Action),
		"worktree_id":       req.WorktreeID,
		"inventory_ref":     req.InventoryRef,
		"expected_frontier": req.ExpectedFrontier,
	}, func(tx *store.Tx, nowUS int64, _ string) (string, error) {
		purged, err := tx.IsRepositoryPurged(req.RepositoryID.String())
		if err != nil {
			return "", err
		}
		if purged {
			return "", &opsNoopRollback{outcome: maintUnavailable("repository_purged")}
		}
		repoRow, err := tx.GetRepository(req.RepositoryID.String())
		if errors.Is(err, store.ErrNotFound) {
			return "", &opsNoopRollback{outcome: maintUnavailable("repository_missing")}
		}
		if err != nil {
			return "", err
		}

		priorFrontier := opsUint64(tx.Seq() - 1)
		currentRevRef := fmt.Sprintf("%s@%d", repoRow.RepositoryID, repoRow.RepositoryRevision)
		if priorFrontier != req.ExpectedFrontier || repoRow.RepositoryRevision != int64(req.ExpectedRepositoryRevision) {
			return "", &opsNoopRollback{outcome: maintConflict(&currentRevRef)}
		}

		activeJobs, err := maintListActiveInventoryJobs(tx.Conn(), req.RepositoryID.String())
		if err != nil {
			return "", err
		}

		if req.Action == ipc.RepositoryAccessDisable {
			if repoRow.UserDisabled && len(activeJobs) == 0 {
				return "", &opsNoopRollback{outcome: maintNoDelta(currentRevRef)}
			}
			prevRev := repoRow.RepositoryRevision
			repoRow.PredecessorRevision = &prevRev
			repoRow.RepositoryRevision = prevRev + 1
			repoRow.UserDisabled = true
			repoRow.RecordedAtUS = nowUS
			repoRow.UpdatedSeq = tx.Seq()
			if err := tx.UpsertRepository(*repoRow); err != nil {
				return "", err
			}

			revokedTerm := `{"outcome":"failed","reason":"revoked"}`
			for _, j := range activeJobs {
				j.State = "failed"
				j.LeaseUntilUS = nil
				j.TerminalJSON = &revokedTerm
				j.UpdatedSeq = tx.Seq()
				if err := tx.UpsertJob(j); err != nil {
					return "", err
				}
			}
			return fmt.Sprintf("%s@%d", repoRow.RepositoryID, repoRow.RepositoryRevision), nil
		}

		wt, err := tx.GetCurrentWorktree(req.WorktreeID.String())
		if errors.Is(err, store.ErrNotFound) {
			return "", &opsNoopRollback{outcome: maintUnavailable("worktree_missing")}
		}
		if err != nil {
			return "", err
		}
		if wt.RepositoryID != req.RepositoryID.String() || maintIsTerminalWorktreeLifecycle(wt.Lifecycle) || wt.CurrentPath == nil || *wt.CurrentPath == "" {
			return "", &opsNoopRollback{outcome: maintUnavailable("worktree_missing")}
		}
		if req.InventoryRef != nil {
			exists, err := govExists(tx.Conn(), `
				SELECT 1 FROM capability_inventories
				WHERE job_id = ? AND repository_id = ? AND worktree_id = ? LIMIT 1
			`, req.InventoryRef.String(), req.RepositoryID.String(), wt.WorktreeID)
			if err != nil {
				return "", err
			}
			if !exists {
				return "", model.NewError(model.ErrorInvalidInput, "referenced capability inventory does not exist")
			}
		}
		enable := req.Action == ipc.RepositoryAccessEnable
		if !enable && (repoRow.UserDisabled || repoRow.TrustRevoked) {
			return "", &opsNoopRollback{outcome: maintUnavailable("repository_disabled_or_revoked")}
		}

		prefix := "capability_inventory:scan:"
		if enable {
			prefix = "capability_inventory:enable:"
		}
		target := fmt.Sprintf("%s@%d", req.RepositoryID.String(), req.ExpectedRepositoryRevision)
		for _, j := range activeJobs {
			if j.TargetRevision == target &&
				strings.HasPrefix(j.IdempotencyKey, prefix) &&
				maintInventoryJobMatches(j.IdempotencyKey, req.WorktreeID.String(), contextRef) {
				return "", &opsNoopRollback{outcome: maintNoDelta(j.JobID)}
			}
		}

		jobID := req.RequestID.String()
		if err := tx.UpsertJob(store.Job{
			JobID:             jobID,
			IdempotencyKey:    fmt.Sprintf("%s%s|%s|%s", prefix, jobID, req.WorktreeID.String(), contextRef),
			Kind:              opsJobKindCapabilityInventory,
			TargetRevision:    target,
			TargetWatermark:   int64(req.ExpectedFrontier),
			TargetGeneration:  repoRow.RepositoryRevision,
			AlgorithmRevision: opsJobKindCapabilityInventory,
			Priority:          0,
			State:             "queued",
			Attempt:           1,
			ConfigHash:        cfgHash,
			BudgetJSON:        `{"max_items":4096,"max_bytes":16777216,"max_wall_time_ms":30000}`,
			OccurredAtUS:      nowUS,
			UpdatedSeq:        tx.Seq(),
		}); err != nil {
			return "", err
		}
		return jobID, nil
	})
}

func maintListActiveInventoryJobs(conn *sqlite3.Conn, repoID string) ([]store.Job, error) {
	return govQueryAll(conn, `
		SELECT job_id, idempotency_key, kind, target_revision, target_watermark, target_generation,
		       algorithm_revision, model_id, priority, state, attempt, lease_until_us, backoff_until_us,
		       config_hash, budget_json, terminal_json, occurred_at_us, updated_seq
		FROM jobs
		WHERE kind = ? AND state IN ('queued', 'leased') AND substr(target_revision, 1, ?) = ?
		ORDER BY updated_seq DESC, job_id DESC
	`, func(stmt *sqlite3.Stmt) (store.Job, error) {
		return store.ScanJob(stmt), nil
	}, opsJobKindCapabilityInventory, len(repoID)+1, repoID+"@")
}

func maintInventoryJobMatches(idemKey, wtID, contextRef string) bool {
	parts := strings.Split(idemKey, "|")
	return len(parts) == 3 && parts[1] == wtID && parts[2] == contextRef
}

func maintIsTerminalWorktreeLifecycle(lifecycle string) bool {
	return lifecycle == "archived" || lifecycle == "removed" || lifecycle == "pruned"
}
