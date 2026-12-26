package ops

import (
	"context"
	"fmt"

	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/hosts/repo"
	"evertrace/storage/store"
)

type RepoAccessWorktree struct {
	WorktreeID       model.WorktreeID `json:"worktree_id"`
	WorktreeRevision uint32           `json:"worktree_revision"`
	Kind             string           `json:"kind"`
	Label            *string          `json:"label"`
	HasPath          bool             `json:"has_path"`
}

type RepoAccessEntry struct {
	RepositoryID       model.RepositoryID   `json:"repository_id"`
	RepositoryRevision uint32               `json:"repository_revision"`
	DisplayName        *string              `json:"display_name"`
	UserDisabled       bool                 `json:"user_disabled"`
	TrustRevoked       bool                 `json:"trust_revoked"`
	ReadAllowed        bool                 `json:"read_allowed"`
	Purged             bool                 `json:"purged"`
	Worktrees          []RepoAccessWorktree `json:"worktrees"`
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
	WorktreeID                 *model.WorktreeID          `json:"worktree_id,omitempty"`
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

			inst := repo.RepositoryInstance{
				RepositoryID: repoID,
				UserDisabled: r.UserDisabled,
			}
			if r.TrustRevoked {
				inst.CapabilityState = &repo.RepositoryCapabilityState{TrustRevoked: true}
			}

			items = append(items, RepoAccessEntry{
				RepositoryID:       repoID,
				RepositoryRevision: uint32(max(r.RepositoryRevision, 1)),
				DisplayName:        opsPathBasename(r.CurrentPath),
				UserDisabled:       r.UserDisabled,
				TrustRevoked:       r.TrustRevoked,
				ReadAllowed:        repo.RepositoryReadGate(inst, purged),
				Purged:             purged,
				Worktrees:          activeWTs,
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
	if req.ExpectedRepositoryRevision == 0 ||
		(req.Action != ipc.RepositoryAccessDisable && req.Action != ipc.RepositoryAccessEnable) {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid repository_revision or action")
	}
	if req.Action == ipc.RepositoryAccessDisable && req.WorktreeID != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "disable must not specify worktree_id")
	}
	if req.WorktreeID != nil {
		if err := req.WorktreeID.Validate(); err != nil {
			return nil, model.NewError(model.ErrorInvalidInput, "invalid worktree_id")
		}
	}

	return s.opsRunAuditedTx(ctx, req.RequestID, req.Actor, "repo_access_"+string(req.Action), "repository", req.RepositoryID.String(), map[string]any{
		"repository_id":     req.RepositoryID.String(),
		"expected_revision": req.ExpectedRepositoryRevision,
		"action":            string(req.Action),
		"worktree_id":       req.WorktreeID,
		"expected_frontier": req.ExpectedFrontier,
	}, func(tx *store.Tx, nowUS int64, _ string) (string, error) {
		gate, err := store.LoadRepositoryGateState(tx, req.RepositoryID.String())
		if err != nil {
			return "", err
		}
		if gate.Purged {
			return "", &opsNoopRollback{outcome: maintUnavailable("repository_purged")}
		}
		if gate.Repository == nil {
			return "", &opsNoopRollback{outcome: maintUnavailable("repository_missing")}
		}
		repoRow := gate.Repository

		priorFrontier := opsUint64(tx.Seq() - 1)
		currentRevRef := fmt.Sprintf("%s@%d", repoRow.RepositoryID, repoRow.RepositoryRevision)
		if priorFrontier != req.ExpectedFrontier || repoRow.RepositoryRevision != int64(req.ExpectedRepositoryRevision) {
			return "", &opsNoopRollback{outcome: maintConflict(&currentRevRef)}
		}

		if req.Action == ipc.RepositoryAccessDisable {
			if repoRow.UserDisabled {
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
			return fmt.Sprintf("%s@%d", repoRow.RepositoryID, repoRow.RepositoryRevision), nil
		}

		if !repoRow.UserDisabled && !repoRow.TrustRevoked {
			return "", &opsNoopRollback{outcome: maintNoDelta(currentRevRef)}
		}
		prevRev := repoRow.RepositoryRevision
		repoRow.PredecessorRevision = &prevRev
		repoRow.RepositoryRevision = prevRev + 1
		repoRow.UserDisabled = false
		repoRow.TrustRevoked = false
		repoRow.RecordedAtUS = nowUS
		repoRow.UpdatedSeq = tx.Seq()
		if err := tx.UpsertRepository(*repoRow); err != nil {
			return "", err
		}
		return fmt.Sprintf("%s@%d", repoRow.RepositoryID, repoRow.RepositoryRevision), nil
	})
}

func maintIsTerminalWorktreeLifecycle(lifecycle string) bool {
	return lifecycle == "archived" || lifecycle == "removed" || lifecycle == "pruned"
}
