package governance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"evertrace/internal/codec"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/repo"
	"evertrace/internal/store"
	"github.com/ncruces/go-sqlite3"
	"golang.org/x/sys/unix"
)

// DeletionPreviewStatus mirrors Rust DeletionPreviewStatus.
type DeletionPreviewStatus string

const (
	DeletionPreviewAvailable   DeletionPreviewStatus = "available"
	DeletionPreviewNoDelta     DeletionPreviewStatus = "no_delta"
	DeletionPreviewUnavailable DeletionPreviewStatus = "unavailable"
)

// RepositoryPurgeBlocker enumerates blocking conditions for repository purge.
type RepositoryPurgeBlocker string

const (
	BlockerRepoDerivedGlobalDep RepositoryPurgeBlocker = "repository_derived_global_dependency"
	BlockerCrossScopeDependency RepositoryPurgeBlocker = "cross_scope_dependency"
	BlockerCommandEventCap      RepositoryPurgeBlocker = "command_event_cap"
)

// RepoAccessWorktree summarizes one active worktree in RepositoryAccessOverview.
type RepoAccessWorktree struct {
	WorktreeID       model.WorktreeID `json:"worktree_id"`
	WorktreeRevision uint32           `json:"worktree_revision"`
	Kind             string           `json:"kind"`
	Label            *string          `json:"label"`
	HasPath          bool             `json:"has_path"`
}

// RepoInventoryRef summarizes one recorded capability inventory snapshot.
type RepoInventoryRef struct {
	JobID              model.JobID      `json:"job_id"`
	WorktreeID         model.WorktreeID `json:"worktree_id"`
	RepositoryRevision uint32           `json:"repository_revision"`
	RecordedAtUS       int64            `json:"recorded_at_us"`
}

// RepoAccessEntry describes one repository's access posture, worktrees, and inventories.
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

// RepoAccessOverview is the paginated repository access overview payload.
type RepoAccessOverview struct {
	Frontier   uint64              `json:"frontier"`
	Items      []RepoAccessEntry   `json:"items"`
	NextCursor *model.RepositoryID `json:"next_cursor"`
}

// RepoAccessRequest requests repository disable, enable, or rescan.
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

// ForgetPreviewDetails carries exact revision & generation bindings for phase-2 forget.
type ForgetPreviewDetails struct {
	Target                             model.ObjectDeletionTarget `json:"target"`
	CurrentRevisionID                  model.RevisionID           `json:"current_revision_id"`
	ExactRevisionIDs                   []model.RevisionID         `json:"exact_revision_ids"`
	DeletionGeneration                 uint64                     `json:"deletion_generation"`
	SharedSourceCount                  uint32                     `json:"shared_source_count"`
	SuppressedSourceCount              uint32                     `json:"suppressed_source_count"`
	SuppressionRefCount                uint32                     `json:"suppression_ref_count"`
	DownstreamSupportRevalidationCount uint32                     `json:"downstream_support_revalidation_count"`
	DependentProcedureReviewHoldCount  uint32                     `json:"dependent_procedure_review_hold_count"`
}

// ForgetPreviewResult is returned by phase-1 ForgetPreview.
type ForgetPreviewResult struct {
	Frontier                   uint64                `json:"frontier"`
	Status                     DeletionPreviewStatus `json:"status"`
	Preview                    *ForgetPreviewDetails `json:"preview"`
	CurrentRevisionRef         *string               `json:"current_revision_ref"`
	CoreMembershipAtomRetained bool                  `json:"core_membership_atom_retained"`
}

// ForgetObjectRequest executes phase-2 irreversible object deletion pinned to preview outputs.
type ForgetObjectRequest struct {
	RequestID                  model.RequestID            `json:"request_id"`
	ExpectedFrontier           uint64                     `json:"expected_frontier"`
	Target                     model.ObjectDeletionTarget `json:"target"`
	ExpectedRevisionIDs        []model.RevisionID         `json:"expected_revision_ids"`
	ExpectedDeletionGeneration uint64                     `json:"expected_deletion_generation"`
	Actor                      string                     `json:"-"`
}

// PurgePreviewDetails carries impact counts & blockers for phase-2 repository purge.
type PurgePreviewDetails struct {
	RepositoryID                           model.RepositoryID       `json:"repository_id"`
	RepositoryRevision                     uint32                   `json:"repository_revision"`
	DeletionGeneration                     uint64                   `json:"deletion_generation"`
	PlannedExclusiveCasCount               uint32                   `json:"planned_exclusive_cas_count"`
	SharedCasRetainedCount                 uint32                   `json:"shared_cas_retained_count"`
	RepositoryDerivedGlobalDependencyCount uint32                   `json:"repository_derived_global_dependency_count"`
	AffectedSessionCount                   uint32                   `json:"affected_session_count"`
	AffectedEvidenceReceiptCaptureCount    uint32                   `json:"affected_evidence_receipt_capture_count"`
	AffectedWorkCount                      uint32                   `json:"affected_work_count"`
	AffectedAtomCount                      uint32                   `json:"affected_atom_count"`
	AffectedProcedureCount                 uint32                   `json:"affected_procedure_count"`
	AffectedResultEvidenceCount            uint32                   `json:"affected_result_evidence_count"`
	AffectedArtifactCount                  uint32                   `json:"affected_artifact_count"`
	AffectedRecoveryCount                  uint32                   `json:"affected_recovery_count"`
	AffectedRecallDerivedCount             uint32                   `json:"affected_recall_derived_count"`
	RelationshipOnlyCount                  uint32                   `json:"relationship_only_count"`
	EstimatedReclaimableBytes              *uint64                  `json:"estimated_reclaimable_bytes"`
	Blockers                               []RepositoryPurgeBlocker `json:"blockers"`
	DownstreamSupportRevalidationCount     uint32                   `json:"downstream_support_revalidation_count"`
	DependentProcedureReviewHoldCount      uint32                   `json:"dependent_procedure_review_hold_count"`
}

// PurgePreviewResult is returned by phase-1 PurgePreview.
type PurgePreviewResult struct {
	Frontier           uint64                `json:"frontier"`
	Status             DeletionPreviewStatus `json:"status"`
	Preview            *PurgePreviewDetails  `json:"preview"`
	PermitsPending     bool                  `json:"permits_pending"`
	CurrentRevisionRef *string               `json:"current_revision_ref"`
}

// PurgeRepositoryRequest executes phase-2 irreversible repository purge.
type PurgeRepositoryRequest struct {
	RequestID                  model.RequestID    `json:"request_id"`
	ExpectedFrontier           uint64             `json:"expected_frontier"`
	RepositoryID               model.RepositoryID `json:"repository_id"`
	RepositoryConfirmation     string             `json:"repository_confirmation"`
	ExpectedRepositoryRevision uint32             `json:"expected_repository_revision"`
	ExpectedDeletionGeneration uint64             `json:"expected_deletion_generation"`
	Actor                      string             `json:"-"`
}

// WakeMemoryRequest executes 1-click dormant wake on an atom or procedure (NEVER core_membership).
type WakeMemoryRequest struct {
	RequestID        model.RequestID            `json:"request_id"`
	ExpectedFrontier uint64                     `json:"expected_frontier"`
	Target           model.ObjectDeletionTarget `json:"target"`
	Actor            string                     `json:"-"`
}

// MaintenanceJobKind enumerates enqueueable background maintenance jobs.
type MaintenanceJobKind string

const (
	MaintenanceJobCreateBackup   MaintenanceJobKind = "create_backup"
	MaintenanceJobVerifyBackup   MaintenanceJobKind = "verify_backup"
	MaintenanceJobCollectGarbage MaintenanceJobKind = "collect_garbage"
	MaintenanceJobCompact        MaintenanceJobKind = "compact"
)

func (k MaintenanceJobKind) Valid() bool {
	switch k {
	case MaintenanceJobCreateBackup, MaintenanceJobVerifyBackup, MaintenanceJobCollectGarbage, MaintenanceJobCompact:
		return true
	default:
		return false
	}
}

// MaintenanceJobRequest enqueues a background backup, backup verification, GC, or compact job.
type MaintenanceJobRequest struct {
	RequestID        model.RequestID    `json:"request_id"`
	ExpectedFrontier uint64             `json:"expected_frontier"`
	JobKind          MaintenanceJobKind `json:"job_kind"`
	BackupJobID      *model.JobID       `json:"backup_job_id"`
	Actor            string             `json:"-"`
}

// ============================================================================
// 1. Repository Access Overview & Mutations
// ============================================================================

// RepositoryAccessOverview returns paginated repository access entries ordered
// by repository_id DESC, active non-terminal worktrees ordered by worktree_id DESC,
// and up to 8 latest inventory snapshots ordered by (recorded_at_us DESC, job_id DESC).
func (s *OpsService) RepositoryAccessOverview(ctx context.Context, after *model.RepositoryID, limit int) (*RepoAccessOverview, error) {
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

			// Non-terminal worktrees ordered by worktree_id DESC.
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

			// Latest inventory refs ordered by (recorded_at_us DESC, job_id DESC), truncated to 8.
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

			// Active (queued/leased) capability_inventory_v1 jobs for this repository.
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

// SetRepositoryAccess performs repository disable, enable, or rescan with
// optimistic frontier & revision locking and governance_audit_events idempotency.
func (s *OpsService) SetRepositoryAccess(ctx context.Context, req RepoAccessRequest) (*ipc.HumanActionResult, error) {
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
	// Capture the admitted config hash BEFORE acquiring store.writerMu (WithWriteTx)
	// to preserve the strict lock order: cfgMgr.admission -> store.writerMu.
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

		// Enable or Rescan.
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

// ============================================================================
// 2. 2-Phase Forget Object (Preview + Execute)
// ============================================================================

// ForgetPreview computes exact revisions, next deletion generation, shared vs
// unshared source suppression counts, and downstream Global cascade impacts.
func (s *OpsService) ForgetPreview(ctx context.Context, target model.ObjectDeletionTarget) (*ForgetPreviewResult, error) {
	if err := target.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid forget target")
	}

	var out *ForgetPreviewResult
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var innerErr error
		out, innerErr = maintBuildForgetPreview(rx, target)
		return innerErr
	})
	if err != nil {
		return nil, opsMapStoreErr(err)
	}
	return out, nil
}

// ForgetObject executes phase-2 irreversible hard deletion pinned to the exact
// frontier, exact revision IDs, and deletion_generation from ForgetPreview.
func (s *OpsService) ForgetObject(ctx context.Context, req ForgetObjectRequest) (*ipc.HumanActionResult, error) {
	if err := req.RequestID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	if err := req.Target.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid forget target")
	}
	if req.ExpectedDeletionGeneration == 0 || len(req.ExpectedRevisionIDs) == 0 || len(req.ExpectedRevisionIDs) > model.MaxDeletedRevisions {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid expected_revision_ids or deletion_generation")
	}
	for _, rev := range req.ExpectedRevisionIDs {
		if err := rev.Validate(); err != nil {
			return nil, model.NewError(model.ErrorInvalidInput, "invalid revision_id in expected_revision_ids")
		}
	}

	targetKind := req.Target.KindName()
	targetID := req.Target.ObjectRef()
	return s.opsRunAuditedTx(ctx, req.RequestID, req.Actor, "forget", targetKind, targetID, map[string]any{
		"target_kind":                  targetKind,
		"target_id":                    targetID,
		"expected_frontier":            req.ExpectedFrontier,
		"expected_revision_ids":        req.ExpectedRevisionIDs,
		"expected_deletion_generation": req.ExpectedDeletionGeneration,
	}, func(tx *store.Tx, nowUS int64, reqPayloadJSON string) (string, error) {
		priorFrontier := opsUint64(tx.Seq() - 1)
		previewRes, err := maintBuildForgetPreview(tx.ReadTx, req.Target)
		if err != nil {
			return "", err
		}
		if previewRes.Status == DeletionPreviewNoDelta {
			if previewRes.CurrentRevisionRef != nil {
				return "", &opsNoopRollback{outcome: maintNoDelta(*previewRes.CurrentRevisionRef)}
			}
			return "", &opsNoopRollback{outcome: maintUnavailable("object_forget_unavailable")}
		}
		if priorFrontier != req.ExpectedFrontier {
			return "", &opsNoopRollback{outcome: maintConflict(previewRes.CurrentRevisionRef)}
		}
		if previewRes.Status == DeletionPreviewUnavailable || previewRes.Preview == nil {
			return "", &opsNoopRollback{outcome: maintUnavailable("object_forget_unavailable")}
		}
		if !slices.Equal(previewRes.Preview.ExactRevisionIDs, req.ExpectedRevisionIDs) ||
			previewRes.Preview.DeletionGeneration != req.ExpectedDeletionGeneration {
			revStr := previewRes.Preview.CurrentRevisionID.String()
			return "", &opsNoopRollback{outcome: maintConflict(&revStr)}
		}

		guards, err := maintDeriveDeletionGuards(tx.Conn(), req.Target)
		if err != nil {
			return "", err
		}
		exactRevStrs := make([]string, len(req.ExpectedRevisionIDs))
		for i, r := range req.ExpectedRevisionIDs {
			exactRevStrs[i] = r.String()
		}
		forgetRes, err := tx.ForgetObject(store.ForgetObjectRequest{
			TargetKind:       targetKind,
			TargetID:         targetID,
			PurgeJobID:       req.RequestID.String(),
			Guards:           guards,
			ExactRevisionIDs: exactRevStrs,
			RecordedAtUS:     nowUS,
			PayloadJSON:      reqPayloadJSON,
		})
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("deletion-generation-%d", forgetRes.DeletionGeneration), nil
	})
}

// ============================================================================
// 3. 2-Phase Repository Purge (Preview + Execute)
// ============================================================================

// PurgePreview computes the repository closure impact, blockers, and next
// scope_purge_generation for phase-2 PurgeRepository confirmation.
func (s *OpsService) PurgePreview(ctx context.Context, repoID model.RepositoryID, expectedRevision uint32) (*PurgePreviewResult, error) {
	if err := repoID.Validate(); err != nil || expectedRevision == 0 {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid repository_id or expected_revision")
	}

	var out *PurgePreviewResult
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var innerErr error
		out, innerErr = maintBuildPurgePreview(rx, s.store.DataDir(), repoID, expectedRevision)
		return innerErr
	})
	if err != nil {
		return nil, opsMapStoreErr(err)
	}
	return out, nil
}

// PurgeRepository executes phase-2 irreversible repository scope purge, requiring
// exact `repository_confirmation == repository_id`, frontier/revision/generation match,
// and zero blockers.
func (s *OpsService) PurgeRepository(ctx context.Context, req PurgeRepositoryRequest) (*ipc.HumanActionResult, error) {
	if err := req.RequestID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	if err := req.RepositoryID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid repository_id")
	}
	if req.RepositoryConfirmation != req.RepositoryID.String() {
		return nil, model.NewError(model.ErrorInvalidInput, "repository_confirmation must exactly match repository_id")
	}
	if req.ExpectedRepositoryRevision == 0 || req.ExpectedDeletionGeneration == 0 {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid repository_revision or deletion_generation")
	}

	return s.opsRunAuditedTx(ctx, req.RequestID, req.Actor, "purge_repo", "repository", req.RepositoryID.String(), map[string]any{
		"repository_id":                req.RepositoryID.String(),
		"repository_confirmation":      req.RepositoryConfirmation,
		"expected_frontier":            req.ExpectedFrontier,
		"expected_repository_revision": req.ExpectedRepositoryRevision,
		"expected_deletion_generation": req.ExpectedDeletionGeneration,
	}, func(tx *store.Tx, nowUS int64, reqPayloadJSON string) (string, error) {
		priorFrontier := opsUint64(tx.Seq() - 1)
		previewRes, err := maintBuildPurgePreview(tx.ReadTx, s.store.DataDir(), req.RepositoryID, req.ExpectedRepositoryRevision)
		if err != nil {
			return "", err
		}
		if previewRes.Status == DeletionPreviewNoDelta {
			if previewRes.CurrentRevisionRef != nil {
				return "", &opsNoopRollback{outcome: maintNoDelta(*previewRes.CurrentRevisionRef)}
			}
			return "", &opsNoopRollback{outcome: maintUnavailable("repository_purge_unavailable")}
		}
		if priorFrontier != req.ExpectedFrontier {
			return "", &opsNoopRollback{outcome: maintConflict(previewRes.CurrentRevisionRef)}
		}
		if previewRes.Status == DeletionPreviewUnavailable || previewRes.Preview == nil {
			if previewRes.CurrentRevisionRef != nil {
				return "", &opsNoopRollback{outcome: maintConflict(previewRes.CurrentRevisionRef)}
			}
			return "", &opsNoopRollback{outcome: maintUnavailable("repository_purge_unavailable")}
		}
		if previewRes.Preview.DeletionGeneration != req.ExpectedDeletionGeneration ||
			previewRes.Preview.RepositoryRevision != req.ExpectedRepositoryRevision {
			revStr := fmt.Sprintf("%s@%d", req.RepositoryID.String(), previewRes.Preview.RepositoryRevision)
			return "", &opsNoopRollback{outcome: maintConflict(&revStr)}
		}
		if !previewRes.PermitsPending {
			return "", &opsNoopRollback{outcome: maintUnavailable("repository_purge_cross_scope_dependency_blocked")}
		}

		purgeRes, err := tx.PurgeRepository(store.PurgeRepositoryRequest{
			RepositoryID:       req.RepositoryID.String(),
			RepositoryRevision: int64(req.ExpectedRepositoryRevision),
			PurgeJobID:         req.RequestID.String(),
			RecordedAtUS:       nowUS,
			PayloadJSON:        reqPayloadJSON,
		})
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("repository-purge-generation-%d", purgeRes.DeletionGeneration), nil
	})
}

// ============================================================================
// 4. 1-Click Dormant Wake
// ============================================================================

// WakeMemory restores a dormant or fading atom/procedure to active vitality
// (fade_multiplier_bps=10000, weak_streak=0, manual_wake_at_us=now) while
// leaving strong_use_count unchanged (incrementCount=false, matching the
// 1-click manual wake contract). Rejects core_membership targets with
// ErrorInvalidInput, and refuses to wake forgotten memories (Unavailable:
// "memory_forgotten"). Any configured VitalitySyncHook is invoked strictly
// post-commit after WithWriteTx returns nil.
func (s *OpsService) WakeMemory(ctx context.Context, req WakeMemoryRequest) (*ipc.HumanActionResult, error) {
	if err := req.RequestID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	if err := req.Target.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid wake target")
	}
	if req.Target.Kind != model.ProposalTargetAtom && req.Target.Kind != model.ProposalTargetProcedure {
		return nil, model.NewError(model.ErrorInvalidInput, "wake_memory only supports atom and procedure targets")
	}

	targetKind := req.Target.KindName()
	targetID := req.Target.ObjectRef()
	var updatedVitality *store.MemoryVitality
	res, err := s.opsRunAuditedTx(ctx, req.RequestID, req.Actor, "wake", targetKind, targetID, map[string]any{
		"target_kind":       targetKind,
		"target_id":         targetID,
		"expected_frontier": req.ExpectedFrontier,
	}, func(tx *store.Tx, nowUS int64, _ string) (string, error) {
		deleted, err := revIsObjectDeleted(tx, targetKind, targetID)
		if err != nil {
			return "", err
		}
		if deleted {
			return "", &opsNoopRollback{outcome: maintUnavailable("memory_forgotten")}
		}

		var currentRevID string
		var repoID, wtID, taskID *string
		if req.Target.Kind == model.ProposalTargetAtom {
			a, err := tx.GetCurrentAtom(targetID)
			if errors.Is(err, store.ErrNotFound) {
				return "", &opsNoopRollback{outcome: maintUnavailable("memory_not_found")}
			}
			if err != nil {
				return "", err
			}
			currentRevID, repoID, wtID, taskID = a.RevisionID, a.RepositoryID, a.WorktreeID, a.TaskID
		} else {
			p, err := tx.GetCurrentProcedure(targetID)
			if errors.Is(err, store.ErrNotFound) {
				return "", &opsNoopRollback{outcome: maintUnavailable("memory_not_found")}
			}
			if err != nil {
				return "", err
			}
			currentRevID, repoID, wtID = p.RevisionID, p.RepositoryID, p.WorktreeID
		}
		purged, err := opsIsScopePurgedTx(tx, repoID, wtID, taskID)
		if err != nil {
			return "", err
		}
		if purged {
			return "", &opsNoopRollback{outcome: maintUnavailable("memory_forgotten")}
		}

		v, err := tx.RecordStrongUse(targetKind, targetID, nowUS, false, true)
		if err != nil {
			return "", err
		}
		updatedVitality = v
		return currentRevID, nil
	})
	if err == nil && res != nil && res.Status == ipc.HumanActionApplied && updatedVitality != nil {
		s.notifyVitalitySync(*updatedVitality)
	}
	return res, err
}

func opsIsScopePurgedTx(tx *store.Tx, repoID, wtID, taskID *string) (bool, error) {
	if repoID != nil && *repoID != "" {
		purged, err := tx.IsRepositoryPurged(*repoID)
		if err != nil || purged {
			return purged, err
		}
	}
	if wtID != nil && *wtID != "" {
		wtRepos, err := revResolveWorktreeRepos(tx, *wtID)
		if err != nil {
			return false, err
		}
		for _, rid := range wtRepos {
			purged, err := tx.IsRepositoryPurged(rid.String())
			if err != nil || purged {
				return purged, err
			}
		}
	}
	if taskID != nil && *taskID != "" {
		purged, err := tx.IsTaskPurged(*taskID)
		if err != nil || purged {
			return purged, err
		}
	}
	return false, nil
}

// ============================================================================
// 5. Maintenance / Backup / GC / Compact Job Enqueueing
// ============================================================================

// EnqueueMaintenanceJob durably enqueues a backup creation, backup verification,
// CAS garbage collection, or store compaction job with optimistic frontier check
// and request_id idempotency.
func (s *OpsService) EnqueueMaintenanceJob(ctx context.Context, req MaintenanceJobRequest) (*ipc.HumanActionResult, error) {
	if err := req.RequestID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	if !req.JobKind.Valid() {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid maintenance job_kind")
	}
	if req.JobKind == MaintenanceJobVerifyBackup {
		if req.BackupJobID == nil || req.BackupJobID.Validate() != nil {
			return nil, model.NewError(model.ErrorInvalidInput, "verify_backup requires valid backup_job_id")
		}
	} else if req.BackupJobID != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "backup_job_id is only allowed for verify_backup")
	}

	jobID := req.RequestID.String()
	var (
		storeKind  string
		algoRev    string
		targetRev  string
		budgetJSON string
	)
	switch req.JobKind {
	case MaintenanceJobCreateBackup:
		storeKind = opsJobKindBackupCreate
		algoRev = opsJobKindBackupAlgorithm
		targetRev = jobID
		budgetJSON = `{"max_items":100000,"max_wall_time_ms":86400000}`
	case MaintenanceJobVerifyBackup:
		storeKind = opsJobKindBackupVerify
		algoRev = opsJobKindBackupAlgorithm
		targetRev = req.BackupJobID.String()
		budgetJSON = `{"max_items":100000,"max_wall_time_ms":86400000}`
	case MaintenanceJobCollectGarbage:
		storeKind = opsJobKindCollectGarbage
		algoRev = opsJobKindCollectGarbage
		targetRev = jobID
		budgetJSON = `{"max_items":256,"max_bytes":67108864,"max_wall_time_ms":60000}`
	case MaintenanceJobCompact:
		storeKind = opsJobKindCompact
		algoRev = opsJobKindCompact
		targetRev = jobID
		budgetJSON = `{"max_items":100000,"max_wall_time_ms":3600000}`
	}

	// Capture the admitted config hash BEFORE acquiring store.writerMu (WithWriteTx)
	// to preserve the strict lock order: cfgMgr.admission -> store.writerMu.
	cfgHash := s.activeConfigHashBytes()

	return s.opsRunAuditedTx(ctx, req.RequestID, req.Actor, "maintenance_"+string(req.JobKind), "job", jobID, map[string]any{
		"job_kind":          string(req.JobKind),
		"backup_job_id":     req.BackupJobID,
		"expected_frontier": req.ExpectedFrontier,
	}, func(tx *store.Tx, nowUS int64, _ string) (string, error) {
		priorFrontier := opsUint64(tx.Seq() - 1)
		if priorFrontier != req.ExpectedFrontier {
			return "", &opsNoopRollback{outcome: maintConflict(nil)}
		}
		if err := tx.UpsertJob(store.Job{
			JobID:             jobID,
			IdempotencyKey:    fmt.Sprintf("%s:%s", storeKind, jobID),
			Kind:              storeKind,
			TargetRevision:    targetRev,
			TargetWatermark:   int64(priorFrontier),
			TargetGeneration:  1,
			AlgorithmRevision: algoRev,
			Priority:          100,
			State:             "queued",
			Attempt:           1,
			ConfigHash:        cfgHash,
			BudgetJSON:        budgetJSON,
			OccurredAtUS:      nowUS,
			UpdatedSeq:        tx.Seq(),
		}); err != nil {
			return "", err
		}
		return jobID, nil
	})
}

// opsRunAuditedTx executes fn inside store.WithWriteTx (holding store.writerMu).
// Lock-order invariant: fn MUST NOT call activeConfig(), activeConfigHashBytes(),
// or cfgMgr.Admit(); capture any needed config snapshot BEFORE calling opsRunAuditedTx.
func (s *OpsService) opsRunAuditedTx(
	ctx context.Context,
	requestID model.RequestID,
	rawActor, action, targetKind, targetID string,
	payloadMap map[string]any,
	fn func(tx *store.Tx, nowUS int64, reqPayloadJSON string) (string, error),
) (*ipc.HumanActionResult, error) {
	actor := maintActor(rawActor)
	reqPayloadJSON, err := maintAuditPayload(payloadMap)
	if err != nil {
		return nil, err
	}
	var result *ipc.HumanActionResult
	txErr := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if replayed, ok, err := maintLookupAuditReplay(tx, requestID.String(), action, targetKind, targetID, reqPayloadJSON); err != nil {
			return err
		} else if ok {
			return &opsNoopRollback{outcome: replayed}
		}
		nowUS := s.opsNowUS()
		revRef, err := fn(tx, nowUS, reqPayloadJSON)
		if err != nil {
			return err
		}
		auditID, _, err := revRecordAudit(tx, requestID.String(), actor, action, targetKind, targetID, &revRef, nowUS, reqPayloadJSON)
		if err != nil {
			return err
		}
		result = maintApplied(revRef, auditID)
		return nil
	})
	return maintUnwrapTxResult(result, txErr)
}

// ============================================================================
// Internal Maintenance Helpers
// ============================================================================

func maintBuildForgetPreview(rx *store.ReadTx, target model.ObjectDeletionTarget) (*ForgetPreviewResult, error) {
	meta, err := rx.GetStoreMeta()
	if err != nil {
		return nil, err
	}
	frontier := opsUint64(meta.SeqCounter)
	targetKind := target.KindName()
	targetID := target.ObjectRef()
	coreAtomRetained := target.Kind == model.ProposalTargetCoreMembership

	// Already deleted? -> NoDelta.
	if gen, err := govQueryRow(rx.Conn(), `SELECT deletion_generation FROM object_deletions WHERE target_kind = ? AND target_id = ?`, func(stmt *sqlite3.Stmt) (uint64, error) {
		return opsUint64(stmt.ColumnInt64(0)), nil
	}, targetKind, targetID); err == nil {
		revRef := fmt.Sprintf("deletion-generation-%d", gen)
		return &ForgetPreviewResult{
			Frontier:                   frontier,
			Status:                     DeletionPreviewNoDelta,
			CurrentRevisionRef:         &revRef,
			CoreMembershipAtomRetained: coreAtomRetained,
		}, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}

	// Collect all revisions and current revision of the target.
	var (
		allRevs    []string
		currentRev string
	)
	switch target.Kind {
	case model.ProposalTargetAtom:
		allRevs, currentRev, err = maintLoadTargetRevisions(rx.Conn(),
			`SELECT revision_id, is_current FROM atoms WHERE atom_id = ? ORDER BY revision_id ASC`, targetID)
	case model.ProposalTargetProcedure:
		allRevs, currentRev, err = maintLoadTargetRevisions(rx.Conn(),
			`SELECT revision_id, is_current FROM procedures WHERE procedure_id = ? ORDER BY revision_id ASC`, targetID)
	case model.ProposalTargetCoreMembership:
		allRevs, currentRev, err = maintLoadTargetRevisions(rx.Conn(),
			`SELECT membership_revision_id, is_current FROM core_memberships WHERE core_membership_id = ? ORDER BY membership_revision_id ASC`, targetID)
	}
	if err != nil {
		return nil, err
	}
	if len(allRevs) == 0 {
		return &ForgetPreviewResult{
			Frontier:                   frontier,
			Status:                     DeletionPreviewUnavailable,
			Preview:                    nil,
			CurrentRevisionRef:         nil,
			CoreMembershipAtomRetained: coreAtomRetained,
		}, nil
	}
	if currentRev == "" {
		currentRev = allRevs[len(allRevs)-1]
	}

	parsedRevs := make([]model.RevisionID, 0, len(allRevs))
	for _, r := range allRevs {
		rid, parseErr := model.ParseRevisionID(r)
		if parseErr != nil {
			return nil, store.ErrStoreCorrupt
		}
		parsedRevs = append(parsedRevs, rid)
	}
	curRevID, err := model.ParseRevisionID(currentRev)
	if err != nil {
		return nil, store.ErrStoreCorrupt
	}

	allTargetIDs := make([]string, 0, len(allRevs)+1)
	allTargetIDs = append(allTargetIDs, targetID)
	allTargetIDs = append(allTargetIDs, allRevs...)

	// Count shared vs unshared candidate suppression hashes.
	sharedCnt, suppressedCnt, err := maintCountSuppressionImpact(rx.Conn(), targetID, allTargetIDs)
	if err != nil {
		return nil, err
	}

	// Count downstream surviving support_contracts & dependent Global procedures.
	contractCnt, procHoldCnt, err := maintCountDownstreamImpacts(rx.Conn(), allTargetIDs)
	if err != nil {
		return nil, err
	}

	curRevStr := curRevID.String()
	return &ForgetPreviewResult{
		Frontier:           frontier,
		Status:             DeletionPreviewAvailable,
		CurrentRevisionRef: &curRevStr,
		Preview: &ForgetPreviewDetails{
			Target:                             target,
			CurrentRevisionID:                  curRevID,
			ExactRevisionIDs:                   parsedRevs,
			DeletionGeneration:                 opsUint64(meta.ObjectDeletionGeneration) + 1,
			SharedSourceCount:                  sharedCnt,
			SuppressedSourceCount:              suppressedCnt,
			SuppressionRefCount:                suppressedCnt,
			DownstreamSupportRevalidationCount: contractCnt,
			DependentProcedureReviewHoldCount:  procHoldCnt,
		},
		CoreMembershipAtomRetained: coreAtomRetained,
	}, nil
}

func maintLoadTargetRevisions(conn *sqlite3.Conn, query, targetID string) ([]string, string, error) {
	var revs []string
	var cur string
	err := govForEachRow(conn, query, func(stmt *sqlite3.Stmt) error {
		rev := stmt.ColumnText(0)
		revs = append(revs, rev)
		if stmt.ColumnInt64(1) != 0 {
			cur = rev
		}
		return nil
	}, targetID)
	if err != nil {
		return nil, "", err
	}
	sort.Strings(revs)
	return revs, cur, nil
}

func maintCountSuppressionImpact(conn *sqlite3.Conn, targetID string, allTargetIDs []string) (sharedCnt, suppressedCnt uint32, err error) {
	ph := opsPlaceholders(len(allTargetIDs))
	candSet := make(map[string]struct{})

	args1 := govAppendAnyArgs(govAppendAnyArgs([]any{targetID}, allTargetIDs), allTargetIDs)
	h1, err := opsQueryStrings(conn,
		`SELECT DISTINCT suppression_ref_hash FROM search_docs
		 WHERE suppression_ref_hash IS NOT NULL
		   AND (source_ref = ? OR doc_id IN (`+ph+`) OR candidate_id IN (`+ph+`))`,
		args1...)
	if err != nil {
		return 0, 0, err
	}
	for _, h := range h1 {
		candSet[h] = struct{}{}
	}

	h2, err := opsQueryStrings(conn,
		`SELECT DISTINCT sr.suppression_ref_hash
		 FROM relations rel
		 JOIN source_records sr ON sr.source_observation_id = rel.target_id
		 WHERE rel.relation_kind = 'atom_from_source_observation'
		   AND rel.source_id IN (`+ph+`)
		   AND sr.suppression_ref_hash IS NOT NULL`,
		govAppendAnyArgs(nil, allTargetIDs)...)
	if err != nil {
		return 0, 0, err
	}
	for _, h := range h2 {
		candSet[h] = struct{}{}
	}

	for h := range candSet {
		cArgs := govAppendAnyArgs([]any{h, targetID}, allTargetIDs)
		n1, err := opsQuerySingleInt64(conn, `
			SELECT COUNT(*) FROM search_docs
			WHERE row_variant = 'object'
			  AND suppression_ref_hash = ?
			  AND (source_ref IS NULL OR source_ref <> ?)
			  AND doc_id NOT IN (`+ph+`)
		`, cArgs...)
		if err != nil {
			return 0, 0, err
		}
		if n1 > 0 {
			sharedCnt++
			continue
		}
		n2, err := opsQuerySingleInt64(conn, `
			SELECT COUNT(*) FROM relations rel
			JOIN source_records sr ON sr.source_observation_id = rel.target_id
			JOIN atoms a ON a.revision_id = rel.source_id
			WHERE rel.relation_kind = 'atom_from_source_observation'
			  AND sr.suppression_ref_hash = ?
			  AND a.atom_id <> ?
			  AND rel.source_id NOT IN (`+ph+`)
		`, cArgs...)
		if err != nil {
			return 0, 0, err
		}
		if n2 > 0 {
			sharedCnt++
		} else {
			suppressedCnt++
		}
	}
	return sharedCnt, suppressedCnt, nil
}

func maintCountDownstreamImpacts(conn *sqlite3.Conn, allTargetIDs []string) (contracts uint32, procHolds uint32, err error) {
	if len(allTargetIDs) == 0 {
		return 0, 0, nil
	}
	ph := opsPlaceholders(len(allTargetIDs))
	contractMap := make(map[string]string)
	collectContracts := func(query string, args []any) error {
		return govForEachRow(conn, query, func(stmt *sqlite3.Stmt) error {
			contractMap[stmt.ColumnText(0)] = stmt.ColumnText(1)
			return nil
		}, args...)
	}

	rArgs := govAppendAnyArgs(govAppendAnyArgs(govAppendAnyArgs(nil, allTargetIDs), allTargetIDs), allTargetIDs)
	if err := collectContracts(`
		SELECT sc.support_contract_revision_id, sc.successor_ref
		FROM support_contracts sc
		JOIN relations rel ON (rel.source_id = sc.support_contract_revision_id OR rel.target_id = sc.support_contract_revision_id)
		WHERE (rel.target_id IN (`+ph+`) OR rel.source_id IN (`+ph+`))
		  AND sc.successor_ref NOT IN (`+ph+`)
	`, rArgs); err != nil {
		return 0, 0, err
	}

	conds := make([]string, len(allTargetIDs))
	for i := range allTargetIDs {
		conds[i] = `instr(contract_json, ?) > 0`
	}
	jArgs := govAppendAnyArgs(govAppendAnyArgs(nil, allTargetIDs), allTargetIDs)
	if err := collectContracts(`
		SELECT support_contract_revision_id, successor_ref
		FROM support_contracts
		WHERE (`+strings.Join(conds, ` OR `)+`)
		  AND successor_ref NOT IN (`+ph+`)
	`, jArgs); err != nil {
		return 0, 0, err
	}

	contracts = uint32(len(contractMap))
	if len(contractMap) == 0 {
		return 0, 0, nil
	}

	succs := make([]string, 0, len(contractMap))
	seenSucc := make(map[string]struct{}, len(contractMap))
	for _, succ := range contractMap {
		if _, ok := seenSucc[succ]; !ok {
			seenSucc[succ] = struct{}{}
			succs = append(succs, succ)
		}
	}
	sph := opsPlaceholders(len(succs))
	pArgs := govAppendAnyArgs(govAppendAnyArgs(nil, succs), succs)
	n, err := opsQuerySingleInt64(conn, `
		SELECT COUNT(*) FROM procedures
		WHERE scope_kind = 'global'
		  AND is_current = 1
		  AND publication_state IN ('active_probationary', 'active_stable')
		  AND (revision_id IN (`+sph+`) OR procedure_id IN (`+sph+`))
	`, pArgs...)
	if err != nil {
		return 0, 0, err
	}
	return contracts, uint32(opsUint64(n)), nil
}

func maintDeriveDeletionGuards(conn *sqlite3.Conn, target model.ObjectDeletionTarget) (model.ObjectDeletionGuards, error) {
	switch target.Kind {
	case model.ProposalTargetAtom:
		return maintDeriveAtomDeletionGuards(conn, target)
	case model.ProposalTargetProcedure:
		return maintDeriveProcedureDeletionGuards(conn, target)
	case model.ProposalTargetCoreMembership:
		return maintDeriveCoreMembershipDeletionGuards(conn, target)
	default:
		return model.ObjectDeletionGuards{}, model.NewError(model.ErrorInvalidInput, "invalid object deletion target")
	}
}

func maintDeriveAtomDeletionGuards(conn *sqlite3.Conn, target model.ObjectDeletionTarget) (model.ObjectDeletionGuards, error) {
	type atomRow struct {
		kind        string
		scopeKind   string
		repoID      string
		wtID        string
		taskID      string
		subject     string
		predicate   string
		text        string
		revisionID  string
		payloadJSON string
	}
	row, err := govQueryRow(conn, `
		SELECT kind, scope_kind, COALESCE(repository_id, ''), COALESCE(worktree_id, ''), COALESCE(task_id, ''),
		       subject, predicate, text, revision_id, payload_json
		FROM atoms
		WHERE atom_id = ?
		ORDER BY is_current DESC, revision_id DESC
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) (atomRow, error) {
		return atomRow{
			kind:        stmt.ColumnText(0),
			scopeKind:   stmt.ColumnText(1),
			repoID:      stmt.ColumnText(2),
			wtID:        stmt.ColumnText(3),
			taskID:      stmt.ColumnText(4),
			subject:     stmt.ColumnText(5),
			predicate:   stmt.ColumnText(6),
			text:        stmt.ColumnText(7),
			revisionID:  stmt.ColumnText(8),
			payloadJSON: stmt.ColumnText(9),
		}, nil
	}, target.AtomID.String())
	if err != nil {
		return model.ObjectDeletionGuards{}, err
	}

	var atom model.Atom
	if json.Unmarshal([]byte(row.payloadJSON), &atom) == nil &&
		atom.Kind.Valid() &&
		atom.Scope.Validate() == nil {
		if atom.AtomID == "" {
			atom.AtomID = target.AtomID
		}
		if atom.RevisionID == "" {
			atom.RevisionID = model.RevisionID(row.revisionID)
		}
		cohortRefs, err := maintAtomSourceCohortRefs(conn, atom)
		if err != nil {
			return model.ObjectDeletionGuards{}, err
		}
		return model.DeriveAtomDeletionGuards(target.AtomID, atom.Kind, atom.Value, atom.Scope, cohortRefs)
	}

	// Fallback for minimal/synthetic atom rows whose payload_json omits full model fields.
	kind := model.AtomKind(row.kind)
	if !kind.Valid() {
		kind = model.AtomKindFact
	}
	scope, ok := maintScopeFromColumns(row.scopeKind, row.repoID, row.wtID, row.taskID)
	if !ok {
		scope = model.GlobalScope()
	}
	val := model.AtomValue{
		Text:                 row.text,
		Subject:              row.subject,
		Predicate:            row.predicate,
		Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
		CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
	relRefs, err := opsQueryStrings(conn, `
		SELECT target_id FROM relations
		WHERE relation_kind = 'atom_from_source_observation' AND source_id = ?
	`, row.revisionID)
	if err != nil {
		return model.ObjectDeletionGuards{}, err
	}
	return model.DeriveAtomDeletionGuards(target.AtomID, kind, val, scope, relRefs)
}

func maintAtomSourceCohortRefs(conn *sqlite3.Conn, atom model.Atom) ([]string, error) {
	if atom.AcceptedProposalRevisionID != nil {
		if refs, found, err := maintAcceptedProposalCohortRefsByRev(conn, atom.AcceptedProposalRevisionID.String(), func(p model.RevisionProposal) bool {
			return p.Acceptance != nil &&
				p.Acceptance.AcceptedTarget.Kind == model.AcceptedTargetAtom &&
				p.Acceptance.AcceptedTarget.AtomID == atom.AtomID &&
				p.Acceptance.AcceptedTarget.AtomRevisionID == atom.RevisionID
		}); err != nil {
			return nil, err
		} else if found {
			return refs, nil
		}
	}
	if refs, found, err := maintAcceptedProposalCohortRefsScan(conn, "atom", atom.RevisionID.String(), func(p model.RevisionProposal) bool {
		return p.Acceptance != nil &&
			p.Acceptance.AcceptedTarget.Kind == model.AcceptedTargetAtom &&
			p.Acceptance.AcceptedTarget.AtomID == atom.AtomID &&
			p.Acceptance.AcceptedTarget.AtomRevisionID == atom.RevisionID
	}); err != nil {
		return nil, err
	} else if found {
		return refs, nil
	}

	refs := make([]string, 0, len(atom.SourceObservationRefs)+len(atom.EvidenceRefs))
	for _, obs := range atom.SourceObservationRefs {
		refs = append(refs, obs.String())
	}
	refs = append(refs, atom.EvidenceRefs...)
	if len(refs) == 0 && atom.RevisionID != "" {
		relRefs, err := opsQueryStrings(conn, `
			SELECT target_id FROM relations
			WHERE relation_kind = 'atom_from_source_observation' AND source_id = ?
		`, atom.RevisionID.String())
		if err != nil {
			return nil, err
		}
		refs = append(refs, relRefs...)
	}
	return model.NormalizeDeletionGuardRefs(refs), nil
}

func maintDeriveProcedureDeletionGuards(conn *sqlite3.Conn, target model.ObjectDeletionTarget) (model.ObjectDeletionGuards, error) {
	type procRow struct {
		scopeKind   string
		repoID      string
		wtID        string
		title       string
		summary     string
		revisionID  string
		payloadJSON string
	}
	row, err := govQueryRow(conn, `
		SELECT scope_kind, COALESCE(repository_id, ''), COALESCE(worktree_id, ''),
		       title, summary, revision_id, payload_json
		FROM procedures
		WHERE procedure_id = ?
		ORDER BY is_current DESC, revision_id DESC
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) (procRow, error) {
		return procRow{
			scopeKind:   stmt.ColumnText(0),
			repoID:      stmt.ColumnText(1),
			wtID:        stmt.ColumnText(2),
			title:       stmt.ColumnText(3),
			summary:     stmt.ColumnText(4),
			revisionID:  stmt.ColumnText(5),
			payloadJSON: stmt.ColumnText(6),
		}, nil
	}, target.ProcedureID.String())
	if err != nil {
		return model.ObjectDeletionGuards{}, err
	}

	var procRev model.ProcedureRevision
	if json.Unmarshal([]byte(row.payloadJSON), &procRev) == nil &&
		procRev.Draft.Kind.Valid() &&
		procRev.Draft.Scope.ValidateForProcedure() == nil {
		if procRev.ProcedureID == "" {
			procRev.ProcedureID = target.ProcedureID
		}
		if procRev.RevisionID == "" {
			procRev.RevisionID = model.RevisionID(row.revisionID)
		}
		cohortRefs, err := maintProcedureSourceCohortRefs(conn, procRev)
		if err != nil {
			return model.ObjectDeletionGuards{}, err
		}
		return model.DeriveProcedureDeletionGuards(target.ProcedureID, procRev.Draft, cohortRefs)
	}

	// Fallback for minimal/synthetic procedure rows whose payload_json omits ProcedureDraft fields.
	scope, ok := maintScopeFromColumns(row.scopeKind, row.repoID, row.wtID, "")
	if !ok || scope.ValidateForProcedure() != nil {
		scope = model.GlobalScope()
	}
	draft := model.ProcedureDraft{
		Scope:   scope,
		Title:   row.title,
		Summary: row.summary,
		Kind:    model.ProcedureKindWorkflow,
	}
	return model.DeriveProcedureDeletionGuards(target.ProcedureID, draft, nil)
}

func maintProcedureSourceCohortRefs(conn *sqlite3.Conn, procRev model.ProcedureRevision) ([]string, error) {
	if refs, found, err := maintAcceptedProposalCohortRefsScan(conn, "procedure", procRev.RevisionID.String(), func(p model.RevisionProposal) bool {
		return p.Acceptance != nil &&
			p.Acceptance.AcceptedTarget.Kind == model.AcceptedTargetProcedure &&
			p.Acceptance.AcceptedTarget.ProcedureID == procRev.ProcedureID &&
			p.Acceptance.AcceptedTarget.ProcedureRevisionID == procRev.RevisionID
	}); err != nil {
		return nil, err
	} else if found {
		return refs, nil
	}
	return model.NormalizeDeletionGuardRefs(procRev.Draft.EvidenceRefs), nil
}

func maintDeriveCoreMembershipDeletionGuards(conn *sqlite3.Conn, target model.ObjectDeletionTarget) (model.ObjectDeletionGuards, error) {
	type cmRow struct {
		scopeKind   string
		repoID      string
		atomRevID   string
		memRevID    string
		payloadJSON string
	}
	row, err := govQueryRow(conn, `
		SELECT scope_kind, COALESCE(repository_id, ''), atom_revision_id, membership_revision_id, payload_json
		FROM core_memberships
		WHERE core_membership_id = ?
		ORDER BY is_current DESC, membership_revision_id DESC
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) (cmRow, error) {
		return cmRow{
			scopeKind:   stmt.ColumnText(0),
			repoID:      stmt.ColumnText(1),
			atomRevID:   stmt.ColumnText(2),
			memRevID:    stmt.ColumnText(3),
			payloadJSON: stmt.ColumnText(4),
		}, nil
	}, target.CoreMembershipID.String())
	if err != nil {
		return model.ObjectDeletionGuards{}, err
	}

	var cm ReviewCoreMembership
	_ = json.Unmarshal([]byte(row.payloadJSON), &cm)

	scopeIdentity := cm.ScopeIdentity
	if scopeIdentity.Validate() != nil {
		switch model.ScopeKind(row.scopeKind) {
		case model.ScopeRepository:
			if rid, parseErr := model.ParseRepositoryID(row.repoID); parseErr == nil {
				scopeIdentity = model.RepositoryCoreScope(rid)
			}
		case model.ScopeGlobal:
			scopeIdentity = model.GlobalCoreScope()
		}
	}
	atomRevID := cm.AtomRevisionID
	if atomRevID.Validate() != nil {
		atomRevID = model.RevisionID(row.atomRevID)
	}
	grantRev := cm.MembershipRevisionID
	if grantRev == "" {
		grantRev = model.RevisionID(row.memRevID)
	}
	if !cm.Active && cm.SupersedesMembershipRevisionID != nil && *cm.SupersedesMembershipRevisionID != "" {
		grantRev = *cm.SupersedesMembershipRevisionID
	}

	var cohortRefs []string
	if cm.CreatedByAcceptanceRef != "" {
		if refs, found, err := maintAcceptedProposalCohortRefsByRev(conn, cm.CreatedByAcceptanceRef.String(), func(p model.RevisionProposal) bool {
			return p.Acceptance != nil &&
				p.Acceptance.AcceptedTarget.Kind == model.AcceptedTargetCoreMembership &&
				p.Acceptance.AcceptedTarget.CoreMembershipID == target.CoreMembershipID &&
				p.Acceptance.AcceptedTarget.MembershipRevisionID == grantRev
		}); err != nil {
			return model.ObjectDeletionGuards{}, err
		} else if found {
			cohortRefs = refs
		}
	}
	if len(cohortRefs) == 0 && grantRev != "" {
		if refs, found, err := maintAcceptedProposalCohortRefsScan(conn, "core_membership", grantRev.String(), func(p model.RevisionProposal) bool {
			return p.Acceptance != nil &&
				p.Acceptance.AcceptedTarget.Kind == model.AcceptedTargetCoreMembership &&
				p.Acceptance.AcceptedTarget.CoreMembershipID == target.CoreMembershipID &&
				p.Acceptance.AcceptedTarget.MembershipRevisionID == grantRev
		}); err != nil {
			return model.ObjectDeletionGuards{}, err
		} else if found {
			cohortRefs = refs
		}
	}

	if atomRevID.Validate() == nil && scopeIdentity.Validate() == nil {
		return model.DeriveCoreMembershipDeletionGuards(target.CoreMembershipID, atomRevID, scopeIdentity, cohortRefs)
	}

	// Fallback for synthetic core_membership rows carrying non-UUID placeholder IDs.
	scopeStr := row.scopeKind
	if scopeIdentity.Validate() == nil {
		if b, mErr := codec.MarshalCanonical(scopeIdentity); mErr == nil {
			scopeStr = string(b)
		}
	}
	if scopeStr == "" {
		scopeStr = `{"kind":"global"}`
	}
	payloadStr := row.payloadJSON
	if payloadStr == "" {
		payloadStr = target.CoreMembershipID.String()
	}
	return model.DeriveObjectDeletionGuards(target, "core_membership", []string{payloadStr}, scopeStr, model.NormalizeDeletionGuardRefs(cohortRefs))
}

func maintAcceptedProposalCohortRefsByRev(conn *sqlite3.Conn, propRevID string, match func(model.RevisionProposal) bool) ([]string, bool, error) {
	raw, err := govQueryRow(conn, `
		SELECT payload_json FROM proposals
		WHERE proposal_revision_id = ? AND status = 'accepted'
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) (string, error) {
		return stmt.ColumnText(0), nil
	}, propRevID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var prop model.RevisionProposal
	if json.Unmarshal([]byte(raw), &prop) != nil || !match(prop) {
		return nil, false, nil
	}
	return model.NormalizeDeletionGuardRefs(prop.SourceCohortRefs), true, nil
}

func maintAcceptedProposalCohortRefsScan(
	conn *sqlite3.Conn,
	targetKind, revNeedle string,
	match func(model.RevisionProposal) bool,
) ([]string, bool, error) {
	if revNeedle == "" {
		return nil, false, nil
	}
	var foundRefs []string
	found := false
	err := govForEachRow(conn, `
		SELECT payload_json FROM proposals
		WHERE target_kind = ? AND status = 'accepted' AND instr(payload_json, ?) > 0
		ORDER BY updated_seq DESC
	`, func(stmt *sqlite3.Stmt) error {
		if found {
			return nil
		}
		var prop model.RevisionProposal
		if json.Unmarshal([]byte(stmt.ColumnText(0)), &prop) != nil {
			return nil
		}
		if match(prop) {
			foundRefs = model.NormalizeDeletionGuardRefs(prop.SourceCohortRefs)
			found = true
		}
		return nil
	}, targetKind, revNeedle)
	if err != nil {
		return nil, false, err
	}
	return foundRefs, found, nil
}

func maintScopeFromColumns(scopeKind, repoID, wtID, taskID string) (model.Scope, bool) {
	switch model.ScopeKind(scopeKind) {
	case model.ScopeGlobal:
		return model.GlobalScope(), true
	case model.ScopeRepository:
		rid, err := model.ParseRepositoryID(repoID)
		if err != nil {
			return model.Scope{}, false
		}
		return model.RepositoryScope(rid), true
	case model.ScopeWorktree:
		rid, err1 := model.ParseRepositoryID(repoID)
		wid, err2 := model.ParseWorktreeID(wtID)
		if err1 != nil || err2 != nil {
			return model.Scope{}, false
		}
		return model.WorktreeScope(rid, wid), true
	case model.ScopeTask:
		tid, err := model.ParseTaskID(taskID)
		if err != nil {
			return model.Scope{}, false
		}
		return model.TaskScope(tid), true
	default:
		return model.Scope{}, false
	}
}

func maintBuildPurgePreview(rx *store.ReadTx, dataDir string, repoID model.RepositoryID, expectedRev uint32) (*PurgePreviewResult, error) {
	meta, err := rx.GetStoreMeta()
	if err != nil {
		return nil, err
	}
	frontier := opsUint64(meta.SeqCounter)
	repoStr := repoID.String()

	// Already purged? -> NoDelta.
	if gen, err := govQueryRow(rx.Conn(), `SELECT deletion_generation FROM scope_purges WHERE repository_id = ?`, func(stmt *sqlite3.Stmt) (uint64, error) {
		return opsUint64(stmt.ColumnInt64(0)), nil
	}, repoStr); err == nil {
		revRef := fmt.Sprintf("repository-purge-generation-%d", gen)
		return &PurgePreviewResult{
			Frontier:           frontier,
			Status:             DeletionPreviewNoDelta,
			CurrentRevisionRef: &revRef,
		}, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}

	repoRow, err := rx.GetRepository(repoStr)
	if errors.Is(err, store.ErrNotFound) {
		return &PurgePreviewResult{Frontier: frontier, Status: DeletionPreviewUnavailable}, nil
	}
	if err != nil {
		return nil, err
	}
	actualRevRef := fmt.Sprintf("%s@%d", repoStr, repoRow.RepositoryRevision)
	if repoRow.RepositoryRevision != int64(expectedRev) {
		return &PurgePreviewResult{
			Frontier:           frontier,
			Status:             DeletionPreviewUnavailable,
			CurrentRevisionRef: &actualRevRef,
		}, nil
	}

	conn := rx.Conn()
	var qErr error
	countQ := func(q string, args ...any) uint32 {
		if qErr != nil {
			return 0
		}
		n, err := opsQuerySingleInt64(conn, q, args...)
		if err != nil {
			qErr = err
			return 0
		}
		return uint32(opsUint64(n))
	}

	closure, err := maintCollectRepoClosure(rx, repoStr)
	if err != nil {
		return nil, err
	}

	sessCnt := countQ(`SELECT COUNT(*) FROM sessions WHERE resolved_repository_id = ? OR prospective_repository_id = ?`, repoStr, repoStr)
	evCnt := countQ(`SELECT COUNT(*) FROM source_records WHERE repository_id = ?`, repoStr)
	wsCnt := countQ(`SELECT COUNT(DISTINCT workstream_id) FROM workstreams WHERE repository_id = ?`, repoStr)
	epCnt := countQ(`SELECT COUNT(DISTINCT episode_id) FROM work_episodes WHERE repository_id = ?`, repoStr)
	attCnt := countQ(`SELECT COUNT(DISTINCT attempt_id) FROM work_attempts WHERE repository_id = ?`, repoStr)
	resEvCnt := countQ(`SELECT COUNT(DISTINCT re.result_evidence_id) FROM result_evidence re JOIN work_attempts wa ON wa.attempt_id = re.attempt_id WHERE wa.repository_id = ?`, repoStr)
	artCnt := countQ(`SELECT COUNT(DISTINCT work_artifact_id) FROM work_artifacts WHERE repository_id = ?`, repoStr)
	recCnt := countQ(`SELECT COUNT(*) FROM recovery_bundles WHERE repository_id = ?`, repoStr)
	recallTrigCnt := countQ(`SELECT COUNT(*) FROM recall_triggers WHERE repository_id = ?`, repoStr)
	recallNeedCnt := countQ(`SELECT COUNT(*) FROM recall_needs WHERE repository_id = ?`, repoStr)
	if qErr != nil {
		return nil, qErr
	}

	atomIDSet := make(map[string]struct{})
	procIDSet := make(map[string]struct{})
	targetIDSet := make(map[string]struct{})
	addTarget := func(id string) {
		if id != "" {
			targetIDSet[id] = struct{}{}
		}
	}
	if err := govForEachRow(conn, `
		SELECT atom_id, revision_id, COALESCE(repository_id, ''),
		       COALESCE(worktree_id, ''), COALESCE(task_id, '')
		FROM atoms
	`, func(stmt *sqlite3.Stmt) error {
		aID := stmt.ColumnText(0)
		revID := stmt.ColumnText(1)
		rID := stmt.ColumnText(2)
		wID := stmt.ColumnText(3)
		tID := stmt.ColumnText(4)
		_, wtMatch := closure.repoWorktrees[wID]
		_, taskMatch := closure.repoTasks[tID]
		if rID == repoStr || (rID == "" && ((wID != "" && wtMatch) || (tID != "" && taskMatch))) {
			atomIDSet[aID] = struct{}{}
			addTarget(aID)
			addTarget(revID)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if err := govForEachRow(conn, `
		SELECT procedure_id, revision_id, COALESCE(repository_id, ''), COALESCE(worktree_id, '')
		FROM procedures
	`, func(stmt *sqlite3.Stmt) error {
		pID := stmt.ColumnText(0)
		revID := stmt.ColumnText(1)
		rID := stmt.ColumnText(2)
		wID := stmt.ColumnText(3)
		_, wtMatch := closure.repoWorktrees[wID]
		if rID == repoStr || (rID == "" && wID != "" && wtMatch) {
			procIDSet[pID] = struct{}{}
			addTarget(pID)
			addTarget(revID)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	atomCnt := uint32(len(atomIDSet))
	procCnt := uint32(len(procIDSet))
	repoTargetIDs := make([]string, 0, len(targetIDSet))
	for id := range targetIDSet {
		repoTargetIDs = append(repoTargetIDs, id)
	}
	sort.Strings(repoTargetIDs)

	// Exclusive vs shared CAS blobs.
	repoCAS, err := opsQueryStrings(conn, `
		SELECT DISTINCT cas_ref FROM source_records WHERE repository_id = ? AND archive_mode <> 'external_indexed' AND cas_ref <> ''
		UNION
		SELECT DISTINCT content_blob_ref FROM work_artifacts WHERE repository_id = ? AND content_blob_ref IS NOT NULL AND content_blob_ref <> ''
	`, repoStr, repoStr)
	if err != nil {
		return nil, err
	}
	var exclCAS, sharedCAS uint32
	var reclaimBytes uint64
	hasReclaim := false
	for _, ref := range repoCAS {
		otherCnt, err := opsQuerySingleInt64(conn, `
			SELECT (
				SELECT COUNT(*) FROM source_records WHERE cas_ref = ? AND (repository_id IS NULL OR repository_id <> ?)
			) + (
				SELECT COUNT(*) FROM work_artifacts WHERE content_blob_ref = ? AND (repository_id IS NULL OR repository_id <> ?)
			)
		`, ref, repoStr, ref, repoStr)
		if err != nil {
			return nil, err
		}
		if otherCnt > 0 {
			sharedCAS++
		} else {
			exclCAS++
			if sz, ok := maintCASBlobSize(dataDir, ref); ok {
				reclaimBytes += sz
				hasReclaim = true
			}
		}
	}
	var estBytes *uint64
	if hasReclaim || exclCAS == 0 {
		estBytes = &reclaimBytes
	}

	contractCnt, procHoldCnt, err := maintCountDownstreamImpacts(conn, repoTargetIDs)
	if err != nil {
		return nil, err
	}

	repoGlobalDepCnt, err := maintCountRepoDerivedGlobalDeps(
		conn, repoStr, closure.repoWorktrees, closure.repoTasks,
	)
	if err != nil {
		return nil, err
	}
	crossScopeCnt := uint32(len(closure.crossScopeTasks))
	relCnt := countQ(`SELECT COUNT(*) FROM relations WHERE source_id = ? OR target_id = ?`, repoStr, repoStr)
	if qErr != nil {
		return nil, qErr
	}

	blockers := make([]RepositoryPurgeBlocker, 0)
	if repoGlobalDepCnt > 0 {
		blockers = append(blockers, BlockerRepoDerivedGlobalDep)
	}
	if crossScopeCnt > 0 {
		blockers = append(blockers, BlockerCrossScopeDependency)
	}

	preview := &PurgePreviewDetails{
		RepositoryID:                           repoID,
		RepositoryRevision:                     expectedRev,
		DeletionGeneration:                     opsUint64(meta.ScopePurgeGeneration) + 1,
		PlannedExclusiveCasCount:               exclCAS,
		SharedCasRetainedCount:                 sharedCAS,
		RepositoryDerivedGlobalDependencyCount: repoGlobalDepCnt,
		AffectedSessionCount:                   sessCnt,
		AffectedEvidenceReceiptCaptureCount:    evCnt,
		AffectedWorkCount:                      wsCnt + epCnt + attCnt,
		AffectedAtomCount:                      atomCnt,
		AffectedProcedureCount:                 procCnt,
		AffectedResultEvidenceCount:            resEvCnt,
		AffectedArtifactCount:                  artCnt,
		AffectedRecoveryCount:                  recCnt,
		AffectedRecallDerivedCount:             recallTrigCnt + recallNeedCnt,
		RelationshipOnlyCount:                  relCnt,
		EstimatedReclaimableBytes:              estBytes,
		Blockers:                               blockers,
		DownstreamSupportRevalidationCount:     contractCnt,
		DependentProcedureReviewHoldCount:      procHoldCnt,
	}
	return &PurgePreviewResult{
		Frontier:           frontier,
		Status:             DeletionPreviewAvailable,
		Preview:            preview,
		PermitsPending:     len(blockers) == 0,
		CurrentRevisionRef: &actualRevRef,
	}, nil
}

type maintClosureEntityKind uint8

const (
	maintEntityAtom maintClosureEntityKind = iota + 1
	maintEntityProcedure
	maintEntityCoreMembership
	maintEntitySupportContract
)

type maintClosureEntity struct {
	kind maintClosureEntityKind
	id   string
}

type maintScopeInfo struct {
	kind   string
	repoID string
	wtID   string
	taskID string
}

func (s maintScopeInfo) isLocalToRepo(repoStr string, repoWorktrees, repoTasks map[string]struct{}) bool {
	switch s.kind {
	case "repository":
		return s.repoID == repoStr
	case "worktree":
		if s.repoID == repoStr {
			return true
		}
		_, ok := repoWorktrees[s.wtID]
		return s.wtID != "" && ok
	case "task":
		_, ok := repoTasks[s.taskID]
		return s.taskID != "" && ok
	default:
		return false
	}
}

type maintScopeJSON struct {
	Kind         string `json:"kind"`
	RepositoryID string `json:"repository_instance_id"`
	WorktreeID   string `json:"worktree_instance_id"`
	TaskID       string `json:"task_id"`
}

func (s maintScopeJSON) toScopeInfo() maintScopeInfo {
	return maintScopeInfo{
		kind:   s.Kind,
		repoID: s.RepositoryID,
		wtID:   s.WorktreeID,
		taskID: s.TaskID,
	}
}

type maintCoreScopeJSON struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

func (s maintCoreScopeJSON) toScopeInfo() maintScopeInfo {
	return maintScopeInfo{
		kind:   s.Kind,
		repoID: s.ID,
	}
}

type maintAtomPayloadRefs struct {
	ParentRevisionID *string `json:"parent_revision_id"`
	Value            struct {
		CriticalRevisionRefs []string `json:"critical_revision_refs"`
	} `json:"value"`
	SourceObservationRefs   []string `json:"source_observation_refs"`
	EvidenceRefs            []string `json:"evidence_refs"`
	SupersedesRevisionRefs  []string `json:"supersedes_revision_refs"`
	SupportsRevisionRefs    []string `json:"supports_revision_refs"`
	ContradictsRevisionRefs []string `json:"contradicts_revision_refs"`
}

type maintProcPayloadRefs struct {
	ParentRevisionID *string `json:"parent_revision_id"`
	Draft            struct {
		EvidenceRefs        []string `json:"evidence_refs"`
		SupportRevisionRefs []string `json:"support_revision_refs"`
	} `json:"draft"`
	EvidenceRefs        []string `json:"evidence_refs"`
	SupportRevisionRefs []string `json:"support_revision_refs"`
}

type maintCorePayloadRefs struct {
	AtomRevisionID                 string   `json:"atom_revision_id"`
	SupportContractRef             string   `json:"support_contract_ref"`
	AuthorizationRevisionRefs      []string `json:"authorization_revision_refs"`
	SupersedesMembershipRevisionID *string  `json:"supersedes_membership_revision_id"`
	CreatedByAcceptanceRef         string   `json:"created_by_acceptance_ref"`
}

type maintSupportContractPayloadRefs struct {
	SuccessorRef              string   `json:"successor_revision_or_membership_ref"`
	SupportRevisionRefs       []string `json:"support_revision_refs"`
	AuthorizationRevisionRefs []string `json:"authorization_revision_refs"`
	DependencyRefs            []string `json:"dependency_refs"`
}

type maintProposalJSON struct {
	TargetID *struct {
		Kind string `json:"kind"`
		ID   string `json:"id"`
	} `json:"target_id"`
	BaseRevisionID   *string  `json:"base_revision_id"`
	EvidenceRefs     []string `json:"evidence_refs"`
	SourceCohortRefs []string `json:"source_cohort_refs"`
	Payload          struct {
		Kind  string          `json:"kind"`
		Value json.RawMessage `json:"value"`
	} `json:"payload"`
}

type maintAtomDraftJSON struct {
	Scope maintScopeJSON `json:"scope"`
	Value struct {
		CriticalRevisionRefs []string `json:"critical_revision_refs"`
	} `json:"value"`
	SourceObservationRefs   []string `json:"source_observation_refs"`
	EvidenceRefs            []string `json:"evidence_refs"`
	SupersedesRevisionRefs  []string `json:"supersedes_revision_refs"`
	SupportsRevisionRefs    []string `json:"supports_revision_refs"`
	ContradictsRevisionRefs []string `json:"contradicts_revision_refs"`
}

type maintAtomProposalValueJSON struct {
	Operation          string               `json:"operation"`
	Draft              *maintAtomDraftJSON  `json:"draft"`
	MergedRevisionRefs []string             `json:"merged_revision_refs"`
	Drafts             []maintAtomDraftJSON `json:"drafts"`
}

type maintProcDraftJSON struct {
	Scope               maintScopeJSON `json:"scope"`
	EvidenceRefs        []string       `json:"evidence_refs"`
	SupportRevisionRefs []string       `json:"support_revision_refs"`
}

type maintProcProposalValueJSON struct {
	Operation          string              `json:"operation"`
	Draft              *maintProcDraftJSON `json:"draft"`
	MergedRevisionRefs []string            `json:"merged_revision_refs"`
}

type maintCoreProposalValueJSON struct {
	Action                    string             `json:"action"`
	AtomRevisionID            string             `json:"atom_revision_id"`
	CurrentAtomRevisionID     string             `json:"current_atom_revision_id"`
	ReplacementAtomRevisionID string             `json:"replacement_atom_revision_id"`
	LeftAtomRevisionID        string             `json:"left_atom_revision_id"`
	RightAtomRevisionID       string             `json:"right_atom_revision_id"`
	ScopeIdentity             maintCoreScopeJSON `json:"scope_identity"`
}

type maintRepoClosure struct {
	repoWorktrees   map[string]struct{}
	repoTasks       map[string]struct{}
	crossScopeTasks map[string]struct{}
}

func maintCollectRepoClosure(rx *store.ReadTx, repoStr string) (*maintRepoClosure, error) {
	conn := rx.Conn()
	repoWorktrees := make(map[string]struct{})
	if err := govForEachRow(conn, `
		SELECT DISTINCT worktree_id FROM worktrees WHERE repository_id = ?
	`, func(stmt *sqlite3.Stmt) error {
		if id := stmt.ColumnText(0); id != "" {
			repoWorktrees[id] = struct{}{}
		}
		return nil
	}, repoStr); err != nil {
		return nil, err
	}

	repoTasks := make(map[string]struct{})
	addTask := func(id string) {
		if id != "" {
			repoTasks[id] = struct{}{}
		}
	}

	// Collect all tasks directly or via worktrees / workstreams / episodes / sessions linked to repoStr.
	if err := govForEachRow(conn, `
		SELECT DISTINCT task_id FROM workstreams
		 WHERE repository_id = ?
		    OR ((repository_id IS NULL OR repository_id = ?)
		        AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?))
		UNION
		SELECT DISTINCT task_id FROM work_episodes
		 WHERE repository_id = ?
		    OR ((repository_id IS NULL OR repository_id = ?)
		        AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?))
		    OR workstream_id IN (
		        SELECT workstream_id FROM workstreams
		        WHERE repository_id = ?
		           OR ((repository_id IS NULL OR repository_id = ?)
		               AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?))
		    )
		UNION
		SELECT DISTINCT task_id FROM work_attempts
		 WHERE repository_id = ?
		    OR ((repository_id IS NULL OR repository_id = ?)
		        AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?))
		    OR workstream_id IN (
		        SELECT workstream_id FROM workstreams
		        WHERE repository_id = ?
		           OR ((repository_id IS NULL OR repository_id = ?)
		               AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?))
		    )
		UNION
		SELECT DISTINCT task_id FROM work_artifacts
		 WHERE task_id IS NOT NULL
		   AND (repository_id = ?
		        OR ((repository_id IS NULL OR repository_id = ?)
		            AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?)))
		UNION
		SELECT DISTINCT primary_task_id FROM work_bindings
		 WHERE primary_task_id IS NOT NULL
		   AND (repository_id = ?
		        OR ((repository_id IS NULL OR repository_id = ?)
		            AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?))
		        OR primary_workstream_id IN (
		            SELECT workstream_id FROM workstreams
		            WHERE repository_id = ?
		               OR ((repository_id IS NULL OR repository_id = ?)
		                   AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?))
		        ))
		UNION
		SELECT DISTINCT task_id FROM atoms
		 WHERE task_id IS NOT NULL
		   AND (repository_id = ?
		        OR ((repository_id IS NULL OR repository_id = ?)
		            AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?)))
		UNION
		SELECT DISTINCT task_id FROM proposals
		 WHERE task_id IS NOT NULL
		   AND (repository_id = ?
		        OR ((repository_id IS NULL OR repository_id = ?)
		            AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?)))
		UNION
		SELECT DISTINCT task_id FROM source_records
		 WHERE task_id IS NOT NULL
		   AND (repository_id = ?
		        OR ((repository_id IS NULL OR repository_id = ?)
		            AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?)))
		UNION
		SELECT DISTINCT task_id FROM semantic_digests
		 WHERE task_id IS NOT NULL
		   AND (repository_id = ?
		        OR ((repository_id IS NULL OR repository_id = ?)
		            AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?)))
		UNION
		SELECT DISTINCT e.task_id
		FROM work_episodes e
		JOIN episode_sessions es ON es.episode_id = e.episode_id
		JOIN sessions s ON s.session_id = es.session_id
		WHERE s.resolved_repository_id = ?
		   OR s.prospective_repository_id = ?
		   OR s.resolved_worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?)
		   OR s.prospective_worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?)
	`, func(stmt *sqlite3.Stmt) error {
		addTask(stmt.ColumnText(0))
		return nil
	},
		repoStr, repoStr, repoStr, // workstreams
		repoStr, repoStr, repoStr, repoStr, repoStr, repoStr, // work_episodes
		repoStr, repoStr, repoStr, repoStr, repoStr, repoStr, // work_attempts
		repoStr, repoStr, repoStr, // work_artifacts
		repoStr, repoStr, repoStr, repoStr, repoStr, repoStr, // work_bindings
		repoStr, repoStr, repoStr, // atoms
		repoStr, repoStr, repoStr, // proposals
		repoStr, repoStr, repoStr, // source_records
		repoStr, repoStr, repoStr, // semantic_digests
		repoStr, repoStr, repoStr, repoStr, // sessions -> episode_sessions -> work_episodes
	); err != nil {
		return nil, err
	}

	// Also collect tasks linked via tasks.payload_json.scope_memberships.
	if err := govForEachRow(conn, `SELECT task_id, payload_json FROM tasks`, func(stmt *sqlite3.Stmt) error {
		tid := stmt.ColumnText(0)
		raw := stmt.ColumnText(1)
		if tid == "" || raw == "" {
			return nil
		}
		var tp struct {
			ScopeMemberships []struct {
				RepositoryInstanceID *string  `json:"repository_instance_id"`
				RepositoryID         *string  `json:"repository_id"`
				WorktreeInstanceID   *string  `json:"worktree_instance_id"`
				WorktreeID           *string  `json:"worktree_id"`
				WorktreeInstanceIDs  []string `json:"worktree_instance_ids"`
				WorktreeIDs          []string `json:"worktree_ids"`
			} `json:"scope_memberships"`
		}
		if json.Unmarshal([]byte(raw), &tp) != nil {
			return nil
		}
		for _, sm := range tp.ScopeMemberships {
			if (sm.RepositoryInstanceID != nil && *sm.RepositoryInstanceID == repoStr) ||
				(sm.RepositoryID != nil && *sm.RepositoryID == repoStr) {
				addTask(tid)
				return nil
			}
			for _, wPtr := range []*string{sm.WorktreeInstanceID, sm.WorktreeID} {
				if wPtr != nil {
					if _, ok := repoWorktrees[*wPtr]; ok {
						addTask(tid)
						return nil
					}
				}
			}
			for _, w := range append(sm.WorktreeInstanceIDs, sm.WorktreeIDs...) {
				if _, ok := repoWorktrees[w]; ok {
					addTask(tid)
					return nil
				}
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}

	// Identify cross-scope tasks: any task in repoTasks whose controlling repos include
	// at least one non-purged repository != repoStr.
	purgedRepos := make(map[string]struct{})
	if err := govForEachRow(conn, `SELECT DISTINCT repository_id FROM scope_purges`, func(stmt *sqlite3.Stmt) error {
		if id := stmt.ColumnText(0); id != "" {
			purgedRepos[id] = struct{}{}
		}
		return nil
	}); err != nil {
		return nil, err
	}

	crossScopeTasks := make(map[string]struct{})
	checkOtherRepo := func(tid, rid string) bool {
		if rid == "" || rid == repoStr {
			return false
		}
		if _, purged := purgedRepos[rid]; purged {
			return false
		}
		crossScopeTasks[tid] = struct{}{}
		return true
	}
	checkOtherWt := func(tid, wtID string) (bool, error) {
		if wtID == "" {
			return false, nil
		}
		repos, err := revResolveWorktreeRepos(rx, wtID)
		if err != nil {
			return false, err
		}
		for _, r := range repos {
			if checkOtherRepo(tid, r.String()) {
				return true, nil
			}
		}
		return false, nil
	}

	for tid := range repoTasks {
		repos, err := rx.ResolveTaskControllingRepos(tid)
		if err != nil {
			return nil, err
		}
		matched := false
		for _, rid := range repos {
			if checkOtherRepo(tid, rid) {
				matched = true
				break
			}
		}
		if matched {
			continue
		}
		// Also check work_artifacts and episode_sessions -> sessions for cross-repo links.
		if err := govForEachRow(conn, `
			SELECT DISTINCT COALESCE(repository_id, ''), COALESCE(worktree_id, '')
			FROM work_artifacts WHERE task_id = ?
		`, func(stmt *sqlite3.Stmt) error {
			if matched {
				return nil
			}
			if checkOtherRepo(tid, stmt.ColumnText(0)) {
				matched = true
				return nil
			}
			hit, err := checkOtherWt(tid, stmt.ColumnText(1))
			if hit {
				matched = true
			}
			return err
		}, tid); err != nil {
			return nil, err
		}
		if matched {
			continue
		}
		if err := govForEachRow(conn, `
			SELECT DISTINCT COALESCE(s.resolved_repository_id, ''),
			                COALESCE(s.prospective_repository_id, ''),
			                COALESCE(s.resolved_worktree_id, ''),
			                COALESCE(s.prospective_worktree_id, '')
			FROM work_episodes e
			JOIN episode_sessions es ON es.episode_id = e.episode_id
			JOIN sessions s ON s.session_id = es.session_id
			WHERE e.task_id = ?
		`, func(stmt *sqlite3.Stmt) error {
			if matched {
				return nil
			}
			if checkOtherRepo(tid, stmt.ColumnText(0)) || checkOtherRepo(tid, stmt.ColumnText(1)) {
				matched = true
				return nil
			}
			for _, col := range []int{2, 3} {
				hit, err := checkOtherWt(tid, stmt.ColumnText(col))
				if err != nil {
					return err
				}
				if hit {
					matched = true
					return nil
				}
			}
			return nil
		}, tid); err != nil {
			return nil, err
		}
	}

	return &maintRepoClosure{
		repoWorktrees:   repoWorktrees,
		repoTasks:       repoTasks,
		crossScopeTasks: crossScopeTasks,
	}, nil
}

// maintCountRepoDerivedGlobalDeps computes the count of Global (non-repo-local)
// atoms, procedures, core memberships, support contracts, and open/deferred
// proposals that depend on target repository repoStr's closure (matching Rust
// projections.rs extend_repository_semantic_closure + proposal_references_repository_closure
// + proposal_targets_outside_repository).
func maintCountRepoDerivedGlobalDeps(
	conn *sqlite3.Conn, repoStr string, repoWorktrees, repoTasks map[string]struct{},
) (uint32, error) {
	repoRefSet := make(map[string]struct{})
	addRepoRef := func(ref string) {
		if ref != "" {
			repoRefSet[ref] = struct{}{}
		}
	}
	inRepoScope := func(rID, wID, tID string) bool {
		if rID == repoStr {
			return true
		}
		if rID != "" {
			return false
		}
		if wID != "" {
			if _, ok := repoWorktrees[wID]; ok {
				return true
			}
		}
		if tID != "" {
			if _, ok := repoTasks[tID]; ok {
				return true
			}
		}
		return false
	}

	if err := govForEachRow(conn, `
		SELECT source_observation_id, source_receipt_id,
		       COALESCE(repository_id, ''), COALESCE(worktree_id, ''), COALESCE(task_id, '')
		FROM source_records
	`, func(stmt *sqlite3.Stmt) error {
		if inRepoScope(stmt.ColumnText(2), stmt.ColumnText(3), stmt.ColumnText(4)) {
			addRepoRef(stmt.ColumnText(0))
			addRepoRef(stmt.ColumnText(1))
		}
		return nil
	}); err != nil {
		return 0, err
	}
	if err := govForEachRow(conn, `
		SELECT source_observation_id, source_receipt_id
		FROM source_records
		WHERE source_instance_id IN (
		    SELECT source_instance_id FROM sessions
		    WHERE source_instance_id IS NOT NULL
		      AND (resolved_repository_id = ? OR prospective_repository_id = ?)
		)
	`, func(stmt *sqlite3.Stmt) error {
		addRepoRef(stmt.ColumnText(0))
		addRepoRef(stmt.ColumnText(1))
		return nil
	}, repoStr, repoStr); err != nil {
		return 0, err
	}

	repoEpisodes := make(map[string]struct{})
	if err := govForEachRow(conn, `
		SELECT episode_id, revision_id,
		       COALESCE(repository_id, ''), COALESCE(worktree_id, ''), COALESCE(task_id, '')
		FROM work_episodes
	`, func(stmt *sqlite3.Stmt) error {
		if inRepoScope(stmt.ColumnText(2), stmt.ColumnText(3), stmt.ColumnText(4)) {
			epID := stmt.ColumnText(0)
			repoEpisodes[epID] = struct{}{}
			addRepoRef(epID)
			addRepoRef(stmt.ColumnText(1))
		}
		return nil
	}); err != nil {
		return 0, err
	}
	if err := govForEachRow(conn, `
		SELECT episode_id, revision_id
		FROM work_episodes
		WHERE workstream_id IN (SELECT workstream_id FROM workstreams WHERE repository_id = ?)
	`, func(stmt *sqlite3.Stmt) error {
		epID := stmt.ColumnText(0)
		repoEpisodes[epID] = struct{}{}
		addRepoRef(epID)
		addRepoRef(stmt.ColumnText(1))
		return nil
	}, repoStr); err != nil {
		return 0, err
	}

	if err := govForEachRow(conn, `
		SELECT semantic_digest_id, COALESCE(episode_id, ''),
		       COALESCE(repository_id, ''), COALESCE(worktree_id, ''), COALESCE(task_id, '')
		FROM semantic_digests
	`, func(stmt *sqlite3.Stmt) error {
		epID := stmt.ColumnText(1)
		_, epHit := repoEpisodes[epID]
		if epHit || inRepoScope(stmt.ColumnText(2), stmt.ColumnText(3), stmt.ColumnText(4)) {
			addRepoRef(stmt.ColumnText(0))
		}
		return nil
	}); err != nil {
		return 0, err
	}

	if err := govForEachRow(conn, `SELECT job_id FROM capability_inventories WHERE repository_id = ?`, func(stmt *sqlite3.Stmt) error {
		addRepoRef(stmt.ColumnText(0))
		return nil
	}, repoStr); err != nil {
		return 0, err
	}

	// 2. Build reverse dependency graph across atoms, procedures, core_memberships,
	// support_contracts, and typed relations.
	entityIDs := make(map[maintClosureEntity][]string)
	revToEntity := make(map[string]maintClosureEntity)
	scTargetEntity := make(map[string]maintClosureEntity)
	directEntities := make(map[maintClosureEntity]struct{})
	reverseDeps := make(map[string][]maintClosureEntity)
	atomScopeByRev := make(map[string]maintScopeInfo)
	procScopeByRev := make(map[string]maintScopeInfo)
	coreScopeByRev := make(map[string]maintScopeInfo)
	extraRelTargets := make(map[string][]string)

	var seeds []maintClosureEntity
	seedSet := make(map[maintClosureEntity]struct{})
	addSeed := func(ent maintClosureEntity) {
		if _, ok := seedSet[ent]; !ok {
			seedSet[ent] = struct{}{}
			seeds = append(seeds, ent)
		}
	}
	addDep := func(ent maintClosureEntity, dep string) {
		if dep == "" {
			return
		}
		if _, ok := repoRefSet[dep]; ok {
			addSeed(ent)
			return
		}
		reverseDeps[dep] = append(reverseDeps[dep], ent)
	}
	addDeps := func(ent maintClosureEntity, deps []string) {
		for _, dep := range deps {
			addDep(ent, dep)
		}
	}

	// 2a. Atoms.
	if err := govForEachRow(conn, `
		SELECT revision_id, atom_id, COALESCE(parent_revision_id, ''), scope_kind,
		       COALESCE(repository_id, ''), COALESCE(worktree_id, ''), COALESCE(task_id, ''),
		       payload_json
		FROM atoms
	`, func(stmt *sqlite3.Stmt) error {
		revID := stmt.ColumnText(0)
		atomID := stmt.ColumnText(1)
		parentRev := stmt.ColumnText(2)
		scope := maintScopeInfo{
			kind:   stmt.ColumnText(3),
			repoID: stmt.ColumnText(4),
			wtID:   stmt.ColumnText(5),
			taskID: stmt.ColumnText(6),
		}
		raw := stmt.ColumnText(7)

		ent := maintClosureEntity{kind: maintEntityAtom, id: atomID}
		entityIDs[ent] = append(entityIDs[ent], revID, atomID)
		revToEntity[revID] = ent
		revToEntity[atomID] = ent
		atomScopeByRev[revID] = scope
		if scope.isLocalToRepo(repoStr, repoWorktrees, repoTasks) {
			directEntities[ent] = struct{}{}
			addSeed(ent)
		}
		addDep(ent, parentRev)

		var parsed maintAtomPayloadRefs
		if raw != "" && json.Unmarshal([]byte(raw), &parsed) == nil {
			if parsed.ParentRevisionID != nil {
				addDep(ent, *parsed.ParentRevisionID)
			}
			addDeps(ent, parsed.Value.CriticalRevisionRefs)
			addDeps(ent, parsed.SourceObservationRefs)
			addDeps(ent, parsed.EvidenceRefs)
			addDeps(ent, parsed.SupersedesRevisionRefs)
			addDeps(ent, parsed.SupportsRevisionRefs)
			addDeps(ent, parsed.ContradictsRevisionRefs)
		}
		return nil
	}); err != nil {
		return 0, err
	}

	// 2b. Procedures.
	if err := govForEachRow(conn, `
		SELECT revision_id, procedure_id, scope_kind,
		       COALESCE(repository_id, ''), COALESCE(worktree_id, ''), payload_json
		FROM procedures
	`, func(stmt *sqlite3.Stmt) error {
		revID := stmt.ColumnText(0)
		procID := stmt.ColumnText(1)
		scope := maintScopeInfo{
			kind:   stmt.ColumnText(2),
			repoID: stmt.ColumnText(3),
			wtID:   stmt.ColumnText(4),
		}
		raw := stmt.ColumnText(5)

		ent := maintClosureEntity{kind: maintEntityProcedure, id: procID}
		entityIDs[ent] = append(entityIDs[ent], revID, procID)
		revToEntity[revID] = ent
		revToEntity[procID] = ent
		procScopeByRev[revID] = scope
		if scope.isLocalToRepo(repoStr, repoWorktrees, repoTasks) {
			directEntities[ent] = struct{}{}
			addSeed(ent)
		}

		var parsed maintProcPayloadRefs
		if raw != "" && json.Unmarshal([]byte(raw), &parsed) == nil {
			if parsed.ParentRevisionID != nil {
				addDep(ent, *parsed.ParentRevisionID)
			}
			addDeps(ent, parsed.Draft.EvidenceRefs)
			addDeps(ent, parsed.Draft.SupportRevisionRefs)
			addDeps(ent, parsed.EvidenceRefs)
			addDeps(ent, parsed.SupportRevisionRefs)
		}
		return nil
	}); err != nil {
		return 0, err
	}

	// 2c. Core memberships.
	if err := govForEachRow(conn, `
		SELECT membership_revision_id, core_membership_id, scope_kind,
		       COALESCE(repository_id, ''), atom_revision_id, support_contract_ref, payload_json
		FROM core_memberships
	`, func(stmt *sqlite3.Stmt) error {
		revID := stmt.ColumnText(0)
		coreID := stmt.ColumnText(1)
		scope := maintScopeInfo{
			kind:   stmt.ColumnText(2),
			repoID: stmt.ColumnText(3),
		}
		atomRevID := stmt.ColumnText(4)
		scRef := stmt.ColumnText(5)
		raw := stmt.ColumnText(6)

		ent := maintClosureEntity{kind: maintEntityCoreMembership, id: coreID}
		entityIDs[ent] = append(entityIDs[ent], revID, coreID)
		revToEntity[revID] = ent
		revToEntity[coreID] = ent
		coreScopeByRev[revID] = scope
		if scope.isLocalToRepo(repoStr, repoWorktrees, repoTasks) {
			directEntities[ent] = struct{}{}
			addSeed(ent)
		}
		addDep(ent, atomRevID)
		addDep(ent, scRef)

		var parsed maintCorePayloadRefs
		if raw != "" && json.Unmarshal([]byte(raw), &parsed) == nil {
			addDep(ent, parsed.AtomRevisionID)
			addDep(ent, parsed.SupportContractRef)
			addDeps(ent, parsed.AuthorizationRevisionRefs)
			if parsed.SupersedesMembershipRevisionID != nil {
				addDep(ent, *parsed.SupersedesMembershipRevisionID)
			}
			addDep(ent, parsed.CreatedByAcceptanceRef)
		}
		return nil
	}); err != nil {
		return 0, err
	}

	// 2d. Support contracts: attach to owning Global atom/procedure/core_membership
	// when resolved (avoiding double counting), or track standalone external contracts.
	if err := govForEachRow(conn, `
		SELECT support_contract_revision_id, successor_ref, contract_json
		FROM support_contracts
	`, func(stmt *sqlite3.Stmt) error {
		scID := stmt.ColumnText(0)
		succRef := stmt.ColumnText(1)
		raw := stmt.ColumnText(2)

		var parsed maintSupportContractPayloadRefs
		if raw != "" {
			_ = json.Unmarshal([]byte(raw), &parsed)
		}
		if succRef == "" {
			succRef = parsed.SuccessorRef
		}

		var targetEnt maintClosureEntity
		if owner, ok := revToEntity[succRef]; ok {
			targetEnt = owner
		} else {
			targetEnt = maintClosureEntity{kind: maintEntitySupportContract, id: scID}
		}
		scTargetEntity[scID] = targetEnt
		entityIDs[targetEnt] = append(entityIDs[targetEnt], scID)

		addDeps(targetEnt, parsed.SupportRevisionRefs)
		addDeps(targetEnt, parsed.AuthorizationRevisionRefs)
		addDeps(targetEnt, parsed.DependencyRefs)
		return nil
	}); err != nil {
		return 0, err
	}

	// 2e. Typed relations graph (covers atom_from_source_observation, atom_derived_from,
	// support_contract_supports_revision, support_contract_depends_on, etc.).
	if err := govForEachRow(conn, `
		SELECT relation_kind, source_id, target_id
		FROM relations
		WHERE relation_kind IN (
			'atom_from_source_observation',
			'atom_derived_from',
			'atom_supersedes',
			'atom_supports',
			'atom_contradicts',
			'procedure_from_source_observation',
			'procedure_derived_from',
			'support_contract_supports_revision',
			'support_contract_depends_on'
		)
	`, func(stmt *sqlite3.Stmt) error {
		srcID := stmt.ColumnText(1)
		dstID := stmt.ColumnText(2)
		if srcID == "" || dstID == "" {
			return nil
		}
		if ent, ok := revToEntity[srcID]; ok {
			addDep(ent, dstID)
		} else if ent, ok := scTargetEntity[srcID]; ok {
			addDep(ent, dstID)
		} else {
			extraRelTargets[srcID] = append(extraRelTargets[srcID], dstID)
		}
		return nil
	}); err != nil {
		return 0, err
	}

	// 3. BFS transitive semantic closure from repo seeds.
	closureIDs := make(map[string]struct{}, len(repoRefSet)+len(seeds)*2)
	for ref := range repoRefSet {
		closureIDs[ref] = struct{}{}
	}
	visited := make(map[maintClosureEntity]struct{}, len(seeds))
	queue := append([]maintClosureEntity(nil), seeds...)
	for len(queue) > 0 {
		ent := queue[0]
		queue = queue[1:]
		if _, seen := visited[ent]; seen {
			continue
		}
		visited[ent] = struct{}{}
		for _, id := range entityIDs[ent] {
			if id == "" {
				continue
			}
			if _, exists := closureIDs[id]; !exists {
				closureIDs[id] = struct{}{}
				for _, dependent := range reverseDeps[id] {
					if _, depSeen := visited[dependent]; !depSeen {
						queue = append(queue, dependent)
					}
				}
			}
		}
	}

	var depCount uint32
	for ent := range visited {
		if _, isDirect := directEntities[ent]; !isDirect {
			depCount++
		}
	}

	// 4. Scan current open/deferred proposals (pending, validating, deferred) and
	// count distinct proposals targeting Global / outside R1 that reference R1's closure.
	hasClosureRef := func(ref string) bool {
		if ref == "" {
			return false
		}
		_, ok := closureIDs[ref]
		return ok
	}
	hasAnyClosureRef := func(refs []string) bool {
		for _, r := range refs {
			if hasClosureRef(r) {
				return true
			}
		}
		return false
	}

	blockingProposals := make(map[string]struct{})
	if err := govForEachRow(conn, `
		SELECT proposal_id, proposal_revision_id, target_kind,
		       COALESCE(target_id, ''), COALESCE(base_revision_id, ''),
		       operation, COALESCE(scope_kind, ''), COALESCE(repository_id, ''),
		       COALESCE(worktree_id, ''), COALESCE(task_id, ''), payload_json
		FROM proposals
		WHERE is_current = 1
		  AND status IN ('pending', 'validating', 'deferred')
	`, func(stmt *sqlite3.Stmt) error {
		propID := stmt.ColumnText(0)
		propRevID := stmt.ColumnText(1)
		targetKind := stmt.ColumnText(2)
		targetID := stmt.ColumnText(3)
		baseRevID := stmt.ColumnText(4)
		sqlScope := maintScopeInfo{
			kind:   stmt.ColumnText(6),
			repoID: stmt.ColumnText(7),
			wtID:   stmt.ColumnText(8),
			taskID: stmt.ColumnText(9),
		}
		raw := stmt.ColumnText(10)

		var parsed maintProposalJSON
		hasParsed := raw != "" && json.Unmarshal([]byte(raw), &parsed) == nil
		if hasParsed {
			if targetID == "" && parsed.TargetID != nil {
				targetID = parsed.TargetID.ID
			}
			if baseRevID == "" && parsed.BaseRevisionID != nil {
				baseRevID = *parsed.BaseRevisionID
			}
		}

		refsClosure := hasClosureRef(targetID) ||
			hasClosureRef(baseRevID) ||
			hasAnyClosureRef(extraRelTargets[propRevID]) ||
			hasAnyClosureRef(extraRelTargets[propID])
		if hasParsed && !refsClosure {
			refsClosure = hasAnyClosureRef(parsed.EvidenceRefs) || hasAnyClosureRef(parsed.SourceCohortRefs)
		}

		targetsOutside := false
		resolvedScope := false

		if hasParsed && len(parsed.Payload.Value) > 0 {
			pKind := parsed.Payload.Kind
			if pKind == "" {
				pKind = targetKind
			}
			switch pKind {
			case "atom":
				var val maintAtomProposalValueJSON
				if json.Unmarshal(parsed.Payload.Value, &val) == nil {
					if !refsClosure && hasAnyClosureRef(val.MergedRevisionRefs) {
						refsClosure = true
					}
					checkAtomDraft := func(d *maintAtomDraftJSON) {
						if d == nil {
							return
						}
						sc := d.Scope.toScopeInfo()
						if sc.kind != "" {
							resolvedScope = true
							if sc.isLocalToRepo(repoStr, repoWorktrees, repoTasks) {
								refsClosure = true
							} else {
								targetsOutside = true
							}
						}
						if !refsClosure && (hasAnyClosureRef(d.SourceObservationRefs) ||
							hasAnyClosureRef(d.EvidenceRefs) ||
							hasAnyClosureRef(d.SupersedesRevisionRefs) ||
							hasAnyClosureRef(d.SupportsRevisionRefs) ||
							hasAnyClosureRef(d.ContradictsRevisionRefs) ||
							hasAnyClosureRef(d.Value.CriticalRevisionRefs)) {
							refsClosure = true
						}
					}
					checkAtomDraft(val.Draft)
					for i := range val.Drafts {
						checkAtomDraft(&val.Drafts[i])
					}
					if !targetsOutside {
						for _, mref := range val.MergedRevisionRefs {
							if msc, ok := atomScopeByRev[mref]; ok && !msc.isLocalToRepo(repoStr, repoWorktrees, repoTasks) {
								targetsOutside = true
								resolvedScope = true
								break
							}
						}
					}
					if !resolvedScope && baseRevID != "" {
						if bsc, ok := atomScopeByRev[baseRevID]; ok {
							resolvedScope = true
							targetsOutside = !bsc.isLocalToRepo(repoStr, repoWorktrees, repoTasks)
						}
					}
				}

			case "procedure":
				var val maintProcProposalValueJSON
				if json.Unmarshal(parsed.Payload.Value, &val) == nil {
					if !refsClosure && hasAnyClosureRef(val.MergedRevisionRefs) {
						refsClosure = true
					}
					if val.Draft != nil {
						sc := val.Draft.Scope.toScopeInfo()
						if sc.kind != "" {
							resolvedScope = true
							if sc.isLocalToRepo(repoStr, repoWorktrees, repoTasks) {
								refsClosure = true
							} else {
								targetsOutside = true
							}
						}
						if !refsClosure && (hasAnyClosureRef(val.Draft.EvidenceRefs) ||
							hasAnyClosureRef(val.Draft.SupportRevisionRefs)) {
							refsClosure = true
						}
					} else if baseRevID != "" {
						if bsc, ok := procScopeByRev[baseRevID]; ok {
							resolvedScope = true
							targetsOutside = !bsc.isLocalToRepo(repoStr, repoWorktrees, repoTasks)
						}
					}
					if !targetsOutside {
						for _, mref := range val.MergedRevisionRefs {
							if msc, ok := procScopeByRev[mref]; ok && !msc.isLocalToRepo(repoStr, repoWorktrees, repoTasks) {
								targetsOutside = true
								resolvedScope = true
								break
							}
						}
					}
				}

			case "core_membership":
				var val maintCoreProposalValueJSON
				if json.Unmarshal(parsed.Payload.Value, &val) == nil {
					sc := val.ScopeIdentity.toScopeInfo()
					if sc.kind != "" {
						resolvedScope = true
						if sc.isLocalToRepo(repoStr, repoWorktrees, repoTasks) {
							refsClosure = true
						} else {
							targetsOutside = true
						}
					}
					if !refsClosure && (hasClosureRef(val.AtomRevisionID) ||
						hasClosureRef(val.CurrentAtomRevisionID) ||
						hasClosureRef(val.ReplacementAtomRevisionID) ||
						hasClosureRef(val.LeftAtomRevisionID) ||
						hasClosureRef(val.RightAtomRevisionID)) {
						refsClosure = true
					}
				}
			}
		}

		if !resolvedScope {
			if sqlScope.kind != "" {
				targetsOutside = !sqlScope.isLocalToRepo(repoStr, repoWorktrees, repoTasks)
			} else if baseRevID != "" {
				if bsc, ok := atomScopeByRev[baseRevID]; ok {
					targetsOutside = !bsc.isLocalToRepo(repoStr, repoWorktrees, repoTasks)
				} else if bsc, ok := procScopeByRev[baseRevID]; ok {
					targetsOutside = !bsc.isLocalToRepo(repoStr, repoWorktrees, repoTasks)
				} else if bsc, ok := coreScopeByRev[baseRevID]; ok {
					targetsOutside = !bsc.isLocalToRepo(repoStr, repoWorktrees, repoTasks)
				}
			}
		}

		if refsClosure && targetsOutside {
			blockingProposals[propID] = struct{}{}
		}
		return nil
	}); err != nil {
		return 0, err
	}

	return depCount + uint32(len(blockingProposals)), nil
}

func maintCASBlobSize(dataDir, casRef string) (uint64, bool) {
	hexDigest, ok := strings.CutPrefix(casRef, "cas:")
	if !ok || len(hexDigest) != 64 {
		return 0, false
	}
	p := filepath.Join(dataDir, "cas", "blobs", hexDigest[:2], hexDigest[2:])
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size < 0 {
		return 0, false
	}
	return uint64(st.Size), true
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
		j := store.Job{
			JobID:             stmt.ColumnText(0),
			IdempotencyKey:    stmt.ColumnText(1),
			Kind:              stmt.ColumnText(2),
			TargetRevision:    stmt.ColumnText(3),
			TargetWatermark:   stmt.ColumnInt64(4),
			TargetGeneration:  stmt.ColumnInt64(5),
			AlgorithmRevision: stmt.ColumnText(6),
			ModelID:           govNullText(stmt, 7),
			Priority:          stmt.ColumnInt64(8),
			State:             stmt.ColumnText(9),
			Attempt:           stmt.ColumnInt64(10),
			LeaseUntilUS:      govNullInt64(stmt, 11),
			BackoffUntilUS:    govNullInt64(stmt, 12),
			BudgetJSON:        stmt.ColumnText(14),
			TerminalJSON:      govNullText(stmt, 15),
			OccurredAtUS:      stmt.ColumnInt64(16),
			UpdatedSeq:        stmt.ColumnInt64(17),
		}
		if blob := stmt.ColumnRawBlob(13); len(blob) == 32 {
			copy(j.ConfigHash[:], blob)
		}
		return j, nil
	}, opsJobKindCapabilityInventory, len(repoID)+1, repoID+"@")
}

func maintInventoryJobMatches(idemKey, wtID, contextRef string) bool {
	parts := strings.Split(idemKey, "|")
	return len(parts) == 3 && parts[1] == wtID && parts[2] == contextRef
}

func maintIsTerminalWorktreeLifecycle(lifecycle string) bool {
	return lifecycle == "archived" || lifecycle == "removed" || lifecycle == "pruned"
}

func maintActor(actor string) string {
	switch actor {
	case "web_user", "cli_admin", "mcp_client", "deep_dream", "mechanical_forgetting", "system":
		return actor
	default:
		return "web_user"
	}
}

func maintAuditPayload(v any) (string, error) {
	b, err := codec.MarshalCanonical(v)
	if err != nil {
		return "", model.NewError(model.ErrorInvalidInput, "failed to encode governance audit payload")
	}
	return string(b), nil
}

func maintLookupAuditReplay(
	r store.Reader,
	requestID, action, targetKind, targetID, payloadJSON string,
) (*ipc.HumanActionResult, bool, error) {
	ev, err := revFindAuditByRequestID(r, requestID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if ev.Action != action || ev.TargetKind != targetKind || ev.TargetID != targetID || ev.PayloadJSON != payloadJSON {
		return nil, false, model.NewError(model.ErrorIdempotencyConflict, "request_id already used with different payload")
	}
	revRef := ""
	if ev.ReviewDigest != nil {
		revRef = *ev.ReviewDigest
	}
	return maintApplied(revRef, ev.AuditID), true, nil
}

func maintApplied(revRef, auditRef string) *ipc.HumanActionResult {
	return &ipc.HumanActionResult{
		Status:             ipc.HumanActionApplied,
		CurrentRevisionRef: &revRef,
		AuditEventRef:      &auditRef,
	}
}

func maintNoDelta(revRef string) *ipc.HumanActionResult {
	return &ipc.HumanActionResult{
		Status:             ipc.HumanActionNoDelta,
		CurrentRevisionRef: &revRef,
	}
}

func maintConflict(revRef *string) *ipc.HumanActionResult {
	return &ipc.HumanActionResult{
		Status:             ipc.HumanActionConflict,
		CurrentRevisionRef: revRef,
	}
}

func maintUnavailable(reason string) *ipc.HumanActionResult {
	return &ipc.HumanActionResult{
		Status: ipc.HumanActionUnavailable,
		Reason: &reason,
	}
}

func maintUnwrapTxResult(result *ipc.HumanActionResult, txErr error) (*ipc.HumanActionResult, error) {
	if txErr != nil {
		var noop *opsNoopRollback
		if errors.As(txErr, &noop) {
			return noop.outcome, nil
		}
		return nil, opsMapStoreErr(txErr)
	}
	return result, nil
}
