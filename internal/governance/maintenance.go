package governance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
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

	actor := maintActor(req.Actor)
	contextRef := "root"
	if req.InventoryRef != nil {
		contextRef = req.InventoryRef.String()
	}
	auditAction := "repo_access_" + string(req.Action)
	reqPayloadJSON, err := maintAuditPayload(map[string]any{
		"repository_id":       req.RepositoryID.String(),
		"expected_revision":   req.ExpectedRepositoryRevision,
		"action":              string(req.Action),
		"worktree_id":         req.WorktreeID,
		"inventory_ref":       req.InventoryRef,
		"expected_frontier":   req.ExpectedFrontier,
	})
	if err != nil {
		return nil, err
	}

	var result *ipc.HumanActionResult
	txErr := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		// 1. Check idempotency replay in governance_audit_events.
		if replayed, ok, err := maintLookupAuditReplay(tx.Conn(), req.RequestID.String(), auditAction, "repository", req.RepositoryID.String(), reqPayloadJSON); err != nil {
			return err
		} else if ok {
			return &opsNoopRollback{outcome: replayed}
		}

		// 2. Check repository existence, purge state, frontier & revision.
		purged, err := tx.IsRepositoryPurged(req.RepositoryID.String())
		if err != nil {
			return err
		}
		if purged {
			return &opsNoopRollback{outcome: maintUnavailable("repository_purged")}
		}
		repoRow, err := tx.GetRepository(req.RepositoryID.String())
		if errors.Is(err, store.ErrNotFound) {
			return &opsNoopRollback{outcome: maintUnavailable("repository_missing")}
		}
		if err != nil {
			return err
		}

		priorFrontier := opsUint64(tx.Seq() - 1)
		currentRevRef := fmt.Sprintf("%s@%d", repoRow.RepositoryID, repoRow.RepositoryRevision)
		if priorFrontier != req.ExpectedFrontier || repoRow.RepositoryRevision != int64(req.ExpectedRepositoryRevision) {
			return &opsNoopRollback{outcome: maintConflict(&currentRevRef)}
		}

		// Find active capability_inventory_v1 jobs for this repo.
		activeJobs, err := maintListActiveInventoryJobs(tx.Conn(), req.RepositoryID.String())
		if err != nil {
			return err
		}

		nowUS := s.opsNowUS()
		var revisionRef string

		if req.Action == ipc.RepositoryAccessDisable {
			if repoRow.UserDisabled && len(activeJobs) == 0 {
				return &opsNoopRollback{outcome: maintNoDelta(currentRevRef)}
			}
			prevRev := repoRow.RepositoryRevision
			repoRow.PredecessorRevision = &prevRev
			repoRow.RepositoryRevision = prevRev + 1
			repoRow.UserDisabled = true
			repoRow.RecordedAtUS = nowUS
			repoRow.UpdatedSeq = tx.Seq()
			if err := tx.UpsertRepository(*repoRow); err != nil {
				return err
			}
			revisionRef = fmt.Sprintf("%s@%d", repoRow.RepositoryID, repoRow.RepositoryRevision)

			// Revoke active capability_inventory_v1 jobs for this repository.
			revokedTerm := `{"outcome":"failed","reason":"revoked"}`
			for _, j := range activeJobs {
				j.State = "failed"
				j.LeaseUntilUS = nil
				j.TerminalJSON = &revokedTerm
				j.UpdatedSeq = tx.Seq()
				if err := tx.UpsertJob(j); err != nil {
					return err
				}
			}
		} else {
			// Enable or Rescan.
			wt, err := tx.GetCurrentWorktree(req.WorktreeID.String())
			if errors.Is(err, store.ErrNotFound) {
				return &opsNoopRollback{outcome: maintUnavailable("worktree_missing")}
			}
			if err != nil {
				return err
			}
			if wt.RepositoryID != req.RepositoryID.String() || maintIsTerminalWorktreeLifecycle(wt.Lifecycle) || wt.CurrentPath == nil || *wt.CurrentPath == "" {
				return &opsNoopRollback{outcome: maintUnavailable("worktree_missing")}
			}
			if req.InventoryRef != nil {
				cnt, err := opsQuerySingleInt64(tx.Conn(), `
					SELECT COUNT(*) FROM capability_inventories
					WHERE job_id = ? AND repository_id = ? AND worktree_id = ?
				`, req.InventoryRef.String(), req.RepositoryID.String(), wt.WorktreeID)
				if err != nil {
					return err
				}
				if cnt == 0 {
					return model.NewError(model.ErrorInvalidInput, "referenced capability inventory does not exist")
				}
			}
			enable := req.Action == ipc.RepositoryAccessEnable
			if !enable && (repoRow.UserDisabled || repoRow.TrustRevoked) {
				return &opsNoopRollback{outcome: maintUnavailable("repository_disabled_or_revoked")}
			}

			prefix := "capability_inventory:scan:"
			if enable {
				prefix = "capability_inventory:enable:"
			}
			target := fmt.Sprintf("%s@%d", req.RepositoryID.String(), req.ExpectedRepositoryRevision)

			// Deduplicate identical already-active enable/scan job.
			for _, j := range activeJobs {
				if j.TargetRevision == target &&
					strings.HasPrefix(j.IdempotencyKey, prefix) &&
					maintInventoryJobMatches(j.IdempotencyKey, req.WorktreeID.String(), contextRef) {
					return &opsNoopRollback{outcome: maintNoDelta(j.JobID)}
				}
			}

			jobID := req.RequestID.String()
			job := store.Job{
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
				ConfigHash:        s.activeConfigHashBytes(),
				BudgetJSON:        `{"max_items":4096,"max_bytes":16777216,"max_wall_time_ms":30000}`,
				OccurredAtUS:      nowUS,
				UpdatedSeq:        tx.Seq(),
			}
			if err := tx.UpsertJob(job); err != nil {
				return err
			}
			revisionRef = jobID
		}

		auditID, err := maintRecordAudit(tx, req.RequestID.String(), actor, auditAction, "repository", req.RepositoryID.String(), &revisionRef, nowUS, reqPayloadJSON)
		if err != nil {
			return err
		}
		result = maintApplied(revisionRef, auditID)
		return nil
	})
	return maintUnwrapTxResult(result, txErr)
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

	actor := maintActor(req.Actor)
	targetKind := req.Target.KindName()
	targetID := req.Target.ObjectRef()
	reqPayloadJSON, err := maintAuditPayload(map[string]any{
		"target_kind":                  targetKind,
		"target_id":                    targetID,
		"expected_frontier":            req.ExpectedFrontier,
		"expected_revision_ids":        req.ExpectedRevisionIDs,
		"expected_deletion_generation": req.ExpectedDeletionGeneration,
	})
	if err != nil {
		return nil, err
	}

	var result *ipc.HumanActionResult
	txErr := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if replayed, ok, err := maintLookupAuditReplay(tx.Conn(), req.RequestID.String(), "forget", targetKind, targetID, reqPayloadJSON); err != nil {
			return err
		} else if ok {
			return &opsNoopRollback{outcome: replayed}
		}

		// Compute preview inside the exclusive write transaction (priorFrontier = tx.Seq() - 1).
		priorFrontier := opsUint64(tx.Seq() - 1)
		previewRes, err := maintBuildForgetPreview(tx.ReadTx, req.Target)
		if err != nil {
			return err
		}
		if previewRes.Status == DeletionPreviewNoDelta {
			if previewRes.CurrentRevisionRef != nil {
				return &opsNoopRollback{outcome: maintNoDelta(*previewRes.CurrentRevisionRef)}
			}
			return &opsNoopRollback{outcome: maintUnavailable("object_forget_unavailable")}
		}
		if priorFrontier != req.ExpectedFrontier {
			return &opsNoopRollback{outcome: maintConflict(previewRes.CurrentRevisionRef)}
		}
		if previewRes.Status == DeletionPreviewUnavailable || previewRes.Preview == nil {
			return &opsNoopRollback{outcome: maintUnavailable("object_forget_unavailable")}
		}

		if !slices.Equal(previewRes.Preview.ExactRevisionIDs, req.ExpectedRevisionIDs) ||
			previewRes.Preview.DeletionGeneration != req.ExpectedDeletionGeneration {
			revStr := previewRes.Preview.CurrentRevisionID.String()
			return &opsNoopRollback{outcome: maintConflict(&revStr)}
		}

		guards, err := maintDeriveDeletionGuards(tx.Conn(), req.Target)
		if err != nil {
			return err
		}

		exactRevStrs := make([]string, len(req.ExpectedRevisionIDs))
		for i, r := range req.ExpectedRevisionIDs {
			exactRevStrs[i] = r.String()
		}
		nowUS := s.opsNowUS()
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
			return err
		}

		revRef := fmt.Sprintf("deletion-generation-%d", forgetRes.DeletionGeneration)
		auditID, err := maintRecordAudit(tx, req.RequestID.String(), actor, "forget", targetKind, targetID, &revRef, nowUS, reqPayloadJSON)
		if err != nil {
			return err
		}
		result = maintApplied(revRef, auditID)
		return nil
	})
	return maintUnwrapTxResult(result, txErr)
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

	actor := maintActor(req.Actor)
	reqPayloadJSON, err := maintAuditPayload(map[string]any{
		"repository_id":                req.RepositoryID.String(),
		"repository_confirmation":      req.RepositoryConfirmation,
		"expected_frontier":            req.ExpectedFrontier,
		"expected_repository_revision": req.ExpectedRepositoryRevision,
		"expected_deletion_generation": req.ExpectedDeletionGeneration,
	})
	if err != nil {
		return nil, err
	}

	var result *ipc.HumanActionResult
	txErr := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if replayed, ok, err := maintLookupAuditReplay(tx.Conn(), req.RequestID.String(), "purge_repo", "repository", req.RepositoryID.String(), reqPayloadJSON); err != nil {
			return err
		} else if ok {
			return &opsNoopRollback{outcome: replayed}
		}

		priorFrontier := opsUint64(tx.Seq() - 1)
		previewRes, err := maintBuildPurgePreview(tx.ReadTx, s.store.DataDir(), req.RepositoryID, req.ExpectedRepositoryRevision)
		if err != nil {
			return err
		}
		if previewRes.Status == DeletionPreviewNoDelta {
			if previewRes.CurrentRevisionRef != nil {
				return &opsNoopRollback{outcome: maintNoDelta(*previewRes.CurrentRevisionRef)}
			}
			return &opsNoopRollback{outcome: maintUnavailable("repository_purge_unavailable")}
		}
		if priorFrontier != req.ExpectedFrontier {
			return &opsNoopRollback{outcome: maintConflict(previewRes.CurrentRevisionRef)}
		}
		if previewRes.Status == DeletionPreviewUnavailable || previewRes.Preview == nil {
			if previewRes.CurrentRevisionRef != nil {
				// Repository exists at a different revision.
				return &opsNoopRollback{outcome: maintConflict(previewRes.CurrentRevisionRef)}
			}
			return &opsNoopRollback{outcome: maintUnavailable("repository_purge_unavailable")}
		}
		if previewRes.Preview.DeletionGeneration != req.ExpectedDeletionGeneration ||
			previewRes.Preview.RepositoryRevision != req.ExpectedRepositoryRevision {
			revStr := fmt.Sprintf("%s@%d", req.RepositoryID.String(), previewRes.Preview.RepositoryRevision)
			return &opsNoopRollback{outcome: maintConflict(&revStr)}
		}
		if !previewRes.PermitsPending {
			return &opsNoopRollback{outcome: maintUnavailable("repository_purge_cross_scope_dependency_blocked")}
		}

		nowUS := s.opsNowUS()
		purgeRes, err := tx.PurgeRepository(store.PurgeRepositoryRequest{
			RepositoryID:       req.RepositoryID.String(),
			RepositoryRevision: int64(req.ExpectedRepositoryRevision),
			PurgeJobID:         req.RequestID.String(),
			RecordedAtUS:       nowUS,
			PayloadJSON:        reqPayloadJSON,
		})
		if err != nil {
			return err
		}

		revRef := fmt.Sprintf("repository-purge-generation-%d", purgeRes.DeletionGeneration)
		auditID, err := maintRecordAudit(tx, req.RequestID.String(), actor, "purge_repo", "repository", req.RepositoryID.String(), &revRef, nowUS, reqPayloadJSON)
		if err != nil {
			return err
		}
		result = maintApplied(revRef, auditID)
		return nil
	})
	return maintUnwrapTxResult(result, txErr)
}

// ============================================================================
// 4. 1-Click Dormant Wake
// ============================================================================

// WakeMemory restores a dormant or fading atom/procedure to active vitality
// (fade_multiplier_bps=10000, weak_streak=0, manual_wake_at_us=now).
// Rejects core_membership targets with ErrorInvalidInput, and refuses to wake
// forgotten memories (Unavailable: "memory_forgotten").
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

	actor := maintActor(req.Actor)
	targetKind := req.Target.KindName()
	targetID := req.Target.ObjectRef()
	reqPayloadJSON, err := maintAuditPayload(map[string]any{
		"target_kind":       targetKind,
		"target_id":         targetID,
		"expected_frontier": req.ExpectedFrontier,
	})
	if err != nil {
		return nil, err
	}

	var result *ipc.HumanActionResult
	txErr := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if replayed, ok, err := maintLookupAuditReplay(tx.Conn(), req.RequestID.String(), "wake", targetKind, targetID, reqPayloadJSON); err != nil {
			return err
		} else if ok {
			return &opsNoopRollback{outcome: replayed}
		}

		// Manual forget permanently suppresses wake.
		delCnt, err := opsQuerySingleInt64(tx.Conn(), `SELECT COUNT(*) FROM object_deletions WHERE target_kind = ? AND target_id = ?`, targetKind, targetID)
		if err != nil {
			return err
		}
		if delCnt > 0 {
			return &opsNoopRollback{outcome: maintUnavailable("memory_forgotten")}
		}

		var currentRevID string
		var repoID *string
		if req.Target.Kind == model.ProposalTargetAtom {
			a, err := tx.GetCurrentAtom(targetID)
			if errors.Is(err, store.ErrNotFound) {
				return &opsNoopRollback{outcome: maintUnavailable("memory_not_found")}
			}
			if err != nil {
				return err
			}
			currentRevID = a.RevisionID
			repoID = a.RepositoryID
		} else {
			p, err := tx.GetCurrentProcedure(targetID)
			if errors.Is(err, store.ErrNotFound) {
				return &opsNoopRollback{outcome: maintUnavailable("memory_not_found")}
			}
			if err != nil {
				return err
			}
			currentRevID = p.RevisionID
			repoID = p.RepositoryID
		}
		if repoID != nil {
			purged, err := tx.IsRepositoryPurged(*repoID)
			if err != nil {
				return err
			}
			if purged {
				return &opsNoopRollback{outcome: maintUnavailable("memory_forgotten")}
			}
		}

		nowUS := s.opsNowUS()
		if _, err := tx.RecordStrongUse(targetKind, targetID, nowUS, false, true); err != nil {
			return err
		}
		auditID, err := maintRecordAudit(tx, req.RequestID.String(), actor, "wake", targetKind, targetID, &currentRevID, nowUS, reqPayloadJSON)
		if err != nil {
			return err
		}
		result = maintApplied(currentRevID, auditID)
		return nil
	})
	return maintUnwrapTxResult(result, txErr)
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
		storeKind    string
		algoRev      string
		targetRev    string
		budgetJSON   string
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

	actor := maintActor(req.Actor)
	auditAction := "maintenance_" + string(req.JobKind)
	reqPayloadJSON, err := maintAuditPayload(map[string]any{
		"job_kind":          string(req.JobKind),
		"backup_job_id":     req.BackupJobID,
		"expected_frontier": req.ExpectedFrontier,
	})
	if err != nil {
		return nil, err
	}

	var result *ipc.HumanActionResult
	txErr := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if replayed, ok, err := maintLookupAuditReplay(tx.Conn(), req.RequestID.String(), auditAction, "job", jobID, reqPayloadJSON); err != nil {
			return err
		} else if ok {
			return &opsNoopRollback{outcome: replayed}
		}

		priorFrontier := opsUint64(tx.Seq() - 1)
		if priorFrontier != req.ExpectedFrontier {
			return &opsNoopRollback{outcome: maintConflict(nil)}
		}

		nowUS := s.opsNowUS()
		job := store.Job{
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
			ConfigHash:        s.activeConfigHashBytes(),
			BudgetJSON:        budgetJSON,
			OccurredAtUS:      nowUS,
			UpdatedSeq:        tx.Seq(),
		}
		if err := tx.UpsertJob(job); err != nil {
			return err
		}
		auditID, err := maintRecordAudit(tx, req.RequestID.String(), actor, auditAction, "job", jobID, &jobID, nowUS, reqPayloadJSON)
		if err != nil {
			return err
		}
		result = maintApplied(jobID, auditID)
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
	stmt, _, err := rx.Conn().Prepare(`SELECT deletion_generation FROM object_deletions WHERE target_kind = ? AND target_id = ?`)
	if err != nil {
		return nil, err
	}
	stmt.BindText(1, targetKind)
	stmt.BindText(2, targetID)
	if stmt.Step() {
		gen := opsUint64(stmt.ColumnInt64(0))
		stmt.Close()
		revRef := fmt.Sprintf("deletion-generation-%d", gen)
		return &ForgetPreviewResult{
			Frontier:                   frontier,
			Status:                     DeletionPreviewNoDelta,
			Preview:                    nil,
			CurrentRevisionRef:         &revRef,
			CoreMembershipAtomRetained: coreAtomRetained,
		}, nil
	}
	stepErr := stmt.Err()
	stmt.Close()
	if stepErr != nil {
		return nil, stepErr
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
	stmt, _, err := conn.Prepare(query)
	if err != nil {
		return nil, "", err
	}
	defer stmt.Close()
	stmt.BindText(1, targetID)
	var revs []string
	var cur string
	for stmt.Step() {
		rev := stmt.ColumnText(0)
		revs = append(revs, rev)
		if stmt.ColumnInt64(1) != 0 {
			cur = rev
		}
	}
	if err := stmt.Err(); err != nil {
		return nil, "", err
	}
	sort.Strings(revs)
	return revs, cur, nil
}

func maintCountSuppressionImpact(conn *sqlite3.Conn, targetID string, allTargetIDs []string) (sharedCnt, suppressedCnt uint32, err error) {
	ph := opsPlaceholders(len(allTargetIDs))
	candSet := make(map[string]struct{})

	args1 := make([]any, 0, 1+2*len(allTargetIDs))
	args1 = append(args1, targetID)
	for _, id := range allTargetIDs {
		args1 = append(args1, id)
	}
	for _, id := range allTargetIDs {
		args1 = append(args1, id)
	}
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

	args2 := make([]any, len(allTargetIDs))
	for i, id := range allTargetIDs {
		args2[i] = id
	}
	h2, err := opsQueryStrings(conn,
		`SELECT DISTINCT sr.suppression_ref_hash
		 FROM relations rel
		 JOIN source_records sr ON sr.source_observation_id = rel.target_id
		 WHERE rel.relation_kind = 'atom_from_source_observation'
		   AND rel.source_id IN (`+ph+`)
		   AND sr.suppression_ref_hash IS NOT NULL`,
		args2...)
	if err != nil {
		return 0, 0, err
	}
	for _, h := range h2 {
		candSet[h] = struct{}{}
	}

	for h := range candSet {
		cArgs := make([]any, 0, 2+len(allTargetIDs))
		cArgs = append(cArgs, h, targetID)
		for _, id := range allTargetIDs {
			cArgs = append(cArgs, id)
		}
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

	// Via relations.
	rArgs := make([]any, 0, 3*len(allTargetIDs))
	for range 3 {
		for _, id := range allTargetIDs {
			rArgs = append(rArgs, id)
		}
	}
	stmt, _, err := conn.Prepare(`
		SELECT sc.support_contract_revision_id, sc.successor_ref
		FROM support_contracts sc
		JOIN relations rel ON (rel.source_id = sc.support_contract_revision_id OR rel.target_id = sc.support_contract_revision_id)
		WHERE (rel.target_id IN (` + ph + `) OR rel.source_id IN (` + ph + `))
		  AND sc.successor_ref NOT IN (` + ph + `)
	`)
	if err != nil {
		return 0, 0, err
	}
	if err := opsBindArgs(stmt, rArgs); err != nil {
		stmt.Close()
		return 0, 0, err
	}
	for stmt.Step() {
		contractMap[stmt.ColumnText(0)] = stmt.ColumnText(1)
	}
	if err := stmt.Err(); err != nil {
		stmt.Close()
		return 0, 0, err
	}
	stmt.Close()

	// Via contract_json reference.
	conds := make([]string, len(allTargetIDs))
	jArgs := make([]any, 0, 2*len(allTargetIDs))
	for i, id := range allTargetIDs {
		conds[i] = `instr(contract_json, ?) > 0`
		jArgs = append(jArgs, id)
	}
	for _, id := range allTargetIDs {
		jArgs = append(jArgs, id)
	}
	stmt2, _, err := conn.Prepare(`
		SELECT support_contract_revision_id, successor_ref
		FROM support_contracts
		WHERE (` + strings.Join(conds, ` OR `) + `)
		  AND successor_ref NOT IN (` + ph + `)
	`)
	if err != nil {
		return 0, 0, err
	}
	if err := opsBindArgs(stmt2, jArgs); err != nil {
		stmt2.Close()
		return 0, 0, err
	}
	for stmt2.Step() {
		contractMap[stmt2.ColumnText(0)] = stmt2.ColumnText(1)
	}
	if err := stmt2.Err(); err != nil {
		stmt2.Close()
		return 0, 0, err
	}
	stmt2.Close()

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
	pArgs := make([]any, 0, 2*len(succs))
	for range 2 {
		for _, s := range succs {
			pArgs = append(pArgs, s)
		}
	}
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
	targetID := target.ObjectRef()
	var (
		semKind  string
		scopeID  string
		payloads []string
	)
	switch target.Kind {
	case model.ProposalTargetAtom:
		stmt, _, err := conn.Prepare(`SELECT kind, scope_kind, COALESCE(repository_id, ''), payload_json FROM atoms WHERE atom_id = ? ORDER BY revision_id ASC`)
		if err != nil {
			return model.ObjectDeletionGuards{}, err
		}
		stmt.BindText(1, targetID)
		for stmt.Step() {
			semKind = stmt.ColumnText(0)
			sk := stmt.ColumnText(1)
			rid := stmt.ColumnText(2)
			if rid != "" {
				scopeID = sk + ":" + rid
			} else {
				scopeID = sk
			}
			payloads = append(payloads, stmt.ColumnText(3))
		}
		stepErr := stmt.Err()
		stmt.Close()
		if stepErr != nil {
			return model.ObjectDeletionGuards{}, stepErr
		}
	case model.ProposalTargetProcedure:
		stmt, _, err := conn.Prepare(`SELECT scope_kind, COALESCE(repository_id, ''), payload_json FROM procedures WHERE procedure_id = ? ORDER BY revision_id ASC`)
		if err != nil {
			return model.ObjectDeletionGuards{}, err
		}
		stmt.BindText(1, targetID)
		for stmt.Step() {
			semKind = "procedure"
			sk := stmt.ColumnText(0)
			rid := stmt.ColumnText(1)
			if rid != "" {
				scopeID = sk + ":" + rid
			} else {
				scopeID = sk
			}
			payloads = append(payloads, stmt.ColumnText(2))
		}
		stepErr := stmt.Err()
		stmt.Close()
		if stepErr != nil {
			return model.ObjectDeletionGuards{}, stepErr
		}
	case model.ProposalTargetCoreMembership:
		stmt, _, err := conn.Prepare(`SELECT scope_kind, COALESCE(repository_id, ''), payload_json FROM core_memberships WHERE core_membership_id = ? ORDER BY membership_revision_id ASC`)
		if err != nil {
			return model.ObjectDeletionGuards{}, err
		}
		stmt.BindText(1, targetID)
		for stmt.Step() {
			semKind = "core_membership"
			sk := stmt.ColumnText(0)
			rid := stmt.ColumnText(1)
			if rid != "" {
				scopeID = sk + ":" + rid
			} else {
				scopeID = sk
			}
			payloads = append(payloads, stmt.ColumnText(2))
		}
		stepErr := stmt.Err()
		stmt.Close()
		if stepErr != nil {
			return model.ObjectDeletionGuards{}, stepErr
		}
	}
	if semKind == "" {
		semKind = target.KindName()
	}
	if scopeID == "" {
		scopeID = "global"
	}
	if len(payloads) == 0 {
		payloads = []string{targetID}
	}
	return model.DeriveObjectDeletionGuards(target, semKind, payloads, scopeID, []string{})
}

func maintBuildPurgePreview(rx *store.ReadTx, dataDir string, repoID model.RepositoryID, expectedRev uint32) (*PurgePreviewResult, error) {
	meta, err := rx.GetStoreMeta()
	if err != nil {
		return nil, err
	}
	frontier := opsUint64(meta.SeqCounter)
	repoStr := repoID.String()

	// Already purged? -> NoDelta.
	stmt, _, err := rx.Conn().Prepare(`SELECT deletion_generation FROM scope_purges WHERE repository_id = ?`)
	if err != nil {
		return nil, err
	}
	stmt.BindText(1, repoStr)
	if stmt.Step() {
		gen := opsUint64(stmt.ColumnInt64(0))
		stmt.Close()
		revRef := fmt.Sprintf("repository-purge-generation-%d", gen)
		return &PurgePreviewResult{
			Frontier:           frontier,
			Status:             DeletionPreviewNoDelta,
			Preview:            nil,
			PermitsPending:     false,
			CurrentRevisionRef: &revRef,
		}, nil
	}
	stepErr := stmt.Err()
	stmt.Close()
	if stepErr != nil {
		return nil, stepErr
	}

	repoRow, err := rx.GetRepository(repoStr)
	if errors.Is(err, store.ErrNotFound) {
		return &PurgePreviewResult{
			Frontier:           frontier,
			Status:             DeletionPreviewUnavailable,
			Preview:            nil,
			PermitsPending:     false,
			CurrentRevisionRef: nil,
		}, nil
	}
	if err != nil {
		return nil, err
	}
	actualRevRef := fmt.Sprintf("%s@%d", repoStr, repoRow.RepositoryRevision)
	if repoRow.RepositoryRevision != int64(expectedRev) {
		return &PurgePreviewResult{
			Frontier:           frontier,
			Status:             DeletionPreviewUnavailable,
			Preview:            nil,
			PermitsPending:     false,
			CurrentRevisionRef: &actualRevRef,
		}, nil
	}

	conn := rx.Conn()
	countQ := func(q string, args ...any) (uint32, error) {
		n, err := opsQuerySingleInt64(conn, q, args...)
		return uint32(opsUint64(n)), err
	}

	sessCnt, err := countQ(`SELECT COUNT(*) FROM sessions WHERE resolved_repository_id = ? OR prospective_repository_id = ?`, repoStr, repoStr)
	if err != nil {
		return nil, err
	}
	evCnt, err := countQ(`SELECT COUNT(*) FROM source_records WHERE repository_id = ?`, repoStr)
	if err != nil {
		return nil, err
	}
	wsCnt, err := countQ(`SELECT COUNT(DISTINCT workstream_id) FROM workstreams WHERE repository_id = ?`, repoStr)
	if err != nil {
		return nil, err
	}
	epCnt, err := countQ(`SELECT COUNT(DISTINCT episode_id) FROM work_episodes WHERE repository_id = ?`, repoStr)
	if err != nil {
		return nil, err
	}
	attCnt, err := countQ(`SELECT COUNT(DISTINCT attempt_id) FROM work_attempts WHERE repository_id = ?`, repoStr)
	if err != nil {
		return nil, err
	}
	atomCnt, err := countQ(`SELECT COUNT(DISTINCT atom_id) FROM atoms WHERE repository_id = ?`, repoStr)
	if err != nil {
		return nil, err
	}
	procCnt, err := countQ(`SELECT COUNT(DISTINCT procedure_id) FROM procedures WHERE repository_id = ?`, repoStr)
	if err != nil {
		return nil, err
	}
	resEvCnt, err := countQ(`SELECT COUNT(DISTINCT re.result_evidence_id) FROM result_evidence re JOIN work_attempts wa ON wa.attempt_id = re.attempt_id WHERE wa.repository_id = ?`, repoStr)
	if err != nil {
		return nil, err
	}
	artCnt, err := countQ(`SELECT COUNT(DISTINCT work_artifact_id) FROM work_artifacts WHERE repository_id = ?`, repoStr)
	if err != nil {
		return nil, err
	}
	recCnt, err := countQ(`SELECT COUNT(*) FROM recovery_bundles WHERE repository_id = ?`, repoStr)
	if err != nil {
		return nil, err
	}
	recallTrigCnt, err := countQ(`SELECT COUNT(*) FROM recall_triggers WHERE repository_id = ?`, repoStr)
	if err != nil {
		return nil, err
	}
	recallNeedCnt, err := countQ(`SELECT COUNT(*) FROM recall_needs WHERE repository_id = ?`, repoStr)
	if err != nil {
		return nil, err
	}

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

	// Collect repo atom & procedure revision IDs for downstream Global cascade & blocker checks.
	repoTargetIDs, err := opsQueryStrings(conn, `
		SELECT revision_id FROM atoms WHERE repository_id = ?
		UNION SELECT atom_id FROM atoms WHERE repository_id = ?
		UNION SELECT revision_id FROM procedures WHERE repository_id = ?
		UNION SELECT procedure_id FROM procedures WHERE repository_id = ?
	`, repoStr, repoStr, repoStr, repoStr)
	if err != nil {
		return nil, err
	}
	contractCnt, procHoldCnt, err := maintCountDownstreamImpacts(conn, repoTargetIDs)
	if err != nil {
		return nil, err
	}

	// Check repository-derived Global dependencies (surviving global atoms referencing
	// this repository's source observations via atom_from_source_observation OR derived
	// from this repository's atoms via atom_derived_from).
	repoGlobalDepCnt, err := countQ(`
		SELECT COUNT(DISTINCT rev_id) FROM (
			SELECT a.revision_id AS rev_id
			FROM atoms a
			JOIN relations rel ON rel.source_id = a.revision_id AND rel.relation_kind = 'atom_from_source_observation'
			JOIN source_records sr ON sr.source_observation_id = rel.target_id
			WHERE a.scope_kind = 'global'
			  AND a.is_current = 1
			  AND sr.repository_id = ?
			UNION
			SELECT a.revision_id AS rev_id
			FROM atoms a
			JOIN relations rel ON rel.source_id = a.revision_id AND rel.relation_kind = 'atom_derived_from'
			JOIN atoms ra ON (ra.revision_id = rel.target_id OR ra.atom_id = rel.target_id)
			WHERE a.scope_kind = 'global'
			  AND a.is_current = 1
			  AND ra.repository_id = ?
		)
	`, repoStr, repoStr)
	if err != nil {
		return nil, err
	}

	// Check cross-scope task dependency (a task linked to both this repo and another repo).
	crossScopeCnt, err := countQ(`
		SELECT COUNT(DISTINCT w1.task_id)
		FROM workstreams w1
		JOIN workstreams w2 ON w2.task_id = w1.task_id
		WHERE w1.repository_id = ?
		  AND w2.repository_id IS NOT NULL
		  AND w2.repository_id <> ?
	`, repoStr, repoStr)
	if err != nil {
		return nil, err
	}

	blockers := make([]RepositoryPurgeBlocker, 0)
	if repoGlobalDepCnt > 0 {
		blockers = append(blockers, BlockerRepoDerivedGlobalDep)
	}
	if crossScopeCnt > 0 {
		blockers = append(blockers, BlockerCrossScopeDependency)
	}

	relCnt, err := countQ(`SELECT COUNT(*) FROM relations WHERE source_id = ? OR target_id = ?`, repoStr, repoStr)
	if err != nil {
		return nil, err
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
	stmt, _, err := conn.Prepare(`
		SELECT job_id, idempotency_key, kind, target_revision, target_watermark, target_generation,
		       algorithm_revision, model_id, priority, state, attempt, lease_until_us, backoff_until_us,
		       config_hash, budget_json, terminal_json, occurred_at_us, updated_seq
		FROM jobs
		WHERE kind = ? AND state IN ('queued', 'leased') AND substr(target_revision, 1, ?) = ?
		ORDER BY updated_seq DESC, job_id DESC
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, opsJobKindCapabilityInventory)
	stmt.BindInt64(2, int64(len(repoID)+1))
	stmt.BindText(3, repoID+"@")

	out := make([]store.Job, 0)
	for stmt.Step() {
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
		out = append(out, j)
	}
	return out, stmt.Err()
}

func maintInventoryJobMatches(idemKey, wtID, contextRef string) bool {
	parts := strings.Split(idemKey, "|")
	return len(parts) == 3 && parts[1] == wtID && parts[2] == contextRef
}

func maintIsTerminalWorktreeLifecycle(lifecycle string) bool {
	switch lifecycle {
	case "archived", "removed", "pruned":
		return true
	default:
		return false
	}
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
	conn *sqlite3.Conn,
	requestID, action, targetKind, targetID, payloadJSON string,
) (*ipc.HumanActionResult, bool, error) {
	stmt, _, err := conn.Prepare(`
		SELECT audit_id, action, target_kind, target_id, review_digest, payload_json
		FROM governance_audit_events
		WHERE request_id = ?
	`)
	if err != nil {
		return nil, false, err
	}
	defer stmt.Close()
	stmt.BindText(1, requestID)
	if !stmt.Step() {
		return nil, false, stmt.Err()
	}
	auditID := stmt.ColumnText(0)
	same := stmt.ColumnText(1) == action &&
		stmt.ColumnText(2) == targetKind &&
		stmt.ColumnText(3) == targetID &&
		stmt.ColumnText(5) == payloadJSON
	var revRef string
	if stmt.ColumnType(4) != sqlite3.NULL {
		revRef = stmt.ColumnText(4)
	}
	if !same {
		return nil, false, model.NewError(model.ErrorIdempotencyConflict, "request_id already used with different payload")
	}
	return maintApplied(revRef, auditID), true, nil
}

func maintRecordAudit(
	tx *store.Tx,
	requestID, actor, action, targetKind, targetID string,
	revisionRef *string,
	occurredAtUS int64,
	payloadJSON string,
) (string, error) {
	auditUUID, err := opsNewUUIDv7()
	if err != nil {
		return "", err
	}
	auditID := "audit:" + auditUUID
	_, err = tx.InsertGovernanceAuditEvent(store.GovernanceAuditEvent{
		AuditID:      auditID,
		RequestID:    requestID,
		Actor:        actor,
		Action:       action,
		TargetKind:   targetKind,
		TargetID:     targetID,
		ReviewDigest: revisionRef,
		OccurredAtUS: occurredAtUS,
		UpdatedSeq:   tx.Seq(),
		PayloadJSON:  payloadJSON,
	})
	if err != nil {
		return "", err
	}
	return auditID, nil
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

// Keep unused stdlib imports clean.
var _ = json.Valid
var _ = os.ErrExist
