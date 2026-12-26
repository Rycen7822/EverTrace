package ops

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/storage/store"
)

type ForgetObjectRequest struct {
	RequestID                  model.RequestID            `json:"request_id"`
	ExpectedFrontier           uint64                     `json:"expected_frontier"`
	Target                     model.ObjectDeletionTarget `json:"target"`
	ExpectedRevisionIDs        []model.RevisionID         `json:"expected_revision_ids"`
	ExpectedDeletionGeneration uint64                     `json:"expected_deletion_generation"`
	Actor                      string                     `json:"-"`
}

type PurgeRepositoryRequest struct {
	RequestID                  model.RequestID    `json:"request_id"`
	ExpectedFrontier           uint64             `json:"expected_frontier"`
	RepositoryID               model.RepositoryID `json:"repository_id"`
	RepositoryConfirmation     string             `json:"repository_confirmation"`
	ExpectedRepositoryRevision uint32             `json:"expected_repository_revision"`
	ExpectedDeletionGeneration uint64             `json:"expected_deletion_generation"`
	Actor                      string             `json:"-"`
}

type WakeMemoryRequest struct {
	RequestID        model.RequestID            `json:"request_id"`
	ExpectedFrontier uint64                     `json:"expected_frontier"`
	Target           model.ObjectDeletionTarget `json:"target"`
	Actor            string                     `json:"-"`
}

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

type MaintenanceJobRequest struct {
	RequestID        model.RequestID    `json:"request_id"`
	ExpectedFrontier uint64             `json:"expected_frontier"`
	JobKind          MaintenanceJobKind `json:"job_kind"`
	BackupJobID      *model.JobID       `json:"backup_job_id"`
	Actor            string             `json:"-"`
}

func (s *Service) ForgetObject(ctx context.Context, req ForgetObjectRequest) (*ipc.HumanActionResult, error) {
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

func (s *Service) PurgeRepository(ctx context.Context, req PurgeRepositoryRequest) (*ipc.HumanActionResult, error) {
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

// WakeMemory restores a non-forgotten atom or procedure (never core_membership) without incrementing strong_use_count.
// Any configured VitalitySyncHook runs strictly post-commit.
func (s *Service) WakeMemory(ctx context.Context, req WakeMemoryRequest) (*ipc.HumanActionResult, error) {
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
		deleted, err := store.IsObjectDeleted(tx, targetKind, targetID)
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
		wtMap, err := store.ResolveWorktreeReposBatch(tx.Context(), tx, []string{*wtID})
		if err != nil {
			return false, err
		}
		for _, rid := range wtMap[*wtID] {
			purged, err := tx.IsRepositoryPurged(rid)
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

func (s *Service) EnqueueMaintenanceJob(ctx context.Context, req MaintenanceJobRequest) (*ipc.HumanActionResult, error) {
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

func (s *Service) opsRunAuditedTx(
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
		auditID, _, err := tx.RecordGovernanceAudit(requestID.String(), actor, action, targetKind, targetID, &revRef, nowUS, reqPayloadJSON)
		if err != nil {
			return err
		}
		result = maintApplied(revRef, auditID)
		return nil
	})
	return maintUnwrapTxResult(result, txErr)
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
	tx *store.Tx,
	requestID, action, targetKind, targetID, payloadJSON string,
) (*ipc.HumanActionResult, bool, error) {
	ev, err := tx.GetGovernanceAuditByRequestID(requestID)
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
