package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"evertrace/internal/store"

	"github.com/google/uuid"
)

// PurgeObject executes a single-transaction irreversible object hard purge
// (atom | procedure | core_membership), optionally enforcing an expected
// object_deletion_generation guard and recording an idempotent governance audit
// event. All entity rows, dependent proposals/vitality/relations, search_docs,
// FTS5 rows, and cascading search_vectors are wiped atomically alongside
// permanent tombstones and unshared suppression_hashes.
func (s *Service) PurgeObject(ctx context.Context, req ObjectForgetReq) (*store.ForgetObjectResult, error) {
	if s == nil || s.store == nil {
		return nil, ErrInvalidRecord
	}
	var res *store.ForgetObjectResult
	err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if req.ExpectedDeletionGeneration != nil {
			meta, err := tx.GetStoreMeta()
			if err != nil {
				return err
			}
			if meta.ObjectDeletionGeneration != *req.ExpectedDeletionGeneration {
				return fmt.Errorf("%w: expected object_deletion_generation=%d, got %d",
					ErrConflict, *req.ExpectedDeletionGeneration, meta.ObjectDeletionGeneration)
			}
		}

		recordedAt := req.RecordedAtUS
		if recordedAt <= 0 {
			recordedAt = s.clock().UnixMicro()
			req.RecordedAtUS = recordedAt
		}

		if req.RequestID != "" {
			actor := req.Actor
			if actor == "" {
				actor = "cli_admin"
			}
			auditPayload, _ := json.Marshal(struct {
				TargetKind string `json:"target_kind"`
				TargetID   string `json:"target_id"`
			}{TargetKind: req.TargetKind, TargetID: req.TargetID})
			auditUUID, err := uuid.NewV7()
			if err != nil {
				return err
			}
			replayed, err := tx.InsertGovernanceAuditEvent(store.GovernanceAuditEvent{
				AuditID:      "audit:" + auditUUID.String(),
				RequestID:    req.RequestID,
				Actor:        actor,
				Action:       "forget",
				TargetKind:   req.TargetKind,
				TargetID:     req.TargetID,
				OccurredAtUS: recordedAt,
				UpdatedSeq:   tx.Seq(),
				PayloadJSON:  string(auditPayload),
			})
			if err != nil {
				if errors.Is(err, store.ErrConflict) {
					return fmt.Errorf("%w: %v", ErrConflict, err)
				}
				return err
			}
			if replayed {
				res = &store.ForgetObjectResult{}
				return nil
			}
		}

		var err error
		res, err = tx.ForgetObject(req.ForgetObjectRequest)
		return err
	})
	return res, err
}

// PurgeRepository executes a single-transaction irreversible repository scope
// purge across all tables (sessions, watermarks, source_records, work_bindings,
// recovery_bundles, episodes, atoms, procedures, search_docs/FTS5/vectors,
// active jobs) with optional scope_purge_generation check and permanent
// scope_purges tombstone so late in-flight captures are dropped fail-closed.
func (s *Service) PurgeRepository(ctx context.Context, req RepoScopePurgeReq) (*store.PurgeRepositoryResult, error) {
	if s == nil || s.store == nil {
		return nil, ErrInvalidRecord
	}
	var res *store.PurgeRepositoryResult
	err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if req.ExpectedPurgeGeneration != nil {
			meta, err := tx.GetStoreMeta()
			if err != nil {
				return err
			}
			if meta.ScopePurgeGeneration != *req.ExpectedPurgeGeneration {
				return fmt.Errorf("%w: expected scope_purge_generation=%d, got %d",
					ErrConflict, *req.ExpectedPurgeGeneration, meta.ScopePurgeGeneration)
			}
		}

		recordedAt := req.RecordedAtUS
		if recordedAt <= 0 {
			recordedAt = s.clock().UnixMicro()
			req.RecordedAtUS = recordedAt
		}

		if req.RequestID != "" {
			actor := req.Actor
			if actor == "" {
				actor = "cli_admin"
			}
			auditPayload, _ := json.Marshal(struct {
				RepositoryID string `json:"repository_id"`
			}{RepositoryID: req.RepositoryID})
			auditUUID, err := uuid.NewV7()
			if err != nil {
				return err
			}
			replayed, err := tx.InsertGovernanceAuditEvent(store.GovernanceAuditEvent{
				AuditID:      "audit:" + auditUUID.String(),
				RequestID:    req.RequestID,
				Actor:        actor,
				Action:       "purge_repo",
				TargetKind:   "repository",
				TargetID:     req.RepositoryID,
				OccurredAtUS: recordedAt,
				UpdatedSeq:   tx.Seq(),
				PayloadJSON:  string(auditPayload),
			})
			if err != nil {
				if errors.Is(err, store.ErrConflict) {
					return fmt.Errorf("%w: %v", ErrConflict, err)
				}
				return err
			}
			if replayed {
				res = &store.PurgeRepositoryResult{
					RepositoryID: req.RepositoryID,
					Stage:        "purged",
				}
				return nil
			}
		}

		var err error
		res, err = tx.PurgeRepository(req.PurgeRepositoryRequest)
		return err
	})
	return res, err
}

// IsRepositoryPurged reports whether repositoryID carries a permanent purge tombstone.
func IsRepositoryPurged(rx *store.ReadTx, repositoryID string) (bool, error) {
	if rx == nil || repositoryID == "" {
		return false, nil
	}
	return rx.IsRepositoryPurged(repositoryID)
}
