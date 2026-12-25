package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"evertrace/internal/model"
	"evertrace/internal/store"

	"github.com/google/uuid"
	"github.com/ncruces/go-sqlite3"
)

var errPurgeIdempotentReplay = errors.New("ingest: purge idempotent replay")

type storedGovernanceAudit struct {
	Actor       string
	Action      string
	TargetKind  string
	TargetID    string
	PayloadJSON string
}

type forgetAuditRequest struct {
	Actor                         string                     `json:"actor"`
	TargetKind                    string                     `json:"target_kind"`
	TargetID                      string                     `json:"target_id"`
	ExpectedDeletionGeneration    *int64                     `json:"expected_deletion_generation"`
	PurgeJobID                    string                     `json:"purge_job_id,omitempty"`
	Guards                        model.ObjectDeletionGuards `json:"guards"`
	ExactRevisionIDs              []string                   `json:"exact_revision_ids,omitempty"`
	CandidateSuppressionRefHashes []string                   `json:"candidate_suppression_ref_hashes,omitempty"`
	PayloadJSON                   string                     `json:"payload_json,omitempty"`
}

func (r forgetAuditRequest) equal(other forgetAuditRequest) bool {
	return r.Actor == other.Actor &&
		r.TargetKind == other.TargetKind &&
		r.TargetID == other.TargetID &&
		ptrInt64Equal(r.ExpectedDeletionGeneration, other.ExpectedDeletionGeneration) &&
		r.PurgeJobID == other.PurgeJobID &&
		r.Guards == other.Guards &&
		slices.Equal(r.ExactRevisionIDs, other.ExactRevisionIDs) &&
		slices.Equal(r.CandidateSuppressionRefHashes, other.CandidateSuppressionRefHashes) &&
		r.PayloadJSON == other.PayloadJSON
}

type forgetAuditPayload struct {
	Request forgetAuditRequest        `json:"request"`
	Result  *store.ForgetObjectResult `json:"result"`
}

type repoPurgeAuditRequest struct {
	Actor                   string `json:"actor"`
	RepositoryID            string `json:"repository_id"`
	RepositoryRevision      int64  `json:"repository_revision"`
	ExpectedPurgeGeneration *int64 `json:"expected_purge_generation"`
	PurgeJobID              string `json:"purge_job_id,omitempty"`
	PayloadJSON             string `json:"payload_json,omitempty"`
}

func (r repoPurgeAuditRequest) equal(other repoPurgeAuditRequest) bool {
	return r.Actor == other.Actor &&
		r.RepositoryID == other.RepositoryID &&
		r.RepositoryRevision == other.RepositoryRevision &&
		ptrInt64Equal(r.ExpectedPurgeGeneration, other.ExpectedPurgeGeneration) &&
		r.PurgeJobID == other.PurgeJobID &&
		r.PayloadJSON == other.PayloadJSON
}

type repoPurgeAuditPayload struct {
	Request repoPurgeAuditRequest        `json:"request"`
	Result  *store.PurgeRepositoryResult `json:"result"`
}

func normalizeAuditActor(actor string) string {
	if actor == "" {
		return "cli_admin"
	}
	return actor
}

func ptrInt64Equal(a, b *int64) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func lookupGovernanceAudit(conn *sqlite3.Conn, requestID string) (*storedGovernanceAudit, error) {
	stmt, _, err := conn.Prepare(`
		SELECT actor, action, target_kind, target_id, payload_json
		FROM governance_audit_events
		WHERE request_id = ?
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, requestID)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, err
		}
		return nil, nil
	}
	return &storedGovernanceAudit{
		Actor:       stmt.ColumnText(0),
		Action:      stmt.ColumnText(1),
		TargetKind:  stmt.ColumnText(2),
		TargetID:    stmt.ColumnText(3),
		PayloadJSON: stmt.ColumnText(4),
	}, nil
}

func lookupForgetAuditReplay(
	conn *sqlite3.Conn,
	requestID string,
	want forgetAuditRequest,
) (*store.ForgetObjectResult, error) {
	ev, err := lookupGovernanceAudit(conn, requestID)
	if err != nil || ev == nil {
		return nil, err
	}
	if ev.Action != "forget" || ev.Actor != want.Actor ||
		ev.TargetKind != want.TargetKind || ev.TargetID != want.TargetID {
		return nil, fmt.Errorf("%w: governance request_id %q mismatch", ErrConflict, requestID)
	}
	var doc forgetAuditPayload
	if err := json.Unmarshal([]byte(ev.PayloadJSON), &doc); err != nil ||
		doc.Result == nil || !doc.Request.equal(want) {
		return nil, fmt.Errorf("%w: governance request_id %q payload mismatch", ErrConflict, requestID)
	}
	return doc.Result, nil
}

func lookupRepoPurgeAuditReplay(
	conn *sqlite3.Conn,
	requestID string,
	want repoPurgeAuditRequest,
) (*store.PurgeRepositoryResult, error) {
	ev, err := lookupGovernanceAudit(conn, requestID)
	if err != nil || ev == nil {
		return nil, err
	}
	if ev.Action != "purge_repo" || ev.Actor != want.Actor ||
		ev.TargetKind != "repository" || ev.TargetID != want.RepositoryID {
		return nil, fmt.Errorf("%w: governance request_id %q mismatch", ErrConflict, requestID)
	}
	var doc repoPurgeAuditPayload
	if err := json.Unmarshal([]byte(ev.PayloadJSON), &doc); err != nil ||
		doc.Result == nil || !doc.Request.equal(want) {
		return nil, fmt.Errorf("%w: governance request_id %q payload mismatch", ErrConflict, requestID)
	}
	return doc.Result, nil
}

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
	actor := normalizeAuditActor(req.Actor)
	wantReq := forgetAuditRequest{
		Actor:                         actor,
		TargetKind:                    req.TargetKind,
		TargetID:                      req.TargetID,
		ExpectedDeletionGeneration:    req.ExpectedDeletionGeneration,
		PurgeJobID:                    req.PurgeJobID,
		Guards:                        req.Guards,
		ExactRevisionIDs:              req.ExactRevisionIDs,
		CandidateSuppressionRefHashes: req.CandidateSuppressionRefHashes,
		PayloadJSON:                   req.PayloadJSON,
	}

	var res *store.ForgetObjectResult
	err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if req.RequestID != "" {
			replayed, err := lookupForgetAuditReplay(tx.Conn(), req.RequestID, wantReq)
			if err != nil {
				return err
			}
			if replayed != nil {
				res = replayed
				return errPurgeIdempotentReplay
			}
		}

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

		forgetRes, err := tx.ForgetObject(req.ForgetObjectRequest)
		if err != nil {
			return err
		}

		if req.RequestID != "" {
			auditPayload, err := json.Marshal(forgetAuditPayload{
				Request: wantReq,
				Result:  forgetRes,
			})
			if err != nil {
				return err
			}
			auditUUID, err := uuid.NewV7()
			if err != nil {
				return err
			}
			if _, err := tx.InsertGovernanceAuditEvent(store.GovernanceAuditEvent{
				AuditID:      "audit:" + auditUUID.String(),
				RequestID:    req.RequestID,
				Actor:        actor,
				Action:       "forget",
				TargetKind:   req.TargetKind,
				TargetID:     req.TargetID,
				OccurredAtUS: recordedAt,
				UpdatedSeq:   tx.Seq(),
				PayloadJSON:  string(auditPayload),
			}); err != nil {
				if errors.Is(err, store.ErrConflict) {
					return fmt.Errorf("%w: %v", ErrConflict, err)
				}
				return err
			}
		}

		res = forgetRes
		return nil
	})
	if errors.Is(err, errPurgeIdempotentReplay) {
		return res, nil
	}
	if err != nil {
		return nil, err
	}
	return res, nil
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
	actor := normalizeAuditActor(req.Actor)
	wantReq := repoPurgeAuditRequest{
		Actor:                   actor,
		RepositoryID:            req.RepositoryID,
		RepositoryRevision:      req.RepositoryRevision,
		ExpectedPurgeGeneration: req.ExpectedPurgeGeneration,
		PurgeJobID:              req.PurgeJobID,
		PayloadJSON:             req.PayloadJSON,
	}

	var res *store.PurgeRepositoryResult
	err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if req.RequestID != "" {
			replayed, err := lookupRepoPurgeAuditReplay(tx.Conn(), req.RequestID, wantReq)
			if err != nil {
				return err
			}
			if replayed != nil {
				res = replayed
				return errPurgeIdempotentReplay
			}
		}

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

		purgeRes, err := tx.PurgeRepository(req.PurgeRepositoryRequest)
		if err != nil {
			return err
		}

		if req.RequestID != "" {
			auditPayload, err := json.Marshal(repoPurgeAuditPayload{
				Request: wantReq,
				Result:  purgeRes,
			})
			if err != nil {
				return err
			}
			auditUUID, err := uuid.NewV7()
			if err != nil {
				return err
			}
			if _, err := tx.InsertGovernanceAuditEvent(store.GovernanceAuditEvent{
				AuditID:      "audit:" + auditUUID.String(),
				RequestID:    req.RequestID,
				Actor:        actor,
				Action:       "purge_repo",
				TargetKind:   "repository",
				TargetID:     req.RepositoryID,
				OccurredAtUS: recordedAt,
				UpdatedSeq:   tx.Seq(),
				PayloadJSON:  string(auditPayload),
			}); err != nil {
				if errors.Is(err, store.ErrConflict) {
					return fmt.Errorf("%w: %v", ErrConflict, err)
				}
				return err
			}
		}

		res = purgeRes
		return nil
	})
	if errors.Is(err, errPurgeIdempotentReplay) {
		return res, nil
	}
	if err != nil {
		return nil, err
	}
	return res, nil
}

// IsRepositoryPurged reports whether repositoryID carries a permanent purge tombstone.
func IsRepositoryPurged(rx *store.ReadTx, repositoryID string) (bool, error) {
	if rx == nil || repositoryID == "" {
		return false, nil
	}
	return rx.IsRepositoryPurged(repositoryID)
}
