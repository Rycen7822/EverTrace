package store

import (
	"errors"
	"fmt"
	"strings"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/sqlite"
	"github.com/google/uuid"
	"github.com/ncruces/go-sqlite3"
)

func (tx *Tx) UpsertProposal(p Proposal) error {
	if p.ProposalRevisionID == "" || p.ProposalID == "" {
		return fmt.Errorf("%w: proposal requires proposal_revision_id and proposal_id", ErrInvalidInput)
	}
	seq := p.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	if p.IsCurrent {
		if err := execSQL(tx.conn, `UPDATE proposals SET is_current = 0 WHERE proposal_id = ? AND proposal_revision_id <> ? AND is_current = 1`,
			p.ProposalID, p.ProposalRevisionID); err != nil {
			return err
		}
	}
	return execSQL(tx.conn, `
		INSERT INTO proposals (
			proposal_revision_id, proposal_id, is_current, target_kind, target_id,
			base_revision_id, operation, status, created_by, acceptance_authority,
			review_reason, scope_kind, repository_id, worktree_id, task_id,
			created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(proposal_revision_id) DO UPDATE SET
			is_current           = excluded.is_current,
			target_id            = excluded.target_id,
			status               = excluded.status,
			acceptance_authority = excluded.acceptance_authority,
			review_reason        = excluded.review_reason,
			occurred_at_us       = excluded.occurred_at_us,
			ingested_at_us       = excluded.ingested_at_us,
			updated_seq          = excluded.updated_seq,
			payload_json         = excluded.payload_json
	`, p.ProposalRevisionID, p.ProposalID, p.IsCurrent, p.TargetKind, p.TargetID,
		p.BaseRevisionID, p.Operation, p.Status, p.CreatedBy, p.AcceptanceAuthority,
		p.ReviewReason, p.ScopeKind, p.RepositoryID, p.WorktreeID, p.TaskID,
		p.CreatedAtUS, p.OccurredAtUS, p.IngestedAtUS, seq, p.PayloadJSON)
}

func scanProposal(stmt *sqlite3.Stmt) Proposal {
	return Proposal{
		ProposalRevisionID:  stmt.ColumnText(0),
		ProposalID:          stmt.ColumnText(1),
		IsCurrent:           scanBool(stmt, 2),
		TargetKind:          stmt.ColumnText(3),
		TargetID:            scanNullText(stmt, 4),
		BaseRevisionID:      scanNullText(stmt, 5),
		Operation:           stmt.ColumnText(6),
		Status:              stmt.ColumnText(7),
		CreatedBy:           stmt.ColumnText(8),
		AcceptanceAuthority: scanNullText(stmt, 9),
		ReviewReason:        scanNullText(stmt, 10),
		ScopeKind:           scanNullText(stmt, 11),
		RepositoryID:        scanNullText(stmt, 12),
		WorktreeID:          scanNullText(stmt, 13),
		TaskID:              scanNullText(stmt, 14),
		CreatedAtUS:         stmt.ColumnInt64(15),
		OccurredAtUS:        stmt.ColumnInt64(16),
		IngestedAtUS:        stmt.ColumnInt64(17),
		UpdatedSeq:          stmt.ColumnInt64(18),
		PayloadJSON:         stmt.ColumnText(19),
	}
}

func (r *ReadTx) ListAutomaticAcceptanceRefs(afterProposalRevID string, limit int) ([]Proposal, bool, error) {
	if limit <= 0 || limit > 64 {
		limit = 64
	}
	baseConds := []string{
		`p.status = 'accepted'`,
		`p.acceptance_authority IN ('core_automatic', 'objective_evidence', 'deep_dream_descriptive')`,
		repoReadableCond("p.repository_id"),
		worktreeReadableCond("p.worktree_id"),
		`(p.target_id IS NULL OR NOT EXISTS (` +
			`SELECT 1 FROM object_deletions od WHERE od.target_kind = p.target_kind AND od.target_id = p.target_id` +
			`))`,
	}
	batchSize := limit + 1
	cursor := afterProposalRevID
	taskCache := make(map[string]bool)
	out := make([]Proposal, 0, batchSize)

	for len(out) < batchSize {
		conds := append([]string(nil), baseConds...)
		var args []any
		if cursor != "" {
			conds = append(conds, `p.proposal_revision_id < ?`)
			args = append(args, cursor)
		}
		args = append(args, int64(batchSize))
		stmt, _, err := r.conn.Prepare(`
			SELECT p.proposal_revision_id, p.proposal_id, p.is_current, p.target_kind, p.target_id,
			       p.base_revision_id, p.operation, p.status, p.created_by, p.acceptance_authority,
			       p.review_reason, p.scope_kind, p.repository_id, p.worktree_id, p.task_id,
			       p.created_at_us, p.occurred_at_us, p.ingested_at_us, p.updated_seq, p.payload_json
			FROM proposals p
			WHERE ` + strings.Join(conds, ` AND `) + `
			ORDER BY p.proposal_revision_id DESC
			LIMIT ?
		`)
		if err != nil {
			return nil, false, err
		}
		if err := bindAnyArgs(stmt, args); err != nil {
			stmt.Close()
			return nil, false, err
		}
		batch := make([]Proposal, 0, batchSize)
		for stmt.Step() {
			batch = append(batch, scanProposal(stmt))
		}
		stepErr := stmt.Err()
		stmt.Close()
		if stepErr != nil {
			return nil, false, stepErr
		}
		if len(batch) == 0 {
			break
		}
		for _, prop := range batch {
			ok, err := r.isMemoryPayloadReadable("proposal", prop.TaskID, prop.BaseRevisionID, prop.PayloadJSON, taskCache)
			if err != nil {
				return nil, false, err
			}
			if !ok {
				continue
			}
			out = append(out, prop)
			if len(out) >= batchSize {
				break
			}
		}
		if len(batch) < batchSize {
			break
		}
		cursor = batch[len(batch)-1].ProposalRevisionID
	}

	hasMore := len(out) > limit
	if hasMore {
		out = out[:limit]
	}
	return out, hasMore, nil
}

func (tx *Tx) UpsertCoreMembership(cm CoreMembership) error {
	if cm.MembershipRevisionID == "" || cm.CoreMembershipID == "" {
		return fmt.Errorf("%w: core_membership requires membership_revision_id and core_membership_id", ErrInvalidInput)
	}
	seq := cm.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	if cm.IsCurrent {
		if err := execSQL(tx.conn, `UPDATE core_memberships SET is_current = 0 WHERE core_membership_id = ? AND membership_revision_id <> ? AND is_current = 1`,
			cm.CoreMembershipID, cm.MembershipRevisionID); err != nil {
			return err
		}
	}
	return execSQL(tx.conn, `
		INSERT INTO core_memberships (
			membership_revision_id, core_membership_id, is_current, scope_kind, repository_id,
			atom_revision_id, support_contract_ref, active, occurred_at_us, ingested_at_us, updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(membership_revision_id) DO UPDATE SET
			is_current           = excluded.is_current,
			atom_revision_id     = excluded.atom_revision_id,
			support_contract_ref = excluded.support_contract_ref,
			active               = excluded.active,
			occurred_at_us       = excluded.occurred_at_us,
			ingested_at_us       = excluded.ingested_at_us,
			updated_seq          = excluded.updated_seq,
			payload_json         = excluded.payload_json
	`, cm.MembershipRevisionID, cm.CoreMembershipID, cm.IsCurrent, cm.ScopeKind, cm.RepositoryID,
		cm.AtomRevisionID, cm.SupportContractRef, cm.Active, cm.OccurredAtUS, cm.IngestedAtUS, seq, cm.PayloadJSON)
}

func (tx *Tx) UpsertSupportContract(sc SupportContract) error {
	if sc.SupportContractRevisionID == "" || sc.SuccessorRef == "" {
		return fmt.Errorf("%w: support_contract requires support_contract_revision_id and successor_ref", ErrInvalidInput)
	}
	seq := sc.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	return execSQL(tx.conn, `
		INSERT INTO support_contracts (
			support_contract_revision_id, successor_ref, current_validation_id,
			dependency_generation, validation_state, updated_seq, contract_json, validation_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(support_contract_revision_id) DO UPDATE SET
			successor_ref         = excluded.successor_ref,
			current_validation_id = excluded.current_validation_id,
			dependency_generation = excluded.dependency_generation,
			validation_state      = excluded.validation_state,
			updated_seq           = excluded.updated_seq,
			contract_json         = excluded.contract_json,
			validation_json       = excluded.validation_json
	`, sc.SupportContractRevisionID, sc.SuccessorRef, sc.CurrentValidationID,
		sc.DependencyGeneration, sc.ValidationState, seq, sc.ContractJSON, sc.ValidationJSON)
}

func (r *ReadTx) GetSupportContract(revisionID string) (*SupportContract, error) {
	sc, err := queryOne(r.conn, `
		SELECT support_contract_revision_id, successor_ref, current_validation_id,
		       dependency_generation, validation_state, updated_seq, contract_json, validation_json
		FROM support_contracts WHERE support_contract_revision_id = ?
	`, func(stmt *sqlite3.Stmt) (SupportContract, error) {
		return SupportContract{
			SupportContractRevisionID: stmt.ColumnText(0),
			SuccessorRef:              stmt.ColumnText(1),
			CurrentValidationID:       scanNullText(stmt, 2),
			DependencyGeneration:      stmt.ColumnInt64(3),
			ValidationState:           scanNullText(stmt, 4),
			UpdatedSeq:                stmt.ColumnInt64(5),
			ContractJSON:              stmt.ColumnText(6),
			ValidationJSON:            scanNullText(stmt, 7),
		}, nil
	}, revisionID)
	if err != nil {
		return nil, err
	}
	return &sc, nil
}

// InsertGovernanceAuditEvent returns (true, nil) on identical request_id replay and ErrConflict on payload mismatch.
func (tx *Tx) InsertGovernanceAuditEvent(ev GovernanceAuditEvent) (replayed bool, err error) {
	if ev.AuditID == "" || ev.RequestID == "" {
		return false, fmt.Errorf("%w: governance_audit_event requires audit_id and request_id", ErrInvalidInput)
	}
	stmt, _, err := tx.conn.Prepare(`SELECT action, target_kind, target_id, payload_json FROM governance_audit_events WHERE request_id = ?`)
	if err != nil {
		return false, err
	}
	stmt.BindText(1, ev.RequestID)
	if stmt.Step() {
		same := stmt.ColumnText(0) == ev.Action &&
			stmt.ColumnText(1) == ev.TargetKind &&
			stmt.ColumnText(2) == ev.TargetID &&
			stmt.ColumnText(3) == ev.PayloadJSON
		stmt.Close()
		if !same {
			return false, fmt.Errorf("%w: governance request_id %q payload mismatch", ErrConflict, ev.RequestID)
		}
		return true, nil
	}
	stepErr := stmt.Err()
	stmt.Close()
	if stepErr != nil {
		return false, stepErr
	}

	seq := ev.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	if err := execSQL(tx.conn, `
		INSERT INTO governance_audit_events (
			audit_id, request_id, actor, action, target_kind, target_id,
			review_digest, occurred_at_us, updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, ev.AuditID, ev.RequestID, ev.Actor, ev.Action, ev.TargetKind, ev.TargetID,
		ev.ReviewDigest, ev.OccurredAtUS, seq, ev.PayloadJSON); err != nil {
		return false, err
	}
	return false, nil
}

func GetFrontier(r Reader) (uint64, error) {
	v, err := sqlite.QueryOne(r.Conn(), `SELECT seq_counter FROM store_meta WHERE id = 1`, func(stmt *sqlite3.Stmt) (int64, error) {
		return stmt.ColumnInt64(0), nil
	})
	if err != nil {
		if errors.Is(err, sqlite.ErrNotFound) {
			return 0, ErrNotFound
		}
		return 0, err
	}
	if v < 0 {
		return 0, ErrStoreCorrupt
	}
	return uint64(v), nil
}

func HasFailedJob(r Reader) (bool, error) {
	_, err := sqlite.QueryOne(r.Conn(), `SELECT 1 FROM jobs WHERE state = 'failed' LIMIT 1`, func(*sqlite3.Stmt) (struct{}, error) {
		return struct{}{}, nil
	})
	if errors.Is(err, sqlite.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

func NewGovernanceAuditID() (string, error) {
	u, err := uuid.NewV7()
	if err != nil {
		return "", model.NewError(model.ErrorInternal, "uuid v7 generation failed")
	}
	return "audit:" + u.String(), nil
}

func (tx *Tx) InsertGovernanceAuditPayload(
	auditID, requestID, actor, action, targetKind, targetID string,
	reviewDigest *string,
	occurredAtUS int64,
	payload any,
) (bool, error) {
	var payloadJSON string
	if s, ok := payload.(string); ok {
		payloadJSON = s
	} else {
		raw, err := codec.MarshalCanonical(payload)
		if err != nil {
			return false, err
		}
		payloadJSON = string(raw)
	}
	return tx.InsertGovernanceAuditEvent(GovernanceAuditEvent{
		AuditID:      auditID,
		RequestID:    requestID,
		Actor:        actor,
		Action:       action,
		TargetKind:   targetKind,
		TargetID:     targetID,
		ReviewDigest: reviewDigest,
		OccurredAtUS: occurredAtUS,
		UpdatedSeq:   tx.Seq(),
		PayloadJSON:  payloadJSON,
	})
}

func (tx *Tx) RecordGovernanceAudit(
	requestID, actor, action, targetKind, targetID string,
	reviewDigest *string,
	occurredAtUS int64,
	payload any,
) (string, bool, error) {
	auditID, err := NewGovernanceAuditID()
	if err != nil {
		return "", false, err
	}
	replayed, err := tx.InsertGovernanceAuditPayload(
		auditID, requestID, actor, action, targetKind, targetID, reviewDigest, occurredAtUS, payload,
	)
	if err != nil {
		return "", false, err
	}
	if replayed {
		if existing, err := tx.GetGovernanceAuditByRequestID(requestID); err == nil && existing != nil {
			return existing.AuditID, true, nil
		}
	}
	return auditID, replayed, nil
}

func (tx *Tx) UpsertRelation(rel Relation) error {
	if rel.RelationKind == "" || rel.SourceID == "" || rel.TargetID == "" {
		return fmt.Errorf("%w: relation requires kind, source_id, target_id", ErrInvalidInput)
	}
	seq := rel.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	return execSQL(tx.conn, `
		INSERT INTO relations (relation_kind, source_id, target_id, updated_seq)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(relation_kind, source_id, target_id) DO UPDATE SET
			updated_seq = excluded.updated_seq
	`, rel.RelationKind, rel.SourceID, rel.TargetID, seq)
}

func (tx *Tx) DeleteRelation(kind, sourceID, targetID string) error {
	return execSQL(tx.conn, `DELETE FROM relations WHERE relation_kind = ? AND source_id = ? AND target_id = ?`,
		kind, sourceID, targetID)
}

func (r *ReadTx) ListOutgoingRelations(sourceID, relationKind string, limit int) ([]Relation, error) {
	if limit <= 0 {
		limit = 64
	}
	q := `SELECT relation_kind, source_id, target_id, updated_seq FROM relations WHERE source_id = ?`
	args := []any{sourceID}
	if relationKind != "" {
		q += ` AND relation_kind = ?`
		args = append(args, relationKind)
	}
	q += ` ORDER BY relation_kind ASC, target_id ASC LIMIT ?`
	args = append(args, int64(limit))
	return queryRelations(r.conn, q, args)
}

func (r *ReadTx) ListIncomingRelations(targetID, relationKind string, limit int) ([]Relation, error) {
	if limit <= 0 {
		limit = 64
	}
	q := `SELECT relation_kind, source_id, target_id, updated_seq FROM relations WHERE target_id = ?`
	args := []any{targetID}
	if relationKind != "" {
		q += ` AND relation_kind = ?`
		args = append(args, relationKind)
	}
	q += ` ORDER BY relation_kind ASC, source_id ASC LIMIT ?`
	args = append(args, int64(limit))
	return queryRelations(r.conn, q, args)
}

func queryRelations(conn *sqlite3.Conn, q string, args []any) ([]Relation, error) {
	return queryAll(conn, q, func(stmt *sqlite3.Stmt) (Relation, error) {
		return Relation{
			RelationKind: stmt.ColumnText(0),
			SourceID:     stmt.ColumnText(1),
			TargetID:     stmt.ColumnText(2),
			UpdatedSeq:   stmt.ColumnInt64(3),
		}, nil
	}, args...)
}
