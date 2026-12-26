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

const proposalSelectCols = `proposal_revision_id, proposal_id, is_current, target_kind, target_id,
       base_revision_id, operation, status, created_by, acceptance_authority,
       review_reason, scope_kind, repository_id, worktree_id, task_id,
       created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json`

func (tx *Tx) UpsertProposal(p Proposal) error {
	if p.ProposalRevisionID == "" || p.ProposalID == "" {
		return fmt.Errorf("%w: proposal requires proposal_revision_id and proposal_id", ErrInvalidInput)
	}
	seq := p.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	var carryRecurrence, carryLastRecurred, carryUpdated int64
	if p.IsCurrent {
		if prev, err := tx.GetProposalAudit(p.ProposalID); err == nil && prev.ProposalRevisionID != p.ProposalRevisionID {
			carryRecurrence = prev.RecurrenceCount
			carryLastRecurred = prev.LastRecurredAtUS
			carryUpdated = prev.UpdatedAtUS
		}
		if err := demoteCurrent(tx.conn, "proposals", "proposal_id", "proposal_revision_id", p.ProposalID, p.ProposalRevisionID); err != nil {
			return err
		}
	}
	if err := execSQL(tx.conn, `
		INSERT INTO proposals (`+proposalSelectCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
		p.CreatedAtUS, p.OccurredAtUS, p.IngestedAtUS, seq, p.PayloadJSON); err != nil {
		return err
	}
	if carryUpdated > 0 {
		return execSQL(tx.conn, `
			UPDATE proposals SET recurrence_count = ?, last_recurred_at_us = ?, audit_updated_at_us = ?
			WHERE proposal_revision_id = ? AND audit_updated_at_us = 0
		`, carryRecurrence, carryLastRecurred, carryUpdated, p.ProposalRevisionID)
	}
	return nil
}

func scanProposal(stmt *sqlite3.Stmt) Proposal {
	return Proposal{
		ProposalRevisionID:  stmt.ColumnText(0),
		ProposalID:          stmt.ColumnText(1),
		IsCurrent:           sqlite.ScanBool(stmt, 2),
		TargetKind:          stmt.ColumnText(3),
		TargetID:            sqlite.ScanNullText(stmt, 4),
		BaseRevisionID:      sqlite.ScanNullText(stmt, 5),
		Operation:           stmt.ColumnText(6),
		Status:              stmt.ColumnText(7),
		CreatedBy:           stmt.ColumnText(8),
		AcceptanceAuthority: sqlite.ScanNullText(stmt, 9),
		ReviewReason:        sqlite.ScanNullText(stmt, 10),
		ScopeKind:           sqlite.ScanNullText(stmt, 11),
		RepositoryID:        sqlite.ScanNullText(stmt, 12),
		WorktreeID:          sqlite.ScanNullText(stmt, 13),
		TaskID:              sqlite.ScanNullText(stmt, 14),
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
			`SELECT 1 FROM object_deletions od WHERE od.target_kind = p.target_kind AND od.target_id = p.target_id))`,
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
		batch, err := queryAll(r.conn,
			`SELECT `+proposalSelectCols+` FROM proposals p WHERE `+strings.Join(conds, ` AND `)+` ORDER BY p.proposal_revision_id DESC LIMIT ?`,
			func(stmt *sqlite3.Stmt) (Proposal, error) { return scanProposal(stmt), nil }, args...)
		if err != nil {
			return nil, false, err
		}
		if len(batch) == 0 {
			break
		}
		for _, prop := range batch {
			ok, err := r.isTaskAndBaseReadable(prop.TaskID, prop.BaseRevisionID, taskCache)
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

// ListOpenInboxProposals lists pending/deferred current proposals readable under ACL closure (shared GOV-B3 helper).
func (r *ReadTx) ListOpenInboxProposals(afterSeq int64, afterRevID string, limit int) ([]Proposal, bool, error) {
	if limit <= 0 || limit > 200 {
		limit = 64
	}
	conds := []string{
		`p.is_current = 1`,
		`p.status IN ('pending', 'deferred')`,
		repoReadableCond("p.repository_id"),
		worktreeReadableCond("p.worktree_id"),
		`(p.target_id IS NULL OR NOT EXISTS (` +
			`SELECT 1 FROM object_deletions od WHERE od.target_kind = p.target_kind AND od.target_id = p.target_id))`,
	}
	var args []any
	if afterRevID != "" {
		conds = append(conds, `(p.updated_seq < ? OR (p.updated_seq = ? AND p.proposal_revision_id < ?))`)
		args = append(args, afterSeq, afterSeq, afterRevID)
	}
	batchSize := limit + 1
	taskCache := make(map[string]bool)
	out := make([]Proposal, 0, batchSize)
	for len(out) < batchSize {
		qArgs := append(append([]any(nil), args...), int64(batchSize))
		batch, err := queryAll(r.conn,
			`SELECT `+proposalSelectCols+` FROM proposals p WHERE `+strings.Join(conds, ` AND `)+
				` ORDER BY p.updated_seq DESC, p.proposal_revision_id DESC LIMIT ?`,
			func(stmt *sqlite3.Stmt) (Proposal, error) { return scanProposal(stmt), nil }, qArgs...)
		if err != nil {
			return nil, false, err
		}
		if len(batch) == 0 {
			break
		}
		for _, prop := range batch {
			ok, err := r.isTaskAndBaseReadable(prop.TaskID, prop.BaseRevisionID, taskCache)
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
		last := batch[len(batch)-1]
		if afterRevID == "" {
			conds = append(conds, `(p.updated_seq < ? OR (p.updated_seq = ? AND p.proposal_revision_id < ?))`)
			args = append(args, last.UpdatedSeq, last.UpdatedSeq, last.ProposalRevisionID)
			afterRevID = last.ProposalRevisionID
		} else {
			args[len(args)-3] = last.UpdatedSeq
			args[len(args)-2] = last.UpdatedSeq
			args[len(args)-1] = last.ProposalRevisionID
		}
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
		if err := demoteCurrent(tx.conn, "core_memberships", "core_membership_id", "membership_revision_id",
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
			CurrentValidationID:       sqlite.ScanNullText(stmt, 2),
			DependencyGeneration:      stmt.ColumnInt64(3),
			ValidationState:           sqlite.ScanNullText(stmt, 4),
			UpdatedSeq:                stmt.ColumnInt64(5),
			ContractJSON:              stmt.ColumnText(6),
			ValidationJSON:            sqlite.ScanNullText(stmt, 7),
		}, nil
	}, revisionID)
	if err != nil {
		return nil, err
	}
	return &sc, nil
}

func NewGovernanceAuditID() (string, error) {
	u, err := uuid.NewV7()
	if err != nil {
		return "", model.NewError(model.ErrorInternal, "uuid v7 generation failed")
	}
	return "audit:" + u.String(), nil
}

// InsertGovernanceAuditEvent returns (true, nil) on identical request_id replay and ErrConflict on payload mismatch.
func (tx *Tx) InsertGovernanceAuditEvent(ev GovernanceAuditEvent) (replayed bool, err error) {
	if ev.RequestID == "" {
		return false, fmt.Errorf("%w: governance_audit_event requires request_id", ErrInvalidInput)
	}
	if ev.AuditID == "" {
		if ev.AuditID, err = NewGovernanceAuditID(); err != nil {
			return false, err
		}
	}
	existing, qErr := queryOne(tx.conn,
		`SELECT action, target_kind, target_id, payload_json FROM governance_audit_events WHERE request_id = ?`,
		func(stmt *sqlite3.Stmt) ([4]string, error) {
			return [4]string{stmt.ColumnText(0), stmt.ColumnText(1), stmt.ColumnText(2), stmt.ColumnText(3)}, nil
		}, ev.RequestID)
	if qErr == nil {
		if existing != [4]string{ev.Action, ev.TargetKind, ev.TargetID, ev.PayloadJSON} {
			return false, fmt.Errorf("%w: governance request_id %q payload mismatch", ErrConflict, ev.RequestID)
		}
		return true, nil
	}
	if !errors.Is(qErr, ErrNotFound) {
		return false, qErr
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

// RecordGovernanceAudit marshals payload (or uses string directly), records the idempotent audit event, and returns the audit_id.
func (tx *Tx) RecordGovernanceAudit(
	requestID, actor, action, targetKind, targetID string,
	reviewDigest *string,
	occurredAtUS int64,
	payload any,
) (string, bool, error) {
	return tx.recordGovernanceAuditWithID("", requestID, actor, action, targetKind, targetID, reviewDigest, occurredAtUS, payload)
}

func (tx *Tx) InsertGovernanceAuditPayload(
	auditID, requestID, actor, action, targetKind, targetID string,
	reviewDigest *string,
	occurredAtUS int64,
	payload any,
) (bool, error) {
	_, replayed, err := tx.recordGovernanceAuditWithID(auditID, requestID, actor, action, targetKind, targetID, reviewDigest, occurredAtUS, payload)
	return replayed, err
}

func (tx *Tx) recordGovernanceAuditWithID(
	auditID, requestID, actor, action, targetKind, targetID string,
	reviewDigest *string,
	occurredAtUS int64,
	payload any,
) (string, bool, error) {
	if auditID == "" {
		var err error
		if auditID, err = NewGovernanceAuditID(); err != nil {
			return "", false, err
		}
	}
	var payloadJSON string
	if s, ok := payload.(string); ok {
		payloadJSON = s
	} else {
		raw, err := codec.MarshalCanonical(payload)
		if err != nil {
			return "", false, err
		}
		payloadJSON = string(raw)
	}
	replayed, err := tx.InsertGovernanceAuditEvent(GovernanceAuditEvent{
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

func GetFrontier(r Reader) (uint64, error) {
	v, err := sqlite.QuerySingleInt64(r.Conn(), `SELECT seq_counter FROM store_meta WHERE id = 1`)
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
	_, err := sqlite.QuerySingleInt64(r.Conn(), `SELECT 1 FROM jobs WHERE state = 'failed' LIMIT 1`)
	if errors.Is(err, sqlite.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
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

func (r *ReadTx) ListOutgoingRelations(sourceID, relationKind string, limit int) ([]Relation, error) {
	return r.listRelationsBy("source_id", "target_id", sourceID, relationKind, limit)
}

func (r *ReadTx) ListIncomingRelations(targetID, relationKind string, limit int) ([]Relation, error) {
	return r.listRelationsBy("target_id", "source_id", targetID, relationKind, limit)
}

func (r *ReadTx) listRelationsBy(filterCol, orderCol, id, relationKind string, limit int) ([]Relation, error) {
	if limit <= 0 {
		limit = 64
	}
	q := `SELECT relation_kind, source_id, target_id, updated_seq FROM relations WHERE ` + filterCol + ` = ?`
	args := []any{id}
	if relationKind != "" {
		q += ` AND relation_kind = ?`
		args = append(args, relationKind)
	}
	q += ` ORDER BY relation_kind ASC, ` + orderCol + ` ASC LIMIT ?`
	args = append(args, int64(limit))
	return queryAll(r.conn, q, func(stmt *sqlite3.Stmt) (Relation, error) {
		return Relation{
			RelationKind: stmt.ColumnText(0),
			SourceID:     stmt.ColumnText(1),
			TargetID:     stmt.ColumnText(2),
			UpdatedSeq:   stmt.ColumnInt64(3),
		}, nil
	}, args...)
}
