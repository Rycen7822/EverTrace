package store

import (
	"fmt"
	"strings"

	"github.com/ncruces/go-sqlite3"
)

func (tx *Tx) UpsertProcedure(p Procedure) error {
	if p.RevisionID == "" || p.ProcedureID == "" {
		return fmt.Errorf("%w: procedure requires revision_id and procedure_id", ErrInvalidInput)
	}
	seq := p.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	if p.IsCurrent {
		if err := execSQL(tx.conn, `UPDATE procedures SET is_current = 0 WHERE procedure_id = ? AND revision_id <> ? AND is_current = 1`,
			p.ProcedureID, p.RevisionID); err != nil {
			return err
		}
	}
	return execSQL(tx.conn, `
		INSERT INTO procedures (
			revision_id, procedure_id, is_current, scope_kind, repository_id, worktree_id,
			publication_state, support_state, title, summary,
			created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(revision_id) DO UPDATE SET
			is_current        = excluded.is_current,
			publication_state = excluded.publication_state,
			support_state     = excluded.support_state,
			title             = excluded.title,
			summary           = excluded.summary,
			occurred_at_us    = excluded.occurred_at_us,
			ingested_at_us    = excluded.ingested_at_us,
			updated_seq       = excluded.updated_seq,
			payload_json      = excluded.payload_json
	`, p.RevisionID, p.ProcedureID, p.IsCurrent, p.ScopeKind, p.RepositoryID, p.WorktreeID,
		p.PublicationState, p.SupportState, p.Title, p.Summary,
		p.CreatedAtUS, p.OccurredAtUS, p.IngestedAtUS, seq, p.PayloadJSON)
}

func (r *ReadTx) GetCurrentProcedure(procedureID string) (*Procedure, error) {
	p, err := queryOne(r.conn, `
		SELECT revision_id, procedure_id, is_current, scope_kind, repository_id, worktree_id,
		       publication_state, support_state, title, summary,
		       created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		FROM procedures WHERE procedure_id = ? AND is_current = 1
	`, func(stmt *sqlite3.Stmt) (Procedure, error) { return scanProcedure(stmt), nil }, procedureID)
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func scanProcedure(stmt *sqlite3.Stmt) Procedure {
	return Procedure{
		RevisionID:       stmt.ColumnText(0),
		ProcedureID:      stmt.ColumnText(1),
		IsCurrent:        scanBool(stmt, 2),
		ScopeKind:        stmt.ColumnText(3),
		RepositoryID:     scanNullText(stmt, 4),
		WorktreeID:       scanNullText(stmt, 5),
		PublicationState: stmt.ColumnText(6),
		SupportState:     scanNullText(stmt, 7),
		Title:            stmt.ColumnText(8),
		Summary:          stmt.ColumnText(9),
		CreatedAtUS:      stmt.ColumnInt64(10),
		OccurredAtUS:     stmt.ColumnInt64(11),
		IngestedAtUS:     stmt.ColumnInt64(12),
		UpdatedSeq:       stmt.ColumnInt64(13),
		PayloadJSON:      stmt.ColumnText(14),
	}
}

func (tx *Tx) UpsertProcedureStateEvent(ev ProcedureStateEvent) error {
	seq := ev.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	if ev.IsCurrent {
		if err := execSQL(tx.conn, `UPDATE procedure_state_events SET is_current = 0 WHERE procedure_revision_id = ? AND state_event_id <> ? AND is_current = 1`,
			ev.ProcedureRevisionID, ev.StateEventID); err != nil {
			return err
		}
	}
	return execSQL(tx.conn, `
		INSERT INTO procedure_state_events (
			state_event_id, procedure_revision_id, from_state, to_state, reason,
			resume_state, is_current, created_at_us, updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(state_event_id) DO UPDATE SET
			is_current   = excluded.is_current,
			updated_seq  = excluded.updated_seq,
			payload_json = excluded.payload_json
	`, ev.StateEventID, ev.ProcedureRevisionID, ev.FromState, ev.ToState, ev.Reason,
		ev.ResumeState, ev.IsCurrent, ev.CreatedAtUS, seq, ev.PayloadJSON)
}

func (tx *Tx) UpsertProcedureUsage(u ProcedureUsage) error {
	seq := u.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	if u.IsCurrent {
		if err := execSQL(tx.conn, `UPDATE procedure_usages SET is_current = 0 WHERE procedure_usage_id = ? AND usage_revision_id <> ? AND is_current = 1`,
			u.ProcedureUsageID, u.UsageRevisionID); err != nil {
			return err
		}
	}
	return execSQL(tx.conn, `
		INSERT INTO procedure_usages (
			usage_revision_id, procedure_usage_id, procedure_revision_id, is_current,
			task_id, workstream_id, repository_id, worktree_id, outcome_supported, updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(usage_revision_id) DO UPDATE SET
			is_current        = excluded.is_current,
			outcome_supported = excluded.outcome_supported,
			updated_seq       = excluded.updated_seq,
			payload_json      = excluded.payload_json
	`, u.UsageRevisionID, u.ProcedureUsageID, u.ProcedureRevisionID, u.IsCurrent,
		u.TaskID, u.WorkstreamID, u.RepositoryID, u.WorktreeID, u.OutcomeSupported, seq, u.PayloadJSON)
}

func (r *ReadTx) ListProcedureUsageRefs(procedureRevisionID, afterUsageRevisionID string, limit int) ([]ProcedureUsage, bool, error) {
	if procedureRevisionID == "" {
		return nil, false, fmt.Errorf("%w: empty procedure_revision_id", ErrInvalidInput)
	}
	if limit <= 0 || limit > 128 {
		limit = 128
	}
	conds := []string{`procedure_revision_id = ?`}
	args := []any{procedureRevisionID}
	if afterUsageRevisionID != "" {
		conds = append(conds, `usage_revision_id < ?`)
		args = append(args, afterUsageRevisionID)
	}
	args = append(args, int64(limit+1))
	return queryPage(r.conn, `
		SELECT usage_revision_id, procedure_usage_id, procedure_revision_id, is_current,
		       task_id, workstream_id, repository_id, worktree_id, outcome_supported, updated_seq, payload_json
		FROM procedure_usages
		WHERE `+strings.Join(conds, ` AND `)+`
		ORDER BY usage_revision_id DESC
		LIMIT ?
	`, limit, func(stmt *sqlite3.Stmt) (ProcedureUsage, error) {
		return ProcedureUsage{
			UsageRevisionID:     stmt.ColumnText(0),
			ProcedureUsageID:    stmt.ColumnText(1),
			ProcedureRevisionID: stmt.ColumnText(2),
			IsCurrent:           scanBool(stmt, 3),
			TaskID:              stmt.ColumnText(4),
			WorkstreamID:        stmt.ColumnText(5),
			RepositoryID:        scanNullText(stmt, 6),
			WorktreeID:          scanNullText(stmt, 7),
			OutcomeSupported:    stmt.ColumnText(8),
			UpdatedSeq:          stmt.ColumnInt64(9),
			PayloadJSON:         stmt.ColumnText(10),
		}, nil
	}, args...)
}

func (tx *Tx) UpsertProcedureNegativeEvidence(neg ProcedureNegativeEvidence) error {
	seq := neg.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	if neg.ReviewStatus == "" {
		neg.ReviewStatus = "pending"
	}
	return execSQL(tx.conn, `
		INSERT INTO procedure_negative_evidence (
			negative_evidence_id, procedure_revision_id, task_id, repository_id, worktree_id,
			level, review_status, latest_review_id, updated_seq, payload_json, latest_review_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(negative_evidence_id) DO UPDATE SET
			review_status      = excluded.review_status,
			latest_review_id   = excluded.latest_review_id,
			updated_seq        = excluded.updated_seq,
			payload_json       = excluded.payload_json,
			latest_review_json = excluded.latest_review_json
	`, neg.NegativeEvidenceID, neg.ProcedureRevisionID, neg.TaskID, neg.RepositoryID, neg.WorktreeID,
		neg.Level, neg.ReviewStatus, neg.LatestReviewID, seq, neg.PayloadJSON, neg.LatestReviewJSON)
}
