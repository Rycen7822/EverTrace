package store

import (
	"fmt"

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
