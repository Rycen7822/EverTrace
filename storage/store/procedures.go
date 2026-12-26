package store

import (
	"encoding/json"
	"errors"
	"fmt"

	"evertrace/storage/sqlite"
	"github.com/ncruces/go-sqlite3"
)

const procedureSelectCols = `revision_id, procedure_id, is_current, scope_kind, repository_id, worktree_id,
       publication_state, support_state, title, summary,
       created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json`

func (tx *Tx) UpsertProcedure(p Procedure) error {
	if p.RevisionID == "" || p.ProcedureID == "" {
		return fmt.Errorf("%w: procedure requires revision_id and procedure_id", ErrInvalidInput)
	}
	seq := p.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	var prevVit *MemoryVitality
	if p.IsCurrent {
		if v, err := tx.GetMemoryVitality("procedure", p.ProcedureID); err == nil {
			prevVit = v
		}
		if err := demoteCurrent(tx.conn, "procedures", "procedure_id", "revision_id", p.ProcedureID, p.RevisionID); err != nil {
			return err
		}
	}
	if err := execSQL(tx.conn, `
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
		p.CreatedAtUS, p.OccurredAtUS, p.IngestedAtUS, seq, p.PayloadJSON); err != nil {
		return err
	}
	if prevVit != nil {
		return tx.UpsertMemoryVitality(*prevVit)
	}
	return nil
}

func (r *ReadTx) GetCurrentProcedure(procedureID string) (*Procedure, error) {
	p, err := queryOne(r.conn,
		`SELECT `+procedureSelectCols+` FROM procedures WHERE procedure_id = ? AND is_current = 1`,
		func(stmt *sqlite3.Stmt) (Procedure, error) { return scanProcedure(stmt), nil }, procedureID)
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func scanProcedure(stmt *sqlite3.Stmt) Procedure {
	return Procedure{
		RevisionID:       stmt.ColumnText(0),
		ProcedureID:      stmt.ColumnText(1),
		IsCurrent:        sqlite.ScanBool(stmt, 2),
		ScopeKind:        stmt.ColumnText(3),
		RepositoryID:     sqlite.ScanNullText(stmt, 4),
		WorktreeID:       sqlite.ScanNullText(stmt, 5),
		PublicationState: stmt.ColumnText(6),
		SupportState:     sqlite.ScanNullText(stmt, 7),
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
	if ev.ProcedureRevisionID == "" {
		return fmt.Errorf("%w: procedure_state_event requires procedure_revision_id", ErrInvalidInput)
	}
	raw, err := queryOne(tx.conn, `SELECT state_events_json FROM procedures WHERE revision_id = ?`,
		func(stmt *sqlite3.Stmt) (string, error) { return stmt.ColumnText(0), nil }, ev.ProcedureRevisionID)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	var events []json.RawMessage
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &events)
	}
	payload := ev.PayloadJSON
	if payload == "" {
		payload = `{}`
	}
	events = append(events, json.RawMessage(payload))
	updatedJSON, err := json.Marshal(events)
	if err != nil {
		return err
	}
	seq := ev.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	if ev.IsCurrent && ev.ToState != "" {
		return execSQL(tx.conn,
			`UPDATE procedures SET state_events_json = ?, publication_state = ?, updated_seq = ? WHERE revision_id = ?`,
			string(updatedJSON), ev.ToState, seq, ev.ProcedureRevisionID)
	}
	return execSQL(tx.conn,
		`UPDATE procedures SET state_events_json = ?, updated_seq = ? WHERE revision_id = ?`,
		string(updatedJSON), seq, ev.ProcedureRevisionID)
}

func (r *ReadTx) GetCurrentProcedureStateEventJSON(procRevID string) (string, error) {
	raw, err := queryOne(r.conn, `SELECT state_events_json FROM procedures WHERE revision_id = ?`,
		func(stmt *sqlite3.Stmt) (string, error) { return stmt.ColumnText(0), nil }, procRevID)
	if err != nil {
		return "", err
	}
	var events []json.RawMessage
	if err := json.Unmarshal([]byte(raw), &events); err != nil || len(events) == 0 {
		return "", ErrNotFound
	}
	return string(events[len(events)-1]), nil
}
