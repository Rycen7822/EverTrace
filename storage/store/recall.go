package store

import (
	"fmt"

	"github.com/ncruces/go-sqlite3"
)

func (tx *Tx) UpsertRecallTrigger(tr RecallTrigger) error {
	if tr.ContractID == "" || tr.SourceRevisionID == "" {
		return fmt.Errorf("%w: recall_trigger requires contract_id and source_revision_id", ErrInvalidInput)
	}
	return execSQL(tx.conn, `
		INSERT INTO recall_triggers (
			contract_id, source_revision_id, repository_id, worktree_id, task_id,
			support_state, source_watermark, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(contract_id) DO UPDATE SET
			source_revision_id = excluded.source_revision_id,
			repository_id      = excluded.repository_id,
			worktree_id        = excluded.worktree_id,
			task_id            = excluded.task_id,
			support_state      = excluded.support_state,
			source_watermark   = excluded.source_watermark,
			payload_json       = excluded.payload_json
	`, tr.ContractID, tr.SourceRevisionID, tr.RepositoryID, tr.WorktreeID, tr.TaskID,
		tr.SupportState, tr.SourceWatermark, tr.PayloadJSON)
}

func (tx *Tx) UpsertRecallNeed(n RecallNeed) error {
	if n.RecallNeedID == "" || n.RevisionID == "" {
		return fmt.Errorf("%w: recall_need requires recall_need_id and revision_id", ErrInvalidInput)
	}
	seq := n.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	return execSQL(tx.conn, `
		INSERT INTO recall_needs (
			recall_need_id, revision_id, session_id, execution_lane_id, task_id,
			workstream_id, episode_revision_id, repository_id, worktree_id,
			obligation_state, delivery_state, agent_response,
			active_presentation_attempt_id, active_retrieval_request_id,
			updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(recall_need_id) DO UPDATE SET
			revision_id                    = excluded.revision_id,
			obligation_state               = excluded.obligation_state,
			delivery_state                 = excluded.delivery_state,
			agent_response                 = excluded.agent_response,
			active_presentation_attempt_id = excluded.active_presentation_attempt_id,
			active_retrieval_request_id    = excluded.active_retrieval_request_id,
			updated_seq                    = excluded.updated_seq,
			payload_json                   = excluded.payload_json
	`, n.RecallNeedID, n.RevisionID, n.SessionID, n.ExecutionLaneID, n.TaskID,
		n.WorkstreamID, n.EpisodeRevisionID, n.RepositoryID, n.WorktreeID,
		n.ObligationState, n.DeliveryState, n.AgentResponse,
		n.ActivePresentationAttemptID, n.ActiveRetrievalRequestID,
		seq, n.PayloadJSON)
}

func (r *ReadTx) GetRecallNeed(recallNeedID string) (*RecallNeed, error) {
	n, err := queryOne(r.conn, `
		SELECT recall_need_id, revision_id, session_id, execution_lane_id, task_id,
		       workstream_id, episode_revision_id, repository_id, worktree_id,
		       obligation_state, delivery_state, agent_response,
		       active_presentation_attempt_id, active_retrieval_request_id,
		       updated_seq, payload_json
		FROM recall_needs WHERE recall_need_id = ?
	`, func(stmt *sqlite3.Stmt) (RecallNeed, error) {
		return RecallNeed{
			RecallNeedID:                stmt.ColumnText(0),
			RevisionID:                  stmt.ColumnText(1),
			SessionID:                   stmt.ColumnText(2),
			ExecutionLaneID:             stmt.ColumnText(3),
			TaskID:                      stmt.ColumnText(4),
			WorkstreamID:                stmt.ColumnText(5),
			EpisodeRevisionID:           stmt.ColumnText(6),
			RepositoryID:                scanNullText(stmt, 7),
			WorktreeID:                  scanNullText(stmt, 8),
			ObligationState:             stmt.ColumnText(9),
			DeliveryState:               stmt.ColumnText(10),
			AgentResponse:               stmt.ColumnText(11),
			ActivePresentationAttemptID: scanNullText(stmt, 12),
			ActiveRetrievalRequestID:    scanNullText(stmt, 13),
			UpdatedSeq:                  stmt.ColumnInt64(14),
			PayloadJSON:                 stmt.ColumnText(15),
		}, nil
	}, recallNeedID)
	if err != nil {
		return nil, err
	}
	return &n, nil
}

func (tx *Tx) AppendRecallLedgerEvent(ev RecallLedgerEvent) (int64, error) {
	if ev.RecallNeedID == "" || ev.EventKind == "" {
		return 0, fmt.Errorf("%w: recall_ledger_event requires recall_need_id and event_kind", ErrInvalidInput)
	}
	srcSeq := ev.SourceSeq
	if srcSeq == 0 {
		srcSeq = tx.seq
	}
	stmt, _, err := tx.conn.Prepare(`
		INSERT INTO recall_ledger_events (
			recall_need_id, event_kind, retirement_reason, occurred_at_us, source_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?)
		RETURNING event_seq
	`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	if err := bindAnyArgs(stmt, []any{
		ev.RecallNeedID, ev.EventKind, ev.RetirementReason, ev.OccurredAtUS, srcSeq, ev.PayloadJSON,
	}); err != nil {
		return 0, err
	}
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return 0, err
		}
		return 0, ErrStoreCorrupt
	}
	return stmt.ColumnInt64(0), nil
}
