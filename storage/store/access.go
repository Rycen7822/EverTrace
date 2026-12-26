package store

import (
	"evertrace/storage/sqlite"
	"github.com/ncruces/go-sqlite3"
)

// IsRepositoryReadable returns (true, nil) for unregistered repoIDs absent from both repositories and scope_purges.
// Callers enforcing scope existence must check GetRepository/IsRepositoryPurged explicitly.
func (r *ReadTx) IsRepositoryReadable(repoID string) (bool, error) {
	blocked, err := IsRepositoryBlocked(r, repoID)
	return !blocked, err
}

// CheckScopeAccess verifies repository/worktree/task-closure readability on any Reader (shared GOV-B3 helper).
func CheckScopeAccess(r Reader, repoID, worktreeID, taskID string) (bool, error) {
	if r == nil {
		return true, nil
	}
	return r.readTx().IsScopeReadable(repoID, worktreeID, taskID)
}

func (r *ReadTx) IsScopeReadable(repoID, worktreeID, taskID string) (bool, error) {
	if repoID != "" {
		ok, err := r.IsRepositoryReadable(repoID)
		if err != nil || !ok {
			return ok, err
		}
	}
	if worktreeID != "" {
		blocked, err := r.isWorktreeBlocked(worktreeID)
		if err != nil || blocked {
			return !blocked, err
		}
	}
	if taskID != "" {
		return r.IsTaskReadable(taskID)
	}
	return true, nil
}

func (r *ReadTx) IsSourceRecordReadable(rec *SourceRecord) (bool, error) {
	if rec == nil {
		return false, nil
	}
	repoID, wtID, taskID := "", "", ""
	if rec.RepositoryID != nil {
		repoID = *rec.RepositoryID
	}
	if rec.WorktreeID != nil {
		wtID = *rec.WorktreeID
	}
	if rec.TaskID != nil {
		taskID = *rec.TaskID
	}
	ok, err := r.IsScopeReadable(repoID, wtID, taskID)
	if err != nil || !ok {
		return ok, err
	}
	if repoID == "" && (rec.SourceInstanceID != "" || rec.SourceSessionRef != "") {
		type sessScope struct {
			repoID   string
			wtID     string
			decision string
		}
		rows, qErr := sqlite.QueryAll(r.conn, `
			SELECT COALESCE(resolved_repository_id, ''), COALESCE(resolved_worktree_id, ''),
			       COALESCE(access_decision, '')
			FROM sessions
			WHERE ((? <> '' AND (source_key = ? OR source_instance_id = ?))
			    OR (? <> '' AND session_id = ?))
			  AND (access_decision = 'revoked'
			    OR resolved_repository_id IS NOT NULL
			    OR resolved_worktree_id IS NOT NULL)
		`, func(stmt *sqlite3.Stmt) (sessScope, error) {
			return sessScope{
				repoID:   stmt.ColumnText(0),
				wtID:     stmt.ColumnText(1),
				decision: stmt.ColumnText(2),
			}, nil
		}, rec.SourceInstanceID, rec.SourceInstanceID, rec.SourceInstanceID,
			rec.SourceSessionRef, rec.SourceSessionRef)
		if qErr != nil {
			return false, qErr
		}
		for _, row := range rows {
			if row.decision == "revoked" {
				return false, nil
			}
			ok, sErr := r.IsScopeReadable(row.repoID, row.wtID, "")
			if sErr != nil || !ok {
				return ok, sErr
			}
		}
	}
	return true, nil
}

func (r *ReadTx) IsSourceInstanceReadable(srcInstID string) (bool, error) {
	if srcInstID == "" {
		return true, nil
	}
	if ok, err := r.checkSessionsReadableWhere(
		`source_instance_id = ? OR source_key = ?`, srcInstID, srcInstID,
	); err != nil || !ok {
		return ok, err
	}
	return r.checkSourceRecordsReadableWhere(
		`source_instance_id = ? AND (repository_id IS NOT NULL OR worktree_id IS NOT NULL OR task_id IS NOT NULL)`,
		srcInstID,
	)
}

func (r *ReadTx) IsSessionReadable(sessionID, srcInstID string) (bool, error) {
	if srcInstID != "" {
		ok, err := r.IsSourceInstanceReadable(srcInstID)
		if err != nil || !ok {
			return ok, err
		}
	}
	if sessionID == "" {
		return true, nil
	}
	if ok, err := r.checkSessionsReadableWhere(`session_id = ?`, sessionID); err != nil || !ok {
		return ok, err
	}

	type epScopeRow struct {
		epRepo, epWt, epTask, wsRepo, wsWt string
	}
	epRows, err := sqlite.QueryAll(r.conn, `
		SELECT DISTINCT COALESCE(e.repository_id, ''), COALESCE(e.worktree_id, ''),
		       COALESCE(e.task_id, ''),
		       COALESCE(ws.repository_id, ''), COALESCE(ws.worktree_id, '')
		FROM episode_sessions es
		JOIN work_episodes e ON e.episode_id = es.episode_id AND e.is_current = 1
		LEFT JOIN work_episodes ws ON ws.episode_id = e.workstream_id AND ws.is_current = 1 AND ws.boundary_status = 'workstream'
		WHERE es.session_id = ? AND e.lifecycle_status <> 'superseded'
	`, func(stmt *sqlite3.Stmt) (epScopeRow, error) {
		return epScopeRow{
			epRepo: stmt.ColumnText(0),
			epWt:   stmt.ColumnText(1),
			epTask: stmt.ColumnText(2),
			wsRepo: stmt.ColumnText(3),
			wsWt:   stmt.ColumnText(4),
		}, nil
	}, sessionID)
	if err != nil {
		return false, err
	}
	for _, row := range epRows {
		if ok, sErr := r.IsScopeReadable(row.epRepo, row.epWt, row.epTask); sErr != nil || !ok {
			return ok, sErr
		}
		if ok, sErr := r.IsScopeReadable(row.wsRepo, row.wsWt, ""); sErr != nil || !ok {
			return ok, sErr
		}
	}

	return r.checkSourceRecordsReadableWhere(
		`source_session_ref = ? AND (repository_id IS NOT NULL OR worktree_id IS NOT NULL OR task_id IS NOT NULL)`,
		sessionID,
	)
}

func (r *ReadTx) checkSessionsReadableWhere(whereSQL string, args ...any) (bool, error) {
	type sessRow struct {
		resRepo, resWt, prospRepo, prospWt, decision string
	}
	rows, err := sqlite.QueryAll(r.conn, `
		SELECT COALESCE(resolved_repository_id, ''), COALESCE(resolved_worktree_id, ''),
		       COALESCE(prospective_repository_id, ''), COALESCE(prospective_worktree_id, ''),
		       COALESCE(access_decision, '')
		FROM sessions
		WHERE `+whereSQL,
		func(stmt *sqlite3.Stmt) (sessRow, error) {
			return sessRow{
				resRepo:   stmt.ColumnText(0),
				resWt:     stmt.ColumnText(1),
				prospRepo: stmt.ColumnText(2),
				prospWt:   stmt.ColumnText(3),
				decision:  stmt.ColumnText(4),
			}, nil
		}, args...)
	if err != nil {
		return false, err
	}
	for _, row := range rows {
		if row.decision == "revoked" {
			return false, nil
		}
		if ok, sErr := r.IsScopeReadable(row.resRepo, row.resWt, ""); sErr != nil || !ok {
			return ok, sErr
		}
		if ok, sErr := r.IsScopeReadable(row.prospRepo, row.prospWt, ""); sErr != nil || !ok {
			return ok, sErr
		}
	}
	return true, nil
}

func (r *ReadTx) checkSourceRecordsReadableWhere(whereSQL string, args ...any) (bool, error) {
	type scopeRow struct {
		repoID, wtID, taskID string
	}
	rows, err := sqlite.QueryAll(r.conn, `
		SELECT DISTINCT COALESCE(repository_id, ''), COALESCE(worktree_id, ''), COALESCE(task_id, '')
		FROM source_records
		WHERE `+whereSQL,
		func(stmt *sqlite3.Stmt) (scopeRow, error) {
			return scopeRow{
				repoID: stmt.ColumnText(0),
				wtID:   stmt.ColumnText(1),
				taskID: stmt.ColumnText(2),
			}, nil
		}, args...)
	if err != nil {
		return false, err
	}
	for _, row := range rows {
		if ok, sErr := r.IsScopeReadable(row.repoID, row.wtID, row.taskID); sErr != nil || !ok {
			return ok, sErr
		}
	}
	return true, nil
}
