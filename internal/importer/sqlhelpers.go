package importer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"evertrace/internal/adapter"
	"evertrace/internal/ingest"
	"evertrace/internal/model"
	"evertrace/internal/repo"
	"evertrace/internal/store"

	"github.com/google/uuid"
	"github.com/ncruces/go-sqlite3"
)

// listAllSessions reads all sessions (including source_missing = 1) ordered by source_key ASC.
func listAllSessions(conn *sqlite3.Conn) ([]store.Session, error) {
	stmt, _, err := conn.Prepare(`
		SELECT source_key, session_id, source_instance_id, revision, source_path, source_format,
		       source_revision, source_fingerprint, host, model_profile, title,
		       is_subagent, source_missing, metadata_state, body_state, access_decision,
		       workspace_resolution_kind, workspace_hint, resolved_repository_id, resolved_worktree_id,
		       prospective_repository_id, prospective_worktree_id, prospective_origin_closed,
		       file_size, file_mtime_us, started_at_us, ended_at_us, updated_at_us, updated_seq, metadata_json
		FROM sessions
		ORDER BY source_key ASC
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	out := make([]store.Session, 0)
	for stmt.Step() {
		out = append(out, scanSessionRow(stmt))
	}
	return out, stmt.Err()
}

func scanSessionRow(stmt *sqlite3.Stmt) store.Session {
	return store.Session{
		SourceKey:               stmt.ColumnText(0),
		SessionID:               stmt.ColumnText(1),
		SourceInstanceID:        colNullText(stmt, 2),
		Revision:                stmt.ColumnInt64(3),
		SourcePath:              stmt.ColumnText(4),
		SourceFormat:            stmt.ColumnText(5),
		SourceRevision:          stmt.ColumnText(6),
		SourceFingerprint:       stmt.ColumnText(7),
		Host:                    colNullText(stmt, 8),
		ModelProfile:            colNullText(stmt, 9),
		Title:                   colNullText(stmt, 10),
		IsSubagent:              stmt.ColumnInt64(11) != 0,
		SourceMissing:           stmt.ColumnInt64(12) != 0,
		MetadataState:           stmt.ColumnText(13),
		BodyState:               stmt.ColumnText(14),
		AccessDecision:          colNullText(stmt, 15),
		WorkspaceResolutionKind: stmt.ColumnText(16),
		WorkspaceHint:           colNullText(stmt, 17),
		ResolvedRepositoryID:    colNullText(stmt, 18),
		ResolvedWorktreeID:      colNullText(stmt, 19),
		ProspectiveRepositoryID: colNullText(stmt, 20),
		ProspectiveWorktreeID:   colNullText(stmt, 21),
		ProspectiveOriginClosed: colNullBool(stmt, 22),
		FileSize:                stmt.ColumnInt64(23),
		FileMtimeUS:             stmt.ColumnInt64(24),
		StartedAtUS:             colNullInt64(stmt, 25),
		EndedAtUS:               colNullInt64(stmt, 26),
		UpdatedAtUS:             stmt.ColumnInt64(27),
		UpdatedSeq:              stmt.ColumnInt64(28),
		MetadataJSON:            stmt.ColumnText(29),
	}
}

func loadSessionByKey(conn *sqlite3.Conn, sourceKey string) (*store.Session, error) {
	stmt, _, err := conn.Prepare(`
		SELECT source_key, session_id, source_instance_id, revision, source_path, source_format,
		       source_revision, source_fingerprint, host, model_profile, title,
		       is_subagent, source_missing, metadata_state, body_state, access_decision,
		       workspace_resolution_kind, workspace_hint, resolved_repository_id, resolved_worktree_id,
		       prospective_repository_id, prospective_worktree_id, prospective_origin_closed,
		       file_size, file_mtime_us, started_at_us, ended_at_us, updated_at_us, updated_seq, metadata_json
		FROM sessions WHERE source_key = ?
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, sourceKey)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, err
		}
		return nil, nil
	}
	s := scanSessionRow(stmt)
	return &s, nil
}

func loadSessionByPath(conn *sqlite3.Conn, sourceFormat, sourcePath string) (*store.Session, error) {
	stmt, _, err := conn.Prepare(`
		SELECT source_key, session_id, source_instance_id, revision, source_path, source_format,
		       source_revision, source_fingerprint, host, model_profile, title,
		       is_subagent, source_missing, metadata_state, body_state, access_decision,
		       workspace_resolution_kind, workspace_hint, resolved_repository_id, resolved_worktree_id,
		       prospective_repository_id, prospective_worktree_id, prospective_origin_closed,
		       file_size, file_mtime_us, started_at_us, ended_at_us, updated_at_us, updated_seq, metadata_json
		FROM sessions WHERE source_format = ? AND source_path = ?
		LIMIT 1
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, sourceFormat)
	stmt.BindText(2, sourcePath)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, err
		}
		return nil, nil
	}
	s := scanSessionRow(stmt)
	return &s, nil
}

func loadPreviousWatermarkRevision(conn *sqlite3.Conn, sourceInstanceID, currentRev string) (*string, error) {
	stmt, _, err := conn.Prepare(`
		SELECT source_revision FROM source_watermarks
		WHERE source_instance_id = ? AND source_revision <> ?
		ORDER BY admission_seq DESC, source_sequence DESC, source_revision DESC
		LIMIT 1
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, sourceInstanceID)
	stmt.BindText(2, currentRev)
	if !stmt.Step() {
		return nil, stmt.Err()
	}
	v := stmt.ColumnText(0)
	return &v, nil
}

func hasAnyWatermark(conn *sqlite3.Conn, sourceInstanceID string) (bool, error) {
	stmt, _, err := conn.Prepare(`SELECT 1 FROM source_watermarks WHERE source_instance_id = ? LIMIT 1`)
	if err != nil {
		return false, err
	}
	defer stmt.Close()
	stmt.BindText(1, sourceInstanceID)
	ok := stmt.Step()
	return ok, stmt.Err()
}

func sessionImportIdempotencyKey(sourceKey string) string {
	return "session_import:" + sourceKey
}

func sourceKeyFromImportJob(j store.Job) string {
	return strings.TrimPrefix(j.IdempotencyKey, "session_import:")
}

type importJobBudgetJSON struct {
	MaxItems      int   `json:"max_items"`
	MaxBytes      int64 `json:"max_bytes"`
	MaxWallTimeMS int64 `json:"max_wall_time_ms"`
}

func defaultImportJobBudgetJSON() string {
	b, _ := json.Marshal(importJobBudgetJSON{
		MaxItems:      DefaultImportCheckpointItems,
		MaxBytes:      DefaultImportCheckpointBytes,
		MaxWallTimeMS: DefaultImportCheckpointWall.Milliseconds(),
	})
	return string(b)
}

// enqueueSessionImportJob ensures an active queued/leased session_import_v1 job
// exists for sourceKey; if none is active, creates a new queued job row.
func enqueueSessionImportJob(
	tx *store.Tx,
	sourceKey string,
	targetRevision string,
	targetWatermark int64,
	configHash [32]byte,
	nowUS int64,
) (bool, error) {
	idemKey := sessionImportIdempotencyKey(sourceKey)
	latest, err := tx.LatestJobByIdempotencyKey(JobKindSessionImport, idemKey)
	if err != nil && err != store.ErrNotFound {
		return false, err
	}
	var nextGen int64 = 1
	if latest != nil {
		if latest.State == "queued" || latest.State == "leased" {
			return false, nil
		}
		nextGen = latest.TargetGeneration + 1
	}
	u, err := uuid.NewV7()
	if err != nil {
		return false, err
	}
	job := store.Job{
		JobID:             u.String(),
		IdempotencyKey:    idemKey,
		Kind:              JobKindSessionImport,
		TargetRevision:    targetRevision,
		TargetWatermark:   targetWatermark,
		TargetGeneration:  nextGen,
		AlgorithmRevision: SessionImportAlgoRev,
		Priority:          1,
		State:             "queued",
		Attempt:           1,
		ConfigHash:        configHash,
		BudgetJSON:        defaultImportJobBudgetJSON(),
		OccurredAtUS:      nowUS,
		UpdatedSeq:        tx.Seq(),
	}
	if err := tx.UpsertJob(job); err != nil {
		return false, err
	}
	return true, nil
}

// failActiveSessionImportJobs marks any queued or leased session_import_v1 jobs
// for sourceKey as failed with the given terminal reason.
func failActiveSessionImportJobs(tx *store.Tx, sourceKey, reason string) (int, error) {
	idemKey := sessionImportIdempotencyKey(sourceKey)
	termJSON := fmt.Sprintf(`{"outcome":"failed","reason":%q,"result_ref":%q}`, reason, idemKey)
	stmt, _, err := tx.Conn().Prepare(`
		UPDATE jobs
		SET state = 'failed', lease_until_us = NULL, terminal_json = ?, updated_seq = ?
		WHERE kind = ? AND idempotency_key = ? AND state IN ('queued', 'leased')
	`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	stmt.BindText(1, termJSON)
	stmt.BindInt64(2, tx.Seq())
	stmt.BindText(3, JobKindSessionImport)
	stmt.BindText(4, idemKey)
	if err := stmt.Exec(); err != nil {
		return 0, err
	}
	return int(tx.Conn().Changes()), nil
}

// listQueuedSessionImportJobs returns queued session_import_v1 jobs ordered by
// (priority ASC, COALESCE(backoff_until_us, 0) ASC, updated_seq ASC, job_id ASC).
func listQueuedSessionImportJobs(conn *sqlite3.Conn, nowUS int64, limit int) ([]store.Job, error) {
	if limit <= 0 {
		limit = 64
	}
	stmt, _, err := conn.Prepare(`
		SELECT job_id, idempotency_key, kind, target_revision, target_watermark, target_generation,
		       algorithm_revision, model_id, priority, state, attempt, lease_until_us, backoff_until_us,
		       config_hash, budget_json, terminal_json, occurred_at_us, updated_seq
		FROM jobs
		WHERE kind = ? AND state = 'queued' AND (backoff_until_us IS NULL OR backoff_until_us <= ?)
		ORDER BY priority ASC, COALESCE(backoff_until_us, 0) ASC, updated_seq ASC, job_id ASC
		LIMIT ?
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, JobKindSessionImport)
	stmt.BindInt64(2, nowUS)
	stmt.BindInt64(3, int64(limit))
	out := make([]store.Job, 0)
	for stmt.Step() {
		out = append(out, scanJobRow(stmt))
	}
	return out, stmt.Err()
}

func scanJobRow(stmt *sqlite3.Stmt) store.Job {
	var j store.Job
	j.JobID = stmt.ColumnText(0)
	j.IdempotencyKey = stmt.ColumnText(1)
	j.Kind = stmt.ColumnText(2)
	j.TargetRevision = stmt.ColumnText(3)
	j.TargetWatermark = stmt.ColumnInt64(4)
	j.TargetGeneration = stmt.ColumnInt64(5)
	j.AlgorithmRevision = stmt.ColumnText(6)
	j.ModelID = colNullText(stmt, 7)
	j.Priority = stmt.ColumnInt64(8)
	j.State = stmt.ColumnText(9)
	j.Attempt = stmt.ColumnInt64(10)
	j.LeaseUntilUS = colNullInt64(stmt, 11)
	j.BackoffUntilUS = colNullInt64(stmt, 12)
	blob := stmt.ColumnRawBlob(13)
	if len(blob) == 32 {
		copy(j.ConfigHash[:], blob)
	}
	j.BudgetJSON = stmt.ColumnText(14)
	j.TerminalJSON = colNullText(stmt, 15)
	j.OccurredAtUS = stmt.ColumnInt64(16)
	j.UpdatedSeq = stmt.ColumnInt64(17)
	return j
}

// loadRepositoryCurrentView reconstructs the repo.RepositoryCurrentView from SQLite.
func loadRepositoryCurrentView(conn *sqlite3.Conn) (*repo.RepositoryCurrentView, error) {
	view := repo.NewRepositoryCurrentView()

	rStmt, _, err := conn.Prepare(`
		SELECT r.repository_id, r.repository_revision, r.predecessor_revision, r.derived_from,
		       r.object_format, r.common_dir_dev, r.common_dir_ino, r.current_path,
		       r.user_disabled, r.trust_revoked, r.recorded_at_us, r.payload_json
		FROM repositories r
		WHERE NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = r.repository_id)
	`)
	if err != nil {
		return nil, err
	}
	for rStmt.Step() {
		var inst repo.RepositoryInstance
		payload := rStmt.ColumnText(11)
		if payload != "" && json.Unmarshal([]byte(payload), &inst) == nil && inst.RepositoryID != "" {
			inst.UserDisabled = rStmt.ColumnInt64(8) != 0
			if rStmt.ColumnInt64(9) != 0 {
				if inst.CapabilityState == nil {
					inst.CapabilityState = &repo.RepositoryCapabilityState{}
				}
				inst.CapabilityState.TrustRevoked = true
			}
		} else {
			rid := model.RepositoryID(rStmt.ColumnText(0))
			fs := repo.FilesystemIdentity{
				Device: uint64(rStmt.ColumnInt64(5)),
				Inode:  uint64(rStmt.ColumnInt64(6)),
			}
			inst = repo.RepositoryInstance{
				RepositoryID:        rid,
				RepositoryRevision:  uint32(rStmt.ColumnInt64(1)),
				ObjectFormat:        repo.GitObjectFormat(rStmt.ColumnText(4)),
				CommonDirFilesystem: &fs,
				CurrentPath:         rStmt.ColumnText(7),
				UserDisabled:        rStmt.ColumnInt64(8) != 0,
				RecordedAtUs:        rStmt.ColumnInt64(10),
			}
			if rStmt.ColumnInt64(9) != 0 {
				inst.CapabilityState = &repo.RepositoryCapabilityState{TrustRevoked: true}
			}
		}
		view.Repositories[inst.RepositoryID] = inst
	}
	rErr := rStmt.Err()
	rStmt.Close()
	if rErr != nil {
		return nil, rErr
	}

	wStmt, _, err := conn.Prepare(`
		SELECT worktree_id, worktree_revision, repository_id, kind, lifecycle,
		       current_path, current_snapshot_id, recorded_at_us, payload_json
		FROM worktrees WHERE is_current = 1
	`)
	if err != nil {
		return nil, err
	}
	for wStmt.Step() {
		var wt repo.WorktreeInstance
		payload := wStmt.ColumnText(8)
		if payload != "" && json.Unmarshal([]byte(payload), &wt) == nil && wt.WorktreeInstanceID != "" {
			view.Worktrees[wt.WorktreeInstanceID] = wt
			continue
		}
		wid := model.WorktreeID(wStmt.ColumnText(0))
		wt = repo.WorktreeInstance{
			WorktreeInstanceID:   wid,
			WorktreeRevision:     uint32(wStmt.ColumnInt64(1)),
			RepositoryInstanceID: model.RepositoryID(wStmt.ColumnText(2)),
			Kind:                 repo.WorktreeKind(wStmt.ColumnText(3)),
			Lifecycle:            repo.WorktreeLifecycle(wStmt.ColumnText(4)),
			CurrentPath:          colNullText(wStmt, 5),
			RecordedAtUs:         wStmt.ColumnInt64(7),
		}
		if sid := colNullText(wStmt, 6); sid != nil {
			s := model.WorktreeSnapshotID(*sid)
			wt.CurrentSnapshotID = &s
		}
		view.Worktrees[wid] = wt
	}
	wErr := wStmt.Err()
	wStmt.Close()
	if wErr != nil {
		return nil, wErr
	}

	sStmt, _, err := conn.Prepare(`
		SELECT worktree_snapshot_id, worktree_id, branch_ref, head_oid, capture_status, recorded_at_us, payload_json
		FROM worktree_snapshots
	`)
	if err != nil {
		return nil, err
	}
	for sStmt.Step() {
		var snap repo.WorktreeSnapshot
		payload := sStmt.ColumnText(6)
		if payload != "" && json.Unmarshal([]byte(payload), &snap) == nil && snap.WorktreeSnapshotID != "" {
			view.Snapshots[snap.WorktreeSnapshotID] = snap
			continue
		}
		sid := model.WorktreeSnapshotID(sStmt.ColumnText(0))
		snap = repo.WorktreeSnapshot{
			WorktreeSnapshotID: sid,
			WorktreeInstanceID: model.WorktreeID(sStmt.ColumnText(1)),
			BranchRef:          colNullText(sStmt, 2),
			HeadOid:            colNullText(sStmt, 3),
			CaptureStatus:      repo.SnapshotCaptureStatus(sStmt.ColumnText(4)),
			CapturedAtUs:       sStmt.ColumnInt64(5),
		}
		view.Snapshots[sid] = snap
	}
	sErr := sStmt.Err()
	sStmt.Close()
	if sErr != nil {
		return nil, sErr
	}

	return view, nil
}

func persistRepositoryResolution(tx *store.Tx, res repo.RepositoryResolution) error {
	for _, r := range res.Repositories {
		payloadBytes, err := json.Marshal(r)
		if err != nil {
			return err
		}
		var pred *int64
		if r.PredecessorRevision != nil {
			v := int64(*r.PredecessorRevision)
			pred = &v
		}
		var derived *string
		if r.DerivedFrom != nil {
			s := r.DerivedFrom.String()
			derived = &s
		}
		var dev, ino int64
		if r.CommonDirFilesystem != nil {
			dev = int64(r.CommonDirFilesystem.Device)
			ino = int64(r.CommonDirFilesystem.Inode)
		}
		trustRevoked := r.CapabilityState != nil && r.CapabilityState.TrustRevoked
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:        r.RepositoryID.String(),
			RepositoryRevision:  int64(r.RepositoryRevision),
			PredecessorRevision: pred,
			DerivedFrom:         derived,
			ObjectFormat:        string(r.ObjectFormat),
			CommonDirDev:        dev,
			CommonDirIno:        ino,
			CurrentPath:         r.CurrentPath,
			UserDisabled:        r.UserDisabled,
			TrustRevoked:        trustRevoked,
			RecordedAtUS:        r.RecordedAtUs,
			UpdatedSeq:          tx.Seq(),
			PayloadJSON:         string(payloadBytes),
		}); err != nil {
			return err
		}
	}
	for _, wt := range res.Worktrees {
		payloadBytes, err := json.Marshal(wt)
		if err != nil {
			return err
		}
		var snapID *string
		if wt.CurrentSnapshotID != nil {
			s := wt.CurrentSnapshotID.String()
			snapID = &s
		}
		var recFrom *string
		if wt.RecreatedFromWorktreeInstanceID != nil {
			s := wt.RecreatedFromWorktreeInstanceID.String()
			recFrom = &s
		}
		if err := tx.UpsertWorktree(store.Worktree{
			WorktreeID:              wt.WorktreeInstanceID.String(),
			WorktreeRevision:        int64(wt.WorktreeRevision),
			IsCurrent:               true,
			RepositoryID:            wt.RepositoryInstanceID.String(),
			Kind:                    string(wt.Kind),
			Lifecycle:               string(wt.Lifecycle),
			CurrentPath:             wt.CurrentPath,
			CurrentSnapshotID:       snapID,
			RecreatedFromWorktreeID: recFrom,
			RecordedAtUS:            wt.RecordedAtUs,
			UpdatedSeq:              tx.Seq(),
			PayloadJSON:             string(payloadBytes),
		}); err != nil {
			return err
		}
	}
	for _, snap := range res.Snapshots {
		payloadBytes, err := json.Marshal(snap)
		if err != nil {
			return err
		}
		repoID := ""
		for _, wt := range res.Worktrees {
			if wt.WorktreeInstanceID == snap.WorktreeInstanceID {
				repoID = wt.RepositoryInstanceID.String()
				break
			}
		}
		if repoID == "" {
			if wt, err := tx.GetCurrentWorktree(snap.WorktreeInstanceID.String()); err == nil {
				repoID = wt.RepositoryID
			}
		}
		if err := tx.UpsertWorktreeSnapshot(store.WorktreeSnapshot{
			WorktreeSnapshotID: snap.WorktreeSnapshotID.String(),
			WorktreeID:         snap.WorktreeInstanceID.String(),
			RepositoryID:       repoID,
			BranchRef:          snap.BranchRef,
			HeadOID:            snap.HeadOid,
			CaptureStatus:      string(snap.CaptureStatus),
			RecordedAtUS:       snap.CapturedAtUs,
			UpdatedSeq:         tx.Seq(),
			PayloadJSON:        string(payloadBytes),
		}); err != nil {
			return err
		}
	}
	for _, tr := range res.Transitions {
		payloadBytes, err := json.Marshal(tr)
		if err != nil {
			return err
		}
		var fromSnap, toSnap *string
		if tr.FromSnapshotID != nil {
			s := tr.FromSnapshotID.String()
			fromSnap = &s
		}
		if tr.ToSnapshotID != nil {
			s := tr.ToSnapshotID.String()
			toSnap = &s
		}
		if err := tx.UpsertWorktreeTransition(store.WorktreeTransition{
			WorktreeTransitionID: tr.WorktreeTransitionID.String(),
			TransitionRevision:   int64(tr.TransitionRevision),
			IsCurrent:            true,
			FromWorktreeID:       tr.FromWorktreeInstanceID.String(),
			ToWorktreeID:         tr.ToWorktreeInstanceID.String(),
			FromSnapshotID:       fromSnap,
			ToSnapshotID:         toSnap,
			Kind:                 string(tr.Kind),
			LineageAssessment:    string(tr.LineageAssessment),
			SourceWatermark:      int64(tr.SourceWatermark),
			Actionable:           false,
			UpdatedSeq:           tx.Seq(),
			PayloadJSON:          string(payloadBytes),
		}); err != nil {
			return err
		}
	}
	return nil
}

// loadCapabilityInventoryByJobID loads one capability_inventories row by job_id.
func loadCapabilityInventoryByJobID(conn *sqlite3.Conn, jobID string) (*store.CapabilityInventory, error) {
	stmt, _, err := conn.Prepare(`
		SELECT job_id, repository_id, worktree_id, cwd, repository_revision,
		       snapshot_cas_ref, recorded_at_us, updated_seq, payload_json
		FROM capability_inventories
		WHERE job_id = ?
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, jobID)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, err
		}
		return nil, store.ErrNotFound
	}
	inv := store.CapabilityInventory{
		JobID:              stmt.ColumnText(0),
		RepositoryID:       stmt.ColumnText(1),
		WorktreeID:         stmt.ColumnText(2),
		Cwd:                stmt.ColumnText(3),
		RepositoryRevision: stmt.ColumnInt64(4),
		SnapshotCasRef:     stmt.ColumnText(5),
		RecordedAtUS:       stmt.ColumnInt64(6),
		UpdatedSeq:         stmt.ColumnInt64(7),
		PayloadJSON:        stmt.ColumnText(8),
	}
	return &inv, nil
}

// storeGateAdapter implements repo.RepositoryGateStore directly over *store.Store.
type storeGateAdapter struct {
	store *store.Store
}

func (a storeGateAdapter) LoadRepositoryGateState(ctx context.Context, ids []model.RepositoryID) (map[model.RepositoryID]repo.RepositoryGateState, error) {
	out := make(map[model.RepositoryID]repo.RepositoryGateState, len(ids))
	err := a.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		return loadRepositoryGateStateConn(rx.Conn(), ids, out)
	})
	return out, err
}

func (a storeGateAdapter) MarkTrustRevoked(ctx context.Context, repoID model.RepositoryID, recordedAtUs int64) error {
	return a.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		return markRepoTrustRevokedTx(tx, repoID.String(), recordedAtUs)
	})
}

func loadRepositoryGateStateConn(conn *sqlite3.Conn, ids []model.RepositoryID, out map[model.RepositoryID]repo.RepositoryGateState) error {
	view, err := loadRepositoryCurrentView(conn)
	if err != nil {
		return err
	}
	for _, id := range ids {
		purged, err := isRepoPurgedConn(conn, id.String())
		if err != nil {
			return err
		}
		if r, ok := view.Repositories[id]; ok {
			out[id] = repo.RepositoryGateState{Repository: r, Purged: purged}
		} else if purged {
			out[id] = repo.RepositoryGateState{
				Repository: repo.RepositoryInstance{RepositoryID: id},
				Purged:     true,
			}
		}
	}
	return nil
}

func markRepoTrustRevokedTx(tx *store.Tx, repoID string, recordedAtUS int64) error {
	cur, err := tx.GetRepository(repoID)
	if err != nil {
		if err == store.ErrNotFound {
			return nil
		}
		return err
	}
	if cur.TrustRevoked {
		return nil
	}
	cur.TrustRevoked = true
	if recordedAtUS > 0 {
		cur.RecordedAtUS = recordedAtUS
	}
	var inst repo.RepositoryInstance
	if cur.PayloadJSON != "" && json.Unmarshal([]byte(cur.PayloadJSON), &inst) == nil && inst.RepositoryID != "" {
		if inst.CapabilityState == nil {
			inst.CapabilityState = &repo.RepositoryCapabilityState{}
		}
		inst.CapabilityState.TrustRevoked = true
		if b, err := json.Marshal(inst); err == nil {
			cur.PayloadJSON = string(b)
		}
	}
	cur.UpdatedSeq = tx.Seq()
	return tx.UpsertRepository(*cur)
}

func isRepoPurgedConn(conn *sqlite3.Conn, repoID string) (bool, error) {
	stmt, _, err := conn.Prepare(`SELECT 1 FROM scope_purges WHERE repository_id = ? LIMIT 1`)
	if err != nil {
		return false, err
	}
	defer stmt.Close()
	stmt.BindText(1, repoID)
	ok := stmt.Step()
	return ok, stmt.Err()
}

func durableWatermarkEnd(wm *store.SourceWatermark, meta SessionMetadataBlob) int64 {
	if wm == nil {
		if meta.ProspectiveOrigin != nil && meta.ProspectiveOrigin.RecordStart != nil {
			return *meta.ProspectiveOrigin.RecordStart
		}
		return 0
	}
	if meta.ProspectiveOrigin != nil && meta.ProspectiveOrigin.RecordStart != nil {
		fence := *meta.ProspectiveOrigin.RecordStart
		if wm.ConfirmedPrefixDigest != nil {
			if wm.SourceSequence > fence {
				return wm.SourceSequence
			}
		}
		return fence
	}
	return wm.SourceSequence
}

func durablePrefixEnd(wm *store.SourceWatermark, fence int64) int64 {
	if wm == nil || wm.EarlierFenceByte == nil || wm.EarlierThroughByte == nil {
		return 0
	}
	if *wm.EarlierFenceByte != fence {
		return 0
	}
	return *wm.EarlierThroughByte
}

func loadWatermarkForSession(conn *sqlite3.Conn, sess store.Session) (*store.SourceWatermark, error) {
	instID := derefStr(sess.SourceInstanceID)
	if instID == "" {
		instID = sess.SourceKey
	}
	return ingest.LoadSourceWatermark(conn, instID, sess.SourceRevision)
}

// getLiveSessionTx fetches the current sessions row (including source_missing=1)
// inside an active write transaction, returning (nil, nil) when absent.
func getLiveSessionTx(tx *store.Tx, sourceKey string) (*store.Session, error) {
	sess, err := tx.GetSession(sourceKey, true)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return sess, nil
}

// getLiveJobTx fetches the current jobs row by job_id inside a write transaction,
// returning (nil, nil) when absent.
func getLiveJobTx(tx *store.Tx, jobID string) (*store.Job, error) {
	j, err := tx.GetJob(jobID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return j, nil
}

func isTerminalJobState(state string) bool {
	return state == "succeeded" || state == "failed"
}

func failJobIfActiveTx(tx *store.Tx, job store.Job, reason string) error {
	liveJob, err := getLiveJobTx(tx, job.JobID)
	if err != nil {
		return err
	}
	if liveJob != nil {
		if isTerminalJobState(liveJob.State) {
			return nil
		}
		job = *liveJob
	}
	term := fmt.Sprintf(`{"outcome":"failed","reason":%q,"result_ref":%q}`, reason, job.IdempotencyKey)
	job.State = "failed"
	job.LeaseUntilUS = nil
	job.TerminalJSON = &term
	job.UpdatedSeq = tx.Seq()
	return tx.UpsertJob(job)
}

func isSessionRevoked(s store.Session) bool {
	return s.AccessDecision != nil && *s.AccessDecision == AccessDecisionRevoked
}

func isSessionApproved(s store.Session) bool {
	return s.AccessDecision != nil && *s.AccessDecision == AccessDecisionApproved
}

// normalizeRevokedBodyState guarantees a revoked session is never left in an
// active/importable body_state (queued/importing/imported/partial/not_imported).
func normalizeRevokedBodyState(bodyState string) string {
	switch bodyState {
	case BodyStateQueued, BodyStateImporting, BodyStateImported, BodyStatePartial, BodyStateNotImported:
		return BodyStateBlockedUnapproved
	default:
		return bodyState
	}
}

func hasUnfinishedPrefix(meta SessionMetadataBlob, wm *store.SourceWatermark) bool {
	if meta.ProspectiveOrigin == nil || meta.ProspectiveOrigin.RecordStart == nil {
		return false
	}
	fence := *meta.ProspectiveOrigin.RecordStart
	return fence > 0 && durablePrefixEnd(wm, fence) < fence
}

func isDurablyImportedThrough(meta SessionMetadataBlob, wm *store.SourceWatermark, fileSize int64) bool {
	return durableWatermarkEnd(wm, meta) >= fileSize && !hasUnfinishedPrefix(meta, wm)
}

func cloneStringPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneBoolPtr(p *bool) *bool {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneProspectiveOrigin(p *ProspectiveOrigin) *ProspectiveOrigin {
	if p == nil {
		return nil
	}
	cp := *p
	cp.SnapshotRef = cloneStringPtr(p.SnapshotRef)
	if p.RecordStart != nil {
		v := *p.RecordStart
		cp.RecordStart = &v
	}
	return &cp
}

func mergeRepositoryReadRestrictions(a, b []string) []string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(a)+len(b))
	for _, s := range a {
		if s != "" {
			set[s] = struct{}{}
		}
	}
	for _, s := range b {
		if s != "" {
			set[s] = struct{}{}
		}
	}
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

type liveFileReconcile struct {
	sourceRevision    string
	sourceFingerprint string
	fileSize          int64
	fileMtimeUS       int64
	sourcePath        string
	revRotated        bool
	staleProbe        bool
}

// reconcileCandWithLive reconciles a file probe candidate (already reconciled
// against the pre-tx snapshot `old`) against the live `sessions` row loaded
// inside `WithWriteTx`. Prevents stale smaller probes from falsely triggering
// SourceReplaced or regressing file_size when a concurrent writer already
// persisted a newer stat for the same session.
func reconcileCandWithLive(old *store.Session, live store.Session, cand adapter.SessionCandidate) liveFileReconcile {
	candMtimeUS := identityMtimeUS(cand.FileID)

	// Fast path: no concurrent change to file stat fields since pre-tx snapshot.
	if old != nil &&
		live.SourceRevision == old.SourceRevision &&
		live.SourceFingerprint == old.SourceFingerprint &&
		live.FileSize == old.FileSize &&
		live.FileMtimeUS == old.FileMtimeUS &&
		live.SourcePath == old.SourcePath {
		return liveFileReconcile{
			sourceRevision:    cand.SourceRevision,
			sourceFingerprint: cand.Fingerprint,
			fileSize:          cand.FileID.Size,
			fileMtimeUS:       candMtimeUS,
			sourcePath:        cand.RelPath,
			revRotated:        cand.SourceRevision != live.SourceRevision,
		}
	}

	// Exact fingerprint & path match with live row.
	if cand.Fingerprint == live.SourceFingerprint && cand.RelPath == live.SourcePath {
		return liveFileReconcile{
			sourceRevision:    live.SourceRevision,
			sourceFingerprint: live.SourceFingerprint,
			fileSize:          live.FileSize,
			fileMtimeUS:       live.FileMtimeUS,
			sourcePath:        live.SourcePath,
		}
	}

	// Detect stale probe superseded by a concurrent writer that already saw a newer/larger stat.
	stale := false
	if cand.FileID.Size < live.FileSize && candMtimeUS <= live.FileMtimeUS {
		stale = true
	} else if cand.FileID.Size == live.FileSize && cand.Fingerprint != live.SourceFingerprint && candMtimeUS <= live.FileMtimeUS {
		stale = true
	} else if old != nil && live.SourceRevision != old.SourceRevision && candMtimeUS <= live.FileMtimeUS && cand.FileID.Size <= live.FileSize {
		stale = true
	}
	if stale {
		return liveFileReconcile{
			sourceRevision:    live.SourceRevision,
			sourceFingerprint: live.SourceFingerprint,
			fileSize:          live.FileSize,
			fileMtimeUS:       live.FileMtimeUS,
			sourcePath:        live.SourcePath,
			staleProbe:        true,
		}
	}

	reconciled := cand
	reconciled.SourceRevision = sessionSourceRevision(cand.FileID)
	ReconcileSourceRevision(live, &reconciled)
	return liveFileReconcile{
		sourceRevision:    reconciled.SourceRevision,
		sourceFingerprint: reconciled.Fingerprint,
		fileSize:          reconciled.FileID.Size,
		fileMtimeUS:       candMtimeUS,
		sourcePath:        reconciled.RelPath,
		revRotated:        reconciled.SourceRevision != live.SourceRevision,
	}
}

// applyLiveFileReconcile writes reconciled file stat fields onto sess.
func applyLiveFileReconcile(sess *store.Session, rec liveFileReconcile) {
	sess.SourceRevision = rec.sourceRevision
	sess.SourceFingerprint = rec.sourceFingerprint
	sess.FileSize = rec.fileSize
	sess.FileMtimeUS = rec.fileMtimeUS
	sess.SourcePath = rec.sourcePath
	sess.UpdatedAtUS = store.ComputeSessionUpdatedAtUS(sess.StartedAtUS, sess.EndedAtUS, sess.FileMtimeUS)
}

// checkLiveSessionRepoBlockTx checks inside a write transaction whether any
// controlling repository (resolved_repository_id or repository_read_restrictions)
// has been purged, user-disabled, or trust-revoked.
func checkLiveSessionRepoBlockTx(tx *store.Tx, live store.Session, liveMeta SessionMetadataBlob) (purged bool, blocked bool, err error) {
	seen := make(map[string]struct{}, 1+len(liveMeta.RepositoryReadRestrictions))
	checkID := func(id string) error {
		if id == "" {
			return nil
		}
		if _, dup := seen[id]; dup {
			return nil
		}
		seen[id] = struct{}{}
		isPurged, err := tx.IsRepositoryPurged(id)
		if err != nil {
			return err
		}
		if isPurged {
			purged = true
			blocked = true
			return nil
		}
		repoRow, err := tx.GetRepository(id)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil
			}
			return err
		}
		if repoRow != nil && (repoRow.UserDisabled || repoRow.TrustRevoked) {
			blocked = true
		}
		return nil
	}
	if live.ResolvedRepositoryID != nil {
		if err := checkID(*live.ResolvedRepositoryID); err != nil {
			return false, false, err
		}
		if purged {
			return true, true, nil
		}
	}
	for _, id := range liveMeta.RepositoryReadRestrictions {
		if err := checkID(id); err != nil {
			return false, false, err
		}
		if purged {
			return true, true, nil
		}
	}
	return purged, blocked, nil
}

func colNullText(stmt *sqlite3.Stmt, col int) *string {
	if stmt.ColumnType(col) == sqlite3.NULL {
		return nil
	}
	v := stmt.ColumnText(col)
	return &v
}

func colNullInt64(stmt *sqlite3.Stmt, col int) *int64 {
	if stmt.ColumnType(col) == sqlite3.NULL {
		return nil
	}
	v := stmt.ColumnInt64(col)
	return &v
}

func colNullBool(stmt *sqlite3.Stmt, col int) *bool {
	if stmt.ColumnType(col) == sqlite3.NULL {
		return nil
	}
	v := stmt.ColumnInt64(col) != 0
	return &v
}
