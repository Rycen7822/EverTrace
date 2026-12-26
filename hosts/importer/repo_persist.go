package importer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"evertrace/core/model"
	"evertrace/hosts/repo"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"github.com/google/uuid"
	"github.com/ncruces/go-sqlite3"
)

func getSessionOpt(rx *store.ReadTx, sourceKey string) (*store.Session, error) {
	sess, err := rx.GetSession(sourceKey, true)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return sess, nil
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
	return stmt.Step(), stmt.Err()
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

func enqueueSessionImportJob(
	tx *store.Tx, sourceKey, targetRevision string, targetWatermark int64, configHash [32]byte, nowUS int64,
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
	return true, tx.UpsertJob(store.Job{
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
	})
}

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

func repoInstanceFromStoreRow(r store.Repository) repo.RepositoryInstance {
	fs := repo.FilesystemIdentity{Device: uint64(r.CommonDirDev), Inode: uint64(r.CommonDirIno)}
	var inst repo.RepositoryInstance
	if r.PayloadJSON != "" {
		_ = json.Unmarshal([]byte(r.PayloadJSON), &inst)
	}
	inst.RepositoryID = model.RepositoryID(r.RepositoryID)
	inst.RepositoryRevision = uint32(max(r.RepositoryRevision, 1))
	inst.PredecessorRevision = nil
	if r.PredecessorRevision != nil {
		p := uint32(*r.PredecessorRevision)
		inst.PredecessorRevision = &p
	}
	inst.ObjectFormat = repo.GitObjectFormat(r.ObjectFormat)
	inst.CommonDirFilesystem = &fs
	inst.CurrentPath = r.CurrentPath
	inst.UserDisabled = r.UserDisabled
	inst.RecordedAtUs = r.RecordedAtUS
	if r.TrustRevoked {
		if inst.CapabilityState == nil {
			inst.CapabilityState = &repo.RepositoryCapabilityState{}
		}
		inst.CapabilityState.TrustRevoked = true
	}
	return inst
}

const repoViewSelectSQL = `
	SELECT r.repository_id, r.repository_revision, r.predecessor_revision, r.derived_from,
	       r.object_format, r.common_dir_dev, r.common_dir_ino, r.current_path,
	       r.user_disabled, r.trust_revoked, r.recorded_at_us, r.payload_json
	FROM repositories r
	WHERE NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = r.repository_id)`

func scanRepoViewRow(stmt *sqlite3.Stmt) repo.RepositoryInstance {
	return repoInstanceFromStoreRow(store.Repository{
		RepositoryID:        stmt.ColumnText(0),
		RepositoryRevision:  stmt.ColumnInt64(1),
		PredecessorRevision: sqlite.ScanNullInt64(stmt, 2),
		DerivedFrom:         sqlite.ScanNullText(stmt, 3),
		ObjectFormat:        stmt.ColumnText(4),
		CommonDirDev:        stmt.ColumnInt64(5),
		CommonDirIno:        stmt.ColumnInt64(6),
		CurrentPath:         stmt.ColumnText(7),
		UserDisabled:        stmt.ColumnInt64(8) != 0,
		TrustRevoked:        stmt.ColumnInt64(9) != 0,
		RecordedAtUS:        stmt.ColumnInt64(10),
		PayloadJSON:         stmt.ColumnText(11),
	})
}

func scanWorktreeViewRow(stmt *sqlite3.Stmt) repo.WorktreeInstance {
	var wt repo.WorktreeInstance
	if payload := stmt.ColumnText(7); payload != "" {
		_ = json.Unmarshal([]byte(payload), &wt)
	}
	wt.WorktreeInstanceID = model.WorktreeID(stmt.ColumnText(0))
	wt.WorktreeRevision = uint32(max(stmt.ColumnInt64(1), 1))
	wt.RepositoryInstanceID = model.RepositoryID(stmt.ColumnText(2))
	wt.Kind = repo.WorktreeKind(stmt.ColumnText(3))
	wt.Lifecycle = repo.WorktreeLifecycle(stmt.ColumnText(4))
	wt.CurrentPath = sqlite.ScanNullText(stmt, 5)
	wt.RecordedAtUs = stmt.ColumnInt64(6)
	return wt
}

func loadRepositoryCurrentView(conn *sqlite3.Conn) (*repo.RepositoryCurrentView, error) {
	view := repo.NewRepositoryCurrentView()
	rStmt, _, err := conn.Prepare(repoViewSelectSQL)
	if err != nil {
		return nil, err
	}
	for rStmt.Step() {
		inst := scanRepoViewRow(rStmt)
		view.Repositories[inst.RepositoryID] = inst
	}
	rErr := rStmt.Err()
	_ = rStmt.Close()
	if rErr != nil {
		return nil, rErr
	}

	wStmt, _, err := conn.Prepare(`
		SELECT worktree_id, worktree_revision, repository_id, kind, lifecycle,
		       current_path, recorded_at_us, payload_json
		FROM worktrees WHERE is_current = 1
	`)
	if err != nil {
		return nil, err
	}
	for wStmt.Step() {
		wt := scanWorktreeViewRow(wStmt)
		view.Worktrees[wt.WorktreeInstanceID] = wt
	}
	wErr := wStmt.Err()
	_ = wStmt.Close()
	if wErr != nil {
		return nil, wErr
	}
	return view, nil
}

func loadMiniViewByFSTx(conn *sqlite3.Conn, dev, ino int64) (*repo.RepositoryCurrentView, *repo.RepositoryInstance, error) {
	view := repo.NewRepositoryCurrentView()
	rStmt, _, err := conn.Prepare(repoViewSelectSQL + ` AND r.common_dir_dev = ? AND r.common_dir_ino = ? ORDER BY r.repository_id ASC LIMIT 1`)
	if err != nil {
		return nil, nil, err
	}
	rStmt.BindInt64(1, dev)
	rStmt.BindInt64(2, ino)
	var existing *repo.RepositoryInstance
	if rStmt.Step() {
		inst := scanRepoViewRow(rStmt)
		view.Repositories[inst.RepositoryID] = inst
		existing = &inst
	}
	rErr := rStmt.Err()
	_ = rStmt.Close()
	if rErr != nil || existing == nil {
		return view, existing, rErr
	}

	wStmt, _, err := conn.Prepare(`
		SELECT worktree_id, worktree_revision, repository_id, kind, lifecycle,
		       current_path, recorded_at_us, payload_json
		FROM worktrees WHERE repository_id = ? AND is_current = 1 ORDER BY worktree_id ASC
	`)
	if err != nil {
		return nil, nil, err
	}
	wStmt.BindText(1, existing.RepositoryID.String())
	for wStmt.Step() {
		wt := scanWorktreeViewRow(wStmt)
		view.Worktrees[wt.WorktreeInstanceID] = wt
	}
	wErr := wStmt.Err()
	_ = wStmt.Close()
	return view, existing, wErr
}

// persistDiscoveryResolutionTx atomically resolves and upserts the probed repository
// and its worktrees inside a single SQLite write tx keyed by (common_dir_dev, common_dir_ino).
func persistDiscoveryResolutionTx(tx *store.Tx, disc *workspaceDiscoveryResult) (*repo.RepositoryCurrentView, error) {
	if disc == nil {
		return nil, nil
	}
	if disc.RepositoryID != nil && *disc.RepositoryID != "" {
		purged, err := tx.IsRepositoryPurged(*disc.RepositoryID)
		if err != nil {
			return nil, err
		}
		if purged {
			return nil, ErrUnavailable
		}
	}
	ev := disc.ProbeEvidence
	if ev == nil {
		return nil, nil
	}
	if ev.UnavailableReason != nil || ev.WorktreeRoot == nil || ev.CommonDir == nil ||
		ev.GitDir == nil || ev.CommonDirFilesystem == nil || !ev.ObjectFormat.Valid() {
		disc.Kind, disc.RepositoryID, disc.WorktreeID, disc.SnapshotID, disc.ProbeEvidence = WorkspaceResolutionUnavailable, nil, nil, nil, nil
		return nil, nil
	}

	fs := *ev.CommonDirFilesystem
	miniView, existing, err := loadMiniViewByFSTx(tx.Conn(), int64(fs.Device), int64(fs.Inode))
	if err != nil {
		return nil, err
	}
	if existing != nil && !repo.RepositoryReadGate(*existing, false) {
		disc.Kind = WorkspaceResolutionRepository
		disc.RepositoryID = strPtr(existing.RepositoryID.String())
		disc.WorktreeID, disc.SnapshotID, disc.Untrusted, disc.ProbeEvidence = nil, nil, true, nil
		return nil, nil
	}

	res, err := repo.ResolveRepository(repo.RepositoryResolveInput{View: miniView, Evidence: ev})
	if err != nil {
		return nil, err
	}
	if res.Kind == repo.ResolutionUnavailable || res.Kind == repo.ResolutionAmbiguous {
		if res.Kind == repo.ResolutionAmbiguous {
			disc.Kind = WorkspaceResolutionAmbiguous
		} else {
			disc.Kind = WorkspaceResolutionUnavailable
		}
		disc.RepositoryID, disc.WorktreeID, disc.SnapshotID, disc.ProbeEvidence = nil, nil, nil, nil
		return nil, nil
	}

	for _, r := range res.Repositories {
		if err := upsertRepoRowTx(tx, r); err != nil {
			return nil, err
		}
		miniView.Repositories[r.RepositoryID] = r
	}
	for _, wt := range res.Worktrees {
		if err := upsertWorktreeRowTx(tx, wt); err != nil {
			return nil, err
		}
		miniView.Worktrees[wt.WorktreeInstanceID] = wt
	}

	var repoID string
	if len(res.Repositories) > 0 {
		repoID = res.Repositories[0].RepositoryID.String()
	} else if existing != nil {
		repoID = existing.RepositoryID.String()
	}
	var wtID string
	for _, wt := range miniView.Worktrees {
		if wt.Lifecycle.IsTerminal() || wt.RepositoryInstanceID.String() != repoID {
			continue
		}
		if wt.ActiveGitDir() == *ev.GitDir || (wt.CurrentPath != nil && *wt.CurrentPath == *ev.WorktreeRoot) {
			wtID = wt.WorktreeInstanceID.String()
			break
		}
	}

	disc.Kind = WorkspaceResolutionRepository
	disc.RepositoryID = strPtr(repoID)
	if wtID != "" {
		disc.WorktreeID = strPtr(wtID)
	}
	disc.SnapshotID = nil
	return loadRepositoryCurrentView(tx.Conn())
}

func upsertRepoRowTx(tx *store.Tx, r repo.RepositoryInstance) error {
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
	return tx.UpsertRepository(store.Repository{
		RepositoryID:        r.RepositoryID.String(),
		RepositoryRevision:  int64(r.RepositoryRevision),
		PredecessorRevision: pred,
		DerivedFrom:         derived,
		ObjectFormat:        string(r.ObjectFormat),
		CommonDirDev:        dev,
		CommonDirIno:        ino,
		CurrentPath:         r.CurrentPath,
		UserDisabled:        r.UserDisabled,
		TrustRevoked:        r.CapabilityState != nil && r.CapabilityState.TrustRevoked,
		RecordedAtUS:        r.RecordedAtUs,
		UpdatedSeq:          tx.Seq(),
		PayloadJSON:         string(payloadBytes),
	})
}

func upsertWorktreeRowTx(tx *store.Tx, wt repo.WorktreeInstance) error {
	payloadBytes, err := json.Marshal(wt)
	if err != nil {
		return err
	}
	var recFrom *string
	if wt.RecreatedFromWorktreeInstanceID != nil {
		s := wt.RecreatedFromWorktreeInstanceID.String()
		recFrom = &s
	}
	return tx.UpsertWorktree(store.Worktree{
		WorktreeID:              wt.WorktreeInstanceID.String(),
		WorktreeRevision:        int64(wt.WorktreeRevision),
		IsCurrent:               true,
		RepositoryID:            wt.RepositoryInstanceID.String(),
		Kind:                    string(wt.Kind),
		Lifecycle:               string(wt.Lifecycle),
		CurrentPath:             wt.CurrentPath,
		RecreatedFromWorktreeID: recFrom,
		RecordedAtUS:            wt.RecordedAtUs,
		UpdatedSeq:              tx.Seq(),
		PayloadJSON:             string(payloadBytes),
	})
}

type storeGateAdapter struct {
	store *store.Store
}

func (a storeGateAdapter) LoadRepositoryGateState(
	ctx context.Context, ids []model.RepositoryID,
) (map[model.RepositoryID]repo.RepositoryGateState, error) {
	out := make(map[model.RepositoryID]repo.RepositoryGateState, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	rawIDs := make([]string, len(ids))
	for i, id := range ids {
		rawIDs[i] = id.String()
	}
	err := a.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		states, err := store.GetRepositoryGateStates(rx, rawIDs)
		if err != nil {
			return err
		}
		for _, id := range ids {
			st, ok := states[id.String()]
			if !ok {
				continue
			}
			if st.Repository != nil {
				out[id] = repo.RepositoryGateState{Repository: repoInstanceFromStoreRow(*st.Repository), Purged: st.Purged}
			} else if st.Purged {
				out[id] = repo.RepositoryGateState{Repository: repo.RepositoryInstance{RepositoryID: id}, Purged: true}
			}
		}
		return nil
	})
	return out, err
}

func (a storeGateAdapter) MarkTrustRevoked(ctx context.Context, repoID model.RepositoryID, recordedAtUs int64) error {
	return a.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		_, err := tx.MarkRepositoryTrustRevoked(repoID.String(), recordedAtUs)
		return err
	})
}
