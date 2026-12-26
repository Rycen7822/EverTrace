package store

import (
	"fmt"
	"strings"

	"github.com/ncruces/go-sqlite3"
)

func (r *ReadTx) GetStoreMeta() (*StoreMeta, error) {
	m, err := queryOne(r.conn, `
		SELECT schema_version, store_uuid, seq_counter, object_deletion_generation,
		       scope_purge_generation, last_vitality_sweep_at_us, config_version,
		       effective_config_hash, vector_model, vector_dimension,
		       config_current_json, config_attempt_json
		FROM store_meta WHERE id = 1
	`, func(stmt *sqlite3.Stmt) (StoreMeta, error) {
		var m StoreMeta
		m.SchemaVersion = stmt.ColumnInt64(0)
		m.StoreUUID = stmt.ColumnText(1)
		m.SeqCounter = stmt.ColumnInt64(2)
		m.ObjectDeletionGeneration = stmt.ColumnInt64(3)
		m.ScopePurgeGeneration = stmt.ColumnInt64(4)
		m.LastVitalitySweepAtUS = stmt.ColumnInt64(5)
		m.ConfigVersion = stmt.ColumnInt64(6)
		hashBlob := stmt.ColumnRawBlob(7)
		if len(hashBlob) == 32 {
			copy(m.EffectiveConfigHash[:], hashBlob)
		}
		m.VectorModel = stmt.ColumnText(8)
		m.VectorDimension = stmt.ColumnInt64(9)
		m.ConfigCurrentJSON = scanNullText(stmt, 10)
		m.ConfigAttemptJSON = scanNullText(stmt, 11)
		return m, nil
	})
	if err != nil {
		return nil, err
	}
	return &m, nil
}

func (tx *Tx) UpdateConfigAudit(configVersion int64, effectiveHash [32]byte, currentJSON, attemptJSON *string) error {
	return execSQL(tx.conn, `
		UPDATE store_meta
		SET config_version = ?, effective_config_hash = ?, config_current_json = ?, config_attempt_json = ?
		WHERE id = 1
	`, configVersion, effectiveHash[:], currentJSON, attemptJSON)
}

func (tx *Tx) UpdateLastVitalitySweepAt(nowUS int64) error {
	return execSQL(tx.conn, `UPDATE store_meta SET last_vitality_sweep_at_us = ? WHERE id = 1`, nowUS)
}

func (tx *Tx) UpsertRepository(repo Repository) error {
	if repo.RepositoryID == "" {
		return fmt.Errorf("%w: empty repository_id", ErrInvalidInput)
	}
	seq := repo.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	return execSQL(tx.conn, `
		INSERT INTO repositories (
			repository_id, repository_revision, predecessor_revision, derived_from,
			object_format, common_dir_dev, common_dir_ino, current_path,
			user_disabled, trust_revoked, revalidated_inventory_id,
			recorded_at_us, updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(repository_id) DO UPDATE SET
			repository_revision      = excluded.repository_revision,
			predecessor_revision     = excluded.predecessor_revision,
			derived_from             = excluded.derived_from,
			object_format            = excluded.object_format,
			common_dir_dev           = excluded.common_dir_dev,
			common_dir_ino           = excluded.common_dir_ino,
			current_path             = excluded.current_path,
			user_disabled            = excluded.user_disabled,
			trust_revoked            = excluded.trust_revoked,
			revalidated_inventory_id = excluded.revalidated_inventory_id,
			recorded_at_us           = excluded.recorded_at_us,
			updated_seq              = excluded.updated_seq,
			payload_json             = excluded.payload_json
	`, repo.RepositoryID, repo.RepositoryRevision, repo.PredecessorRevision, repo.DerivedFrom,
		repo.ObjectFormat, repo.CommonDirDev, repo.CommonDirIno, repo.CurrentPath,
		repo.UserDisabled, repo.TrustRevoked, repo.RevalidatedInventoryID,
		repo.RecordedAtUS, seq, repo.PayloadJSON)
}

func (r *ReadTx) GetRepository(repositoryID string) (*Repository, error) {
	repo, err := queryOne(r.conn, `
		SELECT repository_id, repository_revision, predecessor_revision, derived_from,
		       object_format, common_dir_dev, common_dir_ino, current_path,
		       user_disabled, trust_revoked, revalidated_inventory_id,
		       recorded_at_us, updated_seq, payload_json
		FROM repositories WHERE repository_id = ?
	`, func(stmt *sqlite3.Stmt) (Repository, error) { return scanRepository(stmt), nil }, repositoryID)
	if err != nil {
		return nil, err
	}
	return &repo, nil
}

func scanRepository(stmt *sqlite3.Stmt) Repository {
	return Repository{
		RepositoryID:           stmt.ColumnText(0),
		RepositoryRevision:     stmt.ColumnInt64(1),
		PredecessorRevision:    scanNullInt64(stmt, 2),
		DerivedFrom:            scanNullText(stmt, 3),
		ObjectFormat:           stmt.ColumnText(4),
		CommonDirDev:           stmt.ColumnInt64(5),
		CommonDirIno:           stmt.ColumnInt64(6),
		CurrentPath:            stmt.ColumnText(7),
		UserDisabled:           scanBool(stmt, 8),
		TrustRevoked:           scanBool(stmt, 9),
		RevalidatedInventoryID: scanNullText(stmt, 10),
		RecordedAtUS:           stmt.ColumnInt64(11),
		UpdatedSeq:             stmt.ColumnInt64(12),
		PayloadJSON:            stmt.ColumnText(13),
	}
}

func (r *ReadTx) ListRepositories(afterRepositoryID string, limit int) ([]Repository, bool, error) {
	if limit <= 0 {
		limit = 64
	}
	var conds []string
	var args []any
	conds = append(conds, `NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = r.repository_id)`)
	if afterRepositoryID != "" {
		conds = append(conds, `r.repository_id < ?`)
		args = append(args, afterRepositoryID)
	}
	args = append(args, int64(limit+1))
	return queryPage(r.conn, `
		SELECT r.repository_id, r.repository_revision, r.predecessor_revision, r.derived_from,
		       r.object_format, r.common_dir_dev, r.common_dir_ino, r.current_path,
		       r.user_disabled, r.trust_revoked, r.revalidated_inventory_id,
		       r.recorded_at_us, r.updated_seq, r.payload_json
		FROM repositories r
		WHERE `+strings.Join(conds, ` AND `)+`
		ORDER BY r.repository_id DESC
		LIMIT ?
	`, limit, func(stmt *sqlite3.Stmt) (Repository, error) { return scanRepository(stmt), nil }, args...)
}

func (tx *Tx) UpsertWorktree(wt Worktree) error {
	if wt.WorktreeID == "" || wt.RepositoryID == "" {
		return fmt.Errorf("%w: worktree requires worktree_id and repository_id", ErrInvalidInput)
	}
	seq := wt.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	if wt.IsCurrent {
		if err := execSQL(tx.conn, `UPDATE worktrees SET is_current = 0 WHERE worktree_id = ? AND worktree_revision <> ? AND is_current = 1`,
			wt.WorktreeID, wt.WorktreeRevision); err != nil {
			return err
		}
	}
	return execSQL(tx.conn, `
		INSERT INTO worktrees (
			worktree_id, worktree_revision, is_current, repository_id, kind, lifecycle,
			current_path, current_snapshot_id, recreated_from_worktree_id,
			recorded_at_us, updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(worktree_id, worktree_revision) DO UPDATE SET
			is_current                 = excluded.is_current,
			repository_id              = excluded.repository_id,
			kind                       = excluded.kind,
			lifecycle                  = excluded.lifecycle,
			current_path               = excluded.current_path,
			current_snapshot_id        = excluded.current_snapshot_id,
			recreated_from_worktree_id = excluded.recreated_from_worktree_id,
			recorded_at_us             = excluded.recorded_at_us,
			updated_seq                = excluded.updated_seq,
			payload_json               = excluded.payload_json
	`, wt.WorktreeID, wt.WorktreeRevision, wt.IsCurrent, wt.RepositoryID, wt.Kind, wt.Lifecycle,
		wt.CurrentPath, wt.CurrentSnapshotID, wt.RecreatedFromWorktreeID,
		wt.RecordedAtUS, seq, wt.PayloadJSON)
}

func (r *ReadTx) GetCurrentWorktree(worktreeID string) (*Worktree, error) {
	wt, err := queryOne(r.conn, `
		SELECT worktree_id, worktree_revision, is_current, repository_id, kind, lifecycle,
		       current_path, current_snapshot_id, recreated_from_worktree_id,
		       recorded_at_us, updated_seq, payload_json
		FROM worktrees WHERE worktree_id = ? AND is_current = 1
	`, func(stmt *sqlite3.Stmt) (Worktree, error) { return scanWorktree(stmt), nil }, worktreeID)
	if err != nil {
		return nil, err
	}
	return &wt, nil
}

func scanWorktree(stmt *sqlite3.Stmt) Worktree {
	return Worktree{
		WorktreeID:              stmt.ColumnText(0),
		WorktreeRevision:        stmt.ColumnInt64(1),
		IsCurrent:               scanBool(stmt, 2),
		RepositoryID:            stmt.ColumnText(3),
		Kind:                    stmt.ColumnText(4),
		Lifecycle:               stmt.ColumnText(5),
		CurrentPath:             scanNullText(stmt, 6),
		CurrentSnapshotID:       scanNullText(stmt, 7),
		RecreatedFromWorktreeID: scanNullText(stmt, 8),
		RecordedAtUS:            stmt.ColumnInt64(9),
		UpdatedSeq:              stmt.ColumnInt64(10),
		PayloadJSON:             stmt.ColumnText(11),
	}
}

func (r *ReadTx) ListWorktrees(repositoryID, afterWorktreeID string, limit int) ([]Worktree, bool, error) {
	if limit <= 0 {
		limit = 64
	}
	conds := []string{`w.is_current = 1`, `NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = w.repository_id)`}
	var args []any
	if repositoryID != "" {
		conds = append(conds, `w.repository_id = ?`)
		args = append(args, repositoryID)
	}
	if afterWorktreeID != "" {
		conds = append(conds, `w.worktree_id < ?`)
		args = append(args, afterWorktreeID)
	}
	args = append(args, int64(limit+1))
	return queryPage(r.conn, `
		SELECT w.worktree_id, w.worktree_revision, w.is_current, w.repository_id, w.kind, w.lifecycle,
		       w.current_path, w.current_snapshot_id, w.recreated_from_worktree_id,
		       w.recorded_at_us, w.updated_seq, w.payload_json
		FROM worktrees w
		WHERE `+strings.Join(conds, ` AND `)+`
		ORDER BY w.worktree_id DESC
		LIMIT ?
	`, limit, func(stmt *sqlite3.Stmt) (Worktree, error) { return scanWorktree(stmt), nil }, args...)
}

func (tx *Tx) UpsertWorktreeSnapshot(snap WorktreeSnapshot) error {
	seq := snap.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	return execSQL(tx.conn, `
		INSERT INTO worktree_snapshots (
			worktree_snapshot_id, worktree_id, repository_id, branch_ref, head_oid,
			capture_status, recorded_at_us, updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(worktree_snapshot_id) DO UPDATE SET
			branch_ref     = excluded.branch_ref,
			head_oid       = excluded.head_oid,
			capture_status = excluded.capture_status,
			recorded_at_us = excluded.recorded_at_us,
			updated_seq    = excluded.updated_seq,
			payload_json   = excluded.payload_json
	`, snap.WorktreeSnapshotID, snap.WorktreeID, snap.RepositoryID, snap.BranchRef, snap.HeadOID,
		snap.CaptureStatus, snap.RecordedAtUS, seq, snap.PayloadJSON)
}

func (tx *Tx) UpsertWorktreeTransition(tr WorktreeTransition) error {
	seq := tr.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	if tr.IsCurrent {
		if err := execSQL(tx.conn,
			`UPDATE worktree_transitions SET is_current = 0 WHERE worktree_transition_id = ? AND transition_revision <> ? AND is_current = 1`,
			tr.WorktreeTransitionID, tr.TransitionRevision); err != nil {
			return err
		}
	}
	return execSQL(tx.conn, `
		INSERT INTO worktree_transitions (
			worktree_transition_id, transition_revision, is_current,
			from_worktree_id, to_worktree_id, from_snapshot_id, to_snapshot_id,
			kind, lineage_assessment, source_watermark, actionable, updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(worktree_transition_id, transition_revision) DO UPDATE SET
			is_current         = excluded.is_current,
			from_snapshot_id   = excluded.from_snapshot_id,
			to_snapshot_id     = excluded.to_snapshot_id,
			lineage_assessment = excluded.lineage_assessment,
			source_watermark   = excluded.source_watermark,
			actionable         = excluded.actionable,
			updated_seq        = excluded.updated_seq,
			payload_json       = excluded.payload_json
	`, tr.WorktreeTransitionID, tr.TransitionRevision, tr.IsCurrent,
		tr.FromWorktreeID, tr.ToWorktreeID, tr.FromSnapshotID, tr.ToSnapshotID,
		tr.Kind, tr.LineageAssessment, tr.SourceWatermark, tr.Actionable, seq, tr.PayloadJSON)
}

func (tx *Tx) UpsertCapabilityInventory(inv CapabilityInventory) error {
	seq := inv.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	return execSQL(tx.conn, `
		INSERT INTO capability_inventories (
			job_id, repository_id, worktree_id, cwd, repository_revision,
			snapshot_cas_ref, recorded_at_us, updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(job_id) DO UPDATE SET
			repository_revision = excluded.repository_revision,
			snapshot_cas_ref    = excluded.snapshot_cas_ref,
			recorded_at_us      = excluded.recorded_at_us,
			updated_seq         = excluded.updated_seq,
			payload_json        = excluded.payload_json
	`, inv.JobID, inv.RepositoryID, inv.WorktreeID, inv.Cwd, inv.RepositoryRevision,
		inv.SnapshotCasRef, inv.RecordedAtUS, seq, inv.PayloadJSON)
}

func scanCapabilityInventory(stmt *sqlite3.Stmt) CapabilityInventory {
	return CapabilityInventory{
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
}

func (r *ReadTx) ListCapabilityInventories(repositoryID, worktreeID, cwd string, limit int) ([]CapabilityInventory, error) {
	if limit <= 0 {
		limit = 8
	}
	conds := []string{`NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = ci.repository_id)`}
	var args []any
	if repositoryID != "" {
		conds = append(conds, `ci.repository_id = ?`)
		args = append(args, repositoryID)
	}
	if worktreeID != "" {
		conds = append(conds, `ci.worktree_id = ?`)
		args = append(args, worktreeID)
	}
	if cwd != "" {
		conds = append(conds, `ci.cwd = ?`)
		args = append(args, cwd)
	}
	args = append(args, int64(limit))
	return queryAll(r.conn, `
		SELECT ci.job_id, ci.repository_id, ci.worktree_id, ci.cwd, ci.repository_revision,
		       ci.snapshot_cas_ref, ci.recorded_at_us, ci.updated_seq, ci.payload_json
		FROM capability_inventories ci
		WHERE `+strings.Join(conds, ` AND `)+`
		ORDER BY ci.recorded_at_us DESC, ci.job_id DESC
		LIMIT ?
	`, func(stmt *sqlite3.Stmt) (CapabilityInventory, error) {
		return scanCapabilityInventory(stmt), nil
	}, args...)
}
