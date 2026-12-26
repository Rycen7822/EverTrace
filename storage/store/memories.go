package store

import (
	"fmt"

	"evertrace/storage/sqlite"
	"github.com/ncruces/go-sqlite3"
)

const atomSelectCols = `revision_id, atom_id, is_current, parent_revision_id, kind, scope_kind,
       repository_id, worktree_id, task_id, lifecycle_status, epistemic_status,
       authority, support_state, subject, predicate, text,
       created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json`

func (tx *Tx) UpsertSemanticDigest(d SemanticDigest) error {
	if d.SemanticDigestID == "" {
		return fmt.Errorf("%w: semantic_digest requires semantic_digest_id", ErrInvalidInput)
	}
	seq := d.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	return execSQL(tx.conn, `
		INSERT INTO semantic_digests (
			semantic_digest_id, episode_id, source_instance_id, status, trigger_kind,
			from_watermark, to_watermark, repository_id, worktree_id, task_id,
			created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(semantic_digest_id) DO UPDATE SET
			episode_id         = excluded.episode_id,
			source_instance_id = excluded.source_instance_id,
			status             = excluded.status,
			trigger_kind       = excluded.trigger_kind,
			from_watermark     = excluded.from_watermark,
			to_watermark       = excluded.to_watermark,
			repository_id      = excluded.repository_id,
			worktree_id        = excluded.worktree_id,
			task_id            = excluded.task_id,
			occurred_at_us     = excluded.occurred_at_us,
			ingested_at_us     = excluded.ingested_at_us,
			updated_seq        = excluded.updated_seq,
			payload_json       = excluded.payload_json
	`, d.SemanticDigestID, d.EpisodeID, d.SourceInstanceID, d.Status, d.TriggerKind,
		d.FromWatermark, d.ToWatermark, d.RepositoryID, d.WorktreeID, d.TaskID,
		d.CreatedAtUS, d.OccurredAtUS, d.IngestedAtUS, seq, d.PayloadJSON)
}

func scanSemanticDigest(stmt *sqlite3.Stmt) SemanticDigest {
	return SemanticDigest{
		SemanticDigestID: stmt.ColumnText(0),
		EpisodeID:        sqlite.ScanNullText(stmt, 1),
		SourceInstanceID: sqlite.ScanNullText(stmt, 2),
		Status:           stmt.ColumnText(3),
		TriggerKind:      stmt.ColumnText(4),
		FromWatermark:    stmt.ColumnInt64(5),
		ToWatermark:      stmt.ColumnInt64(6),
		RepositoryID:     sqlite.ScanNullText(stmt, 7),
		WorktreeID:       sqlite.ScanNullText(stmt, 8),
		TaskID:           sqlite.ScanNullText(stmt, 9),
		CreatedAtUS:      stmt.ColumnInt64(10),
		OccurredAtUS:     stmt.ColumnInt64(11),
		IngestedAtUS:     stmt.ColumnInt64(12),
		UpdatedSeq:       stmt.ColumnInt64(13),
		PayloadJSON:      stmt.ColumnText(14),
	}
}

func (tx *Tx) UpsertDerivationRun(run DerivationRun) error {
	if run.DerivationRunID == "" {
		return fmt.Errorf("%w: derivation_run requires derivation_run_id", ErrInvalidInput)
	}
	seq := run.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	return execSQL(tx.conn, `
		INSERT INTO derivation_runs (
			derivation_run_id, episode_id, episode_revision_id, to_watermark, status,
			fingerprint, created_at_us, updated_seq, usage_json, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(derivation_run_id) DO UPDATE SET
			status       = excluded.status,
			fingerprint  = excluded.fingerprint,
			updated_seq  = excluded.updated_seq,
			usage_json   = excluded.usage_json,
			payload_json = excluded.payload_json
	`, run.DerivationRunID, run.EpisodeID, run.EpisodeRevisionID, run.ToWatermark, run.Status,
		run.Fingerprint, run.CreatedAtUS, seq, run.UsageJSON, run.PayloadJSON)
}

func (tx *Tx) UpsertAtom(a Atom) error {
	if a.RevisionID == "" || a.AtomID == "" {
		return fmt.Errorf("%w: atom requires revision_id and atom_id", ErrInvalidInput)
	}
	seq := a.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	var prevVit *MemoryVitality
	if a.IsCurrent {
		if v, err := tx.GetMemoryVitality("atom", a.AtomID); err == nil {
			prevVit = v
		}
		if err := demoteCurrent(tx.conn, "atoms", "atom_id", "revision_id", a.AtomID, a.RevisionID); err != nil {
			return err
		}
	}
	if err := execSQL(tx.conn, `
		INSERT INTO atoms (`+atomSelectCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(revision_id) DO UPDATE SET
			is_current       = excluded.is_current,
			lifecycle_status = excluded.lifecycle_status,
			epistemic_status = excluded.epistemic_status,
			authority        = excluded.authority,
			support_state    = excluded.support_state,
			subject          = excluded.subject,
			predicate        = excluded.predicate,
			text             = excluded.text,
			occurred_at_us   = excluded.occurred_at_us,
			ingested_at_us   = excluded.ingested_at_us,
			updated_seq      = excluded.updated_seq,
			payload_json     = excluded.payload_json
	`, a.RevisionID, a.AtomID, a.IsCurrent, a.ParentRevisionID, a.Kind, a.ScopeKind,
		a.RepositoryID, a.WorktreeID, a.TaskID, a.LifecycleStatus, a.EpistemicStatus,
		a.Authority, a.SupportState, a.Subject, a.Predicate, a.Text,
		a.CreatedAtUS, a.OccurredAtUS, a.IngestedAtUS, seq, a.PayloadJSON); err != nil {
		return err
	}
	if prevVit != nil {
		return tx.UpsertMemoryVitality(*prevVit)
	}
	return nil
}

func (r *ReadTx) GetCurrentAtom(atomID string) (*Atom, error) {
	a, err := queryOne(r.conn,
		`SELECT `+atomSelectCols+` FROM atoms WHERE atom_id = ? AND is_current = 1`,
		func(stmt *sqlite3.Stmt) (Atom, error) { return scanAtom(stmt), nil }, atomID)
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func scanAtom(stmt *sqlite3.Stmt) Atom {
	return Atom{
		RevisionID:       stmt.ColumnText(0),
		AtomID:           stmt.ColumnText(1),
		IsCurrent:        sqlite.ScanBool(stmt, 2),
		ParentRevisionID: sqlite.ScanNullText(stmt, 3),
		Kind:             stmt.ColumnText(4),
		ScopeKind:        stmt.ColumnText(5),
		RepositoryID:     sqlite.ScanNullText(stmt, 6),
		WorktreeID:       sqlite.ScanNullText(stmt, 7),
		TaskID:           sqlite.ScanNullText(stmt, 8),
		LifecycleStatus:  stmt.ColumnText(9),
		EpistemicStatus:  stmt.ColumnText(10),
		Authority:        stmt.ColumnText(11),
		SupportState:     sqlite.ScanNullText(stmt, 12),
		Subject:          stmt.ColumnText(13),
		Predicate:        stmt.ColumnText(14),
		Text:             stmt.ColumnText(15),
		CreatedAtUS:      stmt.ColumnInt64(16),
		OccurredAtUS:     stmt.ColumnInt64(17),
		IngestedAtUS:     stmt.ColumnInt64(18),
		UpdatedSeq:       stmt.ColumnInt64(19),
		PayloadJSON:      stmt.ColumnText(20),
	}
}
