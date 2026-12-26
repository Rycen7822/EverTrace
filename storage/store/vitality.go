package store

import (
	"errors"
	"fmt"

	"evertrace/storage/sqlite"
	"github.com/ncruces/go-sqlite3"
)

const (
	MaxJobsReplyBytes = 256 * 1024
	MaxNegativePairs  = 4096
)

func vitalityTableForKind(kind string) (table, idCol string, err error) {
	switch kind {
	case "atom":
		return "atoms", "atom_id", nil
	case "procedure":
		return "procedures", "procedure_id", nil
	default:
		return "", "", fmt.Errorf("%w: unsupported vitality object_kind %q", ErrInvalidInput, kind)
	}
}

func (tx *Tx) UpsertMemoryVitality(v MemoryVitality) error {
	if v.ObjectID == "" {
		return fmt.Errorf("%w: memory_vitality requires object_kind and object_id", ErrInvalidInput)
	}
	tbl, idCol, err := vitalityTableForKind(v.ObjectKind)
	if err != nil {
		return err
	}
	if v.State == "" {
		v.State = "active"
	}
	if v.UpdatedAtUS == 0 {
		v.UpdatedAtUS = 1
	}
	return execSQL(tx.conn, `
		UPDATE `+tbl+` SET
			vitality_state          = ?,
			last_strong_use_at_us   = ?,
			strong_use_count        = ?,
			last_weak_hit_at_us     = ?,
			weak_streak             = ?,
			last_corroborated_at_us = ?,
			manual_wake_at_us       = ?,
			dormant_at_us           = ?,
			dormant_reason          = ?,
			fade_multiplier_bps     = ?,
			vitality_updated_at_us  = ?
		WHERE `+idCol+` = ? AND is_current = 1
	`, v.State, v.LastStrongUseAtUS, v.StrongUseCount,
		v.LastWeakHitAtUS, v.WeakStreak, v.LastCorroboratedAtUS, v.ManualWakeAtUS,
		v.DormantAtUS, v.DormantReason, v.FadeMultiplierBPS, v.UpdatedAtUS, v.ObjectID)
}

func (tx *Tx) ResetMemoryVitality(objectKind, objectID string) error {
	tbl, idCol, err := vitalityTableForKind(objectKind)
	if err != nil {
		return err
	}
	return execSQL(tx.conn, `
		UPDATE `+tbl+` SET
			vitality_state = 'active', last_strong_use_at_us = 0, strong_use_count = 0,
			last_weak_hit_at_us = 0, weak_streak = 0, last_corroborated_at_us = 0,
			manual_wake_at_us = 0, dormant_at_us = NULL, dormant_reason = NULL,
			fade_multiplier_bps = 10000, vitality_updated_at_us = 0
		WHERE `+idCol+` = ?
	`, objectID)
}

func (r *ReadTx) GetMemoryVitality(objectKind, objectID string) (*MemoryVitality, error) {
	tbl, idCol, err := vitalityTableForKind(objectKind)
	if err != nil {
		return nil, err
	}
	v, err := queryOne(r.conn, `
		SELECT ?, `+idCol+`, vitality_state, last_strong_use_at_us, strong_use_count,
		       last_weak_hit_at_us, weak_streak, last_corroborated_at_us, manual_wake_at_us,
		       dormant_at_us, dormant_reason, fade_multiplier_bps, vitality_updated_at_us
		FROM `+tbl+` WHERE `+idCol+` = ? AND is_current = 1 AND vitality_updated_at_us > 0
	`, func(stmt *sqlite3.Stmt) (MemoryVitality, error) { return ScanMemoryVitality(stmt), nil }, objectKind, objectID)
	if err != nil {
		return nil, err
	}
	return &v, nil
}

func (r *ReadTx) ListAllMemoryVitality() ([]MemoryVitality, error) {
	return queryAll(r.conn, `
		SELECT 'atom', atom_id, vitality_state, last_strong_use_at_us, strong_use_count,
		       last_weak_hit_at_us, weak_streak, last_corroborated_at_us, manual_wake_at_us,
		       dormant_at_us, dormant_reason, fade_multiplier_bps, vitality_updated_at_us
		FROM atoms WHERE is_current = 1 AND vitality_updated_at_us > 0
		UNION ALL
		SELECT 'procedure', procedure_id, vitality_state, last_strong_use_at_us, strong_use_count,
		       last_weak_hit_at_us, weak_streak, last_corroborated_at_us, manual_wake_at_us,
		       dormant_at_us, dormant_reason, fade_multiplier_bps, vitality_updated_at_us
		FROM procedures WHERE is_current = 1 AND vitality_updated_at_us > 0
	`, func(stmt *sqlite3.Stmt) (MemoryVitality, error) { return ScanMemoryVitality(stmt), nil })
}

func ScanMemoryVitality(stmt *sqlite3.Stmt) MemoryVitality {
	return MemoryVitality{
		ObjectKind:           stmt.ColumnText(0),
		ObjectID:             stmt.ColumnText(1),
		State:                stmt.ColumnText(2),
		LastStrongUseAtUS:    stmt.ColumnInt64(3),
		StrongUseCount:       stmt.ColumnInt64(4),
		LastWeakHitAtUS:      stmt.ColumnInt64(5),
		WeakStreak:           stmt.ColumnInt64(6),
		LastCorroboratedAtUS: stmt.ColumnInt64(7),
		ManualWakeAtUS:       stmt.ColumnInt64(8),
		DormantAtUS:          sqlite.ScanNullInt64(stmt, 9),
		DormantReason:        sqlite.ScanNullText(stmt, 10),
		FadeMultiplierBPS:    stmt.ColumnInt64(11),
		UpdatedAtUS:          stmt.ColumnInt64(12),
	}
}

func (tx *Tx) RecordStrongUse(objectKind, objectID string, nowUS int64, incrementCount, manualWake bool) (*MemoryVitality, error) {
	cur, err := tx.GetMemoryVitality(objectKind, objectID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	if cur == nil {
		cur = &MemoryVitality{
			ObjectKind:        objectKind,
			ObjectID:          objectID,
			State:             "active",
			FadeMultiplierBPS: 10000,
		}
	}
	cur.State = "active"
	cur.WeakStreak = 0
	cur.FadeMultiplierBPS = 10000
	cur.DormantAtUS = nil
	cur.DormantReason = nil
	if incrementCount {
		cur.StrongUseCount++
	}
	if nowUS > cur.LastStrongUseAtUS {
		cur.LastStrongUseAtUS = nowUS
	}
	if manualWake {
		cur.ManualWakeAtUS = nowUS
	}
	cur.UpdatedAtUS = nowUS
	if err := tx.UpsertMemoryVitality(*cur); err != nil {
		return nil, err
	}
	return cur, nil
}

func (tx *Tx) RecordProposalAudit(proposalID, proposalRevisionID string, deltaIgnore, deltaRecurrence int64, nowUS int64) (*ProposalAudit, error) {
	if proposalID == "" || proposalRevisionID == "" {
		return nil, fmt.Errorf("%w: proposal_audit requires proposal_id and proposal_revision_id", ErrInvalidInput)
	}
	cur, err := tx.GetProposalAudit(proposalID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	if cur == nil {
		cur = &ProposalAudit{
			ProposalID:         proposalID,
			ProposalRevisionID: proposalRevisionID,
		}
	} else if cur.ProposalRevisionID != proposalRevisionID {
		cur.ProposalRevisionID = proposalRevisionID
		cur.DeepDreamIgnoreCount = 0
	}
	cur.DeepDreamIgnoreCount += deltaIgnore
	if cur.DeepDreamIgnoreCount < 0 {
		cur.DeepDreamIgnoreCount = 0
	}
	if deltaRecurrence > 0 {
		cur.RecurrenceCount += deltaRecurrence
		cur.LastRecurredAtUS = nowUS
	}
	cur.UpdatedAtUS = nowUS

	if err := tx.UpsertProposalAudit(*cur); err != nil {
		return nil, err
	}
	return cur, nil
}

func (tx *Tx) UpsertProposalAudit(a ProposalAudit) error {
	if a.ProposalID == "" || a.ProposalRevisionID == "" {
		return fmt.Errorf("%w: proposal_audit requires proposal_id and proposal_revision_id", ErrInvalidInput)
	}
	if a.UpdatedAtUS == 0 {
		a.UpdatedAtUS = 1
	}
	return execSQL(tx.conn, `
		UPDATE proposals SET
			deep_dream_ignore_count = ?,
			recurrence_count        = ?,
			last_recurred_at_us     = ?,
			audit_updated_at_us     = ?
		WHERE proposal_revision_id = ? OR (proposal_id = ? AND is_current = 1)
	`, a.DeepDreamIgnoreCount, a.RecurrenceCount, a.LastRecurredAtUS, a.UpdatedAtUS,
		a.ProposalRevisionID, a.ProposalID)
}

func (tx *Tx) ResetProposalAudit(proposalID string) error {
	return execSQL(tx.conn, `
		UPDATE proposals SET
			deep_dream_ignore_count = 0, recurrence_count = 0,
			last_recurred_at_us = 0, audit_updated_at_us = 0
		WHERE proposal_id = ?
	`, proposalID)
}

func (r *ReadTx) GetProposalAudit(proposalID string) (*ProposalAudit, error) {
	pa, err := queryOne(r.conn, `
		SELECT proposal_id, proposal_revision_id, deep_dream_ignore_count,
		       recurrence_count, last_recurred_at_us, audit_updated_at_us
		FROM proposals WHERE proposal_id = ? AND is_current = 1 AND audit_updated_at_us > 0
	`, func(stmt *sqlite3.Stmt) (ProposalAudit, error) { return ScanProposalAudit(stmt), nil }, proposalID)
	if err != nil {
		return nil, err
	}
	return &pa, nil
}

func (r *ReadTx) ListAllProposalAudits() ([]ProposalAudit, error) {
	return queryAll(r.conn, `
		SELECT proposal_id, proposal_revision_id, deep_dream_ignore_count,
		       recurrence_count, last_recurred_at_us, audit_updated_at_us
		FROM proposals WHERE is_current = 1 AND audit_updated_at_us > 0
	`, func(stmt *sqlite3.Stmt) (ProposalAudit, error) { return ScanProposalAudit(stmt), nil })
}

func ScanProposalAudit(stmt *sqlite3.Stmt) ProposalAudit {
	return ProposalAudit{
		ProposalID:           stmt.ColumnText(0),
		ProposalRevisionID:   stmt.ColumnText(1),
		DeepDreamIgnoreCount: stmt.ColumnInt64(2),
		RecurrenceCount:      stmt.ColumnInt64(3),
		LastRecurredAtUS:     stmt.ColumnInt64(4),
		UpdatedAtUS:          stmt.ColumnInt64(5),
	}
}

func CanonicalNegativePairKey(scopeKind, idA, idB string) (key, leftID, rightID string, swapped bool) {
	if idA <= idB {
		return "v1:" + scopeKind + ":" + idA + ":" + idB, idA, idB, false
	}
	return "v1:" + scopeKind + ":" + idB + ":" + idA, idB, idA, true
}

func (tx *Tx) UpsertNegativePair(scopeKind, idA, revA, idB, revB string, nowUS int64) error {
	if scopeKind == "" || idA == "" || idB == "" || revA == "" || revB == "" {
		return fmt.Errorf("%w: negative pair requires scope, ids, and revisions", ErrInvalidInput)
	}
	key, leftID, rightID, swapped := CanonicalNegativePairKey(scopeKind, idA, idB)
	leftRev, rightRev := revA, revB
	if swapped {
		leftRev, rightRev = revB, revA
	}
	if err := execSQL(tx.conn, `
		INSERT INTO deep_dream_negative_pairs (pair_key, left_id, left_rev, right_id, right_rev, updated_at_us)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(pair_key) DO UPDATE SET
			left_rev      = excluded.left_rev,
			right_rev     = excluded.right_rev,
			updated_at_us = excluded.updated_at_us
	`, key, leftID, leftRev, rightID, rightRev, nowUS); err != nil {
		return err
	}
	count, err := querySingleInt64(tx.conn, `SELECT COUNT(*) FROM deep_dream_negative_pairs`)
	if err != nil {
		return err
	}
	if count > MaxNegativePairs {
		if err := execSQL(tx.conn, `
			DELETE FROM deep_dream_negative_pairs
			WHERE pair_key IN (
				SELECT pair_key FROM deep_dream_negative_pairs
				ORDER BY updated_at_us ASC, pair_key ASC
				LIMIT ?
			)
		`, count-MaxNegativePairs); err != nil {
			return err
		}
	}
	return nil
}

func (r *ReadTx) HasMatchingNegativePair(scopeKind, idA, revA, idB, revB string) (bool, error) {
	key, _, _, swapped := CanonicalNegativePairKey(scopeKind, idA, idB)
	wantLeftRev, wantRightRev := revA, revB
	if swapped {
		wantLeftRev, wantRightRev = revB, revA
	}
	matched, err := queryOne(r.conn, `SELECT left_rev, right_rev FROM deep_dream_negative_pairs WHERE pair_key = ?`,
		func(stmt *sqlite3.Stmt) (bool, error) {
			return stmt.ColumnText(0) == wantLeftRev && stmt.ColumnText(1) == wantRightRev, nil
		}, key)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return matched, err
}
