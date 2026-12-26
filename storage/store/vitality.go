package store

import (
	"fmt"

	"github.com/ncruces/go-sqlite3"
)

const (
	MaxJobsReplyBytes = 256 * 1024
	MaxNegativePairs  = 4096
)

func (tx *Tx) UpsertMemoryVitality(v MemoryVitality) error {
	if v.ObjectKind == "" || v.ObjectID == "" {
		return fmt.Errorf("%w: memory_vitality requires object_kind and object_id", ErrInvalidInput)
	}
	if v.State == "" {
		v.State = "active"
	}
	return execSQL(tx.conn, `
		INSERT INTO memory_vitality (
			object_kind, object_id, state, last_strong_use_at_us, strong_use_count,
			last_weak_hit_at_us, weak_streak, last_corroborated_at_us, manual_wake_at_us,
			dormant_at_us, dormant_reason, fade_multiplier_bps, updated_at_us
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(object_kind, object_id) DO UPDATE SET
			state                   = excluded.state,
			last_strong_use_at_us   = excluded.last_strong_use_at_us,
			strong_use_count        = excluded.strong_use_count,
			last_weak_hit_at_us     = excluded.last_weak_hit_at_us,
			weak_streak             = excluded.weak_streak,
			last_corroborated_at_us = excluded.last_corroborated_at_us,
			manual_wake_at_us       = excluded.manual_wake_at_us,
			dormant_at_us           = excluded.dormant_at_us,
			dormant_reason          = excluded.dormant_reason,
			fade_multiplier_bps     = excluded.fade_multiplier_bps,
			updated_at_us           = excluded.updated_at_us
	`, v.ObjectKind, v.ObjectID, v.State, v.LastStrongUseAtUS, v.StrongUseCount,
		v.LastWeakHitAtUS, v.WeakStreak, v.LastCorroboratedAtUS, v.ManualWakeAtUS,
		v.DormantAtUS, v.DormantReason, v.FadeMultiplierBPS, v.UpdatedAtUS)
}

func (r *ReadTx) GetMemoryVitality(objectKind, objectID string) (*MemoryVitality, error) {
	v, err := queryOne(r.conn, `
		SELECT object_kind, object_id, state, last_strong_use_at_us, strong_use_count,
		       last_weak_hit_at_us, weak_streak, last_corroborated_at_us, manual_wake_at_us,
		       dormant_at_us, dormant_reason, fade_multiplier_bps, updated_at_us
		FROM memory_vitality WHERE object_kind = ? AND object_id = ?
	`, func(stmt *sqlite3.Stmt) (MemoryVitality, error) { return ScanMemoryVitality(stmt), nil }, objectKind, objectID)
	if err != nil {
		return nil, err
	}
	return &v, nil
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
		DormantAtUS:          scanNullInt64(stmt, 9),
		DormantReason:        scanNullText(stmt, 10),
		FadeMultiplierBPS:    stmt.ColumnInt64(11),
		UpdatedAtUS:          stmt.ColumnInt64(12),
	}
}

func (tx *Tx) RecordWeakHit(objectKind, objectID string, nowUS, maxStreak int64) (*MemoryVitality, error) {
	if maxStreak <= 0 {
		maxStreak = 3
	}
	cur, err := tx.GetMemoryVitality(objectKind, objectID)
	if err != nil && err != ErrNotFound {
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
	if cur.State == "dormant" {
		return cur, nil
	}
	cur.LastWeakHitAtUS = nowUS
	if cur.WeakStreak < maxStreak {
		cur.WeakStreak++
	}
	cur.UpdatedAtUS = nowUS
	if err := tx.UpsertMemoryVitality(*cur); err != nil {
		return nil, err
	}
	return cur, nil
}

func (tx *Tx) RecordStrongUse(objectKind, objectID string, nowUS int64, incrementCount, manualWake bool) (*MemoryVitality, error) {
	cur, err := tx.GetMemoryVitality(objectKind, objectID)
	if err != nil && err != ErrNotFound {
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
	if err != nil && err != ErrNotFound {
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
	return execSQL(tx.conn, `
		INSERT INTO proposal_audits (
			proposal_id, proposal_revision_id, deep_dream_ignore_count,
			recurrence_count, last_recurred_at_us, updated_at_us
		) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(proposal_id) DO UPDATE SET
			proposal_revision_id    = excluded.proposal_revision_id,
			deep_dream_ignore_count = excluded.deep_dream_ignore_count,
			recurrence_count        = excluded.recurrence_count,
			last_recurred_at_us     = excluded.last_recurred_at_us,
			updated_at_us           = excluded.updated_at_us
	`, a.ProposalID, a.ProposalRevisionID, a.DeepDreamIgnoreCount,
		a.RecurrenceCount, a.LastRecurredAtUS, a.UpdatedAtUS)
}

func (r *ReadTx) GetProposalAudit(proposalID string) (*ProposalAudit, error) {
	pa, err := queryOne(r.conn, `
		SELECT proposal_id, proposal_revision_id, deep_dream_ignore_count,
		       recurrence_count, last_recurred_at_us, updated_at_us
		FROM proposal_audits WHERE proposal_id = ?
	`, func(stmt *sqlite3.Stmt) (ProposalAudit, error) { return ScanProposalAudit(stmt), nil }, proposalID)
	if err != nil {
		return nil, err
	}
	return &pa, nil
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
		excess := count - MaxNegativePairs
		if err := execSQL(tx.conn, `
			DELETE FROM deep_dream_negative_pairs
			WHERE pair_key IN (
				SELECT pair_key FROM deep_dream_negative_pairs
				ORDER BY updated_at_us ASC, pair_key ASC
				LIMIT ?
			)
		`, excess); err != nil {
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
	stmt, _, err := r.conn.Prepare(`SELECT left_rev, right_rev FROM deep_dream_negative_pairs WHERE pair_key = ?`)
	if err != nil {
		return false, err
	}
	defer stmt.Close()
	stmt.BindText(1, key)
	if !stmt.Step() {
		return false, stmt.Err()
	}
	return stmt.ColumnText(0) == wantLeftRev && stmt.ColumnText(1) == wantRightRev, nil
}
