package migrate

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"evertrace/internal/sqliteutil"
	"evertrace/internal/store"

	"github.com/ncruces/go-sqlite3"
)

type vitalityMigrationContext struct {
	sourceDataDir  string
	sourceDBDev    uint64
	sourceDBIno    uint64
	legacyFrontier int64
	forceVitality  bool
	liveAtoms      map[string]bool
	liveProcedures map[string]bool
	liveProposals  map[string]bool
}

// migrateVitality reads `<sourceDataDir>/runtime/vitality.sqlite` strictly read-only
// and merges surviving memory_vitality, proposal_audits, and deep_dream_negative_pairs
// rows into the single atomic Go v2 store transaction.
func migrateVitality(
	vctx vitalityMigrationContext,
	tx *store.Tx,
	report *MigrationReport,
) (vitalityPath string, shaBefore string, err error) {
	vitalityPath = filepath.Join(vctx.sourceDataDir, "runtime", "vitality.sqlite")
	if _, statErr := validateNoSymlinkPath(vitalityPath, false); statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return "", "", nil
		}
		return "", "", fmt.Errorf("migrate: validate vitality.sqlite: %w", statErr)
	}

	report.Counts.VitalityPresent = true
	shaBefore, _, err = hashRegularFileNoFollow(vitalityPath)
	if err != nil {
		return "", "", fmt.Errorf("migrate: hash vitality.sqlite before: %w", err)
	}
	report.SourceVitalitySHA256Before = shaBefore

	ro, err := openLegacySQLiteReadOnly(vitalityPath)
	if err != nil {
		return vitalityPath, shaBefore, fmt.Errorf("migrate: open vitality.sqlite read-only: %w", err)
	}
	defer ro.Close()

	if !sqliteTableExists(ro.conn, "vitality_meta") {
		reason := "vitality_meta table missing"
		report.Counts.VitalitySkippedReason = reason
		report.Warnings = append(report.Warnings, "vitality.sqlite skipped: "+reason)
		return vitalityPath, shaBefore, nil
	}

	meta, err := readVitalityMeta(ro.conn)
	if err != nil {
		return vitalityPath, shaBefore, err
	}

	if ver := meta["schema_version"]; ver != "1" {
		if !vctx.forceVitality {
			reason := fmt.Sprintf("unsupported vitality schema_version %q", ver)
			report.Counts.VitalitySkippedReason = reason
			report.Warnings = append(report.Warnings, "vitality.sqlite skipped: "+reason)
			return vitalityPath, shaBefore, nil
		}
		report.Warnings = append(report.Warnings, fmt.Sprintf("forced vitality import with schema_version=%q", ver))
	}

	expectedIdentity := fmt.Sprintf("%d:%d", vctx.sourceDBDev, vctx.sourceDBIno)
	savedIdentity := meta["db_file_identity"]
	savedFrontier, _ := strconv.ParseInt(meta["last_seen_frontier"], 10, 64)

	identityMismatch := savedIdentity != "" && savedIdentity != expectedIdentity
	frontierAhead := savedFrontier > vctx.legacyFrontier
	if identityMismatch || frontierAhead {
		if !vctx.forceVitality {
			reason := fmt.Sprintf("identity/frontier mismatch (saved=%s@%d, source=%s@%d)",
				savedIdentity, savedFrontier, expectedIdentity, vctx.legacyFrontier)
			report.Counts.VitalitySkippedReason = reason
			report.Warnings = append(report.Warnings, "vitality.sqlite skipped (use ForceVitality to override): "+reason)
			return vitalityPath, shaBefore, nil
		}
		report.Warnings = append(report.Warnings, fmt.Sprintf(
			"ForceVitality enabled: overriding vitality identity/frontier mismatch (saved=%s@%d, source=%s@%d)",
			savedIdentity, savedFrontier, expectedIdentity, vctx.legacyFrontier,
		))
	}

	if sweepStr := meta["last_sweep_at_us"]; sweepStr != "" {
		if sweepUS, parseErr := strconv.ParseInt(sweepStr, 10, 64); parseErr == nil && sweepUS >= 0 {
			if err := tx.UpdateLastVitalitySweepAt(sweepUS); err != nil {
				return vitalityPath, shaBefore, fmt.Errorf("migrate: update last_vitality_sweep_at_us: %w", err)
			}
		}
	}

	// 1. memory_vitality (only live migrated atoms and procedures).
	if sqliteTableExists(ro.conn, "memory_vitality") {
		if err := migrateMemoryVitalityRows(ro.conn, vctx.liveAtoms, vctx.liveProcedures, tx, report); err != nil {
			return vitalityPath, shaBefore, err
		}
	}

	// 2. proposal_audit_counts -> proposal_audits (compatible with old v1 DBs lacking recurrence_count).
	if sqliteTableExists(ro.conn, "proposal_audit_counts") {
		if err := migrateProposalAuditRows(ro.conn, vctx.liveProposals, tx, report); err != nil {
			return vitalityPath, shaBefore, err
		}
	}

	// 3. deep_dream_negative_pairs (both endpoints live, newest-first capped at 4096).
	if sqliteTableExists(ro.conn, "deep_dream_negative_pairs") {
		if err := migrateNegativePairRows(ro.conn, vctx.liveAtoms, vctx.liveProcedures, tx, report); err != nil {
			return vitalityPath, shaBefore, err
		}
	}

	report.Counts.VitalityMigrated = true
	return vitalityPath, shaBefore, nil
}

func readVitalityMeta(conn *sqlite3.Conn) (map[string]string, error) {
	out := make(map[string]string)
	stmt, _, err := conn.Prepare(`SELECT key, value FROM vitality_meta`)
	if err != nil {
		return nil, fmt.Errorf("migrate: prepare vitality_meta: %w", err)
	}
	defer stmt.Close()
	for stmt.Step() {
		out[stmt.ColumnText(0)] = stmt.ColumnText(1)
	}
	if err := stmt.Err(); err != nil {
		return nil, fmt.Errorf("migrate: step vitality_meta: %w", err)
	}
	return out, nil
}

func migrateMemoryVitalityRows(
	src *sqlite3.Conn,
	liveAtoms, liveProcedures map[string]bool,
	tx *store.Tx,
	report *MigrationReport,
) error {
	stmt, _, err := src.Prepare(`
		SELECT object_kind, object_id, state, last_strong_use_at_us, strong_use_count,
		       last_weak_hit_at_us, weak_streak, last_corroborated_at_us, manual_wake_at_us,
		       dormant_at_us, dormant_reason, fade_multiplier_bps, updated_at_us
		FROM memory_vitality
	`)
	if err != nil {
		return fmt.Errorf("migrate: prepare memory_vitality: %w", err)
	}
	defer stmt.Close()

	for stmt.Step() {
		kind := stmt.ColumnText(0)
		objID := stmt.ColumnText(1)
		switch kind {
		case "atom":
			if !liveAtoms[objID] {
				continue
			}
		case "procedure":
			if !liveProcedures[objID] {
				continue
			}
		default:
			continue
		}

		v := store.MemoryVitality{
			ObjectKind:           kind,
			ObjectID:             objID,
			State:                stmt.ColumnText(2),
			LastStrongUseAtUS:    stmt.ColumnInt64(3),
			StrongUseCount:       stmt.ColumnInt64(4),
			LastWeakHitAtUS:      stmt.ColumnInt64(5),
			WeakStreak:           stmt.ColumnInt64(6),
			LastCorroboratedAtUS: stmt.ColumnInt64(7),
			ManualWakeAtUS:       stmt.ColumnInt64(8),
			DormantAtUS:          sqliteutil.ScanNullInt64(stmt, 9),
			DormantReason:        sqliteutil.ScanNullText(stmt, 10),
			FadeMultiplierBPS:    stmt.ColumnInt64(11),
			UpdatedAtUS:          stmt.ColumnInt64(12),
		}
		if v.FadeMultiplierBPS < 0 {
			v.FadeMultiplierBPS = 0
		}
		if v.FadeMultiplierBPS > 10000 {
			v.FadeMultiplierBPS = 10000
		}
		if err := tx.UpsertMemoryVitality(v); err != nil {
			return fmt.Errorf("migrate: upsert memory_vitality %s/%s: %w", kind, objID, err)
		}
		report.Counts.MemoryVitality++
	}
	return stmt.Err()
}

func migrateProposalAuditRows(
	src *sqlite3.Conn,
	liveProposals map[string]bool,
	tx *store.Tx,
	report *MigrationReport,
) error {
	cols, err := sqliteTableColumns(src, "proposal_audit_counts")
	if err != nil {
		return err
	}
	recCol := "0"
	if cols["recurrence_count"] {
		recCol = "recurrence_count"
	}
	lastRecCol := "0"
	if cols["last_recurred_at_us"] {
		lastRecCol = "last_recurred_at_us"
	}

	q := fmt.Sprintf(`
		SELECT proposal_id, proposal_revision_id, deep_dream_ignore_count,
		       %s, %s, updated_at_us
		FROM proposal_audit_counts
	`, recCol, lastRecCol)

	stmt, _, err := src.Prepare(q)
	if err != nil {
		return fmt.Errorf("migrate: prepare proposal_audit_counts: %w", err)
	}
	defer stmt.Close()

	ins, _, err := tx.Conn().Prepare(`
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
	`)
	if err != nil {
		return fmt.Errorf("migrate: prepare insert proposal_audits: %w", err)
	}
	defer ins.Close()

	for stmt.Step() {
		pid := stmt.ColumnText(0)
		if !liveProposals[pid] {
			continue
		}
		ins.BindText(1, pid)
		ins.BindText(2, stmt.ColumnText(1))
		ins.BindInt64(3, stmt.ColumnInt64(2))
		ins.BindInt64(4, stmt.ColumnInt64(3))
		ins.BindInt64(5, stmt.ColumnInt64(4))
		ins.BindInt64(6, stmt.ColumnInt64(5))
		if err := ins.Exec(); err != nil {
			return fmt.Errorf("migrate: insert proposal_audit %s: %w", pid, err)
		}
		if err := ins.Reset(); err != nil {
			return err
		}
		report.Counts.ProposalAudits++
	}
	return stmt.Err()
}

func migrateNegativePairRows(
	src *sqlite3.Conn,
	liveAtoms, liveProcedures map[string]bool,
	tx *store.Tx,
	report *MigrationReport,
) error {
	stmt, _, err := src.Prepare(`
		SELECT pair_key, left_id, left_rev, right_id, right_rev, updated_at_us
		FROM deep_dream_negative_pairs
		ORDER BY updated_at_us DESC, pair_key DESC
	`)
	if err != nil {
		return fmt.Errorf("migrate: prepare deep_dream_negative_pairs: %w", err)
	}
	defer stmt.Close()

	ins, _, err := tx.Conn().Prepare(`
		INSERT INTO deep_dream_negative_pairs (pair_key, left_id, left_rev, right_id, right_rev, updated_at_us)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(pair_key) DO UPDATE SET
			left_rev      = excluded.left_rev,
			right_rev     = excluded.right_rev,
			updated_at_us = excluded.updated_at_us
	`)
	if err != nil {
		return fmt.Errorf("migrate: prepare insert deep_dream_negative_pairs: %w", err)
	}
	defer ins.Close()

	isLive := func(id string) bool {
		return liveAtoms[id] || liveProcedures[id]
	}

	migrated := 0
	for stmt.Step() {
		if migrated >= store.MaxNegativePairs {
			break
		}
		pairKey := stmt.ColumnText(0)
		leftID := stmt.ColumnText(1)
		leftRev := stmt.ColumnText(2)
		rightID := stmt.ColumnText(3)
		rightRev := stmt.ColumnText(4)
		updatedAt := stmt.ColumnInt64(5)
		if !isLive(leftID) || !isLive(rightID) {
			continue
		}
		ins.BindText(1, pairKey)
		ins.BindText(2, leftID)
		ins.BindText(3, leftRev)
		ins.BindText(4, rightID)
		ins.BindText(5, rightRev)
		ins.BindInt64(6, updatedAt)
		if err := ins.Exec(); err != nil {
			return fmt.Errorf("migrate: insert negative pair %s: %w", pairKey, err)
		}
		if err := ins.Reset(); err != nil {
			return err
		}
		migrated++
		report.Counts.DeepDreamNegativePairs++
	}
	return stmt.Err()
}

func sqliteTableExists(conn *sqlite3.Conn, tableName string) bool {
	stmt, _, err := conn.Prepare(`SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ? LIMIT 1`)
	if err != nil {
		return false
	}
	defer stmt.Close()
	stmt.BindText(1, tableName)
	return stmt.Step()
}

func sqliteTableColumns(conn *sqlite3.Conn, tableName string) (map[string]bool, error) {
	cols := make(map[string]bool)
	stmt, _, err := conn.Prepare(`PRAGMA table_info(` + tableName + `)`)
	if err != nil {
		return nil, fmt.Errorf("migrate: pragma table_info(%s): %w", tableName, err)
	}
	defer stmt.Close()
	for stmt.Step() {
		cols[stmt.ColumnText(1)] = true
	}
	return cols, stmt.Err()
}
