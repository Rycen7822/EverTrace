package store

import (
	_ "embed"
	"fmt"
	"strings"
	"sync"

	"github.com/google/uuid"
	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/ext/fts5"
)

//go:embed schema_v2_final.sql
var SchemaSQL string

const (
	// ApplicationID is 0x45565332 ("EVS2"), identifying EverTrace Go v2 SQLite stores.
	ApplicationID int64 = 0x45565332
	// UserVersion is the SQLite PRAGMA user_version for schema_v2_final.sql.
	UserVersion int64 = 1
	// SchemaVersion is stored in store_meta.schema_version.
	SchemaVersion int64 = 1

	// Empirical Step 0 Exp 3 connection tuning constants.
	WriterCacheSizeKiB     = -16384   // 16 MiB
	ReaderCacheSizeKiB     = -4096    // 4 MiB
	WriterBusyTimeoutMs    = 2000     // 2s writer busy timeout (rides out post-SIGKILL -shm OFDLCK delayed_fput)
	ReaderBusyTimeoutMs    = 2000     // 2s reader busy timeout
	WALAutoCheckpointPages = 8000     // ~32 MiB WAL auto-checkpoint threshold
	JournalSizeLimitBytes  = 67108864 // 64 MiB
	DefaultReaderPoolCap   = 4
)

var expectedRegularTables = []string{
	"atoms",
	"capability_inventories",
	"capture_gaps",
	"capture_lanes",
	"core_memberships",
	"deep_dream_negative_pairs",
	"derivation_runs",
	"episode_sessions",
	"governance_audit_events",
	"jobs",
	"memory_vitality",
	"object_deletions",
	"procedure_negative_evidence",
	"procedure_state_events",
	"procedure_usages",
	"procedures",
	"proposal_audits",
	"proposals",
	"recall_ledger_events",
	"recall_needs",
	"recall_triggers",
	"recovery_bundles",
	"relations",
	"repositories",
	"result_evidence",
	"scope_purges",
	"search_docs",
	"search_vectors",
	"semantic_digests",
	"sessions",
	"source_records",
	"source_watermarks",
	"store_meta",
	"support_contracts",
	"suppression_hashes",
	"tasks",
	"work_artifacts",
	"work_attempts",
	"work_bindings",
	"work_checkpoints",
	"work_episodes",
	"workstreams",
	"worktree_snapshots",
	"worktree_transitions",
	"worktrees",
}

var registerFTS5Once sync.Once

func ensureFTS5Registered() {
	registerFTS5Once.Do(func() {
		sqlite3.AutoExtension(fts5.Register)
	})
}

func applyWriterPragmas(conn *sqlite3.Conn) error {
	if err := fts5.Register(conn); err != nil {
		return fmt.Errorf("store: register fts5 on writer: %w", err)
	}
	pragmas := fmt.Sprintf(`
		PRAGMA busy_timeout = %d;
		PRAGMA journal_mode = WAL;
		PRAGMA synchronous = FULL;
		PRAGMA foreign_keys = ON;
		PRAGMA cache_size = %d;
		PRAGMA mmap_size = 0;
		PRAGMA wal_autocheckpoint = %d;
		PRAGMA journal_size_limit = %d;
		PRAGMA temp_store = MEMORY;
	`, WriterBusyTimeoutMs, WriterCacheSizeKiB, WALAutoCheckpointPages, JournalSizeLimitBytes)
	if err := conn.Exec(pragmas); err != nil {
		return fmt.Errorf("store: apply writer pragmas: %w", err)
	}

	mode, err := queryPragmaText(conn, `PRAGMA journal_mode`)
	if err != nil {
		return err
	}
	if strings.ToLower(mode) != "wal" {
		return fmt.Errorf("%w: expected journal_mode=wal, got %q", ErrStoreCorrupt, mode)
	}

	syncVal, err := queryPragmaInt64(conn, `PRAGMA synchronous`)
	if err != nil {
		return err
	}
	if syncVal != 2 {
		return fmt.Errorf("%w: expected synchronous=2 (FULL), got %d", ErrStoreCorrupt, syncVal)
	}

	fkVal, err := queryPragmaInt64(conn, `PRAGMA foreign_keys`)
	if err != nil {
		return err
	}
	if fkVal != 1 {
		return fmt.Errorf("%w: expected foreign_keys=1, got %d", ErrStoreCorrupt, fkVal)
	}
	return nil
}

func applyReaderPragmas(conn *sqlite3.Conn) error {
	if err := fts5.Register(conn); err != nil {
		return fmt.Errorf("store: register fts5 on reader: %w", err)
	}
	pragmas := fmt.Sprintf(`
		PRAGMA busy_timeout = %d;
		PRAGMA query_only = ON;
		PRAGMA foreign_keys = ON;
		PRAGMA cache_size = %d;
		PRAGMA mmap_size = 0;
		PRAGMA temp_store = MEMORY;
	`, ReaderBusyTimeoutMs, ReaderCacheSizeKiB)
	if err := conn.Exec(pragmas); err != nil {
		return fmt.Errorf("store: apply reader pragmas: %w", err)
	}
	qo, err := queryPragmaInt64(conn, `PRAGMA query_only`)
	if err != nil {
		return err
	}
	if qo != 1 {
		return fmt.Errorf("%w: reader query_only=%d", ErrStoreCorrupt, qo)
	}
	return nil
}

func initOrValidateSchema(conn *sqlite3.Conn) error {
	appID, err := queryPragmaInt64(conn, `PRAGMA application_id`)
	if err != nil {
		return err
	}
	userVer, err := queryPragmaInt64(conn, `PRAGMA user_version`)
	if err != nil {
		return err
	}

	tableCount, err := countUserTables(conn)
	if err != nil {
		return err
	}

	if appID == 0 && userVer == 0 && tableCount == 0 {
		storeUUID, err := uuid.NewV7()
		if err != nil {
			return fmt.Errorf("store: generate store_uuid: %w", err)
		}
		tx, err := conn.BeginImmediate()
		if err != nil {
			return fmt.Errorf("store: begin schema init tx: %w", err)
		}
		var txErr error
		defer tx.End(&txErr)

		if err := conn.Exec(SchemaSQL); err != nil {
			txErr = fmt.Errorf("store: execute schema_v2_final.sql: %w", err)
			return txErr
		}
		stmt, _, err := conn.Prepare(`INSERT INTO store_meta (id, schema_version, store_uuid) VALUES (1, ?, ?)`)
		if err != nil {
			txErr = fmt.Errorf("store: prepare store_meta seed: %w", err)
			return txErr
		}
		stmt.BindInt64(1, SchemaVersion)
		stmt.BindText(2, storeUUID.String())
		execErr := stmt.Exec()
		stmt.Close()
		if execErr != nil {
			txErr = fmt.Errorf("store: seed store_meta: %w", execErr)
			return txErr
		}
		if err := conn.Exec(fmt.Sprintf(`PRAGMA application_id = %d; PRAGMA user_version = %d;`, ApplicationID, UserVersion)); err != nil {
			txErr = fmt.Errorf("store: set application_id/user_version: %w", err)
			return txErr
		}
		return nil
	}

	if appID != ApplicationID || userVer != UserVersion {
		return fmt.Errorf("%w: unexpected sqlite header application_id=0x%x user_version=%d",
			ErrStoreCorrupt, appID, userVer)
	}
	return validatePhysicalSchema(conn)
}

func validatePhysicalSchema(conn *sqlite3.Conn) error {
	present := make(map[string]bool, len(expectedRegularTables)+8)
	stmt, _, err := conn.Prepare(`SELECT name FROM sqlite_master WHERE type = 'table'`)
	if err != nil {
		return fmt.Errorf("%w: inspect sqlite_master: %v", ErrStoreCorrupt, err)
	}
	defer stmt.Close()
	for stmt.Step() {
		present[stmt.ColumnText(0)] = true
	}
	if err := stmt.Err(); err != nil {
		return fmt.Errorf("%w: step sqlite_master: %v", ErrStoreCorrupt, err)
	}

	for _, name := range expectedRegularTables {
		if !present[name] {
			return fmt.Errorf("%w: missing required table %q", ErrStoreCorrupt, name)
		}
	}
	if !present["search_fts"] {
		return fmt.Errorf("%w: missing required virtual table search_fts", ErrStoreCorrupt)
	}

	metaStmt, _, err := conn.Prepare(`SELECT schema_version, store_uuid FROM store_meta WHERE id = 1`)
	if err != nil {
		return fmt.Errorf("%w: prepare store_meta check: %v", ErrStoreCorrupt, err)
	}
	defer metaStmt.Close()
	if !metaStmt.Step() {
		if err := metaStmt.Err(); err != nil {
			return fmt.Errorf("%w: step store_meta check: %v", ErrStoreCorrupt, err)
		}
		return fmt.Errorf("%w: store_meta singleton row missing", ErrStoreCorrupt)
	}
	if sv := metaStmt.ColumnInt64(0); sv != SchemaVersion {
		return fmt.Errorf("%w: unsupported store_meta.schema_version=%d", ErrStoreCorrupt, sv)
	}
	if metaStmt.ColumnText(1) == "" {
		return fmt.Errorf("%w: empty store_meta.store_uuid", ErrStoreCorrupt)
	}
	return nil
}

func countUserTables(conn *sqlite3.Conn) (int64, error) {
	stmt, _, err := conn.Prepare(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		return 0, fmt.Errorf("store: count tables: %w", err)
	}
	defer stmt.Close()
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return 0, fmt.Errorf("store: step count tables: %w", err)
		}
		return 0, nil
	}
	return stmt.ColumnInt64(0), nil
}

func queryPragmaInt64(conn *sqlite3.Conn, pragmaSQL string) (int64, error) {
	stmt, _, err := conn.Prepare(pragmaSQL)
	if err != nil {
		return 0, fmt.Errorf("store: prepare %s: %w", pragmaSQL, err)
	}
	defer stmt.Close()
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return 0, fmt.Errorf("store: step %s: %w", pragmaSQL, err)
		}
		return 0, fmt.Errorf("%w: %s returned no rows", ErrStoreCorrupt, pragmaSQL)
	}
	return stmt.ColumnInt64(0), nil
}

func queryPragmaText(conn *sqlite3.Conn, pragmaSQL string) (string, error) {
	stmt, _, err := conn.Prepare(pragmaSQL)
	if err != nil {
		return "", fmt.Errorf("store: prepare %s: %w", pragmaSQL, err)
	}
	defer stmt.Close()
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return "", fmt.Errorf("store: step %s: %w", pragmaSQL, err)
		}
		return "", fmt.Errorf("%w: %s returned no rows", ErrStoreCorrupt, pragmaSQL)
	}
	return stmt.ColumnText(0), nil
}
