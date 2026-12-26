package migrate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/sqliteutil"
	"evertrace/internal/store"

	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/ext/fts5"
	"golang.org/x/sys/unix"
)

// ============================================================================
// Synthetic Legacy v4 & v8 Fixture Builders
// ============================================================================

type legacyDBBuilder struct {
	t       *testing.T
	dataDir string
	dbPath  string
	userVer int64
	conn    *sqlite3.Conn
	seq     uint64
}

func newLegacyDBBuilder(t *testing.T, userVer int64) *legacyDBBuilder {
	t.Helper()
	sqlite3.AutoExtension(fts5.Register)

	// Use short /tmp path for clean private directories.
	root, err := os.MkdirTemp("/tmp", "et-mig-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	_ = os.Chmod(root, 0o700)

	dataDir := filepath.Join(root, "legacy-data")
	for _, sub := range []string{"store", "runtime", "keys"} {
		p := filepath.Join(dataDir, sub)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(p, 0o700)
	}

	dbPath := filepath.Join(dataDir, "store", "evertrace.sqlite")
	conn, err := sqlite3.OpenFlags(dbPath, sqlite3.OPEN_READWRITE|sqlite3.OPEN_CREATE|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		t.Fatalf("open synthetic legacy db: %v", err)
	}
	if err := fts5.Register(conn); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}

	var ddl string
	if userVer == 4 {
		// Exact Rust v4 schema: WITHOUT ROWID store_meta (3 cols), WITHOUT ROWID journal_events & object_rows with TEXT payload_json.
		ddl = `
			PRAGMA journal_mode = WAL;
			PRAGMA synchronous = FULL;
			CREATE TABLE store_meta (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				frontier BLOB NOT NULL CHECK (length(frontier) = 8),
				schema_version INTEGER NOT NULL
			) WITHOUT ROWID;
			CREATE TABLE journal_events (
				seq BLOB NOT NULL PRIMARY KEY CHECK (length(seq) = 8),
				event_id TEXT NOT NULL UNIQUE,
				command_id TEXT NOT NULL,
				command_hash BLOB NOT NULL CHECK (length(command_hash) = 32),
				ordinal INTEGER NOT NULL,
				command_event_count INTEGER NOT NULL,
				event_type TEXT NOT NULL,
				record_class TEXT NOT NULL,
				project_id TEXT,
				repository_id TEXT,
				worktree_id TEXT,
				task_id TEXT,
				workstream_id TEXT,
				session_id TEXT,
				execution_lane_id TEXT,
				occurred_at_us INTEGER NOT NULL,
				ingested_at_us INTEGER NOT NULL,
				source_kind TEXT NOT NULL,
				payload_schema INTEGER NOT NULL,
				payload_json TEXT NOT NULL,
				content_hash BLOB NOT NULL CHECK (length(content_hash) = 32),
				causation_id TEXT,
				correlation_id TEXT,
				effective_config_hash BLOB NOT NULL CHECK (length(effective_config_hash) = 32),
				algorithm_revision TEXT NOT NULL,
				UNIQUE (command_id, ordinal)
			) WITHOUT ROWID;
			CREATE TABLE object_rows (
				row_id TEXT NOT NULL PRIMARY KEY,
				row_class TEXT NOT NULL CHECK (row_class IN ('object', 'runtime', 'projection')),
				object_family TEXT,
				object_kind TEXT,
				object_id TEXT,
				current_revision_id TEXT,
				lifecycle TEXT,
				epistemic TEXT,
				authority TEXT,
				publication_state TEXT,
				support_state TEXT,
				project_id TEXT,
				repository_id TEXT,
				worktree_id TEXT,
				task_id TEXT,
				workstream_id TEXT,
				session_id TEXT,
				payload_json TEXT NOT NULL,
				source_event_seq BLOB NOT NULL CHECK (length(source_event_seq) = 8),
				projection_generation BLOB NOT NULL CHECK (length(projection_generation) = 8)
			) WITHOUT ROWID;
			CREATE TABLE relation_rows (
				row_id TEXT NOT NULL PRIMARY KEY,
				relation_kind TEXT NOT NULL,
				source_id TEXT NOT NULL,
				target_id TEXT NOT NULL,
				source_event_seq BLOB NOT NULL CHECK (length(source_event_seq) = 8),
				projection_generation BLOB NOT NULL CHECK (length(projection_generation) = 8)
			) WITHOUT ROWID;
		`
	} else {
		// Exact Rust v8 schema: ROWID journal_events & object_rows with BLOB payload_json.
		ddl = `
			PRAGMA journal_mode = WAL;
			PRAGMA synchronous = FULL;
			CREATE TABLE store_meta (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				frontier BLOB NOT NULL CHECK (length(frontier) = 8),
				schema_version INTEGER NOT NULL,
				projection_digest BLOB NOT NULL CHECK (length(projection_digest) = 32),
				last_event_hash BLOB NOT NULL CHECK (length(last_event_hash) = 32)
			) WITHOUT ROWID;
			CREATE TABLE journal_events (
				seq BLOB NOT NULL PRIMARY KEY CHECK (length(seq) = 8),
				event_id TEXT NOT NULL UNIQUE,
				command_id TEXT NOT NULL,
				command_hash BLOB NOT NULL CHECK (length(command_hash) = 32),
				ordinal INTEGER NOT NULL,
				command_event_count INTEGER NOT NULL,
				event_type TEXT NOT NULL,
				record_class TEXT NOT NULL,
				project_id TEXT,
				repository_id TEXT,
				worktree_id TEXT,
				task_id TEXT,
				workstream_id TEXT,
				session_id TEXT,
				execution_lane_id TEXT,
				occurred_at_us INTEGER NOT NULL,
				ingested_at_us INTEGER NOT NULL,
				source_kind TEXT NOT NULL,
				payload_schema INTEGER NOT NULL,
				payload_json BLOB NOT NULL,
				content_hash BLOB NOT NULL CHECK (length(content_hash) = 32),
				causation_id TEXT,
				correlation_id TEXT,
				effective_config_hash BLOB NOT NULL CHECK (length(effective_config_hash) = 32),
				algorithm_revision TEXT NOT NULL,
				UNIQUE (command_id, ordinal)
			);
			CREATE TABLE object_rows (
				row_id TEXT NOT NULL PRIMARY KEY,
				row_class TEXT NOT NULL CHECK (row_class IN ('object', 'runtime', 'projection')),
				object_family TEXT,
				object_kind TEXT,
				object_id TEXT,
				current_revision_id TEXT,
				lifecycle TEXT,
				epistemic TEXT,
				authority TEXT,
				publication_state TEXT,
				support_state TEXT,
				project_id TEXT,
				repository_id TEXT,
				worktree_id TEXT,
				task_id TEXT,
				workstream_id TEXT,
				session_id TEXT,
				payload_json BLOB NOT NULL,
				source_event_seq BLOB NOT NULL CHECK (length(source_event_seq) = 8),
				projection_generation BLOB NOT NULL CHECK (length(projection_generation) = 8)
			);
			CREATE TABLE relation_rows (
				row_id TEXT NOT NULL PRIMARY KEY,
				relation_kind TEXT NOT NULL,
				source_id TEXT NOT NULL,
				target_id TEXT NOT NULL,
				source_event_seq BLOB NOT NULL CHECK (length(source_event_seq) = 8),
				projection_generation BLOB NOT NULL CHECK (length(projection_generation) = 8)
			) WITHOUT ROWID;
		`
	}
	if err := conn.Exec(ddl); err != nil {
		_ = conn.Close()
		t.Fatalf("init legacy v%d schema: %v", userVer, err)
	}
	if err := conn.Exec(fmt.Sprintf(`PRAGMA application_id = %d; PRAGMA user_version = %d;`, LegacyApplicationID, userVer)); err != nil {
		_ = conn.Close()
		t.Fatalf("set legacy pragmas: %v", err)
	}

	return &legacyDBBuilder{
		t:       t,
		dataDir: dataDir,
		dbPath:  dbPath,
		userVer: userVer,
		conn:    conn,
	}
}

func (b *legacyDBBuilder) nextSeq() uint64 {
	b.seq++
	return b.seq
}

func (b *legacyDBBuilder) bindPayload(stmt *sqlite3.Stmt, col int, jsonText string, codecTag byte) {
	b.t.Helper()
	if b.userVer == 4 || codecTag == 0 {
		stmt.BindText(col, jsonText)
		return
	}
	blob, err := EncodePayloadBlob(codecTag, []byte(jsonText))
	if err != nil {
		b.t.Fatalf("EncodePayloadBlob: %v", err)
	}
	stmt.BindBlob(col, blob)
}

func (b *legacyDBBuilder) addJournalEvent(seq uint64, eventType string, occUS, ingUS int64, payloadJSON string, codecTag byte) {
	b.t.Helper()
	stmt, _, err := b.conn.Prepare(`
		INSERT INTO journal_events (
			seq, event_id, command_id, command_hash, ordinal, command_event_count,
			event_type, record_class, occurred_at_us, ingested_at_us, source_kind,
			payload_schema, payload_json, content_hash, effective_config_hash, algorithm_revision
		) VALUES (?, ?, ?, ?, 0, 1, ?, 'system', ?, ?, 'system', 1, ?, ?, ?, 'v1')
	`)
	if err != nil {
		b.t.Fatal(err)
	}
	defer stmt.Close()
	sb := EncodeSeqBlob(seq)
	var zero32 [32]byte
	stmt.BindBlob(1, sb[:])
	stmt.BindText(2, fmt.Sprintf("ev-%d", seq))
	stmt.BindText(3, fmt.Sprintf("cmd-%d", seq))
	stmt.BindBlob(4, zero32[:])
	stmt.BindText(5, eventType)
	stmt.BindInt64(6, occUS)
	stmt.BindInt64(7, ingUS)
	b.bindPayload(stmt, 8, payloadJSON, codecTag)
	stmt.BindBlob(9, zero32[:])
	stmt.BindBlob(10, zero32[:])
	if err := stmt.Exec(); err != nil {
		b.t.Fatalf("insert journal_event seq=%d: %v", seq, err)
	}
}

type legacyObjInsert struct {
	RowID            string
	RowClass         string
	ObjectFamily     *string
	ObjectKind       string
	ObjectID         *string
	CurrentRevID     *string
	Lifecycle        *string
	PublicationState *string
	SupportState     *string
	RepositoryID     *string
	WorktreeID       *string
	TaskID           *string
	SessionID        *string
	PayloadJSON      string
	Seq              uint64
	CodecTag         byte // 0=TEXT, 0x01=plain zstd, 0x02=dictV1 zstd
}

func (b *legacyDBBuilder) addObjectRow(in legacyObjInsert) {
	b.t.Helper()
	stmt, _, err := b.conn.Prepare(`
		INSERT INTO object_rows (
			row_id, row_class, object_family, object_kind, object_id, current_revision_id,
			lifecycle, publication_state, support_state, repository_id, worktree_id, task_id, session_id,
			payload_json, source_event_seq, projection_generation
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		b.t.Fatal(err)
	}
	defer stmt.Close()
	sb := EncodeSeqBlob(in.Seq)
	gen := EncodeSeqBlob(1)
	stmt.BindText(1, in.RowID)
	stmt.BindText(2, in.RowClass)
	bindOptText(stmt, 3, in.ObjectFamily)
	stmt.BindText(4, in.ObjectKind)
	bindOptText(stmt, 5, in.ObjectID)
	bindOptText(stmt, 6, in.CurrentRevID)
	bindOptText(stmt, 7, in.Lifecycle)
	bindOptText(stmt, 8, in.PublicationState)
	bindOptText(stmt, 9, in.SupportState)
	bindOptText(stmt, 10, in.RepositoryID)
	bindOptText(stmt, 11, in.WorktreeID)
	bindOptText(stmt, 12, in.TaskID)
	bindOptText(stmt, 13, in.SessionID)
	b.bindPayload(stmt, 14, in.PayloadJSON, in.CodecTag)
	stmt.BindBlob(15, sb[:])
	stmt.BindBlob(16, gen[:])
	if err := stmt.Exec(); err != nil {
		b.t.Fatalf("insert object_row %q: %v", in.RowID, err)
	}
}

func (b *legacyDBBuilder) addRelation(kind, srcID, tgtID string, seq uint64) {
	b.t.Helper()
	rowID := fmt.Sprintf("edge:%d:%s%d:%s%d:%s", len(kind), kind, len(srcID), srcID, len(tgtID), tgtID)
	sb := EncodeSeqBlob(seq)
	gen := EncodeSeqBlob(1)
	if err := sqliteutil.Exec(b.conn, `
		INSERT INTO relation_rows (row_id, relation_kind, source_id, target_id, source_event_seq, projection_generation)
		VALUES (?, ?, ?, ?, ?, ?)
	`, rowID, kind, srcID, tgtID, sb[:], gen[:]); err != nil {
		b.t.Fatalf("insert relation: %v", err)
	}
}

func (b *legacyDBBuilder) sealMeta(frontier uint64) {
	b.t.Helper()
	fb := EncodeSeqBlob(frontier)
	if b.userVer == 4 {
		err := sqliteutil.Exec(
			b.conn,
			`INSERT OR REPLACE INTO store_meta (id, frontier, schema_version) VALUES (1, ?, 4)`,
			fb[:],
		)
		if err != nil {
			b.t.Fatal(err)
		}
		return
	}
	var zero32 [32]byte
	if err := sqliteutil.Exec(b.conn, `
		INSERT OR REPLACE INTO store_meta (id, frontier, schema_version, projection_digest, last_event_hash)
		VALUES (1, ?, ?, ?, ?)
	`, fb[:], b.userVer, zero32[:], zero32[:]); err != nil {
		b.t.Fatal(err)
	}
}

func (b *legacyDBBuilder) checkpointAndClose() (dev, ino uint64) {
	b.t.Helper()
	_, _, err := b.conn.WALCheckpoint("main", sqlite3.CHECKPOINT_TRUNCATE)
	if err != nil {
		b.t.Fatalf("checkpoint legacy db: %v", err)
	}
	if err := b.conn.Close(); err != nil {
		b.t.Fatalf("close legacy db: %v", err)
	}
	b.conn = nil
	_ = os.Chmod(b.dbPath, 0o600)
	_ = os.Remove(b.dbPath + "-wal")
	_ = os.Remove(b.dbPath + "-shm")
	var st unix.Stat_t
	if err := unix.Lstat(b.dbPath, &st); err != nil {
		b.t.Fatal(err)
	}
	return st.Dev, st.Ino
}

func bindOptText(stmt *sqlite3.Stmt, col int, s *string) {
	if s == nil {
		stmt.BindNull(col)
	} else {
		stmt.BindText(col, *s)
	}
}

func wrapEnvelope(kind string, val any) string {
	b, err := codec.MarshalCanonical(struct {
		Kind  string `json:"kind"`
		Value any    `json:"value"`
	}{Kind: kind, Value: val})
	if err != nil {
		panic(err)
	}
	return string(b)
}

func createVitalityDB(t *testing.T, dataDir, identity string, frontier, sweepUS int64, missingRecurrenceCols bool, seed func(*sqlite3.Conn)) {
	t.Helper()
	vPath := filepath.Join(dataDir, "runtime", "vitality.sqlite")
	conn, err := sqlite3.OpenFlags(vPath, sqlite3.OPEN_READWRITE|sqlite3.OPEN_CREATE|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		t.Fatal(err)
	}
	auditDDL := `
		CREATE TABLE proposal_audit_counts (
			proposal_id TEXT PRIMARY KEY,
			proposal_revision_id TEXT NOT NULL,
			deep_dream_ignore_count INTEGER NOT NULL DEFAULT 0,
			recurrence_count INTEGER NOT NULL DEFAULT 0,
			last_recurred_at_us INTEGER NOT NULL DEFAULT 0,
			updated_at_us INTEGER NOT NULL
		) WITHOUT ROWID;`
	if missingRecurrenceCols {
		auditDDL = `
			CREATE TABLE proposal_audit_counts (
				proposal_id TEXT PRIMARY KEY,
				proposal_revision_id TEXT NOT NULL,
				deep_dream_ignore_count INTEGER NOT NULL DEFAULT 0,
				updated_at_us INTEGER NOT NULL
			) WITHOUT ROWID;`
	}
	ddl := `
		PRAGMA journal_mode = WAL;
		CREATE TABLE vitality_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
		CREATE TABLE memory_vitality (
			object_kind TEXT NOT NULL,
			object_id TEXT NOT NULL,
			state TEXT NOT NULL,
			last_strong_use_at_us INTEGER NOT NULL DEFAULT 0,
			strong_use_count INTEGER NOT NULL DEFAULT 0,
			last_weak_hit_at_us INTEGER NOT NULL DEFAULT 0,
			weak_streak INTEGER NOT NULL DEFAULT 0,
			last_corroborated_at_us INTEGER NOT NULL DEFAULT 0,
			manual_wake_at_us INTEGER NOT NULL DEFAULT 0,
			dormant_at_us INTEGER,
			dormant_reason TEXT,
			fade_multiplier_bps INTEGER NOT NULL DEFAULT 10000,
			updated_at_us INTEGER NOT NULL,
			PRIMARY KEY (object_kind, object_id)
		) WITHOUT ROWID;
		` + auditDDL + `
		CREATE TABLE deep_dream_negative_pairs (
			pair_key TEXT PRIMARY KEY,
			left_id TEXT NOT NULL,
			left_rev TEXT NOT NULL,
			right_id TEXT NOT NULL,
			right_rev TEXT NOT NULL,
			updated_at_us INTEGER NOT NULL
		) WITHOUT ROWID;
	`
	if err := conn.Exec(ddl); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	for k, v := range map[string]string{
		"schema_version":     "1",
		"db_file_identity":   identity,
		"last_seen_frontier": fmt.Sprintf("%d", frontier),
		"last_sweep_at_us":   fmt.Sprintf("%d", sweepUS),
	} {
		if err := sqliteutil.Exec(conn, `INSERT INTO vitality_meta (key, value) VALUES (?, ?)`, k, v); err != nil {
			_ = conn.Close()
			t.Fatal(err)
		}
	}
	if seed != nil {
		seed(conn)
	}
	_, _, _ = conn.WALCheckpoint("main", sqlite3.CHECKPOINT_TRUNCATE)
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(vPath, 0o600)
	_ = os.Remove(vPath + "-wal")
	_ = os.Remove(vPath + "-shm")
}

// ============================================================================
// Trap T-18 Full v8 Migration + Dry-Run + Anti-Resurrection + Rejected Suppression + FTS5 CJK
// ============================================================================

func TestMigrateV1RawDictDecodeAndRejectedSuppressionParity(t *testing.T) {
	b := newLegacyDBBuilder(t, 8)

	repoLive := model.NewRepositoryID()
	repoDisabled := model.NewRepositoryID()
	repoPurged := model.NewRepositoryID()
	wtLive := model.NewWorktreeID()
	wtPurged := model.NewWorktreeID()
	snapLive := model.NewWorktreeSnapshotID()
	taskLive := model.NewTaskID()
	taskRev1 := model.NewRevisionID()
	taskRev2 := model.NewRevisionID()
	wsLive := model.NewWorkstreamID()
	wsRev := model.NewRevisionID()
	epClosed := model.NewWorkEpisodeID()
	epClosedRev := model.NewRevisionID()
	epOpen := model.NewWorkEpisodeID()
	epOpenRev := model.NewRevisionID()
	digLLM := model.NewSemanticDigestID()
	digDet := model.NewSemanticDigestID()

	atomLive := model.NewAtomID()
	atomLiveRevOld := model.NewRevisionID()
	atomLiveRevCur := model.NewRevisionID()
	atomDeleted := model.NewAtomID()
	atomDeletedRev := model.NewRevisionID()
	atomPurgedRepo := model.NewAtomID()
	atomPurgedRepoRev := model.NewRevisionID()

	procLive := model.NewProcedureID()
	procLiveRev := model.NewRevisionID()
	procDeleted := model.NewProcedureID()
	procDeletedRev := model.NewRevisionID()

	cmLive := model.NewCoreMembershipID()
	cmLiveRev := model.NewRevisionID()
	scRev := model.NewRevisionID()
	valRev1 := model.NewRevisionID()
	valRev2 := model.NewRevisionID()

	obsRef, _ := model.DeriveSourceObservationID("session-pi:s1", "rev1", "bytes:0..128")
	recRef, _ := model.DeriveSourceReceiptID("session-pi:s1", "rev1", "bytes:0..128")

	// Non-DB assets inside legacy data_dir
	activeKeyBytes := bytes.Repeat([]byte{0x42}, 48)
	dailyUsageBytes := []byte(`{"utc_day":"2026-12-25","input_tokens":100,"output_tokens":20,"calls":1,"wall_time_us":500}`)
	hookSnapBytes := []byte("ETRUN001sample-runtime-snapshot")
	nestedCfgBytes := []byte("config_version = 1\n[llm]\ndaily_call_budget = 4294967295\n")
	for rel, content := range map[string][]byte{
		filepath.Join("keys", "active.key"):                          activeKeyBytes,
		filepath.Join("runtime", "interactive_llm_daily_usage.json"): dailyUsageBytes,
		filepath.Join("runtime", "hook-runtime-v1.json"):             hookSnapBytes,
		"config.toml": nestedCfgBytes,
	} {
		p := filepath.Join(b.dataDir, rel)
		if err := os.WriteFile(p, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// ---- Step 1: Tombstones (deleted atom, deleted procedure, purged repo + suppression hash) ----
	suppHashDeleted := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	guardHash := "1111111111111111111111111111111111111111111111111111111111111111"
	purgeJobAtom := model.NewJobID()
	purgeJobProc := model.NewJobID()
	purgeJobRepo := model.NewJobID()
	auditAtom := purgeJobAtom.String()
	auditProc := purgeJobProc.String()

	seq1 := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "projection:object_deletion:" + atomDeleted.String(), RowClass: "projection", ObjectKind: "object_deletion_ledger",
		PayloadJSON: wrapEnvelope("object_deletion_ledger_recorded", model.ObjectDeletionLedgerEvent{
			SchemaVersion: 1, Target: model.ObjectDeletionTarget{Kind: model.ProposalTargetAtom, AtomID: atomDeleted},
			Phase: model.ObjectDeletionPurged, ExactRevisionIDs: codec.NonNilSlice[model.RevisionID]{atomDeletedRev},
			SemanticKindHash: guardHash, CanonicalPayloadHash: guardHash, ScopeIdentityHash: guardHash, SourceDerivationGuardHash: guardHash,
			DefaultRetrievalSuppressionRefHashes: codec.NonNilSlice[string]{suppHashDeleted},
			DeletionGeneration:                   1, RecordedAtUS: 1000, PurgeJobID: purgeJobAtom, PurgeJobAuditRef: &auditAtom,
		}),
		Seq: seq1, CodecTag: TagZstdDictV1,
	})

	seq2 := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "projection:object_deletion:" + procDeleted.String(), RowClass: "projection", ObjectKind: "object_deletion_ledger",
		PayloadJSON: wrapEnvelope("object_deletion_ledger_recorded", model.ObjectDeletionLedgerEvent{
			SchemaVersion: 1, Target: model.ObjectDeletionTarget{Kind: model.ProposalTargetProcedure, ProcedureID: procDeleted},
			Phase: model.ObjectDeletionPurged, ExactRevisionIDs: codec.NonNilSlice[model.RevisionID]{procDeletedRev},
			SemanticKindHash: guardHash, CanonicalPayloadHash: guardHash, ScopeIdentityHash: guardHash, SourceDerivationGuardHash: guardHash,
			DefaultRetrievalSuppressionRefHashes: codec.NonNilSlice[string]{},
			DeletionGeneration:                   2, RecordedAtUS: 1001, PurgeJobID: purgeJobProc, PurgeJobAuditRef: &auditProc,
		}),
		Seq: seq2, CodecTag: TagZstdPlain,
	})

	seq3 := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "projection:scope_purge:repository:" + repoPurged.String(), RowClass: "projection", ObjectKind: "scope_purge_progress",
		PayloadJSON: wrapEnvelope("scope_purge_progress_recorded", map[string]any{
			"schema_version": 1,
			"target": map[string]any{
				"kind":                "repository",
				"repository_id":       repoPurged.String(),
				"repository_revision": 1,
			},
			"confirmation_frontier": 3,
			"deletion_generation":   1,
			"stage":                 "purged",
			"next_ordinal":          0,
			"purge_job_id":          purgeJobRepo.String(),
			"recorded_at_us":        1002,
			"terminal_audit_ref":    purgeJobRepo.String(),
		}),
		Seq: seq3, CodecTag: TagZstdDictV1,
	})

	// ---- Step 2: Repos (2 live, 1 purged resurrection bait), Worktrees, Tasks, Workstreams, Sessions ----
	addRepo := func(rid model.RepositoryID, path string, disabled, revoked bool) {
		seq := b.nextSeq()
		b.addObjectRow(legacyObjInsert{
			RowID: "object:work:repository:" + rid.String(), RowClass: "object", ObjectFamily: strPtr("work"),
			ObjectKind: "repository", ObjectID: strPtr(rid.String()),
			PayloadJSON: wrapEnvelope("repository_instance_recorded", map[string]any{
				"repository_id":         rid.String(),
				"repository_revision":   1,
				"current_path":          path,
				"object_format":         "sha1",
				"common_dir_filesystem": map[string]any{"device": 10, "inode": 200},
				"user_disabled":         disabled,
				"capability_state":      map[string]any{"trust_revoked": revoked, "revalidated_inventory_ref": nil},
				"recorded_at_us":        2000,
			}),
			Seq: seq, CodecTag: TagZstdDictV1,
		})
	}
	addRepo(repoLive, "/work/live", false, false)
	addRepo(repoDisabled, "/work/disabled", true, true)
	addRepo(repoPurged, "/work/purged", false, false) // MUST NOT resurrect!

	seqWTLive := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:worktree:" + wtLive.String(), RowClass: "object", ObjectFamily: strPtr("work"),
		ObjectKind: "worktree", ObjectID: strPtr(wtLive.String()), RepositoryID: strPtr(repoLive.String()),
		PayloadJSON: wrapEnvelope("worktree_instance_recorded", map[string]any{
			"worktree_instance_id":   wtLive.String(),
			"worktree_revision":      2,
			"repository_instance_id": repoLive.String(),
			"kind":                   "main",
			"lifecycle":              "active",
			"current_path":           "/work/live",
			"current_snapshot_id":    snapLive.String(),
			"recorded_at_us":         2010,
		}),
		Seq: seqWTLive, CodecTag: TagZstdDictV1,
	})
	// Purged repo worktree bait
	seqWTP := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:worktree:" + wtPurged.String(), RowClass: "object", ObjectFamily: strPtr("work"),
		ObjectKind: "worktree", ObjectID: strPtr(wtPurged.String()), RepositoryID: strPtr(repoPurged.String()),
		PayloadJSON: wrapEnvelope("worktree_instance_recorded", map[string]any{
			"worktree_instance_id":   wtPurged.String(),
			"worktree_revision":      1,
			"repository_instance_id": repoPurged.String(),
			"kind":                   "main",
			"lifecycle":              "active",
			"current_path":           "/work/purged",
			"recorded_at_us":         2011,
		}),
		Seq: seqWTP, CodecTag: TagZstdDictV1,
	})
	seqSnap := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:worktree_snapshot:" + snapLive.String(), RowClass: "object", ObjectFamily: strPtr("work"),
		ObjectKind: "worktree_snapshot", ObjectID: strPtr(snapLive.String()), RepositoryID: strPtr(repoLive.String()),
		PayloadJSON: wrapEnvelope("worktree_snapshot_recorded", map[string]any{
			"worktree_snapshot_id": snapLive.String(),
			"worktree_instance_id": wtLive.String(),
			"branch_ref":           "refs/heads/main",
			"head_oid":             "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"capture_status":       "complete",
			"captured_at_us":       2015,
		}),
		Seq: seqSnap, CodecTag: TagZstdDictV1,
	})

	// Task: rev1 only in journal_events (historical), rev2 in object_rows (current)
	seqTask1 := b.nextSeq()
	b.addJournalEvent(seqTask1, "task_recorded_v1", 2100, 2105, wrapEnvelope("task_recorded", map[string]any{
		"task_id": taskLive.String(), "revision_id": taskRev1.String(), "lifecycle": "active",
		"canonical_goal": "initial goal", "created_at_us": 2100,
	}), TagZstdDictV1)
	seqTask2 := b.nextSeq()
	task2JSON := wrapEnvelope("task_recorded", map[string]any{
		"task_id": taskLive.String(), "revision_id": taskRev2.String(), "lifecycle": "active",
		"canonical_goal": "EverTrace Go v2 migration task", "created_at_us": 2100,
	})
	b.addJournalEvent(seqTask2, "task_recorded_v1", 2110, 2115, task2JSON, TagZstdDictV1)
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:task:" + taskLive.String(), RowClass: "object", ObjectFamily: strPtr("work"),
		ObjectKind: "task", ObjectID: strPtr(taskLive.String()), CurrentRevID: strPtr(taskRev2.String()),
		PayloadJSON: task2JSON, Seq: seqTask2, CodecTag: TagZstdDictV1,
	})

	seqWS := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:workstream:" + wsLive.String(), RowClass: "object", ObjectFamily: strPtr("work"),
		ObjectKind: "workstream", ObjectID: strPtr(wsLive.String()), CurrentRevID: strPtr(wsRev.String()),
		RepositoryID: strPtr(repoLive.String()),
		PayloadJSON: wrapEnvelope("workstream_recorded", map[string]any{
			"workstream_id": wsLive.String(), "revision_id": wsRev.String(), "task_id": taskLive.String(),
			"repository_instance_id": repoLive.String(), "active_worktree_instance_id": wtLive.String(),
			"status": "active", "root_goal": "migrate", "workstream_goal": "store migrate",
			"target_family": "sqlite", "hypothesis_or_failure_family": "zstd", "acceptance_boundary": "parity",
		}),
		Seq: seqWS, CodecTag: TagZstdDictV1,
	})

	// Sessions (bare SessionImportCurrent JSON, not wrapped in JournalPayload!)
	seqSess1 := b.nextSeq()
	sessLiveRaw, _ := codec.MarshalCanonical(map[string]any{
		"session_id": "sess-live-01", "source_instance_id": "session-pi:s1", "revision": 3,
		"access_decision": nil, "body_state": "imported", "source_event_seq": seqSess1,
		"metadata": map[string]any{
			"source_path": "/home/xu/.pi/s1.jsonl", "source_format": "pi_session_jsonl",
			"started_at_us": 10000, "ended_at_us": 20000, "host": "pi", "title": "Migration session",
			"is_subagent": false, "source_missing": false,
			"workspace_resolution_kind": "repository", "resolved_repository_instance_id": repoLive.String(),
			"resolved_worktree_instance_id": wtLive.String(), "file_size": 1024, "file_mtime_us": 25000,
			"source_fingerprint": "fp1", "source_revision": "rev1", "parser_version": 2, "metadata_state": "ready",
		},
	})
	b.addObjectRow(legacyObjInsert{
		RowID: "runtime:session_import:session-pi:s1", RowClass: "runtime", ObjectKind: "session_import_current",
		SessionID: strPtr("sess-live-01"), RepositoryID: strPtr(repoLive.String()),
		PayloadJSON: string(sessLiveRaw), Seq: seqSess1, CodecTag: TagZstdDictV1,
	})
	// Session in purged repo -> MUST be filtered out!
	seqSessP := b.nextSeq()
	sessPurgedRaw, _ := codec.MarshalCanonical(map[string]any{
		"session_id": "sess-purged", "source_instance_id": "session-pi:sp", "revision": 1,
		"access_decision": nil, "body_state": "imported", "source_event_seq": seqSessP,
		"metadata": map[string]any{
			"source_path": "/home/xu/.pi/sp.jsonl", "source_format": "pi_session_jsonl",
			"workspace_resolution_kind": "repository", "resolved_repository_instance_id": repoPurged.String(),
			"file_size": 512, "file_mtime_us": 1000, "source_fingerprint": "fpp", "source_revision": "revp",
			"parser_version": 2, "metadata_state": "ready",
		},
	})
	b.addObjectRow(legacyObjInsert{
		RowID: "runtime:session_import:session-pi:sp", RowClass: "runtime", ObjectKind: "session_import_current",
		SessionID: strPtr("sess-purged"), RepositoryID: strPtr(repoPurged.String()),
		PayloadJSON: string(sessPurgedRaw), Seq: seqSessP, CodecTag: 0, // TEXT payload test!
	})

	// ---- Step 3: Atoms (live old+cur, deleted bait, purged-repo bait), Procedures, Core, Support, Checkpoint, Artifact ----
	addAtomRow := func(aid model.AtomID, rev model.RevisionID, parent *model.RevisionID, repo model.RepositoryID, kind, lifecycle, text string, tag byte) uint64 {
		seq := b.nextSeq()
		val := map[string]any{
			"atom_id": aid.String(), "revision_id": rev.String(), "parent_revision_id": parent,
			"kind": kind, "epistemic_status": "not_applicable", "lifecycle_status": lifecycle,
			"authority": "user_explicit",
			"value": map[string]any{
				"text": text, "subject": "storage", "predicate": "requires",
				"object": "zero_cgo", "qualifiers": []any{}, "critical_revision_refs": []any{},
			},
			"scope":                   map[string]any{"kind": "repository", "repository_instance_id": repo.String()},
			"condition_ir_version":    1,
			"applicability_expr":      map[string]any{"kind": "always"},
			"validity_interval":       map[string]any{"valid_from_us": 3000, "valid_until_us": nil},
			"provenance":              []string{"user_asserted"},
			"source_observation_refs": []string{obsRef.String()},
			"evidence_refs":           []string{obsRef.String()},
			"created_at_us":           3000,
		}
		env := wrapEnvelope("atom_recorded", val)
		b.addJournalEvent(seq, "atom_recorded_v1", 3000+int64(seq), 3100+int64(seq), env, tag)
		b.addObjectRow(legacyObjInsert{
			RowID: "object:atom:atom_revision:" + rev.String(), RowClass: "object", ObjectFamily: strPtr("atom"),
			ObjectKind: "atom_revision", ObjectID: strPtr(aid.String()), CurrentRevID: strPtr(rev.String()),
			Lifecycle: strPtr(lifecycle), SupportState: strPtr("valid"), RepositoryID: strPtr(repo.String()),
			PayloadJSON: env, Seq: seq, CodecTag: tag,
		})
		return seq
	}
	addAtomRow(atomLive, atomLiveRevOld, nil, repoLive, "constraint", "superseded", "old constraint text", TagZstdPlain)
	addAtomRow(atomLive, atomLiveRevCur, &atomLiveRevOld, repoLive, "constraint", "active", "中文记忆检索 约束规则 S19_PARITY_TOKEN", TagZstdDictV1)
	addAtomRow(atomDeleted, atomDeletedRev, nil, repoLive, "decision", "active", "FORGOTTEN_SECRET_DO_NOT_RESURRECT", TagZstdDictV1)
	addAtomRow(atomPurgedRepo, atomPurgedRepoRev, nil, repoPurged, "failure", "active", "PURGED_REPO_SECRET_DO_NOT_RESURRECT", TagZstdDictV1)

	// Active procedure (using Rust ProcedureScope field name `repository_id`!) + Deleted procedure bait
	addProcRow := func(pid model.ProcedureID, rev model.RevisionID, title string) {
		seq := b.nextSeq()
		val := map[string]any{
			"procedure_id": pid.String(), "revision_id": rev.String(), "parent_revision_id": nil,
			"revision_generation": 1, "source_watermark": 10, "created_at_us": 3500,
			"draft": map[string]any{
				"scope": map[string]any{"kind": "repository", "repository_id": repoLive.String()},
				"title": title, "summary": "Verify SQLite WAL migration safely",
				"kind": "workflow", "condition_ir_version": 1,
				"when": map[string]any{
					"goals": []string{"migrate"}, "targets": []string{"sqlite"},
					"signals": []string{"evsj"}, "stage": "verify",
					"requires": []string{}, "excludes": []string{},
				},
				"applicability_expr":    map[string]any{"op": "eq", "field": "revision_active", "value": map[string]any{"kind": "boolean", "value": true}},
				"avoid_expr":            map[string]any{"op": "eq", "field": "revision_active", "value": map[string]any{"kind": "boolean", "value": false}},
				"completion_expr":       map[string]any{"op": "eq", "field": "verifier_state", "value": map[string]any{"kind": "text", "value": "passed"}},
				"actions":               map[string]any{"stages": []string{"run dry-run"}, "branches": []any{}, "avoid": []string{}},
				"done":                  map[string]any{"success": []string{"integrity ok"}, "abort": []string{"sha256 changed"}, "verify": []string{"go test -race"}},
				"pitfalls":              []string{"raw zstd dict"},
				"evidence_refs":         []string{obsRef.String()},
				"support_revision_refs": []string{},
			},
		}
		b.addObjectRow(legacyObjInsert{
			RowID: "object:procedure:" + pid.String() + ":" + rev.String(), RowClass: "object", ObjectFamily: strPtr("procedure"),
			ObjectKind: "procedure_revision", ObjectID: strPtr(pid.String()), CurrentRevID: strPtr(rev.String()),
			PublicationState: strPtr("active_stable"), SupportState: strPtr("valid"), RepositoryID: strPtr(repoLive.String()),
			PayloadJSON: wrapEnvelope("procedure_revision_recorded", val), Seq: seq, CodecTag: TagZstdDictV1,
		})
	}
	addProcRow(procLive, procLiveRev, "Safe SQLite Migration Runbook")
	addProcRow(procDeleted, procDeletedRev, "DELETED_PROC_DO_NOT_RESURRECT")

	// Core membership + support contract + 2 validations (gen 2 must win!) + checkpoint + artifact (with secret external_reference)
	seqCM := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:atom:core_membership:" + cmLiveRev.String(), RowClass: "object", ObjectFamily: strPtr("atom"),
		ObjectKind: "core_membership", ObjectID: strPtr(cmLive.String()), CurrentRevID: strPtr(cmLiveRev.String()),
		PayloadJSON: wrapEnvelope("core_membership_recorded", map[string]any{
			"core_membership_id": cmLive.String(), "membership_revision_id": cmLiveRev.String(),
			"atom_revision_id":     atomLiveRevCur.String(),
			"scope_identity":       map[string]any{"kind": "repository", "id": repoLive.String()},
			"support_contract_ref": scRev.String(), "active": true,
		}),
		Seq: seqCM, CodecTag: TagZstdDictV1,
	})
	seqSC := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:atom:global_support_contract:" + scRev.String(), RowClass: "object", ObjectFamily: strPtr("atom"),
		ObjectKind: "global_support_contract", ObjectID: strPtr(scRev.String()),
		PayloadJSON: wrapEnvelope("global_support_contract_recorded", map[string]any{
			"support_contract_revision_id": scRev.String(), "successor_revision_or_membership_ref": cmLiveRev.String(),
		}),
		Seq: seqSC, CodecTag: TagZstdDictV1,
	})
	seqV1 := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:atom:global_support_validation:" + valRev1.String(), RowClass: "object", ObjectFamily: strPtr("atom"),
		ObjectKind: "global_support_validation", ObjectID: strPtr(valRev1.String()),
		PayloadJSON: wrapEnvelope("global_support_validation_recorded", map[string]any{
			"validation_revision_id": valRev1.String(), "support_contract_ref": scRev.String(),
			"dependency_generation": 1, "state": "revalidation_pending",
		}),
		Seq: seqV1, CodecTag: TagZstdDictV1,
	})
	seqV2 := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:atom:global_support_validation:" + valRev2.String(), RowClass: "object", ObjectFamily: strPtr("atom"),
		ObjectKind: "global_support_validation", ObjectID: strPtr(valRev2.String()),
		PayloadJSON: wrapEnvelope("global_support_validation_recorded", map[string]any{
			"validation_revision_id": valRev2.String(), "support_contract_ref": scRev.String(),
			"dependency_generation": 2, "state": "valid",
		}),
		Seq: seqV2, CodecTag: TagZstdDictV1,
	})
	seqCP := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:work_checkpoint:" + epClosedRev.String(), RowClass: "object", ObjectFamily: strPtr("work"),
		ObjectKind: "work_checkpoint", ObjectID: strPtr(epClosedRev.String()),
		PayloadJSON: wrapEnvelope("work_checkpoint_recorded", map[string]any{
			"episode_id": epClosed.String(), "episode_revision_id": epClosedRev.String(), "source_watermark": 50,
		}),
		Seq: seqCP, CodecTag: TagZstdDictV1,
	})
	artID := model.NewWorkArtifactID()
	artRev := model.NewRevisionID()
	seqArt := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:work_artifact:" + artRev.String(), RowClass: "object", ObjectFamily: strPtr("work"),
		ObjectKind: "work_artifact", ObjectID: strPtr(artID.String()), CurrentRevID: strPtr(artRev.String()),
		RepositoryID: strPtr(repoLive.String()),
		PayloadJSON: wrapEnvelope("work_artifact_recorded", map[string]any{
			"work_artifact_id": artID.String(),
			"revision": map[string]any{
				"revision_id":        artRev.String(),
				"logical_name":       "safe-migration-report",
				"media_type":         "text/plain",
				"payload_status":     "metadata_only",
				"external_reference": "ARTIFACT_SECRET_NEVER_INDEX_IN_FTS",
				"created_at_us":      3600,
			},
		}),
		Seq: seqArt, CodecTag: TagZstdDictV1,
	})

	// ---- Step 4: ALL Proposals (accepted, pending atom, pending proc, deferred, 2 REJECTED with Rust dummy fingerprints!) ----
	// Build rejected atom proposal with a Rust-era dummy [0x99;32] fingerprint!
	rejAtomPropID := model.NewRevisionProposalID()
	rejAtomPropRev := model.NewRevisionID()
	rejAtomDraft := model.AtomDraft{
		Kind:            model.AtomKindFact,
		EpistemicStatus: model.EpistemicUnverified,
		Value: model.AtomValue{
			Text:                 "Do not use modernc sqlite driver",
			Subject:              "sqlite",
			Predicate:            "driver_choice",
			Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
			CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		},
		Scope:                   model.RepositoryScope(repoLive),
		ApplicabilityExpr:       model.ApplicabilityAlways(),
		ValidityInterval:        model.ValidityInterval{ValidFromUS: 4000},
		Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceLlmDerived},
		SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{obsRef},
		EvidenceRefs:            codec.NonNilSlice[string]{obsRef.String()},
		SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
	rejReason := "user_rejected_in_webui"
	rejTime := int64(4500)
	rejAtomProp := model.RevisionProposal{
		ProposalID:         rejAtomPropID,
		ProposalRevisionID: rejAtomPropRev,
		TargetKind:         model.ProposalTargetAtom,
		Operation:          model.ProposalOpCreate,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &rejAtomDraft},
		},
		EvidenceRefs:     codec.NonNilSlice[string]{obsRef.String()},
		SourceCohortRefs: codec.NonNilSlice[string]{obsRef.String()},
		SourceCohortHash: [32]byte{0xaa}, // stale/legacy hash — must be recomputed!
		Fingerprint:      [32]byte{0x99}, // Rust toml::to_string fingerprint — MUST be recomputed to Go v2 ETC1!
		Eligibility:      model.EligibilityManualRequired,
		Status:           model.ProposalStatusRejected,
		WaitingOn:        codec.NonNilSlice[model.ProposalWaitingOn]{},
		ReviewReason:     &rejReason,
		CreatedBy:        model.ProposalCreatedByAgent,
		CreatedAtUS:      4000,
		ReviewedAtUS:     &rejTime,
	}
	sealedRejAtom := rejAtomProp
	if err := sealedRejAtom.Seal(); err != nil {
		t.Fatal(err)
	}
	expectedRejAtomKey := sealedRejAtom.SuppressionKey()
	seqRejAtom := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:revision_proposal:revision_proposal_revision:" + rejAtomPropRev.String(), RowClass: "object",
		ObjectFamily: strPtr("revision_proposal"), ObjectKind: "revision_proposal_revision",
		ObjectID: strPtr(rejAtomPropID.String()), CurrentRevID: strPtr(rejAtomPropRev.String()),
		Lifecycle: strPtr("rejected"), RepositoryID: strPtr(repoLive.String()),
		PayloadJSON: wrapEnvelope("revision_proposal_recorded", rejAtomProp), Seq: seqRejAtom, CodecTag: TagZstdDictV1,
	})

	// Rejected procedure proposal serialized in Rust ProcedureScope format (`repository_id`)!
	rejProcPropID := model.NewRevisionProposalID()
	rejProcPropRev := model.NewRevisionID()
	seqRejProc := b.nextSeq()
	rejProcRaw := map[string]any{
		"proposal_id":                 rejProcPropID.String(),
		"proposal_revision_id":        rejProcPropRev.String(),
		"parent_proposal_revision_id": nil,
		"target_kind":                 "procedure",
		"target_id":                   nil,
		"base_revision_id":            nil,
		"operation":                   "create",
		"payload": map[string]any{
			"kind": "procedure",
			"value": map[string]any{
				"operation": "create",
				"draft": map[string]any{
					"scope":                map[string]any{"kind": "repository", "repository_id": repoLive.String()},
					"title":                "Rejected Procedure Draft",
					"summary":              "Should stay suppressed after migration",
					"kind":                 "workflow",
					"condition_ir_version": 1,
					"when": map[string]any{
						"goals": []string{"test"}, "targets": []string{"db"}, "signals": []string{"err"},
						"stage": "verify", "requires": []string{}, "excludes": []string{},
					},
					"applicability_expr":    map[string]any{"op": "eq", "field": "revision_active", "value": map[string]any{"kind": "boolean", "value": true}},
					"avoid_expr":            map[string]any{"op": "eq", "field": "revision_active", "value": map[string]any{"kind": "boolean", "value": false}},
					"completion_expr":       map[string]any{"op": "eq", "field": "verifier_state", "value": map[string]any{"kind": "text", "value": "passed"}},
					"actions":               map[string]any{"stages": []string{"step1"}, "branches": []any{}, "avoid": []string{}},
					"done":                  map[string]any{"success": []string{"ok"}, "abort": []string{"fail"}, "verify": []string{"check"}},
					"pitfalls":              []string{},
					"evidence_refs":         []string{obsRef.String()},
					"support_revision_refs": []string{},
				},
			},
		},
		"evidence_refs":      []string{obsRef.String()},
		"source_cohort_refs": []string{obsRef.String()},
		"source_cohort_hash": [32]byte{0x11},
		"fingerprint":        [32]byte{0x88}, // Rust toml fingerprint — MUST be recomputed!
		"eligibility":        "manual_required",
		"status":             "rejected",
		"waiting_on":         []string{},
		"review_reason":      "rejected_noise",
		"created_by":         "agent",
		"acceptance":         nil,
		"created_at_us":      4100,
		"reviewed_at_us":     4600,
	}
	b.addObjectRow(legacyObjInsert{
		RowID: "object:revision_proposal:revision_proposal_revision:" + rejProcPropRev.String(), RowClass: "object",
		ObjectFamily: strPtr("revision_proposal"), ObjectKind: "revision_proposal_revision",
		ObjectID: strPtr(rejProcPropID.String()), CurrentRevID: strPtr(rejProcPropRev.String()),
		Lifecycle: strPtr("rejected"), RepositoryID: strPtr(repoLive.String()),
		PayloadJSON: wrapEnvelope("revision_proposal_recorded", rejProcRaw), Seq: seqRejProc, CodecTag: TagZstdDictV1,
	})

	// Pending atom proposal + Pending procedure proposal + Accepted atom proposal (with Rust-only procedure_coverage!) + Deferred proposal
	pendAtomPropID := model.NewRevisionProposalID()
	pendAtomPropRev := model.NewRevisionID()
	pendAtomProp := rejAtomProp
	pendAtomProp.ProposalID = pendAtomPropID
	pendAtomProp.ProposalRevisionID = pendAtomPropRev
	pendAtomProp.Status = model.ProposalStatusPending
	pendAtomProp.ReviewReason = nil
	pendAtomProp.ReviewedAtUS = nil
	seqPendAtom := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:revision_proposal:revision_proposal_revision:" + pendAtomPropRev.String(), RowClass: "object",
		ObjectFamily: strPtr("revision_proposal"), ObjectKind: "revision_proposal_revision",
		ObjectID: strPtr(pendAtomPropID.String()), CurrentRevID: strPtr(pendAtomPropRev.String()),
		Lifecycle: strPtr("pending"), RepositoryID: strPtr(repoLive.String()),
		PayloadJSON: wrapEnvelope("revision_proposal_recorded", pendAtomProp), Seq: seqPendAtom, CodecTag: TagZstdDictV1,
	})

	pendProcPropID := model.NewRevisionProposalID()
	pendProcPropRev := model.NewRevisionID()
	pendProcRaw := make(map[string]any)
	for k, v := range rejProcRaw {
		pendProcRaw[k] = v
	}
	pendProcRaw["proposal_id"] = pendProcPropID.String()
	pendProcRaw["proposal_revision_id"] = pendProcPropRev.String()
	pendProcRaw["status"] = "pending"
	pendProcRaw["review_reason"] = nil
	pendProcRaw["reviewed_at_us"] = nil
	seqPendProc := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:revision_proposal:revision_proposal_revision:" + pendProcPropRev.String(), RowClass: "object",
		ObjectFamily: strPtr("revision_proposal"), ObjectKind: "revision_proposal_revision",
		ObjectID: strPtr(pendProcPropID.String()), CurrentRevID: strPtr(pendProcPropRev.String()),
		Lifecycle: strPtr("pending"), RepositoryID: strPtr(repoLive.String()),
		PayloadJSON: wrapEnvelope("revision_proposal_recorded", pendProcRaw), Seq: seqPendProc, CodecTag: TagZstdDictV1,
	})

	accPropID := model.NewRevisionProposalID()
	accPropRev := model.NewRevisionID()
	accBaseRev := model.NewRevisionID()
	accRaw := map[string]any{
		"proposal_id": accPropID.String(), "proposal_revision_id": accPropRev.String(),
		"parent_proposal_revision_id": accBaseRev.String(), "target_kind": "atom", "target_id": nil,
		"base_revision_id": nil, "operation": "create",
		"payload": map[string]any{
			"kind":  "atom",
			"value": map[string]any{"operation": "create", "draft": rejAtomDraft},
		},
		"evidence_refs": []string{obsRef.String()}, "source_cohort_refs": []string{obsRef.String()},
		"source_cohort_hash": [32]byte{0x01}, "fingerprint": [32]byte{0x02},
		"eligibility": "manual_required", "status": "accepted", "waiting_on": []string{},
		"review_reason": nil, "created_by": "agent", "created_at_us": 4200, "reviewed_at_us": 4300,
		"acceptance": map[string]any{
			"reviewer_identity": "web:local", "acceptance_event_ref": "ev:web:1",
			"reviewed_proposal_revision_id": accBaseRev.String(), "reviewed_fingerprint": [32]byte{0x02},
			"accepted_target": map[string]any{
				"kind": "atom", "atom_id": atomLive.String(), "atom_revision_id": atomLiveRevCur.String(),
				"structure_hash": [32]byte{0x03},
			},
			"authority_basis": map[string]any{
				"kind": "web_acceptance", "user_source_observation_ref": obsRef.String(),
				"authorized_scope_ceiling": map[string]any{"kind": "repository", "repository_instance_id": repoLive.String()},
				"intent": map[string]any{
					"reviewed_frontier":  10,
					"review_digest":      [32]byte{0x04},
					"procedure_coverage": map[string]any{"legacy_rust_only": true}, // must be tolerated & stripped!
				},
			},
			"accepted_at_us": 4300,
		},
	}
	seqAcc := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:revision_proposal:revision_proposal_revision:" + accPropRev.String(), RowClass: "object",
		ObjectFamily: strPtr("revision_proposal"), ObjectKind: "revision_proposal_revision",
		ObjectID: strPtr(accPropID.String()), CurrentRevID: strPtr(accPropRev.String()),
		Lifecycle: strPtr("accepted"), RepositoryID: strPtr(repoLive.String()),
		PayloadJSON: wrapEnvelope("revision_proposal_recorded", accRaw), Seq: seqAcc, CodecTag: TagZstdDictV1,
	})

	// Proposal targeting deleted atom -> MUST be filtered out!
	delPropID := model.NewRevisionProposalID()
	delPropRev := model.NewRevisionID()
	delProp := pendAtomProp
	delProp.ProposalID = delPropID
	delProp.ProposalRevisionID = delPropRev
	delProp.Operation = model.ProposalOpReplace
	delProp.TargetID = &model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: atomDeleted}
	delProp.BaseRevisionID = &atomDeletedRev
	delProp.Payload = model.ProposalPayload{
		Kind: model.ProposalTargetAtom,
		Atom: &model.AtomProposalPayload{Operation: model.ProposalOpReplace, Draft: &rejAtomDraft},
	}
	seqDelProp := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:revision_proposal:revision_proposal_revision:" + delPropRev.String(), RowClass: "object",
		ObjectFamily: strPtr("revision_proposal"), ObjectKind: "revision_proposal_revision",
		ObjectID: strPtr(delPropID.String()), CurrentRevID: strPtr(delPropRev.String()),
		Lifecycle: strPtr("pending"), RepositoryID: strPtr(repoLive.String()),
		PayloadJSON: wrapEnvelope("revision_proposal_recorded", delProp), Seq: seqDelProp, CodecTag: TagZstdDictV1,
	})

	// ---- Step 5: Closed & Open Episodes, Digests, Succeeded/Failed Runs, Dormant Scenarios/Wiki, Recall, Jobs ----
	seqEpClosed := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:work_episode:" + epClosedRev.String(), RowClass: "object", ObjectFamily: strPtr("work"),
		ObjectKind: "work_episode", ObjectID: strPtr(epClosed.String()), CurrentRevID: strPtr(epClosedRev.String()),
		Lifecycle: strPtr("closed"), RepositoryID: strPtr(repoLive.String()),
		PayloadJSON: wrapEnvelope("work_episode_recorded", map[string]any{
			"episode_id": epClosed.String(), "revision_id": epClosedRev.String(),
			"task_id": taskLive.String(), "workstream_id": wsLive.String(),
			"repository_instance_id": repoLive.String(), "worktree_instance_id": wtLive.String(),
			"lifecycle_status": "closed", "boundary_status": "confirmed",
			"source_watermark": 50, "semantic_watermark": 50,
			"session_ids": []string{"sess-live-01"}, "open_loops": []string{"verify cutover"},
			"semantic_digest_refs": []string{digLLM.String()},
			"phase_contract": map[string]any{
				"local_goal": "完成中文迁移闭环", "phase_kind": "verify", "phase_label": "verify",
				"primary_targets": []string{"internal/migrate"}, "acceptance_boundary": "tests green",
				"expected_state_transition": "ready",
			},
		}),
		Seq: seqEpClosed, CodecTag: TagZstdDictV1,
	})
	seqEpOpen := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:work_episode:" + epOpenRev.String(), RowClass: "object", ObjectFamily: strPtr("work"),
		ObjectKind: "work_episode", ObjectID: strPtr(epOpen.String()), CurrentRevID: strPtr(epOpenRev.String()),
		Lifecycle: strPtr("open"), RepositoryID: strPtr(repoLive.String()),
		PayloadJSON: wrapEnvelope("work_episode_recorded", map[string]any{
			"episode_id": epOpen.String(), "revision_id": epOpenRev.String(),
			"task_id": taskLive.String(), "workstream_id": wsLive.String(),
			"repository_instance_id": repoLive.String(), "lifecycle_status": "open", "boundary_status": "provisional",
			"source_watermark": 60, "semantic_watermark": 0, "session_ids": []string{"sess-live-01"},
			"phase_contract": map[string]any{"local_goal": "OPEN_EPISODE_MUST_NOT_BE_IN_FTS", "phase_kind": "orient", "phase_label": "orient"},
		}),
		Seq: seqEpOpen, CodecTag: TagZstdDictV1,
	})

	addDigest := func(did model.SemanticDigestID, status, insight string) {
		seq := b.nextSeq()
		b.addObjectRow(legacyObjInsert{
			RowID: "object:work:semantic_digest:" + did.String(), RowClass: "object", ObjectFamily: strPtr("work"),
			ObjectKind: "semantic_digest", ObjectID: strPtr(did.String()), RepositoryID: strPtr(repoLive.String()),
			PayloadJSON: wrapEnvelope("semantic_digest_recorded", map[string]any{
				"semantic_digest_id": did.String(), "episode_id": epClosed.String(), "task_id": taskLive.String(),
				"repository_id": repoLive.String(), "worktree_id": wtLive.String(),
				"from_watermark": 1, "to_watermark": 50, "trigger": "episode_finalization",
				"status": status, "created_at_us": 5000, "selected_direct_refs": []string{obsRef.String()},
				"application": map[string]any{
					"key_insight":    insight,
					"decision_delta": []any{map[string]any{"label": "zstd", "value": "use raw dict", "direct_refs": []string{obsRef.String()}}},
				},
			}),
			Seq: seq, CodecTag: TagZstdDictV1,
		})
	}
	addDigest(digLLM, "llm_enriched", "使用原始字典解码成功")
	addDigest(digDet, "deterministic_only", "deterministic summary")

	// Derivation runs: 1 succeeded + 2 failed/rejected (skipped!)
	for _, runSpec := range []struct {
		id     string
		status string
	}{
		{"srun:01960000-0000-7000-8000-000000000001", "succeeded"},
		{"srun:01960000-0000-7000-8000-000000000002", "provider_failed"},
		{"srun:01960000-0000-7000-8000-000000000003", "schema_rejected"},
	} {
		seq := b.nextSeq()
		b.addObjectRow(legacyObjInsert{
			RowID: "object:work:semantic_derivation_run:" + runSpec.id, RowClass: "object", ObjectFamily: strPtr("work"),
			ObjectKind: "semantic_derivation_run", ObjectID: strPtr(runSpec.id),
			PayloadJSON: wrapEnvelope("semantic_derivation_run_recorded", map[string]any{
				"derivation_run_id": runSpec.id, "episode_id": epClosed.String(),
				"to_watermark": 50, "status": runSpec.status, "created_at_us": 5100, "usage": map[string]any{"calls": 1},
			}),
			Seq: seq, CodecTag: TagZstdDictV1,
		})
	}

	// Dormant scenarios & wiki_pages (MUST be skipped & counted)
	for i := 1; i <= 2; i++ {
		seq := b.nextSeq()
		id := fmt.Sprintf("scn:01960000-0000-7000-8000-00000000000%d", i)
		b.addObjectRow(legacyObjInsert{
			RowID: "object:work:scenario:" + id, RowClass: "object", ObjectFamily: strPtr("work"),
			ObjectKind: "scenario", ObjectID: strPtr(id), PayloadJSON: `{}`, Seq: seq, CodecTag: 0,
		})
	}
	seqWiki := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "projection:wiki:wiki:1", RowClass: "projection", ObjectKind: "wiki_projection",
		PayloadJSON: `{}`, Seq: seqWiki, CodecTag: 0,
	})

	// Recall need (claimed_for_boundary + retrieval_claimed -> downgraded!) & leased job (-> queued!)
	seqNeed := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "runtime:recall_need:need:1", RowClass: "runtime", ObjectKind: "recall_need",
		PayloadJSON: wrapEnvelope("recall_need", map[string]any{
			"recall_need_id": "need:1", "revision_id": atomLiveRevCur.String(), "session_id": "sess-live-01",
			"execution_lane_id": "lane:1", "task_id": taskLive.String(), "workstream_id": wsLive.String(),
			"episode_revision_id": epClosedRev.String(), "repository_id": repoLive.String(),
			"obligation_state": "active", "delivery_state": "claimed_for_boundary", "agent_response": "retrieval_claimed",
		}),
		Seq: seqNeed, CodecTag: TagZstdDictV1,
	})
	seqJob := b.nextSeq()
	leaseUntil := int64(999999)
	b.addObjectRow(legacyObjInsert{
		RowID: "runtime:job:job-leased-1", RowClass: "runtime", ObjectKind: "job_state",
		PayloadJSON: wrapEnvelope("job_state", map[string]any{
			"job_id": "job-leased-1", "idempotency_key": "idem-1", "kind": "semantic_synthesis_v1",
			"target_revision": epClosedRev.String(), "target_watermark": 50, "target_generation": 1,
			"algorithm_revision": "v1", "priority": 0, "state": "leased", "attempt": 2,
			"lease_until_us": leaseUntil, "backoff_until_us": nil, "config_hash": [32]byte{0x55},
			"budget": map[string]any{"max_items": 1},
		}),
		Seq: seqJob, CodecTag: TagZstdDictV1,
	})

	// Relations (3 live + 1 touching deleted atom -> filtered out!)
	b.addRelation("episode_to_task", epClosed.String(), taskLive.String(), b.nextSeq())
	b.addRelation("episode_to_workstream", epClosed.String(), wsLive.String(), b.nextSeq())
	b.addRelation("atom_from_source_observation", atomLiveRevCur.String(), obsRef.String(), b.nextSeq())
	b.addRelation("atom_from_source_observation", atomDeletedRev.String(), obsRef.String(), b.nextSeq()) // MUST be omitted!

	// Referenced observation + receipt + surface (retained even when IncludeRawEvidence == false)
	// Plus an unreferenced observation + receipt (skipped when IncludeRawEvidence == false).
	obsUnref, _ := model.DeriveSourceObservationID("session-pi:s1", "rev1", "bytes:128..256")
	recUnref, _ := model.DeriveSourceReceiptID("session-pi:s1", "rev1", "bytes:128..256")
	addEvidence := func(recID model.SourceReceiptID, obsID model.SourceObservationID, seqNum int64, text string) {
		s1 := b.nextSeq()
		b.addObjectRow(legacyObjInsert{
			RowID: "object:evidence:source_receipt:" + recID.String(), RowClass: "object", ObjectFamily: strPtr("evidence"),
			ObjectKind: "source_receipt", ObjectID: strPtr(recID.String()), SessionID: strPtr("sess-live-01"),
			RepositoryID: strPtr(repoLive.String()),
			PayloadJSON: wrapEnvelope("source_receipt_recorded", map[string]any{
				"source_receipt_id": recID.String(), "source_observation_id": obsID.String(),
				"source_instance_id": "session-pi:s1", "source_revision": "rev1",
				"source_record_identity": fmt.Sprintf("bytes:%d..%d", seqNum*100, seqNum*100+99),
				"source_session_ref":     "sess-live-01", "source_kind": "pi_session_jsonl",
				"identity_domain": "pi-session-jsonl-v1", "observation_role": "message",
				"archive_mode": "external_indexed", "source_sequence": seqNum,
				"cas_ref":          "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
				"protected_length": len(text), "original_length": len(text),
				"event_time_us": 6000 + seqNum, "recorded_at_us": 6000 + seqNum,
				"repository_instance_id": repoLive.String(), "worktree_instance_id": wtLive.String(),
			}),
			Seq: s1, CodecTag: TagZstdDictV1,
		})
		s2 := b.nextSeq()
		b.addObjectRow(legacyObjInsert{
			RowID: "object:evidence:source_observation:" + obsID.String(), RowClass: "object", ObjectFamily: strPtr("evidence"),
			ObjectKind: "source_observation", ObjectID: strPtr(obsID.String()),
			PayloadJSON: wrapEnvelope("source_observation_recorded", map[string]any{
				"source_observation_id": obsID.String(), "source_receipt_ref": recID.String(),
			}),
			Seq: s2, CodecTag: TagZstdDictV1,
		})
		s3 := b.nextSeq()
		spanHashBytes, _ := model.DeriveEvidenceSpanHash(obsID, 1, text)
		b.addObjectRow(legacyObjInsert{
			RowID: "projection:evidence_surface:" + obsID.String(), RowClass: "projection", ObjectKind: "evidence_surface",
			PayloadJSON: wrapEnvelope("evidence_surface_recorded", map[string]any{
				"source_observation_revision_ref": obsID.String(), "source_role": "imported",
				"content_trust": "imported_claim", "capture_completeness": "complete",
				"canonicalization_version": 1, "span_hash": fmt.Sprintf("%x", spanHashBytes),
				"protected_text": text,
			}),
			Seq: s3, CodecTag: TagZstdDictV1,
		})
	}
	addEvidence(recRef, obsRef, 1, "引用证据消息 内容验证")
	addEvidence(recUnref, obsUnref, 2, "unreferenced raw message")

	finalFrontier := b.seq
	b.sealMeta(finalFrontier)
	dev, ino := b.checkpointAndClose()

	// Seed vitality.sqlite matching source DB (dev, ino) & frontier.
	createVitalityDB(t, b.dataDir, fmt.Sprintf("%d:%d", dev, ino), int64(finalFrontier), 888888, false, func(conn *sqlite3.Conn) {
		// Live atom vitality + deleted atom vitality (filtered out!) + live proc dormant vitality
		_ = sqliteutil.Exec(
			conn,
			`INSERT INTO memory_vitality (object_kind, object_id, state, strong_use_count, fade_multiplier_bps, updated_at_us)`+
				` VALUES ('atom', ?, 'active', 3, 10000, 7000)`,
			atomLive.String(),
		)
		_ = sqliteutil.Exec(
			conn,
			`INSERT INTO memory_vitality (object_kind, object_id, state, strong_use_count, fade_multiplier_bps, updated_at_us)`+
				` VALUES ('atom', ?, 'active', 1, 10000, 7001)`,
			atomDeleted.String(),
		)
		_ = sqliteutil.Exec(
			conn,
			`INSERT INTO memory_vitality (object_kind, object_id, state, dormant_at_us, dormant_reason, fade_multiplier_bps, updated_at_us)`+
				` VALUES ('procedure', ?, 'dormant', 7002, 'idle_expired', 2500, 7002)`,
			procLive.String(),
		)
		// Proposal audits: 1 live pending proposal + 1 deleted proposal (filtered out!)
		_ = sqliteutil.Exec(
			conn,
			`INSERT INTO proposal_audit_counts (proposal_id, proposal_revision_id, deep_dream_ignore_count, recurrence_count,`+
				` last_recurred_at_us, updated_at_us) VALUES (?, ?, 2, 5, 7100, 7200)`,
			pendAtomPropID.String(), pendAtomPropRev.String(),
		)
		_ = sqliteutil.Exec(
			conn,
			`INSERT INTO proposal_audit_counts (proposal_id, proposal_revision_id, deep_dream_ignore_count, recurrence_count,`+
				` last_recurred_at_us, updated_at_us) VALUES (?, ?, 1, 1, 7100, 7200)`,
			delPropID.String(), delPropRev.String(),
		)
		// Negative pairs: 1 live-live + 1 live-deleted (filtered out!)
		_ = sqliteutil.Exec(
			conn,
			`INSERT INTO deep_dream_negative_pairs (pair_key, left_id, left_rev, right_id, right_rev, updated_at_us)`+
				` VALUES ('v1:repo:live', ?, ?, ?, ?, 7300)`,
			atomLive.String(), atomLiveRevCur.String(), procLive.String(), procLiveRev.String(),
		)
		_ = sqliteutil.Exec(
			conn,
			`INSERT INTO deep_dream_negative_pairs (pair_key, left_id, left_rev, right_id, right_rev, updated_at_us)`+
				` VALUES ('v1:repo:dead', ?, ?, ?, ?, 7301)`,
			atomLive.String(), atomLiveRevCur.String(), atomDeleted.String(), atomDeletedRev.String(),
		)
	})

	// Capture source SHA-256 before any migration runs.
	srcDBSHA, _, err := hashRegularFileNoFollow(b.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	srcVitSHA, _, err := hashRegularFileNoFollow(filepath.Join(b.dataDir, "runtime", "vitality.sqlite"))
	if err != nil {
		t.Fatal(err)
	}

	// ---- Phase A: Dry-Run Migration ----
	targetDir := filepath.Join(filepath.Dir(b.dataDir), "v2-target")
	dryReportPath := filepath.Join(filepath.Dir(b.dataDir), "dry-report.json")
	dryReport, err := Migrate(context.Background(), MigrateOptions{
		SourceDataDir:  b.dataDir,
		TargetDataDir:  targetDir,
		DryRun:         true,
		ReportJSONPath: dryReportPath,
	})
	if err != nil {
		t.Fatalf("Migrate dry-run failed: %v", err)
	}
	if _, err := os.Lstat(targetDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dry-run must NOT create TargetDataDir, stat err=%v", err)
	}
	if !dryReport.SourceZeroMutationVerified || dryReport.SourceEvertraceSHA256Before != srcDBSHA || dryReport.SourceEvertraceSHA256After != srcDBSHA {
		t.Fatalf("dry-run source SHA-256 verification failed: %+v", dryReport)
	}
	if dryReport.SourceVitalitySHA256Before != srcVitSHA || dryReport.SourceVitalitySHA256After != srcVitSHA {
		t.Fatalf("dry-run vitality SHA-256 verification failed: %+v", dryReport)
	}
	if st, err := os.Stat(dryReportPath); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("dry-run report file stat=%v err=%v want mode 0600", st, err)
	}
	// Assert zero sidecars materialized in source dir!
	for _, side := range []string{b.dbPath + "-wal", b.dbPath + "-shm"} {
		if _, err := os.Lstat(side); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("read-only migration created sidecar %s", side)
		}
	}

	// ---- Phase B: Live Migration (IncludeRawEvidence: false) ----
	liveReportPath := filepath.Join(filepath.Dir(b.dataDir), "live-report.json")
	report, err := Migrate(context.Background(), MigrateOptions{
		SourceDataDir:  b.dataDir,
		TargetDataDir:  targetDir,
		DryRun:         false,
		ReportJSONPath: liveReportPath,
	})
	if err != nil {
		t.Fatalf("Migrate live failed: %v", err)
	}

	// Verify exact counts & zero mutation proof!
	if !report.SourceZeroMutationVerified || report.SourceEvertraceSHA256Before != srcDBSHA || report.SourceEvertraceSHA256After != srcDBSHA {
		t.Fatalf("live source SHA-256 mismatch: %+v", report)
	}
	c := report.Counts
	if c.ObjectDeletions != 2 || c.ScopePurges != 1 || c.SuppressionHashes != 1 {
		t.Fatalf("unexpected tombstone counts: %+v", c)
	}
	if c.Repositories != 2 || c.Worktrees != 1 || c.WorktreeSnapshots != 1 || c.Tasks != 1 || c.Workstreams != 1 || c.Sessions != 1 {
		t.Fatalf("unexpected workspace counts: %+v", c)
	}
	if c.AtomsTotal != 2 || c.AtomsCurrent != 1 || c.AtomsActive != 1 || c.AtomKinds["constraint"] != 1 {
		t.Fatalf("unexpected atom counts: %+v", c)
	}
	if c.ProceduresCurrent != 1 || c.CoreMemberships != 1 || c.SupportContracts != 1 || c.WorkCheckpoints != 1 || c.WorkArtifacts != 1 {
		t.Fatalf("unexpected proc/core/work counts: %+v", c)
	}
	if c.ProposalsDistinct != 5 || c.ProposalsAccepted != 1 || c.ProposalsPending != 2 ||
		c.ProposalsPendingAtom != 1 || c.ProposalsPendingProcedure != 1 ||
		c.ProposalsRejected != 2 || c.RejectedSuppressionKeysComputed != 2 {
		t.Fatalf("unexpected proposal counts: %+v", c)
	}
	if c.WorkEpisodesCurrent != 2 || c.WorkEpisodesClosed != 1 || c.SemanticDigests != 2 ||
		c.SemanticDigestStatuses["llm_enriched"] != 1 || c.SemanticDigestStatuses["deterministic_only"] != 1 {
		t.Fatalf("unexpected episode/digest counts: %+v", c)
	}
	if c.DerivationRunsSucceeded != 1 || c.SkippedFailedDerivationRuns != 2 || c.SkippedScenarios != 2 || c.SkippedWikiPages != 1 {
		t.Fatalf("unexpected skipped/derivation counts: %+v", c)
	}
	if c.Relations != 3 || !c.VitalityMigrated || c.MemoryVitality != 2 || c.ProposalAudits != 1 || c.DeepDreamNegativePairs != 1 {
		t.Fatalf("unexpected relation/vitality counts: %+v", c)
	}
	if c.SourceRecords != 1 || c.SkippedRawEvidenceRows != 6 {
		t.Fatalf("expected 1 referenced source_record and 6 skipped raw rows, got %+v", c)
	}
	if !c.FTSParityOK || c.SearchDocs != c.SearchFTSDocsize || c.IntegrityCheck != "ok" || c.ForeignKeyViolations != 0 {
		t.Fatalf("verification checks failed: %+v", c)
	}

	// Verify non-DB assets copied with exact bytes and 0600 permissions.
	for rel, want := range map[string][]byte{
		filepath.Join("keys", "active.key"):                          activeKeyBytes,
		filepath.Join("runtime", "interactive_llm_daily_usage.json"): dailyUsageBytes,
		filepath.Join("runtime", "hook-runtime-v1.json"):             hookSnapBytes,
		"config.toml": nestedCfgBytes,
	} {
		dstPath := filepath.Join(targetDir, rel)
		st, err := os.Stat(dstPath)
		if err != nil {
			t.Fatalf("missing copied asset %s: %v", rel, err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("asset %s mode=%#o want 0600", rel, st.Mode().Perm())
		}
		got, err := os.ReadFile(dstPath)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("asset %s content mismatch", rel)
		}
	}

	// Open migrated Go v2 Store and verify end-to-end queries, suppression keys, anti-resurrection & FTS5 CJK search!
	v2Store, err := store.OpenWriter(targetDir)
	if err != nil {
		t.Fatalf("open migrated Go v2 store: %v", err)
	}
	defer v2Store.Close()

	err = v2Store.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		// 1. Store meta frontier & generations preserved.
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		if meta.SeqCounter != int64(finalFrontier) || meta.ObjectDeletionGeneration != 2 || meta.ScopePurgeGeneration != 1 || meta.LastVitalitySweepAtUS != 888888 {
			t.Fatalf("unexpected v2 store_meta: %+v", meta)
		}

		// 2. Repo policy flags preserved & purged repo absent.
		rDis, err := rx.GetRepository(repoDisabled.String())
		if err != nil || !rDis.UserDisabled || !rDis.TrustRevoked {
			t.Fatalf("disabled repo policy not preserved: %+v err=%v", rDis, err)
		}
		if _, err := rx.GetRepository(repoPurged.String()); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("purged repo resurrected! err=%v", err)
		}
		if purged, err := rx.IsRepositoryPurged(repoPurged.String()); err != nil || !purged {
			t.Fatalf("scope_purges tombstone missing for %s", repoPurged)
		}

		// 3. Deleted atom & procedure did NOT resurrect; support contract picked gen-2 valid validation.
		if _, err := rx.GetCurrentAtom(atomDeleted.String()); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("deleted atom resurrected!")
		}
		if _, err := rx.GetCurrentProcedure(procDeleted.String()); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("deleted procedure resurrected!")
		}
		sc, err := rx.GetSupportContract(scRev.String())
		if err != nil || sc.DependencyGeneration != 2 || sc.ValidationState == nil || *sc.ValidationState != "valid" {
			t.Fatalf("support contract latest validation mismatch: %+v err=%v", sc, err)
		}

		// 4. Procedure payload normalized to Go v2 model.ProcedureRevision (ProcedureScope -> Scope)!
		procRow, err := rx.GetCurrentProcedure(procLive.String())
		if err != nil {
			return err
		}
		var decodedProc model.ProcedureRevision
		if err := codec.UnmarshalStrict([]byte(procRow.PayloadJSON), &decodedProc); err != nil {
			t.Fatalf("migrated procedure payload failed Go v2 strict unmarshal: %v", err)
		}
		if decodedProc.Draft.Scope.Kind != model.ScopeRepository || decodedProc.Draft.Scope.RepositoryID != repoLive {
			t.Fatalf("migrated procedure scope mismatch: %+v", decodedProc.Draft.Scope)
		}

		// 5. Rejected proposals preserved with Go v2 structural ETC1 Fingerprint & SuppressionKey parity!
		var rejAtomPayload string
		stmt, _, err := rx.Conn().Prepare(`SELECT status, payload_json FROM proposals WHERE proposal_id = ? AND is_current = 1`)
		if err != nil {
			return err
		}
		stmt.BindText(1, rejAtomPropID.String())
		if !stmt.Step() {
			stmt.Close()
			t.Fatalf("rejected atom proposal %s missing in v2 DB!", rejAtomPropID)
		}
		if stmt.ColumnText(0) != "rejected" {
			stmt.Close()
			t.Fatalf("expected status=rejected, got %q", stmt.ColumnText(0))
		}
		rejAtomPayload = stmt.ColumnText(1)
		stmt.Close()

		var migratedRejAtom model.RevisionProposal
		if err := codec.UnmarshalStrict([]byte(rejAtomPayload), &migratedRejAtom); err != nil {
			t.Fatalf("unmarshal migrated rejected atom proposal: %v", err)
		}
		if migratedRejAtom.Fingerprint != expectedRejAtomKey.Fingerprint ||
			migratedRejAtom.SourceCohortHash != expectedRejAtomKey.SourceCohortHash {
			t.Fatalf("rejected atom proposal ETC1 fingerprint mismatch:\ngot:  %x / %x\nwant: %x / %x",
				migratedRejAtom.Fingerprint, migratedRejAtom.SourceCohortHash,
				expectedRejAtomKey.Fingerprint, expectedRejAtomKey.SourceCohortHash)
		}
		gotKey := migratedRejAtom.SuppressionKey()
		if gotKey != expectedRejAtomKey || gotKey.String() != expectedRejAtomKey.String() {
			t.Fatalf("rejected atom proposal suppression_key mismatch: got=%s want=%s", gotKey.String(), expectedRejAtomKey.String())
		}

		// Also verify rejected procedure proposal has valid Go v2 structural ETC1 fingerprint (recomputed from [0x88;32]).
		pStmt, _, err := rx.Conn().Prepare(`SELECT payload_json FROM proposals WHERE proposal_id = ? AND is_current = 1`)
		if err != nil {
			return err
		}
		pStmt.BindText(1, rejProcPropID.String())
		if !pStmt.Step() {
			pStmt.Close()
			t.Fatalf("rejected procedure proposal %s missing!", rejProcPropID)
		}
		rejProcPayload := pStmt.ColumnText(0)
		pStmt.Close()
		var migratedRejProc model.RevisionProposal
		if err := codec.UnmarshalStrict([]byte(rejProcPayload), &migratedRejProc); err != nil {
			t.Fatalf("unmarshal migrated rejected procedure proposal: %v", err)
		}
		freshFP, err := migratedRejProc.RecomputeFingerprint()
		if err != nil || migratedRejProc.Fingerprint != freshFP || migratedRejProc.Fingerprint == [32]byte{0x88} {
			t.Fatalf("rejected procedure proposal fingerprint not recomputed to Go v2 ETC1!")
		}

		// 6. Recall need downgraded from claimed_for_boundary / retrieval_claimed; leased job reset to queued!
		need, err := rx.GetRecallNeed("need:1")
		if err != nil || need.DeliveryState != "presentation_unknown" || need.AgentResponse != "retrieval_unknown" {
			t.Fatalf("recall_need not downgraded properly: %+v err=%v", need, err)
		}
		jobs, _, err := rx.ListJobs("", 10, 0)
		if err != nil || len(jobs) != 1 || jobs[0].State != "queued" || jobs[0].LeaseUntilUS != nil || jobs[0].Attempt != 2 {
			t.Fatalf("leased job not reset cleanly: %+v err=%v", jobs, err)
		}

		// 7. Vitality & proposal audits & negative pairs survived cleanly (with deleted rows excluded).
		vitProc, err := rx.GetMemoryVitality("procedure", procLive.String())
		if err != nil || vitProc.State != "dormant" || vitProc.FadeMultiplierBPS != 2500 {
			t.Fatalf("procedure vitality mismatch: %+v err=%v", vitProc, err)
		}
		if _, err := rx.GetMemoryVitality("atom", atomDeleted.String()); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("deleted atom vitality resurrected!")
		}
		pa, err := rx.GetProposalAudit(pendAtomPropID.String())
		if err != nil || pa.DeepDreamIgnoreCount != 2 || pa.RecurrenceCount != 5 {
			t.Fatalf("proposal audit mismatch: %+v err=%v", pa, err)
		}

		// 8. FTS5 CJK + underscore search parity & security invariants!
		cjkHits, err := rx.SearchFTS(store.FTSSearchRequest{Query: "中文记忆检索", Limit: 10})
		if err != nil || len(cjkHits) == 0 || cjkHits[0].Doc.SourceRef == nil || *cjkHits[0].Doc.SourceRef != atomLive.String() {
			t.Fatalf("FTS5 CJK search '中文记忆检索' failed: hits=%+v err=%v", cjkHits, err)
		}
		subHits, err := rx.SearchFTS(store.FTSSearchRequest{Query: "原始字典", Limit: 10})
		if err != nil || len(subHits) == 0 {
			t.Fatalf("FTS5 CJK bigram search '原始字典' expected digest/episode hit, got %+v err=%v", subHits, err)
		}
		digDoc, err := rx.GetSearchDoc("search:object:object:work:semantic_digest:" + digLLM.String())
		if err != nil || digDoc == nil {
			t.Fatalf("migrated semantic_digest search_doc missing: doc=%+v err=%v", digDoc, err)
		}
		if digDoc.Lifecycle == nil || *digDoc.Lifecycle != "active" ||
			digDoc.Epistemic == nil || *digDoc.Epistemic != "derived" ||
			digDoc.Authority == nil || *digDoc.Authority != "agent_inferred" ||
			digDoc.TimeDomain != "event_time" {
			t.Fatalf("migrated semantic_digest search_doc facets mismatch: lifecycle=%v epistemic=%v authority=%v time_domain=%q",
				digDoc.Lifecycle, digDoc.Epistemic, digDoc.Authority, digDoc.TimeDomain)
		}
		codeHits, err := rx.SearchFTS(store.FTSSearchRequest{Query: "S19_PARITY_TOKEN", Limit: 10})
		if err != nil || len(codeHits) == 0 {
			t.Fatalf("FTS5 snake_case search 'S19_PARITY_TOKEN' failed: %+v err=%v", codeHits, err)
		}
		// Forgotten atom, open episode, and artifact external_reference MUST NOT appear in FTS!
		for _, forbidden := range []string{"FORGOTTEN_SECRET_DO_NOT_RESURRECT", "OPEN_EPISODE_MUST_NOT_BE_IN_FTS", "ARTIFACT_SECRET_NEVER_INDEX_IN_FTS"} {
			badHits, err := rx.SearchFTS(store.FTSSearchRequest{Query: forbidden, Limit: 5})
			if err != nil || len(badHits) != 0 {
				t.Fatalf("forbidden text %q leaked into FTS5: %+v err=%v", forbidden, badHits, err)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// ============================================================================
// Synthetic v4 Legacy DB (WITHOUT ROWID + NULL session_id + Old Vitality Missing recurrence_count)
// + IncludeRawEvidence Streaming
// ============================================================================

func TestMigrateSyntheticV4LegacyAndStreamingRawEvidence(t *testing.T) {
	b := newLegacyDBBuilder(t, 4)

	repoLive := model.NewRepositoryID()
	wtLive := model.NewWorktreeID()
	propID := model.NewRevisionProposalID()
	propRev := model.NewRevisionID()

	// Active repo + 1 pending proposal
	seqR := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:repository:" + repoLive.String(), RowClass: "object", ObjectFamily: strPtr("work"),
		ObjectKind: "repository", ObjectID: strPtr(repoLive.String()),
		PayloadJSON: wrapEnvelope("repository_instance_recorded", map[string]any{
			"repository_id": repoLive.String(), "repository_revision": 1, "current_path": "/work/v4",
			"object_format": "sha1", "common_dir_filesystem": map[string]any{"device": 1, "inode": 2},
			"recorded_at_us": 100,
		}),
		Seq: seqR, CodecTag: 0,
	})

	obs1, _ := model.DeriveSourceObservationID("session-codex:v4", "rev1", "bytes:0..100")
	rec1, _ := model.DeriveSourceReceiptID("session-codex:v4", "rev1", "bytes:0..100")
	obs2, _ := model.DeriveSourceObservationID("session-codex:v4", "rev1", "bytes:100..200")
	rec2, _ := model.DeriveSourceReceiptID("session-codex:v4", "rev1", "bytes:100..200")

	prop := model.RevisionProposal{
		ProposalID: propID, ProposalRevisionID: propRev, TargetKind: model.ProposalTargetAtom,
		Operation: model.ProposalOpCreate,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{
				Operation: model.ProposalOpCreate,
				Draft: &model.AtomDraft{
					Kind: model.AtomKindFact, EpistemicStatus: model.EpistemicUnverified,
					Value: model.AtomValue{
						Text: "v4 fact text", Subject: "v4", Predicate: "works",
						Qualifiers: codec.NonNilSlice[model.SemanticQualifier]{}, CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
					},
					Scope: model.RepositoryScope(repoLive), ApplicabilityExpr: model.ApplicabilityAlways(),
					ValidityInterval:        model.ValidityInterval{ValidFromUS: 100},
					Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceLlmDerived},
					SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{obs1},
					EvidenceRefs:            codec.NonNilSlice[string]{obs1.String()},
					SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
					SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
					ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
				},
			},
		},
		EvidenceRefs: codec.NonNilSlice[string]{obs1.String()}, SourceCohortRefs: codec.NonNilSlice[string]{obs1.String()},
		Eligibility: model.EligibilityManualRequired, Status: model.ProposalStatusPending,
		WaitingOn: codec.NonNilSlice[model.ProposalWaitingOn]{}, CreatedBy: model.ProposalCreatedByAgent, CreatedAtUS: 200,
	}
	seqP := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:revision_proposal:revision_proposal_revision:" + propRev.String(), RowClass: "object",
		ObjectFamily: strPtr("revision_proposal"), ObjectKind: "revision_proposal_revision",
		ObjectID: strPtr(propID.String()), CurrentRevID: strPtr(propRev.String()),
		Lifecycle: strPtr("pending"), RepositoryID: strPtr(repoLive.String()),
		PayloadJSON: wrapEnvelope("revision_proposal_recorded", prop), Seq: seqP, CodecTag: 0,
	})

	// Insert 2 v4 source_receipt rows with SessionID == nil (v4 NULL session_id fallback!) + surfaces.
	for i, pair := range []struct {
		rec  model.SourceReceiptID
		obs  model.SourceObservationID
		text string
	}{
		{rec1, obs1, "v4 会话消息一"},
		{rec2, obs2, "v4 会话消息二"},
	} {
		s1 := b.nextSeq()
		b.addObjectRow(legacyObjInsert{
			RowID: "object:evidence:source_receipt:" + pair.rec.String(), RowClass: "object", ObjectFamily: strPtr("evidence"),
			ObjectKind: "source_receipt", ObjectID: strPtr(pair.rec.String()),
			SessionID:    nil, // <-- CRITICAL v4 condition: object_rows.session_id IS NULL!
			RepositoryID: strPtr(repoLive.String()),
			PayloadJSON: wrapEnvelope("source_receipt_recorded", map[string]any{
				"source_receipt_id": pair.rec.String(), "source_observation_id": pair.obs.String(),
				"source_instance_id": "session-codex:v4", "source_revision": "rev1",
				"source_record_identity": fmt.Sprintf("bytes:%d..%d", i*100, (i+1)*100),
				"source_session_ref":     "v4-fallback-session-id",
				"source_kind":            "codex_session_jsonl", "identity_domain": "codex-session-jsonl-v1",
				"observation_role": "message", "archive_mode": "external_indexed", "source_sequence": i + 1,
				"cas_ref":          "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
				"protected_length": len(pair.text), "original_length": len(pair.text),
				"event_time_us": 1000 + i, "recorded_at_us": 1000 + i,
				"repository_instance_id": repoLive.String(), "worktree_instance_id": wtLive.String(),
			}),
			Seq: s1, CodecTag: 0,
		})
		s2 := b.nextSeq()
		b.addObjectRow(legacyObjInsert{
			RowID: "object:evidence:source_observation:" + pair.obs.String(), RowClass: "object", ObjectFamily: strPtr("evidence"),
			ObjectKind: "source_observation", ObjectID: strPtr(pair.obs.String()),
			PayloadJSON: wrapEnvelope("source_observation_recorded", map[string]any{
				"source_observation_id": pair.obs.String(), "source_receipt_ref": pair.rec.String(),
			}),
			Seq: s2, CodecTag: 0,
		})
		s3 := b.nextSeq()
		sh, _ := model.DeriveEvidenceSpanHash(pair.obs, 1, pair.text)
		b.addObjectRow(legacyObjInsert{
			RowID: "projection:evidence_surface:" + pair.obs.String(), RowClass: "projection", ObjectKind: "evidence_surface",
			PayloadJSON: wrapEnvelope("evidence_surface_recorded", map[string]any{
				"source_observation_revision_ref": pair.obs.String(), "source_role": "imported",
				"content_trust": "imported_claim", "capture_completeness": "complete",
				"canonicalization_version": 1, "span_hash": fmt.Sprintf("%x", sh),
				"protected_text": pair.text,
			}),
			Seq: s3, CodecTag: 0,
		})
	}

	frontier := b.seq
	b.sealMeta(frontier)
	dev, ino := b.checkpointAndClose()

	// Create old v1 vitality.sqlite MISSING recurrence_count & last_recurred_at_us columns!
	createVitalityDB(t, b.dataDir, fmt.Sprintf("%d:%d", dev, ino), int64(frontier), 12345, true, func(conn *sqlite3.Conn) {
		_ = sqliteutil.Exec(
			conn,
			`INSERT INTO proposal_audit_counts (proposal_id, proposal_revision_id, deep_dream_ignore_count, updated_at_us)`+
				` VALUES (?, ?, 3, 5555)`,
			propID.String(), propRev.String(),
		)
	})

	targetDir := filepath.Join(filepath.Dir(b.dataDir), "v2-from-v4")
	// Pre-create empty target directory (matching cutover runbook Step 4).
	if err := os.Mkdir(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}

	report, err := Migrate(context.Background(), MigrateOptions{
		SourceDataDir:      b.dataDir,
		TargetDataDir:      targetDir,
		IncludeRawEvidence: true,
	})
	if err != nil {
		t.Fatalf("Migrate v4 failed: %v", err)
	}
	if report.LegacyUserVersion != 4 || !report.SourceZeroMutationVerified {
		t.Fatalf("unexpected v4 report header: %+v", report)
	}
	if report.Counts.SourceRecords != 2 || report.Counts.V4SessionIDFallbacks != 2 {
		t.Fatalf("expected 2 streamed source_records with 2 v4 session_id fallbacks, got %+v", report.Counts)
	}
	if !report.Counts.VitalityMigrated || report.Counts.ProposalAudits != 1 {
		t.Fatalf("old vitality missing-column compatibility failed: %+v", report.Counts)
	}

	v2Store, err := store.OpenWriter(targetDir)
	if err != nil {
		t.Fatal(err)
	}
	defer v2Store.Close()

	if err := v2Store.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		recs, _, err := rx.ListSourceArchiveRecords(store.SourceArchiveRecordsQuery{
			SourceInstanceID: "session-codex:v4",
			SourceRevision:   "rev1",
			Limit:            10,
		})
		if err != nil || len(recs) != 2 {
			t.Fatalf("expected 2 migrated source_records, got %d err=%v", len(recs), err)
		}
		for _, r := range recs {
			if r.SourceSessionRef != "v4-fallback-session-id" || r.SuppressionRefHash == nil || len(*r.SuppressionRefHash) != 64 {
				t.Fatalf("v4 fallback or suppression_ref_hash invalid: %+v", r)
			}
		}
		pa, err := rx.GetProposalAudit(propID.String())
		if err != nil || pa.DeepDreamIgnoreCount != 3 || pa.RecurrenceCount != 0 || pa.LastRecurredAtUS != 0 {
			t.Fatalf("old vitality proposal_audit mismatch: %+v err=%v", pa, err)
		}
		hits, err := rx.SearchFTS(store.FTSSearchRequest{Query: "会话消息二", Limit: 5})
		if err != nil || len(hits) == 0 || hits[0].Doc.Text != "v4 会话消息二" {
			t.Fatalf("FTS5 CJK search on streamed v4 surface failed: %+v err=%v", hits, err)
		}
		exactHits, err := rx.SearchFTS(store.FTSSearchRequest{Query: "息二", Limit: 5})
		if err != nil || len(exactHits) != 1 || exactHits[0].Doc.Text != "v4 会话消息二" {
			t.Fatalf("FTS5 CJK exact bigram search '息二' failed: %+v err=%v", exactHits, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// ============================================================================
// ForceVitality, Uncheckpointed WAL, Journal Fallback & Security/Error Contracts
// ============================================================================

func TestMigrateForceVitalityWALAndJournalFallback(t *testing.T) {
	// 1. ForceVitality toggle on mismatched db_file_identity.
	b := newLegacyDBBuilder(t, 8)
	atomID := model.NewAtomID()
	atomRev := model.NewRevisionID()
	seq := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:atom:atom_revision:" + atomRev.String(), RowClass: "object", ObjectFamily: strPtr("atom"),
		ObjectKind: "atom_revision", ObjectID: strPtr(atomID.String()), CurrentRevID: strPtr(atomRev.String()),
		PayloadJSON: wrapEnvelope("atom_recorded", map[string]any{
			"atom_id": atomID.String(), "revision_id": atomRev.String(), "kind": "fact",
			"epistemic_status": "unverified", "lifecycle_status": "active", "authority": "agent_inferred",
			"value": map[string]any{"text": "vitality test", "subject": "s", "predicate": "p"},
			"scope": map[string]any{"kind": "global"}, "created_at_us": 100,
		}),
		Seq: seq, CodecTag: TagZstdDictV1,
	})
	b.sealMeta(seq)
	b.checkpointAndClose()

	// Wrong identity "999999:999999" in vitality_meta.
	createVitalityDB(t, b.dataDir, "999999:999999", int64(seq), 100, false, func(conn *sqlite3.Conn) {
		_ = sqliteutil.Exec(
			conn,
			`INSERT INTO memory_vitality (object_kind, object_id, state, fade_multiplier_bps, updated_at_us)`+
				` VALUES ('atom', ?, 'fading', 5000, 200)`,
			atomID.String(),
		)
	})

	rSkip, err := Migrate(context.Background(), MigrateOptions{SourceDataDir: b.dataDir, DryRun: true, ForceVitality: false})
	if err != nil {
		t.Fatal(err)
	}
	if rSkip.Counts.VitalityMigrated || rSkip.Counts.MemoryVitality != 0 || rSkip.Counts.VitalitySkippedReason == "" {
		t.Fatalf("expected vitality skipped without ForceVitality, got %+v", rSkip.Counts)
	}

	rForce, err := Migrate(context.Background(), MigrateOptions{SourceDataDir: b.dataDir, DryRun: true, ForceVitality: true})
	if err != nil {
		t.Fatal(err)
	}
	if !rForce.Counts.VitalityMigrated || rForce.Counts.MemoryVitality != 1 {
		t.Fatalf("expected vitality imported with ForceVitality, got %+v", rForce.Counts)
	}

	// 2. Uncheckpointed non-empty -wal on source DB (must read WAL frames without mutating source!).
	bWAL := newLegacyDBBuilder(t, 8)
	// Disable autocheckpoint so our committed atom stays ONLY inside evertrace.sqlite-wal!
	if err := bWAL.conn.Exec(`PRAGMA wal_autocheckpoint = 0;`); err != nil {
		t.Fatal(err)
	}
	walAtomID := model.NewAtomID()
	walAtomRev := model.NewRevisionID()
	walSeq := bWAL.nextSeq()
	bWAL.addObjectRow(legacyObjInsert{
		RowID: "object:atom:atom_revision:" + walAtomRev.String(), RowClass: "object", ObjectFamily: strPtr("atom"),
		ObjectKind: "atom_revision", ObjectID: strPtr(walAtomID.String()), CurrentRevID: strPtr(walAtomRev.String()),
		PayloadJSON: wrapEnvelope("atom_recorded", map[string]any{
			"atom_id": walAtomID.String(), "revision_id": walAtomRev.String(), "kind": "fact",
			"epistemic_status": "unverified", "lifecycle_status": "active", "authority": "agent_inferred",
			"value": map[string]any{"text": "uncheckpointed wal atom", "subject": "wal", "predicate": "visible"},
			"scope": map[string]any{"kind": "global"}, "created_at_us": 500,
		}),
		Seq: walSeq, CodecTag: TagZstdDictV1,
	})
	bWAL.sealMeta(walSeq)
	// Leave WAL uncheckpointed by NOT calling WALCheckpoint — copy -wal out before Close (SQLite auto-checkpoints on clean close),
	// OR open a second RO conn holding a snapshot so Close leaves -wal non-empty!
	walHolder, err := sqlite3.OpenFlags(bWAL.dbPath, sqlite3.OPEN_READONLY|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		t.Fatal(err)
	}
	if err := walHolder.Exec(`BEGIN DEFERRED; SELECT COUNT(*) FROM store_meta;`); err != nil {
		t.Fatal(err)
	}
	_ = bWAL.conn.Close()
	bWAL.conn = nil
	walSt, err := os.Stat(bWAL.dbPath + "-wal")
	if err != nil || walSt.Size() == 0 {
		_ = walHolder.Close()
		t.Fatalf("expected non-empty -wal for test, stat=%v err=%v", walSt, err)
	}
	walSHABefore, _, err := hashRegularFileNoFollow(bWAL.dbPath + "-wal")
	if err != nil {
		_ = walHolder.Close()
		t.Fatal(err)
	}
	rWAL, err := Migrate(context.Background(), MigrateOptions{SourceDataDir: bWAL.dataDir, DryRun: true})
	_ = walHolder.Close()
	if err != nil {
		t.Fatalf("Migrate uncheckpointed WAL failed: %v", err)
	}
	if rWAL.Counts.AtomsActive != 1 || !rWAL.SourceZeroMutationVerified {
		t.Fatalf("expected uncheckpointed WAL atom migrated with zero mutation, got %+v", rWAL)
	}
	if walSHAAfter, _, err := hashRegularFileNoFollow(bWAL.dbPath + "-wal"); err == nil && walSHAAfter != walSHABefore {
		t.Fatalf("source -wal mutated during read-only migration")
	}

	// 3. Journal fallback when store_meta.frontier < journal_events tip (unprojected crash state).
	bJF := newLegacyDBBuilder(t, 8)
	bJF.sealMeta(0)
	jfAtomID := model.NewAtomID()
	jfAtomRev := model.NewRevisionID()
	jfSeq := bJF.nextSeq()
	bJF.addJournalEvent(jfSeq, "atom_recorded_v1", 900, 901, wrapEnvelope("atom_recorded", map[string]any{
		"atom_id": jfAtomID.String(), "revision_id": jfAtomRev.String(), "kind": "decision",
		"epistemic_status": "not_applicable", "lifecycle_status": "active", "authority": "user_explicit",
		"value": map[string]any{"text": "recovered from journal fallback", "subject": "jf", "predicate": "works"},
		"scope": map[string]any{"kind": "global"}, "created_at_us": 900,
	}), TagZstdDictV1)
	bJF.checkpointAndClose()

	rJF, err := Migrate(context.Background(), MigrateOptions{SourceDataDir: bJF.dataDir, DryRun: true})
	if err != nil {
		t.Fatalf("Migrate journal fallback failed: %v", err)
	}
	if !rJF.UsedJournalFallback || rJF.Counts.AtomsActive != 1 || rJF.LegacyFrontier != int64(jfSeq) {
		t.Fatalf("journal fallback unexpected result: %+v", rJF)
	}
}

func TestMigrateSecurityAndErrorContracts(t *testing.T) {
	// 1. Wrong application_id rejected fail-closed.
	bBadApp := newLegacyDBBuilder(t, 8)
	bBadApp.sealMeta(0)
	_ = bBadApp.conn.Exec(`PRAGMA application_id = 0x12345678;`)
	bBadApp.checkpointAndClose()
	if _, err := Migrate(context.Background(), MigrateOptions{SourceDataDir: bBadApp.dataDir, DryRun: true}); !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("expected ErrUnsupportedSchema for wrong application_id, got %v", err)
	}

	// 2. Unsupported user_version (3) rejected fail-closed.
	bBadVer := newLegacyDBBuilder(t, 8)
	bBadVer.sealMeta(0)
	_ = bBadVer.conn.Exec(`PRAGMA user_version = 3;`)
	bBadVer.checkpointAndClose()
	if _, err := Migrate(context.Background(), MigrateOptions{SourceDataDir: bBadVer.dataDir, DryRun: true}); !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("expected ErrUnsupportedSchema for user_version=3, got %v", err)
	}

	// 3. Active sibling writer lock -> ErrWriterAlreadyRunning.
	bLocked := newLegacyDBBuilder(t, 8)
	bLocked.sealMeta(0)
	bLocked.checkpointAndClose()
	lockPath := filepath.Join(filepath.Dir(bLocked.dataDir), filepath.Base(bLocked.dataDir)+".writer.lock")
	lockFD, err := unix.Open(lockPath, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(lockFD, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = unix.Close(lockFD)
		t.Fatal(err)
	}
	_, migErr := Migrate(context.Background(), MigrateOptions{SourceDataDir: bLocked.dataDir, DryRun: true})
	_ = unix.Flock(lockFD, unix.LOCK_UN)
	_ = unix.Close(lockFD)
	if !errors.Is(migErr, ErrWriterAlreadyRunning) {
		t.Fatalf("expected ErrWriterAlreadyRunning when sibling lock held, got %v", migErr)
	}

	// 4. Non-empty TargetDataDir rejected fail-closed.
	nonEmptyTarget := filepath.Join(filepath.Dir(bLocked.dataDir), "non-empty-target")
	if err := os.Mkdir(nonEmptyTarget, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nonEmptyTarget, "existing.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Migrate(context.Background(), MigrateOptions{
		SourceDataDir: bLocked.dataDir,
		TargetDataDir: nonEmptyTarget,
	}); !errors.Is(err, ErrTargetNotEmpty) {
		t.Fatalf("expected ErrTargetNotEmpty, got %v", err)
	}

	// 5. Symlinked source evertrace.sqlite rejected fail-closed.
	symRoot, err := os.MkdirTemp("/tmp", "et-sym-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(symRoot) })
	_ = os.MkdirAll(filepath.Join(symRoot, "store"), 0o700)
	if err := os.Symlink(bLocked.dbPath, filepath.Join(symRoot, "store", "evertrace.sqlite")); err != nil {
		t.Fatal(err)
	}
	if _, err := Migrate(context.Background(), MigrateOptions{SourceDataDir: symRoot, DryRun: true}); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath on symlinked source db, got %v", err)
	}

	// 6. Verify JSON report structure round-trips cleanly.
	raw, _ := json.Marshal(MigrationReport{})
	if len(raw) == 0 {
		t.Fatal("empty report json")
	}
}
