use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use evertrace_domain::ids::CommandId;
use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, params};

use crate::{
    command::{ObjectFamily, RecordClass, SourceKind, StoreError},
    journal::{JournalRow, validate_journal_rows},
    objects::{ObjectRow, ObjectRowClass},
    payload_codec::{
        decode_optional_payload_value, decode_payload_value, encode_payload_json,
        register_payload_functions,
    },
    relations::RelationProjectionRow,
    search::{RelationDirection, RelationNeighbourhood, SearchProjectionRow},
};

pub(crate) const SQLITE_FILE_NAME: &str = "evertrace.sqlite";
const WAL_FILE_SUFFIX: &str = "-wal";
const SHM_FILE_SUFFIX: &str = "-shm";
/// "EVSJ" identifies this physical format in the SQLite header.
const APPLICATION_ID: i64 = 0x4556_534A;
pub(crate) const USER_VERSION: i64 = 8;
pub(crate) const PREVIOUS_USER_VERSION_V7: i64 = 7;
pub(crate) const PREVIOUS_USER_VERSION_V6: i64 = 6;
pub(crate) const PREVIOUS_USER_VERSION_V5: i64 = 5;
pub(crate) const PREVIOUS_USER_VERSION_V4: i64 = 4;
pub(crate) const EMPTY_DIGEST: [u8; 32] = [0_u8; 32];
/// One writer owns this connection. Unexpected contention must not consume
/// the product's shared two-second request deadline in a hidden SQLite wait.
const BUSY_TIMEOUT: Duration = Duration::ZERO;

static NEXT_INCARNATION: AtomicU64 = AtomicU64::new(1);

pub(crate) type SqliteHandle = Arc<Mutex<SqliteState>>;
pub(crate) type JournalTimeReader<'a> = dyn FnMut(u64) -> Result<(i64, i64), StoreError> + 'a;

const CREATE_STORE_META_TABLE_V4: &str = "\
CREATE TABLE store_meta (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  frontier BLOB NOT NULL CHECK (length(frontier) = 8),
  schema_version INTEGER NOT NULL
) WITHOUT ROWID";

const CREATE_STORE_META_TABLE: &str = "\
CREATE TABLE store_meta (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  frontier BLOB NOT NULL CHECK (length(frontier) = 8),
  schema_version INTEGER NOT NULL,
  projection_digest BLOB NOT NULL CHECK (length(projection_digest) = 32),
  last_event_hash BLOB NOT NULL CHECK (length(last_event_hash) = 32)
) WITHOUT ROWID";

/// One real table carrying the existing `JournalRow` fields verbatim. `seq`
/// is a fixed 8-byte big-endian BLOB so SQL ordering and ranges preserve the
/// full u64 domain (including values above i64::MAX) and permitted gaps.
/// Standard ROWID table (not WITHOUT ROWID) so multi-kilobyte rows fit inline on
/// 4 KiB leaf pages instead of spilling into half-empty overflow pages; `payload_json`
/// stores transparently zstd-compressed BLOBs or plain UTF-8 TEXT.
const CREATE_JOURNAL_TABLE: &str = "\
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
)";

const CREATE_JOURNAL_TABLE_LEGACY: &str = "\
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
) WITHOUT ROWID";

const CREATE_OBJECTS_TABLE: &str = "\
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
  projection_generation BLOB NOT NULL CHECK (length(projection_generation) = 8),
  CHECK (row_class <> 'object' OR (object_family IS NOT NULL AND object_id IS NOT NULL)),
  CHECK (row_class = 'object' OR (object_family IS NULL AND object_id IS NULL))
)";

const CREATE_OBJECTS_TABLE_LEGACY: &str = "\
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
  projection_generation BLOB NOT NULL CHECK (length(projection_generation) = 8),
  CHECK (row_class <> 'object' OR (object_family IS NOT NULL AND object_id IS NOT NULL)),
  CHECK (row_class = 'object' OR (object_family IS NULL AND object_id IS NULL))
) WITHOUT ROWID";

const CREATE_RELATIONS_TABLE: &str = "\
CREATE TABLE relation_rows (
  row_id TEXT NOT NULL PRIMARY KEY,
  relation_kind TEXT NOT NULL,
  source_id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  source_event_seq BLOB NOT NULL CHECK (length(source_event_seq) = 8),
  projection_generation BLOB NOT NULL CHECK (length(projection_generation) = 8)
) WITHOUT ROWID";

/// Normal rowid table so `search_fts` shares `search_rows.rowid` for O(log N)
/// point delete/update and direct B-tree joins without duplicating `row_id`.
const CREATE_SEARCH_TABLE: &str = "\
CREATE TABLE search_rows (
  row_id TEXT NOT NULL PRIMARY KEY,
  row_variant TEXT NOT NULL,
  candidate_id TEXT,
  source_ref TEXT,
  source_kind TEXT,
  text TEXT NOT NULL,
  source_role TEXT,
  content_trust TEXT,
  capture_completeness TEXT,
  instruction_authority TEXT NOT NULL,
  object_kind TEXT,
  currentness TEXT,
  lifecycle TEXT,
  epistemic TEXT,
  authority TEXT,
  task_id TEXT,
  repository_id TEXT,
  worktree_id TEXT,
  event_time_us INTEGER NOT NULL,
  recorded_at_us INTEGER NOT NULL,
  source_sequence BLOB NOT NULL CHECK (length(source_sequence) = 8),
  time_domain TEXT NOT NULL,
  retrieval_completeness TEXT NOT NULL,
  suppression_ref_hash TEXT,
  source_event_seq BLOB NOT NULL CHECK (length(source_event_seq) = 8),
  projection_generation BLOB NOT NULL CHECK (length(projection_generation) = 8)
)";

const CREATE_SEARCH_FTS_TABLE: &str =
    "CREATE VIRTUAL TABLE search_fts USING fts5(text_fts, tokenize='unicode61')";

const CREATE_SEARCH_CANDIDATE_INDEX: &str =
    "CREATE INDEX search_rows_candidate_id_idx ON search_rows (candidate_id)";
const CREATE_SEARCH_SOURCE_REF_INDEX: &str =
    "CREATE INDEX search_rows_source_ref_idx ON search_rows (source_ref)";
const CREATE_SEARCH_OBJECT_SCOPE_INDEX: &str = "CREATE INDEX search_rows_object_scope_idx ON search_rows (object_kind, currentness, lifecycle)";
const CREATE_OBJECTS_KIND_SESSION_INDEX_V5: &str = "\
CREATE INDEX object_rows_kind_session_idx ON object_rows (object_kind, session_id) \
WHERE session_id IS NOT NULL";
const CREATE_OBJECTS_KIND_SESSION_INDEX: &str = "\
CREATE INDEX object_rows_kind_session_idx ON object_rows (object_kind, session_id, source_event_seq) \
WHERE session_id IS NOT NULL";
const CREATE_OBJECTS_KIND_REPO_INDEX: &str = "\
CREATE INDEX object_rows_kind_repo_idx ON object_rows (object_kind, repository_id) \
WHERE object_kind IN ('source_receipt', 'evidence_surface')";
const CREATE_OBJECTS_KIND_TASK_SEQ_INDEX: &str = "\
CREATE INDEX object_rows_kind_task_seq_idx ON object_rows (object_kind, task_id, source_event_seq) \
WHERE task_id IS NOT NULL";
const CREATE_OBJECTS_RECEIPT_SEQ_INDEX: &str = "\
CREATE INDEX object_rows_receipt_seq_idx ON object_rows (source_event_seq) \
WHERE object_kind = 'source_receipt'";
const CREATE_JOURNAL_EVENT_TYPE_INDEX: &str = "\
CREATE INDEX journal_events_event_type_idx ON journal_events (event_type)";

const SEARCH_SELECT_COLUMNS: &str = "row_id, row_variant, candidate_id, source_ref, source_kind, \
text, source_role, content_trust, capture_completeness, instruction_authority, object_kind, \
currentness, lifecycle, epistemic, authority, task_id, repository_id, worktree_id, \
event_time_us, recorded_at_us, source_sequence, time_domain, retrieval_completeness, \
suppression_ref_hash, source_event_seq, projection_generation";

const SELECT_SEARCH_ROWS: &str = "SELECT row_id, row_variant, candidate_id, source_ref, source_kind, \
text, source_role, content_trust, capture_completeness, instruction_authority, object_kind, \
currentness, lifecycle, epistemic, authority, task_id, repository_id, worktree_id, \
event_time_us, recorded_at_us, source_sequence, time_domain, retrieval_completeness, \
suppression_ref_hash, source_event_seq, projection_generation FROM search_rows ORDER BY row_id";

const SELECT_COMMAND_ROWS: &str = "\
SELECT seq, event_id, command_id, command_hash, ordinal, command_event_count, event_type, \
record_class, project_id, repository_id, worktree_id, task_id, workstream_id, session_id, \
execution_lane_id, occurred_at_us, ingested_at_us, source_kind, payload_schema, payload_json, \
content_hash, causation_id, correlation_id, effective_config_hash, algorithm_revision \
FROM journal_events WHERE command_id = ?1 ORDER BY seq";
const SELECT_ALL_ROWS: &str = "\
SELECT seq, event_id, command_id, command_hash, ordinal, command_event_count, event_type, \
record_class, project_id, repository_id, worktree_id, task_id, workstream_id, session_id, \
execution_lane_id, occurred_at_us, ingested_at_us, source_kind, payload_schema, payload_json, \
content_hash, causation_id, correlation_id, effective_config_hash, algorithm_revision \
FROM journal_events ORDER BY seq";
const SELECT_PERSISTED_FRONTIER: &str = "SELECT seq FROM journal_events ORDER BY seq DESC LIMIT 1";
const SELECT_PERSISTED_TIP: &str =
    "SELECT seq, command_hash, content_hash FROM journal_events ORDER BY seq DESC LIMIT 1";
const SELECT_ROWS_PAGE: &str = "\
SELECT seq, event_id, command_id, command_hash, ordinal, command_event_count, event_type, \
record_class, project_id, repository_id, worktree_id, task_id, workstream_id, session_id, \
execution_lane_id, occurred_at_us, ingested_at_us, source_kind, payload_schema, payload_json, \
content_hash, causation_id, correlation_id, effective_config_hash, algorithm_revision \
FROM journal_events WHERE seq > ?1 AND seq <= ?2 ORDER BY seq LIMIT 256";
const SELECT_BUDGET_PAGE: &str = "\
SELECT seq, event_id, command_id, command_hash, ordinal, command_event_count, event_type, \
record_class, project_id, repository_id, worktree_id, task_id, workstream_id, session_id, \
execution_lane_id, occurred_at_us, ingested_at_us, source_kind, payload_schema, payload_json, \
content_hash, causation_id, correlation_id, effective_config_hash, algorithm_revision \
FROM journal_events WHERE seq > ?1 AND seq <= ?2 AND occurred_at_us >= ?3 AND occurred_at_us < ?4 \
AND event_type IN ('job_state_v1', 'job_lease_v1', 'semantic_derivation_run_recorded_v1') \
ORDER BY seq LIMIT 256";

const INSERT_EVENT: &str = "\
INSERT INTO journal_events (\
seq, event_id, command_id, command_hash, ordinal, command_event_count, event_type, \
record_class, project_id, repository_id, worktree_id, task_id, workstream_id, session_id, \
execution_lane_id, occurred_at_us, ingested_at_us, source_kind, payload_schema, payload_json, \
content_hash, causation_id, correlation_id, effective_config_hash, algorithm_revision\
) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, \
?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25)";

const OBJECT_ROW_SELECT_COLUMNS: &str = "\
row_id, row_class, object_family, object_kind, object_id, current_revision_id, \
lifecycle, epistemic, authority, publication_state, support_state, project_id, repository_id, \
worktree_id, task_id, workstream_id, session_id, payload_json, source_event_seq, \
projection_generation";

const SELECT_OBJECT_ROWS: &str = "\
SELECT row_id, row_class, object_family, object_kind, object_id, current_revision_id, \
lifecycle, epistemic, authority, publication_state, support_state, project_id, repository_id, \
worktree_id, task_id, workstream_id, session_id, payload_json, source_event_seq, \
projection_generation FROM object_rows ORDER BY row_id";

/// PK-range `UNION ALL` loading only the hot working set for `< 0.3s` fast-boot,
/// skipping cold historical facts (`source_observation`, `source_receipt`, `evidence_surface`)
/// and `runtime:dirty:*` rows which are point-read on demand via `ColdBacking`.
const SELECT_HOT_BOOT_OBJECT_ROWS: &str = concat!(
    "SELECT row_id, row_class, object_family, object_kind, object_id, current_revision_id, ",
    "lifecycle, epistemic, authority, publication_state, support_state, project_id, repository_id, ",
    "worktree_id, task_id, workstream_id, session_id, payload_json, source_event_seq, ",
    "projection_generation FROM object_rows WHERE row_id < 'object:evidence:source_observation:' ",
    "UNION ALL ",
    "SELECT row_id, row_class, object_family, object_kind, object_id, current_revision_id, ",
    "lifecycle, epistemic, authority, publication_state, support_state, project_id, repository_id, ",
    "worktree_id, task_id, workstream_id, session_id, payload_json, source_event_seq, ",
    "projection_generation FROM object_rows WHERE row_id >= 'object:evidence:source_observation;' ",
    "AND row_id < 'object:evidence:source_receipt:' ",
    "UNION ALL ",
    "SELECT row_id, row_class, object_family, object_kind, object_id, current_revision_id, ",
    "lifecycle, epistemic, authority, publication_state, support_state, project_id, repository_id, ",
    "worktree_id, task_id, workstream_id, session_id, payload_json, source_event_seq, ",
    "projection_generation FROM object_rows WHERE row_id >= 'object:evidence:source_receipt;' ",
    "AND row_id < 'projection:evidence_surface:' ",
    "UNION ALL ",
    "SELECT row_id, row_class, object_family, object_kind, object_id, current_revision_id, ",
    "lifecycle, epistemic, authority, publication_state, support_state, project_id, repository_id, ",
    "worktree_id, task_id, workstream_id, session_id, payload_json, source_event_seq, ",
    "projection_generation FROM object_rows WHERE row_id >= 'projection:evidence_surface;' ",
    "AND row_id < 'runtime:dirty:' ",
    "UNION ALL ",
    "SELECT row_id, row_class, object_family, object_kind, object_id, current_revision_id, ",
    "lifecycle, epistemic, authority, publication_state, support_state, project_id, repository_id, ",
    "worktree_id, task_id, workstream_id, session_id, payload_json, source_event_seq, ",
    "projection_generation FROM object_rows WHERE row_id >= 'runtime:dirty;'"
);

/// PK-range `UNION ALL` over `object:` rows excluding `source_observation` and `source_receipt`.
const SELECT_NON_SOURCE_DATA_OBJECT_ROWS: &str = concat!(
    "SELECT row_id, row_class, object_family, object_kind, object_id, current_revision_id, ",
    "lifecycle, epistemic, authority, publication_state, support_state, project_id, repository_id, ",
    "worktree_id, task_id, workstream_id, session_id, payload_json, source_event_seq, ",
    "projection_generation FROM object_rows WHERE row_id >= 'object:' ",
    "AND row_id < 'object:evidence:source_observation:' AND row_class = 'object' ",
    "UNION ALL ",
    "SELECT row_id, row_class, object_family, object_kind, object_id, current_revision_id, ",
    "lifecycle, epistemic, authority, publication_state, support_state, project_id, repository_id, ",
    "worktree_id, task_id, workstream_id, session_id, payload_json, source_event_seq, ",
    "projection_generation FROM object_rows WHERE row_id >= 'object:evidence:source_observation;' ",
    "AND row_id < 'object:evidence:source_receipt:' AND row_class = 'object' ",
    "UNION ALL ",
    "SELECT row_id, row_class, object_family, object_kind, object_id, current_revision_id, ",
    "lifecycle, epistemic, authority, publication_state, support_state, project_id, repository_id, ",
    "worktree_id, task_id, workstream_id, session_id, payload_json, source_event_seq, ",
    "projection_generation FROM object_rows WHERE row_id >= 'object:evidence:source_receipt;' ",
    "AND row_id < 'object;' AND row_class = 'object'"
);

const SELECT_PROJECTION_OBJECTS: &str = "\
SELECT row_id, row_class, object_family, object_kind, object_id, current_revision_id, \
 lifecycle, epistemic, authority, publication_state, support_state, project_id, repository_id, \
 worktree_id, task_id, workstream_id, session_id, payload_json, source_event_seq, projection_generation \
FROM object_rows WHERE row_class = 'projection' AND object_kind = ?1 \
AND row_id > ?2 AND row_id < ?3 ORDER BY row_id LIMIT ?4";
const SELECT_OBJECT_BY_ID: &str = "\
SELECT row_id, row_class, object_family, object_kind, object_id, current_revision_id, \
lifecycle, epistemic, authority, publication_state, support_state, project_id, repository_id, \
worktree_id, task_id, workstream_id, session_id, payload_json, source_event_seq, \
projection_generation FROM object_rows WHERE row_id = ?1";
const SELECT_ROUTE_SCOPE_OBJECTS: &str = concat!(
    "SELECT row_id, row_class, object_family, object_kind, object_id, ",
    "current_revision_id, lifecycle, epistemic, authority, publication_state, support_state, ",
    "project_id, repository_id, worktree_id, task_id, workstream_id, session_id, payload_json, ",
    "source_event_seq, projection_generation FROM object_rows ",
    "WHERE row_id >= 'object:work:' AND row_id < 'object:work;' ",
    "AND ((object_kind IN (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) ",
    "AND (task_id = ?10 OR repository_id = ?11 OR worktree_id = ?12)) OR object_kind = ?13) ",
    "UNION ALL ",
    "SELECT row_id, row_class, object_family, object_kind, object_id, ",
    "current_revision_id, lifecycle, epistemic, authority, publication_state, support_state, ",
    "project_id, repository_id, worktree_id, task_id, workstream_id, session_id, payload_json, ",
    "source_event_seq, projection_generation FROM object_rows ",
    "WHERE row_id >= 'object:atom:atom_revision:' AND row_id < 'object:atom:atom_revision;' ",
    "AND object_kind = ?5 ",
    "AND (task_id = ?10 OR repository_id = ?11 OR worktree_id = ?12) ",
    "ORDER BY 1"
);

const SELECT_RELATION_ROWS: &str = concat!(
    "SELECT row_id, relation_kind, source_id, target_id, ",
    "source_event_seq, projection_generation ",
    "FROM relation_rows ORDER BY row_id"
);

const NORMAL_SEARCH_ROUTE_SCOPE_KINDS: [&str; 9] = [
    "task",
    "workstream",
    "work_episode",
    "attempt",
    "atom_revision",
    "work_artifact",
    "scenario",
    "work_binding",
    "result_evidence",
];
const NORMAL_SEARCH_ROUTE_GLOBAL_KIND: &str = "work_checkpoint";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SqliteStamp {
    pub incarnation: u64,
    pub data_version: i64,
    pub commit_epoch: u64,
    pub frontier: u64,
}

pub(crate) struct StartupSqliteState {
    pub(crate) journal_frontier: u64,
    pub(crate) journal_tip_hash: [u8; 32],
    pub(crate) meta_frontier: u64,
    pub(crate) meta_digest: [u8; 32],
    pub(crate) meta_last_event_hash: [u8; 32],
    pub(crate) has_object_rows: bool,
    pub(crate) has_relation_rows: bool,
    pub(crate) has_search_rows: bool,
    pub(crate) migrated_from_v4: bool,
}

pub(crate) struct AtomicProjectionDelta<'a> {
    pub(crate) objects: &'a [ObjectRow],
    pub(crate) relations: &'a [RelationProjectionRow],
    pub(crate) search: &'a [SearchProjectionRow],
    pub(crate) frontier: u64,
}

pub(crate) struct IncrementalProjectionDelta<'a> {
    pub(crate) objects: &'a [ObjectRow],
    pub(crate) deleted_object_ids: &'a [String],
    pub(crate) relations: &'a [RelationProjectionRow],
    pub(crate) deleted_relation_endpoints: &'a [String],
    pub(crate) deleted_source_seqs: &'a [u64],
    pub(crate) relation_endpoint_bumps: &'a [(String, u64)],
    pub(crate) search: &'a [SearchProjectionRow],
    pub(crate) deleted_search_ids: &'a [String],
    pub(crate) frontier: u64,
}

type HeldPathIdentity = (PathBuf, (u64, u64));

pub(crate) struct SqliteState {
    // Fields drop in declaration order: the connection closes before the
    // directory handle, and the sibling lock (owned by JournalWriter) is
    // released after this state.
    connection: Option<Connection>,
    path: PathBuf,
    directory_path: PathBuf,
    directory: File,
    file_identity: (u64, u64),
    incarnation: u64,
    data_version: i64,
    data_version_known: bool,
    commit_epoch: u64,
    frontier: u64,
    projection_digest: [u8; 32],
    last_event_hash: [u8; 32],
    poisoned: bool,
    #[cfg(test)]
    faults: Faults,
}

#[cfg(test)]
#[derive(Default)]
struct Faults {
    fail_after_first_insert: bool,
    fail_commit: bool,
}

impl SqliteState {
    #[cfg(test)]
    pub(crate) fn open(data_dir: &Path) -> Result<Self, StoreError> {
        let (state, _) = Self::open_for_writer(data_dir)?;
        let rows = state.rows()?;
        validate_journal_rows(&rows)?;
        Ok(state)
    }

    pub(crate) fn open_for_writer(
        data_dir: &Path,
    ) -> Result<(Self, StartupSqliteState), StoreError> {
        let data_root = fs::symlink_metadata(data_dir).map_err(|_| StoreError::Io)?;
        validate_directory_metadata(&data_root)?;
        let directory_path = crate::connection::native_root(data_dir);
        match fs::symlink_metadata(&directory_path) {
            Ok(metadata) => validate_directory_metadata(&metadata)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&directory_path)
                    .map_err(|_| StoreError::Io)?;
                File::open(data_dir)
                    .and_then(|directory| directory.sync_all())
                    .map_err(|_| StoreError::Io)?;
            }
            Err(_) => return Err(StoreError::Io),
        }
        Self::open_in(directory_path)
    }

    fn open_in(directory_path: PathBuf) -> Result<(Self, StartupSqliteState), StoreError> {
        let path = directory_path.join(SQLITE_FILE_NAME);
        let mut fresh_file = match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                validate_file_metadata(&metadata)?;
                for suffix in [WAL_FILE_SUFFIX, SHM_FILE_SUFFIX] {
                    match fs::symlink_metadata(sidecar_path(&path, suffix)) {
                        Ok(sidecar) => validate_file_metadata(&sidecar)?,
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(_) => return Err(StoreError::Io),
                    }
                }
                false
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                for suffix in [WAL_FILE_SUFFIX, SHM_FILE_SUFFIX] {
                    match fs::symlink_metadata(sidecar_path(&path, suffix)) {
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        _ => return Err(StoreError::StoreCorrupt),
                    }
                }
                // SQLite inherits WAL/SHM modes from the database. Create it
                // privately before opening SQLite, not chmod after WAL writes.
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)
                    .and_then(|file| file.sync_all())
                    .map_err(|_| StoreError::Io)?;
                true
            }
            Err(_) => return Err(StoreError::Io),
        };
        let directory = File::open(&directory_path).map_err(|_| StoreError::Io)?;
        validate_directory_metadata(&directory.metadata().map_err(|_| StoreError::Io)?)?;
        let file_metadata = fs::symlink_metadata(&path).map_err(|_| StoreError::Io)?;
        validate_file_metadata(&file_metadata)?;
        let file_identity = (file_metadata.dev(), file_metadata.ino());
        let connection = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| StoreError::Io)?;
        connection
            .busy_timeout(BUSY_TIMEOUT)
            .map_err(|_| StoreError::Io)?;
        connection.set_prepared_statement_cache_capacity(64);
        register_payload_functions(&connection)?;
        let mut migrate_from: Option<i64> = None;
        if !fresh_file {
            let application_id: i64 = connection
                .pragma_query_value(None, "application_id", |row| row.get(0))
                .map_err(|_| StoreError::StoreCorrupt)?;
            let user_version: i64 = connection
                .pragma_query_value(None, "user_version", |row| row.get(0))
                .map_err(|_| StoreError::StoreCorrupt)?;
            if application_id == 0 && user_version == 0 {
                let schema_version: i64 = connection
                    .pragma_query_value(None, "schema_version", |row| row.get(0))
                    .map_err(|_| StoreError::StoreCorrupt)?;
                let schema_entries: i64 = connection
                    .query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get(0))
                    .map_err(|_| StoreError::StoreCorrupt)?;
                if schema_version != 0 || schema_entries != 0 {
                    return Err(StoreError::StoreCorrupt);
                }
                fresh_file = true;
            } else if application_id == APPLICATION_ID
                && matches!(
                    user_version,
                    PREVIOUS_USER_VERSION_V4
                        | PREVIOUS_USER_VERSION_V5
                        | PREVIOUS_USER_VERSION_V6
                        | PREVIOUS_USER_VERSION_V7
                )
            {
                migrate_from = Some(user_version);
            } else if application_id != APPLICATION_ID || user_version != USER_VERSION {
                return Err(StoreError::StoreCorrupt);
            }
        }
        connection
            .pragma_update(None, "journal_mode", "WAL")
            .map_err(|_| {
                if fresh_file {
                    StoreError::Io
                } else {
                    StoreError::StoreCorrupt
                }
            })?;
        let journal_mode: String = connection
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .map_err(|_| StoreError::StoreCorrupt)?;
        if !journal_mode.eq_ignore_ascii_case("wal") {
            return Err(StoreError::StoreCorrupt);
        }
        connection
            .pragma_update(None, "synchronous", "FULL")
            .map_err(|_| StoreError::Io)?;
        let synchronous: i64 = connection
            .pragma_query_value(None, "synchronous", |row| row.get(0))
            .map_err(|_| StoreError::StoreCorrupt)?;
        if synchronous != 2 {
            return Err(StoreError::StoreCorrupt);
        }
        connection
            .execute_batch(
                "PRAGMA cache_size = -16384; PRAGMA mmap_size = 0; \
                 PRAGMA wal_autocheckpoint = 8000; PRAGMA temp_store = MEMORY; \
                 PRAGMA journal_size_limit = 67108864;",
            )
            .map_err(|_| StoreError::Io)?;
        if fresh_file {
            let transaction = connection
                .unchecked_transaction()
                .map_err(|_| StoreError::Io)?;
            transaction
                .pragma_update(None, "application_id", APPLICATION_ID)
                .map_err(|_| StoreError::Io)?;
            transaction
                .pragma_update(None, "user_version", USER_VERSION)
                .map_err(|_| StoreError::Io)?;
            transaction
                .execute(CREATE_STORE_META_TABLE, [])
                .map_err(|_| StoreError::Io)?;
            transaction
                .execute(
                    "INSERT INTO store_meta (id, frontier, schema_version, projection_digest, last_event_hash) \
                     VALUES (1, ?1, ?2, ?3, ?4)",
                    params![
                        0_u64.to_be_bytes().as_slice(),
                        USER_VERSION,
                        EMPTY_DIGEST.as_slice(),
                        EMPTY_DIGEST.as_slice(),
                    ],
                )
                .map_err(|_| StoreError::Io)?;
            transaction
                .execute(CREATE_JOURNAL_TABLE, [])
                .map_err(|_| StoreError::Io)?;
            transaction
                .execute(CREATE_OBJECTS_TABLE, [])
                .map_err(|_| StoreError::Io)?;
            transaction
                .execute(CREATE_RELATIONS_TABLE, [])
                .map_err(|_| StoreError::Io)?;
            transaction
                .execute(CREATE_SEARCH_TABLE, [])
                .map_err(|_| StoreError::Io)?;
            transaction
                .execute(CREATE_SEARCH_FTS_TABLE, [])
                .map_err(|_| StoreError::Io)?;
            transaction
                .execute(CREATE_SEARCH_CANDIDATE_INDEX, [])
                .map_err(|_| StoreError::Io)?;
            transaction
                .execute(CREATE_SEARCH_SOURCE_REF_INDEX, [])
                .map_err(|_| StoreError::Io)?;
            transaction
                .execute(CREATE_SEARCH_OBJECT_SCOPE_INDEX, [])
                .map_err(|_| StoreError::Io)?;
            transaction
                .execute(CREATE_OBJECTS_KIND_SESSION_INDEX, [])
                .map_err(|_| StoreError::Io)?;
            transaction
                .execute(CREATE_OBJECTS_KIND_REPO_INDEX, [])
                .map_err(|_| StoreError::Io)?;
            transaction
                .execute(CREATE_OBJECTS_KIND_TASK_SEQ_INDEX, [])
                .map_err(|_| StoreError::Io)?;
            transaction
                .execute(CREATE_OBJECTS_RECEIPT_SEQ_INDEX, [])
                .map_err(|_| StoreError::Io)?;
            transaction
                .execute(CREATE_JOURNAL_EVENT_TYPE_INDEX, [])
                .map_err(|_| StoreError::Io)?;
            transaction.commit().map_err(|_| StoreError::Io)?;
        } else if let Some(from_version) = migrate_from {
            migrate_to_v8(&connection, from_version)?;
            validate_physical_schema(&connection)?;
        } else {
            validate_physical_schema(&connection)?;
        }
        for suffix in [WAL_FILE_SUFFIX, SHM_FILE_SUFFIX] {
            match fs::symlink_metadata(sidecar_path(&path, suffix)) {
                Ok(metadata) => validate_file_metadata(&metadata)?,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return Err(StoreError::Io),
            }
        }
        File::open(&directory_path)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| StoreError::Io)?;

        let tip: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> = connection
            .query_row(SELECT_PERSISTED_TIP, [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .optional()
            .map_err(|_| StoreError::StoreCorrupt)?;
        let journal_empty = tip.is_none();
        let (frontier, journal_tip_hash) = match tip {
            Some((seq_blob, cmd_blob, content_blob)) => {
                let seq = seq_from_blob(&seq_blob)?;
                let cmd_hash = hash_from_blob(&cmd_blob)?;
                let content_hash = hash_from_blob(&content_blob)?;
                (seq, event_tip_hash(seq, &cmd_hash, &content_hash)?)
            }
            None => (0, EMPTY_DIGEST),
        };
        let meta = read_store_meta(&connection)?;
        let has_object_rows = table_has_rows(&connection, "object_rows")?;
        let has_relation_rows = table_has_rows(&connection, "relation_rows")?;
        let has_search_rows = table_has_rows(&connection, "search_rows")?;
        let data_version: i64 = connection
            .pragma_query_value(None, "data_version", |row| row.get(0))
            .map_err(|_| StoreError::StoreCorrupt)?;
        let mut state = Self {
            connection: Some(connection),
            path,
            directory_path,
            directory,
            file_identity,
            incarnation: NEXT_INCARNATION.fetch_add(1, Ordering::Relaxed),
            data_version,
            data_version_known: true,
            commit_epoch: if journal_empty && !has_object_rows {
                0
            } else {
                1
            },
            frontier,
            projection_digest: meta.projection_digest,
            last_event_hash: meta.last_event_hash,
            poisoned: false,
            #[cfg(test)]
            faults: Faults::default(),
        };
        state.observe()?;
        state.revalidate()?;
        let _ = state.stamp()?;
        let startup = StartupSqliteState {
            journal_frontier: frontier,
            journal_tip_hash,
            meta_frontier: meta.frontier,
            meta_digest: meta.projection_digest,
            meta_last_event_hash: meta.last_event_hash,
            has_object_rows,
            has_relation_rows,
            has_search_rows,
            migrated_from_v4: migrate_from == Some(PREVIOUS_USER_VERSION_V4),
        };
        Ok((state, startup))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn stream_replay_state(
        &self,
    ) -> Result<(crate::projections::StoreState, u64, [u8; 32], [u8; 32]), StoreError> {
        self.with_connection(|connection| {
            let (state, frontier, digest, tip_hash, _) = stream_replay_journal_state(connection)?;
            Ok((state, frontier, digest, tip_hash))
        })
    }

    pub(crate) fn for_each_journal_command(
        &self,
        mut visit: impl FnMut(&[JournalRow]) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        self.with_connection(|connection| {
            let mut statement = connection
                .prepare(SELECT_ALL_ROWS)
                .map_err(|_| StoreError::StoreCorrupt)?;
            let mut queried = statement.query([]).map_err(|_| StoreError::StoreCorrupt)?;
            let mut seen_commands = std::collections::HashSet::<CommandId>::new();
            let mut batch = Vec::<JournalRow>::new();
            let mut prev_seq: Option<u64> = None;
            while let Some(sql_row) = queried.next().map_err(|_| StoreError::StoreCorrupt)? {
                let row = journal_row_from_sql(sql_row)?;
                if prev_seq.is_some_and(|prev| row.seq <= prev) {
                    return Err(StoreError::StoreCorrupt);
                }
                prev_seq = Some(row.seq);
                if batch.is_empty() {
                    if row.command_event_count == 0
                        || row.ordinal != 0
                        || !seen_commands.insert(row.command_id)
                    {
                        return Err(StoreError::StoreCorrupt);
                    }
                    batch.reserve(usize::from(row.command_event_count));
                } else {
                    let first = &batch[0];
                    if row.command_id != first.command_id
                        || row.command_event_count != first.command_event_count
                        || usize::from(row.ordinal) != batch.len()
                        || row.seq != first.seq.saturating_add(batch.len() as u64)
                    {
                        return Err(StoreError::StoreCorrupt);
                    }
                }
                let expected_count = usize::from(row.command_event_count);
                batch.push(row);
                if batch.len() == expected_count {
                    visit(&batch)?;
                    batch.clear();
                }
            }
            if !batch.is_empty() {
                return Err(StoreError::StoreCorrupt);
            }
            Ok(())
        })
    }

    pub(crate) fn hot_boot_object_rows(&self) -> Result<Vec<ObjectRow>, StoreError> {
        self.with_connection(read_hot_boot_object_rows)
    }

    pub(crate) fn seal_store_meta(
        &mut self,
        frontier: u64,
        projection_digest: [u8; 32],
        last_event_hash: [u8; 32],
    ) -> Result<(), StoreError> {
        self.ensure_usable()?;
        self.revalidate()?;
        self.observe()?;
        let connection = self.connection.as_ref().ok_or(StoreError::Io)?;
        connection
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|_| StoreError::Io)?;
        let res = connection.execute(
            "UPDATE store_meta SET frontier = ?1, projection_digest = ?2, last_event_hash = ?3 WHERE id = 1",
            params![
                frontier.to_be_bytes().as_slice(),
                projection_digest.as_slice(),
                last_event_hash.as_slice(),
            ],
        );
        match res {
            Ok(1) => {
                if connection.execute_batch("COMMIT").is_err() {
                    return Err(self.poison());
                }
            }
            _ => {
                let _ = connection.execute_batch("ROLLBACK");
                return Err(StoreError::StoreCorrupt);
            }
        }
        if self.after_commit().is_err() {
            return Err(self.poison());
        }
        self.frontier = frontier;
        self.projection_digest = projection_digest;
        self.last_event_hash = last_event_hash;
        Ok(())
    }

    pub(crate) fn handle(self) -> SqliteHandle {
        Arc::new(Mutex::new(self))
    }

    #[cfg(test)]
    pub(crate) fn poisoned(&self) -> bool {
        self.poisoned
    }

    pub(crate) fn file_identity(&self) -> (u64, u64) {
        self.file_identity
    }

    pub(crate) fn stamp(&mut self) -> Result<SqliteStamp, StoreError> {
        self.ensure_usable()?;
        self.revalidate()?;
        self.observe()?;
        Ok(SqliteStamp {
            incarnation: self.incarnation,
            data_version: self.data_version,
            commit_epoch: self.commit_epoch,
            frontier: self.frontier,
        })
    }

    #[cfg(test)]
    pub(crate) fn validate_stamp(&mut self, stamp: &SqliteStamp) -> Result<(), StoreError> {
        let current = self.stamp()?;
        if current != *stamp {
            return Err(StoreError::StoreCorrupt);
        }
        Ok(())
    }

    pub(crate) fn commit_epoch(&self) -> u64 {
        self.commit_epoch
    }

    pub(crate) fn meta_frontier(&self) -> Result<u64, StoreError> {
        self.with_connection(read_store_meta_frontier)
    }

    pub(crate) fn rows(&self) -> Result<Vec<JournalRow>, StoreError> {
        self.with_connection(read_all_rows)
    }

    pub(crate) fn with_memory_journal_times<T>(
        &self,
        read: impl FnOnce(&mut JournalTimeReader<'_>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        self.with_connection(|connection| read_with_memory_journal_times(connection, read))
    }

    pub(crate) fn checkpoint_tool_revisions(
        &self,
        seq: u64,
    ) -> Result<Vec<evertrace_domain::revision::RevisionId>, StoreError> {
        self.with_connection(|connection| read_checkpoint_tool_revisions(connection, seq))
    }

    pub(crate) fn admission_command_end(&self, seq: u64) -> Result<u64, StoreError> {
        self.with_connection(|connection| read_admission_command_end(connection, seq))
    }

    pub(crate) fn source_revision_capture_witness(
        &self,
        descriptor_seq: u64,
    ) -> Result<Option<evertrace_domain::ids::SourceObservationId>, StoreError> {
        self.with_connection(|connection| {
            let mut statement = connection
                .prepare_cached(
                    "SELECT json_extract(ev_json(payload_json), '$.value.source_observation_id')
                 FROM journal_events WHERE command_id=(SELECT command_id FROM journal_events
                     WHERE seq=?1 AND event_type='source_revision_recorded_v1')
                     AND event_type='source_observation_recorded_v1' ORDER BY ordinal LIMIT 2",
                )
                .map_err(|_| StoreError::StoreCorrupt)?;
            let mut rows = statement
                .query([descriptor_seq.to_be_bytes().as_slice()])
                .map_err(|_| StoreError::StoreCorrupt)?;
            let observation = rows
                .next()
                .map_err(|_| StoreError::StoreCorrupt)?
                .map(|row| {
                    row.get::<_, String>(0)
                        .map_err(|_| StoreError::StoreCorrupt)?
                        .parse()
                        .map_err(|_| StoreError::StoreCorrupt)
                })
                .transpose()?;
            if rows.next().map_err(|_| StoreError::StoreCorrupt)?.is_some() {
                return Err(StoreError::StoreCorrupt);
            }
            Ok(observation)
        })
    }

    pub(crate) fn committed_rows(
        &self,
        command_id: CommandId,
    ) -> Result<Vec<JournalRow>, StoreError> {
        self.with_connection(|connection| read_committed_rows(connection, command_id))
    }

    pub(crate) fn existing_command_ids(
        &self,
        command_ids: &[CommandId],
    ) -> Result<BTreeSet<CommandId>, StoreError> {
        if command_ids.is_empty() {
            return Ok(BTreeSet::new());
        }
        self.with_connection(|connection| {
            let mut found = BTreeSet::new();
            let id_strings = command_ids
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>();
            for chunk in id_strings.chunks(256) {
                let width = match chunk.len() {
                    1 => 1,
                    2..=4 => 4,
                    5..=16 => 16,
                    17..=64 => 64,
                    _ => 256,
                };
                let placeholders = (1..=width)
                    .map(|idx| format!("?{idx}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                let sql = format!(
                    "SELECT DISTINCT command_id FROM journal_events \
                     WHERE command_id IN ({placeholders})"
                );
                let mut stmt = connection
                    .prepare_cached(&sql)
                    .map_err(|_| StoreError::StoreCorrupt)?;
                let iter = chunk
                    .iter()
                    .map(String::as_str)
                    .chain(std::iter::repeat(chunk[0].as_str()))
                    .take(width);
                let mut rows = stmt
                    .query(rusqlite::params_from_iter(iter))
                    .map_err(|_| StoreError::StoreCorrupt)?;
                while let Some(row) = rows.next().map_err(|_| StoreError::StoreCorrupt)? {
                    let raw: String = row.get(0).map_err(|_| StoreError::StoreCorrupt)?;
                    let parsed = raw.parse().map_err(|_| StoreError::StoreCorrupt)?;
                    found.insert(parsed);
                }
            }
            Ok(found)
        })
    }

    pub(crate) fn historical_revision(
        &self,
        revision: &str,
        recall_need: Option<evertrace_domain::ids::RecallNeedId>,
        frontier: u64,
        cancelled: &Arc<std::sync::atomic::AtomicBool>,
        deadline: std::time::Instant,
    ) -> Result<evertrace_domain::query::MetadataReadOutcome<Option<JournalRow>>, StoreError> {
        self.with_connection(|connection| {
            read_historical_revision(
                connection,
                revision,
                recall_need,
                frontier,
                cancelled,
                deadline,
            )
        })
    }

    pub(crate) fn rows_page(
        &self,
        after: u64,
        frontier: u64,
    ) -> Result<Vec<JournalRow>, StoreError> {
        self.with_connection(|connection| {
            let mut statement = connection
                .prepare_cached(SELECT_ROWS_PAGE)
                .map_err(|_| StoreError::StoreCorrupt)?;
            let mut queried = statement
                .query(params![
                    after.to_be_bytes().as_slice(),
                    frontier.to_be_bytes().as_slice(),
                ])
                .map_err(|_| StoreError::StoreCorrupt)?;
            let mut rows = Vec::new();
            while let Some(sql_row) = queried.next().map_err(|_| StoreError::StoreCorrupt)? {
                rows.push(journal_row_from_sql(sql_row)?);
            }
            Ok(rows)
        })
    }

    #[cfg(test)]
    pub(crate) fn commit_atomic_delta(
        &mut self,
        journal_rows: &[JournalRow],
        delta: &AtomicProjectionDelta<'_>,
    ) -> Result<Vec<String>, StoreError> {
        self.commit_atomic_delta_with_before_commit(journal_rows, delta, |_| Ok(()))
    }

    pub(crate) fn commit_atomic_rebuild(
        &mut self,
        delta: &AtomicProjectionDelta<'_>,
        projection_digest: [u8; 32],
        last_event_hash: [u8; 32],
    ) -> Result<Vec<String>, StoreError> {
        self.ensure_usable()?;
        self.revalidate()?;
        self.observe()?;
        for row in delta.objects {
            row.validate()?;
            if row.source_event_seq > delta.frontier {
                return Err(StoreError::StoreCorrupt);
            }
        }
        for row in delta.relations {
            row.validate()?;
            if row.source_event_seq > delta.frontier {
                return Err(StoreError::StoreCorrupt);
            }
        }
        for row in delta.search {
            row.validate()?;
            if row.source_event_seq > delta.frontier {
                return Err(StoreError::StoreCorrupt);
            }
        }
        self.commit_delta_tx(
            &[],
            delta.frontier,
            Some((projection_digest, last_event_hash)),
            |connection| {
                sync_object_rows(connection, delta.objects)?;
                sync_relation_rows(connection, delta.relations)?;
                sync_search_rows(connection, delta.search)
            },
        )
    }

    /// Atomically replaces `journal_events` and all derived projection tables in one
    /// SQLite transaction during offline compaction, sealing `store_meta` to the new
    /// frontier and cryptographic digests.
    pub(crate) fn replace_compacted_journal_and_projections(
        &mut self,
        journal_rows: &[JournalRow],
        delta: &AtomicProjectionDelta<'_>,
        projection_digest: [u8; 32],
        last_event_hash: [u8; 32],
    ) -> Result<(), StoreError> {
        self.ensure_usable()?;
        self.revalidate()?;
        self.observe()?;
        if journal_rows
            .windows(2)
            .any(|pair| pair[0].seq >= pair[1].seq)
        {
            return Err(StoreError::StoreCorrupt);
        }
        let expected_frontier = journal_rows.last().map_or(0, |row| row.seq);
        if expected_frontier != delta.frontier {
            return Err(StoreError::StoreCorrupt);
        }
        for row in delta.objects {
            row.validate()?;
            if row.source_event_seq > delta.frontier {
                return Err(StoreError::StoreCorrupt);
            }
        }
        for row in delta.relations {
            row.validate()?;
            if row.source_event_seq > delta.frontier {
                return Err(StoreError::StoreCorrupt);
            }
        }
        for row in delta.search {
            row.validate()?;
            if row.source_event_seq > delta.frontier {
                return Err(StoreError::StoreCorrupt);
            }
        }
        let (directory, file) = self.held_identity()?;
        let data_version = self.data_version;
        let data_version_known = self.data_version_known;
        let connection = self.connection.as_ref().ok_or(StoreError::Io)?;
        connection
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|_| StoreError::Io)?;
        let outcome: Result<(), StoreError> = (|| {
            revalidate_physical(&directory.0, directory.1, &file.0, file.1)?;
            let observed: i64 = connection
                .pragma_query_value(None, "data_version", |row| row.get(0))
                .map_err(|_| StoreError::StoreCorrupt)?;
            if !data_version_known || observed != data_version {
                return Err(StoreError::StoreCorrupt);
            }
            connection
                .execute_batch(
                    "DELETE FROM journal_events; \
                     DELETE FROM object_rows; \
                     DELETE FROM relation_rows; \
                     DELETE FROM search_fts; \
                     DELETE FROM search_rows;",
                )
                .map_err(|_| StoreError::Io)?;
            {
                let mut stmt = connection
                    .prepare(INSERT_EVENT)
                    .map_err(|_| StoreError::Io)?;
                for row in journal_rows {
                    stmt.execute(params![
                        row.seq.to_be_bytes().as_slice(),
                        row.event_id,
                        row.command_id.to_string(),
                        row.command_hash.as_slice(),
                        row.ordinal,
                        row.command_event_count,
                        row.event_type,
                        row.record_class.as_str(),
                        row.scope.project_id,
                        row.scope.repository_id,
                        row.scope.worktree_id,
                        row.scope.task_id,
                        row.scope.workstream_id,
                        row.scope.session_id,
                        row.scope.execution_lane_id,
                        row.occurred_at_us,
                        row.ingested_at_us,
                        row.source_kind.as_str(),
                        row.payload_schema,
                        encode_payload_json(&row.payload_json),
                        row.content_hash.as_slice(),
                        row.causation_id,
                        row.correlation_id,
                        row.effective_config_hash.as_slice(),
                        row.algorithm_revision,
                    ])
                    .map_err(precommit_error)?;
                }
            }
            for row in delta.objects {
                upsert_object_row(connection, row)?;
            }
            for row in delta.relations {
                upsert_relation_row(connection, row)?;
            }
            for row in delta.search {
                upsert_search_row(connection, row)?;
            }
            connection
                .execute("INSERT INTO search_fts(search_fts) VALUES('optimize')", [])
                .map_err(|_| StoreError::Io)?;
            let updated = connection
                .execute(
                    "UPDATE store_meta SET frontier = ?1, projection_digest = ?2, last_event_hash = ?3 WHERE id = 1",
                    params![
                        delta.frontier.to_be_bytes().as_slice(),
                        projection_digest.as_slice(),
                        last_event_hash.as_slice(),
                    ],
                )
                .map_err(precommit_error)?;
            if updated != 1 {
                return Err(StoreError::StoreCorrupt);
            }
            Ok(())
        })();
        match outcome {
            Ok(()) => {
                if connection.execute_batch("COMMIT").is_err() {
                    return Err(self.poison());
                }
            }
            Err(error) => {
                let _ = connection.execute_batch("ROLLBACK");
                return Err(error);
            }
        }
        if self.after_commit().is_err() {
            return Err(self.poison());
        }
        self.frontier = delta.frontier;
        self.projection_digest = projection_digest;
        self.last_event_hash = last_event_hash;
        Ok(())
    }

    pub(crate) fn vacuum_and_truncate_wal(&mut self) -> Result<(), StoreError> {
        self.ensure_usable()?;
        self.revalidate()?;
        self.observe()?;
        let connection = self.connection.as_ref().ok_or(StoreError::Io)?;
        connection
            .execute_batch(
                "PRAGMA wal_checkpoint(TRUNCATE); \
                 VACUUM; \
                 PRAGMA wal_checkpoint(TRUNCATE);",
            )
            .map_err(|_| StoreError::Io)?;
        self.data_version_known = false;
        self.observe()?;
        Ok(())
    }

    pub(crate) fn commit_atomic_delta_with_before_commit<F>(
        &mut self,
        journal_rows: &[JournalRow],
        delta: &AtomicProjectionDelta<'_>,
        before_commit: F,
    ) -> Result<Vec<String>, StoreError>
    where
        F: FnOnce(&[String]) -> Result<(), StoreError>,
    {
        self.ensure_usable()?;
        self.revalidate()?;
        self.observe()?;
        for row in delta.objects {
            row.validate()?;
            if row.source_event_seq > delta.frontier {
                return Err(StoreError::StoreCorrupt);
            }
        }
        for row in delta.relations {
            row.validate()?;
            if row.source_event_seq > delta.frontier {
                return Err(StoreError::StoreCorrupt);
            }
        }
        for row in delta.search {
            row.validate()?;
            if row.source_event_seq > delta.frontier {
                return Err(StoreError::StoreCorrupt);
            }
        }
        self.commit_delta_tx(journal_rows, delta.frontier, None, |connection| {
            sync_object_rows(connection, delta.objects)?;
            sync_relation_rows(connection, delta.relations)?;
            let deleted_search_rows = sync_search_rows(connection, delta.search)?;
            before_commit(&deleted_search_rows)?;
            Ok(deleted_search_rows)
        })
    }

    pub(crate) fn commit_incremental_delta_with_before_commit<F, D>(
        &mut self,
        journal_rows: &[JournalRow],
        delta: &IncrementalProjectionDelta<'_>,
        mut dirty_endpoint_max_seq: D,
        before_commit: F,
    ) -> Result<(), StoreError>
    where
        F: FnOnce(&[String]) -> Result<(), StoreError>,
        D: FnMut(&str) -> u64,
    {
        self.ensure_usable()?;
        for row in delta.objects {
            row.validate()?;
            if row.source_event_seq > delta.frontier {
                return Err(StoreError::StoreCorrupt);
            }
        }
        for row in delta.relations {
            row.validate()?;
            if row.source_event_seq > delta.frontier {
                return Err(StoreError::StoreCorrupt);
            }
        }
        for (_, seq) in delta.relation_endpoint_bumps {
            if *seq > delta.frontier {
                return Err(StoreError::StoreCorrupt);
            }
        }
        for row in delta.search {
            row.validate()?;
            if row.source_event_seq > delta.frontier {
                return Err(StoreError::StoreCorrupt);
            }
        }
        self.commit_delta_tx(journal_rows, delta.frontier, None, |connection| {
            if !delta.deleted_object_ids.is_empty() {
                let mut stmt = connection
                    .prepare_cached("DELETE FROM object_rows WHERE row_id = ?1")
                    .map_err(|_| StoreError::StoreCorrupt)?;
                for row_id in delta.deleted_object_ids {
                    stmt.execute(params![row_id])
                        .map_err(|_| StoreError::StoreCorrupt)?;
                }
            }
            upsert_object_rows_batch(connection, delta.objects)?;
            if !delta.deleted_relation_endpoints.is_empty() {
                let mut stmt = connection
                    .prepare_cached(
                        "DELETE FROM relation_rows WHERE source_id = ?1 OR target_id = ?1",
                    )
                    .map_err(|_| StoreError::StoreCorrupt)?;
                for endpoint in delta.deleted_relation_endpoints {
                    stmt.execute(params![endpoint])
                        .map_err(|_| StoreError::StoreCorrupt)?;
                }
            }
            upsert_relation_rows_batch(connection, delta.relations)?;
            if !delta.relation_endpoint_bumps.is_empty() {
                let mut stmt = connection
                    .prepare_cached(
                        "UPDATE relation_rows SET source_event_seq = ?1 \
                         WHERE (source_id = ?2 OR target_id = ?2) AND source_event_seq < ?1",
                    )
                    .map_err(|_| StoreError::StoreCorrupt)?;
                for (endpoint, seq) in delta.relation_endpoint_bumps {
                    let seq_bytes = seq.to_be_bytes();
                    stmt.execute(params![seq_bytes.as_slice(), endpoint])
                        .map_err(|_| StoreError::StoreCorrupt)?;
                }
            }
            if !delta.deleted_source_seqs.is_empty() {
                repair_deleted_relation_seqs(
                    connection,
                    delta.deleted_source_seqs,
                    &mut dirty_endpoint_max_seq,
                )?;
            }
            delete_search_rows_batch(connection, delta.deleted_search_ids)?;
            upsert_search_rows_batch(connection, delta.search)?;
            before_commit(delta.deleted_search_ids)?;
            Ok(())
        })
    }

    pub(crate) fn search_row_ids(&mut self) -> Result<Vec<String>, StoreError> {
        self.ensure_usable()?;
        let connection = self.connection.as_ref().ok_or(StoreError::Io)?;
        let mut stmt = connection
            .prepare("SELECT row_id FROM search_rows ORDER BY row_id")
            .map_err(|_| StoreError::StoreCorrupt)?;
        let mut rows = stmt.query([]).map_err(|_| StoreError::StoreCorrupt)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|_| StoreError::StoreCorrupt)? {
            out.push(row.get(0).map_err(|_| StoreError::StoreCorrupt)?);
        }
        Ok(out)
    }

    fn commit_delta_tx<T>(
        &mut self,
        journal_rows: &[JournalRow],
        frontier: u64,
        seal_override: Option<([u8; 32], [u8; 32])>,
        apply_projections: impl FnOnce(&Connection) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        if !journal_rows.is_empty() {
            let first = journal_rows.first().ok_or(StoreError::StoreCorrupt)?.seq;
            let last = journal_rows.last().ok_or(StoreError::StoreCorrupt)?.seq;
            if first.checked_add(journal_rows.len() as u64 - 1) != Some(last)
                || journal_rows
                    .windows(2)
                    .any(|pair| pair[0].seq >= pair[1].seq)
                || last != frontier
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        let (next_digest, next_tip) = if let Some(explicit) = seal_override {
            explicit
        } else if journal_rows.is_empty() {
            (self.projection_digest, self.last_event_hash)
        } else {
            let mut digest = self.projection_digest;
            let mut tip = self.last_event_hash;
            for row in journal_rows {
                digest =
                    fold_projection_digest(digest, row.seq, &row.command_hash, &row.content_hash)?;
                tip = event_tip_hash(row.seq, &row.command_hash, &row.content_hash)?;
            }
            (digest, tip)
        };
        #[cfg(test)]
        let fail_after_first_insert = self.faults.fail_after_first_insert;
        #[cfg(not(test))]
        let fail_after_first_insert = false;
        #[cfg(not(test))]
        let _ = fail_after_first_insert;
        #[cfg(test)]
        let fail_commit = self.faults.fail_commit;
        #[cfg(not(test))]
        let fail_commit = false;
        let (directory, file) = self.held_identity()?;
        let data_version = self.data_version;
        let data_version_known = self.data_version_known;
        let connection = self.connection.as_ref().ok_or(StoreError::Io)?;
        connection
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|_| StoreError::Io)?;
        let mut poison = false;
        let outcome: Result<T, StoreError> = (|| {
            revalidate_physical(&directory.0, directory.1, &file.0, file.1)?;
            let observed: i64 = connection
                .pragma_query_value(None, "data_version", |row| row.get(0))
                .map_err(|_| StoreError::StoreCorrupt)?;
            if !data_version_known || observed != data_version {
                return Err(StoreError::StoreCorrupt);
            }
            if !journal_rows.is_empty() {
                let mut insert_event = connection
                    .prepare_cached(INSERT_EVENT)
                    .map_err(precommit_error)?;
                for (index, row) in journal_rows.iter().enumerate() {
                    #[cfg(test)]
                    let injected = index == 0 && fail_after_first_insert;
                    #[cfg(not(test))]
                    let injected = {
                        let _ = index;
                        false
                    };
                    if injected {
                        return Err(StoreError::Io);
                    }
                    insert_event
                        .execute(params![
                            row.seq.to_be_bytes().as_slice(),
                            row.event_id,
                            row.command_id.to_string(),
                            row.command_hash.as_slice(),
                            row.ordinal,
                            row.command_event_count,
                            row.event_type,
                            row.record_class.as_str(),
                            row.scope.project_id,
                            row.scope.repository_id,
                            row.scope.worktree_id,
                            row.scope.task_id,
                            row.scope.workstream_id,
                            row.scope.session_id,
                            row.scope.execution_lane_id,
                            row.occurred_at_us,
                            row.ingested_at_us,
                            row.source_kind.as_str(),
                            row.payload_schema,
                            encode_payload_json(&row.payload_json),
                            row.content_hash.as_slice(),
                            row.causation_id,
                            row.correlation_id,
                            row.effective_config_hash.as_slice(),
                            row.algorithm_revision,
                        ])
                        .map_err(precommit_error)?;
                }
            }
            let updated = {
                let mut stmt = connection
                    .prepare_cached(
                        "UPDATE store_meta SET frontier = ?1, projection_digest = ?2, \
                         last_event_hash = ?3 WHERE id = 1",
                    )
                    .map_err(precommit_error)?;
                stmt.execute(params![
                    frontier.to_be_bytes().as_slice(),
                    next_digest.as_slice(),
                    next_tip.as_slice(),
                ])
                .map_err(precommit_error)?
            };
            if updated != 1 {
                return Err(StoreError::StoreCorrupt);
            }
            apply_projections(connection)
        })();
        let result = match outcome {
            Ok(_) if fail_commit => {
                let _ = connection.execute_batch("ROLLBACK");
                poison = true;
                None
            }
            Ok(value) => {
                if connection.execute_batch("COMMIT").is_err() {
                    poison = true;
                    None
                } else {
                    Some(value)
                }
            }
            Err(error) => {
                let rollback = connection.execute_batch("ROLLBACK");
                if rollback.is_err() || !connection.is_autocommit() {
                    poison = true;
                    None
                } else {
                    return Err(error);
                }
            }
        };
        if poison {
            return Err(self.poison());
        }
        if self.after_commit().is_err() {
            return Err(self.poison());
        }
        self.commit_epoch = self.commit_epoch.saturating_add(1);
        self.frontier = frontier;
        self.projection_digest = next_digest;
        self.last_event_hash = next_tip;
        result.ok_or(StoreError::StoreCorrupt)
    }

    #[cfg(test)]
    pub(crate) fn tamper_projection_digest_for_test(
        &mut self,
        digest: [u8; 32],
    ) -> Result<(), StoreError> {
        self.ensure_usable()?;
        let connection = self.connection.as_mut().ok_or(StoreError::Io)?;
        let changed = connection
            .execute(
                "UPDATE store_meta SET projection_digest = ?1 WHERE id = 1",
                params![digest.as_slice()],
            )
            .map_err(|_| StoreError::Io)?;
        if changed != 1 {
            return Err(StoreError::StoreCorrupt);
        }
        self.projection_digest = digest;
        self.data_version_known = false;
        self.observe()?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn set_meta_frontier_for_test(&mut self, frontier: u64) -> Result<(), StoreError> {
        self.ensure_usable()?;
        let connection = self.connection.as_mut().ok_or(StoreError::Io)?;
        let changed = connection
            .execute(
                "UPDATE store_meta SET frontier = ?1 WHERE id = 1",
                params![frontier.to_be_bytes().as_slice()],
            )
            .map_err(|_| StoreError::Io)?;
        if changed != 1 {
            return Err(StoreError::StoreCorrupt);
        }
        self.data_version_known = false;
        self.observe()?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn clear_object_rows_for_test(&mut self) -> Result<(), StoreError> {
        self.ensure_usable()?;
        let connection = self.connection.as_mut().ok_or(StoreError::Io)?;
        let transaction = connection.transaction().map_err(|_| StoreError::Io)?;
        transaction
            .execute("DELETE FROM object_rows", [])
            .map_err(|_| StoreError::Io)?;
        transaction.commit().map_err(|_| StoreError::Io)?;
        self.data_version_known = false;
        self.observe()?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn overwrite_rows_for_test(
        &mut self,
        rows: &[JournalRow],
    ) -> Result<(), StoreError> {
        self.ensure_usable()?;
        let connection = self.connection.as_mut().ok_or(StoreError::Io)?;
        let transaction = connection.transaction().map_err(|_| StoreError::Io)?;
        transaction
            .execute("DELETE FROM journal_events", [])
            .map_err(|_| StoreError::Io)?;
        for row in rows {
            transaction
                .execute(
                    INSERT_EVENT,
                    params![
                        row.seq.to_be_bytes().as_slice(),
                        row.event_id,
                        row.command_id.to_string(),
                        row.command_hash.as_slice(),
                        row.ordinal,
                        row.command_event_count,
                        row.event_type,
                        row.record_class.as_str(),
                        row.scope.project_id,
                        row.scope.repository_id,
                        row.scope.worktree_id,
                        row.scope.task_id,
                        row.scope.workstream_id,
                        row.scope.session_id,
                        row.scope.execution_lane_id,
                        row.occurred_at_us,
                        row.ingested_at_us,
                        row.source_kind.as_str(),
                        row.payload_schema,
                        encode_payload_json(&row.payload_json),
                        row.content_hash.as_slice(),
                        row.causation_id,
                        row.correlation_id,
                        row.effective_config_hash.as_slice(),
                        row.algorithm_revision,
                    ],
                )
                .map_err(|_| StoreError::Io)?;
        }
        transaction.commit().map_err(|_| StoreError::Io)?;
        self.data_version_known = false;
        self.observe()?;
        self.frontier = rows.last().map(|row| row.seq).unwrap_or(0);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn append_rows_for_test(&mut self, rows: &[JournalRow]) -> Result<(), StoreError> {
        if rows.is_empty() {
            return Err(StoreError::InvalidInput);
        }
        let mut combined = self.rows()?;
        combined.extend_from_slice(rows);
        combined.sort_by_key(|row| row.seq);
        self.overwrite_rows_for_test(&combined)?;
        self.commit_epoch = self.commit_epoch.saturating_add(1);
        Ok(())
    }

    pub(crate) fn object_rows(&self) -> Result<Vec<ObjectRow>, StoreError> {
        self.with_connection(read_object_rows)
    }

    pub(crate) fn compiled_object_page(
        &self,
        kind: evertrace_domain::query::CompiledProjectionKind,
        after: &str,
    ) -> Result<Vec<ObjectRow>, StoreError> {
        self.with_connection(|connection| read_compiled_object_page(connection, kind, after))
    }

    pub(crate) fn object_row(&self, reference: &str) -> Result<Option<ObjectRow>, StoreError> {
        self.with_connection(|connection| read_object_row(connection, reference))
    }

    pub(crate) fn search_object_rows(
        &self,
        cancelled: &Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Vec<ObjectRow>, StoreError> {
        let flag = Arc::clone(cancelled);
        let stop = move || flag.load(Ordering::SeqCst) || Instant::now() >= deadline;
        let check = || if stop() { Err(StoreError::Io) } else { Ok(()) };
        let query = SELECT_OBJECT_ROWS;
        self.with_connection(|connection| {
            check()?;
            connection
                .progress_handler(1000, Some(stop.clone()))
                .map_err(|_| StoreError::Io)?;
            let result = read_object_rows_query(connection, query, check);
            connection
                .progress_handler(0, None::<fn() -> bool>)
                .map_err(|_| StoreError::StoreCorrupt)?;
            check()?;
            result
        })
    }

    #[cfg(test)]
    pub(crate) fn insert_object_row_for_test(&mut self, row: &ObjectRow) -> Result<(), StoreError> {
        self.ensure_usable()?;
        let connection = self.connection.as_mut().ok_or(StoreError::Io)?;
        let transaction = connection.transaction().map_err(|_| StoreError::Io)?;
        upsert_object_row(&transaction, row)?;
        transaction.commit().map_err(|_| StoreError::Io)?;
        self.data_version_known = false;
        self.observe()?;
        self.commit_epoch = self.commit_epoch.saturating_add(1);
        Ok(())
    }

    pub(crate) fn rows_until(&self, frontier: u64) -> Result<Vec<JournalRow>, StoreError> {
        self.with_connection(|connection| read_rows_until(connection, frontier))
    }

    pub(crate) fn normal_search_route_scope_rows(
        &self,
        task_id: Option<evertrace_domain::ids::TaskId>,
        repository_id: Option<evertrace_domain::ids::RepositoryId>,
        worktree_id: Option<evertrace_domain::ids::WorktreeId>,
    ) -> Result<Vec<ObjectRow>, StoreError> {
        self.with_connection(|connection| {
            read_normal_search_route_scope_rows(connection, task_id, repository_id, worktree_id)
        })
    }

    pub(crate) fn relation_rows(&self) -> Result<Vec<RelationProjectionRow>, StoreError> {
        self.with_connection(read_relation_rows)
    }

    pub(crate) fn search_rows(&self) -> Result<Vec<SearchProjectionRow>, StoreError> {
        self.with_connection(read_search_rows_internal)
    }

    #[cfg(test)]
    pub(crate) fn drop_search_fts_for_test(&mut self) -> Result<(), StoreError> {
        self.ensure_usable()?;
        let connection = self.connection.as_mut().ok_or(StoreError::Io)?;
        connection
            .execute("DROP TABLE search_fts", [])
            .map_err(|_| StoreError::Io)?;
        self.data_version_known = false;
        self.observe()?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn clear_search_rows_for_test(&mut self) -> Result<(), StoreError> {
        self.ensure_usable()?;
        let connection = self.connection.as_mut().ok_or(StoreError::Io)?;
        let transaction = connection.transaction().map_err(|_| StoreError::Io)?;
        let _ = transaction.execute("DELETE FROM search_fts", []);
        transaction
            .execute("DELETE FROM search_rows", [])
            .map_err(|_| StoreError::Io)?;
        transaction.commit().map_err(|_| StoreError::Io)?;
        self.data_version_known = false;
        self.observe()?;
        Ok(())
    }

    pub(crate) fn search_fts_present(&self) -> Result<bool, StoreError> {
        self.with_connection(search_fts_present_ro)
    }

    pub(crate) fn search_fts_matches_rows(&self) -> Result<bool, StoreError> {
        self.with_connection(read_search_fts_matches_rows)
    }

    pub(crate) fn optimize_database(&self) -> Result<(), StoreError> {
        self.with_connection(|connection| {
            connection
                .execute_batch("PRAGMA optimize")
                .map_err(|_| StoreError::Io)
        })
    }

    pub(crate) fn checkpoint_and_close(&mut self) -> Result<bool, StoreError> {
        if self.poisoned {
            return Err(StoreError::Io);
        }
        self.revalidate()?;
        self.observe()?;
        let connection = self.connection.as_ref().ok_or(StoreError::Io)?;
        let (busy, _log, _checkpointed): (i64, i64, i64) = connection
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .map_err(|_| StoreError::Io)?;
        self.observe()?;
        if busy != 0 {
            return Ok(false);
        }
        let connection = self.connection.take().ok_or(StoreError::Io)?;
        connection.close().map_err(|_| StoreError::Io)?;
        self.revalidate()?;
        Ok(true)
    }

    /// Terminal actor close: invalidate the state and drop the actual SQLite
    /// connection without requiring a WAL checkpoint, so a third-party reader
    /// that keeps the WAL busy cannot block actor shutdown. The invalidation
    /// also stops any cloned SQLite handle from writing after the
    /// connection is gone.
    pub(crate) fn close_connection(&mut self) -> Result<(), StoreError> {
        self.poisoned = true;
        let connection = self.connection.take().ok_or(StoreError::Io)?;
        connection.close().map_err(|_| StoreError::Io)
    }

    pub(crate) fn has_open_connection(&self) -> bool {
        self.connection.is_some()
    }

    fn with_connection<T>(
        &self,
        read: impl FnOnce(&Connection) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        self.ensure_usable()?;
        self.revalidate()?;
        let connection = self.connection.as_ref().ok_or(StoreError::Io)?;
        let check_external_commit = || {
            let data_version: i64 = connection
                .pragma_query_value(None, "data_version", |row| row.get(0))
                .map_err(|_| StoreError::StoreCorrupt)?;
            if !self.data_version_known || data_version != self.data_version {
                return Err(StoreError::StoreCorrupt);
            }
            Ok(())
        };
        check_external_commit()?;
        let result = read(connection);
        self.revalidate()?;
        check_external_commit()?;
        result
    }

    fn ensure_usable(&self) -> Result<(), StoreError> {
        if self.poisoned {
            return Err(StoreError::Io);
        }
        Ok(())
    }

    /// Observe `PRAGMA data_version` on the writer connection.  Only another
    /// connection's committed changes move it (never this connection's own
    /// commits), so any unexpected move is an external commit and fails
    /// closed.  The handle poisons itself and requires a reopen.
    fn observe(&mut self) -> Result<(), StoreError> {
        let connection = self.connection.as_ref().ok_or(StoreError::Io)?;
        let data_version: i64 = connection
            .pragma_query_value(None, "data_version", |row| row.get(0))
            .map_err(|_| StoreError::StoreCorrupt)?;
        if self.data_version_known && data_version != self.data_version {
            self.poisoned = true;
            self.connection = None;
            return Err(StoreError::StoreCorrupt);
        }
        self.data_version = data_version;
        self.data_version_known = true;
        Ok(())
    }

    fn after_commit(&mut self) -> Result<(), StoreError> {
        self.revalidate()?;
        let connection = self.connection.as_ref().ok_or(StoreError::Io)?;
        let data_version: i64 = connection
            .pragma_query_value(None, "data_version", |row| row.get(0))
            .map_err(|_| StoreError::StoreCorrupt)?;
        if data_version != self.data_version {
            return Err(StoreError::StoreCorrupt);
        }
        Ok(())
    }

    fn poison(&mut self) -> StoreError {
        self.poisoned = true;
        drop(self.connection.take());
        StoreError::Io
    }

    pub(crate) fn revalidate(&self) -> Result<(), StoreError> {
        let held = self.directory.metadata().map_err(|_| StoreError::Io)?;
        revalidate_physical(
            &self.directory_path,
            (held.dev(), held.ino()),
            &self.path,
            self.file_identity,
        )
    }

    fn held_identity(&self) -> Result<(HeldPathIdentity, HeldPathIdentity), StoreError> {
        let held = self.directory.metadata().map_err(|_| StoreError::Io)?;
        Ok((
            (self.directory_path.clone(), (held.dev(), held.ino())),
            (self.path.clone(), self.file_identity),
        ))
    }
}

fn revalidate_physical(
    directory_path: &Path,
    directory_identity: (u64, u64),
    path: &Path,
    file_identity: (u64, u64),
) -> Result<(), StoreError> {
    let located = fs::symlink_metadata(directory_path).map_err(|_| StoreError::Io)?;
    validate_directory_metadata(&located)?;
    if !located.is_dir()
        || located.file_type().is_symlink()
        || (located.dev(), located.ino()) != directory_identity
    {
        return Err(StoreError::StoreCorrupt);
    }
    let file = fs::symlink_metadata(path).map_err(|_| StoreError::StoreCorrupt)?;
    validate_file_metadata(&file)?;
    if (file.dev(), file.ino()) != file_identity {
        return Err(StoreError::StoreCorrupt);
    }
    for suffix in [WAL_FILE_SUFFIX, SHM_FILE_SUFFIX] {
        match fs::symlink_metadata(sidecar_path(path, suffix)) {
            Ok(sidecar) => validate_file_metadata(&sidecar)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(StoreError::Io),
        }
    }
    Ok(())
}

/// Streams existing `object_rows` in PK (`row_id`) order against `expected`, collecting only
/// changed/deleted rows so non-incremental commits never hold two full 200k-row copies in RAM.
fn sync_object_rows(connection: &Connection, expected: &[ObjectRow]) -> Result<(), StoreError> {
    let mut sorted_idx: Option<Vec<usize>> = None;
    let is_strictly_sorted = expected
        .windows(2)
        .all(|pair| pair[0].row_id < pair[1].row_id);
    if !is_strictly_sorted {
        let mut by_id = BTreeMap::<&str, usize>::new();
        for (idx, row) in expected.iter().enumerate() {
            by_id.insert(row.row_id.as_str(), idx);
        }
        sorted_idx = Some(by_id.into_values().collect());
    }
    let expected_len = sorted_idx.as_ref().map_or(expected.len(), Vec::len);
    let expected_at = |pos: usize| -> &ObjectRow {
        match &sorted_idx {
            Some(indices) => &expected[indices[pos]],
            None => &expected[pos],
        }
    };

    let mut to_delete = Vec::<String>::new();
    let mut to_upsert = Vec::<&ObjectRow>::new();
    let mut exp_pos = 0_usize;
    {
        let mut statement = connection
            .prepare_cached(SELECT_OBJECT_ROWS)
            .map_err(|_| StoreError::StoreCorrupt)?;
        let mut queried = statement.query([]).map_err(|_| StoreError::StoreCorrupt)?;
        while let Some(sql_row) = queried.next().map_err(|_| StoreError::StoreCorrupt)? {
            let existing = object_row_from_sql(sql_row)?;
            while exp_pos < expected_len
                && expected_at(exp_pos).row_id.as_str() < existing.row_id.as_str()
            {
                to_upsert.push(expected_at(exp_pos));
                exp_pos += 1;
            }
            if exp_pos < expected_len
                && expected_at(exp_pos).row_id.as_str() == existing.row_id.as_str()
            {
                let target = expected_at(exp_pos);
                if &existing != target {
                    to_upsert.push(target);
                }
                exp_pos += 1;
            } else {
                to_delete.push(existing.row_id);
            }
        }
    }
    while exp_pos < expected_len {
        to_upsert.push(expected_at(exp_pos));
        exp_pos += 1;
    }
    if !to_delete.is_empty() {
        let mut del_stmt = connection
            .prepare_cached("DELETE FROM object_rows WHERE row_id = ?1")
            .map_err(|_| StoreError::StoreCorrupt)?;
        for row_id in &to_delete {
            del_stmt
                .execute(params![row_id])
                .map_err(|_| StoreError::StoreCorrupt)?;
        }
    }
    for row in to_upsert {
        upsert_object_row(connection, row)?;
    }
    Ok(())
}

fn sync_relation_rows(
    connection: &Connection,
    expected: &[RelationProjectionRow],
) -> Result<(), StoreError> {
    let existing = read_relation_rows(connection)?;
    let existing_by_id = existing
        .iter()
        .map(|row| (row.row_id.as_str(), row))
        .collect::<BTreeMap<_, _>>();
    let expected_ids = expected
        .iter()
        .map(|row| row.row_id.as_str())
        .collect::<BTreeSet<_>>();
    for row in &existing {
        if !expected_ids.contains(row.row_id.as_str()) {
            connection
                .execute(
                    "DELETE FROM relation_rows WHERE row_id = ?1",
                    params![&row.row_id],
                )
                .map_err(|_| StoreError::StoreCorrupt)?;
        }
    }
    for row in expected {
        if existing_by_id.get(row.row_id.as_str()).copied() != Some(row) {
            upsert_relation_row(connection, row)?;
        }
    }
    Ok(())
}

fn sync_search_rows(
    connection: &Connection,
    expected: &[SearchProjectionRow],
) -> Result<Vec<String>, StoreError> {
    let existing = read_search_rows_internal(connection)?;
    let existing_by_id = existing
        .iter()
        .map(|row| (row.row_id.as_str(), row))
        .collect::<BTreeMap<_, _>>();
    let expected_ids = expected
        .iter()
        .map(|row| row.row_id.as_str())
        .collect::<BTreeSet<_>>();
    let mut deleted = Vec::new();
    for row in &existing {
        if !expected_ids.contains(row.row_id.as_str()) {
            delete_search_row(connection, &row.row_id)?;
            deleted.push(row.row_id.clone());
        }
    }
    for row in expected {
        if existing_by_id.get(row.row_id.as_str()).copied() != Some(row) {
            upsert_search_row(connection, row)?;
        }
    }
    Ok(deleted)
}

const UPSERT_OBJECT_ROW_SQL: &str = "INSERT INTO object_rows (row_id, row_class, object_family, object_kind, object_id, \
     current_revision_id, lifecycle, epistemic, authority, publication_state, support_state, \
     project_id, repository_id, worktree_id, task_id, workstream_id, session_id, payload_json, \
     source_event_seq, projection_generation) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, \
     ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20) \
     ON CONFLICT(row_id) DO UPDATE SET row_class = excluded.row_class, \
     object_family = excluded.object_family, object_kind = excluded.object_kind, \
     object_id = excluded.object_id, current_revision_id = excluded.current_revision_id, \
     lifecycle = excluded.lifecycle, epistemic = excluded.epistemic, \
     authority = excluded.authority, publication_state = excluded.publication_state, \
     support_state = excluded.support_state, project_id = excluded.project_id, \
     repository_id = excluded.repository_id, worktree_id = excluded.worktree_id, \
     task_id = excluded.task_id, workstream_id = excluded.workstream_id, \
     session_id = excluded.session_id, payload_json = excluded.payload_json, \
     source_event_seq = excluded.source_event_seq, \
     projection_generation = excluded.projection_generation";

const UPSERT_RELATION_ROW_SQL: &str = "INSERT INTO relation_rows (row_id, relation_kind, source_id, target_id, source_event_seq, \
     projection_generation) VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
     ON CONFLICT(row_id) DO UPDATE SET relation_kind = excluded.relation_kind, \
     source_id = excluded.source_id, target_id = excluded.target_id, \
     source_event_seq = excluded.source_event_seq, \
     projection_generation = excluded.projection_generation";

fn upsert_object_rows_batch(
    transaction: &Connection,
    rows: &[ObjectRow],
) -> Result<(), StoreError> {
    if rows.is_empty() {
        return Ok(());
    }
    let mut stmt = transaction
        .prepare_cached(UPSERT_OBJECT_ROW_SQL)
        .map_err(|_| StoreError::StoreCorrupt)?;
    for row in rows {
        stmt.execute(params![
            row.row_id,
            row.row_class.map(ObjectRowClass::as_str),
            row.object_family.map(ObjectFamily::as_str),
            row.object_kind,
            row.object_id,
            row.current_revision_id,
            row.lifecycle,
            row.epistemic,
            row.authority,
            row.publication_state,
            row.support_state,
            row.project_id,
            row.repository_id,
            row.worktree_id,
            row.task_id,
            row.workstream_id,
            row.session_id,
            row.payload_json.as_deref().map(encode_payload_json),
            row.source_event_seq.to_be_bytes().as_slice(),
            row.projection_generation.to_be_bytes().as_slice(),
        ])
        .map_err(|_| StoreError::StoreCorrupt)?;
    }
    Ok(())
}

fn upsert_object_row(transaction: &Connection, row: &ObjectRow) -> Result<(), StoreError> {
    let mut stmt = transaction
        .prepare_cached(UPSERT_OBJECT_ROW_SQL)
        .map_err(|_| StoreError::StoreCorrupt)?;
    stmt.execute(params![
        row.row_id,
        row.row_class.map(ObjectRowClass::as_str),
        row.object_family.map(ObjectFamily::as_str),
        row.object_kind,
        row.object_id,
        row.current_revision_id,
        row.lifecycle,
        row.epistemic,
        row.authority,
        row.publication_state,
        row.support_state,
        row.project_id,
        row.repository_id,
        row.worktree_id,
        row.task_id,
        row.workstream_id,
        row.session_id,
        row.payload_json.as_deref().map(encode_payload_json),
        row.source_event_seq.to_be_bytes().as_slice(),
        row.projection_generation.to_be_bytes().as_slice(),
    ])
    .map_err(|_| StoreError::StoreCorrupt)?;
    Ok(())
}

fn upsert_relation_rows_batch(
    transaction: &Connection,
    rows: &[RelationProjectionRow],
) -> Result<(), StoreError> {
    if rows.is_empty() {
        return Ok(());
    }
    let mut stmt = transaction
        .prepare_cached(UPSERT_RELATION_ROW_SQL)
        .map_err(|_| StoreError::StoreCorrupt)?;
    for row in rows {
        stmt.execute(params![
            row.row_id,
            row.relation_kind,
            row.source_id,
            row.target_id,
            row.source_event_seq.to_be_bytes().as_slice(),
            row.projection_generation.to_be_bytes().as_slice(),
        ])
        .map_err(|_| StoreError::StoreCorrupt)?;
    }
    Ok(())
}

fn upsert_relation_row(
    transaction: &Connection,
    row: &RelationProjectionRow,
) -> Result<(), StoreError> {
    let mut stmt = transaction
        .prepare_cached(UPSERT_RELATION_ROW_SQL)
        .map_err(|_| StoreError::StoreCorrupt)?;
    stmt.execute(params![
        row.row_id,
        row.relation_kind,
        row.source_id,
        row.target_id,
        row.source_event_seq.to_be_bytes().as_slice(),
        row.projection_generation.to_be_bytes().as_slice(),
    ])
    .map_err(|_| StoreError::StoreCorrupt)?;
    Ok(())
}

fn decode_seq_blob(seq_blob: Vec<u8>) -> Result<u64, StoreError> {
    let arr: [u8; 8] = seq_blob.try_into().map_err(|_| StoreError::StoreCorrupt)?;
    Ok(u64::from_be_bytes(arr))
}

fn read_object_payload_and_seq_by_id(
    connection: &Connection,
    row_id: &str,
) -> Result<Option<(Option<String>, u64)>, StoreError> {
    let row = connection
        .query_row(
            "SELECT payload_json, source_event_seq FROM object_rows WHERE row_id = ?1",
            params![row_id],
            |row| {
                let payload = match row.get_ref(0)? {
                    rusqlite::types::ValueRef::Null => None,
                    other => Some(decode_payload_value(other).map_err(|_| {
                        rusqlite::Error::InvalidColumnType(
                            0,
                            "payload_json".into(),
                            rusqlite::types::Type::Blob,
                        )
                    })?),
                };
                Ok((payload, row.get::<_, Vec<u8>>(1)?))
            },
        )
        .optional()
        .map_err(|_| StoreError::StoreCorrupt)?;
    row.map(|(payload, blob)| Ok((payload, decode_seq_blob(blob)?)))
        .transpose()
}

fn max_cold_seq_for_column(
    connection: &Connection,
    column: &str,
    value: &str,
) -> Result<u64, StoreError> {
    let sql = format!(
        "SELECT MAX(source_event_seq) FROM object_rows \
         WHERE object_kind IN ('source_receipt', 'evidence_surface') AND {column} = ?1"
    );
    let seq_blob: Option<Vec<u8>> = connection
        .query_row(&sql, params![value], |row| row.get(0))
        .map_err(|_| StoreError::StoreCorrupt)?;
    seq_blob.map_or(Ok(0), decode_seq_blob)
}

fn repair_deleted_relation_seqs<D>(
    connection: &Connection,
    deleted_source_seqs: &[u64],
    dirty_endpoint_max_seq: &mut D,
) -> Result<(), StoreError>
where
    D: FnMut(&str) -> u64,
{
    let seq_set = deleted_source_seqs.iter().copied().collect::<BTreeSet<_>>();
    let mut stmt = connection
        .prepare("SELECT row_id, source_id, target_id, source_event_seq FROM relation_rows")
        .map_err(|_| StoreError::StoreCorrupt)?;
    let mut rows = stmt.query([]).map_err(|_| StoreError::StoreCorrupt)?;
    let mut affected = Vec::<(String, String, String)>::new();
    while let Some(row) = rows.next().map_err(|_| StoreError::StoreCorrupt)? {
        if seq_set.contains(&decode_seq_blob(
            row.get(3).map_err(|_| StoreError::StoreCorrupt)?,
        )?) {
            affected.push((
                row.get(0).map_err(|_| StoreError::StoreCorrupt)?,
                row.get(1).map_err(|_| StoreError::StoreCorrupt)?,
                row.get(2).map_err(|_| StoreError::StoreCorrupt)?,
            ));
        }
    }
    drop(rows);
    drop(stmt);
    if affected.is_empty() {
        return Ok(());
    }
    let endpoints: BTreeSet<String> = affected
        .iter()
        .flat_map(|(_, src, tgt)| [src.clone(), tgt.clone()])
        .collect();
    let mut endpoint_seqs = BTreeMap::<String, u64>::new();
    let mut bump_seq = |key: String, seq: u64| {
        if endpoints.contains(&key) {
            endpoint_seqs
                .entry(key)
                .and_modify(|cur| *cur = (*cur).max(seq))
                .or_insert(seq);
        }
    };
    for row in &read_hot_boot_object_rows(connection)? {
        if crate::projections::recall_trigger_contract(row)?.is_some()
            || crate::projections::recall_need(row)?.is_some()
            || crate::projections::l3_core_projection(row)?.is_some()
            || crate::session_import::restore_current(row)?.is_some()
        {
            continue;
        }
        if let Some(wiki) = crate::projections::wiki_projection(row)? {
            bump_seq(wiki.page_id.to_string(), row.source_event_seq);
            continue;
        }
        for ep in [row.object_id.as_ref(), row.current_revision_id.as_ref()]
            .into_iter()
            .flatten()
        {
            bump_seq(ep.clone(), row.source_event_seq);
        }
        if let Some(json) = row.payload_json.as_deref()
            && endpoints.iter().any(|ep| json.contains(ep.as_str()))
        {
            let payload: crate::JournalPayload =
                serde_json::from_str(json).map_err(|_| StoreError::StoreCorrupt)?;
            let mut local = BTreeMap::new();
            crate::query::index_typed_ids(&payload, row.source_event_seq, &mut local)?;
            for (k, v) in local {
                bump_seq(k, v);
            }
        }
    }
    for ep in &endpoints {
        let mut max_seq = endpoint_seqs
            .get(ep)
            .copied()
            .unwrap_or(0)
            .max(dirty_endpoint_max_seq(ep));
        if let Ok(obs_id) = ep.parse::<evertrace_domain::ids::SourceObservationId>() {
            if let Some((payload_opt, seq)) = read_object_payload_and_seq_by_id(
                connection,
                &format!("object:evidence:source_observation:{obs_id}"),
            )? {
                max_seq = max_seq.max(seq);
                if let Some(json) = payload_opt.as_deref()
                    && let Ok(crate::JournalPayload::SourceObservationRecorded(obs)) =
                        serde_json::from_str::<crate::JournalPayload>(json)
                    && let Some((_, rec_seq)) = read_object_payload_and_seq_by_id(
                        connection,
                        &format!("object:evidence:source_receipt:{}", obs.source_receipt_ref),
                    )?
                {
                    max_seq = max_seq.max(rec_seq);
                }
            }
            if let Some((_, seq)) = read_object_payload_and_seq_by_id(
                connection,
                &format!("projection:evidence_surface:{obs_id}"),
            )? {
                max_seq = max_seq.max(seq);
            }
        } else if let Ok(rec_id) = ep.parse::<evertrace_domain::ids::SourceReceiptId>() {
            if let Some((payload_opt, seq)) = read_object_payload_and_seq_by_id(
                connection,
                &format!("object:evidence:source_receipt:{rec_id}"),
            )? {
                max_seq = max_seq.max(seq);
                if let Some(json) = payload_opt.as_deref()
                    && let Ok(crate::JournalPayload::SourceReceiptRecorded(rec)) =
                        serde_json::from_str::<crate::JournalPayload>(json)
                    && let Some((_, obs_seq)) = read_object_payload_and_seq_by_id(
                        connection,
                        &format!(
                            "object:evidence:source_observation:{}",
                            rec.source_observation_id
                        ),
                    )?
                {
                    max_seq = max_seq.max(obs_seq);
                }
            }
        } else if let Some(col) = if ep.parse::<evertrace_domain::ids::RepositoryId>().is_ok() {
            Some("repository_id")
        } else if ep.parse::<evertrace_domain::ids::TaskId>().is_ok() {
            Some("task_id")
        } else if ep.parse::<evertrace_domain::ids::WorktreeId>().is_ok() {
            Some("worktree_id")
        } else {
            None
        } {
            max_seq = max_seq.max(max_cold_seq_for_column(connection, col, ep)?);
        }
        endpoint_seqs.insert(ep.clone(), max_seq);
    }
    let mut update = connection
        .prepare("UPDATE relation_rows SET source_event_seq = ?1 WHERE row_id = ?2")
        .map_err(|_| StoreError::StoreCorrupt)?;
    for (row_id, src, tgt) in affected {
        let next_seq = endpoint_seqs
            .get(&src)
            .copied()
            .unwrap_or(0)
            .max(endpoint_seqs.get(&tgt).copied().unwrap_or(0));
        update
            .execute(params![next_seq.to_be_bytes().as_slice(), row_id])
            .map_err(|_| StoreError::StoreCorrupt)?;
    }
    Ok(())
}

const UPSERT_SEARCH_ROW_SQL: &str = "INSERT INTO search_rows (row_id, row_variant, candidate_id, source_ref, source_kind, \
     text, source_role, content_trust, capture_completeness, instruction_authority, \
     object_kind, currentness, lifecycle, epistemic, authority, task_id, repository_id, \
     worktree_id, event_time_us, recorded_at_us, source_sequence, time_domain, \
     retrieval_completeness, suppression_ref_hash, source_event_seq, projection_generation) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, \
     ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26) \
     ON CONFLICT(row_id) DO UPDATE SET row_variant = excluded.row_variant, \
     candidate_id = excluded.candidate_id, source_ref = excluded.source_ref, \
     source_kind = excluded.source_kind, text = excluded.text, \
     source_role = excluded.source_role, content_trust = excluded.content_trust, \
     capture_completeness = excluded.capture_completeness, \
     instruction_authority = excluded.instruction_authority, \
     object_kind = excluded.object_kind, currentness = excluded.currentness, \
     lifecycle = excluded.lifecycle, epistemic = excluded.epistemic, \
     authority = excluded.authority, task_id = excluded.task_id, \
     repository_id = excluded.repository_id, worktree_id = excluded.worktree_id, \
     event_time_us = excluded.event_time_us, recorded_at_us = excluded.recorded_at_us, \
     source_sequence = excluded.source_sequence, time_domain = excluded.time_domain, \
     retrieval_completeness = excluded.retrieval_completeness, \
     suppression_ref_hash = excluded.suppression_ref_hash, \
     source_event_seq = excluded.source_event_seq, \
     projection_generation = excluded.projection_generation \
     RETURNING rowid";

fn delete_search_rows_batch(
    transaction: &Connection,
    row_ids: &[String],
) -> Result<(), StoreError> {
    if row_ids.is_empty() {
        return Ok(());
    }
    let mut select_stmt = transaction
        .prepare_cached("SELECT rowid FROM search_rows WHERE row_id = ?1")
        .map_err(|_| StoreError::StoreCorrupt)?;
    let mut del_fts = transaction
        .prepare_cached("DELETE FROM search_fts WHERE rowid = ?1")
        .map_err(|_| StoreError::StoreCorrupt)?;
    let mut del_row = transaction
        .prepare_cached("DELETE FROM search_rows WHERE rowid = ?1")
        .map_err(|_| StoreError::StoreCorrupt)?;
    for row_id in row_ids {
        let existing: Option<i64> = select_stmt
            .query_row(params![row_id], |row| row.get(0))
            .optional()
            .map_err(|_| StoreError::StoreCorrupt)?;
        if let Some(rowid) = existing {
            del_fts
                .execute(params![rowid])
                .map_err(|_| StoreError::StoreCorrupt)?;
            del_row
                .execute(params![rowid])
                .map_err(|_| StoreError::StoreCorrupt)?;
        }
    }
    Ok(())
}

fn delete_search_row(transaction: &Connection, row_id: &str) -> Result<(), StoreError> {
    let mut select_stmt = transaction
        .prepare_cached("SELECT rowid FROM search_rows WHERE row_id = ?1")
        .map_err(|_| StoreError::StoreCorrupt)?;
    let existing: Option<i64> = select_stmt
        .query_row(params![row_id], |row| row.get(0))
        .optional()
        .map_err(|_| StoreError::StoreCorrupt)?;
    if let Some(rowid) = existing {
        transaction
            .prepare_cached("DELETE FROM search_fts WHERE rowid = ?1")
            .map_err(|_| StoreError::StoreCorrupt)?
            .execute(params![rowid])
            .map_err(|_| StoreError::StoreCorrupt)?;
        transaction
            .prepare_cached("DELETE FROM search_rows WHERE rowid = ?1")
            .map_err(|_| StoreError::StoreCorrupt)?
            .execute(params![rowid])
            .map_err(|_| StoreError::StoreCorrupt)?;
    }
    Ok(())
}

fn upsert_search_rows_batch(
    transaction: &Connection,
    rows: &[SearchProjectionRow],
) -> Result<(), StoreError> {
    if rows.is_empty() {
        return Ok(());
    }
    let mut select_stmt = transaction
        .prepare_cached("SELECT rowid FROM search_rows WHERE row_id = ?1")
        .map_err(|_| StoreError::StoreCorrupt)?;
    let mut del_fts = transaction
        .prepare_cached("DELETE FROM search_fts WHERE rowid = ?1")
        .map_err(|_| StoreError::StoreCorrupt)?;
    let mut upsert_stmt = transaction
        .prepare_cached(UPSERT_SEARCH_ROW_SQL)
        .map_err(|_| StoreError::StoreCorrupt)?;
    let mut ins_fts = transaction
        .prepare_cached("INSERT INTO search_fts (rowid, text_fts) VALUES (?1, ?2)")
        .map_err(|_| StoreError::StoreCorrupt)?;
    for row in rows {
        let existing: Option<i64> = select_stmt
            .query_row(params![&row.row_id], |row| row.get(0))
            .optional()
            .map_err(|_| StoreError::StoreCorrupt)?;
        if let Some(old_rowid) = existing {
            del_fts
                .execute(params![old_rowid])
                .map_err(|_| StoreError::StoreCorrupt)?;
        }
        let rowid: i64 = upsert_stmt
            .query_row(
                params![
                    row.row_id,
                    row.row_variant,
                    row.candidate_id,
                    row.source_ref,
                    row.source_kind,
                    row.text,
                    row.source_role,
                    row.content_trust,
                    row.capture_completeness,
                    row.instruction_authority,
                    row.object_kind,
                    row.currentness,
                    row.lifecycle,
                    row.epistemic,
                    row.authority,
                    row.task_id,
                    row.repository_id,
                    row.worktree_id,
                    row.event_time_us,
                    row.recorded_at_us,
                    row.source_sequence.to_be_bytes().as_slice(),
                    row.time_domain,
                    row.retrieval_completeness,
                    row.suppression_ref_hash,
                    row.source_event_seq.to_be_bytes().as_slice(),
                    row.projection_generation.to_be_bytes().as_slice(),
                ],
                |sql_row| sql_row.get(0),
            )
            .map_err(|_| StoreError::StoreCorrupt)?;
        let normalized = crate::fts::normalize_index_text(&row.text);
        ins_fts
            .execute(params![rowid, normalized])
            .map_err(|_| StoreError::StoreCorrupt)?;
    }
    Ok(())
}

fn upsert_search_row(
    transaction: &Connection,
    row: &SearchProjectionRow,
) -> Result<(), StoreError> {
    let existing: Option<i64> = transaction
        .prepare_cached("SELECT rowid FROM search_rows WHERE row_id = ?1")
        .map_err(|_| StoreError::StoreCorrupt)?
        .query_row(params![&row.row_id], |row| row.get(0))
        .optional()
        .map_err(|_| StoreError::StoreCorrupt)?;
    if let Some(old_rowid) = existing {
        transaction
            .prepare_cached("DELETE FROM search_fts WHERE rowid = ?1")
            .map_err(|_| StoreError::StoreCorrupt)?
            .execute(params![old_rowid])
            .map_err(|_| StoreError::StoreCorrupt)?;
    }
    let rowid: i64 = transaction
        .prepare_cached(UPSERT_SEARCH_ROW_SQL)
        .map_err(|_| StoreError::StoreCorrupt)?
        .query_row(
            params![
                row.row_id,
                row.row_variant,
                row.candidate_id,
                row.source_ref,
                row.source_kind,
                row.text,
                row.source_role,
                row.content_trust,
                row.capture_completeness,
                row.instruction_authority,
                row.object_kind,
                row.currentness,
                row.lifecycle,
                row.epistemic,
                row.authority,
                row.task_id,
                row.repository_id,
                row.worktree_id,
                row.event_time_us,
                row.recorded_at_us,
                row.source_sequence.to_be_bytes().as_slice(),
                row.time_domain,
                row.retrieval_completeness,
                row.suppression_ref_hash,
                row.source_event_seq.to_be_bytes().as_slice(),
                row.projection_generation.to_be_bytes().as_slice(),
            ],
            |sql_row| sql_row.get(0),
        )
        .map_err(|_| StoreError::StoreCorrupt)?;
    let normalized = crate::fts::normalize_index_text(&row.text);
    transaction
        .prepare_cached("INSERT INTO search_fts (rowid, text_fts) VALUES (?1, ?2)")
        .map_err(|_| StoreError::StoreCorrupt)?
        .execute(params![rowid, normalized])
        .map_err(|_| StoreError::StoreCorrupt)?;
    Ok(())
}

fn precommit_error(error: rusqlite::Error) -> StoreError {
    match error {
        rusqlite::Error::SqliteFailure(error, _)
            if error.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            StoreError::StoreCorrupt
        }
        _ => StoreError::Io,
    }
}

pub(crate) struct VerifiedSqliteState {
    pub(crate) frontier: u64,
    pub(crate) rows: Vec<JournalRow>,
    pub(crate) objects: Vec<ObjectRow>,
    pub(crate) relations: Vec<RelationProjectionRow>,
    pub(crate) search: Vec<SearchProjectionRow>,
}

fn open_immutable_connection(
    native_dir: &Path,
    require_no_sidecars: bool,
) -> Result<Connection, StoreError> {
    evertrace_capture::ConfinedRoot::open_owned_private(native_dir)
        .map_err(|_| StoreError::StoreCorrupt)?;
    let path = native_dir.join(SQLITE_FILE_NAME);
    let metadata = fs::symlink_metadata(&path).map_err(|_| StoreError::Io)?;
    validate_file_metadata(&metadata)?;
    if require_no_sidecars {
        for suffix in ["-wal", "-shm"] {
            match fs::symlink_metadata(native_dir.join(format!("{SQLITE_FILE_NAME}{suffix}"))) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Ok(_) => return Err(StoreError::StoreCorrupt),
                Err(_) => return Err(StoreError::Io),
            }
        }
    }
    // Open the closed copy immutably so verification never creates WAL/SHM
    // bookkeeping that the file manifest and its recorded identities do not
    // list.
    let mut uri = String::from("file:");
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &byte in path.as_os_str().as_encoded_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'.' | b'_' | b'~') {
            uri.push(char::from(byte));
        } else {
            uri.push('%');
            uri.push(char::from(HEX[usize::from(byte >> 4)]));
            uri.push(char::from(HEX[usize::from(byte & 15)]));
        }
    }
    uri.push_str("?immutable=1");
    let connection = Connection::open_with_flags(
        &uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_URI,
    )
    .map_err(|_| StoreError::Io)?;
    connection
        .busy_timeout(BUSY_TIMEOUT)
        .map_err(|_| StoreError::Io)?;
    register_payload_functions(&connection)?;
    Ok(connection)
}

pub(crate) fn inspect_sqlite_user_version(native_dir: &Path) -> Result<Option<i64>, StoreError> {
    let path = native_dir.join(SQLITE_FILE_NAME);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(StoreError::Io),
        Ok(metadata) => validate_file_metadata(&metadata)?,
    }
    let connection = open_immutable_connection(native_dir, false)?;
    let application_id: i64 = connection
        .pragma_query_value(None, "application_id", |row| row.get(0))
        .map_err(|_| StoreError::StoreCorrupt)?;
    if application_id != APPLICATION_ID {
        return Err(StoreError::StoreCorrupt);
    }
    let user_version: i64 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|_| StoreError::StoreCorrupt)?;
    Ok(Some(user_version))
}

pub(crate) fn verify_store_database(native_dir: &Path) -> Result<VerifiedSqliteState, StoreError> {
    let connection = open_immutable_connection(native_dir, true)?;
    validate_read_header(&connection)?;
    validate_physical_schema(&connection)?;
    let meta_frontier = read_store_meta_frontier(&connection)?;
    let rows = read_all_rows(&connection)?;
    validate_journal_rows(&rows)?;
    let frontier = rows.last().map(|row| row.seq).unwrap_or(0);
    if meta_frontier != frontier {
        return Err(StoreError::StoreCorrupt);
    }
    let objects = read_object_rows(&connection)?;
    if objects.iter().any(|row| row.source_event_seq > frontier) {
        return Err(StoreError::StoreCorrupt);
    }
    let relations = read_relation_rows(&connection)?;
    if relations.iter().any(|row| row.source_event_seq > frontier) {
        return Err(StoreError::StoreCorrupt);
    }
    let search = read_search_rows_internal(&connection)?;
    if search.iter().any(|row| row.source_event_seq > frontier) {
        return Err(StoreError::StoreCorrupt);
    }
    let fts_count = table_row_count(&connection, "search_fts")?;
    if usize::try_from(fts_count).map_err(|_| StoreError::StoreCorrupt)? != search.len() {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(VerifiedSqliteState {
        frontier,
        rows,
        objects,
        relations,
        search,
    })
}

pub(crate) fn validate_read_header(connection: &Connection) -> Result<(), StoreError> {
    let application_id: i64 = connection
        .pragma_query_value(None, "application_id", |row| row.get(0))
        .map_err(|_| StoreError::StoreCorrupt)?;
    let user_version: i64 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|_| StoreError::StoreCorrupt)?;
    if application_id != APPLICATION_ID || user_version != USER_VERSION {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(())
}

pub(crate) struct StoreMetaRow {
    pub(crate) frontier: u64,
    pub(crate) projection_digest: [u8; 32],
    pub(crate) last_event_hash: [u8; 32],
}

fn hash_from_blob(bytes: &[u8]) -> Result<[u8; 32], StoreError> {
    bytes.try_into().map_err(|_| StoreError::StoreCorrupt)
}

pub(crate) fn event_tip_hash(
    seq: u64,
    command_hash: &[u8; 32],
    content_hash: &[u8; 32],
) -> Result<[u8; 32], StoreError> {
    use evertrace_domain::canonical::{CanonicalValue, sha256};
    let value = CanonicalValue::Sequence(vec![
        CanonicalValue::Integer(i128::from(seq)),
        CanonicalValue::Bytes(command_hash.to_vec()),
        CanonicalValue::Bytes(content_hash.to_vec()),
    ]);
    sha256("evertrace_event_tip_v1", 1, &value).map_err(|_| StoreError::StoreCorrupt)
}

pub(crate) fn fold_projection_digest(
    prev: [u8; 32],
    seq: u64,
    command_hash: &[u8; 32],
    content_hash: &[u8; 32],
) -> Result<[u8; 32], StoreError> {
    use evertrace_domain::canonical::{CanonicalValue, sha256};
    let value = CanonicalValue::Sequence(vec![
        CanonicalValue::Bytes(prev.to_vec()),
        CanonicalValue::Integer(i128::from(seq)),
        CanonicalValue::Bytes(command_hash.to_vec()),
        CanonicalValue::Bytes(content_hash.to_vec()),
    ]);
    sha256("evertrace_projection_digest_v1", 1, &value).map_err(|_| StoreError::StoreCorrupt)
}

pub(crate) fn read_store_meta(connection: &Connection) -> Result<StoreMetaRow, StoreError> {
    read_store_meta_for_version(connection, USER_VERSION)
}

fn read_store_meta_for_version(
    connection: &Connection,
    expected_version: i64,
) -> Result<StoreMetaRow, StoreError> {
    let mut statement = connection
        .prepare_cached(
            "SELECT frontier, schema_version, projection_digest, last_event_hash \
             FROM store_meta WHERE id = 1",
        )
        .map_err(|_| StoreError::StoreCorrupt)?;
    let mut rows = statement.query([]).map_err(|_| StoreError::StoreCorrupt)?;
    let row = rows
        .next()
        .map_err(|_| StoreError::StoreCorrupt)?
        .ok_or(StoreError::StoreCorrupt)?;
    let blob: Vec<u8> = sql_value(row, 0)?;
    let schema_version: i64 = sql_value(row, 1)?;
    let digest_blob: Vec<u8> = sql_value(row, 2)?;
    let tip_blob: Vec<u8> = sql_value(row, 3)?;
    if schema_version != expected_version {
        return Err(StoreError::StoreCorrupt);
    }
    if rows.next().map_err(|_| StoreError::StoreCorrupt)?.is_some() {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(StoreMetaRow {
        frontier: seq_from_blob(&blob)?,
        projection_digest: hash_from_blob(&digest_blob)?,
        last_event_hash: hash_from_blob(&tip_blob)?,
    })
}

pub(crate) fn read_store_meta_frontier(connection: &Connection) -> Result<u64, StoreError> {
    Ok(read_store_meta(connection)?.frontier)
}

fn table_has_rows(connection: &Connection, table: &str) -> Result<bool, StoreError> {
    let sql = match table {
        "object_rows" => "SELECT EXISTS(SELECT 1 FROM object_rows LIMIT 1)",
        "relation_rows" => "SELECT EXISTS(SELECT 1 FROM relation_rows LIMIT 1)",
        "search_rows" => "SELECT EXISTS(SELECT 1 FROM search_rows LIMIT 1)",
        _ => return Err(StoreError::InvalidInput),
    };
    connection
        .query_row(sql, [], |row| row.get(0))
        .map_err(|_| StoreError::StoreCorrupt)
}

fn table_row_count(connection: &Connection, table: &str) -> Result<u64, StoreError> {
    let sql = match table {
        "object_rows" => "SELECT COUNT(*) FROM object_rows",
        "relation_rows" => "SELECT COUNT(*) FROM relation_rows",
        "search_rows" => "SELECT COUNT(*) FROM search_rows",
        "search_fts" => "SELECT COUNT(*) FROM search_fts",
        "search_fts_docsize" => "SELECT COUNT(*) FROM search_fts_docsize",
        _ => return Err(StoreError::InvalidInput),
    };
    let count: i64 = connection
        .query_row(sql, [], |row| row.get(0))
        .map_err(|_| StoreError::StoreCorrupt)?;
    u64::try_from(count).map_err(|_| StoreError::StoreCorrupt)
}

pub(crate) fn search_fts_present_ro(connection: &Connection) -> Result<bool, StoreError> {
    let mut stmt = connection
        .prepare_cached(
            "SELECT sql FROM sqlite_schema WHERE type = 'table' AND name = 'search_fts'",
        )
        .map_err(|_| StoreError::StoreCorrupt)?;
    let sql: Option<String> = stmt
        .query_row([], |row| row.get(0))
        .optional()
        .map_err(|_| StoreError::StoreCorrupt)?;
    Ok(sql.as_deref() == Some(CREATE_SEARCH_FTS_TABLE))
}

pub(crate) fn read_search_frontier_ro(connection: &Connection) -> Result<u64, StoreError> {
    validate_read_header(connection)?;
    if !search_fts_present_ro(connection)? {
        return Err(StoreError::StoreCorrupt);
    }
    read_persisted_frontier(connection)
}

pub(crate) fn read_search_snapshot_atomic_ro(
    connection: &Connection,
    cancel: &crate::connection::ReadCancel,
) -> Result<u64, StoreError> {
    cancel.check()?;
    let _transaction = connection
        .unchecked_transaction()
        .map_err(|_| StoreError::Io)?;
    read_search_frontier_ro(connection)
}

pub(crate) fn read_all_search_rows_ro(
    connection: &Connection,
) -> Result<Vec<SearchProjectionRow>, StoreError> {
    validate_read_header(connection)?;
    read_search_rows_internal(connection)
}

pub(crate) fn read_embedding_candidate_page_ro(
    connection: &Connection,
    after_row_id: Option<&str>,
    limit: usize,
) -> Result<Vec<SearchProjectionRow>, StoreError> {
    validate_read_header(connection)?;
    if limit == 0 {
        return Ok(Vec::new());
    }
    let limit_sql = i64::try_from(limit).map_err(|_| StoreError::InvalidInput)?;
    let sql = format!(
        "SELECT {SEARCH_SELECT_COLUMNS} FROM search_rows \
         WHERE object_kind IN ('work_episode', 'semantic_digest', 'atom_revision', 'procedure_revision') \
           AND currentness = 'current' \
           AND (?1 IS NULL OR row_id > ?1) \
         ORDER BY row_id ASC LIMIT ?2"
    );
    let mut statement = connection
        .prepare(&sql)
        .map_err(|_| StoreError::StoreCorrupt)?;
    let mut queried = statement
        .query(params![after_row_id, limit_sql])
        .map_err(|_| StoreError::StoreCorrupt)?;
    let mut rows = Vec::new();
    while let Some(sql_row) = queried.next().map_err(|_| StoreError::StoreCorrupt)? {
        let row = search_row_from_sql(sql_row)?;
        row.validate()?;
        rows.push(row);
    }
    Ok(rows)
}

pub(crate) fn read_search_rows_by_ids_at_frontier_ro(
    connection: &Connection,
    expected_frontier: u64,
    row_ids: &[String],
) -> Result<Vec<SearchProjectionRow>, StoreError> {
    if row_ids.is_empty() {
        return Ok(Vec::new());
    }
    let _transaction = connection
        .unchecked_transaction()
        .map_err(|_| StoreError::Io)?;
    let checkpoint = read_search_frontier_ro(connection)?;
    if checkpoint != expected_frontier {
        return Err(StoreError::StaleFrontier);
    }
    let mut rows = Vec::new();
    for chunk in row_ids.chunks(256) {
        let placeholders = (1..=chunk.len())
            .map(|idx| format!("?{idx}"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT {SEARCH_SELECT_COLUMNS} FROM search_rows \
             WHERE row_id IN ({placeholders}) ORDER BY row_id ASC"
        );
        let mut statement = connection
            .prepare(&sql)
            .map_err(|_| StoreError::StoreCorrupt)?;
        let mut queried = statement
            .query(rusqlite::params_from_iter(chunk.iter()))
            .map_err(|_| StoreError::StoreCorrupt)?;
        while let Some(sql_row) = queried.next().map_err(|_| StoreError::StoreCorrupt)? {
            let row = search_row_from_sql(sql_row)?;
            row.validate()?;
            rows.push(row);
        }
    }
    rows.sort();
    Ok(rows)
}

fn read_search_rows_internal(
    connection: &Connection,
) -> Result<Vec<SearchProjectionRow>, StoreError> {
    let mut statement = connection
        .prepare(SELECT_SEARCH_ROWS)
        .map_err(|_| StoreError::StoreCorrupt)?;
    let mut queried = statement.query([]).map_err(|_| StoreError::StoreCorrupt)?;
    let mut rows = Vec::new();
    while let Some(sql_row) = queried.next().map_err(|_| StoreError::StoreCorrupt)? {
        rows.push(search_row_from_sql(sql_row)?);
    }
    for row in &rows {
        row.validate()?;
    }
    rows.sort();
    if rows.windows(2).any(|pair| pair[0].row_id == pair[1].row_id) {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(rows)
}

pub(crate) fn query_search_scalar_ro(
    connection: &Connection,
    expected_frontier: u64,
    predicate: Option<&str>,
    limit: usize,
    cancel: &crate::connection::ReadCancel,
) -> Result<Vec<SearchProjectionRow>, StoreError> {
    cancel.check()?;
    let _transaction = connection
        .unchecked_transaction()
        .map_err(|_| StoreError::Io)?;
    let checkpoint = read_search_frontier_ro(connection)?;
    if checkpoint != expected_frontier {
        return Err(if checkpoint > expected_frontier {
            StoreError::SearchEngine
        } else {
            StoreError::StoreCorrupt
        });
    }
    let limit_sql = i64::try_from(limit).map_err(|_| StoreError::InvalidInput)?;
    let sql = match predicate {
        Some(clause) => format!(
            "SELECT {SEARCH_SELECT_COLUMNS} FROM search_rows WHERE {clause} ORDER BY row_id ASC LIMIT ?1"
        ),
        None => {
            format!("SELECT {SEARCH_SELECT_COLUMNS} FROM search_rows ORDER BY row_id ASC LIMIT ?1")
        }
    };
    let mut statement = connection
        .prepare_cached(&sql)
        .map_err(|_| StoreError::SearchEngine)?;
    let mut queried = statement
        .query(params![limit_sql])
        .map_err(|_| StoreError::SearchEngine)?;
    let mut rows = Vec::new();
    while let Some(sql_row) = queried.next().map_err(|_| StoreError::SearchEngine)? {
        cancel.check()?;
        let row = search_row_from_sql(sql_row)?;
        row.validate()?;
        rows.push(row);
    }
    rows.sort();
    if rows.windows(2).any(|pair| pair[0].row_id == pair[1].row_id) {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(rows)
}

pub(crate) fn query_search_fts_ro(
    connection: &Connection,
    expected_frontier: u64,
    match_expr: &str,
    predicate: Option<&str>,
    limit: usize,
    cancel: &crate::connection::ReadCancel,
) -> Result<Vec<SearchProjectionRow>, StoreError> {
    cancel.check()?;
    let _transaction = connection
        .unchecked_transaction()
        .map_err(|_| StoreError::Io)?;
    let checkpoint = read_search_frontier_ro(connection)?;
    if checkpoint != expected_frontier {
        return Err(if checkpoint > expected_frontier {
            StoreError::SearchEngine
        } else {
            StoreError::StoreCorrupt
        });
    }
    let limit_sql = i64::try_from(limit).map_err(|_| StoreError::InvalidInput)?;
    let qualified_columns = SEARCH_SELECT_COLUMNS
        .split(", ")
        .map(|column| format!("s.{column}"))
        .collect::<Vec<_>>()
        .join(", ");
    let where_clause = match predicate {
        Some(clause) => format!("search_fts MATCH ?1 AND ({clause})"),
        None => "search_fts MATCH ?1".to_owned(),
    };
    let collect_fts_rows =
        |sql: &str, row_limit: i64| -> Result<Vec<(f64, SearchProjectionRow)>, StoreError> {
            let mut statement = connection
                .prepare_cached(sql)
                .map_err(|_| StoreError::SearchEngine)?;
            let mut queried = statement
                .query(params![match_expr, row_limit])
                .map_err(|_| StoreError::SearchEngine)?;
            let mut out = Vec::new();
            while let Some(sql_row) = queried.next().map_err(|_| StoreError::SearchEngine)? {
                cancel.check()?;
                let score: f64 = sql_value(sql_row, 26)?;
                if !score.is_finite() {
                    return Err(StoreError::StoreCorrupt);
                }
                let row = search_row_from_sql(sql_row)?;
                row.validate()?;
                out.push((score, row));
            }
            Ok(out)
        };
    let fast_limit =
        i64::try_from(limit.saturating_add(1)).map_err(|_| StoreError::InvalidInput)?;
    let fast_sql = format!(
        "SELECT {qualified_columns}, -search_fts.rank AS _score \
         FROM search_fts JOIN search_rows s ON s.rowid = search_fts.rowid \
         WHERE {where_clause} ORDER BY search_fts.rank ASC LIMIT ?2"
    );
    let mut scored_rows = collect_fts_rows(&fast_sql, fast_limit)?;
    let tie_at_limit =
        limit > 0 && scored_rows.len() > limit && scored_rows[limit - 1].0 == scored_rows[limit].0;
    let rows: Vec<SearchProjectionRow> = if tie_at_limit {
        let fallback_sql = format!(
            "SELECT {qualified_columns}, -bm25(search_fts) AS _score \
             FROM search_fts JOIN search_rows s ON s.rowid = search_fts.rowid \
             WHERE {where_clause} ORDER BY bm25(search_fts) ASC, s.row_id ASC LIMIT ?2"
        );
        collect_fts_rows(&fallback_sql, limit_sql)?
            .into_iter()
            .map(|(_, row)| row)
            .collect()
    } else {
        scored_rows.truncate(limit);
        scored_rows.sort_by(|(a_score, a_row), (b_score, b_row)| {
            (-a_score)
                .total_cmp(&(-b_score))
                .then_with(|| a_row.row_id.cmp(&b_row.row_id))
        });
        scored_rows.into_iter().map(|(_, row)| row).collect()
    };
    let mut ids = rows
        .iter()
        .map(|row| row.row_id.as_str())
        .collect::<Vec<_>>();
    ids.sort_unstable();
    if ids.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(rows)
}

pub(crate) type RecallLedgerPage = (Vec<serde_json::Value>, Option<u64>);

pub(crate) fn read_recall_ledger_page(
    connection: &Connection,
    need_id: evertrace_domain::ids::RecallNeedId,
    after: u64,
    frontier: u64,
    limit: u16,
) -> Result<Option<RecallLedgerPage>, StoreError> {
    use evertrace_domain::recall::RecallLedgerEvent as Event;
    let selected = "event_type = 'recall_ledger_recorded_v1' AND COALESCE(\
        json_extract(ev_json(payload_json), '$.value.need.recall_need_id'), \
        json_extract(ev_json(payload_json), '$.value.attempt.recall_need_id'), \
        json_extract(ev_json(payload_json), '$.value.outcome.recall_need_id')) = ?3";
    let sql = format!(
        "SELECT seq, CASE WHEN {selected} THEN ev_json_len(payload_json) END, \
         CASE WHEN {selected} THEN substr(ev_json(payload_json), 1, 65537) END, \
         occurred_at_us, algorithm_revision \
         FROM journal_events WHERE seq > ?1 AND seq <= ?2 ORDER BY seq LIMIT 256"
    );
    let mut statement = connection.prepare(&sql).map_err(|_| StoreError::Io)?;
    let mut rows = statement
        .query(rusqlite::params![
            after.to_be_bytes().as_slice(),
            frontier.to_be_bytes().as_slice(),
            need_id.to_string()
        ])
        .map_err(|_| StoreError::Io)?;
    let mut records = Vec::new();
    let mut last = after;
    let mut scanned = 0;
    while let Some(row) = rows.next().map_err(|_| StoreError::Io)? {
        last = seq_from_blob(
            &row.get::<_, Vec<u8>>(0)
                .map_err(|_| StoreError::StoreCorrupt)?,
        )?;
        scanned += 1;
        let Some(length) = row
            .get::<_, Option<i64>>(1)
            .map_err(|_| StoreError::StoreCorrupt)?
        else {
            continue;
        };
        if !(0..=65_536).contains(&length) {
            return Ok(None);
        }
        let payload: crate::JournalPayload = serde_json::from_str(
            &row.get::<_, String>(2)
                .map_err(|_| StoreError::StoreCorrupt)?,
        )
        .map_err(|_| StoreError::StoreCorrupt)?;
        let crate::JournalPayload::RecallLedgerRecorded(event) = payload else {
            return Err(StoreError::StoreCorrupt);
        };
        if !event.validate() {
            return Err(StoreError::StoreCorrupt);
        }
        let mut value = match *event {
            Event::NeedRecorded { need } if need.recall_need_id == need_id => {
                let occurred_at_us = row.get::<_, i64>(3).map_err(|_| StoreError::StoreCorrupt)?;
                let algorithm = row.get_ref(4).map_err(|_| StoreError::StoreCorrupt)?;
                let algorithm = algorithm.as_str().map_err(|_| StoreError::StoreCorrupt)?;
                let retirement_reason = match algorithm {
                    crate::command::RECALL_SUPPRESSED_BEFORE_DELIVERY => {
                        Some(crate::command::RECALL_SUPPRESSED_BEFORE_DELIVERY)
                    }
                    crate::command::RECALL_SUPPORT_RETIRED => Some("global_support_retired"),
                    _ => None,
                };
                serde_json::json!({
                    "kind":"need_recorded", "recall_need_id":need.recall_need_id, "revision_id":need.revision_id,
                    "trigger_family":need.trigger_family, "source_watermark":need.source_watermark,
                    "delivery_state":need.delivery_state, "agent_response":need.agent_response,
                    "obligation_state":need.obligation_state, "at_time_us":need.created_at_us,
                    "occurred_at_us":occurred_at_us, "retirement_reason":retirement_reason,
                })
            }
            Event::PresentationAttempt { attempt } if attempt.recall_need_id == need_id => {
                serde_json::json!({"kind":"presentation_attempt", "attempt":attempt})
            }
            Event::RetrievalOutcome { outcome } if outcome.recall_need_id == need_id => {
                serde_json::json!({"kind":"retrieval_outcome", "outcome":outcome})
            }
            _ => return Err(StoreError::StoreCorrupt),
        };
        value["source_event_seq"] = last.into();
        records.push(value);
        if records.len() >= usize::from(limit) {
            break;
        }
    }
    let next = (last < frontier && (scanned == 256 || records.len() >= usize::from(limit)))
        .then_some(last);
    Ok(Some((records, next)))
}

pub(crate) fn read_journal_frontier_ro(connection: &Connection) -> Result<u64, StoreError> {
    let mut stmt = connection
        .prepare_cached(SELECT_PERSISTED_FRONTIER)
        .map_err(|_| StoreError::StoreCorrupt)?;
    let blob = stmt
        .query_row([], |row| row.get::<_, Vec<u8>>(0))
        .optional()
        .map_err(|_| StoreError::StoreCorrupt)?;
    Ok(blob.as_deref().map(seq_from_blob).transpose()?.unwrap_or(0))
}

pub(crate) fn read_persisted_frontier(connection: &Connection) -> Result<u64, StoreError> {
    validate_read_header(connection)?;
    let meta = read_store_meta_frontier(connection)?;
    let journal = read_journal_frontier_ro(connection)?;
    if meta != journal {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(meta)
}

pub(crate) fn read_budget_page(
    connection: &Connection,
    day_start_us: i64,
    after: u64,
    upper: u64,
) -> Result<Vec<JournalRow>, StoreError> {
    let day_end_us = day_start_us.saturating_add(86_400_000_000);
    let mut statement = connection
        .prepare(SELECT_BUDGET_PAGE)
        .map_err(|_| StoreError::StoreCorrupt)?;
    let mut queried = statement
        .query(params![
            after.to_be_bytes().as_slice(),
            upper.to_be_bytes().as_slice(),
            day_start_us,
            day_end_us,
        ])
        .map_err(|_| StoreError::StoreCorrupt)?;
    let mut rows = Vec::new();
    while let Some(sql_row) = queried.next().map_err(|_| StoreError::StoreCorrupt)? {
        rows.push(journal_row_from_sql(sql_row)?);
    }
    Ok(rows)
}

pub(crate) fn read_all_rows(connection: &Connection) -> Result<Vec<JournalRow>, StoreError> {
    let mut statement = connection
        .prepare(SELECT_ALL_ROWS)
        .map_err(|_| StoreError::StoreCorrupt)?;
    let mut queried = statement.query([]).map_err(|_| StoreError::StoreCorrupt)?;
    let mut rows = Vec::new();
    while let Some(sql_row) = queried.next().map_err(|_| StoreError::StoreCorrupt)? {
        rows.push(journal_row_from_sql(sql_row)?);
    }
    Ok(rows)
}

/// Streams `journal_events ORDER BY seq` one command at a time, validating cryptographic
/// integrity and applying payloads in a single pass without retaining `Vec<JournalRow>`.
pub(crate) fn stream_replay_journal_state(
    connection: &Connection,
) -> Result<
    (
        crate::projections::StoreState,
        u64,
        [u8; 32],
        [u8; 32],
        bool,
    ),
    StoreError,
> {
    let mut statement = connection
        .prepare(SELECT_ALL_ROWS)
        .map_err(|_| StoreError::StoreCorrupt)?;
    let mut queried = statement.query([]).map_err(|_| StoreError::StoreCorrupt)?;
    let mut state = crate::projections::StoreState::default();
    let mut seen_commands = std::collections::HashSet::<CommandId>::new();
    let mut batch = Vec::<JournalRow>::new();
    let mut prev_seq: Option<u64> = None;
    let mut projection_digest = EMPTY_DIGEST;
    let mut last_event_hash = EMPTY_DIGEST;
    let mut empty = true;

    while let Some(sql_row) = queried.next().map_err(|_| StoreError::StoreCorrupt)? {
        let row = journal_row_from_sql(sql_row)?;
        if prev_seq.is_some_and(|prev| row.seq <= prev) {
            return Err(StoreError::StoreCorrupt);
        }
        prev_seq = Some(row.seq);
        empty = false;
        projection_digest = fold_projection_digest(
            projection_digest,
            row.seq,
            &row.command_hash,
            &row.content_hash,
        )?;
        last_event_hash = event_tip_hash(row.seq, &row.command_hash, &row.content_hash)?;

        if batch.is_empty() {
            if row.command_event_count == 0
                || row.ordinal != 0
                || !seen_commands.insert(row.command_id)
            {
                return Err(StoreError::StoreCorrupt);
            }
            batch.reserve(usize::from(row.command_event_count));
        } else {
            let first = &batch[0];
            if row.command_id != first.command_id
                || row.command_event_count != first.command_event_count
                || usize::from(row.ordinal) != batch.len()
                || row.seq != first.seq.saturating_add(batch.len() as u64)
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        let expected_count = usize::from(row.command_event_count);
        batch.push(row);
        if batch.len() == expected_count {
            let parsed = crate::journal::validate_and_parse_command(&batch)?;
            state = state.apply_streaming_replay_command(&batch, parsed)?;
            batch.clear();
        }
    }
    if !batch.is_empty() {
        return Err(StoreError::StoreCorrupt);
    }
    let state = state.finish_streaming_replay()?;
    Ok((
        state,
        prev_seq.unwrap_or(0),
        projection_digest,
        last_event_hash,
        empty,
    ))
}

pub(crate) fn read_search_fts_matches_rows(connection: &Connection) -> Result<bool, StoreError> {
    if !search_fts_present_ro(connection)? {
        return Ok(false);
    }
    let search_count = table_row_count(connection, "search_rows")?;
    let fts_count = table_row_count(connection, "search_fts_docsize")?;
    Ok(search_count == fts_count)
}

pub(crate) fn read_with_memory_journal_times<T>(
    connection: &Connection,
    read: impl FnOnce(&mut JournalTimeReader<'_>) -> Result<T, StoreError>,
) -> Result<T, StoreError> {
    let mut statement = connection
        .prepare_cached("SELECT occurred_at_us, ingested_at_us FROM journal_events WHERE seq=?1")
        .map_err(|_| StoreError::StoreCorrupt)?;
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    read(&mut |seq| {
        if std::time::Instant::now() >= deadline {
            return Err(StoreError::Projection);
        }
        statement
            .query_row(params![seq.to_be_bytes().as_slice()], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .map_err(|_| StoreError::StoreCorrupt)
    })
}

pub(crate) fn read_checkpoint_tool_revisions(
    connection: &Connection,
    seq: u64,
) -> Result<Vec<evertrace_domain::revision::RevisionId>, StoreError> {
    let mut statement = connection
        .prepare(
            "SELECT CASE WHEN ev_json_len(payload_json) <= 65536
                    THEN json_extract(ev_json(payload_json), '$.value.revision.revision_id') END
             FROM journal_events WHERE command_id=(SELECT command_id FROM journal_events
                 WHERE seq=?1 AND event_type='work_checkpoint_recorded_v1')
               AND event_type='work_artifact_recorded_v1' AND algorithm_revision='tool_request_v1'
             ORDER BY ordinal LIMIT 3",
        )
        .map_err(|_| StoreError::StoreCorrupt)?;
    let rows = statement
        .query_map(params![seq.to_be_bytes().as_slice()], |row| {
            row.get::<_, String>(0)
        })
        .map_err(|_| StoreError::StoreCorrupt)?;
    let revisions = rows
        .map(|row| {
            row.map_err(|_| StoreError::StoreCorrupt)?
                .parse()
                .map_err(|_| StoreError::StoreCorrupt)
        })
        .collect::<Result<Vec<_>, _>>()?;
    if revisions.len() > 2 {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(revisions)
}

pub(crate) fn read_admission_command_end(
    connection: &Connection,
    seq: u64,
) -> Result<u64, StoreError> {
    let mut stmt = connection
        .prepare_cached(
            "SELECT seq FROM journal_events WHERE command_id=(SELECT command_id FROM journal_events
                 WHERE seq=?1 AND event_type IN ('attempt_recorded_v1',
                     'result_evidence_recorded_v1','segmentation_correction_recorded_v1','operation_derived_v1',
                     'execution_lane_recorded_v1','capture_receipt_recorded_v1','procedure_negative_evidence_recorded_v1'))
             ORDER BY ordinal DESC LIMIT 1",
        )
        .map_err(|_| StoreError::StoreCorrupt)?;
    let end: Vec<u8> = stmt
        .query_row([seq.to_be_bytes().as_slice()], |row| row.get(0))
        .map_err(|_| StoreError::StoreCorrupt)?;
    seq_from_blob(&end)
}

pub(crate) fn read_committed_rows(
    connection: &Connection,
    command_id: CommandId,
) -> Result<Vec<JournalRow>, StoreError> {
    let mut statement = connection
        .prepare_cached(SELECT_COMMAND_ROWS)
        .map_err(|_| StoreError::StoreCorrupt)?;
    let mut queried = statement
        .query(params![command_id.to_string()])
        .map_err(|_| StoreError::StoreCorrupt)?;
    let mut rows = Vec::new();
    while let Some(sql_row) = queried.next().map_err(|_| StoreError::StoreCorrupt)? {
        rows.push(journal_row_from_sql(sql_row)?);
    }
    Ok(rows)
}

pub(crate) fn read_rows_until(
    connection: &Connection,
    frontier: u64,
) -> Result<Vec<JournalRow>, StoreError> {
    let mut statement = connection
        .prepare(
            "SELECT seq, event_id, command_id, command_hash, ordinal, \
             command_event_count, event_type, record_class, project_id, repository_id, \
             worktree_id, task_id, workstream_id, session_id, execution_lane_id, \
             occurred_at_us, ingested_at_us, source_kind, payload_schema, payload_json, \
             content_hash, causation_id, correlation_id, effective_config_hash, \
             algorithm_revision FROM journal_events WHERE seq <= ?1 ORDER BY seq",
        )
        .map_err(|_| StoreError::StoreCorrupt)?;
    let mut queried = statement
        .query(params![frontier.to_be_bytes().as_slice()])
        .map_err(|_| StoreError::StoreCorrupt)?;
    let mut rows = Vec::new();
    while let Some(sql_row) = queried.next().map_err(|_| StoreError::StoreCorrupt)? {
        rows.push(journal_row_from_sql(sql_row)?);
    }
    Ok(rows)
}

pub(crate) fn read_compiled_object_page(
    connection: &Connection,
    kind: evertrace_domain::query::CompiledProjectionKind,
    after: &str,
) -> Result<Vec<ObjectRow>, StoreError> {
    use evertrace_domain::query::CompiledProjectionKind as K;
    let (start, end) = match kind {
        K::Wiki => ("projection:wiki:", "projection:wiki;"),
        K::Core => ("projection:core:", "projection:core;"),
    };
    let mut statement = connection
        .prepare_cached(SELECT_PROJECTION_OBJECTS)
        .map_err(|_| StoreError::StoreCorrupt)?;
    let mut queried = statement
        .query(rusqlite::params![
            kind.object_kind(),
            after.max(start),
            end,
            64_u16
        ])
        .map_err(|_| StoreError::StoreCorrupt)?;
    let mut rows = Vec::new();
    while let Some(row) = queried.next().map_err(|_| StoreError::StoreCorrupt)? {
        rows.push(object_row_from_sql(row)?);
    }
    Ok(rows)
}

pub(crate) fn read_historical_revision(
    connection: &Connection,
    revision: &str,
    recall_need: Option<evertrace_domain::ids::RecallNeedId>,
    frontier: u64,
    cancelled: &Arc<std::sync::atomic::AtomicBool>,
    deadline: std::time::Instant,
) -> Result<evertrace_domain::query::MetadataReadOutcome<Option<JournalRow>>, StoreError> {
    use evertrace_domain::query::MetadataReadOutcome as O;
    let stop = Arc::clone(cancelled);
    connection
        .progress_handler(
            1000,
            Some(move || stop.load(Ordering::Relaxed) || std::time::Instant::now() >= deadline),
        )
        .map_err(|_| StoreError::Io)?;
    let result = (|| {
        if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(StoreError::Io);
        }
        let events = if recall_need.is_some() {
            ["recall_ledger_recorded_v1"; 2]
        } else if evertrace_domain::query::parse_worktree_revision(revision).is_some() {
            ["worktree_instance_recorded_v1"; 2]
        } else if evertrace_domain::query::parse_transition_revision(revision).is_some() {
            ["worktree_transition_recorded_v1"; 2]
        } else {
            ["task_recorded_v1", "workstream_recorded_v1"]
        };
        let mut statement = connection
            .prepare(
                "SELECT seq, ev_json_len(payload_json), content_hash FROM journal_events \
                 WHERE seq <= ?2 AND event_type IN (?5,?6) AND \
                 CASE WHEN ev_json_len(payload_json) > ?3 THEN 1 ELSE \
                   CASE WHEN event_type='worktree_instance_recorded_v1' THEN \
                     json_extract(ev_json(payload_json),'$.value.worktree_instance_id') || '@' || \
                     json_extract(ev_json(payload_json),'$.value.worktree_revision') \
                   WHEN event_type='worktree_transition_recorded_v1' THEN \
                     json_extract(ev_json(payload_json),'$.value.worktree_transition_id') || '@' || \
                     json_extract(ev_json(payload_json),'$.value.transition_revision') \
                   WHEN event_type='recall_ledger_recorded_v1' THEN \
                     CASE WHEN json_extract(ev_json(payload_json),'$.value.need.recall_need_id') = ?7 \
                     THEN json_extract(ev_json(payload_json),'$.value.need.revision_id') END \
                   ELSE json_extract(ev_json(payload_json),'$.value.revision_id') END = ?1 \
                 END ORDER BY seq LIMIT ?4",
            )
            .map_err(|_| StoreError::StoreCorrupt)?;
        let mut queried = statement
            .query(params![
                revision,
                frontier.to_be_bytes().as_slice(),
                i64::try_from(crate::projections::READ_DEPENDENCY_BYTES)
                    .map_err(|_| StoreError::StoreCorrupt)?,
                i64::try_from(crate::projections::READ_DEPENDENCY_LIMIT + 1)
                    .map_err(|_| StoreError::StoreCorrupt)?,
                events[0],
                events[1],
                recall_need.map(|id| id.to_string())
            ])
            .map_err(|_| StoreError::StoreCorrupt)?;
        let mut selected: Option<(u64, Vec<u8>)> = None;
        let mut matches = 0;
        while let Some(row) = queried.next().map_err(|_| StoreError::StoreCorrupt)? {
            if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(StoreError::Io);
            }
            let bytes =
                u64::try_from(sql_value::<i64>(row, 1)?).map_err(|_| StoreError::StoreCorrupt)?;
            if bytes > crate::projections::READ_DEPENDENCY_BYTES {
                return Ok(O::TooLarge);
            }
            matches += 1;
            if matches > crate::projections::READ_DEPENDENCY_LIMIT {
                return Ok(O::TooLarge);
            }
            let seq: Vec<u8> = sql_value(row, 0)?;
            let hash: Vec<u8> = sql_value(row, 2)?;
            if hash.len() != 32
                || selected
                    .as_ref()
                    .is_some_and(|(_, previous)| *previous != hash)
            {
                return Err(StoreError::StoreCorrupt);
            }
            if selected.is_none() {
                selected = Some((seq_from_blob(&seq)?, hash));
            }
        }
        let Some((seq, _)) = selected else {
            return Ok(O::Page(Box::new(None)));
        };
        let mut exact = connection
            .prepare(SELECT_ROWS_PAGE)
            .map_err(|_| StoreError::StoreCorrupt)?;
        let mut queried = exact
            .query(params![
                seq.checked_sub(1)
                    .ok_or(StoreError::StoreCorrupt)?
                    .to_be_bytes()
                    .as_slice(),
                seq.to_be_bytes().as_slice()
            ])
            .map_err(|_| StoreError::StoreCorrupt)?;
        let row = journal_row_from_sql(
            queried
                .next()
                .map_err(|_| StoreError::StoreCorrupt)?
                .ok_or(StoreError::StoreCorrupt)?,
        )?;
        if queried
            .next()
            .map_err(|_| StoreError::StoreCorrupt)?
            .is_some()
        {
            return Err(StoreError::StoreCorrupt);
        }
        Ok(O::Page(Box::new(Some(row))))
    })();
    connection
        .progress_handler(0, None::<fn() -> bool>)
        .map_err(|_| StoreError::StoreCorrupt)?;
    if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
        Err(StoreError::Io)
    } else if std::time::Instant::now() >= deadline {
        Ok(O::TooLarge)
    } else {
        result
    }
}

pub(crate) fn read_object_rows(connection: &Connection) -> Result<Vec<ObjectRow>, StoreError> {
    read_object_rows_query(connection, SELECT_OBJECT_ROWS, || Ok(()))
}

pub(crate) fn read_normal_search_route_scope_rows(
    connection: &Connection,
    task_id: Option<evertrace_domain::ids::TaskId>,
    repository_id: Option<evertrace_domain::ids::RepositoryId>,
    worktree_id: Option<evertrace_domain::ids::WorktreeId>,
) -> Result<Vec<ObjectRow>, StoreError> {
    let task = task_id.map(|id| id.to_string());
    let repository = repository_id.map(|id| id.to_string());
    let worktree = worktree_id.map(|id| id.to_string());
    if task.is_none() && repository.is_none() && worktree.is_none() {
        return Ok(Vec::new());
    }
    let mut statement = connection
        .prepare_cached(SELECT_ROUTE_SCOPE_OBJECTS)
        .map_err(|_| StoreError::StoreCorrupt)?;
    let mut queried = statement
        .query(params![
            NORMAL_SEARCH_ROUTE_SCOPE_KINDS[0],
            NORMAL_SEARCH_ROUTE_SCOPE_KINDS[1],
            NORMAL_SEARCH_ROUTE_SCOPE_KINDS[2],
            NORMAL_SEARCH_ROUTE_SCOPE_KINDS[3],
            NORMAL_SEARCH_ROUTE_SCOPE_KINDS[4],
            NORMAL_SEARCH_ROUTE_SCOPE_KINDS[5],
            NORMAL_SEARCH_ROUTE_SCOPE_KINDS[6],
            NORMAL_SEARCH_ROUTE_SCOPE_KINDS[7],
            NORMAL_SEARCH_ROUTE_SCOPE_KINDS[8],
            task,
            repository,
            worktree,
            NORMAL_SEARCH_ROUTE_GLOBAL_KIND,
        ])
        .map_err(|_| StoreError::StoreCorrupt)?;
    let mut rows = Vec::new();
    while let Some(sql_row) = queried.next().map_err(|_| StoreError::StoreCorrupt)? {
        let row = object_row_from_sql(sql_row)?;
        row.validate()?;
        rows.push(row);
    }
    Ok(rows)
}

/// O(log N) PK range probes verifying no object_rows key falls outside the three valid prefixes.
pub(crate) fn has_malformed_object_row_id(connection: &Connection) -> Result<bool, StoreError> {
    const CHECKS: [&str; 4] = [
        "SELECT 1 FROM object_rows WHERE row_id < 'object:' LIMIT 1",
        "SELECT 1 FROM object_rows WHERE row_id >= 'object;' AND row_id < 'projection:' LIMIT 1",
        "SELECT 1 FROM object_rows WHERE row_id >= 'projection;' AND row_id < 'runtime:' LIMIT 1",
        "SELECT 1 FROM object_rows WHERE row_id >= 'runtime;' LIMIT 1",
    ];
    for sql in CHECKS {
        let found: Option<i64> = connection
            .query_row(sql, [], |row| row.get(0))
            .optional()
            .map_err(|_| StoreError::StoreCorrupt)?;
        if found.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn read_hot_boot_object_rows(
    connection: &Connection,
) -> Result<Vec<ObjectRow>, StoreError> {
    read_object_rows_query(connection, SELECT_HOT_BOOT_OBJECT_ROWS, || Ok(()))
}

pub(crate) fn read_non_source_data_object_rows(
    connection: &Connection,
) -> Result<Vec<ObjectRow>, StoreError> {
    read_object_rows_query(connection, SELECT_NON_SOURCE_DATA_OBJECT_ROWS, || Ok(()))
}

/// Point-reads `object_rows` by exact `row_id`.
pub(crate) fn read_object_rows_by_ids(
    connection: &Connection,
    row_ids: &[String],
) -> Result<Vec<ObjectRow>, StoreError> {
    if row_ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut unique = row_ids.iter().map(String::as_str).collect::<Vec<_>>();
    unique.sort_unstable();
    unique.dedup();
    let mut rows = Vec::with_capacity(unique.len());
    let mut payload_blocks = crate::objects::RowPayloadBlockBuilder::default();
    for chunk in unique.chunks(256) {
        let width = match chunk.len() {
            1 => 1,
            2..=4 => 4,
            5..=16 => 16,
            17..=64 => 64,
            _ => 256,
        };
        let placeholders = (1..=width)
            .map(|idx| format!("?{idx}"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT {OBJECT_ROW_SELECT_COLUMNS} FROM object_rows WHERE row_id IN ({placeholders})"
        );
        let mut statement = connection
            .prepare_cached(&sql)
            .map_err(|_| StoreError::StoreCorrupt)?;
        let iter = chunk
            .iter()
            .copied()
            .chain(std::iter::repeat(chunk[0]))
            .take(width);
        let mut queried = statement
            .query(rusqlite::params_from_iter(iter))
            .map_err(|_| StoreError::StoreCorrupt)?;
        while let Some(sql_row) = queried.next().map_err(|_| StoreError::StoreCorrupt)? {
            payload_blocks.push_row(&mut rows, object_row_from_sql(sql_row)?)?;
        }
    }
    payload_blocks.finish(&mut rows)?;
    rows.sort_by(|left, right| left.row_id.cmp(&right.row_id));
    Ok(rows)
}

fn read_object_rows_query(
    connection: &Connection,
    query: &str,
    check: impl Fn() -> Result<(), StoreError>,
) -> Result<Vec<ObjectRow>, StoreError> {
    let mut statement = connection
        .prepare_cached(query)
        .map_err(|_| StoreError::StoreCorrupt)?;
    let mut queried = statement.query([]).map_err(|_| StoreError::StoreCorrupt)?;
    let mut rows = Vec::new();
    let mut payload_blocks = crate::objects::RowPayloadBlockBuilder::default();
    while let Some(sql_row) = queried.next().map_err(|_| StoreError::StoreCorrupt)? {
        check()?;
        let row = object_row_from_sql(sql_row)?;
        payload_blocks.push_row(&mut rows, row)?;
    }
    check()?;
    payload_blocks.finish(&mut rows)?;
    rows.sort_by(|left, right| left.row_id.cmp(&right.row_id));
    Ok(rows)
}

fn relations_at_frontier(connection: &Connection, frontier: u64) -> Result<bool, StoreError> {
    Ok(read_persisted_frontier(connection)? == frontier)
}

pub(crate) type AutomaticAcceptancePage = (
    Vec<evertrace_domain::revision::RevisionId>,
    Option<evertrace_domain::revision::RevisionId>,
);

pub(crate) fn read_automatic_acceptance_refs(
    connection: &Connection,
    frontier: u64,
    after: Option<evertrace_domain::revision::RevisionId>,
    limit: usize,
) -> Result<Option<AutomaticAcceptancePage>, StoreError> {
    use crate::{JournalPayload, projections::PROPOSAL_REVISION_PREFIX as PREFIX};
    use evertrace_domain::semantic::{ProposalAcceptanceAuthority, ProposalStatus};
    const SCAN_LIMIT: usize = 64;
    let _transaction = connection
        .unchecked_transaction()
        .map_err(|_| StoreError::Io)?;
    if read_persisted_frontier(connection)? != frontier {
        return Ok(None);
    }
    let lower = PREFIX.to_owned();
    let upper = after.map_or_else(
        || format!("{};", PREFIX.trim_end_matches(':')),
        |id| format!("{PREFIX}{id}"),
    );
    let mut statement = connection
        .prepare(
            "SELECT current_revision_id, CASE WHEN lifecycle='accepted' THEN payload_json END \
         FROM object_rows WHERE row_id > ?1 AND row_id < ?2 ORDER BY row_id DESC LIMIT ?3",
        )
        .map_err(|_| StoreError::StoreCorrupt)?;
    let mut rows = statement
        .query(params![lower, upper, SCAN_LIMIT as i64 + 1])
        .map_err(|_| StoreError::Io)?;
    let mut refs = Vec::with_capacity(limit);
    let mut last = None;
    for examined in 0..=SCAN_LIMIT {
        let Some(row) = rows.next().map_err(|_| StoreError::Io)? else {
            return Ok(Some((refs, None)));
        };
        if examined == SCAN_LIMIT || refs.len() == limit {
            return Ok(Some((refs, last)));
        }
        let revision = row
            .get_ref(0)
            .ok()
            .and_then(|value| value.as_str().ok())
            .and_then(|value| value.parse().ok())
            .ok_or(StoreError::StoreCorrupt)?;
        last = Some(revision);
        let raw = row.get_ref(1).map_err(|_| StoreError::StoreCorrupt)?;
        if raw == rusqlite::types::ValueRef::Null {
            continue;
        }
        let raw_json = decode_payload_value(raw)?;
        let JournalPayload::RevisionProposalRecorded(proposal) =
            serde_json::from_str(&raw_json).map_err(|_| StoreError::StoreCorrupt)?
        else {
            return Err(StoreError::StoreCorrupt);
        };
        if proposal.proposal_revision_id != revision || proposal.status != ProposalStatus::Accepted
        {
            return Err(StoreError::StoreCorrupt);
        }
        if proposal.acceptance.as_ref().is_some_and(|audit| {
            matches!(
                audit.authority_basis,
                ProposalAcceptanceAuthority::CoreAutomatic { .. }
                    | ProposalAcceptanceAuthority::ObjectiveEvidence { .. }
                    | ProposalAcceptanceAuthority::DeepDreamDescriptive { .. }
            )
        }) {
            refs.push(revision);
        }
    }
    unreachable!("bounded audit scan returns at its lookahead")
}

pub(crate) fn read_procedure_usage_refs(
    connection: &Connection,
    frontier: u64,
    target: evertrace_domain::revision::RevisionId,
    after: Option<evertrace_domain::revision::RevisionId>,
    limit: usize,
) -> Result<Option<crate::connection::ProcedureUsageRefs>, StoreError> {
    const KIND: &str = "procedure_usage_to_revision";
    const SCAN_LIMIT: usize = 128;
    let _transaction = connection
        .unchecked_transaction()
        .map_err(|_| StoreError::Io)?;
    if !relations_at_frontier(connection, frontier)? {
        return Ok(None);
    }
    let prefix = format!("edge:{}:{KIND}", KIND.len());
    let start = prefix.clone();
    let end = after.map_or_else(|| format!("{prefix}:"), |id| format!("{prefix}36:{id}"));
    let sql = "SELECT row_id, relation_kind, source_id, target_id, source_event_seq, projection_generation \
               FROM relation_rows WHERE row_id > ?1 AND row_id < ?2 ORDER BY row_id DESC LIMIT ?3";
    let mut statement = connection
        .prepare(sql)
        .map_err(|_| StoreError::StoreCorrupt)?;
    let mut rows = statement
        .query(params![start, end, SCAN_LIMIT as i64 + 1])
        .map_err(|_| StoreError::Io)?;
    let target = target.to_string();
    let mut references = Vec::with_capacity(limit);
    let mut last = None;
    for examined in 0..=SCAN_LIMIT {
        let Some(row) = rows.next().map_err(|_| StoreError::Io)? else {
            return Ok(Some(crate::connection::ProcedureUsageRefs {
                references,
                next: None,
            }));
        };
        let row = relation_row_from_sql(row)?;
        row.validate()?;
        if row.source_event_seq > frontier || row.relation_kind.as_deref() != Some(KIND) {
            return Err(StoreError::StoreCorrupt);
        }
        let matches = row.target_id.as_deref() == Some(target.as_str());
        if examined == SCAN_LIMIT || (matches && references.len() == limit) {
            return Ok(Some(crate::connection::ProcedureUsageRefs {
                references,
                next: last,
            }));
        }
        let source = row
            .source_id
            .as_deref()
            .and_then(|value| value.parse().ok())
            .ok_or(StoreError::StoreCorrupt)?;
        if matches {
            references.push(source);
        }
        last = Some(source);
    }
    unreachable!("the bounded scan always returns at its lookahead")
}

pub(crate) fn read_relation_neighbours(
    connection: &Connection,
    frontier: u64,
    sources: &[String],
    kinds: &[String],
    direction: RelationDirection,
    limit: usize,
    after: Option<&str>,
) -> Result<Option<RelationNeighbourhood>, StoreError> {
    let transaction = connection
        .unchecked_transaction()
        .map_err(|_| StoreError::Io)?;
    if !relations_at_frontier(connection, frontier)? {
        return Ok(None);
    }
    let endpoints = (1..=sources.len())
        .map(|i| format!("?{i}"))
        .collect::<Vec<_>>()
        .join(",");
    let matching_end = match direction {
        RelationDirection::Adjacent => {
            format!("(source_id IN ({endpoints}) OR target_id IN ({endpoints}))")
        }
        RelationDirection::WithinSources => {
            format!("(source_id IN ({endpoints}) AND target_id IN ({endpoints}))")
        }
        RelationDirection::Incoming => format!("target_id IN ({endpoints})"),
        RelationDirection::Outgoing | RelationDirection::AtomPredecessors => {
            format!("source_id IN ({endpoints})")
        }
    };
    let kinds_sql = vec!["?"; kinds.len()].join(",");
    let row_prefix = match (direction, kinds, sources) {
        (RelationDirection::Incoming, [kind], _) => Some(format!("edge:{}:{kind}", kind.len())),
        (RelationDirection::Outgoing, [kind], [source]) => Some(format!(
            "edge:{}:{kind}{}:{source}",
            kind.len(),
            source.len()
        )),
        _ => None,
    };
    let prefix_range = match (row_prefix.as_ref(), after) {
        (Some(_), Some(_)) => " AND row_id > ? AND row_id < ?",
        (Some(_), None) => " AND row_id >= ? AND row_id < ?",
        (None, Some(_)) => return Err(StoreError::InvalidInput),
        (None, None) => "",
    };
    let sql = format!(
        "SELECT row_id, relation_kind, source_id, target_id, source_event_seq, projection_generation \
         FROM relation_rows WHERE {matching_end} AND relation_kind IN ({kinds_sql}){prefix_range} ORDER BY row_id LIMIT ?"
    );
    let mut values = sources
        .iter()
        .chain(kinds)
        .cloned()
        .map(rusqlite::types::Value::Text)
        .collect::<Vec<_>>();
    if let Some(start) = row_prefix {
        // The next byte starts a decimal field length, strictly below ':'.
        let end = format!("{start}:");
        let start = match (after, direction, sources, kinds) {
            (Some(after), RelationDirection::Outgoing, [source], [kind]) => {
                RelationProjectionRow::edge(kind, frontier, source.clone(), after.to_owned()).row_id
            }
            (Some(_), _, _, _) => return Err(StoreError::InvalidInput),
            (None, _, _, _) => start,
        };
        values.extend([start, end].map(rusqlite::types::Value::Text));
    }
    values.push(rusqlite::types::Value::Integer(
        i64::try_from(limit).map_err(|_| StoreError::InvalidInput)?,
    ));
    let mut statement = connection
        .prepare_cached(&sql)
        .map_err(|_| StoreError::StoreCorrupt)?;
    let mut queried = statement
        .query(rusqlite::params_from_iter(values))
        .map_err(|_| StoreError::StoreCorrupt)?;
    let mut rows = Vec::with_capacity(limit);
    while let Some(row) = queried.next().map_err(|_| StoreError::StoreCorrupt)? {
        let row = relation_row_from_sql(row)?;
        row.validate()?;
        if row.source_event_seq > frontier {
            return Err(StoreError::StoreCorrupt);
        }
        rows.push(row);
    }
    drop(queried);
    drop(statement);
    let incomplete =
        if matches!(direction, RelationDirection::AtomPredecessors) && rows.len() < limit {
            predecessor_edges_missing(connection, sources, &endpoints, &rows)?
        } else {
            false
        };
    drop(transaction);
    Ok(Some(RelationNeighbourhood {
        edges: rows,
        incomplete,
    }))
}

fn read_search_scope_row(
    connection: &Connection,
    selection: evertrace_domain::query::MemoryScopeSelection,
) -> Result<Option<ObjectRow>, StoreError> {
    use evertrace_domain::query::MemoryScopeSelection;
    let key = match selection {
        MemoryScopeSelection::Task { task_id } => format!("object:work:task:{task_id}"),
        MemoryScopeSelection::Worktree { worktree_id } => {
            crate::repository::worktree_row_id(&worktree_id)
        }
        _ => return Ok(None),
    };
    read_object_row(connection, &key)
}

fn has_search_object_frontier(connection: &Connection, frontier: u64) -> Result<bool, StoreError> {
    Ok(read_persisted_frontier(connection)? == frontier)
}

const SUPPORT_INPUT_FIELDS: &str = "SELECT row_id, row_class, object_family, object_kind, object_id, \
 current_revision_id, lifecycle, epistemic, authority, publication_state, support_state, project_id, repository_id, \
 worktree_id, task_id, workstream_id, session_id, payload_json, source_event_seq, projection_generation FROM object_rows";

fn add_support_inputs(
    mut input: rusqlite::Rows<'_>,
    rows: &mut std::collections::BTreeMap<String, ObjectRow>,
    remaining: &mut u64,
    cancel: &crate::connection::ReadCancel,
) -> Result<Option<Vec<String>>, StoreError> {
    use crate::projections::READ_DEPENDENCY_LIMIT;
    let mut added = Vec::new();
    while let Some(row) = input.next().map_err(|_| StoreError::StoreCorrupt)? {
        cancel.check()?;
        let key: String = sql_value(row, 0)?;
        if rows.contains_key(&key) {
            continue;
        }
        let row = object_row_from_sql(row)?;
        let Some(bytes) = row
            .payload_json
            .as_ref()
            .and_then(|payload| remaining.checked_sub(payload.len() as u64))
        else {
            return Ok(None);
        };
        if rows.len() >= READ_DEPENDENCY_LIMIT {
            return Ok(None);
        }
        *remaining = bytes;
        added.push(key.clone());
        rows.insert(key, row);
    }
    Ok(Some(added))
}

impl crate::StoreReadHandle {
    /// A closed support query needs semantic peers and their declared read dependencies,
    /// not unrelated Work and source rows. This snapshot is not an access grant.
    pub async fn search_support_inputs(
        &self,
        frontier: u64,
        successor: evertrace_domain::revision::RevisionId,
        dependencies: fn(
            &ObjectRow,
            &crate::JournalPayload,
        ) -> Option<std::collections::BTreeSet<String>>,
    ) -> Result<Option<crate::ProjectionSnapshot>, StoreError> {
        use crate::projections::{READ_DEPENDENCY_BYTES, READ_DEPENDENCY_LIMIT};
        self.read(move |connection, cancel| {
            let _transaction = connection
                .unchecked_transaction()
                .map_err(|_| StoreError::Io)?;
            if !has_search_object_frontier(connection, frontier)? {
                return Ok(None);
            }
            let mut exists = connection
                .prepare("SELECT 1 FROM object_rows WHERE row_id > ?1 AND row_id < ?2 LIMIT 1")
                .map_err(|_| StoreError::StoreCorrupt)?;
            for (start, end) in [
                ("projection:recall_trigger:", "projection:recall_trigger;"),
                ("runtime:recall_need:", "runtime:recall_need;"),
            ] {
                if exists
                    .exists(params![start, end])
                    .map_err(|_| StoreError::StoreCorrupt)?
                {
                    return Ok(None);
                }
            }
            let mut rows = std::collections::BTreeMap::new();
            let mut remaining = READ_DEPENDENCY_BYTES;
            let mut prefix = connection
                .prepare(&format!(
                    "{SUPPORT_INPUT_FIELDS} WHERE row_id > ?1 AND row_id < ?2 LIMIT ?3"
                ))
                .map_err(|_| StoreError::StoreCorrupt)?;
            let limit = (READ_DEPENDENCY_LIMIT + 1) as i64;
            let mut added = Vec::new();
            for (start, end) in [
                ("object:atom:", "object:atom;"),
                ("object:revision_proposal:", "object:revision_proposal;"),
                ("projection:core:", "projection:core;"),
                ("projection:object_deletion:", "projection:object_deletion;"),
            ] {
                let input = prefix
                    .query(params![start, end, limit])
                    .map_err(|_| StoreError::StoreCorrupt)?;
                let Some(keys) = add_support_inputs(input, &mut rows, &mut remaining, cancel)?
                else {
                    return Ok(None);
                };
                added.extend(keys);
            }
            let mut aliases = connection
                .prepare(&format!(
                    "WITH refs(id) AS (SELECT value FROM json_each(?1)) {SUPPORT_INPUT_FIELDS}
                     WHERE row_id IN refs OR object_id IN refs OR current_revision_id IN refs
                     LIMIT ?2"
                ))
                .map_err(|_| StoreError::StoreCorrupt)?;
            let successor = successor.to_string();
            let mut pending = std::collections::BTreeSet::from([successor.clone()]);
            let mut visited = std::collections::BTreeSet::new();
            for _ in 0..8 {
                cancel.check()?;
                for key in added.drain(..) {
                    let row = &rows[&key];
                    if row.row_class == Some(ObjectRowClass::Projection)
                        && matches!(
                            row.object_kind.as_deref(),
                            Some("l3_core_projection" | crate::purge::OBJECT_DELETION_LEDGER_KIND)
                        )
                    {
                        continue;
                    }
                    let payload = serde_json::from_str(
                        row.payload_json
                            .as_deref()
                            .ok_or(StoreError::StoreCorrupt)?,
                    )
                    .map_err(|_| StoreError::StoreCorrupt)?;
                    let Some(refs) = dependencies(row, &payload) else {
                        return Ok(None);
                    };
                    pending.extend(refs.into_iter().filter(|key| !visited.contains(key)));
                    if pending.len() + visited.len() > READ_DEPENDENCY_LIMIT {
                        return Ok(None);
                    }
                }
                if pending.is_empty() {
                    let mut roots = rows
                        .values()
                        .filter(|row| row.current_revision_id.as_deref() == Some(&successor));
                    if roots.next().is_none_or(|row| {
                        !matches!(
                            row.object_kind.as_deref(),
                            Some("atom_revision" | "procedure_revision" | "core_membership")
                        )
                    }) || roots.next().is_some()
                    {
                        return Ok(None);
                    }
                    return Ok(Some(crate::ProjectionSnapshot {
                        frontier,
                        rows: rows.into_values().collect(),
                    }));
                }
                let refs =
                    serde_json::to_string(&pending).map_err(|_| StoreError::Serialization)?;
                visited.append(&mut pending);
                let input = aliases
                    .query(params![refs, limit])
                    .map_err(|_| StoreError::StoreCorrupt)?;
                let Some(keys) = add_support_inputs(input, &mut rows, &mut remaining, cancel)?
                else {
                    return Ok(None);
                };
                added = keys;
            }
            Ok(None)
        })
        .await
    }

    /// Read the one Task or Worktree row used for scope, without granting access to any endpoint.
    pub async fn search_scope_row(
        &self,
        frontier: u64,
        selection: evertrace_domain::query::MemoryScopeSelection,
    ) -> Result<Option<ObjectRow>, StoreError> {
        self.read(move |connection, _| {
            let _transaction = connection
                .unchecked_transaction()
                .map_err(|_| StoreError::Io)?;
            if !has_search_object_frontier(connection, frontier)? {
                return Ok(None);
            }
            read_search_scope_row(connection, selection)
        })
        .await
    }

    /// Read deletion, scope and any named source coverage controls at the Search frontier.
    pub async fn search_controls(
        &self,
        frontier: u64,
        selection: evertrace_domain::query::MemoryScopeSelection,
        source_coverage_rows: BTreeSet<String>,
    ) -> Result<Option<(Vec<ObjectRow>, Option<ObjectRow>)>, StoreError> {
        self.read(move |connection, cancel| {
            let _transaction = connection
                .unchecked_transaction()
                .map_err(|_| StoreError::Io)?;
            if !has_search_object_frontier(connection, frontier)? {
                return Ok(None);
            }
            let scope = read_search_scope_row(connection, selection)?;
            let mut statement = connection
                .prepare(SELECT_PROJECTION_OBJECTS)
                .map_err(|_| StoreError::StoreCorrupt)?;
            let mut rows = statement
                .query(rusqlite::params![
                    crate::purge::OBJECT_DELETION_LEDGER_KIND,
                    "projection:object_deletion:",
                    "projection:object_deletion;",
                    i64::MAX,
                ])
                .map_err(|_| StoreError::StoreCorrupt)?;
            let mut controls = Vec::new();
            while let Some(row) = rows.next().map_err(|_| StoreError::StoreCorrupt)? {
                cancel.check()?;
                controls.push(object_row_from_sql(row)?);
            }
            for key in source_coverage_rows {
                cancel.check()?;
                if let Some(row) = read_object_row(connection, &key)? {
                    if row.row_class != Some(ObjectRowClass::Runtime)
                        || row.source_event_seq > frontier
                    {
                        return Err(StoreError::StoreCorrupt);
                    }
                    controls.push(row);
                }
            }
            cancel.check()?;
            Ok(Some((controls, scope)))
        })
        .await
    }

    /// The physical effect names an Operation; it does not grant access to it.
    pub async fn search_effect_operation(
        &self,
        frontier: u64,
        id: evertrace_domain::ids::ScopeEffectId,
    ) -> Result<Option<evertrace_domain::ids::OperationId>, StoreError> {
        self.read(move |connection, _| {
            let _transaction = connection
                .unchecked_transaction()
                .map_err(|_| StoreError::Io)?;
            if !has_search_object_frontier(connection, frontier)? {
                return Ok(None);
            }
            let Some(row) = read_object_row(connection, &format!("object:work:scope_effect:{id}"))?
            else {
                return Ok(None);
            };
            let payload: crate::command::JournalPayload = serde_json::from_str(
                row.payload_json
                    .as_deref()
                    .ok_or(StoreError::StoreCorrupt)?,
            )
            .map_err(|_| StoreError::StoreCorrupt)?;
            payload.validate()?;
            let crate::command::JournalPayload::ScopeEffectDerived(effect) = payload else {
                return Err(StoreError::StoreCorrupt);
            };
            if effect.scope_effect_id != id {
                return Err(StoreError::StoreCorrupt);
            }
            Ok(Some(effect.operation_id))
        })
        .await
    }

    /// Exact history nominations from the canonical relation index. The consumer must reduce
    /// the full bounded lineage and separately authorize its selected head.
    pub async fn search_binding_rows(
        &self,
        frontier: u64,
        ids: Vec<evertrace_domain::ids::WorkBindingRevisionId>,
    ) -> Result<Option<Vec<ObjectRow>>, StoreError> {
        if ids.is_empty() || ids.len() > 64 {
            return Err(StoreError::InvalidInput);
        }
        self.read(move |connection, cancel| {
            let _transaction = connection
                .unchecked_transaction()
                .map_err(|_| StoreError::Io)?;
            if !has_search_object_frontier(connection, frontier)? {
                return Ok(None);
            }
            let mut rows = Vec::with_capacity(ids.len());
            let mut remaining = crate::projections::READ_DEPENDENCY_BYTES;
            for id in ids {
                cancel.check()?;
                let Some(row) =
                    read_object_row(connection, &format!("object:work:work_binding:{id}"))?
                else {
                    return Ok(None);
                };
                let Some(bytes) = row
                    .payload_json
                    .as_ref()
                    .and_then(|payload| remaining.checked_sub(payload.len() as u64))
                else {
                    return Ok(None);
                };
                remaining = bytes;
                rows.push(row);
            }
            Ok(Some(rows))
        })
        .await
    }
}

pub(crate) fn read_stronger_rule_peers(
    connection: &Connection,
    frontier: u64,
    (task, repository, worktree): &(Option<String>, Option<String>, Option<String>),
    keys: &std::collections::BTreeMap<evertrace_domain::semantic::NormativeKey, (u8, u8)>,
    check: impl Fn() -> Result<(), StoreError>,
) -> Result<
    Option<std::collections::BTreeMap<String, evertrace_domain::semantic::NormativeKey>>,
    StoreError,
> {
    use evertrace_domain::semantic::NormativeKey;

    let _transaction = connection
        .unchecked_transaction()
        .map_err(|_| StoreError::Io)?;
    if read_persisted_frontier(connection)? != frontier {
        return Ok(None);
    }
    let sql = "SELECT current_revision_id, payload_json FROM object_rows \
        WHERE row_id >= 'object:atom:atom_revision:' AND row_id < 'object:atom:atom_revision;' \
        AND object_kind = 'atom_revision' AND lifecycle = 'active' AND authority IN ('user_explicit', 'project_policy') \
        AND (task_id IS NULL OR task_id = ?1) AND (repository_id IS NULL OR repository_id = ?2) \
        AND (worktree_id IS NULL OR worktree_id = ?3) \
        AND json_extract(ev_json(payload_json), '$.value.value.subject') IN (SELECT value FROM json_each(?4)) \
        ORDER BY row_id LIMIT 257";
    let subjects = keys
        .keys()
        .map(NormativeKey::subject)
        .collect::<std::collections::BTreeSet<_>>();
    let subjects = serde_json::to_string(&subjects).map_err(|_| StoreError::Serialization)?;
    let mut statement = connection
        .prepare(sql)
        .map_err(|_| StoreError::StoreCorrupt)?;
    let mut rows = statement
        .query(params![task, repository, worktree, subjects])
        .map_err(|_| StoreError::Io)?;
    let mut examined = 0;
    let mut peers = std::collections::BTreeMap::new();
    while let Some(row) = rows.next().map_err(|_| StoreError::Io)? {
        check()?;
        examined += 1;
        if examined > 256 {
            return Ok(None);
        }
        let id: String = row.get(0).map_err(|_| StoreError::StoreCorrupt)?;
        let raw = decode_payload_value(row.get_ref(1).map_err(|_| StoreError::StoreCorrupt)?)?;
        let crate::JournalPayload::AtomRecorded(atom) =
            serde_json::from_str(&raw).map_err(|_| StoreError::StoreCorrupt)?
        else {
            return Err(StoreError::StoreCorrupt);
        };
        if atom.revision_id.to_string() != id {
            return Err(StoreError::StoreCorrupt);
        }
        let key = NormativeKey::from_atom(&atom);
        if keys
            .get(&key)
            .is_some_and(|minimum| atom.normative_rank() > *minimum)
        {
            if peers.len() == 64 {
                return Ok(None);
            }
            peers.insert(id, key);
        }
    }
    Ok(Some(peers))
}

fn predecessor_edges_missing(
    connection: &Connection,
    sources: &[String],
    placeholders: &str,
    edges: &[RelationProjectionRow],
) -> Result<bool, StoreError> {
    let sql = format!(
        "SELECT current_revision_id, payload_json FROM object_rows WHERE row_id IN ({placeholders})"
    );
    let mut statement = connection
        .prepare(&sql)
        .map_err(|_| StoreError::StoreCorrupt)?;
    let keys = sources
        .iter()
        .map(|source| format!("object:atom:atom_revision:{source}"));
    let mut rows = statement
        .query(rusqlite::params_from_iter(keys))
        .map_err(|_| StoreError::StoreCorrupt)?;
    while let Some(row) = rows.next().map_err(|_| StoreError::StoreCorrupt)? {
        let source: String = row.get(0).map_err(|_| StoreError::StoreCorrupt)?;
        let raw = decode_payload_value(row.get_ref(1).map_err(|_| StoreError::StoreCorrupt)?)?;
        let crate::JournalPayload::AtomRecorded(atom) =
            serde_json::from_str(&raw).map_err(|_| StoreError::StoreCorrupt)?
        else {
            return Err(StoreError::StoreCorrupt);
        };
        if atom.revision_id.to_string() != source {
            return Err(StoreError::StoreCorrupt);
        }
        let live = edges
            .iter()
            .filter(|edge| edge.source_id.as_ref() == Some(&source))
            .count();
        if live < atom.supersedes_revision_refs.len() {
            return Ok(true);
        }
    }
    Ok(false)
}

fn read_relation_rows(connection: &Connection) -> Result<Vec<RelationProjectionRow>, StoreError> {
    let mut statement = connection
        .prepare(SELECT_RELATION_ROWS)
        .map_err(|_| StoreError::StoreCorrupt)?;
    let mut queried = statement.query([]).map_err(|_| StoreError::StoreCorrupt)?;
    let mut rows = Vec::new();
    while let Some(sql_row) = queried.next().map_err(|_| StoreError::StoreCorrupt)? {
        let row = relation_row_from_sql(sql_row)?;
        row.validate()?;
        rows.push(row);
    }
    rows.sort_by(|left, right| left.row_id.cmp(&right.row_id));
    Ok(rows)
}

pub(crate) fn read_object_row(
    connection: &Connection,
    reference: &str,
) -> Result<Option<ObjectRow>, StoreError> {
    let mut statement = connection
        .prepare(SELECT_OBJECT_BY_ID)
        .map_err(|_| StoreError::StoreCorrupt)?;
    let mut queried = statement
        .query([reference])
        .map_err(|_| StoreError::StoreCorrupt)?;
    queried
        .next()
        .map_err(|_| StoreError::StoreCorrupt)?
        .map(object_row_from_sql)
        .transpose()
}

fn journal_row_from_sql(row: &Row<'_>) -> Result<JournalRow, StoreError> {
    let seq: Vec<u8> = sql_value(row, 0)?;
    let command_id: String = sql_value(row, 2)?;
    let record_class: String = sql_value(row, 7)?;
    let source_kind: String = sql_value(row, 17)?;
    Ok(JournalRow {
        seq: seq_from_blob(&seq)?,
        event_id: sql_value(row, 1)?,
        command_id: command_id.parse().map_err(|_| StoreError::StoreCorrupt)?,
        command_hash: fixed_hash(row, 3)?,
        ordinal: smallint(row, 4)?,
        command_event_count: smallint(row, 5)?,
        event_type: sql_value(row, 6)?,
        record_class: RecordClass::parse(&record_class)?,
        scope: crate::command::EventScope {
            project_id: optional_text(row, 8)?,
            repository_id: optional_text(row, 9)?,
            worktree_id: optional_text(row, 10)?,
            task_id: optional_text(row, 11)?,
            workstream_id: optional_text(row, 12)?,
            session_id: optional_text(row, 13)?,
            execution_lane_id: optional_text(row, 14)?,
        },
        occurred_at_us: sql_value(row, 15)?,
        ingested_at_us: sql_value(row, 16)?,
        source_kind: SourceKind::parse(&source_kind)?,
        payload_schema: smallint(row, 18)?,
        payload_json: decode_payload_value(row.get_ref(19).map_err(|_| StoreError::StoreCorrupt)?)?,
        content_hash: fixed_hash(row, 20)?,
        causation_id: optional_text(row, 21)?,
        correlation_id: optional_text(row, 22)?,
        effective_config_hash: fixed_hash(row, 23)?,
        algorithm_revision: sql_value(row, 24)?,
    })
}

fn object_row_from_sql(row: &Row<'_>) -> Result<ObjectRow, StoreError> {
    let row_id: String = sql_value(row, 0)?;
    let row_class: Option<String> = sql_value(row, 1)?;
    let object_family: Option<String> = sql_value(row, 2)?;
    let object_kind = optional_text(row, 3)?;
    Ok(ObjectRow {
        row_id,
        row_class: row_class
            .as_deref()
            .map(ObjectRowClass::parse)
            .transpose()?,
        object_family: object_family
            .as_deref()
            .map(ObjectFamily::parse)
            .transpose()?,
        object_kind,
        object_id: optional_text(row, 4)?,
        current_revision_id: optional_text(row, 5)?,
        lifecycle: optional_text(row, 6)?,
        epistemic: optional_text(row, 7)?,
        authority: optional_text(row, 8)?,
        publication_state: optional_text(row, 9)?,
        support_state: optional_text(row, 10)?,
        project_id: optional_text(row, 11)?,
        repository_id: optional_text(row, 12)?,
        worktree_id: optional_text(row, 13)?,
        task_id: optional_text(row, 14)?,
        workstream_id: optional_text(row, 15)?,
        session_id: optional_text(row, 16)?,
        payload_json: decode_optional_payload_value(
            row.get_ref(17).map_err(|_| StoreError::StoreCorrupt)?,
        )?
        .map(crate::objects::RowPayload::from),
        source_event_seq: seq_from_blob(&sql_value::<Vec<u8>>(row, 18)?)?,
        projection_generation: seq_from_blob(&sql_value::<Vec<u8>>(row, 19)?)?,
    })
}

fn relation_row_from_sql(row: &Row<'_>) -> Result<RelationProjectionRow, StoreError> {
    Ok(RelationProjectionRow {
        row_id: sql_value(row, 0)?,
        relation_kind: optional_text(row, 1)?,
        source_id: optional_text(row, 2)?,
        target_id: optional_text(row, 3)?,
        source_event_seq: seq_from_blob(&sql_value::<Vec<u8>>(row, 4)?)?,
        projection_generation: seq_from_blob(&sql_value::<Vec<u8>>(row, 5)?)?,
    })
}

fn search_row_from_sql(row: &Row<'_>) -> Result<SearchProjectionRow, StoreError> {
    Ok(SearchProjectionRow {
        row_id: sql_value(row, 0)?,
        row_variant: sql_value(row, 1)?,
        candidate_id: optional_text(row, 2)?,
        source_ref: optional_text(row, 3)?,
        source_kind: optional_text(row, 4)?,
        text: sql_value(row, 5)?,
        source_role: optional_text(row, 6)?,
        content_trust: optional_text(row, 7)?,
        capture_completeness: optional_text(row, 8)?,
        instruction_authority: sql_value(row, 9)?,
        object_kind: optional_text(row, 10)?,
        currentness: optional_text(row, 11)?,
        lifecycle: optional_text(row, 12)?,
        epistemic: optional_text(row, 13)?,
        authority: optional_text(row, 14)?,
        task_id: optional_text(row, 15)?,
        repository_id: optional_text(row, 16)?,
        worktree_id: optional_text(row, 17)?,
        event_time_us: sql_value(row, 18)?,
        recorded_at_us: sql_value(row, 19)?,
        source_sequence: seq_from_blob(&sql_value::<Vec<u8>>(row, 20)?)?,
        time_domain: sql_value(row, 21)?,
        retrieval_completeness: sql_value(row, 22)?,
        suppression_ref_hash: optional_text(row, 23)?,
        source_event_seq: seq_from_blob(&sql_value::<Vec<u8>>(row, 24)?)?,
        projection_generation: seq_from_blob(&sql_value::<Vec<u8>>(row, 25)?)?,
    })
}

fn sql_value<T: rusqlite::types::FromSql>(row: &Row<'_>, index: usize) -> Result<T, StoreError> {
    row.get(index).map_err(|_| StoreError::StoreCorrupt)
}

fn optional_text(row: &Row<'_>, index: usize) -> Result<Option<String>, StoreError> {
    sql_value(row, index)
}

fn fixed_hash<const N: usize>(row: &Row<'_>, index: usize) -> Result<[u8; N], StoreError> {
    let blob: Vec<u8> = sql_value(row, index)?;
    blob.as_slice()
        .try_into()
        .map_err(|_| StoreError::StoreCorrupt)
}

fn smallint(row: &Row<'_>, index: usize) -> Result<u16, StoreError> {
    let value: i64 = sql_value(row, index)?;
    u16::try_from(value).map_err(|_| StoreError::StoreCorrupt)
}

pub(crate) fn seq_from_blob(blob: &[u8]) -> Result<u64, StoreError> {
    let bytes: [u8; 8] = blob.try_into().map_err(|_| StoreError::StoreCorrupt)?;
    Ok(u64::from_be_bytes(bytes))
}

fn sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    PathBuf::from(format!("{}{suffix}", path.display()))
}

fn current_uid() -> Result<u32, StoreError> {
    fs::metadata("/proc/self")
        .map(|metadata| metadata.uid())
        .map_err(|_| StoreError::Io)
}

fn validate_directory_metadata(metadata: &fs::Metadata) -> Result<(), StoreError> {
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(StoreError::InvalidType);
    }
    if metadata.uid() != current_uid()? {
        return Err(StoreError::WrongOwner);
    }
    if metadata.permissions().mode() & 0o777 != 0o700 {
        return Err(StoreError::InvalidPermissions);
    }
    Ok(())
}

fn validate_file_metadata(metadata: &fs::Metadata) -> Result<(), StoreError> {
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(StoreError::InvalidType);
    }
    if metadata.uid() != current_uid()? {
        return Err(StoreError::WrongOwner);
    }
    if metadata.permissions().mode() & 0o777 != 0o600 {
        return Err(StoreError::InvalidPermissions);
    }
    Ok(())
}

fn validate_physical_schema_legacy(
    connection: &Connection,
    version: i64,
) -> Result<(), StoreError> {
    let store_meta_ddl = if version == PREVIOUS_USER_VERSION_V4 {
        CREATE_STORE_META_TABLE_V4
    } else {
        CREATE_STORE_META_TABLE
    };
    let mut expected_items: Vec<(&str, &str, &str)> = vec![
        ("table", "store_meta", store_meta_ddl),
        ("table", "journal_events", CREATE_JOURNAL_TABLE_LEGACY),
        ("table", "object_rows", CREATE_OBJECTS_TABLE_LEGACY),
        ("table", "relation_rows", CREATE_RELATIONS_TABLE),
        ("table", "search_rows", CREATE_SEARCH_TABLE),
        ("table", "search_fts", CREATE_SEARCH_FTS_TABLE),
        (
            "index",
            "search_rows_candidate_id_idx",
            CREATE_SEARCH_CANDIDATE_INDEX,
        ),
        (
            "index",
            "search_rows_source_ref_idx",
            CREATE_SEARCH_SOURCE_REF_INDEX,
        ),
        (
            "index",
            "search_rows_object_scope_idx",
            CREATE_SEARCH_OBJECT_SCOPE_INDEX,
        ),
    ];
    if version == PREVIOUS_USER_VERSION_V5 {
        expected_items.push((
            "index",
            "object_rows_kind_session_idx",
            CREATE_OBJECTS_KIND_SESSION_INDEX_V5,
        ));
        expected_items.push((
            "index",
            "object_rows_kind_repo_idx",
            CREATE_OBJECTS_KIND_REPO_INDEX,
        ));
    }
    for (object_type, name, expected) in expected_items {
        let schema: String = connection
            .query_row(
                "SELECT sql FROM sqlite_schema WHERE type = ?1 AND name = ?2",
                params![object_type, name],
                |row| row.get(0),
            )
            .map_err(|_| StoreError::StoreCorrupt)?;
        if schema != expected {
            return Err(StoreError::StoreCorrupt);
        }
    }
    let unexpected_sql = if version == PREVIOUS_USER_VERSION_V4 {
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE sql IS NOT NULL AND name NOT IN (\
         'store_meta', 'journal_events', 'object_rows', 'relation_rows', 'search_rows', 'search_fts', \
         'search_fts_data', 'search_fts_idx', 'search_fts_content', 'search_fts_docsize', \
         'search_fts_config', 'search_rows_candidate_id_idx', 'search_rows_source_ref_idx', \
         'search_rows_object_scope_idx'))"
    } else {
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE sql IS NOT NULL AND name NOT IN (\
         'store_meta', 'journal_events', 'object_rows', 'relation_rows', 'search_rows', 'search_fts', \
         'search_fts_data', 'search_fts_idx', 'search_fts_content', 'search_fts_docsize', \
         'search_fts_config', 'search_rows_candidate_id_idx', 'search_rows_source_ref_idx', \
         'search_rows_object_scope_idx', 'object_rows_kind_session_idx', 'object_rows_kind_repo_idx'))"
    };
    let unexpected: bool = connection
        .query_row(unexpected_sql, [], |row| row.get(0))
        .map_err(|_| StoreError::StoreCorrupt)?;
    if unexpected {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(())
}

/// Atomic in-place `USER_VERSION = 4|5|6|7 -> 8` migration:
/// - For `v6|v7 -> v8`: upgrades `object_rows_kind_session_idx` to include `source_event_seq`,
///   creates `object_rows_kind_task_seq_idx` and `object_rows_receipt_seq_idx` (plus
///   `journal_events_event_type_idx` when coming from `v6`), and advances `user_version`.
/// - For `v4|v5 -> v8`: performs the `v6` ROWID + zstd compression rewrite and creates all v8 indexes.
fn migrate_to_v8(connection: &Connection, from_version: i64) -> Result<(), StoreError> {
    if matches!(
        from_version,
        PREVIOUS_USER_VERSION_V6 | PREVIOUS_USER_VERSION_V7
    ) {
        validate_physical_schema_version(connection, from_version)?;
        let transaction = connection
            .unchecked_transaction()
            .map_err(|_| StoreError::Io)?;
        transaction
            .execute(
                "UPDATE store_meta SET schema_version = ?1 WHERE id = 1",
                params![USER_VERSION],
            )
            .map_err(|_| StoreError::Io)?;
        if from_version == PREVIOUS_USER_VERSION_V6 {
            transaction
                .execute(CREATE_JOURNAL_EVENT_TYPE_INDEX, [])
                .map_err(|_| StoreError::Io)?;
        }
        transaction
            .execute("DROP INDEX object_rows_kind_session_idx", [])
            .map_err(|_| StoreError::Io)?;
        transaction
            .execute(CREATE_OBJECTS_KIND_SESSION_INDEX, [])
            .map_err(|_| StoreError::Io)?;
        transaction
            .execute(CREATE_OBJECTS_KIND_TASK_SEQ_INDEX, [])
            .map_err(|_| StoreError::Io)?;
        transaction
            .execute(CREATE_OBJECTS_RECEIPT_SEQ_INDEX, [])
            .map_err(|_| StoreError::Io)?;
        transaction
            .pragma_update(None, "user_version", USER_VERSION)
            .map_err(|_| StoreError::Io)?;
        transaction.commit().map_err(|_| StoreError::Io)?;
        return Ok(());
    }
    migrate_to_v6_tables(connection, from_version)
}

/// Atomic in-place `USER_VERSION = 4|5 -> 8` table rewrite:
/// - Converts `journal_events` and `object_rows` from `WITHOUT ROWID` to standard ROWID tables
///   (eliminating 4 KiB overflow-page slack).
/// - Compresses all `payload_json` cells via `ev_json_encode` (schema-dict zstd v1).
/// - When migrating from v4, upgrades `store_meta` (zeroed digest so first boot seals it),
///   backfills `object_rows.session_id` on `source_receipt`, and creates cold partial indexes.
/// - Reclaims freed pages with `VACUUM; PRAGMA wal_checkpoint(TRUNCATE);` immediately after commit.
fn migrate_to_v6_tables(connection: &Connection, from_version: i64) -> Result<(), StoreError> {
    validate_physical_schema_legacy(connection, from_version)?;
    let (frontier_blob, digest_blob, tip_blob): (Vec<u8>, Vec<u8>, Vec<u8>) =
        if from_version == PREVIOUS_USER_VERSION_V4 {
            let (frontier_blob, schema_version): (Vec<u8>, i64) = connection
                .query_row(
                    "SELECT frontier, schema_version FROM store_meta WHERE id = 1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .map_err(|_| StoreError::StoreCorrupt)?;
            if schema_version != PREVIOUS_USER_VERSION_V4 {
                return Err(StoreError::StoreCorrupt);
            }
            (frontier_blob, EMPTY_DIGEST.to_vec(), EMPTY_DIGEST.to_vec())
        } else {
            let (frontier_blob, schema_version, digest, tip): (Vec<u8>, i64, Vec<u8>, Vec<u8>) =
                connection
                    .query_row(
                        "SELECT frontier, schema_version, projection_digest, last_event_hash \
                         FROM store_meta WHERE id = 1",
                        [],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                    )
                    .map_err(|_| StoreError::StoreCorrupt)?;
            if schema_version != PREVIOUS_USER_VERSION_V5 {
                return Err(StoreError::StoreCorrupt);
            }
            let _ = hash_from_blob(&digest)?;
            let _ = hash_from_blob(&tip)?;
            (frontier_blob, digest, tip)
        };
    let _ = seq_from_blob(&frontier_blob)?;

    let transaction = connection
        .unchecked_transaction()
        .map_err(|_| StoreError::Io)?;
    if from_version == PREVIOUS_USER_VERSION_V4 {
        transaction
            .execute("DROP TABLE store_meta", [])
            .map_err(|_| StoreError::Io)?;
        transaction
            .execute(CREATE_STORE_META_TABLE, [])
            .map_err(|_| StoreError::Io)?;
        transaction
            .execute(
                "INSERT INTO store_meta \
                 (id, frontier, schema_version, projection_digest, last_event_hash) \
                 VALUES (1, ?1, ?2, ?3, ?4)",
                params![
                    frontier_blob.as_slice(),
                    USER_VERSION,
                    digest_blob.as_slice(),
                    tip_blob.as_slice(),
                ],
            )
            .map_err(|_| StoreError::Io)?;
    } else {
        transaction
            .execute(
                "UPDATE store_meta SET schema_version = ?1 WHERE id = 1",
                params![USER_VERSION],
            )
            .map_err(|_| StoreError::Io)?;
    }

    transaction
        .execute(
            "ALTER TABLE journal_events RENAME TO journal_events_legacy",
            [],
        )
        .map_err(|_| StoreError::Io)?;
    transaction
        .execute(CREATE_JOURNAL_TABLE, [])
        .map_err(|_| StoreError::Io)?;
    transaction
        .execute(
            "INSERT INTO journal_events (\
               seq, event_id, command_id, command_hash, ordinal, command_event_count, \
               event_type, record_class, project_id, repository_id, worktree_id, task_id, \
               workstream_id, session_id, execution_lane_id, occurred_at_us, ingested_at_us, \
               source_kind, payload_schema, payload_json, content_hash, causation_id, \
               correlation_id, effective_config_hash, algorithm_revision\
             ) SELECT \
               seq, event_id, command_id, command_hash, ordinal, command_event_count, \
               event_type, record_class, project_id, repository_id, worktree_id, task_id, \
               workstream_id, session_id, execution_lane_id, occurred_at_us, ingested_at_us, \
               source_kind, payload_schema, ev_json_encode(payload_json), content_hash, \
               causation_id, correlation_id, effective_config_hash, algorithm_revision \
             FROM journal_events_legacy ORDER BY seq",
            [],
        )
        .map_err(|_| StoreError::Io)?;
    transaction
        .execute("DROP TABLE journal_events_legacy", [])
        .map_err(|_| StoreError::Io)?;

    transaction
        .execute("ALTER TABLE object_rows RENAME TO object_rows_legacy", [])
        .map_err(|_| StoreError::Io)?;
    transaction
        .execute(CREATE_OBJECTS_TABLE, [])
        .map_err(|_| StoreError::Io)?;
    transaction
        .execute(
            "INSERT INTO object_rows (\
               row_id, row_class, object_family, object_kind, object_id, current_revision_id, \
               lifecycle, epistemic, authority, publication_state, support_state, project_id, \
               repository_id, worktree_id, task_id, workstream_id, session_id, payload_json, \
               source_event_seq, projection_generation\
             ) SELECT \
               row_id, row_class, object_family, object_kind, object_id, current_revision_id, \
               lifecycle, epistemic, authority, publication_state, support_state, project_id, \
               repository_id, worktree_id, task_id, workstream_id, \
               CASE WHEN object_kind = 'source_receipt' AND session_id IS NULL \
                 THEN json_extract(ev_json(payload_json), '$.value.source_session_ref') \
                 ELSE session_id END, \
               ev_json_encode(payload_json), source_event_seq, projection_generation \
             FROM object_rows_legacy ORDER BY row_id",
            [],
        )
        .map_err(|_| StoreError::Io)?;
    transaction
        .execute("DROP TABLE object_rows_legacy", [])
        .map_err(|_| StoreError::Io)?;
    transaction
        .execute(CREATE_OBJECTS_KIND_SESSION_INDEX, [])
        .map_err(|_| StoreError::Io)?;
    transaction
        .execute(CREATE_OBJECTS_KIND_REPO_INDEX, [])
        .map_err(|_| StoreError::Io)?;
    transaction
        .execute(CREATE_OBJECTS_KIND_TASK_SEQ_INDEX, [])
        .map_err(|_| StoreError::Io)?;
    transaction
        .execute(CREATE_OBJECTS_RECEIPT_SEQ_INDEX, [])
        .map_err(|_| StoreError::Io)?;

    transaction
        .execute(CREATE_JOURNAL_EVENT_TYPE_INDEX, [])
        .map_err(|_| StoreError::Io)?;
    transaction
        .pragma_update(None, "user_version", USER_VERSION)
        .map_err(|_| StoreError::Io)?;
    transaction.commit().map_err(|_| StoreError::Io)?;

    connection
        .execute_batch("VACUUM; PRAGMA wal_checkpoint(TRUNCATE);")
        .map_err(|_| StoreError::Io)?;
    Ok(())
}

fn validate_physical_schema(connection: &Connection) -> Result<(), StoreError> {
    validate_physical_schema_version(connection, USER_VERSION)
}

fn validate_physical_schema_version(
    connection: &Connection,
    expected_meta_version: i64,
) -> Result<(), StoreError> {
    let session_index_ddl = if expected_meta_version >= USER_VERSION {
        CREATE_OBJECTS_KIND_SESSION_INDEX
    } else {
        CREATE_OBJECTS_KIND_SESSION_INDEX_V5
    };
    let mut expected_items = vec![
        ("table", "store_meta", CREATE_STORE_META_TABLE),
        ("table", "journal_events", CREATE_JOURNAL_TABLE),
        ("table", "object_rows", CREATE_OBJECTS_TABLE),
        ("table", "relation_rows", CREATE_RELATIONS_TABLE),
        ("table", "search_rows", CREATE_SEARCH_TABLE),
        ("table", "search_fts", CREATE_SEARCH_FTS_TABLE),
        (
            "index",
            "search_rows_candidate_id_idx",
            CREATE_SEARCH_CANDIDATE_INDEX,
        ),
        (
            "index",
            "search_rows_source_ref_idx",
            CREATE_SEARCH_SOURCE_REF_INDEX,
        ),
        (
            "index",
            "search_rows_object_scope_idx",
            CREATE_SEARCH_OBJECT_SCOPE_INDEX,
        ),
        ("index", "object_rows_kind_session_idx", session_index_ddl),
        (
            "index",
            "object_rows_kind_repo_idx",
            CREATE_OBJECTS_KIND_REPO_INDEX,
        ),
    ];
    if expected_meta_version >= PREVIOUS_USER_VERSION_V7 {
        expected_items.push((
            "index",
            "journal_events_event_type_idx",
            CREATE_JOURNAL_EVENT_TYPE_INDEX,
        ));
    }
    if expected_meta_version >= USER_VERSION {
        expected_items.push((
            "index",
            "object_rows_kind_task_seq_idx",
            CREATE_OBJECTS_KIND_TASK_SEQ_INDEX,
        ));
        expected_items.push((
            "index",
            "object_rows_receipt_seq_idx",
            CREATE_OBJECTS_RECEIPT_SEQ_INDEX,
        ));
    }
    for &(object_type, name, expected) in &expected_items {
        let schema: String = connection
            .query_row(
                "SELECT sql FROM sqlite_schema WHERE type = ?1 AND name = ?2",
                params![object_type, name],
                |row| row.get(0),
            )
            .map_err(|_| StoreError::StoreCorrupt)?;
        if schema != expected {
            return Err(StoreError::StoreCorrupt);
        }
    }
    let allowed_names = expected_items
        .iter()
        .map(|(_, name, _)| *name)
        .chain([
            "search_fts_data",
            "search_fts_idx",
            "search_fts_content",
            "search_fts_docsize",
            "search_fts_config",
        ])
        .map(|name| format!("'{name}'"))
        .collect::<Vec<_>>()
        .join(", ");
    let unexpected_sql = format!(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE sql IS NOT NULL AND name NOT IN ({allowed_names}))"
    );
    let unexpected: bool = connection
        .query_row(&unexpected_sql, [], |row| row.get(0))
        .map_err(|_| StoreError::StoreCorrupt)?;
    if unexpected {
        return Err(StoreError::StoreCorrupt);
    }
    let _ = read_store_meta_for_version(connection, expected_meta_version)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{fs::Permissions, os::unix::fs::symlink};

    use super::*;
    use crate::{
        command::{
            DirtyTarget, DirtyTargetKind, JournalCommand, JournalEventDraft, JournalPayload,
            prepare_command,
        },
        journal::rows_for_append,
        relations::RelationProjectionRow,
    };

    const COMMAND_A: &str = "01890f47-6a4a-7cc1-98b9-01890f476a4a";
    const COMMAND_B: &str = "01890f47-6a4a-7cc1-98b9-01890f476a4b";
    const COMMAND_C: &str = "01890f47-6a4a-7cc1-98b9-01890f476a4c";

    fn dirty_target_event(occurred_at_us: i64, label: &str) -> JournalEventDraft {
        JournalEventDraft::runtime(
            occurred_at_us,
            [1; 32],
            "objects-v1",
            JournalPayload::DirtyTarget(DirtyTarget {
                target_kind: DirtyTargetKind::ObjectsProjection,
                target_id: label.into(),
                algorithm_revision: "objects-v1".into(),
                source_watermark: 1,
            }),
        )
    }

    fn single_event_command(command_id: &str, label: &str) -> JournalCommand {
        JournalCommand::new(
            command_id.parse().unwrap(),
            vec![dirty_target_event(1, label)],
        )
        .unwrap()
    }

    fn multi_event_command(command_id: &str) -> JournalCommand {
        JournalCommand::new(
            command_id.parse().unwrap(),
            vec![
                dirty_target_event(1, "multi-a"),
                dirty_target_event(2, "multi-mid"),
                dirty_target_event(3, "multi-b"),
            ],
        )
        .unwrap()
    }

    fn committed_rows_for(command: &JournalCommand, first_seq: u64) -> Vec<JournalRow> {
        rows_for_append(&prepare_command(command).unwrap(), first_seq, 1).unwrap()
    }

    fn empty_delta(frontier: u64) -> AtomicProjectionDelta<'static> {
        AtomicProjectionDelta {
            objects: &[],
            relations: &[],
            search: &[],
            frontier,
        }
    }

    fn commit_journal_only(state: &mut SqliteState, rows: &[JournalRow]) -> Result<(), StoreError> {
        let frontier = rows.last().map(|row| row.seq).unwrap_or(0);
        state
            .commit_atomic_delta(rows, &empty_delta(frontier))
            .map(|_| ())
    }

    fn initialized_state() -> (tempfile::TempDir, PathBuf, SqliteState, JournalCommand) {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("data");
        fs::create_dir(&data_dir).unwrap();
        fs::set_permissions(&data_dir, Permissions::from_mode(0o700)).unwrap();
        let state = SqliteState::open(&data_dir).unwrap();
        let command = multi_event_command(COMMAND_A);
        (temp, data_dir, state, command)
    }

    fn database_path(data_dir: &Path) -> PathBuf {
        crate::connection::native_root(data_dir).join(SQLITE_FILE_NAME)
    }

    #[test]
    fn empty_first_start_prefixes_finish_initialization_and_reopen() {
        for sqlite_prefix in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let data_dir = temp.path().join("data");
            fs::create_dir(&data_dir).unwrap();
            fs::set_permissions(&data_dir, Permissions::from_mode(0o700)).unwrap();
            let native = crate::connection::native_root(&data_dir);
            fs::DirBuilder::new().mode(0o700).create(&native).unwrap();
            let path = database_path(&data_dir);
            if sqlite_prefix {
                let connection = Connection::open(&path).unwrap();
                fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
                connection
                    .pragma_update(None, "journal_mode", "WAL")
                    .unwrap();
                connection
                    .pragma_update(None, "application_id", 0_i64)
                    .unwrap();
                connection
                    .pragma_update(None, "user_version", 0_i64)
                    .unwrap();
                connection
                    .pragma_update(None, "schema_version", 0_i64)
                    .unwrap();
                let schema_entries: i64 = connection
                    .query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get(0))
                    .unwrap();
                assert_eq!(schema_entries, 0);
            } else {
                fs::write(&path, []).unwrap();
                fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
            }

            drop(SqliteState::open(&data_dir).unwrap());
            drop(SqliteState::open(&data_dir).unwrap());
        }
    }

    #[tokio::test]
    async fn actual_writer_commit_io_probe() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("data");
        let mut writer = crate::JournalWriter::open(&data_dir).await.unwrap();
        let start = writer.frontier();
        let baseline = writer.journal_rows().await.unwrap();
        let command = multi_event_command(COMMAND_A);
        eprintln!("actual writer IO probe: command commit begins");
        let result = writer.commit(&command, 42).await;
        match result {
            Ok(outcome) => {
                eprintln!("actual writer IO probe: commit acknowledged");
                assert!(!outcome.replayed);
                assert_eq!(outcome.last_seq, start + 3);
                assert_eq!(writer.frontier(), start + 3);
            }
            Err(error) => {
                eprintln!("actual writer IO probe: commit failed without ACK");
                assert_eq!(error, StoreError::Io);
                assert_eq!(writer.frontier(), start);
                assert_eq!(writer.journal_rows().await.err(), Some(StoreError::Io));
                assert_eq!(
                    writer.commit(&command, 43).await.err(),
                    Some(StoreError::Io)
                );
            }
        }
        drop(writer);

        let mut reopened = crate::JournalWriter::open(&data_dir).await.unwrap();
        let before_retry = reopened.journal_rows().await.unwrap();
        assert_eq!(&before_retry[..baseline.len()], baseline.as_slice());
        let committed_count = before_retry
            .iter()
            .filter(|row| row.command_id == command.command_id())
            .count();
        assert!(matches!(committed_count, 0 | 3), "no partial command");
        let retried = reopened.commit(&command, 44).await.unwrap();
        assert_eq!(retried.replayed, committed_count == 3);
        let rows = reopened.journal_rows().await.unwrap();
        assert_eq!(rows.len(), baseline.len() + 3);
        let mut expected = baseline;
        expected.extend(
            rows_for_append(
                &prepare_command(&command).unwrap(),
                start + 1,
                if committed_count == 3 { 42 } else { 44 },
            )
            .unwrap(),
        );
        assert_eq!(rows, expected);
        let replay = reopened.commit(&command, 45).await.unwrap();
        assert!(replay.replayed);
        assert_eq!(reopened.journal_rows().await.unwrap(), rows);
        eprintln!("actual writer IO probe: reopened complete command exactly once");
    }

    #[tokio::test]
    async fn complete_command_commits_replays_and_reopens_unchanged() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("data");
        let mut writer = crate::JournalWriter::open(&data_dir).await.unwrap();
        let start = writer.frontier();
        let command = multi_event_command(COMMAND_A);
        let outcome = writer.commit(&command, 42).await.expect("first commit");
        assert!(!outcome.replayed);
        assert_eq!(outcome.first_seq, start + 1);
        assert_eq!(outcome.last_seq, start + 3);
        assert_eq!(writer.frontier(), start + 3);
        let persisted = writer.journal_rows().await.unwrap();

        let replayed = writer.commit(&command, 43).await.unwrap();
        assert!(replayed.replayed);
        assert_eq!(
            (replayed.first_seq, replayed.last_seq),
            (start + 1, start + 3)
        );
        assert_eq!(writer.frontier(), start + 3);

        drop(writer);
        let mut reopened = crate::JournalWriter::open(&data_dir).await.unwrap();
        assert_eq!(reopened.frontier(), start + 3);
        assert_eq!(reopened.journal_rows().await.unwrap(), persisted);
        let replayed = reopened
            .commit_if_frontier(&command, 44, start + 3)
            .await
            .unwrap();
        assert!(replayed.replayed);
        assert_eq!(reopened.frontier(), start + 3);
    }

    #[tokio::test]
    async fn lost_ack_replay_precedes_stale_frontier_and_conflict_is_rejected() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("data");
        let mut writer = crate::JournalWriter::open(&data_dir).await.unwrap();
        let baseline = writer.journal_rows().await.unwrap().len();
        let command = multi_event_command(COMMAND_A);
        let committed = writer.commit(&command, 1).await.unwrap();

        let replayed = writer
            .commit_if_frontier(&command, 2, committed.first_seq.saturating_sub(1))
            .await
            .unwrap();
        assert!(replayed.replayed);

        let conflicting = single_event_command(COMMAND_A, "tampered-payload");
        assert_eq!(
            writer.commit(&conflicting, 1).await.err(),
            Some(StoreError::IdempotencyConflict)
        );
        assert_eq!(writer.frontier(), committed.last_seq);
        assert_eq!(writer.journal_rows().await.unwrap().len(), baseline + 3);
    }

    #[test]
    fn mid_command_insert_fault_rolls_back_and_gap_is_legal() {
        let (_temp, data_dir, mut state, command) = initialized_state();
        state.faults.fail_after_first_insert = true;
        let rows = committed_rows_for(&command, 1);
        assert_eq!(
            commit_journal_only(&mut state, &rows).err(),
            Some(StoreError::Io)
        );
        state.faults.fail_after_first_insert = false;
        assert_eq!(state.stamp().unwrap().frontier, 0);
        assert_eq!(state.meta_frontier().unwrap(), 0);
        assert!(
            state
                .committed_rows(command.command_id())
                .unwrap()
                .is_empty()
        );
        assert_eq!(state.commit_epoch(), 0);

        let next = multi_event_command(COMMAND_B);
        commit_journal_only(&mut state, &committed_rows_for(&next, 4)).unwrap();
        let seqs = state
            .rows()
            .unwrap()
            .iter()
            .map(|row| row.seq)
            .collect::<Vec<_>>();
        assert_eq!(seqs, vec![4, 5, 6]);
        drop(state);
        let mut reopened = SqliteState::open(&data_dir).unwrap();
        assert_eq!(reopened.stamp().unwrap().frontier, 6);
        assert_eq!(reopened.meta_frontier().unwrap(), 6);
    }

    #[test]
    fn uncertain_commit_poisons_handle_and_reopen_accepts_a_new_append() {
        let (_temp, data_dir, mut state, command) = initialized_state();
        state.faults.fail_commit = true;
        let rows = committed_rows_for(&command, 1);
        assert_eq!(
            commit_journal_only(&mut state, &rows).err(),
            Some(StoreError::Io)
        );
        assert!(state.poisoned());
        assert_eq!(
            commit_journal_only(&mut state, &rows).err(),
            Some(StoreError::Io)
        );
        assert!(state.stamp().is_err());
        drop(state);

        let mut reopened = SqliteState::open(&data_dir).unwrap();
        assert_eq!(reopened.stamp().unwrap().frontier, 0);
        commit_journal_only(&mut reopened, &rows).unwrap();
        assert_eq!(reopened.stamp().unwrap().frontier, 3);
    }

    #[test]
    fn fixed_blob_sequence_ordering_preserves_full_u64() {
        let (_temp, _data_dir, mut state, _) = initialized_state();
        for (command_id, first_seq) in [
            (COMMAND_A, i64::MAX as u64),
            (COMMAND_B, i64::MAX as u64 + 1),
            (COMMAND_C, u64::MAX - 1),
        ] {
            let command = single_event_command(command_id, command_id);
            let rows = committed_rows_for(&command, first_seq);
            commit_journal_only(&mut state, &rows).unwrap();
            assert_eq!(state.stamp().unwrap().frontier, first_seq);
        }
        assert_eq!(state.rows().unwrap().len(), 3);
        drop(state);
    }

    #[test]
    fn partial_or_tampered_persisted_rows_fail_closed_on_reopen() {
        let (_temp, data_dir, mut state, command) = initialized_state();
        commit_journal_only(&mut state, &committed_rows_for(&command, 1)).unwrap();
        drop(state);

        let connection = Connection::open(database_path(&data_dir)).unwrap();
        connection
            .execute("DELETE FROM journal_events WHERE ordinal = 1", [])
            .unwrap();
        drop(connection);
        assert_eq!(
            SqliteState::open(&data_dir).err(),
            Some(StoreError::StoreCorrupt)
        );

        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("data");
        fs::create_dir(&data_dir).unwrap();
        fs::set_permissions(&data_dir, Permissions::from_mode(0o700)).unwrap();
        let store = crate::connection::native_root(&data_dir);
        fs::create_dir(&store).unwrap();
        fs::set_permissions(&store, Permissions::from_mode(0o700)).unwrap();
        let foreign = Connection::open(database_path(&data_dir)).unwrap();
        foreign
            .execute("CREATE TABLE other (id INTEGER)", [])
            .unwrap();
        drop(foreign);
        fs::set_permissions(database_path(&data_dir), Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            SqliteState::open(&data_dir).err(),
            Some(StoreError::StoreCorrupt)
        );

        let (_temp2, data_dir2, state, _command) = initialized_state();
        drop(state);
        let altered = Connection::open(database_path(&data_dir2)).unwrap();
        altered
            .execute_batch("CREATE TRIGGER suppress_insert BEFORE INSERT ON journal_events BEGIN SELECT RAISE(IGNORE); END")
            .unwrap();
        drop(altered);
        assert_eq!(
            SqliteState::open(&data_dir2).err(),
            Some(StoreError::StoreCorrupt)
        );
    }

    #[test]
    fn component_version_one_requires_offline_upgrade() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("data");
        fs::create_dir(&data_dir).unwrap();
        fs::set_permissions(&data_dir, Permissions::from_mode(0o700)).unwrap();
        let store = crate::connection::native_root(&data_dir);
        fs::create_dir(&store).unwrap();
        fs::set_permissions(&store, Permissions::from_mode(0o700)).unwrap();
        let path = database_path(&data_dir);
        let connection = Connection::open(&path).unwrap();
        connection
            .pragma_update(None, "application_id", APPLICATION_ID)
            .unwrap();
        connection
            .pragma_update(None, "user_version", 1_i64)
            .unwrap();
        drop(connection);
        fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            SqliteState::open(&data_dir).err(),
            Some(StoreError::StoreCorrupt)
        );
    }

    #[test]
    fn private_path_identity_failures_fail_closed() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("data");
        fs::create_dir(&data_dir).unwrap();

        fs::set_permissions(&data_dir, Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            SqliteState::open(&data_dir).err(),
            Some(StoreError::InvalidPermissions)
        );
        fs::set_permissions(&data_dir, Permissions::from_mode(0o700)).unwrap();

        let state = SqliteState::open(&data_dir).unwrap();
        let store = crate::connection::native_root(&data_dir);
        drop(state);

        fs::remove_dir_all(&store).unwrap();
        let elsewhere = temp.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        symlink(&elsewhere, &store).unwrap();
        assert_eq!(
            SqliteState::open(&data_dir).err(),
            Some(StoreError::InvalidType)
        );
        fs::remove_file(&store).unwrap();

        fs::create_dir(&store).unwrap();
        fs::set_permissions(&store, Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            SqliteState::open(&data_dir).err(),
            Some(StoreError::InvalidPermissions)
        );
        fs::set_permissions(&store, Permissions::from_mode(0o700)).unwrap();

        let state = SqliteState::open(&data_dir).unwrap();
        drop(state);
        let database = database_path(&data_dir);
        fs::set_permissions(&database, Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            SqliteState::open(&data_dir).err(),
            Some(StoreError::InvalidPermissions)
        );
    }

    #[test]
    fn live_sidecar_permissions_are_not_silently_repaired() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("data");
        fs::create_dir(&data_dir).unwrap();
        fs::set_permissions(&data_dir, Permissions::from_mode(0o700)).unwrap();
        let mut state = SqliteState::open(&data_dir).unwrap();
        let command = single_event_command(COMMAND_A, "perm");
        commit_journal_only(&mut state, &committed_rows_for(&command, 1)).unwrap();
        let wal = sidecar_path(&database_path(&data_dir), WAL_FILE_SUFFIX);
        assert_eq!(
            fs::metadata(&wal).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::set_permissions(&wal, Permissions::from_mode(0o644)).unwrap();
        let blocked = committed_rows_for(&single_event_command(COMMAND_B, "perm"), 2);
        assert_eq!(
            commit_journal_only(&mut state, &blocked).err(),
            Some(StoreError::InvalidPermissions)
        );
        assert_eq!(
            fs::metadata(&wal).unwrap().permissions().mode() & 0o777,
            0o644
        );
        fs::set_permissions(&wal, Permissions::from_mode(0o600)).unwrap();
        let retry = committed_rows_for(&single_event_command(COMMAND_B, "perm"), 2);
        commit_journal_only(&mut state, &retry).unwrap();
        assert_eq!(state.stamp().unwrap().frontier, 2);
    }

    #[test]
    fn atomic_delta_syncs_objects_relations_and_store_meta_in_one_transaction() {
        let (_temp, _data_dir, mut state, _) = initialized_state();
        let object = |id: &str, kind: &str, seq: u64| ObjectRow {
            row_id: format!("row:{id}"),
            row_class: Some(ObjectRowClass::Object),
            object_family: Some(ObjectFamily::parse("work").unwrap()),
            object_kind: Some(kind.into()),
            object_id: Some(format!("object:{id}")),
            current_revision_id: Some(format!("revision:{id}")),
            lifecycle: Some("active".into()),
            epistemic: Some("observed".into()),
            authority: Some("evidence".into()),
            publication_state: Some("published".into()),
            support_state: Some("supported".into()),
            project_id: None,
            repository_id: None,
            worktree_id: None,
            task_id: None,
            workstream_id: None,
            session_id: None,
            payload_json: Some("{}".into()),
            source_event_seq: seq,
            projection_generation: 1,
        };
        let edge_a =
            RelationProjectionRow::edge("task_contains_workstream", 1, "a".into(), "b".into());
        let edge_b =
            RelationProjectionRow::edge("task_contains_workstream", 1, "a".into(), "c".into());
        let batch = vec![object("a", "core_projection", 1), object("b", "task", 1)];
        let first_cmd = committed_rows_for(&single_event_command(COMMAND_A, "first"), 1);
        state
            .commit_atomic_delta(
                &first_cmd,
                &AtomicProjectionDelta {
                    objects: &batch,
                    relations: &[edge_a.clone(), edge_b],
                    search: &[],
                    frontier: 1,
                },
            )
            .unwrap();
        assert_eq!(state.commit_epoch(), 1);
        assert_eq!(state.meta_frontier().unwrap(), 1);
        assert_eq!(state.object_rows().unwrap().len(), 2);
        assert_eq!(state.relation_rows().unwrap().len(), 2);

        let next_batch = vec![object("b", "task", 2)];
        let second_cmd = committed_rows_for(&single_event_command(COMMAND_B, "second"), 2);
        state
            .commit_atomic_delta(
                &second_cmd,
                &AtomicProjectionDelta {
                    objects: &next_batch,
                    relations: std::slice::from_ref(&edge_a),
                    search: &[],
                    frontier: 2,
                },
            )
            .unwrap();
        assert_eq!(state.commit_epoch(), 2);
        assert_eq!(state.meta_frontier().unwrap(), 2);
        assert_eq!(
            state
                .object_rows()
                .unwrap()
                .iter()
                .map(|row| row.row_id.as_str())
                .collect::<Vec<_>>(),
            vec!["row:b"]
        );
        assert_eq!(state.relation_rows().unwrap(), vec![edge_a]);
    }

    #[test]
    fn checkpoint_truncate_then_close_removes_wal_and_refuses_reuse() {
        let (temp, data_dir, mut state, _) = initialized_state();
        let first = committed_rows_for(&single_event_command(COMMAND_A, "backup"), 1);
        commit_journal_only(&mut state, &first).unwrap();
        assert!(state.checkpoint_and_close().unwrap());
        assert!(!state.has_open_connection());
        let wal = sidecar_path(&database_path(&data_dir), WAL_FILE_SUFFIX);
        assert!(
            fs::symlink_metadata(&wal).is_err() || fs::metadata(&wal).unwrap().len() == 0,
            "TRUNCATE checkpoint must leave no uncheckpointed WAL content"
        );
        let blocked = committed_rows_for(&single_event_command(COMMAND_B, "after"), 2);
        assert_eq!(
            commit_journal_only(&mut state, &blocked).err(),
            Some(StoreError::Io)
        );

        let data_dir_with_delimiters = temp.path().join("记忆 %?#& data");
        fs::rename(&data_dir, &data_dir_with_delimiters).unwrap();
        let native_dir = crate::connection::native_root(&data_dir_with_delimiters);
        let verified = verify_store_database(&native_dir).unwrap();
        assert_eq!(verified.rows, first);
        assert_eq!(verified.frontier, 1);
        for suffix in ["-wal", "-shm"] {
            assert!(
                !native_dir
                    .join(format!("{SQLITE_FILE_NAME}{suffix}"))
                    .exists()
            );
        }
        let mut reopened = SqliteState::open(&data_dir_with_delimiters).unwrap();
        assert_eq!(reopened.stamp().unwrap().frontier, 1);
    }

    #[test]
    fn external_connection_commit_fails_closed_on_next_write() {
        let (_temp, data_dir, mut state, command) = initialized_state();
        commit_journal_only(&mut state, &committed_rows_for(&command, 1)).unwrap();
        let stamp = state.stamp().unwrap();
        let external = Connection::open(database_path(&data_dir)).unwrap();
        external
            .execute(
                concat!(
                    "INSERT INTO journal_events (seq, event_id, command_id, command_hash, ",
                    "ordinal, command_event_count, event_type, record_class, source_kind, ",
                    "occurred_at_us, ingested_at_us, payload_schema, payload_json, ",
                    "content_hash, effective_config_hash, algorithm_revision) ",
                    "VALUES (?1, ?2, ?3, ?4, 0, 1, 't', 'runtime', 'runtime', 0, 0, 1, ",
                    "'{}', ?5, ?6, 'x')"
                ),
                params![
                    99_u64.to_be_bytes().as_slice(),
                    "external-event",
                    "01890f47-6a4a-7cc1-98b9-01890f476aff",
                    [0_u8; 32].as_slice(),
                    [0_u8; 32].as_slice(),
                    [0_u8; 32].as_slice(),
                ],
            )
            .unwrap();
        drop(external);
        assert_eq!(
            state.validate_stamp(&stamp).err(),
            Some(StoreError::StoreCorrupt)
        );
        assert!(state.poisoned());
    }
}
