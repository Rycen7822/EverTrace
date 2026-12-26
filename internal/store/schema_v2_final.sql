-- EverTrace Go v2 Final Authoritative SQLite Schema (v2.0)
-- Canonical Path: .work/go-v2/plan/schema_v2_final.sql
-- Target Runtime File: <data_dir>/store/evertrace.sqlite
-- PRAGMA application_id = 0x45565332 ("EVS2");
-- PRAGMA user_version   = 1;
--
-- Synthesized from store-data/schema_v2.sql + Phase 2 Cross-Audit (go-stack/cross_audit.md):
--   - Starting baseline: 50 explicit user regular tables + 1 FTS5 virtual table (`search_fts`).
--   - Pruned 8 dead/retired tables:
--       `stale_generation_audits`, `integration_events`, `capture_outages`,
--       `source_close_reconciliations`, `competing_attempt_groups`, `work_records`,
--       `scenarios`, `wiki_pages`
--     plus retired job kinds (`phase_refinement_v1`, `procedure_review_v1`) from `idx_jobs_day_budget`.
--   - Retained verified-LIVE tables:
--       `core_memberships`, `support_contracts`, `work_checkpoints`, `work_artifacts`,
--       `result_evidence`, `capture_lanes`, `capture_gaps`, and unified vitality tables
--       (`memory_vitality`, `proposal_audits`, `deep_dream_negative_pairs`).
--   - Added 3 focused tables:
--       `governance_audit_events` (replaces Web-click synthetic SourceReceipt + FS CAS ceremony),
--       `recovery_bundles` (replaces FS CAS pre-mutation recovery storage),
--       `work_bindings` (lean replacement for work_binding/operation/scope_effect alignment).
--   - Aligned vector DDL:
--       Renamed `embeddings` -> `search_vectors` (`ON DELETE CASCADE` from `search_docs(doc_id)`,
--       `scale_f32 REAL`, `vec_sq8 BLOB CHECK (length(vec_sq8) = dimension)`) and added
--       `store_meta.{vector_model, vector_dimension}` for same-dimension model drift detection.
--   - Final verified count: 45 explicit user regular tables + 1 FTS5 virtual table (`search_fts`)
--     + 97 explicit secondary indexes (+ SQLite internal `sqlite_sequence` & 5 FTS5 shadow tables).
--     (Note: exact math 50 - 8 + 3 = 45 reconciles cross_audit.md's prose estimate of 39/40.)
--
-- Driver & Connection PRAGMAs (`github.com/ncruces/go-sqlite3`, wasm2go AOT, CGO_ENABLED=0):
--   Writer (1 direct *sqlite3.Conn, pre-created 0600 inside 0700 dir before open):
--     PRAGMA journal_mode = WAL;
--     PRAGMA synchronous = FULL;            -- verified = 2 on open
--     PRAGMA foreign_keys = ON;
--     PRAGMA busy_timeout = 0;              -- single writer; fail fast on unexpected contention
--     PRAGMA cache_size = -16384;           -- 16 MiB
--     PRAGMA mmap_size = 0;
--     PRAGMA wal_autocheckpoint = 8000;
--     PRAGMA journal_size_limit = 67108864; -- 64 MiB
--     PRAGMA temp_store = MEMORY;
--   Readers (pool cap = 4, SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_NOFOLLOW):
--     PRAGMA query_only = ON;
--     PRAGMA foreign_keys = ON;
--     PRAGMA busy_timeout = 2000;
--     PRAGMA cache_size = -4096;            -- 4 MiB
--     PRAGMA mmap_size = 0;
--     PRAGMA temp_store = MEMORY;
--   Backup verification RO: URI `file:<encoded>?immutable=1` (forbids `-wal`/`-shm` creation).
--
-- Design invariants learned from Rust v1 (v4-v8):
--   1. NO WITHOUT ROWID on tables with JSON/TEXT/BLOB payloads (prevents 4 KiB overflow-page bloat).
--   2. Monotonic INTEGER `seq` (signed 64-bit) replaces 8-byte big-endian BLOB `seq` and event-sourced
--      `journal_events` replay; every write transaction bumps `store_meta.seq_counter`.
--   3. NO SQLite custom UDFs (`ev_json*`) and NO zstd BLOB wrapping on hot columns.
--   4. Unifies sidecar `runtime/vitality.sqlite` and C++ Zvec `evertrace_search.zvec/` into this
--      single transactional DB so backup, restore, and hard purge are 100% atomic.
--   5. Versioned domain entities keep `is_current` on the active head row so both fast current reads
--      and exact historical revision/compare queries hit indexed SQL directly.

-- ============================================================================
-- 1. Store Metadata & Config Audit
-- ============================================================================

CREATE TABLE store_meta (
  id                         INTEGER PRIMARY KEY CHECK (id = 1),
  schema_version             INTEGER NOT NULL,
  store_uuid                 TEXT NOT NULL,
  seq_counter                INTEGER NOT NULL DEFAULT 0,
  object_deletion_generation INTEGER NOT NULL DEFAULT 0,
  scope_purge_generation     INTEGER NOT NULL DEFAULT 0,
  last_vitality_sweep_at_us  INTEGER NOT NULL DEFAULT 0,
  config_version             INTEGER NOT NULL DEFAULT 0,
  effective_config_hash      BLOB NOT NULL DEFAULT X'0000000000000000000000000000000000000000000000000000000000000000'
                             CHECK (length(effective_config_hash) = 32),
  vector_model               TEXT NOT NULL DEFAULT '',
  vector_dimension           INTEGER NOT NULL DEFAULT 0 CHECK (vector_dimension >= 0),
  config_current_json        TEXT,
  config_attempt_json        TEXT
) WITHOUT ROWID;

-- ============================================================================
-- 2. Repositories, Worktrees, Snapshots, Transitions & Inventory
-- ============================================================================

CREATE TABLE repositories (
  repository_id             TEXT PRIMARY KEY,
  repository_revision       INTEGER NOT NULL,
  predecessor_revision      INTEGER,
  derived_from              TEXT,
  object_format             TEXT NOT NULL,
  common_dir_dev            INTEGER NOT NULL,
  common_dir_ino            INTEGER NOT NULL,
  current_path              TEXT NOT NULL,
  user_disabled             INTEGER NOT NULL DEFAULT 0 CHECK (user_disabled IN (0, 1)),
  trust_revoked             INTEGER NOT NULL DEFAULT 0 CHECK (trust_revoked IN (0, 1)),
  revalidated_inventory_id  TEXT,
  recorded_at_us            INTEGER NOT NULL,
  updated_seq               INTEGER NOT NULL,
  payload_json              TEXT NOT NULL
);
CREATE INDEX idx_repositories_seq ON repositories (updated_seq DESC, repository_id DESC);
CREATE INDEX idx_repositories_fs  ON repositories (common_dir_dev, common_dir_ino);

CREATE TABLE worktrees (
  worktree_id                   TEXT NOT NULL,
  worktree_revision             INTEGER NOT NULL,
  is_current                    INTEGER NOT NULL DEFAULT 1 CHECK (is_current IN (0, 1)),
  repository_id                 TEXT NOT NULL,
  kind                          TEXT NOT NULL,
  lifecycle                     TEXT NOT NULL, -- active | missing | archived | removed | pruned
  current_path                  TEXT,
  current_snapshot_id           TEXT,
  recreated_from_worktree_id    TEXT,
  recorded_at_us                INTEGER NOT NULL,
  updated_seq                   INTEGER NOT NULL,
  payload_json                  TEXT NOT NULL,
  PRIMARY KEY (worktree_id, worktree_revision)
);
CREATE UNIQUE INDEX idx_worktrees_current
  ON worktrees (worktree_id) WHERE is_current = 1;
CREATE INDEX idx_worktrees_repo_current
  ON worktrees (repository_id, updated_seq DESC, worktree_id DESC) WHERE is_current = 1;
CREATE INDEX idx_worktrees_seq_current
  ON worktrees (updated_seq DESC, worktree_id DESC) WHERE is_current = 1;

CREATE TABLE worktree_snapshots (
  worktree_snapshot_id TEXT PRIMARY KEY,
  worktree_id          TEXT NOT NULL,
  repository_id        TEXT NOT NULL,
  branch_ref           TEXT,
  head_oid             TEXT,
  capture_status       TEXT NOT NULL,
  recorded_at_us       INTEGER NOT NULL,
  updated_seq          INTEGER NOT NULL,
  payload_json         TEXT NOT NULL
);
CREATE INDEX idx_worktree_snapshots_wt   ON worktree_snapshots (worktree_id, updated_seq DESC);
CREATE INDEX idx_worktree_snapshots_repo ON worktree_snapshots (repository_id);

CREATE TABLE worktree_transitions (
  worktree_transition_id TEXT NOT NULL,
  transition_revision    INTEGER NOT NULL,
  is_current             INTEGER NOT NULL DEFAULT 1 CHECK (is_current IN (0, 1)),
  from_worktree_id       TEXT NOT NULL,
  to_worktree_id         TEXT NOT NULL,
  from_snapshot_id       TEXT,
  to_snapshot_id         TEXT,
  kind                   TEXT NOT NULL,
  lineage_assessment     TEXT NOT NULL,
  source_watermark       INTEGER NOT NULL,
  actionable             INTEGER NOT NULL DEFAULT 0 CHECK (actionable IN (0, 1)),
  updated_seq            INTEGER NOT NULL,
  payload_json           TEXT NOT NULL,
  PRIMARY KEY (worktree_transition_id, transition_revision)
);
CREATE UNIQUE INDEX idx_worktree_transitions_current
  ON worktree_transitions (worktree_transition_id) WHERE is_current = 1;
CREATE INDEX idx_worktree_transitions_actionable
  ON worktree_transitions (updated_seq DESC, worktree_transition_id DESC)
  WHERE is_current = 1 AND actionable = 1;

CREATE TABLE capability_inventories (
  job_id              TEXT PRIMARY KEY,
  repository_id       TEXT NOT NULL,
  worktree_id         TEXT NOT NULL,
  cwd                 TEXT NOT NULL,
  repository_revision INTEGER NOT NULL,
  snapshot_cas_ref    TEXT NOT NULL,
  recorded_at_us      INTEGER NOT NULL,
  updated_seq         INTEGER NOT NULL,
  payload_json        TEXT NOT NULL
);
CREATE INDEX idx_capability_inventories_ctx
  ON capability_inventories (repository_id, worktree_id, cwd, updated_seq DESC);

-- ============================================================================
-- 3. Sessions, Watermarks, Source Records & Capture Diagnostics
-- ============================================================================

CREATE TABLE sessions (
  source_key                     TEXT PRIMARY KEY, -- source_instance_id if present else session_id
  session_id                     TEXT NOT NULL,
  source_instance_id             TEXT,
  revision                       INTEGER NOT NULL,
  source_path                    TEXT NOT NULL,
  source_format                  TEXT NOT NULL,
  source_revision                TEXT NOT NULL,
  source_fingerprint             TEXT NOT NULL,
  host                           TEXT,
  model_profile                  TEXT,
  title                          TEXT,
  is_subagent                    INTEGER NOT NULL DEFAULT 0 CHECK (is_subagent IN (0, 1)),
  source_missing                 INTEGER NOT NULL DEFAULT 0 CHECK (source_missing IN (0, 1)),
  metadata_state                 TEXT NOT NULL,
  body_state                     TEXT NOT NULL,
  access_decision                TEXT,
  workspace_resolution_kind      TEXT NOT NULL,
  workspace_hint                 TEXT,
  resolved_repository_id         TEXT,
  resolved_worktree_id           TEXT,
  prospective_repository_id      TEXT,
  prospective_worktree_id        TEXT,
  prospective_origin_closed      INTEGER CHECK (prospective_origin_closed IN (0, 1)),
  file_size                      INTEGER NOT NULL DEFAULT 0,
  file_mtime_us                  INTEGER NOT NULL DEFAULT 0,
  started_at_us                  INTEGER,
  ended_at_us                    INTEGER,
  -- Exact source_catalog.rs:494-502 ordering key:
  -- max(ended_at_us, file_mtime_us if > 0) fallback started_at_us else 0
  updated_at_us                  INTEGER NOT NULL DEFAULT 0,
  updated_seq                    INTEGER NOT NULL,
  metadata_json                  TEXT NOT NULL
);
CREATE INDEX idx_sessions_catalog_order
  ON sessions (updated_at_us DESC, source_key ASC)
  WHERE source_missing = 0;
CREATE INDEX idx_sessions_session_id ON sessions (session_id);
CREATE INDEX idx_sessions_repo       ON sessions (resolved_repository_id) WHERE resolved_repository_id IS NOT NULL;
CREATE INDEX idx_sessions_body_state ON sessions (body_state, source_key);

CREATE TABLE source_watermarks (
  source_instance_id      TEXT NOT NULL,
  source_revision         TEXT NOT NULL,
  previous_revision       TEXT,
  revision_mode           TEXT NOT NULL DEFAULT 'append',
  admission_seq           INTEGER NOT NULL DEFAULT 0,
  source_sequence         INTEGER NOT NULL DEFAULT 0,
  confirmed_prefix_digest TEXT,
  earlier_fence_byte      INTEGER,
  earlier_through_byte    INTEGER,
  earlier_prefix_digest   TEXT,
  updated_seq             INTEGER NOT NULL,
  PRIMARY KEY (source_instance_id, source_revision)
);
CREATE INDEX idx_source_watermarks_rev_order
  ON source_watermarks (source_instance_id, admission_seq DESC, source_sequence DESC, source_revision DESC);

-- Unifies legacy object_rows kinds: source_receipt + source_observation + evidence_surface.
-- Eliminates ColdFactMap / ColdBacking (3,069 LOC) and 3x duplicated scope metadata.
CREATE TABLE source_records (
  source_observation_id       TEXT PRIMARY KEY,
  source_receipt_id           TEXT NOT NULL UNIQUE,
  source_instance_id          TEXT NOT NULL,
  source_revision             TEXT NOT NULL,
  source_record_identity      TEXT NOT NULL,
  source_session_ref          TEXT NOT NULL,
  source_kind                 TEXT NOT NULL,
  observation_role            TEXT NOT NULL,
  archive_mode                TEXT NOT NULL, -- external_indexed | exact | redacted
  source_sequence             INTEGER NOT NULL,
  source_sequence_origin      INTEGER,
  close_watermark             INTEGER,
  byte_start                  INTEGER,
  byte_end                    INTEGER,
  cas_ref                     TEXT NOT NULL,
  protected_length            INTEGER NOT NULL,
  original_length             INTEGER NOT NULL,
  event_time_us               INTEGER NOT NULL,
  recorded_at_us              INTEGER NOT NULL,
  repository_id               TEXT,
  worktree_id                 TEXT,
  task_id                     TEXT,
  has_unsupported_class       INTEGER NOT NULL DEFAULT 0 CHECK (has_unsupported_class IN (0, 1)),
  has_lifecycle               INTEGER NOT NULL DEFAULT 0 CHECK (has_lifecycle IN (0, 1)),
  is_weak_session_import      INTEGER NOT NULL DEFAULT 0 CHECK (is_weak_session_import IN (0, 1)),
  -- Optional evidence_surface columns (NULL when surface stripped/not materialized):
  surface_text                TEXT,
  surface_span_hash           TEXT,
  suppression_ref_hash        TEXT,
  surface_seq                 INTEGER,
  updated_seq                 INTEGER NOT NULL,
  receipt_json                TEXT NOT NULL,
  observation_json            TEXT NOT NULL,
  surface_json                TEXT
);
CREATE INDEX idx_source_records_session_seq
  ON source_records (source_session_ref, updated_seq);
CREATE INDEX idx_source_records_stream_seq
  ON source_records (source_instance_id, source_revision, source_sequence, source_receipt_id);
CREATE INDEX idx_source_records_repo
  ON source_records (repository_id) WHERE repository_id IS NOT NULL;
CREATE INDEX idx_source_records_task_seq
  ON source_records (task_id, updated_seq) WHERE task_id IS NOT NULL;
CREATE INDEX idx_source_records_seq
  ON source_records (updated_seq);
CREATE INDEX idx_source_records_suppression
  ON source_records (suppression_ref_hash) WHERE suppression_ref_hash IS NOT NULL;
CREATE INDEX idx_source_records_cas
  ON source_records (cas_ref) WHERE archive_mode <> 'external_indexed';

CREATE TABLE capture_lanes (
  execution_lane_id       TEXT PRIMARY KEY,
  lane_revision           INTEGER NOT NULL,
  status                  TEXT NOT NULL,
  actionable              INTEGER NOT NULL DEFAULT 0 CHECK (actionable IN (0, 1)),
  latest_receipt_rev_id   TEXT,
  receipt_actionable      INTEGER NOT NULL DEFAULT 0 CHECK (receipt_actionable IN (0, 1)),
  updated_seq             INTEGER NOT NULL,
  lane_json               TEXT NOT NULL,
  receipt_json            TEXT
);

CREATE TABLE capture_gaps (
  marker_id               TEXT PRIMARY KEY,
  source_instance_id      TEXT,
  source_revision         TEXT,
  session_ref             TEXT NOT NULL,
  reconciled              INTEGER NOT NULL DEFAULT 0 CHECK (reconciled IN (0, 1)),
  reconciliation_revision INTEGER NOT NULL,
  updated_seq             INTEGER NOT NULL,
  payload_json            TEXT NOT NULL
);
CREATE INDEX idx_capture_gaps_session ON capture_gaps (session_ref, reconciled);

-- ============================================================================
-- 4. Work Identity, Episodes, Attempts, Checkpoints, Artifacts, Bindings & Recovery
-- ============================================================================

CREATE TABLE tasks (
  revision_id      TEXT PRIMARY KEY,
  task_id          TEXT NOT NULL,
  is_current       INTEGER NOT NULL DEFAULT 1 CHECK (is_current IN (0, 1)),
  lifecycle        TEXT NOT NULL,
  canonical_goal   TEXT NOT NULL,
  created_at_us    INTEGER NOT NULL,
  occurred_at_us   INTEGER NOT NULL,
  ingested_at_us   INTEGER NOT NULL,
  updated_seq      INTEGER NOT NULL,
  payload_json     TEXT NOT NULL
);
CREATE UNIQUE INDEX idx_tasks_current ON tasks (task_id) WHERE is_current = 1;
CREATE INDEX idx_tasks_seq_current    ON tasks (updated_seq DESC, task_id DESC) WHERE is_current = 1;

CREATE TABLE workstreams (
  revision_id       TEXT PRIMARY KEY,
  workstream_id     TEXT NOT NULL,
  is_current        INTEGER NOT NULL DEFAULT 1 CHECK (is_current IN (0, 1)),
  task_id           TEXT NOT NULL,
  repository_id     TEXT,
  worktree_id       TEXT,
  status            TEXT NOT NULL,
  updated_seq       INTEGER NOT NULL,
  payload_json      TEXT NOT NULL
);
CREATE UNIQUE INDEX idx_workstreams_current ON workstreams (workstream_id) WHERE is_current = 1;
CREATE INDEX idx_workstreams_task           ON workstreams (task_id) WHERE is_current = 1;
CREATE INDEX idx_workstreams_repo           ON workstreams (repository_id) WHERE is_current = 1 AND repository_id IS NOT NULL;

CREATE TABLE work_episodes (
  revision_id         TEXT PRIMARY KEY,
  episode_id          TEXT NOT NULL,
  is_current          INTEGER NOT NULL DEFAULT 1 CHECK (is_current IN (0, 1)),
  task_id             TEXT NOT NULL,
  workstream_id       TEXT NOT NULL,
  repository_id       TEXT,
  worktree_id         TEXT,
  lifecycle_status    TEXT NOT NULL, -- open | closed | superseded
  boundary_status     TEXT NOT NULL,
  source_watermark    INTEGER NOT NULL,
  semantic_watermark  INTEGER NOT NULL,
  has_open_loops      INTEGER NOT NULL DEFAULT 0 CHECK (has_open_loops IN (0, 1)),
  open_loop_count     INTEGER NOT NULL DEFAULT 0,
  actionable          INTEGER NOT NULL DEFAULT 0 CHECK (actionable IN (0, 1)),
  started_at_us       INTEGER,
  ended_at_us         INTEGER,
  occurred_at_us      INTEGER NOT NULL,
  ingested_at_us      INTEGER NOT NULL,
  updated_seq         INTEGER NOT NULL,
  payload_json        TEXT NOT NULL
);
CREATE UNIQUE INDEX idx_episodes_current ON work_episodes (episode_id) WHERE is_current = 1;
CREATE INDEX idx_episodes_repo_current   ON work_episodes (repository_id, updated_seq DESC) WHERE is_current = 1;
CREATE INDEX idx_episodes_open_loops     ON work_episodes (updated_seq DESC, revision_id ASC)
  WHERE is_current = 1 AND has_open_loops = 1;

CREATE TABLE episode_sessions (
  episode_id       TEXT NOT NULL,
  session_id       TEXT NOT NULL,
  source_watermark INTEGER NOT NULL,
  PRIMARY KEY (session_id, source_watermark, episode_id)
) WITHOUT ROWID;

CREATE TABLE work_attempts (
  revision_id              TEXT PRIMARY KEY,
  attempt_id               TEXT NOT NULL,
  is_current               INTEGER NOT NULL DEFAULT 1 CHECK (is_current IN (0, 1)),
  task_id                  TEXT NOT NULL,
  workstream_id            TEXT NOT NULL,
  episode_id               TEXT,
  repository_id            TEXT,
  worktree_id              TEXT,
  resumes_from_attempt_id  TEXT,
  lifecycle_status         TEXT NOT NULL,
  actionable               INTEGER NOT NULL DEFAULT 0 CHECK (actionable IN (0, 1)),
  updated_seq              INTEGER NOT NULL,
  payload_json             TEXT NOT NULL
);
CREATE UNIQUE INDEX idx_attempts_current ON work_attempts (attempt_id) WHERE is_current = 1;
CREATE INDEX idx_attempts_task           ON work_attempts (task_id) WHERE is_current = 1;

CREATE TABLE work_checkpoints (
  checkpoint_key      TEXT PRIMARY KEY,
  episode_revision_id TEXT NOT NULL,
  updated_seq         INTEGER NOT NULL,
  payload_json        TEXT NOT NULL
);
CREATE INDEX idx_work_checkpoints_ep ON work_checkpoints (episode_revision_id, updated_seq DESC);

CREATE TABLE work_artifacts (
  revision_id      TEXT PRIMARY KEY,
  work_artifact_id TEXT NOT NULL,
  is_current       INTEGER NOT NULL DEFAULT 1 CHECK (is_current IN (0, 1)),
  payload_status   TEXT NOT NULL,
  content_blob_ref TEXT,
  repository_id    TEXT,
  worktree_id      TEXT,
  task_id          TEXT,
  created_at_us    INTEGER NOT NULL,
  updated_seq      INTEGER NOT NULL,
  payload_json     TEXT NOT NULL
);
CREATE UNIQUE INDEX idx_artifacts_current ON work_artifacts (work_artifact_id) WHERE is_current = 1;
CREATE INDEX idx_artifacts_cas            ON work_artifacts (content_blob_ref) WHERE content_blob_ref IS NOT NULL;

CREATE TABLE result_evidence (
  revision_id        TEXT PRIMARY KEY,
  result_evidence_id TEXT NOT NULL,
  is_current         INTEGER NOT NULL DEFAULT 1 CHECK (is_current IN (0, 1)),
  attempt_id         TEXT NOT NULL,
  completeness       TEXT NOT NULL,
  created_at_us      INTEGER NOT NULL,
  updated_seq        INTEGER NOT NULL,
  payload_json       TEXT NOT NULL
);
CREATE UNIQUE INDEX idx_results_current ON result_evidence (result_evidence_id) WHERE is_current = 1;
CREATE INDEX idx_results_attempt        ON result_evidence (attempt_id) WHERE is_current = 1;

-- Focused lean replacement for the binding/operation/scope_effect subset of retired `work_records`,
-- required by `procedure/usage` physical alignment and `recall_needs` without op-level segmentation bloat.
CREATE TABLE work_bindings (
  record_id              TEXT PRIMARY KEY, -- e.g. wb:<uuid7> | op:<uuid7>@<rev> | se:<uuid7>
  record_kind            TEXT NOT NULL CHECK (record_kind IN ('work_binding', 'operation', 'scope_effect')),
  object_id              TEXT NOT NULL,
  revision_id            TEXT NOT NULL,
  generation             INTEGER NOT NULL DEFAULT 1 CHECK (generation >= 1),
  predecessor_record_id  TEXT,
  is_current             INTEGER NOT NULL DEFAULT 1 CHECK (is_current IN (0, 1)),
  primary_task_id        TEXT,
  primary_workstream_id  TEXT,
  episode_id             TEXT,
  repository_id          TEXT,
  worktree_id            TEXT,
  resolution_state       TEXT NOT NULL, -- resolved | provisional | conflicted | paired | unpaired
  recorded_at_us         INTEGER NOT NULL,
  updated_seq            INTEGER NOT NULL,
  payload_json           TEXT NOT NULL
);
CREATE UNIQUE INDEX idx_work_bindings_current
  ON work_bindings (record_kind, object_id) WHERE is_current = 1;
CREATE INDEX idx_work_bindings_task
  ON work_bindings (primary_task_id, updated_seq DESC) WHERE is_current = 1 AND primary_task_id IS NOT NULL;
CREATE INDEX idx_work_bindings_episode
  ON work_bindings (episode_id, updated_seq DESC) WHERE episode_id IS NOT NULL;
CREATE INDEX idx_work_bindings_repo
  ON work_bindings (repository_id) WHERE repository_id IS NOT NULL;

-- Transactional pre-mutation recovery snapshots (replaces FS CAS blobs for RecoveryBarrier).
CREATE TABLE recovery_bundles (
  bundle_id         TEXT PRIMARY KEY,
  request_id        TEXT NOT NULL UNIQUE,
  repository_id     TEXT NOT NULL,
  worktree_id       TEXT NOT NULL,
  status            TEXT NOT NULL CHECK (status IN ('pending', 'complete', 'partial', 'raced', 'timed_out', 'skipped', 'failed')),
  fence_fingerprint TEXT,
  created_at_us     INTEGER NOT NULL,
  updated_seq       INTEGER NOT NULL,
  metadata_json     TEXT NOT NULL,
  payload_zstd      BLOB
);
CREATE INDEX idx_recovery_bundles_wt      ON recovery_bundles (worktree_id, updated_seq DESC);
CREATE INDEX idx_recovery_bundles_repo    ON recovery_bundles (repository_id);
CREATE INDEX idx_recovery_bundles_pending ON recovery_bundles (created_at_us ASC) WHERE status = 'pending';

-- ============================================================================
-- 5. L2/L3 Semantic Memories, Digests, Procedures, Proposals, Core & Audit
-- ============================================================================

CREATE TABLE semantic_digests (
  semantic_digest_id TEXT PRIMARY KEY,
  episode_id         TEXT,
  source_instance_id TEXT,
  status             TEXT NOT NULL,
  trigger_kind       TEXT NOT NULL,
  from_watermark     INTEGER NOT NULL,
  to_watermark       INTEGER NOT NULL,
  repository_id      TEXT,
  worktree_id        TEXT,
  task_id            TEXT,
  created_at_us      INTEGER NOT NULL,
  occurred_at_us     INTEGER NOT NULL,
  ingested_at_us     INTEGER NOT NULL,
  updated_seq        INTEGER NOT NULL,
  payload_json       TEXT NOT NULL
);
CREATE INDEX idx_digests_episode ON semantic_digests (episode_id, from_watermark ASC, to_watermark ASC, semantic_digest_id ASC)
  WHERE episode_id IS NOT NULL;
CREATE INDEX idx_digests_source  ON semantic_digests (source_instance_id, from_watermark DESC, semantic_digest_id DESC)
  WHERE source_instance_id IS NOT NULL;
CREATE INDEX idx_digests_repo    ON semantic_digests (repository_id, updated_seq DESC);

CREATE TABLE derivation_runs (
  derivation_run_id   TEXT PRIMARY KEY,
  episode_id          TEXT,
  episode_revision_id TEXT,
  to_watermark        INTEGER NOT NULL,
  status              TEXT NOT NULL,
  fingerprint         BLOB,
  created_at_us       INTEGER NOT NULL,
  updated_seq         INTEGER NOT NULL,
  usage_json          TEXT NOT NULL,
  payload_json        TEXT NOT NULL
);
CREATE INDEX idx_derivation_runs_ep   ON derivation_runs (episode_id, to_watermark, created_at_us DESC, derivation_run_id DESC);
CREATE INDEX idx_derivation_runs_time ON derivation_runs (created_at_us DESC);

CREATE TABLE atoms (
  revision_id        TEXT PRIMARY KEY,
  atom_id            TEXT NOT NULL,
  is_current         INTEGER NOT NULL DEFAULT 1 CHECK (is_current IN (0, 1)),
  parent_revision_id TEXT,
  kind               TEXT NOT NULL, -- fact | constraint | decision | failure | outcome | hypothesis | result | claim | citation | rationale | annotation
  scope_kind         TEXT NOT NULL, -- global | repository | worktree | task
  repository_id      TEXT,
  worktree_id        TEXT,
  task_id            TEXT,
  lifecycle_status   TEXT NOT NULL, -- active | deprecated | superseded
  epistemic_status   TEXT NOT NULL,
  authority          TEXT NOT NULL, -- user_explicit | project_policy | objective_evidence | agent_inferred | imported_claim
  support_state      TEXT,          -- valid | revalidation_pending | insufficient | invalidated | NULL
  subject            TEXT NOT NULL,
  predicate          TEXT NOT NULL,
  text               TEXT NOT NULL,
  created_at_us      INTEGER NOT NULL,
  occurred_at_us     INTEGER NOT NULL,
  ingested_at_us     INTEGER NOT NULL,
  updated_seq        INTEGER NOT NULL,
  payload_json       TEXT NOT NULL
);
CREATE UNIQUE INDEX idx_atoms_current ON atoms (atom_id) WHERE is_current = 1;
CREATE INDEX idx_atoms_history        ON atoms (atom_id, updated_seq DESC, revision_id ASC);
CREATE INDEX idx_atoms_browse_seq     ON atoms (updated_seq DESC, revision_id ASC) WHERE is_current = 1;
CREATE INDEX idx_atoms_browse_event   ON atoms (occurred_at_us DESC, updated_seq DESC, revision_id ASC) WHERE is_current = 1;
CREATE INDEX idx_atoms_scope_repo     ON atoms (repository_id, updated_seq DESC) WHERE is_current = 1 AND repository_id IS NOT NULL;
CREATE INDEX idx_atoms_normative      ON atoms (subject, authority, lifecycle_status)
  WHERE is_current = 1 AND lifecycle_status = 'active' AND authority IN ('user_explicit', 'project_policy');

CREATE TABLE procedures (
  revision_id       TEXT PRIMARY KEY,
  procedure_id      TEXT NOT NULL,
  is_current        INTEGER NOT NULL DEFAULT 1 CHECK (is_current IN (0, 1)),
  scope_kind        TEXT NOT NULL, -- global | repository | worktree
  repository_id     TEXT,
  worktree_id       TEXT,
  publication_state TEXT NOT NULL, -- active_probationary | active_stable | review_hold | suspended | rolled_back | superseded
  support_state     TEXT,          -- valid | revalidation_pending | insufficient | invalidated | NULL
  title             TEXT NOT NULL,
  summary           TEXT NOT NULL,
  created_at_us     INTEGER NOT NULL,
  occurred_at_us    INTEGER NOT NULL,
  ingested_at_us    INTEGER NOT NULL,
  updated_seq       INTEGER NOT NULL,
  payload_json      TEXT NOT NULL
);
CREATE UNIQUE INDEX idx_procedures_current ON procedures (procedure_id) WHERE is_current = 1;
CREATE INDEX idx_procedures_history        ON procedures (procedure_id, updated_seq DESC, revision_id ASC);
CREATE INDEX idx_procedures_browse_seq     ON procedures (updated_seq DESC, revision_id ASC) WHERE is_current = 1;
CREATE INDEX idx_procedures_scope_repo     ON procedures (repository_id, publication_state) WHERE is_current = 1;

CREATE TABLE procedure_state_events (
  state_event_id        TEXT PRIMARY KEY,
  procedure_revision_id TEXT NOT NULL,
  from_state            TEXT,
  to_state              TEXT NOT NULL,
  reason                TEXT NOT NULL,
  resume_state          TEXT,
  is_current            INTEGER NOT NULL DEFAULT 1 CHECK (is_current IN (0, 1)),
  created_at_us         INTEGER NOT NULL,
  updated_seq           INTEGER NOT NULL,
  payload_json          TEXT NOT NULL
);
CREATE INDEX idx_proc_state_rev ON procedure_state_events (procedure_revision_id, updated_seq DESC);

CREATE TABLE procedure_usages (
  usage_revision_id     TEXT PRIMARY KEY,
  procedure_usage_id    TEXT NOT NULL,
  procedure_revision_id TEXT NOT NULL,
  is_current            INTEGER NOT NULL DEFAULT 1 CHECK (is_current IN (0, 1)),
  task_id               TEXT NOT NULL,
  workstream_id         TEXT NOT NULL,
  repository_id         TEXT,
  worktree_id           TEXT,
  outcome_supported     TEXT NOT NULL,
  updated_seq           INTEGER NOT NULL,
  payload_json          TEXT NOT NULL
);
CREATE UNIQUE INDEX idx_proc_usages_current ON procedure_usages (procedure_usage_id) WHERE is_current = 1;
-- Supports newest-first usage lookup (sqlite_state.rs:3805-3812): ORDER BY usage_revision_id DESC
CREATE INDEX idx_proc_usages_by_rev         ON procedure_usages (procedure_revision_id, usage_revision_id DESC);

CREATE TABLE procedure_negative_evidence (
  negative_evidence_id  TEXT PRIMARY KEY,
  procedure_revision_id TEXT NOT NULL,
  task_id               TEXT NOT NULL,
  repository_id         TEXT,
  worktree_id           TEXT,
  level                 TEXT NOT NULL,
  review_status         TEXT NOT NULL DEFAULT 'pending', -- pending | upheld | dismissed | superseded
  latest_review_id      TEXT,
  updated_seq           INTEGER NOT NULL,
  payload_json          TEXT NOT NULL,
  latest_review_json    TEXT
);
CREATE INDEX idx_proc_neg_rev    ON procedure_negative_evidence (procedure_revision_id, review_status);
CREATE INDEX idx_proc_neg_action ON procedure_negative_evidence (updated_seq DESC, negative_evidence_id DESC)
  WHERE review_status = 'pending';

CREATE TABLE proposals (
  proposal_revision_id  TEXT PRIMARY KEY,
  proposal_id           TEXT NOT NULL,
  is_current            INTEGER NOT NULL DEFAULT 1 CHECK (is_current IN (0, 1)),
  target_kind           TEXT NOT NULL, -- atom | procedure | core_membership
  target_id             TEXT,
  base_revision_id      TEXT,
  operation             TEXT NOT NULL, -- create | replace | merge | split | deprecate | reclassify
  status                TEXT NOT NULL, -- pending | validating | deferred | accepted | rejected | superseded | expired
  created_by            TEXT NOT NULL,
  acceptance_authority  TEXT,          -- web_acceptance | core_automatic | objective_evidence | deep_dream_descriptive | current_task_exact_message | NULL
  review_reason         TEXT,
  scope_kind            TEXT,          -- global | repository | worktree | task | NULL
  repository_id         TEXT,
  worktree_id           TEXT,
  task_id               TEXT,
  created_at_us         INTEGER NOT NULL,
  occurred_at_us        INTEGER NOT NULL,
  ingested_at_us        INTEGER NOT NULL,
  updated_seq           INTEGER NOT NULL,
  payload_json          TEXT NOT NULL
);
CREATE UNIQUE INDEX idx_proposals_current ON proposals (proposal_id) WHERE is_current = 1;
CREATE INDEX idx_proposals_history        ON proposals (proposal_id, updated_seq DESC, proposal_revision_id ASC);
CREATE INDEX idx_proposals_inbox          ON proposals (updated_seq DESC, proposal_revision_id DESC)
  WHERE is_current = 1 AND status IN ('pending', 'deferred');
-- Supports newest-first automatic acceptance audit scan (sqlite_state.rs:3723-3735)
CREATE INDEX idx_proposals_auto_accept    ON proposals (proposal_revision_id DESC)
  WHERE status = 'accepted' AND acceptance_authority IN ('core_automatic', 'objective_evidence', 'deep_dream_descriptive');
CREATE INDEX idx_proposals_target         ON proposals (target_id) WHERE target_id IS NOT NULL;

CREATE TABLE core_memberships (
  membership_revision_id TEXT PRIMARY KEY,
  core_membership_id     TEXT NOT NULL,
  is_current             INTEGER NOT NULL DEFAULT 1 CHECK (is_current IN (0, 1)),
  scope_kind             TEXT NOT NULL, -- global | repository
  repository_id          TEXT,
  atom_revision_id       TEXT NOT NULL,
  support_contract_ref   TEXT NOT NULL,
  active                 INTEGER NOT NULL CHECK (active IN (0, 1)),
  occurred_at_us         INTEGER NOT NULL,
  ingested_at_us         INTEGER NOT NULL,
  updated_seq            INTEGER NOT NULL,
  payload_json           TEXT NOT NULL
);
CREATE UNIQUE INDEX idx_core_memberships_current ON core_memberships (core_membership_id) WHERE is_current = 1;
CREATE INDEX idx_core_memberships_scope          ON core_memberships (scope_kind, repository_id) WHERE is_current = 1 AND active = 1;
CREATE INDEX idx_core_memberships_atom           ON core_memberships (atom_revision_id);

CREATE TABLE support_contracts (
  support_contract_revision_id TEXT PRIMARY KEY,
  successor_ref                TEXT NOT NULL,
  current_validation_id        TEXT,
  dependency_generation        INTEGER NOT NULL DEFAULT 0,
  validation_state             TEXT, -- valid | revalidation_pending | insufficient | invalidated
  updated_seq                  INTEGER NOT NULL,
  contract_json                TEXT NOT NULL,
  validation_json              TEXT
);
CREATE INDEX idx_support_contracts_successor ON support_contracts (successor_ref);
CREATE INDEX idx_support_contracts_action    ON support_contracts (updated_seq DESC)
  WHERE validation_state IN ('revalidation_pending', 'insufficient', 'invalidated');

-- Transactional governance audit log (replaces synthetic SourceReceipt + FS CAS ceremony for Web/CLI/Dream actions).
CREATE TABLE governance_audit_events (
  audit_id       TEXT PRIMARY KEY,
  request_id     TEXT NOT NULL UNIQUE, -- idempotency guard
  actor          TEXT NOT NULL CHECK (actor IN ('web_user', 'cli_admin', 'mcp_client', 'deep_dream', 'mechanical_forgetting', 'system')),
  action         TEXT NOT NULL,        -- accept | merge | edit_accept | reject | defer | create_atom | seed_procedure | forget | purge_repo | wake | ...
  target_kind    TEXT NOT NULL,
  target_id      TEXT NOT NULL,
  review_digest  TEXT,
  occurred_at_us INTEGER NOT NULL,
  updated_seq    INTEGER NOT NULL,
  payload_json   TEXT NOT NULL
);
CREATE INDEX idx_gov_audit_target ON governance_audit_events (target_kind, target_id, updated_seq DESC);

-- ============================================================================
-- 6. Typed Relations Graph & Recall Ledger
-- ============================================================================

CREATE TABLE relations (
  relation_kind TEXT NOT NULL,
  source_id     TEXT NOT NULL,
  target_id     TEXT NOT NULL,
  updated_seq   INTEGER NOT NULL,
  PRIMARY KEY (relation_kind, source_id, target_id)
) WITHOUT ROWID;
CREATE INDEX idx_relations_target ON relations (relation_kind, target_id, source_id);
CREATE INDEX idx_relations_source ON relations (source_id, relation_kind, target_id);

CREATE TABLE recall_triggers (
  contract_id          TEXT PRIMARY KEY,
  source_revision_id   TEXT NOT NULL,
  repository_id        TEXT,
  worktree_id          TEXT,
  task_id              TEXT,
  support_state        TEXT,
  source_watermark     INTEGER NOT NULL,
  payload_json         TEXT NOT NULL
);
CREATE INDEX idx_recall_triggers_rev ON recall_triggers (source_revision_id);

CREATE TABLE recall_needs (
  recall_need_id                 TEXT PRIMARY KEY,
  revision_id                    TEXT NOT NULL,
  session_id                     TEXT NOT NULL,
  execution_lane_id              TEXT NOT NULL,
  task_id                        TEXT NOT NULL,
  workstream_id                  TEXT NOT NULL,
  episode_revision_id            TEXT NOT NULL,
  repository_id                  TEXT,
  worktree_id                    TEXT,
  obligation_state               TEXT NOT NULL, -- active | superseded | resolved | expired | canceled
  delivery_state                 TEXT NOT NULL, -- detected | scheduled | claimed_for_boundary | emitted | host_presented | failed_pre_emit | presentation_unknown
  agent_response                 TEXT NOT NULL, -- not_retrieved | retrieval_claimed | retrieval_returned | retrieval_unknown
  active_presentation_attempt_id TEXT,
  active_retrieval_request_id    TEXT,
  updated_seq                    INTEGER NOT NULL,
  payload_json                   TEXT NOT NULL
);
CREATE INDEX idx_recall_needs_active  ON recall_needs (obligation_state, delivery_state, agent_response);
CREATE INDEX idx_recall_needs_episode ON recall_needs (episode_revision_id);

CREATE TABLE recall_ledger_events (
  event_seq          INTEGER PRIMARY KEY AUTOINCREMENT,
  recall_need_id     TEXT NOT NULL,
  event_kind         TEXT NOT NULL, -- need_recorded | presentation_attempt | retrieval_outcome
  retirement_reason  TEXT,
  occurred_at_us     INTEGER NOT NULL,
  source_seq         INTEGER NOT NULL,
  payload_json       TEXT NOT NULL
);
CREATE INDEX idx_recall_ledger_by_need ON recall_ledger_events (recall_need_id, source_seq ASC);

-- ============================================================================
-- 7. Unified Search Index (FTS5) + Pure-Go SQ8 Vector Store (Replaces C++ Zvec)
-- ============================================================================

-- Standard ROWID table so `search_fts` shares `search_docs.rowid` for O(log N) joins & updates.
CREATE TABLE search_docs (
  doc_id                 TEXT NOT NULL UNIQUE,
  row_variant            TEXT NOT NULL, -- object | evidence_surface
  candidate_id           TEXT,
  source_ref             TEXT,
  source_kind            TEXT,
  object_kind            TEXT,
  currentness            TEXT,          -- current | historical
  lifecycle              TEXT,          -- active | terminal | unknown
  epistemic              TEXT,
  authority              TEXT,
  instruction_authority  TEXT NOT NULL,
  source_role            TEXT,
  content_trust          TEXT,
  capture_completeness   TEXT,
  task_id                TEXT,
  repository_id          TEXT,
  worktree_id            TEXT,
  event_time_us          INTEGER NOT NULL DEFAULT 0,
  recorded_at_us         INTEGER NOT NULL DEFAULT 0,
  source_sequence        INTEGER NOT NULL DEFAULT 0,
  time_domain            TEXT NOT NULL DEFAULT 'none',
  retrieval_completeness TEXT NOT NULL DEFAULT 'complete',
  suppression_ref_hash   TEXT,
  text                   TEXT NOT NULL,
  updated_seq            INTEGER NOT NULL
);
CREATE INDEX idx_search_docs_candidate  ON search_docs (candidate_id);
CREATE INDEX idx_search_docs_source_ref ON search_docs (source_ref);
CREATE INDEX idx_search_docs_scope      ON search_docs (object_kind, currentness, lifecycle);
CREATE INDEX idx_search_docs_repo       ON search_docs (repository_id) WHERE repository_id IS NOT NULL;
CREATE INDEX idx_search_docs_supp       ON search_docs (suppression_ref_hash) WHERE suppression_ref_hash IS NOT NULL;

CREATE VIRTUAL TABLE search_fts USING fts5(text_fts, tokenize='unicode61');

-- Pure-Go symmetric SQ8 vectors stored atomically inside SQLite (replaces store/evertrace_search.zvec/).
-- ON DELETE CASCADE guarantees hard purge / deletion NEVER leaves orphan/ghost vectors on crash.
-- `store_meta.{vector_model, vector_dimension}` enforces same-dimension model drift even when empty.
CREATE TABLE search_vectors (
  doc_id        TEXT PRIMARY KEY REFERENCES search_docs(doc_id) ON DELETE CASCADE,
  model         TEXT NOT NULL,
  dimension     INTEGER NOT NULL CHECK (dimension > 0),
  content_hash  TEXT NOT NULL,
  object_kind   TEXT NOT NULL DEFAULT '',
  repository_id TEXT NOT NULL DEFAULT '',
  worktree_id   TEXT NOT NULL DEFAULT '',
  task_id       TEXT NOT NULL DEFAULT '',
  scale_f32     REAL NOT NULL,
  vec_sq8       BLOB NOT NULL CHECK (length(vec_sq8) = dimension),
  updated_at_us INTEGER NOT NULL
);
CREATE INDEX idx_search_vectors_repo
  ON search_vectors (repository_id, model, dimension);
CREATE INDEX idx_search_vectors_model_scope
  ON search_vectors (model, dimension, object_kind, repository_id, worktree_id, task_id);

-- ============================================================================
-- 8. Unified Vitality, Proposal Audit & Deep-Dream Negative Pairs
--    (Absorbed from legacy <data_dir>/runtime/vitality.sqlite)
-- ============================================================================

CREATE TABLE memory_vitality (
  object_kind             TEXT NOT NULL CHECK (object_kind IN ('atom', 'procedure')),
  object_id               TEXT NOT NULL,
  state                   TEXT NOT NULL CHECK (state IN ('active', 'fading', 'dormant')),
  last_strong_use_at_us   INTEGER NOT NULL DEFAULT 0,
  strong_use_count        INTEGER NOT NULL DEFAULT 0,
  last_weak_hit_at_us     INTEGER NOT NULL DEFAULT 0,
  weak_streak             INTEGER NOT NULL DEFAULT 0,
  last_corroborated_at_us INTEGER NOT NULL DEFAULT 0,
  manual_wake_at_us       INTEGER NOT NULL DEFAULT 0,
  dormant_at_us           INTEGER,
  dormant_reason          TEXT, -- idle_expired | scope_closed | probationary_idle | probationary_no_positive
  fade_multiplier_bps     INTEGER NOT NULL DEFAULT 10000 CHECK (fade_multiplier_bps BETWEEN 0 AND 10000),
  updated_at_us           INTEGER NOT NULL,
  PRIMARY KEY (object_kind, object_id)
) WITHOUT ROWID;
CREATE INDEX idx_memory_vitality_state ON memory_vitality (state, object_kind);

CREATE TABLE proposal_audits (
  proposal_id             TEXT PRIMARY KEY,
  proposal_revision_id    TEXT NOT NULL,
  deep_dream_ignore_count INTEGER NOT NULL DEFAULT 0,
  recurrence_count        INTEGER NOT NULL DEFAULT 0,
  last_recurred_at_us     INTEGER NOT NULL DEFAULT 0,
  updated_at_us           INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE deep_dream_negative_pairs (
  pair_key      TEXT PRIMARY KEY, -- v1:<scope_kind>:<min(id_a,id_b)>:<max(id_a,id_b)>
  left_id       TEXT NOT NULL,
  left_rev      TEXT NOT NULL,
  right_id      TEXT NOT NULL,
  right_rev     TEXT NOT NULL,
  updated_at_us INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX idx_negative_pairs_updated ON deep_dream_negative_pairs (updated_at_us ASC, pair_key ASC);

-- ============================================================================
-- 9. Durable Jobs Queue (Replaces journal job_state/job_lease/dirty/outbox)
-- ============================================================================

CREATE TABLE jobs (
  job_id             TEXT PRIMARY KEY,
  idempotency_key    TEXT NOT NULL,
  kind               TEXT NOT NULL,
  target_revision    TEXT NOT NULL,
  target_watermark   INTEGER NOT NULL,
  target_generation  INTEGER NOT NULL,
  algorithm_revision TEXT NOT NULL,
  model_id           TEXT,
  priority           INTEGER NOT NULL DEFAULT 0,
  state              TEXT NOT NULL CHECK (state IN ('queued', 'leased', 'succeeded', 'failed')),
  attempt            INTEGER NOT NULL DEFAULT 1,
  lease_until_us     INTEGER,
  backoff_until_us   INTEGER,
  config_hash        BLOB NOT NULL CHECK (length(config_hash) = 32),
  budget_json        TEXT NOT NULL,
  terminal_json      TEXT,
  occurred_at_us     INTEGER NOT NULL,
  updated_seq        INTEGER NOT NULL
);
-- Supports newest-first job listing (projections.rs:5184-5201): ORDER BY updated_seq DESC, job_id DESC
CREATE INDEX idx_jobs_list_order ON jobs (updated_seq DESC, job_id DESC);
-- Lower numeric priority = higher priority (maintenance.rs:5948: synthesis=0, manual dream=2, scheduled=4, backstop=10)
CREATE INDEX idx_jobs_sched      ON jobs (state, priority ASC, backoff_until_us, updated_seq ASC);
CREATE INDEX idx_jobs_kind_state ON jobs (kind, state);
-- Multiple historical/generation/replacement rows may share one idempotency_key (maintenance.rs:1477-1504, admin.rs:455)
CREATE INDEX idx_jobs_idem_gen   ON jobs (kind, idempotency_key, target_generation DESC);
-- Pruned to the 5 active Go v2 LLM job kinds (retired `phase_refinement_v1` and `procedure_review_v1`).
CREATE INDEX idx_jobs_day_budget ON jobs (occurred_at_us) WHERE kind IN (
  'semantic_synthesis_v1', 'session_episode_segmentation_v1',
  'asset_extraction_v1', 'procedure_distillation_v1', 'deep_dream_v1'
);

-- ============================================================================
-- 10. Irreversible Hard-Purge Tombstones & Retrieval Suppression Hashes
--     (Preserved across backup restores to guarantee anti-resurrection)
-- ============================================================================

CREATE TABLE object_deletions (
  target_kind                  TEXT NOT NULL CHECK (target_kind IN ('atom', 'procedure', 'core_membership')),
  target_id                    TEXT NOT NULL,
  phase                        TEXT NOT NULL CHECK (phase IN ('pending', 'purged')),
  deletion_generation          INTEGER NOT NULL UNIQUE,
  purge_job_id                 TEXT NOT NULL,
  purge_job_audit_ref          TEXT,
  semantic_kind_hash           TEXT NOT NULL,
  canonical_payload_hash       TEXT NOT NULL,
  scope_identity_hash          TEXT NOT NULL,
  source_derivation_guard_hash TEXT NOT NULL,
  exact_revision_ids_json      TEXT NOT NULL,
  recorded_at_us               INTEGER NOT NULL,
  updated_seq                  INTEGER NOT NULL,
  payload_json                 TEXT NOT NULL,
  PRIMARY KEY (target_kind, target_id)
);
CREATE INDEX idx_object_deletions_guards
  ON object_deletions (semantic_kind_hash, canonical_payload_hash, scope_identity_hash);

CREATE TABLE suppression_hashes (
  ref_hash    TEXT PRIMARY KEY,
  target_kind TEXT NOT NULL,
  target_id   TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE scope_purges (
  repository_id         TEXT PRIMARY KEY,
  repository_revision   INTEGER NOT NULL,
  stage                 TEXT NOT NULL CHECK (stage IN ('pending', 'projection_closed', 'physical_deleting', 'purged')),
  confirmation_frontier INTEGER NOT NULL,
  deletion_generation   INTEGER NOT NULL UNIQUE,
  next_ordinal          INTEGER NOT NULL DEFAULT 0,
  purge_job_id          TEXT NOT NULL,
  terminal_audit_ref    TEXT,
  recorded_at_us        INTEGER NOT NULL,
  updated_seq           INTEGER NOT NULL,
  payload_json          TEXT NOT NULL
);
