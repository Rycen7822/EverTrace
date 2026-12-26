# ADR-0002: Unified SQLite Storage, Lock Hierarchies, Backup/Restore, and Indexing

- **Status:** Accepted
- **Date:** 2026-12-26
- **Scope:** `core/config`, `storage/sqlite`, `storage/store`, `storage/vector`, `app/daemon`, `app/ops`

## Context

EverTrace stores all authoritative state, FTS5 search text, SQ8 vectors, and memory vitality in a single WAL-mode SQLite database (`evertrace.sqlite`) accessed by a serialized single writer and pooled read-only connections. Several non-obvious invariants govern schema design, lock ordering, quiesced backup/restore, hard deletion, FTS5 pre-tokenization, and SQ8 arena synchronization.

## Decisions

### 1. Single-Database Schema Invariants (`storage/store/schema.sql`)
- **No `WITHOUT ROWID` on payload tables:** Tables holding JSON/TEXT/BLOB payloads stay `ROWID` tables to avoid SQLite B-tree fan-out and 4 KiB overflow-page bloat; `WITHOUT ROWID` is reserved for compact-row tables and singleton `store_meta`. `search_docs` must remain a `ROWID` table because `search_fts` joins and syncs via `search_docs.rowid`.
- **Monotonic sequence counter:** Every write transaction allocates a monotonic signed 64-bit sequence from `store_meta.seq_counter` (no event-sourced journal replay).
- **No SQLite UDFs or hot-column zstd:** Hot columns remain plain SQLite values so standard SQL, FTS5, and immutable verification work without custom extensions.
- **Head reads and history:** Versioned entities maintain `is_current` partial unique indexes for O(1) current reads alongside historical revision queries.
- **Session source keys:** `sessions.source_key` stores `source_instance_id` when present and falls back to `session_id`.
- **Active vector metadata:** `(vector_model, vector_dimension)` is persisted in `store_meta` rather than inferred from `search_vectors` rows so same-dimension model drift is detected even when `search_vectors` is empty.
- **Job idempotency and priority:** `(kind, idempotency_key)` is intentionally non-`UNIQUE` across generations/replacements; lower numeric `priority` means higher scheduling priority; `LeaseNextJob` excludes any queued row superseded by a strictly higher `target_generation` regardless of the newer row's state.

### 2. Process-Wide Acyclic Lock Hierarchies
- **Config / Daemon / Ops / Store order (`core/config/reload.go`, `app/daemon/daemon.go`, `app/ops/service.go`):**
  ```
  MaintenanceBarrier.dispatchGate -> cfgMgr.serial -> cfgMgr.admission -> { cfgMgr.stateMu, store.writerMu, daemon.snapMu -> ops.mu }
  ```
  `PublishRuntime`, `RollbackRuntime`, `ApplyConfig`, and Applied `CommitAudit` run while holding `cfgMgr.admission.Lock()`, whereas `Status()` reads under `stateMu` without blocking on `serial`. Callers holding `store.writerMu` (inside any `WithWriteTx` callback) or `ops.mu` must never call `cfgMgr.Admit()`, `Pin()`, `Reload*()`, `WatchOnce()`, `WriteOptimistic*()`, or `RunSerialized()`; capture admitted config snapshots/hashes beforehand.
- **Store internal lock order (`storage/store/store.go`, `storage/store/lock.go`):**
  ```
  fence -> writerMu -> readerSem -> readerMu
  ```
  - `SiblingWriterLock` lives outside `data_dir` (`<parent>/<data_dir>.writer.lock`) so the exclusive `flock(2)` remains continuously held across atomic `data_dir` directory swaps during offline restore.
  - `PinnedReadLease` opens a dedicated RO connection under `fence.RLock()` without consuming a `readerSem` token, preventing reader-pool starvation during multi-step pinned search snapshots while still fencing `QuiesceForBackup`/`Compact`.
  - `WithWriteTx` poisons the writer fail-closed on external writes or uncertain commit/rollback failures.
  - `Close()` omits `wal_checkpoint(TRUNCATE)` so an external WAL reader cannot deadlock process exit, and releases `SiblingWriterLock` only after closing the writer connection.
- **SQ8 index lock order (`storage/vector/index.go`):** `loadMu -> mu`, with zero SQLite scans executed under `mu`.

### 3. Quiesced Backup & Offline Restore Anti-Resurrection Protocol
- **Backup (`storage/store/backup.go`):** `QuiesceForBackup` acquires `fence.Lock()` and `writerMu.Lock()`, closes all pooled RO connections, runs `PRAGMA wal_checkpoint(TRUNCATE)` (aborting non-fatally with `ErrBackupWALBusy` if busy), closes the writer, asserts zero `-wal`/`-shm` sidecars, stages files excluding `backups/`, `keys/`, `.staging-*`, `.*.tmp`, `*.sock`, `-wal`/`-shm` with pre/post `FileIdentity` checks, verifies the staged tree via `?immutable=1` + SHA-256 + FTS parity, then atomically renames to `backups/backup-<job_id>/` and fsyncs.
- **Restore (`storage/store/restore.go`):** `RestoreOffline` holds `SiblingWriterLock` continuously, preserves live `keys/`, merges live `CurrentLedger` (`object_deletions`, `suppression_hashes`, `scope_purges`) into the candidate DB and replays every hard forget and repository purge so forgotten/purged data and vectors never resurrect, finalizes the backup's own leased `quiesced_backup_create_v1` job to `succeeded` before requeuing other leased jobs (preventing backup re-execution on restart), downgrades `claimed_for_boundary`/`retrieval_claimed` recall needs to `*_unknown` in both SQL and `payload_json` while preserving `active_presentation_attempt_id`/`active_retrieval_request_id` and `emitted`/`host_presented` evidence, swaps `active -> rollback-<job_id>` and `candidate -> active`, and permanently preserves `rollback-<job_id>` on success.

### 4. Irreversible Hard Forget & Repository Scope Purge
- **`ForgetObject` (`storage/store/purge_object.go`):** Executes in a single write tx: writes permanent `object_deletions` tombstones, suppresses only source hashes not shared with surviving memories, cascades Global `support_contracts -> revalidation_pending` and active Global `procedures -> review_hold` before deleting `relations`, and cascades `search_vectors` via FK `ON DELETE CASCADE`.
- **`PurgeRepository` (`storage/store/purge_repo.go`):** Executes `pending -> projection_closed -> physical_deleting -> purged` atomically over the full transitive repository closure while preserving multi-repo tasks retaining any non-purged reference.

### 5. FTS5 Pre-Tokenization & SQ8 Vector Arena Synchronization
- **FTS5 (`storage/store/fts.go`):** `NormalizeIndexText` / `BuildMatchQuery` apply deterministic pre-tokenization over `unicode61`: Latin diacritic folding and lowercasing, punctuation/underscore splitting at index time, CJK runs `>= 2` indexed as bigrams+unigrams but queried as bigrams-only, underscore runs grouped as quoted phrases at query time, deduplicated up to `MaxQueryTerms = 64`.
- **SQ8 arena (`storage/vector/arena.go`, `storage/vector/index.go`):** Lazy 0 B idle RAM contiguous SoA slab of pointer-free (`noscan`) slices plus dense `uint32` scope interners to avoid GC scan overhead. Synchronized against SQLite via `(txMutationEpoch, outerTxEpoch, outerTxDoneEpoch, arenaEpoch)` and weak-pointer `connSync` so `TXN_WRITE` stays tx-local, `TXN_READ` verifies the live WAL tip before caching, and uncommitted writes, `ON DELETE CASCADE`, or stale snapshots never poison `idx.slab`.
