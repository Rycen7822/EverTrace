# ADR-0003: Host Trust, Session Ingestion, Inventory, and Recovery Boundaries

- **Status:** Accepted
- **Date:** 2026-12-26
- **Scope:** `core/security`, `edge/wire`, `edge/mcpstdio`, `hosts/repo`, `hosts/adapter/*`, `hosts/ingest`, `hosts/importer`, `hosts/recovery`

## Context

EverTrace integrates with three external hosts (AGY, Codex, Pi) over local files, hooks, and stdio MCP. Security boundaries and ingestion liveness rely on explicit fail-closed policies that are not obvious from isolated function bodies.

## Decisions

### 1. Three-Stage Read Authority & Pi Trust Split (`hosts/repo/authority.go`, `hosts/repo/trust_pi.go`)
- `ReadAuthority` evaluates workspace trust in three stages:
  1. Config policy gate (`SessionImportConfig`);
  2. Host trust with precedence `Untrusted > Trusted > Unknown`, failing closed when `AuthorityUnavailable`;
  3. Default-trust promotion of unlisted `Unknown` repositories only when Stage 1 passed and Stage 2 is available.
- **Deliberate Pi split:** `ReadPiRepositoryTrustAt` maps Pi `ExplicitNull` and `Absent` to `TrustUnknown` so general Stage 3 default-trust applies to unlisted repositories, whereas Pi capability inventory planning (`hosts/adapter/pi/inventory.go`) treats them as untrusted and skips `<cwd>/.pi/settings.json` before opening it.

### 2. Retroactive `.git` Restrictions, `source_missing`, and Worktree Lifecycle
- **Retroactive `.git` (`hosts/importer/catalog_refresh.go`, `hosts/importer/workspace.go`):** When a `NonRepository` session's workspace later gains a parent or nested `.git`, keep `WorkspaceResolutionNonRepository` and `ResolvedRepositoryID = nil` while monotonically appending matching repository IDs into `RepositoryReadRestrictions` (checked in both containment directions) so disabling/revoking/purging that repository blocks reads.
- **Reversible `source_missing` (`hosts/importer/catalog_refresh.go`):** Sets only `sessions.source_missing = true` (never deleting `source_records`, memories, or `search_docs`), and fires only when `>= 1` root is declared for that host kind and every declared root is `Ready` and open-healthy.
- **Terminal worktree transitions (`hosts/repo/identity.go`):** `LifecycleRemoved` / `LifecyclePruned` require both a complete worktree list and confirmed on-disk absence of the worktree's admin directory (`AdminPathProbes`).

### 3. Host Classification, Redaction-Before-Parse, and Inventory Fail-Closed Rules
- **Two-pass skill frontmatter redaction (`hosts/importer/inventory.go`):** `buildCapabilitySignature` runs `ParseSkillFrontmatter` first on raw bytes solely for eligibility (discarding extracted strings), then runs it again on `security.Protect`-redacted bytes to extract persisted `authored_name`/`authored_description` so secrets never leak into inventory metadata.
- **Codex message deduplication (`hosts/adapter/codex/classify.go`):** `response_item` `message` records are classified as `ObservationRoleOther` (`SurfaceEligible: true`), never `ObservationRoleMessage`, avoiding double-indexing messages already emitted via `event_msg` (`user_message`/`agent_message`).
- **Codex Agent Plugin manifests (`hosts/adapter/codex/inventory.go`):** Enabled plugins declaring `https://agent-plugins.org/schemas/...` force finite asset inventory to fail closed (`SelectionsObserved = false`).
- **Surface sanitization (`hosts/ingest/ingest.go`):** Whenever `SurfaceSanitizer` strips content (`sanitized == true`), `CommitExternalBatch` omits `protected_presentation` so stripped thinking/media/signature payloads are not duplicated into preview fields.

### 4. Ingestion Fairness, Batch Sizing, Recovery Limits, and Wire Layout
- **Importer fairness & rewrite detection (`hosts/importer/oversized.go`, `hosts/importer/worker.go`):** Active oversized scans are capped at `max(limit-1, 0)` and incomplete EOF lines park in `waiting_eof` (LRU 64) so ordinary sessions are never starved. In-place JSONL rewrites are detected in O(1) via `offset-1 == '\n'` plus 64-byte `tail_anchor` revalidation (`SourceReplaced`). AGY `SurfaceEligible` `Intent`/`Result` records are exempt from `indexed_noise_span` coalescing.
- **Ingest batch cap (`hosts/ingest/types.go`):** SQLite ingest transactions are capped at `MaxBatchRows = 200` rows/tx to keep WAL growth bounded and avoid writer contention.
- **Recovery limit clamping (`hosts/recovery/bundle.go`):** `config.Validate` permits `max_untracked_file_mib > max_untracked_total_mib` for backward-compatible config loading, while `ClampRecoveryLimits` enforces `MaxUntrackedFileBytes <= MaxUntrackedTotalBytes <= MaxBundleBytes` at runtime.
- **Out-of-band MCP host verification (`edge/mcpstdio/schema.go`) & ETRUN001 v4 compatibility (`edge/wire/snapshot.go`):** `HostLocator` argv flags are verified out-of-band by `evertraced` via `SO_PEERCRED` + `/proc/<peer_pid>/cmdline` (never sent on UDS wire). `ETRUN001` v4 preserves `RecoveryGateActive = 2` and the 22-byte `SpoolLimits` slot strictly for byte-offset alignment with deployed `evertrace_pi_extension.ts`.
