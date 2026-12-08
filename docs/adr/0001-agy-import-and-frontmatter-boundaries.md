# ADR-0001: AGY Session Import, Workspace Drift, and Skill Frontmatter Boundaries

- **Status:** Accepted
- **Date:** 2026-12-09
- **Scope:** `evertrace-agy` (`inventory::frontmatter`), `evertrace-engine` (`session_import`, `jobs::import`)

## Context

Antigravity (AGY) host compatibility introduced four non-obvious internal policy boundaries across session cataloging, prospective import, workspace reconciliation, and `SKILL.md` frontmatter parsing. Documenting these as ad-hoc inline comments risks staleness and obscures ownership. This ADR captures the settled rationale.

## Decisions

### 1. `BlockedUntrusted` Split Between Fast Live-Tail Polling and Full Catalog Refresh
- **Symbols:** `session_import::tail_probe::is_active_prospective_session`, `session_import::tail_probe::should_queue_live_append`, `session_import::admin::metadata_events_internal`
- **Decision:**
  - `is_active_prospective_session` **excludes** `SessionBodyState::BlockedUntrusted` so high-frequency `refresh_active()` live-tail polling never spins on sessions belonging to untrusted repositories (enforced by `maintenance::idle_tests::active_session_poll_detects_open_prospective_sessions_only`).
  - `should_queue_live_append` and `metadata_events_internal` **include** `SessionBodyState::BlockedUntrusted` so full `refresh()` recovers unimported appends once repository trust is restored (using durable watermark tracking rather than raw `file_size` diffs).

### 2. Closed Prospective-Origin Manual Suffix Import Scope
- **Symbol:** `jobs::import::closed_origin_manual_import_allowed`
- **Decision:** Post-closure suffix bytes may be imported after manual `QueueImport` **only** when the source is `AGY_SOURCE_FORMAT` with `WorkspaceResolutionKind::Repository`, `MetadataState::Indexed`, and `SessionAccessDecision::Approved` (for example, late-confirmed AGY child conversations inside a single trusted repository).
- **Rationale:** Codex/Pi closed prospective origins represent repository/worktree discontinuities and ambiguous AGY origins lack single-repository attribution; neither may import post-closure suffix bytes even after manual `QueueImport`.

### 3. AGY Workspace Drift Retains Historical `workspace_hint` While Downgrading Scope
- **Symbol:** `session_import::workspace::reconcile_same_revision_agy_metadata`
- **Decision:** When a same-revision AGY session with an existing `prospective_origin` drifts out of a single indexed repository/worktree, reconciliation downgrades `workspace_resolution_kind` to `Ambiguous`, clears resolved repository/worktree IDs, and closes `prospective_origin`, while preserving `old.metadata.workspace_hint`.
- **Rationale:** Retaining the original `workspace_hint` keeps the historical `prospective_origin` anchor valid for downstream trust/read checks, while the `origin.closed` guard in `apply_native_workspace_resolution` prevents the preserved hint from re-upgrading the session out of `Ambiguous`.

### 4. Bounded Fail-Closed YAML Frontmatter Subset for AGY `SKILL.md`
- **Symbol:** `evertrace_agy::inventory::authored_agy_skill_fields`
- **Decision:** Parse AGY `SKILL.md` frontmatter with a zero-dependency bounded parser accepting plain/quoted/block scalars (`|`, `|-`, `|+`, `>`, `>-`, `>+`, explicit indent `1..=9`), nested block maps/sequences, and single-line flow collections (such as `hosts: [codex, pi]`), while failing closed (`InventoryAssetError::Unsupported`) on malformed YAML, tab indentation, unclosed delimiters, anchors/aliases/tags, multiline or `?`-explicit-key flow collections, non-string `name`/`description` scalars (preserving YAML 1.2 string treatment for bare `inf`/`nan`), or oversized frontmatter (`> 64 KiB` / `> 512` lines / depth bounds).
- **Rationale:** Avoids adding a third-party YAML dependency to the core security/inventory path while covering all real AGY skill manifests and failing closed on exotic syntax.
