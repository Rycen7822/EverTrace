# ADR-0001: AGY Session Import, Workspace Drift, and Skill Frontmatter Boundaries

- **Status:** Accepted
- **Date:** 2026-12-09 (updated 2026-12-26 for Go package paths)
- **Scope:** `hosts/adapter/agy`, `hosts/importer`

## Context

Antigravity (AGY) host compatibility introduces five non-obvious internal policy boundaries across session cataloging, prospective import, workspace reconciliation, and `SKILL.md` frontmatter parsing. Documenting these as ad-hoc inline comments risks staleness and obscures ownership. This ADR captures the settled rationale.

## Decisions

### 1. `BlockedUntrusted` Split Between Fast Live-Tail Polling and Full Catalog Refresh
- **Symbols:** `hosts/importer` (`IsActiveProspectiveSession`, `ShouldQueueLiveAppend`, `CatalogService.Refresh`, `CatalogService.RefreshActive`)
- **Decision:**
  - `IsActiveProspectiveSession` **excludes** `SessionBodyStateBlockedUntrusted` so high-frequency `RefreshActive()` live-tail polling never spins on sessions belonging to untrusted repositories.
  - `ShouldQueueLiveAppend` and `CatalogService.Refresh` **include** `SessionBodyStateBlockedUntrusted` so full `Refresh()` recovers unimported appends once repository trust is restored (using durable watermark tracking rather than raw file-size diffs).

### 2. Closed Prospective-Origin Manual Suffix Import Scope
- **Symbols:** `hosts/importer` (`Admin.QueueImport`, `allowsClosedProspectiveManualQueue`)
- **Decision:** Post-closure suffix bytes may be imported after manual `QueueImport` **only** when the source is AGY with `WorkspaceResolutionRepository`, `MetadataStateIndexed`, and `SessionAccessApproved` (for example, late-confirmed AGY child conversations inside a single trusted repository).
- **Rationale:** Codex and Pi closed prospective origins represent repository/worktree discontinuities and ambiguous AGY origins lack single-repository attribution; neither may import post-closure suffix bytes even after manual `QueueImport`.

### 3. AGY Workspace Drift Retains Historical `workspace_hint` While Downgrading Scope
- **Symbols:** `hosts/importer` (`CatalogService.Refresh`, workspace reconciliation)
- **Decision:** When a same-revision AGY session with an existing `prospective_origin` drifts out of a single indexed repository/worktree, reconciliation downgrades `workspace_resolution_kind` to `Ambiguous`, clears resolved repository/worktree IDs, and closes `prospective_origin`, while preserving `old.metadata.workspace_hint`.
- **Rationale:** Retaining the original `workspace_hint` keeps the historical `prospective_origin` anchor valid for downstream trust/read checks, while the closed-origin guard prevents the preserved hint from re-upgrading the session out of `Ambiguous`.

### 4. Bounded Fail-Closed YAML 1.2 Frontmatter Subset for AGY `SKILL.md`
- **Symbol:** `hosts/adapter/agy` (`ParseSkillFrontmatter`)
- **Decision:** Parse AGY `SKILL.md` frontmatter with a zero-dependency bounded parser accepting UTF-8 (with optional BOM), opening `---` and closing `---`/`...` at column 0, plain/quoted/block scalars (`|`, `|-`, `|+`, `>`, `>-`, `>+`, explicit indent `1..=9`), nested block maps/sequences, and single-line flow collections (such as `hosts: [codex, pi]`), while failing closed (`ErrInventoryUnsupported`) on malformed YAML, tab indentation, unclosed delimiters, duplicate keys, anchors/aliases/tags, multiline or `?`-explicit-key flow collections, non-string `name`/`description` scalars (preserving YAML 1.2 string treatment for bare `inf`/`nan` while rejecting `.inf`/`.nan`/booleans/numbers), or oversized frontmatter (`> 64 KiB` / `> 512` lines / nesting `> 8` / flow depth `> 16` / NUL / invalid UTF-8).
- **Rationale:** Avoids adding a third-party YAML dependency to the security/inventory path while covering all real AGY skill manifests and failing closed on exotic syntax.

### 5. Approved AGY Sessions Without an Open `prospective_origin` Do Not Auto-Queue on Growth
- **Symbol:** `hosts/importer` (`CatalogService.Refresh`)
- **Decision:** Live file-growth auto-queueing uses `openProspective || (approved && !isAgy)`, preventing approved AGY sessions without an open `prospective_origin` (such as child or closed-origin sessions) from auto-queueing suffix imports unless explicitly requested via manual `QueueImport` under Decision 2.
