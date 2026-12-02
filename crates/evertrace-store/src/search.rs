use evertrace_domain::evidence::{
    EvidenceError, EvidenceSurface, InstructionAuthority, SourceArchiveMode, SourceInstanceId,
    SourceObservation, SourceReceipt, SourceRevision, evidence_span_hash, hex,
};
use evertrace_domain::query::is_searchable_object_kind;
use std::sync::Arc;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use crate::{StoreError, connection::StoreReadHandle};
use serde::{Deserialize, Serialize};

pub const SEARCH_TABLE: &str = "evertrace_search";
pub const SEARCH_CHECKPOINT_ID: &str = "checkpoint:evertrace_search";
pub const SEARCH_PROJECTION_GENERATION: u64 = 4;

pub(crate) fn supported_search_input_generation(generation: u64) -> bool {
    matches!(generation, 1..=SEARCH_PROJECTION_GENERATION)
}

#[derive(Clone)]
pub struct SearchIndex {
    data_dir: PathBuf,
    readers: StoreReadHandle,
}

pub struct SearchSnapshot {
    version: u64,
    frontier: u64,
    authoritative_frontier: u64,
    readers: StoreReadHandle,
    canonical_sources: Vec<SearchProjectionRow>,
    // Declared last so the read fence is released only after snapshot fields drop.
    _lease: crate::connection::StoreReadLease,
}

#[derive(Clone, Copy)]
pub enum RelationDirection {
    Adjacent,
    WithinSources,
    Incoming,
    /// A single canonical source and kind, read through its existing row-key prefix.
    Outgoing,
    AtomPredecessors,
}

#[derive(Default)]
pub struct RelationNeighbourhood {
    pub edges: Vec<crate::RelationProjectionRow>,
    /// Some declared predecessor edges were removed from the live projection.
    pub incomplete: bool,
}

#[derive(Clone, Debug)]
pub struct SearchObjectAccess {
    pub kinds: &'static [&'static str],
    /// None selects only these families for bounded discovery. Otherwise these families require a grant.
    pub revisions: Option<BTreeSet<String>>,
}

#[derive(Clone, Debug, Default)]
pub struct SearchHardFilter {
    /// Request-local canonical read grants. None preserves existing caller policy;
    /// Some(empty) admits nothing. Evidence grants name the observation source.
    pub readable_refs: Option<BTreeSet<String>>,
    pub condition_literals: Vec<String>,
    pub excluded_identifiers: Vec<String>,
    /// Current publication eligibility, separate from deletion suppression.
    pub procedure_revisions: Option<BTreeSet<String>>,
    pub method_proposal_revisions: BTreeSet<String>,
    /// A scoped lexical discovery can select one kind without changing its grants.
    pub object_kind: Option<String>,
    /// An explicit query restriction also applies when an internal selector narrows the kind.
    pub requested_object_kind: Option<String>,
    /// A state predicate resolved against the authoritative Object snapshot.
    pub state_revisions: Option<Arc<BTreeSet<String>>>,
    pub object_access: Option<SearchObjectAccess>,
    pub task_id: Option<String>,
    pub repository_id: Option<String>,
    pub worktree_id: Option<String>,
    /// Canonically resolved global Core Atom revisions for the structured normative channel only.
    pub inherited_global_constraints: BTreeSet<String>,
    pub source_kind: Option<String>,
    pub source_role: Option<String>,
    pub source_roles: BTreeSet<String>,
    pub content_trust: Option<String>,
    pub capture_completeness: Option<String>,
    pub authority: Option<String>,
    pub lifecycle: Option<String>,
    pub object_only: bool,
    pub global_only: bool,
    pub current_only: bool,
    pub suppressed_hashes: BTreeSet<String>,
    pub suppressed_refs: BTreeSet<String>,
    pub event_time_as_of: Option<i64>,
    pub event_time_interval: Option<(i64, i64)>,
}

impl SearchIndex {
    /// Standalone read-only opener: validate the real on-disk store and verify
    /// that SQLite `search_rows` + `search_fts` are present and readable.
    pub async fn open(data_dir: &Path) -> Result<Self, StoreError> {
        let readers = StoreReadHandle::open_read_only(data_dir).await?;
        Self::from_read_handle(data_dir, readers, true)
            .await
            .map(|(index, _)| index)
    }

    /// Share the writer's validated binding. Each retrieval still pins the
    /// latest frontier and validates the selected rows.
    pub async fn open_with_read_handle(
        data_dir: &Path,
        readers: StoreReadHandle,
    ) -> Result<Self, StoreError> {
        Self::open_with_checkpoint(data_dir, readers)
            .await
            .map(|(index, _)| index)
    }

    /// Return the validated opening checkpoint, without retaining a read lease.
    /// It can rule out a ready projection, but cannot authorize later reads.
    pub async fn open_with_checkpoint(
        data_dir: &Path,
        readers: StoreReadHandle,
    ) -> Result<(Self, u64), StoreError> {
        Self::from_read_handle(data_dir, readers, false).await
    }

    async fn from_read_handle(
        data_dir: &Path,
        readers: StoreReadHandle,
        standalone: bool,
    ) -> Result<(Self, u64), StoreError> {
        let lease = readers.search_lease().await?;
        let frontier = readers
            .lease_read(&lease, move |connection, cancel| {
                cancel.check()?;
                if standalone {
                    let rows = crate::sqlite_state::read_all_search_rows_ro(connection)?;
                    if !crate::sqlite_state::search_fts_present_ro(connection)? {
                        return Err(StoreError::StoreCorrupt);
                    }
                    let marker = rows
                        .iter()
                        .find(|row| row.row_variant == "checkpoint")
                        .ok_or(StoreError::StoreCorrupt)?;
                    Ok(marker.source_event_seq)
                } else {
                    let (frontier, _) = crate::sqlite_state::read_search_checkpoint_ro(connection)?;
                    Ok(frontier)
                }
            })
            .await?;
        drop(lease);
        Ok((
            Self {
                data_dir: data_dir.to_path_buf(),
                readers,
            },
            frontier,
        ))
    }

    /// Read the pinned search stamp without scanning or decoding search documents.
    pub async fn current_stamp(
        data_dir: &Path,
        readers: StoreReadHandle,
    ) -> Result<(u64, u64, u64), StoreError> {
        let index = Self {
            data_dir: data_dir.to_owned(),
            readers,
        };
        let snapshot = index.snapshot().await?;
        Ok((
            snapshot.version(),
            snapshot.frontier(),
            snapshot.authoritative_frontier(),
        ))
    }

    pub fn read_handle(&self) -> StoreReadHandle {
        self.readers.clone()
    }

    pub async fn all(&self) -> Result<Vec<SearchProjectionRow>, StoreError> {
        let snapshot = self.snapshot().await?;
        snapshot
            .readers
            .lease_read(&snapshot._lease, |connection, cancel| {
                cancel.check()?;
                crate::sqlite_state::read_all_search_rows_ro(connection)
            })
            .await
    }

    pub async fn fts(&self, query: &str) -> Result<Vec<SearchProjectionRow>, StoreError> {
        self.snapshot()
            .await?
            .fts(query, &SearchHardFilter::default(), 256)
            .await
    }

    pub async fn snapshot(&self) -> Result<SearchSnapshot, StoreError> {
        self.snapshot_validated(None).await
    }

    /// Use a frontier freshly validated by the caller's current projection.
    ///
    /// The post-pin journal read remains authoritative. A mismatch falls back
    /// to the ordinary bounded before/pin/after validation rather than trusting
    /// the supplied value as a cache.
    pub async fn snapshot_after_validated_frontier(
        &self,
        validated_frontier: u64,
    ) -> Result<SearchSnapshot, StoreError> {
        self.snapshot_validated(Some(validated_frontier)).await
    }

    async fn snapshot_validated(
        &self,
        validated_frontier: Option<u64>,
    ) -> Result<SearchSnapshot, StoreError> {
        for attempt in 0..2 {
            // The snapshot holds the maintenance read fence. SQL reads take a
            // permit only for their actual blocking lifetime.
            let lease = self.readers.search_lease().await?;
            let before = self.authoritative_frontier(&lease).await?;
            let (version, frontier) = self.pinned_snapshot(&lease).await?;
            let after = self.authoritative_frontier(&lease).await?;
            if before == after || after == validated_frontier.unwrap_or(u64::MAX) || attempt == 1 {
                if frontier > after {
                    return Err(StoreError::StoreCorrupt);
                }
                return Ok(SearchSnapshot {
                    version,
                    frontier,
                    authoritative_frontier: after,
                    readers: self.readers.clone(),
                    canonical_sources: Vec::new(),
                    _lease: lease,
                });
            }
        }
        unreachable!("bounded snapshot loop always returns")
    }

    async fn pinned_snapshot(
        &self,
        lease: &crate::connection::StoreReadLease,
    ) -> Result<(u64, u64), StoreError> {
        evertrace_capture::ConfinedRoot::open_owned_private(&crate::connection::native_root(
            &self.data_dir,
        ))
        .map_err(|_| StoreError::StoreCorrupt)?;
        let frontier = self
            .readers
            .lease_read(lease, |connection, cancel| {
                cancel.check()?;
                let (frontier, _) = crate::sqlite_state::read_search_checkpoint_ro(connection)?;
                Ok(frontier)
            })
            .await?;
        let version = self
            .readers
            .writer_search_epoch(lease)?
            .unwrap_or(frontier.max(1));
        Ok((version, frontier))
    }

    async fn authoritative_frontier(
        &self,
        lease: &crate::connection::StoreReadLease,
    ) -> Result<u64, StoreError> {
        evertrace_capture::ConfinedRoot::open_owned_private(&crate::connection::native_root(
            &self.data_dir,
        ))
        .map_err(|_| StoreError::StoreCorrupt)?;
        self.readers
            .lease_read(lease, |connection, _| {
                crate::sqlite_state::read_persisted_frontier(connection)
            })
            .await
    }
}

impl SearchSnapshot {
    pub const fn version(&self) -> u64 {
        self.version
    }

    pub async fn is_current(&self) -> Result<bool, StoreError> {
        let frontier = self.frontier;
        self.readers
            .lease_read(&self._lease, move |connection, _| {
                Ok(crate::sqlite_state::read_persisted_frontier(connection)? == frontier)
            })
            .await
    }

    pub async fn adjacent_relations(
        &self,
        sources: &[String],
        kinds: &[String],
        direction: RelationDirection,
        limit: usize,
    ) -> Result<Option<RelationNeighbourhood>, StoreError> {
        if sources.len() > 64
            || kinds.len() > 32
            || !(1..=65).contains(&limit)
            || (matches!(direction, RelationDirection::AtomPredecessors)
                && kinds != ["atom_supersedes"])
            || (matches!(direction, RelationDirection::Incoming) && kinds.len() != 1)
            || (matches!(direction, RelationDirection::Outgoing)
                && (kinds.len() != 1 || sources.len() != 1))
            || kinds
                .iter()
                .any(|kind| !crate::relations::is_persisted_relation_kind(kind))
        {
            return Err(StoreError::InvalidInput);
        }
        if sources.is_empty() || kinds.is_empty() {
            return Ok(Some(RelationNeighbourhood::default()));
        }
        let frontier = self.frontier;
        let (sources, kinds) = (sources.to_vec(), kinds.to_vec());
        self.readers
            .lease_read(&self._lease, move |connection, cancel| {
                cancel.check()?;
                crate::sqlite_state::read_relation_neighbours(
                    connection, frontier, &sources, &kinds, direction, limit, None,
                )
            })
            .await
    }

    /// Nominate current Run references through their frozen Snapshot, not through the Attempt's display scope.
    pub async fn worktree_attempt_runs(
        &self,
        scope: (
            evertrace_domain::ids::AttemptId,
            evertrace_domain::ids::WorkstreamId,
            evertrace_domain::ids::WorktreeId,
        ),
        limit: usize,
    ) -> Result<Option<Vec<String>>, StoreError> {
        if !(1..=32).contains(&limit) || self.frontier != self.authoritative_frontier {
            return Err(StoreError::InvalidInput);
        }
        let frontier = self.frontier;
        self.readers
            .lease_read(&self._lease, move |connection, cancel| {
                cancel.check()?;
                crate::sqlite_state::read_worktree_attempt_runs(connection, frontier, scope, limit)
            })
            .await
    }

    /// Current normative metadata for only the named Task and Worktree. No lexical channel is used.
    pub async fn scoped_rule_rows(
        &self,
        task: Option<evertrace_domain::ids::TaskId>,
        worktree: Option<evertrace_domain::ids::WorktreeId>,
        limit: usize,
    ) -> Result<Vec<SearchProjectionRow>, StoreError> {
        if !(1..=33).contains(&limit) || self.frontier != self.authoritative_frontier {
            return Err(StoreError::InvalidInput);
        }
        if task.is_none() && worktree.is_none() {
            return Ok(Vec::new());
        }
        let scope = SearchHardFilter {
            task_id: task.map(|id| id.to_string()),
            worktree_id: worktree.map(|id| id.to_string()),
            object_only: true,
            current_only: true,
            object_kind: Some("atom_revision".into()),
            lifecycle: Some("active".into()),
            ..Default::default()
        };
        let predicate = append_filter(
            filter_sql(&scope),
            "epistemic = 'not_applicable' AND (authority = 'user_explicit' OR authority = 'project_policy')".into(),
        );
        self.query_rows(predicate, limit, None).await
    }

    /// Exact compiled Core for the resolved repository and global scope, at this search pin.
    pub async fn core_projections(
        &self,
        repository: Option<evertrace_domain::ids::RepositoryId>,
    ) -> Result<Option<Vec<evertrace_domain::semantic::L3CoreProjection>>, StoreError> {
        use evertrace_domain::semantic::CoreScopeIdentity;

        if self.frontier != self.authoritative_frontier {
            return Ok(None);
        }
        let frontier = self.frontier;
        self.readers
            .lease_read(&self._lease, move |connection, cancel| {
                use crate::sqlite_state::{
                    read_object_checkpoint, read_object_row, read_persisted_frontier,
                };
                let _transaction = connection
                    .unchecked_transaction()
                    .map_err(|_| StoreError::Io)?;
                if read_persisted_frontier(connection)? != frontier
                    || read_object_checkpoint(connection)?
                        .is_none_or(|(current, _)| current != frontier)
                {
                    return Ok(None);
                }
                let mut projections = Vec::new();
                let scopes = repository
                    .map(CoreScopeIdentity::Repository)
                    .into_iter()
                    .chain([CoreScopeIdentity::Global]);
                for scope in scopes {
                    cancel.check()?;
                    let id = scope
                        .projection_id()
                        .map_err(|_| StoreError::StoreCorrupt)?;
                    if let Some(row) =
                        read_object_row(connection, &format!("projection:core:{id}"))?
                    {
                        let projection = crate::projections::l3_core_projection(&row)?
                            .ok_or(StoreError::StoreCorrupt)?;
                        if projection.core_projection_id != id
                            || projection.scope_identity != scope
                            || projection.source_watermark > frontier
                        {
                            return Err(StoreError::StoreCorrupt);
                        }
                        projections.push(projection);
                    }
                }
                Ok(Some(projections))
            })
            .await
    }

    /// Trim the nominated Core set to current indexed Atom revisions before candidate accounting.
    /// This is a locator only; the caller still verifies membership, source access and applicability.
    pub async fn current_core_atoms(
        &self,
        nominated: BTreeSet<String>,
        limit: usize,
    ) -> Result<Vec<String>, StoreError> {
        if nominated.is_empty() {
            return Ok(Vec::new());
        }
        if self.frontier != self.authoritative_frontier || limit == 0 {
            return Err(StoreError::InvalidInput);
        }
        let filter = SearchHardFilter {
            readable_refs: Some(nominated),
            object_kind: Some("atom_revision".into()),
            object_only: true,
            current_only: true,
            lifecycle: Some("active".into()),
            ..Default::default()
        };
        self.query_rows(filter_sql(&filter), limit, None)
            .await?
            .into_iter()
            .map(|row| row.candidate_id.ok_or(StoreError::StoreCorrupt))
            .collect()
    }

    /// All structurally stronger, same-key current candidates, or no bounded proof.
    /// The caller still owns source authorization and applicability.
    pub async fn stronger_rule_peers(
        &self,
        scope: (Option<String>, Option<String>, Option<String>),
        keys: &BTreeMap<evertrace_domain::semantic::NormativeKey, (u8, u8)>,
    ) -> Result<
        Option<
            Vec<(
                SearchProjectionRow,
                evertrace_domain::semantic::NormativeKey,
            )>,
        >,
        StoreError,
    > {
        if keys.is_empty() || keys.len() > 3 || self.frontier != self.authoritative_frontier {
            return Ok(None);
        }
        let frontier = self.frontier;
        let keys = keys.clone();
        let Some(mut peers) = self
            .readers
            .lease_read(&self._lease, move |connection, cancel| {
                crate::sqlite_state::read_stronger_rule_peers(
                    connection,
                    frontier,
                    &scope,
                    &keys,
                    || cancel.check(),
                )
            })
            .await?
        else {
            return Ok(None);
        };
        let ids = peers.keys().cloned().collect::<Vec<_>>();
        let filter = SearchHardFilter {
            object_only: true,
            current_only: true,
            object_kind: Some("atom_revision".into()),
            lifecycle: Some("active".into()),
            ..Default::default()
        };
        self.structured(&ids, &filter, ids.len() + 1)
            .await?
            .into_iter()
            .map(|row| {
                let id = row
                    .candidate_id
                    .as_deref()
                    .ok_or(StoreError::StoreCorrupt)?;
                let key = peers.remove(id).ok_or(StoreError::StoreCorrupt)?;
                Ok((row, key))
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Some)
    }

    /// Point-read only descriptors for the already nominated source revisions.
    pub async fn source_revision_rows(
        &self,
        revisions: &BTreeSet<(SourceInstanceId, SourceRevision)>,
    ) -> Result<Option<Vec<crate::ObjectRow>>, StoreError> {
        if revisions.len() > 3 {
            return Err(StoreError::InvalidInput);
        }
        let keys = revisions
            .iter()
            .map(|(instance, revision)| {
                let key = crate::projections::source_revision_key(instance, revision);
                format!("object:evidence:source_revision:{key}")
            })
            .collect::<Vec<_>>();
        let frontier = self.frontier;
        self.readers
            .lease_read(&self._lease, move |connection, cancel| {
                use crate::sqlite_state::{
                    read_object_checkpoint, read_object_row, read_persisted_frontier,
                };
                let _transaction = connection
                    .unchecked_transaction()
                    .map_err(|_| StoreError::Io)?;
                if read_persisted_frontier(connection)? != frontier
                    || read_object_checkpoint(connection)?
                        .is_none_or(|(current, _)| current != frontier)
                {
                    return Ok(None);
                }
                let mut rows = Vec::new();
                for key in keys {
                    cancel.check()?;
                    if let Some(row) = read_object_row(connection, &key)? {
                        if row.source_event_seq > frontier {
                            return Err(StoreError::StoreCorrupt);
                        }
                        rows.push(row);
                    }
                }
                Ok(Some(rows))
            })
            .await
    }

    pub const fn frontier(&self) -> u64 {
        self.frontier
    }

    pub const fn authoritative_frontier(&self) -> u64 {
        self.authoritative_frontier
    }

    /// Request-local canonical sources are not an FTS projection or an access grant.
    pub fn with_canonical_sources(
        mut self,
        frontier: u64,
        rows: Vec<SearchProjectionRow>,
    ) -> Result<Self, StoreError> {
        if frontier != self.frontier || frontier != self.authoritative_frontier {
            return Err(StoreError::InvalidInput);
        }
        ensure_unique_row_ids(&rows)?;
        for row in &rows {
            row.validate_canonical_source()?;
            if row.source_event_seq > frontier {
                return Err(StoreError::StoreCorrupt);
            }
        }
        self.canonical_sources = rows;
        Ok(self)
    }

    pub async fn structured(
        &self,
        identifiers: &[String],
        filter: &SearchHardFilter,
        limit: usize,
    ) -> Result<Vec<SearchProjectionRow>, StoreError> {
        self.structured_with_sources(identifiers, filter, limit, &[])
            .await
    }

    /// Supplemental canonical endpoints belong to this exact lookup, not to the FTS index.
    pub async fn structured_with_sources(
        &self,
        identifiers: &[String],
        filter: &SearchHardFilter,
        limit: usize,
        supplemental: &[SearchProjectionRow],
    ) -> Result<Vec<SearchProjectionRow>, StoreError> {
        if identifiers.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        for row in supplemental {
            row.validate_canonical_source()?;
            if row.source_event_seq > self.frontier || self.frontier != self.authoritative_frontier
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        // Historical objects retain their owner ID for provenance, not for exact binding.
        // Flat alternatives keep parser stack use bounded; AND binds before OR.
        let exact = identifiers
            .iter()
            .flat_map(|value| {
                let value = sql_literal(value);
                [
                    format!("candidate_id = {value}"),
                    format!("source_ref = {value} AND row_variant = 'evidence_surface'"),
                    format!("source_ref = {value} AND currentness = 'current'"),
                ]
            })
            .collect::<Vec<_>>()
            .join(" OR ");
        let predicate = append_filter(filter_sql(filter), exact);
        let indexed = self.query_rows(predicate.clone(), limit, None).await?;
        if self.canonical_sources.is_empty() && supplemental.is_empty() {
            return Ok(indexed);
        }
        let predicate = predicate.ok_or(StoreError::InvalidInput)?;
        let sources = self
            .canonical_sources
            .iter()
            .chain(supplemental)
            .map(|row| (&row.row_id, row))
            .collect::<std::collections::BTreeMap<_, _>>()
            .into_values()
            .collect::<Vec<_>>();
        let json = serde_json::to_string(&sources).map_err(|_| StoreError::Serialization)?;
        let columns = SEARCH_COLUMNS
            .iter()
            .map(|column| format!("json_extract(value, '$.{column}') AS {column}"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "WITH sources AS (SELECT value AS payload, {columns} FROM json_each(?1)) \
             SELECT payload FROM sources WHERE {predicate} ORDER BY row_id LIMIT ?2"
        );
        let limit_sql = i64::try_from(limit).map_err(|_| StoreError::InvalidInput)?;
        let canonical = self
            .readers
            .lease_read(&self._lease, move |connection, cancel| {
                cancel.check()?;
                let mut statement = connection
                    .prepare(&sql)
                    .map_err(|_| StoreError::StoreCorrupt)?;
                let mut cursor = statement
                    .query(rusqlite::params![json, limit_sql])
                    .map_err(|_| StoreError::StoreCorrupt)?;
                let mut rows = Vec::new();
                while let Some(row) = cursor.next().map_err(|_| StoreError::StoreCorrupt)? {
                    cancel.check()?;
                    let payload: String = row.get(0).map_err(|_| StoreError::StoreCorrupt)?;
                    let source: SearchProjectionRow =
                        serde_json::from_str(&payload).map_err(|_| StoreError::StoreCorrupt)?;
                    source.validate_canonical_source()?;
                    rows.push(source);
                }
                Ok(rows)
            })
            .await?;
        let rows = indexed
            .into_iter()
            .chain(canonical)
            .map(|row| (row.row_id.clone(), row))
            .collect::<std::collections::BTreeMap<_, _>>();
        Ok(rows.into_values().take(limit).collect())
    }

    /// Fetch at most two exact literal witnesses after hard filters: one to fill
    /// a gap and a second to disprove uniqueness. FTS tokenization cannot prove either.
    pub async fn literal_witnesses(
        &self,
        literal: &str,
        mut filter: SearchHardFilter,
        limit: usize,
    ) -> Result<Vec<SearchProjectionRow>, StoreError> {
        if literal.is_empty() || !(1..=2).contains(&limit) {
            return Err(StoreError::InvalidInput);
        }
        filter.condition_literals.push(literal.to_owned());
        self.query_rows(filter_sql(&filter), limit, None).await
    }

    pub async fn fts(
        &self,
        query: &str,
        filter: &SearchHardFilter,
        limit: usize,
    ) -> Result<Vec<SearchProjectionRow>, StoreError> {
        if query.is_empty() {
            return Err(StoreError::InvalidInput);
        }
        if limit == 0 {
            return Ok(Vec::new());
        }
        self.query_rows(filter_sql(filter), limit, Some(query))
            .await
    }

    /// The passive MCP read has no Work anchor: its typed, session-bound
    /// candidate window must constrain FTS before LIMIT, never search globally.
    pub async fn fts_selected(
        &self,
        query: &str,
        identifiers: &[String],
        limit: usize,
    ) -> Result<Vec<SearchProjectionRow>, StoreError> {
        if identifiers.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        if query.is_empty() || identifiers.len() > 32 || limit > 32 {
            return Err(StoreError::InvalidInput);
        }
        let selected = format!(
            "candidate_id IN ({})",
            identifiers
                .iter()
                .map(|id| sql_literal(id))
                .collect::<Vec<_>>()
                .join(", ")
        );
        let filter = append_filter(
            filter_sql(&SearchHardFilter {
                object_only: true,
                current_only: true,
                ..Default::default()
            }),
            selected,
        );
        self.query_rows(filter, limit, Some(query)).await
    }

    async fn query_rows(
        &self,
        filter: Option<String>,
        limit: usize,
        fts: Option<&str>,
    ) -> Result<Vec<SearchProjectionRow>, StoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let frontier = self.frontier;
        if let Some(query) = fts {
            let Some(match_expr) = crate::fts::build_match_query(query) else {
                return Ok(Vec::new());
            };
            return self
                .readers
                .lease_read(&self._lease, move |connection, cancel| {
                    crate::sqlite_state::query_search_fts_ro(
                        connection,
                        frontier,
                        &match_expr,
                        filter.as_deref(),
                        limit,
                        cancel,
                    )
                })
                .await;
        }
        self.readers
            .lease_read(&self._lease, move |connection, cancel| {
                crate::sqlite_state::query_search_scalar_ro(
                    connection,
                    frontier,
                    filter.as_deref(),
                    limit,
                    cancel,
                )
            })
            .await
    }
}

const SEARCH_COLUMNS: [&str; 26] = [
    "row_id",
    "row_variant",
    "candidate_id",
    "source_ref",
    "source_kind",
    "text",
    "source_role",
    "content_trust",
    "capture_completeness",
    "instruction_authority",
    "object_kind",
    "currentness",
    "lifecycle",
    "epistemic",
    "authority",
    "task_id",
    "repository_id",
    "worktree_id",
    "event_time_us",
    "recorded_at_us",
    "source_sequence",
    "time_domain",
    "retrieval_completeness",
    "suppression_ref_hash",
    "source_event_seq",
    "projection_generation",
];

fn ensure_unique_row_ids(rows: &[SearchProjectionRow]) -> Result<(), StoreError> {
    let mut ids = rows
        .iter()
        .map(|row| row.row_id.as_str())
        .collect::<Vec<_>>();
    ids.sort_unstable();
    if ids.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(())
}

fn filter_sql(filter: &SearchHardFilter) -> Option<String> {
    let contains = |value: &str| {
        let literal = sql_literal(value);
        format!("(instr(text, {literal}) > 0)")
    };
    let mut clauses = vec!["row_variant != 'checkpoint'".to_owned()];
    if let Some(refs) = &filter.readable_refs {
        if refs.is_empty() {
            clauses.push("FALSE".into());
        } else {
            let values = refs
                .iter()
                .map(|value| sql_literal(value))
                .collect::<Vec<_>>()
                .join(", ");
            if filter.object_only {
                clauses.push(format!("candidate_id IN ({values})"));
            } else if filter.source_kind.as_deref() == Some("evidence_surface") {
                // A span borrows its observation grant, not a grant for a separate object.
                clauses.push(format!(
                    "row_variant = 'evidence_surface' AND source_ref IN ({values})"
                ));
            } else {
                clauses.push(format!("(candidate_id IN ({values}) OR row_variant = 'evidence_surface' AND source_ref IN ({values}))"));
            }
        }
    }
    if let Some(revisions) = &filter.state_revisions {
        clauses.push(if revisions.is_empty() {
            "FALSE".into()
        } else {
            let values = revisions
                .iter()
                .map(|id| sql_literal(id))
                .collect::<Vec<_>>();
            format!("candidate_id IN ({})", values.join(", "))
        });
    }
    for literal in &filter.condition_literals {
        // Match the native post-read substring check without interpreting the
        // typed literal as a wildcard or query expression.
        clauses.push(contains(literal));
    }
    if !filter.excluded_identifiers.is_empty() {
        let values = filter
            .excluded_identifiers
            .iter()
            .map(|value| sql_literal(value))
            .collect::<Vec<_>>()
            .join(", ");
        clauses.push(format!(
            "(candidate_id NOT IN ({values}) AND source_ref NOT IN ({values}))"
        ));
        for value in &filter.excluded_identifiers {
            clauses.push(format!("NOT {}", contains(value)));
        }
    }
    let methods = if filter.method_proposal_revisions.is_empty() {
        "FALSE".into()
    } else {
        format!(
            "candidate_id IN ({})",
            filter
                .method_proposal_revisions
                .iter()
                .map(|value| sql_literal(value))
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    clauses.push(format!(
        "(object_kind IS NULL OR object_kind != 'revision_proposal_revision' OR {methods})"
    ));
    if let Some(revisions) = &filter.procedure_revisions {
        let allowed = if revisions.is_empty() {
            "FALSE".into()
        } else {
            format!(
                "candidate_id IN ({})",
                revisions
                    .iter()
                    .map(|value| sql_literal(value))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        clauses.push(format!(
            "(object_kind IS NULL OR object_kind != 'procedure_revision' OR {allowed})"
        ));
    }
    for kind in [
        filter.object_kind.as_ref(),
        filter.requested_object_kind.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        clauses.push(format!("object_kind = {}", sql_literal(kind)));
    }
    if let Some(access) = &filter.object_access {
        let kinds = access
            .kinds
            .iter()
            .map(|kind| sql_literal(kind))
            .collect::<Vec<_>>()
            .join(", ");
        clauses.push(match &access.revisions {
            None => format!("object_kind IN ({kinds})"),
            Some(revisions) => {
                let unrelated = format!("object_kind IS NULL OR object_kind NOT IN ({kinds})");
                if revisions.is_empty() {
                    format!("({unrelated})")
                } else {
                    let ids = revisions
                        .iter()
                        .map(|id| sql_literal(id))
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("({unrelated} OR candidate_id IN ({ids}))")
                }
            }
        });
    }
    if filter.global_only {
        clauses.push("task_id IS NULL AND repository_id IS NULL AND worktree_id IS NULL".into());
    }
    if filter.object_only {
        clauses.push("row_variant = 'object'".into());
    }
    if filter.current_only {
        clauses.push("currentness = 'current'".into());
    }
    let mut scope = [
        ("task_id", filter.task_id.as_ref()),
        ("repository_id", filter.repository_id.as_ref()),
        ("worktree_id", filter.worktree_id.as_ref()),
    ]
    .into_iter()
    .filter_map(|(column, value)| value.map(|value| format!("{column} = {}", sql_literal(value))))
    .collect::<Vec<_>>();
    if !scope.is_empty() {
        if !filter.inherited_global_constraints.is_empty() {
            let refs = filter
                .inherited_global_constraints
                .iter()
                .map(|id| sql_literal(id))
                .collect::<Vec<_>>()
                .join(", ");
            scope.push(format!(
                "object_kind = 'atom_revision' AND currentness = 'current' AND task_id IS NULL \
                 AND repository_id IS NULL AND worktree_id IS NULL AND candidate_id IN ({refs})"
            ));
        }
        clauses.push(format!("({})", scope.join(" OR ")));
    }
    for (column, value) in [
        ("source_kind", filter.source_kind.as_ref()),
        ("source_role", filter.source_role.as_ref()),
        ("content_trust", filter.content_trust.as_ref()),
        ("capture_completeness", filter.capture_completeness.as_ref()),
        ("authority", filter.authority.as_ref()),
        ("lifecycle", filter.lifecycle.as_ref()),
    ] {
        if let Some(value) = value {
            clauses.push(format!("{column} = {}", sql_literal(value)));
        }
    }
    if !filter.source_roles.is_empty() {
        let values = filter
            .source_roles
            .iter()
            .map(|value| sql_literal(value))
            .collect::<Vec<_>>()
            .join(", ");
        clauses.push(format!("source_role IN ({values})"));
    }
    if !filter.suppressed_hashes.is_empty() {
        let values = filter
            .suppressed_hashes
            .iter()
            .map(|value| sql_literal(value))
            .collect::<Vec<_>>()
            .join(", ");
        clauses.push(format!(
            "(suppression_ref_hash IS NULL OR suppression_ref_hash NOT IN ({values}))"
        ));
    }
    if !filter.suppressed_refs.is_empty() {
        let values = filter
            .suppressed_refs
            .iter()
            .map(|value| sql_literal(value))
            .collect::<Vec<_>>()
            .join(", ");
        clauses.push(format!(
            "candidate_id NOT IN ({values}) AND source_ref NOT IN ({values})"
        ));
    }
    if let Some(at_us) = filter.event_time_as_of {
        clauses.push(format!(
            "time_domain = 'event_time' AND event_time_us <= {at_us}"
        ));
    }
    if let Some((start_us, end_us)) = filter.event_time_interval {
        clauses.push(format!(
            "time_domain = 'event_time' AND event_time_us >= {start_us} AND event_time_us < {end_us}"
        ));
    }
    Some(clauses.join(" AND "))
}

// The hard filter is already a conjunction of complete predicates. Wrapping it
// would add a parser recursion level to every predicate without changing precedence.
fn append_filter(hard: Option<String>, selector: String) -> Option<String> {
    Some(match hard {
        Some(hard) => format!("{hard} AND ({selector})"),
        None => selector,
    })
}

fn sql_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SearchProjectionRow {
    pub row_id: String,
    pub row_variant: String,
    pub candidate_id: Option<String>,
    pub source_ref: Option<String>,
    pub source_kind: Option<String>,
    pub text: String,
    pub source_role: Option<String>,
    pub content_trust: Option<String>,
    pub capture_completeness: Option<String>,
    pub instruction_authority: String,
    pub object_kind: Option<String>,
    pub currentness: Option<String>,
    pub lifecycle: Option<String>,
    pub epistemic: Option<String>,
    pub authority: Option<String>,
    pub task_id: Option<String>,
    pub repository_id: Option<String>,
    pub worktree_id: Option<String>,
    pub event_time_us: i64,
    pub recorded_at_us: i64,
    pub source_sequence: u64,
    pub time_domain: String,
    pub retrieval_completeness: String,
    pub suppression_ref_hash: Option<String>,
    pub source_event_seq: u64,
    pub projection_generation: u64,
}

impl SearchProjectionRow {
    pub fn matches_reference(&self, reference: &str) -> bool {
        self.candidate_id.as_deref() == Some(reference)
            || (self.source_ref.as_deref() == Some(reference)
                && (self.row_variant == "evidence_surface"
                    || self.currentness.as_deref() == Some("current")))
    }

    pub fn checkpoint(frontier: u64) -> Self {
        Self {
            row_id: SEARCH_CHECKPOINT_ID.into(),
            row_variant: "checkpoint".into(),
            candidate_id: None,
            source_ref: None,
            source_kind: None,
            text: String::new(),
            source_role: None,
            content_trust: None,
            capture_completeness: None,
            instruction_authority: "none".into(),
            object_kind: None,
            currentness: None,
            lifecycle: None,
            epistemic: None,
            authority: None,
            task_id: None,
            repository_id: None,
            worktree_id: None,
            event_time_us: 0,
            recorded_at_us: 0,
            source_sequence: 0,
            time_domain: "none".into(),
            retrieval_completeness: "complete".into(),
            suppression_ref_hash: None,
            source_event_seq: frontier,
            projection_generation: SEARCH_PROJECTION_GENERATION,
        }
    }

    pub fn validate(&self) -> Result<(), StoreError> {
        self.validate_kind(false, SEARCH_PROJECTION_GENERATION)
    }

    pub(crate) fn validate_at_generation(&self, generation: u64) -> Result<(), StoreError> {
        self.validate_kind(false, generation)
    }

    fn validate_canonical_source(&self) -> Result<(), StoreError> {
        if self.row_variant != "object"
            || !matches!(
                self.object_kind.as_deref(),
                Some(
                    "work_episode"
                        | "work_binding"
                        | "operation"
                        | "scope_effect"
                        | "worktree_transition"
                        | "worktree_snapshot"
                        | "attempt"
                        | "experiment_run"
                        | "result_evidence"
                        | "global_support_contract"
                        | "procedure_revision"
                        | "procedure_usage_revision"
                        | "procedure_negative_evidence"
                )
            )
            || matches!(
                self.object_kind.as_deref(),
                Some("attempt" | "procedure_revision")
            ) && self.worktree_id.is_none()
        {
            return Err(StoreError::StoreCorrupt);
        }
        self.validate_kind(true, SEARCH_PROJECTION_GENERATION)
    }

    fn validate_kind(&self, canonical: bool, generation: u64) -> Result<(), StoreError> {
        if self.row_id.is_empty()
            || self.projection_generation != generation
            || self.instruction_authority != "none"
            || self.event_time_us < 0
            || self.recorded_at_us < 0
            || !matches!(
                self.time_domain.as_str(),
                "none" | "event_time" | "source_sequence"
            )
            || !matches!(self.retrieval_completeness.as_str(), "complete" | "partial")
        {
            return Err(StoreError::StoreCorrupt);
        }
        if self.row_id == SEARCH_CHECKPOINT_ID {
            if self.candidate_id.is_some()
                || self.source_ref.is_some()
                || self.source_kind.is_some()
                || !self.text.is_empty()
                || self.source_role.is_some()
                || self.content_trust.is_some()
                || self.capture_completeness.is_some()
                || self.object_kind.is_some()
                || self.currentness.is_some()
                || self.lifecycle.is_some()
                || self.epistemic.is_some()
                || self.authority.is_some()
                || self.task_id.is_some()
                || self.repository_id.is_some()
                || self.worktree_id.is_some()
                || self.suppression_ref_hash.is_some()
                || self.row_variant != "checkpoint"
                || self.event_time_us != 0
                || self.recorded_at_us != 0
                || self.source_sequence != 0
                || self.time_domain != "none"
                || self.retrieval_completeness != "complete"
            {
                return Err(StoreError::StoreCorrupt);
            }
        } else if self.candidate_id.as_deref().is_none_or(str::is_empty)
            || self.source_ref.as_deref().is_none_or(str::is_empty)
            || self.source_kind.as_deref().is_none_or(str::is_empty)
            || self.text.is_empty()
            || self.text.len() > 16 * 1024
        {
            return Err(StoreError::StoreCorrupt);
        } else if self.row_variant == "object" {
            if self.source_kind.as_deref() != Some("object_projection")
                || self.object_kind.as_deref().is_none_or(str::is_empty)
                || !(self
                    .object_kind
                    .as_deref()
                    .is_some_and(is_searchable_object_kind)
                    || canonical
                        && matches!(
                            self.object_kind.as_deref(),
                            Some(
                                "work_binding"
                                    | "worktree_transition"
                                    | "worktree_snapshot"
                                    | "procedure_usage_revision"
                                    | "procedure_negative_evidence"
                            )
                        ))
                || (self.object_kind.as_deref() == Some("work_episode")
                    && !canonical
                    && (generation < 2 || self.lifecycle.as_deref() != Some("terminal")))
                || (matches!(
                    self.object_kind.as_deref(),
                    Some("operation" | "scope_effect")
                ) && generation < 3)
                || !matches!(self.currentness.as_deref(), Some("current" | "historical"))
                || !matches!(
                    self.lifecycle.as_deref(),
                    Some("active" | "terminal" | "unknown")
                )
                || !self.row_id.starts_with("search:object:")
                || self
                    .candidate_id
                    .as_deref()
                    .is_none_or(|value| !valid_entity_ref(value))
                || self
                    .source_ref
                    .as_deref()
                    .is_none_or(|value| !valid_entity_ref(value))
                || !valid_physical_reference(self)
                || self.source_role.is_some()
                || self.content_trust.is_some()
                || self.capture_completeness.is_some()
                || self.suppression_ref_hash.is_some()
                || !valid_object_metadata(self)
            {
                return Err(StoreError::StoreCorrupt);
            }
        } else if self.row_variant == "evidence_surface" {
            let source_ref = self.source_ref.as_deref().unwrap_or_default();
            let candidate = self.candidate_id.as_deref().unwrap_or_default();
            let (source, _, span_hash) =
                EvidenceSurface::parse_candidate_ref(candidate).ok_or(StoreError::StoreCorrupt)?;
            if self.source_kind.as_deref() != Some("evidence_surface")
                || source.to_string() != source_ref
                || self.row_id != format!("search:evidence:{source_ref}:{}", span_hash)
                || !valid_source_role(self.source_role.as_deref())
                || !matches!(
                    self.content_trust.as_deref(),
                    Some(
                        "user_statement"
                            | "observed"
                            | "agent_claim"
                            | "imported_claim"
                            | "untrusted_source_content"
                    )
                )
                || !valid_capture_completeness(self.capture_completeness.as_deref())
                || self
                    .suppression_ref_hash
                    .as_deref()
                    .is_none_or(|value| !is_hex_64(value))
                || self.object_kind.is_some()
                || self.currentness.is_some()
                || self.lifecycle.is_some()
                || self.epistemic.is_some()
                || self.authority.is_some()
            {
                return Err(StoreError::StoreCorrupt);
            }
        } else {
            return Err(StoreError::StoreCorrupt);
        }
        Ok(())
    }
}

fn valid_source_role(value: Option<&str>) -> bool {
    matches!(
        value,
        Some("user" | "assistant" | "tool" | "host" | "imported")
    )
}

fn valid_capture_completeness(value: Option<&str>) -> bool {
    matches!(value, Some("complete" | "partial" | "opaque"))
}

fn is_hex_64(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_entity_ref(value: &str) -> bool {
    evertrace_domain::query::valid_object_reference(value)
}

fn valid_physical_reference(row: &SearchProjectionRow) -> bool {
    let id = row.candidate_id.as_deref().unwrap_or_default();
    let source = row.source_ref.as_deref().unwrap_or_default();
    match row.object_kind.as_deref() {
        Some("operation") => evertrace_domain::query::parse_operation_revision(id)
            .is_some_and(|(operation, _)| operation.to_string() == source),
        Some("scope_effect") => {
            id == source
                && source
                    .parse::<evertrace_domain::ids::ScopeEffectId>()
                    .is_ok()
        }
        Some("worktree_transition") => evertrace_domain::query::parse_transition_revision(id)
            .is_some_and(|(transition, _)| transition.to_string() == source),
        Some("worktree_snapshot") => {
            id == source
                && source
                    .parse::<evertrace_domain::ids::WorktreeSnapshotId>()
                    .is_ok()
        }
        Some("work_binding") => {
            id == source
                && source
                    .parse::<evertrace_domain::ids::WorkBindingRevisionId>()
                    .is_ok()
                && row.currentness.as_deref() == Some("current")
                && row.lifecycle.as_deref() == Some("active")
        }
        _ => true,
    }
}

fn valid_object_metadata(row: &SearchProjectionRow) -> bool {
    matches!(
        row.epistemic.as_deref(),
        Some(
            "observed"
                | "current"
                | "evidence"
                | "not_applicable"
                | "unverified"
                | "supported"
                | "derived"
                | "disputed"
                | "refuted"
        ) | None
    ) && matches!(
        row.authority.as_deref(),
        Some(
            "none"
                | "user_explicit"
                | "objective_evidence"
                | "agent_inferred"
                | "imported_claim"
                | "project_policy"
        ) | None
    ) && match row.time_domain.as_str() {
        "none" => row.event_time_us == 0 && row.source_sequence == 0,
        "event_time" => row.event_time_us > 0 && row.source_sequence == 0,
        "source_sequence" => row.source_sequence > 0 && row.event_time_us == 0,
        _ => false,
    }
}

pub fn build_evidence_surface(
    receipt: &SourceReceipt,
    observation: &SourceObservation,
    protected_payload: &[u8],
    surface_eligible: bool,
) -> Result<Option<EvidenceSurface>, EvidenceError> {
    receipt.validate()?;
    observation.validate()?;
    if receipt.source_observation_id != observation.source_observation_id
        || receipt.source_receipt_id != observation.source_receipt_ref
        || receipt.source_instance_id != observation.source_instance_id
        || receipt.source_revision != observation.source_revision
        || receipt.source_record_identity != observation.source_record_identity
        || receipt.observation_role != observation.observation_role
        || receipt.capture_completeness != observation.capture_completeness
    {
        return Err(EvidenceError::Invalid);
    }
    if !surface_eligible
        || receipt.unsupported_record_classification.is_some()
        || receipt.archive_mode == SourceArchiveMode::Redacted
    {
        return Ok(None);
    }
    let text = match std::str::from_utf8(protected_payload) {
        Ok(value) => canonicalize_text(value),
        Err(_) => return Ok(None),
    };
    if text.is_empty()
        || text.len() > evertrace_domain::evidence::MAX_EVIDENCE_SURFACE_BYTES
        || text.bytes().any(|byte| byte == 0)
    {
        return Ok(None);
    }
    let span_hash = evidence_span_hash(
        observation.source_observation_id,
        observation.canonicalization_revision,
        &text,
    )?;
    let surface = EvidenceSurface {
        source_observation_revision_ref: observation.source_observation_id,
        source_role: observation.source_role,
        content_trust: observation.content_trust,
        instruction_authority: InstructionAuthority::None,
        task_id: receipt.task_id,
        repository_instance_id: receipt.repository_instance_id,
        worktree_instance_id: receipt.worktree_instance_id,
        event_time_us: receipt.event_time_us,
        recorded_at_us: receipt.recorded_at_us,
        source_sequence: receipt.source_sequence,
        capture_completeness: observation.capture_completeness,
        canonicalization_version: observation.canonicalization_revision,
        span_hash: hex(&span_hash),
        projection_generation: SEARCH_PROJECTION_GENERATION,
        protected_text: text,
    };
    surface.validate()?;
    Ok(Some(surface))
}

fn canonicalize_text(value: &str) -> String {
    value.replace("\r\n", "\n").replace('\r', "\n")
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use evertrace_domain::ids::CommandId;

    use super::*;
    use crate::{DirtyTarget, DirtyTargetKind, JournalCommand, JournalEventDraft, JournalPayload};

    fn object_row() -> SearchProjectionRow {
        SearchProjectionRow {
            row_id: "search:object:test".into(),
            row_variant: "object".into(),
            candidate_id: Some("01890f47-6a4a-7cc1-98b9-01890f476c00".into()),
            source_ref: Some("01890f47-6a4a-7cc1-98b9-01890f476c01".into()),
            source_kind: Some("object_projection".into()),
            text: "bounded".into(),
            source_role: None,
            content_trust: None,
            capture_completeness: None,
            instruction_authority: "none".into(),
            object_kind: Some("atom_revision".into()),
            currentness: Some("current".into()),
            lifecycle: Some("active".into()),
            epistemic: Some("unverified".into()),
            authority: Some("agent_inferred".into()),
            task_id: None,
            repository_id: None,
            worktree_id: None,
            event_time_us: 1,
            recorded_at_us: 0,
            source_sequence: 0,
            time_domain: "event_time".into(),
            retrieval_completeness: "complete".into(),
            suppression_ref_hash: None,
            source_event_seq: 1,
            projection_generation: SEARCH_PROJECTION_GENERATION,
        }
    }

    #[test]
    fn object_rows_reject_open_identifiers_metadata_and_time_shapes() {
        assert!(object_row().validate().is_ok());
        let mut invalid = object_row();
        invalid.source_ref = Some("printable-but-untyped".into());
        assert_eq!(invalid.validate(), Err(StoreError::StoreCorrupt));
        let mut invalid = object_row();
        invalid.object_kind = Some("future_kind".into());
        assert_eq!(invalid.validate(), Err(StoreError::StoreCorrupt));
        let mut invalid = object_row();
        invalid.authority = Some("self_authorized".into());
        assert_eq!(invalid.validate(), Err(StoreError::StoreCorrupt));
        let mut invalid = object_row();
        invalid.source_sequence = 1;
        assert_eq!(invalid.validate(), Err(StoreError::StoreCorrupt));
    }

    #[test]
    fn unique_row_ids_rejects_nonadjacent_duplicates() {
        let row = object_row();
        let mut other = row.clone();
        other.row_id.push_str(":other");
        assert_eq!(
            ensure_unique_row_ids(&[row.clone(), other, row]),
            Err(StoreError::StoreCorrupt),
            "rank-preserving queries must reject nonadjacent duplicate IDs"
        );
    }

    #[tokio::test]
    async fn real_fts_rank_order_and_literal_substring_filters_hold() {
        const QUERY: &str = "needle";
        const STRONG_ID: &str = "01890f47-6a4a-7cc1-98b9-01890f476c11";
        let weak_ids = (0x00..=0x0a)
            .map(|suffix| format!("01890f47-6a4a-7cc1-98b9-01890f476c{suffix:02x}"))
            .collect::<Vec<_>>();
        assert!(weak_ids.iter().all(|weak| weak.as_str() < STRONG_ID));

        let temp = tempfile::tempdir().unwrap();
        let data = temp.path().join("data");
        let writer = crate::JournalWriter::open(&data).await.unwrap();
        let frontier = writer.frontier();

        let weak_text = format!("needle {}", "background ".repeat(24));
        let mut rows = Vec::with_capacity(14);
        for candidate_id in &weak_ids {
            let mut row = object_row();
            row.row_id = format!("search:object:{candidate_id}");
            row.candidate_id = Some(candidate_id.clone());
            row.source_event_seq = frontier;
            row.text = weak_text.clone();
            rows.push(row);
        }
        let mut strong = object_row();
        strong.row_id = format!("search:object:{STRONG_ID}");
        strong.candidate_id = Some(STRONG_ID.into());
        strong.source_event_seq = frontier;
        strong.text = "needle ".repeat(18);
        rows.push(strong);

        let mut wildcard_row = object_row();
        let wildcard_id = "01890f47-6a4a-7cc1-98b9-01890f476c20";
        wildcard_row.row_id = format!("search:object:{wildcard_id}");
        wildcard_row.candidate_id = Some(wildcard_id.into());
        wildcard_row.source_event_seq = frontier;
        wildcard_row.text = "exact literal 100%_a'b match".into();
        rows.push(wildcard_row);

        let mut decoy_row = object_row();
        let decoy_id = "01890f47-6a4a-7cc1-98b9-01890f476c21";
        decoy_row.row_id = format!("search:object:{decoy_id}");
        decoy_row.candidate_id = Some(decoy_id.into());
        decoy_row.source_event_seq = frontier;
        decoy_row.text = "exact literal 100XYZab match".into();
        rows.push(decoy_row);

        let checkpoint = SearchProjectionRow::checkpoint(frontier);
        rows.push(checkpoint.clone());
        writer
            .projection_handle()
            .lock()
            .unwrap()
            .commit_search_rows(&rows, &[], &checkpoint)
            .unwrap();

        let index = SearchIndex::open_with_read_handle(&data, writer.read_handle())
            .await
            .unwrap();
        let snapshot = index.snapshot().await.unwrap();
        let filter = SearchHardFilter {
            lifecycle: Some("active".into()),
            object_only: true,
            current_only: true,
            ..SearchHardFilter::default()
        };
        let hits = snapshot.fts(QUERY, &filter, 3).await.unwrap();
        assert_eq!(hits.len(), 3);
        assert_eq!(
            hits[0].candidate_id.as_deref(),
            Some(STRONG_ID),
            "SQLite FTS5 BM25 must rank the strongest hit first before LIMIT"
        );

        // Literal witness & exclusion must treat `%`, `_`, `'` as literal characters, never LIKE wildcards.
        let witnesses = snapshot
            .literal_witnesses("100%_a'b", filter.clone(), 2)
            .await
            .unwrap();
        assert_eq!(witnesses.len(), 1);
        assert_eq!(witnesses[0].candidate_id.as_deref(), Some(wildcard_id));

        let mut excluded_filter = filter;
        excluded_filter.excluded_identifiers.push("100%_a'b".into());
        let after_exclusion = snapshot
            .structured(&[wildcard_id.into(), decoy_id.into()], &excluded_filter, 4)
            .await
            .unwrap();
        assert_eq!(after_exclusion.len(), 1);
        assert_eq!(after_exclusion[0].candidate_id.as_deref(), Some(decoy_id));
    }
    #[tokio::test]
    async fn validated_frontier_snapshot_keeps_post_pin_authority_and_falls_back() {
        let temp = tempfile::tempdir().unwrap();
        let data = temp.path().join("data");
        let mut writer = crate::JournalWriter::open(&data).await.unwrap();
        let projection = writer.project().await.unwrap();
        let index = SearchIndex::open(&data).await.unwrap();

        let shortcut = index
            .snapshot_after_validated_frontier(projection.frontier)
            .await
            .unwrap();
        assert_eq!(shortcut.frontier(), projection.frontier);
        assert_eq!(shortcut.authoritative_frontier(), projection.frontier);

        let fallback = index
            .snapshot_after_validated_frontier(projection.frontier.saturating_add(1))
            .await
            .unwrap();
        assert_eq!(fallback.frontier(), projection.frontier);
        assert_eq!(fallback.authoritative_frontier(), projection.frontier);

        let command = JournalCommand::new(
            CommandId::from_str("01890f47-6a4a-7cc1-98b9-01890f476a7a").unwrap(),
            vec![JournalEventDraft::runtime(
                1,
                [1; 32],
                "objects-v1",
                JournalPayload::DirtyTarget(DirtyTarget {
                    target_kind: DirtyTargetKind::ObjectsProjection,
                    target_id: "search-frontier-test".into(),
                    algorithm_revision: "objects-v1".into(),
                    source_watermark: 1,
                }),
            )],
        )
        .unwrap();
        let appended = writer.commit(&command, 1).await.unwrap();
        assert!(appended.last_seq > projection.frontier);

        let stale = index
            .snapshot_after_validated_frontier(projection.frontier)
            .await
            .unwrap();
        assert_eq!(stale.authoritative_frontier(), appended.last_seq);
        assert_eq!(stale.frontier(), projection.frontier);

        let refreshed_projection = writer.project().await.unwrap();
        let refreshed = index
            .snapshot_after_validated_frontier(refreshed_projection.frontier)
            .await
            .unwrap();
        assert_eq!(refreshed.frontier(), appended.last_seq);
        assert_eq!(refreshed.authoritative_frontier(), appended.last_seq);
    }
    #[tokio::test]
    async fn two_live_snapshots_bound_the_read_permits_and_queued_maintenance_completes() {
        use std::time::Duration;
        let temp = tempfile::tempdir().unwrap();
        let data = temp.path().join("data");
        let mut writer = crate::JournalWriter::open(&data).await.unwrap();
        let index = SearchIndex::open_with_read_handle(&data, writer.read_handle())
            .await
            .unwrap();
        let first = index.snapshot().await.unwrap();
        let second = index.snapshot().await.unwrap();
        // Snapshots hold a read fence, not a SQL connection: further live
        // snapshots stay usable instead of queueing behind the short permits.
        let third = index.snapshot().await.unwrap();
        assert_eq!(third.frontier(), second.frontier());
        // Queued maintenance waits for the live read fences but must not
        // deadlock behind them: releasing every snapshot completes the quiesce.
        let mut quiesce = Box::pin(writer.quiesce_for_backup());
        assert!(
            tokio::time::timeout(Duration::from_millis(200), &mut quiesce)
                .await
                .is_err()
        );
        drop(first);
        drop(second);
        drop(third);
        let guard = tokio::time::timeout(Duration::from_secs(5), &mut quiesce)
            .await
            .expect("queued maintenance must not deadlock behind released readers")
            .unwrap()
            .expect("no external reader holds the WAL");
        drop(quiesce);
        drop(writer.close_for_backup(guard).unwrap());
    }

    #[tokio::test]
    async fn cancelled_lease_read_keeps_the_fence_until_the_real_task_exits() {
        use std::time::Duration;

        let temp = tempfile::tempdir().unwrap();
        let writer = crate::JournalWriter::open(&temp.path().join("data"))
            .await
            .unwrap();
        let readers = writer.read_handle();
        let lease = readers.search_lease().await.unwrap();
        let (started, ready) = tokio::sync::oneshot::channel();
        let (release, released) = std::sync::mpsc::channel();
        let task_readers = readers.clone();
        let task = tokio::spawn(async move {
            task_readers
                .lease_read(&lease, move |_, cancel| {
                    let _ = started.send(());
                    released
                        .recv_timeout(Duration::from_secs(3))
                        .map_err(|_| StoreError::Io)?;
                    cancel.check()
                })
                .await
        });
        ready.await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());

        // The outer future and its lease are gone, but the started blocking
        // closure is still alive. Maintenance must not pass it.
        assert!(
            tokio::time::timeout(Duration::from_millis(100), readers.quiesce())
                .await
                .is_err()
        );
        release.send(()).unwrap();
        let guard = tokio::time::timeout(Duration::from_secs(3), readers.quiesce())
            .await
            .expect("the actual task must release the fence");
        drop(guard);
        assert!(!readers.journal_rows().await.unwrap().is_empty());
        writer.sync_frontier().await.unwrap();
    }
}
