//! L0002 projection workers over one validated L0001 object frontier.

use std::collections::{BTreeMap, BTreeSet};

use arrow_array::RecordBatchIterator;
use evertrace_domain::{
    canonical::{CanonicalValue, sha256},
    revision::RevisionId,
    semantic::Atom,
};
use lancedb::Table;

use crate::{
    JournalPayload, JournalPayloadRef, ObjectRow, ObjectRowKind, ProjectionSnapshot, StoreError,
    projections::{
        CurrentFacts, ProjectionJournalDelta, l3_core_projection, procedure_context_effect,
        recall_need, recall_trigger_contract, synthesis::wiki_render_identity, validate_delta,
        wiki_projection,
    },
    relations::{
        RelationProjectionRow, build_attempt_relation_rows, build_autoresearch_relation_rows,
        build_capture_relation_rows, build_core_support_relation_rows, build_episode_relation_rows,
        build_operation_burst_relation_rows, build_physical_relation_rows,
        build_procedure_usage_relation_rows, build_recovery_application_relation_rows,
        build_recovery_relation_rows, build_repository_relation_rows,
        build_segmentation_correction_relation_rows, build_semantic_digest_relation_rows,
        build_wiki_relation_rows, build_work_binding_relation_rows,
        build_work_identity_relation_rows, rebuild_procedure_relation_rows,
        rebuild_semantic_relation_rows,
    },
    search::{
        SEARCH_PROJECTION_GENERATION, SearchProjectionRow, read_search_rows,
        read_search_rows_by_ids, read_search_rows_for_rebuild, search_batch, search_schema,
        supported_search_input_generation,
    },
    sqlite_state::{SqliteHandle, SqliteStamp},
};

use super::derive::{exact_identifier_row_at_search_generation, surface_row, wiki_search_row};
use super::relation_assembly::{
    add_attempt, add_autoresearch, add_burst, add_capture, add_correction, add_episode,
    add_physical, add_recovery, add_repository, add_semantic, add_work_binding, add_work_identity,
    index_typed_ids, update_capture_relations,
};

#[derive(Clone, Copy)]
enum ObjectProjectionView<'a> {
    Snapshot(&'a ProjectionSnapshot),
    CurrentFacts(&'a CurrentFacts),
}

impl<'a> ObjectProjectionView<'a> {
    fn frontier(self) -> u64 {
        match self {
            Self::Snapshot(snapshot) => snapshot.frontier,
            Self::CurrentFacts(facts) => facts.frontier(),
        }
    }

    fn rows(self) -> &'a [ObjectRow] {
        match self {
            Self::Snapshot(snapshot) => &snapshot.rows,
            Self::CurrentFacts(facts) => facts.other_rows(),
        }
    }

    fn current_facts(self) -> Option<&'a CurrentFacts> {
        match self {
            Self::Snapshot(_) => None,
            Self::CurrentFacts(facts) => Some(facts),
        }
    }
}

/// Preloaded startup L0002 base rows already validated during `open_on_connection`
/// so startup catch-up does not rescan unchanged relation or search tables.
pub(crate) struct StartupL0002Base {
    pub(crate) relation_stamp: Option<SqliteStamp>,
    pub(crate) relation_rows: Option<Vec<RelationProjectionRow>>,
    pub(crate) search_version: u64,
    pub(crate) search_rows: Option<Vec<SearchProjectionRow>>,
}

/// The validated persisted L0002 base for one journal frontier.
struct L0002Handoff {
    stamp: SqliteStamp,
    frontier: u64,
    relation_rows: Vec<RelationProjectionRow>,
    search: Vec<SearchProjectionRow>,
    relation_frontier: u64,
    search_frontier: u64,
    search_generation: u64,
    versions: [u64; 2],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct L0002ProjectionSnapshot {
    pub frontier: u64,
    pub relations: Vec<RelationProjectionRow>,
    pub search: Vec<SearchProjectionRow>,
}

pub fn object_projection_hash(objects: &ProjectionSnapshot) -> Result<[u8; 32], StoreError> {
    canonical_hash(
        "evertrace_objects_projection",
        CanonicalValue::Sequence(
            objects
                .rows
                .iter()
                .map(|row| {
                    CanonicalValue::Sequence(vec![
                        CanonicalValue::String(row.row_id.clone()),
                        CanonicalValue::String(row.row_kind.as_str().into()),
                        option(row.row_class.map(|value| value.as_str().into())),
                        option(row.object_family.map(|value| value.as_str().into())),
                        option(row.object_kind.clone()),
                        option(row.object_id.clone()),
                        option(row.current_revision_id.clone()),
                        option(row.lifecycle.clone()),
                        option(row.epistemic.clone()),
                        option(row.authority.clone()),
                        option(row.publication_state.clone()),
                        option(row.support_state.clone()),
                        option(row.project_id.clone()),
                        option(row.repository_id.clone()),
                        option(row.worktree_id.clone()),
                        option(row.task_id.clone()),
                        option(row.workstream_id.clone()),
                        option(row.session_id.clone()),
                        option(
                            row.payload_json
                                .as_ref()
                                .map(|payload| payload.to_owned_string()),
                        ),
                        CanonicalValue::Integer(i128::from(row.source_event_seq)),
                        CanonicalValue::Integer(i128::from(row.projection_generation)),
                    ])
                })
                .collect(),
        ),
    )
}

impl L0002ProjectionSnapshot {
    pub fn relation_hash(&self) -> Result<[u8; 32], StoreError> {
        canonical_hash(
            "evertrace_relations_projection",
            relation_values(&self.relations),
        )
    }

    pub fn search_hash(&self) -> Result<[u8; 32], StoreError> {
        canonical_hash("evertrace_search_projection", search_values(&self.search))
    }
}

#[derive(Clone)]
pub struct L0002ProjectionWorker {
    sqlite: SqliteHandle,
    search: Table,
}

impl L0002ProjectionWorker {
    pub(crate) fn new(sqlite: SqliteHandle, search: Table) -> Self {
        Self { sqlite, search }
    }

    pub(crate) async fn rebuild_for_restore(
        &self,
        objects: &ProjectionSnapshot,
    ) -> Result<(), StoreError> {
        let expected = derive_l0002_projections(objects)?;
        let relations = self
            .sqlite
            .lock()
            .map_err(|_| StoreError::StoreCorrupt)?
            .relation_rows()?;
        let search = read_search_rows_for_rebuild(&self.search).await?;
        commit_relation_rows(&self.sqlite, &relations, &expected.relations)?;
        commit_search_rows(&self.search, &search, &expected.search, false).await?;
        if self
            .sqlite
            .lock()
            .map_err(|_| StoreError::StoreCorrupt)?
            .relation_rows()?
            != expected.relations
            || read_search_rows(&self.search).await? != expected.search
        {
            return Err(StoreError::Projection);
        }
        Ok(())
    }

    pub async fn catch_up(
        &self,
        objects: &ProjectionSnapshot,
    ) -> Result<L0002ProjectionSnapshot, StoreError> {
        Ok(self
            .catch_up_inner(
                ObjectProjectionView::Snapshot(objects),
                None,
                None,
                false,
                false,
            )
            .await?
            .0)
    }

    pub(crate) async fn catch_up_with_startup(
        &self,
        objects: &ProjectionSnapshot,
        startup: Option<&mut StartupL0002Base>,
    ) -> Result<(L0002ProjectionSnapshot, u64), StoreError> {
        let (snapshot, versions, _) = self
            .catch_up_inner(
                ObjectProjectionView::Snapshot(objects),
                None,
                startup,
                false,
                false,
            )
            .await?;
        Ok((snapshot, versions[1]))
    }

    /// The ordinary complete path with its actual-derive flag. Only a run that
    /// really derived and read every persisted row back establishes the
    /// private full-content grade; the checkpoint early return does not.
    pub(crate) async fn catch_up_validated_proof(
        &self,
        objects: &ProjectionSnapshot,
        journal_delta: Option<ProjectionJournalDelta>,
    ) -> Result<(L0002ProjectionSnapshot, [u64; 2], bool), StoreError> {
        self.catch_up_inner(
            ObjectProjectionView::Snapshot(objects),
            journal_delta,
            None,
            false,
            false,
        )
        .await
    }

    pub(crate) async fn catch_up_validated_current_facts_proof(
        &self,
        facts: &CurrentFacts,
        journal_delta: Option<ProjectionJournalDelta>,
    ) -> Result<(L0002ProjectionSnapshot, [u64; 2], bool), StoreError> {
        self.catch_up_inner(
            ObjectProjectionView::CurrentFacts(facts),
            journal_delta,
            None,
            false,
            false,
        )
        .await
    }

    /// Complete one confirmed closed capture successor from an already proven
    /// complete L0002 frontier without rebuilding the all-object typed maps.
    /// Both derived families must still sit on the proven base frontier; a
    /// checkpoint already at this frontier is a legal no-op. Any other base
    /// fails closed instead of deriving from an unproven predecessor.
    pub(crate) async fn catch_up_capture_delta(
        &self,
        frontier: u64,
        base_frontier: u64,
        changed_rows: &[ObjectRow],
        journal_delta: ProjectionJournalDelta,
    ) -> Result<[u64; 2], StoreError> {
        self.catch_up_capture_delta_inner(
            frontier,
            base_frontier,
            changed_rows,
            journal_delta,
            false,
            false,
        )
        .await
    }

    async fn catch_up_capture_delta_inner(
        &self,
        frontier: u64,
        base_frontier: u64,
        changed_rows: &[ObjectRow],
        journal_delta: ProjectionJournalDelta,
        fail_relation_commit: bool,
        fail_search_commit: bool,
    ) -> Result<[u64; 2], StoreError> {
        let handoff = self
            .prepare_handoff(frontier, Some(journal_delta), None)
            .await?;
        if handoff.relation_frontier == handoff.frontier
            && handoff.search_frontier == handoff.frontier
            && handoff.search_generation == SEARCH_PROJECTION_GENERATION
        {
            return Ok(handoff.versions);
        }
        if handoff.relation_frontier != base_frontier
            || handoff.search_frontier != base_frontier
            || handoff.search_generation != SEARCH_PROJECTION_GENERATION
        {
            return Err(StoreError::StoreCorrupt);
        }
        let relations = update_capture_relations(&handoff.relation_rows, changed_rows, frontier)?;
        let search = capture_delta_search(&handoff.search, changed_rows, frontier)?;
        self.commit_expected(
            handoff,
            L0002ProjectionSnapshot {
                frontier,
                relations,
                search,
            },
            fail_relation_commit,
            fail_search_commit,
        )
        .await
        .map(|(_, versions)| versions)
    }

    async fn catch_up_inner(
        &self,
        objects: ObjectProjectionView<'_>,
        journal_delta: Option<ProjectionJournalDelta>,
        startup: Option<&mut StartupL0002Base>,
        fail_relation_commit: bool,
        fail_search_commit: bool,
    ) -> Result<(L0002ProjectionSnapshot, [u64; 2], bool), StoreError> {
        let handoff = self
            .prepare_handoff(objects.frontier(), journal_delta, startup)
            .await?;
        if handoff.relation_frontier == handoff.frontier
            && handoff.search_frontier == handoff.frontier
            && handoff.search_generation == SEARCH_PROJECTION_GENERATION
        {
            return Ok((
                L0002ProjectionSnapshot {
                    frontier: handoff.frontier,
                    relations: handoff.relation_rows,
                    search: handoff.search,
                },
                handoff.versions,
                false,
            ));
        }
        let expected = derive_l0002_projection_rows(
            objects.frontier(),
            objects.rows(),
            objects.current_facts(),
            SEARCH_PROJECTION_GENERATION,
        )?;
        let (snapshot, versions) = self
            .commit_expected(handoff, expected, fail_relation_commit, fail_search_commit)
            .await?;
        Ok((snapshot, versions, true))
    }

    /// Read and validate the complete persisted L0002 base for one journal
    /// frontier: every old relation/search row, the actual family epochs and
    /// search version, and the complete journal delta from each checkpoint.
    async fn prepare_handoff(
        &self,
        objects_frontier: u64,
        journal_delta: Option<ProjectionJournalDelta>,
        mut startup: Option<&mut StartupL0002Base>,
    ) -> Result<L0002Handoff, StoreError> {
        let (stamp, relation_frontier) = {
            let mut state = self.sqlite.lock().map_err(|_| StoreError::StoreCorrupt)?;
            let stamp = state.stamp()?;
            let (frontier, _) = state
                .relation_checkpoint_row()?
                .ok_or(StoreError::StoreCorrupt)?;
            (stamp, frontier)
        };
        self.search
            .checkout_latest()
            .await
            .map_err(|_| StoreError::SearchEngine)?;
        let search_version = self
            .search
            .version()
            .await
            .map_err(|_| StoreError::SearchEngine)?;
        let preloaded_search = startup
            .as_deref_mut()
            .filter(|base| base.search_version == search_version)
            .and_then(|base| base.search_rows.take());
        let search = match preloaded_search {
            Some(rows) => rows,
            None => read_search_rows_for_rebuild(&self.search).await?,
        };
        if self
            .search
            .version()
            .await
            .map_err(|_| StoreError::SearchEngine)?
            != search_version
        {
            return Err(StoreError::StoreCorrupt);
        }
        let search_frontier = checkpoint_search(&search)?;
        let search_generation = search
            .iter()
            .find(|row| row.row_id == crate::SEARCH_CHECKPOINT_ID)
            .ok_or(StoreError::StoreCorrupt)?
            .projection_generation;
        let current_versions = [stamp.relations_epoch, search_version];
        let journal_delta = journal_delta.and_then(|delta| delta.at_epoch(stamp.journal_epoch));
        let journal_frontier = if let Some(frontier) = journal_delta
            .as_ref()
            .and_then(ProjectionJournalDelta::frontier)
        {
            // The preceding objects catch-up validated the actual delta's end
            // against this exact journal epoch, not a reserved seq.
            frontier
        } else {
            stamp.frontier
        };
        if objects_frontier != journal_frontier
            || relation_frontier > journal_frontier
            || search_frontier > journal_frontier
        {
            return Err(StoreError::StoreCorrupt);
        }
        let relation_rows = {
            let mut state = self.sqlite.lock().map_err(|_| StoreError::StoreCorrupt)?;
            // The point-read checkpoint belongs to the exact persisted base, not merely the same sequence.
            if state.stamp()? != stamp {
                return Err(StoreError::StoreCorrupt);
            }
            let preloaded_relations = startup
                .filter(|base| {
                    base.relation_stamp.is_some_and(|relation_stamp| {
                        relation_stamp.incarnation == stamp.incarnation
                            && relation_stamp.data_version == stamp.data_version
                            && relation_stamp.relations_epoch == stamp.relations_epoch
                    })
                })
                .and_then(|base| base.relation_rows.take());
            match preloaded_relations {
                Some(rows) => rows,
                None => state.relation_rows()?,
            }
        };
        if checkpoint_relation(&relation_rows)? != relation_frontier {
            return Err(StoreError::StoreCorrupt);
        }
        for checkpoint in BTreeSet::from([relation_frontier, search_frontier]) {
            let persisted_delta;
            let delta = if let Some(rows) = journal_delta
                .as_ref()
                .and_then(|delta| delta.rows_after(checkpoint))
            {
                rows
            } else {
                persisted_delta = self
                    .sqlite
                    .lock()
                    .map_err(|_| StoreError::StoreCorrupt)?
                    .rows_after(checkpoint)?;
                persisted_delta.as_slice()
            };
            // Each distinct checkpoint still validates the complete command
            // delta against the frontier of the current physical journal.
            validate_delta(checkpoint, journal_frontier, delta)?;
        }
        // No downstream derivation needs journal payloads. Release the handoff
        // before constructing the relation/search state, including large deltas.
        drop(journal_delta);
        Ok(L0002Handoff {
            stamp,
            frontier: journal_frontier,
            relation_rows,
            search,
            relation_frontier,
            search_frontier,
            search_generation,
            versions: current_versions,
        })
    }

    /// Commit the expected derived families, verify the persisted delta (or
    /// full table on compaction, upgrade, or large diff), and only then return
    /// their real epochs and search version.
    async fn commit_expected(
        &self,
        handoff: L0002Handoff,
        expected: L0002ProjectionSnapshot,
        fail_relation_commit: bool,
        fail_search_commit: bool,
    ) -> Result<(L0002ProjectionSnapshot, [u64; 2]), StoreError> {
        if fail_relation_commit {
            return Err(StoreError::Projection);
        }
        let L0002Handoff {
            stamp,
            relation_rows,
            search,
            search_generation,
            versions,
            ..
        } = handoff;
        let (changed_relations, removed_relations) =
            diff_relation_rows(&relation_rows, &expected.relations);
        drop(relation_rows);
        let relations_mutated = !changed_relations.is_empty() || !removed_relations.is_empty();
        if relations_mutated {
            let checkpoint = expected
                .relations
                .iter()
                .find(|row| row.row_id == crate::relations::RELATIONS_CHECKPOINT_ID)
                .ok_or(StoreError::StoreCorrupt)?;
            self.sqlite
                .lock()
                .map_err(|_| StoreError::StoreCorrupt)?
                .commit_relation_rows(&changed_relations, &removed_relations, checkpoint)?;
        }
        let mut search_diff = diff_search_rows(&search, &expected.search);
        drop(search);
        let search_commit = commit_search_delta(
            &self.search,
            &search_diff.changed,
            &search_diff.removed,
            fail_search_commit,
        )
        .await?;

        let relations_epoch_after = {
            let mut state = self.sqlite.lock().map_err(|_| StoreError::StoreCorrupt)?;
            let after_stamp = state.stamp()?;
            if after_stamp.incarnation != stamp.incarnation
                || after_stamp.data_version != stamp.data_version
            {
                return Err(StoreError::StoreCorrupt);
            }
            let expected_relations_epoch = if relations_mutated {
                versions[0].saturating_add(1)
            } else {
                versions[0]
            };
            if after_stamp.relations_epoch == expected_relations_epoch
                && changed_relations.len() + removed_relations.len() <= DELTA_VERIFY_LIMIT
            {
                if !state.verify_relation_delta(
                    &changed_relations,
                    &removed_relations,
                    expected.relations.len(),
                )? {
                    return Err(StoreError::Projection);
                }
            } else if state.relation_rows()? != expected.relations {
                return Err(StoreError::Projection);
            }
            after_stamp.relations_epoch
        };

        self.search
            .checkout_latest()
            .await
            .map_err(|_| StoreError::SearchEngine)?;
        let search_version_after = self
            .search
            .version()
            .await
            .map_err(|_| StoreError::SearchEngine)?;
        let search_delta_eligible = !search_commit.compacted
            && search_generation == SEARCH_PROJECTION_GENERATION
            && search_diff.changed.len() + search_diff.removed.len() <= DELTA_VERIFY_LIMIT
            && match &search_commit.merge_result {
                None => search_version_after == versions[1],
                Some(result) => {
                    result.version == versions[1].saturating_add(1)
                        && search_version_after == result.version
                        && result.num_inserted_rows == search_diff.expected_inserted
                        && result.num_updated_rows == search_diff.expected_updated
                        && result.num_deleted_rows == search_diff.removed.len() as u64
                        && result.num_attempts == 1
                }
            };
        if search_delta_eligible {
            if self
                .search
                .schema()
                .await
                .map_err(|_| StoreError::SearchEngine)?
                .as_ref()
                != search_schema().as_ref()
            {
                return Err(StoreError::StoreCorrupt);
            }
            if self
                .search
                .count_rows(None)
                .await
                .map_err(|_| StoreError::SearchEngine)?
                != expected.search.len()
            {
                return Err(StoreError::Projection);
            }
            if search_commit.merge_result.is_some() {
                let mut touched_ids =
                    Vec::with_capacity(search_diff.changed.len() + search_diff.removed.len());
                touched_ids.extend(search_diff.changed.iter().map(|row| row.row_id.clone()));
                touched_ids.extend(search_diff.removed.iter().cloned());
                let readback = read_search_rows_by_ids(
                    &self.search,
                    &touched_ids,
                    search_diff.changed.len() + 1,
                )
                .await?;
                search_diff.changed.sort();
                if readback != search_diff.changed {
                    return Err(StoreError::Projection);
                }
            }
            if self
                .search
                .version()
                .await
                .map_err(|_| StoreError::SearchEngine)?
                != search_version_after
            {
                return Err(StoreError::StoreCorrupt);
            }
        } else {
            let search_after = read_search_rows(&self.search).await?;
            let search_version_check = self
                .search
                .version()
                .await
                .map_err(|_| StoreError::SearchEngine)?;
            if search_version_check != search_version_after {
                return Err(StoreError::StoreCorrupt);
            }
            if search_after != expected.search {
                return Err(StoreError::Projection);
            }
        }
        Ok((expected, [relations_epoch_after, search_version_after]))
    }

    #[cfg(test)]
    async fn catch_up_with_fault(
        &self,
        objects: &ProjectionSnapshot,
        journal_delta: Option<ProjectionJournalDelta>,
        fail_relation_commit: bool,
        fail_search_commit: bool,
    ) -> Result<L0002ProjectionSnapshot, StoreError> {
        Ok(self
            .catch_up_inner(
                ObjectProjectionView::Snapshot(objects),
                journal_delta,
                None,
                fail_relation_commit,
                fail_search_commit,
            )
            .await?
            .0)
    }

    #[cfg(test)]
    pub(crate) async fn catch_up_capture_delta_with_fault(
        &self,
        frontier: u64,
        base_frontier: u64,
        changed_rows: &[ObjectRow],
        journal_delta: ProjectionJournalDelta,
        fail_relation_commit: bool,
        fail_search_commit: bool,
    ) -> Result<[u64; 2], StoreError> {
        self.catch_up_capture_delta_inner(
            frontier,
            base_frontier,
            changed_rows,
            journal_delta,
            fail_relation_commit,
            fail_search_commit,
        )
        .await
    }

    pub async fn current(&self) -> Result<L0002ProjectionSnapshot, StoreError> {
        let relations = self
            .sqlite
            .lock()
            .map_err(|_| StoreError::StoreCorrupt)?
            .relation_rows()?;
        let search = read_search_rows(&self.search).await?;
        let relation_frontier = checkpoint_relation(&relations)?;
        let search_frontier = checkpoint_search(&search)?;
        if relation_frontier != search_frontier {
            return Err(StoreError::StoreCorrupt);
        }
        Ok(L0002ProjectionSnapshot {
            frontier: relation_frontier,
            relations,
            search,
        })
    }
}

/// The search-side delta of one closed capture: only a new evidence surface
/// (with the receipt that actually authorizes its observation) plus the moved
/// checkpoint. No closed capture payload is allowlisted for exact-identifier
/// text, and its new identifiers cannot alter any existing row's currentness.
fn capture_delta_search(
    current: &[SearchProjectionRow],
    changed_rows: &[ObjectRow],
    frontier: u64,
) -> Result<Vec<SearchProjectionRow>, StoreError> {
    let mut rows = current.iter().cloned().collect::<BTreeSet<_>>();
    let checkpoint = rows
        .iter()
        .find(|row| row.row_id == crate::search::SEARCH_CHECKPOINT_ID)
        .cloned()
        .ok_or(StoreError::StoreCorrupt)?;
    if !rows.remove(&checkpoint) {
        return Err(StoreError::StoreCorrupt);
    }
    let mut receipts = Vec::new();
    let mut surfaces = Vec::new();
    for row in changed_rows {
        let payload_json = row
            .payload_json
            .as_deref()
            .ok_or(StoreError::StoreCorrupt)?;
        let payload: JournalPayload =
            serde_json::from_str(payload_json).map_err(|_| StoreError::StoreCorrupt)?;
        match payload {
            JournalPayload::SourceReceiptRecorded(value) => {
                receipts.push((*value, row.source_event_seq));
            }
            JournalPayload::EvidenceSurfaceRecorded(value) => {
                surfaces.push((*value, row.source_event_seq));
            }
            _ => {}
        }
    }
    for (surface, seq) in surfaces {
        surface.validate().map_err(|_| StoreError::StoreCorrupt)?;
        let mut matching = receipts.iter().filter(|(receipt, _)| {
            receipt.source_observation_id == surface.source_observation_revision_ref
        });
        let receipt = &matching.next().ok_or(StoreError::StoreCorrupt)?.0;
        if matching.next().is_some() {
            return Err(StoreError::StoreCorrupt);
        }
        rows.insert(surface_row(&surface, receipt, seq)?);
    }
    rows.insert(SearchProjectionRow::checkpoint(frontier));
    Ok(rows.into_iter().collect())
}

pub fn derive_l0002_projections(
    objects: &ProjectionSnapshot,
) -> Result<L0002ProjectionSnapshot, StoreError> {
    derive_l0002_projections_at_search_generation(objects, SEARCH_PROJECTION_GENERATION)
}

/// Compile the generation declared by a frozen input without changing live publication.
pub(crate) fn derive_l0002_projections_at_search_generation(
    objects: &ProjectionSnapshot,
    search_generation: u64,
) -> Result<L0002ProjectionSnapshot, StoreError> {
    if !supported_search_input_generation(search_generation) {
        return Err(StoreError::StoreCorrupt);
    }
    derive_l0002_projection_rows(objects.frontier, &objects.rows, None, search_generation)
}

fn derive_l0002_projection_rows(
    frontier: u64,
    rows: &[ObjectRow],
    source_facts: Option<&CurrentFacts>,
    search_generation: u64,
) -> Result<L0002ProjectionSnapshot, StoreError> {
    if rows
        .iter()
        .filter(|row| row.row_kind == ObjectRowKind::Checkpoint)
        .count()
        != 1
        || rows
            .iter()
            .find(|row| row.row_kind == ObjectRowKind::Checkpoint)
            .is_none_or(|row| row.source_event_seq != frontier)
        || rows.iter().any(|row| row.source_event_seq > frontier)
    {
        return Err(StoreError::StoreCorrupt);
    }

    let mut receipts = BTreeMap::new();
    let mut surfaces = BTreeMap::new();
    let mut occurrences = BTreeMap::new();
    let mut operations = BTreeMap::new();
    let mut effects = BTreeMap::new();
    let mut repositories = BTreeMap::new();
    let mut worktrees = BTreeMap::new();
    let mut snapshots = BTreeMap::new();
    let mut transitions = BTreeMap::new();
    let mut integrations = BTreeMap::new();
    let mut tasks = BTreeMap::new();
    let mut workstreams = BTreeMap::new();
    let mut bindings = BTreeMap::new();
    let mut attempts = BTreeMap::new();
    let mut groups = BTreeMap::new();
    let mut lanes = BTreeMap::new();
    let mut capture_receipts = BTreeMap::new();
    let mut bursts = BTreeMap::new();
    let mut episodes = BTreeMap::new();
    let mut checkpoints = BTreeMap::new();
    let mut corrections = BTreeMap::new();
    let mut recovery_requests = BTreeMap::new();
    let mut recovery_bundles = BTreeMap::new();
    let mut recovery_applications = BTreeMap::new();
    let mut runs = BTreeMap::new();
    let mut results = BTreeMap::new();
    let mut artifacts = BTreeMap::new();
    let mut atoms = BTreeMap::new();
    let mut proposals = BTreeMap::new();
    let mut procedures = BTreeMap::new();
    let mut procedure_usages = BTreeMap::new();
    let mut procedure_negatives = BTreeMap::new();
    let mut procedure_reviews = BTreeMap::new();
    let mut core_memberships = BTreeMap::new();
    let mut support_contracts = BTreeMap::new();
    let mut wiki_projections = Vec::new();
    let mut semantic_digests = Vec::new();
    let mut exact_rows = BTreeMap::new();
    let mut endpoint_seqs = BTreeMap::<String, u64>::new();
    let mut current_revisions = BTreeMap::<String, (u64, String)>::new();
    let mut wiki_atoms_by_revision = BTreeMap::<RevisionId, Atom>::new();
    for row in rows
        .iter()
        .filter(|row| row.row_kind == ObjectRowKind::Data)
        .filter(|row| row.object_kind.as_deref() == Some("atom_revision"))
    {
        let payload: JournalPayload = serde_json::from_str(
            row.payload_json
                .as_deref()
                .ok_or(StoreError::StoreCorrupt)?,
        )
        .map_err(|_| StoreError::StoreCorrupt)?;
        let JournalPayload::AtomRecorded(atom) = payload else {
            return Err(StoreError::StoreCorrupt);
        };
        if row.object_id.as_deref() != Some(&atom.atom_id.to_string())
            || row.current_revision_id.as_deref() != Some(&atom.revision_id.to_string())
            || wiki_atoms_by_revision
                .insert(atom.revision_id, *atom)
                .is_some()
        {
            return Err(StoreError::StoreCorrupt);
        }
    }
    for row in rows
        .iter()
        .filter(|row| row.row_kind == ObjectRowKind::Data)
    {
        if recall_trigger_contract(row)?.is_some()
            || recall_need(row)?.is_some()
            || l3_core_projection(row)?.is_some()
            || wiki_projection(row)?.is_some()
            || procedure_context_effect(row)?.is_some()
            || crate::session_import::restore_current(row)?.is_some()
        {
            continue;
        }
        if let (Some(object_id), Some(revision_id)) =
            (row.object_id.as_ref(), row.current_revision_id.as_ref())
            && current_revisions
                .get(object_id)
                .is_none_or(|(seq, _)| *seq < row.source_event_seq)
        {
            current_revisions.insert(
                object_id.clone(),
                (row.source_event_seq, revision_id.clone()),
            );
        }
    }

    for row in rows
        .iter()
        .filter(|row| row.row_kind == ObjectRowKind::Data)
    {
        if recall_trigger_contract(row)?.is_some()
            || recall_need(row)?.is_some()
            || l3_core_projection(row)?.is_some()
            || procedure_context_effect(row)?.is_some()
            || crate::session_import::restore_current(row)?.is_some()
        {
            continue;
        }
        if let Some(wiki) = wiki_projection(row)? {
            let source_atoms = wiki
                .source_atom_ids
                .iter()
                .map(|atom_id| {
                    let (_, revision_id) = current_revisions
                        .get(&atom_id.to_string())
                        .ok_or(StoreError::StoreCorrupt)?;
                    let revision_id = revision_id
                        .parse::<RevisionId>()
                        .map_err(|_| StoreError::StoreCorrupt)?;
                    let atom = wiki_atoms_by_revision
                        .get(&revision_id)
                        .ok_or(StoreError::StoreCorrupt)?;
                    if atom.atom_id != *atom_id || atom.revision_id != revision_id {
                        return Err(StoreError::StoreCorrupt);
                    }
                    Ok(atom)
                })
                .collect::<Result<Vec<_>, StoreError>>()?;
            let (rendered_blob_ref, contradictions) =
                wiki_render_identity(&wiki.topic, &source_atoms, &wiki.source_episode_ids)?;
            if rendered_blob_ref != wiki.rendered_blob_ref {
                return Err(StoreError::StoreCorrupt);
            }
            let source_text =
                source_atoms
                    .iter()
                    .flat_map(|atom| {
                        let mut text = vec![
                            atom.value.subject.clone(),
                            atom.value.predicate.clone(),
                            atom.value.text.clone(),
                        ];
                        text.extend(atom.value.object.clone());
                        text.extend(atom.value.qualifiers.iter().flat_map(|qualifier| {
                            [qualifier.name.clone(), qualifier.value.clone()]
                        }));
                        text
                    })
                    .collect::<Vec<_>>();
            if source_text.is_empty() {
                return Err(StoreError::StoreCorrupt);
            }
            let candidate =
                wiki_search_row(&wiki, &source_text, &contradictions, row.source_event_seq);
            exact_rows.insert(candidate.row_id.clone(), candidate);
            endpoint_seqs.insert(wiki.page_id.to_string(), row.source_event_seq);
            wiki_projections.push(wiki);
            continue;
        }
        for endpoint in [row.object_id.as_ref(), row.current_revision_id.as_ref()]
            .into_iter()
            .flatten()
        {
            endpoint_seqs
                .entry(endpoint.clone())
                .and_modify(|seq| *seq = (*seq).max(row.source_event_seq))
                .or_insert(row.source_event_seq);
        }
        let payload: JournalPayload = serde_json::from_str(
            row.payload_json
                .as_deref()
                .ok_or(StoreError::StoreCorrupt)?,
        )
        .map_err(|_| StoreError::StoreCorrupt)?;
        index_typed_ids(&payload, row.source_event_seq, &mut endpoint_seqs)?;
        match payload {
            JournalPayload::SourceReceiptRecorded(value) => latest(
                &mut receipts,
                value.source_receipt_id,
                std::sync::Arc::new(*value),
                row.source_event_seq,
            ),
            JournalPayload::EvidenceSurfaceRecorded(value) => latest(
                &mut surfaces,
                value.source_observation_revision_ref,
                std::sync::Arc::new(*value),
                row.source_event_seq,
            ),
            JournalPayload::HostOccurrenceNormalized(value) => latest(
                &mut occurrences,
                value.host_occurrence_id,
                *value,
                row.source_event_seq,
            ),
            JournalPayload::OperationDerived(value) => latest(
                &mut operations,
                value.operation_id,
                *value,
                row.source_event_seq,
            ),
            JournalPayload::ScopeEffectDerived(value) => latest(
                &mut effects,
                value.scope_effect_id,
                *value,
                row.source_event_seq,
            ),
            JournalPayload::RepositoryInstanceRecorded(value) => latest(
                &mut repositories,
                value.repository_id,
                *value,
                row.source_event_seq,
            ),
            JournalPayload::WorktreeInstanceRecorded(value) => latest(
                &mut worktrees,
                value.worktree_instance_id,
                *value,
                row.source_event_seq,
            ),
            JournalPayload::WorktreeSnapshotRecorded(value) => latest(
                &mut snapshots,
                value.worktree_snapshot_id,
                *value,
                row.source_event_seq,
            ),
            JournalPayload::WorktreeTransitionRecorded(value) => latest(
                &mut transitions,
                value.worktree_transition_id,
                *value,
                row.source_event_seq,
            ),
            JournalPayload::IntegrationEventRecorded(value) => latest(
                &mut integrations,
                value.integration_event_id,
                *value,
                row.source_event_seq,
            ),
            JournalPayload::TaskRecorded(value) => {
                latest(&mut tasks, value.task_id, *value, row.source_event_seq)
            }
            JournalPayload::WorkstreamRecorded(value) => latest(
                &mut workstreams,
                value.workstream_id,
                *value,
                row.source_event_seq,
            ),
            JournalPayload::WorkBindingRecorded(value) => latest(
                &mut bindings,
                value.work_binding_revision_id,
                *value,
                row.source_event_seq,
            ),
            JournalPayload::AttemptRecorded(value) => latest(
                &mut attempts,
                value.attempt_id,
                *value,
                row.source_event_seq,
            ),
            JournalPayload::CompetingAttemptGroupRecorded(value) => latest(
                &mut groups,
                value.competing_group_id,
                *value,
                row.source_event_seq,
            ),
            JournalPayload::ExecutionLaneRecorded(value) => latest(
                &mut lanes,
                value.execution_lane_id,
                *value,
                row.source_event_seq,
            ),
            JournalPayload::CaptureReceiptRecorded(value) => latest(
                &mut capture_receipts,
                value.execution_lane_id,
                *value,
                row.source_event_seq,
            ),
            JournalPayload::OperationBurstRecorded(value) => latest(
                &mut bursts,
                value.operation_burst_id,
                *value,
                row.source_event_seq,
            ),
            JournalPayload::WorkEpisodeRecorded(value) => latest(
                &mut episodes,
                value.episode_id,
                *value,
                row.source_event_seq,
            ),
            JournalPayload::WorkCheckpointRecorded(value) => latest(
                &mut checkpoints,
                value.stable_key(),
                *value,
                row.source_event_seq,
            ),
            JournalPayload::SegmentationCorrectionRecorded(value) => {
                corrections.insert(value.correction_revision_id, (*value, row.source_event_seq));
            }
            JournalPayload::RecoveryCaptureRequestRecorded(value) => latest(
                &mut recovery_requests,
                value.recovery_capture_request_id,
                *value,
                row.source_event_seq,
            ),
            JournalPayload::RecoveryBundleRecorded(value) => latest(
                &mut recovery_bundles,
                value.recovery_bundle_id,
                *value,
                row.source_event_seq,
            ),
            JournalPayload::RecoveryApplicationRecorded(value) => latest(
                &mut recovery_applications,
                value.recovery_application_id,
                *value,
                row.source_event_seq,
            ),
            JournalPayload::ExperimentRunRecorded(value) => {
                latest(&mut runs, value.run_id, *value, row.source_event_seq)
            }
            JournalPayload::ResultEvidenceRecorded(value) => latest(
                &mut results,
                value.result_evidence_id,
                *value,
                row.source_event_seq,
            ),
            JournalPayload::WorkArtifactRecorded(value) => latest(
                &mut artifacts,
                value.work_artifact_id,
                *value,
                row.source_event_seq,
            ),
            JournalPayload::AtomRecorded(value) => {
                atoms.insert(value.revision_id, (*value, row.source_event_seq));
            }
            JournalPayload::RevisionProposalRecorded(value) => {
                proposals.insert(value.proposal_revision_id, (*value, row.source_event_seq));
            }
            JournalPayload::ProcedureRevisionRecorded(value) => {
                procedures.insert(value.revision_id, (*value, row.source_event_seq));
            }
            JournalPayload::ProcedureUsageRecorded(value) => latest(
                &mut procedure_usages,
                value.procedure_usage_id,
                *value,
                row.source_event_seq,
            ),
            JournalPayload::ProcedureNegativeEvidenceRecorded(value) => latest(
                &mut procedure_negatives,
                value.negative_evidence_id,
                *value,
                row.source_event_seq,
            ),
            JournalPayload::ProcedureNegativeReviewRecorded(value) => latest(
                &mut procedure_reviews,
                value.negative_evidence_id,
                *value,
                row.source_event_seq,
            ),
            JournalPayload::CoreMembershipRecorded(value) => {
                core_memberships
                    .insert(value.membership_revision_id, (*value, row.source_event_seq));
            }
            JournalPayload::GlobalSupportContractRecorded(value) => {
                support_contracts.insert(
                    value.support_contract_revision_id,
                    (*value, row.source_event_seq),
                );
            }
            JournalPayload::SemanticDigestRecorded(value) => {
                semantic_digests.push(*value);
            }
            _ => {}
        }
        let is_current = row.object_id.as_ref().is_some_and(|object_id| {
            current_revisions
                .get(object_id)
                .is_some_and(|(_, revision)| row.current_revision_id.as_ref() == Some(revision))
        });
        if let Some(candidate) = exact_identifier_row_at_search_generation(
            row,
            row.source_event_seq,
            is_current,
            search_generation,
        )? {
            exact_rows.insert(candidate.row_id.clone(), candidate);
        }
    }

    if let Some(source_facts) = source_facts {
        for (value, seq) in source_facts.source_receipts() {
            if seq > frontier {
                return Err(StoreError::StoreCorrupt);
            }
            index_typed_ids(
                &JournalPayloadRef::Receipt(value.as_ref()),
                seq,
                &mut endpoint_seqs,
            )?;
            latest(
                &mut receipts,
                value.source_receipt_id,
                std::sync::Arc::clone(value),
                seq,
            );
        }
        for (value, seq) in source_facts.source_observations() {
            if seq > frontier {
                return Err(StoreError::StoreCorrupt);
            }
            index_typed_ids(
                &JournalPayloadRef::Observation(value.as_ref()),
                seq,
                &mut endpoint_seqs,
            )?;
        }
        for (value, seq) in source_facts.evidence_surfaces() {
            if seq > frontier {
                return Err(StoreError::StoreCorrupt);
            }
            index_typed_ids(
                &JournalPayloadRef::Surface(value.as_ref()),
                seq,
                &mut endpoint_seqs,
            )?;
            latest(
                &mut surfaces,
                value.source_observation_revision_ref,
                std::sync::Arc::clone(value),
                seq,
            );
        }
    }

    let digests_by_id = semantic_digests
        .iter()
        .map(|digest| (digest.semantic_digest_id, digest))
        .collect::<BTreeMap<_, _>>();
    for row in rows
        .iter()
        .filter(|row| row.object_kind.as_deref() == Some("work_episode"))
    {
        let payload: JournalPayload = serde_json::from_str(
            row.payload_json
                .as_deref()
                .ok_or(StoreError::StoreCorrupt)?,
        )
        .map_err(|_| StoreError::StoreCorrupt)?;
        let JournalPayload::WorkEpisodeRecorded(episode) = payload else {
            return Err(StoreError::StoreCorrupt);
        };
        if episode.lifecycle_status != evertrace_domain::work::EpisodeLifecycle::Closed {
            continue;
        }
        let digests = episode
            .semantic_digest_refs
            .iter()
            .map(|reference| {
                let id = reference.parse().map_err(|_| StoreError::StoreCorrupt)?;
                digests_by_id
                    .get(&id)
                    .copied()
                    .ok_or(StoreError::StoreCorrupt)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let is_current = row
            .object_id
            .as_ref()
            .and_then(|id| current_revisions.get(id))
            .is_some_and(|(_, revision)| row.current_revision_id.as_ref() == Some(revision));
        let candidate =
            super::derive::closed_episode_search_row(row, &episode, &digests, is_current)?;
        exact_rows.insert(candidate.row_id.clone(), candidate);
    }
    // The relation builders omit missing endpoints without rewriting immutable facts.
    let relation_atoms = all_values(&atoms);
    let mut relations = BTreeSet::new();
    add_physical(
        &mut relations,
        build_physical_relation_rows(
            &values(&occurrences),
            &values(&operations),
            &values(&effects),
        )?,
        &endpoint_seqs,
    );
    add_repository(
        &mut relations,
        build_repository_relation_rows(
            &values(&repositories),
            &values(&worktrees),
            &values(&snapshots),
            &values(&transitions),
            &values(&integrations),
        )?,
        &endpoint_seqs,
    );
    add_work_identity(
        &mut relations,
        build_work_identity_relation_rows(&values(&tasks), &values(&workstreams))?,
        &endpoint_seqs,
    );
    add_attempt(
        &mut relations,
        build_attempt_relation_rows(&values(&attempts), &values(&groups))?,
        &endpoint_seqs,
    );
    add_work_binding(
        &mut relations,
        build_work_binding_relation_rows(
            &values(&bindings),
            &values(&operations),
            &values(&effects),
            &values(&tasks),
            &values(&workstreams),
        )?,
        &endpoint_seqs,
    );
    add_episode(
        &mut relations,
        build_episode_relation_rows(&values(&episodes), &values(&checkpoints))?,
        &endpoint_seqs,
    );
    for (lane_id, (lane, _)) in &lanes {
        let receipt = capture_receipts
            .get(lane_id)
            .ok_or(StoreError::StoreCorrupt)?;
        add_capture(
            &mut relations,
            build_capture_relation_rows(lane, &receipt.0)?,
            &endpoint_seqs,
        );
    }
    add_burst(
        &mut relations,
        build_operation_burst_relation_rows(&values(&episodes), &values(&bursts))?,
        &endpoint_seqs,
    );
    add_correction(
        &mut relations,
        build_segmentation_correction_relation_rows(&all_values(&corrections), &values(&episodes))?,
        &endpoint_seqs,
    );
    add_recovery(
        &mut relations,
        build_recovery_relation_rows(&values(&recovery_requests), &values(&recovery_bundles))?,
        &endpoint_seqs,
    );
    add_recovery(
        &mut relations,
        build_recovery_application_relation_rows(&values(&recovery_applications))?,
        &endpoint_seqs,
    );
    add_autoresearch(
        &mut relations,
        build_autoresearch_relation_rows(&values(&runs), &values(&results), &values(&artifacts))?,
        &endpoint_seqs,
    );
    add_semantic(
        &mut relations,
        rebuild_semantic_relation_rows(&relation_atoms, &all_values(&proposals))?,
        &endpoint_seqs,
    );
    add_semantic(
        &mut relations,
        build_wiki_relation_rows(&wiki_projections)?,
        &endpoint_seqs,
    );
    add_semantic(
        &mut relations,
        build_semantic_digest_relation_rows(&semantic_digests)?,
        &endpoint_seqs,
    );
    add_semantic(
        &mut relations,
        rebuild_procedure_relation_rows(&all_values(&procedures), &relation_atoms)?,
        &endpoint_seqs,
    );
    add_semantic(
        &mut relations,
        build_procedure_usage_relation_rows(
            &values(&procedure_usages),
            &values(&procedure_negatives),
            &values(&procedure_reviews),
        )?,
        &endpoint_seqs,
    );
    add_semantic(
        &mut relations,
        build_core_support_relation_rows(
            &all_values(&core_memberships),
            &all_values(&support_contracts),
        )?,
        &endpoint_seqs,
    );
    relations.insert(RelationProjectionRow::checkpoint(frontier));

    let mut search = exact_rows.into_values().collect::<BTreeSet<_>>();
    let mut receipts_by_observation = BTreeMap::new();
    for (receipt, _) in receipts.values() {
        receipts_by_observation
            .entry(receipt.source_observation_id)
            .or_insert(receipt);
    }
    for (observation_id, (surface, seq)) in surfaces {
        let receipt = receipts_by_observation
            .get(&observation_id)
            .ok_or(StoreError::StoreCorrupt)?;
        search.insert(surface_row(&surface, receipt, seq)?);
    }
    search.insert(SearchProjectionRow::checkpoint(frontier));
    let mut search = search.into_iter().collect::<Vec<_>>();
    if search_generation != SEARCH_PROJECTION_GENERATION {
        search.retain(|row| match row.object_kind.as_deref() {
            Some("operation" | "scope_effect") => search_generation >= 3,
            Some("work_episode") => search_generation >= 2,
            _ => true,
        });
        for row in &mut search {
            row.projection_generation = search_generation;
        }
    }
    Ok(L0002ProjectionSnapshot {
        frontier,
        relations: relations.into_iter().collect(),
        search,
    })
}

fn latest<K: Ord, V>(map: &mut BTreeMap<K, (V, u64)>, key: K, value: V, seq: u64) {
    if map.get(&key).is_none_or(|(_, current)| *current < seq) {
        map.insert(key, (value, seq));
    }
}
fn values<K, V: Clone>(map: &BTreeMap<K, (V, u64)>) -> Vec<V> {
    map.values().map(|(value, _)| value.clone()).collect()
}
fn all_values<K, V: Clone>(map: &BTreeMap<K, (V, u64)>) -> Vec<V> {
    values(map)
}

const DELTA_VERIFY_LIMIT: usize = 64;

// The merge source contains only changed rows. Deletion must name only rows
// absent from the complete expected projection, never unchanged target rows.
fn deleted_row_predicate(removed: &[String]) -> String {
    let ids = removed
        .iter()
        .map(|id| format!("'{}'", id.replace('\'', "''")))
        .collect::<Vec<_>>();
    format!("row_id IN ({})", ids.join(","))
}

fn diff_relation_rows(
    current: &[RelationProjectionRow],
    rows: &[RelationProjectionRow],
) -> (Vec<RelationProjectionRow>, Vec<String>) {
    if current == rows {
        return (Vec::new(), Vec::new());
    }
    let previous = current
        .iter()
        .map(|row| (&row.row_id, row))
        .collect::<BTreeMap<_, _>>();
    let expected = rows.iter().map(|row| &row.row_id).collect::<BTreeSet<_>>();
    let changed = rows
        .iter()
        .filter(|row| previous.get(&row.row_id).copied() != Some(*row))
        .cloned()
        .collect::<Vec<_>>();
    let removed = current
        .iter()
        .filter(|row| !expected.contains(&row.row_id))
        .map(|row| row.row_id.clone())
        .collect::<Vec<_>>();
    (changed, removed)
}

fn commit_relation_rows(
    state: &SqliteHandle,
    current: &[RelationProjectionRow],
    rows: &[RelationProjectionRow],
) -> Result<(), StoreError> {
    let (changed, removed) = diff_relation_rows(current, rows);
    if changed.is_empty() && removed.is_empty() {
        return Ok(());
    }
    let checkpoint = rows
        .iter()
        .find(|row| row.row_id == crate::relations::RELATIONS_CHECKPOINT_ID)
        .ok_or(StoreError::StoreCorrupt)?;
    state
        .lock()
        .map_err(|_| StoreError::StoreCorrupt)?
        .commit_relation_rows(&changed, &removed, checkpoint)
}
const SEARCH_COMPACT_VERSION_INTERVAL: u64 = 32;
const SEARCH_COMPACT_FRAGMENT_THRESHOLD: usize = 16;

struct SearchRowDiff {
    changed: Vec<SearchProjectionRow>,
    removed: Vec<String>,
    expected_inserted: u64,
    expected_updated: u64,
}

struct SearchCommitSummary {
    merge_result: Option<lancedb::table::MergeResult>,
    compacted: bool,
}

fn diff_search_rows(
    current: &[SearchProjectionRow],
    rows: &[SearchProjectionRow],
) -> SearchRowDiff {
    if current == rows {
        return SearchRowDiff {
            changed: Vec::new(),
            removed: Vec::new(),
            expected_inserted: 0,
            expected_updated: 0,
        };
    }
    let previous = current
        .iter()
        .map(|row| (&row.row_id, row))
        .collect::<BTreeMap<_, _>>();
    let expected = rows.iter().map(|row| &row.row_id).collect::<BTreeSet<_>>();
    let mut changed = Vec::new();
    let mut expected_inserted = 0u64;
    let mut expected_updated = 0u64;
    for row in rows {
        match previous.get(&row.row_id).copied() {
            Some(prev) if prev == row => {}
            Some(_) => {
                expected_updated = expected_updated.saturating_add(1);
                changed.push(row.clone());
            }
            None => {
                expected_inserted = expected_inserted.saturating_add(1);
                changed.push(row.clone());
            }
        }
    }
    let removed = current
        .iter()
        .filter(|row| !expected.contains(&row.row_id))
        .map(|row| row.row_id.clone())
        .collect::<Vec<_>>();
    SearchRowDiff {
        changed,
        removed,
        expected_inserted,
        expected_updated,
    }
}

async fn commit_search_delta(
    table: &Table,
    changed: &[SearchProjectionRow],
    removed: &[String],
    fail_before_execute: bool,
) -> Result<SearchCommitSummary, StoreError> {
    if changed.is_empty() && removed.is_empty() {
        return Ok(SearchCommitSummary {
            merge_result: None,
            compacted: false,
        });
    }
    let reader = Box::new(RecordBatchIterator::new(
        vec![Ok(search_batch(changed)?)],
        search_schema(),
    ));
    let mut merge = table.merge_insert(&["row_id"]);
    merge
        .when_matched_update_all(None)
        .when_not_matched_insert_all();
    if !removed.is_empty() {
        merge.when_not_matched_by_source_delete(Some(deleted_row_predicate(removed)));
    }
    if fail_before_execute {
        return Err(StoreError::Projection);
    }
    let merge_result = merge
        .execute(reader)
        .await
        .map_err(|_| StoreError::Projection)?;
    let mut compacted = false;
    if table
        .version()
        .await
        .is_ok_and(|version| version > 0 && version % SEARCH_COMPACT_VERSION_INTERVAL == 0)
        && let Ok(stats) = table.stats().await
        && stats.fragment_stats.num_fragments >= SEARCH_COMPACT_FRAGMENT_THRESHOLD
    {
        table
            .optimize(lancedb::table::OptimizeAction::Compact {
                options: lancedb::table::CompactionOptions::default(),
                remap_options: None,
            })
            .await
            .map_err(|_| StoreError::Projection)?;
        if stats.num_indices > 0 {
            table
                .optimize(lancedb::table::OptimizeAction::Index(Default::default()))
                .await
                .map_err(|_| StoreError::Projection)?;
        }
        if let Some(wrapper) = table.dataset()
            && let Ok(dataset) = wrapper.get().await
        {
            dataset.session().file_metadata_cache().clear().await;
        }
        compacted = true;
    }
    Ok(SearchCommitSummary {
        merge_result: Some(merge_result),
        compacted,
    })
}

async fn commit_search_rows(
    table: &Table,
    current: &[SearchProjectionRow],
    rows: &[SearchProjectionRow],
    fail_before_execute: bool,
) -> Result<(), StoreError> {
    let diff = diff_search_rows(current, rows);
    commit_search_delta(table, &diff.changed, &diff.removed, fail_before_execute).await?;
    Ok(())
}
pub(super) fn checkpoint_relation(rows: &[RelationProjectionRow]) -> Result<u64, StoreError> {
    rows.iter()
        .find(|row| row.row_id == crate::relations::RELATIONS_CHECKPOINT_ID)
        .map(|row| row.source_event_seq)
        .ok_or(StoreError::StoreCorrupt)
}
pub(super) fn checkpoint_search(rows: &[SearchProjectionRow]) -> Result<u64, StoreError> {
    rows.iter()
        .find(|row| row.row_id == crate::search::SEARCH_CHECKPOINT_ID)
        .map(|row| row.source_event_seq)
        .ok_or(StoreError::StoreCorrupt)
}
fn relation_values(rows: &[RelationProjectionRow]) -> CanonicalValue {
    CanonicalValue::Sequence(
        rows.iter()
            .map(|row| {
                CanonicalValue::Sequence(vec![
                    CanonicalValue::String(row.row_id.clone()),
                    CanonicalValue::String(row.relation_kind.clone().unwrap_or_default()),
                    CanonicalValue::String(row.source_id.clone().unwrap_or_default()),
                    CanonicalValue::String(row.target_id.clone().unwrap_or_default()),
                    CanonicalValue::Integer(i128::from(row.source_event_seq)),
                    CanonicalValue::Integer(i128::from(row.projection_generation)),
                ])
            })
            .collect(),
    )
}
fn search_values(rows: &[SearchProjectionRow]) -> CanonicalValue {
    CanonicalValue::Sequence(
        rows.iter()
            .map(|row| {
                CanonicalValue::Sequence(vec![
                    CanonicalValue::String(row.row_id.clone()),
                    CanonicalValue::String(row.row_variant.clone()),
                    CanonicalValue::String(row.candidate_id.clone().unwrap_or_default()),
                    CanonicalValue::String(row.source_ref.clone().unwrap_or_default()),
                    CanonicalValue::String(row.source_kind.clone().unwrap_or_default()),
                    CanonicalValue::String(row.text.clone()),
                    CanonicalValue::String(row.source_role.clone().unwrap_or_default()),
                    CanonicalValue::String(row.content_trust.clone().unwrap_or_default()),
                    CanonicalValue::String(row.capture_completeness.clone().unwrap_or_default()),
                    CanonicalValue::String(row.instruction_authority.clone()),
                    CanonicalValue::String(row.object_kind.clone().unwrap_or_default()),
                    CanonicalValue::String(row.currentness.clone().unwrap_or_default()),
                    CanonicalValue::String(row.lifecycle.clone().unwrap_or_default()),
                    CanonicalValue::String(row.epistemic.clone().unwrap_or_default()),
                    CanonicalValue::String(row.authority.clone().unwrap_or_default()),
                    CanonicalValue::String(row.task_id.clone().unwrap_or_default()),
                    CanonicalValue::String(row.repository_id.clone().unwrap_or_default()),
                    CanonicalValue::String(row.worktree_id.clone().unwrap_or_default()),
                    CanonicalValue::Integer(i128::from(row.event_time_us)),
                    CanonicalValue::Integer(i128::from(row.recorded_at_us)),
                    CanonicalValue::Integer(i128::from(row.source_sequence)),
                    CanonicalValue::String(row.time_domain.clone()),
                    CanonicalValue::String(row.retrieval_completeness.clone()),
                    CanonicalValue::String(row.suppression_ref_hash.clone().unwrap_or_default()),
                    CanonicalValue::Integer(i128::from(row.source_event_seq)),
                    CanonicalValue::Integer(i128::from(row.projection_generation)),
                ])
            })
            .collect(),
    )
}
fn canonical_hash(tag: &str, value: CanonicalValue) -> Result<[u8; 32], StoreError> {
    sha256(tag, 1, &value).map_err(|_| StoreError::StoreCorrupt)
}

fn option(value: Option<String>) -> CanonicalValue {
    value.map_or(CanonicalValue::Null, CanonicalValue::String)
}

#[cfg(test)]
include!("tests.rs");
