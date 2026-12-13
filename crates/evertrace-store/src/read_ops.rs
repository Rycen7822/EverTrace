use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, atomic::AtomicBool},
    time::Instant,
};

use evertrace_domain::{
    evidence::{SourceInstanceId, SourceRevision, hex},
    ids::{
        CommandId, JobId, ProcedureNegativeEvidenceId, RepositoryId, SourceObservationId,
        WorkEpisodeId,
    },
    inventory::InventoryContext,
    query::{
        CompiledProjectionQuery, ExactReadQuery, ExactRecordQuery, ExactRecordRef, JobsReadQuery,
        MemoryMetadataPage, MetadataBatchQuery, MetadataReadOutcome as O, MetadataReadPage,
        MetadataReadQuery, ObjectReadBatch, ObjectReadJobs, ObjectReadState, ReadDataIdentity,
        RevisionCompareQuery, ScopeDirectoryQuery, ScopedReviewMetadata, ScopedWorkMetadata,
    },
    repository::FilesystemIdentity,
    revision::RevisionId,
    source::{SourceArchivePosition, SourceArchiveQuery},
};
use rusqlite::Connection;

use crate::{
    CommittedCommand, DurableJob, JournalPayload, JournalWriter, MAX_COMMITTED_COMMAND_READ,
    NativeDiagnosticTable, NativeDiagnostics, NormalSearchReadContext, ObjectRow,
    PassiveSourceCurrentContext, PassiveSourceSelection, ProjectionSnapshot, RecallCurrentContext,
    ReconciliationArtifactDescriptor, ReconciliationArtifactFrontier, ReconciliationFrontier,
    RepositoryReadContext, ScopeCurrentContext, ScopeCurrentRequest, SegmentationReadContext,
    SessionCatalogCurrentContext, SessionImportContext, SessionImportPrefixPage,
    SessionImportPrefixRequest, SessionImportSelection, SourceObservationRepositorySelector,
    StoreError, StoreReadHandle,
    connection::ReadBinding,
    projections::{
        CompetingSelectionCurrentView, CompiledDirectoryContext, CompiledEntriesContext,
        CurrentFacts, InboxCurrentContext, InventoryCurrentContext, MarkNewAttemptCurrentView,
        NegativeReviewFacts, ObservationRepositoryScopes, PhysicalNormalizationState,
        ReadDependencyBudget, ReferenceReadContext, ScopeDirectoryReadContext,
        SourceArchiveMetadataContext, StoreState, StoredFieldsContext, SupportRead,
    },
    sqlite_state::{
        JournalTimeReader, has_malformed_object_row_id, read_admission_command_end,
        read_checkpoint_tool_revisions, read_committed_rows, read_compiled_object_page,
        read_historical_revision, read_hot_boot_object_rows, read_normal_search_route_scope_rows,
        read_object_row, read_object_rows, read_persisted_frontier, read_rows_until,
        read_search_fts_matches_rows, read_store_meta_frontier, read_with_memory_journal_times,
        search_fts_present_ro,
    },
    writer::{
        decode_committed_command, normal_search_dedup_rows, normal_search_expand_dependencies,
        normal_search_permission_scope_references, normal_search_validate_candidate_request,
    },
};

pub(crate) fn native_diagnostic_tables(
    journal_checkpoint: Option<u64>,
    meta_frontier: Option<u64>,
    fts_index_present: Option<bool>,
    search_fts_ok: Option<bool>,
) -> [NativeDiagnosticTable; 4] {
    let search_checkpoint = match search_fts_ok {
        Some(true) => meta_frontier,
        _ => None,
    };
    [
        NativeDiagnosticTable {
            schema_matches: Some(true),
            version: None,
            checkpoint: journal_checkpoint,
        },
        NativeDiagnosticTable {
            schema_matches: Some(true),
            version: None,
            checkpoint: meta_frontier,
        },
        NativeDiagnosticTable {
            schema_matches: Some(true),
            version: None,
            checkpoint: meta_frontier,
        },
        NativeDiagnosticTable {
            schema_matches: fts_index_present,
            version: None,
            checkpoint: search_checkpoint,
        },
    ]
}

fn read_state_for_binding(
    state: &StoreState,
    binding: ReadBinding,
    config_hash: [u8; 32],
) -> ObjectReadState {
    ObjectReadState {
        frontier: state.committed_frontier(),
        data_identity: ReadDataIdentity {
            database_device: binding.file_identity.0,
            database_inode: binding.file_identity.1,
            incarnation: binding.incarnation,
        },
        effective_config_hash: hex(&config_hash),
    }
}

pub(crate) fn validate_historical_revision_row(
    state: &StoreState,
    row: &crate::JournalRow,
    reference: &str,
    recall_need: Option<evertrace_domain::ids::RecallNeedId>,
    frontier: u64,
) -> Result<Option<ObjectRow>, StoreError> {
    let payload = row.payload()?;
    payload.validate()?;
    use evertrace_domain::canonical::sha256;
    if row.payload_schema != crate::command::JOURNAL_PAYLOAD_SCHEMA
        || row.event_type != payload.event_type()
        || row.record_class != payload.record_class()
        || row.content_hash
            != sha256(
                "journal_payload_v1",
                u32::from(row.payload_schema),
                &payload.canonical_value(),
            )
            .map_err(|_| StoreError::StoreCorrupt)?
    {
        return Err(StoreError::StoreCorrupt);
    }
    if let Some(id) = recall_need {
        use evertrace_domain::recall::RecallLedgerEvent;
        let JournalPayload::RecallLedgerRecorded(event) = payload else {
            return Err(StoreError::StoreCorrupt);
        };
        let RecallLedgerEvent::NeedRecorded { need } = *event else {
            return Err(StoreError::StoreCorrupt);
        };
        if need.recall_need_id != id
            || need.revision_id.to_string() != reference
            || row.seq > frontier
        {
            return Err(StoreError::StoreCorrupt);
        }
        return Ok(Some(crate::projections::selected_need_row(
            *need,
            row.seq,
            crate::projections::PROJECTION_GENERATION,
        )?));
    }
    let revision = match &payload {
        JournalPayload::TaskRecorded(value) => value.revision_id.to_string(),
        JournalPayload::WorkstreamRecorded(value) => value.revision_id.to_string(),
        JournalPayload::WorktreeInstanceRecorded(value) => {
            format!("{}@{}", value.worktree_instance_id, value.worktree_revision)
        }
        JournalPayload::WorktreeTransitionRecorded(value) => format!(
            "{}@{}",
            value.worktree_transition_id, value.transition_revision
        ),
        _ => return Err(StoreError::StoreCorrupt),
    };
    if revision != reference || row.seq > frontier {
        return Err(StoreError::StoreCorrupt);
    }
    state.scope_fact_row(&payload, row.seq)
}

pub(crate) fn predecessor_revision_of_row(
    selected: Option<&ObjectRow>,
) -> Result<Option<String>, StoreError> {
    let Some(json) = selected
        .filter(|row| {
            matches!(
                row.object_kind.as_deref(),
                Some("task" | "workstream" | "worktree" | "worktree_transition")
            )
        })
        .and_then(|row| row.payload_json.as_deref())
    else {
        return Ok(None);
    };
    Ok(
        match serde_json::from_str::<JournalPayload>(json).map_err(|_| StoreError::StoreCorrupt)? {
            JournalPayload::TaskRecorded(value) => {
                value.predecessor_revision_id.map(|id| id.to_string())
            }
            JournalPayload::WorkstreamRecorded(value) => {
                value.predecessor_revision_id.map(|id| id.to_string())
            }
            JournalPayload::WorktreeInstanceRecorded(value) => value
                .predecessor_revision
                .map(|rev| format!("{}@{rev}", value.worktree_instance_id)),
            JournalPayload::WorktreeTransitionRecorded(value) => value
                .predecessor_revision
                .map(|rev| format!("{}@{rev}", value.worktree_transition_id)),
            _ => None,
        },
    )
}

pub(crate) fn needs_admission_command_end(selected: Option<&ObjectRow>) -> bool {
    selected.is_some_and(|root| {
        matches!(
            root.object_kind.as_deref(),
            Some(
                "attempt"
                    | "result_evidence"
                    | "segmentation_correction"
                    | "execution_lane"
                    | "capture_receipt"
                    | "procedure_negative_evidence"
            )
        )
    })
}

fn historical_revision_row_wal(
    state: &StoreState,
    connection: &Connection,
    reference: &str,
    recall_need: Option<evertrace_domain::ids::RecallNeedId>,
    cancelled: &Arc<AtomicBool>,
    deadline: Instant,
) -> Result<O<Option<ObjectRow>>, StoreError> {
    if reference.parse::<RevisionId>().is_err()
        && evertrace_domain::query::parse_worktree_revision(reference).is_none()
        && evertrace_domain::query::parse_transition_revision(reference).is_none()
    {
        return Ok(O::Page(Box::new(None)));
    }
    let frontier = state.committed_frontier();
    match read_historical_revision(
        connection,
        reference,
        recall_need,
        frontier,
        cancelled,
        deadline,
    )? {
        O::Page(row) => {
            let Some(row) = *row else {
                return Ok(O::Page(Box::new(None)));
            };
            Ok(O::Page(Box::new(validate_historical_revision_row(
                state,
                &row,
                reference,
                recall_need,
                frontier,
            )?)))
        }
        O::TooLarge => Ok(O::TooLarge),
        O::Conflict(frontier) => Ok(O::Conflict(frontier)),
    }
}

fn stored_fields_at_state_wal(
    state: &StoreState,
    connection: &Connection,
    query: &ExactReadQuery,
    read_state: ObjectReadState,
    cancelled: &Arc<AtomicBool>,
    deadline: Instant,
    budget: &mut ReadDependencyBudget,
) -> Result<O<StoredFieldsContext>, StoreError> {
    if !query.validate() {
        return Err(StoreError::InvalidInput);
    }
    if let ExactReadQuery::Record(record) = query
        && let Some(row) = state.historical_operation_row(&record.reference)?
    {
        let fence = read_admission_command_end(connection, row.source_event_seq)?;
        return state.stored_fields_context_with_operation_fence(
            Some(row),
            read_state,
            cancelled,
            deadline,
            budget,
            SupportRead::Frozen,
            Some(fence),
        );
    }
    let current =
        state.stored_fields_context(query, read_state.clone(), cancelled, deadline, budget)?;
    let recall_need = match (&current, query) {
        (O::Conflict(_), ExactReadQuery::Record(record))
            if record.reference.revision_ref.is_some() =>
        {
            let key = record.reference.stable_key.as_str();
            key.strip_prefix("runtime:recall_need:")
                .unwrap_or(key)
                .parse::<evertrace_domain::ids::RecallNeedId>()
                .ok()
        }
        _ => None,
    };
    if recall_need.is_none() && !matches!(&current, O::Page(context) if context.selected.is_none())
    {
        return Ok(current);
    }
    match historical_revision_row_wal(
        state,
        connection,
        query.lookup_ref(),
        recall_need,
        cancelled,
        deadline,
    )? {
        O::Page(row) if row.is_some() => state.stored_fields_context_for_row(
            *row,
            read_state,
            cancelled,
            deadline,
            budget,
            SupportRead::Frozen,
        ),
        O::Page(_) => Ok(current),
        O::TooLarge => Ok(O::TooLarge),
        O::Conflict(frontier) => Ok(O::Conflict(frontier)),
    }
}

pub struct WebSearchCandidateContext {
    pub rows: Vec<ObjectRow>,
    pub episode_obs_auth: BTreeMap<String, crate::EpisodeObsAuth>,
}

impl StoreReadHandle {
    pub async fn read_diagnostics(&self) -> Result<NativeDiagnostics, StoreError> {
        self.read_live_wal(|state, connection, cancel, _| {
            cancel.check()?;
            let journal_checkpoint = read_persisted_frontier(connection).ok();
            let meta_frontier = read_store_meta_frontier(connection).ok();
            let fallback_objects = |frontier| {
                let rows = read_object_rows(connection).ok();
                let count = rows.as_ref().map(|rows| {
                    rows.iter()
                        .filter(|row| row.row_class == Some(crate::ObjectRowClass::Object))
                        .count() as u64
                });
                (
                    rows.map(|rows| ProjectionSnapshot { frontier, rows }),
                    count,
                )
            };
            let (objects, objects_data_row_count, summary) = match meta_frontier {
                Some(frontier)
                    if frontier == state.committed_frontier()
                        && has_malformed_object_row_id(connection).ok() == Some(false) =>
                {
                    match state.diagnostic_summary() {
                        Ok(Some((count, summary))) => (
                            Some(ProjectionSnapshot {
                                frontier,
                                rows: Vec::new(),
                            }),
                            Some(count),
                            Some(summary),
                        ),
                        _ => {
                            let (objs, cnt) = fallback_objects(frontier);
                            (objs, cnt, None)
                        }
                    }
                }
                Some(frontier) => {
                    let (objs, cnt) = fallback_objects(frontier);
                    (objs, cnt, None)
                }
                None => (None, None, None),
            };
            let fts_index_present = search_fts_present_ro(connection).ok();
            let search_fts_ok = read_search_fts_matches_rows(connection).ok();
            let tables = native_diagnostic_tables(
                journal_checkpoint,
                meta_frontier,
                fts_index_present,
                search_fts_ok,
            );
            Ok(NativeDiagnostics {
                tables,
                fts_index_present,
                objects,
                objects_data_row_count,
                summary,
            })
        })
        .await
    }

    pub async fn repository_access_snapshot(&self) -> Result<ProjectionSnapshot, StoreError> {
        let fast = self
            .read_live_state(|state, _| state.repository_access_snapshot())
            .await?;
        match fast {
            Some(snapshot) => Ok(snapshot),
            None => self.project().await,
        }
    }

    pub async fn authoring_snapshot(
        &self,
        target_reference: Option<String>,
        deadline: Instant,
    ) -> Result<ProjectionSnapshot, StoreError> {
        let fast = self
            .read_live_state(move |state, _| {
                state.authoring_snapshot(target_reference.as_deref(), deadline)
            })
            .await?;
        match fast {
            Some(snapshot) => Ok(snapshot),
            None => self.project().await,
        }
    }

    pub async fn wake_memory_lookup(
        &self,
        kind: crate::vitality::VitalityObjectKind,
        object_id: String,
    ) -> Result<crate::WakeMemoryLookup, StoreError> {
        let lookup_id = object_id.clone();
        let fast = self
            .read_live_state(move |state, _| state.wake_memory_lookup(kind, &lookup_id))
            .await?;
        if let Some(result) = fast {
            return Ok(result);
        }
        let snapshot = self.project_current().await?;
        let deletions =
            crate::ObjectDeletionCurrentView::from_rows(0, snapshot.other_rows().iter())?;
        let is_deleted = match kind {
            crate::vitality::VitalityObjectKind::Atom => object_id
                .parse::<evertrace_domain::ids::AtomId>()
                .ok()
                .is_some_and(|atom_id| {
                    deletions.events.contains_key(
                        &evertrace_domain::purge::ObjectDeletionTarget::Atom { atom_id },
                    )
                }),
            crate::vitality::VitalityObjectKind::Procedure => object_id
                .parse::<evertrace_domain::ids::ProcedureId>()
                .ok()
                .is_some_and(|procedure_id| {
                    deletions.events.contains_key(
                        &evertrace_domain::purge::ObjectDeletionTarget::Procedure { procedure_id },
                    )
                }),
        };
        if is_deleted {
            return Ok(crate::WakeMemoryLookup::Forgotten);
        }
        let expected_kind = match kind {
            crate::vitality::VitalityObjectKind::Atom => "atom_revision",
            crate::vitality::VitalityObjectKind::Procedure => "procedure_revision",
        };
        let revision = snapshot
            .other_data_rows()
            .filter(|row| {
                row.object_kind.as_deref() == Some(expected_kind)
                    && row.object_id.as_deref() == Some(object_id.as_str())
            })
            .max_by_key(|row| row.source_event_seq)
            .and_then(|row| row.current_revision_id.clone());
        Ok(match revision {
            Some(rev) => crate::WakeMemoryLookup::Ready(rev),
            None => crate::WakeMemoryLookup::NotFound,
        })
    }

    pub async fn object_forget_lookup(
        &self,
        target: evertrace_domain::purge::ObjectDeletionTarget,
    ) -> Result<crate::StoreObjectForgetLookup, StoreError> {
        let fast = self
            .read_live_state(move |state, _| state.object_forget_lookup(target))
            .await?;
        if let Some(lookup) = fast {
            return Ok(lookup);
        }
        let snapshot = self.project().await?;
        let ledger = crate::ObjectDeletionCurrentView::from_snapshot(&snapshot)?;
        if let Some(event) = ledger.events.get(&target) {
            return Ok(crate::StoreObjectForgetLookup {
                frontier: snapshot.frontier,
                outcome: crate::StoreObjectForgetOutcome::NoDelta(event.clone()),
            });
        }
        let outcome = match crate::object_deletion_preview(&snapshot, target) {
            Ok(preview) => crate::StoreObjectForgetOutcome::Available(preview),
            Err(StoreError::InvalidInput) => crate::StoreObjectForgetOutcome::Unavailable,
            Err(error) => return Err(error),
        };
        Ok(crate::StoreObjectForgetLookup {
            frontier: snapshot.frontier,
            outcome,
        })
    }

    pub async fn queued_gc_jobs(&self) -> Result<Vec<DurableJob>, StoreError> {
        self.read_live_state(|state, _| Ok(state.queued_gc_jobs()))
            .await
    }

    pub async fn procedure_restoration(
        &self,
        trigger: crate::projections::ProcedureRestorationTrigger,
        expected_frontier: u64,
    ) -> Result<Option<(JournalPayload, Option<&'static str>)>, StoreError> {
        self.read_live_state(move |state, _| {
            if state.committed_frontier() != expected_frontier {
                return Err(StoreError::StaleFrontier);
            }
            Ok(state.procedure_restoration(&trigger))
        })
        .await
    }

    pub async fn sync_frontier(&self) -> Result<u64, StoreError> {
        self.read_live_state(|state, _| Ok(state.committed_frontier()))
            .await
    }

    pub async fn proposal_review_snapshot(
        &self,
        id: evertrace_domain::ids::RevisionProposalId,
        revision: RevisionId,
        expected_frontier: u64,
        deadline: Instant,
    ) -> Result<Option<ProjectionSnapshot>, StoreError> {
        self.read_live_state(move |state, _| {
            state.proposal_review_snapshot(id, revision, expected_frontier, deadline)
        })
        .await
    }

    pub async fn project(&self) -> Result<ProjectionSnapshot, StoreError> {
        self.read_live_wal(|state, connection, cancel, _| {
            cancel.check()?;
            let frontier = state.committed_frontier();
            let rows = read_object_rows(connection)?;
            if frontier > 0 && rows.is_empty() && !state.snapshot_rows()?.is_empty() {
                return Err(StoreError::StoreCorrupt);
            }
            Ok(ProjectionSnapshot { frontier, rows })
        })
        .await
    }

    pub async fn project_current(&self) -> Result<CurrentFacts, StoreError> {
        if let Some(facts) = self.try_cached_project_current().await? {
            return Ok(facts);
        }
        let handle = self.clone();
        let fast = self
            .read_live_wal(move |state, connection, cancel, identity| {
                cancel.check()?;
                if !state.has_no_scope_purges() || !state.has_no_deleted_support_contracts() {
                    return Ok(None);
                }
                let frontier = state.committed_frontier();
                let other_rows = read_hot_boot_object_rows(connection)?;
                let facts =
                    CurrentFacts::from_state_and_other_rows(frontier, other_rows.clone(), state)?;
                handle.store_hot_boot_cache(identity, frontier, other_rows);
                Ok(Some(facts))
            })
            .await?;
        match fast {
            Some(facts) => Ok(facts),
            None => CurrentFacts::from_full_snapshot(self.project().await?),
        }
    }

    pub async fn project_at_frontier(
        &self,
        frontier: u64,
    ) -> Result<ProjectionSnapshot, StoreError> {
        self.read_live_wal(move |_state, connection, cancel, _| {
            cancel.check()?;
            let rows = read_rows_until(connection, frontier)?;
            if frontier > rows.last().map_or(0, |row| row.seq) {
                return Err(StoreError::InvalidInput);
            }
            let end = rows.partition_point(|row| row.seq <= frontier);
            if frontier > 0 && rows.get(end.saturating_sub(1)).map(|row| row.seq) != Some(frontier)
            {
                return Err(StoreError::StoreCorrupt);
            }
            crate::projections::reduce_journal(&rows[..end])
        })
        .await
    }

    pub async fn deletion_current_view(
        &self,
    ) -> Result<(u64, crate::purge::ObjectDeletionCurrentView), StoreError> {
        self.read_live_state(|state, _| {
            Ok((state.committed_frontier(), state.deletion_current_view()))
        })
        .await
    }

    pub async fn web_search_state_rows(&self) -> Result<(u64, Vec<ObjectRow>), StoreError> {
        self.read_live_wal(|state, connection, cancel, _| {
            cancel.check()?;
            let rows = crate::sqlite_state::read_non_source_data_object_rows(connection)?;
            Ok((state.committed_frontier(), rows))
        })
        .await
    }

    pub async fn web_search_candidate_context(
        &self,
        references: Vec<String>,
    ) -> Result<WebSearchCandidateContext, StoreError> {
        self.read_live_wal(move |state, connection, cancel, _| {
            cancel.check()?;
            let (row_ids, pending_episodes) = state.web_search_candidate_plan(&references)?;
            let rows = crate::sqlite_state::read_object_rows_by_ids(connection, &row_ids)?;
            let mut episode_obs_auth = BTreeMap::new();
            if !pending_episodes.is_empty() {
                let backing = state.cold_backing();
                let epoch = backing.map(|b| b.cache_epoch()).unwrap_or(0);
                let mut uncached = Vec::new();
                let mut needed_obs = Vec::new();
                for (ep_row_id, rev_id, obs_refs) in pending_episodes {
                    if let Some(auth) = backing.and_then(|b| b.get_cached_episode_obs_auth(&rev_id))
                    {
                        episode_obs_auth.insert(ep_row_id, auth);
                    } else {
                        needed_obs.extend(obs_refs.iter().copied());
                        uncached.push((ep_row_id, rev_id, obs_refs));
                    }
                }
                if !uncached.is_empty() {
                    let deadline = Instant::now() + std::time::Duration::from_secs(60);
                    let obs_map = crate::cold_facts::query_observation_source_instances(
                        connection,
                        &needed_obs,
                        cancel.flag(),
                        deadline,
                    )?;
                    for (ep_row_id, rev_id, obs_refs) in uncached {
                        let mut auth = crate::EpisodeObsAuth::default();
                        for obs_id in obs_refs {
                            match obs_map.get(&obs_id) {
                                Some(instance_id) => {
                                    auth.source_instances.insert(instance_id.clone());
                                }
                                None => {
                                    auth.missing_any = true;
                                    break;
                                }
                            }
                        }
                        if !auth.missing_any
                            && let Some(b) = backing
                        {
                            b.put_cached_episode_obs_auth(rev_id, auth.clone(), epoch);
                        }
                        episode_obs_auth.insert(ep_row_id, auth);
                    }
                }
            }
            Ok(WebSearchCandidateContext {
                rows,
                episode_obs_auth,
            })
        })
        .await
    }

    pub async fn committed_command(
        &self,
        command_id: CommandId,
    ) -> Result<Option<CommittedCommand>, StoreError> {
        self.read_live_wal(move |_state, connection, cancel, _| {
            cancel.check()?;
            let rows = read_committed_rows(connection, command_id)?;
            if rows.is_empty() {
                return Ok(None);
            }
            decode_committed_command(rows).map(Some)
        })
        .await
    }

    pub async fn committed_commands(
        &self,
        command_ids: Vec<CommandId>,
    ) -> Result<BTreeMap<CommandId, CommittedCommand>, StoreError> {
        if command_ids.len() > MAX_COMMITTED_COMMAND_READ {
            return Err(StoreError::StoreCorrupt);
        }
        self.read_live_wal(move |_state, connection, cancel, _| {
            cancel.check()?;
            let ids = command_ids.into_iter().collect::<BTreeSet<_>>();
            let mut result = BTreeMap::new();
            for id in ids {
                cancel.check()?;
                let rows = read_committed_rows(connection, id)?;
                if !rows.is_empty() {
                    result.insert(id, decode_committed_command(rows)?);
                }
            }
            Ok(result)
        })
        .await
    }

    pub async fn recall_current_contexts(
        &self,
        limit: usize,
        source_episode: Option<RevisionId>,
    ) -> Result<Vec<RecallCurrentContext>, StoreError> {
        self.read_live_state(move |state, _| match source_episode {
            Some(episode) => {
                state.recall_source_contexts(state.committed_frontier(), episode, limit)
            }
            None => state.recall_current_contexts(state.committed_frontier(), limit),
        })
        .await
    }

    pub async fn has_operations(&self) -> Result<bool, StoreError> {
        self.read_live_state(|state, _| Ok(state.has_operations()))
            .await
    }

    pub async fn observation_repository_scopes(
        &self,
        sources: BTreeSet<SourceObservationId>,
        deadline: Instant,
    ) -> Result<Option<ObservationRepositoryScopes>, StoreError> {
        self.read_live_state(move |state, _| {
            state.observation_repository_scopes(&sources, deadline)
        })
        .await
    }

    pub async fn repository_read_context(
        &self,
        ids: BTreeSet<RepositoryId>,
        filesystem: Option<FilesystemIdentity>,
    ) -> Result<RepositoryReadContext, StoreError> {
        self.read_live_state(move |state, _| match filesystem {
            Some(identity) => state.source_repository_read_context(identity, &ids),
            None => state.repository_read_context(&ids),
        })
        .await
    }

    pub async fn purged_repositories(
        &self,
        candidates: BTreeSet<RepositoryId>,
    ) -> Result<BTreeSet<RepositoryId>, StoreError> {
        self.read_live_state(move |state, _| {
            let repositories = candidates.into_iter().collect::<Vec<_>>();
            let mut purged = BTreeSet::new();
            for chunk in repositories.chunks(64) {
                let context = state.repository_read_context(&chunk.iter().copied().collect())?;
                purged.extend(context.purged);
            }
            Ok(purged)
        })
        .await
    }

    pub async fn inventory_context(
        &self,
        context: InventoryContext,
        job_id: Option<JobId>,
    ) -> Result<InventoryCurrentContext, StoreError> {
        self.read_live_state(move |state, _| state.inventory_context(&context, job_id))
            .await
    }

    pub async fn session_import_read_access_context(
        &self,
        source: String,
    ) -> Result<Option<SessionImportContext>, StoreError> {
        self.read_live_state(move |state, _| {
            state.session_import_read_access_context(state.committed_frontier(), &source)
        })
        .await
    }

    pub async fn session_import_context(
        &self,
        source: String,
        repository_locator: Option<(FilesystemIdentity, String)>,
    ) -> Result<Option<SessionImportContext>, StoreError> {
        self.read_live_state(move |state, _| {
            let frontier = state.committed_frontier();
            match repository_locator {
                Some((identity, common_dir)) => {
                    if common_dir.len() > 4096 || !std::path::Path::new(&common_dir).is_absolute() {
                        return Err(StoreError::InvalidInput);
                    }
                    state.session_import_context_with_repository(
                        frontier,
                        &source,
                        Some((identity, common_dir.as_str())),
                    )
                }
                None => state.session_import_context(frontier, &source),
            }
        })
        .await
    }

    pub async fn session_catalog_current_context(
        &self,
    ) -> Result<SessionCatalogCurrentContext, StoreError> {
        self.read_live_state(|state, _| state.session_catalog_current_context())
            .await
    }

    pub async fn source_observation_authority_context(
        &self,
        selector: SourceObservationRepositorySelector,
    ) -> Result<RepositoryReadContext, StoreError> {
        self.read_live_state(move |state, _| {
            state.source_observation_repository_read_context(&selector)
        })
        .await
    }

    pub async fn source_observation_revision_has_facts(
        &self,
        source: SourceInstanceId,
        revision: SourceRevision,
    ) -> Result<bool, StoreError> {
        self.read_live_state(move |state, _| {
            Ok(state.source_observation_revision_has_facts(&source, &revision))
        })
        .await
    }

    pub async fn source_ingest_watermark(
        &self,
        source: SourceInstanceId,
        revision: SourceRevision,
    ) -> Result<Option<crate::SourceIngestWatermark>, StoreError> {
        self.read_live_state(move |state, _| Ok(state.source_ingest_watermark(&source, &revision)))
            .await
    }

    pub async fn reconciliation_frontier_for_observations(
        &self,
        observation_ids: Vec<SourceObservationId>,
    ) -> Result<ReconciliationFrontier, StoreError> {
        let direct_ids = observation_ids.clone();
        if let Some(frontier) = self
            .read_live_state(move |state, _| {
                state.try_direct_reconciliation_frontier_for_observations(&direct_ids)
            })
            .await?
        {
            return Ok(frontier);
        }
        self.project_current()
            .await?
            .reconciliation_frontier_for_observations(&observation_ids)
    }

    pub async fn physical_normalization_state(
        &self,
        job_id: JobId,
        observation_id: SourceObservationId,
    ) -> Result<Option<PhysicalNormalizationState>, StoreError> {
        self.read_live_state(move |state, _| {
            state.try_physical_normalization_state(job_id, observation_id)
        })
        .await
    }

    pub async fn session_import_contexts(
        &self,
        after: Option<String>,
        limit: usize,
    ) -> Result<SessionImportSelection, StoreError> {
        self.read_live_state(move |state, _| {
            state.session_import_contexts(state.committed_frontier(), after.as_deref(), limit)
        })
        .await
    }

    pub async fn session_import_prefix_page(
        &self,
        request: SessionImportPrefixRequest,
    ) -> Result<SessionImportPrefixPage, StoreError> {
        self.read_live_state(move |state, _| {
            state.session_import_prefix_page(state.committed_frontier(), &request)
        })
        .await
    }

    pub async fn idle_checkpoint_current_context(
        &self,
        episodes: BTreeSet<WorkEpisodeId>,
    ) -> Result<Option<SegmentationReadContext>, StoreError> {
        self.read_live_state(move |state, _| state.idle_checkpoint_current_context(&episodes))
            .await
    }

    pub async fn phase_refinement_current_context(
        &self,
        episode: WorkEpisodeId,
    ) -> Result<Option<SegmentationReadContext>, StoreError> {
        self.read_live_state(move |state, _| state.phase_refinement_current_context(episode))
            .await
    }

    pub async fn segmentation_current_context(
        &self,
        after: u64,
    ) -> Result<Option<SegmentationReadContext>, StoreError> {
        self.read_live_state(move |state, _| state.segmentation_current_context(after))
            .await
    }

    pub async fn scope_current_context(
        &self,
        request: ScopeCurrentRequest,
    ) -> Result<ScopeCurrentContext, StoreError> {
        self.read_live_state(move |state, _| state.scope_current_context(&request))
            .await
    }

    pub async fn normal_search_current_context(
        &self,
        request: ScopeCurrentRequest,
    ) -> Result<NormalSearchReadContext, StoreError> {
        self.read_live_state(move |state, _| {
            let frontier = state.committed_frontier();
            let scope = state.scope_current_context(&request)?;
            let mut rows = state.normal_search_control_rows()?;
            normal_search_dedup_rows(&mut rows)?;
            normal_search_expand_dependencies(state, &mut rows, None)?;
            let scope_references = normal_search_permission_scope_references(&rows, None);
            rows.extend(state.normal_search_reference_rows(&scope_references, false)?);
            normal_search_dedup_rows(&mut rows)?;
            Ok(NormalSearchReadContext {
                frontier,
                scope,
                rows,
            })
        })
        .await
    }

    pub async fn normal_search_candidate_context(
        &self,
        request: &ScopeCurrentRequest,
        candidate: &crate::NormalSearchCandidateRequest,
    ) -> Result<NormalSearchReadContext, StoreError> {
        normal_search_validate_candidate_request(candidate)?;
        let request = request.clone();
        let candidate = candidate.clone();
        self.read_live_wal(move |state, connection, cancel, _| {
            cancel.check()?;
            let frontier = state.committed_frontier();
            let scope = state.scope_current_context(&request)?;
            let mut rows = state.normal_search_control_rows()?;
            let references = candidate.identifiers.iter().cloned().collect();
            rows.extend(state.normal_search_reference_rows(
                &references,
                candidate.include_derived_candidate_rows,
            )?);
            if candidate.include_procedure_route {
                rows.extend(read_normal_search_route_scope_rows(
                    connection,
                    candidate.task_id,
                    candidate.repository_id,
                    candidate.worktree_id,
                )?);
            }
            normal_search_dedup_rows(&mut rows)?;
            normal_search_expand_dependencies(state, &mut rows, Some(&candidate))?;
            let scope_references =
                normal_search_permission_scope_references(&rows, Some(&candidate));
            rows.extend(state.normal_search_reference_rows(&scope_references, false)?);
            normal_search_dedup_rows(&mut rows)?;
            Ok(NormalSearchReadContext {
                frontier,
                scope,
                rows,
            })
        })
        .await
    }

    pub async fn passive_source_current_context(
        &self,
        selection: PassiveSourceSelection,
    ) -> Result<PassiveSourceCurrentContext, StoreError> {
        self.read_live_state(move |state, _| state.passive_source_current_context(&selection))
            .await
    }

    pub async fn inbox_current_context(
        &self,
        after: Option<String>,
        limit: usize,
        proof_limit: usize,
    ) -> Result<InboxCurrentContext, StoreError> {
        self.read_live_state(move |state, _| {
            state.inbox_current_context(
                after.as_deref(),
                limit,
                proof_limit,
                state.has_failed_job(),
            )
        })
        .await
    }

    pub async fn current_negative_review_facts(
        &self,
        id: ProcedureNegativeEvidenceId,
        expected_frontier: u64,
        proof_limit: usize,
    ) -> Result<Option<NegativeReviewFacts>, StoreError> {
        self.read_live_state(move |state, _| {
            state.current_negative_review_facts(id, expected_frontier, proof_limit)
        })
        .await
    }

    pub async fn competing_selection_current(
        &self,
        revision: RevisionId,
        expected_frontier: u64,
    ) -> Result<CompetingSelectionCurrentView, StoreError> {
        self.read_live_state(move |state, _| {
            state.competing_selection_current(revision, expected_frontier)
        })
        .await
    }

    pub async fn mark_new_attempt_current(
        &self,
        revision: RevisionId,
    ) -> Result<Option<MarkNewAttemptCurrentView>, StoreError> {
        self.read_live_state(move |state, _| state.mark_new_attempt_current(revision))
            .await
    }

    pub async fn compiled_directory_context(
        &self,
        query: CompiledProjectionQuery,
        after: Option<String>,
        limit: usize,
    ) -> Result<CompiledDirectoryContext, StoreError> {
        let CompiledProjectionQuery::Directory { projection, .. } = query else {
            return Err(StoreError::InvalidInput);
        };
        self.read_live_wal(move |state, connection, cancel, _| {
            cancel.check()?;
            state.compiled_directory_context(&query, after.as_deref(), limit, |key| {
                read_compiled_object_page(connection, projection, key)
            })
        })
        .await
    }

    pub async fn compiled_entries_context(
        &self,
        query: CompiledProjectionQuery,
        offset: u64,
        limit: usize,
    ) -> Result<CompiledEntriesContext, StoreError> {
        let CompiledProjectionQuery::Entries { ref reference, .. } = query else {
            return Err(StoreError::InvalidInput);
        };
        let reference = reference.clone();
        self.read_live_wal(move |state, connection, cancel, _| {
            cancel.check()?;
            let row = read_object_row(connection, &reference)?;
            state.compiled_entries_context(&query, row.as_ref(), offset, limit)
        })
        .await
    }

    pub async fn read_jobs(
        &self,
        query: Box<JobsReadQuery>,
        cancelled: Arc<AtomicBool>,
        config_hash: [u8; 32],
    ) -> Result<O<ObjectReadJobs>, StoreError> {
        self.read_live_state(move |state, binding| {
            if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(StoreError::Io);
            }
            let read_state = read_state_for_binding(state, binding, config_hash);
            let result = state.read_jobs(&query, read_state, &cancelled)?;
            if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(StoreError::Io);
            }
            Ok(result)
        })
        .await
    }

    pub async fn stored_fields_pair_context(
        &self,
        query: Box<RevisionCompareQuery>,
        cancelled: Arc<AtomicBool>,
        deadline: Instant,
        config_hash: [u8; 32],
    ) -> Result<O<Vec<StoredFieldsContext>>, StoreError> {
        self.read_live_state(move |state, binding| {
            let read_state = read_state_for_binding(state, binding, config_hash);
            let result =
                state.stored_fields_pair_context(&query, read_state, &cancelled, deadline)?;
            if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(StoreError::Io);
            }
            Ok(result)
        })
        .await
    }

    pub async fn stored_fields_context(
        &self,
        query: Box<ExactReadQuery>,
        cancelled: Arc<AtomicBool>,
        deadline: Instant,
        config_hash: [u8; 32],
    ) -> Result<O<StoredFieldsContext>, StoreError> {
        self.read_live_wal(move |state, connection, cancel, binding| {
            cancel.check()?;
            let read_state = read_state_for_binding(state, binding, config_hash);
            let mut budget = ReadDependencyBudget::default();
            let result = stored_fields_at_state_wal(
                state,
                connection,
                &query,
                read_state,
                &cancelled,
                deadline,
                &mut budget,
            )?;
            if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(StoreError::Io);
            }
            Ok(result)
        })
        .await
    }

    pub async fn read_reference_metadata_context(
        &self,
        reference: ExactRecordRef,
        after: Option<String>,
        limit: u16,
        cancelled: Arc<AtomicBool>,
        deadline: Instant,
        config_hash: [u8; 32],
    ) -> Result<O<ReferenceReadContext>, StoreError> {
        self.read_live_wal(move |state, connection, cancel, binding| {
            cancel.check()?;
            let read_state = read_state_for_binding(state, binding, config_hash);
            let mut budget = ReadDependencyBudget::default();
            if reference.revision_ref.is_none() {
                return Err(StoreError::InvalidInput);
            }
            let query = ExactReadQuery::Record(ExactRecordQuery {
                reference: reference.clone(),
                field: None,
                range: None,
                expected_data_identity: None,
                expected_selection: None,
            });
            let cached = if state
                .checkpoint_by_reference(&reference.stable_key)
                .is_some()
                || evertrace_domain::query::parse_operation_revision(query.lookup_ref()).is_some()
            {
                stored_fields_at_state_wal(
                    state,
                    connection,
                    &query,
                    read_state.clone(),
                    &cancelled,
                    deadline,
                    &mut budget,
                )?
            } else {
                state.stored_fields_context_with_budget(
                    query.lookup_ref(),
                    read_state.clone(),
                    &cancelled,
                    deadline,
                    &mut budget,
                    SupportRead::Frozen,
                )?
            };
            let source = if matches!(&cached, O::Page(context) if context.selected.is_none())
                && (query.lookup_ref().parse::<RevisionId>().is_ok()
                    || evertrace_domain::query::parse_worktree_revision(query.lookup_ref())
                        .is_some()
                    || evertrace_domain::query::parse_transition_revision(query.lookup_ref())
                        .is_some())
            {
                stored_fields_at_state_wal(
                    state,
                    connection,
                    &query,
                    read_state,
                    &cancelled,
                    deadline,
                    &mut budget,
                )?
            } else {
                cached
            };
            let source = match source {
                O::Page(source) => *source,
                O::TooLarge => return Ok(O::TooLarge),
                O::Conflict(frontier) => return Ok(O::Conflict(frontier)),
            };
            let predecessor = predecessor_revision_of_row(source.selected.as_ref())?;
            let historical = if let Some(revision) = predecessor {
                match historical_revision_row_wal(
                    state, connection, &revision, None, &cancelled, deadline,
                )? {
                    O::Page(row) => *row,
                    O::TooLarge => return Ok(O::TooLarge),
                    O::Conflict(frontier) => return Ok(O::Conflict(frontier)),
                }
            } else {
                None
            };
            let retained = historical.into_iter().collect::<Vec<_>>();
            let checkpoint_tools = if let Some(root) = source.selected.as_ref()
                && root.object_kind.as_deref() == Some("work_checkpoint")
            {
                read_checkpoint_tool_revisions(connection, root.source_event_seq)?
            } else {
                Vec::new()
            };
            let command_end = if needs_admission_command_end(source.selected.as_ref()) {
                let root = source.selected.as_ref().expect("checked");
                Some(read_admission_command_end(
                    connection,
                    root.source_event_seq,
                )?)
            } else {
                None
            };
            let context = state.reference_metadata_context(
                &reference,
                after.as_deref(),
                limit,
                source,
                budget,
                retained,
                &checkpoint_tools,
                command_end,
                |revision| {
                    historical_revision_row_wal(
                        state, connection, revision, None, &cancelled, deadline,
                    )
                },
                &cancelled,
                deadline,
            )?;
            if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(StoreError::Io);
            }
            Ok(context)
        })
        .await
    }

    pub async fn read_archive_metadata_context(
        &self,
        query: SourceArchiveQuery,
        after: Option<SourceArchivePosition>,
        limit: u16,
        cancelled: Arc<AtomicBool>,
        deadline: Instant,
        config_hash: [u8; 32],
    ) -> Result<O<(ObjectReadState, SourceArchiveMetadataContext)>, StoreError> {
        self.read_live_state(move |state, binding| {
            let read_state = read_state_for_binding(state, binding, config_hash);
            let context = state.source_archive_metadata(
                &query,
                after.as_ref(),
                limit,
                &cancelled,
                deadline,
            )?;
            if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(StoreError::Io);
            }
            Ok(match context {
                O::Page(context) => O::Page(Box::new((read_state, *context))),
                O::TooLarge => O::TooLarge,
                O::Conflict(frontier) => O::Conflict(frontier),
            })
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn read_session_episodes_metadata_context(
        &self,
        session_id: String,
        source_instance_id: Option<String>,
        after: Option<String>,
        limit: u16,
        descending: bool,
        cancelled: Arc<AtomicBool>,
        deadline: Instant,
        config_hash: [u8; 32],
    ) -> Result<
        O<(
            ObjectReadState,
            crate::projections::SessionEpisodesReadContext,
        )>,
        StoreError,
    > {
        self.read_live_state(move |state, binding| {
            let read_state = read_state_for_binding(state, binding, config_hash);
            let context = state.session_episodes_metadata(
                &session_id,
                source_instance_id.as_deref(),
                after.as_deref(),
                limit,
                descending,
                &cancelled,
                deadline,
            )?;
            if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(StoreError::Io);
            }
            Ok(match context {
                O::Page(context) => O::Page(Box::new((read_state, *context))),
                O::TooLarge => O::TooLarge,
                O::Conflict(frontier) => O::Conflict(frontier),
            })
        })
        .await
    }

    pub async fn read_scope_metadata_context(
        &self,
        query: ScopeDirectoryQuery,
        after: Option<String>,
        cancelled: Arc<AtomicBool>,
        deadline: Instant,
        config_hash: [u8; 32],
    ) -> Result<O<(ObjectReadState, ScopeDirectoryReadContext)>, StoreError> {
        self.read_live_state(move |state, binding| {
            let read_state = read_state_for_binding(state, binding, config_hash);
            let context = state.scope_directory_context(
                &query,
                after.as_deref(),
                64,
                deadline,
                &cancelled,
            )?;
            if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(StoreError::Io);
            }
            if !context.complete && context.parent_available || Instant::now() >= deadline {
                return Ok(O::TooLarge);
            }
            Ok(O::Page(Box::new((read_state, context))))
        })
        .await
    }

    pub async fn read_metadata_batch(
        &self,
        query: Box<MetadataBatchQuery>,
        cancelled: Arc<AtomicBool>,
        config_hash: [u8; 32],
        deadline: Instant,
    ) -> Result<O<ObjectReadBatch>, StoreError> {
        if !query.validate() {
            return Err(StoreError::InvalidInput);
        }
        let needs_times = query.items.iter().any(|item| match item {
            MetadataReadQuery::Memories { query, .. } => {
                query.time_range.is_some() || query.order.uses_event_time()
            }
            MetadataReadQuery::Work { query } | MetadataReadQuery::Review { query } => {
                query.time_range.is_some()
            }
            _ => false,
        });
        if needs_times {
            self.read_live_wal(move |state, connection, cancel, binding| {
                cancel.check()?;
                read_with_memory_journal_times(connection, |times| {
                    build_metadata_batch(
                        state,
                        binding,
                        &query,
                        &cancelled,
                        config_hash,
                        deadline,
                        Some(times),
                    )
                })
            })
            .await
        } else {
            self.read_live_state(move |state, binding| {
                build_metadata_batch(
                    state,
                    binding,
                    &query,
                    &cancelled,
                    config_hash,
                    deadline,
                    None,
                )
            })
            .await
        }
    }

    pub async fn reconciliation_frontier(
        &self,
        limit: usize,
    ) -> Result<ReconciliationFrontier, StoreError> {
        self.project_current().await?.reconciliation_frontier(limit)
    }

    pub async fn reconciliation_artifact_context(
        &self,
        descriptors: Vec<ReconciliationArtifactDescriptor>,
        limit: usize,
    ) -> Result<ReconciliationArtifactFrontier, StoreError> {
        self.project_current()
            .await?
            .reconciliation_artifact_context(&descriptors, limit)
    }
}

fn build_metadata_batch(
    state: &StoreState,
    binding: ReadBinding,
    query: &MetadataBatchQuery,
    cancelled: &AtomicBool,
    config_hash: [u8; 32],
    deadline: Instant,
    times: Option<&mut JournalTimeReader<'_>>,
) -> Result<O<ObjectReadBatch>, StoreError> {
    if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
        return Err(StoreError::Io);
    }
    let read_state = read_state_for_binding(state, binding, config_hash);
    if query
        .expected_frontier
        .is_some_and(|value| value != read_state.frontier)
        || query
            .expected_data_identity
            .is_some_and(|value| value != read_state.data_identity)
    {
        return Ok(O::Conflict(read_state.frontier));
    }
    build_metadata_batch_for_state(state, read_state, query, cancelled, deadline, times)
}

pub(crate) fn build_metadata_batch_for_state(
    state: &StoreState,
    read_state: ObjectReadState,
    query: &MetadataBatchQuery,
    cancelled: &AtomicBool,
    deadline: Instant,
    mut times: Option<&mut JournalTimeReader<'_>>,
) -> Result<O<ObjectReadBatch>, StoreError> {
    let mut items = Vec::with_capacity(query.items.len());
    for item in &query.items {
        if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(StoreError::Io);
        }
        if Instant::now() >= deadline {
            return Ok(O::TooLarge);
        }
        let page = match item {
            MetadataReadQuery::Scopes { .. }
            | MetadataReadQuery::Archive { .. }
            | MetadataReadQuery::SessionEpisodes { .. }
            | MetadataReadQuery::References { .. }
            | MetadataReadQuery::ProcedureUsages { .. }
            | MetadataReadQuery::RecallLedger { .. } => return Err(StoreError::InvalidInput),
            MetadataReadQuery::Sources {
                query,
                after,
                limit,
            } => {
                match state.source_metadata(query, after.as_deref(), *limit, cancelled, deadline)? {
                    O::Page(page) => MetadataReadPage::Sources { page },
                    O::TooLarge => return Ok(O::TooLarge),
                    O::Conflict(frontier) => return Ok(O::Conflict(frontier)),
                }
            }
            MetadataReadQuery::Revisions {
                reference,
                after,
                limit,
            } => match state.revision_metadata(
                reference,
                after.as_ref(),
                *limit,
                read_state.clone(),
                cancelled,
                deadline,
            )? {
                O::Page(page) => MetadataReadPage::Revisions { page },
                O::TooLarge => return Ok(O::TooLarge),
                O::Conflict(frontier) => return Ok(O::Conflict(frontier)),
            },
            MetadataReadQuery::Work { query } => {
                let context = state.memory_overview_work_context(
                    query,
                    times.as_deref_mut(),
                    Some(cancelled),
                )?;
                let records = context
                    .episodes
                    .into_iter()
                    .map(|row| {
                        let event = context.event_times.get(&row.source_event_seq).copied();
                        JournalWriter::metadata_record(&row, event)
                    })
                    .collect();
                MetadataReadPage::Work {
                    page: Box::new(ScopedWorkMetadata {
                        records,
                        scope_available: context.scope_available,
                        counts_complete: context.complete,
                        work_count: context.scope_available.then_some(context.work_count),
                        open_work_count: context.scope_available.then_some(context.open_work_count),
                        loop_count: context.scope_available.then_some(context.loop_count),
                        no_inputs: context.no_inputs,
                        last_run: context
                            .last_run
                            .map(serde_json::to_value)
                            .transpose()
                            .map_err(|_| StoreError::StoreCorrupt)?,
                        llm_enabled: None,
                        episode_enrichment_enabled: None,
                    }),
                }
            }
            MetadataReadQuery::Review { query } => {
                let context = state.memory_overview_review_context(
                    query,
                    64,
                    false,
                    times.as_deref_mut(),
                    Some(cancelled),
                )?;
                let records = context
                    .page
                    .items
                    .into_iter()
                    .map(|row| {
                        let event = context.event_times.get(&row.source_event_seq).copied();
                        JournalWriter::metadata_record(&row, event)
                    })
                    .collect();
                MetadataReadPage::Review {
                    page: Box::new(ScopedReviewMetadata {
                        records,
                        metadata_only_refs: context
                            .reasons
                            .iter()
                            .filter(|(_, reason)| reason.is_metadata_only())
                            .map(|(id, _)| id.clone())
                            .collect(),
                        scope_available: context.scope_available,
                        counts_complete: context.complete,
                        matching_count: context.count,
                        reasons: context.reasons,
                    }),
                }
            }
            MetadataReadQuery::Jobs {
                after,
                job_id,
                limit,
            } => {
                let jobs = JobsReadQuery {
                    expected_frontier: Some(read_state.frontier),
                    expected_data_identity: Some(read_state.data_identity),
                    after: *after,
                    job_id: *job_id,
                    limit: *limit,
                };
                match state.read_jobs(&jobs, read_state.clone(), cancelled)? {
                    O::Page(page) => MetadataReadPage::Jobs { page },
                    O::Conflict(frontier) => return Ok(O::Conflict(frontier)),
                    O::TooLarge => return Ok(O::TooLarge),
                }
            }
            MetadataReadQuery::Memories {
                query,
                after,
                limit,
            } => {
                let cursor = after
                    .as_deref()
                    .map(serde_json::from_str)
                    .transpose()
                    .map_err(|_| StoreError::InvalidInput)?;
                let context = state.memory_browse_context(
                    query,
                    cursor.as_ref(),
                    usize::from(*limit),
                    false,
                    times.as_deref_mut(),
                    Some(cancelled),
                )?;
                let records = context
                    .page
                    .items
                    .into_iter()
                    .map(|row| {
                        let event = context.event_times.get(&row.source_event_seq).copied();
                        JournalWriter::metadata_record(&row, event)
                    })
                    .collect();
                MetadataReadPage::Memories {
                    page: Box::new(MemoryMetadataPage {
                        query: query.clone(),
                        records,
                        total_count: context.total_count,
                        matching_count: context.matching_count,
                        scope_available: context.scope_available,
                        counts_complete: context.counts_complete,
                        unresolved_scope_count: context.unresolved_scope_count,
                        next_cursor: context.page.next_cursor,
                    }),
                }
            }
        };
        items.push(page);
    }
    let result = ObjectReadBatch {
        state: read_state,
        items,
    };
    if !result.validate() {
        return Ok(O::TooLarge);
    }
    if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
        return Err(StoreError::Io);
    }
    Ok(O::Page(Box::new(result)))
}
