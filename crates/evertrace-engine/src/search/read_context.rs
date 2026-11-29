//! Request-local read admission facts shared by native presentations, never a search cache.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};

use evertrace_domain::{
    error::ErrorCode,
    evidence::{SourceInstanceId, SourceReceipt, SourceRevision},
    ids::{ExperimentRunId, OperationId, RepositoryId, SourceObservationId, WorktreeId},
    query::{
        ExactFieldsQuery, ExactReadQuery, ExactRecordQuery, ExactRecordRef, MemoryScopeSelection,
        MetadataReadOutcome, RevisionOrderPosition,
    },
    revision::RevisionId,
    work::{AssignmentStatus, Attempt, ExperimentRun},
};
use evertrace_store::{
    JournalPayload, ObjectRow, ObjectRowClass, projections::StoredFieldsContext,
    search::RelationDirection,
};

use crate::{WriterHandle, repository::RepositoryReadAuthority};

/// Exact source inputs for one named current Work path. The rest of the lane is not an authorization operand.
pub(crate) struct LiveEpisodeRead {
    pub workstream_row: String,
    episode_revision: String,
    attempt_revision: String,
    pub sources: Option<BTreeSet<String>>,
}

#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
pub(crate) struct RelationArchiveBudget {
    encoded: u64,
    decoded: u64,
}

impl Default for RelationArchiveBudget {
    fn default() -> Self {
        use evertrace_capture::cas::{
            PROTECTED_CONTENT_MAX_DECODED_BYTES, PROTECTED_CONTENT_MAX_ENCODED_BYTES,
        };
        Self {
            encoded: PROTECTED_CONTENT_MAX_ENCODED_BYTES,
            decoded: PROTECTED_CONTENT_MAX_DECODED_BYTES,
        }
    }
}

impl LiveEpisodeRead {
    pub(crate) fn contains(&self, row: &ObjectRow) -> bool {
        match row.object_kind.as_deref() {
            Some("work_episode") => {
                row.current_revision_id.as_ref() == Some(&self.episode_revision)
            }
            Some("attempt") => row.current_revision_id.as_ref() == Some(&self.attempt_revision),
            _ => false,
        }
    }

    pub(crate) fn admitted(&self, revisions: &BTreeSet<String>) -> bool {
        revisions.contains(&self.episode_revision) || revisions.contains(&self.attempt_revision)
    }

    pub(crate) fn withhold(&self, revisions: &mut BTreeSet<String>) {
        revisions.remove(&self.episode_revision);
        revisions.remove(&self.attempt_revision);
    }

    pub(crate) async fn check_archive(
        &self,
        writer: &WriterHandle,
        cas_dir: &std::path::Path,
        index: &BTreeMap<&str, Vec<&ObjectRow>>,
        budget: &mut RelationArchiveBudget,
        deadline: Instant,
    ) -> bool {
        let Some(sources) = &self.sources else {
            return false;
        };
        check_relation_archive(sources, writer, cas_dir, index, budget, deadline).await
    }
}

/// Run only after source, repository and deletion authorization. Do not return or retain source bytes.
pub(crate) async fn check_relation_archive(
    sources: &BTreeSet<String>,
    writer: &WriterHandle,
    cas_dir: &std::path::Path,
    index: &BTreeMap<&str, Vec<&ObjectRow>>,
    budget: &mut RelationArchiveBudget,
    deadline: Instant,
) -> bool {
    use evertrace_domain::ids::SourceObservationId;
    let archives = || {
        sources
            .iter()
            .filter(|reference| reference.parse::<SourceObservationId>().is_ok())
            .map(|reference| {
                source_archive(reference, |key| match index.get(key)?.as_slice() {
                    [row] => Some(*row),
                    _ => None,
                })
            })
            .take(usize::from(evertrace_domain::query::METADATA_READ_LIMIT) + 1)
            .collect::<Option<Vec<_>>>()
    };
    let Some(archives) = archives() else {
        return false;
    };
    verify_source_archives(archives, writer, cas_dir, budget, deadline).await
}

async fn verify_source_archives(
    archives: Vec<SourceArchive>,
    writer: &WriterHandle,
    cas_dir: &std::path::Path,
    budget: &mut RelationArchiveBudget,
    deadline: Instant,
) -> bool {
    use evertrace_capture::cas::SourceArchiveVerifier;
    if archives.is_empty()
        || archives.len() > usize::from(evertrace_domain::query::METADATA_READ_LIMIT)
    {
        return false;
    }
    read_relation_archive(
        writer,
        cas_dir,
        budget,
        deadline,
        move |cas, remaining, check| {
            for (receipt, observation) in archives {
                let digest = receipt.cas_ref.parse()?;
                let mut source = SourceArchiveVerifier::new(&receipt, &observation)?;
                remaining.verify(cas, &digest, check, &mut |chunk| source.update(chunk))?;
                source.finish()?;
            }
            Ok(())
        },
    )
    .await
}

type ArchiveCheck<'a> = dyn FnMut() -> Result<(), evertrace_capture::CasError> + 'a;

impl RelationArchiveBudget {
    fn verify(
        &mut self,
        cas: &evertrace_capture::CasStore,
        digest: &evertrace_capture::CasDigest,
        check: &mut ArchiveCheck<'_>,
        visitor: &mut dyn FnMut(&[u8]) -> Result<(), evertrace_capture::CasError>,
    ) -> Result<(), evertrace_capture::CasError> {
        check()?;
        let window = cas.read_bounded_window_checked(
            digest,
            self.encoded,
            self.decoded,
            0..0,
            check,
            visitor,
        )?;
        self.encoded -= window.encoded_bytes;
        self.decoded -= window.total_bytes;
        Ok(())
    }
}

async fn read_relation_archive(
    writer: &WriterHandle,
    cas_dir: &std::path::Path,
    budget: &mut RelationArchiveBudget,
    deadline: Instant,
    verify: impl FnOnce(
        &evertrace_capture::CasStore,
        &mut RelationArchiveBudget,
        &mut ArchiveCheck<'_>,
    ) -> Result<(), evertrace_capture::CasError>
    + Send
    + 'static,
) -> bool {
    use evertrace_capture::{CasError, CasStore};
    let cas_dir = cas_dir.to_path_buf();
    let mut remaining = *budget;
    let read = writer
        .read_handle()
        .read_blocking(move |cancel| {
            let mut check = || {
                cancel.check().map_err(|_| CasError::ReadCancelled)?;
                if Instant::now() < deadline {
                    Ok(())
                } else {
                    Err(CasError::ReadCancelled)
                }
            };
            let result = CasStore::open_existing(cas_dir).and_then(|cas| {
                verify(&cas, &mut remaining, &mut check)?;
                check()
            });
            Ok((result, remaining))
        })
        .await;
    match read {
        Ok((Ok(()), remaining)) => {
            *budget = remaining;
            true
        }
        Ok((Err(CasError::NotFound), remaining)) => {
            // The missing file was detected before any bytes of it were read.
            *budget = remaining;
            false
        }
        _ => {
            // A failed verification may have consumed unreported bytes.
            *budget = RelationArchiveBudget {
                encoded: 0,
                decoded: 0,
            };
            false
        }
    }
}

fn current_search_row<'a>(
    index: &BTreeMap<&str, Vec<&'a ObjectRow>>,
    reference: &str,
    accepts_kind: impl Fn(&str) -> bool,
) -> Option<&'a ObjectRow> {
    let rows = index.get(reference)?;
    if rows.len() > usize::from(evertrace_domain::query::METADATA_READ_LIMIT) {
        return None;
    }
    rows.iter()
        .copied()
        .filter(|row| {
            row.row_class == Some(ObjectRowClass::Object)
                && row.object_kind.as_deref().is_some_and(&accepts_kind)
                && row.object_id.as_deref() == Some(reference)
        })
        .max_by_key(|row| row.source_event_seq)
}

fn current_search_fact<'a>(
    index: &BTreeMap<&str, Vec<&'a ObjectRow>>,
    reference: &str,
    kind: &str,
) -> Option<(&'a ObjectRow, JournalPayload)> {
    let head = current_search_row(index, reference, |actual| actual == kind)?;
    let payload: JournalPayload = serde_json::from_str(head.payload_json.as_deref()?).ok()?;
    payload.validate().ok()?;
    Some((head, payload))
}

pub(crate) fn current_search_revision<'a>(
    index: &BTreeMap<&str, Vec<&'a ObjectRow>>,
    reference: &str,
) -> Option<&'a str> {
    let row = current_search_row(
        index,
        reference,
        evertrace_domain::query::is_searchable_object_kind,
    )?;
    row.current_revision_id
        .as_deref()
        .filter(|revision| *revision != reference)
}

/// A validated HostOccurrence identity includes its correlation class. Do not time-slice that immutable field by
/// event ordinal: a valid Operation and its occurrence may appear in either order within their atomic command.
pub(crate) fn recorded_operation_correlation(
    index: &BTreeMap<&str, Vec<&ObjectRow>>,
    occurrence_id: evertrace_domain::ids::HostOccurrenceId,
) -> Option<evertrace_domain::evidence::CorrelationStrength> {
    let (_, JournalPayload::HostOccurrenceNormalized(occurrence)) =
        current_search_fact(index, &occurrence_id.to_string(), "host_occurrence")?
    else {
        return None;
    };
    (occurrence.host_occurrence_id == occurrence_id).then_some(occurrence.correlation_strength)
}

/// Index the already validated binding history for one search, not the Operation's physical lineage.
#[derive(Default)]
pub(crate) struct SearchAssignments<'a> {
    history: BTreeMap<(OperationId, u64), (&'a ObjectRow, AssignmentStatus)>,
}

impl<'a> SearchAssignments<'a> {
    pub(crate) fn at_frontier(
        snapshot: &'a evertrace_store::ProjectionSnapshot,
        deadline: Instant,
    ) -> Option<Self> {
        let mut history = BTreeMap::new();
        let mut bytes = evertrace_store::projections::READ_DEPENDENCY_BYTES;
        for row in snapshot.data_rows() {
            if Instant::now() >= deadline {
                return None;
            }
            if row.object_kind.as_deref() != Some("work_binding") {
                continue;
            }
            let raw = row.payload_json.as_deref()?;
            bytes = bytes.checked_sub(raw.len() as u64)?;
            let JournalPayload::WorkBindingRecorded(binding) = serde_json::from_str(raw).ok()?
            else {
                return None;
            };
            let key = (binding.operation_id, row.source_event_seq);
            if history
                .insert(key, (row, binding.assignment_status))
                .is_some()
            {
                return None;
            }
        }
        Some(Self { history })
    }

    pub(crate) fn through(
        &self,
        operation: OperationId,
        through: u64,
    ) -> Option<(&'a ObjectRow, AssignmentStatus)> {
        self.history
            .range((operation, 0)..=(operation, through))
            .next_back()
            .map(|(_, fact)| *fact)
    }
}

/// The current pointer and the Episode's parent must agree. This is not evidence of completed work.
pub(crate) fn current_workstream_episode(
    work: &evertrace_domain::work::Workstream,
    episode: &evertrace_domain::work::WorkEpisode,
) -> bool {
    !work.status.is_terminal()
        && work.active_episode_id == Some(episode.episode_id)
        && work.workstream_id == episode.workstream_id
        && work.task_id == episode.task_id
        && work.repository_instance_id == episode.repository_instance_id
        && work.active_worktree_instance_id == episode.worktree_instance_id
        && work.phase_contract == episode.phase_contract
        && episode.lifecycle_status == evertrace_domain::work::EpisodeLifecycle::Open
        && episode.boundary_candidate.is_none()
        && !episode.capture_receipt_revision_ids.is_empty()
        && !episode.execution_lane_ids.is_empty()
}

impl LiveEpisodeRead {
    pub(crate) fn for_relation(
        snapshot: &evertrace_store::ProjectionSnapshot,
        index: &BTreeMap<&str, Vec<&ObjectRow>>,
        facets: &evertrace_domain::query::QueryFacetSet,
        selection: evertrace_domain::query::MemoryScopeSelection,
        deadline: Instant,
    ) -> Option<Self> {
        use evertrace_domain::{
            evidence::PairingState,
            ids::{SourceObservationId, WorkstreamId},
            query::{MemoryScopeSelection as Scope, TemporalMode},
            work::*,
        };
        if facets.temporal_mode != TemporalMode::Current
            || !facets.temporal_qualifiers.is_empty()
            || !facets.relation_requirements.iter().any(|kind| {
                matches!(
                    kind.as_str(),
                    "episode_to_workstream" | "episode_to_attempt"
                )
            })
        {
            return None;
        }
        let [anchor] = facets.target_anchors.as_slice() else {
            return None;
        };
        let stream_id = anchor.parse::<WorkstreamId>().ok()?;
        let current = |reference: &str, kind: &str| current_search_fact(index, reference, kind);
        let (stream_row, JournalPayload::WorkstreamRecorded(work)) = current(anchor, "workstream")?
        else {
            return None;
        };
        let repository = work.repository_instance_id?;
        let tree = work.active_worktree_instance_id?;
        let in_scope = match selection {
            Scope::All => true,
            Scope::Task { task_id } => task_id == work.task_id,
            Scope::Repository { repository_id } => repository_id == repository,
            Scope::Worktree { worktree_id } => worktree_id == tree,
            Scope::Global | Scope::Unassigned => false,
        };
        if !in_scope {
            return None;
        }
        let episode_id = work.active_episode_id?;
        let (episode_row, JournalPayload::WorkEpisodeRecorded(episode)) =
            current(&episode_id.to_string(), "work_episode")?
        else {
            return None;
        };
        let [attempt_id] = episode.attempt_ids.as_slice() else {
            return None;
        };
        let (attempt_row, JournalPayload::AttemptRecorded(attempt)) =
            current(&attempt_id.to_string(), "attempt")?
        else {
            return None;
        };
        // This path supports an open plan, not completed work, a verifier, a recovered lane or a whole lane read.
        if work.workstream_id != stream_id
            || !current_workstream_episode(&work, &episode)
            || attempt.attempt_id != *attempt_id
            || attempt.workstream_id != stream_id
            || attempt.task_id != work.task_id
            || attempt.episode_id != Some(episode_id)
            || attempt.repository_instance_id != Some(repository)
            || attempt.worktree_instance_ids.as_slice() != [tree]
            || !episode.operation_burst_refs.is_empty()
            || !episode.open_loops.is_empty()
            || !episode.checkpoint_refs.is_empty()
            || !episode.competing_attempt_group_ids.is_empty()
            || !episode.worktree_transition_refs.is_empty()
            || !episode.interruption_refs.is_empty()
            || !episode.completed_outcome_refs.is_empty()
            || !episode.selected_outcome_refs.is_empty()
            || !episode.verification_refs.is_empty()
            || !episode.segmentation_correction_refs.is_empty()
            || !episode.capture_gap_refs.is_empty()
            || !episode.capture_outage_refs.is_empty()
            || !episode.semantic_digest_refs.is_empty()
            || !episode.failure_refs.is_empty()
            || !episode.work_artifact_refs.is_empty()
            || !episode.experiment_run_refs.is_empty()
            || attempt.lifecycle_status != AttemptLifecycleStatus::Active
            || attempt.execution_status != AttemptExecutionStatus::Proposed
            || attempt.outcome_state != AttemptOutcomeState::Unknown
            || !attempt.experiment_run_ids.is_empty()
            || attempt.verification != AttemptVerification::Unverified
            || attempt.adoption_status != AttemptAdoptionStatus::None
            || !attempt.execution_lane_ids.is_empty()
            || !attempt.work_binding_revision_refs.is_empty()
            || attempt.resume_state_assessment.is_some()
            || !attempt.composed_from_attempt_ids.is_empty()
            || !attempt.competing_group_ids.is_empty()
            || !attempt.worktree_transition_refs.is_empty()
            || !attempt.local_outcome_refs.is_empty()
            || attempt.strategy_contract.search_policy_ref.is_some()
            || attempt.strategy_contract.objective_ref.is_some()
        {
            return None;
        }
        let task_key = work.task_id.to_string();
        let mut bindings = BTreeMap::new();
        let count_limit = usize::from(evertrace_domain::query::METADATA_READ_LIMIT);
        let mut budget = count_limit;
        let mut bytes = evertrace_store::projections::READ_DEPENDENCY_BYTES;
        for row in snapshot.data_rows() {
            if Instant::now() >= deadline {
                return None;
            }
            if row.object_kind.as_deref() != Some("work_binding")
                || row.workstream_id.as_deref() != Some(anchor.as_str())
            {
                continue;
            }
            budget = budget.checked_sub(1)?;
            let payload = row.payload_json.as_deref()?;
            bytes = bytes.checked_sub(payload.len() as u64)?;
            let JournalPayload::WorkBindingRecorded(binding) =
                serde_json::from_str(payload).ok()?
            else {
                return None;
            };
            // Store admission locks an assigned Episode across successors and verifies its reciprocal scope.
            if binding.primary_binding.episode_id != Some(episode_id) {
                continue;
            }
            binding.validate().ok()?;
            if row.task_id.as_deref() != Some(task_key.as_str())
                || binding.primary_binding.workstream_id != Some(stream_id)
                || binding.primary_binding.task_id != Some(work.task_id)
            {
                return None;
            }
            match bindings.entry(binding.operation_id) {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(binding);
                }
                std::collections::btree_map::Entry::Occupied(mut entry) => {
                    if entry.get().revision_generation == binding.revision_generation {
                        return None;
                    }
                    if entry.get().revision_generation < binding.revision_generation {
                        entry.insert(binding);
                    }
                }
            }
        }
        if bindings.is_empty() || work.worktree_lineage_refs.is_empty() {
            return None;
        }
        let sources = (|| {
            let mut evidence = BTreeSet::new();
            let entry = episode.entry_worktree_snapshot_id?;
            let (_, JournalPayload::WorktreeSnapshotRecorded(pinned)) =
                current(&entry.to_string(), "worktree_snapshot")?
            else {
                return None;
            };
            if pinned.worktree_snapshot_id != entry || pinned.worktree_instance_id != tree {
                return None;
            }
            let mut sources = BTreeSet::from([entry.to_string()]);
            let source_is_present = |reference: &str| {
                matches!(current(reference, "source_observation"), Some((_, JournalPayload::SourceObservationRecorded(value)))
                if reference.parse::<SourceObservationId>().ok() == Some(value.source_observation_id))
            };
            for binding in bindings.into_values() {
                if binding.assignment_status != AssignmentStatus::Resolved
                    || binding.scope_effect_refs.is_empty()
                    || !binding.secondary_bindings.is_empty()
                    || binding
                        .primary_binding
                        .attempt_id
                        .is_some_and(|id| id != *attempt_id)
                    || binding.primary_binding.experiment_run_id.is_some()
                    || binding.primary_binding.competing_group_id.is_some()
                {
                    return None;
                }
                let (_, JournalPayload::OperationDerived(operation)) =
                    current(&binding.operation_id.to_string(), "operation")?
                else {
                    return None;
                };
                if operation.operation_id != binding.operation_id
                    || operation.pairing_state == PairingState::Conflicted
                    || !operation
                        .execution_lane_id
                        .is_some_and(|lane| episode.execution_lane_ids.contains(&lane))
                {
                    return None;
                }
                for observation in operation
                    .input_source_observation_refs
                    .iter()
                    .chain(&operation.result_source_observation_refs)
                {
                    let reference = observation.to_string();
                    if !source_is_present(&reference) {
                        return None;
                    }
                    sources.insert(reference);
                }
                for id in &binding.scope_effect_refs {
                    let reference = id.to_string();
                    let (_, JournalPayload::ScopeEffectDerived(effect)) =
                        current(&reference, "scope_effect")?
                    else {
                        return None;
                    };
                    if effect.scope_effect_id != *id
                        || !operation.scope_effect_ids.contains(id)
                        || effect.operation_id != binding.operation_id
                        || effect.repository_instance_id != Some(repository)
                        || effect.worktree_instance_id != Some(tree)
                    {
                        return None;
                    }
                    sources.insert(reference);
                    for observation in effect.evidence_refs {
                        let reference = observation.to_string();
                        if !source_is_present(&reference) {
                            return None;
                        }
                        sources.insert(reference);
                    }
                }
                for reference in binding.evidence_refs {
                    if !source_is_present(&reference) {
                        return None;
                    }
                    evidence.insert(reference);
                }
                if evidence.len() + sources.len() > count_limit {
                    return None;
                }
            }
            if !work
                .worktree_lineage_refs
                .iter()
                .all(|reference| evidence.contains(reference))
            {
                return None;
            }
            sources.extend(evidence);
            Some(sources)
        })();
        Some(Self {
            workstream_row: stream_row.row_id.clone(),
            episode_revision: episode_row.current_revision_id.clone()?,
            attempt_revision: attempt_row.current_revision_id.clone()?,
            sources,
        })
    }
}

pub(crate) fn named_assignment_attempt(
    attempt: &evertrace_domain::work::Attempt,
    episode: evertrace_domain::ids::WorkEpisodeId,
) -> bool {
    attempt.episode_id == Some(episode)
        && attempt.execution_status != evertrace_domain::work::AttemptExecutionStatus::Proposed
        && attempt.work_binding_revision_refs.len()
            <= usize::from(evertrace_domain::query::METADATA_READ_LIMIT)
}

/// Check the shared physical witness after the reader has identified the current binding for its Operation.
pub(crate) fn current_assignment_witness(
    index: &BTreeMap<&str, Vec<&ObjectRow>>,
    attempt: &evertrace_domain::work::Attempt,
    binding: &evertrace_domain::work::WorkBindingRevision,
    deadline: Instant,
) -> Option<BTreeSet<String>> {
    use evertrace_domain::{query::METADATA_READ_LIMIT, work::AssignmentStatus};
    let owner = &binding.primary_binding;
    if binding.assignment_status != AssignmentStatus::Resolved
        || owner.episode_id != attempt.episode_id
        || owner.attempt_id != Some(attempt.attempt_id)
        || owner.task_id != Some(attempt.task_id)
        || owner.workstream_id != Some(attempt.workstream_id)
    {
        return None;
    }
    let (_, operation) = current_paired_execution(binding.operation_id, index)?;
    let mut sources = BTreeSet::new();
    for source in binding
        .evidence_refs
        .iter()
        .cloned()
        .chain(binding.scope_effect_refs.iter().map(ToString::to_string))
        .chain(
            operation
                .input_source_observation_refs
                .iter()
                .chain(&operation.result_source_observation_refs)
                .map(ToString::to_string),
        )
    {
        sources.insert(source);
        if sources.len() > usize::from(METADATA_READ_LIMIT) || Instant::now() >= deadline {
            return None;
        }
    }
    Some(sources)
}

/// Only admit the current assignment of the named Operation, not the newest one mentioning a given effect.
pub(crate) async fn current_operation_binding<'a>(
    search: &evertrace_store::SearchIndex,
    index: &BTreeMap<&str, Vec<&'a ObjectRow>>,
    facets: &evertrace_domain::query::QueryFacetSet,
    frontier: u64,
    deadline: Instant,
) -> Option<&'a ObjectRow> {
    use evertrace_domain::{ids::OperationId, query::TemporalMode};
    if facets.temporal_mode != TemporalMode::Current
        || !facets.temporal_qualifiers.is_empty()
        || !facets
            .relation_requirements
            .iter()
            .any(|kind| kind == super::BINDING_EFFECT_RELATION)
    {
        return None;
    }
    let [operation] = facets.target_anchors.as_slice() else {
        return None;
    };
    let operation_id = operation.parse::<OperationId>().ok()?;
    let refs = operation_binding_references(search, operation, frontier).await?;
    select_operation_binding(operation_id, &refs, index, frontier, deadline)
}

pub(crate) async fn operation_binding_references(
    search: &evertrace_store::SearchIndex,
    operation: &str,
    frontier: u64,
) -> Option<Vec<String>> {
    let neighbours = {
        let snapshot = search
            .snapshot_after_validated_frontier(frontier)
            .await
            .ok()?;
        if snapshot.frontier() != frontier || snapshot.authoritative_frontier() != frontier {
            return None;
        }
        snapshot
            .adjacent_relations(
                &[operation.to_owned()],
                &["operation_to_binding_revision".into()],
                RelationDirection::Outgoing,
                65,
            )
            .await
            .ok()??
            .edges
    };
    if neighbours.len() > 64 {
        return None;
    }
    neighbours
        .into_iter()
        .map(|edge| {
            (edge.source_id.as_deref() == Some(operation))
                .then_some(edge.target_id)
                .flatten()
        })
        .collect()
}

pub(crate) fn select_operation_binding<'a>(
    operation_id: evertrace_domain::ids::OperationId,
    references: &[String],
    index: &BTreeMap<&str, Vec<&'a ObjectRow>>,
    frontier: u64,
    deadline: Instant,
) -> Option<&'a ObjectRow> {
    use evertrace_domain::work::AssignmentStatus;
    let mut rows = Vec::new();
    let mut bytes = evertrace_store::projections::READ_DEPENDENCY_BYTES;
    for reference in references {
        if Instant::now() >= deadline {
            return None;
        }
        let [row] = index.get(reference.as_str())?.as_slice() else {
            return None;
        };
        if row.object_kind.as_deref() != Some("work_binding")
            || row.object_id.as_ref() != Some(reference)
        {
            return None;
        }
        bytes = bytes.checked_sub(row.payload_json.as_ref()?.len() as u64)?;
        rows.push((*row).clone());
    }
    let view = evertrace_store::WorkBindingCurrentView::from_rows(frontier, &rows).ok()?;
    if view.bindings.len() != 1 {
        return None;
    }
    let binding = view.bindings.get(&operation_id)?;
    if binding.assignment_status != AssignmentStatus::Resolved {
        return None;
    }
    let [row] = index
        .get(binding.work_binding_revision_id.to_string().as_str())?
        .as_slice()
    else {
        return None;
    };
    Some(*row)
}

pub(crate) fn physical_read_index(rows: &[ObjectRow]) -> BTreeMap<&str, Vec<&ObjectRow>> {
    let mut index = BTreeMap::<&str, Vec<&ObjectRow>>::new();
    for row in rows {
        for key in [
            Some(row.row_id.as_str()),
            row.object_id.as_deref(),
            row.current_revision_id.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            let entries = index.entry(key).or_default();
            if entries.last().is_none_or(|last| last.row_id != row.row_id) {
                entries.push(row);
            }
        }
    }
    index
}

pub(crate) struct OperationRead<'a> {
    operation: &'a ObjectRow,
    effects: Vec<(&'a ObjectRow, evertrace_domain::evidence::ScopeEffect)>,
    covers_operation: bool,
    current: bool,
    pub sources: BTreeSet<String>,
    pub physical_sources: BTreeSet<String>,
}

impl OperationRead<'_> {
    fn shard(
        &self,
    ) -> Option<(
        Option<evertrace_domain::ids::RepositoryId>,
        Option<evertrace_domain::ids::WorktreeId>,
    )> {
        let (_, first) = self.effects.first()?;
        let key = (first.repository_instance_id, first.worktree_instance_id);
        (self.covers_operation
            && self.effects.iter().all(|(_, effect)| {
                (effect.repository_instance_id, effect.worktree_instance_id) == key
            }))
        .then_some(key)
    }

    fn matches_physical_scope(
        &self,
        selection: evertrace_domain::query::MemoryScopeSelection,
    ) -> bool {
        use evertrace_domain::query::MemoryScopeSelection as Scope;
        let Some((Some(repo), tree)) = self.shard() else {
            return false;
        };
        match selection {
            Scope::Repository { repository_id } => repository_id == repo,
            Scope::Worktree { worktree_id } => Some(worktree_id) == tree,
            _ => false,
        }
    }

    fn rows(&self) -> impl Iterator<Item = &ObjectRow> {
        std::iter::once(self.operation).chain(self.effects.iter().map(|(row, _)| *row))
    }

    pub(crate) fn contains(&self, reference: &str) -> bool {
        self.rows()
            .any(|row| row.current_revision_id.as_deref() == Some(reference))
    }

    pub(crate) fn effect_path(
        &self,
        rows: Vec<evertrace_store::SearchProjectionRow>,
    ) -> Option<(Vec<ObjectRow>, RelationRead)> {
        let root = self.operation.current_revision_id.as_ref()?;
        let edges = rows
            .iter()
            .skip(1)
            .map(|row| {
                Some((
                    root.clone(),
                    row.candidate_id.clone()?,
                    super::OPERATION_EFFECT_RELATION.to_owned(),
                ))
            })
            .collect::<Option<_>>()?;
        Some((
            self.rows().cloned().collect(),
            RelationRead {
                rows,
                edges,
                missing: BTreeSet::new(),
            },
        ))
    }

    pub(crate) fn repository_operands(&self) -> Option<Vec<evertrace_store::SearchProjectionRow>> {
        let (repository, worktree) = self.shard()?;
        self.operands(
            &None,
            &Some(repository?.to_string()),
            &worktree.map(|id| id.to_string()),
        )
    }

    fn operands(
        &self,
        task: &Option<String>,
        repository: &Option<String>,
        worktree: &Option<String>,
    ) -> Option<Vec<evertrace_store::SearchProjectionRow>> {
        self.rows()
            .map(|row| {
                let mut source = evertrace_store::query::canonical_physical_source(
                    row,
                    self.current || row != self.operation,
                )
                .ok()?;
                source.task_id.clone_from(task);
                source.repository_id.clone_from(repository);
                source.worktree_id.clone_from(worktree);
                Some(source)
            })
            .collect()
    }

    /// Exact-only operands for a single physical shard. Indexed rows and durable coordinates stay unchanged.
    pub(crate) fn scoped_operands(
        &self,
        selection: evertrace_domain::query::MemoryScopeSelection,
        binding: &mut evertrace_store::SearchProjectionRow,
    ) -> Option<Vec<evertrace_store::SearchProjectionRow>> {
        use evertrace_domain::query::MemoryScopeSelection as Scope;
        if selection == Scope::All {
            return Some(Vec::new());
        }
        let (repo, tree) = self.shard()?;
        match selection {
            Scope::Repository { repository_id } if repo == Some(repository_id) => {}
            Scope::Worktree { worktree_id } if repo.is_some() && tree == Some(worktree_id) => {}
            Scope::Task { task_id }
                if binding.task_id.as_deref() == Some(task_id.to_string().as_str()) => {}
            _ => return None,
        }
        binding.repository_id = repo.map(|id| id.to_string());
        binding.worktree_id = tree.map(|id| id.to_string());
        self.operands(
            &binding.task_id,
            &binding.repository_id,
            &binding.worktree_id,
        )
    }
}

pub(crate) fn operation_binding_read<'a>(
    row: &ObjectRow,
    index: &BTreeMap<&str, Vec<&'a ObjectRow>>,
) -> Option<OperationRead<'a>> {
    use evertrace_domain::{ids::SourceObservationId, work::AssignmentStatus};
    let JournalPayload::WorkBindingRecorded(binding) =
        serde_json::from_str(row.payload_json.as_deref()?).ok()?
    else {
        return None;
    };
    if binding.assignment_status != AssignmentStatus::Resolved
        || binding.scope_effect_refs.is_empty()
    {
        return None;
    }
    let mut read = operation_read(
        binding.operation_id,
        Some(&binding.scope_effect_refs),
        index,
    )?;
    read.sources.extend(binding.evidence_refs.iter().cloned());
    (row.task_id.as_deref()
        == binding
            .primary_binding
            .task_id
            .map(|id| id.to_string())
            .as_deref()
        && read
            .sources
            .iter()
            .all(|reference| reference.parse::<SourceObservationId>().is_ok()))
    .then_some(read)
}

/// Nominate the current physical revision in one recorded shard, independently of WorkBinding.
/// The caller rechecks access and archive closure.
pub(crate) fn repository_operation_read<'a>(
    selection: evertrace_domain::query::MemoryScopeSelection,
    facets: &evertrace_domain::query::QueryFacetSet,
    index: &BTreeMap<&str, Vec<&'a ObjectRow>>,
) -> Option<OperationRead<'a>> {
    use evertrace_domain::query::{
        MemoryScopeSelection as Scope, TemporalMode, parse_operation_revision,
    };
    if !matches!(selection, Scope::Repository { .. } | Scope::Worktree { .. })
        || !facets.temporal_qualifiers.is_empty()
        || (!facets.relation_requirements.is_empty()
            && !facets
                .relation_requirements
                .iter()
                .any(|kind| kind == super::OPERATION_EFFECT_RELATION))
    {
        return None;
    }
    let [anchor] = facets.target_anchors.as_slice() else {
        return None;
    };
    let (id, exact) = match (facets.temporal_mode, parse_operation_revision(anchor)) {
        (TemporalMode::Current | TemporalMode::Any, Some((id, _))) => (id, true),
        (TemporalMode::Current, None) => (anchor.parse().ok()?, false),
        _ => return None,
    };
    let read = operation_read(id, None, index)?;
    if exact && read.operation.current_revision_id.as_ref() != Some(anchor) {
        return None;
    }
    read.matches_physical_scope(selection).then_some(read)
}

fn current_paired_execution<'a>(
    operation_id: evertrace_domain::ids::OperationId,
    index: &BTreeMap<&str, Vec<&'a ObjectRow>>,
) -> Option<(&'a ObjectRow, Box<evertrace_domain::evidence::Operation>)> {
    let (row, JournalPayload::OperationDerived(operation)) =
        current_search_fact(index, &operation_id.to_string(), "operation")?
    else {
        return None;
    };
    if operation.operation_id != operation_id || !paired_execution(&operation, index) {
        return None;
    }
    Some((row, operation))
}

fn paired_execution(
    operation: &evertrace_domain::evidence::Operation,
    index: &BTreeMap<&str, Vec<&ObjectRow>>,
) -> bool {
    use evertrace_domain::evidence::{CorrelationStrength, NormalizationState, PairingState};
    let Some((_, JournalPayload::HostOccurrenceNormalized(occurrence))) = current_search_fact(
        index,
        &operation.host_occurrence_id.to_string(),
        "host_occurrence",
    ) else {
        return false;
    };
    let members: BTreeSet<_> = operation
        .input_source_observation_refs
        .iter()
        .chain(&operation.result_source_observation_refs)
        .copied()
        .collect();
    operation.pairing_state == PairingState::Paired
        && occurrence.pairing_state == PairingState::Paired
        && occurrence.host_occurrence_id == operation.host_occurrence_id
        && occurrence.correlation_strength == CorrelationStrength::Exact
        && occurrence.normalization_state != NormalizationState::NormalizationConflicted
        && occurrence.possible_duplicate_group_id.is_none()
        && occurrence
            .source_observation_refs
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            == members
}

fn operation_read<'a>(
    operation_id: evertrace_domain::ids::OperationId,
    selected: Option<&[evertrace_domain::ids::ScopeEffectId]>,
    index: &BTreeMap<&str, Vec<&'a ObjectRow>>,
) -> Option<OperationRead<'a>> {
    let (row, operation) = current_paired_execution(operation_id, index)?;
    physical_effect_read(row, &operation, selected, index, true)
}

fn physical_effect_read<'a>(
    operation_row: &'a ObjectRow,
    operation: &evertrace_domain::evidence::Operation,
    selected: Option<&[evertrace_domain::ids::ScopeEffectId]>,
    index: &BTreeMap<&str, Vec<&'a ObjectRow>>,
    current: bool,
) -> Option<OperationRead<'a>> {
    let selected = selected.unwrap_or(&operation.scope_effect_ids);
    if selected.is_empty()
        || selected.len() > usize::from(evertrace_domain::query::METADATA_READ_LIMIT)
    {
        return None;
    }
    let mut physical_sources: BTreeSet<_> = operation
        .input_source_observation_refs
        .iter()
        .chain(&operation.result_source_observation_refs)
        .map(ToString::to_string)
        .collect();
    let mut effects = Vec::new();
    for id in selected {
        let reference = id.to_string();
        let [row] = index.get(reference.as_str())?.as_slice() else {
            return None;
        };
        let JournalPayload::ScopeEffectDerived(effect) =
            serde_json::from_str(row.payload_json.as_deref()?).ok()?
        else {
            return None;
        };
        if effect.scope_effect_id != *id
            || effect.validate().is_err()
            || effect.operation_id != operation.operation_id
            || !operation.scope_effect_ids.contains(id)
            || effect.evidence_refs.iter().any(|id| {
                !operation.input_source_observation_refs.contains(id)
                    && !operation.result_source_observation_refs.contains(id)
            })
        {
            return None;
        }
        physical_sources.extend(effect.evidence_refs.iter().map(ToString::to_string));
        effects.push((*row, *effect));
    }
    Some(OperationRead {
        operation: operation_row,
        effects,
        covers_operation: operation.scope_effect_ids.len() == selected.len(),
        current,
        sources: physical_sources.clone(),
        physical_sources,
    })
}

pub(crate) const ATTEMPT_RUN_RELATION: &str = "run_to_attempt";
pub(crate) const RUN_RESULT_RELATION: &str = "result_produced_by_run";

fn research_shard(
    selection: MemoryScopeSelection,
    row: &ObjectRow,
    attempt: &Attempt,
) -> Option<(RepositoryId, Option<WorktreeId>)> {
    let repository = row.repository_id.as_deref()?.parse().ok()?;
    match selection {
        MemoryScopeSelection::All => Some((repository, None)),
        MemoryScopeSelection::Task { task_id }
            if attempt.task_id == task_id
                && row.task_id.as_deref() == Some(task_id.to_string().as_str()) =>
        {
            Some((repository, None))
        }
        MemoryScopeSelection::Repository { repository_id } if repository == repository_id => {
            Some((repository, None))
        }
        MemoryScopeSelection::Worktree { worktree_id }
            if attempt.worktree_instance_ids.contains(&worktree_id) =>
        {
            Some((repository, Some(worktree_id)))
        }
        _ => None,
    }
}

pub(crate) fn research_run_binds(
    attempt: &evertrace_domain::work::Attempt,
    run: &evertrace_domain::work::ExperimentRun,
    snapshot: &evertrace_domain::repository::WorktreeSnapshot,
) -> bool {
    use evertrace_domain::{repository::SnapshotCaptureStatus, work::AttemptBindingStatus};
    run.validate().is_ok()
        && run.attempt_id == Some(attempt.attempt_id)
        && run.attempt_binding_status == AttemptBindingStatus::Resolved
        && run.workstream_id == attempt.workstream_id
        && run.strategy_contract_fingerprint == attempt.strategy_contract_fingerprint
        && run.code_snapshot_id == snapshot.worktree_snapshot_id
        && attempt
            .worktree_instance_ids
            .contains(&snapshot.worktree_instance_id)
        && snapshot.capture_status == SnapshotCaptureStatus::Complete
}

pub(crate) fn research_result_binds(
    result: &evertrace_domain::semantic::ResultEvidence,
    run: &evertrace_domain::work::ExperimentRun,
) -> bool {
    use evertrace_domain::{
        semantic::{EvidenceCompleteness, ResultScope},
        work::{RunContractValidity, RunExecutionStatus, RunObservability},
    };
    result.validate().is_ok()
        && result.result_scope == ResultScope::Complete
        && result.completeness == EvidenceCompleteness::Complete
        && result.experiment_run_id == run.run_id
        && result.experiment_run_revision_id == run.revision_id
        && run.observability == RunObservability::Full
        && run.execution_status == RunExecutionStatus::Completed
        && run.contract_validity == RunContractValidity::Valid
}

pub(crate) async fn check_research_archive(
    row: &ObjectRow,
    writer: &WriterHandle,
    cas_dir: &std::path::Path,
    index: &BTreeMap<&str, Vec<&ObjectRow>>,
    budget: &mut RelationArchiveBudget,
    deadline: Instant,
) -> bool {
    let Some(payload) = row
        .payload_json
        .as_deref()
        .and_then(|raw| serde_json::from_str(raw).ok())
    else {
        return false;
    };
    match payload {
        JournalPayload::ExperimentRunRecorded(run) => {
            let observations = run
                .source_receipt_refs
                .iter()
                .chain(&run.terminal_evidence_refs)
                .map(|id| {
                    let key = format!("object:evidence:source_receipt:{id}");
                    let [row] = index.get(key.as_str())?.as_slice() else {
                        return None;
                    };
                    let JournalPayload::SourceReceiptRecorded(receipt) =
                        serde_json::from_str(row.payload_json.as_deref()?).ok()?
                    else {
                        return None;
                    };
                    (receipt.source_receipt_id == *id)
                        .then(|| receipt.source_observation_id.to_string())
                })
                .collect::<Option<BTreeSet<_>>>();
            let Some(observations) = observations else {
                return false;
            };
            check_relation_archive(&observations, writer, cas_dir, index, budget, deadline).await
        }
        JournalPayload::ResultEvidenceRecorded(result) => {
            let revision = result.experiment_run_revision_id.to_string();
            let Some(rows) = index.get(revision.as_str()) else {
                return false;
            };
            let Some(row) = rows.iter().find(|row| {
                row.object_kind.as_deref() == Some("experiment_run")
                    && row.current_revision_id.as_ref() == Some(&revision)
            }) else {
                return false;
            };
            let Ok(JournalPayload::ExperimentRunRecorded(run)) = decode_search_work(row) else {
                return false;
            };
            reparse_research_result(writer, result, run, cas_dir, budget, deadline).await
        }
        _ => false,
    }
}

// The ordinary native producer can record a parsed result without a complete execution contract.
pub(crate) fn recorded_native_partial_result(
    result: &evertrace_domain::semantic::ResultEvidence,
) -> bool {
    use evertrace_domain::semantic::{EvidenceCompleteness, ResultScope};
    result.result_scope == ResultScope::Partial
        && result.completeness == EvidenceCompleteness::Incomplete
        && result.verifier_receipt.is_none()
        && !result.raw_cas_refs.is_empty()
        && evertrace_domain::work::is_native_test_parser(&result.parser_receipt.parser_version)
}

fn selected_result_inputs<'a>(
    row: &ObjectRow,
    inputs: &'a [ObjectRow],
) -> Option<(
    Box<evertrace_domain::semantic::ResultEvidence>,
    &'a ObjectRow,
    Box<evertrace_domain::work::ExperimentRun>,
)> {
    let JournalPayload::ResultEvidenceRecorded(result) = decode_search_work(row).ok()? else {
        return None;
    };
    let revision = result.experiment_run_revision_id.to_string();
    let run_row = inputs.iter().find(|row| {
        row.object_kind.as_deref() == Some("experiment_run")
            && row.current_revision_id.as_deref() == Some(revision.as_str())
    })?;
    let JournalPayload::ExperimentRunRecorded(run) = decode_search_work(run_row).ok()? else {
        return None;
    };
    Some((result, run_row, run))
}

/// Reparse an already authorized exact Result and its pinned Run under the caller's budget.
pub(crate) async fn reparse_selected_result(
    writer: &WriterHandle,
    context: &StoredFieldsContext,
    cas_dir: &std::path::Path,
    budget: &mut RelationArchiveBudget,
    deadline: Instant,
) -> bool {
    let Some((result, _, run)) = context
        .selected
        .as_ref()
        .and_then(|row| selected_result_inputs(row, &context.rows))
    else {
        return false;
    };
    reparse_research_result(writer, result, run, cas_dir, budget, deadline).await
}

// Search and work-action eligibility use the original parser and the same archive limits.
async fn reparse_research_result(
    writer: &WriterHandle,
    result: Box<evertrace_domain::semantic::ResultEvidence>,
    run: Box<evertrace_domain::work::ExperimentRun>,
    cas_dir: &std::path::Path,
    budget: &mut RelationArchiveBudget,
    deadline: Instant,
) -> bool {
    use crate::autoresearch::{read_result_cohort, result_reparse_limits};
    if !research_result_binds(&result, &run) {
        return false;
    }
    // Reserve the parser's bound for this result's inputs, not a full sixteen-input member.
    let (encoded_limit, decoded_limit) = result_reparse_limits(result.raw_cas_refs.len());
    let Some(encoded) = budget.encoded.checked_sub(encoded_limit) else {
        return false;
    };
    let Some(decoded) = budget.decoded.checked_sub(decoded_limit) else {
        return false;
    };
    *budget = RelationArchiveBudget { encoded, decoded };
    let cas_dir = cas_dir.to_owned();
    writer
        .read_handle()
        .read_blocking(move |cancel| {
            let verified = read_result_cohort(&cas_dir, &[(&result, &run)], &mut || {
                cancel
                    .check()
                    .map_err(|_| evertrace_capture::CasError::ReadCancelled)?;
                if Instant::now() >= deadline {
                    return Err(evertrace_capture::CasError::ReadCancelled);
                }
                Ok(())
            })
            .is_ok_and(|assessment| assessment.compatible);
            Ok(verified)
        })
        .await
        .unwrap_or_default()
}

pub(crate) const LINEAGE_RELATIONS: [&str; 2] = [
    evertrace_domain::query::TRANSITION_FROM_SNAPSHOT,
    evertrace_domain::query::TRANSITION_TO_SNAPSHOT,
];

pub(crate) struct LineageQuery {
    pub repository: evertrace_domain::ids::RepositoryId,
    pub worktree: Option<evertrace_domain::ids::WorktreeId>,
    pub revision: String,
    pub current: bool,
    pub requested: [bool; 2],
    pub verification: bool,
    pub current_only: bool,
}

#[derive(Clone, Default, PartialEq)]
pub(crate) struct RelationRead {
    pub rows: Vec<evertrace_store::SearchProjectionRow>,
    pub edges: Vec<(String, String, String)>,
    pub missing: BTreeSet<&'static str>,
}

impl RelationRead {
    pub(super) fn supplies(&self, kind: &str) -> bool {
        self.missing.contains(kind) || self.edges.iter().any(|(_, _, edge)| edge == kind)
    }

    pub(crate) fn covers(&self, reference: &str) -> bool {
        self.rows
            .iter()
            .any(|row| row.candidate_id.as_deref() == Some(reference))
    }
}

struct RecordedResearchRun {
    attempt: ObjectRow,
    attempt_current: bool,
    row: ObjectRow,
    run: Box<ExperimentRun>,
    current: bool,
    tree: WorktreeId,
    archive_intact: bool,
}

#[derive(Default, PartialEq)]
pub(crate) struct ScopedWorkRead {
    pub rows: Vec<ObjectRow>,
    pub path: RelationRead,
    pub archive_sources: BTreeSet<String>,
    pub archive_gap: bool,
    pub access_gap: bool,
}

impl ScopedWorkRead {
    pub(crate) fn revisions(&self) -> impl Iterator<Item = &String> {
        self.rows
            .iter()
            .filter_map(|row| row.current_revision_id.as_ref())
    }
}

/// Read the same object dependencies as corpus admission, plus Core's acknowledgement source.
pub(crate) fn support_snapshot_dependencies(
    row: &ObjectRow,
    payload: &JournalPayload,
) -> Option<BTreeSet<String>> {
    // A source summary's authorization covers a receipt range, not just its named operands.
    if matches!(payload, JournalPayload::SemanticDigestRecorded(digest) if digest.source_target.is_some())
    {
        return None;
    }
    let mut refs = evertrace_store::projections::read_dependencies_for(row, payload);
    if let JournalPayload::RevisionProposalRecorded(proposal) = payload
        && let Some(acceptance) = &proposal.acceptance
    {
        refs.insert(super::resolution::acceptance_source(&acceptance.authority_basis).to_string());
    }
    Some(refs)
}

/// Nominate direct observations for a closed support trace, not its authority closure.
pub(crate) fn support_observation_roots(
    snapshot: &evertrace_store::ProjectionSnapshot,
    index: &BTreeMap<&str, Vec<&ObjectRow>>,
    successor: &str,
    include_evidence: bool,
    deadline: Instant,
) -> Option<BTreeSet<String>> {
    use evertrace_domain::query::METADATA_READ_LIMIT;
    let root = exact_support_revision(index, successor)?;
    if !matches!(
        root.object_kind.as_deref(),
        Some("atom_revision" | "procedure_revision" | "core_membership")
    ) {
        return None;
    }
    let mut sources = BTreeSet::new();
    for row in snapshot.data_rows() {
        if Instant::now() >= deadline {
            return None;
        }
        match row.object_kind.as_deref() {
            // Recall may interpret other readable revisions in their original execution context.
            Some("recall_need" | evertrace_store::projections::RECALL_TRIGGER_INDEX_KIND) => {
                return None;
            }
            Some("global_support_contract") if include_evidence => {
                let JournalPayload::GlobalSupportContractRecorded(contract) =
                    serde_json::from_str(row.payload_json.as_deref()?).ok()?
                else {
                    return None;
                };
                if contract.successor_revision_or_membership_ref != successor {
                    continue;
                }
                for revision in &contract.support_revision_refs {
                    let Some(row) = exact_support_revision(index, &revision.to_string())
                        .filter(|row| row.object_kind.as_deref() == Some("atom_revision"))
                    else {
                        continue;
                    };
                    let JournalPayload::AtomRecorded(atom) =
                        serde_json::from_str(row.payload_json.as_deref()?).ok()?
                    else {
                        return None;
                    };
                    sources.extend(atom.source_observation_refs.iter().map(ToString::to_string));
                    if sources.len() > usize::from(METADATA_READ_LIMIT) {
                        return None;
                    }
                }
            }
            _ => (),
        }
    }
    Some(sources)
}

/// Resolve the frozen contract and current validation for one explicitly selected successor.
/// The caller still checks the archive of every eligible support revision before exposing hop two.
pub(crate) async fn global_support_path(
    index: &BTreeMap<&str, Vec<&ObjectRow>>,
    readable: &BTreeSet<String>,
    successor: &str,
    include_evidence: bool,
    candidate_limit: usize,
    access: &SearchReadAccess<'_>,
) -> Option<(RelationRead, BTreeMap<String, BTreeSet<String>>)> {
    let root = exact_support_operand(index, readable, successor)?;
    let kind = root.object_kind.as_deref()?;
    let contract_id = access
        .checked_support_root(successor, Some(kind))
        .await?
        .support_contract_ref?;
    let contract_ref = contract_id.to_string();
    let head = if include_evidence {
        access
            .check_exact_record(&contract_ref, &contract_ref, "global_support_contract")
            .await
            .ok()
            .and_then(|context| context.current_support_validation)
    } else {
        None
    };
    support_relations(
        index,
        readable,
        successor,
        contract_id,
        head,
        include_evidence,
        candidate_limit,
    )
}

fn exact_support_operand<'a>(
    index: &BTreeMap<&str, Vec<&'a ObjectRow>>,
    readable: &BTreeSet<String>,
    revision: &str,
) -> Option<&'a ObjectRow> {
    exact_support_revision(index, revision).filter(|_| readable.contains(revision))
}

fn exact_support_revision<'a>(
    index: &BTreeMap<&str, Vec<&'a ObjectRow>>,
    revision: &str,
) -> Option<&'a ObjectRow> {
    let mut rows = index
        .get(revision)?
        .iter()
        .copied()
        .filter(|row| row.current_revision_id.as_deref() == Some(revision));
    let row = rows.next()?;
    rows.next().is_none().then_some(row)
}

fn support_relations(
    index: &BTreeMap<&str, Vec<&ObjectRow>>,
    readable: &BTreeSet<String>,
    successor: &str,
    contract_id: evertrace_domain::revision::RevisionId,
    head: Option<evertrace_domain::revision::RevisionId>,
    include_evidence: bool,
    candidate_limit: usize,
) -> Option<(RelationRead, BTreeMap<String, BTreeSet<String>>)> {
    use evertrace_domain::{
        query::{METADATA_READ_LIMIT, SUCCESSOR_SUPPORT_CONTRACT, SUPPORT_CONTRACT_EVIDENCE},
        semantic::GlobalSupportState,
    };
    let exact = |id: &str| exact_support_operand(index, readable, id);
    let decode = |row: &ObjectRow| -> Option<JournalPayload> {
        let payload: JournalPayload = serde_json::from_str(row.payload_json.as_deref()?).ok()?;
        payload.validate().ok()?;
        Some(payload)
    };
    let contract_ref = contract_id.to_string();
    let row = exact(&contract_ref)?;
    let JournalPayload::GlobalSupportContractRecorded(contract) = decode(row)? else {
        return None;
    };
    if contract.successor_revision_or_membership_ref != successor
        || contract.support_contract_revision_id != contract_id
    {
        return None;
    }
    let bridge = evertrace_store::query::canonical_support_contract_source(row).ok()?;
    let mut path = RelationRead {
        rows: vec![bridge],
        edges: vec![(
            successor.into(),
            contract_ref.clone(),
            SUCCESSOR_SUPPORT_CONTRACT.into(),
        )],
        missing: BTreeSet::new(),
    };
    let mut archives = BTreeMap::new();
    if !include_evidence {
        return Some((path, archives));
    }
    // The current head belongs to the canonical reducer, never to an ordering over historical rows.
    let valid = head.and_then(|head| {
        let JournalPayload::GlobalSupportValidationRecorded(validation) =
            decode(exact(&head.to_string())?)?
        else {
            return None;
        };
        (validation.validation_revision_id == head
            && validation.support_contract_ref == contract.support_contract_revision_id
            && validation.successor_ref == successor
            && validation.state == GlobalSupportState::Valid
            && validation.surviving_support_refs.len()
                >= usize::from(
                    contract
                        .support_threshold_snapshot
                        .minimum_surviving_support,
                ))
        .then_some(validation)
    });
    if let Some(validation) = valid {
        let mut archive_refs_remaining = usize::from(METADATA_READ_LIMIT);
        for id in validation
            .surviving_support_refs
            .iter()
            .take(candidate_limit.saturating_sub(2))
        {
            let reference = id.to_string();
            let atom = exact(&reference).and_then(decode);
            let Some(JournalPayload::AtomRecorded(atom)) = atom.filter(|_| {
                contract.support_revision_refs.binary_search(id).is_ok()
                    && contract
                        .authorization_revision_refs
                        .binary_search(id)
                        .is_err()
            }) else {
                continue;
            };
            let direct = atom
                .source_observation_refs
                .iter()
                .map(ToString::to_string)
                .collect::<BTreeSet<_>>();
            if direct.is_empty()
                || !direct.is_subset(readable)
                || direct.len() > archive_refs_remaining
            {
                continue;
            }
            archive_refs_remaining -= direct.len();
            path.edges.push((
                contract_ref.clone(),
                reference.clone(),
                SUPPORT_CONTRACT_EVIDENCE.into(),
            ));
            archives.insert(reference, direct);
        }
        if archives.len() == validation.surviving_support_refs.len() {
            return Some((path, archives));
        }
    }
    path.missing.insert(SUPPORT_CONTRACT_EVIDENCE);
    Some((path, archives))
}

type SupportShard = (
    evertrace_domain::ids::RepositoryId,
    Option<evertrace_domain::ids::WorktreeId>,
    Option<evertrace_domain::ids::TaskId>,
);

#[derive(PartialEq)]
pub(crate) struct ScopedSupportTrace {
    pub path: RelationRead,
    pub rows: Vec<ObjectRow>,
    pub omitted: BTreeSet<String>,
    pub archive_gap: bool,
    archive_sources: BTreeSet<String>,
}

impl SearchReadAccess<'_> {
    /// Recheck only the facts carried by a sealed human support continuation.
    pub(crate) async fn support_cursor_trace(
        &self,
        successor: &str,
        include_evidence: bool,
        candidate_limit: usize,
        cas_dir: &std::path::Path,
        budget: &mut RelationArchiveBudget,
    ) -> Option<ScopedWorkRead> {
        let trace = Box::pin(self.read_support_trace(
            successor,
            None,
            include_evidence,
            candidate_limit,
            cas_dir,
            budget,
        ))
        .await?;
        Some(ScopedWorkRead {
            rows: trace.rows,
            path: trace.path,
            archive_sources: trace.archive_sources,
            archive_gap: trace.archive_gap,
            ..Default::default()
        })
    }

    /// MCP verifies the finite closure in its own scope before offering any Global operands.
    pub(crate) async fn scoped_support_trace(
        &self,
        successor: &str,
        shard: SupportShard,
        candidate_limit: usize,
        cas_dir: &std::path::Path,
        budget: &mut RelationArchiveBudget,
    ) -> Option<ScopedSupportTrace> {
        Box::pin(self.read_support_trace(
            successor,
            Some(shard),
            true,
            candidate_limit,
            cas_dir,
            budget,
        ))
        .await
    }

    async fn read_support_trace(
        &self,
        successor: &str,
        shard: Option<SupportShard>,
        include_evidence: bool,
        candidate_limit: usize,
        cas_dir: &std::path::Path,
        budget: &mut RelationArchiveBudget,
    ) -> Option<ScopedSupportTrace> {
        use evertrace_domain::query::{METADATA_READ_LIMIT, SUPPORT_CONTRACT_EVIDENCE};
        let root = Box::pin(self.checked_support_root(successor, None)).await?;
        let row = root.selected.as_ref()?;
        if shard.is_some() {
            Box::pin(self.check_current(
                row.object_id.as_deref()?,
                successor,
                row.object_kind.as_deref()?,
            ))
            .await
            .ok()?;
        }
        let contract = root.support_contract_ref?;
        let key = contract.to_string();
        let proof = self
            .check_exact_record(&key, &key, "global_support_contract")
            .await
            .ok()?;
        let selected = proof.selected.as_ref()?;
        let head = proof
            .current_support_validation
            .filter(|_| include_evidence);
        let validation = if let Some(revision) = head {
            let id = revision.to_string();
            self.check_exact_record(&id, &id, "global_support_validation")
                .await
                .ok()
        } else {
            None
        };
        let mut rows = BTreeMap::new();
        for row in root
            .rows
            .iter()
            .chain(&proof.rows)
            .chain(validation.iter().flat_map(|value| &value.rows))
        {
            if rows
                .insert(row.row_id.as_str(), row)
                .is_some_and(|prior| prior != row)
            {
                return None;
            }
        }
        let dependencies = rows.into_values().cloned().collect::<Vec<_>>();
        if shard.is_some_and(|scope| !support_closure_in_shard(&dependencies, scope)) {
            return None;
        }
        let index = physical_read_index(&dependencies);
        let readable = index
            .keys()
            .map(|reference| (*reference).to_owned())
            .collect();
        let lookahead = if shard.is_some() {
            usize::from(METADATA_READ_LIMIT) + 2
        } else {
            candidate_limit
        };
        let (mut path, archives) = support_relations(
            &index,
            &readable,
            successor,
            contract,
            head,
            include_evidence,
            lookahead,
        )?;
        let mut kept = vec![row.clone(), selected.clone()];
        let mut omitted = BTreeSet::new();
        let mut archive_gap = false;
        let mut archive_sources = BTreeSet::new();
        for (reference, sources) in archives {
            // Only verified endpoints occupy candidate slots. Stop reading archives once those slots are full.
            let admitted = if kept.len() >= candidate_limit {
                omitted.insert(reference.clone());
                false
            } else {
                let leaf = if shard.is_none() {
                    // An All-scope cursor does not inherit authority from a particular shard.
                    self.check_exact_record(&reference, &reference, "atom_revision")
                        .await
                        .ok()
                } else {
                    None
                };
                let allowed = shard.is_some() || leaf.is_some();
                let leaf_index = leaf.as_ref().map(|ctx| physical_read_index(&ctx.rows));
                let pending = if shard.is_none() {
                    sources.difference(&archive_sources).cloned().collect()
                } else {
                    sources
                };
                let verified = allowed
                    && (pending.is_empty()
                        || check_relation_archive(
                            &pending,
                            self.writer,
                            cas_dir,
                            leaf_index.as_ref().unwrap_or(&index),
                            budget,
                            self.deadline,
                        )
                        .await);
                if verified {
                    kept.push(exact_support_operand(&index, &readable, &reference)?.clone());
                    if shard.is_none() {
                        archive_sources.extend(pending);
                    }
                } else if allowed {
                    archive_gap = true;
                }
                verified
            };
            if !admitted {
                path.edges.retain(|(_, target, kind)| {
                    kind != SUPPORT_CONTRACT_EVIDENCE || target != &reference
                });
                path.missing.insert(SUPPORT_CONTRACT_EVIDENCE);
            }
        }
        let reader = self.writer.read_handle();
        let observed = tokio::time::timeout_at(
            tokio::time::Instant::from_std(self.deadline),
            reader.state(),
        )
        .await
        .ok()?
        .ok()?;
        if observed != (self.frontier, proof.state.data_identity) {
            return None;
        }
        Some(ScopedSupportTrace {
            path,
            rows: kept,
            omitted,
            archive_gap,
            archive_sources,
        })
    }

    /// Current aliases and frozen pins share the scope and original source checks.
    pub(crate) async fn selected_operation_effects(
        &self,
        operation: evertrace_domain::ids::OperationId,
        (revision, current_only): (Option<u32>, bool),
        selection: evertrace_domain::query::MemoryScopeSelection,
        cas_dir: &std::path::Path,
        archive: &mut RelationArchiveBudget,
    ) -> Option<ScopedWorkRead> {
        let key = operation.to_string();
        let revision = revision.map(|version| format!("{key}@{version}"));
        let context = if let Some(revision) = revision.as_deref().filter(|_| !current_only) {
            self.check_exact_record(&key, revision, "operation")
                .await
                .ok()?
        } else {
            self.checked_current_reference(&key, revision.as_deref(), "operation")
                .await
                .ok()?
        };
        let current = context.selected_revision_current?;
        let index = physical_read_index(&context.rows);
        let root = context.selected.as_ref()?;
        let JournalPayload::OperationDerived(value) =
            serde_json::from_str(root.payload_json.as_deref()?).ok()?
        else {
            return None;
        };
        if value.operation_id != operation || !paired_execution(&value, &index) {
            return None;
        }
        let proof = physical_effect_read(root, &value, None, &index, current)?;
        if !proof.matches_physical_scope(selection) {
            return None;
        }
        if !check_relation_archive(
            &proof.physical_sources,
            self.writer,
            cas_dir,
            &index,
            archive,
            self.deadline,
        )
        .await
        {
            return Some(ScopedWorkRead {
                path: RelationRead {
                    missing: BTreeSet::from([super::OPERATION_EFFECT_RELATION]),
                    ..Default::default()
                },
                archive_gap: true,
                ..Default::default()
            });
        }
        let archive_sources = proof.physical_sources.clone();
        let (rows, path) = proof.effect_path(proof.repository_operands()?)?;
        Some(ScopedWorkRead {
            rows,
            path,
            archive_sources,
            ..Default::default()
        })
    }

    async fn nominated_operation_binding(
        &self,
        search: &evertrace_store::SearchIndex,
        operation: evertrace_domain::ids::OperationId,
    ) -> Option<ObjectRow> {
        let refs =
            operation_binding_references(search, &operation.to_string(), self.frontier).await?;
        let ids = refs
            .iter()
            .map(|id| id.parse())
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        let rows = self
            .writer
            .read_handle()
            .search_binding_rows(self.frontier, ids)
            .await
            .ok()??;
        let index = physical_read_index(&rows);
        select_operation_binding(operation, &refs, &index, self.frontier, self.deadline).cloned()
    }

    /// Use the bounded relation index to nominate a lineage, then verify the selected head.
    pub(crate) async fn selected_operation_binding(
        &self,
        search: &evertrace_store::SearchIndex,
        operation: evertrace_domain::ids::OperationId,
        selection: MemoryScopeSelection,
        cas_dir: &std::path::Path,
        archive: &mut RelationArchiveBudget,
    ) -> Option<ScopedWorkRead> {
        let row = self.nominated_operation_binding(search, operation).await?;
        Box::pin(self.verified_operation_binding(&row, selection, (None, None), cas_dir, archive))
            .await
    }

    /// The exact binding supplies the physical and source closure, not a membership assertion.
    pub(crate) async fn assigned_attempt_sources(
        &self,
        search: &evertrace_store::SearchIndex,
        attempt: &evertrace_domain::work::Attempt,
        verified: &BTreeSet<String>,
        cas_dir: &std::path::Path,
        archive: &mut RelationArchiveBudget,
    ) -> Result<Option<BTreeSet<String>>, ErrorCode> {
        let mut archive_gap = false;
        for id in &attempt.work_binding_revision_refs {
            let reference = id.to_string();
            let closure = self
                .check_record(&reference, &reference, "work_binding")
                .await?;
            let row = closure.selected.as_ref().ok_or(ErrorCode::StoreCorrupt)?;
            let JournalPayload::WorkBindingRecorded(binding) = decode_search_work(row)? else {
                return Err(ErrorCode::StoreCorrupt);
            };
            let Some(current) = self
                .nominated_operation_binding(search, binding.operation_id)
                .await
            else {
                continue;
            };
            if current.object_id.as_deref() != Some(reference.as_str()) {
                continue;
            }
            let index = physical_read_index(&closure.rows);
            let Some(sources) =
                current_assignment_witness(&index, attempt, &binding, self.deadline)
            else {
                continue;
            };
            let pending = sources
                .difference(verified)
                .cloned()
                .collect::<BTreeSet<_>>();
            if pending.iter().any(|id| {
                id.parse::<evertrace_domain::ids::SourceObservationId>()
                    .is_ok()
            }) && !check_relation_archive(
                &pending,
                self.writer,
                cas_dir,
                &index,
                archive,
                self.deadline,
            )
            .await
            {
                // Another current operation may independently establish this assignment.
                archive_gap = true;
                continue;
            }
            return Ok(Some(sources));
        }
        if archive_gap {
            Err(ErrorCode::NotFound)
        } else {
            Ok(None)
        }
    }

    /// Read a nominated current binding in the caller's scope. An archive gap carries no endpoints.
    pub(crate) async fn verified_operation_binding(
        &self,
        nominated: &ObjectRow,
        selection: evertrace_domain::query::MemoryScopeSelection,
        required_scope: (
            Option<evertrace_domain::ids::TaskId>,
            Option<evertrace_domain::ids::RepositoryId>,
        ),
        cas_dir: &std::path::Path,
        budget: &mut RelationArchiveBudget,
    ) -> Option<ScopedWorkRead> {
        let mut source = evertrace_store::query::canonical_work_binding_source(nominated).ok()?;
        let reference = source.candidate_id.as_deref()?;
        let closure = self
            .check_binding_in_scope(reference, selection)
            .await
            .ok()?;
        let binding = closure.selected.as_ref()?;
        let index = physical_read_index(&closure.rows);
        let proof = operation_binding_read(binding, &index)?;
        let operands = proof.scoped_operands(selection, &mut source)?;
        let (task, repository) = required_scope;
        if operands.len() != 2
            || task.is_some_and(|id| source.task_id.as_deref() != Some(id.to_string().as_str()))
            || repository
                .is_some_and(|id| source.repository_id.as_deref() != Some(id.to_string().as_str()))
        {
            return None;
        }
        for operand in &operands {
            self.check_current(
                operand.source_ref.as_deref()?,
                operand.candidate_id.as_deref()?,
                operand.object_kind.as_deref()?,
            )
            .await
            .ok()?;
        }
        let assignment_sources: BTreeSet<_> = proof
            .sources
            .difference(&proof.physical_sources)
            .cloned()
            .collect();
        if !check_relation_archive(
            &proof.physical_sources,
            self.writer,
            cas_dir,
            &index,
            budget,
            self.deadline,
        )
        .await
            || (!assignment_sources.is_empty()
                && !check_relation_archive(
                    &assignment_sources,
                    self.writer,
                    cas_dir,
                    &index,
                    budget,
                    self.deadline,
                )
                .await)
        {
            return Some(ScopedWorkRead {
                path: RelationRead {
                    missing: BTreeSet::from([
                        super::OPERATION_EFFECT_RELATION,
                        super::BINDING_EFFECT_RELATION,
                    ]),
                    ..Default::default()
                },
                archive_gap: true,
                ..Default::default()
            });
        }
        let archive_sources = proof.sources.clone();
        let (mut rows, mut path) = proof.effect_path(operands)?;
        path.edges.push((
            source.candidate_id.clone()?,
            path.rows.get(1)?.candidate_id.clone()?,
            super::BINDING_EFFECT_RELATION.into(),
        ));
        rows.push(binding.clone());
        path.rows.push(source);
        Some(ScopedWorkRead {
            rows,
            path,
            archive_sources,
            ..Default::default()
        })
    }

    pub(crate) async fn selected_lineage(
        &self,
        (id, version): (evertrace_domain::ids::WorktreeTransitionId, Option<u32>),
        (repository, worktree): (
            evertrace_domain::ids::RepositoryId,
            Option<evertrace_domain::ids::WorktreeId>,
        ),
        requested: [bool; 2],
        current_only: bool,
    ) -> Option<(Vec<ObjectRow>, RelationRead)> {
        let key = id.to_string();
        // A correction can add separately protected evidence. The exact old
        // revision is authorized against its own closure, not its successor's.
        let context = if let Some(version) = version {
            self.check_exact_record(&key, &format!("{key}@{version}"), "worktree_transition")
                .await
                .ok()?
        } else {
            self.checked_current_reference(&key, None, "worktree_transition")
                .await
                .ok()?
        };
        let revision = context.selected.as_ref()?.current_revision_id.clone()?;
        let current = context.selected_revision_current?;
        if current_only && !current {
            return None;
        }
        let query = LineageQuery {
            repository,
            worktree,
            revision,
            current,
            requested,
            verification: false,
            current_only,
        };
        self.lineage_operands(&query, context).await
    }

    /// Read only the nominated Transition and its immutable snapshot coordinates, not Worktree current pointers.
    pub(crate) async fn lineage(&self, query: &LineageQuery) -> Option<RelationRead> {
        let (id, _) = evertrace_domain::query::parse_transition_revision(&query.revision)?;
        let context = self
            .check_exact_record(&id.to_string(), &query.revision, "worktree_transition")
            .await
            .ok()?;
        self.lineage_operands(query, context)
            .await
            .map(|(_, path)| path)
    }

    async fn lineage_operands(
        &self,
        query: &LineageQuery,
        mut context: Box<StoredFieldsContext>,
    ) -> Option<(Vec<ObjectRow>, RelationRead)> {
        use evertrace_domain::repository::{LineageAssessment, SnapshotCaptureStatus};
        let (id, version) = evertrace_domain::query::parse_transition_revision(&query.revision)?;
        let row = context.selected.take()?;
        let JournalPayload::WorktreeTransitionRecorded(transition) =
            serde_json::from_str(row.payload_json.as_deref()?).ok()?
        else {
            return None;
        };
        if transition.worktree_transition_id != id
            || transition.transition_revision != version
            || query.worktree.is_some_and(|tree| {
                tree != transition.from_worktree_instance_id
                    || tree != transition.to_worktree_instance_id
            })
        {
            return None;
        }
        let tree_in_repository = |tree: evertrace_domain::ids::WorktreeId| {
            let row = context
                .rows
                .iter()
                .find(|row| row.row_id == evertrace_store::repository::worktree_row_id(&tree))?;
            let JournalPayload::WorktreeInstanceRecorded(value) =
                serde_json::from_str(row.payload_json.as_deref()?).ok()?
            else {
                return None;
            };
            (value.worktree_instance_id == tree && value.repository_instance_id == query.repository)
                .then_some(())
        };
        tree_in_repository(transition.from_worktree_instance_id)?;
        tree_in_repository(transition.to_worktree_instance_id)?;
        let mut source =
            evertrace_store::query::canonical_lineage_source(&row, query.repository, query.current)
                .ok()?;
        source.worktree_id = query.worktree.map(|tree| tree.to_string());
        let mut result = RelationRead {
            rows: vec![source],
            edges: Vec::new(),
            missing: BTreeSet::new(),
        };
        let mut operands = vec![row];
        if transition.lineage_assessment != LineageAssessment::Proven {
            return Some((operands, result));
        }
        let endpoints = [
            (
                transition.from_worktree_instance_id,
                transition.from_snapshot_id,
            ),
            (
                transition.to_worktree_instance_id,
                transition.to_snapshot_id,
            ),
        ];
        for ((kind, requested), (tree, snapshot)) in LINEAGE_RELATIONS
            .into_iter()
            .zip(query.requested)
            .zip(endpoints)
        {
            let Some(snapshot) = snapshot.filter(|_| requested) else {
                continue;
            };
            let reference = snapshot.to_string();
            let Ok(mut endpoint) = self
                .check_record(&reference, &reference, "worktree_snapshot")
                .await
            else {
                continue;
            };
            let Some(row) = endpoint.selected.take() else {
                continue;
            };
            let JournalPayload::WorktreeSnapshotRecorded(value) =
                serde_json::from_str(row.payload_json.as_deref()?).ok()?
            else {
                return None;
            };
            if value.worktree_instance_id != tree
                || value.worktree_snapshot_id != snapshot
                || value.capture_status != SnapshotCaptureStatus::Complete
            {
                continue;
            }
            if !result
                .rows
                .iter()
                .any(|row| row.candidate_id.as_ref() == Some(&reference))
            {
                result.rows.push(
                    evertrace_store::query::canonical_lineage_source(&row, query.repository, true)
                        .ok()?,
                );
                operands.push(row);
            }
            result
                .edges
                .push((query.revision.clone(), reference, kind.to_owned()));
        }
        Some((operands, result))
    }

    /// A recorded association, not a fresh claim that an action, outcome, or harm was established.
    pub(crate) async fn selected_procedure_usage(
        &self,
        (repository, worktree): (
            evertrace_domain::ids::RepositoryId,
            Option<evertrace_domain::ids::WorktreeId>,
        ),
        procedure: evertrace_domain::revision::RevisionId,
        usage: super::ProcedureUsageRef,
        evidence: Option<super::ProcedureUsageEvidence>,
        archive: (&std::path::Path, &mut RelationArchiveBudget),
    ) -> Option<(Vec<ObjectRow>, RelationRead)> {
        use super::{ProcedureUsageEvidence, ProcedureUsageRef};
        use evertrace_domain::{
            procedure::ProcedureScope, query::PROCEDURE_USAGE_RELATION as KIND,
        };
        let reference = procedure.to_string();
        let selected = self
            .check_exact_record(&reference, &reference, "procedure_revision")
            .await
            .ok()?;
        let definition_current = selected.selected_revision_current?;
        let root = selected.selected?;
        let definition = decode_search_work(&root).ok()?;
        let JournalPayload::ProcedureRevisionRecorded(method) = &definition else {
            return None;
        };
        let method_tree = match method.draft.scope {
            ProcedureScope::Repository { repository_id } if repository_id == repository => None,
            ProcedureScope::Worktree {
                repository_id,
                worktree_id,
            } if repository_id == repository => Some(worktree_id),
            _ => return None,
        };
        if method.revision_id != procedure
            || method.validate().is_err()
            || worktree
                .zip(method_tree)
                .is_some_and(|(selected, defined)| selected != defined)
        {
            return None;
        }
        let tree = worktree.or(method_tree);
        let mut path = RelationRead {
            missing: BTreeSet::from([KIND]),
            ..Default::default()
        };
        if let Some(evidence) = evidence {
            path.missing.insert(evidence.relation());
        }
        let selected = match usage {
            ProcedureUsageRef::Current(id) => {
                self.checked_current_reference(&id.to_string(), None, "procedure_usage_revision")
                    .await
            }
            ProcedureUsageRef::Exact(id) => {
                let id = id.to_string();
                self.check_exact_record(&id, &id, "procedure_usage_revision")
                    .await
            }
        };
        if let Ok(record) = selected
            && let Some(current) = record.selected_revision_current
            && let Some(row) = record.selected
            && let Ok(payload @ JournalPayload::ProcedureUsageRecorded(_)) =
                decode_search_work(&row)
            && let JournalPayload::ProcedureUsageRecorded(recorded) = &payload
            && match usage {
                ProcedureUsageRef::Current(id) => current && recorded.procedure_usage_id == id,
                ProcedureUsageRef::Exact(id) => recorded.usage_revision_id == id,
            }
            && recorded.procedure_revision_id == procedure
            && recorded.local_context.repository_id == Some(repository)
            && tree.is_none_or(|tree| recorded.local_context.worktree_id == Some(tree))
        {
            if let Some(worktree) = worktree {
                // A repository Procedure is a local operand only through this admitted Usage.
                path.rows.push(
                    evertrace_store::query::scoped_procedure_usage_root(
                        &root,
                        &definition,
                        worktree,
                        definition_current,
                    )
                    .ok()?,
                );
            }
            path.rows.push(
                evertrace_store::query::canonical_procedure_usage_source(&row, &payload, current)
                    .ok()?,
            );
            let revision = recorded.usage_revision_id.to_string();
            path.edges.push((reference, revision.clone(), KIND.into()));
            path.missing.remove(KIND);
            let mut rows = vec![root, row];
            if let Some(evidence) = evidence {
                let selected = match evidence {
                    ProcedureUsageEvidence::Negative(id) => {
                        self.selected_procedure_negative(recorded, id).await
                    }
                    ProcedureUsageEvidence::Outcome(reference) => {
                        Box::pin(self.selected_procedure_outcome(recorded, reference, archive))
                            .await
                    }
                };
                if let Some((row, mut source)) = selected {
                    // Both leaf readers independently verify the exact recorded local context.
                    if let Some(worktree) = worktree {
                        source.worktree_id = Some(worktree.to_string());
                    }
                    let kind = evidence.relation();
                    let target = match evidence {
                        ProcedureUsageEvidence::Outcome(super::ProcedureOutcomeRef::Exact(_)) => {
                            row.current_revision_id.clone()?
                        }
                        _ => row.object_id.clone()?,
                    };
                    path.edges.push((revision, target, kind.into()));
                    path.rows.push(source);
                    path.missing.remove(kind);
                    rows.push(row);
                }
            }
            return Some((rows, path));
        }
        worktree.is_none().then_some((vec![root], path))
    }

    async fn selected_procedure_negative(
        &self,
        usage: &evertrace_domain::procedure::ProcedureUsageRevision,
        id: evertrace_domain::ids::ProcedureNegativeEvidenceId,
    ) -> Option<(ObjectRow, evertrace_store::SearchProjectionRow)> {
        use evertrace_domain::procedure::{ProcedureCorrelationState, ProcedureTruth};
        if usage.correlation_state != ProcedureCorrelationState::Resolved
            || usage.action_aligned != ProcedureTruth::True
        {
            return None;
        }
        let reference = id.to_string();
        let mut context = self
            .check_exact_record(&reference, &reference, "procedure_negative_evidence")
            .await
            .ok()?;
        let row = context.selected.take()?;
        let payload = decode_search_work(&row).ok()?;
        let JournalPayload::ProcedureNegativeEvidenceRecorded(negative) = &payload else {
            return None;
        };
        // An unlocalized attribution is not a proof confined to the named repository shard.
        if negative.procedure_revision_id != usage.procedure_revision_id
            || negative.procedure_usage_id != usage.procedure_usage_id
            || negative.task_id != usage.task_id
            || negative.local_context.as_ref() != Some(&usage.local_context)
            || negative.evidence_refs.iter().any(|reference| {
                !context.rows.iter().any(|row| {
                    row.current_revision_id.as_ref() == Some(reference)
                        || row.object_id.as_ref() == Some(reference)
                })
            })
        {
            return None;
        }
        let source =
            evertrace_store::query::canonical_procedure_negative_source(&row, &payload).ok()?;
        Some((row, source))
    }

    async fn selected_procedure_outcome(
        &self,
        usage: &evertrace_domain::procedure::ProcedureUsageRevision,
        target: super::ProcedureOutcomeRef,
        (cas_dir, budget): (&std::path::Path, &mut RelationArchiveBudget),
    ) -> Option<(ObjectRow, evertrace_store::SearchProjectionRow)> {
        use super::ProcedureOutcomeRef;
        use evertrace_domain::{procedure::ProcedureTruth, work::AttemptVerification};
        let [attempt_id] = usage.attempt_ids.as_slice() else {
            return None;
        };
        if usage.outcome_supported != ProcedureTruth::True {
            return None;
        }
        let repository = usage.local_context.repository_id?;
        let context = match target {
            ProcedureOutcomeRef::Current(id) => {
                self.checked_current_reference(&id.to_string(), None, "result_evidence")
                    .await
            }
            ProcedureOutcomeRef::Exact(id) => {
                let revision = id.to_string();
                if !usage.evidence_refs.contains(&revision) {
                    return None;
                }
                self.check_exact_record(&revision, &revision, "result_evidence")
                    .await
            }
        }
        .ok()?;
        let current = context.selected_revision_current?;
        let row = context.selected?;
        let JournalPayload::ResultEvidenceRecorded(result) = decode_search_work(&row).ok()? else {
            return None;
        };
        let reference = result.revision_id.to_string();
        if match target {
            ProcedureOutcomeRef::Current(id) => !current || result.result_evidence_id != id,
            ProcedureOutcomeRef::Exact(id) => result.revision_id != id,
        } || row.source_event_seq > usage.source_watermark
            || !usage.evidence_refs.contains(&reference)
        {
            return None;
        }
        let attempt_row = self
            .checked_current_reference(&attempt_id.to_string(), None, "attempt")
            .await
            .ok()?
            .selected?;
        let JournalPayload::AttemptRecorded(attempt) = decode_search_work(&attempt_row).ok()?
        else {
            return None;
        };
        if attempt.attempt_id != *attempt_id
            || attempt_row.repository_id.as_deref() != Some(repository.to_string().as_str())
            || !usage.accepts_adopted_attempt(&attempt)
            || attempt.verification != AttemptVerification::Passed
            || !attempt.outcome_refs.contains(&reference)
        {
            return None;
        }
        let run_revision = result.experiment_run_revision_id.to_string();
        let record = self
            .check_exact_record(&run_revision, &run_revision, "experiment_run")
            .await
            .ok()?;
        let JournalPayload::ExperimentRunRecorded(run) =
            decode_search_work(record.selected.as_ref()?).ok()?
        else {
            return None;
        };
        let (_, run, worktree, true) = self
            .research_run_in_scope(
                (repository, usage.local_context.worktree_id, &attempt),
                (record, run),
                cas_dir,
                budget,
            )
            .await?
        else {
            return None;
        };
        if !reparse_research_result(self.writer, result, run, cas_dir, budget, self.deadline).await
        {
            return None;
        }
        let source =
            evertrace_store::query::scoped_research_source(&row, &attempt_row, worktree, current)
                .ok()?;
        Some((row, source))
    }

    /// Follow one named Run without opening its Attempt's other Runs.
    pub(crate) async fn research_relation(
        &self,
        search: &evertrace_store::SearchIndex,
        (selection, relation): (MemoryScopeSelection, super::ResearchRelation),
        cas_dir: &std::path::Path,
        budget: &mut RelationArchiveBudget,
    ) -> Option<ScopedWorkRead> {
        if let Some(operands) = relation.recorded_operands() {
            return Box::pin(self.recorded_research_relation(selection, operands, cas_dir, budget))
                .await;
        }
        let (selected_attempt, run_id) = relation.current_operands()?;
        let include_attempt = selected_attempt.is_some();
        let (attempt_id, preselected_run) = if let Some(id) = selected_attempt {
            (id, None)
        } else {
            let record = self.current_research_run(run_id).await?;
            (record.1.attempt_id?, Some(record))
        };
        let attempt_key = attempt_id.to_string();
        let run_key = run_id.to_string();
        let root = self
            .checked_current_reference(&attempt_key, None, "attempt")
            .await
            .ok()?
            .selected?;
        let JournalPayload::AttemptRecorded(attempt) = decode_search_work(&root).ok()? else {
            return None;
        };
        if attempt.attempt_id != attempt_id {
            return None;
        }
        let (repository, worktree) = research_shard(selection, &root, &attempt)?;
        let mut path = RelationRead {
            missing: relation.kinds().iter().copied().collect(),
            ..Default::default()
        };
        if include_attempt && let Some(tree) = worktree {
            path.rows.push(
                evertrace_store::query::scoped_research_source(&root, &root, tree, true).ok()?,
            );
        }
        let checked = async {
            let record = match preselected_run {
                Some(record) => record,
                None => self.current_research_run(run_id).await?,
            };
            self.research_run_in_scope((repository, worktree, &attempt), record, cas_dir, budget)
                .await
        };
        let checked = checked.await;
        let Some((run_row, run, run_tree, true)) = checked else {
            let archive_gap = checked.is_some();
            return (include_attempt || archive_gap).then(|| ScopedWorkRead {
                rows: include_attempt.then_some(root).into_iter().collect(),
                path,
                archive_gap,
                ..Default::default()
            });
        };
        path.rows.push(
            evertrace_store::query::scoped_research_source(&run_row, &root, run_tree, true).ok()?,
        );
        if include_attempt {
            path.edges
                .push((run_key.clone(), attempt_key, ATTEMPT_RUN_RELATION.into()));
            path.missing.remove(ATTEMPT_RUN_RELATION);
        }
        if matches!(relation, super::ResearchRelation::AttemptRun(..)) {
            return Some(ScopedWorkRead {
                rows: vec![root, run_row],
                path,
                ..Default::default()
            });
        }
        let mut rows = vec![run_row];
        let nominees = async {
            let index = search
                .snapshot_after_validated_frontier(self.frontier)
                .await
                .ok()?;
            if index.frontier() != self.frontier || index.authoritative_frontier() != self.frontier
            {
                return None;
            }
            let results = index
                .adjacent_relations(
                    std::slice::from_ref(&run_key),
                    &[RUN_RESULT_RELATION.into()],
                    RelationDirection::Adjacent,
                    2,
                )
                .await
                .ok()??;
            let [link] = results.edges.as_slice() else {
                return None;
            };
            if results.incomplete || link.target_id.as_ref() != Some(&run_key) {
                return None;
            }
            link.source_id.clone()
        };
        if let Ok(Some(result_key)) = tokio::time::timeout_at(self.deadline.into(), nominees).await
            && let Ok(mut closure) = self
                .checked_current_reference(&result_key, None, "result_evidence")
                .await
            && let Some(row) = closure.selected.take()
            && let Ok(JournalPayload::ResultEvidenceRecorded(result)) = decode_search_work(&row)
            && reparse_research_result(self.writer, result, run, cas_dir, budget, self.deadline)
                .await
        {
            path.rows.push(
                evertrace_store::query::scoped_research_source(&row, &root, run_tree, true).ok()?,
            );
            path.edges
                .push((result_key, run_key, RUN_RESULT_RELATION.into()));
            path.missing.remove(RUN_RESULT_RELATION);
            rows.push(row);
        }
        if include_attempt {
            rows.insert(0, root);
        }
        Some(ScopedWorkRead {
            rows,
            path,
            ..Default::default()
        })
    }

    /// A run named without a relation still needs its admitted Attempt and original source bytes.
    pub(crate) async fn named_run_lookup(
        &self,
        selection: MemoryScopeSelection,
        revision: RevisionId,
        current_only: bool,
        cas_dir: &std::path::Path,
        budget: &mut RelationArchiveBudget,
    ) -> Option<ScopedWorkRead> {
        let run = self
            .recorded_research_run(selection, None, revision, cas_dir, budget)
            .await?;
        if current_only && !run.current {
            return None;
        }
        if !run.archive_intact {
            return Some(ScopedWorkRead {
                archive_gap: true,
                ..Default::default()
            });
        }
        let source = evertrace_store::query::scoped_research_source(
            &run.row,
            &run.attempt,
            run.tree,
            run.current,
        )
        .ok()?;
        Some(ScopedWorkRead {
            rows: vec![run.row],
            path: RelationRead {
                rows: vec![source],
                ..Default::default()
            },
            ..Default::default()
        })
    }

    /// Exact result roots use the original Run and scorer even when no relation was requested.
    pub(crate) async fn named_result_lookup(
        &self,
        selection: MemoryScopeSelection,
        revision: RevisionId,
        current_only: bool,
        cas_dir: &std::path::Path,
        budget: &mut RelationArchiveBudget,
    ) -> Option<ScopedWorkRead> {
        if selection == MemoryScopeSelection::Global {
            return None;
        }
        let key = revision.to_string();
        let mut context = self
            .check_exact_record(&key, &key, "result_evidence")
            .await
            .ok()?;
        let current = context.selected_revision_current?;
        if current_only && !current {
            return None;
        }
        let row = context.selected.take()?;
        let (result, run_row, run) = selected_result_inputs(&row, &context.rows)?;
        let partial = recorded_native_partial_result(&result);
        if partial
            && (!run.is_declaration_only()
                || result.experiment_run_id != run.run_id
                || result.parser_receipt.parser_version != run.metric_extractor_version)
        {
            return None;
        }
        let unavailable_archive = || {
            Some(ScopedWorkRead {
                archive_gap: true,
                ..Default::default()
            })
        };
        let (run, mut source) = if selection == MemoryScopeSelection::All && !partial {
            let index = physical_read_index(&context.rows);
            if !check_research_archive(run_row, self.writer, cas_dir, &index, budget, self.deadline)
                .await
            {
                return unavailable_archive();
            }
            (run, None)
        } else {
            let pinned = self
                .recorded_research_run(selection, None, run.revision_id, cas_dir, budget)
                .await?;
            if !pinned.archive_intact {
                return unavailable_archive();
            }
            let source = evertrace_store::query::scoped_research_source(
                &row,
                &pinned.attempt,
                pinned.tree,
                current,
            )
            .ok()?;
            (pinned.run, Some(source))
        };
        if partial {
            let refs = result.raw_cas_refs;
            if !read_relation_archive(
                self.writer,
                cas_dir,
                budget,
                self.deadline,
                move |cas, remaining, check| {
                    for reference in refs {
                        let digest =
                            evertrace_domain::evidence::hex(&reference.as_digest()).parse()?;
                        remaining.verify(cas, &digest, check, &mut |_| Ok(()))?;
                    }
                    Ok(())
                },
            )
            .await
            {
                return unavailable_archive();
            }
            source
                .as_mut()?
                .text
                .push_str("\nrecorded partial result (not verified)");
        } else if !reparse_research_result(self.writer, result, run, cas_dir, budget, self.deadline)
            .await
        {
            return unavailable_archive();
        }
        Some(ScopedWorkRead {
            rows: vec![row],
            path: RelationRead {
                rows: source.into_iter().collect(),
                ..Default::default()
            },
            ..Default::default()
        })
    }

    async fn recorded_research_run(
        &self,
        selection: MemoryScopeSelection,
        named_attempt: Option<RevisionId>,
        run_revision: RevisionId,
        cas_dir: &std::path::Path,
        budget: &mut RelationArchiveBudget,
    ) -> Option<RecordedResearchRun> {
        let run_key = run_revision.to_string();
        let run_record = self
            .check_exact_record(&run_key, &run_key, "experiment_run")
            .await
            .ok()?;
        let run_current = run_record.selected_revision_current?;
        let JournalPayload::ExperimentRunRecorded(run) =
            decode_search_work(run_record.selected.as_ref()?).ok()?
        else {
            return None;
        };
        let attempt_revision = run_record.run_attempt_at_admission?;
        if run.revision_id != run_revision || named_attempt.is_some_and(|id| id != attempt_revision)
        {
            return None;
        }
        let attempt_key = attempt_revision.to_string();
        let attempt_record = self
            .check_exact_record(&attempt_key, &attempt_key, "attempt")
            .await
            .ok()?;
        let attempt_current = attempt_record.selected_revision_current?;
        let root = attempt_record.selected?;
        let JournalPayload::AttemptRecorded(attempt) = decode_search_work(&root).ok()? else {
            return None;
        };
        let (repository, worktree) = research_shard(selection, &root, &attempt)?;
        let (run_row, run, tree, archive_intact) = self
            .research_run_in_scope(
                (repository, worktree, &attempt),
                (run_record, run),
                cas_dir,
                budget,
            )
            .await?;
        Some(RecordedResearchRun {
            attempt: root,
            attempt_current,
            row: run_row,
            run,
            current: run_current,
            tree,
            archive_intact,
        })
    }

    async fn recorded_research_relation(
        &self,
        selection: MemoryScopeSelection,
        (named_attempt, run_revision, result_revision): (
            Option<RevisionId>,
            RevisionId,
            Option<RevisionId>,
        ),
        cas_dir: &std::path::Path,
        budget: &mut RelationArchiveBudget,
    ) -> Option<ScopedWorkRead> {
        let RecordedResearchRun {
            attempt,
            attempt_current,
            row,
            run,
            current,
            tree,
            archive_intact,
        } = self
            .recorded_research_run(selection, named_attempt, run_revision, cas_dir, budget)
            .await?;
        let mut path = RelationRead {
            missing: [
                named_attempt.map(|_| ATTEMPT_RUN_RELATION),
                result_revision.map(|_| RUN_RESULT_RELATION),
            ]
            .into_iter()
            .flatten()
            .collect(),
            ..Default::default()
        };
        if !archive_intact {
            return Some(ScopedWorkRead {
                path,
                archive_gap: true,
                ..Default::default()
            });
        }
        use evertrace_store::query::scoped_research_source;
        let run_key = run_revision.to_string();
        let mut rows = Vec::with_capacity(3);
        if let Some(named) = named_attempt {
            path.rows
                .push(scoped_research_source(&attempt, &attempt, tree, attempt_current).ok()?);
            path.edges.push((
                run_key.clone(),
                named.to_string(),
                ATTEMPT_RUN_RELATION.into(),
            ));
            path.missing.remove(ATTEMPT_RUN_RELATION);
        }
        path.rows
            .push(scoped_research_source(&row, &attempt, tree, current).ok()?);
        rows.push(row);
        if let Some(result_revision) = result_revision {
            let result_key = result_revision.to_string();
            if let Ok(mut context) = self
                .check_exact_record(&result_key, &result_key, "result_evidence")
                .await
                && let Some(current) = context.selected_revision_current
                && let Some(row) = context.selected.take()
                && let Ok(JournalPayload::ResultEvidenceRecorded(result)) = decode_search_work(&row)
                && result.revision_id == result_revision
                && reparse_research_result(self.writer, result, run, cas_dir, budget, self.deadline)
                    .await
            {
                path.rows
                    .push(scoped_research_source(&row, &attempt, tree, current).ok()?);
                path.edges
                    .push((result_key, run_key, RUN_RESULT_RELATION.into()));
                path.missing.remove(RUN_RESULT_RELATION);
                rows.push(row);
            }
        }
        if named_attempt.is_some() {
            rows.insert(0, attempt);
        }
        Some(ScopedWorkRead {
            rows,
            path,
            ..Default::default()
        })
    }

    async fn current_research_run(
        &self,
        id: ExperimentRunId,
    ) -> Option<(Box<StoredFieldsContext>, Box<ExperimentRun>)> {
        let context = self
            .checked_current_reference(&id.to_string(), None, "experiment_run")
            .await
            .ok()?;
        let JournalPayload::ExperimentRunRecorded(run) =
            decode_search_work(context.selected.as_ref()?).ok()?
        else {
            return None;
        };
        (run.run_id == id).then_some((context, run))
    }

    /// Keep scope qualification separate from the archive check so an authorized missing source is not a scope mismatch.
    async fn research_run_in_scope(
        &self,
        (repository, expected_tree, attempt): (RepositoryId, Option<WorktreeId>, &Attempt),
        (mut closure, run): (Box<StoredFieldsContext>, Box<ExperimentRun>),
        cas_dir: &std::path::Path,
        budget: &mut RelationArchiveBudget,
    ) -> Option<(ObjectRow, Box<ExperimentRun>, WorktreeId, bool)> {
        let row = closure.selected.take()?;
        // The Run's existing exact read includes its pinned Snapshot and source receipts.
        let index = physical_read_index(&closure.rows);
        let [snapshot] = index
            .get(run.code_snapshot_id.to_string().as_str())?
            .as_slice()
        else {
            return None;
        };
        let JournalPayload::WorktreeSnapshotRecorded(snapshot) =
            decode_search_work(snapshot).ok()?
        else {
            return None;
        };
        let [worktree] = index
            .get(snapshot.worktree_instance_id.to_string().as_str())?
            .as_slice()
        else {
            return None;
        };
        let JournalPayload::WorktreeInstanceRecorded(worktree) =
            decode_search_work(worktree).ok()?
        else {
            return None;
        };
        if worktree.worktree_instance_id != snapshot.worktree_instance_id
            || worktree.repository_instance_id != repository
            || expected_tree.is_some_and(|id| id != snapshot.worktree_instance_id)
            || !research_run_binds(attempt, &run, &snapshot)
        {
            return None;
        }
        let archive_intact =
            check_research_archive(&row, self.writer, cas_dir, &index, budget, self.deadline).await;
        Some((row, run, snapshot.worktree_instance_id, archive_intact))
    }

    pub(crate) async fn snapshot_verification(
        &self,
        selection: MemoryScopeSelection,
        id: evertrace_domain::ids::WorktreeSnapshotId,
        current_only: bool,
        slots: usize,
        cas_dir: &std::path::Path,
        budget: &mut RelationArchiveBudget,
    ) -> Option<(Vec<ObjectRow>, RelationRead)> {
        let key = id.to_string();
        let context = self
            .check_exact_record(&key, &key, "worktree_snapshot")
            .await
            .ok()?;
        let row = context.selected?;
        let JournalPayload::WorktreeSnapshotRecorded(snapshot) = decode_search_work(&row).ok()?
        else {
            return None;
        };
        if snapshot.worktree_snapshot_id != id
            || snapshot.capture_status
                != evertrace_domain::repository::SnapshotCaptureStatus::Complete
        {
            return None;
        }
        let tree_id = snapshot.worktree_instance_id;
        let tree_key = evertrace_store::repository::worktree_row_id(&tree_id);
        let tree = context.rows.iter().find(|row| row.row_id == tree_key)?;
        let JournalPayload::WorktreeInstanceRecorded(tree) = decode_search_work(tree).ok()? else {
            return None;
        };
        let repository = tree.repository_instance_id;
        if tree.worktree_instance_id != tree_id
            || !matches!(selection,
                MemoryScopeSelection::Repository { repository_id } if repository_id == repository)
                && !matches!(selection, MemoryScopeSelection::Worktree { worktree_id } if worktree_id == tree_id)
        {
            return None;
        }
        let mut path = RelationRead {
            rows: vec![
                evertrace_store::query::canonical_lineage_source(&row, repository, true).ok()?,
            ],
            ..Default::default()
        };
        let mut rows = vec![row];
        rows.extend(
            self.verify_lineage(
                (repository, current_only),
                &mut path,
                slots,
                cas_dir,
                budget,
            )
            .await,
        );
        Some((rows, path))
    }

    /// Select scorer outputs only for the exact snapshots already admitted to this path.
    pub(crate) async fn verify_lineage(
        &self,
        (repository, current_only): (evertrace_domain::ids::RepositoryId, bool),
        lineage: &mut RelationRead,
        slots: usize,
        cas_dir: &std::path::Path,
        budget: &mut RelationArchiveBudget,
    ) -> Vec<ObjectRow> {
        use evertrace_domain::query::SNAPSHOT_VERIFICATION_RESULT as KIND;
        let snapshots: BTreeMap<evertrace_domain::ids::WorktreeSnapshotId, _> = lineage
            .rows
            .iter()
            .filter(|row| row.object_kind.as_deref() == Some("worktree_snapshot"))
            .filter_map(|row| {
                Some((
                    row.source_ref.as_deref()?.parse().ok()?,
                    row.worktree_id.clone()?,
                ))
            })
            .collect();
        if snapshots.is_empty() {
            return Vec::new();
        }
        let remaining = slots.saturating_sub(lineage.rows.len());
        let readers = self.writer.read_handle();
        let results = readers.snapshot_result_revisions(
            snapshots.keys().copied().collect(),
            self.frontier,
            current_only,
            remaining + 1,
        );
        let deadline = tokio::time::Instant::from_std(self.deadline);
        let Ok(Ok(Some(results))) = tokio::time::timeout_at(deadline, results).await else {
            lineage.missing.insert(KIND);
            return Vec::new();
        };
        if results.len() > remaining {
            // The extra nominee is not authorized and must never surface as an omitted reference.
            lineage.missing.insert(KIND);
        }
        let mut verified = BTreeSet::new();
        let mut operands = Vec::new();
        for (key, revision, current) in results.into_iter().take(remaining) {
            let result = self.verified_result(&key, &revision, &snapshots, cas_dir, budget);
            let Ok(Some((row, snapshot))) = tokio::time::timeout_at(deadline, result).await else {
                lineage.missing.insert(KIND);
                continue;
            };
            let Ok(mut source) =
                evertrace_store::query::canonical_lineage_source(&row, repository, current)
            else {
                lineage.missing.insert(KIND);
                continue;
            };
            source.worktree_id = snapshots.get(&snapshot).cloned();
            lineage.rows.push(source);
            operands.push(row);
            verified.insert(snapshot);
            lineage
                .edges
                .push((snapshot.to_string(), revision, KIND.into()));
        }
        if verified.len() != snapshots.len() {
            lineage.missing.insert(KIND);
        }
        operands
    }

    async fn verified_result(
        &self,
        key: &str,
        revision: &str,
        snapshots: &BTreeMap<evertrace_domain::ids::WorktreeSnapshotId, String>,
        cas_dir: &std::path::Path,
        budget: &mut RelationArchiveBudget,
    ) -> Option<(ObjectRow, evertrace_domain::ids::WorktreeSnapshotId)> {
        let mut context = self
            .check_exact_record(key, revision, "result_evidence")
            .await
            .ok()?;
        let row = context.selected.take()?;
        let (result, run_row, run) = selected_result_inputs(&row, &context.rows)?;
        let index = physical_read_index(&context.rows);
        let snapshot = run.code_snapshot_id;
        if !snapshots.contains_key(&snapshot)
            || !check_research_archive(run_row, self.writer, cas_dir, &index, budget, self.deadline)
                .await
            || !reparse_research_result(self.writer, result, run, cas_dir, budget, self.deadline)
                .await
        {
            return None;
        }
        Some((row, snapshot))
    }
}

/// Bulk admission for reciprocal, unscoped observation/receipt pairs only. Their physical scopes still
/// come from the original live source assessment. Scoped or unfamiliar closures use the ordinary reader.
pub(crate) async fn search_observation_access<'a>(
    writer: &WriterHandle,
    authority: &RepositoryReadAuthority<'_>,
    snapshot: &'a evertrace_store::ProjectionSnapshot,
    index: &BTreeMap<&str, Vec<&'a ObjectRow>>,
    rows: Box<dyn Iterator<Item = &'a ObjectRow> + Send + 'a>,
    deadline: Instant,
) -> BTreeMap<&'a str, bool> {
    use evertrace_domain::query::METADATA_READ_LIMIT;
    use evertrace_store::{
        projections::ObjectDeletionCandidateAdmissionView, purge::OBJECT_DELETION_LEDGER_KIND,
    };
    let mut sources = rows.filter(|row| row.object_kind.as_deref() == Some("source_observation"));
    // The batch offers only observation and receipt rows to the live authority check.
    let empty_lookup = BTreeMap::new();
    let mut decisions = BTreeMap::new();
    let mut ledger_rows = None;
    loop {
        let pairs: Vec<_> = sources
            .by_ref()
            .take_while(|_| Instant::now() < deadline)
            .filter_map(|row| search_observation_pair(row, index))
            .take(usize::from(METADATA_READ_LIMIT) / 2)
            .collect();
        if pairs.is_empty() || Instant::now() >= deadline {
            break;
        }
        let rows: Vec<_> = pairs
            .iter()
            .flat_map(|pair| [pair.observation, pair.receipt])
            .collect();
        let Ok((denied, _)) = crate::session_import::source_rows_read_assessment(
            writer,
            authority,
            &snapshot.rows,
            &rows,
            Some(&empty_lookup),
            Some(deadline),
        )
        .await
        else {
            continue;
        };
        // The ledger is from the complete pinned snapshot. For each batch the index
        // already identifies the reciprocal source rows used by the canonical reducer.
        let ledger_rows = ledger_rows.get_or_insert_with(|| {
            snapshot
                .rows
                .iter()
                .filter(|row| row.object_kind.as_deref() == Some(OBJECT_DELETION_LEDGER_KIND))
                .collect::<Vec<_>>()
        });
        let selection = if ledger_rows.is_empty() {
            BTreeMap::new()
        } else {
            pairs
                .iter()
                .flat_map(|pair| {
                    [pair.observation, pair.receipt]
                        .into_iter()
                        .chain(pair.surface)
                })
                .map(|row| (row.row_id.as_str(), row))
                .collect::<BTreeMap<_, _>>()
        };
        let inputs = ledger_rows
            .iter()
            .copied()
            .chain(selection.values().copied());
        let Ok(deletion) = ObjectDeletionCandidateAdmissionView::from_source_rows(inputs) else {
            continue;
        };
        for pair in pairs {
            if let Ok(suppressed) = deletion.source_refs_suppressed(&[pair.reference.to_owned()]) {
                let allowed = !suppressed
                    && !denied.contains(&pair.observation.row_id)
                    && !denied.contains(&pair.receipt.row_id);
                decisions.insert(pair.observation.row_id.as_str(), allowed);
                decisions.insert(pair.receipt.row_id.as_str(), allowed);
            }
        }
    }
    decisions
}

struct SearchObservationPair<'a> {
    observation: &'a ObjectRow,
    receipt: &'a ObjectRow,
    surface: Option<&'a ObjectRow>,
    reference: &'a str,
}

fn search_observation_pair<'a>(
    row: &'a ObjectRow,
    index: &BTreeMap<&str, Vec<&'a ObjectRow>>,
) -> Option<SearchObservationPair<'a>> {
    let unscoped = |row: &ObjectRow| {
        row.task_id.is_none() && row.repository_id.is_none() && row.worktree_id.is_none()
    };
    let id = row.object_id.as_deref()?;
    if row.row_class != Some(ObjectRowClass::Object) || !unscoped(row) {
        return None;
    }
    let known_surface = |candidate: &ObjectRow| {
        candidate.row_class == Some(ObjectRowClass::Projection)
            && candidate.object_kind.as_deref() == Some("evidence_surface")
            && candidate.object_id.is_none()
            && candidate.current_revision_id.as_deref() == Some(id)
            && unscoped(candidate)
    };
    // The canonical unscoped surface shares the observation's revision alias.
    // It neither creates a second observation nor adds an independent scope.
    let surface = match index.get(id)?.as_slice() {
        [only] if only.row_id == row.row_id => None,
        [first, second] if first.row_id == row.row_id && known_surface(second) => Some(*second),
        [first, second] if second.row_id == row.row_id && known_surface(first) => Some(*first),
        _ => return None,
    };
    let JournalPayload::SourceObservationRecorded(observation) =
        serde_json::from_str(row.payload_json.as_deref()?).ok()?
    else {
        return None;
    };
    let receipt_id = observation.source_receipt_ref.to_string();
    let [receipt_row] = index.get(receipt_id.as_str())?.as_slice() else {
        return None;
    };
    if receipt_row.row_class != Some(ObjectRowClass::Object)
        || !unscoped(receipt_row)
        || receipt_row.object_kind.as_deref() != Some("source_receipt")
        || receipt_row.object_id.as_ref() != Some(&receipt_id)
    {
        return None;
    }
    let JournalPayload::SourceReceiptRecorded(receipt) =
        serde_json::from_str(receipt_row.payload_json.as_deref()?).ok()?
    else {
        return None;
    };
    (observation.source_observation_id.to_string() == id
        && receipt.source_receipt_id == observation.source_receipt_ref
        && receipt.source_observation_id == observation.source_observation_id
        && receipt.source_instance_id == observation.source_instance_id
        && receipt.source_revision == observation.source_revision
        && observation.validate().is_ok()
        && receipt.validate().is_ok())
    .then_some(SearchObservationPair {
        observation: row,
        receipt: *receipt_row,
        surface,
        reference: id,
    })
}

/// Assess only the canonical source and repository closure; observation recording belongs to callers.
pub(crate) async fn check_source_access(
    writer: &WriterHandle,
    authority: &RepositoryReadAuthority<'_>,
    all_rows: &[ObjectRow],
    rows: &[&ObjectRow],
    deadline: Instant,
) -> Result<(), ErrorCode> {
    check_source_access_split(writer, authority, all_rows, rows, rows, None, deadline).await
}

/// `source_rows` may omit already admitted source leaves from the same request, never object scopes.
/// A search index locates row facts only; repository authority is always read fresh.
pub(crate) async fn check_source_access_split(
    writer: &WriterHandle,
    authority: &RepositoryReadAuthority<'_>,
    all_rows: &[ObjectRow],
    rows: &[&ObjectRow],
    source_rows: &[&ObjectRow],
    index: Option<&BTreeMap<&str, Vec<&ObjectRow>>>,
    deadline: Instant,
) -> Result<(), ErrorCode> {
    let empty_lookup = BTreeMap::new();
    for chunk in source_rows.chunks(usize::from(evertrace_domain::query::METADATA_READ_LIMIT)) {
        if Instant::now() >= deadline {
            return Err(ErrorCode::ResourceExhausted);
        }
        // Only evidence surfaces join another observation row here. Receipt and
        // digest assessment still receive their unchanged canonical inputs.
        let lookup = (!chunk
            .iter()
            .any(|row| row.object_kind.as_deref() == Some("evidence_surface")))
        .then_some(&empty_lookup);
        if !crate::session_import::source_rows_read_assessment(
            writer,
            authority,
            all_rows,
            chunk,
            lookup,
            Some(deadline),
        )
        .await
        .map_err(|_| ErrorCode::StoreCorrupt)?
        .0
        .is_empty()
        {
            return Err(ErrorCode::Untrusted);
        }
    }
    use crate::repository::row_repository_contexts_from_scopes;
    let scopes = if let Some(index) = index {
        let requested = rows
            .iter()
            .flat_map(|row| [row.task_id.as_deref(), row.worktree_id.as_deref()])
            .flatten()
            .collect::<BTreeSet<_>>();
        let scope_rows = requested.into_iter().flat_map(|reference| {
            index
                .get(reference)
                .into_iter()
                .flatten()
                .copied()
                .filter(move |row| row.object_id.as_deref() == Some(reference))
        });
        row_repository_contexts_from_scopes(scope_rows, rows)
    } else {
        row_repository_contexts_from_scopes(all_rows.iter(), rows)
    }
    .map_err(|_| ErrorCode::StoreCorrupt)?;
    if !crate::repository::repository_read_assessment(
        writer,
        scopes.values().flatten().copied().collect(),
        authority,
        deadline,
    )
    .await
    .map_err(|_| ErrorCode::StoreCorrupt)?
    .0
    .is_empty()
    {
        return Err(ErrorCode::Untrusted);
    }
    if Instant::now() >= deadline {
        return Err(ErrorCode::ResourceExhausted);
    }
    Ok(())
}

fn is_native_byte_position(receipt: &SourceReceipt) -> bool {
    receipt.source_kind == evertrace_domain::evidence::EvidenceSourceKind::CodexSessionJsonl
        && receipt.source_sequence_origin == Some(0)
        && receipt
            .source_byte_range
            .as_ref()
            .is_some_and(|range| range.end == receipt.source_sequence)
}

/// Admission verified each byte/CAS leg. Interpret the same proof on either search surface.
pub(crate) fn confirmed_source_coverage(
    receipt: &SourceReceipt,
    watermark: &evertrace_store::SourceIngestWatermark,
    through: Option<u64>,
    current: impl FnOnce() -> Option<evertrace_store::session_import::SessionImportCurrent>,
) -> bool {
    use evertrace_domain::source::{MetadataState, SessionBodyState};
    if !is_native_byte_position(receipt)
        || watermark.source_instance_id != receipt.source_instance_id
        || watermark.source_revision != receipt.source_revision
        || receipt.source_sequence > watermark.source_sequence
        || watermark.confirmed_prefix_digest.is_none()
    {
        return false;
    }
    // A confirmed earlier prefix is usable even when a later gap is open.
    let contiguous = watermark
        .earlier_prefix
        .as_ref()
        .filter(|prefix| prefix.through_byte < prefix.fence_byte)
        .map_or(watermark.source_sequence, |prefix| prefix.through_byte);
    through.is_some_and(|bound| bound <= contiguous)
        || contiguous == watermark.source_sequence
            && current().is_some_and(|current| {
                current.source_instance() == receipt.source_instance_id.as_str()
                    && current.metadata.source_revision == receipt.source_revision
                    && current.body_state == SessionBodyState::Imported
                    && current.metadata.metadata_state == MetadataState::Indexed
                    && watermark.source_sequence == current.metadata.file_size
            })
}

pub(crate) fn source_bridge_targets(
    facets: &evertrace_domain::query::QueryFacetSet,
) -> Option<[(&str, SourceObservationId); 2]> {
    use evertrace_domain::query::{AnswerShape, TemporalOrdering, requested_ordering};
    if facets.answer_shape != Some(AnswerShape::TemporalComparison)
        || requested_ordering(&facets.temporal_qualifiers) != Some(TemporalOrdering::Supersession)
    {
        return None;
    }
    let [left, right] = facets.target_anchors.as_slice() else {
        return None;
    };
    Some([
        (left, super::source_target_observation(left)?),
        (right, super::source_target_observation(right)?),
    ])
}

/// Both read scopes use the same two-hop replacement rule, independent of witness transport.
pub(crate) struct SourceBridgeOperands<'a> {
    pub source: &'a SourceInstanceId,
    pub parents: [Option<&'a SourceRevision>; 2],
    revisions: [&'a SourceRevision; 2],
}

impl<'a> SourceBridgeOperands<'a> {
    pub(crate) fn new(
        [left, right]: [&'a SourceReceipt; 2],
        parents: [Option<&'a SourceRevision>; 2],
    ) -> Option<Self> {
        let revisions = [&left.source_revision, &right.source_revision];
        (left.source_instance_id == right.source_instance_id
            && revisions[0] != revisions[1]
            && parents.iter().any(Option::is_some)
            && parents[0] != Some(revisions[1])
            && parents[1] != Some(revisions[0]))
        .then_some(Self {
            source: &left.source_instance_id,
            parents,
            revisions,
        })
    }

    pub(crate) fn find(
        &self,
        mut descriptor: impl FnMut(&SourceRevision) -> Option<(SourceRevision, u64)>,
    ) -> Option<(usize, &'a SourceRevision, &'a SourceRevision, u64)> {
        let mut matches = self
            .parents
            .into_iter()
            .enumerate()
            .filter_map(|(i, middle)| {
                let middle = middle?;
                let (parent, seq) = descriptor(middle)?;
                (parent == *self.revisions[1 - i]).then_some((
                    i,
                    middle,
                    self.revisions[1 - i],
                    seq,
                ))
            });
        let found = matches.next()?;
        matches.next().is_none().then_some(found)
    }
}

pub(crate) fn source_predecessor<'a>(
    receipt: &evertrace_domain::evidence::SourceReceipt,
    rows: impl Iterator<Item = &'a ObjectRow>,
) -> Option<evertrace_domain::evidence::SourceRevision> {
    source_replacement(&receipt.source_instance_id, &receipt.source_revision, rows)
        .map(|(parent, _)| parent)
}

pub(crate) fn source_replacement<'a>(
    source: &evertrace_domain::evidence::SourceInstanceId,
    revision: &evertrace_domain::evidence::SourceRevision,
    rows: impl Iterator<Item = &'a ObjectRow>,
) -> Option<(evertrace_domain::evidence::SourceRevision, u64)> {
    use evertrace_domain::evidence::SourceRevisionMode;

    let mut previous = None;
    for row in rows {
        if row.object_kind.as_deref() != Some("source_revision")
            || row.current_revision_id.as_deref() != Some(revision.as_str())
        {
            continue;
        }
        let JournalPayload::SourceRevisionRecorded(value) =
            serde_json::from_str(row.payload_json.as_deref()?).ok()?
        else {
            return None;
        };
        if &value.source_instance_id != source || &value.source_revision != revision {
            continue;
        }
        if value.mode != SourceRevisionMode::Replacement {
            return None;
        }
        let parent = value.previous_source_revision?;
        if &parent == revision || previous.as_ref().is_some_and(|(old, _)| old != &parent) {
            return None;
        }
        previous = Some((parent, row.source_event_seq));
    }
    previous
}

pub(crate) type SourceArchive = (
    Box<evertrace_domain::evidence::SourceReceipt>,
    Box<evertrace_domain::evidence::SourceObservation>,
);

pub(crate) fn source_archive<'a>(
    reference: &str,
    find_row: impl Fn(&str) -> Option<&'a ObjectRow>,
) -> Option<SourceArchive> {
    // Resolve stable public source/span identities, not an indexed timestamp.
    let observation_id = reference
        .parse::<evertrace_domain::ids::SourceObservationId>()
        .ok()
        .or_else(|| {
            evertrace_domain::evidence::EvidenceSurface::parse_candidate_ref(reference)
                .map(|value| value.0)
        })?;
    let reference = observation_id.to_string();
    let key = format!("object:evidence:source_observation:{reference}");
    let row = find_row(&key)?;
    let JournalPayload::SourceObservationRecorded(observation) =
        serde_json::from_str(row.payload_json.as_deref()?).ok()?
    else {
        return None;
    };
    let key = format!(
        "object:evidence:source_receipt:{}",
        observation.source_receipt_ref
    );
    let row = find_row(&key)?;
    let JournalPayload::SourceReceiptRecorded(receipt) =
        serde_json::from_str(row.payload_json.as_deref()?).ok()?
    else {
        return None;
    };
    if receipt.source_observation_id.to_string() != reference
        || receipt.source_receipt_id != observation.source_receipt_ref
        || receipt.source_instance_id != observation.source_instance_id
        || receipt.source_revision != observation.source_revision
        || receipt.validate().is_err()
    {
        return None;
    }
    Some((receipt, observation))
}

pub(crate) fn validate_search_workstream_links(
    work: &evertrace_domain::work::Workstream,
    index: &BTreeMap<&str, Vec<&ObjectRow>>,
) -> Result<(), ErrorCode> {
    let task = work.task_id.to_string();
    for id in work
        .parent_workstream_id
        .iter()
        .chain(&work.dependency_workstream_ids)
    {
        let reference = id.to_string();
        let Some([linked]) = index.get(reference.as_str()).map(Vec::as_slice) else {
            return Err(ErrorCode::Untrusted);
        };
        if linked.object_kind.as_deref() != Some("workstream")
            || linked.object_id.as_deref() != Some(reference.as_str())
            || linked.task_id.as_deref() != Some(task.as_str())
        {
            return Err(ErrorCode::Untrusted);
        }
    }
    Ok(())
}

pub(crate) fn structural_work_search_fact(
    task: &str,
    row: &ObjectRow,
    payload: &JournalPayload,
    live_workstream: bool,
) -> bool {
    row.task_id.as_deref() == Some(task)
        && match payload {
            JournalPayload::TaskRecorded(value) => {
                row.object_id.as_deref() == Some(value.task_id.to_string().as_str())
            }
            JournalPayload::WorkstreamRecorded(value) => {
                independently_scoped_workstream(row, value) || live_workstream
            }
            _ => false,
        }
}

pub(crate) fn is_work_search_member_kind(kind: &str) -> bool {
    matches!(kind, "workstream" | "work_episode" | "attempt")
}

fn decode_search_work(row: &ObjectRow) -> Result<JournalPayload, ErrorCode> {
    let value: JournalPayload =
        serde_json::from_str(row.payload_json.as_deref().ok_or(ErrorCode::StoreCorrupt)?)
            .map_err(|_| ErrorCode::StoreCorrupt)?;
    value.validate().map_err(|_| ErrorCode::StoreCorrupt)?;
    Ok(value)
}

pub(crate) fn independent_search_member(
    row: &ObjectRow,
    payload: &JournalPayload,
    index: &BTreeMap<&str, Vec<&ObjectRow>>,
) -> Result<bool, ErrorCode> {
    use evertrace_domain::work::{AttemptExecutionStatus, EpisodeLifecycle};
    // Only shapes whose actual dependencies are covered by the canonical read closure.
    let (task, stream, repository) = match payload {
        JournalPayload::WorkstreamRecorded(value) => {
            // The indexed goal text can use exact lineage observations without reading the shared lane
            // or interpreting its active Episode. Other Work candidates still need their own closure.
            return Ok(independently_scoped_workstream(row, value)
                || workstream_scope_identity(row, value)
                    && !value.worktree_lineage_refs.is_empty()
                    && value.worktree_lineage_refs.iter().all(|reference| {
                        let mut observations = index
                            .get(reference.as_str())
                            .into_iter()
                            .flatten()
                            .filter(|row| {
                                row.row_class == Some(ObjectRowClass::Object)
                                    && row.object_kind.as_deref() == Some("source_observation")
                                    && row.object_id.as_ref() == Some(reference)
                            });
                        reference
                            .parse::<evertrace_domain::ids::SourceObservationId>()
                            .is_ok()
                            && observations.next().is_some()
                            && observations.next().is_none()
                    }));
        }
        JournalPayload::WorkEpisodeRecorded(value)
            if value.lifecycle_status == EpisodeLifecycle::Closed
                && value.execution_lane_ids.is_empty()
                && value.attempt_ids.is_empty()
                && value.competing_attempt_group_ids.is_empty()
                && value.worktree_transition_refs.is_empty()
                && value.interruption_refs.is_empty()
                && value.completed_outcome_refs.is_empty()
                && value.selected_outcome_refs.is_empty()
                && value.checkpoint_refs.is_empty()
                && value.capture_gap_refs.is_empty()
                && value.capture_outage_refs.is_empty()
                && value.work_artifact_refs.is_empty()
                && value.segmentation_correction_refs.is_empty() =>
        {
            (
                value.task_id,
                value.workstream_id,
                value.repository_instance_id,
            )
        }
        JournalPayload::AttemptRecorded(value)
            if value.execution_status == AttemptExecutionStatus::Proposed
                && value.revision_generation == 1
                && value.resume_state_assessment.is_none()
                && value.composed_from_attempt_ids.is_empty()
                && value.competing_group_ids.is_empty()
                && value.worktree_transition_refs.is_empty()
                && value.work_binding_revision_refs.is_empty()
                && value.strategy_contract.search_policy_ref.is_none()
                && value.strategy_contract.objective_ref.is_none()
                && value.strategy_contract.target_refs.as_slice()
                    == [value.workstream_id.to_string()] =>
        {
            (
                value.task_id,
                value.workstream_id,
                value.repository_instance_id,
            )
        }
        _ => return Ok(false),
    };
    let Some(repository) = repository else {
        return Ok(false);
    };
    let stream_key = stream.to_string();
    if row.repository_id.as_deref() != Some(repository.to_string().as_str())
        || row.task_id.as_deref() != Some(task.to_string().as_str())
        || row.workstream_id.as_deref() != Some(stream_key.as_str())
    {
        return Ok(false);
    }
    let Some([parent]) = index.get(stream_key.as_str()).map(Vec::as_slice) else {
        return Ok(false);
    };
    let JournalPayload::WorkstreamRecorded(work) = decode_search_work(parent)? else {
        return Ok(false);
    };
    Ok(work.workstream_id == stream
        && work.task_id == task
        && work.repository_instance_id == Some(repository)
        && independently_scoped_workstream(parent, &work))
}

fn independently_scoped_workstream(
    row: &ObjectRow,
    work: &evertrace_domain::work::Workstream,
) -> bool {
    workstream_scope_identity(row, work)
        && work.worktree_lineage_refs.is_empty()
        && work.active_episode_id.is_none()
        && work.execution_lane_ids.is_empty()
}

fn workstream_scope_identity(row: &ObjectRow, work: &evertrace_domain::work::Workstream) -> bool {
    work.repository_instance_id
        .is_some_and(|id| row.repository_id.as_deref() == Some(id.to_string().as_str()))
        && row.task_id.as_deref() == Some(work.task_id.to_string().as_str())
        && row.object_id.as_ref() == row.workstream_id.as_ref()
        && row.object_id.as_deref() == Some(work.workstream_id.to_string().as_str())
}

fn work_search_authorization_rows(
    root: &ObjectRow,
    rows: &[ObjectRow],
    selected_task: Option<evertrace_domain::ids::TaskId>,
) -> Result<Option<Vec<ObjectRow>>, ErrorCode> {
    let mut index = BTreeMap::<&str, Vec<&ObjectRow>>::new();
    for row in rows {
        if let Some(id) = row.object_id.as_deref() {
            index.entry(id).or_default().push(row);
        }
    }
    for row in rows
        .iter()
        .filter(|row| row.object_kind.as_deref() == Some("workstream"))
    {
        let JournalPayload::WorkstreamRecorded(work) = decode_search_work(row)? else {
            return Err(ErrorCode::StoreCorrupt);
        };
        validate_search_workstream_links(&work, &index)?;
    }

    let Some(task) = selected_task.map(|id| id.to_string()) else {
        return Ok(None);
    };
    if root.task_id.as_deref() != Some(task.as_str()) {
        return Err(ErrorCode::Untrusted);
    }
    let payload = decode_search_work(root)?;
    let structural = match &payload {
        JournalPayload::TaskRecorded(_) => {
            structural_work_search_fact(&task, root, &payload, false)
        }
        JournalPayload::WorkstreamRecorded(work) if work.repository_instance_id.is_none() => {
            // A canonically non-repository member does not inherit unrelated repository shards.
            root.object_id.as_ref() == root.workstream_id.as_ref()
                && root.object_id.as_deref() == Some(work.workstream_id.to_string().as_str())
                && root.repository_id.is_none()
                && root.worktree_id.is_none()
                && work.worktree_instance_ids.is_empty()
                && work.worktree_lineage_refs.is_empty()
        }
        _ => false,
    };
    if !structural && !independent_search_member(root, &payload, &index)? {
        return Ok(None);
    }
    let task = task.as_str();
    let Some([task_row]) = index.get(task).map(Vec::as_slice) else {
        return Err(ErrorCode::Untrusted);
    };
    let physical = physical_read_index(rows);
    verify_task_request_roots(task_row, rows, &physical)?;
    let mut scoped = rows.to_vec();
    for row in &mut scoped {
        if row.row_id == root.row_id
            || row.task_id.as_deref() == Some(task)
                && matches!(row.object_kind.as_deref(), Some("task" | "workstream"))
                && structural_work_search_fact(task, row, &decode_search_work(row)?, false)
        {
            row.task_id = None;
        }
    }
    Ok(Some(scoped))
}

// A structural Task reference still requires its real request sources, not every repository membership.
fn verify_task_request_roots(
    task: &ObjectRow,
    rows: &[ObjectRow],
    physical: &BTreeMap<&str, Vec<&ObjectRow>>,
) -> Result<(), ErrorCode> {
    let JournalPayload::TaskRecorded(task_fact) = decode_search_work(task)? else {
        return Err(ErrorCode::StoreCorrupt);
    };
    let root_refs = &task_fact.request_root_refs;
    let goal_aliases = root_refs
        .iter()
        .filter_map(|reference| {
            use evertrace_domain::evidence::{
                ContentTrust, EvidenceSourceKind, ObservationRole, SourceRole,
            };
            let (receipt, observation) =
                source_archive(reference, |key| match physical.get(key)?.as_slice() {
                    [row] => Some(*row),
                    _ => None,
                })?;
            (receipt.identity_domain == evertrace_capture::goal_source::IDENTITY_DOMAIN
                && evertrace_capture::goal_source::is_source_revision(
                    receipt.source_revision.as_str(),
                )
                && receipt.source_kind == EvidenceSourceKind::Other
                && receipt.observation_role == ObservationRole::StateProbe
                && observation.source_role == SourceRole::Host
                && observation.content_trust == ContentTrust::Observed
                && observation.observation_role == ObservationRole::StateProbe
                && receipt.source_ref == format!("native-host-goal:{}", receipt.source_session_ref))
            .then_some(receipt.source_ref)
        })
        .collect::<BTreeSet<_>>();
    if !root_refs.iter().all(|reference| {
        goal_aliases.contains(reference)
            || rows.iter().any(|row| {
                row.object_id.as_ref() == Some(reference)
                    || row.current_revision_id.as_ref() == Some(reference)
            })
    }) {
        return Err(ErrorCode::Untrusted);
    }
    Ok(())
}

fn binding_shard_authorization_rows(
    root: &ObjectRow,
    rows: &[ObjectRow],
    scope: evertrace_domain::query::MemoryScopeSelection,
) -> Result<Option<Vec<ObjectRow>>, ErrorCode> {
    let JournalPayload::WorkBindingRecorded(binding) = decode_search_work(root)? else {
        return Err(ErrorCode::StoreCorrupt);
    };
    let primary = &binding.primary_binding;
    if !binding.secondary_bindings.is_empty()
        || primary.attempt_id.is_some()
        || primary.experiment_run_id.is_some()
        || primary.competing_group_id.is_some()
    {
        return Ok(None);
    }
    let index = physical_read_index(rows);
    let Some(repository) = operation_binding_read(root, &index)
        .filter(|proof| proof.matches_physical_scope(scope))
        .and_then(|proof| proof.shard()?.0)
        .map(|id| id.to_string())
    else {
        return Ok(None);
    };
    let (Some(task), Some(stream)) = (primary.task_id, primary.workstream_id) else {
        return Ok(None);
    };
    let (task, stream) = (task.to_string(), stream.to_string());
    let episode = primary.episode_id.map(|id| id.to_string());
    let Some([task_row]) = index.get(task.as_str()).map(Vec::as_slice) else {
        return Err(ErrorCode::Untrusted);
    };
    verify_task_request_roots(task_row, rows, &index)?;
    let mut scoped = rows.to_vec();
    for row in &mut scoped {
        // Only the selected assignment's structural chain. All its sources and named scopes still
        // go through the ordinary closure; other Work in that closure does not inherit this rule.
        let primary_member = row.repository_id.as_ref() == Some(&repository)
            && match row.object_kind.as_deref() {
                Some("workstream") => row.object_id.as_ref() == Some(&stream),
                Some("work_episode") => {
                    episode.is_some()
                        && row.object_id == episode
                        && row.workstream_id.as_ref() == Some(&stream)
                }
                _ => false,
            };
        if row.task_id.as_ref() == Some(&task)
            && (row.row_id == task_row.row_id
                || primary_member
                || (row.row_id == root.row_id && row.repository_id.as_ref() == Some(&repository)))
        {
            row.task_id = None;
        }
    }
    Ok(Some(scoped))
}

/// Use the existing bounded exact-read dependencies for scoped search candidates.
/// A bare index scope is not proof that the source of its text remains readable.
pub(crate) struct SearchReadAccess<'a> {
    pub writer: &'a WriterHandle,
    pub authority: RepositoryReadAuthority<'a>,
    /// A verified explicit Task selection, not the caller's ambient Work assignment.
    pub selected_task: Option<evertrace_domain::ids::TaskId>,
    pub frontier: u64,
    pub config_hash: [u8; 32],
    pub deadline: Instant,
}

fn support_closure_in_shard(
    rows: &[ObjectRow],
    (repository, worktree, task): (
        evertrace_domain::ids::RepositoryId,
        Option<evertrace_domain::ids::WorktreeId>,
        Option<evertrace_domain::ids::TaskId>,
    ),
) -> bool {
    let worktree = worktree.map(|id| id.to_string());
    let task = task.map(|id| id.to_string());
    let selected = rows.iter().collect::<Vec<_>>();
    let Ok(scopes) = crate::repository::row_repository_contexts_from_scopes(rows.iter(), &selected)
    else {
        return false;
    };
    // A shard grants no new access to peer repositories or unrelated Work contexts.
    scopes.values().any(|ids| ids.contains(&repository))
        && scopes
            .values()
            .all(|ids| ids.iter().all(|id| *id == repository))
        && rows.iter().all(|row| {
            (row.task_id.is_none() || row.task_id == task)
                && (worktree.is_none() || row.worktree_id.is_none() || row.worktree_id == worktree)
        })
}

/// Ordinary Search families whose public current revision and source/scope closure use exact reads.
pub(crate) const SCOPED_OBJECT_KINDS: &[&str] = &[
    "atom_revision",
    "task",
    "workstream",
    "work_episode",
    "attempt",
    "procedure_revision",
    "revision_proposal_revision",
    "semantic_digest",
];

pub(crate) fn atom_validity(
    row: &ObjectRow,
    revision: &str,
) -> Option<evertrace_domain::semantic::ValidityInterval> {
    if row.object_kind.as_deref() != Some("atom_revision")
        || row.current_revision_id.as_deref() != Some(revision)
    {
        return None;
    }
    let JournalPayload::AtomRecorded(atom) =
        serde_json::from_str(row.payload_json.as_deref()?).ok()?
    else {
        return None;
    };
    if atom.revision_id.to_string() != revision
        || row.object_id.as_deref() != Some(atom.atom_id.to_string().as_str())
        || atom.validate().is_err()
    {
        return None;
    }
    Some(atom.validity_interval)
}

pub(crate) fn revision_order_position(row: &ObjectRow) -> Option<RevisionOrderPosition> {
    if row.source_event_seq == 0 {
        return None;
    }
    Some(RevisionOrderPosition {
        anchor: row.object_id.clone()?,
        sequence: row.source_event_seq,
    })
}

impl SearchReadAccess<'_> {
    pub async fn check_revision(&self, revision: &str) -> Result<(), ErrorCode> {
        self.checked_atom_revision(revision).await.map(drop)
    }

    pub(super) async fn checked_atom_position(
        &self,
        revision: &str,
        supersession: bool,
    ) -> Result<super::TemporalPosition, ErrorCode> {
        let context = self.checked_atom_revision(revision).await?;
        let row = context.selected.as_ref().ok_or(ErrorCode::StoreCorrupt)?;
        let (validity, revision_order) = if supersession {
            (
                None,
                Some(revision_order_position(row).ok_or(ErrorCode::StoreCorrupt)?),
            )
        } else {
            (
                Some(atom_validity(row, revision).ok_or(ErrorCode::StoreCorrupt)?),
                None,
            )
        };
        Ok(super::TemporalPosition::Object {
            validity,
            revision_order,
            contextual: false,
        })
    }

    pub(crate) async fn checked_atom_revision(
        &self,
        revision: &str,
    ) -> Result<Box<StoredFieldsContext>, ErrorCode> {
        self.check(
            ExactReadQuery::Fields(ExactFieldsQuery {
                revision_ref: revision.to_owned(),
            }),
            Some(revision),
            Some("atom_revision"),
            None,
        )
        .await
    }

    pub(super) async fn checked_core_membership(
        &self,
        revision: evertrace_domain::revision::RevisionId,
    ) -> Result<Box<StoredFieldsContext>, ErrorCode> {
        let revision = revision.to_string();
        self.check_exact_record(&revision, &revision, "core_membership")
            .await
    }

    /// A lagging index may offer an immutable revision; only its current alias can grant Search access.
    pub(crate) async fn check_current(
        &self,
        key: &str,
        revision: &str,
        kind: &str,
    ) -> Result<(), ErrorCode> {
        self.checked_current(key, revision, kind).await.map(drop)
    }

    pub(crate) async fn checked_current(
        &self,
        key: &str,
        revision: &str,
        kind: &str,
    ) -> Result<Box<StoredFieldsContext>, ErrorCode> {
        self.checked_current_reference(key, Some(revision), kind)
            .await
    }

    /// Exact Procedure inspection can read history but must still verify its source closure.
    pub(crate) async fn check_procedure_revision(
        &self,
        key: &str,
        revision: &str,
    ) -> Result<(), ErrorCode> {
        let context = self
            .check_exact_record(key, revision, "procedure_revision")
            .await?;
        if context
            .selected
            .as_ref()
            .and_then(|row| row.object_id.as_deref())
            != Some(key)
        {
            return Err(ErrorCode::StoreCorrupt);
        }
        Self::check_compiled_sources(&context)
    }

    fn check_compiled_sources(context: &StoredFieldsContext) -> Result<(), ErrorCode> {
        let row = context.selected.as_ref().ok_or(ErrorCode::StoreCorrupt)?;
        // A missing or suppressed dependency is not permission to use compiled text.
        let present = |reference: &str| {
            context.rows.iter().any(|fact| {
                fact.object_id.as_deref() == Some(reference)
                    || fact.current_revision_id.as_deref() == Some(reference)
            })
        };
        let payload =
            serde_json::from_str(row.payload_json.as_deref().ok_or(ErrorCode::StoreCorrupt)?)
                .map_err(|_| ErrorCode::StoreCorrupt)?;
        let draft = match &payload {
            JournalPayload::ProcedureRevisionRecorded(procedure) => &procedure.draft,
            JournalPayload::RevisionProposalRecorded(proposal) => {
                let evertrace_domain::semantic::ProposalPayload::Procedure(method) =
                    &proposal.payload
                else {
                    return Err(ErrorCode::Untrusted);
                };
                if !proposal
                    .source_cohort_refs
                    .iter()
                    .chain(&proposal.evidence_refs)
                    .all(|id| present(id))
                {
                    return Err(ErrorCode::Untrusted);
                }
                method.draft()
            }
            JournalPayload::SemanticDigestRecorded(digest) => {
                return if digest.selected_direct_refs.iter().all(|id| present(id))
                    && digest
                        .episode_revision_id
                        .is_none_or(|id| present(&id.to_string()))
                {
                    Ok(())
                } else {
                    Err(ErrorCode::Untrusted)
                };
            }
            _ => return Err(ErrorCode::StoreCorrupt),
        };
        if draft.evidence_refs.iter().any(|id| !present(id))
            || draft
                .support_revision_refs
                .iter()
                .any(|id| !present(&id.to_string()))
        {
            return Err(ErrorCode::Untrusted);
        }
        Ok(())
    }

    pub(crate) async fn checked_current_reference(
        &self,
        key: &str,
        revision: Option<&str>,
        kind: &str,
    ) -> Result<Box<StoredFieldsContext>, ErrorCode> {
        let context = self.check_current_record(key, revision, kind, None).await?;
        let row = context.selected.as_ref().ok_or(ErrorCode::StoreCorrupt)?;
        if row.object_id.as_deref() != Some(key) {
            return Err(ErrorCode::StoreCorrupt);
        }
        if matches!(
            kind,
            "procedure_revision" | "revision_proposal_revision" | "semantic_digest"
        ) {
            Self::check_compiled_sources(&context)?;
        }
        if kind == "work_episode" {
            let JournalPayload::WorkEpisodeRecorded(episode) =
                serde_json::from_str(row.payload_json.as_deref().ok_or(ErrorCode::StoreCorrupt)?)
                    .map_err(|_| ErrorCode::StoreCorrupt)?
            else {
                return Err(ErrorCode::StoreCorrupt);
            };
            use evertrace_domain::work::EpisodeLifecycle;
            if episode.lifecycle_status != EpisodeLifecycle::Closed {
                if episode.lifecycle_status == EpisodeLifecycle::Open {
                    // Nested receipt rows locate immutable coverage, but only the receipt root
                    // rechecks the source witnesses and their suppression under the same deadline.
                    for receipt in &episode.capture_receipt_revision_ids {
                        let revision = receipt.to_string();
                        let lane = context
                            .rows
                            .iter()
                            .find(|row| {
                                row.object_kind.as_deref() == Some("capture_receipt")
                                    && row.current_revision_id.as_deref() == Some(revision.as_str())
                            })
                            .and_then(|row| row.object_id.as_deref())
                            .ok_or(ErrorCode::Untrusted)?;
                        Box::pin(self.check_exact_record(lane, &revision, "capture_receipt"))
                            .await?;
                    }
                }
                return Ok(context);
            }
            let read_payload = |kind: &str, reference: &str| {
                context
                    .rows
                    .iter()
                    .find(|row| {
                        row.object_kind.as_deref() == Some(kind)
                            && row.object_id.as_deref() == Some(reference)
                    })
                    .and_then(|row| row.payload_json.as_deref())
                    .ok_or(ErrorCode::Untrusted)
            };
            if let Some(snapshot) = episode
                .exit_worktree_snapshot_id
                .or(episode.entry_worktree_snapshot_id)
            {
                let payload = read_payload("worktree_snapshot", &snapshot.to_string())?;
                if !matches!(serde_json::from_str::<JournalPayload>(payload),
                    Ok(JournalPayload::WorktreeSnapshotRecorded(snapshot))
                        if Some(snapshot.worktree_instance_id) == episode.worktree_instance_id)
                {
                    return Err(ErrorCode::Untrusted);
                }
            } else if let Some(worktree) = episode.worktree_instance_id {
                let payload = read_payload("worktree", &worktree.to_string())?;
                if !matches!(serde_json::from_str::<JournalPayload>(payload),
                    Ok(JournalPayload::WorktreeInstanceRecorded(tree))
                        if tree.lifecycle == evertrace_domain::repository::WorktreeLifecycle::Active)
                {
                    return Err(ErrorCode::ResourceExhausted);
                }
            }
        }
        Ok(context)
    }

    async fn checked_work_archive(
        &self,
        references: &[String],
        rows: &[ObjectRow],
        cas_dir: &std::path::Path,
        archive: &mut RelationArchiveBudget,
    ) -> Result<BTreeSet<String>, ErrorCode> {
        let observations = references
            .iter()
            .filter(|id| id.parse::<SourceObservationId>().is_ok())
            .cloned()
            .collect::<BTreeSet<_>>();
        if observations.is_empty()
            || check_relation_archive(
                &observations,
                self.writer,
                cas_dir,
                &physical_read_index(rows),
                archive,
                self.deadline,
            )
            .await
        {
            return Ok(observations);
        }
        Err(if Instant::now() >= self.deadline {
            ErrorCode::ResourceExhausted
        } else {
            ErrorCode::NotFound
        })
    }

    pub(crate) async fn checked_task_member_root(
        &self,
        selection: &evertrace_domain::query::ExactFieldIdentity,
        state: &evertrace_domain::query::ObjectReadState,
        cas_dir: &std::path::Path,
        archive: &mut RelationArchiveBudget,
    ) -> Result<(), ErrorCode> {
        let context =
            Box::pin(self.check_record(&selection.object_ref, &selection.revision_ref, "task"))
                .await?;
        let row = context
            .selected
            .as_ref()
            .filter(|row| row.object_id.as_ref() == Some(&selection.object_ref))
            .ok_or(ErrorCode::Untrusted)?;
        let JournalPayload::TaskRecorded(value) = decode_search_work(row)? else {
            return Err(ErrorCode::StoreCorrupt);
        };
        if context.state != *state || self.selected_task != Some(value.task_id) {
            return Err(ErrorCode::Untrusted);
        }
        self.checked_work_archive(&value.request_root_refs, &context.rows, cas_dir, archive)
            .await
            .map(drop)
    }

    pub(crate) async fn checked_workstream(
        &self,
        id: evertrace_domain::ids::WorkstreamId,
        cas_dir: &std::path::Path,
        archive: &mut RelationArchiveBudget,
    ) -> Result<
        (
            ObjectRow,
            Box<evertrace_domain::work::Workstream>,
            BTreeSet<String>,
        ),
        ErrorCode,
    > {
        let mut context =
            Box::pin(self.checked_current_reference(&id.to_string(), None, "workstream")).await?;
        let row = context.selected.take().ok_or(ErrorCode::StoreCorrupt)?;
        let JournalPayload::WorkstreamRecorded(work) = decode_search_work(&row)? else {
            return Err(ErrorCode::StoreCorrupt);
        };
        if work.workstream_id != id {
            return Err(ErrorCode::StoreCorrupt);
        }
        let sources = self
            .checked_work_archive(&work.worktree_lineage_refs, &context.rows, cas_dir, archive)
            .await?;
        Ok((row, work, sources))
    }

    async fn checked_task_root(
        &self,
        task: evertrace_domain::ids::TaskId,
        cas_dir: &std::path::Path,
        archive: &mut RelationArchiveBudget,
    ) -> Result<(ObjectRow, BTreeSet<String>), ErrorCode> {
        if self.selected_task != Some(task) {
            return Err(ErrorCode::Untrusted);
        }
        let mut context = Box::pin(self.checked_current_reference(&task.to_string(), None, "task"))
            .await
            .map_err(|error| match error {
                ErrorCode::NotFound => ErrorCode::Untrusted,
                other => other,
            })?;
        let row = context.selected.take().ok_or(ErrorCode::StoreCorrupt)?;
        let JournalPayload::TaskRecorded(task_record) = decode_search_work(&row)? else {
            return Err(ErrorCode::StoreCorrupt);
        };
        if task_record.task_id != task {
            return Err(ErrorCode::StoreCorrupt);
        }
        let sources = self
            .checked_work_archive(
                &task_record.request_root_refs,
                &context.rows,
                cas_dir,
                archive,
            )
            .await?;
        Ok((row, sources))
    }

    pub(crate) async fn checked_work_episode(
        &self,
        id: evertrace_domain::ids::WorkEpisodeId,
    ) -> Option<(ObjectRow, Box<evertrace_domain::work::WorkEpisode>)> {
        let mut context =
            Box::pin(self.checked_current_reference(&id.to_string(), None, "work_episode"))
                .await
                .ok()?;
        let row = context.selected.take()?;
        let JournalPayload::WorkEpisodeRecorded(episode) = decode_search_work(&row).ok()? else {
            return None;
        };
        (episode.episode_id == id).then_some((row, episode))
    }

    pub(crate) async fn current_task_workstream_episode(
        &self,
        task: evertrace_domain::ids::TaskId,
        stream: evertrace_domain::ids::WorkstreamId,
        cas_dir: &std::path::Path,
        archive: &mut RelationArchiveBudget,
    ) -> Option<ScopedWorkRead> {
        use super::{TASK_WORKSTREAM_RELATION as FIRST, WORKSTREAM_EPISODE_RELATION as NEXT};
        let mut proof = ScopedWorkRead::default();
        proof.path.missing.extend([FIRST, NEXT]);
        match Box::pin(self.checked_task_root(task, cas_dir, archive)).await {
            Ok((row, sources)) => {
                proof.rows.push(row);
                proof.archive_sources = sources;
            }
            Err(ErrorCode::NotFound) => {
                proof.archive_gap = true;
                return Some(proof);
            }
            Err(_) => return None,
        }
        let work = match Box::pin(self.checked_workstream(stream, cas_dir, archive)).await {
            Ok((row, work, sources)) if work.task_id == task => {
                proof.rows.push(row);
                proof.archive_sources.extend(sources);
                proof
                    .path
                    .edges
                    .push((task.to_string(), stream.to_string(), FIRST.into()));
                proof.path.missing.remove(FIRST);
                work
            }
            Err(ErrorCode::NotFound) => {
                proof.archive_gap = true;
                return Some(proof);
            }
            _ => return None,
        };
        let Some(id) = work.active_episode_id else {
            return Some(proof);
        };
        let Some((row, episode)) = Box::pin(self.checked_work_episode(id)).await else {
            return Some(proof);
        };
        if current_workstream_episode(&work, &episode) {
            proof
                .path
                .edges
                .push((id.to_string(), stream.to_string(), NEXT.into()));
            proof.path.missing.remove(NEXT);
            proof
                .path
                .rows
                .push(evertrace_store::query::canonical_work_episode_source(&row, true).ok()?);
            proof.rows.push(row);
        }
        Some(proof)
    }

    pub(crate) async fn current_task_workstreams(
        &self,
        search: &evertrace_store::SearchIndex,
        task: evertrace_domain::ids::TaskId,
        slots: usize,
        cas_dir: &std::path::Path,
        archive: &mut RelationArchiveBudget,
    ) -> Option<ScopedWorkRead> {
        use super::TASK_WORKSTREAM_RELATION as KIND;
        if !(2..=32).contains(&slots) {
            return None;
        }
        let key = task.to_string();
        let mut proof = ScopedWorkRead::default();
        let (row, sources) = match Box::pin(self.checked_task_root(task, cas_dir, archive)).await {
            Ok(root) => root,
            Err(ErrorCode::NotFound) => {
                proof.archive_gap = true;
                proof.path.missing.insert(KIND);
                return Some(proof);
            }
            Err(_) => return None,
        };
        proof.archive_sources = sources;
        let read = async {
            let snapshot = search
                .snapshot_after_validated_frontier(self.frontier)
                .await
                .ok()?;
            if snapshot.frontier() != self.frontier
                || snapshot.authoritative_frontier() != self.frontier
            {
                return None;
            }
            // One child lookahead can name an authorized omitted ref, not expand the answer window.
            snapshot
                .adjacent_relations(
                    std::slice::from_ref(&key),
                    &[KIND.into()],
                    RelationDirection::Outgoing,
                    slots,
                )
                .await
                .ok()?
        };
        let neighbours =
            tokio::time::timeout_at(tokio::time::Instant::from_std(self.deadline), read)
                .await
                .ok()??;
        proof.rows.push(row);
        let discovered = neighbours.edges.len();
        for edge in neighbours.edges {
            let child = edge.target_id?;
            if edge.source_id.as_deref() != Some(key.as_str())
                || edge.relation_kind.as_deref() != Some(KIND)
            {
                return None;
            }
            match Box::pin(self.checked_workstream(child.parse().ok()?, cas_dir, archive)).await {
                Ok((row, stream, sources)) if stream.task_id == task => {
                    proof.path.edges.push((key.clone(), child, KIND.into()));
                    proof.rows.push(row);
                    proof.archive_sources.extend(sources);
                }
                Err(ErrorCode::NotFound) => proof.archive_gap = true,
                Err(ErrorCode::Untrusted) => proof.access_gap = true,
                _ => return None,
            }
        }
        if discovered == 0 || proof.path.edges.len() < discovered || discovered == slots {
            proof.path.missing.insert(KIND);
        }
        Some(proof)
    }

    pub(crate) async fn check_evidence(&self, source: &str) -> Result<(), ErrorCode> {
        self.check_record(source, source, "source_observation")
            .await
            .map(drop)
    }

    pub(crate) async fn checked_source_receipt(
        &self,
        source: &str,
        archive: Option<(&std::path::Path, &mut RelationArchiveBudget)>,
    ) -> Result<Box<evertrace_domain::evidence::SourceReceipt>, ErrorCode> {
        let context = self
            .check_record(source, source, "source_observation")
            .await?;
        let (receipt, observation) = source_archive(source, |key| {
            context.rows.iter().find(|row| row.row_id == key)
        })
        .ok_or(ErrorCode::StoreCorrupt)?;
        if let Some((cas_dir, budget)) = archive
            && !verify_source_archives(
                vec![(receipt.clone(), observation)],
                self.writer,
                cas_dir,
                budget,
                self.deadline,
            )
            .await
        {
            return Err(ErrorCode::NotFound);
        }
        Ok(receipt)
    }

    /// The caller holds a same-frontier exact source grant; this read supplies coverage, not permission.
    pub(super) async fn checked_source_coverage(
        &self,
        receipt: &SourceReceipt,
        through: Option<u64>,
    ) -> bool {
        if !is_native_byte_position(receipt) {
            return false;
        }
        let context = async {
            let source = receipt.source_instance_id.as_str();
            match self.writer.session_import_context(source).await? {
                None if source != receipt.source_session_ref => {
                    self.writer
                        .session_import_context(&receipt.source_session_ref)
                        .await
                }
                current => Ok(current),
            }
        };
        let Ok(Ok(Some(context))) = tokio::time::timeout_at(self.deadline.into(), context).await
        else {
            return false;
        };
        context.frontier == self.frontier
            && context.watermark.as_ref().is_some_and(|watermark| {
                confirmed_source_coverage(receipt, watermark, through, || Some(context.current))
            })
    }

    pub(crate) async fn check_record(
        &self,
        key: &str,
        revision: &str,
        kind: &str,
    ) -> Result<Box<StoredFieldsContext>, ErrorCode> {
        self.check_current_record(key, Some(revision), kind, None)
            .await
    }

    pub(crate) async fn check_binding_in_scope(
        &self,
        reference: &str,
        scope: evertrace_domain::query::MemoryScopeSelection,
    ) -> Result<Box<StoredFieldsContext>, ErrorCode> {
        use evertrace_domain::query::MemoryScopeSelection as Scope;
        let shard =
            matches!(scope, Scope::Repository { .. } | Scope::Worktree { .. }).then_some(scope);
        self.check_current_record(reference, Some(reference), "work_binding", shard)
            .await
    }

    async fn check_current_record(
        &self,
        key: &str,
        revision: Option<&str>,
        kind: &str,
        binding_scope: Option<evertrace_domain::query::MemoryScopeSelection>,
    ) -> Result<Box<StoredFieldsContext>, ErrorCode> {
        let query = ExactReadQuery::Record(ExactRecordQuery {
            reference: ExactRecordRef {
                stable_key: key.to_owned(),
                revision_ref: None,
            },
            field: None,
            range: None,
            expected_data_identity: None,
            expected_selection: None,
        });
        self.check(query, revision, Some(kind), binding_scope).await
    }

    async fn checked_support_root(
        &self,
        revision: &str,
        kind: Option<&str>,
    ) -> Option<Box<StoredFieldsContext>> {
        let context = self.check_exact(revision, revision, kind).await.ok()?;
        context.support_contract_ref?;
        Some(context)
    }

    async fn check_exact_record(
        &self,
        key: &str,
        revision: &str,
        kind: &str,
    ) -> Result<Box<StoredFieldsContext>, ErrorCode> {
        self.check_exact(key, revision, Some(kind)).await
    }

    async fn check_exact(
        &self,
        key: &str,
        revision: &str,
        kind: Option<&str>,
    ) -> Result<Box<StoredFieldsContext>, ErrorCode> {
        self.check(
            ExactReadQuery::Record(ExactRecordQuery {
                reference: ExactRecordRef {
                    stable_key: key.to_owned(),
                    revision_ref: Some(revision.to_owned()),
                },
                field: None,
                range: None,
                expected_data_identity: None,
                expected_selection: None,
            }),
            Some(revision),
            kind,
            None,
        )
        .await
    }

    async fn check(
        &self,
        query: ExactReadQuery,
        revision: Option<&str>,
        kind: Option<&str>,
        binding_scope: Option<evertrace_domain::query::MemoryScopeSelection>,
    ) -> Result<Box<StoredFieldsContext>, ErrorCode> {
        let read = async {
            let (cancelled, _cancel_on_drop) =
                evertrace_store::StoreReadHandle::cancellation_scope();
            let MetadataReadOutcome::Page(context) = self
                .writer
                .read_stored_fields_context(
                    Box::new(query),
                    cancelled,
                    self.deadline,
                    self.config_hash,
                )
                .await
                .map_err(|_| ErrorCode::StoreCorrupt)?
            else {
                return Err(ErrorCode::ResourceExhausted);
            };
            if context.state.frontier != self.frontier
                || context.selected.as_ref().is_none_or(|row| {
                    row.current_revision_id.is_none()
                        || revision.is_some_and(|expected| {
                            row.current_revision_id.as_deref() != Some(expected)
                        })
                        || kind.is_some_and(|kind| row.object_kind.as_deref() != Some(kind))
                })
            {
                return Err(ErrorCode::StoreCorrupt);
            }
            if context.source_suppressed {
                return Err(ErrorCode::Untrusted);
            }
            let root = context.selected.as_ref().ok_or(ErrorCode::StoreCorrupt)?;
            let scoped = if let Some(scope) = binding_scope {
                binding_shard_authorization_rows(root, &context.rows, scope)?
            } else if kind.is_some_and(|kind| kind == "task" || is_work_search_member_kind(kind)) {
                work_search_authorization_rows(root, &context.rows, self.selected_task)?
            } else {
                None
            };
            // An exact source uses the Task row for association metadata only.
            let refs = scoped
                .as_deref()
                .unwrap_or(&context.rows)
                .iter()
                .filter(|row| {
                    kind != Some("source_observation") || row.object_kind.as_deref() != Some("task")
                })
                .collect::<Vec<_>>();
            check_source_access(
                self.writer,
                &self.authority,
                &context.rows,
                &refs,
                self.deadline,
            )
            .await?;
            let state = self
                .writer
                .read_handle()
                .state()
                .await
                .map_err(|_| ErrorCode::StoreCorrupt)?;
            if state != (self.frontier, context.state.data_identity) {
                return Err(ErrorCode::StoreCorrupt);
            }
            Ok(context)
        };
        tokio::time::timeout_at(tokio::time::Instant::from_std(self.deadline), read)
            .await
            .map_err(|_| ErrorCode::ResourceExhausted)?
    }
}
