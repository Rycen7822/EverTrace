use evertrace_domain::query::MetadataReadOutcome;

use super::*;

pub fn select_object_row_rows<'a>(
    rows: &'a [ObjectRow],
    identifier: &str,
) -> Result<Option<(&'a ObjectRow, bool)>, StoreError> {
    let eligible = |row: &&ObjectRow| {
        row.row_kind == ObjectRowKind::Data && row.row_class == Some(ObjectRowClass::Object)
    };
    let mut exact = rows
        .iter()
        .filter(eligible)
        // A checkpoint borrows its frozen Episode revision; it is not that revision's owner.
        .filter(|row| row.object_kind.as_deref() != Some("work_checkpoint"))
        .filter(|row| row.current_revision_id.as_deref() == Some(identifier));
    if let Some(row) = exact.next() {
        if exact.next().is_some() {
            return Err(StoreError::StoreCorrupt);
        }
        let object_id = row.object_id.as_deref().ok_or(StoreError::StoreCorrupt)?;
        let current = current_object_row_rows(rows, object_id)?.ok_or(StoreError::StoreCorrupt)?;
        return Ok(Some((row, current == row)));
    }
    Ok(current_object_row_rows(rows, identifier)?.map(|row| (row, true)))
}

fn current_object_row_rows<'a>(
    rows: &'a [ObjectRow],
    object_id: &str,
) -> Result<Option<&'a ObjectRow>, StoreError> {
    let mut rows = rows.iter().filter(|row| {
        row.row_kind == ObjectRowKind::Data
            && row.row_class == Some(ObjectRowClass::Object)
            && row.object_id.as_deref() == Some(object_id)
    });
    let Some(mut current) = rows.next() else {
        return Ok(None);
    };
    if current.object_id.is_none() || current.current_revision_id.is_none() {
        return Err(StoreError::StoreCorrupt);
    }
    let mut tied = false;
    for row in rows {
        if row.object_id.is_none() || row.current_revision_id.is_none() {
            return Err(StoreError::StoreCorrupt);
        }
        match row.source_event_seq.cmp(&current.source_event_seq) {
            std::cmp::Ordering::Greater => {
                current = row;
                tied = false;
            }
            std::cmp::Ordering::Equal => tied = true,
            std::cmp::Ordering::Less => {}
        }
    }
    (!tied)
        .then_some(Some(current))
        .ok_or(StoreError::StoreCorrupt)
}

pub fn source_references_for(row: &ObjectRow, payload: &JournalPayload) -> BTreeSet<String> {
    let mut refs = read_dependencies_for(row, payload);
    match payload {
        JournalPayload::TaskRecorded(value) => {
            refs.extend(value.predecessor_revision_id.map(|id| id.to_string()));
            refs.extend(value.continuation_of_task_id.map(|id| id.to_string()));
            refs.extend(value.split_from_task_id.map(|id| id.to_string()));
            refs.extend(value.split_into_task_ids.iter().map(ToString::to_string));
            refs.extend(value.merged_from_task_ids.iter().map(ToString::to_string));
            refs.extend(value.merged_into_task_id.map(|id| id.to_string()));
            for scope in &value.scope_memberships {
                refs.extend(scope.repository_instance_id.map(|id| id.to_string()));
                refs.extend(scope.worktree_instance_ids.iter().map(ToString::to_string));
            }
        }
        JournalPayload::WorkstreamRecorded(value) => {
            refs.insert(value.task_id.to_string());
            refs.extend(value.predecessor_revision_id.map(|id| id.to_string()));
            refs.extend(value.repository_instance_id.map(|id| id.to_string()));
            refs.extend(value.worktree_instance_ids.iter().map(ToString::to_string));
            refs.extend(value.worktree_lineage_refs.iter().cloned());
            refs.extend(value.parent_workstream_id.map(|id| id.to_string()));
            refs.extend(
                value
                    .dependency_workstream_ids
                    .iter()
                    .map(ToString::to_string),
            );
            refs.extend(value.active_episode_id.map(|id| id.to_string()));
            refs.extend(value.execution_lane_ids.iter().map(ToString::to_string));
        }
        JournalPayload::WorkEpisodeRecorded(value) => {
            refs.insert(value.workstream_id.to_string());
            refs.extend(value.attempt_ids.iter().map(ToString::to_string));
            refs.extend(
                value
                    .competing_attempt_group_ids
                    .iter()
                    .map(ToString::to_string),
            );
            refs.extend(value.checkpoint_refs.iter().cloned());
            refs.extend(value.completed_outcome_refs.iter().cloned());
            refs.extend(value.selected_outcome_refs.iter().cloned());
            refs.extend(value.interruption_refs.iter().cloned());
        }
        JournalPayload::WorkArtifactRecorded(value) => {
            refs.extend(value.revision.parent_revision_id.map(|id| id.to_string()));
        }
        JournalPayload::ResultEvidenceRecorded(value) => {
            refs.extend(value.parent_revision_id.map(|id| id.to_string()));
        }
        JournalPayload::RecoveryApplicationRecorded(value) => {
            refs.extend(value.parent_revision_id.map(|id| id.to_string()));
        }
        JournalPayload::RecoveryCaptureRequestRecorded(value) => {
            refs.extend(value.parent_request_revision_id.map(|id| id.to_string()));
        }
        JournalPayload::WorktreeInstanceRecorded(value) => {
            refs.extend(
                value
                    .predecessor_revision
                    .map(|revision| format!("{}@{revision}", value.worktree_instance_id)),
            );
            refs.extend(
                value
                    .recreated_from_worktree_instance_id
                    .map(|id| id.to_string()),
            );
        }
        JournalPayload::OperationBurstRecorded(value) => {
            for member in &value.members {
                refs.insert(format!(
                    "{}@{}",
                    member.operation_id, member.operation_revision
                ));
                refs.extend(member.attempt_revision_id.map(|id| id.to_string()));
            }
        }
        JournalPayload::WorkBindingRecorded(value) => {
            refs.extend(value.predecessor_revision_id.map(|id| id.to_string()));
        }
        JournalPayload::WorktreeTransitionRecorded(value) => {
            refs.extend(
                value
                    .predecessor_revision
                    .map(|revision| format!("{}@{revision}", value.worktree_transition_id)),
            );
        }
        JournalPayload::AttemptRecorded(value) => {
            refs.insert(value.workstream_id.to_string());
            refs.extend(value.episode_id.map(|id| id.to_string()));
            refs.extend(value.resumes_from_attempt_id.map(|id| id.to_string()));
            refs.extend(value.resume_source_snapshot_id.map(|id| id.to_string()));
            refs.extend(value.resume_target_snapshot_id.map(|id| id.to_string()));
            refs.extend(value.integration_event_refs.iter().map(ToString::to_string));
            refs.extend(
                value
                    .composed_from_attempt_ids
                    .iter()
                    .map(ToString::to_string),
            );
            refs.extend(
                value
                    .work_binding_revision_refs
                    .iter()
                    .map(ToString::to_string),
            );
        }
        _ => {}
    }
    refs
}

/// Follow one recorded revision chain at an admission boundary.
fn revision_at<'a, T>(
    mut version: &'a (T, u64),
    fence: u64,
    budget: &mut ReadDependencyBudget,
    cancelled: &std::sync::atomic::AtomicBool,
    deadline: std::time::Instant,
    predecessor: impl Fn(&T) -> Option<&'a (T, u64)>,
) -> Result<Option<&'a (T, u64)>, StoreError> {
    loop {
        if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(StoreError::Io);
        }
        budget.rows += 1;
        if budget.rows > READ_DEPENDENCY_LIMIT || std::time::Instant::now() >= deadline {
            return Ok(None);
        }
        if version.1 <= fence {
            return Ok(Some(version));
        }
        version = predecessor(&version.0)
            .filter(|(_, seq)| *seq < version.1)
            .ok_or(StoreError::StoreCorrupt)?;
    }
}

#[derive(Debug)]
pub struct ReferenceReadContext {
    pub source: StoredFieldsContext,
    pub page: evertrace_domain::query::ReferenceMetadataPage,
    pub targets: Vec<Option<StoredFieldsContext>>,
}

impl JournalAdmissionState {
    fn capture_correction_endpoints(
        &self,
        correction: &evertrace_domain::work::SegmentationCorrection,
        sequence: u64,
        command_end: u64,
        budget: &mut ReadDependencyBudget,
        cancelled: &std::sync::atomic::AtomicBool,
        deadline: std::time::Instant,
    ) -> Result<Option<(RevisionId, RevisionId)>, StoreError> {
        let [episode] = correction.source_episode_ids.as_slice() else {
            return Err(StoreError::StoreCorrupt);
        };
        let head = self.episodes.get(episode).ok_or(StoreError::StoreCorrupt)?;
        let prior = |value: &evertrace_domain::work::WorkEpisode| {
            value
                .predecessor_revision_id
                .and_then(|id| self.episode_revisions.get(&id))
                .filter(|(previous, _)| previous.episode_id == *episode)
        };
        let Some((replacement, replacement_seq)) =
            revision_at(head, command_end, budget, cancelled, deadline, prior)?
        else {
            return Ok(None);
        };
        let (previous, previous_seq) = prior(replacement).ok_or(StoreError::StoreCorrupt)?;
        let key = &correction.correction_revision_id;
        if !(*previous_seq < sequence && sequence < *replacement_seq)
            || !replacement.segmentation_correction_refs.contains(key)
            || previous.segmentation_correction_refs.contains(key)
            || replacement.source_watermark != correction.source_watermark
        {
            return Err(StoreError::StoreCorrupt);
        }
        Ok(Some((previous.revision_id, replacement.revision_id)))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reference_metadata_context(
        &self,
        reference: &evertrace_domain::query::ExactRecordRef,
        after: Option<&str>,
        limit: u16,
        source: StoredFieldsContext,
        mut budget: ReadDependencyBudget,
        mut retained: Vec<ObjectRow>,
        checkpoint_tools: &[RevisionId],
        command_end: Option<u64>,
        historical_work_row: impl Fn(&str) -> Result<MetadataReadOutcome<Option<ObjectRow>>, StoreError>,
        cancelled: &std::sync::atomic::AtomicBool,
        deadline: std::time::Instant,
    ) -> Result<evertrace_domain::query::MetadataReadOutcome<ReferenceReadContext>, StoreError>
    {
        use evertrace_domain::query::{
            ExactFieldIdentity, HumanContentState as S, MetadataReadOutcome as O,
            ReferenceMetadataPage, ReferenceMetadataRecord,
        };
        let state = source.state.clone();
        let mut page = ReferenceMetadataPage {
            selection: None,
            content_state: S::Missing,
            records: Vec::new(),
            matching_count: None,
            next: None,
        };
        let Some(root) = source.selected.as_ref() else {
            return Ok(O::Page(Box::new(ReferenceReadContext {
                source,
                page,
                targets: Vec::new(),
            })));
        };
        if root.row_id != reference.stable_key
            && root.object_id.as_deref() != Some(reference.stable_key.as_str())
            && root.current_revision_id.as_deref() != Some(reference.stable_key.as_str())
        {
            return Ok(O::Page(Box::new(ReferenceReadContext {
                source,
                page,
                targets: Vec::new(),
            })));
        }
        page.selection = match (
            &root.object_id,
            &root.current_revision_id,
            &root.object_kind,
        ) {
            (Some(object), Some(revision), Some(kind)) => Some(ExactFieldIdentity {
                object_ref: object.clone(),
                revision_ref: revision.clone(),
                object_kind: kind.clone(),
                source_event_seq: root.source_event_seq,
            }),
            _ => return Err(StoreError::StoreCorrupt),
        };
        if !matches!(
            root.object_kind.as_deref(),
            Some(
                "atom_revision"
                    | "procedure_revision"
                    | "core_membership"
                    | "semantic_digest"
                    | "revision_proposal_revision"
                    | "source_receipt"
                    | "source_observation"
                    | "work_episode"
                    | "work_checkpoint"
                    | "segmentation_correction"
                    | "attempt"
                    | "competing_attempt_group"
                    | "operation_burst"
                    | "operation"
                    | "host_occurrence"
                    | "scope_effect"
                    | "execution_lane"
                    | "capture_receipt"
                    | "worktree"
                    | "worktree_snapshot"
                    | "worktree_transition"
                    | "integration_event"
                    | "work_binding"
                    | "recovery_capture_request"
                    | "recovery_bundle"
                    | "recovery_application_revision"
                    | "work_artifact"
                    | "result_evidence"
                    | "procedure_usage_revision"
                    | "procedure_negative_evidence"
                    | "procedure_negative_review"
                    | "global_support_contract"
                    | "global_support_validation"
                    | "task"
                    | "workstream"
            )
        ) {
            page.clear(S::Unsupported);
            return Ok(O::Page(Box::new(ReferenceReadContext {
                source,
                page,
                targets: Vec::new(),
            })));
        }
        let json = root
            .payload_json
            .as_deref()
            .ok_or(StoreError::StoreCorrupt)?;
        let value: JournalPayload =
            serde_json::from_str(json).map_err(|_| StoreError::StoreCorrupt)?;
        let mut refs = source_references_for(root, &value);
        let payload = Some(value);
        let artifact_refs = match payload.as_ref() {
            Some(JournalPayload::ResultEvidenceRecorded(result)) => {
                result.raw_artifact_refs.as_slice()
            }
            _ => &[],
        };
        let fence = || {
            command_end
                .filter(|end| (root.source_event_seq..=state.frontier).contains(end))
                .ok_or(StoreError::StoreCorrupt)
        };
        match payload.as_ref() {
            Some(JournalPayload::ExecutionLaneRecorded(lane)) => {
                refs.insert(lane.active_capture_receipt_revision_id.to_string());
                refs.extend(
                    lane.predecessor_revision
                        .map(|version| format!("{}@{version}", lane.execution_lane_id)),
                );
                let fence = fence()?;
                for id in &lane.operation_ids {
                    refs.remove(&id.to_string());
                    let head = self.operations.get(id).ok_or(StoreError::StoreCorrupt)?;
                    let Some((operation, _)) =
                        revision_at(head, fence, &mut budget, cancelled, deadline, |operation| {
                            operation
                                .previous_operation_revision
                                .and_then(|version| self.operation_revisions.get(&(*id, version)))
                        })?
                    else {
                        return Ok(O::TooLarge);
                    };
                    if operation.execution_lane_id == Some(lane.execution_lane_id) {
                        refs.insert(format!("{id}@{}", operation.operation_revision));
                    }
                }
            }
            Some(JournalPayload::CaptureReceiptRecorded(receipt)) => {
                refs.extend(receipt.predecessor_revision_id.map(|id| id.to_string()));
                let id = receipt.execution_lane_id;
                let head = self
                    .execution_lanes
                    .get(&id)
                    .ok_or(StoreError::StoreCorrupt)?;
                let Some((lane, _)) =
                    revision_at(head, fence()?, &mut budget, cancelled, deadline, |lane| {
                        lane.predecessor_revision
                            .and_then(|version| self.execution_lane_revisions.get(&(id, version)))
                    })?
                else {
                    return Ok(O::TooLarge);
                };
                if lane.active_capture_receipt_revision_id == receipt.capture_receipt_revision_id {
                    refs.insert(format!("{id}@{}", lane.lane_revision));
                }
            }
            Some(JournalPayload::ProcedureNegativeEvidenceRecorded(negative)) => {
                // Initial review is part of the admitting batch and pins the Usage used for attribution.
                let head = self
                    .procedure
                    .current_negative_review(negative.negative_evidence_id)
                    .ok_or(StoreError::StoreCorrupt)?;
                let Some((review, seq)) =
                    revision_at(head, fence()?, &mut budget, cancelled, deadline, |review| {
                        review
                            .predecessor_review_event_id
                            .and_then(|id| self.procedure.negative_review_revision(id))
                            .filter(|(event, _)| {
                                event.negative_evidence_id == negative.negative_evidence_id
                            })
                    })?
                else {
                    return Ok(O::TooLarge);
                };
                if *seq <= root.source_event_seq
                    || review.review_generation != 1
                    || review.status
                        != evertrace_domain::procedure::ProcedureNegativeReviewStatus::Pending
                {
                    return Err(StoreError::StoreCorrupt);
                }
                let mut pinned = review.evidence_refs.iter().filter(|reference| {
                    reference
                        .parse()
                        .ok()
                        .and_then(|id| self.procedure.usage_revision(id))
                        .is_some_and(|usage| {
                            usage.procedure_usage_id == negative.procedure_usage_id
                                && usage.procedure_revision_id == negative.procedure_revision_id
                        })
                });
                let usage = pinned
                    .next()
                    .filter(|_| pinned.next().is_none())
                    .ok_or(StoreError::StoreCorrupt)?;
                refs.remove(&negative.procedure_usage_id.to_string());
                refs.insert(usage.clone());
                refs.insert(review.review_event_id.to_string());
            }
            _ => {}
        }
        for id in artifact_refs {
            refs.remove(&id.to_string());
            let head = self
                .work_artifacts
                .get(id)
                .ok_or(StoreError::StoreCorrupt)?;
            let Some((artifact, _)) =
                revision_at(head, fence()?, &mut budget, cancelled, deadline, |value| {
                    value
                        .revision
                        .parent_revision_id
                        .and_then(|parent| self.artifact_revisions.get(&parent))
                        .filter(|(prior, _)| prior.work_artifact_id == *id)
                })?
            else {
                return Ok(O::TooLarge);
            };
            refs.insert(artifact.revision.revision_id.to_string());
        }
        let mut unrecorded_results = BTreeSet::new();
        if let Some(JournalPayload::AttemptRecorded(attempt)) = payload.as_ref() {
            let fence = fence()?;
            for id in &attempt.execution_lane_ids {
                refs.remove(&id.to_string());
                let Some(head) = self.execution_lanes.get(id) else {
                    continue;
                };
                let Some((lane, _)) =
                    revision_at(head, fence, &mut budget, cancelled, deadline, |lane| {
                        lane.predecessor_revision
                            .and_then(|version| self.execution_lane_revisions.get(&(*id, version)))
                    })?
                else {
                    return Ok(O::TooLarge);
                };
                refs.insert(format!("{id}@{}", lane.lane_revision));
            }
            for id in &attempt.worktree_transition_refs {
                refs.remove(&id.to_string()); // One exact revision per declared transition, never the live alias.
                let (head, seq) = self
                    .worktree_transitions
                    .get(id)
                    .ok_or(StoreError::StoreCorrupt)?;
                let mut revision = head.transition_revision;
                if *seq <= fence {
                    refs.insert(format!("{id}@{revision}"));
                    continue;
                }
                // A correction or replay after this Attempt must not change its recorded read boundary.
                loop {
                    if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
                        return Err(StoreError::Io);
                    }
                    if budget.rows >= READ_DEPENDENCY_LIMIT || std::time::Instant::now() >= deadline
                    {
                        return Ok(O::TooLarge);
                    }
                    budget.rows += 1;
                    let reference = format!("{id}@{revision}");
                    let row = match historical_work_row(&reference)? {
                        O::Page(row) => row.ok_or(StoreError::StoreCorrupt)?,
                        O::TooLarge => return Ok(O::TooLarge),
                        O::Conflict(frontier) => return Ok(O::Conflict(frontier)),
                    };
                    budget.bytes += row.payload_json.as_ref().map_or(0, |value| value.len()) as u64;
                    if budget.bytes > READ_DEPENDENCY_BYTES {
                        return Ok(O::TooLarge);
                    }
                    if row.source_event_seq <= fence {
                        refs.insert(reference);
                        retained.push(row);
                        break;
                    }
                    revision = revision
                        .checked_sub(1)
                        .filter(|value| *value != 0)
                        .ok_or(StoreError::StoreCorrupt)?;
                }
            }
            let results: Vec<ResultEvidenceId> = refs
                .iter()
                .filter_map(|reference| reference.parse().ok())
                .collect();
            for id in results {
                let Some(mut version) = self.result_evidence.get(&id) else {
                    continue; // A declared but unresolved coordinate stays missing.
                };
                let reference = id.to_string();
                loop {
                    if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
                        return Err(StoreError::Io);
                    }
                    budget.rows += 1;
                    if budget.rows > READ_DEPENDENCY_LIMIT || std::time::Instant::now() >= deadline
                    {
                        return Ok(O::TooLarge);
                    }
                    if version.1 <= fence {
                        refs.remove(&reference);
                        refs.insert(version.0.revision_id.to_string());
                        break;
                    }
                    let Some(parent) = version.0.parent_revision_id else {
                        unrecorded_results.insert(reference);
                        break;
                    };
                    version = self
                        .result_evidence_revisions
                        .get(&parent)
                        .filter(|(prior, seq)| prior.result_evidence_id == id && *seq < version.1)
                        .ok_or(StoreError::StoreCorrupt)?;
                }
            }
        }
        if let Some(JournalPayload::SegmentationCorrectionRecorded(correction)) = payload.as_ref() {
            use evertrace_domain::work::CorrectionKind;
            if correction.kind != CorrectionKind::CaptureRevision {
                page.clear(S::Unsupported);
                return Ok(O::Page(Box::new(ReferenceReadContext {
                    source,
                    page,
                    targets: Vec::new(),
                })));
            }
            let Some((before, after)) = self.capture_correction_endpoints(
                correction,
                root.source_event_seq,
                fence()?,
                &mut budget,
                cancelled,
                deadline,
            )?
            else {
                return Ok(O::TooLarge);
            };
            refs.remove(&correction.source_episode_ids[0].to_string());
            refs.extend([before.to_string(), after.to_string()]);
        }
        if let Some(JournalPayload::WorkCheckpointRecorded(checkpoint)) = payload.as_ref() {
            use evertrace_domain::work::{ArtifactActor, WorkArtifactKind};
            for revision in checkpoint_tools {
                let (artifact, seq) = self
                    .artifact_revisions
                    .get(revision)
                    .ok_or(StoreError::StoreCorrupt)?;
                if *seq > state.frontier
                    || artifact.revision.kind != WorkArtifactKind::Log
                    || artifact.revision.produced_by_refs
                        != [ArtifactActor::WorkEpisode(checkpoint.episode_id)]
                {
                    return Err(StoreError::StoreCorrupt);
                }
                refs.insert(revision.to_string());
            }
        }
        let contracts: Box<dyn Iterator<Item = RevisionId> + '_> = match payload.as_ref() {
            Some(JournalPayload::AtomRecorded(atom)) => Box::new(
                self.scenario_core
                    .atom_support_contract_refs(atom.revision_id)
                    .into_iter(),
            ),
            Some(JournalPayload::ProcedureRevisionRecorded(procedure)) => Box::new(
                self.scenario_core
                    .successor_support_contract_refs(procedure.revision_id),
            ),
            _ => Box::new(std::iter::empty()),
        };
        for contract in contracts {
            if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(StoreError::Io);
            }
            if std::time::Instant::now() >= deadline {
                return Ok(O::TooLarge);
            }
            refs.insert(contract.to_string());
            if refs.len() > READ_DEPENDENCY_LIMIT {
                return Ok(O::TooLarge);
            }
        }
        if let Some(JournalPayload::ProcedureRevisionRecorded(procedure)) = payload.as_ref() {
            for negative_id in self
                .procedure
                .negative_evidence_for_revision(procedure.revision_id)
            {
                if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
                    return Err(StoreError::Io);
                }
                if std::time::Instant::now() >= deadline {
                    return Ok(O::TooLarge);
                }
                refs.insert(negative_id.to_string());
                if refs.len() > READ_DEPENDENCY_LIMIT {
                    return Ok(O::TooLarge);
                }
            }
        }
        if let Some(JournalPayload::GlobalSupportContractRecorded(contract)) = payload.as_ref()
            && let Some(validation) = self
                .scenario_core
                .current_validation(contract.support_contract_revision_id)
        {
            refs.insert(validation.validation_revision_id.to_string());
        }
        if let Some(JournalPayload::OperationDerived(operation)) = payload.as_ref() {
            if source.selected_revision_current == Some(false) {
                // The exact reader already resolved the Occurrence at the Operation's admission boundary.
                let id = operation.host_occurrence_id.to_string();
                let mut witnesses = source.rows.iter().filter(|row| {
                    row.object_kind.as_deref() == Some("host_occurrence")
                        && row.object_id.as_deref() == Some(id.as_str())
                });
                let revision = witnesses
                    .next()
                    .and_then(|row| row.current_revision_id.as_ref())
                    .ok_or(StoreError::StoreCorrupt)?;
                if witnesses.next().is_some() {
                    return Err(StoreError::StoreCorrupt);
                }
                refs.remove(&id);
                refs.insert(revision.clone());
            }
            // All recorded binding revisions, not a heuristic current owner or extra physical execution.
            for (binding, _) in self.work_bindings.values() {
                if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
                    return Err(StoreError::Io);
                }
                if std::time::Instant::now() >= deadline {
                    return Ok(O::TooLarge);
                }
                if binding.operation_id == operation.operation_id {
                    refs.insert(binding.work_binding_revision_id.to_string());
                    if refs.len() > READ_DEPENDENCY_LIMIT {
                        return Ok(O::TooLarge);
                    }
                }
            }
        }
        if let Some(JournalPayload::WorktreeInstanceRecorded(tree)) = payload.as_ref() {
            for (transition, _) in self.worktree_transitions.values() {
                if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
                    return Err(StoreError::Io);
                }
                if std::time::Instant::now() >= deadline {
                    return Ok(O::TooLarge);
                }
                if transition.from_worktree_instance_id == tree.worktree_instance_id
                    || transition.to_worktree_instance_id == tree.worktree_instance_id
                {
                    refs.insert(format!(
                        "{}@{}",
                        transition.worktree_transition_id, transition.transition_revision
                    ));
                    if refs.len() > READ_DEPENDENCY_LIMIT {
                        return Ok(O::TooLarge);
                    }
                }
            }
            for (integration, _) in self.integration_events.values() {
                if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
                    return Err(StoreError::Io);
                }
                if std::time::Instant::now() >= deadline {
                    return Ok(O::TooLarge);
                }
                if integration.source_worktree_instance_id == tree.worktree_instance_id
                    || integration.destination_worktree_instance_id == tree.worktree_instance_id
                {
                    refs.insert(integration.integration_event_id.to_string());
                    if refs.len() > READ_DEPENDENCY_LIMIT {
                        return Ok(O::TooLarge);
                    }
                }
            }
        }
        if let Some(JournalPayload::WorkEpisodeRecorded(episode)) = payload.as_ref() {
            use evertrace_domain::work::{ArtifactActor, ArtifactScope, WorkArtifactKind};
            let revision = episode.revision_id.to_string();
            for job in self.jobs.values() {
                if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
                    return Err(StoreError::Io);
                }
                if std::time::Instant::now() >= deadline {
                    return Ok(O::TooLarge);
                }
                if job.kind != crate::PHASE_REFINEMENT_JOB_KIND
                    || job.state != crate::JobStatus::Succeeded
                    || job.target_revision != revision
                    || job.target_watermark != episode.source_watermark
                    || job.target_generation != episode.revision_generation
                {
                    continue;
                }
                let Some(artifact_revision) = job.terminal.as_ref().and_then(|terminal| {
                    terminal.result_ref.as_deref()?.parse::<RevisionId>().ok()
                }) else {
                    continue;
                };
                let Some((artifact, _)) = self.artifact_revisions.get(&artifact_revision) else {
                    continue;
                };
                let scope_matches = match artifact.revision.scope {
                    ArtifactScope::Task { task_id } => {
                        episode.repository_instance_id.is_none()
                            && episode.worktree_instance_id.is_none()
                            && episode.task_id == task_id
                    }
                    ArtifactScope::Worktree {
                        repository_instance_id,
                        worktree_instance_id,
                    } => {
                        episode.repository_instance_id == Some(repository_instance_id)
                            && episode.worktree_instance_id == Some(worktree_instance_id)
                    }
                    _ => false,
                };
                // The successful job pins the exact reviewed input and output. Neither current artifact
                // heads nor later advice about another revision belong to this historical selection.
                if scope_matches
                    && artifact.revision.kind == WorkArtifactKind::Review
                    && artifact.revision.produced_by_refs
                        == [ArtifactActor::WorkEpisode(episode.episode_id)]
                {
                    refs.insert(artifact_revision.to_string());
                    if refs.len() > READ_DEPENDENCY_LIMIT {
                        return Ok(O::TooLarge);
                    }
                }
            }
        }
        // Current child revisions by canonical ownership/pinned input, not a reconstruction of a past subtree.
        let children: Box<dyn Iterator<Item = (bool, RevisionId)> + '_> = match payload.as_ref() {
            Some(JournalPayload::TaskRecorded(task)) => Box::new(
                self.workstreams
                    .values()
                    .map(|(stream, _)| (stream.task_id == task.task_id, stream.revision_id)),
            ),
            Some(JournalPayload::WorkstreamRecorded(stream)) => {
                Box::new(self.episodes.values().map(|(episode, _)| {
                    (
                        episode.workstream_id == stream.workstream_id,
                        episode.revision_id,
                    )
                }))
            }
            Some(JournalPayload::AttemptRecorded(attempt)) => {
                Box::new(self.result_evidence.values().map(|(result, _)| {
                    (result.attempt_id == attempt.attempt_id, result.revision_id)
                }))
            }
            Some(JournalPayload::RecoveryBundleRecorded(bundle)) => {
                Box::new(self.recovery_applications.values().map(|(application, _)| {
                    (
                        application.recovery_bundle_id == bundle.recovery_bundle_id,
                        application.revision_id,
                    )
                }))
            }
            _ => Box::new(std::iter::empty()),
        };
        for (belongs, revision) in children {
            if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(StoreError::Io);
            }
            if std::time::Instant::now() >= deadline {
                return Ok(O::TooLarge);
            }
            if belongs {
                refs.insert(revision.to_string());
                if refs.len() > READ_DEPENDENCY_LIMIT {
                    return Ok(O::TooLarge);
                }
            }
        }
        let source_tuple = match payload.as_ref() {
            Some(JournalPayload::SourceReceiptRecorded(value)) => {
                Some((&value.source_instance_id, &value.source_revision))
            }
            Some(JournalPayload::SourceObservationRecorded(value)) => {
                Some((&value.source_instance_id, &value.source_revision))
            }
            _ => None,
        };
        if let Some((instance, revision)) = source_tuple {
            let source_revision = source_revision_ref(instance, revision);
            // This is source-revision membership, not proof that this record belongs to or is covered by the lane.
            for (capture, _) in self.capture_receipts.values() {
                if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
                    return Err(StoreError::Io);
                }
                if std::time::Instant::now() >= deadline {
                    return Ok(O::TooLarge);
                }
                if capture.source_revision_refs.contains(&source_revision) {
                    refs.insert(capture.capture_receipt_revision_id.to_string());
                    if refs.len() > READ_DEPENDENCY_LIMIT {
                        return Ok(O::TooLarge);
                    }
                }
            }
        }
        refs.remove(&root.row_id);
        // These immutable events share their stream's parent ID; it is a true parent link, not a self alias.
        if !matches!(
            root.object_kind.as_deref(),
            Some("global_support_validation" | "procedure_negative_review")
        ) && let Some(value) = &root.object_id
        {
            refs.remove(value);
        }
        // This row borrows its exact input revision; it is a parent link, not a self alias.
        if root.object_kind.as_deref() != Some("work_checkpoint")
            && let Some(value) = &root.current_revision_id
        {
            refs.remove(value);
        }
        if refs.len() > READ_DEPENDENCY_LIMIT {
            return Ok(O::TooLarge);
        }
        let mut records = BTreeMap::<String, ReferenceMetadataRecord>::new();
        for reference in refs {
            if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(StoreError::Io);
            }
            if std::time::Instant::now() >= deadline {
                return Ok(O::TooLarge);
            }
            // A dependency subset may contain an old revision; resolve logical current from the canonical lookup.
            let mut candidates = if unrecorded_results.contains(&reference) {
                Vec::new()
            } else {
                self.capture_product_rows(self.stored_reference_rows(&reference)?)?
            };
            if candidates.is_empty()
                && let Some(row) = retained.iter().find(|row| {
                    row.row_id == reference
                        || row.current_revision_id.as_deref() == Some(reference.as_str())
                })
            {
                candidates.push(row.clone());
            }
            for row in &candidates {
                budget.rows += 1;
                budget.bytes += row.payload_json.as_ref().map_or(0, |value| value.len()) as u64;
            }
            if budget.rows > READ_DEPENDENCY_LIMIT || budget.bytes > READ_DEPENDENCY_BYTES {
                return Ok(O::TooLarge);
            }
            candidates.retain(|row| {
                row.row_id == reference
                    || row.object_id.as_deref() == Some(reference.as_str())
                    || row.current_revision_id.as_deref() == Some(reference.as_str())
            });
            if candidates
                .iter()
                .any(|row| row.row_class == Some(ObjectRowClass::Object))
            {
                candidates.retain(|row| row.row_class == Some(ObjectRowClass::Object));
            }
            let selected = if candidates.len() == 1 {
                Ok(Some(&candidates[0]))
            } else {
                select_object_row_rows(&candidates, &reference)
                    .map(|value| value.map(|value| value.0))
            };
            let (key, status, metadata) = match selected {
                Ok(Some(row)) => (
                    row.row_id.clone(),
                    S::Ready,
                    Some(crate::JournalWriter::metadata_record(row, None)),
                ),
                Ok(None) => (reference.clone(), S::Missing, None),
                Err(_) => (reference.clone(), S::Unavailable, None),
            };
            records
                .entry(key.clone())
                .or_insert_with(|| ReferenceMetadataRecord {
                    stable_key: key,
                    references: Vec::new(),
                    content_state: status,
                    metadata,
                })
                .references
                .push(reference);
        }
        if after.is_some_and(|key| !records.contains_key(key)) {
            return Err(StoreError::InvalidInput);
        }
        page.content_state = S::Ready;
        page.matching_count = Some(records.len() as u64);
        page.records = records
            .into_values()
            .filter(|record| after.is_none_or(|key| record.stable_key.as_str() > key))
            .take(usize::from(limit) + 1)
            .collect();
        if page.records.len() > usize::from(limit) {
            page.records.truncate(usize::from(limit));
            page.next = page.records.last().map(|record| record.stable_key.clone());
        }
        let mut targets = Vec::with_capacity(page.records.len());
        for record in &mut page.records {
            if std::time::Instant::now() >= deadline {
                return Ok(O::TooLarge);
            }
            if record.metadata.is_none() {
                targets.push(None);
                continue;
            }
            let revision = record
                .metadata
                .as_ref()
                .and_then(|value| value.get("current_revision_id"))
                .and_then(serde_json::Value::as_str);
            let matches = |row: &&ObjectRow| {
                row.row_id == record.stable_key && row.current_revision_id.as_deref() == revision
            };
            let selected = source
                .rows
                .iter()
                .find(matches)
                .or_else(|| retained.iter().find(matches))
                .cloned();
            let selected = match selected {
                Some(row) => Some(row),
                None => self
                    .capture_product_rows(self.stored_reference_rows(&record.references[0])?)?
                    .into_iter()
                    .find(|row| {
                        row.row_id == record.stable_key
                            && row.current_revision_id.as_deref() == revision
                    }),
            };
            let context = match self.stored_fields_context_for_row(
                selected,
                state.clone(),
                cancelled,
                deadline,
                &mut budget,
                super::SupportRead::Frozen,
            )? {
                O::Page(value) => *value,
                O::TooLarge => return Ok(O::TooLarge),
                O::Conflict(frontier) => return Ok(O::Conflict(frontier)),
            };
            if !context.rows.iter().any(|row| {
                row.row_id == record.stable_key && row.current_revision_id.as_deref() == revision
            }) {
                record.content_state = S::Missing;
                record.metadata = None;
                targets.push(None);
            } else {
                targets.push(Some(context));
            }
        }
        Ok(O::Page(Box::new(ReferenceReadContext {
            source,
            page,
            targets,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use evertrace_domain::{
        ids::{ProcedureId, ProcedureNegativeEvidenceId, ProcedureUsageId, TaskId, WorkstreamId},
        procedure::{
            ProcedureActions, ProcedureAttributionBasis, ProcedureCorrelationState, ProcedureDone,
            ProcedureDraft, ProcedureKind, ProcedureLocalContext, ProcedureNegativeDecisionSource,
            ProcedureNegativeEvidence, ProcedureNegativeLevel, ProcedureNegativeReviewEvent,
            ProcedureNegativeReviewStatus, ProcedurePublicationState, ProcedureRevision,
            ProcedureScope, ProcedureStateEvent, ProcedureStateReason, ProcedureTruth,
            ProcedureUsagePhase, ProcedureUsageRevision, ProcedureUsageRouteDecision,
            ProcedureUsageStage, ProcedureWhen,
        },
        query::{
            ExactRecordRef, HumanContentState, MetadataReadOutcome, ObjectReadState,
            ReadDataIdentity,
        },
        semantic::{ConstraintExpr, ConstraintField},
    };
    use std::{
        sync::atomic::AtomicBool,
        time::{Duration, Instant},
    };

    #[test]
    fn procedure_revision_reference_metadata_includes_linked_negative_evidence() {
        let mut admission = JournalAdmissionState::default();
        let procedure_id = ProcedureId::new_v7();
        let revision_id = RevisionId::new_v7();
        let usage_id = ProcedureUsageId::new_v7();
        let usage_revision_id = RevisionId::new_v7();
        let negative_id = ProcedureNegativeEvidenceId::new_v7();
        let review_id = RevisionId::new_v7();
        let task_id = TaskId::new_v7();
        let revision = ProcedureRevision {
            procedure_id,
            revision_id,
            parent_revision_id: None,
            revision_generation: 1,
            draft: ProcedureDraft {
                scope: ProcedureScope::Global,
                title: "Safe deploy".into(),
                summary: "Run check before deploy".into(),
                kind: ProcedureKind::Workflow,
                when: ProcedureWhen {
                    goals: vec!["deploy".into()],
                    targets: vec!["service".into()],
                    signals: vec!["ci".into()],
                    stage: "verify".into(),
                    requires: Vec::new(),
                    excludes: Vec::new(),
                },
                condition_ir_version: 1,
                applicability_expr: ConstraintExpr::Exists {
                    field: ConstraintField::Phase,
                },
                avoid_expr: ConstraintExpr::Exists {
                    field: ConstraintField::FailureSignature,
                },
                completion_expr: ConstraintExpr::Exists {
                    field: ConstraintField::VerifierState,
                },
                stage_alignment: None,
                actions: ProcedureActions {
                    stages: vec!["verify".into()],
                    branches: Vec::new(),
                    avoid: Vec::new(),
                },
                done: ProcedureDone {
                    success: vec!["pass".into()],
                    abort: vec!["fail".into()],
                    verify: vec!["test".into()],
                },
                pitfalls: Vec::new(),
                evidence_refs: vec!["evidence".into()],
                support_revision_refs: vec![RevisionId::new_v7()],
            },
            source_watermark: 1,
            created_at_us: 1,
        };
        let state_event = ProcedureStateEvent {
            state_event_id: RevisionId::new_v7(),
            procedure_revision_id: revision_id,
            from_state: None,
            to_state: ProcedurePublicationState::ActiveProbationary,
            reason: ProcedureStateReason::Accepted,
            resume_state: None,
            evidence_refs: vec!["evidence".into()],
            created_at_us: 2,
        };
        let usage = ProcedureUsageRevision {
            procedure_usage_id: usage_id,
            usage_revision_id,
            predecessor_revision_id: None,
            revision_generation: 1,
            procedure_revision_id: revision_id,
            task_id,
            workstream_id: WorkstreamId::new_v7(),
            exposure_episode_revision_id: RevisionId::new_v7(),
            decision_boundary_ref: "deploy-boundary".into(),
            route_decision: ProcedureUsageRouteDecision::Apply,
            stage: ProcedureUsageStage::Outcome,
            attempt_ids: Vec::new(),
            action_episode_revision_ids: Vec::new(),
            verification_episode_revision_ids: Vec::new(),
            action_operation_refs: Vec::new(),
            verification_operation_refs: Vec::new(),
            work_binding_revision_refs: Vec::new(),
            scope_effect_refs: Vec::new(),
            correlation_state: ProcedureCorrelationState::Resolved,
            eligible: ProcedureTruth::True,
            action_aligned: ProcedureTruth::True,
            verifier_aligned: ProcedureTruth::False,
            outcome_supported: ProcedureTruth::False,
            local_context: ProcedureLocalContext {
                repository_id: None,
                worktree_id: None,
                phase: ProcedureUsagePhase::InProgress,
                failure_signature: None,
            },
            source_watermark: 3,
            evidence_refs: vec!["usage-1".into()],
            created_at_us: 3,
        };
        let negative = ProcedureNegativeEvidence {
            negative_evidence_id: negative_id,
            level: ProcedureNegativeLevel::ConfirmedHarm,
            procedure_revision_id: revision_id,
            procedure_usage_id: usage_id,
            task_id,
            session_id: "session-1".into(),
            evidence_refs: vec!["harm-1".into()],
            observed_effect: "broke build".into(),
            expected_effect: "green build".into(),
            confounders: Vec::new(),
            attribution_basis: ProcedureAttributionBasis::ReplayInvariantViolation,
            decision_source: ProcedureNegativeDecisionSource::TypedReplayInvariant,
            local_context: None,
            created_at_us: 4,
        };
        let mut review_refs = vec!["harm-1".to_owned(), usage_revision_id.to_string()];
        review_refs.sort();
        let review = ProcedureNegativeReviewEvent {
            review_event_id: review_id,
            negative_evidence_id: negative_id,
            predecessor_review_event_id: None,
            review_generation: 1,
            status: ProcedureNegativeReviewStatus::Pending,
            reason: "initial_negative_review".into(),
            successor_usage_revision_id: None,
            evidence_refs: review_refs,
            created_at_us: 4,
        };
        for (seq, payload) in [
            (
                1,
                JournalPayload::ProcedureRevisionRecorded(Box::new(revision)),
            ),
            (
                2,
                JournalPayload::ProcedureStateRecorded(Box::new(state_event)),
            ),
            (3, JournalPayload::ProcedureUsageRecorded(Box::new(usage))),
            (
                4,
                JournalPayload::ProcedureNegativeEvidenceRecorded(Box::new(negative)),
            ),
            (
                5,
                JournalPayload::ProcedureNegativeReviewRecorded(Box::new(review)),
            ),
        ] {
            admission.procedure.restore(payload, seq).unwrap();
        }
        admission.procedure.rebuild().unwrap();
        let read_state = ObjectReadState {
            frontier: 5,
            data_identity: ReadDataIdentity {
                database_device: 1,
                database_inode: 2,
                incarnation: 3,
            },
            effective_config_hash: "0".repeat(64),
        };
        let proc_row = admission
            .stored_reference_rows(&revision_id.to_string())
            .unwrap()
            .into_iter()
            .next()
            .expect("procedure row");
        let cancelled = AtomicBool::new(false);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut budget = ReadDependencyBudget::default();
        let MetadataReadOutcome::Page(source) = admission
            .stored_fields_context_for_row(
                Some(proc_row),
                read_state,
                &cancelled,
                deadline,
                &mut budget,
                super::SupportRead::Frozen,
            )
            .unwrap()
        else {
            panic!("expected procedure source page");
        };
        let reference = ExactRecordRef {
            stable_key: revision_id.to_string(),
            revision_ref: Some(revision_id.to_string()),
        };
        let MetadataReadOutcome::Page(context) = admission
            .reference_metadata_context(
                &reference,
                None,
                50,
                *source,
                budget,
                Vec::new(),
                &[],
                Some(5),
                |_| Ok(MetadataReadOutcome::Page(Box::new(None))),
                &cancelled,
                deadline,
            )
            .unwrap()
        else {
            panic!("expected reference page");
        };
        assert_eq!(context.page.content_state, HumanContentState::Ready);
        let negative_record =
            context
                .page
                .records
                .iter()
                .find(|record| {
                    record.metadata.as_ref().and_then(|value| {
                        value.get("object_kind").and_then(serde_json::Value::as_str)
                    }) == Some("procedure_negative_evidence")
                })
                .expect("procedure_revision must emit linked procedure_negative_evidence row");
        assert_eq!(negative_record.content_state, HumanContentState::Ready);
        assert_eq!(
            negative_record
                .metadata
                .as_ref()
                .and_then(|value| value.get("object_id").and_then(serde_json::Value::as_str)),
            Some(negative_id.to_string().as_str())
        );
    }
}
