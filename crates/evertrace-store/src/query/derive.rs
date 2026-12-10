use evertrace_domain::{
    canonical::{CanonicalValue, sha256},
    evidence::{EvidenceSourceKind, EvidenceSurface, SourceReceipt, payload_fingerprint},
    revision::RevisionId,
    semantic::{SemanticDigest, SemanticDigestStatus, WikiProjection},
};

use crate::{
    JournalPayload, StoreError,
    search::{SEARCH_PROJECTION_GENERATION, SearchProjectionRow},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DefaultRetrievalSuppressionGeneration {
    ContentSpanV2,
}

pub fn default_retrieval_suppression_ref_hash(
    surface: &EvidenceSurface,
    receipt: &SourceReceipt,
    generation: DefaultRetrievalSuppressionGeneration,
) -> Result<String, StoreError> {
    surface.validate().map_err(|_| StoreError::StoreCorrupt)?;
    receipt.validate().map_err(|_| StoreError::StoreCorrupt)?;
    if receipt.source_observation_id != surface.source_observation_revision_ref {
        return Err(StoreError::StoreCorrupt);
    }
    let DefaultRetrievalSuppressionGeneration::ContentSpanV2 = generation;
    let span_identity = hex(payload_fingerprint(
        surface.canonicalization_version,
        surface.protected_text.as_bytes(),
        None,
    )
    .map_err(|_| StoreError::StoreCorrupt)?);
    sha256(
        "evertrace_default_retrieval_suppression_ref",
        2,
        &CanonicalValue::Sequence(vec![
            CanonicalValue::String(source_kind(receipt.source_kind).into()),
            CanonicalValue::String(receipt.identity_domain.clone()),
            CanonicalValue::String(receipt.source_record_identity.as_str().into()),
            CanonicalValue::Integer(i128::from(surface.canonicalization_version)),
            CanonicalValue::String(span_identity),
        ]),
    )
    .map(hex)
    .map_err(|_| StoreError::StoreCorrupt)
}

pub(crate) fn wiki_search_row_from_atoms(
    projection: &WikiProjection,
    source_atoms: &[&evertrace_domain::semantic::Atom],
    source_event_seq: u64,
) -> Result<SearchProjectionRow, StoreError> {
    let (rendered_blob_ref, contradictions) = crate::projections::synthesis::wiki_render_identity(
        &projection.topic,
        source_atoms,
        &projection.source_episode_ids,
    )?;
    if rendered_blob_ref != projection.rendered_blob_ref {
        return Err(StoreError::StoreCorrupt);
    }
    let source_text = source_atoms
        .iter()
        .flat_map(|atom| {
            let mut text = vec![
                atom.value.subject.clone(),
                atom.value.predicate.clone(),
                atom.value.text.clone(),
            ];
            text.extend(atom.value.object.clone());
            text.extend(
                atom.value
                    .qualifiers
                    .iter()
                    .flat_map(|qualifier| [qualifier.name.clone(), qualifier.value.clone()]),
            );
            text
        })
        .collect::<Vec<_>>();
    if source_text.is_empty() {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(wiki_search_row(
        projection,
        &source_text,
        &contradictions,
        source_event_seq,
    ))
}

fn wiki_search_row(
    projection: &WikiProjection,
    source_text: &[String],
    contradictions: &[[RevisionId; 2]],
    source_event_seq: u64,
) -> SearchProjectionRow {
    let mut fields = vec![format!("topic:{}", projection.topic)];
    fields.extend(source_text.iter().map(|value| format!("statement:{value}")));
    fields.extend(
        projection
            .source_atom_ids
            .iter()
            .map(|id| format!("source_atom:{id}")),
    );
    fields.extend(
        contradictions
            .iter()
            .flat_map(|pair| pair.iter().map(|id| format!("contradiction:{id}"))),
    );
    SearchProjectionRow {
        row_id: format!("search:object:wiki:{}", projection.page_id),
        row_variant: "object".into(),
        candidate_id: Some(projection.page_id.to_string()),
        source_ref: Some(projection.page_id.to_string()),
        source_kind: Some("object_projection".into()),
        text: bounded_search_text(&projection.page_id.to_string(), &fields),
        source_role: None,
        content_trust: None,
        capture_completeness: None,
        instruction_authority: "none".into(),
        object_kind: Some("wiki_projection".into()),
        currentness: Some("current".into()),
        lifecycle: Some("active".into()),
        epistemic: Some("derived".into()),
        authority: Some("none".into()),
        task_id: None,
        repository_id: None,
        worktree_id: None,
        event_time_us: 0,
        recorded_at_us: 0,
        source_sequence: projection.source_watermark,
        time_domain: "source_sequence".into(),
        retrieval_completeness: "complete".into(),
        suppression_ref_hash: None,
        source_event_seq,
        projection_generation: SEARCH_PROJECTION_GENERATION,
    }
}

pub(crate) fn exact_identifier_row_with_payload(
    row: &crate::ObjectRow,
    payload: &JournalPayload,
    source_event_seq: u64,
    is_current: bool,
) -> Result<Option<SearchProjectionRow>, StoreError> {
    let Some(id) = row.object_id.as_ref() else {
        return Ok(None);
    };
    let Some((semantic, event_time_us)) = allowlisted_object_text(
        payload,
        (8_usize * 1024).saturating_sub(id.len().saturating_add(1)),
    ) else {
        return Ok(None);
    };
    object_identifier_row(
        row,
        payload,
        is_current,
        semantic,
        event_time_us,
        source_event_seq,
    )
    .map(Some)
}

pub(super) fn exact_identifier_row(
    row: &crate::ObjectRow,
    source_event_seq: u64,
    is_current: bool,
) -> Result<Option<SearchProjectionRow>, StoreError> {
    if row.object_id.is_none() {
        return Ok(None);
    }
    let payload: JournalPayload = serde_json::from_str(
        row.payload_json
            .as_deref()
            .ok_or(StoreError::StoreCorrupt)?,
    )
    .map_err(|_| StoreError::StoreCorrupt)?;
    exact_identifier_row_with_payload(row, &payload, source_event_seq, is_current)
}

/// An assignment endpoint is visible only through a proven current typed relation, not FTS.
pub fn canonical_work_binding_source(
    row: &crate::ObjectRow,
) -> Result<SearchProjectionRow, StoreError> {
    row.validate()?;
    let payload: JournalPayload = serde_json::from_str(
        row.payload_json
            .as_deref()
            .ok_or(StoreError::StoreCorrupt)?,
    )
    .map_err(|_| StoreError::StoreCorrupt)?;
    let JournalPayload::WorkBindingRecorded(binding) = &payload else {
        return Err(StoreError::InvalidInput);
    };
    binding.validate().map_err(|_| StoreError::StoreCorrupt)?;
    let id = binding.work_binding_revision_id.to_string();
    if row.object_kind.as_deref() != Some("work_binding")
        || row.object_id.as_ref() != Some(&id)
        || row.current_revision_id.as_ref() != Some(&id)
        || row.row_id != format!("object:work:work_binding:{id}")
        || binding.assignment_status != evertrace_domain::work::AssignmentStatus::Resolved
    {
        return Err(StoreError::StoreCorrupt);
    }
    let mut source = object_identifier_row(
        row,
        &payload,
        true,
        vec!["assignment:resolved".into()],
        0,
        row.source_event_seq,
    )?;
    source.lifecycle = Some("active".into());
    Ok(source)
}

/// Use the same bounded text and revision ID as the indexed physical object.
pub fn canonical_physical_source(
    row: &crate::ObjectRow,
    current: bool,
) -> Result<SearchProjectionRow, StoreError> {
    if !matches!(
        row.object_kind.as_deref(),
        Some("operation" | "scope_effect")
    ) {
        return Err(StoreError::InvalidInput);
    }
    exact_identifier_row(row, row.source_event_seq, current)?.ok_or(StoreError::StoreCorrupt)
}

/// A request-local projection in an admitted Attempt member or a Run's verified snapshot scope.
pub fn scoped_research_source(
    row: &crate::ObjectRow,
    attempt: &crate::ObjectRow,
    worktree: evertrace_domain::ids::WorktreeId,
    current: bool,
) -> Result<SearchProjectionRow, StoreError> {
    let eligible = match row.object_kind.as_deref() {
        Some("attempt") => row == attempt,
        Some("result_evidence") => true,
        _ => false,
    };
    if !eligible || attempt.object_kind.as_deref() != Some("attempt") {
        return Err(StoreError::InvalidInput);
    }
    let mut source = exact_identifier_row(row, row.source_event_seq, current)?
        .ok_or(StoreError::StoreCorrupt)?;
    source.task_id.clone_from(&attempt.task_id);
    source.repository_id.clone_from(&attempt.repository_id);
    source.worktree_id = Some(worktree.to_string());
    Ok(source)
}

/// The exact Procedure in a verified Worktree Usage, not a Worktree-scoped definition.
pub fn scoped_procedure_usage_root(
    row: &crate::ObjectRow,
    payload: &JournalPayload,
    worktree: evertrace_domain::ids::WorktreeId,
    current: bool,
) -> Result<SearchProjectionRow, StoreError> {
    let JournalPayload::ProcedureRevisionRecorded(procedure) = payload else {
        return Err(StoreError::InvalidInput);
    };
    let mut source = object_identifier_row(
        row,
        payload,
        current,
        vec!["recorded_procedure".into()],
        procedure.created_at_us,
        row.source_event_seq,
    )?;
    source.worktree_id = Some(worktree.to_string());
    Ok(source)
}

/// An exact recorded Usage, never an open procedure recommendation or a result claim.
pub fn canonical_procedure_usage_source(
    row: &crate::ObjectRow,
    payload: &JournalPayload,
    current: bool,
) -> Result<SearchProjectionRow, StoreError> {
    let JournalPayload::ProcedureUsageRecorded(usage) = payload else {
        return Err(StoreError::InvalidInput);
    };
    if !usage.validate()
        || row.object_kind.as_deref() != Some("procedure_usage_revision")
        || row.object_id.as_deref() != Some(usage.procedure_usage_id.to_string().as_str())
        || row.current_revision_id.as_deref() != Some(usage.usage_revision_id.to_string().as_str())
    {
        return Err(StoreError::StoreCorrupt);
    }
    let text =
        serde_json::json!({"recorded_stage": usage.stage, "route_decision": usage.route_decision})
            .to_string();
    object_identifier_row(row, payload, current, vec![text], 0, row.source_event_seq)
}

/// Only the recorded classification and current review state; never a freshly established outcome.
pub fn canonical_procedure_negative_source(
    row: &crate::ObjectRow,
    payload: &JournalPayload,
) -> Result<SearchProjectionRow, StoreError> {
    let JournalPayload::ProcedureNegativeEvidenceRecorded(negative) = payload else {
        return Err(StoreError::InvalidInput);
    };
    let reference = negative.negative_evidence_id.to_string();
    let status = row.lifecycle.as_deref();
    if !negative.validate()
        || row.object_kind.as_deref() != Some("procedure_negative_evidence")
        || row.object_id.as_deref() != Some(&reference)
        || row.current_revision_id.as_deref() != Some(&reference)
        || !matches!(status, Some("pending" | "upheld"))
    {
        return Err(StoreError::StoreCorrupt);
    }
    let text =
        serde_json::json!({"recorded_negative_level": negative.level, "review_status": status})
            .to_string();
    object_identifier_row(row, payload, true, vec![text], 0, row.source_event_seq)
}

/// A contract named by an exact successor is a request-local bridge, not a current alias.
pub fn canonical_support_contract_source(
    row: &crate::ObjectRow,
) -> Result<SearchProjectionRow, StoreError> {
    if row.object_kind.as_deref() != Some("global_support_contract") {
        return Err(StoreError::StoreCorrupt);
    }
    exact_identifier_row(row, row.source_event_seq, true)?.ok_or(StoreError::StoreCorrupt)
}

/// A frozen lineage operand is exact-only; descriptive metadata does not grant verification authority.
pub fn canonical_lineage_source(
    row: &crate::ObjectRow,
    repository: evertrace_domain::ids::RepositoryId,
    is_current: bool,
) -> Result<SearchProjectionRow, StoreError> {
    let payload: JournalPayload = serde_json::from_str(
        row.payload_json
            .as_deref()
            .ok_or(StoreError::StoreCorrupt)?,
    )
    .map_err(|_| StoreError::StoreCorrupt)?;
    let (text, worktree) = match &payload {
        JournalPayload::WorktreeTransitionRecorded(transition) if transition.validate().is_ok() => (
            serde_json::json!({"kind":transition.kind,"lineage_assessment":transition.lineage_assessment}).to_string(), None,
        ),
        JournalPayload::WorktreeSnapshotRecorded(snapshot) if snapshot.validate().is_ok() => (
            serde_json::json!({"capture_status":snapshot.capture_status}).to_string(), Some(snapshot.worktree_instance_id),
        ),
        JournalPayload::ResultEvidenceRecorded(result) if result.validate().is_ok() => ("research_verification".into(), None),
        _ => return Err(StoreError::StoreCorrupt),
    };
    let mut source = object_identifier_row(
        row,
        &payload,
        is_current,
        vec![text],
        0,
        row.source_event_seq,
    )?;
    source.repository_id = Some(repository.to_string());
    source.worktree_id = worktree.map(|id| id.to_string());
    Ok(source)
}

/// Structured canonical Work sources are request-local, never an open-Episode FTS row.
pub fn canonical_work_episode_source(
    row: &crate::ObjectRow,
    is_current: bool,
) -> Result<SearchProjectionRow, StoreError> {
    row.validate()?;
    let payload: JournalPayload = serde_json::from_str(
        row.payload_json
            .as_deref()
            .ok_or(StoreError::StoreCorrupt)?,
    )
    .map_err(|_| StoreError::StoreCorrupt)?;
    let JournalPayload::WorkEpisodeRecorded(episode) = &payload else {
        return Err(StoreError::InvalidInput);
    };
    canonical_work_episode_source_with_payload(row, &payload, episode, is_current)
}

fn canonical_work_episode_source_with_payload(
    row: &crate::ObjectRow,
    payload: &JournalPayload,
    episode: &evertrace_domain::work::WorkEpisode,
    is_current: bool,
) -> Result<SearchProjectionRow, StoreError> {
    row.validate()?;
    episode.validate().map_err(|_| StoreError::StoreCorrupt)?;
    if row.object_kind.as_deref() != Some("work_episode")
        || row.object_id.as_deref() != Some(episode.episode_id.to_string().as_str())
        || row.current_revision_id.as_deref() != Some(episode.revision_id.to_string().as_str())
        || row.row_id != format!("object:work:work_episode:{}", episode.revision_id)
    {
        return Err(StoreError::StoreCorrupt);
    }
    let mut fields = vec![
        episode.phase_contract.local_goal.clone(),
        episode.phase_contract.phase_label.clone(),
        episode.phase_contract.acceptance_boundary.clone(),
        episode.phase_contract.expected_state_transition.clone(),
    ];
    fields.extend(episode.phase_contract.primary_targets.iter().cloned());
    fields.extend(episode.open_loops.iter().cloned());
    fields.extend(episode.completed_outcome_refs.iter().cloned());
    object_identifier_row(row, payload, is_current, fields, 0, row.source_event_seq)
}

pub(crate) fn closed_episode_search_row(
    row: &crate::ObjectRow,
    episode: &evertrace_domain::work::WorkEpisode,
    digests: &[&SemanticDigest],
    is_current: bool,
) -> Result<SearchProjectionRow, StoreError> {
    if episode.lifecycle_status != evertrace_domain::work::EpisodeLifecycle::Closed {
        return Err(StoreError::InvalidInput);
    }
    let payload = JournalPayload::WorkEpisodeRecorded(Box::new(episode.clone()));
    let mut source =
        canonical_work_episode_source_with_payload(row, &payload, episode, is_current)?;
    let mut fields = vec![
        episode.phase_contract.local_goal.clone(),
        episode.phase_contract.phase_label.clone(),
    ];
    let mut valid_digests = Vec::with_capacity(digests.len());
    for digest in digests {
        digest.validate().map_err(|_| StoreError::StoreCorrupt)?;
        if digest.episode_id != Some(episode.episode_id)
            || digest.to_watermark > episode.semantic_watermark
            || !episode
                .semantic_digest_refs
                .contains(&digest.semantic_digest_id.to_string())
        {
            return Err(StoreError::StoreCorrupt);
        }
        if digest.status != SemanticDigestStatus::RejectedInvalid {
            valid_digests.push(*digest);
        }
    }
    for digest in &valid_digests {
        fields.push(format!("digest:{}", digest.semantic_digest_id));
        if let Some(insight) = &digest.application.key_insight {
            fields.push(insight.clone());
        }
    }
    for priority in 0..6 {
        for digest in &valid_digests {
            for delta in prioritized_digest_deltas(&digest.application)[priority] {
                fields.push(format!("{}: {}", delta.label, delta.value));
                fields.extend(delta.direct_refs.iter().cloned());
            }
        }
    }
    for digest in &valid_digests {
        if let Some(approach) = &digest.application.approach {
            fields.push(approach.clone());
        }
        fields.extend(digest.selected_direct_refs.iter().cloned());
    }
    fields.push(episode.phase_contract.acceptance_boundary.clone());
    fields.push(episode.phase_contract.expected_state_transition.clone());
    for values in [
        &episode.phase_contract.primary_targets,
        &episode.open_loops,
        &episode.failure_refs,
        &episode.interruption_refs,
        &episode.completed_outcome_refs,
        &episode.selected_outcome_refs,
        &episode.verification_refs,
    ] {
        fields.extend(values.iter().cloned());
    }
    source.text = bounded_search_text(&episode.episode_id.to_string(), &fields);
    source.source_sequence = episode.source_watermark;
    source.time_domain = "source_sequence".into();
    source.validate()?;
    Ok(source)
}

fn object_identifier_row(
    row: &crate::ObjectRow,
    payload: &JournalPayload,
    is_current: bool,
    semantic: Vec<String>,
    event_time_us: i64,
    source_event_seq: u64,
) -> Result<SearchProjectionRow, StoreError> {
    let id = row.object_id.as_ref().ok_or(StoreError::StoreCorrupt)?;
    let text = bounded_search_text(id, &semantic);
    let source_ref = id.clone();
    let (repository_id, worktree_id) = match payload {
        JournalPayload::ScopeEffectDerived(value) => (
            value.repository_instance_id.map(|id| id.to_string()),
            value.worktree_instance_id.map(|id| id.to_string()),
        ),
        JournalPayload::RevisionProposalRecorded(proposal) => match &proposal.payload {
            evertrace_domain::semantic::ProposalPayload::Procedure(value) => {
                match value.draft().map(|draft| draft.scope) {
                    Some(evertrace_domain::procedure::ProcedureScope::Repository {
                        repository_id,
                    }) => (Some(repository_id.to_string()), None),
                    Some(evertrace_domain::procedure::ProcedureScope::Worktree {
                        repository_id,
                        worktree_id,
                    }) => (
                        Some(repository_id.to_string()),
                        Some(worktree_id.to_string()),
                    ),
                    Some(evertrace_domain::procedure::ProcedureScope::Global) => (None, None),
                    None => (row.repository_id.clone(), row.worktree_id.clone()),
                }
            }
            _ => (None, None),
        },
        _ => (row.repository_id.clone(), row.worktree_id.clone()),
    };
    Ok(SearchProjectionRow {
        row_id: format!("search:object:{}", row.row_id),
        row_variant: "object".into(),
        candidate_id: Some(
            row.current_revision_id
                .clone()
                .unwrap_or_else(|| id.clone()),
        ),
        source_ref: Some(source_ref),
        source_kind: Some("object_projection".into()),
        text,
        source_role: None,
        content_trust: None,
        capture_completeness: None,
        instruction_authority: "none".into(),
        object_kind: row.object_kind.clone(),
        currentness: Some(if is_current { "current" } else { "historical" }.into()),
        lifecycle: Some(normalized_lifecycle(row.lifecycle.as_deref()).into()),
        epistemic: if matches!(payload, JournalPayload::RevisionProposalRecorded(_)) {
            Some("unverified".into())
        } else {
            row.epistemic.clone()
        },
        authority: if matches!(payload, JournalPayload::RevisionProposalRecorded(_)) {
            Some("agent_inferred".into())
        } else {
            row.authority.clone()
        },
        task_id: row.task_id.clone(),
        repository_id,
        worktree_id,
        event_time_us,
        recorded_at_us: 0,
        source_sequence: 0,
        time_domain: if event_time_us > 0 {
            "event_time".into()
        } else {
            "none".into()
        },
        retrieval_completeness: "complete".into(),
        suppression_ref_hash: None,
        source_event_seq,
        projection_generation: SEARCH_PROJECTION_GENERATION,
    })
}

fn allowlisted_object_text(
    payload: &JournalPayload,
    max_text_bytes: usize,
) -> Option<(Vec<String>, i64)> {
    match payload {
        JournalPayload::AtomRecorded(value) => {
            let mut text = vec![
                value.value.text.clone(),
                value.value.subject.clone(),
                value.value.predicate.clone(),
            ];
            text.extend(value.value.object.clone());
            for qualifier in &value.value.qualifiers {
                text.push(qualifier.name.clone());
                text.push(qualifier.value.clone());
            }
            Some((text, value.created_at_us))
        }
        JournalPayload::TaskRecorded(value) => {
            Some((vec![value.canonical_goal.clone()], value.created_at_us))
        }
        JournalPayload::WorkstreamRecorded(value) => Some((
            vec![
                value.root_goal.clone(),
                value.workstream_goal.clone(),
                value.target_family.clone(),
                value.hypothesis_or_failure_family.clone(),
                value.acceptance_boundary.clone(),
            ],
            0,
        )),
        JournalPayload::AttemptRecorded(value) => Some((
            vec![
                value.strategy_contract.hypothesis.clone(),
                value.strategy_contract.intervention.clone(),
                value.strategy_contract.intervention_family.clone(),
                value.strategy_contract.expected_effect.clone(),
                value.failure_signature.clone().unwrap_or_default(),
            ],
            0,
        )),
        JournalPayload::OperationDerived(value) => Some((
            vec![serde_json::json!({
                "operation_kind": value.operation_kind,
                "pairing_state": value.pairing_state,
                "source_local_pairing": value.source_local_pairing.as_ref().map(|pairing| &pairing.state),
            })
            .to_string()],
            0,
        )),
        JournalPayload::ScopeEffectDerived(value) => Some((
            vec![serde_json::json!({
                "effect_role": value.effect_role,
                "operation_id": value.operation_id,
            })
            .to_string()],
            0,
        )),
        JournalPayload::ResultEvidenceRecorded(value) => Some((Vec::new(), value.created_at_us)),
        JournalPayload::WorkArtifactRecorded(value) => Some((
            safe_artifact_fields(&value.revision.logical_name, &value.revision.media_type),
            value.revision.created_at_us,
        )),
        JournalPayload::ScenarioRecorded(value) => {
            let mut text = vec![value.goal.clone()];
            text.extend(value.current_state.iter().cloned());
            text.extend(value.open_loops.iter().cloned());
            text.extend(value.completed_outcomes.iter().cloned());
            Some((text, 0))
        }
        JournalPayload::SemanticDigestRecorded(value) => {
            let mut text = Vec::new();
            if let Some(insight) = &value.application.key_insight {
                text.push(insight.clone());
            }
            for delta in [
                &value.application.decision_delta,
                &value.application.failed_routes,
                &value.application.outcome_delta,
            ] {
                for item in delta {
                    text.push(item.label.clone());
                    text.push(item.value.clone());
                }
            }
            if let Some(approach) = &value.application.approach {
                text.push(approach.clone());
            }
            for delta in [
                &value.application.open_loops,
                &value.application.resolved_items,
                &value.application.progress_delta,
            ] {
                for item in delta {
                    text.push(item.label.clone());
                    text.push(item.value.clone());
                }
            }
            Some((text, value.created_at_us))
        }
        JournalPayload::ProcedureRevisionRecorded(value) => {
            let mut fields = value.route_text_fields(max_text_bytes);
            for field in &mut fields {
                if let Some(separator) = field.find(':') {
                    field.replace_range(separator..=separator, " ");
                }
            }
            Some((fields, value.created_at_us))
        }
        JournalPayload::RevisionProposalRecorded(value) => {
            let evertrace_domain::semantic::ProposalPayload::Procedure(payload) = &value.payload
            else {
                return None;
            };
            let mut text = vec!["Unaccepted method hypothesis; effectiveness unverified.".into()];
            match payload.as_ref() {
                evertrace_domain::semantic::ProcedureProposalPayload::Deprecate { reason } => {
                    text.push(reason.clone());
                }
                _ => {
                    let draft = payload.draft()?;
                    text.push(draft.title.clone());
                    text.push(draft.summary.clone());
                    text.push(draft.when.stage.clone());
                    text.extend(draft.when.goals.clone());
                    text.extend(draft.when.signals.clone());
                    text.extend(draft.when.targets.clone());
                    text.extend(draft.when.requires.clone());
                    text.extend(draft.when.excludes.clone());
                    text.extend(draft.pitfalls.clone());
                    text.extend(draft.evidence_refs.clone());
                }
            }
            Some((text, value.created_at_us))
        }
        JournalPayload::CoreMembershipRecorded(_)
        | JournalPayload::GlobalSupportContractRecorded(_)
        | JournalPayload::GlobalSupportValidationRecorded(_) => Some((Vec::new(), 0)),
        _ => None,
    }
}

fn prioritized_digest_deltas(
    application: &evertrace_domain::semantic::SemanticDigestApplication,
) -> [&[evertrace_domain::semantic::SemanticStructuredDelta]; 6] {
    [
        &application.decision_delta,
        &application.failed_routes,
        &application.outcome_delta,
        &application.open_loops,
        &application.resolved_items,
        &application.progress_delta,
    ]
}

fn safe_artifact_fields(logical_name: &str, media_type: &str) -> Vec<String> {
    vec![logical_name.into(), media_type.into()]
}

const MAX_SEARCH_TEXT_BYTES: usize = 16 * 1024;

fn bounded_search_text(identifier: &str, values: &[String]) -> String {
    let mut output = identifier.to_owned();
    for value in values.iter().filter(|value| !value.is_empty()) {
        if output.len() + value.len() + 1 > MAX_SEARCH_TEXT_BYTES {
            let remain = MAX_SEARCH_TEXT_BYTES.saturating_sub(output.len().saturating_add(1));
            let end = value.floor_char_boundary(remain.min(value.len()));
            if end > 0 {
                output.push(' ');
                output.push_str(&value[..end]);
            }
            break;
        }
        output.push(' ');
        output.push_str(value);
    }
    output
}

fn normalized_lifecycle(value: Option<&str>) -> &'static str {
    match value {
        Some(
            "closed" | "completed" | "failed" | "abandoned" | "interrupted" | "superseded"
            | "deprecated" | "removed" | "accepted" | "rejected" | "expired",
        ) => "terminal",
        Some(_) => "active",
        None => "unknown",
    }
}

/// Session transcripts (`PiSessionJsonl` / `CodexSessionJsonl`) only index core human/assistant
/// conversation messages (`ObservationRole::Message`) in `search_rows` / `search_fts`, avoiding
/// tens of thousands of tool-output / state-probe search entries.
pub(crate) fn should_index_surface_for_search(receipt: &SourceReceipt) -> bool {
    !receipt.source_kind.is_session_transcript()
        || receipt.observation_role == evertrace_domain::evidence::ObservationRole::Message
}

pub(crate) fn surface_row(
    surface: &EvidenceSurface,
    receipt: &SourceReceipt,
    seq: u64,
) -> Result<SearchProjectionRow, StoreError> {
    surface.validate().map_err(|_| StoreError::StoreCorrupt)?;
    receipt.validate().map_err(|_| StoreError::StoreCorrupt)?;
    if receipt.source_observation_id != surface.source_observation_revision_ref {
        return Err(StoreError::StoreCorrupt);
    }
    let suppression = default_retrieval_suppression_ref_hash(
        surface,
        receipt,
        DefaultRetrievalSuppressionGeneration::ContentSpanV2,
    )?;
    Ok(SearchProjectionRow {
        row_id: format!(
            "search:evidence:{}:{}",
            surface.source_observation_revision_ref, surface.span_hash
        ),
        row_variant: "evidence_surface".into(),
        candidate_id: Some(surface.candidate_ref()),
        source_ref: Some(surface.source_observation_revision_ref.to_string()),
        source_kind: Some("evidence_surface".into()),
        text: surface.protected_text.clone(),
        source_role: Some(
            serde_json::to_string(&surface.source_role)
                .map_err(|_| StoreError::StoreCorrupt)?
                .trim_matches('"')
                .into(),
        ),
        content_trust: Some(
            serde_json::to_string(&surface.content_trust)
                .map_err(|_| StoreError::StoreCorrupt)?
                .trim_matches('"')
                .into(),
        ),
        capture_completeness: Some(
            serde_json::to_string(&surface.capture_completeness)
                .map_err(|_| StoreError::StoreCorrupt)?
                .trim_matches('"')
                .into(),
        ),
        instruction_authority: "none".into(),
        object_kind: None,
        currentness: None,
        lifecycle: None,
        epistemic: None,
        authority: None,
        task_id: surface.task_id.map(|id| id.to_string()),
        repository_id: surface.repository_instance_id.map(|id| id.to_string()),
        worktree_id: surface.worktree_instance_id.map(|id| id.to_string()),
        event_time_us: surface.event_time_us,
        recorded_at_us: surface.recorded_at_us,
        source_sequence: surface.source_sequence,
        time_domain: if surface.event_time_us > 0 {
            "event_time".into()
        } else {
            "source_sequence".into()
        },
        retrieval_completeness: if matches!(
            surface.capture_completeness,
            evertrace_domain::evidence::CaptureCompleteness::Complete
        ) {
            "complete".into()
        } else {
            "partial".into()
        },
        suppression_ref_hash: Some(suppression),
        source_event_seq: seq,
        projection_generation: SEARCH_PROJECTION_GENERATION,
    })
}

fn source_kind(kind: EvidenceSourceKind) -> &'static str {
    match kind {
        EvidenceSourceKind::CodexHook => "codex_hook",
        EvidenceSourceKind::CodexExecJsonl => "codex_exec_jsonl",
        EvidenceSourceKind::CodexSessionJsonl => "codex_session_jsonl",
        EvidenceSourceKind::PiHook => "pi_hook",
        EvidenceSourceKind::PiSessionJsonl => "pi_session_jsonl",
        EvidenceSourceKind::AgyHook => "agy_hook",
        EvidenceSourceKind::AgySessionJsonl => "agy_session_jsonl",
        EvidenceSourceKind::Other => "other",
    }
}
fn hex(bytes: [u8; 32]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use evertrace_domain::{
        ids::{WorkArtifactId, WorkEpisodeId},
        revision::RevisionId,
        work::{
            ArtifactActor, ArtifactDerivability, ArtifactPayloadStatus, ArtifactRetention,
            ArtifactRevision, ArtifactScope, WorkArtifact, WorkArtifactKind,
        },
    };

    use super::*;

    #[test]
    fn external_references_and_debug_metrics_are_not_search_text() {
        let secret = "S19_SECRET_CANARY_bearer_token";
        let artifact_text = bounded_search_text(
            "01890f47-6a4a-7cc1-98b9-01890f476e01",
            &safe_artifact_fields("safe-report", "text/plain"),
        );
        assert!(!artifact_text.contains(secret));
        assert!(!artifact_text.contains("ParsedMetric"));

        let artifact = WorkArtifact {
            work_artifact_id: WorkArtifactId::new_v7(),
            revision: ArtifactRevision {
                revision_id: RevisionId::new_v7(),
                parent_revision_id: None,
                kind: WorkArtifactKind::File,
                logical_name: "safe-report".into(),
                scope: ArtifactScope::Global,
                media_type: "text/plain".into(),
                content_blob_ref: None,
                external_reference: Some(secret.into()),
                content_fingerprint: None,
                payload_status: ArtifactPayloadStatus::MetadataOnly,
                produced_by_refs: vec![ArtifactActor::WorkEpisode(WorkEpisodeId::new_v7())],
                consumed_by_refs: Vec::new(),
                source_observation_refs: Vec::new(),
                derivability: ArtifactDerivability::Original,
                retention: ArtifactRetention::Task,
                created_at_us: 19,
            },
        };
        artifact.validate().unwrap();
        let artifact_id = artifact.work_artifact_id.to_string();
        let revision_id = artifact.revision.revision_id.to_string();
        let object = crate::ObjectRow {
            row_id: format!("object:work:work_artifact:{revision_id}"),
            row_class: Some(crate::ObjectRowClass::Object),
            object_family: Some(crate::ObjectFamily::Work),
            object_kind: Some("work_artifact".into()),
            object_id: Some(artifact_id),
            current_revision_id: Some(revision_id),
            lifecycle: Some("metadata_only".into()),
            epistemic: None,
            authority: None,
            publication_state: None,
            support_state: None,
            project_id: None,
            repository_id: None,
            worktree_id: None,
            task_id: None,
            workstream_id: None,
            session_id: None,
            payload_json: Some(
                serde_json::to_string(&JournalPayload::WorkArtifactRecorded(Box::new(artifact)))
                    .unwrap()
                    .into(),
            ),
            source_event_seq: 19,
            projection_generation: 1,
        };
        let projected = exact_identifier_row(&object, 19, true).unwrap().unwrap();
        assert!(!projected.text.contains(secret));
        assert!(projected.text.contains("safe-report"));
    }

    #[test]
    fn semantic_digest_and_closed_episode_search_prioritize_high_signal_deltas() {
        use evertrace_domain::{
            ids::{SemanticDigestId, TaskId, WorkstreamId},
            semantic::{
                SemanticCompleteness, SemanticDigest, SemanticDigestApplication,
                SemanticDigestStatus, SemanticDigestTrigger, SemanticStructuredDelta,
            },
            work::{
                BoundaryStatus, CaptureSummary, EpisodeLifecycle, PendingDeltaStats, PhaseContract,
                PhaseKind, WorkEpisode,
            },
        };

        let delta = |label: &str, value: String| SemanticStructuredDelta {
            label: label.into(),
            value,
            direct_refs: vec!["obs:aaa".into()],
        };
        let episode_id = WorkEpisodeId::new_v7();
        let episode_revision_id = RevisionId::new_v7();
        let task_id = TaskId::new_v7();
        let digest_id = SemanticDigestId::new_v7();
        let mut digest = SemanticDigest {
            semantic_digest_id: digest_id,
            episode_id: Some(episode_id),
            episode_revision_id: Some(episode_revision_id),
            task_id: Some(task_id),
            repository_id: None,
            worktree_id: None,
            from_watermark: 1,
            to_watermark: 5,
            episode_source_watermark: Some(5),
            episode_confirmation_watermark: Some(5),
            trigger: SemanticDigestTrigger::EpisodeFinalization,
            selected_direct_refs: vec!["obs:aaa".into()],
            application: SemanticDigestApplication {
                progress_delta: vec![
                    delta("progress-0", "log-a ".repeat(600)),
                    delta("progress-1", "log-b ".repeat(600)),
                    delta("progress-2", "中文日志".repeat(300)),
                ],
                decision_delta: vec![delta("decision", "keep cosine warmup schedule".into())],
                failed_routes: vec![delta("failed", "lr=1e-2 hit CUDA OOM at step 12".into())],
                outcome_delta: vec![delta("metric", "val_bpb=1.184 vs baseline 1.210".into())],
                open_loops: vec![delta("loop", "verify checkpoint resume on rank 0".into())],
                resolved_items: vec![delta("done", "eliminated dataloader deadlock".into())],
                omissions: Vec::new(),
                candidates: Vec::new(),
                completeness: SemanticCompleteness::Complete,
                approach: Some("1. Run pytest\n   - Result: passed".into()),
                key_insight: Some("Cosine schedule avoided gradient spike".into()),
                outcome_score: Some(90),
                has_exploration: Some(true),
                has_user_correction: Some(false),
            },
            model_id: "test-model".into(),
            prompt_hash: [1; 32],
            schema_version: 1,
            algorithm_revision: "semantic_synthesis_v1".into(),
            effective_config_hash: [2; 32],
            job_fingerprint: [0; 32],
            status: SemanticDigestStatus::LlmEnriched,
            created_at_us: 100,
            source_target: None,
        };
        digest.job_fingerprint = digest.recompute_job_fingerprint().unwrap();
        digest.validate().unwrap();

        let digest_row = crate::ObjectRow {
            row_id: format!("object:work:semantic_digest:{digest_id}"),
            row_class: Some(crate::ObjectRowClass::Object),
            object_family: Some(crate::ObjectFamily::Work),
            object_kind: Some("semantic_digest".into()),
            object_id: Some(digest_id.to_string()),
            current_revision_id: Some(digest_id.to_string()),
            lifecycle: Some("active".into()),
            epistemic: Some("derived".into()),
            authority: Some("agent_inferred".into()),
            publication_state: None,
            support_state: None,
            project_id: None,
            repository_id: None,
            worktree_id: None,
            task_id: Some(task_id.to_string()),
            workstream_id: None,
            session_id: None,
            payload_json: Some(
                serde_json::to_string(&JournalPayload::SemanticDigestRecorded(Box::new(
                    digest.clone(),
                )))
                .unwrap()
                .into(),
            ),
            source_event_seq: 5,
            projection_generation: 1,
        };
        let digest_search = exact_identifier_row(&digest_row, 5, true).unwrap().unwrap();

        let episode = WorkEpisode {
            episode_id,
            revision_id: episode_revision_id,
            predecessor_revision_id: None,
            revision_generation: 1,
            task_id,
            workstream_id: WorkstreamId::new_v7(),
            repository_instance_id: None,
            worktree_instance_id: None,
            phase_contract: PhaseContract {
                local_goal: "tune optimizer stability".into(),
                phase_kind: PhaseKind::Analyze,
                phase_label: "lr-sweep".into(),
                primary_targets: vec!["train.py".into()],
                entry_conditions: vec!["baseline reproducible".into()],
                acceptance_boundary: "stable loss without OOM".into(),
                expected_state_transition: "validated schedule".into(),
            },
            lifecycle_status: EpisodeLifecycle::Closed,
            boundary_status: BoundaryStatus::Confirmed,
            source_watermark: 5,
            semantic_watermark: 5,
            confirmation_watermark: 5,
            capture_watermark: 5,
            entry_worktree_snapshot_id: None,
            exit_worktree_snapshot_id: None,
            session_ids: Vec::new(),
            execution_lane_ids: Vec::new(),
            attempt_ids: Vec::new(),
            competing_attempt_group_ids: Vec::new(),
            operation_burst_refs: Vec::new(),
            worktree_transition_refs: Vec::new(),
            failed_attempt_ids: Vec::new(),
            interrupted_attempt_ids: Vec::new(),
            returned_but_unselected_attempt_ids: Vec::new(),
            selected_attempt_ids: Vec::new(),
            failure_refs: Vec::new(),
            interruption_refs: Vec::new(),
            completed_outcome_refs: Vec::new(),
            selected_outcome_refs: Vec::new(),
            verification_refs: Vec::new(),
            open_loops: Vec::new(),
            checkpoint_refs: Vec::new(),
            capture_receipt_revision_ids: Vec::new(),
            capture_gap_refs: Vec::new(),
            capture_outage_refs: Vec::new(),
            pending_delta_stats: PendingDeltaStats::default(),
            pending_semantic_delta: None,
            boundary_candidate: None,
            capture_summary: CaptureSummary::default(),
            segmentation_correction_refs: Vec::new(),
            work_artifact_refs: Vec::new(),
            semantic_digest_refs: vec![digest_id.to_string()],
            source_observation_refs: Vec::new(),
        };
        episode.validate().unwrap();
        let episode_row = crate::ObjectRow {
            row_id: format!("object:work:work_episode:{episode_revision_id}"),
            row_class: Some(crate::ObjectRowClass::Object),
            object_family: Some(crate::ObjectFamily::Work),
            object_kind: Some("work_episode".into()),
            object_id: Some(episode_id.to_string()),
            current_revision_id: Some(episode_revision_id.to_string()),
            lifecycle: Some("closed".into()),
            epistemic: None,
            authority: None,
            publication_state: None,
            support_state: None,
            project_id: None,
            repository_id: None,
            worktree_id: None,
            task_id: Some(task_id.to_string()),
            workstream_id: Some(episode.workstream_id.to_string()),
            session_id: None,
            payload_json: Some(
                serde_json::to_string(&JournalPayload::WorkEpisodeRecorded(Box::new(
                    episode.clone(),
                )))
                .unwrap()
                .into(),
            ),
            source_event_seq: 5,
            projection_generation: 1,
        };
        let episode_search =
            closed_episode_search_row(&episode_row, &episode, &[&digest], true).unwrap();

        for text in [&digest_search.text, &episode_search.text] {
            assert!(text.len() <= MAX_SEARCH_TEXT_BYTES);
            let positions: Vec<usize> = [
                "keep cosine warmup schedule",
                "lr=1e-2 hit CUDA OOM at step 12",
                "val_bpb=1.184 vs baseline 1.210",
                "verify checkpoint resume on rank 0",
                "eliminated dataloader deadlock",
                "progress-0",
            ]
            .into_iter()
            .map(|needle| {
                text.find(needle)
                    .unwrap_or_else(|| panic!("missing {needle}"))
            })
            .collect();
            assert!(positions.windows(2).all(|pair| pair[0] < pair[1]));
        }
    }
}
