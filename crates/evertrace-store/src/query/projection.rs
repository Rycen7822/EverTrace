//! Relation and search projection derivation over a validated object snapshot.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use evertrace_domain::{
    canonical::{CanonicalValue, sha256},
    ids::{SourceObservationId, SourceReceiptId},
    revision::RevisionId,
    semantic::Atom,
};

use crate::{
    JournalPayload, ObjectRow, ProjectionSnapshot, StoreError,
    projections::{
        StoreState, l3_core_projection, recall_need, recall_trigger_contract,
        synthesis::wiki_render_identity, wiki_projection,
    },
    relations::{
        RelationProjectionRow, build_artifact_relation_rows, build_attempt_relation_rows,
        build_core_support_relation_rows, build_episode_relation_rows,
        build_physical_relation_rows, build_procedure_usage_relation_rows,
        build_work_binding_relation_rows, build_work_identity_relation_rows,
        rebuild_semantic_relation_rows,
    },
    search::SearchProjectionRow,
};

use super::derive::{exact_identifier_row_with_payload, surface_row, wiki_search_row};
use super::relation_assembly::{
    add_artifact, add_attempt, add_episode, add_physical, add_semantic, add_work_binding,
    add_work_identity, index_typed_ids,
};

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

pub fn derive_l0002_projections(
    objects: &ProjectionSnapshot,
) -> Result<L0002ProjectionSnapshot, StoreError> {
    derive_l0002_projection_rows_inner(None, objects.frontier, &objects.rows)
}

pub(crate) fn derive_l0002_from_store_state(
    state: &StoreState,
    frontier: u64,
    rows: &[ObjectRow],
) -> Result<L0002ProjectionSnapshot, StoreError> {
    derive_l0002_projection_rows_inner(Some(state), frontier, rows)
}

fn note_endpoint(endpoint_seqs: &mut BTreeMap<String, u64>, key: String, seq: u64) {
    endpoint_seqs
        .entry(key)
        .and_modify(|current| *current = (*current).max(seq))
        .or_insert(seq);
}

fn derive_l0002_projection_rows_inner(
    state: Option<&StoreState>,
    frontier: u64,
    rows: &[ObjectRow],
) -> Result<L0002ProjectionSnapshot, StoreError> {
    if rows.iter().any(|row| row.source_event_seq > frontier) {
        return Err(StoreError::StoreCorrupt);
    }

    let mut receipts = BTreeMap::new();
    let mut surfaces = BTreeMap::new();
    let mut operations = BTreeMap::new();
    let mut effects = BTreeMap::new();
    let mut tasks = BTreeMap::new();
    let mut workstreams = BTreeMap::new();
    let mut bindings = BTreeMap::new();
    let mut attempts = BTreeMap::new();
    let mut episodes = BTreeMap::new();
    let mut results = BTreeMap::new();
    let mut artifacts = BTreeMap::new();
    let mut atoms = BTreeMap::new();
    let mut proposals = BTreeMap::new();
    let mut procedure_usages = BTreeMap::new();
    let mut core_memberships = BTreeMap::new();
    let mut support_contracts = BTreeMap::new();
    let mut semantic_digests = Vec::new();
    let mut exact_rows = BTreeMap::new();
    let mut endpoint_seqs = BTreeMap::<String, u64>::new();
    let mut current_revisions = BTreeMap::<String, (u64, String)>::new();
    let mut wiki_atoms_by_revision = BTreeMap::<RevisionId, Atom>::new();
    let mut wiki_rows = Vec::new();
    let mut closed_episodes = Vec::new();

    for row in rows {
        if recall_trigger_contract(row)?.is_some()
            || recall_need(row)?.is_some()
            || l3_core_projection(row)?.is_some()
            || wiki_projection(row)?.is_some()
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

    for row in rows {
        if recall_trigger_contract(row)?.is_some()
            || recall_need(row)?.is_some()
            || l3_core_projection(row)?.is_some()
            || crate::session_import::restore_current(row)?.is_some()
        {
            continue;
        }
        if let Some(wiki) = wiki_projection(row)? {
            wiki_rows.push((row, wiki));
            continue;
        }
        for endpoint in [row.object_id.as_ref(), row.current_revision_id.as_ref()]
            .into_iter()
            .flatten()
        {
            note_endpoint(&mut endpoint_seqs, endpoint.clone(), row.source_event_seq);
        }
        if let Some(store_state) = state {
            match row.object_kind.as_deref() {
                Some("source_receipt") => {
                    if let Some(id) = row
                        .object_id
                        .as_deref()
                        .and_then(|value| value.parse::<SourceReceiptId>().ok())
                        && let Some(value) = store_state.cached_source_receipt(id)
                    {
                        let seq = row.source_event_seq;
                        note_endpoint(
                            &mut endpoint_seqs,
                            value.source_observation_id.to_string(),
                            seq,
                        );
                        if let Some(task_id) = value.task_id {
                            note_endpoint(&mut endpoint_seqs, task_id.to_string(), seq);
                        }
                        if let Some(repo_id) = value.repository_instance_id {
                            note_endpoint(&mut endpoint_seqs, repo_id.to_string(), seq);
                        }
                        if let Some(wt_id) = value.worktree_instance_id {
                            note_endpoint(&mut endpoint_seqs, wt_id.to_string(), seq);
                        }
                        latest(
                            &mut receipts,
                            value.source_receipt_id,
                            Arc::clone(value),
                            seq,
                        );
                        continue;
                    }
                }
                Some("evidence_surface") => {
                    if let Some(id) = row
                        .object_id
                        .as_deref()
                        .and_then(|value| value.parse::<SourceObservationId>().ok())
                        && let Some(value) = store_state.cached_evidence_surface(id)
                    {
                        let seq = row.source_event_seq;
                        if let Some(task_id) = value.task_id {
                            note_endpoint(&mut endpoint_seqs, task_id.to_string(), seq);
                        }
                        if let Some(repo_id) = value.repository_instance_id {
                            note_endpoint(&mut endpoint_seqs, repo_id.to_string(), seq);
                        }
                        if let Some(wt_id) = value.worktree_instance_id {
                            note_endpoint(&mut endpoint_seqs, wt_id.to_string(), seq);
                        }
                        latest(
                            &mut surfaces,
                            value.source_observation_revision_ref,
                            Arc::clone(value),
                            seq,
                        );
                        continue;
                    }
                }
                Some("source_observation") => {
                    if let Some(id) = row
                        .object_id
                        .as_deref()
                        .and_then(|value| value.parse::<SourceObservationId>().ok())
                        && let Some(value) = store_state.cached_source_observation(id)
                    {
                        let seq = row.source_event_seq;
                        note_endpoint(
                            &mut endpoint_seqs,
                            value.source_receipt_ref.to_string(),
                            seq,
                        );
                        continue;
                    }
                }
                _ => {}
            }
        }
        let payload: JournalPayload = serde_json::from_str(
            row.payload_json
                .as_deref()
                .ok_or(StoreError::StoreCorrupt)?,
        )
        .map_err(|_| StoreError::StoreCorrupt)?;
        if (row.object_kind.as_deref() == Some("atom_revision")
            && !matches!(payload, JournalPayload::AtomRecorded(_)))
            || (row.object_kind.as_deref() == Some("work_episode")
                && !matches!(payload, JournalPayload::WorkEpisodeRecorded(_)))
        {
            return Err(StoreError::StoreCorrupt);
        }
        index_typed_ids(&payload, row.source_event_seq, &mut endpoint_seqs)?;
        let is_current = row.object_id.as_ref().is_some_and(|object_id| {
            current_revisions
                .get(object_id)
                .is_some_and(|(_, revision)| row.current_revision_id.as_ref() == Some(revision))
        });
        if let Some(candidate) =
            exact_identifier_row_with_payload(row, &payload, row.source_event_seq, is_current)?
        {
            exact_rows.insert(candidate.row_id.clone(), candidate);
        }
        match payload {
            JournalPayload::SourceReceiptRecorded(value) => latest(
                &mut receipts,
                value.source_receipt_id,
                Arc::new(*value),
                row.source_event_seq,
            ),
            JournalPayload::EvidenceSurfaceRecorded(value) => latest(
                &mut surfaces,
                value.source_observation_revision_ref,
                Arc::new(*value),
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
            JournalPayload::WorkEpisodeRecorded(value) => {
                let episode = *value;
                if row.object_kind.as_deref() == Some("work_episode")
                    && episode.lifecycle_status == evertrace_domain::work::EpisodeLifecycle::Closed
                {
                    closed_episodes.push((row, episode.clone(), is_current));
                }
                latest(
                    &mut episodes,
                    episode.episode_id,
                    episode,
                    row.source_event_seq,
                );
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
                let atom = *value;
                if row.object_kind.as_deref() == Some("atom_revision")
                    && (row.object_id.as_deref() != Some(&atom.atom_id.to_string())
                        || row.current_revision_id.as_deref()
                            != Some(&atom.revision_id.to_string())
                        || wiki_atoms_by_revision
                            .insert(atom.revision_id, atom.clone())
                            .is_some())
                {
                    return Err(StoreError::StoreCorrupt);
                }
                atoms.insert(atom.revision_id, (atom, row.source_event_seq));
            }
            JournalPayload::RevisionProposalRecorded(value) => {
                proposals.insert(value.proposal_revision_id, (*value, row.source_event_seq));
            }
            JournalPayload::ProcedureUsageRecorded(value) => latest(
                &mut procedure_usages,
                value.procedure_usage_id,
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
    }

    for (row, wiki) in wiki_rows {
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
        let candidate = wiki_search_row(&wiki, &source_text, &contradictions, row.source_event_seq);
        exact_rows.insert(candidate.row_id.clone(), candidate);
        endpoint_seqs.insert(wiki.page_id.to_string(), row.source_event_seq);
    }

    let digests_by_id = semantic_digests
        .iter()
        .map(|digest| (digest.semantic_digest_id, digest))
        .collect::<BTreeMap<_, _>>();
    for (row, episode, is_current) in closed_episodes {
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
        let candidate =
            super::derive::closed_episode_search_row(row, &episode, &digests, is_current)?;
        exact_rows.insert(candidate.row_id.clone(), candidate);
    }
    // The relation builders omit missing endpoints without rewriting immutable facts.
    let relation_atoms = all_values(&atoms);
    let mut relations = BTreeSet::new();
    add_physical(
        &mut relations,
        build_physical_relation_rows(&values(&operations), &values(&effects))?,
        &endpoint_seqs,
    );
    add_work_identity(
        &mut relations,
        build_work_identity_relation_rows(&values(&tasks), &values(&workstreams))?,
        &endpoint_seqs,
    );
    add_attempt(
        &mut relations,
        build_attempt_relation_rows(&values(&attempts))?,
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
        build_episode_relation_rows(&values(&episodes))?,
        &endpoint_seqs,
    );
    add_artifact(
        &mut relations,
        build_artifact_relation_rows(&values(&results), &values(&artifacts))?,
        &endpoint_seqs,
    );
    add_semantic(
        &mut relations,
        rebuild_semantic_relation_rows(&relation_atoms, &all_values(&proposals))?,
        &endpoint_seqs,
    );
    add_semantic(
        &mut relations,
        build_procedure_usage_relation_rows(&values(&procedure_usages))?,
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
    Ok(L0002ProjectionSnapshot {
        frontier,
        relations: relations.into_iter().collect(),
        search: search.into_iter().collect(),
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
