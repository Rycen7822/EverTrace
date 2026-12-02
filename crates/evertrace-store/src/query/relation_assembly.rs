use std::{
    collections::{BTreeMap, BTreeSet},
    str::FromStr,
};

use crate::{
    JournalPayload, StoreError,
    relations::{
        ArtifactRelationKind, AttemptRelationKind, EpisodeRelationKind, PhysicalRelationKind,
        RelationProjectionRow, SemanticRelationKind, WorkBindingRelationKind,
        WorkIdentityRelationKind,
    },
};

fn causal_seq(endpoint_seqs: &BTreeMap<String, u64>, source: &str, target: &str) -> u64 {
    endpoint_seqs
        .get(source)
        .into_iter()
        .chain(endpoint_seqs.get(target))
        .copied()
        .max()
        .unwrap_or(0)
}

pub(super) fn index_typed_ids<T: serde::Serialize + ?Sized>(
    payload: &T,
    source_event_seq: u64,
    endpoint_seqs: &mut BTreeMap<String, u64>,
) -> Result<(), StoreError> {
    fn visit(value: &serde_json::Value, seq: u64, out: &mut BTreeMap<String, u64>) {
        match value {
            serde_json::Value::String(value)
                if evertrace_domain::ids::AnyPublicId::from_str(value).is_ok()
                    || evertrace_domain::revision::RevisionId::from_str(value).is_ok() =>
            {
                out.entry(value.clone())
                    .and_modify(|current| *current = (*current).max(seq))
                    .or_insert(seq);
            }
            serde_json::Value::Array(values) => {
                for value in values {
                    visit(value, seq, out);
                }
            }
            serde_json::Value::Object(values) => {
                for value in values.values() {
                    visit(value, seq, out);
                }
            }
            _ => {}
        }
    }
    let value = serde_json::to_value(payload).map_err(|_| StoreError::StoreCorrupt)?;
    visit(&value, source_event_seq, endpoint_seqs);
    Ok(())
}

pub(super) fn add_physical(
    out: &mut BTreeSet<RelationProjectionRow>,
    rows: Vec<crate::relations::PhysicalRelationRow>,
    endpoint_seqs: &BTreeMap<String, u64>,
) {
    for row in rows {
        let kind = match row.kind {
            PhysicalRelationKind::OperationToScopeEffect => "operation_to_scope_effect",
        };
        out.insert(RelationProjectionRow::edge(
            kind,
            causal_seq(endpoint_seqs, &row.source_id, &row.target_id),
            row.source_id,
            row.target_id,
        ));
    }
}

pub(super) fn add_work_identity(
    out: &mut BTreeSet<RelationProjectionRow>,
    rows: Vec<crate::relations::WorkIdentityRelationRow>,
    endpoint_seqs: &BTreeMap<String, u64>,
) {
    for row in rows {
        let kind = match row.kind {
            WorkIdentityRelationKind::TaskContainsWorkstream => "task_contains_workstream",
            WorkIdentityRelationKind::WorkstreamParent => "workstream_parent",
            WorkIdentityRelationKind::WorkstreamDependency => "workstream_dependency",
        };
        out.insert(RelationProjectionRow::edge(
            kind,
            causal_seq(endpoint_seqs, &row.source_id, &row.target_id),
            row.source_id,
            row.target_id,
        ));
    }
}

pub(super) fn add_attempt(
    out: &mut BTreeSet<RelationProjectionRow>,
    rows: Vec<crate::relations::AttemptRelationRow>,
    endpoint_seqs: &BTreeMap<String, u64>,
) {
    for row in rows {
        let kind = match row.kind {
            AttemptRelationKind::AttemptToTask => "attempt_to_task",
            AttemptRelationKind::AttemptToWorkstream => "attempt_to_workstream",
            AttemptRelationKind::AttemptToEpisode => "attempt_to_episode",
        };
        out.insert(RelationProjectionRow::edge(
            kind,
            causal_seq(endpoint_seqs, &row.source_id, &row.target_id),
            row.source_id,
            row.target_id,
        ));
    }
}

pub(super) fn add_work_binding(
    out: &mut BTreeSet<RelationProjectionRow>,
    rows: Vec<crate::relations::WorkBindingRelationRow>,
    endpoint_seqs: &BTreeMap<String, u64>,
) {
    for row in rows {
        let kind = match row.kind {
            WorkBindingRelationKind::OperationToBindingRevision => "operation_to_binding_revision",
            WorkBindingRelationKind::BindingToScopeEffect => "binding_to_scope_effect",
            WorkBindingRelationKind::BindingToPrimaryTask => "binding_to_primary_task",
            WorkBindingRelationKind::BindingToPrimaryWorkstream => "binding_to_primary_workstream",
        };
        out.insert(RelationProjectionRow::edge(
            kind,
            causal_seq(endpoint_seqs, &row.source_id, &row.target_id),
            row.source_id,
            row.target_id,
        ));
    }
}

pub(super) fn add_episode(
    out: &mut BTreeSet<RelationProjectionRow>,
    rows: Vec<crate::relations::EpisodeRelationRow>,
    endpoint_seqs: &BTreeMap<String, u64>,
) {
    for row in rows {
        let kind = match row.kind {
            EpisodeRelationKind::EpisodeToTask => "episode_to_task",
            EpisodeRelationKind::EpisodeToWorkstream => "episode_to_workstream",
            EpisodeRelationKind::EpisodeToAttempt => "episode_to_attempt",
        };
        out.insert(RelationProjectionRow::edge(
            kind,
            causal_seq(endpoint_seqs, &row.source_id, &row.target_id),
            row.source_id,
            row.target_id,
        ));
    }
}

pub(super) fn add_artifact(
    out: &mut BTreeSet<RelationProjectionRow>,
    rows: Vec<crate::relations::ArtifactRelationRow>,
    endpoint_seqs: &BTreeMap<String, u64>,
) {
    for row in rows {
        let kind = match row.kind {
            ArtifactRelationKind::ResultToRawArtifact => "result_to_raw_artifact",
            ArtifactRelationKind::ArtifactProducedByOperation => "artifact_produced_by_operation",
        };
        out.insert(RelationProjectionRow::edge(
            kind,
            causal_seq(endpoint_seqs, &row.source_id, &row.target_id),
            row.source_id,
            row.target_id,
        ));
    }
}

pub(super) fn add_semantic(
    out: &mut BTreeSet<RelationProjectionRow>,
    rows: Vec<crate::relations::SemanticRelationRow>,
    endpoint_seqs: &BTreeMap<String, u64>,
) {
    for row in rows {
        let kind = match row.kind {
            SemanticRelationKind::AtomSupersedes => "atom_supersedes",
            SemanticRelationKind::AtomSupports => "atom_supports",
            SemanticRelationKind::AtomContradicts => "atom_contradicts",
            SemanticRelationKind::AtomFromSourceObservation => "atom_from_source_observation",
            SemanticRelationKind::CoreMembershipToAtomRevision => {
                "core_membership_to_atom_revision"
            }
            SemanticRelationKind::SupportContractSupportsRevision => {
                "support_contract_supports_revision"
            }
            SemanticRelationKind::ProcedureUsageToRevision => "procedure_usage_to_revision",
        };
        out.insert(RelationProjectionRow::edge(
            kind,
            causal_seq(endpoint_seqs, &row.source_id, &row.target_id),
            row.source_id,
            row.target_id,
        ));
    }
}

/// Advance an already complete relation set with the sequence contributions
/// of this command's truly changed rows. The closed capture shape cannot add
/// or retract an edge or remove a contribution, so every existing edge keeps
/// its identity and takes the maximum of its previous causal sequence and the
/// changed endpoints, and the checkpoint moves in the same committed step.
/// Rows excluded by the complete derive never contribute here either.
pub(super) fn update_capture_relations(
    current: &[RelationProjectionRow],
    changed_rows: &[crate::ObjectRow],
    frontier: u64,
) -> Result<Vec<RelationProjectionRow>, StoreError> {
    let mut endpoint_seqs = BTreeMap::<String, u64>::new();
    for row in changed_rows {
        if crate::projections::recall_trigger_contract(row)?.is_some()
            || crate::projections::recall_need(row)?.is_some()
            || crate::projections::l3_core_projection(row)?.is_some()
            || crate::projections::wiki_projection(row)?.is_some()
            || crate::session_import::restore_current(row)?.is_some()
        {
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
        let payload_json = row
            .payload_json
            .as_deref()
            .ok_or(StoreError::StoreCorrupt)?;
        let payload: JournalPayload =
            serde_json::from_str(payload_json).map_err(|_| StoreError::StoreCorrupt)?;
        index_typed_ids(&payload, row.source_event_seq, &mut endpoint_seqs)?;
    }
    let mut relations = current.to_vec();
    for row in &mut relations {
        if row.row_id == crate::relations::RELATIONS_CHECKPOINT_ID {
            continue;
        }
        let seq = causal_seq(
            &endpoint_seqs,
            row.source_id.as_deref().unwrap_or_default(),
            row.target_id.as_deref().unwrap_or_default(),
        );
        if seq > row.source_event_seq {
            row.source_event_seq = seq;
        }
    }
    let checkpoint = relations
        .iter_mut()
        .find(|row| row.row_id == crate::relations::RELATIONS_CHECKPOINT_ID)
        .ok_or(StoreError::StoreCorrupt)?;
    *checkpoint = RelationProjectionRow::checkpoint(frontier);
    relations.sort();
    Ok(relations)
}
