use std::{
    collections::{BTreeMap, BTreeSet},
    str::FromStr,
};

use crate::{
    StoreError,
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

pub(crate) fn is_typed_id_str(value: &str) -> bool {
    evertrace_domain::ids::AnyPublicId::from_str(value).is_ok()
        || evertrace_domain::revision::RevisionId::from_str(value).is_ok()
}

pub(crate) fn index_typed_ids<T: serde::Serialize + ?Sized>(
    payload: &T,
    source_event_seq: u64,
    endpoint_seqs: &mut BTreeMap<String, u64>,
) -> Result<(), StoreError> {
    fn visit(value: &serde_json::Value, seq: u64, out: &mut BTreeMap<String, u64>) {
        match value {
            serde_json::Value::String(value) if is_typed_id_str(value) => {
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

pub(crate) fn add_semantic(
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
