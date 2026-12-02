use std::collections::BTreeSet;

use evertrace_domain::procedure::{ProcedureContextAnchor, ProcedureContextEffectProjection};

use crate::{ObjectRow, ObjectRowClass, ObjectRowKind, StoreError};

use super::PROJECTION_GENERATION;

const KIND: &str = "procedure_context_effect";

pub(super) fn row(
    value: ProcedureContextEffectProjection,
    generation: u64,
) -> Result<ObjectRow, StoreError> {
    Ok(ObjectRow {
        row_id: format!(
            "projection:procedure_effect:{}:{}:observational",
            value.procedure_revision_id,
            hex(value.context_fingerprint_hash)
        ),
        row_kind: ObjectRowKind::Data,
        row_class: Some(ObjectRowClass::Projection),
        object_family: None,
        object_kind: Some(KIND.into()),
        object_id: None,
        current_revision_id: Some(value.procedure_revision_id.to_string()),
        lifecycle: Some("current".into()),
        epistemic: Some("observational".into()),
        authority: Some("none".into()),
        publication_state: None,
        support_state: None,
        project_id: None,
        repository_id: None,
        worktree_id: None,
        task_id: Some(value.context.task_id.to_string()),
        workstream_id: None,
        session_id: None,
        source_event_seq: value.source_watermark,
        projection_generation: generation,
        payload_json: Some(
            serde_json::to_string(&value)
                .map_err(|_| StoreError::Serialization)?
                .into(),
        ),
    })
}

pub(super) fn restore(
    object_row: &ObjectRow,
) -> Result<Option<ProcedureContextEffectProjection>, StoreError> {
    if object_row.object_kind.as_deref() != Some(KIND) {
        return Ok(None);
    }
    let value: ProcedureContextEffectProjection = serde_json::from_str(
        object_row
            .payload_json
            .as_deref()
            .ok_or(StoreError::StoreCorrupt)?,
    )
    .map_err(|_| StoreError::StoreCorrupt)?;
    value.validate().map_err(|_| StoreError::StoreCorrupt)?;
    if row(value.clone(), PROJECTION_GENERATION)? != *object_row {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(Some(value))
}

pub(super) fn read_references(value: &ProcedureContextEffectProjection) -> BTreeSet<String> {
    let mut refs = BTreeSet::from([
        value.procedure_revision_id.to_string(),
        value.context.task_id.to_string(),
    ]);
    refs.extend(value.evidence_refs.iter().cloned());
    match &value.context.anchor {
        ProcedureContextAnchor::Repository {
            worktree_id,
            worktree_snapshot_id,
            ..
        } => {
            refs.insert(worktree_id.to_string());
            refs.insert(worktree_snapshot_id.to_string());
        }
        ProcedureContextAnchor::NonRepository { fixture_refs } => {
            refs.extend(fixture_refs.iter().cloned())
        }
    }
    refs
}

fn hex(value: [u8; 32]) -> String {
    value.iter().map(|byte| format!("{byte:02x}")).collect()
}
