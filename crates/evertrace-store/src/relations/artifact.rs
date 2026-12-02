//! Pure work-artifact and result-evidence relation DTO builders.

use std::collections::BTreeSet;

use evertrace_domain::{
    semantic::ResultEvidence,
    work::{ArtifactActor, WorkArtifact},
};
use serde::{Deserialize, Serialize};

use crate::StoreError;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactRelationKind {
    ResultToRawArtifact,
    ArtifactProducedByOperation,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactRelationRow {
    pub kind: ArtifactRelationKind,
    pub source_id: String,
    pub target_id: String,
}

pub fn build_artifact_relation_rows(
    results: &[ResultEvidence],
    artifacts: &[WorkArtifact],
) -> Result<Vec<ArtifactRelationRow>, StoreError> {
    let artifact_ids = artifacts
        .iter()
        .map(|value| value.work_artifact_id)
        .collect::<BTreeSet<_>>();
    let result_ids = results
        .iter()
        .map(|value| value.result_evidence_id)
        .collect::<BTreeSet<_>>();
    if result_ids.len() != results.len() || artifact_ids.len() != artifacts.len() {
        return Err(StoreError::InvalidInput);
    }
    let mut rows = BTreeSet::new();
    for result in results {
        result.validate().map_err(|_| StoreError::InvalidInput)?;
        if result
            .raw_artifact_refs
            .iter()
            .any(|id| !artifact_ids.contains(id))
        {
            return Err(StoreError::InvalidInput);
        }
        for artifact_id in &result.raw_artifact_refs {
            add(
                &mut rows,
                ArtifactRelationKind::ResultToRawArtifact,
                result.result_evidence_id.to_string(),
                artifact_id.to_string(),
            );
        }
    }
    for artifact in artifacts {
        artifact.validate().map_err(|_| StoreError::InvalidInput)?;
        for producer in &artifact.revision.produced_by_refs {
            if let ArtifactActor::Operation(id) = producer {
                add(
                    &mut rows,
                    ArtifactRelationKind::ArtifactProducedByOperation,
                    artifact.work_artifact_id.to_string(),
                    id.to_string(),
                );
            }
        }
    }
    Ok(rows.into_iter().collect())
}

fn add(
    rows: &mut BTreeSet<ArtifactRelationRow>,
    kind: ArtifactRelationKind,
    source_id: String,
    target_id: String,
) {
    rows.insert(ArtifactRelationRow {
        kind,
        source_id,
        target_id,
    });
}
