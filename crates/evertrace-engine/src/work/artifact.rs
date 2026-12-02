use std::str::FromStr;

use evertrace_capture::{CasDigest, CasStore};
use evertrace_domain::{
    ids::{CasId, WorkArtifactId},
    revision::RevisionId,
    work::{ArtifactPayloadStatus, ArtifactRevision, ArtifactScope, WorkArtifact},
};
use thiserror::Error;

#[derive(Clone)]
pub struct ArtifactService {
    cas: CasStore,
}

impl ArtifactService {
    pub const fn new(cas: CasStore) -> Self {
        Self { cas }
    }

    pub fn create(&self, mut revision: ArtifactRevision) -> Result<WorkArtifact, ArtifactError> {
        self.prepare_revision(&mut revision)?;
        revision.revision_id = RevisionId::new_v7();
        revision.parent_revision_id = None;
        let artifact = WorkArtifact {
            work_artifact_id: WorkArtifactId::new_v7(),
            revision,
        };
        artifact
            .validate()
            .map_err(|_| ArtifactError::InvalidInput)?;
        Ok(artifact)
    }

    fn prepare_revision(&self, revision: &mut ArtifactRevision) -> Result<(), ArtifactError> {
        if revision.scope == ArtifactScope::Global
            || revision.payload_status == ArtifactPayloadStatus::SourcePurged
        {
            return Err(ArtifactError::UnsupportedArtifactAuthority);
        }
        revision.produced_by_refs.sort();
        revision.produced_by_refs.dedup();
        revision.consumed_by_refs.sort();
        revision.consumed_by_refs.dedup();
        revision.source_observation_refs.sort();
        revision.source_observation_refs.dedup();
        if let Some(id) = revision.content_blob_ref {
            if revision
                .content_fingerprint
                .is_some_and(|value| value != id)
            {
                return Err(ArtifactError::ImmutableConflict);
            }
            read_cas(&self.cas, &id)?;
            revision.content_fingerprint = Some(id);
        } else {
            revision.content_fingerprint = None;
        }
        Ok(())
    }
}

fn read_cas(cas: &CasStore, id: &CasId) -> Result<Vec<u8>, ArtifactError> {
    let text = id.to_string();
    let digest = CasDigest::from_str(
        text.strip_prefix("cas:")
            .ok_or(ArtifactError::InvalidInput)?,
    )
    .map_err(|_| ArtifactError::InvalidInput)?;
    cas.read(&digest).map_err(|_| ArtifactError::Cas)
}

#[derive(Debug, Error)]
pub enum ArtifactError {
    #[error("artifact input is invalid")]
    InvalidInput,
    #[error("artifact evidence conflicts with immutable facts")]
    ImmutableConflict,
    #[error("artifact authority is unsupported")]
    UnsupportedArtifactAuthority,
    #[error("CAS evidence is unavailable or invalid")]
    Cas,
}
