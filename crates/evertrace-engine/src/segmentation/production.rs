//! Canonical activity intake for the existing maintenance worker.
use evertrace_domain::ids::SourceObservationId;
use evertrace_store::{CurrentFacts, SegmentationReadContext};

use super::{
    BoundaryEvidence, DetectorError, IncrementalSegmenter, SegmentOutcome, SegmentationFacts,
};

/// A nonzero physical exit is an operation failure, not a verifier result or semantic boundary.
fn derive_activity(selected: &SegmentationReadContext) -> Result<SegmentOutcome, DetectorError> {
    let state = &selected.state;
    let episode = state
        .episode(selected.episode_id)
        .ok_or(DetectorError::Ineligible)?;
    let operation = state
        .authority()
        .operation(selected.operation_id)
        .ok_or(DetectorError::Ineligible)?;
    let scope = episode.repository_instance_id.map_or_else(
        || "non_repository".to_owned(),
        |id| format!("repository:{id}"),
    );
    let facts = SegmentationFacts {
        sequence: selected.sequence,
        source_watermark: state.frontier(),
        target_family: scope,
        state_delta: super::StateDeltaKind::Observed,
        error_signature: None,
        verifier_transition: super::VerifierTransition::None,
        observed_phase_kind: None,
        boundary_evidence: BoundaryEvidence::None,
        evidence_refs: operation
            .input_source_observation_refs
            .iter()
            .chain(&operation.result_source_observation_refs)
            .copied()
            .collect(),
    };
    let mut segmenter = IncrementalSegmenter::restore(state, selected.episode_id)?;
    segmenter.observe_declared(state, selected.operation_id, facts, None, None)
}

pub(super) async fn readable_context(
    writer: &crate::WriterHandle,
    current: &CurrentFacts,
    selected: &SegmentationReadContext,
    runtime: &evertrace_capture::RuntimeSnapshot,
) -> Result<Option<std::time::Instant>, crate::maintenance::BackgroundSchedulerError> {
    use crate::maintenance::BackgroundSchedulerError as Error;
    let authority = crate::repository::RepositoryReadAuthority::Unavailable;
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(250);
    let refs = selected
        .source_refs
        .iter()
        .copied()
        .chain(
            selected
                .root_refs
                .iter()
                .filter_map(|reference| reference.parse::<SourceObservationId>().ok()),
        )
        .map(|id| id.to_string())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let mut blocked = false;
    let mut revoked = Vec::new();
    for chunk in refs.chunks(64) {
        if std::time::Instant::now() >= deadline {
            blocked = true;
            break;
        }
        match crate::session_import::source_observations_read_assessment(
            writer, &authority, current, chunk,
        )
        .await
        {
            Ok((denied, observations)) => {
                blocked |= !denied.is_empty();
                revoked.extend(observations);
            }
            Err(crate::session_import::SessionImportServiceError::Unavailable) => {
                blocked = true;
                break;
            }
            Err(_) => return Err(Error::Store),
        }
    }
    if !blocked && std::time::Instant::now() < deadline {
        let (denied, observations) = crate::repository::repository_read_assessment(
            writer,
            selected.repository_ids.iter().copied().collect(),
            &authority,
            deadline,
        )
        .await
        .map_err(|_| Error::Store)?;
        blocked |= !denied.is_empty();
        revoked.extend(observations);
    } else {
        blocked = true;
    }
    crate::repository::record_trust_revocations(writer, revoked, runtime.effective_config_hash)
        .await
        .map_err(|_| Error::Store)?;
    if blocked || std::time::Instant::now() >= deadline {
        return Ok(None);
    }
    Ok(Some(deadline))
}

pub(crate) async fn advance_activity(
    writer: &crate::WriterHandle,
    current: &CurrentFacts,
    runtime: &evertrace_capture::RuntimeSnapshot,
    after: &mut u64,
) -> Result<crate::maintenance::BackgroundProgress, crate::maintenance::BackgroundSchedulerError> {
    use crate::maintenance::{BackgroundProgress, BackgroundSchedulerError as Error};
    let mut progress = BackgroundProgress {
        completed: 0,
        retryable: false,
    };
    for _ in 0..8 {
        let previous = *after;
        let Some(selected) = writer
            .segmentation_current_context(*after)
            .await
            .map_err(|_| Error::Writer)?
        else {
            *after = 0;
            return Ok(progress);
        };
        if selected.state.frontier() != current.frontier() {
            progress.retryable = true;
            return Ok(progress);
        }
        *after = selected.sequence;
        let Some(deadline) = readable_context(writer, current, &selected, runtime).await? else {
            continue;
        };
        if std::time::Instant::now() >= deadline {
            continue;
        }
        let step = match derive_activity(&selected) {
            Ok(SegmentOutcome::Delta(step)) => step,
            Ok(SegmentOutcome::NoDelta) | Err(DetectorError::Ineligible) => continue,
            Err(_) => return Err(Error::Store),
        };
        let episode = selected
            .state
            .episode(selected.episode_id)
            .ok_or(Error::Store)?;
        let receipts = episode
            .execution_lane_ids
            .iter()
            .copied()
            .chain(
                selected
                    .state
                    .authority()
                    .operation(selected.operation_id)
                    .and_then(|op| op.execution_lane_id),
            )
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .map(|id| {
                let view = selected.state.authority();
                view.lane(id)
                    .and_then(|lane| view.receipt(lane.active_capture_receipt_revision_id))
                    .cloned()
                    .ok_or(Error::Store)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let occurred_at_us = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|duration| i64::try_from(duration.as_micros()).ok())
            .ok_or(Error::Store)?;
        let context = crate::work::WorkCommandContext {
            command_id: evertrace_domain::ids::CommandId::new_v7(),
            occurred_at_us,
            effective_config_hash: runtime.effective_config_hash,
            algorithm_revision: "incremental-segmentation-v1",
        };
        let needs_checkpoint = step.candidate_watermark().is_some_and(|watermark| {
            !selected.candidate_checkpointed
                || episode
                    .boundary_candidate
                    .as_ref()
                    .is_none_or(|candidate| candidate.candidate_watermark != watermark)
        });
        let command = if needs_checkpoint {
            let attempts = episode
                .attempt_ids
                .iter()
                .map(|id| {
                    selected
                        .state
                        .authority()
                        .attempt(*id)
                        .cloned()
                        .ok_or(Error::Store)
                })
                .collect::<Result<Vec<_>, _>>()?;
            crate::work::episode::save_candidate_checkpoint(
                context,
                episode,
                &step,
                &receipts,
                &attempts,
                selected.snapshot.as_ref(),
            )
        } else {
            crate::work::episode::save_segmentation_update(context, episode, &step, &receipts)
        }
        .map_err(|_| Error::Store)?;
        if needs_checkpoint
            && readable_context(writer, current, &selected, runtime)
                .await?
                .is_none()
        {
            continue;
        }
        match writer
            .commit_if_frontier(command, occurred_at_us, current.frontier())
            .await
        {
            Ok(_) => {
                // The controller is request-local: the next activity restores the committed canonical state.
                progress.completed = 1;
                progress.retryable = true;
                return Ok(progress);
            }
            Err(crate::WriterActorError::StaleFrontier) => {
                *after = previous;
                progress.retryable = true;
                return Ok(progress);
            }
            Err(_) => return Err(Error::Writer),
        }
    }
    progress.retryable = true;
    Ok(progress)
}
