use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::{Duration, Instant},
};

use evertrace_capture::{ConfinedFileIdentity, ConfinedRoot};
use evertrace_codex::{
    CodexCapabilities, SessionCatalogRootKind, policy::RepositoryTrustState,
    session_import::SessionGit, source_time::source_timestamp_us,
};
use evertrace_domain::{
    evidence::{SourceObservation, SourceReceipt},
    ids::{RequestId, SourceObservationId, WorkEpisodeId},
    query::METADATA_READ_LIMIT,
    repository::RepositoryInstance,
    semantic::SemanticSourceTarget,
    work::WorkEpisode,
};
use evertrace_store::{
    JobStatus, JobTerminalAudit, JobTerminalOutcome, JobTerminalReason, JournalPayload,
    MetadataState, ObjectDeletionCandidateAdmissionView, ObjectRow, SessionAccessDecision,
    SessionBodyState, SessionImportContext, SessionImportCurrent, SessionImportEventKind,
    SourceKind, WorkspaceResolutionKind,
    projections::{CurrentFacts, ObservationRepositoryScopes},
    repository::RepositoryCurrentView,
};
use tokio::sync::Mutex;

use crate::WriterHandle;

use super::{
    AGY_SOURCE_FORMAT, MAX_RECORD_BYTES, PI_SOURCE_FORMAT, SessionImportServiceError,
    admin::{command, metadata_events},
    format::{
        NormalizedSessionHeader, qualified_roots_for_kind, read_normalized_session_header,
        session_root_kind_for_format, session_source_fingerprint,
    },
    map_writer, now_us,
    tail_probe::{ClosedFenceScanCache, NewlineProbeTarget, NewlineScan, advance_newline_probe},
    workspace::{
        RepositoryDiscoveryContext, apply_native_workspace_resolution, discover_source_repository,
        prospective_origin_matches_current_instance, repository_candidate_at,
        repository_trust_path, resolve_workspace, resolve_worktree_by_path,
        retain_read_restrictions, workspace_location, workspace_registered,
    },
};

pub(crate) fn source_read_allowed(
    report: &CodexCapabilities,
    context: &SessionImportContext,
    deadline: Instant,
) -> bool {
    let Ok(location) = workspace_location(&context.current.metadata, deadline) else {
        return false;
    };
    source_read_allowed_with_location(report, context, location.as_ref(), None, deadline)
}

fn source_read_allowed_with_location(
    report: &CodexCapabilities,
    context: &SessionImportContext,
    location: Option<&crate::repository::WorkspaceGitLocation>,
    policy: Option<&evertrace_domain::config::SessionImportConfig>,
    deadline: Instant,
) -> bool {
    let authority =
        crate::repository::RepositoryReadAuthority::observed(Some(report)).with_policy(policy);
    source_read_decision_with_location(&authority, context, location, deadline).0
}

fn source_read_decision(
    authority: &crate::repository::RepositoryReadAuthority<'_>,
    context: &SessionImportContext,
    deadline: Instant,
) -> (bool, Vec<RepositoryInstance>) {
    let Ok(location) = workspace_location(&context.current.metadata, deadline) else {
        return (false, Vec::new());
    };
    source_read_decision_with_location(authority, context, location.as_ref(), deadline)
}

fn source_read_decision_with_location(
    authority: &crate::repository::RepositoryReadAuthority<'_>,
    context: &SessionImportContext,
    location: Option<&crate::repository::WorkspaceGitLocation>,
    deadline: Instant,
) -> (bool, Vec<RepositoryInstance>) {
    let current = &context.current;
    let restrictions = current
        .metadata
        .read_restrictions()
        .collect::<BTreeSet<_>>();
    let owner = location.and_then(|location| {
        let mut matches = context.read_repositories.iter().filter(|repository| {
            workspace_registered(location, repository, context.read_worktrees.iter())
        });
        let owner = matches.next()?;
        matches.next().is_none().then_some(owner.repository_id)
    });
    let mut allowed = !(location.is_some() && owner.is_none())
        && !context.repository_purged
        && current.access_decision != Some(SessionAccessDecision::Revoked)
        && authority.allows_workspace_path(current.metadata.workspace_hint.as_deref());
    let mut revoked = Vec::new();
    for repository in context.read_repositories.iter().filter(|repository| {
        restrictions.contains(&repository.repository_id)
            || repository_candidate_at(&current.metadata, repository, location)
            || (location.is_none()
                && context.read_worktrees.iter().any(|worktree| {
                    worktree.repository_instance_id == repository.repository_id
                        && worktree
                            .path_history
                            .iter()
                            .any(|path| current.metadata.workspace_matches_path(&path.path))
                }))
    }) {
        let trust_path = repository_trust_path(
            &current.metadata,
            repository,
            location,
            context.read_worktrees.iter(),
        );
        let trust = authority.trust(Some(trust_path), deadline).state;
        if trust == RepositoryTrustState::Untrusted
            && !context.repository_purged
            && !repository
                .capability_state
                .as_ref()
                .is_some_and(|state| state.trust_revoked)
        {
            revoked.push(repository.clone());
        }
        if !restrictions.contains(&repository.repository_id)
            || !crate::repository::repository_read_gate(repository, context.repository_purged)
            || trust != RepositoryTrustState::Trusted
        {
            allowed = false;
        }
    }
    (allowed && Instant::now() < deadline, revoked)
}

#[cfg(test)]
pub(super) fn source_ingest_read_allowed(
    report: &CodexCapabilities,
    context: &SessionImportContext,
    deadline: Instant,
) -> bool {
    source_ingest_read_allowed_with_header(report, context, None, None, deadline)
}

pub(crate) fn source_ingest_read_allowed_with_header(
    report: &CodexCapabilities,
    context: &SessionImportContext,
    header: Option<&NormalizedSessionHeader>,
    policy: Option<&evertrace_domain::config::SessionImportConfig>,
    deadline: Instant,
) -> bool {
    source_ingest_read_allowed_inner(report, context, header, policy, false, deadline)
}

pub(crate) fn source_closed_handoff_allowed_with_header(
    report: &CodexCapabilities,
    context: &SessionImportContext,
    header: Option<&NormalizedSessionHeader>,
    policy: Option<&evertrace_domain::config::SessionImportConfig>,
    deadline: Instant,
) -> bool {
    source_ingest_read_allowed_inner(report, context, header, policy, true, deadline)
}

fn source_ingest_read_allowed_inner(
    report: &CodexCapabilities,
    context: &SessionImportContext,
    header: Option<&NormalizedSessionHeader>,
    policy: Option<&evertrace_domain::config::SessionImportConfig>,
    allow_closed_handoff: bool,
    deadline: Instant,
) -> bool {
    let current = &context.current;
    if current.metadata.repository_read_restrictions.is_none()
        || current.metadata.metadata_state != MetadataState::Indexed
        || (current.metadata.source_format == AGY_SOURCE_FORMAT
            && current.metadata.workspace_resolution_kind != WorkspaceResolutionKind::Repository
            && current.metadata.workspace_hint.is_none())
        || (current.metadata.workspace_resolution_kind != WorkspaceResolutionKind::Repository
            && current.access_decision != Some(SessionAccessDecision::Approved)
            && !current
                .metadata
                .prospective_origin
                .as_ref()
                .is_some_and(|origin| {
                    (allow_closed_handoff || !origin.closed) && origin.record_start.is_some()
                }))
    {
        return false;
    }
    let Ok(location) = workspace_location(&current.metadata, deadline) else {
        return false;
    };
    if !source_read_allowed_with_location(report, context, location.as_ref(), policy, deadline) {
        return false;
    }
    if let Some(origin) = current
        .metadata
        .prospective_origin
        .as_ref()
        .filter(|origin| !origin.closed)
    {
        if origin.snapshot_ref.is_some() {
            let Some(location) = location.as_ref() else {
                return false;
            };
            if prospective_origin_matches_current_instance(
                &current.metadata,
                location,
                |id| {
                    context
                        .read_repositories
                        .iter()
                        .find(|value| &value.repository_id == id)
                },
                |id| {
                    context
                        .read_worktrees
                        .iter()
                        .find(|value| &value.worktree_instance_id == id)
                },
                |id| {
                    context
                        .read_snapshots
                        .iter()
                        .find(|value| &value.worktree_snapshot_id == id)
                },
                context.read_worktrees.iter(),
            ) != Some(true)
            {
                return false;
            }
        } else if current.metadata.workspace_resolution_kind
            != WorkspaceResolutionKind::NonRepository
        {
            return false;
        }
    }
    let check_header = |hdr: &NormalizedSessionHeader| {
        !matches!(hdr.git, SessionGit::Object(_)) || !context.read_repositories.is_empty()
    };
    match header {
        Some(hdr) => check_header(hdr),
        None => {
            source_header_current(report, current, deadline).is_some_and(|hdr| check_header(&hdr))
        }
    }
}

pub(crate) fn source_header_current_in_root(
    root_kind: SessionCatalogRootKind,
    root: &ConfinedRoot,
    current: &SessionImportCurrent,
    identity: ConfinedFileIdentity,
    deadline: Instant,
) -> Option<NormalizedSessionHeader> {
    let relative = Path::new(&current.metadata.source_path);
    let mut remaining = MAX_RECORD_BYTES;
    let header = read_normalized_session_header(
        root_kind,
        root,
        relative,
        identity,
        &mut remaining,
        deadline,
    )
    .ok()?;
    (header.id == current.session_id && Instant::now() < deadline).then_some(header)
}

fn open_matching_session_source(
    report: &CodexCapabilities,
    current: &SessionImportCurrent,
    deadline: Instant,
) -> Option<(ConfinedRoot, ConfinedFileIdentity, NormalizedSessionHeader)> {
    let root_kind = session_root_kind_for_format(&current.metadata.source_format)?;
    let relative = Path::new(&current.metadata.source_path);
    let mut matched = None;
    for qualified in qualified_roots_for_kind(report, root_kind) {
        let Ok(root) = ConfinedRoot::open_external_source(qualified.path()) else {
            continue;
        };
        let Ok(Some(identity)) = root.probe_regular_file(relative, deadline) else {
            continue;
        };
        if session_source_fingerprint(identity).to_string() != current.metadata.source_fingerprint {
            continue;
        }
        let Some(header) =
            source_header_current_in_root(root_kind, &root, current, identity, deadline)
        else {
            continue;
        };
        if matched.is_some() {
            return None;
        }
        matched = Some((root, identity, header));
    }
    matched
}

pub(super) fn source_header_current(
    report: &CodexCapabilities,
    current: &SessionImportCurrent,
    deadline: Instant,
) -> Option<NormalizedSessionHeader> {
    open_matching_session_source(report, current, deadline).map(|(_, _, header)| header)
}

async fn clear_closed_fence_scan(
    fence_scans: Option<&Mutex<ClosedFenceScanCache>>,
    source_key: &str,
) {
    if let Some(cache) = fence_scans {
        cache.lock().await.remove(source_key);
    }
}

pub(crate) async fn preflight_import_context_with_fence_scans(
    writer: &WriterHandle,
    report: &CodexCapabilities,
    context: &SessionImportContext,
    config_hash: [u8; 32],
    fence_scans: Option<&Mutex<ClosedFenceScanCache>>,
) -> Result<bool, SessionImportServiceError> {
    let prepare_started = Instant::now();
    let allowance = Duration::from_millis(250);
    let location = workspace_location(&context.current.metadata, prepare_started + allowance)
        .map_err(|_| SessionImportServiceError::Unavailable)?;
    let needs_discovery = location.as_ref().is_some_and(|location| {
        !context.read_repositories.iter().any(|repository| {
            workspace_registered(location, repository, context.read_worktrees.iter())
        })
    });
    let preparation_time = prepare_started.elapsed();
    let located_context = if needs_discovery {
        let location = location
            .as_ref()
            .ok_or(SessionImportServiceError::Unavailable)?;
        let fresh = writer
            .session_import_context_with_repository(
                &context.current.source_key(),
                location.common_dir_filesystem,
                location
                    .common_dir
                    .to_str()
                    .ok_or(SessionImportServiceError::Unavailable)?,
            )
            .await
            .map_err(map_writer)?
            .ok_or(SessionImportServiceError::Unavailable)?;
        if fresh.current != context.current || fresh.job != context.job {
            return Ok(true);
        }
        Some(fresh)
    } else {
        None
    };
    let context = located_context.as_ref().unwrap_or(context);
    let current = &context.current;
    let source_key = current.source_key();
    let (_, revoked) = source_read_decision_with_location(
        &crate::repository::RepositoryReadAuthority::observed(Some(report)),
        context,
        location.as_ref(),
        Instant::now() + allowance.saturating_sub(preparation_time),
    );
    if crate::repository::record_trust_revocations(writer, revoked, config_hash)
        .await
        .map_err(map_writer)?
    {
        return Ok(true);
    }
    if context.repository_purged || current.access_decision == Some(SessionAccessDecision::Revoked)
    {
        clear_closed_fence_scan(fence_scans, &source_key).await;
        return Ok(false);
    }
    let mut repositories = RepositoryCurrentView {
        frontier: context.frontier,
        repositories: context
            .read_repositories
            .iter()
            .cloned()
            .map(|value| (value.repository_id, value))
            .collect(),
        worktrees: context
            .read_worktrees
            .iter()
            .cloned()
            .map(|value| (value.worktree_instance_id, value))
            .collect(),
        snapshots: context
            .read_snapshots
            .iter()
            .cloned()
            .map(|value| (value.worktree_snapshot_id, value))
            .collect(),
        ..RepositoryCurrentView::default()
    };
    let deadline = Instant::now() + allowance.saturating_sub(preparation_time);
    let mut metadata = current.metadata.clone();
    retain_read_restrictions(
        &mut metadata,
        Some(&current.metadata),
        &repositories,
        location.as_ref(),
    )?;
    let has_historical_permission = (current.metadata.workspace_resolution_kind
        == WorkspaceResolutionKind::Repository
        || current.access_decision == Some(SessionAccessDecision::Approved))
        && source_read_allowed_with_location(report, context, location.as_ref(), None, deadline);
    let resolve_closed_fence = has_historical_permission
        && metadata
            .prospective_origin
            .as_ref()
            .is_some_and(|origin| origin.closed && origin.record_start.is_none());
    if !resolve_closed_fence {
        clear_closed_fence_scan(fence_scans, &source_key).await;
    }
    let origin_discontinued = metadata
        .prospective_origin
        .as_ref()
        .is_some_and(|origin| !origin.closed)
        && location.as_ref().is_some_and(|location| {
            prospective_origin_matches_current_instance(
                &metadata,
                location,
                |id| repositories.repositories.get(id),
                |id| repositories.worktrees.get(id),
                |id| repositories.snapshots.get(id),
                repositories.worktrees.values(),
            ) == Some(false)
        });
    if !needs_discovery
        && metadata == current.metadata
        && !resolve_closed_fence
        && !origin_discontinued
    {
        return Ok(false);
    }
    let (source_root, identity, header) = open_matching_session_source(report, current, deadline)
        .ok_or(SessionImportServiceError::Unavailable)?;
    if resolve_closed_fence {
        let relative = Path::new(&current.metadata.source_path);
        let origin = metadata
            .prospective_origin
            .as_mut()
            .ok_or(SessionImportServiceError::Unavailable)?;
        let target = NewlineProbeTarget {
            root: &source_root,
            relative: current.metadata.source_path.as_str(),
            source_format: &current.metadata.source_format,
            source_instance_id: current.source_instance_id.as_deref(),
            source_revision: &current.metadata.source_revision,
            identity,
            start: origin.observed_end,
            deadline,
        };
        let scan = match fence_scans {
            Some(cache) => {
                let mut guard = cache.lock().await;
                advance_newline_probe(Some(&mut guard.inner), source_key.clone(), true, &target)?
            }
            None => advance_newline_probe(None, source_key.clone(), true, &target)?,
        };
        match scan {
            NewlineScan::Found { newline_end } => {
                source_root
                    .revalidate_file(relative, identity)
                    .map_err(|_| SessionImportServiceError::Unavailable)?;
                origin.record_start = Some(newline_end);
            }
            NewlineScan::Pending { .. } => return Ok(false),
        }
    }
    let occurred = now_us().map_err(|_| SessionImportServiceError::Corrupt)?;
    let mut payloads = Vec::new();
    discover_source_repository(
        &metadata,
        &current.source_instance(),
        RepositoryDiscoveryContext {
            current: &mut repositories,
            incomplete_history: &context.incomplete_repository_history,
            occurred_at_us: occurred,
            deadline,
            payloads: &mut payloads,
            location: location.as_ref(),
            source_reference: None,
            source_observation: None,
        },
    )?;
    if let Some(location) = location.as_ref()
        && prospective_origin_matches_current_instance(
            &metadata,
            location,
            |id| repositories.repositories.get(id),
            |id| repositories.worktrees.get(id),
            |id| repositories.snapshots.get(id),
            repositories.worktrees.values(),
        ) == Some(false)
        && let Some(origin) = metadata.prospective_origin.as_mut()
    {
        origin.closed = true;
    }
    if current.metadata.repository_read_restrictions.is_none() {
        metadata.started_at_us = source_timestamp_us(&header.timestamp);
        let source = current.source_instance();
        let (kind, repository, worktree) = if matches!(
            current.metadata.source_format.as_str(),
            PI_SOURCE_FORMAT | AGY_SOURCE_FORMAT
        ) {
            resolve_worktree_by_path(metadata.workspace_hint.as_deref(), &repositories)
        } else {
            resolve_workspace(
                metadata.workspace_hint.as_deref(),
                &header.git,
                metadata.started_at_us.map(|at| (source.as_str(), at)),
                &repositories,
            )
            .map_err(|_| SessionImportServiceError::Unavailable)?
        };
        metadata.workspace_resolution_kind = kind;
        metadata.resolved_repository_instance_id = repository;
        metadata.resolved_worktree_instance_id = worktree;
    } else {
        apply_native_workspace_resolution(&mut metadata, &repositories);
    }
    retain_read_restrictions(
        &mut metadata,
        Some(&current.metadata),
        &repositories,
        location.as_ref(),
    )?;
    let closed_partial_route = current.body_state == SessionBodyState::Partial
        && metadata
            .prospective_origin
            .as_ref()
            .is_some_and(|origin| origin.closed)
        && metadata.workspace_resolution_kind != WorkspaceResolutionKind::Repository
        && current.access_decision != Some(SessionAccessDecision::Approved);
    if metadata != current.metadata {
        metadata_events(
            Some(current),
            current.session_id.clone(),
            current.source_instance_id.clone(),
            metadata,
            occurred,
            &mut payloads,
        )?;
    }
    if payloads.is_empty() {
        return Ok(false);
    }
    let blocked_scope = payloads.iter().any(|payload| {
        matches!(
            payload,
            JournalPayload::SessionImportEventRecorded(event)
                if matches!(
                    event.event,
                    SessionImportEventKind::BodyStateAdvanced {
                        body_state: SessionBodyState::BlockedScopeUnresolved,
                        ..
                    }
                )
        )
    });
    if (closed_partial_route || blocked_scope)
        && let Some(mut job) = context.job.clone()
    {
        job.state = JobStatus::Failed;
        job.lease_until_us = None;
        job.terminal = Some(Box::new(JobTerminalAudit {
            outcome: JobTerminalOutcome::Failed,
            reason: JobTerminalReason::SourceUnavailable,
            result_ref: Some(format!("session_import:{}", current.source_key())),
        }));
        payloads.push(JournalPayload::JobState(job));
    }
    let command = command(
        RequestId::new_v7(),
        "session_import_preflight",
        occurred,
        config_hash,
        SourceKind::System,
        payloads,
    )?;
    writer
        .commit_if_frontier(command, occurred, context.frontier)
        .await
        .map_err(map_writer)?;
    Ok(true)
}

pub(crate) fn source_summary_receipts(
    current: &CurrentFacts,
    source: &SemanticSourceTarget,
    after_sequence: u64,
    through_sequence: u64,
    refs: &[String],
) -> Result<Vec<SourceReceipt>, SessionImportServiceError> {
    if refs.is_empty()
        || refs.len() > 64
        || !refs.windows(2).all(|pair| pair[0] < pair[1])
        || !evertrace_store::is_session_import_source(source.source_instance_id.as_str())
    {
        return Err(SessionImportServiceError::Corrupt);
    }
    let mut observations = BTreeMap::new();
    let mut receipts = Vec::with_capacity(refs.len());
    for reference in refs {
        let observation_id = reference
            .parse::<SourceObservationId>()
            .map_err(|_| SessionImportServiceError::Corrupt)?;
        let (observation, _) = current
            .source_observation(observation_id)
            .ok_or(SessionImportServiceError::Corrupt)?;
        let receipt_id = observation.source_receipt_ref;
        observations.insert(
            receipt_id.to_string(),
            Box::new(observation.as_ref().clone()),
        );
        let (receipt, _) = current
            .source_receipt(receipt_id)
            .ok_or(SessionImportServiceError::Corrupt)?;
        receipts.push(receipt.as_ref().clone());
    }
    let suppressed = ObjectDeletionCandidateAdmissionView::for_source_refs_current(current, refs)
        .and_then(|view| view.source_refs_suppressed(refs))
        .map_err(|_| SessionImportServiceError::Corrupt)?;
    validate_source_summary_receipts(
        source,
        after_sequence,
        through_sequence,
        refs,
        observations,
        receipts,
        suppressed,
    )
}

fn source_summary_receipts_rows(
    rows: &[ObjectRow],
    source: &SemanticSourceTarget,
    after_sequence: u64,
    through_sequence: u64,
    refs: &[String],
) -> Result<Vec<SourceReceipt>, SessionImportServiceError> {
    if refs.is_empty()
        || refs.len() > 64
        || !refs.windows(2).all(|pair| pair[0] < pair[1])
        || !evertrace_store::is_session_import_source(source.source_instance_id.as_str())
    {
        return Err(SessionImportServiceError::Corrupt);
    }
    let mut observations = BTreeMap::new();
    for row in rows.iter().filter(|row| {
        row.object_kind.as_deref() == Some("source_observation")
            && row
                .object_id
                .as_ref()
                .is_some_and(|id| refs.binary_search(id).is_ok())
    }) {
        let JournalPayload::SourceObservationRecorded(observation) = serde_json::from_str(
            row.payload_json
                .as_deref()
                .ok_or(SessionImportServiceError::Corrupt)?,
        )
        .map_err(|_| SessionImportServiceError::Corrupt)?
        else {
            return Err(SessionImportServiceError::Corrupt);
        };
        observations.insert(observation.source_receipt_ref.to_string(), observation);
    }
    let mut receipts = Vec::new();
    for row in rows.iter().filter(|row| {
        row.object_kind.as_deref() == Some("source_receipt")
            && row
                .object_id
                .as_ref()
                .is_some_and(|id| observations.contains_key(id))
    }) {
        let JournalPayload::SourceReceiptRecorded(receipt) = serde_json::from_str(
            row.payload_json
                .as_deref()
                .ok_or(SessionImportServiceError::Corrupt)?,
        )
        .map_err(|_| SessionImportServiceError::Corrupt)?
        else {
            return Err(SessionImportServiceError::Corrupt);
        };
        receipts.push(*receipt);
    }
    let suppressed = ObjectDeletionCandidateAdmissionView::for_source_refs_rows(rows, refs)
        .and_then(|view| view.source_refs_suppressed(refs))
        .map_err(|_| SessionImportServiceError::Corrupt)?;
    validate_source_summary_receipts(
        source,
        after_sequence,
        through_sequence,
        refs,
        observations,
        receipts,
        suppressed,
    )
}

pub(crate) fn validate_source_summary_receipts(
    source: &SemanticSourceTarget,
    after_sequence: u64,
    through_sequence: u64,
    refs: &[String],
    observations: BTreeMap<String, Box<SourceObservation>>,
    mut receipts: Vec<SourceReceipt>,
    suppressed: bool,
) -> Result<Vec<SourceReceipt>, SessionImportServiceError> {
    if refs.is_empty()
        || refs.len() > 64
        || !refs.windows(2).all(|pair| pair[0] < pair[1])
        || !evertrace_store::is_session_import_source(source.source_instance_id.as_str())
    {
        return Err(SessionImportServiceError::Corrupt);
    }
    for receipt in &receipts {
        let observation = observations
            .get(&receipt.source_receipt_id.to_string())
            .ok_or(SessionImportServiceError::Corrupt)?;
        if refs
            .binary_search(&observation.source_observation_id.to_string())
            .is_err()
            || !source.contains_message(receipt, observation, after_sequence, through_sequence)
        {
            return Err(SessionImportServiceError::Corrupt);
        }
    }
    receipts.sort_by_key(|receipt| receipt.source_sequence);
    if receipts.len() != refs.len()
        || receipts.last().map(|receipt| receipt.source_sequence) != Some(through_sequence)
        || !receipts
            .windows(2)
            .all(|pair| pair[0].source_sequence < pair[1].source_sequence)
    {
        return Err(SessionImportServiceError::Corrupt);
    }
    if suppressed {
        return Err(SessionImportServiceError::Unavailable);
    }
    Ok(receipts)
}

pub(crate) async fn blocked_source_observations(
    writer: &WriterHandle,
    report: Option<&CodexCapabilities>,
    current: &CurrentFacts,
    refs: &[String],
    config_hash: [u8; 32],
) -> Result<BTreeSet<String>, SessionImportServiceError> {
    let (blocked, revoked) = source_observations_read_assessment(
        writer,
        &crate::repository::RepositoryReadAuthority::retained(report),
        current,
        refs,
    )
    .await?;
    crate::repository::record_trust_revocations(writer, revoked, config_hash)
        .await
        .map_err(map_writer)?;
    Ok(blocked)
}

pub(crate) async fn source_observations_read_assessment(
    writer: &WriterHandle,
    authority: &crate::repository::RepositoryReadAuthority<'_>,
    current: &CurrentFacts,
    refs: &[String],
) -> Result<(BTreeSet<String>, Vec<RepositoryInstance>), SessionImportServiceError> {
    if refs.len() > 64 || !refs.windows(2).all(|pair| pair[0] < pair[1]) {
        return Err(SessionImportServiceError::Unavailable);
    }
    let mut sources = BTreeMap::new();
    for reference in refs {
        let id = reference
            .parse::<SourceObservationId>()
            .map_err(|_| SessionImportServiceError::Corrupt)?;
        let (observation, _) = current
            .source_observation(id)
            .ok_or(SessionImportServiceError::Corrupt)?;
        sources.insert(
            reference.clone(),
            observation.source_instance_id.as_str().to_owned(),
        );
    }
    source_instance_read_assessment(writer, authority, sources, None).await
}

pub(crate) async fn blocked_source_rows_from_rows_before(
    writer: &WriterHandle,
    report: Option<&CodexCapabilities>,
    all_rows: &[ObjectRow],
    rows: &[&ObjectRow],
    config_hash: [u8; 32],
    lookup: Option<&BTreeMap<&str, &ObjectRow>>,
    deadline: Option<Instant>,
) -> Result<BTreeSet<String>, SessionImportServiceError> {
    let (blocked, revoked) = source_rows_read_assessment(
        writer,
        &crate::repository::RepositoryReadAuthority::observed(report),
        all_rows,
        rows,
        lookup,
        deadline,
    )
    .await?;
    crate::repository::record_trust_revocations(writer, revoked, config_hash)
        .await
        .map_err(map_writer)?;
    Ok(blocked)
}

pub(crate) async fn source_rows_read_assessment(
    writer: &WriterHandle,
    authority: &crate::repository::RepositoryReadAuthority<'_>,
    all_rows: &[ObjectRow],
    rows: &[&ObjectRow],
    lookup: Option<&BTreeMap<&str, &ObjectRow>>,
    deadline: Option<Instant>,
) -> Result<(BTreeSet<String>, Vec<RepositoryInstance>), SessionImportServiceError> {
    source_rows_read_assessment_with_episode_auth(
        writer, authority, all_rows, rows, lookup, None, deadline,
    )
    .await
}

pub(crate) async fn source_rows_read_assessment_with_episode_auth(
    writer: &WriterHandle,
    authority: &crate::repository::RepositoryReadAuthority<'_>,
    all_rows: &[ObjectRow],
    rows: &[&ObjectRow],
    lookup: Option<&BTreeMap<&str, &ObjectRow>>,
    episode_obs_auth: Option<&BTreeMap<String, evertrace_store::EpisodeObsAuth>>,
    deadline: Option<Instant>,
) -> Result<(BTreeSet<String>, Vec<RepositoryInstance>), SessionImportServiceError> {
    let mut row_sources: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut surface_observations: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut derived_observations: BTreeMap<String, Vec<(SourceObservationId, bool)>> =
        BTreeMap::new();
    let mut episode_digests: Vec<(String, WorkEpisodeId, Vec<String>)> = Vec::new();
    let mut physical_sources: BTreeMap<String, Vec<SourceObservationId>> = BTreeMap::new();
    let mut blocked = BTreeSet::new();
    for row in rows {
        if !matches!(
            row.object_kind.as_deref(),
            Some(
                "source_receipt"
                    | "source_observation"
                    | "evidence_surface"
                    | "semantic_digest"
                    | "work_episode"
            )
        ) {
            continue;
        }
        let payload: JournalPayload = serde_json::from_str(
            row.payload_json
                .as_deref()
                .ok_or(SessionImportServiceError::Corrupt)?,
        )
        .map_err(|_| SessionImportServiceError::Corrupt)?;
        match payload {
            JournalPayload::SemanticDigestRecorded(digest) => {
                digest
                    .validate()
                    .map_err(|_| SessionImportServiceError::Corrupt)?;
                if let Some(source) = &digest.source_target {
                    if source_summary_receipts_rows(
                        all_rows,
                        source,
                        digest.from_watermark,
                        digest.to_watermark,
                        &digest.selected_direct_refs,
                    )
                    .is_err()
                    {
                        blocked.insert(row.row_id.clone());
                        continue;
                    }
                    row_sources
                        .entry(row.row_id.clone())
                        .or_default()
                        .insert(source.source_instance_id.as_str().to_owned());
                } else if let Some(episode_id) = digest.episode_id {
                    episode_digests.push((
                        row.row_id.clone(),
                        episode_id,
                        digest.selected_direct_refs.clone(),
                    ));
                }
            }
            JournalPayload::WorkEpisodeRecorded(episode) => {
                if let Some(auth) = episode_obs_auth.and_then(|map| map.get(&row.row_id)) {
                    if auth.missing_any {
                        blocked.insert(row.row_id.clone());
                    } else if !auth.source_instances.is_empty() {
                        row_sources
                            .entry(row.row_id.clone())
                            .or_default()
                            .extend(auth.source_instances.iter().cloned());
                    }
                } else if !episode.source_observation_refs.is_empty() {
                    let entry = derived_observations.entry(row.row_id.clone()).or_default();
                    let phys = physical_sources.entry(row.row_id.clone()).or_default();
                    for obs_id in episode.source_observation_refs {
                        entry.push((obs_id, true));
                        phys.push(obs_id);
                    }
                }
            }
            JournalPayload::SourceReceiptRecorded(receipt) => {
                physical_sources
                    .entry(row.row_id.clone())
                    .or_default()
                    .push(receipt.source_observation_id);
                row_sources
                    .entry(row.row_id.clone())
                    .or_default()
                    .insert(receipt.source_instance_id.as_str().to_owned());
            }
            JournalPayload::SourceObservationRecorded(observation) => {
                physical_sources
                    .entry(row.row_id.clone())
                    .or_default()
                    .push(observation.source_observation_id);
                row_sources
                    .entry(row.row_id.clone())
                    .or_default()
                    .insert(observation.source_instance_id.as_str().to_owned());
            }
            JournalPayload::EvidenceSurfaceRecorded(surface) => {
                physical_sources
                    .entry(row.row_id.clone())
                    .or_default()
                    .push(surface.source_observation_revision_ref);
                surface_observations
                    .entry(format!(
                        "object:evidence:source_observation:{}",
                        surface.source_observation_revision_ref
                    ))
                    .or_default()
                    .push(row.row_id.clone());
            }
            _ => return Err(SessionImportServiceError::Corrupt),
        }
    }
    if !episode_digests.is_empty() {
        let ep_id_strings = episode_digests
            .iter()
            .map(|(_, ep_id, _)| ep_id.to_string())
            .collect::<BTreeSet<_>>();
        let mut episode_by_id: BTreeMap<WorkEpisodeId, WorkEpisode> = BTreeMap::new();
        for row in all_rows.iter().filter(|row| {
            row.object_kind.as_deref() == Some("work_episode")
                && row
                    .object_id
                    .as_deref()
                    .is_some_and(|id| ep_id_strings.contains(id))
        }) {
            let JournalPayload::WorkEpisodeRecorded(episode) = serde_json::from_str(
                row.payload_json
                    .as_deref()
                    .ok_or(SessionImportServiceError::Corrupt)?,
            )
            .map_err(|_| SessionImportServiceError::Corrupt)?
            else {
                return Err(SessionImportServiceError::Corrupt);
            };
            match episode_by_id.get(&episode.episode_id) {
                Some(existing) if existing.revision_generation > episode.revision_generation => {}
                _ => {
                    episode_by_id.insert(episode.episode_id, *episode);
                }
            }
        }
        for (row_id, ep_id, direct_refs) in episode_digests {
            let mut ep_obs = BTreeSet::new();
            let mut is_session_episode = false;
            let mut resolved_via_auth = false;
            if let Some(episode) = episode_by_id.get(&ep_id)
                && !episode.source_observation_refs.is_empty()
            {
                is_session_episode = true;
                ep_obs.extend(episode.source_observation_refs.iter().copied());
                let ep_row_id = format!("object:work:work_episode:{}", episode.revision_id);
                if let Some(auth) = episode_obs_auth.and_then(|map| map.get(&ep_row_id)) {
                    resolved_via_auth = true;
                    if auth.missing_any {
                        blocked.insert(row_id.clone());
                        continue;
                    }
                    if !auth.source_instances.is_empty() {
                        row_sources
                            .entry(row_id.clone())
                            .or_default()
                            .extend(auth.source_instances.iter().cloned());
                    }
                }
            }
            let entry = derived_observations.entry(row_id.clone()).or_default();
            if is_session_episode && !resolved_via_auth {
                let phys = physical_sources.entry(row_id.clone()).or_default();
                for obs_id in &ep_obs {
                    entry.push((*obs_id, true));
                    phys.push(*obs_id);
                }
            }
            for reference in &direct_refs {
                if let Ok(obs_id) = reference.parse::<SourceObservationId>()
                    && !ep_obs.contains(&obs_id)
                {
                    entry.push((obs_id, is_session_episode));
                    if is_session_episode {
                        physical_sources
                            .entry(row_id.clone())
                            .or_default()
                            .push(obs_id);
                    }
                }
            }
        }
    }
    let mut needed_obs_row_ids: BTreeSet<String> = surface_observations.keys().cloned().collect();
    for obs_list in derived_observations.values() {
        for (obs_id, _) in obs_list {
            needed_obs_row_ids.insert(format!("object:evidence:source_observation:{obs_id}"));
        }
    }
    let obs_rows: BTreeMap<&str, &ObjectRow> = if needed_obs_row_ids.is_empty() {
        BTreeMap::new()
    } else {
        match lookup {
            Some(lookup) => needed_obs_row_ids
                .iter()
                .filter_map(|id| {
                    lookup
                        .get(id.as_str())
                        .map(|row| (row.row_id.as_str(), *row))
                })
                .collect(),
            None => all_rows
                .iter()
                .filter(|row| needed_obs_row_ids.contains(&row.row_id))
                .map(|row| (row.row_id.as_str(), row))
                .collect(),
        }
    };
    let mut obs_instances: BTreeMap<String, String> = BTreeMap::new();
    for (row_id, row) in obs_rows {
        let JournalPayload::SourceObservationRecorded(observation) = serde_json::from_str(
            row.payload_json
                .as_deref()
                .ok_or(SessionImportServiceError::Corrupt)?,
        )
        .map_err(|_| SessionImportServiceError::Corrupt)?
        else {
            return Err(SessionImportServiceError::Corrupt);
        };
        obs_instances.insert(
            row_id.to_owned(),
            observation.source_instance_id.as_str().to_owned(),
        );
    }
    for (obs_row_id, targets) in &surface_observations {
        let Some(instance_id) = obs_instances.get(obs_row_id) else {
            return Err(SessionImportServiceError::Corrupt);
        };
        for target in targets {
            row_sources
                .entry(target.clone())
                .or_default()
                .insert(instance_id.clone());
        }
    }
    let has_deletion_rows = all_rows.iter().any(|row| {
        row.object_kind.as_deref() == Some(evertrace_store::purge::OBJECT_DELETION_LEDGER_KIND)
    });
    for (row_id, obs_list) in derived_observations {
        let mut session_obs_refs = BTreeSet::new();
        for (obs_id, require_present) in obs_list {
            let obs_row_id = format!("object:evidence:source_observation:{obs_id}");
            match obs_instances.get(&obs_row_id) {
                Some(instance_id) => {
                    let is_session = evertrace_store::is_session_import_source(instance_id);
                    if is_session || require_present {
                        row_sources
                            .entry(row_id.clone())
                            .or_default()
                            .insert(instance_id.clone());
                        if is_session {
                            physical_sources
                                .entry(row_id.clone())
                                .or_default()
                                .push(obs_id);
                        }
                        session_obs_refs.insert(obs_id.to_string());
                    }
                }
                None if require_present => {
                    blocked.insert(row_id.clone());
                    break;
                }
                None => {}
            }
        }
        if has_deletion_rows && !blocked.contains(&row_id) && !session_obs_refs.is_empty() {
            let refs_vec: Vec<String> = session_obs_refs.into_iter().collect();
            for chunk in refs_vec.chunks(64) {
                let suppressed =
                    ObjectDeletionCandidateAdmissionView::for_source_refs_rows(all_rows, chunk)
                        .and_then(|view| view.source_refs_suppressed(chunk))
                        .map_err(|_| SessionImportServiceError::Corrupt)?;
                if suppressed {
                    blocked.insert(row_id.clone());
                    break;
                }
            }
        }
    }
    let mut sources = BTreeMap::new();
    let mut source_row_owners = BTreeMap::new();
    for (row_id, instance_ids) in row_sources {
        for (idx, instance_id) in instance_ids.into_iter().enumerate() {
            let key = if idx == 0 {
                row_id.clone()
            } else {
                let composite = format!("{row_id}#{idx}");
                source_row_owners.insert(composite.clone(), row_id.clone());
                composite
            };
            sources.insert(key, instance_id);
        }
    }
    let deadline =
        deadline.unwrap_or_else(|| Instant::now() + crate::repository::SESSION_ROOT_PROBE_BUDGET);
    let (denied, mut revoked) =
        source_instance_read_assessment(writer, authority, sources, Some(deadline)).await?;
    for denied_key in denied {
        if let Some(owner) = source_row_owners.get(&denied_key) {
            blocked.insert(owner.clone());
        } else {
            blocked.insert(denied_key);
        }
    }
    if !physical_sources.is_empty() && writer.has_operations().await.map_err(map_writer)? {
        let physical = physical_sources
            .values()
            .flatten()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let mut combined_scopes = ObservationRepositoryScopes::new();
        let mut repo_ids = BTreeSet::new();
        for ids in physical.chunks(usize::from(METADATA_READ_LIMIT)) {
            let scopes = writer
                .observation_repository_scopes(ids.iter().copied().collect(), deadline)
                .await
                .map_err(map_writer)?
                .ok_or(SessionImportServiceError::Unavailable)?;
            for (obs_id, repos) in scopes {
                repo_ids.extend(repos.iter().copied());
                combined_scopes.entry(obs_id).or_default().extend(repos);
            }
        }
        if !repo_ids.is_empty() {
            let (denied_repositories, observations) =
                crate::repository::repository_read_assessment(
                    writer, repo_ids, authority, deadline,
                )
                .await
                .map_err(map_writer)?;
            revoked.extend(observations);
            if !denied_repositories.is_empty() {
                blocked.extend(
                    physical_sources
                        .iter()
                        .filter(|(_, obs_ids)| {
                            obs_ids.iter().any(|id| {
                                combined_scopes
                                    .get(id)
                                    .is_some_and(|ids| !ids.is_disjoint(&denied_repositories))
                            })
                        })
                        .map(|(row, _)| row.clone()),
                );
            }
        }
    }
    Ok((blocked, revoked))
}

pub(crate) async fn blocked_source_instances(
    writer: &WriterHandle,
    report: Option<&CodexCapabilities>,
    sources: BTreeMap<String, String>,
    config_hash: [u8; 32],
    deadline: Option<Instant>,
) -> Result<BTreeSet<String>, SessionImportServiceError> {
    let (blocked, revoked) = source_instance_read_assessment(
        writer,
        &crate::repository::RepositoryReadAuthority::observed(report),
        sources,
        deadline,
    )
    .await?;
    crate::repository::record_trust_revocations(writer, revoked, config_hash)
        .await
        .map_err(map_writer)?;
    Ok(blocked)
}

pub(crate) async fn source_instance_read_assessment(
    writer: &WriterHandle,
    authority: &crate::repository::RepositoryReadAuthority<'_>,
    sources: BTreeMap<String, String>,
    deadline: Option<Instant>,
) -> Result<(BTreeSet<String>, Vec<RepositoryInstance>), SessionImportServiceError> {
    let mut contexts = BTreeMap::new();
    for source in sources
        .values()
        .filter(|source| evertrace_store::is_session_import_source(source))
    {
        if contexts.contains_key(source) {
            continue;
        }
        let context = writer
            .session_import_read_access_context(source)
            .await
            .map_err(map_writer)?;
        contexts.insert(source.clone(), context);
    }
    let deadline =
        deadline.unwrap_or_else(|| Instant::now() + crate::repository::SESSION_ROOT_PROBE_BUDGET);
    let mut revoked = Vec::new();
    let permissions = contexts
        .into_iter()
        .map(|(source, context)| {
            let allowed = authority.available()
                && context.as_ref().is_some_and(|context| {
                    if context.current.source_instance() != source {
                        return false;
                    }
                    let (allowed, observations) =
                        source_read_decision(authority, context, deadline);
                    revoked.extend(observations);
                    allowed
                });
            (source, allowed)
        })
        .collect::<BTreeMap<_, _>>();
    let blocked = sources
        .into_iter()
        .filter_map(|(row, source)| (permissions.get(&source) == Some(&false)).then_some(row))
        .collect();
    Ok((blocked, revoked))
}
