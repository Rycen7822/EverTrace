use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::{Duration, Instant},
};

use evertrace_codex::{CodexCapabilities, policy::RepositoryTrustState};
use evertrace_domain::ids::{CommandId, JobId, RequestId};
use evertrace_store::{
    BodyStateReason, DurableJob, EventScope, JobBudget, JobStatus, JobTerminalAudit,
    JobTerminalOutcome, JobTerminalReason, JournalCommand, JournalEventDraft, JournalPayload,
    MetadataState, ObjectRow, SessionAccessDecision, SessionBodyState, SessionImportCurrent,
    SessionImportCurrentView, SessionImportEvent, SessionImportEventKind, SessionMetadata,
    SourceKind, WorkspaceResolutionKind, repository::RepositoryCurrentView,
};
use tokio::sync::RwLock;

use crate::WriterHandle;

use super::{
    AGY_SOURCE_FORMAT, SessionImportAdminAction, SessionImportAdminOutcome,
    SessionImportServiceError, durable_suffix_end, map_writer, valid_session_id,
    workspace::{
        apply_native_workspace_resolution, repository_trust_path, retain_read_restrictions,
        workspace_location,
    },
};

#[derive(Clone)]
pub struct SessionImportAdminService {
    writer: WriterHandle,
    report: Arc<RwLock<Option<CodexCapabilities>>>,
    effective_config_hash: [u8; 32],
    session_import_config: evertrace_domain::config::SessionImportConfig,
}

impl SessionImportAdminService {
    pub fn for_config(&self, config: &evertrace_domain::config::EffectiveConfig) -> Self {
        let mut operation = self.clone();
        operation.effective_config_hash = config.hash();
        operation.session_import_config = config.config().session_import.clone();
        operation
    }

    pub fn new(
        writer: WriterHandle,
        report: Arc<RwLock<Option<CodexCapabilities>>>,
        effective_config_hash: [u8; 32],
    ) -> Self {
        Self {
            writer,
            report,
            effective_config_hash,
            session_import_config: evertrace_domain::config::SessionImportConfig::default(),
        }
    }

    pub async fn handle(
        &self,
        request_id: RequestId,
        session_id: &str,
        action: SessionImportAdminAction,
        occurred_at_us: i64,
    ) -> Result<SessionImportAdminOutcome, SessionImportServiceError> {
        if !valid_session_id(session_id) || occurred_at_us < 0 {
            return Err(SessionImportServiceError::Unavailable);
        }
        let command_id = CommandId::from_uuid(request_id.as_uuid())
            .map_err(|_| SessionImportServiceError::Corrupt)?;
        if let Some(committed) = self
            .writer
            .committed_command(command_id)
            .await
            .map_err(map_writer)?
        {
            let matches = committed.payloads.iter().any(|payload| {
                let JournalPayload::SessionImportEventRecorded(event) = payload else {
                    return false;
                };
                event.session_id == session_id
                    && matches!(
                        (&event.event, action),
                        (
                            SessionImportEventKind::BodyStateAdvanced {
                                body_state: SessionBodyState::Queued,
                                ..
                            },
                            SessionImportAdminAction::QueueImport
                        ) | (
                            SessionImportEventKind::AccessDecision {
                                decision: SessionAccessDecision::Revoked,
                                ..
                            },
                            SessionImportAdminAction::RevokeAccess
                        )
                    )
            });
            return if matches {
                Ok(SessionImportAdminOutcome::NoDelta)
            } else {
                Err(SessionImportServiceError::Corrupt)
            };
        }
        let report = Arc::clone(&self.report).read_owned().await;
        let facts = self
            .writer
            .project_current(true)
            .await
            .map_err(map_writer)?;
        let sessions = SessionImportCurrentView::from_rows(facts.frontier(), facts.other_rows())
            .map_err(|_| SessionImportServiceError::Corrupt)?;
        if !sessions
            .sessions
            .values()
            .any(|current| current.session_id == session_id)
        {
            return Err(SessionImportServiceError::Unavailable);
        }
        let sources = sessions.sessions.values().filter(|current| {
            current.session_id == session_id
                && match action {
                    SessionImportAdminAction::QueueImport => {
                        !matches!(
                            current.body_state,
                            SessionBodyState::Queued
                                | SessionBodyState::Importing
                                | SessionBodyState::Imported
                        ) || manual_agy_requeue_eligible(current)
                    }
                    SessionImportAdminAction::RevokeAccess => {
                        current.access_decision != Some(SessionAccessDecision::Revoked)
                    }
                }
        });
        let repositories = RepositoryCurrentView::from_rows(facts.frontier(), facts.other_rows())
            .map_err(|_| SessionImportServiceError::Corrupt)?;
        let purges = evertrace_store::purge::ScopePurgeCurrentView::from_rows(
            facts.frontier(),
            facts.other_rows(),
        )
        .map_err(|_| SessionImportServiceError::Corrupt)?;
        let mut events = Vec::new();
        let mut unavailable = 0;
        let mut changed = 0;
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut remaining = 0_u32;
        for current in sources {
            if changed == 16 || Instant::now() >= deadline {
                remaining = remaining.saturating_add(1);
                continue;
            }
            let prepared =
                match action {
                    SessionImportAdminAction::QueueImport => {
                        let existing_context = self
                            .writer
                            .session_import_context(&current.source_key())
                            .await
                            .map_err(map_writer)?;
                        if existing_context
                            .as_ref()
                            .and_then(|context| context.job.as_ref())
                            .is_some_and(|job| {
                                matches!(job.state, JobStatus::Queued | JobStatus::Leased)
                            })
                        {
                            continue;
                        }
                        if current.body_state == SessionBodyState::Imported {
                            let fence = current
                                .metadata
                                .prospective_origin
                                .as_ref()
                                .and_then(|origin| origin.record_start)
                                .unwrap_or(0);
                            let durable_end = durable_suffix_end(
                                existing_context
                                    .as_ref()
                                    .and_then(|context| context.watermark.as_ref()),
                                &current.metadata.source_revision,
                                fence,
                            );
                            if current.metadata.file_size <= durable_end {
                                continue;
                            }
                        }
                        let mut prepared_current = current.clone();
                        let location = workspace_location(&current.metadata, deadline)
                            .ok()
                            .flatten();
                        if current.metadata.repository_read_restrictions.is_none() {
                            prepared_current.metadata.workspace_resolution_kind =
                                WorkspaceResolutionKind::Ambiguous;
                            prepared_current.metadata.resolved_repository_instance_id = None;
                            prepared_current.metadata.resolved_worktree_instance_id = None;
                        }
                        apply_native_workspace_resolution(
                            &mut prepared_current.metadata,
                            &repositories,
                        );
                        if location.is_none()
                            && prepared_current.metadata.workspace_resolution_kind
                                == WorkspaceResolutionKind::Ambiguous
                            && prepared_current.metadata.workspace_hint.is_some()
                        {
                            prepared_current.metadata.workspace_resolution_kind =
                                WorkspaceResolutionKind::NonRepository;
                        }
                        retain_read_restrictions(
                            &mut prepared_current.metadata,
                            Some(&current.metadata),
                            &repositories,
                            location.as_ref(),
                        )?;
                        if current.body_state == SessionBodyState::Imported
                            && (prepared_current.metadata.source_format != AGY_SOURCE_FORMAT
                                || prepared_current.metadata.prospective_origin.is_some())
                            && (prepared_current.metadata.workspace_resolution_kind
                                != WorkspaceResolutionKind::Repository
                                || prepared_current.metadata.metadata_state
                                    != MetadataState::Indexed)
                        {
                            unavailable += 1;
                            continue;
                        }
                        if prepared_current.metadata.source_format == AGY_SOURCE_FORMAT
                            && prepared_current.metadata.workspace_resolution_kind
                                != WorkspaceResolutionKind::Repository
                            && (prepared_current.metadata.metadata_state != MetadataState::Indexed
                                || prepared_current
                                    .metadata
                                    .prospective_origin
                                    .as_ref()
                                    .is_some_and(|origin| {
                                        origin.closed && origin.record_start == Some(0)
                                    }))
                        {
                            unavailable += 1;
                            continue;
                        }
                        let authority =
                            crate::repository::RepositoryReadAuthority::observed(report.as_ref())
                                .with_policy(&self.session_import_config);
                        if !self.session_import_config.allows_workspace_path(
                            prepared_current.metadata.workspace_hint.as_deref(),
                        ) || prepared_current.metadata.read_restrictions().any(|id| {
                            repositories.repositories.get(&id).is_none_or(|repository| {
                                authority
                                    .trust(
                                        Some(repository_trust_path(
                                            &prepared_current.metadata,
                                            repository,
                                            location.as_ref(),
                                            repositories.worktrees.values(),
                                        )),
                                        deadline,
                                    )
                                    .state
                                    != RepositoryTrustState::Trusted
                            })
                        }) || purges.events.keys().any(|id| {
                            prepared_current
                                .metadata
                                .read_restrictions()
                                .any(|restriction| restriction == *id)
                        }) {
                            unavailable += 1;
                            continue;
                        }
                        if prepared_current.metadata != current.metadata {
                            push_preflight_metadata_event(
                                &mut events,
                                current,
                                &mut prepared_current,
                                occurred_at_us,
                                self.effective_config_hash,
                            );
                        }
                        queue_command(
                            request_id,
                            &prepared_current,
                            occurred_at_us,
                            self.effective_config_hash,
                        )?
                    }
                    SessionImportAdminAction::RevokeAccess => {
                        if current.access_decision.is_none() {
                            let has_prospective_admission =
                                current.metadata.prospective_origin.is_some();
                            let archived = has_prospective_admission
                                || self
                                    .writer
                                    .session_import_context(&current.source_key())
                                    .await
                                    .map_err(map_writer)?
                                    .is_some_and(|context| {
                                        context.watermark.is_some()
                                            || context.previous_revision.is_some()
                                    });
                            if !archived {
                                unavailable += 1;
                                continue;
                            }
                        }
                        let mut prepared_current = current.clone();
                        if current.metadata.repository_read_restrictions.is_none() {
                            retain_read_restrictions(
                                &mut prepared_current.metadata,
                                Some(&current.metadata),
                                &repositories,
                                None,
                            )?;
                            push_preflight_metadata_event(
                                &mut events,
                                current,
                                &mut prepared_current,
                                occurred_at_us,
                                self.effective_config_hash,
                            );
                        }
                        revoke_command(
                            request_id,
                            &prepared_current,
                            active_import_job(facts.other_rows(), &current.source_key())?,
                            occurred_at_us,
                            self.effective_config_hash,
                        )?
                    }
                };
            events.extend_from_slice(prepared.events());
            changed += 1;
        }
        if !events.is_empty() {
            let command = JournalCommand::new(
                CommandId::from_uuid(request_id.as_uuid())
                    .map_err(|_| SessionImportServiceError::Corrupt)?,
                events,
            )
            .map_err(|_| SessionImportServiceError::Corrupt)?;
            self.writer
                .commit_if_frontier(command, occurred_at_us, facts.frontier())
                .await
                .map_err(map_writer)?;
        }
        if unavailable > 0 && changed == 0 && remaining == 0 {
            return Err(SessionImportServiceError::Unavailable);
        }
        if unavailable > 0 || remaining > 0 {
            return Ok(SessionImportAdminOutcome::Partial {
                changed,
                unavailable,
                remaining,
            });
        }
        if changed == 0 {
            return Ok(SessionImportAdminOutcome::NoDelta);
        }
        Ok(match action {
            SessionImportAdminAction::QueueImport => SessionImportAdminOutcome::Queued,
            SessionImportAdminAction::RevokeAccess => SessionImportAdminOutcome::Revoked,
        })
    }
}

fn push_preflight_metadata_event(
    events: &mut Vec<JournalEventDraft>,
    current: &SessionImportCurrent,
    prepared: &mut SessionImportCurrent,
    occurred_at_us: i64,
    config_hash: [u8; 32],
) {
    prepared.revision += 1;
    events.push(JournalEventDraft::runtime(
        occurred_at_us,
        config_hash,
        "session_import_preflight",
        JournalPayload::SessionImportEventRecorded(Box::new(SessionImportEvent {
            source_instance_id: current.source_instance_id.clone(),
            session_id: current.session_id.clone(),
            revision: prepared.revision,
            predecessor_revision: Some(current.revision),
            occurred_at_us,
            event: SessionImportEventKind::MetadataObserved {
                metadata: Box::new(prepared.metadata.clone()),
            },
        })),
    ));
}

fn manual_agy_requeue_eligible(current: &SessionImportCurrent) -> bool {
    current.body_state == SessionBodyState::Imported
        && current.metadata.source_format == AGY_SOURCE_FORMAT
        && current
            .metadata
            .prospective_origin
            .as_ref()
            .is_none_or(|origin| origin.closed && origin.record_start.is_some())
}

fn queue_command(
    request_id: RequestId,
    current: &SessionImportCurrent,
    occurred_at_us: i64,
    config_hash: [u8; 32],
) -> Result<JournalCommand, SessionImportServiceError> {
    let mut revision = current.revision;
    let mut payloads = Vec::new();
    let needs_closed_agy_approval = current.metadata.source_format == AGY_SOURCE_FORMAT
        && current
            .metadata
            .prospective_origin
            .as_ref()
            .is_some_and(|origin| origin.closed);
    if (current.metadata.workspace_resolution_kind != WorkspaceResolutionKind::Repository
        || needs_closed_agy_approval)
        && current.access_decision != Some(SessionAccessDecision::Approved)
    {
        revision += 1;
        payloads.push(JournalPayload::SessionImportEventRecorded(Box::new(
            SessionImportEvent {
                source_instance_id: current.source_instance_id.clone(),
                session_id: current.session_id.clone(),
                revision,
                predecessor_revision: Some(revision - 1),
                occurred_at_us,
                event: SessionImportEventKind::AccessDecision {
                    decision: SessionAccessDecision::Approved,
                    local_request_ref: request_id,
                    provenance_refs: vec![format!("local_cli:{request_id}")],
                },
            },
        )));
    }
    revision += 1;
    payloads.push(JournalPayload::SessionImportEventRecorded(Box::new(
        SessionImportEvent {
            source_instance_id: current.source_instance_id.clone(),
            session_id: current.session_id.clone(),
            revision,
            predecessor_revision: Some(revision - 1),
            occurred_at_us,
            event: SessionImportEventKind::BodyStateAdvanced {
                body_state: SessionBodyState::Queued,
                reason: BodyStateReason::Requested,
            },
        },
    )));
    payloads.push(JournalPayload::JobState(DurableJob {
        job_id: if current.source_instance_id.is_some() {
            JobId::new_v7()
        } else {
            JobId::from_uuid(request_id.as_uuid())
                .map_err(|_| SessionImportServiceError::Corrupt)?
        },
        idempotency_key: format!("session_import:{}", current.source_key()),
        target_revision: current.metadata.source_revision.as_str().to_owned(),
        target_watermark: current.source_event_seq,
        target_generation: revision,
        kind: "session_import_v1".into(),
        algorithm_revision: "session_import_v1".into(),
        model_id: None,
        priority: 0,
        state: JobStatus::Queued,
        attempt: 1,
        backoff_until_us: None,
        config_hash,
        budget: session_import_job_budget(),
        terminal: None,
        lease_until_us: None,
    }));
    command(
        request_id,
        &current.session_id,
        occurred_at_us,
        config_hash,
        SourceKind::Manual,
        payloads,
    )
}

pub(super) fn revoke_command(
    request_id: RequestId,
    current: &SessionImportCurrent,
    active_job: Option<DurableJob>,
    occurred_at_us: i64,
    config_hash: [u8; 32],
) -> Result<JournalCommand, SessionImportServiceError> {
    let mut revision = current.revision;
    let mut payloads = Vec::new();
    if matches!(
        current.body_state,
        SessionBodyState::Queued
            | SessionBodyState::Importing
            | SessionBodyState::Imported
            | SessionBodyState::Partial
    ) {
        revision += 1;
        payloads.push(JournalPayload::SessionImportEventRecorded(Box::new(
            SessionImportEvent {
                source_instance_id: current.source_instance_id.clone(),
                session_id: current.session_id.clone(),
                revision,
                predecessor_revision: Some(revision - 1),
                occurred_at_us,
                event: SessionImportEventKind::BodyStateAdvanced {
                    body_state: SessionBodyState::BlockedUnapproved,
                    reason: BodyStateReason::ApprovalUnavailable,
                },
            },
        )));
    }
    revision += 1;
    payloads.push(JournalPayload::SessionImportEventRecorded(Box::new(
        SessionImportEvent {
            source_instance_id: current.source_instance_id.clone(),
            session_id: current.session_id.clone(),
            revision,
            predecessor_revision: Some(revision - 1),
            occurred_at_us,
            event: SessionImportEventKind::AccessDecision {
                decision: SessionAccessDecision::Revoked,
                local_request_ref: request_id,
                provenance_refs: vec![format!("local_cli:{request_id}")],
            },
        },
    )));
    if let Some(mut job) = active_job {
        job.state = JobStatus::Failed;
        job.lease_until_us = None;
        job.terminal = Some(Box::new(JobTerminalAudit {
            outcome: JobTerminalOutcome::Failed,
            reason: JobTerminalReason::Revoked,
            result_ref: Some(format!("session_import:{}", current.source_key())),
        }));
        payloads.push(JournalPayload::JobState(job));
    }
    command(
        request_id,
        &current.session_id,
        occurred_at_us,
        config_hash,
        SourceKind::Manual,
        payloads,
    )
}

pub(crate) fn session_import_job_budget() -> JobBudget {
    JobBudget {
        max_items: 16,
        max_bytes: Some(256 * 1024),
        max_input_tokens: None,
        max_output_tokens: None,
        max_calls: None,
        max_wall_time_ms: 250,
    }
}

fn active_import_job(
    rows: &[ObjectRow],
    session_id: &str,
) -> Result<Option<DurableJob>, SessionImportServiceError> {
    let key = format!("session_import:{session_id}");
    let mut jobs = rows.iter().filter_map(|row| {
        let json = row.payload_json.as_deref()?;
        let Ok(JournalPayload::JobState(job)) = serde_json::from_str(json) else {
            return None;
        };
        (job.idempotency_key == key && matches!(job.state, JobStatus::Queued | JobStatus::Leased))
            .then_some(job)
    });
    let job = jobs.next();
    if jobs.next().is_some() {
        return Err(SessionImportServiceError::Corrupt);
    }
    Ok(job)
}

pub(super) fn command(
    request_id: RequestId,
    session_id: &str,
    occurred_at_us: i64,
    config_hash: [u8; 32],
    source_kind: SourceKind,
    payloads: Vec<JournalPayload>,
) -> Result<JournalCommand, SessionImportServiceError> {
    let events = payloads
        .into_iter()
        .map(|payload| {
            let event_session_id = match &payload {
                JournalPayload::SessionImportEventRecorded(event) => event.session_id.clone(),
                _ => session_id.to_owned(),
            };
            JournalEventDraft {
                occurred_at_us,
                source_kind,
                scope: EventScope {
                    session_id: Some(event_session_id),
                    ..EventScope::default()
                },
                causation_id: None,
                correlation_id: Some(request_id.to_string()),
                effective_config_hash: config_hash,
                algorithm_revision: "session_import_admin_v1".into(),
                payload,
            }
        })
        .collect();
    JournalCommand::new(
        CommandId::from_uuid(request_id.as_uuid())
            .map_err(|_| SessionImportServiceError::Corrupt)?,
        events,
    )
    .map_err(|_| SessionImportServiceError::Corrupt)
}

pub(super) fn payloads_replaced_source(payloads: &[JournalPayload]) -> bool {
    payloads.iter().any(|payload| {
        matches!(
            payload,
            JournalPayload::SessionImportEventRecorded(event)
                if matches!(
                    event.event,
                    SessionImportEventKind::BodyStateAdvanced {
                        body_state: SessionBodyState::SourceReplaced,
                        ..
                    }
                )
        )
    })
}

pub(super) fn distinct_updated_sessions(payloads: &[JournalPayload]) -> usize {
    payloads
        .iter()
        .filter_map(|payload| match payload {
            JournalPayload::SessionImportEventRecorded(event) => Some(event.source_key()),
            _ => None,
        })
        .collect::<BTreeSet<_>>()
        .len()
}

pub(super) fn metadata_events(
    old: Option<&SessionImportCurrent>,
    session_id: String,
    source_instance_id: Option<String>,
    metadata: SessionMetadata,
    occurred_at_us: i64,
    payloads: &mut Vec<JournalPayload>,
) -> Result<(), SessionImportServiceError> {
    metadata_events_internal(
        old,
        session_id,
        source_instance_id,
        metadata,
        occurred_at_us,
        false,
        payloads,
    )
}

pub(super) fn metadata_events_internal(
    old: Option<&SessionImportCurrent>,
    session_id: String,
    source_instance_id: Option<String>,
    metadata: SessionMetadata,
    occurred_at_us: i64,
    complete_live_append: bool,
    payloads: &mut Vec<JournalPayload>,
) -> Result<(), SessionImportServiceError> {
    let mut revision = old.map_or(0, |value| value.revision);
    if let Some(old) = old {
        let source_changed = old.metadata.source_revision != metadata.source_revision
            || metadata.file_size < old.metadata.file_size
            || (metadata.source_path == old.metadata.source_path
                && metadata.file_size == old.metadata.file_size
                && metadata.file_mtime_us != old.metadata.file_mtime_us);
        let scope_unavailable = matches!(
            metadata.workspace_resolution_kind,
            WorkspaceResolutionKind::Ambiguous | WorkspaceResolutionKind::Unavailable
        );
        let transition = if source_changed
            && !matches!(
                old.body_state,
                SessionBodyState::NotImported | SessionBodyState::SourceReplaced
            ) {
            Some((
                SessionBodyState::SourceReplaced,
                BodyStateReason::SourceReplaced,
            ))
        } else if scope_unavailable
            && (metadata.repository_read_restrictions.is_none()
                || old.access_decision != Some(SessionAccessDecision::Approved))
            && !metadata
                .prospective_origin
                .as_ref()
                .is_some_and(|origin| !origin.closed && origin.record_start.is_some())
            && !(metadata.prospective_origin.is_some()
                && matches!(
                    old.body_state,
                    SessionBodyState::Partial | SessionBodyState::Imported
                ))
            && !matches!(
                old.body_state,
                SessionBodyState::NotImported
                    | SessionBodyState::BlockedScopeUnresolved
                    | SessionBodyState::Failed
                    | SessionBodyState::SourceReplaced
            )
        {
            Some((
                SessionBodyState::BlockedScopeUnresolved,
                BodyStateReason::ScopeUnresolved,
            ))
        } else {
            None
        };
        if let Some((body_state, reason)) = transition {
            if old.body_state == SessionBodyState::Importing
                && body_state == SessionBodyState::BlockedScopeUnresolved
            {
                revision += 1;
                payloads.push(JournalPayload::SessionImportEventRecorded(Box::new(
                    SessionImportEvent {
                        source_instance_id: source_instance_id.clone(),
                        session_id: session_id.clone(),
                        revision,
                        predecessor_revision: Some(revision - 1),
                        occurred_at_us,
                        event: SessionImportEventKind::BodyStateAdvanced {
                            body_state: SessionBodyState::Partial,
                            reason: BodyStateReason::ApprovalUnavailable,
                        },
                    },
                )));
            }
            revision += 1;
            payloads.push(JournalPayload::SessionImportEventRecorded(Box::new(
                SessionImportEvent {
                    source_instance_id: source_instance_id.clone(),
                    session_id: session_id.clone(),
                    revision,
                    predecessor_revision: Some(revision - 1),
                    occurred_at_us,
                    event: SessionImportEventKind::BodyStateAdvanced { body_state, reason },
                },
            )));
        }
    }
    let append_arrived = old.is_some_and(|old| {
        old.metadata.source_revision == metadata.source_revision
            && match old.metadata.prospective_origin.as_ref() {
                Some(origin) if origin.closed => false,
                Some(_) => {
                    complete_live_append
                        && matches!(
                            old.body_state,
                            SessionBodyState::NotImported
                                | SessionBodyState::Partial
                                | SessionBodyState::Imported
                                | SessionBodyState::BlockedUntrusted
                                | SessionBodyState::Failed
                                | SessionBodyState::SourceReplaced
                        )
                }
                None => {
                    metadata.source_format != AGY_SOURCE_FORMAT
                        && metadata.file_size > old.metadata.file_size
                        && old.body_state == SessionBodyState::Imported
                }
            }
    });
    if old.is_none_or(|old| old.metadata != metadata) {
        revision += 1;
        payloads.push(JournalPayload::SessionImportEventRecorded(Box::new(
            SessionImportEvent {
                source_instance_id: source_instance_id.clone(),
                session_id: session_id.clone(),
                revision,
                predecessor_revision: revision.checked_sub(1).filter(|value| *value != 0),
                occurred_at_us,
                event: SessionImportEventKind::MetadataObserved {
                    metadata: Box::new(metadata),
                },
            },
        )));
    }
    if append_arrived {
        revision += 1;
        payloads.push(JournalPayload::SessionImportEventRecorded(Box::new(
            SessionImportEvent {
                source_instance_id: source_instance_id.clone(),
                session_id,
                revision,
                predecessor_revision: Some(revision - 1),
                occurred_at_us,
                event: SessionImportEventKind::BodyStateAdvanced {
                    body_state: SessionBodyState::Queued,
                    reason: BodyStateReason::Requested,
                },
            },
        )));
    }
    Ok(())
}

pub(super) fn append_queued_import_jobs(
    payloads: &mut Vec<JournalPayload>,
    current_sessions: &SessionImportCurrentView,
    frontier: u64,
    config_hash: [u8; 32],
) -> Result<(), SessionImportServiceError> {
    let mut queued = Vec::new();
    for (queued_index, payload) in payloads.iter().enumerate() {
        let JournalPayload::SessionImportEventRecorded(event) = payload else {
            continue;
        };
        if !matches!(
            event.event,
            SessionImportEventKind::BodyStateAdvanced {
                body_state: SessionBodyState::Queued,
                ..
            }
        ) {
            continue;
        }
        let source_key = event.source_key();
        let metadata = payloads
            .iter()
            .take(queued_index)
            .rev()
            .find_map(|previous| match previous {
                JournalPayload::SessionImportEventRecorded(previous)
                    if previous.source_key() == source_key =>
                {
                    match &previous.event {
                        SessionImportEventKind::MetadataObserved { metadata } => {
                            Some(metadata.as_ref().clone())
                        }
                        _ => None,
                    }
                }
                _ => None,
            })
            .or_else(|| {
                current_sessions
                    .sessions
                    .get(&source_key)
                    .map(|existing| existing.metadata.clone())
            })
            .ok_or(SessionImportServiceError::Corrupt)?;
        let event_offset = u64::try_from(queued_index)
            .map_err(|_| SessionImportServiceError::Corrupt)?
            .checked_add(1)
            .ok_or(SessionImportServiceError::Corrupt)?;
        let target_watermark = frontier
            .checked_add(event_offset)
            .ok_or(SessionImportServiceError::Corrupt)?;
        queued.push((
            source_key,
            event.revision,
            metadata.source_revision.as_str().to_owned(),
            target_watermark,
        ));
    }
    for (source_key, generation, target_revision, target_watermark) in queued {
        payloads.push(JournalPayload::JobState(DurableJob {
            job_id: JobId::new_v7(),
            idempotency_key: format!("session_import:{source_key}"),
            target_revision,
            target_watermark,
            target_generation: generation,
            kind: "session_import_v1".into(),
            algorithm_revision: "session_import_v1".into(),
            model_id: None,
            priority: 0,
            state: JobStatus::Queued,
            attempt: 1,
            backoff_until_us: None,
            config_hash,
            budget: session_import_job_budget(),
            terminal: None,
            lease_until_us: None,
        }));
    }
    Ok(())
}

pub(super) async fn fail_terminal_session_jobs(
    writer: &WriterHandle,
    payloads: &mut Vec<JournalPayload>,
    include_blocked_scope: bool,
    only_active_jobs: bool,
) -> Result<(), SessionImportServiceError> {
    let terminal_sessions = payloads
        .iter()
        .filter_map(|payload| match payload {
            JournalPayload::SessionImportEventRecorded(event) => match &event.event {
                SessionImportEventKind::BodyStateAdvanced {
                    body_state: SessionBodyState::SourceReplaced,
                    ..
                } => Some((event.source_key(), JobTerminalReason::SourceReplaced)),
                SessionImportEventKind::BodyStateAdvanced {
                    body_state: SessionBodyState::BlockedScopeUnresolved,
                    ..
                } if include_blocked_scope => {
                    Some((event.source_key(), JobTerminalReason::SourceUnavailable))
                }
                _ => None,
            },
            _ => None,
        })
        .collect::<BTreeMap<_, _>>();
    for (session_id, reason) in terminal_sessions {
        let current = writer
            .session_import_context(&session_id)
            .await
            .map_err(map_writer)?;
        let job = if only_active_jobs {
            current
                .and_then(|ctx| ctx.job)
                .filter(|job| matches!(job.state, JobStatus::Queued | JobStatus::Leased))
        } else {
            current
                .filter(|ctx| !ctx.repository_purged)
                .and_then(|ctx| ctx.job)
        };
        if let Some(mut job) = job {
            job.state = JobStatus::Failed;
            job.lease_until_us = None;
            job.terminal = Some(Box::new(JobTerminalAudit {
                outcome: JobTerminalOutcome::Failed,
                reason,
                result_ref: Some(format!("session_import:{session_id}")),
            }));
            payloads.push(JournalPayload::JobState(job));
        }
    }
    Ok(())
}
