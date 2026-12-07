use std::time::{SystemTime, UNIX_EPOCH};

use evertrace_capture::{
    CaptureRecordInput, CasStore, DeviceKeyStore, MaintenanceFence, RuntimeSnapshot,
    prepare_direct_record,
};
use evertrace_domain::{
    config::GlobalPromotionConfig,
    evidence::{
        CaptureCompleteness, ContentTrust, CorrelationAdmission, EvidenceSourceKind,
        HostCorrelationEvidence, IdentityStrength, ObservationRole, SourceRevisionMode, SourceRole,
        hex,
    },
    ids::{CommandId, CoreMembershipId, RequestId, RevisionProposalId, SourceObservationId},
    procedure::{ProcedurePublicationState, ProcedureScope},
    revision::RevisionId,
    semantic::{
        AcceptedProposalTarget, Atom, AtomAuthority, AtomProposalPayload, AtomScope,
        CoreMembership, CoreMembershipProposalPayload, HumanAtomAuthoring,
        ProposalAcceptanceAuthority, ProposalCreatedBy, ProposalEligibility, ProposalOperation,
        ProposalPayload, ProposalStatus, ProposalTargetId, ProposalWaitingOn, RevisionProposal,
        SupportThresholdSnapshot, WEB_ACCEPTANCE_EVENT_MANIFEST_REF, WebAcceptanceIntent,
        WebProposalEdit, is_human_authoring_manifest,
    },
};
use evertrace_store::{
    JournalCommand, JournalPayload, ObjectDeletionCandidateAdmission,
    ObjectDeletionCandidateAdmissionView, ObjectDeletionCurrentView, ProjectionSnapshot,
    SemanticCurrentView, SourceIngestWatermark,
};
use thiserror::Error;

use super::proposal::acceptance_command;
use crate::{
    WriterHandle,
    capture::verify_capture_record,
    ingest::capture_event_drafts,
    procedure::{
        EditedProcedureAcceptance, ProcedureAcceptanceContext, ProcedureAcceptanceResolution,
        accept_procedure, accept_procedure_edited, accept_procedure_merge,
        accept_procedure_support_repair,
    },
    semantic::{
        AtomAcceptanceContext, CoreMembershipAcceptanceContext, ProposalCommandContext,
        ProposalResolution, RevisionProposalService, SubmitProposalRequest, accept_core_membership,
        current_core_candidate, select_support_atom_acceptance,
    },
};

mod authoring;

pub(crate) const ALGORITHM_REVISION: &str = "s31-human-governance-v1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HumanActionOutcome {
    Applied {
        current_revision_ref: String,
        audit_event_ref: String,
    },
    NoDelta {
        current_revision_ref: String,
    },
    Conflict {
        current_revision_ref: Option<String>,
    },
    Unavailable {
        reason: &'static str,
    },
    Unknown,
}

impl HumanActionOutcome {
    pub fn into_result(self) -> evertrace_protocol::dto::HumanActionResult {
        use evertrace_protocol::dto::{HumanActionResult, HumanActionStatus};
        match self {
            Self::Applied {
                current_revision_ref,
                audit_event_ref,
            } => HumanActionResult {
                status: HumanActionStatus::Applied,
                current_revision_ref: Some(current_revision_ref),
                audit_event_ref: Some(audit_event_ref),
                reason: None,
            },
            Self::NoDelta {
                current_revision_ref,
            } => HumanActionResult {
                status: HumanActionStatus::NoDelta,
                current_revision_ref: Some(current_revision_ref),
                audit_event_ref: None,
                reason: None,
            },
            Self::Conflict {
                current_revision_ref,
            } => HumanActionResult {
                status: HumanActionStatus::Conflict,
                current_revision_ref,
                audit_event_ref: None,
                reason: Some("optimistic_conflict".into()),
            },
            Self::Unknown => HumanActionResult {
                status: HumanActionStatus::Unknown,
                current_revision_ref: None,
                audit_event_ref: None,
                reason: None,
            },
            Self::Unavailable { reason } => HumanActionResult {
                status: HumanActionStatus::Unavailable,
                current_revision_ref: None,
                audit_event_ref: None,
                reason: Some(reason.into()),
            },
        }
    }
}

#[derive(Debug, Error)]
pub enum HumanGovernanceError {
    #[error("invalid human governance request")]
    InvalidInput,
    #[error("human governance store failure")]
    Store,
}

#[derive(Clone)]
pub struct HumanAcceptanceService {
    writer: WriterHandle,
    effective_config_hash: [u8; 32],
    runtime_snapshot: Option<RuntimeSnapshot>,
    global_promotion: GlobalPromotionConfig,
}

impl HumanAcceptanceService {
    pub fn new(
        writer: WriterHandle,
        effective_config_hash: [u8; 32],
        runtime_snapshot: Option<RuntimeSnapshot>,
        global_promotion: GlobalPromotionConfig,
    ) -> Self {
        Self {
            writer,
            effective_config_hash,
            runtime_snapshot,
            global_promotion,
        }
    }

    fn web_acceptance_command(
        &self,
        verified: &crate::capture::VerifiedCapture,
        snapshot: &ProjectionSnapshot,
        view: &SemanticCurrentView,
        reviewed: &RevisionProposal,
        intent: &WebAcceptanceIntent,
        occurred_at_us: i64,
    ) -> Result<JournalCommand, HumanGovernanceError> {
        if intent.is_plain_global_creation(reviewed)
            && !crate::HumanGovernanceService::web_global_support_current(
                snapshot,
                view,
                reviewed,
                occurred_at_us,
            )?
        {
            return Err(HumanGovernanceError::InvalidInput);
        }
        let context = ProposalCommandContext {
            command_id: verified.body.command_id,
            occurred_at_us,
            effective_config_hash: self.effective_config_hash,
            algorithm_revision: ALGORITHM_REVISION.into(),
        };
        let authority = AtomAcceptanceContext::Web {
            observation: Box::new(verified.observation.clone()),
            receipt: Box::new(verified.receipt.clone()),
            authorized_scope_ceiling: intent
                .reviewed_scope(reviewed)
                .ok_or(HumanGovernanceError::Store)?,
            intent: intent.clone(),
        };
        let mut accepted_events = if let Some(edit) = intent.edit() {
            let payload = edit
                .payload(reviewed)
                .ok_or(HumanGovernanceError::InvalidInput)?;
            let (prepared, _) = prepare_edit_candidate(
                view,
                reviewed,
                payload,
                context.command_id,
                verified.receipt.recorded_at_us,
                self.effective_config_hash,
                None,
            )?;
            if !matches!(
                deletion_admission(snapshot, view, &prepared)?,
                ObjectDeletionCandidateAdmission::Clear
            ) {
                return Err(HumanGovernanceError::InvalidInput);
            }
            compose_edited_acceptance(EditedAcceptanceInput {
                snapshot,
                view,
                original: reviewed,
                reviewed: &prepared,
                acceptance: authority,
                command_context: context,
                effective_config_hash: self.effective_config_hash,
                global_promotion: &self.global_promotion,
            })?
        } else {
            self.web_plain_acceptance(snapshot, view, reviewed, context, authority)?
        };
        use evertrace_store::projections::{
            WEB_ATOM_SUCCESSOR_SUPPORT_REVISION, WEB_CONFLICT_SUPPORT_REVISION,
            web_atom_support_predecessor, web_conflict_support_seeds,
        };
        let withdrawal = reviewed.core_withdrawal();
        let mut support_revision = WEB_CONFLICT_SUPPORT_REVISION;
        let mut seeds = std::collections::BTreeSet::new();
        if let Some((_, member, atom, _)) = withdrawal {
            seeds.extend([member, atom]);
            support_revision = WEB_ATOM_SUCCESSOR_SUPPORT_REVISION;
        }
        if let Some((left, right, _)) = reviewed.core_conflict_declaration() {
            seeds.extend([left, right]);
        }
        if reviewed.core_replacement_atom().is_some()
            && let Some((_, member, atom, _)) = reviewed.core_member_base()
        {
            seeds.extend([member, atom]);
        }
        for event in &mut accepted_events {
            let JournalPayload::AtomRecorded(atom) = &event.payload else {
                continue;
            };
            if withdrawal.is_some() {
                event.algorithm_revision = support_revision.into();
                continue;
            }
            if intent.keep_core_atom.is_none()
                && (reviewed.core_member_base().is_some() || !atom.scope.is_local())
            {
                continue;
            }
            let base = view.atoms.get(&atom.atom_id);
            let mut changed = web_conflict_support_seeds(atom, base, intent.keep_core_atom);
            if intent.keep_core_atom.is_none()
                && let Some(predecessor) = web_atom_support_predecessor(atom, base)
            {
                changed.insert(predecessor);
                support_revision = WEB_ATOM_SUCCESSOR_SUPPORT_REVISION;
            }
            if !changed.is_empty() {
                event.algorithm_revision = support_revision.into();
                seeds.extend(changed);
            }
        }
        if !seeds.is_empty() {
            let fanout = super::scenario_core::conflict_support_payloads(
                snapshot,
                &seeds,
                self.effective_config_hash,
                occurred_at_us,
            )
            .map_err(|error| match error {
                crate::semantic::SemanticServiceError::Store(_) => HumanGovernanceError::Store,
                _ => HumanGovernanceError::InvalidInput,
            })?;
            accepted_events.extend(fanout.into_iter().map(|payload| {
                evertrace_store::JournalEventDraft::runtime(
                    occurred_at_us,
                    self.effective_config_hash,
                    support_revision,
                    payload,
                )
            }));
        }
        super::scenario_core::hold_pending_web_procedures(snapshot, &mut accepted_events)
            .map_err(|_| HumanGovernanceError::Store)?;
        let mut events = capture_event_drafts(
            verified,
            None,
            self.effective_config_hash,
            ALGORITHM_REVISION,
        )
        .map_err(|_| HumanGovernanceError::Store)?;
        events.extend(accepted_events);
        acceptance_command(view, verified.body.command_id, events)
            .map_err(|_| HumanGovernanceError::Store)
    }

    fn web_plain_acceptance(
        &self,
        snapshot: &ProjectionSnapshot,
        view: &SemanticCurrentView,
        reviewed: &RevisionProposal,
        context: ProposalCommandContext,
        authority: AtomAcceptanceContext,
    ) -> Result<Vec<evertrace_store::JournalEventDraft>, HumanGovernanceError> {
        let accepted = if reviewed.core_conflict_declaration().is_some() {
            use super::proposal::{accepted_proposal_successor, payload_command};
            accepted_proposal_successor(
                reviewed,
                &context,
                &authority,
                RevisionId::new_v7(),
                AcceptedProposalTarget::CoreConflict,
            )
            .and_then(|(accepted, mut payloads)| {
                let resolution = accepted
                    .resolution_after_declaration(
                        RevisionProposalId::new_v7(),
                        RevisionId::new_v7(),
                    )
                    .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput)?;
                payloads.push(JournalPayload::RevisionProposalRecorded(Box::new(
                    resolution,
                )));
                payload_command(context, payloads)
            })
        } else if let AtomAcceptanceContext::Web {
            intent,
            observation,
            ..
        } = &authority
            && let Some(loser) = intent.core_conflict_loser(reviewed)
        {
            resolve_web_core_conflict(
                snapshot,
                view,
                reviewed,
                context,
                &authority,
                loser,
                observation.source_observation_id,
            )
        } else if reviewed.core_replacement_atom().is_some() {
            let (old, member, _) = core_member_base(snapshot, view, reviewed)?
                .ok_or(HumanGovernanceError::InvalidInput)?;
            let candidate = core_replacement_current(
                snapshot,
                view,
                reviewed,
                old,
                &member,
                context.occurred_at_us,
            )?
            .ok_or(HumanGovernanceError::InvalidInput)?;
            super::scenario_core::replace_core_membership(
                view,
                reviewed,
                context,
                authority,
                (&member, old),
                candidate,
            )
        } else if reviewed.core_withdrawal().is_some() {
            use crate::semantic::proposal::{accepted_proposal_successor, payload_command};
            let (atom, member, _) = core_member_base(snapshot, view, reviewed)?
                .ok_or(HumanGovernanceError::InvalidInput)?;
            let AtomAcceptanceContext::Web { observation, .. } = &authority else {
                return Err(HumanGovernanceError::InvalidInput);
            };
            let successor = atom
                .core_withdrawal_successor(
                    RevisionId::new_v7(),
                    observation.source_observation_id,
                    context.occurred_at_us,
                )
                .map_err(|_| HumanGovernanceError::InvalidInput)?;
            let accepted_revision = RevisionId::new_v7();
            let member_id = member.core_membership_id;
            let member = member.withdrawal_successor(
                RevisionId::new_v7(),
                successor.revision_id,
                accepted_revision,
            );
            let target = AcceptedProposalTarget::CoreMembership {
                core_membership_id: member_id,
                membership_revision_id: member.membership_revision_id,
            };
            accepted_proposal_successor(reviewed, &context, &authority, accepted_revision, target)
                .and_then(|(_, mut payloads)| {
                    payloads.push(JournalPayload::AtomRecorded(Box::new(successor)));
                    payloads.push(JournalPayload::CoreMembershipRecorded(Box::new(member)));
                    payload_command(context, payloads)
                })
        } else if let Some((revision, scope)) = reviewed.core_creation() {
            let atom = scope
                .reviewable_atom(revision, view.atoms.values())
                .ok_or(HumanGovernanceError::Store)?;
            let membership = CoreMembershipId::from_uuid(reviewed.proposal_id.as_uuid())
                .map_err(|_| HumanGovernanceError::Store)?;
            accept_core_membership(
                view,
                context,
                reviewed.proposal_id,
                CoreMembershipAcceptanceContext::Web(authority),
                atom,
                membership,
                SupportThresholdSnapshot {
                    minimum_surviving_support: 1,
                    require_authorization: true,
                },
            )
            .map(|accepted| accepted.command)
        } else if matches!(reviewed.payload, ProposalPayload::Procedure(_)) {
            let (current, publication) = current_procedure(snapshot, reviewed)?;
            let resolution = if reviewed.procedure_support_replacement().is_some() {
                accept_procedure_support_repair(
                    view,
                    context,
                    reviewed.proposal_id,
                    authority,
                    current.as_ref().ok_or(HumanGovernanceError::InvalidInput)?,
                    &self.global_promotion,
                )
            } else if reviewed.procedure_merge_inputs().is_some() {
                let merged_inputs = validate_procedure_merge(snapshot, reviewed)?;
                accept_procedure_merge(
                    view,
                    context,
                    reviewed.proposal_id,
                    ProcedureAcceptanceContext::Manual(authority),
                    current.as_ref(),
                    publication,
                    &merged_inputs,
                    &self.global_promotion,
                )
            } else {
                accept_procedure(
                    view,
                    context,
                    reviewed.proposal_id,
                    ProcedureAcceptanceContext::Manual(authority),
                    current.as_ref(),
                    publication,
                    &self.global_promotion,
                )
            };
            resolution.and_then(|result| match result {
                ProcedureAcceptanceResolution::Command { command, .. }
                | ProcedureAcceptanceResolution::AcceptedExisting { command, .. } => Ok(command),
                ProcedureAcceptanceResolution::NoDelta => {
                    Err(crate::semantic::SemanticServiceError::BaseConflict)
                }
            })
        } else if reviewed.support_atom_validation().is_some() {
            select_support_atom_acceptance(snapshot, reviewed).and_then(|support| {
                RevisionProposalService
                    .accept_support_linked(view, context, reviewed.proposal_id, authority, &support)
                    .map(|accepted| accepted.command)
            })
        } else {
            RevisionProposalService
                .accept(view, context, reviewed.proposal_id, authority)
                .map(|accepted| accepted.command)
        }
        .map_err(|err| match err {
            crate::semantic::SemanticServiceError::Store(_) => HumanGovernanceError::Store,
            _ => HumanGovernanceError::InvalidInput,
        })?;
        Ok(accepted.events().to_vec())
    }

    async fn proposal_snapshot(
        &self,
        id: RevisionProposalId,
        revision: RevisionId,
        frontier: u64,
    ) -> Result<ProjectionSnapshot, HumanGovernanceError> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        match self
            .writer
            .proposal_review_snapshot(id, revision, frontier, deadline)
            .await
            .map_err(|_| HumanGovernanceError::Store)?
        {
            Some(snapshot) => Ok(snapshot),
            None => self
                .writer
                .project_objects()
                .await
                .map_err(|_| HumanGovernanceError::Store),
        }
    }

    pub async fn accept_reviewed_web(
        &self,
        service: &crate::HumanGovernanceService,
        request_id: RequestId,
        id: RevisionProposalId,
        revision: RevisionId,
        intent: WebAcceptanceIntent,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        let conflict = || HumanActionOutcome::Conflict {
            current_revision_ref: None,
        };
        let Some(runtime) = self.runtime_snapshot.as_ref() else {
            return Ok(HumanActionOutcome::Unavailable {
                reason: "web_acceptance_source_unavailable",
            });
        };
        let command = CommandId::from_uuid(request_id.as_uuid())
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        if self
            .writer
            .committed_command(command)
            .await
            .map_err(|_| HumanGovernanceError::Store)?
            .is_some()
        {
            return Ok(conflict());
        }
        let frontier = intent.reviewed_frontier;
        let data_dir = runtime
            .data_dir()
            .map_err(|_| HumanGovernanceError::Store)?;
        let fence = MaintenanceFence::open(data_dir).map_err(|_| HumanGovernanceError::Store)?;
        let _maintenance = fence.shared().map_err(|_| HumanGovernanceError::Store)?;
        let cas =
            CasStore::open(runtime.cas_dir.clone()).map_err(|_| HumanGovernanceError::Store)?;
        let key = DeviceKeyStore::new(runtime.device_key_dir.clone())
            .load()
            .map_err(|_| HumanGovernanceError::Store)?;

        const MAX_FRONTIER_RETRIES: usize = 3;
        for attempt in 0..MAX_FRONTIER_RETRIES {
            let snapshot = self.proposal_snapshot(id, revision, frontier).await?;
            let commit_frontier = snapshot.frontier;
            let view = SemanticCurrentView::from_snapshot(&snapshot)
                .map_err(|_| HumanGovernanceError::Store)?;
            let proposal_seq = snapshot
                .data_rows()
                .find(|row| {
                    row.object_kind.as_deref() == Some("revision_proposal_revision")
                        && row.current_revision_id.as_deref() == Some(&revision.to_string())
                })
                .map(|row| row.source_event_seq);
            let Some(proposal) = view.proposals.get(&id).filter(|proposal| {
                proposal_seq.is_some_and(|seq| (seq..=commit_frontier).contains(&frontier))
                    && proposal.proposal_revision_id == revision
            }) else {
                return Ok(conflict());
            };
            if ((proposal.support_atom_validation().is_some()
                || proposal.procedure_support_replacement().is_some())
                && !service
                    .web_support_proposal_current_at(&snapshot, &view, proposal)
                    .await?)
                || ((proposal.operation == ProposalOperation::Replace
                    || intent.deprecated_atom_scope.is_some()
                    || intent.deprecated_procedure_scope.is_some()
                    || intent.edit().is_some())
                    && !service.web_base_accessible(&snapshot, proposal).await?)
                || !Box::pin(authored_creation_scope_current(
                    service, &snapshot, proposal,
                ))
                .await?
                || ((intent.edit().is_some() || intent.reauthorization.is_some())
                    && !service.proposal_accessible(&snapshot, proposal).await?)
                || (intent.reauthorization.is_some()
                    && !global_atom_creation_support_current(&snapshot, &view, proposal)?)
                || (intent.is_plain_global_creation(proposal)
                    && !service
                        .web_global_creation_current_at(&snapshot, &view, proposal)
                        .await?)
            {
                return Ok(conflict());
            }
            if proposal.atom_merge_inputs().is_some()
                && (RevisionProposalService
                    .validate_atom_merge(&view, id)
                    .is_err()
                    || !service.web_merge_accessible_at(&snapshot, proposal).await?)
            {
                return Ok(conflict());
            }
            if proposal.procedure_merge_inputs().is_some()
                && (validate_procedure_merge(&snapshot, proposal).is_err()
                    || !service.web_merge_accessible_at(&snapshot, proposal).await?)
            {
                return Ok(conflict());
            }
            if !deletion_admission(&snapshot, &view, proposal)?
                .permits_web_acceptance(intent.reauthorization.as_deref())
            {
                if intent.reauthorization.is_some() {
                    return Ok(conflict());
                }
                return Ok(HumanActionOutcome::Unavailable {
                    reason: "web_acceptance_requires_reauthorization",
                });
            }
            if ((intent.keep_core_atom.is_some() || proposal.core_conflict_declaration().is_some())
                && !service
                    .web_core_conflict_current_at(&snapshot, &view, proposal)
                    .await?)
                || (proposal.core_member_base().is_some()
                    && !service.proposal_accessible(&snapshot, proposal).await?)
                || ((proposal.core_creation().is_some() || proposal.core_member_base().is_some())
                    && service
                        .web_core_anchor_at(&snapshot, &view, proposal)
                        .await?
                        .is_none())
                || core_membership_already_active(&snapshot, proposal)?
            {
                return Ok(conflict());
            }
            let canonical = intent
                .canonical(proposal)
                .ok_or(HumanGovernanceError::Store)?;
            let record_id = intent.record_identity(proposal);
            let scope = acceptance_capture_scope(&snapshot, proposal, &view)?;
            let capture_record =
                human_acceptance_capture_input(proposal, &canonical, &record_id, scope)?;
            let record = prepare_direct_record(runtime, &cas, &key, capture_record, command)
                .map_err(|_| HumanGovernanceError::Store)?;
            let verified =
                verify_capture_record(&record, &cas).map_err(|_| HumanGovernanceError::Store)?;
            let at = now_us()?;
            let batch = match self
                .web_acceptance_command(&verified, &snapshot, &view, proposal, &intent, at)
            {
                Err(HumanGovernanceError::InvalidInput) => return Ok(conflict()),
                result => result?,
            };
            match self
                .writer
                .commit_if_frontier(batch, at, commit_frontier)
                .await
            {
                Ok(_) => {
                    let committed = self
                        .writer
                        .committed_command(command)
                        .await
                        .map_err(|_| HumanGovernanceError::Store)?
                        .ok_or(HumanGovernanceError::Store)?;
                    verify_acceptance_payload_cohort(
                        &committed.payloads,
                        &verified,
                        proposal,
                        &intent,
                    )?;
                    let outcome =
                        web_acceptance_outcome(&committed, proposal, |saved| saved == &intent)
                            .ok_or(HumanGovernanceError::Store)?;
                    return Ok(outcome);
                }
                Err(crate::WriterActorError::StaleFrontier)
                    if attempt + 1 < MAX_FRONTIER_RETRIES =>
                {
                    continue;
                }
                Err(
                    crate::WriterActorError::StaleFrontier
                    | crate::WriterActorError::IdempotencyConflict,
                ) => return Ok(conflict()),
                Err(_) => return Err(HumanGovernanceError::Store),
            }
        }
        Ok(conflict())
    }

    pub async fn reviewed_web_outcome(
        &self,
        service: &crate::HumanGovernanceService,
        request_id: RequestId,
        frontier: u64,
        (id, revision, digest): (RevisionProposalId, RevisionId, &str),
        submitted_action: Option<(Option<WebProposalEdit<'_>>, bool, Option<RevisionId>)>,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        let command = CommandId::from_uuid(request_id.as_uuid())
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        let Some(committed) = self
            .writer
            .committed_command(command)
            .await
            .map_err(|_| HumanGovernanceError::Store)?
        else {
            return Ok(HumanActionOutcome::Unknown);
        };
        let snapshot = self
            .writer
            .project_objects()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        let view = SemanticCurrentView::from_snapshot(&snapshot)
            .map_err(|_| HumanGovernanceError::Store)?;
        let Some(proposal) = view
            .proposal_revisions
            .get(&revision)
            .filter(|proposal| proposal.proposal_id == id)
        else {
            return Ok(HumanActionOutcome::Unknown);
        };
        let Some(outcome) = web_acceptance_outcome(&committed, proposal, |saved| {
            saved.reviewed_frontier == frontier
                && hex(&saved.review_digest) == digest
                && submitted_action.is_none_or(|(edit, reauthorize, keep)| {
                    saved.edit() == edit
                        && saved.reauthorization.is_some() == reauthorize
                        && saved.keep_core_atom == keep
                })
                && saved.canonical(proposal).is_some()
        }) else {
            return Ok(HumanActionOutcome::Unknown);
        };
        if !service.proposal_accessible(&snapshot, proposal).await?
            || !service.web_merge_accessible_at(&snapshot, proposal).await?
        {
            return Ok(HumanActionOutcome::Unknown);
        }
        Ok(outcome)
    }

    pub async fn dispose_reviewed_web(
        &self,
        request_id: RequestId,
        frontier: u64,
        reviewed: &RevisionProposal,
        digest: &str,
        waiting_on: Option<ProposalWaitingOn>,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        const MAX_FRONTIER_RETRIES: usize = 3;
        for attempt in 0..MAX_FRONTIER_RETRIES {
            let snapshot = self
                .proposal_snapshot(
                    reviewed.proposal_id,
                    reviewed.proposal_revision_id,
                    frontier,
                )
                .await?;
            let commit_frontier = snapshot.frontier;
            let view = SemanticCurrentView::from_snapshot(&snapshot)
                .map_err(|_| HumanGovernanceError::Store)?;
            let current = view.proposals.get(&reviewed.proposal_id);
            let conflict = || HumanActionOutcome::Conflict {
                current_revision_ref: current
                    .map(|proposal| proposal.proposal_revision_id.to_string()),
            };
            if commit_frontier < frontier || current != Some(reviewed) || !reviewed.status.is_open()
            {
                return Ok(conflict());
            }
            if let Some(base) = reviewed.base_revision_id {
                let reference = base.to_string();
                let selected = evertrace_store::projections::select_object_row_rows(
                    &snapshot.rows,
                    &reference,
                )
                .map_err(|_| HumanGovernanceError::Store)?;
                if !matches!(selected, Some((row, true)) if row.current_revision_id.as_deref() == Some(reference.as_str()))
                {
                    return Ok(conflict());
                }
            }
            let context = command_context(request_id, self.effective_config_hash)?;
            let (status, reason) = web_disposition_status(waiting_on);
            let ProposalResolution::Revision { value, command } = RevisionProposalService
                .revise_status(
                    &view,
                    context,
                    reviewed.proposal_id,
                    status,
                    waiting_on.into_iter().collect(),
                    Some(reason.into()),
                )
                .map_err(|_| HumanGovernanceError::Store)?
            else {
                return Err(HumanGovernanceError::Store);
            };
            let [event] = command.events() else {
                return Err(HumanGovernanceError::Store);
            };
            let mut event = event.clone();
            event.causation_id = Some(web_disposition_cause(frontier, digest));
            let command = JournalCommand::new(command.command_id(), vec![event])
                .map_err(|_| HumanGovernanceError::Store)?;
            match self
                .writer
                .commit_if_frontier(command, now_us()?, commit_frontier)
                .await
            {
                Ok(outcome) => {
                    return Ok(HumanActionOutcome::Applied {
                        current_revision_ref: value.proposal_revision_id.to_string(),
                        audit_event_ref: outcome
                            .event_ids
                            .into_iter()
                            .next()
                            .ok_or(HumanGovernanceError::Store)?,
                    });
                }
                Err(crate::WriterActorError::StaleFrontier)
                    if attempt + 1 < MAX_FRONTIER_RETRIES =>
                {
                    continue;
                }
                Err(
                    crate::WriterActorError::StaleFrontier
                    | crate::WriterActorError::IdempotencyConflict,
                ) => return Ok(conflict()),
                Err(_) => return Err(HumanGovernanceError::Store),
            }
        }
        Ok(HumanActionOutcome::Conflict {
            current_revision_ref: None,
        })
    }

    pub async fn web_disposition_outcome(
        &self,
        service: &crate::HumanGovernanceService,
        request_id: RequestId,
        frontier: u64,
        reviewed: (RevisionProposalId, RevisionId, &str),
        waiting_on: Option<ProposalWaitingOn>,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        let (id, revision, digest) = reviewed;
        let command_id = CommandId::from_uuid(request_id.as_uuid())
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        let Some(committed) = self
            .writer
            .committed_command(command_id)
            .await
            .map_err(|_| HumanGovernanceError::Store)?
        else {
            return Ok(HumanActionOutcome::Unknown);
        };
        let ([JournalPayload::RevisionProposalRecorded(next)], [audit]) = (
            committed.payloads.as_slice(),
            committed.event_ids.as_slice(),
        ) else {
            return Ok(HumanActionOutcome::Unknown);
        };
        let (status, reason) = web_disposition_status(waiting_on);
        if next.proposal_id != id
            || next.parent_proposal_revision_id != Some(revision)
            || next.status != status
            || next.review_reason.as_deref() != Some(reason)
            || !next.waiting_on.iter().copied().eq(waiting_on)
            || committed.first_causation_id.as_deref()
                != Some(web_disposition_cause(frontier, digest).as_str())
        {
            return Ok(HumanActionOutcome::Unknown);
        }
        let snapshot = self
            .writer
            .project_objects()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        if !service.proposal_accessible(&snapshot, next).await? {
            return Ok(HumanActionOutcome::Unknown);
        }
        Ok(HumanActionOutcome::Applied {
            current_revision_ref: next.proposal_revision_id.to_string(),
            audit_event_ref: audit.clone(),
        })
    }
}

fn deletion_admission(
    snapshot: &ProjectionSnapshot,
    view: &SemanticCurrentView,
    proposal: &RevisionProposal,
) -> Result<ObjectDeletionCandidateAdmission, HumanGovernanceError> {
    let base = proposal
        .base_revision_id
        .and_then(|id| view.atom_revisions.get(&id));
    ObjectDeletionCandidateAdmissionView::from_snapshot(snapshot)
        .and_then(|admission| admission.classify_proposal(proposal, base))
        .map_err(|_| HumanGovernanceError::Store)
}

fn resolve_web_core_conflict(
    snapshot: &ProjectionSnapshot,
    view: &SemanticCurrentView,
    reviewed: &RevisionProposal,
    context: ProposalCommandContext,
    authority: &AtomAcceptanceContext,
    loser: RevisionId,
    observation: SourceObservationId,
) -> Result<JournalCommand, crate::semantic::SemanticServiceError> {
    use crate::semantic::SemanticServiceError::{InvalidInput, Store};
    use crate::semantic::proposal::{accepted_proposal_successor, payload_command};

    let atom = view.atom_revisions.get(&loser).ok_or(InvalidInput)?;
    let successor = atom
        .core_withdrawal_successor(RevisionId::new_v7(), observation, context.occurred_at_us)
        .map_err(|_| InvalidInput)?;
    let target = AcceptedProposalTarget::Atom {
        atom_id: atom.atom_id,
        atom_revision_id: successor.revision_id,
        structure_hash: successor
            .semantic_structure_hash()
            .map_err(|_| InvalidInput)?,
    };
    let accepted_id = RevisionId::new_v7();
    let (_, mut payloads) =
        accepted_proposal_successor(reviewed, &context, authority, accepted_id, target)?;
    payloads.push(JournalPayload::AtomRecorded(Box::new(successor.clone())));
    for row in snapshot.data_rows().filter(|row| {
        row.object_kind.as_deref() == Some("core_membership")
            && row.lifecycle.as_deref() == Some("active")
    }) {
        let Some(JournalPayload::CoreMembershipRecorded(member)) = row
            .payload_json
            .as_deref()
            .and_then(|bytes| serde_json::from_str(bytes).ok())
        else {
            return Err(Store(evertrace_store::StoreError::StoreCorrupt));
        };
        if member.active && member.atom_revision_id == loser {
            let retired = member.withdrawal_successor(
                RevisionId::new_v7(),
                successor.revision_id,
                accepted_id,
            );
            payloads.push(JournalPayload::CoreMembershipRecorded(Box::new(retired)));
        }
    }
    payload_command(context, payloads)
}

pub(crate) fn core_member_base<'a>(
    snapshot: &'a ProjectionSnapshot,
    view: &'a SemanticCurrentView,
    proposal: &RevisionProposal,
) -> Result<Option<(&'a Atom, CoreMembership, &'a evertrace_store::ObjectRow)>, HumanGovernanceError>
{
    let Some((id, base, atom, scope)) = proposal.core_member_base() else {
        return Ok(None);
    };
    let Some(atom) = view.atom_revisions.get(&atom).filter(|atom| {
        atom.authority == AtomAuthority::UserExplicit
            && scope.permits_atom(atom)
            && view.atoms.get(&atom.atom_id) == Some(*atom)
    }) else {
        return Ok(None);
    };
    let Some((row, true)) =
        evertrace_store::projections::select_object_row_rows(&snapshot.rows, &base.to_string())
            .map_err(|_| HumanGovernanceError::Store)?
    else {
        return Ok(None);
    };
    let payload = row
        .payload_json
        .as_deref()
        .ok_or(HumanGovernanceError::Store)?;
    let JournalPayload::CoreMembershipRecorded(member) =
        serde_json::from_str(payload).map_err(|_| HumanGovernanceError::Store)?
    else {
        return Ok(None);
    };
    Ok((member.core_membership_id == id
        && member.membership_revision_id == base
        && member.active
        && member.atom_revision_id == atom.revision_id
        && &member.scope_identity == scope)
        .then_some((atom, *member, row)))
}

pub(crate) fn core_replacement_current<'a>(
    snapshot: &ProjectionSnapshot,
    view: &'a SemanticCurrentView,
    proposal: &RevisionProposal,
    old: &Atom,
    base: &CoreMembership,
    at: i64,
) -> Result<Option<&'a Atom>, HumanGovernanceError> {
    let Some(revision) = proposal.core_replacement_atom() else {
        return Ok(None);
    };
    let scope = &base.scope_identity;
    let Some(candidate) = current_core_candidate(view, scope, revision, at).filter(|atom| {
        scope.matches_protected_conflict_pair(old, atom)
            && (atom.supports_revision_refs.is_empty()
                || Atom::support_closure_available(
                    Some(old.atom_id),
                    &atom.supports_revision_refs,
                    |id| {
                        let support = view.atom_revisions.get(&id)?;
                        (view.atoms.get(&support.atom_id) == Some(support)).then_some(support)
                    },
                ))
    }) else {
        return Ok(None);
    };
    if (candidate.scope == AtomScope::Global
        && !snapshot.data_rows().any(|row| {
            row.object_kind.as_deref() == Some("atom_revision")
                && row.current_revision_id.as_deref() == Some(revision.to_string().as_str())
                && row.support_state.as_deref() == Some("valid")
        }))
        || any_active_core_member(snapshot, revision, None)?
        || any_active_core_member(snapshot, old.revision_id, Some(base.core_membership_id))?
    {
        return Ok(None);
    }
    Ok(Some(candidate))
}

pub(crate) fn core_membership_already_active(
    snapshot: &ProjectionSnapshot,
    proposal: &RevisionProposal,
) -> Result<bool, HumanGovernanceError> {
    let Some((revision, _)) = proposal.core_creation() else {
        return Ok(false);
    };
    any_active_core_member(snapshot, revision, None)
}

pub(crate) fn any_active_core_member(
    snapshot: &ProjectionSnapshot,
    revision: RevisionId,
    except: Option<CoreMembershipId>,
) -> Result<bool, HumanGovernanceError> {
    for row in snapshot.data_rows().filter(|row| {
        row.object_kind.as_deref() == Some("core_membership")
            && row.lifecycle.as_deref() == Some("active")
    }) {
        let payload = row
            .payload_json
            .as_deref()
            .ok_or(HumanGovernanceError::Store)?;
        let JournalPayload::CoreMembershipRecorded(member) =
            serde_json::from_str(payload).map_err(|_| HumanGovernanceError::Store)?
        else {
            return Err(HumanGovernanceError::Store);
        };
        if member.atom_revision_id == revision && Some(member.core_membership_id) != except {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn global_atom_creation_support_current(
    snapshot: &ProjectionSnapshot,
    view: &SemanticCurrentView,
    proposal: &RevisionProposal,
) -> Result<bool, HumanGovernanceError> {
    use evertrace_domain::{purge::ObjectDeletionTarget, semantic::AtomLifecycleStatus};

    let Some(draft) = proposal.global_atom_creation_draft() else {
        return Ok(true);
    };
    if draft.supports_revision_refs.is_empty() {
        return Ok(false);
    }
    let deletions = ObjectDeletionCurrentView::from_snapshot(snapshot)
        .map_err(|_| HumanGovernanceError::Store)?;
    Ok(draft.supports_revision_refs.iter().all(|revision| {
        view.atom_revisions.get(revision).is_some_and(|atom| {
            atom.lifecycle_status == AtomLifecycleStatus::Active
                && view
                    .atoms
                    .get(&atom.atom_id)
                    .is_some_and(|current| current.revision_id == *revision)
                && !deletions.events.contains_key(&ObjectDeletionTarget::Atom {
                    atom_id: atom.atom_id,
                })
        })
    }))
}

pub(crate) fn proposal_acceptance_eligibility(
    snapshot: &ProjectionSnapshot,
    view: &SemanticCurrentView,
    proposal: &RevisionProposal,
) -> (bool, bool) {
    let reviewable =
        proposal.status.is_open() && proposal.eligibility != ProposalEligibility::AutoEligibleFull;
    let plain = reviewable
        && match &proposal.payload {
            ProposalPayload::Atom(payload) => matches!(
                payload.as_ref(),
                AtomProposalPayload::Create { .. }
                    | AtomProposalPayload::Replace { .. }
                    | AtomProposalPayload::Deprecate { .. }
                    | AtomProposalPayload::Reclassify { .. }
            ),
            ProposalPayload::Procedure(payload) => match payload.as_ref() {
                evertrace_domain::semantic::ProcedureProposalPayload::Create { .. }
                | evertrace_domain::semantic::ProcedureProposalPayload::Replace { .. } => true,
                evertrace_domain::semantic::ProcedureProposalPayload::Deprecate { .. } => {
                    current_procedure(snapshot, proposal).is_ok_and(|(cur, pub_state)| {
                        cur.is_some()
                            && matches!(
                                pub_state,
                                Some(
                                    ProcedurePublicationState::ActiveProbationary
                                        | ProcedurePublicationState::ActiveStable
                                        | ProcedurePublicationState::ReviewHold
                                        | ProcedurePublicationState::Suspended
                                )
                            )
                    })
                }
                evertrace_domain::semantic::ProcedureProposalPayload::Merge { .. } => false,
            },
            ProposalPayload::CoreMembership(payload) => matches!(
                payload.as_ref(),
                CoreMembershipProposalPayload::Create { .. }
            ),
            ProposalPayload::ReservedTarget { .. } => false,
        };
    let merge = reviewable
        && ((matches!(
            &proposal.payload,
            ProposalPayload::Atom(payload)
                if matches!(payload.as_ref(), AtomProposalPayload::Merge { .. })
        ) && RevisionProposalService
            .validate_atom_merge(view, proposal.proposal_id)
            .is_ok())
            || (proposal.procedure_merge_inputs().is_some()
                && validate_procedure_merge(snapshot, proposal).is_ok()));
    (plain, merge)
}

#[derive(Clone, Copy)]
struct AcceptanceCaptureScope {
    task_id: Option<evertrace_domain::ids::TaskId>,
    repository_id: Option<evertrace_domain::ids::RepositoryId>,
    worktree_id: Option<evertrace_domain::ids::WorktreeId>,
}

fn procedure_proposal_scope(
    snapshot: &ProjectionSnapshot,
    proposal: &RevisionProposal,
) -> Result<ProcedureScope, HumanGovernanceError> {
    let ProposalPayload::Procedure(payload) = &proposal.payload else {
        return Err(HumanGovernanceError::InvalidInput);
    };
    if let Some(draft) = payload.draft() {
        return Ok(draft.scope);
    }
    let (Some(current), _) = current_procedure(snapshot, proposal)? else {
        return Err(HumanGovernanceError::InvalidInput);
    };
    Ok(current.draft.scope)
}

fn proposal_scope(
    snapshot: &ProjectionSnapshot,
    proposal: &RevisionProposal,
    view: &SemanticCurrentView,
) -> Result<AtomScope, HumanGovernanceError> {
    match &proposal.payload {
        ProposalPayload::Atom(payload) => match payload.as_ref() {
            AtomProposalPayload::Create { draft }
            | AtomProposalPayload::Replace { draft }
            | AtomProposalPayload::Reclassify { draft } => Ok(draft.scope.clone()),
            AtomProposalPayload::Deprecate { .. } => {
                let Some(ProposalTargetId::Atom(atom_id)) = proposal.target_id else {
                    return Err(HumanGovernanceError::InvalidInput);
                };
                view.atoms
                    .get(&atom_id)
                    .map(|atom| atom.scope.clone())
                    .ok_or(HumanGovernanceError::InvalidInput)
            }
            AtomProposalPayload::Merge { draft, .. } => Ok(draft.scope.clone()),
            AtomProposalPayload::Split { .. } => Err(HumanGovernanceError::InvalidInput),
        },
        ProposalPayload::Procedure(_) => Ok(match procedure_proposal_scope(snapshot, proposal)? {
            ProcedureScope::Worktree { repository_id, .. }
            | ProcedureScope::Repository { repository_id } => AtomScope::Repository {
                repository_instance_id: repository_id,
            },
            ProcedureScope::Global => AtomScope::Global,
        }),
        ProposalPayload::CoreMembership(payload) => {
            let revision = proposal
                .core_creation()
                .map(|(atom, _)| atom)
                .or_else(|| payload.current_member_atom())
                .or_else(|| {
                    proposal
                        .core_conflict()
                        .or_else(|| proposal.core_conflict_declaration())
                        .map(|(left, _, _)| left)
                })
                .ok_or(HumanGovernanceError::InvalidInput)?;
            view.atom_revisions
                .get(&revision)
                .filter(|atom| payload.scope_identity().permits_atom(atom))
                .map(|atom| atom.scope.clone())
                .ok_or(HumanGovernanceError::InvalidInput)
        }
        ProposalPayload::ReservedTarget { .. } => Err(HumanGovernanceError::InvalidInput),
    }
}

fn acceptance_capture_scope(
    snapshot: &ProjectionSnapshot,
    proposal: &RevisionProposal,
    view: &SemanticCurrentView,
) -> Result<AcceptanceCaptureScope, HumanGovernanceError> {
    let scope = proposal_scope(snapshot, proposal, view)?;
    let mut capture = AcceptanceCaptureScope {
        task_id: None,
        repository_id: None,
        worktree_id: None,
    };
    match scope {
        AtomScope::Task { task_id } => capture.task_id = Some(task_id),
        AtomScope::Repository {
            repository_instance_id,
        } => capture.repository_id = Some(repository_instance_id),
        AtomScope::Worktree {
            repository_instance_id,
            worktree_instance_id,
        } => {
            capture.repository_id = Some(repository_instance_id);
            capture.worktree_id = Some(worktree_instance_id);
        }
        AtomScope::Global => {}
    }
    if matches!(proposal.payload, ProposalPayload::Procedure(_))
        && let ProcedureScope::Worktree {
            repository_id,
            worktree_id,
        } = procedure_proposal_scope(snapshot, proposal)?
    {
        capture.repository_id = Some(repository_id);
        capture.worktree_id = Some(worktree_id);
    }
    Ok(capture)
}

async fn authored_creation_scope_current(
    service: &crate::HumanGovernanceService,
    snapshot: &ProjectionSnapshot,
    proposal: &RevisionProposal,
) -> Result<bool, HumanGovernanceError> {
    match HumanAtomAuthoring::creation_scope_for_review(proposal) {
        Some(scope) => service.web_creation_scope_accessible(snapshot, scope).await,
        None => Ok(true),
    }
}

fn human_acceptance_capture_input(
    proposal: &RevisionProposal,
    payload: &str,
    record_id: &str,
    scope: AcceptanceCaptureScope,
) -> Result<CaptureRecordInput, HumanGovernanceError> {
    human_capture_input(
        (proposal.proposal_id, proposal.proposal_revision_id),
        payload,
        record_id,
        scope,
        ("web-acceptance", WEB_ACCEPTANCE_EVENT_MANIFEST_REF),
    )
}

fn human_capture_input(
    (proposal_id, revision): (RevisionProposalId, RevisionId),
    payload: &str,
    record_id: &str,
    scope: AcceptanceCaptureScope,
    (source, manifest): (&str, &str),
) -> Result<CaptureRecordInput, HumanGovernanceError> {
    Ok(CaptureRecordInput {
        source_local_evidence: None,
        spool_record_id: Some(record_id.into()),
        source_observation_id_hint: None,
        source_instance_id: format!("{source}:{proposal_id}"),
        source_revision: revision.to_string(),
        source_record_identity: Some(record_id.into()),
        identity_strength: Some(IdentityStrength::StableNative),
        source_kind: EvidenceSourceKind::Other,
        identity_domain: manifest.into(),
        source_ref: proposal_id.to_string(),
        session_ref: "human-governance".into(),
        turn_ref: None,
        tool_ref: None,
        source_sequence: 1,
        source_sequence_origin: Some(1),
        task_id: scope.task_id.map(|value| value.to_string()),
        repository_instance_id: scope.repository_id.map(|value| value.to_string()),
        worktree_instance_id: scope.worktree_id.map(|value| value.to_string()),
        source_byte_range: None,
        source_revision_mode: SourceRevisionMode::Append,
        previous_source_revision: None,
        close_watermark: None,
        observation_role: ObservationRole::Message,
        correlation: HostCorrelationEvidence {
            occurrence_schema_version: 1,
            host_instance_id: None,
            host_trace_lineage_id: None,
            host_lane_key: None,
            canonical_event_family: None,
            native_request_id: None,
            physical_execution_ordinal: None,
            pairing_role: ObservationRole::Message,
            field_provenance: Vec::new(),
            adapter_manifest_ref: manifest.into(),
            adapter_revision: 1,
            strong_gate_receipt_ref: None,
            admission: CorrelationAdmission::Unavailable,
            partial_correlation_ref: None,
            possible_duplicate_group_id: None,
        },
        scope_effect_claims: Vec::new(),
        lifecycle: None,
        unsupported_record_classification: None,
        source_role: SourceRole::User,
        content_trust: ContentTrust::UserStatement,
        capture_completeness: CaptureCompleteness::Complete,
        surface_eligible: !is_human_authoring_manifest(manifest),
        adapter_revision: 1,
        adapter_manifest_ref: manifest.into(),
        eligible_event_manifest_ref: manifest.into(),
        parser_revision: 1,
        canonicalization_revision: 1,
        event_time_us: Some(now_us()?),
        event_time_provenance: None,
        raw_payload: payload.as_bytes().to_vec(),
    })
}

fn current_procedure(
    snapshot: &ProjectionSnapshot,
    proposal: &RevisionProposal,
) -> Result<
    (
        Option<evertrace_domain::procedure::ProcedureRevision>,
        Option<ProcedurePublicationState>,
    ),
    HumanGovernanceError,
> {
    let Some(ProposalTargetId::Procedure(procedure_id)) = proposal.target_id else {
        return Ok((None, None));
    };
    let base = proposal
        .base_revision_id
        .ok_or(HumanGovernanceError::InvalidInput)?;
    let mut found = None;
    for row in snapshot.data_rows().filter(|row| {
        row.object_kind.as_deref() == Some("procedure_revision")
            && row.object_id.as_deref() == Some(&procedure_id.to_string())
            && row.current_revision_id.as_deref() == Some(&base.to_string())
    }) {
        let payload: JournalPayload = serde_json::from_str(
            row.payload_json
                .as_deref()
                .ok_or(HumanGovernanceError::Store)?,
        )
        .map_err(|_| HumanGovernanceError::Store)?;
        let JournalPayload::ProcedureRevisionRecorded(value) = payload else {
            return Err(HumanGovernanceError::Store);
        };
        let publication = match row.publication_state.as_deref() {
            Some("active_probationary") => ProcedurePublicationState::ActiveProbationary,
            Some("review_hold") => ProcedurePublicationState::ReviewHold,
            Some("active_stable") => ProcedurePublicationState::ActiveStable,
            Some("suspended") => ProcedurePublicationState::Suspended,
            Some("rolled_back") => ProcedurePublicationState::RolledBack,
            Some("superseded") => ProcedurePublicationState::Superseded,
            _ => return Err(HumanGovernanceError::Store),
        };
        if found.replace((*value, publication)).is_some() {
            return Err(HumanGovernanceError::Store);
        }
    }
    found
        .map(|value| (Some(value.0), Some(value.1)))
        .ok_or(HumanGovernanceError::InvalidInput)
}

fn parse_procedure_publication(
    state: Option<&str>,
) -> Result<ProcedurePublicationState, HumanGovernanceError> {
    match state {
        Some("active_probationary") => Ok(ProcedurePublicationState::ActiveProbationary),
        Some("review_hold") => Ok(ProcedurePublicationState::ReviewHold),
        Some("active_stable") => Ok(ProcedurePublicationState::ActiveStable),
        Some("suspended") => Ok(ProcedurePublicationState::Suspended),
        Some("rolled_back") => Ok(ProcedurePublicationState::RolledBack),
        Some("superseded") => Ok(ProcedurePublicationState::Superseded),
        _ => Err(HumanGovernanceError::Store),
    }
}

pub(crate) fn validate_procedure_merge(
    snapshot: &ProjectionSnapshot,
    proposal: &RevisionProposal,
) -> Result<
    Vec<(
        evertrace_domain::procedure::ProcedureRevision,
        ProcedurePublicationState,
    )>,
    HumanGovernanceError,
> {
    let (Some(ProposalTargetId::Procedure(target_id)), Some(base_revision_id)) =
        (proposal.target_id, proposal.base_revision_id)
    else {
        return Err(HumanGovernanceError::InvalidInput);
    };
    let ProposalPayload::Procedure(payload) = &proposal.payload else {
        return Err(HumanGovernanceError::InvalidInput);
    };
    let evertrace_domain::semantic::ProcedureProposalPayload::Merge {
        draft,
        merged_revision_refs,
    } = payload.as_ref()
    else {
        return Err(HumanGovernanceError::InvalidInput);
    };
    if proposal.operation != ProposalOperation::Merge
        || merged_revision_refs.len() < 2
        || !merged_revision_refs.contains(&base_revision_id)
    {
        return Err(HumanGovernanceError::InvalidInput);
    }
    let wanted: std::collections::BTreeSet<String> = merged_revision_refs
        .iter()
        .map(ToString::to_string)
        .collect();
    let mut matched = std::collections::BTreeMap::new();
    for row in snapshot.data_rows().filter(|row| {
        row.object_kind.as_deref() == Some("procedure_revision")
            && row
                .current_revision_id
                .as_deref()
                .is_some_and(|id| wanted.contains(id))
    }) {
        let payload: JournalPayload = serde_json::from_str(
            row.payload_json
                .as_deref()
                .ok_or(HumanGovernanceError::Store)?,
        )
        .map_err(|_| HumanGovernanceError::Store)?;
        let JournalPayload::ProcedureRevisionRecorded(value) = payload else {
            return Err(HumanGovernanceError::Store);
        };
        let publication = parse_procedure_publication(row.publication_state.as_deref())?;
        if matched
            .insert(value.revision_id, (*value, publication))
            .is_some()
        {
            return Err(HumanGovernanceError::Store);
        }
    }
    let mut distinct_ids = std::collections::BTreeSet::new();
    let mut results = Vec::with_capacity(merged_revision_refs.len());
    for rev_id in merged_revision_refs {
        let Some((rev, publication)) = matched.remove(rev_id) else {
            return Err(HumanGovernanceError::InvalidInput);
        };
        if !matches!(
            publication,
            ProcedurePublicationState::ActiveProbationary | ProcedurePublicationState::ActiveStable
        ) || rev.draft.kind != draft.kind
            || !rev.draft.scope.contains(&draft.scope)
            || (rev.revision_id == base_revision_id && rev.procedure_id != target_id)
        {
            return Err(HumanGovernanceError::InvalidInput);
        }
        distinct_ids.insert(rev.procedure_id);
        results.push((rev, publication));
    }
    if distinct_ids.len() < 2 {
        return Err(HumanGovernanceError::InvalidInput);
    }
    Ok(results)
}

fn prepare_edit_candidate(
    view: &SemanticCurrentView,
    original: &RevisionProposal,
    edited_payload: ProposalPayload,
    command_id: CommandId,
    created_at_us: i64,
    effective_config_hash: [u8; 32],
    identity: Option<(RevisionProposalId, RevisionId)>,
) -> Result<(RevisionProposal, JournalCommand), HumanGovernanceError> {
    let (proposal_id, proposal_revision_id) =
        identity.unwrap_or_else(|| (RevisionProposalId::new_v7(), RevisionId::new_v7()));
    let request = SubmitProposalRequest {
        target_kind: original.target_kind,
        target_id: original.target_id,
        base_revision_id: original.base_revision_id,
        operation: original.operation,
        payload: edited_payload,
        evidence_refs: original.evidence_refs.clone(),
        source_cohort_refs: original.source_cohort_refs.clone(),
        eligibility: ProposalEligibility::ManualRequired,
        created_by: ProposalCreatedBy::User,
    };
    let context = ProposalCommandContext {
        command_id,
        occurred_at_us: created_at_us,
        effective_config_hash,
        algorithm_revision: ALGORITHM_REVISION.into(),
    };
    let ProposalResolution::Revision { value, command } = RevisionProposalService
        .submit_with_identity(view, context, request, proposal_id, proposal_revision_id)
        .map_err(|_| HumanGovernanceError::InvalidInput)?
    else {
        return Err(HumanGovernanceError::InvalidInput);
    };
    original
        .validate_edit_candidate(&value)
        .map_err(|_| HumanGovernanceError::InvalidInput)?;
    Ok((*value, command))
}

struct EditedAcceptanceInput<'a> {
    snapshot: &'a ProjectionSnapshot,
    view: &'a SemanticCurrentView,
    original: &'a RevisionProposal,
    reviewed: &'a RevisionProposal,
    acceptance: AtomAcceptanceContext,
    command_context: ProposalCommandContext,
    effective_config_hash: [u8; 32],
    global_promotion: &'a GlobalPromotionConfig,
}

fn compose_edited_acceptance(
    input: EditedAcceptanceInput<'_>,
) -> Result<Vec<evertrace_store::JournalEventDraft>, HumanGovernanceError> {
    let ProposalResolution::Revision {
        command: supersede, ..
    } = RevisionProposalService
        .revise_status(
            input.view,
            input.command_context.clone(),
            input.original.proposal_id,
            ProposalStatus::Superseded,
            Vec::new(),
            Some("human_edit_superseded".into()),
        )
        .map_err(|_| HumanGovernanceError::InvalidInput)?
    else {
        return Err(HumanGovernanceError::Store);
    };
    let (rebuilt, pending) = prepare_edit_candidate(
        input.view,
        input.original,
        input.reviewed.payload.clone(),
        input.command_context.command_id,
        input.reviewed.created_at_us,
        input.effective_config_hash,
        Some((
            input.reviewed.proposal_id,
            input.reviewed.proposal_revision_id,
        )),
    )?;
    if rebuilt != *input.reviewed {
        return Err(HumanGovernanceError::Store);
    }
    let mut edited_view = input.view.clone();
    edited_view
        .proposals
        .insert(input.reviewed.proposal_id, input.reviewed.clone());
    edited_view
        .proposal_revisions
        .insert(input.reviewed.proposal_revision_id, input.reviewed.clone());
    let accepted = match &input.reviewed.payload {
        ProposalPayload::Atom(_) => {
            RevisionProposalService
                .accept_edited(
                    &edited_view,
                    input.command_context,
                    input.reviewed.proposal_id,
                    input.acceptance,
                    input.original,
                )
                .map_err(|_| HumanGovernanceError::InvalidInput)?
                .command
        }
        ProposalPayload::Procedure(_) => {
            let (current, publication) = current_procedure(input.snapshot, input.reviewed)?;
            let accepted = accept_procedure_edited(
                &edited_view,
                input.command_context,
                input.reviewed.proposal_id,
                EditedProcedureAcceptance {
                    source: input.acceptance,
                    original: input.original,
                },
                current.as_ref(),
                publication,
                input.global_promotion,
            )
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
            match accepted {
                ProcedureAcceptanceResolution::Command { command, .. }
                | ProcedureAcceptanceResolution::AcceptedExisting { command, .. } => command,
                ProcedureAcceptanceResolution::NoDelta => {
                    return Err(HumanGovernanceError::Store);
                }
            }
        }
        ProposalPayload::CoreMembership(_) | ProposalPayload::ReservedTarget { .. } => {
            return Err(HumanGovernanceError::InvalidInput);
        }
    };
    let mut events = supersede.events().to_vec();
    events.extend(pending.events().iter().cloned());
    events.extend(accepted.events().iter().cloned());
    Ok(events)
}

fn web_disposition_status(waiting_on: Option<ProposalWaitingOn>) -> (ProposalStatus, &'static str) {
    if waiting_on.is_some() {
        (ProposalStatus::Deferred, "web_deferred")
    } else {
        (ProposalStatus::Rejected, "web_rejected")
    }
}

fn web_disposition_cause(frontier: u64, digest: &str) -> String {
    format!("web-proposal-review:{frontier}:{digest}")
}

fn web_acceptance_outcome(
    committed: &evertrace_store::CommittedCommand,
    proposal: &RevisionProposal,
    matches_intent: impl Fn(&WebAcceptanceIntent) -> bool,
) -> Option<HumanActionOutcome> {
    committed
        .payloads
        .iter()
        .zip(&committed.event_ids)
        .find_map(|(payload, event)| {
            let JournalPayload::RevisionProposalRecorded(value) = payload else {
                return None;
            };
            if valid_web_accepted_candidate(&committed.payloads, proposal, value, &matches_intent) {
                return Some(HumanActionOutcome::Applied {
                    current_revision_ref: value.proposal_revision_id.to_string(),
                    audit_event_ref: event.clone(),
                });
            }
            None
        })
}

fn valid_web_accepted_candidate(
    payloads: &[JournalPayload],
    original: &RevisionProposal,
    accepted: &RevisionProposal,
    matches_intent: impl Fn(&WebAcceptanceIntent) -> bool,
) -> bool {
    let Some(audit) = &accepted.acceptance else {
        return false;
    };
    let ProposalAcceptanceAuthority::WebAcceptance { intent, .. } = &audit.authority_basis else {
        return false;
    };
    if accepted.status != ProposalStatus::Accepted || !matches_intent(intent) {
        return false;
    }
    if intent.edit().is_none() {
        return accepted.proposal_id == original.proposal_id
            && audit.reviewed_proposal_revision_id == original.proposal_revision_id
            && audit.reviewed_fingerprint == original.fingerprint;
    }
    payloads.iter().any(|payload| matches!(payload, JournalPayload::RevisionProposalRecorded(edited)
        if edited.proposal_id == accepted.proposal_id && edited.proposal_revision_id == audit.reviewed_proposal_revision_id
            && edited.fingerprint == audit.reviewed_fingerprint && intent.matches_reviewed(original, edited)))
}

fn verify_acceptance_payload_cohort(
    payloads: &[JournalPayload],
    verified: &crate::capture::VerifiedCapture,
    reviewed: &RevisionProposal,
    expected_web_intent: &WebAcceptanceIntent,
) -> Result<RevisionProposal, HumanGovernanceError> {
    let mut receipt_count = 0;
    let mut observation_count = 0;
    let mut watermark_count = 0;
    for payload in payloads {
        match payload {
            JournalPayload::SourceReceiptRecorded(value) if value.as_ref() == &verified.receipt => {
                receipt_count += 1;
            }
            JournalPayload::SourceObservationRecorded(value)
                if value.as_ref() == &verified.observation =>
            {
                observation_count += 1;
            }
            JournalPayload::SourceIngestWatermark(value)
                if value
                    == &SourceIngestWatermark {
                        source_instance_id: verified.body.source_instance_id.clone(),
                        source_revision: verified.body.source_revision.clone(),
                        source_sequence: 1,
                        confirmed_prefix_digest: None,
                        earlier_prefix: None,
                    } =>
            {
                watermark_count += 1;
            }
            _ => {}
        }
    }
    if receipt_count != 1 || observation_count != 1 || watermark_count != 1 {
        return Err(HumanGovernanceError::Store);
    }
    if payloads
        .iter()
        .filter(|payload| matches!(payload, JournalPayload::SourceReceiptRecorded(_)))
        .count()
        != 1
        || payloads
            .iter()
            .filter(|payload| matches!(payload, JournalPayload::SourceObservationRecorded(_)))
            .count()
            != 1
        || payloads
            .iter()
            .filter(|payload| matches!(payload, JournalPayload::SourceIngestWatermark(_)))
            .count()
            != 1
    {
        return Err(HumanGovernanceError::Store);
    }
    let accepted = payloads
        .iter()
        .filter_map(|payload| {
            let JournalPayload::RevisionProposalRecorded(value) = payload else {
                return None;
            };
            let audit = value.acceptance.as_ref()?;
            let source = verified.observation.source_observation_id;
            if value.status != ProposalStatus::Accepted
                || audit.acceptance_event_ref != source.to_string()
            {
                return None;
            }
            let matches = match &audit.authority_basis {
                ProposalAcceptanceAuthority::WebAcceptance {
                    user_source_observation_ref,
                    ..
                } => {
                    *user_source_observation_ref == source
                        && valid_web_accepted_candidate(payloads, reviewed, value, |saved| {
                            saved == expected_web_intent
                        })
                }
                _ => false,
            };
            matches.then_some(value.as_ref())
        })
        .collect::<Vec<_>>();
    let [accepted] = accepted.as_slice() else {
        return Err(HumanGovernanceError::Store);
    };
    Ok((*accepted).clone())
}

pub(crate) fn command_context(
    request_id: RequestId,
    effective_config_hash: [u8; 32],
) -> Result<ProposalCommandContext, HumanGovernanceError> {
    Ok(ProposalCommandContext {
        command_id: CommandId::from_uuid(request_id.as_uuid())
            .map_err(|_| HumanGovernanceError::InvalidInput)?,
        occurred_at_us: now_us()?,
        effective_config_hash,
        algorithm_revision: ALGORITHM_REVISION.into(),
    })
}

pub(crate) fn now_us() -> Result<i64, HumanGovernanceError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|value| i64::try_from(value.as_micros()).ok())
        .ok_or(HumanGovernanceError::Store)
}
