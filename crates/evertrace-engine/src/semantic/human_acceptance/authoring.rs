use super::*;
use evertrace_domain::semantic::{
    Atom, HumanAtomAuthoring, HumanAuthoringTarget, ProposalTargetKind,
};

impl HumanAcceptanceService {
    pub async fn submit_web_authoring(
        &self,
        service: &crate::HumanGovernanceService,
        request: RequestId,
        frontier: u64,
        intent: HumanAtomAuthoring,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        let conflict = || HumanActionOutcome::Conflict {
            current_revision_ref: None,
        };
        let Some(runtime) = &self.runtime_snapshot else {
            return Ok(HumanActionOutcome::Unavailable {
                reason: "web_proposal_source_unavailable",
            });
        };
        let command_id = CommandId::from_uuid(request.as_uuid())
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        let id = authored_proposal_id(command_id)?;
        if let Some(previous) = self
            .writer
            .committed_command(command_id)
            .await
            .map_err(|_| HumanGovernanceError::Store)?
        {
            return Ok(
                match self
                    .authoring_outcome(service, &previous, id, intent.target(), Some(&intent))
                    .await?
                {
                    HumanActionOutcome::Applied {
                        current_revision_ref,
                        ..
                    } => HumanActionOutcome::NoDelta {
                        current_revision_ref,
                    },
                    _ => conflict(),
                },
            );
        }
        let target_ref = match intent.target() {
            HumanAuthoringTarget::Correct(_, revision) => Some(revision.to_string()),
            HumanAuthoringTarget::Create(
                evertrace_domain::semantic::HumanCreationScope::Task { task_id },
            ) => Some(task_id.to_string()),
            HumanAuthoringTarget::Create(
                evertrace_domain::semantic::HumanCreationScope::Repository { .. },
            ) => None,
        };
        let snapshot = self
            .writer
            .authoring_snapshot(
                target_ref,
                std::time::Instant::now() + std::time::Duration::from_secs(5),
            )
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        if snapshot.frontier != frontier {
            return Ok(conflict());
        }
        let view = SemanticCurrentView::from_snapshot(&snapshot)
            .map_err(|_| HumanGovernanceError::Store)?;
        let base = authoring_base(&view, intent.target());
        let Some(scope) = authoring_scope(service, &snapshot, &intent, base).await? else {
            return Ok(conflict());
        };
        let valid = match &intent {
            HumanAtomAuthoring::Correct(value) => base
                .and_then(|base| value.replacement_value(base))
                .is_some(),
            HumanAtomAuthoring::Create(value) => value.value().is_some(),
        };
        if !valid {
            return Ok(HumanActionOutcome::Unavailable {
                reason: "invalid_atom_proposal",
            });
        }
        let revision = RevisionId::new_v7();
        let canonical = intent
            .canonical(id, revision)
            .ok_or(HumanGovernanceError::InvalidInput)?;
        let (instance, prefix, manifest) = intent.capture_identity();
        let record_name = format!("{prefix}-{id}-{revision}");
        let capture_scope = AcceptanceCaptureScope {
            task_id: scope.task_id(),
            repository_id: scope.repository_id(),
            worktree_id: scope.worktree_id(),
        };
        let Some(verified) = capture_verified_human_input(
            runtime,
            command_id,
            (id, revision),
            &canonical,
            &record_name,
            capture_scope,
            (instance, manifest),
        )?
        else {
            return Ok(HumanActionOutcome::Unavailable {
                reason: "authoring_source_not_exact",
            });
        };
        let Some(batch) = self.web_authoring_command(
            &snapshot,
            &view,
            (base, &scope),
            (id, revision),
            &intent,
            &verified,
        )?
        else {
            return Ok(conflict());
        };
        self.commit_authored_batch(batch, command_id, frontier, |previous| {
            authoring_result(previous, id, intent.target(), Some(&intent)).map(|(_, out)| out)
        })
        .await
    }

    pub async fn submit_web_procedure_seed(
        &self,
        service: &crate::HumanGovernanceService,
        request: RequestId,
        frontier: u64,
        intent: evertrace_domain::semantic::HumanProcedureSeed,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        let conflict = || HumanActionOutcome::Conflict {
            current_revision_ref: None,
        };
        let Some(runtime) = &self.runtime_snapshot else {
            return Ok(HumanActionOutcome::Unavailable {
                reason: "web_proposal_source_unavailable",
            });
        };
        let command_id = CommandId::from_uuid(request.as_uuid())
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        let id = authored_proposal_id(command_id)?;
        let repo_scope = evertrace_domain::semantic::HumanCreationScope::Repository {
            repository_instance_id: intent.repository_instance_id,
        };
        if let Some(previous) = self
            .writer
            .committed_command(command_id)
            .await
            .map_err(|_| HumanGovernanceError::Store)?
        {
            return Ok(
                match self
                    .authoring_outcome(
                        service,
                        &previous,
                        id,
                        HumanAuthoringTarget::Create(repo_scope),
                        None,
                    )
                    .await?
                {
                    HumanActionOutcome::Applied {
                        current_revision_ref,
                        ..
                    } => HumanActionOutcome::NoDelta {
                        current_revision_ref,
                    },
                    _ => conflict(),
                },
            );
        }
        let snapshot = self
            .writer
            .authoring_snapshot(
                None,
                std::time::Instant::now() + std::time::Duration::from_secs(5),
            )
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        if snapshot.frontier != frontier
            || !service
                .web_creation_scope_accessible(&snapshot, repo_scope)
                .await?
        {
            return Ok(conflict());
        }
        if intent
            .draft(evertrace_domain::ids::SourceObservationId::from_digest(
                [0u8; 32],
            ))
            .is_none()
        {
            return Ok(HumanActionOutcome::Unavailable {
                reason: "invalid_procedure_seed",
            });
        }
        let revision = RevisionId::new_v7();
        let canonical = intent
            .canonical(id, revision)
            .ok_or(HumanGovernanceError::InvalidInput)?;
        let record_name = format!("human-proc-seed-{id}-{revision}");
        let capture_scope = AcceptanceCaptureScope {
            task_id: None,
            repository_id: Some(intent.repository_instance_id),
            worktree_id: None,
        };
        let Some(verified) = capture_verified_human_input(
            runtime,
            command_id,
            (id, revision),
            &canonical,
            &record_name,
            capture_scope,
            (
                "human-procedure-seed",
                evertrace_domain::semantic::HUMAN_PROCEDURE_SEED_MANIFEST,
            ),
        )?
        .filter(|v| intent.capture_matches(id, revision, &v.receipt, &v.observation)) else {
            return Ok(HumanActionOutcome::Unavailable {
                reason: "authoring_source_not_exact",
            });
        };
        let source = verified.observation.source_observation_id;
        let Some(draft) = intent.draft(source) else {
            return Ok(HumanActionOutcome::Unavailable {
                reason: "invalid_procedure_seed",
            });
        };
        let view = SemanticCurrentView::from_snapshot(&snapshot)
            .map_err(|_| HumanGovernanceError::Store)?;
        let req = SubmitProposalRequest {
            target_kind: ProposalTargetKind::Procedure,
            target_id: None,
            base_revision_id: None,
            operation: ProposalOperation::Create,
            evidence_refs: vec![source.to_string()],
            payload: ProposalPayload::Procedure(Box::new(
                evertrace_domain::semantic::ProcedureProposalPayload::Create { draft },
            )),
            source_cohort_refs: vec![source.to_string()],
            eligibility: ProposalEligibility::ManualRequired,
            created_by: ProposalCreatedBy::User,
        };
        let Some(batch) =
            self.build_authored_command(&snapshot, &view, (id, revision), req, &verified)?
        else {
            return Ok(conflict());
        };
        self.commit_authored_batch(batch, command_id, frontier, |previous| {
            authoring_result(previous, id, HumanAuthoringTarget::Create(repo_scope), None)
                .map(|(_, out)| out)
        })
        .await
    }

    async fn commit_authored_batch<F>(
        &self,
        batch: JournalCommand,
        command_id: CommandId,
        frontier: u64,
        extract: F,
    ) -> Result<HumanActionOutcome, HumanGovernanceError>
    where
        F: FnOnce(&evertrace_store::CommittedCommand) -> Option<HumanActionOutcome>,
    {
        match self
            .writer
            .commit_if_frontier(batch, now_us()?, frontier)
            .await
        {
            Ok(_) => {
                let previous = self
                    .writer
                    .committed_command(command_id)
                    .await
                    .map_err(|_| HumanGovernanceError::Store)?
                    .ok_or(HumanGovernanceError::Store)?;
                extract(&previous).ok_or(HumanGovernanceError::Store)
            }
            Err(
                crate::WriterActorError::StaleFrontier
                | crate::WriterActorError::IdempotencyConflict,
            ) => Ok(HumanActionOutcome::Conflict {
                current_revision_ref: None,
            }),
            Err(_) => Err(HumanGovernanceError::Store),
        }
    }

    fn build_authored_command(
        &self,
        snapshot: &ProjectionSnapshot,
        view: &SemanticCurrentView,
        (id, revision): (RevisionProposalId, RevisionId),
        request: SubmitProposalRequest,
        verified: &crate::capture::VerifiedCapture,
    ) -> Result<Option<JournalCommand>, HumanGovernanceError> {
        let context = ProposalCommandContext {
            command_id: verified.body.command_id,
            occurred_at_us: verified.receipt.recorded_at_us,
            effective_config_hash: self.effective_config_hash,
            algorithm_revision: ALGORITHM_REVISION.into(),
        };
        let ProposalResolution::Revision { value, command } = RevisionProposalService
            .submit_with_identity(view, context, request, id, revision)
            .map_err(|_| HumanGovernanceError::Store)?
        else {
            return Ok(None);
        };
        if matches!(
            deletion_admission(snapshot, view, &value)?,
            ObjectDeletionCandidateAdmission::FixedSuppression
        ) {
            return Ok(None);
        }
        let mut events = capture_event_drafts(
            verified,
            None,
            self.effective_config_hash,
            ALGORITHM_REVISION,
        )
        .map_err(|_| HumanGovernanceError::Store)?;
        events.extend_from_slice(command.events());
        JournalCommand::new(command.command_id(), events)
            .map(Some)
            .map_err(|_| HumanGovernanceError::Store)
    }

    pub async fn reviewed_web_authoring_outcome(
        &self,
        service: &crate::HumanGovernanceService,
        request: RequestId,
        target: HumanAuthoringTarget,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        let id = CommandId::from_uuid(request.as_uuid())
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        let Some(committed) = self
            .writer
            .committed_command(id)
            .await
            .map_err(|_| HumanGovernanceError::Store)?
        else {
            return Ok(HumanActionOutcome::Unknown);
        };
        self.authoring_outcome(service, &committed, authored_proposal_id(id)?, target, None)
            .await
    }

    async fn authoring_outcome(
        &self,
        service: &crate::HumanGovernanceService,
        committed: &evertrace_store::CommittedCommand,
        id: RevisionProposalId,
        target: HumanAuthoringTarget,
        expected: Option<&HumanAtomAuthoring>,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        let Some((proposal, outcome)) = authoring_result(committed, id, target, expected) else {
            return Ok(HumanActionOutcome::Unknown);
        };
        let snapshot = self
            .writer
            .authoring_snapshot(
                Some(proposal.proposal_revision_id.to_string()),
                std::time::Instant::now() + std::time::Duration::from_secs(5),
            )
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        if !service.proposal_accessible(&snapshot, proposal).await? {
            return Ok(HumanActionOutcome::Unknown);
        }
        Ok(outcome)
    }

    fn web_authoring_command(
        &self,
        snapshot: &ProjectionSnapshot,
        view: &SemanticCurrentView,
        (base, scope): (Option<&Atom>, &AtomScope),
        (id, revision): (RevisionProposalId, RevisionId),
        intent: &HumanAtomAuthoring,
        verified: &crate::capture::VerifiedCapture,
    ) -> Result<Option<JournalCommand>, HumanGovernanceError> {
        if !intent.capture_matches(
            scope,
            id,
            revision,
            &verified.receipt,
            &verified.observation,
        ) {
            return Err(HumanGovernanceError::Store);
        }
        let source = verified.observation.source_observation_id;
        let Some(payload) = intent.payload(base, source, verified.receipt.recorded_at_us) else {
            return Ok(None);
        };
        let (AtomProposalPayload::Replace { draft } | AtomProposalPayload::Create { draft }) =
            &payload
        else {
            return Err(HumanGovernanceError::Store);
        };
        let request = SubmitProposalRequest {
            target_kind: ProposalTargetKind::Atom,
            target_id: base.map(|base| ProposalTargetId::Atom(base.atom_id)),
            base_revision_id: base.map(|base| base.revision_id),
            operation: intent.operation(),
            evidence_refs: draft.evidence_refs.clone(),
            payload: ProposalPayload::Atom(Box::new(payload)),
            source_cohort_refs: vec![source.to_string()],
            eligibility: ProposalEligibility::ManualRequired,
            created_by: ProposalCreatedBy::User,
        };
        self.build_authored_command(snapshot, view, (id, revision), request, verified)
    }
}

fn capture_verified_human_input(
    runtime: &evertrace_capture::RuntimeSnapshot,
    command_id: CommandId,
    (id, revision): (RevisionProposalId, RevisionId),
    canonical: &str,
    record_name: &str,
    capture_scope: AcceptanceCaptureScope,
    identity: (&str, &str),
) -> Result<Option<crate::capture::VerifiedCapture>, HumanGovernanceError> {
    let input = human_capture_input(
        (id, revision),
        canonical,
        record_name,
        capture_scope,
        identity,
    )?;
    let data_dir = runtime
        .data_dir()
        .map_err(|_| HumanGovernanceError::Store)?;
    let fence = MaintenanceFence::open(data_dir).map_err(|_| HumanGovernanceError::Store)?;
    let _maintenance = fence.shared().map_err(|_| HumanGovernanceError::Store)?;
    let cas = CasStore::open(runtime.cas_dir.clone()).map_err(|_| HumanGovernanceError::Store)?;
    let key = DeviceKeyStore::new(runtime.device_key_dir.clone())
        .load()
        .map_err(|_| HumanGovernanceError::Store)?;
    let record = prepare_direct_record(runtime, &cas, &key, input, command_id)
        .map_err(|_| HumanGovernanceError::Store)?;
    let verified = verify_capture_record(&record, &cas).map_err(|_| HumanGovernanceError::Store)?;
    Ok(HumanAtomAuthoring::exact_capture(&verified.receipt).then_some(verified))
}

fn authoring_base(view: &SemanticCurrentView, target: HumanAuthoringTarget) -> Option<&Atom> {
    match target {
        HumanAuthoringTarget::Correct(id, revision) => view
            .atoms
            .get(&id)
            .filter(|atom| atom.revision_id == revision),
        HumanAuthoringTarget::Create(_) => None,
    }
}

async fn authoring_scope(
    service: &crate::HumanGovernanceService,
    snapshot: &ProjectionSnapshot,
    intent: &HumanAtomAuthoring,
    base: Option<&Atom>,
) -> Result<Option<AtomScope>, HumanGovernanceError> {
    let Some(scope) = intent.scope(base) else {
        return Ok(None);
    };
    let accessible = match intent.target() {
        HumanAuthoringTarget::Correct(id, revision) => {
            service
                .web_current_object_accessible(
                    snapshot,
                    "atom_revision",
                    &id.to_string(),
                    &revision.to_string(),
                )
                .await?
        }
        HumanAuthoringTarget::Create(scope) => {
            service
                .web_creation_scope_accessible(snapshot, scope)
                .await?
        }
    };
    Ok(accessible.then_some(scope))
}

fn authored_proposal_id(command_id: CommandId) -> Result<RevisionProposalId, HumanGovernanceError> {
    RevisionProposalId::from_uuid(command_id.as_uuid())
        .map_err(|_| HumanGovernanceError::InvalidInput)
}

fn authoring_result<'a>(
    committed: &'a evertrace_store::CommittedCommand,
    id: RevisionProposalId,
    target: HumanAuthoringTarget,
    expected: Option<&HumanAtomAuthoring>,
) -> Option<(&'a RevisionProposal, HumanActionOutcome)> {
    let got_source = committed.payloads.iter().any(|payload| matches!(payload, JournalPayload::SourceReceiptRecorded(value)
        if is_human_authoring_manifest(&value.eligible_event_manifest_ref) && value.source_ref == id.to_string()));
    if !got_source {
        return None;
    }
    committed
        .payloads
        .iter()
        .zip(&committed.event_ids)
        .find_map(|(payload, event)| {
            let JournalPayload::RevisionProposalRecorded(proposal) = payload else {
                return None;
            };
            let matches = if let Some(intent) = HumanAtomAuthoring::from_pending(proposal) {
                proposal.proposal_id == id
                    && intent.target() == target
                    && expected.is_none_or(|value| *value == intent)
            } else {
                expected.is_none()
                    && proposal.proposal_id == id
                    && proposal.created_by == ProposalCreatedBy::User
                    && matches!(
                        (&proposal.payload, target),
                        (
                            ProposalPayload::Procedure(pl),
                            HumanAuthoringTarget::Create(
                                evertrace_domain::semantic::HumanCreationScope::Repository {
                                    repository_instance_id,
                                }
                            )
                        ) if matches!(
                            pl.as_ref(),
                            evertrace_domain::semantic::ProcedureProposalPayload::Create { draft }
                                if draft.scope
                                    == evertrace_domain::procedure::ProcedureScope::Repository {
                                        repository_id: repository_instance_id,
                                    }
                        )
                    )
            };
            matches.then(|| {
                (
                    proposal.as_ref(),
                    HumanActionOutcome::Applied {
                        current_revision_ref: proposal.proposal_revision_id.to_string(),
                        audit_event_ref: event.clone(),
                    },
                )
            })
        })
}
