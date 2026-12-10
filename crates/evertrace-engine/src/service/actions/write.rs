use super::*;
use crate::semantic::{current_core_candidate, human_acceptance::any_active_core_member};

impl McpActionService {
    pub(super) async fn capture_annotation(
        &self,
        request_id: RequestId,
        binding: &McpResolvedScope,
        input: String,
        (task_ref, repository_ref, worktree_ref): (Option<String>, Option<String>, Option<String>),
    ) -> Result<Option<evertrace_domain::ids::SourceObservationId>, McpServiceError> {
        let event_time_us = unix_time_us_for_mcp();
        let sequence = u64::try_from(event_time_us).unwrap_or(u64::MAX);
        let record_key = request_id.to_string();
        let source_instance_text = format!("evertrace-mcp-{record_key}");
        let source_revision_text = format!("mcp-v1-{record_key}");
        let source_instance =
            SourceInstanceId::parse(&source_instance_text).map_err(|_| McpServiceError::Store)?;
        let source_revision =
            SourceRevision::parse(&source_revision_text).map_err(|_| McpServiceError::Store)?;
        let source_record_identity =
            SourceRecordIdentity::parse(&record_key).map_err(|_| McpServiceError::Store)?;
        let observation_id =
            source_observation_id(&source_instance, &source_revision, &source_record_identity)
                .map_err(|_| McpServiceError::Store)?;
        let (session_ref, turn_ref, tool_ref) = binding.anchor.as_ref().map_or_else(
            || {
                (
                    format!("mcp-unanchored-{record_key}"),
                    None,
                    Some(record_key.clone()),
                )
            },
            |anchor| {
                (
                    anchor.session_id.clone(),
                    Some(anchor.turn_id.clone()),
                    Some(anchor.tool_use_id.clone()),
                )
            },
        );
        let capture = CaptureRecordInput {
            source_local_evidence: None,
            spool_record_id: Some(format!("mcp-{record_key}")),
            source_observation_id_hint: Some(observation_id.to_string()),
            source_instance_id: source_instance_text,
            source_revision: source_revision_text,
            source_record_identity: Some(record_key.clone()),
            identity_strength: Some(IdentityStrength::StableNative),
            source_kind: EvidenceSourceKind::Other,
            identity_domain: "evertrace-mcp-v1".into(),
            source_ref: format!("evertrace-mcp-{record_key}"),
            session_ref,
            turn_ref,
            tool_ref,
            source_sequence: sequence,
            source_sequence_origin: Some(sequence),
            task_id: task_ref,
            repository_instance_id: repository_ref,
            worktree_instance_id: worktree_ref,
            source_byte_range: None,
            source_revision_mode: SourceRevisionMode::Append,
            previous_source_revision: None,
            close_watermark: Some(sequence),
            observation_role: ObservationRole::Result,
            correlation: HostCorrelationEvidence {
                occurrence_schema_version: 1,
                host_instance_id: None,
                host_trace_lineage_id: None,
                host_lane_key: None,
                canonical_event_family: None,
                native_request_id: None,
                physical_execution_ordinal: None,
                pairing_role: ObservationRole::Result,
                field_provenance: Vec::new(),
                adapter_manifest_ref: "evertrace-mcp-v1".into(),
                adapter_revision: 1,
                strong_gate_receipt_ref: None,
                admission: CorrelationAdmission::Unavailable,
                partial_correlation_ref: None,
                possible_duplicate_group_id: None,
            },
            scope_effect_claims: Vec::new(),
            lifecycle: None,
            unsupported_record_classification: None,
            source_role: SourceRole::Assistant,
            content_trust: ContentTrust::AgentClaim,
            capture_completeness: CaptureCompleteness::Complete,
            surface_eligible: input.len() <= evertrace_domain::evidence::MAX_EVIDENCE_SURFACE_BYTES,
            adapter_revision: 1,
            adapter_manifest_ref: "evertrace-mcp-v1".into(),
            eligible_event_manifest_ref: "evertrace-mcp-add-v1".into(),
            parser_revision: 1,
            canonicalization_revision: 1,
            event_time_us: Some(event_time_us),
            event_time_provenance: None,
            raw_payload: input.into_bytes(),
        };
        let mut runtime = CaptureRuntime::open(self.runtime_snapshot.clone())
            .map_err(|_| McpServiceError::Store)?;
        let outcome = runtime
            .capture(capture)
            .map_err(|_| McpServiceError::Store)?;
        let CaptureOutcome::Durable { .. } = outcome else {
            return Ok(None);
        };
        drop(runtime);
        let mut ingestor = EvidenceIngestor::new(
            self.runtime_snapshot.clone(),
            self.writer.clone(),
            self.runtime_snapshot.effective_config_hash,
            "s20-mcp-v1",
        )
        .map_err(|_| McpServiceError::Store)?;
        if let Some(config) = &self.operation_config {
            ingestor = ingestor.with_operation_config(std::sync::Arc::clone(config));
        }
        ingestor
            .drain_observations_once(&[observation_id])
            .await
            .map_err(|_| McpServiceError::Store)?;
        Ok(Some(observation_id))
    }

    pub(super) async fn add(
        &self,
        request_id: RequestId,
        scope: McpRequestScope,
        input: String,
        refs: Vec<String>,
    ) -> Result<McpServiceResult, McpServiceError> {
        let anchor_task = scope.anchor.task_id;
        if refs.iter().any(|reference| {
            reference.starts_with("task:")
                && reference.parse::<evertrace_domain::ids::TaskId>().is_err()
        }) {
            return Ok(unresolved_add(request_id, &scope));
        }
        let ref_tasks = refs
            .iter()
            .filter(|reference| reference.starts_with("task:"))
            .map(|reference| reference.parse())
            .collect::<Result<BTreeSet<evertrace_domain::ids::TaskId>, _>>()
            .map_err(|_| McpServiceError::Store)?;
        let ref_task = (ref_tasks.len() == 1)
            .then(|| ref_tasks.iter().next().copied())
            .flatten();
        let task_id = match (anchor_task, ref_task, ref_tasks.is_empty()) {
            (Some(task), None, true) => Some(task),
            (Some(task), Some(reference), false) if task == reference => Some(task),
            (None, Some(reference), false) => Some(reference),
            (None, None, true) if scope.anchor.repository_id.is_some() => None,
            _ => return Ok(unresolved_add(request_id, &scope)),
        };
        if let Some(task_id) = task_id {
            let snapshot = self
                .writer
                .project()
                .await
                .map_err(|_| McpServiceError::Store)?;
            let task_ref = task_id.to_string();
            let mut task_rows = snapshot.rows.iter().filter(|row| {
                row.object_kind.as_deref() == Some("task")
                    && row.object_id.as_deref() == Some(task_ref.as_str())
                    && row.lifecycle.as_deref() == Some("active")
            });
            let Some(task_row) = task_rows.next() else {
                return Ok(unresolved_add(request_id, &scope));
            };
            let task_payload = task_row
                .payload_json
                .as_deref()
                .and_then(|value| serde_json::from_str::<JournalPayload>(value).ok());
            let JournalPayload::TaskRecorded(task) =
                task_payload.as_ref().ok_or(McpServiceError::Store)?
            else {
                return Err(McpServiceError::Store);
            };
            let scope_matches = task_membership_matches(
                &task.scope_memberships,
                scope.anchor.repository_id,
                scope.anchor.worktree_id,
            );
            if task_rows.next().is_some() || !scope_matches {
                return Ok(unresolved_add(request_id, &scope));
            }
        }
        let Some(observation_id) = self
            .capture_annotation(
                request_id,
                &scope.binding,
                input,
                (
                    task_id.map(|id| id.to_string()),
                    scope.anchor.repository_id.map(|id| id.to_string()),
                    scope.anchor.worktree_id.map(|id| id.to_string()),
                ),
            )
            .await?
        else {
            return Ok(empty_result(
                request_id,
                McpServiceStatus::Partial,
                &scope_label(&scope),
                "unknown",
                ["capture_degraded"],
            ));
        };
        let obs_ref = observation_id.to_string();
        let proposal_ref = self
            .queue_manual_atom_proposal(&scope, task_id, observation_id)
            .await?;
        let proposal_created = proposal_ref.is_some();
        let details = serde_json::to_string(&AddResultDetails {
            authorization_status: "unverified",
            proposal_created,
            proposal_ref: proposal_ref.clone(),
        })
        .map_err(|_| McpServiceError::Store)?;
        let (completeness, warnings, next_refs) = if let Some(prop_ref) = proposal_ref {
            (
                "proposal_only",
                vec!["pending_human_review".into()],
                vec![prop_ref],
            )
        } else {
            ("l0_only", vec!["no_atom_emitted".into()], Vec::new())
        };
        let item_scope = task_id
            .map(|id| id.to_string())
            .or_else(|| scope.anchor.repository_id.map(|id| id.to_string()));
        Ok(McpServiceResult {
            request_id,
            status: McpServiceStatus::Ok,
            scope: scope_label(&scope),
            freshness: "current".into(),
            completeness: completeness.into(),
            items: vec![McpServiceItem {
                partition: McpItemPartition::Evidence,
                kind: "source_observation".into(),
                object_ref: Some(obs_ref),
                object_revision_ref: None,
                source_revision_ref: Some(format!("mcp-v1-{request_id}")),
                scope: item_scope,
                applicability: None,
                authority: None,
                content_trust: ContentTrust::AgentClaim,
                capture_completeness: Some("complete".into()),
                instruction_authority: InstructionAuthority::None,
                text: Some(details),
            }],
            warnings,
            truncated: false,
            next_refs,
        })
    }

    async fn queue_manual_atom_proposal(
        &self,
        scope: &McpRequestScope,
        task_id: Option<evertrace_domain::ids::TaskId>,
        observation_id: evertrace_domain::ids::SourceObservationId,
    ) -> Result<Option<String>, McpServiceError> {
        let atom_scope = if let Some(repository_instance_id) = scope.anchor.repository_id {
            evertrace_domain::semantic::AtomScope::Repository {
                repository_instance_id,
            }
        } else if let Some(task_id) = task_id {
            evertrace_domain::semantic::AtomScope::Task { task_id }
        } else {
            return Ok(None);
        };
        let snapshot = self
            .writer
            .project()
            .await
            .map_err(|_| McpServiceError::Store)?;
        let protected_text = snapshot
            .rows
            .iter()
            .filter(|row| row.object_kind.as_deref() == Some("evidence_surface"))
            .filter_map(|row| row.payload_json.as_deref())
            .filter_map(|json| serde_json::from_str::<JournalPayload>(json).ok())
            .find_map(|payload| match payload {
                JournalPayload::EvidenceSurfaceRecorded(surface)
                    if surface.source_observation_revision_ref == observation_id =>
                {
                    Some(surface.protected_text)
                }
                _ => None,
            });
        let Some(protected_text) = protected_text else {
            return Ok(None);
        };
        let repo_name = scope.anchor.repository_id.and_then(|id| {
            let row_id = evertrace_store::repository::repository_row_id(&id);
            snapshot
                .rows
                .iter()
                .find(|row| row.row_id == row_id)
                .and_then(crate::jobs::asset_extraction::repository_display_name_from_row)
        });
        let occurred_at_us = unix_time_us_for_mcp();
        let obs_ref = observation_id.to_string();
        let Some(draft) = build_agent_added_atom_draft(
            &protected_text,
            repo_name.as_deref(),
            atom_scope,
            obs_ref.clone(),
            occurred_at_us,
        ) else {
            return Ok(None);
        };
        let view =
            SemanticCurrentView::from_snapshot(&snapshot).map_err(|_| McpServiceError::Store)?;
        let deletion_admission =
            evertrace_store::ObjectDeletionCandidateAdmissionView::from_snapshot(&snapshot)
                .map_err(|_| McpServiceError::Store)?;
        let resolution = RevisionProposalService.submit_with_deletion_admission(
            &view,
            &deletion_admission,
            ProposalCommandContext {
                command_id: CommandId::new_v7(),
                occurred_at_us,
                effective_config_hash: self.runtime_snapshot.effective_config_hash,
                algorithm_revision: "s20-mcp-v1".into(),
            },
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Atom,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create { draft })),
                evidence_refs: vec![obs_ref.clone()],
                source_cohort_refs: vec![obs_ref],
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
        );
        match resolution {
            Ok(DeletionAwareProposalResolution::Proposal(ProposalResolution::Revision {
                value,
                command,
            })) => {
                self.writer
                    .commit(command, occurred_at_us)
                    .await
                    .map_err(|_| McpServiceError::Store)?;
                Ok(Some(value.proposal_id.to_string()))
            }
            Ok(DeletionAwareProposalResolution::FixedSuppression)
            | Ok(DeletionAwareProposalResolution::Proposal(ProposalResolution::NoDelta))
            | Err(_) => Ok(None),
        }
    }

    pub(super) async fn organize(
        &self,
        request_id: RequestId,
        scope: McpRequestScope,
        input: String,
        refs: Vec<String>,
    ) -> Result<McpServiceResult, McpServiceError> {
        let parsed: OrganizeInput = match serde_json::from_str::<OrganizeInput>(&input) {
            Ok(value)
                if value.v == 1
                    && serde_json::to_string(&value).ok().as_deref() == Some(input.as_str()) =>
            {
                value
            }
            _ => return Ok(invalid_organize(request_id, &scope, "noncanonical_input")),
        };
        if contains_protected_patch_key(&parsed.patch) {
            return Ok(empty_result(
                request_id,
                McpServiceStatus::Conflict,
                &scope_label(&scope),
                "unknown",
                ["protected_patch_field"],
            ));
        }
        let operation = match parsed.op.as_str() {
            "create" => ProposalOperation::Create,
            "replace" => ProposalOperation::Replace,
            "merge" => ProposalOperation::Merge,
            "split" => ProposalOperation::Split,
            "deprecate" => ProposalOperation::Deprecate,
            "reclassify" => ProposalOperation::Reclassify,
            _ => {
                return Ok(invalid_organize(
                    request_id,
                    &scope,
                    "unsupported_operation",
                ));
            }
        };
        let (target_kind, target_id) =
            match organize_target(&parsed.target, operation, &parsed.patch) {
                Some(value) => value,
                None => return Ok(invalid_organize(request_id, &scope, "invalid_target")),
            };
        let base_revision_id = match parsed.expected_revision.as_deref() {
            Some(value) => match value.parse::<RevisionId>() {
                Ok(revision) => Some(revision),
                Err(_) => {
                    return Ok(invalid_organize(
                        request_id,
                        &scope,
                        "invalid_expected_revision",
                    ));
                }
            },
            None => None,
        };
        let result_target = parsed.target.clone();
        let payload = match proposal_payload(target_kind, operation, parsed.patch, parsed.reason) {
            Some(payload) => payload,
            None => return Ok(invalid_organize(request_id, &scope, "invalid_patch")),
        };
        let core = match &payload {
            ProposalPayload::CoreMembership(core) => Some(core.as_ref()),
            _ => None,
        };
        let refreshed;
        let snapshot = if core.is_some() {
            &scope.snapshot
        } else {
            refreshed = self
                .writer
                .project()
                .await
                .map_err(|_| McpServiceError::Store)?;
            &refreshed
        };
        let view =
            SemanticCurrentView::from_snapshot(snapshot).map_err(|_| McpServiceError::Store)?;
        let occurred_at_us = unix_time_us_for_mcp();
        let refs = if let Some(core) = core {
            let membership = match (target_id, base_revision_id) {
                (Some(ProposalTargetId::CoreMembership(id)), Some(revision)) => {
                    Some((id, revision))
                }
                _ => None,
            };
            let sources = Box::pin(self.core_proposal_sources(
                &scope,
                &view,
                core,
                membership,
                &refs,
                occurred_at_us,
            ))
            .await?;
            let Some(sources) = sources else {
                let reason = match core {
                    CoreMembershipProposalPayload::Create { .. } => "core_nomination_unavailable",
                    CoreMembershipProposalPayload::Deprecate { .. } => "core_removal_unavailable",
                    CoreMembershipProposalPayload::Replace { .. } => "core_replacement_unavailable",
                    CoreMembershipProposalPayload::DeclareConflict { .. }
                    | CoreMembershipProposalPayload::ResolveConflict { .. } => {
                        "core_conflict_unavailable"
                    }
                };
                return Ok(invalid_organize(request_id, &scope, reason));
            };
            sources
        } else {
            refs
        };
        let deletion_admission =
            evertrace_store::ObjectDeletionCandidateAdmissionView::from_snapshot(snapshot)
                .map_err(|_| McpServiceError::Store)?;
        let core_proposal = core.is_some();
        let resolution = RevisionProposalService.submit_with_deletion_admission(
            &view,
            &deletion_admission,
            ProposalCommandContext {
                command_id: CommandId::new_v7(),
                occurred_at_us,
                effective_config_hash: self.runtime_snapshot.effective_config_hash,
                algorithm_revision: "s20-mcp-v1".into(),
            },
            SubmitProposalRequest {
                target_kind,
                target_id,
                base_revision_id,
                operation,
                payload,
                evidence_refs: refs.clone(),
                source_cohort_refs: refs,
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
        );
        let (proposal_id, proposal_revision_id, proposal_status) = match resolution {
            Ok(DeletionAwareProposalResolution::FixedSuppression)
            | Ok(DeletionAwareProposalResolution::Proposal(ProposalResolution::NoDelta)) => {
                return Ok(McpServiceResult {
                    request_id,
                    status: McpServiceStatus::Ok,
                    scope: scope_label(&scope),
                    freshness: "current".into(),
                    completeness: "no_delta".into(),
                    items: Vec::new(),
                    warnings: vec!["proposal_no_delta".into()],
                    truncated: false,
                    next_refs: Vec::new(),
                });
            }
            Ok(DeletionAwareProposalResolution::Proposal(ProposalResolution::Revision {
                value,
                command,
            })) => {
                let command = if self.operation_config.as_ref().is_some_and(|config| {
                    config.config().global_promotion.core_membership
                        == evertrace_domain::config::PromotionLevel::FullAuto
                }) && value.core_creation().is_some_and(|(_, scope)| {
                    *scope == evertrace_domain::semantic::CoreScopeIdentity::Global
                }) {
                    let job = crate::semantic::scenario_core::core_automatic_job(
                        &value,
                        snapshot.frontier,
                        self.runtime_snapshot.effective_config_hash,
                    );
                    let mut events = command.events().to_vec();
                    events.push(JournalEventDraft::runtime(
                        occurred_at_us,
                        job.config_hash,
                        job.kind.clone(),
                        JournalPayload::JobState(job),
                    ));
                    JournalCommand::new(command.command_id(), events)
                        .map_err(|_| McpServiceError::Store)?
                } else {
                    command
                };
                let outcome = if core_proposal {
                    self.writer
                        .commit_if_frontier(command, occurred_at_us, snapshot.frontier)
                        .await
                } else {
                    self.writer.commit(command, occurred_at_us).await
                };
                match outcome {
                    Ok(_) => (),
                    Err(WriterActorError::StaleFrontier) if core_proposal => {
                        return Ok(empty_result(
                            request_id,
                            McpServiceStatus::Conflict,
                            &scope_label(&scope),
                            "unknown",
                            ["proposal_conflict"],
                        ));
                    }
                    Err(_) => return Err(McpServiceError::Store),
                }
                (
                    value.proposal_id.to_string(),
                    value.proposal_revision_id.to_string(),
                    value.status.as_str(),
                )
            }
            Err(
                crate::semantic::SemanticServiceError::BaseConflict
                | crate::semantic::SemanticServiceError::ImmutableConflict,
            ) => {
                return Ok(empty_result(
                    request_id,
                    McpServiceStatus::Conflict,
                    &scope_label(&scope),
                    "unknown",
                    ["proposal_conflict"],
                ));
            }
            Err(_) => {
                return Ok(invalid_organize(request_id, &scope, "invalid_proposal"));
            }
        };
        let details = serde_json::to_string(&OrganizeResultDetails {
            target: &result_target,
            operation: operation.as_str(),
            status: proposal_status,
        })
        .map_err(|_| McpServiceError::Store)?;
        Ok(McpServiceResult {
            request_id,
            status: McpServiceStatus::Ok,
            scope: scope_label(&scope),
            freshness: "current".into(),
            completeness: "proposal_only".into(),
            items: vec![McpServiceItem {
                partition: McpItemPartition::Evidence,
                kind: "revision_proposal".into(),
                object_ref: Some(proposal_id),
                object_revision_ref: Some(proposal_revision_id),
                source_revision_ref: None,
                scope: scope.anchor.task_id.map(|id| id.to_string()),
                applicability: None,
                authority: Some("agent_inferred".into()),
                content_trust: ContentTrust::AgentClaim,
                capture_completeness: None,
                instruction_authority: InstructionAuthority::None,
                text: Some(details),
            }],
            warnings: vec!["manual_review_required".into()],
            truncated: false,
            next_refs: Vec::new(),
        })
    }

    async fn core_proposal_sources(
        &self,
        scope: &McpRequestScope,
        view: &SemanticCurrentView,
        payload: &CoreMembershipProposalPayload,
        membership: Option<(CoreMembershipId, RevisionId)>,
        requested: &[String],
        at: i64,
    ) -> Result<Option<Vec<String>>, McpServiceError> {
        use crate::{
            repository::{RepositoryReadAuthority, repository_read_assessment},
            search::detail::SearchReadAccess,
        };
        use evertrace_domain::semantic::{CoreScopeIdentity, UserAuthorizationMode};
        if scope.anchor.task_id.is_none() || scope.anchor.cwd_only {
            return Ok(None);
        }
        let identity = payload.scope_identity();
        let current = |revision| {
            let atom = view.atom_revisions.get(revision)?;
            (identity.permits_atom(atom) && view.atoms.get(&atom.atom_id) == Some(atom))
                .then_some(atom)
        };
        let reviewable = |revision| current_core_candidate(view, identity, revision, at);
        let (first, second) = match payload {
            CoreMembershipProposalPayload::Create {
                atom_revision_id, ..
            } => {
                let Some(atom) = reviewable(*atom_revision_id) else {
                    return Ok(None);
                };
                if any_active_core_member(&scope.snapshot, *atom_revision_id, None)
                    .map_err(|_| McpServiceError::Store)?
                {
                    return Ok(None);
                }
                (atom, None)
            }
            CoreMembershipProposalPayload::Deprecate {
                atom_revision_id, ..
            } => {
                let Some(atom) = current(atom_revision_id) else {
                    return Ok(None);
                };
                (atom, None)
            }
            CoreMembershipProposalPayload::Replace {
                current_atom_revision_id,
                replacement_atom_revision_id,
                ..
            } => {
                let (Some(old), Some(next)) = (
                    current(current_atom_revision_id),
                    reviewable(*replacement_atom_revision_id),
                ) else {
                    return Ok(None);
                };
                if old.atom_id == next.atom_id
                    || any_active_core_member(&scope.snapshot, next.revision_id, None)
                        .map_err(|_| McpServiceError::Store)?
                {
                    return Ok(None);
                }
                (old, Some(next))
            }
            CoreMembershipProposalPayload::ResolveConflict {
                left_atom_revision_id,
                right_atom_revision_id,
                ..
            }
            | CoreMembershipProposalPayload::DeclareConflict {
                left_atom_revision_id,
                right_atom_revision_id,
                ..
            } => {
                let (Some(left), Some(right)) = (
                    current(left_atom_revision_id),
                    current(right_atom_revision_id),
                ) else {
                    return Ok(None);
                };
                let known = identity.admits_web_conflict(left, right)
                    || view.proposals.values().any(|proposal| {
                        proposal.declares_core_conflict(left.revision_id, right.revision_id)
                    });
                let declare = matches!(
                    payload,
                    CoreMembershipProposalPayload::DeclareConflict { .. }
                );
                if declare == known || !identity.matches_protected_conflict_pair(left, right) {
                    return Ok(None);
                }
                (left, Some(right))
            }
        };
        if matches!(identity, CoreScopeIdentity::Repository(repo) if scope.anchor.repository_id != Some(*repo))
        {
            return Ok(None);
        }
        let atoms = [Some(first), second];
        let mut sources = BTreeSet::new();
        for atom in atoms.into_iter().flatten() {
            if atom.source_observation_refs.is_empty()
                || !atom
                    .user_authorization_provenance
                    .as_ref()
                    .is_some_and(|proof| {
                        proof.mode == UserAuthorizationMode::WebAcceptance
                            && proof.authorized_scope_ceiling == atom.scope
                    })
            {
                return Ok(None);
            }
            sources.extend(atom.source_observation_refs.iter().map(ToString::to_string));
        }
        if !requested
            .iter()
            .all(|reference| sources.contains(reference))
        {
            return Ok(None);
        }
        let report = match &self.session_report {
            Some(report) => report.read().await.clone(),
            None => None,
        };
        let authority = RepositoryReadAuthority::observed(
            scope
                .binding
                .repository_report
                .as_deref()
                .or(report.as_ref()),
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_micros(750_000);
        if let Some(repo) = scope.anchor.repository_id
            && !repository_read_assessment(
                &self.writer,
                BTreeSet::from([repo]),
                &authority,
                deadline,
            )
            .await
            .map_err(|_| McpServiceError::Store)?
            .0
            .is_empty()
        {
            return Ok(None);
        }
        let access = SearchReadAccess {
            writer: &self.writer,
            authority,
            selected_task: scope.anchor.task_id,
            frontier: scope.snapshot.frontier,
            config_hash: self.runtime_snapshot.effective_config_hash,
            deadline,
        };
        if payload.current_member_atom().is_some() {
            let Some((id, revision)) = membership else {
                return Ok(None);
            };
            let Ok(selected) = access
                .checked_current(&id.to_string(), &revision.to_string(), "core_membership")
                .await
            else {
                return Ok(None);
            };
            let selected = selected
                .selected
                .as_ref()
                .and_then(|row| row.payload_json.as_deref());
            let Some(JournalPayload::CoreMembershipRecorded(member)) =
                selected.and_then(|json| serde_json::from_str(json).ok())
            else {
                return Err(McpServiceError::Store);
            };
            if !member.active
                || member.atom_revision_id != first.revision_id
                || &member.scope_identity != identity
            {
                return Ok(None);
            }
        }
        for atom in atoms.into_iter().flatten() {
            let Ok(current) = access
                .checked_current(
                    &atom.atom_id.to_string(),
                    &atom.revision_id.to_string(),
                    "atom_revision",
                )
                .await
            else {
                return Ok(None);
            };
            let nomination = payload.creation().is_some()
                || matches!(payload, CoreMembershipProposalPayload::Replace { replacement_atom_revision_id, .. }
                    if *replacement_atom_revision_id == atom.revision_id);
            if nomination
                && *identity == CoreScopeIdentity::Global
                && current
                    .selected
                    .is_none_or(|row| row.support_state.as_deref() != Some("valid"))
            {
                return Ok(None);
            }
        }
        Ok(Some(sources.into_iter().collect()))
    }
}

fn classify_added_memory(text: &str) -> (evertrace_domain::semantic::AtomKind, &'static str) {
    use evertrace_domain::semantic::AtomKind;
    const RULES: &[(&[&str], AtomKind, &str)] = &[
        (
            &[
                "preference",
                "prefer ",
                "constraint",
                "must ",
                "never ",
                "always ",
                "do not ",
                "don't ",
                "forbid",
                "single source of truth",
                "偏好",
                "必须",
                "禁止",
                "不要",
                "规范",
                "约束",
                "始终",
            ],
            AtomKind::Constraint,
            "requires",
        ),
        (
            &[
                "decision",
                "decided",
                "settled on",
                "architecture",
                "决策",
                "决定",
                "选定",
                "方案",
            ],
            AtomKind::Decision,
            "decides",
        ),
        (
            &[
                "pitfall", "gotcha", "avoid ", "broken", "failed", "bug", "error", "避坑", "踩坑",
                "报错", "失败",
            ],
            AtomKind::Failure,
            "warns",
        ),
    ];
    let lower = text.to_ascii_lowercase();
    for &(keywords, kind, predicate) in RULES {
        if keywords.iter().any(|kw| lower.contains(kw)) {
            return (kind, predicate);
        }
    }
    (AtomKind::Fact, "records")
}

fn build_agent_added_atom_draft(
    protected_text: &str,
    repo_name: Option<&str>,
    scope: evertrace_domain::semantic::AtomScope,
    obs_ref: String,
    occurred_at_us: i64,
) -> Option<evertrace_domain::semantic::AtomDraft> {
    use evertrace_domain::semantic::{
        ApplicabilityExpr, AtomDraft, AtomProvenance, AtomValue, EpistemicStatus, ValidityInterval,
    };
    let text = crate::jobs::asset_extraction::sanitize_single_line(protected_text, 16 * 1024);
    if text.is_empty() {
        return None;
    }
    let (kind, predicate) = classify_added_memory(&text);
    let raw_subject = text
        .split_once([':', '：'])
        .map(|(head, _)| head.trim())
        .filter(|head| (4..=96).contains(&head.len()))
        .unwrap_or_else(|| {
            let end = text.floor_char_boundary(72.min(text.len()));
            text[..end].trim_end()
        });
    let subject = match repo_name {
        Some(repo)
            if !raw_subject
                .to_ascii_lowercase()
                .contains(&repo.to_ascii_lowercase()) =>
        {
            crate::jobs::asset_extraction::sanitize_single_line(
                &format!("{repo}: {raw_subject}"),
                128,
            )
        }
        _ => crate::jobs::asset_extraction::sanitize_single_line(raw_subject, 128),
    };
    let epistemic_status = if kind.is_normative() {
        EpistemicStatus::NotApplicable
    } else {
        EpistemicStatus::Unverified
    };
    let draft = AtomDraft {
        kind,
        epistemic_status,
        value: AtomValue {
            text,
            subject,
            predicate: predicate.into(),
            object: None,
            qualifiers: Vec::new(),
            critical_revision_refs: Vec::new(),
        },
        scope,
        applicability_expr: ApplicabilityExpr::Always,
        future_cue_lifecycle_exprs: None,
        validity_interval: ValidityInterval {
            valid_from_us: occurred_at_us,
            valid_until_us: None,
        },
        provenance: vec![AtomProvenance::AgentClaimed],
        source_observation_refs: Vec::new(),
        evidence_refs: vec![obs_ref],
        supersedes_revision_refs: Vec::new(),
        supports_revision_refs: Vec::new(),
        contradicts_revision_refs: Vec::new(),
    };
    draft.validate_unprivileged().ok().map(|()| draft)
}
