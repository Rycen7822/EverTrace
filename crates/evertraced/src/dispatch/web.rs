use std::sync::Arc;

use evertrace_engine::{
    CompiledProjectionReader, EngineService, HumanExportDownloadFailure, HumanGovernanceService,
    HumanRepositoryAccess, WriterActorError, semantic::HumanAtomAuthoring,
};
use evertrace_protocol::{
    dto::{
        ClientKind, ExactReadQuery, HumanActionRequest, HumanGovernanceRequest,
        HumanGovernanceResponse, HumanReadRequest, MetadataReadOutcome, NegativeReviewDecision,
    },
    error::ErrorCode,
    response::Response,
};
use tokio::sync::RwLock;

use super::{RequestServices, map_human_error};

pub(super) async fn handle_human_governance(
    req: RequestServices,
    command: HumanGovernanceRequest,
) -> Result<Response, ErrorCode> {
    if !matches!(req.context.client_kind, ClientKind::Cli | ClientKind::Web) {
        return Err(ErrorCode::Untrusted);
    }
    if !command.validate() {
        return Err(ErrorCode::InvalidInput);
    }
    // Neutral retained reads use native user config, never the most recently observed Host.
    let retained_read_report = Arc::new(RwLock::new(None));
    if let Some(fast) = try_kernel_read(&req, &command, &retained_read_report).await? {
        return Ok(Response::HumanGovernance(fast));
    }

    let human_governance = HumanGovernanceService::with_acceptance(
        req.services.writer.clone(),
        req.services.runtime_snapshot.effective_config_hash,
        req.services.runtime_snapshot.as_ref().clone(),
        req.config_snapshot.config().global_promotion.clone(),
    )
    .with_session_report(Arc::clone(&req.services.session_catalog_report))
    .with_inventory_bindings(req.services.mcp_bindings.clone())
    .for_config(&req.config_snapshot)
    .map_err(|_| ErrorCode::Internal)?;

    let response = match command {
        HumanGovernanceRequest::Export { selections } => {
            let mut result = human_governance
                .with_session_report(retained_read_report)
                .export(selections)
                .await;
            if req.context.client_kind == ClientKind::Web {
                result.path = None;
            }
            HumanGovernanceResponse::Export { result }
        }
        HumanGovernanceRequest::Read { request } => {
            handle_read(&req, &human_governance, retained_read_report, request).await?
        }
        HumanGovernanceRequest::Act {
            expected_frontier,
            action,
        } => {
            let outcome = handle_act(
                &req,
                &human_governance,
                retained_read_report,
                expected_frontier,
                action,
            )
            .await?;
            HumanGovernanceResponse::Action {
                result: outcome.into_result(),
            }
        }
    };
    Ok(Response::HumanGovernance(response))
}

async fn try_kernel_read(
    req: &RequestServices,
    command: &HumanGovernanceRequest,
    retained_read_report: &Arc<RwLock<Option<evertrace_engine::CodexCapabilities>>>,
) -> Result<Option<HumanGovernanceResponse>, ErrorCode> {
    let HumanGovernanceRequest::Read { request } = command else {
        return Ok(None);
    };
    let writer = &req.services.writer;
    let config_hash = req.config_snapshot.hash();
    let cas_dir = &req.services.runtime_snapshot.cas_dir;
    let response = match request {
        HumanReadRequest::State => {
            let state = EngineService::read_state(writer.read_handle(), config_hash)
                .await
                .map_err(|_| ErrorCode::Internal)?;
            HumanGovernanceResponse::State {
                state: Box::new(state),
            }
        }
        HumanReadRequest::ReadRevisionPair { query } => {
            let page = EngineService::read_revision_pair(
                writer.clone(),
                query.clone(),
                config_hash,
                Arc::clone(retained_read_report),
            )
            .await?;
            HumanGovernanceResponse::RevisionPair {
                page: Box::new(page),
            }
        }
        HumanReadRequest::ReadExact { query } => match query.as_ref() {
            ExactReadQuery::Fields(fields) => HumanGovernanceResponse::StoredFields {
                page: Box::new(
                    EngineService::read_exact_fields(
                        writer.clone(),
                        Box::new(fields.clone()),
                        config_hash,
                        Arc::clone(retained_read_report),
                    )
                    .await?,
                ),
            },
            ExactReadQuery::Record(record) => match EngineService::read_exact_record(
                writer.clone(),
                Box::new(record.clone()),
                config_hash,
                Arc::clone(retained_read_report),
                cas_dir.clone(),
            )
            .await?
            {
                MetadataReadOutcome::Page(mut page) => {
                    if let Some(vitality) = req.services.vitality.as_deref()
                        && let Some(metadata) = page.metadata.as_mut()
                    {
                        EngineService::overlay_vitality_on_record_json(metadata, vitality);
                    }
                    HumanGovernanceResponse::RecordWindow { page }
                }
                MetadataReadOutcome::Conflict(current_frontier) => {
                    HumanGovernanceResponse::Conflict {
                        current_frontier,
                        current_revision_ref: None,
                    }
                }
                MetadataReadOutcome::TooLarge => return Err(ErrorCode::ResourceExhausted),
            },
            ExactReadQuery::SourceText(source) => match EngineService::read_exact_source(
                writer.clone(),
                Box::new(source.clone()),
                config_hash,
                Arc::clone(retained_read_report),
                cas_dir.clone(),
            )
            .await?
            {
                MetadataReadOutcome::Page(page) => HumanGovernanceResponse::SourceWindow { page },
                MetadataReadOutcome::Conflict(current_frontier) => {
                    HumanGovernanceResponse::Conflict {
                        current_frontier,
                        current_revision_ref: None,
                    }
                }
                MetadataReadOutcome::TooLarge => return Err(ErrorCode::ResourceExhausted),
            },
        },
        HumanReadRequest::ReadBatch { query } => {
            let outcome = EngineService::read_metadata_batch_with_vitality(
                writer.clone(),
                query.clone(),
                config_hash,
                &req.config_snapshot.config().llm,
                Arc::clone(retained_read_report),
                req.services.vitality.as_deref(),
            )
            .await
            .map_err(|error| match error {
                WriterActorError::InvalidInput => ErrorCode::InvalidInput,
                _ => ErrorCode::Internal,
            })?;
            match outcome {
                MetadataReadOutcome::Page(page) => HumanGovernanceResponse::MetadataBatch { page },
                MetadataReadOutcome::Conflict(current_frontier) => {
                    HumanGovernanceResponse::Conflict {
                        current_frontier,
                        current_revision_ref: None,
                    }
                }
                MetadataReadOutcome::TooLarge => return Err(ErrorCode::ResourceExhausted),
            }
        }
        HumanReadRequest::Jobs { query } => {
            let data_dir = req
                .services
                .runtime_snapshot
                .data_dir()
                .map_err(|_| ErrorCode::Internal)?;
            let outcome =
                EngineService::read_jobs(writer.clone(), query.clone(), config_hash, data_dir)
                    .await
                    .map_err(|_| ErrorCode::Internal)?;
            match outcome {
                MetadataReadOutcome::Page(page) => HumanGovernanceResponse::Jobs { page },
                MetadataReadOutcome::Conflict(current_frontier) => {
                    HumanGovernanceResponse::Conflict {
                        current_frontier,
                        current_revision_ref: None,
                    }
                }
                MetadataReadOutcome::TooLarge => return Err(ErrorCode::ResourceExhausted),
            }
        }
        HumanReadRequest::CompiledProjections {
            query,
            expected_frontier,
            after,
            limit,
        } => {
            let result = CompiledProjectionReader::new(
                writer.clone(),
                config_hash,
                Arc::clone(retained_read_report),
                cas_dir.clone(),
            )
            .read(query.clone(), *expected_frontier, after.as_deref(), *limit)
            .await?;
            match result {
                Ok(page) => HumanGovernanceResponse::CompiledProjections {
                    page: Box::new(page),
                },
                Err(current_frontier) => HumanGovernanceResponse::Conflict {
                    current_frontier,
                    current_revision_ref: None,
                },
            }
        }
        HumanReadRequest::ReviewRecords {
            automatic,
            expected_frontier,
            after,
            limit,
        } => {
            let outcome = if *automatic {
                Box::pin(EngineService::read_automatic_acceptances(
                    writer.clone(),
                    *expected_frontier,
                    after.clone(),
                    *limit,
                    config_hash,
                    Arc::clone(retained_read_report),
                ))
                .await?
            } else {
                Box::pin(EngineService::read_pending_reviews(
                    writer.clone(),
                    *expected_frontier,
                    after.clone(),
                    *limit,
                ))
                .await?
            };
            match outcome {
                Ok(page) => HumanGovernanceResponse::ReviewRecords {
                    page: Box::new(page),
                },
                Err(current_frontier) => HumanGovernanceResponse::Conflict {
                    current_frontier,
                    current_revision_ref: None,
                },
            }
        }
        _ => return Ok(None),
    };
    Ok(Some(response))
}

async fn handle_read(
    req: &RequestServices,
    service: &HumanGovernanceService,
    retained_read_report: Arc<RwLock<Option<evertrace_engine::CodexCapabilities>>>,
    request: HumanReadRequest,
) -> Result<HumanGovernanceResponse, ErrorCode> {
    let require_web = || {
        (req.context.client_kind == ClientKind::Web)
            .then_some(())
            .ok_or(ErrorCode::Untrusted)
    };
    let response = match request {
        HumanReadRequest::State
        | HumanReadRequest::Jobs { .. }
        | HumanReadRequest::ReadBatch { .. }
        | HumanReadRequest::ReadExact { .. }
        | HumanReadRequest::ReadRevisionPair { .. }
        | HumanReadRequest::CompiledProjections { .. }
        | HumanReadRequest::ReviewRecords { .. } => return Err(ErrorCode::Internal),
        HumanReadRequest::Search { query } => {
            let page = service.search(*query).await.map_err(map_human_error)?;
            match page.cursor_conflict_frontier() {
                Some(current_frontier) => HumanGovernanceResponse::Conflict {
                    current_frontier,
                    current_revision_ref: None,
                },
                None => HumanGovernanceResponse::Search {
                    page: Box::new(page),
                },
            }
        }
        HumanReadRequest::ProposalReview {
            proposal_id,
            expected_revision_id,
            expected_frontier,
            expected_digest,
            atom_edit,
            procedure_edit,
        } => {
            if !req.verified_web {
                return Err(ErrorCode::Untrusted);
            }
            Box::pin(service.read_proposal_review(
                proposal_id,
                expected_revision_id,
                expected_frontier,
                expected_digest.as_deref(),
                atom_edit.as_deref(),
                procedure_edit.as_deref(),
            ))
            .await
            .map_err(map_human_error)?
        }
        HumanReadRequest::WebCreationScope {
            scope,
            expected_frontier,
        } => {
            require_web()?;
            let available =
                Box::pin(service.web_creation_scope_available(scope, expected_frontier))
                    .await
                    .map_err(map_human_error)?;
            HumanGovernanceResponse::ProposalCreationScope { available }
        }
        HumanReadRequest::WebNegativeReviewEvidence {
            negative_evidence_id,
            expected_frontier,
        } => {
            require_web()?;
            let review = Box::pin(
                service
                    .clone()
                    .with_session_report(retained_read_report)
                    .web_negative_review_evidence(negative_evidence_id, expected_frontier),
            )
            .await
            .map_err(map_human_error)?;
            HumanGovernanceResponse::NegativeReviewEvidence {
                review: review.map(Box::new),
            }
        }
        HumanReadRequest::WebCompetingChoices {
            expected_frontier,
            expected_group_revision_id,
        } => {
            require_web()?;
            let selection = Box::pin(
                service
                    .clone()
                    .with_session_report(retained_read_report)
                    .web_competing_choices(expected_frontier, expected_group_revision_id),
            )
            .await
            .map_err(map_human_error)?;
            HumanGovernanceResponse::CompetingChoices { selection }
        }
        HumanReadRequest::WebMarkNewAttemptAvailability {
            expected_frontier,
            expected_attempt_revision_id,
        } => {
            require_web()?;
            let available = Box::pin(
                service
                    .clone()
                    .with_session_report(retained_read_report)
                    .web_mark_new_attempt_available(
                        expected_frontier,
                        expected_attempt_revision_id,
                    ),
            )
            .await
            .map_err(map_human_error)?;
            HumanGovernanceResponse::MarkNewAttemptAvailability { available }
        }
        HumanReadRequest::WebSupportActionEligibility {
            expected_frontier,
            expected_validation_revision_id,
        } => {
            require_web()?;
            let (replace, deprecate) = Box::pin(
                service.web_support_actions(expected_frontier, expected_validation_revision_id),
            )
            .await
            .map_err(map_human_error)?;
            HumanGovernanceResponse::SupportActionEligibility { replace, deprecate }
        }
        HumanReadRequest::Diagnostics => {
            let (frontier, diagnostics) = service
                .diagnostics(
                    &req.config_snapshot,
                    req.host_canary.current(),
                    req.services.browse_only,
                )
                .await
                .map_err(map_human_error)?;
            HumanGovernanceResponse::Diagnostics {
                frontier,
                diagnostics: Box::new(diagnostics),
                registered_hosts: req.host_canary.registered_hosts(),
            }
        }
        HumanReadRequest::RepositoryAccessOverview { after, limit } => {
            let overview = service
                .repository_access_overview(after, limit)
                .await
                .map_err(map_human_error)?;
            HumanGovernanceResponse::RepositoryAccessOverview {
                frontier: overview.frontier,
                items: overview.items,
                next_cursor: overview.next_cursor,
            }
        }
        HumanReadRequest::ForgetPreview { target } => {
            let preview = service
                .forget_preview(target)
                .await
                .map_err(map_human_error)?;
            HumanGovernanceResponse::ForgetPreview {
                frontier: preview.frontier,
                status: preview.status,
                preview: preview.preview.map(Box::new),
                current_revision_ref: preview.current_revision_ref,
            }
        }
        HumanReadRequest::RepositoryPurgePreview {
            repository_id,
            expected_repository_revision,
        } => {
            let preview = service
                .repository_purge_preview(repository_id, expected_repository_revision)
                .await
                .map_err(map_human_error)?;
            HumanGovernanceResponse::RepositoryPurgePreview {
                frontier: preview.frontier,
                status: preview.status,
                preview: preview.preview.map(Box::new),
                current_revision_ref: preview.current_revision_ref,
            }
        }
        HumanReadRequest::ExportDownload {
            export_id,
            file_name,
            offset,
            length,
        } => {
            let result = service
                .clone()
                .with_session_report(retained_read_report)
                .read_export_download(&export_id, file_name.as_deref(), offset, length)
                .await
                .map_err(map_export_download_error)?;
            HumanGovernanceResponse::ExportDownload {
                result: Box::new(result),
            }
        }
        HumanReadRequest::WebManagementOutcome {
            request_id: qid,
            query,
        } => {
            let outcome = service
                .web_management_outcome(qid, query)
                .await
                .map_err(map_human_error)?;
            HumanGovernanceResponse::WebManagementOutcome {
                result: Box::new(outcome),
            }
        }
    };
    Ok(response)
}

async fn handle_act(
    req: &RequestServices,
    service: &HumanGovernanceService,
    retained_read_report: Arc<RwLock<Option<evertrace_engine::CodexCapabilities>>>,
    expected_frontier: u64,
    action: HumanActionRequest,
) -> Result<evertrace_engine::HumanActionOutcome, ErrorCode> {
    let request_id = req.request_id;
    match action {
        HumanActionRequest::WebCreateAtom { intent } => {
            Box::pin(service.acceptance().submit_web_authoring(
                service,
                request_id,
                expected_frontier,
                HumanAtomAuthoring::Create(*intent),
            ))
            .await
        }
        HumanActionRequest::WebCreateProcedure { intent } => {
            Box::pin(service.acceptance().submit_web_procedure_seed(
                service,
                request_id,
                expected_frontier,
                *intent,
            ))
            .await
        }
        HumanActionRequest::WebCorrectAtom { intent } => {
            let atom_id = intent.atom_id.to_string();
            let outcome = Box::pin(service.acceptance().submit_web_authoring(
                service,
                request_id,
                expected_frontier,
                HumanAtomAuthoring::Correct(*intent),
            ))
            .await;
            if let Ok(evertrace_engine::HumanActionOutcome::Applied { .. }) = &outcome
                && let Some(vitality) = req.services.vitality.as_deref()
                && let Ok(elapsed) =
                    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                && let Ok(now_us) = i64::try_from(elapsed.as_micros())
            {
                vitality.record_strong_use(
                    evertrace_store::VitalityObjectKind::Atom,
                    atom_id,
                    true,
                    true,
                    now_us,
                );
            }
            outcome
        }
        HumanActionRequest::WebAccept {
            review,
            atom_edit,
            procedure_edit,
            reauthorize,
            keep_core_atom,
        } => {
            Box::pin(service.accept_web_review(
                request_id,
                expected_frontier,
                review,
                atom_edit.as_deref(),
                procedure_edit.as_deref(),
                reauthorize,
                keep_core_atom,
            ))
            .await
        }
        HumanActionRequest::WebProposalDisposition { review, decision } => {
            Box::pin(service.dispose_web_review(request_id, expected_frontier, review, decision))
                .await
        }
        HumanActionRequest::WebNegativeRevision {
            negative_evidence_id,
            expected_review_revision_id,
        } => {
            Box::pin(
                service
                    .clone()
                    .with_session_report(retained_read_report)
                    .submit_web_negative(
                        request_id,
                        expected_frontier,
                        negative_evidence_id,
                        expected_review_revision_id,
                        NegativeReviewDecision::RequestRevision,
                    ),
            )
            .await
        }
        HumanActionRequest::WebNegativeReview {
            negative_evidence_id,
            expected_review_revision_id,
            decision,
        } => {
            Box::pin(
                service
                    .clone()
                    .with_session_report(retained_read_report)
                    .submit_web_negative(
                        request_id,
                        expected_frontier,
                        negative_evidence_id,
                        expected_review_revision_id,
                        decision,
                    ),
            )
            .await
        }
        HumanActionRequest::WebProcedureSuspend {
            expected_revision_id,
        } => {
            Box::pin(
                service
                    .clone()
                    .with_session_report(retained_read_report)
                    .submit_web_procedure_suspend(
                        request_id,
                        expected_frontier,
                        expected_revision_id,
                    ),
            )
            .await
        }
        HumanActionRequest::WebWakeMemory { target } => {
            let Some(vitality) = req.services.vitality.as_deref() else {
                return Err(ErrorCode::Internal);
            };
            let (kind, object_id) = match target {
                evertrace_protocol::dto::VitalityWakeTarget::Atom { atom_id } => (
                    evertrace_store::VitalityObjectKind::Atom,
                    atom_id.to_string(),
                ),
                evertrace_protocol::dto::VitalityWakeTarget::Procedure { procedure_id } => (
                    evertrace_store::VitalityObjectKind::Procedure,
                    procedure_id.to_string(),
                ),
            };
            service
                .submit_web_wake_memory(vitality, kind, object_id)
                .await
        }
        HumanActionRequest::WebSupportReplace {
            expected_validation_revision_id,
            support_revisions,
        } => {
            Box::pin(service.submit_web_support_replacement(
                request_id,
                expected_frontier,
                expected_validation_revision_id,
                support_revisions,
            ))
            .await
        }
        HumanActionRequest::WebSupportDeprecate {
            expected_validation_revision_id,
            reason,
        } => {
            Box::pin(service.submit_web_support_deprecate(
                request_id,
                expected_frontier,
                expected_validation_revision_id,
                reason,
            ))
            .await
        }
        HumanActionRequest::WebResolveCompeting {
            expected_group_revision_id,
            chosen_attempt_id,
        } => {
            Box::pin(
                service
                    .clone()
                    .with_session_report(retained_read_report)
                    .submit_web_competing(
                        request_id,
                        expected_frontier,
                        expected_group_revision_id,
                        chosen_attempt_id,
                    ),
            )
            .await
        }
        HumanActionRequest::WebMarkNewAttempt {
            expected_attempt_revision_id,
        } => {
            Box::pin(
                service
                    .clone()
                    .with_session_report(retained_read_report)
                    .submit_web_mark_new_attempt(
                        request_id,
                        expected_frontier,
                        expected_attempt_revision_id,
                    ),
            )
            .await
        }
        HumanActionRequest::ForgetObject {
            target,
            expected_revision_ids,
            expected_deletion_generation,
        } => {
            service
                .forget_object(
                    request_id,
                    expected_frontier,
                    target,
                    expected_revision_ids,
                    expected_deletion_generation,
                )
                .await
        }
        HumanActionRequest::PurgeRepository {
            repository_id,
            repository_confirmation,
            expected_repository_revision,
            expected_deletion_generation,
        } => {
            service
                .purge_repository(
                    request_id,
                    expected_frontier,
                    repository_id,
                    &repository_confirmation,
                    expected_repository_revision,
                    expected_deletion_generation,
                )
                .await
        }
        HumanActionRequest::RepositoryAccess {
            repository_id,
            expected_repository_revision,
            action,
            worktree_id,
            inventory_ref,
        } => {
            service
                .repository_access(
                    request_id,
                    expected_frontier,
                    HumanRepositoryAccess {
                        repository_id,
                        expected_repository_revision,
                        action,
                        worktree_id,
                        inventory_ref,
                    },
                )
                .await
        }
        HumanActionRequest::CreateBackup => {
            service.create_backup(request_id, expected_frontier).await
        }
        HumanActionRequest::CollectGarbage => {
            service.collect_garbage(request_id, expected_frontier).await
        }
        HumanActionRequest::VerifyBackup { backup_job_id } => {
            service
                .verify_backup(request_id, expected_frontier, backup_job_id)
                .await
        }
    }
    .map_err(map_human_error)
}

fn map_export_download_error(failure: HumanExportDownloadFailure) -> ErrorCode {
    match failure {
        HumanExportDownloadFailure::InvalidInput => ErrorCode::InvalidInput,
        HumanExportDownloadFailure::NotFound => ErrorCode::NotFound,
        HumanExportDownloadFailure::Denied => ErrorCode::Untrusted,
        HumanExportDownloadFailure::Conflict => ErrorCode::Conflict,
        HumanExportDownloadFailure::Limit => ErrorCode::ResourceExhausted,
        HumanExportDownloadFailure::Corrupt => ErrorCode::StoreCorrupt,
        HumanExportDownloadFailure::Io => ErrorCode::Internal,
    }
}
