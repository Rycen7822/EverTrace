use std::{collections::BTreeMap, fs, os::unix::fs::PermissionsExt, path::PathBuf, sync::Arc};

use evertrace_capture::{CaptureRuntime, CasDigest, DeviceKeyStore, RuntimeSnapshot};
use evertrace_codex::CodexCapabilities;
use evertrace_domain::{
    config::{
        DreamingConfig, DurationValue, GlobalPromotionConfig, LlmConfig, PromotionLevel,
        ValidatedBaseUrl,
    },
    evidence::{
        CaptureCompleteness, ContentTrust, CorrelationAdmission, EvidenceByteRange,
        EvidenceSourceKind, EvidenceSurface, HostCorrelationEvidence, IdentityStrength,
        InstructionAuthority, ObservationRole, SourceArchiveMode, SourceInstanceId,
        SourceObservation, SourceReceipt, SourceRecordIdentity, SourceRevision, SourceRevisionMode,
        SourceRole, evidence_span_hash, hex, payload_fingerprint, source_observation_id,
        source_receipt_id,
    },
    ids::{
        AtomId, CommandId, JobId, RepositoryId, RequestId, SemanticDerivationRunId,
        SemanticDigestId, TaskId, WorktreeId,
    },
    procedure::{
        ProcedureActions, ProcedureDone, ProcedureDraft, ProcedureKind, ProcedurePublicationState,
        ProcedureRevision, ProcedureScope, ProcedureStateReason, ProcedureWhen,
    },
    purge::ObjectDeletionTarget,
    query::{
        AnswerShape, FacetParseStatus, LifecycleBoundary, Polarity, QueryAnchor, QueryFacetSet,
        RetrievalBudget, SearchContext, SearchIntent, StatementRole, SuppressionSnapshot,
        TemporalMode,
    },
    repository::{
        FilesystemIdentity, GitObjectFormat, GitRegistrationState, PathObservation,
        RepositoryInstance, WorktreeInstance, WorktreeKind, WorktreeLifecycle,
    },
    revision::RevisionId,
    semantic::{
        AcceptedProposalTarget, ApplicabilityExpr, Atom, AtomAuthority, AtomDraft, AtomKind,
        AtomLifecycleStatus, AtomProposalPayload, AtomProvenance, AtomScope, AtomValue,
        ConstraintBinding, ConstraintExpr, ConstraintField, ConstraintState, ConstraintValue,
        DerivationQuotaUsage, DerivationRunStatus, EpistemicStatus, ProcedureProposalPayload,
        ProposalAcceptance, ProposalAcceptanceAuthority, ProposalCreatedBy, ProposalEligibility,
        ProposalOperation, ProposalPayload, ProposalStatus, ProposalTargetId, ProposalTargetKind,
        ProposalWaitingOn, RevisionProposal, SemanticCompleteness, SemanticDerivationRun,
        SemanticDigest, SemanticDigestApplication, SemanticDigestStatus, SemanticDigestTrigger,
        SemanticJobTarget, SemanticSourceTarget, ValidityInterval,
        WEB_ACCEPTANCE_EVENT_MANIFEST_REF, WebAcceptanceIntent, source_job_fingerprint,
    },
    work::{Task, TaskIdentityConfidence, TaskLifecycle, TaskScopeMembership},
};
use evertrace_engine::{
    BackgroundScheduler, HumanActionOutcome, HumanGovernanceService, SessionImportWorker,
    SynthesisPlanner, WriterHandle, WriterTask,
    jobs::deep_dream,
    open_writer,
    procedure::{
        ProcedureAcceptanceContext, ProcedureAcceptanceResolution, ProcedureCandidate,
        ProcedureDecision, ProcedurePhase, ProcedureRouter, accept_procedure,
    },
    provider::ProviderProcedureContent,
    semantic::{
        AtomAcceptanceContext, ProposalCommandContext, ProposalResolution, RevisionProposalService,
        SubmitProposalRequest,
    },
    session_import::SessionCatalogService,
    spawn_writer,
};
use evertrace_protocol::{
    command::Command,
    response::{DeepDreamTriggerResponse, DeepDreamTriggerStatus, Response},
};
use evertrace_store::{
    DirtyTarget, DirtyTargetKind, DurableJob, JobBudget, JobLease, JobStatus, JobTerminalAudit,
    JobTerminalOutcome, JobTerminalReason, JournalCommand, JournalEventDraft, JournalPayload,
    JournalWriter, ProjectionSnapshot, RuntimeSchedulerView, SemanticCurrentView,
    SourceIngestWatermark, object_deletion_preview, projections::CurrentFacts,
    repository_scope_purge_preview,
};
use evertrace_testkit::{
    governance::empty_capability_coverage,
    harness::runtime_snapshot,
    protocol::{CapturedProviderCall, DynamicProviderStub},
};
use tempfile::TempDir;
use tokio::sync::RwLock;

const CONFIG: [u8; 32] = [41; 32];
const ALGO: &str = "deep-dream-test-v1";

struct DeepDreamFixture {
    _temp: TempDir,
    store_path: PathBuf,
    runtime: RuntimeSnapshot,
    report: Arc<RwLock<Option<CodexCapabilities>>>,
    repo_id: RepositoryId,
    worktree_id: WorktreeId,
    task_id: TaskId,
    handle: WriterHandle,
    actor: Option<WriterTask>,
}

impl DeepDreamFixture {
    async fn new() -> Self {
        let temp = TempDir::new().unwrap();
        let store_path = temp.path().join("store");
        let repo_path = temp.path().join("repo");
        fs::create_dir_all(&repo_path).unwrap();
        let repo_str = repo_path.to_string_lossy().into_owned();
        let repo_id = RepositoryId::new_v7();
        let worktree_id = WorktreeId::new_v7();
        let task_id = TaskId::new_v7();

        let observed = PathObservation {
            path: repo_str.clone(),
            first_observed_at_us: 1,
            last_observed_at_us: 1,
            evidence_refs: vec!["path:dd-repo".into()],
        };
        let repository = RepositoryInstance {
            user_disabled: false,
            capability_state: None,
            repository_id: repo_id,
            repository_revision: 1,
            predecessor_revision: None,
            current_path: repo_str.clone(),
            path_history: vec![observed.clone()],
            git_common_dir_path: Some(format!("{repo_str}/.git")),
            common_dir_filesystem: Some(FilesystemIdentity {
                device: 41,
                inode: 1,
            }),
            object_format: Some(GitObjectFormat::Sha1),
            remote_fingerprints: Vec::new(),
            derived_from: None,
            identity_evidence_refs: vec!["repo:dd".into()],
            recorded_at_us: 1,
        };
        let worktree = WorktreeInstance {
            worktree_instance_id: worktree_id,
            worktree_revision: 1,
            predecessor_revision: None,
            repository_instance_id: repo_id,
            kind: WorktreeKind::Main,
            lifecycle: WorktreeLifecycle::Active,
            current_path: Some(repo_str.clone()),
            path_history: vec![observed.clone()],
            git_admin_path_history: vec![PathObservation {
                path: format!("{repo_str}/.git"),
                ..observed
            }],
            git_registration_state: GitRegistrationState::Registered,
            current_snapshot_id: None,
            created_event_ref: "wt:dd".into(),
            terminal_event_ref: None,
            recreated_from_worktree_instance_id: None,
            recorded_at_us: 1,
        };
        let task = Task {
            task_id,
            revision_id: RevisionId::new_v7(),
            predecessor_revision_id: None,
            request_root_refs: vec!["req:dd".into()],
            canonical_goal: "deep dream integration test".into(),
            scope_memberships: vec![TaskScopeMembership {
                repository_instance_id: Some(repo_id),
                worktree_instance_ids: vec![worktree_id],
            }],
            identity_confidence: TaskIdentityConfidence::Explicit,
            lifecycle: TaskLifecycle::Active,
            continuation_of_task_id: None,
            split_from_task_id: None,
            split_into_task_ids: Vec::new(),
            merged_from_task_ids: Vec::new(),
            merged_into_task_id: None,
            created_at_us: 1,
            closed_at_us: None,
            source_watermark: 1,
        };

        let adapter = temp.path().join("adapter");
        let dated = adapter.join("sessions/2026/09/11");
        fs::create_dir_all(&dated).unwrap();
        fs::set_permissions(&adapter, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(
            adapter.join("config.toml"),
            format!(
                "[projects.{}]\ntrust_level = 'trusted'\n",
                serde_json::to_string(&repo_str).unwrap()
            ),
        )
        .unwrap();
        let session = "019d0000-0000-7000-8000-000000000041";
        let transcript = dated.join(format!("rollout-2026-09-11T00-00-00-{session}.jsonl"));
        fs::write(
            &transcript,
            format!(
                "{}\n",
                serde_json::json!({
                    "timestamp": "2026-09-11T00:00:00Z",
                    "type": "session_meta",
                    "payload": {
                        "id": session,
                        "session_id": session,
                        "cwd": repo_str
                    }
                })
            ),
        )
        .unwrap();
        let report = Arc::new(RwLock::new(Some(
            evertrace_engine::repository::observe_session_catalog_report(
                transcript.to_str(),
                session,
                "deep-dream-it",
                None,
            )
            .unwrap(),
        )));

        let runtime = runtime_snapshot(temp.path(), CONFIG);
        DeviceKeyStore::new(runtime.device_key_dir.clone())
            .load_or_create()
            .unwrap();
        CaptureRuntime::open(runtime.clone()).unwrap();
        let writer = open_writer(&store_path).await.unwrap();
        let (handle, actor) = spawn_writer(writer, 32).unwrap();
        handle
            .commit(
                cmd(
                    1,
                    vec![
                        JournalPayload::RepositoryInstanceRecorded(Box::new(repository)),
                        JournalPayload::WorktreeInstanceRecorded(Box::new(worktree)),
                        JournalPayload::TaskRecorded(Box::new(task)),
                    ],
                ),
                1,
            )
            .await
            .unwrap();

        Self {
            _temp: temp,
            store_path,
            runtime,
            report,
            repo_id,
            worktree_id,
            task_id,
            handle,
            actor: Some(actor),
        }
    }

    fn repo_scope(&self) -> AtomScope {
        AtomScope::Repository {
            repository_instance_id: self.repo_id,
        }
    }

    fn wt_scope(&self) -> AtomScope {
        AtomScope::Worktree {
            repository_instance_id: self.repo_id,
            worktree_instance_id: self.worktree_id,
        }
    }

    fn proc_repo_scope(&self) -> ProcedureScope {
        ProcedureScope::Repository {
            repository_id: self.repo_id,
        }
    }

    async fn commit_l0(
        &self,
        session_label: &str,
        text: &str,
        at: i64,
    ) -> (SourceReceipt, SourceObservation) {
        let instance = SourceInstanceId::parse(format!("dd-src:{session_label}")).unwrap();
        let revision = SourceRevision::parse("rev-1").unwrap();
        let record = SourceRecordIdentity::parse(format!("rec-{session_label}")).unwrap();
        let obs_id = source_observation_id(&instance, &revision, &record).unwrap();
        let receipt_id = source_receipt_id(&instance, &revision, &record).unwrap();
        let digest = hex(&payload_fingerprint(1, text.as_bytes(), None).unwrap());
        let receipt = SourceReceipt {
            protected_presentation: None,
            source_receipt_id: receipt_id,
            source_observation_id: obs_id,
            source_instance_id: instance.clone(),
            source_kind: EvidenceSourceKind::CodexSessionJsonl,
            identity_domain: "codex-session-v1".into(),
            source_ref: format!("source:{session_label}"),
            source_session_ref: session_label.into(),
            source_revision: revision.clone(),
            source_record_identity: record.clone(),
            identity_strength: IdentityStrength::StableNative,
            source_sequence: 1,
            source_sequence_origin: None,
            task_id: Some(self.task_id),
            repository_instance_id: Some(self.repo_id),
            worktree_instance_id: Some(self.worktree_id),
            source_byte_range: None,
            spool_byte_range: EvidenceByteRange { start: 1, end: 2 },
            source_revision_mode: SourceRevisionMode::Append,
            previous_source_revision: None,
            close_watermark: Some(1),
            observation_role: ObservationRole::Message,
            unsupported_record_classification: None,
            capture_completeness: CaptureCompleteness::Complete,
            archive_mode: SourceArchiveMode::Exact,
            cas_ref: digest.clone(),
            protected_length: text.len() as u64,
            original_length: text.len() as u64,
            protected_secret_digest: None,
            redaction_spans: Vec::new(),
            adapter_revision: 1,
            adapter_manifest_ref: "adapter-dd".into(),
            eligible_event_manifest_ref: "eligible-dd".into(),
            parser_revision: 1,
            canonicalization_revision: 1,
            detector_revision: 1,
            redaction_revision: 1,
            protection_key_generation: 1,
            event_time_us: at,
            event_time_provenance: None,
            recorded_at_us: at,
            lifecycle: None,
        };
        let obs = SourceObservation {
            source_local_evidence: None,
            source_observation_id: obs_id,
            source_instance_id: instance.clone(),
            source_revision: revision.clone(),
            source_record_identity: record,
            observation_role: ObservationRole::Message,
            identity_strength: IdentityStrength::StableNative,
            payload_fingerprint: digest,
            source_receipt_ref: receipt_id,
            source_role: SourceRole::Assistant,
            content_trust: ContentTrust::Observed,
            capture_completeness: CaptureCompleteness::Complete,
            adapter_revision: 1,
            parser_revision: 1,
            canonicalization_revision: 1,
            detector_revision: 1,
            redaction_revision: 1,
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
                adapter_manifest_ref: "adapter-dd".into(),
                adapter_revision: 1,
                strong_gate_receipt_ref: None,
                admission: CorrelationAdmission::Unavailable,
                partial_correlation_ref: None,
                possible_duplicate_group_id: None,
            },
            scope_effect_claims: Vec::new(),
        };
        let surface = EvidenceSurface {
            source_observation_revision_ref: obs_id,
            source_role: obs.source_role,
            content_trust: obs.content_trust,
            instruction_authority: InstructionAuthority::None,
            task_id: receipt.task_id,
            repository_instance_id: receipt.repository_instance_id,
            worktree_instance_id: receipt.worktree_instance_id,
            event_time_us: at,
            recorded_at_us: at,
            source_sequence: 1,
            capture_completeness: CaptureCompleteness::Complete,
            canonicalization_version: 1,
            span_hash: hex(&evidence_span_hash(obs_id, 1, text).unwrap()),
            projection_generation: 1,
            protected_text: text.into(),
        };
        self.handle
            .commit(
                cmd(
                    at,
                    vec![
                        JournalPayload::SourceReceiptRecorded(Box::new(receipt.clone())),
                        JournalPayload::SourceObservationRecorded(Box::new(obs.clone())),
                        JournalPayload::SourceIngestWatermark(SourceIngestWatermark {
                            source_instance_id: instance,
                            source_revision: revision,
                            source_sequence: 1,
                            confirmed_prefix_digest: None,
                            earlier_prefix: None,
                        }),
                        JournalPayload::DirtyTarget(DirtyTarget {
                            target_kind: DirtyTargetKind::EvidenceSurface,
                            target_id: obs_id.to_string(),
                            algorithm_revision: ALGO.into(),
                            source_watermark: 1,
                        }),
                        JournalPayload::DirtyTarget(DirtyTarget {
                            target_kind: DirtyTargetKind::PhysicalNormalization,
                            target_id: obs_id.to_string(),
                            algorithm_revision: ALGO.into(),
                            source_watermark: 1,
                        }),
                        JournalPayload::EvidenceSurfaceRecorded(Box::new(surface)),
                    ],
                ),
                at,
            )
            .await
            .unwrap();
        (receipt, obs)
    }

    async fn commit_source_digest(
        &self,
        receipt: &SourceReceipt,
        obs: &SourceObservation,
        key_insight: &str,
        approach: &str,
        at: i64,
    ) -> SemanticDigest {
        let source_target = SemanticSourceTarget {
            source_instance_id: receipt.source_instance_id.clone(),
            source_revision: receipt.source_revision.clone(),
            repository_id: self.repo_id,
            worktree_id: self.worktree_id,
        };
        let direct_refs = vec![obs.source_observation_id.to_string()];
        let model_id = "test-model";
        let prompt_hash = [5; 32];
        let algo = evertrace_store::SEMANTIC_SYNTHESIS_JOB_KIND;
        let fp = source_job_fingerprint(
            &source_target,
            0,
            1,
            &direct_refs,
            model_id,
            &prompt_hash,
            1,
            algo,
            &CONFIG,
        )
        .unwrap();
        let target_rev = SemanticJobTarget::Source {
            first_observation_id: obs.source_observation_id,
            last_observation_id: obs.source_observation_id,
        }
        .encode()
        .unwrap();
        let digest_id = SemanticDigestId::new_v7();
        let digest = SemanticDigest {
            semantic_digest_id: digest_id,
            episode_id: None,
            episode_revision_id: None,
            task_id: None,
            repository_id: Some(self.repo_id),
            worktree_id: Some(self.worktree_id),
            from_watermark: 0,
            to_watermark: 1,
            episode_source_watermark: None,
            episode_confirmation_watermark: None,
            trigger: SemanticDigestTrigger::SourceMessages,
            status: SemanticDigestStatus::LlmEnriched,
            selected_direct_refs: direct_refs.clone(),
            application: SemanticDigestApplication {
                decision_delta: Vec::new(),
                failed_routes: Vec::new(),
                outcome_delta: Vec::new(),
                open_loops: Vec::new(),
                resolved_items: Vec::new(),
                progress_delta: Vec::new(),
                omissions: Vec::new(),
                candidates: Vec::new(),
                completeness: SemanticCompleteness::Complete,
                approach: Some(approach.into()),
                key_insight: Some(key_insight.into()),
                outcome_score: Some(90),
                has_exploration: Some(false),
                has_user_correction: Some(false),
            },
            model_id: model_id.into(),
            prompt_hash,
            schema_version: 1,
            algorithm_revision: algo.into(),
            effective_config_hash: CONFIG,
            job_fingerprint: fp,
            created_at_us: at,
            source_target: Some(source_target.clone()),
        };
        let run = SemanticDerivationRun {
            derivation_run_id: SemanticDerivationRunId::new_v7(),
            episode_id: None,
            episode_revision_id: None,
            source_target: Some(source_target),
            from_watermark: 0,
            to_watermark: 1,
            selected_direct_refs: direct_refs,
            model_id: model_id.into(),
            prompt_hash,
            schema_version: 1,
            algorithm_revision: algo.into(),
            effective_config_hash: CONFIG,
            job_fingerprint: fp,
            status: DerivationRunStatus::Succeeded,
            quota_usage: DerivationQuotaUsage {
                input_tokens: 17,
                output_tokens: 5,
                calls: 1,
                wall_time_us: 1_000,
            },
            created_at_us: at,
        };
        let job_id = JobId::new_v7();
        let base_job = DurableJob {
            job_id,
            idempotency_key: format!("semantic_synthesis:{target_rev}"),
            target_revision: target_rev,
            target_watermark: 1,
            target_generation: 1,
            kind: algo.into(),
            algorithm_revision: algo.into(),
            model_id: Some(model_id.into()),
            priority: 1,
            state: JobStatus::Queued,
            attempt: 1,
            backoff_until_us: None,
            config_hash: CONFIG,
            budget: JobBudget {
                max_items: 1,
                max_bytes: Some(8192),
                max_input_tokens: Some(4096),
                max_output_tokens: Some(1024),
                max_calls: Some(1),
                max_wall_time_ms: 5_000,
            },
            terminal: None,
            lease_until_us: None,
        };
        self.handle
            .commit(
                cmd(at, vec![JournalPayload::JobState(base_job.clone())]),
                at,
            )
            .await
            .unwrap();
        self.handle
            .commit(
                cmd(
                    at,
                    vec![JournalPayload::JobLease(JobLease {
                        job_id,
                        target_generation: 1,
                        attempt: 2,
                        lease_until_us: at + 1_000_000,
                    })],
                ),
                at,
            )
            .await
            .unwrap();
        let mut done = base_job;
        done.state = JobStatus::Succeeded;
        done.attempt = 2;
        done.terminal = Some(Box::new(JobTerminalAudit {
            outcome: JobTerminalOutcome::Succeeded,
            reason: JobTerminalReason::Completed,
            result_ref: Some(digest_id.to_string()),
        }));
        self.handle
            .commit(
                cmd(
                    at,
                    vec![
                        JournalPayload::SemanticDerivationRunRecorded(Box::new(run)),
                        JournalPayload::SemanticDigestRecorded(Box::new(digest.clone())),
                        JournalPayload::JobState(done),
                    ],
                ),
                at,
            )
            .await
            .unwrap();
        digest
    }

    async fn submit_proposal(&self, request: SubmitProposalRequest, at: i64) -> RevisionProposal {
        let view =
            SemanticCurrentView::from_snapshot(&self.handle.project().await.unwrap()).unwrap();
        let ProposalResolution::Revision { value, command } = RevisionProposalService
            .submit(&view, proposal_ctx(at), request)
            .unwrap()
        else {
            panic!("expected proposal revision")
        };
        self.handle.commit(command, at).await.unwrap();
        *value
    }

    async fn seed_active_atom(&self, proposal: &RevisionProposal, at: i64) -> Atom {
        let snap = self.handle.project().await.unwrap();
        let intent = WebAcceptanceIntent::for_review(proposal, snap.frontier, None).unwrap();
        let (receipt, obs) = web_source(proposal, &intent, at, self.repo_id, None);
        let view = SemanticCurrentView::from_snapshot(&snap).unwrap();
        let accepted = RevisionProposalService
            .accept(
                &view,
                proposal_ctx(at),
                proposal.proposal_id,
                AtomAcceptanceContext::Web {
                    observation: Box::new(obs.clone()),
                    receipt: Box::new(receipt.clone()),
                    authorized_scope_ceiling: self.repo_scope(),
                    intent,
                },
            )
            .unwrap();
        let mut events = source_events(&receipt, &obs, at);
        events.extend(accepted.command.events().iter().cloned());
        self.handle
            .commit(
                JournalCommand::new(accepted.command.command_id(), events).unwrap(),
                at,
            )
            .await
            .unwrap();
        *accepted.atom
    }

    async fn current_facts(&self) -> CurrentFacts {
        CurrentFacts::try_from(self.handle.project().await.unwrap()).unwrap()
    }

    async fn seed_active_procedure(
        &self,
        proposal: &RevisionProposal,
        at: i64,
    ) -> ProcedureRevision {
        let snap = self.handle.project().await.unwrap();
        let coverage = empty_capability_coverage();
        let intent =
            WebAcceptanceIntent::for_review(proposal, snap.frontier, Some(&coverage)).unwrap();
        let (receipt, obs) = web_source(proposal, &intent, at, self.repo_id, None);
        let view = SemanticCurrentView::from_snapshot(&snap).unwrap();
        let ProcedureAcceptanceResolution::Command {
            procedure, command, ..
        } = accept_procedure(
            &view,
            proposal_ctx(at),
            proposal.proposal_id,
            ProcedureAcceptanceContext::Manual(AtomAcceptanceContext::Web {
                observation: Box::new(obs.clone()),
                receipt: Box::new(receipt.clone()),
                authorized_scope_ceiling: self.repo_scope(),
                intent,
            }),
            None,
            None,
            &manual_promotion(),
        )
        .unwrap()
        else {
            panic!("expected procedure command")
        };
        let mut events = source_events(&receipt, &obs, at);
        events.extend(command.events().iter().cloned());
        self.handle
            .commit(
                JournalCommand::new(command.command_id(), events).unwrap(),
                at,
            )
            .await
            .unwrap();
        *procedure
    }

    fn scheduler(&self, llm: LlmConfig, dreaming: DreamingConfig) -> BackgroundScheduler {
        BackgroundScheduler::new(
            self.handle.clone(),
            SessionCatalogService::new(self.handle.clone(), CONFIG),
            SessionImportWorker::new(
                self.handle.clone(),
                self.runtime.clone(),
                Arc::clone(&self.report),
            )
            .unwrap(),
            Arc::clone(&self.report),
            self.runtime.clone(),
            SynthesisPlanner::new(llm),
            dreaming,
        )
    }

    fn governance(&self) -> HumanGovernanceService {
        HumanGovernanceService::with_acceptance(
            self.handle.clone(),
            CONFIG,
            self.runtime.clone(),
            manual_promotion(),
        )
        .with_session_report(Arc::clone(&self.report))
    }

    async fn shutdown(mut self) -> (TempDir, PathBuf) {
        self.handle.shutdown().await.unwrap();
        if let Some(actor) = self.actor.take() {
            actor.await.unwrap().unwrap();
        }
        (self._temp, self.store_path)
    }
}

fn cmd(at: i64, payloads: Vec<JournalPayload>) -> JournalCommand {
    JournalCommand::new(
        CommandId::new_v7(),
        payloads
            .into_iter()
            .map(|p| JournalEventDraft::runtime(at, CONFIG, ALGO, p))
            .collect(),
    )
    .unwrap()
}

fn proposal_ctx(at: i64) -> ProposalCommandContext {
    ProposalCommandContext {
        command_id: CommandId::new_v7(),
        occurred_at_us: at,
        effective_config_hash: CONFIG,
        algorithm_revision: ALGO.into(),
    }
}

fn manual_promotion() -> GlobalPromotionConfig {
    GlobalPromotionConfig {
        atom: PromotionLevel::Manual,
        procedure: PromotionLevel::Manual,
        core_membership: PromotionLevel::Manual,
    }
}

fn llm_config(base_url: &str) -> LlmConfig {
    LlmConfig {
        base_url: ValidatedBaseUrl::parse(base_url).unwrap(),
        api_key_env: "PATH".into(),
        ..LlmConfig::default()
    }
}

fn fast_dreaming(auto_accept: bool) -> DreamingConfig {
    DreamingConfig {
        deep_enabled: true,
        deep_interval: DurationValue::from_seconds(60).unwrap(),
        deep_min_delta: 1,
        deep_max_clusters_per_run: 24,
        deep_auto_accept_descriptive: auto_accept,
        ..DreamingConfig::default()
    }
}

fn web_source(
    proposal: &RevisionProposal,
    intent: &WebAcceptanceIntent,
    at: i64,
    repo_id: RepositoryId,
    worktree_id: Option<WorktreeId>,
) -> (SourceReceipt, SourceObservation) {
    let payload = intent.canonical(proposal).unwrap();
    let instance =
        SourceInstanceId::parse(format!("web-acceptance:{}", proposal.proposal_id)).unwrap();
    let revision = SourceRevision::parse(proposal.proposal_revision_id.to_string()).unwrap();
    let record = SourceRecordIdentity::parse(intent.record_identity(proposal)).unwrap();
    let obs_id = source_observation_id(&instance, &revision, &record).unwrap();
    let receipt_id = source_receipt_id(&instance, &revision, &record).unwrap();
    let digest = hex(&payload_fingerprint(1, payload.as_bytes(), None).unwrap());
    let receipt = SourceReceipt {
        protected_presentation: None,
        source_receipt_id: receipt_id,
        source_observation_id: obs_id,
        source_instance_id: instance.clone(),
        source_kind: EvidenceSourceKind::Other,
        identity_domain: WEB_ACCEPTANCE_EVENT_MANIFEST_REF.into(),
        source_ref: proposal.proposal_id.to_string(),
        source_session_ref: "human-governance".into(),
        source_revision: revision.clone(),
        source_record_identity: record.clone(),
        identity_strength: IdentityStrength::StableNative,
        source_sequence: 1,
        source_sequence_origin: Some(1),
        task_id: None,
        repository_instance_id: Some(repo_id),
        worktree_instance_id: worktree_id,
        source_byte_range: None,
        spool_byte_range: EvidenceByteRange { start: 1, end: 2 },
        source_revision_mode: SourceRevisionMode::Append,
        previous_source_revision: None,
        close_watermark: None,
        observation_role: ObservationRole::Message,
        unsupported_record_classification: None,
        capture_completeness: CaptureCompleteness::Complete,
        archive_mode: SourceArchiveMode::Exact,
        cas_ref: CasDigest::for_protected_bytes(payload.as_bytes()).to_string(),
        protected_length: payload.len() as u64,
        original_length: payload.len() as u64,
        protected_secret_digest: None,
        redaction_spans: Vec::new(),
        adapter_revision: 1,
        adapter_manifest_ref: WEB_ACCEPTANCE_EVENT_MANIFEST_REF.into(),
        eligible_event_manifest_ref: WEB_ACCEPTANCE_EVENT_MANIFEST_REF.into(),
        parser_revision: 1,
        canonicalization_revision: 1,
        detector_revision: 1,
        redaction_revision: 1,
        protection_key_generation: 1,
        event_time_us: at,
        event_time_provenance: None,
        recorded_at_us: at,
        lifecycle: None,
    };
    let obs = SourceObservation {
        source_local_evidence: None,
        source_observation_id: obs_id,
        source_instance_id: instance,
        source_revision: revision,
        source_record_identity: record,
        observation_role: ObservationRole::Message,
        identity_strength: IdentityStrength::StableNative,
        payload_fingerprint: digest,
        source_receipt_ref: receipt_id,
        source_role: SourceRole::User,
        content_trust: ContentTrust::UserStatement,
        capture_completeness: CaptureCompleteness::Complete,
        adapter_revision: 1,
        parser_revision: 1,
        canonicalization_revision: 1,
        detector_revision: 1,
        redaction_revision: 1,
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
            adapter_manifest_ref: WEB_ACCEPTANCE_EVENT_MANIFEST_REF.into(),
            adapter_revision: 1,
            strong_gate_receipt_ref: None,
            admission: CorrelationAdmission::Unavailable,
            partial_correlation_ref: None,
            possible_duplicate_group_id: None,
        },
        scope_effect_claims: Vec::new(),
    };
    (receipt, obs)
}

fn source_events(
    receipt: &SourceReceipt,
    obs: &SourceObservation,
    at: i64,
) -> Vec<JournalEventDraft> {
    [
        JournalPayload::SourceReceiptRecorded(Box::new(receipt.clone())),
        JournalPayload::SourceObservationRecorded(Box::new(obs.clone())),
        JournalPayload::SourceIngestWatermark(SourceIngestWatermark {
            source_instance_id: receipt.source_instance_id.clone(),
            source_revision: receipt.source_revision.clone(),
            source_sequence: 1,
            confirmed_prefix_digest: None,
            earlier_prefix: None,
        }),
        JournalPayload::DirtyTarget(DirtyTarget {
            target_kind: DirtyTargetKind::EvidenceSurface,
            target_id: obs.source_observation_id.to_string(),
            algorithm_revision: ALGO.into(),
            source_watermark: 1,
        }),
        JournalPayload::DirtyTarget(DirtyTarget {
            target_kind: DirtyTargetKind::PhysicalNormalization,
            target_id: obs.source_observation_id.to_string(),
            algorithm_revision: ALGO.into(),
            source_watermark: 1,
        }),
    ]
    .into_iter()
    .map(|p| JournalEventDraft::runtime(at, CONFIG, ALGO, p))
    .collect()
}

fn atom_draft(
    kind: AtomKind,
    scope: AtomScope,
    subject: &str,
    predicate: &str,
    text: &str,
    evidence_refs: Vec<String>,
) -> AtomDraft {
    let mut ev = evidence_refs;
    ev.sort();
    ev.dedup();
    AtomDraft {
        kind,
        epistemic_status: if kind.is_normative() {
            EpistemicStatus::NotApplicable
        } else {
            EpistemicStatus::Unverified
        },
        value: AtomValue {
            text: text.into(),
            subject: subject.into(),
            predicate: predicate.into(),
            object: Some("repo-policy".into()),
            qualifiers: Vec::new(),
            critical_revision_refs: Vec::new(),
        },
        scope,
        applicability_expr: ApplicabilityExpr::Always,
        future_cue_lifecycle_exprs: None,
        validity_interval: ValidityInterval {
            valid_from_us: 100,
            valid_until_us: None,
        },
        provenance: vec![AtomProvenance::LlmDerived],
        source_observation_refs: Vec::new(),
        evidence_refs: ev,
        supersedes_revision_refs: Vec::new(),
        supports_revision_refs: Vec::new(),
        contradicts_revision_refs: Vec::new(),
    }
}

fn procedure_draft(
    scope: ProcedureScope,
    title: &str,
    summary: &str,
    stage: &str,
    evidence_refs: Vec<String>,
) -> ProcedureDraft {
    let mut ev = evidence_refs;
    ev.sort();
    ev.dedup();
    let cond = ConstraintExpr::Eq {
        field: ConstraintField::Phase,
        value: ConstraintValue::Text("verify".into()),
    };
    ProcedureDraft {
        scope,
        title: title.into(),
        summary: summary.into(),
        kind: ProcedureKind::Workflow,
        when: ProcedureWhen {
            goals: vec!["verify".into()],
            targets: vec!["workspace".into()],
            signals: vec!["edit".into()],
            stage: "verify".into(),
            requires: vec!["cargo".into()],
            excludes: Vec::new(),
        },
        condition_ir_version: 1,
        applicability_expr: cond,
        avoid_expr: ConstraintExpr::Exists {
            field: ConstraintField::FailureSignature,
        },
        completion_expr: ConstraintExpr::Eq {
            field: ConstraintField::VerifierState,
            value: ConstraintValue::Text("passed".into()),
        },
        stage_alignment: None,
        actions: ProcedureActions {
            stages: vec![stage.into()],
            branches: Vec::new(),
            avoid: Vec::new(),
        },
        done: ProcedureDone {
            success: vec!["checks pass".into()],
            abort: vec!["build error".into()],
            verify: vec!["cargo test".into()],
        },
        pitfalls: vec!["skipping format check".into()],
        evidence_refs: ev,
        support_revision_refs: Vec::new(),
    }
}

fn procedure_content(draft: &ProcedureDraft) -> ProviderProcedureContent {
    ProviderProcedureContent {
        title: draft.title.clone(),
        summary: draft.summary.clone(),
        procedure_kind: draft.kind,
        when: draft.when.clone(),
        applicability_expr: draft.applicability_expr.clone(),
        avoid_expr: draft.avoid_expr.clone(),
        completion_expr: draft.completion_expr.clone(),
        stage_alignment: None,
        actions: draft.actions.clone(),
        done: draft.done.clone(),
        pitfalls: draft.pitfalls.clone(),
    }
}

fn procedure_publication_state(
    snap: &ProjectionSnapshot,
    revision_id: RevisionId,
) -> Option<String> {
    let rev_str = revision_id.to_string();
    snap.data_rows()
        .find(|row| {
            row.object_kind.as_deref() == Some("procedure_revision")
                && row.current_revision_id.as_deref() == Some(rev_str.as_str())
        })
        .and_then(|row| row.publication_state.clone())
}

fn procedure_revision_from_snapshot(
    snap: &ProjectionSnapshot,
    revision_id: RevisionId,
) -> Option<ProcedureRevision> {
    let rev_str = revision_id.to_string();
    snap.data_rows()
        .find(|row| {
            row.object_kind.as_deref() == Some("procedure_revision")
                && row.current_revision_id.as_deref() == Some(rev_str.as_str())
        })
        .and_then(|row| row.payload_json.as_deref())
        .and_then(|json| serde_json::from_str::<JournalPayload>(json).ok())
        .and_then(|payload| match payload {
            JournalPayload::ProcedureRevisionRecorded(rev) => Some(*rev),
            _ => None,
        })
}

fn is_cleanup_call(call: &CapturedProviderCall) -> bool {
    call.system_prompt
        .contains("You audit a cluster of open agent-created memory proposals")
}

fn is_active_inspect_call(call: &CapturedProviderCall) -> bool {
    call.system_prompt
        .contains("You periodically inspect active L2 memories")
}

#[tokio::test]
async fn stage1_cleanup_merges_refines_rejects_defers_protects_user_and_anti_thrashes() {
    let fx = DeepDreamFixture::new().await;
    let (_, obs1) = fx
        .commit_l0("s1-a", "lock ordering alpha before beta", 100)
        .await;
    let (_, obs2) = fx
        .commit_l0("s1-b", "acquire lock alpha before beta", 200)
        .await;
    let (_, obs3) = fx
        .commit_l0("s1-c", "incremental build cache note", 300)
        .await;
    let (_, obs4) = fx.commit_l0("s1-d", "temporary noise note", 400).await;
    let (_, obs5) = fx
        .commit_l0("s1-e", "unconfirmed telemetry observation", 500)
        .await;
    let (_, obs6) = fx
        .commit_l0("s1-f", "stable migration checklist item", 600)
        .await;

    let o1 = obs1.source_observation_id.to_string();
    let o2 = obs2.source_observation_id.to_string();
    let o3 = obs3.source_observation_id.to_string();
    let o4 = obs4.source_observation_id.to_string();
    let o5 = obs5.source_observation_id.to_string();
    let o6 = obs6.source_observation_id.to_string();

    let submit_claim =
        |subj: &str, text: &str, ev: String, by: ProposalCreatedBy| SubmitProposalRequest {
            target_kind: ProposalTargetKind::Atom,
            target_id: None,
            base_revision_id: None,
            operation: ProposalOperation::Create,
            payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
                draft: atom_draft(
                    AtomKind::Claim,
                    fx.repo_scope(),
                    subj,
                    "states",
                    text,
                    vec![ev.clone()],
                ),
            })),
            evidence_refs: vec![ev.clone()],
            source_cohort_refs: vec![ev],
            eligibility: ProposalEligibility::ManualRequired,
            created_by: by,
        };

    let keeper = fx
        .submit_proposal(
            submit_claim(
                "mutex lock ordering",
                "Acquire lock alpha before lock beta to prevent deadlock",
                o1.clone(),
                ProposalCreatedBy::Agent,
            ),
            700,
        )
        .await;
    let loser = fx
        .submit_proposal(
            submit_claim(
                "mutex lock ordering rule",
                "Always acquire lock alpha before lock beta to avoid deadlock",
                o2.clone(),
                ProposalCreatedBy::Agent,
            ),
            710,
        )
        .await;
    let user_prop = fx
        .submit_proposal(
            submit_claim(
                "mutex lock ordering",
                "User authored lock alpha before lock beta note",
                o1.clone(),
                ProposalCreatedBy::User,
            ),
            720,
        )
        .await;
    let refine_me = fx
        .submit_proposal(
            submit_claim(
                "incremental cargo cache",
                "Reuse target dir for faster rust builds",
                o3.clone(),
                ProposalCreatedBy::Agent,
            ),
            730,
        )
        .await;
    let reject_me = fx
        .submit_proposal(
            submit_claim(
                "ephemeral debug scratch",
                "Deleted temporary printf log on branch",
                o4.clone(),
                ProposalCreatedBy::Agent,
            ),
            740,
        )
        .await;
    let defer_me = fx
        .submit_proposal(
            submit_claim(
                "telemetry latency spike",
                "Latency might increase during vacuum",
                o5.clone(),
                ProposalCreatedBy::Agent,
            ),
            750,
        )
        .await;
    let keep_me = fx
        .submit_proposal(
            submit_claim(
                "schema migration discipline",
                "Keep schema migrations backwards compatible",
                o6.clone(),
                ProposalCreatedBy::Agent,
            ),
            760,
        )
        .await;

    let keeper_id = keeper.proposal_id.to_string();
    let loser_id = loser.proposal_id.to_string();
    let refine_id = refine_me.proposal_id.to_string();
    let reject_id = reject_me.proposal_id.to_string();
    let defer_id = defer_me.proposal_id.to_string();
    let keep_id = keep_me.proposal_id.to_string();
    let user_id = user_prop.proposal_id.to_string();

    let stub = DynamicProviderStub::spawn(move |call| {
        if !is_cleanup_call(call) {
            return serde_json::json!({"ops": []});
        }
        let ids: Vec<String> = call.user_input["proposals"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|p| p["proposal_id"].as_str().map(str::to_owned))
            .collect();
        assert!(
            !ids.contains(&user_id),
            "User-created proposal must never enter deep_dream_v1 prompt"
        );
        let mut decisions = Vec::new();
        if ids.contains(&keeper_id) && ids.contains(&loser_id) {
            decisions.push(serde_json::json!({
                "action": "merge",
                "proposal_id": keeper_id,
                "merged_proposal_ids": [loser_id],
                "refined_atom": {
                    "atom_kind": "claim",
                    "value": {
                        "text": "Acquire lock alpha strictly before lock beta to prevent deadlocks.",
                        "subject": "mutex lock ordering",
                        "predicate": "states",
                        "object": "alpha-before-beta"
                    }
                }
            }));
        }
        if ids.contains(&refine_id) {
            decisions.push(serde_json::json!({
                "action": "refine",
                "proposal_id": refine_id,
                "refined_atom": {
                    "atom_kind": "claim",
                    "value": {
                        "text": "Preserve the workspace Cargo target directory to accelerate incremental builds.",
                        "subject": "incremental cargo cache",
                        "predicate": "states",
                        "object": "reuse-target-dir"
                    }
                }
            }));
        }
        if ids.contains(&reject_id) {
            decisions.push(serde_json::json!({
                "action": "reject",
                "proposal_id": reject_id,
                "reason": "one-off debug noise"
            }));
        }
        if ids.contains(&defer_id) {
            decisions.push(serde_json::json!({
                "action": "defer",
                "proposal_id": defer_id,
                "defer_waiting_on": "new_evidence",
                "reason": "needs corroborating run"
            }));
        }
        if ids.contains(&keep_id) {
            decisions.push(serde_json::json!({
                "action": "keep",
                "proposal_id": keep_id,
                "auto_accept_recommended": false
            }));
        }
        serde_json::json!({"decisions": decisions})
    })
    .await;

    let dreaming = fast_dreaming(false);
    let scheduler = fx.scheduler(llm_config(&stub.base_url), dreaming.clone());
    scheduler.run_once().await.unwrap();

    let calls_run1 = stub.call_count();
    assert!(calls_run1 >= 1);
    let view = SemanticCurrentView::from_snapshot(&fx.handle.project().await.unwrap()).unwrap();

    // MERGE: keeper refined with union of evidence & cohort refs; loser Superseded.
    let merged_keeper = view.proposals.get(&keeper.proposal_id).unwrap();
    assert_eq!(merged_keeper.status, ProposalStatus::Pending);
    assert_eq!(
        merged_keeper.review_reason.as_deref(),
        Some(deep_dream::KIND)
    );
    assert!(merged_keeper.evidence_refs.contains(&o1));
    assert!(merged_keeper.evidence_refs.contains(&o2));
    assert!(merged_keeper.source_cohort_refs.contains(&o1));
    assert!(merged_keeper.source_cohort_refs.contains(&o2));
    let merged_loser = view.proposals.get(&loser.proposal_id).unwrap();
    assert_eq!(merged_loser.status, ProposalStatus::Superseded);
    assert_eq!(
        merged_loser.review_reason.as_deref(),
        Some("deep_dream_merged")
    );

    // REFINE / REJECT / DEFER / KEEP.
    let refined = view.proposals.get(&refine_me.proposal_id).unwrap();
    assert_eq!(refined.status, ProposalStatus::Pending);
    assert_eq!(refined.review_reason.as_deref(), Some(deep_dream::KIND));
    assert_ne!(refined.proposal_revision_id, refine_me.proposal_revision_id);

    let rejected = view.proposals.get(&reject_me.proposal_id).unwrap();
    assert_eq!(rejected.status, ProposalStatus::Rejected);
    assert!(
        rejected
            .review_reason
            .as_deref()
            .is_some_and(|r| r.starts_with("deep_dream_v1:"))
    );

    let deferred = view.proposals.get(&defer_me.proposal_id).unwrap();
    assert_eq!(deferred.status, ProposalStatus::Deferred);
    assert_eq!(deferred.waiting_on, vec![ProposalWaitingOn::NewEvidence]);

    let kept = view.proposals.get(&keep_me.proposal_id).unwrap();
    assert_eq!(kept.proposal_revision_id, keep_me.proposal_revision_id);
    assert_eq!(kept.status, ProposalStatus::Pending);

    // User proposal strictly untouched.
    let untouched_user = view.proposals.get(&user_prop.proposal_id).unwrap();
    assert_eq!(untouched_user, &user_prop);

    // Anti-thrashing: second scheduled tick AND manual re-run with no new delta make 0 LLM calls.
    scheduler.run_once().await.unwrap();
    assert_eq!(stub.call_count(), calls_run1);
    let current = fx.current_facts().await;
    let rep = fx.report.read().await.clone();
    let planner = SynthesisPlanner::new(llm_config(&stub.base_url));
    let (manual_jobs, status, _) = deep_dream::plan_manual_jobs(
        &fx.handle,
        &current,
        rep.as_ref(),
        CONFIG,
        &planner,
        &dreaming,
        Some(fx.repo_id),
        RequestId::new_v7(),
    )
    .await
    .unwrap();
    assert_eq!(status, DeepDreamTriggerStatus::Queued);
    fx.handle
        .commit(
            cmd(
                900,
                manual_jobs
                    .into_iter()
                    .map(JournalPayload::JobState)
                    .collect(),
            ),
            900,
        )
        .await
        .unwrap();
    scheduler.run_once().await.unwrap();
    assert_eq!(
        stub.call_count(),
        calls_run1,
        "anti-thrashing must skip already-audited unchanged proposals with 0 LLM calls"
    );

    drop(scheduler);
    let _ = stub.shutdown().await;
    let (_keep_temp, store_path) = fx.shutdown().await;
    let reopened = JournalWriter::open(&store_path).await.unwrap();
    let replayed = SemanticCurrentView::from_snapshot(&reopened.project().await.unwrap()).unwrap();
    assert_eq!(
        replayed.proposals.get(&user_prop.proposal_id),
        Some(&user_prop)
    );
    assert_eq!(
        replayed.proposals.get(&loser.proposal_id).unwrap().status,
        ProposalStatus::Superseded
    );
}

#[tokio::test]
async fn deep_dream_descriptive_auto_accept_end_to_end_matrix_and_store_boundary() {
    let fx = DeepDreamFixture::new().await;
    let (r1, obs1) = fx
        .commit_l0("sess-a", "cargo nextest speeds up runs", 100)
        .await;
    let (r2, obs2) = fx
        .commit_l0("sess-b", "cargo check caches artifacts", 200)
        .await;
    let (_, obs_del1) = fx
        .commit_l0("sess-del1", "legacy secret cache note", 300)
        .await;
    let (_, obs_del2) = fx
        .commit_l0("sess-del2", "legacy secret cache note two", 400)
        .await;
    let d1 = fx
        .commit_source_digest(&r1, &obs1, "cargo nextest speeds up runs", "verified", 500)
        .await;
    let d2 = fx
        .commit_source_digest(&r2, &obs2, "cargo check caches artifacts", "verified", 600)
        .await;

    let o1 = obs1.source_observation_id.to_string();
    let o2 = obs2.source_observation_id.to_string();
    let od1 = obs_del1.source_observation_id.to_string();
    let od2 = obs_del2.source_observation_id.to_string();
    let mut dig_refs = vec![
        d1.semantic_digest_id.to_string(),
        d2.semantic_digest_id.to_string(),
    ];
    dig_refs.sort();
    let mut obs_refs = vec![o1.clone(), o2.clone()];
    obs_refs.sort();
    let mut del_refs = vec![od1.clone(), od2.clone()];
    del_refs.sort();

    // Pre-existing Active Atom for conflict + Replace boundary tests.
    let active_seed_prop = fx
        .submit_proposal(
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Atom,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
                    draft: atom_draft(
                        AtomKind::Claim,
                        fx.repo_scope(),
                        "api rate limiter",
                        "uses",
                        "Token bucket rate limiter is enabled on public routes.",
                        obs_refs.clone(),
                    ),
                })),
                evidence_refs: obs_refs.clone(),
                source_cohort_refs: obs_refs.clone(),
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
            700,
        )
        .await;
    let active_atom = fx.seed_active_atom(&active_seed_prop, 710).await;

    // Seed and forget a descriptive Outcome Atom backed by [od1, od2] so
    // ObjectDeletionCandidateAdmissionView blocks neg_tombstoned via FixedSuppression.
    let to_forget_prop = fx
        .submit_proposal(
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Atom,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
                    draft: atom_draft(
                        AtomKind::Outcome,
                        fx.repo_scope(),
                        "legacy token cache",
                        "stores",
                        "Legacy cache stores ephemeral tokens on disk.",
                        del_refs.clone(),
                    ),
                })),
                evidence_refs: del_refs.clone(),
                source_cohort_refs: del_refs.clone(),
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
            720,
        )
        .await;
    let forgotten_atom = fx.seed_active_atom(&to_forget_prop, 730).await;
    let neg_tombstoned = fx
        .submit_proposal(
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Atom,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
                    draft: atom_draft(
                        AtomKind::Outcome,
                        fx.repo_scope(),
                        "legacy token cache",
                        "stores",
                        "Legacy cache stores ephemeral tokens on disk for reuse.",
                        del_refs.clone(),
                    ),
                })),
                evidence_refs: del_refs.clone(),
                source_cohort_refs: del_refs.clone(),
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
            740,
        )
        .await;
    let snap_before_forget = fx.handle.project().await.unwrap();
    let del_target = ObjectDeletionTarget::Atom {
        atom_id: forgotten_atom.atom_id,
    };
    let del_preview = object_deletion_preview(&snap_before_forget, del_target).unwrap();
    let gov = fx.governance();
    assert!(matches!(
        gov.forget_object(
            RequestId::new_v7(),
            snap_before_forget.frontier,
            del_target,
            del_preview.exact_revision_ids,
            del_preview.deletion_generation,
        )
        .await
        .unwrap(),
        HumanActionOutcome::Applied { .. }
    ));

    // Positive 1: Repository scope descriptive Claim backed by >=2 distinct valid digests.
    let pos_repo_digests = fx
        .submit_proposal(
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Atom,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
                    draft: atom_draft(
                        AtomKind::Claim,
                        fx.repo_scope(),
                        "cargo nextest runner",
                        "accelerates",
                        "Cargo nextest runs test targets in parallel.",
                        dig_refs.clone(),
                    ),
                })),
                evidence_refs: dig_refs.clone(),
                source_cohort_refs: obs_refs.clone(),
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
            800,
        )
        .await;

    // Positive 2: Worktree scope descriptive Fact backed by >=2 distinct sessions' L0 observations.
    let pos_wt_sessions = fx
        .submit_proposal(
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Atom,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
                    draft: atom_draft(
                        AtomKind::Fact,
                        fx.wt_scope(),
                        "workspace fixture directory",
                        "resides_in",
                        "Integration fixtures reside under crates/evertrace-testkit.",
                        obs_refs.clone(),
                    ),
                })),
                evidence_refs: obs_refs.clone(),
                source_cohort_refs: obs_refs.clone(),
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
            810,
        )
        .await;

    // Negative matrix (all MUST stay Pending + ManualRequired even when LLM recommends auto-accept).
    let neg_constraint = fx
        .submit_proposal(
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Atom,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
                    draft: atom_draft(
                        AtomKind::Constraint,
                        fx.repo_scope(),
                        "single writer",
                        "must_preserve",
                        "Only one JournalWriter may hold the write lock.",
                        dig_refs.clone(),
                    ),
                })),
                evidence_refs: dig_refs.clone(),
                source_cohort_refs: obs_refs.clone(),
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
            820,
        )
        .await;
    let neg_decision = fx
        .submit_proposal(
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Atom,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
                    draft: atom_draft(
                        AtomKind::Decision,
                        fx.repo_scope(),
                        "merge policy",
                        "selects",
                        "Preserve branch commits with merge commits instead of squash.",
                        dig_refs.clone(),
                    ),
                })),
                evidence_refs: dig_refs.clone(),
                source_cohort_refs: obs_refs.clone(),
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
            830,
        )
        .await;
    let neg_global = fx
        .submit_proposal(
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Atom,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
                    draft: atom_draft(
                        AtomKind::Claim,
                        AtomScope::Global,
                        "global rust edition",
                        "uses",
                        "Global workspace uses Rust 2024 edition.",
                        dig_refs.clone(),
                    ),
                })),
                evidence_refs: dig_refs.clone(),
                source_cohort_refs: obs_refs.clone(),
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
            840,
        )
        .await;
    let neg_task = fx
        .submit_proposal(
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Atom,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
                    draft: atom_draft(
                        AtomKind::Claim,
                        AtomScope::Task {
                            task_id: fx.task_id,
                        },
                        "task scratch note",
                        "notes",
                        "Task-scoped observation stays manual.",
                        dig_refs.clone(),
                    ),
                })),
                evidence_refs: dig_refs.clone(),
                source_cohort_refs: obs_refs.clone(),
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
            850,
        )
        .await;
    let neg_single_digest = fx
        .submit_proposal(
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Atom,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
                    draft: atom_draft(
                        AtomKind::Claim,
                        fx.repo_scope(),
                        "single digest claim",
                        "observes",
                        "Only one digest backs this claim.",
                        vec![d1.semantic_digest_id.to_string()],
                    ),
                })),
                evidence_refs: vec![d1.semantic_digest_id.to_string()],
                source_cohort_refs: vec![o1.clone()],
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
            860,
        )
        .await;
    let neg_conflict = fx
        .submit_proposal(
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Atom,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
                    draft: atom_draft(
                        AtomKind::Claim,
                        fx.repo_scope(),
                        "api rate limiter",
                        "uses",
                        "Sliding window rate limiter replaced token bucket.",
                        dig_refs.clone(),
                    ),
                })),
                evidence_refs: dig_refs.clone(),
                source_cohort_refs: obs_refs.clone(),
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
            870,
        )
        .await;
    let neg_procedure = fx
        .submit_proposal(
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Procedure,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Procedure(Box::new(ProcedureProposalPayload::Create {
                    draft: procedure_draft(
                        fx.proc_repo_scope(),
                        "Run clippy check",
                        "Always run clippy before PR",
                        "cargo clippy --workspace",
                        dig_refs.clone(),
                    ),
                })),
                evidence_refs: dig_refs.clone(),
                source_cohort_refs: obs_refs.clone(),
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
            880,
        )
        .await;
    let neg_replace = fx
        .submit_proposal(
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Atom,
                target_id: Some(ProposalTargetId::Atom(active_atom.atom_id)),
                base_revision_id: Some(active_atom.revision_id),
                operation: ProposalOperation::Replace,
                payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Replace {
                    draft: atom_draft(
                        AtomKind::Claim,
                        fx.repo_scope(),
                        "api rate limiter",
                        "uses",
                        "Token bucket rate limiter with burst limit 64.",
                        dig_refs.clone(),
                    ),
                })),
                evidence_refs: dig_refs.clone(),
                source_cohort_refs: obs_refs.clone(),
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
            890,
        )
        .await;
    let neg_user = fx
        .submit_proposal(
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Atom,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
                    draft: atom_draft(
                        AtomKind::Claim,
                        fx.repo_scope(),
                        "user authored claim",
                        "notes",
                        "User proposals are never auto-accepted by Deep Dream.",
                        dig_refs.clone(),
                    ),
                })),
                evidence_refs: dig_refs.clone(),
                source_cohort_refs: obs_refs.clone(),
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::User,
            },
            900,
        )
        .await;

    // LLM aggressively recommends auto_accept_recommended=true on every single proposal it sees.
    let stub = DynamicProviderStub::spawn(|call| {
        if !is_cleanup_call(call) {
            return serde_json::json!({"ops": []});
        }
        let decisions: Vec<_> = call.user_input["proposals"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|p| p["proposal_id"].as_str())
            .map(|id| {
                serde_json::json!({
                    "action": "keep",
                    "proposal_id": id,
                    "auto_accept_recommended": true
                })
            })
            .collect();
        serde_json::json!({"decisions": decisions})
    })
    .await;

    let scheduler = fx.scheduler(llm_config(&stub.base_url), fast_dreaming(true));
    scheduler.run_once().await.unwrap();

    let snap = fx.handle.project().await.unwrap();
    let rt_after = RuntimeSchedulerView::from_snapshot(&snap).unwrap();
    let dd_jobs: Vec<_> = rt_after
        .jobs
        .iter()
        .filter(|j| j.kind == deep_dream::KIND)
        .collect();
    assert!(
        dd_jobs.iter().any(|j| j.state == JobStatus::Succeeded),
        "expected succeeded deep_dream_v1 job (calls={}), got jobs={dd_jobs:?}",
        stub.call_count()
    );
    let view = SemanticCurrentView::from_snapshot(&snap).unwrap();

    let mut expected_auto_revs = Vec::new();
    for pos in [&pos_repo_digests, &pos_wt_sessions] {
        let accepted = view.proposals.get(&pos.proposal_id).unwrap();
        assert_eq!(
            accepted.status,
            ProposalStatus::Accepted,
            "expected Accepted for {} (calls={}, jobs={dd_jobs:?})",
            pos.proposal_id,
            stub.call_count()
        );
        assert_eq!(accepted.eligibility, ProposalEligibility::AutoEligible);
        assert_eq!(
            accepted.review_reason.as_deref(),
            Some("automatic_acceptance")
        );
        let audit = accepted.acceptance.as_ref().unwrap();
        let ProposalAcceptanceAuthority::DeepDreamDescriptive {
            corroborating_refs, ..
        } = &audit.authority_basis
        else {
            panic!("expected DeepDreamDescriptive authority")
        };
        assert!(corroborating_refs.len() >= 2);
        let AcceptedProposalTarget::Atom { atom_id, .. } = audit.accepted_target else {
            panic!("expected accepted Atom target")
        };
        let atom = view.atoms.get(&atom_id).unwrap();
        assert_eq!(atom.authority, AtomAuthority::AgentInferred);
        assert_eq!(atom.epistemic_status, EpistemicStatus::Unverified);
        assert!(atom.user_authorization_provenance.is_none());
        assert!(atom.policy_authority_provenance.is_none());
        expected_auto_revs.push(accepted.proposal_revision_id);
    }

    // Both auto-accepted descriptive Atoms must appear in read_automatic_acceptance_refs.
    let reader = fx.handle.read_handle();
    let (frontier, identity) = reader.state().await.unwrap();
    let read_state = evertrace_domain::query::ObjectReadState {
        frontier,
        data_identity: identity,
        effective_config_hash: hex(&CONFIG),
    };
    let (auto_refs, _) = reader
        .automatic_acceptance_refs(None, 8, read_state)
        .await
        .unwrap()
        .unwrap();
    for rev in &expected_auto_revs {
        assert!(
            auto_refs.contains(rev),
            "automatic_acceptance_refs missing {rev}"
        );
    }

    // Every single negative boundary MUST remain Pending + ManualRequired.
    for neg in [
        &neg_constraint,
        &neg_decision,
        &neg_global,
        &neg_task,
        &neg_single_digest,
        &neg_tombstoned,
        &neg_conflict,
        &neg_procedure,
        &neg_replace,
        &neg_user,
    ] {
        let live = view.proposals.get(&neg.proposal_id).unwrap();
        assert_eq!(
            live.status,
            ProposalStatus::Pending,
            "negative boundary {} must stay Pending",
            neg.proposal_id
        );
        assert_eq!(live.eligibility, ProposalEligibility::ManualRequired);
    }

    // Negative 11: deep_auto_accept_descriptive = false prevents auto-accepting an eligible Claim.
    let neg_disabled_flag = fx
        .submit_proposal(
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Atom,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
                    draft: atom_draft(
                        AtomKind::Claim,
                        fx.repo_scope(),
                        "rustfmt edition",
                        "formats",
                        "Workspace formats code with Rust 2024 edition.",
                        dig_refs.clone(),
                    ),
                })),
                evidence_refs: dig_refs.clone(),
                source_cohort_refs: obs_refs.clone(),
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
            1_000,
        )
        .await;
    let disabled_dreaming = fast_dreaming(false);
    let planner = SynthesisPlanner::new(llm_config(&stub.base_url));
    let current = fx.current_facts().await;
    let rep = fx.report.read().await.clone();
    let (manual_jobs, trigger_status, _) = deep_dream::plan_manual_jobs(
        &fx.handle,
        &current,
        rep.as_ref(),
        CONFIG,
        &planner,
        &disabled_dreaming,
        Some(fx.repo_id),
        RequestId::new_v7(),
    )
    .await
    .unwrap();
    assert_eq!(trigger_status, DeepDreamTriggerStatus::Queued);
    fx.handle
        .commit(
            cmd(
                1_010,
                manual_jobs
                    .into_iter()
                    .map(JournalPayload::JobState)
                    .collect(),
            ),
            1_010,
        )
        .await
        .unwrap();
    let disabled_scheduler = fx.scheduler(llm_config(&stub.base_url), disabled_dreaming);
    disabled_scheduler.run_once().await.unwrap();
    let after_disabled =
        SemanticCurrentView::from_snapshot(&fx.handle.project().await.unwrap()).unwrap();
    assert_eq!(
        after_disabled
            .proposals
            .get(&neg_disabled_flag.proposal_id)
            .unwrap()
            .status,
        ProposalStatus::Pending
    );

    // Store defense-in-depth: forged DeepDreamDescriptive commit for Constraint MUST be rejected.
    let dd_job_id = RuntimeSchedulerView::from_snapshot(&fx.handle.project().await.unwrap())
        .unwrap()
        .jobs
        .into_iter()
        .find(|j| j.kind == deep_dream::KIND && j.state == JobStatus::Succeeded)
        .unwrap()
        .job_id;
    let ProposalPayload::Atom(ref c_payload) = neg_constraint.payload else {
        unreachable!()
    };
    let AtomProposalPayload::Create { draft: c_draft } = c_payload.as_ref() else {
        unreachable!()
    };
    let forged_prop_rev = RevisionId::new_v7();
    let forged_atom = Atom {
        atom_id: AtomId::new_v7(),
        revision_id: RevisionId::new_v7(),
        parent_revision_id: None,
        accepted_proposal_id: Some(neg_constraint.proposal_id),
        accepted_proposal_revision_id: Some(forged_prop_rev),
        kind: c_draft.kind,
        lifecycle_status: AtomLifecycleStatus::Active,
        epistemic_status: EpistemicStatus::NotApplicable,
        authority: AtomAuthority::AgentInferred,
        value: c_draft.value.clone(),
        scope: c_draft.scope.clone(),
        condition_ir_version: 1,
        applicability_expr: c_draft.applicability_expr.clone(),
        future_cue_lifecycle_exprs: None,
        validity_interval: c_draft.validity_interval.clone(),
        provenance: c_draft.provenance.clone(),
        user_authorization_provenance: None,
        policy_authority_provenance: None,
        source_observation_refs: Vec::new(),
        evidence_refs: dig_refs.clone(),
        supersedes_revision_refs: Vec::new(),
        supports_revision_refs: Vec::new(),
        contradicts_revision_refs: Vec::new(),
        created_at_us: 1_100,
    };
    let mut forged_prop = neg_constraint.clone();
    forged_prop.proposal_revision_id = forged_prop_rev;
    forged_prop.parent_proposal_revision_id = Some(neg_constraint.proposal_revision_id);
    forged_prop.status = ProposalStatus::Accepted;
    forged_prop.eligibility = ProposalEligibility::AutoEligible;
    forged_prop.review_reason = Some("automatic_acceptance".into());
    forged_prop.reviewed_at_us = Some(1_100);
    forged_prop.acceptance = Some(ProposalAcceptance {
        reviewer_identity: format!("deep_dream_v1:{dd_job_id}"),
        acceptance_event_ref: dd_job_id.to_string(),
        reviewed_proposal_revision_id: neg_constraint.proposal_revision_id,
        reviewed_fingerprint: neg_constraint.fingerprint,
        accepted_target: AcceptedProposalTarget::Atom {
            atom_id: forged_atom.atom_id,
            atom_revision_id: forged_atom.revision_id,
            structure_hash: forged_atom.semantic_structure_hash().unwrap(),
        },
        authority_basis: ProposalAcceptanceAuthority::DeepDreamDescriptive {
            job_id: dd_job_id,
            corroborating_refs: dig_refs,
        },
        accepted_at_us: 1_100,
    });
    assert!(
        fx.handle
            .commit(
                cmd(
                    1_100,
                    vec![
                        JournalPayload::RevisionProposalRecorded(Box::new(forged_prop)),
                        JournalPayload::AtomRecorded(Box::new(forged_atom)),
                    ],
                ),
                1_100,
            )
            .await
            .is_err()
    );

    drop(scheduler);
    drop(disabled_scheduler);
    let _ = stub.shutdown().await;
    let _ = fx.shutdown().await;
}

#[tokio::test]
async fn stage2_active_inspection_and_procedure_merge_deprecate_web_acceptance_routing_and_purge() {
    let fx = DeepDreamFixture::new().await;
    let (_, obs_base) = fx
        .commit_l0(
            "base-s",
            "Initial CI verification and release procedures",
            100,
        )
        .await;
    let base_ref = obs_base.source_observation_id.to_string();

    // Seed two overlapping active Atoms + two overlapping active Procedures + one stale Procedure.
    let atom_a_prop = fx
        .submit_proposal(
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Atom,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
                    draft: atom_draft(
                        AtomKind::Claim,
                        fx.repo_scope(),
                        "staging deploy pipeline",
                        "runs",
                        "Staging deploy pipeline runs smoke tests before promotion.",
                        vec![base_ref.clone()],
                    ),
                })),
                evidence_refs: vec![base_ref.clone()],
                source_cohort_refs: vec![base_ref.clone()],
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
            200,
        )
        .await;
    let atom_a = fx.seed_active_atom(&atom_a_prop, 210).await;

    let atom_b_prop = fx
        .submit_proposal(
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Atom,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
                    draft: atom_draft(
                        AtomKind::Claim,
                        fx.repo_scope(),
                        "staging deploy pipeline checks",
                        "runs",
                        "Staging deploy pipeline runs smoke tests prior to release promotion.",
                        vec![base_ref.clone()],
                    ),
                })),
                evidence_refs: vec![base_ref.clone()],
                source_cohort_refs: vec![base_ref.clone()],
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
            220,
        )
        .await;
    let _atom_b = fx.seed_active_atom(&atom_b_prop, 230).await;

    let proc_a_prop = fx
        .submit_proposal(
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Procedure,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Procedure(Box::new(ProcedureProposalPayload::Create {
                    draft: procedure_draft(
                        fx.proc_repo_scope(),
                        "Verify release staging pipeline",
                        "Run release staging verification checklist before merge",
                        "run cargo fmt and cargo test",
                        vec![base_ref.clone()],
                    ),
                })),
                evidence_refs: vec![base_ref.clone()],
                source_cohort_refs: vec![base_ref.clone()],
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
            240,
        )
        .await;
    let proc_a = fx.seed_active_procedure(&proc_a_prop, 250).await;

    let proc_b_prop = fx
        .submit_proposal(
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Procedure,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Procedure(Box::new(ProcedureProposalPayload::Create {
                    draft: procedure_draft(
                        fx.proc_repo_scope(),
                        "Verify release staging pipeline checks",
                        "Run release staging verification checklist before shipping",
                        "run cargo clippy and cargo test",
                        vec![base_ref.clone()],
                    ),
                })),
                evidence_refs: vec![base_ref.clone()],
                source_cohort_refs: vec![base_ref.clone()],
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
            260,
        )
        .await;
    let proc_b = fx.seed_active_procedure(&proc_b_prop, 270).await;

    let proc_stale_prop = fx
        .submit_proposal(
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Procedure,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Procedure(Box::new(ProcedureProposalPayload::Create {
                    draft: procedure_draft(
                        fx.proc_repo_scope(),
                        "Legacy jenkins tarball upload",
                        "Upload legacy jenkins tarball manually via scp",
                        "run legacy jenkins tarball upload script",
                        vec![base_ref.clone()],
                    ),
                })),
                evidence_refs: vec![base_ref.clone()],
                source_cohort_refs: vec![base_ref.clone()],
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
            280,
        )
        .await;
    let proc_stale = fx.seed_active_procedure(&proc_stale_prop, 290).await;

    // Commit a newer L0 observation + SemanticDigest (at=500 > 290) overlapping both stale items.
    let (r_new, obs_new) = fx
        .commit_l0(
            "newer-ci",
            "Legacy jenkins tarball upload is retired; staging deploy pipeline uses GitHub Actions.",
            500,
        )
        .await;
    let d_new = fx
        .commit_source_digest(
            &r_new,
            &obs_new,
            "Legacy jenkins tarball upload retired and staging deploy pipeline runs smoke tests",
            "Replaced manual jenkins scp with automated workflow",
            510,
        )
        .await;

    let l0_l1_snapshot =
        |snap: &evertrace_store::ProjectionSnapshot| -> Vec<(String, Option<String>)> {
            let mut rows: Vec<_> = snap
                .data_rows()
                .filter(|row| {
                    matches!(
                        row.object_kind.as_deref(),
                        Some(
                            "source_receipt"
                                | "source_observation"
                                | "evidence_surface"
                                | "semantic_digest"
                        )
                    )
                })
                .map(|r| {
                    (
                        r.row_id.clone(),
                        r.payload_json.as_deref().map(str::to_owned),
                    )
                })
                .collect();
            rows.sort();
            rows
        };
    let l0_l1_before = l0_l1_snapshot(&fx.handle.project().await.unwrap());

    let mut merged_proc_content = procedure_content(&proc_a.draft);
    merged_proc_content.title = "Unified release staging verification".into();
    merged_proc_content.summary = "Consolidated staging verification workflow".into();
    merged_proc_content.actions.stages = vec![
        "run cargo fmt --all -- --check".into(),
        "run cargo clippy and cargo test".into(),
    ];

    let atom_a_id = atom_a.atom_id.to_string();
    let proc_a_id = proc_a.procedure_id.to_string();
    let proc_b_id = proc_b.procedure_id.to_string();
    let proc_stale_id = proc_stale.procedure_id.to_string();
    let d_new_id = d_new.semantic_digest_id.to_string();
    let obs_new_id = obs_new.source_observation_id.to_string();

    let stub = DynamicProviderStub::spawn(move |call| {
        if !is_active_inspect_call(call) {
            return serde_json::json!({"decisions": []});
        }
        let target_kind = call.user_input["target_kind"].as_str().unwrap_or("");
        let item_ids: Vec<String> = call.user_input["items"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|i| i["id"].as_str().map(str::to_owned))
            .collect();
        let mut ops = Vec::new();
        if target_kind == "atom" && item_ids.contains(&atom_a_id) {
            ops.push(serde_json::json!({
                "action": "replace",
                "target_id": atom_a_id,
                "refined_atom": {
                    "atom_kind": "claim",
                    "value": {
                        "text": "Staging deploy pipeline runs smoke tests automatically via GitHub Actions.",
                        "subject": "staging deploy pipeline",
                        "predicate": "runs",
                        "object": "github-actions"
                    }
                },
                "supporting_digests": [d_new_id],
                "supporting_refs": [obs_new_id]
            }));
        } else if target_kind == "procedure" {
            if item_ids.contains(&proc_a_id) && item_ids.contains(&proc_b_id) {
                ops.push(serde_json::json!({
                    "action": "merge",
                    "target_id": proc_a_id,
                    "merge_target_ids": [proc_b_id],
                    "refined_procedure": merged_proc_content,
                    "supporting_digests": [d_new_id],
                    "supporting_refs": [obs_new_id]
                }));
            }
            if item_ids.contains(&proc_stale_id) {
                ops.push(serde_json::json!({
                    "action": "deprecate",
                    "target_id": proc_stale_id,
                    "reason": "Legacy Jenkins tarball upload has been retired.",
                    "supporting_digests": [d_new_id],
                    "supporting_refs": [obs_new_id]
                }));
            }
        }
        serde_json::json!({"ops": ops})
    })
    .await;

    let scheduler = fx.scheduler(llm_config(&stub.base_url), fast_dreaming(true));
    scheduler.run_once().await.unwrap();

    let after_stage2 = fx.handle.project().await.unwrap();
    // L0 & L1 MUST be strictly read-only during Deep Dream.
    assert_eq!(l0_l1_snapshot(&after_stage2), l0_l1_before);

    let view = SemanticCurrentView::from_snapshot(&after_stage2).unwrap();
    let atom_replace_prop = view
        .proposals
        .values()
        .find(|p| {
            p.status == ProposalStatus::Pending
                && p.operation == ProposalOperation::Replace
                && p.target_id == Some(ProposalTargetId::Atom(atom_a.atom_id))
        })
        .expect("Stage 2 must emit Atom Replace proposal")
        .clone();
    assert_eq!(
        atom_replace_prop.eligibility,
        ProposalEligibility::ManualRequired
    );

    let proc_merge_prop = view
        .proposals
        .values()
        .find(|p| {
            p.status == ProposalStatus::Pending
                && p.operation == ProposalOperation::Merge
                && p.target_id == Some(ProposalTargetId::Procedure(proc_a.procedure_id))
        })
        .expect("Stage 2 must emit Procedure Merge proposal")
        .clone();
    assert_eq!(
        proc_merge_prop.eligibility,
        ProposalEligibility::ManualRequired
    );
    let ProposalPayload::Procedure(ref merge_pl) = proc_merge_prop.payload else {
        unreachable!()
    };
    let ProcedureProposalPayload::Merge {
        merged_revision_refs,
        ..
    } = merge_pl.as_ref()
    else {
        panic!("expected ProcedureProposalPayload::Merge")
    };
    assert_eq!(merged_revision_refs.len(), 2);
    assert!(merged_revision_refs.contains(&proc_a.revision_id));
    assert!(merged_revision_refs.contains(&proc_b.revision_id));

    let proc_dep_prop = view
        .proposals
        .values()
        .find(|p| {
            p.status == ProposalStatus::Pending
                && p.operation == ProposalOperation::Deprecate
                && p.target_id == Some(ProposalTargetId::Procedure(proc_stale.procedure_id))
        })
        .expect("Stage 2 must emit Procedure Deprecate proposal")
        .clone();
    assert_eq!(
        proc_dep_prop.eligibility,
        ProposalEligibility::ManualRequired
    );

    // Add a competing open Replace proposal targeting absorbed proc_b before human Merge acceptance.
    let mut competing_draft = proc_b.draft.clone();
    competing_draft.summary = "Competing tweak on absorbed procedure".into();
    let competing_prop = fx
        .submit_proposal(
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Procedure,
                target_id: Some(ProposalTargetId::Procedure(proc_b.procedure_id)),
                base_revision_id: Some(proc_b.revision_id),
                operation: ProposalOperation::Replace,
                payload: ProposalPayload::Procedure(Box::new(ProcedureProposalPayload::Replace {
                    draft: competing_draft,
                })),
                evidence_refs: vec![obs_new.source_observation_id.to_string()],
                source_cohort_refs: vec![obs_new.source_observation_id.to_string()],
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
            600,
        )
        .await;

    // HumanGovernanceService real web acceptance of ProcedureProposalPayload::Merge.
    let gov = fx.governance();
    let merge_frontier = fx.handle.project().await.unwrap().frontier;
    let coverage = empty_capability_coverage();
    let merge_intent =
        WebAcceptanceIntent::for_review(&proc_merge_prop, merge_frontier, Some(&coverage)).unwrap();
    assert!(matches!(
        gov.acceptance()
            .accept_reviewed_web(
                &gov,
                RequestId::new_v7(),
                proc_merge_prop.proposal_id,
                proc_merge_prop.proposal_revision_id,
                merge_intent,
            )
            .await
            .unwrap(),
        HumanActionOutcome::Applied { .. }
    ));

    let snap_after_merge = fx.handle.project().await.unwrap();
    let view_after_merge = SemanticCurrentView::from_snapshot(&snap_after_merge).unwrap();
    let accepted_merge = view_after_merge
        .proposals
        .get(&proc_merge_prop.proposal_id)
        .unwrap();
    assert_eq!(accepted_merge.status, ProposalStatus::Accepted);
    let AcceptedProposalTarget::Procedure {
        procedure_id: merged_proc_id,
        procedure_revision_id: merged_rev_id,
        ..
    } = accepted_merge.acceptance.as_ref().unwrap().accepted_target
    else {
        panic!("expected accepted Procedure target")
    };
    assert_eq!(merged_proc_id, proc_a.procedure_id);
    assert_ne!(merged_rev_id, proc_a.revision_id);
    assert_eq!(
        procedure_publication_state(&snap_after_merge, merged_rev_id).as_deref(),
        Some("active_probationary")
    );
    assert_eq!(
        procedure_publication_state(&snap_after_merge, proc_a.revision_id).as_deref(),
        Some("superseded")
    );
    assert_eq!(
        procedure_publication_state(&snap_after_merge, proc_b.revision_id).as_deref(),
        Some("superseded")
    );
    // Competing open proposal on absorbed proc_b MUST be atomically Superseded.
    assert_eq!(
        view_after_merge
            .proposals
            .get(&competing_prop.proposal_id)
            .unwrap()
            .status,
        ProposalStatus::Superseded
    );

    // HumanGovernanceService real web acceptance of ProcedureProposalPayload::Deprecate.
    let dep_frontier = snap_after_merge.frontier;
    let dep_intent = WebAcceptanceIntent::for_procedure_deprecation(
        &proc_dep_prop,
        dep_frontier,
        proc_stale.draft.scope,
    )
    .unwrap();
    assert!(matches!(
        gov.acceptance()
            .accept_reviewed_web(
                &gov,
                RequestId::new_v7(),
                proc_dep_prop.proposal_id,
                proc_dep_prop.proposal_revision_id,
                dep_intent,
            )
            .await
            .unwrap(),
        HumanActionOutcome::Applied { .. }
    ));

    let snap_after_dep = fx.handle.project().await.unwrap();
    // Deprecate emits 0 new ProcedureRevision records and transitions base to Superseded/Manual.
    let stale_revisions: Vec<_> = snap_after_dep
        .data_rows()
        .filter(|row| {
            row.object_kind.as_deref() == Some("procedure_revision")
                && row.object_id.as_deref() == Some(proc_stale.procedure_id.to_string().as_str())
        })
        .collect();
    assert_eq!(
        stale_revisions.len(),
        1,
        "Deprecate must emit 0 new procedure revisions while preserving history"
    );
    assert_eq!(
        procedure_publication_state(&snap_after_dep, proc_stale.revision_id).as_deref(),
        Some("superseded")
    );
    let state_reasons: BTreeMap<RevisionId, ProcedureStateReason> = snap_after_dep
        .data_rows()
        .filter_map(|row| {
            let payload: JournalPayload =
                serde_json::from_str(row.payload_json.as_deref()?).ok()?;
            match payload {
                JournalPayload::ProcedureStateRecorded(ev)
                    if ev.to_state == ProcedurePublicationState::Superseded =>
                {
                    Some((ev.procedure_revision_id, ev.reason))
                }
                _ => None,
            }
        })
        .collect();
    assert_eq!(
        state_reasons.get(&proc_a.revision_id),
        Some(&ProcedureStateReason::Replaced)
    );
    assert_eq!(
        state_reasons.get(&proc_b.revision_id),
        Some(&ProcedureStateReason::Replaced)
    );
    assert_eq!(
        state_reasons.get(&proc_stale.revision_id),
        Some(&ProcedureStateReason::Manual)
    );

    // ProcedureRouter excludes deprecated proc_stale while routing the new merged procedure.
    let merged_rev = procedure_revision_from_snapshot(&snap_after_dep, merged_rev_id).unwrap();
    let routing_ctx = SearchContext {
        query_anchor: QueryAnchor::unavailable(),
        execution: None,
        intent: SearchIntent::FailureRecovery,
        raw_query: "verify staging pipeline".into(),
        protected_query: "verify staging pipeline".into(),
        protected_facets: Default::default(),
        query_facets: QueryFacetSet {
            object_kind: None,
            record_states: None,
            capture_completeness: None,
            parse_status: FacetParseStatus::Complete,
            target_anchors: Vec::new(),
            exact_identifiers: Vec::new(),
            condition_literals: Vec::new(),
            relation_requirements: Vec::new(),
            polarity: Polarity::Positive,
            explicit_exclusions: Vec::new(),
            temporal_mode: TemporalMode::Any,
            temporal_qualifiers: Vec::new(),
            quantity_constraints: Vec::new(),
            scope_boundary: None,
            source_boundary: None,
            answer_shape: Some(AnswerShape::EntityList),
            statement_role: StatementRole::Unknown,
            lifecycle_boundary: LifecycleBoundary::Active,
        },
        task_id: None,
        repository_id: Some(fx.repo_id),
        worktree_id: None,
        suppression: SuppressionSnapshot::Current {
            generation: 0,
            ref_hashes: Default::default(),
        },
        budget: RetrievalBudget {
            candidates_remaining: 8,
            tokens_remaining: 512,
            latency_us_remaining: 100_000,
            hops_remaining: 2,
            follow_ups_remaining: 1,
        },
    };
    let routing_state = ConstraintState {
        bindings: vec![ConstraintBinding {
            field: ConstraintField::Phase,
            value: ConstraintValue::Text("verify".into()),
        }],
    };
    let routed = ProcedureRouter::route(
        &routing_ctx,
        vec![
            ProcedureCandidate {
                revision: proc_stale.clone(),
                publication: ProcedurePublicationState::Superseded,
                global_support: None,
                phase: Some(ProcedurePhase::AtEntry),
                lexical_rank: 1,
            },
            ProcedureCandidate {
                revision: merged_rev,
                publication: ProcedurePublicationState::ActiveProbationary,
                global_support: None,
                phase: Some(ProcedurePhase::AtEntry),
                lexical_rank: 2,
            },
        ],
        &routing_state,
        None,
        true,
        false,
        false,
        false,
    );
    assert_eq!(routed.items.len(), 1);
    assert_eq!(routed.items[0].procedure_id, proc_a.procedure_id);
    assert_eq!(routed.items[0].decision, ProcedureDecision::Defer);

    // Reopen & replay cleanly, then verify repository purge succeeds with zero blockers.
    drop(scheduler);
    let _ = stub.shutdown().await;
    let repo_id = fx.repo_id;
    let (_keep_temp, store_path) = fx.shutdown().await;
    let reopened = JournalWriter::open(&store_path).await.unwrap();
    let replayed_snap = reopened.full_projection().await.unwrap();
    assert_eq!(
        procedure_publication_state(&replayed_snap, proc_stale.revision_id).as_deref(),
        Some("superseded")
    );
    assert_eq!(
        procedure_publication_state(&replayed_snap, merged_rev_id).as_deref(),
        Some("active_probationary")
    );
    let purge_preview = repository_scope_purge_preview(&replayed_snap, repo_id, 1).unwrap();
    assert!(
        purge_preview.blockers.is_empty(),
        "expected 0 repository purge blockers, got {:?}",
        purge_preview.blockers
    );
    let (reopened_handle, reopened_actor) = spawn_writer(reopened, 16).unwrap();
    let purge_gov = HumanGovernanceService::new(reopened_handle.clone(), CONFIG);
    assert!(matches!(
        purge_gov
            .purge_repository(
                RequestId::new_v7(),
                replayed_snap.frontier,
                repo_id,
                &repo_id.to_string(),
                1,
                purge_preview.deletion_generation,
            )
            .await
            .unwrap(),
        HumanActionOutcome::Applied { .. }
    ));
    reopened_handle.shutdown().await.unwrap();
    reopened_actor.await.unwrap().unwrap();
}

#[tokio::test]
async fn manual_trigger_bypasses_schedule_gates_and_historical_procedure_review_replays() {
    // Part A: Protocol TriggerDeepDream surface + manual bypass of all schedule gates.
    let fx = DeepDreamFixture::new().await;
    let trigger_cmd = Command::TriggerDeepDream {
        repository_id: Some(fx.repo_id),
    };
    assert!(trigger_cmd.is_durable_web_action());
    let encoded_cmd = serde_json::to_string(&trigger_cmd).unwrap();
    assert_eq!(
        serde_json::from_str::<Command>(&encoded_cmd).unwrap(),
        trigger_cmd
    );
    let resp = Response::DeepDreamTriggered(DeepDreamTriggerResponse {
        status: DeepDreamTriggerStatus::Queued,
        queued_job_ids: vec![JobId::new_v7()],
        skipped_repositories: 0,
    });
    let encoded_resp = serde_json::to_string(&resp).unwrap();
    assert_eq!(
        serde_json::from_str::<Response>(&encoded_resp).unwrap(),
        resp
    );

    let (_, obs1) = fx.commit_l0("man-1", "Manual trigger evidence", 100).await;
    let o1 = obs1.source_observation_id.to_string();
    let prop = fx
        .submit_proposal(
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Atom,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
                    draft: atom_draft(
                        AtomKind::Claim,
                        fx.repo_scope(),
                        "manual trigger check",
                        "notes",
                        "Single proposal below deep_min_delta.",
                        vec![o1.clone()],
                    ),
                })),
                evidence_refs: vec![o1.clone()],
                source_cohort_refs: vec![o1],
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
            200,
        )
        .await;
    let prop_id = prop.proposal_id.to_string();
    let stub = DynamicProviderStub::spawn(move |call| {
        if !is_cleanup_call(call) {
            return serde_json::json!({"ops": []});
        }
        serde_json::json!({
            "decisions": [{
                "action": "refine",
                "proposal_id": prop_id,
                "refined_atom": {
                    "atom_kind": "claim",
                    "value": {
                        "text": "Refined via manual deep dream bypass.",
                        "subject": "manual trigger check",
                        "predicate": "notes",
                        "object": "bypassed"
                    }
                }
            }]
        })
    })
    .await;

    // Schedule gates all blocking: idle_enabled=false, deep_enabled=false, 24h interval, min_delta=5.
    let blocked_dreaming = DreamingConfig {
        idle_enabled: false,
        deep_enabled: false,
        deep_interval: DurationValue::from_seconds(86_400).unwrap(),
        deep_min_delta: 5,
        ..DreamingConfig::default()
    };
    let scheduler = fx.scheduler(llm_config(&stub.base_url), blocked_dreaming.clone());
    scheduler.run_once().await.unwrap();
    assert_eq!(stub.call_count(), 0);

    // LLM disabled -> LlmUnavailable.
    let mut off_llm = llm_config(&stub.base_url);
    off_llm.enabled = false;
    let current = fx.current_facts().await;
    let rep = fx.report.read().await.clone();
    let (off_jobs, off_status, _) = deep_dream::plan_manual_jobs(
        &fx.handle,
        &current,
        rep.as_ref(),
        CONFIG,
        &SynthesisPlanner::new(off_llm),
        &blocked_dreaming,
        Some(fx.repo_id),
        RequestId::new_v7(),
    )
    .await
    .unwrap();
    assert!(off_jobs.is_empty());
    assert_eq!(off_status, DeepDreamTriggerStatus::LlmUnavailable);

    // Enabled manual trigger bypasses deep_enabled=false, idle_enabled=false, interval, min_delta.
    let planner = SynthesisPlanner::new(llm_config(&stub.base_url));
    let (manual_jobs, trigger_status, skipped) = deep_dream::plan_manual_jobs(
        &fx.handle,
        &current,
        rep.as_ref(),
        CONFIG,
        &planner,
        &blocked_dreaming,
        Some(fx.repo_id),
        RequestId::new_v7(),
    )
    .await
    .unwrap();
    assert_eq!(trigger_status, DeepDreamTriggerStatus::Queued);
    assert_eq!(skipped, 0);
    assert_eq!(manual_jobs.len(), 1);
    assert!(deep_dream::is_manual_job(&manual_jobs[0]));
    fx.handle
        .commit(
            cmd(
                300,
                manual_jobs
                    .into_iter()
                    .map(JournalPayload::JobState)
                    .collect(),
            ),
            300,
        )
        .await
        .unwrap();

    // Duplicate trigger while active deduplicates as AlreadyActive.
    let current_queued = fx.current_facts().await;
    let (dup_jobs, dup_status, dup_skipped) = deep_dream::plan_manual_jobs(
        &fx.handle,
        &current_queued,
        rep.as_ref(),
        CONFIG,
        &planner,
        &blocked_dreaming,
        Some(fx.repo_id),
        RequestId::new_v7(),
    )
    .await
    .unwrap();
    assert!(dup_jobs.is_empty());
    assert_eq!(dup_status, DeepDreamTriggerStatus::AlreadyActive);
    assert_eq!(dup_skipped, 1);

    // Scheduler executes the manual job despite idle_enabled=false & deep_enabled=false.
    scheduler.run_once().await.unwrap();
    assert_eq!(stub.call_count(), 1);
    let after = SemanticCurrentView::from_snapshot(&fx.handle.project().await.unwrap()).unwrap();
    let refined = after.proposals.get(&prop.proposal_id).unwrap();
    assert_eq!(refined.review_reason.as_deref(), Some(deep_dream::KIND));
    assert_ne!(refined.proposal_revision_id, prop.proposal_revision_id);

    // Manual trigger STILL honors daily_call_budget (backs off once exhausted).
    let mut tight_llm = llm_config(&stub.base_url);
    tight_llm.daily_call_budget = 1;
    let current_after = fx.current_facts().await;
    let (budget_jobs, budget_status, _) = deep_dream::plan_manual_jobs(
        &fx.handle,
        &current_after,
        rep.as_ref(),
        CONFIG,
        &SynthesisPlanner::new(tight_llm.clone()),
        &blocked_dreaming,
        Some(fx.repo_id),
        RequestId::new_v7(),
    )
    .await
    .unwrap();
    assert_eq!(budget_status, DeepDreamTriggerStatus::Queued);
    let budget_job_id = budget_jobs[0].job_id;
    fx.handle
        .commit(
            cmd(
                400,
                budget_jobs
                    .into_iter()
                    .map(JournalPayload::JobState)
                    .collect(),
            ),
            400,
        )
        .await
        .unwrap();
    let tight_scheduler = fx.scheduler(tight_llm, blocked_dreaming);
    tight_scheduler.run_once().await.unwrap();
    assert_eq!(stub.call_count(), 1);
    let jobs = RuntimeSchedulerView::from_snapshot(&fx.handle.project().await.unwrap())
        .unwrap()
        .jobs;
    let backed_off = jobs.iter().find(|j| j.job_id == budget_job_id).unwrap();
    assert_eq!(backed_off.state, JobStatus::Queued);
    assert!(backed_off.backoff_until_us.is_some());

    drop(scheduler);
    drop(tight_scheduler);
    let _ = stub.shutdown().await;
    let _ = fx.shutdown().await;

    // Part B: Historical procedure_review_v1 journal records reopen and replay cleanly.
    let hist = DeepDreamFixture::new().await;
    let (_, h_obs) = hist
        .commit_l0("hist-1", "Historical procedure evidence", 100)
        .await;
    let h_ref = h_obs.source_observation_id.to_string();
    let orig_draft = procedure_draft(
        hist.proc_repo_scope(),
        "Historical restore check",
        "Verify historical restore path",
        "check backup checksum",
        vec![h_ref.clone()],
    );
    let v1 = hist
        .submit_proposal(
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Procedure,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Procedure(Box::new(ProcedureProposalPayload::Create {
                    draft: orig_draft.clone(),
                })),
                evidence_refs: vec![h_ref.clone()],
                source_cohort_refs: vec![h_ref.clone()],
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
            200,
        )
        .await;
    let mut reviewed_draft = orig_draft;
    reviewed_draft
        .pitfalls
        .push("Retain old journal during restore.".into());
    let mut v2 = v1.clone();
    v2.proposal_revision_id = RevisionId::new_v7();
    v2.parent_proposal_revision_id = Some(v1.proposal_revision_id);
    v2.payload = ProposalPayload::Procedure(Box::new(ProcedureProposalPayload::Create {
        draft: reviewed_draft,
    }));
    v2.review_reason = Some("procedure_review_v1".into());
    v2.created_at_us = 300;
    v2.fingerprint = v2.recompute_fingerprint().unwrap();
    v1.validate_successor(&v2).unwrap();

    let hist_job_id = JobId::new_v7();
    let hist_queued = DurableJob {
        job_id: hist_job_id,
        idempotency_key: format!("procedure_review_v1:{}:1", v1.proposal_id),
        target_revision: v1.proposal_revision_id.to_string(),
        target_watermark: 1,
        target_generation: 1,
        kind: "procedure_review_v1".into(),
        algorithm_revision: "procedure_review_v1".into(),
        model_id: Some("legacy-model".into()),
        priority: 5,
        state: JobStatus::Queued,
        attempt: 1,
        backoff_until_us: None,
        config_hash: CONFIG,
        budget: JobBudget {
            max_items: 1,
            max_bytes: Some(4096),
            max_input_tokens: Some(1024),
            max_output_tokens: Some(1024),
            max_calls: Some(1),
            max_wall_time_ms: 1_000,
        },
        terminal: None,
        lease_until_us: None,
    };
    let mut hist_done = hist_queued.clone();
    hist_done.state = JobStatus::Succeeded;
    hist_done.attempt = 2;
    hist_done.terminal = Some(Box::new(JobTerminalAudit {
        outcome: JobTerminalOutcome::Succeeded,
        reason: JobTerminalReason::Completed,
        result_ref: Some(v2.proposal_revision_id.to_string()),
    }));
    hist.handle
        .commit(cmd(250, vec![JournalPayload::JobState(hist_queued)]), 250)
        .await
        .unwrap();
    hist.handle
        .commit(
            cmd(
                260,
                vec![JournalPayload::JobLease(JobLease {
                    job_id: hist_job_id,
                    target_generation: 1,
                    attempt: 2,
                    lease_until_us: 10_000,
                })],
            ),
            260,
        )
        .await
        .unwrap();
    hist.handle
        .commit(
            cmd(
                300,
                vec![
                    JournalPayload::RevisionProposalRecorded(Box::new(v2.clone())),
                    JournalPayload::JobState(hist_done.clone()),
                ],
            ),
            300,
        )
        .await
        .unwrap();

    let (_keep_hist_temp, hist_path) = hist.shutdown().await;
    let reopened = JournalWriter::open(&hist_path).await.unwrap();
    let replayed = reopened.full_projection().await.unwrap();
    let sem = SemanticCurrentView::from_snapshot(&replayed).unwrap();
    assert_eq!(sem.proposals.get(&v1.proposal_id), Some(&v2));
    assert_eq!(
        sem.proposal_revisions.get(&v1.proposal_revision_id),
        Some(&v1)
    );
    assert_eq!(
        sem.proposal_revisions.get(&v2.proposal_revision_id),
        Some(&v2)
    );
    let rt = RuntimeSchedulerView::from_snapshot(&replayed).unwrap();
    assert!(
        rt.jobs
            .iter()
            .any(|j| j.job_id == hist_job_id && j.state == JobStatus::Succeeded)
    );
}
