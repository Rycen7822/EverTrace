use evertrace_testkit::protocol as provider_stub;

use evertrace_domain::{
    canonical::{CanonicalValue, sha256},
    config::{DurationValue, LlmConfig, ValidatedBaseUrl},
    evidence::{
        CaptureCompleteness, ContentTrust, CorrelationAdmission, EvidenceByteRange,
        EvidenceSourceKind, HostCorrelationEvidence, IdentityStrength, ObservationRole,
        SourceArchiveMode, SourceInstanceId, SourceObservation, SourceReceipt,
        SourceRecordIdentity, SourceRevision, SourceRevisionMode, SourceRole, payload_fingerprint,
        source_observation_id, source_receipt_id,
    },
    ids::{
        CommandId, JobId, RepositoryId, SourceObservationId, TaskId, WorkEpisodeId, WorkstreamId,
        WorktreeId,
    },
    procedure::{ProcedureActions, ProcedureDone, ProcedureDraft, ProcedureKind, ProcedureWhen},
    repository::{
        FilesystemIdentity, GitObjectFormat, GitRegistrationState, PathObservation,
        RepositoryInstance, WorktreeInstance, WorktreeKind, WorktreeLifecycle,
    },
    revision::RevisionId,
    semantic::{
        ActiveScenarioLineage, ApplicabilityExpr, AtomDraft, AtomKind, AtomProposalPayload,
        AtomProvenance, AtomScope, ConstraintExpr, ConstraintField, EpistemicStatus,
        ProposalCreatedBy, ProposalEligibility, ProposalOperation, ProposalPayload, ProposalStatus,
        ProposalTargetId, ProposalTargetKind, Scenario, ScenarioScope, ScenarioStatus,
        ScenarioWorkstream, SemanticCandidate, SemanticCompleteness, SemanticDerivationRun,
        SemanticDigest, SemanticDigestTrigger, SemanticJobTarget, SemanticQualifier,
        SemanticSourceTarget, SemanticStructuredDelta, ValidityInterval,
        WEB_ACCEPTANCE_EVENT_MANIFEST_REF, WebAcceptanceIntent, WikiProjection, job_fingerprint,
    },
    work::{
        BoundaryStatus, EpisodeLifecycle, PhaseContract, PhaseKind, Task, TaskIdentityConfidence,
        TaskLifecycle, TaskScopeMembership, Workstream, WorkstreamStatus,
    },
};
use evertrace_engine::{
    jobs::{SynthesisPlanner, SynthesisRequest, SynthesisResolution},
    provider::{
        ProtectedDeltaItem, ProtectedDeltaKind, ProtectedSemanticInput, ProviderAtomOperation,
        ProviderAtomValue, ProviderError, ProviderProcedureContent, ProviderProcedureOperation,
        ProviderSemanticApplication, ProviderSemanticCandidate, SemanticProvider,
        canonical_prompt_hash,
    },
    semantic::{
        AtomAcceptanceContext, ProposalCommandContext, ProposalResolution, RevisionProposalService,
        SubmitProposalRequest,
    },
    work::new_episode,
};
use evertrace_store::{
    CurrentFacts, DirtyTarget, DirtyTargetKind, DurableJob, JobBudget, JobLease, JobStatus,
    JobTerminalAudit, JobTerminalOutcome, JobTerminalReason, JournalCommand, JournalEventDraft,
    JournalPayload, JournalWriter, ProjectionSnapshot, SearchIndex, SemanticCurrentView,
    SourceIngestWatermark, StoreError, derive_l0002_projections,
};
use provider_stub::ProviderStub;
use tempfile::TempDir;

const CONFIG: [u8; 32] = [0x26; 32];

fn current_facts(snapshot: &ProjectionSnapshot) -> CurrentFacts {
    CurrentFacts::try_from(snapshot.clone()).unwrap()
}

#[test]
fn episode_digest_run_wire_and_fingerprint_remain_fixed_and_targets_are_exclusive() {
    use evertrace_domain::semantic::{SemanticDerivationRun, SemanticDigest, SemanticSourceTarget};
    let fingerprint = [
        237, 36, 79, 139, 201, 124, 217, 125, 63, 149, 186, 24, 35, 231, 214, 122, 68, 112, 157,
        35, 128, 113, 119, 120, 125, 167, 20, 45, 75, 193, 114, 181,
    ];
    let expand = |text: &str| {
        text.replace("@prompt@", &serde_json::to_string(&[1_u8; 32]).unwrap())
            .replace("@config@", &serde_json::to_string(&[2_u8; 32]).unwrap())
            .replace(
                "@fingerprint@",
                &serde_json::to_string(&fingerprint).unwrap(),
            )
    };
    let run_json = expand(
        r#"{"derivation_run_id":"srun:019d0000-0000-7000-8000-000000000028","episode_id":"ep:019d0000-0000-7000-8000-000000000026","episode_revision_id":"019d0000-0000-7000-8000-000000000027","from_watermark":1,"to_watermark":2,"selected_direct_refs":["source:a"],"job_fingerprint":@fingerprint@,"status":"succeeded","quota_usage":{"input_tokens":1,"output_tokens":1,"calls":1,"wall_time_us":1},"model_id":"fixture","prompt_hash":@prompt@,"schema_version":1,"algorithm_revision":"semantic_synthesis_v1","effective_config_hash":@config@,"created_at_us":3}"#,
    );
    let digest_json = expand(
        r#"{"semantic_digest_id":"sdig:019d0000-0000-7000-8000-000000000029","episode_id":"ep:019d0000-0000-7000-8000-000000000026","episode_revision_id":"019d0000-0000-7000-8000-000000000027","task_id":"task:019d0000-0000-7000-8000-000000000030","repository_id":null,"worktree_id":null,"from_watermark":1,"to_watermark":2,"episode_source_watermark":2,"episode_confirmation_watermark":0,"trigger":"adopted_decision","selected_direct_refs":["source:a"],"application":{"progress_delta":[],"decision_delta":[],"failed_routes":[],"resolved_items":[],"open_loops":[],"outcome_delta":[],"omissions":[{"category":"unobserved","reason":"descriptive only","direct_refs":["source:a"]}],"candidates":[],"completeness":"partial"},"model_id":"fixture","prompt_hash":@prompt@,"schema_version":1,"algorithm_revision":"semantic_synthesis_v1","effective_config_hash":@config@,"job_fingerprint":@fingerprint@,"status":"llm_enriched","created_at_us":3}"#,
    );
    let mut run: SemanticDerivationRun = serde_json::from_str(&run_json).unwrap();
    let mut digest: SemanticDigest = serde_json::from_str(&digest_json).unwrap();
    run.validate().unwrap();
    digest.validate().unwrap();
    assert_eq!(run.recompute_job_fingerprint().unwrap(), fingerprint);
    for (payload, wire, tag) in [
        (
            JournalPayload::SemanticDigestRecorded(Box::new(digest.clone())),
            &digest_json,
            "semantic_digest_recorded",
        ),
        (
            JournalPayload::SemanticDerivationRunRecorded(Box::new(run.clone())),
            &run_json,
            "semantic_derivation_run_recorded",
        ),
    ] {
        assert_eq!(
            payload.canonical_json().unwrap(),
            format!("{{\"kind\":\"{tag}\",\"value\":{wire}}}")
        );
        assert_eq!(
            payload.canonical_value(),
            CanonicalValue::Map(vec![
                ("kind".into(), CanonicalValue::String(tag.into())),
                (
                    "value".into(),
                    CanonicalValue::Map(vec![(
                        "closed_payload_json".into(),
                        CanonicalValue::String(wire.clone())
                    )])
                ),
            ])
        );
    }
    let source = SemanticSourceTarget {
        source_instance_id: SourceInstanceId::parse("session-rollout:a:b").unwrap(),
        source_revision: SourceRevision::parse("source-revision").unwrap(),
        repository_id: RepositoryId::new_v7(),
        worktree_id: WorktreeId::new_v7(),
    };
    run.source_target = Some(source.clone());
    digest.source_target = Some(source);
    assert!(run.validate().is_err() && digest.validate().is_err());
    run.source_target = None;
    run.episode_id = None;
    run.episode_revision_id = None;
    digest.source_target = None;
    digest.episode_id = None;
    digest.episode_revision_id = None;
    assert!(run.validate().is_err() && digest.validate().is_err());
}

fn application() -> ProviderSemanticApplication {
    ProviderSemanticApplication {
        progress_delta: vec![],
        decision_delta: vec![],
        failed_routes: vec![],
        resolved_items: vec![],
        open_loops: vec![],
        outcome_delta: vec![],
        omissions: vec![],
        candidates: vec![],
        completeness: SemanticCompleteness::Complete,
    }
}

fn provider_atom_value(text: &str) -> ProviderAtomValue {
    ProviderAtomValue {
        text: text.into(),
        subject: "Semantic Lineage".into(),
        predicate: "records".into(),
        object: Some("bounded writer evidence".into()),
        qualifiers: vec![SemanticQualifier {
            name: "source".into(),
            value: "s26".into(),
        }],
    }
}

fn atom_application(text: &str) -> ProviderSemanticApplication {
    let mut application = application();
    application
        .candidates
        .push(ProviderSemanticCandidate::AtomCandidate {
            operation: ProviderAtomOperation::Create,
            target_id: None,
            base_revision_id: None,
            atom_kind: AtomKind::Fact,
            value: provider_atom_value(text),
            applicability_expr: ApplicabilityExpr::Always,
        });
    application
}

fn procedure_application() -> ProviderSemanticApplication {
    let condition = ConstraintExpr::Exists {
        field: ConstraintField::Phase,
    };
    let mut application = application();
    application
        .candidates
        .push(ProviderSemanticCandidate::ProcedureCandidate {
            operation: ProviderProcedureOperation::Create,
            target_id: None,
            base_revision_id: None,
            content: Box::new(ProviderProcedureContent {
                title: "Verify semantic writer".into(),
                summary: "Use direct evidence before accepting a derived procedure.".into(),
                procedure_kind: ProcedureKind::Guardrail,
                when: ProcedureWhen {
                    goals: vec!["verify writer".into()],
                    targets: vec!["semantic digest".into()],
                    signals: vec!["direct evidence".into()],
                    stage: "verification".into(),
                    requires: vec!["current scope".into()],
                    excludes: vec!["stale target".into()],
                },
                applicability_expr: condition.clone(),
                avoid_expr: condition.clone(),
                completion_expr: condition,
                stage_alignment: None,
                actions: ProcedureActions {
                    stages: vec!["validate direct evidence".into()],
                    branches: vec![],
                    avoid: vec!["provider authority".into()],
                },
                done: ProcedureDone {
                    success: vec!["writer committed".into()],
                    abort: vec!["scope mismatch".into()],
                    verify: vec!["reopen equality".into()],
                },
                pitfalls: vec!["never trust provider scope".into()],
            }),
        });
    application
}

fn scenario_application(scenario_revision_id: RevisionId) -> ProviderSemanticApplication {
    let mut application = application();
    application
        .candidates
        .push(ProviderSemanticCandidate::ScenarioPatch {
            scenario_revision_id,
            current_state_delta: vec!["state:writer-verified".into()],
            open_loop_delta: vec!["loop:review-proposal".into()],
            outcome_delta: vec!["outcome:direct-evidence-retained".into()],
        });
    application
}

fn response(content: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "choices": [{"message": {"content": serde_json::to_string(&content).unwrap()}}],
        "usage": {"prompt_tokens": 17, "completion_tokens": 5}
    }))
    .unwrap()
}

fn input() -> ProtectedSemanticInput {
    ProtectedSemanticInput {
        stage_trace: Some(Default::default()),
        episode_id: Some(WorkEpisodeId::new_v7()),
        episode_revision_id: Some(RevisionId::new_v7()),
        task_id: Some(TaskId::new_v7()),
        source_target: None,
        from_watermark: 3,
        to_watermark: 4,
        trigger: "strategy_pivot",
        direct_delta: vec![ProtectedDeltaItem {
            kind: ProtectedDeltaKind::Decision,
            value: "selected deterministic route".into(),
            direct_refs: vec!["operation:1".into()],
        }],
        source_refs: vec!["operation:1".into()],
    }
}

fn config(base_url: &str) -> LlmConfig {
    LlmConfig {
        base_url: ValidatedBaseUrl::parse(base_url).unwrap(),
        api_key_env: "PATH".into(),
        ..LlmConfig::default()
    }
}

fn task_and_stream(
    root: &std::path::Path,
) -> (RepositoryInstance, WorktreeInstance, Task, Workstream) {
    let repository_id = RepositoryId::new_v7();
    let worktree_id = WorktreeId::new_v7();
    let task = Task {
        task_id: TaskId::new_v7(),
        revision_id: RevisionId::new_v7(),
        predecessor_revision_id: None,
        request_root_refs: vec!["request:s26".into()],
        canonical_goal: "derive one bounded semantic delta".into(),
        scope_memberships: vec![TaskScopeMembership {
            repository_instance_id: Some(repository_id),
            worktree_instance_ids: vec![worktree_id],
        }],
        identity_confidence: TaskIdentityConfidence::Explicit,
        lifecycle: TaskLifecycle::Active,
        continuation_of_task_id: None,
        split_from_task_id: None,
        split_into_task_ids: vec![],
        merged_from_task_ids: vec![],
        merged_into_task_id: None,
        created_at_us: 1,
        closed_at_us: None,
        source_watermark: 1,
    };
    let stream = Workstream {
        workstream_id: WorkstreamId::new_v7(),
        revision_id: RevisionId::new_v7(),
        predecessor_revision_id: None,
        task_id: task.task_id,
        repository_instance_id: Some(repository_id),
        worktree_instance_ids: vec![worktree_id],
        active_worktree_instance_id: Some(worktree_id),
        worktree_lineage_refs: vec![],
        parent_workstream_id: None,
        dependency_workstream_ids: vec![],
        status: WorkstreamStatus::Active,
        root_goal: task.canonical_goal.clone(),
        workstream_goal: "compile the direct delta".into(),
        target_family: "semantic_digest".into(),
        hypothesis_or_failure_family: "bounded synthesis".into(),
        acceptance_boundary: "strict schema".into(),
        phase_contract: PhaseContract {
            local_goal: "compile the direct delta".into(),
            phase_kind: PhaseKind::Implement,
            phase_label: "implement".into(),
            primary_targets: vec!["semantic_digest".into()],
            entry_conditions: vec!["direct source available".into()],
            acceptance_boundary: "strict schema".into(),
            expected_state_transition: "semantic watermark advances".into(),
        },
        active_episode_id: None,
        execution_lane_ids: vec![],
        source_watermark: 1,
    };
    let path = root.join("repo").display().to_string();
    let path_observation = PathObservation {
        path: path.clone(),
        first_observed_at_us: 1,
        last_observed_at_us: 1,
        evidence_refs: vec!["path:s26".into()],
    };
    let repository = RepositoryInstance {
        user_disabled: false,
        capability_state: None,
        repository_id,
        repository_revision: 1,
        predecessor_revision: None,
        current_path: path.clone(),
        path_history: vec![path_observation.clone()],
        git_common_dir_path: Some(format!("{path}/.git")),
        common_dir_filesystem: Some(FilesystemIdentity {
            device: 26,
            inode: 1,
        }),
        object_format: Some(GitObjectFormat::Sha1),
        remote_fingerprints: vec![],
        derived_from: None,
        identity_evidence_refs: vec!["repository:s26".into()],
        recorded_at_us: 1,
    };
    let worktree = WorktreeInstance {
        worktree_instance_id: worktree_id,
        worktree_revision: 1,
        predecessor_revision: None,
        repository_instance_id: repository_id,
        kind: WorktreeKind::Main,
        lifecycle: WorktreeLifecycle::Active,
        current_path: Some(path.clone()),
        path_history: vec![path_observation.clone()],
        git_admin_path_history: vec![PathObservation {
            path: format!("{path}/.git"),
            ..path_observation
        }],
        git_registration_state: GitRegistrationState::Registered,
        current_snapshot_id: None,
        created_event_ref: "worktree:s26".into(),
        terminal_event_ref: None,
        recreated_from_worktree_instance_id: None,
        recorded_at_us: 1,
    };
    (repository, worktree, task, stream)
}

fn source(
    label: &str,
    payload: &str,
    task_id: TaskId,
    repository_id: RepositoryId,
    worktree_id: WorktreeId,
) -> (SourceReceipt, SourceObservation) {
    let instance = SourceInstanceId::parse(format!("s26-{label}")).unwrap();
    let revision = SourceRevision::parse("revision-1").unwrap();
    let record = SourceRecordIdentity::parse(format!("record-{label}")).unwrap();
    let observation_id = source_observation_id(&instance, &revision, &record).unwrap();
    let receipt_id = source_receipt_id(&instance, &revision, &record).unwrap();
    let digest =
        evertrace_domain::evidence::hex(&payload_fingerprint(1, payload.as_bytes(), None).unwrap());
    let receipt = SourceReceipt {
        protected_presentation: None,
        source_receipt_id: receipt_id,
        source_observation_id: observation_id,
        source_instance_id: instance.clone(),
        source_kind: EvidenceSourceKind::CodexSessionJsonl,
        identity_domain: "codex-session-v1".into(),
        source_ref: format!("source-ref-{label}"),
        source_session_ref: format!("session-{label}"),
        source_revision: revision.clone(),
        source_record_identity: record.clone(),
        identity_strength: IdentityStrength::StableNative,
        source_sequence: 1,
        source_sequence_origin: None,
        task_id: Some(task_id),
        repository_instance_id: Some(repository_id),
        worktree_instance_id: Some(worktree_id),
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
        protected_length: payload.len() as u64,
        original_length: payload.len() as u64,
        protected_secret_digest: None,
        redaction_spans: vec![],
        adapter_revision: 1,
        adapter_manifest_ref: "adapter-s26".into(),
        eligible_event_manifest_ref: "eligible-s26".into(),
        parser_revision: 1,
        canonicalization_revision: 1,
        detector_revision: 1,
        redaction_revision: 1,
        protection_key_generation: 1,
        event_time_us: 1,
        event_time_provenance: None,
        recorded_at_us: 1,
        lifecycle: None,
    };
    let observation = SourceObservation {
        source_local_evidence: None,
        source_observation_id: observation_id,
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
            field_provenance: vec![],
            adapter_manifest_ref: "adapter-s26".into(),
            adapter_revision: 1,
            strong_gate_receipt_ref: None,
            admission: CorrelationAdmission::Unavailable,
            partial_correlation_ref: None,
            possible_duplicate_group_id: None,
        },
        scope_effect_claims: vec![],
    };
    receipt.validate().unwrap();
    observation.validate().unwrap();
    (receipt, observation)
}

fn command(at: i64, payloads: Vec<JournalPayload>) -> JournalCommand {
    JournalCommand::new(
        CommandId::new_v7(),
        payloads
            .into_iter()
            .map(|payload| JournalEventDraft::runtime(at, CONFIG, "s26-v1", payload))
            .collect(),
    )
    .unwrap()
}

fn mutate_atom_command_drafts(
    payloads: &mut [JournalPayload],
    mut mutate: impl FnMut(&mut AtomDraft),
) {
    for payload in payloads {
        match payload {
            JournalPayload::SemanticDigestRecorded(digest) => {
                for candidate in &mut digest.application.candidates {
                    if let SemanticCandidate::AtomProposal { payload, .. } = candidate {
                        let draft = match payload.as_mut() {
                            AtomProposalPayload::Create { draft }
                            | AtomProposalPayload::Replace { draft }
                            | AtomProposalPayload::Reclassify { draft } => draft,
                            _ => continue,
                        };
                        mutate(draft);
                    }
                }
            }
            JournalPayload::RevisionProposalRecorded(proposal) => {
                if let ProposalPayload::Atom(payload) = &mut proposal.payload {
                    let draft = match payload.as_mut() {
                        AtomProposalPayload::Create { draft }
                        | AtomProposalPayload::Replace { draft }
                        | AtomProposalPayload::Reclassify { draft } => draft,
                        _ => continue,
                    };
                    mutate(draft);
                    proposal.fingerprint = proposal.recompute_fingerprint().unwrap();
                }
            }
            _ => {}
        }
    }
}

fn mutate_procedure_command_drafts(
    payloads: &mut [JournalPayload],
    mut mutate: impl FnMut(&mut ProcedureDraft),
) {
    for payload in payloads {
        match payload {
            JournalPayload::SemanticDigestRecorded(digest) => {
                for candidate in &mut digest.application.candidates {
                    if let SemanticCandidate::ProcedureProposal { payload, .. } = candidate {
                        let draft = match payload.as_mut() {
                            evertrace_domain::semantic::ProcedureProposalPayload::Create {
                                draft,
                            }
                            | evertrace_domain::semantic::ProcedureProposalPayload::Replace {
                                draft,
                            }
                            | evertrace_domain::semantic::ProcedureProposalPayload::Merge {
                                draft,
                                ..
                            } => draft,
                            evertrace_domain::semantic::ProcedureProposalPayload::Deprecate {
                                ..
                            } => continue,
                        };
                        mutate(draft);
                    }
                }
            }
            JournalPayload::RevisionProposalRecorded(proposal) => {
                if let ProposalPayload::Procedure(payload) = &mut proposal.payload {
                    let draft = match payload.as_mut() {
                        evertrace_domain::semantic::ProcedureProposalPayload::Create { draft }
                        | evertrace_domain::semantic::ProcedureProposalPayload::Replace { draft }
                        | evertrace_domain::semantic::ProcedureProposalPayload::Merge {
                            draft,
                            ..
                        } => draft,
                        evertrace_domain::semantic::ProcedureProposalPayload::Deprecate {
                            ..
                        } => continue,
                    };
                    mutate(draft);
                    proposal.fingerprint = proposal.recompute_fingerprint().unwrap();
                }
            }
            _ => {}
        }
    }
}

fn proposal_context(at: i64) -> ProposalCommandContext {
    ProposalCommandContext {
        command_id: CommandId::new_v7(),
        occurred_at_us: at,
        effective_config_hash: CONFIG,
        algorithm_revision: "s26-v1".into(),
    }
}

fn atom_draft(seed: &Seed, text: &str, scope: AtomScope, at: i64) -> AtomDraft {
    AtomDraft {
        kind: AtomKind::Fact,
        epistemic_status: EpistemicStatus::Unverified,
        value: provider_atom_value(text).into(),
        scope,
        applicability_expr: ApplicabilityExpr::Always,
        future_cue_lifecycle_exprs: None,
        validity_interval: ValidityInterval {
            valid_from_us: at,
            valid_until_us: None,
        },
        provenance: vec![AtomProvenance::LlmDerived],
        source_observation_refs: vec![],
        evidence_refs: seed.direct_refs(),
        supersedes_revision_refs: vec![],
        supports_revision_refs: vec![],
        contradicts_revision_refs: vec![],
    }
}

fn web_acceptance_source(
    proposal: &evertrace_domain::semantic::RevisionProposal,
    intent: &WebAcceptanceIntent,
    seed_task: TaskId,
    seed_repo: RepositoryId,
    seed_worktree: WorktreeId,
) -> (SourceReceipt, SourceObservation) {
    let payload = intent.canonical(proposal).unwrap();
    let label = proposal.proposal_id.as_uuid().hyphenated().to_string();
    let (mut receipt, mut observation) =
        source(&label, &payload, seed_task, seed_repo, seed_worktree);
    let scope = intent.reviewed_scope(proposal).unwrap();
    let instance =
        SourceInstanceId::parse(format!("web-acceptance:{}", proposal.proposal_id)).unwrap();
    let revision = SourceRevision::parse(proposal.proposal_revision_id.to_string()).unwrap();
    let record = SourceRecordIdentity::parse(intent.record_identity(proposal)).unwrap();
    let observation_id = source_observation_id(&instance, &revision, &record).unwrap();
    let receipt_id = source_receipt_id(&instance, &revision, &record).unwrap();
    receipt.source_receipt_id = receipt_id;
    receipt.source_observation_id = observation_id;
    receipt.source_instance_id = instance.clone();
    receipt.source_kind = EvidenceSourceKind::Other;
    receipt.identity_domain = WEB_ACCEPTANCE_EVENT_MANIFEST_REF.into();
    receipt.source_ref = proposal.proposal_id.to_string();
    receipt.source_session_ref = "human-governance".into();
    receipt.source_revision = revision.clone();
    receipt.source_record_identity = record.clone();
    receipt.source_sequence_origin = Some(1);
    receipt.task_id = scope.task_id();
    receipt.repository_instance_id = scope.repository_id();
    receipt.worktree_instance_id = None;
    receipt.close_watermark = None;
    receipt.adapter_manifest_ref = WEB_ACCEPTANCE_EVENT_MANIFEST_REF.into();
    receipt.eligible_event_manifest_ref = WEB_ACCEPTANCE_EVENT_MANIFEST_REF.into();
    receipt.cas_ref =
        evertrace_capture::CasDigest::for_protected_bytes(payload.as_bytes()).to_string();
    receipt.event_time_us = 0;
    receipt.recorded_at_us = proposal.created_at_us.checked_add(1).unwrap();
    observation.source_observation_id = observation_id;
    observation.source_instance_id = instance;
    observation.source_revision = revision;
    observation.source_record_identity = record;
    observation.source_receipt_ref = receipt_id;
    observation.correlation.adapter_manifest_ref = WEB_ACCEPTANCE_EVENT_MANIFEST_REF.into();
    receipt.validate().unwrap();
    observation.validate().unwrap();
    (receipt, observation)
}

async fn persist_source(
    writer: &mut JournalWriter,
    receipt: &SourceReceipt,
    observation: &SourceObservation,
    at: i64,
) {
    writer
        .commit(
            &command(
                at,
                vec![
                    JournalPayload::SourceReceiptRecorded(Box::new(receipt.clone())),
                    JournalPayload::SourceObservationRecorded(Box::new(observation.clone())),
                    JournalPayload::SourceIngestWatermark(SourceIngestWatermark {
                        source_instance_id: receipt.source_instance_id.clone(),
                        source_revision: receipt.source_revision.clone(),
                        source_sequence: receipt.source_sequence,
                        confirmed_prefix_digest: None,
                        earlier_prefix: None,
                    }),
                    JournalPayload::DirtyTarget(DirtyTarget {
                        target_kind: DirtyTargetKind::EvidenceSurface,
                        target_id: observation.source_observation_id.to_string(),
                        algorithm_revision: "s26-v1".into(),
                        source_watermark: receipt.source_sequence,
                    }),
                    JournalPayload::DirtyTarget(DirtyTarget {
                        target_kind: DirtyTargetKind::PhysicalNormalization,
                        target_id: observation.source_observation_id.to_string(),
                        algorithm_revision: "s26-v1".into(),
                        source_watermark: receipt.source_sequence,
                    }),
                ],
            ),
            at,
        )
        .await
        .unwrap();
}

const FROZEN_MESSAGE_TEXTS: [&str; 3] = [
    "first frozen message",
    "second frozen message",
    "third frozen message",
];

fn session_message(
    label: &str,
    sequence: u64,
    range_start: u64,
    task_id: TaskId,
    repository_id: RepositoryId,
    worktree_id: WorktreeId,
) -> (SourceReceipt, SourceObservation) {
    let payload = FROZEN_MESSAGE_TEXTS[usize::try_from(sequence - 1).unwrap()];
    let (mut receipt, mut observation) =
        source(label, payload, task_id, repository_id, worktree_id);
    let instance = SourceInstanceId::parse(format!("session-rollout:{label}")).unwrap();
    let record = SourceRecordIdentity::parse(format!("record-{label}-{sequence}")).unwrap();
    let observation_id =
        source_observation_id(&instance, &receipt.source_revision, &record).unwrap();
    let receipt_id = source_receipt_id(&instance, &receipt.source_revision, &record).unwrap();
    receipt.source_receipt_id = receipt_id;
    receipt.source_observation_id = observation_id;
    receipt.source_instance_id = instance.clone();
    receipt.source_record_identity = record.clone();
    receipt.source_ref = format!("source-ref-{label}-{sequence}");
    receipt.source_sequence = sequence;
    receipt.source_byte_range = Some(EvidenceByteRange {
        start: range_start,
        end: sequence,
    });
    receipt.close_watermark = None;
    observation.source_observation_id = observation_id;
    observation.source_instance_id = instance;
    observation.source_record_identity = record;
    observation.source_receipt_ref = receipt_id;
    receipt.validate().unwrap();
    observation.validate().unwrap();
    (receipt, observation)
}

fn session_prefix_digest(
    receipt: &SourceReceipt,
    range: &EvidenceByteRange,
    previous: Option<&str>,
) -> String {
    let digest = sha256(
        "session_import_confirmed_prefix",
        1,
        &CanonicalValue::Sequence(vec![
            CanonicalValue::String(receipt.source_instance_id.as_str().to_owned()),
            CanonicalValue::String(receipt.source_revision.as_str().to_owned()),
            CanonicalValue::Integer(i128::from(range.start)),
            CanonicalValue::Integer(i128::from(range.end)),
            previous.map_or(CanonicalValue::Null, |value| {
                CanonicalValue::String(value.to_owned())
            }),
            CanonicalValue::String(receipt.cas_ref.clone()),
        ]),
    )
    .unwrap();
    evertrace_domain::evidence::hex(&digest)
}

async fn persist_session_message(
    writer: &mut JournalWriter,
    receipt: &SourceReceipt,
    observation: &SourceObservation,
    previous_digest: Option<&str>,
    at: i64,
) -> String {
    let range = receipt.source_byte_range.as_ref().unwrap();
    let confirmed_prefix_digest = session_prefix_digest(receipt, range, previous_digest);
    writer
        .commit(
            &command(
                at,
                vec![
                    JournalPayload::SourceReceiptRecorded(Box::new(receipt.clone())),
                    JournalPayload::SourceObservationRecorded(Box::new(observation.clone())),
                    JournalPayload::SourceIngestWatermark(SourceIngestWatermark {
                        source_instance_id: receipt.source_instance_id.clone(),
                        source_revision: receipt.source_revision.clone(),
                        source_sequence: receipt.source_sequence,
                        confirmed_prefix_digest: Some(confirmed_prefix_digest.clone()),
                        earlier_prefix: None,
                    }),
                    JournalPayload::DirtyTarget(DirtyTarget {
                        target_kind: DirtyTargetKind::EvidenceSurface,
                        target_id: observation.source_observation_id.to_string(),
                        algorithm_revision: "s26-v1".into(),
                        source_watermark: receipt.source_sequence,
                    }),
                    JournalPayload::DirtyTarget(DirtyTarget {
                        target_kind: DirtyTargetKind::PhysicalNormalization,
                        target_id: observation.source_observation_id.to_string(),
                        algorithm_revision: "s26-v1".into(),
                        source_watermark: receipt.source_sequence,
                    }),
                ],
            ),
            at,
        )
        .await
        .unwrap();
    confirmed_prefix_digest
}

fn direct_source_message(
    label: &str,
    sequence: u64,
    task_id: TaskId,
    repository_id: RepositoryId,
    worktree_id: WorktreeId,
) -> (SourceReceipt, SourceObservation) {
    let (mut receipt, mut observation) =
        session_message(label, sequence, 0, task_id, repository_id, worktree_id);
    let source_instance_id = SourceInstanceId::parse(format!("direct-r323:{label}")).unwrap();
    let observation_id = source_observation_id(
        &source_instance_id,
        &receipt.source_revision,
        &receipt.source_record_identity,
    )
    .unwrap();
    let receipt_id = source_receipt_id(
        &source_instance_id,
        &receipt.source_revision,
        &receipt.source_record_identity,
    )
    .unwrap();
    receipt.source_instance_id = source_instance_id.clone();
    receipt.source_observation_id = observation_id;
    receipt.source_receipt_id = receipt_id;
    receipt.source_byte_range = None;
    receipt.close_watermark = None;
    observation.source_instance_id = source_instance_id;
    observation.source_observation_id = observation_id;
    observation.source_receipt_ref = receipt_id;
    receipt.validate().unwrap();
    observation.validate().unwrap();
    (receipt, observation)
}

struct Seed {
    writer: JournalWriter,
    task: Task,
    episode: evertrace_domain::work::WorkEpisode,
    snapshot: ProjectionSnapshot,
    receipt: SourceReceipt,
    observation: SourceObservation,
    repository: RepositoryInstance,
    worktree: WorktreeInstance,
}

impl Seed {
    fn direct_refs(&self) -> Vec<String> {
        let mut refs = vec![
            self.receipt.source_receipt_id.to_string(),
            self.observation.source_observation_id.to_string(),
        ];
        refs.sort();
        refs
    }
}

fn current_scenario(seed: &Seed) -> Scenario {
    let scope = ScenarioScope {
        task_id: seed.task.task_id,
        repository_instance_id: Some(seed.repository.repository_id),
        worktree_instance_id: Some(seed.worktree.worktree_instance_id),
    };
    let scenario = Scenario {
        scenario_id: scope.scenario_id().unwrap(),
        revision_id: RevisionId::new_v7(),
        predecessor_revision_id: None,
        revision_generation: 1,
        scope,
        active_worktree_snapshot_id: None,
        worktree_lineage_refs: vec!["lineage:main".into()],
        status: ScenarioStatus::Active,
        goal: "verify content-only scenario synthesis".into(),
        current_state: vec!["state:direct-evidence".into()],
        active_lineage: ActiveScenarioLineage {
            active_workstream_id: Some(seed.episode.workstream_id),
            active_episode_id: Some(seed.episode.episode_id),
            active_attempt_id: None,
            unresolved_competing_group_ids: vec![],
        },
        active_workstreams: vec![ScenarioWorkstream {
            workstream_id: seed.episode.workstream_id,
            phase_kind: PhaseKind::Implement,
            open_episode_id: Some(seed.episode.episode_id),
        }],
        constraints: vec![],
        decisions: vec![],
        open_loops: vec!["loop:review-proposal".into()],
        active_failures: vec![],
        completed_outcomes: vec![],
        relevant_artifacts: vec![],
        support_atom_ids: vec![],
        source_watermark: seed.episode.source_watermark,
    };
    scenario.validate().unwrap();
    scenario
}

async fn seed_store(path: &std::path::Path) -> Seed {
    seed_store_with_lifecycle(path, EpisodeLifecycle::Open).await
}

async fn seed_closed_store(path: &std::path::Path) -> Seed {
    seed_store_with_lifecycle(path, EpisodeLifecycle::Closed).await
}

async fn seed_store_with_lifecycle(path: &std::path::Path, lifecycle: EpisodeLifecycle) -> Seed {
    let mut writer = JournalWriter::open(path).await.unwrap();
    let (repository, worktree, task, stream) = task_and_stream(path);
    let (receipt, observation) = source(
        "writer-cohort",
        "S26 direct evidence cohort",
        task.task_id,
        repository.repository_id,
        worktree.worktree_instance_id,
    );
    let mut episode = new_episode(&stream, None, 2).unwrap();
    if lifecycle == EpisodeLifecycle::Closed {
        episode.lifecycle_status = EpisodeLifecycle::Closed;
        episode.boundary_status = BoundaryStatus::Confirmed;
        episode.confirmation_watermark = episode.source_watermark;
    }
    writer
        .commit(
            &command(
                1,
                vec![
                    JournalPayload::SourceReceiptRecorded(Box::new(receipt.clone())),
                    JournalPayload::SourceObservationRecorded(Box::new(observation.clone())),
                    JournalPayload::SourceIngestWatermark(SourceIngestWatermark {
                        source_instance_id: receipt.source_instance_id.clone(),
                        source_revision: receipt.source_revision.clone(),
                        source_sequence: receipt.source_sequence,
                        confirmed_prefix_digest: None,
                        earlier_prefix: None,
                    }),
                    JournalPayload::DirtyTarget(DirtyTarget {
                        target_kind: DirtyTargetKind::EvidenceSurface,
                        target_id: observation.source_observation_id.to_string(),
                        algorithm_revision: "s26-v1".into(),
                        source_watermark: 1,
                    }),
                    JournalPayload::DirtyTarget(DirtyTarget {
                        target_kind: DirtyTargetKind::PhysicalNormalization,
                        target_id: observation.source_observation_id.to_string(),
                        algorithm_revision: "s26-v1".into(),
                        source_watermark: 1,
                    }),
                    JournalPayload::RepositoryInstanceRecorded(Box::new(repository.clone())),
                    JournalPayload::WorktreeInstanceRecorded(Box::new(worktree.clone())),
                    JournalPayload::TaskRecorded(Box::new(task.clone())),
                    JournalPayload::WorkstreamRecorded(Box::new(stream.clone())),
                ],
            ),
            1,
        )
        .await
        .unwrap();
    let mut active_stream = stream.clone();
    active_stream.revision_id = RevisionId::new_v7();
    active_stream.predecessor_revision_id = Some(stream.revision_id);
    active_stream.active_episode_id =
        (lifecycle == EpisodeLifecycle::Open).then_some(episode.episode_id);
    active_stream.source_watermark = 2;
    writer
        .commit(
            &command(
                2,
                vec![
                    JournalPayload::WorkstreamRecorded(Box::new(active_stream.clone())),
                    JournalPayload::WorkEpisodeRecorded(Box::new(episode.clone())),
                ],
            ),
            2,
        )
        .await
        .unwrap();
    let snapshot = writer.project().await.unwrap();
    Seed {
        writer,
        task,
        episode,
        snapshot,
        receipt,
        observation,
        repository,
        worktree,
    }
}

#[tokio::test]
async fn openai_compatible_provider_is_single_bounded_strict_boundary() {
    let stub =
        ProviderStub::once(200, response(serde_json::to_value(application()).unwrap())).await;
    let provider = SemanticProvider::new(&config(&stub.base_url)).unwrap();
    let result = provider.derive(&input()).await.unwrap();
    assert_eq!(result.application, application());
    assert_eq!((result.input_tokens, result.output_tokens), (17, 5));

    let request = stub.finish().await;
    let split = request
        .windows(4)
        .position(|value| value == b"\r\n\r\n")
        .unwrap();
    let headers = String::from_utf8_lossy(&request[..split]);
    assert!(headers.starts_with("POST /v1/chat/completions HTTP/1.1"));
    assert!(
        headers
            .to_ascii_lowercase()
            .contains("authorization: bearer ")
    );
    let request_json: serde_json::Value = serde_json::from_slice(&request[split + 4..]).unwrap();
    assert_eq!(request_json["stream"], false);
    assert_eq!(request_json["temperature"], 0);
    assert_eq!(request_json["messages"].as_array().unwrap().len(), 2);
    let system_content = request_json["messages"][0]["content"].as_str().unwrap();
    assert_eq!(
        canonical_prompt_hash(),
        sha256(
            "evertrace.semantic_provider.prompt",
            1,
            &CanonicalValue::Bytes(system_content.as_bytes().to_vec()),
        )
        .unwrap()
    );
    assert!(system_content.contains("Every array field may be empty"));
    assert!(system_content.contains("candidates must be [] or [candidate]"));
    assert!(system_content.contains("create requires target_id=null and base_revision_id=null"));
    assert!(
        system_content
            .contains("replace/reclassify require both target_id and base_revision_id non-null")
    );
}

#[tokio::test]
async fn provider_wire_adapters_preserve_application_and_usage() {
    let content = serde_json::to_string(&application()).unwrap();
    for (name, path, envelope, usage) in [
        (
            "openai_responses",
            "responses",
            serde_json::json!({
                "status":"completed", "output":[
                    {"type":"reasoning","summary":[]},
                    {"type":"message","role":"assistant","status":"completed",
                     "content":[{"type":"output_text","text":content}]}],
                "usage":{"input_tokens":17,"output_tokens":5}
            }),
            (17, 5),
        ),
        (
            "anthropic",
            "messages",
            serde_json::json!({
                "type":"message", "role":"assistant", "stop_reason":"end_turn",
                "content":[{"type":"text","text":content}],
                "usage":{"input_tokens":17,"output_tokens":5,
                    "cache_creation_input_tokens":3,"cache_read_input_tokens":7}
            }),
            (27, 5),
        ),
    ] {
        let stub = ProviderStub::once(200, serde_json::to_vec(&envelope).unwrap()).await;
        let mut cfg = config(&stub.base_url);
        cfg.provider = name.into();
        let result = SemanticProvider::new(&cfg)
            .unwrap()
            .derive(&input())
            .await
            .unwrap();
        assert_eq!(result.application, application());
        assert_eq!((result.input_tokens, result.output_tokens), usage);
        let raw = stub.finish().await;
        let split = raw.windows(4).position(|v| v == b"\r\n\r\n").unwrap();
        let headers = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
        assert!(headers.starts_with(&format!("post /v1/{path} http/1.1")));
        let body: serde_json::Value = serde_json::from_slice(&raw[split + 4..]).unwrap();
        assert_eq!(body["stream"], false);
        assert!(body.get("temperature").is_none());
        assert!(body.get("tools").is_none());
        if name == "anthropic" {
            assert!(headers.contains("x-api-key: "));
            assert!(headers.contains("anthropic-version: 2023-06-01"));
            assert!(!headers.contains("authorization:"));
            assert!(
                body["system"]
                    .as_str()
                    .unwrap()
                    .contains("Every array field may be empty")
            );
            assert_eq!(body["messages"].as_array().unwrap().len(), 1);
            assert_eq!(body["messages"][0]["role"], "user");
            assert_eq!(body["max_tokens"], 16_384);
        } else {
            assert!(headers.contains("authorization: bearer "));
            assert!(!headers.contains("x-api-key:"));
            assert_eq!(body["store"], false);
            assert_eq!(body["text"]["format"]["type"], "json_object");
            assert_eq!(body["max_output_tokens"], 16_384);
            assert!(
                body["instructions"]
                    .as_str()
                    .unwrap()
                    .contains("Every array field may be empty")
            );
            assert!(body["input"].is_string());
        }
        let mut truncated = envelope;
        if name == "anthropic" {
            truncated["stop_reason"] = "max_tokens".into();
        } else {
            truncated["status"] = "incomplete".into();
        }
        let stub = ProviderStub::once(200, serde_json::to_vec(&truncated).unwrap()).await;
        cfg.base_url = ValidatedBaseUrl::parse(&stub.base_url).unwrap();
        assert_eq!(
            SemanticProvider::new(&cfg)
                .unwrap()
                .derive(&input())
                .await
                .unwrap_err(),
            ProviderError::Schema
        );
        stub.finish().await;
    }
}

#[tokio::test]
async fn provider_rejects_non_success_and_authority_injection() {
    let missing = LlmConfig {
        api_key_env: "EVERTRACE_S26_TEST_KEY_MUST_NOT_EXIST".into(),
        ..LlmConfig::default()
    };
    let provider = SemanticProvider::new(&missing).unwrap();
    assert_eq!(
        provider.derive(&input()).await.unwrap_err(),
        ProviderError::MissingSecret
    );
    let disabled = LlmConfig {
        enabled: false,
        ..LlmConfig::default()
    };
    assert!(matches!(
        SemanticProvider::new(&disabled),
        Err(ProviderError::Disabled)
    ));

    let failed = ProviderStub::once(503, b"{}".to_vec()).await;
    let provider = SemanticProvider::new(&config(&failed.base_url)).unwrap();
    assert_eq!(
        provider.derive(&input()).await.unwrap_err(),
        ProviderError::NonSuccess
    );
    let _ = failed.finish().await;

    let mut injected = serde_json::to_value(application()).unwrap();
    injected["authority"] = serde_json::json!("user_explicit");
    let malformed = ProviderStub::once(200, response(injected)).await;
    let provider = SemanticProvider::new(&config(&malformed.base_url)).unwrap();
    assert_eq!(
        provider.derive(&input()).await.unwrap_err(),
        ProviderError::Schema
    );
    let _ = malformed.finish().await;

    let oversized = ProviderStub::once(200, vec![b'x'; 512 * 1024 + 1]).await;
    let provider = SemanticProvider::new(&config(&oversized.base_url)).unwrap();
    assert_eq!(
        provider.derive(&input()).await.unwrap_err(),
        ProviderError::ResponseOversize
    );
    let _ = oversized.finish().await;

    let delayed = ProviderStub::once_delayed(
        200,
        response(serde_json::to_value(application()).unwrap()),
        std::time::Duration::from_secs(2),
    )
    .await;
    let mut timeout_config = config(&delayed.base_url);
    timeout_config.timeout = DurationValue::from_seconds(1).unwrap();
    let provider = SemanticProvider::new(&timeout_config).unwrap();
    assert_eq!(
        provider.derive(&input()).await.unwrap_err(),
        ProviderError::Timeout
    );
    let _ = delayed.finish().await;

    let valid = serde_json::to_value(atom_application("content only")).unwrap();
    let mut injected_scope = valid.clone();
    injected_scope["candidates"][0]["task_id"] = serde_json::json!(TaskId::new_v7());
    assert!(serde_json::from_value::<ProviderSemanticApplication>(injected_scope).is_err());
    let mut injected_authority = valid.clone();
    injected_authority["candidates"][0]["authority"] = serde_json::json!("user_explicit");
    assert!(serde_json::from_value::<ProviderSemanticApplication>(injected_authority).is_err());
    let mut injected_support = valid.clone();
    injected_support["candidates"][0]["supports_revision_refs"] = serde_json::json!([]);
    assert!(serde_json::from_value::<ProviderSemanticApplication>(injected_support).is_err());
    let mut injected_critical = valid;
    injected_critical["candidates"][0]["value"]["critical_revision_refs"] =
        serde_json::json!([RevisionId::new_v7()]);
    assert!(serde_json::from_value::<ProviderSemanticApplication>(injected_critical).is_err());

    let mut invalid_procedure = serde_json::to_value(procedure_application()).unwrap();
    invalid_procedure["candidates"][0]["content"]["condition_ir_version"] = serde_json::json!(99);
    assert!(serde_json::from_value::<ProviderSemanticApplication>(invalid_procedure).is_err());
}

#[tokio::test]
async fn planner_commits_one_atomic_digest_run_and_semantic_episode_successor() {
    let temp = TempDir::new().unwrap();
    let seed = seed_store(&temp.path().join("store")).await;
    let direct_refs = seed.direct_refs();
    let Seed {
        mut writer,
        episode,
        snapshot,
        ..
    } = seed;
    let mut derived = application();
    derived.progress_delta.push(SemanticStructuredDelta {
        label: "progress".into(),
        value: "bounded semantic checkpoint".into(),
        direct_refs: direct_refs.clone(),
    });
    let stub = ProviderStub::once(200, response(serde_json::to_value(derived).unwrap())).await;
    let llm = config(&stub.base_url);
    let planner = SynthesisPlanner::new(llm);
    let resolution = planner
        .execute(SynthesisRequest {
            current: &current_facts(&snapshot),
            target: evertrace_engine::jobs::SynthesisTarget::Episode(episode.revision_id),
            trigger: SemanticDigestTrigger::StrategyPivot,
            direct_delta: vec![ProtectedDeltaItem {
                kind: ProtectedDeltaKind::Progress,
                value: "bounded semantic checkpoint".into(),
                direct_refs: direct_refs.clone(),
            }],
            selected_direct_refs: direct_refs,
            command_id: CommandId::new_v7(),
            occurred_at_us: 2,
            algorithm_revision: "s26-v1".into(),
            effective_config_hash: CONFIG,
        })
        .await
        .unwrap();
    let _ = stub.finish().await;
    let SynthesisResolution::Success {
        digest,
        run,
        episode: successor,
        command: success_command,
    } = resolution
    else {
        panic!("strict success must produce the atomic cohort")
    };
    assert_eq!(run.job_fingerprint, digest.job_fingerprint);
    assert_eq!(
        successor.unwrap().semantic_watermark,
        episode.source_watermark
    );
    let mut mismatched_time_payloads = success_command
        .events()
        .iter()
        .map(|event| event.payload.clone())
        .collect::<Vec<_>>();
    for payload in &mut mismatched_time_payloads {
        if let JournalPayload::SemanticDigestRecorded(digest) = payload {
            digest.created_at_us += 1;
        }
    }
    let mismatched_time = command(2, mismatched_time_payloads);
    assert!(
        writer
            .commit_if_frontier(&mismatched_time, 2, snapshot.frontier)
            .await
            .is_err()
    );
    assert_eq!(writer.project().await.unwrap().frontier, snapshot.frontier);
    let partial = command(
        2,
        success_command
            .events()
            .iter()
            .filter(|event| {
                !matches!(
                    &event.payload,
                    JournalPayload::SemanticDerivationRunRecorded(_)
                )
            })
            .map(|event| event.payload.clone())
            .collect(),
    );
    assert!(
        writer
            .commit_if_frontier(&partial, 2, snapshot.frontier)
            .await
            .is_err()
    );
    assert_eq!(
        writer.journal_rows().await.unwrap().len() as u64,
        snapshot.frontier
    );
    let committed = writer
        .commit_if_frontier(&success_command, 2, snapshot.frontier)
        .await
        .unwrap();
    assert!(!committed.replayed);
    writer.full_projection().await.unwrap();
    let projected = writer.project().await.unwrap();
    assert!(projected.data_rows().any(|row| {
        row.object_kind.as_deref() == Some("semantic_digest")
            && row.object_id.as_deref() == Some(&digest.semantic_digest_id.to_string())
    }));
    let search = SearchIndex::open(&temp.path().join("store")).await.unwrap();
    assert!(search.fts("checkpoint").await.unwrap().iter().any(|row| {
        row.candidate_id.as_deref() == Some(&digest.semantic_digest_id.to_string())
    }));
    let replay = writer.commit(&success_command, 3).await.unwrap();
    assert!(replay.replayed);
    drop(writer);
    let reopened = JournalWriter::open(&temp.path().join("store"))
        .await
        .unwrap();
    assert_eq!(reopened.project().await.unwrap(), projected);
}

#[tokio::test]
async fn planner_failures_audit_without_digest_or_watermark_progress() {
    let temp = TempDir::new().unwrap();
    let store_root = temp.path().join("store");
    let seed = seed_store(&store_root).await;
    let reference = seed.receipt.source_receipt_id.to_string();
    let Seed {
        mut writer,
        episode,
        snapshot,
        ..
    } = seed;
    let llm = LlmConfig {
        enabled: false,
        ..LlmConfig::default()
    };
    let command_id = CommandId::new_v7();
    let planner = SynthesisPlanner::new(llm);
    let resolution = planner
        .execute(SynthesisRequest {
            current: &current_facts(&snapshot),
            target: evertrace_engine::jobs::SynthesisTarget::Episode(episode.revision_id),
            trigger: SemanticDigestTrigger::StrategyPivot,
            direct_delta: vec![ProtectedDeltaItem {
                kind: ProtectedDeltaKind::Failure,
                value: "provider unavailable".into(),
                direct_refs: vec![reference.clone()],
            }],
            selected_direct_refs: vec![reference.clone()],
            command_id,
            occurred_at_us: 3,
            algorithm_revision: "s26-v1".into(),
            effective_config_hash: CONFIG,
        })
        .await
        .unwrap();
    let SynthesisResolution::Audit {
        run,
        command: audit_command,
    } = resolution
    else {
        panic!("disabled provider must produce only a bounded run audit")
    };
    assert_eq!(
        run.status,
        evertrace_domain::semantic::DerivationRunStatus::ProviderUnavailable
    );
    let mut wrong_episode_payloads = audit_command
        .events()
        .iter()
        .map(|event| event.payload.clone())
        .collect::<Vec<_>>();
    for payload in &mut wrong_episode_payloads {
        if let JournalPayload::SemanticDerivationRunRecorded(run) = payload {
            run.episode_revision_id = Some(RevisionId::new_v7());
            run.to_watermark += 1;
            run.job_fingerprint = job_fingerprint(
                run.episode_id.unwrap(),
                run.episode_revision_id.unwrap(),
                run.from_watermark,
                run.to_watermark,
                &run.selected_direct_refs,
                &run.model_id,
                &run.prompt_hash,
                run.schema_version,
                &run.algorithm_revision,
                &run.effective_config_hash,
            )
            .unwrap();
        }
    }
    let wrong_episode = command(3, wrong_episode_payloads);
    assert!(
        writer
            .commit_if_frontier(&wrong_episode, 3, snapshot.frontier)
            .await
            .is_err()
    );
    assert_eq!(writer.project().await.unwrap().frontier, snapshot.frontier);
    writer
        .commit_if_frontier(&audit_command, 3, snapshot.frontier)
        .await
        .unwrap();
    let after = writer.project().await.unwrap();
    assert!(
        !after
            .data_rows()
            .any(|row| row.object_kind.as_deref() == Some("semantic_digest"))
    );
    let current_episode: evertrace_domain::work::WorkEpisode = after
        .data_rows()
        .filter(|row| row.object_kind.as_deref() == Some("work_episode"))
        .max_by_key(|row| row.source_event_seq)
        .and_then(|row| row.payload_json.as_deref())
        .and_then(|json| serde_json::from_str::<JournalPayload>(json).ok())
        .and_then(|payload| match payload {
            JournalPayload::WorkEpisodeRecorded(value) => Some(*value),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        current_episode.semantic_watermark,
        episode.semantic_watermark
    );

    let mut recovered_application = application();
    recovered_application
        .failed_routes
        .push(SemanticStructuredDelta {
            label: "failure".into(),
            value: "provider unavailable".into(),
            direct_refs: vec![reference.clone()],
        });
    let recovered_stub = ProviderStub::once(
        200,
        response(serde_json::to_value(recovered_application).unwrap()),
    )
    .await;
    let recovered_planner = SynthesisPlanner::new(config(&recovered_stub.base_url));
    let retry = recovered_planner
        .execute(SynthesisRequest {
            current: &current_facts(&after),
            target: evertrace_engine::jobs::SynthesisTarget::Episode(episode.revision_id),
            trigger: SemanticDigestTrigger::StrategyPivot,
            direct_delta: vec![ProtectedDeltaItem {
                kind: ProtectedDeltaKind::Failure,
                value: "provider unavailable".into(),
                direct_refs: vec![reference.clone()],
            }],
            selected_direct_refs: vec![reference.clone()],
            command_id: CommandId::new_v7(),
            occurred_at_us: 4,
            algorithm_revision: "s26-v1".into(),
            effective_config_hash: CONFIG,
        })
        .await
        .unwrap();
    let SynthesisResolution::Success { command, .. } = retry else {
        panic!("a failed fingerprint must remain retryable")
    };
    let _ = recovered_stub.finish().await;
    writer
        .commit_if_frontier(&command, 4, after.frontier)
        .await
        .unwrap();

    let shared_ref = planner
        .execute(SynthesisRequest {
            current: &current_facts(&after),
            target: evertrace_engine::jobs::SynthesisTarget::Episode(episode.revision_id),
            trigger: SemanticDigestTrigger::StrategyPivot,
            direct_delta: vec![
                ProtectedDeltaItem {
                    kind: ProtectedDeltaKind::Failure,
                    value: "first".into(),
                    direct_refs: vec![reference.clone()],
                },
                ProtectedDeltaItem {
                    kind: ProtectedDeltaKind::Resolution,
                    value: "second".into(),
                    direct_refs: vec![reference.clone()],
                },
            ],
            selected_direct_refs: vec![reference],
            command_id: CommandId::new_v7(),
            occurred_at_us: 4,
            algorithm_revision: "s26-v1".into(),
            effective_config_hash: CONFIG,
        })
        .await;
    assert!(matches!(shared_ref, Ok(SynthesisResolution::Audit { .. })));

    let too_many_refs = (0..257)
        .map(|index| format!("source:bounded:{index:03}"))
        .collect::<Vec<_>>();
    let bounded = planner
        .execute(SynthesisRequest {
            current: &current_facts(&after),
            target: evertrace_engine::jobs::SynthesisTarget::Episode(episode.revision_id),
            trigger: SemanticDigestTrigger::StrategyPivot,
            direct_delta: vec![
                ProtectedDeltaItem {
                    kind: ProtectedDeltaKind::Progress,
                    value: "first bounded half".into(),
                    direct_refs: too_many_refs[..128].to_vec(),
                },
                ProtectedDeltaItem {
                    kind: ProtectedDeltaKind::Progress,
                    value: "second bounded half".into(),
                    direct_refs: too_many_refs[128..].to_vec(),
                },
            ],
            selected_direct_refs: too_many_refs,
            command_id: CommandId::new_v7(),
            occurred_at_us: 4,
            algorithm_revision: "s26-v1".into(),
            effective_config_hash: CONFIG,
        })
        .await;
    assert!(bounded.is_err());
    let projected = writer.project().await.unwrap();
    assert_eq!(projected, writer.full_projection().await.unwrap());
    drop(writer);
    let reopened = JournalWriter::open(&store_root).await.unwrap();
    assert_eq!(reopened.project().await.unwrap(), projected);
}

async fn frozen_source_prefix(
    root: &std::path::Path,
    sequences: &[u64],
) -> (
    JournalWriter,
    ProjectionSnapshot,
    SemanticSourceTarget,
    Vec<(SourceReceipt, SourceObservation)>,
) {
    let seed = seed_store(root).await;
    let Seed {
        mut writer,
        task,
        repository,
        worktree,
        ..
    } = seed;
    let mut messages = Vec::new();
    let mut confirmed = None;
    let mut range_start = 0u64;
    for (index, sequence) in sequences.iter().enumerate() {
        let message = session_message(
            "frozen-interval",
            *sequence,
            range_start,
            task.task_id,
            repository.repository_id,
            worktree.worktree_instance_id,
        );
        let at = 3 + i64::try_from(index).unwrap();
        confirmed = Some(
            persist_session_message(
                &mut writer,
                &message.0,
                &message.1,
                confirmed.as_deref(),
                at,
            )
            .await,
        );
        range_start = *sequence;
        messages.push(message);
    }
    let snapshot = writer.project().await.unwrap();
    let source = SemanticSourceTarget {
        source_instance_id: messages[0].0.source_instance_id.clone(),
        source_revision: messages[0].0.source_revision.clone(),
        repository_id: repository.repository_id,
        worktree_id: worktree.worktree_instance_id,
    };
    (writer, snapshot, source, messages)
}

async fn plan_frozen_source_summary(
    snapshot: &ProjectionSnapshot,
    source: SemanticSourceTarget,
    messages: &[(&SourceReceipt, &SourceObservation)],
) -> (SemanticDerivationRun, SemanticDigest, JournalCommand) {
    let mut refs = messages
        .iter()
        .map(|(_, observation)| observation.source_observation_id.to_string())
        .collect::<Vec<_>>();
    refs.sort();
    let direct_delta = messages
        .iter()
        .map(|(receipt, observation)| ProtectedDeltaItem {
            kind: ProtectedDeltaKind::Progress,
            value: format!("frozen source message {}", receipt.source_sequence),
            direct_refs: vec![observation.source_observation_id.to_string()],
        })
        .collect::<Vec<_>>();
    let mut derived = application();
    for (receipt, observation) in messages {
        derived.progress_delta.push(SemanticStructuredDelta {
            label: format!("message-{}", receipt.source_sequence),
            value: format!("frozen source message {}", receipt.source_sequence),
            direct_refs: vec![observation.source_observation_id.to_string()],
        });
    }
    let stub = ProviderStub::once(200, response(serde_json::to_value(derived).unwrap())).await;
    let planner = SynthesisPlanner::new(config(&stub.base_url));
    let resolution = planner
        .execute(SynthesisRequest {
            current: &current_facts(snapshot),
            target: evertrace_engine::jobs::SynthesisTarget::Source {
                source,
                after_sequence: 0,
                through_sequence: messages
                    .iter()
                    .map(|(receipt, _)| receipt.source_sequence)
                    .max()
                    .unwrap(),
            },
            trigger: SemanticDigestTrigger::SourceMessages,
            direct_delta,
            selected_direct_refs: refs,
            command_id: CommandId::new_v7(),
            occurred_at_us: 10,
            algorithm_revision: "s26-v1".into(),
            effective_config_hash: CONFIG,
        })
        .await
        .unwrap();
    let _ = stub.finish().await;
    let SynthesisResolution::Success {
        digest,
        run,
        episode,
        command,
    } = resolution
    else {
        panic!("a complete source interval must produce a run/digest command")
    };
    assert!(episode.is_none());
    (run, *digest, command)
}

fn source_synthesis_job(
    run: &SemanticDerivationRun,
    first_observation_id: SourceObservationId,
    last_observation_id: SourceObservationId,
) -> DurableJob {
    let target = SemanticJobTarget::Source {
        first_observation_id,
        last_observation_id,
    }
    .encode()
    .unwrap();
    DurableJob {
        job_id: JobId::new_v7(),
        idempotency_key: format!("semantic_synthesis:{target}"),
        target_revision: target,
        target_watermark: run.to_watermark,
        target_generation: 1,
        kind: "semantic_synthesis_v1".into(),
        algorithm_revision: run.algorithm_revision.clone(),
        model_id: Some(run.model_id.clone()),
        priority: 10,
        state: JobStatus::Queued,
        attempt: 1,
        backoff_until_us: None,
        config_hash: run.effective_config_hash,
        budget: JobBudget {
            max_items: 64,
            max_bytes: Some(256 * 1024),
            max_input_tokens: Some(1_000),
            max_output_tokens: Some(1_000),
            max_calls: Some(1),
            max_wall_time_ms: 1_000,
        },
        terminal: None,
        lease_until_us: None,
    }
}

async fn install_source_synthesis_job(writer: &mut JournalWriter, job: &DurableJob, at: i64) {
    writer
        .commit(
            &command(at, vec![JournalPayload::JobState(job.clone())]),
            at,
        )
        .await
        .unwrap();
    writer
        .commit(
            &command(
                at + 1,
                vec![JournalPayload::JobLease(JobLease {
                    job_id: job.job_id,
                    target_generation: 1,
                    attempt: 2,
                    lease_until_us: at + 1_000,
                })],
            ),
            at + 1,
        )
        .await
        .unwrap();
}

fn source_summary_submission(
    planned: &JournalCommand,
    job: &DurableJob,
    result_ref: String,
    at: i64,
) -> JournalCommand {
    let mut payloads = planned
        .events()
        .iter()
        .map(|event| event.payload.clone())
        .collect::<Vec<_>>();
    let mut terminal = job.clone();
    terminal.state = JobStatus::Succeeded;
    terminal.attempt = 2;
    terminal.lease_until_us = None;
    terminal.terminal = Some(Box::new(JobTerminalAudit {
        outcome: JobTerminalOutcome::Succeeded,
        reason: JobTerminalReason::Completed,
        result_ref: Some(result_ref),
    }));
    payloads.push(JournalPayload::JobState(terminal));
    command(at, payloads)
}

#[tokio::test]
async fn frozen_source_summary_requires_every_interval_message_ref() {
    let positive_root = TempDir::new().unwrap();
    let (mut writer, snapshot, source, messages) =
        frozen_source_prefix(&positive_root.path().join("store"), &[1, 2, 3]).await;
    let complete = messages
        .iter()
        .map(|(receipt, observation)| (receipt, observation))
        .collect::<Vec<_>>();
    let (run, digest, planned) = plan_frozen_source_summary(&snapshot, source, &complete).await;
    let job = source_synthesis_job(
        &run,
        messages[0].1.source_observation_id,
        messages[2].1.source_observation_id,
    );
    install_source_synthesis_job(&mut writer, &job, 6).await;
    let before = writer.project().await.unwrap();
    let committed = writer
        .commit_if_frontier(
            &source_summary_submission(&planned, &job, digest.semantic_digest_id.to_string(), 10),
            10,
            before.frontier,
        )
        .await
        .unwrap();
    assert!(!committed.replayed);
    writer.full_projection().await.unwrap();
    let projected = writer.project().await.unwrap();
    assert!(projected.data_rows().any(|row| {
        row.object_kind.as_deref() == Some("semantic_digest")
            && row.object_id.as_deref() == Some(&digest.semantic_digest_id.to_string())
    }));
    drop(writer);

    let negative_root = TempDir::new().unwrap();
    let (mut writer, snapshot, source, messages) =
        frozen_source_prefix(&negative_root.path().join("store"), &[1, 2, 3]).await;
    let omitted = vec![
        (&messages[0].0, &messages[0].1),
        (&messages[2].0, &messages[2].1),
    ];
    let (run, digest, planned) =
        plan_frozen_source_summary(&snapshot, source.clone(), &omitted).await;
    let job = source_synthesis_job(
        &run,
        messages[0].1.source_observation_id,
        messages[2].1.source_observation_id,
    );
    install_source_synthesis_job(&mut writer, &job, 6).await;
    let before = writer.project().await.unwrap();
    let rejected = writer
        .commit_if_frontier(
            &source_summary_submission(&planned, &job, digest.semantic_digest_id.to_string(), 10),
            10,
            before.frontier,
        )
        .await;
    assert!(
        matches!(rejected, Err(StoreError::InvalidInput)),
        "a summary missing an in-interval Message must fail source-ref completeness: {rejected:?}"
    );
    assert_eq!(
        writer.journal_rows().await.unwrap().len() as u64,
        before.frontier
    );
    writer.full_projection().await.unwrap();
    let after_rejection = writer.project().await.unwrap();
    assert_eq!(after_rejection, before);
    assert!(!after_rejection.data_rows().any(|row| {
        matches!(
            row.object_kind.as_deref(),
            Some("semantic_digest" | "semantic_derivation_run")
        )
    }));

    let complete = messages
        .iter()
        .map(|(receipt, observation)| (receipt, observation))
        .collect::<Vec<_>>();
    let (_, complete_digest, complete_planned) =
        plan_frozen_source_summary(&after_rejection, source, &complete).await;
    let committed = writer
        .commit_if_frontier(
            &source_summary_submission(
                &complete_planned,
                &job,
                complete_digest.semantic_digest_id.to_string(),
                10,
            ),
            10,
            after_rejection.frontier,
        )
        .await
        .unwrap();
    assert!(!committed.replayed);
    writer.full_projection().await.unwrap();
    let projected = writer.project().await.unwrap();
    assert!(projected.data_rows().any(|row| {
        row.object_kind.as_deref() == Some("semantic_digest")
            && row.object_id.as_deref() == Some(&complete_digest.semantic_digest_id.to_string())
    }));
    assert!(!projected.data_rows().any(|row| {
        row.object_kind.as_deref() == Some("semantic_digest")
            && row.object_id.as_deref() == Some(&digest.semantic_digest_id.to_string())
    }));

    let gap_root = TempDir::new().unwrap();
    let (mut writer, snapshot, source, messages) =
        frozen_source_prefix(&gap_root.path().join("store"), &[1, 3]).await;
    let complete = messages
        .iter()
        .map(|(receipt, observation)| (receipt, observation))
        .collect::<Vec<_>>();
    let (run, digest, planned) = plan_frozen_source_summary(&snapshot, source, &complete).await;
    let job = source_synthesis_job(
        &run,
        messages[0].1.source_observation_id,
        messages[1].1.source_observation_id,
    );
    install_source_synthesis_job(&mut writer, &job, 6).await;
    let before = writer.project().await.unwrap();
    let committed = writer
        .commit_if_frontier(
            &source_summary_submission(&planned, &job, digest.semantic_digest_id.to_string(), 10),
            10,
            before.frontier,
        )
        .await
        .unwrap();
    assert!(!committed.replayed);
    writer.full_projection().await.unwrap();
    let projected = writer.project().await.unwrap();
    assert!(projected.data_rows().any(|row| {
        row.object_kind.as_deref() == Some("semantic_digest")
            && row.object_id.as_deref() == Some(&digest.semantic_digest_id.to_string())
    }));
}

#[tokio::test]
async fn imported_source_prefix_rejects_late_message_before_objects_commit() {
    let root = TempDir::new().unwrap();
    let (mut writer, snapshot, source, messages) =
        frozen_source_prefix(&root.path().join("store"), &[1, 3]).await;
    let complete = messages
        .iter()
        .map(|(receipt, observation)| (receipt, observation))
        .collect::<Vec<_>>();
    let (run, digest, planned) =
        plan_frozen_source_summary(&snapshot, source.clone(), &complete).await;
    let job = source_synthesis_job(
        &run,
        messages[0].1.source_observation_id,
        messages[1].1.source_observation_id,
    );
    install_source_synthesis_job(&mut writer, &job, 6).await;
    let before = writer.project().await.unwrap();
    let committed = writer
        .commit_if_frontier(
            &source_summary_submission(&planned, &job, digest.semantic_digest_id.to_string(), 10),
            10,
            before.frontier,
        )
        .await
        .unwrap();
    assert!(!committed.replayed);
    let frozen = writer.project().await.unwrap();
    assert!(frozen.data_rows().any(|row| {
        row.object_kind.as_deref() == Some("semantic_digest")
            && row.object_id.as_deref() == Some(&digest.semantic_digest_id.to_string())
    }));
    let objects_checkpoint = writer
        .backup_table_states()
        .await
        .unwrap()
        .objects
        .checkpoint;
    assert_eq!(objects_checkpoint, frozen.frontier);

    let late = session_message(
        "frozen-interval",
        2,
        1,
        messages[0].0.task_id.unwrap(),
        source.repository_id,
        source.worktree_id,
    );
    let first_range = messages[0].0.source_byte_range.clone().unwrap();
    let first_digest = session_prefix_digest(&messages[0].0, &first_range, None);
    let late_range = late.0.source_byte_range.as_ref().unwrap();
    let late_digest = session_prefix_digest(&late.0, late_range, Some(&first_digest));
    let rejected = writer
        .commit(
            &command(
                11,
                vec![
                    JournalPayload::SourceReceiptRecorded(Box::new(late.0.clone())),
                    JournalPayload::SourceObservationRecorded(Box::new(late.1.clone())),
                    JournalPayload::SourceIngestWatermark(SourceIngestWatermark {
                        source_instance_id: late.0.source_instance_id.clone(),
                        source_revision: late.0.source_revision.clone(),
                        source_sequence: late.0.source_sequence,
                        confirmed_prefix_digest: Some(late_digest),
                        earlier_prefix: None,
                    }),
                    JournalPayload::DirtyTarget(DirtyTarget {
                        target_kind: DirtyTargetKind::EvidenceSurface,
                        target_id: late.1.source_observation_id.to_string(),
                        algorithm_revision: "s26-v1".into(),
                        source_watermark: late.0.source_sequence,
                    }),
                    JournalPayload::DirtyTarget(DirtyTarget {
                        target_kind: DirtyTargetKind::PhysicalNormalization,
                        target_id: late.1.source_observation_id.to_string(),
                        algorithm_revision: "s26-v1".into(),
                        source_watermark: late.0.source_sequence,
                    }),
                ],
            ),
            11,
        )
        .await;
    assert!(
        matches!(
            rejected,
            Err(StoreError::InvalidInput | StoreError::StoreCorrupt)
        ),
        "a late in-interval Message must be rejected atomically at commit: {rejected:?}"
    );
    assert_eq!(
        writer.journal_rows().await.unwrap().len() as u64,
        frozen.frontier
    );
    assert_eq!(writer.project().await.unwrap(), frozen);
    assert_eq!(writer.full_projection().await.unwrap(), frozen);
    let states = writer.backup_table_states().await.unwrap();
    assert_eq!(states.objects.checkpoint, objects_checkpoint);
}

#[tokio::test]
async fn frozen_source_late_message_sync_then_other_source_rejects_full_restore() {
    let root = TempDir::new().unwrap();
    let seed = seed_store(&root.path().join("store")).await;
    let mut writer = seed.writer;
    let first = direct_source_message(
        "frozen-direct",
        1,
        seed.task.task_id,
        seed.repository.repository_id,
        seed.worktree.worktree_instance_id,
    );
    let third = direct_source_message(
        "frozen-direct",
        3,
        seed.task.task_id,
        seed.repository.repository_id,
        seed.worktree.worktree_instance_id,
    );
    persist_source(&mut writer, &first.0, &first.1, 3).await;
    persist_source(&mut writer, &third.0, &third.1, 4).await;
    let source = SemanticSourceTarget {
        source_instance_id: first.0.source_instance_id.clone(),
        source_revision: first.0.source_revision.clone(),
        repository_id: seed.repository.repository_id,
        worktree_id: seed.worktree.worktree_instance_id,
    };
    let mut run = SemanticDerivationRun {
        derivation_run_id: evertrace_domain::ids::SemanticDerivationRunId::new_v7(),
        episode_id: None,
        episode_revision_id: None,
        from_watermark: 0,
        to_watermark: 3,
        selected_direct_refs: vec![
            first.1.source_observation_id.to_string(),
            third.1.source_observation_id.to_string(),
        ],
        job_fingerprint: [0; 32],
        status: evertrace_domain::semantic::DerivationRunStatus::ProviderFailed,
        quota_usage: evertrace_domain::semantic::DerivationQuotaUsage {
            input_tokens: 0,
            output_tokens: 0,
            calls: 0,
            wall_time_us: 0,
        },
        model_id: "fixture".into(),
        prompt_hash: [7; 32],
        schema_version: 1,
        algorithm_revision: "r323-frozen-source-v1".into(),
        effective_config_hash: [8; 32],
        created_at_us: 8,
        source_target: Some(source.clone()),
    };
    run.selected_direct_refs.sort();
    run.job_fingerprint = run.recompute_job_fingerprint().unwrap();
    run.validate().unwrap();
    let frozen_run_id = run.derivation_run_id;
    let job = source_synthesis_job(
        &run,
        first.1.source_observation_id,
        third.1.source_observation_id,
    );
    install_source_synthesis_job(&mut writer, &job, 6).await;
    let mut failed_job = job;
    failed_job.state = JobStatus::Failed;
    failed_job.attempt = 2;
    failed_job.lease_until_us = None;
    failed_job.terminal = Some(Box::new(JobTerminalAudit {
        outcome: JobTerminalOutcome::Failed,
        reason: JobTerminalReason::SourceUnavailable,
        result_ref: None,
    }));
    writer
        .commit(
            &command(
                8,
                vec![
                    JournalPayload::SemanticDerivationRunRecorded(Box::new(run)),
                    JournalPayload::JobState(failed_job),
                ],
            ),
            8,
        )
        .await
        .unwrap();
    let frozen = writer.project().await.unwrap();
    assert!(frozen.data_rows().any(|row| {
        row.object_kind.as_deref() == Some("semantic_derivation_run")
            && row.object_id.as_deref() == Some(&frozen_run_id.to_string())
    }));
    assert_eq!(writer.full_projection().await.unwrap(), frozen);
    let frozen_checkpoint = writer
        .backup_table_states()
        .await
        .unwrap()
        .objects
        .checkpoint;
    assert_eq!(frozen_checkpoint, frozen.frontier);

    let late = direct_source_message(
        "frozen-direct",
        2,
        seed.task.task_id,
        source.repository_id,
        source.worktree_id,
    );
    let rejected = writer
        .commit(
            &command(
                11,
                vec![
                    JournalPayload::SourceReceiptRecorded(Box::new(late.0.clone())),
                    JournalPayload::SourceObservationRecorded(Box::new(late.1.clone())),
                    JournalPayload::SourceIngestWatermark(SourceIngestWatermark {
                        source_instance_id: late.0.source_instance_id.clone(),
                        source_revision: late.0.source_revision.clone(),
                        source_sequence: late.0.source_sequence,
                        confirmed_prefix_digest: None,
                        earlier_prefix: None,
                    }),
                    JournalPayload::DirtyTarget(DirtyTarget {
                        target_kind: DirtyTargetKind::EvidenceSurface,
                        target_id: late.1.source_observation_id.to_string(),
                        algorithm_revision: "s26-v1".into(),
                        source_watermark: late.0.source_sequence,
                    }),
                    JournalPayload::DirtyTarget(DirtyTarget {
                        target_kind: DirtyTargetKind::PhysicalNormalization,
                        target_id: late.1.source_observation_id.to_string(),
                        algorithm_revision: "s26-v1".into(),
                        source_watermark: late.0.source_sequence,
                    }),
                ],
            ),
            11,
        )
        .await;
    assert!(
        matches!(
            rejected,
            Err(StoreError::InvalidInput | StoreError::StoreCorrupt)
        ),
        "a late message inside a frozen source run must fail atomically at commit: {rejected:?}"
    );
    assert_eq!(writer.project().await.unwrap(), frozen);
    assert_eq!(writer.full_projection().await.unwrap(), frozen);
    assert_eq!(
        writer
            .backup_table_states()
            .await
            .unwrap()
            .objects
            .checkpoint,
        frozen_checkpoint
    );

    let other = direct_source_message(
        "different-source",
        1,
        seed.task.task_id,
        source.repository_id,
        source.worktree_id,
    );
    persist_source(&mut writer, &other.0, &other.1, 12).await;
    let after_other = writer.sync_frontier().await.unwrap();
    assert!(after_other > frozen_checkpoint);
    assert_eq!(
        writer.full_projection().await.unwrap().frontier,
        after_other
    );
}

#[tokio::test]
async fn one_planner_reuses_provider_and_writes_content_only_atom_proposals() {
    let first_temp = TempDir::new().unwrap();
    let second_temp = TempDir::new().unwrap();
    let mut first = seed_store(&first_temp.path().join("store")).await;
    let mut second = seed_store(&second_temp.path().join("store")).await;
    let first_refs = first.direct_refs();
    assert_eq!(first_refs, second.direct_refs());
    let mut atom_response = atom_application("writer atom");
    atom_response.progress_delta.push(SemanticStructuredDelta {
        label: "progress".into(),
        value: "derive a content-only atom".into(),
        direct_refs: first_refs.clone(),
    });
    let body = response(serde_json::to_value(atom_response).unwrap());
    let stub = ProviderStub::repeat(200, body, 2).await;
    let planner = SynthesisPlanner::new(config(&stub.base_url));

    let first_resolution = planner
        .execute(SynthesisRequest {
            current: &current_facts(&first.snapshot),
            target: evertrace_engine::jobs::SynthesisTarget::Episode(first.episode.revision_id),
            trigger: SemanticDigestTrigger::AdoptedDecision,
            direct_delta: vec![ProtectedDeltaItem {
                kind: ProtectedDeltaKind::Decision,
                value: "derive a content-only atom".into(),
                direct_refs: first_refs.clone(),
            }],
            selected_direct_refs: first_refs.clone(),
            command_id: CommandId::new_v7(),
            occurred_at_us: 3,
            algorithm_revision: "s26-v1".into(),
            effective_config_hash: CONFIG,
        })
        .await
        .unwrap();
    let second_refs = second.direct_refs();
    let second_resolution = planner
        .execute(SynthesisRequest {
            current: &current_facts(&second.snapshot),
            target: evertrace_engine::jobs::SynthesisTarget::Episode(second.episode.revision_id),
            trigger: SemanticDigestTrigger::AdoptedDecision,
            direct_delta: vec![ProtectedDeltaItem {
                kind: ProtectedDeltaKind::Decision,
                value: "derive a content-only atom".into(),
                direct_refs: second_refs,
            }],
            selected_direct_refs: second.direct_refs(),
            command_id: CommandId::new_v7(),
            occurred_at_us: 3,
            algorithm_revision: "s26-v1".into(),
            effective_config_hash: CONFIG,
        })
        .await
        .unwrap();
    let requests = stub.finish_all().await;
    assert_eq!(requests.len(), 2);

    let SynthesisResolution::Success {
        digest,
        command: first_command,
        ..
    } = first_resolution
    else {
        panic!("the first writer cohort must succeed")
    };
    let [SemanticCandidate::AtomProposal { payload, .. }] =
        digest.application.candidates.as_slice()
    else {
        panic!("provider atom content must become one proposal candidate")
    };
    let AtomProposalPayload::Create { draft } = payload.as_ref() else {
        panic!("the provider requested a create candidate")
    };
    assert_eq!(
        draft.scope,
        AtomScope::Task {
            task_id: first.task.task_id
        }
    );
    assert_eq!(draft.epistemic_status, EpistemicStatus::Unverified);
    assert_eq!(draft.provenance, vec![AtomProvenance::LlmDerived]);
    assert_eq!(draft.evidence_refs, first_refs);
    assert!(draft.source_observation_refs.is_empty());
    assert!(draft.supports_revision_refs.is_empty());
    assert!(draft.value.critical_revision_refs.is_empty());
    assert!(draft.future_cue_lifecycle_exprs.is_none());
    let proposals = first_command
        .events()
        .iter()
        .filter_map(|event| match &event.payload {
            JournalPayload::RevisionProposalRecorded(proposal) => Some(proposal.as_ref()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let [proposal] = proposals.as_slice() else {
        panic!("one pending proposal must be in the atomic command")
    };
    assert_eq!(proposal.status, ProposalStatus::Pending);
    assert_eq!(proposal.eligibility, ProposalEligibility::ManualRequired);
    assert_eq!(proposal.created_by, ProposalCreatedBy::Agent);
    assert_eq!(
        proposal.evidence_refs,
        vec![digest.semantic_digest_id.to_string()]
    );
    assert_eq!(proposal.source_cohort_refs, first.direct_refs());
    for mutation in 0..3 {
        let mut forged_payloads = first_command
            .events()
            .iter()
            .map(|event| event.payload.clone())
            .collect::<Vec<_>>();
        let critical_revision = RevisionId::new_v7();
        mutate_atom_command_drafts(&mut forged_payloads, |draft| match mutation {
            0 => draft.provenance = vec![AtomProvenance::AgentClaimed],
            1 => draft.evidence_refs = vec![first_refs[0].clone()],
            2 => draft.value.critical_revision_refs = vec![critical_revision],
            _ => unreachable!(),
        });
        let forged = command(3, forged_payloads);
        assert!(
            first
                .writer
                .commit_if_frontier(&forged, 3, first.snapshot.frontier)
                .await
                .is_err()
        );
        assert_eq!(
            first.writer.project().await.unwrap().frontier,
            first.snapshot.frontier
        );
    }
    first
        .writer
        .commit_if_frontier(&first_command, 3, first.snapshot.frontier)
        .await
        .unwrap();

    let SynthesisResolution::Success {
        command: second_command,
        ..
    } = second_resolution
    else {
        panic!("the same planner must serve the second writer cohort")
    };
    second
        .writer
        .commit_if_frontier(&second_command, 3, second.snapshot.frontier)
        .await
        .unwrap();
    assert_eq!(
        SemanticCurrentView::from_snapshot(&first.writer.project().await.unwrap())
            .unwrap()
            .proposals
            .len(),
        1
    );
    assert_eq!(
        SemanticCurrentView::from_snapshot(&second.writer.project().await.unwrap())
            .unwrap()
            .proposals
            .len(),
        1
    );
}

fn scheduler_runtime(root: &std::path::Path) -> evertrace_capture::RuntimeSnapshot {
    evertrace_capture::RuntimeSnapshot {
        snapshot_version: evertrace_capture::RUNTIME_SNAPSHOT_VERSION,
        generation: 1,
        device_key_dir: root.join("keys"),
        cas_dir: root.join("cas"),
        spool_dir: root.join("spool"),
        main_high_watermark_bytes: 2 * 1024 * 1024,
        main_low_watermark_bytes: 64 * 1024,
        max_main_files: 16,
        emergency_slots: 2,
        recovery_gate: evertrace_capture::RecoveryGateMode::Disabled,
        recovery_socket_path: root.join("runtime/evertraced-v1.sock"),
        recovery_preflight_timeout_ms: 250,
        effective_config_hash: CONFIG,
        recovery_adapter_manifest_id: None,
        recovery_classifier_revision: 1,
        recovery_max_bundle_bytes: 4 << 20,
        recovery_max_untracked_file_bytes: 1 << 20,
        recovery_max_untracked_total_bytes: 2 << 20,
        recall_cue_gate: evertrace_capture::RecallCueGateMode::Disabled,
        recall_cue_adapter_manifest_id: None,
        recall_cues: vec![],
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scheduler_discards_episode_result_when_base_changes_inflight() {
    use evertrace_domain::evidence::{
        CorrelationStrength, EvidenceSurface, HostOccurrence, InstructionAuthority,
        NormalizationState, Operation, OperationKind, PairingState,
    };
    use evertrace_domain::ids::{OperationId, WorkBindingRevisionId};
    use evertrace_domain::work::{
        AssignmentStatus, PendingSemanticInterval, PrimaryWorkBinding, WorkBindingRevision,
    };
    use std::{os::unix::fs::PermissionsExt, sync::Arc};
    use tokio::sync::RwLock;
    let temp = TempDir::new().unwrap();
    let mut seed = seed_store(&temp.path().join("store")).await;
    let text = "Preserve the frozen Episode input while waiting for its bounded summary.";
    let (receipt, source_observation) = source(
        "episode-inflight",
        text,
        seed.task.task_id,
        seed.repository.repository_id,
        seed.worktree.worktree_instance_id,
    );
    let observation = source_observation.source_observation_id;
    let occurrence_id = evertrace_domain::evidence::host_occurrence_id_for_nonexact(
        observation,
        CorrelationStrength::Unavailable,
    )
    .unwrap();
    let operation_id = OperationId::new_v7();
    let occurrence = HostOccurrence {
        host_occurrence_id: occurrence_id,
        exact_key: None,
        host_instance_id: None,
        host_trace_lineage_id: None,
        host_lane_key: None,
        canonical_event_family: None,
        native_request_id: None,
        physical_execution_ordinal: None,
        correlation_strength: CorrelationStrength::Unavailable,
        source_observation_refs: vec![observation],
        field_provenance: vec![],
        normalization_state: NormalizationState::SingleSource,
        pairing_state: PairingState::UnmatchedIntent,
        possible_duplicate_group_id: None,
        correlation_resolver_version: 1,
        normalization_revision: 1,
        previous_normalization_revision: None,
    };
    let operation = Operation {
        source_local_pairing: None,
        operation_id,
        host_occurrence_id: occurrence_id,
        execution_lane_id: None,
        operation_kind: OperationKind::Observe,
        input_source_observation_refs: vec![observation],
        result_source_observation_refs: vec![],
        pairing_state: PairingState::UnmatchedIntent,
        scope_effect_ids: vec![],
        artifact_refs: vec![],
        operation_resolver_version: 1,
        operation_revision: 1,
        previous_operation_revision: None,
    };
    let binding = WorkBindingRevision {
        work_binding_revision_id: WorkBindingRevisionId::new_v7(),
        operation_id,
        revision_generation: 1,
        predecessor_revision_id: None,
        primary_binding: PrimaryWorkBinding {
            task_id: Some(seed.task.task_id),
            workstream_id: Some(seed.episode.workstream_id),
            episode_id: Some(seed.episode.episode_id),
            ..Default::default()
        },
        secondary_bindings: vec![],
        scope_effect_refs: vec![],
        assignment_status: AssignmentStatus::Resolved,
        evidence_refs: vec![observation.to_string()],
        resolver_version: 1,
    };
    let surface = EvidenceSurface {
        source_observation_revision_ref: observation,
        source_role: seed.observation.source_role,
        content_trust: seed.observation.content_trust,
        instruction_authority: InstructionAuthority::None,
        task_id: Some(seed.task.task_id),
        repository_instance_id: Some(seed.repository.repository_id),
        worktree_instance_id: Some(seed.worktree.worktree_instance_id),
        event_time_us: 1,
        recorded_at_us: 1,
        source_sequence: 1,
        capture_completeness: CaptureCompleteness::Complete,
        canonicalization_version: 1,
        span_hash: evertrace_domain::evidence::hex(
            &evertrace_domain::evidence::evidence_span_hash(observation, 1, text).unwrap(),
        ),
        projection_generation: 1,
        protected_text: text.into(),
    };
    let mut episode = seed.episode.clone();
    episode.revision_id = RevisionId::new_v7();
    episode.predecessor_revision_id = Some(seed.episode.revision_id);
    episode.revision_generation += 1;
    episode.source_watermark = seed.snapshot.frontier + 11;
    episode.pending_semantic_delta = Some(PendingSemanticInterval {
        after_watermark: episode.semantic_watermark,
        through_watermark: episode.source_watermark,
    });
    episode.pending_delta_stats.selected_token_count = 1024;
    for (phase, payloads) in [
        (
            "evidence",
            vec![
                JournalPayload::SourceReceiptRecorded(Box::new(receipt.clone())),
                JournalPayload::SourceObservationRecorded(Box::new(source_observation)),
                JournalPayload::SourceIngestWatermark(SourceIngestWatermark {
                    source_instance_id: receipt.source_instance_id,
                    source_revision: receipt.source_revision,
                    source_sequence: receipt.source_sequence,
                    confirmed_prefix_digest: None,
                    earlier_prefix: None,
                }),
                JournalPayload::DirtyTarget(DirtyTarget {
                    target_kind: DirtyTargetKind::EvidenceSurface,
                    target_id: observation.to_string(),
                    algorithm_revision: "s26-v1".into(),
                    source_watermark: 1,
                }),
                JournalPayload::DirtyTarget(DirtyTarget {
                    target_kind: DirtyTargetKind::PhysicalNormalization,
                    target_id: observation.to_string(),
                    algorithm_revision: "s26-v1".into(),
                    source_watermark: 1,
                }),
                JournalPayload::EvidenceSurfaceRecorded(Box::new(surface)),
            ],
        ),
        (
            "normalization",
            vec![
                JournalPayload::HostOccurrenceNormalized(Box::new(occurrence)),
                JournalPayload::OperationDerived(Box::new(operation)),
                JournalPayload::NormalizationWatermark(evertrace_store::NormalizationWatermark {
                    source_observation_id: observation,
                    resolver_version: 1,
                }),
            ],
        ),
        (
            "binding",
            vec![JournalPayload::WorkBindingRecorded(Box::new(binding))],
        ),
        (
            "episode",
            vec![JournalPayload::WorkEpisodeRecorded(Box::new(
                episode.clone(),
            ))],
        ),
    ] {
        seed.writer
            .commit(&command(3, payloads), 3)
            .await
            .unwrap_or_else(|error| panic!("{phase}: {error:?}"));
    }
    drop(seed.snapshot);
    let runtime = scheduler_runtime(temp.path());
    evertrace_capture::DeviceKeyStore::new(runtime.device_key_dir.clone())
        .load_or_create()
        .unwrap();
    evertrace_capture::CaptureRuntime::open(runtime.clone()).unwrap();
    let adapter = temp.path().join("host");
    let dated = adapter.join("sessions/2026/09/11");
    std::fs::create_dir_all(&dated).unwrap();
    std::fs::create_dir_all(&seed.repository.current_path).unwrap();
    std::fs::set_permissions(&adapter, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(
        adapter.join("config.toml"),
        format!(
            "[projects.{}]\ntrust_level = 'trusted'\n",
            serde_json::to_string(&seed.repository.current_path).unwrap()
        ),
    )
    .unwrap();
    let session = "019d0000-0000-7000-8000-000000000026";
    let transcript = dated.join(format!("rollout-2026-09-11T00-00-00-{session}.jsonl"));
    std::fs::write(&transcript, format!("{}\n", serde_json::json!({"timestamp":"2026-09-11T00:00:00Z","type":"session_meta","payload":{"id":session,"session_id":session,"cwd":seed.repository.current_path}}))).unwrap();
    let report = Arc::new(RwLock::new(Some(
        evertrace_engine::repository::observe_session_catalog_report(
            transcript.to_str(),
            session,
            "episode-inflight",
            None,
        )
        .unwrap(),
    )));
    let mut output = application();
    output.progress_delta.push(SemanticStructuredDelta {
        label: "progress".into(),
        value: text.into(),
        direct_refs: vec![observation.to_string()],
    });
    let (stub, release) =
        ProviderStub::once_paused(200, response(serde_json::to_value(output).unwrap())).await;
    let (writer, actor) = evertrace_engine::spawn_writer(seed.writer, 16).unwrap();
    let scheduler = evertrace_engine::BackgroundScheduler::new(
        writer.clone(),
        evertrace_engine::session_import::SessionCatalogService::new(writer.clone(), CONFIG),
        evertrace_engine::SessionImportWorker::new(
            writer.clone(),
            runtime.clone(),
            Arc::clone(&report),
        )
        .unwrap(),
        report,
        runtime,
        SynthesisPlanner::new(config(&stub.base_url)),
        evertrace_domain::config::DreamingConfig::default(),
    );
    {
        let running = scheduler.run_once();
        tokio::pin!(running);
        tokio::select! {
            _ = stub.wait_received() => {},
            result = &mut running => panic!("Episode did not reach provider: {result:?}"),
            _ = tokio::time::sleep(std::time::Duration::from_secs(10)) => panic!("Episode provider wait timed out"),
        }
        let prior_revision = episode.revision_id;
        episode.revision_id = RevisionId::new_v7();
        episode.predecessor_revision_id = Some(prior_revision);
        episode.revision_generation += 1;
        writer
            .commit(
                command(
                    4,
                    vec![JournalPayload::WorkEpisodeRecorded(Box::new(
                        episode.clone(),
                    ))],
                ),
                4,
            )
            .await
            .unwrap();
        release.send(()).unwrap();
        running.await.unwrap();
        let request = stub.finish().await;
        assert!(String::from_utf8_lossy(&request).contains(&prior_revision.to_string()));
        let current = writer.project().await.unwrap();
        assert!(
            !current
                .data_rows()
                .any(|row| row.object_kind.as_deref() == Some("semantic_digest"))
        );
        assert!(
            evertrace_store::RuntimeSchedulerView::from_snapshot(&current)
                .unwrap()
                .jobs
                .iter()
                .any(|job| job.target_revision == prior_revision.to_string()
                    && job.terminal.as_ref().is_some_and(|terminal| terminal.reason
                        == evertrace_store::JobTerminalReason::StaleGeneration))
        );
    }
    drop(scheduler);
    writer.shutdown().await.unwrap();
    actor.await.unwrap().unwrap();
}

#[tokio::test]
async fn procedure_scope_ir_and_evidence_are_fixed_by_the_engine() {
    let temp = TempDir::new().unwrap();
    let mut seed = seed_store(&temp.path().join("store")).await;
    let checkpoint = evertrace_domain::work::WorkCheckpoint::derive(
        &seed.episode,
        &[],
        None,
        evertrace_domain::work::CheckpointReason::Manual,
    )
    .unwrap();
    let save = evertrace_engine::work::episode::save_checkpoint(
        evertrace_engine::work::WorkCommandContext {
            command_id: CommandId::new_v7(),
            occurred_at_us: 2,
            effective_config_hash: CONFIG,
            algorithm_revision: "s26-mapped-checkpoint",
        },
        &seed.episode,
        checkpoint,
        None,
    )
    .unwrap()
    .unwrap();
    seed.writer.commit(&save, 2).await.unwrap();
    seed.snapshot = seed.writer.project().await.unwrap();
    seed.episode = seed
        .snapshot
        .data_rows()
        .filter_map(|row| {
            match serde_json::from_str::<JournalPayload>(row.payload_json.as_deref()?).ok()? {
                JournalPayload::WorkEpisodeRecorded(value) => Some(*value),
                _ => None,
            }
        })
        .max_by_key(|episode| episode.revision_generation)
        .unwrap();
    let direct_refs = seed.direct_refs();
    let mut provider_application = procedure_application();
    let ProviderSemanticCandidate::ProcedureCandidate { content, .. } =
        &mut provider_application.candidates[0]
    else {
        unreachable!()
    };
    let phase = |value: &str| ConstraintExpr::Eq {
        field: ConstraintField::Phase,
        value: evertrace_domain::semantic::ConstraintValue::Text(value.into()),
    };
    content.stage_alignment = Some(evertrace_domain::procedure::ProcedureStageAlignment {
        main: vec![evertrace_domain::procedure::ProcedureStepAlignment {
            entry: phase("implement"),
            progress: phase("implement"),
            completed: ConstraintExpr::Eq {
                field: ConstraintField::VerifierState,
                value: evertrace_domain::semantic::ConstraintValue::Text("passed".into()),
            },
        }],
        branches: vec![],
    });
    provider_application
        .progress_delta
        .push(SemanticStructuredDelta {
            label: "progress".into(),
            value: "derive a bounded procedure".into(),
            direct_refs: direct_refs.clone(),
        });
    let stub = ProviderStub::once(
        200,
        response(serde_json::to_value(provider_application).unwrap()),
    )
    .await;
    let runtime = scheduler_runtime(temp.path());
    runtime.validate().unwrap();
    let key = evertrace_capture::DeviceKeyStore::new(runtime.device_key_dir.clone())
        .load_or_create()
        .unwrap();
    let bindings = evertrace_engine::McpBindingAuthority::new(key);
    let (handle, actor) = evertrace_engine::spawn_writer(seed.writer, 8).unwrap();
    let inventory = evertrace_engine::jobs::InventoryWorker::new(
        handle.clone(),
        runtime.clone(),
        bindings.clone(),
    );
    let planner = SynthesisPlanner::new(config(&stub.base_url)).with_inventory(Some(inventory));
    let resolution = planner
        .execute(SynthesisRequest {
            current: &current_facts(&seed.snapshot),
            target: evertrace_engine::jobs::SynthesisTarget::Episode(seed.episode.revision_id),
            trigger: SemanticDigestTrigger::StrategyPivot,
            direct_delta: vec![ProtectedDeltaItem {
                kind: ProtectedDeltaKind::Decision,
                value: "derive a bounded procedure".into(),
                direct_refs: direct_refs.clone(),
            }],
            selected_direct_refs: direct_refs.clone(),
            command_id: CommandId::new_v7(),
            occurred_at_us: 3,
            algorithm_revision: "s26-v1".into(),
            effective_config_hash: CONFIG,
        })
        .await
        .unwrap();
    let request = stub.finish().await;
    let boundary = request
        .windows(4)
        .position(|bytes| bytes == b"\r\n\r\n")
        .unwrap()
        + 4;
    let request: serde_json::Value = serde_json::from_slice(&request[boundary..]).unwrap();
    let input: serde_json::Value =
        serde_json::from_str(request["messages"][1]["content"].as_str().unwrap()).unwrap();
    assert_eq!(input["stage_trace"]["frames"].as_array().unwrap().len(), 1);
    assert_eq!(input["to_watermark"], seed.episode.source_watermark);
    assert_eq!(input["direct_delta"].as_array().unwrap().len(), 1);
    let SynthesisResolution::Success {
        digest,
        command: procedure_command,
        ..
    } = resolution
    else {
        panic!("the procedure candidate must produce an atomic success")
    };
    let [SemanticCandidate::ProcedureProposal { payload, .. }] =
        digest.application.candidates.as_slice()
    else {
        panic!("one procedure proposal is required")
    };
    let draft = payload.draft().unwrap();
    let coverage = evertrace_engine::procedure::resolve_procedure_coverage(
        &handle,
        &bindings,
        &runtime,
        &seed.snapshot,
        draft,
        &direct_refs,
    )
    .await
    .unwrap();
    assert!(coverage.summary().inventory_refs.is_empty());
    assert!(coverage.summary().omissions.contains(
        &evertrace_domain::inventory::CapabilityCoverageOmission::NaturalExecutionUnobserved
    ));
    assert!(
        coverage
            .summary()
            .omissions
            .contains(&evertrace_domain::inventory::CapabilityCoverageOmission::InventoryMissing)
    );
    assert!(procedure_command.events().iter().any(|event| matches!(&event.payload,
        JournalPayload::RevisionProposalRecorded(proposal) if proposal.eligibility == ProposalEligibility::ManualRequired && proposal.status == ProposalStatus::Pending)));
    handle.shutdown().await.unwrap();
    actor.await.unwrap().unwrap();
    seed.writer = JournalWriter::open(&temp.path().join("store"))
        .await
        .unwrap();
    assert_eq!(
        draft.scope,
        evertrace_domain::procedure::ProcedureScope::Worktree {
            repository_id: seed.repository.repository_id,
            worktree_id: seed.worktree.worktree_instance_id,
        }
    );
    assert_eq!(draft.condition_ir_version, 1);
    assert_eq!(draft.stage_alignment.as_ref().unwrap().main.len(), 1);
    assert_eq!(draft.evidence_refs, direct_refs);
    assert!(draft.support_revision_refs.is_empty());
    let mut forged_payloads = procedure_command
        .events()
        .iter()
        .map(|event| event.payload.clone())
        .collect::<Vec<_>>();
    let support_revision = RevisionId::new_v7();
    mutate_procedure_command_drafts(&mut forged_payloads, |draft| {
        draft.evidence_refs = vec![seed.direct_refs()[0].clone()];
        draft.support_revision_refs = vec![support_revision];
    });
    let forged = command(3, forged_payloads);
    assert!(
        seed.writer
            .commit_if_frontier(&forged, 3, seed.snapshot.frontier)
            .await
            .is_err()
    );
    assert_eq!(
        seed.writer.project().await.unwrap().frontier,
        seed.snapshot.frontier
    );
    seed.writer
        .commit_if_frontier(&procedure_command, 3, seed.snapshot.frontier)
        .await
        .unwrap();
    drop(seed.snapshot);
    assert_eq!(
        SemanticCurrentView::from_snapshot(&seed.writer.project().await.unwrap())
            .unwrap()
            .proposals
            .len(),
        1
    );
}

#[tokio::test]
async fn deep_dream_revises_procedure_honors_budget_revocation_and_recovers() {
    use evertrace_domain::{
        config::{DreamingConfig, DurationValue},
        ids::RequestId,
        semantic::ProcedureProposalPayload,
    };
    use evertrace_engine::jobs::deep_dream;
    use evertrace_protocol::response::DeepDreamTriggerStatus;
    use evertrace_store::{JobStatus, JobTerminalReason, RuntimeSchedulerView};
    use std::{fs, os::unix::fs::PermissionsExt, sync::Arc};
    use tokio::sync::RwLock;

    let temp = TempDir::new().unwrap();
    let store_path = temp.path().join("store");
    let mut writer = JournalWriter::open(&store_path).await.unwrap();
    let (repository, worktree, task, _stream) = task_and_stream(&store_path);
    let (receipt, observation) = source(
        "dd-proc-cohort",
        "Deep dream procedure evidence cohort",
        task.task_id,
        repository.repository_id,
        worktree.worktree_instance_id,
    );
    let surface_payload = |receipt: &SourceReceipt, observation: &SourceObservation, text: &str| {
        JournalPayload::EvidenceSurfaceRecorded(Box::new(
            evertrace_domain::evidence::EvidenceSurface {
                source_observation_revision_ref: observation.source_observation_id,
                source_role: observation.source_role,
                content_trust: observation.content_trust,
                instruction_authority: evertrace_domain::evidence::InstructionAuthority::None,
                task_id: receipt.task_id,
                repository_instance_id: receipt.repository_instance_id,
                worktree_instance_id: receipt.worktree_instance_id,
                event_time_us: 1,
                recorded_at_us: 1,
                source_sequence: receipt.source_sequence,
                capture_completeness: receipt.capture_completeness,
                canonicalization_version: 1,
                span_hash: evertrace_domain::evidence::hex(
                    &evertrace_domain::evidence::evidence_span_hash(
                        observation.source_observation_id,
                        1,
                        text,
                    )
                    .unwrap(),
                ),
                projection_generation: 1,
                protected_text: text.into(),
            },
        ))
    };
    writer
        .commit(
            &command(
                1,
                vec![
                    JournalPayload::RepositoryInstanceRecorded(Box::new(repository.clone())),
                    JournalPayload::WorktreeInstanceRecorded(Box::new(worktree.clone())),
                    JournalPayload::TaskRecorded(Box::new(task.clone())),
                    JournalPayload::SourceReceiptRecorded(Box::new(receipt.clone())),
                    JournalPayload::SourceObservationRecorded(Box::new(observation.clone())),
                    JournalPayload::SourceIngestWatermark(SourceIngestWatermark {
                        source_instance_id: receipt.source_instance_id.clone(),
                        source_revision: receipt.source_revision.clone(),
                        source_sequence: 1,
                        confirmed_prefix_digest: None,
                        earlier_prefix: None,
                    }),
                    JournalPayload::DirtyTarget(DirtyTarget {
                        target_kind: DirtyTargetKind::EvidenceSurface,
                        target_id: observation.source_observation_id.to_string(),
                        algorithm_revision: "s26-v1".into(),
                        source_watermark: 1,
                    }),
                    JournalPayload::DirtyTarget(DirtyTarget {
                        target_kind: DirtyTargetKind::PhysicalNormalization,
                        target_id: observation.source_observation_id.to_string(),
                        algorithm_revision: "s26-v1".into(),
                        source_watermark: 1,
                    }),
                    surface_payload(
                        &receipt,
                        &observation,
                        "Deep dream procedure evidence cohort",
                    ),
                ],
            ),
            1,
        )
        .await
        .unwrap();

    let base_content = match procedure_application().candidates.remove(0) {
        ProviderSemanticCandidate::ProcedureCandidate { content, .. } => *content,
        _ => unreachable!(),
    };
    let obs_ref = observation.source_observation_id.to_string();
    let original_draft = ProcedureDraft {
        scope: evertrace_domain::procedure::ProcedureScope::Worktree {
            repository_id: repository.repository_id,
            worktree_id: worktree.worktree_instance_id,
        },
        title: base_content.title.clone(),
        summary: base_content.summary.clone(),
        kind: base_content.procedure_kind,
        when: base_content.when.clone(),
        condition_ir_version: 1,
        applicability_expr: base_content.applicability_expr.clone(),
        avoid_expr: base_content.avoid_expr.clone(),
        completion_expr: base_content.completion_expr.clone(),
        stage_alignment: None,
        actions: base_content.actions.clone(),
        done: base_content.done.clone(),
        pitfalls: base_content.pitfalls.clone(),
        evidence_refs: vec![obs_ref.clone()],
        support_revision_refs: Vec::new(),
    };
    original_draft.validate().unwrap();
    let view = SemanticCurrentView::from_snapshot(&writer.project().await.unwrap()).unwrap();
    let ProposalResolution::Revision {
        value: original,
        command: submit_cmd,
    } = RevisionProposalService
        .submit(
            &view,
            proposal_context(2),
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Procedure,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Procedure(Box::new(ProcedureProposalPayload::Create {
                    draft: original_draft.clone(),
                })),
                evidence_refs: vec![obs_ref.clone()],
                source_cohort_refs: vec![obs_ref.clone()],
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
        )
        .unwrap()
    else {
        panic!("expected pending procedure proposal")
    };
    writer.commit(&submit_cmd, 2).await.unwrap();
    let original = *original;

    let adapter = temp.path().join("adapter");
    let dated = adapter.join("sessions/2026/09/11");
    fs::create_dir_all(&dated).unwrap();
    fs::create_dir_all(&repository.current_path).unwrap();
    fs::set_permissions(&adapter, fs::Permissions::from_mode(0o700)).unwrap();
    let write_trust = |level: &str| {
        fs::write(
            adapter.join("config.toml"),
            format!(
                "[projects.{}]\ntrust_level = '{level}'\n",
                serde_json::to_string(&repository.current_path).unwrap()
            ),
        )
        .unwrap();
    };
    write_trust("trusted");
    let session = "019d0000-0000-7000-8000-000000000026";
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
                    "cwd": repository.current_path
                }
            })
        ),
    )
    .unwrap();
    let report = Arc::new(RwLock::new(Some(
        evertrace_engine::repository::observe_session_catalog_report(
            transcript.to_str(),
            session,
            "deep-dream-lifecycle",
            None,
        )
        .unwrap(),
    )));
    let runtime = scheduler_runtime(temp.path());
    evertrace_capture::CaptureRuntime::open(runtime.clone()).unwrap();
    let (handle, actor) = evertrace_engine::spawn_writer(writer, 16).unwrap();
    let dreaming = DreamingConfig {
        deep_enabled: true,
        deep_interval: DurationValue::from_seconds(60).unwrap(),
        deep_min_delta: 1,
        ..DreamingConfig::default()
    };
    let make_scheduler = |llm| {
        evertrace_engine::BackgroundScheduler::new(
            handle.clone(),
            evertrace_engine::session_import::SessionCatalogService::new(handle.clone(), CONFIG),
            evertrace_engine::jobs::SessionImportWorker::new(
                handle.clone(),
                runtime.clone(),
                Arc::clone(&report),
            )
            .unwrap(),
            Arc::clone(&report),
            runtime.clone(),
            SynthesisPlanner::new(llm),
            dreaming.clone(),
        )
    };

    // 1. Disabled LLM neither plans deep_dream_v1 nor calls the provider.
    let mut revised = base_content.clone();
    revised.stage_alignment = None;
    revised.when.signals.push("journal rollback check".into());
    revised
        .actions
        .stages
        .push("Verify previous journal survives failed restore.".into());
    revised
        .done
        .verify
        .push("confirm journal integrity after rollback".into());
    revised
        .pitfalls
        .push("A failed restoration must retain the old journal.".into());
    let refine_body = response(serde_json::json!({
        "decisions": [{
            "action": "refine",
            "proposal_id": original.proposal_id.to_string(),
            "refined_procedure": revised
        }]
    }));
    let (stub, release) = ProviderStub::once_paused(200, refine_body).await;
    let mut disabled = config(&stub.base_url);
    disabled.enabled = false;
    let disabled_scheduler = make_scheduler(disabled);
    disabled_scheduler.run_once().await.unwrap();
    assert_eq!(
        RuntimeSchedulerView::from_snapshot(&handle.project().await.unwrap())
            .unwrap()
            .jobs
            .iter()
            .filter(|job| job.kind == deep_dream::KIND)
            .count(),
        0
    );
    let (_wakeup, wakeup) = tokio::sync::watch::channel(0);
    let (shutdown, stopping) = tokio::sync::watch::channel(false);
    let mut disabled_run = tokio::spawn(disabled_scheduler.run(wakeup, stopping));
    tokio::select! {
        result = &mut disabled_run => panic!("disabled scheduler exited: {result:?}"),
        _ = stub.wait_received() => panic!("disabled scheduler called the provider"),
        _ = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
    }
    shutdown.send(true).unwrap();
    disabled_run.await.unwrap().unwrap();

    // 2. Enabled deep_dream_v1 revises Procedure steps while preserving scope & support_revision_refs,
    //    and recovers cleanly when run_once() is dropped immediately after the writer commit.
    let scheduler = make_scheduler(config(&stub.base_url));
    let mut activity = handle.subscribe_background_frontier();
    {
        let running = scheduler.run_once();
        tokio::pin!(running);
        tokio::select! {
            _ = stub.wait_received() => {},
            result = &mut running => panic!("deep dream finished before provider gate: {result:?}"),
        }
        release.send(()).unwrap();
        let mut committed = false;
        for _ in 0..128 {
            let mut polled = false;
            let result = std::future::poll_fn(|cx| {
                if polled {
                    return std::task::Poll::Ready(std::task::Poll::Pending);
                }
                polled = true;
                running.as_mut().poll(cx).map(std::task::Poll::Ready)
            })
            .await;
            assert!(
                result.is_pending(),
                "scheduler ended before the deep dream commit: {result:?}"
            );
            if !activity.has_changed().unwrap() {
                continue;
            }
            activity.borrow_and_update();
            if SemanticCurrentView::from_snapshot(&handle.project().await.unwrap())
                .unwrap()
                .proposals
                .get(&original.proposal_id)
                .is_some_and(|value| {
                    value.parent_proposal_revision_id == Some(original.proposal_revision_id)
                })
            {
                committed = true;
                break;
            }
        }
        assert!(committed);
    }
    let _ = stub.finish().await;
    let snapshot = handle.project().await.unwrap();
    let after = SemanticCurrentView::from_snapshot(&snapshot).unwrap();
    drop(snapshot);
    assert_eq!(after.proposals.len(), 1);
    let reviewed = after.proposals.get(&original.proposal_id).unwrap();
    assert_eq!(
        reviewed.parent_proposal_revision_id,
        Some(original.proposal_revision_id)
    );
    assert_eq!(reviewed.eligibility, ProposalEligibility::ManualRequired);
    assert_eq!(reviewed.status, ProposalStatus::Pending);
    assert_eq!(reviewed.review_reason.as_deref(), Some(deep_dream::KIND));
    assert_ne!(reviewed.fingerprint, original.fingerprint);
    assert_eq!(
        after.proposal_revisions.get(&original.proposal_revision_id),
        Some(&original)
    );
    let ProposalPayload::Procedure(reviewed_payload) = &reviewed.payload else {
        unreachable!()
    };
    let reviewed_draft = reviewed_payload.draft().unwrap();
    assert_eq!(reviewed_draft.scope, original_draft.scope);
    assert_eq!(
        reviewed_draft.support_revision_refs,
        original_draft.support_revision_refs
    );
    assert!(
        reviewed_draft
            .when
            .signals
            .iter()
            .any(|s| s.contains("journal rollback"))
    );
    assert!(
        reviewed_draft
            .actions
            .stages
            .iter()
            .any(|s| s.contains("previous journal"))
    );
    assert!(
        reviewed_draft
            .done
            .verify
            .iter()
            .any(|s| s.contains("journal integrity"))
    );
    assert!(
        reviewed_draft
            .pitfalls
            .iter()
            .any(|s| s.contains("retain the old journal"))
    );

    // 3. Watermark anti-thrashing: re-running with no delta creates 0 additional deep_dream_v1 jobs.
    scheduler.run_once().await.unwrap();
    assert_eq!(
        RuntimeSchedulerView::from_snapshot(&handle.project().await.unwrap())
            .unwrap()
            .jobs
            .iter()
            .filter(|job| job.kind == deep_dream::KIND)
            .count(),
        1
    );
    drop(scheduler);

    // 4. Daily call budget exhaustion keeps the queued deep_dream_v1 job with backoff_until_us.
    let rep_guard = report.read().await.clone();
    let mut limited = config("http://127.0.0.1:9/v1");
    limited.daily_call_budget = 1;
    let limited_planner = SynthesisPlanner::new(limited.clone());
    let current = current_facts(&handle.project().await.unwrap());
    let (budget_jobs, budget_status, _) = deep_dream::plan_manual_jobs(
        &handle,
        &current,
        rep_guard.as_ref(),
        CONFIG,
        &limited_planner,
        &dreaming,
        Some(repository.repository_id),
        RequestId::new_v7(),
    )
    .await
    .unwrap();
    assert_eq!(budget_status, DeepDreamTriggerStatus::Queued);
    assert_eq!(budget_jobs.len(), 1);
    let budget_job_id = budget_jobs[0].job_id;
    handle
        .commit(
            command(
                4,
                budget_jobs
                    .into_iter()
                    .map(JournalPayload::JobState)
                    .collect(),
            ),
            4,
        )
        .await
        .unwrap();
    let scheduler = make_scheduler(limited);
    scheduler.run_once().await.unwrap();
    let jobs = RuntimeSchedulerView::from_snapshot(&handle.project().await.unwrap())
        .unwrap()
        .jobs;
    let waiting = jobs.iter().find(|job| job.job_id == budget_job_id).unwrap();
    assert_eq!(waiting.state, JobStatus::Queued);
    assert_eq!(waiting.attempt, 1);
    assert!(waiting.lease_until_us.is_none());
    assert!(waiting.terminal.is_none());
    assert!(waiting.backoff_until_us.is_some());
    let waiting_frontier = handle.project().await.unwrap().frontier;
    scheduler.run_once().await.unwrap();
    assert_eq!(handle.project().await.unwrap().frontier, waiting_frontier);
    drop(scheduler);

    // 5. Trust revocation during an in-flight deep_dream_v1 call fails as StaleGeneration.
    let repo2_dir = temp.path().join("repo2");
    fs::create_dir_all(&repo2_dir).unwrap();
    let (repo2, wt2, task2, _) = task_and_stream(&repo2_dir);
    fs::create_dir_all(&repo2.current_path).unwrap();
    let write_both_trust = |level2: &str| {
        fs::write(
            adapter.join("config.toml"),
            format!(
                "[projects.{}]\ntrust_level = 'trusted'\n[projects.{}]\ntrust_level = '{level2}'\n",
                serde_json::to_string(&repository.current_path).unwrap(),
                serde_json::to_string(&repo2.current_path).unwrap()
            ),
        )
        .unwrap();
    };
    write_both_trust("trusted");
    let (extra_receipt, extra_obs) = source(
        "dd-revocation",
        "Revocation check evidence",
        task2.task_id,
        repo2.repository_id,
        wt2.worktree_instance_id,
    );
    let extra_ref = extra_obs.source_observation_id.to_string();
    handle
        .commit(
            command(
                5,
                vec![
                    JournalPayload::RepositoryInstanceRecorded(Box::new(repo2.clone())),
                    JournalPayload::WorktreeInstanceRecorded(Box::new(wt2.clone())),
                    JournalPayload::TaskRecorded(Box::new(task2.clone())),
                    JournalPayload::SourceReceiptRecorded(Box::new(extra_receipt.clone())),
                    JournalPayload::SourceObservationRecorded(Box::new(extra_obs.clone())),
                    JournalPayload::SourceIngestWatermark(SourceIngestWatermark {
                        source_instance_id: extra_receipt.source_instance_id.clone(),
                        source_revision: extra_receipt.source_revision.clone(),
                        source_sequence: 1,
                        confirmed_prefix_digest: None,
                        earlier_prefix: None,
                    }),
                    JournalPayload::DirtyTarget(DirtyTarget {
                        target_kind: DirtyTargetKind::EvidenceSurface,
                        target_id: extra_ref.clone(),
                        algorithm_revision: "s26-v1".into(),
                        source_watermark: 1,
                    }),
                    JournalPayload::DirtyTarget(DirtyTarget {
                        target_kind: DirtyTargetKind::PhysicalNormalization,
                        target_id: extra_ref.clone(),
                        algorithm_revision: "s26-v1".into(),
                        source_watermark: 1,
                    }),
                    surface_payload(&extra_receipt, &extra_obs, "Revocation check evidence"),
                ],
            ),
            5,
        )
        .await
        .unwrap();
    let mut second_draft = original_draft.clone();
    second_draft.scope = evertrace_domain::procedure::ProcedureScope::Worktree {
        repository_id: repo2.repository_id,
        worktree_id: wt2.worktree_instance_id,
    };
    second_draft.title = "Verify rollback guardrails".into();
    second_draft.evidence_refs = vec![extra_ref.clone()];
    let view_before_second =
        SemanticCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    let ProposalResolution::Revision {
        command: second_submit,
        ..
    } = RevisionProposalService
        .submit(
            &view_before_second,
            proposal_context(6),
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Procedure,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Procedure(Box::new(ProcedureProposalPayload::Create {
                    draft: second_draft,
                })),
                evidence_refs: vec![extra_ref.clone()],
                source_cohort_refs: vec![extra_ref],
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
        )
        .unwrap()
    else {
        panic!("expected second proposal")
    };
    handle.commit(second_submit, 6).await.unwrap();
    let proposals_before_revoke =
        SemanticCurrentView::from_snapshot(&handle.project().await.unwrap())
            .unwrap()
            .proposals;
    let (stub, release) =
        ProviderStub::once_paused(200, response(serde_json::json!({"decisions": []}))).await;
    let scheduler = make_scheduler(config(&stub.base_url));
    let running = tokio::spawn(async move { scheduler.run_once().await });
    tokio::time::timeout(std::time::Duration::from_secs(10), stub.wait_received())
        .await
        .unwrap();
    write_both_trust("untrusted");
    release.send(()).unwrap();
    running.await.unwrap().unwrap();
    let _ = stub.finish().await;
    let snapshot = handle.project().await.unwrap();
    assert_eq!(
        SemanticCurrentView::from_snapshot(&snapshot)
            .unwrap()
            .proposals,
        proposals_before_revoke
    );
    assert!(
        RuntimeSchedulerView::from_snapshot(&snapshot)
            .unwrap()
            .jobs
            .iter()
            .any(|job| job.kind == deep_dream::KIND
                && job
                    .terminal
                    .as_ref()
                    .is_some_and(|terminal| terminal.reason == JobTerminalReason::StaleGeneration))
    );

    // 6. Reopen restart idempotency preserves proposals and deep_dream_v1 job states.
    handle.shutdown().await.unwrap();
    actor.await.unwrap().unwrap();
    let writer = JournalWriter::open(&store_path).await.unwrap();
    assert_eq!(
        SemanticCurrentView::from_snapshot(&writer.project().await.unwrap())
            .unwrap()
            .proposals,
        proposals_before_revoke
    );
    let before_restart = RuntimeSchedulerView::from_snapshot(&writer.project().await.unwrap())
        .unwrap()
        .jobs;
    let (reopened, reopened_actor) = evertrace_engine::spawn_writer(writer, 16).unwrap();
    let scheduler = evertrace_engine::BackgroundScheduler::new(
        reopened.clone(),
        evertrace_engine::session_import::SessionCatalogService::new(reopened.clone(), CONFIG),
        evertrace_engine::jobs::SessionImportWorker::new(
            reopened.clone(),
            runtime.clone(),
            Arc::clone(&report),
        )
        .unwrap(),
        report,
        runtime,
        SynthesisPlanner::new(config("http://127.0.0.1:9/v1")),
        dreaming,
    );
    scheduler.run_once().await.unwrap();
    let restarted = reopened.project().await.unwrap();
    assert_eq!(
        SemanticCurrentView::from_snapshot(&restarted)
            .unwrap()
            .proposals,
        proposals_before_revoke
    );
    assert_eq!(
        RuntimeSchedulerView::from_snapshot(&restarted)
            .unwrap()
            .jobs
            .iter()
            .filter(|job| job.kind == deep_dream::KIND)
            .cloned()
            .collect::<Vec<_>>(),
        before_restart
            .into_iter()
            .filter(|job| job.kind == deep_dream::KIND)
            .collect::<Vec<_>>()
    );
    drop(scheduler);
    reopened.shutdown().await.unwrap();
    reopened_actor.await.unwrap().unwrap();
}

#[tokio::test]
async fn scenario_patch_scope_is_filled_from_the_current_episode() {
    let temp = TempDir::new().unwrap();
    let mut seed = seed_store(&temp.path().join("store")).await;
    let scenario = current_scenario(&seed);
    seed.writer
        .commit_if_frontier(
            &command(
                2,
                vec![JournalPayload::ScenarioRecorded(Box::new(scenario.clone()))],
            ),
            2,
            seed.snapshot.frontier,
        )
        .await
        .unwrap();
    let snapshot = seed.writer.project().await.unwrap();
    let direct_refs = seed.direct_refs();
    let mut provider_application = scenario_application(scenario.revision_id);
    provider_application
        .progress_delta
        .push(SemanticStructuredDelta {
            label: "progress".into(),
            value: "validate the current scenario target".into(),
            direct_refs: direct_refs.clone(),
        });
    let stub = ProviderStub::once(
        200,
        response(serde_json::to_value(provider_application).unwrap()),
    )
    .await;
    let planner = SynthesisPlanner::new(config(&stub.base_url));
    let resolution = planner
        .execute(SynthesisRequest {
            current: &current_facts(&snapshot),
            target: evertrace_engine::jobs::SynthesisTarget::Episode(seed.episode.revision_id),
            trigger: SemanticDigestTrigger::StrategyPivot,
            direct_delta: vec![ProtectedDeltaItem {
                kind: ProtectedDeltaKind::Progress,
                value: "validate the current scenario target".into(),
                direct_refs: direct_refs.clone(),
            }],
            selected_direct_refs: direct_refs,
            command_id: CommandId::new_v7(),
            occurred_at_us: 3,
            algorithm_revision: "s26-v1".into(),
            effective_config_hash: CONFIG,
        })
        .await
        .unwrap();
    let _ = stub.finish().await;
    let SynthesisResolution::Success {
        digest, command, ..
    } = resolution
    else {
        panic!("the current scenario patch must pass the deterministic validator")
    };
    let [
        SemanticCandidate::ScenarioPatch {
            scenario_revision_id,
            task_id,
            repository_id,
            worktree_id,
            ..
        },
    ] = digest.application.candidates.as_slice()
    else {
        panic!("one scenario patch is required")
    };
    assert_eq!(*scenario_revision_id, scenario.revision_id);
    assert_eq!(*task_id, seed.task.task_id);
    assert_eq!(*repository_id, Some(seed.repository.repository_id));
    assert_eq!(*worktree_id, Some(seed.worktree.worktree_instance_id));
    seed.writer
        .commit_if_frontier(&command, 3, snapshot.frontier)
        .await
        .unwrap();
}

#[tokio::test]
async fn separable_candidate_failure_and_rejection_preserve_reopenable_summary() {
    for rejected in [false, true] {
        let temp = TempDir::new().unwrap();
        let root = temp.path().join("store");
        let mut seed = seed_store(&root).await;
        let refs = seed.direct_refs();
        if rejected {
            let service = RevisionProposalService;
            let ProposalResolution::Revision { value, command } = service
                .submit(
                    &SemanticCurrentView::from_snapshot(&seed.snapshot).unwrap(),
                    proposal_context(2),
                    SubmitProposalRequest {
                        target_kind: ProposalTargetKind::Atom,
                        target_id: None,
                        base_revision_id: None,
                        operation: ProposalOperation::Create,
                        payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
                            draft: atom_draft(
                                &seed,
                                "optional seed",
                                AtomScope::Task {
                                    task_id: seed.task.task_id,
                                },
                                3,
                            ),
                        })),
                        evidence_refs: refs.clone(),
                        source_cohort_refs: refs.clone(),
                        eligibility: ProposalEligibility::ManualRequired,
                        created_by: ProposalCreatedBy::Agent,
                    },
                )
                .unwrap()
            else {
                panic!("seed proposal")
            };
            seed.writer.commit(&command, 2).await.unwrap();
            let snapshot = seed.writer.project().await.unwrap();
            let ProposalResolution::Revision { command, .. } = service
                .revise_status(
                    &SemanticCurrentView::from_snapshot(&snapshot).unwrap(),
                    proposal_context(2),
                    value.proposal_id,
                    ProposalStatus::Rejected,
                    vec![],
                    Some("duplicate guidance".into()),
                )
                .unwrap()
            else {
                panic!("reject seed")
            };
            seed.writer.commit(&command, 2).await.unwrap();
        }
        let snapshot = seed.writer.project().await.unwrap();
        let mut output = atom_application("optional seed");
        output.progress_delta.push(SemanticStructuredDelta {
            label: "progress".into(),
            value: "surviving checkpoint".into(),
            direct_refs: refs.clone(),
        });
        if !rejected {
            let ProviderSemanticCandidate::AtomCandidate {
                base_revision_id, ..
            } = &mut output.candidates[0]
            else {
                unreachable!()
            };
            *base_revision_id = Some(RevisionId::new_v7());
        }
        let stub = ProviderStub::once(200, response(serde_json::to_value(output).unwrap())).await;
        let planner = SynthesisPlanner::new(config(&stub.base_url));
        let current = current_facts(&snapshot);
        let request = SynthesisRequest {
            current: &current,
            target: evertrace_engine::jobs::SynthesisTarget::Episode(seed.episode.revision_id),
            trigger: SemanticDigestTrigger::AdoptedDecision,
            direct_delta: vec![ProtectedDeltaItem {
                kind: ProtectedDeltaKind::Decision,
                value: "surviving checkpoint".into(),
                direct_refs: refs.clone(),
            }],
            selected_direct_refs: refs,
            command_id: CommandId::new_v7(),
            occurred_at_us: 3,
            algorithm_revision: "s26-v1".into(),
            effective_config_hash: CONFIG,
        };
        let SynthesisResolution::Success {
            digest, command, ..
        } = planner
            .execute(SynthesisRequest {
                current: request.current,
                target: evertrace_engine::jobs::SynthesisTarget::Episode(seed.episode.revision_id),
                trigger: request.trigger,
                direct_delta: request.direct_delta.clone(),
                selected_direct_refs: request.selected_direct_refs.clone(),
                command_id: request.command_id,
                occurred_at_us: request.occurred_at_us,
                algorithm_revision: request.algorithm_revision.clone(),
                effective_config_hash: CONFIG,
            })
            .await
            .unwrap()
        else {
            panic!("summary must survive")
        };
        stub.finish().await;
        assert!(digest.application.candidates.is_empty());
        assert!(
            !command
                .events()
                .iter()
                .any(|event| matches!(event.payload, JournalPayload::RevisionProposalRecorded(_)))
        );
        seed.writer.commit(&command, 3).await.unwrap();
        assert!(seed.writer.commit(&command, 4).await.unwrap().replayed);
        seed.writer.full_projection().await.unwrap();
        drop(seed.writer);
        let writer = JournalWriter::open(&root).await.unwrap();
        let reopened = writer.project().await.unwrap();
        assert!(
            planner
                .durable_jobs(
                    &current_facts(&reopened),
                    CONFIG,
                    &Default::default(),
                    1,
                    std::time::Duration::from_secs(60)
                )
                .unwrap()
                .is_empty()
        );
        let search = SearchIndex::open(&root).await.unwrap();
        assert!(
            search
                .fts("surviving")
                .await
                .unwrap()
                .iter()
                .any(|row| row.candidate_id.as_deref()
                    == Some(&digest.semantic_digest_id.to_string()))
        );
    }
}

#[tokio::test]
async fn existing_exact_proposal_skips_a_new_revision_but_commits_digest_run_and_episode() {
    let temp = TempDir::new().unwrap();
    let mut seed = seed_store(&temp.path().join("store")).await;
    let direct_refs = seed.direct_refs();
    let request = SubmitProposalRequest {
        target_kind: ProposalTargetKind::Atom,
        target_id: None,
        base_revision_id: None,
        operation: ProposalOperation::Create,
        payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
            draft: atom_draft(
                &seed,
                "existing exact atom",
                AtomScope::Task {
                    task_id: seed.task.task_id,
                },
                3,
            ),
        })),
        evidence_refs: vec![seed.receipt.source_receipt_id.to_string()],
        source_cohort_refs: direct_refs.clone(),
        eligibility: ProposalEligibility::ManualRequired,
        created_by: ProposalCreatedBy::Agent,
    };
    let service = RevisionProposalService;
    let ProposalResolution::Revision {
        command: proposal_command,
        ..
    } = service
        .submit(
            &SemanticCurrentView::from_snapshot(&seed.snapshot).unwrap(),
            proposal_context(2),
            request.clone(),
        )
        .unwrap()
    else {
        panic!("the exact proposal seed must be persisted")
    };
    seed.writer
        .commit_if_frontier(&proposal_command, 2, seed.snapshot.frontier)
        .await
        .unwrap();
    let before = seed.writer.project().await.unwrap();
    let before_view = SemanticCurrentView::from_snapshot(&before).unwrap();
    assert_eq!(before_view.proposals.len(), 1);

    let mut provider_application = atom_application("existing exact atom");
    provider_application
        .progress_delta
        .push(SemanticStructuredDelta {
            label: "progress".into(),
            value: "reuse the exact pending proposal".into(),
            direct_refs: direct_refs.clone(),
        });
    let stub = ProviderStub::once(
        200,
        response(serde_json::to_value(provider_application).unwrap()),
    )
    .await;
    let planner = SynthesisPlanner::new(config(&stub.base_url));
    let resolution = planner
        .execute(SynthesisRequest {
            current: &current_facts(&before),
            target: evertrace_engine::jobs::SynthesisTarget::Episode(seed.episode.revision_id),
            trigger: SemanticDigestTrigger::AdoptedDecision,
            direct_delta: vec![ProtectedDeltaItem {
                kind: ProtectedDeltaKind::Decision,
                value: "reuse the exact pending proposal".into(),
                direct_refs: direct_refs.clone(),
            }],
            selected_direct_refs: direct_refs,
            command_id: CommandId::new_v7(),
            occurred_at_us: 3,
            algorithm_revision: "s26-v1".into(),
            effective_config_hash: CONFIG,
        })
        .await
        .unwrap();
    let _ = stub.finish().await;
    let SynthesisResolution::Success {
        digest,
        run,
        command: success_command,
        ..
    } = resolution
    else {
        panic!("the digest must reuse the existing proposal semantic payload")
    };
    assert!(
        success_command
            .events()
            .iter()
            .all(|event| !matches!(&event.payload, JournalPayload::RevisionProposalRecorded(_)))
    );
    let journal_len = seed.writer.journal_rows().await.unwrap().len();
    let mut mismatched_payloads = success_command
        .events()
        .iter()
        .map(|event| event.payload.clone())
        .collect::<Vec<_>>();
    for payload in &mut mismatched_payloads {
        let JournalPayload::SemanticDigestRecorded(digest) = payload else {
            continue;
        };
        let [SemanticCandidate::AtomProposal { payload, .. }] =
            digest.application.candidates.as_mut_slice()
        else {
            unreachable!()
        };
        let AtomProposalPayload::Create { draft } = payload.as_mut() else {
            unreachable!()
        };
        draft.value.text = "mismatched exact proposal".into();
    }
    assert!(
        seed.writer
            .commit_if_frontier(&command(3, mismatched_payloads), 3, before.frontier)
            .await
            .is_err()
    );
    assert_eq!(seed.writer.journal_rows().await.unwrap().len(), journal_len);

    let ProposalResolution::Revision {
        command: duplicate_root,
        ..
    } = service
        .submit(
            &SemanticCurrentView::default(),
            proposal_context(3),
            request,
        )
        .unwrap()
    else {
        panic!("a stale empty view constructs the conflicting exact root")
    };
    let duplicate_proposal = duplicate_root
        .events()
        .iter()
        .find_map(|event| match &event.payload {
            JournalPayload::RevisionProposalRecorded(proposal) => {
                Some(JournalPayload::RevisionProposalRecorded(proposal.clone()))
            }
            _ => None,
        })
        .unwrap();
    let mut duplicate_payloads = success_command
        .events()
        .iter()
        .map(|event| event.payload.clone())
        .collect::<Vec<_>>();
    duplicate_payloads.push(duplicate_proposal);
    assert!(
        seed.writer
            .commit_if_frontier(&command(3, duplicate_payloads), 3, before.frontier)
            .await
            .is_err()
    );
    assert_eq!(seed.writer.journal_rows().await.unwrap().len(), journal_len);

    seed.writer
        .commit_if_frontier(&success_command, 3, before.frontier)
        .await
        .unwrap();
    let after = seed.writer.project().await.unwrap();
    assert_eq!(
        SemanticCurrentView::from_snapshot(&after)
            .unwrap()
            .proposals,
        before_view.proposals
    );
    assert!(after.data_rows().any(|row| {
        row.object_kind.as_deref() == Some("semantic_digest")
            && row.object_id.as_deref() == Some(&digest.semantic_digest_id.to_string())
    }));
    assert!(after.data_rows().any(|row| {
        row.object_kind.as_deref() == Some("semantic_derivation_run")
            && row.object_id.as_deref() == Some(&run.derivation_run_id.to_string())
    }));
}

#[tokio::test]
async fn accepted_repository_atom_builds_reopen_safe_wiki_lineage_and_deprecation_removes_it() {
    let temp = TempDir::new().unwrap();
    let store_root = temp.path().join("store");
    let mut seed = seed_closed_store(&store_root).await;
    let direct_refs = seed.direct_refs();
    let mut derived = application();
    derived.progress_delta.push(SemanticStructuredDelta {
        label: "progress".into(),
        value: "compile a repository fact from direct evidence".into(),
        direct_refs: direct_refs.clone(),
    });
    let stub = ProviderStub::once(200, response(serde_json::to_value(derived).unwrap())).await;
    let planner = SynthesisPlanner::new(config(&stub.base_url));
    let resolution = planner
        .execute(SynthesisRequest {
            current: &current_facts(&seed.snapshot),
            target: evertrace_engine::jobs::SynthesisTarget::Episode(seed.episode.revision_id),
            trigger: SemanticDigestTrigger::EpisodeFinalization,
            direct_delta: vec![ProtectedDeltaItem {
                kind: ProtectedDeltaKind::Progress,
                value: "compile a repository fact from direct evidence".into(),
                direct_refs: direct_refs.clone(),
            }],
            selected_direct_refs: direct_refs.clone(),
            command_id: CommandId::new_v7(),
            occurred_at_us: 3,
            algorithm_revision: "s26-v1".into(),
            effective_config_hash: CONFIG,
        })
        .await
        .unwrap();
    let _ = stub.finish().await;
    let SynthesisResolution::Success {
        digest,
        episode: semantic_episode,
        command: synthesis_command,
        ..
    } = resolution
    else {
        panic!("the lineage seed digest must succeed")
    };
    seed.writer
        .commit_if_frontier(&synthesis_command, 3, seed.snapshot.frontier)
        .await
        .unwrap();

    let service = RevisionProposalService;
    let closed_snapshot = seed.writer.project().await.unwrap();
    let ProposalResolution::Revision {
        value: repository_proposal,
        command: repository_submit,
    } = service
        .submit(
            &SemanticCurrentView::from_snapshot(&closed_snapshot).unwrap(),
            proposal_context(5),
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Atom,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
                    draft: atom_draft(
                        &seed,
                        "writer lineage body",
                        AtomScope::Repository {
                            repository_instance_id: seed.repository.repository_id,
                        },
                        5,
                    ),
                })),
                evidence_refs: vec![digest.semantic_digest_id.to_string()],
                source_cohort_refs: direct_refs.clone(),
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
        )
        .unwrap()
    else {
        panic!("the repository proposal must persist")
    };
    seed.writer
        .commit_if_frontier(&repository_submit, 5, closed_snapshot.frontier)
        .await
        .unwrap();
    let submitted = seed.writer.project().await.unwrap();
    let acceptance_intent =
        WebAcceptanceIntent::for_review(&repository_proposal, submitted.frontier, None).unwrap();
    let (acceptance_receipt, acceptance_observation) = web_acceptance_source(
        &repository_proposal,
        &acceptance_intent,
        seed.task.task_id,
        seed.repository.repository_id,
        seed.worktree.worktree_instance_id,
    );
    let accepted = service
        .accept(
            &SemanticCurrentView::from_snapshot(&submitted).unwrap(),
            proposal_context(7),
            repository_proposal.proposal_id,
            AtomAcceptanceContext::Web {
                observation: Box::new(acceptance_observation.clone()),
                receipt: Box::new(acceptance_receipt.clone()),
                authorized_scope_ceiling: AtomScope::Repository {
                    repository_instance_id: seed.repository.repository_id,
                },
                intent: acceptance_intent,
            },
        )
        .unwrap();
    let mut accept_events = vec![
        JournalPayload::SourceReceiptRecorded(Box::new(acceptance_receipt.clone())),
        JournalPayload::SourceObservationRecorded(Box::new(acceptance_observation.clone())),
        JournalPayload::SourceIngestWatermark(SourceIngestWatermark {
            source_instance_id: acceptance_receipt.source_instance_id,
            source_revision: acceptance_receipt.source_revision,
            source_sequence: acceptance_receipt.source_sequence,
            confirmed_prefix_digest: None,
            earlier_prefix: None,
        }),
        JournalPayload::DirtyTarget(DirtyTarget {
            target_kind: DirtyTargetKind::EvidenceSurface,
            target_id: acceptance_observation.source_observation_id.to_string(),
            algorithm_revision: "s26-semantic-v1".into(),
            source_watermark: acceptance_receipt.source_sequence,
        }),
        JournalPayload::DirtyTarget(DirtyTarget {
            target_kind: DirtyTargetKind::PhysicalNormalization,
            target_id: acceptance_observation.source_observation_id.to_string(),
            algorithm_revision: "s26-semantic-v1".into(),
            source_watermark: acceptance_receipt.source_sequence,
        }),
    ]
    .into_iter()
    .map(|payload| JournalEventDraft::runtime(7, CONFIG, "s26-test-v1", payload))
    .collect::<Vec<_>>();
    accept_events.extend(accepted.command.events().iter().cloned());
    let atomic_accept = JournalCommand::new(accepted.command.command_id(), accept_events).unwrap();
    seed.writer
        .commit_if_frontier(&atomic_accept, 7, submitted.frontier)
        .await
        .unwrap();

    let accepted_atom = (*accepted.atom).clone();
    let accepted_snapshot = seed.writer.project().await.unwrap();
    assert_eq!(
        accepted_snapshot,
        seed.writer.full_projection().await.unwrap()
    );
    let wiki = accepted_snapshot
        .data_rows()
        .find(|row| row.object_kind.as_deref() == Some("wiki_projection"))
        .and_then(|row| row.payload_json.as_deref())
        .and_then(|json| serde_json::from_str::<WikiProjection>(json).ok())
        .expect("the reviewed repository atom must compile one Wiki page");
    assert_eq!(wiki.source_atom_ids, vec![accepted_atom.atom_id]);
    assert_eq!(
        wiki.source_episode_ids,
        vec![semantic_episode.as_ref().unwrap().episode_id]
    );
    let page_id = wiki.page_id.to_string();
    let search = SearchIndex::open(&store_root).await.unwrap();
    assert!(
        search
            .fts("writer lineage body")
            .await
            .unwrap()
            .iter()
            .any(|row| {
                row.candidate_id.as_deref() == Some(page_id.as_str())
                    && row.object_kind.as_deref() == Some("wiki_projection")
            })
    );

    let mut missing_atom = accepted_snapshot.clone();
    missing_atom.rows.retain(|row| {
        row.current_revision_id.as_deref() != Some(&accepted_atom.revision_id.to_string())
    });
    assert!(derive_l0002_projections(&missing_atom).is_err());
    let mut mismatched_hash = accepted_snapshot.clone();
    let atom_row = mismatched_hash
        .rows
        .iter_mut()
        .find(|row| {
            row.object_kind.as_deref() == Some("atom_revision")
                && row.current_revision_id.as_deref()
                    == Some(&accepted_atom.revision_id.to_string())
        })
        .unwrap();
    let mut atom_payload: JournalPayload =
        serde_json::from_str(atom_row.payload_json.as_deref().unwrap()).unwrap();
    let JournalPayload::AtomRecorded(atom) = &mut atom_payload else {
        unreachable!()
    };
    atom.value.text = "tampered source content".into();
    atom_row.payload_json = Some(serde_json::to_string(&atom_payload).unwrap().into());
    assert!(derive_l0002_projections(&mismatched_hash).is_err());

    let task_id = seed.task.task_id;
    let repository_id = seed.repository.repository_id;
    let worktree_id = seed.worktree.worktree_instance_id;
    drop(seed.writer);
    let mut writer = JournalWriter::open(&store_root).await.unwrap();
    assert_eq!(writer.project().await.unwrap(), accepted_snapshot);

    let reopened = writer.project().await.unwrap();
    let ProposalResolution::Revision {
        value: deprecate_proposal,
        command: deprecate_submit,
    } = service
        .submit(
            &SemanticCurrentView::from_snapshot(&reopened).unwrap(),
            proposal_context(8),
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Atom,
                target_id: Some(ProposalTargetId::Atom(accepted_atom.atom_id)),
                base_revision_id: Some(accepted_atom.revision_id),
                operation: ProposalOperation::Deprecate,
                payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Deprecate {
                    reason: "the reviewed fact is no longer current".into(),
                })),
                evidence_refs: vec![direct_refs[0].clone()],
                source_cohort_refs: direct_refs,
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
        )
        .unwrap()
    else {
        panic!("deprecation must be a reviewed successor proposal")
    };
    writer
        .commit_if_frontier(&deprecate_submit, 8, reopened.frontier)
        .await
        .unwrap();
    let deprecate_submitted = writer.project().await.unwrap();
    let deprecate_intent = WebAcceptanceIntent::for_atom_deprecation(
        &deprecate_proposal,
        deprecate_submitted.frontier,
        AtomScope::Repository {
            repository_instance_id: repository_id,
        },
    )
    .unwrap();
    let (deprecate_receipt, deprecate_observation) = web_acceptance_source(
        &deprecate_proposal,
        &deprecate_intent,
        task_id,
        repository_id,
        worktree_id,
    );
    let deprecated = service
        .accept(
            &SemanticCurrentView::from_snapshot(&deprecate_submitted).unwrap(),
            proposal_context(10),
            deprecate_proposal.proposal_id,
            AtomAcceptanceContext::Web {
                observation: Box::new(deprecate_observation.clone()),
                receipt: Box::new(deprecate_receipt.clone()),
                authorized_scope_ceiling: AtomScope::Repository {
                    repository_instance_id: repository_id,
                },
                intent: deprecate_intent,
            },
        )
        .unwrap();
    let mut deprecate_events = vec![
        JournalPayload::SourceReceiptRecorded(Box::new(deprecate_receipt.clone())),
        JournalPayload::SourceObservationRecorded(Box::new(deprecate_observation.clone())),
        JournalPayload::SourceIngestWatermark(SourceIngestWatermark {
            source_instance_id: deprecate_receipt.source_instance_id,
            source_revision: deprecate_receipt.source_revision,
            source_sequence: deprecate_receipt.source_sequence,
            confirmed_prefix_digest: None,
            earlier_prefix: None,
        }),
        JournalPayload::DirtyTarget(DirtyTarget {
            target_kind: DirtyTargetKind::EvidenceSurface,
            target_id: deprecate_observation.source_observation_id.to_string(),
            algorithm_revision: "s26-semantic-v1".into(),
            source_watermark: deprecate_receipt.source_sequence,
        }),
        JournalPayload::DirtyTarget(DirtyTarget {
            target_kind: DirtyTargetKind::PhysicalNormalization,
            target_id: deprecate_observation.source_observation_id.to_string(),
            algorithm_revision: "s26-semantic-v1".into(),
            source_watermark: deprecate_receipt.source_sequence,
        }),
    ]
    .into_iter()
    .map(|payload| JournalEventDraft::runtime(10, CONFIG, "s26-test-v1", payload))
    .collect::<Vec<_>>();
    for event in deprecated.command.events() {
        let mut event = event.clone();
        if matches!(event.payload, JournalPayload::AtomRecorded(_)) {
            event.algorithm_revision =
                evertrace_store::projections::WEB_ATOM_SUCCESSOR_SUPPORT_REVISION.into();
        }
        deprecate_events.push(event);
    }
    let atomic_deprecate =
        JournalCommand::new(deprecated.command.command_id(), deprecate_events).unwrap();
    writer
        .commit_if_frontier(&atomic_deprecate, 10, deprecate_submitted.frontier)
        .await
        .unwrap();
    assert_eq!(
        deprecated.atom.lifecycle_status,
        evertrace_domain::semantic::AtomLifecycleStatus::Deprecated
    );
    let deprecated_snapshot = writer.project().await.unwrap();
    assert_eq!(deprecated_snapshot, writer.full_projection().await.unwrap());
    assert!(
        !deprecated_snapshot
            .data_rows()
            .any(|row| row.object_kind.as_deref() == Some("wiki_projection"))
    );
    let search = SearchIndex::open(&store_root).await.unwrap();
    assert!(
        search
            .fts("writer lineage body")
            .await
            .unwrap()
            .iter()
            .all(|row| row.candidate_id.as_deref() != Some(page_id.as_str()))
    );
    assert!(
        writer
            .relation_rows()
            .await
            .unwrap()
            .into_iter()
            .all(|row| { row.source_id.as_deref() != Some(page_id.as_str()) })
    );
    drop(writer);
    let reopened = JournalWriter::open(&store_root).await.unwrap();
    assert_eq!(reopened.project().await.unwrap(), deprecated_snapshot);
}
