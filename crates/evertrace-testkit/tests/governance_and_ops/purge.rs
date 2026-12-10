use std::path::Path;

use evertrace_capture::{DeviceKeyStore, RuntimeSnapshot};
use evertrace_domain::{
    config::{GlobalPromotionConfig, PromotionLevel},
    evidence::{
        CaptureCompleteness, ContentTrust, CorrelationAdmission, CorrelationStrength,
        EvidenceByteRange, EvidenceSourceKind, EvidenceSurface, HostCorrelationEvidence,
        HostOccurrence, IdentityStrength, InstructionAuthority, NormalizationState,
        ObservationRole, PairingState, SourceArchiveMode, SourceInstanceId, SourceObservation,
        SourceReceipt, SourceRecordIdentity, SourceRevision, SourceRevisionMode, SourceRole,
        evidence_span_hash, host_occurrence_id_for_nonexact, payload_fingerprint,
        source_observation_id, source_receipt_id,
    },
    ids::{
        AtomId, CommandId, CoreMembershipId, ProcedureId, RepositoryId, RequestId,
        RevisionProposalId,
    },
    procedure::{
        ProcedureActions, ProcedureDone, ProcedureDraft, ProcedureKind, ProcedureScope,
        ProcedureWhen,
    },
    purge::{ObjectDeletionGuards, ObjectDeletionPhase, ObjectDeletionTarget},
    repository::{FilesystemIdentity, GitObjectFormat, PathObservation, RepositoryInstance},
    semantic::{
        AcceptedProposalTarget, ApplicabilityExpr, AtomDraft, AtomKind, AtomProposalPayload,
        AtomProvenance, AtomScope, AtomValue, ConstraintExpr, ConstraintField, ConstraintValue,
        CoreMembershipProposalPayload, CoreScopeIdentity, EpistemicStatus,
        ProcedureProposalPayload, ProposalCreatedBy, ProposalEligibility, ProposalOperation,
        ProposalPayload, ProposalTargetKind, SemanticQualifier, ValidityInterval,
        WebAcceptanceIntent,
    },
};
use evertrace_engine::{
    HumanActionOutcome, HumanGovernanceService, McpActionService, McpBindingAuthority,
    McpServiceAction, McpServiceRequest, McpServiceStatus, open_writer,
    semantic::{
        DeletionAwareProposalResolution, ProposalCommandContext, ProposalResolution,
        RevisionProposalService, SubmitProposalRequest,
    },
    spawn_writer,
};
use evertrace_store::{
    DefaultRetrievalSuppressionGeneration, JournalCommand, JournalEventDraft, JournalPayload,
    NormalSearchCandidateRequest, NormalizationWatermark, ObjectDeletionCandidateAdmissionView,
    ObjectDeletionCurrentView, ProjectionSnapshot, SemanticCurrentView, SourceIngestWatermark,
    default_retrieval_suppression_ref_hash, object_deletion_preview,
};
use tempfile::TempDir;

const CONFIG: [u8; 32] = [32; 32];

fn proposal_visible(snapshot: &ProjectionSnapshot, proposal_id: RevisionProposalId) -> bool {
    snapshot.data_rows().any(|row| {
        row.payload_json
            .as_deref()
            .and_then(|json| serde_json::from_str::<JournalPayload>(json).ok())
            .is_some_and(|payload| {
                matches!(
                    payload,
                    JournalPayload::RevisionProposalRecorded(value)
                        if value.proposal_id == proposal_id
                )
            })
    })
}

fn expected_source_guard(
    target: ObjectDeletionTarget,
    semantic_kind: &str,
    scope_identity: &str,
    source_cohort_refs: &[String],
) -> String {
    ObjectDeletionGuards::derive(
        target,
        semantic_kind,
        &["candidate-payload".into()],
        scope_identity,
        source_cohort_refs,
    )
    .unwrap()
    .source_derivation_guard_hash
}

fn runtime_snapshot(root: &Path) -> RuntimeSnapshot {
    evertrace_testkit::harness::runtime_snapshot(root, CONFIG)
}

fn source(
    label: &str,
    repository_id: RepositoryId,
) -> (SourceReceipt, SourceObservation, EvidenceSurface) {
    let instance = SourceInstanceId::parse(format!("source-{label}")).unwrap();
    let revision = SourceRevision::parse("revision-1").unwrap();
    let stable_record = if label == "rewritten" {
        "exclusive"
    } else {
        label
    };
    let record = SourceRecordIdentity::parse(format!("record-{stable_record}")).unwrap();
    let observation_id = source_observation_id(&instance, &revision, &record).unwrap();
    let receipt_id = source_receipt_id(&instance, &revision, &record).unwrap();
    let text = "reviewed evidence";
    let fingerprint =
        evertrace_domain::evidence::hex(&payload_fingerprint(1, text.as_bytes(), None).unwrap());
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
        task_id: None,
        repository_instance_id: Some(repository_id),
        worktree_instance_id: None,
        source_byte_range: None,
        spool_byte_range: EvidenceByteRange { start: 1, end: 2 },
        source_revision_mode: SourceRevisionMode::Append,
        previous_source_revision: None,
        close_watermark: Some(1),
        observation_role: ObservationRole::Message,
        unsupported_record_classification: None,
        capture_completeness: CaptureCompleteness::Complete,
        archive_mode: SourceArchiveMode::Exact,
        cas_ref: fingerprint.clone(),
        protected_length: text.len() as u64,
        original_length: text.len() as u64,
        protected_secret_digest: None,
        redaction_spans: Vec::new(),
        adapter_revision: 1,
        adapter_manifest_ref: "adapter-s32".into(),
        eligible_event_manifest_ref: "eligible-s32".into(),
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
        payload_fingerprint: fingerprint,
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
            adapter_manifest_ref: "adapter-s32".into(),
            adapter_revision: 1,
            strong_gate_receipt_ref: None,
            admission: CorrelationAdmission::Unavailable,
            partial_correlation_ref: None,
            possible_duplicate_group_id: None,
        },
        scope_effect_claims: Vec::new(),
    };
    let surface = EvidenceSurface {
        source_observation_revision_ref: observation_id,
        source_role: SourceRole::User,
        content_trust: ContentTrust::UserStatement,
        instruction_authority: InstructionAuthority::None,
        task_id: None,
        repository_instance_id: Some(repository_id),
        worktree_instance_id: None,
        event_time_us: 1,
        recorded_at_us: 1,
        source_sequence: 1,
        capture_completeness: CaptureCompleteness::Complete,
        canonicalization_version: 1,
        span_hash: evertrace_domain::evidence::hex(
            &evidence_span_hash(observation_id, 1, text).unwrap(),
        ),
        projection_generation: 1,
        protected_text: text.into(),
    };
    receipt.validate().unwrap();
    observation.validate().unwrap();
    surface.validate().unwrap();
    (receipt, observation, surface)
}

fn context(at: i64) -> ProposalCommandContext {
    ProposalCommandContext {
        command_id: CommandId::new_v7(),
        occurred_at_us: at,
        effective_config_hash: CONFIG,
        algorithm_revision: "s32-test-v1".into(),
    }
}

fn atom_draft(
    receipt: &SourceReceipt,
    observation: &SourceObservation,
    repository_id: RepositoryId,
) -> AtomDraft {
    AtomDraft {
        kind: AtomKind::Constraint,
        epistemic_status: EpistemicStatus::NotApplicable,
        value: AtomValue {
            text: "retain an independently reviewed constraint".into(),
            subject: "constraint".into(),
            predicate: "retain".into(),
            object: Some("reviewed".into()),
            qualifiers: vec![SemanticQualifier {
                name: "scope".into(),
                value: "global".into(),
            }],
            critical_revision_refs: Vec::new(),
        },
        scope: AtomScope::Repository {
            repository_instance_id: repository_id,
        },
        applicability_expr: ApplicabilityExpr::Always,
        future_cue_lifecycle_exprs: None,
        validity_interval: ValidityInterval {
            valid_from_us: 1,
            valid_until_us: None,
        },
        provenance: vec![AtomProvenance::AgentClaimed],
        source_observation_refs: vec![observation.source_observation_id],
        evidence_refs: vec![receipt.source_receipt_id.to_string()],
        supersedes_revision_refs: Vec::new(),
        supports_revision_refs: Vec::new(),
        contradicts_revision_refs: Vec::new(),
    }
}

fn procedure_draft(
    evidence: String,
    repository_id: RepositoryId,
    support_revision_refs: Vec<evertrace_domain::revision::RevisionId>,
) -> ProcedureDraft {
    ProcedureDraft {
        scope: ProcedureScope::Repository { repository_id },
        title: "Verify reviewed evidence".into(),
        summary: "Use the objective verifier before publishing".into(),
        kind: ProcedureKind::Diagnostic,
        when: ProcedureWhen {
            goals: vec!["release".into()],
            targets: vec!["artifact".into()],
            signals: vec!["verification requested".into()],
            stage: "verify".into(),
            requires: vec!["objective verifier".into()],
            excludes: vec!["already verified".into()],
        },
        condition_ir_version: 1,
        applicability_expr: ConstraintExpr::Eq {
            field: ConstraintField::Phase,
            value: ConstraintValue::Text("verify".into()),
        },
        avoid_expr: ConstraintExpr::Eq {
            field: ConstraintField::VerifierState,
            value: ConstraintValue::Text("passed".into()),
        },
        completion_expr: ConstraintExpr::Eq {
            field: ConstraintField::ArtifactKind,
            value: ConstraintValue::Text("release".into()),
        },
        stage_alignment: None,
        actions: ProcedureActions {
            stages: vec!["run the verifier".into()],
            branches: Vec::new(),
            avoid: vec!["do not publish early".into()],
        },
        done: ProcedureDone {
            success: vec!["verifier passes".into()],
            abort: vec!["stop on mismatch".into()],
            verify: vec!["record verifier result".into()],
        },
        pitfalls: vec!["stale artifacts".into()],
        evidence_refs: vec![evidence],
        support_revision_refs,
    }
}

fn submit(
    service: &RevisionProposalService,
    view: &SemanticCurrentView,
    at: i64,
    target_kind: ProposalTargetKind,
    payload: ProposalPayload,
    evidence: String,
) -> (
    Box<evertrace_domain::semantic::RevisionProposal>,
    JournalCommand,
) {
    let ProposalResolution::Revision { value, command } = service
        .submit(
            view,
            context(at),
            SubmitProposalRequest {
                target_kind,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload,
                evidence_refs: vec![evidence.clone()],
                source_cohort_refs: vec![evidence],
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
        )
        .unwrap()
    else {
        panic!("new proposal expected")
    };
    (value, command)
}

#[tokio::test]
async fn object_forget_closes_three_targets_and_replays_without_resurrection() {
    use std::{os::unix::fs::PermissionsExt, sync::Arc};
    let root = TempDir::new().unwrap();
    let runtime = runtime_snapshot(root.path());
    DeviceKeyStore::new(runtime.device_key_dir.clone())
        .load_or_create()
        .unwrap();
    drop(evertrace_capture::CaptureRuntime::open(runtime.clone()).unwrap());
    let store = root.path().join("store");
    let writer = open_writer(&store).await.unwrap();
    let (handle, task) = spawn_writer(writer, 8).unwrap();
    let repository_id = RepositoryId::new_v7();
    let repository_path = root.path().join("repo").display().to_string();
    std::fs::create_dir(&repository_path).unwrap();
    let adapter = root.path().join("adapter");
    let dated = adapter.join("sessions/2026/09/09");
    std::fs::create_dir_all(&dated).unwrap();
    std::fs::set_permissions(&adapter, std::fs::Permissions::from_mode(0o700)).unwrap();
    let session = "019d0000-0000-7000-8000-000000000032";
    let transcript = dated.join(format!("rollout-2026-09-09T00-00-00-{session}.jsonl"));
    std::fs::write(
        &transcript,
        format!(
            "{}\n",
            serde_json::json!({
                "ordinal":0,"timestamp":"2026-09-09T00:00:00Z","type":"session_meta",
                "payload":{"id":session,"session_id":session,"cwd":repository_path,
                "originator":"codex_cli_rs","model_provider":"test","git":null}
            })
        ),
    )
    .unwrap();
    std::fs::write(
        adapter.join("config.toml"),
        format!(
            "[projects.{}]\ntrust_level = \"trusted\"\n",
            serde_json::to_string(&repository_path).unwrap()
        ),
    )
    .unwrap();
    let report = Arc::new(tokio::sync::RwLock::new(Some(
        evertrace_engine::repository::observe_session_catalog_report(
            transcript.to_str(),
            session,
            "tool",
            None,
        )
        .unwrap(),
    )));
    let repository = RepositoryInstance {
        user_disabled: false,
        capability_state: None,
        repository_id,
        repository_revision: 1,
        predecessor_revision: None,
        current_path: repository_path.clone(),
        path_history: vec![PathObservation {
            path: repository_path.clone(),
            first_observed_at_us: 1,
            last_observed_at_us: 1,
            evidence_refs: vec!["path:s32".into()],
        }],
        git_common_dir_path: Some(format!("{repository_path}/.git")),
        common_dir_filesystem: Some(FilesystemIdentity {
            device: 32,
            inode: 1,
        }),
        object_format: Some(GitObjectFormat::Sha1),
        remote_fingerprints: Vec::new(),
        derived_from: None,
        identity_evidence_refs: vec!["repository:s32".into()],
        recorded_at_us: 1,
    };
    let (receipt, observation, surface) = source("shared", repository_id);
    let (host_shared_receipt, host_shared_observation, host_shared_surface) =
        source("host-shared", repository_id);
    let (exclusive_receipt, exclusive_observation, exclusive_surface) =
        source("exclusive", repository_id);
    let host_occurrence = HostOccurrence {
        host_occurrence_id: host_occurrence_id_for_nonexact(
            host_shared_observation.source_observation_id,
            CorrelationStrength::Unavailable,
        )
        .unwrap(),
        exact_key: None,
        host_instance_id: None,
        host_trace_lineage_id: None,
        host_lane_key: None,
        canonical_event_family: None,
        native_request_id: None,
        physical_execution_ordinal: None,
        correlation_strength: CorrelationStrength::Unavailable,
        source_observation_refs: vec![host_shared_observation.source_observation_id],
        field_provenance: Vec::new(),
        normalization_state: NormalizationState::SingleSource,
        pairing_state: PairingState::NotApplicable,
        possible_duplicate_group_id: None,
        correlation_resolver_version: 1,
        normalization_revision: 1,
        previous_normalization_revision: None,
    };
    host_occurrence.validate().unwrap();
    handle
        .commit(
            JournalCommand::new(
                CommandId::new_v7(),
                vec![
                    JournalPayload::SourceReceiptRecorded(Box::new(exclusive_receipt.clone())),
                    JournalPayload::SourceObservationRecorded(Box::new(
                        exclusive_observation.clone(),
                    )),
                    JournalPayload::EvidenceSurfaceRecorded(Box::new(exclusive_surface.clone())),
                    JournalPayload::SourceIngestWatermark(SourceIngestWatermark {
                        source_instance_id: exclusive_receipt.source_instance_id.clone(),
                        source_revision: exclusive_receipt.source_revision.clone(),
                        source_sequence: 1,
                        confirmed_prefix_digest: None,
                        earlier_prefix: None,
                    }),
                    JournalPayload::DirtyTarget(evertrace_store::DirtyTarget {
                        target_kind: evertrace_store::DirtyTargetKind::EvidenceSurface,
                        target_id: exclusive_observation.source_observation_id.to_string(),
                        algorithm_revision: "s32-test-v1".into(),
                        source_watermark: 1,
                    }),
                    JournalPayload::DirtyTarget(evertrace_store::DirtyTarget {
                        target_kind: evertrace_store::DirtyTargetKind::PhysicalNormalization,
                        target_id: exclusive_observation.source_observation_id.to_string(),
                        algorithm_revision: "s32-test-v1".into(),
                        source_watermark: 1,
                    }),
                ]
                .into_iter()
                .map(|payload| JournalEventDraft::runtime(1, CONFIG, "s32-test-v1", payload))
                .collect(),
            )
            .unwrap(),
            1,
        )
        .await
        .unwrap();
    handle
        .commit(
            JournalCommand::new(
                CommandId::new_v7(),
                vec![
                    JournalPayload::SourceReceiptRecorded(Box::new(host_shared_receipt.clone())),
                    JournalPayload::SourceObservationRecorded(Box::new(
                        host_shared_observation.clone(),
                    )),
                    JournalPayload::EvidenceSurfaceRecorded(Box::new(host_shared_surface.clone())),
                    JournalPayload::SourceIngestWatermark(SourceIngestWatermark {
                        source_instance_id: host_shared_receipt.source_instance_id.clone(),
                        source_revision: host_shared_receipt.source_revision.clone(),
                        source_sequence: 1,
                        confirmed_prefix_digest: None,
                        earlier_prefix: None,
                    }),
                    JournalPayload::DirtyTarget(evertrace_store::DirtyTarget {
                        target_kind: evertrace_store::DirtyTargetKind::EvidenceSurface,
                        target_id: host_shared_observation.source_observation_id.to_string(),
                        algorithm_revision: "s32-test-v1".into(),
                        source_watermark: 1,
                    }),
                    JournalPayload::HostOccurrenceNormalized(Box::new(host_occurrence.clone())),
                    JournalPayload::NormalizationWatermark(NormalizationWatermark {
                        source_observation_id: host_shared_observation.source_observation_id,
                        resolver_version: 1,
                    }),
                    JournalPayload::DirtyTarget(evertrace_store::DirtyTarget {
                        target_kind: evertrace_store::DirtyTargetKind::PhysicalNormalization,
                        target_id: host_shared_observation.source_observation_id.to_string(),
                        algorithm_revision: "s32-test-v1".into(),
                        source_watermark: 1,
                    }),
                ]
                .into_iter()
                .map(|payload| JournalEventDraft::runtime(1, CONFIG, "s32-test-v1", payload))
                .collect(),
            )
            .unwrap(),
            1,
        )
        .await
        .unwrap();
    handle
        .commit(
            JournalCommand::new(
                CommandId::new_v7(),
                vec![
                    JournalPayload::SourceReceiptRecorded(Box::new(receipt.clone())),
                    JournalPayload::SourceObservationRecorded(Box::new(observation.clone())),
                    JournalPayload::EvidenceSurfaceRecorded(Box::new(surface.clone())),
                    JournalPayload::SourceIngestWatermark(SourceIngestWatermark {
                        source_instance_id: receipt.source_instance_id.clone(),
                        source_revision: receipt.source_revision.clone(),
                        source_sequence: 1,
                        confirmed_prefix_digest: None,
                        earlier_prefix: None,
                    }),
                    JournalPayload::DirtyTarget(evertrace_store::DirtyTarget {
                        target_kind: evertrace_store::DirtyTargetKind::EvidenceSurface,
                        target_id: observation.source_observation_id.to_string(),
                        algorithm_revision: "s32-test-v1".into(),
                        source_watermark: 1,
                    }),
                    JournalPayload::RepositoryInstanceRecorded(Box::new(repository)),
                    JournalPayload::DirtyTarget(evertrace_store::DirtyTarget {
                        target_kind: evertrace_store::DirtyTargetKind::PhysicalNormalization,
                        target_id: observation.source_observation_id.to_string(),
                        algorithm_revision: "s32-test-v1".into(),
                        source_watermark: 1,
                    }),
                ]
                .into_iter()
                .map(|payload| JournalEventDraft::runtime(1, CONFIG, "s32-test-v1", payload))
                .collect(),
            )
            .unwrap(),
            1,
        )
        .await
        .unwrap();
    let proposals = RevisionProposalService;
    let empty_coverage = evertrace_domain::inventory::CapabilityCoverageSummary {
        inventory_refs: Vec::new(),
        present_assets: 0,
        unobserved_sources: 0,
        unknown_contracts: 0,
        equivalent_assets: Vec::new(),
        incremental_base_revision: None,
        omissions: Vec::new(),
        likely_redundant: false,
    };
    let service = HumanGovernanceService::with_acceptance(
        handle.clone(),
        CONFIG,
        runtime.clone(),
        GlobalPromotionConfig {
            atom: PromotionLevel::Manual,
            procedure: PromotionLevel::Manual,
            core_membership: PromotionLevel::Manual,
        },
    )
    .with_session_report(report.clone());
    let (atom_proposal, atom_submit) = submit(
        &proposals,
        &SemanticCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap(),
        2,
        ProposalTargetKind::Atom,
        ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
            draft: atom_draft(&receipt, &observation, repository_id),
        })),
        receipt.source_receipt_id.to_string(),
    );
    handle.commit(atom_submit, 2).await.unwrap();
    let atom_frontier = handle.project().await.unwrap().frontier;
    let atom_intent = WebAcceptanceIntent::for_review(&atom_proposal, atom_frontier, None).unwrap();
    assert!(matches!(
        service
            .acceptance()
            .accept_reviewed_web(
                &service,
                RequestId::new_v7(),
                atom_proposal.proposal_id,
                atom_proposal.proposal_revision_id,
                atom_intent,
            )
            .await
            .unwrap(),
        HumanActionOutcome::Applied { .. }
    ));
    let atom = SemanticCurrentView::from_snapshot(&handle.project().await.unwrap())
        .unwrap()
        .atoms
        .into_values()
        .find(|atom| atom.accepted_proposal_id == Some(atom_proposal.proposal_id))
        .unwrap();

    let mut target_draft = atom_draft(
        &host_shared_receipt,
        &host_shared_observation,
        repository_id,
    );
    target_draft.scope = AtomScope::Global;
    target_draft.source_observation_refs = vec![
        host_shared_observation.source_observation_id,
        exclusive_observation.source_observation_id,
    ];
    target_draft.source_observation_refs.sort();
    target_draft.evidence_refs = vec![
        host_shared_receipt.source_receipt_id.to_string(),
        exclusive_receipt.source_receipt_id.to_string(),
    ];
    target_draft.evidence_refs.sort();
    target_draft.supports_revision_refs = vec![atom.revision_id];
    let (target_proposal, target_submit) = submit(
        &proposals,
        &SemanticCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap(),
        3,
        ProposalTargetKind::Atom,
        ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
            draft: target_draft,
        })),
        exclusive_receipt.source_receipt_id.to_string(),
    );
    handle.commit(target_submit, 3).await.unwrap();
    let target_frontier = handle.project().await.unwrap().frontier;
    let target_intent =
        WebAcceptanceIntent::for_review(&target_proposal, target_frontier, None).unwrap();
    assert!(matches!(
        service
            .acceptance()
            .accept_reviewed_web(
                &service,
                RequestId::new_v7(),
                target_proposal.proposal_id,
                target_proposal.proposal_revision_id,
                target_intent,
            )
            .await
            .unwrap(),
        HumanActionOutcome::Applied { .. }
    ));
    let target_atom = SemanticCurrentView::from_snapshot(&handle.project().await.unwrap())
        .unwrap()
        .atoms
        .into_values()
        .find(|value| value.accepted_proposal_id == Some(target_proposal.proposal_id))
        .unwrap();
    let canonical_payload =
        evertrace_domain::evidence::hex(&target_atom.semantic_structure_hash().unwrap());
    let mut rebuilt = target_atom.clone();
    rebuilt.atom_id = evertrace_domain::ids::AtomId::new_v7();
    rebuilt.revision_id = evertrace_domain::revision::RevisionId::new_v7();
    rebuilt.parent_revision_id = Some(evertrace_domain::revision::RevisionId::new_v7());
    rebuilt.accepted_proposal_id = Some(evertrace_domain::ids::RevisionProposalId::new_v7());
    rebuilt.accepted_proposal_revision_id = Some(evertrace_domain::revision::RevisionId::new_v7());
    rebuilt.created_at_us += 1_000;
    let rebuilt_payload =
        evertrace_domain::evidence::hex(&rebuilt.semantic_structure_hash().unwrap());
    assert_eq!(canonical_payload, rebuilt_payload);
    let mut changed = rebuilt;
    changed.value.text.push_str(" changed");
    let changed_payload =
        evertrace_domain::evidence::hex(&changed.semantic_structure_hash().unwrap());
    let guard = |payload: String| {
        ObjectDeletionGuards::derive(
            ObjectDeletionTarget::Atom {
                atom_id: target_atom.atom_id,
            },
            "constraint",
            &[payload],
            "global",
            &["source-revision".into()],
        )
        .unwrap()
        .canonical_payload_hash
    };
    assert_eq!(guard(canonical_payload), guard(rebuilt_payload));
    assert_ne!(
        guard(changed_payload),
        guard(evertrace_domain::evidence::hex(
            &target_atom.semantic_structure_hash().unwrap()
        ))
    );

    let mut downstream_draft = atom_draft(&receipt, &observation, repository_id);
    downstream_draft.value.text = "downstream global constraint".into();
    downstream_draft.scope = AtomScope::Global;
    downstream_draft.supports_revision_refs = vec![target_atom.revision_id];
    let (downstream_proposal, downstream_submit) = submit(
        &proposals,
        &SemanticCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap(),
        4,
        ProposalTargetKind::Atom,
        ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
            draft: downstream_draft,
        })),
        receipt.source_receipt_id.to_string(),
    );
    handle.commit(downstream_submit, 4).await.unwrap();
    let downstream_frontier = handle.project().await.unwrap().frontier;
    let downstream_intent =
        WebAcceptanceIntent::for_review(&downstream_proposal, downstream_frontier, None).unwrap();
    assert!(matches!(
        service
            .acceptance()
            .accept_reviewed_web(
                &service,
                RequestId::new_v7(),
                downstream_proposal.proposal_id,
                downstream_proposal.proposal_revision_id,
                downstream_intent,
            )
            .await
            .unwrap(),
        HumanActionOutcome::Applied { .. }
    ));
    let downstream_atom = SemanticCurrentView::from_snapshot(&handle.project().await.unwrap())
        .unwrap()
        .atoms
        .into_values()
        .find(|value| value.accepted_proposal_id == Some(downstream_proposal.proposal_id))
        .unwrap();

    let (procedure_proposal, procedure_submit) = submit(
        &proposals,
        &SemanticCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap(),
        5,
        ProposalTargetKind::Procedure,
        ProposalPayload::Procedure(Box::new(ProcedureProposalPayload::Create {
            draft: procedure_draft(
                receipt.source_receipt_id.to_string(),
                repository_id,
                vec![target_atom.revision_id],
            ),
        })),
        receipt.source_receipt_id.to_string(),
    );
    handle.commit(procedure_submit, 5).await.unwrap();
    let procedure_frontier = handle.project().await.unwrap().frontier;
    let procedure_intent = WebAcceptanceIntent::for_review(
        &procedure_proposal,
        procedure_frontier,
        Some(&empty_coverage),
    )
    .unwrap();
    assert!(matches!(
        service
            .acceptance()
            .accept_reviewed_web(
                &service,
                RequestId::new_v7(),
                procedure_proposal.proposal_id,
                procedure_proposal.proposal_revision_id,
                procedure_intent,
            )
            .await
            .unwrap(),
        HumanActionOutcome::Applied { .. }
    ));
    let (procedure_id, procedure_revision_id) =
        match SemanticCurrentView::from_snapshot(&handle.project().await.unwrap())
            .unwrap()
            .proposals
            .get(&procedure_proposal.proposal_id)
            .and_then(|proposal| proposal.acceptance.as_ref())
            .map(|acceptance| &acceptance.accepted_target)
            .unwrap()
        {
            AcceptedProposalTarget::Procedure {
                procedure_id,
                procedure_revision_id,
                ..
            } => (*procedure_id, *procedure_revision_id),
            _ => panic!("procedure target expected"),
        };

    let (core_proposal, core_submit) = submit(
        &proposals,
        &SemanticCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap(),
        7,
        ProposalTargetKind::CoreMembership,
        ProposalPayload::CoreMembership(Box::new(CoreMembershipProposalPayload::Create {
            atom_revision_id: atom.revision_id,
            scope_identity: CoreScopeIdentity::Repository(repository_id),
        })),
        receipt.source_receipt_id.to_string(),
    );
    handle.commit(core_submit, 7).await.unwrap();
    let core_frontier = handle.project().await.unwrap().frontier;
    let core_intent = WebAcceptanceIntent::for_review(&core_proposal, core_frontier, None).unwrap();
    assert!(matches!(
        service
            .acceptance()
            .accept_reviewed_web(
                &service,
                RequestId::new_v7(),
                core_proposal.proposal_id,
                core_proposal.proposal_revision_id,
                core_intent,
            )
            .await
            .unwrap(),
        HumanActionOutcome::Applied { .. }
    ));
    let membership_id = CoreMembershipId::from_uuid(core_proposal.proposal_id.as_uuid()).unwrap();
    let core_target = ObjectDeletionTarget::CoreMembership {
        core_membership_id: membership_id,
    };
    let core_snapshot = handle.project().await.unwrap();
    let core_membership = core_snapshot
        .data_rows()
        .filter_map(|row| row.payload_json.as_deref())
        .filter_map(|json| serde_json::from_str::<JournalPayload>(json).ok())
        .find_map(|payload| match payload {
            JournalPayload::CoreMembershipRecorded(value)
                if value.core_membership_id == membership_id =>
            {
                Some(*value)
            }
            _ => None,
        })
        .unwrap();
    let core_preview = object_deletion_preview(&core_snapshot, core_target).unwrap();
    assert_eq!(
        core_preview.guards.source_derivation_guard_hash,
        expected_source_guard(
            core_target,
            "core_membership",
            &serde_json::to_string(&CoreScopeIdentity::Repository(repository_id)).unwrap(),
            &core_proposal.source_cohort_refs,
        )
    );
    let core_request = RequestId::new_v7();
    let core_result = service
        .forget_object(
            core_request,
            core_snapshot.frontier,
            core_target,
            core_preview.exact_revision_ids.clone(),
            core_preview.deletion_generation,
        )
        .await;
    let core_audit = match core_result.unwrap() {
        HumanActionOutcome::Applied {
            audit_event_ref, ..
        } => audit_event_ref,
        other => panic!("core forget must apply, got {other:?}"),
    };
    let after_core = handle.project().await.unwrap();
    assert!(!after_core.data_rows().any(|row| {
        row.object_kind.as_deref() == Some("core_membership")
            && row.object_id.as_deref() == Some(membership_id.to_string().as_str())
    }));
    assert!(!proposal_visible(&after_core, core_proposal.proposal_id));
    assert!(after_core.data_rows().any(|row| {
        row.object_kind.as_deref() == Some("atom_revision")
            && row.object_id.as_deref() == Some(atom.atom_id.to_string().as_str())
    }));
    let replay_frontier = after_core.frontier;
    match service
        .forget_object(
            core_request,
            core_snapshot.frontier,
            core_target,
            core_preview.exact_revision_ids.clone(),
            core_preview.deletion_generation,
        )
        .await
        .unwrap()
    {
        HumanActionOutcome::Applied {
            audit_event_ref, ..
        } => assert_eq!(audit_event_ref, core_audit),
        other => panic!("core forget retry must replay, got {other:?}"),
    }
    assert_eq!(handle.project().await.unwrap().frontier, replay_frontier);

    let atom_target = ObjectDeletionTarget::Atom {
        atom_id: target_atom.atom_id,
    };
    let before_pending = handle.project().await.unwrap();
    let current_atoms = SemanticCurrentView::from_snapshot(&before_pending)
        .unwrap()
        .atoms;
    assert_eq!(
        current_atoms
            .values()
            .filter(|atom| atom
                .source_observation_refs
                .contains(&host_shared_observation.source_observation_id))
            .map(|atom| atom.atom_id)
            .collect::<Vec<_>>(),
        vec![target_atom.atom_id]
    );
    let atom_preview = object_deletion_preview(&before_pending, atom_target).unwrap();
    assert_eq!(
        atom_preview.guards.source_derivation_guard_hash,
        expected_source_guard(
            atom_target,
            &serde_json::to_string(&target_atom.kind).unwrap(),
            &serde_json::to_string(&target_atom.scope).unwrap(),
            &target_proposal.source_cohort_refs,
        )
    );
    assert_eq!(atom_preview.shared_source_count, 1);
    assert_eq!(atom_preview.suppressed_source_count, 2);
    assert_eq!(atom_preview.suppression_ref_count, 2);
    assert_eq!(atom_preview.downstream_support_impacts.len(), 1);
    assert_eq!(atom_preview.dependent_procedure_impacts.len(), 1);
    let support_contracts = before_pending
        .data_rows()
        .filter_map(|row| {
            let payload: JournalPayload =
                serde_json::from_str(row.payload_json.as_deref()?).ok()?;
            let JournalPayload::GlobalSupportContractRecorded(contract) = payload else {
                return None;
            };
            Some(*contract)
        })
        .collect::<Vec<_>>();
    let target_owned_contract = support_contracts
        .iter()
        .find(|contract| {
            contract.successor_revision_or_membership_ref == target_atom.revision_id.to_string()
        })
        .unwrap()
        .support_contract_revision_id;
    let downstream_contract = support_contracts
        .iter()
        .find(|contract| {
            contract.successor_revision_or_membership_ref == downstream_atom.revision_id.to_string()
        })
        .unwrap()
        .support_contract_revision_id;
    let downstream_contracts = atom_preview
        .downstream_support_impacts
        .iter()
        .map(|impact| impact.current_validation.support_contract_ref)
        .collect::<Vec<_>>();
    assert!(downstream_contracts.contains(&downstream_contract));
    let target_owned_outbox_ids = before_pending
        .data_rows()
        .filter_map(|row| {
            let payload: JournalPayload =
                serde_json::from_str(row.payload_json.as_deref()?).ok()?;
            let JournalPayload::OutboxEnqueued(outbox) = payload else {
                return None;
            };
            (outbox.dirty.target_id == target_owned_contract.to_string())
                .then_some(outbox.outbox_id)
        })
        .collect::<Vec<_>>();
    assert!(!target_owned_outbox_ids.is_empty());
    let target_owned_job_ids = before_pending
        .data_rows()
        .filter_map(|row| {
            let payload: JournalPayload =
                serde_json::from_str(row.payload_json.as_deref()?).ok()?;
            let JournalPayload::JobState(job) = payload else {
                return None;
            };
            target_owned_outbox_ids
                .contains(&job.idempotency_key)
                .then_some(job.job_id)
        })
        .collect::<Vec<_>>();
    let pending_request = RequestId::new_v7();
    let pending_command = evertrace_engine::purge::pending_object_forget_command(
        pending_request,
        &atom_preview,
        &atom_preview.exact_revision_ids,
        atom_preview.deletion_generation,
        9,
        before_pending.frontier,
        CONFIG,
    )
    .unwrap();
    handle.shutdown().await.unwrap();
    task.await.unwrap().unwrap();
    let mut pending_writer = open_writer(&store).await.unwrap();
    assert!(!before_pending.data_rows().any(|row| {
        row.object_kind.as_deref() == Some("global_support_validation")
            && row.object_id.as_deref()
                == Some(core_membership.support_contract_ref.to_string().as_str())
    }));
    let selected_support = pending_writer
        .normal_search_candidate_context(
            &Default::default(),
            &NormalSearchCandidateRequest {
                identifiers: vec![core_membership.support_contract_ref.to_string()],
                task_id: None,
                repository_id: Some(repository_id),
                worktree_id: None,
                include_procedure_route: false,
                include_derived_candidate_rows: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(selected_support.frontier, before_pending.frontier);
    assert!(!selected_support.rows.iter().any(|row| {
        row.object_kind.as_deref() == Some("global_support_validation")
            && row.object_id.as_deref()
                == Some(core_membership.support_contract_ref.to_string().as_str())
    }));
    let mut missing_fanout = pending_command.events().to_vec();
    let missing_index = missing_fanout
        .iter()
        .position(|event| {
            matches!(
                &event.payload,
                JournalPayload::GlobalSupportValidationRecorded(_)
            )
        })
        .unwrap();
    missing_fanout.remove(missing_index);
    let forged = JournalCommand::new(CommandId::new_v7(), missing_fanout).unwrap();
    assert!(
        pending_writer
            .commit_if_frontier(&forged, 9, before_pending.frontier)
            .await
            .is_err()
    );
    assert_eq!(
        pending_writer.project().await.unwrap().frontier,
        before_pending.frontier
    );
    pending_writer
        .commit_if_frontier(&pending_command, 9, before_pending.frontier)
        .await
        .unwrap();
    let pending_snapshot = pending_writer.project().await.unwrap();
    assert!(!pending_snapshot.data_rows().any(|row| {
        row.object_kind.as_deref() == Some("atom_revision")
            && row.object_id.as_deref() == Some(target_atom.atom_id.to_string().as_str())
    }));
    assert!(!proposal_visible(
        &pending_snapshot,
        target_proposal.proposal_id
    ));
    assert!(!pending_snapshot.data_rows().any(|row| {
        let Some(json) = row.payload_json.as_deref() else {
            return false;
        };
        match serde_json::from_str::<JournalPayload>(json) {
            Ok(JournalPayload::DirtyTarget(dirty)) => {
                dirty.target_id == target_owned_contract.to_string()
            }
            Ok(JournalPayload::OutboxEnqueued(outbox)) => {
                target_owned_outbox_ids.contains(&outbox.outbox_id)
            }
            Ok(JournalPayload::JobState(job)) => target_owned_job_ids.contains(&job.job_id),
            _ => false,
        }
    }));
    assert_eq!(
        ObjectDeletionCurrentView::from_snapshot(&pending_snapshot)
            .unwrap()
            .events[&atom_target]
            .phase,
        ObjectDeletionPhase::Pending
    );
    assert!(!pending_snapshot.data_rows().any(|row| {
        row.object_kind.as_deref() == Some("global_support_contract")
            && row.current_revision_id.as_deref()
                == Some(target_owned_contract.to_string().as_str())
    }));
    for downstream_contract in downstream_contracts {
        let downstream_successor = support_contracts
            .iter()
            .find(|contract| contract.support_contract_revision_id == downstream_contract)
            .unwrap()
            .successor_revision_or_membership_ref
            .clone();
        assert!(pending_snapshot.data_rows().any(|row| {
            row.object_kind.as_deref() == Some("global_support_contract")
                && row.current_revision_id.as_deref()
                    == Some(downstream_contract.to_string().as_str())
        }));
        assert!(pending_snapshot.data_rows().any(|row| {
            let Some(payload_json) = row.payload_json.as_deref() else {
                return false;
            };
            matches!(
                serde_json::from_str::<JournalPayload>(payload_json),
                Ok(JournalPayload::GlobalSupportValidationRecorded(validation))
                    if validation.support_contract_ref == downstream_contract
                        && validation.successor_ref == downstream_successor
                        && validation.state
                            == evertrace_domain::semantic::GlobalSupportState::RevalidationPending
            )
        }));
        let pending_generation = pending_snapshot
            .data_rows()
            .filter_map(|row| {
                let payload: JournalPayload =
                    serde_json::from_str(row.payload_json.as_deref()?).ok()?;
                let JournalPayload::GlobalSupportValidationRecorded(validation) = payload else {
                    return None;
                };
                (validation.support_contract_ref == downstream_contract
                    && validation.state
                        == evertrace_domain::semantic::GlobalSupportState::RevalidationPending)
                    .then_some(validation.dependency_generation)
            })
            .max()
            .unwrap();
        let pending_key = format!("support:{downstream_contract}:{pending_generation}");
        assert!(pending_snapshot.data_rows().any(|row| {
            let Some(json) = row.payload_json.as_deref() else {
                return false;
            };
            matches!(
                serde_json::from_str::<JournalPayload>(json),
                Ok(JournalPayload::OutboxEnqueued(outbox)) if outbox.outbox_id == pending_key
            )
        }));
        assert!(pending_snapshot.data_rows().any(|row| {
            let Some(json) = row.payload_json.as_deref() else {
                return false;
            };
            matches!(
                serde_json::from_str::<JournalPayload>(json),
                Ok(JournalPayload::JobState(job))
                    if job.idempotency_key == pending_key
                        && job.kind == "support_closure"
                        && job.target_revision == downstream_successor
                        && job.state == evertrace_store::JobStatus::Queued
            )
        }));
    }
    assert!(pending_snapshot.data_rows().any(|row| {
        let Some(payload_json) = row.payload_json.as_deref() else {
            return false;
        };
        matches!(
            serde_json::from_str::<JournalPayload>(payload_json),
            Ok(JournalPayload::ProcedureStateRecorded(state))
                if state.procedure_revision_id == procedure_revision_id
                    && state.to_state
                        == evertrace_domain::procedure::ProcedurePublicationState::ReviewHold
        )
    }));
    assert_eq!(
        pending_writer.full_projection().await.unwrap(),
        pending_snapshot
    );
    drop(pending_writer);
    let restarted_writer = open_writer(&store).await.unwrap();
    let (handle, task) = spawn_writer(restarted_writer, 8).unwrap();
    let purged = handle.project().await.unwrap();
    let ledger = ObjectDeletionCurrentView::from_snapshot(&purged).unwrap();
    assert_eq!(
        ledger.events[&atom_target].phase,
        ObjectDeletionPhase::Purged
    );
    assert!(purged.data_rows().any(|row| {
        row.object_kind.as_deref() == Some("repository")
            && row.object_id.as_deref() == Some(repository_id.to_string().as_str())
    }));
    assert!(
        ledger.suppression_ref_hashes().contains(
            &default_retrieval_suppression_ref_hash(
                &exclusive_surface,
                &exclusive_receipt,
                DefaultRetrievalSuppressionGeneration::ContentSpanV2,
            )
            .unwrap()
        )
    );
    assert!(
        !ledger.suppression_ref_hashes().contains(
            &default_retrieval_suppression_ref_hash(
                &host_shared_surface,
                &host_shared_receipt,
                DefaultRetrievalSuppressionGeneration::ContentSpanV2,
            )
            .unwrap()
        )
    );
    let purged_frontier = purged.frontier;
    let full_suppression = ObjectDeletionCandidateAdmissionView::from_snapshot(&purged).unwrap();
    for (observation, suppressed) in [
        (exclusive_observation.source_observation_id, true),
        (host_shared_observation.source_observation_id, false),
    ] {
        let refs = vec![observation.to_string()];
        let selected =
            ObjectDeletionCandidateAdmissionView::for_source_refs(&purged, &refs).unwrap();
        assert_eq!(selected.source_refs_suppressed(&refs).unwrap(), suppressed);
        assert_eq!(
            full_suppression.source_refs_suppressed(&refs).unwrap(),
            suppressed
        );
    }
    let mut old_id_resurrection = target_atom.clone();
    old_id_resurrection.revision_id = evertrace_domain::revision::RevisionId::new_v7();
    old_id_resurrection.parent_revision_id = Some(target_atom.revision_id);
    old_id_resurrection.created_at_us = 10;
    assert!(
        handle
            .commit(
                JournalCommand::new(
                    CommandId::new_v7(),
                    vec![JournalEventDraft::runtime(
                        10,
                        CONFIG,
                        "s32-test-v1",
                        JournalPayload::AtomRecorded(Box::new(old_id_resurrection)),
                    )],
                )
                .unwrap(),
                10,
            )
            .await
            .is_err()
    );
    let mut direct_fixed = target_atom.clone();
    direct_fixed.atom_id = AtomId::new_v7();
    direct_fixed.revision_id = evertrace_domain::revision::RevisionId::new_v7();
    direct_fixed.parent_revision_id = None;
    direct_fixed.accepted_proposal_id = None;
    direct_fixed.accepted_proposal_revision_id = None;
    direct_fixed.created_at_us = 10;
    assert!(
        handle
            .commit(
                JournalCommand::new(
                    CommandId::new_v7(),
                    vec![JournalEventDraft::runtime(
                        10,
                        CONFIG,
                        "s32-test-v1",
                        JournalPayload::AtomRecorded(Box::new(direct_fixed)),
                    )],
                )
                .unwrap(),
                10,
            )
            .await
            .is_err()
    );
    let current_procedure = purged
        .data_rows()
        .filter_map(|row| row.payload_json.as_deref())
        .filter_map(|json| serde_json::from_str::<JournalPayload>(json).ok())
        .find_map(|payload| match payload {
            JournalPayload::ProcedureRevisionRecorded(value)
                if value.procedure_id == procedure_id =>
            {
                Some(*value)
            }
            _ => None,
        })
        .unwrap();
    let mut direct_procedure = current_procedure;
    direct_procedure.procedure_id = ProcedureId::new_v7();
    direct_procedure.revision_id = evertrace_domain::revision::RevisionId::new_v7();
    direct_procedure.parent_revision_id = None;
    direct_procedure.revision_generation = 1;
    let mut direct_membership = core_membership;
    direct_membership.core_membership_id = CoreMembershipId::new_v7();
    direct_membership.membership_revision_id = evertrace_domain::revision::RevisionId::new_v7();
    direct_membership.supersedes_membership_revision_id = None;
    for payload in [
        JournalPayload::ProcedureRevisionRecorded(Box::new(direct_procedure)),
        JournalPayload::CoreMembershipRecorded(Box::new(direct_membership)),
    ] {
        assert!(
            handle
                .commit(
                    JournalCommand::new(
                        CommandId::new_v7(),
                        vec![JournalEventDraft::runtime(
                            10,
                            CONFIG,
                            "s32-test-v1",
                            payload,
                        )],
                    )
                    .unwrap(),
                    10,
                )
                .await
                .is_err()
        );
    }
    assert_eq!(handle.project().await.unwrap().frontier, purged_frontier);
    let read_service = McpActionService::open(
        McpBindingAuthority::from_device_key_dir(&runtime.device_key_dir).unwrap(),
        &store,
        handle.clone(),
        runtime.clone(),
    )
    .await
    .unwrap()
    .with_session_report(report.clone());
    let exact_source = read_service
        .handle(
            "s32-exact-get",
            McpServiceRequest {
                request_id: RequestId::new_v7(),
                action: McpServiceAction::Get,
                workspace: repository_id.to_string(),
                input: exclusive_observation.source_observation_id.to_string(),
                refs: Vec::new(),
                client_cwd: repository_path.clone(),
            },
        )
        .await
        .unwrap();
    assert_eq!(exact_source.status, McpServiceStatus::Ok);
    assert!(
        exact_source
            .warnings
            .iter()
            .any(|warning| warning == "source_retained_object_forgotten")
    );
    let shared_source = read_service
        .handle(
            "s32-exact-get",
            McpServiceRequest {
                request_id: RequestId::new_v7(),
                action: McpServiceAction::Get,
                workspace: repository_id.to_string(),
                input: host_shared_observation.source_observation_id.to_string(),
                refs: Vec::new(),
                client_cwd: repository_path.clone(),
            },
        )
        .await
        .unwrap();
    assert_eq!(shared_source.status, McpServiceStatus::Ok);
    assert!(
        !shared_source
            .warnings
            .iter()
            .any(|warning| warning == "source_retained_object_forgotten")
    );
    drop(read_service);

    let second_atom_target = ObjectDeletionTarget::Atom {
        atom_id: downstream_atom.atom_id,
    };
    let second_forget_service = HumanGovernanceService::with_acceptance(
        handle.clone(),
        CONFIG,
        runtime.clone(),
        GlobalPromotionConfig {
            atom: PromotionLevel::Manual,
            procedure: PromotionLevel::Manual,
            core_membership: PromotionLevel::Manual,
        },
    );
    let second_snapshot = handle.project().await.unwrap();
    let second_preview = object_deletion_preview(&second_snapshot, second_atom_target).unwrap();
    assert!(matches!(
        second_forget_service
            .forget_object(
                RequestId::new_v7(),
                second_snapshot.frontier,
                second_atom_target,
                second_preview.exact_revision_ids,
                second_preview.deletion_generation,
            )
            .await
            .unwrap(),
        HumanActionOutcome::Applied { .. }
    ));
    handle.shutdown().await.unwrap();
    task.await.unwrap().unwrap();
    let continued_writer = open_writer(&store).await.unwrap();
    let (handle, task) = spawn_writer(continued_writer, 8).unwrap();
    let two_tombstones =
        ObjectDeletionCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    assert_eq!(
        two_tombstones.events[&atom_target].phase,
        ObjectDeletionPhase::Purged
    );
    assert_eq!(
        two_tombstones.events[&second_atom_target].phase,
        ObjectDeletionPhase::Purged
    );

    let (rewritten_receipt, rewritten_observation, rewritten_surface) =
        source("rewritten", repository_id);
    assert_ne!(exclusive_surface.span_hash, rewritten_surface.span_hash);
    assert_eq!(
        default_retrieval_suppression_ref_hash(
            &exclusive_surface,
            &exclusive_receipt,
            DefaultRetrievalSuppressionGeneration::ContentSpanV2,
        )
        .unwrap(),
        default_retrieval_suppression_ref_hash(
            &rewritten_surface,
            &rewritten_receipt,
            DefaultRetrievalSuppressionGeneration::ContentSpanV2,
        )
        .unwrap()
    );

    handle
        .commit(
            JournalCommand::new(
                CommandId::new_v7(),
                vec![
                    JournalPayload::SourceReceiptRecorded(Box::new(rewritten_receipt.clone())),
                    JournalPayload::SourceObservationRecorded(Box::new(
                        rewritten_observation.clone(),
                    )),
                    JournalPayload::EvidenceSurfaceRecorded(Box::new(rewritten_surface.clone())),
                    JournalPayload::SourceIngestWatermark(SourceIngestWatermark {
                        source_instance_id: rewritten_receipt.source_instance_id.clone(),
                        source_revision: rewritten_receipt.source_revision.clone(),
                        source_sequence: 1,
                        confirmed_prefix_digest: None,
                        earlier_prefix: None,
                    }),
                    JournalPayload::DirtyTarget(evertrace_store::DirtyTarget {
                        target_kind: evertrace_store::DirtyTargetKind::EvidenceSurface,
                        target_id: rewritten_observation.source_observation_id.to_string(),
                        algorithm_revision: "s32-test-v1".into(),
                        source_watermark: 1,
                    }),
                    JournalPayload::DirtyTarget(evertrace_store::DirtyTarget {
                        target_kind: evertrace_store::DirtyTargetKind::PhysicalNormalization,
                        target_id: rewritten_observation.source_observation_id.to_string(),
                        algorithm_revision: "s32-test-v1".into(),
                        source_watermark: 1,
                    }),
                ]
                .into_iter()
                .map(|payload| JournalEventDraft::runtime(10, CONFIG, "s32-test-v1", payload))
                .collect(),
            )
            .unwrap(),
            10,
        )
        .await
        .unwrap();

    let candidate_snapshot = handle.project().await.unwrap();
    let candidate_view = SemanticCurrentView::from_snapshot(&candidate_snapshot).unwrap();
    let candidate_admission =
        ObjectDeletionCandidateAdmissionView::from_snapshot(&candidate_snapshot).unwrap();
    let ProposalPayload::Atom(target_payload) = &target_proposal.payload else {
        panic!("atom proposal expected")
    };
    let AtomProposalPayload::Create {
        draft: target_draft,
    } = target_payload.as_ref()
    else {
        panic!("atom create expected")
    };
    assert!(matches!(
        proposals
            .submit_with_deletion_admission(
                &candidate_view,
                &candidate_admission,
                context(10),
                SubmitProposalRequest {
                    target_kind: ProposalTargetKind::Atom,
                    target_id: None,
                    base_revision_id: None,
                    operation: ProposalOperation::Create,
                    payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
                        draft: target_draft.clone(),
                    })),
                    evidence_refs: target_proposal.evidence_refs.clone(),
                    source_cohort_refs: target_proposal.source_cohort_refs.clone(),
                    eligibility: ProposalEligibility::AutoEligibleFull,
                    created_by: ProposalCreatedBy::Agent,
                },
            )
            .unwrap(),
        DeletionAwareProposalResolution::FixedSuppression
    ));
    let mut rewritten_draft = target_draft.clone();
    rewritten_draft.value.text.push_str(" restated");
    rewritten_draft.source_observation_refs = vec![rewritten_observation.source_observation_id];
    rewritten_draft.evidence_refs = vec![rewritten_receipt.source_receipt_id.to_string()];
    let rewritten_resolution = proposals
        .submit_with_deletion_admission(
            &candidate_view,
            &candidate_admission,
            context(10),
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Atom,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
                    draft: rewritten_draft.clone(),
                })),
                evidence_refs: vec![rewritten_receipt.source_receipt_id.to_string()],
                source_cohort_refs: vec![rewritten_receipt.source_receipt_id.to_string()],
                eligibility: ProposalEligibility::AutoEligibleFull,
                created_by: ProposalCreatedBy::Agent,
            },
        )
        .unwrap();
    assert!(
        matches!(
            rewritten_resolution,
            DeletionAwareProposalResolution::FixedSuppression
        ),
        "rewritten resolution: {rewritten_resolution:?}"
    );
    let mut partial_source_refs = vec![
        rewritten_receipt.source_receipt_id.to_string(),
        evertrace_domain::ids::SourceReceiptId::from_digest([99; 32]).to_string(),
    ];
    partial_source_refs.sort();
    let partial_source = proposals
        .submit_with_deletion_admission(
            &candidate_view,
            &candidate_admission,
            context(10),
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Atom,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
                    draft: rewritten_draft,
                })),
                evidence_refs: partial_source_refs.clone(),
                source_cohort_refs: partial_source_refs,
                eligibility: ProposalEligibility::AutoEligibleFull,
                created_by: ProposalCreatedBy::Agent,
            },
        )
        .unwrap();
    assert!(matches!(
        partial_source,
        DeletionAwareProposalResolution::Proposal(ProposalResolution::Revision {
            value,
            ..
        }) if value.eligibility == ProposalEligibility::ManualRequired
            && value.review_reason.as_deref()
                == Some("forgotten_object_historical_conflict")
    ));

    let mut reauthorization_draft = target_draft.clone();
    reauthorization_draft
        .value
        .text
        .push_str(" with independent review");
    reauthorization_draft.source_observation_refs =
        vec![host_shared_observation.source_observation_id];
    reauthorization_draft.evidence_refs = vec![host_shared_receipt.source_receipt_id.to_string()];
    let DeletionAwareProposalResolution::Proposal(ProposalResolution::Revision {
        value: reauthorization_proposal,
        command: reauthorization_submit,
    }) = proposals
        .submit_with_deletion_admission(
            &candidate_view,
            &candidate_admission,
            context(10),
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Atom,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
                    draft: reauthorization_draft,
                })),
                evidence_refs: vec![host_shared_receipt.source_receipt_id.to_string()],
                source_cohort_refs: vec![host_shared_receipt.source_receipt_id.to_string()],
                eligibility: ProposalEligibility::AutoEligibleFull,
                created_by: ProposalCreatedBy::Agent,
            },
        )
        .unwrap()
    else {
        panic!("independent source must create a manual conflict proposal")
    };
    assert_eq!(
        reauthorization_proposal.eligibility,
        ProposalEligibility::ManualRequired
    );
    assert_eq!(
        reauthorization_proposal.review_reason.as_deref(),
        Some("forgotten_object_historical_conflict")
    );
    handle.commit(reauthorization_submit, 10).await.unwrap();

    let restarted_service = HumanGovernanceService::with_acceptance(
        handle.clone(),
        CONFIG,
        runtime.clone(),
        GlobalPromotionConfig {
            atom: PromotionLevel::Manual,
            procedure: PromotionLevel::Manual,
            core_membership: PromotionLevel::Manual,
        },
    );
    let reauthorization_frontier = handle.project().await.unwrap().frontier;
    let (_, denied) = restarted_service
        .web_proposal_review(
            reauthorization_proposal.proposal_id,
            reauthorization_proposal.proposal_revision_id,
            reauthorization_frontier,
            true,
        )
        .await
        .unwrap()
        .unwrap();
    assert!(denied.review.is_none());
    assert_eq!(
        denied.restricted.as_ref().unwrap().1,
        evertrace_engine::HumanContentState::AccessDenied
    );
    let restarted_service = restarted_service.with_session_report(report.clone());
    let (_, detail) = restarted_service
        .web_proposal_review(
            reauthorization_proposal.proposal_id,
            reauthorization_proposal.proposal_revision_id,
            reauthorization_frontier,
            true,
        )
        .await
        .unwrap()
        .unwrap();
    let displayed_reauthorization = detail
        .review
        .as_ref()
        .and_then(|review| {
            (!review.plain_accept_eligible)
                .then(|| review.reauthorization.clone())
                .flatten()
        })
        .expect("historical conflict must display the representative tombstone");
    assert_eq!(
        displayed_reauthorization,
        evertrace_domain::purge::ObjectReauthorizationRef::from_deletion(
            &two_tombstones.events[&atom_target],
        )
        .unwrap()
    );
    let stale_reauth_intent = WebAcceptanceIntent::for_reauthorization(
        &reauthorization_proposal,
        reauthorization_frontier.saturating_sub(1),
        &displayed_reauthorization,
        None,
    )
    .unwrap();
    assert!(matches!(
        restarted_service
            .acceptance()
            .accept_reviewed_web(
                &restarted_service,
                RequestId::new_v7(),
                reauthorization_proposal.proposal_id,
                reauthorization_proposal.proposal_revision_id,
                stale_reauth_intent,
            )
            .await
            .unwrap(),
        HumanActionOutcome::Conflict { .. }
    ));
    let plain_intent =
        WebAcceptanceIntent::for_review(&reauthorization_proposal, reauthorization_frontier, None)
            .unwrap();
    assert!(matches!(
        restarted_service
            .acceptance()
            .accept_reviewed_web(
                &restarted_service,
                RequestId::new_v7(),
                reauthorization_proposal.proposal_id,
                reauthorization_proposal.proposal_revision_id,
                plain_intent,
            )
            .await
            .unwrap(),
        HumanActionOutcome::Unavailable {
            reason: "web_acceptance_requires_reauthorization"
        }
    ));
    assert_eq!(
        handle.project().await.unwrap().frontier,
        reauthorization_frontier
    );
    let reauthorization_request = RequestId::new_v7();
    let reauth_intent = WebAcceptanceIntent::for_reauthorization(
        &reauthorization_proposal,
        reauthorization_frontier,
        &displayed_reauthorization,
        None,
    )
    .unwrap();
    let reauth_digest = reauth_intent.digest_hex();
    let reauthorization_outcome = restarted_service
        .acceptance()
        .accept_reviewed_web(
            &restarted_service,
            reauthorization_request,
            reauthorization_proposal.proposal_id,
            reauthorization_proposal.proposal_revision_id,
            reauth_intent.clone(),
        )
        .await
        .unwrap();
    let reauthorized_proposal_revision = match reauthorization_outcome {
        HumanActionOutcome::Applied {
            current_revision_ref,
            ..
        } => current_revision_ref,
        other => panic!("reauthorization must apply, got {other:?}"),
    };
    let after_reauthorization = handle.project().await.unwrap();
    let reauthorized_atom = SemanticCurrentView::from_snapshot(&after_reauthorization)
        .unwrap()
        .atoms
        .into_values()
        .find(|atom| atom.accepted_proposal_id == Some(reauthorization_proposal.proposal_id))
        .unwrap();
    assert_ne!(reauthorized_atom.atom_id, target_atom.atom_id);
    assert_eq!(
        ObjectDeletionCurrentView::from_snapshot(&after_reauthorization)
            .unwrap()
            .events[&atom_target]
            .phase,
        ObjectDeletionPhase::Purged
    );
    assert_eq!(
        ObjectDeletionCurrentView::from_snapshot(&after_reauthorization)
            .unwrap()
            .events[&second_atom_target]
            .phase,
        ObjectDeletionPhase::Purged
    );
    assert!(matches!(
        restarted_service
            .acceptance()
            .reviewed_web_outcome(
                &restarted_service,
                reauthorization_request,
                reauthorization_frontier,
                (
                    reauthorization_proposal.proposal_id,
                    reauthorization_proposal.proposal_revision_id,
                    &reauth_digest,
                ),
                Some((None, true, None)),
            )
            .await
            .unwrap(),
        HumanActionOutcome::Applied {
            current_revision_ref,
            ..
        } if current_revision_ref == reauthorized_proposal_revision
    ));
    assert_eq!(handle.project().await.unwrap(), after_reauthorization);
    let procedure_target = ObjectDeletionTarget::Procedure { procedure_id };
    let stale_snapshot = handle.project().await.unwrap();
    let stale_preview = object_deletion_preview(&stale_snapshot, procedure_target).unwrap();
    handle
        .commit(
            JournalCommand::new(
                CommandId::new_v7(),
                vec![JournalEventDraft::runtime(
                    10,
                    CONFIG,
                    "s32-test-v1",
                    JournalPayload::DirtyTarget(evertrace_store::DirtyTarget {
                        target_kind: evertrace_store::DirtyTargetKind::RuntimeJob,
                        target_id: "s32-frontier-bump".into(),
                        algorithm_revision: "s32-test-v1".into(),
                        source_watermark: stale_snapshot.frontier,
                    }),
                )],
            )
            .unwrap(),
            10,
        )
        .await
        .unwrap();
    assert!(matches!(
        restarted_service
            .forget_object(
                RequestId::new_v7(),
                stale_snapshot.frontier,
                procedure_target,
                stale_preview.exact_revision_ids,
                stale_preview.deletion_generation,
            )
            .await
            .unwrap(),
        HumanActionOutcome::Conflict { .. }
    ));
    let current = handle.project().await.unwrap();
    let procedure_preview = object_deletion_preview(&current, procedure_target).unwrap();
    let ProposalPayload::Procedure(procedure_payload) = &procedure_proposal.payload else {
        panic!("procedure proposal expected")
    };
    let procedure_draft = procedure_payload.draft().unwrap();
    assert_eq!(
        procedure_preview.guards.source_derivation_guard_hash,
        expected_source_guard(
            procedure_target,
            &serde_json::to_string(&procedure_draft.kind).unwrap(),
            &serde_json::to_string(&procedure_draft.scope).unwrap(),
            &procedure_proposal.source_cohort_refs,
        )
    );
    assert!(matches!(
        restarted_service
            .forget_object(
                RequestId::new_v7(),
                current.frontier,
                procedure_target,
                procedure_preview.exact_revision_ids,
                procedure_preview.deletion_generation,
            )
            .await
            .unwrap(),
        HumanActionOutcome::Applied { .. }
    ));
    let expected = handle.project().await.unwrap();
    assert!(!proposal_visible(&expected, procedure_proposal.proposal_id));
    assert!(expected.data_rows().any(|row| {
        row.object_kind.as_deref() == Some("evidence_surface")
            && row.current_revision_id.as_deref()
                == Some(
                    host_shared_observation
                        .source_observation_id
                        .to_string()
                        .as_str(),
                )
    }));
    assert!(expected.data_rows().any(|row| {
        row.object_kind.as_deref() == Some("host_occurrence")
            && row.object_id.as_deref()
                == Some(host_occurrence.host_occurrence_id.to_string().as_str())
    }));
    handle.shutdown().await.unwrap();
    task.await.unwrap().unwrap();
    let reopened = open_writer(&store).await.unwrap();
    let journal_rows = reopened.journal_rows().await.unwrap();
    for proposal_id in [
        target_proposal.proposal_id,
        procedure_proposal.proposal_id,
        core_proposal.proposal_id,
    ] {
        assert!(journal_rows.iter().any(|row| {
            matches!(
                row.payload(),
                Ok(JournalPayload::RevisionProposalRecorded(value))
                    if value.proposal_id == proposal_id
            )
        }));
    }
    assert_eq!(reopened.project().await.unwrap(), expected);
    assert_eq!(reopened.full_projection().await.unwrap(), expected);
    let (reopened_handle, reopened_task) = spawn_writer(reopened, 8).unwrap();
    let reopened_service = HumanGovernanceService::with_acceptance(
        reopened_handle.clone(),
        CONFIG,
        runtime,
        GlobalPromotionConfig {
            atom: PromotionLevel::Manual,
            procedure: PromotionLevel::Manual,
            core_membership: PromotionLevel::Manual,
        },
    )
    .with_session_report(report);
    match reopened_service
        .forget_object(
            core_request,
            core_snapshot.frontier,
            core_target,
            core_preview.exact_revision_ids,
            core_preview.deletion_generation,
        )
        .await
        .unwrap()
    {
        HumanActionOutcome::Applied {
            audit_event_ref, ..
        } => assert_eq!(audit_event_ref, core_audit),
        other => panic!("reopened core retry must replay, got {other:?}"),
    }
    assert!(matches!(
        reopened_service
            .acceptance()
            .reviewed_web_outcome(
                &reopened_service,
                reauthorization_request,
                reauthorization_frontier,
                (
                    reauthorization_proposal.proposal_id,
                    reauthorization_proposal.proposal_revision_id,
                    &reauth_digest,
                ),
                Some((None, true, None)),
            )
            .await
            .unwrap(),
        HumanActionOutcome::Applied {
            current_revision_ref,
            ..
        } if current_revision_ref == reauthorized_proposal_revision
    ));
    assert_eq!(reopened_handle.project().await.unwrap(), expected);
    reopened_handle.shutdown().await.unwrap();
    reopened_task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn background_embedding_backfill_is_lazy_idempotent_gated_and_zero_residual_after_purge() {
    use evertrace_domain::config::{
        DreamingConfig, DurationValue, EmbeddingConfig, LlmConfig, ValidatedBaseUrl,
    };
    use evertrace_engine::{
        BackgroundScheduler, SessionImportWorker, SynthesisPlanner,
        session_import::SessionCatalogService,
    };
    use std::{
        os::unix::fs::PermissionsExt,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let root = TempDir::new().unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let runtime = runtime_snapshot(root.path());
    DeviceKeyStore::new(runtime.device_key_dir.clone())
        .load_or_create()
        .unwrap();
    drop(evertrace_capture::CaptureRuntime::open(runtime.clone()).unwrap());
    let store = root.path().join("store");
    let writer = open_writer(&store).await.unwrap();
    let (handle, task) = spawn_writer(writer, 16).unwrap();

    let trusted_repo_id = RepositoryId::new_v7();
    let untrusted_repo_id = RepositoryId::new_v7();
    let trusted_path = root.path().join("repo-trusted").display().to_string();
    let untrusted_path = root.path().join("repo-untrusted").display().to_string();
    std::fs::create_dir(&trusted_path).unwrap();
    std::fs::create_dir(&untrusted_path).unwrap();
    let adapter = root.path().join("adapter");
    let dated = adapter.join("sessions/2026/09/09");
    std::fs::create_dir_all(&dated).unwrap();
    std::fs::set_permissions(&adapter, std::fs::Permissions::from_mode(0o700)).unwrap();
    let session = "019d0000-0000-7000-8000-000000000099";
    let transcript = dated.join(format!("rollout-2026-09-09T00-00-00-{session}.jsonl"));
    std::fs::write(
        &transcript,
        format!(
            "{}\n",
            serde_json::json!({
                "ordinal": 0,
                "timestamp": "2026-09-09T00:00:00Z",
                "type": "session_meta",
                "payload": {
                    "id": session,
                    "session_id": session,
                    "cwd": trusted_path,
                    "originator": "host",
                    "model_provider": "test",
                    "git": null
                }
            })
        ),
    )
    .unwrap();
    std::fs::write(
        adapter.join("config.toml"),
        format!(
            "[projects.{}]\ntrust_level = \"trusted\"\n[projects.{}]\ntrust_level = \"untrusted\"\n",
            serde_json::to_string(&trusted_path).unwrap(),
            serde_json::to_string(&untrusted_path).unwrap(),
        ),
    )
    .unwrap();
    let report = Arc::new(tokio::sync::RwLock::new(Some(
        evertrace_engine::repository::observe_session_catalog_report(
            transcript.to_str(),
            session,
            "tool",
            None,
        )
        .unwrap(),
    )));

    let mk_repo = |id: RepositoryId, path: &str, key: &str, dev_off: u64| RepositoryInstance {
        user_disabled: false,
        capability_state: None,
        repository_id: id,
        repository_revision: 1,
        predecessor_revision: None,
        current_path: path.to_owned(),
        path_history: vec![PathObservation {
            path: path.to_owned(),
            first_observed_at_us: 1,
            last_observed_at_us: 1,
            evidence_refs: vec![format!("path:{key}")],
        }],
        git_common_dir_path: Some(format!("{path}/.git")),
        common_dir_filesystem: Some(FilesystemIdentity {
            device: 32 + dev_off,
            inode: 1 + dev_off,
        }),
        object_format: Some(GitObjectFormat::Sha1),
        remote_fingerprints: Vec::new(),
        derived_from: None,
        identity_evidence_refs: vec![format!("repository:{key}")],
        recorded_at_us: 1,
    };
    let (r_keep, o_keep, s_keep) = source("keep", trusted_repo_id);
    let (r_purge, o_purge, s_purge) = source("purge", trusted_repo_id);
    let (r_untrusted, o_untrusted, s_untrusted) = source("untrusted", untrusted_repo_id);

    for (repo, receipt, obs, surface) in [
        (
            Some(mk_repo(trusted_repo_id, &trusted_path, "keep", 1)),
            r_keep.clone(),
            o_keep.clone(),
            s_keep,
        ),
        (None, r_purge.clone(), o_purge.clone(), s_purge),
        (
            Some(mk_repo(untrusted_repo_id, &untrusted_path, "untrusted", 2)),
            r_untrusted.clone(),
            o_untrusted.clone(),
            s_untrusted,
        ),
    ] {
        let mut payloads = vec![
            JournalPayload::SourceReceiptRecorded(Box::new(receipt.clone())),
            JournalPayload::SourceObservationRecorded(Box::new(obs.clone())),
            JournalPayload::EvidenceSurfaceRecorded(Box::new(surface)),
            JournalPayload::SourceIngestWatermark(SourceIngestWatermark {
                source_instance_id: receipt.source_instance_id.clone(),
                source_revision: receipt.source_revision.clone(),
                source_sequence: 1,
                confirmed_prefix_digest: None,
                earlier_prefix: None,
            }),
            JournalPayload::DirtyTarget(evertrace_store::DirtyTarget {
                target_kind: evertrace_store::DirtyTargetKind::EvidenceSurface,
                target_id: obs.source_observation_id.to_string(),
                algorithm_revision: "embed-test-v1".into(),
                source_watermark: 1,
            }),
            JournalPayload::DirtyTarget(evertrace_store::DirtyTarget {
                target_kind: evertrace_store::DirtyTargetKind::PhysicalNormalization,
                target_id: obs.source_observation_id.to_string(),
                algorithm_revision: "embed-test-v1".into(),
                source_watermark: 1,
            }),
        ];
        if let Some(repository) = repo {
            payloads.push(JournalPayload::RepositoryInstanceRecorded(Box::new(
                repository,
            )));
        }
        handle
            .commit(
                JournalCommand::new(
                    CommandId::new_v7(),
                    payloads
                        .into_iter()
                        .map(|payload| {
                            JournalEventDraft::runtime(1, CONFIG, "embed-test-v1", payload)
                        })
                        .collect(),
                )
                .unwrap(),
                1,
            )
            .await
            .unwrap();
    }

    let service = HumanGovernanceService::with_acceptance(
        handle.clone(),
        CONFIG,
        runtime.clone(),
        GlobalPromotionConfig {
            atom: PromotionLevel::Manual,
            procedure: PromotionLevel::Manual,
            core_membership: PromotionLevel::Manual,
        },
    )
    .with_session_report(Arc::clone(&report));
    let proposals = RevisionProposalService;

    let accept_atom = |receipt: &SourceReceipt,
                       obs: &SourceObservation,
                       repo_id: RepositoryId,
                       text: &str,
                       at: i64| {
        let handle = handle.clone();
        let service = service.clone();
        let mut draft = atom_draft(receipt, obs, repo_id);
        draft.value.text = text.to_owned();
        let ev = receipt.source_receipt_id.to_string();
        async move {
            let (prop, cmd) = submit(
                &proposals,
                &SemanticCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap(),
                at,
                ProposalTargetKind::Atom,
                ProposalPayload::Atom(Box::new(AtomProposalPayload::Create { draft })),
                ev,
            );
            handle.commit(cmd, at).await.unwrap();
            let frontier = handle.project().await.unwrap().frontier;
            let intent = WebAcceptanceIntent::for_review(&prop, frontier, None).unwrap();
            assert!(matches!(
                service
                    .acceptance()
                    .accept_reviewed_web(
                        &service,
                        RequestId::new_v7(),
                        prop.proposal_id,
                        prop.proposal_revision_id,
                        intent
                    )
                    .await
                    .unwrap(),
                HumanActionOutcome::Applied { .. }
            ));
            SemanticCurrentView::from_snapshot(&handle.project().await.unwrap())
                .unwrap()
                .atoms
                .into_values()
                .find(|a| a.accepted_proposal_id == Some(prop.proposal_id))
                .unwrap()
        }
    };

    let atom_keep = accept_atom(
        &r_keep,
        &o_keep,
        trusted_repo_id,
        "CUDA out of memory at batch_size 128; keep batch_size 64",
        10,
    )
    .await;
    let atom_purge = accept_atom(
        &r_purge,
        &o_purge,
        trusted_repo_id,
        "Temporary hypothesis slated for permanent deletion",
        11,
    )
    .await;
    let atom_untrusted = accept_atom(
        &r_untrusted,
        &o_untrusted,
        untrusted_repo_id,
        "Untrusted repository atom must never be embedded",
        12,
    )
    .await;

    let zvec_dir = evertrace_store::vector_index::vector_index_path(&store.join("store"));
    let catalog = SessionCatalogService::new(handle.clone(), CONFIG);
    let worker =
        SessionImportWorker::new(handle.clone(), runtime.clone(), Arc::clone(&report)).unwrap();
    let llm_off = LlmConfig {
        enabled: false,
        ..LlmConfig::default()
    };

    // (a) embedding.enabled = false never creates evertrace_search.zvec/ (0 overhead).
    let disabled_scheduler = BackgroundScheduler::new(
        handle.clone(),
        catalog.clone(),
        worker.clone(),
        Arc::clone(&report),
        runtime.clone(),
        SynthesisPlanner::new(llm_off.clone()),
        DreamingConfig::default(),
    );
    disabled_scheduler.run_once().await.unwrap();
    assert!(
        !zvec_dir.exists(),
        "disabled embedding must not create Zvec dir"
    );

    // Mock OpenAI-compatible /v1/embeddings server:
    // Request 1 returns HTTP 503 (proving transient error skips tick cleanly);
    // Request 2+ returns deterministic 64-d unit vectors by content.
    let call_count = Arc::new(AtomicUsize::new(0));
    let calls_srv = Arc::clone(&call_count);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut request = Vec::new();
            let mut chunk = [0_u8; 4096];
            let mut expected_total = None;
            loop {
                let read = stream.read(&mut chunk).await.unwrap_or(0);
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&chunk[..read]);
                if expected_total.is_none()
                    && let Some(pos) = request.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let header_end = pos + 4;
                    let headers = String::from_utf8_lossy(&request[..pos]);
                    let content_len = headers
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    expected_total = Some(header_end + content_len);
                }
                if expected_total.is_some_and(|total| request.len() >= total) {
                    break;
                }
            }
            let seq = calls_srv.fetch_add(1, Ordering::SeqCst);
            let (status, body) = if seq == 0 {
                (503_u16, r#"{"error":"transient"}"#.to_owned())
            } else {
                let body_start = request
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .map(|p| p + 4)
                    .unwrap_or(request.len());
                let req_json: serde_json::Value =
                    serde_json::from_slice(&request[body_start..]).unwrap();
                let inputs = req_json["input"].as_array().unwrap();
                let data = inputs
                    .iter()
                    .enumerate()
                    .map(|(idx, val)| {
                        let text = val.as_str().unwrap_or("");
                        let mut vec = vec![0.0_f32; 64];
                        if text.contains("CUDA") {
                            vec[0] = 1.0;
                        } else {
                            vec[1] = 1.0;
                        }
                        serde_json::json!({"index": idx, "embedding": vec})
                    })
                    .collect::<Vec<_>>();
                (200_u16, serde_json::json!({"data": data}).to_string())
            };
            let resp = format!(
                "HTTP/1.1 {status} MOCK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });

    let embed_cfg = EmbeddingConfig {
        enabled: true,
        base_url: ValidatedBaseUrl::parse(&format!("http://localhost:{port}/v1")).unwrap(),
        model: "mock-embed-v1".into(),
        api_key_env: "PATH".into(),
        dimensions: 64,
        timeout: DurationValue::from_seconds(5).unwrap(),
        batch_size: 16,
        daily_call_budget: 100,
        ..Default::default()
    };
    let enabled_scheduler = BackgroundScheduler::new(
        handle.clone(),
        catalog,
        worker,
        Arc::clone(&report),
        runtime,
        SynthesisPlanner::new(llm_off),
        DreamingConfig::default(),
    )
    .with_embedding(embed_cfg);

    // Tick 1: transient HTTP 503 silently skips without failing maintenance or creating Zvec.
    enabled_scheduler.run_once().await.unwrap();
    assert_eq!(call_count.load(Ordering::SeqCst), 1);
    assert!(!zvec_dir.exists());

    // (b) & (c) Tick 2: backfills only trusted atoms (keep + purge), excluding untrusted atom.
    enabled_scheduler.run_once().await.unwrap();
    assert_eq!(call_count.load(Ordering::SeqCst), 2);
    assert!(zvec_dir.exists());

    let keep_row_id = format!(
        "search:object:object:atom:atom_revision:{}",
        atom_keep.revision_id
    );
    let purge_row_id = format!(
        "search:object:object:atom:atom_revision:{}",
        atom_purge.revision_id
    );
    let untrusted_row_id = format!(
        "search:object:object:atom:atom_revision:{}",
        atom_untrusted.revision_id
    );
    let hashes = handle
        .existing_vector_hashes(vec![
            keep_row_id.clone(),
            purge_row_id.clone(),
            untrusted_row_id.clone(),
        ])
        .await
        .unwrap();
    assert!(hashes.contains_key(&keep_row_id));
    assert!(hashes.contains_key(&purge_row_id));
    assert!(
        !hashes.contains_key(&untrusted_row_id),
        "untrusted repository atom must never be embedded into Zvec"
    );

    // Verify vector search via shared StoreReadHandle recalls atom_keep with zero LOCK conflict.
    let mut query_vec = vec![0.0_f32; 64];
    query_vec[0] = 1.0;
    let hits = handle
        .read_handle()
        .search_vectors("mock-embed-v1".into(), query_vec, None, 2)
        .await
        .unwrap();
    assert_eq!(hits[0].row_id, keep_row_id);

    // Idempotency: Tick 3 makes 0 new HTTP calls.
    enabled_scheduler.run_once().await.unwrap();
    assert_eq!(
        call_count.load(Ordering::SeqCst),
        2,
        "up-to-date vectors must incur zero repeat HTTP embedding calls"
    );

    // (d) Hard-purge atom_purge via HumanGovernanceService::forget_object -> 0 Zvec residuals.
    let snap_before = handle.project().await.unwrap();
    let purge_target = ObjectDeletionTarget::Atom {
        atom_id: atom_purge.atom_id,
    };
    let preview = object_deletion_preview(&snap_before, purge_target).unwrap();
    assert!(matches!(
        service
            .forget_object(
                RequestId::new_v7(),
                snap_before.frontier,
                purge_target,
                preview.exact_revision_ids,
                preview.deletion_generation,
            )
            .await
            .unwrap(),
        HumanActionOutcome::Applied { .. }
    ));
    let deletions =
        ObjectDeletionCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    assert_eq!(
        deletions.events.get(&purge_target).map(|e| e.phase),
        Some(ObjectDeletionPhase::Purged)
    );
    let hashes_after_purge = handle
        .existing_vector_hashes(vec![keep_row_id.clone(), purge_row_id.clone()])
        .await
        .unwrap();
    assert!(hashes_after_purge.contains_key(&keep_row_id));
    assert!(
        !hashes_after_purge.contains_key(&purge_row_id),
        "purged atom must have zero residual in live Zvec"
    );

    // Tick 4: purged atom is never re-embedded (still 0 new HTTP calls).
    enabled_scheduler.run_once().await.unwrap();
    assert_eq!(call_count.load(Ordering::SeqCst), 2);

    drop((disabled_scheduler, enabled_scheduler, service));
    handle.shutdown().await.unwrap();
    task.await.unwrap().unwrap();
    server.abort();

    // Offline read-only reopen confirms 0 purged residuals persisted on disk.
    let offline =
        evertrace_store::vector_index::ZvecVectorIndex::open_read_only(&zvec_dir).unwrap();
    assert_eq!(offline.stats().unwrap().doc_count, 1);
    assert!(
        offline
            .existing_hashes(&[purge_row_id.as_str()])
            .unwrap()
            .is_empty()
    );
    assert!(
        offline
            .existing_hashes(&[keep_row_id.as_str()])
            .unwrap()
            .contains_key(&keep_row_id)
    );
    offline.try_close().unwrap();
}
