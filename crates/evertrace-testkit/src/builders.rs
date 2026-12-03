//! Shared journal, evidence, and work-domain builders for integration tests.

use evertrace_domain::{
    evidence::{
        CaptureCompleteness, ContentTrust, CorrelationAdmission, EvidenceByteRange,
        EvidenceSourceKind, HostCorrelationEvidence, IdentityStrength, ObservationRole,
        SourceArchiveMode, SourceInstanceId, SourceObservation, SourceReceipt,
        SourceRecordIdentity, SourceRevision, SourceRevisionMode, SourceRole, hex,
        payload_fingerprint, source_observation_id, source_receipt_id,
    },
    ids::{CommandId, RepositoryId},
};
use evertrace_store::{
    DirtyTarget, DirtyTargetKind, JournalCommand, JournalEventDraft, JournalPayload,
    SourceIngestWatermark,
};

pub fn runtime_command(
    at: i64,
    config_hash: [u8; 32],
    algorithm_revision: &str,
    payloads: Vec<JournalPayload>,
) -> JournalCommand {
    JournalCommand::new(
        CommandId::new_v7(),
        payloads
            .into_iter()
            .map(|payload| JournalEventDraft::runtime(at, config_hash, algorithm_revision, payload))
            .collect(),
    )
    .expect("valid runtime journal command")
}

pub fn source_pair(
    prefix: &str,
    label: &str,
    payload: &str,
    at: i64,
    repository_id: Option<RepositoryId>,
) -> (SourceReceipt, SourceObservation) {
    let instance = SourceInstanceId::parse(format!("{prefix}-{label}")).expect("source instance");
    let revision = SourceRevision::parse("revision-1").expect("source revision");
    let record = SourceRecordIdentity::parse(format!("record-{label}")).expect("source record");
    let observation_id = source_observation_id(&instance, &revision, &record).expect("obs id");
    let receipt_id = source_receipt_id(&instance, &revision, &record).expect("receipt id");
    let digest = hex(&payload_fingerprint(1, payload.as_bytes(), None).expect("fingerprint"));
    let receipt = SourceReceipt {
        protected_presentation: None,
        source_receipt_id: receipt_id,
        source_observation_id: observation_id,
        source_instance_id: instance.clone(),
        source_kind: EvidenceSourceKind::CodexSessionJsonl,
        identity_domain: "codex-session-v1".into(),
        source_ref: format!("source-{label}"),
        source_session_ref: format!("session-{label}"),
        source_revision: revision.clone(),
        source_record_identity: record.clone(),
        identity_strength: IdentityStrength::StableNative,
        source_sequence: 1,
        source_sequence_origin: None,
        task_id: None,
        repository_instance_id: repository_id,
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
        cas_ref: digest.clone(),
        protected_length: payload.len() as u64,
        original_length: payload.len() as u64,
        protected_secret_digest: None,
        redaction_spans: Vec::new(),
        adapter_revision: 1,
        adapter_manifest_ref: format!("adapter-{prefix}"),
        eligible_event_manifest_ref: format!("eligible-{prefix}"),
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
            field_provenance: Vec::new(),
            adapter_manifest_ref: format!("adapter-{prefix}"),
            adapter_revision: 1,
            strong_gate_receipt_ref: None,
            admission: CorrelationAdmission::Unavailable,
            partial_correlation_ref: None,
            possible_duplicate_group_id: None,
        },
        scope_effect_claims: Vec::new(),
    };
    (receipt, observation)
}

pub fn source_payloads(
    receipt: SourceReceipt,
    observation: SourceObservation,
    algorithm_revision: &str,
) -> Vec<JournalPayload> {
    let target = observation.source_observation_id.to_string();
    vec![
        JournalPayload::SourceReceiptRecorded(Box::new(receipt.clone())),
        JournalPayload::SourceObservationRecorded(Box::new(observation)),
        JournalPayload::SourceIngestWatermark(SourceIngestWatermark {
            source_instance_id: receipt.source_instance_id,
            source_revision: receipt.source_revision,
            source_sequence: receipt.source_sequence,
            confirmed_prefix_digest: None,
            earlier_prefix: None,
        }),
        JournalPayload::DirtyTarget(DirtyTarget {
            target_kind: DirtyTargetKind::EvidenceSurface,
            target_id: target.clone(),
            algorithm_revision: algorithm_revision.into(),
            source_watermark: 1,
        }),
        JournalPayload::DirtyTarget(DirtyTarget {
            target_kind: DirtyTargetKind::PhysicalNormalization,
            target_id: target,
            algorithm_revision: algorithm_revision.into(),
            source_watermark: 1,
        }),
    ]
}
