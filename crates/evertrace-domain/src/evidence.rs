use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    canonical::{CanonicalBytesHasher, CanonicalValue, sha256},
    ids::{
        CaptureOutageIntervalId, DuplicateGroupId, ExecutionLaneId, HostOccurrenceId, OperationId,
        RepositoryId, ScopeEffectId, SourceObservationId, SourceReceiptId, TaskId, WorkArtifactId,
        WorktreeId, WorktreeSnapshotId,
    },
};

const MAX_IDENTITY_BYTES: usize = 256;
pub const MAX_EVIDENCE_SURFACE_BYTES: usize = 16 * 1024;

macro_rules! source_identity {
    ($name:ident) => {
        #[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            pub fn parse(value: impl Into<String>) -> Result<Self, EvidenceError> {
                let value = value.into();
                validate_identifier(&value)?;
                Ok(Self(value))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }
    };
}

source_identity!(SourceInstanceId);

impl SourceInstanceId {
    pub fn new_v7() -> Self {
        Self(uuid::Uuid::now_v7().to_string())
    }
}
source_identity!(SourceRevision);
source_identity!(SourceRecordIdentity);

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityStrength {
    StableNative,
    StableSourceSequence,
    SynthesizedBestEffort,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationRole {
    Intent,
    Result,
    Message,
    Lifecycle,
    StateProbe,
    Artifact,
    Other,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CanonicalEventFamily {
    Read,
    Search,
    Mutate,
    Verify,
    Build,
    Launch,
    Observe,
    Integrate,
    OtherExecutable,
    Message,
    Lifecycle,
}

impl CanonicalEventFamily {
    pub const fn operation_kind(self) -> Option<OperationKind> {
        match self {
            Self::Read => Some(OperationKind::Read),
            Self::Search => Some(OperationKind::Search),
            Self::Mutate => Some(OperationKind::Mutate),
            Self::Verify => Some(OperationKind::Verify),
            Self::Build => Some(OperationKind::Build),
            Self::Launch => Some(OperationKind::Launch),
            Self::Observe => Some(OperationKind::Observe),
            Self::Integrate => Some(OperationKind::Integrate),
            Self::OtherExecutable => Some(OperationKind::Other),
            Self::Message | Self::Lifecycle => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CorrelationField {
    HostInstanceId,
    HostTraceLineageId,
    HostLaneKey,
    CanonicalEventFamily,
    NativeRequestId,
    PhysicalExecutionOrdinal,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CorrelationAdmission {
    ExactCapable,
    Ambiguous,
    Conflicted,
    Unavailable,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CorrelationFieldClaim {
    pub field: CorrelationField,
    pub source_ref: String,
    pub evidence_ref: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostCorrelationEvidence {
    pub occurrence_schema_version: u32,
    pub host_instance_id: Option<String>,
    pub host_trace_lineage_id: Option<String>,
    pub host_lane_key: Option<String>,
    pub canonical_event_family: Option<CanonicalEventFamily>,
    pub native_request_id: Option<String>,
    pub physical_execution_ordinal: Option<u32>,
    pub pairing_role: ObservationRole,
    pub field_provenance: Vec<CorrelationFieldClaim>,
    pub adapter_manifest_ref: String,
    pub adapter_revision: u32,
    pub strong_gate_receipt_ref: Option<String>,
    pub admission: CorrelationAdmission,
    pub partial_correlation_ref: Option<String>,
    pub possible_duplicate_group_id: Option<DuplicateGroupId>,
}

impl HostCorrelationEvidence {
    pub fn validate(&self) -> Result<(), EvidenceError> {
        if self.occurrence_schema_version == 0 || self.adapter_revision == 0 {
            return Err(EvidenceError::InvalidCorrelation);
        }
        validate_identifier(&self.adapter_manifest_ref)?;
        for value in [
            self.host_instance_id.as_deref(),
            self.host_trace_lineage_id.as_deref(),
            self.host_lane_key.as_deref(),
            self.native_request_id.as_deref(),
            self.strong_gate_receipt_ref.as_deref(),
            self.partial_correlation_ref.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            validate_identifier(value)?;
        }
        if self.physical_execution_ordinal == Some(0) {
            return Err(EvidenceError::InvalidCorrelation);
        }
        let expected_fields = self.present_fields();
        let mut observed = std::collections::BTreeSet::new();
        for claim in &self.field_provenance {
            validate_identifier(&claim.source_ref)?;
            validate_identifier(&claim.evidence_ref)?;
            if !expected_fields.contains(&claim.field) || !observed.insert(claim.field) {
                return Err(EvidenceError::InvalidCorrelation);
            }
        }
        if observed != expected_fields {
            return Err(EvidenceError::InvalidCorrelation);
        }
        let complete = self.exact_key().is_some();
        if self.admission == CorrelationAdmission::ExactCapable
            && (!complete || self.strong_gate_receipt_ref.is_none())
        {
            return Err(EvidenceError::InvalidCorrelation);
        }
        if self.admission != CorrelationAdmission::ExactCapable
            && self.strong_gate_receipt_ref.is_some()
        {
            return Err(EvidenceError::InvalidCorrelation);
        }
        if self.possible_duplicate_group_id.is_some() && self.partial_correlation_ref.is_none() {
            return Err(EvidenceError::InvalidCorrelation);
        }
        Ok(())
    }

    pub fn exact_key(&self) -> Option<HostOccurrenceExactKey> {
        if self.admission != CorrelationAdmission::ExactCapable
            || self.strong_gate_receipt_ref.is_none()
        {
            return None;
        }
        Some(HostOccurrenceExactKey {
            occurrence_schema_version: self.occurrence_schema_version,
            host_instance_id: self.host_instance_id.clone()?,
            host_trace_lineage_id: self.host_trace_lineage_id.clone()?,
            host_lane_key: self.host_lane_key.clone()?,
            canonical_event_family: self.canonical_event_family?,
            native_request_id: self.native_request_id.clone()?,
            physical_execution_ordinal: self.physical_execution_ordinal?,
        })
    }

    fn present_fields(&self) -> std::collections::BTreeSet<CorrelationField> {
        let mut fields = std::collections::BTreeSet::new();
        if self.host_instance_id.is_some() {
            fields.insert(CorrelationField::HostInstanceId);
        }
        if self.host_trace_lineage_id.is_some() {
            fields.insert(CorrelationField::HostTraceLineageId);
        }
        if self.host_lane_key.is_some() {
            fields.insert(CorrelationField::HostLaneKey);
        }
        if self.canonical_event_family.is_some() {
            fields.insert(CorrelationField::CanonicalEventFamily);
        }
        if self.native_request_id.is_some() {
            fields.insert(CorrelationField::NativeRequestId);
        }
        if self.physical_execution_ordinal.is_some() {
            fields.insert(CorrelationField::PhysicalExecutionOrdinal);
        }
        fields
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeEffectClaim {
    pub effect_role: EffectRole,
    pub repository_instance_id: Option<RepositoryId>,
    pub worktree_instance_id: Option<WorktreeId>,
    pub pre_snapshot_id: Option<WorktreeSnapshotId>,
    pub post_snapshot_id: Option<WorktreeSnapshotId>,
    pub artifact_refs: Vec<WorkArtifactId>,
    pub evidence_refs: Vec<SourceObservationId>,
}

impl ScopeEffectClaim {
    pub fn validate(&self) -> Result<(), EvidenceError> {
        if self.repository_instance_id.is_none()
            && self.worktree_instance_id.is_none()
            && self.pre_snapshot_id.is_none()
            && self.post_snapshot_id.is_none()
            && self.artifact_refs.is_empty()
            && self.evidence_refs.is_empty()
        {
            return Err(EvidenceError::InvalidScopeEffect);
        }
        require_unique(&self.artifact_refs)?;
        require_unique(&self.evidence_refs)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceRole {
    User,
    Assistant,
    Tool,
    Host,
    Imported,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceSourceKind {
    CodexHook,
    CodexExecJsonl,
    CodexSessionJsonl,
    PiHook,
    PiSessionJsonl,
    AgyHook,
    AgySessionJsonl,
    Other,
}

impl EvidenceSourceKind {
    pub const fn is_session_transcript(self) -> bool {
        matches!(
            self,
            Self::CodexSessionJsonl | Self::PiSessionJsonl | Self::AgySessionJsonl
        )
    }

    pub const fn is_host_hook(self) -> bool {
        matches!(self, Self::CodexHook | Self::PiHook | Self::AgyHook)
    }

    pub const fn hook_identity_domain(self) -> Option<&'static str> {
        match self {
            Self::CodexHook => Some("native-hook-delivery-v1"),
            Self::PiHook => Some("pi-hook-delivery-v1"),
            Self::AgyHook => Some("agy-hook-delivery-v1"),
            _ => None,
        }
    }

    pub fn matches_hook_identity_domain(self, domain: &str) -> bool {
        self.hook_identity_domain() == Some(domain)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnsupportedRecordClassification {
    UnknownRecordType,
    Reasoning,
    Binary,
    UnboundedToolOutput,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentTrust {
    UserStatement,
    Observed,
    AgentClaim,
    ImportedClaim,
    UntrustedSourceContent,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InstructionAuthority {
    None,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureCompleteness {
    Complete,
    Partial,
    Opaque,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceRevisionMode {
    Append,
    Replacement,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceArchiveMode {
    Exact,
    Redacted,
    ExternalIndexed,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceByteRange {
    pub start: u64,
    pub end: u64,
}

impl EvidenceByteRange {
    pub fn validate(&self) -> Result<(), EvidenceError> {
        if self.end <= self.start {
            return Err(EvidenceError::InvalidRange);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRedactionSpan {
    pub start: u64,
    pub end: u64,
    pub kind: String,
}

impl EvidenceRedactionSpan {
    fn validate(&self, raw_length: u64) -> Result<(), EvidenceError> {
        if self.start >= self.end || self.end > raw_length {
            return Err(EvidenceError::InvalidRange);
        }
        validate_identifier(&self.kind)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceReceipt {
    pub source_receipt_id: SourceReceiptId,
    pub source_observation_id: SourceObservationId,
    pub source_instance_id: SourceInstanceId,
    pub source_kind: EvidenceSourceKind,
    pub identity_domain: String,
    pub source_ref: String,
    pub source_session_ref: String,
    pub source_revision: SourceRevision,
    pub source_record_identity: SourceRecordIdentity,
    pub identity_strength: IdentityStrength,
    pub source_sequence: u64,
    #[serde(default)]
    pub source_sequence_origin: Option<u64>,
    pub task_id: Option<TaskId>,
    pub repository_instance_id: Option<RepositoryId>,
    pub worktree_instance_id: Option<WorktreeId>,
    pub source_byte_range: Option<EvidenceByteRange>,
    pub spool_byte_range: EvidenceByteRange,
    pub source_revision_mode: SourceRevisionMode,
    pub previous_source_revision: Option<SourceRevision>,
    pub close_watermark: Option<u64>,
    pub observation_role: ObservationRole,
    pub unsupported_record_classification: Option<UnsupportedRecordClassification>,
    pub capture_completeness: CaptureCompleteness,
    pub archive_mode: SourceArchiveMode,
    pub cas_ref: String,
    pub protected_length: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protected_presentation: Option<ProtectedPresentation>,
    pub original_length: u64,
    pub protected_secret_digest: Option<String>,
    pub redaction_spans: Vec<EvidenceRedactionSpan>,
    pub adapter_revision: u32,
    pub adapter_manifest_ref: String,
    pub eligible_event_manifest_ref: String,
    pub parser_revision: u32,
    pub canonicalization_revision: u32,
    pub detector_revision: u32,
    pub redaction_revision: u32,
    pub protection_key_generation: u64,
    pub event_time_us: i64,
    pub recorded_at_us: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_time_provenance: Option<EventTimeProvenance>,
    pub lifecycle: Option<crate::work::LaneLifecycleEvidence>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProtectedPresentation {
    Inline {
        text: String,
    },
    Preview {
        text: String,
    },
    Unavailable {
        reason: ProtectedPresentationUnavailable,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectedPresentationUnavailable {
    NonText,
}

/// Describes the timestamp's origin, not the truth of an external clock.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EventTimeProvenance {
    SourceTimestamp {
        utc_offset_seconds: i32,
        precision_us: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uncertainty_us: Option<u64>,
    },
    RecordedAtFallback,
}

impl EventTimeProvenance {
    pub fn validate(self, event_time_us: i64, recorded_at_us: i64) -> Result<(), EvidenceError> {
        let valid = event_time_us >= 0
            && recorded_at_us >= 0
            && match self {
                Self::SourceTimestamp {
                    utc_offset_seconds,
                    precision_us,
                    uncertainty_us,
                } => {
                    (-86_340..=86_340).contains(&utc_offset_seconds)
                        && utc_offset_seconds % 60 == 0
                        && matches!(
                            precision_us,
                            1 | 10 | 100 | 1_000 | 10_000 | 100_000 | 1_000_000
                        )
                        && event_time_us % i64::from(precision_us) == 0
                        && uncertainty_us.is_none_or(|value| value <= i64::MAX as u64)
                }
                Self::RecordedAtFallback => event_time_us == recorded_at_us,
            };
        if valid {
            Ok(())
        } else {
            Err(EvidenceError::Invalid)
        }
    }
}

impl SourceReceipt {
    pub fn validate(&self) -> Result<(), EvidenceError> {
        if let Some(provenance) = self.event_time_provenance {
            provenance.validate(self.event_time_us, self.recorded_at_us)?;
        }
        if let Some(presentation) = &self.protected_presentation {
            let valid = match presentation {
                ProtectedPresentation::Inline { text } => {
                    text.len() <= 1_048_576 && text.len() as u64 == self.protected_length
                }
                ProtectedPresentation::Preview { text } => {
                    text.len() <= 65_536 && (text.len() as u64) < self.protected_length
                }
                ProtectedPresentation::Unavailable { .. } => true,
            };
            if !valid {
                return Err(EvidenceError::Invalid);
            }
        }
        validate_identifier(&self.source_session_ref)?;
        validate_identifier(&self.identity_domain)?;
        validate_identifier(&self.source_ref)?;
        validate_identifier(&self.adapter_manifest_ref)?;
        validate_identifier(&self.eligible_event_manifest_ref)?;
        validate_digest(&self.cas_ref)?;
        if self.source_receipt_id
            != source_receipt_id(
                &self.source_instance_id,
                &self.source_revision,
                &self.source_record_identity,
            )?
            || self.source_observation_id
                != source_observation_id(
                    &self.source_instance_id,
                    &self.source_revision,
                    &self.source_record_identity,
                )?
            || self.protected_length == 0
            || self.original_length == 0
            || self.adapter_revision == 0
            || self.parser_revision == 0
            || self.canonicalization_revision == 0
            || self.detector_revision == 0
            || self.redaction_revision == 0
            || self.protection_key_generation == 0
            || self.event_time_us < 0
            || self.recorded_at_us < 0
            || (self.event_time_us > self.recorded_at_us && self.event_time_provenance.is_none())
            || self
                .source_sequence_origin
                .is_some_and(|origin| origin > self.source_sequence)
            || self
                .close_watermark
                .is_some_and(|close| close < self.source_sequence)
        {
            return Err(EvidenceError::Invalid);
        }
        self.spool_byte_range.validate()?;
        if let Some(range) = &self.source_byte_range {
            range.validate()?;
        }
        if self.source_revision_mode == SourceRevisionMode::Replacement
            && self.previous_source_revision.is_none()
        {
            return Err(EvidenceError::InvalidRevision);
        }
        if self.source_revision_mode == SourceRevisionMode::Append
            && self.previous_source_revision.is_some()
        {
            return Err(EvidenceError::InvalidRevision);
        }
        if self.identity_strength == IdentityStrength::SynthesizedBestEffort
            && self.capture_completeness == CaptureCompleteness::Complete
            || self.unsupported_record_classification.is_some()
                && self.capture_completeness == CaptureCompleteness::Complete
        {
            return Err(EvidenceError::InvalidCompleteness);
        }
        validate_redaction(
            self.archive_mode,
            self.original_length,
            self.protected_secret_digest.as_deref(),
            &self.redaction_spans,
        )?;
        if let Some(lifecycle) = &self.lifecycle {
            lifecycle.validate().map_err(|_| EvidenceError::Invalid)?;
            if lifecycle.adapter_manifest_ref != self.adapter_manifest_ref
                || lifecycle.eligible_event_manifest_ref != self.eligible_event_manifest_ref
                || lifecycle.host_session_id != self.source_session_ref
            {
                return Err(EvidenceError::Invalid);
            }
        }
        Ok(())
    }

    pub const fn capture_completeness(&self) -> CaptureCompleteness {
        self.capture_completeness
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceObservation {
    pub source_observation_id: SourceObservationId,
    pub source_instance_id: SourceInstanceId,
    pub source_revision: SourceRevision,
    pub source_record_identity: SourceRecordIdentity,
    pub observation_role: ObservationRole,
    pub identity_strength: IdentityStrength,
    pub payload_fingerprint: String,
    pub source_receipt_ref: SourceReceiptId,
    pub source_role: SourceRole,
    pub content_trust: ContentTrust,
    pub capture_completeness: CaptureCompleteness,
    pub adapter_revision: u32,
    pub parser_revision: u32,
    pub canonicalization_revision: u32,
    pub detector_revision: u32,
    pub redaction_revision: u32,
    pub correlation: HostCorrelationEvidence,
    pub scope_effect_claims: Vec<ScopeEffectClaim>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_local_evidence: Option<SourceLocalEvidence>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceLocalProfile {
    NativeHookV1,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceLocalNamespace {
    pub profile: SourceLocalProfile,
    pub root_session: String,
    pub thread: String,
    pub rollout: String,
}

impl SourceLocalNamespace {
    pub fn validate(&self) -> Result<(), EvidenceError> {
        for value in [&self.root_session, &self.thread, &self.rollout] {
            let parsed = uuid::Uuid::parse_str(value).map_err(|_| EvidenceError::Invalid)?;
            if parsed.to_string() != *value {
                return Err(EvidenceError::Invalid);
            }
        }
        Ok(())
    }
}

/// Immutable metadata read provenance, not current filesystem/trust authority.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceLocalNamespaceWitness {
    pub namespace: SourceLocalNamespace,
    pub transcript_path: String,
    pub filesystem_device: u64,
    pub filesystem_inode: u64,
    pub observed_file_length: u64,
    pub metadata_length: u32,
}

impl SourceLocalNamespaceWitness {
    pub fn validate(&self) -> Result<(), EvidenceError> {
        self.namespace.validate()?;
        validate_source_locator(&self.transcript_path)?;
        if self.filesystem_inode == 0
            || self.metadata_length == 0
            || self.metadata_length > 64 * 1024
            || u64::from(self.metadata_length) >= self.observed_file_length
        {
            return Err(EvidenceError::Invalid);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceLocalNativeCall {
    pub session_id: String,
    pub agent_id: Option<String>,
    pub transcript_path: Option<String>,
    pub request_id: String,
    pub turn_id: String,
    pub tool_name: String,
    pub namespace_witness: Option<SourceLocalNamespaceWitness>,
}

impl SourceLocalNativeCall {
    pub fn accepts_witness(&self, witness: &SourceLocalNamespaceWitness) -> bool {
        witness.validate().is_ok()
            && witness.namespace.root_session == self.session_id
            && self
                .agent_id
                .as_ref()
                .is_none_or(|id| *id == witness.namespace.thread)
            && self.transcript_path.as_deref() == Some(witness.transcript_path.as_str())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SourceLocalEvidence {
    NativeCall(SourceLocalNativeCall),
    NamespaceWitness {
        witness: SourceLocalNamespaceWitness,
        supported_call: SourceLocalNativeCall,
        supported_observation_refs: Vec<SourceObservationId>,
    },
}

impl SourceLocalEvidence {
    pub fn validate(&self, role: ObservationRole) -> Result<(), EvidenceError> {
        match self {
            Self::NativeCall(call) => {
                if !matches!(role, ObservationRole::Intent | ObservationRole::Result) {
                    return Err(EvidenceError::Invalid);
                }
                for value in [
                    &call.session_id,
                    &call.request_id,
                    &call.turn_id,
                    &call.tool_name,
                ] {
                    validate_identifier(value)?;
                }
                if let Some(agent) = &call.agent_id {
                    validate_identifier(agent)?;
                }
                if let Some(path) = &call.transcript_path {
                    validate_source_locator(path)?;
                }
                if call
                    .namespace_witness
                    .as_ref()
                    .is_some_and(|witness| !call.accepts_witness(witness))
                {
                    return Err(EvidenceError::Invalid);
                }
            }
            Self::NamespaceWitness {
                witness,
                supported_call,
                supported_observation_refs,
            } => {
                if role != ObservationRole::StateProbe
                    || supported_observation_refs.is_empty()
                    || supported_observation_refs.len() > 256
                {
                    return Err(EvidenceError::Invalid);
                }
                witness.validate()?;
                Self::NativeCall(supported_call.clone()).validate(ObservationRole::Intent)?;
                if !supported_call.accepts_witness(witness) {
                    return Err(EvidenceError::Invalid);
                }
                require_unique(supported_observation_refs)?;
            }
        }
        Ok(())
    }
}

fn validate_source_locator(value: &str) -> Result<(), EvidenceError> {
    if value.len() > 4096
        || !value.starts_with('/')
        || value.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(EvidenceError::Invalid);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceLocalPairingState {
    SourcePaired,
    Conflicted,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceLocalPairing {
    pub namespace: SourceLocalNamespace,
    pub request_id: String,
    pub intent_observation_refs: Vec<SourceObservationId>,
    pub result_observation_refs: Vec<SourceObservationId>,
    pub namespace_witness_refs: Vec<SourceObservationId>,
    pub state: SourceLocalPairingState,
}

impl SourceLocalPairing {
    pub fn validate(&self) -> Result<(), EvidenceError> {
        self.namespace.validate()?;
        validate_identifier(&self.request_id)?;
        for refs in [
            &self.intent_observation_refs,
            &self.result_observation_refs,
            &self.namespace_witness_refs,
        ] {
            require_unique(refs)?;
            if refs.len() > 256 {
                return Err(EvidenceError::InvalidOperation);
            }
        }
        if self.result_observation_refs.is_empty()
            || self.namespace_witness_refs.is_empty()
            || self
                .intent_observation_refs
                .iter()
                .any(|id| self.result_observation_refs.contains(id))
            || (self.state == SourceLocalPairingState::SourcePaired
                && (self.intent_observation_refs.len() != 1
                    || self.result_observation_refs.len() != 1))
        {
            return Err(EvidenceError::InvalidOperation);
        }
        Ok(())
    }
}

impl SourceObservation {
    pub fn validate(&self) -> Result<(), EvidenceError> {
        if let Some(evidence) = &self.source_local_evidence {
            evidence.validate(self.observation_role)?;
            if let SourceLocalEvidence::NativeCall(call) = evidence
                && (self.correlation.native_request_id.as_deref() != Some(call.request_id.as_str())
                    || self.correlation.exact_key().is_some())
            {
                return Err(EvidenceError::InvalidCorrelation);
            }
        }
        validate_digest(&self.payload_fingerprint)?;
        if self.source_observation_id
            != source_observation_id(
                &self.source_instance_id,
                &self.source_revision,
                &self.source_record_identity,
            )?
            || self.source_receipt_ref
                != source_receipt_id(
                    &self.source_instance_id,
                    &self.source_revision,
                    &self.source_record_identity,
                )?
            || self.adapter_revision == 0
            || self.parser_revision == 0
            || self.canonicalization_revision == 0
            || self.detector_revision == 0
            || self.redaction_revision == 0
            || (self.identity_strength == IdentityStrength::SynthesizedBestEffort
                && self.capture_completeness == CaptureCompleteness::Complete)
        {
            return Err(EvidenceError::Invalid);
        }
        self.correlation.validate()?;
        if self.correlation.pairing_role != self.observation_role
            || self.correlation.adapter_revision != self.adapter_revision
        {
            return Err(EvidenceError::InvalidCorrelation);
        }
        for claim in &self.scope_effect_claims {
            claim.validate()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostOccurrenceExactKey {
    pub occurrence_schema_version: u32,
    pub host_instance_id: String,
    pub host_trace_lineage_id: String,
    pub host_lane_key: String,
    pub canonical_event_family: CanonicalEventFamily,
    pub native_request_id: String,
    pub physical_execution_ordinal: u32,
}

impl HostOccurrenceExactKey {
    pub fn validate(&self) -> Result<(), EvidenceError> {
        if self.occurrence_schema_version == 0 || self.physical_execution_ordinal == 0 {
            return Err(EvidenceError::InvalidCorrelation);
        }
        for value in [
            &self.host_instance_id,
            &self.host_trace_lineage_id,
            &self.host_lane_key,
            &self.native_request_id,
        ] {
            validate_identifier(value)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CorrelationStrength {
    Exact,
    Ambiguous,
    Conflicted,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NormalizationState {
    SingleSource,
    Corroborated,
    Complemented,
    NormalizationConflicted,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PairingState {
    NotApplicable,
    UnmatchedIntent,
    UnmatchedResult,
    Paired,
    Conflicted,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    Read,
    Search,
    Mutate,
    Verify,
    Build,
    Launch,
    Observe,
    Integrate,
    Other,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectRole {
    Read,
    Mutate,
    Verify,
    Launch,
    Observe,
    Integrate,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FieldProvenanceEntry {
    pub field: CorrelationField,
    pub source_observation_ref: SourceObservationId,
    pub source_ref: String,
    pub evidence_ref: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostOccurrence {
    pub host_occurrence_id: HostOccurrenceId,
    pub exact_key: Option<HostOccurrenceExactKey>,
    pub host_instance_id: Option<String>,
    pub host_trace_lineage_id: Option<String>,
    pub host_lane_key: Option<String>,
    pub canonical_event_family: Option<CanonicalEventFamily>,
    pub native_request_id: Option<String>,
    pub physical_execution_ordinal: Option<u32>,
    pub correlation_strength: CorrelationStrength,
    pub source_observation_refs: Vec<SourceObservationId>,
    pub field_provenance: Vec<FieldProvenanceEntry>,
    pub normalization_state: NormalizationState,
    pub pairing_state: PairingState,
    pub possible_duplicate_group_id: Option<DuplicateGroupId>,
    pub correlation_resolver_version: u32,
    pub normalization_revision: u32,
    pub previous_normalization_revision: Option<u32>,
}

impl HostOccurrence {
    pub fn validate(&self) -> Result<(), EvidenceError> {
        if self.source_observation_refs.is_empty()
            || self.correlation_resolver_version == 0
            || self.normalization_revision == 0
            || self
                .previous_normalization_revision
                .is_some_and(|previous| {
                    previous == 0 || previous + 1 != self.normalization_revision
                })
            || (self.normalization_revision == 1 && self.previous_normalization_revision.is_some())
        {
            return Err(EvidenceError::InvalidOccurrence);
        }
        require_unique(&self.source_observation_refs)?;
        match self.correlation_strength {
            CorrelationStrength::Exact => {
                let key = self
                    .exact_key
                    .as_ref()
                    .ok_or(EvidenceError::InvalidOccurrence)?;
                key.validate()?;
                if self.host_occurrence_id != host_occurrence_id_for_exact(key)?
                    || self.host_instance_id.as_deref() != Some(&key.host_instance_id)
                    || self.host_trace_lineage_id.as_deref() != Some(&key.host_trace_lineage_id)
                    || self.host_lane_key.as_deref() != Some(&key.host_lane_key)
                    || self.canonical_event_family != Some(key.canonical_event_family)
                    || self.native_request_id.as_deref() != Some(&key.native_request_id)
                    || self.physical_execution_ordinal != Some(key.physical_execution_ordinal)
                    || self.possible_duplicate_group_id.is_some()
                {
                    return Err(EvidenceError::InvalidOccurrence);
                }
            }
            _ => {
                if self.exact_key.is_some()
                    || self.source_observation_refs.len() != 1
                    || self.host_occurrence_id
                        != host_occurrence_id_for_nonexact(
                            self.source_observation_refs[0],
                            self.correlation_strength,
                        )?
                {
                    return Err(EvidenceError::InvalidOccurrence);
                }
            }
        }
        let mut provenance = std::collections::BTreeSet::new();
        for entry in &self.field_provenance {
            if !self
                .source_observation_refs
                .contains(&entry.source_observation_ref)
                || !provenance.insert((entry.field, entry.source_observation_ref))
            {
                return Err(EvidenceError::InvalidOccurrence);
            }
            validate_identifier(&entry.source_ref)?;
            validate_identifier(&entry.evidence_ref)?;
        }
        let expected_fields = [
            (
                CorrelationField::HostInstanceId,
                self.host_instance_id.is_some(),
            ),
            (
                CorrelationField::HostTraceLineageId,
                self.host_trace_lineage_id.is_some(),
            ),
            (CorrelationField::HostLaneKey, self.host_lane_key.is_some()),
            (
                CorrelationField::CanonicalEventFamily,
                self.canonical_event_family.is_some(),
            ),
            (
                CorrelationField::NativeRequestId,
                self.native_request_id.is_some(),
            ),
            (
                CorrelationField::PhysicalExecutionOrdinal,
                self.physical_execution_ordinal.is_some(),
            ),
        ]
        .into_iter()
        .filter_map(|(field, present)| present.then_some(field))
        .collect::<std::collections::BTreeSet<_>>();
        for source in &self.source_observation_refs {
            let actual = self
                .field_provenance
                .iter()
                .filter(|entry| entry.source_observation_ref == *source)
                .map(|entry| entry.field)
                .collect::<std::collections::BTreeSet<_>>();
            if actual != expected_fields {
                return Err(EvidenceError::InvalidOccurrence);
            }
        }
        if (self.source_observation_refs.len() == 1
            && !matches!(
                self.normalization_state,
                NormalizationState::SingleSource | NormalizationState::NormalizationConflicted
            ))
            || (self.source_observation_refs.len() > 1
                && self.normalization_state == NormalizationState::SingleSource)
            || (self.correlation_strength == CorrelationStrength::Conflicted
                && self.normalization_state != NormalizationState::NormalizationConflicted)
        {
            return Err(EvidenceError::InvalidOccurrence);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Operation {
    pub operation_id: OperationId,
    pub host_occurrence_id: HostOccurrenceId,
    pub execution_lane_id: Option<ExecutionLaneId>,
    pub operation_kind: OperationKind,
    pub input_source_observation_refs: Vec<SourceObservationId>,
    pub result_source_observation_refs: Vec<SourceObservationId>,
    pub pairing_state: PairingState,
    pub scope_effect_ids: Vec<ScopeEffectId>,
    pub artifact_refs: Vec<WorkArtifactId>,
    pub operation_resolver_version: u32,
    pub operation_revision: u32,
    pub previous_operation_revision: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_local_pairing: Option<SourceLocalPairing>,
}

impl Operation {
    pub fn validate(&self) -> Result<(), EvidenceError> {
        if let Some(pairing) = &self.source_local_pairing {
            pairing.validate()?;
        }
        if self.operation_resolver_version == 0
            || self.operation_revision == 0
            || self.previous_operation_revision.is_some_and(|previous| {
                previous == 0 || previous.checked_add(1) != Some(self.operation_revision)
            })
            || (self.operation_revision == 1 && self.previous_operation_revision.is_some())
        {
            return Err(EvidenceError::InvalidOperation);
        }
        require_unique(&self.input_source_observation_refs)?;
        require_unique(&self.result_source_observation_refs)?;
        require_unique(&self.scope_effect_ids)?;
        require_unique(&self.artifact_refs)?;
        if self
            .input_source_observation_refs
            .iter()
            .any(|value| self.result_source_observation_refs.contains(value))
            || match self.pairing_state {
                PairingState::Paired => {
                    self.input_source_observation_refs.is_empty()
                        || self.result_source_observation_refs.is_empty()
                }
                PairingState::UnmatchedIntent => {
                    self.input_source_observation_refs.is_empty()
                        || !self.result_source_observation_refs.is_empty()
                }
                PairingState::UnmatchedResult => {
                    !self.input_source_observation_refs.is_empty()
                        || self.result_source_observation_refs.is_empty()
                }
                PairingState::Conflicted => {
                    self.input_source_observation_refs.len() <= 1
                        && self.result_source_observation_refs.len() <= 1
                }
                PairingState::NotApplicable => false,
            }
        {
            return Err(EvidenceError::InvalidOperation);
        }
        if self.input_source_observation_refs.is_empty()
            && self.result_source_observation_refs.is_empty()
        {
            return Err(EvidenceError::InvalidOperation);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeEffect {
    pub scope_effect_id: ScopeEffectId,
    pub operation_id: OperationId,
    pub effect_role: EffectRole,
    pub repository_instance_id: Option<RepositoryId>,
    pub worktree_instance_id: Option<WorktreeId>,
    pub pre_snapshot_id: Option<WorktreeSnapshotId>,
    pub post_snapshot_id: Option<WorktreeSnapshotId>,
    pub artifact_refs: Vec<WorkArtifactId>,
    pub evidence_refs: Vec<SourceObservationId>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconciliationProvenance {
    EmergencyMarker,
    QuarantineRecovery,
    AdmissionLedger,
    SequenceReconciliation,
    IndependentSource,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureGapMarkerEvidence {
    pub marker_id: String,
    pub reconciliation_revision: u32,
    pub predecessor_revision: Option<u32>,
    pub source_ref: String,
    pub session_ref: String,
    pub turn_ref: Option<String>,
    pub tool_ref: Option<String>,
    pub failure_reason: String,
    pub redacted_fingerprint: String,
    pub attempted_bytes: u64,
    pub last_durable_watermark: u64,
    pub provenance: ReconciliationProvenance,
    pub import_ref: String,
    pub reconciled: bool,
    pub reconciliation_refs: Vec<String>,
}

impl CaptureGapMarkerEvidence {
    pub fn validate(&self) -> Result<(), EvidenceError> {
        if self.reconciliation_revision == 0
            || self.predecessor_revision
                != self
                    .reconciliation_revision
                    .checked_sub(1)
                    .filter(|_| self.reconciliation_revision > 1)
            || self.attempted_bytes == 0
                && self.provenance != ReconciliationProvenance::QuarantineRecovery
            || self.redacted_fingerprint.len() != 64
            || !self
                .redacted_fingerprint
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || self.reconciled != !self.reconciliation_refs.is_empty()
        {
            return Err(EvidenceError::Invalid);
        }
        for value in [
            self.marker_id.as_str(),
            self.source_ref.as_str(),
            self.session_ref.as_str(),
            self.failure_reason.as_str(),
            self.import_ref.as_str(),
        ] {
            validate_identifier(value)?;
        }
        for value in self
            .turn_ref
            .iter()
            .chain(&self.tool_ref)
            .chain(&self.reconciliation_refs)
        {
            validate_identifier(value)?;
        }
        require_unique(&self.reconciliation_refs)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureOutagePositiveSource {
    HostFailureLedger,
    DaemonAdmission,
    MonotonicSequenceGap,
    IndependentSourceMismatch,
    VerifiedGapMarker,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureOutageInterval {
    pub capture_outage_interval_id: CaptureOutageIntervalId,
    pub reconciliation_revision: u32,
    pub predecessor_revision: Option<u32>,
    pub source_ref: String,
    pub session_ref: String,
    pub first_missing_sequence: u64,
    pub last_missing_sequence: u64,
    pub positive_source: CaptureOutagePositiveSource,
    pub positive_evidence_refs: Vec<String>,
    pub reconciled: bool,
    pub reconciliation_refs: Vec<String>,
}

impl CaptureOutageInterval {
    pub fn validate(&self) -> Result<(), EvidenceError> {
        if self.reconciliation_revision == 0
            || self.predecessor_revision
                != self
                    .reconciliation_revision
                    .checked_sub(1)
                    .filter(|_| self.reconciliation_revision > 1)
            || self.first_missing_sequence > self.last_missing_sequence
            || self.positive_evidence_refs.is_empty()
            || self.reconciled != !self.reconciliation_refs.is_empty()
        {
            return Err(EvidenceError::Invalid);
        }
        validate_identifier(&self.source_ref)?;
        validate_identifier(&self.session_ref)?;
        for value in self
            .positive_evidence_refs
            .iter()
            .chain(&self.reconciliation_refs)
        {
            validate_identifier(value)?;
        }
        require_unique(&self.positive_evidence_refs)?;
        require_unique(&self.reconciliation_refs)
    }
}

impl ScopeEffect {
    pub fn validate(&self) -> Result<(), EvidenceError> {
        ScopeEffectClaim {
            effect_role: self.effect_role,
            repository_instance_id: self.repository_instance_id,
            worktree_instance_id: self.worktree_instance_id,
            pre_snapshot_id: self.pre_snapshot_id,
            post_snapshot_id: self.post_snapshot_id,
            artifact_refs: self.artifact_refs.clone(),
            evidence_refs: self.evidence_refs.clone(),
        }
        .validate()
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceSurface {
    pub source_observation_revision_ref: SourceObservationId,
    pub source_role: SourceRole,
    pub content_trust: ContentTrust,
    pub instruction_authority: InstructionAuthority,
    pub task_id: Option<TaskId>,
    pub repository_instance_id: Option<RepositoryId>,
    pub worktree_instance_id: Option<WorktreeId>,
    pub event_time_us: i64,
    pub recorded_at_us: i64,
    pub source_sequence: u64,
    pub capture_completeness: CaptureCompleteness,
    pub canonicalization_version: u32,
    pub span_hash: String,
    pub projection_generation: u64,
    pub protected_text: String,
}

impl std::fmt::Debug for EvidenceSurface {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EvidenceSurface")
            .field(
                "source_observation_revision_ref",
                &self.source_observation_revision_ref,
            )
            .field("source_role", &self.source_role)
            .field("content_trust", &self.content_trust)
            .field("instruction_authority", &self.instruction_authority)
            .field("source_sequence", &self.source_sequence)
            .field("capture_completeness", &self.capture_completeness)
            .field("span_hash", &self.span_hash)
            .field("protected_text_length", &self.protected_text.len())
            .finish()
    }
}

impl EvidenceSurface {
    pub fn candidate_ref(&self) -> String {
        format!(
            "{}:{}:{}",
            self.source_observation_revision_ref, self.canonicalization_version, self.span_hash
        )
    }

    pub fn parse_candidate_ref(value: &str) -> Option<(SourceObservationId, u32, &str)> {
        let mut parts = value.rsplitn(3, ':');
        let span_hash = parts.next()?;
        validate_digest(span_hash).ok()?;
        let version_text = parts.next()?;
        let version = version_text.parse::<u32>().ok()?;
        if version == 0 || version.to_string() != version_text {
            return None;
        }
        let source = parts.next()?.parse::<SourceObservationId>().ok()?;
        Some((source, version, span_hash))
    }

    pub fn validate(&self) -> Result<(), EvidenceError> {
        if self.instruction_authority != InstructionAuthority::None
            || self.event_time_us < 0
            || self.recorded_at_us < 0
            // External event clocks may lead the capture clock; the receipt owns provenance validation.
            || self.canonicalization_version == 0
            || self.projection_generation == 0
            || self.protected_text.is_empty()
            || self.protected_text.len() > MAX_EVIDENCE_SURFACE_BYTES
        {
            return Err(EvidenceError::Invalid);
        }
        validate_digest(&self.span_hash)?;
        let expected = evidence_span_hash(
            self.source_observation_revision_ref,
            self.canonicalization_version,
            &self.protected_text,
        )?;
        if self.span_hash != hex(&expected) {
            return Err(EvidenceError::InvalidDigest);
        }
        Ok(())
    }
}

pub fn source_observation_id(
    source_instance_id: &SourceInstanceId,
    source_revision: &SourceRevision,
    source_record_identity: &SourceRecordIdentity,
) -> Result<SourceObservationId, EvidenceError> {
    Ok(SourceObservationId::from_digest(source_identity_digest(
        "source_observation_id",
        source_instance_id,
        source_revision,
        source_record_identity,
    )?))
}

pub fn source_receipt_id(
    source_instance_id: &SourceInstanceId,
    source_revision: &SourceRevision,
    source_record_identity: &SourceRecordIdentity,
) -> Result<SourceReceiptId, EvidenceError> {
    Ok(SourceReceiptId::from_digest(source_identity_digest(
        "source_receipt_id",
        source_instance_id,
        source_revision,
        source_record_identity,
    )?))
}

pub fn host_occurrence_id_for_exact(
    key: &HostOccurrenceExactKey,
) -> Result<HostOccurrenceId, EvidenceError> {
    key.validate()?;
    Ok(HostOccurrenceId::from_digest(
        sha256(
            "host_occurrence_exact_key",
            key.occurrence_schema_version,
            &CanonicalValue::Sequence(vec![
                CanonicalValue::String(key.host_instance_id.clone()),
                CanonicalValue::String(key.host_trace_lineage_id.clone()),
                CanonicalValue::String(key.host_lane_key.clone()),
                CanonicalValue::String(event_family_name(key.canonical_event_family).into()),
                CanonicalValue::String(key.native_request_id.clone()),
                CanonicalValue::Integer(i128::from(key.physical_execution_ordinal)),
            ]),
        )
        .map_err(|_| EvidenceError::Canonical)?,
    ))
}

pub fn host_occurrence_id_for_nonexact(
    observation_id: SourceObservationId,
    strength: CorrelationStrength,
) -> Result<HostOccurrenceId, EvidenceError> {
    if strength == CorrelationStrength::Exact {
        return Err(EvidenceError::InvalidOccurrence);
    }
    Ok(HostOccurrenceId::from_digest(
        sha256(
            "host_occurrence_nonexact",
            1,
            &CanonicalValue::Sequence(vec![
                CanonicalValue::String(observation_id.to_string()),
                CanonicalValue::String(correlation_strength_name(strength).into()),
            ]),
        )
        .map_err(|_| EvidenceError::Canonical)?,
    ))
}

pub fn payload_fingerprint(
    canonicalization_version: u32,
    protected_payload: &[u8],
    protected_secret_digest: Option<[u8; 32]>,
) -> Result<[u8; 32], EvidenceError> {
    let mut fingerprint = SourcePayloadFingerprint::new(
        canonicalization_version,
        protected_payload.len(),
        protected_secret_digest,
    )?;
    fingerprint.update(protected_payload)?;
    fingerprint.finish()
}

/// The existing source fingerprint, computed without owning or copying its payload.
/// Length and metadata are immutable for the lifetime of this in-process calculation.
pub struct SourcePayloadFingerprint(CanonicalBytesHasher);

impl SourcePayloadFingerprint {
    pub fn new(
        canonicalization_version: u32,
        protected_length: usize,
        protected_secret_digest: Option<[u8; 32]>,
    ) -> Result<Self, EvidenceError> {
        if canonicalization_version == 0 || protected_length == 0 {
            return Err(EvidenceError::Invalid);
        }
        let entries = [
            (
                "canonicalization_version".into(),
                CanonicalValue::Integer(i128::from(canonicalization_version)),
            ),
            (
                "protected_payload".into(),
                CanonicalValue::Bytes(Vec::new()),
            ),
            (
                "protected_secret_digest".into(),
                protected_secret_digest.map_or(CanonicalValue::Null, |value| {
                    CanonicalValue::Bytes(value.to_vec())
                }),
            ),
        ];
        CanonicalBytesHasher::new(
            "source_payload_fingerprint",
            1,
            &entries,
            "protected_payload",
            protected_length,
        )
        .map(Self)
        .map_err(|_| EvidenceError::Canonical)
    }

    pub fn update(&mut self, bytes: &[u8]) -> Result<(), EvidenceError> {
        self.0.update(bytes).map_err(|_| EvidenceError::Canonical)
    }

    pub fn finish(self) -> Result<[u8; 32], EvidenceError> {
        self.0.finish().map_err(|_| EvidenceError::Canonical)
    }
}

pub fn evidence_span_hash(
    source_observation_id: SourceObservationId,
    canonicalization_version: u32,
    protected_text: &str,
) -> Result<[u8; 32], EvidenceError> {
    if canonicalization_version == 0
        || protected_text.is_empty()
        || protected_text.len() > MAX_EVIDENCE_SURFACE_BYTES
    {
        return Err(EvidenceError::Invalid);
    }
    sha256(
        "evidence_surface_span",
        1,
        &CanonicalValue::Map(vec![
            (
                "source_observation_revision_ref".into(),
                CanonicalValue::String(source_observation_id.to_string()),
            ),
            (
                "canonicalization_version".into(),
                CanonicalValue::Integer(i128::from(canonicalization_version)),
            ),
            (
                "protected_text".into(),
                CanonicalValue::String(protected_text.to_owned()),
            ),
        ]),
    )
    .map_err(|_| EvidenceError::Canonical)
}

fn source_identity_digest(
    schema_tag: &str,
    source_instance_id: &SourceInstanceId,
    source_revision: &SourceRevision,
    source_record_identity: &SourceRecordIdentity,
) -> Result<[u8; 32], EvidenceError> {
    validate_identifier(source_instance_id.as_str())?;
    validate_identifier(source_revision.as_str())?;
    validate_identifier(source_record_identity.as_str())?;
    sha256(
        schema_tag,
        1,
        &CanonicalValue::Sequence(vec![
            CanonicalValue::String(source_instance_id.as_str().to_owned()),
            CanonicalValue::String(source_revision.as_str().to_owned()),
            CanonicalValue::String(source_record_identity.as_str().to_owned()),
        ]),
    )
    .map_err(|_| EvidenceError::Canonical)
}

fn validate_identifier(value: &str) -> Result<(), EvidenceError> {
    if value.is_empty()
        || value.len() > MAX_IDENTITY_BYTES
        || value
            .bytes()
            .any(|byte| byte == 0 || byte.is_ascii_control())
    {
        return Err(EvidenceError::InvalidIdentifier);
    }
    Ok(())
}

fn require_unique<T: Ord + Clone>(values: &[T]) -> Result<(), EvidenceError> {
    if values
        .iter()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>()
        .len()
        != values.len()
    {
        return Err(EvidenceError::Invalid);
    }
    Ok(())
}

const fn event_family_name(value: CanonicalEventFamily) -> &'static str {
    match value {
        CanonicalEventFamily::Read => "read",
        CanonicalEventFamily::Search => "search",
        CanonicalEventFamily::Mutate => "mutate",
        CanonicalEventFamily::Verify => "verify",
        CanonicalEventFamily::Build => "build",
        CanonicalEventFamily::Launch => "launch",
        CanonicalEventFamily::Observe => "observe",
        CanonicalEventFamily::Integrate => "integrate",
        CanonicalEventFamily::OtherExecutable => "other_executable",
        CanonicalEventFamily::Message => "message",
        CanonicalEventFamily::Lifecycle => "lifecycle",
    }
}

const fn correlation_strength_name(value: CorrelationStrength) -> &'static str {
    match value {
        CorrelationStrength::Exact => "exact",
        CorrelationStrength::Ambiguous => "ambiguous",
        CorrelationStrength::Conflicted => "conflicted",
        CorrelationStrength::Unavailable => "unavailable",
    }
}

fn validate_digest(value: &str) -> Result<(), EvidenceError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(EvidenceError::InvalidDigest);
    }
    Ok(())
}

fn validate_redaction(
    archive_mode: SourceArchiveMode,
    raw_length: u64,
    protected_secret_digest: Option<&str>,
    spans: &[EvidenceRedactionSpan],
) -> Result<(), EvidenceError> {
    if raw_length == 0 {
        return Err(EvidenceError::Invalid);
    }
    match archive_mode {
        SourceArchiveMode::Exact if protected_secret_digest.is_some() || !spans.is_empty() => {
            return Err(EvidenceError::InvalidRedaction);
        }
        SourceArchiveMode::Redacted if protected_secret_digest.is_none() || spans.is_empty() => {
            return Err(EvidenceError::InvalidRedaction);
        }
        SourceArchiveMode::ExternalIndexed
            if protected_secret_digest.is_some() != !spans.is_empty() =>
        {
            return Err(EvidenceError::InvalidRedaction);
        }
        _ => {}
    }
    if let Some(digest) = protected_secret_digest {
        validate_digest(digest)?;
    }
    let mut previous_end = 0;
    for span in spans {
        span.validate(raw_length)?;
        if span.start < previous_end {
            return Err(EvidenceError::InvalidRedaction);
        }
        previous_end = span.end;
    }
    Ok(())
}

pub fn hex(bytes: &[u8; 32]) -> String {
    let mut output = String::with_capacity(64);
    for byte in bytes {
        use std::fmt::Write as _;
        write!(&mut output, "{byte:02x}").expect("writing to a String cannot fail");
    }
    output
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum EvidenceError {
    #[error("evidence value is invalid")]
    Invalid,
    #[error("evidence identifier is invalid")]
    InvalidIdentifier,
    #[error("evidence byte range is invalid")]
    InvalidRange,
    #[error("evidence digest is invalid")]
    InvalidDigest,
    #[error("evidence source revision relationship is invalid")]
    InvalidRevision,
    #[error("evidence capture completeness is invalid")]
    InvalidCompleteness,
    #[error("evidence redaction metadata is invalid")]
    InvalidRedaction,
    #[error("host correlation evidence is invalid")]
    InvalidCorrelation,
    #[error("host occurrence is invalid")]
    InvalidOccurrence,
    #[error("operation is invalid")]
    InvalidOperation,
    #[error("scope effect is invalid")]
    InvalidScopeEffect,
    #[error("evidence canonical encoding failed")]
    Canonical,
}

#[cfg(test)]
mod tests {
    use super::EvidenceSourceKind;

    #[test]
    fn evidence_source_kind_pi_variants_and_helpers() {
        assert_eq!(
            serde_json::to_string(&EvidenceSourceKind::PiHook).unwrap(),
            "\"pi_hook\""
        );
        assert_eq!(
            serde_json::to_string(&EvidenceSourceKind::PiSessionJsonl).unwrap(),
            "\"pi_session_jsonl\""
        );
        assert_eq!(
            serde_json::to_string(&EvidenceSourceKind::AgyHook).unwrap(),
            "\"agy_hook\""
        );
        assert_eq!(
            serde_json::to_string(&EvidenceSourceKind::AgySessionJsonl).unwrap(),
            "\"agy_session_jsonl\""
        );
        assert!(EvidenceSourceKind::CodexSessionJsonl.is_session_transcript());
        assert!(EvidenceSourceKind::PiSessionJsonl.is_session_transcript());
        assert!(EvidenceSourceKind::AgySessionJsonl.is_session_transcript());
        assert!(!EvidenceSourceKind::CodexHook.is_session_transcript());
        assert!(!EvidenceSourceKind::PiHook.is_session_transcript());
        assert!(!EvidenceSourceKind::AgyHook.is_session_transcript());
        assert!(!EvidenceSourceKind::CodexExecJsonl.is_session_transcript());
        assert!(!EvidenceSourceKind::Other.is_session_transcript());

        assert!(EvidenceSourceKind::CodexHook.is_host_hook());
        assert!(EvidenceSourceKind::PiHook.is_host_hook());
        assert!(EvidenceSourceKind::AgyHook.is_host_hook());
        assert!(!EvidenceSourceKind::CodexSessionJsonl.is_host_hook());
        assert!(!EvidenceSourceKind::PiSessionJsonl.is_host_hook());
        assert!(!EvidenceSourceKind::AgySessionJsonl.is_host_hook());
        assert!(!EvidenceSourceKind::Other.is_host_hook());
    }
}
