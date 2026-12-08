use evertrace_capture::CaptureRecordInput;
use evertrace_codex::source_time::{ParsedSourceTimestamp, parse_source_timestamp};
use evertrace_domain::evidence::{
    CaptureCompleteness, ContentTrust, CorrelationAdmission, EvidenceByteRange, EvidenceSourceKind,
    HostCorrelationEvidence, IdentityStrength, ObservationRole, SourceRevision, SourceRevisionMode,
    SourceRole, UnsupportedRecordClassification,
};
use evertrace_store::SessionImportCurrent;
use serde::Deserialize;

use crate::session_import::{AGY_SOURCE_FORMAT, PI_SOURCE_FORMAT};

use super::SessionImportError;

#[derive(Clone, Copy)]
pub(super) struct RecordVisibility {
    pub(super) source_time: Option<ParsedSourceTimestamp>,
    pub(super) role: ObservationRole,
    pub(super) unsupported: Option<UnsupportedRecordClassification>,
    pub(super) surface_eligible: bool,
}

impl RecordVisibility {
    pub(super) const fn state_probe() -> Self {
        Self {
            source_time: None,
            role: ObservationRole::StateProbe,
            unsupported: None,
            surface_eligible: false,
        }
    }

    const fn message(surface_eligible: bool) -> Self {
        Self {
            source_time: None,
            role: ObservationRole::Message,
            unsupported: None,
            surface_eligible,
        }
    }

    const fn intent(surface_eligible: bool) -> Self {
        Self {
            source_time: None,
            role: ObservationRole::Intent,
            unsupported: None,
            surface_eligible,
        }
    }

    const fn result(surface_eligible: bool) -> Self {
        Self {
            source_time: None,
            role: ObservationRole::Result,
            unsupported: None,
            surface_eligible,
        }
    }

    const fn other(surface_eligible: bool) -> Self {
        Self {
            source_time: None,
            role: ObservationRole::Other,
            unsupported: None,
            surface_eligible,
        }
    }

    pub(super) const fn unsupported(kind: UnsupportedRecordClassification) -> Self {
        Self {
            source_time: None,
            role: ObservationRole::Other,
            unsupported: Some(kind),
            surface_eligible: false,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordKind {
    #[serde(rename = "ordinal")]
    _ordinal: Option<u64>,
    #[serde(rename = "type")]
    record_type: String,
    payload: serde_json::Value,
    timestamp: Option<String>,
    metadata: Option<ResponseMetadata>,
}

// Fixed history wire at 3d2ee51ca2d5db578f328aa75e20aa22c0197c9a:
// history/src/{lib,rollout_payload}.rs. These fields are archive metadata only;
// response items remain Other and cannot enter Message-only synthesis.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResponseMetadata {
    #[serde(default, rename = "client_authored")]
    _client_authored: bool,
    #[serde(rename = "fallback_token_limit_override")]
    _fallback_token_limit_override: Option<usize>,
    #[serde(rename = "retained_source")]
    _retained_source: Option<serde::de::IgnoredAny>,
    #[serde(rename = "user_input_order")]
    _user_input_order: Option<u64>,
    #[serde(rename = "mcp_attribution")]
    _mcp_attribution: Option<serde::de::IgnoredAny>,
}

// Closed source shapes from protocol/src/{protocol,items,user_input}.rs. Completed
// command records remain ImportedClaim evidence, not Host/Work or outcome authority.
// Unknown/complex content stays Other; no item becomes a message by resemblance.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CompletedItemEvent {
    #[serde(rename = "type")]
    _event_type: String,
    #[serde(rename = "thread_id")]
    _thread_id: String,
    #[serde(rename = "turn_id")]
    _turn_id: String,
    item: CompletedItem,
    #[serde(rename = "started_at_ms")]
    _started_at_ms: Option<i64>,
    #[serde(default, rename = "completed_at_ms")]
    _completed_at_ms: i64,
}

#[derive(Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
enum CompletedItem {
    UserMessage {
        #[serde(rename = "id")]
        _id: String,
        #[serde(rename = "client_id")]
        _client_id: Option<String>,
        content: Vec<UserText>,
    },
    AgentMessage {
        #[serde(rename = "id")]
        _id: String,
        content: Vec<AgentText>,
        #[serde(rename = "phase")]
        _phase: Option<MessagePhase>,
        #[serde(rename = "memory_citation")]
        _memory_citation: Option<MessageCitation>,
        #[serde(rename = "delivery")]
        _delivery: Option<MessageDelivery>,
        #[serde(rename = "questions")]
        _questions: Option<Vec<MessageQuestion>>,
    },
    CommandExecution {
        #[serde(rename = "id")]
        _id: String,
        #[serde(rename = "process_id")]
        _process_id: Option<String>,
        #[serde(rename = "command")]
        _command: Vec<String>,
        #[serde(rename = "cwd")]
        _cwd: String,
        #[serde(rename = "parsed_cmd")]
        _parsed_cmd: Vec<serde::de::IgnoredAny>,
        #[serde(rename = "source")]
        _source: CommandSource,
        #[serde(rename = "status")]
        _status: CommandStatus,
        #[serde(rename = "aggregated_output")]
        _aggregated_output: Option<String>,
        #[serde(rename = "exit_code")]
        _exit_code: Option<i32>,
        #[serde(rename = "duration")]
        _duration: Option<std::time::Duration>,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum CommandSource {
    Agent,
    UserShell,
    UnifiedExecStartup,
    UnifiedExecInteraction,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum CommandStatus {
    Completed,
    Failed,
    Declined,
}

// Optional display fields are source content, never authority or adoption proof.
// Shapes follow the same fixed protocol/src/{items,memory_citation}.rs wire.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageCitation {
    #[serde(rename = "entries")]
    _entries: Vec<MessageCitationEntry>,
    #[serde(rename = "rolloutIds")]
    _rollout_ids: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageCitationEntry {
    #[serde(rename = "path")]
    _path: String,
    #[serde(rename = "lineStart")]
    _line_start: u32,
    #[serde(rename = "lineEnd")]
    _line_end: u32,
    #[serde(rename = "note")]
    _note: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum MessageDelivery {
    Async,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageQuestion {
    #[serde(rename = "title")]
    _title: String,
    #[serde(rename = "options")]
    _options: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum MessagePhase {
    Commentary,
    FinalAnswer,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum UserText {
    Text {
        text: String,
        #[serde(default, rename = "text_elements")]
        _text_elements: Vec<TextElement>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TextElement {
    #[serde(rename = "byte_range")]
    _byte_range: TextByteRange,
    #[serde(rename = "placeholder")]
    _placeholder: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TextByteRange {
    #[serde(rename = "start")]
    _start: usize,
    #[serde(rename = "end")]
    _end: usize,
}

#[derive(Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
enum AgentText {
    Text { text: String },
}

fn completed_item_visibility(payload: &serde_json::Value) -> RecordVisibility {
    let role = CompletedItemEvent::deserialize(payload)
        .ok()
        .and_then(|event| match event.item {
            CompletedItem::UserMessage { content, .. } => content
                .iter()
                .any(|UserText::Text { text, .. }| !text.trim().is_empty())
                .then_some(ObservationRole::Message),
            CompletedItem::AgentMessage { content, .. } => content
                .iter()
                .any(|AgentText::Text { text }| !text.trim().is_empty())
                .then_some(ObservationRole::Message),
            CompletedItem::CommandExecution { .. } => Some(ObservationRole::Result),
        });
    match role {
        Some(role) => RecordVisibility {
            source_time: None,
            role,
            unsupported: None,
            surface_eligible: true,
        },
        None => RecordVisibility::unsupported(
            if payload["item"]["type"].as_str() == Some("Reasoning") {
                UnsupportedRecordClassification::Reasoning
            } else {
                UnsupportedRecordClassification::UnknownRecordType
            },
        ),
    }
}

pub(super) fn is_coalesceable_session_noise(
    source_format: &str,
    visibility: RecordVisibility,
) -> bool {
    if source_format == AGY_SOURCE_FORMAT && visibility.surface_eligible {
        return false;
    }
    visibility.unsupported.is_none()
        && matches!(
            visibility.role,
            ObservationRole::StateProbe | ObservationRole::Intent | ObservationRole::Result
        )
}

pub(super) fn classify_record_for_format(
    source_format: &str,
    bytes: &[u8],
) -> Result<RecordVisibility, SessionImportError> {
    if source_format == PI_SOURCE_FORMAT {
        classify_pi_record(bytes)
    } else if source_format == AGY_SOURCE_FORMAT {
        classify_agy_record(bytes)
    } else {
        classify_record(bytes)
    }
}

fn classify_agy_record(bytes: &[u8]) -> Result<RecordVisibility, SessionImportError> {
    let classified = evertrace_agy::session_import::classify_agy_record(bytes)
        .map_err(|_| SessionImportError::Unsupported)?;
    Ok(RecordVisibility {
        source_time: classified.source_time,
        role: classified.role,
        unsupported: classified.unsupported,
        surface_eligible: classified.surface_eligible,
    })
}

fn pi_content_has_non_empty_text(content: &serde_json::Value) -> bool {
    if let Some(text) = content.as_str() {
        return !text.trim().is_empty();
    }
    content.as_array().is_some_and(|blocks| {
        blocks.iter().any(|block| {
            block.get("type").and_then(serde_json::Value::as_str) == Some("text")
                && block
                    .get("text")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|text| !text.trim().is_empty())
        })
    })
}

fn classify_pi_record(bytes: &[u8]) -> Result<RecordVisibility, SessionImportError> {
    let record: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| SessionImportError::Unsupported)?;
    let record_type = record
        .get("type")
        .and_then(serde_json::Value::as_str)
        .ok_or(SessionImportError::Unsupported)?;
    let source_time = crate::capture::pi_record_source_timestamp(bytes);
    let mut visibility = match record_type {
        "session"
        | "model_change"
        | "thinking_level_change"
        | "usage"
        | "label"
        | "session_info"
        | "compaction"
        | "context_edit"
        | "custom"
        | "system" => RecordVisibility::state_probe(),
        "branch_summary" => RecordVisibility::other(
            record
                .get("summary")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|text| !text.trim().is_empty()),
        ),
        "custom_message" => RecordVisibility::other(
            record
                .get("content")
                .is_some_and(pi_content_has_non_empty_text),
        ),
        "message" => classify_pi_message(record.get("message")),
        _ => RecordVisibility::unsupported(UnsupportedRecordClassification::UnknownRecordType),
    };
    visibility.source_time = source_time;
    Ok(visibility)
}

fn classify_pi_message(message: Option<&serde_json::Value>) -> RecordVisibility {
    let Some(message) = message.and_then(serde_json::Value::as_object) else {
        return RecordVisibility::unsupported(UnsupportedRecordClassification::UnknownRecordType);
    };
    match message.get("role").and_then(serde_json::Value::as_str) {
        Some("user") => RecordVisibility::message(
            message
                .get("content")
                .is_some_and(pi_content_has_non_empty_text),
        ),
        Some("assistant") => classify_pi_assistant_content(message.get("content")),
        Some("toolResult") => RecordVisibility::result(true),
        Some("bashExecution") => {
            let excluded = message
                .get("excludeFromContext")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            RecordVisibility::result(!excluded)
        }
        Some("branchSummary") => RecordVisibility::other(
            message
                .get("summary")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|text| !text.trim().is_empty()),
        ),
        Some("custom") => RecordVisibility::other(
            message
                .get("content")
                .is_some_and(pi_content_has_non_empty_text),
        ),
        Some("compactionSummary" | "system") => RecordVisibility::state_probe(),
        _ => RecordVisibility::unsupported(UnsupportedRecordClassification::UnknownRecordType),
    }
}

fn classify_pi_assistant_content(content: Option<&serde_json::Value>) -> RecordVisibility {
    let Some(content) = content else {
        return RecordVisibility::unsupported(UnsupportedRecordClassification::UnknownRecordType);
    };
    if let Some(text) = content.as_str() {
        return if !text.trim().is_empty() {
            RecordVisibility::message(true)
        } else {
            RecordVisibility::unsupported(UnsupportedRecordClassification::UnknownRecordType)
        };
    }
    let Some(blocks) = content.as_array() else {
        return RecordVisibility::unsupported(UnsupportedRecordClassification::UnknownRecordType);
    };
    let mut has_text = false;
    let mut has_tool_call = false;
    let mut has_thinking = false;
    for block in blocks {
        match block.get("type").and_then(serde_json::Value::as_str) {
            Some("text")
                if block
                    .get("text")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|text| !text.trim().is_empty()) =>
            {
                has_text = true;
            }
            Some("toolCall") => has_tool_call = true,
            Some("thinking") => has_thinking = true,
            _ => {}
        }
    }
    if has_text {
        RecordVisibility::message(true)
    } else if has_tool_call {
        RecordVisibility::intent(true)
    } else if has_thinking {
        RecordVisibility::unsupported(UnsupportedRecordClassification::Reasoning)
    } else {
        RecordVisibility::unsupported(UnsupportedRecordClassification::UnknownRecordType)
    }
}

pub(super) fn classify_record(bytes: &[u8]) -> Result<RecordVisibility, SessionImportError> {
    let record: RecordKind =
        serde_json::from_slice(bytes).map_err(|_| SessionImportError::Unsupported)?;
    let source_time = record.timestamp.as_deref().and_then(parse_source_timestamp);
    if record.metadata.is_some() && record.record_type != "response_item" {
        return Err(SessionImportError::Unsupported);
    }
    let payload_type = record
        .payload
        .get("type")
        .and_then(serde_json::Value::as_str);
    let mut visibility = match (record.record_type.as_str(), payload_type) {
        ("session_meta" | "turn_context", _) => RecordVisibility::state_probe(),
        ("event_msg", Some("user_message" | "agent_message")) => RecordVisibility::message(true),
        ("event_msg", Some("item_completed")) => completed_item_visibility(&record.payload),
        ("response_item", Some("reasoning")) => {
            RecordVisibility::unsupported(UnsupportedRecordClassification::Reasoning)
        }
        ("response_item", Some("message")) => RecordVisibility::other(true),
        ("response_item", Some("function_call")) => RecordVisibility::intent(false),
        ("response_item", Some("function_call_output")) => RecordVisibility::result(false),
        _ => RecordVisibility::unsupported(UnsupportedRecordClassification::UnknownRecordType),
    };
    visibility.source_time = source_time;
    Ok(visibility)
}

fn import_record_id(current: &SessionImportCurrent, start: u64, end: u64) -> String {
    if current.source_instance_id.is_some() {
        format!(
            "session-import-{}-{}-{start}-{end}",
            current.source_instance(),
            current.metadata.source_revision.as_str()
        )
    } else {
        format!("session-import-{}-{start}-{end}", current.session_id)
    }
}

pub(super) fn capture_input(
    current: &SessionImportCurrent,
    line: &[u8],
    start: u64,
    end: u64,
    mode: SourceRevisionMode,
    previous: Option<&SourceRevision>,
    visibility: RecordVisibility,
) -> CaptureRecordInput {
    let (source_kind, identity_domain, adapter_manifest_ref, eligible_event_manifest_ref) =
        if current.metadata.source_format == PI_SOURCE_FORMAT {
            (
                EvidenceSourceKind::PiSessionJsonl,
                evertrace_pi::PI_IDENTITY_DOMAIN,
                "pi-session-import-v1",
                "pi-session-import-events-v1",
            )
        } else if current.metadata.source_format == AGY_SOURCE_FORMAT {
            (
                EvidenceSourceKind::AgySessionJsonl,
                evertrace_agy::AGY_IDENTITY_DOMAIN,
                "agy-session-import-v1",
                "agy-session-import-events-v1",
            )
        } else {
            (
                EvidenceSourceKind::CodexSessionJsonl,
                "codex-session-jsonl-v1",
                "codex-session-import-v1",
                "codex-session-import-events-v1",
            )
        };
    CaptureRecordInput {
        source_local_evidence: None,
        spool_record_id: Some(import_record_id(current, start, end)),
        source_observation_id_hint: None,
        source_instance_id: current.source_instance(),
        source_revision: current.metadata.source_revision.as_str().to_owned(),
        source_record_identity: Some(format!("bytes:{start}-{end}")),
        identity_strength: Some(IdentityStrength::StableSourceSequence),
        source_kind,
        identity_domain: identity_domain.into(),
        source_ref: format!("session:{}", current.session_id),
        session_ref: current.session_id.clone(),
        turn_ref: None,
        tool_ref: None,
        source_sequence: end,
        source_sequence_origin: Some(0),
        task_id: None,
        repository_instance_id: current
            .metadata
            .resolved_repository_instance_id
            .map(|id| id.to_string()),
        worktree_instance_id: current
            .metadata
            .resolved_worktree_instance_id
            .map(|id| id.to_string()),
        source_byte_range: Some(EvidenceByteRange { start, end }),
        source_revision_mode: mode,
        previous_source_revision: if mode == SourceRevisionMode::Replacement {
            previous.map(|value| value.as_str().to_owned())
        } else {
            None
        },
        close_watermark: None,
        observation_role: visibility.role,
        correlation: HostCorrelationEvidence {
            occurrence_schema_version: 1,
            host_instance_id: None,
            host_trace_lineage_id: None,
            host_lane_key: None,
            canonical_event_family: None,
            native_request_id: None,
            physical_execution_ordinal: None,
            pairing_role: visibility.role,
            field_provenance: Vec::new(),
            adapter_manifest_ref: adapter_manifest_ref.into(),
            adapter_revision: 1,
            strong_gate_receipt_ref: None,
            admission: CorrelationAdmission::Unavailable,
            partial_correlation_ref: None,
            possible_duplicate_group_id: None,
        },
        scope_effect_claims: Vec::new(),
        lifecycle: None,
        unsupported_record_classification: visibility.unsupported,
        source_role: SourceRole::Imported,
        content_trust: ContentTrust::ImportedClaim,
        capture_completeness: if visibility.unsupported.is_some() {
            CaptureCompleteness::Partial
        } else {
            CaptureCompleteness::Complete
        },
        surface_eligible: visibility.surface_eligible,
        adapter_revision: 1,
        adapter_manifest_ref: adapter_manifest_ref.into(),
        eligible_event_manifest_ref: eligible_event_manifest_ref.into(),
        parser_revision: 2,
        canonicalization_revision: 1,
        event_time_us: visibility.source_time.map(|time| time.timestamp_us),
        event_time_provenance: visibility.source_time.map(|time| time.provenance),
        raw_payload: line.to_vec(),
    }
}
