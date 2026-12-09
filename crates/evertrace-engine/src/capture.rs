use std::{
    collections::{BTreeMap, BTreeSet},
    str::FromStr,
};

use evertrace_capture::{
    CasDigest, CasStore, DurableSpool, PendingGapMarker, PendingQuarantine, RuntimeSnapshot,
    SealedFrame, decode_validated_record_body,
};
use evertrace_codex::{
    AdmissionFailureObservability as ManifestObservability, CaptureGuarantee, CodexCapabilities,
};
use evertrace_domain::evidence::{
    CaptureGapMarkerEvidence, CaptureOutageInterval, CaptureOutagePositiveSource,
    EvidenceByteRange, EvidenceSurface, IdentityStrength, ObservationRole,
    ReconciliationProvenance, SourceArchiveMode, SourceInstanceId, SourceObservation,
    SourceReceipt, SourceRevision, hex, payload_fingerprint, source_receipt_id,
};
use evertrace_domain::ids::{
    CaptureOutageIntervalId, CaptureReceiptId, CommandId, ExecutionLaneId, SourceObservationId,
};
use evertrace_domain::work::{
    AdmissionFailureObservability, CaptureReceipt, CaptureResolverInput, CoverageLevel,
    ExecutionLane, LivenessState, SequenceGap, resolve_capture,
};
use evertrace_store::search::build_evidence_surface;
use evertrace_store::{
    DirtyTargetKind, EventScope,
    IndependentSourceReconciliation as StoreIndependentSourceReconciliation, JournalCommand,
    JournalEventDraft, JournalPayload, NamedCurrentDependency, NormalizationWatermark,
    ReconciliationArtifactDescriptor, ReconciliationArtifactKind, ReconciliationArtifactOwnership,
    ReconciliationFrontier, SourceCloseRange, SourceCloseReconciliation, SourceKind,
};
use serde::Serialize;
use thiserror::Error;

use crate::{WriterActorError, WriterHandle, ingest::IngestError};

#[derive(Clone)]
pub(crate) struct VerifiedCapture {
    pub body: evertrace_capture::CaptureRecordBody,
    pub receipt: SourceReceipt,
    pub observation: SourceObservation,
    pub surface: Option<EvidenceSurface>,
    pub native_call: Option<evertrace_domain::evidence::SourceLocalNativeCall>,
}

fn sanitize_pi_payload_for_surface(protected: &[u8]) -> Option<Vec<u8>> {
    use evertrace_codex::json_scan::LenientOptStr;
    use serde::Deserialize;
    use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};
    use serde_json::{Map, Value};
    use std::borrow::Cow;

    macro_rules! pi_probe_deser {
        ($ty:ident, $kind:ident; $method:item) => {
            impl<'de> Deserialize<'de> for $ty {
                fn deserialize<D: serde::Deserializer<'de>>(
                    deserializer: D,
                ) -> Result<Self, D::Error> {
                    struct V;
                    impl<'de> Visitor<'de> for V {
                        type Value = $ty;
                        fn expecting(
                            &self,
                            f: &mut std::fmt::Formatter<'_>,
                        ) -> std::fmt::Result {
                            f.write_str("any JSON value")
                        }
                        $method
                        evertrace_codex::lenient_visitor_fallbacks!($ty(false); $kind);
                    }
                    deserializer.deserialize_any(V)
                }
            }
        };
    }

    struct PiBlockProbe(bool);
    pi_probe_deser!(PiBlockProbe, non_map;
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut is_thinking_block = false;
            let mut is_image = false;
            let mut has_data = false;
            let mut has_stripped_key = false;
            while let Some(key) = map.next_key::<Cow<'de, str>>()? {
                match key.as_ref() {
                    "type" => {
                        let val = map.next_value::<LenientOptStr<'de>>()?.0;
                        is_thinking_block = matches!(
                            val.as_deref(),
                            Some("thinking" | "redacted_thinking")
                        );
                        is_image = val.as_deref() == Some("image");
                    }
                    "thinking" | "thinkingSignature" | "signature" => {
                        map.next_value::<IgnoredAny>()?;
                        has_stripped_key = true;
                    }
                    "data" => {
                        map.next_value::<IgnoredAny>()?;
                        has_data = true;
                    }
                    _ => {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
            }
            Ok(PiBlockProbe(
                is_thinking_block || has_stripped_key || (is_image && has_data),
            ))
        }
    );

    struct PiContentArrayProbe(bool);
    pi_probe_deser!(PiContentArrayProbe, non_seq;
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut needs = false;
            while let Some(elem) = seq.next_element::<PiBlockProbe>()? {
                needs |= elem.0;
            }
            Ok(PiContentArrayProbe(needs))
        }
    );

    struct PiMessageProbe(bool);
    pi_probe_deser!(PiMessageProbe, non_map;
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut needs = false;
            while let Some(key) = map.next_key::<Cow<'de, str>>()? {
                match key.as_ref() {
                    "thinking" | "thinkingSignature" | "signature" => {
                        map.next_value::<IgnoredAny>()?;
                        needs = true;
                    }
                    "content" => needs |= map.next_value::<PiContentArrayProbe>()?.0,
                    _ => {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
            }
            Ok(PiMessageProbe(needs))
        }
    );

    struct PiSurfaceProbe(bool);
    pi_probe_deser!(PiSurfaceProbe, non_map;
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut needs = false;
            while let Some(key) = map.next_key::<Cow<'de, str>>()? {
                match key.as_ref() {
                    "content" => needs |= map.next_value::<PiContentArrayProbe>()?.0,
                    "message" => needs |= map.next_value::<PiMessageProbe>()?.0,
                    _ => {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
            }
            Ok(PiSurfaceProbe(needs))
        }
    );

    if !serde_json::from_slice::<PiSurfaceProbe>(protected).ok()?.0 {
        return None;
    }

    #[derive(Clone, Copy, Eq, PartialEq)]
    enum BlockKind {
        Thinking,
        Image,
        Other,
    }

    macro_rules! filtered_pi_fallbacks {
        ($wrap:expr; $($kind:ident),+ $(,)?) => {
            $(filtered_pi_fallbacks!(@arm $wrap; $kind);)+
        };
        (@arm $wrap:expr; scalars) => {
            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok($wrap(Value::Bool(v)))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok($wrap(Value::from(v)))
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok($wrap(Value::from(v)))
            }
            fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
                Ok($wrap(serde_json::Number::from_f64(v).map_or(Value::Null, Value::Number)))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok($wrap(Value::String(v.to_owned())))
            }
            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok($wrap(Value::String(v)))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok($wrap(Value::Null))
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok($wrap(Value::Null))
            }
        };
        (@arm $wrap:expr; seq) => {
            fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
                let arr =
                    Vec::<Value>::deserialize(serde::de::value::SeqAccessDeserializer::new(seq))?;
                Ok($wrap(Value::Array(arr)))
            }
        };
        (@arm $wrap:expr; map) => {
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                let obj = Map::<String, Value>::deserialize(
                    serde::de::value::MapAccessDeserializer::new(map),
                )?;
                Ok($wrap(Value::Object(obj)))
            }
        };
    }

    struct FilteredPiBlock {
        value: Option<Value>,
        changed: bool,
    }
    impl<'de> Deserialize<'de> for FilteredPiBlock {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = FilteredPiBlock;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("any JSON value")
                }
                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                    let mut obj = Map::new();
                    let mut kind: Option<BlockKind> = None;
                    let mut changed = false;
                    while let Some(key) = map.next_key::<String>()? {
                        match key.as_str() {
                            "thinking" | "thinkingSignature" | "signature" => {
                                map.next_value::<IgnoredAny>()?;
                                changed = true;
                            }
                            "data" if kind == Some(BlockKind::Image) => {
                                map.next_value::<IgnoredAny>()?;
                                changed = true;
                            }
                            "type" => {
                                let val = map.next_value::<Value>()?;
                                kind = match val.as_str() {
                                    Some("thinking" | "redacted_thinking") => {
                                        Some(BlockKind::Thinking)
                                    }
                                    Some("image") => Some(BlockKind::Image),
                                    _ => Some(BlockKind::Other),
                                };
                                obj.insert(key, val);
                            }
                            _ => {
                                let val = map.next_value::<Value>()?;
                                obj.insert(key, val);
                            }
                        }
                    }
                    if kind == Some(BlockKind::Thinking) {
                        return Ok(FilteredPiBlock {
                            value: None,
                            changed: true,
                        });
                    }
                    if kind == Some(BlockKind::Image) && obj.remove("data").is_some() {
                        changed = true;
                    }
                    Ok(FilteredPiBlock {
                        value: Some(Value::Object(obj)),
                        changed,
                    })
                }
                filtered_pi_fallbacks!(
                    |value| FilteredPiBlock { value: Some(value), changed: false };
                    scalars, seq
                );
            }
            deserializer.deserialize_any(V)
        }
    }

    struct FilteredPiContent {
        value: Value,
        changed: bool,
    }
    impl<'de> Deserialize<'de> for FilteredPiContent {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = FilteredPiContent;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("any JSON value")
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                    let mut out = Vec::new();
                    let mut changed = false;
                    while let Some(block) = seq.next_element::<FilteredPiBlock>()? {
                        changed |= block.changed;
                        if let Some(val) = block.value {
                            out.push(val);
                        }
                    }
                    Ok(FilteredPiContent {
                        value: Value::Array(out),
                        changed,
                    })
                }
                filtered_pi_fallbacks!(
                    |value| FilteredPiContent { value, changed: false };
                    scalars, map
                );
            }
            deserializer.deserialize_any(V)
        }
    }

    struct FilteredPiMessage {
        value: Value,
        changed: bool,
    }
    impl<'de> Deserialize<'de> for FilteredPiMessage {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = FilteredPiMessage;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("any JSON value")
                }
                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                    let mut obj = Map::new();
                    let mut changed = false;
                    while let Some(key) = map.next_key::<String>()? {
                        match key.as_str() {
                            "thinking" | "thinkingSignature" | "signature" => {
                                map.next_value::<IgnoredAny>()?;
                                changed = true;
                            }
                            "content" => {
                                let content = map.next_value::<FilteredPiContent>()?;
                                changed |= content.changed;
                                obj.insert(key, content.value);
                            }
                            _ => {
                                let val = map.next_value::<Value>()?;
                                obj.insert(key, val);
                            }
                        }
                    }
                    Ok(FilteredPiMessage {
                        value: Value::Object(obj),
                        changed,
                    })
                }
                filtered_pi_fallbacks!(
                    |value| FilteredPiMessage { value, changed: false };
                    scalars, seq
                );
            }
            deserializer.deserialize_any(V)
        }
    }

    struct FilteredPiRoot {
        root: Map<String, Value>,
        changed: bool,
    }
    impl<'de> Deserialize<'de> for FilteredPiRoot {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = FilteredPiRoot;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("Pi JSONL object")
                }
                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                    let mut root = Map::new();
                    let mut changed = false;
                    while let Some(key) = map.next_key::<String>()? {
                        match key.as_str() {
                            "content" => {
                                let content = map.next_value::<FilteredPiContent>()?;
                                changed |= content.changed;
                                root.insert(key, content.value);
                            }
                            "message" => {
                                let message = map.next_value::<FilteredPiMessage>()?;
                                changed |= message.changed;
                                root.insert(key, message.value);
                            }
                            _ => {
                                let val = map.next_value::<Value>()?;
                                root.insert(key, val);
                            }
                        }
                    }
                    Ok(FilteredPiRoot { root, changed })
                }
            }
            deserializer.deserialize_map(V)
        }
    }

    let FilteredPiRoot { root, changed } =
        serde_json::from_slice::<FilteredPiRoot>(protected).ok()?;
    changed.then(|| serde_json::to_vec(&root).ok()).flatten()
}

fn protected_presentation(
    bytes: &[u8],
    config: &evertrace_domain::config::CaptureConfig,
) -> evertrace_domain::evidence::ProtectedPresentation {
    use evertrace_domain::evidence::{ProtectedPresentation, ProtectedPresentationUnavailable};
    let Ok(text) = std::str::from_utf8(bytes) else {
        return ProtectedPresentation::Unavailable {
            reason: ProtectedPresentationUnavailable::NonText,
        };
    };
    if text
        .chars()
        .any(|value| value.is_control() && !matches!(value, '\n' | '\r' | '\t'))
    {
        return ProtectedPresentation::Unavailable {
            reason: ProtectedPresentationUnavailable::NonText,
        };
    }
    if bytes.len() as u64 <= u64::from(config.inline_payload_bytes) {
        return ProtectedPresentation::Inline {
            text: text.to_owned(),
        };
    }
    let mut end = bytes.len().min(config.preview_bytes as usize);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    for (start, _) in text.match_indices("[REDACTED]") {
        if start >= end {
            break;
        }
        if start + "[REDACTED]".len() > end {
            end = start;
            break;
        }
    }
    ProtectedPresentation::Preview {
        text: text[..end].to_owned(),
    }
}

pub(crate) fn verify_capture_frame_presented(
    frame: &SealedFrame,
    cas: &CasStore,
    remaining: &mut (u64, u64),
    presentation: Option<&evertrace_domain::config::CaptureConfig>,
) -> Result<VerifiedCapture, IngestError> {
    verify_capture_record_with_range(
        &frame.record,
        EvidenceByteRange {
            start: frame.byte_start,
            end: frame.byte_end,
        },
        cas,
        remaining,
        presentation,
    )
}

pub(crate) fn verify_capture_record(
    record: &evertrace_capture::SpoolRecord,
    cas: &CasStore,
) -> Result<VerifiedCapture, IngestError> {
    verify_capture_record_presented(record, cas, &mut (u64::MAX, u64::MAX), None)
}

pub(crate) fn verify_capture_record_presented(
    record: &evertrace_capture::SpoolRecord,
    cas: &CasStore,
    remaining: &mut (u64, u64),
    presentation: Option<&evertrace_domain::config::CaptureConfig>,
) -> Result<VerifiedCapture, IngestError> {
    verify_capture_record_with_range(
        record,
        EvidenceByteRange {
            start: 0,
            end: (record.record_body.len() as u64).max(1),
        },
        cas,
        remaining,
        presentation,
    )
}

pub(crate) fn verify_capture_external_record_presented(
    record: &evertrace_capture::SpoolRecord,
    protected_bytes: &[u8],
    presentation: Option<&evertrace_domain::config::CaptureConfig>,
) -> Result<VerifiedCapture, IngestError> {
    verify_capture_record_inner(
        record,
        EvidenceByteRange {
            start: 0,
            end: (record.record_body.len() as u64).max(1),
        },
        Some(protected_bytes),
        None,
        &mut (u64::MAX, u64::MAX),
        presentation,
    )
}

fn verify_capture_record_with_range(
    record: &evertrace_capture::SpoolRecord,
    spool_byte_range: EvidenceByteRange,
    cas: &CasStore,
    remaining: &mut (u64, u64),
    presentation: Option<&evertrace_domain::config::CaptureConfig>,
) -> Result<VerifiedCapture, IngestError> {
    verify_capture_record_inner(
        record,
        spool_byte_range,
        None,
        Some(cas),
        remaining,
        presentation,
    )
}

fn verify_capture_record_inner(
    record: &evertrace_capture::SpoolRecord,
    spool_byte_range: EvidenceByteRange,
    in_memory_protected: Option<&[u8]>,
    cas: Option<&CasStore>,
    remaining: &mut (u64, u64),
    presentation: Option<&evertrace_domain::config::CaptureConfig>,
) -> Result<VerifiedCapture, IngestError> {
    let (body, observation_id) =
        decode_validated_record_body(record).map_err(|error| match error {
            evertrace_capture::SpoolFrameError::Corrupt => IngestError::IdentityMismatch,
            _ => IngestError::InvalidRecord,
        })?;
    let cas_digest = CasDigest::from_str(&body.cas_ref).map_err(|_| IngestError::Cas)?;
    let protected: std::borrow::Cow<'_, [u8]> =
        if body.archive_mode == SourceArchiveMode::ExternalIndexed {
            let bytes = in_memory_protected.ok_or(IngestError::Cas)?;
            remaining.1 = remaining
                .1
                .checked_sub(bytes.len() as u64)
                .ok_or(IngestError::Cas)?;
            std::borrow::Cow::Borrowed(bytes)
        } else {
            let cas = cas.ok_or(IngestError::Cas)?;
            let (bytes, compressed) = cas
                .read_bounded(&cas_digest, remaining.0, remaining.1)
                .map_err(|_| IngestError::Cas)?;
            remaining.0 = remaining
                .0
                .checked_sub(compressed)
                .ok_or(IngestError::Cas)?;
            remaining.1 = remaining
                .1
                .checked_sub(bytes.len() as u64)
                .ok_or(IngestError::Cas)?;
            std::borrow::Cow::Owned(bytes)
        };
    if u64::try_from(protected.len()).map_err(|_| IngestError::InvalidRecord)?
        != body.protected_length
        || CasDigest::for_protected_bytes(&protected) != cas_digest
        || !evertrace_capture::protect::supports_revisions(
            body.detector_revision,
            body.redaction_revision,
        )
        || (matches!(
            body.archive_mode,
            SourceArchiveMode::Redacted | SourceArchiveMode::ExternalIndexed
        ) && !body.redaction_spans.is_empty()
            && protected
                .windows(b"[REDACTED]".len())
                .filter(|window| *window == b"[REDACTED]")
                .count()
                < body.redaction_spans.len())
    {
        return Err(IngestError::CasMismatch);
    }
    let skip_timestamp_reparse = in_memory_protected.is_some()
        && body.archive_mode == SourceArchiveMode::ExternalIndexed
        && body.redaction_spans.is_empty();
    if !skip_timestamp_reparse
        && matches!(
            body.event_time_provenance,
            Some(evertrace_domain::evidence::EventTimeProvenance::SourceTimestamp { .. })
        )
    {
        let timestamp = match body.source_kind {
            evertrace_domain::evidence::EvidenceSourceKind::CodexSessionJsonl => {
                evertrace_codex::source_time::record_source_timestamp(&protected)
            }
            evertrace_domain::evidence::EvidenceSourceKind::PiSessionJsonl => {
                evertrace_pi::session_import::pi_record_source_timestamp(&protected)
            }
            evertrace_domain::evidence::EvidenceSourceKind::AgySessionJsonl => {
                evertrace_agy::session_import::agy_record_source_timestamp(&protected)
            }
            _ => None,
        }
        .ok_or(IngestError::InvalidRecord)?;
        if timestamp.timestamp_us != body.event_time_us
            || Some(timestamp.provenance) != body.event_time_provenance
        {
            return Err(IngestError::InvalidRecord);
        }
    }
    let secret_digest = body
        .protected_secret_digest
        .as_deref()
        .map(parse_digest)
        .transpose()?;
    let completeness = effective_import_completeness(&body);
    let receipt_id = source_receipt_id(
        &body.source_instance_id,
        &body.source_revision,
        &body.source_record_identity,
    )
    .map_err(|_| IngestError::InvalidRecord)?;
    let skip_surface_sanitize = body.archive_mode == SourceArchiveMode::ExternalIndexed
        && (!body.surface_eligible
            || body.unsupported_record_classification.is_some()
            || !body.redaction_spans.is_empty());
    let surface_filtered = if skip_surface_sanitize {
        None
    } else {
        match body.source_kind {
            evertrace_domain::evidence::EvidenceSourceKind::PiSessionJsonl => {
                sanitize_pi_payload_for_surface(&protected)
            }
            evertrace_domain::evidence::EvidenceSourceKind::AgySessionJsonl => {
                evertrace_agy::session_import::sanitize_agy_payload_for_surface_bounded(
                    &protected,
                    evertrace_domain::evidence::MAX_EVIDENCE_SURFACE_BYTES,
                )
            }
            _ => None,
        }
    };
    let display_bytes = surface_filtered.as_deref().unwrap_or(&protected);
    let receipt = SourceReceipt {
        protected_presentation: if body.archive_mode == SourceArchiveMode::ExternalIndexed
            || surface_filtered.is_some()
        {
            None
        } else {
            presentation.map(|config| protected_presentation(&protected, config))
        },
        source_receipt_id: receipt_id,
        source_observation_id: observation_id,
        source_instance_id: body.source_instance_id.clone(),
        source_kind: body.source_kind,
        identity_domain: body.identity_domain.clone(),
        source_ref: body.source_ref.clone(),
        source_session_ref: body.source_session_ref.clone(),
        source_revision: body.source_revision.clone(),
        source_record_identity: body.source_record_identity.clone(),
        identity_strength: body.identity_strength,
        source_sequence: body.source_sequence,
        source_sequence_origin: body.source_sequence_origin,
        task_id: body.task_id,
        repository_instance_id: body.repository_instance_id,
        worktree_instance_id: body.worktree_instance_id,
        source_byte_range: body.source_byte_range.clone(),
        spool_byte_range,
        source_revision_mode: body.source_revision_mode,
        previous_source_revision: body.previous_source_revision.clone(),
        close_watermark: body.close_watermark,
        observation_role: body.observation_role,
        unsupported_record_classification: body.unsupported_record_classification,
        capture_completeness: completeness,
        archive_mode: body.archive_mode,
        cas_ref: body.cas_ref.clone(),
        protected_length: body.protected_length,
        original_length: body.original_length,
        protected_secret_digest: body.protected_secret_digest.clone(),
        redaction_spans: body.redaction_spans.clone(),
        adapter_revision: body.adapter_revision,
        adapter_manifest_ref: body.adapter_manifest_ref.clone(),
        eligible_event_manifest_ref: body.eligible_event_manifest_ref.clone(),
        parser_revision: body.parser_revision,
        canonicalization_revision: body.canonicalization_revision,
        detector_revision: body.detector_revision,
        redaction_revision: body.redaction_revision,
        protection_key_generation: body.protection_key_generation,
        event_time_us: body.event_time_us,
        recorded_at_us: body.recorded_at_us,
        event_time_provenance: body.event_time_provenance,
        lifecycle: body.lifecycle.clone(),
    };
    receipt.validate().map_err(|_| IngestError::InvalidRecord)?;
    let fingerprint =
        payload_fingerprint(body.canonicalization_revision, &protected, secret_digest)
            .map_err(|_| IngestError::InvalidRecord)?;
    let observation = SourceObservation {
        source_local_evidence: body.source_local_evidence.clone(),
        source_observation_id: observation_id,
        source_instance_id: body.source_instance_id.clone(),
        source_revision: body.source_revision.clone(),
        source_record_identity: body.source_record_identity.clone(),
        observation_role: body.observation_role,
        identity_strength: body.identity_strength,
        payload_fingerprint: hex(&fingerprint),
        source_receipt_ref: receipt_id,
        source_role: body.source_role,
        content_trust: body.content_trust,
        capture_completeness: completeness,
        adapter_revision: body.adapter_revision,
        parser_revision: body.parser_revision,
        canonicalization_revision: body.canonicalization_revision,
        detector_revision: body.detector_revision,
        redaction_revision: body.redaction_revision,
        correlation: body.correlation.clone(),
        scope_effect_claims: body.scope_effect_claims.clone(),
    };
    observation
        .validate()
        .map_err(|_| IngestError::InvalidRecord)?;
    let surface =
        build_evidence_surface(&receipt, &observation, display_bytes, body.surface_eligible)
            .map_err(|_| IngestError::InvalidRecord)?;
    let native_call = if body
        .source_kind
        .matches_hook_identity_domain(&body.identity_domain)
        && matches!(
            body.observation_role,
            evertrace_domain::evidence::ObservationRole::Intent
                | evertrace_domain::evidence::ObservationRole::Result
        ) {
        evertrace_codex::hook_input::native_call_from_raw(&protected, body.observation_role).filter(
            |call| {
                call.session_id == body.source_session_ref
                    && body.correlation.native_request_id.as_deref()
                        == Some(call.request_id.as_str())
            },
        )
    } else {
        None
    };
    if let Some(evidence) = &body.source_local_evidence {
        match evidence {
            evertrace_domain::evidence::SourceLocalEvidence::NativeCall(declared) => {
                let mut declared = declared.clone();
                declared.namespace_witness = None;
                if native_call.as_ref() != Some(&declared) {
                    return Err(IngestError::InvalidRecord);
                }
            }
            evertrace_domain::evidence::SourceLocalEvidence::NamespaceWitness { .. } => {
                let raw: evertrace_domain::evidence::SourceLocalEvidence =
                    serde_json::from_slice(&protected).map_err(|_| IngestError::InvalidRecord)?;
                if &raw != evidence {
                    return Err(IngestError::InvalidRecord);
                }
            }
        }
    }
    Ok(VerifiedCapture {
        body,
        receipt,
        observation,
        surface,
        native_call,
    })
}

fn effective_import_completeness(
    body: &evertrace_capture::CaptureRecordBody,
) -> evertrace_domain::evidence::CaptureCompleteness {
    use evertrace_domain::evidence::{
        CaptureCompleteness, ContentTrust, CorrelationAdmission, EvidenceSourceKind,
        HostCorrelationEvidence, SourceRevisionMode, SourceRole, UnsupportedRecordClassification,
    };
    if body.capture_completeness != CaptureCompleteness::Complete
        || !matches!(
            body.unsupported_record_classification,
            Some(
                UnsupportedRecordClassification::UnknownRecordType
                    | UnsupportedRecordClassification::Reasoning
            )
        )
        || body.surface_eligible
    {
        return body.capture_completeness;
    }
    let canonical_uuid = |text: &str| {
        text.len() == 36
            && text.bytes().enumerate().all(|(index, byte)| {
                if [8, 13, 18, 23].contains(&index) {
                    byte == b'-'
                } else {
                    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
                }
            })
    };
    let source = body.source_instance_id.as_str();
    let session = &body.source_session_ref;
    let source_matches = canonical_uuid(session)
        && (source == format!("codex-session:{session}")
            || source
                .strip_prefix(&format!("session-rollout:{session}:"))
                .is_some_and(canonical_uuid));
    let range_matches = body.source_byte_range.as_ref().is_some_and(|range| {
        range.start < range.end
            && range.end == body.source_sequence
            && body.source_record_identity.as_str()
                == format!("bytes:{}-{}", range.start, range.end)
    });
    // This is the exact importer v1 overclaim, after the original frame/CAS
    // checks. Preserve the durable body and identities; only derived evidence
    // is narrowed. Other contradictory Complete frames still fail validation.
    if body.source_kind == EvidenceSourceKind::CodexSessionJsonl
        && body.identity_domain == "codex-session-jsonl-v1"
        && body.source_ref == format!("session:{session}")
        && source_matches
        && range_matches
        && body.source_sequence_origin == Some(0)
        && body.identity_strength == IdentityStrength::StableSourceSequence
        && body.source_observation_id_hint.is_none()
        && body.source_revision_mode == SourceRevisionMode::Append
        && body.previous_source_revision.is_none()
        && body.close_watermark.is_none()
        && body.task_id.is_none()
        && body.repository_instance_id.is_some() == body.worktree_instance_id.is_some()
        && body.observation_role == ObservationRole::Other
        && body.source_role == SourceRole::Imported
        && body.content_trust == ContentTrust::ImportedClaim
        && body.adapter_revision == 1
        && body.parser_revision == 1
        && body.canonicalization_revision == 1
        && body.adapter_manifest_ref == "codex-session-import-v1"
        && body.eligible_event_manifest_ref == "codex-session-import-events-v1"
        && body.source_local_evidence.is_none()
        && body.scope_effect_claims.is_empty()
        && body.lifecycle.is_none()
        && body.recovery_preflight.is_none()
        && body.correlation
            == (HostCorrelationEvidence {
                occurrence_schema_version: 1,
                host_instance_id: None,
                host_trace_lineage_id: None,
                host_lane_key: None,
                canonical_event_family: None,
                native_request_id: None,
                physical_execution_ordinal: None,
                pairing_role: ObservationRole::Other,
                field_provenance: Vec::new(),
                adapter_manifest_ref: "codex-session-import-v1".into(),
                adapter_revision: 1,
                strong_gate_receipt_ref: None,
                admission: CorrelationAdmission::Unavailable,
                partial_correlation_ref: None,
                possible_duplicate_group_id: None,
            })
    {
        CaptureCompleteness::Partial
    } else {
        body.capture_completeness
    }
}

fn parse_digest(value: &str) -> Result<[u8; 32], IngestError> {
    if value.len() != 64 {
        return Err(IngestError::InvalidRecord);
    }
    let mut digest = [0_u8; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let pair = std::str::from_utf8(pair).map_err(|_| IngestError::InvalidRecord)?;
        digest[index] = u8::from_str_radix(pair, 16).map_err(|_| IngestError::InvalidRecord)?;
    }
    Ok(digest)
}

const MAX_RECONCILE_ITEMS: usize = 64;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LivenessObservation {
    pub host_session_id: String,
    pub agent_id: String,
    pub host_lane_key: String,
    pub incarnation_ref: String,
    pub state: LivenessState,
    pub evidence_ref: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReconciledEvidence {
    pub evidence_id: String,
    pub reconciliation_refs: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndependentSourceReconciliation {
    pub host_session_id: String,
    pub agent_id: String,
    pub host_lane_key: String,
    pub incarnation_ref: String,
    pub source_instance_id: SourceInstanceId,
    pub source_revision: SourceRevision,
    pub first_sequence: u64,
    pub last_sequence: u64,
    pub evidence_refs: Vec<String>,
}

pub(crate) const CAPTURE_ALGORITHM_REVISION: &str = "capture-reconciliation-v8";

#[derive(Clone)]
pub struct ReconcileInput {
    pub runtime_snapshot: RuntimeSnapshot,
    pub adapter_manifests: Vec<CodexCapabilities>,
    pub liveness: Vec<LivenessObservation>,
    pub reconciled_gaps: Vec<ReconciledEvidence>,
    pub reconciled_outages: Vec<ReconciledEvidence>,
    pub independent_source_reconciliations: Vec<IndependentSourceReconciliation>,
    pub effective_config_hash: [u8; 32],
    pub algorithm_revision: String,
    pub occurred_at_us: i64,
    pub max_items: usize,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct ReconcileProgress {
    pub inspected_source_receipts: usize,
    pub lanes_considered: usize,
    pub lane_revisions_recorded: usize,
    pub receipt_revisions_recorded: usize,
    pub gap_revisions_recorded: usize,
    pub outage_revisions_recorded: usize,
    pub operation_successors_recorded: usize,
    pub physical_normalization_recorded: usize,
    pub markers_acknowledged: usize,
    pub quarantine_acknowledged: usize,
    pub replayed: bool,
    pub no_delta: bool,
    pub frontier: u64,
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ReconcileError {
    #[error("capture reconciliation input is invalid")]
    InvalidInput,
    #[error("capture reconciliation spool state is invalid")]
    Spool,
    #[error("capture reconciliation current projection is invalid")]
    Projection,
    #[error("capture reconciliation manifest contract is missing or invalid")]
    Manifest,
    #[error("capture reconciliation domain state is invalid")]
    Domain,
    #[error("capture reconciliation journal commit failed")]
    Commit,
    #[error("capture reconciliation frontier changed; retry from a fresh snapshot")]
    StaleFrontier,
    #[error("capture reconciliation acknowledgement failed")]
    Acknowledgement,
    #[error("capture artifact acknowledgement is busy; carrier retained")]
    Busy,
}

pub async fn reconcile_once(
    input: ReconcileInput,
    writer: &WriterHandle,
) -> Result<ReconcileProgress, ReconcileError> {
    reconcile_selected(input, writer, None, None).await
}

pub async fn reconcile_observations_once(
    input: ReconcileInput,
    writer: &WriterHandle,
    observation_ids: &[SourceObservationId],
) -> Result<ReconcileProgress, ReconcileError> {
    if observation_ids.is_empty()
        || observation_ids.len() > 16
        || observation_ids
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .len()
            != observation_ids.len()
    {
        return Err(ReconcileError::InvalidInput);
    }
    reconcile_selected(input, writer, Some(observation_ids), None).await
}

pub(crate) fn pending_capture_artifacts(
    runtime: &RuntimeSnapshot,
    start: u64,
) -> Result<Vec<ReconciliationArtifactDescriptor>, ReconcileError> {
    let spool = DurableSpool::open_read_only(
        runtime.spool_dir.clone(),
        runtime
            .spool_limits()
            .map_err(|_| ReconcileError::InvalidInput)?,
    )
    .map_err(|_| ReconcileError::Spool)?;
    filesystem_artifact_descriptors(
        &spool
            .pending_gap_marker_handles(runtime.emergency_slots as usize)
            .map_err(|_| ReconcileError::Spool)?,
        &spool
            .pending_quarantine_from(1, start)
            .map_err(|_| ReconcileError::Spool)?,
    )
}

pub(crate) async fn reconcile_artifact_once(
    input: ReconcileInput,
    writer: &WriterHandle,
    artifact: &ReconciliationArtifactDescriptor,
) -> Result<ReconcileProgress, ReconcileError> {
    reconcile_selected(input, writer, None, Some(artifact)).await
}

pub(crate) fn capture_artifact_descriptor(
    runtime: &RuntimeSnapshot,
    target: &str,
) -> Result<Option<ReconciliationArtifactDescriptor>, ReconcileError> {
    let spool = DurableSpool::open_read_only(
        runtime.spool_dir.clone(),
        runtime
            .spool_limits()
            .map_err(|_| ReconcileError::InvalidInput)?,
    )
    .map_err(|_| ReconcileError::Spool)?;
    let markers = spool
        .pending_gap_marker_handles(runtime.emergency_slots as usize)
        .map_err(|_| ReconcileError::Spool)?;
    let quarantines = if target.starts_with("marker:") {
        Vec::new()
    } else {
        quarantine_for_target(&spool, target)?
    };
    Ok(filesystem_artifact_descriptors(&markers, &quarantines)?
        .into_iter()
        .find(|descriptor| capture_artifact_target(descriptor).as_deref() == Some(target)))
}

pub(crate) fn capture_artifact_target(
    descriptor: &ReconciliationArtifactDescriptor,
) -> Option<String> {
    match descriptor.kind {
        ReconciliationArtifactKind::GapMarker => descriptor
            .marker_id
            .as_ref()
            .map(|id| format!("marker:{id}")),
        ReconciliationArtifactKind::Quarantine => Some(descriptor.artifact_id.clone()),
        ReconciliationArtifactKind::Outage => None,
    }
}

pub(crate) async fn absent_capture_artifact_was_propagated(
    writer: &WriterHandle,
    target: &str,
) -> Result<bool, ReconcileError> {
    let (kind, marker_id) = if let Some(id) = target.strip_prefix("marker:") {
        (ReconciliationArtifactKind::GapMarker, id)
    } else if target.starts_with("quarantine:") {
        (ReconciliationArtifactKind::Quarantine, target)
    } else {
        return Err(ReconcileError::InvalidInput);
    };
    let context = writer
        .reconciliation_artifact_context(
            vec![ReconciliationArtifactDescriptor {
                kind,
                artifact_id: target.into(),
                marker_id: Some(marker_id.into()),
                redacted_fingerprint: None,
                source_ref: None,
                session_ref: None,
            }],
            1,
        )
        .await
        .map_err(map_reconcile_writer)?;
    if context
        .contexts
        .iter()
        .any(|context| context.ownership == ReconciliationArtifactOwnership::Conflict)
    {
        return Err(ReconcileError::Projection);
    }
    let state = CurrentCaptureState::from_dependencies(
        context
            .contexts
            .into_iter()
            .flat_map(|context| context.dependencies),
    )?;
    Ok(gap_was_propagated(&state, marker_id))
}

fn quarantine_for_target(
    spool: &DurableSpool,
    target: &str,
) -> Result<Vec<PendingQuarantine>, ReconcileError> {
    let parts = target.split(':').collect::<Vec<_>>();
    let ["quarantine", device, inode, length] = parts.as_slice() else {
        return Ok(Vec::new());
    };
    Ok(spool
        .quarantine_by_identity(
            device.parse().map_err(|_| ReconcileError::InvalidInput)?,
            inode.parse().map_err(|_| ReconcileError::InvalidInput)?,
            length.parse().map_err(|_| ReconcileError::InvalidInput)?,
        )
        .map_err(|_| ReconcileError::Spool)?
        .into_iter()
        .collect())
}

async fn reconcile_selected(
    input: ReconcileInput,
    writer: &WriterHandle,
    observation_ids: Option<&[SourceObservationId]>,
    artifact: Option<&ReconciliationArtifactDescriptor>,
) -> Result<ReconcileProgress, ReconcileError> {
    validate_reconcile_input(&input)?;
    let targeted = observation_ids.is_some();
    if targeted
        && (!input.reconciled_gaps.is_empty()
            || !input.reconciled_outages.is_empty()
            || !input.independent_source_reconciliations.is_empty())
    {
        return Err(ReconcileError::InvalidInput);
    }
    let limits = input
        .runtime_snapshot
        .spool_limits()
        .map_err(|_| ReconcileError::InvalidInput)?;
    let spool = if targeted || artifact.is_some() {
        DurableSpool::open_read_only(input.runtime_snapshot.spool_dir.clone(), limits)
            .map_err(|_| ReconcileError::Spool)?
    } else {
        DurableSpool::open(input.runtime_snapshot.spool_dir.clone(), limits)
            .map_err(|_| ReconcileError::Spool)?
            .0
    };
    let mut marker_handles = if targeted {
        Vec::new()
    } else {
        spool
            .pending_gap_marker_handles(input.runtime_snapshot.emergency_slots as usize)
            .map_err(|_| ReconcileError::Spool)?
    };
    if let Some(artifact) = artifact {
        marker_handles
            .retain(|handle| artifact.marker_id.as_deref() == Some(&handle.marker().marker_id));
    }
    let selected_artifact_context = if let Some(artifact) = artifact {
        Some(
            writer
                .reconciliation_artifact_context(vec![artifact.clone()], 1)
                .await
                .map_err(map_reconcile_writer)?,
        )
    } else {
        None
    };
    let mut current = None;
    let dirty_frontier = if let Some(context) = &selected_artifact_context {
        evertrace_store::ReconciliationFrontier {
            frontier: context.frontier,
            items: Vec::new(),
        }
    } else if let Some(observation_ids) = observation_ids {
        writer
            .reconciliation_frontier_for_observations(observation_ids.to_vec())
            .await
            .map_err(map_reconcile_writer)?
    } else {
        let snapshot = writer
            .project_current(false)
            .await
            .map_err(map_reconcile_writer)?;
        let frontier = snapshot
            .reconciliation_frontier(input.max_items)
            .map_err(|_| ReconcileError::Projection)?;
        if snapshot.frontier() != frontier.frontier {
            return Err(ReconcileError::StaleFrontier);
        }
        current = Some(snapshot);
        frontier
    };
    let quarantine_start = dirty_frontier.frontier.wrapping_add(
        u64::try_from(input.occurred_at_us).map_err(|_| ReconcileError::InvalidInput)?,
    );
    let quarantine_handles = if let Some(artifact) = artifact {
        if artifact.kind == ReconciliationArtifactKind::Quarantine {
            quarantine_for_target(&spool, &artifact.artifact_id)?
        } else {
            Vec::new()
        }
    } else if targeted {
        Vec::new()
    } else {
        spool
            .pending_quarantine_from(MAX_RECONCILE_ITEMS, quarantine_start)
            .map_err(|_| ReconcileError::Spool)?
    };
    let filesystem_descriptors =
        filesystem_artifact_descriptors(&marker_handles, &quarantine_handles)?;
    if let Some(artifact) = artifact
        && filesystem_descriptors.iter().any(|current| {
            current != artifact
                && !(current.kind == ReconciliationArtifactKind::GapMarker
                    && artifact.kind == current.kind
                    && artifact.marker_id == current.marker_id
                    && artifact.redacted_fingerprint == current.redacted_fingerprint
                    && artifact.source_ref == current.source_ref
                    && artifact.session_ref == current.session_ref)
        })
    {
        return Err(ReconcileError::Spool);
    }
    let mut lookup_descriptors = filesystem_descriptors.clone();
    let mut reconciled_gaps = input.reconciled_gaps.iter().collect::<Vec<_>>();
    reconciled_gaps.sort_by(|left, right| left.evidence_id.cmp(&right.evidence_id));
    lookup_descriptors.extend(
        reconciled_gaps
            .into_iter()
            .take(input.max_items)
            .map(|value| ReconciliationArtifactDescriptor {
                kind: ReconciliationArtifactKind::GapMarker,
                artifact_id: format!("gap-reconciliation:{}", value.evidence_id),
                marker_id: Some(value.evidence_id.clone()),
                redacted_fingerprint: None,
                session_ref: None,
                source_ref: None,
            }),
    );
    let remaining_reconciliations = input
        .max_items
        .saturating_sub(input.reconciled_gaps.len().min(input.max_items));
    let mut reconciled_outages = input.reconciled_outages.iter().collect::<Vec<_>>();
    reconciled_outages.sort_by(|left, right| left.evidence_id.cmp(&right.evidence_id));
    lookup_descriptors.extend(
        reconciled_outages
            .into_iter()
            .take(remaining_reconciliations)
            .map(|value| ReconciliationArtifactDescriptor {
                kind: ReconciliationArtifactKind::Outage,
                artifact_id: value.evidence_id.clone(),
                marker_id: None,
                redacted_fingerprint: None,
                session_ref: None,
                source_ref: None,
            }),
    );
    let artifact_frontier = if selected_artifact_context.is_some() {
        selected_artifact_context
    } else if lookup_descriptors.is_empty() {
        None
    } else {
        Some(
            writer
                .reconciliation_artifact_context(
                    lookup_descriptors.clone(),
                    lookup_descriptors.len(),
                )
                .await
                .map_err(map_reconcile_writer)?,
        )
    };
    if artifact_frontier
        .as_ref()
        .is_some_and(|frontier| frontier.frontier != dirty_frontier.frontier)
    {
        return Err(ReconcileError::StaleFrontier);
    }
    let mut dependencies = dirty_frontier
        .items
        .iter()
        .flat_map(|item| item.dependencies.clone())
        .collect::<Vec<_>>();
    if let Some(frontier) = &artifact_frontier {
        if frontier
            .contexts
            .iter()
            .any(|context| context.ownership == ReconciliationArtifactOwnership::Conflict)
        {
            return Err(ReconcileError::Projection);
        }
        dependencies.extend(
            frontier
                .contexts
                .iter()
                .flat_map(|context| context.dependencies.clone()),
        );
    }
    let mut state = CurrentCaptureState::from_dependencies(dependencies)?;
    let mut remaining = input.max_items;
    let manifests = input
        .adapter_manifests
        .iter()
        .map(|manifest| (manifest.adapter_manifest_id.clone(), manifest))
        .collect::<BTreeMap<_, _>>();
    let mut progress = ReconcileProgress {
        inspected_source_receipts: state.source_receipts.len(),
        frontier: dirty_frontier.frontier,
        ..ReconcileProgress::default()
    };
    let mut payloads = Vec::new();
    let mut pending_marker_ids = Vec::new();
    import_emergency_markers(
        &marker_handles,
        &mut state,
        &input,
        &mut payloads,
        &mut pending_marker_ids,
        &mut progress,
        &mut remaining,
    )?;
    let mut pending_quarantine_ids = Vec::new();
    import_quarantine(
        &quarantine_handles,
        &mut state,
        &input,
        &mut payloads,
        &mut pending_quarantine_ids,
        &mut progress,
        &mut remaining,
    )?;
    let explicit_targets = apply_reconciled_evidence(
        &input,
        &mut state,
        &mut payloads,
        &mut progress,
        &mut remaining,
    )?;
    let mut selected = dirty_rows(&dirty_frontier, remaining);
    remaining = remaining.saturating_sub(selected.len());
    normalize_selected_dirty(&selected, &mut state, &mut payloads, &mut progress)?;
    let observations: Vec<_> = state
        .source_receipts
        .iter()
        .map(|receipt| receipt.source_observation_id)
        .collect();
    let needs_capture_inputs = current.is_some()
        || !observations.is_empty()
            && (state
                .source_receipts
                .iter()
                .any(|receipt| receipt.lifecycle.is_some())
                || !state.host_occurrences.is_empty()
                || selected
                    .iter()
                    .any(|dirty| dirty.target_kind != DirtyTargetKind::PhysicalNormalization));
    if needs_capture_inputs {
        let snapshot = match current.as_ref() {
            Some(snapshot) => snapshot,
            None => {
                let loaded = writer
                    .project_current(false)
                    .await
                    .map_err(map_reconcile_writer)?;
                if loaded.frontier() != dirty_frontier.frontier {
                    return Err(ReconcileError::StaleFrontier);
                }
                current.insert(loaded)
            }
        };
        for dependency in snapshot
            .capture_reconciliation_inputs(observations)
            .map_err(|_| ReconcileError::Projection)?
        {
            state.absorb_dependency(dependency.map_err(|_| ReconcileError::Projection)?)?;
        }
    }
    progress.inspected_source_receipts = state.source_receipts.len();
    let source_receipts = state.source_receipts.clone();
    let groups = lane_groups(&source_receipts)?;
    let lane_ids = lane_ids_for_groups(&groups, &state)?;
    selected.retain(|dirty| dirty.target_kind == DirtyTargetKind::CaptureReconciliation);
    reconcile_lane_groups(
        LaneReconcileContext {
            input: &input,
            manifests: &manifests,
            groups: &groups,
            lane_ids: &lane_ids,
            selected_dirty: &selected,
            explicit_targets: &explicit_targets,
            pending_marker_ids: &pending_marker_ids,
            pending_quarantine_ids: &pending_quarantine_ids,
            retain_unobserved: artifact.is_some(),
        },
        &mut state,
        &mut payloads,
        &mut progress,
        &mut remaining,
    )?;
    reconcile_attempt_lanes(&state, &mut payloads, dirty_frontier.frontier)?;
    reconcile_episode_capture(&state, &mut payloads, dirty_frontier.frontier)?;
    let committed = if payloads.is_empty() {
        None
    } else {
        close_normalization_payloads(&state, &mut payloads)?;
        let command = reconciliation_command(&input, payloads)?;
        let outcome = writer
            .commit_if_frontier(command, input.occurred_at_us, dirty_frontier.frontier)
            .await;
        Some(outcome.map_err(map_reconcile_writer)?)
    };
    let after_dirty = if artifact.is_some() {
        evertrace_store::ReconciliationFrontier {
            frontier: dirty_frontier.frontier,
            items: Vec::new(),
        }
    } else if let Some(observation_ids) = observation_ids {
        writer
            .project_current(true)
            .await
            .map_err(map_reconcile_writer)?
            .reconciliation_frontier_for_observations(observation_ids)
            .map_err(|_| ReconcileError::Projection)?
    } else {
        writer
            .reconciliation_frontier(1)
            .await
            .map_err(map_reconcile_writer)?
    };
    let after_artifacts = if filesystem_descriptors.is_empty() {
        None
    } else {
        Some(
            writer
                .reconciliation_artifact_context(
                    filesystem_descriptors.clone(),
                    filesystem_descriptors.len(),
                )
                .await
                .map_err(map_reconcile_writer)?,
        )
    };
    progress.frontier = after_artifacts
        .as_ref()
        .map_or(after_dirty.frontier, |value| value.frontier);
    progress.replayed = committed.as_ref().is_some_and(|value| value.replayed);
    progress.no_delta = committed.is_none();
    let projected_state = CurrentCaptureState::from_dependencies(
        after_artifacts
            .iter()
            .flat_map(|frontier| &frontier.contexts)
            .flat_map(|context| context.dependencies.clone()),
    )?;
    if artifact.is_some()
        && marker_handles
            .iter()
            .any(|handle| gap_was_propagated(&projected_state, &handle.marker().marker_id))
    {
        // Probe while the marker still holds admission in Recovering. A failed
        // write/fsync cannot expose an apparently healthy marker-free window.
        spool
            .probe_recovery_write()
            .map_err(|_| ReconcileError::Spool)?;
    }
    for handle in marker_handles {
        let marker_id = handle.marker().marker_id.clone();
        if gap_was_propagated(&projected_state, &marker_id) {
            if artifact.is_some() {
                spool.try_acknowledge_gap_marker_handle(handle)
            } else {
                spool.acknowledge_gap_marker_handle(handle)
            }
            .map_err(|error| {
                if artifact.is_some() && error == evertrace_capture::SpoolError::Busy {
                    ReconcileError::Busy
                } else {
                    ReconcileError::Acknowledgement
                }
            })?;
            progress.markers_acknowledged += 1;
        }
    }
    for (handle, marker_id) in quarantine_handles.into_iter().zip(pending_quarantine_ids) {
        if gap_was_propagated(&projected_state, &marker_id) {
            spool
                .acknowledge_quarantine(handle)
                .map_err(|_| ReconcileError::Acknowledgement)?;
            progress.quarantine_acknowledged += 1;
        }
    }
    Ok(progress)
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct LaneIdentityKey {
    host_session_id: String,
    agent_id: String,
    host_lane_key: String,
}

impl LaneIdentityKey {
    fn from_lifecycle(value: &evertrace_domain::work::LaneLifecycleEvidence) -> Self {
        Self {
            host_session_id: value.host_session_id.clone(),
            agent_id: value.agent_id.clone(),
            host_lane_key: value.host_lane_key.clone(),
        }
    }

    fn from_lane(value: &ExecutionLane) -> Self {
        Self {
            host_session_id: value.host_session_id.clone(),
            agent_id: value.agent_id.clone(),
            host_lane_key: value.host_lane_key.clone(),
        }
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct LaneIncarnationKey {
    identity: LaneIdentityKey,
    incarnation_ref: String,
}

#[derive(Clone)]
struct DirtyRow {
    source_event_seq: u64,
    target_kind: DirtyTargetKind,
    target_id: String,
    dependencies: Vec<NamedCurrentDependency>,
}

#[derive(Default)]
struct CurrentCaptureState {
    source_receipts: Vec<SourceReceipt>,
    source_receipt_event_seq: BTreeMap<SourceObservationId, u64>,
    source_observations: BTreeMap<SourceObservationId, SourceObservation>,
    observation_event_seq: BTreeMap<SourceObservationId, u64>,
    host_occurrences: Vec<evertrace_domain::evidence::HostOccurrence>,
    operations: Vec<evertrace_domain::evidence::Operation>,
    scope_effects: Vec<evertrace_domain::evidence::ScopeEffect>,
    normalization_watermarks:
        BTreeMap<evertrace_domain::ids::SourceObservationId, NormalizationWatermark>,
    execution_lanes: BTreeMap<ExecutionLaneId, ExecutionLane>,
    execution_lane_event_seq: BTreeMap<ExecutionLaneId, u64>,
    attempts: BTreeMap<evertrace_domain::ids::AttemptId, evertrace_domain::work::Attempt>,
    episodes: BTreeMap<evertrace_domain::ids::WorkEpisodeId, evertrace_domain::work::WorkEpisode>,
    corrections: BTreeMap<
        evertrace_domain::revision::RevisionId,
        (evertrace_domain::work::SegmentationCorrection, u64),
    >,
    capture_receipts: BTreeMap<ExecutionLaneId, CaptureReceipt>,
    capture_gaps: BTreeMap<String, CaptureGapMarkerEvidence>,
    capture_outages: BTreeMap<CaptureOutageIntervalId, CaptureOutageInterval>,
    source_close_reconciliations: BTreeMap<String, SourceCloseReconciliation>,
}

impl CurrentCaptureState {
    fn from_dependencies(
        dependencies: impl IntoIterator<Item = NamedCurrentDependency>,
    ) -> Result<Self, ReconcileError> {
        let mut state = Self::default();
        let mut unique = BTreeMap::new();
        for dependency in dependencies {
            if let Some(previous) = unique.insert(dependency.row_id.clone(), dependency.clone())
                && previous != dependency
            {
                return Err(ReconcileError::Projection);
            }
        }
        for dependency in unique.into_values() {
            state.absorb_dependency(dependency)?;
        }
        Ok(state)
    }

    fn absorb_dependency(
        &mut self,
        dependency: NamedCurrentDependency,
    ) -> Result<(), ReconcileError> {
        match dependency.payload {
            JournalPayload::SegmentationCorrectionRecorded(value) => {
                self.corrections.insert(
                    value.correction_revision_id,
                    (*value, dependency.source_event_seq),
                );
            }
            JournalPayload::WorkEpisodeRecorded(value) => {
                if self
                    .episodes
                    .get(&value.episode_id)
                    .is_none_or(|current| current.revision_generation < value.revision_generation)
                {
                    self.episodes.insert(value.episode_id, *value);
                }
            }
            JournalPayload::AttemptRecorded(value) => {
                if self
                    .attempts
                    .get(&value.attempt_id)
                    .is_none_or(|current| current.revision_generation < value.revision_generation)
                {
                    self.attempts.insert(value.attempt_id, *value);
                }
            }
            JournalPayload::SourceReceiptRecorded(value) => {
                if self
                    .source_receipt_event_seq
                    .insert(value.source_observation_id, dependency.source_event_seq)
                    .is_none()
                {
                    self.source_receipts.push(*value);
                }
            }
            JournalPayload::SourceObservationRecorded(value) => {
                self.observation_event_seq
                    .insert(value.source_observation_id, dependency.source_event_seq);
                self.source_observations
                    .insert(value.source_observation_id, *value);
            }
            JournalPayload::OperationDerived(value) => {
                match self
                    .operations
                    .iter_mut()
                    .find(|current| current.operation_id == value.operation_id)
                {
                    Some(current)
                        if current.operation_revision == value.operation_revision
                            && current != value.as_ref() =>
                    {
                        return Err(ReconcileError::Projection);
                    }
                    Some(current) if current.operation_revision < value.operation_revision => {
                        *current = *value
                    }
                    Some(_) => (),
                    None => self.operations.push(*value),
                }
            }
            JournalPayload::HostOccurrenceNormalized(value) => {
                match self
                    .host_occurrences
                    .iter_mut()
                    .find(|current| current.host_occurrence_id == value.host_occurrence_id)
                {
                    Some(current)
                        if current.normalization_revision < value.normalization_revision =>
                    {
                        *current = *value
                    }
                    Some(current)
                        if current.normalization_revision == value.normalization_revision
                            && current != value.as_ref() =>
                    {
                        return Err(ReconcileError::Projection);
                    }
                    Some(_) => (),
                    None => self.host_occurrences.push(*value),
                }
            }
            JournalPayload::ScopeEffectDerived(value) => {
                if let Some(current) = self
                    .scope_effects
                    .iter()
                    .find(|effect| effect.scope_effect_id == value.scope_effect_id)
                {
                    if current != value.as_ref() {
                        return Err(ReconcileError::Projection);
                    }
                } else {
                    self.scope_effects.push(*value);
                }
            }
            JournalPayload::NormalizationWatermark(value) => {
                self.normalization_watermarks
                    .insert(value.source_observation_id, value);
            }
            JournalPayload::ExecutionLaneRecorded(value) => {
                self.execution_lane_event_seq
                    .insert(value.execution_lane_id, dependency.source_event_seq);
                self.execution_lanes.insert(value.execution_lane_id, *value);
            }
            JournalPayload::CaptureReceiptRecorded(value) => {
                self.capture_receipts
                    .insert(value.execution_lane_id, *value);
            }
            JournalPayload::CaptureGapMarkerRecorded(value) => {
                self.capture_gaps.insert(value.marker_id.clone(), *value);
            }
            JournalPayload::CaptureOutageIntervalRecorded(value) => {
                self.capture_outages
                    .insert(value.capture_outage_interval_id, *value);
            }
            JournalPayload::SourceCloseReconciliation(value) => {
                self.source_close_reconciliations
                    .insert(value.reconciliation_ref.clone(), value);
            }
            _ => {}
        }
        Ok(())
    }
}

fn filesystem_artifact_descriptors(
    markers: &[PendingGapMarker],
    quarantines: &[PendingQuarantine],
) -> Result<Vec<ReconciliationArtifactDescriptor>, ReconcileError> {
    let mut descriptors = Vec::with_capacity(markers.len() + quarantines.len());
    for handle in markers {
        let marker = handle.marker();
        let slot = handle
            .path()
            .file_name()
            .and_then(|value| value.to_str())
            .filter(|value| !value.is_empty())
            .ok_or(ReconcileError::Spool)?;
        descriptors.push(ReconciliationArtifactDescriptor {
            kind: ReconciliationArtifactKind::GapMarker,
            artifact_id: format!("gap-marker:{slot}"),
            marker_id: Some(marker.marker_id.clone()),
            redacted_fingerprint: Some(marker.redacted_fingerprint.clone()),
            session_ref: Some(marker.session_ref.clone()),
            source_ref: Some(marker.source_ref.clone()),
        });
    }
    for handle in quarantines {
        let marker_id = quarantine_marker_id(handle);
        descriptors.push(ReconciliationArtifactDescriptor {
            kind: ReconciliationArtifactKind::Quarantine,
            artifact_id: marker_id.clone(),
            marker_id: Some(marker_id),
            redacted_fingerprint: Some(handle.fingerprint().to_owned()),
            session_ref: None,
            source_ref: None,
        });
    }
    Ok(descriptors)
}

fn quarantine_marker_id(handle: &PendingQuarantine) -> String {
    format!(
        "quarantine:{}:{}:{}",
        handle.device(),
        handle.inode(),
        handle.length()
    )
}

fn validate_reconcile_input(input: &ReconcileInput) -> Result<(), ReconcileError> {
    input
        .runtime_snapshot
        .validate()
        .map_err(|_| ReconcileError::InvalidInput)?;
    if input.max_items == 0
        || input.max_items > MAX_RECONCILE_ITEMS
        || input.algorithm_revision.is_empty()
        || input.algorithm_revision.len() > 256
        || input.occurred_at_us < 0
        || input.liveness.iter().any(|value| {
            value.host_session_id.is_empty()
                || value.agent_id.is_empty()
                || value.host_lane_key.is_empty()
                || value.incarnation_ref.is_empty()
                || value.evidence_ref.is_empty()
        })
        || input
            .independent_source_reconciliations
            .iter()
            .any(|value| {
                value.host_session_id.is_empty()
                    || value.agent_id.is_empty()
                    || value.host_lane_key.is_empty()
                    || value.incarnation_ref.is_empty()
                    || value.first_sequence > value.last_sequence
                    || value.evidence_refs.is_empty()
                    || value.evidence_refs.iter().any(String::is_empty)
            })
    {
        return Err(ReconcileError::InvalidInput);
    }
    for manifest in &input.adapter_manifests {
        manifest.validate().map_err(|_| ReconcileError::Manifest)?;
    }
    Ok(())
}

fn import_emergency_markers(
    handles: &[PendingGapMarker],
    state: &mut CurrentCaptureState,
    input: &ReconcileInput,
    payloads: &mut Vec<JournalPayload>,
    pending_ids: &mut Vec<String>,
    progress: &mut ReconcileProgress,
    remaining: &mut usize,
) -> Result<(), ReconcileError> {
    for handle in handles {
        let marker = handle.marker();
        if let Some(existing) = state.capture_gaps.get(&marker.marker_id) {
            if !gap_matches_marker(existing, marker) {
                return Err(ReconcileError::Projection);
            }
            pending_ids.push(marker.marker_id.clone());
            continue;
        }
        if *remaining == 0 {
            continue;
        }
        *remaining -= 1;
        pending_ids.push(marker.marker_id.clone());
        let evidence = CaptureGapMarkerEvidence {
            marker_id: marker.marker_id.clone(),
            reconciliation_revision: 1,
            predecessor_revision: None,
            source_ref: marker.source_ref.clone(),
            session_ref: marker.session_ref.clone(),
            turn_ref: marker.turn_ref.clone(),
            tool_ref: marker.tool_ref.clone(),
            failure_reason: format!("{:?}", marker.failure_reason).to_ascii_lowercase(),
            redacted_fingerprint: marker.redacted_fingerprint.clone(),
            attempted_bytes: marker.attempted_bytes,
            last_durable_watermark: marker.last_durable_watermark,
            provenance: ReconciliationProvenance::EmergencyMarker,
            import_ref: handle.path().display().to_string(),
            reconciled: false,
            reconciliation_refs: Vec::new(),
        };
        evidence.validate().map_err(|_| ReconcileError::Domain)?;
        payloads.push(JournalPayload::CaptureGapMarkerRecorded(Box::new(
            evidence.clone(),
        )));
        state
            .capture_gaps
            .insert(evidence.marker_id.clone(), evidence);
        progress.gap_revisions_recorded += 1;
        if payloads.len() > input.max_items.saturating_mul(8) {
            return Err(ReconcileError::InvalidInput);
        }
    }
    Ok(())
}

fn import_quarantine(
    handles: &[PendingQuarantine],
    state: &mut CurrentCaptureState,
    input: &ReconcileInput,
    payloads: &mut Vec<JournalPayload>,
    pending_ids: &mut Vec<String>,
    progress: &mut ReconcileProgress,
    remaining: &mut usize,
) -> Result<(), ReconcileError> {
    for handle in handles {
        let marker_id = quarantine_marker_id(handle);
        if let Some(existing) = state.capture_gaps.get(&marker_id) {
            if existing.redacted_fingerprint != handle.fingerprint()
                || existing.provenance != ReconciliationProvenance::QuarantineRecovery
                || existing.attempted_bytes != handle.length()
            {
                return Err(ReconcileError::Projection);
            }
            pending_ids.push(marker_id);
            continue;
        }
        if *remaining == 0 {
            continue;
        }
        *remaining -= 1;
        pending_ids.push(marker_id.clone());
        let evidence = CaptureGapMarkerEvidence {
            marker_id: marker_id.clone(),
            reconciliation_revision: 1,
            predecessor_revision: None,
            source_ref: "durable-spool".into(),
            session_ref: "unresolved-quarantine".into(),
            turn_ref: None,
            tool_ref: None,
            failure_reason: "corrupt-sealed-segment".into(),
            redacted_fingerprint: handle.fingerprint().to_owned(),
            attempted_bytes: handle.length(),
            last_durable_watermark: 0,
            provenance: ReconciliationProvenance::QuarantineRecovery,
            import_ref: handle.path().display().to_string(),
            reconciled: false,
            reconciliation_refs: Vec::new(),
        };
        evidence.validate().map_err(|_| ReconcileError::Domain)?;
        payloads.push(JournalPayload::CaptureGapMarkerRecorded(Box::new(
            evidence.clone(),
        )));
        state.capture_gaps.insert(marker_id, evidence);
        progress.gap_revisions_recorded += 1;
        if payloads.len() > input.max_items.saturating_mul(8) {
            return Err(ReconcileError::InvalidInput);
        }
    }
    Ok(())
}

fn gap_matches_marker(
    evidence: &CaptureGapMarkerEvidence,
    marker: &evertrace_capture::CaptureGapMarker,
) -> bool {
    evidence.source_ref == marker.source_ref
        && evidence.session_ref == marker.session_ref
        && evidence.turn_ref == marker.turn_ref
        && evidence.tool_ref == marker.tool_ref
        && evidence.failure_reason == format!("{:?}", marker.failure_reason).to_ascii_lowercase()
        && evidence.redacted_fingerprint == marker.redacted_fingerprint
        && evidence.attempted_bytes == marker.attempted_bytes
        && evidence.last_durable_watermark == marker.last_durable_watermark
        && evidence.provenance == ReconciliationProvenance::EmergencyMarker
}

fn apply_reconciled_evidence(
    input: &ReconcileInput,
    state: &mut CurrentCaptureState,
    payloads: &mut Vec<JournalPayload>,
    progress: &mut ReconcileProgress,
    remaining: &mut usize,
) -> Result<BTreeSet<LaneIdentityKey>, ReconcileError> {
    let mut targets = BTreeSet::new();
    let mut gaps = input.reconciled_gaps.iter().collect::<Vec<_>>();
    gaps.sort_by(|left, right| left.evidence_id.cmp(&right.evidence_id));
    for resolved in gaps {
        if *remaining == 0 {
            break;
        }
        *remaining -= 1;
        let Some(current) = state.capture_gaps.get(&resolved.evidence_id).cloned() else {
            return Err(ReconcileError::InvalidInput);
        };
        targets.extend(identities_for_gap(state, &current));
        if current.reconciled {
            continue;
        }
        let mut successor = current;
        successor.reconciliation_revision += 1;
        successor.predecessor_revision = Some(successor.reconciliation_revision - 1);
        successor.reconciled = true;
        successor.reconciliation_refs = resolved.reconciliation_refs.clone();
        successor.validate().map_err(|_| ReconcileError::Domain)?;
        payloads.push(JournalPayload::CaptureGapMarkerRecorded(Box::new(
            successor.clone(),
        )));
        state
            .capture_gaps
            .insert(resolved.evidence_id.clone(), successor);
        progress.gap_revisions_recorded += 1;
    }
    let mut outages = input.reconciled_outages.iter().collect::<Vec<_>>();
    outages.sort_by(|left, right| left.evidence_id.cmp(&right.evidence_id));
    for resolved in outages {
        if *remaining == 0 {
            break;
        }
        *remaining -= 1;
        let id = CaptureOutageIntervalId::from_str(&resolved.evidence_id)
            .map_err(|_| ReconcileError::InvalidInput)?;
        let Some(current) = state.capture_outages.get(&id).cloned() else {
            return Err(ReconcileError::InvalidInput);
        };
        targets.extend(identities_for_outage(state, &current));
        if current.reconciled {
            continue;
        }
        let mut successor = current;
        successor.reconciliation_revision += 1;
        successor.predecessor_revision = Some(successor.reconciliation_revision - 1);
        successor.reconciled = true;
        successor.reconciliation_refs = resolved.reconciliation_refs.clone();
        successor.validate().map_err(|_| ReconcileError::Domain)?;
        payloads.push(JournalPayload::CaptureOutageIntervalRecorded(Box::new(
            successor.clone(),
        )));
        state.capture_outages.insert(id, successor);
        progress.outage_revisions_recorded += 1;
    }
    Ok(targets)
}

fn normalize_selected_dirty(
    selected: &[DirtyRow],
    state: &mut CurrentCaptureState,
    payloads: &mut Vec<JournalPayload>,
    progress: &mut ReconcileProgress,
) -> Result<(), ReconcileError> {
    let physical = selected
        .iter()
        .filter(|dirty| dirty.target_kind == DirtyTargetKind::PhysicalNormalization)
        .collect::<Vec<_>>();
    if physical.is_empty() {
        return Ok(());
    }
    let normalization_state = CurrentCaptureState::from_dependencies(
        physical
            .iter()
            .flat_map(|dirty| dirty.dependencies.iter().cloned()),
    )?;
    let selected_ids = physical
        .iter()
        .map(|dirty| SourceObservationId::from_str(&dirty.target_id))
        .collect::<Result<BTreeSet<_>, _>>()
        .map_err(|_| ReconcileError::Projection)?;
    let previous = crate::NormalizationSnapshot {
        occurrences: normalization_state.host_occurrences.clone(),
        operations: normalization_state.operations.clone(),
        scope_effects: normalization_state.scope_effects.clone(),
    };
    let mut ordered_observations = normalization_state
        .source_observations
        .values()
        .cloned()
        .collect::<Vec<_>>();
    ordered_observations.sort_by_key(|value| {
        normalization_state.observation_event_seq[&value.source_observation_id]
    });
    let normalized = crate::PhysicalNormalizer::new(1)
        .map_err(|_| ReconcileError::Domain)?
        .normalize(
            &ordered_observations,
            (!previous.occurrences.is_empty()).then_some(&previous),
        )
        .map_err(|_| ReconcileError::Domain)?;
    for occurrence in &normalized.occurrences {
        let changed = normalization_state
            .host_occurrences
            .iter()
            .find(|current| current.host_occurrence_id == occurrence.host_occurrence_id)
            != Some(occurrence);
        if changed {
            payloads.push(JournalPayload::HostOccurrenceNormalized(Box::new(
                occurrence.clone(),
            )));
            progress.physical_normalization_recorded += 1;
        }
    }
    for operation in &normalized.operations {
        let changed = normalization_state
            .operations
            .iter()
            .find(|current| current.operation_id == operation.operation_id)
            != Some(operation);
        if changed {
            payloads.push(JournalPayload::OperationDerived(Box::new(
                operation.clone(),
            )));
            progress.physical_normalization_recorded += 1;
        }
    }
    for effect in &normalized.scope_effects {
        if !normalization_state
            .scope_effects
            .iter()
            .any(|current| current == effect)
        {
            payloads.push(JournalPayload::ScopeEffectDerived(Box::new(effect.clone())));
            progress.physical_normalization_recorded += 1;
        }
    }
    let mut completed_ids = selected_ids;
    completed_ids.extend(
        normalized
            .occurrences
            .iter()
            .flat_map(|value| value.source_observation_refs.iter())
            .filter(|id| !state.normalization_watermarks.contains_key(id))
            .copied(),
    );
    for id in completed_ids {
        let occurrence = normalized
            .occurrences
            .iter()
            .find(|value| value.source_observation_refs.contains(&id))
            .ok_or(ReconcileError::Domain)?;
        if !payloads.iter().any(|payload| matches!(payload,
            JournalPayload::HostOccurrenceNormalized(value) if value.host_occurrence_id == occurrence.host_occurrence_id)) {
            payloads.push(JournalPayload::HostOccurrenceNormalized(Box::new(occurrence.clone())));
        }
        let watermark = NormalizationWatermark {
            source_observation_id: id,
            resolver_version: 1,
        };
        state.normalization_watermarks.insert(id, watermark.clone());
        payloads.push(JournalPayload::NormalizationWatermark(watermark));
    }
    for occurrence in normalized.occurrences {
        state
            .host_occurrences
            .retain(|current| current.host_occurrence_id != occurrence.host_occurrence_id);
        state.host_occurrences.push(occurrence);
    }
    for operation in normalized.operations {
        state
            .operations
            .retain(|current| current.operation_id != operation.operation_id);
        state.operations.push(operation);
    }
    for effect in normalized.scope_effects {
        state
            .scope_effects
            .retain(|current| current.scope_effect_id != effect.scope_effect_id);
        state.scope_effects.push(effect);
    }
    Ok(())
}

fn close_normalization_payloads(
    state: &CurrentCaptureState,
    payloads: &mut Vec<JournalPayload>,
) -> Result<(), ReconcileError> {
    let operations = payloads
        .iter()
        .filter_map(|payload| match payload {
            JournalPayload::OperationDerived(value) => Some(value.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    for operation in operations {
        let occurrence = state
            .host_occurrences
            .iter()
            .find(|value| value.host_occurrence_id == operation.host_occurrence_id)
            .ok_or(ReconcileError::Projection)?;
        if !payloads.iter().any(|payload| matches!(payload,
            JournalPayload::HostOccurrenceNormalized(value) if value.host_occurrence_id == occurrence.host_occurrence_id)) {
            payloads.push(JournalPayload::HostOccurrenceNormalized(Box::new(occurrence.clone())));
        }
        for id in &operation.scope_effect_ids {
            if !payloads.iter().any(|payload| {
                matches!(payload,
                JournalPayload::ScopeEffectDerived(value) if value.scope_effect_id == *id)
            }) {
                let effect = state
                    .scope_effects
                    .iter()
                    .find(|value| value.scope_effect_id == *id)
                    .ok_or(ReconcileError::Projection)?;
                payloads.push(JournalPayload::ScopeEffectDerived(Box::new(effect.clone())));
            }
        }
        if !payloads.iter().any(|payload| {
            matches!(payload,
            JournalPayload::NormalizationWatermark(value)
                if occurrence.source_observation_refs.contains(&value.source_observation_id))
        }) {
            let watermark = occurrence
                .source_observation_refs
                .iter()
                .find_map(|id| state.normalization_watermarks.get(id))
                .ok_or(ReconcileError::Projection)?;
            payloads.push(JournalPayload::NormalizationWatermark(watermark.clone()));
        }
    }
    Ok(())
}

fn lane_groups(
    receipts: &[SourceReceipt],
) -> Result<BTreeMap<LaneIncarnationKey, Vec<SourceReceipt>>, ReconcileError> {
    let mut groups = BTreeMap::<LaneIncarnationKey, Vec<SourceReceipt>>::new();
    for receipt in receipts {
        if let Some(lifecycle) = &receipt.lifecycle {
            groups
                .entry(LaneIncarnationKey {
                    identity: LaneIdentityKey::from_lifecycle(lifecycle),
                    incarnation_ref: lifecycle_incarnation_ref(
                        lifecycle,
                        receipt.source_observation_id,
                    ),
                })
                .or_default()
                .push(receipt.clone());
        }
    }
    for values in groups.values_mut() {
        values.sort_by(|left, right| {
            let left_lifecycle = left.lifecycle.as_ref().expect("filtered lifecycle");
            let right_lifecycle = right.lifecycle.as_ref().expect("filtered lifecycle");
            left_lifecycle
                .lane_sequence
                .cmp(&right_lifecycle.lane_sequence)
                .then_with(|| left.recorded_at_us.cmp(&right.recorded_at_us))
                .then_with(|| {
                    left.source_observation_id
                        .to_string()
                        .cmp(&right.source_observation_id.to_string())
                })
        });
    }
    Ok(groups)
}

fn lifecycle_incarnation_ref(
    lifecycle: &evertrace_domain::work::LaneLifecycleEvidence,
    source_observation_id: SourceObservationId,
) -> String {
    lifecycle
        .incarnation_ref
        .clone()
        .unwrap_or_else(|| format!("source-observation:{source_observation_id}"))
}

fn lane_ids_for_groups(
    groups: &BTreeMap<LaneIncarnationKey, Vec<SourceReceipt>>,
    state: &CurrentCaptureState,
) -> Result<BTreeMap<LaneIncarnationKey, ExecutionLaneId>, ReconcileError> {
    let mut existing = BTreeMap::new();
    for lane in state.execution_lanes.values() {
        let key = LaneIncarnationKey {
            identity: LaneIdentityKey::from_lane(lane),
            incarnation_ref: lane.incarnation_ref.clone(),
        };
        if existing.insert(key, lane.execution_lane_id).is_some() {
            return Err(ReconcileError::Projection);
        }
    }
    Ok(groups
        .keys()
        .map(|key| {
            (
                key.clone(),
                existing
                    .get(key)
                    .copied()
                    .unwrap_or_else(ExecutionLaneId::new_v7),
            )
        })
        .collect())
}

fn identities_for_gap(
    state: &CurrentCaptureState,
    gap: &CaptureGapMarkerEvidence,
) -> BTreeSet<LaneIdentityKey> {
    state
        .source_receipts
        .iter()
        .filter(|receipt| gap_affects_receipt(gap, receipt))
        .filter_map(|receipt| receipt.lifecycle.as_ref())
        .map(LaneIdentityKey::from_lifecycle)
        .collect()
}

fn identities_for_outage(
    state: &CurrentCaptureState,
    outage: &CaptureOutageInterval,
) -> BTreeSet<LaneIdentityKey> {
    state
        .source_receipts
        .iter()
        .filter(|receipt| {
            receipt.source_session_ref == outage.session_ref
                && source_revision_ref_for(receipt) == outage.source_ref
        })
        .filter_map(|receipt| receipt.lifecycle.as_ref())
        .map(LaneIdentityKey::from_lifecycle)
        .collect()
}

fn gap_affects_receipt(gap: &CaptureGapMarkerEvidence, receipt: &SourceReceipt) -> bool {
    gap.session_ref == receipt.source_session_ref
        && (gap.source_ref == receipt.source_ref
            || gap.source_ref == source_revision_ref_for(receipt))
}

fn source_revision_ref_for(receipt: &SourceReceipt) -> String {
    format!(
        "{}@{}",
        receipt.source_instance_id.as_str(),
        receipt.source_revision.as_str()
    )
}

fn group_for_observation(
    groups: &BTreeMap<LaneIncarnationKey, Vec<SourceReceipt>>,
    observation_id: SourceObservationId,
) -> Option<&LaneIncarnationKey> {
    groups.iter().find_map(|(key, receipts)| {
        receipts
            .iter()
            .any(|receipt| receipt.source_observation_id == observation_id)
            .then_some(key)
    })
}

fn dirty_rows(frontier: &ReconciliationFrontier, limit: usize) -> Vec<DirtyRow> {
    frontier
        .items
        .iter()
        .take(limit)
        .map(|item| DirtyRow {
            source_event_seq: item.source_event_seq,
            target_kind: item.target_kind,
            target_id: item.target_id.clone(),
            dependencies: item.dependencies.clone(),
        })
        .collect()
}

#[derive(Clone)]
struct ManifestEvaluation<'a> {
    manifests: Vec<&'a CodexCapabilities>,
    coverage: Vec<CoverageLevel>,
    child_session_id: Option<String>,
}

fn evaluate_manifests<'a>(
    receipts: &[&SourceReceipt],
    manifests: &'a BTreeMap<String, &'a CodexCapabilities>,
) -> Result<ManifestEvaluation<'a>, ReconcileError> {
    let ids = receipts
        .iter()
        .map(|receipt| receipt.adapter_manifest_ref.as_str())
        .collect::<BTreeSet<_>>();
    let child_ids = receipts
        .iter()
        .filter_map(|receipt| receipt.lifecycle.as_ref())
        .filter_map(|lifecycle| lifecycle.child_session_id.clone())
        .collect::<BTreeSet<_>>();
    let child_session_id = (child_ids.len() == 1)
        .then(|| child_ids.iter().next().cloned())
        .flatten();
    let mut values = Vec::new();
    let mut coverage = Vec::new();
    for id in ids {
        let manifest = manifests.get(id).copied().ok_or(ReconcileError::Manifest)?;
        manifest.validate().map_err(|_| ReconcileError::Manifest)?;
        coverage.push(match manifest.capture_guarantee {
            CaptureGuarantee::Opaque => CoverageLevel::Opaque,
            CaptureGuarantee::Partial => CoverageLevel::Partial,
            CaptureGuarantee::Full => CoverageLevel::Full,
        });
        values.push(manifest);
    }
    Ok(ManifestEvaluation {
        manifests: values,
        coverage,
        child_session_id,
    })
}

fn effective_lifecycle(
    key: &LaneIncarnationKey,
    receipts: &[&SourceReceipt],
) -> Result<evertrace_domain::work::LaneLifecycleEvidence, ReconcileError> {
    let mut lifecycles = receipts
        .iter()
        .filter_map(|receipt| receipt.lifecycle.as_ref())
        .collect::<Vec<_>>();
    lifecycles.sort_by_key(|lifecycle| lifecycle.lane_sequence);
    let mut effective = lifecycles
        .last()
        .cloned()
        .cloned()
        .ok_or(ReconcileError::Domain)?;
    effective.incarnation_ref = Some(key.incarnation_ref.clone());
    let spawn_refs = lifecycles
        .iter()
        .filter_map(|lifecycle| lifecycle.spawn_event_ref.clone())
        .collect::<BTreeSet<_>>();
    if spawn_refs.len() > 1 {
        return Err(ReconcileError::Domain);
    }
    effective.spawn_event_ref = spawn_refs.into_iter().next();
    let terminals = lifecycles
        .iter()
        .filter(|lifecycle| lifecycle.terminal_kind.is_some())
        .map(|lifecycle| {
            (
                lifecycle.terminal_kind,
                lifecycle.terminal_event_ref.clone(),
                lifecycle.host_final_return,
            )
        })
        .collect::<Vec<_>>();
    if terminals
        .iter()
        .skip(1)
        .any(|terminal| terminal != &terminals[0])
    {
        return Err(ReconcileError::Domain);
    }
    if let Some((kind, event_ref, host_final_return)) = terminals.into_iter().next() {
        effective.terminal_kind = kind;
        effective.terminal_event_ref = event_ref;
        effective.host_final_return = host_final_return;
    } else {
        effective.terminal_kind = None;
        effective.terminal_event_ref = None;
        effective.host_final_return = false;
    }
    let parent_keys = lifecycles
        .iter()
        .filter_map(|lifecycle| lifecycle.parent_host_lane_key.clone())
        .collect::<BTreeSet<_>>();
    if parent_keys.len() > 1 {
        return Err(ReconcileError::Domain);
    }
    effective.parent_host_lane_key = parent_keys.into_iter().next();
    effective.validate().map_err(|_| ReconcileError::Domain)?;
    Ok(effective)
}

#[derive(Clone)]
struct SourceSummary {
    source_instance_id: SourceInstanceId,
    source_revision: SourceRevision,
    source_ref: String,
    sequences: BTreeSet<u64>,
    sequence_origin: Option<u64>,
    close_watermark: Option<u64>,
    eligible_event_manifest_refs: BTreeSet<String>,
    close_refs: BTreeSet<String>,
    admission_failure_observability: AdmissionFailureObservability,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct MissingInterval {
    first: u64,
    last: u64,
}

fn missing_intervals(
    sequences: &BTreeSet<u64>,
    close: Option<u64>,
    sequence_origin: Option<u64>,
) -> Vec<MissingInterval> {
    let Some(first_observed) = sequences.first().copied() else {
        return Vec::new();
    };
    let start = sequence_origin.unwrap_or(first_observed);
    let end = close.unwrap_or_else(|| sequences.last().copied().unwrap_or(start));
    let mut missing = Vec::new();
    let mut expected = start;
    for sequence in sequences
        .iter()
        .copied()
        .filter(|sequence| *sequence <= end)
    {
        if sequence > expected {
            missing.push(MissingInterval {
                first: expected,
                last: sequence - 1,
            });
        }
        expected = sequence.saturating_add(1);
    }
    if expected <= end {
        missing.push(MissingInterval {
            first: expected,
            last: end,
        });
    }
    missing
}

fn source_summaries(
    lane_receipts: &[&SourceReceipt],
    all_receipts: &[SourceReceipt],
    manifests: &BTreeMap<String, &CodexCapabilities>,
) -> Result<Vec<SourceSummary>, ReconcileError> {
    let relevant_sources = lane_receipts
        .iter()
        .map(|receipt| source_revision_ref_for(receipt))
        .collect::<BTreeSet<_>>();
    let mut grouped = BTreeMap::<String, Vec<&SourceReceipt>>::new();
    for receipt in all_receipts {
        let source_ref = source_revision_ref_for(receipt);
        if relevant_sources.contains(&source_ref) {
            grouped.entry(source_ref).or_default().push(receipt);
        }
    }
    let mut summaries = Vec::new();
    for (source_ref, values) in grouped {
        let close_values = values
            .iter()
            .filter_map(|receipt| receipt.close_watermark)
            .collect::<BTreeSet<_>>();
        if close_values.len() > 1 {
            return Err(ReconcileError::Domain);
        }
        let source_manifests = values
            .iter()
            .map(|receipt| receipt.adapter_manifest_ref.as_str())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|id| manifests.get(id).copied().ok_or(ReconcileError::Manifest))
            .collect::<Result<Vec<_>, _>>()?;
        let first = values.first().ok_or(ReconcileError::Domain)?;
        let sequences = values
            .iter()
            .map(|receipt| receipt.source_sequence)
            .collect::<BTreeSet<_>>();
        let origins = values
            .iter()
            .filter_map(|receipt| receipt.source_sequence_origin)
            .collect::<BTreeSet<_>>();
        if origins.len() > 1
            || origins
                .first()
                .is_some_and(|origin| sequences.first().is_some_and(|first| origin > first))
        {
            return Err(ReconcileError::Domain);
        }
        summaries.push(SourceSummary {
            source_instance_id: first.source_instance_id.clone(),
            source_revision: first.source_revision.clone(),
            source_ref,
            sequences,
            sequence_origin: origins.into_iter().next(),
            close_watermark: close_values.into_iter().next(),
            eligible_event_manifest_refs: values
                .iter()
                .map(|receipt| receipt.eligible_event_manifest_ref.clone())
                .collect(),
            close_refs: values
                .iter()
                .filter(|receipt| receipt.close_watermark.is_some())
                .map(|receipt| receipt.source_receipt_id.to_string())
                .chain(values.iter().filter_map(|receipt| {
                    receipt
                        .lifecycle
                        .as_ref()
                        .and_then(|lifecycle| lifecycle.source_close_ref.clone())
                }))
                .collect(),
            admission_failure_observability: weakest_observability(&source_manifests),
        });
    }
    Ok(summaries)
}

fn ensure_source_outages(
    lifecycle: &evertrace_domain::work::LaneLifecycleEvidence,
    summaries: &[SourceSummary],
    previous: Option<&CaptureReceipt>,
    state: &mut CurrentCaptureState,
    payloads: &mut Vec<JournalPayload>,
    progress: &mut ReconcileProgress,
) -> Result<(Vec<CaptureOutageIntervalId>, Vec<CaptureOutageIntervalId>), ReconcileError> {
    let mut current_missing = BTreeSet::new();
    for source in summaries {
        for interval in missing_intervals(
            &source.sequences,
            source.close_watermark,
            source.sequence_origin,
        ) {
            current_missing.insert((source.source_ref.clone(), interval));
            let existing = state
                .capture_outages
                .values()
                .find(|outage| {
                    outage.session_ref == lifecycle.host_session_id
                        && outage.source_ref == source.source_ref
                        && outage.first_missing_sequence == interval.first
                        && outage.last_missing_sequence == interval.last
                })
                .map(|outage| outage.capture_outage_interval_id);
            if existing.is_none() {
                let id = CaptureOutageIntervalId::new_v7();
                let outage = CaptureOutageInterval {
                    capture_outage_interval_id: id,
                    reconciliation_revision: 1,
                    predecessor_revision: None,
                    source_ref: source.source_ref.clone(),
                    session_ref: lifecycle.host_session_id.clone(),
                    first_missing_sequence: interval.first,
                    last_missing_sequence: interval.last,
                    positive_source: CaptureOutagePositiveSource::MonotonicSequenceGap,
                    positive_evidence_refs: vec![format!(
                        "source-gap:{}:{}-{}",
                        source.source_ref, interval.first, interval.last
                    )],
                    reconciled: false,
                    reconciliation_refs: Vec::new(),
                };
                outage.validate().map_err(|_| ReconcileError::Domain)?;
                payloads.push(JournalPayload::CaptureOutageIntervalRecorded(Box::new(
                    outage.clone(),
                )));
                state.capture_outages.insert(id, outage);
                progress.outage_revisions_recorded += 1;
            }
        }
    }
    let source_refs = summaries
        .iter()
        .map(|summary| summary.source_ref.as_str())
        .collect::<BTreeSet<_>>();
    let stale = state
        .capture_outages
        .iter()
        .filter(|(_, outage)| {
            outage.session_ref == lifecycle.host_session_id
                && source_refs.contains(outage.source_ref.as_str())
                && !outage.reconciled
                && !current_missing.contains(&(
                    outage.source_ref.clone(),
                    MissingInterval {
                        first: outage.first_missing_sequence,
                        last: outage.last_missing_sequence,
                    },
                ))
        })
        .map(|(id, outage)| (*id, outage.clone()))
        .collect::<Vec<_>>();
    for (id, mut successor) in stale {
        successor.reconciliation_revision += 1;
        successor.predecessor_revision = Some(successor.reconciliation_revision - 1);
        successor.reconciled = true;
        successor.reconciliation_refs = vec![format!(
            "late-source-evidence:{}:{}-{}",
            successor.source_ref, successor.first_missing_sequence, successor.last_missing_sequence
        )];
        successor.validate().map_err(|_| ReconcileError::Domain)?;
        payloads.push(JournalPayload::CaptureOutageIntervalRecorded(Box::new(
            successor.clone(),
        )));
        state.capture_outages.insert(id, successor);
        progress.outage_revisions_recorded += 1;
    }
    let mut historical = previous
        .map(|receipt| receipt.capture_outage_interval_refs.clone())
        .unwrap_or_default()
        .into_iter()
        .collect::<BTreeSet<_>>();
    historical.extend(state.capture_outages.iter().filter_map(|(id, outage)| {
        (outage.session_ref == lifecycle.host_session_id
            && source_refs.contains(outage.source_ref.as_str()))
        .then_some(*id)
    }));
    let unresolved = historical
        .iter()
        .copied()
        .filter(|id| {
            state
                .capture_outages
                .get(id)
                .is_some_and(|outage| !outage.reconciled)
        })
        .collect();
    Ok((historical.into_iter().collect(), unresolved))
}

fn contiguous_through(source: &SourceSummary) -> u64 {
    let Some(first_observed) = source.sequences.first().copied() else {
        return 0;
    };
    let mut expected = source.sequence_origin.unwrap_or(first_observed);
    for sequence in &source.sequences {
        if *sequence < expected {
            continue;
        }
        if *sequence != expected {
            break;
        }
        expected = expected.saturating_add(1);
    }
    expected.saturating_sub(1)
}

struct CloseReconciliationInput<'a> {
    lane_id: ExecutionLaneId,
    next_lane_revision: u32,
    import_frontier: u64,
    summaries: &'a [SourceSummary],
    unresolved_gaps: &'a [String],
    unresolved_outages: &'a [CaptureOutageIntervalId],
    independent: Option<&'a IndependentSourceReconciliation>,
}

fn close_reconciliation(
    input: CloseReconciliationInput<'_>,
    state: &mut CurrentCaptureState,
    payloads: &mut Vec<JournalPayload>,
) -> Result<Option<SourceCloseReconciliation>, ReconcileError> {
    let CloseReconciliationInput {
        lane_id,
        next_lane_revision,
        import_frontier,
        summaries,
        unresolved_gaps,
        unresolved_outages,
        independent,
    } = input;
    if summaries.is_empty()
        || summaries
            .iter()
            .any(|source| source.close_watermark.is_none())
    {
        return Ok(None);
    }
    let mut ranges = Vec::new();
    for source in summaries {
        let first_sequence = source.sequence_origin.unwrap_or(
            source
                .sequences
                .first()
                .copied()
                .ok_or(ReconcileError::Domain)?,
        );
        let independent_reconciliation = independent
            .filter(|proof| {
                proof.source_instance_id != source.source_instance_id
                    || proof.source_revision != source.source_revision
            })
            .map(|proof| StoreIndependentSourceReconciliation {
                source_instance_id: proof.source_instance_id.clone(),
                source_revision: proof.source_revision.clone(),
                first_sequence: proof.first_sequence,
                last_sequence: proof.last_sequence,
                evidence_refs: proof.evidence_refs.clone(),
            });
        ranges.push(SourceCloseRange {
            source_instance_id: source.source_instance_id.clone(),
            source_revision: source.source_revision.clone(),
            eligible_event_manifest_refs: source
                .eligible_event_manifest_refs
                .iter()
                .cloned()
                .collect(),
            first_sequence,
            close_watermark: source.close_watermark.ok_or(ReconcileError::Domain)?,
            observed_through_sequence: contiguous_through(source),
            admission_failure_observability: source.admission_failure_observability,
            independent_reconciliation,
        });
    }
    if let Some(existing) = state
        .source_close_reconciliations
        .values()
        .find(|existing| {
            existing.execution_lane_id == lane_id
                && existing.sources == ranges
                && existing.unresolved_gap_refs == unresolved_gaps
                && existing.unresolved_outage_interval_refs == unresolved_outages
        })
    {
        return Ok(Some(existing.clone()));
    }
    let reconciliation_ref = format!("close:{lane_id}:{next_lane_revision}:{import_frontier}");
    let proof = SourceCloseReconciliation::new(
        reconciliation_ref.clone(),
        lane_id,
        ranges,
        unresolved_gaps.to_vec(),
        unresolved_outages.to_vec(),
    )
    .map_err(|_| ReconcileError::Domain)?;
    if let Some(existing) = state.source_close_reconciliations.get(&reconciliation_ref) {
        if existing != &proof {
            return Err(ReconcileError::Projection);
        }
        return Ok(Some(existing.clone()));
    }
    payloads.push(JournalPayload::SourceCloseReconciliation(proof.clone()));
    state
        .source_close_reconciliations
        .insert(reconciliation_ref, proof.clone());
    Ok(Some(proof))
}

fn pairing_for_group(
    state: &CurrentCaptureState,
    groups: &BTreeMap<LaneIncarnationKey, Vec<SourceReceipt>>,
    key: &LaneIncarnationKey,
    eligible_observation_ids: &BTreeSet<SourceObservationId>,
) -> (Vec<String>, Vec<String>, Vec<String>, Vec<String>) {
    let observation_group = groups
        .iter()
        .flat_map(|(group, receipts)| {
            receipts
                .iter()
                .map(move |receipt| (receipt.source_observation_id, group))
        })
        .collect::<BTreeMap<_, _>>();
    let operations = state.operations.iter().filter(|operation| {
        operation
            .input_source_observation_refs
            .iter()
            .chain(&operation.result_source_observation_refs)
            .any(|id| observation_group.get(id).is_some_and(|group| *group == key))
    });
    let mut calls = Vec::new();
    let mut results = Vec::new();
    let mut unmatched_calls = Vec::new();
    let mut unmatched_results = Vec::new();
    for operation in operations {
        let id = operation.operation_id.to_string();
        let input_seen = operation
            .input_source_observation_refs
            .iter()
            .any(|observation| eligible_observation_ids.contains(observation));
        let result_seen = operation
            .result_source_observation_refs
            .iter()
            .any(|observation| eligible_observation_ids.contains(observation));
        if input_seen {
            calls.push(id.clone());
        }
        if result_seen {
            results.push(id.clone());
        }
        if input_seen && !result_seen {
            unmatched_calls.push(id);
        } else if result_seen && !input_seen {
            unmatched_results.push(id);
        }
    }
    (calls, results, unmatched_calls, unmatched_results)
}

fn operation_lane_successors_typed(
    state: &CurrentCaptureState,
    groups: &BTreeMap<LaneIncarnationKey, Vec<SourceReceipt>>,
    lane_ids: &BTreeMap<LaneIncarnationKey, ExecutionLaneId>,
    targets: &BTreeSet<LaneIncarnationKey>,
    payloads: &mut Vec<JournalPayload>,
    progress: &mut ReconcileProgress,
) -> Result<BTreeMap<LaneIncarnationKey, Vec<evertrace_domain::ids::OperationId>>, ReconcileError> {
    let observation_group = groups
        .iter()
        .flat_map(|(group, receipts)| {
            receipts
                .iter()
                .map(move |receipt| (receipt.source_observation_id, group.clone()))
        })
        .collect::<BTreeMap<_, _>>();
    let mut result = BTreeMap::new();
    for operation in &state.operations {
        let keys = operation
            .input_source_observation_refs
            .iter()
            .chain(&operation.result_source_observation_refs)
            .filter_map(|id| observation_group.get(id).cloned())
            .collect::<BTreeSet<_>>();
        if keys.len() != 1 {
            continue;
        }
        let key = keys.into_iter().next().ok_or(ReconcileError::Domain)?;
        if !targets.contains(&key) {
            continue;
        }
        let lane_id = lane_ids.get(&key).copied().ok_or(ReconcileError::Domain)?;
        if operation
            .execution_lane_id
            .is_some_and(|current| current != lane_id)
        {
            return Err(ReconcileError::Domain);
        }
        result
            .entry(key.clone())
            .or_insert_with(Vec::new)
            .push(operation.operation_id);
        if operation.execution_lane_id.is_none() {
            let mut successor = operation.clone();
            successor.execution_lane_id = Some(lane_id);
            let operation_is_pending = payloads.iter().any(|payload| {
                matches!(payload, JournalPayload::OperationDerived(value) if value.operation_id == operation.operation_id)
            });
            if !operation_is_pending {
                successor.previous_operation_revision = Some(operation.operation_revision);
                successor.operation_revision += 1;
            }
            successor.validate().map_err(|_| ReconcileError::Domain)?;
            if operation_is_pending {
                let pending = payloads
                    .iter_mut()
                    .find_map(|payload| match payload {
                        JournalPayload::OperationDerived(value)
                            if value.operation_id == operation.operation_id =>
                        {
                            Some(value)
                        }
                        _ => None,
                    })
                    .ok_or(ReconcileError::Domain)?;
                **pending = successor;
            } else {
                payloads.push(JournalPayload::OperationDerived(Box::new(successor)));
            }
            progress.operation_successors_recorded += 1;
        }
    }
    Ok(result)
}

struct LaneReconcileContext<'a> {
    retain_unobserved: bool,
    input: &'a ReconcileInput,
    manifests: &'a BTreeMap<String, &'a CodexCapabilities>,
    groups: &'a BTreeMap<LaneIncarnationKey, Vec<SourceReceipt>>,
    lane_ids: &'a BTreeMap<LaneIncarnationKey, ExecutionLaneId>,
    selected_dirty: &'a [DirtyRow],
    explicit_targets: &'a BTreeSet<LaneIdentityKey>,
    pending_marker_ids: &'a [String],
    pending_quarantine_ids: &'a [String],
}

fn reconcile_episode_capture(
    state: &CurrentCaptureState,
    payloads: &mut Vec<JournalPayload>,
    watermark: u64,
) -> Result<(), ReconcileError> {
    let changed = payloads
        .iter()
        .filter_map(|payload| match payload {
            JournalPayload::CaptureReceiptRecorded(receipt) => Some(receipt.execution_lane_id),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    for episode in state.episodes.values().filter(|episode| {
        matches!(
            episode.lifecycle_status,
            evertrace_domain::work::EpisodeLifecycle::Open
                | evertrace_domain::work::EpisodeLifecycle::Closed
        ) && episode
            .execution_lane_ids
            .iter()
            .any(|lane| changed.contains(lane))
    }) {
        let receipts = episode
            .execution_lane_ids
            .iter()
            .map(|lane| {
                state
                    .capture_receipts
                    .get(lane)
                    .cloned()
                    .ok_or(ReconcileError::Projection)
            })
            .collect::<Result<Vec<_>, _>>()?;
        if episode.lifecycle_status == evertrace_domain::work::EpisodeLifecycle::Closed {
            let predecessor = state
                .corrections
                .values()
                .filter(|(correction, _)| {
                    episode
                        .segmentation_correction_refs
                        .contains(&correction.correction_revision_id)
                })
                .max_by_key(|(_, sequence)| sequence)
                .map(|(correction, _)| correction.correction_revision_id);
            if let Some((correction, next)) = crate::work::episode::correct_closed_capture(
                episode,
                &receipts,
                watermark,
                predecessor,
            )
            .map_err(|_| ReconcileError::Domain)?
            {
                payloads.push(JournalPayload::SegmentationCorrectionRecorded(Box::new(
                    correction,
                )));
                payloads.push(JournalPayload::WorkEpisodeRecorded(Box::new(next)));
            }
        } else if let Some(next) =
            crate::work::episode::refresh_capture(episode, &receipts, watermark)
                .map_err(|_| ReconcileError::Domain)?
        {
            payloads.push(JournalPayload::WorkEpisodeRecorded(Box::new(next)));
        }
    }
    Ok(())
}

fn reconcile_attempt_lanes(
    state: &CurrentCaptureState,
    payloads: &mut Vec<JournalPayload>,
    watermark: u64,
) -> Result<(), ReconcileError> {
    use evertrace_domain::work::{AttemptExecutionStatus, LaneStatus};
    let changed = payloads
        .iter()
        .filter_map(|payload| match payload {
            JournalPayload::ExecutionLaneRecorded(lane) if lane.status != LaneStatus::Active => {
                Some(lane.execution_lane_id)
            }
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    for attempt in state.attempts.values().filter(|attempt| {
        matches!(
            attempt.execution_status,
            AttemptExecutionStatus::Active | AttemptExecutionStatus::Interrupted
        ) && attempt
            .execution_lane_ids
            .iter()
            .any(|id| changed.contains(id))
    }) {
        let related = attempt
            .execution_lane_ids
            .iter()
            .map(|id| {
                state
                    .execution_lanes
                    .get(id)
                    .ok_or(ReconcileError::Projection)
            })
            .collect::<Result<Vec<_>, _>>()?;
        match crate::work::attempt::reconcile_execution_lanes(attempt, &related, watermark)
            .map_err(|_| ReconcileError::Domain)?
        {
            crate::work::attempt::AttemptResolution::Revision(value) => {
                payloads.push(JournalPayload::AttemptRecorded(value))
            }
            crate::work::attempt::AttemptResolution::NoDelta => (),
        }
    }
    Ok(())
}

fn reconcile_lane_groups(
    context: LaneReconcileContext<'_>,
    state: &mut CurrentCaptureState,
    payloads: &mut Vec<JournalPayload>,
    progress: &mut ReconcileProgress,
    remaining: &mut usize,
) -> Result<(), ReconcileError> {
    let LaneReconcileContext {
        input,
        manifests,
        groups,
        lane_ids,
        selected_dirty,
        explicit_targets,
        pending_marker_ids,
        pending_quarantine_ids,
        retain_unobserved,
    } = context;
    let group_frontier = |key: &LaneIncarnationKey| {
        groups
            .get(key)
            .into_iter()
            .flatten()
            .filter_map(|receipt| {
                state
                    .source_receipt_event_seq
                    .get(&receipt.source_observation_id)
                    .copied()
            })
            .max()
            .unwrap_or(0)
    };
    let mut targets = BTreeMap::<LaneIncarnationKey, u64>::new();
    for dirty in selected_dirty {
        let observation_id = SourceObservationId::from_str(&dirty.target_id)
            .map_err(|_| ReconcileError::Projection)?;
        let key = group_for_observation(groups, observation_id)
            .ok_or(ReconcileError::Projection)?
            .clone();
        targets
            .entry(key)
            .and_modify(|frontier| *frontier = (*frontier).max(dirty.source_event_seq))
            .or_insert(dirty.source_event_seq);
    }
    for identity in explicit_targets {
        for key in groups.keys().filter(|key| &key.identity == identity) {
            targets
                .entry(key.clone())
                .or_insert_with(|| group_frontier(key));
        }
    }
    for marker_id in pending_marker_ids
        .iter()
        .chain(pending_quarantine_ids.iter())
    {
        if let Some(gap) = state.capture_gaps.get(marker_id) {
            let identities = identities_for_gap(state, gap);
            for identity in identities {
                for key in groups.keys().filter(|key| key.identity == identity) {
                    targets
                        .entry(key.clone())
                        .or_insert_with(|| group_frontier(key));
                }
            }
        }
    }
    let mut liveness_values = input.liveness.iter().collect::<Vec<_>>();
    liveness_values.sort_by(|left, right| {
        (
            &left.host_session_id,
            &left.agent_id,
            &left.host_lane_key,
            &left.incarnation_ref,
            &left.evidence_ref,
        )
            .cmp(&(
                &right.host_session_id,
                &right.agent_id,
                &right.host_lane_key,
                &right.incarnation_ref,
                &right.evidence_ref,
            ))
    });
    let mut liveness = BTreeMap::new();
    for value in liveness_values {
        if *remaining == 0 {
            break;
        }
        *remaining -= 1;
        let key = LaneIncarnationKey {
            identity: LaneIdentityKey {
                host_session_id: value.host_session_id.clone(),
                agent_id: value.agent_id.clone(),
                host_lane_key: value.host_lane_key.clone(),
            },
            incarnation_ref: value.incarnation_ref.clone(),
        };
        if liveness.insert(key.clone(), value).is_some() {
            return Err(ReconcileError::InvalidInput);
        }
        if groups.contains_key(&key) {
            targets
                .entry(key.clone())
                .or_insert_with(|| group_frontier(&key));
        }
    }
    let mut independent_values = input
        .independent_source_reconciliations
        .iter()
        .collect::<Vec<_>>();
    independent_values.sort_by(|left, right| {
        (
            &left.host_session_id,
            &left.agent_id,
            &left.host_lane_key,
            &left.incarnation_ref,
        )
            .cmp(&(
                &right.host_session_id,
                &right.agent_id,
                &right.host_lane_key,
                &right.incarnation_ref,
            ))
    });
    let mut independent = BTreeMap::new();
    for value in independent_values {
        if *remaining == 0 {
            break;
        }
        *remaining -= 1;
        let key = LaneIncarnationKey {
            identity: LaneIdentityKey {
                host_session_id: value.host_session_id.clone(),
                agent_id: value.agent_id.clone(),
                host_lane_key: value.host_lane_key.clone(),
            },
            incarnation_ref: value.incarnation_ref.clone(),
        };
        if independent.insert(key.clone(), value).is_some() {
            return Err(ReconcileError::InvalidInput);
        }
        if groups.contains_key(&key) {
            targets
                .entry(key.clone())
                .or_insert_with(|| group_frontier(&key));
        }
    }
    if retain_unobserved {
        targets.retain(|key, _| {
            groups.get(key).is_some_and(|receipts| {
                receipts
                    .iter()
                    .all(|receipt| manifests.contains_key(&receipt.adapter_manifest_ref))
            })
        });
    }
    progress.lanes_considered = targets.len();
    let target_keys = targets.keys().cloned().collect::<BTreeSet<_>>();
    let operation_ids =
        operation_lane_successors_typed(state, groups, lane_ids, &target_keys, payloads, progress)?;
    for (key, import_frontier) in targets {
        let lane_id = *lane_ids.get(&key).ok_or(ReconcileError::Domain)?;
        let receipt_values = groups.get(&key).ok_or(ReconcileError::Domain)?;
        let receipts = receipt_values
            .iter()
            .filter(|receipt| {
                state
                    .source_receipt_event_seq
                    .get(&receipt.source_observation_id)
                    .is_some_and(|seq| *seq <= import_frontier)
            })
            .collect::<Vec<_>>();
        if receipts.is_empty() {
            continue;
        }
        let lifecycle = effective_lifecycle(&key, &receipts)?;
        let previous_lane = state.execution_lanes.get(&lane_id).cloned();
        let previous_receipt = state.capture_receipts.get(&lane_id).cloned();
        let import_frontier = previous_receipt
            .as_ref()
            .map_or(import_frontier, |receipt| {
                receipt.import_watermark.max(import_frontier)
            });
        let manifest = evaluate_manifests(&receipts, manifests)?;
        let available_source_receipts = state
            .source_receipts
            .iter()
            .filter(|receipt| {
                state
                    .source_receipt_event_seq
                    .get(&receipt.source_observation_id)
                    .is_some_and(|seq| *seq <= import_frontier)
            })
            .cloned()
            .collect::<Vec<_>>();
        let summaries = source_summaries(&receipts, &available_source_receipts, manifests)?;
        let relevant_gaps = state
            .capture_gaps
            .values()
            .filter(|gap| {
                receipts
                    .iter()
                    .any(|receipt| gap_affects_receipt(gap, receipt))
            })
            .collect::<Vec<_>>();
        let mut gap_refs = previous_receipt
            .as_ref()
            .map(|receipt| receipt.capture_gap_marker_refs.clone())
            .unwrap_or_default()
            .into_iter()
            .collect::<BTreeSet<_>>();
        gap_refs.extend(relevant_gaps.iter().map(|gap| gap.marker_id.clone()));
        let unresolved_gap_refs = relevant_gaps
            .iter()
            .filter(|gap| !gap.reconciled)
            .map(|gap| gap.marker_id.clone())
            .collect::<Vec<_>>();
        let (outage_ids, unresolved_outages) = ensure_source_outages(
            &lifecycle,
            &summaries,
            previous_receipt.as_ref(),
            state,
            payloads,
            progress,
        )?;
        let independent_value = independent.get(&key).copied();
        let next_lane_revision = previous_lane
            .as_ref()
            .map_or(1, |lane| lane.lane_revision + 1);
        let proof = close_reconciliation(
            CloseReconciliationInput {
                lane_id,
                next_lane_revision,
                import_frontier,
                summaries: &summaries,
                unresolved_gaps: &unresolved_gap_refs,
                unresolved_outages: &unresolved_outages,
                independent: independent_value,
            },
            state,
            payloads,
        )?;
        let all_sources_closed = !summaries.is_empty()
            && summaries.iter().all(|source| {
                source.close_watermark.is_some_and(|watermark| {
                    source
                        .sequences
                        .last()
                        .is_some_and(|sequence| watermark >= *sequence)
                })
            });
        let source_reconciliation_complete = proof.as_ref().is_some_and(|proof| proof.passed());
        let mut reconciliation_refs = previous_receipt
            .as_ref()
            .map(|receipt| receipt.source_close_reconciliation_refs.clone())
            .unwrap_or_default()
            .into_iter()
            .collect::<BTreeSet<_>>();
        if let Some(proof) = &proof {
            reconciliation_refs.insert(proof.reconciliation_ref.clone());
        }
        let liveness_value = liveness.get(&key).copied();
        let liveness_state = liveness_value.map_or(lifecycle.liveness_state, |value| value.state);
        let liveness_refs = liveness_value
            .map(|value| vec![value.evidence_ref.clone()])
            .unwrap_or_else(|| lifecycle.liveness_probe_ref.iter().cloned().collect());
        let parent_lane_id = lifecycle
            .parent_host_lane_key
            .as_ref()
            .and_then(|parent_key| {
                let candidates = lane_ids
                    .iter()
                    .filter(|(candidate, _)| {
                        candidate.identity.host_session_id == key.identity.host_session_id
                            && candidate.identity.host_lane_key == *parent_key
                    })
                    .map(|(_, id)| *id)
                    .collect::<BTreeSet<_>>();
                (candidates.len() == 1)
                    .then(|| candidates.into_iter().next())
                    .flatten()
            });
        let lane_sequences = receipts
            .iter()
            .filter_map(|receipt| receipt.lifecycle.as_ref())
            .map(|lifecycle| lifecycle.lane_sequence)
            .collect::<BTreeSet<_>>();
        let sequence_gaps = missing_intervals(&lane_sequences, None, None)
            .into_iter()
            .map(|interval| SequenceGap {
                first_sequence: interval.first,
                last_sequence: interval.last,
            })
            .collect::<Vec<_>>();
        let eligible_observation_ids = receipts
            .iter()
            .map(|receipt| receipt.source_observation_id)
            .collect::<BTreeSet<_>>();
        let (tool_calls, tool_results, unmatched_calls, unmatched_results) =
            pairing_for_group(state, groups, &key, &eligible_observation_ids);
        let mut resolved = resolve_capture(CaptureResolverInput {
            execution_lane_id: lane_id,
            capture_receipt_revision_id: CaptureReceiptId::new_v7(),
            previous_lane: previous_lane.clone(),
            previous_receipt: previous_receipt.clone(),
            host_session_id: key.identity.host_session_id.clone(),
            agent_id: key.identity.agent_id.clone(),
            host_lane_key: key.identity.host_lane_key.clone(),
            incarnation_ref: key.incarnation_ref.clone(),
            parent_lane_id,
            parent_host_lane_key: lifecycle.parent_host_lane_key.clone(),
            spawn_event_ref: lifecycle.spawn_event_ref.clone(),
            terminal_event_ref: lifecycle.terminal_event_ref.clone(),
            terminal_kind: lifecycle.terminal_kind,
            host_final_return: lifecycle.host_final_return,
            parent_session_end_seen: lifecycle.parent_session_end_ref.is_some(),
            liveness_state,
            liveness_probe_refs: liveness_refs,
            all_sources_closed,
            source_closed_refs: summaries
                .iter()
                .flat_map(|source| source.close_refs.iter().cloned())
                .collect(),
            source_close_watermark_refs: proof
                .as_ref()
                .map(SourceCloseReconciliation::close_watermark_refs)
                .unwrap_or_default(),
            source_close_reconciliation_refs: reconciliation_refs.into_iter().collect(),
            source_reconciliation_complete,
            adapter_manifest_ids: manifest
                .manifests
                .iter()
                .map(|manifest| manifest.adapter_manifest_id.clone())
                .collect(),
            eligible_event_manifest_refs: manifest
                .manifests
                .iter()
                .flat_map(|manifest| manifest.eligible_event_manifest_refs.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
            source_revision_refs: summaries
                .iter()
                .map(|source| source.source_ref.clone())
                .collect(),
            manifest_coverage: manifest.coverage,
            required_for_full: BTreeSet::new(),
            observed_capabilities: BTreeSet::new(),
            admission_failure_observability: weakest_observability(&manifest.manifests),
            independent_reconciliation: independent_value.is_some(),
            admission_failure_evidence_refs: gap_refs.iter().cloned().collect(),
            identity_strength: weakest_identity(&receipts),
            child_session_id: manifest.child_session_id,
            first_sequence: lane_sequences.first().copied(),
            last_sequence: lane_sequences.last().copied(),
            sequence_gaps,
            capture_gap_marker_refs: gap_refs.into_iter().collect(),
            unresolved_gap_marker_refs: unresolved_gap_refs,
            capture_outage_interval_refs: outage_ids,
            unresolved_outage_interval_refs: unresolved_outages,
            tool_calls_seen: tool_calls,
            tool_results_seen: tool_results,
            unmatched_tool_call_ids: unmatched_calls,
            unmatched_tool_result_ids: unmatched_results,
            payload_truncations: receipts
                .iter()
                .filter(|receipt| {
                    receipt.capture_completeness
                        != evertrace_domain::evidence::CaptureCompleteness::Complete
                })
                .map(|receipt| receipt.source_receipt_id.to_string())
                .collect(),
            redaction_refs: receipts
                .iter()
                .filter(|receipt| receipt.archive_mode == SourceArchiveMode::Redacted)
                .map(|receipt| receipt.source_receipt_id.to_string())
                .collect(),
            corrupt_payload_refs: Vec::new(),
            unavailable_payload_refs: Vec::new(),
            unsupported_record_types: receipts
                .iter()
                .filter_map(|receipt| {
                    receipt
                        .unsupported_record_classification
                        .map(|kind| format!("{kind:?}"))
                })
                .collect(),
            causal_race: false,
            ordering_best_effort: false,
            reasoning_visibility: receipts
                .iter()
                .filter_map(|receipt| receipt.lifecycle.as_ref())
                .flat_map(|lifecycle| lifecycle.reasoning_visibility.clone())
                .collect(),
            import_watermark: import_frontier,
            delegated_goal_ref: lifecycle.delegated_goal_ref.clone(),
            delegated_target_refs: lifecycle.delegated_target_refs.clone(),
            delegated_acceptance_refs: lifecycle.delegated_acceptance_refs.clone(),
            operation_ids: operation_ids.get(&key).cloned().unwrap_or_default(),
            correction_reason: previous_lane
                .as_ref()
                .filter(|lane| {
                    lane.status == evertrace_domain::work::LaneStatus::InterruptedUnconfirmed
                        && lifecycle.terminal_kind.is_some()
                })
                .map(|_| "late_terminal_evidence".into()),
        })
        .map_err(|_| ReconcileError::Domain)?;
        resolved.0.event_watermark = lane_sequences.last().copied().unwrap_or(0);
        resolved.0.validate().map_err(|_| ReconcileError::Domain)?;
        let (lane, receipt) = resolved;
        if capture_changed(
            previous_lane.as_ref(),
            previous_receipt.as_ref(),
            &lane,
            &receipt,
        ) {
            payloads.push(JournalPayload::ExecutionLaneRecorded(Box::new(
                lane.clone(),
            )));
            payloads.push(JournalPayload::CaptureReceiptRecorded(Box::new(
                receipt.clone(),
            )));
            state.execution_lanes.insert(lane_id, lane);
            state.capture_receipts.insert(lane_id, receipt);
            progress.lane_revisions_recorded += 1;
            progress.receipt_revisions_recorded += 1;
        }
    }
    Ok(())
}

fn weakest_observability(manifests: &[&CodexCapabilities]) -> AdmissionFailureObservability {
    manifests.iter().fold(
        AdmissionFailureObservability::Complete,
        |current, manifest| {
            let next = match manifest.admission_failure_observability {
                ManifestObservability::Complete => AdmissionFailureObservability::Complete,
                ManifestObservability::Reconcilable => AdmissionFailureObservability::Reconcilable,
                ManifestObservability::BestEffort => AdmissionFailureObservability::BestEffort,
                ManifestObservability::Unavailable => AdmissionFailureObservability::Unavailable,
            };
            if observability_rank(next) > observability_rank(current) {
                next
            } else {
                current
            }
        },
    )
}

const fn observability_rank(value: AdmissionFailureObservability) -> u8 {
    match value {
        AdmissionFailureObservability::Complete => 0,
        AdmissionFailureObservability::Reconcilable => 1,
        AdmissionFailureObservability::BestEffort => 2,
        AdmissionFailureObservability::Unavailable => 3,
    }
}

fn weakest_identity(receipts: &[&SourceReceipt]) -> IdentityStrength {
    receipts
        .iter()
        .fold(IdentityStrength::StableNative, |current, receipt| {
            if identity_rank(receipt.identity_strength) > identity_rank(current) {
                receipt.identity_strength
            } else {
                current
            }
        })
}

const fn identity_rank(value: IdentityStrength) -> u8 {
    match value {
        IdentityStrength::StableNative => 0,
        IdentityStrength::StableSourceSequence => 1,
        IdentityStrength::SynthesizedBestEffort => 2,
    }
}

fn capture_changed(
    previous_lane: Option<&ExecutionLane>,
    previous_receipt: Option<&CaptureReceipt>,
    lane: &ExecutionLane,
    receipt: &CaptureReceipt,
) -> bool {
    let (Some(previous_lane), Some(previous_receipt)) = (previous_lane, previous_receipt) else {
        return true;
    };
    let mut normalized_lane = lane.clone();
    normalized_lane.lane_revision = previous_lane.lane_revision;
    normalized_lane.predecessor_revision = previous_lane.predecessor_revision;
    normalized_lane.active_capture_receipt_revision_id =
        previous_lane.active_capture_receipt_revision_id;
    let mut normalized_receipt = receipt.clone();
    normalized_receipt.capture_receipt_revision_id = previous_receipt.capture_receipt_revision_id;
    normalized_receipt.predecessor_revision_id = previous_receipt.predecessor_revision_id;
    normalized_lane != *previous_lane || normalized_receipt != *previous_receipt
}

fn reconciliation_command(
    input: &ReconcileInput,
    payloads: Vec<JournalPayload>,
) -> Result<JournalCommand, ReconcileError> {
    let events = payloads
        .into_iter()
        .map(|payload| JournalEventDraft {
            occurred_at_us: input.occurred_at_us,
            source_kind: SourceKind::System,
            scope: EventScope::default(),
            causation_id: None,
            correlation_id: None,
            effective_config_hash: input.effective_config_hash,
            algorithm_revision: input.algorithm_revision.clone(),
            payload,
        })
        .collect();
    JournalCommand::new(CommandId::new_v7(), events).map_err(|_| ReconcileError::Domain)
}

fn gap_was_propagated(state: &CurrentCaptureState, marker_id: &str) -> bool {
    let Some(gap) = state.capture_gaps.get(marker_id) else {
        return false;
    };
    let affected_identities = identities_for_gap(state, gap);
    let affected = state
        .execution_lanes
        .values()
        .filter(|lane| affected_identities.contains(&LaneIdentityKey::from_lane(lane)))
        .collect::<Vec<_>>();
    !affected.is_empty()
        && affected.iter().all(|lane| {
            state
                .capture_receipts
                .get(&lane.execution_lane_id)
                .is_some_and(|receipt| receipt.capture_gap_marker_refs.contains(&gap.marker_id))
        })
}

fn map_reconcile_writer(error: WriterActorError) -> ReconcileError {
    match error {
        WriterActorError::InvalidInput | WriterActorError::IdempotencyConflict => {
            ReconcileError::Domain
        }
        WriterActorError::StoreCorrupt => ReconcileError::Projection,
        WriterActorError::StaleFrontier => ReconcileError::StaleFrontier,
        WriterActorError::Stopped | WriterActorError::Store => ReconcileError::Commit,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_presentation_is_bounded_utf8_and_never_partial_redaction() {
        use evertrace_domain::evidence::{ProtectedPresentation, ProtectedPresentationUnavailable};
        let config = evertrace_domain::config::CaptureConfig {
            inline_payload_bytes: 1024,
            preview_bytes: 256,
        };
        assert_eq!(
            protected_presentation(b"small", &config),
            ProtectedPresentation::Inline {
                text: "small".into()
            }
        );
        let text = format!("{}界{}", "a".repeat(255), "z".repeat(1024));
        assert_eq!(
            protected_presentation(text.as_bytes(), &config),
            ProtectedPresentation::Preview {
                text: "a".repeat(255)
            }
        );
        let text = format!("{}[REDACTED]{}", "a".repeat(252), "z".repeat(1024));
        assert_eq!(
            protected_presentation(text.as_bytes(), &config),
            ProtectedPresentation::Preview {
                text: "a".repeat(252)
            }
        );
        assert_eq!(
            protected_presentation(&[0xff, 0], &config),
            ProtectedPresentation::Unavailable {
                reason: ProtectedPresentationUnavailable::NonText
            }
        );
        assert_eq!(
            protected_presentation(&vec![b'x'; 1024], &config),
            ProtectedPresentation::Inline {
                text: "x".repeat(1024)
            }
        );
    }

    fn lifecycle(spawn_event_ref: &str) -> evertrace_domain::work::LaneLifecycleEvidence {
        evertrace_domain::work::LaneLifecycleEvidence {
            host_session_id: "session-a".into(),
            agent_id: "agent-a".into(),
            incarnation_ref: None,
            child_session_id: Some("same-child".into()),
            host_lane_key: "lane-a".into(),
            parent_host_lane_key: None,
            spawn_event_ref: Some(spawn_event_ref.into()),
            terminal_event_ref: None,
            terminal_kind: None,
            host_final_return: false,
            source_close_ref: None,
            parent_session_end_ref: None,
            liveness_probe_ref: None,
            liveness_state: LivenessState::Unknown,
            lane_sequence: 1,
            adapter_manifest_ref: "manifest-a".into(),
            eligible_event_manifest_ref: "events-a".into(),
            delegated_goal_ref: None,
            delegated_target_refs: Vec::new(),
            delegated_acceptance_refs: Vec::new(),
            reasoning_visibility: Vec::new(),
        }
    }

    #[test]
    fn legacy_lifecycle_never_uses_child_or_spawn_as_incarnation() {
        let first_observation = SourceObservationId::from_digest([1; 32]);
        let second_observation = SourceObservationId::from_digest([2; 32]);
        let first = lifecycle_incarnation_ref(&lifecycle("spawn-a"), first_observation);
        let second = lifecycle_incarnation_ref(&lifecycle("spawn-b"), second_observation);
        assert_eq!(first, format!("source-observation:{first_observation}"));
        assert_eq!(second, format!("source-observation:{second_observation}"));
        assert_ne!(first, second);

        let mut explicit = lifecycle("spawn-c");
        explicit.incarnation_ref = Some("incarnation-explicit".into());
        assert_eq!(
            lifecycle_incarnation_ref(&explicit, first_observation),
            "incarnation-explicit"
        );
        assert_eq!(
            lifecycle_incarnation_ref(&explicit, second_observation),
            "incarnation-explicit"
        );
    }

    #[test]
    fn pi_filtered_presentation_omits_inline_presentation_while_sanitizing_surface() {
        use evertrace_capture::{
            CaptureRecordBody, CasStore, DeviceKeyStore, SpoolRecord, encode_record_body, protect,
        };
        use evertrace_domain::{
            config::CaptureConfig,
            evidence::{
                CaptureCompleteness, ContentTrust, CorrelationAdmission, EvidenceSourceKind,
                HostCorrelationEvidence, IdentityStrength, ObservationRole, SourceArchiveMode,
                SourceInstanceId, SourceRecordIdentity, SourceRevision, SourceRevisionMode,
                SourceRole, source_observation_id,
            },
            ids::CommandId,
        };

        let root =
            std::env::temp_dir().join(format!("evertrace-pi-capture-test-{}", CommandId::new_v7()));
        std::fs::create_dir_all(&root).unwrap();
        let key = DeviceKeyStore::new(root.join("keys"))
            .load_or_create()
            .unwrap();
        let cas = CasStore::open(root.join("cas")).unwrap();
        let raw_line = concat!(
            r#"{"type":"message","id":"m1","timestamp":"2026-11-22T02:44:05Z","#,
            r#""message":{"role":"assistant","content":["#,
            r#"{"type":"thinking","thinking":"PRIVATE_CHAIN_OF_THOUGHT","thinkingSignature":"SIG_ABC"},"#,
            r#"{"type":"text","text":"Visible answer."}]}}"#
        );
        let protected = protect(raw_line.as_bytes(), &key).unwrap();
        let digest = cas.put(&protected).unwrap();
        let cas_ref = digest.to_string();
        let instance = SourceInstanceId::parse("pi-session:thinking-test").unwrap();
        let revision = SourceRevision::parse("rev-1").unwrap();
        let record_id = SourceRecordIdentity::parse("byte:0").unwrap();
        let obs_id = source_observation_id(&instance, &revision, &record_id).unwrap();
        let body = CaptureRecordBody {
            body_version: evertrace_capture::CAPTURE_RECORD_BODY_VERSION,
            command_id: CommandId::new_v7(),
            source_instance_id: instance,
            source_revision: revision,
            source_record_identity: record_id,
            identity_strength: IdentityStrength::StableSourceSequence,
            source_observation_id_hint: Some(obs_id),
            source_kind: EvidenceSourceKind::PiSessionJsonl,
            identity_domain: evertrace_pi::PI_IDENTITY_DOMAIN.into(),
            source_ref: "session:thinking-test".into(),
            source_session_ref: "thinking-test".into(),
            source_sequence: raw_line.len() as u64,
            source_sequence_origin: Some(1),
            task_id: None,
            repository_instance_id: None,
            worktree_instance_id: None,
            source_byte_range: Some(EvidenceByteRange {
                start: 0,
                end: raw_line.len() as u64,
            }),
            source_revision_mode: SourceRevisionMode::Append,
            previous_source_revision: None,
            close_watermark: None,
            observation_role: ObservationRole::Other,
            correlation: HostCorrelationEvidence {
                occurrence_schema_version: 1,
                host_instance_id: None,
                host_trace_lineage_id: None,
                host_lane_key: None,
                canonical_event_family: None,
                native_request_id: None,
                physical_execution_ordinal: None,
                pairing_role: ObservationRole::Other,
                field_provenance: Vec::new(),
                adapter_manifest_ref: "pi-session-import-v1".into(),
                adapter_revision: 1,
                strong_gate_receipt_ref: None,
                admission: CorrelationAdmission::Unavailable,
                partial_correlation_ref: None,
                possible_duplicate_group_id: None,
            },
            scope_effect_claims: Vec::new(),
            source_local_evidence: None,
            lifecycle: None,
            unsupported_record_classification: None,
            source_role: SourceRole::Imported,
            content_trust: ContentTrust::ImportedClaim,
            capture_completeness: CaptureCompleteness::Complete,
            surface_eligible: true,
            cas_ref: cas_ref.clone(),
            archive_mode: SourceArchiveMode::Exact,
            protected_length: protected.protected_bytes().len() as u64,
            original_length: raw_line.len() as u64,
            protected_secret_digest: None,
            redaction_spans: Vec::new(),
            adapter_revision: 1,
            adapter_manifest_ref: "pi-session-import-v1".into(),
            eligible_event_manifest_ref: "pi-session-import-events-v1".into(),
            parser_revision: 2,
            canonicalization_revision: 1,
            detector_revision: evertrace_capture::protect::DETECTOR_REVISION,
            redaction_revision: evertrace_capture::protect::REDACTION_REVISION,
            protection_key_generation: key.generation(),
            event_time_us: 1_000,
            recorded_at_us: 2_000,
            event_time_provenance: None,
            recovery_preflight: None,
        };
        let encoded_body = encode_record_body(&body).unwrap();
        let record = SpoolRecord {
            spool_generation: 1,
            spool_record_id: "rec-1".into(),
            source_observation_id: obs_id.to_string(),
            cas_refs: vec![cas_ref],
            record_body: encoded_body,
        };
        let mut remaining = (u64::MAX, u64::MAX);
        let verified = verify_capture_record_presented(
            &record,
            &cas,
            &mut remaining,
            Some(&CaptureConfig::default()),
        )
        .expect("Pi record with thinkingSignature must validate under live presentation config");
        assert!(verified.receipt.protected_presentation.is_none());
        assert!(verified.receipt.validate().is_ok());
        let surface = verified.surface.expect("sanitized text surface expected");
        assert!(surface.protected_text.contains("Visible answer."));
        assert!(!surface.protected_text.contains("PRIVATE_CHAIN_OF_THOUGHT"));
        assert!(!surface.protected_text.contains("SIG_ABC"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn agy_filtered_surface_strips_thinking_metadata_media_and_validates_created_at() {
        use evertrace_capture::{
            CaptureRecordBody, CasStore, DeviceKeyStore, SpoolRecord, encode_record_body, protect,
        };
        use evertrace_domain::{
            config::CaptureConfig,
            evidence::{
                CaptureCompleteness, ContentTrust, CorrelationAdmission, EventTimeProvenance,
                EvidenceSourceKind, HostCorrelationEvidence, IdentityStrength, ObservationRole,
                SourceArchiveMode, SourceInstanceId, SourceRecordIdentity, SourceRevision,
                SourceRevisionMode, SourceRole, source_observation_id,
            },
            ids::CommandId,
        };

        let root = std::env::temp_dir().join(format!(
            "evertrace-agy-capture-test-{}",
            CommandId::new_v7()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let key = DeviceKeyStore::new(root.join("keys"))
            .load_or_create()
            .unwrap();
        let cas = CasStore::open(root.join("cas")).unwrap();

        let make_spool_record =
            |seq: u64,
             raw_line: &str,
             event_time_us: i64,
             provenance: Option<EventTimeProvenance>| {
                let protected = protect(raw_line.as_bytes(), &key).unwrap();
                let digest = cas.put(&protected).unwrap();
                let cas_ref = digest.to_string();
                let instance = SourceInstanceId::parse("session-agy:capture-test").unwrap();
                let revision = SourceRevision::parse("rev-1").unwrap();
                let record_id =
                    SourceRecordIdentity::parse(format!("bytes:{seq}-{}", seq + 1)).unwrap();
                let obs_id = source_observation_id(&instance, &revision, &record_id).unwrap();
                let body = CaptureRecordBody {
                    body_version: evertrace_capture::CAPTURE_RECORD_BODY_VERSION,
                    command_id: CommandId::new_v7(),
                    source_instance_id: instance,
                    source_revision: revision,
                    source_record_identity: record_id,
                    identity_strength: IdentityStrength::StableSourceSequence,
                    source_observation_id_hint: Some(obs_id),
                    source_kind: EvidenceSourceKind::AgySessionJsonl,
                    identity_domain: evertrace_agy::AGY_IDENTITY_DOMAIN.into(),
                    source_ref: "session:capture-test".into(),
                    source_session_ref: "capture-test".into(),
                    source_sequence: seq + 1,
                    source_sequence_origin: Some(0),
                    task_id: None,
                    repository_instance_id: None,
                    worktree_instance_id: None,
                    source_byte_range: Some(EvidenceByteRange {
                        start: seq,
                        end: seq + 1,
                    }),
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
                        adapter_manifest_ref: "agy-session-import-v1".into(),
                        adapter_revision: 1,
                        strong_gate_receipt_ref: None,
                        admission: CorrelationAdmission::Unavailable,
                        partial_correlation_ref: None,
                        possible_duplicate_group_id: None,
                    },
                    scope_effect_claims: Vec::new(),
                    source_local_evidence: None,
                    lifecycle: None,
                    unsupported_record_classification: None,
                    source_role: SourceRole::Imported,
                    content_trust: ContentTrust::ImportedClaim,
                    capture_completeness: CaptureCompleteness::Complete,
                    surface_eligible: true,
                    cas_ref: cas_ref.clone(),
                    archive_mode: SourceArchiveMode::Exact,
                    protected_length: protected.protected_bytes().len() as u64,
                    original_length: raw_line.len() as u64,
                    protected_secret_digest: None,
                    redaction_spans: Vec::new(),
                    adapter_revision: 1,
                    adapter_manifest_ref: "agy-session-import-v1".into(),
                    eligible_event_manifest_ref: "agy-session-import-events-v1".into(),
                    parser_revision: 2,
                    canonicalization_revision: 1,
                    detector_revision: evertrace_capture::protect::DETECTOR_REVISION,
                    redaction_revision: evertrace_capture::protect::REDACTION_REVISION,
                    protection_key_generation: key.generation(),
                    event_time_us,
                    recorded_at_us: event_time_us + 1_000,
                    event_time_provenance: provenance,
                    recovery_preflight: None,
                };
                SpoolRecord {
                    spool_generation: 1,
                    spool_record_id: format!("rec-{seq}"),
                    source_observation_id: obs_id.to_string(),
                    cas_refs: vec![cas_ref],
                    record_body: encode_record_body(&body).unwrap(),
                }
            };

        let planner_raw = concat!(
            r#"{"step_index":1,"type":"PLANNER_RESPONSE","created_at":"2026-12-08T09:35:26Z","#,
            r#""thinking":"SECRET_AGY_THOUGHT","content":"Visible AGY answer."}"#
        );
        let parsed_ts =
            evertrace_agy::session_import::agy_record_source_timestamp(planner_raw.as_bytes())
                .unwrap();
        let planner_rec = make_spool_record(
            0,
            planner_raw,
            parsed_ts.timestamp_us,
            Some(parsed_ts.provenance),
        );
        let mut remaining = (u64::MAX, u64::MAX);
        let verified = verify_capture_record_presented(
            &planner_rec,
            &cas,
            &mut remaining,
            Some(&CaptureConfig::default()),
        )
        .expect("AGY PLANNER_RESPONSE with created_at must validate");
        assert!(verified.receipt.protected_presentation.is_none());
        let surface = verified.surface.expect("sanitized AGY surface");
        assert!(surface.protected_text.contains("Visible AGY answer."));
        assert!(!surface.protected_text.contains("SECRET_AGY_THOUGHT"));

        // Mismatched created_at timestamp fails closed.
        let bad_ts_rec = make_spool_record(
            1,
            planner_raw,
            parsed_ts.timestamp_us + 1_000_000,
            Some(parsed_ts.provenance),
        );
        assert!(
            verify_capture_record_presented(
                &bad_ts_rec,
                &cas,
                &mut remaining,
                Some(&CaptureConfig::default()),
            )
            .is_err()
        );

        let user_raw = concat!(
            r#"{"step_index":0,"type":"USER_INPUT","created_at":"2026-12-08T09:35:26Z","#,
            r#""content":"<USER_REQUEST>\nAGY_USER_QUESTION\n</USER_REQUEST>\n"#,
            r#"<ADDITIONAL_METADATA>\nSECRET_META_TIME\n</ADDITIONAL_METADATA>","#,
            r#""media":[{"mime":"image/png","data":"INLINE_MEDIA_BLOB"}]}"#
        );
        let user_rec = make_spool_record(
            2,
            user_raw,
            parsed_ts.timestamp_us,
            Some(parsed_ts.provenance),
        );
        let user_verified = verify_capture_record_presented(
            &user_rec,
            &cas,
            &mut remaining,
            Some(&CaptureConfig::default()),
        )
        .expect("AGY USER_INPUT must validate");
        assert!(user_verified.receipt.protected_presentation.is_none());
        let user_surface = user_verified.surface.expect("sanitized user surface");
        assert!(user_surface.protected_text.contains("AGY_USER_QUESTION"));
        assert!(!user_surface.protected_text.contains("SECRET_META_TIME"));
        assert!(!user_surface.protected_text.contains("INLINE_MEDIA_BLOB"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn sanitize_pi_payload_for_surface_matches_dom_and_preserves_16k_none_bound() {
        use evertrace_capture::{
            CaptureRecordInput, DeviceKeyStore, RUNTIME_SNAPSHOT_VERSION, RuntimeSnapshot,
            SpoolLimits, prepare_external_indexed_record,
        };
        use evertrace_domain::{
            evidence::{
                CaptureCompleteness, ContentTrust, CorrelationAdmission, EvidenceSourceKind,
                HostCorrelationEvidence, IdentityStrength, MAX_EVIDENCE_SURFACE_BYTES,
                ObservationRole, SourceRevisionMode, SourceRole,
            },
            ids::CommandId,
        };

        // 1. Unchanged record returns None without building a DOM.
        let clean = br#"{"type":"message","id":"m0","message":{"role":"user","content":[{"type":"text","text":"plain"}]}}"#;
        assert!(sanitize_pi_payload_for_surface(clean).is_none());

        // 2. Strips thinking/redacted_thinking blocks, thinking/thinkingSignature/signature keys,
        // and image.data (even when "data" precedes "type":"image"), plus non-object blocks kept.
        let dirty = concat!(
            r#"{"type":"message","id":"m1","content":[{"type":"redacted_thinking","data":"X"},"keep"],"#,
            r#""message":{"role":"assistant","thinking":"SECRET_TOP","thinkingSignature":"SIG1","signature":"SIG2","#,
            r#""content":[{"type":"thinking","thinking":"SECRET_BLK","signature":"SIG3"},"#,
            r#"{"data":"BASE64_IMG_BLOB","mimeType":"image/png","type":"image"},"#,
            r#"{"type":"text","text":"Visible answer.","signature":"SIG4"}]}}"#
        );
        let sanitized = sanitize_pi_payload_for_surface(dirty.as_bytes()).expect("must sanitize");
        let sanitized_str = std::str::from_utf8(&sanitized).unwrap();
        assert!(sanitized_str.contains("Visible answer."));
        assert!(sanitized_str.contains("keep"));
        assert!(!sanitized_str.contains("SECRET_TOP"));
        assert!(!sanitized_str.contains("SECRET_BLK"));
        assert!(!sanitized_str.contains("SIG1"));
        assert!(!sanitized_str.contains("SIG2"));
        assert!(!sanitized_str.contains("SIG3"));
        assert!(!sanitized_str.contains("SIG4"));
        assert!(!sanitized_str.contains("BASE64_IMG_BLOB"));
        assert!(!sanitized_str.contains("redacted_thinking"));
        let parsed: serde_json::Value = serde_json::from_slice(&sanitized).unwrap();
        assert_eq!(parsed["message"]["content"].as_array().unwrap().len(), 2);

        // 3. Critical invariant: if a record remains > 16,384 B after stripping thinking,
        // sanitize_pi_payload_for_surface does NOT compact it and build_evidence_surface returns None.
        let root = std::env::temp_dir().join(format!(
            "evertrace-pi-16k-bound-test-{}",
            CommandId::new_v7()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let key = DeviceKeyStore::new(root.join("keys"))
            .load_or_create()
            .unwrap();
        let big_text = "x".repeat(MAX_EVIDENCE_SURFACE_BYTES + 256);
        let big_line = format!(
            concat!(
                r#"{{"type":"message","id":"m2","timestamp":"2026-12-08T09:00:00Z","#,
                r#""message":{{"role":"assistant","content":[{{"type":"thinking","thinking":"SECRET_LARGE"}},"#,
                r#"{{"type":"text","text":"{big_text}"}}]}}}}"#
            ),
            big_text = big_text
        );
        let sanitized_big =
            sanitize_pi_payload_for_surface(big_line.as_bytes()).expect("thinking must strip");
        assert!(sanitized_big.len() > MAX_EVIDENCE_SURFACE_BYTES);
        assert!(
            !std::str::from_utf8(&sanitized_big)
                .unwrap()
                .contains("SECRET_LARGE")
        );

        let limits = SpoolLimits {
            high_watermark_bytes: 2 * 1024 * 1024,
            low_watermark_bytes: 64 * 1024,
            max_main_files: 16,
            emergency_slots: 2,
        };
        let snapshot = RuntimeSnapshot {
            snapshot_version: RUNTIME_SNAPSHOT_VERSION,
            generation: 1,
            device_key_dir: root.join("keys"),
            cas_dir: root.join("cas"),
            spool_dir: root.join("spool"),
            main_high_watermark_bytes: limits.high_watermark_bytes,
            main_low_watermark_bytes: limits.low_watermark_bytes,
            max_main_files: limits.max_main_files,
            emergency_slots: limits.emergency_slots,
            recovery_gate: evertrace_capture::RecoveryGateMode::Disabled,
            recovery_socket_path: root.join("runtime/evertraced-v1.sock"),
            recovery_preflight_timeout_ms: 250,
            effective_config_hash: [3; 32],
            recovery_adapter_manifest_id: None,
            recovery_classifier_revision: 1,
            recovery_max_bundle_bytes: 4 << 20,
            recovery_max_untracked_file_bytes: 1 << 20,
            recovery_max_untracked_total_bytes: 2 << 20,
            recall_cue_gate: evertrace_capture::RecallCueGateMode::Disabled,
            recall_cue_adapter_manifest_id: None,
            recall_cues: Vec::new(),
        };
        let parsed_ts =
            evertrace_pi::session_import::pi_record_source_timestamp(big_line.as_bytes()).unwrap();
        let input = CaptureRecordInput {
            source_local_evidence: None,
            spool_record_id: Some("rec-big".into()),
            source_observation_id_hint: None,
            source_instance_id: "pi-session:big-test".into(),
            source_revision: "rev-1".into(),
            source_record_identity: Some(format!("bytes:0-{}", big_line.len())),
            identity_strength: Some(IdentityStrength::StableSourceSequence),
            source_kind: EvidenceSourceKind::PiSessionJsonl,
            identity_domain: evertrace_pi::PI_IDENTITY_DOMAIN.into(),
            source_ref: "session:big-test".into(),
            session_ref: "big-test".into(),
            turn_ref: None,
            tool_ref: None,
            source_sequence: big_line.len() as u64,
            source_sequence_origin: Some(0),
            task_id: None,
            repository_instance_id: None,
            worktree_instance_id: None,
            source_byte_range: Some(EvidenceByteRange {
                start: 0,
                end: big_line.len() as u64,
            }),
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
                adapter_manifest_ref: "pi-session-import-v1".into(),
                adapter_revision: 1,
                strong_gate_receipt_ref: None,
                admission: CorrelationAdmission::Unavailable,
                partial_correlation_ref: None,
                possible_duplicate_group_id: None,
            },
            scope_effect_claims: Vec::new(),
            lifecycle: None,
            unsupported_record_classification: None,
            source_role: SourceRole::Imported,
            content_trust: ContentTrust::ImportedClaim,
            capture_completeness: CaptureCompleteness::Complete,
            surface_eligible: true,
            adapter_revision: 1,
            adapter_manifest_ref: "pi-session-import-v1".into(),
            eligible_event_manifest_ref: "pi-session-import-events-v1".into(),
            parser_revision: 2,
            canonicalization_revision: 1,
            event_time_us: Some(parsed_ts.timestamp_us),
            event_time_provenance: Some(parsed_ts.provenance),
            raw_payload: big_line.into_bytes(),
        };
        let (spool, protected_bytes) =
            prepare_external_indexed_record(&snapshot, &key, input, CommandId::new_v7()).unwrap();
        let verified = verify_capture_external_record_presented(&spool, &protected_bytes, None)
            .expect("oversized >16K Pi record must verify cleanly");
        assert!(
            verified.surface.is_none(),
            ">16 KiB Pi record after stripping must not produce a compacted EvidenceSurface"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
