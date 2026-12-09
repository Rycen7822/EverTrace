//! Transparent zstd payload codec for `journal_events.payload_json` and `object_rows.payload_json`.
//!
//! Payloads are stored either as UTF-8 `TEXT` (when short or incompressible) or as a tagged `BLOB`:
//! `[codec_tag: u8, raw_len_le: u32, zstd_frame...]`.
//!
//! Codec tags are permanently versioned:
//! - `0x01`: plain zstd (no dictionary)
//! - `0x02`: zstd with immutable schema-only dictionary `SCHEMA_DICT_V1`

use std::{cell::RefCell, sync::OnceLock};

use rusqlite::{
    Connection,
    functions::FunctionFlags,
    types::{Value, ValueRef},
};
use zstd::{
    bulk::{Compressor, Decompressor},
    dict::{DecoderDictionary, EncoderDictionary},
};

use crate::command::StoreError;

const TAG_ZSTD_PLAIN: u8 = 0x01;
const TAG_ZSTD_DICT_V1: u8 = 0x02;
const HEADER_LEN: usize = 5;
const ZSTD_LEVEL: i32 = 3;
const MAX_DECOMPRESSED_PAYLOAD_BYTES: usize = 32 * 1024 * 1024;

/// Immutable schema-only dictionary containing EverTrace's canonical JSON keys and fixed enum/manifest
/// literals (zero user data). Never modify bytes under `TAG_ZSTD_DICT_V1`; introduce a new tag for
/// any future dictionary revision.
const SCHEMA_DICT_V1: &[u8] = concat!(
    r#"{"kind":"source_receipt_recorded","value":{"source_receipt_id":"src:","source_observation_id":"obs:","#,
    r#""source_instance_id":"session-pi:","source_kind":"pi_session_jsonl","codex_session_jsonl","pi_hook","codex_hook","#,
    r#""identity_domain":"pi-session-jsonl-v1","source_ref":"session:","source_session_ref":"","source_revision":"","#,
    r#""source_record_identity":"bytes:","identity_strength":"stable_source_sequence","source_sequence":0,"#,
    r#""source_sequence_origin":0,"task_id":null,"repository_instance_id":"repo:","worktree_instance_id":"wt:","#,
    r#""source_byte_range":{"start":0,"end":0},"spool_byte_range":{"start":0,"end":0},"source_revision_mode":"append","#,
    r#""previous_source_revision":null,"close_watermark":null,"observation_role":"state_probe","intent","result","message","other","#,
    r#""unsupported_record_classification":null,"capture_completeness":"complete","archive_mode":"external_indexed","exact","redacted","#,
    r#""cas_ref":"","protected_length":0,"protected_presentation":null,"original_length":0,"protected_secret_digest":null,"#,
    r#""redaction_spans":[],"adapter_revision":1,"adapter_manifest_ref":"pi-session-import-v1","codex-session-import-v1","#,
    r#""eligible_event_manifest_ref":"pi-session-import-events-v1","parser_revision":1,"canonicalization_revision":1,"#,
    r#""detector_revision":1,"redaction_revision":1,"protection_key_generation":1,"event_time_us":17,"recorded_at_us":17,"#,
    r#""event_time_provenance":{"kind":"source_timestamp","source_field":"timestamp"},"lifecycle":null}}"#,
    r#"{"kind":"source_observation_recorded","value":{"source_observation_id":"obs:","source_instance_id":"session-pi:","#,
    r#""source_revision":"","source_record_identity":"bytes:","observation_role":"state_probe","identity_strength":"stable_source_sequence","#,
    r#""payload_fingerprint":"","source_receipt_ref":"src:","source_role":"imported","host","content_trust":"imported_claim","observed","#,
    r#""capture_completeness":"complete","adapter_revision":1,"parser_revision":1,"canonicalization_revision":1,"#,
    r#""detector_revision":1,"redaction_revision":1,"correlation":{"occurrence_schema_version":1,"host_instance_id":null,"#,
    r#""host_trace_lineage_id":null,"host_lane_key":null,"canonical_event_family":null,"native_request_id":null,"#,
    r#""physical_execution_ordinal":null,"pairing_role":"state_probe","field_provenance":[],"adapter_manifest_ref":"pi-session-import-v1","#,
    r#""adapter_revision":1,"strong_gate_receipt_ref":null,"admission":"unavailable","partial_correlation_ref":null,"#,
    r#""possible_duplicate_group_id":null},"scope_effect_claims":[],"source_local_evidence":null}}"#,
    r#"{"kind":"dirty_target","value":{"target_kind":"evidence_surface","physical_normalization","capture_reconciliation","#,
    r#""target_id":"obs:","algorithm_revision":"evidence-surface-v1","physical-normalization-v1","source_watermark":}}"#,
    r#"{"kind":"source_ingest_watermark","value":{"source_instance_id":"session-pi:","source_revision":"","#,
    r#""source_sequence":,"confirmed_prefix_digest":"","earlier_prefix":null}}"#,
    r#"{"kind":"evidence_surface_recorded","value":{"source_observation_revision_ref":"obs:","source_role":"imported","#,
    r#""content_trust":"imported_claim","instruction_authority":"none","task_id":null,"repository_instance_id":"repo:","#,
    r#""worktree_instance_id":"wt:","event_time_us":17,"recorded_at_us":17,"source_sequence":,"capture_completeness":"complete","#,
    r#""canonicalization_version":1,"span_hash":"","projection_generation":1,"protected_text":""}}"#,
    r#"{"kind":"job_state","value":{"job_id":"job:","idempotency_key":"","target_revision":"","target_watermark":,"#,
    r#""target_generation":,"kind":"","algorithm_revision":"","model_id":null,"priority":0,"state":"succeeded","queued","leased","failed","#,
    r#""attempt":1,"backoff_until_us":null,"config_hash":"","budget":{"max_items":,"max_bytes":,"max_input_tokens":null,"#,
    r#""max_output_tokens":null,"max_calls":null,"max_wall_time_ms":},"terminal":{"outcome":"succeeded","reason":"completed","result_ref":""},"#,
    r#""lease_until_us":null}}"#,
)
.as_bytes();

fn encoder_dict_v1() -> &'static EncoderDictionary<'static> {
    static DICT: OnceLock<EncoderDictionary<'static>> = OnceLock::new();
    DICT.get_or_init(|| EncoderDictionary::copy(SCHEMA_DICT_V1, ZSTD_LEVEL))
}

fn decoder_dict_v1() -> &'static DecoderDictionary<'static> {
    static DICT: OnceLock<DecoderDictionary<'static>> = OnceLock::new();
    DICT.get_or_init(|| DecoderDictionary::copy(SCHEMA_DICT_V1))
}

thread_local! {
    static DICT_V1_COMPRESSOR: RefCell<Option<Compressor<'static>>> = const { RefCell::new(None) };
    static DICT_V1_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static DICT_V1_DECOMPRESSOR: RefCell<Option<Decompressor<'static>>> = const { RefCell::new(None) };
    static PLAIN_DECOMPRESSOR: RefCell<Option<Decompressor<'static>>> = const { RefCell::new(None) };
}

fn encode_dict_v1_fast(raw: &[u8], raw_len: u32) -> Option<Vec<u8>> {
    DICT_V1_COMPRESSOR.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            *slot = Compressor::with_prepared_dictionary(encoder_dict_v1()).ok();
        }
        let compressor = slot.as_mut()?;
        DICT_V1_SCRATCH.with(|buf_cell| {
            let mut scratch = buf_cell.borrow_mut();
            scratch.clear();
            let bound = raw.len().saturating_add(raw.len() >> 6).saturating_add(128);
            if scratch.capacity() < bound {
                scratch.reserve(bound);
            }
            compressor.compress_to_buffer(raw, &mut *scratch).ok()?;
            if HEADER_LEN + scratch.len() >= raw.len() {
                return None;
            }
            let mut blob = Vec::with_capacity(HEADER_LEN + scratch.len());
            blob.push(TAG_ZSTD_DICT_V1);
            blob.extend_from_slice(&raw_len.to_le_bytes());
            blob.extend_from_slice(&scratch);
            Some(blob)
        })
    })
}

fn decompress_dict_v1(frame: &[u8], expected_len: usize) -> Result<Vec<u8>, StoreError> {
    DICT_V1_DECOMPRESSOR.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            *slot = Some(
                Decompressor::with_prepared_dictionary(decoder_dict_v1())
                    .map_err(|_| StoreError::StoreCorrupt)?,
            );
        }
        let decompressor = slot.as_mut().ok_or(StoreError::StoreCorrupt)?;
        let mut out = Vec::with_capacity(expected_len);
        let written = decompressor
            .decompress_to_buffer(frame, &mut out)
            .map_err(|_| StoreError::StoreCorrupt)?;
        if written != expected_len {
            return Err(StoreError::StoreCorrupt);
        }
        Ok(out)
    })
}

fn decompress_plain(frame: &[u8], expected_len: usize) -> Result<Vec<u8>, StoreError> {
    PLAIN_DECOMPRESSOR.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            *slot = Some(Decompressor::new().map_err(|_| StoreError::StoreCorrupt)?);
        }
        let decompressor = slot.as_mut().ok_or(StoreError::StoreCorrupt)?;
        let mut out = Vec::with_capacity(expected_len);
        let written = decompressor
            .decompress_to_buffer(frame, &mut out)
            .map_err(|_| StoreError::StoreCorrupt)?;
        if written != expected_len {
            return Err(StoreError::StoreCorrupt);
        }
        Ok(out)
    })
}

/// Encodes a UTF-8 JSON payload for SQLite storage. Uses tagged zstd (`SCHEMA_DICT_V1`) when
/// strictly smaller than raw UTF-8 text; falls back to `Value::Text` for tiny/incompressible rows.
pub(crate) fn encode_payload_json(json: &str) -> Value {
    let raw = json.as_bytes();
    let Ok(raw_len) = u32::try_from(raw.len()) else {
        return Value::Text(json.to_owned());
    };
    if raw.len() > HEADER_LEN
        && let Some(blob) = encode_dict_v1_fast(raw, raw_len)
    {
        return Value::Blob(blob);
    }
    Value::Text(json.to_owned())
}

fn parse_blob_header(blob: &[u8]) -> Result<(u8, usize, &[u8]), StoreError> {
    if blob.len() < HEADER_LEN {
        return Err(StoreError::StoreCorrupt);
    }
    let tag = blob[0];
    if !matches!(tag, TAG_ZSTD_PLAIN | TAG_ZSTD_DICT_V1) {
        return Err(StoreError::StoreCorrupt);
    }
    let raw_len = u32::from_le_bytes([blob[1], blob[2], blob[3], blob[4]]) as usize;
    if raw_len > MAX_DECOMPRESSED_PAYLOAD_BYTES {
        return Err(StoreError::StoreCorrupt);
    }
    Ok((tag, raw_len, &blob[HEADER_LEN..]))
}

pub(crate) fn decode_payload_blob(blob: &[u8]) -> Result<String, StoreError> {
    let (tag, raw_len, frame) = parse_blob_header(blob)?;
    let bytes = match tag {
        TAG_ZSTD_DICT_V1 => decompress_dict_v1(frame, raw_len)?,
        TAG_ZSTD_PLAIN => decompress_plain(frame, raw_len)?,
        _ => return Err(StoreError::StoreCorrupt),
    };
    String::from_utf8(bytes).map_err(|_| StoreError::StoreCorrupt)
}

pub(crate) fn decode_payload_value(value: ValueRef<'_>) -> Result<String, StoreError> {
    match value {
        ValueRef::Text(bytes) => std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| StoreError::StoreCorrupt),
        ValueRef::Blob(bytes) => decode_payload_blob(bytes),
        _ => Err(StoreError::StoreCorrupt),
    }
}

pub(crate) fn decode_optional_payload_value(
    value: ValueRef<'_>,
) -> Result<Option<String>, StoreError> {
    match value {
        ValueRef::Null => Ok(None),
        other => decode_payload_value(other).map(Some),
    }
}

pub(crate) fn payload_uncompressed_len(value: ValueRef<'_>) -> Result<Option<i64>, StoreError> {
    match value {
        ValueRef::Null => Ok(None),
        ValueRef::Text(bytes) => i64::try_from(bytes.len())
            .map(Some)
            .map_err(|_| StoreError::StoreCorrupt),
        ValueRef::Blob(bytes) => {
            let (_, raw_len, _) = parse_blob_header(bytes)?;
            i64::try_from(raw_len)
                .map(Some)
                .map_err(|_| StoreError::StoreCorrupt)
        }
        _ => Err(StoreError::StoreCorrupt),
    }
}

/// Registers `ev_json(x)`, `ev_json_len(x)`, and `ev_json_encode(x)` on a SQLite connection so SQL
/// `json_extract` / length checks and atomic migrations operate transparently over compressed rows.
pub(crate) fn register_payload_functions(connection: &Connection) -> Result<(), StoreError> {
    let flags = FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC;

    connection
        .create_scalar_function("ev_json", 1, flags, |ctx| {
            let val = ctx.get_raw(0);
            match decode_optional_payload_value(val) {
                Ok(Some(json)) => Ok(Value::Text(json)),
                Ok(None) => Ok(Value::Null),
                Err(_) => Err(rusqlite::Error::UserFunctionError(
                    "corrupt payload_json".into(),
                )),
            }
        })
        .map_err(|_| StoreError::Io)?;

    connection
        .create_scalar_function("ev_json_len", 1, flags, |ctx| {
            let val = ctx.get_raw(0);
            match payload_uncompressed_len(val) {
                Ok(Some(len)) => Ok(Value::Integer(len)),
                Ok(None) => Ok(Value::Null),
                Err(_) => Err(rusqlite::Error::UserFunctionError(
                    "corrupt payload_json".into(),
                )),
            }
        })
        .map_err(|_| StoreError::Io)?;

    connection
        .create_scalar_function("ev_json_encode", 1, flags, |ctx| {
            let val = ctx.get_raw(0);
            match decode_optional_payload_value(val) {
                Ok(Some(json)) => Ok(encode_payload_json(&json)),
                Ok(None) => Ok(Value::Null),
                Err(_) => Err(rusqlite::Error::UserFunctionError(
                    "corrupt payload_json".into(),
                )),
            }
        })
        .map_err(|_| StoreError::Io)?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codec_round_trips_compresses_and_fails_closed() {
        let receipt_json = concat!(
            r#"{"kind":"source_receipt_recorded","value":{"source_receipt_id":"src:0123456789abcdef"#,
            r#"0123456789abcdef0123456789abcdef0123456789abcdef","source_observation_id":"obs:fedcba"#,
            r#"9876543210fedcba9876543210fedcba9876543210fedcba9876543210","source_instance_id":"#,
            r#""session-pi:test","source_kind":"pi_session_jsonl","identity_domain":"pi-session-jsonl-v1","#,
            r#""observation_role":"state_probe","archive_mode":"external_indexed","adapter_revision":1,"#,
            r#""adapter_manifest_ref":"pi-session-import-v1","capture_completeness":"complete"}}"#
        );
        let encoded = encode_payload_json(receipt_json);
        let Value::Blob(blob) = &encoded else {
            panic!("expected compressed blob for receipt json");
        };
        assert_eq!(blob[0], TAG_ZSTD_DICT_V1);
        assert!(blob.len() * 2 < receipt_json.len());
        assert_eq!(
            decode_payload_value(ValueRef::Blob(blob)).unwrap(),
            receipt_json
        );
        assert_eq!(
            payload_uncompressed_len(ValueRef::Blob(blob)).unwrap(),
            Some(receipt_json.len() as i64)
        );

        // Tiny payloads stay uncompressed TEXT.
        assert_eq!(encode_payload_json("{}"), Value::Text("{}".into()));
        assert_eq!(decode_payload_value(ValueRef::Text(b"{}")).unwrap(), "{}");

        // Plain zstd (tag 0x01) decodes cleanly too.
        let plain_frame = zstd::bulk::compress(receipt_json.as_bytes(), 1).unwrap();
        let mut plain_blob = Vec::with_capacity(HEADER_LEN + plain_frame.len());
        plain_blob.push(TAG_ZSTD_PLAIN);
        plain_blob.extend_from_slice(&(receipt_json.len() as u32).to_le_bytes());
        plain_blob.extend_from_slice(&plain_frame);
        assert_eq!(
            decode_payload_value(ValueRef::Blob(&plain_blob)).unwrap(),
            receipt_json
        );

        // Corrupt / unknown tag / truncated header fail closed.
        assert_eq!(
            decode_payload_value(ValueRef::Blob(&[0x99, 0, 0, 0, 0])),
            Err(StoreError::StoreCorrupt)
        );
        assert_eq!(
            decode_payload_value(ValueRef::Blob(&[TAG_ZSTD_DICT_V1, 1])),
            Err(StoreError::StoreCorrupt)
        );
        let mut oversized = vec![TAG_ZSTD_DICT_V1];
        oversized.extend_from_slice(&((MAX_DECOMPRESSED_PAYLOAD_BYTES as u32) + 1).to_le_bytes());
        assert_eq!(
            payload_uncompressed_len(ValueRef::Blob(&oversized)),
            Err(StoreError::StoreCorrupt)
        );
    }

    #[test]
    fn sql_scalar_functions_work_over_compressed_and_plain_payloads() {
        let conn = Connection::open_in_memory().unwrap();
        register_payload_functions(&conn).unwrap();
        conn.execute("CREATE TABLE t (p BLOB NOT NULL)", [])
            .unwrap();
        let json = concat!(
            r#"{"kind":"dirty_target","value":{"target_kind":"evidence_surface","target_id":"obs:abc","#,
            r#""algorithm_revision":"evidence-surface-v1","source_watermark":42}}"#
        );
        conn.execute("INSERT INTO t (p) VALUES (?1)", [encode_payload_json(json)])
            .unwrap();
        conn.execute("INSERT INTO t (p) VALUES (?1)", [json])
            .unwrap();
        let rows: Vec<(String, i64)> = conn
            .prepare("SELECT json_extract(ev_json(p), '$.value.target_id'), ev_json_len(p) FROM t")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            rows,
            vec![
                ("obs:abc".to_owned(), json.len() as i64),
                ("obs:abc".to_owned(), json.len() as i64),
            ]
        );
    }

    #[test]
    fn codec_scratch_roundtrips_small_incompressible_and_varying_sizes() {
        // Below HEADER_LEN (5 B) and exact 5 B boundary stay Text unless smaller when compressed.
        for small in ["", "abcd", "abcde"] {
            let encoded = encode_payload_json(small);
            assert_eq!(encoded, Value::Text(small.to_owned()));
            assert_eq!(
                decode_payload_value(ValueRef::Text(small.as_bytes())).unwrap(),
                small
            );
        }

        // Short high-entropy JSON (> HEADER_LEN = 5 B) that cannot shrink under zstd falls back to Text.
        let incompressible = r#"{"k":"9xQ!mK2#zP7@vL4$wR"}"#;
        assert!(incompressible.len() > HEADER_LEN);
        let inc_val = encode_payload_json(incompressible);
        assert_eq!(inc_val, Value::Text(incompressible.to_owned()));

        let compressible = format!(
            r#"{{"kind":"source_receipt_recorded","padding":"{}"}}"#,
            "evertrace_".repeat(120)
        );
        for sample in ["ab", compressible.as_str(), incompressible, "xyz"] {
            let encoded = encode_payload_json(sample);
            let decoded = match &encoded {
                Value::Text(text) => decode_payload_value(ValueRef::Text(text.as_bytes())).unwrap(),
                Value::Blob(blob) => {
                    assert_eq!(blob[0], TAG_ZSTD_DICT_V1);
                    assert!(blob.len() < sample.len());
                    decode_payload_value(ValueRef::Blob(blob)).unwrap()
                }
                _ => panic!("unexpected Value variant"),
            };
            assert_eq!(decoded, sample);
        }
    }
}
