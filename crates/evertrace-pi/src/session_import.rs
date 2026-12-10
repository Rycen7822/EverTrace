use std::path::{Path, PathBuf};

use evertrace_codex::binding::normalize_lexical_absolute;
use evertrace_codex::json_scan::{LenientOptI64, LenientOptStr, skip_seq};
pub use evertrace_codex::session_import::{MAX_RECORD_BYTES, SessionMetadataError};
use evertrace_codex::source_time::{
    ParsedSourceTimestamp, parse_epoch_millis_timestamp, parse_source_timestamp,
};
use serde::Deserialize;
use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};

const MAX_SESSION_ID_BYTES: usize = 128;
const MAX_ENCODED_CWD_BYTES: usize = 512;
const MAX_TIMESTAMP_BYTES: usize = 64;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct PiSessionHeader {
    #[serde(rename = "type")]
    pub record_type: String,
    #[serde(default)]
    pub version: Option<u32>,
    pub id: String,
    pub timestamp: String,
    pub cwd: String,
    #[serde(default, rename = "parentSession")]
    pub parent_session: Option<String>,
}

impl PiSessionHeader {
    pub const fn effective_version(&self) -> u32 {
        match self.version {
            Some(version) => version,
            None => 1,
        }
    }
}

pub fn valid_session_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_SESSION_ID_BYTES
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

pub fn valid_encoded_cwd_dir(name: &str) -> bool {
    name.strip_prefix("--")
        .and_then(|rest| rest.strip_suffix("--"))
        .is_some_and(|inner| {
            !inner.is_empty()
                && inner.len() <= MAX_ENCODED_CWD_BYTES
                && !inner.chars().any(char::is_control)
                && !inner.contains('/')
        })
}

pub fn session_id_from_name(name: &str) -> Result<String, SessionMetadataError> {
    let core = name.strip_suffix(".jsonl").ok_or(SessionMetadataError)?;
    let timestamp = core.get(..24).ok_or(SessionMetadataError)?;
    if !valid_filename_timestamp(timestamp) || core.get(24..25) != Some("_") {
        return Err(SessionMetadataError);
    }
    let session_id = core.get(25..).ok_or(SessionMetadataError)?;
    if !valid_session_id(session_id) {
        return Err(SessionMetadataError);
    }
    Ok(session_id.to_owned())
}

pub fn pi_session_path(transcript: &str) -> Result<(PathBuf, PathBuf), SessionMetadataError> {
    if !strict_lexical_absolute_path(transcript) {
        return Err(SessionMetadataError);
    }
    let path = Path::new(transcript);
    let file_name = path
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or(SessionMetadataError)?;
    session_id_from_name(file_name)?;
    let parent = path.parent().ok_or(SessionMetadataError)?;
    let parent_name = parent
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or(SessionMetadataError)?;
    if let Some(root) = parent.parent()
        && root.file_name().and_then(|value| value.to_str()) == Some("sessions")
        && valid_encoded_cwd_dir(parent_name)
    {
        let relative = path
            .strip_prefix(root)
            .map_err(|_| SessionMetadataError)?
            .to_path_buf();
        return Ok((root.to_path_buf(), relative));
    }
    if parent_name == "----" {
        return Err(SessionMetadataError);
    }
    Ok((parent.to_path_buf(), PathBuf::from(file_name)))
}

pub fn parse_session_header(
    file_name: &str,
    bytes: &[u8],
) -> Result<PiSessionHeader, SessionMetadataError> {
    if bytes.is_empty() || bytes.len() > MAX_RECORD_BYTES {
        return Err(SessionMetadataError);
    }
    let expected_id = session_id_from_name(file_name)?;
    let header: PiSessionHeader =
        serde_json::from_slice(bytes).map_err(|_| SessionMetadataError)?;
    if header.record_type != "session"
        || !matches!(header.version, None | Some(1..=3))
        || header.id != expected_id
        || header.timestamp.is_empty()
        || header.timestamp.len() > MAX_TIMESTAMP_BYTES
        || header.timestamp.chars().any(char::is_control)
        || !strict_lexical_absolute_path(&header.cwd)
        || header
            .parent_session
            .as_deref()
            .is_some_and(|parent| !strict_lexical_absolute_path(parent))
    {
        return Err(SessionMetadataError);
    }
    Ok(header)
}

pub fn namespace_from_header(
    call: &evertrace_domain::evidence::SourceLocalNativeCall,
    bytes: &[u8],
    device: u64,
    inode: u64,
    file_length: u64,
) -> Result<evertrace_domain::evidence::SourceLocalNamespaceWitness, SessionMetadataError> {
    use evertrace_domain::evidence::{
        SourceLocalNamespace, SourceLocalNamespaceWitness, SourceLocalProfile,
    };
    let path = call
        .transcript_path
        .as_deref()
        .ok_or(SessionMetadataError)?;
    let (_, relative) = pi_session_path(path)?;
    let name = relative
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or(SessionMetadataError)?;
    let header = parse_session_header(name, bytes)?;
    if header.id != call.session_id
        || call
            .agent_id
            .as_ref()
            .is_some_and(|agent| *agent != header.id)
    {
        return Err(SessionMetadataError);
    }
    let witness = SourceLocalNamespaceWitness {
        namespace: SourceLocalNamespace {
            profile: SourceLocalProfile::NativeHookV1,
            root_session: call.session_id.clone(),
            thread: header.id.clone(),
            rollout: header.id,
        },
        transcript_path: path.into(),
        filesystem_device: device,
        filesystem_inode: inode,
        observed_file_length: file_length,
        metadata_length: u32::try_from(bytes.len()).map_err(|_| SessionMetadataError)?,
    };
    witness.validate().map_err(|_| SessionMetadataError)?;
    Ok(witness)
}

#[derive(Deserialize)]
struct EntryIdRecord<'a> {
    #[serde(borrow, rename = "type")]
    record_type: std::borrow::Cow<'a, str>,
    #[serde(borrow, default)]
    id: Option<std::borrow::Cow<'a, str>>,
}

/// Extracts the non-header entry `id` from a Pi JSONL record without allocating for unescaped fields.
pub fn extract_entry_id_cow(line: &[u8]) -> Option<std::borrow::Cow<'_, str>> {
    if line.is_empty() {
        return None;
    }
    let record: EntryIdRecord<'_> = serde_json::from_slice(line).ok()?;
    if record.record_type == "session" {
        return None;
    }
    let id = record.id?;
    if id.is_empty() || id.len() > MAX_SESSION_ID_BYTES || id.chars().any(char::is_control) {
        return None;
    }
    Some(id)
}

/// Extracts the non-header entry `id` from a Pi JSONL record for `/fork` prefix deduplication.
pub fn extract_entry_id(line: &[u8]) -> Option<String> {
    extract_entry_id_cow(line).map(std::borrow::Cow::into_owned)
}

struct LenientMessageTimestamp(Option<i64>);

impl<'de> Deserialize<'de> for LenientMessageTimestamp {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = LenientMessageTimestamp;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(LenientMessageTimestamp(None))
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(LenientMessageTimestamp(None))
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(LenientMessageTimestamp(None))
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(LenientMessageTimestamp(None))
            }
            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(LenientMessageTimestamp(None))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(LenientMessageTimestamp(None))
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(LenientMessageTimestamp(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
                skip_seq(seq)?;
                Ok(LenientMessageTimestamp(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut ts = None;
                while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    if key.as_ref() == "timestamp" {
                        ts = map.next_value::<LenientOptI64>()?.0;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(LenientMessageTimestamp(ts))
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// Extracts a Pi record's RFC3339 `timestamp` or `message.timestamp` (epoch ms) in one zero-DOM pass.
pub fn pi_record_source_timestamp(bytes: &[u8]) -> Option<ParsedSourceTimestamp> {
    struct PiTimestampWrapper(Option<ParsedSourceTimestamp>);
    impl<'de> Deserialize<'de> for PiTimestampWrapper {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = PiTimestampWrapper;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("Pi JSONL object")
                }
                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                    let mut root_ts: Option<std::borrow::Cow<'de, str>> = None;
                    let mut msg_ts_ms: Option<i64> = None;
                    while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                        match key.as_ref() {
                            "timestamp" => {
                                root_ts = map.next_value::<LenientOptStr<'de>>()?.0;
                            }
                            "message" => {
                                msg_ts_ms = map.next_value::<LenientMessageTimestamp>()?.0;
                            }
                            _ => {
                                map.next_value::<IgnoredAny>()?;
                            }
                        }
                    }
                    let parsed = root_ts
                        .as_deref()
                        .and_then(parse_source_timestamp)
                        .or_else(|| msg_ts_ms.and_then(parse_epoch_millis_timestamp));
                    Ok(PiTimestampWrapper(parsed))
                }
            }
            deserializer.deserialize_map(V)
        }
    }
    serde_json::from_slice::<PiTimestampWrapper>(bytes)
        .ok()
        .and_then(|wrapper| wrapper.0)
}

/// Extracts `(latest_session_info_name, first_user_message_text)` from a bounded Pi JSONL slice.
/// Partial leading/trailing lines from arbitrary byte windows are skipped safely.
pub fn parse_pi_title_from_jsonl_chunk(bytes: &[u8]) -> (Option<String>, Option<String>) {
    let mut session_info_name: Option<String> = None;
    let mut first_user_text: Option<String> = None;
    for raw_line in bytes.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() || line[0] != b'{' {
            continue;
        }
        let maybe_info = line.windows(12).any(|w| w == b"session_info");
        let maybe_user = first_user_text.is_none() && line.windows(4).any(|w| w == b"user");
        if !maybe_info && !maybe_user {
            continue;
        }
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(line) else {
            continue;
        };
        let Some(record_type) = value.get("type").and_then(serde_json::Value::as_str) else {
            continue;
        };
        match record_type {
            "session_info" => {
                if let Some(name) = value
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    session_info_name = Some(name.to_owned());
                }
            }
            "message" if first_user_text.is_none() => {
                let Some(message) = value.get("message") else {
                    continue;
                };
                if message.get("role").and_then(serde_json::Value::as_str) != Some("user") {
                    continue;
                }
                if let Some(text) = extract_pi_message_text(message.get("content")) {
                    first_user_text = Some(text);
                }
            }
            _ => {}
        }
    }
    (session_info_name, first_user_text)
}

fn extract_pi_message_text(content: Option<&serde_json::Value>) -> Option<String> {
    match content? {
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        }
        serde_json::Value::Array(items) => {
            for item in items {
                let kind = item.get("type").and_then(serde_json::Value::as_str);
                if matches!(kind, Some("text" | "input_text") | None)
                    && let Some(text) = item
                        .get("text")
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                {
                    return Some(text.to_owned());
                }
            }
            None
        }
        _ => None,
    }
}

fn strict_lexical_absolute_path(value: &str) -> bool {
    normalize_lexical_absolute(value).is_some()
}

fn valid_filename_timestamp(value: &str) -> bool {
    if value.len() != 24
        || !value.bytes().enumerate().all(|(index, byte)| match index {
            4 | 7 | 13 | 16 | 19 => byte == b'-',
            10 => byte == b'T',
            23 => byte == b'Z',
            _ => byte.is_ascii_digit(),
        })
    {
        return false;
    }
    let number = |range: std::ops::Range<usize>| value[range].parse::<u32>().unwrap_or(u32::MAX);
    let year = number(0..4);
    let month = number(5..7);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&number(8..10))
        && number(11..13) < 24
        && number(14..16) < 60
        && number(17..19) < 60
}

#[cfg(test)]
mod tests {
    use super::*;
    use evertrace_domain::evidence::SourceLocalNativeCall;

    #[test]
    fn pi_session_path_validates_layout_charset_and_rejects_traversal() {
        let id = "019d0000-0000-7000-8000-0000000000a1";
        let path = format!(
            "/home/u/.pi/agent/sessions/--home-u-proj--/2026-10-18T12-34-56-789Z_{id}.jsonl"
        );
        let (root, rel) = pi_session_path(&path).unwrap();
        assert_eq!(root, Path::new("/home/u/.pi/agent/sessions"));
        assert_eq!(
            rel,
            Path::new(&format!(
                "--home-u-proj--/2026-10-18T12-34-56-789Z_{id}.jsonl"
            ))
        );

        let flat = format!("/home/u/custom/pi-sessions/2026-10-18T12-34-56-789Z_{id}.jsonl");
        let (flat_root, flat_rel) = pi_session_path(&flat).unwrap();
        assert_eq!(flat_root, Path::new("/home/u/custom/pi-sessions"));
        assert_eq!(
            flat_rel,
            Path::new(&format!("2026-10-18T12-34-56-789Z_{id}.jsonl"))
        );

        let custom =
            "/home/u/.pi/agent/sessions/--proj--/2026-02-28T00-00-00-000Z_custom_id.v1-2.jsonl";
        assert!(pi_session_path(custom).is_ok());

        for bad in [
            "relative/sessions/--proj--/2026-10-18T12-34-56-789Z_a1.jsonl",
            "/2026-10-18T12-34-56-789Z_a1.jsonl",
            "/home/u/.pi/agent/sessions/--proj--/../2026-10-18T12-34-56-789Z_a1.jsonl",
            "/home/u/.pi/agent/sessions/./--proj--/2026-10-18T12-34-56-789Z_a1.jsonl",
            "/home/u/.pi/agent/sessions/----/2026-10-18T12-34-56-789Z_a1.jsonl",
            "/home/u/.pi/agent/sessions/--proj--/2026-02-29T00-00-00-000Z_a1.jsonl",
            "/home/u/.pi/agent/sessions/--proj--/2026-10-18T12-34-56-789Z_-bad.jsonl",
            "/home/u/.pi/agent/sessions/--proj--/2026-10-18T12-34-56-789Z_bad..jsonl",
            "/home/u/.pi/agent/sessions/--proj--/2026-10-18T12-34-56-789Z_bad$id.jsonl",
            &format!(
                "/home/u/.pi/agent/sessions/--proj--/2026-10-18T12-34-56-789Z_{}.jsonl",
                "a".repeat(129)
            ),
        ] {
            assert!(
                pi_session_path(bad).is_err(),
                "expected rejection for {bad}"
            );
        }
    }

    #[test]
    fn parse_session_header_accepts_v1_to_v3_and_rejects_mismatches() {
        let id = "019d0000-0000-7000-8000-0000000000b2";
        let name = format!("2026-10-18T12-34-56-789Z_{id}.jsonl");

        let v1 = serde_json::json!({
            "type": "session",
            "id": id,
            "timestamp": "2026-10-18T12:34:56.789Z",
            "cwd": "/workspace/project"
        });
        let parsed = parse_session_header(&name, &serde_json::to_vec(&v1).unwrap()).unwrap();
        assert_eq!(parsed.effective_version(), 1);
        assert_eq!(parsed.parent_session, None);

        let v3 = serde_json::json!({
            "type": "session",
            "version": 3,
            "id": id,
            "timestamp": "2026-10-18T12:34:56.789Z",
            "cwd": "/workspace/project",
            "parentSession": "/home/u/.pi/agent/sessions/--proj--/parent.jsonl",
            "futureField": true
        });
        let parsed = parse_session_header(&name, &serde_json::to_vec(&v3).unwrap()).unwrap();
        assert_eq!(parsed.effective_version(), 3);
        assert_eq!(
            parsed.parent_session.as_deref(),
            Some("/home/u/.pi/agent/sessions/--proj--/parent.jsonl")
        );

        let mut bad_version = v3.clone();
        bad_version["version"] = serde_json::json!(4);
        assert!(parse_session_header(&name, &serde_json::to_vec(&bad_version).unwrap()).is_err());

        let mut bad_id = v3.clone();
        bad_id["id"] = serde_json::json!("019d0000-0000-7000-8000-0000000000c3");
        assert!(parse_session_header(&name, &serde_json::to_vec(&bad_id).unwrap()).is_err());

        let mut bad_cwd = v3.clone();
        bad_cwd["cwd"] = serde_json::json!("relative/path");
        assert!(parse_session_header(&name, &serde_json::to_vec(&bad_cwd).unwrap()).is_err());

        let mut bad_parent = v3;
        bad_parent["parentSession"] = serde_json::json!("/home/u/../escape.jsonl");
        assert!(parse_session_header(&name, &serde_json::to_vec(&bad_parent).unwrap()).is_err());
    }

    #[test]
    fn namespace_from_header_and_extract_entry_id_behave_as_specified() {
        let id = "019d0000-0000-7000-8000-0000000000d4";
        let path =
            format!("/home/u/.pi/agent/sessions/--proj--/2026-10-18T12-34-56-789Z_{id}.jsonl");
        let header = serde_json::to_vec(&serde_json::json!({
            "type": "session",
            "version": 3,
            "id": id,
            "timestamp": "2026-10-18T12:34:56.789Z",
            "cwd": "/workspace/project"
        }))
        .unwrap();
        let call = SourceLocalNativeCall {
            session_id: id.into(),
            agent_id: None,
            transcript_path: Some(path.clone()),
            request_id: "call_1/0".into(),
            turn_id: "turn-0".into(),
            tool_name: "mcp__evertrace__evertrace".into(),
            namespace_witness: None,
        };
        let witness =
            namespace_from_header(&call, &header, 7, 99, header.len() as u64 + 64).unwrap();
        assert_eq!(witness.namespace.root_session, id);
        assert_eq!(witness.namespace.thread, id);
        assert_eq!(witness.namespace.rollout, id);
        assert_eq!(witness.transcript_path, path);

        assert_eq!(extract_entry_id(&header), None);
        assert_eq!(
            extract_entry_id(br#"{"type":"message","id":"a1b2c3d4","parentId":null}"#),
            Some("a1b2c3d4".into())
        );
        assert_eq!(extract_entry_id(br#"{"type":"message","id":""}"#), None);
        assert_eq!(extract_entry_id(b"not-json"), None);
    }

    #[test]
    fn pi_record_source_timestamp_extracts_rfc3339_and_message_epoch_ms_in_one_pass() {
        let rfc = br#"{"type":"message","id":"m1","timestamp":"2026-12-08T09:00:00.250Z","message":{"role":"assistant","timestamp":1700000000000}}"#;
        assert_eq!(
            pi_record_source_timestamp(rfc).unwrap().timestamp_us,
            1_796_720_400_250_000
        );

        let fallback = concat!(
            r#"{"type":"message","id":"m2","timestamp":"not-a-timestamp","#,
            r#""message":{"role":"user","timestamp":1700000000123,"content":[{"type":"text","text":"hi"}]}}"#
        )
        .as_bytes();
        assert_eq!(
            pi_record_source_timestamp(fallback).unwrap().timestamp_us,
            1_700_000_000_123_000
        );

        let non_str_ts =
            br#"{"type":"message","timestamp":123,"message":{"timestamp":1700000000123}}"#;
        assert_eq!(
            pi_record_source_timestamp(non_str_ts).unwrap().timestamp_us,
            1_700_000_000_123_000
        );

        assert!(
            pi_record_source_timestamp(br#"{"type":"message","message":{"timestamp":-1}}"#)
                .is_none()
        );
        assert!(pi_record_source_timestamp(br#"{"type":"message","message":"invalid"}"#).is_none());
        assert!(
            pi_record_source_timestamp(
                br#"{"type":"message","timestamp":"2026-12-08T09:00:00Z","message":{bad"#
            )
            .is_none()
        );
    }

    #[test]
    fn parse_pi_title_from_jsonl_chunk_extracts_session_info_and_first_user_safely() {
        let chunk = concat!(
            "truncated-leading-fragment\"}\n",
            r#"{"type":"model_change","id":"m1"}"#,
            "\n",
            r#"{"type":"message","message":{"role":"assistant","content":"ignored"}}"#,
            "\n",
            r#"{"type":"message","message":{"role":"user","content":[{"type":"text","text":"First prompt"}]}}"#,
            "\n",
            r#"{"type":"session_info","name":"Renamed Session"}"#,
            "\n",
            "{\"type\":\"truncated-tail"
        );
        assert_eq!(
            parse_pi_title_from_jsonl_chunk(chunk.as_bytes()),
            (Some("Renamed Session".into()), Some("First prompt".into()))
        );

        let user_only =
            br#"{"type":"message","message":{"role":"user","content":"Plain string prompt"}}"#;
        assert_eq!(
            parse_pi_title_from_jsonl_chunk(user_only),
            (None, Some("Plain string prompt".into()))
        );
    }
}
