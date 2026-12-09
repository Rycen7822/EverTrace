use std::borrow::Cow;

use evertrace_capture::CaptureRecordInput;
use evertrace_codex::json_scan::{
    LenientHasNonEmptyStr, LenientOptBool, LenientOptI64, LenientOptStr, skip_map,
};
use evertrace_codex::source_time::{
    ParsedSourceTimestamp, parse_epoch_millis_timestamp, parse_source_timestamp,
};
use evertrace_domain::evidence::{
    CaptureCompleteness, ContentTrust, CorrelationAdmission, EvidenceByteRange, EvidenceSourceKind,
    HostCorrelationEvidence, IdentityStrength, ObservationRole, SourceRevision, SourceRevisionMode,
    SourceRole, UnsupportedRecordClassification,
};
use evertrace_store::SessionImportCurrent;
use serde::Deserialize;
use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};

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
struct RecordKind<'a> {
    #[serde(rename = "ordinal")]
    _ordinal: Option<u64>,
    #[serde(borrow, rename = "type")]
    record_type: Cow<'a, str>,
    payload: CodexPayloadProbe,
    #[serde(borrow)]
    timestamp: Option<Cow<'a, str>>,
    metadata: Option<ResponseMetadata>,
}

// Archive-only response metadata. Known fields remain typed and non-object
// values fail closed, while forward-compatible keys added by newer Codex builds
// (such as `history_sequence`, `sampled_through_sequence`, or
// `inherited_user_message`) are ignored; response items remain Other and cannot
// enter Message-only synthesis.
#[derive(Deserialize)]
struct ResponseMetadata {
    #[serde(default, rename = "client_authored")]
    _client_authored: bool,
    #[serde(rename = "fallback_token_limit_override")]
    _fallback_token_limit_override: Option<usize>,
    #[serde(rename = "retained_source")]
    _retained_source: Option<IgnoredAny>,
    #[serde(rename = "user_input_order")]
    _user_input_order: Option<u64>,
    #[serde(rename = "mcp_attribution")]
    _mcp_attribution: Option<IgnoredAny>,
}

// Closed source shapes from protocol/src/{protocol,items,user_input}.rs. Completed
// command records remain ImportedClaim evidence, not Host/Work or outcome authority.
// Unknown/complex content stays Other; no item becomes a message by resemblance.
#[derive(Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
enum CompletedItemFallback {
    UserMessage {
        #[serde(rename = "id")]
        _id: String,
        #[serde(rename = "client_id")]
        _client_id: Option<String>,
        content: Vec<UserTextFallback>,
    },
    AgentMessage {
        #[serde(rename = "id")]
        _id: String,
        content: Vec<AgentTextFallback>,
        #[serde(rename = "phase")]
        _phase: Option<MessagePhase>,
        #[serde(rename = "memory_citation")]
        _memory_citation: Option<MessageCitationFallback>,
        #[serde(rename = "delivery")]
        _delivery: Option<MessageDelivery>,
        #[serde(rename = "questions")]
        _questions: Option<Vec<MessageQuestionFallback>>,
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
        _parsed_cmd: Vec<IgnoredAny>,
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageCitationFallback {
    #[serde(rename = "entries")]
    _entries: Vec<MessageCitationEntryFallback>,
    #[serde(rename = "rolloutIds")]
    _rollout_ids: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageCitationEntryFallback {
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
struct MessageQuestionFallback {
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
enum UserTextFallback {
    Text {
        text: String,
        #[serde(default, rename = "text_elements")]
        _text_elements: Vec<TextElementFallback>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TextElementFallback {
    #[serde(rename = "byte_range")]
    _byte_range: TextByteRangeFallback,
    #[serde(rename = "placeholder")]
    _placeholder: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TextByteRangeFallback {
    #[serde(rename = "start")]
    _start: usize,
    #[serde(rename = "end")]
    _end: usize,
}

#[derive(Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
enum AgentTextFallback {
    Text { text: String },
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum CodexPayloadKind {
    UserMessage,
    AgentMessage,
    ItemCompleted,
    Reasoning,
    Message,
    FunctionCall,
    FunctionCallOutput,
    Other,
}

impl CodexPayloadKind {
    fn from_str(value: &str) -> Self {
        match value {
            "user_message" => Self::UserMessage,
            "agent_message" => Self::AgentMessage,
            "item_completed" => Self::ItemCompleted,
            "reasoning" => Self::Reasoning,
            "message" => Self::Message,
            "function_call" => Self::FunctionCall,
            "function_call_output" => Self::FunctionCallOutput,
            _ => Self::Other,
        }
    }
}

enum ParsedCompletedItem {
    Valid(Option<ObservationRole>),
    Reasoning,
    Invalid,
}

macro_rules! lenient_probe_deser {
    ($ty:ty, $expecting:expr, $default:expr; $kind:ident; $($method:item)+) => {
        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> Visitor<'de> for V {
                    type Value = $ty;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str($expecting)
                    }
                    $($method)+
                    evertrace_codex::lenient_visitor_fallbacks!($default; $kind);
                }
                deserializer.deserialize_any(V)
            }
        }
    };
}

trait ProbeBool {
    fn is_valid(self) -> bool;
}

impl ProbeBool for LenientOptI64 {
    fn is_valid(self) -> bool {
        self.0.is_some()
    }
}

struct CheckI32(bool);
impl ProbeBool for CheckI32 {
    fn is_valid(self) -> bool {
        self.0
    }
}
lenient_probe_deser!(
    CheckI32, "i32", CheckI32(false); non_int;
    fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
        Ok(CheckI32(i32::try_from(v).is_ok()))
    }
    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
        Ok(CheckI32(i32::try_from(v).is_ok()))
    }
);

struct CheckStr(bool);
impl ProbeBool for CheckStr {
    fn is_valid(self) -> bool {
        self.0
    }
}
lenient_probe_deser!(
    CheckStr, "string", CheckStr(false); non_str;
    fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
        Ok(CheckStr(true))
    }
);

struct CheckAny;
impl<'de> Deserialize<'de> for CheckAny {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        IgnoredAny::deserialize(deserializer).map(|_| CheckAny)
    }
}
impl ProbeBool for CheckAny {
    fn is_valid(self) -> bool {
        true
    }
}

struct CheckTextElem(bool);
impl<'de> Deserialize<'de> for CheckTextElem {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let val = serde_json::Value::deserialize(deserializer)?;
        Ok(CheckTextElem(
            val.is_object() && TextElementFallback::deserialize(val).is_ok(),
        ))
    }
}
impl ProbeBool for CheckTextElem {
    fn is_valid(self) -> bool {
        self.0
    }
}

fn check_opt<'de, A: MapAccess<'de>, T: Deserialize<'de> + ProbeBool>(
    map: &mut A,
) -> Result<bool, A::Error> {
    Ok(map
        .next_value::<Option<T>>()?
        .is_none_or(ProbeBool::is_valid))
}

struct CheckAllSeq<T>(bool, std::marker::PhantomData<T>);
impl<'de, T: Deserialize<'de> + ProbeBool> Deserialize<'de> for CheckAllSeq<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de> + ProbeBool> Visitor<'de> for V<T> {
            type Value = CheckAllSeq<T>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("array")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut valid = true;
                while let Some(elem) = seq.next_element::<T>()? {
                    valid &= elem.is_valid();
                }
                Ok(CheckAllSeq(valid, std::marker::PhantomData))
            }
            evertrace_codex::lenient_visitor_fallbacks!(
                CheckAllSeq(false, std::marker::PhantomData); non_seq
            );
        }
        deserializer.deserialize_any(V(std::marker::PhantomData))
    }
}

trait CompletedTextItem: for<'de> Deserialize<'de> {
    fn status(&self) -> (bool, bool);
}

struct CheckCompletedSeq<P> {
    valid: bool,
    non_empty_text: bool,
    _marker: std::marker::PhantomData<P>,
}

impl<'de, P: CompletedTextItem> Deserialize<'de> for CheckCompletedSeq<P> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V<P>(std::marker::PhantomData<P>);
        impl<'de, P: CompletedTextItem> Visitor<'de> for V<P> {
            type Value = CheckCompletedSeq<P>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("content array")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut valid = true;
                let mut non_empty_text = false;
                while let Some(item) = seq.next_element::<P>()? {
                    let (ok, has_text) = item.status();
                    valid &= ok;
                    non_empty_text |= has_text;
                }
                Ok(CheckCompletedSeq {
                    valid,
                    non_empty_text,
                    _marker: std::marker::PhantomData,
                })
            }
            evertrace_codex::lenient_visitor_fallbacks!(
                CheckCompletedSeq {
                    valid: false,
                    non_empty_text: false,
                    _marker: std::marker::PhantomData,
                };
                non_seq
            );
        }
        deserializer.deserialize_any(V(std::marker::PhantomData))
    }
}

fn probe_completed_text_item<'de, A: MapAccess<'de>>(
    mut map: A,
    expected_type: &str,
    allow_text_elements: bool,
) -> Result<(bool, bool), A::Error> {
    let mut is_text_type = None;
    let mut text_non_empty = None;
    let mut text_elements_valid = true;
    let mut text_elements_seen = false;
    let mut valid = true;
    while let Some(key) = map.next_key::<Cow<'de, str>>()? {
        match key.as_ref() {
            "type" => {
                if is_text_type.is_some() {
                    valid = false;
                }
                let val = map.next_value::<LenientOptStr<'de>>()?.0;
                is_text_type = Some(val.as_deref() == Some(expected_type));
            }
            "text" => {
                if text_non_empty.is_some() {
                    valid = false;
                }
                match map.next_value::<LenientOptStr<'de>>()?.0 {
                    Some(s) => text_non_empty = Some(!s.trim().is_empty()),
                    None => valid = false,
                }
            }
            "text_elements" if allow_text_elements => {
                if text_elements_seen {
                    valid = false;
                }
                text_elements_seen = true;
                text_elements_valid &= map.next_value::<CheckAllSeq<CheckTextElem>>()?.0;
            }
            _ => {
                map.next_value::<IgnoredAny>()?;
                valid = false;
            }
        }
    }
    let ok = valid && is_text_type == Some(true) && text_non_empty.is_some() && text_elements_valid;
    Ok((ok, ok && text_non_empty == Some(true)))
}

struct UserTextProbe(bool, bool);
impl CompletedTextItem for UserTextProbe {
    fn status(&self) -> (bool, bool) {
        (self.0, self.1)
    }
}
lenient_probe_deser!(
    UserTextProbe, "user text item", UserTextProbe(false, false); non_map;
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        let (ok, non_empty) = probe_completed_text_item(map, "text", true)?;
        Ok(UserTextProbe(ok, non_empty))
    }
);

struct AgentTextProbe(bool, bool);
impl CompletedTextItem for AgentTextProbe {
    fn status(&self) -> (bool, bool) {
        (self.0, self.1)
    }
}
lenient_probe_deser!(
    AgentTextProbe, "agent text item", AgentTextProbe(false, false); non_map;
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        let (ok, non_empty) = probe_completed_text_item(map, "Text", false)?;
        Ok(AgentTextProbe(ok, non_empty))
    }
);

struct CheckOptVia<T>(bool, std::marker::PhantomData<T>);
impl<'de, T: serde::de::DeserializeOwned> Deserialize<'de> for CheckOptVia<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let val = serde_json::Value::deserialize(deserializer)?;
        let ok = Option::<T>::deserialize(val).is_ok();
        Ok(CheckOptVia(ok, std::marker::PhantomData))
    }
}

struct CheckVia<T>(bool, std::marker::PhantomData<T>);
impl<'de, T: serde::de::DeserializeOwned> Deserialize<'de> for CheckVia<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let val = serde_json::Value::deserialize(deserializer)?;
        let ok = T::deserialize(val).is_ok();
        Ok(CheckVia(ok, std::marker::PhantomData))
    }
}

fn parse_completed_user_message<'de, A: MapAccess<'de>>(
    mut map: A,
) -> Result<ParsedCompletedItem, A::Error> {
    let mut id_seen = false;
    let mut client_id_seen = false;
    let mut content_seen = false;
    let mut non_empty_text = false;
    let mut valid = true;
    while let Some(key) = map.next_key::<Cow<'de, str>>()? {
        match key.as_ref() {
            "id" => {
                if id_seen {
                    valid = false;
                }
                id_seen = true;
                valid &= map.next_value::<CheckStr>()?.0;
            }
            "client_id" => {
                if client_id_seen {
                    valid = false;
                }
                client_id_seen = true;
                valid &= check_opt::<_, CheckStr>(&mut map)?;
            }
            "content" => {
                if content_seen {
                    valid = false;
                }
                content_seen = true;
                let seq = map.next_value::<CheckCompletedSeq<UserTextProbe>>()?;
                valid &= seq.valid;
                non_empty_text = seq.non_empty_text;
            }
            _ => {
                map.next_value::<IgnoredAny>()?;
                valid = false;
            }
        }
    }
    if valid && id_seen && content_seen {
        Ok(ParsedCompletedItem::Valid(
            non_empty_text.then_some(ObservationRole::Message),
        ))
    } else {
        Ok(ParsedCompletedItem::Invalid)
    }
}

fn parse_completed_agent_message<'de, A: MapAccess<'de>>(
    mut map: A,
) -> Result<ParsedCompletedItem, A::Error> {
    let mut id_seen = false;
    let mut content_seen = false;
    let mut phase_seen = false;
    let mut citation_seen = false;
    let mut delivery_seen = false;
    let mut questions_seen = false;
    let mut non_empty_text = false;
    let mut valid = true;
    while let Some(key) = map.next_key::<Cow<'de, str>>()? {
        match key.as_ref() {
            "id" => {
                if id_seen {
                    valid = false;
                }
                id_seen = true;
                valid &= map.next_value::<CheckStr>()?.0;
            }
            "content" => {
                if content_seen {
                    valid = false;
                }
                content_seen = true;
                let seq = map.next_value::<CheckCompletedSeq<AgentTextProbe>>()?;
                valid &= seq.valid;
                non_empty_text = seq.non_empty_text;
            }
            "phase" => {
                if phase_seen {
                    valid = false;
                }
                phase_seen = true;
                valid &= map.next_value::<CheckOptVia<MessagePhase>>()?.0;
            }
            "memory_citation" => {
                if citation_seen {
                    valid = false;
                }
                citation_seen = true;
                valid &= map.next_value::<CheckOptVia<MessageCitationFallback>>()?.0;
            }
            "delivery" => {
                if delivery_seen {
                    valid = false;
                }
                delivery_seen = true;
                valid &= map.next_value::<CheckOptVia<MessageDelivery>>()?.0;
            }
            "questions" => {
                if questions_seen {
                    valid = false;
                }
                questions_seen = true;
                valid &= map
                    .next_value::<CheckOptVia<Vec<MessageQuestionFallback>>>()?
                    .0;
            }
            _ => {
                map.next_value::<IgnoredAny>()?;
                valid = false;
            }
        }
    }
    if valid && id_seen && content_seen {
        Ok(ParsedCompletedItem::Valid(
            non_empty_text.then_some(ObservationRole::Message),
        ))
    } else {
        Ok(ParsedCompletedItem::Invalid)
    }
}

fn parse_completed_command_execution<'de, A: MapAccess<'de>>(
    mut map: A,
) -> Result<ParsedCompletedItem, A::Error> {
    let mut id_seen = false;
    let mut process_id_seen = false;
    let mut command_seen = false;
    let mut cwd_seen = false;
    let mut parsed_cmd_seen = false;
    let mut source_seen = false;
    let mut status_seen = false;
    let mut output_seen = false;
    let mut exit_code_seen = false;
    let mut duration_seen = false;
    let mut valid = true;
    while let Some(key) = map.next_key::<Cow<'de, str>>()? {
        match key.as_ref() {
            "id" => {
                if id_seen {
                    valid = false;
                }
                id_seen = true;
                valid &= map.next_value::<CheckStr>()?.0;
            }
            "process_id" => {
                if process_id_seen {
                    valid = false;
                }
                process_id_seen = true;
                valid &= check_opt::<_, CheckStr>(&mut map)?;
            }
            "command" => {
                if command_seen {
                    valid = false;
                }
                command_seen = true;
                valid &= map.next_value::<CheckAllSeq<CheckStr>>()?.0;
            }
            "cwd" => {
                if cwd_seen {
                    valid = false;
                }
                cwd_seen = true;
                valid &= map.next_value::<CheckStr>()?.0;
            }
            "parsed_cmd" => {
                if parsed_cmd_seen {
                    valid = false;
                }
                parsed_cmd_seen = true;
                valid &= map.next_value::<CheckAllSeq<CheckAny>>()?.0;
            }
            "source" => {
                if source_seen {
                    valid = false;
                }
                source_seen = true;
                valid &= map.next_value::<CheckVia<CommandSource>>()?.0;
            }
            "status" => {
                if status_seen {
                    valid = false;
                }
                status_seen = true;
                valid &= map.next_value::<CheckVia<CommandStatus>>()?.0;
            }
            "aggregated_output" => {
                if output_seen {
                    valid = false;
                }
                output_seen = true;
                valid &= check_opt::<_, CheckStr>(&mut map)?;
            }
            "exit_code" => {
                if exit_code_seen {
                    valid = false;
                }
                exit_code_seen = true;
                valid &= check_opt::<_, CheckI32>(&mut map)?;
            }
            "duration" => {
                if duration_seen {
                    valid = false;
                }
                duration_seen = true;
                valid &= map.next_value::<CheckOptVia<std::time::Duration>>()?.0;
            }
            _ => {
                map.next_value::<IgnoredAny>()?;
                valid = false;
            }
        }
    }
    if valid && id_seen && command_seen && cwd_seen && parsed_cmd_seen && source_seen && status_seen
    {
        Ok(ParsedCompletedItem::Valid(Some(ObservationRole::Result)))
    } else {
        Ok(ParsedCompletedItem::Invalid)
    }
}

fn eval_completed_item_value(val: &serde_json::Value) -> ParsedCompletedItem {
    match CompletedItemFallback::deserialize(val) {
        Ok(CompletedItemFallback::UserMessage { content, .. }) => ParsedCompletedItem::Valid(
            content
                .iter()
                .any(|UserTextFallback::Text { text, .. }| !text.trim().is_empty())
                .then_some(ObservationRole::Message),
        ),
        Ok(CompletedItemFallback::AgentMessage { content, .. }) => ParsedCompletedItem::Valid(
            content
                .iter()
                .any(|AgentTextFallback::Text { text }| !text.trim().is_empty())
                .then_some(ObservationRole::Message),
        ),
        Ok(CompletedItemFallback::CommandExecution { .. }) => {
            ParsedCompletedItem::Valid(Some(ObservationRole::Result))
        }
        Err(_) => {
            if val.get("type").and_then(serde_json::Value::as_str) == Some("Reasoning") {
                ParsedCompletedItem::Reasoning
            } else {
                ParsedCompletedItem::Invalid
            }
        }
    }
}

lenient_probe_deser!(
    ParsedCompletedItem, "completed item", ParsedCompletedItem::Invalid; non_map;
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let Some(first_key) = map.next_key::<String>()? else {
            return Ok(ParsedCompletedItem::Invalid);
        };
        if first_key == "type" {
            let kind = map.next_value::<LenientOptStr<'de>>()?.0;
            return match kind.as_deref() {
                Some("UserMessage") => parse_completed_user_message(map),
                Some("AgentMessage") => parse_completed_agent_message(map),
                Some("CommandExecution") => parse_completed_command_execution(map),
                Some("Reasoning") => {
                    skip_map(map)?;
                    Ok(ParsedCompletedItem::Reasoning)
                }
                _ => {
                    skip_map(map)?;
                    Ok(ParsedCompletedItem::Invalid)
                }
            };
        }
        let first_val = map.next_value::<serde_json::Value>()?;
        let mut obj = serde_json::Map::new();
        obj.insert(first_key, first_val);
        while let Some((k, v)) = map.next_entry::<String, serde_json::Value>()? {
            obj.insert(k, v);
        }
        Ok(eval_completed_item_value(&serde_json::Value::Object(obj)))
    }
);

struct CodexPayloadProbe {
    kind: Option<CodexPayloadKind>,
    completed_visibility: Option<RecordVisibility>,
}

impl CodexPayloadProbe {
    const fn empty() -> Self {
        Self {
            kind: None,
            completed_visibility: None,
        }
    }
}

lenient_probe_deser!(
    CodexPayloadProbe, "Codex payload", CodexPayloadProbe::empty(); non_map;
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut kind: Option<CodexPayloadKind> = None;
        let mut type_count = 0_u32;
        let mut thread_id_seen = false;
        let mut turn_id_seen = false;
        let mut item_seen = false;
        let mut started_seen = false;
        let mut completed_seen = false;
        let mut event_valid = true;
        let mut item_parsed: Option<ParsedCompletedItem> = None;
        let mut buffered_item: Option<serde_json::Value> = None;

        while let Some(key) = map.next_key::<Cow<'de, str>>()? {
            match key.as_ref() {
                "type" => {
                    type_count += 1;
                    if type_count > 1 {
                        event_valid = false;
                    }
                    let val = map.next_value::<LenientOptStr<'de>>()?.0;
                    kind = val.as_deref().map(CodexPayloadKind::from_str);
                    if !matches!(kind, None | Some(CodexPayloadKind::ItemCompleted)) {
                        skip_map(map)?;
                        return Ok(CodexPayloadProbe {
                            kind,
                            completed_visibility: None,
                        });
                    }
                }
                "thread_id" => {
                    if thread_id_seen {
                        event_valid = false;
                    }
                    thread_id_seen = true;
                    event_valid &= map.next_value::<CheckStr>()?.0;
                }
                "turn_id" => {
                    if turn_id_seen {
                        event_valid = false;
                    }
                    turn_id_seen = true;
                    event_valid &= map.next_value::<CheckStr>()?.0;
                }
                "started_at_ms" => {
                    if started_seen {
                        event_valid = false;
                    }
                    started_seen = true;
                    event_valid &= check_opt::<_, LenientOptI64>(&mut map)?;
                }
                "completed_at_ms" => {
                    if completed_seen {
                        event_valid = false;
                    }
                    completed_seen = true;
                    event_valid &= map.next_value::<LenientOptI64>()?.0.is_some();
                }
                "item" => {
                    if item_seen {
                        event_valid = false;
                    }
                    item_seen = true;
                    if kind == Some(CodexPayloadKind::ItemCompleted) {
                        item_parsed = Some(map.next_value::<ParsedCompletedItem>()?);
                    } else {
                        buffered_item = Some(map.next_value::<serde_json::Value>()?);
                    }
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                    event_valid = false;
                }
            }
        }
        let completed_visibility = if kind == Some(CodexPayloadKind::ItemCompleted) {
            let item_res = item_parsed
                .or_else(|| buffered_item.as_ref().map(eval_completed_item_value));
            let event_ok = event_valid && thread_id_seen && turn_id_seen;
            Some(match (event_ok, item_res) {
                (true, Some(ParsedCompletedItem::Valid(Some(role)))) => RecordVisibility {
                    source_time: None,
                    role,
                    unsupported: None,
                    surface_eligible: true,
                },
                (_, Some(ParsedCompletedItem::Reasoning)) => RecordVisibility::unsupported(
                    UnsupportedRecordClassification::Reasoning,
                ),
                _ => RecordVisibility::unsupported(
                    UnsupportedRecordClassification::UnknownRecordType,
                ),
            })
        } else {
            None
        };
        Ok(CodexPayloadProbe {
            kind,
            completed_visibility,
        })
    }
);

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

#[derive(Clone, Copy, Eq, PartialEq)]
enum PiRecordType {
    StateProbe,
    BranchSummary,
    CustomMessage,
    Message,
    Unknown,
}

impl PiRecordType {
    fn from_str(value: &str) -> Self {
        match value {
            "session"
            | "model_change"
            | "thinking_level_change"
            | "usage"
            | "label"
            | "session_info"
            | "compaction"
            | "context_edit"
            | "custom"
            | "system" => Self::StateProbe,
            "branch_summary" => Self::BranchSummary,
            "custom_message" => Self::CustomMessage,
            "message" => Self::Message,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum PiMessageRole {
    User,
    Assistant,
    ToolResult,
    BashExecution,
    BranchSummary,
    Custom,
    StateProbe,
    Unknown,
}

impl PiMessageRole {
    fn from_str(value: &str) -> Self {
        match value {
            "user" => Self::User,
            "assistant" => Self::Assistant,
            "toolResult" => Self::ToolResult,
            "bashExecution" => Self::BashExecution,
            "branchSummary" => Self::BranchSummary,
            "custom" => Self::Custom,
            "compactionSummary" | "system" => Self::StateProbe,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum PiBlockKind {
    Text,
    ToolCall,
    Thinking,
    Other,
}

#[derive(Default)]
struct PiContentSummary {
    is_non_empty_str: bool,
    is_array: bool,
    has_array_text: bool,
    has_tool_call: bool,
    has_thinking: bool,
}

impl PiContentSummary {
    fn has_non_empty_text(&self) -> bool {
        self.is_non_empty_str || self.has_array_text
    }
}

struct PiContentBlockProbe {
    kind: Option<PiBlockKind>,
    has_non_empty_text: bool,
}

lenient_probe_deser!(
    PiContentBlockProbe,
    "any JSON value",
    PiContentBlockProbe {
        kind: None,
        has_non_empty_text: false,
    };
    non_map;
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut kind: Option<PiBlockKind> = None;
        let mut has_non_empty_text = false;
        while let Some(key) = map.next_key::<Cow<'de, str>>()? {
            match key.as_ref() {
                "type" => {
                    let val = map.next_value::<LenientOptStr<'de>>()?.0;
                    kind = val.as_deref().map(|t| match t {
                        "text" => PiBlockKind::Text,
                        "toolCall" => PiBlockKind::ToolCall,
                        "thinking" => PiBlockKind::Thinking,
                        _ => PiBlockKind::Other,
                    });
                }
                "text"
                    if !matches!(
                        kind,
                        Some(
                            PiBlockKind::ToolCall
                                | PiBlockKind::Thinking
                                | PiBlockKind::Other
                        )
                    ) =>
                {
                    has_non_empty_text = map.next_value::<LenientHasNonEmptyStr>()?.0;
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(PiContentBlockProbe {
            kind,
            has_non_empty_text,
        })
    }
);

lenient_probe_deser!(
    PiContentSummary,
    "any JSON value",
    PiContentSummary::default();
    non_str_or_seq;
    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
        Ok(PiContentSummary {
            is_non_empty_str: !v.trim().is_empty(),
            ..Default::default()
        })
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut summary = PiContentSummary {
            is_array: true,
            ..Default::default()
        };
        while let Some(block) = seq.next_element::<PiContentBlockProbe>()? {
            match block.kind {
                Some(PiBlockKind::Text) if block.has_non_empty_text => {
                    summary.has_array_text = true;
                }
                Some(PiBlockKind::ToolCall) => summary.has_tool_call = true,
                Some(PiBlockKind::Thinking) => summary.has_thinking = true,
                _ => {}
            }
        }
        Ok(summary)
    }
);

#[derive(Default)]
struct PiMessageProbe {
    is_object: bool,
    role: Option<PiMessageRole>,
    exclude_from_context: Option<bool>,
    summary_non_empty: bool,
    content: Option<PiContentSummary>,
    timestamp_ms: Option<i64>,
}

lenient_probe_deser!(
    PiMessageProbe,
    "any JSON value",
    PiMessageProbe::default();
    non_map;
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut probe = PiMessageProbe {
            is_object: true,
            ..Default::default()
        };
        while let Some(key) = map.next_key::<Cow<'de, str>>()? {
            match key.as_ref() {
                "role" => {
                    let val = map.next_value::<LenientOptStr<'de>>()?.0;
                    probe.role = val.as_deref().map(PiMessageRole::from_str);
                }
                "excludeFromContext" => {
                    probe.exclude_from_context = map.next_value::<LenientOptBool>()?.0;
                }
                "summary" => {
                    probe.summary_non_empty = map.next_value::<LenientHasNonEmptyStr>()?.0;
                }
                "content" => {
                    probe.content = Some(map.next_value::<PiContentSummary>()?);
                }
                "timestamp" => {
                    probe.timestamp_ms = map.next_value::<LenientOptI64>()?.0;
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(probe)
    }
);

fn classify_pi_message_probe(message: Option<&PiMessageProbe>) -> RecordVisibility {
    let Some(message) = message.filter(|m| m.is_object) else {
        return RecordVisibility::unsupported(UnsupportedRecordClassification::UnknownRecordType);
    };
    match message.role {
        Some(PiMessageRole::User) => RecordVisibility::message(
            message
                .content
                .as_ref()
                .is_some_and(PiContentSummary::has_non_empty_text),
        ),
        Some(PiMessageRole::Assistant) => classify_pi_assistant_summary(message.content.as_ref()),
        Some(PiMessageRole::ToolResult) => RecordVisibility::result(true),
        Some(PiMessageRole::BashExecution) => {
            RecordVisibility::result(!message.exclude_from_context.unwrap_or(false))
        }
        Some(PiMessageRole::BranchSummary) => RecordVisibility::other(message.summary_non_empty),
        Some(PiMessageRole::Custom) => RecordVisibility::other(
            message
                .content
                .as_ref()
                .is_some_and(PiContentSummary::has_non_empty_text),
        ),
        Some(PiMessageRole::StateProbe) => RecordVisibility::state_probe(),
        Some(PiMessageRole::Unknown) | None => {
            RecordVisibility::unsupported(UnsupportedRecordClassification::UnknownRecordType)
        }
    }
}

fn classify_pi_assistant_summary(content: Option<&PiContentSummary>) -> RecordVisibility {
    let Some(content) = content else {
        return RecordVisibility::unsupported(UnsupportedRecordClassification::UnknownRecordType);
    };
    if content.is_non_empty_str {
        return RecordVisibility::message(true);
    }
    if !content.is_array {
        return RecordVisibility::unsupported(UnsupportedRecordClassification::UnknownRecordType);
    }
    if content.has_array_text {
        RecordVisibility::message(true)
    } else if content.has_tool_call {
        RecordVisibility::intent(true)
    } else if content.has_thinking {
        RecordVisibility::unsupported(UnsupportedRecordClassification::Reasoning)
    } else {
        RecordVisibility::unsupported(UnsupportedRecordClassification::UnknownRecordType)
    }
}

fn classify_pi_record(bytes: &[u8]) -> Result<RecordVisibility, SessionImportError> {
    struct PiClassifyWrapper(Option<RecordVisibility>);
    impl<'de> Deserialize<'de> for PiClassifyWrapper {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = PiClassifyWrapper;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("Pi JSONL object")
                }
                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                    let mut record_type: Option<PiRecordType> = None;
                    let mut root_ts: Option<ParsedSourceTimestamp> = None;
                    let mut summary_non_empty = false;
                    let mut content: Option<PiContentSummary> = None;
                    let mut message: Option<PiMessageProbe> = None;
                    while let Some(key) = map.next_key::<Cow<'de, str>>()? {
                        match key.as_ref() {
                            "type" => {
                                let val = map.next_value::<LenientOptStr<'de>>()?.0;
                                record_type = val.as_deref().map(PiRecordType::from_str);
                            }
                            "timestamp" => {
                                let val = map.next_value::<LenientOptStr<'de>>()?.0;
                                root_ts = val.as_deref().and_then(parse_source_timestamp);
                            }
                            "summary"
                                if matches!(
                                    record_type,
                                    None | Some(PiRecordType::BranchSummary)
                                ) =>
                            {
                                summary_non_empty = map.next_value::<LenientHasNonEmptyStr>()?.0;
                            }
                            "content"
                                if matches!(
                                    record_type,
                                    None | Some(PiRecordType::CustomMessage)
                                ) =>
                            {
                                content = Some(map.next_value::<PiContentSummary>()?);
                            }
                            "message"
                                if matches!(record_type, None | Some(PiRecordType::Message))
                                    || root_ts.is_none() =>
                            {
                                message = Some(map.next_value::<PiMessageProbe>()?);
                            }
                            _ => {
                                map.next_value::<IgnoredAny>()?;
                            }
                        }
                    }
                    let Some(record_type) = record_type else {
                        return Ok(PiClassifyWrapper(None));
                    };
                    let source_time = root_ts.or_else(|| {
                        message
                            .as_ref()
                            .and_then(|m| m.timestamp_ms)
                            .and_then(parse_epoch_millis_timestamp)
                    });
                    let mut visibility = match record_type {
                        PiRecordType::StateProbe => RecordVisibility::state_probe(),
                        PiRecordType::BranchSummary => RecordVisibility::other(summary_non_empty),
                        PiRecordType::CustomMessage => RecordVisibility::other(
                            content
                                .as_ref()
                                .is_some_and(PiContentSummary::has_non_empty_text),
                        ),
                        PiRecordType::Message => classify_pi_message_probe(message.as_ref()),
                        PiRecordType::Unknown => RecordVisibility::unsupported(
                            UnsupportedRecordClassification::UnknownRecordType,
                        ),
                    };
                    visibility.source_time = source_time;
                    Ok(PiClassifyWrapper(Some(visibility)))
                }
            }
            deserializer.deserialize_map(V)
        }
    }
    serde_json::from_slice::<PiClassifyWrapper>(bytes)
        .ok()
        .and_then(|wrapper| wrapper.0)
        .ok_or(SessionImportError::Unsupported)
}

pub(super) fn classify_record(bytes: &[u8]) -> Result<RecordVisibility, SessionImportError> {
    let record: RecordKind<'_> =
        serde_json::from_slice(bytes).map_err(|_| SessionImportError::Unsupported)?;
    let source_time = record.timestamp.as_deref().and_then(parse_source_timestamp);
    if record.metadata.is_some() && record.record_type != "response_item" {
        return Err(SessionImportError::Unsupported);
    }
    let mut visibility = match (record.record_type.as_ref(), record.payload.kind) {
        ("session_meta" | "turn_context", _) => RecordVisibility::state_probe(),
        ("event_msg", Some(CodexPayloadKind::UserMessage | CodexPayloadKind::AgentMessage)) => {
            RecordVisibility::message(true)
        }
        ("event_msg", Some(CodexPayloadKind::ItemCompleted)) => {
            record.payload.completed_visibility.unwrap_or_else(|| {
                RecordVisibility::unsupported(UnsupportedRecordClassification::UnknownRecordType)
            })
        }
        ("response_item", Some(CodexPayloadKind::Reasoning)) => {
            RecordVisibility::unsupported(UnsupportedRecordClassification::Reasoning)
        }
        ("response_item", Some(CodexPayloadKind::Message)) => RecordVisibility::other(true),
        ("response_item", Some(CodexPayloadKind::FunctionCall)) => RecordVisibility::intent(false),
        ("response_item", Some(CodexPayloadKind::FunctionCallOutput)) => {
            RecordVisibility::result(false)
        }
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
