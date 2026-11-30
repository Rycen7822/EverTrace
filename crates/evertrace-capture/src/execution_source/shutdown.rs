//! A pinned host's shutdown of an interrupted execution context.

use std::collections::BTreeMap;

use evertrace_domain::{
    evidence::{
        CorrelationAdmission, EvidenceByteRange, HostCorrelationEvidence, ObservationRole,
        SourceObservation, SourceReceipt,
    },
    work::TerminalKind,
};
use serde::{Deserialize, de::DeserializeOwned};

use super::{Event, Profile as ExecutionProfile, input_revision, request_id, uuid};
use crate::{CaptureRecordBody, CaptureRecordInput};

pub const HOST_VERSION: &str = "0.166.0";
const MAX_EVENT_BYTES: usize = 8192;
const MAX_TRACKED: usize = 64;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Profile {
    Child,
    Root,
}

impl Profile {
    pub const ALL: [Self; 2] = [Self::Child, Self::Root];

    pub fn from_source_revision(revision: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|profile| profile.source_revision() == revision)
    }

    pub fn from_adapter_version(version: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|profile| profile.adapter_version() == version)
    }

    pub const fn source_revision(self) -> &'static str {
        match self {
            Self::Child => "native-child-shutdown-0.166.0-v1",
            Self::Root => "native-root-shutdown-0.166.0-v1",
        }
    }

    pub const fn adapter_version(self) -> &'static str {
        match self {
            Self::Child => "native-child-shutdown-0.166.0-v1:capture-1",
            Self::Root => "native-root-shutdown-0.166.0-v1:capture-1",
        }
    }

    pub const fn eligible_events(self) -> &'static str {
        match self {
            Self::Child => "native-child-shutdown-events-v1",
            Self::Root => "native-root-shutdown-events-v1",
        }
    }
}

#[derive(Deserialize)]
struct Notice<T> {
    #[serde(default, deserialize_with = "crate::host_events::id_present")]
    id: bool,
    method: String,
    params: T,
}

fn notice<T: DeserializeOwned>(raw: &str, method: &str) -> Option<T> {
    let value: Notice<T> = serde_json::from_str(raw).ok()?;
    (!value.id && value.method == method).then_some(value.params)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Close {
    thread_id: String,
    turn_id: String,
    item: CloseItem,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CloseItem {
    #[serde(rename = "type")]
    kind: String,
    id: String,
    tool: String,
    status: String,
    sender_thread_id: String,
    receiver_thread_ids: [String; 1],
    agents_states: BTreeMap<String, AgentState>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ThreadState {
    thread_id: String,
    status: ThreadStatus,
}

#[derive(Deserialize)]
struct ThreadStatus {
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Closed {
    thread_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TurnEnd {
    thread_id: String,
    turn: Turn,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Turn {
    id: String,
    root_turn_id: Option<String>,
    status: String,
}

#[derive(Deserialize)]
struct AgentState {
    status: String,
}

impl Close {
    fn decode(raw: &str, finished: bool) -> Option<Self> {
        let value: Self = notice(
            raw,
            if finished {
                "item/completed"
            } else {
                "item/started"
            },
        )?;
        let item = &value.item;
        let child = value.child();
        (uuid(&value.thread_id)
            && uuid(&value.turn_id)
            && uuid(child)
            && child != value.thread_id
            && item.sender_thread_id == value.thread_id
            && item.kind == "collabAgentToolCall"
            && item.tool == "closeAgent"
            && request_id(&item.id).is_some()
            && if finished {
                item.status == "completed"
                    && item.agents_states.len() == 1
                    && item
                        .agents_states
                        .get(child)
                        .is_some_and(|state| state.status == "running")
            } else {
                item.status == "inProgress" && item.agents_states.is_empty()
            })
        .then_some(value)
    }

    fn child(&self) -> &str {
        &self.item.receiver_thread_ids[0]
    }

    fn same_action(&self, other: &Self) -> bool {
        self.thread_id == other.thread_id
            && self.turn_id == other.turn_id
            && self.item.id == other.item.id
            && self.child() == other.child()
    }
}

impl TurnEnd {
    fn interrupted_in(&self, launch: &Event, root_turn: &str) -> bool {
        self.thread_id == launch.params.thread_id
            && self.turn.id == launch.params.turn_id
            && self.turn.root_turn_id.as_deref() == Some(root_turn)
            && self.turn.status == "interrupted"
    }
}

fn physical_launch(raw: &str) -> Option<Event> {
    let value = Event::decode(raw.as_bytes())?;
    (value.accepts(ExecutionProfile::Context)
        && value.params.phase == "started"
        && value.params.process_pid.is_some())
    .then_some(value)
}

fn not_loaded(raw: &str, thread: &str) -> bool {
    notice::<ThreadState>(raw, "thread/status/changed")
        .is_some_and(|status| status.thread_id == thread && status.status.kind == "notLoaded")
}

// The same protected launch anchors either shutdown. No lane counter is invented.
fn record(
    profile: Profile,
    events: &[&str],
    instance: &str,
    manifest: &str,
) -> Option<CaptureRecordInput> {
    let launch = *events.first()?;
    let physical = physical_launch(launch)?;
    let context = physical.params.execution_context_id.as_deref()?;
    let thread = &physical.params.thread_id;
    let (reference, child) = match (profile, events) {
        (Profile::Child, [_, started, aborted, unloaded, completed]) => {
            let start = Close::decode(started, false)?;
            let finish = Close::decode(completed, true)?;
            let end: TurnEnd = notice(aborted, "turn/completed")?;
            if !start.same_action(&finish)
                || start.child() != thread
                || !end.interrupted_in(&physical, &start.turn_id)
                || !not_loaded(unloaded, thread)
            {
                return None;
            }
            (
                format!(
                    "native-child-shutdown:{context}:{}:{}",
                    start.turn_id, start.item.id
                ),
                Some(thread.clone()),
            )
        }
        (Profile::Root, [_, aborted, unloaded, completed]) => {
            let end: TurnEnd = notice(aborted, "turn/completed")?;
            let closed: Closed = notice(completed, "thread/closed")?;
            if &closed.thread_id != thread
                || !end.interrupted_in(&physical, &physical.params.turn_id)
                || !not_loaded(unloaded, thread)
            {
                return None;
            }
            (
                format!("native-root-shutdown:{context}:{}", end.turn.id),
                None,
            )
        }
        _ => return None,
    };
    // Keep the native messages as JSON so capture can redact their fields.
    let raw_payload = format!("[{}]", events.join(",")).into_bytes();
    let mut value = input_revision(
        launch,
        instance,
        0,
        manifest,
        ExecutionProfile::Context.revision(),
    )?;
    let lifecycle = value.lifecycle.as_mut()?;
    lifecycle.eligible_event_manifest_ref = profile.eligible_events().into();
    lifecycle.child_session_id = child;
    lifecycle.terminal_event_ref = Some(reference.clone());
    lifecycle.terminal_kind = Some(TerminalKind::Cancelled);
    value.source_revision = profile.source_revision().into();
    value.identity_domain = profile.source_revision().into();
    value.source_ref = reference;
    value.adapter_revision = 1;
    value.parser_revision = 1;
    value.eligible_event_manifest_ref = profile.eligible_events().into();
    value.source_sequence = 1;
    value.source_sequence_origin = Some(1);
    value.source_byte_range = Some(EvidenceByteRange {
        start: 0,
        end: raw_payload.len() as u64,
    });
    value.observation_role = ObservationRole::Lifecycle;
    value.correlation = HostCorrelationEvidence {
        occurrence_schema_version: 1,
        host_instance_id: None,
        host_trace_lineage_id: None,
        host_lane_key: None,
        canonical_event_family: None,
        native_request_id: None,
        physical_execution_ordinal: None,
        pairing_role: ObservationRole::Lifecycle,
        field_provenance: vec![],
        adapter_manifest_ref: manifest.into(),
        adapter_revision: 1,
        strong_gate_receipt_ref: None,
        admission: CorrelationAdmission::Unavailable,
        partial_correlation_ref: None,
        possible_duplicate_group_id: None,
    };
    value.raw_payload = raw_payload;
    Some(value)
}

pub fn record_matches(
    profile: Profile,
    body: &CaptureRecordBody,
    raw: &[u8],
    manifest: &str,
) -> bool {
    if body.original_length > (5 * (MAX_EVENT_BYTES + 1) + 1) as u64 {
        return false;
    }
    let Ok(events) = serde_json::from_slice::<Vec<serde_json::Value>>(raw) else {
        return false;
    };
    let frames = events.iter().map(ToString::to_string).collect::<Vec<_>>();
    let events = frames.iter().map(String::as_str).collect::<Vec<_>>();
    record(profile, &events, body.source_instance_id.as_str(), manifest)
        .is_some_and(|expected| super::record_fields_match(body, &expected, &expected.correlation))
}

pub fn is_observation(observation: &SourceObservation, receipt: &SourceReceipt) -> bool {
    receipt.source_receipt_id == observation.source_receipt_ref
        && receipt.source_observation_id == observation.source_observation_id
        && receipt.source_revision == observation.source_revision
        && Profile::from_source_revision(receipt.source_revision.as_str())
            .is_some_and(|profile| receipt.eligible_event_manifest_ref == profile.eligible_events())
        && receipt.adapter_revision == 1
        && receipt.parser_revision == 1
        && receipt.observation_role == ObservationRole::Lifecycle
        && receipt
            .lifecycle
            .as_ref()
            .is_some_and(|value| value.terminal_kind == Some(TerminalKind::Cancelled))
}

pub fn anchored_to(close: &SourceReceipt, launch: &SourceReceipt) -> bool {
    launch.source_revision.as_str() == ExecutionProfile::Context.source_revision()
        && launch.parser_revision == ExecutionProfile::Context.revision()
        && launch.observation_role == ObservationRole::Intent
        && launch.source_instance_id == close.source_instance_id
        && launch.source_session_ref == close.source_session_ref
        && launch.source_record_identity == close.source_record_identity
        && launch
            .lifecycle
            .as_ref()
            .zip(close.lifecycle.as_ref())
            .is_some_and(|(before, after)| {
                before.host_lane_key == after.host_lane_key
                    && before.incarnation_ref == after.incarnation_ref
                    && before.lane_sequence == after.lane_sequence
            })
}

/// Connection-local evidence. Losing a connection loses its incomplete closes.
#[derive(Default)]
pub(crate) struct Tracker(BTreeMap<String, Current>);

struct Current {
    launch: String,
    closing: Option<String>,
    aborted: Option<String>,
    unloaded: Option<String>,
}

impl Tracker {
    pub(crate) fn observe(
        &mut self,
        raw: &str,
        durable_execution: bool,
        instance: &str,
        manifests: &[(Profile, String)],
    ) -> Option<CaptureRecordInput> {
        let execution = raw.contains("item/commandExecution/attempt");
        let close = raw.contains("closeAgent");
        let turn = raw.contains("turn/completed") || raw.contains("turn/started");
        let status = raw.contains("thread/status/changed");
        let closed = raw.contains("thread/closed");
        if raw.len() > MAX_EVENT_BYTES {
            if execution || close || turn || status || closed {
                self.0.clear();
            }
            return None;
        }
        if execution && let Some(launch) = physical_launch(raw) {
            self.0.remove(&launch.params.thread_id);
            if durable_execution && self.0.len() < MAX_TRACKED {
                self.0.insert(
                    launch.params.thread_id,
                    Current {
                        launch: raw.into(),
                        closing: None,
                        aborted: None,
                        unloaded: None,
                    },
                );
            }
            return None;
        }
        if self.0.is_empty() {
            return None;
        }
        if close {
            if let Some(start) = Close::decode(raw, false) {
                let child = start.child();
                let Some(current) = self.0.get_mut(child) else {
                    return None;
                };
                if current.closing.is_some() || current.aborted.is_some() {
                    self.0.remove(child);
                } else {
                    current.closing = Some(raw.into());
                }
                return None;
            } else if let Some(finish) = Close::decode(raw, true) {
                let current = self.0.remove(finish.child())?;
                let frames = [
                    current.launch.as_str(),
                    current.closing.as_deref()?,
                    current.aborted.as_deref()?,
                    current.unloaded.as_deref()?,
                    raw,
                ];
                return record(
                    Profile::Child,
                    &frames,
                    instance,
                    manifest_for(manifests, Profile::Child)?,
                );
            }
        }
        if turn && let Some(start) = notice::<TurnEnd>(raw, "turn/started") {
            self.0.remove(&start.thread_id);
        } else if turn && let Some(end) = notice::<TurnEnd>(raw, "turn/completed") {
            let current = self.0.get_mut(&end.thread_id)?;
            let launch = physical_launch(&current.launch)?;
            let root = current
                .closing
                .as_deref()
                .and_then(|raw| Close::decode(raw, false));
            let root_turn = root
                .as_ref()
                .map_or(launch.params.turn_id.as_str(), |close| &close.turn_id);
            if end.interrupted_in(&launch, root_turn) && current.aborted.is_none() {
                current.aborted = Some(raw.into());
            } else {
                self.0.remove(&end.thread_id);
            }
        } else if status && let Some(value) = notice::<ThreadState>(raw, "thread/status/changed") {
            let current = self.0.get_mut(&value.thread_id)?;
            let kind = value.status.kind.as_str();
            if kind == "notLoaded" && current.aborted.is_some() && current.unloaded.is_none() {
                current.unloaded = Some(raw.into());
            } else if kind == "notLoaded"
                || current.unloaded.is_some()
                || (kind == "active" && current.aborted.is_some())
            {
                self.0.remove(&value.thread_id);
            }
        } else if closed
            && let Some(value) = notice::<Closed>(raw, "thread/closed")
            && self.0.get(&value.thread_id)?.closing.is_none()
        {
            let current = self.0.remove(&value.thread_id)?;
            let frames = [
                current.launch.as_str(),
                current.aborted.as_deref()?,
                current.unloaded.as_deref()?,
                raw,
            ];
            return record(
                Profile::Root,
                &frames,
                instance,
                manifest_for(manifests, Profile::Root)?,
            );
        }
        None
    }
}

fn manifest_for(manifests: &[(Profile, String)], profile: Profile) -> Option<&str> {
    manifests
        .iter()
        .find(|(key, _)| *key == profile)
        .map(|(_, value)| value.as_str())
}
