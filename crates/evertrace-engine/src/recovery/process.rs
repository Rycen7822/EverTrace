//! Explicit qualification of the code-pinned process source, never an experiment executor.
use std::{
    collections::{BTreeMap, BTreeSet},
    str::FromStr,
};

use evertrace_capture::{CasDigest, CasStore, RuntimeSnapshot, process_source};
use evertrace_codex::{
    adapter_manifest::AdapterKind,
    probe::{
        EvidenceSourceKind, GateResult, HostProbeReport, NormalizationCanaryEvidence,
        NormalizationEvidence, OccurrenceEvidence, ProbeContext, ProbeEvidence,
    },
};
use evertrace_domain::{
    evidence::{
        EvidenceSurface, SourceObservation, SourceReceipt, SourceRole, hex, payload_fingerprint,
    },
    ids::SourceObservationId,
};
use evertrace_store::{CaptureCurrentContext, JournalPayload};
use serde_json::Value;

use super::{
    CanaryIdentity, CanaryWiring, CurrentCanary, HostCanaryDiagnostic, HostCanaryService,
    HostCanaryStatus, canary_diagnostic, canary_file_identity,
};

pub struct ProcessCanaryRequest {
    pub sources: [SourceObservationId; 3],
}

fn contract_for(work: bool) -> Option<HostProbeReport> {
    if work {
        HostProbeReport::native_source_contract(
            &process_source::work_adapter_version_v2(),
            process_source::WORK_ELIGIBLE_EVENTS_V2,
            process_source::WORK_FORMAT,
        )
    } else {
        HostProbeReport::native_source_contract(
            &process_source::adapter_version(),
            process_source::ELIGIBLE_EVENTS,
            process_source::FORMAT,
        )
    }
    .ok()
}

struct Fact {
    observation: SourceObservation,
    raw: Vec<u8>,
    value: Value,
}

impl HostCanaryService {
    pub async fn run_process_source(&self, request: ProcessCanaryRequest) -> HostCanaryDiagnostic {
        let Ok(_permit) = self.running.try_lock() else {
            return canary_diagnostic(HostCanaryStatus::Running);
        };
        if let Ok(mut current) = self.process_current.lock() {
            *current = None;
        }
        match self.process_source_inner(request).await {
            Some(current) => {
                let result = current.diagnostic.clone();
                if let Ok(mut stored) = self.process_current.lock() {
                    *stored = Some(current);
                    result
                } else {
                    canary_diagnostic(HostCanaryStatus::Unavailable)
                }
            }
            None => canary_diagnostic(HostCanaryStatus::EvidenceMissing),
        }
    }

    pub(crate) fn process_source_report_for(&self, revision: &str) -> Option<HostProbeReport> {
        let work = process_source::is_work_revision(revision);
        if !work && revision != process_source::SOURCE_REVISION {
            return None;
        }
        let current = self.process_current.lock().ok()?;
        let current = current.as_ref()?;
        let identity = current.identity.as_ref()?;
        let report = current.report.as_ref()?;
        let script_matches =
            if let Some(expected_hex) = revision.strip_prefix("process-work-source-v1:") {
                let path = &identity.files.first()?.0;
                let bytes = std::fs::read(path).ok()?;
                let digest = evertrace_capture::CasDigest::for_protected_bytes(&bytes);
                evertrace_domain::evidence::hex(digest.as_bytes()) == expected_hex
            } else {
                true
            };
        (matches!(identity.wiring, CanaryWiring::ProcessSource)
            && identity.valid()
            && script_matches
            && report.manifest().adapter_manifest_id
                == contract_for(work)?.manifest().adapter_manifest_id
            && report.strong_normalization().result() == GateResult::Enabled)
            .then(|| report.clone())
    }

    async fn process_source_inner(&self, request: ProcessCanaryRequest) -> Option<CurrentCanary> {
        if self.candidate.is_some() {
            return None;
        }
        let snapshot_path = RuntimeSnapshot::snapshot_path(&self.data_root);
        let runtime = RuntimeSnapshot::load(&snapshot_path).ok()?;
        if runtime.effective_config_hash != self.config_hash {
            return None;
        }
        let probe = self
            .writer
            .capture_current_context(None, Some(request.sources[0].to_string()), 1)
            .await
            .ok()?;
        let first_obs = probe.items.first().filter(|item| !item.suppressed)?;
        let JournalPayload::SourceObservationRecorded(first_obs) =
            serde_json::from_str(first_obs.selected.payload_json.as_deref()?).ok()?
        else {
            return None;
        };
        let source_revision = first_obs.source_revision.as_str().to_owned();
        let work = process_source::is_work_revision(&source_revision);
        if !work && source_revision != process_source::SOURCE_REVISION {
            return None;
        }
        let context = self
            .writer
            .source_canary_context(request.sources, source_revision.clone())
            .await
            .ok()?;
        let cas = CasStore::open_existing(&runtime.cas_dir).ok()?;
        let facts = protected_facts(context, &cas, &source_revision, work)?;
        let groups = request
            .sources
            .iter()
            .map(|id| {
                let source = facts
                    .iter()
                    .find(|fact| fact.observation.source_observation_id == *id)?;
                let mut group = facts
                    .iter()
                    .filter(|fact| {
                        fact.observation.source_instance_id == source.observation.source_instance_id
                    })
                    .collect::<Vec<_>>();
                group.sort_by_key(|fact| fact.value["sequence"].as_u64());
                Some(group)
            })
            .collect::<Option<Vec<_>>>()?;
        let root = &groups[0];
        let resumed = &groups[1];
        let forked = &groups[2];
        if !generation(root, work)
            || !generation(resumed, work)
            || !root[0].value["generation_parent"].is_null()
            || !parent_matches(root, &resumed[0].value, "resume", work)
        {
            return None;
        }
        let seed = forked
            .iter()
            .find(|fact| fact.observation.source_observation_id == request.sources[2])?;
        let witness = process_source::canary_witness(&seed.raw, &snapshot_path).ok()?;
        // Only the live, nonce-bound export supplies an opening not yet present in L0.
        // It remains probe evidence; do not fabricate or backfill a SourceObservation.
        let opening: Value = serde_json::from_slice(witness.opening_record()).ok()?;
        if !parent_matches(root, &opening, "fork", work)
            || !witness
                .parent_records()
                .eq(root.iter().map(|fact| fact.raw.as_slice()))
            || forked.iter().any(|fact| {
                fact.value["source_epoch"] != opening["source_epoch"]
                    || fact.value["controller"] != opening["controller"]
                    || study_or_work_key(&fact.value, work) != study_or_work_key(&opening, work)
            })
        {
            return None;
        }
        let epochs = [
            root[0].value["source_epoch"].as_str(),
            resumed[0].value["source_epoch"].as_str(),
            opening["source_epoch"].as_str(),
        ]
        .into_iter()
        .collect::<BTreeSet<_>>();
        if epochs.len() != 3 || epochs.contains(&None) {
            return None;
        }
        let mut files = Vec::new();
        for path in [
            witness.script().to_owned(),
            witness.executable().to_owned(),
            self.config_path.clone(),
            snapshot_path,
        ] {
            files.push((path.clone(), canary_file_identity(&path)?));
        }
        let identity = CanaryIdentity {
            files,
            directories: vec![],
            generation: runtime.generation,
            wiring_hash: String::new(),
            wiring: CanaryWiring::ProcessSource,
        };
        let mut observations = Vec::new();
        let mut refs = BTreeSet::new();
        // The existing gate consumes one SHA-256 over length-framed original observations and replay bytes.
        let mut proof = Vec::new();
        for fact in &facts {
            let reference = fact.observation.source_observation_id.to_string();
            proof.extend_from_slice(&(reference.len() as u64).to_be_bytes());
            proof.extend_from_slice(reference.as_bytes());
            proof.extend_from_slice(&(fact.raw.len() as u64).to_be_bytes());
            proof.extend_from_slice(&fact.raw);
            refs.insert(reference.clone());
            let exec_event = if work {
                matches!(
                    fact.value["event"].as_str(),
                    Some(
                        "exec_launch"
                            | "exec_finished"
                            | "git_integration_launch"
                            | "git_integration_finished"
                    )
                )
            } else {
                matches!(
                    fact.value["event"].as_str(),
                    Some("trial_launch" | "trial_finished")
                )
            };
            if exec_event {
                let corr_ok = if work {
                    process_source::work_correlation_matches(
                        &fact.raw,
                        &fact.observation.correlation,
                    )
                } else {
                    process_source::native_correlation_matches(
                        &fact.raw,
                        &fact.observation.correlation,
                    )
                };
                if !corr_ok {
                    return None;
                }
                observations.push(measurement(fact, false)?);
            }
        }
        let replayed = witness.replayed_record() == seed.raw;
        if !replayed || observations.len() > 31 {
            return None;
        }
        observations.push(measurement(seed, true)?);
        proof.extend_from_slice(&(witness.replayed_record().len() as u64).to_be_bytes());
        proof.extend_from_slice(witness.replayed_record());
        proof.extend_from_slice(&(witness.opening_record().len() as u64).to_be_bytes());
        proof.extend_from_slice(witness.opening_record());
        let retry = retry_evidence(root, work) && retry_evidence(resumed, work);
        let original = root.iter().find(|fact| {
            if work {
                matches!(
                    fact.value["event"].as_str(),
                    Some("exec_launch" | "git_integration_launch")
                )
            } else {
                fact.value["event"] == "trial_launch"
            }
        })?;
        let mut missing = original.value.clone();
        missing.as_object_mut()?.remove("execution_ordinal");
        let mut conflict = original.value.clone();
        conflict["request_key"] =
            Value::String(evertrace_domain::revision::RevisionId::new_v7().to_string());
        let intact = encode_source(&original.value)?;
        let missing = encode_source(&missing)?;
        let conflict = encode_source(&conflict)?;
        let actual = &original.observation.correlation;
        let corr_matches = |bytes: &[u8]| {
            if work {
                process_source::work_correlation_matches(bytes, actual)
            } else {
                process_source::native_correlation_matches(bytes, actual)
            }
        };
        if !corr_matches(&intact) {
            return None;
        }
        let fork_isolated =
            root[0].observation.source_instance_id != forked[0].observation.source_instance_id;
        let resume_isolated =
            root[0].observation.source_instance_id != resumed[0].observation.source_instance_id;
        let mut evidence = ProbeEvidence::empty();
        evidence.normalization = Some(NormalizationEvidence {
            evidence_refs: refs.into_iter().collect(),
            observations,
            fork_resume_retry_unique: fork_isolated && resume_isolated && retry,
            replay_rejected: replayed,
            canaries: NormalizationCanaryEvidence {
                fork_isolated,
                resume_isolated,
                retry_ordinal_isolated: retry,
                replay_deduplicated: replayed,
                nonidentity_similarity_not_merged: retry,
                missing_field_rejected: !corr_matches(&missing),
                field_conflict_rejected: !corr_matches(&conflict),
            },
            protected_digest: CasDigest::for_protected_bytes(&proof).to_string(),
        });
        let (adapter_rev, format_name, eligible_events) = if work {
            (
                process_source::work_adapter_version_v2(),
                process_source::WORK_FORMAT.into(),
                process_source::WORK_ELIGIBLE_EVENTS_V2.into(),
            )
        } else {
            (
                process_source::adapter_version(),
                process_source::FORMAT.into(),
                process_source::ELIGIBLE_EVENTS.into(),
            )
        };
        let report = HostProbeReport::evaluate_native_source(
            &ProbeContext {
                adapter_kind: AdapterKind::Other,
                adapter_revision: adapter_rev,
                observed_host_version_range: format_name,
                eligible_event_manifest_ref: eligible_events,
                evidence_source: EvidenceSourceKind::ObservedHostCanary,
            },
            &evidence,
        )
        .ok()?;
        if !identity.valid() {
            return None;
        }
        let status = if report.strong_normalization().result() == GateResult::Enabled {
            HostCanaryStatus::Observed
        } else {
            HostCanaryStatus::EvidenceMissing
        };
        let mut diagnostic = canary_diagnostic(status);
        diagnostic.native_delivery_observed = true;
        diagnostic.qualification = Some(report.qualification());
        Some(CurrentCanary {
            identity: Some(identity),
            diagnostic,
            report: Some(report),
        })
    }
}

fn study_or_work_key<'a>(value: &'a Value, work: bool) -> &'a Value {
    if work {
        &value["work_key"]
    } else {
        &value["study_key"]
    }
}

fn protected_facts(
    context: CaptureCurrentContext,
    cas: &CasStore,
    source_revision: &str,
    work: bool,
) -> Option<Vec<Fact>> {
    if context.next_cursor.is_some() || context.items.is_empty() {
        return None;
    }
    let contract = contract_for(work)?;
    let (expected_adapter, expected_parser) = if work {
        (
            process_source::WORK_ADAPTER_REVISION_V2,
            process_source::WORK_PARSER_REVISION_V2,
        )
    } else {
        (
            process_source::ADAPTER_REVISION,
            process_source::PARSER_REVISION,
        )
    };
    let mut facts = Vec::new();
    let mut bytes = 0_u64;
    for item in context.items {
        if item.suppressed {
            return None;
        }
        let mut observation: Option<SourceObservation> = None;
        let mut receipt: Option<SourceReceipt> = None;
        let mut surface: Option<EvidenceSurface> = None;
        for row in item.source_rows {
            match serde_json::from_str::<JournalPayload>(row.payload_json.as_ref()?.as_str())
                .ok()?
            {
                JournalPayload::SourceObservationRecorded(value) => observation = Some(*value),
                JournalPayload::SourceReceiptRecorded(value) => receipt = Some(*value),
                JournalPayload::EvidenceSurfaceRecorded(value) => surface = Some(*value),
                _ => {}
            }
        }
        let observation = observation?;
        let receipt = receipt?;
        let surface = surface?;
        let (raw, encoded) = cas
            .read_bounded(&CasDigest::from_str(&receipt.cas_ref).ok()?, 131072, 65536)
            .ok()?;
        bytes = bytes.checked_add(encoded + raw.len() as u64)?;
        if bytes > 2 * 1024 * 1024
            || receipt.validate().is_err()
            || observation.validate().is_err()
            || surface.validate().is_err()
            || raw != surface.protected_text.as_bytes()
            || receipt.source_revision.as_str() != source_revision
            || receipt.parser_revision != expected_parser
            || receipt.adapter_revision != expected_adapter
            || receipt.adapter_manifest_ref != contract.manifest().adapter_manifest_id
            || receipt.source_observation_id != observation.source_observation_id
            || observation.source_receipt_ref != receipt.source_receipt_id
            || observation.source_instance_id != receipt.source_instance_id
            || observation.source_revision != receipt.source_revision
            || observation.source_record_identity != receipt.source_record_identity
            || observation.adapter_revision != receipt.adapter_revision
            || observation.correlation.adapter_manifest_ref != receipt.adapter_manifest_ref
            || observation.canonicalization_revision != receipt.canonicalization_revision
            || surface.canonicalization_version != receipt.canonicalization_revision
            || surface.source_observation_revision_ref != observation.source_observation_id
            || receipt.archive_mode != evertrace_domain::evidence::SourceArchiveMode::Exact
            || receipt.unsupported_record_classification.is_some()
            || surface.content_trust != observation.content_trust
            || surface.capture_completeness != observation.capture_completeness
            || receipt.capture_completeness != observation.capture_completeness
            || observation.source_role != SourceRole::Tool
            || surface.source_role != SourceRole::Tool
            || receipt.protected_secret_digest.is_some()
            || !receipt.redaction_spans.is_empty()
            || observation.payload_fingerprint
                != hex(&payload_fingerprint(surface.canonicalization_version, &raw, None).ok()?)
        {
            return None;
        }
        let value = serde_json::from_slice(&raw).ok()?;
        facts.push(Fact {
            observation,
            raw,
            value,
        });
    }
    Some(facts)
}

fn generation(group: &[&Fact], work: bool) -> bool {
    let Some(first) = group.first() else {
        return false;
    };
    let expected_open = if work { "work_started" } else { "study_opened" };
    let expected_fmt = if work {
        process_source::WORK_FORMAT
    } else {
        process_source::FORMAT
    };
    first.value["event"] == expected_open
        && group.iter().enumerate().all(|(index, fact)| {
            fact.value["sequence"].as_u64() == Some(index as u64 + 1)
                && fact.value["format"] == Value::String(expected_fmt.into())
                && fact.value["source_epoch"] == first.value["source_epoch"]
                && fact.value["controller"] == first.value["controller"]
                && study_or_work_key(&fact.value, work) == study_or_work_key(&first.value, work)
        })
}

fn parent_matches(root: &[&Fact], open: &Value, relation: &str, work: bool) -> bool {
    let Some(close) = root.last() else {
        return false;
    };
    let expected_open = if work { "work_started" } else { "study_opened" };
    close.value["event"] == "controller_finished"
        && open["event"] == expected_open
        && open["sequence"] == 1
        && open["generation_parent"]["relation"] == relation
        && open["generation_parent"]["source_epoch"] == root[0].value["source_epoch"]
        && open["generation_parent"]["close_event"] == close.value["event_key"]
        && open["generation_parent"]["close_sequence"] == close.value["sequence"]
        && study_or_work_key(open, work) == study_or_work_key(&root[0].value, work)
}

fn measurement(fact: &Fact, replayed: bool) -> Option<OccurrenceEvidence> {
    use evertrace_domain::evidence::CanonicalEventFamily;
    let value = &fact.observation.correlation;
    let family = match value.canonical_event_family? {
        CanonicalEventFamily::Verify => "verify",
        CanonicalEventFamily::OtherExecutable => "other_executable",
        CanonicalEventFamily::Integrate => "integrate",
        CanonicalEventFamily::Mutate => "mutate",
        CanonicalEventFamily::Read => "read",
        CanonicalEventFamily::Search => "search",
        CanonicalEventFamily::Build => "build",
        CanonicalEventFamily::Launch => "launch",
        CanonicalEventFamily::Observe => "observe",
        CanonicalEventFamily::Message => "message",
        CanonicalEventFamily::Lifecycle => "lifecycle",
    };
    Some(OccurrenceEvidence {
        source_ref: fact.observation.source_observation_id.to_string(),
        occurrence_schema_version: value.occurrence_schema_version,
        host_instance_id: value.host_instance_id.clone()?,
        host_trace_lineage_id: value.host_trace_lineage_id.clone()?,
        host_lane_key: value.host_lane_key.clone()?,
        canonical_event_family: family.into(),
        native_request_id: value.native_request_id.clone()?,
        physical_execution_ordinal: value.physical_execution_ordinal?,
        similarity_label: None,
        replayed,
    })
}

fn retry_evidence(group: &[&Fact], work: bool) -> bool {
    let mut paired = BTreeMap::new();
    for fact in group {
        let Some(request) = fact.value["request_key"].as_str() else {
            continue;
        };
        let Some(ordinal) = fact.value["execution_ordinal"].as_u64() else {
            continue;
        };
        let role = match (work, fact.value["event"].as_str()) {
            (false, Some("trial_launch")) => 1,
            (false, Some("trial_finished")) => 2,
            (true, Some("exec_launch" | "git_integration_launch")) => 1,
            (true, Some("exec_finished" | "git_integration_finished")) => 2,
            _ => continue,
        };
        paired
            .entry((request, ordinal))
            .or_insert(BTreeSet::new())
            .insert(role);
    }
    let mut requests = BTreeMap::<&str, BTreeSet<u64>>::new();
    for ((request, ordinal), roles) in paired {
        if roles == BTreeSet::from([1, 2]) {
            requests.entry(request).or_default().insert(ordinal);
        }
    }
    requests
        .values()
        .any(|ordinals| ordinals.len() >= 2 && !ordinals.contains(&0))
}

fn encode_source(value: &Value) -> Option<Vec<u8>> {
    let mut body = value.as_object()?.clone();
    let format = body.remove("format")?;
    let mut raw = format!("{{\"format\":{},", serde_json::to_string(&format).ok()?).into_bytes();
    let rest = serde_json::to_vec(&body).ok()?;
    raw.extend_from_slice(&rest[1..]);
    Some(raw)
}
