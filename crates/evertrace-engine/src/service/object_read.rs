use super::EngineService;
use evertrace_domain::{
    error::ErrorCode,
    query::{
        CompiledProjectionPage, CompiledProjectionQuery, CompiledSourceMetadata, HumanContentState,
        ReadDataIdentity,
    },
    revision::RevisionId,
};
use evertrace_store::ObjectRow;
use serde::{Deserialize, Serialize};
use std::time::Instant;

async fn read_job_result(
    writer: &crate::WriterHandle,
    data_dir: &std::path::Path,
    job: evertrace_store::DurableJob,
) -> Result<Option<evertrace_domain::query::JobReadResult>, crate::WriterActorError> {
    use evertrace_domain::query::JobReadResult as ResultKind;
    use evertrace_store::{
        JobStatus, JobTerminalReason, QUIESCED_BACKUP_CREATE_JOB_KIND as CREATE,
        QUIESCED_BACKUP_VERIFY_JOB_KIND as VERIFY, optimize,
    };
    if job.algorithm_revision == evertrace_store::purge::OBJECT_DELETION_ALGORITHM_REVISION
        || job.kind == evertrace_store::REPOSITORY_SCOPE_PURGE_JOB_KIND
    {
        return Ok(Some(ResultKind::HistoryCleanupUnverified));
    }
    let completed = job.state == JobStatus::Succeeded
        && job
            .terminal
            .as_ref()
            .is_some_and(|audit| audit.reason == JobTerminalReason::Completed);
    let backup = match job.kind.as_str() {
        CREATE if completed => Some((job.job_id, false)),
        VERIFY if completed => {
            let Ok(id) = job.target_revision.parse() else {
                return Ok(Some(ResultKind::Unavailable));
            };
            Some((id, true))
        }
        optimize::GC_ALGORITHM_REVISION if job.terminal.is_some() => None,
        _ => return Ok(None),
    };
    let root = data_dir.to_owned();
    writer
        .read_handle()
        .read_blocking(move |cancel| {
            if let Some((id, verify_job)) = backup {
                let summary = evertrace_store::backup::read_backup_summary_checked(&root, id, || !cancel.is_cancelled());
                cancel.check()?;
                let Ok(summary) = summary else {
                    return Ok(ResultKind::Unavailable);
                };
                let summary = serde_json::to_value(summary).map_err(|_| evertrace_store::StoreError::Serialization)?;
                return Ok(ResultKind::Backup { summary, verify_job });
            }
            let report = optimize::read_gc_report(&root, job.job_id);
            cancel.check()?;
            let Ok(report) = report else {
                return Ok(ResultKind::Unavailable);
            };
            let summary = serde_json::json!({
                "examined_files": report.examined_files, "marked_candidates": report.marked_candidates,
                "deleted_count": report.deleted_count(), "deleted_bytes": report.deleted_bytes(),
                "unknown_count": report.unknown_count(), "mark_watermark": report.mark_watermark,
                "sweep_watermark": report.sweep_watermark, "checksum": report.checksum,
                "conservative_prune": report.conservative_prune,
            });
            Ok(ResultKind::Gc { summary })
        })
        .await
        .map(Some)
        .map_err(|_| crate::WriterActorError::Store)
}

pub(super) async fn check_source_access(
    writer: &crate::WriterHandle,
    report: Option<&evertrace_codex::CodexCapabilities>,
    all_rows: &[ObjectRow],
    rows: &[&ObjectRow],
    deadline: Instant,
) -> Result<(), ErrorCode> {
    let authority = crate::repository::RepositoryReadAuthority::retained(report);
    crate::search::detail::check_source_access(writer, &authority, all_rows, rows, deadline).await
}

fn stored_value_window(
    value: serde_json::Value,
    remaining: &mut usize,
) -> Option<(serde_json::Value, bool)> {
    use serde_json::Value as V;
    match value {
        V::String(text) => {
            if *remaining < 2 {
                return None;
            }
            let bounds = std::iter::once(0)
                .chain(text.char_indices().skip(1).map(|(index, _)| index))
                .chain(std::iter::once(text.len()))
                .take_while(|index| *index <= remaining.saturating_sub(2))
                .collect::<Vec<_>>();
            let (mut low, mut high) = (0, bounds.len());
            while low + 1 < high {
                let middle = (low + high) / 2;
                if serde_json::to_vec(&text[..bounds[middle]]).ok()?.len() <= *remaining {
                    low = middle;
                } else {
                    high = middle;
                }
            }
            let end = bounds[low];
            let prefix = V::String(text[..end].to_owned());
            *remaining -= serde_json::to_vec(&prefix).ok()?.len();
            Some((prefix, end == text.len()))
        }
        V::Array(values) => {
            if *remaining < 2 {
                return None;
            }
            *remaining -= 2;
            let length = values.len();
            let (mut window, mut complete) = (Vec::new(), true);
            for value in values {
                let comma = usize::from(!window.is_empty());
                let Some(mut available) = remaining.checked_sub(comma) else {
                    complete = false;
                    break;
                };
                let Some((value, full)) = stored_value_window(value, &mut available) else {
                    complete = false;
                    break;
                };
                *remaining = available;
                complete &= full;
                window.push(value);
            }
            complete &= window.len() == length;
            Some((V::Array(window), complete))
        }
        V::Object(values) => {
            if *remaining < 2 {
                return None;
            }
            *remaining -= 2;
            let length = values.len();
            let (mut window, mut complete) = (serde_json::Map::new(), true);
            for (index, (key, value)) in values.into_iter().enumerate() {
                let overhead =
                    serde_json::to_vec(&key).ok()?.len() + 1 + usize::from(!window.is_empty());
                let Some(available) = remaining.checked_sub(overhead) else {
                    complete = false;
                    break;
                };
                let allocation = available / (length - index);
                let mut unused = allocation;
                let Some((value, full)) = stored_value_window(value, &mut unused) else {
                    complete = false;
                    break;
                };
                *remaining -= overhead + allocation - unused;
                complete &= full;
                window.insert(key, value);
            }
            complete &= window.len() == length;
            Some((V::Object(window), complete))
        }
        value => {
            let bytes = serde_json::to_vec(&value).ok()?.len();
            *remaining = remaining.checked_sub(bytes)?;
            Some((value, true))
        }
    }
}

fn bounded_stored_fields(
    fields: serde_json::Value,
) -> Result<(serde_json::Value, Vec<String>), ErrorCode> {
    let limit = usize::from(evertrace_domain::query::HUMAN_CONTENT_LIMIT);
    let mut encoded = vec![0_u8; limit];
    if serde_json::to_writer(std::io::Cursor::new(encoded.as_mut_slice()), &fields).is_ok() {
        return Ok((fields, Vec::new()));
    }
    let serde_json::Value::Object(fields) = fields else {
        return Err(ErrorCode::StoreCorrupt);
    };
    let mut remaining = limit - 2;
    let length = fields.len();
    let (mut window, mut truncated) = (serde_json::Map::new(), Vec::new());
    for (index, (key, value)) in fields.into_iter().enumerate() {
        let overhead = serde_json::to_vec(&key)
            .map_err(|_| ErrorCode::Internal)?
            .len()
            + 1
            + usize::from(!window.is_empty());
        let Some(available) = remaining.checked_sub(overhead) else {
            truncated.push(key);
            continue;
        };
        let allocation = available / (length - index);
        let mut unused = allocation;
        match stored_value_window(value, &mut unused) {
            Some((value, complete)) => {
                remaining -= overhead + allocation - unused;
                if !complete {
                    truncated.push(key.clone());
                }
                window.insert(key, value);
            }
            None => truncated.push(key),
        }
    }
    Ok((serde_json::Value::Object(window), truncated))
}

const OBJECT_READ_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

fn fields_metadata(
    context: &evertrace_store::projections::StoredFieldsContext,
) -> Result<evertrace_domain::query::ExactStoredFields, ErrorCode> {
    use evertrace_domain::query::{ExactFieldIdentity, ExactStoredFields, HumanContentState};
    let selection = context
        .selected
        .as_ref()
        .map(|root| {
            Ok(ExactFieldIdentity {
                object_kind: root.object_kind.clone().ok_or(ErrorCode::StoreCorrupt)?,
                object_ref: root.object_id.clone().ok_or(ErrorCode::StoreCorrupt)?,
                revision_ref: root
                    .current_revision_id
                    .clone()
                    .ok_or(ErrorCode::StoreCorrupt)?,
                source_event_seq: root.source_event_seq,
            })
        })
        .transpose()?;
    Ok(ExactStoredFields {
        state: context.state.clone(),
        selection,
        content_state: HumanContentState::Missing,
        fields: None,
        fields_complete: false,
        truncated_fields: Vec::new(),
        source_observation_refs: Vec::new(),
    })
}

fn member_scoped_fields(row: &ObjectRow) -> bool {
    row.object_kind.as_deref() == Some("competing_attempt_group")
        || row.workstream_id.is_some()
            && matches!(
                row.object_kind.as_deref(),
                Some("workstream" | "work_episode" | "attempt" | "work_binding")
            )
}

pub(super) async fn fields_access(
    writer: &crate::WriterHandle,
    context: &evertrace_store::projections::StoredFieldsContext,
    report: &std::sync::Arc<tokio::sync::RwLock<Option<evertrace_codex::CodexCapabilities>>>,
    deadline: Instant,
) -> Result<(), ErrorCode> {
    if context.source_suppressed {
        return Err(ErrorCode::Untrusted);
    }
    fields_scope_access(writer, context, report, deadline).await
}

async fn source_fields_access(
    writer: &crate::WriterHandle,
    context: &evertrace_store::projections::StoredFieldsContext,
    report: &std::sync::Arc<tokio::sync::RwLock<Option<evertrace_codex::CodexCapabilities>>>,
    deadline: Instant,
) -> Result<(), ErrorCode> {
    let root = context.selected.as_ref().ok_or(ErrorCode::StoreCorrupt)?;
    if !matches!(
        root.object_kind.as_deref(),
        Some("source_receipt" | "source_observation")
    ) {
        return fields_access(writer, context, report, deadline).await;
    }
    fields_scope_access(writer, context, report, deadline).await
}

async fn fields_scope_access(
    writer: &crate::WriterHandle,
    context: &evertrace_store::projections::StoredFieldsContext,
    report: &std::sync::Arc<tokio::sync::RwLock<Option<evertrace_codex::CodexCapabilities>>>,
    deadline: Instant,
) -> Result<(), ErrorCode> {
    let root = context.selected.as_ref().ok_or(ErrorCode::StoreCorrupt)?;
    let root = if root.object_kind.as_deref() == Some("work_checkpoint") {
        context
            .rows
            .iter()
            .find(|row| {
                row.object_kind.as_deref() == Some("work_episode")
                    && row.current_revision_id == root.current_revision_id
            })
            .ok_or(ErrorCode::StoreCorrupt)?
    } else {
        root
    };
    let scope_rows = context
        .rows
        .iter()
        .filter(|row| {
            !(row.object_kind.as_deref() == Some("task")
                && (root.object_kind.as_deref() == Some("segmentation_correction")
                    || member_scoped_fields(root) && row.object_id == root.task_id))
        })
        .cloned()
        .map(|mut row| {
            if member_scoped_fields(&row) {
                row.task_id = None;
            }
            row
        })
        .collect::<Vec<_>>();
    let references = scope_rows.iter().collect::<Vec<_>>();
    let host = report.read().await.clone();
    check_source_access(writer, host.as_ref(), &context.rows, &references, deadline).await
}

fn denied_fields(result: &mut evertrace_domain::query::ExactStoredFields, code: ErrorCode) {
    use evertrace_domain::query::HumanContentState as State;
    result.content_state = if code == ErrorCode::Untrusted {
        State::AccessDenied
    } else {
        State::Unavailable
    };
    result.fields = None;
    result.fields_complete = false;
    result.truncated_fields.clear();
    result.source_observation_refs.clear();
}

fn source_records(
    context: &evertrace_store::projections::StoredFieldsContext,
) -> Result<
    (
        evertrace_domain::evidence::SourceReceipt,
        evertrace_domain::evidence::SourceObservation,
    ),
    ErrorCode,
> {
    use evertrace_store::JournalPayload as P;
    let decode = |row: &ObjectRow| {
        serde_json::from_str::<P>(row.payload_json.as_deref().ok_or(ErrorCode::StoreCorrupt)?)
            .map_err(|_| ErrorCode::StoreCorrupt)
    };
    let root = context.selected.as_ref().ok_or(ErrorCode::StoreCorrupt)?;
    match decode(root)? {
        P::SourceReceiptRecorded(receipt) => {
            let row = context
                .rows
                .iter()
                .find(|row| {
                    row.object_kind.as_deref() == Some("source_observation")
                        && row.object_id.as_deref()
                            == Some(receipt.source_observation_id.to_string().as_str())
                })
                .ok_or(ErrorCode::StoreCorrupt)?;
            let P::SourceObservationRecorded(observation) = decode(row)? else {
                return Err(ErrorCode::StoreCorrupt);
            };
            Ok((*receipt, *observation))
        }
        P::SourceObservationRecorded(observation) => {
            let row = context
                .rows
                .iter()
                .find(|row| {
                    row.object_kind.as_deref() == Some("source_receipt")
                        && row.object_id.as_deref()
                            == Some(observation.source_receipt_ref.to_string().as_str())
                })
                .ok_or(ErrorCode::StoreCorrupt)?;
            let P::SourceReceiptRecorded(receipt) = decode(row)? else {
                return Err(ErrorCode::StoreCorrupt);
            };
            Ok((*receipt, *observation))
        }
        _ => Err(ErrorCode::InvalidInput),
    }
}

fn source_identity(
    receipt: &evertrace_domain::evidence::SourceReceipt,
    observation: &evertrace_domain::evidence::SourceObservation,
) -> evertrace_domain::query::ExactSourceIdentity {
    evertrace_domain::query::ExactSourceIdentity {
        observation_ref: observation.source_observation_id,
        receipt_ref: receipt.source_receipt_id,
        source_instance_ref: receipt.source_instance_id.clone(),
        source_revision: receipt.source_revision.clone(),
        source_record_identity: receipt.source_record_identity.clone(),
        payload_fingerprint: observation.payload_fingerprint.clone(),
        protected_bytes: receipt.protected_length,
        original_bytes: receipt.original_length,
    }
}

fn utf8_window(
    mut bytes: Vec<u8>,
    offset: u64,
    length: u16,
    total_bytes: u64,
) -> Result<evertrace_domain::query::ExactUtf8Window, ErrorCode> {
    if offset > total_bytes {
        return Err(ErrorCode::InvalidInput);
    }
    let span = u64::from(length).min(total_bytes - offset) as usize;
    if bytes.len() < span {
        return Err(ErrorCode::StoreCorrupt);
    }
    let continuation = |byte: &u8| byte & 0xc0 == 0x80;
    let start_boundary = bytes.first().is_none_or(|byte| !continuation(byte));
    let end_boundary = bytes.get(span).is_none_or(|byte| !continuation(byte));
    let mut leading = 0;
    while leading < span && continuation(&bytes[leading]) {
        leading += 1;
    }
    let mut trailing = span;
    while trailing > leading && bytes.get(trailing).is_some_and(continuation) {
        trailing -= 1;
    }
    bytes.truncate(trailing);
    bytes.drain(..leading);
    Ok(evertrace_domain::query::ExactUtf8Window {
        start: offset + leading as u64,
        end: offset + trailing as u64,
        total_bytes,
        start_boundary,
        end_boundary,
        text: String::from_utf8(bytes).map_err(|_| ErrorCode::StoreCorrupt)?,
    })
}

struct RecordWindowWriter<'a> {
    start: u64,
    end: u64,
    position: u64,
    bytes: Vec<u8>,
    check: &'a dyn Fn() -> Result<(), ErrorCode>,
}

impl std::io::Write for RecordWindowWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        (self.check)().map_err(|_| std::io::Error::other("exact record read cancelled"))?;
        let next = self
            .position
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| std::io::Error::other("record length overflow"))?;
        let start = self.start.max(self.position);
        let end = self.end.min(next);
        if start < end {
            self.bytes.extend_from_slice(
                &bytes[(start - self.position) as usize..(end - self.position) as usize],
            );
        }
        self.position = next;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn record_json<T: serde::Serialize>(
    value: &T,
    range: &evertrace_domain::query::ExactUtf8Range,
    check: &dyn Fn() -> Result<(), ErrorCode>,
) -> Result<evertrace_domain::query::ExactUtf8Window, ErrorCode> {
    let mut writer = RecordWindowWriter {
        start: range.offset,
        end: range.offset + u64::from(range.length) + 1,
        position: 0,
        bytes: Vec::new(),
        check,
    };
    let result = serde_json::to_writer_pretty(&mut writer, value);
    check()?;
    result.map_err(|_| ErrorCode::StoreCorrupt)?;
    utf8_window(writer.bytes, range.offset, range.length, writer.position)
}

fn record_text(
    value: &str,
    range: &evertrace_domain::query::ExactUtf8Range,
) -> Result<evertrace_domain::query::ExactUtf8Window, ErrorCode> {
    let start = (range.offset.min(value.len() as u64)) as usize;
    let end = (range.offset + u64::from(range.length) + 1).min(value.len() as u64) as usize;
    utf8_window(
        value.as_bytes()[start..end].to_vec(),
        range.offset,
        range.length,
        value.len() as u64,
    )
}

type RecordData = (
    evertrace_domain::query::ExactRecordInfo,
    Option<evertrace_domain::query::ExactUtf8Window>,
);

fn semantic_record<T: serde::Serialize>(
    value: &T,
    text: Option<&str>,
    query: &evertrace_domain::query::ExactRecordQuery,
    check: &dyn Fn() -> Result<(), ErrorCode>,
) -> Result<Option<RecordData>, ErrorCode> {
    use evertrace_domain::query::{ExactRecordField as Field, ExactRecordInfo as Info};
    let window = match (&query.field, &query.range) {
        (None, None) => None,
        (Some(Field::Json), Some(range)) => Some(record_json(value, range, check)?),
        (Some(Field::Text), Some(range)) if text.is_some() => {
            Some(record_text(text.unwrap(), range)?)
        }
        _ => return Ok(None),
    };
    Ok(Some((
        Info::Semantic {
            text_bytes: text.map(|value| value.len() as u64),
        },
        window,
    )))
}

fn artifact_record(
    value: &evertrace_domain::work::WorkArtifact,
    rows: &[ObjectRow],
    query: &evertrace_domain::query::ExactRecordQuery,
    cas_dir: &std::path::Path,
    check: &dyn Fn() -> Result<(), ErrorCode>,
) -> Result<(HumanContentState, Option<RecordData>), ErrorCode> {
    use evertrace_capture::{CasError, CasStore};
    use evertrace_domain::query::{
        ExactRecordField as Field, ExactRecordInfo as Info, HumanContentState as State,
    };
    use evertrace_domain::work::ArtifactPayloadStatus as Status;
    use evertrace_store::JournalPayload as P;
    value.validate().map_err(|_| ErrorCode::StoreCorrupt)?;
    let blob = value.revision.content_blob_ref.filter(|_| {
        matches!(
            value.revision.payload_status,
            Status::Available | Status::Degraded
        )
    });
    let mut source_pair = None;
    if let Some(blob) = blob {
        let expected = blob.to_string();
        for id in &value.revision.source_observation_refs {
            check()?;
            let Some(row) = rows.iter().find(|row| {
                row.object_kind.as_deref() == Some("source_observation")
                    && row.object_id.as_deref() == Some(id.to_string().as_str())
            }) else {
                return Ok((State::Unavailable, None));
            };
            let P::SourceObservationRecorded(observation) =
                serde_json::from_str(row.payload_json.as_deref().ok_or(ErrorCode::StoreCorrupt)?)
                    .map_err(|_| ErrorCode::StoreCorrupt)?
            else {
                return Err(ErrorCode::StoreCorrupt);
            };
            let Some(row) = rows.iter().find(|row| {
                row.object_kind.as_deref() == Some("source_receipt")
                    && row.object_id.as_deref()
                        == Some(observation.source_receipt_ref.to_string().as_str())
            }) else {
                return Ok((State::Unavailable, None));
            };
            let P::SourceReceiptRecorded(receipt) =
                serde_json::from_str(row.payload_json.as_deref().ok_or(ErrorCode::StoreCorrupt)?)
                    .map_err(|_| ErrorCode::StoreCorrupt)?
            else {
                return Err(ErrorCode::StoreCorrupt);
            };
            if expected.strip_prefix("cas:") == Some(receipt.cas_ref.as_str()) {
                evertrace_capture::cas::SourceArchiveVerifier::new(&receipt, &observation)
                    .map_err(|_| ErrorCode::StoreCorrupt)?;
                if source_pair.is_none() {
                    source_pair = Some((receipt, observation));
                }
            }
        }
    }
    let info = Info::Artifact {
        source: source_pair
            .as_ref()
            .map(|(receipt, observation)| Box::new(source_identity(receipt, observation))),
    };
    if query.field == Some(Field::Text) {
        let Some(blob) = blob else {
            return Ok((State::Unsupported, None));
        };
        let Some(range) = &query.range else {
            return Ok((State::Unsupported, None));
        };
        let media = value
            .revision
            .media_type
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if !(media.starts_with("text/")
            || matches!(media.as_str(), "application/json" | "application/x-ndjson"))
        {
            return Ok((State::Unsupported, None));
        }
        let Ok(cas) = CasStore::open_existing(cas_dir.to_path_buf()) else {
            return Ok((State::Unavailable, None));
        };
        let mut checkpoint = || check().map_err(|_| CasError::ReadCancelled);
        let bytes = range.offset..range.offset + u64::from(range.length) + 1;
        let read = if let Some((receipt, observation)) = &source_pair {
            if matches!(
                receipt.protected_presentation,
                Some(evertrace_domain::evidence::ProtectedPresentation::Unavailable { .. })
            ) {
                return Ok((State::Unsupported, None));
            }
            cas.read_source_text_window_checked(receipt, observation, bytes, &mut checkpoint)
        } else {
            let digest = evertrace_domain::evidence::hex(&blob.as_digest())
                .parse()
                .map_err(|_| ErrorCode::StoreCorrupt)?;
            cas.read_text_window_checked(&digest, bytes, &mut checkpoint)
        };
        return match read {
            Ok((window, true)) => Ok((
                State::Ready,
                Some((
                    info,
                    Some(utf8_window(
                        window.bytes,
                        range.offset,
                        range.length,
                        window.total_bytes,
                    )?),
                )),
            )),
            Ok((_, false)) => Ok((State::Unsupported, None)),
            Err(CasError::ReadBudgetExceeded) => Ok((State::TooLarge, None)),
            Err(CasError::ReadCancelled) => Err(ErrorCode::ResourceExhausted),
            Err(_) => Ok((State::Unavailable, None)),
        };
    }
    let data = semantic_record(value, None, query, check)?.map(|(_, window)| (info, window));
    Ok((
        if data.is_some() {
            State::Ready
        } else {
            State::Unsupported
        },
        data,
    ))
}

fn record_data(
    payload: evertrace_store::JournalPayload,
    query: &evertrace_domain::query::ExactRecordQuery,
    check: &dyn Fn() -> Result<(), ErrorCode>,
) -> Result<Option<RecordData>, ErrorCode> {
    use evertrace_domain::query::{ExactRecordField as Field, ExactRecordInfo as Info};
    use evertrace_store::JournalPayload as P;
    payload.validate().map_err(|_| ErrorCode::StoreCorrupt)?;
    check()?;
    match payload {
        P::AtomRecorded(value) => semantic_record(&value, Some(&value.value.text), query, check),
        P::ProcedureRevisionRecorded(value) => semantic_record(&value, None, query, check),
        P::CoreMembershipRecorded(value) => semantic_record(&value, None, query, check),
        P::GlobalSupportContractRecorded(value) => semantic_record(&value, None, query, check),
        P::GlobalSupportValidationRecorded(value) => semantic_record(&value, None, query, check),
        P::SemanticDigestRecorded(value) => semantic_record(&value, None, query, check),
        P::RevisionProposalRecorded(value) => semantic_record(&value, None, query, check),
        P::WorkCheckpointRecorded(value) => semantic_record(&value, None, query, check),
        P::AttemptRecorded(value) => semantic_record(&value, None, query, check),
        P::CompetingAttemptGroupRecorded(value) => semantic_record(&value, None, query, check),
        P::OperationBurstRecorded(value) => semantic_record(&value, None, query, check),
        P::OperationDerived(value) => semantic_record(&value, None, query, check),
        P::HostOccurrenceNormalized(value) => semantic_record(&value, None, query, check),
        P::ScopeEffectDerived(value) => semantic_record(&value, None, query, check),
        P::WorktreeInstanceRecorded(value) => semantic_record(&value, None, query, check),
        P::WorktreeSnapshotRecorded(value) => semantic_record(&value, None, query, check),
        P::WorktreeTransitionRecorded(value) => semantic_record(&value, None, query, check),
        P::IntegrationEventRecorded(value) => semantic_record(&value, None, query, check),
        P::WorkBindingRecorded(value) => semantic_record(&value, None, query, check),
        P::RecoveryCaptureRequestRecorded(value) => semantic_record(&value, None, query, check),
        P::RecoveryBundleRecorded(value) => semantic_record(&value, None, query, check),
        P::RecoveryApplicationRecorded(value) => semantic_record(&value, None, query, check),
        P::ExecutionLaneRecorded(value) => semantic_record(&value, None, query, check),
        P::CaptureReceiptRecorded(value) => semantic_record(&value, None, query, check),
        P::SegmentationCorrectionRecorded(value) => semantic_record(&value, None, query, check),
        P::ResultEvidenceRecorded(value) => semantic_record(&value, None, query, check),
        P::ProcedureUsageRecorded(value) => semantic_record(&value, None, query, check),
        P::ProcedureNegativeEvidenceRecorded(value) => semantic_record(&value, None, query, check),
        P::ProcedureNegativeReviewRecorded(value) => semantic_record(&value, None, query, check),
        P::RecallLedgerRecorded(event) => match *event {
            evertrace_domain::recall::RecallLedgerEvent::NeedRecorded { need } => Ok(
                semantic_record(&need, None, query, check)?.map(|(_, window)| {
                    (
                        Info::CurrentRecall {
                            active_retrieval_request_id: need.active_retrieval_request_id,
                        },
                        window,
                    )
                }),
            ),
            _ => Ok(None),
        },
        P::TaskRecorded(value) => {
            semantic_record(&value, Some(&value.canonical_goal), query, check)
        }
        P::WorkstreamRecorded(value) => {
            semantic_record(&value, Some(&value.workstream_goal), query, check)
        }
        P::WorkEpisodeRecorded(value) => {
            let info = Info::Work {
                goal_bytes: value.phase_contract.local_goal.len() as u64,
                open_loop_bytes: value
                    .open_loops
                    .iter()
                    .map(|entry| entry.len() as u64)
                    .collect(),
            };
            let window = match (&query.field, &query.range) {
                (None, None) => None,
                (Some(Field::Json), Some(range)) => Some(record_json(&value, range, check)?),
                (Some(Field::Goal), Some(range)) => {
                    Some(record_text(&value.phase_contract.local_goal, range)?)
                }
                (Some(Field::OpenLoop { index }), Some(range)) => Some(record_text(
                    value
                        .open_loops
                        .get(*index as usize)
                        .ok_or(ErrorCode::InvalidInput)?,
                    range,
                )?),
                _ => return Ok(None),
            };
            Ok(Some((info, window)))
        }
        _ => Ok(None),
    }
}

impl EngineService {
    /// One immutable, gated source byte range. No global projection, page state or persistent read ticket.
    pub async fn read_exact_source(
        writer: crate::WriterHandle,
        query: Box<evertrace_domain::query::ExactSourceTextQuery>,
        effective_config_hash: [u8; 32],
        report: std::sync::Arc<tokio::sync::RwLock<Option<evertrace_codex::CodexCapabilities>>>,
        cas_dir: std::path::PathBuf,
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<evertrace_domain::query::ExactSourceWindow>,
        ErrorCode,
    > {
        use evertrace_domain::query::{ExactReadQuery, ExactSourceWindow, SourceTextField};
        use evertrace_domain::query::{HumanContentState as State, MetadataReadOutcome as Outcome};
        if !query.validate() {
            return Err(ErrorCode::InvalidInput);
        }
        let deadline = Instant::now() + OBJECT_READ_DEADLINE;
        let (cancelled, _cancel_on_drop) = evertrace_store::StoreReadHandle::cancellation_scope();
        let request = Box::new(ExactReadQuery::SourceText((*query).clone()));
        let Outcome::Page(before) = writer
            .read_stored_fields_context(
                request.clone(),
                cancelled.clone(),
                deadline,
                effective_config_hash,
            )
            .await
            .map_err(|_| ErrorCode::Internal)?
        else {
            return Err(ErrorCode::ResourceExhausted);
        };
        if query
            .expected_data_identity
            .is_some_and(|identity| identity != before.state.data_identity)
        {
            return Ok(Outcome::Conflict(before.state.frontier));
        }
        let metadata = fields_metadata(&before)?;
        let mut result = ExactSourceWindow {
            field: query.field,
            default_retrieval_suppressed: false,
            state: metadata.state,
            selection: metadata.selection,
            content_state: State::Missing,
            source: None,
            window: None,
        };
        let Some(root) = &before.selected else {
            return Ok(Outcome::Page(Box::new(result)));
        };
        if root.row_id != query.reference.stable_key
            && root.object_id.as_deref() != Some(&query.reference.stable_key)
        {
            result.content_state = State::Unavailable;
            return Ok(Outcome::Page(Box::new(result)));
        }
        if let Err(code) = source_fields_access(&writer, &before, &report, deadline).await {
            result.content_state = if code == ErrorCode::Untrusted {
                State::AccessDenied
            } else {
                State::Unavailable
            };
            return Ok(Outcome::Page(Box::new(result)));
        }
        let (receipt, observation) = source_records(&before)?;
        let source = source_identity(&receipt, &observation);
        if query
            .expected_source
            .as_ref()
            .is_some_and(|expected| *expected != source)
        {
            return Ok(Outcome::Conflict(before.state.frontier));
        }
        if matches!(
            receipt.protected_presentation,
            Some(evertrace_domain::evidence::ProtectedPresentation::Unavailable { .. })
        ) {
            result.content_state = State::Unsupported;
            return Ok(Outcome::Page(Box::new(result)));
        }
        let presentation = if query.field == SourceTextField::Presentation {
            use evertrace_domain::evidence::ProtectedPresentation as P;
            let text = match &receipt.protected_presentation {
                Some(P::Inline { text } | P::Preview { text }) => text,
                _ => {
                    result.content_state = State::Unsupported;
                    return Ok(Outcome::Page(Box::new(result)));
                }
            };
            query
                .range
                .as_ref()
                .map(|range| record_text(text, range))
                .transpose()?
        } else {
            evertrace_capture::cas::SourceArchiveVerifier::new(&receipt, &observation)
                .map_err(|_| ErrorCode::StoreCorrupt)?;
            None
        };
        let external_source = if query.field == SourceTextField::Protected
            && receipt.archive_mode
                == evertrace_domain::evidence::SourceArchiveMode::ExternalIndexed
        {
            let session_ctx = writer
                .session_import_context(receipt.source_instance_id.as_str())
                .await
                .ok()
                .flatten();
            let caps = report.read().await.clone();
            session_ctx.zip(caps).and_then(|(ctx, caps)| {
                let kind = crate::session_import::session_root_kind_for_format(
                    &ctx.current.metadata.source_format,
                )?;
                let roots = crate::session_import::qualified_roots_for_kind(&caps, kind)
                    .into_iter()
                    .map(|root| root.path().to_path_buf())
                    .collect::<Vec<_>>();
                (!roots.is_empty()).then_some((
                    roots,
                    std::path::PathBuf::from(ctx.current.metadata.source_path),
                ))
            })
        } else {
            None
        };
        let read = if let Some(range) = query
            .range
            .clone()
            .filter(|_| query.field == SourceTextField::Protected)
        {
            let bytes = range.offset..range.offset + u64::from(range.length) + 1;
            Some(
                writer
                    .read_handle()
                    .read_blocking(move |cancel| {
                        let check = || {
                            cancel.check()?;
                            if Instant::now() >= deadline {
                                return Err(evertrace_store::StoreError::Io);
                            }
                            Ok(())
                        };
                        check()?;
                        if receipt.archive_mode
                            == evertrace_domain::evidence::SourceArchiveMode::ExternalIndexed
                        {
                            let Some((roots, relative)) = external_source else {
                                return Err(evertrace_store::StoreError::Io);
                            };
                            let protected =
                                crate::session_import::read_external_indexed_protected_bytes(
                                    &cas_dir,
                                    &roots,
                                    &relative,
                                    &receipt,
                                    None,
                                    deadline,
                                    || {
                                        check().map_err(|_| {
                                            crate::session_import::ExternalSliceError::Unavailable
                                        })
                                    },
                                )
                                .map_err(|_| evertrace_store::StoreError::Io)?;
                            return evertrace_capture::CasStore::read_source_text_window_from_bytes(
                                &receipt,
                                &observation,
                                &protected,
                                bytes,
                            )
                            .map_err(|_| evertrace_store::StoreError::Io);
                        }
                        let cas = evertrace_capture::CasStore::open_existing(cas_dir)
                            .map_err(|_| evertrace_store::StoreError::Io)?;
                        let result = cas
                            .read_source_text_window_checked(
                                &receipt,
                                &observation,
                                bytes,
                                &mut || {
                                    check().map_err(|_| evertrace_capture::CasError::ReadCancelled)
                                },
                            )
                            .map_err(|_| evertrace_store::StoreError::StoreCorrupt)?;
                        check()?;
                        Ok(result)
                    })
                    .await,
            )
        } else {
            None
        };
        if let Some(read) = read {
            let Outcome::Page(current) = writer
                .read_stored_fields_context(request, cancelled, deadline, effective_config_hash)
                .await
                .map_err(|_| ErrorCode::Internal)?
            else {
                return Err(ErrorCode::ResourceExhausted);
            };
            result.state = current.state.clone();
            result.selection = fields_metadata(&current)?.selection;
            if let Err(code) = source_fields_access(&writer, &current, &report, deadline).await {
                result.content_state = if code == ErrorCode::Untrusted {
                    State::AccessDenied
                } else {
                    State::Unavailable
                };
            } else if current.selected.is_none() {
                result.content_state = State::Missing;
            } else if before.state.data_identity != current.state.data_identity
                || before.selected != current.selected
                || before.rows != current.rows
                || before.source_suppressed != current.source_suppressed
            {
                return Ok(Outcome::Conflict(current.state.frontier));
            } else {
                match read {
                    Err(_) => result.content_state = State::Unavailable,
                    Ok((_, false)) => result.content_state = State::Unsupported,
                    Ok((window, true)) => {
                        if let Some(range) = query.range.as_ref() {
                            result.window = Some(utf8_window(
                                window.bytes,
                                range.offset,
                                range.length,
                                window.total_bytes,
                            )?);
                        }
                        result.source = Some(source);
                        result.default_retrieval_suppressed = current.source_suppressed;
                        result.content_state = State::Ready;
                    }
                }
            }
        } else {
            if query.field == SourceTextField::Presentation {
                result.window = presentation;
            }
            result.source = Some(source);
            result.default_retrieval_suppressed = before.source_suppressed;
            result.content_state = State::Ready;
        }
        if !result.validate() {
            return Err(ErrorCode::ResourceExhausted);
        }
        Ok(Outcome::Page(Box::new(result)))
    }

    /// Complete stored record values and closed text fields, never a management projection or Journal wrapper.
    pub async fn read_exact_record(
        writer: crate::WriterHandle,
        query: Box<evertrace_domain::query::ExactRecordQuery>,
        effective_config_hash: [u8; 32],
        report: std::sync::Arc<tokio::sync::RwLock<Option<evertrace_codex::CodexCapabilities>>>,
        cas_dir: std::path::PathBuf,
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<evertrace_domain::query::ExactRecordWindow>,
        ErrorCode,
    > {
        use evertrace_domain::query::{ExactReadQuery, ExactRecordWindow};
        use evertrace_domain::query::{HumanContentState as State, MetadataReadOutcome as Outcome};
        if !query.validate() {
            return Err(ErrorCode::InvalidInput);
        }
        let deadline = Instant::now() + OBJECT_READ_DEADLINE;
        let (cancelled, _cancel_on_drop) = evertrace_store::StoreReadHandle::cancellation_scope();
        let request = Box::new(ExactReadQuery::Record((*query).clone()));
        let before = match writer
            .read_stored_fields_context(
                request.clone(),
                cancelled.clone(),
                deadline,
                effective_config_hash,
            )
            .await
            .map_err(|_| ErrorCode::Internal)?
        {
            Outcome::Page(context) => context,
            Outcome::Conflict(frontier) => return Ok(Outcome::Conflict(frontier)),
            Outcome::TooLarge => return Err(ErrorCode::ResourceExhausted),
        };
        if query
            .expected_data_identity
            .is_some_and(|identity| identity != before.state.data_identity)
        {
            return Ok(Outcome::Conflict(before.state.frontier));
        }
        let metadata = fields_metadata(&before)?;
        let mut result = ExactRecordWindow {
            state: metadata.state,
            selection: metadata.selection,
            metadata: None,
            content_state: State::Missing,
            info: None,
            window: None,
        };
        let Some(root) = &before.selected else {
            return Ok(Outcome::Page(Box::new(result)));
        };
        if root.row_id != query.reference.stable_key
            && root.object_id.as_deref() != Some(&query.reference.stable_key)
            && query.reference.revision_ref.as_deref() != Some(query.reference.stable_key.as_str())
        {
            result.content_state = State::Unavailable;
            return Ok(Outcome::Page(Box::new(result)));
        }
        result.metadata = Some(evertrace_store::JournalWriter::metadata_record(root, None));
        if query
            .expected_selection
            .as_ref()
            .is_some_and(|expected| Some(expected) != result.selection.as_ref())
        {
            return Ok(Outcome::Conflict(before.state.frontier));
        }
        if let Err(code) = source_fields_access(&writer, &before, &report, deadline).await {
            result.content_state = if code == ErrorCode::Untrusted {
                State::AccessDenied
            } else {
                State::Unavailable
            };
            return Ok(Outcome::Page(Box::new(result)));
        }
        let (read_state, data) = if matches!(
            root.object_kind.as_deref(),
            Some("source_receipt" | "source_observation")
        ) {
            if query.field.is_some() {
                (State::Unsupported, None)
            } else {
                let (receipt, observation) = source_records(&before)?;
                let record = evertrace_domain::source::SourceRecordMetadata::from_records(
                    &receipt,
                    &observation,
                    before.source_suppressed,
                )
                .ok_or(ErrorCode::StoreCorrupt)?;
                (
                    State::Ready,
                    Some((
                        evertrace_domain::query::ExactRecordInfo::Source {
                            record: Box::new(record),
                            source: Box::new(source_identity(&receipt, &observation)),
                            source_kind: receipt.source_kind,
                            source_session_ref: receipt.source_session_ref,
                        },
                        None,
                    )),
                )
            }
        } else {
            let payload = root.payload_json.clone().ok_or(ErrorCode::StoreCorrupt)?;
            let selected_query = query.clone();
            let source_rows = if root.object_kind.as_deref() == Some("work_artifact") {
                before
                    .rows
                    .iter()
                    .filter(|row| {
                        matches!(
                            row.object_kind.as_deref(),
                            Some("source_receipt" | "source_observation")
                        )
                    })
                    .cloned()
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            };
            writer
                .read_handle()
                .read_blocking(move |cancel| {
                    let check = || {
                        cancel.check().map_err(|_| ErrorCode::ResourceExhausted)?;
                        if Instant::now() >= deadline {
                            return Err(ErrorCode::ResourceExhausted);
                        }
                        Ok(())
                    };
                    let read = || {
                        check()?;
                        let payload =
                            serde_json::from_str(&payload).map_err(|_| ErrorCode::StoreCorrupt)?;
                        let data =
                            if let evertrace_store::JournalPayload::WorkArtifactRecorded(value) =
                                payload
                            {
                                artifact_record(
                                    &value,
                                    &source_rows,
                                    &selected_query,
                                    &cas_dir,
                                    &check,
                                )?
                            } else {
                                let data = record_data(payload, &selected_query, &check)?;
                                (
                                    if data.is_some() {
                                        State::Ready
                                    } else {
                                        State::Unsupported
                                    },
                                    data,
                                )
                            };
                        check()?;
                        Ok(data)
                    };
                    Ok(read())
                })
                .await
                .map_err(|_| ErrorCode::ResourceExhausted)??
        };
        let is_external_cas = root.object_kind.as_deref() == Some("work_artifact");
        if is_external_cas {
            let current = match writer
                .read_stored_fields_context(request, cancelled, deadline, effective_config_hash)
                .await
                .map_err(|_| ErrorCode::Internal)?
            {
                Outcome::Page(context) => context,
                Outcome::Conflict(frontier) => return Ok(Outcome::Conflict(frontier)),
                Outcome::TooLarge => return Err(ErrorCode::ResourceExhausted),
            };
            result.state = current.state.clone();
            result.selection = fields_metadata(&current)?.selection;
            result.metadata = current
                .selected
                .as_ref()
                .map(|row| evertrace_store::JournalWriter::metadata_record(row, None));
            if let Err(code) = source_fields_access(&writer, &current, &report, deadline).await {
                result.content_state = if code == ErrorCode::Untrusted {
                    State::AccessDenied
                } else {
                    State::Unavailable
                };
            } else if current.selected.is_none() {
                result.content_state = State::Missing;
            } else if before.state.data_identity != current.state.data_identity
                || before.selected != current.selected
                || before.rows != current.rows
                || before.source_suppressed != current.source_suppressed
                || before.current_support_validation != current.current_support_validation
                || before.current_support != current.current_support
            {
                return Ok(Outcome::Conflict(current.state.frontier));
            } else {
                result.content_state = read_state;
                if let Some((info, window)) = data {
                    result.info = Some(info);
                    result.window = window;
                }
            }
        } else {
            result.content_state = read_state;
            if let Some((mut info, window)) = data {
                if matches!(
                    root.object_kind.as_deref(),
                    Some("global_support_contract" | "global_support_validation")
                ) {
                    info = evertrace_domain::query::ExactRecordInfo::GlobalSupport {
                        current_validation: before.current_support_validation,
                        current: before.current_support,
                    };
                }
                result.info = Some(info);
                result.window = window;
            }
        }
        if !result.validate() {
            return Err(ErrorCode::ResourceExhausted);
        }
        Ok(Outcome::Page(Box::new(result)))
    }

    /// Immutable stored fields only. Recheck the same finite dependency closure before disclosure.
    pub async fn read_exact_fields(
        writer: crate::WriterHandle,
        query: Box<evertrace_domain::query::ExactFieldsQuery>,
        effective_config_hash: [u8; 32],
        report: std::sync::Arc<tokio::sync::RwLock<Option<evertrace_codex::CodexCapabilities>>>,
    ) -> Result<evertrace_domain::query::ExactStoredFields, ErrorCode> {
        use evertrace_domain::query::{
            ExactReadQuery, HumanContentState as State, MetadataReadOutcome,
        };
        let query = Box::new(ExactReadQuery::Fields(*query));
        let deadline = Instant::now() + OBJECT_READ_DEADLINE;
        let (cancelled, _cancel_on_drop) = evertrace_store::StoreReadHandle::cancellation_scope();
        let context = writer
            .read_stored_fields_context(
                query.clone(),
                cancelled.clone(),
                deadline,
                effective_config_hash,
            )
            .await
            .map_err(|_| ErrorCode::Internal)?;
        let MetadataReadOutcome::Page(context) = context else {
            return Err(ErrorCode::ResourceExhausted);
        };
        let mut result = fields_metadata(&context)?;
        let Some(root) = &context.selected else {
            return Ok(result);
        };
        if let Err(code) = fields_access(&writer, &context, &report, deadline).await {
            denied_fields(&mut result, code);
            return Ok(result);
        }
        let payload: evertrace_store::JournalPayload = serde_json::from_str(
            root.payload_json
                .as_deref()
                .ok_or(ErrorCode::StoreCorrupt)?,
        )
        .map_err(|_| ErrorCode::StoreCorrupt)?;
        use evertrace_store::JournalPayload as P;
        let fields = match payload {
            P::AtomRecorded(value) => {
                serde_json::json!({"kind": value.kind, "scope": value.scope, "value": value.value})
            }
            P::ProcedureRevisionRecorded(value) => serde_json::json!({"draft": value.draft}),
            P::RevisionProposalRecorded(value) => {
                serde_json::json!({
                    "payload": value.payload, "status": value.status,
                    "eligibility": value.eligibility, "operation": value.operation,
                })
            }
            P::CoreMembershipRecorded(value) => {
                serde_json::json!({"atom_revision_id": value.atom_revision_id, "active": value.active})
            }
            P::SemanticDigestRecorded(value) => {
                serde_json::json!({
                    "application": value.application,
                    "status": value.status,
                    "episode_revision_id": value.episode_revision_id,
                })
            }
            P::WorkEpisodeRecorded(value) => {
                serde_json::json!({"phase_contract": value.phase_contract, "open_loops": value.open_loops})
            }
            _ => return Err(ErrorCode::InvalidInput),
        };
        let (fields, truncated_fields) = bounded_stored_fields(fields)?;
        result.state = context.state;
        result.content_state = State::Ready;
        result.fields = Some(fields);
        result.fields_complete = truncated_fields.is_empty();
        result.truncated_fields = truncated_fields;
        result.source_observation_refs = context
            .rows
            .iter()
            .filter(|row| row.object_kind.as_deref() == Some("source_observation"))
            .filter_map(|row| row.object_id.clone())
            .collect();
        Ok(result)
    }

    /// Same-binding exact pair and original access gates only; field comparison belongs to Python.
    pub async fn read_revision_pair(
        writer: crate::WriterHandle,
        query: Box<evertrace_domain::query::RevisionCompareQuery>,
        effective_config_hash: [u8; 32],
        report: std::sync::Arc<tokio::sync::RwLock<Option<evertrace_codex::CodexCapabilities>>>,
    ) -> Result<evertrace_domain::query::RevisionPairFields, ErrorCode> {
        use evertrace_domain::query::{
            ExactFieldsQuery, HumanContentState as State, MetadataReadOutcome as Outcome,
        };
        use evertrace_domain::query::{HumanRevisionKind as Kind, RevisionPairFields};
        for reference in [&query.left, &query.right] {
            if !(ExactFieldsQuery {
                revision_ref: reference.revision_ref.clone(),
            })
            .validate()
            {
                return Err(ErrorCode::InvalidInput);
            }
        }
        let deadline = Instant::now() + OBJECT_READ_DEADLINE;
        let (cancelled, _cancel_on_drop) = evertrace_store::StoreReadHandle::cancellation_scope();
        let before = writer
            .read_stored_pair_context(
                query.clone(),
                cancelled.clone(),
                deadline,
                effective_config_hash,
            )
            .await
            .map_err(|_| ErrorCode::Internal)?;
        let Outcome::Page(before) = before else {
            return Err(ErrorCode::ResourceExhausted);
        };
        if before.len() != 2 {
            return Err(ErrorCode::StoreCorrupt);
        }
        let mut sides = Vec::with_capacity(2);
        for (context, reference) in before.iter().zip([&query.left, &query.right]) {
            let mut side = fields_metadata(context)?;
            if let Some(root) = &context.selected {
                if root.row_id != reference.stable_key {
                    side.content_state = State::Unavailable;
                } else if let Err(code) = fields_access(&writer, context, &report, deadline).await {
                    denied_fields(&mut side, code);
                } else {
                    let payload: evertrace_store::JournalPayload = serde_json::from_str(
                        root.payload_json
                            .as_deref()
                            .ok_or(ErrorCode::StoreCorrupt)?,
                    )
                    .map_err(|_| ErrorCode::StoreCorrupt)?;
                    use evertrace_store::JournalPayload as P;
                    let value = match payload {
                        P::AtomRecorded(value) => Some(serde_json::to_value(value)),
                        P::ProcedureRevisionRecorded(value) => Some(serde_json::to_value(value)),
                        P::CoreMembershipRecorded(value) => Some(serde_json::to_value(value)),
                        P::RevisionProposalRecorded(value) => Some(serde_json::to_value(value)),
                        P::SemanticDigestRecorded(value) => Some(serde_json::to_value(value)),
                        P::ResultEvidenceRecorded(value) => Some(serde_json::to_value(value)),
                        _ => None,
                    };
                    if let Some(value) = value {
                        let (fields, truncated) =
                            bounded_stored_fields(value.map_err(|_| ErrorCode::StoreCorrupt)?)?;
                        side.content_state = State::Ready;
                        side.fields = Some(fields);
                        side.fields_complete = truncated.is_empty();
                        side.truncated_fields = truncated;
                    } else {
                        side.content_state = State::Unsupported;
                    }
                }
            }
            sides.push(side);
        }
        let after = writer
            .read_stored_pair_context(query.clone(), cancelled, deadline, effective_config_hash)
            .await
            .map_err(|_| ErrorCode::Internal)?;
        let Outcome::Page(after) = after else {
            return Err(ErrorCode::ResourceExhausted);
        };
        if after.len() != 2 {
            return Err(ErrorCode::StoreCorrupt);
        }
        for ((old, current), side) in before.iter().zip(after.iter()).zip(&mut sides) {
            side.state = current.state.clone();
            if old.state.data_identity != current.state.data_identity
                || old.selected != current.selected
                || old.rows != current.rows
                || old.source_suppressed != current.source_suppressed
            {
                denied_fields(side, ErrorCode::Internal);
            } else if side.content_state == State::Ready {
                if let Err(code) = fields_access(&writer, current, &report, deadline).await {
                    denied_fields(side, code);
                } else {
                    side.source_observation_refs = current
                        .rows
                        .iter()
                        .filter(|row| row.object_kind.as_deref() == Some("source_observation"))
                        .filter_map(|row| row.object_id.clone())
                        .collect();
                }
            }
        }
        let mut sides = sides.into_iter();
        let left = sides.next().ok_or(ErrorCode::StoreCorrupt)?;
        let right = sides.next().ok_or(ErrorCode::StoreCorrupt)?;
        let object_kind =
            if left.content_state == State::Ready && right.content_state == State::Ready {
                let a = left.selection.as_ref().ok_or(ErrorCode::StoreCorrupt)?;
                let b = right.selection.as_ref().ok_or(ErrorCode::StoreCorrupt)?;
                if a.object_kind != b.object_kind
                    || (a.object_kind != "result_evidence" && a.object_ref != b.object_ref)
                {
                    return Err(ErrorCode::InvalidInput);
                }
                Some(match a.object_kind.as_str() {
                    "atom_revision" => Kind::Atom,
                    "procedure_revision" => Kind::Procedure,
                    "core_membership" => Kind::CoreMembership,
                    "revision_proposal_revision" => Kind::Proposal,
                    "semantic_digest" => Kind::Digest,
                    "result_evidence" => Kind::Result,
                    _ => return Err(ErrorCode::InvalidInput),
                })
            } else {
                None
            };
        let result = RevisionPairFields {
            query: *query,
            object_kind,
            left,
            right,
        };
        if !result.validate() {
            return Err(ErrorCode::ResourceExhausted);
        }
        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    async fn read_scopes_metadata(
        writer: &crate::WriterHandle,
        query: &evertrace_domain::query::ScopeDirectoryQuery,
        after: Option<&str>,
        limit: u16,
        state: &evertrace_domain::query::ObjectReadState,
        config_hash: [u8; 32],
        cancelled: &std::sync::Arc<std::sync::atomic::AtomicBool>,
        deadline: Instant,
        report: &std::sync::Arc<tokio::sync::RwLock<Option<evertrace_codex::CodexCapabilities>>>,
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<evertrace_domain::query::ScopeMetadataPage>,
        crate::WriterActorError,
    > {
        use evertrace_domain::query::{
            HumanContentState as S, MemoryScopeSelection as Selection, MetadataReadOutcome as O,
            ScopeMetadataPage, ScopeMetadataRecord,
        };
        use evertrace_store::JournalPayload as P;
        let mut page = ScopeMetadataPage {
            query: query.clone(),
            parent_available: true,
            names_complete: true,
            records: Vec::new(),
            matching_count: None,
            next: None,
        };
        let mut scan_after = None;
        let mut found_after = after.is_none();
        let mut count = 0_u64;
        let needle = query.name.to_lowercase();
        let matches_name = |value: &str| {
            value.to_lowercase().contains(&needle)
                || value
                    .split(|ch: char| ch.is_whitespace() || ch.is_control())
                    .filter(|part| !part.is_empty())
                    .collect::<Vec<_>>()
                    .join(" ")
                    .to_lowercase()
                    .contains(&needle)
        };
        loop {
            let context = writer
                .read_scope_metadata_context(
                    query,
                    scan_after.as_deref(),
                    cancelled.clone(),
                    deadline,
                    config_hash,
                )
                .await?;
            let (current, context) = match context {
                O::Page(context) => *context,
                O::TooLarge => return Ok(O::TooLarge),
                O::Conflict(frontier) => return Ok(O::Conflict(frontier)),
            };
            if current != *state {
                return Ok(O::Conflict(current.frontier));
            }
            if !context.parent_available {
                page.parent_available = false;
                page.names_complete = false;
                return Ok(O::Page(Box::new(page)));
            }
            for candidate in context.items {
                if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                    return Err(crate::WriterActorError::Store);
                }
                if Instant::now() >= deadline {
                    return Ok(O::TooLarge);
                }
                let is_cursor = after == Some(candidate.row.row_id.as_str());
                let passed_after = found_after && !is_cursor;
                found_after |= is_cursor;
                let payload: P = serde_json::from_str(
                    candidate
                        .row
                        .payload_json
                        .as_deref()
                        .ok_or(crate::WriterActorError::StoreCorrupt)?,
                )
                .map_err(|_| crate::WriterActorError::StoreCorrupt)?;
                let mut record = ScopeMetadataRecord {
                    stable_key: candidate.row.row_id.clone(),
                    selection: Selection::All,
                    path_hint: None,
                    branch_hint: candidate.branch_ref,
                    lifecycle: None,
                    repository_user_disabled: false,
                    repository_trust_revoked: false,
                    has_children: candidate.has_children,
                    goal: None,
                    goal_state: S::Unsupported,
                };
                let repository = match &payload {
                    P::RepositoryInstanceRecorded(repo) => Some(repo.as_ref()),
                    _ => candidate.repository.as_ref(),
                };
                if let Some(repo) = repository {
                    record.repository_user_disabled = repo.user_disabled;
                    record.repository_trust_revoked = repo
                        .capability_state
                        .as_ref()
                        .is_some_and(|v| v.trust_revoked);
                }
                let id = match payload {
                    P::RepositoryInstanceRecorded(repo) => {
                        record.selection = Selection::Repository {
                            repository_id: repo.repository_id,
                        };
                        record.path_hint = Some(repo.current_path);
                        repo.repository_id.to_string()
                    }
                    P::WorktreeInstanceRecorded(tree) => {
                        record.selection = Selection::Worktree {
                            worktree_id: tree.worktree_instance_id,
                        };
                        record.path_hint = tree.current_path;
                        record.lifecycle = Some(
                            match tree.lifecycle {
                                evertrace_domain::repository::WorktreeLifecycle::Active => "active",
                                evertrace_domain::repository::WorktreeLifecycle::Missing => {
                                    "missing"
                                }
                                evertrace_domain::repository::WorktreeLifecycle::Removed => {
                                    "removed"
                                }
                                evertrace_domain::repository::WorktreeLifecycle::Pruned => "pruned",
                                evertrace_domain::repository::WorktreeLifecycle::Archived => {
                                    "archived"
                                }
                            }
                            .into(),
                        );
                        tree.worktree_instance_id.to_string()
                    }
                    P::TaskRecorded(task) => {
                        record.selection = Selection::Task {
                            task_id: task.task_id,
                        };
                        record.lifecycle = Some(task.lifecycle.as_str().into());
                        record.goal_state = S::Unavailable;
                        if candidate.sources_complete {
                            let mut all = std::collections::BTreeMap::new();
                            let mut selected = std::collections::BTreeSet::new();
                            selected.insert(candidate.row.row_id.clone());
                            all.insert(candidate.row.row_id.clone(), candidate.row);
                            for row in candidate.source_rows {
                                selected.insert(row.row_id.clone());
                                all.insert(row.row_id.clone(), row);
                            }
                            for row in candidate.source_scope_rows {
                                all.insert(row.row_id.clone(), row);
                            }
                            let all = all.into_values().collect::<Vec<_>>();
                            let selected = all
                                .iter()
                                .filter(|row| selected.contains(&row.row_id))
                                .collect::<Vec<_>>();
                            let bytes = selected
                                .iter()
                                .map(|row| row.payload_json.as_ref().map_or(0, |value| value.len()))
                                .sum::<usize>();
                            if selected.len() <= 4096 && bytes <= 64 * 1024 * 1024 {
                                let host = report.read().await.clone();
                                let access = if candidate.source_suppressed {
                                    Err(ErrorCode::Untrusted)
                                } else {
                                    check_source_access(
                                        writer,
                                        host.as_ref(),
                                        &all,
                                        &selected,
                                        deadline,
                                    )
                                    .await
                                };
                                record.goal_state = match access {
                                    Ok(()) => {
                                        record.goal = Some(task.canonical_goal);
                                        S::Ready
                                    }
                                    Err(ErrorCode::Untrusted) => S::AccessDenied,
                                    Err(_) => S::Unavailable,
                                };
                            }
                        }
                        page.names_complete &= record.goal_state == S::Ready;
                        task.task_id.to_string()
                    }
                    _ => return Err(crate::WriterActorError::StoreCorrupt),
                };
                let matches = needle.is_empty()
                    || matches_name(&id)
                    || record.path_hint.as_ref().is_some_and(|v| matches_name(v))
                    || record.branch_hint.as_ref().is_some_and(|v| matches_name(v))
                    || record.goal.as_ref().is_some_and(|v| matches_name(v));
                if !matches {
                    continue;
                }
                count = count
                    .checked_add(1)
                    .ok_or(crate::WriterActorError::StoreCorrupt)?;
                if passed_after && page.records.len() <= usize::from(limit) {
                    page.records.push(record);
                }
            }
            scan_after = context.next_cursor;
            if scan_after.is_none() {
                break;
            }
        }
        if !found_after {
            return Err(crate::WriterActorError::InvalidInput);
        }
        if page.records.len() > usize::from(limit) {
            page.records.truncate(usize::from(limit));
            page.next = page.records.last().map(|row| row.stable_key.clone());
        }
        page.matching_count = (needle.is_empty() || page.names_complete).then_some(count);
        Ok(O::Page(Box::new(page)))
    }

    #[allow(clippy::too_many_arguments)]
    async fn read_archive_metadata(
        writer: &crate::WriterHandle,
        query: &evertrace_domain::source::SourceArchiveQuery,
        after: Option<&evertrace_domain::source::SourceArchivePosition>,
        limit: u16,
        state: &evertrace_domain::query::ObjectReadState,
        config_hash: [u8; 32],
        cancelled: &std::sync::Arc<std::sync::atomic::AtomicBool>,
        deadline: Instant,
        report: &std::sync::Arc<tokio::sync::RwLock<Option<evertrace_codex::CodexCapabilities>>>,
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<
            evertrace_domain::source::SourceArchiveMetadataPage,
        >,
        crate::WriterActorError,
    > {
        use evertrace_domain::query::{HumanContentState as S, MetadataReadOutcome as O};
        let (current, context) = match writer
            .read_archive_metadata_context(
                query,
                after,
                limit,
                cancelled.clone(),
                deadline,
                config_hash,
            )
            .await?
        {
            O::Page(context) => *context,
            O::TooLarge => return Ok(O::TooLarge),
            O::Conflict(frontier) => return Ok(O::Conflict(frontier)),
        };
        if current != *state {
            return Ok(O::Conflict(current.frontier));
        }
        let mut page = context.page;
        if page.state == S::Ready {
            let host = report.read().await.clone();
            let authority = crate::repository::RepositoryReadAuthority::retained(host.as_ref());
            let sources = [(query.source().to_owned(), query.source().to_owned())]
                .into_iter()
                .collect();
            let source = crate::session_import::source_instance_read_assessment(
                writer,
                &authority,
                sources,
                Some(deadline),
            )
            .await
            .map_err(|_| crate::WriterActorError::StoreCorrupt)?;
            let references = context.references.iter().collect::<Vec<_>>();
            let scopes = crate::repository::row_repository_contexts_from_scopes(
                context.scope_rows.iter(),
                &references,
            )?;
            let repositories = crate::repository::repository_read_assessment(
                writer,
                scopes.values().flatten().copied().collect(),
                &authority,
                deadline,
            )
            .await?;
            if !source.0.is_empty() || !repositories.0.is_empty() {
                page.clear(S::AccessDenied);
            }
            if Instant::now() >= deadline {
                return Ok(O::TooLarge);
            }
        }
        Ok(O::Page(Box::new(page)))
    }

    #[allow(clippy::too_many_arguments)]
    async fn read_session_episodes_metadata(
        writer: &crate::WriterHandle,
        session_id: &str,
        source_instance_id: Option<&str>,
        after: Option<&str>,
        limit: u16,
        descending: bool,
        state: &evertrace_domain::query::ObjectReadState,
        config_hash: [u8; 32],
        cancelled: &std::sync::Arc<std::sync::atomic::AtomicBool>,
        deadline: Instant,
        report: &std::sync::Arc<tokio::sync::RwLock<Option<evertrace_codex::CodexCapabilities>>>,
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<evertrace_domain::query::SessionEpisodesPage>,
        crate::WriterActorError,
    > {
        use evertrace_domain::query::{HumanContentState as S, MetadataReadOutcome as O};
        let (current, context) = match writer
            .read_session_episodes_metadata_context(
                session_id,
                source_instance_id,
                after,
                limit,
                descending,
                cancelled.clone(),
                deadline,
                config_hash,
            )
            .await?
        {
            O::Page(context) => *context,
            O::TooLarge => return Ok(O::TooLarge),
            O::Conflict(frontier) => return Ok(O::Conflict(frontier)),
        };
        if current != *state {
            return Ok(O::Conflict(current.frontier));
        }
        let mut page = context.page;
        if page.state == S::Ready {
            if context.legacy_blocked {
                page.clear(S::AccessDenied);
            } else {
                let host = report.read().await.clone();
                let authority = crate::repository::RepositoryReadAuthority::retained(host.as_ref());
                let sources = context
                    .source_instances
                    .iter()
                    .map(|source| (source.clone(), source.clone()))
                    .collect();
                let source = crate::session_import::source_instance_read_assessment(
                    writer,
                    &authority,
                    sources,
                    Some(deadline),
                )
                .await
                .map_err(|_| crate::WriterActorError::StoreCorrupt)?;
                let references = context.references.iter().collect::<Vec<_>>();
                let scopes = crate::repository::row_repository_contexts_from_scopes(
                    context.scope_rows.iter(),
                    &references,
                )?;
                let mut repo_ids = context.repository_ids;
                repo_ids.extend(scopes.values().flatten().copied());
                let repositories = crate::repository::repository_read_assessment(
                    writer, repo_ids, &authority, deadline,
                )
                .await?;
                if !source.0.is_empty() || !repositories.0.is_empty() {
                    page.clear(S::AccessDenied);
                }
            }
            if Instant::now() >= deadline {
                return Ok(O::TooLarge);
            }
        }
        Ok(O::Page(Box::new(page)))
    }

    #[allow(clippy::too_many_arguments)]
    async fn read_reference_metadata(
        writer: &crate::WriterHandle,
        reference: &evertrace_domain::query::ExactRecordRef,
        after: Option<&str>,
        limit: u16,
        state: &evertrace_domain::query::ObjectReadState,
        config_hash: [u8; 32],
        cancelled: &std::sync::Arc<std::sync::atomic::AtomicBool>,
        deadline: Instant,
        report: &std::sync::Arc<tokio::sync::RwLock<Option<evertrace_codex::CodexCapabilities>>>,
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<
            evertrace_domain::query::ReferenceMetadataPage,
        >,
        crate::WriterActorError,
    > {
        use evertrace_domain::{
            ids::TaskId,
            query::{
                ExactReadQuery, ExactRecordQuery, HumanContentState as S, MetadataReadOutcome as O,
                TASK_MEMBER_CURSOR_PREFIX,
            },
        };
        let member_cursor = after.and_then(|key| key.strip_prefix(TASK_MEMBER_CURSOR_PREFIX));
        let task_key = reference.stable_key.parse::<TaskId>().is_ok()
            || reference
                .stable_key
                .strip_prefix("object:work:task:")
                .is_some_and(|key| key.parse::<TaskId>().is_ok());
        if task_key || member_cursor.is_some() {
            let query = ExactReadQuery::Record(ExactRecordQuery {
                reference: reference.clone(),
                field: None,
                range: None,
                expected_selection: None,
                expected_data_identity: Some(state.data_identity),
            });
            let source = match writer
                .read_stored_fields_context(
                    Box::new(query),
                    cancelled.clone(),
                    deadline,
                    config_hash,
                )
                .await?
            {
                O::Page(context) if context.state == *state => context,
                O::Page(context) => return Ok(O::Conflict(context.state.frontier)),
                O::Conflict(frontier) => return Ok(O::Conflict(frontier)),
                O::TooLarge => return Ok(O::TooLarge),
            };
            let selected = fields_metadata(&source)
                .map_err(|_| crate::WriterActorError::StoreCorrupt)?
                .selection;
            if let Some(selection) = selected.filter(|item| {
                item.object_kind == "task"
                    && reference.revision_ref.as_ref() == Some(&item.revision_ref)
            }) && fields_access(writer, &source, report, deadline).await
                == Err(ErrorCode::Untrusted)
            {
                if after.is_some() && member_cursor.is_none() {
                    return Ok(O::Conflict(state.frontier));
                }
                return Box::pin(Self::read_independent_task_members(
                    writer,
                    reference,
                    selection,
                    member_cursor,
                    limit,
                    state,
                    config_hash,
                    deadline,
                    report,
                ))
                .await;
            }
            if member_cursor.is_some() {
                return Ok(O::Conflict(state.frontier));
            }
        }
        let context = match writer
            .read_reference_metadata_context(
                reference,
                after,
                limit,
                cancelled.clone(),
                deadline,
                config_hash,
            )
            .await?
        {
            O::Page(context) => *context,
            O::TooLarge => return Ok(O::TooLarge),
            O::Conflict(frontier) => return Ok(O::Conflict(frontier)),
        };
        if context.source.state != *state {
            return Ok(O::Conflict(context.source.state.frontier));
        }
        let mut page = context.page;
        if page.content_state == S::Ready {
            if let Err(error) = fields_access(writer, &context.source, report, deadline).await {
                page.clear(if error == ErrorCode::Untrusted {
                    S::AccessDenied
                } else {
                    S::Unavailable
                });
            } else {
                let source_kind = page
                    .selection
                    .as_ref()
                    .map(|source| source.object_kind.as_str());
                for (record, context) in page.records.iter_mut().zip(context.targets.iter()) {
                    if let Some(context) = context
                        && let Err(error) = fields_access(writer, context, report, deadline).await
                    {
                        record.content_state = if error == ErrorCode::Untrusted {
                            S::AccessDenied
                        } else {
                            S::Unavailable
                        };
                        record.metadata = None;
                    }
                }
                if page.records.iter().any(|record| {
                    record.content_state != S::Ready
                        && match source_kind {
                            Some("result_evidence") => {
                                record.stable_key.starts_with("object:work:work_artifact:")
                            }
                            Some("attempt") => {
                                record
                                    .stable_key
                                    .starts_with("object:work:result_evidence:")
                                    || record.references.iter().any(|reference| {
                                        evertrace_domain::query::parse_transition_revision(
                                            reference,
                                        )
                                        .is_some()
                                            || evertrace_domain::query::parse_lane_revision(
                                                reference,
                                            )
                                            .is_some()
                                    })
                            }
                            Some("execution_lane") => record.references.iter().any(|reference| {
                                evertrace_domain::query::parse_operation_revision(reference)
                                    .is_some()
                            }),
                            Some("capture_receipt") => record.references.iter().any(|reference| {
                                evertrace_domain::query::parse_lane_revision(reference).is_some()
                            }),
                            Some("operation") => record.references.iter().any(|reference| {
                                evertrace_domain::query::parse_host_occurrence_revision(reference)
                                    .is_some()
                            }),
                            Some("procedure_negative_evidence") => {
                                record.stable_key.starts_with("object:procedure_usage:")
                                    || record
                                        .stable_key
                                        .starts_with("object:procedure_negative_review:")
                                    || record
                                        .stable_key
                                        .parse::<evertrace_domain::revision::RevisionId>()
                                        .is_ok()
                            }
                            Some("segmentation_correction") => true,
                            _ => false,
                        }
                }) {
                    page.clear(S::Unavailable);
                }
            }
        }
        if Instant::now() >= deadline {
            return Ok(O::TooLarge);
        }
        Ok(O::Page(Box::new(page)))
    }

    #[allow(clippy::too_many_arguments)]
    async fn read_independent_task_members(
        writer: &crate::WriterHandle,
        _reference: &evertrace_domain::query::ExactRecordRef,
        selection: evertrace_domain::query::ExactFieldIdentity,
        cursor: Option<&str>,
        limit: u16,
        state: &evertrace_domain::query::ObjectReadState,
        config_hash: [u8; 32],
        deadline: Instant,
        report: &std::sync::Arc<tokio::sync::RwLock<Option<evertrace_codex::CodexCapabilities>>>,
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<
            evertrace_domain::query::ReferenceMetadataPage,
        >,
        crate::WriterActorError,
    > {
        use crate::{
            WriterActorError as E, repository::RepositoryReadAuthority,
            search::detail::SearchReadAccess,
        };
        use evertrace_domain::{
            ids::{TaskId, WorkstreamId},
            query::{
                HumanContentState as S, MetadataReadOutcome as O, ReferenceMetadataPage,
                ReferenceMetadataRecord, TASK_MEMBER_CURSOR_PREFIX,
            },
        };
        let task: TaskId = selection.object_ref.parse().map_err(|_| E::StoreCorrupt)?;
        let reader = writer.read_handle();
        let host = report.read().await.clone();
        let access = SearchReadAccess {
            writer,
            authority: RepositoryReadAuthority::retained(host.as_ref()),
            selected_task: Some(task),
            frontier: state.frontier,
            config_hash,
            deadline,
        };
        let position: Option<WorkstreamId> = cursor
            .map(|token| token.parse::<WorkstreamId>().map_err(|_| E::InvalidInput))
            .transpose()?;
        let mut page = ReferenceMetadataPage {
            selection: None,
            content_state: S::AccessDenied,
            records: Vec::new(),
            matching_count: None,
            next: None,
        };
        let root_state = |error| match error {
            ErrorCode::Untrusted => S::AccessDenied,
            _ => S::Unavailable,
        };
        if let Err(error) = Box::pin(access.checked_task_member_root(&selection, state)).await {
            page.clear(root_state(error));
            return Ok(O::Page(Box::new(page)));
        }
        let Some(candidates) = reader
            .task_workstream_refs(task, position, usize::from(limit) + 1, state.clone())
            .await
            .map_err(|_| E::Store)?
        else {
            return Ok(O::Conflict(state.frontier));
        };
        let next_position =
            (candidates.len() > usize::from(limit)).then(|| candidates[usize::from(limit) - 1]);
        for member in candidates.into_iter().take(usize::from(limit)) {
            match Box::pin(access.checked_workstream(member)).await {
                Ok((row, value)) if value.task_id == task => {
                    page.records.push(ReferenceMetadataRecord {
                        stable_key: row.row_id.clone(),
                        references: vec![value.revision_id.to_string()],
                        content_state: S::Ready,
                        metadata: Some(evertrace_store::JournalWriter::metadata_record(&row, None)),
                    })
                }
                Err(ErrorCode::NotFound | ErrorCode::Untrusted) => {}
                Err(ErrorCode::ResourceExhausted) => return Ok(O::TooLarge),
                _ => return Err(E::StoreCorrupt),
            }
        }
        page.selection = Some(selection);
        page.content_state = S::Ready;
        if let Some(position) = next_position {
            page.next = Some(format!("{TASK_MEMBER_CURSOR_PREFIX}{position}"));
        }
        Ok(O::Page(Box::new(page)))
    }

    pub fn overlay_vitality_on_record_json(
        record: &mut serde_json::Value,
        vitality: &evertrace_store::VitalityStore,
    ) {
        let Some(obj) = record.as_object_mut() else {
            return;
        };
        let kind = match obj.get("object_kind").and_then(serde_json::Value::as_str) {
            Some("atom_revision") => evertrace_store::VitalityObjectKind::Atom,
            Some("procedure_revision") => evertrace_store::VitalityObjectKind::Procedure,
            _ => return,
        };
        let Some(object_id) = obj.get("object_id").and_then(serde_json::Value::as_str) else {
            return;
        };
        let (state, reason, strong_uses, dormant_at, fade_pct) =
            match vitality.entry(kind, object_id) {
                Some(entry) => (
                    entry.state.as_str(),
                    entry.dormant_reason.map(|r| r.as_str()),
                    entry.strong_use_count,
                    entry.dormant_at_us,
                    entry.fade_penalty_pct(),
                ),
                None => ("active", None, 0, None, 0),
            };
        obj.insert("vitality_state".into(), serde_json::json!(state));
        if let Some(reason) = reason {
            obj.insert("vitality_reason".into(), serde_json::json!(reason));
        }
        obj.insert(
            "vitality_strong_uses".into(),
            serde_json::json!(strong_uses),
        );
        if let Some(ts) = dormant_at {
            obj.insert("vitality_dormant_at_us".into(), serde_json::json!(ts));
        }
        if fade_pct > 0 {
            obj.insert("vitality_fade_pct".into(), serde_json::json!(fade_pct));
        }
    }

    pub async fn read_metadata_batch_with_vitality(
        writer: crate::WriterHandle,
        query: Box<evertrace_domain::query::MetadataBatchQuery>,
        effective_config_hash: [u8; 32],
        llm: &evertrace_domain::config::LlmConfig,
        report: std::sync::Arc<tokio::sync::RwLock<Option<evertrace_codex::CodexCapabilities>>>,
        vitality: Option<&evertrace_store::VitalityStore>,
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<evertrace_domain::query::ObjectReadBatch>,
        crate::WriterActorError,
    > {
        use evertrace_domain::query::{
            MemoryVitalityState, MetadataBatchQuery, MetadataReadOutcome as O,
            MetadataReadPage as P, MetadataReadQuery as Q,
        };
        let Some(vitality) = vitality else {
            return Self::read_metadata_batch(writer, query, effective_config_hash, llm, report)
                .await;
        };
        let has_vitality_filter = query
            .items
            .iter()
            .any(|item| matches!(item, Q::Memories { query, .. } if query.vitality.is_some()));
        if !has_vitality_filter {
            let mut outcome =
                Self::read_metadata_batch(writer, query, effective_config_hash, llm, report)
                    .await?;
            if let O::Page(batch) = &mut outcome {
                for page in &mut batch.items {
                    if let P::Memories { page } = page {
                        for record in &mut page.records {
                            Self::overlay_vitality_on_record_json(record, vitality);
                        }
                    }
                }
            }
            return Ok(outcome);
        }

        // Single-item filtered Memories browse (WebUI filter path): scan bounded store pages
        // using existing cursors so sidecar filtering returns full pages without altering core store SQL.
        if query.items.len() != 1 {
            return Err(crate::WriterActorError::InvalidInput);
        }
        let Q::Memories {
            query: browse_query,
            after,
            limit,
        } = &query.items[0]
        else {
            return Err(crate::WriterActorError::InvalidInput);
        };
        let requested_vitality = browse_query.vitality.unwrap_or(MemoryVitalityState::Active);
        let target_limit = usize::from(*limit);
        let mut collected = Vec::with_capacity(target_limit);
        let mut cursor = after.clone();
        let mut expected_frontier = query.expected_frontier;
        let mut expected_identity = query.expected_data_identity;
        let mut final_state = None;
        let mut last_page_meta: Option<(bool, u64, Option<String>)> = None;

        for _ in 0..8 {
            let mut inner_query = (**browse_query).clone();
            inner_query.vitality = None;
            let batch_q = Box::new(MetadataBatchQuery {
                expected_frontier,
                expected_data_identity: expected_identity,
                items: vec![Q::Memories {
                    query: Box::new(inner_query),
                    after: cursor.clone(),
                    limit: 64,
                }],
            });
            let page = match Self::read_metadata_batch(
                writer.clone(),
                batch_q,
                effective_config_hash,
                llm,
                report.clone(),
            )
            .await?
            {
                O::Page(batch) => {
                    expected_frontier = Some(batch.state.frontier);
                    expected_identity = Some(batch.state.data_identity);
                    final_state = Some(batch.state);
                    match batch.items.into_iter().next() {
                        Some(P::Memories { page }) => *page,
                        _ => return Err(crate::WriterActorError::StoreCorrupt),
                    }
                }
                O::Conflict(f) => return Ok(O::Conflict(f)),
                O::TooLarge => return Ok(O::TooLarge),
            };
            let next = page.next_cursor.clone();
            last_page_meta = Some((
                page.scope_available,
                page.unresolved_scope_count,
                next.clone(),
            ));
            for mut record in page.records {
                Self::overlay_vitality_on_record_json(&mut record, vitality);
                let state_str = record
                    .get("vitality_state")
                    .and_then(serde_json::Value::as_str);
                if state_str == Some(requested_vitality.as_str()) {
                    collected.push(record);
                    if collected.len() >= target_limit {
                        break;
                    }
                }
            }
            if collected.len() >= target_limit || next.is_none() {
                cursor = next;
                break;
            }
            cursor = next;
        }

        let Some(state) = final_state else {
            return Err(crate::WriterActorError::StoreCorrupt);
        };
        let (scope_available, unresolved_scope_count, _) =
            last_page_meta.unwrap_or((true, 0, None));
        Ok(O::Page(Box::new(
            evertrace_domain::query::ObjectReadBatch {
                state,
                items: vec![P::Memories {
                    page: Box::new(evertrace_domain::query::MemoryMetadataPage {
                        query: browse_query.clone(),
                        records: collected,
                        total_count: None,
                        matching_count: None,
                        scope_available,
                        counts_complete: false,
                        unresolved_scope_count,
                        next_cursor: cursor,
                    }),
                }],
            },
        )))
    }

    pub async fn read_metadata_batch(
        writer: crate::WriterHandle,
        query: Box<evertrace_domain::query::MetadataBatchQuery>,
        effective_config_hash: [u8; 32],
        llm: &evertrace_domain::config::LlmConfig,
        report: std::sync::Arc<tokio::sync::RwLock<Option<evertrace_codex::CodexCapabilities>>>,
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<evertrace_domain::query::ObjectReadBatch>,
        crate::WriterActorError,
    > {
        use evertrace_domain::query::{
            MetadataBatchQuery, MetadataReadOutcome as O, MetadataReadPage as P,
            MetadataReadQuery as Q, ObjectReadBatch,
        };
        if !query.validate() {
            return Err(crate::WriterActorError::InvalidInput);
        }
        let deadline = Instant::now() + OBJECT_READ_DEADLINE;
        let (cancelled, _cancel_on_drop) = evertrace_store::StoreReadHandle::cancellation_scope();
        let read = async {
            if !query.items.iter().any(|item| {
                matches!(
                    item,
                    Q::Scopes { .. }
                        | Q::Archive { .. }
                        | Q::SessionEpisodes { .. }
                        | Q::References { .. }
                        | Q::RecallLedger { .. }
                        | Q::ProcedureUsages { .. }
                )
            }) {
                return Self::read_stored_metadata_batch(
                    writer,
                    query,
                    effective_config_hash,
                    llm,
                    report,
                    cancelled.clone(),
                    deadline,
                )
                .await;
            }
            let state = Self::read_state(writer.read_handle(), effective_config_hash)
                .await
                .map_err(|_| crate::WriterActorError::Store)?;
            if query.expected_frontier.is_some_and(|v| v != state.frontier)
                || query
                    .expected_data_identity
                    .is_some_and(|v| v != state.data_identity)
            {
                return Ok(O::Conflict(state.frontier));
            }
            let stored = query
                .items
                .iter()
                .filter(|item| {
                    !matches!(
                        item,
                        Q::Scopes { .. }
                            | Q::Archive { .. }
                            | Q::SessionEpisodes { .. }
                            | Q::References { .. }
                            | Q::RecallLedger { .. }
                            | Q::ProcedureUsages { .. }
                    )
                })
                .cloned()
                .collect::<Vec<_>>();
            let mut stored = if stored.is_empty() {
                Vec::new()
            } else {
                match Self::read_stored_metadata_batch(
                    writer.clone(),
                    Box::new(MetadataBatchQuery {
                        expected_frontier: Some(state.frontier),
                        expected_data_identity: Some(state.data_identity),
                        items: stored,
                    }),
                    effective_config_hash,
                    llm,
                    report.clone(),
                    cancelled.clone(),
                    deadline,
                )
                .await?
                {
                    O::Page(batch) if batch.state == state => batch.items,
                    O::Page(batch) => return Ok(O::Conflict(batch.state.frontier)),
                    O::TooLarge => return Ok(O::TooLarge),
                    O::Conflict(frontier) => return Ok(O::Conflict(frontier)),
                }
            }
            .into_iter();
            let mut items = Vec::with_capacity(query.items.len());
            for item in &query.items {
                items.push(
                    if let Q::Scopes {
                        query,
                        after,
                        limit,
                    } = item
                    {
                        match Self::read_scopes_metadata(
                            &writer,
                            query,
                            after.as_deref(),
                            *limit,
                            &state,
                            effective_config_hash,
                            &cancelled,
                            deadline,
                            &report,
                        )
                        .await?
                        {
                            O::Page(page) => P::Scopes { page },
                            O::TooLarge => return Ok(O::TooLarge),
                            O::Conflict(frontier) => return Ok(O::Conflict(frontier)),
                        }
                    } else if let Q::RecallLedger {
                        reference,
                        after,
                        limit,
                    } = item
                    {
                        match Self::read_recall_ledger_metadata(
                            &writer,
                            reference,
                            *after,
                            *limit,
                            &state,
                            effective_config_hash,
                            &cancelled,
                            deadline,
                            &report,
                        )
                        .await?
                        {
                            O::Page(page) => P::RecallLedger { page },
                            O::TooLarge => return Ok(O::TooLarge),
                            O::Conflict(frontier) => return Ok(O::Conflict(frontier)),
                        }
                    } else if let Q::ProcedureUsages {
                        procedure_revision_id,
                        after,
                        limit,
                    } = item
                    {
                        match Self::read_procedure_usages(
                            &writer,
                            *procedure_revision_id,
                            after.as_deref(),
                            *limit,
                            &state,
                            effective_config_hash,
                            &cancelled,
                            deadline,
                            &report,
                        )
                        .await?
                        {
                            O::Page(page) => P::ProcedureUsages { page },
                            O::TooLarge => return Ok(O::TooLarge),
                            O::Conflict(frontier) => return Ok(O::Conflict(frontier)),
                        }
                    } else if let Q::Archive {
                        query,
                        after,
                        limit,
                    } = item
                    {
                        match Self::read_archive_metadata(
                            &writer,
                            query,
                            after.as_ref(),
                            *limit,
                            &state,
                            effective_config_hash,
                            &cancelled,
                            deadline,
                            &report,
                        )
                        .await?
                        {
                            O::Page(page) => P::Archive { page },
                            O::TooLarge => return Ok(O::TooLarge),
                            O::Conflict(frontier) => return Ok(O::Conflict(frontier)),
                        }
                    } else if let Q::SessionEpisodes {
                        session_id,
                        source_instance_id,
                        after,
                        limit,
                        descending,
                    } = item
                    {
                        match Self::read_session_episodes_metadata(
                            &writer,
                            session_id,
                            source_instance_id.as_deref(),
                            after.as_deref(),
                            *limit,
                            *descending,
                            &state,
                            effective_config_hash,
                            &cancelled,
                            deadline,
                            &report,
                        )
                        .await?
                        {
                            O::Page(page) => P::SessionEpisodes { page },
                            O::TooLarge => return Ok(O::TooLarge),
                            O::Conflict(frontier) => return Ok(O::Conflict(frontier)),
                        }
                    } else if let Q::References {
                        reference,
                        after,
                        limit,
                    } = item
                    {
                        match Self::read_reference_metadata(
                            &writer,
                            reference,
                            after.as_deref(),
                            *limit,
                            &state,
                            effective_config_hash,
                            &cancelled,
                            deadline,
                            &report,
                        )
                        .await?
                        {
                            O::Page(page) => P::References { page },
                            O::TooLarge => return Ok(O::TooLarge),
                            O::Conflict(frontier) => return Ok(O::Conflict(frontier)),
                        }
                    } else {
                        stored.next().ok_or(crate::WriterActorError::StoreCorrupt)?
                    },
                );
            }
            let current = Self::read_state(writer.read_handle(), effective_config_hash)
                .await
                .map_err(|_| crate::WriterActorError::Store)?;
            if current != state {
                return Ok(O::Conflict(current.frontier));
            }
            let batch = ObjectReadBatch { state, items };
            Ok(if batch.validate() {
                O::Page(Box::new(batch))
            } else {
                O::TooLarge
            })
        };
        match tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), read).await {
            Ok(result) => result,
            Err(_) => Ok(O::TooLarge),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn read_procedure_usages(
        writer: &crate::WriterHandle,
        procedure_revision_id: RevisionId,
        after: Option<&str>,
        limit: u16,
        state: &evertrace_domain::query::ObjectReadState,
        config_hash: [u8; 32],
        cancelled: &std::sync::Arc<std::sync::atomic::AtomicBool>,
        deadline: Instant,
        report: &std::sync::Arc<tokio::sync::RwLock<Option<evertrace_codex::CodexCapabilities>>>,
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<
            evertrace_domain::query::ProcedureUsageMetadataPage,
        >,
        crate::WriterActorError,
    > {
        use evertrace_domain::query::{
            ExactFieldsQuery, ExactReadQuery, HumanContentState as S, MetadataReadOutcome as O,
            ProcedureUsageMetadataPage, ProcedureUsageMetadataRecord,
        };
        use evertrace_store::JournalPayload;
        let read_exact = |revision: RevisionId| {
            writer.read_stored_fields_context(
                Box::new(ExactReadQuery::Fields(ExactFieldsQuery {
                    revision_ref: revision.to_string(),
                })),
                cancelled.clone(),
                deadline,
                config_hash,
            )
        };
        let procedure = match read_exact(procedure_revision_id).await? {
            O::Page(context) if context.state == *state => context,
            O::Page(context) => return Ok(O::Conflict(context.state.frontier)),
            O::Conflict(frontier) => return Ok(O::Conflict(frontier)),
            O::TooLarge => return Ok(O::TooLarge),
        };
        let mut page = ProcedureUsageMetadataPage {
            procedure_revision_id,
            content_state: S::Missing,
            partial: false,
            records: Vec::new(),
            next_cursor: None,
        };
        let Some(root) = &procedure.selected else {
            return Ok(O::Page(Box::new(page)));
        };
        if root.object_kind.as_deref() != Some("procedure_revision") {
            page.content_state = S::Unsupported;
            return Ok(O::Page(Box::new(page)));
        }
        if let Err(code) = fields_access(writer, &procedure, report, deadline).await {
            page.content_state = if code == ErrorCode::Untrusted {
                S::AccessDenied
            } else {
                S::Unavailable
            };
            return Ok(O::Page(Box::new(page)));
        }
        use crate::WriterActorError as E;
        use crate::search::detail::{
            cursor_binding_hash, decode_usage_cursor, encode_usage_cursor,
        };
        let reader = writer.read_handle();
        let binding = serde_json::to_vec(&(
            "evertrace.procedure_usage_page.v1",
            procedure_revision_id,
            state,
            limit,
        ))
        .map_err(|_| E::InvalidInput)?;
        let binding_hash = cursor_binding_hash("evertrace_usage_cursor_v1", &binding);
        let position = if let Some(token) = after {
            let Some(id) = decode_usage_cursor(token, state.frontier, &binding_hash) else {
                return Err(E::InvalidInput);
            };
            Some(id)
        } else {
            None
        };
        let Some(candidates) = reader
            .procedure_usage_refs(procedure_revision_id, position, limit, state.clone())
            .await
            .map_err(|_| E::Store)?
        else {
            return Ok(O::Conflict(state.frontier));
        };
        page.content_state = S::Ready;
        for revision in candidates.references {
            let usage = match read_exact(revision).await? {
                O::Page(context) if context.state == *state => context,
                O::Page(context) => return Ok(O::Conflict(context.state.frontier)),
                O::Conflict(frontier) => return Ok(O::Conflict(frontier)),
                O::TooLarge => return Ok(O::TooLarge),
            };
            if usage.selected.is_none()
                || fields_access(writer, &usage, report, deadline)
                    .await
                    .is_err()
            {
                page.partial = true;
                continue;
            }
            let payload = usage
                .selected
                .as_ref()
                .and_then(|row| row.payload_json.as_deref());
            let Some(JournalPayload::ProcedureUsageRecorded(value)) =
                payload.and_then(|raw| serde_json::from_str(raw).ok())
            else {
                return Err(crate::WriterActorError::StoreCorrupt);
            };
            if value.usage_revision_id != revision
                || value.procedure_revision_id != procedure_revision_id
            {
                return Err(crate::WriterActorError::StoreCorrupt);
            }
            page.records.push(ProcedureUsageMetadataRecord {
                usage_id: value.procedure_usage_id,
                revision_id: revision,
                stage: value.stage,
                eligible: value.eligible,
                action_aligned: value.action_aligned,
                verifier_aligned: value.verifier_aligned,
                outcome_supported: value.outcome_supported,
            });
        }
        if let Some(next) = candidates.next {
            page.next_cursor = Some(encode_usage_cursor(state.frontier, next, &binding_hash));
        }
        Ok(O::Page(Box::new(page)))
    }

    #[allow(clippy::too_many_arguments)]
    async fn read_recall_ledger_metadata(
        writer: &crate::WriterHandle,
        reference: &evertrace_domain::query::ExactRecordRef,
        after: Option<u64>,
        limit: u16,
        state: &evertrace_domain::query::ObjectReadState,
        effective_config_hash: [u8; 32],
        cancelled: &std::sync::Arc<std::sync::atomic::AtomicBool>,
        deadline: Instant,
        report: &std::sync::Arc<tokio::sync::RwLock<Option<evertrace_codex::CodexCapabilities>>>,
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<evertrace_domain::query::RecallLedgerPage>,
        crate::WriterActorError,
    > {
        use evertrace_domain::query::{
            ExactReadQuery, ExactRecordQuery, HumanContentState as S, MetadataReadOutcome as O,
            RecallLedgerPage,
        };
        if after.is_some_and(|value| value > state.frontier) {
            return Err(crate::WriterActorError::InvalidInput);
        }
        let request = Box::new(ExactReadQuery::Record(ExactRecordQuery {
            reference: reference.clone(),
            field: None,
            range: None,
            expected_selection: None,
            expected_data_identity: Some(state.data_identity),
        }));
        let context = match writer
            .read_stored_fields_context(request, cancelled.clone(), deadline, effective_config_hash)
            .await?
        {
            O::Page(context) if context.state == *state => context,
            O::Page(context) => return Ok(O::Conflict(context.state.frontier)),
            O::Conflict(frontier) => return Ok(O::Conflict(frontier)),
            O::TooLarge => return Ok(O::TooLarge),
        };
        let mut page = RecallLedgerPage {
            reference: reference.clone(),
            content_state: S::Missing,
            records: Vec::new(),
            next_scan: None,
        };
        let mut selection = None;
        if let Some(root) = &context.selected {
            let matches = root.row_id == reference.stable_key
                || root.object_id.as_deref() == Some(reference.stable_key.as_str());
            page.content_state = if !matches {
                S::Missing
            } else if root.object_kind.as_deref() != Some("recall_need") {
                S::Unsupported
            } else if let Err(code) = fields_access(writer, &context, report, deadline).await {
                if code == ErrorCode::Untrusted {
                    S::AccessDenied
                } else {
                    S::Unavailable
                }
            } else {
                selection = root
                    .object_id
                    .as_deref()
                    .and_then(|id| id.parse().ok().map(|id| (id, root.source_event_seq)));
                if selection.is_some() {
                    S::Ready
                } else {
                    S::Unavailable
                }
            };
        }
        if let Some((need_id, through)) = selection {
            if after.is_some_and(|value| value > through) {
                return Err(crate::WriterActorError::InvalidInput);
            }
            match writer
                .read_handle()
                .recall_ledger_page(
                    reference.clone(),
                    need_id,
                    after.unwrap_or(0),
                    through,
                    limit,
                    state.clone(),
                )
                .await
            {
                Ok(Some(value)) => page = value,
                Ok(None) => return Ok(O::Conflict(state.frontier)),
                Err(_) => return Ok(O::TooLarge),
            }
        }
        if page.content_state == S::Ready
            && let Err(code) = fields_access(writer, &context, report, deadline).await
        {
            page.content_state = if code == ErrorCode::Untrusted {
                S::AccessDenied
            } else {
                S::Unavailable
            };
            page.records.clear();
            page.next_scan = None;
        }
        Ok(O::Page(Box::new(page)))
    }

    async fn read_stored_metadata_batch(
        writer: crate::WriterHandle,
        query: Box<evertrace_domain::query::MetadataBatchQuery>,
        effective_config_hash: [u8; 32],
        llm: &evertrace_domain::config::LlmConfig,
        report: std::sync::Arc<tokio::sync::RwLock<Option<evertrace_codex::CodexCapabilities>>>,
        cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
        deadline: Instant,
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<evertrace_domain::query::ObjectReadBatch>,
        crate::WriterActorError,
    > {
        use evertrace_domain::query::{
            ExactFieldsQuery, ExactReadQuery, HumanContentState as S, MetadataReadOutcome as O,
            MetadataReadPage as P,
        };
        let mut outcome = writer
            .read_metadata_batch(query, cancelled.clone(), effective_config_hash, deadline)
            .await?;
        if let evertrace_domain::query::MetadataReadOutcome::Page(batch) = &mut outcome {
            for item in &mut batch.items {
                let source = match &*item {
                    P::Revisions { page } if page.content_state == S::Ready => Some((
                        evertrace_domain::query::ExactRecordRef {
                            stable_key: page.reference.stable_key.clone(),
                            revision_ref: Some(page.reference.revision_ref.clone()),
                        },
                        false,
                    )),
                    P::Sources { page } if page.state == S::Ready => page
                        .selection_ref
                        .clone()
                        .map(|reference| (reference, true)),
                    _ => None,
                };
                if let Some((reference, logical)) = source {
                    let revision = reference
                        .revision_ref
                        .as_ref()
                        .ok_or(crate::WriterActorError::StoreCorrupt)?;
                    let context = writer
                        .read_stored_fields_context(
                            Box::new(ExactReadQuery::Fields(ExactFieldsQuery {
                                revision_ref: revision.clone(),
                            })),
                            cancelled.clone(),
                            deadline,
                            effective_config_hash,
                        )
                        .await?;
                    let context = match context {
                        O::Page(context) => context,
                        O::TooLarge => return Ok(O::TooLarge),
                        O::Conflict(frontier) => return Ok(O::Conflict(frontier)),
                    };
                    if context.state != batch.state {
                        return Ok(O::Conflict(context.state.frontier));
                    }
                    let state = if context.selected.as_ref().is_none_or(|row| {
                        (row.row_id != reference.stable_key
                            && !(logical
                                && row.object_id.as_deref() == Some(reference.stable_key.as_str())))
                            || row.current_revision_id.as_deref() != Some(revision)
                    }) {
                        Some(S::Missing)
                    } else {
                        fields_access(&writer, &context, &report, deadline)
                            .await
                            .err()
                            .map(|code| {
                                if code == ErrorCode::Untrusted {
                                    S::AccessDenied
                                } else {
                                    S::Unavailable
                                }
                            })
                    };
                    if let Some(state) = state {
                        match item {
                            P::Revisions { page } => {
                                page.content_state = state;
                                page.records.clear();
                                page.matching_count = None;
                                page.next = None;
                            }
                            P::Sources { page } => page.clear(state),
                            _ => unreachable!(),
                        }
                    }
                }
                if let evertrace_domain::query::MetadataReadPage::Work { page } = item {
                    page.llm_enabled = Some(llm.enabled);
                    page.episode_enrichment_enabled = Some(
                        llm.episode_enrichment != evertrace_domain::config::EpisodeEnrichment::Off,
                    );
                }
            }
            if batch
                .items
                .iter()
                .any(|item| matches!(item, P::Revisions { .. }) || matches!(item, P::Sources { page }
                    if matches!(page.query.selection, evertrace_domain::query::MemoryScopeSelection::Task { .. })))
            {
                let current = match tokio::time::timeout_at(
                    tokio::time::Instant::from_std(deadline),
                    Self::read_state(writer.read_handle(), effective_config_hash),
                )
                .await
                {
                    Ok(state) => state.map_err(|_| crate::WriterActorError::Store)?,
                    Err(_) => return Ok(O::TooLarge),
                };
                if current != batch.state {
                    return Ok(O::Conflict(current.frontier));
                }
            }
            if !batch.validate() {
                return Ok(evertrace_domain::query::MetadataReadOutcome::TooLarge);
            }
        }
        Ok(outcome)
    }

    pub async fn read_jobs(
        writer: crate::WriterHandle,
        query: Box<evertrace_domain::query::JobsReadQuery>,
        effective_config_hash: [u8; 32],
        data_dir: &std::path::Path,
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<evertrace_domain::query::ObjectReadJobs>,
        crate::WriterActorError,
    > {
        use evertrace_domain::query::MetadataReadOutcome as Outcome;
        use evertrace_store::StoreReadHandle;
        let exact = query.job_id;
        let (cancelled, _cancel_on_drop) = StoreReadHandle::cancellation_scope();
        let mut outcome = writer
            .read_jobs(query, cancelled, effective_config_hash)
            .await?;
        if let (Some(id), Outcome::Page(page)) = (exact, &mut outcome)
            && let [row] = page.records.as_slice()
        {
            let job: evertrace_store::DurableJob = serde_json::from_value(row.clone())
                .map_err(|_| crate::WriterActorError::StoreCorrupt)?;
            if job.job_id != id {
                return Err(crate::WriterActorError::StoreCorrupt);
            }
            page.result = read_job_result(&writer, data_dir, job).await?;
            if page.result.is_some() {
                let (frontier, identity) = writer
                    .read_handle()
                    .state()
                    .await
                    .map_err(|_| crate::WriterActorError::Store)?;
                if frontier != page.state.frontier || identity != page.state.data_identity {
                    return Ok(Outcome::Conflict(frontier));
                }
            }
            if !page.validate() {
                return Ok(Outcome::TooLarge);
            }
        }
        Ok(outcome)
    }

    pub async fn read_pending_reviews(
        writer: crate::WriterHandle,
        expected_frontier: Option<u64>,
        after: Option<String>,
        limit: u16,
    ) -> Result<Result<evertrace_domain::query::ReviewRecords, u64>, ErrorCode> {
        use evertrace_domain::query::ReviewRecords;
        if !(1..=64).contains(&limit) {
            return Err(ErrorCode::InvalidInput);
        }
        let context = writer
            .inbox_current_context(after, usize::from(limit), false)
            .await
            .map_err(|_| ErrorCode::Internal)?;
        if expected_frontier.is_some_and(|frontier| frontier != context.frontier) {
            return Ok(Err(context.frontier));
        }
        Ok(Ok(ReviewRecords {
            frontier: context.frontier,
            has_failed_job: context.has_failed_job,
            records: context
                .items
                .iter()
                .map(|row| review_record(row, true))
                .collect::<Result<_, _>>()?,
            next_cursor: context.next_cursor,
        }))
    }

    pub async fn read_automatic_acceptances(
        writer: crate::WriterHandle,
        expected_frontier: Option<u64>,
        after: Option<String>,
        limit: u16,
        config_hash: [u8; 32],
        report: std::sync::Arc<tokio::sync::RwLock<Option<evertrace_codex::CodexCapabilities>>>,
    ) -> Result<Result<evertrace_domain::query::ReviewRecords, u64>, ErrorCode> {
        use evertrace_domain::query::{
            ExactReadQuery, ExactRecordQuery, ExactRecordRef, MetadataReadOutcome as O,
            ReviewRecords,
        };
        if !(1..=8).contains(&limit)
            || after
                .as_ref()
                .is_some_and(|v| v.is_empty() || v.len() > 256 || expected_frontier.is_none())
        {
            return Err(ErrorCode::InvalidInput);
        }
        let reader = writer.read_handle();
        let deadline = Instant::now() + OBJECT_READ_DEADLINE;
        let read = async {
            let state = Self::read_state(reader.clone(), config_hash)
                .await
                .map_err(|_| ErrorCode::Internal)?;
            if expected_frontier.is_some_and(|frontier| frontier != state.frontier) {
                return Ok(Err(state.frontier));
            }
            let cursor = after
                .as_deref()
                .map(|token| token.parse().map_err(|_| ErrorCode::InvalidInput))
                .transpose()?;
            let Some((candidates, next)) = reader
                .automatic_acceptance_refs(cursor, limit, state.clone())
                .await
                .map_err(|_| ErrorCode::Internal)?
            else {
                let (frontier, _) = reader.state().await.map_err(|_| ErrorCode::Internal)?;
                return Ok(Err(frontier));
            };
            let (cancelled, _cancel_on_drop) =
                evertrace_store::StoreReadHandle::cancellation_scope();
            let mut readable = Vec::new();
            for revision in candidates {
                let revision = revision.to_string();
                let query = ExactReadQuery::Record(ExactRecordQuery {
                    reference: ExactRecordRef {
                        stable_key: revision.clone(),
                        revision_ref: Some(revision.clone()),
                    },
                    field: None,
                    range: None,
                    expected_data_identity: Some(state.data_identity),
                    expected_selection: None,
                });
                match writer
                    .read_stored_fields_context(
                        Box::new(query),
                        cancelled.clone(),
                        deadline,
                        config_hash,
                    )
                    .await
                    .map_err(|_| ErrorCode::Internal)?
                {
                    O::Conflict(frontier) => return Ok(Err(frontier)),
                    O::TooLarge => return Err(ErrorCode::ResourceExhausted),
                    O::Page(context) if context.state != state => {
                        return Ok(Err(context.state.frontier));
                    }
                    O::Page(context) => {
                        if context.selected.as_ref().is_some_and(|row| {
                            row.object_kind.as_deref() == Some("revision_proposal_revision")
                                && row.current_revision_id.as_deref() == Some(revision.as_str())
                        }) {
                            readable.push(context);
                        }
                    }
                }
            }
            let mut records = Vec::with_capacity(readable.len());
            for context in &readable {
                match fields_access(&writer, context, &report, deadline).await {
                    Ok(()) => records.push(review_record(
                        context.selected.as_ref().ok_or(ErrorCode::StoreCorrupt)?,
                        false,
                    )?),
                    Err(ErrorCode::Untrusted) => {}
                    Err(code) => return Err(code),
                }
            }
            let next_cursor = next.map(|id| id.to_string());
            Ok(Ok(ReviewRecords {
                frontier: state.frontier,
                has_failed_job: false,
                records,
                next_cursor,
            }))
        };
        tokio::time::timeout_at(deadline.into(), read)
            .await
            .map_err(|_| ErrorCode::ResourceExhausted)?
    }

    pub async fn read_state(
        reader: evertrace_store::StoreReadHandle,
        effective_config_hash: [u8; 32],
    ) -> Result<evertrace_domain::query::ObjectReadState, evertrace_store::StoreError> {
        let (frontier, data_identity) = reader.state().await?;
        Ok(evertrace_domain::query::ObjectReadState {
            frontier,
            data_identity,
            effective_config_hash: evertrace_domain::evidence::hex(&effective_config_hash),
        })
    }
}

fn review_record(
    row: &evertrace_store::ObjectRow,
    pending: bool,
) -> Result<evertrace_domain::query::ReviewRecord, ErrorCode> {
    use evertrace_domain::query::{PendingProposalFacts, ReviewRecord};
    let object_kind = row.object_kind.as_ref().ok_or(ErrorCode::StoreCorrupt)?;
    let pending_proposal = if pending && object_kind == "revision_proposal_revision" {
        let payload = row.payload_json.as_deref().ok_or(ErrorCode::StoreCorrupt)?;
        let evertrace_store::JournalPayload::RevisionProposalRecorded(proposal) =
            serde_json::from_str(payload).map_err(|_| ErrorCode::StoreCorrupt)?
        else {
            return Err(ErrorCode::StoreCorrupt);
        };
        Some(PendingProposalFacts {
            target_kind: proposal.target_kind,
            operation: proposal.operation,
            eligibility: proposal.eligibility,
            status: proposal.status,
        })
    } else {
        None
    };
    Ok(ReviewRecord {
        row_id: row.row_id.clone(),
        object_kind: object_kind.clone(),
        object_id: row.object_id.clone(),
        current_revision_id: row.current_revision_id.clone(),
        lifecycle: row.lifecycle.clone(),
        scope_ref: row
            .task_id
            .as_ref()
            .or(row.worktree_id.as_ref())
            .or(row.repository_id.as_ref())
            .or(row.project_id.as_ref())
            .or(row.session_id.as_ref())
            .cloned(),
        pending_proposal,
    })
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CompiledCursor {
    query: CompiledProjectionQuery,
    frontier: u64,
    data_identity: ReadDataIdentity,
    position: CompiledPosition,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum CompiledPosition {
    Directory { key: String },
    Entries { offset: u64 },
}

fn compiled_actor_error(error: crate::WriterActorError) -> ErrorCode {
    match error {
        crate::WriterActorError::InvalidInput => ErrorCode::InvalidInput,
        _ => ErrorCode::Internal,
    }
}

fn compiled_cursor(
    query: &CompiledProjectionQuery,
    frontier: u64,
    data_identity: ReadDataIdentity,
    position: Option<CompiledPosition>,
) -> Result<Option<String>, ErrorCode> {
    position
        .map(|position| {
            serde_json::to_string(&CompiledCursor {
                query: query.clone(),
                frontier,
                data_identity,
                position,
            })
            .map_err(|_| ErrorCode::Internal)
        })
        .transpose()
}

/// Per-request access resources for published compiler references, not a management page model.
pub struct CompiledProjectionReader {
    writer: crate::WriterHandle,
    effective_config_hash: [u8; 32],
    report: std::sync::Arc<tokio::sync::RwLock<Option<evertrace_codex::CodexCapabilities>>>,
    cas_dir: std::path::PathBuf,
}

impl CompiledProjectionReader {
    pub fn new(
        writer: crate::WriterHandle,
        effective_config_hash: [u8; 32],
        report: std::sync::Arc<tokio::sync::RwLock<Option<evertrace_codex::CodexCapabilities>>>,
        cas_dir: std::path::PathBuf,
    ) -> Self {
        Self {
            writer,
            effective_config_hash,
            report,
            cas_dir,
        }
    }

    pub async fn read(
        &self,
        query: CompiledProjectionQuery,
        expected_frontier: Option<u64>,
        after: Option<&str>,
        limit: u16,
    ) -> Result<Result<CompiledProjectionPage, u64>, ErrorCode> {
        query.validate().map_err(|_| ErrorCode::InvalidInput)?;
        if limit == 0
            || limit > 64
            || matches!(query, CompiledProjectionQuery::Entries { .. }) && limit > 8
        {
            return Err(ErrorCode::InvalidInput);
        }
        let state =
            crate::EngineService::read_state(self.writer.read_handle(), self.effective_config_hash)
                .await
                .map_err(|_| ErrorCode::Internal)?;
        let position = if let Some(after) = after {
            if after.len() > 4096 {
                return Err(ErrorCode::InvalidInput);
            }
            let value: CompiledCursor =
                serde_json::from_str(after).map_err(|_| ErrorCode::InvalidInput)?;
            if value.query != query || expected_frontier != Some(value.frontier) {
                return Err(ErrorCode::InvalidInput);
            }
            if value.data_identity != state.data_identity {
                return Ok(Err(state.frontier));
            }
            Some(value.position)
        } else {
            None
        };
        let result = match &query {
            CompiledProjectionQuery::Directory { .. } => {
                let key = match position {
                    Some(CompiledPosition::Directory { key }) => Some(key),
                    None => None,
                    _ => return Err(ErrorCode::InvalidInput),
                };
                let context = self
                    .writer
                    .compiled_directory_context(&query, key, usize::from(limit))
                    .await
                    .map_err(compiled_actor_error)?;
                if expected_frontier.is_some_and(|frontier| frontier != context.frontier) {
                    return Ok(Err(context.frontier));
                }
                let next_cursor = compiled_cursor(
                    &query,
                    context.frontier,
                    state.data_identity,
                    context
                        .next_key
                        .map(|key| CompiledPosition::Directory { key }),
                )?;
                Ok(Ok(CompiledProjectionPage::Directory {
                    frontier: context.frontier,
                    data_identity: state.data_identity,
                    query,
                    items: context.items,
                    scope_available: context.scope_available,
                    complete: context.complete,
                    matching_count: None,
                    next_cursor,
                }))
            }
            CompiledProjectionQuery::Entries { .. } => {
                let Some(frontier) = expected_frontier else {
                    return Err(ErrorCode::InvalidInput);
                };
                let offset = match position {
                    Some(CompiledPosition::Entries { offset }) => offset,
                    None => 0,
                    _ => return Err(ErrorCode::InvalidInput),
                };
                let context = self
                    .writer
                    .compiled_entries_context(&query, offset, usize::from(limit))
                    .await
                    .map_err(compiled_actor_error)?;
                if frontier != context.frontier {
                    return Ok(Err(context.frontier));
                }
                self.compiled_entries_page(query, context, state.data_identity, offset == 0)
                    .await
            }
        };
        let current =
            crate::EngineService::read_state(self.writer.read_handle(), self.effective_config_hash)
                .await
                .map_err(|_| ErrorCode::Internal)?;
        if current.frontier != state.frontier || current.data_identity != state.data_identity {
            return Ok(Err(current.frontier));
        }
        result
    }

    async fn compiled_entries_page(
        &self,
        query: CompiledProjectionQuery,
        context: evertrace_store::projections::CompiledEntriesContext,
        data_identity: ReadDataIdentity,
        from_start: bool,
    ) -> Result<Result<CompiledProjectionPage, u64>, ErrorCode> {
        use HumanContentState as S;
        let deadline = std::time::Instant::now() + OBJECT_READ_DEADLINE;
        let mut entries = Vec::new();
        let mut complete = context.complete;
        for source in context.sources {
            let mut entry = CompiledSourceMetadata {
                revision_ref: source.revision,
                contextual: source.contextual,
                membership_revision: source.membership_revision,
                object_kind: source.object_kind.into(),
                state: HumanContentState::Ready,
            };
            for reference in entry
                .membership_revision
                .iter()
                .chain([&entry.revision_ref])
            {
                let state = self
                    .compiled_source_access(reference, context.frontier, data_identity, deadline)
                    .await;
                if state != S::Ready {
                    entry.state = state;
                    if state != S::TooLarge {
                        break;
                    }
                }
            }
            if matches!(entry.state, S::Ready | S::TooLarge) {
                entries.push(entry);
            } else {
                complete = false;
            }
        }
        let title_readable = entries.iter().any(|entry| !entry.contextual);
        let matching_count = (from_start && complete && context.next_offset.is_none())
            .then_some(entries.len() as u64);
        let metadata = context.metadata.map(|mut value| {
            if matching_count.is_none() || value.source_count != matching_count {
                value.source_count = None;
                value.render_identity = None;
            }
            value
        });
        let state = if metadata.is_none() {
            S::Missing
        } else if !context.scope_available || !complete && entries.is_empty() {
            S::Unavailable
        } else {
            S::Ready
        };
        let next_cursor = compiled_cursor(
            &query,
            context.frontier,
            data_identity,
            context
                .next_offset
                .map(|offset| CompiledPosition::Entries { offset }),
        )?;
        Ok(Ok(CompiledProjectionPage::Entries {
            frontier: context.frontier,
            data_identity,
            query,
            metadata,
            title: title_readable.then_some(context.title).flatten(),
            state,
            scope_available: context.scope_available,
            complete,
            matching_count,
            entries,
            next_cursor,
        }))
    }

    async fn compiled_source_access(
        &self,
        revision: &RevisionId,
        frontier: u64,
        data_identity: ReadDataIdentity,
        deadline: std::time::Instant,
    ) -> HumanContentState {
        use evertrace_domain::query::{ExactRecordQuery, ExactRecordRef, MetadataReadOutcome};
        let query = ExactRecordQuery {
            reference: ExactRecordRef {
                stable_key: revision.to_string(),
                revision_ref: Some(revision.to_string()),
            },
            field: None,
            range: None,
            expected_data_identity: Some(data_identity),
            expected_selection: None,
        };
        let result = tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            crate::EngineService::read_exact_record(
                self.writer.clone(),
                Box::new(query),
                self.effective_config_hash,
                self.report.clone(),
                self.cas_dir.clone(),
            ),
        )
        .await;
        match result {
            Ok(Ok(MetadataReadOutcome::Page(page))) if page.state.frontier == frontier => {
                page.content_state
            }
            _ => HumanContentState::Unavailable,
        }
    }
}
