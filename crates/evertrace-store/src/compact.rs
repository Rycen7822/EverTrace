//! Safe offline compaction for legacy session-transcript stores.
//!
//! Converts historical Pi/Codex `.jsonl` session receipts to `SourceArchiveMode::ExternalIndexed`,
//! strips redundant `protected_presentation`, weak-import `PhysicalNormalization` dirty targets,
//! and non-`Message` `EvidenceSurface` bloat, coalesces contiguous unreferenced tool/probe noise
//! into `indexed_noise_span` markers while recomputing valid `confirmed_prefix_digest` chains,
//! prunes unreferenced legacy `PiHook`/`CodexHook` captures, drops orphaned/weak-import physical
//! normalizations and their `physical_normalization` jobs, atomically replaces and `VACUUM`s
//! SQLite, and deletes unreferenced CAS blobs under exclusive writer + maintenance locks.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs, io,
    path::Path,
    str::FromStr,
};

use evertrace_capture::{
    CasDigest, CasStore, DurableSpool, MaintenanceFence, SpoolLimits, cas::CasDeleteOutcome,
};
use evertrace_domain::{
    evidence::{
        CaptureCompleteness, CorrelationAdmission, EvidenceByteRange, EvidenceSourceKind,
        IdentityStrength, ObservationRole, SourceArchiveMode, SourceInstanceId, SourceObservation,
        SourceReceipt, SourceRecordIdentity, SourceRevision, SourceRevisionMode,
        payload_fingerprint, source_observation_id, source_receipt_id,
    },
    ids::{CommandId, HostOccurrenceId, JobId, SourceObservationId, SourceReceiptId},
};

use crate::{
    DirtyTargetKind, EventScope, JournalCommand, JournalEventDraft, JournalPayload, JournalRow,
    SiblingWriterLock, SourceIngestWatermark, StoreError,
    command::prepare_command,
    journal::{rows_for_append, validate_and_parse_command},
    projections::{StoreState, session_import_prefix_digest},
    sqlite_state::{
        AtomicProjectionDelta, EMPTY_DIGEST, SqliteState, event_tip_hash, fold_projection_digest,
    },
};

const CAS_GC_DELETE_BATCH: usize = 256;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CompactSummary {
    pub before_events: u64,
    pub after_events: u64,
    pub coalesced_noise_receipts: u64,
    pub externalized_receipts: u64,
    pub stripped_surfaces: u64,
    pub dropped_orphan_normalizations: u64,
    pub dropped_legacy_hook_receipts: u64,
    pub dropped_orphan_normalization_jobs: u64,
    pub deleted_cas_blobs: u64,
    pub deleted_cas_bytes: u64,
    pub before_sqlite_bytes: u64,
    pub after_sqlite_bytes: u64,
}

#[derive(Default)]
struct ReferenceClosure {
    before_events: u64,
    observations: HashSet<SourceObservationId>,
    receipts: HashSet<SourceReceiptId>,
    occurrences: HashSet<HostOccurrenceId>,
    protected_sources: HashSet<SourceInstanceId>,
    protected_jobs: HashSet<JobId>,
}

struct LegacyHookCaptureInfo {
    receipt_id: SourceReceiptId,
    obs_id: SourceObservationId,
    source_instance_id: SourceInstanceId,
}

enum CaptureCommandKind {
    Session,
    LegacyHook(LegacyHookCaptureInfo),
}

struct NormalizationCmdInfo {
    occ_ids: Vec<HostOccurrenceId>,
    obs_ids: Vec<SourceObservationId>,
    has_op_or_effect: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WatermarkBranch {
    Normal,
    SplitSuffix(u64),
    SplitPrefix(u64),
}

struct SessionCaptureCmd {
    command_id: CommandId,
    first_seq: u64,
    ingested_at_us: i64,
    first_scope: EventScope,
    receipt: SourceReceipt,
    receipt_draft: JournalEventDraft,
    observation: SourceObservation,
    observation_draft: JournalEventDraft,
    watermark: SourceIngestWatermark,
    watermark_draft: JournalEventDraft,
    surface_draft: Option<JournalEventDraft>,
    surface_dirty_draft: JournalEventDraft,
    norm_dirty_draft: Option<JournalEventDraft>,
    revision_draft: Option<JournalEventDraft>,
}

struct PendingNoiseSpan {
    command_id: CommandId,
    first_seq: u64,
    ingested_at_us: i64,
    first_scope: EventScope,
    branch: WatermarkBranch,
    start: u64,
    end: u64,
    entries: u64,
    stripped_surfaces: u64,
    already_compacted_external_state_probe: bool,
    first_receipt: SourceReceipt,
    first_receipt_draft: JournalEventDraft,
    first_obs: SourceObservation,
    first_obs_draft: JournalEventDraft,
    first_watermark: SourceIngestWatermark,
    first_watermark_draft: JournalEventDraft,
    first_surface_dirty_draft: JournalEventDraft,
    first_norm_dirty_draft: Option<JournalEventDraft>,
}

struct CompactPass {
    watermarks: BTreeMap<(SourceInstanceId, SourceRevision), SourceIngestWatermark>,
    pending_noise: Option<PendingNoiseSpan>,
    kept_obs_ids: HashSet<SourceObservationId>,
    weak_session_obs_ids: HashSet<SourceObservationId>,
    dropped_job_ids: HashSet<JobId>,
    state: StoreState,
    compacted_rows: Vec<JournalRow>,
    retained_cas_refs: BTreeSet<String>,
    projection_digest: [u8; 32],
    last_event_hash: [u8; 32],
    frontier: u64,
    summary: CompactSummary,
}

impl Default for CompactPass {
    fn default() -> Self {
        Self {
            watermarks: BTreeMap::new(),
            pending_noise: None,
            kept_obs_ids: HashSet::new(),
            weak_session_obs_ids: HashSet::new(),
            dropped_job_ids: HashSet::new(),
            state: StoreState::default(),
            compacted_rows: Vec::new(),
            retained_cas_refs: BTreeSet::new(),
            projection_digest: EMPTY_DIGEST,
            last_event_hash: EMPTY_DIGEST,
            frontier: 0,
            summary: CompactSummary::default(),
        }
    }
}

/// Offline compaction of a stopped EverTrace store directory.
///
/// Requires exclusive writer ownership (`SiblingWriterLock`) and an exclusive CAS
/// `MaintenanceFence`. Validates every compacted command through full `StoreState` replay
/// before committing SQLite atomically and removing unreferenced CAS blobs.
pub async fn compact_externalized_sessions(data_dir: &Path) -> Result<CompactSummary, StoreError> {
    let lock = SiblingWriterLock::acquire(data_dir)?;
    crate::connection::prepare_native_root(data_dir)?;
    lock.validate_held()?;

    let db_path = crate::connection::sqlite_path(data_dir);
    if !crate::JournalWriter::store_database_exists(data_dir)? {
        return Ok(CompactSummary::default());
    }
    let before_sqlite_bytes = sqlite_disk_bytes(&db_path);

    let _cas = CasStore::open(data_dir.join("cas")).map_err(|_| StoreError::Io)?;
    let guard = MaintenanceFence::open(data_dir)
        .and_then(|fence| fence.exclusive())
        .map_err(|_| StoreError::Io)?;

    let (mut sqlite, _startup) = SqliteState::open_for_writer(data_dir)?;

    let refs = collect_references(&sqlite)?;
    let mut pass = CompactPass::default();
    pass.summary.before_events = refs.before_events;
    pass.summary.before_sqlite_bytes = before_sqlite_bytes;

    sqlite.for_each_journal_command(|batch| process_command(batch, &refs, &mut pass))?;
    flush_pending_noise(&mut pass)?;

    let state = pass.state.finish_streaming_replay()?;
    let frontier = pass.frontier;
    let (objects, l0002) = state.materialize_commit_projections(frontier)?;

    sqlite.replace_compacted_journal_and_projections(
        &pass.compacted_rows,
        &AtomicProjectionDelta {
            objects: &objects,
            relations: &l0002.relations,
            search: &l0002.search,
            frontier,
        },
        pass.projection_digest,
        pass.last_event_hash,
    )?;

    let zvec_path =
        crate::connection::native_root(data_dir).join(crate::vector_index::VECTOR_INDEX_DIR);
    let live_search_refs = if zvec_path.exists() {
        Some(
            l0002
                .search
                .iter()
                .map(|row| row.row_id.clone())
                .collect::<Vec<_>>(),
        )
    } else {
        None
    };

    let mut summary = pass.summary;
    summary.after_events = pass.compacted_rows.len() as u64;
    let mut retained_cas_refs = pass.retained_cas_refs;

    // Release large transient buffers before SQLite VACUUM.
    drop(pass.compacted_rows);
    drop(objects);
    drop(l0002);
    drop(state);

    sqlite.vacuum_and_truncate_wal()?;
    if !sqlite.checkpoint_and_close()? {
        sqlite.close_connection()?;
    }

    if let Some(live_refs) = live_search_refs {
        evertrace_capture::ConfinedRoot::open_owned_private(&zvec_path)
            .map_err(|_| StoreError::StoreCorrupt)?;
        let ref_slices = live_refs.iter().map(String::as_str).collect::<Vec<_>>();
        crate::vector_index::reconcile_pending_cleanup(&zvec_path, &ref_slices, true)?;
    }

    summary.after_sqlite_bytes = sqlite_disk_bytes(&db_path);

    let (deleted_cas_blobs, deleted_cas_bytes) =
        gc_unreferenced_cas_blobs(data_dir, &guard, &mut retained_cas_refs)?;
    summary.deleted_cas_blobs = deleted_cas_blobs;
    summary.deleted_cas_bytes = deleted_cas_bytes;

    drop(guard);
    lock.validate_held()?;
    Ok(summary)
}

fn collect_references(sqlite: &SqliteState) -> Result<ReferenceClosure, StoreError> {
    let mut closure = ReferenceClosure::default();
    let mut norm_commands = Vec::<NormalizationCmdInfo>::new();

    sqlite.for_each_journal_command(|batch| {
        closure.before_events = closure.before_events.saturating_add(batch.len() as u64);
        let parsed = validate_and_parse_command(batch)?;
        if classify_capture_command(&parsed).is_some() {
            return Ok(());
        }
        if let Some(norm) = classify_normalization(&parsed) {
            if norm.has_op_or_effect {
                for row in batch {
                    scan_row_ids(&row.payload_json, &mut closure);
                }
            }
            norm_commands.push(norm);
            return Ok(());
        }
        let job_only = is_job_only_command(&parsed);
        for (row, (payload, _, _)) in batch.iter().zip(&parsed) {
            match payload {
                JournalPayload::SourceCloseReconciliation(value) => {
                    closure
                        .protected_sources
                        .extend(value.sources.iter().map(|s| s.source_instance_id.clone()));
                }
                JournalPayload::SourceRevisionRecorded(value) => {
                    closure
                        .protected_sources
                        .insert(value.source_instance_id.clone());
                }
                JournalPayload::JobState(job)
                    if job_only && job.kind == "physical_normalization" =>
                {
                    continue;
                }
                JournalPayload::JobLease(_) if job_only => continue,
                JournalPayload::JobState(job) if !job_only => {
                    closure.protected_jobs.insert(job.job_id);
                }
                JournalPayload::JobLease(lease) if !job_only => {
                    closure.protected_jobs.insert(lease.job_id);
                }
                _ => {}
            }
            scan_row_ids(&row.payload_json, &mut closure);
        }
        Ok(())
    })?;

    for norm in norm_commands {
        let keep = norm.has_op_or_effect
            || norm
                .occ_ids
                .iter()
                .any(|id| closure.occurrences.contains(id));
        if keep {
            closure.observations.extend(norm.obs_ids);
        }
    }
    Ok(closure)
}

fn scan_row_ids(json: &str, closure: &mut ReferenceClosure) {
    scan_digest_ids(json, "obs:", &mut closure.observations);
    scan_digest_ids(json, "src:", &mut closure.receipts);
    scan_digest_ids(json, "occ:", &mut closure.occurrences);
}

fn scan_digest_ids<T: FromStr + Eq + std::hash::Hash>(
    json: &str,
    prefix: &str,
    out: &mut HashSet<T>,
) {
    let bytes = json.as_bytes();
    let plen = prefix.len();
    let total_len = plen + 64;
    let mut i = 0;
    while i + total_len <= bytes.len() {
        let Some(pos) = json[i..].find(prefix) else {
            break;
        };
        let start = i + pos;
        let end = start + total_len;
        if end <= bytes.len() {
            let prev_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
            let next_ok = end == bytes.len() || !bytes[end].is_ascii_hexdigit();
            if prev_ok
                && next_ok
                && let Ok(parsed) = json[start..end].parse::<T>()
            {
                out.insert(parsed);
            }
        }
        i = start + plen;
    }
}

fn classify_capture_command(parsed: &[(JournalPayload, u64, i64)]) -> Option<CaptureCommandKind> {
    let mut receipt: Option<&SourceReceipt> = None;
    let mut obs: Option<&SourceObservation> = None;
    let mut receipts = 0usize;
    let mut observations = 0usize;
    let mut watermarks = 0usize;
    let mut surfaces = 0usize;
    let mut surface_dirty = 0usize;
    let mut norm_dirty = 0usize;
    let mut revisions = 0usize;

    for (payload, _, _) in parsed {
        match payload {
            JournalPayload::SourceReceiptRecorded(value) => {
                receipts += 1;
                receipt = Some(value);
            }
            JournalPayload::SourceObservationRecorded(value) => {
                observations += 1;
                obs = Some(value);
            }
            JournalPayload::SourceIngestWatermark(_) => watermarks += 1,
            JournalPayload::EvidenceSurfaceRecorded(_) => surfaces += 1,
            JournalPayload::DirtyTarget(d) if d.target_kind == DirtyTargetKind::EvidenceSurface => {
                surface_dirty += 1;
            }
            JournalPayload::DirtyTarget(d)
                if d.target_kind == DirtyTargetKind::PhysicalNormalization =>
            {
                norm_dirty += 1;
            }
            JournalPayload::SourceRevisionRecorded(_) => revisions += 1,
            _ => return None,
        }
    }
    if receipts != 1
        || observations != 1
        || watermarks != 1
        || surface_dirty != 1
        || norm_dirty > 1
        || surfaces > 1
        || revisions > 1
    {
        return None;
    }
    let receipt = receipt?;
    let obs = obs?;
    if receipt.source_kind.is_session_transcript()
        && crate::session_import::is_session_import_source(receipt.source_instance_id.as_str())
    {
        return Some(CaptureCommandKind::Session);
    }
    if revisions == 0
        && matches!(
            receipt.source_kind,
            EvidenceSourceKind::PiHook
                | EvidenceSourceKind::CodexHook
                | EvidenceSourceKind::AgyHook
        )
        && receipt.source_revision_mode == SourceRevisionMode::Append
        && receipt.close_watermark.is_none()
        && receipt.lifecycle.is_none()
        && obs.source_local_evidence.is_none()
    {
        return Some(CaptureCommandKind::LegacyHook(LegacyHookCaptureInfo {
            receipt_id: receipt.source_receipt_id,
            obs_id: obs.source_observation_id,
            source_instance_id: receipt.source_instance_id.clone(),
        }));
    }
    None
}

fn is_job_only_command(parsed: &[(JournalPayload, u64, i64)]) -> bool {
    !parsed.is_empty()
        && parsed
            .iter()
            .all(|(p, _, _)| matches!(p, JournalPayload::JobState(_) | JournalPayload::JobLease(_)))
}

fn extract_session_capture(
    batch: &[JournalRow],
    parsed: &[(JournalPayload, u64, i64)],
) -> Result<SessionCaptureCmd, StoreError> {
    let mut receipt = None;
    let mut receipt_draft = None;
    let mut observation = None;
    let mut observation_draft = None;
    let mut watermark = None;
    let mut watermark_draft = None;
    let mut surface_draft = None;
    let mut surface_dirty_draft = None;
    let mut norm_dirty_draft = None;
    let mut revision_draft = None;

    for (row, (payload, _, _)) in batch.iter().zip(parsed) {
        let draft = draft_from_row(row, payload.clone());
        match payload {
            JournalPayload::SourceReceiptRecorded(value) => {
                receipt = Some((**value).clone());
                receipt_draft = Some(draft);
            }
            JournalPayload::SourceObservationRecorded(value) => {
                observation = Some((**value).clone());
                observation_draft = Some(draft);
            }
            JournalPayload::SourceIngestWatermark(value) => {
                watermark = Some(value.clone());
                watermark_draft = Some(draft);
            }
            JournalPayload::EvidenceSurfaceRecorded(_) => {
                surface_draft = Some(draft);
            }
            JournalPayload::DirtyTarget(d) if d.target_kind == DirtyTargetKind::EvidenceSurface => {
                surface_dirty_draft = Some(draft);
            }
            JournalPayload::DirtyTarget(d)
                if d.target_kind == DirtyTargetKind::PhysicalNormalization =>
            {
                norm_dirty_draft = Some(draft);
            }
            JournalPayload::SourceRevisionRecorded(_) => {
                revision_draft = Some(draft);
            }
            _ => return Err(StoreError::StoreCorrupt),
        }
    }

    Ok(SessionCaptureCmd {
        command_id: batch[0].command_id,
        first_seq: batch[0].seq,
        ingested_at_us: batch[0].ingested_at_us,
        first_scope: batch[0].scope.clone(),
        receipt: receipt.ok_or(StoreError::StoreCorrupt)?,
        receipt_draft: receipt_draft.ok_or(StoreError::StoreCorrupt)?,
        observation: observation.ok_or(StoreError::StoreCorrupt)?,
        observation_draft: observation_draft.ok_or(StoreError::StoreCorrupt)?,
        watermark: watermark.ok_or(StoreError::StoreCorrupt)?,
        watermark_draft: watermark_draft.ok_or(StoreError::StoreCorrupt)?,
        surface_draft,
        surface_dirty_draft: surface_dirty_draft.ok_or(StoreError::StoreCorrupt)?,
        norm_dirty_draft,
        revision_draft,
    })
}

fn classify_normalization(parsed: &[(JournalPayload, u64, i64)]) -> Option<NormalizationCmdInfo> {
    let mut occ_ids = Vec::new();
    let mut obs_ids = Vec::new();
    let mut has_op_or_effect = false;
    let mut has_wm = false;

    for (payload, _, _) in parsed {
        match payload {
            JournalPayload::HostOccurrenceNormalized(occ) => {
                occ_ids.push(occ.host_occurrence_id);
                obs_ids.extend(occ.source_observation_refs.iter().copied());
            }
            JournalPayload::NormalizationWatermark(wm) => {
                has_wm = true;
                obs_ids.push(wm.source_observation_id);
            }
            JournalPayload::OperationDerived(_) | JournalPayload::ScopeEffectDerived(_) => {
                has_op_or_effect = true;
            }
            _ => return None,
        }
    }
    if occ_ids.is_empty() || !has_wm {
        return None;
    }
    Some(NormalizationCmdInfo {
        occ_ids,
        obs_ids,
        has_op_or_effect,
    })
}

fn watermark_branch(
    watermark: &SourceIngestWatermark,
    range: &EvidenceByteRange,
) -> Result<WatermarkBranch, StoreError> {
    match &watermark.earlier_prefix {
        None => Ok(WatermarkBranch::Normal),
        Some(prefix) if range.start >= prefix.fence_byte => {
            Ok(WatermarkBranch::SplitSuffix(prefix.fence_byte))
        }
        Some(prefix) if range.end <= prefix.fence_byte => {
            Ok(WatermarkBranch::SplitPrefix(prefix.fence_byte))
        }
        Some(_) => Err(StoreError::StoreCorrupt),
    }
}

fn is_coalescable_capture(cap: &SessionCaptureCmd, refs: &ReferenceClosure) -> bool {
    let r = &cap.receipt;
    let o = &cap.observation;
    r.source_byte_range.is_some()
        && r.source_revision_mode == SourceRevisionMode::Append
        && cap.revision_draft.is_none()
        && r.unsupported_record_classification.is_none()
        && r.close_watermark.is_none()
        && r.lifecycle.is_none()
        && r.identity_strength == IdentityStrength::StableSourceSequence
        && o.identity_strength == IdentityStrength::StableSourceSequence
        && o.source_local_evidence.is_none()
        && o.scope_effect_claims.is_empty()
        && o.correlation.admission != CorrelationAdmission::ExactCapable
        && matches!(
            r.observation_role,
            ObservationRole::StateProbe | ObservationRole::Intent | ObservationRole::Result
        )
        && !refs.observations.contains(&o.source_observation_id)
        && !refs.receipts.contains(&r.source_receipt_id)
}

fn can_merge_noise(
    span: &PendingNoiseSpan,
    cap: &SessionCaptureCmd,
    branch: WatermarkBranch,
    range: &EvidenceByteRange,
) -> bool {
    span.branch == branch
        && range.start == span.end
        && span.first_receipt.source_instance_id == cap.receipt.source_instance_id
        && span.first_receipt.source_revision == cap.receipt.source_revision
        && span.first_receipt.source_kind == cap.receipt.source_kind
        && span.first_receipt.repository_instance_id == cap.receipt.repository_instance_id
        && span.first_receipt.worktree_instance_id == cap.receipt.worktree_instance_id
        && span.first_receipt.task_id == cap.receipt.task_id
        && span.first_receipt.source_session_ref == cap.receipt.source_session_ref
        && span.first_receipt.source_ref == cap.receipt.source_ref
        && span.first_scope == cap.first_scope
}

fn process_command(
    batch: &[JournalRow],
    refs: &ReferenceClosure,
    pass: &mut CompactPass,
) -> Result<(), StoreError> {
    let parsed = validate_and_parse_command(batch)?;

    match classify_capture_command(&parsed) {
        Some(CaptureCommandKind::Session) => {
            let cap = extract_session_capture(batch, &parsed)?;
            if is_coalescable_capture(&cap, refs) {
                let range = cap
                    .receipt
                    .source_byte_range
                    .as_ref()
                    .ok_or(StoreError::StoreCorrupt)?;
                let branch = watermark_branch(&cap.watermark, range)?;
                if let Some(span) = pass.pending_noise.as_mut()
                    && can_merge_noise(span, &cap, branch, range)
                {
                    span.end = range.end;
                    span.entries += 1;
                    span.stripped_surfaces += u64::from(cap.surface_draft.is_some());
                    return Ok(());
                }
                flush_pending_noise(pass)?;
                let already_compacted = cap.receipt.archive_mode
                    == SourceArchiveMode::ExternalIndexed
                    && cap.receipt.protected_presentation.is_none()
                    && cap.surface_draft.is_none()
                    && cap.receipt.observation_role == ObservationRole::StateProbe;
                pass.pending_noise = Some(PendingNoiseSpan {
                    command_id: cap.command_id,
                    first_seq: cap.first_seq,
                    ingested_at_us: cap.ingested_at_us,
                    first_scope: cap.first_scope,
                    branch,
                    start: range.start,
                    end: range.end,
                    entries: 1,
                    stripped_surfaces: u64::from(cap.surface_draft.is_some()),
                    already_compacted_external_state_probe: already_compacted,
                    first_receipt: cap.receipt,
                    first_receipt_draft: cap.receipt_draft,
                    first_obs: cap.observation,
                    first_obs_draft: cap.observation_draft,
                    first_watermark: cap.watermark,
                    first_watermark_draft: cap.watermark_draft,
                    first_surface_dirty_draft: cap.surface_dirty_draft,
                    first_norm_dirty_draft: cap.norm_dirty_draft,
                });
                return Ok(());
            }

            flush_pending_noise(pass)?;
            return emit_kept_session_capture(batch, cap, pass);
        }
        Some(CaptureCommandKind::LegacyHook(hook)) => {
            flush_pending_noise(pass)?;
            if !refs.observations.contains(&hook.obs_id)
                && !refs.receipts.contains(&hook.receipt_id)
                && !refs.protected_sources.contains(&hook.source_instance_id)
            {
                pass.summary.dropped_legacy_hook_receipts += 1;
                return Ok(());
            }
            return emit_command(pass, batch.to_vec());
        }
        None => {}
    }

    flush_pending_noise(pass)?;

    if let Some(norm) = classify_normalization(&parsed)
        && !norm.has_op_or_effect
        && !norm.occ_ids.iter().any(|id| refs.occurrences.contains(id))
        && norm
            .obs_ids
            .iter()
            .any(|id| !pass.kept_obs_ids.contains(id) || pass.weak_session_obs_ids.contains(id))
    {
        pass.summary.dropped_orphan_normalizations += 1;
        return Ok(());
    }

    if is_job_only_command(&parsed) {
        let mut kept_drafts = Vec::with_capacity(batch.len());
        let mut dropped_any = false;
        for (row, (payload, _, _)) in batch.iter().zip(&parsed) {
            match payload {
                JournalPayload::JobState(job)
                    if job.kind == "physical_normalization"
                        && !refs.protected_jobs.contains(&job.job_id) =>
                {
                    let already_dropped = pass.dropped_job_ids.contains(&job.job_id);
                    let target_orphan_or_weak = already_dropped
                        || SourceObservationId::from_str(&job.target_revision).is_ok_and(
                            |obs_id| {
                                !pass.kept_obs_ids.contains(&obs_id)
                                    || pass.weak_session_obs_ids.contains(&obs_id)
                            },
                        );
                    if target_orphan_or_weak {
                        if pass.dropped_job_ids.insert(job.job_id) {
                            pass.summary.dropped_orphan_normalization_jobs += 1;
                        }
                        dropped_any = true;
                        continue;
                    }
                }
                JournalPayload::JobLease(lease) if pass.dropped_job_ids.contains(&lease.job_id) => {
                    dropped_any = true;
                    continue;
                }
                _ => {}
            }
            kept_drafts.push(draft_from_row(row, payload.clone()));
        }
        if dropped_any {
            if kept_drafts.is_empty() {
                return Ok(());
            }
            let rows = rebuild_command_rows(
                batch[0].command_id,
                batch[0].seq,
                batch[0].ingested_at_us,
                kept_drafts,
            )?;
            return emit_command(pass, rows);
        }
    }

    // Rewrite standalone SourceIngestWatermark re-assertions (e.g. inside SessionImportEventRecorded)
    // so they match our recomputed confirmed_prefix_digest chain.
    let mut needs_watermark_rewrite = false;
    for (payload, _, _) in &parsed {
        if let JournalPayload::SourceIngestWatermark(wm) = payload
            && let Some(current) = pass
                .watermarks
                .get(&(wm.source_instance_id.clone(), wm.source_revision.clone()))
            && current != wm
        {
            needs_watermark_rewrite = true;
            break;
        }
    }
    if needs_watermark_rewrite {
        let mut drafts = Vec::with_capacity(batch.len());
        for (row, (payload, _, _)) in batch.iter().zip(parsed) {
            let payload = match payload {
                JournalPayload::SourceIngestWatermark(wm) => {
                    let updated = pass
                        .watermarks
                        .get(&(wm.source_instance_id.clone(), wm.source_revision.clone()))
                        .cloned()
                        .unwrap_or(wm);
                    JournalPayload::SourceIngestWatermark(updated)
                }
                other => other,
            };
            drafts.push(draft_from_row(row, payload));
        }
        let rows = rebuild_command_rows(
            batch[0].command_id,
            batch[0].seq,
            batch[0].ingested_at_us,
            drafts,
        )?;
        return emit_command(pass, rows);
    }

    emit_command(pass, batch.to_vec())
}

fn emit_kept_session_capture(
    original_batch: &[JournalRow],
    mut cap: SessionCaptureCmd,
    pass: &mut CompactPass,
) -> Result<(), StoreError> {
    let mut changed = false;
    if cap.receipt.archive_mode != SourceArchiveMode::ExternalIndexed {
        cap.receipt.archive_mode = SourceArchiveMode::ExternalIndexed;
        pass.summary.externalized_receipts += 1;
        changed = true;
    }
    if cap.receipt.protected_presentation.take().is_some() {
        changed = true;
    }

    let keep_surface = cap.receipt.observation_role == ObservationRole::Message;
    if !keep_surface && cap.surface_draft.take().is_some() {
        pass.summary.stripped_surfaces += 1;
        changed = true;
    }

    if crate::session_import::is_weak_session_import_observation(&cap.observation, &cap.receipt)
        && cap.norm_dirty_draft.take().is_some()
    {
        changed = true;
    }

    let next_watermark =
        advance_session_watermark(&mut pass.watermarks, &cap.watermark, &cap.receipt)?;
    if next_watermark != cap.watermark {
        cap.watermark = next_watermark;
        changed = true;
    }

    if !changed {
        return emit_command(pass, original_batch.to_vec());
    }

    let mut drafts = Vec::with_capacity(original_batch.len());
    if let Some(revision) = cap.revision_draft {
        drafts.push(revision);
    }
    cap.receipt_draft.payload = JournalPayload::SourceReceiptRecorded(Box::new(cap.receipt));
    drafts.push(cap.receipt_draft);
    drafts.push(cap.observation_draft);
    cap.watermark_draft.payload = JournalPayload::SourceIngestWatermark(cap.watermark);
    drafts.push(cap.watermark_draft);
    if let Some(surface) = cap.surface_draft {
        drafts.push(surface);
    }
    drafts.push(cap.surface_dirty_draft);
    if let Some(norm_dirty) = cap.norm_dirty_draft {
        drafts.push(norm_dirty);
    }

    let rows = rebuild_command_rows(cap.command_id, cap.first_seq, cap.ingested_at_us, drafts)?;
    emit_command(pass, rows)
}

fn flush_pending_noise(pass: &mut CompactPass) -> Result<(), StoreError> {
    let Some(span) = pass.pending_noise.take() else {
        return Ok(());
    };

    let (receipt, obs) = if span.entries == 1 && span.already_compacted_external_state_probe {
        (span.first_receipt, span.first_obs)
    } else {
        let payload_json = format!(
            "{{\"type\":\"indexed_noise_span\",\"skipped_entries\":{},\"start_byte\":{},\"end_byte\":{}}}",
            span.entries, span.start, span.end
        );
        let payload_bytes = payload_json.as_bytes();
        let record_identity =
            SourceRecordIdentity::parse(&format!("bytes:{}-{}", span.start, span.end))
                .map_err(|_| StoreError::StoreCorrupt)?;
        let new_receipt_id = source_receipt_id(
            &span.first_receipt.source_instance_id,
            &span.first_receipt.source_revision,
            &record_identity,
        )
        .map_err(|_| StoreError::StoreCorrupt)?;
        let new_obs_id = source_observation_id(
            &span.first_receipt.source_instance_id,
            &span.first_receipt.source_revision,
            &record_identity,
        )
        .map_err(|_| StoreError::StoreCorrupt)?;
        let cas_ref = CasDigest::for_protected_bytes(payload_bytes).as_hex();
        let fp_bytes = payload_fingerprint(
            span.first_obs.canonicalization_revision,
            payload_bytes,
            None,
        )
        .map_err(|_| StoreError::StoreCorrupt)?;
        let fp_hex = encode_hex(&fp_bytes);
        let len = payload_bytes.len() as u64;

        let mut receipt = span.first_receipt;
        if receipt.archive_mode != SourceArchiveMode::ExternalIndexed {
            pass.summary.externalized_receipts += 1;
        }
        receipt.source_receipt_id = new_receipt_id;
        receipt.source_observation_id = new_obs_id;
        receipt.source_record_identity = record_identity.clone();
        receipt.source_sequence = span.end;
        receipt.source_byte_range = Some(EvidenceByteRange {
            start: span.start,
            end: span.end,
        });
        receipt.spool_byte_range = EvidenceByteRange { start: 0, end: len };
        receipt.observation_role = ObservationRole::StateProbe;
        receipt.unsupported_record_classification = None;
        receipt.capture_completeness = CaptureCompleteness::Complete;
        receipt.archive_mode = SourceArchiveMode::ExternalIndexed;
        receipt.cas_ref = cas_ref;
        receipt.protected_length = len;
        receipt.protected_presentation = None;
        receipt.original_length = len;
        receipt.protected_secret_digest = None;
        receipt.redaction_spans.clear();

        let mut obs = span.first_obs;
        obs.source_observation_id = new_obs_id;
        obs.source_receipt_ref = new_receipt_id;
        obs.source_record_identity = record_identity;
        obs.observation_role = ObservationRole::StateProbe;
        obs.correlation.pairing_role = ObservationRole::StateProbe;
        obs.payload_fingerprint = fp_hex;
        obs.capture_completeness = CaptureCompleteness::Complete;

        pass.summary.coalesced_noise_receipts += span.entries.saturating_sub(1);
        pass.summary.stripped_surfaces += span.stripped_surfaces;
        (receipt, obs)
    };

    let next_watermark =
        advance_session_watermark(&mut pass.watermarks, &span.first_watermark, &receipt)?;

    let mut receipt_draft = span.first_receipt_draft;
    let mut obs_draft = span.first_obs_draft;
    let mut wm_draft = span.first_watermark_draft;
    let mut surf_dirty_draft = span.first_surface_dirty_draft;
    let keep_norm_dirty =
        !crate::session_import::is_weak_session_import_observation(&obs, &receipt);
    let mut norm_dirty_draft = keep_norm_dirty
        .then_some(span.first_norm_dirty_draft)
        .flatten();

    let target_id = obs.source_observation_id.to_string();
    let seq_wm = receipt.source_sequence;

    receipt_draft.payload = JournalPayload::SourceReceiptRecorded(Box::new(receipt));
    obs_draft.payload = JournalPayload::SourceObservationRecorded(Box::new(obs));
    wm_draft.payload = JournalPayload::SourceIngestWatermark(next_watermark);
    if let JournalPayload::DirtyTarget(ref mut dirty) = surf_dirty_draft.payload {
        dirty.target_id = target_id.clone();
        dirty.source_watermark = seq_wm;
    }
    if let Some(ref mut norm_draft) = norm_dirty_draft
        && let JournalPayload::DirtyTarget(ref mut dirty) = norm_draft.payload
    {
        dirty.target_id = target_id;
        dirty.source_watermark = seq_wm;
    }

    let mut drafts = vec![receipt_draft, obs_draft, wm_draft, surf_dirty_draft];
    if let Some(norm_draft) = norm_dirty_draft {
        drafts.push(norm_draft);
    }

    let rows = rebuild_command_rows(span.command_id, span.first_seq, span.ingested_at_us, drafts)?;
    emit_command(pass, rows)
}

fn advance_session_watermark(
    watermarks: &mut BTreeMap<(SourceInstanceId, SourceRevision), SourceIngestWatermark>,
    template: &SourceIngestWatermark,
    receipt: &SourceReceipt,
) -> Result<SourceIngestWatermark, StoreError> {
    let range = receipt
        .source_byte_range
        .as_ref()
        .ok_or(StoreError::StoreCorrupt)?;
    let key = (
        template.source_instance_id.clone(),
        template.source_revision.clone(),
    );
    let prev = watermarks.get(&key);
    let mut next = template.clone();

    match (&mut next.earlier_prefix, prev) {
        (None, None) => {
            next.source_sequence = range.end;
            next.confirmed_prefix_digest = Some(session_import_prefix_digest(
                &next,
                range,
                None,
                &receipt.cas_ref,
            )?);
        }
        (None, Some(current)) => {
            next.source_sequence = range.end;
            next.confirmed_prefix_digest = Some(session_import_prefix_digest(
                &next,
                range,
                current.confirmed_prefix_digest.clone(),
                &receipt.cas_ref,
            )?);
        }
        (Some(prefix), None) => {
            if range.start == prefix.fence_byte {
                next.source_sequence = range.end;
                prefix.through_byte = 0;
                prefix.digest = None;
                next.confirmed_prefix_digest = Some(session_import_prefix_digest(
                    &next,
                    range,
                    None,
                    &receipt.cas_ref,
                )?);
            } else if range.start == 0 && range.end <= prefix.fence_byte {
                next.source_sequence = prefix.fence_byte;
                next.confirmed_prefix_digest = None;
                prefix.through_byte = range.end;
                let digest = session_import_prefix_digest(&next, range, None, &receipt.cas_ref)?;
                next.earlier_prefix
                    .as_mut()
                    .ok_or(StoreError::StoreCorrupt)?
                    .digest = Some(digest);
            } else {
                return Err(StoreError::StoreCorrupt);
            }
        }
        (Some(next_prefix), Some(current)) => {
            let prev_prefix = current
                .earlier_prefix
                .as_ref()
                .ok_or(StoreError::StoreCorrupt)?;
            if range.start >= prev_prefix.fence_byte {
                next.source_sequence = range.end;
                next_prefix.through_byte = prev_prefix.through_byte;
                next_prefix.digest = prev_prefix.digest.clone();
                next.confirmed_prefix_digest = Some(session_import_prefix_digest(
                    &next,
                    range,
                    current.confirmed_prefix_digest.clone(),
                    &receipt.cas_ref,
                )?);
            } else if range.end <= prev_prefix.fence_byte {
                next.source_sequence = current.source_sequence;
                next.confirmed_prefix_digest = current.confirmed_prefix_digest.clone();
                next_prefix.through_byte = range.end;
                let digest = session_import_prefix_digest(
                    &next,
                    range,
                    prev_prefix.digest.clone(),
                    &receipt.cas_ref,
                )?;
                next.earlier_prefix
                    .as_mut()
                    .ok_or(StoreError::StoreCorrupt)?
                    .digest = Some(digest);
            } else {
                return Err(StoreError::StoreCorrupt);
            }
        }
    }

    watermarks.insert(key, next.clone());
    Ok(next)
}

fn draft_from_row(row: &JournalRow, payload: JournalPayload) -> JournalEventDraft {
    JournalEventDraft {
        occurred_at_us: row.occurred_at_us,
        source_kind: row.source_kind,
        scope: row.scope.clone(),
        causation_id: row.causation_id.clone(),
        correlation_id: row.correlation_id.clone(),
        effective_config_hash: row.effective_config_hash,
        algorithm_revision: row.algorithm_revision.clone(),
        payload,
    }
}

fn rebuild_command_rows(
    command_id: CommandId,
    first_seq: u64,
    ingested_at_us: i64,
    drafts: Vec<JournalEventDraft>,
) -> Result<Vec<JournalRow>, StoreError> {
    let command = JournalCommand::new(command_id, drafts)?;
    let prepared = prepare_command(&command)?;
    rows_for_append(&prepared, first_seq, ingested_at_us)
}

fn emit_command(pass: &mut CompactPass, rows: Vec<JournalRow>) -> Result<(), StoreError> {
    let parsed = validate_and_parse_command(&rows)?;
    for row in &rows {
        if pass.frontier != 0 && row.seq <= pass.frontier {
            return Err(StoreError::StoreCorrupt);
        }
        pass.frontier = row.seq;
        pass.projection_digest = fold_projection_digest(
            pass.projection_digest,
            row.seq,
            &row.command_hash,
            &row.content_hash,
        )?;
        pass.last_event_hash = event_tip_hash(row.seq, &row.command_hash, &row.content_hash)?;
    }

    let mut cmd_receipt: Option<&SourceReceipt> = None;
    let mut cmd_obs: Option<&SourceObservation> = None;
    for (payload, _, _) in &parsed {
        match payload {
            JournalPayload::SourceObservationRecorded(obs) => {
                pass.kept_obs_ids.insert(obs.source_observation_id);
                cmd_obs = Some(obs.as_ref());
            }
            JournalPayload::SourceReceiptRecorded(receipt) => {
                if receipt.archive_mode != SourceArchiveMode::ExternalIndexed {
                    pass.retained_cas_refs.insert(receipt.cas_ref.clone());
                }
                cmd_receipt = Some(receipt.as_ref());
            }
            JournalPayload::WorkArtifactRecorded(value) => {
                if let Some(id) = value.revision.content_blob_ref {
                    pass.retained_cas_refs
                        .insert(crate::projections::cas_ref_string(id));
                }
            }
            JournalPayload::ResultEvidenceRecorded(value) => {
                pass.retained_cas_refs.extend(
                    value
                        .raw_cas_refs
                        .iter()
                        .copied()
                        .map(crate::projections::cas_ref_string),
                );
            }
            JournalPayload::RecoveryBundleRecorded(value) => {
                crate::projections::extend_recovery_bundle_cas_refs(
                    &mut pass.retained_cas_refs,
                    value,
                );
            }
            JournalPayload::RecoveryApplicationRecorded(value) => {
                pass.retained_cas_refs.extend(
                    value
                        .selected_cas_refs
                        .iter()
                        .copied()
                        .map(crate::projections::cas_ref_string),
                );
            }
            _ => {}
        }
    }
    if let (Some(obs), Some(receipt)) = (cmd_obs, cmd_receipt)
        && crate::session_import::is_weak_session_import_observation(obs, receipt)
    {
        pass.weak_session_obs_ids.insert(obs.source_observation_id);
    }

    let state = std::mem::take(&mut pass.state);
    pass.state = state.apply_streaming_replay_command(&rows, parsed)?;
    pass.compacted_rows.extend(rows);
    Ok(())
}

fn gc_unreferenced_cas_blobs(
    data_dir: &Path,
    guard: &evertrace_capture::MaintenanceGuard,
    retained: &mut BTreeSet<String>,
) -> Result<(u64, u64), StoreError> {
    let blobs_dir = data_dir.join("cas").join("blobs");
    let mut existing = Vec::<(CasDigest, String, u64)>::new();
    let mut existing_hex = BTreeSet::<String>::new();

    match fs::read_dir(&blobs_dir) {
        Ok(shards) => {
            for shard_entry in shards {
                let shard_entry = shard_entry.map_err(|_| StoreError::Io)?;
                let shard_path = shard_entry.path();
                let shard_meta = fs::symlink_metadata(&shard_path).map_err(|_| StoreError::Io)?;
                if shard_meta.file_type().is_symlink() || !shard_meta.is_dir() {
                    continue;
                }
                let Some(prefix) = shard_entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if prefix.len() != 2 {
                    continue;
                }
                for blob_entry in fs::read_dir(&shard_path).map_err(|_| StoreError::Io)? {
                    let blob_entry = blob_entry.map_err(|_| StoreError::Io)?;
                    let blob_path = blob_entry.path();
                    let blob_meta = fs::symlink_metadata(&blob_path).map_err(|_| StoreError::Io)?;
                    if blob_meta.file_type().is_symlink() || !blob_meta.is_file() {
                        continue;
                    }
                    let Some(suffix) = blob_entry.file_name().to_str().map(str::to_owned) else {
                        continue;
                    };
                    let hex = format!("{prefix}{suffix}");
                    let Ok(digest) = CasStore::parse_digest(&hex) else {
                        continue;
                    };
                    existing_hex.insert(hex.clone());
                    existing.push((digest, hex, blob_meta.len()));
                }
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(_) => return Err(StoreError::Io),
    }

    if existing.is_empty() {
        return Ok((0, 0));
    }

    extend_managed_backup_cas_refs(data_dir, &existing_hex, retained)?;
    extend_spool_cas_refs(data_dir, &existing_hex, retained)?;

    let to_delete = existing
        .into_iter()
        .filter(|(_, hex, _)| !retained.contains(hex))
        .collect::<Vec<_>>();

    let mut deleted_blobs = 0_u64;
    let mut deleted_bytes = 0_u64;
    for chunk in to_delete.chunks(CAS_GC_DELETE_BATCH) {
        let digests = chunk
            .iter()
            .map(|(digest, _, _)| *digest)
            .collect::<Vec<_>>();
        let outcomes =
            CasStore::delete_guarded_batch(guard, &digests).map_err(|_| StoreError::Io)?;
        for ((_, _, bytes), outcome) in chunk.iter().zip(outcomes) {
            if outcome == CasDeleteOutcome::Deleted {
                deleted_blobs += 1;
                deleted_bytes = deleted_bytes.saturating_add(*bytes);
            }
        }
    }
    Ok((deleted_blobs, deleted_bytes))
}

fn extend_managed_backup_cas_refs(
    data_dir: &Path,
    candidates: &BTreeSet<String>,
    retained: &mut BTreeSet<String>,
) -> Result<(), StoreError> {
    let backups = data_dir.join("backups");
    match fs::symlink_metadata(&backups) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(StoreError::Io),
    }
    let root = evertrace_capture::confined_read::ConfinedRoot::open_owned_private(&backups)
        .map_err(|_| StoreError::StoreCorrupt)?;
    let entries = root
        .list_directory(
            None,
            64,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
        )
        .map_err(|_| StoreError::StoreCorrupt)?;
    for entry in entries {
        let id = entry
            .name
            .strip_prefix("backup-")
            .ok_or(StoreError::StoreCorrupt)?
            .parse()
            .map_err(|_| StoreError::StoreCorrupt)?;
        let verification = crate::backup::prepare_backup_verification(data_dir, id)
            .map_err(|_| StoreError::StoreCorrupt)?;
        retained.extend(verification.cas_refs_intersect(candidates));
    }
    root.revalidate_stable()
        .map_err(|_| StoreError::StoreCorrupt)?;
    Ok(())
}

fn extend_spool_cas_refs(
    data_dir: &Path,
    candidates: &BTreeSet<String>,
    retained: &mut BTreeSet<String>,
) -> Result<(), StoreError> {
    let spool_dir = data_dir.join("spool");
    match fs::symlink_metadata(&spool_dir) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(StoreError::Io),
    }
    let limits = SpoolLimits {
        high_watermark_bytes: 2 * 1024 * 1024 * 1024,
        low_watermark_bytes: 1024 * 1024,
        max_main_files: 10_000,
        emergency_slots: 64,
    };
    let spool =
        DurableSpool::open_read_only(spool_dir, limits).map_err(|_| StoreError::StoreCorrupt)?;
    retained.extend(
        spool
            .gc_cas_refs_intersect(
                candidates,
                limits.max_main_files as usize,
                limits.high_watermark_bytes,
            )
            .map_err(|_| StoreError::StoreCorrupt)?,
    );
    Ok(())
}

fn sqlite_disk_bytes(db_path: &Path) -> u64 {
    let base = db_path.as_os_str();
    let mut wal = base.to_os_string();
    wal.push("-wal");
    let mut shm = base.to_os_string();
    shm.push("-shm");
    [db_path.to_path_buf(), wal.into(), shm.into()]
        .into_iter()
        .filter_map(|path| fs::symlink_metadata(path).ok().map(|meta| meta.len()))
        .sum()
}

fn encode_hex(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use evertrace_capture::{DeviceKeyStore, protect};
    use evertrace_domain::{
        evidence::{
            ContentTrust, EvidenceSourceKind, EvidenceSurface, HostCorrelationEvidence,
            InstructionAuthority, ProtectedPresentation, SourceRole, evidence_span_hash,
        },
        ids::CommandId,
    };
    use std::os::unix::fs::PermissionsExt;

    use crate::{
        DirtyTarget, JournalWriter, StoreOpenOptions,
        command::{JournalEventDraft, SourceKind},
    };

    fn make_session_capture_cmd(
        cas: &CasStore,
        key: &evertrace_capture::DeviceKey,
        source_instance: &str,
        revision: &str,
        start: u64,
        end: u64,
        role: ObservationRole,
        raw_text: &str,
        prev_digest: Option<String>,
        with_surface: bool,
    ) -> (JournalCommand, String, SourceObservationId, String) {
        let protected = protect(raw_text.as_bytes(), key).unwrap();
        let digest = cas.put(&protected).unwrap();
        let cas_ref = digest.as_hex();
        let source_instance_id = SourceInstanceId::parse(source_instance).unwrap();
        let source_revision = SourceRevision::parse(revision).unwrap();
        let record_identity = SourceRecordIdentity::parse(&format!("bytes:{start}-{end}")).unwrap();
        let receipt_id =
            source_receipt_id(&source_instance_id, &source_revision, &record_identity).unwrap();
        let obs_id =
            source_observation_id(&source_instance_id, &source_revision, &record_identity).unwrap();
        let fp = encode_hex(&payload_fingerprint(1, protected.protected_bytes(), None).unwrap());
        let len = protected.protected_bytes().len() as u64;
        let range = EvidenceByteRange { start, end };

        let receipt = SourceReceipt {
            source_receipt_id: receipt_id,
            source_observation_id: obs_id,
            source_instance_id: source_instance_id.clone(),
            source_kind: EvidenceSourceKind::PiSessionJsonl,
            identity_domain: "pi-session-jsonl-v1".into(),
            source_ref: "session:pi-compact-test".into(),
            source_session_ref: "pi-compact-test".into(),
            source_revision: source_revision.clone(),
            source_record_identity: record_identity.clone(),
            identity_strength: IdentityStrength::StableSourceSequence,
            source_sequence: end,
            source_sequence_origin: Some(0),
            task_id: None,
            repository_instance_id: None,
            worktree_instance_id: None,
            source_byte_range: Some(range.clone()),
            spool_byte_range: EvidenceByteRange { start: 0, end: len },
            source_revision_mode: SourceRevisionMode::Append,
            previous_source_revision: None,
            close_watermark: None,
            observation_role: role,
            unsupported_record_classification: None,
            capture_completeness: CaptureCompleteness::Complete,
            archive_mode: SourceArchiveMode::Exact,
            cas_ref: cas_ref.clone(),
            protected_length: len,
            protected_presentation: Some(ProtectedPresentation::Inline {
                text: raw_text.into(),
            }),
            original_length: raw_text.len() as u64,
            protected_secret_digest: None,
            redaction_spans: Vec::new(),
            adapter_revision: 1,
            adapter_manifest_ref: "pi-session-import-v1".into(),
            eligible_event_manifest_ref: "pi-session-import-events-v1".into(),
            parser_revision: 1,
            canonicalization_revision: 1,
            detector_revision: 1,
            redaction_revision: 1,
            protection_key_generation: 1,
            event_time_us: 1_700_000_000_000_000,
            recorded_at_us: 1_700_000_000_000_000,
            event_time_provenance: None,
            lifecycle: None,
        };
        let obs = SourceObservation {
            source_observation_id: obs_id,
            source_instance_id: source_instance_id.clone(),
            source_revision: source_revision.clone(),
            source_record_identity: record_identity,
            observation_role: role,
            identity_strength: IdentityStrength::StableSourceSequence,
            payload_fingerprint: fp,
            source_receipt_ref: receipt_id,
            source_role: SourceRole::Imported,
            content_trust: ContentTrust::ImportedClaim,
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
                pairing_role: role,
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
        };
        let mut watermark = SourceIngestWatermark {
            source_instance_id,
            source_revision,
            source_sequence: end,
            confirmed_prefix_digest: None,
            earlier_prefix: None,
        };
        let next_digest =
            session_import_prefix_digest(&watermark, &range, prev_digest, &cas_ref).unwrap();
        watermark.confirmed_prefix_digest = Some(next_digest.clone());

        let scope = EventScope {
            session_id: Some("pi-compact-test".into()),
            ..EventScope::default()
        };
        let draft = |payload: JournalPayload| JournalEventDraft {
            occurred_at_us: 1_700_000_000_000_000,
            source_kind: SourceKind::Import,
            scope: scope.clone(),
            causation_id: None,
            correlation_id: None,
            effective_config_hash: [1; 32],
            algorithm_revision: "capture-ingest-v1".into(),
            payload,
        };
        let mut drafts = vec![
            draft(JournalPayload::SourceReceiptRecorded(Box::new(receipt))),
            draft(JournalPayload::SourceObservationRecorded(Box::new(obs))),
            draft(JournalPayload::SourceIngestWatermark(watermark)),
        ];
        if with_surface {
            let span_hash = encode_hex(&evidence_span_hash(obs_id, 1, raw_text).unwrap());
            let surface = EvidenceSurface {
                source_observation_revision_ref: obs_id,
                source_role: SourceRole::Imported,
                content_trust: ContentTrust::ImportedClaim,
                instruction_authority: InstructionAuthority::None,
                task_id: None,
                repository_instance_id: None,
                worktree_instance_id: None,
                event_time_us: 1_700_000_000_000_000,
                recorded_at_us: 1_700_000_000_000_000,
                source_sequence: end,
                capture_completeness: CaptureCompleteness::Complete,
                canonicalization_version: 1,
                span_hash,
                projection_generation: 1,
                protected_text: raw_text.into(),
            };
            drafts.push(draft(JournalPayload::EvidenceSurfaceRecorded(Box::new(
                surface,
            ))));
        }
        drafts.push(draft(JournalPayload::DirtyTarget(DirtyTarget {
            target_kind: DirtyTargetKind::EvidenceSurface,
            target_id: obs_id.to_string(),
            algorithm_revision: "evidence-surface-v1".into(),
            source_watermark: end,
        })));
        drafts.push(draft(JournalPayload::DirtyTarget(DirtyTarget {
            target_kind: DirtyTargetKind::PhysicalNormalization,
            target_id: obs_id.to_string(),
            algorithm_revision: "physical-norm-v1".into(),
            source_watermark: end,
        })));
        (
            JournalCommand::new(CommandId::new_v7(), drafts).unwrap(),
            next_digest,
            obs_id,
            cas_ref,
        )
    }

    #[tokio::test]
    async fn compact_shrinks_legacy_session_store_and_passes_verify_journal() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        fs::create_dir_all(&data_dir).unwrap();
        fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let keys = DeviceKeyStore::new(data_dir.join("keys"));
        let key = keys.load_or_create().unwrap();
        let cas = CasStore::open(data_dir.join("cas")).unwrap();
        let source = "session-pi:pi-compact-test";
        let rev = "rev-1";

        let mut writer = JournalWriter::open(&data_dir).await.unwrap();

        // 1) Three contiguous noise entries (StateProbe + Intent + Result) -> should coalesce into 1 span.
        let (c1, d1, _obs1, cas1) = make_session_capture_cmd(
            &cas,
            &key,
            source,
            rev,
            0,
            100,
            ObservationRole::StateProbe,
            r#"{"type":"session","id":"s1"}"#,
            None,
            false,
        );
        writer.commit(&c1, 100).await.unwrap();
        let (c2, d2, _obs2, cas2) = make_session_capture_cmd(
            &cas,
            &key,
            source,
            rev,
            100,
            250,
            ObservationRole::Intent,
            r#"{"type":"tool_call","name":"bash","cmd":"ls"}"#,
            Some(d1),
            true,
        );
        writer.commit(&c2, 200).await.unwrap();
        let (c3, d3, _obs3, cas3) = make_session_capture_cmd(
            &cas,
            &key,
            source,
            rev,
            250,
            500,
            ObservationRole::Result,
            &format!(
                "{{\"type\":\"tool_result\",\"out\":\"{}\"}}",
                "x".repeat(4096)
            ),
            Some(d2),
            true,
        );
        writer.commit(&c3, 300).await.unwrap();

        // 2) Core user message -> must keep obs_id and EvidenceSurface, converted to ExternalIndexed.
        let (c4, d4, msg_obs, cas4) = make_session_capture_cmd(
            &cas,
            &key,
            source,
            rev,
            500,
            620,
            ObservationRole::Message,
            r#"{"type":"message","role":"user","text":"Preserve this key architectural decision"}"#,
            Some(d3),
            true,
        );
        writer.commit(&c4, 400).await.unwrap();

        // 3) Trailing noise pair after message -> coalesces into a second span.
        let (c5, d5, _obs5, cas5) = make_session_capture_cmd(
            &cas,
            &key,
            source,
            rev,
            620,
            700,
            ObservationRole::StateProbe,
            r#"{"type":"usage","tokens":42}"#,
            Some(d4),
            false,
        );
        writer.commit(&c5, 500).await.unwrap();
        let (c6, _d6, _obs6, cas6) = make_session_capture_cmd(
            &cas,
            &key,
            source,
            rev,
            700,
            820,
            ObservationRole::Result,
            r#"{"type":"tool_result","out":"ok"}"#,
            Some(d5),
            true,
        );
        writer.commit(&c6, 600).await.unwrap();

        // 4) Unreferenced legacy PiHook capture -> must be pruned and its CAS blob reclaimed.
        let make_hook_capture = |instance: &str, body: &[u8]| {
            let protected = protect(body, &key).unwrap();
            let digest = cas.put(&protected).unwrap();
            let cas_ref = digest.as_hex();
            let source = SourceInstanceId::parse(instance).unwrap();
            let rev = SourceRevision::parse("hook-rev-1").unwrap();
            let rec_id = SourceRecordIdentity::parse("seq:1").unwrap();
            let receipt_id = source_receipt_id(&source, &rev, &rec_id).unwrap();
            let obs_id = source_observation_id(&source, &rev, &rec_id).unwrap();
            let len = protected.protected_bytes().len() as u64;
            let fp =
                encode_hex(&payload_fingerprint(1, protected.protected_bytes(), None).unwrap());
            let receipt = SourceReceipt {
                source_receipt_id: receipt_id,
                source_observation_id: obs_id,
                source_instance_id: source.clone(),
                source_kind: EvidenceSourceKind::PiHook,
                identity_domain: "pi-hook-v1".into(),
                source_ref: format!("session:{instance}"),
                source_session_ref: instance.into(),
                source_revision: rev.clone(),
                source_record_identity: rec_id.clone(),
                identity_strength: IdentityStrength::StableSourceSequence,
                source_sequence: 1,
                source_sequence_origin: Some(0),
                task_id: None,
                repository_instance_id: None,
                worktree_instance_id: None,
                source_byte_range: None,
                spool_byte_range: EvidenceByteRange { start: 0, end: len },
                source_revision_mode: SourceRevisionMode::Append,
                previous_source_revision: None,
                close_watermark: None,
                observation_role: ObservationRole::StateProbe,
                unsupported_record_classification: None,
                capture_completeness: CaptureCompleteness::Complete,
                archive_mode: SourceArchiveMode::Exact,
                cas_ref,
                protected_length: len,
                protected_presentation: None,
                original_length: len,
                protected_secret_digest: None,
                redaction_spans: Vec::new(),
                adapter_revision: 1,
                adapter_manifest_ref: "pi-hook-v1".into(),
                eligible_event_manifest_ref: "pi-hook-events-v1".into(),
                parser_revision: 1,
                canonicalization_revision: 1,
                detector_revision: 1,
                redaction_revision: 1,
                protection_key_generation: 1,
                event_time_us: 1_700_000_000_000_000,
                recorded_at_us: 1_700_000_000_000_000,
                event_time_provenance: None,
                lifecycle: None,
            };
            let obs = SourceObservation {
                source_observation_id: obs_id,
                source_instance_id: source.clone(),
                source_revision: rev.clone(),
                source_record_identity: rec_id,
                observation_role: ObservationRole::StateProbe,
                identity_strength: IdentityStrength::StableSourceSequence,
                payload_fingerprint: fp,
                source_receipt_ref: receipt_id,
                source_role: SourceRole::Host,
                content_trust: ContentTrust::Observed,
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
                    pairing_role: ObservationRole::StateProbe,
                    field_provenance: Vec::new(),
                    adapter_manifest_ref: "pi-hook-v1".into(),
                    adapter_revision: 1,
                    strong_gate_receipt_ref: None,
                    admission: CorrelationAdmission::Unavailable,
                    partial_correlation_ref: None,
                    possible_duplicate_group_id: None,
                },
                scope_effect_claims: Vec::new(),
                source_local_evidence: None,
            };
            let wm = SourceIngestWatermark {
                source_instance_id: source,
                source_revision: rev,
                source_sequence: 1,
                confirmed_prefix_digest: None,
                earlier_prefix: None,
            };
            let draft = |payload| JournalEventDraft {
                occurred_at_us: 1_700_000_000_000_000,
                source_kind: SourceKind::Hook,
                scope: EventScope::default(),
                causation_id: None,
                correlation_id: None,
                effective_config_hash: [1; 32],
                algorithm_revision: "capture-ingest-v1".into(),
                payload,
            };
            let cmd = JournalCommand::new(
                CommandId::new_v7(),
                vec![
                    draft(JournalPayload::SourceReceiptRecorded(Box::new(receipt))),
                    draft(JournalPayload::SourceObservationRecorded(Box::new(obs))),
                    draft(JournalPayload::SourceIngestWatermark(wm)),
                    draft(JournalPayload::DirtyTarget(DirtyTarget {
                        target_kind: DirtyTargetKind::EvidenceSurface,
                        target_id: obs_id.to_string(),
                        algorithm_revision: "evidence-surface-v1".into(),
                        source_watermark: 1,
                    })),
                    draft(JournalPayload::DirtyTarget(DirtyTarget {
                        target_kind: DirtyTargetKind::PhysicalNormalization,
                        target_id: obs_id.to_string(),
                        algorithm_revision: "physical-norm-v1".into(),
                        source_watermark: 1,
                    })),
                ],
            )
            .unwrap();
            (cmd, obs_id, digest)
        };

        let (unreferenced_hook_cmd, unreferenced_hook_obs, unreferenced_hook_digest) =
            make_hook_capture("pi-hook:unreferenced-1", b"{\"hook\":\"drop_me\"}");
        writer.commit(&unreferenced_hook_cmd, 700).await.unwrap();

        // 5) Referenced legacy PiHook capture (cited by an Atom) -> must survive with its CAS blob.
        let (referenced_hook_cmd, referenced_hook_obs, referenced_hook_digest) =
            make_hook_capture("pi-hook:referenced-1", b"{\"hook\":\"keep_me\"}");
        writer.commit(&referenced_hook_cmd, 750).await.unwrap();
        let pin_atom = evertrace_domain::semantic::Atom {
            atom_id: evertrace_domain::ids::AtomId::new_v7(),
            revision_id: evertrace_domain::revision::RevisionId::new_v7(),
            parent_revision_id: None,
            kind: evertrace_domain::semantic::AtomKind::Claim,
            epistemic_status: evertrace_domain::semantic::EpistemicStatus::Unverified,
            lifecycle_status: evertrace_domain::semantic::AtomLifecycleStatus::Active,
            authority: evertrace_domain::semantic::AtomAuthority::AgentInferred,
            value: evertrace_domain::semantic::AtomValue {
                text: "Pin referenced legacy hook".into(),
                subject: "hook".into(),
                predicate: "pinned".into(),
                object: None,
                qualifiers: Vec::new(),
                critical_revision_refs: Vec::new(),
            },
            scope: evertrace_domain::semantic::AtomScope::Global,
            condition_ir_version: 1,
            applicability_expr: evertrace_domain::semantic::ApplicabilityExpr::Constraint(
                evertrace_domain::semantic::ConstraintExpr::Exists {
                    field: evertrace_domain::semantic::ConstraintField::Phase,
                },
            ),
            future_cue_lifecycle_exprs: None,
            validity_interval: evertrace_domain::semantic::ValidityInterval {
                valid_from_us: 1,
                valid_until_us: None,
            },
            provenance: vec![evertrace_domain::semantic::AtomProvenance::AgentClaimed],
            user_authorization_provenance: None,
            policy_authority_provenance: None,
            source_observation_refs: vec![referenced_hook_obs],
            evidence_refs: vec![referenced_hook_obs.to_string()],
            supersedes_revision_refs: Vec::new(),
            supports_revision_refs: Vec::new(),
            contradicts_revision_refs: Vec::new(),
            accepted_proposal_id: None,
            accepted_proposal_revision_id: None,
            created_at_us: 800,
        };
        let pin_cmd = JournalCommand::new(
            CommandId::new_v7(),
            vec![JournalEventDraft::runtime(
                800,
                [1; 32],
                "test-pin-v1",
                JournalPayload::AtomRecorded(Box::new(pin_atom)),
            )],
        )
        .unwrap();
        writer.commit(&pin_cmd, 800).await.unwrap();

        // 6) Orphan/weak physical_normalization jobs (standalone + leased, and co-batched with
        //    an unrelated objects_projection job that must be preserved).
        let job_budget = crate::JobBudget {
            max_items: 1,
            max_bytes: None,
            max_wall_time_ms: 5_000,
            max_input_tokens: None,
            max_output_tokens: None,
            max_calls: None,
        };
        let dropped_hook_job_id = JobId::new_v7();
        let dropped_hook_job = crate::DurableJob {
            job_id: dropped_hook_job_id,
            idempotency_key: format!("physical_normalization:{unreferenced_hook_obs}"),
            target_revision: unreferenced_hook_obs.to_string(),
            target_watermark: 1,
            target_generation: 1,
            kind: "physical_normalization".into(),
            algorithm_revision: "capture-reconcile-v1".into(),
            model_id: None,
            priority: 1,
            state: crate::JobStatus::Queued,
            attempt: 1,
            backoff_until_us: None,
            config_hash: [1; 32],
            budget: job_budget.clone(),
            terminal: None,
            lease_until_us: None,
        };
        let weak_msg_job = crate::DurableJob {
            job_id: JobId::new_v7(),
            idempotency_key: format!("physical_normalization:{msg_obs}"),
            target_revision: msg_obs.to_string(),
            target_watermark: 620,
            target_generation: 620,
            kind: "physical_normalization".into(),
            algorithm_revision: "capture-reconcile-v1".into(),
            model_id: None,
            priority: 1,
            state: crate::JobStatus::Queued,
            attempt: 1,
            backoff_until_us: None,
            config_hash: [1; 32],
            budget: job_budget.clone(),
            terminal: None,
            lease_until_us: None,
        };
        let kept_proj_job_id = JobId::new_v7();
        let kept_proj_job = crate::DurableJob {
            job_id: kept_proj_job_id,
            idempotency_key: "objects_projection:1".into(),
            target_revision: "1".into(),
            target_watermark: 1,
            target_generation: 1,
            kind: "objects_projection".into(),
            algorithm_revision: "objects-projection-v1".into(),
            model_id: None,
            priority: 1,
            state: crate::JobStatus::Queued,
            attempt: 1,
            backoff_until_us: None,
            config_hash: [1; 32],
            budget: job_budget,
            terminal: None,
            lease_until_us: None,
        };
        let queue_hook_job_cmd = JournalCommand::new(
            CommandId::new_v7(),
            vec![JournalEventDraft::runtime(
                850,
                [1; 32],
                "capture-reconcile-v1",
                JournalPayload::JobState(dropped_hook_job),
            )],
        )
        .unwrap();
        writer.commit(&queue_hook_job_cmd, 850).await.unwrap();
        let lease_hook_job_cmd = JournalCommand::new(
            CommandId::new_v7(),
            vec![JournalEventDraft::runtime(
                860,
                [1; 32],
                "capture-reconcile-v1",
                JournalPayload::JobLease(crate::JobLease {
                    job_id: dropped_hook_job_id,
                    attempt: 2,
                    target_generation: 1,
                    lease_until_us: 900,
                }),
            )],
        )
        .unwrap();
        writer.commit(&lease_hook_job_cmd, 860).await.unwrap();
        let mixed_batch_cmd = JournalCommand::new(
            CommandId::new_v7(),
            vec![
                JournalEventDraft::runtime(
                    870,
                    [1; 32],
                    "capture-reconcile-v1",
                    JournalPayload::JobState(weak_msg_job),
                ),
                JournalEventDraft::runtime(
                    870,
                    [1; 32],
                    "objects-projection-v1",
                    JournalPayload::JobState(kept_proj_job),
                ),
            ],
        )
        .unwrap();
        writer.commit(&mixed_batch_cmd, 870).await.unwrap();
        drop(writer);

        // Run compaction!
        let summary = compact_externalized_sessions(&data_dir).await.unwrap();
        assert_eq!(summary.coalesced_noise_receipts, 3); // (3-1) + (2-1)
        assert_eq!(summary.stripped_surfaces, 3); // c2, c3, c6
        assert_eq!(summary.dropped_legacy_hook_receipts, 1); // unreferenced PiHook dropped
        assert_eq!(summary.dropped_orphan_normalization_jobs, 2); // dropped hook + weak msg jobs
        assert_eq!(summary.deleted_cas_blobs, 7); // 6 session blobs + 1 unreferenced hook blob
        assert!(summary.after_events < summary.before_events);

        // Session blobs + unreferenced hook blob are deleted; referenced hook blob survives.
        for deleted in [cas1, cas2, cas3, cas4, cas5, cas6] {
            assert!(
                !cas.blob_path(&CasStore::parse_digest(&deleted).unwrap())
                    .exists()
            );
        }
        assert!(!cas.blob_path(&unreferenced_hook_digest).exists());
        assert!(cas.blob_path(&referenced_hook_digest).exists());

        // Reopen with strict --verify-journal and verify preserved objects & stripped jobs/dirty.
        let verified = JournalWriter::open_with_options(
            &data_dir,
            StoreOpenOptions {
                verify_journal: true,
            },
        )
        .await
        .unwrap();
        let search_rows = verified.search_rows().await.unwrap();
        assert_eq!(search_rows.len(), 2); // 1 preserved Message surface + 1 pinning Atom
        assert!(search_rows.iter().any(|row| {
            row.text
                .contains("Preserve this key architectural decision")
        }));
        let obj_rows = verified.object_rows().await.unwrap();
        let expected_surface_row_id = format!("projection:evidence_surface:{msg_obs}");
        assert!(
            obj_rows
                .iter()
                .any(|row| row.row_id == expected_surface_row_id)
        );
        let msg_norm_dirty_row_id = format!(
            "runtime:dirty:{}",
            DirtyTarget {
                target_kind: DirtyTargetKind::PhysicalNormalization,
                target_id: msg_obs.to_string(),
                algorithm_revision: "physical-norm-v1".into(),
                source_watermark: 620,
            }
            .stable_key()
        );
        assert!(
            !obj_rows
                .iter()
                .any(|row| row.row_id == msg_norm_dirty_row_id)
        );
        assert!(!obj_rows.iter().any(|row| {
            row.row_id.starts_with("runtime:dirty:")
                && row.row_id.contains("physical_normalization")
                && row.row_id.contains(&msg_obs.to_string())
        }));
        assert!(
            obj_rows
                .iter()
                .any(|row| row.row_id == format!("runtime:job:{kept_proj_job_id}"))
        );
        assert!(
            !obj_rows
                .iter()
                .any(|row| row.row_id == format!("runtime:job:{dropped_hook_job_id}"))
        );
        drop(verified);

        // Running compaction a second time must be strictly idempotent.
        let second = compact_externalized_sessions(&data_dir).await.unwrap();
        assert_eq!(second.coalesced_noise_receipts, 0);
        assert_eq!(second.stripped_surfaces, 0);
        assert_eq!(second.dropped_legacy_hook_receipts, 0);
        assert_eq!(second.dropped_orphan_normalization_jobs, 0);
        assert_eq!(second.dropped_orphan_normalizations, 0);
        assert_eq!(second.deleted_cas_blobs, 0);
        assert_eq!(second.after_events, summary.after_events);
    }
}
