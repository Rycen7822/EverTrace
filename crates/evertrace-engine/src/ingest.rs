use std::{
    collections::{BTreeMap, BTreeSet},
    str::FromStr,
};

use evertrace_capture::{
    CaptureRecordBody, CasDigest, CasStore, DurableSpool, MaintenanceFence, RuntimeSnapshot,
    SealedSegment, SpoolRecord, decode_validated_record_body,
};
use evertrace_domain::{
    canonical::{CanonicalValue, sha256},
    evidence::{SourceInstanceId, SourceRevision, SourceRevisionMode, SourceRole, hex},
    ids::{RepositoryId, SourceObservationId},
};
use evertrace_store::{
    DirtyTarget, DirtyTargetKind, EventScope, JournalCommand, JournalEventDraft, JournalPayload,
    ProjectionSnapshot, ScopePurgeCurrentView, SourceImportEarlierPrefix, SourceIngestWatermark,
    SourceKind, SourceRevisionRecorded,
};
use thiserror::Error;
use tokio::sync::watch;

use crate::{
    WriterActorError, WriterHandle,
    capture::{verify_capture_external_record_presented, verify_capture_frame_presented},
};

const MAX_SEGMENTS_PER_DRAIN: usize = 16;
const MAX_SELECTED_OBSERVATIONS: usize = 256;
const CONFIRMED_PREFIX_TAG: &str = "session_import_confirmed_prefix";

fn idle_poll_delay_ms(idle_polls: u8) -> u64 {
    match idle_polls {
        0..=5 => 100,
        6..=9 => 250,
        10..=13 => 500,
        _ => 1000,
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DrainProgress {
    pub sealed_segments: usize,
    pub committed_frames: usize,
    pub replayed_frames: usize,
    pub projected_surfaces: usize,
    pub synced_frontier: Option<u64>,
}

pub(crate) struct CapturePurgeScope {
    pub repositories: BTreeSet<RepositoryId>,
}

#[derive(Clone)]
pub struct EvidenceIngestor {
    snapshot: RuntimeSnapshot,
    writer: WriterHandle,
    effective_config_hash: [u8; 32],
    algorithm_revision: String,
    config: Option<std::sync::Arc<crate::ConfigReloadService>>,
    operation_config: Option<std::sync::Arc<evertrace_domain::config::EffectiveConfig>>,
    scheduler_wakeup: Option<tokio::sync::watch::Sender<u64>>,
}

impl EvidenceIngestor {
    pub fn with_scheduler_wakeup(mut self, wakeup: tokio::sync::watch::Sender<u64>) -> Self {
        self.scheduler_wakeup = Some(wakeup);
        self
    }
    pub fn with_operation_config(
        mut self,
        config: std::sync::Arc<evertrace_domain::config::EffectiveConfig>,
    ) -> Self {
        self.operation_config = Some(config);
        self
    }
    pub fn with_config(mut self, config: std::sync::Arc<crate::ConfigReloadService>) -> Self {
        self.config = Some(config);
        self
    }
    /// Ordinary daemon consumer. Each unit releases segment claims before
    /// yielding the dispatch read guard, allowing backup and shutdown to drain.
    pub async fn run(
        self,
        dispatch: std::sync::Arc<tokio::sync::RwLock<()>>,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), IngestError> {
        let startup_guard = dispatch.read().await;
        if *shutdown.borrow() {
            return Ok(());
        }
        DurableSpool::open_read_only(
            self.snapshot.spool_dir.clone(),
            self.snapshot
                .spool_limits()
                .map_err(|_| IngestError::Snapshot)?,
        )
        .map_err(map_spool)?;
        CasStore::open(self.snapshot.cas_dir.clone()).map_err(|_| IngestError::Cas)?;
        drop(startup_guard);
        let mut cursor = None;
        let mut recovering = false;
        let mut idle_polls: u8 = 0;
        loop {
            if *shutdown.borrow() {
                return Ok(());
            }
            let guard = tokio::select! {
                result = shutdown.changed() => { if result.is_err() || *shutdown.borrow() { return Ok(()); } else { continue; } },
                guard = dispatch.read() => guard,
            };
            if *shutdown.borrow() {
                return Ok(());
            }
            let result = self.drain_page(&mut cursor, &shutdown).await;
            drop(guard);
            match result {
                Ok(progress) => {
                    // The journal notification can precede carrier acknowledgement. Wake again only
                    // after durable drain, so optional source consumers do not sleep behind a cleared backlog.
                    if progress.sealed_segments != 0
                        && let Some(wakeup) = &self.scheduler_wakeup
                    {
                        wakeup.send_modify(|value| *value = value.wrapping_add(1));
                    }
                    recovering = false;
                    if progress.sealed_segments != 0
                        || progress.committed_frames != 0
                        || cursor.is_some()
                    {
                        idle_polls = 0;
                    } else {
                        idle_polls = idle_polls.saturating_add(1);
                    }
                }
                Err(IngestError::Busy) => {
                    idle_polls = 0;
                }
                Err(IngestError::Recovering) => {
                    if !recovering && let Some(wakeup) = &self.scheduler_wakeup {
                        wakeup.send_modify(|value| *value = value.wrapping_add(1));
                    }
                    recovering = true;
                    idle_polls = 0;
                }
                Err(error) => return Err(error),
            }
            let delay_ms = if recovering {
                1000
            } else {
                idle_poll_delay_ms(idle_polls)
            };
            tokio::select! {
                _ = tokio::time::sleep(std::time::Duration::from_millis(delay_ms)) => {},
                result = shutdown.changed() => { if result.is_err() || *shutdown.borrow() { return Ok(()); } },
            }
        }
    }

    async fn drain_page(
        &self,
        cursor: &mut Option<evertrace_capture::spool::SpoolReadCursor>,
        shutdown: &watch::Receiver<bool>,
    ) -> Result<DrainProgress, IngestError> {
        let mut spool = DurableSpool::open_read_only(
            self.snapshot.spool_dir.clone(),
            self.snapshot
                .spool_limits()
                .map_err(|_| IngestError::Snapshot)?,
        )
        .map_err(map_spool)?;
        let recovering = !spool.pending_gap_markers().map_err(map_spool)?.is_empty()
            || std::fs::read_dir(self.snapshot.spool_dir.join("quarantine"))
                .map_err(|_| IngestError::Spool)?
                .next()
                .transpose()
                .map_err(|_| IngestError::Spool)?
                .is_some();
        if cursor.is_none() {
            spool
                .seal_active(self.snapshot.generation)
                .map_err(map_spool)?;
        }
        let segments = match spool.ingest_page(cursor.as_ref()) {
            Err(evertrace_capture::SpoolError::RecoveryRequired) => {
                *cursor = None;
                return Err(IngestError::Recovering);
            }
            result => result.map_err(map_spool)?,
        };
        if segments.is_empty() {
            return if recovering {
                Err(IngestError::Recovering)
            } else {
                Ok(DrainProgress::default())
            };
        }
        let next = segments[0].continuation().map_err(map_spool)?;
        let result = match self
            .drain_segments(&spool, segments, None, true, Some(shutdown))
            .await
        {
            Err(IngestError::Recovering) => {
                *cursor = None;
                return Err(IngestError::Recovering);
            }
            result => result?,
        };
        if *shutdown.borrow() {
            return Ok(result);
        }
        *cursor = next;
        if recovering {
            Err(IngestError::Recovering)
        } else {
            Ok(result)
        }
    }
    pub fn new(
        snapshot: RuntimeSnapshot,
        writer: WriterHandle,
        effective_config_hash: [u8; 32],
        algorithm_revision: impl Into<String>,
    ) -> Result<Self, IngestError> {
        snapshot.validate().map_err(|_| IngestError::Snapshot)?;
        let algorithm_revision = algorithm_revision.into();
        if algorithm_revision.is_empty() || algorithm_revision.len() > 256 {
            return Err(IngestError::InvalidRecord);
        }
        Ok(Self {
            snapshot,
            writer,
            effective_config_hash,
            algorithm_revision,
            config: None,
            operation_config: None,
            scheduler_wakeup: None,
        })
    }

    pub async fn drain_once(&self) -> Result<DrainProgress, IngestError> {
        self.drain_selected(None).await
    }

    pub async fn drain_observations_once(
        &self,
        observation_ids: &[SourceObservationId],
    ) -> Result<DrainProgress, IngestError> {
        if observation_ids.is_empty()
            || observation_ids.len() > MAX_SELECTED_OBSERVATIONS
            || observation_ids
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != observation_ids.len()
        {
            return Err(IngestError::InvalidRecord);
        }
        let selected = observation_ids
            .iter()
            .map(ToString::to_string)
            .collect::<std::collections::BTreeSet<_>>();
        self.drain_selected(Some(&selected)).await
    }

    async fn drain_selected(
        &self,
        selected: Option<&std::collections::BTreeSet<String>>,
    ) -> Result<DrainProgress, IngestError> {
        let (mut spool, recovery) = DurableSpool::open(
            self.snapshot.spool_dir.clone(),
            self.snapshot
                .spool_limits()
                .map_err(|_| IngestError::Snapshot)?,
        )
        .map_err(|_| IngestError::Spool)?;
        if recovery.repaired_tail_bytes != 0 || selected.is_none() && !recovery.gaps.is_empty() {
            return Err(IngestError::Recovering);
        }
        self.drain_available(&mut spool, selected).await
    }

    async fn drain_available(
        &self,
        spool: &mut DurableSpool,
        selected: Option<&BTreeSet<String>>,
    ) -> Result<DrainProgress, IngestError> {
        spool
            .seal_active(self.snapshot.generation)
            .map_err(map_spool)?;
        let segment_limit = match selected {
            Some(_) => {
                usize::try_from(self.snapshot.max_main_files).map_err(|_| IngestError::Snapshot)?
            }
            None => MAX_SEGMENTS_PER_DRAIN,
        };
        let mut segments = spool.sealed_segments(segment_limit).map_err(map_spool)?;
        if let Some(ids) = selected {
            // Release unrelated carrier claims before any writer barrier. Their frames
            // remain available to the ordinary consumer, not acknowledged by this drain.
            segments.retain(|segment| {
                segment
                    .frames()
                    .iter()
                    .any(|frame| ids.contains(&frame.record.source_observation_id))
            });
        }
        self.drain_segments(spool, segments, selected, false, None)
            .await
    }

    async fn verify_namespace_support(
        &self,
        original: &crate::capture::VerifiedCapture,
        cas: &CasStore,
        remaining: &mut (u64, u64),
    ) -> Result<(), IngestError> {
        use evertrace_domain::evidence::SourceLocalEvidence;
        let Some(SourceLocalEvidence::NamespaceWitness {
            supported_call,
            supported_observation_refs,
            ..
        }) = &original.body.source_local_evidence
        else {
            return Ok(());
        };
        let snapshot = self.writer.project().await.map_err(map_writer_error)?;
        let view =
            evertrace_store::projections::RecoveryEvidenceCurrentView::from_snapshot(&snapshot)
                .map_err(|_| IngestError::StoreCorrupt)?;
        for id in supported_observation_refs {
            let observation = view.observation(*id).ok_or(IngestError::InvalidRecord)?;
            let receipt = view
                .receipt_for_observation(*id)
                .ok_or(IngestError::InvalidRecord)?;
            let digest = CasDigest::from_str(&receipt.cas_ref).map_err(|_| IngestError::Cas)?;
            let (bytes, encoded) = cas
                .read_bounded(&digest, remaining.0, remaining.1)
                .map_err(|_| IngestError::Cas)?;
            remaining.0 -= encoded;
            remaining.1 -= bytes.len() as u64;
            let call = evertrace_codex::hook_input::native_call_from_raw(
                &bytes,
                observation.observation_role,
            )
            .ok_or(IngestError::InvalidRecord)?;
            let mut claimed = supported_call.clone();
            claimed.namespace_witness = None;
            if call != claimed || receipt.protected_length != bytes.len() as u64 {
                return Err(IngestError::InvalidRecord);
            }
        }
        Ok(())
    }

    fn freeze_namespace_probe(
        &self,
        original: &crate::capture::VerifiedCapture,
        records: &[SpoolRecord],
        cas: &CasStore,
        remaining: &mut (u64, u64),
    ) -> Result<(), IngestError> {
        use evertrace_domain::evidence::{
            CaptureCompleteness, ContentTrust, IdentityStrength, ObservationRole,
            SourceLocalEvidence,
        };
        let call = original
            .native_call
            .as_ref()
            .ok_or(IngestError::InvalidRecord)?;
        let record_id = format!("native-namespace:{}", original.body.command_id);
        let mut found = records
            .iter()
            .filter(|record| record.spool_record_id == record_id);
        if let Some(record) = found.next() {
            if found.next().is_some() {
                return Err(IngestError::InvalidRecord);
            }
            let (body, _) =
                decode_validated_record_body(record).map_err(|_| IngestError::InvalidRecord)?;
            let evidence = body
                .source_local_evidence
                .as_ref()
                .ok_or(IngestError::InvalidRecord)?;
            let SourceLocalEvidence::NamespaceWitness {
                supported_call,
                supported_observation_refs,
                ..
            } = evidence
            else {
                return Err(IngestError::InvalidRecord);
            };
            if supported_call != call
                || supported_observation_refs != &[original.observation.source_observation_id]
                || body.source_instance_id.as_str() != record_id
            {
                return Err(IngestError::InvalidRecord);
            }
            let digest = CasDigest::from_str(&body.cas_ref).map_err(|_| IngestError::Cas)?;
            let (bytes, encoded) = cas
                .read_bounded(&digest, remaining.0, remaining.1)
                .map_err(|_| IngestError::Cas)?;
            remaining.0 -= encoded;
            remaining.1 -= bytes.len() as u64;
            let raw: SourceLocalEvidence =
                serde_json::from_slice(&bytes).map_err(|_| IngestError::InvalidRecord)?;
            if &raw != evidence {
                return Err(IngestError::InvalidRecord);
            }
            return Ok(());
        }
        let Some(witness) = crate::repository::freeze_native_namespace(call) else {
            return Ok(());
        };
        let evidence = SourceLocalEvidence::NamespaceWitness {
            witness,
            supported_call: call.clone(),
            supported_observation_refs: vec![original.observation.source_observation_id],
        };
        let raw_payload = serde_json::to_vec(&evidence).map_err(|_| IngestError::InvalidRecord)?;
        let mut correlation = original.body.correlation.clone();
        correlation.pairing_role = ObservationRole::StateProbe;
        correlation.native_request_id = None;
        correlation.field_provenance.clear();
        let input = evertrace_capture::CaptureRecordInput {
            source_local_evidence: Some(evidence),
            spool_record_id: Some(record_id.clone()),
            source_observation_id_hint: None,
            source_instance_id: record_id.clone(),
            source_revision: "initial".into(),
            source_record_identity: None,
            identity_strength: Some(IdentityStrength::SynthesizedBestEffort),
            source_kind: original.body.source_kind,
            identity_domain: original.body.identity_domain.clone(),
            source_ref: record_id,
            session_ref: call.session_id.clone(),
            turn_ref: Some(call.turn_id.clone()),
            tool_ref: Some(call.request_id.clone()),
            source_sequence: 0,
            source_sequence_origin: Some(0),
            task_id: None,
            repository_instance_id: None,
            worktree_instance_id: None,
            source_byte_range: None,
            source_revision_mode: SourceRevisionMode::Append,
            previous_source_revision: None,
            close_watermark: None,
            observation_role: ObservationRole::StateProbe,
            correlation,
            scope_effect_claims: vec![],
            lifecycle: None,
            unsupported_record_classification: None,
            source_role: SourceRole::Host,
            content_trust: ContentTrust::Observed,
            capture_completeness: CaptureCompleteness::Partial,
            surface_eligible: false,
            adapter_revision: original.body.adapter_revision,
            adapter_manifest_ref: original.body.adapter_manifest_ref.clone(),
            eligible_event_manifest_ref: original.body.eligible_event_manifest_ref.clone(),
            parser_revision: original.body.parser_revision,
            canonicalization_revision: original.body.canonicalization_revision,
            event_time_us: None,
            event_time_provenance: None,
            raw_payload,
        };
        let Ok(mut runtime) =
            evertrace_capture::CaptureRuntime::open_for_admission(self.snapshot.clone())
        else {
            return Ok(());
        };
        let _ = runtime
            .capture(input)
            .map_err(|_| IngestError::InvalidRecord)?;
        Ok(())
    }

    pub(crate) async fn ingest_direct_external_records(
        &self,
        records: &[(SpoolRecord, Vec<u8>)],
        _fence: &evertrace_capture::MaintenanceGuard,
    ) -> Result<DrainProgress, IngestError> {
        if records.is_empty() {
            return Ok(DrainProgress::default());
        }
        let config = match self.config.as_ref() {
            Some(config) => Some(config.admit().await.map_err(|_| IngestError::Snapshot)?),
            None => self.operation_config.clone(),
        };
        let effective_config_hash = config
            .as_ref()
            .map_or(self.effective_config_hash, |config| config.hash());
        let mut decoded_records = Vec::with_capacity(records.len());
        let mut repositories = BTreeSet::new();
        for (record, protected_bytes) in records {
            let body = canonical_body(record)?;
            if let Some(repo_id) = body.repository_instance_id {
                repositories.insert(repo_id);
            }
            decoded_records.push((protected_bytes, body));
        }
        let CapturePurgeScope {
            repositories: purged,
        } = self
            .writer
            .capture_purge_context(CapturePurgeScope { repositories })
            .await
            .map_err(map_writer_error)?;
        let mut progress = DrainProgress::default();
        let mut prefix_projection = None;
        let mut prefix_states = BTreeMap::new();
        let mut batch_commands = Vec::with_capacity(records.len());
        let mut batch_surfaces = Vec::with_capacity(records.len());

        struct PendingCoalescedRun {
            key: (String, String, u8),
            drafts: Vec<JournalEventDraft>,
            last_watermark: SourceIngestWatermark,
            last_scope: EventScope,
            last_source_kind: SourceKind,
            last_event_time_us: i64,
            last_recorded_at_us: i64,
            surface_count: usize,
        }
        let mut pending: Option<PendingCoalescedRun> = None;
        let flush_pending = |pending: &mut Option<PendingCoalescedRun>,
                             batch_commands: &mut Vec<(JournalCommand, i64)>,
                             batch_surfaces: &mut Vec<usize>,
                             effective_config_hash: [u8; 32],
                             algorithm_revision: &str|
         -> Result<(), IngestError> {
            let Some(mut run) = pending.take() else {
                return Ok(());
            };
            run.drafts.push(JournalEventDraft {
                occurred_at_us: run.last_event_time_us,
                source_kind: run.last_source_kind,
                scope: run.last_scope,
                causation_id: None,
                correlation_id: None,
                effective_config_hash,
                algorithm_revision: algorithm_revision.to_owned(),
                payload: JournalPayload::SourceIngestWatermark(run.last_watermark),
            });
            let command =
                JournalCommand::new(evertrace_domain::ids::CommandId::new_v7(), run.drafts)
                    .map_err(|_| IngestError::InvalidRecord)?;
            batch_commands.push((command, run.last_recorded_at_us));
            batch_surfaces.push(run.surface_count);
            Ok(())
        };

        for ((record, _), (protected_bytes, body)) in records.iter().zip(decoded_records) {
            if capture_is_purged(&body, &purged) {
                continue;
            }
            let verified = verify_capture_external_record_presented(
                record,
                protected_bytes,
                config.as_ref().map(|config| &config.config().capture),
            )?;
            let surface_count = usize::from(verified.surface.is_some());
            let recorded_at_us = verified.body.recorded_at_us;
            let (digest, watermark) = self
                .resolve_session_import_prefix(
                    &verified,
                    &mut prefix_projection,
                    &mut prefix_states,
                )
                .await?;
            if let Some(ref wm) = watermark
                && evertrace_store::session_import::is_session_import_source(
                    verified.body.source_instance_id.as_str(),
                )
            {
                let leg = if wm.earlier_prefix.as_ref().is_some_and(|prefix| {
                    verified
                        .receipt
                        .source_byte_range
                        .as_ref()
                        .is_some_and(|range| range.end <= prefix.fence_byte)
                }) {
                    1_u8
                } else {
                    0_u8
                };
                let run_key = (
                    verified.body.source_instance_id.as_str().to_owned(),
                    verified.body.source_revision.as_str().to_owned(),
                    leg,
                );
                let must_flush = pending.as_ref().is_some_and(|run| {
                    run.key != run_key
                        || verified.body.source_revision_mode == SourceRevisionMode::Replacement
                });
                if must_flush {
                    flush_pending(
                        &mut pending,
                        &mut batch_commands,
                        &mut batch_surfaces,
                        effective_config_hash,
                        &self.algorithm_revision,
                    )?;
                }
                let emit_surface_dirty = verified.surface.is_none()
                    && !evertrace_store::is_weak_session_import_observation(
                        &verified.observation,
                        &verified.receipt,
                    );
                let drafts = capture_event_drafts_inner(
                    &verified,
                    digest,
                    effective_config_hash,
                    &self.algorithm_revision,
                    None,
                    false,
                    emit_surface_dirty,
                )?;
                let (scope, source_kind) = verified_event_scope_and_kind(&verified);
                match pending.as_mut() {
                    Some(run) => {
                        run.drafts.extend(drafts);
                        run.last_watermark = wm.clone();
                        run.last_scope = scope;
                        run.last_source_kind = source_kind;
                        run.last_event_time_us = verified.body.event_time_us;
                        run.last_recorded_at_us = run.last_recorded_at_us.max(recorded_at_us);
                        run.surface_count += surface_count;
                    }
                    None => {
                        pending = Some(PendingCoalescedRun {
                            key: run_key,
                            drafts,
                            last_watermark: wm.clone(),
                            last_scope: scope,
                            last_source_kind: source_kind,
                            last_event_time_us: verified.body.event_time_us,
                            last_recorded_at_us: recorded_at_us,
                            surface_count,
                        });
                    }
                }
                continue;
            }
            if pending.is_some() {
                flush_pending(
                    &mut pending,
                    &mut batch_commands,
                    &mut batch_surfaces,
                    effective_config_hash,
                    &self.algorithm_revision,
                )?;
            }
            let command = JournalCommand::new(
                verified.body.command_id,
                capture_event_drafts_with_watermark(
                    &verified,
                    digest,
                    effective_config_hash,
                    &self.algorithm_revision,
                    watermark,
                )?,
            )
            .map_err(|_| IngestError::InvalidRecord)?;
            batch_commands.push((command, recorded_at_us));
            batch_surfaces.push(surface_count);
        }
        flush_pending(
            &mut pending,
            &mut batch_commands,
            &mut batch_surfaces,
            effective_config_hash,
            &self.algorithm_revision,
        )?;
        if !batch_commands.is_empty() {
            let outcomes = self
                .writer
                .commit_batch(batch_commands)
                .await
                .map_err(map_writer_error)?;
            for (outcome, surface_count) in outcomes.into_iter().zip(batch_surfaces) {
                progress.committed_frames += 1;
                progress.replayed_frames += usize::from(outcome.replayed);
                progress.projected_surfaces += surface_count;
            }
        }
        if progress.committed_frames != 0 {
            progress.synced_frontier = Some(
                self.writer
                    .sync_frontier()
                    .await
                    .map_err(map_writer_error)?,
            );
        }
        Ok(progress)
    }

    async fn resolve_session_import_prefix(
        &self,
        verified: &crate::capture::VerifiedCapture,
        prefix_projection: &mut Option<ProjectionSnapshot>,
        prefix_states: &mut BTreeMap<(String, String), ConfirmedPrefixState>,
    ) -> Result<(Option<String>, Option<SourceIngestWatermark>), IngestError> {
        if !evertrace_store::session_import::is_session_import_source(
            verified.body.source_instance_id.as_str(),
        ) {
            return Ok((None, None));
        }
        let range = verified
            .receipt
            .source_byte_range
            .as_ref()
            .ok_or(IngestError::InvalidRecord)?;
        if range.end != verified.body.source_sequence || range.end <= range.start {
            return Err(IngestError::InvalidRecord);
        }
        let key = (
            verified.body.source_instance_id.as_str().to_owned(),
            verified.body.source_revision.as_str().to_owned(),
        );
        if !prefix_states.contains_key(&key) {
            let context = self
                .writer
                .session_import_context(&key.0)
                .await
                .map_err(map_writer_error)?;
            let matching_context = context
                .filter(|context| context.current.metadata.source_revision.as_str() == key.1);
            let origin_fence = matching_context
                .as_ref()
                .and_then(|context| context.current.metadata.prospective_origin.as_ref())
                .and_then(|origin| origin.record_start);
            let watermark = match matching_context.and_then(|context| context.watermark) {
                Some(watermark) => Some(watermark),
                None => self
                    .writer
                    .source_ingest_watermark(
                        verified.body.source_instance_id.clone(),
                        verified.body.source_revision.clone(),
                    )
                    .await
                    .map_err(map_writer_error)?,
            };
            let projected = confirmed_prefix_from_watermark(
                watermark,
                &verified.body.source_instance_id,
                &verified.body.source_revision,
                origin_fence,
            )?;
            prefix_states.insert(key.clone(), projected);
        }
        let state = prefix_states.get(&key).ok_or(IngestError::StoreCorrupt)?;
        let local_exact = state.local_exact.get(&range.end).cloned();
        let is_committed = state.committed_watermark.as_ref().is_some_and(|value| {
            match value.earlier_prefix.as_ref() {
                Some(prefix) if range.end <= prefix.fence_byte => range.end <= prefix.through_byte,
                Some(prefix) => {
                    range.start >= prefix.fence_byte
                        && value.confirmed_prefix_digest.is_some()
                        && range.end <= value.source_sequence
                }
                None => range.end <= value.source_sequence,
            }
        });
        if let Some(exact) = local_exact {
            if exact.start != range.start
                || exact.end != range.end
                || exact.cas_ref != verified.receipt.cas_ref
            {
                return Err(IngestError::StoreCorrupt);
            }
            Ok((Some(exact.digest), None))
        } else if is_committed {
            if state.exact.is_none() {
                if prefix_projection.is_none() {
                    *prefix_projection = Some(
                        self.writer
                            .project_objects()
                            .await
                            .map_err(map_writer_error)?,
                    );
                }
                let watermark = state
                    .committed_watermark
                    .as_ref()
                    .ok_or(IngestError::StoreCorrupt)?;
                let exact = projected_exact_prefixes(
                    prefix_projection
                        .as_ref()
                        .ok_or(IngestError::StoreCorrupt)?,
                    &key.0,
                    &key.1,
                    state.origin_fence,
                    watermark,
                )?;
                prefix_states
                    .get_mut(&key)
                    .ok_or(IngestError::StoreCorrupt)?
                    .exact = Some(exact);
            }
            let exact = prefix_states
                .get(&key)
                .and_then(|state| state.exact.as_ref())
                .and_then(|exact| exact.get(&range.end))
                .ok_or(IngestError::StoreCorrupt)?;
            if exact.start != range.start
                || exact.end != range.end
                || exact.cas_ref != verified.receipt.cas_ref
            {
                return Err(IngestError::StoreCorrupt);
            }
            Ok((Some(exact.digest.clone()), None))
        } else {
            let state = prefix_states
                .get_mut(&key)
                .ok_or(IngestError::StoreCorrupt)?;
            let next = state.advance(&verified.receipt)?;
            Ok((next.confirmed_prefix_digest.clone(), Some(next)))
        }
    }

    async fn drain_segments(
        &self,
        spool: &DurableSpool,
        segments: Vec<SealedSegment>,
        selected: Option<&BTreeSet<String>>,
        bounded: bool,
        shutdown: Option<&watch::Receiver<bool>>,
    ) -> Result<DrainProgress, IngestError> {
        if segments.is_empty() {
            return Ok(DrainProgress::default());
        }
        let config = match self.config.as_ref() {
            Some(config) => Some(config.admit().await.map_err(|_| IngestError::Snapshot)?),
            None => self.operation_config.clone(),
        };
        let effective_config_hash = config
            .as_ref()
            .map_or(self.effective_config_hash, |config| config.hash());
        let cas =
            CasStore::open_existing(self.snapshot.cas_dir.clone()).map_err(|_| IngestError::Cas)?;
        let mut progress = DrainProgress::default();
        let mut prefix_projection = None;
        let mut prefix_states = BTreeMap::new();
        let mut terminal_segments = Vec::new();
        let mut namespace_records = None;
        let mut remaining = if bounded {
            (64 * 1024 * 1024, 64 * 1024 * 1024)
        } else {
            (u64::MAX, u64::MAX)
        };
        for segment in segments {
            let repositories = segment
                .frames()
                .iter()
                .filter(|frame| {
                    selected.is_none_or(|ids| ids.contains(&frame.record.source_observation_id))
                })
                .map_while(|frame| canonical_body(&frame.record).ok())
                .filter_map(|body| body.repository_instance_id)
                .collect();
            let CapturePurgeScope {
                repositories: purged,
            } = self
                .writer
                .capture_purge_context(CapturePurgeScope { repositories })
                .await
                .map_err(map_writer_error)?;
            let mut committed = 0_usize;
            let mut invalid = false;
            let mut terminal = Vec::new();
            let mut shared_maintenance = None;
            let mut replay_batch = BTreeMap::new();
            for (frame_index, frame) in segment.frames().iter().enumerate() {
                if shutdown.is_some_and(|signal| *signal.borrow()) {
                    return Ok(progress);
                }
                if frame_index % evertrace_store::MAX_COMMITTED_COMMAND_READ == 0 {
                    let ids: Vec<_> = segment.frames()[frame_index..]
                        .iter()
                        .take(evertrace_store::MAX_COMMITTED_COMMAND_READ)
                        .filter(|frame| {
                            selected
                                .is_none_or(|ids| ids.contains(&frame.record.source_observation_id))
                        })
                        .map_while(|frame| canonical_body(&frame.record).ok())
                        .filter(|body| !capture_is_purged(body, &purged))
                        .map(|body| body.command_id)
                        .collect();
                    if ids.is_empty() {
                        replay_batch.clear();
                    } else {
                        replay_batch = self
                            .writer
                            .committed_commands(ids)
                            .await
                            .map_err(map_writer_error)?;
                    }
                }
                if selected.is_some_and(|ids| !ids.contains(&frame.record.source_observation_id)) {
                    continue;
                }
                let body = match canonical_body(&frame.record) {
                    Ok(body) => body,
                    Err(IngestError::InvalidRecord | IngestError::IdentityMismatch) if bounded => {
                        invalid = true;
                        break;
                    }
                    Err(error) => return Err(error),
                };
                if capture_is_purged(&body, &purged) {
                    terminal.push(body);
                    continue;
                }
                if shared_maintenance.is_none() {
                    let data_dir = self
                        .snapshot
                        .data_dir()
                        .map_err(|_| IngestError::Snapshot)?;
                    let fence = MaintenanceFence::open(data_dir).map_err(|_| IngestError::Cas)?;
                    shared_maintenance = Some(fence.shared().map_err(map_maintenance_lock)?);
                }
                let mut verified = match verify_capture_frame_presented(
                    frame,
                    &cas,
                    &mut remaining,
                    config.as_ref().map(|config| &config.config().capture),
                ) {
                    Ok(verified) => verified,
                    Err(IngestError::InvalidRecord | IngestError::IdentityMismatch) if bounded => {
                        invalid = true;
                        break;
                    }
                    Err(error) => return Err(error),
                };
                let surface_count = usize::from(verified.surface.is_some());
                let recorded_at_us = verified.body.recorded_at_us;
                let (digest, watermark) = self
                    .resolve_session_import_prefix(
                        &verified,
                        &mut prefix_projection,
                        &mut prefix_states,
                    )
                    .await?;
                let committed_command = match replay_batch.get(&verified.body.command_id) {
                    Some(command) => Some(command.clone()),
                    None => self
                        .writer
                        .committed_command(verified.body.command_id)
                        .await
                        .map_err(map_writer_error)?,
                };
                if let Some(committed_command) = committed_command {
                    let receipt = committed_command
                        .payloads
                        .iter()
                        .find_map(|payload| match payload {
                            JournalPayload::SourceReceiptRecorded(receipt) => {
                                Some(receipt.as_ref())
                            }
                            _ => None,
                        })
                        .ok_or(IngestError::StoreCorrupt)?;
                    verified
                        .receipt
                        .protected_presentation
                        .clone_from(&receipt.protected_presentation);
                    verified
                        .receipt
                        .spool_byte_range
                        .clone_from(&receipt.spool_byte_range);
                    let original_algorithm = committed_command
                        .payloads
                        .iter()
                        .find_map(|payload| match payload {
                            JournalPayload::DirtyTarget(target) => {
                                Some(target.algorithm_revision.as_str())
                            }
                            _ => None,
                        })
                        .ok_or(IngestError::StoreCorrupt)?;
                    let original_watermark =
                        committed_command
                            .payloads
                            .iter()
                            .find_map(|payload| match payload {
                                JournalPayload::SourceIngestWatermark(watermark) => {
                                    Some(watermark.clone())
                                }
                                _ => None,
                            });
                    let expected = capture_event_drafts_with_watermark(
                        &verified,
                        digest,
                        effective_config_hash,
                        original_algorithm,
                        original_watermark,
                    )?
                    .into_iter()
                    .map(|event| event.payload)
                    .collect::<Vec<_>>();
                    if committed_command.payloads != expected {
                        return Err(IngestError::IdempotencyConflict);
                    }
                    committed += 1;
                    progress.committed_frames += 1;
                    progress.replayed_frames += 1;
                    progress.projected_surfaces += surface_count;
                    continue;
                }
                self.verify_namespace_support(&verified, &cas, &mut remaining)
                    .await?;
                if selected.is_none()
                    && verified.native_call.is_some()
                    && !matches!(&verified.body.source_local_evidence,
                        Some(evertrace_domain::evidence::SourceLocalEvidence::NativeCall(call)) if call.namespace_witness.is_some())
                {
                    if namespace_records.is_none() {
                        namespace_records = Some(
                            spool.read_durable_records(MAX_SEGMENTS_PER_DRAIN, 64 * 1024 * 1024),
                        );
                    }
                    match namespace_records.as_ref().ok_or(IngestError::Spool)? {
                        Ok(records) => {
                            self.freeze_namespace_probe(&verified, records, &cas, &mut remaining)?
                        }
                        Err(evertrace_capture::SpoolError::ResourceExhausted) => {}
                        Err(error) => return Err(map_spool(*error)),
                    }
                }
                let command = JournalCommand::new(
                    verified.body.command_id,
                    capture_event_drafts_with_watermark(
                        &verified,
                        digest,
                        effective_config_hash,
                        &self.algorithm_revision,
                        watermark,
                    )?,
                )
                .map_err(|_| IngestError::InvalidRecord)?;
                let outcome = self
                    .writer
                    .commit(command, recorded_at_us)
                    .await
                    .map_err(map_writer_error)?;
                committed += 1;
                progress.committed_frames += 1;
                progress.replayed_frames += usize::from(outcome.replayed);
                progress.projected_surfaces += surface_count;
            }
            if shutdown.is_some_and(|signal| *signal.borrow()) {
                return Ok(progress);
            }
            if committed != 0 {
                progress.synced_frontier = Some(
                    self.writer
                        .sync_frontier()
                        .await
                        .map_err(map_writer_error)?,
                );
            }
            if invalid {
                spool.quarantine_segment(segment).map_err(map_spool)?;
                return Err(IngestError::Recovering);
            }
            let consumed = committed
                .checked_add(terminal.len())
                .ok_or(IngestError::InvalidRecord)?;
            if segment.complete() && (selected.is_none() || consumed == segment.frames().len()) {
                if !terminal.is_empty() {
                    terminal_segments.push((segment, consumed, terminal));
                } else {
                    spool
                        .acknowledge_segment(segment, consumed)
                        .map_err(map_spool_ack)?;
                    progress.sealed_segments += 1;
                }
            }
        }
        let terminal_count = terminal_segments.len();
        if terminal_count != 0 {
            self.discard_purged_segments(spool, terminal_segments)
                .await?;
            progress.sealed_segments = progress
                .sealed_segments
                .checked_add(terminal_count)
                .ok_or(IngestError::InvalidRecord)?;
        }
        Ok(progress)
    }

    async fn discard_purged_segments(
        &self,
        spool: &DurableSpool,
        terminal_segments: Vec<(SealedSegment, usize, Vec<CaptureRecordBody>)>,
    ) -> Result<(), IngestError> {
        let data_dir = self
            .snapshot
            .data_dir()
            .map_err(|_| IngestError::Snapshot)?;
        let fence = MaintenanceFence::open(data_dir).map_err(|_| IngestError::Cas)?;
        let guard = fence.exclusive().map_err(map_maintenance_lock)?;
        let snapshot = self.writer.project().await.map_err(map_writer_error)?;
        let purges = ScopePurgeCurrentView::from_snapshot(&snapshot)
            .map_err(|_| IngestError::StoreCorrupt)?
            .events
            .into_keys()
            .collect();
        let candidates = terminal_segments
            .iter()
            .flat_map(|(_, _, terminal)| terminal)
            .map(|body| body.cas_ref.clone())
            .collect::<BTreeSet<_>>();
        let mut retained = snapshot
            .live_cas_refs_intersect(&candidates)
            .map_err(|_| IngestError::StoreCorrupt)?;
        let max_segments =
            usize::try_from(self.snapshot.max_main_files).map_err(|_| IngestError::Snapshot)?;
        let records = spool
            .read_durable_records(max_segments, self.snapshot.main_high_watermark_bytes)
            .map_err(map_spool)?;
        let mut remaining_refs = Vec::new();
        for record in records {
            let body = canonical_body(&record)?;
            let matching = record
                .cas_refs
                .into_iter()
                .filter(|reference| candidates.contains(reference))
                .collect::<Vec<_>>();
            if !matching.is_empty() {
                remaining_refs.push((body, matching));
            }
        }
        if terminal_segments
            .iter()
            .flat_map(|(_, _, terminal)| terminal)
            .any(|body| !capture_is_purged(body, &purges))
        {
            return Err(IngestError::StoreCorrupt);
        }
        for (body, refs) in remaining_refs {
            if !capture_is_purged(&body, &purges) {
                retained.extend(refs);
            }
        }
        let digests = candidates
            .difference(&retained)
            .map(|reference| CasDigest::from_str(reference).map_err(|_| IngestError::Cas))
            .collect::<Result<Vec<_>, _>>()?;
        CasStore::delete_guarded_batch(&guard, &digests).map_err(|_| IngestError::Cas)?;
        for (segment, consumed, _) in terminal_segments {
            spool
                .acknowledge_segment(segment, consumed)
                .map_err(map_spool_ack)?;
        }
        Ok(())
    }
}

fn canonical_body(record: &SpoolRecord) -> Result<CaptureRecordBody, IngestError> {
    decode_validated_record_body(record)
        .map(|(body, _)| body)
        .map_err(|error| match error {
            evertrace_capture::SpoolFrameError::Corrupt => IngestError::IdentityMismatch,
            _ => IngestError::InvalidRecord,
        })
}

fn capture_is_purged(body: &CaptureRecordBody, purged: &BTreeSet<RepositoryId>) -> bool {
    body.repository_instance_id
        .is_some_and(|repository_id| purged.contains(&repository_id))
}

pub(crate) fn capture_event_drafts(
    verified: &crate::capture::VerifiedCapture,
    confirmed_prefix_digest: Option<String>,
    effective_config_hash: [u8; 32],
    algorithm_revision: &str,
) -> Result<Vec<JournalEventDraft>, IngestError> {
    capture_event_drafts_with_watermark(
        verified,
        confirmed_prefix_digest,
        effective_config_hash,
        algorithm_revision,
        None,
    )
}

fn verified_event_scope_and_kind(
    verified: &crate::capture::VerifiedCapture,
) -> (EventScope, SourceKind) {
    let scope = EventScope {
        repository_id: verified
            .body
            .repository_instance_id
            .map(|value| value.to_string()),
        worktree_id: verified
            .body
            .worktree_instance_id
            .map(|value| value.to_string()),
        task_id: verified.body.task_id.map(|value| value.to_string()),
        session_id: Some(verified.body.source_session_ref.clone()),
        ..EventScope::default()
    };
    let source_kind = match verified.body.source_role {
        SourceRole::User | SourceRole::Assistant | SourceRole::Tool | SourceRole::Host => {
            SourceKind::Hook
        }
        SourceRole::Imported => SourceKind::Import,
    };
    (scope, source_kind)
}

fn capture_event_drafts_with_watermark(
    verified: &crate::capture::VerifiedCapture,
    confirmed_prefix_digest: Option<String>,
    effective_config_hash: [u8; 32],
    algorithm_revision: &str,
    watermark: Option<SourceIngestWatermark>,
) -> Result<Vec<JournalEventDraft>, IngestError> {
    capture_event_drafts_inner(
        verified,
        confirmed_prefix_digest,
        effective_config_hash,
        algorithm_revision,
        watermark,
        true,
        true,
    )
}

fn capture_event_drafts_inner(
    verified: &crate::capture::VerifiedCapture,
    confirmed_prefix_digest: Option<String>,
    effective_config_hash: [u8; 32],
    algorithm_revision: &str,
    watermark: Option<SourceIngestWatermark>,
    emit_watermark: bool,
    emit_surface_dirty: bool,
) -> Result<Vec<JournalEventDraft>, IngestError> {
    let (scope, source_kind) = verified_event_scope_and_kind(verified);
    let mut payloads = Vec::new();
    if verified.body.source_revision_mode == SourceRevisionMode::Replacement {
        payloads.push(JournalPayload::SourceRevisionRecorded(
            SourceRevisionRecorded {
                source_instance_id: verified.body.source_instance_id.clone(),
                source_revision: verified.body.source_revision.clone(),
                previous_source_revision: verified.body.previous_source_revision.clone(),
                mode: verified.body.source_revision_mode,
                recorded_at_us: verified.body.recorded_at_us,
            },
        ));
    }
    payloads.push(JournalPayload::SourceReceiptRecorded(Box::new(
        verified.receipt.clone(),
    )));
    payloads.push(JournalPayload::SourceObservationRecorded(Box::new(
        verified.observation.clone(),
    )));
    if emit_watermark {
        let watermark = watermark.unwrap_or(SourceIngestWatermark {
            source_instance_id: verified.body.source_instance_id.clone(),
            source_revision: verified.body.source_revision.clone(),
            source_sequence: verified.body.source_sequence,
            confirmed_prefix_digest,
            earlier_prefix: None,
        });
        if watermark.source_instance_id != verified.body.source_instance_id
            || watermark.source_revision != verified.body.source_revision
        {
            return Err(IngestError::InvalidRecord);
        }
        payloads.push(JournalPayload::SourceIngestWatermark(watermark));
    }
    if let Some(surface) = verified.surface.clone() {
        payloads.push(JournalPayload::EvidenceSurfaceRecorded(Box::new(surface)));
    }
    if emit_surface_dirty {
        payloads.push(JournalPayload::DirtyTarget(DirtyTarget {
            target_kind: DirtyTargetKind::EvidenceSurface,
            target_id: verified.observation.source_observation_id.to_string(),
            algorithm_revision: algorithm_revision.to_owned(),
            source_watermark: verified.body.source_sequence,
        }));
    }
    if !evertrace_store::is_weak_session_import_observation(
        &verified.observation,
        &verified.receipt,
    ) {
        payloads.push(JournalPayload::DirtyTarget(DirtyTarget {
            target_kind: DirtyTargetKind::PhysicalNormalization,
            target_id: verified.observation.source_observation_id.to_string(),
            algorithm_revision: algorithm_revision.to_owned(),
            source_watermark: verified.body.source_sequence,
        }));
    }
    if verified.body.lifecycle.is_some() {
        payloads.push(JournalPayload::DirtyTarget(DirtyTarget {
            target_kind: DirtyTargetKind::CaptureReconciliation,
            target_id: verified.observation.source_observation_id.to_string(),
            algorithm_revision: algorithm_revision.to_owned(),
            source_watermark: verified.body.source_sequence,
        }));
    }
    let events = payloads
        .into_iter()
        .map(|payload| JournalEventDraft {
            occurred_at_us: verified.body.event_time_us,
            source_kind,
            scope: scope.clone(),
            causation_id: None,
            correlation_id: None,
            effective_config_hash,
            algorithm_revision: algorithm_revision.to_owned(),
            payload,
        })
        .collect();
    Ok(events)
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ConfirmedPrefixState {
    origin_fence: Option<u64>,
    committed_watermark: Option<SourceIngestWatermark>,
    exact: Option<BTreeMap<u64, ProjectedExactPrefix>>,
    local_exact: BTreeMap<u64, ProjectedExactPrefix>,
    local_end: u64,
    local_digest: Option<String>,
    prefix_end: u64,
    prefix_digest: Option<String>,
}

impl ConfirmedPrefixState {
    fn advance(
        &mut self,
        receipt: &evertrace_domain::evidence::SourceReceipt,
    ) -> Result<SourceIngestWatermark, IngestError> {
        let range = receipt
            .source_byte_range
            .as_ref()
            .ok_or(IngestError::InvalidRecord)?;
        if self
            .origin_fence
            .is_some_and(|fence| range.start < fence && range.end > fence)
        {
            return Err(IngestError::InvalidRecord);
        }
        let (end, previous) = if self.origin_fence.is_some_and(|fence| range.end <= fence) {
            (&mut self.prefix_end, &mut self.prefix_digest)
        } else {
            (&mut self.local_end, &mut self.local_digest)
        };
        if range.start != *end {
            return Err(IngestError::InvalidRecord);
        }
        let digest = confirmed_prefix_digest(
            receipt.source_instance_id.as_str(),
            receipt.source_revision.as_str(),
            range.start,
            range.end,
            previous.clone(),
            &receipt.cas_ref,
        )?;
        *end = range.end;
        *previous = Some(digest.clone());
        self.local_exact.insert(
            range.end,
            ProjectedExactPrefix {
                start: range.start,
                end: range.end,
                cas_ref: receipt.cas_ref.clone(),
                digest,
            },
        );
        Ok(SourceIngestWatermark {
            source_instance_id: receipt.source_instance_id.clone(),
            source_revision: receipt.source_revision.clone(),
            source_sequence: self.local_end,
            confirmed_prefix_digest: self.local_digest.clone(),
            earlier_prefix: self
                .origin_fence
                .map(|fence_byte| SourceImportEarlierPrefix {
                    fence_byte,
                    through_byte: self.prefix_end,
                    digest: self.prefix_digest.clone(),
                }),
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ProjectedExactPrefix {
    start: u64,
    end: u64,
    cas_ref: String,
    digest: String,
}

fn confirmed_prefix_from_watermark(
    watermark: Option<SourceIngestWatermark>,
    source_instance: &SourceInstanceId,
    source_revision: &SourceRevision,
    origin_fence: Option<u64>,
) -> Result<ConfirmedPrefixState, IngestError> {
    let Some(watermark) = watermark else {
        return Ok(ConfirmedPrefixState {
            origin_fence,
            committed_watermark: None,
            exact: None,
            local_exact: BTreeMap::new(),
            local_end: origin_fence.unwrap_or(0),
            local_digest: None,
            prefix_end: 0,
            prefix_digest: None,
        });
    };
    if &watermark.source_instance_id != source_instance
        || &watermark.source_revision != source_revision
    {
        return Err(IngestError::StoreCorrupt);
    }
    let origin_fence = match (&watermark.earlier_prefix, origin_fence) {
        (Some(prefix), Some(fence)) if prefix.fence_byte != fence => {
            return Err(IngestError::StoreCorrupt);
        }
        (Some(prefix), _) => Some(prefix.fence_byte),
        (None, value) => value,
    };
    let (local_end, local_digest, prefix_end, prefix_digest) = match origin_fence {
        Some(fence) => {
            let prefix = watermark
                .earlier_prefix
                .as_ref()
                .filter(|prefix| prefix.fence_byte == fence)
                .ok_or(IngestError::StoreCorrupt)?;
            let suffix_end = if watermark.confirmed_prefix_digest.is_some() {
                if watermark.source_sequence <= fence {
                    return Err(IngestError::StoreCorrupt);
                }
                watermark.source_sequence
            } else {
                if watermark.source_sequence != fence {
                    return Err(IngestError::StoreCorrupt);
                }
                fence
            };
            (
                suffix_end,
                watermark.confirmed_prefix_digest.clone(),
                prefix.through_byte,
                prefix.digest.clone(),
            )
        }
        None => {
            if watermark.earlier_prefix.is_some() || watermark.confirmed_prefix_digest.is_none() {
                return Err(IngestError::StoreCorrupt);
            }
            (
                watermark.source_sequence,
                watermark.confirmed_prefix_digest.clone(),
                0,
                None,
            )
        }
    };
    Ok(ConfirmedPrefixState {
        origin_fence,
        committed_watermark: Some(watermark),
        exact: None,
        local_exact: BTreeMap::new(),
        local_end,
        local_digest,
        prefix_end,
        prefix_digest,
    })
}

fn projected_exact_prefixes(
    snapshot: &ProjectionSnapshot,
    source_instance: &str,
    source_revision: &str,
    origin_fence: Option<u64>,
    watermark: &SourceIngestWatermark,
) -> Result<BTreeMap<u64, ProjectedExactPrefix>, IngestError> {
    let mut receipts = Vec::new();
    for row in snapshot
        .data_rows()
        .filter(|row| row.object_kind.as_deref() == Some("source_receipt"))
    {
        let payload: JournalPayload = serde_json::from_str(
            row.payload_json
                .as_deref()
                .ok_or(IngestError::StoreCorrupt)?,
        )
        .map_err(|_| IngestError::StoreCorrupt)?;
        let JournalPayload::SourceReceiptRecorded(receipt) = payload else {
            return Err(IngestError::StoreCorrupt);
        };
        if receipt.source_instance_id.as_str() != source_instance
            || receipt.source_revision.as_str() != source_revision
        {
            continue;
        }
        let range = receipt
            .source_byte_range
            .as_ref()
            .ok_or(IngestError::StoreCorrupt)?;
        if range.end != receipt.source_sequence || range.end <= range.start {
            return Err(IngestError::StoreCorrupt);
        }
        receipts.push((range.start, range.end, receipt.cas_ref.clone()));
    }
    if receipts.is_empty() {
        return Err(IngestError::StoreCorrupt);
    }
    receipts.sort_by_key(|(start, end, _)| (*end, *start));
    let mut prefix_cursor = 0_u64;
    let mut prefix_digest = None;
    let mut main_cursor = origin_fence.unwrap_or(0);
    let mut main_digest = None;
    let mut exact = BTreeMap::new();
    for (start, end, cas_ref) in receipts {
        let (cursor, previous) = match origin_fence {
            Some(fence) if end <= fence => (&mut prefix_cursor, &mut prefix_digest),
            Some(fence) if start >= fence => (&mut main_cursor, &mut main_digest),
            Some(_) => return Err(IngestError::StoreCorrupt),
            None if end <= watermark.source_sequence => (&mut main_cursor, &mut main_digest),
            None => return Err(IngestError::StoreCorrupt),
        };
        if start != *cursor {
            return Err(IngestError::StoreCorrupt);
        }
        let digest = confirmed_prefix_digest(
            source_instance,
            source_revision,
            start,
            end,
            previous.clone(),
            &cas_ref,
        )?;
        *cursor = end;
        *previous = Some(digest.clone());
        if exact
            .insert(
                end,
                ProjectedExactPrefix {
                    start,
                    end,
                    cas_ref,
                    digest: digest.clone(),
                },
            )
            .is_some()
        {
            return Err(IngestError::StoreCorrupt);
        }
    }
    match origin_fence {
        Some(fence) => {
            let prefix = watermark
                .earlier_prefix
                .as_ref()
                .filter(|prefix| prefix.fence_byte == fence)
                .ok_or(IngestError::StoreCorrupt)?;
            let suffix_end = if watermark.confirmed_prefix_digest.is_some() {
                watermark.source_sequence
            } else {
                fence
            };
            if prefix_cursor != prefix.through_byte
                || prefix_digest != prefix.digest
                || main_cursor != suffix_end
                || main_digest != watermark.confirmed_prefix_digest
            {
                return Err(IngestError::StoreCorrupt);
            }
        }
        None => {
            if main_cursor != watermark.source_sequence
                || main_digest != watermark.confirmed_prefix_digest
            {
                return Err(IngestError::StoreCorrupt);
            }
        }
    }
    Ok(exact)
}

pub(crate) fn confirmed_prefix_digest(
    source_instance: &str,
    source_revision: &str,
    start: u64,
    end: u64,
    previous: Option<String>,
    cas_ref: &str,
) -> Result<String, IngestError> {
    let digest = sha256(
        CONFIRMED_PREFIX_TAG,
        1,
        &CanonicalValue::Sequence(vec![
            CanonicalValue::String(source_instance.to_owned()),
            CanonicalValue::String(source_revision.to_owned()),
            CanonicalValue::Integer(i128::from(start)),
            CanonicalValue::Integer(i128::from(end)),
            previous.map_or(CanonicalValue::Null, CanonicalValue::String),
            CanonicalValue::String(cas_ref.to_owned()),
        ]),
    )
    .map_err(|_| IngestError::InvalidRecord)?;
    Ok(hex(&digest))
}

fn map_writer_error(error: WriterActorError) -> IngestError {
    match error {
        WriterActorError::IdempotencyConflict => IngestError::IdempotencyConflict,
        WriterActorError::StoreCorrupt => IngestError::StoreCorrupt,
        WriterActorError::StaleFrontier => IngestError::Busy,
        error => {
            tracing::warn!(target: "evertrace_lifecycle", ?error, "capture writer operation failed");
            IngestError::Store
        }
    }
}

fn map_spool(error: evertrace_capture::SpoolError) -> IngestError {
    if error == evertrace_capture::SpoolError::Busy {
        IngestError::Busy
    } else if error == evertrace_capture::SpoolError::RecoveryRequired {
        IngestError::Recovering
    } else {
        IngestError::Spool
    }
}

fn map_spool_ack(error: evertrace_capture::SpoolError) -> IngestError {
    if error == evertrace_capture::SpoolError::Busy {
        IngestError::Busy
    } else {
        IngestError::Acknowledgement
    }
}

fn map_maintenance_lock(error: evertrace_capture::CasError) -> IngestError {
    if error == evertrace_capture::CasError::LockBusy {
        IngestError::Busy
    } else {
        IngestError::Cas
    }
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum IngestError {
    #[error("capture spool is busy")]
    Busy,
    #[error("capture runtime snapshot is invalid")]
    Snapshot,
    #[error("capture spool is unavailable")]
    Spool,
    #[error("capture spool requires recovery")]
    Recovering,
    #[error("capture record is invalid")]
    InvalidRecord,
    #[error("capture record identity does not match its source tuple")]
    IdentityMismatch,
    #[error("capture CAS is unavailable")]
    Cas,
    #[error("capture CAS metadata does not match the record")]
    CasMismatch,
    #[error("evidence journal command conflicts with an existing command")]
    IdempotencyConflict,
    #[error("evidence store is corrupt")]
    StoreCorrupt,
    #[error("evidence store operation failed")]
    Store,
    #[error("sealed segment acknowledgement failed")]
    Acknowledgement,
}

#[cfg(test)]
mod tests {
    use super::*;
    use evertrace_capture::{
        CaptureRecordInput, DeviceKeyStore, MaintenanceFence, RUNTIME_SNAPSHOT_VERSION,
        RuntimeSnapshot, SpoolLimits, prepare_external_indexed_record,
    };
    use evertrace_domain::{
        evidence::{
            CaptureCompleteness, ContentTrust, CorrelationAdmission, EvidenceByteRange,
            EvidenceSourceKind, HostCorrelationEvidence, IdentityStrength, ObservationRole,
            SourceRevisionMode, SourceRole,
        },
        ids::CommandId,
    };
    use std::os::unix::fs::PermissionsExt;

    fn test_snapshot(root: &std::path::Path) -> RuntimeSnapshot {
        let limits = SpoolLimits {
            high_watermark_bytes: 2 * 1024 * 1024,
            low_watermark_bytes: 64 * 1024,
            max_main_files: 16,
            emergency_slots: 2,
        };
        RuntimeSnapshot {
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
        }
    }

    fn make_external_batch(
        snapshot: &RuntimeSnapshot,
        key: &evertrace_capture::DeviceKey,
    ) -> Vec<(SpoolRecord, Vec<u8>)> {
        let mut out = Vec::new();
        for idx in 0..4_u64 {
            let start = idx * 30;
            let end = start + 30;
            let surface_eligible = idx != 2;
            let role = if surface_eligible {
                ObservationRole::Message
            } else {
                ObservationRole::Other
            };
            let payload = format!(
                r#"{{"type":"event_msg","payload":{{"type":"user_message","message":"msg-{idx}"}}}}"#
            );
            let input = CaptureRecordInput {
                source_local_evidence: None,
                spool_record_id: Some(format!("ext-{idx}")),
                source_observation_id_hint: None,
                source_instance_id: "session-rollout:s-ing:s-ing".into(),
                source_revision: "rev-1".into(),
                source_record_identity: Some(format!("bytes:{start}-{end}")),
                identity_strength: Some(IdentityStrength::StableSourceSequence),
                source_kind: EvidenceSourceKind::CodexSessionJsonl,
                identity_domain: "codex-session-jsonl-v1".into(),
                source_ref: "session:s-ing".into(),
                session_ref: "s-ing".into(),
                turn_ref: None,
                tool_ref: None,
                source_sequence: end,
                source_sequence_origin: Some(0),
                task_id: None,
                repository_instance_id: None,
                worktree_instance_id: None,
                source_byte_range: Some(EvidenceByteRange { start, end }),
                source_revision_mode: SourceRevisionMode::Append,
                previous_source_revision: None,
                close_watermark: None,
                observation_role: role,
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
                    adapter_manifest_ref: "codex-session-import-v1".into(),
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
                surface_eligible,
                adapter_revision: 1,
                adapter_manifest_ref: "codex-session-import-v1".into(),
                eligible_event_manifest_ref: "codex-session-import-events-v1".into(),
                parser_revision: 2,
                canonicalization_revision: 1,
                event_time_us: Some(1_000 + idx as i64),
                event_time_provenance: None,
                raw_payload: payload.into_bytes(),
            };
            out.push(
                prepare_external_indexed_record(snapshot, key, input, CommandId::new_v7()).unwrap(),
            );
        }
        out
    }

    #[tokio::test]
    async fn direct_external_coalesced_batch_ingest_midstream_resume_and_surface_elision() {
        let dir_all =
            std::env::temp_dir().join(format!("evertrace-ing-all-{}", CommandId::new_v7()));
        std::os::unix::fs::DirBuilderExt::mode(std::fs::DirBuilder::new().recursive(true), 0o700)
            .create(&dir_all)
            .unwrap();
        let data_all = dir_all.join("data");
        std::fs::create_dir_all(&data_all).unwrap();
        std::fs::set_permissions(&data_all, std::fs::Permissions::from_mode(0o700)).unwrap();
        let snap_all = test_snapshot(&data_all);
        evertrace_capture::CasStore::open(snap_all.cas_dir.clone()).unwrap();
        let key_all = DeviceKeyStore::new(snap_all.device_key_dir.clone())
            .load_or_create()
            .unwrap();
        let records = make_external_batch(&snap_all, &key_all);
        let (writer_all, task_all) =
            crate::spawn_writer(crate::open_writer(&data_all).await.unwrap(), 8).unwrap();
        let fence_all = MaintenanceFence::open(&data_all).unwrap();
        let guard_all = fence_all.shared().unwrap();
        let ing_all =
            EvidenceIngestor::new(snap_all, writer_all.clone(), [3; 32], "ing-v1").unwrap();
        let prog_all = ing_all
            .ingest_direct_external_records(&records, &guard_all)
            .await
            .unwrap();
        assert_eq!(prog_all.committed_frames, 1);
        assert_eq!(prog_all.projected_surfaces, 3);
        drop(guard_all);

        let wm_all = writer_all
            .source_ingest_watermark(
                SourceInstanceId::parse("session-rollout:s-ing:s-ing").unwrap(),
                SourceRevision::parse("rev-1").unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(wm_all.source_sequence, 120);
        writer_all.shutdown().await.unwrap();
        task_all.await.unwrap().unwrap();

        // Verify EvidenceSurface DirtyTarget was elided for all weak session-import records,
        // including the unsurfaced record (idx = 2, surface_eligible = false).
        let journal_all = evertrace_store::JournalWriter::open(&data_all)
            .await
            .unwrap()
            .journal_rows()
            .await
            .unwrap();
        let surface_dirty_count = journal_all
            .iter()
            .filter(|row| {
                matches!(
                    row.payload(),
                    Ok(JournalPayload::DirtyTarget(d)) if d.target_kind == DirtyTargetKind::EvidenceSurface
                )
            })
            .count();
        assert_eq!(surface_dirty_count, 0);

        // Mid-stream resume across two fresh EvidenceIngestor instances must yield identical watermark.
        let dir_split =
            std::env::temp_dir().join(format!("evertrace-ing-split-{}", CommandId::new_v7()));
        std::os::unix::fs::DirBuilderExt::mode(std::fs::DirBuilder::new().recursive(true), 0o700)
            .create(&dir_split)
            .unwrap();
        let data_split = dir_split.join("data");
        std::fs::create_dir_all(&data_split).unwrap();
        std::fs::set_permissions(&data_split, std::fs::Permissions::from_mode(0o700)).unwrap();
        let snap_split = test_snapshot(&data_split);
        evertrace_capture::CasStore::open(snap_split.cas_dir.clone()).unwrap();
        let (writer_split, task_split) =
            crate::spawn_writer(crate::open_writer(&data_split).await.unwrap(), 8).unwrap();
        let fence_split = MaintenanceFence::open(&data_split).unwrap();
        let guard_split = fence_split.shared().unwrap();
        let ing_1 =
            EvidenceIngestor::new(snap_split.clone(), writer_split.clone(), [3; 32], "ing-v1")
                .unwrap();
        assert_eq!(
            ing_1
                .ingest_direct_external_records(&records[..2], &guard_split)
                .await
                .unwrap()
                .committed_frames,
            1
        );
        let ing_2 =
            EvidenceIngestor::new(snap_split, writer_split.clone(), [3; 32], "ing-v1").unwrap();
        assert_eq!(
            ing_2
                .ingest_direct_external_records(&records[2..], &guard_split)
                .await
                .unwrap()
                .committed_frames,
            1
        );
        drop(guard_split);

        let wm_split = writer_split
            .source_ingest_watermark(
                SourceInstanceId::parse("session-rollout:s-ing:s-ing").unwrap(),
                SourceRevision::parse("rev-1").unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(wm_all, wm_split);

        writer_split.shutdown().await.unwrap();
        task_split.await.unwrap().unwrap();
        std::fs::remove_dir_all(&dir_all).unwrap();
        std::fs::remove_dir_all(&dir_split).unwrap();
    }
}
