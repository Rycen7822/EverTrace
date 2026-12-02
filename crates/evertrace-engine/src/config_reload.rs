//! The single daemon configuration commit boundary: atomic temp-file fsync + rename,
//! single RuntimeSnapshot publish, and single ConfigReloadAudit(Applied | Rejected | RestartRequired).
use crate::{EngineService, WriterHandle};
use evertrace_capture::RuntimeSnapshot;
use evertrace_domain::{
    config::EffectiveConfig,
    ids::{CommandId, RequestId},
};
use evertrace_store::{
    ConfigAudit, ConfigReloadAudit, ConfigReloadOutcome, ConfigReloadSource, JournalCommand,
    JournalEventDraft, JournalPayload,
};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{Mutex, RwLock};

#[derive(Clone, Debug)]
pub struct ConfigReloadResult {
    pub active_hash: [u8; 32],
    pub pending_hash: Option<[u8; 32]>,
    pub outcome: ConfigReloadOutcome,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigReloadError {
    #[error("configuration input is unavailable or invalid")]
    Invalid,
    #[error("configuration file changed externally")]
    Conflict,
    #[error("configuration publication is busy")]
    Busy,
}

pub struct ConfigReloadService {
    engine: Arc<EngineService>,
    writer: WriterHandle,
    data_dir: PathBuf,
    config_path: PathBuf,
    admission: RwLock<()>,
    serial: Mutex<()>,
    observed: Mutex<Option<evertrace_capture::confined_read::ConfinedFile>>,
    pending: std::sync::Mutex<Option<[u8; 32]>>,
    #[cfg(test)]
    fault: std::sync::atomic::AtomicU8,
}

impl ConfigReloadService {
    pub fn new(
        engine: Arc<EngineService>,
        writer: WriterHandle,
        data_dir: PathBuf,
        config_path: PathBuf,
    ) -> Result<Self, ConfigReloadError> {
        evertrace_capture::CasStore::open(data_dir.join("cas"))
            .map_err(|_| ConfigReloadError::Invalid)?;
        Ok(Self {
            engine,
            writer,
            data_dir,
            config_path,
            admission: RwLock::new(()),
            serial: Mutex::new(()),
            observed: Mutex::new(None),
            pending: std::sync::Mutex::new(None),
            #[cfg(test)]
            fault: std::sync::atomic::AtomicU8::new(0),
        })
    }

    /// The read guard is held only while fixing this operation's immutable value.
    pub async fn admit(&self) -> Result<Arc<EffectiveConfig>, ConfigReloadError> {
        let _gate = self.admission.read().await;
        Ok(self.engine.effective_config())
    }

    pub(crate) async fn admit_job(
        &self,
    ) -> Result<Arc<crate::service::OperationConfig>, ConfigReloadError> {
        let _gate = self.admission.read().await;
        Ok(self.engine.operation_config())
    }

    /// Backup holds dispatch quiescence; serialize against reload and cue
    /// publication and verify all operational fields, not just the hash.
    pub async fn backup_runtime(
        &self,
        authority: &RuntimeSnapshot,
    ) -> Result<RuntimeSnapshot, ConfigReloadError> {
        let _serial = self.serial.lock().await;
        let config = self.admit().await?;
        let runtime = RuntimeSnapshot::load(&RuntimeSnapshot::snapshot_path(&self.data_dir))
            .map_err(|_| ConfigReloadError::Invalid)?;
        if runtime.data_dir().map_err(|_| ConfigReloadError::Invalid)? != self.data_dir
            || operation_runtime(authority, &config)?
                .sanitized_for_backup()
                .map_err(|_| ConfigReloadError::Invalid)?
                != runtime
                    .sanitized_for_backup()
                    .map_err(|_| ConfigReloadError::Invalid)?
        {
            return Err(ConfigReloadError::Invalid);
        }
        Ok(runtime)
    }

    /// Startup validates the config file, publishes the single RuntimeSnapshot,
    /// and emits one `Applied` audit record.
    pub async fn initialize_runtime(&self) -> Result<RuntimeSnapshot, ConfigReloadError> {
        let _serial = self.serial.lock().await;
        let config = self.engine.effective_config();
        let input = read_config(&self.config_path)?;
        let parsed = std::str::from_utf8(&input.bytes)
            .ok()
            .and_then(|text| EffectiveConfig::parse_toml(text).ok())
            .ok_or(ConfigReloadError::Invalid)?;
        if parsed.hash() != config.hash() {
            return Err(ConfigReloadError::Invalid);
        }
        let runtime = crate::recovery::prepare_recovery_runtime(&self.data_dir, &config, None)
            .map_err(|_| ConfigReloadError::Invalid)?;
        let previous_hash = {
            let current = self
                .writer
                .project_current(true)
                .await
                .map_err(|_| ConfigReloadError::Invalid)?;
            match current.other_row("runtime:config:current") {
                None => config.hash(),
                Some(row) => match row
                    .payload_json
                    .as_deref()
                    .and_then(|json| serde_json::from_str::<JournalPayload>(json).ok())
                {
                    Some(JournalPayload::ConfigAudit(audit)) if audit.is_applied() => {
                        audit.effective_config_hash
                    }
                    _ => return Err(ConfigReloadError::Invalid),
                },
            }
        };
        let applied = Self::prepare_audit(
            &config,
            previous_hash,
            ConfigReloadOutcome::Applied,
            ConfigReloadSource::Startup,
            None,
        )?;
        if read_config(&self.config_path)? != input {
            return Err(ConfigReloadError::Invalid);
        }
        runtime
            .publish(&RuntimeSnapshot::snapshot_path(&self.data_dir))
            .map_err(|_| ConfigReloadError::Invalid)?;
        self.commit_audit(applied).await?;
        *self.observed.lock().await = Some(input);
        Ok(runtime)
    }

    /// Poll the named file rather than an opened inode, so atomic replacement
    /// has exactly the same validation/commit path as an explicit reload.
    pub async fn watch_once(&self) -> Result<Option<ConfigReloadResult>, ConfigReloadError> {
        let _serial = self.serial.lock().await;
        let input = read_config(&self.config_path).ok();
        if *self.observed.lock().await == input {
            return Ok(None);
        }
        self.reload_inner(ConfigReloadSource::Watcher)
            .await
            .map(Some)
    }

    pub fn status(&self) -> ([u8; 32], Option<[u8; 32]>) {
        let active_hash = self.engine.operation_config().effective.hash();
        let pending_hash = *self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (active_hash, pending_hash)
    }

    /// Recall owns cues, not operational configuration. Merge only its cue
    /// update into the current file while serializing with configuration commits.
    pub(crate) async fn publish_recall_cues(
        &self,
        proposed: &RuntimeSnapshot,
    ) -> Result<RuntimeSnapshot, ConfigReloadError> {
        let _serial = self.serial.lock().await;
        let path = RuntimeSnapshot::snapshot_path(&self.data_dir);
        let mut current = RuntimeSnapshot::load(&path).map_err(|_| ConfigReloadError::Invalid)?;
        if current.generation != proposed.generation
            || current.recall_cue_gate != proposed.recall_cue_gate
            || current.recall_cue_adapter_manifest_id != proposed.recall_cue_adapter_manifest_id
        {
            return Err(ConfigReloadError::Invalid);
        }
        current.recall_cues.clone_from(&proposed.recall_cues);
        current.validate().map_err(|_| ConfigReloadError::Invalid)?;
        current
            .publish(&path)
            .map_err(|_| ConfigReloadError::Invalid)?;
        Ok(current)
    }

    pub async fn reload(
        &self,
        source: ConfigReloadSource,
    ) -> Result<ConfigReloadResult, ConfigReloadError> {
        self.reload_with_request_id(source, None).await
    }

    pub async fn reload_with_request_id(
        &self,
        source: ConfigReloadSource,
        request_id: Option<RequestId>,
    ) -> Result<ConfigReloadResult, ConfigReloadError> {
        let _serial = self.serial.lock().await;
        if let Some(replayed) = self.replayed_audit(request_id).await? {
            return Ok(replayed);
        }
        self.reload_inner_with_request_id(source, request_id).await
    }

    pub fn read_editable(&self) -> Result<(String, String), ConfigReloadError> {
        let file = read_config(&self.config_path)?;
        if file.bytes.len() > 128 * 1024 {
            return Err(ConfigReloadError::Invalid);
        }
        let hash = config_file_hash(&file.bytes)?;
        let source = String::from_utf8(file.bytes).map_err(|_| ConfigReloadError::Invalid)?;
        Ok((source, hash))
    }

    pub async fn write_optimistic_with_source(
        &self,
        source: &str,
        expected_hash: &str,
        reload_source: ConfigReloadSource,
        request_id: Option<RequestId>,
    ) -> Result<ConfigReloadResult, ConfigReloadError> {
        let _serial = self.serial.lock().await;
        if let Some(replayed) = self.replayed_audit(request_id).await? {
            return Ok(replayed);
        }
        if source.len() > 128 * 1024 || EffectiveConfig::parse_toml(source).is_err() {
            return Err(ConfigReloadError::Invalid);
        }
        let previous = read_config(&self.config_path)?;
        if config_file_hash(&previous.bytes)? != expected_hash {
            return Err(ConfigReloadError::Conflict);
        }
        use std::{fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt};
        let parent_path = self
            .config_path
            .parent()
            .ok_or(ConfigReloadError::Invalid)?;
        let parent = evertrace_capture::ConfinedRoot::open(parent_path)
            .map_err(|_| ConfigReloadError::Invalid)?;
        let name = self
            .config_path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(ConfigReloadError::Invalid)?;
        let tmp_path = parent_path.join(format!(".{name}.{}.tmp", CommandId::new_v7()));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|_| ConfigReloadError::Invalid)?;
        let prepared = (|| {
            file.write_all(source.as_bytes())
                .and_then(|_| file.sync_all())
                .map_err(|_| ConfigReloadError::Invalid)?;
            parent
                .revalidate_stable()
                .map_err(|_| ConfigReloadError::Invalid)?;
            if read_config(&self.config_path)? != previous {
                return Err(ConfigReloadError::Conflict);
            }
            Ok(())
        })();
        drop(file);
        if let Err(error) = prepared {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(error);
        }
        if std::fs::rename(&tmp_path, &self.config_path).is_err() {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ConfigReloadError::Invalid);
        }
        let _ = std::fs::File::open(parent_path).and_then(|dir| dir.sync_all());
        self.reload_inner_with_request_id(reload_source, request_id)
            .await
    }

    async fn replayed_audit(
        &self,
        request_id: Option<RequestId>,
    ) -> Result<Option<ConfigReloadResult>, ConfigReloadError> {
        let Some(request_id) = request_id else {
            return Ok(None);
        };
        let command_id =
            CommandId::from_uuid(request_id.as_uuid()).map_err(|_| ConfigReloadError::Invalid)?;
        let Some(committed) = self
            .writer
            .committed_command(command_id)
            .await
            .map_err(|_| ConfigReloadError::Invalid)?
        else {
            return Ok(None);
        };
        let [JournalPayload::ConfigAudit(audit)] = committed.payloads.as_slice() else {
            return Err(ConfigReloadError::Invalid);
        };
        let Some(detail) = &audit.reload else {
            return Err(ConfigReloadError::Invalid);
        };
        let (active_hash, pending_hash) = match detail.outcome {
            ConfigReloadOutcome::Applied => (audit.effective_config_hash, None),
            ConfigReloadOutcome::RestartRequired => (
                self.engine.operation_config().effective.hash(),
                Some(audit.effective_config_hash),
            ),
            ConfigReloadOutcome::Prepared | ConfigReloadOutcome::Rejected => {
                (self.engine.operation_config().effective.hash(), None)
            }
        };
        Ok(Some(ConfigReloadResult {
            active_hash,
            pending_hash,
            outcome: detail.outcome,
        }))
    }

    async fn reload_inner(
        &self,
        source: ConfigReloadSource,
    ) -> Result<ConfigReloadResult, ConfigReloadError> {
        self.reload_inner_with_request_id(source, None).await
    }

    async fn reload_inner_with_request_id(
        &self,
        source: ConfigReloadSource,
        request_id: Option<RequestId>,
    ) -> Result<ConfigReloadResult, ConfigReloadError> {
        let old_operation = self.engine.operation_config();
        let old = Arc::clone(&old_operation.effective);
        *self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        let input = read_config(&self.config_path);
        let candidate = input.as_ref().ok().and_then(|bytes| {
            std::str::from_utf8(&bytes.bytes)
                .ok()
                .and_then(|text| EffectiveConfig::parse_toml(text).ok())
        });
        let Some(candidate) = candidate else {
            self.audit(
                &old,
                old.hash(),
                ConfigReloadOutcome::Rejected,
                source,
                request_id,
            )
            .await?;
            *self.observed.lock().await = input.ok();
            return Ok(ConfigReloadResult {
                active_hash: old.hash(),
                pending_hash: None,
                outcome: ConfigReloadOutcome::Rejected,
            });
        };
        let bytes = input?;
        let candidate = Arc::new(candidate);
        if candidate.config().runtime.data_dir != old.config().runtime.data_dir {
            self.audit(
                &candidate,
                old.hash(),
                ConfigReloadOutcome::RestartRequired,
                source,
                request_id,
            )
            .await?;
            *self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(candidate.hash());
            *self.observed.lock().await = Some(bytes);
            return Ok(ConfigReloadResult {
                active_hash: old.hash(),
                pending_hash: Some(candidate.hash()),
                outcome: ConfigReloadOutcome::RestartRequired,
            });
        }
        let path = RuntimeSnapshot::snapshot_path(&self.data_dir);
        let previous_runtime =
            RuntimeSnapshot::load(&path).map_err(|_| ConfigReloadError::Invalid)?;
        let runtime = operation_runtime(&previous_runtime, &candidate)?;
        let prepared = self
            .engine
            .prepare_config(Arc::clone(&candidate))
            .map_err(|_| ConfigReloadError::Invalid)?;
        let applied = Self::prepare_audit(
            &candidate,
            old.hash(),
            ConfigReloadOutcome::Applied,
            source,
            request_id,
        )?;
        let gate = self.admission.write().await;
        if read_config(&self.config_path)? != bytes {
            return Err(ConfigReloadError::Conflict);
        }
        if runtime.publish(&path).is_err() {
            return Err(ConfigReloadError::Invalid);
        }
        self.engine.apply_config(prepared);
        if let Err(err) = self.commit_audit(applied).await {
            let _ = previous_runtime.publish(&path);
            self.engine.apply_config(old_operation);
            let _ = self
                .audit(
                    &candidate,
                    old.hash(),
                    ConfigReloadOutcome::Rejected,
                    source,
                    None,
                )
                .await;
            return Err(err);
        }
        self.engine.finish_config_commit();
        *self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        drop(gate);
        *self.observed.lock().await = Some(bytes);
        Ok(ConfigReloadResult {
            active_hash: candidate.hash(),
            pending_hash: None,
            outcome: ConfigReloadOutcome::Applied,
        })
    }

    async fn audit(
        &self,
        candidate: &EffectiveConfig,
        previous_config_hash: [u8; 32],
        outcome: ConfigReloadOutcome,
        source: ConfigReloadSource,
        request_id: Option<RequestId>,
    ) -> Result<(), ConfigReloadError> {
        self.commit_audit(Self::prepare_audit(
            candidate,
            previous_config_hash,
            outcome,
            source,
            request_id,
        )?)
        .await
    }

    fn prepare_audit(
        candidate: &EffectiveConfig,
        previous_config_hash: [u8; 32],
        outcome: ConfigReloadOutcome,
        source: ConfigReloadSource,
        request_id: Option<RequestId>,
    ) -> Result<(JournalCommand, i64, JournalPayload), ConfigReloadError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|v| i64::try_from(v.as_micros()).ok())
            .ok_or(ConfigReloadError::Invalid)?;
        let command_id = match request_id {
            Some(id) => {
                CommandId::from_uuid(id.as_uuid()).map_err(|_| ConfigReloadError::Invalid)?
            }
            None => CommandId::new_v7(),
        };
        let payload = JournalPayload::ConfigAudit(ConfigAudit {
            config_version: candidate.config().config_version,
            effective_config_hash: candidate.hash(),
            reload: Some(ConfigReloadAudit {
                previous_config_hash,
                outcome,
                source,
                actor: format!("uid:{}", rustix::process::getuid().as_raw()),
            }),
        });
        let command = JournalCommand::new(
            command_id,
            vec![JournalEventDraft::runtime(
                now,
                previous_config_hash,
                "config-reload-v1",
                payload.clone(),
            )],
        )
        .map_err(|_| ConfigReloadError::Invalid)?;
        Ok((command, now, payload))
    }

    async fn commit_audit(
        &self,
        (command, _, payload): (JournalCommand, i64, JournalPayload),
    ) -> Result<(), ConfigReloadError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|value| i64::try_from(value.as_micros()).ok())
            .ok_or(ConfigReloadError::Invalid)?;
        let mut events = command.events().to_vec();
        for event in &mut events {
            event.occurred_at_us = now;
        }
        let command = JournalCommand::new(command.command_id(), events)
            .map_err(|_| ConfigReloadError::Invalid)?;
        #[cfg(test)]
        let applied = matches!(
            &payload,
            JournalPayload::ConfigAudit(audit)
                if audit
                    .reload
                    .as_ref()
                    .is_some_and(|detail| detail.outcome == ConfigReloadOutcome::Applied)
        );
        #[cfg(test)]
        if applied && self.fault.load(std::sync::atomic::Ordering::Relaxed) == 1 {
            return Err(ConfigReloadError::Invalid);
        }
        let id = command.command_id();
        let acknowledged = self.writer.commit(command, now).await.is_ok();
        #[cfg(test)]
        let acknowledged = acknowledged
            && !(applied && self.fault.load(std::sync::atomic::Ordering::Relaxed) == 2);
        if acknowledged {
            return Ok(());
        }
        match self.writer.committed_command(id).await {
            Ok(Some(committed)) if committed.payloads == [payload] => Ok(()),
            _ => Err(ConfigReloadError::Invalid),
        }
    }
}

fn config_file_hash(bytes: &[u8]) -> Result<String, ConfigReloadError> {
    evertrace_capture::cas::copy_exact_sha256_hex(
        &mut std::io::Cursor::new(bytes),
        &mut std::io::sink(),
        bytes.len() as u64,
    )
    .map_err(|_| ConfigReloadError::Invalid)
}

pub(crate) fn operation_runtime(
    authority: &RuntimeSnapshot,
    config: &EffectiveConfig,
) -> Result<RuntimeSnapshot, ConfigReloadError> {
    let settings = crate::RecoveryRuntimeSettings::compile(config, None, authority.generation)
        .map_err(|_| ConfigReloadError::Invalid)?;
    let mut runtime = authority.clone();
    runtime.effective_config_hash = config.hash();
    runtime.recovery_preflight_timeout_ms = settings.capture_timeout_ms;
    runtime.recovery_max_bundle_bytes = settings.max_bundle_bytes;
    runtime.recovery_max_untracked_file_bytes = settings.max_untracked_file_bytes;
    runtime.recovery_max_untracked_total_bytes = settings.max_untracked_total_bytes;
    runtime.validate().map_err(|_| ConfigReloadError::Invalid)?;
    Ok(runtime)
}

fn read_config(
    path: &Path,
) -> Result<evertrace_capture::confined_read::ConfinedFile, ConfigReloadError> {
    use evertrace_capture::confined_read::{ConfinedReadLimits, ConfinedRoot};
    let root = ConfinedRoot::open(path.parent().ok_or(ConfigReloadError::Invalid)?)
        .map_err(|_| ConfigReloadError::Invalid)?;
    root.read(
        Path::new(path.file_name().ok_or(ConfigReloadError::Invalid)?),
        ConfinedReadLimits {
            single_file_remaining: 1 << 20,
            untracked_total_remaining: 1 << 20,
            bundle_remaining: 1 << 20,
            deadline: Instant::now() + Duration::from_secs(1),
        },
    )
    .map_err(|_| ConfigReloadError::Invalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::sync::atomic::Ordering;

    #[tokio::test]
    async fn atomic_reload_rolls_back_without_bricking_and_emits_no_prepared_audits() {
        let root = std::env::temp_dir().join(format!("evertrace-reload-{}", CommandId::new_v7()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let data = root.join("data");
        let path = root.join("config.toml");
        let mut initial = EffectiveConfig::default().config().clone();
        initial.runtime.data_dir = data.to_str().unwrap().into();
        let initial = EffectiveConfig::new(initial).unwrap();
        std::fs::write(&path, initial.to_toml().unwrap()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let engine = Arc::new(
            EngineService::from_toml(&initial.to_toml().unwrap(), crate::RuntimeMode::Normal)
                .unwrap(),
        );
        let (writer, task) =
            crate::spawn_writer(crate::open_writer(&data).await.unwrap(), 8).unwrap();
        let reload = ConfigReloadService::new(
            Arc::clone(&engine),
            writer.clone(),
            data.clone(),
            path.clone(),
        )
        .unwrap();
        let authority = reload.initialize_runtime().await.unwrap();
        assert_eq!(reload.backup_runtime(&authority).await.unwrap(), authority);

        let mut changed = initial.config().clone();
        changed.search.get_token_budget = 17;
        let changed = EffectiveConfig::new(changed).unwrap();
        std::fs::write(&path, changed.to_toml().unwrap()).unwrap();

        // Audit commit failure rolls back runtime snapshot & engine config without bricking daemon.
        reload.fault.store(1, Ordering::Relaxed);
        assert!(matches!(
            reload.reload(ConfigReloadSource::Cli).await,
            Err(ConfigReloadError::Invalid)
        ));
        assert_eq!(reload.admit().await.unwrap().hash(), initial.hash());
        assert_eq!(
            RuntimeSnapshot::load(&RuntimeSnapshot::snapshot_path(&data))
                .unwrap()
                .effective_config_hash,
            initial.hash()
        );

        // Lost-ack replay succeeds and applies the new config atomically.
        reload.fault.store(2, Ordering::Relaxed);
        assert_eq!(
            reload
                .reload(ConfigReloadSource::Cli)
                .await
                .unwrap()
                .outcome,
            ConfigReloadOutcome::Applied
        );
        assert_eq!(reload.admit().await.unwrap().hash(), changed.hash());

        // Watcher queued behind an explicit reload sees the already-committed file as no-op.
        {
            let serial = reload.serial.lock().await;
            std::fs::write(&path, changed.to_toml().unwrap()).unwrap();
            let watching = reload.watch_once();
            tokio::pin!(watching);
            assert!(
                tokio::time::timeout(Duration::from_millis(20), &mut watching)
                    .await
                    .is_err()
            );
            reload.reload_inner(ConfigReloadSource::Cli).await.unwrap();
            let frontier = writer.project().await.unwrap().frontier;
            drop(serial);
            assert!(watching.await.unwrap().is_none());
            assert_eq!(writer.project().await.unwrap().frontier, frontier);
        }

        // Verify zero Prepared 2PC audit rows exist in the journal.
        let rows = evertrace_store::StoreReadHandle::open_read_only(&data)
            .await
            .unwrap()
            .journal_rows()
            .await
            .unwrap();
        for row in rows {
            if let Ok(JournalPayload::ConfigAudit(audit)) = serde_json::from_str(&row.payload_json)
            {
                assert_ne!(audit.reload.unwrap().outcome, ConfigReloadOutcome::Prepared);
            }
        }
        writer.shutdown().await.unwrap();
        task.await.unwrap().unwrap();
        drop(reload);
        std::fs::remove_dir_all(root).unwrap();
    }
}
