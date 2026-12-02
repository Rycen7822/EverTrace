//! Deterministic destructive classification, capture, and supervised recovery.

use evertrace_domain::repository::{RecoveryOmission, WorktreeSnapshot};
use evertrace_store::StoreError;
use thiserror::Error;

pub const RECOVERY_ALGORITHM_REVISION: &str = "s16_recovery_v1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostCanaryDiagnostic {
    pub status: HostCanaryStatus,
    pub native_delivery_observed: bool,
    pub mcp_claim_consumed: bool,
    pub capture_receipt_observed: bool,
}

impl HostCanaryDiagnostic {
    /// This proves only the observed delivery and binding mechanisms, never
    /// CaptureComplete, unique execution lanes, recovery, policy or @due.
    pub fn installed_path_observed(&self) -> bool {
        self.status == HostCanaryStatus::Observed
            && self.native_delivery_observed
            && self.mcp_claim_consumed
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostCanaryStatus {
    NotRun,
    Running,
    Unavailable,
    BudgetExceeded,
    EvidenceMissing,
    TimedOut,
    IdentityChanged,
    Interrupted,
    Observed,
}
pub struct HostCanaryRequest {
    pub host_executable: String,
    pub host_config: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegisteredHostInfo {
    pub host_id: String,
    pub label: String,
    pub wiring_verified: bool,
}

const REGISTERED_CODEX_HOST_ID: &str = "codex_installed";

fn managed_default_host_config() -> Option<std::path::PathBuf> {
    let home = std::env::var_os("CODEX_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|value| std::path::PathBuf::from(value).join(".codex"))
        })?;
    home.is_absolute().then(|| home.join("config.toml"))
}

/// One process-local installed-path probe. Its evaluated report is for current
/// diagnostics/checks only; it never modifies pinned/runtime capability gates.
#[derive(Clone)]
pub struct HostCanaryService {
    writer: crate::WriterHandle,
    data_root: std::path::PathBuf,
    config_path: std::path::PathBuf,
    config_hash: [u8; 32],
    bindings: crate::McpBindingAuthority,
    running: std::sync::Arc<tokio::sync::Mutex<()>>,
    current: std::sync::Arc<std::sync::Mutex<Option<CurrentCanary>>>,
}

struct CurrentCanary {
    identity: Option<CanaryIdentity>,
    diagnostic: HostCanaryDiagnostic,
}

#[cfg(test)]
mod canary_evidence_tests {
    use super::*;

    #[test]
    fn observed_diagnostic_requires_delivery_and_binding() {
        let mut diagnostic = canary_diagnostic(HostCanaryStatus::Observed);
        diagnostic.native_delivery_observed = true;
        assert!(!diagnostic.installed_path_observed());
        diagnostic.mcp_claim_consumed = true;
        assert!(diagnostic.installed_path_observed());
        diagnostic.status = HostCanaryStatus::EvidenceMissing;
        assert!(!diagnostic.installed_path_observed());
        assert_eq!(
            canary_timeout(),
            canary_diagnostic(HostCanaryStatus::TimedOut)
        );
    }
}

#[derive(Clone)]
struct CanaryIdentity {
    files: Vec<(std::path::PathBuf, [u64; 7])>,
    directories: Vec<(std::path::PathBuf, u64, u64)>,
    hook: std::path::PathBuf,
    generation: u64,
    wiring_hash: String,
    data: std::path::PathBuf,
    config: std::path::PathBuf,
    host: std::path::PathBuf,
}

fn canary_file_identity(path: &std::path::Path) -> Option<[u64; 7]> {
    use std::os::unix::fs::MetadataExt;
    if !path.is_absolute() {
        return None;
    }
    for parent in path.parent()?.ancestors() {
        let metadata = std::fs::symlink_metadata(parent).ok()?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return None;
        }
    }
    let file = evertrace_capture::open_regular_nofollow(path).ok()?;
    let value = file.metadata().ok()?;
    Some([
        value.dev(),
        value.ino(),
        value.len(),
        value.mtime() as u64,
        value.mtime_nsec() as u64,
        value.ctime() as u64,
        value.ctime_nsec() as u64,
    ])
}

impl CanaryIdentity {
    fn capture(
        data: &std::path::Path,
        config: &std::path::Path,
        request: &HostCanaryRequest,
    ) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;
        let targets = evertrace_codex::install::installed_wiring_targets(
            data,
            config,
            std::path::Path::new(&request.host_config),
        )
        .ok()?;
        let runtime_path = evertrace_capture::RuntimeSnapshot::snapshot_path(data);
        let generation = evertrace_capture::RuntimeSnapshot::load(&runtime_path)
            .ok()?
            .generation;
        let hook = targets.hook.clone();
        let paths = vec![
            targets.cli,
            targets.hook,
            config.to_owned(),
            std::path::PathBuf::from(&request.host_config),
            std::path::PathBuf::from(&request.host_executable),
            runtime_path,
        ];
        let mut directories = Vec::new();
        for path in &paths {
            let parent = path.parent()?;
            let metadata = std::fs::symlink_metadata(parent).ok()?;
            directories.push((parent.to_owned(), metadata.dev(), metadata.ino()));
        }
        directories.sort();
        directories.dedup();
        let files = paths
            .into_iter()
            .map(|path| Some((path.clone(), canary_file_identity(&path)?)))
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            files,
            directories,
            hook,
            generation,
            wiring_hash: targets.wiring_hash,
            data: data.to_owned(),
            config: config.to_owned(),
            host: request.host_config.clone().into(),
        })
    }

    fn wiring_valid(&self) -> bool {
        self.valid()
            && evertrace_codex::install::installed_wiring_hash(&self.data, &self.config, &self.host)
                .is_ok_and(|(_, hash)| hash == self.wiring_hash)
            && self.valid()
    }

    fn valid(&self) -> bool {
        use std::os::unix::fs::MetadataExt;
        self.files
            .iter()
            .all(|(path, expected)| canary_file_identity(path).as_ref() == Some(expected))
            && self.directories.iter().all(|(path, device, inode)| {
                std::fs::symlink_metadata(path).is_ok_and(|metadata| {
                    metadata.is_dir()
                        && !metadata.file_type().is_symlink()
                        && metadata.dev() == *device
                        && metadata.ino() == *inode
                })
            })
    }
}

fn canary_diagnostic(status: HostCanaryStatus) -> HostCanaryDiagnostic {
    HostCanaryDiagnostic {
        status,
        native_delivery_observed: false,
        mcp_claim_consumed: false,
        capture_receipt_observed: false,
    }
}

fn canary_timeout() -> HostCanaryDiagnostic {
    canary_diagnostic(HostCanaryStatus::TimedOut)
}

struct SmokeDirGuard {
    service: HostCanaryService,
    directory: std::path::PathBuf,
    directory_identity: (u64, u64),
    completed: bool,
}

impl Drop for SmokeDirGuard {
    fn drop(&mut self) {
        use std::os::unix::fs::MetadataExt;
        if !self.completed
            && let Ok(mut current) = self.service.current.lock()
            && let Some(current) = current.as_mut()
        {
            current.diagnostic = canary_diagnostic(HostCanaryStatus::Interrupted);
        }
        if std::fs::symlink_metadata(&self.directory).is_ok_and(|value| {
            value.is_dir()
                && !value.file_type().is_symlink()
                && (value.dev(), value.ino()) == self.directory_identity
        }) && let Err(error) = std::fs::remove_dir_all(&self.directory)
        {
            tracing::warn!(
                path = %self.directory.display(),
                %error,
                "smoke workspace cleanup failed"
            );
        }
    }
}

impl HostCanaryService {
    pub fn new(
        writer: crate::WriterHandle,
        data_root: std::path::PathBuf,
        config_path: std::path::PathBuf,
        config_hash: [u8; 32],
        bindings: crate::McpBindingAuthority,
    ) -> Self {
        Self {
            writer,
            data_root,
            config_path,
            config_hash,
            bindings,
            running: Default::default(),
            current: Default::default(),
        }
    }

    /// Keep the shared probe/result identity while fixing this operation's config.
    pub fn for_config(&self, config: &evertrace_domain::config::EffectiveConfig) -> Self {
        let mut operation = self.clone();
        operation.config_hash = config.hash();
        operation
    }

    pub fn current(&self) -> Option<HostCanaryDiagnostic> {
        let mut current = self.current.lock().ok()?;
        let current = current.as_mut()?;
        if current
            .identity
            .as_ref()
            .is_some_and(|identity| !identity.valid())
        {
            current.diagnostic = canary_diagnostic(HostCanaryStatus::IdentityChanged);
        }
        Some(current.diagnostic.clone())
    }

    /// Lists registered hosts using Native wiring verification without probing children or providers.
    pub fn registered_hosts(&self) -> Vec<RegisteredHostInfo> {
        let wiring_verified = managed_default_host_config().is_some_and(|host_config| {
            evertrace_codex::install::inventory_wiring_locators(
                &self.data_root,
                &self.config_path,
                &host_config,
            )
            .is_ok()
        });
        vec![RegisteredHostInfo {
            host_id: REGISTERED_CODEX_HOST_ID.into(),
            label: "Codex (受管接入)".into(),
            wiring_verified,
        }]
    }

    pub async fn run_registered(&self, host_id: &str) -> Result<HostCanaryDiagnostic, ()> {
        if host_id != REGISTERED_CODEX_HOST_ID {
            return Err(());
        }
        let Some(host_config) = managed_default_host_config() else {
            return Ok(canary_diagnostic(HostCanaryStatus::Unavailable));
        };
        let Ok((_, host_executable)) = evertrace_codex::install::inventory_wiring_locators(
            &self.data_root,
            &self.config_path,
            &host_config,
        ) else {
            return Ok(canary_diagnostic(HostCanaryStatus::Unavailable));
        };
        Ok(self
            .run(HostCanaryRequest {
                host_executable: host_executable.to_string_lossy().into_owned(),
                host_config: host_config.to_string_lossy().into_owned(),
            })
            .await)
    }

    pub async fn run(&self, request: HostCanaryRequest) -> HostCanaryDiagnostic {
        let Ok(_permit) = self.running.try_lock() else {
            return canary_diagnostic(HostCanaryStatus::Running);
        };
        let budget = std::time::Duration::from_secs(10);
        let result = tokio::time::timeout(budget, self.run_inner(request))
            .await
            .unwrap_or_else(|_| canary_timeout());
        if let Ok(mut current) = self.current.lock() {
            if let Some(stored) = current.as_mut() {
                stored.diagnostic = result.clone();
            } else {
                // A failed preflight is still the current attempt, not NotRun.
                *current = Some(CurrentCanary {
                    identity: None,
                    diagnostic: result.clone(),
                });
            }
        }
        result
    }

    async fn run_inner(&self, request: HostCanaryRequest) -> HostCanaryDiagnostic {
        use HostCanaryStatus as Status;
        use std::{
            io::Read,
            os::unix::fs::{DirBuilderExt, MetadataExt},
            time::Duration,
        };
        if let Ok(mut current) = self.current.lock() {
            *current = None;
        }
        let host_config = std::path::Path::new(&request.host_config);
        if !std::path::Path::new(&request.host_executable).is_absolute()
            || request.host_executable.len() > 4096
            || request.host_config.len() > 4096
            || !host_config.is_absolute()
            || host_config
                .file_name()
                .is_none_or(|name| name != "config.toml")
        {
            return canary_diagnostic(Status::Unavailable);
        }
        if !evertrace_codex::probe_install_host(
            std::path::Path::new(&request.host_executable),
            host_config.parent().unwrap(),
        )
        .is_ok_and(|probe| probe.hooks_enabled)
        {
            return canary_diagnostic(Status::Unavailable);
        }
        let Some(identity) = CanaryIdentity::capture(&self.data_root, &self.config_path, &request)
        else {
            return canary_diagnostic(Status::Unavailable);
        };
        let config_current = (|| {
            let file = evertrace_capture::open_regular_nofollow(&self.config_path).ok()?;
            let mut source = String::new();
            file.take(1024 * 1024 + 1)
                .read_to_string(&mut source)
                .ok()?;
            if source.len() > 1024 * 1024 {
                return None;
            }
            let config = evertrace_domain::config::EffectiveConfig::parse_toml(&source).ok()?;
            let runtime = evertrace_capture::RuntimeSnapshot::load(
                &evertrace_capture::RuntimeSnapshot::snapshot_path(&self.data_root),
            )
            .ok()?;
            Some(
                config.hash() == self.config_hash
                    && runtime.effective_config_hash == self.config_hash,
            )
        })()
        .unwrap_or(false);
        if !config_current || !identity.valid() {
            return canary_diagnostic(Status::IdentityChanged);
        }
        if self.writer.project().await.is_err() {
            return canary_diagnostic(Status::Unavailable);
        }
        let nonce = evertrace_domain::revision::RevisionId::new_v7().to_string();
        let directory = self
            .data_root
            .join("runtime")
            .join(format!("smoke-{nonce}"));
        if std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .is_err()
        {
            return canary_diagnostic(Status::Unavailable);
        }
        let Ok(metadata) = std::fs::symlink_metadata(&directory) else {
            return canary_diagnostic(Status::Unavailable);
        };
        let mut guard = SmokeDirGuard {
            service: self.clone(),
            directory: directory.clone(),
            directory_identity: (metadata.dev(), metadata.ino()),
            completed: false,
        };
        if let Ok(mut current) = self.current.lock() {
            *current = Some(CurrentCanary {
                identity: Some(identity.clone()),
                diagnostic: canary_diagnostic(Status::Running),
            });
        }
        let native_delivery = self
            .run_local_hook_smoke(&identity, &directory, &nonce, Duration::from_secs(5))
            .await;
        let mcp_claim_consumed = self.verify_binding_roundtrip(&directory, &nonce);
        let result = if !identity.wiring_valid() {
            canary_diagnostic(Status::IdentityChanged)
        } else {
            match native_delivery {
                Ok(true) if mcp_claim_consumed => HostCanaryDiagnostic {
                    status: Status::Observed,
                    native_delivery_observed: true,
                    mcp_claim_consumed: true,
                    capture_receipt_observed: false,
                },
                Ok(observed) => HostCanaryDiagnostic {
                    status: Status::EvidenceMissing,
                    native_delivery_observed: observed,
                    mcp_claim_consumed,
                    capture_receipt_observed: false,
                },
                Err(status) => canary_diagnostic(status),
            }
        };
        if let Ok(mut current) = self.current.lock() {
            *current = Some(CurrentCanary {
                identity: Some(identity),
                diagnostic: result.clone(),
            });
        }
        guard.completed = true;
        result
    }

    async fn run_local_hook_smoke(
        &self,
        identity: &CanaryIdentity,
        directory: &std::path::Path,
        nonce: &str,
        timeout: std::time::Duration,
    ) -> Result<bool, HostCanaryStatus> {
        use std::{
            io::Write,
            os::unix::fs::DirBuilderExt,
            process::{Command, Stdio},
            time::{Duration, Instant},
        };
        struct ChildKillOnDrop(Option<std::process::Child>);
        impl Drop for ChildKillOnDrop {
            fn drop(&mut self) {
                if let Some(mut child) = self.0.take() {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }
        let smoke_data = directory.join("data");
        if std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&smoke_data)
            .is_err()
            || std::fs::DirBuilder::new()
                .mode(0o700)
                .create(smoke_data.join("runtime"))
                .is_err()
            || evertrace_capture::DeviceKeyStore::new(smoke_data.join("keys"))
                .load_or_create()
                .is_err()
        {
            return Err(HostCanaryStatus::Unavailable);
        }
        let limits = evertrace_capture::SpoolLimits {
            high_watermark_bytes: 1 << 20,
            low_watermark_bytes: 512 << 10,
            max_main_files: 4,
            emergency_slots: 1,
        };
        let Ok(snapshot) = evertrace_capture::RuntimeSnapshot::for_data_dir(
            &smoke_data,
            identity.generation,
            limits,
            evertrace_capture::RecoverySnapshotSettings {
                gate: evertrace_capture::RecoveryGateMode::Disabled,
                preflight_timeout_ms: 1_000,
                effective_config_hash: self.config_hash,
                adapter_manifest_id: None,
                classifier_revision: evertrace_codex::recovery::RECOVERY_CLASSIFIER_REVISION,
                max_bundle_bytes: 1 << 20,
                max_untracked_file_bytes: 512 << 10,
                max_untracked_total_bytes: 512 << 10,
                recall_cue_gate: evertrace_capture::RecallCueGateMode::Disabled,
                recall_cue_adapter_manifest_id: None,
            },
        ) else {
            return Err(HostCanaryStatus::Unavailable);
        };
        let snapshot_path = evertrace_capture::RuntimeSnapshot::snapshot_path(&smoke_data);
        if snapshot.publish(&snapshot_path).is_err() {
            return Err(HostCanaryStatus::Unavailable);
        }
        let Ok(payload) = serde_json::to_vec(&evertrace_codex::binding::NativeToolUse {
            cwd: directory.to_string_lossy().into_owned(),
            hook_event_name: evertrace_codex::binding::NativeToolUseEvent::PostToolUse,
            model: "smoke".into(),
            permission_mode: evertrace_codex::binding::NativePermissionMode::Default,
            session_id: format!("smoke-{nonce}"),
            tool_input: serde_json::json!({ "command": "true" }),
            tool_response: Some(serde_json::json!({ "exit_code": 0 })),
            tool_name: "Bash".into(),
            tool_use_id: format!("smoke-tool-{nonce}"),
            transcript_path: None,
            turn_id: format!("smoke-turn-{nonce}"),
            agent_id: None,
            agent_type: None,
        }) else {
            return Err(HostCanaryStatus::Unavailable);
        };
        let mut child = Command::new(&identity.hook)
            .arg("--runtime-snapshot")
            .arg(&snapshot_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| HostCanaryStatus::Unavailable)?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(&payload);
        }
        let mut owned = ChildKillOnDrop(Some(child));
        let deadline = Instant::now() + timeout;
        let status = loop {
            match owned
                .0
                .as_mut()
                .expect("child present")
                .try_wait()
                .map_err(|_| HostCanaryStatus::Unavailable)?
            {
                Some(status) => {
                    owned.0 = None;
                    break status;
                }
                None if Instant::now() >= deadline => return Err(HostCanaryStatus::TimedOut),
                None => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        };
        if !status.success() {
            return Ok(false);
        }
        let Ok(spool) =
            evertrace_capture::DurableSpool::open_read_only(smoke_data.join("spool"), limits)
        else {
            return Ok(false);
        };
        let Ok(records) = spool.read_durable_records(4, 1 << 20) else {
            return Ok(false);
        };
        let [record] = records.as_slice() else {
            return Ok(false);
        };
        let Ok((body, _)) = evertrace_capture::decode_validated_record_body(record) else {
            return Ok(false);
        };
        let Ok(cas) = evertrace_capture::CasStore::open_existing(smoke_data.join("cas")) else {
            return Ok(false);
        };
        let Ok(digest) = evertrace_capture::CasStore::parse_digest(&body.cas_ref) else {
            return Ok(false);
        };
        Ok(cas.read_bounded(&digest, 1 << 20, 1 << 20).is_ok())
    }

    fn verify_binding_roundtrip(&self, directory: &std::path::Path, nonce: &str) -> bool {
        let workspace = format!("path_hint:{}", directory.display());
        let session_id = format!("smoke-{nonce}");
        let Ok(grant) = self.bindings.issue(crate::McpBindingIssue {
            session_id: session_id.clone(),
            turn_id: format!("smoke-turn-{nonce}"),
            tool_use_id: format!("smoke-tool-{nonce}"),
            agent_id: None,
            action: "search".into(),
            workspace,
            input: nonce.into(),
            refs: Vec::new(),
            launcher_protocol_revision: evertrace_codex::binding::BINDING_PROTOCOL_REVISION,
        }) else {
            return false;
        };
        let call = evertrace_codex::binding::CanonicalBindingCall {
            action: "search".into(),
            workspace: grant.bound_workspace,
            input: nonce.into(),
            refs: Vec::new(),
        };
        self.bindings.resolve(&call).is_ok_and(|resolved| {
            resolved.mechanism == crate::McpScopeMechanism::ExactClaim
                && resolved
                    .anchor
                    .as_ref()
                    .is_some_and(|anchor| anchor.session_id == session_id)
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryRuntimeSettings {
    pub generation: u64,
    pub effective_config_hash: [u8; 32],
    pub gate: evertrace_capture::RecoveryGateMode,
    pub adapter_manifest_id: Option<String>,
    pub classifier_revision: u32,
    pub capture_timeout_ms: u32,
    pub max_bundle_bytes: u64,
    pub max_untracked_file_bytes: u64,
    pub max_untracked_total_bytes: u64,
    pub recall_cue_gate: evertrace_capture::RecallCueGateMode,
    pub recall_cue_adapter_manifest_id: Option<String>,
}

impl RecoveryRuntimeSettings {
    pub fn compile(
        config: &evertrace_domain::config::EffectiveConfig,
        report: Option<&evertrace_codex::CodexCapabilities>,
        generation: u64,
    ) -> Result<Self, RecoveryError> {
        let recovery = &config.config().recovery;
        let capture_timeout_ms = recovery
            .capture_timeout
            .seconds()
            .checked_mul(1_000)
            .and_then(|value| u32::try_from(value).ok())
            .ok_or(RecoveryError::InvalidInput)?;
        let mib = |value: u32| {
            u64::from(value)
                .checked_mul(1 << 20)
                .ok_or(RecoveryError::InvalidInput)
        };
        let active_manifest = report
            .filter(|value| value.recovery_barrier_active())
            .map(|value| value.adapter_manifest_id.clone());
        let recall_cue_manifest = report
            .filter(|value| value.recall_cue_active())
            .map(|value| value.adapter_manifest_id.clone());
        Ok(Self {
            generation,
            effective_config_hash: config.hash(),
            gate: if active_manifest.is_some() {
                evertrace_capture::RecoveryGateMode::Active
            } else {
                evertrace_capture::RecoveryGateMode::Disabled
            },
            adapter_manifest_id: active_manifest,
            classifier_revision: evertrace_codex::recovery::RECOVERY_CLASSIFIER_REVISION,
            capture_timeout_ms,
            max_bundle_bytes: mib(recovery.max_bundle_mib)?,
            max_untracked_file_bytes: mib(recovery.max_untracked_file_mib)?,
            max_untracked_total_bytes: mib(recovery.max_untracked_total_mib)?,
            recall_cue_gate: if recall_cue_manifest.is_some() {
                evertrace_capture::RecallCueGateMode::Active
            } else {
                evertrace_capture::RecallCueGateMode::Disabled
            },
            recall_cue_adapter_manifest_id: recall_cue_manifest,
        })
    }
}

pub fn publish_recovery_runtime(
    data_dir: &std::path::Path,
    config: &evertrace_domain::config::EffectiveConfig,
    report: Option<&evertrace_codex::CodexCapabilities>,
) -> Result<evertrace_capture::RuntimeSnapshot, RecoveryError> {
    let snapshot = prepare_recovery_runtime(data_dir, config, report)?;
    snapshot
        .publish(&evertrace_capture::RuntimeSnapshot::snapshot_path(data_dir))
        .map_err(|_| RecoveryError::InvalidInput)?;
    Ok(snapshot)
}

pub(crate) fn prepare_recovery_runtime(
    data_dir: &std::path::Path,
    config: &evertrace_domain::config::EffectiveConfig,
    report: Option<&evertrace_codex::CodexCapabilities>,
) -> Result<evertrace_capture::RuntimeSnapshot, RecoveryError> {
    evertrace_capture::DeviceKeyStore::new(data_dir.join("keys"))
        .load_or_create()
        .map_err(|_| RecoveryError::Protection)?;
    let path = evertrace_capture::RuntimeSnapshot::snapshot_path(data_dir);
    let (generation, spool_limits) = match std::fs::symlink_metadata(&path) {
        Ok(_) => {
            let current = evertrace_capture::RuntimeSnapshot::load(&path)
                .map_err(|_| RecoveryError::InvalidInput)?;
            (
                current
                    .generation
                    .checked_add(1)
                    .ok_or(RecoveryError::InvalidInput)?,
                current
                    .spool_limits()
                    .map_err(|_| RecoveryError::InvalidInput)?,
            )
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (
            1,
            evertrace_capture::SpoolLimits {
                high_watermark_bytes: 64 << 20,
                low_watermark_bytes: 48 << 20,
                max_main_files: 64,
                emergency_slots: 8,
            },
        ),
        Err(_) => return Err(RecoveryError::InvalidInput),
    };
    let settings = RecoveryRuntimeSettings::compile(config, report, generation)?;
    let snapshot = evertrace_capture::RuntimeSnapshot::for_data_dir(
        data_dir,
        settings.generation,
        spool_limits,
        evertrace_capture::RecoverySnapshotSettings {
            gate: settings.gate,
            preflight_timeout_ms: settings.capture_timeout_ms,
            effective_config_hash: settings.effective_config_hash,
            adapter_manifest_id: settings.adapter_manifest_id,
            classifier_revision: settings.classifier_revision,
            max_bundle_bytes: settings.max_bundle_bytes,
            max_untracked_file_bytes: settings.max_untracked_file_bytes,
            max_untracked_total_bytes: settings.max_untracked_total_bytes,
            recall_cue_gate: settings.recall_cue_gate,
            recall_cue_adapter_manifest_id: settings.recall_cue_adapter_manifest_id,
        },
    )
    .map_err(|_| RecoveryError::InvalidInput)?;
    Ok(snapshot)
}

/// Called only after the daemon has acquired its writer. Existing spool state
/// stays read-only here; repair/gap handling remains with the ordinary ingestor.
pub fn initialize_runtime_spool(
    snapshot: &evertrace_capture::RuntimeSnapshot,
) -> Result<(), RecoveryError> {
    let limits = snapshot
        .spool_limits()
        .map_err(|_| RecoveryError::InvalidInput)?;
    match std::fs::symlink_metadata(&snapshot.spool_dir) {
        Ok(_) => {
            evertrace_capture::DurableSpool::open_read_only(snapshot.spool_dir.clone(), limits)
                .map(|_| ())
                .map_err(|_| RecoveryError::InvalidInput)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let (_, recovery) =
                evertrace_capture::DurableSpool::open(snapshot.spool_dir.clone(), limits)
                    .map_err(|_| RecoveryError::InvalidInput)?;
            if recovery.repaired_tail_bytes != 0 || !recovery.gaps.is_empty() {
                return Err(RecoveryError::InvalidInput);
            }
            Ok(())
        }
        Err(_) => Err(RecoveryError::InvalidInput),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryItemKind {
    TrackedDiff,
    TrackedFile,
    IndexState,
    UntrackedFile,
}

#[derive(Clone, Eq, PartialEq)]
pub struct RecoveryCaptureItem {
    pub item_ref: String,
    pub kind: RecoveryItemKind,
    pub bytes: Vec<u8>,
    pub relative_path: Option<Vec<u8>>,
    pub critical: bool,
    pub metadata_only: bool,
}

impl std::fmt::Debug for RecoveryCaptureItem {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RecoveryCaptureItem")
            .field("item_ref", &self.item_ref)
            .field("kind", &self.kind)
            .field("byte_length", &self.bytes.len())
            .field("has_protected_relative_path", &self.relative_path.is_some())
            .field("critical", &self.critical)
            .field("metadata_only", &self.metadata_only)
            .finish()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryCaptureFacts {
    pub snapshot: WorktreeSnapshot,
    pub request_id: evertrace_domain::ids::RecoveryCaptureRequestId,
    pub adapter_manifest_id: String,
    pub mutation_manifest_version: u32,
    pub before_fingerprint: Option<String>,
    pub after_fingerprint: Option<String>,
    pub items: Vec<RecoveryCaptureItem>,
    pub omissions: Vec<RecoveryOmission>,
    pub artifact_refs: Vec<String>,
    pub metadata_artifact_refs: Vec<String>,
    pub config_and_run_refs: Vec<String>,
    pub attempt_anchor_ids: Vec<evertrace_domain::ids::AttemptId>,
    pub captured_at_us: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryBudget {
    pub max_item_bytes: u64,
    pub max_untracked_item_bytes: u64,
    pub max_bundle_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum RecoveryError {
    #[error("recovery input is invalid")]
    InvalidInput,
    #[error("recovery current view is stale or missing")]
    StaleCurrent,
    #[error("recovery revision successor is invalid")]
    InvalidSuccessor,
    #[error("recovery protection failed")]
    Protection,
    #[error("recovery CAS write failed")]
    Cas,
    #[error("recovery budget was exceeded")]
    Budget,
    #[error("recovery bundle is invalid")]
    InvalidBundle,
    #[error("recovery journal command is invalid")]
    Store,
    #[error("recovery gate is inactive")]
    GateInactive,
    #[error("durable recovery pending intent is unavailable")]
    PendingUnavailable,
    #[error("durable recovery pending intent was not authoritatively admitted")]
    NotAdmitted,
    #[error("recovery spool lookup failed")]
    Spool,
    #[error("worktree mutation fence is busy")]
    FenceBusy,
    #[error("bounded recovery probe failed")]
    Probe,
    #[error("recovery capture deadline expired")]
    Deadline,
}

impl From<StoreError> for RecoveryError {
    fn from(_: StoreError) -> Self {
        Self::Store
    }
}

mod action;
mod barrier;
mod bundle;
mod capture;
mod patch;

pub use action::{
    RecoveryActionOutcome, RecoveryActionService, RecoveryRequest, RecoveryUnsupportedReason,
};
pub use barrier::{RecoveryBarrierLocator, RecoveryBarrierService, RecoveryTerminalAck};
pub use bundle::{
    capture_recovery_bundle_until, pending_request_command, terminal_capture_command,
};
