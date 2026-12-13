use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use evertrace_capture::{
    DeviceKeyStore, DurableSpool, RUNTIME_SNAPSHOT_VERSION, RecallCueGateMode, RecoveryGateMode,
    RuntimeSnapshot, SpoolLimits,
};
use evertrace_engine::{WriterHandle, WriterTask, open_writer, spawn_writer};
use evertrace_store::JournalWriter;
use tempfile::TempDir;

/// Isolated temporary workspace with private `0o700` permissions.
pub struct TestEnv {
    pub temp: TempDir,
    pub store_path: PathBuf,
}

impl TestEnv {
    pub fn new() -> Self {
        let temp = TempDir::new().expect("tempdir");
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700))
            .expect("private tempdir permissions");
        let store_path = temp.path().join("store");
        Self { temp, store_path }
    }

    pub fn path(&self) -> &Path {
        self.temp.path()
    }

    pub fn runtime_snapshot(&self, config_hash: [u8; 32]) -> RuntimeSnapshot {
        runtime_snapshot(self.path(), config_hash)
    }

    pub fn runtime_snapshot_with_spool(&self, config_hash: [u8; 32]) -> RuntimeSnapshot {
        runtime_snapshot_with_spool(self.path(), config_hash)
    }

    pub async fn open_writer(&self) -> JournalWriter {
        open_writer(&self.store_path).await.expect("open writer")
    }

    pub async fn spawn_writer(&self, capacity: usize) -> (WriterHandle, WriterTask) {
        let writer = self.open_writer().await;
        spawn_writer(writer, capacity).expect("spawn writer")
    }
}

impl Default for TestEnv {
    fn default() -> Self {
        Self::new()
    }
}

pub fn default_spool_limits() -> SpoolLimits {
    SpoolLimits {
        high_watermark_bytes: 2 * 1024 * 1024,
        low_watermark_bytes: 64 * 1024,
        max_main_files: 16,
        emergency_slots: 2,
    }
}

pub fn runtime_snapshot(root: &Path, config_hash: [u8; 32]) -> RuntimeSnapshot {
    let limits = default_spool_limits();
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
        recovery_gate: RecoveryGateMode::Disabled,
        recovery_socket_path: root.join("runtime/evertraced-v1.sock"),
        recovery_preflight_timeout_ms: 250,
        effective_config_hash: config_hash,
        recovery_adapter_manifest_id: None,
        recovery_classifier_revision: 1,
        recovery_max_bundle_bytes: 4 << 20,
        recovery_max_untracked_file_bytes: 1 << 20,
        recovery_max_untracked_total_bytes: 2 << 20,
        recall_cue_gate: RecallCueGateMode::Disabled,
        recall_cue_adapter_manifest_id: None,
        recall_cues: Vec::new(),
    }
}

pub fn runtime_snapshot_with_spool(root: &Path, config_hash: [u8; 32]) -> RuntimeSnapshot {
    let snapshot = runtime_snapshot(root, config_hash);
    if !snapshot.spool_dir.exists() {
        let _ = DurableSpool::open(
            snapshot.spool_dir.clone(),
            snapshot.spool_limits().expect("spool limits"),
        );
    }
    let _ = DeviceKeyStore::new(snapshot.device_key_dir.clone()).load_or_create();
    snapshot
}

/// Directory holding freshly built workspace binaries (`target/debug` or `target/release`).
pub fn package_bin_dir() -> PathBuf {
    std::env::current_exe()
        .expect("current test executable path")
        .parent()
        .expect("deps dir")
        .parent()
        .expect("profile target dir")
        .to_owned()
}

/// Build an isolated session catalog report whose host config sets `trust_level` for `repo_path`.
pub fn session_report_with_trust(
    root: &Path,
    adapter_name: &str,
    repo_path: &str,
    session_id: &str,
    trust_level: &str,
) -> std::sync::Arc<tokio::sync::RwLock<Option<evertrace_codex::CodexCapabilities>>> {
    let adapter = root.join(adapter_name);
    let dated = adapter.join("sessions/2026/09/09");
    std::fs::create_dir_all(&dated).unwrap();
    std::fs::set_permissions(&adapter, std::fs::Permissions::from_mode(0o700)).unwrap();
    let transcript = dated.join(format!("rollout-2026-09-09T00-00-00-{session_id}.jsonl"));
    std::fs::write(
        &transcript,
        format!(
            "{}\n",
            serde_json::json!({
                "ordinal": 0, "timestamp": "2026-09-09T00:00:00Z", "type": "session_meta",
                "payload": {
                    "id": session_id, "session_id": session_id, "cwd": repo_path,
                    "originator": "codex_cli_rs", "model_provider": "test", "git": null
                }
            })
        ),
    )
    .unwrap();
    std::fs::write(
        adapter.join("config.toml"),
        format!(
            "[projects.{}]\ntrust_level = \"{trust_level}\"\n",
            serde_json::to_string(repo_path).unwrap()
        ),
    )
    .unwrap();
    std::sync::Arc::new(tokio::sync::RwLock::new(Some(
        evertrace_engine::repository::observe_session_catalog_report(
            transcript.to_str(),
            session_id,
            "tool",
            None,
        )
        .unwrap(),
    )))
}
