use std::{
    fs,
    io::Write,
    ops::Deref,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

use evertrace_capture::{
    ConfinedFileIdentity, DeviceKeyStore, RecallCueGateMode, RecoveryGateMode,
};
use evertrace_codex::CodexCapabilities;
use evertrace_domain::{
    ids::{JobId, RepositoryId, WorktreeId, WorktreeSnapshotId},
    repository::{
        FilesystemIdentity, GitObjectFormat, GitOperation, GitRegistrationState, PathObservation,
        RepositoryInstance, SnapshotCaptureStatus, WorktreeInstance, WorktreeKind,
        WorktreeLifecycle, WorktreeSnapshot,
    },
};
use evertrace_store::{
    MetadataState, ProspectiveSourceOrigin, SessionMetadata, WorkspaceResolutionKind,
};

use crate::{
    RuntimeSnapshot,
    repository::{WorkspaceGitLocation, observe_session_catalog_report, workspace_git_location},
};

use super::{
    AGY_SOURCE_FORMAT,
    format::{identity_mtime_us, session_source_fingerprint, session_source_revision},
};

pub(crate) const AGY_STEP0_LINE: &str = concat!(
    "{\"step_index\":0,\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",",
    "\"status\":\"DONE\",\"created_at\":\"2026-12-08T09:00:00Z\",\"content\":\"hi\"}\n"
);

pub(crate) struct TempTestDir(PathBuf);

impl TempTestDir {
    pub(crate) fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("{prefix}-{}", JobId::new_v7()));
        mkdir_700(&path);
        Self(path)
    }
}

impl Deref for TempTestDir {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<Path> for TempTestDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
        let _ = fs::remove_file(self.0.with_extension("maintenance.lock"));
    }
}

pub(crate) fn mkdir_700(path: &Path) {
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

pub(crate) fn mkdir_tree_700(base: &Path, rel: impl AsRef<Path>) -> PathBuf {
    let mut current = base.to_path_buf();
    for component in rel.as_ref().components() {
        current.push(component);
        mkdir_700(&current);
    }
    current
}

pub(crate) fn write_600(path: &Path, bytes: impl AsRef<[u8]>) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

pub(crate) fn append_bytes(path: &Path, bytes: impl AsRef<[u8]>) {
    let mut file = fs::OpenOptions::new().append(true).open(path).unwrap();
    file.write_all(bytes.as_ref()).unwrap();
    file.flush().unwrap();
}

pub(crate) fn fixture_git(path: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(path)
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
        ])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

pub(crate) fn init_git_repo(dir: &Path) -> String {
    fs::create_dir_all(dir).unwrap();
    fixture_git(dir, &["init", "-q", "-b", "main"]);
    fixture_git(dir, &["commit", "--allow-empty", "-qm", "init"]);
    fixture_git(dir, &["rev-parse", "HEAD"])
}

pub(crate) fn make_path_obs(path: impl Into<String>, evidence_ref: &str) -> PathObservation {
    PathObservation {
        path: path.into(),
        first_observed_at_us: 1,
        last_observed_at_us: 1,
        evidence_refs: vec![evidence_ref.into()],
    }
}

pub(crate) fn make_repo_instance(
    id: RepositoryId,
    path: &str,
    common_dir: &str,
    fs_id: FilesystemIdentity,
) -> RepositoryInstance {
    RepositoryInstance {
        user_disabled: false,
        capability_state: None,
        repository_id: id,
        repository_revision: 1,
        predecessor_revision: None,
        current_path: path.into(),
        path_history: vec![make_path_obs(path, "repo:test")],
        git_common_dir_path: Some(common_dir.into()),
        common_dir_filesystem: Some(fs_id),
        object_format: Some(GitObjectFormat::Sha1),
        remote_fingerprints: Vec::new(),
        derived_from: None,
        identity_evidence_refs: vec!["repo:test".into()],
        recorded_at_us: 1,
    }
}

pub(crate) fn make_worktree_instance(
    repo_id: RepositoryId,
    wt_id: WorktreeId,
    path: &str,
    git_dir: &str,
    history: &[&str],
    snapshot_id: Option<WorktreeSnapshotId>,
) -> WorktreeInstance {
    let mut path_history = vec![make_path_obs(path, "wt:test")];
    path_history.extend(history.iter().map(|entry| make_path_obs(*entry, "wt:test")));
    WorktreeInstance {
        worktree_instance_id: wt_id,
        worktree_revision: 1,
        predecessor_revision: None,
        repository_instance_id: repo_id,
        kind: WorktreeKind::Main,
        lifecycle: WorktreeLifecycle::Active,
        current_path: Some(path.into()),
        path_history,
        git_admin_path_history: vec![make_path_obs(git_dir, "wt:test")],
        git_registration_state: GitRegistrationState::Registered,
        current_snapshot_id: snapshot_id,
        created_event_ref: "wt:test".into(),
        terminal_event_ref: None,
        recreated_from_worktree_instance_id: None,
        recorded_at_us: 1,
    }
}

pub(crate) fn make_worktree_snapshot(
    snap_id: WorktreeSnapshotId,
    wt_id: WorktreeId,
) -> WorktreeSnapshot {
    WorktreeSnapshot {
        worktree_snapshot_id: snap_id,
        worktree_instance_id: wt_id,
        head_oid: None,
        tree_oid: None,
        branch_ref: None,
        detached_head: false,
        tracked_diff_digest: None,
        index_digest: None,
        untracked_manifest_digest: None,
        relevant_anchor_digests: Vec::new(),
        dependency_fingerprints: Vec::new(),
        toolchain_fingerprint: None,
        git_operation: GitOperation::None,
        captured_at_us: 1,
        evidence_refs: vec!["agy:test".into()],
        capture_status: SnapshotCaptureStatus::Complete,
        omission_reasons: Vec::new(),
    }
}

pub(crate) fn make_test_runtime(root: &Path, config_hash: [u8; 32]) -> RuntimeSnapshot {
    DeviceKeyStore::new(root.join("keys"))
        .load_or_create()
        .unwrap();
    RuntimeSnapshot {
        snapshot_version: evertrace_capture::RUNTIME_SNAPSHOT_VERSION,
        generation: 1,
        device_key_dir: root.join("keys"),
        cas_dir: root.join("cas"),
        spool_dir: root.join("spool"),
        main_high_watermark_bytes: 2 << 20,
        main_low_watermark_bytes: 64 << 10,
        max_main_files: 16,
        emergency_slots: 2,
        effective_config_hash: config_hash,
        recovery_gate: RecoveryGateMode::Disabled,
        recovery_socket_path: root.join("runtime/evertraced-v1.sock"),
        recovery_preflight_timeout_ms: 250,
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

pub(crate) struct AgySessionFixture {
    pub(crate) root: TempTestDir,
    pub(crate) app_dir: PathBuf,
    pub(crate) brain: PathBuf,
    pub(crate) config_dir: PathBuf,
    pub(crate) cli_dir: PathBuf,
}

impl AgySessionFixture {
    pub(crate) fn new(prefix: &str) -> Self {
        let root = TempTestDir::new(prefix);
        let brain = mkdir_tree_700(&root, ".gemini/antigravity/brain");
        let app_dir = root.join(".gemini/antigravity");
        let config_dir = mkdir_tree_700(&root, ".gemini/config");
        let cli_dir = mkdir_tree_700(&root, ".gemini/antigravity-cli");
        Self {
            root,
            app_dir,
            brain,
            config_dir,
            cli_dir,
        }
    }

    pub(crate) fn write_transcript(
        &self,
        sid: &str,
        content: impl AsRef<[u8]>,
    ) -> (String, PathBuf) {
        let logs = mkdir_tree_700(&self.brain, format!("{sid}/.system_generated/logs"));
        let tx = logs.join("transcript.jsonl");
        write_600(&tx, content);
        (format!("{sid}/.system_generated/logs/transcript.jsonl"), tx)
    }

    pub(crate) fn create_repo(&self, name: &str) -> (PathBuf, WorkspaceGitLocation) {
        let repo_ws = self.root.join(name);
        init_git_repo(&repo_ws);
        let deadline = Instant::now() + Duration::from_secs(2);
        let location = workspace_git_location(&repo_ws, deadline).unwrap().unwrap();
        (repo_ws, location)
    }

    pub(crate) fn write_trusted_workspaces(&self, workspaces: &[&str]) {
        let settings_path = self.cli_dir.join("settings.json");
        write_600(
            &settings_path,
            serde_json::to_vec(&serde_json::json!({ "trustedWorkspaces": workspaces })).unwrap(),
        );
    }

    pub(crate) fn observe_report(
        &self,
        transcript: &Path,
        sid: &str,
        label: &str,
    ) -> CodexCapabilities {
        let mut report =
            observe_session_catalog_report(transcript.to_str(), sid, label, None).unwrap();
        report
            .merge_verified_agy_config_root(&self.config_dir)
            .unwrap();
        report
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn agy_metadata(
        rel: String,
        identity: ConfinedFileIdentity,
        workspace_hint: Option<String>,
        resolution: WorkspaceResolutionKind,
        repo_id: Option<RepositoryId>,
        wt_id: Option<WorktreeId>,
        restrictions: Option<Vec<RepositoryId>>,
        prospective_origin: Option<ProspectiveSourceOrigin>,
        metadata_state: MetadataState,
    ) -> SessionMetadata {
        SessionMetadata {
            source_path: rel,
            source_format: AGY_SOURCE_FORMAT.into(),
            started_at_us: Some(1_765_184_400_000_000),
            ended_at_us: None,
            host: Some("agy".into()),
            model_profile: None,
            title: None,
            is_subagent: false,
            source_missing: false,
            workspace_hint,
            repository_hint: None,
            worktree_hint: None,
            workspace_resolution_kind: resolution,
            resolved_repository_instance_id: repo_id,
            resolved_worktree_instance_id: wt_id,
            repository_read_restrictions: restrictions,
            prospective_origin,
            file_size: identity.size,
            file_mtime_us: identity_mtime_us(identity).unwrap(),
            source_fingerprint: session_source_fingerprint(identity).to_string(),
            source_revision: session_source_revision(identity).unwrap(),
            parser_version: 1,
            metadata_state,
        }
    }
}
