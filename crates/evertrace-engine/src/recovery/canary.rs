use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs,
    io::{Read, Write},
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, PermissionsExt},
        net::UnixListener as StdUnixListener,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use evertrace_codex::binding::NativeHostKind;
pub use evertrace_protocol::dto::{HostCanaryDiagnostic, HostCanaryStatus, RegisteredHostInfo};

pub struct HostCanaryRequest {
    pub host_executable: String,
    pub host_config: String,
}

const REGISTERED_CODEX_HOST_ID: &str = "codex_installed";
const REGISTERED_PI_HOST_ID: &str = "pi_installed";
const REGISTERED_AGY_HOST_ID: &str = "agy_installed";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CanaryHostKind {
    Codex,
    Pi,
    Agy,
}

impl CanaryHostKind {
    const ALL: [Self; 3] = [Self::Codex, Self::Pi, Self::Agy];

    fn from_host_config(path: &Path) -> Option<Self> {
        match NativeHostKind::from_host_config_path(path)? {
            NativeHostKind::Codex => Some(Self::Codex),
            NativeHostKind::Pi => Some(Self::Pi),
            NativeHostKind::Agy => Some(Self::Agy),
        }
    }

    fn from_host_id(host_id: &str) -> Option<Self> {
        match host_id {
            REGISTERED_CODEX_HOST_ID => Some(Self::Codex),
            REGISTERED_PI_HOST_ID => Some(Self::Pi),
            REGISTERED_AGY_HOST_ID => Some(Self::Agy),
            _ => None,
        }
    }

    const fn host_id(self) -> &'static str {
        match self {
            Self::Codex => REGISTERED_CODEX_HOST_ID,
            Self::Pi => REGISTERED_PI_HOST_ID,
            Self::Agy => REGISTERED_AGY_HOST_ID,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Codex => "Codex (受管接入)",
            Self::Pi => "Pi (受管接入)",
            Self::Agy => "Antigravity (受管接入)",
        }
    }

    fn default_host_config(self) -> Option<PathBuf> {
        match self {
            Self::Codex => {
                let home = std::env::var_os("CODEX_HOME")
                    .map(PathBuf::from)
                    .or_else(|| {
                        std::env::var_os("HOME").map(|value| PathBuf::from(value).join(".codex"))
                    })?;
                home.is_absolute().then(|| home.join("config.toml"))
            }
            Self::Pi => resolve_env_dir_with_home("PI_CODING_AGENT_DIR", |home, env_dir| {
                evertrace_pi::default_pi_agent_dir(home, env_dir).ok()
            })
            .map(|agent_dir| agent_dir.join("mcp.json")),
            Self::Agy => resolve_env_dir_with_home("EVERTRACE_AGY_HOME", |home, env_dir| {
                evertrace_agy::capabilities::agy_gemini_dir_from_env(home, env_dir).ok()
            })
            .map(|gemini_dir| {
                evertrace_agy::install::managed_mcp_config_path(&gemini_dir.join("config"))
            }),
        }
    }

    fn inventory_wiring_locators(
        self,
        data_root: &Path,
        config_path: &Path,
        host_config: &Path,
    ) -> Option<(PathBuf, PathBuf)> {
        match self {
            Self::Codex => evertrace_codex::install::inventory_wiring_locators(
                data_root,
                config_path,
                host_config,
            ),
            Self::Pi => evertrace_pi::install::inventory_wiring_locators(
                data_root,
                config_path,
                host_config,
            ),
            Self::Agy => evertrace_agy::install::inventory_wiring_locators(
                data_root,
                config_path,
                host_config,
            ),
        }
        .ok()
    }

    fn installed_wiring_targets(
        self,
        data_root: &Path,
        config_path: &Path,
        host_config: &Path,
    ) -> Option<evertrace_codex::install::InstalledWiringTargets> {
        match self {
            Self::Codex => evertrace_codex::install::installed_wiring_targets(
                data_root,
                config_path,
                host_config,
            ),
            Self::Pi => {
                evertrace_pi::install::installed_wiring_targets(data_root, config_path, host_config)
            }
            Self::Agy => evertrace_agy::install::installed_wiring_targets(
                data_root,
                config_path,
                host_config,
            ),
        }
        .ok()
    }

    fn installed_wiring_hash(
        self,
        data_root: &Path,
        config_path: &Path,
        host_config: &Path,
    ) -> Option<(PathBuf, String)> {
        match self {
            Self::Codex => {
                evertrace_codex::install::installed_wiring_hash(data_root, config_path, host_config)
            }
            Self::Pi => {
                evertrace_pi::install::installed_wiring_hash(data_root, config_path, host_config)
            }
            Self::Agy => {
                evertrace_agy::install::installed_wiring_hash(data_root, config_path, host_config)
            }
        }
        .ok()
    }
}

fn resolve_env_dir_with_home(
    env_var: &str,
    from_home: impl FnOnce(&Path, Option<&OsStr>) -> Option<PathBuf>,
) -> Option<PathBuf> {
    let env_dir = std::env::var_os(env_var);
    let dir = if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        from_home(&home, env_dir.as_deref())?
    } else {
        PathBuf::from(env_dir?)
    };
    dir.is_absolute().then_some(dir)
}

#[derive(Default)]
struct CanaryState {
    by_host: BTreeMap<&'static str, CurrentCanary>,
    last_host: Option<&'static str>,
}

struct RunningHostGuard {
    running: Arc<Mutex<BTreeSet<&'static str>>>,
    host_id: &'static str,
}

impl Drop for RunningHostGuard {
    fn drop(&mut self) {
        if let Ok(mut running) = self.running.lock() {
            running.remove(self.host_id);
        }
    }
}

/// One process-local installed-path probe. Its evaluated report is for current
/// diagnostics/checks only; it never modifies pinned/runtime capability gates.
#[derive(Clone)]
pub struct HostCanaryService {
    writer: crate::WriterHandle,
    data_root: PathBuf,
    config_path: PathBuf,
    config_hash: [u8; 32],
    bindings: crate::McpBindingAuthority,
    running: Arc<Mutex<BTreeSet<&'static str>>>,
    current: Arc<Mutex<CanaryState>>,
}

struct CurrentCanary {
    identity: Option<CanaryIdentity>,
    diagnostic: HostCanaryDiagnostic,
}

#[derive(Clone)]
struct CanaryIdentity {
    host_kind: CanaryHostKind,
    files: Vec<(PathBuf, [u64; 7])>,
    symlinks: Vec<(PathBuf, [u64; 7])>,
    directories: Vec<(PathBuf, u64, u64)>,
    hook: PathBuf,
    generation: u64,
    wiring_hash: String,
    data: PathBuf,
    config: PathBuf,
    host: PathBuf,
}

fn has_unlinked_dir_ancestors(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    let Some(parent) = path.parent() else {
        return false;
    };
    parent.ancestors().all(|ancestor| {
        fs::symlink_metadata(ancestor)
            .is_ok_and(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink())
    })
}

fn metadata_identity(value: &fs::Metadata) -> [u64; 7] {
    [
        value.dev(),
        value.ino(),
        value.len(),
        value.mtime() as u64,
        value.mtime_nsec() as u64,
        value.ctime() as u64,
        value.ctime_nsec() as u64,
    ]
}

fn canary_file_identity(path: &Path) -> Option<[u64; 7]> {
    if !has_unlinked_dir_ancestors(path) {
        return None;
    }
    let file = evertrace_capture::open_regular_nofollow(path).ok()?;
    let value = file.metadata().ok()?;
    Some(metadata_identity(&value))
}

fn canary_symlink_identity(path: &Path) -> Option<[u64; 7]> {
    if !has_unlinked_dir_ancestors(path) {
        return None;
    }
    let uid = evertrace_codex::install::current_uid().ok()?;
    let value = fs::symlink_metadata(path).ok()?;
    if !value.file_type().is_symlink() || (value.uid() != 0 && value.uid() != uid) {
        return None;
    }
    Some(metadata_identity(&value))
}

impl CanaryIdentity {
    fn capture(
        host_kind: CanaryHostKind,
        data: &Path,
        config: &Path,
        request: &HostCanaryRequest,
    ) -> Option<Self> {
        let host_config = Path::new(&request.host_config);
        let targets = host_kind.installed_wiring_targets(data, config, host_config)?;
        let runtime_path = evertrace_capture::RuntimeSnapshot::snapshot_path(data);
        let generation = evertrace_capture::RuntimeSnapshot::load(&runtime_path)
            .ok()?
            .generation;
        let hook = targets.hook.clone();
        let host_exe = PathBuf::from(&request.host_executable);
        if host_kind == CanaryHostKind::Agy {
            let pinned = targets.host_executable.as_deref()?;
            let uid = evertrace_codex::install::current_uid().ok()?;
            if pinned != host_exe.as_path()
                && !evertrace_agy::capabilities::is_agy_managed_language_server_match(
                    pinned, &host_exe, uid,
                )
            {
                return None;
            }
        }
        let mut paths = vec![
            targets.cli,
            targets.hook,
            config.to_owned(),
            PathBuf::from(&request.host_config),
            runtime_path,
        ];
        let mut symlinks = Vec::new();
        if host_kind == CanaryHostKind::Pi {
            let ext_path = evertrace_pi::install::managed_extension_path(host_config).ok()?;
            paths.push(ext_path);
        } else if host_kind == CanaryHostKind::Agy {
            for managed_file in evertrace_agy::install::managed_plugin_files(host_config).ok()? {
                if managed_file != host_config {
                    paths.push(managed_file);
                }
            }
        }
        if matches!(host_kind, CanaryHostKind::Pi | CanaryHostKind::Agy)
            && fs::symlink_metadata(&host_exe)
                .ok()?
                .file_type()
                .is_symlink()
        {
            let link_id = canary_symlink_identity(&host_exe)?;
            symlinks.push((host_exe.clone(), link_id));
            paths.push(fs::canonicalize(&host_exe).ok()?);
        } else {
            paths.push(host_exe);
        }
        let mut directories = Vec::new();
        for path in paths.iter().chain(symlinks.iter().map(|(path, _)| path)) {
            let parent = path.parent()?;
            let metadata = fs::symlink_metadata(parent).ok()?;
            directories.push((parent.to_owned(), metadata.dev(), metadata.ino()));
        }
        directories.sort();
        directories.dedup();
        let files = paths
            .into_iter()
            .map(|path| Some((path.clone(), canary_file_identity(&path)?)))
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            host_kind,
            files,
            symlinks,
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
        let hash_matches = self
            .host_kind
            .installed_wiring_hash(&self.data, &self.config, &self.host)
            .is_some_and(|(_, hash)| hash == self.wiring_hash);
        self.valid() && hash_matches && self.valid()
    }

    fn valid(&self) -> bool {
        self.files
            .iter()
            .all(|(path, expected)| canary_file_identity(path).as_ref() == Some(expected))
            && self
                .symlinks
                .iter()
                .all(|(path, expected)| canary_symlink_identity(path).as_ref() == Some(expected))
            && self.directories.iter().all(|(path, device, inode)| {
                fs::symlink_metadata(path).is_ok_and(|metadata| {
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
        simulated_local_smoke: false,
    }
}

fn canary_diagnostic_for(
    host_kind: CanaryHostKind,
    status: HostCanaryStatus,
) -> HostCanaryDiagnostic {
    let mut diag = canary_diagnostic(status);
    diag.simulated_local_smoke = host_kind == CanaryHostKind::Agy;
    diag
}

struct SmokeDirGuard {
    service: HostCanaryService,
    host_kind: CanaryHostKind,
    host_id: &'static str,
    directory: PathBuf,
    directory_identity: (u64, u64),
    extra_dir: Option<(PathBuf, (u64, u64))>,
    completed: bool,
}

impl Drop for SmokeDirGuard {
    fn drop(&mut self) {
        if !self.completed
            && let Ok(mut state) = self.service.current.lock()
            && let Some(current) = state.by_host.get_mut(self.host_id)
        {
            current.diagnostic =
                canary_diagnostic_for(self.host_kind, HostCanaryStatus::Interrupted);
        }
        for (dir, identity) in std::iter::once((&self.directory, self.directory_identity))
            .chain(self.extra_dir.as_ref().map(|(path, id)| (path, *id)))
        {
            if fs::symlink_metadata(dir).is_ok_and(|value| {
                value.is_dir()
                    && !value.file_type().is_symlink()
                    && (value.dev(), value.ino()) == identity
            }) && let Err(error) = fs::remove_dir_all(dir)
            {
                tracing::warn!(
                    path = %dir.display(),
                    %error,
                    "smoke workspace cleanup failed"
                );
            }
        }
    }
}

struct BindingExpectation<'a> {
    session_id: &'a str,
    tool_use_id: &'a str,
    bound_cwd: Option<&'a str>,
    workspace: &'a str,
    nonce: &'a str,
}

struct NativePostToolSmoke<'a> {
    host_kind: NativeHostKind,
    directory: &'a Path,
    session_id: &'a str,
    transcript_name: &'a str,
    turn_id: &'a str,
    tool_use_id: &'a str,
    tool_name: &'a str,
}

struct SmokeHarness {
    hook: PathBuf,
    smoke_data: PathBuf,
    snapshot_path: PathBuf,
    listener: tokio::net::UnixListener,
    limits: evertrace_capture::SpoolLimits,
    deadline: Instant,
}

impl SmokeHarness {
    async fn run_rpc<F>(
        &self,
        payload: &[u8],
        handle: F,
    ) -> Result<(bool, Vec<u8>, bool), HostCanaryStatus>
    where
        F: FnMut(
            evertrace_protocol::command::Command,
        ) -> Option<evertrace_protocol::response::Response>,
    {
        run_hook_with_smoke_rpc(
            &self.hook,
            &self.snapshot_path,
            payload,
            &self.listener,
            self.deadline,
            handle,
        )
        .await
    }

    async fn run_observe(
        &self,
        payload: &[u8],
        expected_session_id: &str,
        expected_transcript: &str,
        expected_stdout: Option<serde_json::Value>,
    ) -> Result<bool, HostCanaryStatus> {
        use evertrace_protocol::{
            command::Command as ProtocolCommand,
            response::{Response, SessionSourceObservedResponse},
        };
        let (observed, stdout, ok) = self
            .run_rpc(payload, |command| match command {
                ProtocolCommand::ObserveSessionSource(obs)
                    if obs.session_id == expected_session_id
                        && obs.transcript_path == expected_transcript =>
                {
                    Some(Response::SessionSourceObserved(
                        SessionSourceObservedResponse { changed: true },
                    ))
                }
                _ => None,
            })
            .await?;
        let stdout_ok = expected_stdout.as_ref().is_none_or(|expected| {
            serde_json::from_slice::<serde_json::Value>(&stdout)
                .is_ok_and(|actual| &actual == expected)
        });
        Ok(ok && observed && stdout_ok && verify_smoke_spool_empty(&self.smoke_data, self.limits))
    }

    async fn run_native_post_tool_observe(
        &self,
        spec: NativePostToolSmoke<'_>,
    ) -> Result<bool, HostCanaryStatus> {
        use evertrace_codex::binding::{NativePermissionMode, NativeToolUse, NativeToolUseEvent};
        let transcript = self
            .smoke_data
            .join(spec.transcript_name)
            .to_string_lossy()
            .into_owned();
        let payload = serde_json::to_vec(&NativeToolUse {
            host_kind: spec.host_kind,
            cwd: spec.directory.to_string_lossy().into_owned(),
            hook_event_name: NativeToolUseEvent::PostToolUse,
            model: "smoke".into(),
            permission_mode: NativePermissionMode::Default,
            session_id: spec.session_id.to_owned(),
            tool_input: serde_json::json!({}),
            tool_response: Some(serde_json::json!({})),
            tool_name: spec.tool_name.to_owned(),
            tool_use_id: spec.tool_use_id.to_owned(),
            transcript_path: Some(transcript.clone()),
            turn_id: spec.turn_id.to_owned(),
            agent_id: None,
            agent_type: None,
        })
        .map_err(|_| HostCanaryStatus::Unavailable)?;
        self.run_observe(&payload, spec.session_id, &transcript, None)
            .await
    }

    async fn run_binding_step(
        &self,
        service: &HostCanaryService,
        payload: &[u8],
        expect: &BindingExpectation<'_>,
        extract_bound: impl FnOnce(&serde_json::Value) -> Option<&str>,
    ) -> Result<(bool, bool), HostCanaryStatus> {
        let (rpc_seen, stdout_bytes, ok) = self
            .run_rpc(payload, |command| {
                service.handle_smoke_binding_rpc(command, expect)
            })
            .await?;
        let claim_consumed = rpc_seen
            && ok
            && serde_json::from_slice::<serde_json::Value>(&stdout_bytes)
                .ok()
                .and_then(|value| {
                    let bound = extract_bound(&value)?;
                    bound.starts_with("@bound:v1:").then(|| bound.to_owned())
                })
                .is_some_and(|bound_workspace| {
                    service.verify_smoke_binding_claim(
                        bound_workspace,
                        expect.nonce,
                        expect.session_id,
                        expect.bound_cwd,
                    )
                });
        Ok((rpc_seen, claim_consumed))
    }
}

impl HostCanaryService {
    pub fn new(
        writer: crate::WriterHandle,
        data_root: PathBuf,
        config_path: PathBuf,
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
        let mut state = self.current.lock().ok()?;
        let host_id = state.last_host?;
        Self::diagnostic_for_host_locked(&mut state, host_id)
    }

    pub fn current_for_host(&self, host_id: &str) -> Option<HostCanaryDiagnostic> {
        let mut state = self.current.lock().ok()?;
        Self::diagnostic_for_host_locked(&mut state, host_id)
    }

    fn diagnostic_for_host_locked(
        state: &mut CanaryState,
        host_id: &str,
    ) -> Option<HostCanaryDiagnostic> {
        let current = state.by_host.get_mut(host_id)?;
        if let Some(identity) = current.identity.as_ref()
            && !identity.valid()
        {
            current.diagnostic =
                canary_diagnostic_for(identity.host_kind, HostCanaryStatus::IdentityChanged);
        }
        Some(current.diagnostic.clone())
    }

    /// Lists registered hosts using Native wiring verification without probing children.
    pub fn registered_hosts(&self) -> Vec<RegisteredHostInfo> {
        CanaryHostKind::ALL
            .into_iter()
            .map(|kind| {
                let wiring_verified = kind.default_host_config().is_some_and(|host_config| {
                    kind.inventory_wiring_locators(&self.data_root, &self.config_path, &host_config)
                        .is_some()
                });
                RegisteredHostInfo {
                    host_id: kind.host_id().into(),
                    label: kind.label().into(),
                    wiring_verified,
                }
            })
            .collect()
    }

    pub fn bootstrap_registered_session_roots(&self) -> Option<evertrace_codex::CodexCapabilities> {
        use evertrace_capture::ConfinedRoot;
        use evertrace_codex::{
            CODEX_SESSION_LAYOUT_REVISION, CodexCapabilities, SessionCatalogRootKind,
            SessionCatalogRootResult, SessionCatalogRootState,
        };
        let mut report = CodexCapabilities::unobserved("startup-registered-hosts-v1");
        let mut any = false;
        for kind in CanaryHostKind::ALL {
            let Some(host_config) = kind.default_host_config() else {
                continue;
            };
            if kind
                .inventory_wiring_locators(&self.data_root, &self.config_path, &host_config)
                .is_none()
            {
                continue;
            }
            let (root_kind, root_path, layout_revision) = match kind {
                CanaryHostKind::Codex => {
                    let Some(root) = host_config.parent().map(|dir| dir.join("sessions")) else {
                        continue;
                    };
                    (
                        SessionCatalogRootKind::CodexSessions,
                        root,
                        CODEX_SESSION_LAYOUT_REVISION,
                    )
                }
                CanaryHostKind::Pi => {
                    let Some(root) = host_config.parent().map(|dir| dir.join("sessions")) else {
                        continue;
                    };
                    (
                        SessionCatalogRootKind::PiSessions,
                        root,
                        evertrace_pi::PI_SESSION_LAYOUT_REVISION,
                    )
                }
                CanaryHostKind::Agy => {
                    let Some(gemini_dir) =
                        resolve_env_dir_with_home("EVERTRACE_AGY_HOME", |home, env_dir| {
                            evertrace_agy::capabilities::agy_gemini_dir_from_env(home, env_dir).ok()
                        })
                    else {
                        continue;
                    };
                    let config_root = gemini_dir.join("config");
                    if config_root.is_dir() {
                        let _ = report.merge_verified_agy_config_root(&config_root);
                    }
                    (
                        SessionCatalogRootKind::AgySessions,
                        gemini_dir.join("antigravity").join("brain"),
                        evertrace_agy::AGY_SESSION_LAYOUT_REVISION,
                    )
                }
            };
            let Ok(confined) = ConfinedRoot::open_external_source(&root_path) else {
                continue;
            };
            let Some(canonical) = root_path.to_str() else {
                continue;
            };
            let identity = confined.identity();
            report.merge_session_root(SessionCatalogRootResult {
                root_kind,
                state: SessionCatalogRootState::Ready,
                canonical_absolute_path: Some(canonical.to_owned()),
                layout_revision: layout_revision.into(),
                filesystem_device: Some(identity.device),
                filesystem_inode: Some(identity.inode),
                evidence_refs: vec!["startup_registered_host".into()],
            });
            any = true;
        }
        any.then_some(report)
    }

    pub async fn run_registered(
        &self,
        host_id: &str,
        host_config_override: Option<&str>,
    ) -> Result<HostCanaryDiagnostic, ()> {
        let kind = CanaryHostKind::from_host_id(host_id).ok_or(())?;
        let host_config = if let Some(raw) = host_config_override {
            let Some(normalized) = evertrace_codex::binding::normalize_lexical_absolute(raw) else {
                return Err(());
            };
            if CanaryHostKind::from_host_config(&normalized) != Some(kind) {
                return Err(());
            }
            if kind == CanaryHostKind::Agy
                && evertrace_agy::install::managed_config_dir(&normalized).is_err()
            {
                return Err(());
            }
            normalized
        } else {
            let Some(default_cfg) = kind.default_host_config() else {
                return Ok(canary_diagnostic_for(kind, HostCanaryStatus::Unavailable));
            };
            default_cfg
        };
        let host_executable = if kind == CanaryHostKind::Agy {
            let Ok(candidates) = evertrace_agy::install::registered_canary_host_candidates(
                &self.data_root,
                &self.config_path,
                &host_config,
            ) else {
                return Ok(canary_diagnostic_for(kind, HostCanaryStatus::Unavailable));
            };
            let Ok(agy_config_dir) = evertrace_agy::install::managed_config_dir(&host_config)
            else {
                return Ok(canary_diagnostic_for(kind, HostCanaryStatus::Unavailable));
            };
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut selected = None;
            for candidate in candidates {
                if Instant::now() >= deadline {
                    break;
                }
                if evertrace_agy::probe_agy_host_with_deadline(
                    &candidate,
                    &agy_config_dir,
                    deadline,
                )
                .is_ok()
                {
                    selected = Some(candidate);
                    break;
                }
            }
            let Some(executable) = selected else {
                return Ok(canary_diagnostic_for(kind, HostCanaryStatus::Unavailable));
            };
            executable
        } else {
            let Some((_, executable)) =
                kind.inventory_wiring_locators(&self.data_root, &self.config_path, &host_config)
            else {
                return Ok(canary_diagnostic_for(kind, HostCanaryStatus::Unavailable));
            };
            executable
        };
        Ok(self
            .run(HostCanaryRequest {
                host_executable: host_executable.to_string_lossy().into_owned(),
                host_config: host_config.to_string_lossy().into_owned(),
            })
            .await)
    }

    pub async fn run(&self, request: HostCanaryRequest) -> HostCanaryDiagnostic {
        let Some(host_kind) = CanaryHostKind::from_host_config(Path::new(&request.host_config))
        else {
            return canary_diagnostic(HostCanaryStatus::Unavailable);
        };
        let host_id = host_kind.host_id();
        let _permit = {
            let Ok(mut running) = self.running.lock() else {
                return canary_diagnostic_for(host_kind, HostCanaryStatus::Unavailable);
            };
            if !running.insert(host_id) {
                return canary_diagnostic_for(host_kind, HostCanaryStatus::Running);
            }
            RunningHostGuard {
                running: Arc::clone(&self.running),
                host_id,
            }
        };
        let budget = Duration::from_secs(10);
        let result = tokio::time::timeout(budget, self.run_inner(host_kind, host_id, request))
            .await
            .unwrap_or_else(|_| canary_diagnostic_for(host_kind, HostCanaryStatus::TimedOut));
        if let Ok(mut state) = self.current.lock() {
            state.last_host = Some(host_id);
            if let Some(stored) = state.by_host.get_mut(host_id) {
                stored.diagnostic = result.clone();
            } else {
                state.by_host.insert(
                    host_id,
                    CurrentCanary {
                        identity: None,
                        diagnostic: result.clone(),
                    },
                );
            }
        }
        result
    }

    async fn run_inner(
        &self,
        host_kind: CanaryHostKind,
        host_id: &'static str,
        request: HostCanaryRequest,
    ) -> HostCanaryDiagnostic {
        use HostCanaryStatus as Status;
        if let Ok(mut state) = self.current.lock() {
            state.by_host.remove(host_id);
        }
        let host_config = Path::new(&request.host_config);
        if !Path::new(&request.host_executable).is_absolute()
            || request.host_executable.len() > 4096
            || request.host_config.len() > 4096
            || !host_config.is_absolute()
            || CanaryHostKind::from_host_config(host_config) != Some(host_kind)
        {
            return canary_diagnostic_for(host_kind, Status::Unavailable);
        }
        let Some(host_parent) = host_config.parent() else {
            return canary_diagnostic_for(host_kind, Status::Unavailable);
        };
        let host_probe_ok = match host_kind {
            CanaryHostKind::Codex => evertrace_codex::probe_install_host(
                Path::new(&request.host_executable),
                host_parent,
            )
            .is_ok_and(|probe| probe.hooks_enabled),
            CanaryHostKind::Pi => {
                evertrace_pi::probe_pi_host(Path::new(&request.host_executable), host_parent)
                    .is_ok()
            }
            CanaryHostKind::Agy => {
                let Ok(agy_config_dir) = evertrace_agy::install::managed_config_dir(host_config)
                else {
                    return canary_diagnostic_for(host_kind, Status::Unavailable);
                };
                evertrace_agy::probe_agy_host(Path::new(&request.host_executable), &agy_config_dir)
                    .is_ok()
            }
        };
        if !host_probe_ok {
            return canary_diagnostic_for(host_kind, Status::Unavailable);
        }
        let Some(identity) =
            CanaryIdentity::capture(host_kind, &self.data_root, &self.config_path, &request)
        else {
            return canary_diagnostic_for(host_kind, Status::Unavailable);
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
            return canary_diagnostic_for(host_kind, Status::IdentityChanged);
        }
        if self.writer.project().await.is_err() {
            return canary_diagnostic_for(host_kind, Status::Unavailable);
        }
        let nonce = evertrace_domain::revision::RevisionId::new_v7().to_string();
        let directory = self
            .data_root
            .join("runtime")
            .join(format!("smoke-{nonce}"));
        if fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .is_err()
        {
            return canary_diagnostic_for(host_kind, Status::Unavailable);
        }
        let Ok(metadata) = fs::symlink_metadata(&directory) else {
            return canary_diagnostic_for(host_kind, Status::Unavailable);
        };
        let mut guard = SmokeDirGuard {
            service: self.clone(),
            host_kind,
            host_id,
            directory: directory.clone(),
            directory_identity: (metadata.dev(), metadata.ino()),
            extra_dir: None,
            completed: false,
        };
        if let Ok(mut state) = self.current.lock() {
            state.last_host = Some(host_id);
            state.by_host.insert(
                host_id,
                CurrentCanary {
                    identity: Some(identity.clone()),
                    diagnostic: canary_diagnostic_for(host_kind, Status::Running),
                },
            );
        }
        let smoke = match host_kind {
            CanaryHostKind::Codex => {
                let native = self
                    .run_local_hook_smoke(
                        &identity,
                        &directory,
                        &nonce,
                        Duration::from_secs(5),
                        &mut guard.extra_dir,
                    )
                    .await;
                let mcp = self.verify_binding_roundtrip(&directory, &nonce);
                native.map(|observed| (observed, mcp, false))
            }
            CanaryHostKind::Pi => {
                self.run_pi_local_smoke(
                    &identity,
                    &directory,
                    &nonce,
                    Duration::from_secs(5),
                    &mut guard.extra_dir,
                )
                .await
            }
            CanaryHostKind::Agy => {
                self.run_agy_local_smoke(
                    &identity,
                    &directory,
                    &nonce,
                    Duration::from_secs(5),
                    &mut guard.extra_dir,
                )
                .await
            }
        };
        let require_capture = host_kind != CanaryHostKind::Codex;
        let simulated_local_smoke = host_kind == CanaryHostKind::Agy;
        let result = if !identity.wiring_valid() {
            canary_diagnostic_for(host_kind, Status::IdentityChanged)
        } else {
            match smoke {
                Ok((native_delivery_observed, mcp_claim_consumed, capture_receipt)) => {
                    let all_observed = native_delivery_observed
                        && mcp_claim_consumed
                        && (!require_capture || capture_receipt);
                    HostCanaryDiagnostic {
                        status: if all_observed {
                            Status::Observed
                        } else {
                            Status::EvidenceMissing
                        },
                        native_delivery_observed,
                        mcp_claim_consumed,
                        capture_receipt_observed: require_capture
                            && native_delivery_observed
                            && capture_receipt,
                        simulated_local_smoke,
                    }
                }
                Err(status) => canary_diagnostic_for(host_kind, status),
            }
        };
        if let Ok(mut state) = self.current.lock() {
            state.last_host = Some(host_id);
            state.by_host.insert(
                host_id,
                CurrentCanary {
                    identity: Some(identity),
                    diagnostic: result.clone(),
                },
            );
        }
        guard.completed = true;
        result
    }

    fn prepare_smoke_snapshot(
        &self,
        smoke_data: &Path,
        generation: u64,
    ) -> Result<(PathBuf, evertrace_capture::SpoolLimits), HostCanaryStatus> {
        let limits = evertrace_capture::SpoolLimits {
            high_watermark_bytes: 1 << 20,
            low_watermark_bytes: 512 << 10,
            max_main_files: 4,
            emergency_slots: 1,
        };
        let Ok(snapshot) = evertrace_capture::RuntimeSnapshot::for_data_dir(
            smoke_data,
            generation,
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
        let snapshot_path = evertrace_capture::RuntimeSnapshot::snapshot_path(smoke_data);
        if snapshot.publish(&snapshot_path).is_err() {
            return Err(HostCanaryStatus::Unavailable);
        }
        Ok((snapshot_path, limits))
    }

    fn start_smoke_harness(
        &self,
        prefix: &str,
        identity: &CanaryIdentity,
        nonce: &str,
        timeout: Duration,
        extra_dir: &mut Option<(PathBuf, (u64, u64))>,
    ) -> Result<SmokeHarness, HostCanaryStatus> {
        let deadline = Instant::now() + timeout;
        let (smoke_data, listener) = prepare_smoke_uds(prefix, nonce, extra_dir)?;
        let (snapshot_path, limits) =
            self.prepare_smoke_snapshot(&smoke_data, identity.generation)?;
        Ok(SmokeHarness {
            hook: identity.hook.clone(),
            smoke_data,
            snapshot_path,
            listener,
            limits,
            deadline,
        })
    }

    async fn run_local_hook_smoke(
        &self,
        identity: &CanaryIdentity,
        directory: &Path,
        nonce: &str,
        timeout: Duration,
        extra_dir: &mut Option<(PathBuf, (u64, u64))>,
    ) -> Result<bool, HostCanaryStatus> {
        let harness =
            self.start_smoke_harness("et-cx-smoke", identity, nonce, timeout, extra_dir)?;
        harness
            .run_native_post_tool_observe(NativePostToolSmoke {
                host_kind: NativeHostKind::Codex,
                directory,
                session_id: &format!("smoke-{nonce}"),
                transcript_name: &format!("rollout-smoke-{nonce}.jsonl"),
                turn_id: &format!("smoke-turn-{nonce}"),
                tool_use_id: &format!("smoke-tool-{nonce}"),
                tool_name: "Bash",
            })
            .await
    }

    fn handle_smoke_binding_rpc(
        &self,
        command: evertrace_protocol::command::Command,
        expect: &BindingExpectation<'_>,
    ) -> Option<evertrace_protocol::response::Response> {
        let evertrace_protocol::command::Command::IssueMcpBinding(issue) = command else {
            return None;
        };
        if issue.session_id != expect.session_id
            || issue.tool_use_id != expect.tool_use_id
            || expect
                .bound_cwd
                .is_some_and(|cwd| issue.bound_cwd.as_deref() != Some(cwd))
            || issue.original_input.workspace != expect.workspace
            || issue.original_input.input != expect.nonce
        {
            return None;
        }
        let grant = self
            .bindings
            .issue(crate::McpBindingIssue {
                session_id: issue.session_id,
                turn_id: issue.turn_id,
                tool_use_id: issue.tool_use_id,
                agent_id: issue.agent_id,
                bound_cwd: issue.bound_cwd,
                action: issue.original_input.action.as_str().into(),
                workspace: issue.original_input.workspace,
                input: issue.original_input.input,
                refs: issue.original_input.refs,
                launcher_protocol_revision: evertrace_codex::binding::BINDING_PROTOCOL_REVISION,
            })
            .ok()?;
        Some(evertrace_protocol::response::Response::McpBindingIssued(
            evertrace_protocol::response::McpBindingIssuedResponse {
                bound_workspace: grant.bound_workspace,
                expires_at_us: grant.expires_at_us,
            },
        ))
    }

    fn verify_smoke_binding_claim(
        &self,
        bound_workspace: String,
        expected_input: &str,
        expected_session_id: &str,
        expected_bound_cwd: Option<&str>,
    ) -> bool {
        let call = evertrace_codex::binding::CanonicalBindingCall {
            action: "search".into(),
            workspace: bound_workspace,
            input: expected_input.to_owned(),
            refs: Vec::new(),
        };
        self.bindings.resolve(&call).is_ok_and(|resolved| {
            resolved.mechanism == crate::McpScopeMechanism::ExactClaim
                && expected_bound_cwd.is_none_or(|cwd| resolved.bound_cwd.as_deref() == Some(cwd))
                && resolved
                    .anchor
                    .as_ref()
                    .is_some_and(|anchor| anchor.session_id == expected_session_id)
        })
    }

    async fn run_pi_local_smoke(
        &self,
        identity: &CanaryIdentity,
        directory: &Path,
        nonce: &str,
        timeout: Duration,
        extra_dir: &mut Option<(PathBuf, (u64, u64))>,
    ) -> Result<(bool, bool, bool), HostCanaryStatus> {
        use evertrace_codex::binding::{
            CODEX_EVERTRACE_TOOL_NAME, NativePermissionMode, NativeToolUse, NativeToolUseEvent,
        };
        use evertrace_protocol::mcp::{McpAction, McpToolInput};

        let harness =
            self.start_smoke_harness("et-pi-smoke", identity, nonce, timeout, extra_dir)?;

        let session_id = format!("pi-smoke-{nonce}");
        let workspace = format!("path_hint:{}", directory.display());
        let pretool_payload = serde_json::to_vec(&NativeToolUse {
            host_kind: NativeHostKind::Pi,
            cwd: directory.to_string_lossy().into_owned(),
            hook_event_name: NativeToolUseEvent::PreToolUse,
            model: "pi-smoke".into(),
            permission_mode: NativePermissionMode::Default,
            session_id: session_id.clone(),
            tool_input: McpToolInput {
                action: McpAction::Search,
                workspace: workspace.clone(),
                input: nonce.to_owned(),
                refs: Vec::new(),
            },
            tool_response: None,
            tool_name: CODEX_EVERTRACE_TOOL_NAME.into(),
            tool_use_id: "call_1/0".into(),
            transcript_path: None,
            turn_id: format!("pi-smoke-turn-{nonce}"),
            agent_id: None,
            agent_type: None,
        })
        .map_err(|_| HostCanaryStatus::Unavailable)?;
        let (native_binding_rpc_seen, mcp_claim_consumed) = harness
            .run_binding_step(
                self,
                &pretool_payload,
                &BindingExpectation {
                    session_id: &session_id,
                    tool_use_id: "call_1/0",
                    bound_cwd: None,
                    workspace: &workspace,
                    nonce,
                },
                |value| {
                    let specific = value.get("hookSpecificOutput")?;
                    if specific.get("hookEventName")?.as_str()? != "PreToolUse"
                        || specific.get("permissionDecision")?.as_str()? != "allow"
                    {
                        return None;
                    }
                    specific.get("updatedInput")?.get("workspace")?.as_str()
                },
            )
            .await?;

        let observe_verified = harness
            .run_native_post_tool_observe(NativePostToolSmoke {
                host_kind: NativeHostKind::Pi,
                directory,
                session_id: &session_id,
                transcript_name: &format!("pi-smoke-{nonce}.jsonl"),
                turn_id: &format!("pi-smoke-turn-{nonce}"),
                tool_use_id: "call_1/1",
                tool_name: "bash",
            })
            .await?;
        let native_delivery_observed = native_binding_rpc_seen && observe_verified;
        Ok((
            native_delivery_observed,
            mcp_claim_consumed,
            observe_verified,
        ))
    }

    async fn run_agy_local_smoke(
        &self,
        identity: &CanaryIdentity,
        directory: &Path,
        nonce: &str,
        timeout: Duration,
        extra_dir: &mut Option<(PathBuf, (u64, u64))>,
    ) -> Result<(bool, bool, bool), HostCanaryStatus> {
        let harness =
            self.start_smoke_harness("et-agy-smoke", identity, nonce, timeout, extra_dir)?;

        let conv_id = evertrace_domain::revision::RevisionId::new_v7().to_string();
        let cwd_str = directory.to_string_lossy().into_owned();
        let workspace = format!("path_hint:{cwd_str}");

        let lazy_payload = serde_json::to_vec(&serde_json::json!({
            "hookEventName": "PreToolUse",
            "conversationId": conv_id,
            "cwd": cwd_str,
            "modelName": "agy-smoke",
            "stepIdx": 0,
            "toolCall": {
                "id": "call_lazy_1",
                "name": "call_mcp_tool",
                "args": {
                    "ServerName": evertrace_agy::AGY_MCP_SERVER_NAME,
                    "ToolName": "evertrace",
                    "Arguments": {
                        "action": "search",
                        "workspace": workspace,
                        "input": nonce,
                        "refs": []
                    }
                }
            }
        }))
        .map_err(|_| HostCanaryStatus::Unavailable)?;
        let eager_payload = serde_json::to_vec(&serde_json::json!({
            "hookEventName": "PreToolUse",
            "conversationId": conv_id,
            "cwd": cwd_str,
            "modelName": "agy-smoke",
            "stepIdx": 1,
            "toolCall": {
                "id": "call_eager_1",
                "name": "mcp_evertrace_memory_evertrace",
                "args": {
                    "action": "search",
                    "workspace": workspace,
                    "input": nonce,
                    "refs": [],
                    "toolSummary": "AGY smoke memory search"
                }
            }
        }))
        .map_err(|_| HostCanaryStatus::Unavailable)?;
        let mut binding_rpc_ok = true;
        let mut mcp_claim_consumed = true;
        for (tool_use_id, payload, nested_args) in [
            ("call_lazy_1", lazy_payload, true),
            ("call_eager_1", eager_payload, false),
        ] {
            let (rpc_seen, step_claim) = harness
                .run_binding_step(
                    self,
                    &payload,
                    &BindingExpectation {
                        session_id: &conv_id,
                        tool_use_id,
                        bound_cwd: Some(&cwd_str),
                        workspace: &workspace,
                        nonce,
                    },
                    |value| {
                        if value.get("decision")?.as_str()? != "allow" {
                            return None;
                        }
                        let overwrite = value.get("overwrite")?;
                        if nested_args {
                            overwrite.get("Arguments")?.get("workspace")?.as_str()
                        } else {
                            overwrite.get("workspace")?.as_str()
                        }
                    },
                )
                .await?;
            binding_rpc_ok &= rpc_seen;
            mcp_claim_consumed &= step_claim;
        }

        let logs_dir = harness
            .smoke_data
            .join("brain")
            .join(&conv_id)
            .join(".system_generated")
            .join("logs");
        let full_transcript = logs_dir
            .join("transcript_full.jsonl")
            .to_string_lossy()
            .into_owned();
        let canonical_transcript = logs_dir
            .join("transcript.jsonl")
            .to_string_lossy()
            .into_owned();
        let stop_payload = serde_json::to_vec(&serde_json::json!({
            "hookEventName": "Stop",
            "conversationId": conv_id,
            "cwd": cwd_str,
            "modelName": "agy-smoke",
            "transcriptPath": full_transcript,
            "executionNum": 0,
            "terminationReason": "NO_TOOL_CALL",
            "fullyIdle": true,
            "continuationActive": false
        }))
        .map_err(|_| HostCanaryStatus::Unavailable)?;
        let stop_verified = harness
            .run_observe(
                &stop_payload,
                &conv_id,
                &canonical_transcript,
                Some(serde_json::json!({ "decision": "" })),
            )
            .await?;
        let native_delivery_observed = binding_rpc_ok && stop_verified;
        Ok((native_delivery_observed, mcp_claim_consumed, stop_verified))
    }

    fn verify_binding_roundtrip(&self, directory: &Path, nonce: &str) -> bool {
        let workspace = format!("path_hint:{}", directory.display());
        let session_id = format!("smoke-{nonce}");
        let Ok(grant) = self.bindings.issue(crate::McpBindingIssue {
            session_id: session_id.clone(),
            turn_id: format!("smoke-turn-{nonce}"),
            tool_use_id: format!("smoke-tool-{nonce}"),
            agent_id: None,
            bound_cwd: None,
            action: "search".into(),
            workspace,
            input: nonce.into(),
            refs: Vec::new(),
            launcher_protocol_revision: evertrace_codex::binding::BINDING_PROTOCOL_REVISION,
        }) else {
            return false;
        };
        self.verify_smoke_binding_claim(grant.bound_workspace, nonce, &session_id, None)
    }
}

struct SmokeChildGuard(Option<std::process::Child>);

impl Drop for SmokeChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn prepare_smoke_uds(
    prefix: &str,
    nonce: &str,
    extra_dir: &mut Option<(PathBuf, (u64, u64))>,
) -> Result<(PathBuf, tokio::net::UnixListener), HostCanaryStatus> {
    let short_nonce = &nonce[..nonce.len().min(12)];
    let smoke_data =
        std::env::temp_dir().join(format!("{prefix}-{}-{short_nonce}", std::process::id()));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&smoke_data)
        .map_err(|_| HostCanaryStatus::Unavailable)?;
    let smoke_meta =
        fs::symlink_metadata(&smoke_data).map_err(|_| HostCanaryStatus::Unavailable)?;
    *extra_dir = Some((smoke_data.clone(), (smoke_meta.dev(), smoke_meta.ino())));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(smoke_data.join("runtime"))
        .map_err(|_| HostCanaryStatus::Unavailable)?;
    evertrace_capture::DeviceKeyStore::new(smoke_data.join("keys"))
        .load_or_create()
        .map_err(|_| HostCanaryStatus::Unavailable)?;
    let sock_path = smoke_data.join("runtime/evertraced-v1.sock");
    let std_listener =
        StdUnixListener::bind(&sock_path).map_err(|_| HostCanaryStatus::Unavailable)?;
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))
        .map_err(|_| HostCanaryStatus::Unavailable)?;
    std_listener
        .set_nonblocking(true)
        .map_err(|_| HostCanaryStatus::Unavailable)?;
    let listener = tokio::net::UnixListener::from_std(std_listener)
        .map_err(|_| HostCanaryStatus::Unavailable)?;
    Ok((smoke_data, listener))
}

async fn run_hook_with_smoke_rpc<F>(
    hook: &Path,
    snapshot_path: &Path,
    payload: &[u8],
    listener: &tokio::net::UnixListener,
    deadline: Instant,
    mut handle: F,
) -> Result<(bool, Vec<u8>, bool), HostCanaryStatus>
where
    F: FnMut(
        evertrace_protocol::command::Command,
    ) -> Option<evertrace_protocol::response::Response>,
{
    use evertrace_protocol::{
        dto::{ClientKind, MAX_FRAME_SIZE, PROTOCOL_VERSION},
        envelope::{ClientEnvelope, ServerEnvelope},
        frame::{read_frame, write_frame},
        handshake::HandshakeAck,
        response::ResponseEnvelope,
    };

    let mut child = Command::new(hook)
        .arg("--runtime-snapshot")
        .arg(snapshot_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| HostCanaryStatus::Unavailable)?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(payload);
    }
    let mut owned = SmokeChildGuard(Some(child));
    let mut rpc_seen = false;
    let status = loop {
        tokio::select! {
            accepted = listener.accept(), if !rpc_seen => {
                let Ok((mut stream, _)) = accepted else {
                    break None;
                };
                let rem = deadline
                    .saturating_duration_since(Instant::now())
                    .max(Duration::from_millis(10));
                let Ok(ClientEnvelope::Handshake(handshake)) =
                    read_frame(&mut stream, MAX_FRAME_SIZE, rem).await
                else {
                    break None;
                };
                if handshake.client_kind != ClientKind::Hook
                    || write_frame(
                        &mut stream,
                        &ServerEnvelope::HandshakeAck(HandshakeAck {
                            protocol_version: PROTOCOL_VERSION,
                            build_id: "canary-smoke".into(),
                            max_frame: MAX_FRAME_SIZE as u32,
                        }),
                        MAX_FRAME_SIZE,
                        rem,
                    )
                    .await
                    .is_err()
                {
                    break None;
                }
                let rem = deadline
                    .saturating_duration_since(Instant::now())
                    .max(Duration::from_millis(10));
                let Ok(ClientEnvelope::Command(command)) =
                    read_frame(&mut stream, MAX_FRAME_SIZE, rem).await
                else {
                    break None;
                };
                let Some(response) = handle(command.command) else {
                    break None;
                };
                let _ = write_frame(
                    &mut stream,
                    &ServerEnvelope::Response(ResponseEnvelope {
                        request_id: command.request_id,
                        response,
                    }),
                    MAX_FRAME_SIZE,
                    rem,
                )
                .await;
                rpc_seen = true;
            }
            _ = tokio::time::sleep(Duration::from_millis(10)) => {
                match owned
                    .0
                    .as_mut()
                    .expect("child present")
                    .try_wait()
                    .map_err(|_| HostCanaryStatus::Unavailable)?
                {
                    Some(status) => break Some(status),
                    None if Instant::now() >= deadline => return Err(HostCanaryStatus::TimedOut),
                    None => {}
                }
            }
        }
    };
    let mut stdout_bytes = Vec::new();
    if let Some(mut child) = owned.0.take() {
        if status.is_none() {
            let _ = child.kill();
            let _ = child.wait();
        } else if let Some(mut stdout) = child.stdout.take() {
            let _ = stdout.read_to_end(&mut stdout_bytes);
        }
    }
    Ok((rpc_seen, stdout_bytes, status.is_some_and(|s| s.success())))
}

fn verify_smoke_spool_empty(smoke_data: &Path, limits: evertrace_capture::SpoolLimits) -> bool {
    let spool_dir = smoke_data.join("spool");
    if !spool_dir.exists() {
        return true;
    }
    evertrace_capture::DurableSpool::open_read_only(spool_dir, limits)
        .and_then(|spool| spool.read_durable_records(4, 1 << 20))
        .is_ok_and(|records| records.is_empty())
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
            canary_diagnostic_for(CanaryHostKind::Codex, HostCanaryStatus::TimedOut),
            canary_diagnostic(HostCanaryStatus::TimedOut)
        );
        assert!(
            canary_diagnostic_for(CanaryHostKind::Agy, HostCanaryStatus::TimedOut)
                .simulated_local_smoke
        );
        assert!(
            canary_diagnostic_for(CanaryHostKind::Agy, HostCanaryStatus::IdentityChanged)
                .simulated_local_smoke
        );
        assert!(
            canary_diagnostic_for(CanaryHostKind::Agy, HostCanaryStatus::Interrupted)
                .simulated_local_smoke
        );
    }

    #[test]
    fn canary_host_kind_and_agy_config_dir_validate_managed_plugin_layout() {
        let agy_cfg = Path::new("/home/u/.gemini/config/plugins/evertrace/mcp_config.json");
        assert_eq!(
            CanaryHostKind::from_host_config(Path::new("/home/u/.codex/config.toml")),
            Some(CanaryHostKind::Codex)
        );
        assert_eq!(
            CanaryHostKind::from_host_config(Path::new("/home/u/.pi/agent/mcp.json")),
            Some(CanaryHostKind::Pi)
        );
        assert_eq!(
            CanaryHostKind::from_host_config(agy_cfg),
            Some(CanaryHostKind::Agy)
        );
        assert_eq!(
            evertrace_agy::install::managed_config_dir(agy_cfg).ok(),
            Some(PathBuf::from("/home/u/.gemini/config"))
        );
        assert!(
            evertrace_agy::install::managed_config_dir(Path::new(
                "/home/u/.gemini/config/plugins/other/mcp_config.json"
            ))
            .is_err()
        );
        assert!(
            evertrace_agy::install::managed_config_dir(Path::new(
                "/plugins/evertrace/mcp_config.json"
            ))
            .is_err()
        );
    }
}
