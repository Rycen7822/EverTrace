use evertrace_domain::repository::{RecoveryOmission, WorktreeSnapshot};
use evertrace_store::StoreError;
use thiserror::Error;

pub const RECOVERY_ALGORITHM_REVISION: &str = "s16_recovery_v1";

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

    fn from_host_config(path: &std::path::Path) -> Option<Self> {
        match path.file_name().and_then(|name| name.to_str()) {
            Some("config.toml") => Some(Self::Codex),
            Some("mcp.json") => Some(Self::Pi),
            Some("mcp_config.json") => Some(Self::Agy),
            _ => None,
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

    fn default_host_config(self) -> Option<std::path::PathBuf> {
        match self {
            Self::Codex => {
                let home = std::env::var_os("CODEX_HOME")
                    .map(std::path::PathBuf::from)
                    .or_else(|| {
                        std::env::var_os("HOME")
                            .map(|value| std::path::PathBuf::from(value).join(".codex"))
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
                gemini_dir
                    .join("config")
                    .join("plugins")
                    .join(evertrace_agy::AGY_PLUGIN_NAME)
                    .join("mcp_config.json")
            }),
        }
    }

    fn inventory_wiring_locators(
        self,
        data_root: &std::path::Path,
        config_path: &std::path::Path,
        host_config: &std::path::Path,
    ) -> Option<(std::path::PathBuf, std::path::PathBuf)> {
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
        data_root: &std::path::Path,
        config_path: &std::path::Path,
        host_config: &std::path::Path,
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
        data_root: &std::path::Path,
        config_path: &std::path::Path,
        host_config: &std::path::Path,
    ) -> Option<(std::path::PathBuf, String)> {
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
    from_home: impl FnOnce(&std::path::Path, Option<&std::ffi::OsStr>) -> Option<std::path::PathBuf>,
) -> Option<std::path::PathBuf> {
    let env_dir = std::env::var_os(env_var);
    let dir = if let Some(home) = std::env::var_os("HOME").map(std::path::PathBuf::from) {
        from_home(&home, env_dir.as_deref())?
    } else {
        std::path::PathBuf::from(env_dir?)
    };
    dir.is_absolute().then_some(dir)
}

fn agy_config_dir_from_host_config(host_config: &std::path::Path) -> Option<std::path::PathBuf> {
    evertrace_agy::install::managed_plugin_dir(host_config)
        .ok()?
        .parent()?
        .parent()
        .map(std::path::Path::to_path_buf)
}

#[derive(Default)]
struct CanaryState {
    by_host: std::collections::BTreeMap<&'static str, CurrentCanary>,
    last_host: Option<&'static str>,
}

struct RunningHostGuard {
    running: std::sync::Arc<std::sync::Mutex<std::collections::BTreeSet<&'static str>>>,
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
    data_root: std::path::PathBuf,
    config_path: std::path::PathBuf,
    config_hash: [u8; 32],
    bindings: crate::McpBindingAuthority,
    running: std::sync::Arc<std::sync::Mutex<std::collections::BTreeSet<&'static str>>>,
    current: std::sync::Arc<std::sync::Mutex<CanaryState>>,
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
        let agy_cfg =
            std::path::Path::new("/home/u/.gemini/config/plugins/evertrace/mcp_config.json");
        assert_eq!(
            CanaryHostKind::from_host_config(std::path::Path::new("/home/u/.codex/config.toml")),
            Some(CanaryHostKind::Codex)
        );
        assert_eq!(
            CanaryHostKind::from_host_config(std::path::Path::new("/home/u/.pi/agent/mcp.json")),
            Some(CanaryHostKind::Pi)
        );
        assert_eq!(
            CanaryHostKind::from_host_config(agy_cfg),
            Some(CanaryHostKind::Agy)
        );
        assert_eq!(
            agy_config_dir_from_host_config(agy_cfg),
            Some(std::path::PathBuf::from("/home/u/.gemini/config"))
        );
        assert!(
            agy_config_dir_from_host_config(std::path::Path::new(
                "/home/u/.gemini/config/plugins/other/mcp_config.json"
            ))
            .is_none()
        );
        assert!(
            agy_config_dir_from_host_config(std::path::Path::new(
                "/plugins/evertrace/mcp_config.json"
            ))
            .is_none()
        );
    }
}

#[derive(Clone)]
struct CanaryIdentity {
    host_kind: CanaryHostKind,
    files: Vec<(std::path::PathBuf, [u64; 7])>,
    symlinks: Vec<(std::path::PathBuf, [u64; 7])>,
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

fn canary_symlink_identity(path: &std::path::Path) -> Option<[u64; 7]> {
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
    let uid = evertrace_codex::install::current_uid().ok()?;
    let value = std::fs::symlink_metadata(path).ok()?;
    if !value.file_type().is_symlink() || (value.uid() != 0 && value.uid() != uid) {
        return None;
    }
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
        host_kind: CanaryHostKind,
        data: &std::path::Path,
        config: &std::path::Path,
        request: &HostCanaryRequest,
    ) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;
        let host_config = std::path::Path::new(&request.host_config);
        let targets = host_kind.installed_wiring_targets(data, config, host_config)?;
        let runtime_path = evertrace_capture::RuntimeSnapshot::snapshot_path(data);
        let generation = evertrace_capture::RuntimeSnapshot::load(&runtime_path)
            .ok()?
            .generation;
        let hook = targets.hook.clone();
        let host_exe = std::path::PathBuf::from(&request.host_executable);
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
            std::path::PathBuf::from(&request.host_config),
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
        if matches!(host_kind, CanaryHostKind::Pi | CanaryHostKind::Agy) {
            if std::fs::symlink_metadata(&host_exe)
                .ok()?
                .file_type()
                .is_symlink()
            {
                let link_id = canary_symlink_identity(&host_exe)?;
                symlinks.push((host_exe.clone(), link_id));
                paths.push(std::fs::canonicalize(&host_exe).ok()?);
            } else {
                paths.push(host_exe);
            }
        } else {
            paths.push(host_exe);
        }
        let mut directories = Vec::new();
        for path in paths.iter().chain(symlinks.iter().map(|(path, _)| path)) {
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
        use std::os::unix::fs::MetadataExt;
        self.files
            .iter()
            .all(|(path, expected)| canary_file_identity(path).as_ref() == Some(expected))
            && self
                .symlinks
                .iter()
                .all(|(path, expected)| canary_symlink_identity(path).as_ref() == Some(expected))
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
    directory: std::path::PathBuf,
    directory_identity: (u64, u64),
    extra_dir: Option<(std::path::PathBuf, (u64, u64))>,
    completed: bool,
}

impl Drop for SmokeDirGuard {
    fn drop(&mut self) {
        use std::os::unix::fs::MetadataExt;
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
            if std::fs::symlink_metadata(dir).is_ok_and(|value| {
                value.is_dir()
                    && !value.file_type().is_symlink()
                    && (value.dev(), value.ino()) == identity
            }) && let Err(error) = std::fs::remove_dir_all(dir)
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

    /// Lists registered hosts using Native wiring verification without probing children or providers.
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
            if raw.len() > 4096 || CanaryHostKind::from_host_config(&normalized) != Some(kind) {
                return Err(());
            }
            if kind == CanaryHostKind::Agy
                && evertrace_agy::install::managed_plugin_dir(&normalized).is_err()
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
            let Some(agy_config_dir) = agy_config_dir_from_host_config(&host_config) else {
                return Ok(canary_diagnostic_for(kind, HostCanaryStatus::Unavailable));
            };
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            let mut selected = None;
            for candidate in candidates {
                if std::time::Instant::now() >= deadline {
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
        let Some(host_kind) =
            CanaryHostKind::from_host_config(std::path::Path::new(&request.host_config))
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
                running: std::sync::Arc::clone(&self.running),
                host_id,
            }
        };
        let budget = std::time::Duration::from_secs(10);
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
        use std::{
            io::Read,
            os::unix::fs::{DirBuilderExt, MetadataExt},
            time::Duration,
        };
        if let Ok(mut state) = self.current.lock() {
            state.by_host.remove(host_id);
        }
        let host_config = std::path::Path::new(&request.host_config);
        if !std::path::Path::new(&request.host_executable).is_absolute()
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
                std::path::Path::new(&request.host_executable),
                host_parent,
            )
            .is_ok_and(|probe| probe.hooks_enabled),
            CanaryHostKind::Pi => evertrace_pi::probe_pi_host(
                std::path::Path::new(&request.host_executable),
                host_parent,
            )
            .is_ok(),
            CanaryHostKind::Agy => {
                let Some(agy_config_dir) = agy_config_dir_from_host_config(host_config) else {
                    return canary_diagnostic_for(host_kind, Status::Unavailable);
                };
                evertrace_agy::probe_agy_host(
                    std::path::Path::new(&request.host_executable),
                    &agy_config_dir,
                )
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
        if std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .is_err()
        {
            return canary_diagnostic_for(host_kind, Status::Unavailable);
        }
        let Ok(metadata) = std::fs::symlink_metadata(&directory) else {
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
        let result = match host_kind {
            CanaryHostKind::Codex => {
                let native_delivery = self
                    .run_local_hook_smoke(
                        &identity,
                        &directory,
                        &nonce,
                        Duration::from_secs(5),
                        &mut guard.extra_dir,
                    )
                    .await;
                let mcp_claim_consumed = self.verify_binding_roundtrip(&directory, &nonce);
                if !identity.wiring_valid() {
                    canary_diagnostic(Status::IdentityChanged)
                } else {
                    match native_delivery {
                        Ok(true) if mcp_claim_consumed => HostCanaryDiagnostic {
                            status: Status::Observed,
                            native_delivery_observed: true,
                            mcp_claim_consumed: true,
                            capture_receipt_observed: false,
                            simulated_local_smoke: false,
                        },
                        Ok(observed) => HostCanaryDiagnostic {
                            status: Status::EvidenceMissing,
                            native_delivery_observed: observed,
                            mcp_claim_consumed,
                            capture_receipt_observed: false,
                            simulated_local_smoke: false,
                        },
                        Err(status) => canary_diagnostic(status),
                    }
                }
            }
            CanaryHostKind::Pi | CanaryHostKind::Agy => {
                let smoke = match host_kind {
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
                    CanaryHostKind::Codex => unreachable!(),
                };
                let simulated_local_smoke = host_kind == CanaryHostKind::Agy;
                if !identity.wiring_valid() {
                    canary_diagnostic_for(host_kind, Status::IdentityChanged)
                } else {
                    match smoke {
                        Ok((true, true, true)) => HostCanaryDiagnostic {
                            status: Status::Observed,
                            native_delivery_observed: true,
                            mcp_claim_consumed: true,
                            capture_receipt_observed: true,
                            simulated_local_smoke,
                        },
                        Ok((native_delivery_observed, mcp_claim_consumed, capture_receipt)) => {
                            HostCanaryDiagnostic {
                                status: Status::EvidenceMissing,
                                native_delivery_observed,
                                mcp_claim_consumed,
                                capture_receipt_observed: native_delivery_observed
                                    && capture_receipt,
                                simulated_local_smoke,
                            }
                        }
                        Err(status) => canary_diagnostic_for(host_kind, status),
                    }
                }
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
        smoke_data: &std::path::Path,
        generation: u64,
    ) -> Result<(std::path::PathBuf, evertrace_capture::SpoolLimits), HostCanaryStatus> {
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

    async fn run_local_hook_smoke(
        &self,
        identity: &CanaryIdentity,
        directory: &std::path::Path,
        nonce: &str,
        timeout: std::time::Duration,
        extra_dir: &mut Option<(std::path::PathBuf, (u64, u64))>,
    ) -> Result<bool, HostCanaryStatus> {
        let deadline = std::time::Instant::now() + timeout;
        let (smoke_data, listener) = prepare_smoke_uds("et-cx-smoke", nonce, extra_dir)?;
        let (snapshot_path, limits) =
            self.prepare_smoke_snapshot(&smoke_data, identity.generation)?;
        run_observe_source_smoke(
            &identity.hook,
            &snapshot_path,
            &smoke_data,
            directory,
            evertrace_codex::binding::NativeHostKind::Codex,
            &format!("smoke-{nonce}"),
            &format!("rollout-smoke-{nonce}.jsonl"),
            &format!("smoke-turn-{nonce}"),
            &format!("smoke-tool-{nonce}"),
            "Bash",
            &listener,
            limits,
            deadline,
        )
        .await
    }

    fn handle_smoke_binding_rpc(
        &self,
        command: evertrace_protocol::command::Command,
        expected_session_id: &str,
        expected_tool_use_id: &str,
        expected_bound_cwd: Option<&str>,
        expected_workspace: &str,
        expected_input: &str,
    ) -> Option<evertrace_protocol::response::Response> {
        let evertrace_protocol::command::Command::IssueMcpBinding(issue) = command else {
            return None;
        };
        if issue.session_id != expected_session_id
            || issue.tool_use_id != expected_tool_use_id
            || expected_bound_cwd.is_some_and(|cwd| issue.bound_cwd.as_deref() != Some(cwd))
            || issue.original_input.workspace != expected_workspace
            || issue.original_input.input != expected_input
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
        directory: &std::path::Path,
        nonce: &str,
        timeout: std::time::Duration,
        extra_dir: &mut Option<(std::path::PathBuf, (u64, u64))>,
    ) -> Result<(bool, bool, bool), HostCanaryStatus> {
        use evertrace_codex::binding::{
            CODEX_EVERTRACE_TOOL_NAME, NativeHostKind, NativePermissionMode, NativeToolUse,
            NativeToolUseEvent,
        };
        use evertrace_protocol::mcp::{McpAction, McpToolInput};
        use std::time::Instant;

        let deadline = Instant::now() + timeout;
        let (smoke_data, listener) = prepare_smoke_uds("et-pi-smoke", nonce, extra_dir)?;
        let (snapshot_path, limits) =
            self.prepare_smoke_snapshot(&smoke_data, identity.generation)?;

        // Step 1: PreToolUse(mcp__evertrace__evertrace) with nested codemode tool_use_id "call_1/0".
        let session_id = format!("pi-smoke-{nonce}");
        let workspace = format!("path_hint:{}", directory.display());
        let Ok(pretool_payload) = serde_json::to_vec(&NativeToolUse {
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
        }) else {
            return Err(HostCanaryStatus::Unavailable);
        };
        let (native_binding_rpc_seen, stdout_bytes, pretool_ok) = run_hook_with_smoke_rpc(
            &identity.hook,
            &snapshot_path,
            &pretool_payload,
            &listener,
            deadline,
            |command| {
                self.handle_smoke_binding_rpc(
                    command,
                    &session_id,
                    "call_1/0",
                    None,
                    &workspace,
                    nonce,
                )
            },
        )
        .await?;
        let mcp_claim_consumed = native_binding_rpc_seen
            && pretool_ok
            && serde_json::from_slice::<serde_json::Value>(&stdout_bytes)
                .ok()
                .and_then(|value| {
                    let specific = value.get("hookSpecificOutput")?;
                    if specific.get("hookEventName")?.as_str()? != "PreToolUse"
                        || specific.get("permissionDecision")?.as_str()? != "allow"
                    {
                        return None;
                    }
                    let bound = specific.get("updatedInput")?.get("workspace")?.as_str()?;
                    bound.starts_with("@bound:v1:").then(|| bound.to_owned())
                })
                .is_some_and(|bound_workspace| {
                    self.verify_smoke_binding_claim(bound_workspace, nonce, &session_id, None)
                });

        // Step 2: PostToolUse(host_kind = Pi) verifies lightweight ObserveSessionSource RPC with zero spool write.
        let observe_verified = run_observe_source_smoke(
            &identity.hook,
            &snapshot_path,
            &smoke_data,
            directory,
            NativeHostKind::Pi,
            &session_id,
            &format!("pi-smoke-{nonce}.jsonl"),
            &format!("pi-smoke-turn-{nonce}"),
            "call_1/1",
            "bash",
            &listener,
            limits,
            deadline,
        )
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
        directory: &std::path::Path,
        nonce: &str,
        timeout: std::time::Duration,
        extra_dir: &mut Option<(std::path::PathBuf, (u64, u64))>,
    ) -> Result<(bool, bool, bool), HostCanaryStatus> {
        use evertrace_protocol::{
            command::Command as ProtocolCommand,
            response::{Response, SessionSourceObservedResponse},
        };
        use std::time::Instant;

        let deadline = Instant::now() + timeout;
        let (smoke_data, listener) = prepare_smoke_uds("et-agy-smoke", nonce, extra_dir)?;
        let (snapshot_path, limits) =
            self.prepare_smoke_snapshot(&smoke_data, identity.generation)?;

        let conv_id = evertrace_domain::revision::RevisionId::new_v7().to_string();
        let cwd_str = directory.to_string_lossy().into_owned();
        let workspace = format!("path_hint:{cwd_str}");

        // Step 1a & 1b: Lazy `call_mcp_tool` and Eager `mcp_evertrace_memory_evertrace` PreToolUse.
        let Ok(lazy_payload) = serde_json::to_vec(&serde_json::json!({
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
        })) else {
            return Err(HostCanaryStatus::Unavailable);
        };
        let Ok(eager_payload) = serde_json::to_vec(&serde_json::json!({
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
        })) else {
            return Err(HostCanaryStatus::Unavailable);
        };
        let mut binding_rpc_ok = true;
        let mut mcp_claim_consumed = true;
        for (tool_use_id, payload, nested_args) in [
            ("call_lazy_1", lazy_payload, true),
            ("call_eager_1", eager_payload, false),
        ] {
            let (rpc_seen, stdout_bytes, ok) = run_hook_with_smoke_rpc(
                &identity.hook,
                &snapshot_path,
                &payload,
                &listener,
                deadline,
                |command| {
                    self.handle_smoke_binding_rpc(
                        command,
                        &conv_id,
                        tool_use_id,
                        Some(&cwd_str),
                        &workspace,
                        nonce,
                    )
                },
            )
            .await?;
            let step_claim = rpc_seen
                && ok
                && serde_json::from_slice::<serde_json::Value>(&stdout_bytes)
                    .ok()
                    .and_then(|value| {
                        if value.get("decision")?.as_str()? != "allow" {
                            return None;
                        }
                        let overwrite = value.get("overwrite")?;
                        let bound = if nested_args {
                            overwrite.get("Arguments")?.get("workspace")?.as_str()?
                        } else {
                            overwrite.get("workspace")?.as_str()?
                        };
                        bound.starts_with("@bound:v1:").then(|| bound.to_owned())
                    })
                    .is_some_and(|bound| {
                        self.verify_smoke_binding_claim(bound, nonce, &conv_id, Some(&cwd_str))
                    });
            binding_rpc_ok &= rpc_seen;
            mcp_claim_consumed &= step_claim;
        }

        // Step 2: camelCase Stop -> ObserveSessionSource (canonicalizing transcript_full -> transcript) with zero spool writes.
        let logs_dir = smoke_data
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
        let Ok(stop_payload) = serde_json::to_vec(&serde_json::json!({
            "hookEventName": "Stop",
            "conversationId": conv_id,
            "cwd": cwd_str,
            "modelName": "agy-smoke",
            "transcriptPath": full_transcript,
            "executionNum": 0,
            "terminationReason": "NO_TOOL_CALL",
            "fullyIdle": true,
            "continuationActive": false
        })) else {
            return Err(HostCanaryStatus::Unavailable);
        };
        let (stop_rpc, stop_stdout, stop_ok) = run_hook_with_smoke_rpc(
            &identity.hook,
            &snapshot_path,
            &stop_payload,
            &listener,
            deadline,
            |command| match command {
                ProtocolCommand::ObserveSessionSource(obs)
                    if obs.session_id == conv_id && obs.transcript_path == canonical_transcript =>
                {
                    Some(Response::SessionSourceObserved(
                        SessionSourceObservedResponse { changed: true },
                    ))
                }
                _ => None,
            },
        )
        .await?;
        let stop_stdout_ok = serde_json::from_slice::<serde_json::Value>(&stop_stdout)
            .is_ok_and(|value| value == serde_json::json!({ "decision": "" }));
        let stop_verified =
            stop_ok && stop_rpc && stop_stdout_ok && verify_smoke_spool_empty(&smoke_data, limits);
        let native_delivery_observed = binding_rpc_ok && stop_verified;
        Ok((native_delivery_observed, mcp_claim_consumed, stop_verified))
    }

    fn verify_binding_roundtrip(&self, directory: &std::path::Path, nonce: &str) -> bool {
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
    extra_dir: &mut Option<(std::path::PathBuf, (u64, u64))>,
) -> Result<(std::path::PathBuf, tokio::net::UnixListener), HostCanaryStatus> {
    use std::os::unix::{
        fs::{DirBuilderExt, MetadataExt, PermissionsExt},
        net::UnixListener as StdUnixListener,
    };
    let short_nonce = &nonce[..nonce.len().min(12)];
    let smoke_data =
        std::env::temp_dir().join(format!("{prefix}-{}-{short_nonce}", std::process::id()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&smoke_data)
        .map_err(|_| HostCanaryStatus::Unavailable)?;
    let smoke_meta =
        std::fs::symlink_metadata(&smoke_data).map_err(|_| HostCanaryStatus::Unavailable)?;
    *extra_dir = Some((smoke_data.clone(), (smoke_meta.dev(), smoke_meta.ino())));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(smoke_data.join("runtime"))
        .map_err(|_| HostCanaryStatus::Unavailable)?;
    evertrace_capture::DeviceKeyStore::new(smoke_data.join("keys"))
        .load_or_create()
        .map_err(|_| HostCanaryStatus::Unavailable)?;
    let sock_path = smoke_data.join("runtime/evertraced-v1.sock");
    let std_listener =
        StdUnixListener::bind(&sock_path).map_err(|_| HostCanaryStatus::Unavailable)?;
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
        .map_err(|_| HostCanaryStatus::Unavailable)?;
    std_listener
        .set_nonblocking(true)
        .map_err(|_| HostCanaryStatus::Unavailable)?;
    let listener = tokio::net::UnixListener::from_std(std_listener)
        .map_err(|_| HostCanaryStatus::Unavailable)?;
    Ok((smoke_data, listener))
}

#[allow(clippy::too_many_arguments)]
async fn run_observe_source_smoke(
    hook: &std::path::Path,
    snapshot_path: &std::path::Path,
    smoke_data: &std::path::Path,
    directory: &std::path::Path,
    host_kind: evertrace_codex::binding::NativeHostKind,
    session_id: &str,
    transcript_name: &str,
    turn_id: &str,
    tool_use_id: &str,
    tool_name: &str,
    listener: &tokio::net::UnixListener,
    limits: evertrace_capture::SpoolLimits,
    deadline: std::time::Instant,
) -> Result<bool, HostCanaryStatus> {
    use evertrace_codex::binding::{NativePermissionMode, NativeToolUse, NativeToolUseEvent};
    use evertrace_protocol::{
        command::Command as ProtocolCommand,
        response::{Response, SessionSourceObservedResponse},
    };

    let transcript = smoke_data
        .join(transcript_name)
        .to_string_lossy()
        .into_owned();
    let Ok(payload) = serde_json::to_vec(&NativeToolUse {
        host_kind,
        cwd: directory.to_string_lossy().into_owned(),
        hook_event_name: NativeToolUseEvent::PostToolUse,
        model: "smoke".into(),
        permission_mode: NativePermissionMode::Default,
        session_id: session_id.to_owned(),
        tool_input: serde_json::json!({}),
        tool_response: Some(serde_json::json!({})),
        tool_name: tool_name.to_owned(),
        tool_use_id: tool_use_id.to_owned(),
        transcript_path: Some(transcript.clone()),
        turn_id: turn_id.to_owned(),
        agent_id: None,
        agent_type: None,
    }) else {
        return Err(HostCanaryStatus::Unavailable);
    };
    let (observed, _, ok) = run_hook_with_smoke_rpc(
        hook,
        snapshot_path,
        &payload,
        listener,
        deadline,
        |command| match command {
            ProtocolCommand::ObserveSessionSource(obs)
                if obs.session_id == session_id && obs.transcript_path == transcript =>
            {
                Some(Response::SessionSourceObserved(
                    SessionSourceObservedResponse { changed: true },
                ))
            }
            _ => None,
        },
    )
    .await?;
    Ok(ok && observed && verify_smoke_spool_empty(smoke_data, limits))
}

async fn run_hook_with_smoke_rpc<F>(
    hook: &std::path::Path,
    snapshot_path: &std::path::Path,
    payload: &[u8],
    listener: &tokio::net::UnixListener,
    deadline: std::time::Instant,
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
    use std::{
        io::{Read, Write},
        process::{Command, Stdio},
        time::{Duration, Instant},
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

fn verify_smoke_spool_empty(
    smoke_data: &std::path::Path,
    limits: evertrace_capture::SpoolLimits,
) -> bool {
    let spool_dir = smoke_data.join("spool");
    if !spool_dir.exists() {
        return true;
    }
    evertrace_capture::DurableSpool::open_read_only(spool_dir, limits)
        .and_then(|spool| spool.read_durable_records(4, 1 << 20))
        .is_ok_and(|records| records.is_empty())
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
