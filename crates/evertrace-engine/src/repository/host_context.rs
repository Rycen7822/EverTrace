use std::ffi::OsStr;
use std::fs::{self, File, Metadata};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Weak;
use std::time::{Duration, Instant};

use evertrace_codex::binding::NativeHostKind;
use evertrace_pi::inventory::PiResourceFlags;

const OBSERVATION_BUDGET: Duration = Duration::from_millis(250);
const PI_OBSERVATION_BUDGET: Duration = Duration::from_millis(1500);
const OBSERVATION_BYTES: usize = 128 * 1024;
const MAX_ARGUMENTS: usize = 128;
const SHEBANG_PEEK_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeHostPeer {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct FileIdentity {
    device: u64,
    inode: u64,
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl From<Metadata> for FileIdentity {
    fn from(value: Metadata) -> Self {
        Self {
            device: value.dev(),
            inode: value.ino(),
            size: value.len(),
            modified: (value.mtime(), value.mtime_nsec()),
            changed: (value.ctime(), value.ctime_nsec()),
        }
    }
}

struct ReadBudget {
    deadline: Instant,
    remaining: usize,
}

impl ReadBudget {
    fn new() -> Self {
        Self {
            deadline: Instant::now() + OBSERVATION_BUDGET,
            remaining: OBSERVATION_BYTES,
        }
    }

    fn check(&self) -> Option<()> {
        (Instant::now() < self.deadline).then_some(())
    }

    fn read(&mut self, path: &Path) -> Option<Vec<u8>> {
        self.check()?;
        let mut bytes = Vec::new();
        File::open(path)
            .ok()?
            .take(self.remaining as u64 + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        self.remaining = self.remaining.checked_sub(bytes.len())?;
        self.check()?;
        Some(bytes)
    }
}

struct NativeProcess {
    directory: File,
    pid: u32,
    owner: (u32, u32),
    parent: u32,
    start_time: u64,
    executable: FileIdentity,
    namespaces: [PathBuf; 3],
}

impl NativeProcess {
    fn open(pid: u32, budget: &mut ReadBudget) -> Option<Self> {
        budget.check()?;
        let directory = File::open(format!("/proc/{pid}")).ok()?;
        let metadata = directory.metadata().ok()?;
        let base = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
        let (parent, start_time) = process_time(&budget.read(&base.join("stat"))?)?;
        let executable = File::open(base.join("exe")).ok()?.metadata().ok()?.into();
        let namespaces =
            ["pid", "user", "mnt"].map(|kind| fs::read_link(base.join("ns").join(kind)));
        let [pid_ns, user_ns, mount_ns] = namespaces;
        Some(Self {
            directory,
            pid,
            owner: (metadata.uid(), metadata.gid()),
            parent,
            start_time,
            executable,
            namespaces: [pid_ns.ok()?, user_ns.ok()?, mount_ns.ok()?],
        })
    }

    fn path(&self, name: &str) -> PathBuf {
        PathBuf::from(format!(
            "/proc/self/fd/{}/{name}",
            self.directory.as_raw_fd()
        ))
    }

    fn revalidate(&self, budget: &mut ReadBudget) -> Option<()> {
        // Check both the pinned directory and its current numeric locator. A
        // reused PID, exited task, changed executable or reparent is not a retry.
        let current = Self::open(self.pid, budget)?;
        let metadata = self.directory.metadata().ok()?;
        let current_metadata = current.directory.metadata().ok()?;
        if metadata.dev() != current_metadata.dev()
            || metadata.ino() != current_metadata.ino()
            || current.owner != self.owner
            || current.parent != self.parent
            || current.start_time != self.start_time
            || current.executable != self.executable
            || current.namespaces != self.namespaces
            || process_time(&budget.read(&self.path("stat"))?)? != (self.parent, self.start_time)
        {
            return None;
        }
        budget.check()
    }
}

enum HostProcessBinding {
    DirectExecutable {
        executable_path: PathBuf,
        allow_symlink_host: bool,
    },
    AgyManagedLanguageServer {
        resolved_path: PathBuf,
    },
    InterpretedScript {
        runtime_path: PathBuf,
        launcher_canonical: PathBuf,
        launcher_identity: FileIdentity,
        script_path: PathBuf,
        script_identity: FileIdentity,
    },
}

impl HostProcessBinding {
    fn revalidate(&self, host_path: &Path, host: &NativeProcess) -> bool {
        match self {
            Self::DirectExecutable {
                executable_path,
                allow_symlink_host,
            } => {
                if !allow_symlink_host {
                    return file_identity(host_path)
                        .is_some_and(|identity| identity == host.executable);
                }
                resolve_pi_host_canonical(host_path, host.owner.0).is_some_and(|(canonical, _)| {
                    canonical == *executable_path
                        && file_identity(executable_path)
                            .is_some_and(|identity| identity == host.executable)
                })
            }
            Self::AgyManagedLanguageServer { resolved_path } => {
                evertrace_agy::capabilities::is_agy_managed_language_server_match(
                    host_path,
                    resolved_path,
                    host.owner.0,
                ) && file_identity(resolved_path)
                    .is_some_and(|identity| identity == host.executable)
            }
            Self::InterpretedScript {
                runtime_path,
                launcher_canonical,
                launcher_identity,
                script_path,
                script_identity,
            } => {
                resolve_pi_host_canonical(host_path, host.owner.0)
                    .is_some_and(|(canonical, _)| canonical == *launcher_canonical)
                    && safe_owned_file_identity(launcher_canonical, host.owner.0)
                        .is_some_and(|identity| identity == *launcher_identity)
                    && safe_owned_file_identity(runtime_path, host.owner.0)
                        .is_some_and(|identity| identity == host.executable)
                    && safe_owned_file_identity(script_path, host.owner.0)
                        .is_some_and(|identity| identity == *script_identity)
            }
        }
    }
}

pub(crate) struct NativeHostContext {
    connection: Weak<()>,
    child: NativeProcess,
    host: NativeProcess,
    cli_path: PathBuf,
    host_path: PathBuf,
    host_binding: HostProcessBinding,
    config_path: PathBuf,
    config_identity: FileIdentity,
    child_cwd: PathBuf,
    pub(crate) host_kind: NativeHostKind,
    pub(crate) home: PathBuf,
    pub(crate) cwd: PathBuf,
    pub(crate) config_root: PathBuf,
    pub(crate) profile: Option<String>,
    pub(crate) selections_observed: bool,
    pub(crate) pi_flags: Option<PiResourceFlags>,
}

fn host_kind_from_config_path(config_path: &Path) -> Option<NativeHostKind> {
    match config_path.file_name().and_then(OsStr::to_str) {
        Some("config.toml") => Some(NativeHostKind::Codex),
        Some("mcp.json") => Some(NativeHostKind::Pi),
        Some("mcp_config.json") => Some(NativeHostKind::Agy),
        _ => None,
    }
}

impl NativeHostContext {
    pub(crate) fn observe(
        peer: NativeHostPeer,
        connection: Weak<()>,
        data_root: &Path,
        effective_cwd: Option<&Path>,
    ) -> Option<Self> {
        let mut budget = ReadBudget::new();
        let child = NativeProcess::open(peer.pid, &mut budget)?;
        if child.owner != (peer.uid, peer.gid) {
            return None;
        }
        let argv = budget.read(&child.path("cmdline"))?;
        let args = arguments(&argv)?;
        let [
            _,
            "--config",
            config,
            "--mcp",
            "--host-executable",
            host_locator,
            "--host-config",
            host_config,
        ] = args.as_slice()
        else {
            return None;
        };
        let config_path = absolute(host_config)?;
        let evertrace_config = absolute(config)?;
        let host_locator_path = absolute(host_locator)?;
        let host_kind = host_kind_from_config_path(&config_path)?;
        let (cli_path, host_path) = match host_kind {
            NativeHostKind::Codex => evertrace_codex::install::inventory_wiring_locators(
                data_root,
                &evertrace_config,
                &config_path,
            )
            .ok()?,
            NativeHostKind::Pi => evertrace_pi::install::inventory_wiring_locators(
                data_root,
                &evertrace_config,
                &config_path,
            )
            .ok()?,
            NativeHostKind::Agy => evertrace_agy::install::inventory_wiring_locators(
                data_root,
                &evertrace_config,
                &config_path,
            )
            .ok()?,
        };
        let locator_matches = host_path == host_locator_path
            || (host_kind == NativeHostKind::Agy
                && evertrace_agy::capabilities::is_agy_managed_language_server_match(
                    &host_locator_path,
                    &host_path,
                    peer.uid,
                ));
        if !locator_matches {
            return None;
        }
        let host = NativeProcess::open(child.parent, &mut budget)?;
        let own = NativeProcess::open(std::process::id(), &mut budget)?;
        if host.owner != child.owner
            || host.namespaces != child.namespaces
            || host.namespaces != own.namespaces
            || file_identity(&cli_path)? != child.executable
        {
            return None;
        }
        match host_kind {
            NativeHostKind::Codex => Self::observe_codex(
                connection,
                child,
                host,
                cli_path,
                host_path,
                config_path,
                &mut budget,
            ),
            NativeHostKind::Pi => {
                budget.deadline = Instant::now() + PI_OBSERVATION_BUDGET;
                Self::observe_pi(
                    connection,
                    child,
                    host,
                    cli_path,
                    host_path,
                    config_path,
                    &mut budget,
                )
            }
            NativeHostKind::Agy => {
                budget.deadline = Instant::now() + PI_OBSERVATION_BUDGET;
                Self::observe_agy(
                    connection,
                    child,
                    host,
                    cli_path,
                    host_path,
                    config_path,
                    effective_cwd,
                    &mut budget,
                )
            }
        }
    }

    fn observe_codex(
        connection: Weak<()>,
        child: NativeProcess,
        host: NativeProcess,
        cli_path: PathBuf,
        host_path: PathBuf,
        config_path: PathBuf,
        budget: &mut ReadBudget,
    ) -> Option<Self> {
        if file_identity(&host_path)? != host.executable {
            return None;
        }
        let executable = File::open(host.path("exe")).ok()?;
        if FileIdentity::from(executable.metadata().ok()?) != host.executable
            || !evertrace_codex::inventory_profile_version(
                &PathBuf::from(format!("/proc/self/fd/{}", executable.as_raw_fd())),
                budget.deadline,
            )
        {
            return None;
        }
        let config_identity = file_identity(&config_path)?;
        let cwd = fs::read_link(child.path("cwd")).ok()?;
        absolute(cwd.to_str()?)?;
        let environment = budget.read(&host.path("environ"))?;
        let home = environment_path(&environment, b"HOME=")?;
        let config_root = if environment
            .split(|byte| *byte == 0)
            .any(|entry| entry.starts_with(b"CODEX_HOME="))
        {
            environment_path(&environment, b"CODEX_HOME=")?
        } else {
            home.join(".codex")
        };
        if config_root.join("config.toml") != config_path {
            return None;
        }
        let host_arguments = budget.read(&host.path("cmdline"))?;
        let (requested_profile, mut selections_observed) =
            source_selections(&arguments(&host_arguments)?);
        let config = budget.read(&config_path)?;
        let profile = match evertrace_codex::inventory::selected_profile(
            &config,
            requested_profile.as_deref(),
        ) {
            Ok(profile) => profile,
            Err(_) => {
                selections_observed = false;
                requested_profile
            }
        };
        let host_binding = HostProcessBinding::DirectExecutable {
            executable_path: host_path.clone(),
            allow_symlink_host: false,
        };
        let result = Self {
            connection,
            child,
            host,
            cli_path,
            host_path,
            host_binding,
            config_path,
            config_identity,
            child_cwd: cwd.clone(),
            host_kind: NativeHostKind::Codex,
            home,
            cwd,
            config_root,
            profile,
            selections_observed,
            pi_flags: None,
        };
        result.revalidate_before(budget)?;
        Some(result)
    }

    fn observe_pi(
        connection: Weak<()>,
        child: NativeProcess,
        host: NativeProcess,
        cli_path: PathBuf,
        host_path: PathBuf,
        config_path: PathBuf,
        budget: &mut ReadBudget,
    ) -> Option<Self> {
        let config_identity = file_identity(&config_path)?;
        let cwd = fs::read_link(child.path("cwd")).ok()?;
        absolute(cwd.to_str()?)?;
        let environment = budget.read(&host.path("environ"))?;
        let home = environment_path(&environment, b"HOME=")?;
        let config_root = resolve_pi_agent_dir_env(&environment, &home)?;
        if config_path.parent()? != config_root.as_path() {
            return None;
        }
        let host_arguments = budget.read(&host.path("cmdline"))?;
        let host_args = arguments(&host_arguments)?;
        let host_exe_path = fs::read_link(host.path("exe")).ok()?;
        let shape = classify_pi_host_shape(
            &host.executable,
            &host_exe_path,
            &host_path,
            host.owner.0,
            &config_root,
            &host_args,
        )?;
        let (host_binding, arg_start) = match shape {
            PiHostShape::StandaloneBinary {
                canonical_host,
                allow_symlink_host,
            } => {
                let executable = File::open(host.path("exe")).ok()?;
                if FileIdentity::from(executable.metadata().ok()?) != host.executable
                    || !evertrace_pi::inventory_profile_version(
                        &PathBuf::from(format!("/proc/self/fd/{}", executable.as_raw_fd())),
                        budget.deadline,
                    )
                {
                    return None;
                }
                (
                    HostProcessBinding::DirectExecutable {
                        executable_path: canonical_host,
                        allow_symlink_host,
                    },
                    0usize,
                )
            }
            PiHostShape::ManagedLauncher {
                runtime_path,
                launcher_canonical,
                launcher_identity,
                script_path,
                script_identity,
            }
            | PiHostShape::ShebangScript {
                runtime_path,
                launcher_canonical,
                launcher_identity,
                script_path,
                script_identity,
            } => {
                if !evertrace_pi::inventory_profile_version_with_runtime(
                    &runtime_path,
                    &script_path,
                    budget.deadline,
                ) {
                    return None;
                }
                (
                    HostProcessBinding::InterpretedScript {
                        runtime_path,
                        launcher_canonical,
                        launcher_identity,
                        script_path,
                        script_identity,
                    },
                    1usize,
                )
            }
        };
        let flag_args: Vec<String> = host_args
            .get(arg_start..)
            .unwrap_or(&[])
            .iter()
            .map(|arg| (*arg).to_owned())
            .collect();
        let pi_flags = PiResourceFlags::from_host_args(&flag_args);
        let selections_observed = pi_flags.selections_observed;
        let result = Self {
            connection,
            child,
            host,
            cli_path,
            host_path,
            host_binding,
            config_path,
            config_identity,
            child_cwd: cwd.clone(),
            host_kind: NativeHostKind::Pi,
            home,
            cwd,
            config_root,
            profile: None,
            selections_observed,
            pi_flags: Some(pi_flags),
        };
        result.revalidate_before(budget)?;
        Some(result)
    }

    #[allow(clippy::too_many_arguments)]
    fn observe_agy(
        connection: Weak<()>,
        child: NativeProcess,
        host: NativeProcess,
        cli_path: PathBuf,
        host_path: PathBuf,
        config_path: PathBuf,
        effective_cwd: Option<&Path>,
        budget: &mut ReadBudget,
    ) -> Option<Self> {
        let config_identity = file_identity(&config_path)?;
        let child_cwd = fs::read_link(child.path("cwd")).ok()?;
        absolute(child_cwd.to_str()?)?;
        let cwd = effective_cwd.and_then(|path| path.to_str().and_then(absolute))?;
        let environment = budget.read(&host.path("environ"))?;
        let home = environment_path(&environment, b"HOME=")?;
        let config_root = resolve_agy_config_dir_env(&environment, &home)?;
        let expected_config = config_root
            .join("plugins")
            .join(evertrace_agy::AGY_PLUGIN_NAME)
            .join("mcp_config.json");
        if config_path != expected_config {
            return None;
        }
        validate_dir_chain(&config_root, host.owner.0, false)?;
        let host_exe_path = fs::read_link(host.path("exe")).ok()?;
        let (resolved_exe, host_binding) = verify_agy_parent_executable(
            &host_path,
            &host_exe_path,
            &host.executable,
            host.owner.0,
        )?;
        let agy_kind = if resolved_exe.file_name() == Some(OsStr::new("language_server")) {
            evertrace_agy::AgyHostKind::LanguageServer
        } else {
            evertrace_agy::AgyHostKind::Cli
        };
        let executable = File::open(host.path("exe")).ok()?;
        if FileIdentity::from(executable.metadata().ok()?) != host.executable
            || !evertrace_agy::capabilities::inventory_profile_version_for_kind(
                &PathBuf::from(format!("/proc/self/fd/{}", executable.as_raw_fd())),
                agy_kind,
                budget.deadline,
            )
        {
            return None;
        }
        let host_arguments = budget.read(&host.path("cmdline"))?;
        let selections_observed =
            agy_host_cmdline_selections_observed(&arguments(&host_arguments)?);
        let result = Self {
            connection,
            child,
            host,
            cli_path,
            host_path,
            host_binding,
            config_path,
            config_identity,
            child_cwd,
            host_kind: NativeHostKind::Agy,
            home,
            cwd,
            config_root,
            profile: None,
            selections_observed,
            pi_flags: None,
        };
        result.revalidate_before(budget)?;
        Some(result)
    }

    pub(crate) fn current(&self) -> bool {
        self.revalidate_before(&mut ReadBudget::new()).is_some()
    }

    pub(crate) fn current_before(&self, deadline: Instant) -> bool {
        let mut budget = ReadBudget::new();
        budget.deadline = budget.deadline.min(deadline);
        self.revalidate_before(&mut budget).is_some()
    }

    fn revalidate_before(&self, budget: &mut ReadBudget) -> Option<()> {
        let _connection = self.connection.upgrade()?;
        self.child.revalidate(budget)?;
        self.host.revalidate(budget)?;
        if file_identity(&self.cli_path)? != self.child.executable
            || !self.host_binding.revalidate(&self.host_path, &self.host)
            || file_identity(&self.config_path)? != self.config_identity
            || fs::read_link(self.child.path("cwd")).ok()? != self.child_cwd
        {
            return None;
        }
        budget.check()
    }

    #[cfg(test)]
    pub(crate) fn for_test_agy(
        connection: Weak<()>,
        home: PathBuf,
        config_root: PathBuf,
        cwd: PathBuf,
        selections_observed: bool,
    ) -> Option<Self> {
        let mut budget = ReadBudget::new();
        let pid = std::process::id();
        let child = NativeProcess::open(pid, &mut budget)?;
        let host = NativeProcess::open(pid, &mut budget)?;
        let exe = fs::read_link(child.path("exe")).ok()?;
        let child_cwd = fs::read_link(child.path("cwd")).ok()?;
        let config_path = config_root
            .join("plugins")
            .join(evertrace_agy::AGY_PLUGIN_NAME)
            .join("mcp_config.json");
        let config_identity = file_identity(&config_path)?;
        let result = Self {
            connection,
            child,
            host,
            cli_path: exe.clone(),
            host_path: exe.clone(),
            host_binding: HostProcessBinding::DirectExecutable {
                executable_path: exe,
                allow_symlink_host: false,
            },
            config_path,
            config_identity,
            child_cwd,
            host_kind: NativeHostKind::Agy,
            home,
            cwd,
            config_root,
            profile: None,
            selections_observed,
            pi_flags: None,
        };
        result.revalidate_before(&mut budget)?;
        Some(result)
    }
}

fn file_identity(path: &Path) -> Option<FileIdentity> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return None;
    }
    let file = File::open(path).ok()?;
    let opened: FileIdentity = file.metadata().ok()?.into();
    (opened == metadata.into()).then_some(opened)
}

fn process_time(bytes: &[u8]) -> Option<(u32, u64)> {
    let text = std::str::from_utf8(bytes).ok()?;
    let fields = text
        .get(text.rfind(')')? + 2..)?
        .split_ascii_whitespace()
        .collect::<Vec<_>>();
    Some((fields.get(1)?.parse().ok()?, fields.get(19)?.parse().ok()?))
}

fn arguments(bytes: &[u8]) -> Option<Vec<&str>> {
    if bytes.last() != Some(&0) {
        return None;
    }
    let args = bytes[..bytes.len() - 1]
        .split(|byte| *byte == 0)
        .map(std::str::from_utf8)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    (args.len() <= MAX_ARGUMENTS).then_some(args)
}

fn absolute(value: &str) -> Option<PathBuf> {
    evertrace_codex::binding::valid_lexical_absolute_path(value).then(|| PathBuf::from(value))
}

impl PartialEq for NativeHostContext {
    fn eq(&self, other: &Self) -> bool {
        self.connection.ptr_eq(&other.connection)
            && self.host_kind == other.host_kind
            && self.child.pid == other.child.pid
            && self.child.start_time == other.child.start_time
            && self.host.pid == other.host.pid
            && self.host.start_time == other.host.start_time
            && self.config_identity == other.config_identity
            && self.home == other.home
            && self.config_root == other.config_root
            && self.child_cwd == other.child_cwd
            && self.cwd == other.cwd
            && self.profile == other.profile
            && self.selections_observed == other.selections_observed
            && self.pi_flags == other.pi_flags
    }
}

impl Eq for NativeHostContext {}

fn open_verified_hook_peer(
    peer: NativeHostPeer,
    deadline: Instant,
) -> Option<(ReadBudget, NativeProcess, Vec<u8>, PathBuf)> {
    let mut budget = ReadBudget {
        deadline: deadline.min(Instant::now() + OBSERVATION_BUDGET),
        remaining: OBSERVATION_BYTES,
    };
    let daemon = NativeProcess::open(std::process::id(), &mut budget)?;
    let hook = NativeProcess::open(peer.pid, &mut budget)?;
    if hook.owner != (peer.uid, peer.gid)
        || hook.owner.0 != daemon.owner.0
        || hook.namespaces != daemon.namespaces
    {
        return None;
    }
    let environment = budget.read(&hook.path("environ"))?;
    let home = environment_path(&environment, b"HOME=")?;
    Some((budget, hook, environment, home))
}

fn observe_verified_hook_config_root(
    peer: NativeHostPeer,
    deadline: Instant,
    resolve_and_verify: impl FnOnce(
        &[u8],
        &Path,
        u32,
    ) -> Option<(
        PathBuf,
        evertrace_codex::install::InstalledWiringTargets,
    )>,
) -> Option<PathBuf> {
    let (mut budget, hook, environment, home) = open_verified_hook_peer(peer, deadline)?;
    let (config_root, targets) = resolve_and_verify(&environment, &home, hook.owner.0)?;
    if file_identity(&targets.hook)? != hook.executable {
        return None;
    }
    hook.revalidate(&mut budget)?;
    Some(config_root)
}

/// Resolves and verifies the running Pi `agent_dir` for a hook peer connecting over UDS.
///
/// Only accepts a peer owned by the daemon's user in the same namespaces whose executable matches
/// the `evertrace-hook` binary recorded in `<agent_dir>/mcp.json` + SHA-256 verified managed
/// extension for this exact `(data_root, config_path)`.
pub fn observe_verified_pi_hook_config_root(
    peer: NativeHostPeer,
    data_root: &Path,
    config_path: &Path,
    deadline: Instant,
) -> Option<PathBuf> {
    observe_verified_hook_config_root(peer, deadline, |environment, home, _| {
        let agent_dir = resolve_pi_agent_dir_env(environment, home)?;
        let mcp_json = agent_dir.join("mcp.json");
        let targets =
            evertrace_pi::install::installed_wiring_targets(data_root, config_path, &mcp_json)
                .ok()?;
        Some((agent_dir, targets))
    })
}

/// Resolves and verifies the running Antigravity (AGY) `~/.gemini/config` directory for
/// a hook peer connecting over UDS.
///
/// Only accepts a peer owned by the daemon's user in the same namespaces whose executable matches
/// the `evertrace-hook` binary recorded in `<config_dir>/plugins/evertrace/mcp_config.json` and
/// SHA-256 verified managed plugin files for this exact `(data_root, config_path)`.
pub fn observe_verified_agy_hook_config_root(
    peer: NativeHostPeer,
    data_root: &Path,
    config_path: &Path,
    deadline: Instant,
) -> Option<PathBuf> {
    observe_verified_hook_config_root(peer, deadline, |environment, home, owner_uid| {
        let config_dir = resolve_agy_config_dir_env(environment, home)?;
        validate_dir_chain(&config_dir, owner_uid, false)?;
        let mcp_config = config_dir
            .join("plugins")
            .join(evertrace_agy::AGY_PLUGIN_NAME)
            .join("mcp_config.json");
        let targets =
            evertrace_agy::install::installed_wiring_targets(data_root, config_path, &mcp_config)
                .ok()?;
        Some((config_dir, targets))
    })
}

#[derive(Debug, Eq, PartialEq)]
enum PiHostShape {
    StandaloneBinary {
        canonical_host: PathBuf,
        allow_symlink_host: bool,
    },
    ManagedLauncher {
        runtime_path: PathBuf,
        launcher_canonical: PathBuf,
        launcher_identity: FileIdentity,
        script_path: PathBuf,
        script_identity: FileIdentity,
    },
    ShebangScript {
        runtime_path: PathBuf,
        launcher_canonical: PathBuf,
        launcher_identity: FileIdentity,
        script_path: PathBuf,
        script_identity: FileIdentity,
    },
}

fn optional_env_value<'a>(bytes: &'a [u8], prefix: &[u8]) -> Option<Option<&'a str>> {
    let mut values = bytes
        .split(|byte| *byte == 0)
        .filter_map(|entry| entry.strip_prefix(prefix));
    let first = values.next();
    if values.next().is_some() {
        return None;
    }
    match first {
        Some(raw) => Some(Some(std::str::from_utf8(raw).ok()?)),
        None => Some(None),
    }
}

fn resolve_pi_agent_dir_env(bytes: &[u8], home: &Path) -> Option<PathBuf> {
    let env_value = optional_env_value(bytes, b"PI_CODING_AGENT_DIR=")?;
    evertrace_pi::default_pi_agent_dir(home, env_value.map(OsStr::new)).ok()
}

fn resolve_agy_config_dir_env(bytes: &[u8], home: &Path) -> Option<PathBuf> {
    let env_value = optional_env_value(bytes, b"EVERTRACE_AGY_HOME=")?;
    let gemini_dir =
        evertrace_agy::capabilities::agy_gemini_dir_from_env(home, env_value.map(OsStr::new))
            .ok()?;
    Some(gemini_dir.join("config"))
}

fn verify_agy_parent_executable(
    pinned_host_path: &Path,
    actual_exe_path: &Path,
    actual_exe_identity: &FileIdentity,
    owner_uid: u32,
) -> Option<(PathBuf, HostProcessBinding)> {
    if let Some((canonical, allow_symlink_host)) =
        resolve_pi_host_canonical(pinned_host_path, owner_uid)
        && canonical == actual_exe_path
        && file_identity(&canonical).as_ref() == Some(actual_exe_identity)
    {
        return Some((
            canonical.clone(),
            HostProcessBinding::DirectExecutable {
                executable_path: canonical,
                allow_symlink_host,
            },
        ));
    }
    if evertrace_agy::capabilities::is_agy_managed_language_server_match(
        pinned_host_path,
        actual_exe_path,
        owner_uid,
    ) && file_identity(actual_exe_path).as_ref() == Some(actual_exe_identity)
    {
        return Some((
            actual_exe_path.to_path_buf(),
            HostProcessBinding::AgyManagedLanguageServer {
                resolved_path: actual_exe_path.to_path_buf(),
            },
        ));
    }
    None
}

fn agy_host_cmdline_selections_observed(args: &[&str]) -> bool {
    for &arg in args.iter().skip(1) {
        match arg {
            "--" => break,
            "--add-dir" | "--plugin-dir" | "--mcp-config" => return false,
            value
                if value.starts_with("--add-dir=")
                    || value.starts_with("--plugin-dir=")
                    || value.starts_with("--mcp-config=") =>
            {
                return false;
            }
            _ => {}
        }
    }
    true
}

fn validate_dir_chain(dir: &Path, owner_uid: u32, allow_root: bool) -> Option<()> {
    for ancestor in dir.ancestors() {
        let meta = fs::symlink_metadata(ancestor).ok()?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return None;
        }
    }
    let meta = fs::symlink_metadata(dir).ok()?;
    let owner_ok = meta.uid() == owner_uid || (allow_root && meta.uid() == 0);
    (meta.is_dir() && !meta.file_type().is_symlink() && owner_ok && meta.mode() & 0o022 == 0)
        .then_some(())
}

fn resolve_pi_host_canonical(host_path: &Path, owner_uid: u32) -> Option<(PathBuf, bool)> {
    let path_str = host_path.to_str()?;
    if !evertrace_codex::binding::valid_lexical_absolute_path(path_str) {
        return None;
    }
    validate_dir_chain(host_path.parent()?, owner_uid, true)?;
    let meta = fs::symlink_metadata(host_path).ok()?;
    if meta.file_type().is_symlink() {
        if ![0, owner_uid].contains(&meta.uid()) {
            return None;
        }
        let canonical = fs::canonicalize(host_path).ok()?;
        let canonical_meta = fs::symlink_metadata(&canonical).ok()?;
        if !canonical_meta.is_file()
            || canonical_meta.file_type().is_symlink()
            || ![0, owner_uid].contains(&canonical_meta.uid())
            || canonical_meta.mode() & 0o022 != 0
            || canonical_meta.mode() & 0o111 == 0
        {
            return None;
        }
        validate_dir_chain(canonical.parent()?, owner_uid, true)?;
        Some((canonical, true))
    } else if meta.is_file()
        && [0, owner_uid].contains(&meta.uid())
        && meta.mode() & 0o022 == 0
        && meta.mode() & 0o111 != 0
    {
        Some((host_path.to_path_buf(), false))
    } else {
        None
    }
}

fn safe_owned_file_identity(path: &Path, owner_uid: u32) -> Option<FileIdentity> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || ![0, owner_uid].contains(&metadata.uid())
        || metadata.mode() & 0o022 != 0
    {
        return None;
    }
    let file = File::open(path).ok()?;
    let opened: FileIdentity = file.metadata().ok()?.into();
    (opened == metadata.into()).then_some(opened)
}

fn read_pinned_head(path: &Path, expected: &FileIdentity) -> Option<Vec<u8>> {
    let file = File::open(path).ok()?;
    if FileIdentity::from(file.metadata().ok()?) != *expected {
        return None;
    }
    let mut head = Vec::new();
    file.take(SHEBANG_PEEK_BYTES as u64)
        .read_to_end(&mut head)
        .ok()?;
    Some(head)
}

fn is_js_runtime_executable(path: &Path) -> bool {
    path.is_absolute()
        && path
            .file_name()
            .and_then(OsStr::to_str)
            .and_then(evertrace_pi::capabilities::js_runtime_name)
            .is_some()
}

fn shebang_references_js_runtime(head: &[u8]) -> bool {
    evertrace_pi::capabilities::parse_shebang_target(head)
        .and_then(|(_, name)| evertrace_pi::capabilities::js_runtime_name(name))
        .is_some()
}

fn shebang_references_shell(head: &[u8]) -> bool {
    evertrace_pi::capabilities::parse_shebang_target(head)
        .is_some_and(|(_, name)| matches!(name, "sh" | "dash" | "bash" | "zsh" | "ash" | "ksh"))
}

fn script_in_managed_releases(
    script_path: &Path,
    config_root: &Path,
    canonical_host: &Path,
    owner_uid: u32,
) -> bool {
    let mut roots = vec![config_root.join("install").join("releases")];
    if let Some(bin_dir) = canonical_host.parent()
        && bin_dir.file_name() == Some(OsStr::new("bin"))
        && let Some(launcher_agent_dir) = bin_dir.parent()
    {
        let candidate = launcher_agent_dir.join("install").join("releases");
        if !roots.contains(&candidate) {
            roots.push(candidate);
        }
    }
    for releases_root in roots {
        let Ok(meta) = fs::symlink_metadata(&releases_root) else {
            continue;
        };
        if !meta.is_dir()
            || meta.file_type().is_symlink()
            || ![0, owner_uid].contains(&meta.uid())
            || meta.mode() & 0o022 != 0
        {
            continue;
        }
        let Ok(canon_releases) = fs::canonicalize(&releases_root) else {
            continue;
        };
        let Ok(rel) = script_path.strip_prefix(&canon_releases) else {
            continue;
        };
        let mut components = rel.components();
        let Some(Component::Normal(version)) = components.next() else {
            continue;
        };
        if !version.to_str().is_some_and(evertrace_pi::valid_pi_version) {
            continue;
        }
        let mut saw_child = false;
        let mut all_normal = true;
        for component in components {
            match component {
                Component::Normal(_) => saw_child = true,
                _ => {
                    all_normal = false;
                    break;
                }
            }
        }
        if saw_child && all_normal {
            return true;
        }
    }
    false
}

fn classify_pi_host_shape(
    host_exe_identity: &FileIdentity,
    host_exe_path: &Path,
    host_path: &Path,
    owner_uid: u32,
    config_root: &Path,
    host_args: &[&str],
) -> Option<PiHostShape> {
    let (canonical_host, allow_symlink_host) = resolve_pi_host_canonical(host_path, owner_uid)?;
    let launcher_identity = safe_owned_file_identity(&canonical_host, owner_uid)?;
    if launcher_identity == *host_exe_identity {
        return Some(PiHostShape::StandaloneBinary {
            canonical_host,
            allow_symlink_host,
        });
    }
    if !is_js_runtime_executable(host_exe_path)
        || safe_owned_file_identity(host_exe_path, owner_uid)? != *host_exe_identity
    {
        return None;
    }
    let raw_script = *host_args.get(1)?;
    if raw_script.is_empty()
        || raw_script.len() > 4096
        || raw_script.chars().any(char::is_control)
        || !Path::new(raw_script).is_absolute()
    {
        return None;
    }
    let script_path = fs::canonicalize(raw_script).ok()?;
    let script_identity = safe_owned_file_identity(&script_path, owner_uid)?;
    let launcher_head = read_pinned_head(&canonical_host, &launcher_identity)?;
    if shebang_references_js_runtime(&launcher_head) && script_path == canonical_host {
        return Some(PiHostShape::ShebangScript {
            runtime_path: host_exe_path.to_path_buf(),
            launcher_canonical: canonical_host,
            launcher_identity,
            script_path,
            script_identity,
        });
    }
    if shebang_references_shell(&launcher_head)
        && script_in_managed_releases(&script_path, config_root, &canonical_host, owner_uid)
    {
        return Some(PiHostShape::ManagedLauncher {
            runtime_path: host_exe_path.to_path_buf(),
            launcher_canonical: canonical_host,
            launcher_identity,
            script_path,
            script_identity,
        });
    }
    None
}

fn environment_path(bytes: &[u8], key: &[u8]) -> Option<PathBuf> {
    absolute(optional_env_value(bytes, key)??)
}

fn source_selections(args: &[&str]) -> (Option<String>, bool) {
    let mut profile = None;
    let mut observed = true;
    let mut args = args.iter().skip(1);
    while let Some(arg) = args.next() {
        match *arg {
            "-p" | "--profile" => match args.next() {
                Some(value) if !value.is_empty() && value.len() <= 128 && profile.is_none() => {
                    profile = Some((*value).to_owned());
                    // The pinned CLI selects <name>.config.toml, not the
                    // legacy [profiles.<name>] table. An unobserved layer
                    // cannot certify the base config's asset selections.
                    observed = false;
                }
                _ => observed = false,
            },
            "-c" | "--config" | "--enable" | "--disable" => {
                observed = false;
                let _ = args.next();
            }
            "--ignore-user-config" => observed = false,
            value
                if value.starts_with("--profile")
                    || value.starts_with("--config")
                    || value.starts_with("--enable=")
                    || value.starts_with("--disable=")
                    || (value.starts_with("-c") || value.starts_with("-p")) && value.len() > 2 =>
            {
                observed = false
            }
            _ => {}
        }
    }
    (profile, observed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_process_is_pinned_and_plain_peer_is_not_a_managed_host() {
        let mut budget = ReadBudget::new();
        let process = NativeProcess::open(std::process::id(), &mut budget).unwrap();
        assert!(process.revalidate(&mut budget).is_some());
        let connection = std::sync::Arc::new(());
        let peer = NativeHostPeer {
            pid: process.pid,
            uid: process.owner.0,
            gid: process.owner.1,
        };
        assert!(
            NativeHostContext::observe(
                peer,
                std::sync::Arc::downgrade(&connection),
                Path::new("/not-an-installation"),
                None,
            )
            .is_none()
        );
    }

    #[test]
    fn native_source_selectors_do_not_copy_prompt_or_secret_overrides() {
        let args = ["/native", "exec", "--profile", "work", "private prompt"];
        assert_eq!(source_selections(&args), (Some("work".into()), false));
        assert_eq!(
            source_selections(&["/native", "exec", "ordinary prompt"]),
            (None, true)
        );
        assert_eq!(
            source_selections(&["/native", "exec", "--ignore-user-config"]),
            (None, false)
        );
        assert_eq!(
            source_selections(&["/native", "-c", "api_key=private"]),
            (None, false)
        );
        assert_eq!(source_selections(&["/native", "-pother"]), (None, false));
        assert_eq!(
            source_selections(&["/native", "--profile-v2", "other"]),
            (None, false)
        );
        assert!(arguments(&[0; MAX_ARGUMENTS + 2]).is_none());
        assert!(environment_path(b"HOME=/a\0HOME=/b\0", b"HOME=").is_none());
        assert_eq!(
            environment_path(b"SECRET=private\0HOME=/actual\0", b"HOME="),
            Some(PathBuf::from("/actual"))
        );
    }

    struct TempTestDir(PathBuf);

    impl TempTestDir {
        fn new(label: &str) -> Self {
            use std::os::unix::fs::PermissionsExt;
            let path = std::env::temp_dir().join(format!(
                "evertrace-host-ctx-{label}-{}",
                evertrace_domain::ids::JobId::new_v7()
            ));
            fs::create_dir_all(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempTestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn ensure_private_dir(path: &Path) {
        use std::os::unix::fs::PermissionsExt;
        fs::create_dir_all(path).unwrap();
        let mut cursor = Some(path);
        while let Some(dir) = cursor {
            if dir
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("evertrace-host-ctx-"))
            {
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
                break;
            }
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
            cursor = dir.parent();
        }
    }

    fn write_exec_file(path: &Path, bytes: &[u8]) {
        use std::os::unix::fs::PermissionsExt;
        if let Some(parent) = path.parent() {
            ensure_private_dir(parent);
        }
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn pi_agent_dir_env_resolves_default_tilde_and_rejects_mismatch_or_duplicates() {
        let home = Path::new("/home/tester");
        assert_eq!(
            resolve_pi_agent_dir_env(b"HOME=/home/tester\0", home),
            Some(PathBuf::from("/home/tester/.pi/agent"))
        );
        assert_eq!(
            resolve_pi_agent_dir_env(b"PI_CODING_AGENT_DIR=~/custom/pi\0", home),
            Some(PathBuf::from("/home/tester/custom/pi"))
        );
        assert_eq!(
            resolve_pi_agent_dir_env(b"PI_CODING_AGENT_DIR=/var/pi/agent/\0", home),
            Some(PathBuf::from("/var/pi/agent"))
        );
        assert!(resolve_pi_agent_dir_env(b"PI_CODING_AGENT_DIR=relative\0", home).is_none());
        assert!(resolve_pi_agent_dir_env(b"PI_CODING_AGENT_DIR=~/../escape\0", home).is_none());
        assert!(
            resolve_pi_agent_dir_env(b"PI_CODING_AGENT_DIR=/a\0PI_CODING_AGENT_DIR=/b\0", home)
                .is_none()
        );
    }

    #[test]
    fn agy_config_dir_env_and_safe_dir_validate_boundaries() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let home = Path::new("/home/tester");
        assert_eq!(
            resolve_agy_config_dir_env(b"HOME=/home/tester\0", home),
            Some(PathBuf::from("/home/tester/.gemini/config"))
        );
        assert_eq!(
            resolve_agy_config_dir_env(b"EVERTRACE_AGY_HOME=~/custom-gemini\0", home),
            Some(PathBuf::from("/home/tester/custom-gemini/config"))
        );
        assert!(resolve_agy_config_dir_env(b"EVERTRACE_AGY_HOME=relative\0", home).is_none());
        assert!(resolve_agy_config_dir_env(b"EVERTRACE_AGY_HOME=~/../escape\0", home).is_none());
        assert!(
            resolve_agy_config_dir_env(b"EVERTRACE_AGY_HOME=/a\0EVERTRACE_AGY_HOME=/b\0", home)
                .is_none()
        );

        let dir = TempTestDir::new("agy-config");
        let uid = fs::metadata(dir.path()).unwrap().uid();
        let cfg = dir.path().join(".gemini/config");
        ensure_private_dir(&cfg);
        assert!(validate_dir_chain(&cfg, uid, false).is_some());
        assert!(validate_dir_chain(&dir.path().join("missing"), uid, false).is_none());

        let linked = dir.path().join("linked-config");
        symlink(&cfg, &linked).unwrap();
        assert!(validate_dir_chain(&linked, uid, false).is_none());

        fs::set_permissions(&cfg, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(validate_dir_chain(&cfg, uid, false).is_none());

        // Without matching installed AGY plugin wiring + hook executable identity, fail closed.
        let mut budget = ReadBudget::new();
        let current = NativeProcess::open(std::process::id(), &mut budget).unwrap();
        let peer = NativeHostPeer {
            pid: current.pid,
            uid: current.owner.0,
            gid: current.owner.1,
        };
        assert!(
            observe_verified_agy_hook_config_root(
                peer,
                dir.path(),
                &dir.path().join("evertrace.toml"),
                Instant::now() + Duration::from_secs(2),
            )
            .is_none()
        );
    }

    #[test]
    fn pi_host_process_shapes_accept_standalone_managed_launcher_and_shebang_only() {
        use std::os::unix::fs::symlink;

        let dir = TempTestDir::new("pi-shapes");
        let root = dir.path();
        let uid = fs::metadata(root).unwrap().uid();
        let agent = root.join("agent");
        let bin_dir = root.join("local-bin");
        ensure_private_dir(&agent);
        ensure_private_dir(&bin_dir);

        let runtime = root.join("runtime/node");
        write_exec_file(&runtime, b"\x7fELFfake-node");
        let runtime_id = safe_owned_file_identity(&runtime, uid).unwrap();

        let bun = root.join("runtime/bun");
        write_exec_file(&bun, b"\x7fELFfake-bun");
        let bun_id = safe_owned_file_identity(&bun, uid).unwrap();

        let python = root.join("runtime/python3");
        write_exec_file(&python, b"\x7fELFfake-python");
        let python_id = safe_owned_file_identity(&python, uid).unwrap();

        // Shape A: standalone compiled binary (direct & symlinked).
        let standalone = bin_dir.join("pi-standalone");
        write_exec_file(&standalone, b"\x7fELFstandalone-pi");
        let standalone_id = safe_owned_file_identity(&standalone, uid).unwrap();
        let shape_a = classify_pi_host_shape(
            &standalone_id,
            &standalone,
            &standalone,
            uid,
            &agent,
            &[standalone.to_str().unwrap(), "--no-skills"],
        );
        assert_eq!(
            shape_a,
            Some(PiHostShape::StandaloneBinary {
                canonical_host: standalone.clone(),
                allow_symlink_host: false,
            })
        );
        let standalone_link = bin_dir.join("pi-link");
        symlink(&standalone, &standalone_link).unwrap();
        let shape_a_link = classify_pi_host_shape(
            &standalone_id,
            &standalone,
            &standalone_link,
            uid,
            &agent,
            &[standalone_link.to_str().unwrap()],
        );
        assert_eq!(
            shape_a_link,
            Some(PiHostShape::StandaloneBinary {
                canonical_host: standalone.clone(),
                allow_symlink_host: true,
            })
        );

        // Shape B: managed shell launcher -> node/bun running <agent>/install/releases/<ver>/...
        let launcher_target = agent.join("bin/pi");
        write_exec_file(
            &launcher_target,
            b"#!/bin/sh\nexec \"$pi_release_bin\" \"$@\"\n",
        );
        let managed_symlink = bin_dir.join("pi");
        symlink(&launcher_target, &managed_symlink).unwrap();
        let cli_js = agent.join("install/releases/1.8.0/node_modules/@pi/dist/cli.js");
        write_exec_file(&cli_js, b"#!/usr/bin/env node\n");
        let release_bin = agent.join("install/releases/1.8.0/node_modules/.bin/pi");
        ensure_private_dir(release_bin.parent().unwrap());
        symlink(&cli_js, &release_bin).unwrap();
        let shape_b = classify_pi_host_shape(
            &runtime_id,
            &runtime,
            &managed_symlink,
            uid,
            &agent,
            &[
                "node",
                release_bin.to_str().unwrap(),
                "--no-prompt-templates",
            ],
        );
        assert!(matches!(
            shape_b,
            Some(PiHostShape::ManagedLauncher {
                ref script_path,
                ref launcher_canonical,
                ..
            }) if *script_path == cli_js && *launcher_canonical == launcher_target
        ));

        // Shape B rejects outside script, relative argv[1], invalid version dir, or non-JS runtime.
        let outside_js = root.join("evil/cli.js");
        write_exec_file(&outside_js, b"console.log('evil');\n");
        assert!(
            classify_pi_host_shape(
                &runtime_id,
                &runtime,
                &managed_symlink,
                uid,
                &agent,
                &["node", outside_js.to_str().unwrap()],
            )
            .is_none()
        );
        assert!(
            classify_pi_host_shape(
                &runtime_id,
                &runtime,
                &managed_symlink,
                uid,
                &agent,
                &["node", "./relative/cli.js"],
            )
            .is_none()
        );
        let bad_ver_js = agent.join("install/releases/not-a-semver/cli.js");
        write_exec_file(&bad_ver_js, b"console.log('bad');\n");
        assert!(
            classify_pi_host_shape(
                &runtime_id,
                &runtime,
                &managed_symlink,
                uid,
                &agent,
                &["node", bad_ver_js.to_str().unwrap()],
            )
            .is_none()
        );
        assert!(
            classify_pi_host_shape(
                &python_id,
                &python,
                &managed_symlink,
                uid,
                &agent,
                &["python3", release_bin.to_str().unwrap()],
            )
            .is_none()
        );

        // Shape C: global shebang script (node & bun) matching canonicalize(host_path).
        let global_pi = bin_dir.join("pi-global");
        write_exec_file(&global_pi, b"#!/usr/bin/env bun\nconsole.log('1.8.0');\n");
        let shape_c = classify_pi_host_shape(
            &bun_id,
            &bun,
            &global_pi,
            uid,
            &agent,
            &["bun", global_pi.to_str().unwrap(), "--skill", "/tmp/extra"],
        );
        assert!(matches!(
            shape_c,
            Some(PiHostShape::ShebangScript {
                ref script_path,
                ref launcher_canonical,
                ..
            }) if *script_path == global_pi && *launcher_canonical == global_pi
        ));
        // Shape C rejects mismatched argv[1] script.
        assert!(
            classify_pi_host_shape(
                &bun_id,
                &bun,
                &global_pi,
                uid,
                &agent,
                &["bun", outside_js.to_str().unwrap()],
            )
            .is_none()
        );

        // Dynamic Pi CLI overrides fail closed to selections_observed = false.
        let clean = PiResourceFlags::from_host_args(&[
            global_pi.to_string_lossy().into_owned(),
            "--no-skills".into(),
            "-np".into(),
        ]);
        assert!(clean.selections_observed);
        assert!(clean.no_skills && clean.no_prompts);

        let dynamic = PiResourceFlags::from_host_args(&[
            global_pi.to_string_lossy().into_owned(),
            "--extension".into(),
            "/tmp/custom.ts".into(),
        ]);
        assert!(!dynamic.selections_observed);
    }

    #[test]
    fn agy_host_context_detects_mcp_config_and_verifies_cli_and_semver_language_server() {
        use std::os::unix::fs::symlink;

        assert_eq!(
            host_kind_from_config_path(Path::new("/home/u/.codex/config.toml")),
            Some(NativeHostKind::Codex)
        );
        assert_eq!(
            host_kind_from_config_path(Path::new("/home/u/.pi/agent/mcp.json")),
            Some(NativeHostKind::Pi)
        );
        assert_eq!(
            host_kind_from_config_path(Path::new(
                "/home/u/.gemini/config/plugins/evertrace/mcp_config.json"
            )),
            Some(NativeHostKind::Agy)
        );
        assert!(host_kind_from_config_path(Path::new("/home/u/other.json")).is_none());

        let dir = TempTestDir::new("agy-parent");
        let root = dir.path();
        let uid = fs::metadata(root).unwrap().uid();

        // Direct `agy` CLI binary and symlinked `agy` launcher.
        let agy_bin = root.join("bin/agy");
        write_exec_file(&agy_bin, b"\x7fELFfake-agy");
        let agy_id = file_identity(&agy_bin).unwrap();
        let (resolved, binding) =
            verify_agy_parent_executable(&agy_bin, &agy_bin, &agy_id, uid).unwrap();
        assert_eq!(resolved, agy_bin);
        assert!(matches!(
            binding,
            HostProcessBinding::DirectExecutable {
                allow_symlink_host: false,
                ..
            }
        ));

        let agy_link = root.join("bin/agy-link");
        symlink(&agy_bin, &agy_link).unwrap();
        let (resolved_link, link_binding) =
            verify_agy_parent_executable(&agy_link, &agy_bin, &agy_id, uid).unwrap();
        assert_eq!(resolved_link, agy_bin);
        assert!(matches!(
            link_binding,
            HostProcessBinding::DirectExecutable {
                allow_symlink_host: true,
                ..
            }
        ));

        // Pinned `language_server` 1.5.20 -> upgraded running sibling 1.5.21 matches.
        let ls_old = root.join(".antigravity-server/bin/1.5.20/language_server");
        let ls_new = root.join(".antigravity-server/bin/1.5.21/language_server");
        write_exec_file(&ls_old, b"\x7fELFfake-ls-old");
        write_exec_file(&ls_new, b"\x7fELFfake-ls-new");
        let ls_new_id = file_identity(&ls_new).unwrap();
        let (resolved_ls, ls_binding) =
            verify_agy_parent_executable(&ls_old, &ls_new, &ls_new_id, uid).unwrap();
        assert_eq!(resolved_ls, ls_new);
        assert!(matches!(
            ls_binding,
            HostProcessBinding::AgyManagedLanguageServer { ref resolved_path }
                if *resolved_path == ls_new
        ));

        // Unrelated binary fails closed.
        let rogue = root.join("bin/other");
        write_exec_file(&rogue, b"\x7fELFrogue");
        let rogue_id = file_identity(&rogue).unwrap();
        assert!(verify_agy_parent_executable(&ls_old, &rogue, &rogue_id, uid).is_none());

        assert!(agy_host_cmdline_selections_observed(&[
            "agy", "-p", "hello"
        ]));
        assert!(!agy_host_cmdline_selections_observed(&[
            "agy",
            "--add-dir",
            "/extra"
        ]));
        assert!(!agy_host_cmdline_selections_observed(&[
            "agy",
            "--plugin-dir=/custom"
        ]));
    }
}
