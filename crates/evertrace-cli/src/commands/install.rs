use std::{
    env,
    error::Error,
    ffi::OsStr,
    path::{Path, PathBuf},
};

use evertrace_codex::install::{
    InstallError, ManagedInstallError, ManagedInstallPaths, ManagedInstallResult,
};

use crate::args::{HostTarget, UninstallHostTarget};

pub(super) struct HostHomeRoots {
    pub codex_home: PathBuf,
    pub pi_agent_dir: PathBuf,
    pub gemini_config_dir: Result<PathBuf, InstallError>,
}

pub(super) fn resolve_host_homes(
    home: &Path,
    codex_home_env: Option<&OsStr>,
    pi_agent_dir_env: Option<&OsStr>,
    agy_home_env: Option<&OsStr>,
) -> Result<HostHomeRoots, Box<dyn Error>> {
    let codex_home = match codex_home_env {
        Some(value) if !value.is_empty() => std::path::absolute(PathBuf::from(value))?,
        _ => std::path::absolute(home.join(".codex"))?,
    };
    let pi_agent_dir = evertrace_pi::default_pi_agent_dir(home, pi_agent_dir_env)?;
    let gemini_config_dir =
        evertrace_agy::capabilities::agy_gemini_dir_from_env(home, agy_home_env)
            .map(|dir| dir.join("config"));
    Ok(HostHomeRoots {
        codex_home,
        pi_agent_dir,
        gemini_config_dir,
    })
}

impl HostTarget {
    pub(super) const ALL: [Self; 3] = [Self::Agy, Self::Pi, Self::Codex];

    pub(super) fn config_path(self, homes: &HostHomeRoots) -> Result<PathBuf, InstallError> {
        match self {
            Self::Codex => Ok(homes.codex_home.join("config.toml")),
            Self::Pi => Ok(homes.pi_agent_dir.join("mcp.json")),
            Self::Agy => Ok(evertrace_agy::install::managed_mcp_config_path(
                homes.gemini_config_dir.as_ref().map_err(|err| *err)?,
            )),
        }
    }

    pub(super) fn registered_canary_config_override(
        self,
        home: Option<&Path>,
        agy_home_env: Option<&OsStr>,
    ) -> Result<Option<PathBuf>, Box<dyn Error>> {
        let Some(agy_env) = agy_home_env.filter(|value| !value.is_empty()) else {
            return Ok(None);
        };
        if self != Self::Agy {
            return Ok(None);
        }
        let home_dir = home.ok_or("Host home unavailable")?;
        let gemini_dir =
            evertrace_agy::capabilities::agy_gemini_dir_from_env(home_dir, Some(agy_env))?;
        Ok(Some(evertrace_agy::install::managed_mcp_config_path(
            &gemini_dir.join("config"),
        )))
    }

    fn inventory_executable(
        self,
        data_dir: &Path,
        config_path: &Path,
        host_config: &Path,
    ) -> Option<PathBuf> {
        match self {
            Self::Codex => evertrace_codex::install::inventory_wiring_locators(
                data_dir,
                config_path,
                host_config,
            ),
            Self::Pi => {
                evertrace_pi::install::inventory_wiring_locators(data_dir, config_path, host_config)
            }
            Self::Agy => evertrace_agy::install::inventory_wiring_locators(
                data_dir,
                config_path,
                host_config,
            ),
        }
        .ok()
        .map(|(_, exe)| exe)
    }

    pub(super) fn matches_installed_executable(
        self,
        executable: &Path,
        data_dir: &Path,
        config_path: &Path,
        homes: &HostHomeRoots,
    ) -> bool {
        let Ok(host_config) = self.config_path(homes) else {
            return false;
        };
        let Some(exe) = self.inventory_executable(data_dir, config_path, &host_config) else {
            return false;
        };
        exe == executable
            || (self == Self::Agy
                && evertrace_codex::install::current_uid().is_ok_and(|uid| {
                    evertrace_agy::capabilities::is_agy_managed_language_server_match(
                        &exe, executable, uid,
                    )
                }))
    }

    const fn hook_install_note(self) -> &'static str {
        match self {
            Self::Codex => "wired_unobserved; review /hooks trust",
            Self::Pi => "wired_unobserved; restart pi or run /reload",
            Self::Agy => "wired_unobserved; restart Antigravity or start a new agy session",
        }
    }

    fn probe(self, executable: &Path, homes: &HostHomeRoots) -> bool {
        match self {
            Self::Codex => {
                evertrace_codex::probe_install_host(executable, &homes.codex_home).is_ok()
            }
            Self::Pi => evertrace_pi::probe_pi_host(executable, &homes.pi_agent_dir).is_ok(),
            Self::Agy => homes
                .gemini_config_dir
                .as_ref()
                .is_ok_and(|dir| evertrace_agy::probe_agy_host(executable, dir).is_ok()),
        }
    }

    fn install_offline(
        self,
        paths: &ManagedInstallPaths,
    ) -> Result<ManagedInstallResult, ManagedInstallError> {
        if self == Self::Codex {
            return evertrace_engine::maintenance::install_offline(paths, false);
        }
        let (config, bytes) = prepare_offline_config(&paths.config)?;
        let ensure = || ensure_runtime_snapshot(&paths.data_root, &config);
        match self {
            Self::Pi => evertrace_pi::install::install_offline(paths, &bytes, ensure),
            Self::Agy => evertrace_agy::install::install_offline(paths, &bytes, ensure),
            Self::Codex => unreachable!(),
        }
    }

    fn uses_shared_service(self, env: &HostInstallEnv) -> Result<bool, InstallError> {
        let cfg = self.config_path(&env.homes)?;
        let (data, et_cfg) = (&env.data_root, &env.config);
        Ok(match self {
            Self::Codex => {
                evertrace_codex::install::installed_wiring_targets(data, et_cfg, &cfg).is_ok()
            }
            Self::Pi => {
                evertrace_pi::install::installed_wiring_targets(data, et_cfg, &cfg).is_ok()
                    || evertrace_pi::install::inspect_mcp_exposure(&cfg).is_ok()
            }
            Self::Agy => {
                evertrace_agy::install::installed_wiring_targets(data, et_cfg, &cfg).is_ok()
                    || evertrace_agy::install::has_service_managed_wiring(data, et_cfg, &cfg)
            }
        })
    }

    fn has_removable_wiring(self, env: &HostInstallEnv) -> bool {
        if self.uses_shared_service(env).unwrap_or(false) {
            return true;
        }
        let Ok(config_path) = self.config_path(&env.homes) else {
            return false;
        };
        match self {
            Self::Codex => evertrace_codex::install::has_removable_managed_wiring(&config_path),
            Self::Agy => evertrace_agy::install::has_removable_managed_files(&config_path),
            Self::Pi => false,
        }
    }

    fn uninstall_offline(
        self,
        env: &HostInstallEnv,
        config_bytes: &[u8],
        manage_service: bool,
    ) -> Result<ManagedInstallResult, ManagedInstallError> {
        let paths = env
            .paths_for(self, PathBuf::new())
            .map_err(|cause| ManagedInstallError {
                stage: "host config",
                cause,
                preserved: Vec::new(),
            })?;
        match self {
            Self::Codex => evertrace_codex::install::managed_uninstall_with_service(
                &paths,
                config_bytes,
                manage_service,
            ),
            Self::Pi => {
                evertrace_pi::install::uninstall_offline(&paths, config_bytes, manage_service)
            }
            Self::Agy => {
                evertrace_agy::install::uninstall_offline(&paths, config_bytes, manage_service)
            }
        }
    }
}

impl UninstallHostTarget {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::Pi => "pi",
            Self::Agy => "agy",
            Self::All => "all",
        }
    }

    const fn single_host(self) -> Option<HostTarget> {
        match self {
            Self::Codex => Some(HostTarget::Codex),
            Self::Pi => Some(HostTarget::Pi),
            Self::Agy => Some(HostTarget::Agy),
            Self::All => None,
        }
    }
}

pub(super) fn detect_host_target(
    executable: &Path,
    homes: &HostHomeRoots,
    requested: Option<HostTarget>,
) -> Result<HostTarget, Box<dyn Error>> {
    if !executable.is_absolute() {
        return Err("Host executable must be an explicit absolute path".into());
    }
    if requested == Some(HostTarget::Agy)
        && let Err(err) = &homes.gemini_config_dir
    {
        return Err(Box::new(*err));
    }
    let matched = [HostTarget::Codex, HostTarget::Pi, HostTarget::Agy]
        .into_iter()
        .filter(|target| target.probe(executable, homes))
        .collect::<Vec<_>>();
    match requested {
        Some(target) => {
            if matched.as_slice() == [target] {
                Ok(target)
            } else if matched.iter().any(|other| *other != target) {
                let others = matched
                    .iter()
                    .filter(|other| **other != target)
                    .map(|other| other.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                Err(format!(
                    "host mismatch: executable probed as {others}, expected {}",
                    target.as_str()
                )
                .into())
            } else {
                Err(format!("host probe failed for {} executable", target.as_str()).into())
            }
        }
        None => match matched.as_slice() {
            [only] => Ok(*only),
            [] => {
                if let Err(err) = &homes.gemini_config_dir {
                    return Err(Box::new(*err));
                }
                Err(
                    "unsupported or invalid host executable: failed codex, pi, and agy probes"
                        .into(),
                )
            }
            many => {
                let names = many
                    .iter()
                    .map(|target| target.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                Err(format!("ambiguous host executable: matched {names}; pass --host").into())
            }
        },
    }
}

pub async fn run_install(
    config: Option<PathBuf>,
    requested_host: Option<HostTarget>,
    host_executable: PathBuf,
    live_canary: bool,
) -> Result<(), Box<dyn Error>> {
    if !host_executable.is_absolute() {
        return Err("Host executable must be an explicit absolute path".into());
    }
    let env_layout = HostInstallEnv::from_process(config)?;
    let target = detect_host_target(&host_executable, &env_layout.homes, requested_host)?;
    let paths = env_layout.paths_for(target, host_executable)?;
    let result = target.install_offline(&paths)?;
    println!(
        "install: host={} hook={} systemd_available={}",
        target.as_str(),
        target.hook_install_note(),
        result.service_available
    );
    if !result.service_available {
        println!(
            "manual daemon command (service not managed): {}",
            result.manual_command
        );
    }
    if result.host_hooks_enabled == Some(false) {
        println!("hook=disabled_by_host; installation did not change host policy");
    }
    for backup in result.backups {
        println!("config_backup={}", backup.display());
    }
    println!("data_preserved={}", paths.data_root.display());
    if !live_canary {
        println!(
            "host_canary=not_run: explicit --live-canary or evertrace --doctor --refresh-host required"
        );
    } else {
        crate::daemon_client::explain_host_check(target == HostTarget::Agy);
        let socket = paths.data_root.join("runtime/evertraced-v1.sock");
        match crate::daemon_client::health(&socket).await {
            Ok(_) => match crate::daemon_client::run_host_canary(
                &socket,
                &paths.host_executable,
                &paths.host_config,
            )
            .await
            {
                Ok(result) if result.simulated_local_smoke || target == HostTarget::Agy => {
                    println!(
                        concat!(
                            "host_canary_simulated_local_smoke={:?}; ",
                            "live Antigravity delivery requires a new session; ",
                            "independent capability gates unchanged"
                        ),
                        result
                    )
                }
                Ok(result) => {
                    println!("host_canary={result:?}; independent capability gates unchanged")
                }
                Err(error) => println!("host_canary=unavailable: {error}; installation preserved"),
            },
            Err(_) => println!("host_canary=not_run: daemon unavailable; installation preserved"),
        }
    }
    Ok(())
}

pub async fn run_uninstall(
    config: Option<PathBuf>,
    target: UninstallHostTarget,
) -> Result<(), Box<dyn Error>> {
    let env_layout = HostInstallEnv::from_process(config)?;
    let outcome = uninstall_host_offline(&env_layout, target)?;
    println!(
        "uninstall: host={} hook=unwired systemd_available={} service_preserved={}",
        target.as_str(),
        outcome.result.service_available,
        outcome.service_preserved
    );
    for (unknown_host, cause) in &outcome.unknown_hosts {
        println!(
            "warning: {} host wiring status unknown ({cause}); shared service preserved",
            unknown_host.as_str()
        );
    }
    if !outcome.result.service_available && !outcome.service_preserved {
        println!(
            "manual daemon command (service not managed): {}",
            outcome.result.manual_command
        );
    }
    for backup in outcome.result.backups {
        println!("config_backup={}", backup.display());
    }
    println!("data_preserved={}", env_layout.data_root.display());
    Ok(())
}

struct HostInstallEnv {
    data_root: PathBuf,
    homes: HostHomeRoots,
    unit: PathBuf,
    config: PathBuf,
    cli: PathBuf,
    mcp: PathBuf,
    hook: PathBuf,
    daemon: PathBuf,
    systemctl: PathBuf,
}

impl HostInstallEnv {
    fn from_process(config: Option<PathBuf>) -> Result<Self, Box<dyn Error>> {
        let config = std::path::absolute(crate::resolve_config_path(config)?)?;
        let effective = if config.try_exists()? {
            super::config::load(Some(config.clone()))?
        } else {
            evertrace_domain::config::EffectiveConfig::default()
        };
        let home = env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or("HOME unavailable")?;
        let homes = resolve_host_homes(
            &home,
            env::var_os("CODEX_HOME").as_deref(),
            env::var_os("PI_CODING_AGENT_DIR").as_deref(),
            env::var_os("EVERTRACE_AGY_HOME").as_deref(),
        )?;
        let configuration = env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config"));
        let cli = env::current_exe()?;
        let package = cli
            .parent()
            .ok_or("installation package directory unavailable")?;
        let data_root = evertrace_protocol::resolve_data_dir(
            &effective.config().runtime.data_dir,
            Some(&home),
            |name| env::var_os(name),
        )?;
        Ok(Self {
            data_root,
            homes,
            unit: std::path::absolute(configuration.join("systemd/user/evertraced.service"))?,
            config,
            mcp: package.join("evertrace-mcp"),
            hook: package.join("evertrace-hook"),
            daemon: package.join("evertraced"),
            cli,
            systemctl: PathBuf::from("/usr/bin/systemctl"),
        })
    }

    fn paths_for(
        &self,
        target: HostTarget,
        host_executable: PathBuf,
    ) -> Result<ManagedInstallPaths, InstallError> {
        Ok(ManagedInstallPaths {
            data_root: self.data_root.clone(),
            host_config: target.config_path(&self.homes)?,
            unit: self.unit.clone(),
            config: self.config.clone(),
            cli: self.cli.clone(),
            mcp: self.mcp.clone(),
            hook: self.hook.clone(),
            daemon: self.daemon.clone(),
            systemctl: self.systemctl.clone(),
            host_executable,
        })
    }
}

struct UninstallOutcome {
    result: ManagedInstallResult,
    service_preserved: bool,
    unknown_hosts: Vec<(HostTarget, InstallError)>,
}

#[derive(Debug)]
struct UninstallError {
    cause: ManagedInstallError,
    failed_host: Option<HostTarget>,
    completed_hosts: Vec<HostTarget>,
    completed_backups: Vec<PathBuf>,
}

impl std::fmt::Display for UninstallError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.completed_hosts.is_empty() {
            return write!(formatter, "{}", self.cause);
        }
        let completed = self
            .completed_hosts
            .iter()
            .map(|host| host.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let failed = self.failed_host.map_or("unknown", HostTarget::as_str);
        write!(
            formatter,
            "uninstall failed on {failed} ({}); completed removals (not rolled back): [{completed}]; completed backups: {:?}",
            self.cause, self.completed_backups
        )
    }
}

impl Error for UninstallError {}

impl From<ManagedInstallError> for UninstallError {
    fn from(cause: ManagedInstallError) -> Self {
        Self {
            cause,
            failed_host: None,
            completed_hosts: Vec::new(),
            completed_backups: Vec::new(),
        }
    }
}

fn prepare_offline_config(
    config_path: &Path,
) -> Result<(evertrace_domain::config::EffectiveConfig, Vec<u8>), ManagedInstallError> {
    let invalid = || ManagedInstallError {
        stage: "configuration",
        cause: InstallError::InvalidType,
        preserved: Vec::new(),
    };
    match std::fs::symlink_metadata(config_path) {
        Ok(metadata)
            if metadata.is_file()
                && !metadata.file_type().is_symlink()
                && metadata.len() <= 1024 * 1024 =>
        {
            let bytes = std::fs::read(config_path).map_err(|_| invalid())?;
            let config = evertrace_domain::config::EffectiveConfig::parse_toml(
                std::str::from_utf8(&bytes).map_err(|_| invalid())?,
            )
            .map_err(|_| invalid())?;
            Ok((config, bytes))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let config = evertrace_domain::config::EffectiveConfig::default();
            let bytes = config.to_toml().map_err(|_| invalid())?.into_bytes();
            Ok((config, bytes))
        }
        _ => Err(invalid()),
    }
}

fn ensure_runtime_snapshot(
    data_root: &Path,
    config: &evertrace_domain::config::EffectiveConfig,
) -> Result<(), InstallError> {
    let snapshot_path = evertrace_engine::RuntimeSnapshot::snapshot_path(data_root);
    match std::fs::symlink_metadata(&snapshot_path) {
        Ok(_) => {
            evertrace_engine::RuntimeSnapshot::load(&snapshot_path)
                .map_err(|_| InstallError::InvalidType)?;
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let _lock = evertrace_store::SiblingWriterLock::acquire(data_root)
                .map_err(|_| InstallError::LockBusy)?;
            if snapshot_path.try_exists().map_err(|_| InstallError::Io)? {
                return Err(InstallError::InvalidType);
            }
            evertrace_engine::publish_recovery_runtime(data_root, config, None)
                .map(|_| ())
                .map_err(|_| InstallError::InvalidType)
        }
        Err(_) => Err(InstallError::Io),
    }
}

fn uninstall_host_offline(
    env: &HostInstallEnv,
    target: UninstallHostTarget,
) -> Result<UninstallOutcome, UninstallError> {
    let (_, config_bytes) = prepare_offline_config(&env.config)?;
    if let Some(host) = target.single_host() {
        let mut other_present = false;
        let mut unknown_hosts = Vec::new();
        for other in HostTarget::ALL {
            if other == host {
                continue;
            }
            match other.uses_shared_service(env) {
                Ok(true) => other_present = true,
                Ok(false) => {}
                Err(cause) => {
                    other_present = true;
                    unknown_hosts.push((other, cause));
                }
            }
        }
        let result = host.uninstall_offline(env, &config_bytes, !other_present)?;
        return Ok(UninstallOutcome {
            result,
            service_preserved: other_present,
            unknown_hosts,
        });
    }
    if let Err(cause) = &env.homes.gemini_config_dir {
        return Err(ManagedInstallError {
            stage: "host config",
            cause: *cause,
            preserved: Vec::new(),
        }
        .into());
    }
    let mut active: Vec<HostTarget> = HostTarget::ALL
        .into_iter()
        .filter(|&host| host.has_removable_wiring(env))
        .collect();
    if active.is_empty() {
        active.push(HostTarget::Codex);
    }
    let mut completed_hosts = Vec::new();
    let mut backups = Vec::new();
    let mut last_result = None;
    let total = active.len();
    for (idx, host) in active.into_iter().enumerate() {
        let manage_service = idx + 1 == total;
        let mut res = match host.uninstall_offline(env, &config_bytes, manage_service) {
            Ok(res) => res,
            Err(cause) => {
                return Err(UninstallError {
                    cause,
                    failed_host: Some(host),
                    completed_hosts,
                    completed_backups: backups,
                });
            }
        };
        completed_hosts.push(host);
        backups.append(&mut res.backups);
        last_result = Some(res);
    }
    let mut result = last_result.expect("at least one uninstall target");
    result.backups = backups;
    Ok(UninstallOutcome {
        result,
        service_preserved: false,
        unknown_hosts: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    fn write_exec(path: &Path, script: &[u8]) {
        fs::write(path, script).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn make_env() -> (tempfile::TempDir, HostInstallEnv, PathBuf, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let root = dir.path();
        let bin = root.join("bin");
        let codex_home = root.join("codex");
        let pi_agent = root.join("pi-agent");
        let gemini_dir = root.join(".gemini");
        let gemini_config = gemini_dir.join("config");
        for sub in [&bin, &codex_home, &pi_agent, &gemini_dir, &gemini_config] {
            fs::create_dir_all(sub).unwrap();
            fs::set_permissions(sub, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let codex_exe = bin.join("codex");
        write_exec(
            &codex_exe,
            b"#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'codex-cli 0.154.0'; else echo 'codex_hooks true'; fi\n",
        );
        let pi_exe = bin.join("pi");
        write_exec(&pi_exe, b"#!/bin/sh\necho '1.8.0'\n");
        let agy_exe = bin.join("agy");
        write_exec(
            &agy_exe,
            b"#!/bin/sh\nif [ \"$1\" = --version ]; then echo '1.5.20'; else echo 'agy antigravity --conversation'; fi\n",
        );
        for name in ["evertrace", "evertrace-mcp", "evertrace-hook", "evertraced"] {
            write_exec(&bin.join(name), b"#!/bin/sh\nexit 0\n");
        }
        let env = HostInstallEnv {
            data_root: root.join("data"),
            homes: HostHomeRoots {
                codex_home,
                pi_agent_dir: pi_agent,
                gemini_config_dir: Ok(gemini_config),
            },
            unit: root.join("systemd/evertraced.service"),
            config: root.join("evertrace/config.toml"),
            cli: bin.join("evertrace"),
            mcp: bin.join("evertrace-mcp"),
            hook: bin.join("evertrace-hook"),
            daemon: bin.join("evertraced"),
            systemctl: root.join("no-systemctl"),
        };
        (dir, env, codex_exe, pi_exe, agy_exe)
    }

    #[test]
    fn host_detection_auto_detects_and_fails_closed_on_mismatch_or_unknown() {
        let (dir, env, codex_exe, pi_exe, agy_exe) = make_env();
        assert_eq!(
            detect_host_target(&codex_exe, &env.homes, None).unwrap(),
            HostTarget::Codex
        );
        assert_eq!(
            detect_host_target(&pi_exe, &env.homes, None).unwrap(),
            HostTarget::Pi
        );
        assert_eq!(
            detect_host_target(&agy_exe, &env.homes, None).unwrap(),
            HostTarget::Agy
        );
        assert_eq!(
            detect_host_target(&pi_exe, &env.homes, Some(HostTarget::Pi)).unwrap(),
            HostTarget::Pi
        );
        assert_eq!(
            detect_host_target(&agy_exe, &env.homes, Some(HostTarget::Agy)).unwrap(),
            HostTarget::Agy
        );
        assert!(detect_host_target(&pi_exe, &env.homes, Some(HostTarget::Codex)).is_err());
        assert!(detect_host_target(&codex_exe, &env.homes, Some(HostTarget::Pi)).is_err());
        assert!(detect_host_target(&agy_exe, &env.homes, Some(HostTarget::Pi)).is_err());
        assert!(detect_host_target(&codex_exe, &env.homes, Some(HostTarget::Agy)).is_err());

        let unknown = dir.path().join("bin/npm");
        write_exec(&unknown, b"#!/bin/sh\necho '10.8.2'\n");
        assert!(detect_host_target(&unknown, &env.homes, None).is_err());
    }

    #[test]
    fn dual_host_install_and_selective_uninstall_preserve_shared_service_until_last_host() {
        let (_dir, env, codex_exe, pi_exe, agy_exe) = make_env();

        let codex_paths = env.paths_for(HostTarget::Codex, codex_exe.clone()).unwrap();
        let pi_paths = env.paths_for(HostTarget::Pi, pi_exe.clone()).unwrap();
        let agy_paths = env.paths_for(HostTarget::Agy, agy_exe.clone()).unwrap();
        HostTarget::Codex.install_offline(&codex_paths).unwrap();
        HostTarget::Pi.install_offline(&pi_paths).unwrap();
        HostTarget::Agy.install_offline(&agy_paths).unwrap();
        assert!(HostTarget::Codex.uses_shared_service(&env).unwrap());
        assert!(HostTarget::Pi.uses_shared_service(&env).unwrap());
        assert!(HostTarget::Agy.uses_shared_service(&env).unwrap());
        assert!(env.unit.exists());

        // Uninstall AGY only -> Codex + Pi wiring and shared evertraced.service stay intact.
        let agy_removed = uninstall_host_offline(&env, UninstallHostTarget::Agy).unwrap();
        assert!(agy_removed.service_preserved);
        assert!(!HostTarget::Agy.uses_shared_service(&env).unwrap());
        assert!(HostTarget::Codex.uses_shared_service(&env).unwrap());
        assert!(HostTarget::Pi.uses_shared_service(&env).unwrap());
        assert!(env.unit.exists());

        // Uninstall Pi only -> Codex wiring and shared evertraced.service stay intact.
        let pi_removed = uninstall_host_offline(&env, UninstallHostTarget::Pi).unwrap();
        assert!(pi_removed.service_preserved);
        assert!(!HostTarget::Pi.uses_shared_service(&env).unwrap());
        assert!(HostTarget::Codex.uses_shared_service(&env).unwrap());
        assert!(env.unit.exists());

        // Re-install AGY, then uninstall Codex only -> AGY wiring and shared service stay intact.
        HostTarget::Agy.install_offline(&agy_paths).unwrap();
        let codex_removed = uninstall_host_offline(&env, UninstallHostTarget::Codex).unwrap();
        assert!(codex_removed.service_preserved);
        assert!(!HostTarget::Codex.uses_shared_service(&env).unwrap());
        assert!(HostTarget::Agy.uses_shared_service(&env).unwrap());
        assert!(env.unit.exists());

        // Re-install Codex + Pi, then uninstall all -> all 3 hosts and shared service removed.
        HostTarget::Codex.install_offline(&codex_paths).unwrap();
        HostTarget::Pi.install_offline(&pi_paths).unwrap();
        let all_removed = uninstall_host_offline(&env, UninstallHostTarget::All).unwrap();
        assert!(!all_removed.service_preserved);
        assert!(!HostTarget::Codex.uses_shared_service(&env).unwrap());
        assert!(!HostTarget::Pi.uses_shared_service(&env).unwrap());
        assert!(!HostTarget::Agy.uses_shared_service(&env).unwrap());
        assert!(!env.unit.exists());

        // Disabled Pi entry still counts as present during Codex-only uninstall.
        HostTarget::Codex.install_offline(&codex_paths).unwrap();
        HostTarget::Pi.install_offline(&pi_paths).unwrap();
        let pi_cfg = HostTarget::Pi.config_path(&env.homes).unwrap();
        let mut parsed: serde_json::Value =
            serde_json::from_slice(&fs::read(&pi_cfg).unwrap()).unwrap();
        parsed["mcpServers"]["evertrace"]["enabled"] = serde_json::Value::Bool(false);
        fs::write(&pi_cfg, serde_json::to_vec_pretty(&parsed).unwrap()).unwrap();
        let codex_only = uninstall_host_offline(&env, UninstallHostTarget::Codex).unwrap();
        assert!(codex_only.service_preserved);
        assert!(env.unit.exists());
    }

    #[test]
    fn uninstall_all_skips_uninstalled_pi_dir_with_unrelated_user_files() {
        let (_dir, env, codex_exe, _, _) = make_env();
        let codex_paths = env.paths_for(HostTarget::Codex, codex_exe).unwrap();
        HostTarget::Codex.install_offline(&codex_paths).unwrap();

        let custom_ext = env.homes.pi_agent_dir.join("extensions/evertrace/index.ts");
        fs::create_dir_all(custom_ext.parent().unwrap()).unwrap();
        fs::write(&custom_ext, b"// user custom extension\n").unwrap();

        let custom_agy = env
            .homes
            .gemini_config_dir
            .as_ref()
            .unwrap()
            .join("plugins/evertrace/custom.txt");
        fs::create_dir_all(custom_agy.parent().unwrap()).unwrap();
        fs::write(&custom_agy, b"user custom file\n").unwrap();

        let removed = uninstall_host_offline(&env, UninstallHostTarget::All).unwrap();
        assert!(!removed.service_preserved);
        assert!(!HostTarget::Codex.uses_shared_service(&env).unwrap());
        assert!(!env.unit.exists());
        assert!(custom_ext.exists());
        assert!(custom_agy.exists());
    }

    #[test]
    fn invalid_agy_override_does_not_block_codex_and_partial_or_stale_agy_behaves_correctly() {
        let (_dir, mut env, codex_exe, _, agy_exe) = make_env();
        let codex_paths = env.paths_for(HostTarget::Codex, codex_exe.clone()).unwrap();
        let agy_paths = env.paths_for(HostTarget::Agy, agy_exe).unwrap();

        // Partial AGY install without mcp_config.json still preserves evertraced.service during
        // Codex-only uninstall (its managed hooks.json still calls evertrace-hook), and is cleaned
        // up completely by `--uninstall --host all`.
        HostTarget::Codex.install_offline(&codex_paths).unwrap();
        HostTarget::Agy.install_offline(&agy_paths).unwrap();
        fs::remove_file(&agy_paths.host_config).unwrap();
        let plugin_dir =
            evertrace_agy::install::managed_plugin_dir(&agy_paths.host_config).unwrap();
        assert!(plugin_dir.join("hooks.json").exists());
        assert!(HostTarget::Agy.uses_shared_service(&env).unwrap());
        let codex_with_partial_agy =
            uninstall_host_offline(&env, UninstallHostTarget::Codex).unwrap();
        assert!(codex_with_partial_agy.service_preserved);
        assert!(env.unit.exists());
        assert!(HostTarget::Agy.has_removable_wiring(&env));
        uninstall_host_offline(&env, UninstallHostTarget::All).unwrap();
        assert!(!plugin_dir.join("hooks.json").exists());
        assert!(!env.unit.exists());

        // Stale AGY mcp_config.json pointing to a deleted package (with no live hooks.json)
        // does not preserve evertraced.service.
        HostTarget::Codex.install_offline(&codex_paths).unwrap();
        HostTarget::Agy.install_offline(&agy_paths).unwrap();
        fs::remove_file(plugin_dir.join("hooks.json")).unwrap();
        let mut stale_mcp: serde_json::Value =
            serde_json::from_slice(&fs::read(&agy_paths.host_config).unwrap()).unwrap();
        stale_mcp["mcpServers"]["memory"]["command"] =
            serde_json::Value::String("/nonexistent/deleted-evertrace-mcp".into());
        fs::write(
            &agy_paths.host_config,
            serde_json::to_vec_pretty(&stale_mcp).unwrap(),
        )
        .unwrap();
        let removed_codex = uninstall_host_offline(&env, UninstallHostTarget::Codex).unwrap();
        assert!(!removed_codex.service_preserved);
        assert!(!env.unit.exists());
        fs::remove_file(&agy_paths.host_config).unwrap();
        fs::remove_dir_all(&plugin_dir).unwrap();

        // Non-EverTrace executable in AGY mcp_config.json (e.g. /usr/bin/true, with no live hooks)
        // is not valid wiring.
        HostTarget::Codex.install_offline(&codex_paths).unwrap();
        HostTarget::Agy.install_offline(&agy_paths).unwrap();
        fs::remove_file(plugin_dir.join("hooks.json")).unwrap();
        let decoy = env.cli.parent().unwrap().join("true");
        write_exec(&decoy, b"#!/bin/sh\nexit 0\n");
        let mut decoy_mcp: serde_json::Value =
            serde_json::from_slice(&fs::read(&agy_paths.host_config).unwrap()).unwrap();
        decoy_mcp["mcpServers"]["memory"]["command"] =
            serde_json::Value::String(decoy.to_string_lossy().into_owned());
        fs::write(
            &agy_paths.host_config,
            serde_json::to_vec_pretty(&decoy_mcp).unwrap(),
        )
        .unwrap();
        assert!(!HostTarget::Agy.uses_shared_service(&env).unwrap());
        let removed_codex = uninstall_host_offline(&env, UninstallHostTarget::Codex).unwrap();
        assert!(!removed_codex.service_preserved);
        assert!(!env.unit.exists());
        // Clean up AGY directory before next sub-case.
        fs::remove_file(&agy_paths.host_config).unwrap();
        fs::remove_dir_all(&plugin_dir).unwrap();

        // Missing evertrace-hook binary still allows `--uninstall --host all` to remove Codex + AGY.
        HostTarget::Codex.install_offline(&codex_paths).unwrap();
        HostTarget::Agy.install_offline(&agy_paths).unwrap();
        let hook_bytes = fs::read(&env.hook).unwrap();
        fs::remove_file(&env.hook).unwrap();
        assert!(!HostTarget::Codex.uses_shared_service(&env).unwrap());
        assert!(HostTarget::Codex.has_removable_wiring(&env));
        uninstall_host_offline(&env, UninstallHostTarget::All).unwrap();
        assert!(!HostTarget::Codex.has_removable_wiring(&env));
        assert!(!HostTarget::Agy.has_removable_wiring(&env));
        assert!(!env.unit.exists());
        write_exec(&env.hook, &hook_bytes);

        // Partial `--uninstall --host all` failure reports already-removed host and its backups.
        HostTarget::Codex.install_offline(&codex_paths).unwrap();
        HostTarget::Agy.install_offline(&agy_paths).unwrap();
        fs::write(&env.unit, b"[Unit]\nDescription=hand-edited\n").unwrap();
        let partial_err = uninstall_host_offline(&env, UninstallHostTarget::All)
            .err()
            .expect("hand-edited unit must fail uninstall");
        assert_eq!(partial_err.failed_host, Some(HostTarget::Codex));
        assert_eq!(partial_err.completed_hosts, vec![HostTarget::Agy]);
        assert!(!partial_err.completed_backups.is_empty());
        assert!(partial_err.to_string().contains("agy"));
        fs::remove_file(&env.unit).unwrap();
        uninstall_host_offline(&env, UninstallHostTarget::Codex).unwrap();

        // Invalid EVERTRACE_AGY_HOME does not block explicit Codex install/uninstall,
        // but treats AGY status as unknown so shared service is preserved and reported.
        env.homes.gemini_config_dir = Err(InstallError::InvalidType);
        assert_eq!(
            detect_host_target(&codex_exe, &env.homes, Some(HostTarget::Codex)).unwrap(),
            HostTarget::Codex
        );
        HostTarget::Codex.install_offline(&codex_paths).unwrap();
        let codex_uninstalled = uninstall_host_offline(&env, UninstallHostTarget::Codex).unwrap();
        assert!(codex_uninstalled.service_preserved);
        assert!(env.unit.exists());
        assert_eq!(
            codex_uninstalled.unknown_hosts,
            vec![(HostTarget::Agy, InstallError::InvalidType)]
        );
        assert!(!HostTarget::Codex.uses_shared_service(&env).unwrap());
        assert!(uninstall_host_offline(&env, UninstallHostTarget::Agy).is_err());
    }
}
