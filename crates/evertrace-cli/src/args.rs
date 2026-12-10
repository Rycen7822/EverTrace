use std::{ffi::OsString, path::PathBuf};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Args {
    pub config: Option<PathBuf>,
    pub command: Command,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Command {
    Help,
    Daemon {
        maintenance: bool,
    },
    ConfigCheck,
    ConfigShowEffective,
    ConfigReload {
        socket: Option<PathBuf>,
    },
    Doctor {
        refresh_host: Option<RefreshHostSpec>,
    },
    Upgrade,
    Compact,
    Install {
        host: Option<HostTarget>,
        host_executable: PathBuf,
        live_canary: bool,
    },
    Uninstall {
        host: UninstallHostTarget,
    },
    Export {
        refs: Vec<String>,
    },
    BackupCreate,
    BackupVerify {
        backup_job_id: evertrace_domain::ids::JobId,
    },
    Restore {
        backup: PathBuf,
    },
    Mcp {
        host_locator: Option<(PathBuf, PathBuf)>,
    },
    Web {
        port: u16,
    },
    AdminSession {
        action: AdminSessionAction,
        session_id: String,
    },
    AdminRepository {
        action: evertrace_protocol::dto::RepositoryAccessAction,
        repository_id: evertrace_domain::ids::RepositoryId,
        expected_revision: u32,
        worktree_id: Option<evertrace_domain::ids::WorktreeId>,
        inventory_ref: Option<evertrace_domain::ids::JobId>,
    },
    DeepDream {
        repository_id: Option<evertrace_domain::ids::RepositoryId>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostTarget {
    Codex,
    Pi,
    Agy,
}

impl HostTarget {
    #[allow(dead_code)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::Pi => "pi",
            Self::Agy => "agy",
        }
    }

    #[allow(dead_code)]
    pub const fn registered_host_id(self) -> &'static str {
        match self {
            Self::Codex => "codex_installed",
            Self::Pi => "pi_installed",
            Self::Agy => "agy_installed",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UninstallHostTarget {
    Codex,
    Pi,
    Agy,
    All,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RefreshHostSpec {
    Executable {
        host: Option<HostTarget>,
        executable: PathBuf,
    },
    Registered(HostTarget),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdminSessionAction {
    Queue,
    Revoke,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ParseError {
    Usage,
    Rejected(&'static str),
}

impl ParseError {
    // Shared by both binaries; only `evertrace` renders the guide or exits with it.
    #[allow(dead_code)]
    pub fn message(self) -> String {
        match self {
            Self::Usage => usage().into(),
            Self::Rejected(message) => message.into(),
        }
    }
}

const PATH_REQUIRED: &str =
    "expected a path argument; top-level modes are mutually exclusive and never take a mode name";
const REFS_REQUIRED: &str = "--export takes 1 to 64 object refs and accepts no options";
const SOCKET_REQUIRED: &str = "--config-reload --socket requires an absolute socket path";
const RESTORE_REQUIRED: &str = "--restore requires a backup directory path";
const ADMIN_REQUIRED: &str = "--admin requires a valid session or repository action";
const BACKUP_REQUIRED: &str = "--backup requires create or verify BACKUP_JOB_ID";
const HOST_REQUIRED: &str =
    "--install requires an absolute Host executable path; run --uninstall to remove wiring";
const HOST_TARGET_REQUIRED: &str = "--host requires codex, pi, or agy";
const UNINSTALL_HOST_REQUIRED: &str = "--uninstall --host requires codex, pi, agy, or all";
pub const DEFAULT_WEB_PORT: u16 = 18473;
const WEB_PORT_REQUIRED: &str = "--web --port requires a decimal port from 0 to 65535";
const MCP_LOCATOR_REQUIRED: &str = "--mcp host observation requires --host-executable ABSOLUTE_HOST_EXECUTABLE --host-config ABSOLUTE_CONFIG_PATH";
const DEEP_DREAM_REPO_REQUIRED: &str =
    "--deep-dream --repo requires a valid repository ID (repo:<uuid7>)";

impl Args {
    pub fn parse(mut values: impl Iterator<Item = OsString>) -> Result<Self, ParseError> {
        let Some(first) = values.next() else {
            return Ok(Self {
                config: None,
                command: Command::Help,
            });
        };
        let mut config = None;
        let mode = if first == "--config" {
            config = Some(argument_path(&mut values)?);
            values.next().ok_or(ParseError::Usage)?
        } else {
            first
        };
        let command = match mode.as_encoded_bytes() {
            b"--help" => Command::Help,
            b"--daemon" => Command::Daemon {
                maintenance: trailing_flag(&mut values, "--maintenance")?,
            },
            b"--web" => Command::Web {
                port: match values.next() {
                    None => DEFAULT_WEB_PORT,
                    Some(flag) if flag == "--port" => values
                        .next()
                        .and_then(|value| value.into_string().ok())
                        .and_then(|value| value.parse().ok())
                        .ok_or(ParseError::Rejected(WEB_PORT_REQUIRED))?,
                    _ => return Err(ParseError::Usage),
                },
            },
            b"--config-check" => Command::ConfigCheck,
            b"--config-show" => Command::ConfigShowEffective,
            b"--config-reload" => Command::ConfigReload {
                socket: match values.next() {
                    None => None,
                    Some(flag) if flag == "--socket" => {
                        let path = match argument_path(&mut values) {
                            Ok(path) if path.is_absolute() => path,
                            _ => return Err(ParseError::Rejected(SOCKET_REQUIRED)),
                        };
                        Some(path)
                    }
                    _ => return Err(ParseError::Usage),
                },
            },
            b"--doctor" => Command::Doctor {
                refresh_host: parse_doctor_refresh(&mut values)?,
            },
            b"--install" => parse_install(&mut values)?,
            b"--uninstall" => Command::Uninstall {
                host: parse_uninstall_host(&mut values)?,
            },
            b"--upgrade" => Command::Upgrade,
            b"--compact" => Command::Compact,
            b"--backup" => match values.next().as_deref().and_then(|value| value.to_str()) {
                Some("create") => Command::BackupCreate,
                Some("verify") => Command::BackupVerify {
                    backup_job_id: values
                        .next()
                        .and_then(|value| value.into_string().ok())
                        .and_then(|value| value.parse().ok())
                        .ok_or(ParseError::Rejected(BACKUP_REQUIRED))?,
                },
                _ => return Err(ParseError::Rejected(BACKUP_REQUIRED)),
            },
            b"--restore" => Command::Restore {
                backup: argument_path(&mut values).map_err(|error| match error {
                    ParseError::Usage => ParseError::Rejected(RESTORE_REQUIRED),
                    other => other,
                })?,
            },
            b"--export" => {
                let refs = values
                    .by_ref()
                    .map(|value| match value.into_string() {
                        Ok(value) if !value.starts_with("--") => Ok(value),
                        Ok(_) => Err(ParseError::Rejected(REFS_REQUIRED)),
                        Err(_) => Err(ParseError::Rejected("--export requires UTF-8 object refs")),
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                if refs.is_empty() || refs.len() > 64 {
                    return Err(ParseError::Rejected(REFS_REQUIRED));
                }
                Command::Export { refs }
            }
            b"--mcp" => Command::Mcp {
                host_locator: parse_host_locator(&mut values)?,
            },
            b"--admin" => parse_admin(&mut values)?,
            b"--deep-dream" => Command::DeepDream {
                repository_id: parse_deep_dream_repo(&mut values)?,
            },
            _ => return Err(ParseError::Usage),
        };
        if values.next().is_some() {
            return Err(ParseError::Usage);
        }
        Ok(Self { config, command })
    }
}

fn argument_path(values: &mut impl Iterator<Item = OsString>) -> Result<PathBuf, ParseError> {
    let value = values.next().ok_or(ParseError::Usage)?;
    if value.as_encoded_bytes().starts_with(b"--") {
        return Err(ParseError::Rejected(PATH_REQUIRED));
    }
    Ok(PathBuf::from(value))
}

fn trailing_flag(
    values: &mut impl Iterator<Item = OsString>,
    flag: &'static str,
) -> Result<bool, ParseError> {
    match values.next() {
        None => Ok(false),
        Some(value) if value == flag => Ok(true),
        _ => Err(ParseError::Usage),
    }
}

fn parse_host_target(
    values: &mut impl Iterator<Item = OsString>,
) -> Result<HostTarget, ParseError> {
    match values.next().as_deref().and_then(|value| value.to_str()) {
        Some("codex") => Ok(HostTarget::Codex),
        Some("pi") => Ok(HostTarget::Pi),
        Some("agy") => Ok(HostTarget::Agy),
        _ => Err(ParseError::Rejected(HOST_TARGET_REQUIRED)),
    }
}

fn parse_install(values: &mut impl Iterator<Item = OsString>) -> Result<Command, ParseError> {
    let mut host = None;
    let mut host_executable = None;
    let mut live_canary = false;
    while let Some(arg) = values.next() {
        if arg == "--host" {
            if host.is_some() {
                return Err(ParseError::Usage);
            }
            host = Some(parse_host_target(values)?);
        } else if arg == "--live-canary" {
            if live_canary {
                return Err(ParseError::Usage);
            }
            live_canary = true;
        } else if arg.as_encoded_bytes().starts_with(b"--") {
            return Err(if host_executable.is_some() {
                ParseError::Usage
            } else {
                ParseError::Rejected(PATH_REQUIRED)
            });
        } else if host_executable.is_none() {
            host_executable = Some(PathBuf::from(arg));
        } else {
            return Err(ParseError::Usage);
        }
    }
    let host_executable = host_executable.ok_or(ParseError::Rejected(HOST_REQUIRED))?;
    Ok(Command::Install {
        host,
        host_executable,
        live_canary,
    })
}

fn parse_uninstall_host(
    values: &mut impl Iterator<Item = OsString>,
) -> Result<UninstallHostTarget, ParseError> {
    match values.next() {
        None => Ok(UninstallHostTarget::Codex),
        Some(flag) if flag == "--host" => {
            match values.next().as_deref().and_then(|value| value.to_str()) {
                Some("codex") => Ok(UninstallHostTarget::Codex),
                Some("pi") => Ok(UninstallHostTarget::Pi),
                Some("agy") => Ok(UninstallHostTarget::Agy),
                Some("all") => Ok(UninstallHostTarget::All),
                _ => Err(ParseError::Rejected(UNINSTALL_HOST_REQUIRED)),
            }
        }
        _ => Err(ParseError::Usage),
    }
}

fn parse_doctor_refresh(
    values: &mut impl Iterator<Item = OsString>,
) -> Result<Option<RefreshHostSpec>, ParseError> {
    match values.next() {
        None => Ok(None),
        Some(flag) if flag == "--refresh-host" => {
            let mut host = None;
            let mut executable = None;
            while let Some(arg) = values.next() {
                if arg == "--host" {
                    if host.is_some() {
                        return Err(ParseError::Usage);
                    }
                    host = Some(parse_host_target(values)?);
                } else if arg.as_encoded_bytes().starts_with(b"--") {
                    return Err(if executable.is_some() {
                        ParseError::Usage
                    } else {
                        ParseError::Rejected(PATH_REQUIRED)
                    });
                } else if executable.is_none() {
                    executable = Some(PathBuf::from(arg));
                } else {
                    return Err(ParseError::Usage);
                }
            }
            match (host, executable) {
                (host, Some(executable)) => {
                    Ok(Some(RefreshHostSpec::Executable { host, executable }))
                }
                (Some(host), None) => Ok(Some(RefreshHostSpec::Registered(host))),
                (None, None) => Err(ParseError::Usage),
            }
        }
        _ => Err(ParseError::Usage),
    }
}

fn parse_host_locator(
    values: &mut impl Iterator<Item = OsString>,
) -> Result<Option<(PathBuf, PathBuf)>, ParseError> {
    match values.next() {
        None => Ok(None),
        Some(flag) if flag == "--host-executable" => {
            let executable =
                argument_path(values).map_err(|_| ParseError::Rejected(MCP_LOCATOR_REQUIRED))?;
            if values.next().as_deref() != Some(std::ffi::OsStr::new("--host-config")) {
                return Err(ParseError::Rejected(MCP_LOCATOR_REQUIRED));
            }
            let config =
                argument_path(values).map_err(|_| ParseError::Rejected(MCP_LOCATOR_REQUIRED))?;
            if !executable.is_absolute() || !config.is_absolute() {
                return Err(ParseError::Rejected(MCP_LOCATOR_REQUIRED));
            }
            Ok(Some((executable, config)))
        }
        _ => Err(ParseError::Rejected(MCP_LOCATOR_REQUIRED)),
    }
}

fn parse_admin(values: &mut impl Iterator<Item = OsString>) -> Result<Command, ParseError> {
    let subject = values.next().ok_or(ParseError::Rejected(ADMIN_REQUIRED))?;
    if subject == "repository" {
        let action = match values.next().as_deref().and_then(|value| value.to_str()) {
            Some("disable") => evertrace_protocol::dto::RepositoryAccessAction::Disable,
            Some("enable") => evertrace_protocol::dto::RepositoryAccessAction::Enable,
            Some("rescan") => evertrace_protocol::dto::RepositoryAccessAction::Rescan,
            _ => return Err(ParseError::Rejected(ADMIN_REQUIRED)),
        };
        let repository_id = values
            .next()
            .and_then(|value| value.into_string().ok())
            .and_then(|value| value.parse().ok())
            .ok_or(ParseError::Rejected(ADMIN_REQUIRED))?;
        let expected_revision = values
            .next()
            .and_then(|value| value.into_string().ok())
            .and_then(|value| value.parse::<u32>().ok())
            .filter(|value| *value > 0)
            .ok_or(ParseError::Rejected(ADMIN_REQUIRED))?;
        let (worktree_id, inventory_ref) =
            if action == evertrace_protocol::dto::RepositoryAccessAction::Disable {
                (None, None)
            } else {
                let worktree = values
                    .next()
                    .and_then(|value| value.into_string().ok())
                    .and_then(|value| value.parse().ok())
                    .ok_or(ParseError::Rejected(ADMIN_REQUIRED))?;
                let inventory = values
                    .next()
                    .map(|value| {
                        value
                            .into_string()
                            .ok()
                            .and_then(|value| value.parse().ok())
                            .ok_or(ParseError::Rejected(ADMIN_REQUIRED))
                    })
                    .transpose()?;
                (Some(worktree), inventory)
            };
        Ok(Command::AdminRepository {
            action,
            repository_id,
            expected_revision,
            worktree_id,
            inventory_ref,
        })
    } else if subject == "session" {
        let action = match values.next().as_deref().and_then(|value| value.to_str()) {
            Some("queue") => AdminSessionAction::Queue,
            Some("revoke") => AdminSessionAction::Revoke,
            _ => return Err(ParseError::Rejected(ADMIN_REQUIRED)),
        };
        let session_id = values
            .next()
            .and_then(|value| value.into_string().ok())
            .filter(|value| {
                !value.is_empty()
                    && !value.starts_with("--")
                    && value.len() <= 256
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
            })
            .ok_or(ParseError::Rejected(ADMIN_REQUIRED))?;
        Ok(Command::AdminSession { action, session_id })
    } else {
        Err(ParseError::Rejected(ADMIN_REQUIRED))
    }
}

fn parse_deep_dream_repo(
    values: &mut impl Iterator<Item = OsString>,
) -> Result<Option<evertrace_domain::ids::RepositoryId>, ParseError> {
    match values.next() {
        None => Ok(None),
        Some(flag) if flag == "--repo" => {
            let repository_id = values
                .next()
                .and_then(|value| value.into_string().ok())
                .and_then(|value| value.parse().ok())
                .ok_or(ParseError::Rejected(DEEP_DREAM_REPO_REQUIRED))?;
            Ok(Some(repository_id))
        }
        _ => Err(ParseError::Usage),
    }
}

// Shared by both binaries; the standalone MCP transport never prints it.
#[allow(dead_code)]
pub const fn usage() -> &'static str {
    "usage: evertrace [--config PATH] MODE [MODE ARGUMENTS]

Top-level modes are mutually exclusive. --config PATH is accepted only before
the mode. Running without arguments prints this help; it never installs or
starts a service.

Modes:
  --help
  --daemon [--maintenance]
      Run the evertraced of this installation package in the foreground. This
      process is replaced by that program and keeps its signals and exit status.
  --web [--port PORT]
      Run the optional same-package Python Web component in the foreground.
      Default: 127.0.0.1:18473 (pass --port 0 for an ephemeral port). No daemon or dependency installation.
  --doctor [--refresh-host [--host codex|pi|agy] [HOST_EXECUTABLE]]
  --config-check
  --config-show
  --config-reload [--socket ABSOLUTE_SOCKET_PATH]
  --install HOST_EXECUTABLE [--host codex|pi|agy] [--live-canary]
  --uninstall [--host codex|pi|agy|all]
  --upgrade
      Verify the existing native store offline.
  --compact
      Compact legacy session transcripts to external indexes and reclaim CAS/SQLite space offline.
  --backup create
  --backup verify BACKUP_JOB_ID
  --restore BACKUP_PATH
  --export OBJECT_REF [OBJECT_REF ...] (1 to 64 selected current objects)
  --mcp [--host-executable ABSOLUTE_HOST_EXECUTABLE --host-config ABSOLUTE_CONFIG_PATH]
  --admin session queue|revoke SESSION_ID
  --admin repository disable REPOSITORY_ID REVISION
  --admin repository enable|rescan REPOSITORY_ID REVISION WORKTREE_ID [INVENTORY_JOB_ID]
  --deep-dream [--repo REPOSITORY_ID]
      Queue a manual Deep Dream memory governance run via the running daemon.

Backup commands submit durable jobs. Exit 0 means queued, not completed.
Use evertrace --web and inspect the job in System for its final result."
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn help_and_backup_commands_require_exact_arguments() {
        let parse = |args: &[&str]| Args::parse(args.iter().map(OsString::from));
        assert_eq!(
            parse(&["--export", "first", "second"]).unwrap().command,
            Command::Export {
                refs: vec!["first".into(), "second".into()]
            }
        );
        assert!(parse(&["--export"]).is_err());
        assert_eq!(parse(&["--help"]).unwrap().command, Command::Help);
        assert_eq!(
            parse(&["--web"]).unwrap().command,
            Command::Web {
                port: DEFAULT_WEB_PORT,
            }
        );
        assert_eq!(
            parse(&["--web", "--port", "4173"]).unwrap().command,
            Command::Web { port: 4173 }
        );
        assert_eq!(
            parse(&["--web", "--port", "0"]).unwrap().command,
            Command::Web { port: 0 }
        );
        assert_eq!(
            parse(&["--web", "--port", "invalid"]),
            Err(ParseError::Rejected(WEB_PORT_REQUIRED))
        );
        assert_eq!(
            parse(&["--config", "/missing/config.toml", "--help"])
                .unwrap()
                .command,
            Command::Help
        );
        assert_eq!(
            parse(&["--backup", "create"]).unwrap().command,
            Command::BackupCreate
        );
        let backup_job_id = evertrace_domain::ids::JobId::new_v7();
        assert_eq!(
            parse(&[
                "--config",
                "/config.toml",
                "--backup",
                "verify",
                &backup_job_id.to_string()
            ])
            .unwrap(),
            Args {
                config: Some(PathBuf::from("/config.toml")),
                command: Command::BackupVerify { backup_job_id },
            }
        );
        for invalid in [
            vec!["--help", "extra"],
            vec!["--backup"],
            vec!["--backup", "create", "extra"],
            vec!["--backup", "verify"],
            vec!["--backup", "verify", "invalid"],
            vec!["--backup", "verify", &backup_job_id.to_string(), "extra"],
        ] {
            assert!(parse(&invalid).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn host_lifecycle_requires_an_explicit_live_option() {
        let parse = |args: &[&str]| Args::parse(args.iter().map(OsString::from));
        assert!(matches!(
            parse(&["--install", "/host"]).unwrap().command,
            Command::Install {
                live_canary: false,
                ..
            }
        ));
        assert!(matches!(
            parse(&["--install", "/host", "--live-canary"])
                .unwrap()
                .command,
            Command::Install {
                live_canary: true,
                ..
            }
        ));
        assert_eq!(parse(&["--upgrade"]).unwrap().command, Command::Upgrade);
        assert_eq!(parse(&["--compact"]).unwrap().command, Command::Compact);
        assert!(usage().contains("--compact"));
        assert!(parse(&["--upgrade", "--check", "/package"]).is_err());
        assert!(parse(&["--upgrade", "--live-host", "/host"]).is_err());
    }

    #[test]
    fn multi_host_flags_preserve_defaults_and_reject_invalid_targets() {
        let parse = |args: &[&str]| Args::parse(args.iter().map(OsString::from));
        assert_eq!(
            parse(&["--install", "--host", "pi", "/bin/pi", "--live-canary"])
                .unwrap()
                .command,
            Command::Install {
                host: Some(HostTarget::Pi),
                host_executable: PathBuf::from("/bin/pi"),
                live_canary: true,
            }
        );
        assert_eq!(
            parse(&["--install", "/bin/codex"]).unwrap().command,
            Command::Install {
                host: None,
                host_executable: PathBuf::from("/bin/codex"),
                live_canary: false,
            }
        );
        assert!(parse(&["--install", "--host", "all", "/bin/pi"]).is_err());
        assert!(parse(&["--install", "--host", "pi"]).is_err());
        assert_eq!(
            parse(&["--install", "/bin/pi", "--unknown"]),
            Err(ParseError::Usage)
        );
        assert_eq!(
            parse(&["--doctor", "--refresh-host", "/bin/pi", "--unknown"]),
            Err(ParseError::Usage)
        );
        assert!(usage().contains("--install HOST_EXECUTABLE"));

        assert_eq!(
            parse(&["--uninstall"]).unwrap().command,
            Command::Uninstall {
                host: UninstallHostTarget::Codex,
            }
        );
        assert_eq!(
            parse(&["--uninstall", "--host", "pi"]).unwrap().command,
            Command::Uninstall {
                host: UninstallHostTarget::Pi,
            }
        );
        assert_eq!(
            parse(&["--uninstall", "--host", "all"]).unwrap().command,
            Command::Uninstall {
                host: UninstallHostTarget::All,
            }
        );
        assert!(parse(&["--uninstall", "--host", "other"]).is_err());
        assert!(parse(&["--uninstall", "--host", "pi", "extra"]).is_err());

        assert_eq!(
            parse(&["--doctor", "--refresh-host", "/bin/pi"])
                .unwrap()
                .command,
            Command::Doctor {
                refresh_host: Some(RefreshHostSpec::Executable {
                    host: None,
                    executable: PathBuf::from("/bin/pi"),
                }),
            }
        );
        assert_eq!(
            parse(&["--doctor", "--refresh-host", "--host", "pi", "/bin/pi"])
                .unwrap()
                .command,
            Command::Doctor {
                refresh_host: Some(RefreshHostSpec::Executable {
                    host: Some(HostTarget::Pi),
                    executable: PathBuf::from("/bin/pi"),
                }),
            }
        );
        assert_eq!(
            parse(&["--doctor", "--refresh-host", "--host", "pi"])
                .unwrap()
                .command,
            Command::Doctor {
                refresh_host: Some(RefreshHostSpec::Registered(HostTarget::Pi)),
            }
        );
        assert_eq!(
            parse(&["--install", "--host", "agy", "/bin/agy"])
                .unwrap()
                .command,
            Command::Install {
                host: Some(HostTarget::Agy),
                host_executable: PathBuf::from("/bin/agy"),
                live_canary: false,
            }
        );
        assert_eq!(HostTarget::Agy.as_str(), "agy");
        assert_eq!(HostTarget::Agy.registered_host_id(), "agy_installed");
        assert_eq!(
            parse(&["--uninstall", "--host", "agy"]).unwrap().command,
            Command::Uninstall {
                host: UninstallHostTarget::Agy,
            }
        );
        assert_eq!(
            parse(&["--doctor", "--refresh-host", "--host", "agy"])
                .unwrap()
                .command,
            Command::Doctor {
                refresh_host: Some(RefreshHostSpec::Registered(HostTarget::Agy)),
            }
        );
        assert!(parse(&["--doctor", "--refresh-host"]).is_err());
        assert!(parse(&["--doctor", "--host", "pi"]).is_err());
    }

    #[test]
    fn deep_dream_command_parses_optional_repo_and_rejects_invalid_args() {
        let parse = |args: &[&str]| Args::parse(args.iter().map(OsString::from));
        let repo_id = evertrace_domain::ids::RepositoryId::new_v7();
        let worktree_id = evertrace_domain::ids::WorktreeId::new_v7();

        assert_eq!(
            parse(&["--deep-dream"]).unwrap(),
            Args {
                config: None,
                command: Command::DeepDream {
                    repository_id: None,
                },
            }
        );
        assert_eq!(
            parse(&["--config", "/config.toml", "--deep-dream"]).unwrap(),
            Args {
                config: Some(PathBuf::from("/config.toml")),
                command: Command::DeepDream {
                    repository_id: None,
                },
            }
        );
        assert_eq!(
            parse(&["--deep-dream", "--repo", &repo_id.to_string()]).unwrap(),
            Args {
                config: None,
                command: Command::DeepDream {
                    repository_id: Some(repo_id),
                },
            }
        );
        assert_eq!(
            parse(&[
                "--config",
                "/config.toml",
                "--deep-dream",
                "--repo",
                &repo_id.to_string(),
            ])
            .unwrap(),
            Args {
                config: Some(PathBuf::from("/config.toml")),
                command: Command::DeepDream {
                    repository_id: Some(repo_id),
                },
            }
        );
        assert!(usage().contains("--deep-dream [--repo REPOSITORY_ID]"));

        assert_eq!(
            parse(&["--deep-dream", "--repo"]),
            Err(ParseError::Rejected(DEEP_DREAM_REPO_REQUIRED))
        );
        assert_eq!(
            parse(&["--deep-dream", "--repo", "invalid"]),
            Err(ParseError::Rejected(DEEP_DREAM_REPO_REQUIRED))
        );
        assert_eq!(
            parse(&["--deep-dream", "--repo", &worktree_id.to_string()]),
            Err(ParseError::Rejected(DEEP_DREAM_REPO_REQUIRED))
        );
        for invalid in [
            vec!["--deep-dream", &repo_id.to_string()],
            vec!["--deep-dream", "--unknown"],
            vec!["--deep-dream", "--repo", &repo_id.to_string(), "extra"],
            vec![
                "--deep-dream",
                "--repo",
                &repo_id.to_string(),
                "--repo",
                &repo_id.to_string(),
            ],
        ] {
            assert_eq!(parse(&invalid), Err(ParseError::Usage), "{invalid:?}");
        }
    }
}
