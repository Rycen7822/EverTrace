use std::{
    collections::BTreeMap,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use serde::Deserialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

const OWNED_BEGIN: &str = "# BEGIN EverTrace managed wiring v1\n";
const OWNED_END: &str = "# END EverTrace managed wiring v1\n";
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
pub const SNAPSHOT_RELATIVE: &str = "runtime/hook-runtime-v1.json";

/// Explicit local paths supplied by the offline CLI, never discovered from PATH.
pub struct ManagedInstallPaths {
    pub data_root: PathBuf,
    pub host_config: PathBuf,
    pub unit: PathBuf,
    pub config: PathBuf,
    pub cli: PathBuf,
    pub mcp: PathBuf,
    pub hook: PathBuf,
    pub daemon: PathBuf,
    pub systemctl: PathBuf,
    pub host_executable: PathBuf,
}

#[derive(Debug)]
pub struct ManagedInstallResult {
    pub service_available: bool,
    pub backups: Vec<PathBuf>,
    pub manual_command: String,
    pub host_hooks_enabled: Option<bool>,
}

#[derive(Debug, Error)]
#[error("managed installation failed during {stage}: {cause}; preserved paths: {preserved:?}")]
pub struct ManagedInstallError {
    pub stage: &'static str,
    pub cause: InstallError,
    pub preserved: Vec<PathBuf>,
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum InstallError {
    #[error("installation target is not a valid local path or format")]
    InvalidType,
    #[error("installation target permissions are invalid")]
    InvalidPermissions,
    #[error("installation resource budget exceeded")]
    ResourceExhausted,
    #[error("installation lock is busy")]
    LockBusy,
    #[error("service manager exited with status {0}")]
    ServiceExit(i32),
    #[error("installation I/O failed")]
    Io,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InstalledWiringTargets {
    pub cli: PathBuf,
    pub hook: PathBuf,
    pub host_executable: Option<PathBuf>,
    pub wiring_hash: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileIdentity {
    device: u64,
    inode: u64,
    length: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
}

fn file_identity(metadata: &fs::Metadata) -> FileIdentity {
    FileIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
        length: metadata.len(),
        mtime_sec: metadata.mtime(),
        mtime_nsec: metadata.mtime_nsec(),
        ctime_sec: metadata.ctime(),
        ctime_nsec: metadata.ctime_nsec(),
    }
}

fn private_file_identity(path: &Path, mode: u32) -> Result<FileIdentity, InstallError> {
    let metadata = fs::symlink_metadata(path).map_err(map_io)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(InstallError::InvalidType);
    }
    if metadata.uid() != current_uid()? || metadata.permissions().mode() & 0o777 != mode {
        return Err(InstallError::InvalidPermissions);
    }
    Ok(file_identity(&metadata))
}

fn install_nonce() -> String {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    format!(
        "{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    )
}

pub struct InstallFile {
    path: PathBuf,
    parent: File,
    original: Option<(FileIdentity, Vec<u8>)>,
    published: Option<FileIdentity>,
    desired: Option<Vec<u8>>,
    backup: Option<PathBuf>,
    backup_identity: Option<FileIdentity>,
    temporary: Option<PathBuf>,
    changed: bool,
    mode: u32,
}

impl InstallFile {
    pub fn read(path: &Path) -> Result<Self, InstallError> {
        let parent_path = path.parent().ok_or(InstallError::InvalidType)?;
        for ancestor in parent_path.ancestors() {
            let metadata = fs::symlink_metadata(ancestor).map_err(map_io)?;
            if !metadata.is_dir() || metadata.file_type().is_symlink() {
                return Err(InstallError::InvalidType);
            }
        }
        let parent = File::open(parent_path).map_err(map_io)?;
        let metadata = parent.metadata().map_err(map_io)?;
        if metadata.uid() != current_uid()? || metadata.mode() & 0o022 != 0 {
            return Err(InstallError::InvalidPermissions);
        }
        let original = match fs::symlink_metadata(path) {
            Ok(metadata) => {
                if !metadata.is_file()
                    || metadata.file_type().is_symlink()
                    || metadata.uid() != current_uid()?
                    || metadata.mode() & 0o022 != 0
                    || metadata.len() > MAX_CONFIG_BYTES
                {
                    return Err(InstallError::InvalidType);
                }
                let bytes = fs::read(path).map_err(map_io)?;
                let identity = file_identity(&metadata);
                if file_identity(&fs::symlink_metadata(path).map_err(map_io)?) != identity
                    || bytes.len() as u64 != metadata.len()
                {
                    return Err(InstallError::InvalidType);
                }
                Some((identity, bytes))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(map_io(error)),
        };
        Ok(Self {
            path: path.to_owned(),
            parent,
            original,
            published: None,
            desired: None,
            backup: None,
            backup_identity: None,
            temporary: None,
            changed: false,
            mode: 0o600,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn original_bytes(&self) -> Option<&[u8]> {
        self.original.as_ref().map(|(_, bytes)| bytes.as_slice())
    }

    pub fn original_identity(&self) -> Option<&FileIdentity> {
        self.original.as_ref().map(|(id, _)| id)
    }

    pub fn published_identity(&self) -> Option<&FileIdentity> {
        self.published.as_ref()
    }

    pub fn set_desired(&mut self, desired: Option<Vec<u8>>) {
        self.desired = desired;
    }

    pub fn backup(&self) -> Option<&Path> {
        self.backup.as_deref()
    }

    pub fn temporary(&self) -> Option<&Path> {
        self.temporary.as_deref()
    }

    pub fn is_changed(&self) -> bool {
        self.changed
    }

    pub fn is_unchanged_from_original(&self) -> bool {
        self.original.as_ref().map(|(_, bytes)| bytes) == self.desired.as_ref()
    }

    pub fn revalidate(&self, expected: Option<&FileIdentity>) -> Result<(), InstallError> {
        let current_parent =
            fs::symlink_metadata(self.path.parent().ok_or(InstallError::InvalidType)?)
                .map_err(map_io)?;
        let held = self.parent.metadata().map_err(map_io)?;
        if !current_parent.is_dir()
            || current_parent.file_type().is_symlink()
            || (held.dev(), held.ino()) != (current_parent.dev(), current_parent.ino())
        {
            return Err(InstallError::InvalidType);
        }
        match (fs::symlink_metadata(&self.path), expected) {
            (Ok(metadata), Some(expected))
                if metadata.is_file()
                    && !metadata.file_type().is_symlink()
                    && file_identity(&metadata) == *expected =>
            {
                Ok(())
            }
            (Err(error), None) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            _ => Err(InstallError::InvalidType),
        }
    }

    pub fn publish(&mut self) -> Result<(), InstallError> {
        self.revalidate(self.original.as_ref().map(|(id, _)| id))?;
        if self.original.as_ref().map(|(_, bytes)| bytes) == self.desired.as_ref() {
            return Ok(());
        }
        if let Some((_, bytes)) = &self.original {
            let backup = self
                .path
                .with_file_name(format!(".evertrace-backup-{}", install_nonce()));
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&backup)
                .map_err(map_io)?;
            self.backup = Some(backup);
            file.write_all(bytes).map_err(map_io)?;
            file.sync_all().map_err(map_io)?;
            self.backup_identity = Some(file_identity(&file.metadata().map_err(map_io)?));
            self.parent.sync_all().map_err(map_io)?;
        }
        self.revalidate(self.original.as_ref().map(|(id, _)| id))?;
        if let Some(bytes) = self.desired.clone() {
            let temporary = self
                .path
                .with_file_name(format!(".evertrace-install-{}", install_nonce()));
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temporary)
                .map_err(map_io)?;
            self.temporary = Some(temporary.clone());
            let result = (|| {
                file.write_all(&bytes).map_err(map_io)?;
                file.set_permissions(fs::Permissions::from_mode(self.mode))
                    .map_err(map_io)?;
                file.sync_all().map_err(map_io)?;
                self.revalidate(self.original.as_ref().map(|(id, _)| id))?;
                fs::rename(&temporary, &self.path).map_err(map_io)?;
                self.changed = true;
                self.temporary = None;
                self.published = Some(file_identity(&file.metadata().map_err(map_io)?));
                self.parent.sync_all().map_err(map_io)
            })();
            if self.temporary.is_some()
                && file
                    .metadata()
                    .ok()
                    .zip(fs::symlink_metadata(&temporary).ok())
                    .is_some_and(|(held, actual)| {
                        actual.is_file()
                            && !actual.file_type().is_symlink()
                            && file_identity(&held) == file_identity(&actual)
                    })
                && fs::remove_file(&temporary).is_ok()
            {
                self.temporary = None;
            }
            result
        } else {
            fs::remove_file(&self.path).map_err(map_io)?;
            self.changed = true;
            self.parent.sync_all().map_err(map_io)
        }
    }

    pub fn rollback(&self) -> Result<(), InstallError> {
        if self.original.as_ref().map(|(_, bytes)| bytes) == self.desired.as_ref() || !self.changed
        {
            return self.revalidate(self.original.as_ref().map(|(id, _)| id));
        }
        self.revalidate(self.published.as_ref())?;
        if let Some((_, original)) = &self.original {
            let backup = self.backup.as_ref().ok_or(InstallError::Io)?;
            if Some(private_file_identity(backup, 0o600)?) != self.backup_identity {
                return Err(InstallError::InvalidType);
            }
            if fs::read(backup).map_err(map_io)? != *original {
                return Err(InstallError::InvalidType);
            }
            fs::set_permissions(backup, fs::Permissions::from_mode(self.mode)).map_err(map_io)?;
            fs::rename(backup, &self.path).map_err(map_io)?;
        } else if self.published.is_some() {
            fs::remove_file(&self.path).map_err(map_io)?;
        }
        self.parent.sync_all().map_err(map_io)
    }
}

pub fn shell_path(path: &Path) -> Result<String, InstallError> {
    let text = path.to_str().ok_or(InstallError::InvalidType)?;
    if !path.is_absolute() || text.chars().any(char::is_control) {
        return Err(InstallError::InvalidType);
    }
    Ok(format!("'{}'", text.replace('\'', "'\\''")))
}

pub fn format_hook_command(hook: &Path, data_root: &Path) -> Result<String, InstallError> {
    Ok(format!(
        "{} --runtime-snapshot {}",
        shell_path(hook)?,
        shell_path(&data_root.join(SNAPSHOT_RELATIVE))?
    ))
}

pub fn parse_hook_command(command: &str, data_root: &Path) -> Result<PathBuf, InstallError> {
    let raw_suffix = format!(
        " --runtime-snapshot {}",
        shell_path(&data_root.join(SNAPSHOT_RELATIVE))?
    );
    let quoted = match command.strip_suffix(&raw_suffix) {
        Some(prefix) => prefix,
        None => {
            let norm_root = data_root
                .to_str()
                .and_then(crate::binding::normalize_lexical_absolute)
                .ok_or(InstallError::InvalidType)?;
            let norm_suffix = format!(
                " --runtime-snapshot {}",
                shell_path(&norm_root.join(SNAPSHOT_RELATIVE))?
            );
            command
                .strip_suffix(&norm_suffix)
                .ok_or(InstallError::InvalidType)?
        }
    };
    let inner = quoted
        .strip_prefix('\'')
        .and_then(|value| value.strip_suffix('\''))
        .ok_or(InstallError::InvalidType)?;
    let raw = inner.replace("'\\''", "'");
    let path = crate::binding::normalize_lexical_absolute(&raw).ok_or(InstallError::InvalidType)?;
    if shell_path(Path::new(&raw))? != quoted {
        return Err(InstallError::InvalidType);
    }
    Ok(path)
}

pub fn resolve_home_dir_from_env(
    home: &Path,
    env_override: Option<&std::ffi::OsStr>,
    default_rel: &Path,
) -> Result<PathBuf, InstallError> {
    let home_norm: PathBuf = home.components().collect();
    let home_str = home_norm.to_str().ok_or(InstallError::InvalidType)?;
    if !crate::binding::valid_lexical_absolute_path(home_str) {
        return Err(InstallError::InvalidType);
    }
    let resolved = match env_override {
        Some(raw) if !raw.is_empty() => {
            let text = raw.to_str().ok_or(InstallError::InvalidType)?;
            if text.chars().any(char::is_control) {
                return Err(InstallError::InvalidType);
            }
            if text == "~" {
                home_norm
            } else if let Some(rest) = text.strip_prefix("~/") {
                let rest = rest.trim_start_matches('/');
                if rest.is_empty() {
                    home_norm
                } else {
                    home_norm.join(rest)
                }
            } else {
                PathBuf::from(text)
            }
        }
        _ => home_norm.join(default_rel),
    };
    let normalized: PathBuf = resolved.components().collect();
    let normalized_str = normalized.to_str().ok_or(InstallError::InvalidType)?;
    if !crate::binding::valid_lexical_absolute_path(normalized_str) {
        return Err(InstallError::InvalidType);
    }
    Ok(normalized)
}

pub fn dir_exists_no_symlink(dir: &Path) -> Result<bool, InstallError> {
    let mut dir_exists = false;
    for ancestor in dir.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
                if ancestor == dir {
                    dir_exists = true;
                }
            }
            Ok(_) => return Err(InstallError::InvalidType),
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(map_io(error)),
        }
    }
    Ok(dir_exists)
}

pub fn validate_optional_user_dir(dir: &Path) -> Result<(), InstallError> {
    let dir_str = dir.to_str().ok_or(InstallError::InvalidType)?;
    if crate::binding::normalize_lexical_absolute(dir_str).is_none() {
        return Err(InstallError::InvalidType);
    }
    let uid = current_uid()?;
    for ancestor in dir.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                if !meta.is_dir() || meta.file_type().is_symlink() {
                    return Err(InstallError::InvalidType);
                }
                if ancestor == dir && (meta.uid() != uid || meta.mode() & 0o022 != 0) {
                    return Err(InstallError::InvalidPermissions);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(map_io(error)),
        }
    }
    Ok(())
}

pub fn validate_host_executable(path: &Path) -> Result<PathBuf, InstallError> {
    let path_str = path.to_str().ok_or(InstallError::InvalidType)?;
    if crate::binding::normalize_lexical_absolute(path_str).is_none() {
        return Err(InstallError::InvalidType);
    }
    let parent = path.parent().ok_or(InstallError::InvalidType)?;
    for ancestor in parent.ancestors() {
        let meta = fs::symlink_metadata(ancestor).map_err(map_io)?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return Err(InstallError::InvalidType);
        }
    }
    let uid = current_uid()?;
    let parent_meta = fs::symlink_metadata(parent).map_err(map_io)?;
    if ![0, uid].contains(&parent_meta.uid()) || parent_meta.mode() & 0o022 != 0 {
        return Err(InstallError::InvalidPermissions);
    }
    let meta = fs::symlink_metadata(path).map_err(map_io)?;
    if meta.file_type().is_symlink() {
        if ![0, uid].contains(&meta.uid()) {
            return Err(InstallError::InvalidPermissions);
        }
        let canonical = fs::canonicalize(path).map_err(map_io)?;
        package_metadata(&canonical)?;
        Ok(canonical)
    } else {
        package_metadata(path)?;
        Ok(path.to_path_buf())
    }
}

pub fn stage_unit_and_config_edits(
    paths: &ManagedInstallPaths,
    config_bytes: &[u8],
    uninstall: bool,
    manage_service: bool,
    edits: &mut Vec<InstallFile>,
) -> Result<(Option<usize>, bool), InstallError> {
    let mut unit_edit_index = None;
    let mut unit_exists = false;
    if manage_service {
        let unit_parent = paths.unit.parent().ok_or(InstallError::InvalidType)?;
        if !uninstall || dir_exists_no_symlink(unit_parent)? {
            let mut unit = InstallFile::read(&paths.unit)?;
            let expected_unit = unit_bytes(&paths.daemon, &paths.config)?;
            if unit
                .original_bytes()
                .is_some_and(|original| original != expected_unit.as_slice())
            {
                return Err(InstallError::InvalidType);
            }
            unit_exists = unit.original_bytes().is_some();
            unit.set_desired((!uninstall).then_some(expected_unit));
            unit_edit_index = Some(edits.len());
            edits.push(unit);
        }
    }
    if !uninstall {
        let mut config = InstallFile::read(&paths.config)?;
        if let Some(bytes) = config.original_bytes()
            && bytes != config_bytes
        {
            return Err(InstallError::InvalidType);
        }
        config.set_desired(
            config
                .original_bytes()
                .map(ToOwned::to_owned)
                .or_else(|| Some(config_bytes.to_vec())),
        );
        edits.push(config);
    }
    Ok((unit_edit_index, unit_exists))
}

pub fn format_mcp_locator_args(
    config: &Path,
    host: Option<(&Path, &Path)>,
) -> Result<Vec<String>, InstallError> {
    let config_str = config.to_str().ok_or(InstallError::InvalidType)?;
    if !crate::binding::valid_lexical_absolute_path(config_str) {
        return Err(InstallError::InvalidType);
    }
    let mut args = vec!["--config".into(), config_str.into(), "--mcp".into()];
    if let Some((executable, host_config)) = host {
        let exe_str = executable.to_str().ok_or(InstallError::InvalidType)?;
        let host_cfg_str = host_config.to_str().ok_or(InstallError::InvalidType)?;
        if !crate::binding::valid_lexical_absolute_path(exe_str)
            || !crate::binding::valid_lexical_absolute_path(host_cfg_str)
        {
            return Err(InstallError::InvalidType);
        }
        args.extend([
            "--host-executable".into(),
            exe_str.into(),
            "--host-config".into(),
            host_cfg_str.into(),
        ]);
    }
    Ok(args)
}

pub fn parse_mcp_locator_args(
    args: &[&str],
    expected_config: Option<&Path>,
    expected_host_config: Option<&Path>,
) -> Result<(PathBuf, Option<(PathBuf, PathBuf)>), InstallError> {
    use crate::binding::valid_lexical_absolute_path;
    match args {
        ["--config", cfg, "--mcp"] if valid_lexical_absolute_path(cfg) => {
            let cfg_path = PathBuf::from(cfg);
            if expected_config.is_some_and(|expected| expected != cfg_path.as_path()) {
                return Err(InstallError::InvalidType);
            }
            Ok((cfg_path, None))
        }
        [
            "--config",
            cfg,
            "--mcp",
            "--host-executable",
            exe,
            "--host-config",
            host_cfg,
        ] if valid_lexical_absolute_path(cfg)
            && valid_lexical_absolute_path(exe)
            && valid_lexical_absolute_path(host_cfg) =>
        {
            let cfg_path = PathBuf::from(cfg);
            let host_cfg_path = PathBuf::from(host_cfg);
            if expected_config.is_some_and(|expected| expected != cfg_path.as_path())
                || expected_host_config.is_some_and(|expected| expected != host_cfg_path.as_path())
            {
                return Err(InstallError::InvalidType);
            }
            Ok((cfg_path, Some((PathBuf::from(exe), host_cfg_path))))
        }
        _ => Err(InstallError::InvalidType),
    }
}

fn wiring_with_host(
    data_root: &Path,
    hook: &Path,
    cli: &Path,
    config: &Path,
    host: Option<(&Path, &Path)>,
) -> Result<Vec<u8>, InstallError> {
    let command = format_hook_command(hook, data_root)?;
    let mut mcp: toml::Value = toml::from_str(include_str!(
        "../../../packaging/codex/mcp.v1.template.toml"
    ))
    .map_err(|_| InstallError::InvalidType)?;
    mcp["mcp_servers"]["evertrace"]["command"] =
        toml::Value::String(cli.to_str().ok_or(InstallError::InvalidType)?.into());
    mcp["mcp_servers"]["evertrace"]["args"] = toml::Value::Array(
        format_mcp_locator_args(config, host)?
            .into_iter()
            .map(toml::Value::String)
            .collect(),
    );
    let mut hooks: serde_json::Value = serde_json::from_str(include_str!(
        "../../../packaging/codex/hooks.v1.template.json"
    ))
    .map_err(|_| InstallError::InvalidType)?;
    for event in [
        "SessionStart",
        "PreToolUse",
        "PostToolUse",
        "UserPromptSubmit",
        "Stop",
    ] {
        hooks["hooks"][event][0]["hooks"][0]["command"] = command.clone().into();
    }
    mcp.as_table_mut().ok_or(InstallError::InvalidType)?.insert(
        "hooks".into(),
        toml::Value::try_from(&hooks["hooks"]).map_err(|_| InstallError::InvalidType)?,
    );
    Ok(format!(
        "{OWNED_BEGIN}{}{OWNED_END}",
        toml::to_string(&mcp).map_err(|_| InstallError::InvalidType)?
    )
    .into_bytes())
}

fn wiring_markers(
    text: &str,
) -> Result<(std::ops::Range<usize>, std::ops::Range<usize>), InstallError> {
    let start = text.find(OWNED_BEGIN).ok_or(InstallError::InvalidType)?;
    let end = text[start..]
        .find(OWNED_END)
        .map(|end| start + end + OWNED_END.len())
        .ok_or(InstallError::InvalidType)?;
    if text[..start].contains(OWNED_END)
        || text[start + OWNED_BEGIN.len()..end].contains(OWNED_BEGIN)
        || text[end..].contains(OWNED_BEGIN)
        || text[end..].contains(OWNED_END)
    {
        return Err(InstallError::InvalidType);
    }
    Ok((start..start + OWNED_BEGIN.len(), end - OWNED_END.len()..end))
}

type LocatedFields = BTreeMap<toml::Spanned<String>, toml::Spanned<toml::Value>>;

#[derive(Deserialize)]
struct WiringLocations {
    hooks: HookLocations,
    mcp_servers: BTreeMap<String, toml::Spanned<LocatedFields>>,
}

#[derive(Default, Deserialize)]
struct HookLocations {
    #[serde(default, rename = "SessionStart")]
    start: Vec<toml::Spanned<LocatedHook>>,
    #[serde(default, rename = "PreToolUse")]
    pre: Vec<toml::Spanned<LocatedHook>>,
    #[serde(default, rename = "PostToolUse")]
    post: Vec<toml::Spanned<LocatedHook>>,
    #[serde(default, rename = "UserPromptSubmit")]
    submit: Vec<toml::Spanned<LocatedHook>>,
    #[serde(default, rename = "Stop")]
    stop: Vec<toml::Spanned<LocatedHook>>,
}

#[derive(Deserialize)]
struct LocatedHook {
    matcher: Option<toml::Spanned<String>>,
    hooks: Vec<toml::Spanned<LocatedFields>>,
}

struct WiringDeclarations {
    canonical: Vec<u8>,
    unowned: toml::Value,
    values: BTreeMap<String, (std::ops::Range<usize>, toml::Value)>,
    removals: Vec<std::ops::Range<usize>>,
}

fn validate_mcp_approval_state(value: &toml::Value) -> Result<(), InstallError> {
    let tools = value.as_table().ok_or(InstallError::InvalidType)?;
    let tool = tools
        .get("evertrace")
        .and_then(toml::Value::as_table)
        .ok_or(InstallError::InvalidType)?;
    if tools.len() != 1
        || tool.len() != 1
        || tool
            .get("approval_mode")
            .and_then(toml::Value::as_str)
            .is_none()
    {
        return Err(InstallError::InvalidType);
    }
    Ok(())
}

fn trim_empty_wiring_tables(value: &mut toml::Value) {
    if let Some(servers) = value
        .get_mut("mcp_servers")
        .and_then(toml::Value::as_table_mut)
        && servers
            .get("evertrace")
            .and_then(toml::Value::as_table)
            .is_some_and(|v| v.is_empty())
    {
        servers.remove("evertrace");
    }
    for key in ["hooks", "mcp_servers"] {
        if value
            .get(key)
            .and_then(toml::Value::as_table)
            .is_some_and(|v| v.is_empty())
        {
            value.as_table_mut().expect("TOML document").remove(key);
        }
    }
}

fn wiring_declarations(bytes: &[u8]) -> Result<WiringDeclarations, InstallError> {
    let text = std::str::from_utf8(bytes).map_err(|_| InstallError::InvalidType)?;
    let (begin, end) = wiring_markers(text)?;
    let within = |span: &std::ops::Range<usize>| span.start >= begin.end && span.end <= end.start;
    let locations: WiringLocations = toml::from_str(text).map_err(|_| InstallError::InvalidType)?;
    let mut unowned: toml::Value = toml::from_str(text).map_err(|_| InstallError::InvalidType)?;
    let mut projected = toml::Table::new();
    let mut hooks = toml::Table::new();
    let mut values = BTreeMap::new();
    let mut removals = vec![begin.clone(), end.clone()];
    for (event, entries) in [
        ("SessionStart", locations.hooks.start),
        ("PreToolUse", locations.hooks.pre),
        ("PostToolUse", locations.hooks.post),
        ("UserPromptSubmit", locations.hooks.submit),
        ("Stop", locations.hooks.stop),
    ] {
        let selected: Vec<_> = entries
            .iter()
            .enumerate()
            .filter(|(_, item)| within(&item.span()))
            .collect();
        let [(index, entry)] = selected.as_slice() else {
            return Err(InstallError::InvalidType);
        };
        let actual = unowned["hooks"][event]
            .as_array_mut()
            .ok_or(InstallError::InvalidType)?
            .remove(*index);
        if unowned["hooks"][event]
            .as_array()
            .is_some_and(|v| v.is_empty())
        {
            unowned["hooks"]
                .as_table_mut()
                .ok_or(InstallError::InvalidType)?
                .remove(event);
        }
        hooks.insert(event.into(), toml::Value::Array(vec![actual]));
        removals.push(entry.span());
        if let Some(matcher) = &entry.get_ref().matcher {
            let span = matcher.span();
            let start = text[..span.start].rfind('\n').map_or(0, |i| i + 1);
            if text[start..span.start].trim() != "matcher =" {
                return Err(InstallError::InvalidType);
            }
            removals.push(start..span.end);
            values.insert(
                format!("{event}.matcher"),
                (span, toml::Value::String(matcher.get_ref().clone())),
            );
        }
        let [command] = entry.get_ref().hooks.as_slice() else {
            return Err(InstallError::InvalidType);
        };
        removals.push(command.span());
        for (key, value) in command.get_ref() {
            removals.push(key.span().start..value.span().end);
            values.insert(
                format!("{event}.{}", key.get_ref()),
                (value.span(), value.get_ref().clone()),
            );
        }
    }
    projected.insert("hooks".into(), toml::Value::Table(hooks));
    let server = locations
        .mcp_servers
        .get("evertrace")
        .ok_or(InstallError::InvalidType)?;
    if !within(&server.span()) {
        return Err(InstallError::InvalidType);
    }
    removals.push(server.span());
    let mut mcp = toml::Table::new();
    for (key, value) in server.get_ref() {
        if key.get_ref() == "tools" {
            validate_mcp_approval_state(value.get_ref())?;
            continue;
        }
        if !["command", "args", "enabled_tools"].contains(&key.get_ref().as_str()) {
            return Err(InstallError::InvalidType);
        }
        mcp.insert(key.get_ref().clone(), value.get_ref().clone());
        removals.push(key.span().start..value.span().end);
        values.insert(
            format!("mcp.{}", key.get_ref()),
            (value.span(), value.get_ref().clone()),
        );
        unowned["mcp_servers"]["evertrace"]
            .as_table_mut()
            .ok_or(InstallError::InvalidType)?
            .remove(key.get_ref());
    }
    projected.insert(
        "mcp_servers".into(),
        toml::Value::Table(toml::Table::from_iter([(
            "evertrace".into(),
            toml::Value::Table(mcp),
        )])),
    );
    if removals.iter().skip(2).any(|span| !within(span)) {
        return Err(InstallError::InvalidType);
    }
    trim_empty_wiring_tables(&mut unowned);
    let canonical = format!(
        "{OWNED_BEGIN}{}{OWNED_END}",
        toml::to_string(&projected).map_err(|_| InstallError::InvalidType)?
    )
    .into_bytes();
    Ok(WiringDeclarations {
        canonical,
        unowned,
        values,
        removals,
    })
}

fn owned_wiring(bytes: &[u8]) -> Result<Vec<u8>, InstallError> {
    Ok(wiring_declarations(bytes)?.canonical)
}

fn replace_wiring(
    original: &[u8],
    expected: &[u8],
    replacement: Option<&[u8]>,
) -> Result<Vec<u8>, InstallError> {
    let text = std::str::from_utf8(original).map_err(|_| InstallError::InvalidType)?;
    let mut parsed: toml::Value = toml::from_str(text).map_err(|_| InstallError::InvalidType)?;
    let expected = wiring_declarations(expected)?;
    let mut edits = Vec::new();
    let unowned;
    if text.contains(OWNED_BEGIN) {
        let actual = wiring_declarations(original)?;
        if actual.canonical != expected.canonical {
            return Err(InstallError::InvalidType);
        }
        unowned = actual.unowned;
        if let Some(replacement) = replacement {
            let target = wiring_declarations(replacement)?;
            for (key, (range, value)) in &actual.values {
                let (_, desired) = target.values.get(key).ok_or(InstallError::InvalidType)?;
                if value != desired {
                    edits.push((range.clone(), desired.to_string()));
                }
            }
        } else {
            edits.extend(
                actual
                    .removals
                    .into_iter()
                    .map(|range| (range, String::new())),
            );
        }
    } else {
        if text.contains(OWNED_END) {
            return Err(InstallError::InvalidType);
        }
        if let Some(server) = parsed.get("mcp_servers").and_then(|v| v.get("evertrace")) {
            let table = server.as_table().ok_or(InstallError::InvalidType)?;
            if table.len() != 1 {
                return Err(InstallError::InvalidType);
            }
            validate_mcp_approval_state(table.get("tools").ok_or(InstallError::InvalidType)?)?;
        }
        trim_empty_wiring_tables(&mut parsed);
        unowned = parsed;
        if let Some(replacement) = replacement {
            edits.push((
                text.len()..text.len(),
                format!(
                    "\n{}",
                    std::str::from_utf8(replacement).map_err(|_| InstallError::InvalidType)?
                ),
            ));
        }
    }
    edits.sort_by_key(|(span, _)| span.start);
    if edits.windows(2).any(|pair| pair[0].0.end > pair[1].0.start) {
        return Err(InstallError::InvalidType);
    }
    let mut result = text.to_owned();
    for (span, replacement) in edits.into_iter().rev() {
        result.replace_range(span, &replacement);
    }
    if result.len() as u64 > MAX_CONFIG_BYTES {
        return Err(InstallError::ResourceExhausted);
    }
    let remaining = if let Some(replacement) = replacement {
        let after = wiring_declarations(result.as_bytes())?;
        if after.canonical != owned_wiring(replacement)? {
            return Err(InstallError::InvalidType);
        }
        after.unowned
    } else {
        let mut after: toml::Value =
            toml::from_str(&result).map_err(|_| InstallError::InvalidType)?;
        trim_empty_wiring_tables(&mut after);
        after
    };
    if remaining != unowned {
        return Err(InstallError::InvalidType);
    }
    Ok(result.into_bytes())
}

pub fn validate_installed_wiring(
    data_root: &Path,
    config: &Path,
    host_config: &Path,
) -> Result<PathBuf, InstallError> {
    installed_wiring_targets(data_root, config, host_config).map(|targets| targets.cli)
}

/// Returns true when `host_config` is a bounded regular file containing the
/// EverTrace managed wiring marker, without requiring package binaries to exist
/// on disk (so `--uninstall --host all` still removes stale Codex wiring).
pub fn has_removable_managed_wiring(host_config: &Path) -> bool {
    let Ok(file) = InstallFile::read(host_config) else {
        return false;
    };
    let Some((_, bytes)) = file.original.as_ref() else {
        return false;
    };
    std::str::from_utf8(bytes).is_ok_and(|text| text.contains(OWNED_BEGIN))
}

pub fn installed_wiring_targets(
    data_root: &Path,
    config: &Path,
    host_config: &Path,
) -> Result<InstalledWiringTargets, InstallError> {
    let file = InstallFile::read(host_config)?;
    let (_, bytes) = file.original.as_ref().ok_or(InstallError::InvalidType)?;
    let text = std::str::from_utf8(bytes).map_err(|_| InstallError::InvalidType)?;
    if !text.contains(OWNED_BEGIN) {
        return Err(InstallError::InvalidType);
    }
    let parsed: toml::Value = toml::from_str(text).map_err(|_| InstallError::InvalidType)?;
    let cli = parsed
        .get("mcp_servers")
        .and_then(|value| value.get("evertrace"))
        .and_then(|value| value.get("command"))
        .and_then(toml::Value::as_str)
        .map(PathBuf::from)
        .ok_or(InstallError::InvalidType)?;
    let hook_cmd = parsed
        .get("hooks")
        .and_then(|value| value.get("PreToolUse"))
        .and_then(toml::Value::as_array)
        .and_then(|entries| entries.first())
        .and_then(|entry| entry.get("hooks"))
        .and_then(toml::Value::as_array)
        .and_then(|hooks| hooks.first())
        .and_then(|entry| entry.get("command"))
        .and_then(toml::Value::as_str)
        .ok_or(InstallError::InvalidType)?;
    let hook = parse_hook_command(hook_cmd, data_root)?;
    package_metadata(&cli)?;
    package_metadata(&hook)?;
    let locator = wiring_host_locator(bytes)?;
    if locator
        .as_ref()
        .is_some_and(|(_, path)| path != host_config)
    {
        return Err(InstallError::InvalidType);
    }
    let expected = wiring_with_host(
        data_root,
        &hook,
        &cli,
        config,
        locator
            .as_ref()
            .map(|(exe, path)| (exe.as_path(), path.as_path())),
    )?;
    if replace_wiring(bytes, &expected, Some(&expected))? != *bytes {
        return Err(InstallError::InvalidType);
    }
    let wiring_hash = format!("{:x}", Sha256::digest(owned_wiring(bytes)?));
    file.revalidate(file.original.as_ref().map(|(identity, _)| identity))?;
    Ok(InstalledWiringTargets {
        cli,
        hook,
        host_executable: locator.map(|(exe, _)| exe),
        wiring_hash,
    })
}

pub fn inventory_wiring_locators(
    data_root: &Path,
    config: &Path,
    host_config: &Path,
) -> Result<(PathBuf, PathBuf), InstallError> {
    let targets = installed_wiring_targets(data_root, config, host_config)?;
    let host = targets.host_executable.ok_or(InstallError::InvalidType)?;
    package_metadata(&host)?;
    Ok((targets.cli, host))
}

pub fn installed_wiring_hash(
    data_root: &Path,
    config: &Path,
    host_config: &Path,
) -> Result<(PathBuf, String), InstallError> {
    let targets = installed_wiring_targets(data_root, config, host_config)?;
    Ok((targets.cli, targets.wiring_hash))
}

fn wiring_host_locator(bytes: &[u8]) -> Result<Option<(PathBuf, PathBuf)>, InstallError> {
    let source = std::str::from_utf8(bytes).map_err(|_| InstallError::InvalidType)?;
    if !source.contains(OWNED_BEGIN) {
        return Ok(None);
    }
    let value: toml::Value = toml::from_str(source).map_err(|_| InstallError::InvalidType)?;
    let args = value
        .get("mcp_servers")
        .and_then(|value| value.get("evertrace"))
        .and_then(|value| value.get("args"))
        .and_then(toml::Value::as_array)
        .ok_or(InstallError::InvalidType)?;
    let args = args
        .iter()
        .map(toml::Value::as_str)
        .collect::<Option<Vec<_>>>()
        .ok_or(InstallError::InvalidType)?;
    parse_mcp_locator_args(&args, None, None).map(|(_, locator)| locator)
}

pub fn ensure_install_parent(path: &Path) -> Result<(), InstallError> {
    let mut missing = Vec::new();
    for parent in path.ancestors() {
        match fs::symlink_metadata(parent) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => break,
            Ok(_) => return Err(InstallError::InvalidType),
            Err(error) if error.kind() == io::ErrorKind::NotFound => missing.push(parent),
            Err(error) => return Err(map_io(error)),
        }
    }
    for directory in missing.into_iter().rev() {
        DirBuilder::new()
            .mode(0o700)
            .create(directory)
            .map_err(map_io)?;
    }
    Ok(())
}

pub fn package_metadata(path: &Path) -> Result<fs::Metadata, InstallError> {
    for parent in path.parent().ok_or(InstallError::InvalidType)?.ancestors() {
        let metadata = fs::symlink_metadata(parent).map_err(map_io)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(InstallError::InvalidType);
        }
    }
    let uid = current_uid()?;
    let metadata = fs::symlink_metadata(path).map_err(map_io)?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || ![0, uid].contains(&metadata.uid())
        || metadata.mode() & 0o022 != 0
        || metadata.mode() & 0o111 == 0
    {
        return Err(InstallError::InvalidType);
    }
    let parent = fs::metadata(path.parent().ok_or(InstallError::InvalidType)?).map_err(map_io)?;
    if ![0, uid].contains(&parent.uid()) || parent.mode() & 0o022 != 0 {
        return Err(InstallError::InvalidPermissions);
    }
    Ok(metadata)
}

pub fn unit_bytes(daemon: &Path, config: &Path) -> Result<Vec<u8>, InstallError> {
    let quote = |path: &Path| -> Result<String, InstallError> {
        let value = path.to_str().ok_or(InstallError::InvalidType)?;
        if !path.is_absolute() || value.chars().any(char::is_control) {
            return Err(InstallError::InvalidType);
        }
        Ok(format!(
            "\"{}\"",
            value
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('%', "%%")
                .replace('$', "$$")
        ))
    };
    Ok(
        include_str!("../../../packaging/systemd/evertraced.service.in")
            .replace("@DAEMON@", &quote(daemon)?)
            .replace("@CONFIG@", &quote(config)?)
            .into_bytes(),
    )
}

pub(crate) fn bounded_install_command(
    executable: &Path,
    arguments: &[&str],
    host_home: Option<&Path>,
) -> Result<(i32, String), InstallError> {
    bounded_install_command_before(
        executable,
        arguments,
        host_home,
        std::time::Instant::now() + std::time::Duration::from_secs(3),
    )
}

pub(crate) fn bounded_install_command_before(
    executable: &Path,
    arguments: &[&str],
    host_home: Option<&Path>,
    deadline: std::time::Instant,
) -> Result<(i32, String), InstallError> {
    bounded_command_with_env(
        executable,
        arguments,
        host_home.map(|home| ("CODEX_HOME", home)),
        deadline,
    )
}

pub fn bounded_command_with_env(
    executable: &Path,
    arguments: &[&str],
    env: Option<(&str, &Path)>,
    deadline: std::time::Instant,
) -> Result<(i32, String), InstallError> {
    bounded_command_inner(executable, arguments, env, false, 16 * 1024, deadline)
}

pub fn bounded_command_combined(
    executable: &Path,
    arguments: &[&str],
    max_bytes: usize,
    deadline: std::time::Instant,
) -> Result<(i32, String), InstallError> {
    bounded_command_inner(executable, arguments, None, true, max_bytes, deadline)
}

fn bounded_command_inner(
    executable: &Path,
    arguments: &[&str],
    env: Option<(&str, &Path)>,
    merge_stderr: bool,
    max_bytes: usize,
    deadline: std::time::Instant,
) -> Result<(i32, String), InstallError> {
    use std::{
        os::fd::OwnedFd,
        os::unix::net::UnixStream,
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    let (mut reader, writer) = UnixStream::pair().map_err(map_io)?;
    if Instant::now() >= deadline {
        return Err(InstallError::ResourceExhausted);
    }
    reader.set_nonblocking(true).map_err(map_io)?;
    let stderr_stdio = if merge_stderr {
        let stderr_fd: OwnedFd = writer.try_clone().map_err(map_io)?.into();
        Stdio::from(stderr_fd)
    } else {
        Stdio::null()
    };
    let stdout_fd: OwnedFd = writer.into();
    let mut command = Command::new(executable);
    command
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_fd))
        .stderr(stderr_stdio);
    if let Some((key, value)) = env {
        command.env(key, value);
    }
    let mut child = command.spawn().map_err(map_io)?;
    drop(command);
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; 1024];
    loop {
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => {
                    bytes.extend_from_slice(&buffer[..count]);
                    if bytes.len() > max_bytes {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(InstallError::ResourceExhausted);
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(InstallError::Io);
                }
            }
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(InstallError::ResourceExhausted);
        }
        if let Some(status) = child.try_wait().map_err(map_io)? {
            loop {
                match reader.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(count) => {
                        bytes.extend_from_slice(&buffer[..count]);
                        if bytes.len() > max_bytes {
                            return Err(InstallError::ResourceExhausted);
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => return Err(InstallError::Io),
                }
            }
            return Ok((
                status.code().unwrap_or(-1),
                String::from_utf8(bytes).map_err(|_| InstallError::InvalidType)?,
            ));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn user_service(executable: &Path, arguments: &[&str]) -> Result<(i32, String), InstallError> {
    let mut args = vec!["--user"];
    args.extend_from_slice(arguments);
    bounded_install_command(executable, &args, None)
}

pub fn probe_user_service(
    systemctl: &Path,
    unit: &Path,
    unit_exists: bool,
    previous_service: &mut Option<(bool, bool)>,
) -> Result<bool, InstallError> {
    match fs::symlink_metadata(systemctl) {
        Ok(_) => {
            package_metadata(systemctl)?;
            let (success, fragment) = user_service(
                systemctl,
                &[
                    "show",
                    "evertraced.service",
                    "--property=FragmentPath",
                    "--value",
                ],
            )?;
            if success == 0
                && !fragment.trim().is_empty()
                && (!unit_exists
                    || fragment.trim() != unit.to_str().ok_or(InstallError::InvalidType)?)
            {
                return Err(InstallError::InvalidType);
            }
            if success == 0 && unit_exists {
                let enabled = user_service(systemctl, &["is-enabled", "evertraced.service"])?;
                let active = user_service(systemctl, &["is-active", "evertraced.service"])?;
                if !matches!(enabled.1.trim(), "enabled" | "disabled")
                    || !matches!(active.1.trim(), "active" | "inactive" | "failed")
                {
                    return Err(InstallError::InvalidType);
                }
                *previous_service =
                    Some((enabled.1.trim() == "enabled", active.1.trim() == "active"));
            }
            Ok(success == 0)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(map_io(error)),
    }
}

pub fn require_service(executable: &Path, arguments: &[&str]) -> Result<(), InstallError> {
    match user_service(executable, arguments)?.0 {
        0 => Ok(()),
        code => Err(InstallError::ServiceExit(code)),
    }
}

pub fn managed_install(
    paths: &ManagedInstallPaths,
    config_bytes: &[u8],
    uninstall: bool,
    ensure_runtime: impl FnOnce() -> Result<(), InstallError>,
) -> Result<ManagedInstallResult, ManagedInstallError> {
    managed_install_inner(paths, config_bytes, uninstall, true, ensure_runtime)
}

pub fn managed_uninstall_with_service(
    paths: &ManagedInstallPaths,
    config_bytes: &[u8],
    manage_service: bool,
) -> Result<ManagedInstallResult, ManagedInstallError> {
    managed_install_inner(paths, config_bytes, true, manage_service, || Ok(()))
}

pub struct ManagedTransactionSpec<'a> {
    pub paths: &'a ManagedInstallPaths,
    pub uninstall: bool,
    pub manage_service: bool,
    pub host_hooks_enabled: Option<bool>,
    pub unit_edit_index: Option<usize>,
    pub unit_exists: bool,
}

pub fn execute_managed_transaction(
    spec: ManagedTransactionSpec<'_>,
    edits: &mut [InstallFile],
    ensure_runtime: impl FnOnce() -> Result<(), InstallError>,
    post_publish: impl FnOnce(),
) -> Result<ManagedInstallResult, ManagedInstallError> {
    let paths = spec.paths;
    let uninstall = spec.uninstall;
    let manage_service = spec.manage_service;
    let mut service_started = false;
    let mut service_attempted = false;
    let mut previous_service = None;
    let mut stage = "service probe";
    let result = (|| {
        let service_available = if manage_service {
            probe_user_service(
                &paths.systemctl,
                &paths.unit,
                spec.unit_exists,
                &mut previous_service,
            )?
        } else {
            false
        };
        if !uninstall {
            stage = "package assets";
            for asset in [&paths.cli, &paths.mcp, &paths.daemon, &paths.hook] {
                package_metadata(asset)?;
            }
            ensure_install_parent(&paths.data_root)?;
            stage = "runtime preparation";
            ensure_runtime()?;
        }
        if manage_service && service_available && uninstall && spec.unit_exists {
            stage = "service removal";
            for edit in edits.iter() {
                edit.revalidate(edit.original_identity())?;
            }
            service_attempted = true;
            require_service(
                &paths.systemctl,
                &["disable", "--now", "evertraced.service"],
            )?;
        }
        stage = "configuration publication";
        for edit in edits.iter_mut() {
            edit.publish()?;
        }
        stage = "service publication";
        if manage_service
            && service_available
            && (uninstall && spec.unit_exists || !uninstall && !spec.unit_exists)
        {
            for edit in edits.iter() {
                let expected = if edit.is_unchanged_from_original() {
                    edit.original_identity()
                } else {
                    edit.published_identity()
                };
                edit.revalidate(expected)?;
            }
            service_attempted = true;
            require_service(&paths.systemctl, &["daemon-reload"])?;
            if !uninstall {
                service_started = true;
                require_service(&paths.systemctl, &["enable", "--now", "evertraced.service"])?;
            }
        }
        post_publish();
        Ok(ManagedInstallResult {
            service_available,
            backups: edits
                .iter()
                .filter_map(|edit| edit.backup().map(Path::to_path_buf))
                .collect(),
            manual_command: format!(
                "{} --config {}",
                shell_path(&paths.daemon)?,
                shell_path(&paths.config)?
            ),
            host_hooks_enabled: spec.host_hooks_enabled,
        })
    })();
    result.map_err(|cause| {
        let mut preserved = Vec::new();
        let unit_owned = spec
            .unit_edit_index
            .and_then(|idx| edits.get(idx))
            .is_some_and(|edit| {
                edit.revalidate(if edit.is_changed() {
                    edit.published_identity()
                } else {
                    edit.original_identity()
                })
                .is_ok()
            });
        let mut rollback_complete = !service_started
            || unit_owned
                && require_service(
                    &paths.systemctl,
                    &["disable", "--now", "evertraced.service"],
                )
                .is_ok();
        if !rollback_complete {
            preserved.push(paths.unit.clone());
        }
        for edit in edits.iter().rev() {
            if edit.rollback().is_err() {
                rollback_complete = false;
                preserved.push(edit.path().to_path_buf());
            }
            preserved.extend(edit.temporary().map(Path::to_path_buf));
            if let Some(backup) = edit.backup()
                && backup.exists()
            {
                preserved.push(backup.to_path_buf());
            }
        }
        if service_attempted && unit_owned && rollback_complete {
            if require_service(&paths.systemctl, &["daemon-reload"]).is_err() {
                preserved.push(paths.unit.clone());
            }
            if let Some((enabled, active)) = previous_service {
                for action in [
                    if enabled { "enable" } else { "disable" },
                    if active { "start" } else { "stop" },
                ] {
                    if require_service(&paths.systemctl, &[action, "evertraced.service"]).is_err() {
                        preserved.push(paths.unit.clone());
                    }
                }
            }
        } else if service_attempted {
            preserved.push(paths.unit.clone());
        }
        ManagedInstallError {
            stage,
            cause,
            preserved,
        }
    })
}

fn managed_install_inner(
    paths: &ManagedInstallPaths,
    config_bytes: &[u8],
    uninstall: bool,
    manage_service: bool,
    ensure_runtime: impl FnOnce() -> Result<(), InstallError>,
) -> Result<ManagedInstallResult, ManagedInstallError> {
    let mut edits: Vec<InstallFile> = Vec::new();
    let mut unit_edit_index: Option<usize> = None;
    let mut stage = "host probe";
    let prepared = (|| {
        if manage_service
            && paths.unit.file_name().and_then(|name| name.to_str()) != Some("evertraced.service")
        {
            return Err(InstallError::InvalidType);
        }
        let host_hooks_enabled = if uninstall {
            None
        } else {
            package_metadata(&paths.host_executable)?;
            Some(
                crate::probe_install_host(
                    &paths.host_executable,
                    paths
                        .host_config
                        .parent()
                        .ok_or(InstallError::InvalidType)?,
                )?
                .hooks_enabled,
            )
        };
        if manage_service {
            for path in [&paths.host_config, &paths.unit, &paths.config] {
                ensure_install_parent(path.parent().ok_or(InstallError::InvalidType)?)?;
            }
        } else {
            ensure_install_parent(
                paths
                    .host_config
                    .parent()
                    .ok_or(InstallError::InvalidType)?,
            )?;
        }
        stage = "host wiring";
        let mut host = InstallFile::read(&paths.host_config)?;
        let original_host = host
            .original
            .as_ref()
            .map_or(&[][..], |(_, bytes)| bytes.as_slice());
        let previous_locator = wiring_host_locator(original_host)?;
        let original_host_text =
            std::str::from_utf8(original_host).map_err(|_| InstallError::InvalidType)?;
        let expected_mcp = if original_host_text.contains(OWNED_BEGIN) {
            let original: toml::Value =
                toml::from_str(original_host_text).map_err(|_| InstallError::InvalidType)?;
            let command = original
                .get("mcp_servers")
                .and_then(|value| value.get("evertrace"))
                .and_then(|value| value.get("command"))
                .and_then(toml::Value::as_str)
                .ok_or(InstallError::InvalidType)?;
            let command = Path::new(command);
            if command == paths.cli.as_path() {
                &paths.cli
            } else if command == paths.mcp.as_path() {
                &paths.mcp
            } else {
                return Err(InstallError::InvalidType);
            }
        } else {
            &paths.mcp
        };
        let expected = wiring_with_host(
            &paths.data_root,
            &paths.hook,
            expected_mcp,
            &paths.config,
            previous_locator
                .as_ref()
                .map(|(exe, path)| (exe.as_path(), path.as_path())),
        )?;
        let replacement = (!uninstall)
            .then(|| {
                wiring_with_host(
                    &paths.data_root,
                    &paths.hook,
                    &paths.mcp,
                    &paths.config,
                    Some((&paths.host_executable, &paths.host_config)),
                )
            })
            .transpose()?;
        let merged = replace_wiring(original_host, &expected, replacement.as_deref())?;
        host.desired = if host.original.is_none() && uninstall {
            None
        } else {
            Some(merged)
        };
        stage = "unit ownership";
        let mut unit_exists = false;
        if manage_service {
            let mut config = InstallFile::read(&paths.config)?;
            if let Some((_, bytes)) = &config.original
                && bytes != config_bytes
            {
                return Err(InstallError::InvalidType);
            }
            config.desired = config
                .original
                .as_ref()
                .map(|(_, bytes)| bytes.clone())
                .or_else(|| (!uninstall).then(|| config_bytes.to_vec()));
            edits.push(config);
        }
        edits.push(host);
        if manage_service {
            let mut unit = InstallFile::read(&paths.unit)?;
            let expected_unit = unit_bytes(&paths.daemon, &paths.config)?;
            if unit
                .original
                .as_ref()
                .is_some_and(|(_, original)| *original != expected_unit)
            {
                return Err(InstallError::InvalidType);
            }
            unit_exists = unit.original.is_some();
            unit.desired = (!uninstall).then_some(expected_unit);
            unit_edit_index = Some(edits.len());
            edits.push(unit);
        }
        Ok((host_hooks_enabled, unit_exists))
    })();
    let (host_hooks_enabled, unit_exists) = prepared.map_err(|cause| ManagedInstallError {
        stage,
        cause,
        preserved: Vec::new(),
    })?;
    execute_managed_transaction(
        ManagedTransactionSpec {
            paths,
            uninstall,
            manage_service,
            host_hooks_enabled,
            unit_edit_index,
            unit_exists,
        },
        &mut edits,
        ensure_runtime,
        || {},
    )
}

pub fn current_uid() -> Result<u32, InstallError> {
    fs::metadata("/proc/self")
        .map(|value| value.uid())
        .map_err(map_io)
}

fn map_io(_: io::Error) -> InstallError {
    InstallError::Io
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_exec(path: &Path, script: &[u8]) {
        fs::write(path, script).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn direct_managed_wiring_installs_validates_preserves_unowned_toml_and_uninstalls() {
        let root = std::env::temp_dir().join(format!("evertrace-install-{}", install_nonce()));
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        let data_root = root.join("data");
        let bin = root.join("bin");
        let host_dir = root.join("codex");
        DirBuilder::new().mode(0o700).create(&bin).unwrap();
        DirBuilder::new().mode(0o700).create(&host_dir).unwrap();
        let host_exe = bin.join("codex");
        write_exec(
            &host_exe,
            b"#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'codex-cli 0.154.0'; else echo 'codex_hooks true'; fi\n",
        );
        for name in ["evertrace", "evertrace-mcp", "evertrace-hook", "evertraced"] {
            write_exec(&bin.join(name), b"#!/bin/sh\nexit 0\n");
        }
        let host_config = host_dir.join("config.toml");
        fs::write(&host_config, b"model = \"gpt-5\"\n").unwrap();
        fs::set_permissions(&host_config, fs::Permissions::from_mode(0o600)).unwrap();

        let paths = ManagedInstallPaths {
            data_root: data_root.clone(),
            host_config: host_config.clone(),
            unit: root.join("systemd/evertraced.service"),
            config: root.join("evertrace/config.toml"),
            cli: bin.join("evertrace"),
            mcp: bin.join("evertrace-mcp"),
            hook: bin.join("evertrace-hook"),
            daemon: bin.join("evertraced"),
            systemctl: root.join("no-systemctl"),
            host_executable: host_exe.clone(),
        };
        let installed = managed_install(&paths, b"config_version = 1\n", false, || Ok(())).unwrap();
        assert!(!installed.service_available);
        assert_eq!(installed.host_hooks_enabled, Some(true));
        let rendered = fs::read_to_string(&host_config).unwrap();
        assert!(rendered.contains("model = \"gpt-5\""));
        assert!(rendered.contains("--runtime-snapshot"));
        assert!(rendered.contains("^mcp__evertrace__evertrace$"));
        assert!(rendered.contains("[[hooks.Stop]]"));
        assert!(!rendered.contains("--launcher-root"));

        let targets = installed_wiring_targets(&data_root, &paths.config, &host_config).unwrap();
        assert_eq!(targets.cli, paths.mcp);
        assert_eq!(targets.hook, paths.hook);
        assert_eq!(targets.host_executable.as_deref(), Some(host_exe.as_path()));

        managed_install(&paths, b"config_version = 1\n", true, || Ok(())).unwrap();
        let after = fs::read_to_string(&host_config).unwrap();
        assert!(after.contains("model = \"gpt-5\""));
        assert!(!after.contains(OWNED_BEGIN));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn hook_command_roundtrip_accepts_redundant_separators_and_home_dir_normalizes_dot_segments() {
        let hook_with_double_slash = Path::new("/opt/evertrace//evertrace-hook");
        let data_root = Path::new("/var/lib/evertrace");
        let cmd = format_hook_command(hook_with_double_slash, data_root).unwrap();
        assert_eq!(
            parse_hook_command(&cmd, data_root).unwrap(),
            PathBuf::from("/opt/evertrace/evertrace-hook")
        );

        let home = Path::new("/home/tester");
        assert_eq!(
            resolve_home_dir_from_env(
                home,
                Some(std::ffi::OsStr::new("/home/tester/./pi-agent")),
                Path::new(".pi/agent"),
            )
            .unwrap(),
            PathBuf::from("/home/tester/pi-agent")
        );
        assert_eq!(
            resolve_home_dir_from_env(
                home,
                Some(std::ffi::OsStr::new("~//custom-gemini")),
                Path::new(".gemini"),
            )
            .unwrap(),
            PathBuf::from("/home/tester/custom-gemini")
        );
        assert!(
            resolve_home_dir_from_env(
                home,
                Some(std::ffi::OsStr::new("~//../escape")),
                Path::new(".gemini"),
            )
            .is_err()
        );
        assert!(
            resolve_home_dir_from_env(
                home,
                Some(std::ffi::OsStr::new("/home/tester/../escape")),
                Path::new(".pi/agent"),
            )
            .is_err()
        );
    }
}
