use std::{
    fs, io,
    path::{Path, PathBuf},
};

use evertrace_codex::{
    binding::valid_lexical_absolute_path,
    install::{
        InstallError, InstallFile, InstalledWiringTargets, ManagedInstallError,
        ManagedInstallPaths, ManagedInstallResult, ensure_install_parent, package_metadata,
        probe_user_service, require_service, shell_path, unit_bytes,
    },
};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::{
    PI_DEFAULT_MCP_EXPOSURE, PI_MCP_SERVER_DESCRIPTION,
    capabilities::{probe_pi_host, validate_host_executable},
    extension_assets::{
        has_managed_extension_marker, parse_managed_extension, render_managed_extension,
        verify_managed_extension,
    },
};

const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
const MAX_DESCRIPTION_CHARS: usize = 250;
const SNAPSHOT_RELATIVE: &str = "runtime/hook-runtime-v1.json";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PiMcpExposure {
    Deferred,
    Codemode,
    Direct,
    Hidden,
    Disabled,
}

impl PiMcpExposure {
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Deferred | Self::Codemode | Self::Direct)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deferred => "deferred",
            Self::Codemode => "codemode",
            Self::Direct => "direct",
            Self::Hidden => "hidden",
            Self::Disabled => "disabled",
        }
    }
}

pub fn managed_extension_path(host_config: &Path) -> Result<PathBuf, InstallError> {
    let config_str = host_config.to_str().ok_or(InstallError::InvalidType)?;
    if !valid_lexical_absolute_path(config_str)
        || host_config.file_name().and_then(|name| name.to_str()) != Some("mcp.json")
    {
        return Err(InstallError::InvalidType);
    }
    let agent_dir = host_config.parent().ok_or(InstallError::InvalidType)?;
    Ok(agent_dir
        .join("extensions")
        .join("evertrace")
        .join("index.ts"))
}

pub fn inspect_mcp_exposure(host_config: &Path) -> Result<PiMcpExposure, InstallError> {
    let _ = managed_extension_path(host_config)?;
    let file = InstallFile::read(host_config)?;
    let bytes = file.original_bytes().ok_or(InstallError::InvalidType)?;
    let root: Value = serde_json::from_slice(bytes).map_err(|_| InstallError::InvalidType)?;
    let entry = root
        .as_object()
        .and_then(|obj| obj.get("mcpServers"))
        .and_then(Value::as_object)
        .and_then(|servers| servers.get("evertrace"))
        .and_then(Value::as_object)
        .ok_or(InstallError::InvalidType)?;
    classify_entry_exposure(entry)
}

pub fn validate_installed_wiring(
    data_root: &Path,
    config: &Path,
    host_config: &Path,
) -> Result<PathBuf, InstallError> {
    installed_wiring_targets(data_root, config, host_config).map(|targets| targets.cli)
}

pub fn installed_wiring_targets(
    data_root: &Path,
    config: &Path,
    host_config: &Path,
) -> Result<InstalledWiringTargets, InstallError> {
    let ext_path = managed_extension_path(host_config)?;
    if !valid_abs_path(data_root) || !valid_abs_path(config) {
        return Err(InstallError::InvalidType);
    }
    let mcp_file = InstallFile::read(host_config)?;
    let mcp_bytes = mcp_file.original_bytes().ok_or(InstallError::InvalidType)?;
    let parsed: Value = serde_json::from_slice(mcp_bytes).map_err(|_| InstallError::InvalidType)?;
    let entry = parsed
        .as_object()
        .and_then(|obj| obj.get("mcpServers"))
        .and_then(Value::as_object)
        .and_then(|servers| servers.get("evertrace"))
        .and_then(Value::as_object)
        .ok_or(InstallError::InvalidType)?;
    if entry.contains_key("url") {
        return Err(InstallError::InvalidType);
    }
    let exposure = classify_entry_exposure(entry)?;
    if !exposure.is_active() {
        return Err(InstallError::InvalidType);
    }
    validate_optional_description(entry)?;

    let cli = entry
        .get("command")
        .and_then(Value::as_str)
        .filter(|value| valid_lexical_absolute_path(value))
        .map(PathBuf::from)
        .ok_or(InstallError::InvalidType)?;
    package_metadata(&cli)?;

    let raw_args = entry
        .get("args")
        .and_then(Value::as_array)
        .ok_or(InstallError::InvalidType)?;
    let args = raw_args
        .iter()
        .map(Value::as_str)
        .collect::<Option<Vec<_>>>()
        .ok_or(InstallError::InvalidType)?;
    let (_, locator) = parse_evertrace_args(&args, Some(config), Some(host_config))?;
    if let Some((exe, _)) = &locator {
        validate_host_executable(exe)?;
    }

    let ext_file = InstallFile::read(&ext_path)?;
    let ext_bytes = ext_file.original_bytes().ok_or(InstallError::InvalidType)?;
    let expected_snapshot = data_root.join(SNAPSHOT_RELATIVE);
    let ext_meta = parse_managed_extension(ext_bytes)?;
    if ext_meta.runtime_snapshot != expected_snapshot {
        return Err(InstallError::InvalidType);
    }
    package_metadata(&ext_meta.hook_executable)?;

    let wiring_hash = compute_wiring_hash(entry, ext_bytes)?;
    mcp_file.revalidate(mcp_file.original_identity())?;
    ext_file.revalidate(ext_file.original_identity())?;
    Ok(InstalledWiringTargets {
        cli,
        hook: ext_meta.hook_executable,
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
    validate_host_executable(&host)?;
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

pub fn install_offline(
    paths: &ManagedInstallPaths,
    config_bytes: &[u8],
    ensure_runtime: impl FnOnce() -> Result<(), InstallError>,
) -> Result<ManagedInstallResult, ManagedInstallError> {
    managed_pi_operation(paths, config_bytes, false, true, ensure_runtime)
}

pub fn uninstall_offline(
    paths: &ManagedInstallPaths,
    config_bytes: &[u8],
    manage_service: bool,
) -> Result<ManagedInstallResult, ManagedInstallError> {
    managed_pi_operation(paths, config_bytes, true, manage_service, || Ok(()))
}

fn managed_pi_operation(
    paths: &ManagedInstallPaths,
    config_bytes: &[u8],
    uninstall: bool,
    manage_service: bool,
    ensure_runtime: impl FnOnce() -> Result<(), InstallError>,
) -> Result<ManagedInstallResult, ManagedInstallError> {
    let mut edits: Vec<InstallFile> = Vec::new();
    let mut unit_edit_index: Option<usize> = None;
    let mut service_started = false;
    let mut service_attempted = false;
    let mut previous_service = None;
    let mut stage = "host probe";
    let mut ext_path_for_cleanup: Option<PathBuf> = None;

    let result = (|| {
        if manage_service
            && paths.unit.file_name().and_then(|name| name.to_str()) != Some("evertraced.service")
        {
            return Err(InstallError::InvalidType);
        }
        let ext_path = managed_extension_path(&paths.host_config)?;
        let agent_dir = paths
            .host_config
            .parent()
            .ok_or(InstallError::InvalidType)?;
        if !valid_abs_path(&paths.data_root) || !valid_abs_path(&paths.config) {
            return Err(InstallError::InvalidType);
        }
        if !uninstall {
            probe_pi_host(&paths.host_executable, agent_dir)?;
            for path in [&paths.host_config, &ext_path, &paths.unit, &paths.config] {
                ensure_install_parent(path.parent().ok_or(InstallError::InvalidType)?)?;
            }
        }

        stage = "host wiring";
        let snapshot_path = paths.data_root.join(SNAPSHOT_RELATIVE);
        if !uninstall || dir_exists_no_symlink(agent_dir)? {
            let mut mcp_file = InstallFile::read(&paths.host_config)?;
            if uninstall {
                if let Some(original) = mcp_file.original_bytes() {
                    mcp_file.set_desired(Some(remove_from_mcp_json(original, paths)?));
                }
            } else {
                let merged = merge_mcp_json(mcp_file.original_bytes(), paths)?;
                mcp_file.set_desired(Some(merged));
            }
            edits.push(mcp_file);
        }

        stage = "managed extension";
        let ext_dir = ext_path.parent().ok_or(InstallError::InvalidType)?;
        if !uninstall || dir_exists_no_symlink(ext_dir)? {
            let mut ext_file = InstallFile::read(&ext_path)?;
            if uninstall {
                if let Some(original) = ext_file.original_bytes() {
                    if !has_managed_extension_marker(original) {
                        return Err(InstallError::InvalidType);
                    }
                    verify_managed_extension(original, &paths.hook, &snapshot_path)?;
                    ext_file.set_desired(None);
                    ext_path_for_cleanup = Some(ext_path.clone());
                }
            } else {
                if let Some(original) = ext_file.original_bytes() {
                    // Refuse to overwrite a user-authored or user-edited extension.
                    let _ = parse_managed_extension(original)?;
                }
                ext_file.set_desired(Some(render_managed_extension(&paths.hook, &snapshot_path)?));
            }
            edits.push(ext_file);
        }

        stage = "unit ownership";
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

        stage = "service probe";
        let service_available = if manage_service {
            probe_user_service(
                &paths.systemctl,
                &paths.unit,
                unit_exists,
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

        if manage_service && service_available && uninstall && unit_exists {
            stage = "service removal";
            for edit in &edits {
                edit.revalidate(edit.original_identity())?;
            }
            service_attempted = true;
            require_service(
                &paths.systemctl,
                &["disable", "--now", "evertraced.service"],
            )?;
        }

        stage = "configuration publication";
        for edit in &mut edits {
            edit.publish()?;
        }

        stage = "service publication";
        if manage_service
            && service_available
            && (uninstall && unit_exists || !uninstall && !unit_exists)
        {
            for edit in &edits {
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

        if let Some(ext_path) = ext_path_for_cleanup
            && let Some(ext_dir) = ext_path.parent()
        {
            let _ = fs::remove_dir(ext_dir);
        }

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
            host_hooks_enabled: (!uninstall).then_some(true),
        })
    })();

    result.map_err(|cause| {
        let mut preserved = Vec::new();
        let unit_owned = unit_edit_index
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

fn merge_mcp_json(
    original: Option<&[u8]>,
    paths: &ManagedInstallPaths,
) -> Result<Vec<u8>, InstallError> {
    let mut root = match original {
        Some(bytes) if !bytes.iter().all(u8::is_ascii_whitespace) => {
            let parsed: Value =
                serde_json::from_slice(bytes).map_err(|_| InstallError::InvalidType)?;
            parsed
                .as_object()
                .cloned()
                .ok_or(InstallError::InvalidType)?
        }
        _ => Map::new(),
    };
    let servers = match root.get_mut("mcpServers") {
        Some(value) => value.as_object_mut().ok_or(InstallError::InvalidType)?,
        None => {
            root.insert("mcpServers".into(), Value::Object(Map::new()));
            root.get_mut("mcpServers")
                .and_then(Value::as_object_mut)
                .ok_or(InstallError::InvalidType)?
        }
    };
    let chosen_exposure = match servers.get("evertrace") {
        Some(existing) => {
            let obj = existing.as_object().ok_or(InstallError::InvalidType)?;
            verify_owned_mcp_entry(obj, paths)?;
            if obj.contains_key("exposure") {
                let current = classify_entry_exposure(obj)?;
                if current.is_active() {
                    current.as_str()
                } else {
                    PI_DEFAULT_MCP_EXPOSURE
                }
            } else {
                PI_DEFAULT_MCP_EXPOSURE
            }
        }
        None => PI_DEFAULT_MCP_EXPOSURE,
    };

    let mcp_str = path_str_abs(&paths.mcp)?;
    let config_str = path_str_abs(&paths.config)?;
    let host_exe_str = path_str_abs(&paths.host_executable)?;
    let host_cfg_str = path_str_abs(&paths.host_config)?;

    let mut entry = Map::new();
    entry.insert("command".into(), Value::String(mcp_str.into()));
    entry.insert(
        "args".into(),
        Value::Array(
            [
                "--config",
                config_str,
                "--mcp",
                "--host-executable",
                host_exe_str,
                "--host-config",
                host_cfg_str,
            ]
            .into_iter()
            .map(|item| Value::String(item.into()))
            .collect(),
        ),
    );
    entry.insert("exposure".into(), Value::String(chosen_exposure.into()));
    entry.insert(
        "description".into(),
        Value::String(PI_MCP_SERVER_DESCRIPTION.into()),
    );
    servers.insert("evertrace".into(), Value::Object(entry));

    let mut rendered = serde_json::to_string_pretty(&Value::Object(root))
        .map_err(|_| InstallError::InvalidType)?;
    rendered.push('\n');
    if rendered.len() as u64 > MAX_CONFIG_BYTES {
        return Err(InstallError::ResourceExhausted);
    }
    Ok(rendered.into_bytes())
}

fn remove_from_mcp_json(
    original: &[u8],
    paths: &ManagedInstallPaths,
) -> Result<Vec<u8>, InstallError> {
    if original.iter().all(u8::is_ascii_whitespace) {
        return Ok(original.to_vec());
    }
    let parsed: Value = serde_json::from_slice(original).map_err(|_| InstallError::InvalidType)?;
    let mut root = parsed
        .as_object()
        .cloned()
        .ok_or(InstallError::InvalidType)?;
    let Some(servers_val) = root.get_mut("mcpServers") else {
        return Ok(original.to_vec());
    };
    let servers = servers_val
        .as_object_mut()
        .ok_or(InstallError::InvalidType)?;
    let Some(existing) = servers.get("evertrace") else {
        return Ok(original.to_vec());
    };
    let obj = existing.as_object().ok_or(InstallError::InvalidType)?;
    verify_owned_mcp_entry(obj, paths)?;
    servers.remove("evertrace");
    let mut rendered = serde_json::to_string_pretty(&Value::Object(root))
        .map_err(|_| InstallError::InvalidType)?;
    rendered.push('\n');
    Ok(rendered.into_bytes())
}

fn verify_owned_mcp_entry(
    entry: &Map<String, Value>,
    paths: &ManagedInstallPaths,
) -> Result<(), InstallError> {
    if entry.contains_key("url") {
        return Err(InstallError::InvalidType);
    }
    let command = entry
        .get("command")
        .and_then(Value::as_str)
        .map(Path::new)
        .ok_or(InstallError::InvalidType)?;
    if command != paths.mcp.as_path() && command != paths.cli.as_path() {
        return Err(InstallError::InvalidType);
    }
    let raw_args = entry
        .get("args")
        .and_then(Value::as_array)
        .ok_or(InstallError::InvalidType)?;
    let args = raw_args
        .iter()
        .map(Value::as_str)
        .collect::<Option<Vec<_>>>()
        .ok_or(InstallError::InvalidType)?;
    let _ = parse_evertrace_args(&args, Some(&paths.config), Some(&paths.host_config))?;
    Ok(())
}

fn parse_exposure_str(value: &str) -> Result<PiMcpExposure, InstallError> {
    match value {
        "deferred" => Ok(PiMcpExposure::Deferred),
        "codemode" | "codemode-deferred" => Ok(PiMcpExposure::Codemode),
        "direct" => Ok(PiMcpExposure::Direct),
        "hidden" => Ok(PiMcpExposure::Hidden),
        _ => Err(InstallError::InvalidType),
    }
}

fn classify_entry_exposure(entry: &Map<String, Value>) -> Result<PiMcpExposure, InstallError> {
    match entry.get("enabled") {
        None | Some(Value::Bool(true)) => {}
        Some(Value::Bool(false)) => return Ok(PiMcpExposure::Disabled),
        Some(_) => return Err(InstallError::InvalidType),
    }
    let exposure = match entry.get("exposure") {
        None => PiMcpExposure::Codemode,
        Some(Value::String(value)) => parse_exposure_str(value)?,
        Some(_) => return Err(InstallError::InvalidType),
    };
    if let Some(overrides) = entry.get("toolExposure") {
        let map = overrides.as_object().ok_or(InstallError::InvalidType)?;
        for value in map.values() {
            let text = value.as_str().ok_or(InstallError::InvalidType)?;
            let _ = parse_exposure_str(text)?;
        }
        if let Some(exact) = map.get("evertrace").and_then(Value::as_str) {
            return parse_exposure_str(exact);
        }
        if let Some(wildcard) = map.get("*").and_then(Value::as_str) {
            return parse_exposure_str(wildcard);
        }
    }
    Ok(exposure)
}

fn validate_optional_description(entry: &Map<String, Value>) -> Result<(), InstallError> {
    if let Some(value) = entry.get("description") {
        let text = value.as_str().ok_or(InstallError::InvalidType)?;
        if text.is_empty()
            || text.chars().count() > MAX_DESCRIPTION_CHARS
            || text.chars().any(char::is_control)
        {
            return Err(InstallError::InvalidType);
        }
    }
    Ok(())
}

fn parse_evertrace_args(
    args: &[&str],
    expected_config: Option<&Path>,
    expected_host_config: Option<&Path>,
) -> Result<(PathBuf, Option<(PathBuf, PathBuf)>), InstallError> {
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

fn compute_wiring_hash(
    mcp_entry: &Map<String, Value>,
    extension_bytes: &[u8],
) -> Result<String, InstallError> {
    let canonical_mcp = serde_json::to_vec(&Value::Object(mcp_entry.clone()))
        .map_err(|_| InstallError::InvalidType)?;
    let mut hasher = Sha256::new();
    hasher.update(b"evertrace-pi-wiring-v1\0");
    hasher.update(&canonical_mcp);
    hasher.update(b"\0");
    hasher.update(extension_bytes);
    Ok(format!("{:x}", hasher.finalize()))
}

fn path_str_abs(path: &Path) -> Result<&str, InstallError> {
    let text = path.to_str().ok_or(InstallError::InvalidType)?;
    if !valid_lexical_absolute_path(text) {
        return Err(InstallError::InvalidType);
    }
    Ok(text)
}

fn valid_abs_path(path: &Path) -> bool {
    path.to_str().is_some_and(valid_lexical_absolute_path)
}

fn dir_exists_no_symlink(dir: &Path) -> Result<bool, InstallError> {
    for ancestor in dir.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
            Ok(_) => return Err(InstallError::InvalidType),
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(map_io(error)),
        }
    }
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => Ok(true),
        Ok(_) => Err(InstallError::InvalidType),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(map_io(error)),
    }
}

fn map_io(_: io::Error) -> InstallError {
    InstallError::Io
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn write_exec(path: &Path, script: &[u8]) {
        fs::write(path, script).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn make_fixture() -> (tempfile::TempDir, ManagedInstallPaths) {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let root = dir.path();
        let bin = root.join("bin");
        let agent = root.join("pi-agent");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&agent).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&agent, fs::Permissions::from_mode(0o700)).unwrap();
        let host_exe = bin.join("pi");
        write_exec(&host_exe, b"#!/bin/sh\necho '1.8.0'\n");
        for name in ["evertrace", "evertrace-mcp", "evertrace-hook", "evertraced"] {
            write_exec(&bin.join(name), b"#!/bin/sh\nexit 0\n");
        }
        let paths = ManagedInstallPaths {
            data_root: root.join("data"),
            host_config: agent.join("mcp.json"),
            unit: root.join("systemd/evertraced.service"),
            config: root.join("evertrace/config.toml"),
            cli: bin.join("evertrace"),
            mcp: bin.join("evertrace-mcp"),
            hook: bin.join("evertrace-hook"),
            daemon: bin.join("evertraced"),
            systemctl: root.join("no-systemctl"),
            host_executable: host_exe,
        };
        (dir, paths)
    }

    #[test]
    fn install_merges_preserves_user_servers_custom_exposure_and_uninstalls() {
        let (_dir, paths) = make_fixture();
        let initial = serde_json::json!({
            "$schema": "https://pi.dev/schemas/mcp.schema.json",
            "autoEnableCodemode": true,
            "mcpServers": {
                "github": { "url": "https://mcp.example.com/github" }
            }
        });
        fs::write(
            &paths.host_config,
            serde_json::to_vec_pretty(&initial).unwrap(),
        )
        .unwrap();
        fs::set_permissions(&paths.host_config, fs::Permissions::from_mode(0o600)).unwrap();

        let installed = install_offline(&paths, b"config_version = 1\n", || Ok(())).unwrap();
        assert!(!installed.service_available);
        assert_eq!(installed.host_hooks_enabled, Some(true));
        assert_eq!(
            fs::metadata(&paths.host_config)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let ext_path = managed_extension_path(&paths.host_config).unwrap();
        assert_eq!(
            fs::metadata(&ext_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let parsed: Value = serde_json::from_slice(&fs::read(&paths.host_config).unwrap()).unwrap();
        assert_eq!(parsed["$schema"], "https://pi.dev/schemas/mcp.schema.json");
        assert_eq!(parsed["autoEnableCodemode"], true);
        assert_eq!(
            parsed["mcpServers"]["github"]["url"],
            "https://mcp.example.com/github"
        );
        assert_eq!(parsed["mcpServers"]["evertrace"]["exposure"], "deferred");
        assert_eq!(
            parsed["mcpServers"]["evertrace"]["description"],
            PI_MCP_SERVER_DESCRIPTION
        );

        let targets =
            installed_wiring_targets(&paths.data_root, &paths.config, &paths.host_config).unwrap();
        assert_eq!(targets.cli, paths.mcp);
        assert_eq!(targets.hook, paths.hook);
        assert_eq!(
            targets.host_executable.as_deref(),
            Some(paths.host_executable.as_path())
        );
        assert_eq!(
            inventory_wiring_locators(&paths.data_root, &paths.config, &paths.host_config).unwrap(),
            (paths.mcp.clone(), paths.host_executable.clone())
        );
        assert_eq!(
            installed_wiring_hash(&paths.data_root, &paths.config, &paths.host_config).unwrap(),
            (paths.mcp.clone(), targets.wiring_hash.clone())
        );

        // User switches exposure to codemode or direct -> wiring remains valid and re-install preserves it.
        for mode in ["codemode", "direct"] {
            let mut updated = parsed.clone();
            updated["mcpServers"]["evertrace"]["exposure"] = Value::String(mode.into());
            fs::write(
                &paths.host_config,
                serde_json::to_vec_pretty(&updated).unwrap(),
            )
            .unwrap();
            assert!(
                installed_wiring_targets(&paths.data_root, &paths.config, &paths.host_config)
                    .is_ok()
            );
            install_offline(&paths, b"config_version = 1\n", || Ok(())).unwrap();
            let after: Value =
                serde_json::from_slice(&fs::read(&paths.host_config).unwrap()).unwrap();
            assert_eq!(after["mcpServers"]["evertrace"]["exposure"], mode);
        }

        // Hidden or enabled=false is flagged and rejected by wiring validation.
        for (field, value, expected) in [
            (
                "exposure",
                Value::String("hidden".into()),
                PiMcpExposure::Hidden,
            ),
            ("enabled", Value::Bool(false), PiMcpExposure::Disabled),
        ] {
            let mut disabled = parsed.clone();
            disabled["mcpServers"]["evertrace"][field] = value;
            fs::write(
                &paths.host_config,
                serde_json::to_vec_pretty(&disabled).unwrap(),
            )
            .unwrap();
            assert_eq!(inspect_mcp_exposure(&paths.host_config).unwrap(), expected);
            assert_eq!(
                installed_wiring_targets(&paths.data_root, &paths.config, &paths.host_config),
                Err(InstallError::InvalidType)
            );
        }

        // Restore active exposure, then uninstall without touching shared systemd unit.
        fs::write(
            &paths.host_config,
            serde_json::to_vec_pretty(&parsed).unwrap(),
        )
        .unwrap();
        uninstall_offline(&paths, b"config_version = 1\n", false).unwrap();
        let after: Value = serde_json::from_slice(&fs::read(&paths.host_config).unwrap()).unwrap();
        assert_eq!(after["$schema"], "https://pi.dev/schemas/mcp.schema.json");
        assert_eq!(
            after["mcpServers"]["github"]["url"],
            "https://mcp.example.com/github"
        );
        assert!(after["mcpServers"].get("evertrace").is_none());
        assert!(!ext_path.exists());
        assert!(paths.unit.exists());
    }

    #[test]
    fn refuses_symlinks_protects_user_extension_and_rolls_back_on_service_failure() {
        let (_dir, mut paths) = make_fixture();
        // Symlinked mcp.json must be rejected.
        let target = paths.host_config.with_file_name("real-mcp.json");
        fs::write(&target, b"{}\n").unwrap();
        symlink(&target, &paths.host_config).unwrap();
        assert_eq!(
            install_offline(&paths, b"config_version = 1\n", || Ok(()))
                .unwrap_err()
                .cause,
            InstallError::InvalidType
        );
        fs::remove_file(&paths.host_config).unwrap();

        // User-written extension must not be overwritten on install or deleted on uninstall.
        let ext_path = managed_extension_path(&paths.host_config).unwrap();
        fs::create_dir_all(ext_path.parent().unwrap()).unwrap();
        fs::set_permissions(
            ext_path.parent().unwrap(),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        fs::set_permissions(
            ext_path.parent().unwrap().parent().unwrap(),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        fs::write(
            &ext_path,
            b"// user custom extension\nexport default function() {}\n",
        )
        .unwrap();
        fs::set_permissions(&ext_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            install_offline(&paths, b"config_version = 1\n", || Ok(()))
                .unwrap_err()
                .cause,
            InstallError::InvalidType
        );
        assert_eq!(
            uninstall_offline(&paths, b"config_version = 1\n", false)
                .unwrap_err()
                .cause,
            InstallError::InvalidType
        );
        assert!(ext_path.exists());
        fs::remove_file(&ext_path).unwrap();

        // Simulate failing systemctl after configuration publication -> rollback restores original mcp.json.
        let original =
            b"{\n  \"mcpServers\": {\n    \"user\": {\"url\": \"https://u.test\"}\n  }\n}\n";
        fs::write(&paths.host_config, original).unwrap();
        fs::set_permissions(&paths.host_config, fs::Permissions::from_mode(0o600)).unwrap();
        let fake_systemctl = paths.data_root.parent().unwrap().join("bin/systemctl");
        write_exec(
            &fake_systemctl,
            b"#!/bin/sh\nif [ \"$2\" = show ]; then exit 0; fi\nexit 1\n",
        );
        paths.systemctl = fake_systemctl;
        let err = install_offline(&paths, b"config_version = 1\n", || Ok(())).unwrap_err();
        assert_eq!(err.stage, "service publication");
        assert_eq!(err.cause, InstallError::ServiceExit(1));
        assert_eq!(fs::read(&paths.host_config).unwrap(), original);
        assert!(!ext_path.exists());
    }
}
