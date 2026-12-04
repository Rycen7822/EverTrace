use std::{
    ffi::OsStr,
    fs::{self, File},
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use evertrace_codex::{
    binding::valid_lexical_absolute_path,
    install::{InstallError, bounded_command_with_env, current_uid, package_metadata},
};

const MAX_VERSION_BYTES: usize = 64;
const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PiHostProbe {
    pub observed_version: String,
}

pub fn valid_pi_version(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_VERSION_BYTES || value.chars().any(char::is_control) {
        return false;
    }
    let (without_build, build) = match value.split_once('+') {
        Some((head, tail)) => (head, Some(tail)),
        None => (value, None),
    };
    if let Some(build) = build
        && !valid_semver_identifiers(build, false)
    {
        return false;
    }
    let (core, prerelease) = match without_build.split_once('-') {
        Some((head, tail)) => (head, Some(tail)),
        None => (without_build, None),
    };
    if let Some(prerelease) = prerelease
        && !valid_semver_identifiers(prerelease, true)
    {
        return false;
    }
    let mut parts = core.split('.');
    let Some(major) = parts.next() else {
        return false;
    };
    let Some(minor) = parts.next() else {
        return false;
    };
    let Some(patch) = parts.next() else {
        return false;
    };
    parts.next().is_none()
        && valid_semver_numeric(major)
        && valid_semver_numeric(minor)
        && valid_semver_numeric(patch)
}

pub fn default_pi_agent_dir(
    home: &Path,
    env_agent_dir: Option<&OsStr>,
) -> Result<PathBuf, InstallError> {
    let home_str = home.to_str().ok_or(InstallError::InvalidType)?;
    if !valid_lexical_absolute_path(home_str) {
        return Err(InstallError::InvalidType);
    }
    let resolved = match env_agent_dir {
        Some(raw) if !raw.is_empty() => {
            let text = raw.to_str().ok_or(InstallError::InvalidType)?;
            if text.chars().any(char::is_control) {
                return Err(InstallError::InvalidType);
            }
            if text == "~" {
                home.to_path_buf()
            } else if let Some(rest) = text.strip_prefix("~/") {
                if rest.is_empty() {
                    home.to_path_buf()
                } else {
                    home.join(rest)
                }
            } else {
                PathBuf::from(text)
            }
        }
        _ => home.join(".pi").join("agent"),
    };
    let normalized: PathBuf = resolved.components().collect();
    let normalized_str = normalized.to_str().ok_or(InstallError::InvalidType)?;
    if !valid_lexical_absolute_path(normalized_str) {
        return Err(InstallError::InvalidType);
    }
    Ok(normalized)
}

pub fn inventory_profile_version(pinned_executable: &Path, deadline: Instant) -> bool {
    bounded_command_with_env(pinned_executable, &["--version"], None, deadline)
        .is_ok_and(|(status, value)| status == 0 && valid_pi_version(value.trim()))
}

pub fn inventory_profile_version_with_runtime(
    runtime: &Path,
    script: &Path,
    deadline: Instant,
) -> bool {
    let Some(script_str) = script.to_str() else {
        return false;
    };
    bounded_command_with_env(runtime, &[script_str, "--version"], None, deadline)
        .is_ok_and(|(status, value)| status == 0 && valid_pi_version(value.trim()))
}

pub fn probe_pi_host(executable: &Path, agent_dir: &Path) -> Result<PiHostProbe, InstallError> {
    let canonical = validate_host_executable(executable)?;
    if !valid_pi_executable_name(executable, &canonical) {
        return Err(InstallError::InvalidType);
    }
    validate_agent_dir_boundary(agent_dir)?;
    let deadline = Instant::now() + DEFAULT_PROBE_TIMEOUT;
    let env = Some(("PI_CODING_AGENT_DIR", agent_dir));
    let (status, version) =
        if let Some(runtime) = resolve_verified_shebang_runtime(executable, &canonical) {
            let script = canonical.to_str().ok_or(InstallError::InvalidType)?;
            bounded_command_with_env(&runtime, &[script, "--version"], env, deadline)?
        } else {
            bounded_command_with_env(executable, &["--version"], env, deadline)?
        };
    let version = version.trim();
    if status != 0 || !valid_pi_version(version) {
        return Err(InstallError::InvalidType);
    }
    Ok(PiHostProbe {
        observed_version: version.to_owned(),
    })
}

fn resolve_verified_shebang_runtime(executable: &Path, canonical: &Path) -> Option<PathBuf> {
    let runtime_name = env_js_runtime_from_script(canonical)?;
    let mut candidates = Vec::new();
    if let Some(dir) = executable.parent() {
        candidates.push(dir.join(runtime_name));
    }
    if let Some(dir) = canonical.parent() {
        candidates.push(dir.join(runtime_name));
    }
    for ancestor in canonical.ancestors() {
        if ancestor.file_name() == Some(OsStr::new("node_modules"))
            && let Some(parent) = ancestor.parent()
        {
            candidates.push(parent.join("bin").join(runtime_name));
            if let Some(prefix) = parent.parent() {
                candidates.push(prefix.join("bin").join(runtime_name));
            }
        }
    }
    for candidate in candidates {
        if let Ok(resolved) = validate_host_executable(&candidate) {
            return Some(resolved);
        }
    }
    None
}

pub fn js_runtime_name(name: &str) -> Option<&'static str> {
    match name {
        "node" => Some("node"),
        "nodejs" => Some("nodejs"),
        "bun" => Some("bun"),
        _ => None,
    }
}

/// Parses a `#!` shebang line and returns `(via_env, target_basename)`.
pub fn parse_shebang_target(head: &[u8]) -> Option<(bool, &str)> {
    let first_line = head.split(|byte| *byte == b'\n').next()?;
    let text = std::str::from_utf8(first_line).ok()?.trim_end_matches('\r');
    let rest = text.strip_prefix("#!")?.trim();
    let tokens: Vec<&str> = rest.split_ascii_whitespace().collect();
    let interp = Path::new(*tokens.first()?).file_name()?.to_str()?;
    if interp != "env" {
        return Some((false, interp));
    }
    let mut idx = 1;
    while let Some(&token) = tokens.get(idx) {
        if token == "-S" {
            idx += 1;
            continue;
        }
        return Some((true, Path::new(token).file_name()?.to_str()?));
    }
    None
}

fn env_js_runtime_from_script(path: &Path) -> Option<&'static str> {
    let file = File::open(path).ok()?;
    let mut head = Vec::new();
    file.take(256).read_to_end(&mut head).ok()?;
    let (via_env, target) = parse_shebang_target(&head)?;
    via_env.then(|| js_runtime_name(target)).flatten()
}

pub(crate) fn validate_host_executable(path: &Path) -> Result<PathBuf, InstallError> {
    let path_str = path.to_str().ok_or(InstallError::InvalidType)?;
    if !valid_lexical_absolute_path(path_str) {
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

fn valid_pi_executable_name(requested: &Path, canonical: &Path) -> bool {
    let is_codex = |path: &Path| {
        path.file_name()
            .and_then(OsStr::to_str)
            .is_some_and(|name| name == "codex" || name.starts_with("codex-"))
    };
    let is_pi = |path: &Path| {
        path.file_name()
            .and_then(OsStr::to_str)
            .is_some_and(|name| {
                name == "pi"
                    || name.starts_with("pi-")
                    || name.starts_with("pi_")
                    || name.starts_with("pi.")
            })
    };
    !is_codex(requested) && !is_codex(canonical) && (is_pi(requested) || is_pi(canonical))
}

fn validate_agent_dir_boundary(agent_dir: &Path) -> Result<(), InstallError> {
    let dir_str = agent_dir.to_str().ok_or(InstallError::InvalidType)?;
    if !valid_lexical_absolute_path(dir_str) {
        return Err(InstallError::InvalidType);
    }
    let uid = current_uid()?;
    for ancestor in agent_dir.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                if !meta.is_dir() || meta.file_type().is_symlink() {
                    return Err(InstallError::InvalidType);
                }
                if ancestor == agent_dir && (meta.uid() != uid || meta.mode() & 0o022 != 0) {
                    return Err(InstallError::InvalidPermissions);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(map_io(error)),
        }
    }
    Ok(())
}

fn map_io(_: io::Error) -> InstallError {
    InstallError::Io
}

fn valid_semver_numeric(part: &str) -> bool {
    !part.is_empty()
        && part.bytes().all(|byte| byte.is_ascii_digit())
        && (part.len() == 1 || !part.starts_with('0'))
}

fn valid_semver_identifiers(value: &str, reject_leading_zero_numeric: bool) -> bool {
    if value.is_empty() {
        return false;
    }
    value.split('.').all(|ident| {
        if ident.is_empty()
            || !ident
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return false;
        }
        if reject_leading_zero_numeric
            && ident.bytes().all(|byte| byte.is_ascii_digit())
            && ident.len() > 1
            && ident.starts_with('0')
        {
            return false;
        }
        true
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn write_exec(path: &Path, script: &[u8]) {
        fs::write(path, script).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn valid_pi_version_enforces_strict_semver_and_rejects_codex() {
        for good in [
            "1.8.0",
            "0.0.1",
            "2.10.3-rc.1",
            "1.8.0-beta.2+sha.abcdef",
            "1.8.0+20261204",
        ] {
            assert!(valid_pi_version(good), "expected valid: {good}");
        }
        for bad in [
            "",
            "v1.8.0",
            "codex-cli 0.154.0",
            "1.8",
            "1.8.0.1",
            "01.8.0",
            "1.8.0-01",
            "1.8.0-",
            "1.8.0+",
            "1.8.0\n",
            "1.8.0 extra",
            &format!("1.8.0+{}", "a".repeat(60)),
        ] {
            assert!(!valid_pi_version(bad), "expected invalid: {bad}");
        }
    }

    #[test]
    fn default_pi_agent_dir_handles_default_env_tilde_and_rejects_traversal() {
        let home = Path::new("/home/tester");
        assert_eq!(
            default_pi_agent_dir(home, None).unwrap(),
            PathBuf::from("/home/tester/.pi/agent")
        );
        assert_eq!(
            default_pi_agent_dir(home, Some(OsStr::new(""))).unwrap(),
            PathBuf::from("/home/tester/.pi/agent")
        );
        assert_eq!(
            default_pi_agent_dir(home, Some(OsStr::new("~/custom/pi-agent/"))).unwrap(),
            PathBuf::from("/home/tester/custom/pi-agent")
        );
        assert_eq!(
            default_pi_agent_dir(home, Some(OsStr::new("/var/lib/pi-agent"))).unwrap(),
            PathBuf::from("/var/lib/pi-agent")
        );
        assert!(default_pi_agent_dir(home, Some(OsStr::new("relative/agent"))).is_err());
        assert!(default_pi_agent_dir(home, Some(OsStr::new("~/../escape"))).is_err());
        assert!(default_pi_agent_dir(Path::new("relative"), None).is_err());
    }

    #[test]
    fn probe_pi_host_supports_regular_and_managed_symlink_and_rejects_codex_or_ambiguous() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let bin = dir.path().join("bin");
        let real_bin = dir.path().join("agent/bin");
        let agent = dir.path().join("agent");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&real_bin).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&agent, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&real_bin, fs::Permissions::from_mode(0o700)).unwrap();

        let real_pi = real_bin.join("pi");
        write_exec(&real_pi, b"#!/bin/sh\necho '1.8.0'\n");
        let link_pi = bin.join("pi");
        symlink(&real_pi, &link_pi).unwrap();

        assert_eq!(
            probe_pi_host(&real_pi, &agent).unwrap(),
            PiHostProbe {
                observed_version: "1.8.0".into(),
            }
        );
        assert_eq!(
            probe_pi_host(&link_pi, &agent).unwrap(),
            PiHostProbe {
                observed_version: "1.8.0".into(),
            }
        );
        assert!(inventory_profile_version(
            &real_pi,
            Instant::now() + Duration::from_secs(2)
        ));

        let codex = bin.join("codex");
        write_exec(&codex, b"#!/bin/sh\necho 'codex-cli 0.154.0'\n");
        assert_eq!(
            probe_pi_host(&codex, &agent),
            Err(InstallError::InvalidType)
        );

        let npm = bin.join("npm");
        write_exec(&npm, b"#!/bin/sh\necho '10.8.2'\n");
        assert_eq!(probe_pi_host(&npm, &agent), Err(InstallError::InvalidType));
    }

    #[test]
    fn probe_pi_host_resolves_verified_sibling_js_runtime_for_env_node_scripts() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let nvm_bin = dir.path().join("nvm/v22/bin");
        let pkg_dist = dir.path().join("nvm/v22/lib/node_modules/@acme/pi/dist");
        let agent = dir.path().join("agent");
        for path in [
            dir.path().join("nvm"),
            dir.path().join("nvm/v22"),
            nvm_bin.clone(),
            dir.path().join("nvm/v22/lib"),
            dir.path().join("nvm/v22/lib/node_modules"),
            dir.path().join("nvm/v22/lib/node_modules/@acme"),
            dir.path().join("nvm/v22/lib/node_modules/@acme/pi"),
            pkg_dist.clone(),
            agent.clone(),
        ] {
            fs::create_dir_all(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let fake_node = nvm_bin.join("node");
        write_exec(
            &fake_node,
            b"#!/bin/sh\nif [ \"$2\" = \"--version\" ]; then echo '1.8.0'; exit 0; fi\nexit 1\n",
        );
        // If probe_pi_host fell back to PATH's `node`, this script would print invalid semver and fail.
        let cli_js = pkg_dist.join("cli.js");
        write_exec(
            &cli_js,
            b"#!/usr/bin/env node\nconsole.log('WRONG_PATH_NODE');\n",
        );
        let pi_link = nvm_bin.join("pi");
        symlink(&cli_js, &pi_link).unwrap();

        assert_eq!(
            probe_pi_host(&pi_link, &agent).unwrap(),
            PiHostProbe {
                observed_version: "1.8.0".into(),
            }
        );
        assert!(inventory_profile_version_with_runtime(
            &fake_node,
            &cli_js,
            Instant::now() + Duration::from_secs(2)
        ));
    }
}
