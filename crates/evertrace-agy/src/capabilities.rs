//! Antigravity (AGY) directory layout, host binary probing, and managed
//! `language_server` version resolution.

use std::{
    cmp::Ordering,
    ffi::OsStr,
    fs,
    io::{self, Read},
    os::{
        fd::OwnedFd,
        unix::{fs::MetadataExt, net::UnixStream},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use evertrace_codex::install::{
    InstallError, bounded_command_with_env, current_uid, package_metadata,
};

use crate::{
    AGY_PLUGIN_NAME, SafeMetaError, ancestors_are_real_dirs, check_safe_dir, check_safe_file,
    normalize_lexical_absolute,
};

const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_HELP_BYTES: usize = 32 * 1024;
const MAX_MANAGED_VERSIONS: usize = 256;
#[cfg(test)]
const BRAIN_APP_DATA_DIRS: [&str; 3] = ["antigravity", "antigravity-cli", "antigravity-ide"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AgyHostKind {
    Cli,
    LanguageServer,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgyHostProbe {
    pub host_kind: AgyHostKind,
    pub observed_version: String,
}

pub fn valid_agy_version(value: &str) -> bool {
    evertrace_pi::valid_pi_version(value)
}

pub fn default_gemini_dir(home: &Path) -> Result<PathBuf, InstallError> {
    let home_str = home.to_str().ok_or(InstallError::InvalidType)?;
    let normalized = normalize_lexical_absolute(home_str).ok_or(InstallError::InvalidType)?;
    Ok(normalized.join(".gemini"))
}

pub fn agy_gemini_dir_from_env(
    home: &Path,
    env_agy_home: Option<&OsStr>,
) -> Result<PathBuf, InstallError> {
    let home_str = home.to_str().ok_or(InstallError::InvalidType)?;
    let home_norm = normalize_lexical_absolute(home_str).ok_or(InstallError::InvalidType)?;
    let resolved = match env_agy_home {
        Some(raw) if !raw.is_empty() => {
            let text = raw.to_str().ok_or(InstallError::InvalidType)?;
            if text.chars().any(char::is_control) {
                return Err(InstallError::InvalidType);
            }
            if text == "~" {
                home_norm
            } else if let Some(rest) = text.strip_prefix("~/") {
                if rest.is_empty() {
                    home_norm
                } else {
                    home_norm.join(rest)
                }
            } else {
                PathBuf::from(text)
            }
        }
        _ => home_norm.join(".gemini"),
    };
    let resolved_str = resolved.to_str().ok_or(InstallError::InvalidType)?;
    normalize_lexical_absolute(resolved_str).ok_or(InstallError::InvalidType)
}

pub fn default_agy_config_dir(home: &Path) -> Result<PathBuf, InstallError> {
    Ok(default_gemini_dir(home)?.join("config"))
}

pub fn default_agy_plugin_dir(home: &Path) -> Result<PathBuf, InstallError> {
    Ok(default_agy_config_dir(home)?
        .join("plugins")
        .join(AGY_PLUGIN_NAME))
}

#[cfg(test)]
pub fn default_agy_brain_dirs(home: &Path) -> Result<Vec<PathBuf>, InstallError> {
    let gemini = default_gemini_dir(home)?;
    Ok(BRAIN_APP_DATA_DIRS
        .iter()
        .map(|app_dir| gemini.join(app_dir).join("brain"))
        .collect())
}

pub fn inventory_profile_version(pinned_executable: &Path, deadline: Instant) -> bool {
    if pinned_executable.file_name() == Some(OsStr::new("language_server")) {
        return bounded_command_combined(pinned_executable, &["--help"], deadline).is_ok_and(
            |(status, out)| matches!(status, 0 | 2) && has_language_server_help_marker(&out),
        );
    }
    bounded_command_with_env(pinned_executable, &["--version"], None, deadline)
        .is_ok_and(|(status, value)| status == 0 && valid_agy_version(value.trim()))
}

pub fn probe_agy_host(executable: &Path, config_dir: &Path) -> Result<AgyHostProbe, InstallError> {
    let canonical = validate_host_executable(executable)?;
    validate_config_dir_boundary(config_dir)?;
    let deadline = Instant::now() + DEFAULT_PROBE_TIMEOUT;

    if is_language_server_name(executable) {
        if canonical != executable {
            return Err(InstallError::InvalidType);
        }
        let uid = current_uid()?;
        let (server_dir, bin_dir, version) =
            parse_managed_language_server_path(executable).ok_or(InstallError::InvalidType)?;
        validate_safe_owned_dir(&server_dir, uid)?;
        validate_safe_owned_dir(&bin_dir, uid)?;
        let (status, help) = bounded_command_combined(executable, &["--help"], deadline)?;
        if !matches!(status, 0 | 2) || !has_language_server_help_marker(&help) {
            return Err(InstallError::InvalidType);
        }
        return Ok(AgyHostProbe {
            host_kind: AgyHostKind::LanguageServer,
            observed_version: version,
        });
    }

    if !valid_agy_cli_name(executable, &canonical) {
        return Err(InstallError::InvalidType);
    }
    let (ver_status, raw_version) =
        bounded_command_with_env(executable, &["--version"], None, deadline)?;
    let version = raw_version.trim();
    if ver_status != 0 || !valid_agy_version(version) {
        return Err(InstallError::InvalidType);
    }
    let (help_status, help) = bounded_command_combined(executable, &["--help"], deadline)?;
    if !matches!(help_status, 0 | 2) || !has_agy_cli_help_marker(&help) {
        return Err(InstallError::InvalidType);
    }
    Ok(AgyHostProbe {
        host_kind: AgyHostKind::Cli,
        observed_version: version.to_owned(),
    })
}

/// Safely resolves a pinned `<base>/.antigravity-server/bin/<semver>/language_server`
/// to the latest valid, owner-matching, non-symlink version under the same `bin/` root.
pub fn resolve_agy_managed_language_server(pinned: &Path, owner_uid: u32) -> Option<PathBuf> {
    let (server_dir, bin_dir, _) = parse_managed_language_server_path(pinned)?;
    if !ancestors_are_real_dirs(&bin_dir, false).ok()?
        || validate_safe_owned_dir(&server_dir, owner_uid).is_err()
        || validate_safe_owned_dir(&bin_dir, owner_uid).is_err()
    {
        return None;
    }
    let entries = fs::read_dir(&bin_dir).ok()?;
    let mut best: Option<(String, PathBuf)> = None;
    for (count, entry_result) in entries.enumerate() {
        if count >= MAX_MANAGED_VERSIONS {
            return None;
        }
        let Ok(entry) = entry_result else {
            continue;
        };
        let os_name = entry.file_name();
        let Some(ver_name) = os_name.to_str() else {
            continue;
        };
        let Some(exe) = validate_managed_language_server_entry(&bin_dir, ver_name, owner_uid)
        else {
            continue;
        };
        let replace = best
            .as_ref()
            .is_none_or(|(cur, _)| compare_semver(ver_name, cur) == Ordering::Greater);
        if replace {
            best = Some((ver_name.to_owned(), exe));
        }
    }
    best.map(|(_, path)| path)
}

/// Returns true when `candidate` is a valid managed `language_server` sibling in the
/// same `<base>/.antigravity-server/bin/` root as `pinned`.
pub fn is_agy_managed_language_server_match(
    pinned: &Path,
    candidate: &Path,
    owner_uid: u32,
) -> bool {
    let Some((server_dir, bin_dir, _)) = parse_managed_language_server_path(pinned) else {
        return false;
    };
    let Some((_, cand_bin_dir, cand_ver)) = parse_managed_language_server_path(candidate) else {
        return false;
    };
    if bin_dir != cand_bin_dir
        || !ancestors_are_real_dirs(&bin_dir, false).unwrap_or(false)
        || validate_safe_owned_dir(&server_dir, owner_uid).is_err()
        || validate_safe_owned_dir(&bin_dir, owner_uid).is_err()
    {
        return false;
    }
    validate_managed_language_server_entry(&bin_dir, &cand_ver, owner_uid)
        .is_some_and(|resolved| resolved == candidate)
}

fn validate_managed_language_server_entry(
    bin_dir: &Path,
    ver_name: &str,
    owner_uid: u32,
) -> Option<PathBuf> {
    if !valid_agy_version(ver_name) {
        return None;
    }
    let ver_dir = bin_dir.join(ver_name);
    validate_safe_owned_dir(&ver_dir, owner_uid).ok()?;
    let exe = ver_dir.join("language_server");
    let meta = check_safe_file(&exe, &[0, owner_uid]).ok()?;
    if meta.mode() & 0o111 == 0 {
        return None;
    }
    Some(exe)
}

pub(crate) fn parse_managed_language_server_path(
    path: &Path,
) -> Option<(PathBuf, PathBuf, String)> {
    let raw = path.to_str()?;
    let normalized = normalize_lexical_absolute(raw)?;
    if normalized != path || normalized.file_name() != Some(OsStr::new("language_server")) {
        return None;
    }
    let ver_dir = normalized.parent()?;
    let version = ver_dir.file_name()?.to_str()?;
    if !valid_agy_version(version) {
        return None;
    }
    let bin_dir = ver_dir.parent()?;
    if bin_dir.file_name() != Some(OsStr::new("bin")) {
        return None;
    }
    let server_dir = bin_dir.parent()?;
    if server_dir.file_name() != Some(OsStr::new(".antigravity-server")) {
        return None;
    }
    server_dir.parent()?;
    Some((
        server_dir.to_path_buf(),
        bin_dir.to_path_buf(),
        version.to_owned(),
    ))
}

fn validate_safe_owned_dir(dir: &Path, owner_uid: u32) -> Result<(), InstallError> {
    check_safe_dir(dir, &[0, owner_uid])
        .map(|_| ())
        .map_err(map_meta_err)
}

fn map_meta_err(error: SafeMetaError) -> InstallError {
    match error {
        SafeMetaError::InvalidType | SafeMetaError::Oversize => InstallError::InvalidType,
        SafeMetaError::InvalidPermissions => InstallError::InvalidPermissions,
        SafeMetaError::NotFound | SafeMetaError::Io => InstallError::Io,
    }
}

pub(crate) fn validate_host_executable(path: &Path) -> Result<PathBuf, InstallError> {
    let path_str = path.to_str().ok_or(InstallError::InvalidType)?;
    if normalize_lexical_absolute(path_str).as_deref() != Some(path) {
        return Err(InstallError::InvalidType);
    }
    let parent = path.parent().ok_or(InstallError::InvalidType)?;
    if !ancestors_are_real_dirs(parent, false).map_err(map_io)? {
        return Err(InstallError::InvalidType);
    }
    let uid = current_uid()?;
    validate_safe_owned_dir(parent, uid)?;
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

fn validate_config_dir_boundary(config_dir: &Path) -> Result<(), InstallError> {
    let dir_str = config_dir.to_str().ok_or(InstallError::InvalidType)?;
    if normalize_lexical_absolute(dir_str).is_none() {
        return Err(InstallError::InvalidType);
    }
    if !ancestors_are_real_dirs(config_dir, true).map_err(map_io)? {
        return Err(InstallError::InvalidType);
    }
    let uid = current_uid()?;
    match check_safe_dir(config_dir, &[uid]) {
        Ok(_) | Err(SafeMetaError::NotFound) => Ok(()),
        Err(error) => Err(map_meta_err(error)),
    }
}

fn is_language_server_name(path: &Path) -> bool {
    path.file_name() == Some(OsStr::new("language_server"))
}

fn valid_agy_cli_name(requested: &Path, canonical: &Path) -> bool {
    let is_other_host = |path: &Path| {
        path.file_name()
            .and_then(OsStr::to_str)
            .is_some_and(|name| {
                name == "codex"
                    || name.starts_with("codex-")
                    || name == "pi"
                    || name.starts_with("pi-")
            })
    };
    let is_agy = |path: &Path| {
        path.file_name()
            .and_then(OsStr::to_str)
            .is_some_and(|name| {
                name == "agy"
                    || name.starts_with("agy-")
                    || name.starts_with("agy_")
                    || name.starts_with("agy.")
            })
    };
    !is_other_host(requested)
        && !is_other_host(canonical)
        && (is_agy(requested) || is_agy(canonical))
}

fn has_agy_cli_help_marker(output: &str) -> bool {
    let lower = output.to_ascii_lowercase();
    lower.contains("agy")
        && (lower.contains("--conversation")
            || lower.contains("--add-dir")
            || lower.contains("antigravity"))
}

fn has_language_server_help_marker(output: &str) -> bool {
    output.contains("-app_data_dir")
        && (output.contains("antigravity") || output.contains("GeminiDir"))
}

/// Captures combined stdout and stderr from a local binary under a strict byte
/// and wall-clock budget (needed because Go's `flag` package prints `--help` to stderr).
fn bounded_command_combined(
    executable: &Path,
    arguments: &[&str],
    deadline: Instant,
) -> Result<(i32, String), InstallError> {
    let (mut reader, writer) = UnixStream::pair().map_err(map_io)?;
    if Instant::now() >= deadline {
        return Err(InstallError::ResourceExhausted);
    }
    reader.set_nonblocking(true).map_err(map_io)?;
    let stderr_writer = writer.try_clone().map_err(map_io)?;
    let stdout_fd: OwnedFd = writer.into();
    let stderr_fd: OwnedFd = stderr_writer.into();
    let mut command = Command::new(executable);
    command
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_fd))
        .stderr(Stdio::from(stderr_fd));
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
                    if bytes.len() > MAX_HELP_BYTES {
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
                        if bytes.len() > MAX_HELP_BYTES {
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

fn compare_semver(a: &str, b: &str) -> Ordering {
    fn split_semver(v: &str) -> (&str, Option<&str>) {
        let without_build = v.split_once('+').map_or(v, |(head, _)| head);
        match without_build.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (without_build, None),
        }
    }
    let (core_a, pre_a) = split_semver(a);
    let (core_b, pre_b) = split_semver(b);
    for (pa, pb) in core_a.split('.').zip(core_b.split('.')) {
        let ord = cmp_numeric_str(pa, pb);
        if ord != Ordering::Equal {
            return ord;
        }
    }
    match (pre_a, pre_b) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(pa), Some(pb)) => {
            let mut ia = pa.split('.');
            let mut ib = pb.split('.');
            loop {
                match (ia.next(), ib.next()) {
                    (Some(x), Some(y)) => {
                        let x_num = x.bytes().all(|byte| byte.is_ascii_digit());
                        let y_num = y.bytes().all(|byte| byte.is_ascii_digit());
                        let ord = match (x_num, y_num) {
                            (true, true) => cmp_numeric_str(x, y),
                            (true, false) => Ordering::Less,
                            (false, true) => Ordering::Greater,
                            (false, false) => x.cmp(y),
                        };
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                    (Some(_), None) => return Ordering::Greater,
                    (None, Some(_)) => return Ordering::Less,
                    (None, None) => return Ordering::Equal,
                }
            }
        }
    }
}

fn cmp_numeric_str(a: &str, b: &str) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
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

    fn mkdir_700(path: &Path) {
        fs::create_dir_all(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn default_paths_resolve_and_reject_traversal() {
        let home = Path::new("/home/tester");
        assert_eq!(
            default_gemini_dir(home).unwrap(),
            PathBuf::from("/home/tester/.gemini")
        );
        assert_eq!(
            default_agy_config_dir(home).unwrap(),
            PathBuf::from("/home/tester/.gemini/config")
        );
        assert_eq!(
            default_agy_plugin_dir(home).unwrap(),
            PathBuf::from("/home/tester/.gemini/config/plugins/evertrace")
        );
        assert_eq!(
            default_agy_brain_dirs(home).unwrap(),
            vec![
                PathBuf::from("/home/tester/.gemini/antigravity/brain"),
                PathBuf::from("/home/tester/.gemini/antigravity-cli/brain"),
                PathBuf::from("/home/tester/.gemini/antigravity-ide/brain"),
            ]
        );
        assert_eq!(
            agy_gemini_dir_from_env(home, Some(OsStr::new("~/alt-gemini/"))).unwrap(),
            PathBuf::from("/home/tester/alt-gemini")
        );
        assert!(default_gemini_dir(Path::new("relative")).is_err());
        assert!(default_gemini_dir(Path::new("/home/../escape")).is_err());
        assert!(agy_gemini_dir_from_env(home, Some(OsStr::new("~/../escape"))).is_err());
    }

    #[test]
    fn probe_agy_host_handles_cli_and_language_server_and_rejects_foreign_binaries() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let bin = dir.path().join("bin");
        let cfg = dir.path().join(".gemini/config");
        mkdir_700(&bin);
        mkdir_700(&dir.path().join(".gemini"));
        mkdir_700(&cfg);

        let agy = bin.join("agy");
        write_exec(
            &agy,
            concat!(
                "#!/bin/sh\n",
                "if [ \"$1\" = \"--version\" ]; then echo '1.5.26'; exit 0; fi\n",
                "if [ \"$1\" = \"--help\" ]; then echo 'Usage of agy:\n  --conversation' >&2; exit 0; fi\n",
                "exit 1\n"
            )
            .as_bytes(),
        );
        assert_eq!(
            probe_agy_host(&agy, &cfg).unwrap(),
            AgyHostProbe {
                host_kind: AgyHostKind::Cli,
                observed_version: "1.5.26".into(),
            }
        );

        let fake_other = bin.join("agy-fake");
        write_exec(
            &fake_other,
            b"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo '1.0.0'; exit 0; fi\necho 'unrelated'\n",
        );
        assert_eq!(
            probe_agy_host(&fake_other, &cfg),
            Err(InstallError::InvalidType)
        );

        let srv_root = dir.path().join(".antigravity-server");
        let srv_bin = srv_root.join("bin");
        let ver_dir = srv_bin.join("2.38.0");
        mkdir_700(&srv_root);
        mkdir_700(&srv_bin);
        mkdir_700(&ver_dir);
        let ls = ver_dir.join("language_server");
        write_exec(
            &ls,
            concat!(
                "#!/bin/sh\n",
                "if [ \"$1\" = \"--help\" ]; then\n",
                "  echo 'Usage of language_server:\n  -app_data_dir=\"antigravity-ide\": GeminiDir' >&2\n",
                "  exit 2\n",
                "fi\n",
                "exit 1\n"
            )
            .as_bytes(),
        );
        assert_eq!(
            probe_agy_host(&ls, &cfg).unwrap(),
            AgyHostProbe {
                host_kind: AgyHostKind::LanguageServer,
                observed_version: "2.38.0".into(),
            }
        );
        assert!(inventory_profile_version(
            &ls,
            Instant::now() + Duration::from_secs(2)
        ));

        let ls_link = ver_dir.join("language_server_link");
        symlink(&ls, &ls_link).unwrap();
        assert_eq!(
            probe_agy_host(&ls_link, &cfg),
            Err(InstallError::InvalidType)
        );
    }

    #[test]
    fn resolve_managed_language_server_picks_latest_semver_and_rejects_unsafe_entries() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let uid = current_uid().unwrap();
        let srv = dir.path().join(".antigravity-server");
        let bin = srv.join("bin");
        mkdir_700(&srv);
        mkdir_700(&bin);

        for ver in ["2.9.0", "2.38.0-rc.1", "2.38.0", "not-semver"] {
            let vdir = bin.join(ver);
            mkdir_700(&vdir);
            write_exec(&vdir.join("language_server"), b"#!/bin/sh\nexit 0\n");
        }
        // World-writable newer version must be skipped.
        let unsafe_vdir = bin.join("9.0.0");
        mkdir_700(&unsafe_vdir);
        let unsafe_exe = unsafe_vdir.join("language_server");
        write_exec(&unsafe_exe, b"#!/bin/sh\nexit 0\n");
        fs::set_permissions(&unsafe_exe, fs::Permissions::from_mode(0o777)).unwrap();

        // Symlink newer version must be skipped.
        let link_vdir = bin.join("8.0.0");
        mkdir_700(&link_vdir);
        symlink(
            bin.join("2.38.0/language_server"),
            link_vdir.join("language_server"),
        )
        .unwrap();

        let pinned = bin.join("2.9.0/language_server");
        let resolved = resolve_agy_managed_language_server(&pinned, uid).unwrap();
        assert_eq!(resolved, bin.join("2.38.0/language_server"));
        assert!(is_agy_managed_language_server_match(
            &pinned, &resolved, uid
        ));
        assert!(!is_agy_managed_language_server_match(
            &pinned,
            &unsafe_exe,
            uid
        ));
        assert_eq!(
            resolve_agy_managed_language_server(Path::new("/usr/bin/language_server"), uid),
            None
        );
    }
}
