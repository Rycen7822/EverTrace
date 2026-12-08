//! Antigravity (AGY) directory layout, host binary probing, and managed
//! `language_server` version resolution.

use std::{
    cmp::Ordering,
    ffi::OsStr,
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use evertrace_codex::install::{
    InstallError, bounded_command_combined, bounded_command_with_env, current_uid,
    resolve_home_dir_from_env, validate_host_executable, validate_optional_user_dir,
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
    resolve_home_dir_from_env(home, None, Path::new(".gemini"))
}

pub fn agy_gemini_dir_from_env(
    home: &Path,
    env_agy_home: Option<&OsStr>,
) -> Result<PathBuf, InstallError> {
    resolve_home_dir_from_env(home, env_agy_home, Path::new(".gemini"))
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
    let kind = if is_language_server_name(pinned_executable) {
        AgyHostKind::LanguageServer
    } else {
        AgyHostKind::Cli
    };
    inventory_profile_version_for_kind(pinned_executable, kind, deadline)
}

pub fn inventory_profile_version_for_kind(
    executable: &Path,
    kind: AgyHostKind,
    deadline: Instant,
) -> bool {
    match kind {
        AgyHostKind::LanguageServer => {
            bounded_command_combined(executable, &["--help"], MAX_HELP_BYTES, deadline).is_ok_and(
                |(status, out)| matches!(status, 0 | 2) && has_language_server_help_marker(&out),
            )
        }
        AgyHostKind::Cli => bounded_command_with_env(executable, &["--version"], None, deadline)
            .is_ok_and(|(status, value)| status == 0 && valid_agy_version(value.trim())),
    }
}

pub fn probe_agy_host(executable: &Path, config_dir: &Path) -> Result<AgyHostProbe, InstallError> {
    probe_agy_host_with_deadline(
        executable,
        config_dir,
        Instant::now() + DEFAULT_PROBE_TIMEOUT,
    )
}

pub fn probe_agy_host_with_deadline(
    executable: &Path,
    config_dir: &Path,
    deadline: Instant,
) -> Result<AgyHostProbe, InstallError> {
    let canonical = validate_host_executable(executable)?;
    validate_optional_user_dir(config_dir)?;

    if is_language_server_name(executable) {
        if canonical != executable {
            return Err(InstallError::InvalidType);
        }
        let uid = current_uid()?;
        let (server_dir, bin_dir, version) =
            parse_managed_language_server_path(executable).ok_or(InstallError::InvalidType)?;
        validate_safe_owned_dir(&server_dir, uid)?;
        validate_safe_owned_dir(&bin_dir, uid)?;
        let (status, help) =
            bounded_command_combined(executable, &["--help"], MAX_HELP_BYTES, deadline)?;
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
    let (help_status, help) =
        bounded_command_combined(executable, &["--help"], MAX_HELP_BYTES, deadline)?;
    if !matches!(help_status, 0 | 2) || !has_agy_cli_help_marker(&help) {
        return Err(InstallError::InvalidType);
    }
    Ok(AgyHostProbe {
        host_kind: AgyHostKind::Cli,
        observed_version: version.to_owned(),
    })
}

/// Lists all valid, owner-matching, non-symlink managed `language_server` versions
/// under the same `<base>/.antigravity-server/bin/` root, ordered newest semver first.
pub fn resolve_agy_managed_language_servers(pinned: &Path, owner_uid: u32) -> Vec<PathBuf> {
    let Some(bin_dir) = verified_managed_server_bin_dir(pinned, owner_uid) else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(&bin_dir) else {
        return Vec::new();
    };
    let mut candidates: Vec<(String, PathBuf)> = Vec::new();
    for (count, entry_result) in entries.enumerate() {
        if count >= MAX_MANAGED_VERSIONS {
            return Vec::new();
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
        candidates.push((ver_name.to_owned(), exe));
    }
    candidates.sort_by(|(a, _), (b, _)| compare_semver(b, a).then_with(|| b.cmp(a)));
    candidates.into_iter().map(|(_, path)| path).collect()
}

/// Safely resolves a pinned `<base>/.antigravity-server/bin/<semver>/language_server`
/// to the latest valid, owner-matching, non-symlink version under the same `bin/` root.
pub fn resolve_agy_managed_language_server(pinned: &Path, owner_uid: u32) -> Option<PathBuf> {
    resolve_agy_managed_language_servers(pinned, owner_uid)
        .into_iter()
        .next()
}

/// Returns true when `candidate` is a valid managed `language_server` sibling in the
/// same `<base>/.antigravity-server/bin/` root as `pinned`.
pub fn is_agy_managed_language_server_match(
    pinned: &Path,
    candidate: &Path,
    owner_uid: u32,
) -> bool {
    let Some(bin_dir) = verified_managed_server_bin_dir(pinned, owner_uid) else {
        return false;
    };
    let Some((_, cand_bin_dir, cand_ver)) = parse_managed_language_server_path(candidate) else {
        return false;
    };
    if bin_dir != cand_bin_dir {
        return false;
    }
    validate_managed_language_server_entry(&bin_dir, &cand_ver, owner_uid)
        .is_some_and(|resolved| resolved == candidate)
}

fn verified_managed_server_bin_dir(pinned: &Path, owner_uid: u32) -> Option<PathBuf> {
    let (server_dir, bin_dir, _) = parse_managed_language_server_path(pinned)?;
    if !ancestors_are_real_dirs(&bin_dir, false).ok()?
        || validate_safe_owned_dir(&server_dir, owner_uid).is_err()
        || validate_safe_owned_dir(&bin_dir, owner_uid).is_err()
    {
        return None;
    }
    Some(bin_dir)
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
                    || evertrace_pi::capabilities::is_pi_executable_basename(name)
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

        // Symlink named `agy` pointing to a Pi basename (`pi_custom`) must be rejected by AGY probe.
        let pi_custom = bin.join("pi_custom");
        write_exec(
            &pi_custom,
            concat!(
                "#!/bin/sh\n",
                "if [ \"$1\" = \"--version\" ]; then echo '1.5.26'; exit 0; fi\n",
                "if [ \"$1\" = \"--help\" ]; then echo 'Usage of agy:\n  --conversation' >&2; exit 0; fi\n",
                "exit 1\n"
            )
            .as_bytes(),
        );
        let agy_to_pi = bin.join("agy-pi-link");
        symlink(&pi_custom, &agy_to_pi).unwrap();
        assert_eq!(
            probe_agy_host(&agy_to_pi, &cfg),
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
        assert_eq!(
            resolve_agy_managed_language_servers(&pinned, uid),
            vec![
                bin.join("2.38.0/language_server"),
                bin.join("2.38.0-rc.1/language_server"),
                bin.join("2.9.0/language_server"),
            ]
        );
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
