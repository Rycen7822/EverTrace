#![forbid(unsafe_code)]
#![deny(warnings)]

//! Antigravity (AGY) local adapter capabilities, trust, recovery, hook protocol,
//! and session import boundaries.

pub mod capabilities;
pub mod hook_protocol;
pub mod install;
pub mod inventory;
pub mod recovery;
pub mod session_import;
pub mod trust;

use std::{
    fs,
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

pub(crate) use evertrace_codex::binding::normalize_lexical_absolute;

pub const AGY_LOCAL_MANIFEST_ID: &str = "agy_local_v1";
pub const AGY_ELIGIBLE_EVENT_MANIFEST: &str = "agy_host_events_v1";
pub const AGY_SESSION_LAYOUT_REVISION: &str = "agy_transcript_jsonl_v1";
pub const AGY_SOURCE_FORMAT: &str = "agy_transcript_jsonl_v1";
pub const AGY_IDENTITY_DOMAIN: &str = "agy-transcript-jsonl-v1";
pub const AGY_HOOK_IDENTITY_DOMAIN: &str = "agy-hook-delivery-v1";
pub const AGY_PLUGIN_NAME: &str = "evertrace";
pub const AGY_MCP_SERVER_KEY: &str = "memory";
pub const AGY_MCP_SERVER_NAME: &str = "evertrace_memory";
pub const AGY_MANAGED_HOOK_KEY: &str = "evertrace-managed";

pub use capabilities::{
    AgyHostKind, AgyHostProbe, agy_gemini_dir_from_env, inventory_profile_version_for_kind,
    is_agy_managed_language_server_match, probe_agy_host, probe_agy_host_with_deadline,
    resolve_agy_managed_language_servers, valid_agy_version,
};

/// Safely decodes a local `file://` URI into a normalized lexical absolute path,
/// rejecting remote hosts, query/fragment components, and raw or percent-encoded
/// path traversal segments.
pub(crate) fn decode_file_uri(raw: &str) -> Option<PathBuf> {
    if raw.is_empty()
        || raw.len() > 4096
        || raw.chars().any(char::is_control)
        || raw.contains('?')
        || raw.contains('#')
        || raw.contains('\\')
    {
        return None;
    }
    let rest = raw.strip_prefix("file://")?;
    let raw_path = if rest.starts_with("localhost/") {
        &rest["localhost".len()..]
    } else if rest.starts_with('/') {
        rest
    } else {
        return None;
    };
    if !raw_path.starts_with('/') || has_unsafe_uri_escapes(raw_path) {
        return None;
    }
    for segment in raw_path.split('/') {
        let lower = segment.to_ascii_lowercase();
        let unescaped_dots = lower.replace("%2e", ".");
        if matches!(unescaped_dots.as_str(), "." | "..") {
            return None;
        }
    }
    let parsed = url::Url::parse(raw).ok()?;
    if parsed.scheme() != "file"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || !(parsed.host().is_none() || parsed.host_str() == Some("localhost"))
    {
        return None;
    }
    let file_path = parsed.to_file_path().ok()?;
    normalize_lexical_absolute(file_path.to_str()?)
}

fn has_unsafe_uri_escapes(raw_path: &str) -> bool {
    for (i, &byte) in raw_path.as_bytes().iter().enumerate() {
        if byte == b'%' {
            let Some(hex) = raw_path.get(i + 1..i + 3) else {
                return true;
            };
            let Ok(decoded) = u8::from_str_radix(hex, 16) else {
                return true;
            };
            if decoded == 0 || decoded == b'/' || decoded == b'\\' || decoded.is_ascii_control() {
                return true;
            }
        }
    }
    false
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SafeMetaError {
    NotFound,
    InvalidType,
    InvalidPermissions,
    Oversize,
    Io,
}

fn validate_owner_and_mode(meta: &fs::Metadata, allowed_uids: &[u32]) -> Result<(), SafeMetaError> {
    if !allowed_uids.contains(&meta.uid()) || meta.mode() & 0o022 != 0 {
        return Err(SafeMetaError::InvalidPermissions);
    }
    Ok(())
}

pub(crate) fn validate_safe_dir_meta(
    meta: &fs::Metadata,
    allowed_uids: &[u32],
) -> Result<(), SafeMetaError> {
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(SafeMetaError::InvalidType);
    }
    validate_owner_and_mode(meta, allowed_uids)
}

pub(crate) fn check_safe_dir(
    path: &Path,
    allowed_uids: &[u32],
) -> Result<fs::Metadata, SafeMetaError> {
    let meta = fs::symlink_metadata(path).map_err(map_meta_io)?;
    validate_safe_dir_meta(&meta, allowed_uids)?;
    Ok(meta)
}

pub(crate) fn validate_safe_file_meta(
    meta: &fs::Metadata,
    allowed_uids: &[u32],
) -> Result<(), SafeMetaError> {
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(SafeMetaError::InvalidType);
    }
    validate_owner_and_mode(meta, allowed_uids)
}

pub(crate) fn check_safe_file(
    path: &Path,
    allowed_uids: &[u32],
) -> Result<fs::Metadata, SafeMetaError> {
    let meta = fs::symlink_metadata(path).map_err(map_meta_io)?;
    validate_safe_file_meta(&meta, allowed_uids)?;
    Ok(meta)
}

fn same_file_snapshot(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.len() == b.len()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
}

pub(crate) fn read_safe_optional_bounded_file(
    path: &Path,
    allowed_uids: &[u32],
    max_bytes: u64,
) -> Result<Option<(Vec<u8>, fs::Metadata)>, SafeMetaError> {
    let flags =
        (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::CLOEXEC)
            .bits() as i32;
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) if error.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) => {
            return Err(SafeMetaError::InvalidType);
        }
        Err(_) => return Err(SafeMetaError::Io),
    };
    let before = file.metadata().map_err(map_meta_io)?;
    validate_safe_file_meta(&before, allowed_uids)?;
    if before.len() > max_bytes {
        return Err(SafeMetaError::Oversize);
    }
    let mut bytes = Vec::with_capacity(usize::try_from(before.len()).unwrap_or(0));
    (&file)
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| SafeMetaError::Io)?;
    if bytes.len() as u64 > max_bytes {
        return Err(SafeMetaError::Oversize);
    }
    let after_fd = file.metadata().map_err(map_meta_io)?;
    let after_path = check_safe_file(path, allowed_uids)?;
    if !same_file_snapshot(&before, &after_fd)
        || !same_file_snapshot(&before, &after_path)
        || bytes.len() as u64 != before.len()
    {
        return Err(SafeMetaError::InvalidType);
    }
    Ok(Some((bytes, before)))
}

fn map_meta_io(error: io::Error) -> SafeMetaError {
    if error.kind() == io::ErrorKind::NotFound {
        SafeMetaError::NotFound
    } else {
        SafeMetaError::Io
    }
}

pub(crate) fn ancestors_are_real_dirs(path: &Path, allow_missing: bool) -> io::Result<bool> {
    for ancestor in path.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
            Ok(_) => return Ok(false),
            Err(error) if allow_missing && error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(true)
}

pub(crate) fn check_safe_optional_dir_boundary(
    dir: &Path,
    allowed_uids: &[u32],
) -> Result<Option<fs::Metadata>, SafeMetaError> {
    let dir_str = dir.to_str().ok_or(SafeMetaError::InvalidType)?;
    if normalize_lexical_absolute(dir_str).is_none() {
        return Err(SafeMetaError::InvalidType);
    }
    if !ancestors_are_real_dirs(dir, true).map_err(|_| SafeMetaError::Io)? {
        return Err(SafeMetaError::InvalidType);
    }
    match check_safe_dir(dir, allowed_uids) {
        Ok(meta) => Ok(Some(meta)),
        Err(SafeMetaError::NotFound) => Ok(None),
        Err(error) => Err(error),
    }
}

pub(crate) fn non_empty(value: Option<String>) -> Option<String> {
    value.filter(|text| !text.is_empty())
}

pub(crate) fn parse_json_object(
    bytes: &[u8],
) -> Option<serde_json::Map<String, serde_json::Value>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    serde_json::from_str::<serde_json::Value>(text)
        .ok()?
        .as_object()
        .cloned()
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::{fs, os::unix::fs::PermissionsExt, path::Path};

    pub const AGY_CLI_STUB: &[u8] = concat!(
        "#!/bin/sh\n",
        "if [ \"$1\" = \"--version\" ]; then echo '1.5.26'; exit 0; fi\n",
        "if [ \"$1\" = \"--help\" ]; then echo 'Usage of agy:\n  --conversation' >&2; exit 0; fi\n",
        "exit 1\n"
    )
    .as_bytes();

    pub const LS_STUB: &[u8] = concat!(
        "#!/bin/sh\n",
        "if [ \"$1\" = \"--help\" ]; then\n",
        "  echo 'Usage of language_server:\n  -app_data_dir=\"antigravity-ide\": GeminiDir' >&2\n",
        "  exit 2\n",
        "fi\n",
        "exit 1\n"
    )
    .as_bytes();

    pub fn mkdir_700(path: &Path) {
        fs::create_dir_all(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    pub fn write_600(path: &Path, content: &[u8]) {
        fs::write(path, content).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    pub fn write_exec(path: &Path, script: &[u8]) {
        fs::write(path, script).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_file_uri_handles_valid_uris_and_blocks_traversal_and_remote_hosts() {
        assert_eq!(
            decode_file_uri("file:///home/u/repo/"),
            Some(PathBuf::from("/home/u/repo"))
        );
        assert_eq!(
            decode_file_uri("file://localhost/home/u/my%20repo"),
            Some(PathBuf::from("/home/u/my repo"))
        );
        assert_eq!(
            decode_file_uri("file:///home/u/%E4%B8%AD%E6%96%87/.agents"),
            Some(PathBuf::from("/home/u/中文/.agents"))
        );
        for bad in [
            "",
            "/home/u/repo",
            "http://example.com/home/u/repo",
            "file://evil.example/home/u/repo",
            "file:///home/u/../secret",
            "file:///home/u/%2e%2e/secret",
            "file:///home/u/%2E./secret",
            "file:///home/u/./repo",
            "file:///home/u/a%2fb",
            "file:///home/u/a%5cb",
            "file:///home/u/..\\secret",
            "file:///home/u/a%00b",
            "file:///home/u/repo?query=1",
            "file:///home/u/repo#frag",
            "file:///home/u/repo%2",
        ] {
            assert_eq!(decode_file_uri(bad), None, "expected rejection: {bad}");
        }
    }
}
