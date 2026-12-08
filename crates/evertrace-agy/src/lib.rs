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
    fs, io,
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
};

use evertrace_codex::binding::valid_lexical_absolute_path;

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
    AgyHostKind, AgyHostProbe, agy_gemini_dir_from_env, default_agy_brain_dirs,
    default_agy_config_dir, default_agy_plugin_dir, default_gemini_dir, inventory_profile_version,
    is_agy_managed_language_server_match, probe_agy_host, resolve_agy_managed_language_server,
    valid_agy_version,
};

pub(crate) fn normalize_lexical_absolute(raw: &str) -> Option<PathBuf> {
    if !valid_lexical_absolute_path(raw)
        || raw.split('/').any(|segment| matches!(segment, "." | ".."))
    {
        return None;
    }
    let mut normalized = PathBuf::new();
    for component in Path::new(raw).components() {
        match component {
            Component::RootDir | Component::Prefix(_) | Component::Normal(_) => {
                normalized.push(component.as_os_str());
            }
            Component::CurDir | Component::ParentDir => return None,
        }
    }
    Some(normalized)
}

/// Safely decodes a local `file://` URI into a normalized lexical absolute path,
/// rejecting remote hosts, query/fragment components, and raw or percent-encoded
/// path traversal segments.
pub(crate) fn decode_file_uri(raw: &str) -> Option<PathBuf> {
    if raw.is_empty()
        || raw.len() > 4096
        || raw.chars().any(char::is_control)
        || raw.contains('?')
        || raw.contains('#')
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
    Io,
}

pub(crate) fn check_safe_dir(
    path: &Path,
    allowed_uids: &[u32],
) -> Result<fs::Metadata, SafeMetaError> {
    let meta = fs::symlink_metadata(path).map_err(map_meta_io)?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(SafeMetaError::InvalidType);
    }
    if !allowed_uids.contains(&meta.uid()) || meta.mode() & 0o022 != 0 {
        return Err(SafeMetaError::InvalidPermissions);
    }
    Ok(meta)
}

pub(crate) fn check_safe_file(
    path: &Path,
    allowed_uids: &[u32],
) -> Result<fs::Metadata, SafeMetaError> {
    let meta = fs::symlink_metadata(path).map_err(map_meta_io)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(SafeMetaError::InvalidType);
    }
    if !allowed_uids.contains(&meta.uid()) || meta.mode() & 0o022 != 0 {
        return Err(SafeMetaError::InvalidPermissions);
    }
    Ok(meta)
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
            "file:///home/u/a%00b",
            "file:///home/u/repo?query=1",
            "file:///home/u/repo#frag",
            "file:///home/u/repo%2",
        ] {
            assert_eq!(decode_file_uri(bad), None, "expected rejection: {bad}");
        }
    }
}
