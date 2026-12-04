use std::path::{Path, PathBuf};

use evertrace_codex::{binding::valid_lexical_absolute_path, install::InstallError};
use sha2::{Digest, Sha256};

pub const MANAGED_EXTENSION_MARKER: &str = "// EVERTRACE-MANAGED-PI-EXTENSION v1";

const EXTENSION_TEMPLATE: &str = include_str!("../assets/evertrace_pi_extension.ts");
const HOOK_LINE_PREFIX: &str = "const EVERTRACE_HOOK_EXECUTABLE: string = ";
const SNAPSHOT_LINE_PREFIX: &str = "const EVERTRACE_RUNTIME_SNAPSHOT: string = ";
const HOOK_PLACEHOLDER: &str = "\"__EVERTRACE_HOOK_EXECUTABLE__\"";
const SNAPSHOT_PLACEHOLDER: &str = "\"__EVERTRACE_RUNTIME_SNAPSHOT__\"";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagedExtensionMetadata {
    pub hook_executable: PathBuf,
    pub runtime_snapshot: PathBuf,
    pub sha256: String,
}

pub fn render_managed_extension(
    hook_executable: &Path,
    runtime_snapshot: &Path,
) -> Result<Vec<u8>, InstallError> {
    let hook_str = hook_executable.to_str().ok_or(InstallError::InvalidType)?;
    let snapshot_str = runtime_snapshot.to_str().ok_or(InstallError::InvalidType)?;
    if !valid_lexical_absolute_path(hook_str) || !valid_lexical_absolute_path(snapshot_str) {
        return Err(InstallError::InvalidType);
    }
    if EXTENSION_TEMPLATE.matches(HOOK_PLACEHOLDER).count() != 1
        || EXTENSION_TEMPLATE.matches(SNAPSHOT_PLACEHOLDER).count() != 1
    {
        return Err(InstallError::InvalidType);
    }
    let hook_literal = serde_json::to_string(hook_str).map_err(|_| InstallError::InvalidType)?;
    let snapshot_literal =
        serde_json::to_string(snapshot_str).map_err(|_| InstallError::InvalidType)?;
    let rendered = EXTENSION_TEMPLATE
        .replacen(HOOK_PLACEHOLDER, &hook_literal, 1)
        .replacen(SNAPSHOT_PLACEHOLDER, &snapshot_literal, 1);
    Ok(rendered.into_bytes())
}

pub fn has_managed_extension_marker(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|text| text.lines().next())
        .is_some_and(|line| line == MANAGED_EXTENSION_MARKER)
}

pub fn extension_sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub fn parse_managed_extension(bytes: &[u8]) -> Result<ManagedExtensionMetadata, InstallError> {
    let text = std::str::from_utf8(bytes).map_err(|_| InstallError::InvalidType)?;
    if text.lines().next() != Some(MANAGED_EXTENSION_MARKER) {
        return Err(InstallError::InvalidType);
    }
    let hook_executable = extract_string_const(text, HOOK_LINE_PREFIX)?;
    let runtime_snapshot = extract_string_const(text, SNAPSHOT_LINE_PREFIX)?;
    let expected = render_managed_extension(&hook_executable, &runtime_snapshot)?;
    let actual_hash = extension_sha256(bytes);
    if actual_hash != extension_sha256(&expected) || bytes != expected.as_slice() {
        return Err(InstallError::InvalidType);
    }
    Ok(ManagedExtensionMetadata {
        hook_executable,
        runtime_snapshot,
        sha256: actual_hash,
    })
}

pub fn verify_managed_extension(
    bytes: &[u8],
    expected_hook_executable: &Path,
    expected_runtime_snapshot: &Path,
) -> Result<String, InstallError> {
    let metadata = parse_managed_extension(bytes)?;
    if metadata.hook_executable != expected_hook_executable
        || metadata.runtime_snapshot != expected_runtime_snapshot
    {
        return Err(InstallError::InvalidType);
    }
    Ok(metadata.sha256)
}

fn extract_string_const(text: &str, prefix: &str) -> Result<PathBuf, InstallError> {
    let mut matches = text.lines().filter_map(|line| {
        line.strip_prefix(prefix)
            .and_then(|rest| rest.strip_suffix(';'))
    });
    let raw_literal = matches.next().ok_or(InstallError::InvalidType)?;
    if matches.next().is_some() {
        return Err(InstallError::InvalidType);
    }
    let value: String = serde_json::from_str(raw_literal).map_err(|_| InstallError::InvalidType)?;
    if !valid_lexical_absolute_path(&value) {
        return Err(InstallError::InvalidType);
    }
    Ok(PathBuf::from(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_is_compact_zero_third_party_deps_and_zero_recall_cue() {
        assert!(EXTENSION_TEMPLATE.lines().count() < 220);
        assert!(
            EXTENSION_TEMPLATE
                .lines()
                .all(|line| line.chars().count() <= 150)
        );
        assert!(EXTENSION_TEMPLATE.starts_with(MANAGED_EXTENSION_MARKER));
        for line in EXTENSION_TEMPLATE.lines() {
            if line.trim_start().starts_with("import ") {
                assert!(
                    line.contains("\"node:"),
                    "unexpected non-node import: {line}"
                );
            }
        }
        assert!(!EXTENSION_TEMPLATE.contains("additionalContext"));
        assert!(!EXTENSION_TEMPLATE.contains("customType"));
        assert!(!EXTENSION_TEMPLATE.contains("systemPrompt"));
    }

    #[test]
    fn render_parse_and_tamper_detection_verify_sha256() {
        let hook = Path::new("/opt/evertrace/bin/evertrace-hook");
        let snapshot = Path::new("/var/lib/evertrace/runtime/hook-runtime-v1.json");
        let rendered = render_managed_extension(hook, snapshot).unwrap();
        assert!(has_managed_extension_marker(&rendered));

        let parsed = parse_managed_extension(&rendered).unwrap();
        assert_eq!(parsed.hook_executable, hook);
        assert_eq!(parsed.runtime_snapshot, snapshot);
        assert_eq!(
            verify_managed_extension(&rendered, hook, snapshot).unwrap(),
            parsed.sha256
        );

        let mut tampered = rendered;
        tampered.extend_from_slice(b"\n// user edit\n");
        assert_eq!(
            parse_managed_extension(&tampered),
            Err(InstallError::InvalidType)
        );
        assert!(render_managed_extension(Path::new("relative/hook"), snapshot).is_err());
    }
}
