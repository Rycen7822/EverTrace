//! Read-only parser and nearest-ancestor evaluator for Antigravity workspace trust:
//! - `<gemini_dir>/antigravity-cli/settings.json` (`trustedWorkspaces`)
//! - `<gemini_dir>/config/projects/*.json` (`projectResources.resources[].{gitFolder.folderUri, folderUri}`)
//!
//! Produces read-only host trust evidence only; never grants EverTrace repository
//! admission or bypasses `evertrace --admin repository` policy gates.

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    time::Instant,
};

use evertrace_codex::install::current_uid;
use serde_json::Value;

use crate::{
    SafeMetaError, check_safe_optional_dir_boundary, decode_file_uri, normalize_lexical_absolute,
    read_safe_optional_bounded_file,
};

const MAX_TRUST_FILE_BYTES: u64 = 1024 * 1024;
const MAX_PROJECT_FILES: usize = 512;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrustStoreError {
    InvalidFormat,
    UnsafePath,
    Oversize,
    Deadline,
    Io,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AgyTrustDecision {
    /// `cwd` or an ancestor appears in AGY's trusted workspaces or registered projects.
    Trusted,
    /// Neither `cwd` nor any ancestor appears in AGY trust sources (or sources are absent).
    Unknown,
}

impl AgyTrustDecision {
    pub const fn is_trusted(self) -> bool {
        matches!(self, Self::Trusted)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgyProjectTrustEvidence {
    pub decision: AgyTrustDecision,
    pub matched_path: Option<PathBuf>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AgyTrustStore {
    trusted_roots: BTreeSet<PathBuf>,
}

impl AgyTrustStore {
    pub fn parse_settings_json(bytes: &[u8]) -> Result<Self, TrustStoreError> {
        let root = parse_json_object(bytes)?;
        let mut store = Self::default();
        let Some(raw_list) = root.get("trustedWorkspaces") else {
            return Ok(store);
        };
        if raw_list.is_null() {
            return Ok(store);
        }
        let entries = raw_list.as_array().ok_or(TrustStoreError::InvalidFormat)?;
        for item in entries {
            let text = item.as_str().ok_or(TrustStoreError::InvalidFormat)?;
            if let Some(path) = normalize_lexical_absolute(text).or_else(|| decode_file_uri(text)) {
                store.trusted_roots.insert(path);
            }
        }
        Ok(store)
    }

    pub fn parse_project_json(bytes: &[u8]) -> Result<Vec<PathBuf>, TrustStoreError> {
        let root = parse_json_object(bytes)?;
        let Some(resources) = root
            .get("projectResources")
            .and_then(Value::as_object)
            .and_then(|obj| obj.get("resources"))
        else {
            return Ok(Vec::new());
        };
        if resources.is_null() {
            return Ok(Vec::new());
        }
        let items = resources.as_array().ok_or(TrustStoreError::InvalidFormat)?;
        let mut out = Vec::new();
        for item in items {
            let Some(obj) = item.as_object() else {
                continue;
            };
            if let Some(uri) = obj.get("folderUri").and_then(Value::as_str)
                && let Some(path) = decode_file_uri(uri)
            {
                out.push(path);
            }
            if let Some(uri) = obj
                .get("gitFolder")
                .and_then(Value::as_object)
                .and_then(|git| git.get("folderUri"))
                .and_then(Value::as_str)
                && let Some(path) = decode_file_uri(uri)
            {
                out.push(path);
            }
        }
        Ok(out)
    }

    pub fn read_from_gemini_dir(gemini_dir: &Path) -> Result<Self, TrustStoreError> {
        let dir_str = gemini_dir.to_str().ok_or(TrustStoreError::UnsafePath)?;
        let norm = normalize_lexical_absolute(dir_str).ok_or(TrustStoreError::UnsafePath)?;
        let cli_dir = norm.join("antigravity-cli");
        let config_dir = norm.join("config");
        Self::read_from_roots(Some(&cli_dir), Some(&config_dir))
    }

    pub fn read_from_roots(
        cli_dir: Option<&Path>,
        config_dir: Option<&Path>,
    ) -> Result<Self, TrustStoreError> {
        Self::read_from_roots_inner(cli_dir, config_dir, None)
    }

    pub fn read_from_roots_before(
        cli_dir: Option<&Path>,
        config_dir: Option<&Path>,
        deadline: Instant,
    ) -> Result<Self, TrustStoreError> {
        Self::read_from_roots_inner(cli_dir, config_dir, Some(deadline))
    }

    fn read_from_roots_inner(
        cli_dir: Option<&Path>,
        config_dir: Option<&Path>,
        deadline: Option<Instant>,
    ) -> Result<Self, TrustStoreError> {
        check_deadline(deadline)?;
        let uid = current_uid().map_err(|_| TrustStoreError::Io)?;
        let mut store = Self::default();
        if let Some(cli) = cli_dir {
            check_deadline(deadline)?;
            if let Some(bytes) = read_safe_optional_file(cli, &cli.join("settings.json"), uid)? {
                check_deadline(deadline)?;
                store.merge(Self::parse_settings_json(&bytes)?);
            }
        }
        if let Some(config) = config_dir {
            read_projects_dir(config, uid, deadline, &mut store)?;
        }
        Ok(store)
    }

    pub fn merge(&mut self, other: Self) {
        self.trusted_roots.extend(other.trusted_roots);
    }

    pub fn insert_trusted_path(&mut self, path: PathBuf) {
        self.trusted_roots.insert(path);
    }

    pub fn lookup(&self, cwd: &Path) -> Result<AgyProjectTrustEvidence, TrustStoreError> {
        let cwd_str = cwd.to_str().ok_or(TrustStoreError::UnsafePath)?;
        let normalized = normalize_lexical_absolute(cwd_str).ok_or(TrustStoreError::UnsafePath)?;
        for candidate in normalized.ancestors() {
            if self.trusted_roots.contains(candidate) {
                return Ok(AgyProjectTrustEvidence {
                    decision: AgyTrustDecision::Trusted,
                    matched_path: Some(candidate.to_path_buf()),
                });
            }
        }
        Ok(AgyProjectTrustEvidence {
            decision: AgyTrustDecision::Unknown,
            matched_path: None,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.trusted_roots.is_empty()
    }

    pub fn trusted_roots(&self) -> &BTreeSet<PathBuf> {
        &self.trusted_roots
    }
}

fn parse_json_object(bytes: &[u8]) -> Result<serde_json::Map<String, Value>, TrustStoreError> {
    if bytes.len() as u64 > MAX_TRUST_FILE_BYTES {
        return Err(TrustStoreError::Oversize);
    }
    crate::parse_json_object(bytes).ok_or(TrustStoreError::InvalidFormat)
}

fn check_safe_dir_if_present(dir: &Path, uid: u32) -> Result<bool, TrustStoreError> {
    check_safe_optional_dir_boundary(dir, &[uid])
        .map(|meta| meta.is_some())
        .map_err(map_read_file_err)
}

fn map_read_file_err(error: SafeMetaError) -> TrustStoreError {
    match error {
        SafeMetaError::InvalidType | SafeMetaError::InvalidPermissions => {
            TrustStoreError::UnsafePath
        }
        SafeMetaError::Oversize => TrustStoreError::Oversize,
        SafeMetaError::NotFound | SafeMetaError::Io => TrustStoreError::Io,
    }
}

fn read_safe_optional_file(
    parent_dir: &Path,
    file_path: &Path,
    uid: u32,
) -> Result<Option<Vec<u8>>, TrustStoreError> {
    if !check_safe_dir_if_present(parent_dir, uid)? {
        return Ok(None);
    }
    read_safe_optional_bounded_file(file_path, &[uid], MAX_TRUST_FILE_BYTES)
        .map(|opt| opt.map(|(bytes, _)| bytes))
        .map_err(map_read_file_err)
}

fn check_deadline(deadline: Option<Instant>) -> Result<(), TrustStoreError> {
    if deadline.is_some_and(|limit| Instant::now() >= limit) {
        return Err(TrustStoreError::Deadline);
    }
    Ok(())
}

fn read_projects_dir(
    config_dir: &Path,
    uid: u32,
    deadline: Option<Instant>,
    store: &mut AgyTrustStore,
) -> Result<(), TrustStoreError> {
    check_deadline(deadline)?;
    if !check_safe_dir_if_present(config_dir, uid)? {
        return Ok(());
    }
    let projects_dir = config_dir.join("projects");
    if !check_safe_dir_if_present(&projects_dir, uid)? {
        return Ok(());
    }
    let entries = fs::read_dir(&projects_dir).map_err(|_| TrustStoreError::Io)?;
    let mut json_count = 0usize;
    for entry_res in entries {
        check_deadline(deadline)?;
        let entry = entry_res.map_err(|_| TrustStoreError::Io)?;
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        json_count += 1;
        if json_count > MAX_PROJECT_FILES {
            return Err(TrustStoreError::Oversize);
        }
        let Some((bytes, _)) = read_safe_optional_bounded_file(&path, &[uid], MAX_TRUST_FILE_BYTES)
            .map_err(map_read_file_err)?
        else {
            return Err(TrustStoreError::Io);
        };
        check_deadline(deadline)?;
        for root in AgyTrustStore::parse_project_json(&bytes)? {
            store.trusted_roots.insert(root);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn mkdir_700(path: &Path) {
        fs::create_dir_all(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn nearest_ancestor_lookup_merges_settings_and_project_resources() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let gemini = dir.path().join(".gemini");
        let cli = gemini.join("antigravity-cli");
        let projects = gemini.join("config/projects");
        mkdir_700(&gemini);
        mkdir_700(&cli);
        mkdir_700(&gemini.join("config"));
        mkdir_700(&projects);

        let settings = cli.join("settings.json");
        fs::write(
            &settings,
            br#"{"trustedWorkspaces":["/work/root/","C:\\win\\ignored","file:///work/uri%20repo"]}"#,
        )
        .unwrap();
        fs::set_permissions(&settings, fs::Permissions::from_mode(0o600)).unwrap();

        let proj_a = projects.join("p1.json");
        fs::write(
            &proj_a,
            br#"{
                "id": "p1",
                "projectResources": {
                    "resources": [
                        {"gitFolder": {"folderUri": "file:///work/root/evertrace"}},
                        {"folderUri": "file:///work/other"},
                        {"folderUri": "file:///work/../escape"}
                    ]
                }
            }"#,
        )
        .unwrap();
        fs::set_permissions(&proj_a, fs::Permissions::from_mode(0o600)).unwrap();

        let store = AgyTrustStore::read_from_gemini_dir(&gemini).unwrap();
        let nearest = store
            .lookup(Path::new("/work/root/evertrace/crates"))
            .unwrap();
        assert_eq!(nearest.decision, AgyTrustDecision::Trusted);
        assert!(nearest.decision.is_trusted());
        assert_eq!(
            nearest.matched_path.as_deref(),
            Some(Path::new("/work/root/evertrace"))
        );

        let from_settings = store.lookup(Path::new("/work/uri repo/sub")).unwrap();
        assert_eq!(from_settings.decision, AgyTrustDecision::Trusted);
        assert_eq!(
            from_settings.matched_path.as_deref(),
            Some(Path::new("/work/uri repo"))
        );

        let from_folder = store.lookup(Path::new("/work/other")).unwrap();
        assert_eq!(from_folder.decision, AgyTrustDecision::Trusted);

        let unknown = store.lookup(Path::new("/untrusted/repo")).unwrap();
        assert_eq!(unknown.decision, AgyTrustDecision::Unknown);
        assert!(!unknown.decision.is_trusted());
        assert_eq!(unknown.matched_path, None);
    }

    #[test]
    fn read_rejects_symlinks_invalid_json_and_unsafe_lookup_paths() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let gemini = dir.path().join(".gemini");
        mkdir_700(&gemini);

        // Absent subdirectories yield an empty store without error.
        let empty = AgyTrustStore::read_from_gemini_dir(&gemini).unwrap();
        assert!(empty.is_empty());
        assert_eq!(
            empty.lookup(Path::new("/work/../escape")),
            Err(TrustStoreError::UnsafePath)
        );
        assert_eq!(
            empty.lookup(Path::new("relative")),
            Err(TrustStoreError::UnsafePath)
        );

        // Symlinked settings.json is rejected fail-closed.
        let cli = gemini.join("antigravity-cli");
        mkdir_700(&cli);
        let outside = dir.path().join("outside.json");
        fs::write(&outside, br#"{"trustedWorkspaces":["/work"]}"#).unwrap();
        symlink(&outside, cli.join("settings.json")).unwrap();
        assert_eq!(
            AgyTrustStore::read_from_gemini_dir(&gemini),
            Err(TrustStoreError::UnsafePath)
        );

        // Malformed settings JSON is rejected.
        assert_eq!(
            AgyTrustStore::parse_settings_json(br#"{"trustedWorkspaces":"not-array"}"#),
            Err(TrustStoreError::InvalidFormat)
        );
    }
}
