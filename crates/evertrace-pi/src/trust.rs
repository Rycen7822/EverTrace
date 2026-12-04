//! Read-only parser and nearest-ancestor evaluator for Pi's `<agent_dir>/trust.json`.
//!
//! This module only produces read-only host trust evidence for Pi's own project-local
//! `.pi/` assets. It never grants EverTrace repository admission or bypasses
//! `evertrace --admin repository` policy gates.

use std::{
    collections::BTreeMap,
    fs, io,
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
};

use evertrace_codex::install::current_uid;
use serde_json::Value;

const MAX_TRUST_FILE_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrustStoreError {
    InvalidFormat,
    UnsafePath,
    Oversize,
    Io,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PiTrustDecision {
    /// Explicit `true` on `cwd` or its nearest decided ancestor.
    ExplicitTrue,
    /// Explicit `false` on `cwd` or its nearest decided ancestor.
    ExplicitFalse,
    /// `cwd` or an ancestor carries an explicit `null` marker and no ancestor is `true`/`false`.
    ExplicitNull,
    /// Neither `cwd` nor any ancestor appears in `trust.json` (or `trust.json` is absent).
    Absent,
}

impl PiTrustDecision {
    pub const fn is_trusted(self) -> bool {
        matches!(self, Self::ExplicitTrue)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PiProjectTrustEvidence {
    pub decision: PiTrustDecision,
    pub matched_path: Option<PathBuf>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PiTrustStore {
    entries: BTreeMap<PathBuf, Option<bool>>,
}

impl PiTrustStore {
    pub fn parse(bytes: &[u8]) -> Result<Self, TrustStoreError> {
        if bytes.len() as u64 > MAX_TRUST_FILE_BYTES {
            return Err(TrustStoreError::Oversize);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| TrustStoreError::InvalidFormat)?;
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let parsed: Value =
            serde_json::from_str(text).map_err(|_| TrustStoreError::InvalidFormat)?;
        let object = parsed.as_object().ok_or(TrustStoreError::InvalidFormat)?;

        let mut entries = BTreeMap::new();
        for (raw_key, value) in object {
            let decision = match value {
                Value::Bool(flag) => Some(*flag),
                Value::Null => None,
                _ => return Err(TrustStoreError::InvalidFormat),
            };
            let key = normalize_lexical_absolute(raw_key).ok_or(TrustStoreError::InvalidFormat)?;
            if let Some(existing) = entries.insert(key, decision)
                && existing != decision
            {
                return Err(TrustStoreError::InvalidFormat);
            }
        }
        Ok(Self { entries })
    }

    pub fn read_from_agent_dir(agent_dir: &Path) -> Result<Self, TrustStoreError> {
        let dir_str = agent_dir.to_str().ok_or(TrustStoreError::UnsafePath)?;
        if normalize_lexical_absolute(dir_str).is_none() {
            return Err(TrustStoreError::UnsafePath);
        }
        for ancestor in agent_dir.ancestors() {
            match fs::symlink_metadata(ancestor) {
                Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
                Ok(_) => return Err(TrustStoreError::UnsafePath),
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => return Err(TrustStoreError::Io),
            }
        }
        let uid = current_uid().map_err(|_| TrustStoreError::Io)?;
        match fs::symlink_metadata(agent_dir) {
            Ok(meta) => {
                if !meta.is_dir()
                    || meta.file_type().is_symlink()
                    || meta.uid() != uid
                    || meta.mode() & 0o022 != 0
                {
                    return Err(TrustStoreError::UnsafePath);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(_) => return Err(TrustStoreError::Io),
        }

        let trust_path = agent_dir.join("trust.json");
        let meta = match fs::symlink_metadata(&trust_path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(_) => return Err(TrustStoreError::Io),
        };
        if !meta.is_file()
            || meta.file_type().is_symlink()
            || meta.uid() != uid
            || meta.mode() & 0o022 != 0
        {
            return Err(TrustStoreError::UnsafePath);
        }
        if meta.len() > MAX_TRUST_FILE_BYTES {
            return Err(TrustStoreError::Oversize);
        }
        let bytes = fs::read(&trust_path).map_err(|_| TrustStoreError::Io)?;
        Self::parse(&bytes)
    }

    /// Evaluates Pi's nearest-ancestor lookup (`findNearestTrustEntry` in `trust-manager.ts`).
    ///
    /// Explicit `true`/`false` on `cwd` or the nearest ancestor decides trust; explicit `null`
    /// defers to ancestors and yields `ExplicitNull` (untrusted) if no ancestor has `true`/`false`.
    pub fn lookup(&self, cwd: &Path) -> Result<PiProjectTrustEvidence, TrustStoreError> {
        let cwd_str = cwd.to_str().ok_or(TrustStoreError::UnsafePath)?;
        let normalized = normalize_lexical_absolute(cwd_str).ok_or(TrustStoreError::UnsafePath)?;
        let mut nearest_null: Option<PathBuf> = None;

        for candidate in normalized.ancestors() {
            if let Some(entry) = self.entries.get(candidate) {
                match entry {
                    Some(true) => {
                        return Ok(PiProjectTrustEvidence {
                            decision: PiTrustDecision::ExplicitTrue,
                            matched_path: Some(candidate.to_path_buf()),
                        });
                    }
                    Some(false) => {
                        return Ok(PiProjectTrustEvidence {
                            decision: PiTrustDecision::ExplicitFalse,
                            matched_path: Some(candidate.to_path_buf()),
                        });
                    }
                    None => {
                        if nearest_null.is_none() {
                            nearest_null = Some(candidate.to_path_buf());
                        }
                    }
                }
            }
        }
        if let Some(path) = nearest_null {
            Ok(PiProjectTrustEvidence {
                decision: PiTrustDecision::ExplicitNull,
                matched_path: Some(path),
            })
        } else {
            Ok(PiProjectTrustEvidence {
                decision: PiTrustDecision::Absent,
                matched_path: None,
            })
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

pub(crate) fn normalize_lexical_absolute(raw: &str) -> Option<PathBuf> {
    if raw.is_empty()
        || raw.len() > 4096
        || raw.chars().any(char::is_control)
        || raw.split('/').any(|seg| matches!(seg, "." | ".."))
    {
        return None;
    }
    let path = Path::new(raw);
    if !path.is_absolute() {
        return None;
    }
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir | Component::Prefix(_) | Component::Normal(_) => {
                normalized.push(component.as_os_str());
            }
            Component::CurDir | Component::ParentDir => return None,
        }
    }
    Some(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn nearest_ancestor_lookup_matches_pi_true_false_null_and_absent_semantics() {
        let store = PiTrustStore::parse(
            br#"{
                "/work": true,
                "/work/denied": false,
                "/work/inherited/": null,
                "/solo-null": null
            }"#,
        )
        .unwrap();

        let exact = store.lookup(Path::new("/work")).unwrap();
        assert_eq!(exact.decision, PiTrustDecision::ExplicitTrue);
        assert!(exact.decision.is_trusted());
        assert_eq!(exact.matched_path.as_deref(), Some(Path::new("/work")));

        let child = store.lookup(Path::new("/work/repo/sub")).unwrap();
        assert_eq!(child.decision, PiTrustDecision::ExplicitTrue);
        assert_eq!(child.matched_path.as_deref(), Some(Path::new("/work")));

        let denied = store.lookup(Path::new("/work/denied/nested")).unwrap();
        assert_eq!(denied.decision, PiTrustDecision::ExplicitFalse);
        assert!(!denied.decision.is_trusted());
        assert_eq!(
            denied.matched_path.as_deref(),
            Some(Path::new("/work/denied"))
        );

        // Pi's "Trust parent folder" writes parent=true and child=null; null defers to parent.
        let inherited = store.lookup(Path::new("/work/inherited")).unwrap();
        assert_eq!(inherited.decision, PiTrustDecision::ExplicitTrue);
        assert_eq!(inherited.matched_path.as_deref(), Some(Path::new("/work")));

        // Null without any decided ancestor stays ExplicitNull and untrusted.
        let solo_null = store.lookup(Path::new("/solo-null/sub")).unwrap();
        assert_eq!(solo_null.decision, PiTrustDecision::ExplicitNull);
        assert!(!solo_null.decision.is_trusted());
        assert_eq!(
            solo_null.matched_path.as_deref(),
            Some(Path::new("/solo-null"))
        );

        let absent = store.lookup(Path::new("/other/repo")).unwrap();
        assert_eq!(absent.decision, PiTrustDecision::Absent);
        assert!(!absent.decision.is_trusted());
        assert_eq!(absent.matched_path, None);
    }

    #[test]
    fn parse_handles_bom_and_rejects_malformed_or_conflicting_entries() {
        let bom = format!("\u{feff}{}", r#"{"/repo": true}"#);
        let store = PiTrustStore::parse(bom.as_bytes()).unwrap();
        assert!(
            store
                .lookup(Path::new("/repo"))
                .unwrap()
                .decision
                .is_trusted()
        );

        for bad in [
            b"[]".as_slice(),
            br#"{"/repo": "yes"}"#,
            br#"{"/repo": 1}"#,
            br#"{"relative/repo": true}"#,
            br#"{"/repo/../escape": true}"#,
            br#"{"/repo": true, "/repo/": false}"#,
            br#"{"/repo": true, "/repo/": null}"#,
            b"{invalid",
        ] {
            assert_eq!(
                PiTrustStore::parse(bad),
                Err(TrustStoreError::InvalidFormat)
            );
        }
        assert_eq!(
            store.lookup(Path::new("relative/path")),
            Err(TrustStoreError::UnsafePath)
        );
        assert_eq!(
            store.lookup(Path::new("/repo/../other")),
            Err(TrustStoreError::UnsafePath)
        );
    }

    #[test]
    fn read_from_agent_dir_handles_absent_file_and_rejects_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let agent = dir.path().join("agent");
        fs::create_dir(&agent).unwrap();
        fs::set_permissions(&agent, fs::Permissions::from_mode(0o700)).unwrap();

        let empty = PiTrustStore::read_from_agent_dir(&agent).unwrap();
        assert!(empty.is_empty());
        assert_eq!(
            empty.lookup(Path::new("/work")).unwrap().decision,
            PiTrustDecision::Absent
        );

        let trust_file = agent.join("trust.json");
        fs::write(&trust_file, br#"{"/work": true}"#).unwrap();
        fs::set_permissions(&trust_file, fs::Permissions::from_mode(0o600)).unwrap();
        let loaded = PiTrustStore::read_from_agent_dir(&agent).unwrap();
        assert!(
            loaded
                .lookup(Path::new("/work"))
                .unwrap()
                .decision
                .is_trusted()
        );

        fs::remove_file(&trust_file).unwrap();
        let target = dir.path().join("outside.json");
        fs::write(&target, br#"{"/work": true}"#).unwrap();
        symlink(&target, &trust_file).unwrap();
        assert_eq!(
            PiTrustStore::read_from_agent_dir(&agent),
            Err(TrustStoreError::UnsafePath)
        );
    }
}
