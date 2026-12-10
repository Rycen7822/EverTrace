use std::{
    collections::BTreeSet,
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    time::Instant,
};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const CODEX_LOCAL_MANIFEST_ID: &str = "codex_local_v1";
pub const CODEX_ELIGIBLE_EVENT_MANIFEST: &str = "codex_host_events_v1";
pub const CODEX_SESSION_LAYOUT_REVISION: &str = "codex_session_jsonl_v1";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HookActivation {
    Missing,
    PendingTrust,
    Active,
    Disabled,
    HashChanged,
    CanaryFailed,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum McpSessionBinding {
    Exact,
    ConnectionScoped,
    CwdOnly,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum McpBindingMechanism {
    DirectProtocol,
    HookStamped,
    ConnectionLease,
    Cwd,
    None,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureGuarantee {
    Full,
    Partial,
    Opaque,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionFailureObservability {
    Complete,
    Reconcilable,
    BestEffort,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MaxHostResolvedScope {
    Worktree,
    Repository,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionCatalogRootKind {
    CodexSessions,
    PiSessions,
    AgySessions,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionCatalogRootState {
    Unavailable,
    Ready,
    HashChanged,
    CanaryFailed,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SessionCatalogRootResult {
    pub root_kind: SessionCatalogRootKind,
    pub state: SessionCatalogRootState,
    pub canonical_absolute_path: Option<String>,
    pub layout_revision: String,
    pub filesystem_device: Option<u64>,
    pub filesystem_inode: Option<u64>,
    pub evidence_refs: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QualifiedSessionCatalogRoot {
    path: PathBuf,
    device: u64,
    inode: u64,
    layout_revision: String,
}

impl QualifiedSessionCatalogRoot {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn layout_revision(&self) -> &str {
        &self.layout_revision
    }

    pub fn revalidate(&self) -> Result<(), SessionCatalogRootError> {
        validate_root_identity(&self.path, self.device, self.inode)
    }
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum SessionCatalogRootError {
    #[error("session catalog root authority is unavailable")]
    Unavailable,
    #[error("session catalog root does not match the current capabilities")]
    Mismatch,
    #[error("session catalog root identity is unsafe or stale")]
    UnsafeIdentity,
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum CapabilityError {
    #[error("capability declaration contains an invalid scalar or relationship")]
    Invalid,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InstallHostProbe {
    pub observed_version: String,
    pub hooks_enabled: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodexCapabilities {
    pub adapter_manifest_id: String,
    pub codex_version: String,
    pub eligible_event_manifest_refs: Vec<String>,
    pub capture_guarantee: CaptureGuarantee,
    pub admission_failure_observability: AdmissionFailureObservability,
    pub hook_activation: HookActivation,
    pub mcp_binding: McpSessionBinding,
    pub mcp_mechanism: McpBindingMechanism,
    pub recovery_barrier_active: bool,
    pub recall_cue_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability_inventory_profile:
        Option<evertrace_domain::inventory::CapabilityInventoryProfile>,
    #[serde(default)]
    pub session_catalog_roots: Vec<SessionCatalogRootResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_policy: Option<crate::policy::ProjectPolicyEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inventory_host: Option<crate::inventory::InventoryHostObservation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verified_pi_config_roots: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verified_agy_config_roots: Vec<String>,
}

impl CodexCapabilities {
    pub fn unobserved(adapter_manifest_id: impl Into<String>) -> Self {
        Self {
            adapter_manifest_id: adapter_manifest_id.into(),
            codex_version: "unobserved".into(),
            eligible_event_manifest_refs: vec![CODEX_ELIGIBLE_EVENT_MANIFEST.into()],
            capture_guarantee: CaptureGuarantee::Opaque,
            admission_failure_observability: AdmissionFailureObservability::Unavailable,
            hook_activation: HookActivation::Missing,
            mcp_binding: McpSessionBinding::Unavailable,
            mcp_mechanism: McpBindingMechanism::None,
            recovery_barrier_active: false,
            recall_cue_active: false,
            capability_inventory_profile: Some(
                evertrace_domain::inventory::CapabilityInventoryProfile::NativeFiniteAssetsV1,
            ),
            session_catalog_roots: Vec::new(),
            project_policy: None,
            inventory_host: None,
            verified_pi_config_roots: Vec::new(),
            verified_agy_config_roots: Vec::new(),
        }
    }

    pub fn for_native_generation(generation: u64) -> Result<Self, CapabilityError> {
        if generation == 0 {
            return Err(CapabilityError::Invalid);
        }
        let value = Self::unobserved(format!("native-hook-v1-generation-{generation}"));
        value.validate()?;
        Ok(value)
    }

    pub fn for_session_root(
        adapter_manifest_id: impl Into<String>,
        root: SessionCatalogRootResult,
    ) -> Result<Self, CapabilityError> {
        let mut value = Self::unobserved(adapter_manifest_id);
        value.session_catalog_roots = vec![root];
        value.validate()?;
        Ok(value)
    }

    pub fn validate(&self) -> Result<(), CapabilityError> {
        if !valid_scalar(&self.adapter_manifest_id)
            || !valid_scalar(&self.codex_version)
            || self.eligible_event_manifest_refs.is_empty()
            || self
                .eligible_event_manifest_refs
                .iter()
                .any(|item| !valid_scalar(item))
            || self
                .eligible_event_manifest_refs
                .iter()
                .collect::<BTreeSet<_>>()
                .len()
                != self.eligible_event_manifest_refs.len()
            || !valid_binding_pair(self.mcp_binding, self.mcp_mechanism)
        {
            return Err(CapabilityError::Invalid);
        }
        if let Some(policy) = &self.project_policy {
            policy.validate()?;
        }
        if let Some(host) = &self.inventory_host {
            host.validate().map_err(|_| CapabilityError::Invalid)?;
            if self.capability_inventory_profile.is_none() {
                return Err(CapabilityError::Invalid);
            }
        }
        if self
            .verified_pi_config_roots
            .iter()
            .chain(self.verified_agy_config_roots.iter())
            .any(|path| !lexical_absolute(Path::new(path)))
        {
            return Err(CapabilityError::Invalid);
        }
        Ok(())
    }

    pub fn with_inventory_host(
        mut self,
        observation: crate::inventory::InventoryHostObservation,
    ) -> Result<Self, CapabilityError> {
        observation
            .validate()
            .map_err(|_| CapabilityError::Invalid)?;
        if self.capability_inventory_profile.is_none() {
            return Err(CapabilityError::Invalid);
        }
        self.inventory_host = Some(observation);
        Ok(self)
    }

    pub fn inventory_host(&self) -> Option<&crate::inventory::InventoryHostObservation> {
        self.inventory_host.as_ref()
    }

    pub fn session_catalog_roots(&self) -> &[SessionCatalogRootResult] {
        &self.session_catalog_roots
    }

    pub fn verified_pi_config_roots(&self) -> &[String] {
        &self.verified_pi_config_roots
    }

    pub fn merge_verified_pi_config_root(&mut self, path: &Path) -> Result<(), CapabilityError> {
        merge_verified_config_root(&mut self.verified_pi_config_roots, path)
    }

    pub fn verified_agy_config_roots(&self) -> &[String] {
        &self.verified_agy_config_roots
    }

    pub fn merge_verified_agy_config_root(&mut self, path: &Path) -> Result<(), CapabilityError> {
        merge_verified_config_root(&mut self.verified_agy_config_roots, path)
    }

    pub fn merge_from(&mut self, incoming: Self) {
        for root in incoming.session_catalog_roots {
            self.merge_session_root(root);
        }
        for root in incoming.verified_pi_config_roots {
            let _ = self.merge_verified_pi_config_root(Path::new(&root));
        }
        for root in incoming.verified_agy_config_roots {
            let _ = self.merge_verified_agy_config_root(Path::new(&root));
        }
    }

    pub fn merge_session_root(&mut self, root: SessionCatalogRootResult) {
        if root.canonical_absolute_path.is_none() {
            self.session_catalog_roots
                .retain(|existing| existing.root_kind != root.root_kind);
            self.session_catalog_roots.push(root);
        } else {
            self.session_catalog_roots.retain(|existing| {
                !(existing.root_kind == root.root_kind
                    && existing.canonical_absolute_path.is_none())
            });
            if let Some(existing) = self.session_catalog_roots.iter_mut().find(|existing| {
                existing.root_kind == root.root_kind
                    && existing.canonical_absolute_path == root.canonical_absolute_path
            }) {
                *existing = root;
            } else {
                self.session_catalog_roots.push(root);
            }
        }
        self.session_catalog_roots.sort_by(|left, right| {
            (left.root_kind, left.canonical_absolute_path.as_deref())
                .cmp(&(right.root_kind, right.canonical_absolute_path.as_deref()))
        });
    }

    pub fn recovery_barrier_active(&self) -> bool {
        self.recovery_barrier_active && self.validate().is_ok()
    }

    pub fn recall_cue_active(&self) -> bool {
        self.recall_cue_active && self.validate().is_ok()
    }

    pub fn current_project_policy_evidence(&self) -> Option<crate::policy::ProjectPolicyEvidence> {
        let evidence = self.project_policy.as_ref()?;
        self.verify_project_policy_evidence(evidence).ok()?;
        Some(evidence.clone())
    }

    pub fn verify_project_policy_evidence(
        &self,
        evidence: &crate::policy::ProjectPolicyEvidence,
    ) -> Result<(), CapabilityError> {
        self.validate()?;
        evidence.validate()?;
        (self.project_policy.as_ref() == Some(evidence))
            .then_some(())
            .ok_or(CapabilityError::Invalid)
    }
}

pub const fn valid_binding_pair(
    binding: McpSessionBinding,
    mechanism: McpBindingMechanism,
) -> bool {
    matches!(
        (binding, mechanism),
        (
            McpSessionBinding::Exact,
            McpBindingMechanism::DirectProtocol | McpBindingMechanism::HookStamped
        ) | (
            McpSessionBinding::ConnectionScoped,
            McpBindingMechanism::ConnectionLease
        ) | (McpSessionBinding::CwdOnly, McpBindingMechanism::Cwd)
            | (McpSessionBinding::Unavailable, McpBindingMechanism::None)
    )
}

fn valid_scalar(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
}

pub fn valid_cli_version(value: &str) -> bool {
    value.starts_with("codex-cli ") && value.len() <= 128 && !value.chars().any(char::is_control)
}

pub fn inventory_profile_version(pinned_executable: &Path, deadline: Instant) -> bool {
    crate::install::bounded_install_command_before(
        pinned_executable,
        &["--version"],
        None,
        deadline,
    )
    .is_ok_and(|(status, value)| status == 0 && valid_cli_version(value.trim()))
}

pub fn probe_install_host(
    executable: &Path,
    host_home: &Path,
) -> Result<InstallHostProbe, crate::install::InstallError> {
    use crate::install::{InstallError, bounded_install_command};
    let (status, version) = bounded_install_command(executable, &["--version"], Some(host_home))?;
    let version = version.trim();
    if status != 0 || !valid_cli_version(version) {
        return Err(InstallError::InvalidType);
    }
    let (status, features) =
        bounded_install_command(executable, &["features", "list"], Some(host_home))?;
    if status != 0 {
        return Err(InstallError::InvalidType);
    }
    let mut hooks = features.lines().filter_map(|line| {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if !matches!(fields.first(), Some(&"hooks" | &"codex_hooks")) {
            return None;
        }
        match fields.last() {
            Some(&"true") => Some(true),
            Some(&"false") => Some(false),
            _ => None,
        }
    });
    let hooks_enabled = hooks.next().ok_or(InstallError::InvalidType)?;
    if hooks.next().is_some() {
        return Err(InstallError::InvalidType);
    }
    Ok(InstallHostProbe {
        observed_version: version.to_owned(),
        hooks_enabled,
    })
}

pub fn qualify_requested_session_root(
    capabilities: &CodexCapabilities,
    root_kind: SessionCatalogRootKind,
    requested_path: &Path,
) -> Result<QualifiedSessionCatalogRoot, SessionCatalogRootError> {
    let ready_roots: Vec<&SessionCatalogRootResult> = capabilities
        .session_catalog_roots()
        .iter()
        .filter(|root| root.root_kind == root_kind && root.state == SessionCatalogRootState::Ready)
        .collect();
    if ready_roots.is_empty() {
        return Err(SessionCatalogRootError::Unavailable);
    }
    let requested = requested_path
        .to_str()
        .ok_or(SessionCatalogRootError::Mismatch)?;
    let mut matching = ready_roots
        .into_iter()
        .filter(|root| root.canonical_absolute_path.as_deref() == Some(requested));
    let root = matching.next().ok_or(SessionCatalogRootError::Mismatch)?;
    if matching.next().is_some() {
        return Err(SessionCatalogRootError::Unavailable);
    }
    let canonical = PathBuf::from(
        root.canonical_absolute_path
            .as_deref()
            .ok_or(SessionCatalogRootError::Unavailable)?,
    );
    let expected_layout = match root_kind {
        SessionCatalogRootKind::CodexSessions => CODEX_SESSION_LAYOUT_REVISION,
        SessionCatalogRootKind::PiSessions => "pi_session_jsonl_v1",
        SessionCatalogRootKind::AgySessions => "agy_transcript_jsonl_v1",
    };
    if requested_path != canonical
        || root.layout_revision != expected_layout
        || !lexical_absolute(&canonical)
    {
        return Err(SessionCatalogRootError::Mismatch);
    }
    let device = root
        .filesystem_device
        .ok_or(SessionCatalogRootError::Unavailable)?;
    let inode = root
        .filesystem_inode
        .ok_or(SessionCatalogRootError::Unavailable)?;
    validate_root_identity(&canonical, device, inode)?;
    Ok(QualifiedSessionCatalogRoot {
        path: canonical,
        device,
        inode,
        layout_revision: root.layout_revision.clone(),
    })
}

fn merge_verified_config_root(roots: &mut Vec<String>, path: &Path) -> Result<(), CapabilityError> {
    let Some(text) = path.to_str() else {
        return Err(CapabilityError::Invalid);
    };
    if !lexical_absolute(path) {
        return Err(CapabilityError::Invalid);
    }
    if !roots.iter().any(|existing| existing == text) {
        roots.push(text.to_owned());
        roots.sort();
    }
    Ok(())
}

fn lexical_absolute(path: &Path) -> bool {
    path.is_absolute()
        && path
            .components()
            .all(|component| !matches!(component, Component::CurDir | Component::ParentDir))
}

fn has_private_owner_ancestor(path: &Path, owner: u32) -> bool {
    let mut private = false;
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component);
        let Ok(meta) = fs::symlink_metadata(&current) else {
            return false;
        };
        if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
            return false;
        }
        let mode = meta.permissions().mode();
        if private {
            if meta.uid() != owner {
                return false;
            }
        } else if (meta.uid() != 0 && meta.uid() != owner)
            || (mode & 0o022 != 0 && mode & 0o1000 == 0)
        {
            return false;
        }
        private |= meta.uid() == owner && mode & 0o077 == 0;
    }
    private
}

fn validate_root_identity(
    path: &Path,
    expected_device: u64,
    expected_inode: u64,
) -> Result<(), SessionCatalogRootError> {
    let before = fs::symlink_metadata(path).map_err(|_| SessionCatalogRootError::UnsafeIdentity)?;
    let owner = fs::metadata("/proc/self")
        .map_err(|_| SessionCatalogRootError::UnsafeIdentity)?
        .uid();
    let allow_relaxed_mode = has_private_owner_ancestor(path, owner);
    if !before.file_type().is_dir()
        || before.file_type().is_symlink()
        || before.dev() != expected_device
        || before.ino() != expected_inode
        || before.uid() != owner
        || (!allow_relaxed_mode && before.permissions().mode() & 0o022 != 0)
    {
        return Err(SessionCatalogRootError::UnsafeIdentity);
    }
    let opened = fs::File::open(path).map_err(|_| SessionCatalogRootError::UnsafeIdentity)?;
    let pinned = opened
        .metadata()
        .map_err(|_| SessionCatalogRootError::UnsafeIdentity)?;
    let after = fs::symlink_metadata(path).map_err(|_| SessionCatalogRootError::UnsafeIdentity)?;
    if pinned.dev() != expected_device
        || pinned.ino() != expected_inode
        || after.dev() != expected_device
        || after.ino() != expected_inode
        || after.file_type().is_symlink()
        || !pinned.is_dir()
        || !after.is_dir()
        || pinned.uid() != owner
        || after.uid() != owner
        || (!allow_relaxed_mode
            && (pinned.permissions().mode() & 0o022 != 0
                || after.permissions().mode() & 0o022 != 0))
    {
        return Err(SessionCatalogRootError::UnsafeIdentity);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{CODEX_LOCAL_MANIFEST_ID, CodexCapabilities, valid_cli_version};

    #[test]
    fn cli_version_check_accepts_future_versions_and_rejects_control_chars() {
        assert!(valid_cli_version("codex-cli 0.153.4"));
        assert!(valid_cli_version("codex-cli 0.154.0"));
        assert!(valid_cli_version("codex-cli 1.0.0-rc.1"));
        assert!(!valid_cli_version("codex-cli"));
        assert!(!valid_cli_version("other-cli 1.0.0"));
        assert!(!valid_cli_version("codex-cli 0.154.0\nextra"));
        assert!(!valid_cli_version("codex-cli 0.154.0\x1b[31m"));
        assert!(!valid_cli_version(&format!(
            "codex-cli {}",
            "1".repeat(120)
        )));
    }

    #[test]
    fn unobserved_capabilities_default_closed() {
        let caps = CodexCapabilities::unobserved(CODEX_LOCAL_MANIFEST_ID);
        caps.validate().unwrap();
        assert!(!caps.recovery_barrier_active());
        assert!(!caps.recall_cue_active());
        assert!(caps.current_project_policy_evidence().is_none());
    }

    #[test]
    fn merge_session_root_preserves_distinct_hosts_and_updates_in_place() {
        use super::{
            CODEX_SESSION_LAYOUT_REVISION, SessionCatalogRootKind, SessionCatalogRootResult,
            SessionCatalogRootState,
        };

        assert_eq!(
            serde_json::to_string(&SessionCatalogRootKind::PiSessions).unwrap(),
            "\"pi_sessions\""
        );
        let mut caps = CodexCapabilities::unobserved(CODEX_LOCAL_MANIFEST_ID);
        let codex_root = SessionCatalogRootResult {
            root_kind: SessionCatalogRootKind::CodexSessions,
            state: SessionCatalogRootState::Ready,
            canonical_absolute_path: Some("/home/test/.codex/sessions".into()),
            layout_revision: CODEX_SESSION_LAYOUT_REVISION.into(),
            filesystem_device: Some(1),
            filesystem_inode: Some(10),
            evidence_refs: vec!["codex:1".into()],
        };
        let pi_root = SessionCatalogRootResult {
            root_kind: SessionCatalogRootKind::PiSessions,
            state: SessionCatalogRootState::Ready,
            canonical_absolute_path: Some("/home/test/.pi/agent/sessions".into()),
            layout_revision: "pi_session_jsonl_v1".into(),
            filesystem_device: Some(1),
            filesystem_inode: Some(20),
            evidence_refs: vec!["pi:1".into()],
        };
        caps.merge_session_root(pi_root.clone());
        caps.merge_session_root(codex_root.clone());
        assert_eq!(caps.session_catalog_roots().len(), 2);
        assert_eq!(caps.session_catalog_roots()[0], codex_root);
        assert_eq!(caps.session_catalog_roots()[1], pi_root);

        let mut updated_pi = pi_root;
        updated_pi.evidence_refs = vec!["pi:2".into()];
        caps.merge_session_root(updated_pi.clone());
        assert_eq!(caps.session_catalog_roots().len(), 2);
        assert_eq!(caps.session_catalog_roots()[0], codex_root);
        assert_eq!(caps.session_catalog_roots()[1], updated_pi);

        // Unavailable(None) -> Ready(Some) -> CanaryFailed(None) preserves the other host's root.
        let unavailable_pi = SessionCatalogRootResult {
            root_kind: SessionCatalogRootKind::PiSessions,
            state: SessionCatalogRootState::Unavailable,
            canonical_absolute_path: None,
            layout_revision: "pi_session_jsonl_v1".into(),
            filesystem_device: None,
            filesystem_inode: None,
            evidence_refs: vec!["pi:unavail".into()],
        };
        let canary_failed_pi = SessionCatalogRootResult {
            state: SessionCatalogRootState::CanaryFailed,
            evidence_refs: vec!["pi:canary_failed".into()],
            ..unavailable_pi.clone()
        };
        let mut transitions = CodexCapabilities::unobserved(CODEX_LOCAL_MANIFEST_ID);
        transitions.merge_session_root(codex_root.clone());
        transitions.merge_session_root(unavailable_pi.clone());
        assert_eq!(
            transitions.session_catalog_roots(),
            &[codex_root.clone(), unavailable_pi]
        );
        transitions.merge_session_root(updated_pi.clone());
        assert_eq!(
            transitions.session_catalog_roots(),
            &[codex_root.clone(), updated_pi]
        );
        transitions.merge_session_root(canary_failed_pi.clone());
        assert_eq!(
            transitions.session_catalog_roots(),
            &[codex_root, canary_failed_pi]
        );
    }

    #[test]
    fn agy_session_root_and_verified_config_roots_validate_and_merge() {
        use std::path::Path;

        use super::SessionCatalogRootKind;

        assert_eq!(
            serde_json::to_string(&SessionCatalogRootKind::AgySessions).unwrap(),
            "\"agy_sessions\""
        );
        let mut caps = CodexCapabilities::unobserved(CODEX_LOCAL_MANIFEST_ID);
        assert!(caps.verified_agy_config_roots().is_empty());
        assert!(
            !serde_json::to_string(&caps)
                .unwrap()
                .contains("verified_agy_config_roots")
        );
        assert!(
            caps.merge_verified_agy_config_root(Path::new("relative/path"))
                .is_err()
        );
        assert!(
            caps.merge_verified_agy_config_root(Path::new("/home/u/../etc"))
                .is_err()
        );
        caps.merge_verified_agy_config_root(Path::new("/home/u/.gemini/config"))
            .unwrap();
        caps.merge_verified_agy_config_root(Path::new("/home/u/.gemini/config"))
            .unwrap();
        caps.merge_verified_agy_config_root(Path::new("/a/config"))
            .unwrap();
        assert_eq!(
            caps.verified_agy_config_roots(),
            &["/a/config", "/home/u/.gemini/config"]
        );
        caps.validate().unwrap();
    }
}
