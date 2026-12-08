use std::{
    collections::{BTreeMap, VecDeque},
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use evertrace_agy::inventory::{
    AgyPlanBudget, AgyPlanError, AgyResourceKind, agy_finite_asset_plan_with_budget,
    is_evertrace_plugin_dir, is_skipped_agy_scan_entry_name,
};
use evertrace_capture::{
    CasDigest, ConfinedEntryType, ConfinedFileIdentity, ConfinedReadLimits, ConfinedRoot,
    DeviceKey, ProtectedPayload, protect,
};
use evertrace_codex::{
    CodexCapabilities,
    binding::NativeHostKind,
    inventory::{FiniteSourceSelection, InventoryAssetError, SkillSelector, source_selection},
};
use evertrace_domain::inventory::{
    CapabilityInventorySnapshot, CapabilitySignature, InventoryAssetKind, InventoryContext,
    InventoryPathIdentity, InventoryPathState, InventorySource, InventorySourceScope,
};
use evertrace_pi::{
    inventory::{
        PI_CONTEXT_FILENAMES, PiResourceKind, PiSettingsLayer, PiSourceSelection,
        is_managed_evertrace_extension, pi_finite_asset_plan,
    },
    trust::{PiProjectTrustEvidence, PiTrustDecision, PiTrustStore},
};
use evertrace_store::JobBudget;

use super::{QUANTUM, inventory_budget};

const QUANTUM_ITEMS: usize = 16;
pub(super) const MAX_SKILL_DEPTH: usize = 6;

pub(super) struct FileProof {
    pub(super) path: PathBuf,
    pub(super) root: Arc<ConfinedRoot>,
    relative: PathBuf,
    pub(super) identity: Option<ConfinedFileIdentity>,
}

impl FileProof {
    fn current(&self, deadline: Instant) -> bool {
        self.root.probe_regular_file(&self.relative, deadline).ok() == Some(self.identity)
    }
}

#[derive(Clone)]
pub(super) enum DirectoryScanMode {
    CodexSkills,
    Pi {
        asset_kind: InventoryAssetKind,
        resource_kind: Option<PiResourceKind>,
        base_dir: PathBuf,
        agent_dir: PathBuf,
    },
    Agy {
        asset_kind: InventoryAssetKind,
        resource_kind: AgyResourceKind,
    },
}

pub(super) struct DirectoryScan {
    pub(super) root: Arc<ConfinedRoot>,
    path: PathBuf,
    pub(super) entries: fs::ReadDir,
    scope: InventorySourceScope,
    depth: usize,
    identity: InventoryPathIdentity,
    mode: DirectoryScanMode,
}

impl DirectoryScan {
    fn open_with_root(
        root: Arc<ConfinedRoot>,
        path: PathBuf,
        scope: InventorySourceScope,
        depth: usize,
        mode: DirectoryScanMode,
    ) -> Result<Self, InventoryScanError> {
        let identity = file_identity(root.identity());
        let entries = fs::read_dir(
            root.proc_cwd_path()
                .map_err(|_| InventoryScanError::Unavailable)?,
        )
        .map_err(|_| InventoryScanError::Unavailable)?;
        Ok(Self {
            root,
            path,
            entries,
            scope,
            depth,
            identity,
            mode,
        })
    }

    #[cfg(test)]
    pub(super) fn open(
        path: PathBuf,
        scope: InventorySourceScope,
        depth: usize,
        mode: DirectoryScanMode,
    ) -> Result<Self, InventoryScanError> {
        let root = Arc::new(
            ConfinedRoot::open_external_source(&path)
                .map_err(|_| InventoryScanError::Unavailable)?,
        );
        Self::open_with_root(root, path, scope, depth, mode)
    }

    pub(super) fn classify(
        &self,
        entry: fs::DirEntry,
    ) -> Result<Option<ScanItem>, InventoryScanError> {
        let name = entry.file_name();
        let name = name.to_str().ok_or(InventoryScanError::Unavailable)?;
        if name.starts_with('.') {
            return Ok(None);
        }
        let path = self.path.join(name);
        match &self.mode {
            DirectoryScanMode::Pi {
                resource_kind: Some(PiResourceKind::Extensions),
                agent_dir,
                ..
            } if is_managed_evertrace_extension(&path, agent_dir) => return Ok(None),
            DirectoryScanMode::Pi { .. } if name == "node_modules" => return Ok(None),
            DirectoryScanMode::Agy { .. } if is_skipped_agy_scan_entry_name(name) => {
                return Ok(None);
            }
            _ => {}
        }
        let file_type = entry
            .file_type()
            .map_err(|_| InventoryScanError::Unavailable)?;
        if file_type.is_symlink() {
            return Err(InventoryScanError::Unavailable);
        }
        match &self.mode {
            DirectoryScanMode::CodexSkills => {
                if file_type.is_dir() {
                    if self.depth >= MAX_SKILL_DEPTH {
                        return Err(InventoryScanError::Budget);
                    }
                    Ok(Some(ScanItem::AssetRoot {
                        path,
                        scope: self.scope.clone(),
                        depth: self.depth + 1,
                        mode: DirectoryScanMode::CodexSkills,
                    }))
                } else if file_type.is_file() && name == "SKILL.md" {
                    Ok(Some(ScanItem::AssetFile {
                        path,
                        scope: self.scope.clone(),
                        asset_kind: InventoryAssetKind::Skill,
                        policy: AssetRecordPolicy::Codex,
                    }))
                } else {
                    Ok(None)
                }
            }
            DirectoryScanMode::Pi {
                asset_kind,
                resource_kind,
                base_dir,
                ..
            } => {
                let pi_file = |path| {
                    Ok(Some(ScanItem::AssetFile {
                        path,
                        scope: self.scope.clone(),
                        asset_kind: *asset_kind,
                        policy: AssetRecordPolicy::Pi {
                            resource_kind: *resource_kind,
                            base_dir: base_dir.clone(),
                        },
                    }))
                };
                let pi_root = |path, depth| {
                    Ok(Some(ScanItem::AssetRoot {
                        path,
                        scope: self.scope.clone(),
                        depth,
                        mode: self.mode.clone(),
                    }))
                };
                match resource_kind {
                    Some(PiResourceKind::Skills) => {
                        if file_type.is_dir() {
                            if self.depth >= MAX_SKILL_DEPTH {
                                return Err(InventoryScanError::Budget);
                            }
                            pi_root(path, self.depth + 1)
                        } else if file_type.is_file()
                            && (name == "SKILL.md" || (self.depth == 0 && name.ends_with(".md")))
                        {
                            pi_file(path)
                        } else {
                            Ok(None)
                        }
                    }
                    Some(PiResourceKind::Prompts) => {
                        if self.depth == 0 && file_type.is_file() && name.ends_with(".md") {
                            pi_file(path)
                        } else {
                            Ok(None)
                        }
                    }
                    Some(PiResourceKind::Extensions) => {
                        if self.depth == 0
                            && file_type.is_file()
                            && (name.ends_with(".ts") || name.ends_with(".js"))
                        {
                            pi_file(path)
                        } else if self.depth == 0 && file_type.is_dir() {
                            pi_root(path, 1)
                        } else if self.depth == 1
                            && file_type.is_file()
                            && matches!(name, "index.ts" | "index.js")
                        {
                            pi_file(path)
                        } else {
                            Ok(None)
                        }
                    }
                    None => Ok(None),
                }
            }
            DirectoryScanMode::Agy {
                asset_kind,
                resource_kind,
            } => {
                let agy_file = |path| {
                    Ok(Some(ScanItem::AssetFile {
                        path,
                        scope: self.scope.clone(),
                        asset_kind: *asset_kind,
                        policy: AssetRecordPolicy::Agy,
                    }))
                };
                match resource_kind {
                    AgyResourceKind::Rules => {
                        if self.depth == 0 && file_type.is_file() && name.ends_with(".md") {
                            agy_file(path)
                        } else {
                            Ok(None)
                        }
                    }
                    AgyResourceKind::Skills => {
                        if self.depth == 0 && file_type.is_dir() {
                            Ok(Some(ScanItem::AssetRoot {
                                path,
                                scope: self.scope.clone(),
                                depth: 1,
                                mode: self.mode.clone(),
                            }))
                        } else if self.depth == 1 && file_type.is_file() && name == "SKILL.md" {
                            agy_file(path)
                        } else {
                            Ok(None)
                        }
                    }
                    AgyResourceKind::ManifestSkills => {
                        if file_type.is_dir() {
                            if self.depth >= MAX_SKILL_DEPTH {
                                return Err(InventoryScanError::Budget);
                            }
                            Ok(Some(ScanItem::AssetRoot {
                                path,
                                scope: self.scope.clone(),
                                depth: self.depth + 1,
                                mode: self.mode.clone(),
                            }))
                        } else if file_type.is_file() && name == "SKILL.md" {
                            agy_file(path)
                        } else {
                            Ok(None)
                        }
                    }
                }
            }
        }
    }

    pub(super) fn finish(self) -> Result<DirectoryProof, InventoryScanError> {
        let proof = DirectoryProof {
            path: self.path,
            root: self.root,
            identity: self.identity,
        };
        if !proof.current() {
            return Err(InventoryScanError::Changed);
        }
        Ok(proof)
    }
}

pub(super) struct DirectoryProof {
    pub(super) path: PathBuf,
    pub(super) root: Arc<ConfinedRoot>,
    pub(super) identity: InventoryPathIdentity,
}

impl DirectoryProof {
    pub(super) fn current(&self) -> bool {
        self.root.revalidate_stable().is_ok()
            && self
                .root
                .proc_cwd_path()
                .ok()
                .and_then(|path| fs::metadata(path).ok())
                .and_then(|metadata| metadata_identity(&metadata).ok())
                == Some(self.identity)
    }
}

pub(super) enum AssetRecordPolicy {
    Codex,
    Pi {
        resource_kind: Option<PiResourceKind>,
        base_dir: PathBuf,
    },
    Agy,
    Unfiltered,
}

pub(super) enum ScanItem {
    RepositoryDirectory(PathBuf),
    Configuration(PathBuf),
    Plugin(String),
    AssetRoot {
        path: PathBuf,
        scope: InventorySourceScope,
        depth: usize,
        mode: DirectoryScanMode,
    },
    AssetFile {
        path: PathBuf,
        scope: InventorySourceScope,
        asset_kind: InventoryAssetKind,
        policy: AssetRecordPolicy,
    },
    Instructions(PathBuf, InventorySourceScope),
    PiContextDirectory(PathBuf, InventorySourceScope),
    OptionalInstruction(PathBuf, InventorySourceScope),
}

enum HostSelection {
    Codex(FiniteSourceSelection),
    Pi(Box<PiSourceSelection>),
    Agy,
}

impl HostSelection {
    fn codex(&self) -> Result<&FiniteSourceSelection, InventoryScanError> {
        match self {
            Self::Codex(selection) => Ok(selection),
            Self::Pi(_) | Self::Agy => Err(InventoryScanError::Unavailable),
        }
    }

    fn pi(&self) -> Result<&PiSourceSelection, InventoryScanError> {
        match self {
            Self::Pi(selection) => Ok(selection),
            Self::Codex(_) | Self::Agy => Err(InventoryScanError::Unavailable),
        }
    }
}

pub(crate) struct InventoryScan {
    pub(crate) host: Arc<crate::repository::NativeHostContext>,
    pub(crate) snapshot: CapabilityInventorySnapshot,
    pub(crate) protected: BTreeMap<String, ProtectedPayload>,
    selection: HostSelection,
    work: VecDeque<ScanItem>,
    directories: Vec<DirectoryScan>,
    pub(super) directory_proofs: Vec<DirectoryProof>,
    marker_proofs: Vec<InventoryPathState>,
    pub(super) file_proofs: Vec<FileProof>,
    pinned_roots: BTreeMap<PathBuf, Arc<ConfinedRoot>>,
    verified_proofs: usize,
    verified_entries: BTreeMap<String, InventoryPathState>,
    remaining_items: u32,
    remaining_bytes: u64,
    remaining_time: Duration,
    remaining_instruction_bytes: u64,
    excluded_agy_dirs: Vec<PathBuf>,
    agy_dir_scopes: BTreeMap<PathBuf, InventorySourceScope>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum InventoryScanError {
    Unavailable,
    Changed,
    Budget,
    Protection,
}

impl InventoryScan {
    pub(crate) fn new(
        context: InventoryContext,
        host: Arc<crate::repository::NativeHostContext>,
        report: Arc<CodexCapabilities>,
        worktree_root: &Path,
        budget: &JobBudget,
    ) -> Result<Self, InventoryScanError> {
        let started = Instant::now();
        let deadline = started + QUANTUM.min(Duration::from_millis(budget.max_wall_time_ms));
        if context.validate().is_err()
            || !host.current()
            || !host.selections_observed
            || budget.max_items == 0
            || budget.max_bytes == Some(0)
            || budget.max_wall_time_ms == 0
            || !host.cwd.starts_with(worktree_root)
            || report.inventory_host().is_none()
        {
            return Err(InventoryScanError::Unavailable);
        }
        let mut scan = match host.host_kind {
            NativeHostKind::Codex => Self::new_codex(host, worktree_root, budget, deadline)?,
            NativeHostKind::Pi => Self::new_pi(host, worktree_root, budget, deadline)?,
            NativeHostKind::Agy => Self::new_agy(host, worktree_root, budget, deadline)?,
        };
        scan.remaining_time = scan.remaining_time.saturating_sub(started.elapsed());
        if scan.remaining_time.is_zero() {
            return Err(InventoryScanError::Budget);
        }
        Ok(scan)
    }

    fn base(
        host: Arc<crate::repository::NativeHostContext>,
        selection: HostSelection,
        initial_proof: FileProof,
        budget: &JobBudget,
        remaining_bytes: u64,
        remaining_instruction_bytes: u64,
    ) -> Self {
        let mut pinned_roots = BTreeMap::new();
        if let Some(parent) = initial_proof.path.parent() {
            pinned_roots.insert(parent.to_owned(), Arc::clone(&initial_proof.root));
        }
        let mut scan = Self {
            host,
            snapshot: CapabilityInventorySnapshot {
                sources: Vec::new(),
                signatures: Vec::new(),
            },
            protected: BTreeMap::new(),
            selection,
            work: VecDeque::new(),
            directories: Vec::new(),
            directory_proofs: Vec::new(),
            marker_proofs: Vec::new(),
            file_proofs: vec![initial_proof],
            pinned_roots,
            verified_proofs: 0,
            verified_entries: BTreeMap::new(),
            remaining_items: budget.max_items - 1,
            remaining_bytes,
            remaining_time: Duration::from_millis(budget.max_wall_time_ms),
            remaining_instruction_bytes,
            excluded_agy_dirs: Vec::new(),
            agy_dir_scopes: BTreeMap::new(),
        };
        scan.add_unobserved_source(InventorySourceScope::OtherHost);
        scan
    }

    fn new_codex(
        host: Arc<crate::repository::NativeHostContext>,
        worktree_root: &Path,
        budget: &JobBudget,
        deadline: Instant,
    ) -> Result<Self, InventoryScanError> {
        let root = Arc::new(
            ConfinedRoot::open_external_source(&host.config_root)
                .map_err(|_| InventoryScanError::Unavailable)?,
        );
        let config = root
            .read(
                Path::new("config.toml"),
                read_limits(
                    budget.max_bytes.unwrap_or(256 * 1024).min(256 * 1024),
                    deadline,
                ),
            )
            .map_err(|_| InventoryScanError::Unavailable)?;
        let selection = source_selection(&config.bytes, host.profile.as_deref())
            .map_err(|_| InventoryScanError::Unavailable)?;
        if !selection.observed {
            return Err(InventoryScanError::Unavailable);
        }
        for rule in &selection.skill_rules {
            if let SkillSelector::Path(path) = &rule.selector
                && fs::canonicalize(path).is_ok_and(|canonical| canonical != *path)
            {
                return Err(InventoryScanError::Unavailable);
            }
        }
        let remaining_bytes = budget
            .max_bytes
            .unwrap_or(256 * 1024)
            .checked_sub(config.bytes.len() as u64)
            .ok_or(InventoryScanError::Budget)?;
        let remaining_instruction_bytes = selection.project_doc_max_bytes;
        let config_path = host.config_root.join("config.toml");
        let mut scan = Self::base(
            Arc::clone(&host),
            HostSelection::Codex(selection),
            FileProof {
                path: config_path,
                root,
                relative: PathBuf::from("config.toml"),
                identity: Some(config.identity),
            },
            budget,
            remaining_bytes,
            remaining_instruction_bytes,
        );
        scan.add_source(host.config_root.clone(), InventorySourceScope::User);
        scan.plan_roots(worktree_root, deadline)?;
        Ok(scan)
    }

    fn new_pi(
        host: Arc<crate::repository::NativeHostContext>,
        worktree_root: &Path,
        budget: &JobBudget,
        deadline: Instant,
    ) -> Result<Self, InventoryScanError> {
        let pi_flags = host.pi_flags.ok_or(InventoryScanError::Unavailable)?;
        if !pi_flags.selections_observed {
            return Err(InventoryScanError::Unavailable);
        }
        let config_root = Arc::new(
            ConfinedRoot::open_external_source(&host.config_root)
                .map_err(|_| InventoryScanError::Unavailable)?,
        );
        let mcp_identity = config_root
            .probe_regular_file(Path::new("mcp.json"), deadline)
            .map_err(|_| InventoryScanError::Unavailable)?
            .ok_or(InventoryScanError::Unavailable)?;
        let placeholder = PiSourceSelection::from_layers(
            None,
            None,
            &PiProjectTrustEvidence {
                decision: PiTrustDecision::Absent,
                matched_path: None,
            },
            pi_flags,
        );
        let max_bytes = budget.max_bytes.unwrap_or(256 * 1024);
        let mut scan = Self::base(
            Arc::clone(&host),
            HostSelection::Pi(Box::new(placeholder)),
            FileProof {
                path: host.config_root.join("mcp.json"),
                root: config_root,
                relative: PathBuf::from("mcp.json"),
                identity: Some(mcp_identity),
            },
            budget,
            max_bytes,
            max_bytes,
        );
        scan.add_source(host.config_root.clone(), InventorySourceScope::User);
        scan.add_source(worktree_root.to_owned(), InventorySourceScope::Repository);

        scan.consume_item()?;
        let trust_store =
            match scan.read_optional(&host.config_root.join("trust.json"), deadline)? {
                Some(bytes) => {
                    PiTrustStore::parse(&bytes).map_err(|_| InventoryScanError::Unavailable)?
                }
                None => PiTrustStore::default(),
            };
        let trust_evidence = trust_store
            .lookup(&host.cwd)
            .map_err(|_| InventoryScanError::Unavailable)?;

        scan.consume_item()?;
        let global_settings =
            match scan.read_optional(&host.config_root.join("settings.json"), deadline)? {
                Some(bytes) => Some(
                    PiSettingsLayer::parse(&bytes, &host.config_root, &host.home)
                        .map_err(|_| InventoryScanError::Unavailable)?,
                ),
                None => None,
            };

        let project_settings = if trust_evidence.decision.is_trusted() {
            scan.consume_item()?;
            let pi_dir = host.cwd.join(".pi");
            match scan.read_optional(&pi_dir.join("settings.json"), deadline)? {
                Some(bytes) => Some(
                    PiSettingsLayer::parse(&bytes, &pi_dir, &host.home)
                        .map_err(|_| InventoryScanError::Unavailable)?,
                ),
                None => None,
            }
        } else {
            None
        };

        let selection = PiSourceSelection::from_layers(
            global_settings,
            project_settings,
            &trust_evidence,
            pi_flags,
        );
        if !selection.observed {
            return Err(InventoryScanError::Unavailable);
        }
        let plan = pi_finite_asset_plan(
            &host.home,
            &host.config_root,
            worktree_root,
            &host.cwd,
            &selection,
        )
        .map_err(|_| InventoryScanError::Unavailable)?;
        scan.selection = HostSelection::Pi(Box::new(selection));

        let mut seen_context_dirs: Vec<(InventorySourceScope, PathBuf)> = Vec::new();
        for (scope, path) in plan.instruction_files {
            let Some(name) = path.file_name().and_then(|value| value.to_str()) else {
                continue;
            };
            if PI_CONTEXT_FILENAMES.contains(&name) {
                let Some(parent) = path.parent().map(Path::to_path_buf) else {
                    continue;
                };
                let key = (scope.clone(), parent.clone());
                if !seen_context_dirs.contains(&key) {
                    seen_context_dirs.push(key);
                    scan.work
                        .push_back(ScanItem::PiContextDirectory(parent, scope));
                }
            } else {
                scan.work
                    .push_back(ScanItem::OptionalInstruction(path, scope));
            }
        }

        for descriptor in plan.roots {
            if descriptor.scan_allowed {
                scan.add_source(descriptor.root.clone(), descriptor.scope.clone());
                scan.work.push_back(ScanItem::AssetRoot {
                    path: descriptor.root,
                    scope: descriptor.scope,
                    depth: 0,
                    mode: DirectoryScanMode::Pi {
                        asset_kind: descriptor.asset_kind,
                        resource_kind: descriptor.resource_kind,
                        base_dir: descriptor.selector_base_dir,
                        agent_dir: host.config_root.clone(),
                    },
                });
            } else {
                scan.add_unobserved_source(descriptor.scope);
            }
        }
        Ok(scan)
    }

    fn new_agy(
        host: Arc<crate::repository::NativeHostContext>,
        worktree_root: &Path,
        budget: &JobBudget,
        deadline: Instant,
    ) -> Result<Self, InventoryScanError> {
        let plugin_dir = host
            .config_root
            .join("plugins")
            .join(evertrace_agy::AGY_PLUGIN_NAME);
        let plugin_root = Arc::new(
            ConfinedRoot::open_external_source(&plugin_dir)
                .map_err(|_| InventoryScanError::Unavailable)?,
        );
        let mcp_identity = plugin_root
            .probe_regular_file(Path::new("mcp_config.json"), deadline)
            .map_err(|_| InventoryScanError::Unavailable)?
            .ok_or(InventoryScanError::Unavailable)?;
        let max_bytes = budget.max_bytes.unwrap_or(256 * 1024);
        let mut plan_budget = AgyPlanBudget {
            remaining_bytes: max_bytes,
            remaining_items: budget.max_items.saturating_sub(1),
            deadline,
        };
        let plan = agy_finite_asset_plan_with_budget(
            &host.config_root,
            worktree_root,
            &host.cwd,
            &mut plan_budget,
        )
        .map_err(|error| match error {
            AgyPlanError::Budget => InventoryScanError::Budget,
            AgyPlanError::Invalid => InventoryScanError::Unavailable,
        })?;
        if !plan.selections_observed {
            return Err(InventoryScanError::Unavailable);
        }
        let mut scan = Self::base(
            Arc::clone(&host),
            HostSelection::Agy,
            FileProof {
                path: plugin_dir.join("mcp_config.json"),
                root: plugin_root,
                relative: PathBuf::from("mcp_config.json"),
                identity: Some(mcp_identity),
            },
            budget,
            plan_budget.remaining_bytes,
            plan_budget.remaining_bytes,
        );
        scan.remaining_items = plan_budget.remaining_items;
        scan.excluded_agy_dirs = plan.excluded_plugin_dirs;
        scan.agy_dir_scopes = plan.plugin_dir_scopes;
        for descriptor in &plan.roots {
            if let InventorySourceScope::Plugin { .. } = &descriptor.scope {
                scan.agy_dir_scopes
                    .entry(descriptor.root.clone())
                    .or_insert_with(|| descriptor.scope.clone());
            }
        }
        if !scan.excluded_agy_dirs.contains(&plugin_dir) {
            scan.excluded_agy_dirs.push(plugin_dir);
        }
        scan.add_source(plan.gemini_dir.clone(), InventorySourceScope::User);
        scan.add_source(plan.config_dir.clone(), InventorySourceScope::User);
        scan.add_source(worktree_root.to_owned(), InventorySourceScope::Repository);

        for (path, expected) in plan.inspected_files {
            scan.consume_item()?;
            if scan
                .probe_optional_file(&path, deadline)?
                .map(file_identity)
                != expected
            {
                return Err(InventoryScanError::Changed);
            }
        }
        for (dir, expected) in plan.inspected_dirs {
            scan.consume_item()?;
            if scan.probe_optional_directory(&dir, deadline)? != expected {
                return Err(InventoryScanError::Changed);
            }
        }
        for (scope, path) in plan.instruction_files {
            scan.work
                .push_back(ScanItem::OptionalInstruction(path, scope));
        }
        for (scope, path) in plan.skill_files {
            if is_evertrace_plugin_dir(&path, &host.config_root) || scan.is_excluded_agy_dir(&path)
            {
                continue;
            }
            if let Some(parent) = path.parent() {
                scan.add_source(parent.to_path_buf(), scope.clone());
            }
            scan.work.push_back(ScanItem::AssetFile {
                path,
                scope,
                asset_kind: InventoryAssetKind::Skill,
                policy: AssetRecordPolicy::Agy,
            });
        }
        let mut root_items: Vec<(
            PathBuf,
            InventoryAssetKind,
            AgyResourceKind,
            InventorySourceScope,
        )> = Vec::new();
        for descriptor in plan.roots {
            if is_evertrace_plugin_dir(&descriptor.root, &host.config_root)
                || scan.is_excluded_agy_dir(&descriptor.root)
            {
                continue;
            }
            let scope = resolve_agy_dir_scope(&scan.agy_dir_scopes, &descriptor.root)
                .unwrap_or(descriptor.scope);
            if let Some(existing) = root_items.iter_mut().find(|(r, ak, rk, _)| {
                *r == descriptor.root
                    && *ak == descriptor.asset_kind
                    && *rk == descriptor.resource_kind
            }) {
                if matches!(scope, InventorySourceScope::Plugin { .. })
                    && !matches!(existing.3, InventorySourceScope::Plugin { .. })
                {
                    existing.3 = scope;
                }
                continue;
            }
            root_items.push((
                descriptor.root,
                descriptor.asset_kind,
                descriptor.resource_kind,
                scope,
            ));
        }
        for (root, asset_kind, resource_kind, scope) in root_items {
            scan.add_source(root.clone(), scope.clone());
            scan.work.push_back(ScanItem::AssetRoot {
                path: root,
                scope,
                depth: 0,
                mode: DirectoryScanMode::Agy {
                    asset_kind,
                    resource_kind,
                },
            });
        }
        Ok(scan)
    }

    fn consume_item(&mut self) -> Result<(), InventoryScanError> {
        self.remaining_items = self
            .remaining_items
            .checked_sub(1)
            .ok_or(InventoryScanError::Budget)?;
        Ok(())
    }

    fn pinned_root(&mut self, dir: &Path) -> Result<Arc<ConfinedRoot>, InventoryScanError> {
        if let Some(root) = self.pinned_roots.get(dir) {
            return Ok(Arc::clone(root));
        }
        let root = Arc::new(
            ConfinedRoot::open_external_source(dir).map_err(|_| InventoryScanError::Unavailable)?,
        );
        self.pinned_roots.insert(dir.to_owned(), Arc::clone(&root));
        Ok(root)
    }

    fn confined_parent(
        &mut self,
        path: &Path,
    ) -> Result<(Arc<ConfinedRoot>, PathBuf), InventoryScanError> {
        let (parent, relative) = existing_parent_dir(path)?;
        let parent = parent.to_owned();
        let root = self.pinned_root(&parent)?;
        Ok((root, relative))
    }

    fn probe_optional_file(
        &mut self,
        path: &Path,
        deadline: Instant,
    ) -> Result<Option<ConfinedFileIdentity>, InventoryScanError> {
        let (root, relative) = self.confined_parent(path)?;
        let identity = root
            .probe_regular_file(&relative, deadline)
            .map_err(|_| InventoryScanError::Unavailable)?;
        self.file_proofs.push(FileProof {
            path: path.to_owned(),
            root,
            relative,
            identity,
        });
        Ok(identity)
    }

    fn probe_optional_directory(
        &mut self,
        path: &Path,
        deadline: Instant,
    ) -> Result<Option<InventoryPathIdentity>, InventoryScanError> {
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if self.probe_optional_file(path, deadline)?.is_some() {
                    return Err(InventoryScanError::Changed);
                }
                Ok(None)
            }
            Err(_) => Err(InventoryScanError::Unavailable),
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
                let root = self.pinned_root(path)?;
                let identity = file_identity(root.identity());
                let proof = DirectoryProof {
                    path: path.to_owned(),
                    root,
                    identity,
                };
                if !proof.current() {
                    return Err(InventoryScanError::Changed);
                }
                self.directory_proofs.push(proof);
                Ok(Some(identity))
            }
            Ok(_) => Err(InventoryScanError::Unavailable),
        }
    }

    fn plan_roots(&mut self, worktree: &Path, deadline: Instant) -> Result<(), InventoryScanError> {
        let user = InventorySourceScope::User;
        let selection = self.selection.codex()?;
        let selectors = selection
            .skill_rules
            .iter()
            .filter_map(|rule| match &rule.selector {
                SkillSelector::Path(path) => Some(path.clone()),
                SkillSelector::Name(_) => None,
            })
            .collect::<Vec<_>>();
        let user_instruction_file = selection.user_instruction_file.clone();
        let root_markers = selection.root_markers.clone();
        let enabled_plugins = selection
            .enabled_plugins
            .iter()
            .filter(|(_, enabled)| selection.plugins_enabled && **enabled)
            .map(|(plugin_id, _)| plugin_id.clone())
            .collect::<Vec<_>>();
        for path in selectors {
            self.consume_item()?;
            self.probe_optional_file(&path, deadline)?;
            self.add_source(
                path.parent()
                    .ok_or(InventoryScanError::Unavailable)?
                    .to_owned(),
                user.clone(),
            );
        }
        self.add_root(self.host.config_root.join("skills"), user.clone());
        self.add_root(self.host.home.join(".agents/skills"), user.clone());
        if let Some(path) = user_instruction_file {
            self.add_source(
                path.parent()
                    .ok_or(InventoryScanError::Unavailable)?
                    .to_owned(),
                user.clone(),
            );
            self.work.push_back(ScanItem::AssetFile {
                path,
                scope: user,
                asset_kind: InventoryAssetKind::Instruction,
                policy: AssetRecordPolicy::Codex,
            });
        }
        let ancestors = self
            .host
            .cwd
            .ancestors()
            .take_while(|path| path.starts_with(worktree))
            .map(Path::to_owned)
            .collect::<Vec<_>>();
        if ancestors.len() > 128 {
            return Err(InventoryScanError::Budget);
        }
        self.add_source(worktree.to_owned(), InventorySourceScope::Repository);
        let (boundary, proofs) = select_root_boundary(
            &ancestors,
            &root_markers,
            &mut self.remaining_items,
            deadline,
        )?;
        self.marker_proofs.extend(proofs);
        queue_repository_directories(&mut self.work, ancestors, &boundary);
        for plugin_id in enabled_plugins {
            self.work.push_back(ScanItem::Plugin(plugin_id));
        }
        Ok(())
    }

    fn plan_repository_directory(&mut self, directory: PathBuf) -> Result<(), InventoryScanError> {
        self.add_source(directory.clone(), InventorySourceScope::Repository);
        self.work.push_back(ScanItem::Instructions(
            directory.clone(),
            InventorySourceScope::Repository,
        ));
        self.add_root(
            directory.join(".agents/skills"),
            InventorySourceScope::Repository,
        );
        let config = directory.join(".codex/config.toml");
        let proof = self
            .file_proofs
            .iter()
            .find(|proof| proof.path == config)
            .ok_or(InventoryScanError::Unavailable)?;
        if proof.identity.is_some() {
            self.add_root(
                directory.join(".codex/skills"),
                InventorySourceScope::Repository,
            );
        }
        Ok(())
    }

    fn plan_plugin(
        &mut self,
        plugin_id: String,
        deadline: Instant,
    ) -> Result<(), InventoryScanError> {
        let (name, marketplace) = plugin_id
            .split_once('@')
            .ok_or(InventoryScanError::Unavailable)?;
        let versions = self
            .host
            .config_root
            .join("plugins/cache")
            .join(marketplace)
            .join(name);
        let root = self.pinned_root(&versions)?;
        let identity = file_identity(root.identity());
        // The fixed Host's explicit local installation wins regardless
        // of how many obsolete version directories are in the cache.
        let local = match fs::symlink_metadata(versions.join("local")) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            _ => return Err(InventoryScanError::Unavailable),
        };
        let entries = if local {
            Vec::new()
        } else {
            root.list_directory(None, self.remaining_items as usize, deadline)
                .map_err(|_| InventoryScanError::Unavailable)?
        };
        self.remaining_items = self
            .remaining_items
            .checked_sub(entries.len() as u32)
            .ok_or(InventoryScanError::Budget)?;
        let names = entries
            .iter()
            .filter(|entry| entry.entry_type == ConfinedEntryType::Directory)
            .filter(|entry| {
                entry
                    .name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b".+-_".contains(&byte))
            })
            .map(|entry| entry.name.as_str())
            .collect::<Vec<_>>();
        let selected = if local {
            "local"
        } else if names.len() == 1 {
            names[0]
        } else {
            return Err(InventoryScanError::Unavailable);
        };
        let plugin = versions.join(selected);
        let proof = DirectoryProof {
            path: versions,
            root,
            identity,
        };
        if !proof.current() {
            return Err(InventoryScanError::Changed);
        }
        self.directory_proofs.push(proof);
        let manifest = self
            .read_optional(&plugin.join(".codex-plugin/plugin.json"), deadline)?
            .ok_or(InventoryScanError::Unavailable)?;
        // The new Agent Plugin layout has different direct-child rules;
        // absence is proven rather than silently treating it as legacy.
        if self
            .read_optional(&plugin.join("plugin.json"), deadline)?
            .as_deref()
            .is_some_and(evertrace_codex::inventory::is_agent_plugin_manifest)
        {
            return Err(InventoryScanError::Unavailable);
        }
        let mut paths = match evertrace_codex::inventory::plugin_skill_paths(&manifest, &plugin) {
            Ok(paths) => paths,
            Err(InventoryAssetError::Invalid) => return Ok(()),
            Err(InventoryAssetError::Unsupported) => return Err(InventoryScanError::Unavailable),
        };
        let migrated = plugin.join(".codex-plugin/migrated-command-skills");
        match fs::symlink_metadata(&migrated) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
                paths.push(migrated)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if self.read_optional(&migrated, deadline)?.is_some() {
                    return Err(InventoryScanError::Changed);
                }
            }
            _ => return Err(InventoryScanError::Unavailable),
        }
        paths.sort();
        paths.dedup();
        for path in paths {
            self.add_root(
                path,
                InventorySourceScope::Plugin {
                    plugin_id: plugin_id.clone(),
                },
            );
        }
        Ok(())
    }

    fn add_source(&mut self, path: PathBuf, scope: InventorySourceScope) {
        let source = InventorySource {
            scope,
            root: Some(path.to_string_lossy().into_owned()),
            observed: true,
            entries: Vec::new(),
        };
        if !self.snapshot.sources.contains(&source) {
            self.snapshot.sources.push(source);
        }
    }

    fn add_unobserved_source(&mut self, scope: InventorySourceScope) {
        let source = InventorySource {
            scope,
            root: None,
            observed: false,
            entries: Vec::new(),
        };
        if !self.snapshot.sources.contains(&source) {
            self.snapshot.sources.push(source);
        }
    }

    fn add_root(&mut self, path: PathBuf, scope: InventorySourceScope) {
        self.add_source(path.clone(), scope.clone());
        self.work.push_back(ScanItem::AssetRoot {
            path,
            scope,
            depth: 0,
            mode: DirectoryScanMode::CodexSkills,
        });
    }

    fn read_optional(
        &mut self,
        path: &Path,
        deadline: Instant,
    ) -> Result<Option<Vec<u8>>, InventoryScanError> {
        self.read_optional_prefix(path, None, deadline)
    }

    fn read_optional_prefix(
        &mut self,
        path: &Path,
        prefix_limit: Option<u64>,
        deadline: Instant,
    ) -> Result<Option<Vec<u8>>, InventoryScanError> {
        let (root, relative) = self.confined_parent(path)?;
        let identity = root
            .probe_regular_file(&relative, deadline)
            .map_err(|_| InventoryScanError::Unavailable)?;
        let bytes = match identity {
            Some(identity) => {
                let length = prefix_limit.map_or(identity.size, |limit| limit.min(identity.size));
                if length > self.remaining_bytes {
                    return Err(InventoryScanError::Budget);
                }
                let bytes = if prefix_limit.is_some() {
                    let mut bytes = Vec::new();
                    while (bytes.len() as u64) < length {
                        let part = root
                            .read_range(
                                &relative,
                                identity,
                                bytes.len() as u64,
                                (length - bytes.len() as u64) as usize,
                                deadline,
                            )
                            .map_err(|_| InventoryScanError::Changed)?;
                        if part.bytes.is_empty() {
                            return Err(InventoryScanError::Changed);
                        }
                        bytes.extend(part.bytes);
                    }
                    bytes
                } else {
                    let file = root
                        .read(&relative, read_limits(self.remaining_bytes, deadline))
                        .map_err(|_| InventoryScanError::Unavailable)?;
                    if file.identity != identity {
                        return Err(InventoryScanError::Changed);
                    }
                    file.bytes
                };
                self.remaining_bytes = self
                    .remaining_bytes
                    .checked_sub(bytes.len() as u64)
                    .ok_or(InventoryScanError::Budget)?;
                Some(bytes)
            }
            None => None,
        };
        self.file_proofs.push(FileProof {
            path: path.to_owned(),
            root,
            relative,
            identity,
        });
        Ok(bytes)
    }

    pub(crate) fn advance(&mut self, key: &DeviceKey) -> Result<bool, InventoryScanError> {
        if !self.host.current() {
            return Err(InventoryScanError::Changed);
        }
        let start = Instant::now();
        let deadline = start + QUANTUM.min(self.remaining_time);
        let result = self.advance_before(key, deadline);
        self.remaining_time = self.remaining_time.saturating_sub(start.elapsed());
        if !matches!(result, Ok(true)) && self.remaining_time.is_zero() {
            return Err(InventoryScanError::Budget);
        }
        result
    }

    fn is_excluded_agy_dir(&self, path: &Path) -> bool {
        is_evertrace_plugin_dir(path, &self.host.config_root)
            || self
                .excluded_agy_dirs
                .iter()
                .any(|excluded| path.starts_with(excluded))
    }

    fn advance_before(
        &mut self,
        key: &DeviceKey,
        deadline: Instant,
    ) -> Result<bool, InventoryScanError> {
        for _ in 0..QUANTUM_ITEMS {
            if Instant::now() >= deadline {
                return Ok(false);
            }
            if let Some(directory) = self.directories.last_mut() {
                if let Some(entry) = directory.entries.next() {
                    let entry = entry.map_err(|_| InventoryScanError::Unavailable)?;
                    let classified = directory.classify(entry)?;
                    self.consume_item()?;
                    if let Some(item) = classified {
                        self.work.push_back(item);
                    }
                    continue;
                }
                let directory = self
                    .directories
                    .pop()
                    .ok_or(InventoryScanError::Unavailable)?;
                self.directory_proofs.push(directory.finish()?);
            }
            let Some(item) = self.work.pop_front() else {
                return Ok(true);
            };
            self.consume_item()?;
            match item {
                ScanItem::RepositoryDirectory(path) => self.plan_repository_directory(path)?,
                ScanItem::Configuration(path) => {
                    if let Some(bytes) = self.read_optional(&path, deadline)? {
                        let selection = source_selection(&bytes, None)
                            .map_err(|_| InventoryScanError::Unavailable)?;
                        if selection.source_overrides_present || !selection.observed {
                            return Err(InventoryScanError::Unavailable);
                        }
                    }
                }
                ScanItem::Plugin(id) => self.plan_plugin(id, deadline)?,
                ScanItem::AssetRoot {
                    path,
                    mut scope,
                    depth,
                    mode,
                } => {
                    if matches!(mode, DirectoryScanMode::Agy { .. }) {
                        if self.is_excluded_agy_dir(&path) {
                            continue;
                        }
                        if let Some(plugin_scope) =
                            resolve_agy_dir_scope(&self.agy_dir_scopes, &path)
                        {
                            scope = plugin_scope.clone();
                            self.add_source(path.clone(), plugin_scope);
                        }
                    }
                    match fs::symlink_metadata(&path) {
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            if self.probe_optional_file(&path, deadline)?.is_some() {
                                return Err(InventoryScanError::Changed);
                            }
                        }
                        Err(_) => return Err(InventoryScanError::Unavailable),
                        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
                            let root = self.pinned_root(&path)?;
                            self.directories.push(DirectoryScan::open_with_root(
                                root, path, scope, depth, mode,
                            )?);
                        }
                        Ok(metadata)
                            if depth == 0
                                && metadata.is_file()
                                && !metadata.file_type().is_symlink() =>
                        {
                            if let DirectoryScanMode::Pi {
                                asset_kind,
                                resource_kind,
                                base_dir,
                                ..
                            } = mode
                            {
                                if !(resource_kind == Some(PiResourceKind::Extensions)
                                    && is_managed_evertrace_extension(
                                        &path,
                                        &self.host.config_root,
                                    ))
                                {
                                    self.work.push_back(ScanItem::AssetFile {
                                        path,
                                        scope,
                                        asset_kind,
                                        policy: AssetRecordPolicy::Pi {
                                            resource_kind,
                                            base_dir,
                                        },
                                    });
                                }
                            } else {
                                return Err(InventoryScanError::Unavailable);
                            }
                        }
                        Ok(_) => return Err(InventoryScanError::Unavailable),
                    }
                }
                ScanItem::Instructions(path, scope) => {
                    if self.remaining_instruction_bytes == 0 {
                        continue;
                    }
                    let fallback = self.selection.codex()?.instruction_fallback_names.clone();
                    let names = ["AGENTS.override.md".to_owned(), "AGENTS.md".to_owned()]
                        .into_iter()
                        .chain(fallback)
                        .collect::<Vec<_>>();
                    for name in names {
                        let candidate = path.join(name);
                        if let Some(bytes) = self.read_optional_prefix(
                            &candidate,
                            Some(self.remaining_instruction_bytes),
                            deadline,
                        )? {
                            if let Some(bytes) =
                                instruction_prefix(&bytes, &mut self.remaining_instruction_bytes)
                            {
                                self.record_asset(
                                    candidate,
                                    scope,
                                    InventoryAssetKind::Instruction,
                                    &bytes,
                                    key,
                                    &AssetRecordPolicy::Codex,
                                )?;
                            }
                            break;
                        }
                    }
                }
                ScanItem::PiContextDirectory(directory, scope) => {
                    for name in PI_CONTEXT_FILENAMES {
                        let candidate = directory.join(name);
                        if let Some(bytes) = self.read_optional(&candidate, deadline)? {
                            if !String::from_utf8_lossy(&bytes).trim().is_empty() {
                                self.record_asset(
                                    candidate,
                                    scope,
                                    InventoryAssetKind::Instruction,
                                    &bytes,
                                    key,
                                    &AssetRecordPolicy::Unfiltered,
                                )?;
                            }
                            break;
                        }
                    }
                }
                ScanItem::OptionalInstruction(path, scope) => {
                    if let Some(bytes) = self.read_optional(&path, deadline)?
                        && !String::from_utf8_lossy(&bytes).trim().is_empty()
                    {
                        self.record_asset(
                            path,
                            scope,
                            InventoryAssetKind::Instruction,
                            &bytes,
                            key,
                            &AssetRecordPolicy::Unfiltered,
                        )?;
                    }
                }
                ScanItem::AssetFile {
                    path,
                    scope,
                    asset_kind,
                    policy,
                } => {
                    let bytes = self
                        .read_optional(&path, deadline)?
                        .ok_or(InventoryScanError::Changed)?;
                    if matches!(policy, AssetRecordPolicy::Agy)
                        && asset_kind == InventoryAssetKind::Instruction
                        && String::from_utf8_lossy(&bytes).trim().is_empty()
                    {
                        continue;
                    }
                    self.record_asset(path, scope, asset_kind, &bytes, key, &policy)?;
                }
            }
        }
        Ok(false)
    }

    fn record_asset(
        &mut self,
        path: PathBuf,
        scope: InventorySourceScope,
        asset_kind: InventoryAssetKind,
        bytes: &[u8],
        key: &DeviceKey,
        policy: &AssetRecordPolicy,
    ) -> Result<(), InventoryScanError> {
        let (codex_selection, use_agy_frontmatter, deduplicate) = match policy {
            AssetRecordPolicy::Codex => (Some(self.selection.codex()?), false, false),
            AssetRecordPolicy::Pi {
                resource_kind,
                base_dir,
            } => {
                let selection = self.selection.pi()?;
                if let Some(kind) = resource_kind
                    && !selection.asset_enabled(
                        &scope,
                        *kind,
                        &path,
                        base_dir,
                        &self.host.config_root,
                    )
                {
                    return Ok(());
                }
                (None, false, true)
            }
            AssetRecordPolicy::Agy => (None, true, true),
            AssetRecordPolicy::Unfiltered => (None, false, true),
        };
        if let Some((signature, payload)) = inventory_asset(
            &path,
            scope,
            asset_kind,
            bytes,
            key,
            codex_selection,
            use_agy_frontmatter,
        )? {
            let duplicate = deduplicate
                && self.snapshot.signatures.iter().any(|existing| {
                    existing.scope == signature.scope
                        && existing.source_path == signature.source_path
                });
            if !duplicate {
                self.protected
                    .insert(signature.content_cas_ref.clone(), payload);
                self.snapshot.signatures.push(signature);
            }
        }
        Ok(())
    }

    pub(crate) fn verify_complete(
        &mut self,
        deadline: Instant,
    ) -> Result<bool, InventoryScanError> {
        if !self.work.is_empty() || !self.directories.is_empty() || !self.host.current() {
            return Err(InventoryScanError::Changed);
        }
        let started = Instant::now();
        let deadline = deadline.min(started + self.remaining_time);
        let total = self.directory_proofs.len() + self.file_proofs.len() + self.marker_proofs.len();
        for _ in 0..QUANTUM_ITEMS {
            if self.verified_proofs == total {
                for source in &mut self.snapshot.sources {
                    source.entries.clear();
                }
                for entry in self.verified_entries.values() {
                    let source =
                        self.snapshot
                            .sources
                            .iter_mut()
                            .filter(|source| {
                                source.observed
                                    && source.root.as_ref().is_some_and(|root| {
                                        Path::new(&entry.path).starts_with(root)
                                    })
                            })
                            .max_by_key(|source| source.root.as_ref().map_or(0, String::len))
                            .ok_or(InventoryScanError::Unavailable)?;
                    source.entries.push(entry.clone());
                }
                self.snapshot
                    .sources
                    .sort_by(|a, b| (&a.scope, &a.root).cmp(&(&b.scope, &b.root)));
                self.snapshot
                    .signatures
                    .sort_by(|a, b| (&a.scope, &a.source_path).cmp(&(&b.scope, &b.source_path)));
                self.snapshot
                    .validate()
                    .map_err(|_| InventoryScanError::Unavailable)?;
                return Ok(true);
            }
            if Instant::now() >= deadline {
                break;
            }
            let entry = if self.verified_proofs < self.directory_proofs.len() {
                let proof = &self.directory_proofs[self.verified_proofs];
                if !proof.current() {
                    return Err(InventoryScanError::Changed);
                }
                InventoryPathState {
                    path: proof.path.to_string_lossy().into_owned(),
                    directory: true,
                    selection_only: false,
                    identity: Some(proof.identity),
                }
            } else if self.verified_proofs < self.directory_proofs.len() + self.file_proofs.len() {
                let proof = &self.file_proofs[self.verified_proofs - self.directory_proofs.len()];
                if !proof.current(deadline) {
                    return Err(InventoryScanError::Changed);
                }
                InventoryPathState {
                    path: proof.path.to_string_lossy().into_owned(),
                    directory: false,
                    selection_only: false,
                    identity: proof.identity.map(file_identity),
                }
            } else {
                let proof = &self.marker_proofs
                    [self.verified_proofs - self.directory_proofs.len() - self.file_proofs.len()];
                if !marker_current(proof, deadline) {
                    return Err(InventoryScanError::Changed);
                }
                proof.clone()
            };
            if let Some(previous) = self.verified_entries.get(&entry.path) {
                if previous != &entry
                    && !(entry.selection_only
                        && !previous.selection_only
                        && same_marker_identity(previous, &entry))
                {
                    return Err(InventoryScanError::Changed);
                }
            } else {
                self.verified_entries.insert(entry.path.clone(), entry);
            }
            self.verified_proofs += 1;
        }
        self.remaining_time = self.remaining_time.saturating_sub(started.elapsed());
        if self.remaining_time.is_zero() {
            Err(InventoryScanError::Budget)
        } else {
            Ok(false)
        }
    }
}

pub(super) fn instruction_prefix(bytes: &[u8], remaining: &mut u64) -> Option<Vec<u8>> {
    let bytes = &bytes[..bytes
        .len()
        .min((*remaining).try_into().unwrap_or(usize::MAX))];
    let text = String::from_utf8_lossy(bytes);
    if text.trim().is_empty() {
        return None;
    }
    *remaining -= bytes.len() as u64;
    Some(text.into_owned().into_bytes())
}

pub(super) fn inventory_asset(
    path: &Path,
    scope: InventorySourceScope,
    asset_kind: InventoryAssetKind,
    bytes: &[u8],
    key: &DeviceKey,
    selection: Option<&FiniteSourceSelection>,
    use_agy_frontmatter: bool,
) -> Result<Option<(CapabilitySignature, ProtectedPayload)>, InventoryScanError> {
    let use_parent =
        selection.is_some() || path.file_name().and_then(|name| name.to_str()) == Some("SKILL.md");
    let fallback = if use_parent {
        path.parent().and_then(Path::file_name)
    } else {
        path.file_stem()
    }
    .and_then(|name| name.to_str())
    .ok_or(InventoryScanError::Unavailable)?;
    let parse_skill = |input: &[u8]| {
        if use_agy_frontmatter {
            evertrace_agy::inventory::authored_agy_skill_fields(input, fallback)
        } else {
            evertrace_codex::inventory::authored_skill_fields(input, fallback)
        }
    };
    if asset_kind == InventoryAssetKind::Skill {
        match parse_skill(bytes) {
            Ok((name, _)) if selection.is_none_or(|sel| sel.skill_enabled(path, &name)) => {}
            Ok(_) | Err(InventoryAssetError::Invalid) => return Ok(None),
            Err(InventoryAssetError::Unsupported) => return Err(InventoryScanError::Unavailable),
        }
    }
    let payload = protect(bytes, key).map_err(|_| InventoryScanError::Protection)?;
    let content_cas_ref = CasDigest::for_protected_bytes(payload.protected_bytes()).to_string();
    let (authored_name, authored_description) = if asset_kind == InventoryAssetKind::Skill {
        parse_skill(payload.protected_bytes())
            .map(|(name, description)| {
                (
                    Some(name),
                    (description.len() <= 4096).then_some(description),
                )
            })
            .unwrap_or((None, None))
    } else {
        (None, None)
    };
    Ok(Some((
        CapabilitySignature {
            asset_kind,
            source_path: path.to_string_lossy().into_owned(),
            scope,
            content_cas_ref,
            authored_name,
            authored_description,
            triggers: None,
            preconditions: None,
            key_actions: None,
            outputs: None,
            validation: None,
            failure_boundaries: None,
        },
        payload,
    )))
}

pub(crate) fn inventory_snapshot_current(
    snapshot: &CapabilityInventorySnapshot,
    deadline: Instant,
) -> bool {
    if snapshot.validate().is_err() {
        return false;
    }
    let mut count = 0usize;
    for source in &snapshot.sources {
        for entry in &source.entries {
            count += 1;
            if count > inventory_budget().max_items as usize || Instant::now() >= deadline {
                return false;
            }
            let path = Path::new(&entry.path);
            if entry.selection_only {
                if !marker_current(entry, deadline) {
                    return false;
                }
                continue;
            }
            let current = if entry.directory {
                let Ok(root) = ConfinedRoot::open_external_source(path) else {
                    return false;
                };
                let Ok(pinned) = root.proc_cwd_path() else {
                    return false;
                };
                let Ok(metadata) = fs::metadata(pinned) else {
                    return false;
                };
                if root.revalidate_stable().is_err() {
                    return false;
                }
                metadata_identity(&metadata).ok()
            } else {
                let Ok((root, relative)) = confined_parent(path) else {
                    return false;
                };
                let Ok(identity) = root.probe_regular_file(&relative, deadline) else {
                    return false;
                };
                identity.map(file_identity)
            };
            if current != entry.identity {
                return false;
            }
        }
    }
    count > 0
}

pub(super) fn queue_repository_directories(
    work: &mut VecDeque<ScanItem>,
    mut ancestors: Vec<PathBuf>,
    boundary: &Path,
) {
    ancestors.retain(|path| path.starts_with(boundary));
    ancestors.reverse();
    for directory in ancestors {
        work.push_back(ScanItem::Configuration(
            directory.join(".codex/config.toml"),
        ));
        work.push_back(ScanItem::RepositoryDirectory(directory));
    }
}

pub(super) fn select_root_boundary(
    ancestors: &[PathBuf],
    markers: &[String],
    remaining: &mut u32,
    deadline: Instant,
) -> Result<(PathBuf, Vec<InventoryPathState>), InventoryScanError> {
    let cwd = ancestors.first().ok_or(InventoryScanError::Unavailable)?;
    let mut proofs = Vec::new();
    for directory in ancestors {
        for name in markers {
            *remaining = remaining.checked_sub(1).ok_or(InventoryScanError::Budget)?;
            let proof = marker_state(&directory.join(name), deadline)?;
            let present = proof.identity.is_some();
            proofs.push(proof);
            if present {
                return Ok((directory.clone(), proofs));
            }
        }
    }
    Ok((cwd.clone(), proofs))
}

fn marker_state(path: &Path, deadline: Instant) -> Result<InventoryPathState, InventoryScanError> {
    if Instant::now() >= deadline {
        return Err(InventoryScanError::Budget);
    }
    let (parent, relative) = confined_parent(path)?;
    let pinned = parent
        .proc_cwd_path()
        .map_err(|_| InventoryScanError::Changed)?;
    let (directory, identity) = match fs::symlink_metadata(pinned.join(&relative)) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
            let root = ConfinedRoot::open_external_source(path)
                .map_err(|_| InventoryScanError::Unavailable)?;
            let identity = file_identity(root.identity());
            if identity != metadata_identity(&metadata)? {
                return Err(InventoryScanError::Changed);
            }
            root.revalidate_stable()
                .map_err(|_| InventoryScanError::Changed)?;
            (true, Some(identity))
        }
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
            let identity = parent
                .probe_regular_file(&relative, deadline)
                .map_err(|_| InventoryScanError::Unavailable)?
                .ok_or(InventoryScanError::Changed)?;
            if file_identity(identity) != metadata_identity(&metadata)? {
                return Err(InventoryScanError::Changed);
            }
            (false, Some(file_identity(identity)))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if parent
                .probe_regular_file(&relative, deadline)
                .map_err(|_| InventoryScanError::Unavailable)?
                .is_some()
            {
                return Err(InventoryScanError::Changed);
            }
            (false, None)
        }
        _ => return Err(InventoryScanError::Unavailable),
    };
    parent
        .revalidate_stable()
        .map_err(|_| InventoryScanError::Changed)?;
    Ok(InventoryPathState {
        path: path.to_string_lossy().into_owned(),
        directory,
        selection_only: true,
        identity,
    })
}

fn same_marker_identity(left: &InventoryPathState, right: &InventoryPathState) -> bool {
    left.directory == right.directory
        && left.identity.map(|value| (value.device, value.inode))
            == right.identity.map(|value| (value.device, value.inode))
}

fn marker_current(proof: &InventoryPathState, deadline: Instant) -> bool {
    marker_state(Path::new(&proof.path), deadline)
        .is_ok_and(|current| same_marker_identity(proof, &current))
}

pub(super) fn file_identity(value: ConfinedFileIdentity) -> InventoryPathIdentity {
    InventoryPathIdentity {
        device: value.device,
        inode: value.inode,
        size: value.size,
        mtime_seconds: value.mtime_seconds,
        mtime_nanoseconds: value.mtime_nanoseconds,
        ctime_seconds: value.ctime_seconds,
        ctime_nanoseconds: value.ctime_nanoseconds,
    }
}

pub(super) fn metadata_identity(
    value: &fs::Metadata,
) -> Result<InventoryPathIdentity, InventoryScanError> {
    Ok(InventoryPathIdentity {
        device: value.dev(),
        inode: value.ino(),
        size: value.size(),
        mtime_seconds: value.mtime(),
        mtime_nanoseconds: value
            .mtime_nsec()
            .try_into()
            .map_err(|_| InventoryScanError::Changed)?,
        ctime_seconds: value.ctime(),
        ctime_nanoseconds: value
            .ctime_nsec()
            .try_into()
            .map_err(|_| InventoryScanError::Changed)?,
    })
}

pub(super) fn read_limits(bytes: u64, deadline: Instant) -> ConfinedReadLimits {
    ConfinedReadLimits {
        single_file_remaining: bytes,
        untracked_total_remaining: bytes,
        bundle_remaining: bytes,
        deadline,
    }
}

fn resolve_agy_dir_scope(
    agy_dir_scopes: &BTreeMap<PathBuf, InventorySourceScope>,
    path: &Path,
) -> Option<InventorySourceScope> {
    path.ancestors()
        .find_map(|dir| agy_dir_scopes.get(dir).cloned())
}

fn existing_parent_dir(path: &Path) -> Result<(&Path, PathBuf), InventoryScanError> {
    let mut parent = path.parent().ok_or(InventoryScanError::Unavailable)?;
    loop {
        match fs::symlink_metadata(parent) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => break,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                parent = parent.parent().ok_or(InventoryScanError::Unavailable)?;
            }
            _ => return Err(InventoryScanError::Unavailable),
        }
    }
    let relative = path
        .strip_prefix(parent)
        .map_err(|_| InventoryScanError::Unavailable)?
        .to_owned();
    Ok((parent, relative))
}

pub(super) fn confined_parent(path: &Path) -> Result<(ConfinedRoot, PathBuf), InventoryScanError> {
    let (parent, relative) = existing_parent_dir(path)?;
    let root =
        ConfinedRoot::open_external_source(parent).map_err(|_| InventoryScanError::Unavailable)?;
    Ok((root, relative))
}
