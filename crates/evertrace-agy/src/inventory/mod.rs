//! Read-only Antigravity (AGY) customization discovery and finite asset planning.
//!
//! Follows AGY discovery boundaries (global `~/.gemini/AGENTS.md`, `~/.gemini/config/{rules,skills,plugins}`,
//! and workspace `worktree_root..=cwd` `GEMINI.md`/`AGENTS.md` + `.agents`/`.agent`/`_agents`/`_agent`),
//! excludes EverTrace's own managed plugin, and fails closed (`selections_observed = false`) on malformed,
//! symlinked, unsafe-permission, or external/complex manifest configurations.

mod frontmatter;

pub use frontmatter::authored_agy_skill_fields;

use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs, io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Instant,
};

use evertrace_codex::{install::current_uid, inventory::InventoryParseError};
use evertrace_domain::inventory::{
    InventoryAssetKind, InventoryPathIdentity, InventorySourceScope,
};
use serde_json::Value;

use crate::{
    AGY_PLUGIN_NAME, SafeMetaError, ancestors_are_real_dirs, check_safe_dir,
    normalize_lexical_absolute, read_safe_optional_bounded_file, validate_safe_dir_meta,
    validate_safe_file_meta,
};

const AGY_CONTEXT_FILENAMES: &[&str] = &["GEMINI.md", "AGENTS.md"];
const AGY_WORKSPACE_AGENT_DIRS: &[&str] = &[".agents", ".agent", "_agents", "_agent"];
const AGY_GLOBAL_CONFIG_FILE: &str = "config.json";
const AGY_PLUGIN_MANIFEST_FILE: &str = "plugin.json";
const AGY_SKILLS_MANIFEST_FILE: &str = "skills.json";
const AGY_PLUGINS_MANIFEST_FILE: &str = "plugins.json";
const AGY_RULES_MANIFEST_FILE: &str = "rules.json";

const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
const MAX_MANIFEST_ENTRIES: usize = 64;
const MAX_PLUGINS_PER_DIR: usize = 128;
const MAX_SKILL_SUBTREE_DEPTH: usize = 6;
const MAX_ANCESTOR_DEPTH: usize = 128;
const MAX_PLUGIN_ID_CHARS: usize = 256;
const ALT_PLUGIN_DIRS: [&str; 2] = [".antigravity-plugin", ".gemini-plugin"];

/// Directory/file entry names skipped during both AGY manifest planning and
/// directory scanning (hidden dot-entries and `node_modules`).
pub fn is_skipped_agy_scan_entry_name(name: &str) -> bool {
    name.starts_with('.') || name == "node_modules"
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum AgyResourceKind {
    Rules,
    /// Default `skills/` root: checks immediate child directories (`<root>/<skill>/SKILL.md`).
    Skills,
    /// Explicit manifest-selected skill tree (`skills.json`): recursively discovers `SKILL.md`.
    ManifestSkills,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct AgyGlobalPluginConfig {
    plugins: BTreeMap<String, bool>,
}

impl AgyGlobalPluginConfig {
    fn parse(bytes: &[u8]) -> Result<Self, InventoryParseError> {
        let parsed = parse_json_object(bytes)?;
        let mut config = Self::default();
        if let Some(plugins_val) = parsed.get("plugins") {
            let plugins_obj = plugins_val.as_object().ok_or(InventoryParseError)?;
            if plugins_obj.len() > MAX_PLUGINS_PER_DIR * 2 {
                return Err(InventoryParseError);
            }
            for (dir_name, entry_val) in plugins_obj {
                if !valid_plugin_id(dir_name) {
                    return Err(InventoryParseError);
                }
                let entry_obj = entry_val.as_object().ok_or(InventoryParseError)?;
                if let Some(enabled_val) = entry_obj.get("enabled") {
                    let enabled = enabled_val.as_bool().ok_or(InventoryParseError)?;
                    config.plugins.insert(dir_name.clone(), enabled);
                }
            }
        }
        Ok(config)
    }

    fn plugin_enabled_override(&self, dir_name: &str) -> Option<bool> {
        self.plugins.get(dir_name).copied()
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct AgyPluginManifest {
    name: Option<String>,
    disabled: bool,
}

impl AgyPluginManifest {
    fn parse(bytes: &[u8]) -> Result<Self, InventoryParseError> {
        let parsed = parse_json_object(bytes)?;
        let name = match parsed.get("name") {
            None => None,
            Some(value) => {
                let text = value.as_str().ok_or(InventoryParseError)?;
                if !valid_plugin_id(text) {
                    return Err(InventoryParseError);
                }
                Some(text.to_owned())
            }
        };
        let disabled = match parsed.get("disabled") {
            None => false,
            Some(value) => value.as_bool().ok_or(InventoryParseError)?,
        };
        Ok(Self { name, disabled })
    }

    fn is_enabled(&self, dir_name: &str, global: &AgyGlobalPluginConfig) -> bool {
        if dir_name == AGY_PLUGIN_NAME || self.name.as_deref() == Some(AGY_PLUGIN_NAME) {
            return false;
        }
        global
            .plugin_enabled_override(dir_name)
            .unwrap_or(!self.disabled)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct AgyManifestSelection {
    paths: Vec<PathBuf>,
    observed: bool,
}

fn parse_agy_path_manifest(
    bytes: &[u8],
    base_dir: &Path,
    boundary_root: &Path,
) -> Result<AgyManifestSelection, InventoryParseError> {
    let base_dir = base_dir
        .to_str()
        .and_then(normalize_lexical_absolute)
        .ok_or(InventoryParseError)?;
    let boundary_root = boundary_root
        .to_str()
        .and_then(normalize_lexical_absolute)
        .ok_or(InventoryParseError)?;
    if !base_dir.starts_with(&boundary_root) {
        return Err(InventoryParseError);
    }
    let parsed = parse_json_object(bytes)?;
    let mut selection = AgyManifestSelection {
        paths: Vec::new(),
        observed: true,
    };

    for complex_key in ["inherits", "exclude", "include_only"] {
        if let Some(value) = parsed.get(complex_key) {
            let array = value.as_array().ok_or(InventoryParseError)?;
            if !array.is_empty() {
                selection.observed = false;
            }
        }
    }

    if let Some(entries_val) = parsed.get("entries") {
        let entries = entries_val.as_array().ok_or(InventoryParseError)?;
        if entries.len() > MAX_MANIFEST_ENTRIES {
            return Err(InventoryParseError);
        }
        for entry in entries {
            let obj = entry.as_object().ok_or(InventoryParseError)?;
            for filter_key in ["include_only", "exclude"] {
                if let Some(value) = obj.get(filter_key) {
                    let array = value.as_array().ok_or(InventoryParseError)?;
                    if !array.is_empty() {
                        selection.observed = false;
                    }
                }
            }
            let raw_path = obj
                .get("path")
                .and_then(Value::as_str)
                .ok_or(InventoryParseError)?;
            if raw_path.is_empty()
                || raw_path.len() > 1024
                || raw_path.chars().any(char::is_control)
            {
                return Err(InventoryParseError);
            }
            if let Some(resolved) =
                resolve_bounded_manifest_path(raw_path, &base_dir, &boundary_root)
            {
                if !selection.paths.contains(&resolved) {
                    selection.paths.push(resolved);
                }
            } else {
                selection.observed = false;
            }
        }
    }
    Ok(selection)
}

/// Returns true if `path` is inside `<config_dir>/plugins/evertrace` (EverTrace's own plugin).
pub fn is_evertrace_plugin_dir(path: &Path, config_dir: &Path) -> bool {
    path.starts_with(config_dir.join("plugins").join(AGY_PLUGIN_NAME))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgyAssetRootDescriptor {
    pub scope: InventorySourceScope,
    pub asset_kind: InventoryAssetKind,
    pub resource_kind: AgyResourceKind,
    pub root: PathBuf,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AgyPlanError {
    Invalid,
    Budget,
}

#[derive(Clone, Copy, Debug)]
pub struct AgyPlanBudget {
    pub remaining_bytes: u64,
    pub remaining_items: u32,
    pub deadline: Instant,
}

impl AgyPlanBudget {
    fn check_time(&self) -> Result<(), AgyPlanError> {
        if Instant::now() >= self.deadline {
            return Err(AgyPlanError::Budget);
        }
        Ok(())
    }

    fn consume_item(&mut self) -> Result<(), AgyPlanError> {
        self.check_time()?;
        self.remaining_items = self
            .remaining_items
            .checked_sub(1)
            .ok_or(AgyPlanError::Budget)?;
        Ok(())
    }

    fn consume_bytes(&mut self, len: u64) -> Result<(), AgyPlanError> {
        self.remaining_bytes = self
            .remaining_bytes
            .checked_sub(len)
            .ok_or(AgyPlanError::Budget)?;
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgyFiniteAssetPlan {
    pub gemini_dir: PathBuf,
    pub config_dir: PathBuf,
    pub instruction_files: Vec<(InventorySourceScope, PathBuf)>,
    /// Direct `SKILL.md` files explicitly named in `skills.json` manifests.
    pub skill_files: Vec<(InventorySourceScope, PathBuf)>,
    pub roots: Vec<AgyAssetRootDescriptor>,
    /// Plugin directories (EverTrace own plugin, renamed EverTrace manifests, or disabled plugins)
    /// that recursive skill scans must skip even when an ancestor directory is listed in `skills.json`.
    pub excluded_plugin_dirs: Vec<PathBuf>,
    /// Enabled plugin directories discovered inside manifest-selected skill trees, mapping each
    /// plugin root directory to its `InventorySourceScope::Plugin` so recursive scans keep plugin
    /// scope instead of duplicating records under the manifest's enclosing scope.
    pub plugin_dir_scopes: BTreeMap<PathBuf, InventorySourceScope>,
    /// Inspected regular config/manifest files paired with the `InventoryPathIdentity`
    /// observed during planning (`None` when absent), for TOCTOU `FileProof` verification.
    pub inspected_files: Vec<(PathBuf, Option<InventoryPathIdentity>)>,
    /// Inspected directories paired with the `InventoryPathIdentity` observed during planning
    /// (`None` when absent), for TOCTOU `DirectoryProof` / absence-proof verification.
    pub inspected_dirs: Vec<(PathBuf, Option<InventoryPathIdentity>)>,
    /// Fail-closed: false when any global/workspace config, plugin metadata, path manifest,
    /// symlink, or permission boundary could not be finitely and safely observed.
    pub selections_observed: bool,
}

#[derive(Debug, Eq, PartialEq)]
enum PluginDirBoundary {
    NotPlugin,
    Enabled(String),
    Excluded { without_manifest: bool },
    Invalid,
}

struct AgyPlanBuilder<'a> {
    allowed_uids: [u32; 1],
    global_cfg: AgyGlobalPluginConfig,
    plan: AgyFiniteAssetPlan,
    budget: &'a mut AgyPlanBudget,
}

impl<'a> AgyPlanBuilder<'a> {
    fn new(
        gemini_dir: PathBuf,
        config_dir: PathBuf,
        uid: u32,
        budget: &'a mut AgyPlanBudget,
    ) -> Self {
        let excluded_plugin_dirs = vec![config_dir.join("plugins").join(AGY_PLUGIN_NAME)];
        Self {
            allowed_uids: [uid],
            global_cfg: AgyGlobalPluginConfig::default(),
            plan: AgyFiniteAssetPlan {
                gemini_dir,
                config_dir,
                instruction_files: Vec::new(),
                skill_files: Vec::new(),
                roots: Vec::new(),
                excluded_plugin_dirs,
                plugin_dir_scopes: BTreeMap::new(),
                inspected_files: Vec::new(),
                inspected_dirs: Vec::new(),
                selections_observed: true,
            },
            budget,
        }
    }

    fn record_inspected_dir(&mut self, path: PathBuf, id: Option<InventoryPathIdentity>) {
        push_inspected_entry(
            &mut self.plan.inspected_dirs,
            path,
            id,
            &mut self.plan.selections_observed,
        );
    }

    fn record_inspected_file(&mut self, path: PathBuf, id: Option<InventoryPathIdentity>) {
        push_inspected_entry(
            &mut self.plan.inspected_files,
            path,
            id,
            &mut self.plan.selections_observed,
        );
    }

    fn record_inspected_target(
        &mut self,
        path: PathBuf,
        is_file: bool,
        id: Option<InventoryPathIdentity>,
    ) {
        if is_file {
            self.record_inspected_file(path, id);
        } else {
            self.record_inspected_dir(path, id);
        }
    }

    fn push_excluded_plugin_dir(&mut self, path: PathBuf) {
        if !self.plan.excluded_plugin_dirs.contains(&path) {
            self.plan.excluded_plugin_dirs.push(path);
        }
    }

    fn add_checked_root(
        &mut self,
        scope: InventorySourceScope,
        asset_kind: InventoryAssetKind,
        resource_kind: AgyResourceKind,
        root: PathBuf,
    ) {
        match check_safe_dir(&root, &self.allowed_uids) {
            Ok(_) | Err(SafeMetaError::NotFound) => {
                let descriptor = AgyAssetRootDescriptor {
                    scope,
                    asset_kind,
                    resource_kind,
                    root,
                };
                if !self.plan.roots.contains(&descriptor) {
                    self.plan.roots.push(descriptor);
                }
            }
            Err(_) => {
                self.plan.selections_observed = false;
            }
        }
    }

    fn add_rules_and_skills_roots(&mut self, scope: InventorySourceScope, base_dir: &Path) {
        self.add_checked_root(
            scope.clone(),
            InventoryAssetKind::Instruction,
            AgyResourceKind::Rules,
            base_dir.join("rules"),
        );
        self.add_checked_root(
            scope,
            InventoryAssetKind::Skill,
            AgyResourceKind::Skills,
            base_dir.join("skills"),
        );
    }

    fn probe_and_record_dir(&mut self, dir: &Path) -> Option<InventoryPathIdentity> {
        match check_safe_dir(dir, &self.allowed_uids) {
            Err(SafeMetaError::NotFound) => {
                self.record_inspected_dir(dir.to_path_buf(), None);
                None
            }
            Err(_) => {
                self.plan.selections_observed = false;
                None
            }
            Ok(meta) => match metadata_identity(&meta) {
                Ok(id) => {
                    self.record_inspected_dir(dir.to_path_buf(), Some(id));
                    Some(id)
                }
                Err(_) => {
                    self.plan.selections_observed = false;
                    None
                }
            },
        }
    }

    fn inspect_optional_file(&mut self, path: PathBuf) -> Result<Option<Vec<u8>>, AgyPlanError> {
        match read_safe_optional_file_budgeted(&path, &self.allowed_uids, self.budget)? {
            Ok(Some((bytes, id))) => {
                self.record_inspected_file(path, Some(id));
                Ok(Some(bytes))
            }
            Ok(None) => {
                self.record_inspected_file(path, None);
                Ok(None)
            }
            Err(_) => {
                self.plan.selections_observed = false;
                Ok(None)
            }
        }
    }

    fn inspect_alternate_plugin_manifest(&mut self, dir: &Path) -> bool {
        for rel in ALT_PLUGIN_DIRS {
            let alt = dir.join(rel);
            if path_present_or_error(&alt) {
                return true;
            }
            self.record_inspected_dir(alt, None);
        }
        false
    }

    fn classify_plugin_dir_boundary(
        &mut self,
        dir: &Path,
        is_plugins_child: bool,
    ) -> Result<PluginDirBoundary, AgyPlanError> {
        let dir_name = dir.file_name().and_then(OsStr::to_str);
        let in_plugins_scope = is_plugins_child
            || dir.parent().and_then(Path::file_name) == Some(OsStr::new("plugins"));
        if in_plugins_scope && dir_name == Some(AGY_PLUGIN_NAME) {
            self.push_excluded_plugin_dir(dir.to_path_buf());
            return Ok(PluginDirBoundary::Excluded {
                without_manifest: false,
            });
        }
        let manifest_path = dir.join(AGY_PLUGIN_MANIFEST_FILE);
        if let Some(bytes) = self.inspect_optional_file(manifest_path)? {
            let Some(plugin_dir_name) = dir_name.filter(|name| valid_plugin_id(name)) else {
                self.plan.selections_observed = false;
                return Ok(PluginDirBoundary::Invalid);
            };
            let Ok(manifest) = AgyPluginManifest::parse(&bytes) else {
                self.plan.selections_observed = false;
                return Ok(PluginDirBoundary::Invalid);
            };
            if !manifest.is_enabled(plugin_dir_name, &self.global_cfg) {
                self.push_excluded_plugin_dir(dir.to_path_buf());
                return Ok(PluginDirBoundary::Excluded {
                    without_manifest: false,
                });
            }
            return Ok(PluginDirBoundary::Enabled(plugin_dir_name.to_owned()));
        }
        if self.inspect_alternate_plugin_manifest(dir) {
            self.plan.selections_observed = false;
            return Ok(PluginDirBoundary::Invalid);
        }
        if in_plugins_scope
            && let Some(plugin_dir_name) = dir_name
            && self.global_cfg.plugin_enabled_override(plugin_dir_name) == Some(false)
        {
            self.push_excluded_plugin_dir(dir.to_path_buf());
            return Ok(PluginDirBoundary::Excluded {
                without_manifest: true,
            });
        }
        Ok(PluginDirBoundary::NotPlugin)
    }

    fn discover_plugins_dir(&mut self, plugins_dir: &Path) -> Result<(), AgyPlanError> {
        self.budget.consume_item()?;
        if self.probe_and_record_dir(plugins_dir).is_none() {
            return Ok(());
        }
        let Ok(read_dir) = fs::read_dir(plugins_dir) else {
            self.plan.selections_observed = false;
            return Ok(());
        };
        let mut entries = Vec::new();
        for entry_result in read_dir {
            self.budget.check_time()?;
            if entries.len() >= MAX_PLUGINS_PER_DIR {
                self.plan.selections_observed = false;
                return Ok(());
            }
            let Ok(entry) = entry_result else {
                self.plan.selections_observed = false;
                return Ok(());
            };
            entries.push(entry);
        }
        entries.sort_by_key(|entry| entry.file_name());

        for entry in entries {
            self.budget.consume_item()?;
            let os_name = entry.file_name();
            let Some(dir_name) = os_name.to_str() else {
                self.plan.selections_observed = false;
                continue;
            };
            if dir_name.starts_with('.') {
                continue;
            }
            let Ok(file_type) = entry.file_type() else {
                self.plan.selections_observed = false;
                continue;
            };
            if file_type.is_symlink() {
                self.plan.selections_observed = false;
                continue;
            }
            if !file_type.is_dir() {
                continue;
            }
            if !valid_plugin_id(dir_name) {
                self.plan.selections_observed = false;
                continue;
            }
            let plugin_dir = plugins_dir.join(dir_name);
            if dir_name == AGY_PLUGIN_NAME {
                self.push_excluded_plugin_dir(plugin_dir);
                continue;
            }
            let Ok(plugin_meta) = check_safe_dir(&plugin_dir, &self.allowed_uids) else {
                self.plan.selections_observed = false;
                continue;
            };
            let Ok(plugin_dir_id) = metadata_identity(&plugin_meta) else {
                self.plan.selections_observed = false;
                continue;
            };
            match self.classify_plugin_dir_boundary(&plugin_dir, true)? {
                PluginDirBoundary::Enabled(plugin_id) => {
                    let scope = InventorySourceScope::Plugin { plugin_id };
                    self.add_rules_and_skills_roots(scope, &plugin_dir);
                }
                PluginDirBoundary::NotPlugin
                | PluginDirBoundary::Excluded {
                    without_manifest: true,
                } => {
                    self.record_inspected_dir(plugin_dir, Some(plugin_dir_id));
                }
                PluginDirBoundary::Excluded {
                    without_manifest: false,
                }
                | PluginDirBoundary::Invalid => {}
            }
        }
        Ok(())
    }

    fn resolve_with_boundary_fallback(
        &mut self,
        candidate: &Path,
        may_be_file: bool,
        base_dir: &Path,
        boundary_root: &Path,
    ) -> Result<(PathBuf, bool), ()> {
        match probe_manifest_target(candidate, may_be_file, &self.allowed_uids)? {
            Some((is_file, id)) => {
                if base_dir != boundary_root {
                    self.record_inspected_target(candidate.to_path_buf(), is_file, Some(id));
                }
                Ok((candidate.to_path_buf(), is_file))
            }
            None => {
                if base_dir == boundary_root {
                    return Ok((candidate.to_path_buf(), may_be_file));
                }
                let rel = candidate.strip_prefix(base_dir).map_err(|_| ())?;
                let fallback = boundary_root.join(rel);
                match probe_manifest_target(&fallback, may_be_file, &self.allowed_uids)? {
                    Some((is_file, _)) => {
                        self.record_inspected_target(candidate.to_path_buf(), is_file, None);
                        Ok((fallback, is_file))
                    }
                    None => {
                        self.record_inspected_target(fallback, may_be_file, None);
                        Ok((candidate.to_path_buf(), may_be_file))
                    }
                }
            }
        }
    }

    fn inspect_path_manifest(
        &mut self,
        manifest_path: PathBuf,
        allow_skill_file: bool,
        base_dir: &Path,
        boundary_root: &Path,
        mut on_resolved: impl FnMut(&mut Self, PathBuf, bool) -> Result<(), AgyPlanError>,
    ) -> Result<(), AgyPlanError> {
        let Some(bytes) = self.inspect_optional_file(manifest_path)? else {
            return Ok(());
        };
        let Ok(selection) = parse_agy_path_manifest(&bytes, base_dir, boundary_root) else {
            self.plan.selections_observed = false;
            return Ok(());
        };
        if !selection.observed {
            self.plan.selections_observed = false;
        }
        for candidate in selection.paths {
            self.budget.check_time()?;
            let may_be_file =
                allow_skill_file && candidate.file_name() == Some(OsStr::new("SKILL.md"));
            let Ok((resolved, is_file)) = self.resolve_with_boundary_fallback(
                &candidate,
                may_be_file,
                base_dir,
                boundary_root,
            ) else {
                self.plan.selections_observed = false;
                continue;
            };
            if !target_dirs_are_real(&resolved, is_file) {
                self.plan.selections_observed = false;
                continue;
            }
            on_resolved(self, resolved, is_file)?;
        }
        Ok(())
    }

    fn inspect_manifest_skill_subtree_plugins(&mut self, root: &Path) -> Result<(), AgyPlanError> {
        self.budget.consume_item()?;
        let mut stack = vec![(root.to_path_buf(), 0usize)];
        while let Some((dir, depth)) = stack.pop() {
            if depth == 0 {
                if self.probe_and_record_dir(&dir).is_none() {
                    return Ok(());
                }
            } else {
                let Ok(dir_meta) = check_safe_dir(&dir, &self.allowed_uids) else {
                    self.plan.selections_observed = false;
                    return Ok(());
                };
                let Ok(dir_id) = metadata_identity(&dir_meta) else {
                    self.plan.selections_observed = false;
                    return Ok(());
                };
                self.record_inspected_dir(dir.clone(), Some(dir_id));
                match self.classify_plugin_dir_boundary(&dir, false)? {
                    PluginDirBoundary::NotPlugin => {}
                    PluginDirBoundary::Enabled(plugin_id) => {
                        self.plan
                            .plugin_dir_scopes
                            .insert(dir.clone(), InventorySourceScope::Plugin { plugin_id });
                    }
                    PluginDirBoundary::Excluded { .. } | PluginDirBoundary::Invalid => continue,
                }
            }
            let Ok(read_dir) = fs::read_dir(&dir) else {
                self.plan.selections_observed = false;
                return Ok(());
            };
            let mut children = Vec::new();
            for entry_result in read_dir {
                self.budget.consume_item()?;
                let Ok(entry) = entry_result else {
                    self.plan.selections_observed = false;
                    return Ok(());
                };
                let file_name = entry.file_name();
                let Some(name) = file_name.to_str() else {
                    self.plan.selections_observed = false;
                    return Ok(());
                };
                if is_skipped_agy_scan_entry_name(name) {
                    continue;
                }
                let Ok(ft) = entry.file_type() else {
                    self.plan.selections_observed = false;
                    return Ok(());
                };
                if ft.is_symlink() {
                    self.plan.selections_observed = false;
                    return Ok(());
                }
                if ft.is_dir() {
                    if depth >= MAX_SKILL_SUBTREE_DEPTH {
                        return Err(AgyPlanError::Budget);
                    }
                    children.push(entry.path());
                }
            }
            children.sort();
            for child in children.into_iter().rev() {
                stack.push((child, depth + 1));
            }
        }
        Ok(())
    }

    fn resolve_manifest_skill_scope(
        &mut self,
        resolved: &Path,
        boundary_root: &Path,
        default_scope: &InventorySourceScope,
    ) -> Result<Option<InventorySourceScope>, AgyPlanError> {
        let mut candidate_scope: Option<InventorySourceScope> = None;
        let mut cursor = Some(resolved);
        while let Some(anc) = cursor {
            if anc == boundary_root || !anc.starts_with(boundary_root) {
                break;
            }
            match self.classify_plugin_dir_boundary(anc, false)? {
                PluginDirBoundary::NotPlugin => {}
                PluginDirBoundary::Enabled(plugin_id) => {
                    candidate_scope.get_or_insert(InventorySourceScope::Plugin { plugin_id });
                }
                PluginDirBoundary::Excluded { .. } | PluginDirBoundary::Invalid => return Ok(None),
            }
            cursor = anc.parent();
        }
        Ok(Some(
            candidate_scope.unwrap_or_else(|| default_scope.clone()),
        ))
    }

    fn inspect_manifest_files(
        &mut self,
        manifest_dir: &Path,
        base_dir: &Path,
        boundary_root: &Path,
        scope: InventorySourceScope,
    ) -> Result<(), AgyPlanError> {
        self.inspect_path_manifest(
            manifest_dir.join(AGY_SKILLS_MANIFEST_FILE),
            true,
            base_dir,
            boundary_root,
            |builder, resolved, is_skill_file| {
                let scope_root = if is_skill_file {
                    let Some(parent) = resolved.parent() else {
                        builder.plan.selections_observed = false;
                        return Ok(());
                    };
                    parent
                } else {
                    resolved.as_path()
                };
                if let Some(effective_scope) =
                    builder.resolve_manifest_skill_scope(scope_root, boundary_root, &scope)?
                {
                    if is_skill_file {
                        match crate::check_safe_file(&resolved, &builder.allowed_uids) {
                            Ok(meta) => match metadata_identity(&meta) {
                                Ok(id) => {
                                    builder.record_inspected_file(resolved.clone(), Some(id));
                                    push_instruction(
                                        &mut builder.plan.skill_files,
                                        effective_scope,
                                        resolved,
                                    );
                                }
                                Err(_) => builder.plan.selections_observed = false,
                            },
                            Err(SafeMetaError::NotFound) => {
                                builder.record_inspected_file(resolved, None);
                            }
                            Err(_) => builder.plan.selections_observed = false,
                        }
                    } else {
                        builder.inspect_manifest_skill_subtree_plugins(&resolved)?;
                        builder.add_checked_root(
                            effective_scope,
                            InventoryAssetKind::Skill,
                            AgyResourceKind::ManifestSkills,
                            resolved,
                        );
                    }
                }
                Ok(())
            },
        )?;

        self.inspect_path_manifest(
            manifest_dir.join(AGY_PLUGINS_MANIFEST_FILE),
            false,
            base_dir,
            boundary_root,
            |builder, resolved, _is_file| {
                let Some(id_before) = builder.probe_and_record_dir(&resolved) else {
                    return Ok(());
                };
                if path_present_or_error(&resolved.join(AGY_PLUGIN_MANIFEST_FILE))
                    || builder.inspect_alternate_plugin_manifest(&resolved)
                {
                    builder.plan.selections_observed = false;
                    return Ok(());
                }
                builder.discover_plugins_dir(&resolved)?;
                let id_after = check_safe_dir(&resolved, &builder.allowed_uids)
                    .ok()
                    .and_then(|meta| metadata_identity(&meta).ok());
                if id_after != Some(id_before) {
                    builder.plan.selections_observed = false;
                }
                Ok(())
            },
        )?;

        if let Some(bytes) =
            self.inspect_optional_file(manifest_dir.join(AGY_RULES_MANIFEST_FILE))?
            && !is_empty_rules_manifest(&bytes)
        {
            self.plan.selections_observed = false;
        }
        Ok(())
    }
}

pub fn agy_finite_asset_plan_with_budget(
    config_dir: &Path,
    worktree_root: &Path,
    cwd: &Path,
    budget: &mut AgyPlanBudget,
) -> Result<AgyFiniteAssetPlan, AgyPlanError> {
    budget.check_time()?;
    let config_dir = config_dir
        .to_str()
        .and_then(normalize_lexical_absolute)
        .ok_or(AgyPlanError::Invalid)?;
    let worktree_root = worktree_root
        .to_str()
        .and_then(normalize_lexical_absolute)
        .ok_or(AgyPlanError::Invalid)?;
    let cwd = cwd
        .to_str()
        .and_then(normalize_lexical_absolute)
        .ok_or(AgyPlanError::Invalid)?;
    if !cwd.starts_with(&worktree_root) {
        return Err(AgyPlanError::Invalid);
    }
    let gemini_dir = config_dir
        .parent()
        .filter(|parent| parent.file_name().is_some())
        .ok_or(AgyPlanError::Invalid)?
        .to_path_buf();
    let uid = current_uid().map_err(|_| AgyPlanError::Invalid)?;

    let mut ancestor_dirs = Vec::new();
    let mut cursor = Some(cwd.as_path());
    while let Some(dir) = cursor {
        ancestor_dirs.push(dir.to_path_buf());
        if ancestor_dirs.len() > MAX_ANCESTOR_DEPTH {
            return Err(AgyPlanError::Invalid);
        }
        if dir == worktree_root.as_path() {
            break;
        }
        cursor = dir.parent();
    }
    ancestor_dirs.reverse();

    let mut builder = AgyPlanBuilder::new(gemini_dir.clone(), config_dir.clone(), uid, budget);

    if !ancestors_are_real_dirs(&config_dir, true).unwrap_or(false) {
        builder.plan.selections_observed = false;
        return Ok(builder.plan);
    }
    match check_safe_dir(&config_dir, &builder.allowed_uids) {
        Ok(_) => {
            if check_safe_dir(&gemini_dir, &builder.allowed_uids).is_err() {
                builder.plan.selections_observed = false;
                return Ok(builder.plan);
            }
            push_instruction(
                &mut builder.plan.instruction_files,
                InventorySourceScope::User,
                gemini_dir.join("AGENTS.md"),
            );
            builder.add_rules_and_skills_roots(InventorySourceScope::User, &config_dir);

            if let Some(bytes) =
                builder.inspect_optional_file(config_dir.join(AGY_GLOBAL_CONFIG_FILE))?
            {
                match AgyGlobalPluginConfig::parse(&bytes) {
                    Ok(parsed) => builder.global_cfg = parsed,
                    Err(_) => builder.plan.selections_observed = false,
                }
            }

            builder.discover_plugins_dir(&config_dir.join("plugins"))?;
            builder.inspect_manifest_files(
                &config_dir,
                &config_dir,
                &config_dir,
                InventorySourceScope::User,
            )?;
        }
        Err(SafeMetaError::NotFound) => match check_safe_dir(&gemini_dir, &builder.allowed_uids) {
            Ok(_) => {
                push_instruction(
                    &mut builder.plan.instruction_files,
                    InventorySourceScope::User,
                    gemini_dir.join("AGENTS.md"),
                );
                builder.record_inspected_dir(config_dir, None);
            }
            Err(SafeMetaError::NotFound) => {
                builder.record_inspected_dir(gemini_dir, None);
            }
            Err(_) => {
                builder.plan.selections_observed = false;
                return Ok(builder.plan);
            }
        },
        Err(_) => {
            builder.plan.selections_observed = false;
            return Ok(builder.plan);
        }
    }

    if !ancestors_are_real_dirs(&cwd, false).unwrap_or(false) {
        builder.plan.selections_observed = false;
        return Ok(builder.plan);
    }
    for dir in &ancestor_dirs {
        builder.budget.check_time()?;
        if check_safe_dir(dir, &builder.allowed_uids).is_err() {
            builder.plan.selections_observed = false;
            return Ok(builder.plan);
        }
        for filename in AGY_CONTEXT_FILENAMES {
            push_instruction(
                &mut builder.plan.instruction_files,
                InventorySourceScope::Repository,
                dir.join(filename),
            );
        }
        for dot_name in AGY_WORKSPACE_AGENT_DIRS {
            builder.budget.check_time()?;
            let dot_dir = dir.join(dot_name);
            if builder.probe_and_record_dir(&dot_dir).is_some() {
                builder.add_rules_and_skills_roots(InventorySourceScope::Repository, &dot_dir);
                builder.discover_plugins_dir(&dot_dir.join("plugins"))?;
                builder.inspect_manifest_files(
                    &dot_dir,
                    dir,
                    &worktree_root,
                    InventorySourceScope::Repository,
                )?;
            }
        }
    }

    Ok(builder.plan)
}

fn is_empty_rules_manifest(bytes: &[u8]) -> bool {
    let Ok(parsed) = parse_json_object(bytes) else {
        return false;
    };
    parsed.iter().all(|(key, value)| {
        matches!(key.as_str(), "entries" | "inherits" | "rules")
            && value.as_array().is_some_and(Vec::is_empty)
    })
}

fn target_dirs_are_real(path: &Path, is_file_candidate: bool) -> bool {
    if is_file_candidate {
        path.parent()
            .is_some_and(|parent| ancestors_are_real_dirs(parent, true).unwrap_or(false))
    } else {
        ancestors_are_real_dirs(path, true).unwrap_or(false)
    }
}

fn probe_manifest_target(
    path: &Path,
    may_be_file: bool,
    allowed_uids: &[u32],
) -> Result<Option<(bool, InventoryPathIdentity)>, ()> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if !target_dirs_are_real(path, true) {
                return Err(());
            }
            Ok(None)
        }
        Err(_) => Err(()),
        Ok(meta) if meta.file_type().is_symlink() => Err(()),
        Ok(meta) if meta.is_dir() => {
            if !target_dirs_are_real(path, false) {
                return Err(());
            }
            validate_safe_dir_meta(&meta, allowed_uids).map_err(|_| ())?;
            Ok(Some((false, metadata_identity(&meta).map_err(|_| ())?)))
        }
        Ok(meta) if may_be_file && meta.is_file() => {
            if !target_dirs_are_real(path, true) {
                return Err(());
            }
            validate_safe_file_meta(&meta, allowed_uids).map_err(|_| ())?;
            Ok(Some((true, metadata_identity(&meta).map_err(|_| ())?)))
        }
        Ok(_) => Err(()),
    }
}

fn path_present_or_error(path: &Path) -> bool {
    !matches!(fs::symlink_metadata(path), Err(error) if error.kind() == io::ErrorKind::NotFound)
}

fn push_instruction(
    list: &mut Vec<(InventorySourceScope, PathBuf)>,
    scope: InventorySourceScope,
    path: PathBuf,
) {
    if !list.iter().any(|(_, existing)| existing == &path) {
        list.push((scope, path));
    }
}

fn push_inspected_entry(
    list: &mut Vec<(PathBuf, Option<InventoryPathIdentity>)>,
    path: PathBuf,
    identity: Option<InventoryPathIdentity>,
    observed: &mut bool,
) {
    if let Some((_, existing)) = list.iter().find(|(p, _)| p == &path) {
        if *existing != identity {
            *observed = false;
        }
    } else {
        list.push((path, identity));
    }
}

fn metadata_identity(meta: &fs::Metadata) -> Result<InventoryPathIdentity, SafeMetaError> {
    Ok(InventoryPathIdentity {
        device: meta.dev(),
        inode: meta.ino(),
        size: meta.size(),
        mtime_seconds: meta.mtime(),
        mtime_nanoseconds: meta
            .mtime_nsec()
            .try_into()
            .map_err(|_| SafeMetaError::InvalidType)?,
        ctime_seconds: meta.ctime(),
        ctime_nanoseconds: meta
            .ctime_nsec()
            .try_into()
            .map_err(|_| SafeMetaError::InvalidType)?,
    })
}

fn parse_json_object(bytes: &[u8]) -> Result<serde_json::Map<String, Value>, InventoryParseError> {
    crate::parse_json_object(bytes).ok_or(InventoryParseError)
}

type OptionalFileRead = Result<Option<(Vec<u8>, InventoryPathIdentity)>, SafeMetaError>;

fn read_safe_optional_file_budgeted(
    path: &Path,
    allowed_uids: &[u32],
    budget: &mut AgyPlanBudget,
) -> Result<OptionalFileRead, AgyPlanError> {
    budget.consume_item()?;
    let limit = MAX_MANIFEST_BYTES.min(budget.remaining_bytes);
    match read_safe_optional_bounded_file(path, allowed_uids, limit) {
        Ok(Some((bytes, meta))) => {
            budget.consume_bytes(bytes.len() as u64)?;
            Ok(metadata_identity(&meta).map(|id| Some((bytes, id))))
        }
        Ok(None) => Ok(Ok(None)),
        Err(SafeMetaError::Oversize) if budget.remaining_bytes < MAX_MANIFEST_BYTES => {
            match fs::symlink_metadata(path) {
                Ok(meta) if meta.is_file() && meta.len() <= MAX_MANIFEST_BYTES => {
                    Err(AgyPlanError::Budget)
                }
                _ => Ok(Err(SafeMetaError::Oversize)),
            }
        }
        Err(error) => Ok(Err(error)),
    }
}

fn resolve_bounded_manifest_path(
    raw: &str,
    base_dir: &Path,
    boundary_root: &Path,
) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed == "~"
        || trimmed.starts_with("~/")
        || trimmed.contains(['\\', '*', '?', '[', '{'])
        || [
            "http:", "https:", "git:", "ssh:", "npm:", "github:", "file:",
        ]
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
    {
        return None;
    }
    let mut rel = PathBuf::new();
    for segment in trimmed.split('/') {
        match segment {
            "" | "." => continue,
            ".." => return None,
            other => rel.push(other),
        }
    }
    if rel.as_os_str().is_empty() {
        return None;
    }
    let joined = base_dir.join(rel);
    let normalized = normalize_lexical_absolute(joined.to_str()?)?;
    normalized.starts_with(boundary_root).then_some(normalized)
}

fn valid_plugin_id(value: &str) -> bool {
    !value.is_empty()
        && value.chars().count() <= MAX_PLUGIN_ID_CHARS
        && !value.chars().any(char::is_control)
        && !value.contains(['/', '\\'])
        && value != "."
        && value != ".."
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{mkdir_700, write_600};
    use std::{
        os::unix::fs::{PermissionsExt, symlink},
        time::Duration,
    };

    fn agy_finite_asset_plan(
        config_dir: &Path,
        worktree_root: &Path,
        cwd: &Path,
    ) -> Result<AgyFiniteAssetPlan, InventoryParseError> {
        let mut budget = AgyPlanBudget {
            remaining_bytes: 32 * 1024 * 1024,
            remaining_items: 8192,
            deadline: Instant::now() + Duration::from_secs(30),
        };
        agy_finite_asset_plan_with_budget(config_dir, worktree_root, cwd, &mut budget)
            .map_err(|_| InventoryParseError)
    }

    #[test]
    fn global_and_workspace_discovery_filters_disabled_and_evertrace_plugins() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();

        let gemini = dir.path().join(".gemini");
        let cfg = gemini.join("config");
        let plugins = cfg.join("plugins");
        let repo = dir.path().join("repo");
        let sub = repo.join("crates/app");
        for d in [
            &gemini,
            &cfg,
            &cfg.join("rules"),
            &cfg.join("skills"),
            &plugins,
            &repo,
            &repo.join("crates"),
            &sub,
            &repo.join(".agents"),
            &repo.join(".agents/rules"),
            &repo.join(".agents/skills"),
            &repo.join(".agents/plugins"),
            &sub.join("_agent"),
            &sub.join("_agent/skills"),
            &repo.join("shared-skills"),
        ] {
            mkdir_700(d);
        }

        write_600(
            &cfg.join("config.json"),
            br#"{
                "plugins": {
                    "off-by-cfg": { "enabled": false },
                    "on-by-cfg": { "enabled": true },
                    "evertrace": { "enabled": true }
                }
            }"#,
        );

        for (name, manifest) in [
            ("evertrace", br#"{"name":"evertrace"}"#.as_slice()),
            ("evertrace-copy", br#"{"name":"evertrace"}"#),
            ("off-by-cfg", br#"{"name":"off-by-cfg"}"#),
            (
                "off-by-manifest",
                br#"{"name":"off-by-manifest","disabled":true}"#,
            ),
            ("on-by-cfg", br#"{"name":"on-by-cfg","disabled":true}"#),
            ("alpha", br#"{"name":"alpha"}"#),
        ] {
            mkdir_700(&plugins.join(name));
            write_600(&plugins.join(name).join("plugin.json"), manifest);
        }

        mkdir_700(&repo.join(".agents/plugins/team-kit"));
        write_600(
            &repo.join(".agents/plugins/team-kit/plugin.json"),
            br#"{"name":"team-kit"}"#,
        );
        write_600(
            &repo.join(".agents/skills.json"),
            br#"{"entries":[{"path":"shared-skills"}]}"#,
        );

        let plan = agy_finite_asset_plan(&cfg, &repo, &sub).unwrap();
        assert!(plan.selections_observed);
        assert_eq!(plan.gemini_dir, gemini);
        assert_eq!(plan.config_dir, cfg);

        assert!(
            plan.instruction_files
                .contains(&(InventorySourceScope::User, gemini.join("AGENTS.md")))
        );
        for ancestor in [&repo, &repo.join("crates"), &sub] {
            assert!(
                plan.instruction_files
                    .contains(&(InventorySourceScope::Repository, ancestor.join("GEMINI.md")))
            );
            assert!(
                plan.instruction_files
                    .contains(&(InventorySourceScope::Repository, ancestor.join("AGENTS.md")))
            );
        }

        let root_paths: Vec<(&InventorySourceScope, &PathBuf)> =
            plan.roots.iter().map(|r| (&r.scope, &r.root)).collect();
        assert!(root_paths.contains(&(&InventorySourceScope::User, &cfg.join("rules"))));
        assert!(root_paths.contains(&(&InventorySourceScope::User, &cfg.join("skills"))));
        assert!(root_paths.contains(&(
            &InventorySourceScope::Plugin {
                plugin_id: "alpha".into()
            },
            &plugins.join("alpha/skills"),
        )));
        assert!(root_paths.contains(&(
            &InventorySourceScope::Plugin {
                plugin_id: "on-by-cfg".into()
            },
            &plugins.join("on-by-cfg/rules"),
        )));
        assert!(root_paths.contains(&(
            &InventorySourceScope::Plugin {
                plugin_id: "team-kit".into()
            },
            &repo.join(".agents/plugins/team-kit/skills"),
        )));
        assert!(root_paths.contains(&(
            &InventorySourceScope::Repository,
            &sub.join("_agent/skills"),
        )));
        assert!(root_paths.contains(&(
            &InventorySourceScope::Repository,
            &repo.join("shared-skills"),
        )));

        for excluded in [
            "evertrace",
            "evertrace-copy",
            "off-by-cfg",
            "off-by-manifest",
        ] {
            assert!(
                !plan.roots.iter().any(|r| {
                    matches!(&r.scope, InventorySourceScope::Plugin { plugin_id } if plugin_id == excluded)
                        || r.root.starts_with(plugins.join(excluded))
                }),
                "unexpectedly included excluded plugin: {excluded}"
            );
        }
        assert!(is_evertrace_plugin_dir(
            &plugins.join("evertrace/rules/AGENTS.md"),
            &cfg
        ));
        assert!(!is_evertrace_plugin_dir(
            &plugins.join("alpha/rules/AGENTS.md"),
            &cfg
        ));

        assert!(
            plan.inspected_files
                .iter()
                .any(|(p, id)| p == &cfg.join("config.json") && id.is_some())
        );
        assert!(
            plan.inspected_files
                .iter()
                .any(|(p, id)| p == &cfg.join("skills.json") && id.is_none())
        );
        assert!(
            plan.inspected_dirs
                .iter()
                .any(|(p, id)| p == &plugins && id.is_some())
        );
        assert!(
            plan.inspected_dirs
                .iter()
                .any(|(p, id)| p == &repo.join(".agent") && id.is_none())
        );

        let empty_sub = plugins.join("no-manifest-dir");
        mkdir_700(&empty_sub);
        write_600(
            &sub.join("_agent/skills.json"),
            br#"{"entries":[{"path":"shared-skills"},{"path":"absent-skills"}]}"#,
        );
        let plan2 = agy_finite_asset_plan(&cfg, &repo, &sub).unwrap();
        assert!(plan2.selections_observed);
        assert!(
            plan2
                .inspected_dirs
                .iter()
                .any(|(p, id)| p == &empty_sub && id.is_some())
        );
        assert!(
            plan2
                .inspected_dirs
                .iter()
                .any(|(p, id)| p == &sub.join("shared-skills") && id.is_none())
        );
        assert!(
            plan2
                .inspected_dirs
                .iter()
                .any(|(p, id)| p == &repo.join("absent-skills") && id.is_none())
        );
    }

    #[test]
    fn fails_closed_on_malformed_config_unsafe_permissions_symlinks_and_external_manifests() {
        let setup_base = || {
            let dir = tempfile::tempdir().unwrap();
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let cfg = dir.path().join(".gemini/config");
            let repo = dir.path().join("repo");
            mkdir_700(&dir.path().join(".gemini"));
            mkdir_700(&cfg);
            mkdir_700(&repo);
            (dir, cfg, repo)
        };

        {
            let (_dir, cfg, repo) = setup_base();
            write_600(&cfg.join("config.json"), b"{not-json");
            assert!(
                !agy_finite_asset_plan(&cfg, &repo, &repo)
                    .unwrap()
                    .selections_observed
            );
        }

        {
            let (_dir, cfg, repo) = setup_base();
            let pdir = cfg.join("plugins/unsafe-plug");
            mkdir_700(&cfg.join("plugins"));
            mkdir_700(&pdir);
            let manifest = pdir.join("plugin.json");
            write_600(&manifest, br#"{"name":"unsafe-plug"}"#);
            fs::set_permissions(&manifest, fs::Permissions::from_mode(0o666)).unwrap();
            assert!(
                !agy_finite_asset_plan(&cfg, &repo, &repo)
                    .unwrap()
                    .selections_observed
            );
        }

        {
            let (dir, cfg, repo) = setup_base();
            let outside = dir.path().join("outside");
            mkdir_700(&outside);
            symlink(&outside, repo.join(".agents")).unwrap();
            assert!(
                !agy_finite_asset_plan(&cfg, &repo, &repo)
                    .unwrap()
                    .selections_observed
            );
        }

        for bad_manifest in [
            br#"{"entries":[{"path":"../escape"}]}"#.as_slice(),
            br#"{"entries":[{"path":"/etc/skills"}]}"#,
            br#"{"entries":[{"path":"~/shared"}]}"#,
            br#"{"inherits":[{"path":"/tmp/other.json"}]}"#,
            br#"{"entries":[{"path":"local","exclude":["exp-.*"]}]}"#,
        ] {
            let (_dir, cfg, repo) = setup_base();
            mkdir_700(&repo.join(".agents"));
            write_600(&repo.join(".agents/skills.json"), bad_manifest);
            assert!(
                !agy_finite_asset_plan(&cfg, &repo, &repo)
                    .unwrap()
                    .selections_observed,
                "expected fail-closed for {}",
                String::from_utf8_lossy(bad_manifest)
            );
        }

        {
            let (_dir, cfg, repo) = setup_base();
            let alt_plug = repo.join("alt-plugin");
            mkdir_700(&repo.join(".agents"));
            mkdir_700(&alt_plug);
            mkdir_700(&alt_plug.join(".antigravity-plugin"));
            write_600(
                &repo.join(".agents/plugins.json"),
                br#"{"entries":[{"path":"alt-plugin"}]}"#,
            );
            assert!(
                !agy_finite_asset_plan(&cfg, &repo, &repo)
                    .unwrap()
                    .selections_observed
            );
        }

        assert_eq!(
            agy_finite_asset_plan(
                Path::new("/home/u/.gemini/config"),
                Path::new("/home/u/repo"),
                Path::new("/home/u/other"),
            ),
            Err(InventoryParseError)
        );
    }

    #[test]
    fn manifest_direct_skill_nested_plugins_precedence_pin_budget_and_ancestor_proofs() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let cfg = dir.path().join(".gemini/config");
        let repo = dir.path().join("repo");
        let sub = repo.join("sub");
        mkdir_700(&dir.path().join(".gemini"));
        mkdir_700(&cfg);
        mkdir_700(&repo);
        mkdir_700(&sub);
        mkdir_700(&sub.join(".agents"));

        mkdir_700(&sub.join("direct-skill"));
        let direct_skill_md = sub.join("direct-skill/SKILL.md");
        write_600(
            &direct_skill_md,
            b"---\nname: direct\ndescription: |\n  Multi-line block\n  description.\n---\nBody\n",
        );
        mkdir_700(&sub.join("shared/bundle/skills/off-skill"));
        write_600(
            &sub.join("shared/bundle/plugin.json"),
            br#"{"name":"bundle","disabled":true}"#,
        );
        write_600(
            &sub.join("shared/bundle/skills/off-skill/SKILL.md"),
            b"---\ndescription: disabled\n---\n",
        );
        mkdir_700(&sub.join("shared-skills"));
        mkdir_700(&repo.join("shared-skills"));

        mkdir_700(&sub.join("dir-skill/SKILL.md/review"));
        write_600(
            &sub.join("dir-skill/SKILL.md/review/SKILL.md"),
            b"---\ndescription: nested inside SKILL.md dir\n---\n",
        );
        mkdir_700(&sub.join("shared/group"));
        mkdir_700(&sub.join("shared/node_modules"));
        symlink(&cfg, sub.join("shared/node_modules/pkg-link")).unwrap();
        mkdir_700(&sub.join("shared/enabled_p/skills/s1"));
        write_600(&sub.join("shared/enabled_p/plugin.json"), b"{}\n");
        write_600(
            &sub.join("shared/enabled_p/skills/s1/SKILL.md"),
            b"---\ndescription: enabled plugin skill\n---\n",
        );
        mkdir_700(&sub.join("outer/inner/skills/review"));
        write_600(&sub.join("outer/plugin.json"), b"{\"disabled\":true}\n");
        write_600(&sub.join("outer/inner/plugin.json"), b"{}\n");
        let nested_direct = sub.join("outer/inner/skills/review/SKILL.md");
        write_600(&nested_direct, b"---\ndescription: blocked by outer\n---\n");
        let team_skills = sub.join("team/skills");
        mkdir_700(&team_skills);

        write_600(
            &sub.join(".agents/skills.json"),
            concat!(
                r#"{"entries":["#,
                r#"{"path":"direct-skill/SKILL.md"},"#,
                r#"{"path":"shared"},"#,
                r#"{"path":"shared-skills"},"#,
                r#"{"path":"dir-skill/SKILL.md"},"#,
                r#"{"path":"outer/inner/skills/review/SKILL.md"},"#,
                r#"{"path":"team/skills"}"#,
                r#"]}"#,
            )
            .as_bytes(),
        );

        let plan = agy_finite_asset_plan(&cfg, &repo, &sub).unwrap();
        assert!(plan.selections_observed);
        assert!(
            plan.skill_files
                .contains(&(InventorySourceScope::Repository, direct_skill_md))
        );
        assert!(
            plan.excluded_plugin_dirs
                .contains(&sub.join("shared/bundle"))
        );
        assert!(plan.excluded_plugin_dirs.contains(&sub.join("outer")));
        assert!(!plan.skill_files.iter().any(|(_, p)| p == &nested_direct));
        assert!(
            plan.inspected_files
                .iter()
                .any(|(p, id)| p == &sub.join("shared/bundle/plugin.json") && id.is_some())
        );
        assert!(
            plan.inspected_dirs
                .iter()
                .any(|(p, id)| p == &sub.join("shared-skills") && id.is_some())
        );
        assert!(
            plan.inspected_dirs
                .iter()
                .any(|(p, id)| p == &sub.join("shared/group") && id.is_some())
        );
        assert!(plan.roots.iter().any(|r| {
            r.root == sub.join("shared") && r.resource_kind == AgyResourceKind::ManifestSkills
        }));
        assert!(plan.roots.iter().any(|r| {
            r.root == sub.join("dir-skill/SKILL.md")
                && r.resource_kind == AgyResourceKind::ManifestSkills
        }));
        assert_eq!(
            plan.plugin_dir_scopes.get(&sub.join("shared/enabled_p")),
            Some(&InventorySourceScope::Plugin {
                plugin_id: "enabled_p".into()
            })
        );
        for ancestor in [&team_skills, &sub.join("team"), &sub] {
            for rel in ALT_PLUGIN_DIRS {
                assert!(
                    plan.inspected_dirs
                        .iter()
                        .any(|(p, id)| p == &ancestor.join(rel) && id.is_none()),
                    "missing absence proof for {}",
                    ancestor.join(rel).display()
                );
            }
        }

        let crowded = sub.join("crowded");
        mkdir_700(&crowded);
        for idx in 0..20 {
            write_600(&crowded.join(format!("f{idx}.txt")), b"x");
        }
        write_600(
            &sub.join(".agents/skills.json"),
            br#"{"entries":[{"path":"crowded"}]}"#,
        );
        let mut tight = AgyPlanBudget {
            remaining_bytes: 1024 * 1024,
            remaining_items: 15,
            deadline: Instant::now() + Duration::from_secs(10),
        };
        assert_eq!(
            agy_finite_asset_plan_with_budget(&cfg, &repo, &sub, &mut tight),
            Err(AgyPlanError::Budget)
        );
    }
}
