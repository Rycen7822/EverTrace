//! Read-only Antigravity (AGY) customization discovery and finite asset planning.
//!
//! Follows AGY discovery boundaries (global `~/.gemini/AGENTS.md`, `~/.gemini/config/{rules,skills,plugins}`,
//! and workspace `worktree_root..=cwd` `GEMINI.md`/`AGENTS.md` + `.agents`/`.agent`/`_agents`/`_agent`),
//! excludes EverTrace's own managed plugin, and fails closed (`selections_observed = false`) on malformed,
//! symlinked, unsafe-permission, or external/complex manifest configurations.

use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs, io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use evertrace_codex::{
    install::current_uid,
    inventory::{InventoryAssetError, InventoryParseError},
};
use evertrace_domain::inventory::{
    InventoryAssetKind, InventoryPathIdentity, InventorySourceScope,
};
use serde_json::Value;

use crate::{
    AGY_PLUGIN_NAME, SafeMetaError, ancestors_are_real_dirs, check_safe_dir, check_safe_file,
    normalize_lexical_absolute, read_safe_optional_bounded_file,
};

pub const AGY_CONTEXT_FILENAMES: &[&str] = &["GEMINI.md", "AGENTS.md"];
pub const AGY_WORKSPACE_AGENT_DIRS: &[&str] = &[".agents", ".agent", "_agents", "_agent"];
pub const AGY_GLOBAL_CONFIG_FILE: &str = "config.json";
pub const AGY_PLUGIN_MANIFEST_FILE: &str = "plugin.json";
pub const AGY_SKILLS_MANIFEST_FILE: &str = "skills.json";
pub const AGY_PLUGINS_MANIFEST_FILE: &str = "plugins.json";
pub const AGY_RULES_MANIFEST_FILE: &str = "rules.json";

const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
const MAX_MANIFEST_ENTRIES: usize = 64;
const MAX_PLUGINS_PER_DIR: usize = 128;
const MAX_SKILL_SUBTREE_DEPTH: usize = 6;
const MAX_FRONTMATTER_BYTES: usize = 64 * 1024;
const MAX_FRONTMATTER_LINES: usize = 512;
const MAX_YAML_NESTING_DEPTH: usize = 8;
const MAX_YAML_FLOW_DEPTH: usize = 16;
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AgyManifestKind {
    Skills,
    Plugins,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AgyGlobalPluginConfig {
    /// Plugin directory name -> explicit `enabled` override from `<config_dir>/config.json`.
    pub plugins: BTreeMap<String, bool>,
}

impl AgyGlobalPluginConfig {
    pub fn parse(bytes: &[u8]) -> Result<Self, InventoryParseError> {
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

    pub fn plugin_enabled_override(&self, dir_name: &str) -> Option<bool> {
        self.plugins.get(dir_name).copied()
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AgyPluginManifest {
    pub name: Option<String>,
    pub disabled: bool,
}

impl AgyPluginManifest {
    pub fn parse(bytes: &[u8]) -> Result<Self, InventoryParseError> {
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

    pub fn is_evertrace_plugin(&self, dir_name: &str) -> bool {
        dir_name == AGY_PLUGIN_NAME || self.name.as_deref() == Some(AGY_PLUGIN_NAME)
    }

    pub fn is_enabled(&self, dir_name: &str, global: Option<&AgyGlobalPluginConfig>) -> bool {
        if self.is_evertrace_plugin(dir_name) {
            return false;
        }
        global
            .and_then(|cfg| cfg.plugin_enabled_override(dir_name))
            .unwrap_or(!self.disabled)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AgyManifestSelection {
    pub paths: Vec<PathBuf>,
    pub observed: bool,
}

pub fn parse_agy_path_manifest(
    bytes: &[u8],
    kind: AgyManifestKind,
    base_dir: &Path,
    boundary_root: &Path,
) -> Result<AgyManifestSelection, InventoryParseError> {
    let _ = kind;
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

pub fn agy_finite_asset_plan(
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
    let allowed_uids = [uid];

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

    let mut plan = AgyFiniteAssetPlan {
        gemini_dir: gemini_dir.clone(),
        config_dir: config_dir.clone(),
        instruction_files: Vec::new(),
        skill_files: Vec::new(),
        roots: Vec::new(),
        excluded_plugin_dirs: vec![config_dir.join("plugins").join(AGY_PLUGIN_NAME)],
        plugin_dir_scopes: BTreeMap::new(),
        inspected_files: Vec::new(),
        inspected_dirs: Vec::new(),
        selections_observed: true,
    };

    // 1. Global customizations under `<gemini_dir>` and `<config_dir>`.
    let mut global_cfg = AgyGlobalPluginConfig::default();
    if !ancestors_are_real_dirs(&config_dir, true).unwrap_or(false) {
        plan.selections_observed = false;
        return Ok(plan);
    }
    match check_safe_dir(&config_dir, &allowed_uids) {
        Ok(_) => {
            if check_safe_dir(&gemini_dir, &allowed_uids).is_err() {
                plan.selections_observed = false;
                return Ok(plan);
            }
            push_instruction(
                &mut plan.instruction_files,
                InventorySourceScope::User,
                gemini_dir.join("AGENTS.md"),
            );
            add_rules_and_skills_roots(
                &mut plan,
                InventorySourceScope::User,
                &config_dir,
                &allowed_uids,
            );

            let config_json = config_dir.join(AGY_GLOBAL_CONFIG_FILE);
            if let Some(bytes) =
                inspect_optional_file(config_json, &allowed_uids, &mut plan, budget)?
            {
                match AgyGlobalPluginConfig::parse(&bytes) {
                    Ok(parsed) => global_cfg = parsed,
                    Err(_) => plan.selections_observed = false,
                }
            }

            discover_plugins_dir(
                &config_dir.join("plugins"),
                &allowed_uids,
                &global_cfg,
                &mut plan,
                budget,
            )?;
            inspect_manifest_files(
                &config_dir,
                &config_dir,
                &config_dir,
                InventorySourceScope::User,
                &allowed_uids,
                &global_cfg,
                &mut plan,
                budget,
            )?;
        }
        Err(SafeMetaError::NotFound) => match check_safe_dir(&gemini_dir, &allowed_uids) {
            Ok(_) => {
                push_instruction(
                    &mut plan.instruction_files,
                    InventorySourceScope::User,
                    gemini_dir.join("AGENTS.md"),
                );
                push_inspected_entry(
                    &mut plan.inspected_dirs,
                    config_dir.clone(),
                    None,
                    &mut plan.selections_observed,
                );
            }
            Err(SafeMetaError::NotFound) => {
                push_inspected_entry(
                    &mut plan.inspected_dirs,
                    gemini_dir.clone(),
                    None,
                    &mut plan.selections_observed,
                );
            }
            Err(_) => {
                plan.selections_observed = false;
                return Ok(plan);
            }
        },
        Err(_) => {
            plan.selections_observed = false;
            return Ok(plan);
        }
    }

    // 2. Workspace / repository customizations along `worktree_root..=cwd`.
    if !ancestors_are_real_dirs(&cwd, false).unwrap_or(false) {
        plan.selections_observed = false;
        return Ok(plan);
    }
    for dir in &ancestor_dirs {
        budget.check_time()?;
        if check_safe_dir(dir, &allowed_uids).is_err() {
            plan.selections_observed = false;
            return Ok(plan);
        }
        for filename in AGY_CONTEXT_FILENAMES {
            push_instruction(
                &mut plan.instruction_files,
                InventorySourceScope::Repository,
                dir.join(filename),
            );
        }
        for dot_name in AGY_WORKSPACE_AGENT_DIRS {
            budget.check_time()?;
            let dot_dir = dir.join(dot_name);
            match check_safe_dir(&dot_dir, &allowed_uids) {
                Err(SafeMetaError::NotFound) => {
                    push_inspected_entry(
                        &mut plan.inspected_dirs,
                        dot_dir,
                        None,
                        &mut plan.selections_observed,
                    );
                }
                Err(_) => {
                    plan.selections_observed = false;
                }
                Ok(meta) => {
                    let Ok(dot_id) = metadata_identity(&meta) else {
                        plan.selections_observed = false;
                        continue;
                    };
                    push_inspected_entry(
                        &mut plan.inspected_dirs,
                        dot_dir.clone(),
                        Some(dot_id),
                        &mut plan.selections_observed,
                    );
                    add_rules_and_skills_roots(
                        &mut plan,
                        InventorySourceScope::Repository,
                        &dot_dir,
                        &allowed_uids,
                    );
                    discover_plugins_dir(
                        &dot_dir.join("plugins"),
                        &allowed_uids,
                        &global_cfg,
                        &mut plan,
                        budget,
                    )?;
                    inspect_manifest_files(
                        &dot_dir,
                        dir,
                        &worktree_root,
                        InventorySourceScope::Repository,
                        &allowed_uids,
                        &global_cfg,
                        &mut plan,
                        budget,
                    )?;
                }
            }
        }
    }

    Ok(plan)
}

fn discover_plugins_dir(
    plugins_dir: &Path,
    allowed_uids: &[u32],
    global_cfg: &AgyGlobalPluginConfig,
    plan: &mut AgyFiniteAssetPlan,
    budget: &mut AgyPlanBudget,
) -> Result<(), AgyPlanError> {
    budget.consume_item()?;
    match check_safe_dir(plugins_dir, allowed_uids) {
        Err(SafeMetaError::NotFound) => {
            push_inspected_entry(
                &mut plan.inspected_dirs,
                plugins_dir.to_path_buf(),
                None,
                &mut plan.selections_observed,
            );
            return Ok(());
        }
        Err(_) => {
            plan.selections_observed = false;
            return Ok(());
        }
        Ok(meta) => {
            let Ok(dir_id) = metadata_identity(&meta) else {
                plan.selections_observed = false;
                return Ok(());
            };
            push_inspected_entry(
                &mut plan.inspected_dirs,
                plugins_dir.to_path_buf(),
                Some(dir_id),
                &mut plan.selections_observed,
            );
        }
    }

    let Ok(read_dir) = fs::read_dir(plugins_dir) else {
        plan.selections_observed = false;
        return Ok(());
    };
    let mut entries = Vec::new();
    for entry_result in read_dir {
        budget.check_time()?;
        if entries.len() >= MAX_PLUGINS_PER_DIR {
            plan.selections_observed = false;
            return Ok(());
        }
        let Ok(entry) = entry_result else {
            plan.selections_observed = false;
            return Ok(());
        };
        entries.push(entry);
    }
    entries.sort_by_key(|entry| entry.file_name());

    for entry in entries {
        budget.consume_item()?;
        let os_name = entry.file_name();
        let Some(dir_name) = os_name.to_str() else {
            plan.selections_observed = false;
            continue;
        };
        if dir_name.starts_with('.') {
            continue;
        }
        let Ok(file_type) = entry.file_type() else {
            plan.selections_observed = false;
            continue;
        };
        if file_type.is_symlink() {
            plan.selections_observed = false;
            continue;
        }
        if !file_type.is_dir() {
            continue;
        }
        if !valid_plugin_id(dir_name) {
            plan.selections_observed = false;
            continue;
        }
        let plugin_dir = plugins_dir.join(dir_name);
        if dir_name == AGY_PLUGIN_NAME {
            push_excluded_plugin_dir(&mut plan.excluded_plugin_dirs, plugin_dir);
            continue;
        }
        let Ok(plugin_meta) = check_safe_dir(&plugin_dir, allowed_uids) else {
            plan.selections_observed = false;
            continue;
        };
        let Ok(plugin_dir_id) = metadata_identity(&plugin_meta) else {
            plan.selections_observed = false;
            continue;
        };
        let manifest_path = plugin_dir.join(AGY_PLUGIN_MANIFEST_FILE);
        match read_safe_optional_file_budgeted(&manifest_path, allowed_uids, budget)? {
            Ok(None) => {
                push_inspected_entry(
                    &mut plan.inspected_files,
                    manifest_path,
                    None,
                    &mut plan.selections_observed,
                );
                if inspect_alternate_plugin_manifest(&plugin_dir, plan) {
                    plan.selections_observed = false;
                } else {
                    if global_cfg.plugin_enabled_override(dir_name) == Some(false) {
                        push_excluded_plugin_dir(
                            &mut plan.excluded_plugin_dirs,
                            plugin_dir.clone(),
                        );
                    }
                    push_inspected_entry(
                        &mut plan.inspected_dirs,
                        plugin_dir,
                        Some(plugin_dir_id),
                        &mut plan.selections_observed,
                    );
                }
            }
            Err(_) => {
                plan.selections_observed = false;
            }
            Ok(Some((bytes, manifest_id))) => {
                push_inspected_entry(
                    &mut plan.inspected_files,
                    manifest_path,
                    Some(manifest_id),
                    &mut plan.selections_observed,
                );
                match AgyPluginManifest::parse(&bytes) {
                    Err(_) => {
                        plan.selections_observed = false;
                    }
                    Ok(manifest) => {
                        if !manifest.is_enabled(dir_name, Some(global_cfg)) {
                            push_excluded_plugin_dir(&mut plan.excluded_plugin_dirs, plugin_dir);
                            continue;
                        }
                        let scope = InventorySourceScope::Plugin {
                            plugin_id: dir_name.to_owned(),
                        };
                        add_rules_and_skills_roots(plan, scope, &plugin_dir, allowed_uids);
                    }
                }
            }
        }
    }
    Ok(())
}

fn add_rules_and_skills_roots(
    plan: &mut AgyFiniteAssetPlan,
    scope: InventorySourceScope,
    base_dir: &Path,
    allowed_uids: &[u32],
) {
    add_checked_root(
        plan,
        scope.clone(),
        InventoryAssetKind::Instruction,
        AgyResourceKind::Rules,
        base_dir.join("rules"),
        allowed_uids,
    );
    add_checked_root(
        plan,
        scope,
        InventoryAssetKind::Skill,
        AgyResourceKind::Skills,
        base_dir.join("skills"),
        allowed_uids,
    );
}

fn inspect_optional_file(
    path: PathBuf,
    allowed_uids: &[u32],
    plan: &mut AgyFiniteAssetPlan,
    budget: &mut AgyPlanBudget,
) -> Result<Option<Vec<u8>>, AgyPlanError> {
    match read_safe_optional_file_budgeted(&path, allowed_uids, budget)? {
        Ok(Some((bytes, id))) => {
            push_inspected_entry(
                &mut plan.inspected_files,
                path,
                Some(id),
                &mut plan.selections_observed,
            );
            Ok(Some(bytes))
        }
        Ok(None) => {
            push_inspected_entry(
                &mut plan.inspected_files,
                path,
                None,
                &mut plan.selections_observed,
            );
            Ok(None)
        }
        Err(_) => {
            plan.selections_observed = false;
            Ok(None)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn inspect_path_manifest(
    manifest_path: PathBuf,
    kind: AgyManifestKind,
    base_dir: &Path,
    boundary_root: &Path,
    allowed_uids: &[u32],
    plan: &mut AgyFiniteAssetPlan,
    budget: &mut AgyPlanBudget,
    mut on_resolved: impl FnMut(
        PathBuf,
        bool,
        &mut AgyFiniteAssetPlan,
        &mut AgyPlanBudget,
    ) -> Result<(), AgyPlanError>,
) -> Result<(), AgyPlanError> {
    let Some(bytes) = inspect_optional_file(manifest_path, allowed_uids, plan, budget)? else {
        return Ok(());
    };
    let Ok(selection) = parse_agy_path_manifest(&bytes, kind, base_dir, boundary_root) else {
        plan.selections_observed = false;
        return Ok(());
    };
    if !selection.observed {
        plan.selections_observed = false;
    }
    for candidate in selection.paths {
        budget.check_time()?;
        let may_be_skill_file = kind == AgyManifestKind::Skills
            && candidate.file_name() == Some(OsStr::new("SKILL.md"));
        let Ok((resolved, is_file)) = resolve_with_boundary_fallback(
            &candidate,
            may_be_skill_file,
            base_dir,
            boundary_root,
            allowed_uids,
            plan,
        ) else {
            plan.selections_observed = false;
            continue;
        };
        if !target_dirs_are_real(&resolved, is_file) {
            plan.selections_observed = false;
            continue;
        }
        on_resolved(resolved, is_file, plan, budget)?;
    }
    Ok(())
}

#[derive(Debug, Eq, PartialEq)]
enum PluginDirBoundary {
    NotPlugin,
    Enabled(String),
    Excluded,
    Invalid,
}

fn classify_plugin_dir_boundary(
    dir: &Path,
    allowed_uids: &[u32],
    global_cfg: &AgyGlobalPluginConfig,
    plan: &mut AgyFiniteAssetPlan,
    budget: &mut AgyPlanBudget,
) -> Result<PluginDirBoundary, AgyPlanError> {
    let dir_name = dir.file_name().and_then(OsStr::to_str);
    let under_plugins = dir.parent().and_then(Path::file_name) == Some(OsStr::new("plugins"));
    if under_plugins && dir_name == Some(AGY_PLUGIN_NAME) {
        push_excluded_plugin_dir(&mut plan.excluded_plugin_dirs, dir.to_path_buf());
        return Ok(PluginDirBoundary::Excluded);
    }
    let manifest_path = dir.join(AGY_PLUGIN_MANIFEST_FILE);
    if let Some(bytes) = inspect_optional_file(manifest_path, allowed_uids, plan, budget)? {
        let Some(plugin_dir_name) = dir_name.filter(|name| valid_plugin_id(name)) else {
            plan.selections_observed = false;
            return Ok(PluginDirBoundary::Invalid);
        };
        let Ok(manifest) = AgyPluginManifest::parse(&bytes) else {
            plan.selections_observed = false;
            return Ok(PluginDirBoundary::Invalid);
        };
        if !manifest.is_enabled(plugin_dir_name, Some(global_cfg)) {
            push_excluded_plugin_dir(&mut plan.excluded_plugin_dirs, dir.to_path_buf());
            return Ok(PluginDirBoundary::Excluded);
        }
        return Ok(PluginDirBoundary::Enabled(plugin_dir_name.to_owned()));
    }
    if inspect_alternate_plugin_manifest(dir, plan) {
        plan.selections_observed = false;
        return Ok(PluginDirBoundary::Invalid);
    }
    if under_plugins
        && let Some(plugin_dir_name) = dir_name
        && global_cfg.plugin_enabled_override(plugin_dir_name) == Some(false)
    {
        push_excluded_plugin_dir(&mut plan.excluded_plugin_dirs, dir.to_path_buf());
        return Ok(PluginDirBoundary::Excluded);
    }
    Ok(PluginDirBoundary::NotPlugin)
}

/// Walks subdirectories inside a manifest-selected skill tree up to `MAX_SKILL_SUBTREE_DEPTH`,
/// inspecting plugin boundaries (`plugin.json`, alternate plugin manifests, `plugins/evertrace`,
/// and global disabled overrides) and retaining directory/file proofs so disabled or
/// indeterminable plugin subtrees are never scanned for skills and post-plan additions
/// invalidate the plan.
fn inspect_manifest_skill_subtree_plugins(
    root: &Path,
    allowed_uids: &[u32],
    global_cfg: &AgyGlobalPluginConfig,
    plan: &mut AgyFiniteAssetPlan,
    budget: &mut AgyPlanBudget,
) -> Result<(), AgyPlanError> {
    budget.consume_item()?;
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let dir_meta = match check_safe_dir(&dir, allowed_uids) {
            Ok(meta) => meta,
            Err(SafeMetaError::NotFound) if depth == 0 => {
                push_inspected_entry(
                    &mut plan.inspected_dirs,
                    dir,
                    None,
                    &mut plan.selections_observed,
                );
                return Ok(());
            }
            Err(_) => {
                plan.selections_observed = false;
                return Ok(());
            }
        };
        let Ok(dir_id) = metadata_identity(&dir_meta) else {
            plan.selections_observed = false;
            return Ok(());
        };
        push_inspected_entry(
            &mut plan.inspected_dirs,
            dir.clone(),
            Some(dir_id),
            &mut plan.selections_observed,
        );
        if depth > 0 {
            match classify_plugin_dir_boundary(&dir, allowed_uids, global_cfg, plan, budget)? {
                PluginDirBoundary::NotPlugin => {}
                PluginDirBoundary::Enabled(plugin_id) => {
                    plan.plugin_dir_scopes
                        .insert(dir.clone(), InventorySourceScope::Plugin { plugin_id });
                }
                PluginDirBoundary::Excluded | PluginDirBoundary::Invalid => continue,
            }
        }
        let Ok(read_dir) = fs::read_dir(&dir) else {
            plan.selections_observed = false;
            return Ok(());
        };
        let mut children = Vec::new();
        for entry_result in read_dir {
            budget.consume_item()?;
            let Ok(entry) = entry_result else {
                plan.selections_observed = false;
                return Ok(());
            };
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                plan.selections_observed = false;
                return Ok(());
            };
            if is_skipped_agy_scan_entry_name(name) {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                plan.selections_observed = false;
                return Ok(());
            };
            if ft.is_symlink() {
                plan.selections_observed = false;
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

/// Resolves whether a manifest-selected skills root belongs to a plugin inside
/// `boundary_root`, enforcing plugin enablement and EverTrace exclusion (by both
/// directory name and manifest `"name": "evertrace"`) across every enclosing plugin
/// up to `boundary_root`. Returns `Ok(None)` when any enclosing plugin is excluded,
/// or `Ok(Some(scope))` for standalone or enabled-plugin roots (nearest enabled plugin).
#[allow(clippy::too_many_arguments)]
fn resolve_manifest_skill_scope(
    resolved: &Path,
    boundary_root: &Path,
    default_scope: &InventorySourceScope,
    allowed_uids: &[u32],
    global_cfg: &AgyGlobalPluginConfig,
    plan: &mut AgyFiniteAssetPlan,
    budget: &mut AgyPlanBudget,
) -> Result<Option<InventorySourceScope>, AgyPlanError> {
    let mut candidate_scope: Option<InventorySourceScope> = None;
    let mut cursor = Some(resolved);
    while let Some(anc) = cursor {
        if anc == boundary_root || !anc.starts_with(boundary_root) {
            break;
        }
        match classify_plugin_dir_boundary(anc, allowed_uids, global_cfg, plan, budget)? {
            PluginDirBoundary::NotPlugin => {}
            PluginDirBoundary::Enabled(plugin_id) => {
                candidate_scope.get_or_insert(InventorySourceScope::Plugin { plugin_id });
            }
            PluginDirBoundary::Excluded | PluginDirBoundary::Invalid => return Ok(None),
        }
        cursor = anc.parent();
    }
    Ok(Some(
        candidate_scope.unwrap_or_else(|| default_scope.clone()),
    ))
}

#[allow(clippy::too_many_arguments)]
fn inspect_manifest_files(
    manifest_dir: &Path,
    base_dir: &Path,
    boundary_root: &Path,
    scope: InventorySourceScope,
    allowed_uids: &[u32],
    global_cfg: &AgyGlobalPluginConfig,
    plan: &mut AgyFiniteAssetPlan,
    budget: &mut AgyPlanBudget,
) -> Result<(), AgyPlanError> {
    inspect_path_manifest(
        manifest_dir.join(AGY_SKILLS_MANIFEST_FILE),
        AgyManifestKind::Skills,
        base_dir,
        boundary_root,
        allowed_uids,
        plan,
        budget,
        |resolved, is_skill_file, plan, budget| {
            let scope_root = if is_skill_file {
                let Some(parent) = resolved.parent() else {
                    plan.selections_observed = false;
                    return Ok(());
                };
                parent
            } else {
                resolved.as_path()
            };
            if let Some(effective_scope) = resolve_manifest_skill_scope(
                scope_root,
                boundary_root,
                &scope,
                allowed_uids,
                global_cfg,
                plan,
                budget,
            )? {
                if is_skill_file {
                    match check_safe_file(&resolved, allowed_uids) {
                        Ok(meta) => {
                            let Ok(id) = metadata_identity(&meta) else {
                                plan.selections_observed = false;
                                return Ok(());
                            };
                            push_inspected_entry(
                                &mut plan.inspected_files,
                                resolved.clone(),
                                Some(id),
                                &mut plan.selections_observed,
                            );
                            push_instruction(&mut plan.skill_files, effective_scope, resolved);
                        }
                        Err(SafeMetaError::NotFound) => {
                            push_inspected_entry(
                                &mut plan.inspected_files,
                                resolved,
                                None,
                                &mut plan.selections_observed,
                            );
                        }
                        Err(_) => {
                            plan.selections_observed = false;
                        }
                    }
                } else {
                    inspect_manifest_skill_subtree_plugins(
                        &resolved,
                        allowed_uids,
                        global_cfg,
                        plan,
                        budget,
                    )?;
                    add_checked_root(
                        plan,
                        effective_scope,
                        InventoryAssetKind::Skill,
                        AgyResourceKind::ManifestSkills,
                        resolved,
                        allowed_uids,
                    );
                }
            }
            Ok(())
        },
    )?;

    inspect_path_manifest(
        manifest_dir.join(AGY_PLUGINS_MANIFEST_FILE),
        AgyManifestKind::Plugins,
        base_dir,
        boundary_root,
        allowed_uids,
        plan,
        budget,
        |resolved, _is_file, plan, budget| {
            let id_before = match check_safe_dir(&resolved, allowed_uids) {
                Err(SafeMetaError::NotFound) => {
                    push_inspected_entry(
                        &mut plan.inspected_dirs,
                        resolved,
                        None,
                        &mut plan.selections_observed,
                    );
                    return Ok(());
                }
                Err(_) => {
                    plan.selections_observed = false;
                    return Ok(());
                }
                Ok(meta) => match metadata_identity(&meta) {
                    Ok(id) => id,
                    Err(_) => {
                        plan.selections_observed = false;
                        return Ok(());
                    }
                },
            };
            if path_present_or_error(&resolved.join(AGY_PLUGIN_MANIFEST_FILE))
                || inspect_alternate_plugin_manifest(&resolved, plan)
            {
                plan.selections_observed = false;
                return Ok(());
            }
            discover_plugins_dir(&resolved, allowed_uids, global_cfg, plan, budget)?;
            let id_after = check_safe_dir(&resolved, allowed_uids)
                .ok()
                .and_then(|meta| metadata_identity(&meta).ok());
            if id_after != Some(id_before) {
                plan.selections_observed = false;
            }
            Ok(())
        },
    )?;

    if let Some(bytes) = inspect_optional_file(
        manifest_dir.join(AGY_RULES_MANIFEST_FILE),
        allowed_uids,
        plan,
        budget,
    )? && !is_empty_rules_manifest(&bytes)
    {
        plan.selections_observed = false;
    }
    Ok(())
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
            let safe_meta = check_safe_dir(path, allowed_uids).map_err(|_| ())?;
            let id = metadata_identity(&safe_meta).map_err(|_| ())?;
            Ok(Some((false, id)))
        }
        Ok(meta) if may_be_file && meta.is_file() => {
            if !target_dirs_are_real(path, true) {
                return Err(());
            }
            let safe_meta = check_safe_file(path, allowed_uids).map_err(|_| ())?;
            let id = metadata_identity(&safe_meta).map_err(|_| ())?;
            Ok(Some((true, id)))
        }
        Ok(_) => Err(()),
    }
}

fn resolve_with_boundary_fallback(
    candidate: &Path,
    may_be_file: bool,
    base_dir: &Path,
    boundary_root: &Path,
    allowed_uids: &[u32],
    plan: &mut AgyFiniteAssetPlan,
) -> Result<(PathBuf, bool), ()> {
    match probe_manifest_target(candidate, may_be_file, allowed_uids)? {
        Some((is_file, id)) => {
            if base_dir != boundary_root {
                let list = if is_file {
                    &mut plan.inspected_files
                } else {
                    &mut plan.inspected_dirs
                };
                push_inspected_entry(
                    list,
                    candidate.to_path_buf(),
                    Some(id),
                    &mut plan.selections_observed,
                );
            }
            Ok((candidate.to_path_buf(), is_file))
        }
        None => {
            if base_dir == boundary_root {
                return Ok((candidate.to_path_buf(), may_be_file));
            }
            let rel = candidate.strip_prefix(base_dir).map_err(|_| ())?;
            let fallback = boundary_root.join(rel);
            match probe_manifest_target(&fallback, may_be_file, allowed_uids)? {
                Some((is_file, _)) => {
                    let list = if is_file {
                        &mut plan.inspected_files
                    } else {
                        &mut plan.inspected_dirs
                    };
                    push_inspected_entry(
                        list,
                        candidate.to_path_buf(),
                        None,
                        &mut plan.selections_observed,
                    );
                    Ok((fallback, is_file))
                }
                None => {
                    let list = if may_be_file {
                        &mut plan.inspected_files
                    } else {
                        &mut plan.inspected_dirs
                    };
                    push_inspected_entry(list, fallback, None, &mut plan.selections_observed);
                    Ok((candidate.to_path_buf(), may_be_file))
                }
            }
        }
    }
}

fn path_present_or_error(path: &Path) -> bool {
    !matches!(fs::symlink_metadata(path), Err(error) if error.kind() == io::ErrorKind::NotFound)
}

fn inspect_alternate_plugin_manifest(dir: &Path, plan: &mut AgyFiniteAssetPlan) -> bool {
    for rel in ALT_PLUGIN_DIRS {
        let alt = dir.join(rel);
        if path_present_or_error(&alt) {
            return true;
        }
        push_inspected_entry(
            &mut plan.inspected_dirs,
            alt,
            None,
            &mut plan.selections_observed,
        );
    }
    false
}

fn add_checked_root(
    plan: &mut AgyFiniteAssetPlan,
    scope: InventorySourceScope,
    asset_kind: InventoryAssetKind,
    resource_kind: AgyResourceKind,
    root: PathBuf,
    allowed_uids: &[u32],
) {
    match check_safe_dir(&root, allowed_uids) {
        Ok(_) | Err(SafeMetaError::NotFound) => {
            let descriptor = AgyAssetRootDescriptor {
                scope,
                asset_kind,
                resource_kind,
                root,
            };
            if !plan.roots.contains(&descriptor) {
                plan.roots.push(descriptor);
            }
        }
        Err(_) => {
            plan.selections_observed = false;
        }
    }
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

fn push_excluded_plugin_dir(list: &mut Vec<PathBuf>, path: PathBuf) {
    if !list.contains(&path) {
        list.push(path);
    }
}

fn read_safe_optional_file_budgeted(
    path: &Path,
    allowed_uids: &[u32],
    budget: &mut AgyPlanBudget,
) -> Result<Result<Option<(Vec<u8>, InventoryPathIdentity)>, SafeMetaError>, AgyPlanError> {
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
        || trimmed.contains('\\')
        || trimmed.contains('*')
        || trimmed.contains('?')
        || trimmed.contains('[')
        || trimmed.contains('{')
        || trimmed.starts_with("http:")
        || trimmed.starts_with("https:")
        || trimmed.starts_with("git:")
        || trimmed.starts_with("ssh:")
        || trimmed.starts_with("npm:")
        || trimmed.starts_with("github:")
        || trimmed.starts_with("file:")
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
        && !value.contains('/')
        && !value.contains('\\')
        && value != "."
        && value != ".."
}

/// Bounded AGY-compatible YAML frontmatter parser for `SKILL.md` files.
///
/// Accepts valid scalar, single/double-quoted, multiline block scalar (`|`, `|-`, `|+`, `>`,
/// `>-`, `>+`), and multiline plain `name`/`description` fields plus nested auxiliary YAML
/// blocks such as `metadata:`. Fails closed (`Unsupported`) on malformed YAML, unclosed
/// frontmatter, tab indentation, anchors/aliases/tags, non-string `name`/`description`, or
/// frontmatter exceeding bounded limits.
pub fn authored_agy_skill_fields(
    bytes: &[u8],
    fallback_name: &str,
) -> Result<(String, String), InventoryAssetError> {
    use InventoryAssetError::{Invalid, Unsupported};

    let text = std::str::from_utf8(bytes).map_err(|_| Unsupported)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let all_lines: Vec<&str> = text.lines().collect();
    if all_lines
        .first()
        .is_none_or(|line| line.starts_with([' ', '\t']) || line.trim_end() != "---")
    {
        return Err(Invalid);
    }

    let mut fm_lines = Vec::new();
    let mut fm_bytes = 0usize;
    let mut closed = false;
    for &line in &all_lines[1..] {
        if !line.starts_with([' ', '\t']) && matches!(line.trim_end(), "---" | "...") {
            closed = true;
            break;
        }
        fm_bytes = fm_bytes.saturating_add(line.len() + 1);
        if fm_bytes > MAX_FRONTMATTER_BYTES || fm_lines.len() >= MAX_FRONTMATTER_LINES {
            return Err(Unsupported);
        }
        if line.bytes().any(|b| b == 0) {
            return Err(Unsupported);
        }
        fm_lines.push(line);
    }
    if !closed {
        return Err(Unsupported);
    }
    if fm_lines.is_empty() {
        return Err(Invalid);
    }

    let mut seen_keys = std::collections::BTreeSet::new();
    let mut name_val: Option<Option<String>> = None;
    let mut desc_val: Option<Option<String>> = None;
    let mut idx = 0usize;

    while idx < fm_lines.len() {
        let line = fm_lines[idx];
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            idx += 1;
            continue;
        }
        if line.starts_with(char::is_whitespace) {
            return Err(Unsupported);
        }
        let (key, rest) = line.split_once(':').ok_or(Unsupported)?;
        if !valid_yaml_key(key) {
            return Err(Unsupported);
        }
        if !rest.is_empty() && !rest.starts_with([' ', '\t']) {
            return Err(Unsupported);
        }
        if !seen_keys.insert(key) {
            return Err(Unsupported);
        }
        idx += 1;

        if matches!(key, "name" | "description") {
            let parsed = parse_agy_frontmatter_string(rest.trim(), &fm_lines, &mut idx)?;
            if key == "name" {
                name_val = Some(parsed);
            } else {
                desc_val = Some(parsed);
            }
        } else {
            validate_yaml_aux_value(rest, &fm_lines, &mut idx, 0, 0)?;
        }
    }

    let clean = |value: &str| value.split_whitespace().collect::<Vec<_>>().join(" ");
    let name = name_val
        .flatten()
        .map(|v| clean(&v))
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| fallback_name.to_owned());
    let description = desc_val
        .flatten()
        .map(|v| clean(&v))
        .filter(|v| !v.is_empty())
        .ok_or(Invalid)?;
    if name.is_empty() || name.chars().count() > 64 {
        return Err(Invalid);
    }
    Ok((name, description))
}

fn valid_yaml_key(key: &str) -> bool {
    key.as_bytes()
        .first()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
}

fn valid_yaml_aux_key(key: &str) -> bool {
    key.as_bytes()
        .first()
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

fn parse_yaml_block_scalar_header(value: &str) -> Option<Option<usize>> {
    let first = value.bytes().next()?;
    if !matches!(first, b'|' | b'>') {
        return None;
    }
    let header = strip_yaml_plain_comment(value);
    let tail = &header[1..];
    match tail.as_bytes() {
        [] | [b'-' | b'+'] => Some(None),
        [d] | [b'-' | b'+', d] | [d, b'-' | b'+'] if (b'1'..=b'9').contains(d) => {
            Some(Some(usize::from(*d - b'0')))
        }
        _ => None,
    }
}

fn valid_yaml_trailing_comment(trailing: &str) -> bool {
    if trailing.is_empty() {
        return true;
    }
    if !trailing.starts_with([' ', '\t']) {
        return false;
    }
    let trimmed = trailing.trim_start_matches([' ', '\t']);
    trimmed.is_empty() || trimmed.starts_with('#')
}

fn strip_yaml_plain_comment(value: &str) -> &str {
    let bytes = value.as_bytes();
    for (idx, &byte) in bytes.iter().enumerate() {
        if byte == b'#' && (idx == 0 || matches!(bytes[idx - 1], b' ' | b'\t')) {
            return value[..idx].trim_end_matches([' ', '\t']);
        }
    }
    value.trim_end_matches([' ', '\t'])
}

fn parse_yaml_double_quoted(raw: &str) -> Result<String, InventoryAssetError> {
    use InventoryAssetError::Unsupported;
    let bytes = raw.as_bytes();
    if bytes.first() != Some(&b'"') {
        return Err(Unsupported);
    }
    let mut escaped = false;
    let mut close_idx = None;
    for (idx, &byte) in bytes.iter().enumerate().skip(1) {
        if escaped {
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            close_idx = Some(idx);
            break;
        }
    }
    let end = close_idx.ok_or(Unsupported)?;
    if !valid_yaml_trailing_comment(&raw[end + 1..]) {
        return Err(Unsupported);
    }
    serde_json::from_str::<String>(&raw[..=end]).map_err(|_| Unsupported)
}

fn parse_yaml_single_quoted(raw: &str) -> Result<String, InventoryAssetError> {
    use InventoryAssetError::Unsupported;
    if !raw.starts_with('\'') {
        return Err(Unsupported);
    }
    let mut out = String::new();
    let mut chars = raw[1..].char_indices().peekable();
    while let Some((offset, ch)) = chars.next() {
        if ch == '\'' {
            if chars.peek().is_some_and(|&(_, next)| next == '\'') {
                chars.next();
                out.push('\'');
            } else {
                let trailing = &raw[1 + offset + 1..];
                if !valid_yaml_trailing_comment(trailing) {
                    return Err(Unsupported);
                }
                return Ok(out);
            }
        } else {
            out.push(ch);
        }
    }
    Err(Unsupported)
}

fn parse_yaml_block_scalar(
    lines: &[&str],
    idx: &mut usize,
    parent_indent: usize,
    explicit_indent: Option<usize>,
) -> Result<Option<String>, InventoryAssetError> {
    use InventoryAssetError::Unsupported;
    let mut block = Vec::new();
    let mut base_indent: Option<usize> = explicit_indent.map(|n| parent_indent + n);
    while *idx < lines.len() {
        let next = lines[*idx];
        if next.trim().is_empty() {
            block.push("");
            *idx += 1;
            continue;
        }
        if next.starts_with('\t') {
            return Err(Unsupported);
        }
        let indent = next.bytes().take_while(|b| *b == b' ').count();
        if indent <= parent_indent {
            break;
        }
        match base_indent {
            None => base_indent = Some(indent),
            Some(min_indent) if indent < min_indent => return Err(Unsupported),
            Some(_) => {}
        }
        block.push(&next[base_indent.unwrap_or(indent)..]);
        *idx += 1;
    }
    let joined = block.join("\n");
    let trimmed = joined.trim();
    Ok((!trimmed.is_empty()).then(|| trimmed.to_owned()))
}

fn is_yaml_non_string_scalar(value: &str) -> bool {
    if matches!(
        value,
        "true" | "True" | "TRUE" | "false" | "False" | "FALSE"
    ) {
        return true;
    }
    let unsigned = value.strip_prefix(['+', '-']).unwrap_or(value);
    if matches!(unsigned, ".inf" | ".Inf" | ".INF") || matches!(value, ".nan" | ".NaN" | ".NAN") {
        return true;
    }
    if let Some(oct) = value.strip_prefix("0o") {
        return !oct.is_empty() && oct.bytes().all(|b| (b'0'..=b'7').contains(&b));
    }
    if let Some(hex) = value.strip_prefix("0x") {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    if unsigned.is_empty() {
        return false;
    }
    if unsigned.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    let (mantissa, exp) = match unsigned.find(['e', 'E']) {
        Some(pos) => (&unsigned[..pos], Some(&unsigned[pos + 1..])),
        None => (unsigned, None),
    };
    if let Some(exp) = exp {
        let exp_digits = exp.strip_prefix(['+', '-']).unwrap_or(exp);
        if exp_digits.is_empty() || !exp_digits.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    if let Some((int_part, frac_part)) = mantissa.split_once('.') {
        (!int_part.is_empty() || !frac_part.is_empty())
            && int_part.bytes().all(|b| b.is_ascii_digit())
            && frac_part.bytes().all(|b| b.is_ascii_digit())
    } else {
        exp.is_some() && !mantissa.is_empty() && mantissa.bytes().all(|b| b.is_ascii_digit())
    }
}

fn parse_agy_frontmatter_string(
    value: &str,
    lines: &[&str],
    idx: &mut usize,
) -> Result<Option<String>, InventoryAssetError> {
    use InventoryAssetError::Unsupported;

    if let Some(explicit_indent) = parse_yaml_block_scalar_header(value) {
        return parse_yaml_block_scalar(lines, idx, 0, explicit_indent);
    }
    if value.starts_with(['|', '>']) {
        return Err(Unsupported);
    }

    if value.starts_with('"') {
        return Ok(Some(parse_yaml_double_quoted(value)?));
    }

    if value.starts_with('\'') {
        return Ok(Some(parse_yaml_single_quoted(value)?));
    }

    if value.starts_with(['[', '{', '&', '*', '!', '%', '@', '`']) {
        return Err(Unsupported);
    }

    let cleaned = strip_yaml_plain_comment(value);
    if matches!(cleaned, "" | "null" | "Null" | "NULL" | "~") {
        if cleaned.is_empty() {
            while *idx < lines.len()
                && (lines[*idx].trim().is_empty() || lines[*idx].trim_start().starts_with('#'))
            {
                *idx += 1;
            }
            if *idx < lines.len() && lines[*idx].starts_with([' ', '\t']) {
                return Err(Unsupported);
            }
        }
        return Ok(None);
    }
    if cleaned.contains(": ") || cleaned.ends_with(':') {
        return Err(Unsupported);
    }

    let mut parts = vec![cleaned];
    while *idx < lines.len() {
        let next = lines[*idx];
        if next.trim().is_empty() || next.trim_start().starts_with('#') {
            *idx += 1;
            continue;
        }
        if next.starts_with('\t') {
            return Err(Unsupported);
        }
        if next.starts_with(' ') {
            let cont = strip_yaml_plain_comment(next.trim());
            if cont.contains(": ") || cont.ends_with(':') {
                return Err(Unsupported);
            }
            if !cont.is_empty() {
                parts.push(cont);
            }
            *idx += 1;
            continue;
        }
        break;
    }
    if parts.len() == 1 && is_yaml_non_string_scalar(parts[0]) {
        return Err(Unsupported);
    }
    Ok(Some(parts.join(" ")))
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum FlowTokenState {
    ExpectItem,
    InPlain {
        seen_colon_pair: bool,
        multiline: bool,
    },
    AfterAtom {
        seen_colon_pair: bool,
    },
    ExpectValue,
}

struct FlowFrame {
    close: u8,
    state: FlowTokenState,
    explicit_key: bool,
}

fn is_yaml_flow_sep(next_byte: Option<u8>) -> bool {
    matches!(
        next_byte,
        None | Some(b' ' | b'\t' | b',' | b']' | b'}' | b'#')
    )
}

fn validate_yaml_flow_collection(
    first_line: &str,
    lines: &[&str],
    idx: &mut usize,
    parent_indent: usize,
) -> Result<(), InventoryAssetError> {
    use InventoryAssetError::Unsupported;
    let mut stack: Vec<FlowFrame> = Vec::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut quote_from_value = false;
    let mut escaped = false;
    let mut current = first_line;
    let mut first = true;

    loop {
        let bytes = current.as_bytes();
        let mut pos = 0usize;
        while pos < bytes.len() {
            let byte = bytes[pos];
            if in_double {
                if escaped {
                    escaped = false;
                } else if byte == b'\\' {
                    escaped = true;
                } else if byte == b'"' {
                    in_double = false;
                    stack.last_mut().ok_or(Unsupported)?.state = FlowTokenState::AfterAtom {
                        seen_colon_pair: quote_from_value,
                    };
                }
                pos += 1;
                continue;
            }
            if in_single {
                if byte == b'\'' {
                    if bytes.get(pos + 1) == Some(&b'\'') {
                        pos += 2;
                        continue;
                    }
                    in_single = false;
                    stack.last_mut().ok_or(Unsupported)?.state = FlowTokenState::AfterAtom {
                        seen_colon_pair: quote_from_value,
                    };
                }
                pos += 1;
                continue;
            }
            if byte == b'#' && (pos == 0 || matches!(bytes[pos - 1], b' ' | b'\t')) {
                if let Some(top) = stack.last_mut()
                    && let FlowTokenState::InPlain {
                        seen_colon_pair, ..
                    } = top.state
                {
                    top.state = FlowTokenState::AfterAtom { seen_colon_pair };
                }
                break;
            }
            match byte {
                b' ' | b'\t' => {}
                b'"' | b'\'' => {
                    let top = stack.last().ok_or(Unsupported)?;
                    match top.state {
                        FlowTokenState::ExpectItem => {
                            quote_from_value = false;
                            in_double = byte == b'"';
                            in_single = byte == b'\'';
                        }
                        FlowTokenState::ExpectValue => {
                            quote_from_value = true;
                            in_double = byte == b'"';
                            in_single = byte == b'\'';
                        }
                        FlowTokenState::InPlain { .. } => {}
                        FlowTokenState::AfterAtom { .. } => return Err(Unsupported),
                    }
                }
                b'[' | b'{' => {
                    if let Some(parent) = stack.last()
                        && !matches!(
                            parent.state,
                            FlowTokenState::ExpectItem | FlowTokenState::ExpectValue
                        )
                    {
                        return Err(Unsupported);
                    }
                    if stack.len() >= MAX_YAML_FLOW_DEPTH {
                        return Err(Unsupported);
                    }
                    let close = if byte == b'[' { b']' } else { b'}' };
                    stack.push(FlowFrame {
                        close,
                        state: FlowTokenState::ExpectItem,
                        explicit_key: false,
                    });
                }
                b']' | b'}' => {
                    let Some(frame) = stack.pop() else {
                        return Err(Unsupported);
                    };
                    if frame.close != byte {
                        return Err(Unsupported);
                    }
                    if stack.is_empty() {
                        return if valid_yaml_trailing_comment(&current[pos + 1..]) {
                            Ok(())
                        } else {
                            Err(Unsupported)
                        };
                    }
                    let top = stack.last_mut().ok_or(Unsupported)?;
                    let seen_colon_pair = matches!(top.state, FlowTokenState::ExpectValue);
                    top.state = FlowTokenState::AfterAtom { seen_colon_pair };
                }
                b',' => {
                    let top = stack.last_mut().ok_or(Unsupported)?;
                    match top.state {
                        FlowTokenState::ExpectItem if top.explicit_key => {
                            top.explicit_key = false;
                        }
                        FlowTokenState::ExpectItem => return Err(Unsupported),
                        FlowTokenState::InPlain { .. }
                        | FlowTokenState::AfterAtom { .. }
                        | FlowTokenState::ExpectValue => {
                            top.state = FlowTokenState::ExpectItem;
                            top.explicit_key = false;
                        }
                    }
                }
                b'?' if is_yaml_flow_sep(bytes.get(pos + 1).copied()) => {
                    let top = stack.last_mut().ok_or(Unsupported)?;
                    match top.state {
                        FlowTokenState::ExpectItem if !top.explicit_key => {
                            top.explicit_key = true;
                        }
                        FlowTokenState::ExpectItem
                        | FlowTokenState::ExpectValue
                        | FlowTokenState::AfterAtom { .. } => return Err(Unsupported),
                        FlowTokenState::InPlain { .. } => {}
                    }
                }
                b':' => {
                    let is_sep = is_yaml_flow_sep(bytes.get(pos + 1).copied());
                    let top = stack.last_mut().ok_or(Unsupported)?;
                    match top.state {
                        FlowTokenState::ExpectItem if is_sep && top.explicit_key => {
                            top.state = FlowTokenState::ExpectValue;
                            top.explicit_key = false;
                        }
                        FlowTokenState::ExpectItem | FlowTokenState::ExpectValue => {
                            return Err(Unsupported);
                        }
                        FlowTokenState::AfterAtom { seen_colon_pair } => {
                            if seen_colon_pair {
                                return Err(Unsupported);
                            }
                            top.state = FlowTokenState::ExpectValue;
                            top.explicit_key = false;
                        }
                        FlowTokenState::InPlain {
                            seen_colon_pair,
                            multiline,
                        } => {
                            if is_sep {
                                if seen_colon_pair || (multiline && !top.explicit_key) {
                                    return Err(Unsupported);
                                }
                                top.state = FlowTokenState::ExpectValue;
                                top.explicit_key = false;
                            }
                        }
                    }
                }
                _ => {
                    let top = stack.last_mut().ok_or(Unsupported)?;
                    let forbidden_lead = matches!(
                        byte,
                        b'&' | b'*' | b'!' | b'%' | b'@' | b'`' | b'|' | b'>' | b'#'
                    );
                    match top.state {
                        FlowTokenState::ExpectItem => {
                            if forbidden_lead {
                                return Err(Unsupported);
                            }
                            top.state = FlowTokenState::InPlain {
                                seen_colon_pair: false,
                                multiline: false,
                            };
                        }
                        FlowTokenState::ExpectValue => {
                            if forbidden_lead {
                                return Err(Unsupported);
                            }
                            top.state = FlowTokenState::InPlain {
                                seen_colon_pair: true,
                                multiline: false,
                            };
                        }
                        FlowTokenState::InPlain { .. } => {}
                        FlowTokenState::AfterAtom { .. } => return Err(Unsupported),
                    }
                }
            }
            pos += 1;
        }
        if in_double || in_single {
            return Err(Unsupported);
        }
        if stack.is_empty() {
            return if first { Err(Unsupported) } else { Ok(()) };
        }
        first = false;
        if let Some(top) = stack.last_mut()
            && let FlowTokenState::InPlain { multiline, .. } = &mut top.state
        {
            *multiline = true;
        }
        while *idx < lines.len() && lines[*idx].trim().is_empty() {
            *idx += 1;
        }
        let Some(&next) = lines.get(*idx) else {
            return Err(Unsupported);
        };
        if next.starts_with('\t') {
            return Err(Unsupported);
        }
        let indent = next.bytes().take_while(|b| *b == b' ').count();
        if indent <= parent_indent {
            return Err(Unsupported);
        }
        *idx += 1;
        current = next.trim();
    }
}

fn validate_yaml_aux_value(
    rest: &str,
    lines: &[&str],
    idx: &mut usize,
    parent_indent: usize,
    depth: usize,
) -> Result<(), InventoryAssetError> {
    use InventoryAssetError::Unsupported;
    if depth > MAX_YAML_NESTING_DEPTH {
        return Err(Unsupported);
    }
    let trimmed = rest.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return validate_yaml_block(lines, idx, parent_indent, depth + 1, true);
    }
    if trimmed.starts_with(['&', '*', '!', '%', '@', '`']) {
        return Err(Unsupported);
    }
    if let Some(explicit_indent) = parse_yaml_block_scalar_header(trimmed) {
        let _ = parse_yaml_block_scalar(lines, idx, parent_indent, explicit_indent)?;
        return Ok(());
    }
    if trimmed.starts_with(['|', '>']) {
        return Err(Unsupported);
    }
    if trimmed.starts_with(['[', '{']) {
        validate_yaml_flow_collection(trimmed, lines, idx, parent_indent)?;
        return reject_unexpected_indented_continuation(lines, *idx, parent_indent);
    }
    if trimmed.starts_with('"') {
        let _ = parse_yaml_double_quoted(trimmed)?;
        return reject_unexpected_indented_continuation(lines, *idx, parent_indent);
    }
    if trimmed.starts_with('\'') {
        let _ = parse_yaml_single_quoted(trimmed)?;
        return reject_unexpected_indented_continuation(lines, *idx, parent_indent);
    }
    let cleaned = strip_yaml_plain_comment(trimmed);
    if cleaned.contains(": ") || cleaned.ends_with(':') {
        return Err(Unsupported);
    }
    while *idx < lines.len() {
        let next = lines[*idx];
        if next.trim().is_empty() || next.trim_start().starts_with('#') {
            *idx += 1;
            continue;
        }
        if next.starts_with('\t') {
            return Err(Unsupported);
        }
        let indent = next.bytes().take_while(|b| *b == b' ').count();
        if indent <= parent_indent {
            break;
        }
        let cont = strip_yaml_plain_comment(next.trim());
        if cont.contains(": ") || cont.ends_with(':') {
            return Err(Unsupported);
        }
        *idx += 1;
    }
    Ok(())
}

fn skip_yaml_blank_and_comments(lines: &[&str], idx: &mut usize) {
    while *idx < lines.len()
        && (lines[*idx].trim().is_empty() || lines[*idx].trim_start().starts_with('#'))
    {
        *idx += 1;
    }
}

fn yaml_line_indent(line: &str) -> Result<usize, InventoryAssetError> {
    if line.starts_with('\t') {
        return Err(InventoryAssetError::Unsupported);
    }
    Ok(line.bytes().take_while(|b| *b == b' ').count())
}

fn reject_unexpected_indented_continuation(
    lines: &[&str],
    mut pos: usize,
    parent_indent: usize,
) -> Result<(), InventoryAssetError> {
    skip_yaml_blank_and_comments(lines, &mut pos);
    if let Some(&next) = lines.get(pos)
        && yaml_line_indent(next)? > parent_indent
    {
        return Err(InventoryAssetError::Unsupported);
    }
    Ok(())
}

fn is_yaml_sequence_line(trimmed: &str) -> bool {
    trimmed == "-" || trimmed.starts_with("- ") || trimmed.starts_with("-\t")
}

fn validate_yaml_block(
    lines: &[&str],
    idx: &mut usize,
    parent_indent: usize,
    depth: usize,
    allow_same_indent_seq: bool,
) -> Result<(), InventoryAssetError> {
    use InventoryAssetError::Unsupported;
    if depth > MAX_YAML_NESTING_DEPTH {
        return Err(Unsupported);
    }
    skip_yaml_blank_and_comments(lines, idx);
    let Some(&first) = lines.get(*idx) else {
        return Ok(());
    };
    let block_indent = yaml_line_indent(first)?;
    let first_trimmed = &first[block_indent..];
    if block_indent < parent_indent
        || (block_indent == parent_indent
            && !(allow_same_indent_seq && is_yaml_sequence_line(first_trimmed)))
    {
        return Ok(());
    }
    if is_yaml_sequence_line(first_trimmed) {
        while {
            skip_yaml_blank_and_comments(lines, idx);
            *idx < lines.len()
        } {
            let line = lines[*idx];
            let indent = yaml_line_indent(line)?;
            if indent < block_indent {
                break;
            }
            if indent > block_indent {
                return Err(Unsupported);
            }
            let content = &line[indent..];
            if !is_yaml_sequence_line(content) {
                if block_indent == parent_indent && allow_same_indent_seq {
                    break;
                }
                return Err(Unsupported);
            }
            *idx += 1;
            let after_dash = content[1..].trim_start_matches([' ', '\t']);
            if after_dash.is_empty() || after_dash.starts_with('#') {
                validate_yaml_block(lines, idx, block_indent, depth + 1, false)?;
            } else if let Some((k, r)) = after_dash.split_once(':')
                && valid_yaml_aux_key(k)
                && (r.is_empty() || r.starts_with([' ', '\t']))
            {
                let item_indent = block_indent
                    + 1
                    + content[1..]
                        .bytes()
                        .take_while(|b| matches!(b, b' ' | b'\t'))
                        .count();
                validate_yaml_aux_value(r, lines, idx, item_indent, depth + 1)?;
                validate_yaml_mapping_at_indent(lines, idx, item_indent, depth + 1, Some(k))?;
            } else {
                validate_yaml_aux_value(after_dash, lines, idx, block_indent, depth + 1)?;
            }
        }
        Ok(())
    } else {
        validate_yaml_mapping_at_indent(lines, idx, block_indent, depth, None)
    }
}

fn validate_yaml_mapping_at_indent<'a>(
    lines: &[&'a str],
    idx: &mut usize,
    map_indent: usize,
    depth: usize,
    initial_key: Option<&'a str>,
) -> Result<(), InventoryAssetError> {
    use InventoryAssetError::Unsupported;
    let mut seen_keys = std::collections::BTreeSet::new();
    if let Some(key) = initial_key {
        seen_keys.insert(key);
    }
    while {
        skip_yaml_blank_and_comments(lines, idx);
        *idx < lines.len()
    } {
        let line = lines[*idx];
        let indent = yaml_line_indent(line)?;
        if indent < map_indent {
            break;
        }
        if indent > map_indent {
            return Err(Unsupported);
        }
        let content = &line[indent..];
        let (key, rest) = content.split_once(':').ok_or(Unsupported)?;
        if !valid_yaml_aux_key(key)
            || (!rest.is_empty() && !rest.starts_with([' ', '\t']))
            || !seen_keys.insert(key)
        {
            return Err(Unsupported);
        }
        *idx += 1;
        validate_yaml_aux_value(rest, lines, idx, map_indent, depth + 1)?;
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

    fn write_600(path: &Path, content: &[u8]) {
        fs::write(path, content).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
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

        // Global config.json disables `off-by-cfg`, re-enables `on-by-cfg`, and tries to enable `evertrace`.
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

        // 1. EverTrace own plugin by dir name -> ALWAYS excluded.
        mkdir_700(&plugins.join("evertrace"));
        write_600(
            &plugins.join("evertrace/plugin.json"),
            br#"{"name":"evertrace"}"#,
        );
        // 2. EverTrace own plugin by manifest name in renamed dir -> ALWAYS excluded.
        mkdir_700(&plugins.join("evertrace-copy"));
        write_600(
            &plugins.join("evertrace-copy/plugin.json"),
            br#"{"name":"evertrace"}"#,
        );
        // 3. Disabled via config.json -> excluded.
        mkdir_700(&plugins.join("off-by-cfg"));
        write_600(
            &plugins.join("off-by-cfg/plugin.json"),
            br#"{"name":"off-by-cfg"}"#,
        );
        // 4. Disabled via plugin.json -> excluded.
        mkdir_700(&plugins.join("off-by-manifest"));
        write_600(
            &plugins.join("off-by-manifest/plugin.json"),
            br#"{"name":"off-by-manifest","disabled":true}"#,
        );
        // 5. Shipped disabled in plugin.json, explicitly enabled in config.json -> INCLUDED.
        mkdir_700(&plugins.join("on-by-cfg"));
        write_600(
            &plugins.join("on-by-cfg/plugin.json"),
            br#"{"name":"on-by-cfg","disabled":true}"#,
        );
        // 6. Standard enabled global plugin -> INCLUDED.
        mkdir_700(&plugins.join("alpha"));
        write_600(&plugins.join("alpha/plugin.json"), br#"{"name":"alpha"}"#);

        // Workspace plugin + workspace skills.json pointing to an in-worktree directory.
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

        // Instruction files include global AGENTS.md + ancestor GEMINI.md/AGENTS.md along repo..=sub.
        assert!(
            plan.instruction_files
                .contains(&(InventorySourceScope::User, gemini.join("AGENTS.md"),))
        );
        for ancestor in [&repo, &repo.join("crates"), &sub] {
            assert!(
                plan.instruction_files
                    .contains(&(InventorySourceScope::Repository, ancestor.join("GEMINI.md"),))
            );
            assert!(
                plan.instruction_files
                    .contains(&(InventorySourceScope::Repository, ancestor.join("AGENTS.md"),))
            );
        }

        // Global + enabled plugins + workspace roots present.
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

        // Disabled and EverTrace self plugins must NEVER appear in roots.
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

        // Verify pre-plan TOCTOU identities captured for present & absent files/dirs.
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

        // Manifest-less subdir in plugins/ is pinned in inspected_dirs, and boundary fallback
        // records absent sibling dirs for invalidation.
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
        // Fallback hit (`repo/shared-skills`) pins absent shadowing `sub/shared-skills`.
        assert!(
            plan2
                .inspected_dirs
                .iter()
                .any(|(p, id)| p == &sub.join("shared-skills") && id.is_none())
        );
        // Both absent pins absent fallback `repo/absent-skills`.
        assert!(
            plan2
                .inspected_dirs
                .iter()
                .any(|(p, id)| p == &repo.join("absent-skills") && id.is_none())
        );
    }

    #[test]
    fn fails_closed_on_malformed_config_unsafe_permissions_symlinks_and_external_manifests() {
        // 1. Malformed global config.json -> selections_observed = false.
        {
            let dir = tempfile::tempdir().unwrap();
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let cfg = dir.path().join(".gemini/config");
            let repo = dir.path().join("repo");
            mkdir_700(&dir.path().join(".gemini"));
            mkdir_700(&cfg);
            mkdir_700(&repo);
            write_600(&cfg.join("config.json"), b"{not-json");
            let plan = agy_finite_asset_plan(&cfg, &repo, &repo).unwrap();
            assert!(!plan.selections_observed);
        }

        // 2. World-writable plugin.json -> selections_observed = false.
        {
            let dir = tempfile::tempdir().unwrap();
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let cfg = dir.path().join(".gemini/config");
            let repo = dir.path().join("repo");
            let pdir = cfg.join("plugins/unsafe-plug");
            mkdir_700(&dir.path().join(".gemini"));
            mkdir_700(&cfg);
            mkdir_700(&cfg.join("plugins"));
            mkdir_700(&pdir);
            mkdir_700(&repo);
            let manifest = pdir.join("plugin.json");
            write_600(&manifest, br#"{"name":"unsafe-plug"}"#);
            fs::set_permissions(&manifest, fs::Permissions::from_mode(0o666)).unwrap();
            let plan = agy_finite_asset_plan(&cfg, &repo, &repo).unwrap();
            assert!(!plan.selections_observed);
        }

        // 3. Symlinked `.agents` directory -> selections_observed = false.
        {
            let dir = tempfile::tempdir().unwrap();
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let cfg = dir.path().join(".gemini/config");
            let repo = dir.path().join("repo");
            let outside = dir.path().join("outside");
            mkdir_700(&dir.path().join(".gemini"));
            mkdir_700(&cfg);
            mkdir_700(&repo);
            mkdir_700(&outside);
            symlink(&outside, repo.join(".agents")).unwrap();
            let plan = agy_finite_asset_plan(&cfg, &repo, &repo).unwrap();
            assert!(!plan.selections_observed);
        }

        // 4. External/traversal/inherited `skills.json` -> selections_observed = false.
        for bad_manifest in [
            br#"{"entries":[{"path":"../escape"}]}"#.as_slice(),
            br#"{"entries":[{"path":"/etc/skills"}]}"#.as_slice(),
            br#"{"entries":[{"path":"~/shared"}]}"#.as_slice(),
            br#"{"inherits":[{"path":"/tmp/other.json"}]}"#.as_slice(),
            br#"{"entries":[{"path":"local","exclude":["exp-.*"]}]}"#.as_slice(),
        ] {
            let dir = tempfile::tempdir().unwrap();
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let cfg = dir.path().join(".gemini/config");
            let repo = dir.path().join("repo");
            mkdir_700(&dir.path().join(".gemini"));
            mkdir_700(&cfg);
            mkdir_700(&repo);
            mkdir_700(&repo.join(".agents"));
            write_600(&repo.join(".agents/skills.json"), bad_manifest);
            let plan = agy_finite_asset_plan(&cfg, &repo, &repo).unwrap();
            assert!(
                !plan.selections_observed,
                "expected fail-closed for {}",
                String::from_utf8_lossy(bad_manifest)
            );
        }

        // 5. plugins.json pointing at a single alternate-layout plugin fails closed.
        {
            let dir = tempfile::tempdir().unwrap();
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let cfg = dir.path().join(".gemini/config");
            let repo = dir.path().join("repo");
            let alt_plug = repo.join("alt-plugin");
            mkdir_700(&dir.path().join(".gemini"));
            mkdir_700(&cfg);
            mkdir_700(&repo);
            mkdir_700(&repo.join(".agents"));
            mkdir_700(&alt_plug);
            mkdir_700(&alt_plug.join(".antigravity-plugin"));
            write_600(
                &repo.join(".agents/plugins.json"),
                br#"{"entries":[{"path":"alt-plugin"}]}"#,
            );
            let plan = agy_finite_asset_plan(&cfg, &repo, &repo).unwrap();
            assert!(!plan.selections_observed);
        }

        // 6. Out-of-worktree cwd rejected with InventoryParseError.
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
    fn manifest_direct_skill_md_nested_disabled_plugin_precedence_pin_and_yaml_frontmatter() {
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

        // C1: Direct SKILL.md entry in skills.json.
        mkdir_700(&sub.join("direct-skill"));
        let direct_skill_md = sub.join("direct-skill/SKILL.md");
        write_600(
            &direct_skill_md,
            b"---\nname: direct\ndescription: |\n  Multi-line block\n  description.\n---\nBody\n",
        );

        // C2: Manifest-selected skill tree containing a disabled nested plugin.
        mkdir_700(&sub.join("shared/bundle/skills/off-skill"));
        write_600(
            &sub.join("shared/bundle/plugin.json"),
            br#"{"name":"bundle","disabled":true}"#,
        );
        write_600(
            &sub.join("shared/bundle/skills/off-skill/SKILL.md"),
            b"---\ndescription: disabled\n---\n",
        );

        // C3: sub/shared-skills wins precedence over repo/shared-skills and pins its identity.
        mkdir_700(&sub.join("shared-skills"));
        mkdir_700(&repo.join("shared-skills"));

        write_600(
            &sub.join(".agents/skills.json"),
            br#"{"entries":[{"path":"direct-skill/SKILL.md"},{"path":"shared"},{"path":"shared-skills"}]}"#,
        );

        let plan = agy_finite_asset_plan(&cfg, &repo, &sub).unwrap();
        assert!(plan.selections_observed);
        assert!(
            plan.skill_files
                .contains(&(InventorySourceScope::Repository, direct_skill_md.clone()))
        );
        assert!(
            plan.excluded_plugin_dirs
                .contains(&sub.join("shared/bundle"))
        );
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
        assert!(plan.roots.iter().any(|r| {
            r.root == sub.join("shared") && r.resource_kind == AgyResourceKind::ManifestSkills
        }));

        // C5: AGY YAML frontmatter supports block scalars and nested metadata, fails closed on malformed.
        let (name, desc) = authored_agy_skill_fields(
            b"---\nname: block-skill\ndescription: |-\n  Line one\n  Line two\nmetadata:\n  tags:\n  - a\n  - b\n---\nBody\n",
            "fallback",
        )
        .unwrap();
        assert_eq!(name, "block-skill");
        assert_eq!(desc, "Line one Line two");
        assert_eq!(
            authored_agy_skill_fields(b"---\ndescription: |-\n\ttabbed\n---\n", "fb"),
            Err(InventoryAssetError::Unsupported)
        );
        assert_eq!(
            authored_agy_skill_fields(b"---\ndescription: unclosed\n", "fb"),
            Err(InventoryAssetError::Unsupported)
        );
        // Indented --- inside block scalar does not close frontmatter.
        let (_, indented_delim) = authored_agy_skill_fields(
            b"---\ndescription: |\n  First line\n  ---\n  Last line\n---\n",
            "fb",
        )
        .unwrap();
        assert_eq!(indented_delim, "First line --- Last line");
        // Inline comments after quoted strings are accepted; `#` inside quotes is preserved.
        let (_, quoted_comment) = authored_agy_skill_fields(
            b"---\ndescription: \"Review #1 changes\" # rationale\n---\n",
            "fb",
        )
        .unwrap();
        assert_eq!(quoted_comment, "Review #1 changes");
        let (_, single_quoted_comment) =
            authored_agy_skill_fields(b"---\ndescription: 'It''s #2' # comment\n---\n", "fb")
                .unwrap();
        assert_eq!(single_quoted_comment, "It's #2");
        // Unquoted booleans/numbers are rejected; quoted "true" stays valid.
        for non_str in [
            b"---\ndescription: true\n---\n".as_slice(),
            b"---\ndescription: 42\n---\n",
            b"---\ndescription: 3.14\n---\n",
            b"---\nname: false\ndescription: ok\n---\n",
        ] {
            assert_eq!(
                authored_agy_skill_fields(non_str, "fb"),
                Err(InventoryAssetError::Unsupported)
            );
        }
        assert_eq!(
            authored_agy_skill_fields(b"---\ndescription: \"true\"\n---\n", "fb")
                .unwrap()
                .1,
            "true"
        );
        // Malformed auxiliary YAML fails closed with Unsupported.
        for bad_aux in [
            b"---\ndescription: valid skill\nmetadata: [unterminated\n---\n".as_slice(),
            b"---\ndescription: valid skill\nmetadata: \"unclosed\n---\n",
            b"---\ndescription: valid skill\nmetadata:\n  broken line\n---\n",
        ] {
            assert_eq!(
                authored_agy_skill_fields(bad_aux, "fb"),
                Err(InventoryAssetError::Unsupported)
            );
        }
    }

    #[test]
    fn manifest_planner_handles_skill_md_dir_pins_subdirs_skips_node_modules_and_checks_outer_plugins()
     {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join(".gemini/config");
        let repo = dir.path().join("repo");
        let sub = repo.join("sub");
        mkdir_700(&cfg);
        mkdir_700(&sub.join(".agents"));

        // T8: A directory literally named `SKILL.md` is planned as a directory root, not a file.
        mkdir_700(&sub.join("dir-skill/SKILL.md/review"));
        write_600(
            &sub.join("dir-skill/SKILL.md/review/SKILL.md"),
            b"---\ndescription: nested inside SKILL.md dir\n---\n",
        );
        // T9 & T11 & T17: `shared/group` (no plugin.json) is pinned in inspected_dirs;
        // `shared/node_modules/link` symlink is skipped; `shared/enabled_p` records Plugin scope.
        mkdir_700(&sub.join("shared/group"));
        mkdir_700(&sub.join("shared/node_modules"));
        symlink(&cfg, sub.join("shared/node_modules/pkg-link")).unwrap();
        mkdir_700(&sub.join("shared/enabled_p/skills/s1"));
        write_600(&sub.join("shared/enabled_p/plugin.json"), b"{}\n");
        write_600(
            &sub.join("shared/enabled_p/skills/s1/SKILL.md"),
            b"---\ndescription: enabled plugin skill\n---\n",
        );
        // T12: Direct skill inside enabled `inner` enclosed by disabled `outer` is excluded.
        mkdir_700(&sub.join("outer/inner/skills/review"));
        write_600(&sub.join("outer/plugin.json"), b"{\"disabled\":true}\n");
        write_600(&sub.join("outer/inner/plugin.json"), b"{}\n");
        let nested_direct = sub.join("outer/inner/skills/review/SKILL.md");
        write_600(&nested_direct, b"---\ndescription: blocked by outer\n---\n");

        write_600(
            &sub.join(".agents/skills.json"),
            br#"{"entries":[{"path":"dir-skill/SKILL.md"},{"path":"shared"},{"path":"outer/inner/skills/review/SKILL.md"}]}"#,
        );

        let plan = agy_finite_asset_plan(&cfg, &repo, &sub).unwrap();
        assert!(plan.selections_observed);
        assert!(plan.roots.iter().any(|r| {
            r.root == sub.join("dir-skill/SKILL.md")
                && r.resource_kind == AgyResourceKind::ManifestSkills
        }));
        assert!(
            plan.inspected_dirs
                .iter()
                .any(|(p, id)| p == &sub.join("shared/group") && id.is_some())
        );
        assert_eq!(
            plan.plugin_dir_scopes.get(&sub.join("shared/enabled_p")),
            Some(&InventorySourceScope::Plugin {
                plugin_id: "enabled_p".into()
            })
        );
        assert!(!plan.skill_files.iter().any(|(_, p)| p == &nested_direct));
        assert!(plan.excluded_plugin_dirs.contains(&sub.join("outer")));

        // T10: Item budget bounds planning when a selected directory holds many ordinary files.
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

    #[test]
    fn resolve_manifest_skill_scope_records_alternate_plugin_absence_proofs_on_ancestors() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let cfg = dir.path().join(".gemini/config");
        let repo = dir.path().join("repo");
        let sub = repo.join("sub");
        let team_skills = sub.join("team/skills");
        mkdir_700(&cfg);
        mkdir_700(&sub.join(".agents"));
        mkdir_700(&team_skills);
        write_600(
            &sub.join(".agents/skills.json"),
            br#"{"entries":[{"path":"team/skills"}]}"#,
        );

        let plan = agy_finite_asset_plan(&cfg, &repo, &sub).unwrap();
        assert!(plan.selections_observed);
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
    }

    #[test]
    fn authored_agy_skill_fields_handles_explicit_block_indents_and_flow_collection_grammar() {
        // Explicit block scalar indentation at both root (parent_indent=0) and nested metadata.
        let (_, root_explicit) = authored_agy_skill_fields(
            b"---\ndescription: |2\n      six spaces\n    four spaces\n---\n",
            "fb",
        )
        .unwrap();
        assert_eq!(root_explicit, "six spaces four spaces");

        let (_, nested_explicit) = authored_agy_skill_fields(
            b"---\ndescription: ok\nmetadata:\n  notes: |2\n      six spaces\n    four spaces\n---\n",
            "fb",
        )
        .unwrap();
        assert_eq!(nested_explicit, "ok");

        // Under-indented lines relative to explicit indicator fail closed.
        for under_indented in [
            b"---\ndescription: |2\n one space\n---\n".as_slice(),
            b"---\ndescription: ok\nmetadata:\n  notes: |2\n   three spaces\n---\n",
            b"---\ndescription: |0\n  zero indicator\n---\n",
        ] {
            assert_eq!(
                authored_agy_skill_fields(under_indented, "fb"),
                Err(InventoryAssetError::Unsupported),
                "expected Unsupported for {}",
                String::from_utf8_lossy(under_indented)
            );
        }

        // Valid flow collections: apostrophes/quotes mid-plain-scalar, URLs/colons, trailing commas,
        // flow mappings, compact pairs in sequences.
        for valid_flow in [
            b"---\ndescription: ok\nmetadata: [don't, can't]\n---\n".as_slice(),
            b"---\ndescription: ok\nmetadata: [don\"t, foo \"bar\"]\n---\n",
            b"---\ndescription: ok\nmetadata: [https://example.com, v1:2]\n---\n",
            b"---\ndescription: ok\nmetadata: [one,]\n---\n",
            b"---\ndescription: ok\nmetadata: {a: 1, b: 2}\n---\n",
            b"---\ndescription: ok\nmetadata: {a: 1,}\n---\n",
            b"---\ndescription: ok\nmetadata: [a: 1, b: 2]\n---\n",
            b"---\ndescription: ok\nmetadata: {\"a\":1,\"b\":2}\n---\n",
            b"---\ndescription: ok\nmetadata: ['a, b', \"c\\\"d\"]\n---\n",
            b"---\ndescription: ok\nmetadata: {a: [1, 2], b: {c: 3}}\n---\n",
            b"---\ndescription: ok\nmetadata: [1, # hi\n  2]\n---\n",
            b"---\ndescription: ok\nmetadata: [1\n  2]\n---\n",
            b"---\ndescription: ok\nmetadata: {? one\n  two\n  : three}\n---\n",
            b"---\ndescription: ok\nmetadata: {?\n  one\n  two\n  : three}\n---\n",
            b"---\ndescription: ok\nmetadata: {? [a,\n  b]\n  : c}\n---\n",
            b"---\ndescription: ok\nmetadata: {? one, a: 2}\n---\n",
            b"---\ndescription: ok\nmetadata: {?}\n---\n",
            b"---\ndescription: ok\nmetadata: {?, a: 1}\n---\n",
            b"---\ndescription: ok\nmetadata: {? : three}\n---\n",
            b"---\ndescription: ok\nmetadata: {a: ?foo}\n---\n",
            b"---\ndescription: ok\nmetadata: {a: why? yes}\n---\n",
        ] {
            assert!(
                authored_agy_skill_fields(valid_flow, "fb").is_ok(),
                "expected Ok for {}",
                String::from_utf8_lossy(valid_flow)
            );
        }

        // Invalid flow collections: empty elements, missing commas, invalid colons, unclosed quotes.
        for invalid_flow in [
            b"---\ndescription: ok\nmetadata: [one, , two]\n---\n".as_slice(),
            b"---\ndescription: ok\nmetadata: [, one]\n---\n",
            b"---\ndescription: ok\nmetadata: [\"a\" b]\n---\n",
            b"---\ndescription: ok\nmetadata: [\"a\" \"b\"]\n---\n",
            b"---\ndescription: ok\nmetadata: [[1] [2]]\n---\n",
            b"---\ndescription: ok\nmetadata: {a: 1, , b: 2}\n---\n",
            b"---\ndescription: ok\nmetadata: {, a: 1}\n---\n",
            b"---\ndescription: ok\nmetadata: [: 1]\n---\n",
            b"---\ndescription: ok\nmetadata: {: 1}\n---\n",
            b"---\ndescription: ok\nmetadata: {a: 1 b: 2}\n---\n",
            b"---\ndescription: ok\nmetadata: {a: \"b\" c}\n---\n",
            b"---\ndescription: ok\nmetadata: [don't, 'unclosed]\n---\n",
            b"---\ndescription: ok\nmetadata: [a, b]\n  unexpected: x\n---\n",
            b"---\ndescription: ok\nmetadata: [1 # hi\n  2]\n---\n",
            b"---\ndescription: ok\nmetadata: [1\n  2: 3]\n---\n",
            b"---\ndescription: ok\nmetadata: {? one\n  two\n  : three, a\n  b: c}\n---\n",
            b"---\ndescription: ok\nmetadata: {? one : two : three}\n---\n",
            b"---\ndescription: ok\nmetadata: {a: ? b}\n---\n",
            b"---\ndescription: ok\nmetadata: {a: ?}\n---\n",
            b"---\ndescription: ok\nmetadata: {? ? a: b}\n---\n",
            b"---\ndescription: ok\nmetadata: {one\n  two: three}\n---\n",
        ] {
            assert_eq!(
                authored_agy_skill_fields(invalid_flow, "fb"),
                Err(InventoryAssetError::Unsupported),
                "expected Unsupported for {}",
                String::from_utf8_lossy(invalid_flow)
            );
        }
    }
}
