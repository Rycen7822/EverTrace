//! Read-only Pi `settings.json` selector parser and finite asset discovery descriptors.
//!
//! Reuses `evertrace_domain::inventory` and `evertrace_codex::inventory::InventoryParseError`
//! without introducing parallel tables or bypassing `trust.json` / repository admission gates.

use std::path::{Path, PathBuf};

use evertrace_codex::{binding::normalize_lexical_absolute, inventory::InventoryParseError};
use evertrace_domain::inventory::{InventoryAssetKind, InventorySourceScope};
use serde_json::Value;

use crate::trust::PiProjectTrustEvidence;

pub const PI_CONTEXT_FILENAMES: &[&str] = &[
    "AGENTS.override.md",
    "AGENTS.md",
    "AGENTS.MD",
    "CLAUDE.md",
    "CLAUDE.MD",
];

pub const PI_SYSTEM_PROMPT_FILENAMES: &[&str] = &["SYSTEM.md", "APPEND_SYSTEM.md"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PiResourceKind {
    Skills,
    Prompts,
    Extensions,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PiResourceFlags {
    pub no_skills: bool,
    pub no_prompts: bool,
    pub no_extensions: bool,
    pub no_context_files: bool,
    pub selections_observed: bool,
}

impl PiResourceFlags {
    /// Parses Pi process `cmdline` flags for static resource-selection observability.
    ///
    /// Dynamic resource overrides (such as `-e`/`--extension`, `--skill`, `--prompt-template`,
    /// `--system-prompt`, `--append-system-prompt`, `--session-dir`) mark
    /// `selections_observed = false` fail-closed.
    pub fn from_host_args(args: &[String]) -> Self {
        let mut flags = Self {
            selections_observed: true,
            ..Self::default()
        };
        let mut iter = args.iter().skip(1);
        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "--" => break,
                "--no-skills" | "-ns" => flags.no_skills = true,
                "--no-prompt-templates" | "-np" => flags.no_prompts = true,
                "--no-extensions" | "-ne" => flags.no_extensions = true,
                "--no-context-files" | "-nc" => flags.no_context_files = true,
                "-e"
                | "--extension"
                | "--skill"
                | "--prompt-template"
                | "--system-prompt"
                | "--append-system-prompt"
                | "--session-dir"
                | "--agent-dir" => {
                    flags.selections_observed = false;
                    let _ = iter.next();
                }
                value
                    if value.starts_with("--extension=")
                        || value.starts_with("--skill=")
                        || value.starts_with("--prompt-template=")
                        || value.starts_with("--system-prompt=")
                        || value.starts_with("--append-system-prompt=")
                        || value.starts_with("--session-dir=")
                        || value.starts_with("--agent-dir=") =>
                {
                    flags.selections_observed = false;
                }
                _ => {}
            }
        }
        flags
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PiResourceSelectorSet {
    /// Additional plain local paths configured in `settings.json` (resolved against layer base).
    pub extra_paths: Vec<PathBuf>,
    /// `!pattern` glob exclusions.
    pub excludes: Vec<String>,
    /// `+path` exact force-includes (override `!pattern`).
    pub force_includes: Vec<String>,
    /// `-path` exact force-excludes (override `+path`).
    pub force_excludes: Vec<String>,
}

impl PiResourceSelectorSet {
    pub fn is_empty(&self) -> bool {
        self.extra_paths.is_empty()
            && self.excludes.is_empty()
            && self.force_includes.is_empty()
            && self.force_excludes.is_empty()
    }

    /// Evaluates Pi's `isEnabledByOverrides` precedence: `!pattern` -> `+path` -> `-path`.
    pub fn path_enabled(&self, file_path: &Path, base_dir: &Path) -> bool {
        let mut enabled = true;
        if !self.excludes.is_empty() && matches_any_pattern(file_path, &self.excludes, base_dir) {
            enabled = false;
        }
        if !self.force_includes.is_empty()
            && matches_any_exact(file_path, &self.force_includes, base_dir)
        {
            enabled = true;
        }
        if !self.force_excludes.is_empty()
            && matches_any_exact(file_path, &self.force_excludes, base_dir)
        {
            enabled = false;
        }
        enabled
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PiSettingsLayer {
    pub skills: PiResourceSelectorSet,
    pub prompts: PiResourceSelectorSet,
    pub extensions: PiResourceSelectorSet,
    pub has_packages: bool,
    pub observed: bool,
}

impl PiSettingsLayer {
    /// Parses one already-authorized `settings.json` layer (global `<agent_dir>/settings.json`
    /// with `base_dir = agent_dir`, or trusted project `<cwd>/.pi/settings.json` with
    /// `base_dir = cwd/.pi`). Unrelated settings are ignored and never copied.
    pub fn parse(bytes: &[u8], base_dir: &Path, home: &Path) -> Result<Self, InventoryParseError> {
        let base_str = base_dir.to_str().ok_or(InventoryParseError)?;
        let home_str = home.to_str().ok_or(InventoryParseError)?;
        if normalize_lexical_absolute(base_str).is_none()
            || normalize_lexical_absolute(home_str).is_none()
        {
            return Err(InventoryParseError);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| InventoryParseError)?;
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let parsed: Value = serde_json::from_str(text).map_err(|_| InventoryParseError)?;
        let object = parsed.as_object().ok_or(InventoryParseError)?;

        let mut layer = Self {
            observed: true,
            ..Self::default()
        };

        if let Some(skills_val) = object.get("skills") {
            let entries = extract_skills_entries(skills_val)?;
            layer.skills = parse_selector_entries(&entries, base_dir, home, &mut layer.observed)?;
        }
        if let Some(prompts_val) = object.get("prompts") {
            let entries = extract_string_array(prompts_val)?;
            layer.prompts = parse_selector_entries(&entries, base_dir, home, &mut layer.observed)?;
        }
        if let Some(ext_val) = object.get("extensions") {
            let entries = extract_string_array(ext_val)?;
            layer.extensions =
                parse_selector_entries(&entries, base_dir, home, &mut layer.observed)?;
        }
        if let Some(packages_val) = object.get("packages") {
            let packages = packages_val.as_array().ok_or(InventoryParseError)?;
            if !packages.is_empty() {
                layer.has_packages = true;
                // External/git/npm packages are outside finite static local inspection.
                layer.observed = false;
            }
        }
        Ok(layer)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PiScopedSelectors {
    pub skills: PiResourceSelectorSet,
    pub prompts: PiResourceSelectorSet,
    pub extensions: PiResourceSelectorSet,
}

impl PiScopedSelectors {
    fn from_layer(layer: PiSettingsLayer) -> Self {
        Self {
            skills: layer.skills,
            prompts: layer.prompts,
            extensions: layer.extensions,
        }
    }

    pub fn selector_for(&self, kind: PiResourceKind) -> &PiResourceSelectorSet {
        match kind {
            PiResourceKind::Skills => &self.skills,
            PiResourceKind::Prompts => &self.prompts,
            PiResourceKind::Extensions => &self.extensions,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PiSourceSelection {
    pub flags: PiResourceFlags,
    pub user: PiScopedSelectors,
    pub project: PiScopedSelectors,
    pub project_trusted: bool,
    pub observed: bool,
}

impl PiSourceSelection {
    pub fn from_layers(
        global: Option<PiSettingsLayer>,
        project: Option<PiSettingsLayer>,
        trust: &PiProjectTrustEvidence,
        flags: PiResourceFlags,
    ) -> Self {
        let project_trusted = trust.decision.is_trusted();
        let mut selection = Self {
            flags,
            user: PiScopedSelectors::default(),
            project: PiScopedSelectors::default(),
            project_trusted,
            observed: flags.selections_observed,
        };
        if let Some(layer) = global {
            selection.observed &= layer.observed;
            selection.user = PiScopedSelectors::from_layer(layer);
        }
        // Project settings are strictly gated on Pi trust.json explicit trust and stay scoped to project assets.
        if project_trusted && let Some(layer) = project {
            selection.observed &= layer.observed;
            selection.project = PiScopedSelectors::from_layer(layer);
        }
        selection
    }

    pub fn selector_for(
        &self,
        scope: &InventorySourceScope,
        kind: PiResourceKind,
    ) -> &PiResourceSelectorSet {
        match scope {
            InventorySourceScope::Repository => self.project.selector_for(kind),
            _ => self.user.selector_for(kind),
        }
    }

    pub fn kind_enabled(&self, kind: PiResourceKind) -> bool {
        match kind {
            PiResourceKind::Skills => !self.flags.no_skills,
            PiResourceKind::Prompts => !self.flags.no_prompts,
            PiResourceKind::Extensions => !self.flags.no_extensions,
        }
    }

    pub fn asset_enabled(
        &self,
        scope: &InventorySourceScope,
        kind: PiResourceKind,
        file_path: &Path,
        base_dir: &Path,
        agent_dir: &Path,
    ) -> bool {
        if !self.kind_enabled(kind) {
            return false;
        }
        if kind == PiResourceKind::Extensions
            && is_managed_evertrace_extension(file_path, agent_dir)
        {
            return false;
        }
        self.selector_for(scope, kind)
            .path_enabled(file_path, base_dir)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PiAssetRootDescriptor {
    pub scope: InventorySourceScope,
    pub asset_kind: InventoryAssetKind,
    pub resource_kind: Option<PiResourceKind>,
    pub root: PathBuf,
    /// Base directory against which relative selector patterns for this root are resolved.
    pub selector_base_dir: PathBuf,
    /// When `false`, the root is gated out (e.g. untrusted project `.pi/` or `--no-*` flag)
    /// and must be recorded as `observed: false` without scanning its contents.
    pub scan_allowed: bool,
    pub trust_gated_excluded: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PiFiniteAssetPlan {
    pub instruction_files: Vec<(InventorySourceScope, PathBuf)>,
    pub roots: Vec<PiAssetRootDescriptor>,
    pub project_trusted: bool,
    pub selections_observed: bool,
}

/// Returns true if `path` is EverTrace's own managed Pi extension (`<agent_dir>/extensions/evertrace[/index.ts]`).
pub fn is_managed_evertrace_extension(path: &Path, agent_dir: &Path) -> bool {
    path.starts_with(agent_dir.join("extensions").join("evertrace"))
}

/// Builds the deterministic finite Pi asset discovery plan for one `(home, agent_dir, worktree_root, cwd)`
/// context. Untrusted project `.pi/` roots are explicitly emitted with `scan_allowed = false` and
/// `trust_gated_excluded = true` so callers record `observed: false` and never scan them.
pub fn pi_finite_asset_plan(
    home: &Path,
    agent_dir: &Path,
    worktree_root: &Path,
    cwd: &Path,
    selection: &PiSourceSelection,
) -> Result<PiFiniteAssetPlan, InventoryParseError> {
    let home = normalize_lexical_absolute(home.to_str().ok_or(InventoryParseError)?)
        .ok_or(InventoryParseError)?;
    let agent_dir = normalize_lexical_absolute(agent_dir.to_str().ok_or(InventoryParseError)?)
        .ok_or(InventoryParseError)?;
    let worktree_root =
        normalize_lexical_absolute(worktree_root.to_str().ok_or(InventoryParseError)?)
            .ok_or(InventoryParseError)?;
    let cwd = normalize_lexical_absolute(cwd.to_str().ok_or(InventoryParseError)?)
        .ok_or(InventoryParseError)?;
    let (home, agent_dir, worktree_root, cwd) = (
        home.as_path(),
        agent_dir.as_path(),
        worktree_root.as_path(),
        cwd.as_path(),
    );
    if !cwd.starts_with(worktree_root) {
        return Err(InventoryParseError);
    }
    let trusted = selection.project_trusted;
    let mut instruction_files = Vec::new();

    let mut ancestor_dirs = Vec::new();
    let mut cursor = Some(cwd);
    while let Some(dir) = cursor {
        ancestor_dirs.push(dir.to_path_buf());
        if dir == worktree_root {
            break;
        }
        cursor = dir.parent();
    }
    ancestor_dirs.reverse();

    if !selection.flags.no_context_files {
        for filename in PI_CONTEXT_FILENAMES {
            instruction_files.push((InventorySourceScope::User, agent_dir.join(filename)));
        }
        // Ancestor walk from worktree_root down to cwd (matching Pi's context file order).
        for dir in &ancestor_dirs {
            for filename in PI_CONTEXT_FILENAMES {
                let candidate = dir.join(filename);
                if !instruction_files
                    .iter()
                    .any(|(_, existing)| existing == &candidate)
                {
                    instruction_files.push((InventorySourceScope::Repository, candidate));
                }
            }
        }
    }

    for filename in PI_SYSTEM_PROMPT_FILENAMES {
        instruction_files.push((InventorySourceScope::User, agent_dir.join(filename)));
        if trusted {
            instruction_files.push((
                InventorySourceScope::Repository,
                cwd.join(".pi").join(filename),
            ));
        }
    }

    let mut roots = Vec::new();
    let mut push_root = |descriptor: PiAssetRootDescriptor| {
        if !roots.iter().any(|existing: &PiAssetRootDescriptor| {
            existing.scope == descriptor.scope
                && existing.asset_kind == descriptor.asset_kind
                && existing.root == descriptor.root
        }) {
            roots.push(descriptor);
        }
    };

    let user_agents_dir = home.join(".agents");
    let user_agents_skills = user_agents_dir.join("skills");
    // User-scope finite roots
    push_root(PiAssetRootDescriptor {
        scope: InventorySourceScope::User,
        asset_kind: InventoryAssetKind::Skill,
        resource_kind: Some(PiResourceKind::Skills),
        root: agent_dir.join("skills"),
        selector_base_dir: agent_dir.to_path_buf(),
        scan_allowed: selection.kind_enabled(PiResourceKind::Skills),
        trust_gated_excluded: false,
    });
    push_root(PiAssetRootDescriptor {
        scope: InventorySourceScope::User,
        asset_kind: InventoryAssetKind::Skill,
        resource_kind: Some(PiResourceKind::Skills),
        root: user_agents_skills.clone(),
        selector_base_dir: user_agents_dir,
        scan_allowed: selection.kind_enabled(PiResourceKind::Skills),
        trust_gated_excluded: false,
    });
    push_root(PiAssetRootDescriptor {
        scope: InventorySourceScope::User,
        asset_kind: InventoryAssetKind::Documentation,
        resource_kind: Some(PiResourceKind::Prompts),
        root: agent_dir.join("prompts"),
        selector_base_dir: agent_dir.to_path_buf(),
        scan_allowed: selection.kind_enabled(PiResourceKind::Prompts),
        trust_gated_excluded: false,
    });
    push_root(PiAssetRootDescriptor {
        scope: InventorySourceScope::User,
        asset_kind: InventoryAssetKind::Documentation,
        resource_kind: Some(PiResourceKind::Extensions),
        root: agent_dir.join("extensions"),
        selector_base_dir: agent_dir.to_path_buf(),
        scan_allowed: selection.kind_enabled(PiResourceKind::Extensions),
        trust_gated_excluded: false,
    });

    // Project-scope `.pi/` roots live only at `cwd/.pi` in Pi 1.8 (strictly trust-gated via trust.json).
    let pi_dir = cwd.join(".pi");
    for (subdir, asset_kind, resource_kind) in [
        ("skills", InventoryAssetKind::Skill, PiResourceKind::Skills),
        (
            "prompts",
            InventoryAssetKind::Documentation,
            PiResourceKind::Prompts,
        ),
        (
            "extensions",
            InventoryAssetKind::Documentation,
            PiResourceKind::Extensions,
        ),
    ] {
        push_root(PiAssetRootDescriptor {
            scope: InventorySourceScope::Repository,
            asset_kind,
            resource_kind: Some(resource_kind),
            root: pi_dir.join(subdir),
            selector_base_dir: pi_dir.clone(),
            scan_allowed: trusted && selection.kind_enabled(resource_kind),
            trust_gated_excluded: !trusted,
        });
    }

    // Project-scope ancestor `.agents/skills` roots from worktree_root..=cwd (trust-gated)
    for dir in &ancestor_dirs {
        let agents_dir = dir.join(".agents");
        let skills_root = agents_dir.join("skills");
        if skills_root == user_agents_skills {
            continue;
        }
        push_root(PiAssetRootDescriptor {
            scope: InventorySourceScope::Repository,
            asset_kind: InventoryAssetKind::Skill,
            resource_kind: Some(PiResourceKind::Skills),
            root: skills_root,
            selector_base_dir: agents_dir,
            scan_allowed: trusted && selection.kind_enabled(PiResourceKind::Skills),
            trust_gated_excluded: !trusted,
        });
    }

    // Extra local paths declared in global (User) and trusted project (Repository) settings.json
    let project_extra_base = cwd.join(".pi");
    for (scope, scoped, base_dir) in [
        (InventorySourceScope::User, &selection.user, agent_dir),
        (
            InventorySourceScope::Repository,
            &selection.project,
            project_extra_base.as_path(),
        ),
    ] {
        for (resource_kind, asset_kind) in [
            (PiResourceKind::Skills, InventoryAssetKind::Skill),
            (PiResourceKind::Prompts, InventoryAssetKind::Documentation),
            (
                PiResourceKind::Extensions,
                InventoryAssetKind::Documentation,
            ),
        ] {
            for extra in &scoped.selector_for(resource_kind).extra_paths {
                let trust_blocked = scope == InventorySourceScope::Repository && !trusted;
                push_root(PiAssetRootDescriptor {
                    scope: scope.clone(),
                    asset_kind,
                    resource_kind: Some(resource_kind),
                    root: extra.clone(),
                    selector_base_dir: base_dir.to_path_buf(),
                    scan_allowed: !trust_blocked && selection.kind_enabled(resource_kind),
                    trust_gated_excluded: trust_blocked,
                });
            }
        }
    }

    Ok(PiFiniteAssetPlan {
        instruction_files,
        roots,
        project_trusted: trusted,
        selections_observed: selection.observed,
    })
}

fn extract_string_array(value: &Value) -> Result<Vec<String>, InventoryParseError> {
    let array = value.as_array().ok_or(InventoryParseError)?;
    if array.len() > 256 {
        return Err(InventoryParseError);
    }
    array
        .iter()
        .map(|item| {
            let text = item.as_str().ok_or(InventoryParseError)?;
            if text.is_empty() || text.len() > 1024 || text.chars().any(char::is_control) {
                return Err(InventoryParseError);
            }
            Ok(text.to_owned())
        })
        .collect()
}

fn extract_skills_entries(value: &Value) -> Result<Vec<String>, InventoryParseError> {
    if value.is_array() {
        return extract_string_array(value);
    }
    let object = value.as_object().ok_or(InventoryParseError)?;
    match object.get("customDirectories") {
        Some(dirs) => extract_string_array(dirs),
        None => Ok(Vec::new()),
    }
}

fn parse_selector_entries(
    entries: &[String],
    base_dir: &Path,
    home: &Path,
    observed: &mut bool,
) -> Result<PiResourceSelectorSet, InventoryParseError> {
    let mut set = PiResourceSelectorSet::default();
    for entry in entries {
        if let Some(pattern) = entry.strip_prefix('!') {
            if !pattern.is_empty() {
                let norm = pattern.strip_prefix("./").unwrap_or(pattern);
                if is_supported_glob_pattern(norm) {
                    set.excludes.push(pattern.to_owned());
                } else {
                    *observed = false;
                }
            }
        } else if let Some(path) = entry.strip_prefix('+') {
            if !path.is_empty() {
                set.force_includes.push(normalize_exact_pattern(path, home));
            }
        } else if let Some(path) = entry.strip_prefix('-') {
            if !path.is_empty() {
                set.force_excludes.push(normalize_exact_pattern(path, home));
            }
        } else if entry.starts_with("builtin:") {
            continue;
        } else if entry.contains('*')
            || entry.contains('?')
            || entry.contains('[')
            || entry.contains('{')
        {
            *observed = false;
        } else if let Some(resolved) = resolve_local_setting_path(entry, base_dir, home) {
            if !set.extra_paths.contains(&resolved) {
                set.extra_paths.push(resolved);
            }
        } else {
            *observed = false;
        }
    }
    Ok(set)
}

fn resolve_local_setting_path(raw: &str, base_dir: &Path, home: &Path) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("npm:")
        || trimmed.starts_with("git:")
        || trimmed.starts_with("github:")
        || trimmed.starts_with("http:")
        || trimmed.starts_with("https:")
        || trimmed.starts_with("ssh:")
    {
        return None;
    }
    let candidate = if trimmed == "~" {
        home.to_path_buf()
    } else if let Some(rest) = trimmed.strip_prefix("~/") {
        home.join(rest)
    } else if Path::new(trimmed).is_absolute() {
        PathBuf::from(trimmed)
    } else {
        base_dir.join(trimmed)
    };
    crate::normalize_absolute_path(&candidate)
}

fn normalize_exact_pattern(pattern: &str, home: &Path) -> String {
    let stripped = pattern.strip_prefix("./").unwrap_or(pattern);
    if stripped == "~" {
        return home.to_string_lossy().into_owned();
    }
    if let Some(rest) = stripped.strip_prefix("~/") {
        return home.join(rest).to_string_lossy().into_owned();
    }
    stripped.to_owned()
}

fn matches_any_exact(file_path: &Path, patterns: &[String], base_dir: &Path) -> bool {
    let rel = file_path.strip_prefix(base_dir).ok().and_then(Path::to_str);
    let full = file_path.to_str();
    let is_skill = file_path.file_name().and_then(|v| v.to_str()) == Some("SKILL.md");
    let parent_dir = is_skill.then(|| file_path.parent()).flatten();
    let parent_rel = parent_dir
        .and_then(|dir| dir.strip_prefix(base_dir).ok())
        .and_then(Path::to_str);
    let parent_full = parent_dir.and_then(Path::to_str);

    patterns.iter().any(|pattern| {
        let norm = pattern.strip_prefix("./").unwrap_or(pattern);
        rel == Some(norm)
            || full == Some(norm)
            || (is_skill && (parent_rel == Some(norm) || parent_full == Some(norm)))
    })
}

fn matches_any_pattern(file_path: &Path, patterns: &[String], base_dir: &Path) -> bool {
    let rel = file_path.strip_prefix(base_dir).ok().and_then(Path::to_str);
    let name = file_path.file_name().and_then(|v| v.to_str());
    let full = file_path.to_str();
    let is_skill = name == Some("SKILL.md");
    let parent_dir = is_skill.then(|| file_path.parent()).flatten();
    let parent_rel = parent_dir
        .and_then(|dir| dir.strip_prefix(base_dir).ok())
        .and_then(Path::to_str);
    let parent_name = parent_dir
        .and_then(Path::file_name)
        .and_then(|v| v.to_str());
    let parent_full = parent_dir.and_then(Path::to_str);

    patterns.iter().any(|pattern| {
        let norm = pattern.strip_prefix("./").unwrap_or(pattern);
        [rel, name, full]
            .into_iter()
            .flatten()
            .any(|candidate| glob_match(norm, candidate))
            || (is_skill
                && [parent_rel, parent_name, parent_full]
                    .into_iter()
                    .flatten()
                    .any(|candidate| glob_match(norm, candidate)))
    })
}

/// Validates that `pattern` uses only the minimatch subset faithfully emulated by `glob_match`.
/// Unsupported minimatch syntax (brace expansion, extglobs, escapes, POSIX classes, embedded `**`,
/// or malformed brackets) causes the settings layer to be marked unobserved (fail-closed).
fn is_supported_glob_pattern(pattern: &str) -> bool {
    if pattern.contains('{') || pattern.contains('}') || pattern.contains('\\') {
        return false;
    }
    let bytes = pattern.as_bytes();
    for pair in bytes.windows(2) {
        if pair[1] == b'(' && matches!(pair[0], b'@' | b'!' | b'+' | b'*' | b'?') {
            return false;
        }
    }
    for seg in pattern.split('/') {
        if seg.contains("**") && seg != "**" {
            return false;
        }
        let s = seg.as_bytes();
        let mut i = 0;
        while i < s.len() {
            if s[i] == b'[' {
                let mut j = i + 1;
                if j < s.len() && matches!(s[j], b'!' | b'^') {
                    j += 1;
                }
                let start = j;
                while j < s.len() && s[j] != b']' {
                    if s[j] == b'[' {
                        return false;
                    }
                    j += 1;
                }
                if j >= s.len() || j == start {
                    return false;
                }
                i = j + 1;
            } else if s[i] == b']' {
                return false;
            } else {
                i += 1;
            }
        }
    }
    true
}

/// Segment-aware glob matcher faithful to Pi's default `minimatch` (`dot: false`):
/// `*` and `?` and `[...]` never cross `/`, and `**` matches 0+ non-dot path segments.
fn glob_match(pattern: &str, text: &str) -> bool {
    let p_segs: Vec<&str> = pattern.split('/').collect();
    let t_segs: Vec<&str> = text.split('/').collect();
    let mut dp = vec![false; t_segs.len() + 1];
    dp[0] = true;
    for &p_seg in &p_segs {
        let mut next = vec![false; t_segs.len() + 1];
        if p_seg == "**" {
            next[0] = dp[0];
            for (ti, &t_seg) in t_segs.iter().enumerate() {
                next[ti + 1] = dp[ti + 1] || (next[ti] && !t_seg.starts_with('.'));
            }
        } else {
            for (ti, &t_seg) in t_segs.iter().enumerate() {
                if dp[ti] && segment_glob_match(p_seg, t_seg) {
                    next[ti + 1] = true;
                }
            }
        }
        dp = next;
    }
    dp[t_segs.len()]
}

fn segment_glob_match(pattern: &str, text: &str) -> bool {
    if text.starts_with('.') && !pattern.starts_with('.') {
        return false;
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut dp = vec![false; t.len() + 1];
    dp[0] = true;
    let mut pi = 0;
    while pi < p.len() {
        let mut next = vec![false; t.len() + 1];
        match p[pi] {
            '*' => {
                next[0] = dp[0];
                for ti in 0..t.len() {
                    next[ti + 1] = dp[ti + 1] || next[ti];
                }
                pi += 1;
            }
            '?' => {
                next[1..=t.len()].copy_from_slice(&dp[..t.len()]);
                pi += 1;
            }
            '[' => {
                let mut end = pi + 1;
                if end < p.len() && matches!(p[end], '!' | '^') {
                    end += 1;
                }
                while end < p.len() && p[end] != ']' {
                    end += 1;
                }
                if end >= p.len() {
                    return false;
                }
                let class = &p[pi + 1..end];
                for (ti, &ch) in t.iter().enumerate() {
                    if dp[ti] && char_class_matches(class, ch) {
                        next[ti + 1] = true;
                    }
                }
                pi = end + 1;
            }
            lit => {
                for (ti, &ch) in t.iter().enumerate() {
                    if dp[ti] && ch == lit {
                        next[ti + 1] = true;
                    }
                }
                pi += 1;
            }
        }
        dp = next;
    }
    dp[t.len()]
}

fn char_class_matches(class: &[char], ch: char) -> bool {
    let (negated, body) = match class.first() {
        Some('!' | '^') => (true, &class[1..]),
        _ => (false, class),
    };
    let mut matched = false;
    let mut i = 0;
    while i < body.len() {
        if i + 2 < body.len() && body[i + 1] == '-' {
            if ch >= body[i] && ch <= body[i + 2] {
                matched = true;
                break;
            }
            i += 3;
        } else {
            if ch == body[i] {
                matched = true;
                break;
            }
            i += 1;
        }
    }
    if negated { !matched } else { matched }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::PiTrustDecision;

    #[test]
    fn settings_parser_handles_overrides_precedence_and_unobserved_packages() {
        let home = Path::new("/home/u");
        let agent = Path::new("/home/u/.pi/agent");
        let layer = PiSettingsLayer::parse(
            br#"{
                "skills": ["!skills/wip/*", "+skills/wip/keep/SKILL.md", "-skills/off/SKILL.md", "./extra-skills"],
                "prompts": ["-prompts/draft.md"],
                "extensions": ["-builtin:mcp", "-extensions/noisy.ts"]
            }"#,
            agent,
            home,
        )
        .unwrap();
        assert!(layer.observed);
        assert_eq!(layer.skills.extra_paths, vec![agent.join("extra-skills")]);
        assert!(
            !layer
                .skills
                .path_enabled(&agent.join("skills/wip/drop/SKILL.md"), agent)
        );
        assert!(
            layer
                .skills
                .path_enabled(&agent.join("skills/wip/keep/SKILL.md"), agent)
        );
        assert!(
            !layer
                .skills
                .path_enabled(&agent.join("skills/off/SKILL.md"), agent)
        );
        assert!(
            !layer
                .prompts
                .path_enabled(&agent.join("prompts/draft.md"), agent)
        );
        assert!(
            layer
                .prompts
                .path_enabled(&agent.join("prompts/review.md"), agent)
        );

        let with_pkg =
            PiSettingsLayer::parse(br#"{"packages": ["npm:@acme/pi-pack"]}"#, agent, home).unwrap();
        assert!(with_pkg.has_packages);
        assert!(!with_pkg.observed);
    }

    #[test]
    fn finite_asset_plan_gates_project_dot_pi_on_trust_and_excludes_managed_evertrace() {
        let home = Path::new("/home/u");
        let agent = Path::new("/home/u/.pi/agent");
        let repo = Path::new("/work/repo");
        let cwd = Path::new("/work/repo/sub");

        let global = PiSettingsLayer::parse(br#"{}"#, agent, home).unwrap();
        let project =
            PiSettingsLayer::parse(br#"{"skills": ["custom-skills"]}"#, &cwd.join(".pi"), home)
                .unwrap();

        let untrusted = PiProjectTrustEvidence {
            decision: PiTrustDecision::Absent,
            matched_path: None,
        };
        let untrusted_sel = PiSourceSelection::from_layers(
            Some(global.clone()),
            Some(project.clone()),
            &untrusted,
            PiResourceFlags {
                selections_observed: true,
                ..PiResourceFlags::default()
            },
        );
        assert!(untrusted_sel.project.skills.extra_paths.is_empty());
        assert!(!untrusted_sel.asset_enabled(
            &InventorySourceScope::User,
            PiResourceKind::Extensions,
            &agent.join("extensions/evertrace/index.ts"),
            agent,
            agent,
        ));
        assert!(untrusted_sel.asset_enabled(
            &InventorySourceScope::User,
            PiResourceKind::Extensions,
            &agent.join("extensions/user-ext/index.ts"),
            agent,
            agent,
        ));
        assert!(untrusted_sel.asset_enabled(
            &InventorySourceScope::User,
            PiResourceKind::Extensions,
            &agent.join("extensions/evertrace-custom/index.ts"),
            agent,
            agent,
        ));
        assert!(
            pi_finite_asset_plan(home, agent, repo, Path::new("/outside"), &untrusted_sel).is_err()
        );

        let untrusted_plan = pi_finite_asset_plan(home, agent, repo, cwd, &untrusted_sel).unwrap();
        assert!(!untrusted_plan.project_trusted);
        assert!(
            untrusted_plan
                .roots
                .iter()
                .any(|r| r.root == repo.join(".agents/skills")
                    && !r.scan_allowed
                    && r.trust_gated_excluded)
        );
        assert!(
            untrusted_plan
                .roots
                .iter()
                .filter(|r| r.scope == InventorySourceScope::Repository)
                .all(|r| !r.scan_allowed && r.trust_gated_excluded)
        );
        assert!(
            !untrusted_plan
                .instruction_files
                .iter()
                .any(|(_, p)| p.ends_with(".pi/APPEND_SYSTEM.md"))
        );

        let trusted = PiProjectTrustEvidence {
            decision: PiTrustDecision::ExplicitTrue,
            matched_path: Some(repo.to_path_buf()),
        };
        let trusted_sel = PiSourceSelection::from_layers(
            Some(global),
            Some(project),
            &trusted,
            PiResourceFlags {
                selections_observed: true,
                ..PiResourceFlags::default()
            },
        );
        let trusted_plan = pi_finite_asset_plan(home, agent, repo, cwd, &trusted_sel).unwrap();
        assert!(trusted_plan.project_trusted);
        assert!(
            trusted_plan
                .roots
                .iter()
                .filter(|r| r.scope == InventorySourceScope::Repository)
                .all(|r| r.scan_allowed && !r.trust_gated_excluded)
        );
        assert!(
            trusted_plan
                .roots
                .iter()
                .any(|r| r.root == cwd.join(".pi/custom-skills"))
        );
        // Launching Pi from `cwd = /work/repo/sub` must NOT scan `/work/repo/.pi/*`,
        // while still walking ancestors for `.agents/skills`.
        assert!(
            !trusted_plan
                .roots
                .iter()
                .any(|r| r.root.starts_with(repo.join(".pi")))
        );
        assert!(
            !trusted_plan
                .instruction_files
                .iter()
                .any(|(_, p)| p.starts_with(repo.join(".pi")))
        );
        assert!(trusted_plan.roots.iter().any(|r| {
            r.root == repo.join(".agents/skills")
                && r.selector_base_dir == repo.join(".agents")
                && r.scan_allowed
        }));
        assert!(trusted_plan.roots.iter().any(|r| {
            r.root == cwd.join(".agents/skills")
                && r.selector_base_dir == cwd.join(".agents")
                && r.scan_allowed
        }));
        assert!(
            trusted_plan
                .instruction_files
                .iter()
                .any(|(_, p)| p == &cwd.join(".pi/APPEND_SYSTEM.md"))
        );
    }

    #[test]
    fn global_and_project_overrides_remain_scoped_separately() {
        let home = Path::new("/home/u");
        let agent = Path::new("/home/u/.pi/agent");
        let repo = Path::new("/work/repo");
        let global = PiSettingsLayer::parse(br#"{"skills": ["!**"]}"#, agent, home).unwrap();
        let project = PiSettingsLayer::parse(
            br#"{"skills": ["+skills/user-keep/SKILL.md"]}"#,
            &repo.join(".pi"),
            home,
        )
        .unwrap();
        let trusted = PiProjectTrustEvidence {
            decision: PiTrustDecision::ExplicitTrue,
            matched_path: Some(repo.to_path_buf()),
        };
        let sel = PiSourceSelection::from_layers(
            Some(global),
            Some(project),
            &trusted,
            PiResourceFlags {
                selections_observed: true,
                ..PiResourceFlags::default()
            },
        );
        // Global exclusion hides user skills, and project force-include does NOT revive them.
        assert!(!sel.asset_enabled(
            &InventorySourceScope::User,
            PiResourceKind::Skills,
            &agent.join("skills/user-keep/SKILL.md"),
            agent,
            agent,
        ));
        // Global exclusion does NOT hide trusted project skills (.pi/skills or .agents/skills).
        assert!(sel.asset_enabled(
            &InventorySourceScope::Repository,
            PiResourceKind::Skills,
            &repo.join(".pi/skills/proj/SKILL.md"),
            &repo.join(".pi"),
            agent,
        ));
        assert!(sel.asset_enabled(
            &InventorySourceScope::Repository,
            PiResourceKind::Skills,
            &repo.join(".agents/skills/shared/SKILL.md"),
            &repo.join(".agents"),
            agent,
        ));
    }

    #[test]
    fn host_cli_flags_track_no_resource_toggles_and_fail_closed_on_dynamic_overrides() {
        let clean = PiResourceFlags::from_host_args(&[
            "pi".into(),
            "--no-skills".into(),
            "--no-prompt-templates".into(),
            "-nc".into(),
            "--".into(),
            "--extension".into(),
            "prompt-text".into(),
        ]);
        assert!(clean.no_skills);
        assert!(clean.no_prompts);
        assert!(!clean.no_extensions);
        assert!(clean.no_context_files);
        assert!(clean.selections_observed);

        let dynamic = PiResourceFlags::from_host_args(&[
            "pi".into(),
            "--extension".into(),
            "/tmp/custom.ts".into(),
        ]);
        assert!(!dynamic.selections_observed);
    }

    #[test]
    fn glob_exclusions_match_pi_minimatch_and_mark_unsupported_syntax_unobserved() {
        let home = Path::new("/home/u");
        let agent = Path::new("/home/u/.pi/agent");
        let absent_trust = PiProjectTrustEvidence {
            decision: PiTrustDecision::Absent,
            matched_path: None,
        };

        // `[ab]*` matches alpha/beta, not charlie; single `*` does NOT cross `/`.
        let layer = PiSettingsLayer::parse(
            br#"{"skills": ["!skills/[ab]*/SKILL.md", "!skills/*/SKILL.md"]}"#,
            agent,
            home,
        )
        .unwrap();
        assert!(layer.observed);
        let sel = PiSourceSelection::from_layers(
            Some(layer),
            None,
            &absent_trust,
            PiResourceFlags {
                selections_observed: true,
                ..PiResourceFlags::default()
            },
        );
        assert!(!sel.asset_enabled(
            &InventorySourceScope::User,
            PiResourceKind::Skills,
            &agent.join("skills/alpha/SKILL.md"),
            agent,
            agent,
        ));
        assert!(sel.asset_enabled(
            &InventorySourceScope::User,
            PiResourceKind::Skills,
            &agent.join("skills/group/alpha/SKILL.md"),
            agent,
            agent,
        ));

        // Character class alone: `[ab]*` excludes alpha but keeps charlie.
        let class_layer =
            PiSettingsLayer::parse(br#"{"skills": ["!skills/[ab]*/SKILL.md"]}"#, agent, home)
                .unwrap();
        assert!(class_layer.observed);
        let class_sel = PiSourceSelection::from_layers(
            Some(class_layer),
            None,
            &absent_trust,
            PiResourceFlags {
                selections_observed: true,
                ..PiResourceFlags::default()
            },
        );
        assert!(!class_sel.asset_enabled(
            &InventorySourceScope::User,
            PiResourceKind::Skills,
            &agent.join("skills/alpha/SKILL.md"),
            agent,
            agent,
        ));
        assert!(class_sel.asset_enabled(
            &InventorySourceScope::User,
            PiResourceKind::Skills,
            &agent.join("skills/charlie/SKILL.md"),
            agent,
            agent,
        ));

        // `**` crosses nested segments.
        let deep_layer =
            PiSettingsLayer::parse(br#"{"skills": ["!skills/**/SKILL.md"]}"#, agent, home).unwrap();
        assert!(deep_layer.observed);
        let deep_sel = PiSourceSelection::from_layers(
            Some(deep_layer),
            None,
            &absent_trust,
            PiResourceFlags {
                selections_observed: true,
                ..PiResourceFlags::default()
            },
        );
        assert!(!deep_sel.asset_enabled(
            &InventorySourceScope::User,
            PiResourceKind::Skills,
            &agent.join("skills/group/alpha/SKILL.md"),
            agent,
            agent,
        ));

        // Unsupported minimatch constructs fail closed to `observed == false`.
        for unsupported in [
            r#"{"skills": ["!skills/{a,b}/SKILL.md"]}"#,
            r#"{"skills": ["!skills/+(a|b)/SKILL.md"]}"#,
            r#"{"skills": ["!skills/a\\*b/SKILL.md"]}"#,
            r#"{"skills": ["!skills/a**b/SKILL.md"]}"#,
            r#"{"skills": ["!skills/[unclosed/SKILL.md"]}"#,
        ] {
            let parsed = PiSettingsLayer::parse(unsupported.as_bytes(), agent, home).unwrap();
            assert!(
                !parsed.observed,
                "expected unsupported glob `{unsupported}` to mark observed=false"
            );
        }
    }
}
