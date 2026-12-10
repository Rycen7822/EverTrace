//! Managed Antigravity (AGY) plugin installation, uninstallation, and wiring
//! verification under `<gemini_config_dir>/plugins/evertrace/`.

use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs, io,
    path::{Path, PathBuf},
};

use evertrace_codex::install::{
    InstallError, InstallFile, InstalledWiringTargets, ManagedInstallError, ManagedInstallPaths,
    ManagedInstallResult, ManagedTransactionSpec, current_uid, dir_exists_no_symlink,
    ensure_install_parent, execute_managed_transaction, format_hook_command,
    format_mcp_locator_args, package_metadata, parse_hook_command, stage_unit_and_config_edits,
    validate_host_executable,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{
    AGY_MANAGED_HOOK_KEY, AGY_MCP_SERVER_KEY, AGY_PLUGIN_NAME,
    capabilities::{
        is_agy_managed_language_server_match, parse_managed_language_server_path, probe_agy_host,
        resolve_agy_managed_language_servers, valid_agy_version,
    },
    normalize_lexical_absolute,
};

const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
const PLUGIN_SCHEMA_URL: &str = "https://antigravity.google/schemas/plugin.json";
const PLUGIN_DISPLAY_NAME: &str = "EverTrace";
const PLUGIN_DESCRIPTION: &str = "Local-first engineering memory for Antigravity.";
const PLUGIN_SUGGESTED_PROMPTS: [&str; 3] = [
    "Search EverTrace memory for prior decisions and context on this repository.",
    "Check EverTrace @due reminders for this workspace.",
    "Save our current decision and verification results to EverTrace memory.",
];
const HOOK_TIMEOUT_SECS: u64 = 10;
const FLAT_HOOK_EVENTS: [&str; 3] = ["SessionStart", "PreInvocation", "Stop"];

pub const AGY_PRE_TOOL_USE_MATCHER: &str = "*";
pub const AGY_MANAGED_RULE_MARKER: &str = "<!-- evertrace-managed-rule-v1 -->";

const MANAGED_RULE_AGENTS_MD: &str = concat!(
    "<!-- evertrace-managed-rule-v1 -->\n",
    "# EverTrace Local Memory\n\n",
    "Use the `evertrace` tool on MCP server `evertrace_memory` (via `call_mcp_tool`, ",
    "`workspace` optional, defaults to `@active` or `/abs/path`):\n\n",
    "- Search past decisions, root causes, and work episodes before guessing history.\n",
    "- Save verified durable conclusions/preferences via `action: \"add\"` ",
    "(concise, queued for review).\n",
    "- On an EverTrace `@due` notice, check pending reminders and act on or update them.\n",
);

struct ManagedPluginLayout {
    config_dir: PathBuf,
    plugin_dir: PathBuf,
    plugin_json: PathBuf,
    mcp_config: PathBuf,
    hooks_json: PathBuf,
    rules_dir: PathBuf,
    rules_agents: PathBuf,
}

fn managed_plugin_layout(host_config: &Path) -> Result<ManagedPluginLayout, InstallError> {
    let raw = host_config.to_str().ok_or(InstallError::InvalidType)?;
    if normalize_lexical_absolute(raw).is_none()
        || host_config.file_name() != Some(OsStr::new("mcp_config.json"))
    {
        return Err(InstallError::InvalidType);
    }
    let plugin_dir = host_config.parent().ok_or(InstallError::InvalidType)?;
    if plugin_dir.file_name() != Some(OsStr::new(AGY_PLUGIN_NAME)) {
        return Err(InstallError::InvalidType);
    }
    let plugins_dir = plugin_dir.parent().ok_or(InstallError::InvalidType)?;
    if plugins_dir.file_name() != Some(OsStr::new("plugins")) {
        return Err(InstallError::InvalidType);
    }
    let config_dir = plugins_dir.parent().ok_or(InstallError::InvalidType)?;
    if config_dir.file_name().is_none() {
        return Err(InstallError::InvalidType);
    }
    let rules_dir = plugin_dir.join("rules");
    Ok(ManagedPluginLayout {
        config_dir: config_dir.to_path_buf(),
        plugin_dir: plugin_dir.to_path_buf(),
        plugin_json: plugin_dir.join("plugin.json"),
        mcp_config: host_config.to_path_buf(),
        hooks_json: plugin_dir.join("hooks.json"),
        rules_agents: rules_dir.join("AGENTS.md"),
        rules_dir,
    })
}

/// Returns `<config_dir>/plugins/evertrace/mcp_config.json`.
pub fn managed_mcp_config_path(config_dir: &Path) -> PathBuf {
    config_dir
        .join("plugins")
        .join(AGY_PLUGIN_NAME)
        .join("mcp_config.json")
}

/// Returns the parent `<gemini_config_dir>` for a validated managed `mcp_config.json` path.
pub fn managed_config_dir(host_config: &Path) -> Result<PathBuf, InstallError> {
    managed_plugin_layout(host_config).map(|layout| layout.config_dir)
}

/// Returns the managed AGY plugin directory (`<gemini_config_dir>/plugins/evertrace`)
/// for a validated `host_config` (`.../plugins/evertrace/mcp_config.json`).
pub fn managed_plugin_dir(host_config: &Path) -> Result<PathBuf, InstallError> {
    managed_plugin_layout(host_config).map(|layout| layout.plugin_dir)
}

/// Returns the 4 managed plugin files in canonical order:
/// `[plugin.json, mcp_config.json, hooks.json, rules/AGENTS.md]`.
pub fn managed_plugin_files(host_config: &Path) -> Result<Vec<PathBuf>, InstallError> {
    let layout = managed_plugin_layout(host_config)?;
    Ok(vec![
        layout.plugin_json,
        layout.mcp_config,
        layout.hooks_json,
        layout.rules_agents,
    ])
}

fn verify_managed_mcp_command(command: &Path) -> Result<(), InstallError> {
    let Some(name) = command.file_name().and_then(OsStr::to_str) else {
        return Err(InstallError::InvalidType);
    };
    if !matches!(name, "evertrace-mcp" | "evertrace") {
        return Err(InstallError::InvalidType);
    }
    package_metadata(command)?;
    Ok(())
}

/// Returns true when the managed AGY plugin has active service-using wiring:
/// either a valid `mcp_config.json` wired to `config` with a verified EverTrace MCP binary,
/// or a `hooks.json` with any recognized event wired to `data_root` and a verified
/// `evertrace-hook` binary.
pub fn has_service_managed_wiring(data_root: &Path, config: &Path, host_config: &Path) -> bool {
    let Ok(layout) = managed_plugin_layout(host_config) else {
        return false;
    };
    let has_mcp = InstallFile::read(&layout.mcp_config)
        .ok()
        .is_some_and(|file| {
            file.original_bytes()
                .and_then(|bytes| {
                    parse_managed_mcp_config(bytes, Some(config), Some(host_config)).ok()
                })
                .is_some_and(|(cli, _)| verify_managed_mcp_command(&cli).is_ok())
        });
    if has_mcp {
        return true;
    }
    InstallFile::read(&layout.hooks_json)
        .ok()
        .is_some_and(|file| {
            file.original_bytes()
                .is_some_and(|bytes| has_any_managed_hook_binary(bytes, data_root))
        })
}

/// Returns true when the managed AGY plugin directory exists without symlinks and
/// contains at least one recognized managed plugin file (allowing partial AGY
/// installs without `mcp_config.json` to be selected for per-file ownership checks
/// while ignoring directories containing only user files such as `custom.txt`).
pub fn has_removable_managed_files(host_config: &Path) -> bool {
    let Ok(layout) = managed_plugin_layout(host_config) else {
        return false;
    };
    if !dir_exists_no_symlink(&layout.plugin_dir).unwrap_or(false) {
        return false;
    }
    [
        &layout.plugin_json,
        &layout.mcp_config,
        &layout.hooks_json,
        &layout.rules_agents,
    ]
    .into_iter()
    .any(|path| fs::symlink_metadata(path).is_ok())
}

/// Returns candidate AGY host executables for a registered canary refresh, ordered
/// newest semver first when the pinned managed `language_server` was replaced.
/// Performs metadata checks only and spawns no child processes.
pub fn registered_canary_host_candidates(
    data_root: &Path,
    config: &Path,
    host_config: &Path,
) -> Result<Vec<PathBuf>, InstallError> {
    installed_wiring_with_candidates(data_root, config, host_config)
        .map(|(_, candidates)| candidates)
}

pub fn installed_wiring_targets(
    data_root: &Path,
    config: &Path,
    host_config: &Path,
) -> Result<InstalledWiringTargets, InstallError> {
    installed_wiring_with_candidates(data_root, config, host_config).map(|(targets, _)| targets)
}

fn installed_wiring_with_candidates(
    data_root: &Path,
    config: &Path,
    host_config: &Path,
) -> Result<(InstalledWiringTargets, Vec<PathBuf>), InstallError> {
    let layout = managed_plugin_layout(host_config)?;
    if !valid_abs_path(data_root) || !valid_abs_path(config) {
        return Err(InstallError::InvalidType);
    }

    let plugin_file = read_required_file(&layout.plugin_json)?;
    let mcp_file = read_required_file(&layout.mcp_config)?;
    let hooks_file = read_required_file(&layout.hooks_json)?;
    let rules_file = read_required_file(&layout.rules_agents)?;

    let plugin_bytes = plugin_file
        .original_bytes()
        .ok_or(InstallError::InvalidType)?;
    let mcp_bytes = mcp_file.original_bytes().ok_or(InstallError::InvalidType)?;
    let hooks_bytes = hooks_file
        .original_bytes()
        .ok_or(InstallError::InvalidType)?;
    let rules_bytes = rules_file
        .original_bytes()
        .ok_or(InstallError::InvalidType)?;

    validate_managed_plugin_json(plugin_bytes)?;
    let (cli, pinned_host_exe) =
        parse_managed_mcp_config(mcp_bytes, Some(config), Some(host_config))?;
    verify_managed_mcp_command(&cli)?;
    let host_candidates = resolve_installed_host_candidates(&pinned_host_exe)?;
    let hook = parse_managed_hooks_json(hooks_bytes, data_root)?;
    package_metadata(&hook)?;
    validate_managed_rule_bytes(rules_bytes)?;

    let wiring_hash = compute_wiring_hash(plugin_bytes, mcp_bytes, hooks_bytes, rules_bytes);
    for file in [&plugin_file, &mcp_file, &hooks_file, &rules_file] {
        file.revalidate(file.original_identity())?;
    }
    Ok((
        InstalledWiringTargets {
            cli,
            hook,
            host_executable: host_candidates.first().cloned(),
            wiring_hash,
        },
        host_candidates,
    ))
}

fn read_required_file(path: &Path) -> Result<InstallFile, InstallError> {
    let file = InstallFile::read(path)?;
    if file.original_bytes().is_none() {
        return Err(InstallError::InvalidType);
    }
    Ok(file)
}

pub fn inventory_wiring_locators(
    data_root: &Path,
    config: &Path,
    host_config: &Path,
) -> Result<(PathBuf, PathBuf), InstallError> {
    let targets = installed_wiring_targets(data_root, config, host_config)?;
    let host = targets.host_executable.ok_or(InstallError::InvalidType)?;
    validate_host_executable(&host)?;
    Ok((targets.cli, host))
}

pub fn installed_wiring_hash(
    data_root: &Path,
    config: &Path,
    host_config: &Path,
) -> Result<(PathBuf, String), InstallError> {
    let targets = installed_wiring_targets(data_root, config, host_config)?;
    Ok((targets.cli, targets.wiring_hash))
}

pub fn install_offline(
    paths: &ManagedInstallPaths,
    config_bytes: &[u8],
    ensure_runtime: impl FnOnce() -> Result<(), InstallError>,
) -> Result<ManagedInstallResult, ManagedInstallError> {
    managed_agy_operation(paths, config_bytes, false, true, ensure_runtime)
}

pub fn uninstall_offline(
    paths: &ManagedInstallPaths,
    config_bytes: &[u8],
    manage_service: bool,
) -> Result<ManagedInstallResult, ManagedInstallError> {
    managed_agy_operation(paths, config_bytes, true, manage_service, || Ok(()))
}

fn managed_agy_operation(
    paths: &ManagedInstallPaths,
    config_bytes: &[u8],
    uninstall: bool,
    manage_service: bool,
    ensure_runtime: impl FnOnce() -> Result<(), InstallError>,
) -> Result<ManagedInstallResult, ManagedInstallError> {
    let mut edits: Vec<InstallFile> = Vec::new();
    let mut unit_edit_index: Option<usize> = None;
    let mut stage = "host probe";
    let mut cleanup_rules_dir: Option<PathBuf> = None;
    let mut cleanup_plugin_dir: Option<PathBuf> = None;

    let prepared = (|| {
        if manage_service
            && paths.unit.file_name().and_then(OsStr::to_str) != Some("evertraced.service")
        {
            return Err(InstallError::InvalidType);
        }
        let layout = managed_plugin_layout(&paths.host_config)?;
        if !valid_abs_path(&paths.data_root) || !valid_abs_path(&paths.config) {
            return Err(InstallError::InvalidType);
        }
        if !uninstall {
            probe_agy_host(&paths.host_executable, &layout.config_dir)?;
            for path in [
                &layout.plugin_json,
                &layout.mcp_config,
                &layout.hooks_json,
                &layout.rules_agents,
                &paths.unit,
                &paths.config,
            ] {
                ensure_install_parent(path.parent().ok_or(InstallError::InvalidType)?)?;
            }
        }

        stage = "host wiring";
        if !uninstall || dir_exists_no_symlink(&layout.plugin_dir)? {
            let mut removed_any = stage_managed_file(
                &layout.plugin_json,
                uninstall,
                validate_managed_plugin_json,
                render_plugin_json,
                &mut edits,
            )?;
            removed_any |= stage_managed_file(
                &layout.mcp_config,
                uninstall,
                |bytes| verify_owned_mcp_config(bytes, paths),
                || render_mcp_config_json(paths),
                &mut edits,
            )?;
            removed_any |= stage_managed_file(
                &layout.hooks_json,
                uninstall,
                |bytes| verify_owned_hooks_json(bytes, paths),
                || render_hooks_json(&paths.hook, &paths.data_root),
                &mut edits,
            )?;
            if !uninstall || dir_exists_no_symlink(&layout.rules_dir)? {
                let removed_rules = stage_managed_file(
                    &layout.rules_agents,
                    uninstall,
                    validate_managed_rule_bytes,
                    || Ok(MANAGED_RULE_AGENTS_MD.as_bytes().to_vec()),
                    &mut edits,
                )?;
                if removed_rules {
                    cleanup_rules_dir = Some(layout.rules_dir.clone());
                    removed_any = true;
                }
            }
            if removed_any {
                cleanup_plugin_dir = Some(layout.plugin_dir.clone());
            }
        }

        stage = "unit ownership";
        let (staged_unit_idx, unit_exists) = stage_unit_and_config_edits(
            paths,
            config_bytes,
            uninstall,
            manage_service,
            &mut edits,
        )?;
        unit_edit_index = staged_unit_idx;
        Ok(unit_exists)
    })();

    let unit_exists = prepared.map_err(|cause| ManagedInstallError {
        stage,
        cause,
        preserved: Vec::new(),
    })?;
    execute_managed_transaction(
        ManagedTransactionSpec {
            paths,
            uninstall,
            manage_service,
            host_hooks_enabled: (!uninstall).then_some(true),
            unit_edit_index,
            unit_exists,
        },
        &mut edits,
        ensure_runtime,
        || {
            if let Some(rules_dir) = cleanup_rules_dir {
                let _ = fs::remove_dir(rules_dir);
            }
            if let Some(plugin_dir) = cleanup_plugin_dir {
                let _ = fs::remove_dir(plugin_dir);
            }
        },
    )
}

fn render_plugin_json() -> Result<Vec<u8>, InstallError> {
    let value = json!({
        "$schema": PLUGIN_SCHEMA_URL,
        "name": AGY_PLUGIN_NAME,
        "displayName": PLUGIN_DISPLAY_NAME,
        "version": env!("CARGO_PKG_VERSION"),
        "description": PLUGIN_DESCRIPTION,
        "suggestedPrompts": PLUGIN_SUGGESTED_PROMPTS,
    });
    render_json_pretty(&value)
}

fn render_mcp_config_json(paths: &ManagedInstallPaths) -> Result<Vec<u8>, InstallError> {
    let mcp_str = path_str_abs(&paths.mcp)?;
    let _ = path_str_abs(&paths.config)?;
    let _ = path_str_abs(&paths.host_executable)?;
    let _ = path_str_abs(&paths.host_config)?;
    let args = format_mcp_locator_args(
        &paths.config,
        Some((&paths.host_executable, &paths.host_config)),
    )?;
    let value = json!({
        "mcpServers": {
            AGY_MCP_SERVER_KEY: {
                "command": mcp_str,
                "args": args,
            }
        }
    });
    render_json_pretty(&value)
}

fn render_hooks_json(hook: &Path, data_root: &Path) -> Result<Vec<u8>, InstallError> {
    let _ = path_str_abs(hook)?;
    let _ = path_str_abs(data_root)?;
    let command = format_hook_command(hook, data_root)?;
    let handler = json!({
        "type": "command",
        "command": command,
        "timeout": HOOK_TIMEOUT_SECS,
    });
    let mut group = Map::new();
    for event in FLAT_HOOK_EVENTS {
        group.insert(event.into(), Value::Array(vec![handler.clone()]));
    }
    group.insert(
        "PreToolUse".into(),
        Value::Array(vec![json!({
            "matcher": AGY_PRE_TOOL_USE_MATCHER,
            "hooks": [handler],
        })]),
    );
    let mut root = Map::new();
    root.insert(AGY_MANAGED_HOOK_KEY.into(), Value::Object(group));
    render_json_pretty(&Value::Object(root))
}

fn render_json_pretty(value: &Value) -> Result<Vec<u8>, InstallError> {
    let mut rendered =
        serde_json::to_string_pretty(value).map_err(|_| InstallError::InvalidType)?;
    rendered.push('\n');
    if rendered.len() as u64 > MAX_CONFIG_BYTES {
        return Err(InstallError::ResourceExhausted);
    }
    Ok(rendered.into_bytes())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ManagedPluginJson {
    #[serde(rename = "$schema")]
    schema: String,
    name: String,
    display_name: String,
    version: String,
    description: String,
    suggested_prompts: Vec<String>,
}

fn validate_managed_plugin_json(bytes: &[u8]) -> Result<(), InstallError> {
    let parsed: ManagedPluginJson =
        serde_json::from_slice(bytes).map_err(|_| InstallError::InvalidType)?;
    if parsed.schema != PLUGIN_SCHEMA_URL
        || parsed.name != AGY_PLUGIN_NAME
        || parsed.display_name != PLUGIN_DISPLAY_NAME
        || parsed.description != PLUGIN_DESCRIPTION
        || !valid_agy_version(&parsed.version)
        || parsed.suggested_prompts.len() != PLUGIN_SUGGESTED_PROMPTS.len()
        || !parsed
            .suggested_prompts
            .iter()
            .zip(PLUGIN_SUGGESTED_PROMPTS)
            .all(|(actual, expected)| actual == expected)
    {
        return Err(InstallError::InvalidType);
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedMcpConfig {
    #[serde(rename = "mcpServers")]
    mcp_servers: BTreeMap<String, ManagedMcpEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedMcpEntry {
    command: String,
    args: Vec<String>,
}

fn parse_managed_mcp_config(
    bytes: &[u8],
    expected_config: Option<&Path>,
    expected_host_config: Option<&Path>,
) -> Result<(PathBuf, PathBuf), InstallError> {
    let parsed: ManagedMcpConfig =
        serde_json::from_slice(bytes).map_err(|_| InstallError::InvalidType)?;
    if parsed.mcp_servers.len() != 1 {
        return Err(InstallError::InvalidType);
    }
    let entry = parsed
        .mcp_servers
        .get(AGY_MCP_SERVER_KEY)
        .ok_or(InstallError::InvalidType)?;
    let command = normalize_lexical_absolute(&entry.command).ok_or(InstallError::InvalidType)?;
    let args: Vec<&str> = entry.args.iter().map(String::as_str).collect();
    let [
        "--config",
        cfg,
        "--mcp",
        "--host-executable",
        exe,
        "--host-config",
        host_cfg,
    ] = args.as_slice()
    else {
        return Err(InstallError::InvalidType);
    };
    let cfg_path = normalize_lexical_absolute(cfg).ok_or(InstallError::InvalidType)?;
    let exe_path = normalize_lexical_absolute(exe).ok_or(InstallError::InvalidType)?;
    let host_cfg_path = normalize_lexical_absolute(host_cfg).ok_or(InstallError::InvalidType)?;
    if expected_config.is_some_and(|expected| expected != cfg_path.as_path())
        || expected_host_config.is_some_and(|expected| expected != host_cfg_path.as_path())
    {
        return Err(InstallError::InvalidType);
    }
    Ok((command, exe_path))
}

fn verify_owned_mcp_config(bytes: &[u8], paths: &ManagedInstallPaths) -> Result<(), InstallError> {
    let (command, _) =
        parse_managed_mcp_config(bytes, Some(&paths.config), Some(&paths.host_config))?;
    if command != paths.mcp && command != paths.cli {
        return Err(InstallError::InvalidType);
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedHookHandler {
    #[serde(rename = "type")]
    kind: String,
    command: String,
    timeout: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedPreToolUseEntry {
    matcher: String,
    hooks: Vec<ManagedHookHandler>,
}

fn parse_hook_handler(
    handler: &ManagedHookHandler,
    data_root: &Path,
) -> Result<PathBuf, InstallError> {
    if handler.kind != "command" || handler.timeout != HOOK_TIMEOUT_SECS {
        return Err(InstallError::InvalidType);
    }
    parse_hook_command(&handler.command, data_root)
}

fn parse_hook_handler_value(value: &Value, data_root: &Path) -> Result<PathBuf, InstallError> {
    let handler: ManagedHookHandler =
        serde_json::from_value(value.clone()).map_err(|_| InstallError::InvalidType)?;
    parse_hook_handler(&handler, data_root)
}

fn is_verified_evertrace_hook(hook: &Path) -> bool {
    hook.file_name().and_then(OsStr::to_str) == Some("evertrace-hook")
        && package_metadata(hook).is_ok()
}

fn has_any_managed_hook_binary(bytes: &[u8], data_root: &Path) -> bool {
    let Ok(Value::Object(root)) = serde_json::from_slice::<Value>(bytes) else {
        return false;
    };
    let Some(group) = root.get(AGY_MANAGED_HOOK_KEY).and_then(Value::as_object) else {
        return false;
    };
    let matches_handler = |value: &Value| {
        parse_hook_handler_value(value, data_root)
            .is_ok_and(|hook| is_verified_evertrace_hook(&hook))
    };
    let flat_hit = FLAT_HOOK_EVENTS.into_iter().any(|event| {
        group
            .get(event)
            .and_then(Value::as_array)
            .is_some_and(|arr| arr.iter().any(matches_handler))
    });
    if flat_hit {
        return true;
    }
    group
        .get("PreToolUse")
        .and_then(Value::as_array)
        .is_some_and(|entries| {
            entries.iter().any(|entry| {
                entry
                    .as_object()
                    .and_then(|obj| obj.get("hooks"))
                    .and_then(Value::as_array)
                    .is_some_and(|hooks| hooks.iter().any(matches_handler))
            })
        })
}

fn parse_managed_hooks_json(bytes: &[u8], data_root: &Path) -> Result<PathBuf, InstallError> {
    let root: BTreeMap<String, BTreeMap<String, Value>> =
        serde_json::from_slice(bytes).map_err(|_| InstallError::InvalidType)?;
    if root.len() != 1 {
        return Err(InstallError::InvalidType);
    }
    let group = root
        .get(AGY_MANAGED_HOOK_KEY)
        .ok_or(InstallError::InvalidType)?;
    if group.len() != FLAT_HOOK_EVENTS.len() + 1 {
        return Err(InstallError::InvalidType);
    }

    let pre_val = group.get("PreToolUse").ok_or(InstallError::InvalidType)?;
    let pre_entries: Vec<ManagedPreToolUseEntry> =
        serde_json::from_value(pre_val.clone()).map_err(|_| InstallError::InvalidType)?;
    let [pre_entry] = pre_entries.as_slice() else {
        return Err(InstallError::InvalidType);
    };
    if pre_entry.matcher != AGY_PRE_TOOL_USE_MATCHER {
        return Err(InstallError::InvalidType);
    }
    let [pre_handler] = pre_entry.hooks.as_slice() else {
        return Err(InstallError::InvalidType);
    };
    let hook_exe = parse_hook_handler(pre_handler, data_root)?;

    for event in FLAT_HOOK_EVENTS {
        let val = group.get(event).ok_or(InstallError::InvalidType)?;
        let handlers: Vec<ManagedHookHandler> =
            serde_json::from_value(val.clone()).map_err(|_| InstallError::InvalidType)?;
        let [handler] = handlers.as_slice() else {
            return Err(InstallError::InvalidType);
        };
        if parse_hook_handler(handler, data_root)? != hook_exe {
            return Err(InstallError::InvalidType);
        }
    }
    Ok(hook_exe)
}

fn verify_owned_hooks_json(bytes: &[u8], paths: &ManagedInstallPaths) -> Result<(), InstallError> {
    let hook_exe = parse_managed_hooks_json(bytes, &paths.data_root)?;
    let expected_hook = paths
        .hook
        .to_str()
        .and_then(normalize_lexical_absolute)
        .ok_or(InstallError::InvalidType)?;
    if hook_exe != expected_hook {
        return Err(InstallError::InvalidType);
    }
    Ok(())
}

fn validate_managed_rule_bytes(bytes: &[u8]) -> Result<(), InstallError> {
    if bytes == MANAGED_RULE_AGENTS_MD.as_bytes() {
        Ok(())
    } else {
        Err(InstallError::InvalidType)
    }
}

fn resolve_installed_host_candidates(pinned: &Path) -> Result<Vec<PathBuf>, InstallError> {
    if parse_managed_language_server_path(pinned).is_some() {
        let uid = current_uid()?;
        match fs::symlink_metadata(pinned) {
            Ok(_) => {
                let canonical = validate_host_executable(pinned)?;
                if canonical != pinned {
                    return Err(InstallError::InvalidType);
                }
                if !is_agy_managed_language_server_match(pinned, pinned, uid) {
                    return Err(InstallError::InvalidPermissions);
                }
                Ok(vec![pinned.to_path_buf()])
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let candidates: Vec<PathBuf> = resolve_agy_managed_language_servers(pinned, uid)
                    .into_iter()
                    .filter(|candidate| {
                        validate_host_executable(candidate)
                            .is_ok_and(|canonical| canonical == candidate.as_path())
                    })
                    .collect();
                if candidates.is_empty() {
                    return Err(InstallError::Io);
                }
                Ok(candidates)
            }
            Err(_) => Err(InstallError::Io),
        }
    } else {
        validate_host_executable(pinned)?;
        Ok(vec![pinned.to_path_buf()])
    }
}

fn compute_wiring_hash(
    plugin_bytes: &[u8],
    mcp_bytes: &[u8],
    hooks_bytes: &[u8],
    rules_bytes: &[u8],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"evertrace-agy-wiring-v1\0");
    for part in [plugin_bytes, mcp_bytes, hooks_bytes, rules_bytes] {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    format!("{:x}", hasher.finalize())
}

fn stage_managed_file(
    path: &Path,
    uninstall: bool,
    validate: impl FnOnce(&[u8]) -> Result<(), InstallError>,
    render: impl FnOnce() -> Result<Vec<u8>, InstallError>,
    edits: &mut Vec<InstallFile>,
) -> Result<bool, InstallError> {
    let mut file = InstallFile::read(path)?;
    if let Some(original) = file.original_bytes() {
        validate(original)?;
    }
    let removed = if uninstall {
        let existed = file.original_bytes().is_some();
        if existed {
            file.set_desired(None);
        }
        existed
    } else {
        file.set_desired(Some(render()?));
        false
    };
    edits.push(file);
    Ok(removed)
}

fn path_str_abs(path: &Path) -> Result<&str, InstallError> {
    let text = path.to_str().ok_or(InstallError::InvalidType)?;
    if normalize_lexical_absolute(text).is_none() {
        return Err(InstallError::InvalidType);
    }
    Ok(text)
}

fn valid_abs_path(path: &Path) -> bool {
    path_str_abs(path).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{AGY_CLI_STUB, LS_STUB, mkdir_700, write_exec};
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn make_fixture(use_language_server: bool) -> (tempfile::TempDir, ManagedInstallPaths) {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let root = dir.path();
        let bin = root.join("bin");
        let gemini = root.join(".gemini");
        let cfg_dir = gemini.join("config");
        mkdir_700(&bin);
        mkdir_700(&gemini);
        mkdir_700(&cfg_dir);

        let host_exe = if use_language_server {
            let ver_dir = root.join(".antigravity-server/bin/2.37.0");
            mkdir_700(&root.join(".antigravity-server"));
            mkdir_700(&root.join(".antigravity-server/bin"));
            mkdir_700(&ver_dir);
            let ls = ver_dir.join("language_server");
            write_exec(&ls, LS_STUB);
            ls
        } else {
            let agy = bin.join("agy");
            write_exec(&agy, AGY_CLI_STUB);
            agy
        };

        for name in ["evertrace", "evertrace-mcp", "evertrace-hook", "evertraced"] {
            write_exec(&bin.join(name), b"#!/bin/sh\nexit 0\n");
        }
        let paths = ManagedInstallPaths {
            data_root: root.join("data"),
            host_config: managed_mcp_config_path(&cfg_dir),
            unit: root.join("systemd/evertraced.service"),
            config: root.join("evertrace/config.toml"),
            cli: bin.join("evertrace"),
            mcp: bin.join("evertrace-mcp"),
            hook: bin.join("evertrace-hook"),
            daemon: bin.join("evertraced"),
            systemctl: root.join("no-systemctl"),
            host_executable: host_exe,
        };
        (dir, paths)
    }

    #[test]
    fn install_reinstall_and_uninstall_preserve_global_config_and_sibling_plugins() {
        let (dir, paths) = make_fixture(false);
        let cfg_dir = dir.path().join(".gemini/config");
        assert_eq!(managed_config_dir(&paths.host_config).unwrap(), cfg_dir);

        let global_cfg = cfg_dir.join("config.json");
        let global_cfg_bytes = b"{\"plugins\":{\"other\":{\"enabled\":true}}}\n";
        fs::write(&global_cfg, global_cfg_bytes).unwrap();
        let sibling_dir = cfg_dir.join("plugins/other");
        mkdir_700(&cfg_dir.join("plugins"));
        mkdir_700(&sibling_dir);
        let sibling_manifest = sibling_dir.join("plugin.json");
        fs::write(&sibling_manifest, b"{\"name\":\"other\"}\n").unwrap();

        let installed = install_offline(&paths, b"config_version = 1\n", || Ok(())).unwrap();
        assert!(!installed.service_available);
        assert_eq!(installed.host_hooks_enabled, Some(true));
        assert!(installed.backups.is_empty());

        let plugin_dir = managed_plugin_dir(&paths.host_config).unwrap();
        assert_eq!(
            fs::metadata(&plugin_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(plugin_dir.join("rules"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        let files = managed_plugin_files(&paths.host_config).unwrap();
        assert_eq!(files.len(), 4);
        for file in &files {
            assert_eq!(
                fs::metadata(file).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        let mcp_val: Value =
            serde_json::from_slice(&fs::read(&paths.host_config).unwrap()).unwrap();
        assert!(mcp_val.get("eager").is_none());
        assert_eq!(
            mcp_val["mcpServers"][AGY_MCP_SERVER_KEY]["command"],
            paths.mcp.to_str().unwrap()
        );
        let hooks_val: Value =
            serde_json::from_slice(&fs::read(plugin_dir.join("hooks.json")).unwrap()).unwrap();
        assert_eq!(
            hooks_val[AGY_MANAGED_HOOK_KEY]["PreToolUse"][0]["matcher"],
            AGY_PRE_TOOL_USE_MATCHER
        );
        assert_eq!(hooks_val[AGY_MANAGED_HOOK_KEY]["Stop"][0]["timeout"], 10);
        let rule_text = fs::read_to_string(plugin_dir.join("rules/AGENTS.md")).unwrap();
        assert!(rule_text.starts_with(AGY_MANAGED_RULE_MARKER));
        assert!(rule_text.len() < 500);

        assert!(has_service_managed_wiring(
            &paths.data_root,
            &paths.config,
            &paths.host_config
        ));
        assert!(has_removable_managed_files(&paths.host_config));
        let targets =
            installed_wiring_targets(&paths.data_root, &paths.config, &paths.host_config).unwrap();
        assert_eq!(targets.cli, paths.mcp);
        assert_eq!(targets.hook, paths.hook);
        assert_eq!(
            targets.host_executable.as_deref(),
            Some(paths.host_executable.as_path())
        );
        assert_eq!(
            inventory_wiring_locators(&paths.data_root, &paths.config, &paths.host_config).unwrap(),
            (paths.mcp.clone(), paths.host_executable.clone())
        );
        assert_eq!(
            installed_wiring_hash(&paths.data_root, &paths.config, &paths.host_config).unwrap(),
            (paths.mcp.clone(), targets.wiring_hash.clone())
        );

        let reinstalled = install_offline(&paths, b"config_version = 1\n", || Ok(())).unwrap();
        assert!(reinstalled.backups.is_empty());
        assert_eq!(
            installed_wiring_hash(&paths.data_root, &paths.config, &paths.host_config)
                .unwrap()
                .1,
            targets.wiring_hash
        );

        uninstall_offline(&paths, b"config_version = 1\n", false).unwrap();
        for file in &files {
            assert!(!file.exists(), "expected removed: {}", file.display());
        }
        assert!(!has_service_managed_wiring(
            &paths.data_root,
            &paths.config,
            &paths.host_config
        ));
        assert!(!has_removable_managed_files(&paths.host_config));
        assert!(paths.unit.exists());
        assert_eq!(fs::read(&global_cfg).unwrap(), global_cfg_bytes);
        assert_eq!(
            fs::read(&sibling_manifest).unwrap(),
            b"{\"name\":\"other\"}\n"
        );

        install_offline(&paths, b"config_version = 1\n", || Ok(())).unwrap();
        uninstall_offline(&paths, b"config_version = 1\n", true).unwrap();
        assert!(!paths.unit.exists());
        assert_eq!(fs::read(&global_cfg).unwrap(), global_cfg_bytes);
    }

    #[test]
    fn hand_edited_managed_files_fail_closed_on_reinstall_and_uninstall() {
        let (_dir, paths) = make_fixture(false);
        let plugin_dir = managed_plugin_dir(&paths.host_config).unwrap();

        let cases: [(&str, &[u8]); 4] = [
            (
                "plugin.json",
                concat!(
                    r#"{"$schema":"https://antigravity.google/schemas/plugin.json","#,
                    r#""name":"evertrace","displayName":"Custom","version":"0.0.0","#,
                    r#""description":"edited","suggestedPrompts":["a","b","c"]}"#,
                )
                .as_bytes(),
            ),
            (
                "mcp_config.json",
                br#"{"eager":true,"mcpServers":{"memory":{"command":"/bin/true","args":[]}}}"#,
            ),
            (
                "hooks.json",
                br#"{"user-hook":{"Stop":[{"type":"command","command":"/bin/true","timeout":10}]}}"#,
            ),
            (
                "rules/AGENTS.md",
                b"<!-- evertrace-managed-rule-v1 -->\nCustom user rule.\n",
            ),
        ];

        for (rel, tampered) in cases {
            let (_case_dir, case_paths) = make_fixture(false);
            let case_plugin_dir = managed_plugin_dir(&case_paths.host_config).unwrap();
            install_offline(&case_paths, b"config_version = 1\n", || Ok(())).unwrap();
            let target = case_plugin_dir.join(rel);
            fs::write(&target, tampered).unwrap();
            fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();

            assert_eq!(
                installed_wiring_targets(
                    &case_paths.data_root,
                    &case_paths.config,
                    &case_paths.host_config
                ),
                Err(InstallError::InvalidType),
                "expected wiring validation failure for {rel}"
            );
            assert_eq!(
                install_offline(&case_paths, b"config_version = 1\n", || Ok(()))
                    .unwrap_err()
                    .cause,
                InstallError::InvalidType,
                "expected reinstall refusal for {rel}"
            );
            assert_eq!(
                uninstall_offline(&case_paths, b"config_version = 1\n", false)
                    .unwrap_err()
                    .cause,
                InstallError::InvalidType,
                "expected uninstall refusal for {rel}"
            );
            assert_eq!(fs::read(&target).unwrap(), tampered);
        }

        let (_custom_dir, custom_paths) = make_fixture(false);
        let custom_plugin_dir = managed_plugin_dir(&custom_paths.host_config).unwrap();
        install_offline(&custom_paths, b"config_version = 1\n", || Ok(())).unwrap();
        let edited_hooks = render_hooks_json(
            Path::new("/usr/local/bin/custom-hook"),
            &custom_paths.data_root,
        )
        .unwrap();
        fs::write(custom_plugin_dir.join("hooks.json"), &edited_hooks).unwrap();
        fs::set_permissions(
            custom_plugin_dir.join("hooks.json"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert_eq!(
            install_offline(&custom_paths, b"config_version = 1\n", || Ok(()))
                .unwrap_err()
                .cause,
            InstallError::InvalidType
        );
        assert_eq!(
            fs::read(custom_plugin_dir.join("hooks.json")).unwrap(),
            edited_hooks
        );

        let global_mcp = plugin_dir
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("mcp_config.json");
        assert_eq!(
            managed_plugin_dir(&global_mcp),
            Err(InstallError::InvalidType)
        );
        assert_eq!(
            managed_config_dir(Path::new("/plugins/evertrace/mcp_config.json")),
            Err(InstallError::InvalidType)
        );
    }

    #[test]
    fn managed_language_server_upgrade_resolves_latest_safe_semver_and_rejects_unsafe() {
        let (dir, paths) = make_fixture(true);
        install_offline(&paths, b"config_version = 1\n", || Ok(())).unwrap();

        let srv_bin = dir.path().join(".antigravity-server/bin");
        let old_dir = srv_bin.join("2.37.0");
        let new_dir = srv_bin.join("2.38.0");
        mkdir_700(&new_dir);
        let new_ls = new_dir.join("language_server");
        write_exec(&new_ls, LS_STUB);

        // If pinned 2.37.0 still exists but is tampered (world-writable), fail closed
        // instead of silently falling back to 2.38.0.
        fs::set_permissions(&paths.host_executable, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(
            installed_wiring_targets(&paths.data_root, &paths.config, &paths.host_config).is_err()
        );

        let unsafe_dir = srv_bin.join("9.0.0");
        mkdir_700(&unsafe_dir);
        let unsafe_ls = unsafe_dir.join("language_server");
        write_exec(&unsafe_ls, LS_STUB);
        fs::set_permissions(&unsafe_ls, fs::Permissions::from_mode(0o777)).unwrap();

        let link_dir = srv_bin.join("8.0.0");
        mkdir_700(&link_dir);
        symlink(&new_ls, link_dir.join("language_server")).unwrap();

        fs::remove_dir_all(&old_dir).unwrap();

        let targets =
            installed_wiring_targets(&paths.data_root, &paths.config, &paths.host_config).unwrap();
        assert_eq!(targets.host_executable.as_deref(), Some(new_ls.as_path()));
        assert_eq!(
            registered_canary_host_candidates(&paths.data_root, &paths.config, &paths.host_config)
                .unwrap(),
            vec![new_ls.clone()]
        );
        assert_eq!(
            inventory_wiring_locators(&paths.data_root, &paths.config, &paths.host_config).unwrap(),
            (paths.mcp.clone(), new_ls.clone())
        );

        fs::remove_dir_all(&new_dir).unwrap();
        assert!(
            installed_wiring_targets(&paths.data_root, &paths.config, &paths.host_config).is_err()
        );
    }

    #[test]
    fn partial_hooks_json_detected_for_service_wiring_while_strict_validation_rejects_it() {
        let (dir, paths) = make_fixture(false);
        let plugin_dir = managed_plugin_dir(&paths.host_config).unwrap();
        mkdir_700(&plugin_dir);

        let command = format_hook_command(&paths.hook, &paths.data_root).unwrap();
        let stop_only = render_json_pretty(&json!({
            AGY_MANAGED_HOOK_KEY: {
                "Stop": [{
                    "type": "command",
                    "command": command,
                    "timeout": HOOK_TIMEOUT_SECS,
                }]
            }
        }))
        .unwrap();
        let hooks_path = plugin_dir.join("hooks.json");
        fs::write(&hooks_path, &stop_only).unwrap();
        fs::set_permissions(&hooks_path, fs::Permissions::from_mode(0o600)).unwrap();

        assert!(has_service_managed_wiring(
            &paths.data_root,
            &paths.config,
            &paths.host_config
        ));
        assert_eq!(
            installed_wiring_targets(&paths.data_root, &paths.config, &paths.host_config),
            Err(InstallError::InvalidType)
        );
        assert_eq!(
            verify_owned_hooks_json(&stop_only, &paths),
            Err(InstallError::InvalidType)
        );
        assert_eq!(
            uninstall_offline(&paths, b"config_version = 1\n", false)
                .unwrap_err()
                .cause,
            InstallError::InvalidType
        );

        let pre_tool_only = render_json_pretty(&json!({
            AGY_MANAGED_HOOK_KEY: {
                "PreToolUse": [{
                    "matcher": AGY_PRE_TOOL_USE_MATCHER,
                    "hooks": [{
                        "type": "command",
                        "command": command,
                        "timeout": HOOK_TIMEOUT_SECS,
                    }]
                }]
            }
        }))
        .unwrap();
        fs::write(&hooks_path, &pre_tool_only).unwrap();
        assert!(has_service_managed_wiring(
            &paths.data_root,
            &paths.config,
            &paths.host_config
        ));

        let other_root = dir.path().join("other-data");
        let other_cmd = format_hook_command(&paths.hook, &other_root).unwrap();
        let wrong_root = render_json_pretty(&json!({
            AGY_MANAGED_HOOK_KEY: {
                "Stop": [{
                    "type": "command",
                    "command": other_cmd,
                    "timeout": HOOK_TIMEOUT_SECS,
                }]
            }
        }))
        .unwrap();
        fs::write(&hooks_path, &wrong_root).unwrap();
        assert!(!has_service_managed_wiring(
            &paths.data_root,
            &paths.config,
            &paths.host_config
        ));
    }
}
