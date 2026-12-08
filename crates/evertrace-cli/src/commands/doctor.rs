use std::{
    env,
    error::Error,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use evertrace_protocol::resolve_data_dir;

use crate::{
    args::{HostTarget, RefreshHostSpec},
    commands::{config, install},
    daemon_client,
};

fn print_canary(
    result: &evertrace_protocol::dto::HostCanaryDiagnostic,
    simulated_local_smoke_hint: bool,
) {
    if result.simulated_local_smoke || simulated_local_smoke_hint {
        println!(
            concat!(
                "host_canary={:?} mode=simulated_local_smoke simulated_delivery_observed={} ",
                "mcp_claim_consumed={} capture_receipt_observed={} ",
                "live_host_delivery=unobserved; start a new Antigravity session to verify live delivery"
            ),
            result.status,
            result.native_delivery_observed,
            result.mcp_claim_consumed,
            result.capture_receipt_observed
        );
    } else {
        println!(
            "host_canary={:?} native_delivery_observed={} mcp_claim_consumed={} capture_receipt_observed={}",
            result.status,
            result.native_delivery_observed,
            result.mcp_claim_consumed,
            result.capture_receipt_observed
        );
    }
}

pub async fn run(
    config_path: Option<PathBuf>,
    refresh_host: Option<RefreshHostSpec>,
) -> Result<(), Box<dyn Error>> {
    let selected_config = crate::resolve_config_path(config_path)?;
    print_local_metadata("config", &selected_config, false);
    if !std::fs::symlink_metadata(&selected_config)
        .is_ok_and(|value| value.is_file() && value.len() <= 1 << 20)
    {
        println!("config=invalid_or_unreadable; daemon_location=unavailable; no repair attempted");
        return Err("configuration is not a bounded regular file".into());
    }
    let effective = config::load(Some(selected_config.clone())).map_err(|_| {
        println!("config=invalid_or_unreadable; daemon_location=unavailable; no repair attempted");
        "configuration invalid or unreadable"
    })?;
    println!(
        "config=valid config_version={} config_hash={}",
        effective.config().config_version,
        evertrace_domain::evidence::hex(&effective.hash())
    );
    let home = env::var_os("HOME").map(PathBuf::from);
    let data_dir = resolve_data_dir(
        &effective.config().runtime.data_dir,
        home.as_deref(),
        |name| env::var_os(name),
    )?;
    for (label, path) in [
        ("data_root", data_dir.clone()),
        ("store", data_dir.join("store")),
        ("spool", data_dir.join("spool")),
        ("cas", data_dir.join("cas")),
    ] {
        print_local_metadata(label, &path, true);
    }
    println!("local_checks=metadata_only; native_content=not_checked; acceptance_a_f=not_run");
    let socket = data_dir.join("runtime/evertraced-v1.sock");
    if let Some(refresh) = refresh_host {
        let (result, is_agy) = match refresh {
            RefreshHostSpec::Registered(target) => {
                let is_agy = target == HostTarget::Agy;
                daemon_client::explain_host_check(is_agy);
                let host_config_override = if is_agy
                    && let Some(agy_env) =
                        env::var_os("EVERTRACE_AGY_HOME").filter(|value| !value.is_empty())
                {
                    let home_dir = home.as_deref().ok_or("Host home unavailable")?;
                    let gemini_dir = evertrace_agy::capabilities::agy_gemini_dir_from_env(
                        home_dir,
                        Some(&agy_env),
                    )?;
                    Some(install::agy_mcp_config_path(&gemini_dir.join("config")))
                } else {
                    None
                };
                let result = daemon_client::run_registered_host_canary(
                    &socket,
                    target.registered_host_id(),
                    host_config_override.as_deref(),
                )
                .await?;
                (result, is_agy)
            }
            RefreshHostSpec::Executable { host, executable } => {
                let home_dir = home.as_deref().ok_or("Host home unavailable")?;
                let homes = install::resolve_host_homes(
                    home_dir,
                    env::var_os("CODEX_HOME").as_deref(),
                    env::var_os("PI_CODING_AGENT_DIR").as_deref(),
                    env::var_os("EVERTRACE_AGY_HOME").as_deref(),
                )?;
                let target =
                    resolve_refresh_target(host, &executable, &data_dir, &selected_config, &homes);
                let is_agy = target == HostTarget::Agy;
                daemon_client::explain_host_check(is_agy);
                let host_config = install::host_config_path(&homes, target)?;
                let result =
                    daemon_client::run_host_canary(&socket, &executable, &host_config).await?;
                (result, is_agy)
            }
        };
        print_canary(&result, is_agy);
    }
    let health = daemon_client::health(&socket).await.map_err(|_| {
        println!("daemon=unavailable; protocol=unavailable; current_diagnostics=unavailable; local checks retained");
        "daemon unavailable"
    })?;
    let (diagnostics, registered_hosts) = daemon_client::system_diagnostics(&socket).await?;
    match &diagnostics.host {
        Some(result) => print_canary(result, false),
        None => println!("host_canary=not_run: no current observation in this daemon"),
    }
    for host in &registered_hosts {
        println!(
            "registered_host={} label={} wiring_verified={}",
            host.host_id, host.label, host.wiring_verified
        );
    }
    println!("refresh: evertrace --doctor --refresh-host [--host codex|pi|agy] [/absolute/host]");
    println!(
        "protocol_version={} mode={:?} config_version={} config_hash={} algorithm_revision={}",
        health.protocol_version,
        health.mode,
        health.config_version,
        health.effective_config_hash,
        health.algorithm_revision
    );
    println!(
        "diagnostics_config_hash={} observed_at_us={}; carriers are not an atomic snapshot",
        diagnostics.config_hash, diagnostics.observed_at_us
    );
    for (name, table) in ["journal", "objects", "relations", "search"]
        .into_iter()
        .zip(&diagnostics.tables)
    {
        println!(
            "{name}: schema={:?} version={:?} checkpoint={:?}",
            table.schema_matches, table.version, table.checkpoint
        );
    }
    for check in &diagnostics.checks {
        println!(
            "{}={:?} recorded={:?} limit={:?} remaining={:?}",
            check.name,
            check.state,
            check.count,
            check.limit,
            check
                .limit
                .zip(check.count)
                .map(|(limit, count)| limit.saturating_sub(count))
        );
    }
    println!(
        "metadata is not content integrity; failed jobs/backup counts are historical, not current global failure; daily usage is recorded usage, not next-request eligibility"
    );
    Ok(())
}

fn resolve_refresh_target(
    host: Option<HostTarget>,
    executable: &Path,
    data_dir: &Path,
    config_path: &Path,
    homes: &install::HostHomeRoots,
) -> HostTarget {
    if let Some(target) = host {
        return target;
    }
    let codex_matches = install::host_config_path(homes, HostTarget::Codex)
        .ok()
        .is_some_and(|codex_config| {
            evertrace_codex::install::inventory_wiring_locators(
                data_dir,
                config_path,
                &codex_config,
            )
            .is_ok_and(|(_, exe)| exe == executable)
        });
    let pi_matches = install::host_config_path(homes, HostTarget::Pi)
        .ok()
        .is_some_and(|pi_config| {
            evertrace_pi::install::inventory_wiring_locators(data_dir, config_path, &pi_config)
                .is_ok_and(|(_, exe)| exe == executable)
        });
    let agy_matches = install::host_config_path(homes, HostTarget::Agy)
        .ok()
        .is_some_and(|agy_config| {
            evertrace_agy::install::inventory_wiring_locators(data_dir, config_path, &agy_config)
                .is_ok_and(|(_, exe)| {
                    exe == executable
                        || evertrace_codex::install::current_uid().is_ok_and(|uid| {
                            evertrace_agy::capabilities::is_agy_managed_language_server_match(
                                &exe, executable, uid,
                            )
                        })
                })
        });
    match (codex_matches, pi_matches, agy_matches) {
        (true, false, false) => HostTarget::Codex,
        (false, true, false) => HostTarget::Pi,
        (false, false, true) => HostTarget::Agy,
        _ => install::detect_host_target(executable, homes, None).unwrap_or(HostTarget::Codex),
    }
}

fn print_local_metadata(label: &str, path: &Path, directory: bool) {
    match std::fs::symlink_metadata(path) {
        Ok(value) => println!(
            "{label}_metadata: expected_type={} private={} uid={} (local metadata only)",
            if directory {
                value.is_dir()
            } else {
                value.is_file()
            },
            value.mode() & 0o077 == 0,
            value.uid()
        ),
        Err(_) => println!("{label}_metadata=unavailable"),
    }
}
