use std::{env, error::Error, path::PathBuf};

pub async fn upgrade(config: Option<PathBuf>) -> Result<(), Box<dyn Error>> {
    let config_path = std::path::absolute(crate::resolve_config_path(config)?)?;
    let effective = super::config::load(Some(config_path.clone()))?;
    let home = env::var_os("HOME").map(PathBuf::from);
    let data_dir = evertrace_protocol::resolve_data_dir(
        &effective.config().runtime.data_dir,
        home.as_deref(),
        |name| env::var_os(name),
    )?;
    println!("scope=native_store");
    let canonical = evertrace_store::connection::native_root(&data_dir);
    if !canonical.exists() {
        println!("upgrade=noop reason=empty_store");
    } else {
        let writer = evertrace_store::JournalWriter::open(&data_dir).await?;
        drop(writer);
        evertrace_store::restore::verify_package_native(&canonical, &data_dir.join("cas")).await?;
        println!("upgrade=noop profile=L0002");
    }
    Ok(())
}

pub async fn compact(config: Option<PathBuf>) -> Result<(), Box<dyn Error>> {
    let config_path = std::path::absolute(crate::resolve_config_path(config)?)?;
    let effective = super::config::load(Some(config_path))?;
    let home = env::var_os("HOME").map(PathBuf::from);
    let data_dir = evertrace_protocol::resolve_data_dir(
        &effective.config().runtime.data_dir,
        home.as_deref(),
        |name| env::var_os(name),
    )?;
    let summary = evertrace_store::compact_externalized_sessions(&data_dir).await?;
    println!("scope=native_store");
    println!("before_events={}", summary.before_events);
    println!("after_events={}", summary.after_events);
    println!(
        "coalesced_noise_receipts={}",
        summary.coalesced_noise_receipts
    );
    println!("externalized_receipts={}", summary.externalized_receipts);
    println!("stripped_surfaces={}", summary.stripped_surfaces);
    println!(
        "dropped_orphan_normalizations={}",
        summary.dropped_orphan_normalizations
    );
    println!(
        "dropped_legacy_hook_receipts={}",
        summary.dropped_legacy_hook_receipts
    );
    println!(
        "dropped_orphan_normalization_jobs={}",
        summary.dropped_orphan_normalization_jobs
    );
    println!("deleted_cas_blobs={}", summary.deleted_cas_blobs);
    println!("deleted_cas_bytes={}", summary.deleted_cas_bytes);
    println!("before_sqlite_bytes={}", summary.before_sqlite_bytes);
    println!("after_sqlite_bytes={}", summary.after_sqlite_bytes);
    Ok(())
}

pub async fn run(config: Option<PathBuf>, backup: PathBuf) -> Result<(), Box<dyn Error>> {
    let config_path = std::path::absolute(crate::resolve_config_path(config)?)?;
    let backup = std::path::absolute(backup)?;
    let effective = super::config::load(Some(config_path.clone()))?;
    let home = env::var_os("HOME").map(PathBuf::from);
    let data_dir = evertrace_protocol::resolve_data_dir(
        &effective.config().runtime.data_dir,
        home.as_deref(),
        |name| env::var_os(name),
    )?;
    let executable = env::current_exe()?;
    let hook = executable
        .parent()
        .ok_or("invalid installation directory")?
        .join("evertrace-hook");
    match evertrace_engine::maintenance::restore_offline(
        &data_dir,
        &config_path,
        &backup,
        &hook,
        effective.hash(),
    )
    .await?
    {
        evertrace_engine::maintenance::OfflineRestoreOutcome::Historical { directory } => {
            println!(
                "historical_only={} reason=current_deletion_ledger_unavailable",
                directory.display()
            );
        }
        evertrace_engine::maintenance::OfflineRestoreOutcome::Activated(result) => {
            println!(
                "restored={} previous_root={}",
                data_dir.display(),
                result.rollback_root.display()
            );
            if let Some(path) = result.retained_config_backup {
                println!("retained_config_backup={}", path.display());
            }
            if let Some(path) = result.retained_candidate_fence {
                println!("retained_candidate_fence={}", path.display());
            }
        }
    }
    Ok(())
}
