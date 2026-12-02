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
    // The package source is the explicit sibling of this running installation,
    // never PATH resolution or an executable recovered from the backup.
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
