mod admin;
mod backup;
mod companion;
mod config;
mod daemon;
mod doctor;
mod export;
mod install;
mod mcp;
mod restore;
mod web;

use std::error::Error;

use crate::args::{Args, Command};

pub async fn run(args: Args) -> Result<(), Box<dyn Error>> {
    match args.command {
        Command::Help => {
            println!("{}", crate::args::usage());
            Ok(())
        }
        Command::ConfigCheck => config::check(args.config),
        Command::Daemon { maintenance } => daemon::run(args.config, maintenance).await,
        Command::ConfigShowEffective => config::show_effective(args.config),
        Command::ConfigReload { socket } => config::reload(args.config, socket).await,
        Command::Doctor { refresh_host } => doctor::run(args.config, refresh_host).await,
        Command::Upgrade => restore::upgrade(args.config).await,
        Command::Compact => restore::compact(args.config).await,
        Command::Install {
            host,
            host_executable,
            live_canary,
        } => install::run_install(args.config, host, host_executable, live_canary).await,
        Command::Uninstall { host } => install::run_uninstall(args.config, host).await,
        Command::BackupCreate => backup::run(args.config, None).await,
        Command::Export { refs } => export::run(args.config, refs).await,
        Command::BackupVerify { backup_job_id } => {
            backup::run(args.config, Some(backup_job_id)).await
        }
        Command::Restore { backup } => restore::run(args.config, backup).await,
        Command::Mcp { host_locator } => mcp::run(args.config, host_locator).await,
        Command::Web { port } => web::run(args.config, port).await,
        Command::AdminSession { action, session_id } => {
            admin::run(args.config, action, session_id).await
        }
        Command::AdminRepository {
            action,
            repository_id,
            expected_revision,
            worktree_id,
            inventory_ref,
        } => {
            admin::repository(
                args.config,
                action,
                repository_id,
                expected_revision,
                worktree_id,
                inventory_ref,
            )
            .await
        }
        Command::DeepDream { repository_id } => admin::deep_dream(args.config, repository_id).await,
    }
}
