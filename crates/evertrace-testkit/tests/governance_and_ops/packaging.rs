use std::{
    fs,
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    process::{Command, Stdio},
};

use evertrace_capture::{DurableSpool, RuntimeSnapshot};
use evertrace_codex::install::ManagedInstallPaths;
use evertrace_domain::{
    config::EffectiveConfig,
    evidence::{CaptureCompleteness, CorrelationAdmission, IdentityStrength},
};
use evertrace_engine::{EvidenceIngestor, maintenance::install_offline, spawn_writer};
use evertrace_store::{JournalPayload, JournalWriter};
use tempfile::TempDir;

fn fixture() -> (TempDir, ManagedInstallPaths, EffectiveConfig) {
    let root = TempDir::new().unwrap();
    let package = evertrace_testkit::harness::package_bin_dir();
    let data = root.path().join("data");
    let default = EffectiveConfig::default();
    let source = default
        .to_toml()
        .unwrap()
        .replace(&default.config().runtime.data_dir, data.to_str().unwrap());
    let config = EffectiveConfig::parse_toml(&source).unwrap();
    let config_path = root.path().join("evertrace.toml");
    fs::write(&config_path, source).unwrap();
    fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600)).unwrap();
    let host_executable = root.path().join("codex-probe");
    fs::write(&host_executable, "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'codex-cli 0.1.0'; else echo 'hooks experimental true'; fi\n").unwrap();
    fs::set_permissions(&host_executable, fs::Permissions::from_mode(0o700)).unwrap();
    evertrace_codex::probe_install_host(&host_executable, root.path())
        .expect("isolated host probe");
    let paths = ManagedInstallPaths {
        data_root: data,
        host_config: root.path().join("codex/config.toml"),
        unit: root.path().join("systemd/evertraced.service"),
        config: config_path,
        cli: package.join("evertrace"),
        mcp: package.join("evertrace-mcp"),
        hook: package.join("evertrace-hook"),
        daemon: package.join("evertraced"),
        systemctl: root.path().join("systemctl"),
        host_executable,
    };
    (root, paths, config)
}

#[test]
fn cli_help_succeeds_without_config_or_daemon_and_lists_available_commands() {
    let (root, paths, _) = fixture();
    for help in ["--help"] {
        for explicit in [false, true] {
            let mut command = Command::new(&paths.cli);
            command.env_clear();
            if explicit {
                command
                    .arg("--config")
                    .arg(root.path().join("missing.toml"));
            }
            let output = command.arg(help).output().unwrap();
            assert!(output.status.success(), "{output:?}");
            assert!(output.stderr.is_empty(), "{output:?}");
            let text = String::from_utf8(output.stdout).unwrap();
            for entry in [
                "--daemon [--maintenance]",
                "--web [--port PORT]",
                "--doctor [--refresh-host",
                "--config-check",
                "--config-show",
                "--config-reload [--socket",
                "--install HOST_EXECUTABLE",
                "--uninstall",
                "--upgrade",
                "--backup create",
                "--backup verify BACKUP_JOB_ID",
                "--export OBJECT_REF",
                "--restore BACKUP_PATH",
                "--mcp [--host-executable",
                "--host-config",
                "--admin session",
                "--admin repository",
            ] {
                assert!(text.contains(entry), "missing {entry}: {text}");
            }
            assert!(!text.contains("--tui"), "retired --tui in usage: {text}");
        }
    }
    for retired in [vec!["--tui"], vec!["tui"]] {
        let output = Command::new(&paths.cli)
            .env_clear()
            .args(&retired)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{retired:?} should fail");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains("--web"), "{stderr}");
    }
    assert!(!paths.data_root.exists());
}

#[tokio::test]
async fn default_config_uses_home_dot_evertrace_and_preserves_explicit_overrides() {
    use std::time::{Duration, Instant};

    let (root, paths, initial) = fixture();
    let mut config = initial.config().clone();
    config.llm.enabled = false;
    let config_dir = root.path().join(".evertrace");
    fs::create_dir(&config_dir).unwrap();
    fs::write(
        config_dir.join("config.toml"),
        EffectiveConfig::new(config).unwrap().to_toml().unwrap(),
    )
    .unwrap();
    let xdg = root.path().join("xdg");
    fs::create_dir_all(xdg.join("evertrace")).unwrap();
    fs::write(xdg.join("evertrace/config.toml"), "invalid = [").unwrap();
    let mut cli = Command::new(&paths.cli);
    cli.env_clear()
        .env("HOME", root.path())
        .env("XDG_CONFIG_HOME", &xdg);
    let output = cli.args(["--config-check"]).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let output = cli
        .env("EVERTRACE_CONFIG", root.path().join("missing.toml"))
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "an explicit environment override must be honored"
    );
    let output = Command::new(&paths.cli)
        .env_clear()
        .env("EVERTRACE_CONFIG", root.path().join("missing.toml"))
        .arg("--config")
        .arg(&paths.config)
        .arg("--config-check")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");

    struct Daemon(std::process::Child);
    impl Drop for Daemon {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut daemon = Daemon(
        Command::new(&paths.daemon)
            .env_clear()
            .env("HOME", root.path())
            .env("XDG_CONFIG_HOME", &xdg)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let socket = paths.data_root.join("runtime/evertraced-v1.sock");
    let deadline = Instant::now() + Duration::from_secs(15);
    while !package_health(socket.clone()).await {
        assert!(Instant::now() < deadline && daemon.0.try_wait().unwrap().is_none());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn cli_backup_queues_real_daemon_jobs_and_reports_completion_separately() {
    use evertrace_domain::ids::{JobId, RequestId};
    use evertrace_protocol::{
        LocalClient,
        command::Command as Rpc,
        dto::{ClientKind, HumanGovernanceRequest, HumanGovernanceResponse, HumanReadRequest},
        error::{ErrorCode, ProtocolError},
        response::Response,
    };
    use std::time::{Duration, Instant};

    let (root, paths, _) = fixture();
    let missing_backup = JobId::new_v7().to_string();
    for args in [
        vec!["--backup", "create"],
        vec!["--backup", "verify", &missing_backup],
    ] {
        let output = Command::new(&paths.cli)
            .env_clear()
            .arg("--config")
            .arg(&paths.config)
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
    }
    assert!(
        !paths.data_root.exists(),
        "offline CLI must not open a store"
    );

    struct Daemon(std::process::Child);
    impl Drop for Daemon {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut daemon = Daemon(
        Command::new(&paths.daemon)
            .env_clear()
            .arg("--config")
            .arg(&paths.config)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(fs::File::create(root.path().join("backup-daemon.log")).unwrap())
            .spawn()
            .unwrap(),
    );
    let socket = paths.data_root.join("runtime/evertraced-v1.sock");
    let deadline = Instant::now() + Duration::from_secs(30);
    while !package_health(socket.clone()).await {
        assert!(Instant::now() < deadline && daemon.0.try_wait().unwrap().is_none());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let mut client = LocalClient::connect(
        &socket,
        "s34-backup-cli",
        ClientKind::Cli,
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    let mut backup_id = String::new();
    for phase in 0..3 {
        let mut command = Command::new(&paths.cli);
        command.env_clear().arg("--config").arg(&paths.config);
        match phase {
            0 => {
                command.args(["--backup", "create"]);
            }
            1 => {
                command.args(["--backup", "verify"]).arg(&backup_id);
            }
            _ => {
                command.args(["--backup", "verify"]).arg(&missing_backup);
            }
        }
        let output = command.output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["status"], "queued");
        assert!(
            String::from_utf8(output.stderr)
                .unwrap()
                .contains("completion has not been checked")
        );
        let job_id = result["job_id"].as_str().unwrap();
        assert!(job_id.parse::<JobId>().is_ok());
        assert!(result["audit_event_ref"].as_str().is_some());
        if phase == 0 {
            backup_id = job_id.to_owned();
        }

        let deadline = Instant::now() + Duration::from_secs(60);
        let mut delay = Duration::from_millis(100);
        let job: evertrace_store::DurableJob = loop {
            assert!(Instant::now() < deadline && daemon.0.try_wait().unwrap().is_none());
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(Duration::from_secs(1));
            let parsed_job_id = job_id.parse().unwrap();
            let response = client
                .request(
                    RequestId::new_v7(),
                    Rpc::HumanGovernance(HumanGovernanceRequest::Read {
                        request: HumanReadRequest::Jobs {
                            query: Box::new(evertrace_domain::query::JobsReadQuery {
                                expected_frontier: None,
                                expected_data_identity: None,
                                after: None,
                                job_id: Some(parsed_job_id),
                                limit: 1,
                            }),
                        },
                    }),
                )
                .await;
            let response = match response {
                Err(ProtocolError::Wire(ErrorCode::MaintenanceMode)) => continue,
                other => other.unwrap(),
            };
            if let Response::HumanGovernance(HumanGovernanceResponse::Jobs { page }) = response
                && let Some(row) = page.records.first()
            {
                let job: evertrace_store::DurableJob = serde_json::from_value(row.clone()).unwrap();
                if matches!(
                    job.state,
                    evertrace_store::JobStatus::Succeeded | evertrace_store::JobStatus::Failed
                ) {
                    if phase == 2 {
                        assert!(page.result.is_none());
                    } else {
                        assert!(matches!(
                            page.result,
                            Some(evertrace_domain::query::JobReadResult::Backup { verify_job, .. })
                            if verify_job == (phase != 0)
                        ));
                    }
                    break job;
                }
            }
        };
        assert_eq!(job.job_id.to_string(), job_id);
        if phase == 2 {
            assert_eq!(job.state, evertrace_store::JobStatus::Failed);
            assert_eq!(
                job.terminal.as_ref().map(|t| t.reason),
                Some(evertrace_store::JobTerminalReason::SourceUnavailable)
            );
            assert!(
                job.terminal
                    .as_ref()
                    .and_then(|t| t.result_ref.as_ref())
                    .is_none()
            );
        } else {
            assert_eq!(job.state, evertrace_store::JobStatus::Succeeded);
            assert_eq!(
                job.terminal.as_ref().map(|t| t.reason),
                Some(evertrace_store::JobTerminalReason::Completed)
            );
            assert_eq!(
                job.terminal.as_ref().and_then(|t| t.result_ref.as_deref()),
                Some(backup_id.as_str())
            );
            assert!(
                paths
                    .data_root
                    .join("backups")
                    .join(format!("backup-{backup_id}"))
                    .join("manifest.json")
                    .is_file()
            );
        }
    }
}

#[tokio::test]
async fn protected_export_cli_and_system_publish_complete_cas() {
    use evertrace_domain::ids::RequestId;
    use evertrace_protocol::{
        command::Command as Rpc,
        dto::{
            ClientKind, HumanExportSelection, HumanExportStatus, HumanGovernanceRequest,
            HumanGovernanceResponse, HumanReadRequest,
        },
        response::Response,
    };
    use std::time::Duration;
    let (_root, paths, initial) = fixture();
    let mut settings = initial.config().clone();
    settings.capture.preview_bytes = 256;
    settings.capture.inline_payload_bytes = 1024;
    fs::write(
        &paths.config,
        EffectiveConfig::new(settings).unwrap().to_toml().unwrap(),
    )
    .unwrap();
    install_offline(&paths, false).unwrap();
    let secret = "sk-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuv";
    let text = format!(
        "{} token={secret} export-tail",
        "complete protected export ".repeat(4000)
    );
    let native = serde_json::json!({"cwd":paths.data_root,"hook_event_name":"PreToolUse","model":"test","permission_mode":"default","session_id":"export-source","tool_input":{"command":text},"tool_name":"Bash","tool_use_id":"one","transcript_path":null,"turn_id":"one"});
    invoke_capture(&paths, &serde_json::to_vec(&native).unwrap());
    struct Daemon(std::process::Child);
    impl Drop for Daemon {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut daemon = Daemon(
        Command::new(&paths.daemon)
            .arg("--config")
            .arg(&paths.config)
            .env_clear()
            .env("HOME", paths.data_root.parent().unwrap())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let socket = paths.data_root.join("runtime/evertraced-v1.sock");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !package_health(socket.clone()).await {
        assert!(tokio::time::Instant::now() < deadline && daemon.0.try_wait().unwrap().is_none());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let mut client = evertrace_protocol::LocalClient::connect(
        &socket,
        "export-test",
        ClientKind::Cli,
        Duration::from_secs(35),
    )
    .await
    .unwrap();
    let (stable_key, revision_ref) = loop {
        if let Ok(store) = evertrace_store::StoreReadHandle::open_read_only(&paths.data_root).await
            && let Ok(rows) = store.journal_rows().await
            && let Some(receipt) = rows.iter().find_map(|row| match row.payload().ok()? {
                JournalPayload::SourceReceiptRecorded(receipt) => Some(receipt),
                _ => None,
            })
        {
            break (
                format!(
                    "object:evidence:source_receipt:{}",
                    receipt.source_receipt_id
                ),
                receipt.source_receipt_id.to_string(),
            );
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let mut protected_text = String::new();
    let mut offset = 0;
    loop {
        let Response::HumanGovernance(HumanGovernanceResponse::SourceWindow { page }) = client
            .request(
                RequestId::new_v7(),
                Rpc::HumanGovernance(HumanGovernanceRequest::Read {
                    request: HumanReadRequest::ReadExact {
                        query: Box::new(evertrace_domain::query::ExactReadQuery::SourceText(
                            evertrace_domain::query::ExactSourceTextQuery {
                                field: evertrace_domain::query::SourceTextField::Protected,
                                reference: evertrace_domain::query::HumanRevisionRef {
                                    stable_key: stable_key.clone(),
                                    revision_ref: revision_ref.clone(),
                                },
                                range: Some(evertrace_domain::query::ExactUtf8Range {
                                    offset,
                                    length: 8192,
                                }),
                                expected_data_identity: None,
                                expected_source: None,
                            },
                        )),
                    },
                }),
            )
            .await
            .unwrap()
        else {
            panic!("protected source window")
        };
        assert_eq!(
            page.content_state,
            evertrace_domain::query::HumanContentState::Ready
        );
        let window = page.window.unwrap();
        assert_eq!(window.start, offset);
        assert!(window.end > offset);
        protected_text.push_str(&window.text);
        offset = window.end;
        if offset == window.total_bytes {
            break;
        }
    }
    assert!(protected_text.len() > 65_536);
    assert!(!protected_text.contains(secret));
    let output = Command::new(&paths.cli)
        .arg("--config")
        .arg(&paths.config)
        .arg("--export")
        .arg(&stable_key)
        .env_clear()
        .env("HOME", paths.data_root.parent().unwrap())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let cli_result: evertrace_protocol::dto::HumanExportResult =
        serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(cli_result.status, HumanExportStatus::Published);
    let verify = |result: &evertrace_protocol::dto::HumanExportResult| {
        let directory = std::path::Path::new(result.path.as_ref().unwrap());
        assert!(directory.starts_with(paths.data_root.join("exports")));
        assert_eq!(
            fs::metadata(directory).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let file = directory.join("01-object.md");
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let document = fs::read_to_string(file).unwrap();
        assert!(document.contains(&protected_text));
        assert!(document.contains("export-tail"));
        assert!(!document.contains(secret));
        assert_eq!(document.len() as u64, result.total_bytes);
        assert_eq!(fs::read_dir(directory).unwrap().count(), 1);
    };
    verify(&cli_result);
    let request = HumanGovernanceRequest::Export {
        selections: vec![HumanExportSelection {
            object_ref: stable_key,
            expected_revision_ref: Some(revision_ref),
        }],
    };
    let Response::HumanGovernance(HumanGovernanceResponse::Export {
        result: daemon_result,
    }) = client
        .request(RequestId::new_v7(), Rpc::HumanGovernance(request.clone()))
        .await
        .unwrap()
    else {
        panic!("export");
    };
    assert_eq!(daemon_result.status, HumanExportStatus::Published);
    assert_ne!(daemon_result.path, cli_result.path);
    verify(&daemon_result);
    let cas = evertrace_capture::CasStore::open_existing(paths.data_root.join("cas")).unwrap();
    let digest = evertrace_capture::CasDigest::for_protected_bytes(protected_text.as_bytes());
    assert_eq!(cas.read(&digest).unwrap(), protected_text.as_bytes());
    fs::write(cas.blob_path(&digest), b"corrupt").unwrap();
    let Response::HumanGovernance(HumanGovernanceResponse::Export { result }) = client
        .request(RequestId::new_v7(), Rpc::HumanGovernance(request))
        .await
        .unwrap()
    else {
        panic!("export");
    };
    assert_eq!(result.status, HumanExportStatus::Failed);
    assert!(result.path.is_none());
    assert_eq!(
        fs::read_dir(paths.data_root.join("exports"))
            .unwrap()
            .count(),
        2
    );
}

#[tokio::test]
async fn strict_reload_keeps_last_good_and_withdraws_whole_pending_config() {
    use evertrace_engine::{
        ConfigReloadOutcome, ConfigReloadService, ConfigReloadSource, EngineService, RuntimeMode,
    };
    use std::sync::Arc;
    let (_root, paths, initial) = fixture();
    fs::create_dir(&paths.data_root).unwrap();
    fs::set_permissions(&paths.data_root, fs::Permissions::from_mode(0o700)).unwrap();
    let source = initial.to_toml().unwrap();
    let engine = Arc::new(EngineService::from_toml(&source, RuntimeMode::Normal).unwrap());
    let writer = JournalWriter::open(&paths.data_root).await.unwrap();
    let (handle, task) = spawn_writer(writer, 16).unwrap();
    let reload = ConfigReloadService::new(
        Arc::clone(&engine),
        handle.clone(),
        paths.data_root.clone(),
        paths.config.clone(),
    )
    .unwrap();
    let startup = reload.initialize_runtime().await.unwrap();
    let old_operation = reload.admit().await.unwrap();
    let hot = source.replace("get_token_budget = 1200", "get_token_budget = 17");
    assert_ne!(hot, source);
    fs::write(&paths.config, &hot).unwrap();
    let applied = reload.reload(ConfigReloadSource::Cli).await.unwrap();
    assert_eq!(applied.outcome, ConfigReloadOutcome::Applied);
    assert_eq!(old_operation.hash(), initial.hash());
    assert_ne!(reload.admit().await.unwrap().hash(), old_operation.hash());
    let runtime = RuntimeSnapshot::load(&RuntimeSnapshot::snapshot_path(&paths.data_root)).unwrap();
    assert_eq!(runtime.generation, startup.generation);
    assert_eq!(runtime.recovery_gate, startup.recovery_gate);
    assert_eq!(runtime.effective_config_hash, applied.active_hash);
    let mixed = hot.replace(
        paths.data_root.to_str().unwrap(),
        paths.data_root.join("other").to_str().unwrap(),
    );
    fs::write(&paths.config, mixed).unwrap();
    let pending = reload.reload(ConfigReloadSource::Cli).await.unwrap();
    assert_eq!(pending.outcome, ConfigReloadOutcome::RestartRequired);
    assert_eq!(pending.active_hash, applied.active_hash);
    assert!(pending.pending_hash.is_some());
    fs::write(&paths.config, "invalid[").unwrap();
    let rejected = reload.reload(ConfigReloadSource::Cli).await.unwrap();
    assert_eq!(rejected.outcome, ConfigReloadOutcome::Rejected);
    assert_eq!(rejected.active_hash, applied.active_hash);
    assert_eq!(rejected.pending_hash, None);
    fs::write(&paths.config, &source).unwrap();
    reload.watch_once().await.unwrap();
    assert_eq!(reload.admit().await.unwrap().hash(), initial.hash());
    let (_, file_hash) = reload.read_editable().unwrap();
    let external = format!("{source}\n# concurrent owner edit\n");
    fs::write(&paths.config, &external).unwrap();
    assert!(
        reload
            .write_optimistic_with_source(&hot, &file_hash, ConfigReloadSource::Cli, None)
            .await
            .is_err()
    );
    assert_eq!(fs::read_to_string(&paths.config).unwrap(), external);
    let (_, fresh_hash) = reload.read_editable().unwrap();
    let edited = format!("{hot}\n# concurrent owner edit\n");
    assert_eq!(
        reload
            .write_optimistic_with_source(&edited, &fresh_hash, ConfigReloadSource::Cli, None)
            .await
            .unwrap()
            .outcome,
        ConfigReloadOutcome::Applied
    );
    assert_eq!(fs::read_to_string(&paths.config).unwrap(), edited);
    fs::write(&paths.config, &source).unwrap();
    let applied_restore = reload.reload(ConfigReloadSource::Cli).await.unwrap();
    assert_eq!(applied_restore.outcome, ConfigReloadOutcome::Applied);
    assert_eq!(reload.admit().await.unwrap().hash(), initial.hash());
    reload.reload(ConfigReloadSource::Cli).await.unwrap();
    let incremental = handle.project().await.unwrap();
    handle.shutdown().await.unwrap();
    task.await.unwrap().unwrap();
    let reopened = JournalWriter::open(&paths.data_root).await.unwrap();
    let full = reopened.full_projection().await.unwrap();
    for id in ["runtime:config:current", "runtime:config:attempt"] {
        assert_eq!(
            incremental.rows.iter().find(|row| row.row_id == id),
            full.rows.iter().find(|row| row.row_id == id)
        );
    }
}

#[tokio::test]
async fn strict_reload_config_transport_and_dynamic_log_callsite() {
    use evertrace_protocol::{command::Command as Rpc, dto::ClientKind, response::Response};
    use std::time::{Duration, Instant};
    let (root, paths, initial) = fixture();
    let log_path = root.path().join("daemon.log");
    struct Daemon(std::process::Child);
    impl Drop for Daemon {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut daemon = Daemon(
        Command::new(&paths.daemon)
            .arg("--config")
            .arg(&paths.config)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(fs::File::create(&log_path).unwrap())
            .spawn()
            .unwrap(),
    );
    let socket = paths.data_root.join("runtime/evertraced-v1.sock");
    let deadline = Instant::now() + Duration::from_secs(15);
    while !package_health(socket.clone()).await {
        assert!(Instant::now() < deadline && daemon.0.try_wait().unwrap().is_none());
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let mut client = evertrace_protocol::LocalClient::connect(
        &socket,
        "reload-test",
        ClientKind::Cli,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    for level in ["error", "info", "error"] {
        let Response::ConfigDocument(document) = client
            .request(evertrace_domain::ids::RequestId::new_v7(), Rpc::ConfigRead)
            .await
            .unwrap()
        else {
            panic!("config read")
        };
        let source = initial
            .to_toml()
            .unwrap()
            .replace("log_level = \"info\"", &format!("log_level = \"{level}\""));
        let Response::ConfigReload(result) = client
            .request(
                evertrace_domain::ids::RequestId::new_v7(),
                Rpc::ConfigWrite(evertrace_protocol::command::ConfigWriteCommand {
                    source,
                    expected_file_hash: document.file_hash,
                }),
            )
            .await
            .unwrap()
        else {
            panic!("config write")
        };
        assert_eq!(
            result.outcome,
            evertrace_protocol::dto::ConfigReloadOutcome::Applied
        );
    }
    assert_eq!(
        fs::read_to_string(&log_path)
            .unwrap()
            .matches("configuration result")
            .count(),
        1
    );
    fs::write(&paths.config, "invalid[").unwrap();
    let output = Command::new(&paths.cli)
        .args(["--config-reload", "--socket"])
        .arg(&socket)
        .env_clear()
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("Rejected"));
    fs::write(&paths.config, initial.to_toml().unwrap()).unwrap();
    client
        .request(
            evertrace_domain::ids::RequestId::new_v7(),
            Rpc::ConfigReload,
        )
        .await
        .unwrap();
    fs::write(&paths.config, "invalid[").unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !fs::read_to_string(&log_path)
        .unwrap()
        .contains("configuration watch rejected")
    {
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert_eq!(
        fs::read_to_string(&log_path)
            .unwrap()
            .matches("configuration watch rejected")
            .count(),
        1
    );
    assert!(package_health(socket).await);
}

#[tokio::test]
async fn mcp_output_budgets_are_consumed_by_the_running_daemon() {
    use evertrace_domain::{
        ids::{CommandId, RepositoryId},
        repository::{FilesystemIdentity, GitObjectFormat, PathObservation, RepositoryInstance},
        semantic::{
            ApplicabilityExpr, AtomDraft, AtomKind, AtomProvenance, AtomScope, AtomValue,
            ConstraintExpr, ConstraintField, EpistemicStatus, ValidityInterval,
        },
    };
    use evertrace_engine::semantic::{AtomAuthorityBasis, AtomMaterialization, materialize_atom};
    use evertrace_protocol::{
        LocalClient,
        command::{Command as Rpc, McpBindingIssueCommand},
        dto::ClientKind,
        mcp::{McpAction, McpToolInput},
        response::Response,
    };
    use evertrace_store::{JournalCommand, JournalEventDraft};
    use serde_json::{Value, json};
    use std::time::{Duration, Instant};
    let (_root, paths, config) = fixture();
    let repository_id = RepositoryId::new_v7();
    install_offline(&paths, false).unwrap();
    let session = "019d0000-0000-7000-8000-000000000034";
    let dated = paths
        .host_config
        .parent()
        .unwrap()
        .join("sessions/2026/09/09");
    fs::create_dir_all(&dated).unwrap();
    let transcript = dated.join(format!("rollout-2026-09-09T00-00-00-{session}.jsonl"));
    fs::write(
        &transcript,
        format!("{}\n", json!({"ordinal":0,"timestamp":"2026-09-09T00:00:00Z","type":"session_meta","payload":{"id":session,"session_id":session,"cwd":paths.data_root,"originator":"codex_cli_rs","model_provider":"test","git":null}})),
    )
    .unwrap();
    let installed_host = fs::read_to_string(&paths.host_config).unwrap();
    let host_trust = |level: &str| {
        format!(
            "{installed_host}\n[projects.{}]\ntrust_level = \"{level}\"\n",
            serde_json::to_string(paths.data_root.to_str().unwrap()).unwrap()
        )
    };
    fs::write(&paths.host_config, host_trust("trusted")).unwrap();
    let budget_native = json!({
        "cwd": paths.data_root,
        "hook_event_name": "PreToolUse",
        "model": "test",
        "permission_mode": "default",
        "session_id": "budget-session",
        "tool_input": {"command": "echo budgetneedle ".repeat(2500)},
        "tool_name": "Bash",
        "tool_use_id": "budget-tool",
        "transcript_path": null,
        "turn_id": "budget-turn",
    });
    invoke_capture(&paths, &serde_json::to_vec(&budget_native).unwrap());
    let runtime = RuntimeSnapshot::load(&RuntimeSnapshot::snapshot_path(&paths.data_root)).unwrap();
    let (mut spool, _) =
        DurableSpool::open(runtime.spool_dir.clone(), runtime.spool_limits().unwrap()).unwrap();
    spool.seal_active(runtime.generation).unwrap();
    drop(spool);
    let (handle, actor) = spawn_writer(
        evertrace_engine::open_writer(&paths.data_root)
            .await
            .unwrap(),
        8,
    )
    .unwrap();
    EvidenceIngestor::new(runtime, handle.clone(), config.hash(), "s34-budget-v1")
        .unwrap()
        .with_operation_config(std::sync::Arc::new(config.clone()))
        .drain_once()
        .await
        .unwrap();
    let snapshot = handle.project().await.unwrap();
    let receipt_row = snapshot
        .data_rows()
        .find(|row| row.object_kind.as_deref() == Some("source_receipt"))
        .unwrap();
    assert!(receipt_row.payload_json.as_ref().unwrap().len() > 8192);
    let receipt_ref = receipt_row.object_id.clone().unwrap();
    let observation = snapshot
        .data_rows()
        .find_map(|row| {
            match serde_json::from_str::<JournalPayload>(row.payload_json.as_deref()?).ok()? {
                JournalPayload::SourceObservationRecorded(value) => {
                    Some(value.source_observation_id)
                }
                _ => None,
            }
        })
        .unwrap();
    drop(handle);
    actor.await.unwrap().unwrap();
    let path = paths.data_root.to_string_lossy().into_owned();
    let repository = RepositoryInstance {
        user_disabled: false,
        capability_state: None,
        repository_id,
        repository_revision: 1,
        predecessor_revision: None,
        current_path: path.clone(),
        path_history: vec![PathObservation {
            path,
            first_observed_at_us: 1,
            last_observed_at_us: 1,
            evidence_refs: vec!["local-test".into()],
        }],
        git_common_dir_path: Some(format!("{}/.git", paths.data_root.display())),
        common_dir_filesystem: Some(FilesystemIdentity {
            device: 1,
            inode: 1,
        }),
        object_format: Some(GitObjectFormat::Sha1),
        remote_fingerprints: Vec::new(),
        derived_from: None,
        identity_evidence_refs: vec!["local-test".into()],
        recorded_at_us: 1,
    };
    let atom = materialize_atom(
        AtomMaterialization {
            draft: AtomDraft {
                kind: AtomKind::Claim,
                epistemic_status: EpistemicStatus::Unverified,
                value: AtomValue {
                    text: "budgetneedle bounded evidence ".repeat(120),
                    subject: "budgetneedle".into(),
                    predicate: "records".into(),
                    object: None,
                    qualifiers: Vec::new(),
                    critical_revision_refs: Vec::new(),
                },
                scope: AtomScope::Repository {
                    repository_instance_id: repository_id,
                },
                applicability_expr: ApplicabilityExpr::Constraint(ConstraintExpr::Exists {
                    field: ConstraintField::Phase,
                }),
                future_cue_lifecycle_exprs: None,
                validity_interval: ValidityInterval {
                    valid_from_us: 1,
                    valid_until_us: None,
                },
                provenance: vec![AtomProvenance::AgentClaimed],
                source_observation_refs: vec![observation],
                evidence_refs: vec![observation.to_string()],
                supersedes_revision_refs: Vec::new(),
                supports_revision_refs: Vec::new(),
                contradicts_revision_refs: Vec::new(),
            },
            authority_basis: AtomAuthorityBasis::AgentInferred,
            accepted_proposal_id: None,
            accepted_proposal_revision_id: None,
            created_at_us: 1,
        },
        None,
    )
    .unwrap();
    let reference = atom.atom_id.to_string();
    let revision_reference = atom.revision_id.to_string();
    repository.validate().unwrap();
    atom.validate().unwrap();
    let mut writer = evertrace_engine::open_writer(&paths.data_root)
        .await
        .unwrap();
    for payload in [
        JournalPayload::RepositoryInstanceRecorded(Box::new(repository)),
        JournalPayload::AtomRecorded(Box::new(atom)),
    ] {
        let command = JournalCommand::new(
            CommandId::new_v7(),
            vec![JournalEventDraft::runtime(
                1,
                config.hash(),
                "s34-budget-v1",
                payload,
            )],
        )
        .unwrap();
        writer.commit(&command, 1).await.unwrap_or_else(|error| {
            panic!("{}: {error:?}", command.events()[0].payload.event_type())
        });
    }
    writer.project().await.unwrap();
    drop(writer);
    struct Daemon(std::process::Child);
    impl Drop for Daemon {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut lengths = Vec::new();
    for (search, get) in [(0, 1_200), (600, 1), (600, 1_200), (1_200, 2_400)] {
        let mut source = config.config().clone();
        source.llm.enabled = false;
        source.search.search_token_budget = search;
        source.search.get_token_budget = get;
        let desired = EffectiveConfig::new(source.clone()).unwrap();
        if (search, get) == (600, 1_200) {
            source.search.search_token_budget = 0;
            source.search.get_token_budget = 1;
        }
        fs::write(
            &paths.config,
            EffectiveConfig::new(source).unwrap().to_toml().unwrap(),
        )
        .unwrap();
        let mut daemon = Daemon(
            Command::new(&paths.daemon)
                .arg("--config")
                .arg(&paths.config)
                .env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(15);
        while !package_health(paths.data_root.join("runtime/evertraced-v1.sock")).await {
            assert!(daemon.0.try_wait().unwrap().is_none());
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let mut hook = LocalClient::connect(
            &paths.data_root.join("runtime/evertraced-v1.sock"),
            "s34-budget-test",
            ClientKind::Hook,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        let issued = hook
            .request(
                evertrace_domain::ids::RequestId::new_v7(),
                Rpc::IssueMcpBinding(McpBindingIssueCommand {
                    session_id: session.into(),
                    turn_id: "budget-turn".into(),
                    tool_use_id: "budget-read".into(),
                    agent_id: None,
                    transcript_path: Some(transcript.to_string_lossy().into_owned()),
                    bound_cwd: None,
                    original_input: McpToolInput {
                        action: McpAction::Search,
                        workspace: repository_id.to_string(),
                        input: "budgetneedle".into(),
                        refs: Vec::new(),
                    },
                    launcher_protocol_revision: 1,
                }),
            )
            .await
            .unwrap();
        assert!(matches!(issued, Response::McpBindingIssued(_)));
        if (search, get) == (600, 1_200) {
            fs::write(&paths.config, desired.to_toml().unwrap()).unwrap();
            let reloaded = Command::new(&paths.cli)
                .args(["--config-reload", "--socket"])
                .arg(paths.data_root.join("runtime/evertraced-v1.sock"))
                .env_clear()
                .output()
                .unwrap();
            assert!(
                reloaded.status.success(),
                "{}",
                String::from_utf8_lossy(&reloaded.stderr)
            );
            assert!(daemon.0.try_wait().unwrap().is_none());
        }
        let mut requests = vec![
            json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"budget-test","version":"1"}}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        ];
        for (id, action, input) in [
            (1, "search", "budgetneedle"),
            (2, "get", reference.as_str()),
            (3, "get", receipt_ref.as_str()),
        ] {
            requests.push(json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":"evertrace","arguments":{"action":action,"workspace":repository_id.to_string(),"input":input,"refs":[]}}}));
        }
        let run_mcp = || {
            let mut cli = Command::new(&paths.mcp)
                .arg("--config")
                .arg(&paths.config)
                .arg("--mcp")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut stdin = cli.stdin.take().unwrap();
            for request in &requests {
                writeln!(stdin, "{request}").unwrap();
            }
            drop(stdin);
            let output = cli.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect::<Vec<Value>>()
        };
        let messages = run_mcp();
        let mut pair = Vec::new();
        for (index, target, hard) in [(1, search, 4_800), (2, get, 9_600)] {
            let result = &messages[index]["result"]["structuredContent"];
            assert!(
                matches!(
                    result["status"].as_str(),
                    Some("ok" | "partial" | "degraded_index")
                ),
                "index={index} message={}",
                messages[index]
            );
            let bytes = serde_json::to_vec(result).unwrap().len();
            assert!(bytes <= hard);
            let items = result["items"]["evidence"].as_array().unwrap();
            if target <= 1 {
                assert!(items.is_empty() && result["truncated"] == true);
                let expected = if index == 1 {
                    &revision_reference
                } else {
                    &reference
                };
                assert!(
                    result["next_refs"]
                        .as_array()
                        .unwrap()
                        .contains(&json!(expected)),
                    "action_index={index} target={target} expected_ref={expected} actual={result}"
                );
            } else {
                assert!(!items.is_empty(), "{result}");
                for item in items {
                    assert_eq!(item["instruction_authority"], "none");
                    assert!(item["content_trust"].is_string());
                    assert!(item["object_ref"].is_string());
                }
            }
            pair.push(bytes);
        }
        lengths.push(pair);
        if get > 1 {
            let receipt_result = &messages[3]["result"]["structuredContent"];
            let items = receipt_result["items"]["evidence"].as_array().unwrap();
            assert_eq!(items.len(), 1, "{receipt_result}");
            assert_eq!(items[0]["instruction_authority"], "none");
            let text = items[0]["text"].as_str().unwrap();
            assert!(
                text.contains("cas_ref") && text.contains("protected_length"),
                "{text}"
            );
            assert!(!text.contains("source_instance_id"));
        }
        if (search, get) == (1_200, 2_400) {
            fs::write(&paths.host_config, host_trust("untrusted")).unwrap();
            let denied = run_mcp();
            for (index, status, warning) in [
                (1, "untrusted", "repository_read_restricted"),
                (2, "not_found", "source_read_restricted"),
                (3, "not_found", "source_read_restricted"),
            ] {
                let result = &denied[index]["result"]["structuredContent"];
                assert_eq!(result["status"], status, "{result}");
                assert!(
                    result["items"]["evidence"].as_array().unwrap().is_empty(),
                    "{result}"
                );
                assert!(
                    result["next_refs"].as_array().unwrap().is_empty(),
                    "{result}"
                );
                assert!(
                    result["warnings"]
                        .as_array()
                        .unwrap()
                        .contains(&json!(warning)),
                    "{result}"
                );
            }
        }
        drop(daemon);
    }
    assert!(lengths[0][0] < lengths[2][0]);
    assert!(lengths[1][1] < lengths[2][1]);
    assert!(lengths[2][0] <= lengths[3][0] && lengths[2][1] <= lengths[3][1]);
}

fn service(paths: &ManagedInstallPaths, body: &str) {
    fs::write(&paths.systemctl, format!("#!/bin/sh\nif [ \"$2\" = is-enabled ]; then echo disabled; exit 1; fi\nif [ \"$2\" = is-active ]; then echo inactive; exit 3; fi\n{body}\n")).unwrap();
    fs::set_permissions(&paths.systemctl, fs::Permissions::from_mode(0o700)).unwrap();
}

async fn package_health(socket: std::path::PathBuf) -> bool {
    evertrace_protocol::request_health(
        &socket,
        env!("CARGO_PKG_VERSION"),
        std::time::Duration::from_secs(2),
    )
    .await
    .is_ok_and(|health| health.validate())
}

#[tokio::test]
async fn daemon_routes_root_and_child_session_source_locators_to_their_own_transcripts() {
    use evertrace_domain::ids::RequestId;
    use evertrace_protocol::{
        LocalClient,
        command::{Command as Rpc, ObserveSessionSourceCommand},
        dto::ClientKind,
        response::Response,
    };
    use std::time::{Duration, Instant};

    fn git(dir: &std::path::Path, args: &[&str]) -> String {
        let output = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
            ])
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }

    let (root, paths, _) = fixture();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let codex_home = root.path().join("codex");
    let sessions = codex_home.join("sessions/2026/10/17");
    fs::create_dir_all(&sessions).unwrap();
    fs::set_permissions(&codex_home, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&sessions, fs::Permissions::from_mode(0o700)).unwrap();
    let workspace = root.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    git(&workspace, &["init", "-q", "-b", "main"]);
    git(
        &workspace,
        &["commit", "--allow-empty", "-qm", "source locator"],
    );
    let workspace = fs::canonicalize(workspace).unwrap();
    let head = git(&workspace, &["rev-parse", "HEAD"]);
    fs::write(
        paths.host_config.parent().unwrap().join("config.toml"),
        format!(
            "[projects.{}]\ntrust_level = \"trusted\"\n",
            serde_json::to_string(workspace.to_str().unwrap()).unwrap()
        ),
    )
    .unwrap();

    let root_thread = "019d0000-0000-7000-8000-0000000000c1";
    let child_thread = "019d0000-0000-7000-8000-0000000000c2";
    let mut transcripts = Vec::new();
    let root_transcript = sessions.join(format!("rollout-2026-10-17T00-00-00-{root_thread}.jsonl"));
    let root_header = serde_json::json!({
        "timestamp":"2026-10-17T00:00:00Z",
        "type":"session_meta",
        "payload":{"id":root_thread,"session_id":root_thread,"cwd":workspace,"git":{"commit_hash":head}}
    });
    fs::write(&root_transcript, format!("{root_header}\n")).unwrap();
    transcripts.push((root_thread, root_thread, root_transcript.clone()));
    let child_transcript =
        sessions.join(format!("rollout-2026-10-17T00-00-00-{child_thread}.jsonl"));

    install_offline(&paths, false).unwrap();
    struct Daemon(std::process::Child);
    impl Drop for Daemon {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let spawn_daemon = || {
        Daemon(
            Command::new(&paths.daemon)
                .env_clear()
                .env("HOME", root.path())
                .env("CODEX_HOME", &codex_home)
                .env("PATH", std::env::var_os("PATH").expect("test PATH"))
                .arg("--config")
                .arg(&paths.config)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(fs::File::create(root.path().join("source-routing-daemon.log")).unwrap())
                .spawn()
                .unwrap(),
        )
    };
    let mut daemon = spawn_daemon();
    let socket = paths.data_root.join("runtime/evertraced-v1.sock");
    let deadline = Instant::now() + Duration::from_secs(15);
    while !package_health(socket.clone()).await {
        assert!(Instant::now() < deadline && daemon.0.try_wait().unwrap().is_none());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let mut client = LocalClient::connect(
        &socket,
        "s34-source-routing",
        ClientKind::Hook,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let response = client
        .request(
            RequestId::new_v7(),
            Rpc::ObserveSessionSource(ObserveSessionSourceCommand {
                session_id: root_thread.to_owned(),
                transcript_path: root_transcript.to_str().unwrap().to_owned(),
                agent_id: None,
                fresh_session_cwd: None,
                has_parent_session: None,
            }),
        )
        .await
        .unwrap_or_else(|error| panic!("root thread {root_thread}: {error:?}"));
    assert!(
        matches!(response, Response::SessionSourceObserved(value) if value.changed),
        "root thread {root_thread}: {response:?}"
    );
    drop(client);
    daemon.0.kill().unwrap();
    daemon.0.wait().unwrap();

    daemon = spawn_daemon();
    let deadline = Instant::now() + Duration::from_secs(15);
    while !package_health(socket.clone()).await {
        assert!(Instant::now() < deadline && daemon.0.try_wait().unwrap().is_none());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let child_header = serde_json::json!({
        "timestamp":"2026-10-17T00:00:00Z",
        "type":"session_meta",
        "payload":{"id":child_thread,"session_id":root_thread,"cwd":workspace,"git":{"commit_hash":head}}
    });
    fs::write(&child_transcript, format!("{child_header}\n")).unwrap();
    transcripts.push((child_thread, root_thread, child_transcript.clone()));
    let mut client = LocalClient::connect(
        &socket,
        "s34-child-source-routing",
        ClientKind::Hook,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let response = client
        .request(
            RequestId::new_v7(),
            Rpc::ObserveSessionSource(ObserveSessionSourceCommand {
                session_id: root_thread.to_owned(),
                transcript_path: child_transcript.to_str().unwrap().to_owned(),
                agent_id: Some(child_thread.to_owned()),
                fresh_session_cwd: None,
                has_parent_session: None,
            }),
        )
        .await
        .unwrap_or_else(|error| panic!("child thread {child_thread}: {error:?}"));
    assert!(
        matches!(response, Response::SessionSourceObserved(value) if value.changed),
        "child thread {child_thread}: {response:?}"
    );
    drop(client);
    daemon.0.kill().unwrap();
    daemon.0.wait().unwrap();

    let writer = JournalWriter::open(&paths.data_root).await.unwrap();
    let (writer, actor) = spawn_writer(writer, 16).unwrap();
    for (thread, _, transcript) in transcripts {
        let source = format!("session-rollout:{thread}:{thread}");
        let context = writer
            .session_import_context(&source)
            .await
            .unwrap()
            .expect("daemon observation must reach the catalog consumer");
        let origin = context
            .current
            .metadata
            .prospective_origin
            .as_ref()
            .expect("source observation must establish its own origin");
        assert!(!origin.closed);
        assert_eq!(origin.observed_end, 0);
        assert_eq!(origin.record_start, Some(0));
        assert_eq!(
            context.current.session_id, thread,
            "child routing must use the filename thread, not the root session"
        );
        assert_eq!(
            std::path::Path::new(&context.current.metadata.source_path)
                .file_name()
                .unwrap(),
            transcript.file_name().unwrap()
        );
    }
    writer.shutdown().await.unwrap();
    actor.await.unwrap().unwrap();
}

#[tokio::test]
async fn ordinary_daemon_keeps_explorer_and_doctor_readable_with_unowned_spool_faults() {
    use evertrace_capture::{CaptureGapMarker, GapReason};
    use evertrace_domain::ids::RequestId;
    use evertrace_protocol::{
        LocalClient,
        command::Command as Rpc,
        dto::{ClientKind, HumanGovernanceRequest, HumanGovernanceResponse, HumanReadRequest},
        response::Response,
    };
    use std::time::{Duration, Instant};
    let (_root, paths, initial) = fixture();
    let mut config = initial.config().clone();
    config.llm.enabled = false;
    fs::write(
        &paths.config,
        EffectiveConfig::new(config).unwrap().to_toml().unwrap(),
    )
    .unwrap();
    install_offline(&paths, false).unwrap();
    let mut native = serde_json::json!({"cwd":paths.data_root,"hook_event_name":"PreToolUse","model":"test","permission_mode":"default","session_id":"ordinary-fault","tool_input":{"command":"echo preserved memory"},"tool_name":"Bash","tool_use_id":"one","transcript_path":null,"turn_id":"one"});
    invoke_capture(&paths, &serde_json::to_vec(&native).unwrap());
    let runtime = RuntimeSnapshot::load(&RuntimeSnapshot::snapshot_path(&paths.data_root)).unwrap();
    let socket = paths.data_root.join("runtime/evertraced-v1.sock");
    struct Daemon(std::process::Child);
    impl Drop for Daemon {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let spawn = || {
        Daemon(
            Command::new(&paths.daemon)
                .arg("--config")
                .arg(&paths.config)
                .env_clear()
                .env("HOME", paths.data_root.parent().unwrap())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap(),
        )
    };
    let mut daemon = spawn();
    let deadline = Instant::now() + Duration::from_secs(15);
    while !package_health(socket.clone()).await {
        let status = daemon.0.try_wait().unwrap();
        assert!(status.is_none(), "daemon exited before health: {status:?}");
        assert!(
            Instant::now() < deadline,
            "live daemon health exceeded the original deadline; socket_exists={}",
            socket.exists()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let mut client = LocalClient::connect(
        &socket,
        "s34-spool",
        ClientKind::Cli,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let search_facets: evertrace_domain::query::QueryFacetSet =
        serde_json::from_value(serde_json::json!({
            "parse_status": "complete",
            "target_anchors": [],
            "exact_identifiers": [],
            "condition_literals": [],
            "relation_requirements": [],
            "polarity": "positive",
            "explicit_exclusions": [],
            "temporal_mode": "any",
            "temporal_qualifiers": [],
            "quantity_constraints": [{"kind": "result_limit", "limit": 8}],
            "scope_boundary": null,
            "source_boundary": null,
            "answer_shape": "source_snippet",
            "statement_role": "unknown",
            "lifecycle_boundary": "any",
            "object_kind": "evidence_surface",
        }))
        .unwrap();
    let saved = loop {
        let Response::HumanGovernance(HumanGovernanceResponse::Search { page }) = client
            .request(
                RequestId::new_v7(),
                Rpc::HumanGovernance(HumanGovernanceRequest::Read {
                    request: HumanReadRequest::Search {
                        query: Box::new(evertrace_domain::query::HumanSearchQuery {
                            text: "preserved memory".into(),
                            selection: evertrace_domain::query::MemoryScopeSelection::All,
                            facets: search_facets.clone(),
                            limit: 8,
                            paging: None,
                        }),
                    },
                }),
            )
            .await
            .unwrap()
        else {
            panic!("Search unavailable");
        };
        if let Some(hit) = page.hit_window.iter().flatten().find(|hit| {
            hit.row_variant == evertrace_domain::query::SearchCandidateVariant::EvidenceSurface
        }) {
            break hit.source_ref.clone();
        }
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    drop(client);
    drop(daemon);
    native["tool_use_id"] = "two".into();
    invoke_capture(&paths, &serde_json::to_vec(&native).unwrap());
    let active = runtime.spool_dir.join("main/active.open");
    fs::OpenOptions::new()
        .append(true)
        .open(&active)
        .unwrap()
        .write_all(b"EV")
        .unwrap();
    let original = fs::read(&active).unwrap();
    for reopen in [false, true] {
        let mut daemon = spawn();
        let deadline = Instant::now() + Duration::from_secs(40);
        while !package_health(socket.clone()).await {
            assert!(Instant::now() < deadline && daemon.0.try_wait().unwrap().is_none());
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let spool =
            DurableSpool::open_read_only(&runtime.spool_dir, runtime.spool_limits().unwrap())
                .unwrap();
        loop {
            let quarantines = spool.pending_quarantine(1).unwrap();
            if let Some(carrier) = quarantines.first() {
                assert_eq!(fs::read(carrier.path()).unwrap(), original);
                break;
            }
            assert!(Instant::now() < deadline && daemon.0.try_wait().unwrap().is_none());
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if !reopen {
            spool
                .write_gap_marker(&CaptureGapMarker {
                    marker_id: "gap:weak-unowned".into(),
                    source_ref: "unknown-native-source".into(),
                    session_ref: "ordinary-fault".into(),
                    turn_ref: None,
                    tool_ref: None,
                    failure_reason: GapReason::MainUnavailable,
                    redacted_fingerprint: "cd".repeat(32),
                    attempted_bytes: 2,
                    last_durable_watermark: 0,
                })
                .unwrap();
        }
        let mut client = LocalClient::connect(
            &socket,
            "s34-spool",
            ClientKind::Cli,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        loop {
            let result = client
                .request(
                    RequestId::new_v7(),
                    Rpc::HumanGovernance(HumanGovernanceRequest::Read {
                        request: HumanReadRequest::ReadExact {
                            query: Box::new(evertrace_domain::query::ExactReadQuery::SourceText(
                                evertrace_domain::query::ExactSourceTextQuery {
                                    field: evertrace_domain::query::SourceTextField::Presentation,
                                    reference: evertrace_domain::query::HumanRevisionRef {
                                        stable_key: saved.clone(),
                                        revision_ref: saved.clone(),
                                    },
                                    range: Some(evertrace_domain::query::ExactUtf8Range {
                                        offset: 0,
                                        length: 8192,
                                    }),
                                    expected_data_identity: None,
                                    expected_source: None,
                                },
                            )),
                        },
                    }),
                )
                .await
                .unwrap();
            if let Response::HumanGovernance(HumanGovernanceResponse::SourceWindow { page }) =
                result
                && page
                    .window
                    .as_ref()
                    .is_some_and(|w| w.text.contains("preserved memory"))
            {
                break;
            }
            assert!(Instant::now() < deadline && daemon.0.try_wait().unwrap().is_none());
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert_eq!(spool.pending_gap_markers().unwrap().len(), 1);
        assert!(!spool.below_low_watermark().unwrap());
        let doctor = Command::new(&paths.cli)
            .arg("--config")
            .arg(&paths.config)
            .arg("--doctor")
            .env_clear()
            .env("HOME", paths.data_root.parent().unwrap())
            .output()
            .unwrap();
        assert!(doctor.status.success());
        let text = String::from_utf8(doctor.stdout).unwrap();
        assert!(text.contains("spool_metadata=Inconsistent"), "{text}");
        assert!(text.contains("spool_frames=NotChecked"));
        assert!(daemon.0.try_wait().unwrap().is_none());
        drop(client);
        drop(daemon);
    }
}

#[tokio::test]
async fn ordinary_daemon_imports_offline_active_and_replay_but_never_acks_bad_cas() {
    use std::time::Duration;
    let (_root, paths, initial) = fixture();
    let mut settings = initial.config().clone();
    settings.capture.preview_bytes = 256;
    settings.capture.inline_payload_bytes = 1024;
    fs::write(
        &paths.config,
        EffectiveConfig::new(settings.clone())
            .unwrap()
            .to_toml()
            .unwrap(),
    )
    .unwrap();
    install_offline(&paths, false).unwrap();
    let native = serde_json::json!({"cwd":paths.data_root,"hook_event_name":"PreToolUse","model":"test","permission_mode":"default","session_id":"ordinary-backlog","tool_input":{"command":"true ".repeat(500)},"tool_name":"Bash","tool_use_id":"one","transcript_path":null,"turn_id":"one"});
    invoke_capture(&paths, &serde_json::to_vec(&native).unwrap());
    let runtime = RuntimeSnapshot::load(&RuntimeSnapshot::snapshot_path(&paths.data_root)).unwrap();
    let spool =
        DurableSpool::open_read_only(runtime.spool_dir.clone(), runtime.spool_limits().unwrap())
            .unwrap();
    let original = spool.read_active().unwrap().remove(0).record;
    drop(spool);
    struct Daemon(std::process::Child);
    impl Drop for Daemon {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let spawn = || {
        Daemon(
            Command::new(&paths.daemon)
                .arg("--config")
                .arg(&paths.config)
                .env_clear()
                .env("HOME", paths.data_root.parent().unwrap())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap(),
        )
    };
    let mut original_receipt = None;
    for replay in [false, true] {
        if replay {
            settings.capture.preview_bytes = 1024;
            settings.capture.inline_payload_bytes = 8192;
            fs::write(
                &paths.config,
                EffectiveConfig::new(settings.clone())
                    .unwrap()
                    .to_toml()
                    .unwrap(),
            )
            .unwrap();
            let mut spool = DurableSpool::open_read_only(
                runtime.spool_dir.clone(),
                runtime.spool_limits().unwrap(),
            )
            .unwrap();
            spool.append(&original).unwrap();
        }
        let mut daemon = spawn();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            if package_health(paths.data_root.join("runtime/evertraced-v1.sock")).await {
                let rows = evertrace_store::StoreReadHandle::open_read_only(&paths.data_root)
                    .await
                    .unwrap()
                    .journal_rows()
                    .await
                    .unwrap();
                let payloads = rows
                    .iter()
                    .map(|row| row.payload().unwrap())
                    .collect::<Vec<_>>();
                let receipts = payloads
                    .iter()
                    .filter(|payload| matches!(payload, JournalPayload::SourceReceiptRecorded(_)))
                    .count();
                assert!(receipts <= 1);
                let spool = DurableSpool::open_read_only(
                    runtime.spool_dir.clone(),
                    runtime.spool_limits().unwrap(),
                )
                .unwrap();
                if receipts == 1
                    && spool.read_active().unwrap().is_empty()
                    && !fs::read_dir(runtime.spool_dir.join("main"))
                        .unwrap()
                        .any(|entry| {
                            entry
                                .unwrap()
                                .path()
                                .extension()
                                .is_some_and(|value| value == "sealed")
                        })
                    && payloads.iter().any(|payload| {
                        matches!(payload, JournalPayload::HostOccurrenceNormalized(_))
                    })
                {
                    let receipt = payloads
                        .iter()
                        .find_map(|payload| match payload {
                            JournalPayload::SourceReceiptRecorded(receipt) => Some(receipt),
                            _ => None,
                        })
                        .unwrap();
                    assert!(matches!(&receipt.protected_presentation,
                        Some(evertrace_domain::evidence::ProtectedPresentation::Preview { text }) if text.len() <= 256));
                    if let Some(previous) = &original_receipt {
                        assert_eq!(
                            receipt, previous,
                            "replayed frame retains its first presentation snapshot"
                        );
                    } else {
                        original_receipt = Some(receipt.clone());
                    }
                    assert!(payloads.iter().any(|payload| matches!(
                        payload,
                        JournalPayload::SourceIngestWatermark(_)
                    )));
                    assert!(!payloads.iter().any(|payload| matches!(
                        payload,
                        JournalPayload::ExecutionLaneRecorded(_)
                            | JournalPayload::CaptureReceiptRecorded(_)
                    )));
                    break;
                }
            }
            let status = daemon.0.try_wait().unwrap();
            assert!(
                status.is_none(),
                "daemon exited before spool ingest; replay={replay}, status={status:?}"
            );
            assert!(
                tokio::time::Instant::now() < deadline,
                "live daemon spool ingest exceeded the original deadline; replay={replay}, socket_exists={}",
                paths.data_root.join("runtime/evertraced-v1.sock").exists()
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if !replay {
            use evertrace_protocol::{
                command::Command as Rpc,
                dto::{
                    ClientKind, HumanActionRequest, HumanActionStatus, HumanGovernanceRequest,
                    HumanGovernanceResponse, HumanReadRequest,
                },
                response::Response,
            };
            let mut client = evertrace_protocol::LocalClient::connect(
                &paths.data_root.join("runtime/evertraced-v1.sock"),
                "s34-test",
                ClientKind::Cli,
                Duration::from_secs(3),
            )
            .await
            .unwrap();
            let mut requested = false;
            settings.capture.preview_bytes = 512;
            fs::write(
                &paths.config,
                EffectiveConfig::new(settings.clone())
                    .unwrap()
                    .to_toml()
                    .unwrap(),
            )
            .unwrap();
            let response = client
                .request(
                    evertrace_domain::ids::RequestId::new_v7(),
                    Rpc::ConfigReload,
                )
                .await
                .unwrap();
            assert!(
                matches!(response, Response::ConfigReload(result) if result.outcome == evertrace_protocol::dto::ConfigReloadOutcome::Applied)
            );
            for _ in 0..4 {
                let Response::HumanGovernance(HumanGovernanceResponse::State { state }) = client
                    .request(
                        evertrace_domain::ids::RequestId::new_v7(),
                        Rpc::HumanGovernance(HumanGovernanceRequest::Read {
                            request: HumanReadRequest::State,
                        }),
                    )
                    .await
                    .unwrap()
                else {
                    panic!("state unavailable");
                };
                let frontier = state.frontier;
                let response = client
                    .request(
                        evertrace_domain::ids::RequestId::new_v7(),
                        Rpc::HumanGovernance(HumanGovernanceRequest::Act {
                            expected_frontier: frontier,
                            action: HumanActionRequest::CreateBackup,
                        }),
                    )
                    .await
                    .unwrap();
                if matches!(response, Response::HumanGovernance(HumanGovernanceResponse::Action { result }) if result.status == HumanActionStatus::Applied)
                {
                    requested = true;
                    break;
                }
            }
            assert!(requested);
            drop(client);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            loop {
                let complete = fs::read_dir(paths.data_root.join("backups"))
                    .ok()
                    .is_some_and(|entries| {
                        entries.filter_map(Result::ok).any(|entry| {
                            entry.file_name().to_string_lossy().starts_with("backup-")
                                && entry.path().join("manifest.json").is_file()
                        })
                    });
                if complete
                    && package_health(paths.data_root.join("runtime/evertraced-v1.sock")).await
                {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < deadline
                        && daemon.0.try_wait().unwrap().is_none()
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        if replay {
            invoke_capture(&paths, &serde_json::to_vec(&native).unwrap());
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            loop {
                let rows = evertrace_store::StoreReadHandle::open_read_only(&paths.data_root)
                    .await
                    .unwrap()
                    .journal_rows()
                    .await
                    .unwrap();
                let current_hash = EffectiveConfig::new(settings.clone()).unwrap().hash();
                if rows.iter().any(|row| matches!(row.payload().unwrap(), JournalPayload::SourceReceiptRecorded(receipt)
                    if matches!(receipt.protected_presentation, Some(evertrace_domain::evidence::ProtectedPresentation::Inline { .. }))
                        && row.effective_config_hash == current_hash)) {
                    break;
                }
                assert!(tokio::time::Instant::now() < deadline);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        assert!(
            Command::new("/usr/bin/kill")
                .args(["-TERM", &daemon.0.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = daemon.0.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    invoke_capture(&paths, &serde_json::to_vec(&native).unwrap());
    let spool =
        DurableSpool::open_read_only(runtime.spool_dir.clone(), runtime.spool_limits().unwrap())
            .unwrap();
    let frame = spool.read_active().unwrap().remove(0);
    let cas = evertrace_capture::CasStore::open_existing(runtime.cas_dir.clone()).unwrap();
    let blob = cas
        .blob_path(&evertrace_capture::CasStore::parse_digest(&frame.record.cas_refs[0]).unwrap());
    let valid_cas = fs::read(&blob).unwrap();
    fs::write(&blob, b"corrupt").unwrap();
    drop(spool);
    let mut daemon = spawn();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(status) = daemon.0.try_wait().unwrap() {
            assert!(!status.success());
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let spool =
        DurableSpool::open_read_only(runtime.spool_dir.clone(), runtime.spool_limits().unwrap())
            .unwrap();
    let segments = spool.sealed_segments(1).unwrap();
    assert_eq!(
        segments[0].frames()[0].record.spool_record_id,
        frame.record.spool_record_id
    );
    drop(segments);
    fs::write(&blob, valid_cas).unwrap();
}

#[tokio::test]
async fn submitted_inputs_are_weak_independent_and_visible_after_automatic_ingest() {
    use evertrace_domain::{
        evidence::{ContentTrust, ObservationRole, SourceRole},
        ids::RequestId,
    };
    use evertrace_protocol::{
        LocalClient,
        command::Command as Rpc,
        dto::{ClientKind, HumanGovernanceRequest, HumanGovernanceResponse, HumanReadRequest},
        response::Response,
    };
    use std::time::{Duration, Instant};
    let (_root, paths, config) = fixture();
    let mut settings = config.config().clone();
    settings.llm.enabled = false;
    settings.capture.inline_payload_bytes = 131_072;
    fs::write(
        &paths.config,
        EffectiveConfig::new(settings).unwrap().to_toml().unwrap(),
    )
    .unwrap();
    install_offline(&paths, false).unwrap();
    let mut raw = serde_json::json!({"cwd":paths.data_root,"hook_event_name":"UserPromptSubmit",
        "model":"test","permission_mode":"default","session_id":"submission-session","turn_id":"same-turn",
        "transcript_path":null,"prompt":"submitted only api_key=secret-canary-value"});
    let mut malformed = raw.clone();
    malformed["source_local_evidence"] = serde_json::json!({"namespace":"invented"});
    assert!(
        evertrace_codex::binding::NativeInputSubmission::from_json(
            &serde_json::to_vec(&malformed).unwrap()
        )
        .is_err()
    );
    malformed = raw.clone();
    malformed["prompt"] = 7.into();
    assert!(
        evertrace_codex::binding::NativeInputSubmission::from_json(
            &serde_json::to_vec(&malformed).unwrap()
        )
        .is_err()
    );
    invoke_capture(&paths, &serde_json::to_vec(&raw).unwrap());
    invoke_capture(&paths, &serde_json::to_vec(&raw).unwrap());
    raw["agent_id"] = "child-declaration".into();
    raw["agent_type"] = "worker".into();
    raw["prompt"] = "different submitted input in the same turn "
        .repeat(1800)
        .into();
    invoke_capture(&paths, &serde_json::to_vec(&raw).unwrap());
    let runtime = RuntimeSnapshot::load(&RuntimeSnapshot::snapshot_path(&paths.data_root)).unwrap();
    let spool =
        DurableSpool::open_read_only(&runtime.spool_dir, runtime.spool_limits().unwrap()).unwrap();
    let frames = spool.read_active().unwrap();
    assert_eq!(frames.len(), 3);
    let original = frames[0].record.clone();
    for frame in frames {
        let body = evertrace_capture::decode_record_body(&frame.record.record_body).unwrap();
        assert_eq!(body.observation_role, ObservationRole::Message);
        assert_eq!(body.source_role, SourceRole::Host);
        assert_eq!(body.content_trust, ContentTrust::Observed);
        assert_eq!(body.capture_completeness, CaptureCompleteness::Partial);
        assert!(
            body.source_local_evidence.is_none() && body.correlation.native_request_id.is_none()
        );
        assert!(body.task_id.is_none() && body.lifecycle.is_none());
    }
    drop(spool);
    struct Daemon(std::process::Child);
    impl Drop for Daemon {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    for replay in [false, true] {
        if replay {
            let mut spool =
                DurableSpool::open_read_only(&runtime.spool_dir, runtime.spool_limits().unwrap())
                    .unwrap();
            spool.append(&original).unwrap();
        }
        let mut daemon = Daemon(
            Command::new(&paths.daemon)
                .arg("--config")
                .arg(&paths.config)
                .env_clear()
                .env("HOME", paths.data_root.parent().unwrap())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let socket = paths.data_root.join("runtime/evertraced-v1.sock");
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if package_health(socket.clone()).await {
                let rows = evertrace_store::StoreReadHandle::open_read_only(&paths.data_root)
                    .await
                    .unwrap()
                    .journal_rows()
                    .await
                    .unwrap();
                let payloads = rows
                    .iter()
                    .map(|row| row.payload().unwrap())
                    .collect::<Vec<_>>();
                let receipts = payloads
                    .iter()
                    .filter_map(|payload| match payload {
                        JournalPayload::SourceReceiptRecorded(value) => Some(value),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                assert!(receipts.len() <= 3);
                let spool = DurableSpool::open_read_only(
                    &runtime.spool_dir,
                    runtime.spool_limits().unwrap(),
                )
                .unwrap();
                if receipts.len() == 3
                    && spool.read_durable_records(16, 2 << 20).unwrap().is_empty()
                {
                    assert_eq!(
                        receipts
                            .iter()
                            .map(|receipt| receipt.source_instance_id.clone())
                            .collect::<std::collections::BTreeSet<_>>()
                            .len(),
                        3
                    );
                    assert!(!payloads.iter().any(|payload| matches!(
                        payload,
                        JournalPayload::OperationDerived(_)
                            | JournalPayload::TaskRecorded(_)
                            | JournalPayload::ExecutionLaneRecorded(_)
                            | JournalPayload::CaptureReceiptRecorded(_)
                    )));
                    assert!(
                        !serde_json::to_string(&receipts)
                            .unwrap()
                            .contains("secret-canary-value")
                    );
                    let largest = receipts
                        .iter()
                        .max_by_key(|receipt| receipt.protected_length)
                        .unwrap();
                    assert!(
                        matches!(&largest.protected_presentation, Some(evertrace_domain::evidence::ProtectedPresentation::Inline { text }) if text.len() > 65_536)
                    );
                    let object = format!(
                        "object:evidence:source_receipt:{}",
                        largest.source_receipt_id
                    );
                    let mut client = LocalClient::connect(
                        &socket,
                        "s34-submission",
                        ClientKind::Cli,
                        Duration::from_secs(3),
                    )
                    .await
                    .unwrap();
                    let mut observed = false;
                    while Instant::now() < deadline {
                        let Response::HumanGovernance(HumanGovernanceResponse::MetadataBatch {
                            page,
                        }) = client
                            .request(
                                RequestId::new_v7(),
                                Rpc::HumanGovernance(HumanGovernanceRequest::Read {
                                    request: HumanReadRequest::ReadBatch {
                                        query: Box::new(evertrace_domain::query::MetadataBatchQuery {
                                            expected_frontier: None,
                                            expected_data_identity: None,
                                            items: vec![
                                                evertrace_domain::query::MetadataReadQuery::Sources {
                                                    query: evertrace_domain::source::SourceCatalogQuery {
                                                        selection: evertrace_domain::query::MemoryScopeSelection::All,
                                                        session_id: Some("submission-session".into()),
                                                        source_instance_id: None,
                                                        unassigned_only: false,
                                                        include_subagents: false,
                                                        imported_only: false,
                                                    },
                                                    after: None,
                                                    limit: 8,
                                                },
                                            ],
                                        }),
                                    },
                                }),
                            )
                            .await
                            .unwrap()
                        else {
                            panic!("sources batch");
                        };
                        let list = serde_json::to_string(&page).unwrap();
                        assert!(!list.contains("protected_presentation"));
                        use evertrace_domain::query::{
                            ExactReadQuery, ExactRecordInfo, ExactRecordQuery, ExactRecordRef,
                            ExactSourceTextQuery, ExactUtf8Range, HumanContentState,
                            HumanRevisionRef, SourceTextField,
                        };
                        let response = client
                            .request(
                                RequestId::new_v7(),
                                Rpc::HumanGovernance(HumanGovernanceRequest::Read {
                                    request: HumanReadRequest::ReadExact {
                                        query: Box::new(ExactReadQuery::Record(ExactRecordQuery {
                                            reference: ExactRecordRef {
                                                stable_key: object.clone(),
                                                revision_ref: Some(
                                                    largest.source_receipt_id.to_string(),
                                                ),
                                            },
                                            field: None,
                                            range: None,
                                            expected_data_identity: None,
                                            expected_selection: None,
                                        })),
                                    },
                                }),
                            )
                            .await
                            .unwrap();
                        let Response::HumanGovernance(HumanGovernanceResponse::RecordWindow {
                            page,
                        }) = response
                        else {
                            panic!("source facts")
                        };
                        if page.content_state == HumanContentState::Missing {
                            continue;
                        }
                        assert_eq!(page.content_state, HumanContentState::Ready);
                        let encoded = serde_json::to_string(&page).unwrap();
                        assert!(
                            !encoded.contains("secret-canary-value")
                                && !encoded.contains("protected_presentation")
                        );
                        let ExactRecordInfo::Source { record, source, .. } = page.info.unwrap()
                        else {
                            panic!("source")
                        };
                        assert_eq!(record.observation_role, ObservationRole::Message);
                        assert_eq!(record.content_trust, ContentTrust::Observed);
                        assert_eq!(record.completeness, CaptureCompleteness::Partial);
                        assert_eq!(source.protected_bytes, largest.protected_length);
                        let Response::HumanGovernance(HumanGovernanceResponse::SourceWindow {
                            page,
                        }) = client
                            .request(
                                RequestId::new_v7(),
                                Rpc::HumanGovernance(HumanGovernanceRequest::Read {
                                    request: HumanReadRequest::ReadExact {
                                        query: Box::new(ExactReadQuery::SourceText(
                                            ExactSourceTextQuery {
                                                field: SourceTextField::Presentation,
                                                reference: HumanRevisionRef {
                                                    stable_key: object.clone(),
                                                    revision_ref: largest
                                                        .source_receipt_id
                                                        .to_string(),
                                                },
                                                range: Some(ExactUtf8Range {
                                                    offset: 0,
                                                    length: 8192,
                                                }),
                                                expected_data_identity: None,
                                                expected_source: None,
                                            },
                                        )),
                                    },
                                }),
                            )
                            .await
                            .unwrap()
                        else {
                            panic!("source presentation")
                        };
                        assert_eq!(page.content_state, HumanContentState::Ready);
                        let window = page.window.unwrap();
                        assert!(window.text.len() <= 8192 && window.total_bytes > 65_536);
                        assert!(!window.text.contains("secret-canary-value"));
                        observed = true;
                        break;
                    }
                    assert!(observed);
                    break;
                }
            }
            assert!(Instant::now() < deadline && daemon.0.try_wait().unwrap().is_none());
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

fn invoke(paths: &ManagedInstallPaths, bytes: &[u8]) {
    let mut child = Command::new(&paths.hook)
        .arg("--runtime-snapshot")
        .arg(RuntimeSnapshot::snapshot_path(&paths.data_root))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(bytes).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert!(output.stdout.is_empty());
}

fn invoke_capture(paths: &ManagedInstallPaths, native_bytes: &[u8]) {
    use evertrace_codex::{
        binding::{NativeInputSubmission, NativeToolUse},
        hook_input::CaptureHookInput,
    };
    let generation = RuntimeSnapshot::load(&RuntimeSnapshot::snapshot_path(&paths.data_root))
        .unwrap()
        .generation;
    let mut input = if let Ok(native) = NativeToolUse::from_json(native_bytes) {
        CaptureHookInput::from_native(native, generation).unwrap()
    } else if let Ok(sub) = NativeInputSubmission::from_json(native_bytes) {
        CaptureHookInput::from_submission(sub, generation).unwrap()
    } else {
        panic!("unsupported test fixture payload for invoke_capture");
    };
    input.payload = std::str::from_utf8(native_bytes).unwrap().to_owned();
    invoke(paths, &input.to_json().unwrap());
}

#[tokio::test]
async fn submitted_sources_bootstrap_work_through_managed_mcp() {
    use evertrace_domain::ids::{RequestId, TaskId, WorkstreamId};
    use serde_json::{Value, json};
    use std::time::{Duration, Instant};
    fn call(
        paths: &ManagedInstallPaths,
        session: &str,
        action: &str,
        input: &str,
        refs: &[String],
    ) -> Value {
        for attempt in 0..4 {
            let result = call_once(paths, session, action, input, refs);
            if attempt == 3
                || result["status"] != "conflict"
                || result["warnings"] != json!(["frontier_changed_retry_same_target"])
            {
                return result;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        unreachable!()
    }
    fn call_once(
        paths: &ManagedInstallPaths,
        session: &str,
        action: &str,
        input: &str,
        refs: &[String],
    ) -> Value {
        let arguments = json!({"action":action,"workspace":"@active","input":input,"refs":refs});
        let raw = json!({"cwd":paths.data_root,"hook_event_name":"PreToolUse","model":"test",
            "permission_mode":"default","session_id":session,"turn_id":"work-turn",
            "tool_use_id":RequestId::new_v7().to_string(),"transcript_path":null,
            "tool_name":evertrace_codex::binding::CODEX_EVERTRACE_TOOL_NAME,"tool_input":arguments});
        let mut hook = Command::new(&paths.hook)
            .arg("--runtime-snapshot")
            .arg(RuntimeSnapshot::snapshot_path(&paths.data_root))
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        hook.stdin
            .take()
            .unwrap()
            .write_all(raw.to_string().as_bytes())
            .unwrap();
        let output = hook.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stamped: Value = serde_json::from_slice(&output.stdout).unwrap();
        let arguments = &stamped["hookSpecificOutput"]["updatedInput"];
        assert!(
            arguments["workspace"]
                .as_str()
                .unwrap()
                .starts_with("@bound:")
        );
        let mut cli = Command::new(&paths.mcp)
            .arg("--config")
            .arg(&paths.config)
            .arg("--mcp")
            .current_dir(paths.data_root.parent().unwrap())
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = cli.stdin.take().unwrap();
        for request in [
            json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"work-test","version":"1"}}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"evertrace","arguments":arguments}}),
        ] {
            writeln!(stdin, "{request}").unwrap();
        }
        drop(stdin);
        let output = cli.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let messages: Vec<Value> = String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        messages[1]["result"]["structuredContent"].clone()
    }
    let (_root, paths, config) = fixture();
    let mut settings = config.config().clone();
    settings.llm.enabled = false;
    fs::write(
        &paths.config,
        EffectiveConfig::new(settings).unwrap().to_toml().unwrap(),
    )
    .unwrap();
    install_offline(&paths, false).unwrap();
    let raw = json!({"cwd":paths.data_root,"hook_event_name":"UserPromptSubmit","model":"test",
        "permission_mode":"default","session_id":"work-session","turn_id":"work-turn",
        "transcript_path":null,"prompt":"organize the submitted workneedle api_key=work-secret-canary"});
    invoke_capture(&paths, &serde_json::to_vec(&raw).unwrap());
    struct Daemon(std::process::Child);
    impl Drop for Daemon {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let daemon = Daemon(
        Command::new(&paths.daemon)
            .arg("--config")
            .arg(&paths.config)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let socket = paths.data_root.join("runtime/evertraced-v1.sock");
    let deadline = Instant::now() + Duration::from_secs(20);
    while !package_health(socket.clone()).await {
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let reference = loop {
        let result = call(&paths, "work-session", "search", "workneedle", &[]);
        if let Some(reference) = result["items"]["evidence"][0]["object_ref"].as_str() {
            break reference.to_owned();
        }
        assert!(Instant::now() < deadline, "{result}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert!(
        call(&paths, "other-session", "search", "workneedle", &[])["items"]["evidence"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let task = TaskId::new_v7();
    let stream = WorkstreamId::new_v7();
    let declaration = json!({"kind":"work_annotation","choice":"root","task_id":task,
        "goal":"inspect api_key=plan-secret-canary","workstream":{"workstream_id":stream,
        "goal":"inspect the source","target_family":"source","hypothesis_or_failure_family":"unknown defect",
        "acceptance_boundary":"source inspection recorded","phase_contract":{"local_goal":"inspect source",
        "phase_kind":"inspect","phase_label":"inspection","primary_targets":["source"],
        "entry_conditions":["source available"],"acceptance_boundary":"inspection recorded","expected_state_transition":"uninspected to inspected"}}});
    let result = call(
        &paths,
        "work-session",
        "add",
        &declaration.to_string(),
        std::slice::from_ref(&reference),
    );
    assert_eq!(result["status"], "partial", "{result}");
    assert_eq!(
        result["items"]["evidence"].as_array().unwrap().len(),
        2,
        "{result}"
    );
    assert!(!result.to_string().contains("plan-secret-canary"));
    let revision = result["items"]["evidence"][0]["object_revision_ref"].clone();
    let duplicate = call(
        &paths,
        "work-session",
        "add",
        &declaration.to_string(),
        std::slice::from_ref(&reference),
    );
    assert_eq!(
        duplicate["items"]["evidence"][0]["object_revision_ref"], revision,
        "{duplicate}"
    );
    let read = call(&paths, "other-session", "get", &task.to_string(), &[]);
    assert_eq!(read["items"]["evidence"][0]["authority"], "none", "{read}");
    assert!(read.to_string().contains("provisional"));
    assert_eq!(
        call(
            &paths,
            "other-session",
            "add",
            &declaration.to_string(),
            std::slice::from_ref(&reference)
        )["status"],
        "invalid_input"
    );
    let child = WorkstreamId::new_v7();
    let mut partial = declaration.clone();
    partial["choice"] = "fork".into();
    partial["workstream"] =
        json!({"workstream_id":child,"parent_workstream_id":stream,"goal":"a partial child plan"});
    let pending = call(
        &paths,
        "work-session",
        "add",
        &partial.to_string(),
        std::slice::from_ref(&reference),
    );
    assert_eq!(
        pending["items"]["evidence"][0]["object_revision_ref"], revision,
        "{pending}"
    );
    assert!(
        pending.to_string().contains("annotation_only")
            && pending.to_string().contains("missing_phase_contract")
    );
    partial["expected_task_revision"] = revision.clone();
    partial["workstream"] = declaration["workstream"].clone();
    partial["workstream"]["workstream_id"] = json!(child);
    partial["workstream"]["parent_workstream_id"] = json!(stream);
    let fork = call(
        &paths,
        "work-session",
        "add",
        &partial.to_string(),
        std::slice::from_ref(&reference),
    );
    assert_eq!(
        fork["items"]["evidence"][1]["object_ref"],
        child.to_string(),
        "{fork}"
    );
    let mut changed = declaration.clone();
    changed["workstream"] = Value::Null;
    changed["goal"] = "refined protected goal".into();
    let conflict = call(
        &paths,
        "work-session",
        "add",
        &changed.to_string(),
        std::slice::from_ref(&reference),
    );
    assert_eq!(conflict["status"], "conflict", "{conflict}");
    assert_eq!(
        conflict["items"]["evidence"][0]["object_revision_ref"],
        revision
    );
    changed["expected_task_revision"] = revision.clone();
    let revised = call(
        &paths,
        "work-session",
        "add",
        &changed.to_string(),
        std::slice::from_ref(&reference),
    );
    assert_eq!(revised["status"], "partial", "{revised}");
    assert_ne!(
        revised["items"]["evidence"][0]["object_revision_ref"],
        revision
    );
    let mut another = raw.clone();
    another["session_id"] = "other-session".into();
    another["prompt"] = "continue worknext".into();
    invoke_capture(&paths, &serde_json::to_vec(&another).unwrap());
    let next_reference = loop {
        let result = call(&paths, "other-session", "search", "worknext", &[]);
        if let Some(reference) = result["items"]["evidence"][0]["object_ref"].as_str() {
            break reference.to_owned();
        }
        assert!(Instant::now() < deadline, "{result}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    changed["choice"] = "continue".into();
    let continued = call(
        &paths,
        "other-session",
        "add",
        &changed.to_string(),
        &[next_reference],
    );
    assert_eq!(
        continued["items"]["evidence"][0]["object_revision_ref"],
        revised["items"]["evidence"][0]["object_revision_ref"],
        "{continued}"
    );
    for action in ["add", "organize"] {
        assert_eq!(
            call(&paths, "work-session", action, "ordinary input", &[])["status"],
            "scope_unresolved"
        );
    }
    assert_eq!(
        call(&paths, "work-session", "search", "@due", &[])["status"],
        "scope_unresolved"
    );
    let second_task = TaskId::new_v7();
    let separate = json!({"kind":"work_annotation","choice":"root","task_id":second_task,"goal":"a separate plan"});
    let separate_result = call(
        &paths,
        "work-session",
        "add",
        &separate.to_string(),
        std::slice::from_ref(&reference),
    );
    assert_eq!(
        separate_result["items"]["evidence"][0]["object_ref"],
        second_task.to_string(),
        "{separate_result}"
    );
    let mut foreign_stream = separate.clone();
    foreign_stream["workstream"] = declaration["workstream"].clone();
    let rejected = call(
        &paths,
        "work-session",
        "add",
        &foreign_stream.to_string(),
        std::slice::from_ref(&reference),
    );
    assert_eq!(rejected["status"], "conflict");
    assert_eq!(rejected["items"]["evidence"].as_array().unwrap().len(), 1);
    foreign_stream["expected_task_revision"] =
        separate_result["items"]["evidence"][0]["object_revision_ref"].clone();
    assert_eq!(
        call(
            &paths,
            "work-session",
            "add",
            &foreign_stream.to_string(),
            std::slice::from_ref(&reference)
        )["status"],
        "invalid_input"
    );
    changed["choice"] = "switch".into();
    let switched = call(
        &paths,
        "work-session",
        "add",
        &changed.to_string(),
        std::slice::from_ref(&reference),
    );
    assert_eq!(
        switched["items"]["evidence"][0]["object_revision_ref"],
        revised["items"]["evidence"][0]["object_revision_ref"]
    );
    assert_eq!(
        call(
            &paths,
            "work-session",
            "add",
            &separate.to_string(),
            &["src:missing".into()]
        )["status"],
        "invalid_input"
    );
    drop(daemon);
    let rows = evertrace_store::StoreReadHandle::open_read_only(&paths.data_root)
        .await
        .unwrap()
        .journal_rows()
        .await
        .unwrap();
    let payloads = rows
        .iter()
        .map(|row| row.payload().unwrap())
        .collect::<Vec<_>>();
    let tasks = payloads
        .iter()
        .filter_map(|payload| {
            if let JournalPayload::TaskRecorded(task) = payload {
                Some(task)
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    assert_eq!(tasks.len(), 3);
    assert_eq!(tasks[0].request_root_refs, tasks[1].request_root_refs);
    assert_eq!(
        payloads
            .iter()
            .filter(|payload| matches!(payload, JournalPayload::WorkstreamRecorded(_)))
            .count(),
        2
    );
    assert!(!payloads.iter().any(|payload| matches!(
        payload,
        JournalPayload::ExecutionLaneRecorded(_)
            | JournalPayload::WorkBindingRecorded(_)
            | JournalPayload::OperationDerived(_)
            | JournalPayload::AtomRecorded(_)
    )));
    let previous = tasks
        .iter()
        .rev()
        .find(|value| value.task_id == task)
        .unwrap()
        .as_ref()
        .clone();
    drop(rows);
    let mut writer = JournalWriter::open(&paths.data_root).await.unwrap();
    let snapshot = writer.project().await.unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_micros() as i64;
    let mut closed = previous.clone();
    closed.predecessor_revision_id = Some(previous.revision_id);
    closed.revision_id = evertrace_domain::revision::RevisionId::new_v7();
    closed.lifecycle = evertrace_domain::work::TaskLifecycle::Completed;
    closed.closed_at_us = Some(now);
    closed.source_watermark = snapshot.frontier;
    writer
        .commit(
            &evertrace_engine::work::task::revise_task(
                evertrace_engine::work::WorkCommandContext {
                    command_id: evertrace_domain::ids::CommandId::new_v7(),
                    occurred_at_us: now,
                    effective_config_hash: config.hash(),
                    algorithm_revision: "work-test-terminal-v1",
                },
                &previous,
                closed.clone(),
                evertrace_engine::work::TypedTaskChange::Lifecycle,
                std::slice::from_ref(&reference),
            )
            .unwrap(),
            now,
        )
        .await
        .unwrap();
    drop(writer);
    let daemon = Daemon(
        Command::new(&paths.daemon)
            .arg("--config")
            .arg(&paths.config)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    while !package_health(socket.clone()).await {
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let continuation = TaskId::new_v7();
    let mut next = json!({"kind":"work_annotation","choice":"continue","task_id":continuation,
        "from_task_id":task,"goal":"different goal"});
    assert_eq!(
        call(
            &paths,
            "work-session",
            "add",
            &next.to_string(),
            std::slice::from_ref(&reference)
        )["status"],
        "invalid_input"
    );
    next["goal"] = closed.canonical_goal.clone().into();
    let result = loop {
        let result = call(
            &paths,
            "work-session",
            "add",
            &next.to_string(),
            std::slice::from_ref(&reference),
        );
        if result["items"]["evidence"][0]["object_ref"].is_string() {
            break result;
        }
        assert!(Instant::now() < deadline, "{result}");
        assert!(
            result["status"] == "conflict" || result["status"] == "partial",
            "{result}"
        );
    };
    assert_eq!(
        result["items"]["evidence"][0]["object_ref"],
        continuation.to_string()
    );
    let repeated = call(
        &paths,
        "work-session",
        "add",
        &next.to_string(),
        std::slice::from_ref(&reference),
    );
    assert_eq!(
        repeated["items"]["evidence"][0]["object_revision_ref"],
        result["items"]["evidence"][0]["object_revision_ref"]
    );
    drop(daemon);
    let writer = JournalWriter::open(&paths.data_root).await.unwrap();
    let snapshot = writer.project().await.unwrap();
    let view = evertrace_store::WorkIdentityCurrentView::from_snapshot(&snapshot).unwrap();
    let created = view.tasks.get(&continuation).unwrap();
    assert_eq!(created.continuation_of_task_id, Some(task));
    assert_eq!(
        created.identity_confidence,
        evertrace_domain::work::TaskIdentityConfidence::Provisional
    );
    assert!(created.scope_memberships.is_empty());
    assert_eq!(
        view.tasks.get(&task).unwrap().revision_id,
        closed.revision_id
    );
}

#[tokio::test]
async fn installed_native_capture_is_weak_durable_and_replay_safe() {
    let (_root, paths, config) = fixture();
    fs::create_dir(&paths.data_root).unwrap();
    fs::set_permissions(&paths.data_root, fs::Permissions::from_mode(0o700)).unwrap();
    for _ in 0..3 {
        evertrace_engine::publish_recovery_runtime(&paths.data_root, &config, None).unwrap();
    }
    let result = install_offline(&paths, false).unwrap();
    assert!(!result.service_available);
    let runtime = RuntimeSnapshot::load(&RuntimeSnapshot::snapshot_path(&paths.data_root)).unwrap();
    assert_eq!(runtime.generation, 3);
    assert_eq!(
        runtime.recovery_gate,
        evertrace_capture::RecoveryGateMode::Disabled
    );
    let mut native = serde_json::json!({"cwd": paths.data_root, "hook_event_name":"PreToolUse", "model":"test", "permission_mode":"default", "session_id":"installed-session", "tool_input":{"command":"echo protected-native-input"}, "tool_name":"Bash", "tool_use_id":"tool-1", "transcript_path":null, "turn_id":"turn-1"});
    let bytes = serde_json::to_vec(&native).unwrap();
    // Raw native tool events no longer write to spool/CAS.
    invoke(&paths, &bytes);
    let mut post_native = native.clone();
    post_native["hook_event_name"] = "PostToolUse".into();
    post_native["tool_name"] = "apply_patch".into();
    post_native["tool_response"] = serde_json::json!({"output":"updated"});
    invoke(&paths, &serde_json::to_vec(&post_native).unwrap());
    let (spool_check, _) =
        DurableSpool::open(runtime.spool_dir.clone(), runtime.spool_limits().unwrap()).unwrap();
    assert!(spool_check.read_active().unwrap().is_empty());
    drop(spool_check);

    // Explicit v5 CaptureHookInput remains weak, durable, and replay-safe.
    invoke_capture(&paths, &bytes);
    invoke_capture(&paths, &bytes);
    native["hook_event_name"] = "PostToolUse".into();
    native["tool_name"] = "apply_patch".into();
    native["tool_response"] = serde_json::json!({"output":"updated"});
    invoke_capture(&paths, &serde_json::to_vec(&native).unwrap());
    let (mut spool, _) =
        DurableSpool::open(runtime.spool_dir.clone(), runtime.spool_limits().unwrap()).unwrap();
    assert_eq!(spool.read_active().unwrap().len(), 3);
    native["input_version"] = 5.into();
    invoke(&paths, &serde_json::to_vec(&native).unwrap());
    native.as_object_mut().unwrap().remove("input_version");
    native.as_object_mut().unwrap().remove("tool_response");
    invoke(&paths, &serde_json::to_vec(&native).unwrap());
    invoke(
        &paths,
        &vec![b'x'; evertrace_codex::hook_input::MAX_CAPTURE_HOOK_INPUT + 1],
    );
    assert_eq!(spool.read_active().unwrap().len(), 3);
    spool.seal_active(runtime.generation).unwrap();
    let replay = spool
        .sealed_segments(16)
        .unwrap()
        .into_iter()
        .map(|segment| (segment.path().to_owned(), fs::read(segment.path()).unwrap()))
        .collect::<Vec<_>>();
    drop(spool);
    let writer = JournalWriter::open(&paths.data_root).await.unwrap();
    let (handle, actor) = spawn_writer(writer, 16).unwrap();
    let ingest =
        EvidenceIngestor::new(runtime, handle.clone(), config.hash(), "s34-install-test").unwrap();
    assert_eq!(ingest.drain_once().await.unwrap().committed_frames, 3);
    let snapshot = handle.project().await.unwrap();
    let mut sources = std::collections::BTreeSet::new();
    for row in snapshot.data_rows() {
        if let Some(payload) = row.payload_json.as_deref() {
            if let Ok(JournalPayload::SourceObservationRecorded(value)) =
                serde_json::from_str(payload)
            {
                assert_eq!(
                    value.identity_strength,
                    IdentityStrength::SynthesizedBestEffort
                );
                assert_eq!(value.capture_completeness, CaptureCompleteness::Partial);
                assert_eq!(
                    value.correlation.admission,
                    CorrelationAdmission::Unavailable
                );
                sources.insert(value.source_instance_id);
            }
            if let Ok(JournalPayload::SourceReceiptRecorded(value)) = serde_json::from_str(payload)
            {
                assert_eq!(value.close_watermark, None);
                assert_eq!(value.previous_source_revision, None);
                assert_eq!(
                    value.source_revision_mode,
                    evertrace_domain::evidence::SourceRevisionMode::Append
                );
                assert_eq!(
                    (value.source_sequence, value.source_sequence_origin),
                    (0, Some(0))
                );
                assert_eq!(value.capture_completeness, CaptureCompleteness::Partial);
            }
        }
    }
    assert_eq!(sources.len(), 3);
    let cas = evertrace_capture::CasStore::open_existing(paths.data_root.join("cas")).unwrap();
    let digest = snapshot
        .data_rows()
        .find_map(|row| {
            match serde_json::from_str::<JournalPayload>(row.payload_json.as_deref()?).ok()? {
                JournalPayload::SourceReceiptRecorded(receipt) => {
                    Some(evertrace_capture::CasStore::parse_digest(&receipt.cas_ref).unwrap())
                }
                _ => None,
            }
        })
        .unwrap();
    assert_eq!(
        cas.read_bounded(&digest, 0, 8 << 20),
        Err(evertrace_capture::CasError::ReadBudgetExceeded)
    );
    assert_eq!(
        cas.read_bounded(&digest, 8 << 20, 0),
        Err(evertrace_capture::CasError::ReadBudgetExceeded)
    );
    let blob = cas.blob_path(&digest);
    let original_blob = fs::read(&blob).unwrap();
    let mut bad_header = original_blob.clone();
    bad_header[16..24].copy_from_slice(&u64::MAX.to_be_bytes());
    fs::write(&blob, bad_header).unwrap();
    assert_eq!(
        cas.read_bounded(&digest, 8 << 20, 8 << 20),
        Err(evertrace_capture::CasError::ReadBudgetExceeded)
    );
    fs::write(&blob, original_blob).unwrap();
    assert_eq!(
        cas.read_bounded(&digest, 8 << 20, 8 << 20).unwrap().0,
        cas.read(&digest).unwrap()
    );
    for (path, bytes) in replay {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        file.write_all(&bytes).unwrap();
        file.sync_all().unwrap();
    }
    assert_eq!(ingest.drain_once().await.unwrap().replayed_frames, 3);
    assert_eq!(handle.project().await.unwrap().frontier, snapshot.frontier);
    use evertrace_engine::{
        HostCanaryRequest, HostCanaryService, HostCanaryStatus, McpBindingAuthority,
    };
    let bindings = McpBindingAuthority::from_device_key_dir(&paths.data_root.join("keys")).unwrap();
    let canary = HostCanaryService::new(
        handle.clone(),
        paths.data_root.clone(),
        paths.config.clone(),
        config.hash(),
        bindings.clone(),
    );
    let request = || HostCanaryRequest {
        host_executable: paths.host_executable.to_string_lossy().into_owned(),
        host_config: paths.host_config.to_string_lossy().into_owned(),
    };
    fs::write(
        &paths.host_executable,
        concat!(
            "#!/bin/sh\n",
            "if [ \"$1\" = --version ]; then echo 'codex-cli 0.1.0'; exit 0; fi\n",
            "if [ \"$1\" = features ]; then echo 'hooks experimental true'; exit 0; fi\n",
            "exit 1\n",
        ),
    )
    .unwrap();
    let result = canary.run(request()).await;
    assert_eq!(result.status, HostCanaryStatus::Observed);
    assert!(result.installed_path_observed());
    assert!(
        result.native_delivery_observed
            && result.mcp_claim_consumed
            && !result.capture_receipt_observed
    );
    assert_eq!(canary.current(), Some(result.clone()));
    let restarted = HostCanaryService::new(
        handle.clone(),
        paths.data_root.clone(),
        paths.config.clone(),
        config.hash(),
        bindings,
    );
    assert!(restarted.current().is_none());
    let mut changed = fs::read(&paths.host_config).unwrap();
    changed.extend_from_slice(b"\n# changed after probe\n");
    fs::write(&paths.host_config, changed).unwrap();
    assert_eq!(
        canary.current().unwrap().status,
        HostCanaryStatus::IdentityChanged
    );
    let invalidated = canary.current().unwrap();
    assert!(!invalidated.native_delivery_observed && !invalidated.mcp_claim_consumed);
    fs::write(
        &paths.host_executable,
        "#!/bin/sh\necho unsupported\nexit 1\n",
    )
    .unwrap();
    let failed = canary.run(request()).await;
    assert_eq!(failed.status, HostCanaryStatus::Unavailable);
    assert!(
        !failed.native_delivery_observed
            && !failed.mcp_claim_consumed
            && !failed.capture_receipt_observed
    );
    assert!(
        fs::read_dir(paths.data_root.join("runtime"))
            .unwrap()
            .all(|entry| {
                let name = entry.unwrap().file_name().to_string_lossy().into_owned();
                !name.starts_with("canary-") && !name.starts_with("smoke-")
            })
    );
    drop(canary);
    drop(restarted);
    drop(ingest);
    drop(handle);
    actor.await.unwrap().unwrap();
}

#[test]
fn owned_merge_idempotence_uninstall_and_unknown_owner() {
    let (root, paths, _) = fixture();
    fs::create_dir(paths.host_config.parent().unwrap()).unwrap();
    let original = "# user comment\nmodel = 'user-choice'\n[mcp_servers.other]\ncommand = 'other'\n[hooks]\n[[hooks.SessionStart]]\nmatcher = '*'\nhooks = [{type = 'command', command = 'user-hook'}]\n";
    fs::write(&paths.host_config, original).unwrap();
    service(&paths, "exit 0");
    let first = install_offline(&paths, false).unwrap();
    assert!(first.service_available);
    assert!(
        fs::read_to_string(&paths.host_config)
            .unwrap()
            .starts_with(original)
    );
    let installed = fs::read(&paths.host_config).unwrap();
    let installed_text = String::from_utf8(installed.clone()).unwrap();
    assert_eq!(installed_text.matches("[[hooks.SessionStart]]").count(), 2);
    assert!(installed_text.contains("matcher = \"startup\""));
    assert_eq!(
        evertrace_codex::install::validate_installed_wiring(
            &paths.data_root,
            &paths.config,
            &paths.host_config
        )
        .unwrap(),
        paths.mcp
    );
    let unknown_command = String::from_utf8(installed.clone())
        .unwrap()
        .replace(paths.mcp.to_str().unwrap(), "/tmp/unknown-evertrace-mcp");
    fs::write(&paths.host_config, &unknown_command).unwrap();
    assert!(install_offline(&paths, false).is_err());
    assert_eq!(
        fs::read_to_string(&paths.host_config).unwrap(),
        unknown_command
    );
    let tampered_args = String::from_utf8(installed.clone())
        .unwrap()
        .replace(paths.config.to_str().unwrap(), "/tmp/other-evertrace.toml");
    fs::write(&paths.host_config, &tampered_args).unwrap();
    assert!(install_offline(&paths, false).is_err());
    assert_eq!(
        fs::read_to_string(&paths.host_config).unwrap(),
        tampered_args
    );
    fs::write(&paths.host_config, &installed).unwrap();
    let wiring_hash = || {
        evertrace_codex::install::installed_wiring_hash(
            &paths.data_root,
            &paths.config,
            &paths.host_config,
        )
        .unwrap()
        .1
    };
    let hash = wiring_hash();
    let mut with_comment = installed.clone();
    with_comment.extend_from_slice(b"\n# unrelated user setting\n");
    fs::write(&paths.host_config, with_comment).unwrap();
    assert_eq!(wiring_hash(), hash);
    fs::write(&paths.host_config, &installed).unwrap();
    assert!(install_offline(&paths, false).unwrap().backups.is_empty());
    assert_eq!(fs::read(&paths.host_config).unwrap(), installed);
    let host_state = "\n[hooks.state.\"private:pre_tool_use:0:0\"]\ntrusted_hash = 'sha256:review-state' # keep exact\n[projects.\"/private/work\"]\ntrust_level = 'trusted'\n[mcp_servers.evertrace.tools.evertrace]\napproval_mode = 'approve'\n";
    let with_state = String::from_utf8(installed.clone()).unwrap().replace(
        "# END EverTrace managed wiring v1",
        &format!("{host_state}# END EverTrace managed wiring v1"),
    );
    fs::write(&paths.host_config, &with_state).unwrap();
    assert_eq!(wiring_hash(), hash);
    assert!(install_offline(&paths, false).unwrap().backups.is_empty());
    assert_eq!(fs::read_to_string(&paths.host_config).unwrap(), with_state);
    install_offline(&paths, true).unwrap();
    let uninstalled = fs::read_to_string(&paths.host_config).unwrap();
    assert!(uninstalled.contains(host_state));
    assert!(!uninstalled.contains("--runtime-snapshot"));
    install_offline(&paths, false).unwrap();
    assert!(
        fs::read_to_string(&paths.host_config)
            .unwrap()
            .contains(host_state)
    );
    assert_eq!(wiring_hash(), hash);
    let ambiguous = format!("{with_state}# BEGIN EverTrace managed wiring v1\n");
    fs::write(&paths.host_config, &ambiguous).unwrap();
    assert!(install_offline(&paths, false).is_err());
    assert_eq!(fs::read_to_string(&paths.host_config).unwrap(), ambiguous);
    fs::write(&paths.host_config, &installed).unwrap();
    fs::write(paths.data_root.join("user-data"), b"keep").unwrap();
    install_offline(&paths, true).unwrap();
    let removed = fs::read_to_string(&paths.host_config).unwrap();
    assert!(removed.starts_with(original));
    assert!(removed[original.len()..].trim().is_empty());
    assert_eq!(
        fs::read(paths.data_root.join("user-data")).unwrap(),
        b"keep"
    );
    assert!(!paths.unit.exists());
    fs::write(
        &paths.host_config,
        "[mcp_servers.evertrace]\ncommand='user-owned'\n",
    )
    .unwrap();
    assert!(install_offline(&paths, false).is_err());
    assert!(
        fs::read_to_string(&paths.host_config)
            .unwrap()
            .contains("user-owned")
    );
    fs::write(&paths.host_config, original).unwrap();
    fs::write(&paths.unit, "# another installation\n").unwrap();
    assert!(install_offline(&paths, false).is_err());
    assert_eq!(
        fs::read_to_string(&paths.unit).unwrap(),
        "# another installation\n"
    );

    let missing_mcp = root.path().join("missing-package/evertrace-mcp");
    let missing_host = root.path().join("missing-thin-host/config.toml");
    let missing_unit = root.path().join("missing-thin-service/evertraced.service");
    fs::create_dir_all(missing_host.parent().unwrap()).unwrap();
    let missing_owned = String::from_utf8(installed)
        .unwrap()
        .replace(paths.mcp.to_str().unwrap(), missing_mcp.to_str().unwrap())
        .replace(
            paths.host_config.to_str().unwrap(),
            missing_host.to_str().unwrap(),
        );
    fs::write(&missing_host, missing_owned).unwrap();
    let missing_paths = ManagedInstallPaths {
        data_root: paths.data_root.clone(),
        host_config: missing_host.clone(),
        unit: missing_unit,
        config: paths.config.clone(),
        cli: paths.cli.clone(),
        mcp: missing_mcp.clone(),
        hook: paths.hook.clone(),
        daemon: paths.daemon.clone(),
        systemctl: root.path().join("missing-systemctl"),
        host_executable: paths.host_executable.clone(),
    };
    assert!(
        evertrace_codex::install::validate_installed_wiring(
            &missing_paths.data_root,
            &missing_paths.config,
            &missing_paths.host_config
        )
        .is_err()
    );
    install_offline(&missing_paths, true).unwrap();
    assert!(
        !fs::read_to_string(&missing_host)
            .unwrap()
            .contains("mcp_servers.evertrace")
    );
    assert!(!missing_mcp.exists());
}

#[tokio::test]
async fn doctor_reads_current_state_and_only_cli_refresh_runs_the_selected_host() {
    use evertrace_protocol::{
        LocalClient,
        command::{Command as Rpc, RunHostCanaryCommand},
        dto::ClientKind,
    };
    use std::time::{Duration, Instant};
    let (_root, paths, config) = fixture();
    let mut config = config.config().clone();
    config.llm.enabled = false;
    fs::write(
        &paths.config,
        EffectiveConfig::new(config).unwrap().to_toml().unwrap(),
    )
    .unwrap();
    install_offline(&paths, false).unwrap();
    let marker = paths.data_root.join("host-probe-called");
    fs::write(
        &paths.host_executable,
        format!(
            "#!/bin/sh\ntouch '{}'\necho unsupported\n",
            marker.display()
        ),
    )
    .unwrap();
    struct Daemon(std::process::Child);
    impl Drop for Daemon {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut daemon = Daemon(
        Command::new(&paths.daemon)
            .arg("--config")
            .arg(&paths.config)
            .env("CODEX_HOME", paths.host_config.parent().unwrap())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let socket = paths.data_root.join("runtime/evertraced-v1.sock");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if evertrace_protocol::request_health(&socket, "s34-test", Duration::from_millis(100))
            .await
            .is_ok()
        {
            break;
        }
        assert!(Instant::now() < deadline && daemon.0.try_wait().unwrap().is_none());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let doctor = |refresh: bool| {
        let mut command = Command::new(&paths.cli);
        command
            .arg("--config")
            .arg(&paths.config)
            .arg("--doctor")
            .env("CODEX_HOME", paths.host_config.parent().unwrap());
        if refresh {
            command.arg("--refresh-host").arg(&paths.host_executable);
        }
        command.output().unwrap()
    };
    let read = doctor(false);
    assert!(read.status.success());
    let read_text = String::from_utf8(read.stdout).unwrap();
    assert!(read_text.contains("host_canary=not_run"));
    assert!(read_text.contains("llm_daily_calls=Disabled"));
    assert!(read_text.contains("journal: schema=Some(true)"));
    assert!(read_text.contains("fts_metadata=Checked"));
    assert!(read_text.contains("journal_content=NotChecked"));
    assert!(read_text.contains("acceptance_a_f=NotRun"));
    let mut system = LocalClient::connect(
        &socket,
        "s34-test",
        ClientKind::Cli,
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    let response = system
        .request(
            evertrace_domain::ids::RequestId::new_v7(),
            Rpc::HumanGovernance(evertrace_protocol::dto::HumanGovernanceRequest::Read {
                request: evertrace_protocol::dto::HumanReadRequest::Diagnostics,
            }),
        )
        .await
        .unwrap();
    let evertrace_protocol::response::Response::HumanGovernance(system_response) = response else {
        panic!("current System response missing")
    };
    let evertrace_protocol::dto::HumanGovernanceResponse::Diagnostics {
        diagnostics: report,
        ..
    } = &system_response
    else {
        panic!("current System diagnostics missing")
    };
    assert!(report.validate());
    assert!(read_text.contains(&format!("diagnostics_config_hash={}", report.config_hash)));
    assert!(
        report
            .checks
            .iter()
            .any(|check| check.name == "fts_metadata"
                && check.state == evertrace_protocol::dto::HumanDiagnosticState::Checked)
    );
    let encoded = evertrace_protocol::frame::canonical_json(&system_response).unwrap();
    assert!(encoded.len() < 16 * 1024);
    let mut small_frame = Vec::new();
    assert!(matches!(
        evertrace_protocol::frame::write_frame_sync(&mut small_frame, &system_response, 1024),
        Err(evertrace_protocol::frame::FrameError::Oversize)
    ));
    assert!(small_frame.is_empty());
    assert!(!marker.exists());
    let mut hook = LocalClient::connect(
        &socket,
        "s34-test",
        ClientKind::Hook,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert!(
        hook.request(
            evertrace_domain::ids::RequestId::new_v7(),
            Rpc::RunHostCanary(RunHostCanaryCommand {
                host_executable: paths.host_executable.to_string_lossy().into_owned(),
                host_config: paths.host_config.to_string_lossy().into_owned(),
            })
        )
        .await
        .is_err()
    );
    assert!(!marker.exists());
    let refresh = doctor(true);
    assert!(refresh.status.success());
    assert!(
        String::from_utf8(refresh.stdout)
            .unwrap()
            .contains("Unavailable")
    );
    assert!(marker.exists());
    let current = doctor(false);
    assert!(current.status.success());
    assert!(
        String::from_utf8(current.stdout)
            .unwrap()
            .contains("Unavailable")
    );
    daemon.0.kill().unwrap();
    daemon.0.wait().unwrap();
    for name in ["cas", "spool"] {
        let path = paths.data_root.join(name);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o770)).unwrap();
        let invalid = doctor(false);
        assert!(!invalid.status.success());
        assert!(
            String::from_utf8(invalid.stdout)
                .unwrap()
                .contains(&format!(
                    "{name}_metadata: expected_type=true private=false"
                ))
        );
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o770
        );
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let down = doctor(false);
    assert!(!down.status.success());
    let down = String::from_utf8(down.stdout).unwrap();
    assert!(down.contains("config=valid") && down.contains("daemon=unavailable"));
    fs::write(&paths.config, "not valid = [toml\nDOCTOR_SECRET_MARKER").unwrap();
    let invalid = doctor(false);
    assert!(!invalid.status.success());
    let invalid_output = format!(
        "{}{}",
        String::from_utf8(invalid.stdout).unwrap(),
        String::from_utf8(invalid.stderr).unwrap()
    );
    assert!(invalid_output.contains("config=invalid_or_unreadable"));
    assert!(!invalid_output.contains("DOCTOR_SECRET_MARKER"));
    assert_eq!(
        fs::read_to_string(&paths.config).unwrap(),
        "not valid = [toml\nDOCTOR_SECRET_MARKER"
    );
}

#[test]
fn failed_owned_service_uninstalls_without_restart_on_rollback() {
    let (_root, paths, _) = fixture();
    service(&paths, "exit 0");
    install_offline(&paths, false).unwrap();
    let installed = fs::read(&paths.host_config).unwrap();
    let unit = fs::read(&paths.unit).unwrap();
    let started = paths.data_root.join("unexpected-start");
    service(
        &paths,
        &format!(
            "if [ \"$2\" = start ]; then touch '{}'; fi\nif [ \"$2\" = daemon-reload ]; then exit 1; fi\nexit 0",
            started.display()
        ),
    );
    let failed = fs::read_to_string(&paths.systemctl)
        .unwrap()
        .replace("echo inactive", "echo failed");
    fs::write(&paths.systemctl, &failed).unwrap();
    assert!(install_offline(&paths, true).is_err());
    assert_eq!(fs::read(&paths.host_config).unwrap(), installed);
    assert_eq!(fs::read(&paths.unit).unwrap(), unit);
    assert!(!started.exists());
    fs::write(
        &paths.systemctl,
        failed.replace("then exit 1; fi", "then exit 0; fi"),
    )
    .unwrap();
    install_offline(&paths, true).unwrap();
    assert!(!paths.unit.exists());
    assert!(!started.exists());
    assert!(
        !fs::read_to_string(&paths.host_config)
            .unwrap()
            .contains("BEGIN EverTrace")
    );
}

#[test]
fn service_failure_rolls_back_but_never_overwrites_concurrent_user_edit() {
    for concurrent in [false, true] {
        let (_root, paths, _) = fixture();
        fs::create_dir(paths.host_config.parent().unwrap()).unwrap();
        fs::write(&paths.host_config, "# original\n").unwrap();
        let edit = if concurrent {
            format!(
                "printf '# concurrent user edit\\n' >> '{}'",
                paths.host_config.display()
            )
        } else {
            ":".into()
        };
        service(
            &paths,
            &format!("if [ \"$2\" = enable ]; then {edit}; exit 1; fi\nexit 0"),
        );
        let failure = install_offline(&paths, false).unwrap_err();
        let host = fs::read_to_string(&paths.host_config).unwrap();
        if concurrent {
            assert!(host.contains("# concurrent user edit"));
            assert!(failure.preserved.contains(&paths.host_config));
        } else {
            assert_eq!(host, "# original\n");
        }
        assert!(!paths.unit.exists());
    }
    let (_root, paths, _) = fixture();
    fs::create_dir(paths.host_config.parent().unwrap()).unwrap();
    fs::write(&paths.host_config, "# before\n").unwrap();
    service(
        &paths,
        &format!(
            "if [ \"$2\" = show ]; then printf '# concurrent before write\\n' >> '{}'; fi\nexit 0",
            paths.host_config.display()
        ),
    );
    assert!(install_offline(&paths, false).is_err());
    assert_eq!(
        fs::read_to_string(&paths.host_config).unwrap(),
        "# before\n# concurrent before write\n"
    );
    assert!(!paths.unit.exists());
}

#[test]
fn unsupported_host_and_bounded_service_probe_never_publish_wiring() {
    let (_root, paths, _) = fixture();
    fs::write(&paths.host_executable, "#!/bin/sh\necho unsupported\n").unwrap();
    assert!(install_offline(&paths, false).is_err());
    assert!(!paths.host_config.exists());
    let (_root, paths, _) = fixture();
    service(&paths, "sleep 10");
    let started = std::time::Instant::now();
    let error = install_offline(&paths, false).unwrap_err();
    assert_eq!(
        error.cause,
        evertrace_codex::install::InstallError::ResourceExhausted
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(6));
    assert!(!paths.host_config.exists());
    assert!(!paths.unit.exists());
}

#[tokio::test]
async fn multi_host_codex_and_pi_install_uninstall_coexistence_and_pi_canary() {
    use evertrace_engine::{
        HostCanaryRequest, HostCanaryService, HostCanaryStatus, McpBindingAuthority,
    };

    let (root, codex_paths, config) = fixture();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    service(&codex_paths, "exit 0");
    let config_bytes = fs::read(&codex_paths.config).unwrap();

    // 1. Install Codex offline.
    let codex_installed = install_offline(&codex_paths, false).unwrap();
    assert!(codex_installed.service_available);
    assert!(codex_paths.host_config.exists());
    assert!(codex_paths.unit.exists());

    // 2. Install Pi offline alongside Codex using a managed symlink launcher (like ~/.local/bin/pi).
    let pi_agent_dir = root.path().join("pi-agent");
    let pi_target_dir = pi_agent_dir.join("bin");
    let pi_link_dir = root.path().join("bin");
    for dir in [&pi_agent_dir, &pi_target_dir, &pi_link_dir] {
        fs::create_dir(dir).unwrap();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let pi_target = pi_target_dir.join("pi");
    fs::write(
        &pi_target,
        "#!/bin/sh\nif [ \"$1\" = --version ]; then echo '0.42.0'; exit 0; fi\nexit 1\n",
    )
    .unwrap();
    fs::set_permissions(&pi_target, fs::Permissions::from_mode(0o700)).unwrap();
    let pi_executable = pi_link_dir.join("pi");
    std::os::unix::fs::symlink(&pi_target, &pi_executable).unwrap();
    let pi_paths = ManagedInstallPaths {
        data_root: codex_paths.data_root.clone(),
        host_config: pi_agent_dir.join("mcp.json"),
        unit: codex_paths.unit.clone(),
        config: codex_paths.config.clone(),
        cli: codex_paths.cli.clone(),
        mcp: codex_paths.mcp.clone(),
        hook: codex_paths.hook.clone(),
        daemon: codex_paths.daemon.clone(),
        systemctl: codex_paths.systemctl.clone(),
        host_executable: pi_executable.clone(),
    };
    let pi_installed =
        evertrace_pi::install::install_offline(&pi_paths, &config_bytes, || Ok(())).unwrap();
    assert!(pi_installed.service_available);
    let pi_ext = evertrace_pi::install::managed_extension_path(&pi_paths.host_config).unwrap();
    assert!(pi_paths.host_config.exists());
    assert!(pi_ext.exists());
    assert!(codex_paths.host_config.exists());
    let mcp_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&pi_paths.host_config).unwrap()).unwrap();
    let entry = &mcp_json["mcpServers"]["evertrace"];
    assert_eq!(entry["exposure"].as_str(), Some("deferred"));
    assert!(entry["description"].as_str().unwrap().chars().count() < 250);

    // 3. Multi-host HostCanaryService runs Codex and Pi independently without clobbering.
    let writer = JournalWriter::open(&codex_paths.data_root).await.unwrap();
    let (handle, actor) = spawn_writer(writer, 16).unwrap();
    let bindings =
        McpBindingAuthority::from_device_key_dir(&codex_paths.data_root.join("keys")).unwrap();
    let canary = HostCanaryService::new(
        handle.clone(),
        codex_paths.data_root.clone(),
        codex_paths.config.clone(),
        config.hash(),
        bindings,
    );
    let hosts = canary.registered_hosts();
    assert!(hosts.iter().any(|h| h.host_id == "codex_installed"));
    assert!(hosts.iter().any(|h| h.host_id == "pi_installed"));
    assert!(canary.run_registered("unknown_host", None).await.is_err());

    let codex_diag = canary
        .run(HostCanaryRequest {
            host_executable: codex_paths.host_executable.to_string_lossy().into_owned(),
            host_config: codex_paths.host_config.to_string_lossy().into_owned(),
        })
        .await;
    assert_eq!(codex_diag.status, HostCanaryStatus::Observed);
    assert!(codex_diag.native_delivery_observed && codex_diag.mcp_claim_consumed);

    let pi_diag = canary
        .run(HostCanaryRequest {
            host_executable: pi_paths.host_executable.to_string_lossy().into_owned(),
            host_config: pi_paths.host_config.to_string_lossy().into_owned(),
        })
        .await;
    assert_eq!(pi_diag.status, HostCanaryStatus::Observed);
    assert!(pi_diag.installed_path_observed());
    assert!(
        pi_diag.native_delivery_observed
            && pi_diag.mcp_claim_consumed
            && pi_diag.capture_receipt_observed
    );
    // Per-host state isolation: Codex status remains Observed after Pi ran.
    assert_eq!(
        canary.current_for_host("codex_installed"),
        Some(codex_diag.clone())
    );
    assert_eq!(canary.current_for_host("pi_installed"), Some(pi_diag));

    // Mutating Pi's managed extension invalidates ONLY pi_installed, not codex_installed.
    let original_ext = fs::read(&pi_ext).unwrap();
    let mut tampered_ext = original_ext.clone();
    tampered_ext.extend_from_slice(b"\n// tampered\n");
    fs::write(&pi_ext, &tampered_ext).unwrap();
    assert_eq!(
        canary.current_for_host("pi_installed").unwrap().status,
        HostCanaryStatus::IdentityChanged
    );
    assert_eq!(
        canary.current_for_host("codex_installed").unwrap().status,
        HostCanaryStatus::Observed
    );
    fs::write(&pi_ext, &original_ext).unwrap();

    // No leaked smoke workspaces in data_root/runtime.
    assert!(
        fs::read_dir(codex_paths.data_root.join("runtime"))
            .unwrap()
            .all(|entry| {
                let name = entry.unwrap().file_name().to_string_lossy().into_owned();
                !name.starts_with("smoke-")
            })
    );

    // 4. Uninstall Pi only -> Codex wiring and shared evertraced.service stay intact.
    evertrace_pi::install::uninstall_offline(&pi_paths, &config_bytes, false).unwrap();
    assert!(!pi_ext.exists());
    assert!(codex_paths.host_config.exists());
    assert!(codex_paths.unit.exists());
    assert!(
        evertrace_codex::install::validate_installed_wiring(
            &codex_paths.data_root,
            &codex_paths.config,
            &codex_paths.host_config,
        )
        .is_ok()
    );

    // 5. Uninstall last remaining host (Codex) -> removes Codex wiring and shared service unit.
    evertrace_codex::install::managed_uninstall_with_service(&codex_paths, &config_bytes, true)
        .unwrap();
    assert!(!codex_paths.unit.exists());

    drop(canary);
    drop(handle);
    actor.await.unwrap().unwrap();
}

#[tokio::test]
async fn pi_flat_session_dir_and_fresh_first_turn_work_on_fresh_daemon_via_real_hook() {
    use std::io::Write;
    use std::time::{Duration, Instant};

    let (root, codex_paths, _) = fixture();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    service(&codex_paths, "exit 0");
    let config_bytes = fs::read(&codex_paths.config).unwrap();

    // Workspace git repo trusted ONLY in Pi's `trust.json` (no Codex config.toml trust).
    let workspace = root.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    fs::set_permissions(&workspace, fs::Permissions::from_mode(0o700)).unwrap();
    for args in [
        &["init", "-q", "-b", "main"][..],
        &["commit", "--allow-empty", "-qm", "pi flat hook e2e"][..],
    ] {
        let out = Command::new("git")
            .arg("-C")
            .arg(&workspace)
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
            ])
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
    }
    let workspace = fs::canonicalize(workspace).unwrap();

    // Install Pi offline under a custom PI_CODING_AGENT_DIR with NO standard `sessions/` dir.
    let pi_agent_dir = root.path().join("pi-agent");
    let pi_bin_dir = root.path().join("bin");
    for dir in [&pi_agent_dir, &pi_bin_dir] {
        fs::create_dir(dir).unwrap();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::write(
        pi_agent_dir.join("trust.json"),
        serde_json::json!({ workspace.to_string_lossy().to_string(): true }).to_string(),
    )
    .unwrap();
    let pi_exe = pi_bin_dir.join("pi");
    fs::write(
        &pi_exe,
        "#!/bin/sh\nif [ \"$1\" = --version ]; then echo '1.8.0'; exit 0; fi\nexit 1\n",
    )
    .unwrap();
    fs::set_permissions(&pi_exe, fs::Permissions::from_mode(0o700)).unwrap();
    let pi_paths = ManagedInstallPaths {
        data_root: codex_paths.data_root.clone(),
        host_config: pi_agent_dir.join("mcp.json"),
        unit: codex_paths.unit.clone(),
        config: codex_paths.config.clone(),
        cli: codex_paths.cli.clone(),
        mcp: codex_paths.mcp.clone(),
        hook: codex_paths.hook.clone(),
        daemon: codex_paths.daemon.clone(),
        systemctl: codex_paths.systemctl.clone(),
        host_executable: pi_exe,
    };
    evertrace_pi::install::install_offline(&pi_paths, &config_bytes, || Ok(())).unwrap();

    // Custom flat `--session-dir` completely outside `pi-agent/sessions/`.
    let flat_dir = root.path().join("custom-flat-sessions");
    fs::create_dir(&flat_dir).unwrap();
    fs::set_permissions(&flat_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let session_id = "019d0000-0000-7000-8000-00000000f201";
    let flat_transcript = flat_dir.join(format!("2026-10-18T12-34-56-789Z_{session_id}.jsonl"));

    // Start a brand-new daemon (`session_catalog_report` starts as `None`).
    struct Daemon(std::process::Child);
    impl Drop for Daemon {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let daemon = Daemon(
        Command::new(&pi_paths.daemon)
            .env_clear()
            .env("HOME", root.path())
            .env("PATH", std::env::var_os("PATH").expect("test PATH"))
            .arg("--config")
            .arg(&pi_paths.config)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(fs::File::create(root.path().join("pi-flat-daemon.log")).unwrap())
            .spawn()
            .unwrap(),
    );
    let socket = pi_paths.data_root.join("runtime/evertraced-v1.sock");
    let snapshot_path = evertrace_capture::RuntimeSnapshot::snapshot_path(&pi_paths.data_root);
    let deadline = Instant::now() + Duration::from_secs(15);
    while !package_health(socket.clone()).await || !snapshot_path.exists() {
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let invoke_hook = |payload: serde_json::Value| {
        let mut child = Command::new(&pi_paths.hook)
            .env_clear()
            .env("HOME", root.path())
            .env("PI_CODING_AGENT_DIR", &pi_agent_dir)
            .env("PATH", std::env::var_os("PATH").expect("test PATH"))
            .args(["--runtime-snapshot", snapshot_path.to_str().unwrap()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.to_string().as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{output:?}");
    };

    // 1. SessionStart fires BEFORE Pi creates the flat `.jsonl` file.
    invoke_hook(serde_json::json!({
        "host_kind": "pi",
        "cwd": workspace,
        "hook_event_name": "SessionStart",
        "model": "claude-sonnet-4-5",
        "permission_mode": "default",
        "session_id": session_id,
        "source": "startup",
        "transcript_path": flat_transcript,
    }));

    // 2. Pi lazily creates the flat `.jsonl` on Turn 1 and fires Stop.
    let lines = [
        serde_json::json!({
            "type": "session",
            "version": 3,
            "id": session_id,
            "timestamp": "2026-10-18T12:34:56.789Z",
            "cwd": workspace,
        })
        .to_string(),
        serde_json::json!({
            "type": "message",
            "id": "u1",
            "parentId": serde_json::Value::Null,
            "timestamp": "2026-10-18T12:35:00.000Z",
            "message": {"role": "user", "content": [{"type": "text", "text": "FLAT_TURN_1_PROMPT"}]}
        })
        .to_string(),
        serde_json::json!({
            "type": "message",
            "id": "a1",
            "parentId": "u1",
            "timestamp": "2026-10-18T12:35:01.000Z",
            "message": {"role": "assistant", "content": [{"type": "text", "text": "FLAT_TURN_1_REPLY"}]}
        })
        .to_string(),
    ];
    fs::write(&flat_transcript, format!("{}\n", lines.join("\n"))).unwrap();
    fs::set_permissions(&flat_transcript, fs::Permissions::from_mode(0o600)).unwrap();

    invoke_hook(serde_json::json!({
        "host_kind": "pi",
        "cwd": workspace,
        "hook_event_name": "Stop",
        "model": "claude-sonnet-4-5",
        "permission_mode": "default",
        "session_id": session_id,
        "turn_id": "turn-0-abc12345",
        "reason": "agent_end",
        "transcript_path": flat_transcript,
    }));

    // Give the running daemon's BackgroundScheduler time to import Turn 1 automatically.
    let source_key = format!("session-pi:{session_id}");
    let import_deadline = Instant::now() + Duration::from_secs(10);
    let mut imported_turn_1 = false;
    while Instant::now() < import_deadline {
        if let Ok(reader) =
            evertrace_store::StoreReadHandle::open_read_only(&pi_paths.data_root).await
            && let Ok(rows) = reader.journal_rows().await
        {
            let has_prompt = rows.iter().any(|row| {
                matches!(
                    row.payload(),
                    Ok(evertrace_store::JournalPayload::EvidenceSurfaceRecorded(surface))
                        if surface.protected_text.contains("FLAT_TURN_1_PROMPT")
                )
            });
            if has_prompt {
                imported_turn_1 = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    drop(daemon);

    assert!(
        imported_turn_1,
        "expected fresh daemon to resolve verified Pi trust.json for flat --session-dir and import Turn 1"
    );
    let writer = JournalWriter::open(&pi_paths.data_root).await.unwrap();
    let (handle, actor) = spawn_writer(writer, 16).unwrap();
    let ctx = handle
        .session_import_context(&source_key)
        .await
        .unwrap()
        .expect("flat Pi session must be observed");
    assert_eq!(
        ctx.current
            .metadata
            .prospective_origin
            .expect("prospective origin")
            .observed_end,
        0
    );
    drop(handle);
    actor.await.unwrap().unwrap();
}
