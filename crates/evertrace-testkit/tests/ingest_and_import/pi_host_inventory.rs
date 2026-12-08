use std::{
    fs,
    io::{BufRead, BufReader},
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

use evertrace_capture::{CasStore, DeviceKeyStore, RuntimeSnapshot};
use evertrace_codex::install::ManagedInstallPaths;
use evertrace_domain::{
    config::{DreamingConfig, EffectiveConfig, LlmConfig},
    ids::RequestId,
    inventory::{
        CapabilityInventoryRecorded, CapabilityInventorySnapshot, InventoryAssetKind,
        InventorySource, InventorySourceScope,
    },
};
use evertrace_engine::{
    BackgroundScheduler, McpActionService, McpBindingAuthority, McpBindingIssue, McpServiceAction,
    McpServiceRequest, McpServiceStatus, SessionImportWorker, SynthesisPlanner,
    jobs::InventoryWorker,
    open_writer,
    repository::{
        HostTrustDecision, NativeHostPeer, ProbeLimits, RepositoryResolveInput,
        observe_session_catalog_report, probe_repository, resolve_repository,
    },
    session_import::SessionCatalogService,
    spawn_writer,
};
use evertrace_store::{JournalPayload, repository::RepositoryCurrentView};
use tempfile::TempDir;
use tokio::sync::RwLock;

const ADAPTER_MANIFEST_HEX: &str =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PI_NODE_HOST_SCRIPT: &str = r#"
const { spawn } = require("node:child_process");
if (process.argv.includes("--version")) {
  process.stdout.write("1.8.0\n");
  process.exit(0);
}
const mcp = process.env.ET_TEST_MCP_BIN;
const cfg = process.env.ET_TEST_EVERTRACE_CFG;
const hostExe = process.env.ET_TEST_HOST_EXE;
const hostCfg = process.env.ET_TEST_HOST_CFG;
const workdir = process.env.ET_TEST_WORKDIR;
const child = spawn(
  mcp,
  ["--config", cfg, "--mcp", "--host-executable", hostExe, "--host-config", hostCfg],
  { cwd: workdir, stdio: ["pipe", "ignore", "ignore"] }
);
const shutdown = () => {
  try { child.kill("SIGKILL"); } catch {}
  process.exit(0);
};
process.stdin.resume();
process.stdin.on("end", shutdown);
process.on("SIGTERM", shutdown);
process.stdout.write(JSON.stringify({ hostPid: process.pid, childPid: child.pid }) + "\n");
"#;

struct LivePiHost {
    host: Child,
    stdin: Option<ChildStdin>,
    child_pid: u32,
}

impl Drop for LivePiHost {
    fn drop(&mut self) {
        drop(self.stdin.take());
        let deadline = Instant::now() + Duration::from_millis(200);
        while Instant::now() < deadline {
            if self.host.try_wait().ok().flatten().is_some() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = self.host.kill();
        let _ = self.host.wait();
    }
}

fn ensure_dir_mode(path: &Path, root: &Path, mode: u32) {
    fs::create_dir_all(path).unwrap();
    let mut cursor = Some(path);
    while let Some(dir) = cursor {
        fs::set_permissions(dir, fs::Permissions::from_mode(mode)).unwrap();
        if dir == root {
            break;
        }
        cursor = dir.parent();
    }
}

fn write_file(path: &Path, root: &Path, bytes: &[u8], mode: u32) {
    if let Some(parent) = path.parent() {
        ensure_dir_mode(parent, root, 0o700);
    }
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn init_git_repo(repo: &Path, root: &Path) {
    ensure_dir_mode(repo, root, 0o700);
    let run = |args: &[&str]| {
        let status = Command::new("git")
            .args(args)
            .current_dir(repo)
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?} failed");
    };
    run(&["init", "-q"]);
    run(&["config", "user.name", "EverTrace Test"]);
    run(&["config", "user.email", "test@evertrace.invalid"]);
    write_file(&repo.join("README.md"), root, b"pi inventory repo\n", 0o600);
    run(&["add", "README.md"]);
    run(&["commit", "-q", "-m", "init"]);
}

fn write_pi_transcript(agent_dir: &Path, root: &Path, session_id: &str, cwd: &Path) -> PathBuf {
    let sessions = agent_dir.join("sessions");
    let project = sessions.join("--pi-inventory-repo--");
    ensure_dir_mode(&project, root, 0o700);
    let path = project.join(format!("2026-10-18T12-34-56-789Z_{session_id}.jsonl"));
    let header = serde_json::json!({
        "type": "session",
        "version": 3,
        "id": session_id,
        "timestamp": "2026-10-18T12:34:56.789Z",
        "cwd": cwd.to_string_lossy(),
    });
    write_file(&path, root, format!("{header}\n").as_bytes(), 0o600);
    path
}

fn setup_managed_launcher_pi(agent_dir: &Path, bin_dir: &Path, root: &Path) -> PathBuf {
    let cli_js = agent_dir.join("install/releases/1.8.0/node_modules/@pi/dist/cli.js");
    write_file(
        &cli_js,
        root,
        format!("#!/usr/bin/env node\n{PI_NODE_HOST_SCRIPT}").as_bytes(),
        0o700,
    );
    let release_bin = agent_dir.join("install/releases/1.8.0/node_modules/.bin/pi");
    ensure_dir_mode(release_bin.parent().unwrap(), root, 0o700);
    symlink(&cli_js, &release_bin).unwrap();

    let launcher = agent_dir.join("bin/pi");
    let launcher_script = format!("#!/bin/sh\nexec \"{}\" \"$@\"\n", release_bin.display());
    write_file(&launcher, root, launcher_script.as_bytes(), 0o700);

    ensure_dir_mode(bin_dir, root, 0o700);
    let link = bin_dir.join("pi");
    symlink(&launcher, &link).unwrap();
    link
}

fn setup_shebang_pi(bin_dir: &Path, root: &Path) -> PathBuf {
    let script = bin_dir.join("pi-shebang");
    write_file(
        &script,
        root,
        format!("#!/usr/bin/env node\n{PI_NODE_HOST_SCRIPT}").as_bytes(),
        0o700,
    );
    script
}

fn install_pi_wiring(
    root: &Path,
    data_root: &Path,
    agent_dir: &Path,
    host_exe: &Path,
) -> (PathBuf, EffectiveConfig) {
    let package = evertrace_testkit::harness::package_bin_dir();
    let default = EffectiveConfig::default();
    let toml_source = default.to_toml().unwrap().replace(
        &default.config().runtime.data_dir,
        data_root.to_str().unwrap(),
    );
    let effective = EffectiveConfig::parse_toml(&toml_source).unwrap();
    let config_path = root.join("evertrace/config.toml");
    let paths = ManagedInstallPaths {
        data_root: data_root.to_path_buf(),
        host_config: agent_dir.join("mcp.json"),
        unit: root.join("systemd/evertraced.service"),
        config: config_path.clone(),
        cli: package.join("evertrace"),
        mcp: package.join("evertrace-mcp"),
        hook: package.join("evertrace-hook"),
        daemon: package.join("evertraced"),
        systemctl: root.join("no-systemctl"),
        host_executable: host_exe.to_path_buf(),
    };
    evertrace_pi::install::install_offline(&paths, toml_source.as_bytes(), || Ok(())).unwrap();
    (config_path, effective)
}

fn spawn_live_pi_host(
    host_exe: &Path,
    extra_args: &[&str],
    home: &Path,
    agent_env: &Path,
    config_path: &Path,
    host_config: &Path,
    workdir: &Path,
) -> LivePiHost {
    let mcp_bin = evertrace_testkit::harness::package_bin_dir().join("evertrace-mcp");
    let mut cmd = Command::new(host_exe);
    cmd.args(extra_args)
        .env("HOME", home)
        .env("PI_CODING_AGENT_DIR", agent_env)
        .env("ET_TEST_MCP_BIN", &mcp_bin)
        .env("ET_TEST_EVERTRACE_CFG", config_path)
        .env("ET_TEST_HOST_EXE", host_exe)
        .env("ET_TEST_HOST_CFG", host_config)
        .env("ET_TEST_WORKDIR", workdir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    let mut host = cmd.spawn().expect("spawn live fake Pi host");
    let stdin = host.stdin.take().unwrap();
    let stdout = host.stdout.take().unwrap();
    let mut line = String::new();
    BufReader::new(stdout).read_line(&mut line).unwrap();
    let info: serde_json::Value = serde_json::from_str(line.trim()).unwrap_or_else(|err| {
        panic!("fake Pi host did not emit PID JSON ({err}): {line:?}");
    });
    let child_pid = info["childPid"].as_u64().unwrap() as u32;
    let expected_exe = fs::canonicalize(&mcp_bin).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if fs::read_link(format!("/proc/{child_pid}/exe")).ok() == Some(expected_exe.clone()) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for evertrace-mcp child execve"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    LivePiHost {
        host,
        stdin: Some(stdin),
        child_pid,
    }
}

struct PiInventoryHarness {
    _temp: TempDir,
    root: PathBuf,
    home: PathBuf,
    agent_dir: PathBuf,
    bin_dir: PathBuf,
    repo: PathBuf,
    data_root: PathBuf,
}

impl PiInventoryHarness {
    fn new() -> Self {
        let temp = TempDir::new().unwrap();
        let root = temp.path().to_path_buf();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let home = root.join("home");
        let agent_dir = home.join(".pi/agent");
        let bin_dir = root.join("bin");
        let repo = root.join("repo");
        let data_root = root.join("data");
        ensure_dir_mode(&agent_dir, &root, 0o700);
        ensure_dir_mode(&bin_dir, &root, 0o700);
        ensure_dir_mode(&data_root, &root, 0o700);
        init_git_repo(&repo, &root);
        Self {
            _temp: temp,
            root,
            home,
            agent_dir,
            bin_dir,
            repo,
            data_root,
        }
    }

    async fn run_inventory_round(
        &self,
        host_exe: &Path,
        extra_args: &[&str],
        agent_env: &Path,
        cwd: &Path,
        session_id: &str,
    ) -> (
        McpServiceStatus,
        Vec<CapabilityInventoryRecorded>,
        RepositoryCurrentView,
        RuntimeSnapshot,
    ) {
        let (config_path, effective) =
            install_pi_wiring(&self.root, &self.data_root, &self.agent_dir, host_exe);
        let config_hash = effective.hash();
        let runtime =
            evertrace_testkit::harness::runtime_snapshot_with_spool(&self.data_root, config_hash);
        CasStore::open(&runtime.cas_dir).unwrap();
        ensure_dir_mode(&self.data_root.join("runtime"), &self.root, 0o700);

        let transcript = write_pi_transcript(&self.agent_dir, &self.root, session_id, cwd);
        let mut report =
            observe_session_catalog_report(transcript.to_str(), session_id, "pi-inv-tool-1", None)
                .unwrap();
        report.adapter_manifest_id = ADAPTER_MANIFEST_HEX.into();

        let writer_raw = open_writer(&self.data_root).await.unwrap();
        let (writer, writer_task) = spawn_writer(writer_raw, 16).unwrap();

        let evidence = probe_repository(
            &self.repo,
            HostTrustDecision::Trusted,
            &["pi-inv-seed".into()],
            1_000,
            &ProbeLimits::default(),
            &[],
            &[],
        )
        .unwrap();
        let initial_repos =
            RepositoryCurrentView::from_snapshot(&writer.project().await.unwrap()).unwrap();
        let resolved = resolve_repository(&RepositoryResolveInput {
            view: &initial_repos,
            evidence: &evidence,
            derived_from_hint: None,
        })
        .unwrap();
        if let Some(cmd) = resolved
            .journal_command(1_000, config_hash, "pi-inv-seed")
            .unwrap()
        {
            writer.commit(cmd, 1_000).await.unwrap();
        }

        let key = DeviceKeyStore::new(runtime.device_key_dir.clone())
            .load_or_create()
            .unwrap();
        let bindings = McpBindingAuthority::new(key);
        let shared_report = Arc::new(RwLock::new(Some(report.clone())));
        let mcp = McpActionService::open(
            bindings.clone(),
            &self.data_root,
            writer.clone(),
            runtime.clone(),
        )
        .await
        .unwrap()
        .with_session_report(Arc::clone(&shared_report));

        let live_host = spawn_live_pi_host(
            host_exe,
            extra_args,
            &self.home,
            agent_env,
            &config_path,
            &self.agent_dir.join("mcp.json"),
            cwd,
        );
        let self_meta = fs::metadata("/proc/self").unwrap();
        let peer = NativeHostPeer {
            pid: live_host.child_pid,
            uid: self_meta.uid(),
            gid: self_meta.gid(),
        };
        let conn_life = Arc::new(());
        let grant = bindings
            .issue_with_report(
                McpBindingIssue {
                    session_id: session_id.into(),
                    turn_id: "turn-1".into(),
                    tool_use_id: "pi-inv-tool-1".into(),
                    agent_id: None,
                    bound_cwd: None,
                    action: "search".into(),
                    workspace: "@active".into(),
                    input: "probe".into(),
                    refs: Vec::new(),
                    launcher_protocol_revision: 1,
                },
                Some(Arc::new(report)),
            )
            .unwrap();
        let response = mcp
            .for_native_peer(Some(peer), Arc::downgrade(&conn_life))
            .handle(
                "pi-conn-1",
                McpServiceRequest {
                    request_id: RequestId::new_v7(),
                    action: McpServiceAction::Search,
                    workspace: grant.bound_workspace,
                    input: "probe".into(),
                    refs: Vec::new(),
                    client_cwd: cwd.to_string_lossy().into_owned(),
                },
            )
            .await
            .unwrap();
        let mcp_status = response.status;

        let inventory_worker =
            InventoryWorker::new(writer.clone(), runtime.clone(), bindings.clone());
        let scheduler = BackgroundScheduler::new(
            writer.clone(),
            SessionCatalogService::new(writer.clone(), config_hash),
            SessionImportWorker::new(writer.clone(), runtime.clone(), Arc::clone(&shared_report))
                .unwrap(),
            Arc::clone(&shared_report),
            runtime.clone(),
            SynthesisPlanner::new(LlmConfig::default()),
            DreamingConfig::default(),
        )
        .with_inventory(inventory_worker);

        for _ in 0..24 {
            let progress = scheduler.run_once().await.unwrap();
            if progress.completed == 0 && !progress.retryable {
                break;
            }
        }

        let snapshot = writer.project().await.unwrap();
        let facts = snapshot
            .data_rows()
            .filter_map(|row| {
                let payload: JournalPayload =
                    serde_json::from_str(row.payload_json.as_deref()?).ok()?;
                match payload {
                    JournalPayload::CapabilityInventoryRecorded(fact) => Some(*fact),
                    _ => None,
                }
            })
            .collect::<Vec<_>>();
        let repos = RepositoryCurrentView::from_snapshot(&snapshot).unwrap();

        drop(scheduler);
        drop(mcp);
        drop(conn_life);
        drop(live_host);
        writer.shutdown().await.unwrap();
        writer_task.await.unwrap().unwrap();
        (mcp_status, facts, repos, runtime)
    }
}

fn load_snapshot(
    runtime: &RuntimeSnapshot,
    fact: &CapabilityInventoryRecorded,
) -> CapabilityInventorySnapshot {
    let cas = CasStore::open_existing(&runtime.cas_dir).unwrap();
    let digest = fact.snapshot_cas_ref.parse().unwrap();
    let bytes = cas.read(&digest).unwrap();
    let snapshot: CapabilityInventorySnapshot = serde_json::from_slice(&bytes).unwrap();
    snapshot.validate().unwrap();
    snapshot
}

#[tokio::test]
async fn pi_native_host_context_and_trusted_finite_asset_inventory_end_to_end() {
    let h = PiInventoryHarness::new();
    let sub = h.repo.join("sub");
    ensure_dir_mode(&sub, &h.root, 0o700);

    // Trust repo in Pi's trust.json.
    write_file(
        &h.agent_dir.join("trust.json"),
        &h.root,
        serde_json::json!({ h.repo.to_string_lossy().to_string(): true })
            .to_string()
            .as_bytes(),
        0o600,
    );
    // Global settings: exclude wip/* skills except force-included keep, exclude draft prompt.
    write_file(
        &h.agent_dir.join("settings.json"),
        &h.root,
        br#"{
            "skills": ["!skills/wip/*", "+skills/wip/keep/SKILL.md"],
            "prompts": ["-prompts/draft.md"]
        }"#,
        0o600,
    );
    // Project settings live strictly under `<cwd>/.pi/settings.json`; ancestor `<repo>/.pi` is ignored.
    write_file(
        &sub.join(".pi/settings.json"),
        &h.root,
        br#"{ "extensions": ["-extensions/disabled.ts"] }"#,
        0o600,
    );
    write_file(
        &h.repo.join(".pi/settings.json"),
        &h.root,
        br#"{ "skills": ["!**"] }"#,
        0o600,
    );
    let ancestor_dot_pi_append = h.repo.join(".pi/APPEND_SYSTEM.md");
    let ancestor_dot_pi_skill = h.repo.join(".pi/skills/root-only/SKILL.md");
    write_file(
        &ancestor_dot_pi_append,
        &h.root,
        b"ancestor dot-pi append must not load from subdir cwd\n",
        0o600,
    );
    write_file(
        &ancestor_dot_pi_skill,
        &h.root,
        b"---\nname: root-only\ndescription: ancestor dot-pi skill must not load\n---\n",
        0o600,
    );

    // User-scope Pi assets.
    let user_agents = h.agent_dir.join("AGENTS.md");
    let user_system = h.agent_dir.join("SYSTEM.md");
    let skill_drop = h.agent_dir.join("skills/wip/drop/SKILL.md");
    let skill_keep = h.agent_dir.join("skills/wip/keep/SKILL.md");
    let prompt_draft = h.agent_dir.join("prompts/draft.md");
    let prompt_review = h.agent_dir.join("prompts/review.md");
    let user_ext_file = h.agent_dir.join("extensions/user-helper.ts");
    let user_ext_dir = h.agent_dir.join("extensions/user-plugin/index.ts");
    write_file(&user_agents, &h.root, b"global user instructions\n", 0o600);
    write_file(&user_system, &h.root, b"global system prompt\n", 0o600);
    write_file(
        &skill_drop,
        &h.root,
        b"---\nname: drop\ndescription: excluded wip skill\n---\n",
        0o600,
    );
    write_file(
        &skill_keep,
        &h.root,
        b"---\nname: keep\ndescription: force included skill\n---\n",
        0o600,
    );
    write_file(&prompt_draft, &h.root, b"draft prompt excluded\n", 0o600);
    write_file(&prompt_review, &h.root, b"review prompt included\n", 0o600);
    write_file(
        &user_ext_file,
        &h.root,
        b"export default function() {}\n",
        0o600,
    );
    write_file(
        &user_ext_dir,
        &h.root,
        b"export default function() {}\n",
        0o600,
    );

    // Repo-scope Pi assets: AGENTS/CLAUDE and .agents/skills walk ancestors; .pi/* loads only from cwd (`sub`).
    let repo_agents = h.repo.join("AGENTS.md");
    let sub_claude = sub.join("CLAUDE.md");
    let repo_append = sub.join(".pi/APPEND_SYSTEM.md");
    let repo_skill = sub.join(".pi/skills/repo-skill/SKILL.md");
    let repo_agents_skill = h.repo.join(".agents/skills/repo-agents-skill/SKILL.md");
    let repo_prompt = sub.join(".pi/prompts/repo-prompt.md");
    let repo_ext_active = sub.join(".pi/extensions/active.ts");
    let repo_ext_disabled = sub.join(".pi/extensions/disabled.ts");
    write_file(&repo_agents, &h.root, b"repo agents instructions\n", 0o600);
    write_file(&sub_claude, &h.root, b"sub claude fallback\n", 0o600);
    write_file(&repo_append, &h.root, b"repo append system\n", 0o600);
    write_file(
        &repo_skill,
        &h.root,
        b"---\nname: repo-skill\ndescription: trusted repo skill\n---\n",
        0o600,
    );
    write_file(
        &repo_agents_skill,
        &h.root,
        b"---\nname: repo-agents-skill\ndescription: trusted .agents skill\n---\n",
        0o600,
    );
    write_file(&repo_prompt, &h.root, b"repo prompt body\n", 0o600);
    write_file(
        &repo_ext_active,
        &h.root,
        b"export default () => {};\n",
        0o600,
    );
    write_file(
        &repo_ext_disabled,
        &h.root,
        b"export default () => {};\n",
        0o600,
    );

    // Shape B: managed shell launcher (<bin>/pi -> <agent>/bin/pi -> releases/1.8.0/.../cli.js).
    let host_exe = setup_managed_launcher_pi(&h.agent_dir, &h.bin_dir, &h.root);
    let (status, facts, _, runtime) = h
        .run_inventory_round(&host_exe, &[], &h.agent_dir, &sub, "pi-trusted-shape-b")
        .await;
    assert!(
        matches!(status, McpServiceStatus::Ok | McpServiceStatus::NoMatch),
        "unexpected MCP status: {status:?}"
    );

    assert_eq!(facts.len(), 1, "expected one Pi capability inventory fact");
    let snapshot = load_snapshot(&runtime, &facts[0]);

    let sigs: Vec<(InventorySourceScope, InventoryAssetKind, String)> = snapshot
        .signatures
        .iter()
        .map(|sig| (sig.scope.clone(), sig.asset_kind, sig.source_path.clone()))
        .collect();
    let expected = [
        (
            InventorySourceScope::User,
            InventoryAssetKind::Instruction,
            &user_agents,
        ),
        (
            InventorySourceScope::User,
            InventoryAssetKind::Instruction,
            &user_system,
        ),
        (
            InventorySourceScope::User,
            InventoryAssetKind::Skill,
            &skill_keep,
        ),
        (
            InventorySourceScope::User,
            InventoryAssetKind::Documentation,
            &prompt_review,
        ),
        (
            InventorySourceScope::User,
            InventoryAssetKind::Documentation,
            &user_ext_file,
        ),
        (
            InventorySourceScope::User,
            InventoryAssetKind::Documentation,
            &user_ext_dir,
        ),
        (
            InventorySourceScope::Repository,
            InventoryAssetKind::Instruction,
            &repo_agents,
        ),
        (
            InventorySourceScope::Repository,
            InventoryAssetKind::Instruction,
            &sub_claude,
        ),
        (
            InventorySourceScope::Repository,
            InventoryAssetKind::Instruction,
            &repo_append,
        ),
        (
            InventorySourceScope::Repository,
            InventoryAssetKind::Skill,
            &repo_skill,
        ),
        (
            InventorySourceScope::Repository,
            InventoryAssetKind::Skill,
            &repo_agents_skill,
        ),
        (
            InventorySourceScope::Repository,
            InventoryAssetKind::Documentation,
            &repo_prompt,
        ),
        (
            InventorySourceScope::Repository,
            InventoryAssetKind::Documentation,
            &repo_ext_active,
        ),
    ];
    for (scope, kind, path) in expected {
        assert!(
            sigs.contains(&(scope.clone(), kind, path.to_string_lossy().into_owned())),
            "missing expected signature ({scope:?}, {kind:?}, {}): {sigs:?}",
            path.display()
        );
    }

    let managed_ext = h.agent_dir.join("extensions/evertrace/index.ts");
    assert!(
        managed_ext.is_file(),
        "managed evertrace extension must exist"
    );
    for excluded in [
        &managed_ext,
        &skill_drop,
        &prompt_draft,
        &repo_ext_disabled,
        &ancestor_dot_pi_append,
        &ancestor_dot_pi_skill,
    ] {
        let excluded_str = excluded.to_string_lossy().into_owned();
        assert!(
            !snapshot
                .signatures
                .iter()
                .any(|sig| sig.source_path == excluded_str),
            "excluded asset must not appear in signatures: {excluded_str}"
        );
    }
    assert!(
        !snapshot.sources.contains(&InventorySource {
            scope: InventorySourceScope::Repository,
            root: None,
            observed: false,
            entries: Vec::new(),
        }),
        "trusted project should not emit unobserved Repository source"
    );
}

#[tokio::test]
async fn pi_inventory_trust_json_gates_project_dot_pi_assets_when_false_or_absent() {
    // Case 1: repo trusted, nested subdir explicitly false in trust.json (Shape C shebang host).
    // Project `.pi/` settings/skills/extensions/APPEND_SYSTEM must NOT be scanned and must be
    // marked unobserved (`observed: false`), while CLAUDE.md and user assets remain observed.
    let h = PiInventoryHarness::new();
    let untrusted_sub = h.repo.join("untrusted");
    ensure_dir_mode(&untrusted_sub, &h.root, 0o700);
    write_file(
        &h.agent_dir.join("trust.json"),
        &h.root,
        serde_json::json!({
            h.repo.to_string_lossy().to_string(): true,
            untrusted_sub.to_string_lossy().to_string(): false,
        })
        .to_string()
        .as_bytes(),
        0o600,
    );
    // Deliberately malformed `.pi/settings.json` to prove untrusted `.pi/` is never read.
    write_file(
        &untrusted_sub.join(".pi/settings.json"),
        &h.root,
        b"{invalid",
        0o600,
    );
    write_file(
        &h.repo.join(".pi/settings.json"),
        &h.root,
        b"{invalid",
        0o600,
    );
    write_file(
        &untrusted_sub.join(".pi/skills/secret/SKILL.md"),
        &h.root,
        b"---\nname: secret\ndescription: must not scan\n---\n",
        0o600,
    );
    write_file(
        &untrusted_sub.join(".agents/skills/untrusted-agents/SKILL.md"),
        &h.root,
        b"---\nname: untrusted-agents\ndescription: must not scan\n---\n",
        0o600,
    );
    write_file(
        &untrusted_sub.join(".pi/extensions/evil.ts"),
        &h.root,
        b"export default () => {};\n",
        0o600,
    );
    write_file(
        &untrusted_sub.join(".pi/APPEND_SYSTEM.md"),
        &h.root,
        b"blocked\n",
        0o600,
    );
    let sub_claude = untrusted_sub.join("CLAUDE.md");
    let user_ext = h.agent_dir.join("extensions/user-ext.ts");
    write_file(&sub_claude, &h.root, b"untrusted subdir claude\n", 0o600);
    write_file(&user_ext, &h.root, b"export default () => {};\n", 0o600);

    let host_exe = setup_shebang_pi(&h.bin_dir, &h.root);
    let (status, facts, _, runtime) = h
        .run_inventory_round(
            &host_exe,
            &[],
            &h.agent_dir,
            &untrusted_sub,
            "pi-untrusted-sub",
        )
        .await;
    assert!(
        matches!(status, McpServiceStatus::Ok | McpServiceStatus::NoMatch),
        "unexpected MCP status: {status:?}"
    );
    assert_eq!(facts.len(), 1);
    let snapshot = load_snapshot(&runtime, &facts[0]);
    assert!(snapshot.sources.contains(&InventorySource {
        scope: InventorySourceScope::Repository,
        root: None,
        observed: false,
        entries: Vec::new(),
    }));
    assert!(
        !snapshot.signatures.iter().any(|sig| {
            sig.scope == InventorySourceScope::Repository
                && (sig.source_path.contains("/.pi/") || sig.source_path.contains("/.agents/"))
        }),
        "untrusted project .pi/ and .agents/ assets must never be scanned: {:?}",
        snapshot.signatures
    );
    assert!(
        snapshot
            .signatures
            .iter()
            .any(|sig| sig.source_path == sub_claude.to_string_lossy())
    );
    assert!(
        snapshot
            .signatures
            .iter()
            .any(|sig| sig.source_path == user_ext.to_string_lossy())
    );
    assert!(
        !snapshot
            .signatures
            .iter()
            .any(|sig| { sig.source_path.ends_with("/extensions/evertrace/index.ts") })
    );

    // Case 2: pure Pi host with absent trust.json -> fail-closed admission (0 inventory jobs).
    let absent = PiInventoryHarness::new();
    let absent_exe = setup_shebang_pi(&absent.bin_dir, &absent.root);
    let (status, facts, repos, _) = absent
        .run_inventory_round(
            &absent_exe,
            &[],
            &absent.agent_dir,
            &absent.repo,
            "pi-absent-trust",
        )
        .await;
    assert!(
        !matches!(
            status,
            McpServiceStatus::InvalidInput | McpServiceStatus::ScopeUnresolved
        ),
        "unexpected MCP status: {status:?}"
    );
    assert!(
        facts.is_empty(),
        "absent trust.json must not admit inventory"
    );
    assert!(repos.repositories.values().all(|repo| {
        !repo
            .capability_state
            .as_ref()
            .is_some_and(|s| s.trust_revoked)
    }));

    // Case 3: pure Pi host with explicit false in trust.json -> revokes repo & emits 0 inventory.
    let denied = PiInventoryHarness::new();
    write_file(
        &denied.agent_dir.join("trust.json"),
        &denied.root,
        serde_json::json!({ denied.repo.to_string_lossy().to_string(): false })
            .to_string()
            .as_bytes(),
        0o600,
    );
    let denied_exe = setup_shebang_pi(&denied.bin_dir, &denied.root);
    let (status, facts, repos, _) = denied
        .run_inventory_round(
            &denied_exe,
            &[],
            &denied.agent_dir,
            &denied.repo,
            "pi-denied-trust",
        )
        .await;
    assert!(
        !matches!(
            status,
            McpServiceStatus::InvalidInput | McpServiceStatus::ScopeUnresolved
        ),
        "unexpected MCP status: {status:?}"
    );
    assert!(facts.is_empty(), "explicit false trust.json must not scan");
    assert!(
        repos.repositories.values().any(|repo| repo
            .capability_state
            .as_ref()
            .is_some_and(|s| s.trust_revoked)),
        "explicit false trust.json must record trust revocation"
    );
}

#[tokio::test]
async fn pi_native_host_context_rejects_agent_dir_mismatch_and_marks_dynamic_flags_unobserved() {
    // Case 1: PI_CODING_AGENT_DIR mismatch -> observe() returns None (degrades inventory only;
    // MCP call still succeeds cleanly and no inventory is recorded).
    let mismatch = PiInventoryHarness::new();
    write_file(
        &mismatch.agent_dir.join("trust.json"),
        &mismatch.root,
        serde_json::json!({ mismatch.repo.to_string_lossy().to_string(): true })
            .to_string()
            .as_bytes(),
        0o600,
    );
    let other_agent = mismatch.root.join("other-agent");
    ensure_dir_mode(&other_agent, &mismatch.root, 0o700);
    let mismatch_exe = setup_shebang_pi(&mismatch.bin_dir, &mismatch.root);
    let (status, facts, _, _) = mismatch
        .run_inventory_round(
            &mismatch_exe,
            &[],
            &other_agent,
            &mismatch.repo,
            "pi-env-mismatch",
        )
        .await;
    assert!(
        matches!(status, McpServiceStatus::Ok | McpServiceStatus::NoMatch),
        "PI_CODING_AGENT_DIR mismatch must not break MCP reads: {status:?}"
    );
    assert!(
        facts.is_empty(),
        "PI_CODING_AGENT_DIR mismatch must degrade Pi inventory without breaking MCP"
    );

    // Case 2: Dynamic CLI flag (--extension) -> selections_observed = false, no inventory recorded.
    let dynamic = PiInventoryHarness::new();
    write_file(
        &dynamic.agent_dir.join("trust.json"),
        &dynamic.root,
        serde_json::json!({ dynamic.repo.to_string_lossy().to_string(): true })
            .to_string()
            .as_bytes(),
        0o600,
    );
    let dynamic_exe = setup_shebang_pi(&dynamic.bin_dir, &dynamic.root);
    let (status, facts, _, _) = dynamic
        .run_inventory_round(
            &dynamic_exe,
            &["--extension", "/tmp/dynamic-ext.ts"],
            &dynamic.agent_dir,
            &dynamic.repo,
            "pi-dynamic-flags",
        )
        .await;
    assert!(
        matches!(status, McpServiceStatus::Ok | McpServiceStatus::NoMatch),
        "dynamic CLI override must not break MCP reads: {status:?}"
    );
    assert!(
        facts.is_empty(),
        "dynamic Pi CLI override must mark selections_observed = false and skip inventory"
    );
}

#[tokio::test]
async fn pi_inventory_scopes_global_and_project_overrides_separately() {
    let h = PiInventoryHarness::new();
    write_file(
        &h.agent_dir.join("trust.json"),
        &h.root,
        serde_json::json!({ h.repo.to_string_lossy().to_string(): true })
            .to_string()
            .as_bytes(),
        0o600,
    );
    // Global disables all user skills; project attempts to force-include a user skill path.
    write_file(
        &h.agent_dir.join("settings.json"),
        &h.root,
        br#"{"skills": ["!**"]}"#,
        0o600,
    );
    write_file(
        &h.repo.join(".pi/settings.json"),
        &h.root,
        br#"{"skills": ["+skills/hidden-user/SKILL.md"]}"#,
        0o600,
    );
    let hidden_user = h.agent_dir.join("skills/hidden-user/SKILL.md");
    let proj_pi_skill = h.repo.join(".pi/skills/proj-keep/SKILL.md");
    let proj_agents_skill = h.repo.join(".agents/skills/agents-keep/SKILL.md");
    for (path, name) in [
        (&hidden_user, "hidden-user"),
        (&proj_pi_skill, "proj-keep"),
        (&proj_agents_skill, "agents-keep"),
    ] {
        write_file(
            path,
            &h.root,
            format!("---\nname: {name}\ndescription: scoped test skill\n---\n").as_bytes(),
            0o600,
        );
    }
    let host_exe = setup_shebang_pi(&h.bin_dir, &h.root);
    let (status, facts, _, runtime) = h
        .run_inventory_round(&host_exe, &[], &h.agent_dir, &h.repo, "pi-scoped-overrides")
        .await;
    assert!(matches!(
        status,
        McpServiceStatus::Ok | McpServiceStatus::NoMatch
    ));
    assert_eq!(facts.len(), 1);
    let snapshot = load_snapshot(&runtime, &facts[0]);
    let paths: Vec<&str> = snapshot
        .signatures
        .iter()
        .map(|s| s.source_path.as_str())
        .collect();
    assert!(
        !paths.contains(&hidden_user.to_string_lossy().as_ref()),
        "global exclusion must hide user skill even if project has +include: {paths:?}"
    );
    assert!(
        paths.contains(&proj_pi_skill.to_string_lossy().as_ref()),
        "global exclusion must NOT hide trusted project .pi skill: {paths:?}"
    );
    assert!(
        paths.contains(&proj_agents_skill.to_string_lossy().as_ref()),
        "global exclusion must NOT hide trusted project .agents skill: {paths:?}"
    );
}
