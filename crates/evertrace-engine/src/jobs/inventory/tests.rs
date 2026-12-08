use std::{
    collections::{BTreeMap, VecDeque},
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};

use evertrace_capture::{CasStore, DeviceKey, DeviceKeyStore, ProtectedPayload, protect};
use evertrace_codex::{
    CodexCapabilities,
    binding::NativeHostKind,
    inventory::{InventoryHostObservation, source_selection},
};
use evertrace_domain::{
    ids::{CommandId, JobId, RepositoryId, WorktreeId},
    inventory::{
        CapabilityInventoryProfile, CapabilityInventorySnapshot, InventoryAssetKind,
        InventoryContext, InventoryPathState, InventorySource, InventorySourceScope,
    },
    repository::{RepositoryCapabilityState, RepositoryInstance},
};
use evertrace_store::{
    DurableJob, JobStatus, JournalCommand, JournalEventDraft, JournalPayload,
    projections::{INVENTORY_JOB_KIND, inventory_repository_target},
};

use crate::session_import::test_support::{TempTestDir, mkdir_tree_700, write_600};

use super::{
    CRASH_AFTER_INVENTORY_CAS, InventoryWorkerError, QUANTUM, commit_known, inventory_budget,
    inventory_command, inventory_completion_command, inventory_lease, inventory_snapshot_current,
    publish_inventory_cas,
    scan::{
        DirectoryScan, DirectoryScanMode, InventoryScan, InventoryScanError, MAX_SKILL_DEPTH,
        ScanItem, confined_parent, file_identity, instruction_prefix, inventory_asset,
        metadata_identity, queue_repository_directories, read_limits, select_root_boundary,
    },
};

#[test]
fn inventory_byte_gate_and_raw_eligibility_precede_protected_signatures() {
    let mut budget = 0;
    assert!(instruction_prefix(b"not loaded", &mut budget).is_none());
    budget = 3;
    assert!(instruction_prefix(b"   ", &mut budget).is_none());
    assert_eq!(budget, 3);
    assert_eq!(
        instruction_prefix("aé-more".as_bytes(), &mut budget).unwrap(),
        "aé".as_bytes()
    );
    assert!(instruction_prefix(b"next document", &mut budget).is_none());
    budget = 2;
    assert_eq!(
        instruction_prefix("aé".as_bytes(), &mut budget).unwrap(),
        "a\u{fffd}".as_bytes()
    );
    let root = std::env::temp_dir().join(format!(
        "evertrace-inventory-protection-{}",
        JobId::new_v7()
    ));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let key = DeviceKeyStore::new(root.join("keys"))
        .load_or_create()
        .unwrap();
    let selection = source_selection(b"", None).unwrap();
    let asset = |bytes: &[u8]| {
        inventory_asset(
            Path::new("/finite/fallback/SKILL.md"),
            InventorySourceScope::User,
            InventoryAssetKind::Skill,
            bytes,
            &key,
            Some(&selection),
            false,
        )
    };
    assert!(
        asset(b"---\nname: absent-description\n---\n")
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        asset(b"---\ndescription: |\n  unsupported block\n---\n"),
        Err(InventoryScanError::Unavailable)
    ));
    let (valid, _) = asset(b"---\ndescription: real authored behavior\n---\n")
        .unwrap()
        .unwrap();
    assert_eq!(valid.authored_name.as_deref(), Some("fallback"));
    let (signature, payload) = asset(b"---\ndescription: api_key=inventory-secret-fixture\n---\n")
        .unwrap()
        .unwrap();
    assert!(
        !String::from_utf8_lossy(payload.protected_bytes()).contains("inventory-secret-fixture")
    );
    assert!(
        !serde_json::to_string(&signature)
            .unwrap()
            .contains("inventory-secret-fixture")
    );
    assert_eq!(signature.asset_kind, InventoryAssetKind::Skill);
    fs::remove_dir_all(&root).unwrap();
}

fn scan_test_skill(
    path: &Path,
    key: &DeviceKey,
) -> (
    CapabilityInventorySnapshot,
    BTreeMap<String, ProtectedPayload>,
) {
    let mut scan = DirectoryScan::open(
        path.to_owned(),
        InventorySourceScope::Repository,
        0,
        DirectoryScanMode::CodexSkills,
    )
    .unwrap();
    let mut signatures = Vec::new();
    let mut payloads = BTreeMap::new();
    let mut entries = Vec::new();
    while let Some(entry) = scan.entries.next() {
        let Some(ScanItem::AssetFile {
            path,
            scope,
            asset_kind: kind,
            ..
        }) = scan.classify(entry.unwrap()).unwrap()
        else {
            continue;
        };
        let (root, relative) = confined_parent(&path).unwrap();
        let file = root
            .read(&relative, read_limits(4096, Instant::now() + QUANTUM))
            .unwrap();
        let (signature, payload) = inventory_asset(
            &path,
            scope,
            kind,
            &file.bytes,
            key,
            Some(&source_selection(b"", None).unwrap()),
            false,
        )
        .unwrap()
        .unwrap();
        entries.push(InventoryPathState {
            path: path.to_string_lossy().into_owned(),
            directory: false,
            selection_only: false,
            identity: Some(file_identity(file.identity)),
        });
        payloads.insert(signature.content_cas_ref.clone(), payload);
        signatures.push(signature);
    }
    let proof = scan.finish().unwrap();
    entries.push(InventoryPathState {
        path: path.to_string_lossy().into_owned(),
        directory: true,
        selection_only: false,
        identity: Some(proof.identity),
    });
    entries.sort_by(|left, right| left.path.cmp(&right.path));
    let snapshot = CapabilityInventorySnapshot {
        sources: vec![InventorySource {
            scope: InventorySourceScope::Repository,
            root: Some(path.to_string_lossy().into_owned()),
            observed: true,
            entries,
        }],
        signatures,
    };
    assert!(inventory_snapshot_current(
        &snapshot,
        Instant::now() + QUANTUM
    ));
    (snapshot, payloads)
}

#[tokio::test]
async fn inventory_cas_crash_preserves_gates_and_restarts_once() {
    use evertrace_domain::{
        ids::{RepositoryId, WorktreeId},
        inventory::{CapabilityInventoryProfile, CapabilityInventoryRecorded},
        repository::{
            FilesystemIdentity, GitObjectFormat, GitRegistrationState, PathObservation,
            WorktreeInstance, WorktreeKind, WorktreeLifecycle,
        },
    };
    if let Some(root) = std::env::var_os("EVERTRACE_TEST_INVENTORY_CAS_CHILD") {
        let root = PathBuf::from(root);
        let _writer = crate::open_writer(&root.join("data")).await.unwrap();
        let key = DeviceKeyStore::new(root.join("keys")).load().unwrap();
        let (snapshot, payloads) = scan_test_skill(&root.join("assets"), &key);
        let cas = CasStore::open_existing(root.join("cas")).unwrap();
        CRASH_AFTER_INVENTORY_CAS.with(|crash| crash.set(true));
        let _ = publish_inventory_cas(&cas, &snapshot, &payloads, &key);
        panic!("CAS fault seam was not reached");
    }
    let root =
        std::env::temp_dir().join(format!("evertrace-inventory-cas-crash-{}", JobId::new_v7()));
    let assets = root.join("assets");
    fs::create_dir_all(&assets).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(
        assets.join("SKILL.md"),
        "---\nname: bounded\ndescription: initial authored content\n---\n",
    )
    .unwrap();
    let key = DeviceKeyStore::new(root.join("keys"))
        .load_or_create()
        .unwrap();
    let cas = CasStore::open(root.join("cas")).unwrap();
    let observation = PathObservation {
        path: assets.to_string_lossy().into_owned(),
        first_observed_at_us: 1,
        last_observed_at_us: 1,
        evidence_refs: vec!["fixture-probe".into()],
    };
    let mut repository = RepositoryInstance {
        repository_id: RepositoryId::new_v7(),
        repository_revision: 1,
        predecessor_revision: None,
        current_path: observation.path.clone(),
        path_history: vec![observation.clone()],
        git_common_dir_path: Some(assets.join(".git").to_string_lossy().into_owned()),
        common_dir_filesystem: Some(FilesystemIdentity {
            device: 1,
            inode: 2,
        }),
        object_format: Some(GitObjectFormat::Sha1),
        remote_fingerprints: Vec::new(),
        derived_from: None,
        identity_evidence_refs: vec!["fixture-probe".into()],
        recorded_at_us: 1,
        user_disabled: false,
        capability_state: None,
    };
    let worktree = WorktreeInstance {
        worktree_instance_id: WorktreeId::new_v7(),
        worktree_revision: 1,
        predecessor_revision: None,
        repository_instance_id: repository.repository_id,
        kind: WorktreeKind::Main,
        lifecycle: WorktreeLifecycle::Active,
        current_path: Some(observation.path.clone()),
        path_history: vec![observation.clone()],
        git_admin_path_history: vec![PathObservation {
            path: repository.git_common_dir_path.clone().unwrap(),
            ..observation
        }],
        git_registration_state: GitRegistrationState::Registered,
        current_snapshot_id: None,
        created_event_ref: "fixture-probe".into(),
        terminal_event_ref: None,
        recreated_from_worktree_instance_id: None,
        recorded_at_us: 1,
    };
    let context = InventoryContext {
        repository_id: repository.repository_id,
        worktree_id: worktree.worktree_instance_id,
        cwd: repository.current_path.clone(),
        adapter_manifest_id: "d".repeat(64),
        profile: CapabilityInventoryProfile::NativeFiniteAssetsV1,
        host_home: root.to_string_lossy().into_owned(),
        host_config_root: root.to_string_lossy().into_owned(),
        host_profile: None,
    };
    let mut writer = crate::open_writer(&root.join("data")).await.unwrap();
    writer
        .commit(
            &inventory_command(
                vec![
                    JournalPayload::RepositoryInstanceRecorded(Box::new(repository.clone())),
                    JournalPayload::WorktreeInstanceRecorded(Box::new(worktree)),
                ],
                1,
                [0; 32],
            )
            .unwrap(),
            1,
        )
        .await
        .unwrap();
    repository.repository_revision = 2;
    repository.predecessor_revision = Some(1);
    repository.user_disabled = true;
    repository.recorded_at_us = 2;
    let mut disabled = JournalEventDraft::runtime(
        2,
        [0; 32],
        INVENTORY_JOB_KIND,
        JournalPayload::RepositoryInstanceRecorded(Box::new(repository.clone())),
    );
    disabled.source_kind = evertrace_store::SourceKind::Manual;
    writer
        .commit(
            &JournalCommand::new(CommandId::new_v7(), vec![disabled]).unwrap(),
            2,
        )
        .await
        .unwrap();
    repository.repository_revision = 3;
    repository.predecessor_revision = Some(2);
    repository.recorded_at_us = 3;
    repository.capability_state = Some(RepositoryCapabilityState {
        trust_revoked: true,
        revalidated_inventory_ref: None,
    });
    writer
        .commit(
            &inventory_command(
                vec![JournalPayload::RepositoryInstanceRecorded(Box::new(
                    repository.clone(),
                ))],
                3,
                [0; 32],
            )
            .unwrap(),
            3,
        )
        .await
        .unwrap();
    let job = DurableJob {
        job_id: JobId::new_v7(),
        idempotency_key: format!(
            "capability_inventory:enable:restore|{}|root",
            context.worktree_id
        ),
        target_revision: inventory_repository_target(
            repository.repository_id,
            repository.repository_revision,
        ),
        target_watermark: 0,
        target_generation: 1,
        kind: INVENTORY_JOB_KIND.into(),
        algorithm_revision: INVENTORY_JOB_KIND.into(),
        model_id: None,
        priority: 0,
        state: JobStatus::Queued,
        attempt: 1,
        backoff_until_us: None,
        config_hash: [0; 32],
        budget: inventory_budget(),
        terminal: None,
        lease_until_us: None,
    };
    let mut enable = JournalEventDraft::runtime(
        4,
        [0; 32],
        INVENTORY_JOB_KIND,
        JournalPayload::JobState(job.clone()),
    );
    enable.source_kind = evertrace_store::SourceKind::Manual;
    writer
        .commit(
            &JournalCommand::new(CommandId::new_v7(), vec![enable]).unwrap(),
            4,
        )
        .await
        .unwrap();
    writer
        .commit(
            &inventory_command(
                vec![JournalPayload::JobLease(inventory_lease(&job, 5).unwrap())],
                5,
                [0; 32],
            )
            .unwrap(),
            5,
        )
        .await
        .unwrap();
    let before = writer.frontier();
    drop(writer);
    let (old_snapshot, old_payloads) = scan_test_skill(&assets, &key);
    let old_bytes = protect(&serde_json::to_vec(&old_snapshot).unwrap(), &key).unwrap();
    let old_digest = evertrace_capture::CasDigest::for_protected_bytes(old_bytes.protected_bytes());
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "jobs::inventory::tests::inventory_cas_crash_preserves_gates_and_restarts_once",
            "--test-threads=1",
        ])
        .env("EVERTRACE_TEST_INVENTORY_CAS_CHILD", &root)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(86));
    assert_eq!(cas.read(&old_digest).unwrap(), old_bytes.protected_bytes());
    for digest in old_payloads.keys() {
        assert!(cas.read(&digest.parse().unwrap()).is_ok());
    }
    let mut writer = crate::open_writer(&root.join("data")).await.unwrap();
    assert_eq!(writer.frontier(), before);
    let current = writer
        .inventory_context(&context, Some(job.job_id))
        .unwrap();
    assert_eq!(current.repository, Some(repository.clone()));
    assert!(current.latest_completion.is_none() && current.post_restoration_completion().is_none());
    assert_eq!(current.job.as_ref().unwrap().state, JobStatus::Leased);
    let after_crash = writer.project().await.unwrap();
    assert!(
        !after_crash
            .live_cas_refs()
            .unwrap()
            .contains(&old_digest.to_string())
    );
    let at = current.job.as_ref().unwrap().lease_until_us.unwrap() + 1;
    let actions = crate::expired_leases(&after_crash.rows, at, after_crash.frontier).unwrap();
    assert_eq!(actions.len(), 1);
    let mut retry = actions[0].job.clone();
    retry.state = JobStatus::Queued;
    retry.attempt = actions[0].next_attempt;
    retry.lease_until_us = None;
    writer
        .commit(
            &inventory_command(vec![JournalPayload::JobState(retry.clone())], at, [0; 32]).unwrap(),
            at,
        )
        .await
        .unwrap();
    writer
        .commit(
            &inventory_command(
                vec![JournalPayload::JobLease(
                    inventory_lease(&retry, at + 1).unwrap(),
                )],
                at + 1,
                [0; 32],
            )
            .unwrap(),
            at + 1,
        )
        .await
        .unwrap();
    fs::write(
        assets.join("SKILL.md"),
        "---\nname: bounded\ndescription: freshly rescanned after interruption\n---\n",
    )
    .unwrap();
    let (snapshot, payloads) = scan_test_skill(&assets, &key);
    assert!(!inventory_snapshot_current(
        &old_snapshot,
        Instant::now() + QUANTUM
    ));
    let snapshot_ref = publish_inventory_cas(&cas, &snapshot, &payloads, &key).unwrap();
    assert_ne!(snapshot_ref, old_digest.to_string());
    let leased = writer
        .inventory_context(&context, Some(job.job_id))
        .unwrap()
        .job
        .unwrap();
    let fact = CapabilityInventoryRecorded {
        job_id: job.job_id,
        context: context.clone(),
        repository_revision: repository.repository_revision,
        snapshot_cas_ref: snapshot_ref.clone(),
        dependency_cas_refs: payloads.keys().cloned().collect(),
        evidence_refs: vec!["fixture-probe".into(), "session:bounded".into()],
        recorded_at_us: at + 2,
    };
    let completion = inventory_completion_command(
        &repository,
        &leased,
        Some(fact.clone()),
        true,
        job.job_id,
        at + 2,
    )
    .unwrap();
    writer.commit(&completion, at + 2).await.unwrap();
    let committed = writer.frontier();
    let source = (
        "session:bounded",
        context.repository_id,
        context.worktree_id,
    );
    assert!(crate::procedure::historical_inventory_at_source(
        &fact,
        committed,
        source,
        (committed, at + 3)
    ));
    assert!(!crate::procedure::historical_inventory_at_source(
        &fact,
        committed,
        source,
        (committed - 1, at + 3)
    ));
    assert!(!crate::procedure::historical_inventory_at_source(
        &fact,
        committed,
        source,
        (committed, at + 1)
    ));
    assert!(!crate::procedure::historical_inventory_at_source(
        &fact,
        committed,
        ("session:other", context.repository_id, context.worktree_id),
        (committed, at + 3)
    ));
    assert!(!crate::procedure::historical_inventory_at_source(
        &fact,
        committed,
        (
            "session:bounded",
            context.repository_id,
            WorktreeId::new_v7()
        ),
        (committed, at + 3)
    ));
    drop(writer);
    let mut writer = crate::open_writer(&root.join("data")).await.unwrap();
    assert!(writer.commit(&completion, at + 3).await.unwrap().replayed);
    assert_eq!(writer.frontier(), committed);
    let current = writer
        .inventory_context(&context, Some(job.job_id))
        .unwrap();
    assert_eq!(
        current
            .post_restoration_completion()
            .unwrap()
            .snapshot_cas_ref,
        snapshot_ref
    );
    let repository = current.repository.unwrap();
    assert!(
        !repository.user_disabled && !repository.capability_state.as_ref().unwrap().trust_revoked
    );
    assert_eq!(
        repository
            .capability_state
            .unwrap()
            .revalidated_inventory_ref,
        Some(job.job_id)
    );
    assert_eq!(repository.repository_revision, 4);
    assert_eq!(current.job.unwrap().state, JobStatus::Succeeded);
    let historical = crate::repository::read_inventory_snapshot(&root.join("cas"), &fact).unwrap();
    assert_eq!(historical, snapshot);
    fs::write(
        assets.join("SKILL.md"),
        "---\nname: bounded\ndescription: subsequently installed content\n---\n",
    )
    .unwrap();
    let (new_snapshot, new_payloads) = scan_test_skill(&assets, &key);
    let new_ref = publish_inventory_cas(&cas, &new_snapshot, &new_payloads, &key).unwrap();
    assert_ne!(new_ref, fact.snapshot_cas_ref);
    assert!(!inventory_snapshot_current(
        &historical,
        Instant::now() + QUANTUM
    ));
    assert_eq!(
        crate::repository::read_inventory_snapshot(&root.join("cas"), &fact).unwrap(),
        historical
    );
    let mut mismatched = fact.clone();
    mismatched.snapshot_cas_ref = new_ref;
    assert!(crate::repository::read_inventory_snapshot(&root.join("cas"), &mismatched).is_err());
    drop(writer);
    fs::remove_dir_all(&root).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inventory_concurrent_frontier_is_retryable_and_exact_commit_replays() {
    let root =
        std::env::temp_dir().join(format!("evertrace-inventory-admission-{}", JobId::new_v7()));
    let (writer, task) = crate::spawn_writer(crate::open_writer(&root).await.unwrap(), 8).unwrap();
    let old = writer.project().await.unwrap().frontier;
    let make = |target: &str, at| {
        inventory_command(
            vec![JournalPayload::DirtyTarget(evertrace_store::DirtyTarget {
                target_kind: evertrace_store::DirtyTargetKind::ObjectsProjection,
                target_id: target.into(),
                algorithm_revision: "inventory-test-v1".into(),
                source_watermark: 1,
            })],
            at,
            [0; 32],
        )
        .unwrap()
    };
    writer
        .commit(make("concurrent-capture", 10), 10)
        .await
        .unwrap();
    let operation = make("inventory-work", 20);
    let id = operation.command_id();
    assert!(matches!(
        commit_known(&writer, operation.clone(), 20, old).await,
        Err(InventoryWorkerError::StaleFrontier)
    ));
    assert!(writer.committed_command(id).await.unwrap().is_none());
    let fresh = writer.project().await.unwrap().frontier;
    commit_known(&writer, operation.clone(), 20, fresh)
        .await
        .unwrap();
    let committed = writer.project().await.unwrap().frontier;
    commit_known(&writer, operation, 20, old).await.unwrap();
    assert_eq!(writer.project().await.unwrap().frontier, committed);
    writer.shutdown().await.unwrap();
    task.await.unwrap().unwrap();
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn inventory_enumeration_keeps_start_identity_and_rejects_depth_truncation() {
    let path = std::env::temp_dir().join(format!(
        "evertrace-inventory-enumeration-{}",
        JobId::new_v7()
    ));
    fs::create_dir(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    let mut scan = DirectoryScan::open(
        path.clone(),
        InventorySourceScope::Repository,
        0,
        DirectoryScanMode::CodexSkills,
    )
    .unwrap();
    assert!(scan.entries.next().is_none());
    fs::write(
        path.join("SKILL.md"),
        "---\ndescription: newly added\n---\n",
    )
    .unwrap();
    assert!(scan.root.revalidate_stable().is_ok());
    assert!(matches!(scan.finish(), Err(InventoryScanError::Changed)));
    let mut scan = DirectoryScan::open(
        path.clone(),
        InventorySourceScope::Repository,
        0,
        DirectoryScanMode::CodexSkills,
    )
    .unwrap();
    let entry = scan.entries.next().unwrap().unwrap();
    assert!(matches!(
        scan.classify(entry).unwrap(),
        Some(ScanItem::AssetFile {
            asset_kind: InventoryAssetKind::Skill,
            ..
        })
    ));
    assert!(scan.entries.next().is_none());
    let proof = scan.finish().unwrap();
    assert!(proof.current());
    fs::create_dir(path.join("deeper")).unwrap();
    assert!(!proof.current());
    let mut scan = DirectoryScan::open(
        path.clone(),
        InventorySourceScope::Repository,
        MAX_SKILL_DEPTH,
        DirectoryScanMode::CodexSkills,
    )
    .unwrap();
    let entry = scan
        .entries
        .by_ref()
        .map(Result::unwrap)
        .find(|entry| entry.file_name() == "deeper")
        .unwrap();
    assert!(matches!(
        scan.classify(entry),
        Err(InventoryScanError::Budget)
    ));
    fs::remove_dir_all(&path).unwrap();
}

#[test]
fn inventory_marker_proofs_track_selection_without_git_internal_churn() {
    let path = std::env::temp_dir().join(format!("evertrace-inventory-marker-{}", JobId::new_v7()));
    fs::create_dir(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    let cwd = path.join("nested");
    let skills = cwd.join("skills");
    fs::create_dir_all(&skills).unwrap();
    fs::write(
        skills.join("SKILL.md"),
        "---\ndescription: scoped authored content\n---\n",
    )
    .unwrap();
    let marker = path.join(".git");
    fs::create_dir(&marker).unwrap();
    let key = DeviceKeyStore::new(path.join("keys"))
        .load_or_create()
        .unwrap();
    let cas = CasStore::open(path.join("cas")).unwrap();
    let scan_and_publish = || {
        let (boundary, mut proofs) = select_root_boundary(
            &[cwd.clone(), path.clone()],
            &[".git".into()],
            &mut 8,
            Instant::now() + QUANTUM,
        )
        .unwrap();
        let mut work = VecDeque::new();
        queue_repository_directories(&mut work, vec![cwd.clone(), path.clone()], &boundary);
        while let Some(item) = work.pop_front() {
            let ScanItem::Configuration(config) = item else {
                panic!("configuration must precede its repository directory");
            };
            assert!(
                matches!(work.pop_front(), Some(ScanItem::RepositoryDirectory(directory))
                if config == directory.join(".codex/config.toml"))
            );
            let (root, relative) = confined_parent(&config).unwrap();
            let deadline = Instant::now() + QUANTUM;
            let identity = root.probe_regular_file(&relative, deadline).unwrap();
            if let Some(identity) = identity {
                let file = root.read(&relative, read_limits(4096, deadline)).unwrap();
                assert_eq!(file.identity, identity);
                let selection = source_selection(&file.bytes, None).unwrap();
                assert!(selection.observed && !selection.source_overrides_present);
            }
            proofs.push(InventoryPathState {
                path: config.to_string_lossy().into_owned(),
                directory: false,
                selection_only: false,
                identity: identity.map(file_identity),
            });
        }
        let (mut snapshot, payloads) = scan_test_skill(&skills, &key);
        snapshot.sources.push(InventorySource {
            scope: InventorySourceScope::Repository,
            root: Some(path.to_string_lossy().into_owned()),
            observed: true,
            entries: proofs,
        });
        let digest = publish_inventory_cas(&cas, &snapshot, &payloads, &key).unwrap();
        let published: CapabilityInventorySnapshot =
            serde_json::from_slice(&cas.read(&digest.parse().unwrap()).unwrap()).unwrap();
        assert!(inventory_snapshot_current(
            &published,
            Instant::now() + QUANTUM
        ));
        (boundary, published)
    };
    let (boundary, published) = scan_and_publish();
    assert_eq!(boundary, path);
    fs::write(marker.join("unrelated-internal-entry"), "changed").unwrap();
    assert!(inventory_snapshot_current(
        &published,
        Instant::now() + QUANTUM
    ));
    let nested_marker = cwd.join(".git");
    fs::create_dir(&nested_marker).unwrap();
    assert!(!inventory_snapshot_current(
        &published,
        Instant::now() + QUANTUM
    ));
    let outside_config = path.join(".codex/config.toml");
    fs::create_dir(path.join(".codex")).unwrap();
    fs::write(&outside_config, "[[").unwrap();
    assert!(source_selection(&fs::read(&outside_config).unwrap(), None).is_err());
    fs::create_dir(cwd.join(".codex")).unwrap();
    fs::write(cwd.join(".codex/config.toml"), "# no source selectors\n").unwrap();
    let (boundary, narrowed) = scan_and_publish();
    assert_eq!(boundary, cwd);
    assert!(
        !narrowed
            .sources
            .iter()
            .flat_map(|source| &source.entries)
            .any(|entry| Path::new(&entry.path) == outside_config)
    );
    fs::write(&outside_config, "[still invalid").unwrap();
    assert!(inventory_snapshot_current(
        &narrowed,
        Instant::now() + QUANTUM
    ));
    fs::remove_dir(&nested_marker).unwrap();
    assert!(!inventory_snapshot_current(
        &narrowed,
        Instant::now() + QUANTUM
    ));
    fs::remove_file(&outside_config).unwrap();
    let (boundary, published) = scan_and_publish();
    assert_eq!(boundary, path);
    fs::rename(&marker, path.join("old-marker")).unwrap();
    assert!(!inventory_snapshot_current(
        &published,
        Instant::now() + QUANTUM
    ));
    fs::create_dir(&marker).unwrap();
    assert!(!inventory_snapshot_current(
        &published,
        Instant::now() + QUANTUM
    ));
    let old = serde_json::json!({"path": marker, "directory": false, "identity": null});
    let parsed: InventoryPathState = serde_json::from_value(old.clone()).unwrap();
    assert!(!parsed.selection_only);
    assert_eq!(serde_json::to_value(parsed).unwrap(), old);
    fs::remove_dir_all(&path).unwrap();
}

#[test]
fn inventory_finite_entry_proofs_detect_changed_files_and_added_entries() {
    let root =
        std::env::temp_dir().join(format!("evertrace-inventory-entries-{}", JobId::new_v7()));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let file = root.join("AGENTS.md");
    fs::write(&file, "finite instructions").unwrap();
    let snapshot = CapabilityInventorySnapshot {
        sources: vec![InventorySource {
            scope: InventorySourceScope::Repository,
            root: Some(root.to_string_lossy().into_owned()),
            observed: true,
            entries: [&root, &file]
                .into_iter()
                .map(|path| {
                    let metadata = fs::metadata(path).unwrap();
                    InventoryPathState {
                        path: path.to_string_lossy().into_owned(),
                        directory: metadata.is_dir(),
                        selection_only: false,
                        identity: Some(metadata_identity(&metadata).unwrap()),
                    }
                })
                .collect(),
        }],
        signatures: Vec::new(),
    };
    assert!(inventory_snapshot_current(
        &snapshot,
        Instant::now() + QUANTUM
    ));
    assert!(!inventory_snapshot_current(&snapshot, Instant::now()));
    fs::write(&file, "new instructions of different length").unwrap();
    assert!(!inventory_snapshot_current(
        &snapshot,
        Instant::now() + QUANTUM
    ));
    let mut refreshed = snapshot.clone();
    refreshed.sources[0].entries[1].identity =
        Some(metadata_identity(&fs::metadata(&file).unwrap()).unwrap());
    assert!(inventory_snapshot_current(
        &refreshed,
        Instant::now() + QUANTUM
    ));
    fs::write(root.join("SKILL.md"), "new finite entry").unwrap();
    assert!(!inventory_snapshot_current(
        &refreshed,
        Instant::now() + QUANTUM
    ));
    fs::remove_dir_all(&root).unwrap();
}

struct AgyInventoryFixture {
    _raw_root: TempTestDir,
    home: PathBuf,
    gemini_dir: PathBuf,
    config_root: PathBuf,
    self_plugin: PathBuf,
    worktree: PathBuf,
    cwd: PathBuf,
    key: DeviceKey,
    connection: Arc<()>,
    host: Arc<crate::repository::NativeHostContext>,
    report: Arc<CodexCapabilities>,
    context: InventoryContext,
}

impl AgyInventoryFixture {
    fn new(prefix: &str, cwd_subdir: Option<&str>) -> Self {
        let raw_root = TempTestDir::new(prefix);
        let root = fs::canonicalize(&*raw_root).unwrap();
        let home = mkdir_tree_700(&root, "home");
        let gemini_dir = mkdir_tree_700(&home, ".gemini");
        let config_root = mkdir_tree_700(&gemini_dir, "config");
        let self_plugin = mkdir_tree_700(&config_root, "plugins/evertrace");
        write_600(&self_plugin.join("mcp_config.json"), r#"{"mcpServers":{}}"#);
        let worktree = mkdir_tree_700(&root, "repo");
        let cwd = match cwd_subdir {
            Some(sub) => mkdir_tree_700(&worktree, sub),
            None => worktree.clone(),
        };
        let keys_dir = mkdir_tree_700(&root, "keys");
        let key = DeviceKeyStore::new(keys_dir).load_or_create().unwrap();
        let connection = Arc::new(());
        let host = Arc::new(
            crate::repository::NativeHostContext::for_test_agy(
                Arc::downgrade(&connection),
                home.clone(),
                config_root.clone(),
                cwd.clone(),
                true,
            )
            .unwrap(),
        );
        let report = Arc::new(
            CodexCapabilities::unobserved(prefix)
                .with_inventory_host(InventoryHostObservation {
                    host_kind: NativeHostKind::Agy,
                    home: home.clone(),
                    config_root: config_root.clone(),
                    cwd: cwd.clone(),
                    profile: None,
                    selections_observed: true,
                })
                .unwrap(),
        );
        let context = InventoryContext {
            repository_id: RepositoryId::new_v7(),
            worktree_id: WorktreeId::new_v7(),
            cwd: cwd.to_string_lossy().into_owned(),
            adapter_manifest_id: "a".repeat(64),
            profile: CapabilityInventoryProfile::NativeFiniteAssetsV1,
            host_home: home.to_string_lossy().into_owned(),
            host_config_root: config_root.to_string_lossy().into_owned(),
            host_profile: None,
        };
        Self {
            _raw_root: raw_root,
            home,
            gemini_dir,
            config_root,
            self_plugin,
            worktree,
            cwd,
            key,
            connection,
            host,
            report,
            context,
        }
    }

    fn new_scan_with_host(
        &self,
        host: &Arc<crate::repository::NativeHostContext>,
    ) -> Result<InventoryScan, InventoryScanError> {
        InventoryScan::new(
            self.context.clone(),
            Arc::clone(host),
            Arc::clone(&self.report),
            &self.worktree,
            &inventory_budget(),
        )
    }

    fn new_scan(&self) -> Result<InventoryScan, InventoryScanError> {
        self.new_scan_with_host(&self.host)
    }

    fn run_scan_with_host(
        &self,
        host: &Arc<crate::repository::NativeHostContext>,
    ) -> Result<InventoryScan, InventoryScanError> {
        let mut scan = self.new_scan_with_host(host)?;
        while !scan.advance(&self.key)? {}
        while !scan.verify_complete(Instant::now() + QUANTUM)? {}
        Ok(scan)
    }

    fn run_scan(&self) -> Result<InventoryScan, InventoryScanError> {
        self.run_scan_with_host(&self.host)
    }
}

#[test]
fn agy_host_inventory_discovers_scoped_assets_filters_plugins_and_invalidates() {
    let fixture = AgyInventoryFixture::new("evertrace-agy-inventory", Some("sub"));
    assert!(fixture.host.current());

    write_600(
        &mkdir_tree_700(&fixture.self_plugin, "rules").join("AGENTS.md"),
        "self managed rule",
    );
    write_600(
        &mkdir_tree_700(&fixture.self_plugin, "skills/self-skill").join("SKILL.md"),
        "---\nname: self-skill\ndescription: excluded self skill\n---\n",
    );

    let renamed_self = mkdir_tree_700(&fixture.config_root, "plugins/evertrace-copy");
    write_600(&renamed_self.join("plugin.json"), r#"{"name":"evertrace"}"#);
    write_600(
        &mkdir_tree_700(&renamed_self, "rules").join("AGENTS.md"),
        "excluded renamed self",
    );

    let global_agents = fixture.gemini_dir.join("AGENTS.md");
    write_600(&global_agents, "global instructions");
    let global_rule = mkdir_tree_700(&fixture.config_root, "rules").join("global-rule.md");
    write_600(&global_rule, "global rule body");
    let global_skill = mkdir_tree_700(&fixture.config_root, "skills/global-skill").join("SKILL.md");
    write_600(
        &global_skill,
        "---\nname: global-skill\ndescription: global skill desc\n---\n",
    );
    let config_json = fixture.config_root.join("config.json");
    write_600(
        &config_json,
        r#"{"plugins":{"disabled-by-cfg":{"enabled":false},"reenabled-by-cfg":{"enabled":true}}}"#,
    );

    let enabled_global = mkdir_tree_700(&fixture.config_root, "plugins/enabled-global");
    write_600(
        &enabled_global.join("plugin.json"),
        r#"{"name":"enabled-global"}"#,
    );
    let enabled_global_rule = mkdir_tree_700(&enabled_global, "rules").join("AGENTS.md");
    write_600(&enabled_global_rule, "enabled global plugin rule");
    let enabled_global_skill =
        mkdir_tree_700(&enabled_global, "skills/plug-skill").join("SKILL.md");
    write_600(
        &enabled_global_skill,
        "---\nname: plug-skill\ndescription: enabled plugin skill\n---\n",
    );

    let disabled_by_cfg = mkdir_tree_700(&fixture.config_root, "plugins/disabled-by-cfg");
    write_600(
        &disabled_by_cfg.join("plugin.json"),
        r#"{"name":"disabled-by-cfg"}"#,
    );
    write_600(
        &mkdir_tree_700(&disabled_by_cfg, "rules").join("AGENTS.md"),
        "must not be inventoried",
    );

    let disabled_by_manifest = mkdir_tree_700(&fixture.config_root, "plugins/disabled-by-manifest");
    write_600(
        &disabled_by_manifest.join("plugin.json"),
        r#"{"name":"disabled-by-manifest","disabled":true}"#,
    );
    write_600(
        &mkdir_tree_700(&disabled_by_manifest, "rules").join("AGENTS.md"),
        "must not be inventoried",
    );

    let reenabled_by_cfg = mkdir_tree_700(&fixture.config_root, "plugins/reenabled-by-cfg");
    write_600(
        &reenabled_by_cfg.join("plugin.json"),
        r#"{"name":"reenabled-by-cfg","disabled":true}"#,
    );
    let reenabled_rule = mkdir_tree_700(&reenabled_by_cfg, "rules").join("AGENTS.md");
    write_600(&reenabled_rule, "re-enabled by global config.json");

    let repo_gemini = fixture.worktree.join("GEMINI.md");
    write_600(&repo_gemini, "repo gemini instructions");
    let repo_agents = fixture.worktree.join("AGENTS.md");
    write_600(&repo_agents, "repo agents instructions");
    let sub_agents = fixture.cwd.join("AGENTS.md");
    write_600(&sub_agents, "nested sub instructions");
    let repo_rule = mkdir_tree_700(&fixture.worktree, ".agents/rules").join("repo-rule.md");
    write_600(&repo_rule, "repo rule content");
    let repo_skill =
        mkdir_tree_700(&fixture.worktree, ".agents/skills/repo-skill").join("SKILL.md");
    write_600(
        &repo_skill,
        "---\nname: repo-skill\ndescription: |\n  repo skill block\n  description\nmetadata:\n  tags:\n  - agy\n---\n",
    );
    write_600(
        &mkdir_tree_700(&fixture.worktree, ".agents/skills/team/review").join("SKILL.md"),
        "---\nname: nested-ignored\ndescription: ignored deep default skill\n---\n",
    );
    let direct_manifest_skill = mkdir_tree_700(&fixture.worktree, "custom-direct").join("SKILL.md");
    write_600(
        &direct_manifest_skill,
        "---\nname: custom-direct\ndescription: direct manifest skill\n---\n",
    );
    write_600(
        &fixture.worktree.join(".agents/skills.json"),
        r#"{"entries":[{"path":"custom-direct/SKILL.md"},{"path":".agents/plugins"}]}"#,
    );
    let repo_plugin = mkdir_tree_700(&fixture.worktree, ".agents/plugins/repo-plugin");
    write_600(
        &repo_plugin.join("plugin.json"),
        r#"{"name":"repo-plugin"}"#,
    );
    let repo_plugin_skill = mkdir_tree_700(&repo_plugin, "skills/repo-plug-skill").join("SKILL.md");
    write_600(
        &repo_plugin_skill,
        "---\nname: repo-plug-skill\ndescription: repo plugin skill desc\n---\n",
    );

    let scan = fixture.run_scan().unwrap();
    assert!(inventory_snapshot_current(
        &scan.snapshot,
        Instant::now() + QUANTUM
    ));

    let actual: BTreeMap<_, _> = scan
        .snapshot
        .signatures
        .iter()
        .map(|sig| {
            (
                (sig.scope.clone(), PathBuf::from(&sig.source_path)),
                sig.asset_kind,
            )
        })
        .collect();
    let expected: BTreeMap<_, _> = [
        (
            (InventorySourceScope::User, global_agents),
            InventoryAssetKind::Instruction,
        ),
        (
            (InventorySourceScope::User, global_rule),
            InventoryAssetKind::Instruction,
        ),
        (
            (InventorySourceScope::User, global_skill),
            InventoryAssetKind::Skill,
        ),
        (
            (
                InventorySourceScope::Plugin {
                    plugin_id: "enabled-global".into(),
                },
                enabled_global_rule,
            ),
            InventoryAssetKind::Instruction,
        ),
        (
            (
                InventorySourceScope::Plugin {
                    plugin_id: "enabled-global".into(),
                },
                enabled_global_skill,
            ),
            InventoryAssetKind::Skill,
        ),
        (
            (
                InventorySourceScope::Plugin {
                    plugin_id: "reenabled-by-cfg".into(),
                },
                reenabled_rule,
            ),
            InventoryAssetKind::Instruction,
        ),
        (
            (InventorySourceScope::Repository, repo_gemini),
            InventoryAssetKind::Instruction,
        ),
        (
            (InventorySourceScope::Repository, repo_agents),
            InventoryAssetKind::Instruction,
        ),
        (
            (InventorySourceScope::Repository, sub_agents),
            InventoryAssetKind::Instruction,
        ),
        (
            (InventorySourceScope::Repository, repo_rule),
            InventoryAssetKind::Instruction,
        ),
        (
            (InventorySourceScope::Repository, repo_skill),
            InventoryAssetKind::Skill,
        ),
        (
            (InventorySourceScope::Repository, direct_manifest_skill),
            InventoryAssetKind::Skill,
        ),
        (
            (
                InventorySourceScope::Plugin {
                    plugin_id: "repo-plugin".into(),
                },
                repo_plugin_skill,
            ),
            InventoryAssetKind::Skill,
        ),
    ]
    .into_iter()
    .collect();
    assert_eq!(actual, expected);
    assert_eq!(scan.snapshot.signatures.len(), expected.len());
    assert_eq!(scan.protected.len(), expected.len());

    write_600(
        &config_json,
        r#"{"plugins":{"disabled-by-cfg":{"enabled":true},"reenabled-by-cfg":{"enabled":true}}}"#,
    );
    assert!(!inventory_snapshot_current(
        &scan.snapshot,
        Instant::now() + QUANTUM
    ));

    let refreshed = fixture.run_scan().unwrap();
    assert!(inventory_snapshot_current(
        &refreshed.snapshot,
        Instant::now() + QUANTUM
    ));
    assert!(refreshed.snapshot.signatures.iter().any(|sig| {
        sig.scope
            == InventorySourceScope::Plugin {
                plugin_id: "disabled-by-cfg".into(),
            }
    }));
    mkdir_tree_700(&fixture.worktree, ".agent");
    assert!(!inventory_snapshot_current(
        &refreshed.snapshot,
        Instant::now() + QUANTUM
    ));

    let unobserved_host = Arc::new(
        crate::repository::NativeHostContext::for_test_agy(
            Arc::downgrade(&fixture.connection),
            fixture.home.clone(),
            fixture.config_root.clone(),
            fixture.cwd.clone(),
            false,
        )
        .unwrap(),
    );
    assert!(matches!(
        fixture.run_scan_with_host(&unobserved_host),
        Err(InventoryScanError::Unavailable)
    ));
    write_600(&config_json, "{malformed");
    assert!(matches!(
        fixture.run_scan(),
        Err(InventoryScanError::Unavailable)
    ));
}

#[test]
fn agy_asset_root_applies_plugin_scope_deduplicates_roots_and_preserves_unmapped() {
    let fixture = AgyInventoryFixture::new("evertrace-agy-root-scope-dedup", None);

    let agents_skills = mkdir_tree_700(&fixture.worktree, ".agents/skills");
    write_600(&agents_skills.join("plugin.json"), r#"{"name":"skills"}"#);
    let plug_skill = mkdir_tree_700(&agents_skills, "plug-skill").join("SKILL.md");
    write_600(
        &plug_skill,
        "---\nname: plug-skill\ndescription: skill inside .agents/skills plugin\n---\n",
    );

    let unmapped_skill =
        mkdir_tree_700(&fixture.worktree, "custom/unmapped-skill").join("SKILL.md");
    write_600(
        &unmapped_skill,
        "---\nname: unmapped-skill\ndescription: inherited repository skill\n---\n",
    );

    let skills_manifest = fixture.worktree.join(".agents/skills.json");
    write_600(
        &skills_manifest,
        r#"{"entries":[{"path":".agents"},{"path":".agents/skills"},{"path":"custom"}]}"#,
    );

    let scan = fixture.run_scan().unwrap();
    let plug_sigs: Vec<_> = scan
        .snapshot
        .signatures
        .iter()
        .filter(|sig| Path::new(&sig.source_path) == plug_skill)
        .collect();
    assert_eq!(plug_sigs.len(), 1);
    assert_eq!(
        plug_sigs[0].scope,
        InventorySourceScope::Plugin {
            plugin_id: "skills".into(),
        }
    );

    let unmapped_sigs: Vec<_> = scan
        .snapshot
        .signatures
        .iter()
        .filter(|sig| Path::new(&sig.source_path) == unmapped_skill)
        .collect();
    assert_eq!(unmapped_sigs.len(), 1);
    assert_eq!(unmapped_sigs[0].scope, InventorySourceScope::Repository);

    assert!(!scan.snapshot.sources.iter().any(|src| {
        src.scope == InventorySourceScope::Repository
            && src.root.as_deref() == Some(agents_skills.to_string_lossy().as_ref())
    }));

    write_600(
        &skills_manifest,
        r#"{"entries":[{"path":".agents"},{"path":"custom"}]}"#,
    );
    let default_only_scan = fixture.run_scan().unwrap();
    let plug_sigs: Vec<_> = default_only_scan
        .snapshot
        .signatures
        .iter()
        .filter(|sig| Path::new(&sig.source_path) == plug_skill)
        .collect();
    assert_eq!(plug_sigs.len(), 1);
    assert_eq!(
        plug_sigs[0].scope,
        InventorySourceScope::Plugin {
            plugin_id: "skills".into(),
        }
    );
}

#[test]
fn agy_ancestor_alt_plugin_dir_creation_invalidates_scan_and_snapshot() {
    let fixture = AgyInventoryFixture::new("evertrace-agy-alt-plugin-invalidation", None);

    let skill_dir = mkdir_tree_700(&fixture.worktree, "nested/sub/skills/my-skill");
    write_600(
        &skill_dir.join("SKILL.md"),
        "---\nname: my-skill\ndescription: nested skill\n---\n",
    );
    mkdir_tree_700(&fixture.worktree, ".agents");
    write_600(
        &fixture.worktree.join(".agents/skills.json"),
        r#"{"entries":[{"path":"nested/sub/skills"}]}"#,
    );

    let scan = fixture.run_scan().unwrap();
    assert!(inventory_snapshot_current(
        &scan.snapshot,
        Instant::now() + QUANTUM
    ));

    let alt_antigravity = mkdir_tree_700(&fixture.worktree, "nested/.antigravity-plugin");
    assert!(!inventory_snapshot_current(
        &scan.snapshot,
        Instant::now() + QUANTUM
    ));
    assert!(matches!(
        fixture.new_scan(),
        Err(InventoryScanError::Unavailable)
    ));
    fs::remove_dir(&alt_antigravity).unwrap();

    let mut scan2 = fixture.new_scan().unwrap();
    while !scan2.advance(&fixture.key).unwrap() {}
    mkdir_tree_700(&fixture.worktree, "nested/.gemini-plugin");
    let mut verify_result = Ok(false);
    while matches!(verify_result, Ok(false)) {
        verify_result = scan2.verify_complete(Instant::now() + QUANTUM);
    }
    assert!(matches!(verify_result, Err(InventoryScanError::Changed)));
}

#[test]
fn agy_alt_plugin_absence_proofs_share_pinned_root_descriptor() {
    let fixture = AgyInventoryFixture::new("evertrace-agy-shared-root-proofs", None);

    let selected_dir = mkdir_tree_700(&fixture.worktree, "nested/sub/skills");
    let skill_dir = mkdir_tree_700(&selected_dir, "my-skill");
    write_600(
        &skill_dir.join("SKILL.md"),
        "---\nname: my-skill\ndescription: nested skill\n---\n",
    );
    mkdir_tree_700(&fixture.worktree, ".agents");
    write_600(
        &fixture.worktree.join(".agents/skills.json"),
        r#"{"entries":[{"path":"nested/sub/skills"}]}"#,
    );

    let mut scan = fixture.new_scan().unwrap();

    let nested_dir = fixture.worktree.join("nested");
    let nested_ag = scan
        .file_proofs
        .iter()
        .find(|proof| proof.path == nested_dir.join(".antigravity-plugin"))
        .unwrap();
    let nested_gem = scan
        .file_proofs
        .iter()
        .find(|proof| proof.path == nested_dir.join(".gemini-plugin"))
        .unwrap();
    assert!(nested_ag.identity.is_none() && nested_gem.identity.is_none());
    assert!(Arc::ptr_eq(&nested_ag.root, &nested_gem.root));

    let selected_dir_proof = scan
        .directory_proofs
        .iter()
        .find(|proof| proof.path == selected_dir)
        .unwrap();
    let selected_ag = scan
        .file_proofs
        .iter()
        .find(|proof| proof.path == selected_dir.join(".antigravity-plugin"))
        .unwrap();
    let selected_gem = scan
        .file_proofs
        .iter()
        .find(|proof| proof.path == selected_dir.join(".gemini-plugin"))
        .unwrap();
    assert!(selected_ag.identity.is_none() && selected_gem.identity.is_none());
    assert!(Arc::ptr_eq(&selected_dir_proof.root, &selected_ag.root));
    assert!(Arc::ptr_eq(&selected_ag.root, &selected_gem.root));

    while !scan.advance(&fixture.key).unwrap() {}
    while !scan.verify_complete(Instant::now() + QUANTUM).unwrap() {}
    assert!(inventory_snapshot_current(
        &scan.snapshot,
        Instant::now() + QUANTUM
    ));
}

#[test]
fn agy_plugin_above_default_skills_root_resolves_scope_and_keeps_scan_modes_distinct() {
    let fixture = AgyInventoryFixture::new("evertrace-agy-ancestor-plugin-scope", None);

    let agents_dir = mkdir_tree_700(&fixture.worktree, ".agents");
    write_600(
        &agents_dir.join("plugin.json"),
        r#"{"name":"agents-plugin"}"#,
    );
    write_600(
        &agents_dir.join("skills.json"),
        r#"{"entries":[{"path":".agents"}]}"#,
    );

    let review_skill = mkdir_tree_700(&agents_dir, "skills/review").join("SKILL.md");
    write_600(
        &review_skill,
        "---\nname: review\ndescription: top-level review skill\n---\n",
    );
    let nested_skill = mkdir_tree_700(&agents_dir, "skills/nested/sub").join("SKILL.md");
    write_600(
        &nested_skill,
        "---\nname: nested-sub\ndescription: recursive manifest skill\n---\n",
    );
    let inner_plugin = mkdir_tree_700(&agents_dir, "skills/inner-plug");
    write_600(
        &inner_plugin.join("plugin.json"),
        r#"{"name":"inner-plug"}"#,
    );
    let inner_skill = mkdir_tree_700(&inner_plugin, "skills/inner-skill").join("SKILL.md");
    write_600(
        &inner_skill,
        "---\nname: inner-skill\ndescription: nested plugin overrides outer\n---\n",
    );

    let scan = fixture.run_scan().unwrap();
    assert!(inventory_snapshot_current(
        &scan.snapshot,
        Instant::now() + QUANTUM
    ));

    let sigs_for = |path: &Path| -> Vec<_> {
        scan.snapshot
            .signatures
            .iter()
            .filter(|sig| Path::new(&sig.source_path) == path)
            .collect()
    };

    let review_sigs = sigs_for(&review_skill);
    assert_eq!(review_sigs.len(), 1);
    assert_eq!(
        review_sigs[0].scope,
        InventorySourceScope::Plugin {
            plugin_id: ".agents".into(),
        }
    );

    let nested_sigs = sigs_for(&nested_skill);
    assert_eq!(nested_sigs.len(), 1);
    assert_eq!(
        nested_sigs[0].scope,
        InventorySourceScope::Plugin {
            plugin_id: ".agents".into(),
        }
    );

    let inner_sigs = sigs_for(&inner_skill);
    assert_eq!(inner_sigs.len(), 1);
    assert_eq!(
        inner_sigs[0].scope,
        InventorySourceScope::Plugin {
            plugin_id: "inner-plug".into(),
        }
    );

    let skills_root = agents_dir.join("skills");
    assert!(!scan.snapshot.sources.iter().any(|src| {
        src.scope == InventorySourceScope::Repository
            && src.root.as_deref() == Some(skills_root.to_string_lossy().as_ref())
    }));
}
