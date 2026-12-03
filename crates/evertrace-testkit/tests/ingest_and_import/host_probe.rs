use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
};

use evertrace_codex::{
    CODEX_LOCAL_MANIFEST_ID, CapabilityError, CaptureGuarantee, CodexCapabilities, HookActivation,
    MaxHostResolvedScope, McpBindingMechanism, McpSessionBinding, SessionCatalogRootError,
    SessionCatalogRootKind, SessionCatalogRootResult, SessionCatalogRootState,
    policy::{ProjectPolicyEvidence, RepositoryTrustState, parse_repository_trust},
    qualify_requested_session_root,
};
use evertrace_domain::{
    ids::{RepositoryId, WorktreeId},
    repository::{
        GitRegistrationState, PathObservation, WorktreeInstance, WorktreeKind, WorktreeLifecycle,
    },
};
use evertrace_store::repository::RepositoryCurrentView;

#[test]
fn capabilities_are_closed_round_trippable_and_relation_checked() {
    let mut caps = CodexCapabilities::unobserved(CODEX_LOCAL_MANIFEST_ID);
    assert_eq!(caps.validate(), Ok(()));
    assert_eq!(caps.capture_guarantee, CaptureGuarantee::Opaque);
    assert_eq!(caps.hook_activation, HookActivation::Missing);
    assert!(!caps.recovery_barrier_active());
    assert!(!caps.recall_cue_active());

    let encoded = serde_json::to_string(&caps).unwrap();
    assert_eq!(
        serde_json::from_str::<CodexCapabilities>(&encoded).unwrap(),
        caps
    );

    let mut unknown: serde_json::Value = serde_json::from_str(&encoded).unwrap();
    unknown["extra_field"] = serde_json::json!(true);
    assert!(serde_json::from_value::<CodexCapabilities>(unknown).is_err());

    // Binding pair invariants must hold.
    caps.mcp_binding = McpSessionBinding::Exact;
    caps.mcp_mechanism = McpBindingMechanism::None;
    assert_eq!(caps.validate(), Err(CapabilityError::Invalid));

    caps.mcp_mechanism = McpBindingMechanism::HookStamped;
    assert_eq!(caps.validate(), Ok(()));

    // Duplicate eligible event manifests fail closed.
    caps.eligible_event_manifest_refs
        .push(caps.eligible_event_manifest_refs[0].clone());
    assert_eq!(caps.validate(), Err(CapabilityError::Invalid));
}

#[test]
fn project_policy_evidence_requires_valid_digest_and_exact_match() {
    let evidence = ProjectPolicyEvidence {
        policy_source_kind: "codex_project_policy".into(),
        source_revision: "rev-1".into(),
        content_digest: "a".repeat(64),
        resolved_scope: MaxHostResolvedScope::Repository,
        evidence_refs: vec!["obs:1".into(), "rec:1".into()],
    };
    let mut caps = CodexCapabilities::unobserved("policy-test");
    assert!(caps.current_project_policy_evidence().is_none());
    assert_eq!(
        caps.verify_project_policy_evidence(&evidence),
        Err(CapabilityError::Invalid)
    );

    caps.project_policy = Some(evidence.clone());
    assert_eq!(
        caps.current_project_policy_evidence(),
        Some(evidence.clone())
    );
    assert_eq!(caps.verify_project_policy_evidence(&evidence), Ok(()));

    let mut wrong_scope = evidence.clone();
    wrong_scope.resolved_scope = MaxHostResolvedScope::Worktree;
    assert_eq!(
        caps.verify_project_policy_evidence(&wrong_scope),
        Err(CapabilityError::Invalid)
    );

    let mut bad_digest = evidence;
    bad_digest.content_digest = "not-hex".into();
    caps.project_policy = Some(bad_digest);
    assert_eq!(caps.validate(), Err(CapabilityError::Invalid));
    assert!(caps.current_project_policy_evidence().is_none());
}

#[test]
fn session_root_requires_pinned_filesystem_identity_and_trust_readback() {
    let temp = tempfile::TempDir::new().unwrap();
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let root = temp.path().join("sessions");
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
    let session_id = "019d0000-0000-7000-8000-000000000028";
    let dated = root.join("2026/08/30");
    fs::create_dir_all(&dated).unwrap();
    let transcript = dated.join(format!("rollout-2026-08-30T10-00-00-{session_id}.jsonl"));
    let header = serde_json::json!({"timestamp":"2026-08-30T10:00:00Z", "type":"session_meta",
        "payload":{"id":session_id,"session_id":session_id}});
    fs::write(
        &transcript,
        format!("{header}\nBODY_CANARY_MUST_NOT_BE_READ\n"),
    )
    .unwrap();
    fs::set_permissions(&transcript, fs::Permissions::from_mode(0o644)).unwrap();

    let observed = evertrace_engine::repository::observe_session_catalog_report(
        transcript.to_str(),
        session_id,
        "tool-session-root",
        None,
    )
    .unwrap();
    let observed_root = &observed.session_catalog_roots()[0];
    assert_eq!(observed_root.state, SessionCatalogRootState::Ready);
    assert_eq!(
        observed_root.canonical_absolute_path.as_deref(),
        Some(root.to_string_lossy().as_ref())
    );
    let repository_path = temp.path().join("repo");
    let worktree_id = WorktreeId::new_v7();
    let mut current = RepositoryCurrentView::default();
    current.worktrees.insert(
        worktree_id,
        WorktreeInstance {
            worktree_instance_id: worktree_id,
            worktree_revision: 1,
            predecessor_revision: None,
            repository_instance_id: RepositoryId::new_v7(),
            kind: WorktreeKind::Main,
            lifecycle: WorktreeLifecycle::Active,
            current_path: Some(repository_path.to_string_lossy().into_owned()),
            path_history: vec![PathObservation {
                path: repository_path.to_string_lossy().into_owned(),
                first_observed_at_us: 1,
                last_observed_at_us: 1,
                evidence_refs: vec!["repository-path:1".into()],
            }],
            git_admin_path_history: vec![PathObservation {
                path: repository_path.join(".git").to_string_lossy().into_owned(),
                first_observed_at_us: 1,
                last_observed_at_us: 1,
                evidence_refs: vec!["repository-admin:1".into()],
            }],
            git_registration_state: GitRegistrationState::Registered,
            current_snapshot_id: None,
            created_event_ref: "repository-created:1".into(),
            terminal_event_ref: None,
            recreated_from_worktree_instance_id: None,
            recorded_at_us: 1,
        },
    );
    assert!(current.worktrees[&worktree_id].validate().is_ok());

    let config = temp.path().join("config.toml");
    fs::write(
        &config,
        format!(
            "[projects.\"{}\"]\ntrust_level = \"trusted\"\n",
            repository_path.to_string_lossy()
        ),
    )
    .unwrap();
    fs::set_permissions(&config, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        parse_repository_trust(
            &fs::read(&config).unwrap(),
            &repository_path.to_string_lossy()
        )
        .unwrap(),
        RepositoryTrustState::Trusted
    );
    assert_eq!(
        evertrace_engine::repository::read_report_repository_trust(
            &observed,
            &current,
            worktree_id
        )
        .state,
        RepositoryTrustState::Trusted
    );

    fs::write(
        &config,
        format!(
            "[projects.\"{}\"]\ntrust_level = \"untrusted\"\n",
            repository_path.to_string_lossy()
        ),
    )
    .unwrap();
    assert_eq!(
        evertrace_engine::repository::read_report_repository_trust(
            &observed,
            &current,
            worktree_id
        )
        .state,
        RepositoryTrustState::Untrusted
    );

    fs::write(&config, b"not valid toml = [").unwrap();
    assert_eq!(
        evertrace_engine::repository::read_report_repository_trust(
            &observed,
            &current,
            worktree_id
        )
        .state,
        RepositoryTrustState::Unknown
    );

    fs::remove_file(&config).unwrap();
    let unsafe_config = temp.path().join("unsafe-config.toml");
    fs::write(&unsafe_config, b"[projects]\n").unwrap();
    symlink(&unsafe_config, &config).unwrap();
    assert_eq!(
        evertrace_engine::repository::read_report_repository_trust(
            &observed,
            &current,
            worktree_id
        )
        .state,
        RepositoryTrustState::Unknown
    );

    let qualified =
        qualify_requested_session_root(&observed, SessionCatalogRootKind::CodexSessions, &root)
            .unwrap();
    qualified.revalidate().unwrap();

    // Swapping the root directory invalidates its pinned inode identity.
    fs::rename(&root, temp.path().join("old-sessions")).unwrap();
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        evertrace_engine::repository::read_report_repository_trust(
            &observed,
            &current,
            worktree_id
        )
        .state,
        RepositoryTrustState::Unknown
    );
    assert_eq!(
        qualified.revalidate(),
        Err(SessionCatalogRootError::UnsafeIdentity)
    );

    // Symlinked session roots fail closed.
    let link = temp.path().join("session-link");
    symlink(&root, &link).unwrap();
    let linked_root = SessionCatalogRootResult {
        canonical_absolute_path: Some(link.to_string_lossy().into_owned()),
        ..observed_root.clone()
    };
    let linked = CodexCapabilities::for_session_root("linked-test", linked_root).unwrap();
    assert_eq!(
        qualify_requested_session_root(&linked, SessionCatalogRootKind::CodexSessions, &link),
        Err(SessionCatalogRootError::UnsafeIdentity)
    );
}
