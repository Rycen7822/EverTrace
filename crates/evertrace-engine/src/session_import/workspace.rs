use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    time::Instant,
};

use evertrace_capture::ConfinedRoot;
use evertrace_codex::{
    CodexCapabilities, policy::RepositoryTrustState, session_import::SessionGit,
};
use evertrace_domain::{
    ids::{RepositoryId, WorktreeId, WorktreeSnapshotId},
    repository::{RepositoryInstance, WorktreeInstance, WorktreeLifecycle, WorktreeSnapshot},
};
use evertrace_store::{
    JournalPayload, MetadataState, SessionImportCurrent, SessionMetadata,
    SourceObservationRepositorySelector, SourceObservationS11Facts, SourceObservationS11Selector,
    WorkspaceResolutionKind, repository::RepositoryCurrentView,
};

use super::{
    AGY_SOURCE_FORMAT, CatalogedSession, PI_SOURCE_FORMAT, SessionCatalogError,
    SessionImportServiceError,
};

pub(super) fn retain_read_restrictions(
    metadata: &mut SessionMetadata,
    old: Option<&SessionMetadata>,
    repositories: &RepositoryCurrentView,
    location: Option<&crate::repository::WorkspaceGitLocation>,
) -> Result<(), SessionImportServiceError> {
    let mut restrictions = metadata.read_restrictions().collect::<BTreeSet<_>>();
    if restrictions.len() > evertrace_store::MAX_REPOSITORY_READ_RESTRICTIONS {
        return Err(SessionImportServiceError::Unavailable);
    }
    let candidates = old
        .into_iter()
        .flat_map(SessionMetadata::read_restrictions)
        .chain(repositories.repositories.values().filter_map(|repository| {
            repository_candidate_at(metadata, repository, location)
                .then_some(repository.repository_id)
        }))
        .chain(repositories.worktrees.values().filter_map(|worktree| {
            worktree
                .path_history
                .iter()
                .any(|path| {
                    location.map_or_else(
                        || metadata.workspace_matches_path(&path.path),
                        |location| Path::new(&path.path) == location.worktree_path,
                    )
                })
                .then_some(worktree.repository_instance_id)
        }));
    for id in candidates {
        restrictions.insert(id);
        if restrictions.len() > evertrace_store::MAX_REPOSITORY_READ_RESTRICTIONS {
            return Err(SessionImportServiceError::Unavailable);
        }
    }
    metadata.repository_read_restrictions = Some(restrictions.into_iter().collect());
    Ok(())
}

pub(super) fn workspace_location(
    metadata: &SessionMetadata,
    deadline: Instant,
) -> Result<
    Option<crate::repository::WorkspaceGitLocation>,
    evertrace_domain::repository::ProbeUnavailableReason,
> {
    metadata
        .workspace_hint
        .as_deref()
        .map(|workspace| crate::repository::workspace_git_location(Path::new(workspace), deadline))
        .unwrap_or(Ok(None))
}

pub(super) fn repository_candidate_at(
    metadata: &SessionMetadata,
    repository: &RepositoryInstance,
    location: Option<&crate::repository::WorkspaceGitLocation>,
) -> bool {
    location.map_or_else(
        || metadata.repository_candidate(repository),
        |location| {
            repository.common_dir_filesystem == Some(location.common_dir_filesystem)
                || Path::new(&repository.current_path) == location.worktree_path
                || repository
                    .path_history
                    .iter()
                    .any(|path| Path::new(&path.path) == location.worktree_path)
        },
    )
}

pub(super) fn workspace_registered<'a>(
    location: &crate::repository::WorkspaceGitLocation,
    repository: &RepositoryInstance,
    mut worktrees: impl Iterator<Item = &'a WorktreeInstance>,
) -> bool {
    repository.common_dir_filesystem == Some(location.common_dir_filesystem)
        && worktrees.any(|worktree| {
            worktree.repository_instance_id == repository.repository_id
                && worktree.current_path.as_deref().map(Path::new)
                    == Some(location.worktree_path.as_path())
                && worktree
                    .git_admin_path_history
                    .last()
                    .is_some_and(|path| Path::new(&path.path) == location.git_dir)
        })
}

pub(super) fn prospective_origin_matches_current_instance<'a>(
    metadata: &SessionMetadata,
    location: &crate::repository::WorkspaceGitLocation,
    repository: impl Fn(&RepositoryId) -> Option<&'a RepositoryInstance>,
    worktree: impl Fn(&WorktreeId) -> Option<&'a WorktreeInstance>,
    snapshot: impl Fn(&WorktreeSnapshotId) -> Option<&'a WorktreeSnapshot>,
    worktrees: impl Iterator<Item = &'a WorktreeInstance>,
) -> Option<bool> {
    let origin = metadata.prospective_origin.as_ref()?;
    let snapshot_ref = origin.snapshot_ref?;
    let snapshot = snapshot(&snapshot_ref)?;
    let saved_worktree = worktree(&snapshot.worktree_instance_id)?;
    let saved_repository = repository(&saved_worktree.repository_instance_id)?;
    if saved_repository.common_dir_filesystem != Some(location.common_dir_filesystem) {
        return Some(false);
    }
    let mut current = worktrees.filter(|worktree| {
        worktree.lifecycle == WorktreeLifecycle::Active
            && worktree.current_path.as_deref().map(Path::new)
                == Some(location.worktree_path.as_path())
            && worktree
                .git_admin_path_history
                .last()
                .is_some_and(|path| Path::new(&path.path) == location.git_dir)
            && repository(&worktree.repository_instance_id).is_some_and(|repository| {
                repository.common_dir_filesystem == Some(location.common_dir_filesystem)
            })
    });
    let actual = current.next()?;
    if current.next().is_some() {
        return None;
    }
    Some(
        actual.worktree_instance_id == snapshot.worktree_instance_id
            && actual.repository_instance_id == saved_worktree.repository_instance_id,
    )
}

pub(super) fn repository_trust_path<'a>(
    metadata: &SessionMetadata,
    repository: &'a RepositoryInstance,
    location: Option<&'a crate::repository::WorkspaceGitLocation>,
    worktrees: impl Iterator<Item = &'a WorktreeInstance>,
) -> &'a str {
    if let Some(location) = location
        .filter(|location| repository.common_dir_filesystem == Some(location.common_dir_filesystem))
        && let Some(path) = location.worktree_path.to_str()
    {
        return path;
    }
    worktrees
        .filter(|worktree| worktree.repository_instance_id == repository.repository_id)
        .flat_map(|worktree| worktree.path_history.iter())
        .filter(|path| metadata.workspace_matches_path(&path.path))
        .max_by_key(|path| path.path.len())
        .map_or(repository.current_path.as_str(), |path| path.path.as_str())
}

pub(super) struct RepositoryDiscoveryContext<'a> {
    pub(super) current: &'a mut RepositoryCurrentView,
    pub(super) incomplete_history: &'a [RepositoryId],
    pub(super) occurred_at_us: i64,
    pub(super) deadline: Instant,
    pub(super) payloads: &'a mut Vec<JournalPayload>,
    pub(super) location: Option<&'a crate::repository::WorkspaceGitLocation>,
    pub(super) source_reference: Option<&'a str>,
    pub(super) source_observation: Option<RepositoryDiscoverySourceObservation<'a>>,
}

pub(super) struct RepositoryDiscoverySourceObservation<'a> {
    pub(super) repository: &'a SourceObservationRepositorySelector,
    pub(super) selected: &'a mut Option<(SourceObservationS11Selector, SourceObservationS11Facts)>,
}

pub(super) fn discover_source_repository(
    metadata: &SessionMetadata,
    source: &str,
    context: RepositoryDiscoveryContext<'_>,
) -> Result<(), SessionImportServiceError> {
    let RepositoryDiscoveryContext {
        current: repositories,
        incomplete_history,
        occurred_at_us,
        deadline,
        payloads,
        location,
        source_reference,
        mut source_observation,
    } = context;
    let Some(workspace) = metadata.workspace_hint.as_deref() else {
        return Ok(());
    };
    let Some(location) = location else {
        return Ok(());
    };
    if Instant::now() >= deadline
        || (source_reference.is_none()
            && repositories.repositories.values().any(|repository| {
                workspace_registered(location, repository, repositories.worktrees.values())
            }))
    {
        return Ok(());
    }
    let Ok(root) = ConfinedRoot::open_external_source(Path::new(workspace)) else {
        return Ok(());
    };
    let identity_candidates = repositories
        .repositories
        .values()
        .filter(|repository| {
            repository.common_dir_filesystem == Some(location.common_dir_filesystem)
        })
        .map(|repository| repository.repository_id)
        .collect::<BTreeSet<_>>();
    let heads = repositories
        .worktrees
        .values()
        .filter(|tree| identity_candidates.contains(&tree.repository_instance_id))
        .filter_map(|tree| tree.current_snapshot_id)
        .filter_map(|id| repositories.snapshots.get(&id))
        .filter_map(|snapshot| snapshot.head_oid.as_ref())
        .filter_map(|head| crate::repository::GitOid::parse(head).ok())
        .take(64)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let mut incomplete_history = incomplete_history.iter().copied().collect::<BTreeSet<_>>();
    for snapshot in repositories.snapshots.values() {
        if let Some(head) = snapshot.head_oid.as_ref()
            && !heads.iter().any(|probed| probed.as_str() == head)
            && let Some(tree) = repositories.worktrees.get(&snapshot.worktree_instance_id)
        {
            incomplete_history.insert(tree.repository_instance_id);
        }
    }
    let evidence_refs = source_reference.map_or_else(
        || vec![format!("session_import_preflight:{source}")],
        |reference| vec![reference.to_owned()],
    );
    let known_admin_paths = if let Some(observation) = source_observation.as_ref() {
        let selector = SourceObservationS11Selector {
            repository: observation.repository.clone(),
            source_reference: source_reference.unwrap_or_default().to_owned(),
            worktree_entry_paths: BTreeSet::new(),
        };
        SourceObservationS11Facts::select(repositories, &selector)
            .worktrees
            .values()
            .filter(|worktree| !worktree.lifecycle.is_terminal())
            .filter_map(|worktree| {
                worktree
                    .git_admin_path_history
                    .last()
                    .map(|path| path.path.clone())
            })
            .collect::<Vec<_>>()
    } else {
        repositories.known_admin_paths()
    };
    let evidence = if source_reference.is_some() {
        crate::repository::probe_repository(
            Path::new(workspace),
            crate::repository::HostTrustDecision::Trusted,
            &evidence_refs,
            occurred_at_us,
            &crate::repository::ProbeLimits::default(),
            &known_admin_paths,
            &heads,
        )
    } else {
        crate::repository::probe_repository_identity(
            Path::new(workspace),
            &evidence_refs,
            occurred_at_us,
            deadline,
            &heads,
        )
    }
    .map_err(|_| SessionImportServiceError::Unavailable)?;
    if root.revalidate().is_err()
        || evidence.unavailable_reason.is_some()
        || evidence.common_dir_filesystem != Some(location.common_dir_filesystem)
        || evidence.git_dir.as_deref().map(Path::new) != Some(location.git_dir.as_path())
    {
        return Ok(());
    }
    if let Some(observation) = source_observation.as_mut() {
        let selector = SourceObservationS11Selector {
            repository: observation.repository.clone(),
            source_reference: source_reference.unwrap_or_default().to_owned(),
            worktree_entry_paths: evidence
                .worktree_entries
                .iter()
                .map(|entry| entry.path.clone())
                .collect(),
        };
        let facts = SourceObservationS11Facts::select(repositories, &selector);
        *observation.selected = Some((selector, facts));
    }
    let input = crate::repository::RepositoryResolveInput {
        view: repositories,
        evidence: &evidence,
        derived_from_hint: None,
    };
    let resolution = if let Some(reference) = source_reference {
        crate::repository::resolve_repository_source_start(&input, reference)
    } else {
        input.resolve_with_incomplete_history(&incomplete_history)
    }
    .map_err(|_| SessionImportServiceError::Unavailable)?;
    payloads.extend(resolution.payloads());
    for repository in resolution.repositories {
        repositories
            .repositories
            .insert(repository.repository_id, repository);
    }
    for worktree in resolution.worktrees {
        repositories
            .worktrees
            .insert(worktree.worktree_instance_id, worktree);
    }
    for snapshot in resolution.snapshots {
        repositories
            .snapshots
            .insert(snapshot.worktree_snapshot_id, snapshot);
    }
    for transition in resolution.transitions {
        repositories
            .transitions
            .insert(transition.worktree_transition_id, transition);
    }
    for integration in resolution.integrations {
        repositories
            .integrations
            .insert(integration.integration_event_id, integration);
    }
    Ok(())
}

pub(super) fn resolve_worktree_by_path(
    workspace: Option<&str>,
    repositories: &RepositoryCurrentView,
) -> (
    WorkspaceResolutionKind,
    Option<RepositoryId>,
    Option<WorktreeId>,
) {
    let Some(workspace) = workspace else {
        return (WorkspaceResolutionKind::Unavailable, None, None);
    };
    let workspace_path = Path::new(workspace);
    let mut exact = repositories.worktrees.values().filter(|worktree| {
        repositories
            .repositories
            .contains_key(&worktree.repository_instance_id)
            && (worktree.current_path.as_deref() == Some(workspace)
                || worktree
                    .path_history
                    .iter()
                    .any(|path| path.path == workspace))
    });
    if let Some(worktree) = exact.next() {
        return if exact.next().is_none() {
            (
                WorkspaceResolutionKind::Repository,
                Some(worktree.repository_instance_id),
                Some(worktree.worktree_instance_id),
            )
        } else {
            (WorkspaceResolutionKind::Ambiguous, None, None)
        };
    }
    let mut best_depth = 0_usize;
    let mut best = None;
    let mut tied = false;
    for worktree in repositories.worktrees.values() {
        if !repositories
            .repositories
            .contains_key(&worktree.repository_instance_id)
        {
            continue;
        }
        let Some(current_path) = worktree.current_path.as_deref() else {
            continue;
        };
        let candidate = Path::new(current_path);
        if workspace_path.starts_with(candidate) {
            let depth = candidate.components().count();
            if depth > best_depth {
                best_depth = depth;
                best = Some((
                    worktree.repository_instance_id,
                    worktree.worktree_instance_id,
                ));
                tied = false;
            } else if depth == best_depth {
                tied = true;
            }
        }
    }
    match (best, tied) {
        (Some((repository, worktree)), false) => (
            WorkspaceResolutionKind::Repository,
            Some(repository),
            Some(worktree),
        ),
        _ => (WorkspaceResolutionKind::Ambiguous, None, None),
    }
}

pub(super) fn workspace_resolution_inputs_agree(
    old: &SessionMetadata,
    current: &SessionMetadata,
) -> bool {
    old.workspace_hint == current.workspace_hint
        && (current.source_format != AGY_SOURCE_FORMAT
            || (current.workspace_resolution_kind != WorkspaceResolutionKind::Ambiguous
                && old.workspace_resolution_kind == current.workspace_resolution_kind))
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct AgyWorkspaceResolution {
    pub(super) workspace_hint: Option<String>,
    pub(super) resolution: WorkspaceResolutionKind,
    pub(super) repository_id: Option<RepositoryId>,
    pub(super) worktree_id: Option<WorktreeId>,
    pub(super) candidate_repository_ids: Vec<RepositoryId>,
    pub(super) metadata_state: MetadataState,
}

impl AgyWorkspaceResolution {
    fn unresolved(
        resolution: WorkspaceResolutionKind,
        candidate_repository_ids: Vec<RepositoryId>,
        metadata_state: MetadataState,
    ) -> Self {
        Self {
            workspace_hint: None,
            resolution,
            repository_id: None,
            worktree_id: None,
            candidate_repository_ids,
            metadata_state,
        }
    }
}

fn collect_agy_candidate_repositories(
    paths: &[PathBuf],
    repositories: &RepositoryCurrentView,
) -> (Vec<RepositoryId>, bool) {
    let mut ids = BTreeSet::new();
    let mut has_unaccounted_path = false;
    for path in paths {
        let Some(raw) = path.to_str() else {
            has_unaccounted_path = true;
            continue;
        };
        let mut matched_this_path = false;
        let target = Path::new(raw);
        for repository in repositories.repositories.values() {
            if target.starts_with(&repository.current_path)
                || repository
                    .path_history
                    .iter()
                    .any(|entry| target.starts_with(&entry.path))
            {
                ids.insert(repository.repository_id);
                matched_this_path = true;
            }
        }
        for worktree in repositories.worktrees.values() {
            if worktree
                .current_path
                .as_deref()
                .is_some_and(|root| target.starts_with(root))
                || worktree
                    .path_history
                    .iter()
                    .any(|entry| target.starts_with(&entry.path))
            {
                ids.insert(worktree.repository_instance_id);
                matched_this_path = true;
            }
        }
        if !matched_this_path {
            has_unaccounted_path = true;
        }
    }
    (ids.into_iter().collect(), has_unaccounted_path)
}

pub(super) fn resolve_agy_workspace(
    paths: &[PathBuf],
    repositories: &RepositoryCurrentView,
) -> AgyWorkspaceResolution {
    if paths.is_empty() {
        return AgyWorkspaceResolution::unresolved(
            WorkspaceResolutionKind::Unavailable,
            Vec::new(),
            MetadataState::Partial,
        );
    }
    let (candidate_repository_ids, has_unaccounted_path) =
        collect_agy_candidate_repositories(paths, repositories);
    if paths.len() == 1 {
        let Some(raw) = paths[0].to_str() else {
            return AgyWorkspaceResolution::unresolved(
                WorkspaceResolutionKind::Ambiguous,
                candidate_repository_ids,
                MetadataState::Partial,
            );
        };
        let (kind, repo, wt) = resolve_worktree_by_path(Some(raw), repositories);
        return AgyWorkspaceResolution {
            workspace_hint: Some(raw.to_owned()),
            resolution: kind,
            repository_id: repo,
            worktree_id: wt,
            candidate_repository_ids,
            metadata_state: MetadataState::Indexed,
        };
    }
    let mut resolved_repo = None;
    let mut resolved_wt = None;
    let mut all_agree_one_worktree = true;
    for path in paths {
        let Some(raw) = path.to_str() else {
            all_agree_one_worktree = false;
            break;
        };
        let (kind, repo, wt) = resolve_worktree_by_path(Some(raw), repositories);
        let (WorkspaceResolutionKind::Repository, Some(repo_id), Some(wt_id)) = (kind, repo, wt)
        else {
            all_agree_one_worktree = false;
            break;
        };
        if resolved_repo.is_some_and(|existing| existing != repo_id)
            || resolved_wt.is_some_and(|existing| existing != wt_id)
        {
            all_agree_one_worktree = false;
            break;
        }
        resolved_repo = Some(repo_id);
        resolved_wt = Some(wt_id);
    }
    if all_agree_one_worktree
        && let (Some(hint), Some(repo_id), Some(wt_id)) =
            (paths[0].to_str(), resolved_repo, resolved_wt)
    {
        return AgyWorkspaceResolution {
            workspace_hint: Some(hint.to_owned()),
            resolution: WorkspaceResolutionKind::Repository,
            repository_id: Some(repo_id),
            worktree_id: Some(wt_id),
            candidate_repository_ids,
            metadata_state: MetadataState::Indexed,
        };
    }
    AgyWorkspaceResolution::unresolved(
        WorkspaceResolutionKind::Ambiguous,
        candidate_repository_ids,
        if has_unaccounted_path {
            MetadataState::Partial
        } else {
            MetadataState::Indexed
        },
    )
}

pub(super) fn carry_forward_agy_workspace(old: &SessionMetadata, metadata: &mut SessionMetadata) {
    metadata.workspace_hint = old.workspace_hint.clone();
    metadata.workspace_resolution_kind = old.workspace_resolution_kind;
    metadata.resolved_repository_instance_id = old.resolved_repository_instance_id;
    metadata.resolved_worktree_instance_id = old.resolved_worktree_instance_id;
    metadata.repository_read_restrictions = old.repository_read_restrictions.clone();
    metadata.metadata_state = old.metadata_state;
}

pub(super) struct AgySameRevisionOutcome {
    pub(super) authority_ok: bool,
    pub(super) close_prospective: bool,
}

pub(super) fn reconcile_same_revision_agy_metadata(
    old: &SessionImportCurrent,
    item: &mut CatalogedSession,
    repositories: &RepositoryCurrentView,
    report: &CodexCapabilities,
    policy: &evertrace_domain::config::SessionImportConfig,
    deadline: Instant,
) -> Result<AgySameRevisionOutcome, SessionImportServiceError> {
    let location = if item.metadata.workspace_resolution_kind
        == WorkspaceResolutionKind::Unavailable
        && item.metadata.workspace_hint.is_none()
        && old.metadata.workspace_hint.is_some()
    {
        carry_forward_agy_workspace(&old.metadata, &mut item.metadata);
        workspace_location(&item.metadata, deadline).ok().flatten()
    } else {
        let location = workspace_location(&item.metadata, deadline).ok().flatten();
        retain_read_restrictions(
            &mut item.metadata,
            Some(&old.metadata),
            repositories,
            location.as_ref(),
        )?;
        location
    };
    let is_non_repo_prospective = old.metadata.workspace_resolution_kind
        == WorkspaceResolutionKind::NonRepository
        && old
            .metadata
            .prospective_origin
            .as_ref()
            .is_some_and(|origin| origin.snapshot_ref.is_none());
    let workspace_drifted = if is_non_repo_prospective {
        let drifted = item.metadata.metadata_state != MetadataState::Indexed
            || item.metadata.workspace_hint != old.metadata.workspace_hint
            || location.is_some();
        if !drifted {
            item.metadata.workspace_resolution_kind = WorkspaceResolutionKind::NonRepository;
            item.metadata.resolved_repository_instance_id = None;
            item.metadata.resolved_worktree_instance_id = None;
        }
        drifted
    } else {
        item.metadata.workspace_resolution_kind != WorkspaceResolutionKind::Repository
            || item.metadata.metadata_state != MetadataState::Indexed
            || item.metadata.resolved_repository_instance_id
                != old.metadata.resolved_repository_instance_id
            || item.metadata.resolved_worktree_instance_id
                != old.metadata.resolved_worktree_instance_id
    };
    if workspace_drifted && old.metadata.prospective_origin.is_some() {
        item.metadata.workspace_hint = old.metadata.workspace_hint.clone();
        item.metadata.workspace_resolution_kind = WorkspaceResolutionKind::Ambiguous;
        item.metadata.resolved_repository_instance_id = None;
        item.metadata.resolved_worktree_instance_id = None;
    }
    let authority =
        crate::repository::RepositoryReadAuthority::observed(Some(report)).with_policy(policy);
    let restrictions_trusted = policy
        .allows_workspace_path(item.metadata.workspace_hint.as_deref())
        && item.metadata.read_restrictions().all(|id| {
            repositories
                .repositories
                .get(&id)
                .is_some_and(|repository| {
                    authority
                        .trust(
                            Some(repository_trust_path(
                                &item.metadata,
                                repository,
                                location.as_ref(),
                                repositories.worktrees.values(),
                            )),
                            deadline,
                        )
                        .state
                        == RepositoryTrustState::Trusted
                })
        });
    let close_prospective = item.has_parent_session || workspace_drifted;
    Ok(AgySameRevisionOutcome {
        authority_ok: !item.has_parent_session && !workspace_drifted && restrictions_trusted,
        close_prospective,
    })
}

pub(super) fn apply_native_workspace_resolution(
    metadata: &mut SessionMetadata,
    repositories: &RepositoryCurrentView,
) {
    if !matches!(
        metadata.source_format.as_str(),
        PI_SOURCE_FORMAT | AGY_SOURCE_FORMAT
    ) || metadata.workspace_resolution_kind == WorkspaceResolutionKind::Repository
    {
        return;
    }
    if metadata.source_format == AGY_SOURCE_FORMAT
        && (metadata.metadata_state != MetadataState::Indexed
            || metadata
                .repository_read_restrictions
                .as_ref()
                .is_some_and(|ids| ids.len() > 1)
            || metadata
                .prospective_origin
                .as_ref()
                .is_some_and(|origin| origin.closed))
    {
        return;
    }
    let (kind, repository, worktree) =
        resolve_worktree_by_path(metadata.workspace_hint.as_deref(), repositories);
    if kind == WorkspaceResolutionKind::Repository {
        metadata.workspace_resolution_kind = kind;
        metadata.resolved_repository_instance_id = repository;
        metadata.resolved_worktree_instance_id = worktree;
    }
}

pub(super) fn resolve_workspace(
    workspace: Option<&str>,
    git: &SessionGit,
    source_time: Option<(&str, i64)>,
    repositories: &RepositoryCurrentView,
) -> Result<
    (
        WorkspaceResolutionKind,
        Option<RepositoryId>,
        Option<WorktreeId>,
    ),
    SessionCatalogError,
> {
    let Some(workspace) = workspace else {
        return Ok((WorkspaceResolutionKind::Unavailable, None, None));
    };
    let (SessionGit::Object(object), Some((source, at))) = (git, source_time) else {
        return Ok((WorkspaceResolutionKind::Ambiguous, None, None));
    };
    let Some(head) = object.commit_hash.as_deref() else {
        return Ok((WorkspaceResolutionKind::Ambiguous, None, None));
    };
    let mut matches = repositories.worktrees.values().filter(|worktree| {
        worktree.path_history.iter().any(|path| {
            path.path == workspace
                && path.first_observed_at_us <= at
                && path.last_observed_at_us >= at
                && path
                    .evidence_refs
                    .iter()
                    .any(|reference| reference == source)
        }) && repositories.snapshots.values().any(|snapshot| {
            snapshot.worktree_instance_id == worktree.worktree_instance_id
                && snapshot.head_oid.as_deref() == Some(head)
                && snapshot.captured_at_us == at
                && snapshot
                    .evidence_refs
                    .iter()
                    .any(|reference| reference == source)
        })
    });
    let Some(worktree) = matches.next() else {
        return Ok((WorkspaceResolutionKind::Ambiguous, None, None));
    };
    if matches.next().is_some()
        || !repositories
            .repositories
            .contains_key(&worktree.repository_instance_id)
    {
        return Ok((WorkspaceResolutionKind::Ambiguous, None, None));
    }
    Ok((
        WorkspaceResolutionKind::Repository,
        Some(worktree.repository_instance_id),
        Some(worktree.worktree_instance_id),
    ))
}
