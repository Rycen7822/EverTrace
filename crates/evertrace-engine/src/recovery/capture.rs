use super::barrier::RecoveryDeadline;
use super::bundle::capture_recovery_bundle_until;
use super::{
    RecoveryBudget, RecoveryCaptureFacts, RecoveryCaptureItem, RecoveryError, RecoveryItemKind,
};
use evertrace_capture::CasStore;
use evertrace_domain::{
    canonical::{CanonicalValue, sha256},
    evidence::hex,
    repository::{
        RecoveryBundle, RecoveryCaptureRequest, RecoveryCaptureStatus, RecoveryOmission,
        RecoveryOmissionReason, RecoveryRequestStatus, WorktreeSnapshot,
    },
};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct PreparedRecoveryCapture {
    pub(super) snapshot: Option<WorktreeSnapshot>,
    pub(super) bundle: Option<RecoveryBundle>,
    pub(super) status: RecoveryRequestStatus,
}

pub(super) struct PreGitProtectedTargets {
    pub(super) paths: Vec<std::path::PathBuf>,
    pub(super) observed: Result<Vec<(std::path::PathBuf, ProtectedTargetState)>, RecoveryError>,
}

pub(super) struct PrepareCaptureContext<'a> {
    pub(super) runtime: &'a evertrace_capture::RuntimeSnapshot,
    pub(super) pending: &'a RecoveryCaptureRequest,
    pub(super) adapter_manifest_id: &'a str,
    pub(super) target_path: &'a std::path::Path,
    pub(super) pinned_root: &'a evertrace_capture::ConfinedRoot,
    pub(super) protected_target_paths: Vec<std::path::PathBuf>,
    pub(super) allow_absent_targets: bool,
    pub(super) pre_git_protected_targets: Option<PreGitProtectedTargets>,
    pub(super) repository_view: &'a evertrace_store::repository::RepositoryCurrentView,
    pub(super) attempt_anchor_ids: Vec<evertrace_domain::ids::AttemptId>,
    pub(super) artifact_refs: Vec<String>,
    pub(super) config_and_run_refs: Vec<String>,
    pub(super) cas: &'a CasStore,
    pub(super) deadline: RecoveryDeadline,
    pub(super) snapshot_evidence: crate::repository::GitProbeEvidence,
    pub(super) capture_evidence: crate::repository::RecoveryGitCaptureEvidence,
    pub(super) captured_at_us: i64,
}

pub(super) fn prepare_capture(
    context: PrepareCaptureContext<'_>,
) -> Result<PreparedRecoveryCapture, RecoveryError> {
    let PrepareCaptureContext {
        runtime,
        pending,
        adapter_manifest_id,
        target_path,
        pinned_root,
        protected_target_paths,
        allow_absent_targets,
        pre_git_protected_targets,
        repository_view,
        attempt_anchor_ids,
        artifact_refs,
        config_and_run_refs,
        cas,
        deadline,
        snapshot_evidence,
        capture_evidence: before,
        captured_at_us,
    } = context;
    if deadline.expired() {
        return Ok(PreparedRecoveryCapture {
            snapshot: None,
            bundle: None,
            status: RecoveryRequestStatus::TimedOut,
        });
    }
    validate_recovery_target(repository_view, pending, target_path, &snapshot_evidence)?;
    let pinned_identity = pinned_root.identity();
    if snapshot_evidence.worktree_root_filesystem
        != Some(evertrace_domain::repository::FilesystemIdentity {
            device: pinned_identity.device,
            inode: pinned_identity.inode,
        })
    {
        return Err(RecoveryError::NotAdmitted);
    }
    let protected_targets = match pre_git_protected_targets {
        Some(pre_git) if pre_git.paths == protected_target_paths => pre_git.observed?,
        _ => validate_protected_targets(
            pinned_root,
            target_path,
            &protected_target_paths,
            allow_absent_targets,
            deadline,
        )?,
    };
    if deadline.expired() && before.fingerprint.is_none() {
        return Ok(PreparedRecoveryCapture {
            snapshot: None,
            bundle: None,
            status: RecoveryRequestStatus::TimedOut,
        });
    }
    let omission_reasons = snapshot_evidence
        .omissions
        .iter()
        .filter_map(|omission| {
            omission
                .field
                .snapshot_field()
                .map(|field| (field, omission.reason))
        })
        .collect::<BTreeMap<_, _>>()
        .into_iter()
        .map(|(field, reason)| evertrace_domain::repository::SnapshotOmission { field, reason })
        .collect::<Vec<_>>();
    let snapshot = WorktreeSnapshot {
        worktree_snapshot_id: evertrace_domain::ids::WorktreeSnapshotId::new_v7(),
        worktree_instance_id: pending.worktree_instance_id,
        head_oid: snapshot_evidence
            .head_oid
            .as_ref()
            .map(|oid| oid.as_str().to_owned()),
        tree_oid: snapshot_evidence
            .tree_oid
            .as_ref()
            .map(|oid| oid.as_str().to_owned()),
        branch_ref: snapshot_evidence.branch_ref.clone(),
        detached_head: snapshot_evidence.detached_head.unwrap_or(false),
        tracked_diff_digest: snapshot_evidence.tracked_diff_digest.clone(),
        index_digest: snapshot_evidence.index_digest.clone(),
        untracked_manifest_digest: snapshot_evidence.untracked_manifest_digest.clone(),
        relevant_anchor_digests: Vec::new(),
        dependency_fingerprints: Vec::new(),
        toolchain_fingerprint: None,
        git_operation: snapshot_evidence.git_operation,
        captured_at_us,
        evidence_refs: snapshot_evidence.evidence_refs.clone(),
        capture_status: if snapshot_evidence.unavailable_reason.is_some() {
            evertrace_domain::repository::SnapshotCaptureStatus::Unavailable
        } else if omission_reasons.is_empty() {
            evertrace_domain::repository::SnapshotCaptureStatus::Complete
        } else {
            evertrace_domain::repository::SnapshotCaptureStatus::Partial
        },
        omission_reasons,
    };
    snapshot.validate().map_err(|_| RecoveryError::Probe)?;

    let mut items = Vec::new();
    if let Some(bytes) = before
        .tracked_diff
        .as_ref()
        .filter(|value| !value.is_empty())
    {
        items.push(RecoveryCaptureItem {
            item_ref: "git:tracked_diff".into(),
            kind: RecoveryItemKind::TrackedDiff,
            bytes: bytes.clone(),
            relative_path: None,
            critical: true,
            metadata_only: false,
        });
    }
    if let Some(bytes) = before.index_diff.as_ref().filter(|value| !value.is_empty()) {
        items.push(RecoveryCaptureItem {
            item_ref: "git:index_diff".into(),
            kind: RecoveryItemKind::IndexState,
            bytes: bytes.clone(),
            relative_path: None,
            critical: true,
            metadata_only: false,
        });
    }
    let mut omissions = git_capture_omissions(&before.omissions);
    let key_store = evertrace_capture::DeviceKeyStore::new(runtime.device_key_dir.clone());
    let key = key_store.load().map_err(|_| RecoveryError::Protection)?;
    let captured_targets = protected_targets
        .into_iter()
        .map(|(relative, state)| {
            Ok(CapturedProtectedTargetFence {
                item_ref: safe_path_ref("target", &relative, &key)?,
                relative,
                state,
            })
        })
        .collect::<Result<Vec<_>, RecoveryError>>()?;
    let tracked_bytes = items.iter().try_fold(0_u64, |total, item| {
        total.checked_add(u64::try_from(item.bytes.len()).ok()?)
    });
    let tracked_bytes = tracked_bytes.ok_or(RecoveryError::Budget)?;
    let (untracked_items, untracked_omissions, captured_untracked) = capture_untracked_items(
        pinned_root,
        &before.untracked_paths,
        &key,
        runtime,
        tracked_bytes,
        deadline,
    );
    items.extend(untracked_items);
    omissions.extend(untracked_omissions);

    let before_fingerprint = recovery_fence_fingerprint(
        before.fingerprint.as_deref(),
        &captured_untracked,
        &captured_targets,
    )?;
    let root_valid = !deadline.expired() && pinned_root.revalidate().is_ok();
    let after_untracked = root_valid
        .then(|| {
            let verified =
                verify_untracked_items(pinned_root, &captured_untracked, &key, runtime, deadline)
                    .ok()?;
            pinned_root.revalidate().ok()?;
            Some(verified)
        })
        .flatten();
    let after_targets = root_valid
        .then(|| {
            let verified =
                verify_protected_targets(pinned_root, &captured_targets, deadline).ok()?;
            pinned_root.revalidate().ok()?;
            Some(verified)
        })
        .flatten();
    let after_fingerprint = match (after_untracked.as_ref(), after_targets.as_ref()) {
        (Some(untracked), Some(targets)) => {
            recovery_fence_fingerprint(before.fingerprint.as_deref(), untracked, targets)?
        }
        _ => None,
    };
    if after_targets.is_none() && !captured_targets.is_empty() {
        omissions.extend(captured_targets.iter().map(|target| RecoveryOmission {
            item_ref: target.item_ref.clone(),
            reason: RecoveryOmissionReason::ConcurrentChange,
            metadata_ref: None,
        }));
    }
    if deadline.expired()
        && !omissions
            .iter()
            .any(|value| value.item_ref == "recovery_barrier_deadline")
    {
        omissions.push(RecoveryOmission {
            item_ref: "recovery_barrier_deadline".into(),
            reason: RecoveryOmissionReason::TimeBudgetExceeded,
            metadata_ref: None,
        });
    }
    let should_create_bundle = !items.is_empty()
        || !omissions.is_empty()
        || !artifact_refs.is_empty()
        || !config_and_run_refs.is_empty()
        || before_fingerprint.is_none()
        || after_fingerprint.is_none()
        || before_fingerprint != after_fingerprint;
    let bundle = if should_create_bundle {
        Some(capture_recovery_bundle_until(
            RecoveryCaptureFacts {
                snapshot: snapshot.clone(),
                request_id: pending.recovery_capture_request_id,
                adapter_manifest_id: adapter_manifest_id.into(),
                mutation_manifest_version: 1,
                before_fingerprint,
                after_fingerprint,
                items,
                omissions,
                artifact_refs,
                metadata_artifact_refs: Vec::new(),
                config_and_run_refs,
                attempt_anchor_ids,
                captured_at_us,
            },
            RecoveryBudget {
                max_item_bytes: runtime.recovery_max_bundle_bytes,
                max_untracked_item_bytes: runtime.recovery_max_untracked_file_bytes,
                max_bundle_bytes: runtime.recovery_max_bundle_bytes,
            },
            cas,
            &key_store,
            Some(deadline.0),
        )?)
    } else {
        None
    };
    let status = recovery_terminal_status(deadline.expired(), bundle.as_ref());
    Ok(PreparedRecoveryCapture {
        snapshot: Some(snapshot),
        bundle,
        status,
    })
}

pub(super) fn validate_recovery_target(
    view: &evertrace_store::repository::RepositoryCurrentView,
    pending: &RecoveryCaptureRequest,
    target_path: &std::path::Path,
    probe: &crate::repository::GitProbeEvidence,
) -> Result<(), RecoveryError> {
    use evertrace_domain::repository::WorktreeLifecycle;

    let worktree = view
        .worktrees
        .get(&pending.worktree_instance_id)
        .ok_or(RecoveryError::NotAdmitted)?;
    let repository = view
        .repositories
        .get(&pending.repository_instance_id)
        .ok_or(RecoveryError::NotAdmitted)?;
    let target = target_path.to_str().ok_or(RecoveryError::NotAdmitted)?;
    let latest_admin = worktree
        .git_admin_path_history
        .last()
        .map(|entry| entry.path.as_str());
    let matching_entries = probe
        .worktree_entries
        .iter()
        .filter(|entry| entry.path == target)
        .count();
    if probe.unavailable_reason.is_some() || !probe.worktree_list_complete {
        return Err(RecoveryError::Probe);
    }
    if worktree.lifecycle != WorktreeLifecycle::Active
        || worktree.repository_instance_id != pending.repository_instance_id
        || worktree.current_path.as_deref() != Some(target)
        || probe.worktree_root.as_deref() != Some(target)
        || probe.common_dir_filesystem != repository.common_dir_filesystem
        || probe.object_format != repository.object_format
        || matching_entries != 1
        || probe.git_dir.as_deref() != latest_admin
    {
        return Err(RecoveryError::NotAdmitted);
    }
    Ok(())
}

pub(super) fn recovery_terminal_status(
    deadline_exhausted: bool,
    bundle: Option<&RecoveryBundle>,
) -> RecoveryRequestStatus {
    if deadline_exhausted {
        return RecoveryRequestStatus::TimedOut;
    }
    match bundle {
        Some(value) if value.capture_status == RecoveryCaptureStatus::Complete => {
            RecoveryRequestStatus::Complete
        }
        Some(_) => RecoveryRequestStatus::Partial,
        None => RecoveryRequestStatus::Skipped,
    }
}

pub(super) fn tracked_paths(
    root: &std::path::Path,
    index_entries: Option<&[u8]>,
) -> Result<Vec<evertrace_codex::recovery::ProtectedPath>, RecoveryError> {
    #[cfg(unix)]
    use std::os::unix::ffi::OsStringExt;
    let entries = index_entries.ok_or(RecoveryError::Probe)?;
    let mut paths = BTreeSet::new();
    for record in entries
        .split(|byte| *byte == 0)
        .filter(|value| !value.is_empty())
    {
        let tab = record
            .iter()
            .position(|byte| *byte == b'\t')
            .ok_or(RecoveryError::Probe)?;
        let raw = &record[tab + 1..];
        if raw.is_empty() {
            return Err(RecoveryError::Probe);
        }
        #[cfg(unix)]
        let relative = std::path::PathBuf::from(std::ffi::OsString::from_vec(raw.to_vec()));
        #[cfg(not(unix))]
        let relative =
            std::path::PathBuf::from(std::str::from_utf8(raw).map_err(|_| RecoveryError::Probe)?);
        if relative.is_absolute()
            || relative.components().any(|component| {
                matches!(
                    component,
                    std::path::Component::ParentDir
                        | std::path::Component::RootDir
                        | std::path::Component::Prefix(_)
                )
            })
        {
            return Err(RecoveryError::Probe);
        }
        paths.insert(root.join(relative));
    }
    Ok(paths
        .into_iter()
        .map(|path| evertrace_codex::recovery::ProtectedPath {
            path,
            kind: evertrace_codex::recovery::ProtectedPathKind::Tracked,
        })
        .collect())
}

struct CapturedUntrackedFence {
    relative: std::path::PathBuf,
    item_ref: String,
    identity: evertrace_capture::ConfinedFileIdentity,
    content_token: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum ProtectedTargetState {
    Present(evertrace_capture::ConfinedFileIdentity),
    Absent,
}

struct CapturedProtectedTargetFence {
    relative: std::path::PathBuf,
    item_ref: String,
    state: ProtectedTargetState,
}

pub(super) fn validate_protected_targets(
    root: &evertrace_capture::ConfinedRoot,
    target_root: &std::path::Path,
    targets: &[std::path::PathBuf],
    allow_absent: bool,
    deadline: RecoveryDeadline,
) -> Result<Vec<(std::path::PathBuf, ProtectedTargetState)>, RecoveryError> {
    targets
        .iter()
        .map(|target| {
            let relative = target
                .strip_prefix(target_root)
                .map_err(|_| RecoveryError::NotAdmitted)?;
            if relative.as_os_str().is_empty()
                || relative.is_absolute()
                || relative.components().any(|component| {
                    matches!(
                        component,
                        std::path::Component::CurDir
                            | std::path::Component::ParentDir
                            | std::path::Component::RootDir
                            | std::path::Component::Prefix(_)
                    )
                })
            {
                return Err(RecoveryError::NotAdmitted);
            }
            let state = if allow_absent {
                match root.probe_regular_file(relative, deadline.0) {
                    Ok(Some(identity)) => ProtectedTargetState::Present(identity),
                    Ok(None) => ProtectedTargetState::Absent,
                    Err(_) => return Err(RecoveryError::NotAdmitted),
                }
            } else {
                let metadata = safe_confined_metadata(root, relative, deadline)
                    .ok_or(RecoveryError::NotAdmitted)?;
                ProtectedTargetState::Present(metadata.identity)
            };
            Ok((relative.to_path_buf(), state))
        })
        .collect()
}

fn verify_protected_targets(
    root: &evertrace_capture::ConfinedRoot,
    before: &[CapturedProtectedTargetFence],
    deadline: RecoveryDeadline,
) -> Result<Vec<CapturedProtectedTargetFence>, RecoveryError> {
    before
        .iter()
        .map(|target| {
            let state = match target.state {
                ProtectedTargetState::Present(_) => {
                    let metadata = safe_confined_metadata(root, &target.relative, deadline)
                        .ok_or(RecoveryError::Probe)?;
                    ProtectedTargetState::Present(metadata.identity)
                }
                ProtectedTargetState::Absent => {
                    match root.probe_regular_file(&target.relative, deadline.0) {
                        Ok(None) => ProtectedTargetState::Absent,
                        Ok(Some(identity)) => ProtectedTargetState::Present(identity),
                        Err(_) => return Err(RecoveryError::Probe),
                    }
                }
            };
            Ok(CapturedProtectedTargetFence {
                relative: target.relative.clone(),
                item_ref: target.item_ref.clone(),
                state,
            })
        })
        .collect()
}

type UntrackedCaptureResult = (
    Vec<RecoveryCaptureItem>,
    Vec<RecoveryOmission>,
    Vec<CapturedUntrackedFence>,
);

fn capture_untracked_items(
    confined: &evertrace_capture::ConfinedRoot,
    paths: &[std::path::PathBuf],
    key: &evertrace_capture::DeviceKey,
    runtime: &evertrace_capture::RuntimeSnapshot,
    tracked_bytes: u64,
    deadline: RecoveryDeadline,
) -> UntrackedCaptureResult {
    let mut items = Vec::new();
    let mut omissions = Vec::new();
    let mut captured = Vec::new();
    let mut untracked_bytes = 0_u64;
    let mut bundle_bytes = tracked_bytes;
    for relative in paths.iter().take(128) {
        let Ok(item_ref) = safe_untracked_ref(relative, key) else {
            omissions.push(untracked_omission(
                "untracked:unavailable",
                RecoveryOmissionReason::Unreadable,
                None,
            ));
            continue;
        };
        let metadata = safe_confined_metadata(confined, relative, deadline);
        if relative.components().any(|component| {
            matches!(
                component.as_os_str().to_str(),
                Some(".git" | "target" | "node_modules" | "build" | "dist")
            )
        }) {
            omissions.push(RecoveryOmission {
                item_ref: item_ref.clone(),
                reason: RecoveryOmissionReason::RegenerableBuildOutput,
                metadata_ref: Some(untracked_metadata_ref(&item_ref, metadata.as_ref())),
            });
            continue;
        }
        if deadline.expired() {
            omissions.push(untracked_omission(
                &item_ref,
                RecoveryOmissionReason::TimeBudgetExceeded,
                metadata.as_ref(),
            ));
            continue;
        }
        let total_remaining = runtime
            .recovery_max_untracked_total_bytes
            .saturating_sub(untracked_bytes);
        let bundle_remaining = runtime
            .recovery_max_bundle_bytes
            .saturating_sub(bundle_bytes);
        match confined.read(
            relative,
            evertrace_capture::ConfinedReadLimits {
                single_file_remaining: runtime.recovery_max_untracked_file_bytes,
                untracked_total_remaining: total_remaining,
                bundle_remaining,
                deadline: deadline.0,
            },
        ) {
            Ok(file) => {
                let Ok(length) = u64::try_from(file.bytes.len()) else {
                    omissions.push(untracked_omission(
                        &item_ref,
                        RecoveryOmissionReason::BundleBudgetExceeded,
                        metadata.as_ref(),
                    ));
                    continue;
                };
                let Ok(content_token) = evertrace_capture::recovery_content_token(&file.bytes, key)
                else {
                    omissions.push(untracked_omission(
                        &item_ref,
                        RecoveryOmissionReason::Unreadable,
                        metadata.as_ref(),
                    ));
                    continue;
                };
                let Some(next_untracked) = untracked_bytes.checked_add(length) else {
                    omissions.push(untracked_omission(
                        &item_ref,
                        RecoveryOmissionReason::BundleBudgetExceeded,
                        metadata.as_ref(),
                    ));
                    continue;
                };
                let Some(next_bundle) = bundle_bytes.checked_add(length) else {
                    omissions.push(untracked_omission(
                        &item_ref,
                        RecoveryOmissionReason::BundleBudgetExceeded,
                        metadata.as_ref(),
                    ));
                    continue;
                };
                untracked_bytes = next_untracked;
                bundle_bytes = next_bundle;
                captured.push(CapturedUntrackedFence {
                    relative: relative.clone(),
                    item_ref: item_ref.clone(),
                    identity: file.identity,
                    content_token,
                });
                items.push(RecoveryCaptureItem {
                    item_ref,
                    kind: RecoveryItemKind::UntrackedFile,
                    bytes: file.bytes,
                    relative_path: Some(relative_path_bytes(relative)),
                    critical: false,
                    metadata_only: false,
                });
            }
            Err(error) => {
                let reason = match error {
                    evertrace_capture::ConfinedReadError::Deadline => {
                        RecoveryOmissionReason::TimeBudgetExceeded
                    }
                    evertrace_capture::ConfinedReadError::LimitExceeded {
                        kind,
                        metadata: safe,
                    } => {
                        let reason = match kind {
                            evertrace_capture::ConfinedLimitKind::SingleFile => {
                                RecoveryOmissionReason::FileTooLarge
                            }
                            evertrace_capture::ConfinedLimitKind::UntrackedTotal => {
                                RecoveryOmissionReason::UntrackedTotalExceeded
                            }
                            evertrace_capture::ConfinedLimitKind::Bundle => {
                                RecoveryOmissionReason::BundleBudgetExceeded
                            }
                        };
                        omissions.push(untracked_omission(&item_ref, reason, Some(&safe)));
                        continue;
                    }
                    evertrace_capture::ConfinedReadError::UnsupportedType
                    | evertrace_capture::ConfinedReadError::InvalidPath => {
                        RecoveryOmissionReason::UnsupportedKind
                    }
                    evertrace_capture::ConfinedReadError::Changed => {
                        RecoveryOmissionReason::ConcurrentChange
                    }
                    _ => RecoveryOmissionReason::Unreadable,
                };
                omissions.push(untracked_omission(&item_ref, reason, metadata.as_ref()));
            }
        }
    }
    (items, omissions, captured)
}

fn safe_confined_metadata(
    root: &evertrace_capture::ConfinedRoot,
    relative: &std::path::Path,
    deadline: RecoveryDeadline,
) -> Option<evertrace_capture::ConfinedFileMetadata> {
    match root.read(
        relative,
        evertrace_capture::ConfinedReadLimits {
            single_file_remaining: 0,
            untracked_total_remaining: 0,
            bundle_remaining: 0,
            deadline: deadline.0,
        },
    ) {
        Ok(file) => Some(evertrace_capture::ConfinedFileMetadata {
            identity: file.identity,
        }),
        Err(evertrace_capture::ConfinedReadError::LimitExceeded { metadata, .. }) => Some(metadata),
        _ => None,
    }
}

fn verify_untracked_items(
    confined: &evertrace_capture::ConfinedRoot,
    before: &[CapturedUntrackedFence],
    key: &evertrace_capture::DeviceKey,
    runtime: &evertrace_capture::RuntimeSnapshot,
    deadline: RecoveryDeadline,
) -> Result<Vec<CapturedUntrackedFence>, RecoveryError> {
    let mut verified = Vec::with_capacity(before.len());
    let mut total = 0_u64;
    for captured in before {
        let file = confined
            .read(
                &captured.relative,
                evertrace_capture::ConfinedReadLimits {
                    single_file_remaining: runtime.recovery_max_untracked_file_bytes,
                    untracked_total_remaining: runtime
                        .recovery_max_untracked_total_bytes
                        .saturating_sub(total),
                    bundle_remaining: runtime.recovery_max_bundle_bytes,
                    deadline: deadline.0,
                },
            )
            .map_err(|_| RecoveryError::Probe)?;
        total = total
            .checked_add(u64::try_from(file.bytes.len()).map_err(|_| RecoveryError::Budget)?)
            .ok_or(RecoveryError::Budget)?;
        let content_token = evertrace_capture::recovery_content_token(&file.bytes, key)
            .map_err(|_| RecoveryError::Protection)?;
        verified.push(CapturedUntrackedFence {
            relative: captured.relative.clone(),
            item_ref: captured.item_ref.clone(),
            identity: file.identity,
            content_token,
        });
    }
    Ok(verified)
}

fn recovery_fence_fingerprint(
    git_fingerprint: Option<&str>,
    untracked: &[CapturedUntrackedFence],
    protected_targets: &[CapturedProtectedTargetFence],
) -> Result<Option<String>, RecoveryError> {
    let Some(git_fingerprint) = git_fingerprint else {
        return Ok(None);
    };
    let entries = untracked
        .iter()
        .map(|value| {
            CanonicalValue::Map(vec![
                (
                    "path_token".into(),
                    CanonicalValue::String(value.item_ref.clone()),
                ),
                (
                    "device".into(),
                    CanonicalValue::Integer(i128::from(value.identity.device)),
                ),
                (
                    "inode".into(),
                    CanonicalValue::Integer(i128::from(value.identity.inode)),
                ),
                (
                    "size".into(),
                    CanonicalValue::Integer(i128::from(value.identity.size)),
                ),
                (
                    "mtime_seconds".into(),
                    CanonicalValue::Integer(i128::from(value.identity.mtime_seconds)),
                ),
                (
                    "mtime_nanoseconds".into(),
                    CanonicalValue::Integer(i128::from(value.identity.mtime_nanoseconds)),
                ),
                (
                    "ctime_seconds".into(),
                    CanonicalValue::Integer(i128::from(value.identity.ctime_seconds)),
                ),
                (
                    "ctime_nanoseconds".into(),
                    CanonicalValue::Integer(i128::from(value.identity.ctime_nanoseconds)),
                ),
                (
                    "content_token".into(),
                    CanonicalValue::Bytes(value.content_token.to_vec()),
                ),
            ])
        })
        .collect();
    let protected_target_entries = protected_targets
        .iter()
        .map(|value| match value.state {
            ProtectedTargetState::Present(identity) => CanonicalValue::Map(vec![
                (
                    "path_token".into(),
                    CanonicalValue::String(value.item_ref.clone()),
                ),
                (
                    "device".into(),
                    CanonicalValue::Integer(i128::from(identity.device)),
                ),
                (
                    "inode".into(),
                    CanonicalValue::Integer(i128::from(identity.inode)),
                ),
                (
                    "size".into(),
                    CanonicalValue::Integer(i128::from(identity.size)),
                ),
                (
                    "mtime_seconds".into(),
                    CanonicalValue::Integer(i128::from(identity.mtime_seconds)),
                ),
                (
                    "mtime_nanoseconds".into(),
                    CanonicalValue::Integer(i128::from(identity.mtime_nanoseconds)),
                ),
                (
                    "ctime_seconds".into(),
                    CanonicalValue::Integer(i128::from(identity.ctime_seconds)),
                ),
                (
                    "ctime_nanoseconds".into(),
                    CanonicalValue::Integer(i128::from(identity.ctime_nanoseconds)),
                ),
            ]),
            ProtectedTargetState::Absent => CanonicalValue::Map(vec![
                (
                    "path_token".into(),
                    CanonicalValue::String(value.item_ref.clone()),
                ),
                ("absent".into(), CanonicalValue::Bool(true)),
            ]),
        })
        .collect();
    let digest = sha256(
        "recovery_mutation_fence_v2",
        2,
        &CanonicalValue::Map(vec![
            (
                "git_fingerprint".into(),
                CanonicalValue::String(git_fingerprint.into()),
            ),
            ("untracked".into(), CanonicalValue::Sequence(entries)),
            (
                "protected_targets".into(),
                CanonicalValue::Sequence(protected_target_entries),
            ),
        ]),
    )
    .map_err(|_| RecoveryError::Protection)?;
    Ok(Some(format!("recovery-fence-v2:{}", hex(&digest))))
}

fn relative_path_bytes(path: &std::path::Path) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes().to_vec()
    }
    #[cfg(not(unix))]
    {
        path.to_string_lossy().as_bytes().to_vec()
    }
}

fn untracked_omission(
    item_ref: &str,
    reason: RecoveryOmissionReason,
    metadata: Option<&evertrace_capture::ConfinedFileMetadata>,
) -> RecoveryOmission {
    RecoveryOmission {
        item_ref: item_ref.into(),
        reason,
        metadata_ref: Some(untracked_metadata_ref(item_ref, metadata)),
    }
}

fn untracked_metadata_ref(
    item_ref: &str,
    metadata: Option<&evertrace_capture::ConfinedFileMetadata>,
) -> String {
    let Some(metadata) = metadata else {
        return format!("meta:v1;token={item_ref};kind=unavailable");
    };
    let modified_us = u64::try_from(metadata.identity.mtime_seconds)
        .ok()
        .and_then(|seconds| seconds.checked_mul(1_000_000))
        .and_then(|value| value.checked_add(metadata.identity.mtime_nanoseconds / 1_000));
    modified_us.map_or_else(
        || {
            format!(
                "meta:v1;token={item_ref};kind=file;size={}",
                metadata.identity.size
            )
        },
        |value| {
            format!(
                "meta:v1;token={item_ref};kind=file;size={};mtime_us={value}",
                metadata.identity.size
            )
        },
    )
}

fn safe_untracked_ref(
    relative: &std::path::Path,
    key: &evertrace_capture::DeviceKey,
) -> Result<String, RecoveryError> {
    safe_path_ref("untracked", relative, key)
}

fn safe_path_ref(
    kind: &str,
    relative: &std::path::Path,
    key: &evertrace_capture::DeviceKey,
) -> Result<String, RecoveryError> {
    #[cfg(unix)]
    use std::os::unix::ffi::OsStrExt;
    #[cfg(unix)]
    let raw = relative.as_os_str().as_bytes();
    #[cfg(not(unix))]
    let raw = relative.to_string_lossy().as_bytes();
    let protected = evertrace_capture::recovery_path_token(raw, key)
        .map(|value| hex(&value))
        .map_err(|_| RecoveryError::Protection)?;
    Ok(format!("{kind}:{protected}"))
}

fn git_capture_omissions(
    omissions: &[crate::repository::RecoveryGitCaptureOmission],
) -> Vec<RecoveryOmission> {
    omissions
        .iter()
        .map(|omission| RecoveryOmission {
            item_ref: match omission.item {
                crate::repository::RecoveryGitCaptureItem::WorktreeStatus => "git:status",
                crate::repository::RecoveryGitCaptureItem::TrackedDiff => "git:tracked_diff",
                crate::repository::RecoveryGitCaptureItem::IndexDiff => "git:index_diff",
                crate::repository::RecoveryGitCaptureItem::IndexEntries => "git:index_entries",
                crate::repository::RecoveryGitCaptureItem::UntrackedManifest => {
                    "git:untracked_manifest"
                }
            }
            .into(),
            reason: match omission.reason {
                evertrace_domain::repository::ProbeUnavailableReason::OutputLimitExceeded => {
                    RecoveryOmissionReason::BundleBudgetExceeded
                }
                evertrace_domain::repository::ProbeUnavailableReason::Timeout => {
                    RecoveryOmissionReason::TimeBudgetExceeded
                }
                _ => match omission.item {
                    crate::repository::RecoveryGitCaptureItem::TrackedDiff => {
                        RecoveryOmissionReason::CriticalTrackedStateMissing
                    }
                    crate::repository::RecoveryGitCaptureItem::IndexDiff
                    | crate::repository::RecoveryGitCaptureItem::IndexEntries => {
                        RecoveryOmissionReason::CriticalIndexStateMissing
                    }
                    _ => RecoveryOmissionReason::Unreadable,
                },
            },
            metadata_ref: None,
        })
        .collect()
}
