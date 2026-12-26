package repo

import (
	"context"
	"errors"

	"evertrace/core/model"
)

const (
	GitProbeSchemaVersion uint32 = 1

	maxLocatorBytes = 4096
)

type TrustState = model.TrustState

var (
	ErrInvalidInput     = errors.New("repo: invalid input")
	ErrInvalidEvidence  = errors.New("repo: probe evidence is invalid for resolution")
	ErrDomainValidation = errors.New("repo: domain validation failed")
	ErrStoreCorrupt     = errors.New("repo: store scope metadata is corrupt")
	ErrProbeUnavailable = errors.New("repo: git probe unavailable")
)

type ProbeUnavailableError struct {
	Reason ProbeUnavailableReason
}

func (e *ProbeUnavailableError) Error() string {
	return "repo: git probe unavailable (" + string(e.Reason) + ")"
}

func (e *ProbeUnavailableError) Unwrap() error {
	return ErrProbeUnavailable
}

type GitObjectFormat string

const (
	ObjectFormatSHA1   GitObjectFormat = "sha1"
	ObjectFormatSHA256 GitObjectFormat = "sha256"
)

func ParseGitObjectFormat(value string) (GitObjectFormat, error) {
	switch value {
	case string(ObjectFormatSHA1):
		return ObjectFormatSHA1, nil
	case string(ObjectFormatSHA256):
		return ObjectFormatSHA256, nil
	default:
		return "", ErrDomainValidation
	}
}

func (f GitObjectFormat) Valid() bool {
	return f == ObjectFormatSHA1 || f == ObjectFormatSHA256
}

type ProbeUnavailableReason string

const (
	ReasonNonGit               ProbeUnavailableReason = "non_git"
	ReasonCorruptAdminMetadata ProbeUnavailableReason = "corrupt_admin_metadata"
	ReasonPermissionDenied     ProbeUnavailableReason = "permission_denied"
	ReasonTrustDenied          ProbeUnavailableReason = "trust_denied"
	ReasonOutputLimitExceeded  ProbeUnavailableReason = "output_limit_exceeded"
	ReasonTimeout              ProbeUnavailableReason = "timeout"
	ReasonPathMissing          ProbeUnavailableReason = "path_missing"
	ReasonSpawnFailed          ProbeUnavailableReason = "spawn_failed"
)

type HostTrustDecision uint8

const (
	HostTrustTrusted HostTrustDecision = iota + 1
	HostTrustUntrusted
	HostTrustUnknown
	HostTrustRevoked
)

func (d HostTrustDecision) PermitsContentProbe() bool {
	return d == HostTrustTrusted
}

type WorktreeKind string

const (
	WorktreeMain   WorktreeKind = "main"
	WorktreeLinked WorktreeKind = "linked"
)

type WorktreeLifecycle string

const (
	LifecycleActive   WorktreeLifecycle = "active"
	LifecycleMissing  WorktreeLifecycle = "missing"
	LifecycleRemoved  WorktreeLifecycle = "removed"
	LifecyclePruned   WorktreeLifecycle = "pruned"
	LifecycleArchived WorktreeLifecycle = "archived"
)

func (l WorktreeLifecycle) IsTerminal() bool {
	return l == LifecycleRemoved || l == LifecyclePruned
}

type FilesystemIdentity struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

type PathObservation struct {
	Path              string   `json:"path"`
	FirstObservedAtUs int64    `json:"first_observed_at_us"`
	LastObservedAtUs  int64    `json:"last_observed_at_us"`
	EvidenceRefs      []string `json:"evidence_refs,omitempty"`
}

type RepositoryCapabilityState struct {
	TrustRevoked bool `json:"trust_revoked"`
}

type RepositoryInstance struct {
	RepositoryID         model.RepositoryID         `json:"repository_id"`
	RepositoryRevision   uint32                     `json:"repository_revision"`
	PredecessorRevision  *uint32                    `json:"predecessor_revision,omitempty"`
	CurrentPath          string                     `json:"current_path"`
	PathHistory          []PathObservation          `json:"path_history,omitempty"`
	GitCommonDirPath     string                     `json:"git_common_dir_path,omitempty"`
	CommonDirFilesystem  *FilesystemIdentity        `json:"common_dir_filesystem,omitempty"`
	ObjectFormat         GitObjectFormat            `json:"object_format,omitempty"`
	DerivedFrom          *model.RepositoryID        `json:"derived_from,omitempty"`
	IdentityEvidenceRefs []string                   `json:"identity_evidence_refs,omitempty"`
	RecordedAtUs         int64                      `json:"recorded_at_us"`
	UserDisabled         bool                       `json:"user_disabled,omitempty"`
	CapabilityState      *RepositoryCapabilityState `json:"capability_state,omitempty"`
}

type WorktreeInstance struct {
	WorktreeInstanceID              model.WorktreeID          `json:"worktree_instance_id"`
	WorktreeRevision                uint32                    `json:"worktree_revision"`
	PredecessorRevision             *uint32                   `json:"predecessor_revision,omitempty"`
	RepositoryInstanceID            model.RepositoryID        `json:"repository_instance_id"`
	Kind                            WorktreeKind              `json:"kind"`
	Lifecycle                       WorktreeLifecycle         `json:"lifecycle"`
	CurrentPath                     *string                   `json:"current_path,omitempty"`
	GitDir                          string                    `json:"git_dir,omitempty"`
	HeadOid                         *string                   `json:"head_oid,omitempty"`
	PathHistory                     []PathObservation         `json:"path_history,omitempty"`
	GitAdminPathHistory             []PathObservation         `json:"git_admin_path_history,omitempty"`
	CurrentSnapshotID               *model.WorktreeSnapshotID `json:"current_snapshot_id,omitempty"`
	CreatedEventRef                 string                    `json:"created_event_ref,omitempty"`
	TerminalEventRef                *string                   `json:"terminal_event_ref,omitempty"`
	RecreatedFromWorktreeInstanceID *model.WorktreeID         `json:"recreated_from_worktree_instance_id,omitempty"`
	RecordedAtUs                    int64                     `json:"recorded_at_us"`
}

func (w WorktreeInstance) ActiveGitDir() string {
	if w.GitDir != "" {
		return w.GitDir
	}
	if len(w.GitAdminPathHistory) > 0 {
		return w.GitAdminPathHistory[len(w.GitAdminPathHistory)-1].Path
	}
	return ""
}

type WorktreeSnapshot struct {
	WorktreeSnapshotID model.WorktreeSnapshotID `json:"worktree_snapshot_id"`
	WorktreeInstanceID model.WorktreeID         `json:"worktree_instance_id"`
	HeadOid            *string                  `json:"head_oid,omitempty"`
}

type RepositoryCurrentView struct {
	Repositories map[model.RepositoryID]RepositoryInstance
	Worktrees    map[model.WorktreeID]WorktreeInstance
	Snapshots    map[model.WorktreeSnapshotID]WorktreeSnapshot
	Frontier     uint64
}

func NewRepositoryCurrentView() *RepositoryCurrentView {
	return &RepositoryCurrentView{
		Repositories: make(map[model.RepositoryID]RepositoryInstance),
		Worktrees:    make(map[model.WorktreeID]WorktreeInstance),
		Snapshots:    make(map[model.WorktreeSnapshotID]WorktreeSnapshot),
	}
}

type GitProbe interface {
	LocateWorkspace(ctx context.Context, cwd string) (WorkspaceGitLocation, error)
}
