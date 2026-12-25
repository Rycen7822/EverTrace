// Package repo implements EverTrace's hermetic read-only Git probe, pure-disk
// Git metadata readers, credential-free remote fingerprinting, repository and
// worktree identity resolution, and the 3-stage RepositoryReadAuthority model.
package repo

import (
	"context"
	"errors"
	"strings"

	"evertrace/internal/model"
)

const (
	// GitProbeSchemaVersion is the current schema version of GitProbeEvidence.
	GitProbeSchemaVersion uint32 = 1

	// RemoteFingerprintPrefix is the closed prefix of persisted remote fingerprints.
	RemoteFingerprintPrefix = "s11-remote-fp-v1:"

	remoteFingerprintTag = "s11_remote_fingerprint_v1"
	trackedDiffDigestTag = "worktree_tracked_diff_v1"
	indexDigestTag       = "worktree_index_v1"
	untrackedDigestTag   = "worktree_untracked_manifest_v1"
	patchEquivalenceTag  = "worktree_patch_equivalence_v1"

	maxLocatorBytes = 4096
	maxRefBytes     = 256
	maxDigestHex    = 64
)

// TrustState aliases Layer 0 model.TrustState per the Go v2 package boundary.
type TrustState = model.TrustState

// WorktreeProbeResult aliases GitProbeEvidence for the GitProbe interface.
type WorktreeProbeResult = GitProbeEvidence

var (
	ErrInvalidInput         = errors.New("repo: invalid input")
	ErrHeadChanged          = errors.New("repo: HEAD changed during git probe")
	ErrInvalidEvidence      = errors.New("repo: probe evidence is invalid for resolution")
	ErrInsufficientEvidence = errors.New("repo: typed evidence is insufficient")
	ErrDomainValidation     = errors.New("repo: domain validation failed")
	ErrStoreCorrupt         = errors.New("repo: store scope metadata is corrupt")
	ErrInvalidRemoteLocator = errors.New("repo: remote locator is invalid or contains credentials")
	ErrProbeUnavailable     = errors.New("repo: git probe unavailable")
)

// ProbeUnavailableError wraps ErrProbeUnavailable with a closed ProbeUnavailableReason.
type ProbeUnavailableError struct {
	Reason ProbeUnavailableReason
}

func (e *ProbeUnavailableError) Error() string {
	return "repo: git probe unavailable (" + string(e.Reason) + ")"
}

func (e *ProbeUnavailableError) Unwrap() error {
	return ErrProbeUnavailable
}

// GitObjectFormat identifies the repository's Git object hash format.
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

// ProbeUnavailableReason enumerates closed reasons a Git probe could not complete.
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

// HostTrustDecision gates whether content-reading git operations are permitted.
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

// AncestorStatus is the two-state non-error outcome of `merge-base --is-ancestor`.
// Exit 128 or any probe failure NEVER maps to StatusNotAncestor; it returns an error.
type AncestorStatus uint8

const (
	StatusAncestor AncestorStatus = iota + 1
	StatusNotAncestor
)

// UntrackedCaptureScope selects which untracked files `git ls-files --others` enumerates.
type UntrackedCaptureScope string

const (
	UntrackedStandard           UntrackedCaptureScope = "standard"
	UntrackedStandardAndIgnored UntrackedCaptureScope = "standard_and_ignored"
	UntrackedIgnoredOnly        UntrackedCaptureScope = "ignored_only"
)

// WorktreeKind distinguishes the main checkout from linked worktrees.
type WorktreeKind string

const (
	WorktreeMain   WorktreeKind = "main"
	WorktreeLinked WorktreeKind = "linked"
)

// WorktreeLifecycle tracks a worktree's physical lifecycle.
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

// LifecycleSuccessorAllowed enforces the worktree lifecycle state transition closure:
// removed/pruned never revive, archived can only terminate, missing can be repaired to active.
func LifecycleSuccessorAllowed(current, successor WorktreeLifecycle) bool {
	switch current {
	case LifecycleActive, LifecycleMissing:
		return true
	case LifecycleRemoved:
		return successor == LifecycleRemoved
	case LifecyclePruned:
		return successor == LifecyclePruned
	case LifecycleArchived:
		return successor == LifecycleArchived || successor == LifecycleRemoved || successor == LifecyclePruned
	default:
		return false
	}
}

// GitRegistrationState describes a worktree's registration inside Git admin metadata.
type GitRegistrationState string

const (
	RegistrationRegistered GitRegistrationState = "registered"
	RegistrationLocked     GitRegistrationState = "locked"
	RegistrationPrunable   GitRegistrationState = "prunable"
	RegistrationAbsent     GitRegistrationState = "absent"
	RegistrationUnknown    GitRegistrationState = "unknown"
)

// GitOperation identifies an in-progress sequencer/merge/rebase/bisect operation.
type GitOperation string

const (
	GitOpNone       GitOperation = "none"
	GitOpMerge      GitOperation = "merge"
	GitOpRebase     GitOperation = "rebase"
	GitOpCherryPick GitOperation = "cherry_pick"
	GitOpRevert     GitOperation = "revert"
	GitOpBisect     GitOperation = "bisect"
	GitOpOther      GitOperation = "other"
)

// SnapshotCaptureStatus describes completeness of a WorktreeSnapshot.
type SnapshotCaptureStatus string

const (
	SnapshotComplete    SnapshotCaptureStatus = "complete"
	SnapshotPartial     SnapshotCaptureStatus = "partial"
	SnapshotUnavailable SnapshotCaptureStatus = "unavailable"
)

// SnapshotField names a field that may be omitted from a WorktreeSnapshot.
type SnapshotField string

const (
	FieldHeadOid                 SnapshotField = "head_oid"
	FieldTreeOid                 SnapshotField = "tree_oid"
	FieldBranchRef               SnapshotField = "branch_ref"
	FieldTrackedDiffDigest       SnapshotField = "tracked_diff_digest"
	FieldIndexDigest             SnapshotField = "index_digest"
	FieldUntrackedManifestDigest SnapshotField = "untracked_manifest_digest"
	FieldAnchorDigests           SnapshotField = "anchor_digests"
	FieldDependencyFingerprints  SnapshotField = "dependency_fingerprints"
	FieldToolchainFingerprint    SnapshotField = "toolchain_fingerprint"
)

// TransitionKind classifies a WorktreeTransition event.
type TransitionKind string

const (
	TransitionPathMoved          TransitionKind = "path_moved"
	TransitionHeadAdvanced       TransitionKind = "head_advanced"
	TransitionBranchSwitched     TransitionKind = "branch_switched"
	TransitionDetachedOrAttached TransitionKind = "detached_or_attached"
	TransitionHistoryRewritten   TransitionKind = "history_rewritten"
	TransitionMergeIntegrated    TransitionKind = "merge_integrated"
	TransitionPatchTransferred   TransitionKind = "patch_transferred"
	TransitionWorktreeMissing    TransitionKind = "worktree_missing"
	TransitionWorktreeRepaired   TransitionKind = "worktree_repaired"
	TransitionWorktreeRemoved    TransitionKind = "worktree_removed"
	TransitionWorktreePruned     TransitionKind = "worktree_pruned"
	TransitionWorktreeRecreated  TransitionKind = "worktree_recreated"
	TransitionRepositoryMoved    TransitionKind = "repository_moved"
	TransitionRepositoryCopied   TransitionKind = "repository_copied"
)

// LineageAssessment grades the strength of lineage evidence.
type LineageAssessment string

const (
	LineageProven       LineageAssessment = "proven"
	LineagePartial      LineageAssessment = "partial"
	LineageUnknown      LineageAssessment = "unknown"
	LineageContradicted LineageAssessment = "contradicted"
)

// IntegrationKind classifies cross-worktree integration.
type IntegrationKind string

const (
	IntegrationFastForward IntegrationKind = "fast_forward"
	IntegrationMergeCommit IntegrationKind = "merge_commit"
	IntegrationRebase      IntegrationKind = "rebase"
	IntegrationCherryPick  IntegrationKind = "cherry_pick"
	IntegrationSquash      IntegrationKind = "squash"
	IntegrationManualPatch IntegrationKind = "manual_patch"
)

func (k IntegrationKind) AncestryBased() bool {
	return k == IntegrationFastForward || k == IntegrationMergeCommit
}

// FilesystemIdentity uniquely identifies a directory inode on a mounted filesystem.
type FilesystemIdentity struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

// PathObservation records an observed absolute path along with timestamps and evidence.
type PathObservation struct {
	Path              string   `json:"path"`
	FirstObservedAtUs int64    `json:"first_observed_at_us"`
	LastObservedAtUs  int64    `json:"last_observed_at_us"`
	EvidenceRefs      []string `json:"evidence_refs"`
}

func (p PathObservation) Validate() error {
	if err := validLocator(p.Path); err != nil {
		return err
	}
	if p.FirstObservedAtUs < 0 || p.LastObservedAtUs < p.FirstObservedAtUs || len(p.EvidenceRefs) == 0 {
		return ErrDomainValidation
	}
	for _, ref := range p.EvidenceRefs {
		if err := validRef(ref); err != nil {
			return err
		}
	}
	return requireUniqueStrings(p.EvidenceRefs)
}

// SnapshotOmission records one omitted snapshot field and its closed reason.
type SnapshotOmission struct {
	Field  SnapshotField          `json:"field"`
	Reason ProbeUnavailableReason `json:"reason"`
}

// RepositoryCapabilityState tracks sticky trust revocation orthogonal to Git identity.
type RepositoryCapabilityState struct {
	TrustRevoked            bool         `json:"trust_revoked"`
	RevalidatedInventoryRef *model.JobID `json:"revalidated_inventory_ref,omitempty"`
}

// RepositoryInstance is the versioned physical repository identity record.
type RepositoryInstance struct {
	RepositoryID         model.RepositoryID         `json:"repository_id"`
	RepositoryRevision   uint32                     `json:"repository_revision"`
	PredecessorRevision  *uint32                    `json:"predecessor_revision,omitempty"`
	CurrentPath          string                     `json:"current_path"`
	PathHistory          []PathObservation          `json:"path_history"`
	GitCommonDirPath     string                     `json:"git_common_dir_path,omitempty"`
	CommonDirFilesystem  *FilesystemIdentity        `json:"common_dir_filesystem,omitempty"`
	ObjectFormat         GitObjectFormat            `json:"object_format,omitempty"`
	RemoteFingerprints   []string                   `json:"remote_fingerprints"`
	DerivedFrom          *model.RepositoryID        `json:"derived_from,omitempty"`
	IdentityEvidenceRefs []string                   `json:"identity_evidence_refs"`
	RecordedAtUs         int64                      `json:"recorded_at_us"`
	UserDisabled         bool                       `json:"user_disabled,omitempty"`
	CapabilityState      *RepositoryCapabilityState `json:"capability_state,omitempty"`
}

func (r RepositoryInstance) Validate() error {
	if !validRevisionChain(r.RepositoryRevision, r.PredecessorRevision) ||
		(r.DerivedFrom != nil && *r.DerivedFrom == r.RepositoryID) ||
		r.RecordedAtUs < 0 ||
		r.RepositoryID.Validate() != nil {
		return ErrDomainValidation
	}
	if err := validLocator(r.CurrentPath); err != nil {
		return err
	}
	if err := validPathHistory(r.PathHistory, r.CurrentPath); err != nil {
		return err
	}
	if r.GitCommonDirPath == "" || r.CommonDirFilesystem == nil || !r.ObjectFormat.Valid() || len(r.IdentityEvidenceRefs) == 0 {
		return ErrDomainValidation
	}
	if err := validLocator(r.GitCommonDirPath); err != nil {
		return err
	}
	for _, fp := range r.RemoteFingerprints {
		if !ValidRemoteFingerprint(fp) {
			return ErrDomainValidation
		}
	}
	if err := requireUniqueStrings(r.RemoteFingerprints); err != nil {
		return err
	}
	for _, ref := range r.IdentityEvidenceRefs {
		if err := validRef(ref); err != nil {
			return err
		}
	}
	return requireUniqueStrings(r.IdentityEvidenceRefs)
}

// WorktreeInstance is the versioned record of one checkout attached to a RepositoryInstance.
type WorktreeInstance struct {
	WorktreeInstanceID              model.WorktreeID          `json:"worktree_instance_id"`
	WorktreeRevision                uint32                    `json:"worktree_revision"`
	PredecessorRevision             *uint32                   `json:"predecessor_revision,omitempty"`
	RepositoryInstanceID            model.RepositoryID        `json:"repository_instance_id"`
	Kind                            WorktreeKind              `json:"kind"`
	Lifecycle                       WorktreeLifecycle         `json:"lifecycle"`
	CurrentPath                     *string                   `json:"current_path,omitempty"`
	PathHistory                     []PathObservation         `json:"path_history"`
	GitAdminPathHistory             []PathObservation         `json:"git_admin_path_history"`
	GitRegistrationState            GitRegistrationState      `json:"git_registration_state"`
	CurrentSnapshotID               *model.WorktreeSnapshotID `json:"current_snapshot_id,omitempty"`
	CreatedEventRef                 string                    `json:"created_event_ref"`
	TerminalEventRef                *string                   `json:"terminal_event_ref,omitempty"`
	RecreatedFromWorktreeInstanceID *model.WorktreeID         `json:"recreated_from_worktree_instance_id,omitempty"`
	RecordedAtUs                    int64                     `json:"recorded_at_us"`
}

func (w WorktreeInstance) Validate() error {
	if !validRevisionChain(w.WorktreeRevision, w.PredecessorRevision) ||
		(w.RecreatedFromWorktreeInstanceID != nil && *w.RecreatedFromWorktreeInstanceID == w.WorktreeInstanceID) ||
		w.RecordedAtUs < 0 ||
		w.WorktreeInstanceID.Validate() != nil ||
		w.RepositoryInstanceID.Validate() != nil {
		return ErrDomainValidation
	}
	if len(w.PathHistory) == 0 || len(w.GitAdminPathHistory) == 0 {
		return ErrDomainValidation
	}
	for _, obs := range w.PathHistory {
		if err := obs.Validate(); err != nil {
			return err
		}
	}
	for _, obs := range w.GitAdminPathHistory {
		if err := obs.Validate(); err != nil {
			return err
		}
	}
	if err := validRef(w.CreatedEventRef); err != nil {
		return err
	}
	if w.TerminalEventRef != nil {
		if err := validRef(*w.TerminalEventRef); err != nil {
			return err
		}
	}
	switch w.Lifecycle {
	case LifecycleActive, LifecycleMissing:
		if w.CurrentPath == nil || validLocator(*w.CurrentPath) != nil || w.TerminalEventRef != nil {
			return ErrDomainValidation
		}
		if w.PathHistory[len(w.PathHistory)-1].Path != *w.CurrentPath {
			return ErrDomainValidation
		}
	case LifecycleRemoved, LifecyclePruned:
		if w.TerminalEventRef == nil || w.CurrentPath != nil {
			return ErrDomainValidation
		}
	case LifecycleArchived:
		if w.CurrentPath == nil || validLocator(*w.CurrentPath) != nil {
			return ErrDomainValidation
		}
	default:
		return ErrDomainValidation
	}
	return nil
}

// WorktreeSnapshot records the observed Git state of a worktree at a point in time.
type WorktreeSnapshot struct {
	WorktreeSnapshotID      model.WorktreeSnapshotID `json:"worktree_snapshot_id"`
	WorktreeInstanceID      model.WorktreeID         `json:"worktree_instance_id"`
	HeadOid                 *string                  `json:"head_oid,omitempty"`
	TreeOid                 *string                  `json:"tree_oid,omitempty"`
	BranchRef               *string                  `json:"branch_ref,omitempty"`
	DetachedHead            bool                     `json:"detached_head"`
	TrackedDiffDigest       *string                  `json:"tracked_diff_digest,omitempty"`
	IndexDigest             *string                  `json:"index_digest,omitempty"`
	UntrackedManifestDigest *string                  `json:"untracked_manifest_digest,omitempty"`
	RelevantAnchorDigests   []string                 `json:"relevant_anchor_digests"`
	DependencyFingerprints  []string                 `json:"dependency_fingerprints"`
	ToolchainFingerprint    *string                  `json:"toolchain_fingerprint,omitempty"`
	GitOperation            GitOperation             `json:"git_operation"`
	CapturedAtUs            int64                    `json:"captured_at_us"`
	EvidenceRefs            []string                 `json:"evidence_refs"`
	CaptureStatus           SnapshotCaptureStatus    `json:"capture_status"`
	OmissionReasons         []SnapshotOmission       `json:"omission_reasons"`
}

func (s WorktreeSnapshot) Validate() error {
	if s.CapturedAtUs < 0 || s.WorktreeSnapshotID.Validate() != nil || s.WorktreeInstanceID.Validate() != nil {
		return ErrDomainValidation
	}
	if s.HeadOid != nil {
		if _, err := ParseGitOid(*s.HeadOid); err != nil {
			return ErrDomainValidation
		}
	}
	if s.TreeOid != nil {
		if _, err := ParseGitOid(*s.TreeOid); err != nil {
			return ErrDomainValidation
		}
	}
	if s.BranchRef != nil {
		if !strings.HasPrefix(*s.BranchRef, "refs/") || validRef(*s.BranchRef) != nil {
			return ErrDomainValidation
		}
	}
	if s.DetachedHead != (s.HeadOid != nil && s.BranchRef == nil) {
		return ErrDomainValidation
	}
	for _, digest := range []*string{s.TrackedDiffDigest, s.IndexDigest, s.UntrackedManifestDigest} {
		if digest != nil && !isLowerHex64(*digest) {
			return ErrDomainValidation
		}
	}
	for _, d := range s.RelevantAnchorDigests {
		if !isLowerHex64(d) {
			return ErrDomainValidation
		}
	}
	if err := requireUniqueStrings(s.RelevantAnchorDigests); err != nil {
		return err
	}
	for _, fp := range s.DependencyFingerprints {
		if err := validRef(fp); err != nil {
			return err
		}
	}
	if err := requireUniqueStrings(s.DependencyFingerprints); err != nil {
		return err
	}
	if s.ToolchainFingerprint != nil {
		if err := validRef(*s.ToolchainFingerprint); err != nil {
			return err
		}
	}
	if len(s.EvidenceRefs) == 0 {
		return ErrDomainValidation
	}
	for _, ref := range s.EvidenceRefs {
		if err := validRef(ref); err != nil {
			return err
		}
	}
	if err := requireUniqueStrings(s.EvidenceRefs); err != nil {
		return err
	}
	seenFields := make(map[SnapshotField]struct{}, len(s.OmissionReasons))
	for _, om := range s.OmissionReasons {
		if _, dup := seenFields[om.Field]; dup {
			return ErrDomainValidation
		}
		seenFields[om.Field] = struct{}{}
	}
	switch s.CaptureStatus {
	case SnapshotComplete:
		if len(s.OmissionReasons) > 0 {
			return ErrDomainValidation
		}
	case SnapshotPartial:
		if len(s.OmissionReasons) == 0 {
			return ErrDomainValidation
		}
	case SnapshotUnavailable:
		if len(s.OmissionReasons) == 0 ||
			s.HeadOid != nil || s.TreeOid != nil || s.BranchRef != nil ||
			s.TrackedDiffDigest != nil || s.IndexDigest != nil || s.UntrackedManifestDigest != nil {
			return ErrDomainValidation
		}
	default:
		return ErrDomainValidation
	}
	return nil
}

// WorktreeTransition records a typed transition between worktree states or worktrees.
type WorktreeTransition struct {
	WorktreeTransitionID   model.WorktreeTransitionID `json:"worktree_transition_id"`
	TransitionRevision     uint32                     `json:"transition_revision"`
	PredecessorRevision    *uint32                    `json:"predecessor_revision,omitempty"`
	FromWorktreeInstanceID model.WorktreeID           `json:"from_worktree_instance_id"`
	FromSnapshotID         *model.WorktreeSnapshotID  `json:"from_snapshot_id,omitempty"`
	ToWorktreeInstanceID   model.WorktreeID           `json:"to_worktree_instance_id"`
	ToSnapshotID           *model.WorktreeSnapshotID  `json:"to_snapshot_id,omitempty"`
	Kind                   TransitionKind             `json:"kind"`
	LineageAssessment      LineageAssessment          `json:"lineage_assessment"`
	CorrectionReason       *string                    `json:"correction_reason,omitempty"`
	SourceWatermark        uint64                     `json:"source_watermark"`
	EvidenceRefs           []string                   `json:"evidence_refs"`
}

func (t WorktreeTransition) Validate() error {
	if !validRevisionChain(t.TransitionRevision, t.PredecessorRevision) ||
		t.WorktreeTransitionID.Validate() != nil ||
		t.FromWorktreeInstanceID.Validate() != nil ||
		t.ToWorktreeInstanceID.Validate() != nil {
		return ErrDomainValidation
	}
	if (t.TransitionRevision > 1) != (t.CorrectionReason != nil) {
		return ErrDomainValidation
	}
	if t.CorrectionReason != nil {
		if err := validRef(*t.CorrectionReason); err != nil {
			return err
		}
	}
	if len(t.EvidenceRefs) == 0 {
		return ErrDomainValidation
	}
	for _, ref := range t.EvidenceRefs {
		if err := validRef(ref); err != nil {
			return err
		}
	}
	if err := requireUniqueStrings(t.EvidenceRefs); err != nil {
		return err
	}
	sameWT := t.FromWorktreeInstanceID == t.ToWorktreeInstanceID
	switch t.Kind {
	case TransitionPathMoved, TransitionHeadAdvanced, TransitionBranchSwitched,
		TransitionDetachedOrAttached, TransitionHistoryRewritten,
		TransitionWorktreeMissing, TransitionWorktreeRepaired,
		TransitionWorktreeRemoved, TransitionWorktreePruned, TransitionRepositoryMoved:
		if !sameWT {
			return ErrDomainValidation
		}
	case TransitionWorktreeRecreated, TransitionRepositoryCopied:
		if sameWT {
			return ErrDomainValidation
		}
	case TransitionMergeIntegrated, TransitionPatchTransferred:
	default:
		return ErrDomainValidation
	}
	snapRequired := t.Kind == TransitionHeadAdvanced ||
		t.Kind == TransitionBranchSwitched ||
		t.Kind == TransitionDetachedOrAttached ||
		t.Kind == TransitionHistoryRewritten ||
		t.Kind == TransitionMergeIntegrated ||
		t.Kind == TransitionPatchTransferred
	if snapRequired != (t.ToSnapshotID != nil) {
		return ErrDomainValidation
	}
	return nil
}

// IntegrationEvent records cross-worktree merge or patch integration evidence.
type IntegrationEvent struct {
	IntegrationEventID            model.IntegrationEventID `json:"integration_event_id"`
	RepositoryInstanceID          model.RepositoryID       `json:"repository_instance_id"`
	SourceWorktreeInstanceID      model.WorktreeID         `json:"source_worktree_instance_id"`
	SourceSnapshotID              model.WorktreeSnapshotID `json:"source_snapshot_id"`
	DestinationWorktreeInstanceID model.WorktreeID         `json:"destination_worktree_instance_id"`
	DestinationSnapshotID         model.WorktreeSnapshotID `json:"destination_snapshot_id"`
	Kind                          IntegrationKind          `json:"kind"`
	CommitRefs                    []string                 `json:"commit_refs"`
	PatchEquivalenceRefs          []string                 `json:"patch_equivalence_refs"`
	ConflictResolutionDetected    bool                     `json:"conflict_resolution_detected"`
	IntegratedAttemptIDs          []model.AttemptID        `json:"integrated_attempt_ids"`
	RevalidatedAnchorRefs         []string                 `json:"revalidated_anchor_refs"`
	EvidenceRefs                  []string                 `json:"evidence_refs"`
	Assessment                    LineageAssessment        `json:"assessment"`
}

func (e IntegrationEvent) Validate() error {
	if len(e.EvidenceRefs) == 0 ||
		e.IntegrationEventID.Validate() != nil ||
		e.RepositoryInstanceID.Validate() != nil ||
		e.SourceWorktreeInstanceID.Validate() != nil ||
		e.DestinationWorktreeInstanceID.Validate() != nil ||
		e.SourceSnapshotID.Validate() != nil ||
		e.DestinationSnapshotID.Validate() != nil {
		return ErrDomainValidation
	}
	seenAttempts := make(map[model.AttemptID]struct{}, len(e.IntegratedAttemptIDs))
	for _, a := range e.IntegratedAttemptIDs {
		if _, dup := seenAttempts[a]; dup {
			return ErrDomainValidation
		}
		seenAttempts[a] = struct{}{}
	}
	for _, c := range e.CommitRefs {
		if _, err := ParseGitOid(c); err != nil {
			return ErrDomainValidation
		}
	}
	if err := requireUniqueStrings(e.CommitRefs); err != nil {
		return err
	}
	for _, list := range [][]string{e.PatchEquivalenceRefs, e.RevalidatedAnchorRefs, e.EvidenceRefs} {
		for _, ref := range list {
			if err := validRef(ref); err != nil {
				return err
			}
		}
		if err := requireUniqueStrings(list); err != nil {
			return err
		}
	}
	if e.Kind.AncestryBased() != (len(e.CommitRefs) > 0) ||
		(!e.Kind.AncestryBased() && len(e.PatchEquivalenceRefs) == 0) {
		return ErrDomainValidation
	}
	if e.ConflictResolutionDetected && e.Assessment == LineageProven && len(e.RevalidatedAnchorRefs) == 0 {
		return ErrDomainValidation
	}
	return nil
}

// RepositoryCurrentView is the store-decoupled in-memory view used by identity resolution.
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

// KnownAdminPaths returns the latest admin gitdir path of every non-terminal worktree.
func (v *RepositoryCurrentView) KnownAdminPaths() []string {
	if v == nil {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	for _, wt := range v.Worktrees {
		if wt.Lifecycle.IsTerminal() || len(wt.GitAdminPathHistory) == 0 {
			continue
		}
		p := wt.GitAdminPathHistory[len(wt.GitAdminPathHistory)-1].Path
		if _, dup := seen[p]; !dup {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	return out
}

// KnownHeadOids returns all distinct valid HEAD OIDs currently present in snapshots.
func (v *RepositoryCurrentView) KnownHeadOids() []GitOid {
	if v == nil {
		return nil
	}
	seen := make(map[string]struct{})
	var out []GitOid
	for _, snap := range v.Snapshots {
		if snap.HeadOid == nil {
			continue
		}
		oid, err := ParseGitOid(*snap.HeadOid)
		if err != nil {
			continue
		}
		if _, dup := seen[oid.String()]; !dup {
			seen[oid.String()] = struct{}{}
			out = append(out, oid)
		}
	}
	return out
}

// RepositoryReadAuthority evaluates workspace trust and repository read gates.
type RepositoryReadAuthority interface {
	EvaluateTrust(ctx context.Context, canonicalPath string) model.TrustState
	CheckReadGate(ctx context.Context, repoID string) (bool, error)
}

// GitProbe defines the Layer 2 read-only Git probing interface.
type GitProbe interface {
	LocateWorkspace(ctx context.Context, cwd string) (WorkspaceGitLocation, error)
	ProbeWorktree(ctx context.Context, loc WorkspaceGitLocation, lim ProbeLimits) (WorktreeProbeResult, error)
	IsAncestor(ctx context.Context, commonDir string, ancestor, descendant GitOid) (AncestorStatus, error)
	RemoteFingerprint(rawURL string) (string, error)
}

// --- shared validation helpers ---

func validRevisionChain(revision uint32, predecessor *uint32) bool {
	if revision == 0 {
		return false
	}
	if revision == 1 {
		return predecessor == nil
	}
	return predecessor != nil && *predecessor == revision-1
}

func validLocator(value string) error {
	if value == "" || len(value) > maxLocatorBytes || value[0] != '/' || hasASCIIControlOrNUL(value) {
		return ErrDomainValidation
	}
	return nil
}

func validRef(value string) error {
	if value == "" || len(value) > maxRefBytes || hasASCIIControlOrNUL(value) {
		return ErrDomainValidation
	}
	return nil
}

func hasASCIIControlOrNUL(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x20 || b == 0x7f {
			return true
		}
	}
	return false
}

func isLowerHex64(s string) bool {
	if len(s) != maxDigestHex {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func validPathHistory(history []PathObservation, current string) error {
	if len(history) == 0 {
		return ErrDomainValidation
	}
	var prevFirst int64 = -1
	for _, obs := range history {
		if err := obs.Validate(); err != nil {
			return err
		}
		if prevFirst >= 0 && obs.FirstObservedAtUs < prevFirst {
			return ErrDomainValidation
		}
		prevFirst = obs.FirstObservedAtUs
	}
	if history[len(history)-1].Path != current {
		return ErrDomainValidation
	}
	return nil
}

func requireUniqueStrings(values []string) error {
	if len(values) <= 1 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	for _, v := range values {
		if _, dup := seen[v]; dup {
			return ErrDomainValidation
		}
		seen[v] = struct{}{}
	}
	return nil
}
