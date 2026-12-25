package model

import (
	"encoding/hex"
	"fmt"
	"slices"

	"evertrace/internal/canonical"
	"evertrace/internal/codec"
)

const (
	ObjectDeletionLedgerSchemaVersion uint16 = 1
	ScopePurgeProgressSchemaVersion   uint16 = 1
	MaxDeletedRevisions                      = 256
	MaxSuppressionRefs                       = 512

	FutureCueFieldRegistryVersion uint32 = 1
	FutureCueCompilerVersion      uint32 = 1
	MaxRecallRefs                        = 32
	MaxRecallText                        = 512
)

// --- Object Deletion Guards & Ledger ---

type ObjectDeletionTarget struct {
	Kind             ProposalTargetKind `json:"kind"`
	AtomID           AtomID             `json:"atom_id,omitempty"`
	ProcedureID      ProcedureID        `json:"procedure_id,omitempty"`
	CoreMembershipID CoreMembershipID   `json:"core_membership_id,omitempty"`
}

func (t ObjectDeletionTarget) KindName() string { return string(t.Kind) }

func (t ObjectDeletionTarget) ObjectRef() string {
	switch t.Kind {
	case ProposalTargetAtom:
		return t.AtomID.String()
	case ProposalTargetProcedure:
		return t.ProcedureID.String()
	case ProposalTargetCoreMembership:
		return t.CoreMembershipID.String()
	default:
		return ""
	}
}

func (t ObjectDeletionTarget) Validate() error {
	switch t.Kind {
	case ProposalTargetAtom:
		return t.AtomID.Validate()
	case ProposalTargetProcedure:
		return t.ProcedureID.Validate()
	case ProposalTargetCoreMembership:
		return t.CoreMembershipID.Validate()
	default:
		return NewError(ErrorInvalidInput, "invalid object deletion target")
	}
}

func (t ObjectDeletionTarget) MarshalJSON() ([]byte, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}
	switch t.Kind {
	case ProposalTargetAtom:
		return codec.MarshalCanonical(struct {
			Kind   ProposalTargetKind `json:"kind"`
			AtomID AtomID             `json:"atom_id"`
		}{Kind: t.Kind, AtomID: t.AtomID})
	case ProposalTargetProcedure:
		return codec.MarshalCanonical(struct {
			Kind        ProposalTargetKind `json:"kind"`
			ProcedureID ProcedureID        `json:"procedure_id"`
		}{Kind: t.Kind, ProcedureID: t.ProcedureID})
	case ProposalTargetCoreMembership:
		return codec.MarshalCanonical(struct {
			Kind             ProposalTargetKind `json:"kind"`
			CoreMembershipID CoreMembershipID   `json:"core_membership_id"`
		}{Kind: t.Kind, CoreMembershipID: t.CoreMembershipID})
	default:
		return nil, NewError(ErrorInvalidInput, "invalid object deletion target")
	}
}

func (t *ObjectDeletionTarget) UnmarshalJSON(data []byte) error {
	tag, err := codec.PeekTag(data, "kind")
	if err != nil {
		return err
	}
	switch ProposalTargetKind(tag) {
	case ProposalTargetAtom:
		var v struct {
			Kind   ProposalTargetKind `json:"kind"`
			AtomID AtomID             `json:"atom_id"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*t = ObjectDeletionTarget{Kind: ProposalTargetAtom, AtomID: v.AtomID}
	case ProposalTargetProcedure:
		var v struct {
			Kind        ProposalTargetKind `json:"kind"`
			ProcedureID ProcedureID        `json:"procedure_id"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*t = ObjectDeletionTarget{Kind: ProposalTargetProcedure, ProcedureID: v.ProcedureID}
	case ProposalTargetCoreMembership:
		var v struct {
			Kind             ProposalTargetKind `json:"kind"`
			CoreMembershipID CoreMembershipID   `json:"core_membership_id"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*t = ObjectDeletionTarget{Kind: ProposalTargetCoreMembership, CoreMembershipID: v.CoreMembershipID}
	default:
		return fmt.Errorf("%w: kind=%q", codec.ErrUnknownDiscriminator, tag)
	}
	return t.Validate()
}

type ObjectDeletionPhase string

const (
	ObjectDeletionPending ObjectDeletionPhase = "pending"
	ObjectDeletionPurged  ObjectDeletionPhase = "purged"
)

// ObjectDeletionGuards holds the 4 content-free ETC1 SHA-256 tombstones matching Rust byte-for-byte.
type ObjectDeletionGuards struct {
	SemanticKindHash          string `json:"semantic_kind_hash"`
	CanonicalPayloadHash      string `json:"canonical_payload_hash"`
	ScopeIdentityHash         string `json:"scope_identity_hash"`
	SourceDerivationGuardHash string `json:"source_derivation_guard_hash"`
}

func DeriveObjectDeletionGuards(
	target ObjectDeletionTarget,
	semanticKind string,
	canonicalPayloads []string,
	scopeIdentity string,
	sourceDerivationRefs []string,
) (ObjectDeletionGuards, error) {
	if err := target.Validate(); err != nil {
		return ObjectDeletionGuards{}, err
	}
	if semanticKind == "" || len(canonicalPayloads) == 0 || scopeIdentity == "" || !strictlySortedStrings(sourceDerivationRefs) {
		return ObjectDeletionGuards{}, NewError(ErrorInvalidInput, "invalid object deletion guard inputs")
	}
	for _, p := range canonicalPayloads {
		if p == "" {
			return ObjectDeletionGuards{}, NewError(ErrorInvalidInput, "canonical_payloads must not contain empty entries")
		}
	}
	kindName := target.KindName()
	d1, err := canonical.SHA256("object_deletion_semantic_kind", 1, canonical.Seq(
		canonical.String(kindName), canonical.String(semanticKind),
	))
	if err != nil {
		return ObjectDeletionGuards{}, err
	}
	d2, err := canonical.SHA256("object_deletion_canonical_payload", 1, canonicalStringSeq(canonicalPayloads))
	if err != nil {
		return ObjectDeletionGuards{}, err
	}
	d3, err := canonical.SHA256("object_deletion_scope_identity", 1, canonical.Seq(
		canonical.String(kindName), canonical.String(scopeIdentity),
	))
	if err != nil {
		return ObjectDeletionGuards{}, err
	}
	d4, err := canonical.SHA256("object_deletion_source_derivation_guard", 1, canonical.Seq(
		canonical.String(kindName),
		canonical.String(semanticKind),
		canonical.String(scopeIdentity),
		canonicalStringSeq(sourceDerivationRefs),
	))
	if err != nil {
		return ObjectDeletionGuards{}, err
	}
	return ObjectDeletionGuards{
		SemanticKindHash:          hex.EncodeToString(d1[:]),
		CanonicalPayloadHash:      hex.EncodeToString(d2[:]),
		ScopeIdentityHash:         hex.EncodeToString(d3[:]),
		SourceDerivationGuardHash: hex.EncodeToString(d4[:]),
	}, nil
}

type ObjectDeletionLedgerEvent struct {
	SchemaVersion                        uint16                        `json:"schema_version"`
	Target                               ObjectDeletionTarget          `json:"target"`
	Phase                                ObjectDeletionPhase           `json:"phase"`
	ExactRevisionIDs                     codec.NonNilSlice[RevisionID] `json:"exact_revision_ids"`
	SemanticKindHash                     string                        `json:"semantic_kind_hash"`
	CanonicalPayloadHash                 string                        `json:"canonical_payload_hash"`
	ScopeIdentityHash                    string                        `json:"scope_identity_hash"`
	SourceDerivationGuardHash            string                        `json:"source_derivation_guard_hash"`
	DefaultRetrievalSuppressionRefHashes codec.NonNilSlice[string]     `json:"default_retrieval_suppression_ref_hashes"`
	DeletionGeneration                   uint64                        `json:"deletion_generation"`
	RecordedAtUS                         int64                         `json:"recorded_at_us"`
	PurgeJobID                           JobID                         `json:"purge_job_id"`
	PurgeJobAuditRef                     *string                       `json:"purge_job_audit_ref"`
}

func (e ObjectDeletionLedgerEvent) Validate() error {
	if err := e.Target.Validate(); err != nil {
		return err
	}
	if err := e.PurgeJobID.Validate(); err != nil {
		return err
	}
	if e.SchemaVersion != ObjectDeletionLedgerSchemaVersion ||
		len(e.ExactRevisionIDs) == 0 || len(e.ExactRevisionIDs) > MaxDeletedRevisions || !strictlySortedStrings(e.ExactRevisionIDs) ||
		!isLowerHex64(e.SemanticKindHash) || !isLowerHex64(e.CanonicalPayloadHash) ||
		!isLowerHex64(e.ScopeIdentityHash) || !isLowerHex64(e.SourceDerivationGuardHash) ||
		len(e.DefaultRetrievalSuppressionRefHashes) > MaxSuppressionRefs ||
		!strictlySortedStrings(e.DefaultRetrievalSuppressionRefHashes) ||
		e.DeletionGeneration == 0 || e.RecordedAtUS < 0 {
		return NewError(ErrorInvalidInput, "invalid object deletion ledger event")
	}
	for _, r := range e.ExactRevisionIDs {
		if err := r.Validate(); err != nil {
			return err
		}
	}
	for _, h := range e.DefaultRetrievalSuppressionRefHashes {
		if !isLowerHex64(h) {
			return NewError(ErrorInvalidInput, "invalid suppression hash")
		}
	}
	switch e.Phase {
	case ObjectDeletionPending:
		if e.PurgeJobAuditRef != nil {
			return NewError(ErrorInvalidInput, "pending deletion must not have purge_job_audit_ref")
		}
	case ObjectDeletionPurged:
		if e.PurgeJobAuditRef == nil || *e.PurgeJobAuditRef != e.PurgeJobID.String() {
			return NewError(ErrorInvalidInput, "purged deletion requires purge_job_audit_ref == purge_job_id")
		}
	default:
		return NewError(ErrorInvalidInput, "unknown deletion phase")
	}
	return nil
}

func (e ObjectDeletionLedgerEvent) ValidateSuccessor(next ObjectDeletionLedgerEvent) error {
	if err := e.Validate(); err != nil {
		return err
	}
	if err := next.Validate(); err != nil {
		return err
	}
	if e.Phase != ObjectDeletionPending || next.Phase != ObjectDeletionPurged ||
		e.Target != next.Target ||
		!slices.Equal(e.ExactRevisionIDs, next.ExactRevisionIDs) ||
		e.SemanticKindHash != next.SemanticKindHash ||
		e.CanonicalPayloadHash != next.CanonicalPayloadHash ||
		e.ScopeIdentityHash != next.ScopeIdentityHash ||
		e.SourceDerivationGuardHash != next.SourceDerivationGuardHash ||
		!slices.Equal(e.DefaultRetrievalSuppressionRefHashes, next.DefaultRetrievalSuppressionRefHashes) ||
		e.DeletionGeneration != next.DeletionGeneration ||
		e.PurgeJobID != next.PurgeJobID ||
		e.RecordedAtUS > next.RecordedAtUS {
		return NewError(ErrorConflict, "invalid object deletion successor")
	}
	return nil
}

type ObjectReauthorizationRef struct {
	Target             ObjectDeletionTarget `json:"target"`
	DeletionGeneration uint64               `json:"deletion_generation"`
	PurgeJobAuditRef   string               `json:"purge_job_audit_ref"`
}

type ScopePurgeStage string

const (
	ScopePurgePending          ScopePurgeStage = "pending"
	ScopePurgeProjectionClosed ScopePurgeStage = "projection_closed"
	ScopePurgePhysicalDeleting ScopePurgeStage = "physical_deleting"
	ScopePurgePurged           ScopePurgeStage = "purged"
)

func (s ScopePurgeStage) rank() int {
	switch s {
	case ScopePurgePending:
		return 0
	case ScopePurgeProjectionClosed:
		return 1
	case ScopePurgePhysicalDeleting:
		return 2
	case ScopePurgePurged:
		return 3
	default:
		return -1
	}
}

type ScopePurgeTarget struct {
	Kind               string       `json:"kind"` // "repository"
	RepositoryID       RepositoryID `json:"repository_id"`
	RepositoryRevision uint32       `json:"repository_revision"`
}

type ScopePurgeProgress struct {
	SchemaVersion        uint16           `json:"schema_version"`
	Target               ScopePurgeTarget `json:"target"`
	ConfirmationFrontier uint64           `json:"confirmation_frontier"`
	DeletionGeneration   uint64           `json:"deletion_generation"`
	Stage                ScopePurgeStage  `json:"stage"`
	NextOrdinal          uint64           `json:"next_ordinal"`
	PurgeJobID           JobID            `json:"purge_job_id"`
	RecordedAtUS         int64            `json:"recorded_at_us"`
	TerminalAuditRef     *JobID           `json:"terminal_audit_ref"`
}

func (p ScopePurgeProgress) Validate() error {
	if p.SchemaVersion != ScopePurgeProgressSchemaVersion ||
		p.Target.Kind != "repository" || p.Target.RepositoryID.Validate() != nil || p.Target.RepositoryRevision == 0 ||
		p.DeletionGeneration == 0 || p.PurgeJobID.Validate() != nil || p.RecordedAtUS < 0 || p.Stage.rank() < 0 {
		return NewError(ErrorInvalidInput, "invalid scope purge progress")
	}
	switch p.Stage {
	case ScopePurgePending, ScopePurgeProjectionClosed:
		if p.NextOrdinal != 0 || p.TerminalAuditRef != nil {
			return NewError(ErrorInvalidInput, "invalid pending/closed purge progress")
		}
	case ScopePurgePhysicalDeleting:
		if p.TerminalAuditRef != nil {
			return NewError(ErrorInvalidInput, "physical_deleting cannot set terminal_audit_ref")
		}
	case ScopePurgePurged:
		if p.TerminalAuditRef == nil || *p.TerminalAuditRef != p.PurgeJobID {
			return NewError(ErrorInvalidInput, "purged requires terminal_audit_ref == purge_job_id")
		}
	}
	return nil
}

func (p ScopePurgeProgress) ValidateSuccessor(next ScopePurgeProgress) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if err := next.Validate(); err != nil {
		return err
	}
	if p.Target != next.Target ||
		p.ConfirmationFrontier != next.ConfirmationFrontier ||
		p.DeletionGeneration != next.DeletionGeneration ||
		p.PurgeJobID != next.PurgeJobID ||
		p.RecordedAtUS > next.RecordedAtUS ||
		p.Stage == ScopePurgePurged ||
		next.Stage.rank() < p.Stage.rank() {
		return NewError(ErrorConflict, "invalid scope purge successor")
	}
	var ok bool
	switch {
	case p.Stage == ScopePurgePending && next.Stage == ScopePurgeProjectionClosed:
		ok = next.NextOrdinal == 0
	case p.Stage == ScopePurgeProjectionClosed && next.Stage == ScopePurgePhysicalDeleting:
		ok = next.NextOrdinal > 0
	case p.Stage == ScopePurgeProjectionClosed && next.Stage == ScopePurgePurged:
		ok = p.NextOrdinal == 0 && next.NextOrdinal == 0
	case p.Stage == ScopePurgePhysicalDeleting && next.Stage == ScopePurgePhysicalDeleting:
		ok = next.NextOrdinal > p.NextOrdinal
	case p.Stage == ScopePurgePhysicalDeleting && next.Stage == ScopePurgePurged:
		ok = next.NextOrdinal == p.NextOrdinal
	}
	if !ok {
		return NewError(ErrorConflict, "invalid scope purge stage transition")
	}
	return nil
}

// --- Recall & FutureCueContract ---

type RecallDeliveryState string

const (
	RecallDeliveryDetected            RecallDeliveryState = "detected"
	RecallDeliveryScheduled           RecallDeliveryState = "scheduled"
	RecallDeliveryClaimedForBoundary  RecallDeliveryState = "claimed_for_boundary"
	RecallDeliveryEmitted             RecallDeliveryState = "emitted"
	RecallDeliveryHostPresented       RecallDeliveryState = "host_presented"
	RecallDeliveryPresentationUnknown RecallDeliveryState = "presentation_unknown"
	RecallDeliveryFailedPreEmit       RecallDeliveryState = "failed_pre_emit"
)

type RecallAgentResponse string

const (
	RecallResponseNotRetrieved      RecallAgentResponse = "not_retrieved"
	RecallResponseRetrievalClaimed  RecallAgentResponse = "retrieval_claimed"
	RecallResponseRetrievalReturned RecallAgentResponse = "retrieval_returned"
	RecallResponseRetrievalUnknown  RecallAgentResponse = "retrieval_unknown"
	RecallResponseAdopted           RecallAgentResponse = "adopted"
	RecallResponseIgnored           RecallAgentResponse = "ignored"
	RecallResponseDismissed         RecallAgentResponse = "dismissed"
	RecallResponseUnobservable      RecallAgentResponse = "unobservable"
)

type RecallObligationState string

const (
	RecallObligationActive     RecallObligationState = "active"
	RecallObligationResolved   RecallObligationState = "resolved"
	RecallObligationSuperseded RecallObligationState = "superseded"
	RecallObligationCanceled   RecallObligationState = "canceled"
	RecallObligationExpired    RecallObligationState = "expired"
)

type TriggerFamily string

const (
	TriggerExplicitOrRecovery    TriggerFamily = "explicit_or_recovery"
	TriggerProspectiveObligation TriggerFamily = "prospective_obligation"
	TriggerRuntimeAnomaly        TriggerFamily = "runtime_anomaly"
)

// RecallCueSnapshot is the hook-interop cue snapshot authenticated by ETC1 recall_cue_snapshot_v2.
type RecallCueSnapshot struct {
	SessionID             string                `json:"session_id"`
	ExecutionLaneID       ExecutionLaneID       `json:"execution_lane_id"`
	HostLaneKey           string                `json:"host_lane_key"`
	AdapterManifestID     string                `json:"adapter_manifest_id"`
	RuntimeGeneration     uint64                `json:"runtime_generation"`
	RecallNeedHash        [32]byte              `json:"recall_need_hash"`
	PresentationAttemptID PresentationAttemptID `json:"presentation_attempt_id"`
	ExpiresAtUS           int64                 `json:"expires_at_us"`
	Checksum              [32]byte              `json:"checksum"`
}

func (s RecallCueSnapshot) ComputeChecksum() ([32]byte, error) {
	return canonical.SHA256("recall_cue_snapshot_v2", 2, canonical.Seq(
		canonical.String(s.SessionID),
		canonical.String(s.ExecutionLaneID.String()),
		canonical.String(s.HostLaneKey),
		canonical.String(s.AdapterManifestID),
		canonical.Uint64(s.RuntimeGeneration),
		canonical.Bytes(s.RecallNeedHash[:]),
		canonical.String(s.PresentationAttemptID.String()),
		canonical.Int64(s.ExpiresAtUS),
	))
}

func (s *RecallCueSnapshot) Seal() error {
	sum, err := s.ComputeChecksum()
	if err != nil {
		return err
	}
	s.Checksum = sum
	return nil
}

func (s RecallCueSnapshot) Validate() error {
	if err := s.ExecutionLaneID.Validate(); err != nil {
		return err
	}
	if err := s.PresentationAttemptID.Validate(); err != nil {
		return err
	}
	if !validBoundedText(s.SessionID, MaxRecallText) ||
		!validBoundedText(s.HostLaneKey, MaxRecallText) ||
		!validBoundedText(s.AdapterManifestID, MaxRecallText) ||
		s.RuntimeGeneration == 0 || s.ExpiresAtUS <= 0 {
		return NewError(ErrorInvalidInput, "invalid recall cue snapshot fields")
	}
	expected, err := s.ComputeChecksum()
	if err != nil || expected != s.Checksum {
		return NewError(ErrorInvalidInput, "recall cue snapshot checksum mismatch")
	}
	return nil
}

type RecallPlan struct {
	Reason                      string                    `json:"reason"`
	NormativeConstraintRefs     codec.NonNilSlice[string] `json:"normative_constraint_refs"`
	RelevantEpisodeRevision     *RevisionID               `json:"relevant_episode_revision"`
	ApplicableProcedureRevision *RevisionID               `json:"applicable_procedure_revision"`
	OpenLoops                   codec.NonNilSlice[string] `json:"open_loops"`
	StaleDeliveredObjects       codec.NonNilSlice[string] `json:"stale_delivered_objects"`
	SupportingEvidenceRefs      codec.NonNilSlice[string] `json:"supporting_evidence_refs"`
}

func (p RecallPlan) Validate() error {
	if !validBoundedText(p.Reason, MaxRecallText) {
		return NewError(ErrorInvalidInput, "invalid recall plan reason")
	}
	for _, list := range [][]string{
		p.NormativeConstraintRefs, p.OpenLoops, p.StaleDeliveredObjects, p.SupportingEvidenceRefs,
	} {
		if len(list) > MaxRecallRefs || !strictlySortedStrings(list) {
			return NewError(ErrorInvalidInput, "invalid recall plan list")
		}
		for _, v := range list {
			if !validBoundedText(v, MaxRecallText) {
				return NewError(ErrorInvalidInput, "invalid recall plan entry")
			}
		}
	}
	if len(p.NormativeConstraintRefs) == 0 && p.RelevantEpisodeRevision == nil &&
		len(p.OpenLoops) == 0 && len(p.StaleDeliveredObjects) == 0 {
		return NewError(ErrorInvalidInput, "recall plan must reference at least one actionable item")
	}
	return nil
}

func (p RecallPlan) Fingerprint() ([32]byte, error) {
	procVal := canonical.Null()
	if p.ApplicableProcedureRevision != nil {
		procVal = canonical.String(p.ApplicableProcedureRevision.String())
	}
	epVal := canonical.Null()
	if p.RelevantEpisodeRevision != nil {
		epVal = canonical.String(p.RelevantEpisodeRevision.String())
	}
	return canonical.SHA256("recall_plan_v1", 1, canonical.Seq(
		canonical.String(p.Reason),
		canonicalStringSeq(p.NormativeConstraintRefs),
		procVal,
		epVal,
		canonicalStringSeq(p.OpenLoops),
		canonicalStringSeq(p.StaleDeliveredObjects),
		canonicalStringSeq(p.SupportingEvidenceRefs),
	))
}

type RecallTriggerState struct {
	PhaseKind          PhaseKind                        `json:"phase_kind"`
	VerifierState      CheckpointVerifierState          `json:"verifier_state"`
	AttemptIDs         codec.NonNilSlice[AttemptID]     `json:"attempt_ids"`
	WorktreeSnapshotID *WorktreeSnapshotID              `json:"worktree_snapshot_id"`
	BindingRevisionID  *WorkBindingRevisionID           `json:"binding_revision_id"`
	ScopeEffectRefs    codec.NonNilSlice[ScopeEffectID] `json:"scope_effect_refs"`
}

func (t RecallTriggerState) Validate() error {
	if !t.PhaseKind.Valid() || !t.VerifierState.Valid() ||
		len(t.AttemptIDs) > MaxRecallRefs || !strictlySortedStrings(t.AttemptIDs) ||
		len(t.ScopeEffectRefs) > MaxRecallRefs || !strictlySortedStrings(t.ScopeEffectRefs) {
		return NewError(ErrorInvalidInput, "invalid recall trigger state")
	}
	return nil
}

func (t RecallTriggerState) CanonicalValue() canonical.Value {
	wtSnap := canonical.Null()
	if t.WorktreeSnapshotID != nil {
		wtSnap = canonical.String(t.WorktreeSnapshotID.String())
	}
	bindRev := canonical.Null()
	if t.BindingRevisionID != nil {
		bindRev = canonical.String(t.BindingRevisionID.String())
	}
	return canonical.Seq(
		canonical.String(string(t.PhaseKind)),
		canonical.String(string(t.VerifierState)),
		canonicalStringSeq(t.AttemptIDs),
		wtSnap,
		bindRev,
		canonicalStringSeq(t.ScopeEffectRefs),
	)
}

type RecallNeed struct {
	RecallNeedID                RecallNeedID                  `json:"recall_need_id"`
	RevisionID                  RevisionID                    `json:"revision_id"`
	ParentRevisionID            *RevisionID                   `json:"parent_revision_id"`
	RecallNeedHash              [32]byte                      `json:"recall_need_hash"`
	TriggerFamily               TriggerFamily                 `json:"trigger_family"`
	SourceRevisionIDs           codec.NonNilSlice[RevisionID] `json:"source_revision_ids"`
	MatchedContractIDs          codec.NonNilSlice[[32]byte]   `json:"matched_contract_ids"`
	SessionID                   string                        `json:"session_id"`
	ExecutionLaneID             ExecutionLaneID               `json:"execution_lane_id"`
	TaskID                      TaskID                        `json:"task_id"`
	WorkstreamID                WorkstreamID                  `json:"workstream_id"`
	EpisodeRevisionID           RevisionID                    `json:"episode_revision_id"`
	RepositoryID                *RepositoryID                 `json:"repository_id"`
	WorktreeID                  *WorktreeID                   `json:"worktree_id"`
	BoundaryEventRef            string                        `json:"boundary_event_ref"`
	TriggerState                RecallTriggerState            `json:"trigger_state"`
	SourceWatermark             uint64                        `json:"source_watermark"`
	RecallPlanFingerprint       [32]byte                      `json:"recall_plan_fingerprint"`
	RecallPlan                  RecallPlan                    `json:"recall_plan"`
	DeliveryState               RecallDeliveryState           `json:"delivery_state"`
	AgentResponse               RecallAgentResponse           `json:"agent_response"`
	ObligationState             RecallObligationState         `json:"obligation_state"`
	CreatedAtUS                 int64                         `json:"created_at_us"`
	PresentationExpiresAtUS     int64                         `json:"presentation_expires_at_us"`
	ObligationExpiresAtUS       *int64                        `json:"obligation_expires_at_us"`
	ActivePresentationAttemptID *PresentationAttemptID        `json:"active_presentation_attempt_id"`
	ActiveRetrievalRequestID    *string                       `json:"active_retrieval_request_id"`
}

func (n RecallNeed) ComputeHash() ([32]byte, error) {
	contracts := make([]canonical.Value, len(n.MatchedContractIDs))
	for i := range n.MatchedContractIDs {
		contracts[i] = canonical.Bytes(n.MatchedContractIDs[i][:])
	}
	repoVal := canonical.Null()
	if n.RepositoryID != nil {
		repoVal = canonical.String(n.RepositoryID.String())
	}
	wtVal := canonical.Null()
	if n.WorktreeID != nil {
		wtVal = canonical.String(n.WorktreeID.String())
	}
	return canonical.SHA256("recall_need_v1", 1, canonical.Seq(
		canonical.String(n.SessionID),
		canonical.String(n.ExecutionLaneID.String()),
		canonical.String(string(n.TriggerFamily)),
		canonicalStringSeq(n.SourceRevisionIDs),
		canonical.Seq(contracts...),
		canonical.String(n.TaskID.String()),
		canonical.String(n.WorkstreamID.String()),
		canonical.String(n.EpisodeRevisionID.String()),
		repoVal,
		wtVal,
		canonical.String(n.BoundaryEventRef),
		n.TriggerState.CanonicalValue(),
		canonical.Uint64(n.SourceWatermark),
		canonical.Bytes(n.RecallPlanFingerprint[:]),
	))
}

func (n *RecallNeed) Seal() error {
	pf, err := n.RecallPlan.Fingerprint()
	if err != nil {
		return err
	}
	n.RecallPlanFingerprint = pf
	h, err := n.ComputeHash()
	if err != nil {
		return err
	}
	n.RecallNeedHash = h
	return nil
}

func (n RecallNeed) Validate() error {
	if n.SourceWatermark == 0 || n.CreatedAtUS < 0 || n.PresentationExpiresAtUS <= n.CreatedAtUS ||
		(n.ObligationExpiresAtUS != nil && *n.ObligationExpiresAtUS <= n.CreatedAtUS) ||
		!validBoundedText(n.SessionID, MaxRecallText) ||
		!validBoundedText(n.BoundaryEventRef, MaxRecallText) ||
		n.TriggerState.Validate() != nil ||
		len(n.SourceRevisionIDs) == 0 || len(n.SourceRevisionIDs) > MaxRecallRefs || !strictlySortedStrings(n.SourceRevisionIDs) ||
		len(n.MatchedContractIDs) > MaxRecallRefs ||
		n.RecallPlan.Validate() != nil {
		return NewError(ErrorInvalidInput, "invalid recall need")
	}
	for i := 1; i < len(n.MatchedContractIDs); i++ {
		if slices.Compare(n.MatchedContractIDs[i-1][:], n.MatchedContractIDs[i][:]) >= 0 {
			return NewError(ErrorInvalidInput, "matched_contract_ids must be strictly sorted unique")
		}
	}
	needsAttempt := n.DeliveryState != RecallDeliveryDetected &&
		n.DeliveryState != RecallDeliveryScheduled &&
		n.DeliveryState != RecallDeliveryFailedPreEmit
	if (n.ActivePresentationAttemptID != nil) != needsAttempt ||
		(n.ActiveRetrievalRequestID != nil) != (n.AgentResponse != RecallResponseNotRetrieved) {
		return NewError(ErrorInvalidInput, "recall need delivery/response state mismatch")
	}
	pf, err := n.RecallPlan.Fingerprint()
	if err != nil || pf != n.RecallPlanFingerprint {
		return NewError(ErrorInvalidInput, "recall plan fingerprint mismatch")
	}
	h, err := n.ComputeHash()
	if err != nil || h != n.RecallNeedHash {
		return NewError(ErrorInvalidInput, "recall need hash mismatch")
	}
	return nil
}

type FutureCueDiagnostic string

const (
	FutureCueInvalidSource                    FutureCueDiagnostic = "invalid_source"
	FutureCueSourceNotCurrent                 FutureCueDiagnostic = "source_not_current"
	FutureCueSourceInactive                   FutureCueDiagnostic = "source_inactive"
	FutureCueSourceNotNormative               FutureCueDiagnostic = "source_not_normative"
	FutureCueAuthorityUnverified              FutureCueDiagnostic = "authority_unverified"
	FutureCueProjectPolicyProofUnavailable    FutureCueDiagnostic = "project_policy_proof_unavailable"
	FutureCueGlobalSupportUnavailable         FutureCueDiagnostic = "global_support_unavailable"
	FutureCueUnstructuredCondition            FutureCueDiagnostic = "unstructured_condition"
	FutureCueFiniteValidityUnsupported        FutureCueDiagnostic = "finite_validity_unsupported"
	FutureCueFieldNotAllowed                  FutureCueDiagnostic = "field_not_allowed"
	FutureCueSuppressResolveSourceUnavailable FutureCueDiagnostic = "suppress_resolve_source_unavailable"
)

type FutureCueContract struct {
	FutureCueContractID        [32]byte       `json:"future_cue_contract_id"`
	SourceRevisionID           RevisionID     `json:"source_revision_id"`
	TriggerFamily              TriggerFamily  `json:"trigger_family"`
	ConditionIRVersion         uint32         `json:"condition_ir_version"`
	MatchExpr                  ConstraintExpr `json:"match_expr"`
	SuppressExpr               ConstraintExpr `json:"suppress_expr"`
	ResolveExpr                ConstraintExpr `json:"resolve_expr"`
	FieldRegistryVersion       uint32         `json:"field_registry_version"`
	GlobalSupportDependencyGen *uint64        `json:"global_support_dependency_generation"`
	CompilerVersion            uint32         `json:"compiler_version"`
	SourceWatermark            uint64         `json:"source_watermark"`
}

func (c FutureCueContract) ComputeContractID() ([32]byte, error) {
	globalGen := canonical.Null()
	if c.GlobalSupportDependencyGen != nil {
		globalGen = canonical.Uint64(*c.GlobalSupportDependencyGen)
	}
	return canonical.SHA256("future_cue_contract_v1", 1, canonical.Seq(
		canonical.String(c.SourceRevisionID.String()),
		canonical.Uint64(uint64(c.ConditionIRVersion)),
		c.MatchExpr.CanonicalValue(),
		c.SuppressExpr.CanonicalValue(),
		c.ResolveExpr.CanonicalValue(),
		canonical.Uint64(uint64(c.FieldRegistryVersion)),
		globalGen,
		canonical.Uint64(uint64(c.CompilerVersion)),
		canonical.Uint64(c.SourceWatermark),
	))
}

func (c FutureCueContract) Validate() (FutureCueDiagnostic, bool) {
	if c.SourceRevisionID.Validate() != nil ||
		c.TriggerFamily != TriggerProspectiveObligation ||
		c.ConditionIRVersion != 1 ||
		c.FieldRegistryVersion != FutureCueFieldRegistryVersion ||
		c.CompilerVersion != FutureCueCompilerVersion ||
		c.SourceWatermark == 0 ||
		(c.GlobalSupportDependencyGen != nil && *c.GlobalSupportDependencyGen == 0) ||
		c.MatchExpr.Validate() != nil ||
		c.SuppressExpr.Validate() != nil ||
		c.ResolveExpr.Validate() != nil ||
		!FutureCueFieldsAllowed(c.MatchExpr) ||
		!FutureCueFieldsAllowed(c.SuppressExpr) ||
		!FutureCueFieldsAllowed(c.ResolveExpr) {
		return FutureCueInvalidSource, false
	}
	id, err := c.ComputeContractID()
	if err != nil || id != c.FutureCueContractID {
		return FutureCueInvalidSource, false
	}
	return "", true
}

func (c FutureCueContract) EvaluateMatch(cur ConstraintState, prev *ConstraintState) ConstraintTruth {
	return c.MatchExpr.Evaluate(cur, prev)
}

func (c FutureCueContract) EvaluateSuppress(cur ConstraintState, prev *ConstraintState) ConstraintTruth {
	return c.SuppressExpr.Evaluate(cur, prev)
}

func (c FutureCueContract) EvaluateResolve(cur ConstraintState, prev *ConstraintState) ConstraintTruth {
	return c.ResolveExpr.Evaluate(cur, prev)
}

// CompileAtomFutureCue compiles an eligible active normative WebAcceptance atom into a sealed FutureCueContract.
func CompileAtomFutureCue(atom Atom, isCurrent bool, globalSupportDepGen *uint64, sourceWatermark uint64) (FutureCueContract, FutureCueDiagnostic, bool) {
	if atom.Validate() != nil {
		return FutureCueContract{}, FutureCueInvalidSource, false
	}
	if !isCurrent {
		return FutureCueContract{}, FutureCueSourceNotCurrent, false
	}
	if atom.LifecycleStatus != AtomLifecycleActive {
		return FutureCueContract{}, FutureCueSourceInactive, false
	}
	if !atom.Kind.IsNormative() {
		return FutureCueContract{}, FutureCueSourceNotNormative, false
	}
	switch atom.Authority {
	case AuthorityUserExplicit:
		if atom.UserAuthorizationProvenance == nil || atom.UserAuthorizationProvenance.Mode != UserAuthWebAcceptance {
			return FutureCueContract{}, FutureCueAuthorityUnverified, false
		}
	case AuthorityProjectPolicy:
		return FutureCueContract{}, FutureCueProjectPolicyProofUnavailable, false
	default:
		return FutureCueContract{}, FutureCueAuthorityUnverified, false
	}
	if atom.Scope.Kind == ScopeGlobal {
		if globalSupportDepGen == nil || *globalSupportDepGen == 0 {
			return FutureCueContract{}, FutureCueGlobalSupportUnavailable, false
		}
	} else if globalSupportDepGen != nil {
		return FutureCueContract{}, FutureCueInvalidSource, false
	}
	if atom.ValidityInterval.ValidUntilUS != nil {
		return FutureCueContract{}, FutureCueFiniteValidityUnsupported, false
	}
	if atom.ApplicabilityExpr.Kind != ApplicabilityKindConstraint || atom.ApplicabilityExpr.Constraint == nil {
		return FutureCueContract{}, FutureCueUnstructuredCondition, false
	}
	matchExpr := *atom.ApplicabilityExpr.Constraint
	if !FutureCueFieldsAllowed(matchExpr) {
		return FutureCueContract{}, FutureCueFieldNotAllowed, false
	}
	if atom.FutureCueLifecycleExprs == nil {
		return FutureCueContract{}, FutureCueSuppressResolveSourceUnavailable, false
	}
	if !FutureCueFieldsAllowed(atom.FutureCueLifecycleExprs.SuppressExpr) ||
		!FutureCueFieldsAllowed(atom.FutureCueLifecycleExprs.ResolveExpr) {
		return FutureCueContract{}, FutureCueFieldNotAllowed, false
	}
	if sourceWatermark == 0 {
		return FutureCueContract{}, FutureCueInvalidSource, false
	}
	c := FutureCueContract{
		SourceRevisionID:           atom.RevisionID,
		TriggerFamily:              TriggerProspectiveObligation,
		ConditionIRVersion:         atom.ConditionIRVersion,
		MatchExpr:                  matchExpr,
		SuppressExpr:               atom.FutureCueLifecycleExprs.SuppressExpr,
		ResolveExpr:                atom.FutureCueLifecycleExprs.ResolveExpr,
		FieldRegistryVersion:       FutureCueFieldRegistryVersion,
		GlobalSupportDependencyGen: globalSupportDepGen,
		CompilerVersion:            FutureCueCompilerVersion,
		SourceWatermark:            sourceWatermark,
	}
	id, err := c.ComputeContractID()
	if err != nil {
		return FutureCueContract{}, FutureCueInvalidSource, false
	}
	c.FutureCueContractID = id
	if diag, ok := c.Validate(); !ok {
		return FutureCueContract{}, diag, false
	}
	return c, "", true
}

func FutureCueFieldsAllowed(expr ConstraintExpr) bool {
	switch expr.Op {
	case OpAll, OpAny:
		for _, t := range expr.Terms {
			if !FutureCueFieldsAllowed(t) {
				return false
			}
		}
		return true
	case OpNot:
		return expr.Term != nil && FutureCueFieldsAllowed(*expr.Term)
	case OpEq, OpIn, OpExists, OpChanged, OpTransitioned:
		switch expr.Field {
		case FieldOperationKind, FieldPhaseKind, FieldArtifactKind, FieldRevisionActive,
			FieldVerifierState, FieldPhase, FieldFailureSignature, FieldWorktreeLineage,
			FieldArtifactVersion, FieldExperimentState:
			return true
		default:
			return false
		}
	default:
		return false
	}
}
