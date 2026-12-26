package model

import (
	"slices"

	"evertrace/core/codec"
)

const (
	EpisodeAlgorithmRevision uint32 = 1
	SingleHopSchemaVersion   uint32 = 2

	MaxEpisodeRefs           = 64
	MaxSourceObservationRefs = 2048
	MaxEpisodeTextBytes      = 4096

	MaxSelectedDirectRefs  = 256
	MaxDigestItems         = 64
	MaxDigestTextBytes     = 4096
	MaxDeltaValueTextBytes = 8 * 1024
	MaxApproachTextBytes   = 16 * 1024
	MaxDerivationCalls     = 32
)

type PhaseKind string

const (
	PhaseOrient    PhaseKind = "orient"
	PhaseInspect   PhaseKind = "inspect"
	PhaseReproduce PhaseKind = "reproduce"
	PhaseDiagnose  PhaseKind = "diagnose"
	PhaseDesign    PhaseKind = "design"
	PhaseImplement PhaseKind = "implement"
	PhaseVerify    PhaseKind = "verify"
	PhaseExecute   PhaseKind = "execute"
	PhaseAnalyze   PhaseKind = "analyze"
	PhaseRecover   PhaseKind = "recover"
	PhaseDeliver   PhaseKind = "deliver"
	PhaseUnknown   PhaseKind = "unknown"
)

func (k PhaseKind) Valid() bool {
	switch k {
	case PhaseOrient, PhaseInspect, PhaseReproduce, PhaseDiagnose, PhaseDesign,
		PhaseImplement, PhaseVerify, PhaseExecute, PhaseAnalyze, PhaseRecover, PhaseDeliver, PhaseUnknown:
		return true
	default:
		return false
	}
}

type CheckpointVerifierState string

const (
	VerifierUnverified   CheckpointVerifierState = "unverified"
	VerifierPassed       CheckpointVerifierState = "passed"
	VerifierFailed       CheckpointVerifierState = "failed"
	VerifierInconclusive CheckpointVerifierState = "inconclusive"
)

func (v CheckpointVerifierState) Valid() bool {
	return v == VerifierUnverified || v == VerifierPassed || v == VerifierFailed || v == VerifierInconclusive
}

type CheckpointReason string

const (
	CheckpointStop           CheckpointReason = "stop"
	CheckpointSessionEnd     CheckpointReason = "session_end"
	CheckpointCompact        CheckpointReason = "compact"
	CheckpointIdle           CheckpointReason = "idle"
	CheckpointPhaseCandidate CheckpointReason = "phase_candidate"
	CheckpointManual         CheckpointReason = "manual"
)

type PhaseContract struct {
	LocalGoal               string                    `json:"local_goal"`
	PhaseKind               PhaseKind                 `json:"phase_kind"`
	PhaseLabel              string                    `json:"phase_label"`
	PrimaryTargets          codec.NonNilSlice[string] `json:"primary_targets"`
	EntryConditions         codec.NonNilSlice[string] `json:"entry_conditions"`
	AcceptanceBoundary      string                    `json:"acceptance_boundary"`
	ExpectedStateTransition string                    `json:"expected_state_transition"`
}

func (c PhaseContract) Equal(other PhaseContract) bool {
	return c.LocalGoal == other.LocalGoal &&
		c.PhaseKind == other.PhaseKind &&
		c.PhaseLabel == other.PhaseLabel &&
		slices.Equal(c.PrimaryTargets, other.PrimaryTargets) &&
		slices.Equal(c.EntryConditions, other.EntryConditions) &&
		c.AcceptanceBoundary == other.AcceptanceBoundary &&
		c.ExpectedStateTransition == other.ExpectedStateTransition
}

func (c PhaseContract) Validate() error {
	if !c.PhaseKind.Valid() ||
		!validTrimmedText(c.LocalGoal, MaxEpisodeTextBytes) ||
		!validTrimmedText(c.PhaseLabel, MaxEpisodeTextBytes) ||
		!validTrimmedText(c.AcceptanceBoundary, MaxEpisodeTextBytes) ||
		!validTrimmedText(c.ExpectedStateTransition, MaxEpisodeTextBytes) {
		return NewError(ErrorInvalidInput, "invalid phase contract")
	}
	for _, list := range [][]string{c.PrimaryTargets, c.EntryConditions} {
		if len(list) > MaxEpisodeRefs {
			return NewError(ErrorInvalidInput, "phase contract list exceeds limit")
		}
		for _, item := range list {
			if !validTrimmedText(item, MaxEpisodeTextBytes) {
				return NewError(ErrorInvalidInput, "invalid phase contract item")
			}
		}
	}
	return nil
}

type EpisodeLifecycle string

const (
	EpisodeOpen       EpisodeLifecycle = "open"
	EpisodeClosed     EpisodeLifecycle = "closed"
	EpisodeSuperseded EpisodeLifecycle = "superseded"
)

type BoundaryStatus string

const (
	BoundaryProvisional BoundaryStatus = "provisional"
	BoundaryCandidate   BoundaryStatus = "candidate"
	BoundaryConfirmed   BoundaryStatus = "confirmed"
)

type BoundaryCandidateKind string

const (
	BoundaryCandidateStructuredSurprise BoundaryCandidateKind = "structured_surprise"
	BoundaryCandidateObjective          BoundaryCandidateKind = "objective"
)

type BoundaryCandidateState struct {
	CandidatePhaseKind *PhaseKind                             `json:"candidate_phase_kind"`
	CandidateWatermark uint64                                 `json:"candidate_watermark"`
	EvidenceRefs       codec.NonNilSlice[SourceObservationID] `json:"evidence_refs"`
	Kind               BoundaryCandidateKind                  `json:"kind"`
	RefinementProgress uint8                                  `json:"refinement_progress"`
}

func (b BoundaryCandidateState) Validate() error {
	if b.CandidateWatermark == 0 || len(b.EvidenceRefs) == 0 || len(b.EvidenceRefs) > MaxEpisodeRefs ||
		!strictlySortedStrings(b.EvidenceRefs) || b.RefinementProgress > 8 {
		return NewError(ErrorInvalidInput, "invalid boundary candidate state")
	}
	for _, id := range b.EvidenceRefs {
		if err := id.Validate(); err != nil {
			return err
		}
	}
	return nil
}

type PendingDeltaStats struct {
	SelectedTokenCount   uint32 `json:"selected_token_count"`
	MeaningfulBurstCount uint32 `json:"meaningful_burst_count"`
	HighValueSignalCount uint32 `json:"high_value_signal_count"`
}

type PendingSemanticInterval struct {
	AfterWatermark   uint64 `json:"after_watermark"`
	ThroughWatermark uint64 `json:"through_watermark"`
}

func (p PendingSemanticInterval) Validate() error {
	if p.AfterWatermark >= p.ThroughWatermark {
		return NewError(ErrorInvalidInput, "pending semantic interval after_watermark must be < through_watermark")
	}
	return nil
}

type CoverageLevel string

const (
	CoverageFull    CoverageLevel = "full"
	CoveragePartial CoverageLevel = "partial"
	CoverageOpaque  CoverageLevel = "opaque"
)

type CaptureSummary struct {
	MinimumCoverageLevel    CoverageLevel             `json:"minimum_coverage_level"`
	SourceCoverageStates    codec.NonNilSlice[string] `json:"source_coverage_states"`
	PairingIntegrityStates  codec.NonNilSlice[string] `json:"pairing_integrity_states"`
	PayloadIntegrityStates  codec.NonNilSlice[string] `json:"payload_integrity_states"`
	OrderingIntegrityStates codec.NonNilSlice[string] `json:"ordering_integrity_states"`
	ReasoningVisibility     codec.NonNilSlice[string] `json:"reasoning_visibility"`
}

func DefaultCaptureSummary() CaptureSummary {
	return CaptureSummary{
		MinimumCoverageLevel:    CoverageOpaque,
		SourceCoverageStates:    codec.NonNilSlice[string]{"unavailable"},
		PairingIntegrityStates:  codec.NonNilSlice[string]{"unavailable"},
		PayloadIntegrityStates:  codec.NonNilSlice[string]{"unavailable"},
		OrderingIntegrityStates: codec.NonNilSlice[string]{"unavailable"},
		ReasoningVisibility:     codec.NonNilSlice[string]{},
	}
}

func (c CaptureSummary) Validate() error {
	for _, list := range [][]string{
		c.SourceCoverageStates, c.PairingIntegrityStates,
		c.PayloadIntegrityStates, c.OrderingIntegrityStates,
	} {
		if len(list) == 0 || len(list) > MaxEpisodeRefs || !strictlySortedStrings(list) {
			return NewError(ErrorInvalidInput, "invalid capture summary states")
		}
	}
	if len(c.ReasoningVisibility) > MaxEpisodeRefs || !strictlySortedStrings(c.ReasoningVisibility) {
		return NewError(ErrorInvalidInput, "invalid capture summary reasoning_visibility")
	}
	return nil
}

type WorkEpisode struct {
	EpisodeID                      WorkEpisodeID                              `json:"episode_id"`
	RevisionID                     RevisionID                                 `json:"revision_id"`
	PredecessorRevisionID          *RevisionID                                `json:"predecessor_revision_id"`
	RevisionGeneration             uint64                                     `json:"revision_generation"`
	TaskID                         TaskID                                     `json:"task_id"`
	WorkstreamID                   WorkstreamID                               `json:"workstream_id"`
	RepositoryInstanceID           *RepositoryID                              `json:"repository_instance_id"`
	WorktreeInstanceID             *WorktreeID                                `json:"worktree_instance_id"`
	PhaseContract                  PhaseContract                              `json:"phase_contract"`
	LifecycleStatus                EpisodeLifecycle                           `json:"lifecycle_status"`
	BoundaryStatus                 BoundaryStatus                             `json:"boundary_status"`
	SourceWatermark                uint64                                     `json:"source_watermark"`
	SemanticWatermark              uint64                                     `json:"semantic_watermark"`
	ConfirmationWatermark          uint64                                     `json:"confirmation_watermark"`
	CaptureWatermark               uint64                                     `json:"capture_watermark"`
	EntryWorktreeSnapshotID        *WorktreeSnapshotID                        `json:"entry_worktree_snapshot_id"`
	ExitWorktreeSnapshotID         *WorktreeSnapshotID                        `json:"exit_worktree_snapshot_id"`
	SessionIDs                     codec.NonNilSlice[string]                  `json:"session_ids"`
	ExecutionLaneIDs               codec.NonNilSlice[ExecutionLaneID]         `json:"execution_lane_ids"`
	AttemptIDs                     codec.NonNilSlice[AttemptID]               `json:"attempt_ids"`
	CompetingAttemptGroupIDs       codec.NonNilSlice[CompetingAttemptGroupID] `json:"competing_attempt_group_ids"`
	OperationBurstRefs             codec.NonNilSlice[OperationBurstID]        `json:"operation_burst_refs"`
	WorktreeTransitionRefs         codec.NonNilSlice[WorktreeTransitionID]    `json:"worktree_transition_refs"`
	FailedAttemptIDs               codec.NonNilSlice[AttemptID]               `json:"failed_attempt_ids"`
	InterruptedAttemptIDs          codec.NonNilSlice[AttemptID]               `json:"interrupted_attempt_ids"`
	ReturnedButUnselectedAttemptID codec.NonNilSlice[AttemptID]               `json:"returned_but_unselected_attempt_ids"`
	SelectedAttemptIDs             codec.NonNilSlice[AttemptID]               `json:"selected_attempt_ids"`
	FailureRefs                    codec.NonNilSlice[string]                  `json:"failure_refs"`
	InterruptionRefs               codec.NonNilSlice[string]                  `json:"interruption_refs"`
	CompletedOutcomeRefs           codec.NonNilSlice[string]                  `json:"completed_outcome_refs"`
	SelectedOutcomeRefs            codec.NonNilSlice[string]                  `json:"selected_outcome_refs"`
	VerificationRefs               codec.NonNilSlice[string]                  `json:"verification_refs"`
	OpenLoops                      codec.NonNilSlice[string]                  `json:"open_loops"`
	CheckpointRefs                 codec.NonNilSlice[string]                  `json:"checkpoint_refs"`
	CaptureReceiptRevisionIDs      codec.NonNilSlice[CaptureReceiptID]        `json:"capture_receipt_revision_ids"`
	CaptureGapRefs                 codec.NonNilSlice[string]                  `json:"capture_gap_refs"`
	CaptureOutageRefs              codec.NonNilSlice[CaptureOutageIntervalID] `json:"capture_outage_refs"`
	PendingDeltaStats              PendingDeltaStats                          `json:"pending_delta_stats"`
	PendingSemanticDelta           *PendingSemanticInterval                   `json:"pending_semantic_delta"`
	BoundaryCandidate              *BoundaryCandidateState                    `json:"boundary_candidate"`
	CaptureSummary                 CaptureSummary                             `json:"capture_summary"`
	SegmentationCorrectionRefs     codec.NonNilSlice[RevisionID]              `json:"segmentation_correction_refs"`
	WorkArtifactRefs               codec.NonNilSlice[WorkArtifactID]          `json:"work_artifact_refs"`
	SemanticDigestRefs             codec.NonNilSlice[string]                  `json:"semantic_digest_refs"`
	SourceObservationRefs          codec.NonNilSlice[SourceObservationID]     `json:"source_observation_refs,omitempty"`
}

func (e WorkEpisode) Validate() error {
	if err := e.EpisodeID.Validate(); err != nil {
		return err
	}
	if err := e.RevisionID.Validate(); err != nil {
		return err
	}
	if err := e.TaskID.Validate(); err != nil {
		return err
	}
	if err := e.WorkstreamID.Validate(); err != nil {
		return err
	}
	if err := e.PhaseContract.Validate(); err != nil {
		return err
	}
	if err := e.CaptureSummary.Validate(); err != nil {
		return err
	}
	if e.RevisionGeneration == 0 || e.SourceWatermark == 0 ||
		(e.RevisionGeneration == 1) != (e.PredecessorRevisionID == nil) ||
		e.SemanticWatermark > e.SourceWatermark ||
		e.ConfirmationWatermark > e.SourceWatermark ||
		e.CaptureWatermark > e.SourceWatermark {
		return NewError(ErrorInvalidInput, "invalid episode watermarks or revision generation")
	}
	if e.PendingSemanticDelta != nil {
		if err := e.PendingSemanticDelta.Validate(); err != nil {
			return err
		}
		if e.PendingSemanticDelta.AfterWatermark != e.SemanticWatermark ||
			e.PendingSemanticDelta.ThroughWatermark != e.SourceWatermark {
			return NewError(ErrorInvalidInput, "pending_semantic_delta watermark mismatch")
		}
	} else if e.SemanticWatermark != e.SourceWatermark {
		return NewError(ErrorInvalidInput, "missing pending_semantic_delta when semantic_watermark < source_watermark")
	}
	if (e.BoundaryStatus == BoundaryCandidate) != (e.BoundaryCandidate != nil) {
		return NewError(ErrorInvalidInput, "boundary_candidate must be set iff boundary_status == candidate")
	}
	if e.BoundaryCandidate != nil {
		if err := e.BoundaryCandidate.Validate(); err != nil || e.BoundaryCandidate.CandidateWatermark > e.SourceWatermark {
			return NewError(ErrorInvalidInput, "invalid boundary_candidate")
		}
	}
	if len(e.WorkArtifactRefs) != 0 {
		return NewError(ErrorInvalidInput, "episode work_artifact_refs must be empty")
	}
	if len(e.SourceObservationRefs) > MaxSourceObservationRefs || !strictlySortedStrings(e.SourceObservationRefs) {
		return NewError(ErrorInvalidInput, "episode source_observation_refs exceeds 2048 or is not strictly sorted unique")
	}
	for _, obsID := range e.SourceObservationRefs {
		if err := obsID.Validate(); err != nil {
			return err
		}
	}
	if !strictlySortedStrings(e.OperationBurstRefs) || !strictlySortedStrings(e.CheckpointRefs) {
		return NewError(ErrorInvalidInput, "episode burst/checkpoint refs must be strictly sorted unique")
	}
	for _, list := range [][]string{
		e.SessionIDs, e.FailureRefs, e.InterruptionRefs, e.CompletedOutcomeRefs,
		e.SelectedOutcomeRefs, e.VerificationRefs, e.OpenLoops, e.SemanticDigestRefs, e.CaptureGapRefs,
	} {
		if len(list) > MaxEpisodeRefs || !strictlySortedStrings(list) {
			return NewError(ErrorInvalidInput, "episode string ref list exceeds 64 or is not strictly sorted unique")
		}
		for _, item := range list {
			if !validTrimmedText(item, MaxEpisodeTextBytes) {
				return NewError(ErrorInvalidInput, "invalid episode text ref")
			}
		}
	}
	if e.LifecycleStatus == EpisodeOpen && (e.BoundaryStatus == BoundaryConfirmed || e.ExitWorktreeSnapshotID != nil) {
		return NewError(ErrorInvalidInput, "open episode cannot have confirmed boundary or exit snapshot")
	}
	if e.LifecycleStatus != EpisodeOpen && e.BoundaryStatus != BoundaryConfirmed {
		return NewError(ErrorInvalidInput, "closed/superseded episode requires confirmed boundary")
	}
	if (e.BoundaryStatus == BoundaryConfirmed) != (e.ConfirmationWatermark > 0) {
		return NewError(ErrorInvalidInput, "confirmation_watermark must be > 0 iff boundary is confirmed")
	}
	return nil
}
