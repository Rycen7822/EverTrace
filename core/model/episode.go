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
	BoundaryConfirmed   BoundaryStatus = "confirmed"
)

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

type WorkEpisode struct {
	EpisodeID             WorkEpisodeID                          `json:"episode_id"`
	RevisionID            RevisionID                             `json:"revision_id"`
	PredecessorRevisionID *RevisionID                            `json:"predecessor_revision_id"`
	RevisionGeneration    uint64                                 `json:"revision_generation"`
	TaskID                TaskID                                 `json:"task_id"`
	WorkstreamID          WorkstreamID                           `json:"workstream_id"`
	RepositoryInstanceID  *RepositoryID                          `json:"repository_instance_id"`
	WorktreeInstanceID    *WorktreeID                            `json:"worktree_instance_id"`
	PhaseContract         PhaseContract                          `json:"phase_contract"`
	LifecycleStatus       EpisodeLifecycle                       `json:"lifecycle_status"`
	BoundaryStatus        BoundaryStatus                         `json:"boundary_status"`
	SourceWatermark       uint64                                 `json:"source_watermark"`
	SemanticWatermark     uint64                                 `json:"semantic_watermark"`
	ConfirmationWatermark uint64                                 `json:"confirmation_watermark"`
	SessionIDs            codec.NonNilSlice[string]              `json:"session_ids"`
	OpenLoops             codec.NonNilSlice[string]              `json:"open_loops"`
	PendingSemanticDelta  *PendingSemanticInterval               `json:"pending_semantic_delta"`
	SemanticDigestRefs    codec.NonNilSlice[string]              `json:"semantic_digest_refs"`
	SourceObservationRefs codec.NonNilSlice[SourceObservationID] `json:"source_observation_refs,omitempty"`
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
	if e.RevisionGeneration == 0 || e.SourceWatermark == 0 ||
		(e.RevisionGeneration == 1) != (e.PredecessorRevisionID == nil) ||
		e.SemanticWatermark > e.SourceWatermark ||
		e.ConfirmationWatermark > e.SourceWatermark {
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
	if len(e.SourceObservationRefs) > MaxSourceObservationRefs || !strictlySortedStrings(e.SourceObservationRefs) {
		return NewError(ErrorInvalidInput, "episode source_observation_refs exceeds 2048 or is not strictly sorted unique")
	}
	for _, obsID := range e.SourceObservationRefs {
		if err := obsID.Validate(); err != nil {
			return err
		}
	}
	for _, list := range [][]string{e.SessionIDs, e.OpenLoops, e.SemanticDigestRefs} {
		if len(list) > MaxEpisodeRefs || !strictlySortedStrings(list) {
			return NewError(ErrorInvalidInput, "episode string ref list exceeds 64 or is not strictly sorted unique")
		}
		for _, item := range list {
			if !validTrimmedText(item, MaxEpisodeTextBytes) {
				return NewError(ErrorInvalidInput, "invalid episode text ref")
			}
		}
	}
	if e.LifecycleStatus == EpisodeOpen && e.BoundaryStatus == BoundaryConfirmed {
		return NewError(ErrorInvalidInput, "open episode cannot have confirmed boundary")
	}
	if e.LifecycleStatus != EpisodeOpen && e.BoundaryStatus != BoundaryConfirmed {
		return NewError(ErrorInvalidInput, "closed/superseded episode requires confirmed boundary")
	}
	if (e.BoundaryStatus == BoundaryConfirmed) != (e.ConfirmationWatermark > 0) {
		return NewError(ErrorInvalidInput, "confirmation_watermark must be > 0 iff boundary is confirmed")
	}
	return nil
}
