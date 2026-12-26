package model

import (
	"slices"

	"evertrace/internal/canonical"
	"evertrace/internal/codec"
)

const (
	EpisodeAlgorithmRevision uint32 = 1
	SingleHopSchemaVersion   uint32 = 2

	MaxEpisodeRefs           = 64
	MaxSourceObservationRefs = 2048 // Raised from 256 in Rust work/episode.rs:20!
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

// --- SemanticDigest v2 ---

type SemanticDigestTrigger string

const (
	DigestTriggerPhaseTransition    SemanticDigestTrigger = "phase_transition"
	DigestTriggerStrategyPivot      SemanticDigestTrigger = "strategy_pivot"
	DigestTriggerVerifierTransition SemanticDigestTrigger = "verifier_transition"
	DigestTriggerAdoptedDecision    SemanticDigestTrigger = "adopted_decision"
	DigestTriggerExperimentTerminal SemanticDigestTrigger = "experiment_terminal"
	DigestTriggerBudgetBackstop     SemanticDigestTrigger = "budget_backstop"
	DigestTriggerEpisodeFinal       SemanticDigestTrigger = "episode_finalization"
	DigestTriggerSourceMessages     SemanticDigestTrigger = "source_messages"
)

type SemanticDigestStatus string

const (
	DigestStatusDeterministicOnly SemanticDigestStatus = "deterministic_only"
	DigestStatusLLMEnriched       SemanticDigestStatus = "llm_enriched"
	DigestStatusRejectedInvalid   SemanticDigestStatus = "rejected_invalid"
)

type SemanticCompleteness string

const (
	CompletenessComplete SemanticCompleteness = "complete"
	CompletenessPartial  SemanticCompleteness = "partial"
	CompletenessUnknown  SemanticCompleteness = "unknown"
)

type SemanticSourceTarget struct {
	SourceInstanceID string       `json:"source_instance_id"`
	SourceRevision   string       `json:"source_revision"`
	RepositoryID     RepositoryID `json:"repository_id"`
	WorktreeID       WorktreeID   `json:"worktree_id"`
}

func (t SemanticSourceTarget) Validate() error {
	if !validBoundedText(t.SourceInstanceID, MaxSourceIdentityBytes) ||
		!validBoundedText(t.SourceRevision, MaxSourceIdentityBytes) {
		return NewError(ErrorInvalidInput, "invalid semantic source target")
	}
	if err := t.RepositoryID.Validate(); err != nil {
		return err
	}
	return t.WorktreeID.Validate()
}

type SemanticStructuredDelta struct {
	Label      string                    `json:"label"`
	Value      string                    `json:"value"`
	DirectRefs codec.NonNilSlice[string] `json:"direct_refs,omitempty"`
}

func (d SemanticStructuredDelta) Validate() error {
	if !validTrimmedText(d.Label, MaxDigestTextBytes) ||
		!validMultilineText(d.Value, MaxDeltaValueTextBytes) ||
		!validDigestRefs(d.DirectRefs, true) {
		return NewError(ErrorInvalidInput, "invalid semantic structured delta")
	}
	return nil
}

type SemanticOmission struct {
	Category   string                    `json:"category"`
	Reason     string                    `json:"reason"`
	DirectRefs codec.NonNilSlice[string] `json:"direct_refs,omitempty"`
}

func (o SemanticOmission) Validate() error {
	if !validTrimmedText(o.Category, MaxDigestTextBytes) ||
		!validTrimmedText(o.Reason, MaxDigestTextBytes) ||
		!validDigestRefs(o.DirectRefs, true) {
		return NewError(ErrorInvalidInput, "invalid semantic omission")
	}
	return nil
}

type SemanticCandidateKind string

const (
	CandidateKindScenarioPatch     SemanticCandidateKind = "scenario_patch"
	CandidateKindAtomProposal      SemanticCandidateKind = "atom_proposal"
	CandidateKindProcedureProposal SemanticCandidateKind = "procedure_proposal"
)

type SemanticCandidate struct {
	Kind             SemanticCandidateKind     `json:"kind"`
	TargetAtomID     *AtomID                   `json:"target_atom_id,omitempty"`
	TargetProcID     *ProcedureID              `json:"target_procedure_id,omitempty"`
	BaseRevisionID   *RevisionID               `json:"base_revision_id,omitempty"`
	AtomPayload      *AtomProposalPayload      `json:"atom_payload,omitempty"`
	ProcedurePayload *ProcedureProposalPayload `json:"procedure_payload,omitempty"`
}

func (c SemanticCandidate) Validate() error {
	switch c.Kind {
	case CandidateKindAtomProposal:
		if c.AtomPayload == nil {
			return NewError(ErrorInvalidInput, "atom_proposal candidate requires payload")
		}
		if err := c.AtomPayload.Validate(); err != nil {
			return err
		}
		if c.AtomPayload.Operation == ProposalOpCreate && (c.TargetAtomID != nil || c.BaseRevisionID != nil) {
			return NewError(ErrorInvalidInput, "create atom candidate must not set target or base")
		}
		if c.AtomPayload.Operation != ProposalOpCreate && (c.TargetAtomID == nil || c.BaseRevisionID == nil) {
			return NewError(ErrorInvalidInput, "non-create atom candidate requires target and base")
		}
		return nil
	case CandidateKindProcedureProposal:
		if c.ProcedurePayload == nil {
			return NewError(ErrorInvalidInput, "procedure_proposal candidate requires payload")
		}
		if err := c.ProcedurePayload.Validate(); err != nil {
			return err
		}
		if c.ProcedurePayload.Operation == ProposalOpCreate && (c.TargetProcID != nil || c.BaseRevisionID != nil) {
			return NewError(ErrorInvalidInput, "create procedure candidate must not set target or base")
		}
		if c.ProcedurePayload.Operation != ProposalOpCreate && (c.TargetProcID == nil || c.BaseRevisionID == nil) {
			return NewError(ErrorInvalidInput, "non-create procedure candidate requires target and base")
		}
		return nil
	case CandidateKindScenarioPatch:
		return nil
	default:
		return NewError(ErrorInvalidInput, "unknown semantic candidate kind")
	}
}

type SemanticDigestApplication struct {
	ProgressDelta     codec.NonNilSlice[SemanticStructuredDelta] `json:"progress_delta"`
	DecisionDelta     codec.NonNilSlice[SemanticStructuredDelta] `json:"decision_delta"`
	FailedRoutes      codec.NonNilSlice[SemanticStructuredDelta] `json:"failed_routes"`
	ResolvedItems     codec.NonNilSlice[SemanticStructuredDelta] `json:"resolved_items"`
	OpenLoops         codec.NonNilSlice[SemanticStructuredDelta] `json:"open_loops"`
	OutcomeDelta      codec.NonNilSlice[SemanticStructuredDelta] `json:"outcome_delta"`
	Omissions         codec.NonNilSlice[SemanticOmission]        `json:"omissions"`
	Candidates        codec.NonNilSlice[SemanticCandidate]       `json:"candidates"`
	Completeness      SemanticCompleteness                       `json:"completeness"`
	Approach          *string                                    `json:"approach,omitempty"`
	KeyInsight        *string                                    `json:"key_insight,omitempty"`
	OutcomeScore      *uint8                                     `json:"outcome_score,omitempty"`
	HasExploration    *bool                                      `json:"has_exploration,omitempty"`
	HasUserCorrection *bool                                      `json:"has_user_correction,omitempty"`
}

func (a SemanticDigestApplication) Validate() error {
	for _, list := range [][]SemanticStructuredDelta{
		a.ProgressDelta, a.DecisionDelta, a.FailedRoutes,
		a.ResolvedItems, a.OpenLoops, a.OutcomeDelta,
	} {
		if len(list) > MaxDigestItems {
			return NewError(ErrorInvalidInput, "digest delta list exceeds 64 items")
		}
		for _, item := range list {
			if err := item.Validate(); err != nil {
				return err
			}
		}
	}
	if len(a.Omissions) > MaxDigestItems || len(a.Candidates) > 8 {
		return NewError(ErrorInvalidInput, "digest omissions or candidates exceed limit")
	}
	for _, o := range a.Omissions {
		if err := o.Validate(); err != nil {
			return err
		}
	}
	for _, c := range a.Candidates {
		if err := c.Validate(); err != nil {
			return err
		}
	}
	if a.Approach != nil && !validMultilineText(*a.Approach, MaxApproachTextBytes) {
		return NewError(ErrorInvalidInput, "digest approach exceeds 16 KiB or invalid")
	}
	if a.KeyInsight != nil && !validMultilineText(*a.KeyInsight, MaxDigestTextBytes) {
		return NewError(ErrorInvalidInput, "digest key_insight invalid")
	}
	if a.OutcomeScore != nil && *a.OutcomeScore > 100 {
		return NewError(ErrorInvalidInput, "digest outcome_score must be <= 100")
	}
	return nil
}

type SemanticDigest struct {
	SemanticDigestID             SemanticDigestID          `json:"semantic_digest_id"`
	EpisodeID                    *WorkEpisodeID            `json:"episode_id,omitempty"`
	EpisodeRevisionID            *RevisionID               `json:"episode_revision_id,omitempty"`
	TaskID                       *TaskID                   `json:"task_id,omitempty"`
	RepositoryID                 *RepositoryID             `json:"repository_id"`
	WorktreeID                   *WorktreeID               `json:"worktree_id"`
	FromWatermark                uint64                    `json:"from_watermark"`
	ToWatermark                  uint64                    `json:"to_watermark"`
	EpisodeSourceWatermark       *uint64                   `json:"episode_source_watermark,omitempty"`
	EpisodeConfirmationWatermark *uint64                   `json:"episode_confirmation_watermark,omitempty"`
	Trigger                      SemanticDigestTrigger     `json:"trigger"`
	SelectedDirectRefs           codec.NonNilSlice[string] `json:"selected_direct_refs"`
	Application                  SemanticDigestApplication `json:"application"`
	ModelID                      string                    `json:"model_id"`
	PromptHash                   [32]byte                  `json:"prompt_hash"`
	SchemaVersion                uint32                    `json:"schema_version"`
	AlgorithmRevision            string                    `json:"algorithm_revision"`
	EffectiveConfigHash          [32]byte                  `json:"effective_config_hash"`
	JobFingerprint               [32]byte                  `json:"job_fingerprint"`
	Status                       SemanticDigestStatus      `json:"status"`
	CreatedAtUS                  int64                     `json:"created_at_us"`
	SourceTarget                 *SemanticSourceTarget     `json:"source_target,omitempty"`
}

func (d SemanticDigest) RecomputeJobFingerprint() ([32]byte, error) {
	if d.SourceTarget != nil {
		return SourceJobFingerprint(*d.SourceTarget, d.FromWatermark, d.ToWatermark, d.SelectedDirectRefs,
			d.ModelID, d.PromptHash, d.SchemaVersion, d.AlgorithmRevision, d.EffectiveConfigHash)
	}
	if d.EpisodeID == nil || d.EpisodeRevisionID == nil {
		return [32]byte{}, NewError(ErrorInvalidInput, "episode digest requires episode_id and episode_revision_id")
	}
	return JobFingerprint(*d.EpisodeID, *d.EpisodeRevisionID, d.FromWatermark, d.ToWatermark, d.SelectedDirectRefs,
		d.ModelID, d.PromptHash, d.SchemaVersion, d.AlgorithmRevision, d.EffectiveConfigHash)
}

func (d SemanticDigest) Validate() error {
	if err := d.SemanticDigestID.Validate(); err != nil {
		return err
	}
	if err := d.Application.Validate(); err != nil {
		return err
	}
	if d.SourceTarget != nil {
		if err := d.SourceTarget.Validate(); err != nil {
			return err
		}
		if d.EpisodeID != nil || d.EpisodeRevisionID != nil || d.TaskID != nil ||
			d.EpisodeSourceWatermark != nil || d.EpisodeConfirmationWatermark != nil ||
			d.RepositoryID == nil || *d.RepositoryID != d.SourceTarget.RepositoryID ||
			d.WorktreeID == nil || *d.WorktreeID != d.SourceTarget.WorktreeID ||
			d.Trigger != DigestTriggerSourceMessages || len(d.Application.Candidates) != 0 {
			return NewError(ErrorInvalidInput, "invalid source semantic digest")
		}
	} else {
		if d.EpisodeID == nil || d.EpisodeRevisionID == nil || d.TaskID == nil ||
			d.EpisodeSourceWatermark == nil || *d.EpisodeSourceWatermark != d.ToWatermark ||
			d.EpisodeConfirmationWatermark == nil || *d.EpisodeConfirmationWatermark > d.ToWatermark ||
			d.Trigger == DigestTriggerSourceMessages {
			return NewError(ErrorInvalidInput, "invalid episode semantic digest")
		}
	}
	if d.FromWatermark >= d.ToWatermark ||
		(d.WorktreeID != nil && d.RepositoryID == nil) ||
		!validDigestRefs(d.SelectedDirectRefs, false) ||
		!validTrimmedText(d.ModelID, MaxDigestTextBytes) ||
		!validTrimmedText(d.AlgorithmRevision, MaxDigestTextBytes) ||
		d.SchemaVersion == 0 || d.CreatedAtUS < 0 ||
		(d.Status == DigestStatusLLMEnriched && d.Application.Completeness == CompletenessUnknown) {
		return NewError(ErrorInvalidInput, "invalid semantic digest fields")
	}
	selectedSet := make(map[string]struct{}, len(d.SelectedDirectRefs))
	for _, r := range d.SelectedDirectRefs {
		selectedSet[r] = struct{}{}
	}
	for _, list := range [][]SemanticStructuredDelta{
		d.Application.ProgressDelta, d.Application.DecisionDelta, d.Application.FailedRoutes,
		d.Application.ResolvedItems, d.Application.OpenLoops, d.Application.OutcomeDelta,
	} {
		for _, item := range list {
			for _, ref := range item.DirectRefs {
				if _, ok := selectedSet[ref]; !ok {
					return NewError(ErrorInvalidInput, "digest delta direct_ref not in selected_direct_refs")
				}
			}
		}
	}
	for _, o := range d.Application.Omissions {
		for _, ref := range o.DirectRefs {
			if _, ok := selectedSet[ref]; !ok {
				return NewError(ErrorInvalidInput, "digest omission direct_ref not in selected_direct_refs")
			}
		}
	}
	fp, err := d.RecomputeJobFingerprint()
	if err != nil || fp != d.JobFingerprint {
		return NewError(ErrorInvalidInput, "semantic digest job_fingerprint mismatch")
	}
	return nil
}

func JobFingerprint(
	episodeID WorkEpisodeID,
	episodeRevisionID RevisionID,
	fromWatermark, toWatermark uint64,
	selectedDirectRefs []string,
	modelID string,
	promptHash [32]byte,
	schemaVersion uint32,
	algorithmRevision string,
	effectiveConfigHash [32]byte,
) ([32]byte, error) {
	return canonical.SHA256("evertrace.semantic_derivation.job", 1, canonical.Seq(
		canonical.String(episodeID.String()),
		canonical.String(episodeRevisionID.String()),
		canonical.Uint64(fromWatermark),
		canonical.Uint64(toWatermark),
		canonicalStringSeq(selectedDirectRefs),
		canonical.String(modelID),
		canonical.Bytes(promptHash[:]),
		canonical.Uint64(uint64(schemaVersion)),
		canonical.String(algorithmRevision),
		canonical.Bytes(effectiveConfigHash[:]),
	))
}

func SourceJobFingerprint(
	source SemanticSourceTarget,
	afterSeq, throughSeq uint64,
	selectedDirectRefs []string,
	modelID string,
	promptHash [32]byte,
	schemaVersion uint32,
	algorithmRevision string,
	effectiveConfigHash [32]byte,
) ([32]byte, error) {
	if err := source.Validate(); err != nil {
		return [32]byte{}, err
	}
	return canonical.SHA256("evertrace.semantic_derivation.source_job", 1, canonical.Seq(
		canonical.String(source.SourceInstanceID),
		canonical.String(source.SourceRevision),
		canonical.String(source.RepositoryID.String()),
		canonical.String(source.WorktreeID.String()),
		canonical.Uint64(afterSeq),
		canonical.Uint64(throughSeq),
		canonicalStringSeq(selectedDirectRefs),
		canonical.String(modelID),
		canonical.Bytes(promptHash[:]),
		canonical.Uint64(uint64(schemaVersion)),
		canonical.String(algorithmRevision),
		canonical.Bytes(effectiveConfigHash[:]),
	))
}

type DerivationRunStatus string

const (
	DerivationPlannerNotAdmitted  DerivationRunStatus = "planner_not_admitted"
	DerivationBudgetExhausted     DerivationRunStatus = "budget_exhausted"
	DerivationProviderUnavailable DerivationRunStatus = "provider_unavailable"
	DerivationProviderFailed      DerivationRunStatus = "provider_failed"
	DerivationSchemaRejected      DerivationRunStatus = "schema_rejected"
	DerivationSucceeded           DerivationRunStatus = "succeeded"
)

type DerivationQuotaUsage struct {
	InputTokens  uint64 `json:"input_tokens"`
	OutputTokens uint64 `json:"output_tokens"`
	Calls        uint32 `json:"calls"`
	WallTimeUS   uint64 `json:"wall_time_us"`
}

// IsZero reports whether all four quota counters are zero.
func (u DerivationQuotaUsage) IsZero() bool {
	return u.InputTokens == 0 && u.OutputTokens == 0 && u.Calls == 0 && u.WallTimeUS == 0
}

type SemanticDerivationRun struct {
	DerivationRunID     SemanticDerivationRunID   `json:"derivation_run_id"`
	EpisodeID           *WorkEpisodeID            `json:"episode_id,omitempty"`
	EpisodeRevisionID   *RevisionID               `json:"episode_revision_id,omitempty"`
	FromWatermark       uint64                    `json:"from_watermark"`
	ToWatermark         uint64                    `json:"to_watermark"`
	SelectedDirectRefs  codec.NonNilSlice[string] `json:"selected_direct_refs"`
	JobFingerprint      [32]byte                  `json:"job_fingerprint"`
	Status              DerivationRunStatus       `json:"status"`
	QuotaUsage          DerivationQuotaUsage      `json:"quota_usage"`
	ModelID             string                    `json:"model_id"`
	PromptHash          [32]byte                  `json:"prompt_hash"`
	SchemaVersion       uint32                    `json:"schema_version"`
	AlgorithmRevision   string                    `json:"algorithm_revision"`
	EffectiveConfigHash [32]byte                  `json:"effective_config_hash"`
	CreatedAtUS         int64                     `json:"created_at_us"`
	SourceTarget        *SemanticSourceTarget     `json:"source_target,omitempty"`
}

func (r SemanticDerivationRun) RecomputeJobFingerprint() ([32]byte, error) {
	if r.SourceTarget != nil {
		return SourceJobFingerprint(*r.SourceTarget, r.FromWatermark, r.ToWatermark, r.SelectedDirectRefs,
			r.ModelID, r.PromptHash, r.SchemaVersion, r.AlgorithmRevision, r.EffectiveConfigHash)
	}
	if r.EpisodeID == nil || r.EpisodeRevisionID == nil {
		return [32]byte{}, NewError(ErrorInvalidInput, "episode derivation run requires episode_id and episode_revision_id")
	}
	return JobFingerprint(*r.EpisodeID, *r.EpisodeRevisionID, r.FromWatermark, r.ToWatermark, r.SelectedDirectRefs,
		r.ModelID, r.PromptHash, r.SchemaVersion, r.AlgorithmRevision, r.EffectiveConfigHash)
}

func (r SemanticDerivationRun) Validate() error {
	if err := r.DerivationRunID.Validate(); err != nil {
		return err
	}
	if r.SourceTarget != nil {
		if r.EpisodeID != nil || r.EpisodeRevisionID != nil {
			return NewError(ErrorInvalidInput, "source derivation run must not set episode IDs")
		}
		if err := r.SourceTarget.Validate(); err != nil {
			return err
		}
	} else if r.EpisodeID == nil || r.EpisodeRevisionID == nil {
		return NewError(ErrorInvalidInput, "episode derivation run requires episode IDs")
	}
	if r.FromWatermark >= r.ToWatermark ||
		!validDigestRefs(r.SelectedDirectRefs, false) ||
		!validTrimmedText(r.ModelID, MaxDigestTextBytes) ||
		!validTrimmedText(r.AlgorithmRevision, MaxDigestTextBytes) ||
		r.SchemaVersion == 0 || r.CreatedAtUS < 0 ||
		r.QuotaUsage.Calls > MaxDerivationCalls ||
		(r.Status == DerivationSucceeded && (r.QuotaUsage.Calls == 0 || r.QuotaUsage.WallTimeUS == 0)) {
		return NewError(ErrorInvalidInput, "invalid semantic derivation run")
	}
	fp, err := r.RecomputeJobFingerprint()
	if err != nil || fp != r.JobFingerprint {
		return NewError(ErrorInvalidInput, "derivation run job_fingerprint mismatch")
	}
	return nil
}

func validDigestRefs(vals []string, allowEmpty bool) bool {
	if (!allowEmpty && len(vals) == 0) || len(vals) > MaxSelectedDirectRefs || !strictlySortedStrings(vals) {
		return false
	}
	for _, s := range vals {
		if !validTrimmedText(s, MaxDigestTextBytes) {
			return false
		}
	}
	return true
}
