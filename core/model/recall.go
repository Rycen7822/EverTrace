package model

import (
	"slices"

	"evertrace/core/canonical"
	"evertrace/core/codec"
)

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
