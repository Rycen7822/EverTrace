package governance

import "encoding/json"

// Lenient JSON payload mirrors shared across export.go and maintenance.go.
// IMPORTANT: These structs intentionally decode leniently via json.Unmarshal
// (NEVER codec.UnmarshalStrict) and preserve legacy alias fields
// (repository_id vs repository_instance_id, worktree_id vs worktree_instance_id,
// etc.) so historical and migrated SQLite rows never fail export or purge closure.

type govScopeJSON struct {
	Kind                 string `json:"kind"`
	TaskID               string `json:"task_id"`
	RepositoryInstanceID string `json:"repository_instance_id"`
	RepositoryID         string `json:"repository_id"`
	WorktreeInstanceID   string `json:"worktree_instance_id"`
	WorktreeID           string `json:"worktree_id"`
}

func (s govScopeJSON) toMaintScopeInfo() maintScopeInfo {
	repoID := s.RepositoryInstanceID
	if repoID == "" {
		repoID = s.RepositoryID
	}
	wtID := s.WorktreeInstanceID
	if wtID == "" {
		wtID = s.WorktreeID
	}
	return maintScopeInfo{
		kind:   s.Kind,
		repoID: repoID,
		wtID:   wtID,
		taskID: s.TaskID,
	}
}

type govCoreScopeJSON struct {
	Kind                 string `json:"kind"`
	ID                   string `json:"id"`
	RepositoryInstanceID string `json:"repository_instance_id"`
	RepositoryID         string `json:"repository_id"`
}

func (s govCoreScopeJSON) toMaintScopeInfo() maintScopeInfo {
	repoID := s.ID
	if repoID == "" {
		repoID = s.RepositoryInstanceID
	}
	if repoID == "" {
		repoID = s.RepositoryID
	}
	return maintScopeInfo{
		kind:   s.Kind,
		repoID: repoID,
	}
}

type govAtomDraftJSON struct {
	Scope govScopeJSON `json:"scope"`
	Value struct {
		CriticalRevisionRefs []string `json:"critical_revision_refs"`
	} `json:"value"`
	SourceObservationRefs   []string `json:"source_observation_refs"`
	EvidenceRefs            []string `json:"evidence_refs"`
	SupersedesRevisionRefs  []string `json:"supersedes_revision_refs"`
	SupportsRevisionRefs    []string `json:"supports_revision_refs"`
	ContradictsRevisionRefs []string `json:"contradicts_revision_refs"`
}

type govAtomPayloadJSON struct {
	ParentRevisionID *string `json:"parent_revision_id"`
	govAtomDraftJSON
	UserAuthorizationProvenance *struct {
		UserSourceObservationRef string `json:"user_source_observation_ref"`
	} `json:"user_authorization_provenance"`
	PolicyAuthorityProvenance *struct {
		HostResolvedScope govScopeJSON `json:"host_resolved_scope"`
	} `json:"policy_authority_provenance"`
}

type govProcedureDraftJSON struct {
	Scope               govScopeJSON `json:"scope"`
	EvidenceRefs        []string     `json:"evidence_refs"`
	SupportRevisionRefs []string     `json:"support_revision_refs"`
}

type govProcedurePayloadJSON struct {
	ParentRevisionID    *string               `json:"parent_revision_id"`
	Scope               govScopeJSON          `json:"scope"`
	Draft               govProcedureDraftJSON `json:"draft"`
	EvidenceRefs        []string              `json:"evidence_refs"`
	SupportRevisionRefs []string              `json:"support_revision_refs"`
}

type govAtomProposalJSON struct {
	Operation          string             `json:"operation"`
	Draft              *govAtomDraftJSON  `json:"draft"`
	MergedRevisionRefs []string           `json:"merged_revision_refs"`
	Drafts             []govAtomDraftJSON `json:"drafts"`
}

type govProcedureProposalJSON struct {
	Operation          string                 `json:"operation"`
	Draft              *govProcedureDraftJSON `json:"draft"`
	MergedRevisionRefs []string               `json:"merged_revision_refs"`
}

type govCoreMembershipPropJSON struct {
	Action                    string           `json:"action"`
	AtomRevisionID            string           `json:"atom_revision_id"`
	CurrentAtomRevisionID     string           `json:"current_atom_revision_id"`
	ReplacementAtomRevisionID string           `json:"replacement_atom_revision_id"`
	LeftAtomRevisionID        string           `json:"left_atom_revision_id"`
	RightAtomRevisionID       string           `json:"right_atom_revision_id"`
	ScopeIdentity             govCoreScopeJSON `json:"scope_identity"`
}

type govProposalPayloadJSON struct {
	TargetID         json.RawMessage `json:"target_id"`
	BaseRevisionID   *string         `json:"base_revision_id"`
	EvidenceRefs     []string        `json:"evidence_refs"`
	SourceCohortRefs []string        `json:"source_cohort_refs"`
	Payload          struct {
		Kind           string                     `json:"kind"`
		Value          json.RawMessage            `json:"value"`
		Atom           *govAtomProposalJSON       `json:"atom"`
		Procedure      *govProcedureProposalJSON  `json:"procedure"`
		CoreMembership *govCoreMembershipPropJSON `json:"core_membership"`
	} `json:"payload"`
	Acceptance *struct {
		AcceptedTarget struct {
			AtomID               string `json:"atom_id"`
			AtomRevisionID       string `json:"atom_revision_id"`
			CoreMembershipID     string `json:"core_membership_id"`
			MembershipRevisionID string `json:"membership_revision_id"`
			ProcedureID          string `json:"procedure_id"`
			ProcedureRevisionID  string `json:"procedure_revision_id"`
		} `json:"accepted_target"`
		AuthorityBasis struct {
			UserSourceObservationRef string   `json:"user_source_observation_ref"`
			AtomAcceptanceRevisionID string   `json:"atom_acceptance_revision_id"`
			SupportValidationRevID   string   `json:"support_validation_revision_id"`
			CorroboratingRefs        []string `json:"corroborating_refs"`
		} `json:"authority_basis"`
	} `json:"acceptance"`
}

func (p govProposalPayloadJSON) targetIDString() string {
	if len(p.TargetID) == 0 {
		return ""
	}
	var strID string
	if json.Unmarshal(p.TargetID, &strID) == nil {
		return strID
	}
	var objID struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(p.TargetID, &objID) == nil {
		return objID.ID
	}
	return ""
}

type govCoreMembershipPayloadJSON struct {
	AtomRevisionID                 string           `json:"atom_revision_id"`
	SupportContractRef             string           `json:"support_contract_ref"`
	AuthorizationRevisionRefs      []string         `json:"authorization_revision_refs"`
	SupersedesMembershipRevisionID *string          `json:"supersedes_membership_revision_id"`
	CreatedByAcceptanceRef         string           `json:"created_by_acceptance_ref"`
	ScopeIdentity                  govCoreScopeJSON `json:"scope_identity"`
}

type govSupportContractPayloadJSON struct {
	SuccessorRevisionOrMembershipRef string   `json:"successor_revision_or_membership_ref"`
	SupportRevisionRefs              []string `json:"support_revision_refs"`
	AuthorizationRevisionRefs        []string `json:"authorization_revision_refs"`
	PromotionProposalRevisionID      string   `json:"promotion_proposal_revision_id"`
	DependencyRefs                   []string `json:"dependency_refs"`
}

type govDigestDeltaJSON struct {
	DirectRefs []string `json:"direct_refs"`
}

type govDigestCandidateJSON struct {
	TargetAtomID     *string                   `json:"target_atom_id"`
	TargetProcID     *string                   `json:"target_procedure_id"`
	BaseRevisionID   *string                   `json:"base_revision_id"`
	AtomPayload      *govAtomProposalJSON      `json:"atom_payload"`
	ProcedurePayload *govProcedureProposalJSON `json:"procedure_payload"`
}

type govSemanticDigestPayloadJSON struct {
	EpisodeID             *string  `json:"episode_id"`
	EpisodeRevisionID     *string  `json:"episode_revision_id"`
	TaskID                *string  `json:"task_id"`
	RepositoryID          *string  `json:"repository_id"`
	WorktreeID            *string  `json:"worktree_id"`
	SelectedDirectRefs    []string `json:"selected_direct_refs"`
	SourceRecordRefs      []string `json:"source_record_refs"`
	SourceObservationRefs []string `json:"source_observation_refs"`
	SourceTarget          *struct {
		RepositoryID string `json:"repository_id"`
		WorktreeID   string `json:"worktree_id"`
	} `json:"source_target"`
	Application struct {
		ProgressDelta []govDigestDeltaJSON     `json:"progress_delta"`
		DecisionDelta []govDigestDeltaJSON     `json:"decision_delta"`
		FailedRoutes  []govDigestDeltaJSON     `json:"failed_routes"`
		ResolvedItems []govDigestDeltaJSON     `json:"resolved_items"`
		OpenLoops     []govDigestDeltaJSON     `json:"open_loops"`
		OutcomeDelta  []govDigestDeltaJSON     `json:"outcome_delta"`
		Omissions     []govDigestDeltaJSON     `json:"omissions"`
		Candidates    []govDigestCandidateJSON `json:"candidates"`
	} `json:"application"`
}

type govWorkEpisodePayloadJSON struct {
	TaskID                         string   `json:"task_id"`
	WorkstreamID                   string   `json:"workstream_id"`
	RepositoryInstanceID           *string  `json:"repository_instance_id"`
	RepositoryID                   *string  `json:"repository_id"`
	WorktreeInstanceID             *string  `json:"worktree_instance_id"`
	WorktreeID                     *string  `json:"worktree_id"`
	EntryWorktreeSnapshotID        *string  `json:"entry_worktree_snapshot_id"`
	ExitWorktreeSnapshotID         *string  `json:"exit_worktree_snapshot_id"`
	AttemptIDs                     []string `json:"attempt_ids"`
	FailedAttemptIDs               []string `json:"failed_attempt_ids"`
	InterruptedAttemptIDs          []string `json:"interrupted_attempt_ids"`
	ReturnedButUnselectedAttemptID []string `json:"returned_but_unselected_attempt_ids"`
	SelectedAttemptIDs             []string `json:"selected_attempt_ids"`
	FailureRefs                    []string `json:"failure_refs"`
	VerificationRefs               []string `json:"verification_refs"`
	CaptureReceiptRevisionIDs      []string `json:"capture_receipt_revision_ids"`
	OperationBurstRefs             []string `json:"operation_burst_refs"`
	WorkArtifactRefs               []string `json:"work_artifact_refs"`
	SemanticDigestRefs             []string `json:"semantic_digest_refs"`
	SourceObservationRefs          []string `json:"source_observation_refs"`
	PhaseContract                  struct {
		EntryConditions []string `json:"entry_conditions"`
	} `json:"phase_contract"`
	BoundaryCandidate *struct {
		EvidenceRefs []string `json:"evidence_refs"`
	} `json:"boundary_candidate"`
}

type govWorkstreamPayloadJSON struct {
	TaskID                  string   `json:"task_id"`
	RepositoryInstanceID    *string  `json:"repository_instance_id"`
	RepositoryID            *string  `json:"repository_id"`
	WorktreeInstanceID      *string  `json:"worktree_instance_id"`
	WorktreeID              *string  `json:"worktree_id"`
	ParentWorkstreamID      *string  `json:"parent_workstream_id"`
	DependencyWorkstreamIDs []string `json:"dependency_workstream_ids"`
	WorktreeLineageRefs     []string `json:"worktree_lineage_refs"`
}

type govTaskPayloadJSON struct {
	RequestRootRefs       []string `json:"request_root_refs"`
	EvidenceRefs          []string `json:"evidence_refs"`
	SourceObservationRefs []string `json:"source_observation_refs"`
}

type govWorkAttemptPayloadJSON struct {
	TaskID               string   `json:"task_id"`
	WorkstreamID         string   `json:"workstream_id"`
	EpisodeID            *string  `json:"episode_id"`
	RepositoryInstanceID *string  `json:"repository_instance_id"`
	RepositoryID         *string  `json:"repository_id"`
	WorktreeInstanceID   *string  `json:"worktree_instance_id"`
	WorktreeID           *string  `json:"worktree_id"`
	ResumesFromAttemptID *string  `json:"resumes_from_attempt_id"`
	EvidenceRefs         []string `json:"evidence_refs"`
	SourceObservationRef []string `json:"source_observation_refs"`
	ResultEvidenceIDs    []string `json:"result_evidence_ids"`
	WorkArtifactRefs     []string `json:"work_artifact_refs"`
}

type govWorkArtifactPayloadJSON struct {
	TaskID                *string  `json:"task_id"`
	EpisodeID             *string  `json:"episode_id"`
	AttemptID             *string  `json:"attempt_id"`
	RepositoryInstanceID  *string  `json:"repository_instance_id"`
	RepositoryID          *string  `json:"repository_id"`
	WorktreeInstanceID    *string  `json:"worktree_instance_id"`
	WorktreeID            *string  `json:"worktree_id"`
	SourceObservationRefs []string `json:"source_observation_refs"`
	EvidenceRefs          []string `json:"evidence_refs"`
}

type govSourcePayloadJSON struct {
	SourceObservationID  string  `json:"source_observation_id"`
	SourceReceiptRef     string  `json:"source_receipt_ref"`
	RepositoryInstanceID *string `json:"repository_instance_id"`
	RepositoryID         *string `json:"repository_id"`
	WorktreeInstanceID   *string `json:"worktree_instance_id"`
	WorktreeID           *string `json:"worktree_id"`
	TaskID               *string `json:"task_id"`
}
