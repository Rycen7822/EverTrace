package ops

import (
	"encoding/json"
	"strings"

	"evertrace/core/model"
)

type maintScopeInfo struct {
	kind   string
	repoID string
	wtID   string
	taskID string
}

func (s maintScopeInfo) isLocalToRepo(repoStr string, repoWorktrees, repoTasks map[string]struct{}) bool {
	switch s.kind {
	case "repository":
		return s.repoID == repoStr
	case "worktree":
		if s.repoID == repoStr {
			return true
		}
		_, ok := repoWorktrees[s.wtID]
		return s.wtID != "" && ok
	case "task":
		_, ok := repoTasks[s.taskID]
		return s.taskID != "" && ok
	default:
		return false
	}
}

type opsPayloadRef struct {
	ref    string
	strict bool
}

type opsScopeRefs struct {
	repos      []string
	worktrees  []string
	tasks      []string
	maintScope maintScopeInfo
}

type opsPayloadRefs struct {
	refs             []opsPayloadRef
	exportOnlyRefs   []opsPayloadRef
	scopes           []opsScopeRefs
	parentRevID      string
	mergedRevRefs    []string
	childSupportRefs []string
	proposalTargetID string
	proposalBaseRev  string
	proposalSubKind  string
	proposalHasDraft bool
	successorRef     string
}

func appendNonEmpty(dst *[]string, vals ...string) {
	for _, v := range vals {
		if v != "" {
			*dst = append(*dst, v)
		}
	}
}

func appendNonEmptyPtrs(dst *[]string, vals ...*string) {
	for _, p := range vals {
		if p != nil && *p != "" {
			*dst = append(*dst, *p)
		}
	}
}

func appendOpsRefs(dst *[]opsPayloadRef, strict bool, refs ...string) {
	for _, r := range refs {
		if r != "" {
			*dst = append(*dst, opsPayloadRef{ref: r, strict: strict})
		}
	}
}

func opsExtractScopeRefs(sc govScopeJSON) opsScopeRefs {
	out := opsScopeRefs{maintScope: sc.toMaintScopeInfo()}
	appendNonEmpty(&out.repos, sc.RepositoryInstanceID, sc.RepositoryID)
	appendNonEmpty(&out.worktrees, sc.WorktreeInstanceID, sc.WorktreeID)
	appendNonEmpty(&out.tasks, sc.TaskID)
	return out
}

func opsExtractCoreScopeRefs(sc govCoreScopeJSON) opsScopeRefs {
	out := opsScopeRefs{maintScope: sc.toMaintScopeInfo()}
	if sc.Kind == "repository" {
		appendNonEmpty(&out.repos, sc.ID)
	}
	appendNonEmpty(&out.repos, sc.RepositoryInstanceID, sc.RepositoryID)
	return out
}

func opsIsStrictEntityRef(ref string) bool {
	for _, prefix := range []string{
		"obs:", "src:", "ep:", "ws:", "repo:", "wt:",
		"atom:", "proc:", "proposal:", "coremem:", "sdig:", "att:", "art:",
	} {
		if strings.HasPrefix(ref, prefix) {
			return true
		}
	}
	_, err := model.ParseRevisionID(ref)
	return err == nil
}

func (o *opsPayloadRefs) addRefPtr(ref *string, strict bool) {
	if ref != nil && *ref != "" {
		o.refs = append(o.refs, opsPayloadRef{ref: *ref, strict: strict})
	}
}

func (o *opsPayloadRefs) addScopeFields(repoInst, repo, wtInst, wt, task *string) {
	var sc opsScopeRefs
	appendNonEmptyPtrs(&sc.repos, repoInst, repo)
	appendNonEmptyPtrs(&sc.worktrees, wtInst, wt)
	appendNonEmptyPtrs(&sc.tasks, task)
	if len(sc.repos) > 0 || len(sc.worktrees) > 0 || len(sc.tasks) > 0 {
		o.scopes = append(o.scopes, sc)
	}
}

func (o *opsPayloadRefs) addAtomDraft(d *govAtomDraftJSON) {
	if d == nil {
		return
	}
	o.scopes = append(o.scopes, opsExtractScopeRefs(d.Scope))
	appendOpsRefs(&o.refs, true, d.Value.CriticalRevisionRefs...)
	appendOpsRefs(&o.refs, true, d.SupportsRevisionRefs...)
	appendOpsRefs(&o.refs, false, d.SourceObservationRefs...)
	appendOpsRefs(&o.refs, false, d.EvidenceRefs...)
	appendOpsRefs(&o.refs, false, d.SupersedesRevisionRefs...)
	appendOpsRefs(&o.refs, false, d.ContradictsRevisionRefs...)
}

func (o *opsPayloadRefs) addAtomProposal(ap *govAtomProposalJSON) {
	if ap == nil {
		return
	}
	if ap.Draft != nil {
		o.proposalHasDraft = true
		o.addAtomDraft(ap.Draft)
	}
	appendOpsRefs(&o.refs, true, ap.MergedRevisionRefs...)
	o.mergedRevRefs = append(o.mergedRevRefs, ap.MergedRevisionRefs...)
	for i := range ap.Drafts {
		o.addAtomDraft(&ap.Drafts[i])
	}
}

func (o *opsPayloadRefs) addProcDraft(d *govProcedureDraftJSON) {
	if d == nil {
		return
	}
	o.scopes = append(o.scopes, opsExtractScopeRefs(d.Scope))
	appendOpsRefs(&o.refs, false, d.EvidenceRefs...)
	appendOpsRefs(&o.refs, true, d.SupportRevisionRefs...)
}

func (o *opsPayloadRefs) addProcProposal(pp *govProcedureProposalJSON) {
	if pp == nil {
		return
	}
	if pp.Draft != nil {
		o.proposalHasDraft = true
		o.addProcDraft(pp.Draft)
	}
	appendOpsRefs(&o.refs, true, pp.MergedRevisionRefs...)
	o.mergedRevRefs = append(o.mergedRevRefs, pp.MergedRevisionRefs...)
}

func (o *opsPayloadRefs) addCoreProposal(cp *govCoreMembershipPropJSON) {
	if cp == nil {
		return
	}
	appendOpsRefs(&o.refs, true,
		cp.AtomRevisionID, cp.CurrentAtomRevisionID, cp.ReplacementAtomRevisionID,
		cp.LeftAtomRevisionID, cp.RightAtomRevisionID,
	)
	o.scopes = append(o.scopes, opsExtractCoreScopeRefs(cp.ScopeIdentity))
}

func opsExtractPayloadRefs(kind, fallbackProposalKind, raw string, hasPurgedRepos bool) (opsPayloadRefs, bool) {
	if raw == "" {
		return opsPayloadRefs{}, false
	}
	rawBytes := []byte(raw)
	var out opsPayloadRefs

	switch kind {
	case "atom":
		var p govAtomPayloadJSON
		if json.Unmarshal(rawBytes, &p) != nil {
			return opsPayloadRefs{}, false
		}
		if p.ParentRevisionID != nil {
			out.parentRevID = *p.ParentRevisionID
		}
		out.addAtomDraft(&p.govAtomDraftJSON)
		out.childSupportRefs = p.SupportsRevisionRefs
		if p.UserAuthorizationProvenance != nil {
			appendOpsRefs(&out.exportOnlyRefs, false, p.UserAuthorizationProvenance.UserSourceObservationRef)
		}
		if p.PolicyAuthorityProvenance != nil {
			out.scopes = append(out.scopes, opsExtractScopeRefs(p.PolicyAuthorityProvenance.HostResolvedScope))
		}
		return out, true

	case "procedure":
		var p govProcedurePayloadJSON
		if json.Unmarshal(rawBytes, &p) != nil {
			return opsPayloadRefs{}, false
		}
		if p.ParentRevisionID != nil {
			out.parentRevID = *p.ParentRevisionID
		}
		out.scopes = append(out.scopes, opsExtractScopeRefs(p.Scope))
		out.addProcDraft(&p.Draft)
		appendOpsRefs(&out.refs, false, p.EvidenceRefs...)
		appendOpsRefs(&out.refs, true, p.SupportRevisionRefs...)
		out.childSupportRefs = p.Draft.SupportRevisionRefs
		if len(out.childSupportRefs) == 0 {
			out.childSupportRefs = p.SupportRevisionRefs
		}
		return out, true

	case "core_membership":
		var p govCoreMembershipPayloadJSON
		if json.Unmarshal(rawBytes, &p) != nil {
			return opsPayloadRefs{}, false
		}
		appendOpsRefs(&out.refs, true, p.AtomRevisionID, p.SupportContractRef)
		appendOpsRefs(&out.refs, false, p.AuthorizationRevisionRefs...)
		out.addRefPtr(p.SupersedesMembershipRevisionID, false)
		appendOpsRefs(&out.refs, false, p.CreatedByAcceptanceRef)
		out.scopes = append(out.scopes, opsExtractCoreScopeRefs(p.ScopeIdentity))
		return out, true

	case "support_contract":
		var p govSupportContractPayloadJSON
		if json.Unmarshal(rawBytes, &p) != nil {
			return opsPayloadRefs{}, false
		}
		out.successorRef = p.SuccessorRevisionOrMembershipRef
		appendOpsRefs(&out.exportOnlyRefs, false, p.SuccessorRevisionOrMembershipRef, p.PromotionProposalRevisionID)
		appendOpsRefs(&out.refs, true, p.SupportRevisionRefs...)
		appendOpsRefs(&out.refs, false, p.AuthorizationRevisionRefs...)
		appendOpsRefs(&out.refs, false, p.DependencyRefs...)
		return out, true

	case "proposal":
		var p govProposalPayloadJSON
		if json.Unmarshal(rawBytes, &p) != nil {
			return opsPayloadRefs{}, false
		}
		out.proposalTargetID = p.targetIDString()
		if p.BaseRevisionID != nil {
			out.proposalBaseRev = *p.BaseRevisionID
		}
		appendOpsRefs(&out.exportOnlyRefs, true, out.proposalTargetID, out.proposalBaseRev)
		appendOpsRefs(&out.refs, false, p.EvidenceRefs...)
		appendOpsRefs(&out.refs, false, p.SourceCohortRefs...)
		if p.Acceptance != nil {
			ab, at := p.Acceptance.AuthorityBasis, p.Acceptance.AcceptedTarget
			appendOpsRefs(&out.exportOnlyRefs, true, ab.AtomAcceptanceRevisionID)
			appendOpsRefs(&out.exportOnlyRefs, false,
				ab.UserSourceObservationRef, ab.SupportValidationRevID,
				at.AtomID, at.AtomRevisionID, at.CoreMembershipID,
				at.MembershipRevisionID, at.ProcedureID, at.ProcedureRevisionID,
			)
			appendOpsRefs(&out.exportOnlyRefs, false, ab.CorroboratingRefs...)
		}
		pKind := p.Payload.Kind
		if pKind == "" {
			pKind = fallbackProposalKind
		}
		if len(p.Payload.Value) > 0 {
			switch pKind {
			case "atom":
				var ap govAtomProposalJSON
				if json.Unmarshal(p.Payload.Value, &ap) == nil {
					out.proposalSubKind = "atom"
					out.addAtomProposal(&ap)
				}
			case "procedure":
				var pp govProcedureProposalJSON
				if json.Unmarshal(p.Payload.Value, &pp) == nil {
					out.proposalSubKind = "procedure"
					out.addProcProposal(&pp)
				}
			case "core_membership":
				var cp govCoreMembershipPropJSON
				if json.Unmarshal(p.Payload.Value, &cp) == nil {
					out.proposalSubKind = "core_membership"
					out.addCoreProposal(&cp)
				}
			}
		}
		out.addAtomProposal(p.Payload.Atom)
		out.addProcProposal(p.Payload.Procedure)
		out.addCoreProposal(p.Payload.CoreMembership)
		return out, true

	case "semantic_digest":
		var p govSemanticDigestPayloadJSON
		if json.Unmarshal(rawBytes, &p) != nil {
			return opsPayloadRefs{}, false
		}
		out.addRefPtr(p.EpisodeID, true)
		out.addRefPtr(p.EpisodeRevisionID, true)
		out.addScopeFields(nil, p.RepositoryID, nil, p.WorktreeID, p.TaskID)
		if p.SourceTarget != nil {
			out.addScopeFields(nil, &p.SourceTarget.RepositoryID, nil, &p.SourceTarget.WorktreeID, nil)
		}
		addDigestRefs := func(refs []string) {
			for _, r := range refs {
				appendOpsRefs(&out.refs, opsIsStrictEntityRef(r), r)
			}
		}
		addDigestRefs(p.SelectedDirectRefs)
		addDigestRefs(p.SourceRecordRefs)
		addDigestRefs(p.SourceObservationRefs)
		for _, list := range [][]govDigestDeltaJSON{
			p.Application.ProgressDelta, p.Application.DecisionDelta, p.Application.FailedRoutes,
			p.Application.ResolvedItems, p.Application.OpenLoops, p.Application.OutcomeDelta,
			p.Application.Omissions,
		} {
			for _, d := range list {
				addDigestRefs(d.DirectRefs)
			}
		}
		for i := range p.Application.Candidates {
			c := &p.Application.Candidates[i]
			out.addRefPtr(c.TargetAtomID, true)
			out.addRefPtr(c.TargetProcID, true)
			out.addRefPtr(c.BaseRevisionID, true)
			out.addAtomProposal(c.AtomPayload)
			out.addProcProposal(c.ProcedurePayload)
		}
		return out, true

	case "work_episode":
		var p govWorkEpisodePayloadJSON
		if json.Unmarshal(rawBytes, &p) != nil {
			return opsPayloadRefs{}, false
		}
		appendOpsRefs(&out.refs, true, p.WorkstreamID)
		out.addScopeFields(p.RepositoryInstanceID, p.RepositoryID, p.WorktreeInstanceID, p.WorktreeID, &p.TaskID)
		out.addRefPtr(p.EntryWorktreeSnapshotID, false)
		out.addRefPtr(p.ExitWorktreeSnapshotID, false)
		for _, list := range [][]string{
			p.AttemptIDs, p.FailedAttemptIDs, p.InterruptedAttemptIDs,
			p.ReturnedButUnselectedAttemptID, p.SelectedAttemptIDs,
			p.FailureRefs, p.VerificationRefs, p.CaptureReceiptRevisionIDs,
			p.OperationBurstRefs, p.WorkArtifactRefs, p.PhaseContract.EntryConditions,
		} {
			appendOpsRefs(&out.refs, false, list...)
		}
		appendOpsRefs(&out.refs, hasPurgedRepos, p.SemanticDigestRefs...)
		appendOpsRefs(&out.refs, hasPurgedRepos, p.SourceObservationRefs...)
		if p.BoundaryCandidate != nil {
			appendOpsRefs(&out.refs, hasPurgedRepos, p.BoundaryCandidate.EvidenceRefs...)
		}
		return out, true

	case "task":
		var p govTaskPayloadJSON
		if json.Unmarshal(rawBytes, &p) != nil {
			return opsPayloadRefs{}, false
		}
		appendOpsRefs(&out.refs, false, p.RequestRootRefs...)
		appendOpsRefs(&out.refs, false, p.EvidenceRefs...)
		appendOpsRefs(&out.refs, false, p.SourceObservationRefs...)
		return out, true

	case "workstream":
		var p govWorkstreamPayloadJSON
		if json.Unmarshal(rawBytes, &p) != nil {
			return opsPayloadRefs{}, false
		}
		out.addScopeFields(p.RepositoryInstanceID, p.RepositoryID, p.WorktreeInstanceID, p.WorktreeID, &p.TaskID)
		out.addRefPtr(p.ParentWorkstreamID, true)
		appendOpsRefs(&out.refs, true, p.DependencyWorkstreamIDs...)
		appendOpsRefs(&out.refs, false, p.WorktreeLineageRefs...)
		return out, true

	case "work_binding":
		var p govWorkArtifactPayloadJSON
		if json.Unmarshal(rawBytes, &p) != nil {
			return opsPayloadRefs{}, false
		}
		out.addScopeFields(p.RepositoryInstanceID, p.RepositoryID, p.WorktreeInstanceID, p.WorktreeID, p.TaskID)
		appendOpsRefs(&out.refs, false, p.SourceObservationRefs...)
		appendOpsRefs(&out.refs, false, p.EvidenceRefs...)
		return out, true

	case "source_observation", "source_receipt":
		var p govSourcePayloadJSON
		if json.Unmarshal(rawBytes, &p) != nil {
			return opsPayloadRefs{}, false
		}
		appendOpsRefs(&out.refs, false, p.SourceObservationID, p.SourceReceiptRef)
		out.addScopeFields(p.RepositoryInstanceID, p.RepositoryID, p.WorktreeInstanceID, p.WorktreeID, p.TaskID)
		return out, true

	case "worktree":
		var p struct {
			RepositoryInstanceID *string `json:"repository_instance_id"`
			RepositoryID         *string `json:"repository_id"`
		}
		if json.Unmarshal(rawBytes, &p) != nil {
			return opsPayloadRefs{}, false
		}
		out.addScopeFields(p.RepositoryInstanceID, p.RepositoryID, nil, nil, nil)
		return out, true
	}

	return opsPayloadRefs{}, false
}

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
