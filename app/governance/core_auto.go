package governance

import (
	"context"
	"errors"
	"strings"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/storage/store"
)

type revCoreAutoAuditPayload struct {
	JobID              string `json:"job_id"`
	ProposalID         string `json:"proposal_id"`
	ExpectedRevisionID string `json:"expected_revision_id"`
	ReviewedFrontier   uint64 `json:"reviewed_frontier"`
	AcceptedRevRef     string `json:"accepted_revision_ref"`
	MaterializedRef    string `json:"materialized_ref"`
	CoreMembershipID   string `json:"core_membership_id"`
	AtomRevisionID     string `json:"atom_revision_id"`
	ReviewerIdentity   string `json:"reviewer_identity"`
}

type revCoreAutoNoopRollback struct {
	resultRef     string
	terminalState string
	reason        string
}

func (e *revCoreAutoNoopRollback) Error() string { return "governance: core auto noop rollback" }

func revLoadProposalByRevision(r store.Reader, revID model.RevisionID) (*model.RevisionProposal, int64, bool, error) {
	g, ok := govStoreReader(r)
	if !ok {
		return nil, 0, false, store.ErrNotFound
	}
	row, err := g.GetProposalByRef(revID.String())
	if err != nil {
		return nil, 0, false, err
	}
	if row.ProposalRevisionID != revID.String() {
		return nil, 0, false, store.ErrNotFound
	}
	prop, err := govDecodeStrict[model.RevisionProposal](row.PayloadJSON, "proposal rev "+revID.String())
	if err != nil {
		return nil, 0, false, err
	}
	return &prop, row.UpdatedSeq, row.IsCurrent, nil
}

func revSyncCoreMembershipSearchDoc(
	tx *store.Tx,
	memberID model.CoreMembershipID,
	memberRevID model.RevisionID,
	cand model.Atom,
	nowUS int64,
) error {
	if err := tx.UpsertRelation(store.Relation{
		RelationKind: "core_membership_to_atom_revision",
		SourceID:     memberRevID.String(),
		TargetID:     cand.RevisionID.String(),
	}); err != nil {
		return err
	}
	sc := cand.Scope
	_, repoID, wtID, taskID := revScopeColumns(&sc)
	lifecycle := "active"
	cur := "current"
	objKind := "core_membership"
	ep := string(cand.EpistemicStatus)
	auth := string(cand.Authority)
	srcRef := memberID.String()
	text := strings.TrimSpace(cand.Value.Subject + " " + cand.Value.Predicate + " " + cand.Value.Text)
	if cand.Value.Object != nil && *cand.Value.Object != "" {
		text += " " + *cand.Value.Object
	}
	return revUpsertRevisionSearchDoc(tx, store.SearchDoc{
		DocID:                 memberRevID.String(),
		RowVariant:            "object",
		CandidateID:           opsPtr(memberRevID.String()),
		SourceRef:             &srcRef,
		ObjectKind:            &objKind,
		Currentness:           &cur,
		Lifecycle:             &lifecycle,
		Epistemic:             &ep,
		Authority:             &auth,
		InstructionAuthority:  string(model.InstructionAuthorityNone),
		TaskID:                taskID,
		RepositoryID:          repoID,
		WorktreeID:            wtID,
		EventTimeUS:           nowUS,
		RecordedAtUS:          nowUS,
		TimeDomain:            "recorded",
		RetrievalCompleteness: "complete",
		Text:                  text,
	})
}

func revCoreAutoConflictReason(msg string) string {
	switch msg {
	case "core candidate unavailable":
		return "core_candidate_unavailable"
	case "core membership already active":
		return "core_membership_already_active"
	default:
		clean := strings.TrimSpace(strings.ToLower(strings.ReplaceAll(msg, " ", "_")))
		if clean == "" {
			return "core_conflict"
		}
		return clean
	}
}

func (s *ReviewService) ExecuteCoreAutomaticJob(
	ctx context.Context,
	job store.Job,
) (resultRef string, terminalState string, reason string, err error) {
	if s == nil || s.store == nil {
		return job.TargetRevision, "failed", "source_unavailable", nil
	}
	if s.liveGlobalPromotion().CoreMembership != config.PromotionFullAuto {
		return job.TargetRevision, "failed", "policy_disabled", nil
	}
	targetRevID, parseErr := model.ParseRevisionID(job.TargetRevision)
	if parseErr != nil {
		return job.TargetRevision, "failed", "invalid_target_revision", nil
	}

	requestID := "core_auto:" + job.JobID
	fail := func(r string) error {
		return &revCoreAutoNoopRollback{
			resultRef:     job.TargetRevision,
			terminalState: "failed",
			reason:        r,
		}
	}

	txErr := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if existing, aErr := revFindAuditByRequestID(tx, requestID); aErr == nil && existing != nil {
			ref := job.TargetRevision
			var saved revCoreAutoAuditPayload
			if codec.UnmarshalStrict([]byte(existing.PayloadJSON), &saved) == nil && saved.AcceptedRevRef != "" {
				ref = saved.AcceptedRevRef
			}
			return &revCoreAutoNoopRollback{
				resultRef:     ref,
				terminalState: "succeeded",
				reason:        "already_applied",
			}
		} else if aErr != nil && !errors.Is(aErr, store.ErrNotFound) {
			return aErr
		}

		targetProp, _, _, pErr := revLoadProposalByRevision(tx, targetRevID)
		if pErr != nil {
			if errors.Is(pErr, store.ErrNotFound) {
				return fail("proposal_not_found")
			}
			return pErr
		}
		if targetProp.TargetKind != model.ProposalTargetCoreMembership ||
			targetProp.Operation != model.ProposalOpCreate ||
			targetProp.Payload.Kind != model.ProposalTargetCoreMembership ||
			targetProp.Payload.CoreMembership == nil ||
			targetProp.Payload.CoreMembership.Action != model.CoreActionCreate ||
			targetProp.Payload.CoreMembership.ScopeIdentity.Kind != model.ScopeGlobal {
			return fail("invalid_proposal")
		}

		curProp, _, cErr := revGetCurrentProposal(tx, targetProp.ProposalID)
		if cErr != nil {
			if errors.Is(cErr, store.ErrNotFound) {
				return fail("proposal_not_found")
			}
			return cErr
		}
		if !curProp.Status.IsOpen() {
			return &revCoreAutoNoopRollback{
				resultRef:     curProp.ProposalRevisionID.String(),
				terminalState: "succeeded",
				reason:        "already_resolved",
			}
		}
		if curProp.ProposalRevisionID != targetProp.ProposalRevisionID {
			return fail("optimistic_conflict")
		}

		view, vErr := s.revInspectProposalTx(ctx, tx, ProposalReviewQuery{
			ProposalID:         curProp.ProposalID,
			ExpectedRevisionID: curProp.ProposalRevisionID,
		})
		if vErr != nil {
			return vErr
		}
		if view.Missing {
			return fail("proposal_not_found")
		}
		if view.Conflict {
			return fail("optimistic_conflict")
		}
		if view.AccessDenied {
			return fail("scope_access_denied")
		}
		if view.Reauthorization != nil {
			return fail("reauthorization_required")
		}

		adm, _, dErr := revClassifyDeletionAdmission(tx, *curProp)
		if dErr != nil {
			return dErr
		}
		if adm == DeletionFixedSuppression {
			return fail("deletion_suppressed")
		}
		if adm == DeletionHistoricalConflict {
			return fail("reauthorization_required")
		}

		pl := curProp.Payload.CoreMembership
		if (curProp.Eligibility != model.EligibilityAutoEligibleFull && !view.WebAcceptAvailable) || view.CoreAnchor == nil {
			alreadyActive, actErr := revAnyActiveCoreMember(tx, pl.AtomRevisionID, nil)
			if actErr != nil {
				return actErr
			}
			if alreadyActive {
				return fail("core_membership_already_active")
			}
			return fail("core_candidate_unavailable")
		}

		nowUS := s.revNowUS()
		if nowUS < curProp.CreatedAtUS {
			nowUS = curProp.CreatedAtUS
		}
		cand := view.CoreAnchor
		supOK, sErr := s.revGlobalAtomSupportsCurrent(ctx, tx, cand.SupportsRevisionRefs, nowUS)
		if sErr != nil {
			return sErr
		}
		if !supOK {
			return fail("global_support_unavailable")
		}

		auditID, idErr := store.NewGovernanceAuditID()
		if idErr != nil {
			return idErr
		}
		obsID, _, oErr := revDeriveAuditObservationID(
			"governance_audit_core_automatic_v1",
			auditID,
			requestID,
			curProp.ProposalID.String(),
			curProp.ProposalRevisionID.String(),
			job.JobID,
		)
		if oErr != nil {
			return oErr
		}

		acceptedRevID := model.NewRevisionID()
		changedTargets := make(map[model.RevisionID]model.ProposalTargetID)
		supportSeeds := make(map[model.RevisionID]struct{})
		excludeSuccessors := make(map[string]struct{})
		acceptedTarget, materializedRef, coreErr := s.revExecuteCoreAcceptTx(
			ctx, tx, *curProp, *pl, AcceptProposalReq{}, acceptedRevID, obsID, nowUS,
			changedTargets, supportSeeds, excludeSuccessors,
		)
		if coreErr != nil {
			var domErr *model.DomainError
			if errors.As(coreErr, &domErr) && domErr.Code == model.ErrorConflict {
				return fail(revCoreAutoConflictReason(domErr.Message))
			}
			return coreErr
		}

		if err := revSyncCoreMembershipSearchDoc(tx, acceptedTarget.CoreMembershipID, acceptedTarget.MembershipRevisionID, *cand, nowUS); err != nil {
			return err
		}

		userObsRef := obsID
		if cand.UserAuthorizationProvenance != nil && cand.UserAuthorizationProvenance.UserSourceObservationRef.Validate() == nil {
			userObsRef = cand.UserAuthorizationProvenance.UserSourceObservationRef
		}
		var validatorJobID model.JobID
		if parsedJobID, jErr := model.ParseJobID(job.JobID); jErr == nil {
			validatorJobID = parsedJobID
		}
		obsCount := len(cand.SourceObservationRefs)
		if obsCount < 1 {
			obsCount = 1
		}
		if obsCount > int(model.MetadataReadLimit) {
			obsCount = int(model.MetadataReadLimit)
		}
		frontier := view.Frontier
		if frontier == 0 {
			frontier = uint64(tx.Seq())
		}

		ceilingScope := pl.ScopeIdentity.AsScope()
		audit := ProposalAcceptanceAudit{
			ReviewerIdentity:   "system_auto",
			AcceptanceEventRef: auditID,
			AuthorityBasis: model.ProposalAcceptanceAuthority{
				Kind:                     model.AcceptanceAuthorityCoreAutomatic,
				UserSourceObservationRef: userObsRef,
				AuthorizedScopeCeiling:   &ceilingScope,
				ValidatorRevision:        model.CoreAutomaticGateRevision,
				Ceiling:                  model.PromotionFullAuto,
				ValidatorJobID:           validatorJobID,
				GateResults: &model.CoreAutomaticGateResults{
					ValidationFrontier:            frontier,
					CurrentActiveAtom:             true,
					ExactGlobalAuthorization:      true,
					ApplicabilityValid:            true,
					ValidityCurrent:               true,
					ConflictFree:                  true,
					NoEquivalentMember:            true,
					CurrentSupportValid:           true,
					ProtectedObservationsVerified: uint16(obsCount),
				},
			},
		}

		var validating *model.RevisionProposal
		baseForAccept := *curProp
		if curProp.Status == model.ProposalStatusPending || curProp.Eligibility != model.EligibilityAutoEligibleFull {
			parentRev := curProp.ProposalRevisionID
			v := *curProp
			v.ProposalRevisionID = model.NewRevisionID()
			v.ParentProposalRevisionID = &parentRev
			v.Status = model.ProposalStatusValidating
			v.Eligibility = model.EligibilityAutoEligibleFull
			v.WaitingOn = codec.NonNilSlice[model.ProposalWaitingOn]{}
			v.ReviewReason = nil
			v.Acceptance = nil
			v.CreatedAtUS = nowUS
			v.ReviewedAtUS = nil
			if err := curProp.ValidateSuccessor(v); err != nil {
				return err
			}
			validating = &v
			baseForAccept = v
		}

		_, accepted, bErr := BuildAcceptedProposalTransition(baseForAccept, acceptedRevID, acceptedTarget, audit, nowUS)
		if bErr != nil {
			return bErr
		}
		if validating != nil {
			if err := revUpsertProposalModel(tx, *validating, false, nowUS); err != nil {
				return err
			}
		}
		if err := revUpsertProposalModel(tx, accepted, true, nowUS); err != nil {
			return err
		}

		handledProposals := map[model.RevisionProposalID]struct{}{curProp.ProposalID: {}}
		if _, err := CascadeSupersedeProposalsTx(tx, changedTargets, nil, handledProposals, nowUS); err != nil {
			return err
		}
		if _, _, err := revFanoutSupportPendingTx(tx, supportSeeds, excludeSuccessors, nowUS); err != nil {
			return err
		}

		auditPayload := revCoreAutoAuditPayload{
			JobID:              job.JobID,
			ProposalID:         curProp.ProposalID.String(),
			ExpectedRevisionID: curProp.ProposalRevisionID.String(),
			ReviewedFrontier:   frontier,
			AcceptedRevRef:     accepted.ProposalRevisionID.String(),
			MaterializedRef:    materializedRef,
			CoreMembershipID:   acceptedTarget.CoreMembershipID.String(),
			AtomRevisionID:     cand.RevisionID.String(),
			ReviewerIdentity:   "system_auto",
		}
		if _, err := tx.InsertGovernanceAuditPayload(
			auditID,
			requestID,
			"system",
			"core_auto_accept",
			string(curProp.TargetKind),
			curProp.ProposalID.String(),
			&view.ConfirmationDigest,
			nowUS,
			auditPayload,
		); err != nil {
			return err
		}

		resultRef = accepted.ProposalRevisionID.String()
		terminalState = "succeeded"
		reason = "completed"
		return nil
	})
	var noop *revCoreAutoNoopRollback
	if errors.As(txErr, &noop) {
		return noop.resultRef, noop.terminalState, noop.reason, nil
	}
	if txErr != nil {
		return "", "", "", txErr
	}
	return resultRef, terminalState, reason, nil
}
