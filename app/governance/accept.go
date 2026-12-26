package governance

import (
	"context"
	"errors"
	"slices"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/store"
)

type AcceptProposalReq struct {
	RequestID          model.RequestID
	ReviewedFrontier   uint64 // Optional; ignored under 1-step revision-based review
	ProposalID         model.RevisionProposalID
	ExpectedRevisionID model.RevisionID
	ExpectedDigest     string // Optional; ignored under 1-step revision-based review
	AtomEdit           *model.WebAtomEdit
	ProcedureEdit      *model.WebProcedureEdit
	Reauthorize        bool
	KeepCoreAtom       *model.RevisionID
}

type revAcceptAuditPayload struct {
	ProposalID         string                  `json:"proposal_id"`
	ExpectedRevisionID string                  `json:"expected_revision_id"`
	AtomEdit           *model.WebAtomEdit      `json:"atom_edit,omitempty"`
	ProcedureEdit      *model.WebProcedureEdit `json:"procedure_edit,omitempty"`
	Reauthorize        bool                    `json:"reauthorize,omitempty"`
	KeepCoreAtom       *model.RevisionID       `json:"keep_core_atom,omitempty"`
	AcceptedRevRef     string                  `json:"accepted_revision_ref"`
	MaterializedRef    string                  `json:"materialized_ref,omitempty"`
}

func (s *ReviewService) revRunProposalReviewTx(
	ctx context.Context,
	reqID model.RequestID,
	proposalID model.RevisionProposalID,
	expectedRevID model.RevisionID,
	matchReplay func(store.GovernanceAuditEvent) (*ReviewActionResult, bool),
	commitFn func(tx *store.Tx, view *ProposalReviewView) (*ReviewActionResult, error),
) (*ReviewActionResult, error) {
	if err := reqID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	if err := proposalID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid proposal_id")
	}
	if err := expectedRevID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid expected_revision_id")
	}

	return s.revWithActionTx(ctx, func(tx *store.Tx) (*ReviewActionResult, error) {
		if existing, err := tx.GetGovernanceAuditByRequestID(reqID.String()); err == nil && existing != nil {
			if res, ok := matchReplay(*existing); ok {
				return res, nil
			}
			return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "idempotency_conflict"}, nil
		}

		view, err := s.revInspectProposalTx(ctx, tx, ProposalReviewQuery{
			ProposalID:         proposalID,
			ExpectedRevisionID: expectedRevID,
		})
		if err != nil {
			return nil, err
		}
		if view.Conflict {
			return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}, nil
		}
		return commitFn(tx, view)
	})
}

func (s *ReviewService) AcceptProposal(ctx context.Context, req AcceptProposalReq) (*ReviewActionResult, error) {
	if req.AtomEdit != nil && req.ProcedureEdit != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "cannot supply both atom_edit and procedure_edit")
	}
	return s.revRunProposalReviewTx(ctx, req.RequestID, req.ProposalID, req.ExpectedRevisionID,
		func(ev store.GovernanceAuditEvent) (*ReviewActionResult, bool) { return revMatchAcceptReplay(ev, req) },
		func(tx *store.Tx, view *ProposalReviewView) (*ReviewActionResult, error) {
			if view.Missing || view.AccessDenied || view.Proposal == nil {
				return &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "web_acceptance_unavailable_for_proposal"}, nil
			}
			var editedAtom *model.AtomDraft
			var editedProc *model.ProcedureDraft
			var err error

			if req.AtomEdit != nil || req.ProcedureEdit != nil {
				if !view.WebEditAvailable {
					return &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "web_acceptance_unavailable_for_proposal"}, nil
				}
				if req.AtomEdit != nil {
					if editedAtom, err = revApplyAtomEdit(*view.Proposal, *req.AtomEdit); err != nil {
						return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "invalid_edit"}, nil
					}
				} else if editedProc, err = revApplyProcedureEdit(*view.Proposal, *req.ProcedureEdit); err != nil {
					return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "invalid_edit"}, nil
				}
			} else {
				if !view.WebAcceptAvailable {
					return &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "web_acceptance_unavailable_for_proposal"}, nil
				}
				if (view.Reauthorization != nil) != req.Reauthorize {
					if view.Reauthorization != nil && !req.Reauthorize {
						return &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "web_acceptance_requires_reauthorization"}, nil
					}
					return &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "web_acceptance_action_does_not_match_review"}, nil
				}
			}

			return s.revExecuteAcceptTx(ctx, tx, *view.Proposal, req, editedAtom, editedProc, view.Reauthorization)
		},
	)
}

func revMatchAcceptReplay(ev store.GovernanceAuditEvent, req AcceptProposalReq) (*ReviewActionResult, bool) {
	if ev.Action != "accept" && ev.Action != "edit_accept" && ev.Action != "core_accept" {
		return nil, false
	}
	var saved revAcceptAuditPayload
	if codec.UnmarshalStrict([]byte(ev.PayloadJSON), &saved) != nil ||
		saved.ProposalID != req.ProposalID.String() ||
		saved.ExpectedRevisionID != req.ExpectedRevisionID.String() ||
		saved.Reauthorize != req.Reauthorize ||
		!govOptEqual(saved.KeepCoreAtom, req.KeepCoreAtom) {
		return nil, false
	}
	if (saved.AtomEdit == nil) != (req.AtomEdit == nil) ||
		(saved.AtomEdit != nil && !revWebAtomEditEqual(*saved.AtomEdit, *req.AtomEdit)) {
		return nil, false
	}
	if (saved.ProcedureEdit == nil) != (req.ProcedureEdit == nil) ||
		(saved.ProcedureEdit != nil && !revWebProcEditEqual(*saved.ProcedureEdit, *req.ProcedureEdit)) {
		return nil, false
	}
	return &ReviewActionResult{
		Status:             ReviewStatusNoDelta,
		CurrentRevisionRef: saved.AcceptedRevRef,
		AuditEventRef:      ev.AuditID,
	}, true
}

func revWebAtomEditEqual(a, b model.WebAtomEdit) bool {
	return a.Text == b.Text && a.Subject == b.Subject && a.Predicate == b.Predicate && govOptEqual(a.Object, b.Object)
}

func revWebProcEditEqual(a, b model.WebProcedureEdit) bool {
	return a.Title == b.Title && a.Summary == b.Summary &&
		slices.Equal(a.Stages, b.Stages) && a.Done.Equal(b.Done)
}

type revAcceptState struct {
	tx                *store.Tx
	proposal          model.RevisionProposal
	editedAtom        *model.AtomDraft
	editedProc        *model.ProcedureDraft
	req               AcceptProposalReq
	auditID           string
	obsID             model.SourceObservationID
	msgHash           [32]byte
	acceptedRevID     model.RevisionID
	nowUS             int64
	changedTargets    map[model.RevisionID]model.ProposalTargetID
	supersededProcs   map[model.RevisionID]struct{}
	supportSeeds      map[model.RevisionID]struct{}
	excludeSuccessors map[string]struct{}
}

type revAcceptOutcome struct {
	acceptedTarget  model.AcceptedProposalTarget
	materializedRef string
	ceilingScope    model.Scope
	conflict        *ReviewActionResult
}

func (s *ReviewService) revExecuteAcceptTx(
	ctx context.Context,
	tx *store.Tx,
	original model.RevisionProposal,
	req AcceptProposalReq,
	editedAtom *model.AtomDraft,
	editedProc *model.ProcedureDraft,
	reauthRef *model.ObjectReauthorizationRef,
) (*ReviewActionResult, error) {
	nowUS := max(s.revNowUS(), original.CreatedAtUS)
	auditID, err := store.NewGovernanceAuditID()
	if err != nil {
		return nil, err
	}
	obsID, msgHash, err := revDeriveAuditObservationID(
		"governance_audit_web_acceptance_v1",
		auditID,
		req.RequestID.String(),
		original.ProposalID.String(),
		original.ProposalRevisionID.String(),
	)
	if err != nil {
		return nil, err
	}

	isEdit := editedAtom != nil || editedProc != nil
	actionName := "accept"
	if isEdit {
		actionName = "edit_accept"
	} else if original.TargetKind == model.ProposalTargetCoreMembership {
		actionName = "core_accept"
	}

	acceptedRevID := model.NewRevisionID()
	st := &revAcceptState{
		tx:                tx,
		proposal:          original,
		editedAtom:        editedAtom,
		editedProc:        editedProc,
		req:               req,
		auditID:           auditID,
		obsID:             obsID,
		msgHash:           msgHash,
		acceptedRevID:     acceptedRevID,
		nowUS:             nowUS,
		changedTargets:    make(map[model.RevisionID]model.ProposalTargetID),
		supersededProcs:   make(map[model.RevisionID]struct{}),
		supportSeeds:      make(map[model.RevisionID]struct{}),
		excludeSuccessors: make(map[string]struct{}),
	}

	var outcome revAcceptOutcome
	switch original.Payload.Kind {
	case model.ProposalTargetAtom:
		outcome, err = s.acceptAtomTx(ctx, st)
	case model.ProposalTargetProcedure:
		outcome, err = s.acceptProcedureTx(ctx, st)
	case model.ProposalTargetCoreMembership:
		outcome, err = s.acceptCoreTx(ctx, st)
	}
	if err != nil {
		return nil, err
	}
	if outcome.conflict != nil {
		return outcome.conflict, nil
	}

	var resultPropRev model.RevisionID
	if isEdit {
		sup, err := revStatusSuccessor(original, model.ProposalStatusSuperseded, nil, ptr("human_edit_accepted"), nowUS)
		if err != nil {
			return nil, err
		}
		sup.ProposalRevisionID = acceptedRevID
		if err := original.ValidateSuccessor(sup); err != nil {
			return nil, err
		}
		if err := revUpsertProposalModel(tx, sup, true, nowUS); err != nil {
			return nil, err
		}
		resultPropRev = sup.ProposalRevisionID
	} else {
		intent := &model.WebAcceptanceIntent{
			Reauthorization: reauthRef,
			KeepCoreAtom:    req.KeepCoreAtom,
		}
		audit := ProposalAcceptanceAudit{
			ReviewerIdentity:   "web_user",
			AcceptanceEventRef: auditID,
			AuthorityBasis: model.ProposalAcceptanceAuthority{
				Kind:                     model.AcceptanceAuthorityWebAcceptance,
				UserSourceObservationRef: obsID,
				AuthorizedScopeCeiling:   &outcome.ceilingScope,
				Intent:                   intent,
			},
		}
		validating, accepted, err := BuildAcceptedProposalTransition(original, acceptedRevID, outcome.acceptedTarget, audit, nowUS)
		if err != nil {
			return nil, err
		}
		if validating != nil {
			if err := revUpsertProposalModel(tx, *validating, false, nowUS); err != nil {
				return nil, err
			}
		}
		if err := revUpsertProposalModel(tx, accepted, true, nowUS); err != nil {
			return nil, err
		}
		resultPropRev = accepted.ProposalRevisionID
	}

	handled := map[model.RevisionProposalID]struct{}{original.ProposalID: {}}
	if _, err := CascadeSupersedeProposalsTx(tx, st.changedTargets, st.supersededProcs, handled, nowUS); err != nil {
		return nil, err
	}
	if _, _, err := revFanoutSupportPendingTx(tx, st.supportSeeds, st.excludeSuccessors, nowUS); err != nil {
		return nil, err
	}

	auditPayload := revAcceptAuditPayload{
		ProposalID:         original.ProposalID.String(),
		ExpectedRevisionID: original.ProposalRevisionID.String(),
		AtomEdit:           req.AtomEdit,
		ProcedureEdit:      req.ProcedureEdit,
		Reauthorize:        req.Reauthorize,
		KeepCoreAtom:       req.KeepCoreAtom,
		AcceptedRevRef:     resultPropRev.String(),
		MaterializedRef:    outcome.materializedRef,
	}
	if _, err := tx.InsertGovernanceAuditPayload(
		auditID, req.RequestID.String(), "web_user", actionName,
		string(original.TargetKind), original.ProposalID.String(), nil, nowUS, auditPayload,
	); err != nil {
		return nil, err
	}

	return &ReviewActionResult{
		Status:             ReviewStatusApplied,
		CurrentRevisionRef: resultPropRev.String(),
		AuditEventRef:      auditID,
	}, nil
}

func (s *ReviewService) acceptAtomTx(ctx context.Context, st *revAcceptState) (revAcceptOutcome, error) {
	tx := st.tx
	prop := st.proposal
	pl := prop.Payload.Atom

	var baseAtom *model.Atom
	if prop.TargetID != nil && prop.BaseRevisionID != nil {
		a, _, err := revGetCurrentAtom(tx, prop.TargetID.AtomID)
		if err != nil || a.RevisionID != *prop.BaseRevisionID {
			return revAcceptOutcome{conflict: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}}, nil
		}
		baseAtom = a
	}

	var (
		atom         model.Atom
		ceilingScope model.Scope
		err          error
	)
	if pl.Operation == model.ProposalOpDeprecate {
		if baseAtom == nil || baseAtom.LifecycleStatus != model.AtomLifecycleActive {
			return revAcceptOutcome{conflict: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}}, nil
		}
		ceilingScope = baseAtom.Scope
		atom, err = revAtomDeprecationSuccessor(*baseAtom, model.NewRevisionID(), prop.ProposalID, st.acceptedRevID, st.nowUS)
		if err != nil {
			return revAcceptOutcome{}, err
		}
		st.changedTargets[baseAtom.RevisionID] = model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: baseAtom.AtomID}
		st.supportSeeds[baseAtom.RevisionID] = struct{}{}
		st.excludeSuccessors[baseAtom.RevisionID.String()] = struct{}{}
	} else {
		draft := *pl.Draft
		if st.editedAtom != nil {
			draft = *st.editedAtom
		}
		draft.EvidenceRefs = revNormalizeStrings(append(slices.Clone(draft.EvidenceRefs), prop.EvidenceRefs...))
		draft.SourceObservationRefs = revNormalizeObservations(append(slices.Clone(draft.SourceObservationRefs), st.obsID))
		if baseAtom != nil {
			draft.SourceObservationRefs = revNormalizeObservations(
				append(slices.Clone(draft.SourceObservationRefs), baseAtom.SourceObservationRefs...),
			)
			draft.EvidenceRefs = revNormalizeStrings(append(slices.Clone(draft.EvidenceRefs), baseAtom.EvidenceRefs...))
			draft.ContradictsRevisionRefs = revNormalizeRevisions(
				append(slices.Clone(draft.ContradictsRevisionRefs), baseAtom.ContradictsRevisionRefs...),
			)
			if baseAtom.Scope.Kind != model.ScopeGlobal {
				draft.SupportsRevisionRefs = revNormalizeRevisions(
					append(slices.Clone(draft.SupportsRevisionRefs), baseAtom.SupportsRevisionRefs...),
				)
			}
		}
		ceilingScope = draft.Scope
		atomID := model.NewAtomID()
		var parentRev *model.RevisionID
		atomCreated := st.nowUS
		if baseAtom != nil {
			atomID = baseAtom.AtomID
			p := baseAtom.RevisionID
			parentRev = &p
			atomCreated = max(atomCreated, baseAtom.CreatedAtUS)
		}
		atom, err = revBuildUserExplicitAtom(atomID, parentRev, draft, st.obsID, st.msgHash, st.auditID, prop.ProposalID, st.acceptedRevID, atomCreated)
		if err != nil {
			return revAcceptOutcome{}, err
		}
		if baseAtom != nil {
			if err := baseAtom.ValidateSuccessor(atom); err != nil {
				return revAcceptOutcome{}, err
			}
			st.changedTargets[baseAtom.RevisionID] = model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: baseAtom.AtomID}
			st.supportSeeds[baseAtom.RevisionID] = struct{}{}
		} else if err := atom.Validate(); err != nil {
			return revAcceptOutcome{}, err
		}
	}

	var atomSupState *string
	if atom.Scope.Kind == model.ScopeGlobal && atom.LifecycleStatus == model.AtomLifecycleActive {
		supOK, err := s.revGlobalAtomSupportsCurrent(ctx, tx, atom.SupportsRevisionRefs, st.nowUS)
		if err != nil {
			return revAcceptOutcome{}, err
		}
		if !supOK {
			return revAcceptOutcome{conflict: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "global_support_unavailable"}}, nil
		}
		valid := string(SupportStateValid)
		atomSupState = &valid
	}
	if err := revUpsertAtomModel(tx, atom, atomSupState); err != nil {
		return revAcceptOutcome{}, err
	}
	if atom.Scope.Kind == model.ScopeGlobal && atom.LifecycleStatus == model.AtomLifecycleActive {
		appBytes, _ := codec.MarshalCanonical(atom.ApplicabilityExpr)
		if _, _, err := revCreateSupportContractTx(
			tx, atom.RevisionID.String(), atom.SupportsRevisionRefs, st.acceptedRevID,
			string(appBytes), ReviewSupportThreshold{MinimumSurvivingSupport: 1, RequireAuthorization: true}, st.nowUS,
		); err != nil {
			return revAcceptOutcome{}, err
		}
	}

	structHash, err := revAtomSemanticStructureHash(atom)
	if err != nil {
		return revAcceptOutcome{}, err
	}
	return revAcceptOutcome{
		acceptedTarget: model.AcceptedProposalTarget{
			Kind:           model.AcceptedTargetAtom,
			AtomID:         atom.AtomID,
			AtomRevisionID: atom.RevisionID,
			StructureHash:  structHash,
		},
		materializedRef: atom.RevisionID.String(),
		ceilingScope:    ceilingScope,
	}, nil
}

func (s *ReviewService) acceptProcedureTx(ctx context.Context, st *revAcceptState) (revAcceptOutcome, error) {
	tx := st.tx
	prop := st.proposal
	pl := prop.Payload.Procedure

	var baseProc *revProcedureWithState
	if prop.TargetID != nil && prop.BaseRevisionID != nil {
		cur, err := revGetCurrentProcedure(tx, prop.TargetID.ProcedureID)
		if err != nil || cur.Revision.RevisionID != *prop.BaseRevisionID {
			return revAcceptOutcome{conflict: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}}, nil
		}
		baseProc = cur
	}

	if pl.Operation == model.ProposalOpDeprecate {
		if baseProc == nil {
			return revAcceptOutcome{conflict: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}}, nil
		}
		validPub := baseProc.PublicationState == model.ProcedureActiveProbationary ||
			baseProc.PublicationState == model.ProcedureActiveStable ||
			baseProc.PublicationState == model.ProcedureReviewHold ||
			baseProc.PublicationState == model.ProcedureSuspended
		if !validPub {
			return revAcceptOutcome{conflict: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}}, nil
		}
		fromS := baseProc.PublicationState
		evRefs := append(slices.Clone(prop.EvidenceRefs), st.acceptedRevID.String(), st.obsID.String())
		if _, err := revTransitionProcedureTx(
			tx, baseProc.Revision, &fromS, model.ProcedureSuperseded,
			model.ProcReasonManual, nil, baseProc.SupportState, evRefs, st.nowUS,
		); err != nil {
			return revAcceptOutcome{}, err
		}
		st.supersededProcs[baseProc.Revision.RevisionID] = struct{}{}
		return revAcceptOutcome{
			acceptedTarget: model.AcceptedProposalTarget{
				Kind:                model.AcceptedTargetProcedure,
				ProcedureID:         baseProc.Revision.ProcedureID,
				ProcedureRevisionID: baseProc.Revision.RevisionID,
			},
			materializedRef: baseProc.Revision.RevisionID.String(),
			ceilingScope:    baseProc.Revision.Draft.Scope,
		}, nil
	}

	draft := *pl.Draft
	if st.editedProc != nil {
		draft = *st.editedProc
	}
	ceilingScope := draft.Scope
	procID := model.NewProcedureID()
	var parentRev *model.RevisionID
	gen := uint32(1)
	createdAt := st.nowUS
	if baseProc != nil {
		procID = baseProc.Revision.ProcedureID
		p := baseProc.Revision.RevisionID
		parentRev = &p
		gen = baseProc.Revision.RevisionGeneration + 1
		createdAt = max(createdAt, baseProc.Revision.CreatedAtUS)
	}
	newRev := model.ProcedureRevision{
		ProcedureID:        procID,
		RevisionID:         model.NewRevisionID(),
		ParentRevisionID:   parentRev,
		RevisionGeneration: gen,
		Draft:              draft,
		SourceWatermark:    uint64(tx.Seq()),
		CreatedAtUS:        createdAt,
	}
	if baseProc != nil {
		if err := baseProc.Revision.ValidateSuccessor(newRev); err != nil {
			return revAcceptOutcome{}, err
		}
		st.changedTargets[baseProc.Revision.RevisionID] = model.ProposalTargetID{Kind: model.ProposalTargetProcedure, ProcedureID: procID}
	} else if err := newRev.Validate(); err != nil {
		return revAcceptOutcome{}, err
	}

	var supState *string
	if newRev.Draft.Scope.Kind == model.ScopeGlobal {
		supOK, err := s.revGlobalAtomSupportsCurrent(ctx, tx, newRev.Draft.SupportRevisionRefs, st.nowUS)
		if err != nil {
			return revAcceptOutcome{}, err
		}
		if !supOK {
			return revAcceptOutcome{conflict: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "global_support_unavailable"}}, nil
		}
		v := string(SupportStateValid)
		supState = &v
	}

	replaceRefs := []string{st.acceptedRevID.String(), st.obsID.String()}
	if baseProc != nil {
		fromS := baseProc.PublicationState
		if _, err := revTransitionProcedureTx(
			tx, baseProc.Revision, &fromS, model.ProcedureSuperseded,
			model.ProcReasonReplaced, nil, baseProc.SupportState, replaceRefs, st.nowUS,
		); err != nil {
			return revAcceptOutcome{}, err
		}
		st.supersededProcs[baseProc.Revision.RevisionID] = struct{}{}
	}
	if _, err := revTransitionProcedureTx(
		tx, newRev, nil, model.ProcedureActiveProbationary,
		model.ProcReasonAccepted, nil, supState, replaceRefs, createdAt,
	); err != nil {
		return revAcceptOutcome{}, err
	}
	if newRev.Draft.Scope.Kind == model.ScopeGlobal {
		appBytes, _ := codec.MarshalCanonical(newRev.Draft.ApplicabilityExpr)
		if _, _, err := revCreateSupportContractTx(
			tx, newRev.RevisionID.String(), newRev.Draft.SupportRevisionRefs, st.acceptedRevID,
			string(appBytes), ReviewSupportThreshold{MinimumSurvivingSupport: 1, RequireAuthorization: true}, st.nowUS,
		); err != nil {
			return revAcceptOutcome{}, err
		}
	}
	return revAcceptOutcome{
		acceptedTarget: model.AcceptedProposalTarget{
			Kind:                model.AcceptedTargetProcedure,
			ProcedureID:         newRev.ProcedureID,
			ProcedureRevisionID: newRev.RevisionID,
		},
		materializedRef: newRev.RevisionID.String(),
		ceilingScope:    ceilingScope,
	}, nil
}

func (s *ReviewService) acceptCoreTx(ctx context.Context, st *revAcceptState) (revAcceptOutcome, error) {
	pl := st.proposal.Payload.CoreMembership
	target, matRef, err := s.revExecuteCoreAcceptTx(
		ctx, st.tx, st.proposal, *pl, st.req, st.acceptedRevID, st.obsID, st.nowUS,
		st.changedTargets, st.supportSeeds, st.excludeSuccessors,
	)
	if err != nil {
		var domErr *model.DomainError
		if errors.As(err, &domErr) && domErr.Code == model.ErrorConflict {
			return revAcceptOutcome{conflict: &ReviewActionResult{Status: ReviewStatusConflict, Reason: domErr.Message}}, nil
		}
		return revAcceptOutcome{}, err
	}
	return revAcceptOutcome{
		acceptedTarget:  target,
		materializedRef: matRef,
		ceilingScope:    pl.ScopeIdentity.AsScope(),
	}, nil
}

func revLoadActiveCoreBase(tx *store.Tx, prop model.RevisionProposal, expectedAtomRev model.RevisionID) (*ReviewCoreMembership, *model.Atom, error) {
	if prop.BaseRevisionID == nil || prop.TargetID == nil || prop.TargetID.Kind != model.ProposalTargetCoreMembership {
		return nil, nil, model.NewError(model.ErrorConflict, "missing core membership base")
	}
	cm, isCur, err := revGetCoreMembershipByRevision(tx, *prop.BaseRevisionID)
	if err != nil || !isCur || !cm.Active || cm.CoreMembershipID != prop.TargetID.CoreMembershipID || cm.AtomRevisionID != expectedAtomRev {
		return nil, nil, model.NewError(model.ErrorConflict, "core membership base changed")
	}
	atom, aCur, err := revGetAtomByRevision(tx, expectedAtomRev)
	if err != nil || !aCur {
		return nil, nil, model.NewError(model.ErrorConflict, "core atom changed")
	}
	return cm, atom, nil
}

func revCreateActiveCoreMembershipTx(
	tx *store.Tx,
	memberID model.CoreMembershipID,
	supersedes *model.RevisionID,
	cand model.Atom,
	scopeIdentity model.CoreScopeIdentity,
	acceptedRevID model.RevisionID,
	nowUS int64,
) (model.AcceptedProposalTarget, string, error) {
	memberRevID := model.NewRevisionID()
	appBytes, _ := codec.MarshalCanonical(cand.ApplicabilityExpr)
	sc, _, err := revCreateSupportContractTx(
		tx, memberRevID.String(), []model.RevisionID{cand.RevisionID}, acceptedRevID,
		string(appBytes), ReviewSupportThreshold{MinimumSurvivingSupport: 1, RequireAuthorization: true}, nowUS,
	)
	if err != nil {
		return model.AcceptedProposalTarget{}, "", err
	}
	cm := ReviewCoreMembership{
		CoreMembershipID:               memberID,
		MembershipRevisionID:           memberRevID,
		AtomRevisionID:                 cand.RevisionID,
		ScopeIdentity:                  scopeIdentity,
		SupportContractRef:             sc.SupportContractRevisionID,
		AuthorizationRevisionRefs:      codec.NonNilSlice[model.RevisionID]{acceptedRevID},
		SupersedesMembershipRevisionID: supersedes,
		CreatedByAcceptanceRef:         acceptedRevID,
		Active:                         true,
	}
	if err := revUpsertCoreMembershipModel(tx, cm, nowUS); err != nil {
		return model.AcceptedProposalTarget{}, "", err
	}
	return model.AcceptedProposalTarget{
		Kind:                 model.AcceptedTargetCoreMembership,
		CoreMembershipID:     memberID,
		MembershipRevisionID: memberRevID,
	}, memberRevID.String(), nil
}

func revMarkCoreWithdrawalTargets(
	atom *model.Atom,
	cm *ReviewCoreMembership,
	changedTargets map[model.RevisionID]model.ProposalTargetID,
	supportSeeds map[model.RevisionID]struct{},
	excludeSuccessors map[string]struct{},
) {
	if atom != nil {
		changedTargets[atom.RevisionID] = model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: atom.AtomID}
		supportSeeds[atom.RevisionID] = struct{}{}
	}
	if cm != nil {
		changedTargets[cm.MembershipRevisionID] = model.ProposalTargetID{Kind: model.ProposalTargetCoreMembership, CoreMembershipID: cm.CoreMembershipID}
		supportSeeds[cm.MembershipRevisionID] = struct{}{}
		excludeSuccessors[cm.MembershipRevisionID.String()] = struct{}{}
	}
}

func (s *ReviewService) revExecuteCoreAcceptTx(
	ctx context.Context,
	tx *store.Tx,
	prop model.RevisionProposal,
	pl model.CoreMembershipProposalPayload,
	req AcceptProposalReq,
	acceptedRevID model.RevisionID,
	obsID model.SourceObservationID,
	nowUS int64,
	changedTargets map[model.RevisionID]model.ProposalTargetID,
	supportSeeds map[model.RevisionID]struct{},
	excludeSuccessors map[string]struct{},
) (model.AcceptedProposalTarget, string, error) {
	switch pl.Action {
	case model.CoreActionCreate:
		cand, err := s.revResolveCoreCandidate(ctx, tx, pl.ScopeIdentity, pl.AtomRevisionID)
		if err != nil {
			return model.AcceptedProposalTarget{}, "", err
		}
		if cand == nil {
			return model.AcceptedProposalTarget{}, "", model.NewError(model.ErrorConflict, "core candidate unavailable")
		}
		if alreadyActive, err := revAnyActiveCoreMember(tx, pl.AtomRevisionID, nil); err != nil {
			return model.AcceptedProposalTarget{}, "", err
		} else if alreadyActive {
			return model.AcceptedProposalTarget{}, "", model.NewError(model.ErrorConflict, "core membership already active")
		}
		return revCreateActiveCoreMembershipTx(tx, model.NewCoreMembershipID(), nil, *cand, pl.ScopeIdentity, acceptedRevID, nowUS)

	case model.CoreActionDeprecate:
		cm, atom, err := revLoadActiveCoreBase(tx, prop, pl.AtomRevisionID)
		if err != nil {
			return model.AcceptedProposalTarget{}, "", err
		}
		withdrawn, err := revCoreWithdrawalSuccessor(*atom, model.NewRevisionID(), obsID, nowUS)
		if err != nil {
			return model.AcceptedProposalTarget{}, "", err
		}
		if err := revUpsertAtomModel(tx, withdrawn, nil); err != nil {
			return model.AcceptedProposalTarget{}, "", err
		}
		retiredCM := cm.WithdrawalSuccessor(model.NewRevisionID(), withdrawn.RevisionID, acceptedRevID)
		if err := revUpsertCoreMembershipModel(tx, retiredCM, nowUS); err != nil {
			return model.AcceptedProposalTarget{}, "", err
		}
		revMarkCoreWithdrawalTargets(atom, cm, changedTargets, supportSeeds, excludeSuccessors)
		return model.AcceptedProposalTarget{
			Kind:                 model.AcceptedTargetCoreMembership,
			CoreMembershipID:     retiredCM.CoreMembershipID,
			MembershipRevisionID: retiredCM.MembershipRevisionID,
		}, retiredCM.MembershipRevisionID.String(), nil

	case model.CoreActionReplace:
		cm, oldAtom, err := revLoadActiveCoreBase(tx, prop, pl.CurrentAtomRevisionID)
		if err != nil {
			return model.AcceptedProposalTarget{}, "", err
		}
		newAtom, err := s.revResolveCoreCandidate(ctx, tx, pl.ScopeIdentity, pl.ReplacementAtomRevisionID)
		if err != nil {
			return model.AcceptedProposalTarget{}, "", err
		}
		if newAtom == nil || !CoreMatchesProtectedConflictPair(pl.ScopeIdentity, *oldAtom, *newAtom) {
			return model.AcceptedProposalTarget{}, "", model.NewError(model.ErrorConflict, "core replacement candidate invalid")
		}
		if alreadyActive, err := revAnyActiveCoreMember(tx, newAtom.RevisionID, nil); err != nil {
			return model.AcceptedProposalTarget{}, "", err
		} else if alreadyActive {
			return model.AcceptedProposalTarget{}, "", model.NewError(model.ErrorConflict, "replacement atom already active in core")
		}
		withdrawnOld, err := revCoreWithdrawalSuccessor(*oldAtom, model.NewRevisionID(), obsID, nowUS)
		if err != nil {
			return model.AcceptedProposalTarget{}, "", err
		}
		if err := revUpsertAtomModel(tx, withdrawnOld, nil); err != nil {
			return model.AcceptedProposalTarget{}, "", err
		}
		prevRev := cm.MembershipRevisionID
		target, matRef, err := revCreateActiveCoreMembershipTx(tx, cm.CoreMembershipID, &prevRev, *newAtom, pl.ScopeIdentity, acceptedRevID, nowUS)
		if err != nil {
			return model.AcceptedProposalTarget{}, "", err
		}
		revMarkCoreWithdrawalTargets(oldAtom, cm, changedTargets, supportSeeds, excludeSuccessors)
		return target, matRef, nil

	case model.CoreActionDeclareConflict:
		left, lCur, errL := revGetAtomByRevision(tx, pl.LeftAtomRevisionID)
		right, rCur, errR := revGetAtomByRevision(tx, pl.RightAtomRevisionID)
		if errL != nil || errR != nil || !lCur || !rCur || !CoreMatchesProtectedConflictPair(pl.ScopeIdentity, *left, *right) {
			return model.AcceptedProposalTarget{}, "", model.NewError(model.ErrorConflict, "core conflict pair not current")
		}
		resProp := model.RevisionProposal{
			ProposalID:         model.NewRevisionProposalID(),
			ProposalRevisionID: model.NewRevisionID(),
			TargetKind:         model.ProposalTargetCoreMembership,
			Operation:          model.ProposalOpCreate,
			Payload: model.ProposalPayload{
				Kind: model.ProposalTargetCoreMembership,
				CoreMembership: &model.CoreMembershipProposalPayload{
					Action:              model.CoreActionResolveConflict,
					LeftAtomRevisionID:  pl.LeftAtomRevisionID,
					RightAtomRevisionID: pl.RightAtomRevisionID,
					ScopeIdentity:       pl.ScopeIdentity,
				},
			},
			EvidenceRefs:     revNormalizeStrings(append(slices.Clone(prop.EvidenceRefs), acceptedRevID.String())),
			SourceCohortRefs: prop.SourceCohortRefs,
			Eligibility:      model.EligibilityManualRequired,
			Status:           model.ProposalStatusPending,
			WaitingOn:        codec.NonNilSlice[model.ProposalWaitingOn]{},
			CreatedBy:        model.ProposalCreatedBySystem,
			CreatedAtUS:      nowUS,
		}
		if err := resProp.Seal(); err != nil {
			return model.AcceptedProposalTarget{}, "", err
		}
		if err := revUpsertProposalModel(tx, resProp, true, nowUS); err != nil {
			return model.AcceptedProposalTarget{}, "", err
		}
		supportSeeds[left.RevisionID] = struct{}{}
		supportSeeds[right.RevisionID] = struct{}{}
		return model.AcceptedProposalTarget{Kind: model.AcceptedTargetCoreConflict}, resProp.ProposalID.String(), nil

	case model.CoreActionResolveConflict:
		if req.KeepCoreAtom == nil {
			return model.AcceptedProposalTarget{}, "", model.NewError(model.ErrorInvalidInput, "resolve_conflict requires keep_core_atom")
		}
		var loserRev model.RevisionID
		switch *req.KeepCoreAtom {
		case pl.LeftAtomRevisionID:
			loserRev = pl.RightAtomRevisionID
		case pl.RightAtomRevisionID:
			loserRev = pl.LeftAtomRevisionID
		default:
			return model.AcceptedProposalTarget{}, "", model.NewError(model.ErrorInvalidInput, "keep_core_atom must match left or right conflict revision")
		}
		loserAtom, lCur, err := revGetAtomByRevision(tx, loserRev)
		if err != nil || !lCur {
			return model.AcceptedProposalTarget{}, "", model.NewError(model.ErrorConflict, "conflict loser atom no longer current")
		}
		withdrawnLoser, err := revCoreWithdrawalSuccessor(*loserAtom, model.NewRevisionID(), obsID, nowUS)
		if err != nil {
			return model.AcceptedProposalTarget{}, "", err
		}
		if err := revUpsertAtomModel(tx, withdrawnLoser, nil); err != nil {
			return model.AcceptedProposalTarget{}, "", err
		}
		revMarkCoreWithdrawalTargets(loserAtom, nil, changedTargets, supportSeeds, excludeSuccessors)

		members, err := revListCurrentCoreMemberships(tx)
		if err != nil {
			return model.AcceptedProposalTarget{}, "", err
		}
		for _, m := range members {
			if m.Active && m.AtomRevisionID == loserRev {
				retired := m.WithdrawalSuccessor(model.NewRevisionID(), withdrawnLoser.RevisionID, acceptedRevID)
				if err := revUpsertCoreMembershipModel(tx, retired, nowUS); err != nil {
					return model.AcceptedProposalTarget{}, "", err
				}
				mc := m
				revMarkCoreWithdrawalTargets(nil, &mc, changedTargets, supportSeeds, excludeSuccessors)
			}
		}

		structHash, err := revAtomSemanticStructureHash(withdrawnLoser)
		if err != nil {
			return model.AcceptedProposalTarget{}, "", err
		}
		return model.AcceptedProposalTarget{
			Kind:           model.AcceptedTargetAtom,
			AtomID:         withdrawnLoser.AtomID,
			AtomRevisionID: withdrawnLoser.RevisionID,
			StructureHash:  structHash,
		}, withdrawnLoser.RevisionID.String(), nil

	default:
		return model.AcceptedProposalTarget{}, "", model.NewError(model.ErrorInvalidInput, "unknown core membership action")
	}
}
