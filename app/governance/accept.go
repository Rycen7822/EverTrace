package governance

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/store"
)

type AcceptProposalReq struct {
	RequestID          model.RequestID
	ReviewedFrontier   uint64
	ProposalID         model.RevisionProposalID
	ExpectedRevisionID model.RevisionID
	ExpectedDigest     string
	AtomEdit           *model.WebAtomEdit
	ProcedureEdit      *model.WebProcedureEdit
	Reauthorize        bool
	KeepCoreAtom       *model.RevisionID
}

type revAcceptAuditPayload struct {
	ProposalID         string                  `json:"proposal_id"`
	ExpectedRevisionID string                  `json:"expected_revision_id"`
	ReviewedFrontier   uint64                  `json:"reviewed_frontier"`
	ExpectedDigest     string                  `json:"expected_digest"`
	AtomEdit           *model.WebAtomEdit      `json:"atom_edit,omitempty"`
	ProcedureEdit      *model.WebProcedureEdit `json:"procedure_edit,omitempty"`
	Reauthorize        bool                    `json:"reauthorize,omitempty"`
	KeepCoreAtom       *model.RevisionID       `json:"keep_core_atom,omitempty"`
	AcceptedRevRef     string                  `json:"accepted_revision_ref"`
	MaterializedRef    string                  `json:"materialized_ref,omitempty"`
}

func (s *ReviewService) revCheckAuditReplay(
	ctx context.Context,
	reqID model.RequestID,
	match func(store.GovernanceAuditEvent) (*ReviewActionResult, bool),
) (*ReviewActionResult, bool, error) {
	var existing *store.GovernanceAuditEvent
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		ev, err := revFindAuditByRequestID(rx, reqID.String())
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		existing = ev
		return err
	})
	if err != nil || existing == nil {
		return nil, false, err
	}
	res, ok := match(*existing)
	if !ok {
		return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "idempotency_conflict"}, true, nil
	}
	return res, true, nil
}

type revReviewCommitFn = func(tx *store.Tx, curProp model.RevisionProposal) (*ReviewActionResult, error)

func (s *ReviewService) revRunProposalReviewTx(
	ctx context.Context,
	reqID model.RequestID,
	query ProposalReviewQuery,
	matchReplay func(store.GovernanceAuditEvent) (*ReviewActionResult, bool),
	prepare func(view *ProposalReviewView, readFrontier uint64) (*ReviewActionResult, revReviewCommitFn, error),
) (*ReviewActionResult, error) {
	if err := reqID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	if err := query.ProposalID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid proposal_id")
	}
	if err := query.ExpectedRevisionID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid expected_revision_id")
	}

	if replay, handled, err := s.revCheckAuditReplay(ctx, reqID, matchReplay); err != nil {
		return nil, err
	} else if handled {
		return replay, nil
	}

	for attempt := 0; attempt < MaxFrontierRetries; attempt++ {
		var readFrontier uint64
		var view *ProposalReviewView
		err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			var err error
			readFrontier, err = revGetFrontier(rx)
			if err != nil {
				return err
			}
			view, err = s.revInspectProposalTx(ctx, rx, query)
			return err
		})
		if err != nil {
			return nil, err
		}
		if view.Conflict {
			return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}, nil
		}

		early, commitFn, err := prepare(view, readFrontier)
		if err != nil {
			return nil, err
		}
		if early != nil {
			return early, nil
		}

		if s.revBeforeCommitHook != nil {
			s.revBeforeCommitHook(attempt)
		}

		result, txErr := s.revWithActionTx(ctx, func(tx *store.Tx) (*ReviewActionResult, error) {
			if existing, err := revFindAuditByRequestID(tx, reqID.String()); err == nil && existing != nil {
				if res, ok := matchReplay(*existing); ok {
					return nil, &revNoopRollback{res: res}
				}
				return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "idempotency_conflict"}}
			}

			preTxFrontier := uint64(tx.Seq() - 1)
			curProp, curSeq, err := revGetCurrentProposal(tx, query.ProposalID)
			if err != nil || curProp.ProposalRevisionID != query.ExpectedRevisionID || !curProp.Status.IsOpen() {
				return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}}
			}
			if preTxFrontier != readFrontier {
				if query.ExpectedFrontier > 0 && (query.ExpectedFrontier < uint64(curSeq) || query.ExpectedFrontier > preTxFrontier) {
					return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}}
				}
				if attempt+1 < MaxFrontierRetries {
					return nil, errRevRetryFrontier
				}
				return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}}
			}

			return commitFn(tx, *curProp)
		})
		if errors.Is(txErr, errRevRetryFrontier) {
			continue
		}
		if txErr != nil {
			return nil, txErr
		}
		return result, nil
	}

	return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}, nil
}

func (s *ReviewService) AcceptProposal(ctx context.Context, req AcceptProposalReq) (*ReviewActionResult, error) {
	if req.AtomEdit != nil && req.ProcedureEdit != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "cannot supply both atom_edit and procedure_edit")
	}
	query := ProposalReviewQuery{
		ProposalID:         req.ProposalID,
		ExpectedRevisionID: req.ExpectedRevisionID,
		ExpectedFrontier:   req.ReviewedFrontier,
	}
	if req.AtomEdit == nil && req.ProcedureEdit == nil {
		query.ExpectedDigest = req.ExpectedDigest
	}
	return s.revRunProposalReviewTx(ctx, req.RequestID,
		query,
		func(ev store.GovernanceAuditEvent) (*ReviewActionResult, bool) { return revMatchAcceptReplay(ev, req) },
		func(view *ProposalReviewView, readFrontier uint64) (*ReviewActionResult, revReviewCommitFn, error) {
			if view.Missing || view.AccessDenied || view.Proposal == nil {
				return &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "web_acceptance_unavailable_for_proposal"}, nil, nil
			}
			var digestFrontier uint64
			var editedAtom *model.AtomDraft
			var editedProc *model.ProcedureDraft
			var reviewDigestHex string
			var reviewDigestBytes [32]byte
			var err error

			if req.AtomEdit != nil || req.ProcedureEdit != nil {
				if !view.WebEditAvailable {
					return &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "web_acceptance_unavailable_for_proposal"}, nil, nil
				}
				digestFrontier = revDigestFrontier(req.ReviewedFrontier, readFrontier)
				var opts ReviewDigestOptions
				if req.AtomEdit != nil {
					editedAtom, err = revApplyAtomEdit(*view.Proposal, *req.AtomEdit)
					if err != nil {
						return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "invalid_edit"}, nil, nil
					}
					opts = ReviewDigestOptions{ActionKind: "edit_atom", EditedAtom: editedAtom}
				} else {
					editedProc, err = revApplyProcedureEdit(*view.Proposal, *req.ProcedureEdit)
					if err != nil {
						return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "invalid_edit"}, nil, nil
					}
					opts = ReviewDigestOptions{ActionKind: "edit_procedure", EditedProcedure: editedProc}
				}
				reviewDigestHex, reviewDigestBytes, err = ComputeReviewDigest(digestFrontier, *view.Proposal, opts)
				if err != nil {
					return nil, nil, err
				}
				if req.ExpectedDigest != "" && req.ExpectedDigest != reviewDigestHex {
					return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}, nil, nil
				}
			} else {
				if !view.WebAcceptAvailable {
					return &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "web_acceptance_unavailable_for_proposal"}, nil, nil
				}
				if (view.Reauthorization != nil) != req.Reauthorize {
					if view.Reauthorization != nil && !req.Reauthorize {
						return &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "web_acceptance_requires_reauthorization"}, nil, nil
					}
					return &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "web_acceptance_action_does_not_match_review"}, nil, nil
				}
				if req.ExpectedDigest != "" && req.ExpectedDigest != view.ConfirmationDigest {
					return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}, nil, nil
				}
				digestFrontier = view.Frontier
				reviewDigestHex = view.ConfirmationDigest
				if rawSum, decErr := hex.DecodeString(reviewDigestHex); decErr == nil && len(rawSum) == 32 {
					copy(reviewDigestBytes[:], rawSum)
				}
			}

			return nil, func(tx *store.Tx, curProp model.RevisionProposal) (*ReviewActionResult, error) {
				return s.revExecuteAcceptTx(
					ctx, tx, curProp, req, digestFrontier, reviewDigestHex, reviewDigestBytes,
					editedAtom, editedProc, view.Reauthorization,
				)
			}, nil
		},
	)
}

func revMatchAcceptReplay(ev store.GovernanceAuditEvent, req AcceptProposalReq) (*ReviewActionResult, bool) {
	if ev.Action != "accept" && ev.Action != "merge" && ev.Action != "edit_accept" && ev.Action != "core_accept" {
		return nil, false
	}
	var saved revAcceptAuditPayload
	if err := codec.UnmarshalStrict([]byte(ev.PayloadJSON), &saved); err != nil {
		return nil, false
	}
	if saved.ProposalID != req.ProposalID.String() ||
		saved.ExpectedRevisionID != req.ExpectedRevisionID.String() ||
		saved.Reauthorize != req.Reauthorize ||
		(req.ExpectedDigest != "" && saved.ExpectedDigest != req.ExpectedDigest) ||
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
	targetProposal    model.RevisionProposal
	req               AcceptProposalReq
	auditID           string
	obsID             model.SourceObservationID
	msgHash           [32]byte
	acceptedRevID     model.RevisionID
	nowUS             int64
	intent            *model.WebAcceptanceIntent
	editedOrigSup     *model.RevisionProposal
	editedNewProp     *model.RevisionProposal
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

func (st *revAcceptState) writeEditProposals() error {
	if st.editedOrigSup != nil {
		if err := revUpsertProposalModel(st.tx, *st.editedOrigSup, true, st.nowUS); err != nil {
			return err
		}
	}
	if st.editedNewProp != nil {
		if err := revUpsertProposalModel(st.tx, *st.editedNewProp, true, st.nowUS); err != nil {
			return err
		}
	}
	return nil
}

func revBuildEditProposals(
	original model.RevisionProposal,
	editedAtom *model.AtomDraft,
	editedProc *model.ProcedureDraft,
	nowUS int64,
) (model.RevisionProposal, model.RevisionProposal, error) {
	sup, err := revStatusSuccessor(original, model.ProposalStatusSuperseded, nil, opsPtr("human_edit_superseded"), nowUS)
	if err != nil {
		return model.RevisionProposal{}, model.RevisionProposal{}, err
	}

	var editedPayload model.ProposalPayload
	if editedAtom != nil {
		editedPayload = model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{
				Operation: original.Operation,
				Draft:     editedAtom,
			},
		}
	} else {
		editedPayload = model.ProposalPayload{
			Kind: model.ProposalTargetProcedure,
			Procedure: &model.ProcedureProposalPayload{
				Operation: original.Operation,
				Draft:     editedProc,
			},
		}
	}

	editedProp := model.RevisionProposal{
		ProposalID:         model.NewRevisionProposalID(),
		ProposalRevisionID: model.NewRevisionID(),
		TargetKind:         original.TargetKind,
		TargetID:           original.TargetID,
		BaseRevisionID:     original.BaseRevisionID,
		Operation:          original.Operation,
		Payload:            editedPayload,
		EvidenceRefs:       original.EvidenceRefs,
		SourceCohortRefs:   original.SourceCohortRefs,
		Eligibility:        model.EligibilityManualRequired,
		Status:             model.ProposalStatusPending,
		WaitingOn:          codec.NonNilSlice[model.ProposalWaitingOn]{},
		CreatedBy:          model.ProposalCreatedByUser,
		CreatedAtUS:        nowUS,
	}
	if err := editedProp.Seal(); err != nil {
		return model.RevisionProposal{}, model.RevisionProposal{}, err
	}
	if err := editedProp.Validate(); err != nil {
		return model.RevisionProposal{}, model.RevisionProposal{}, err
	}
	return sup, editedProp, nil
}

func (s *ReviewService) revExecuteAcceptTx(
	ctx context.Context,
	tx *store.Tx,
	original model.RevisionProposal,
	req AcceptProposalReq,
	digestFrontier uint64,
	reviewDigestHex string,
	reviewDigestBytes [32]byte,
	editedAtom *model.AtomDraft,
	editedProc *model.ProcedureDraft,
	reauthRef *model.ObjectReauthorizationRef,
) (*ReviewActionResult, error) {
	nowUS := s.revNowUS()
	if nowUS < original.CreatedAtUS {
		nowUS = original.CreatedAtUS
	}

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
		reviewDigestHex,
	)
	if err != nil {
		return nil, err
	}

	targetProposal := original
	handledProposals := map[model.RevisionProposalID]struct{}{original.ProposalID: {}}
	actionName := "accept"
	if original.Operation == model.ProposalOpMerge {
		actionName = "merge"
	} else if original.TargetKind == model.ProposalTargetCoreMembership {
		actionName = "core_accept"
	}

	var editedOrigSup, editedNewProp *model.RevisionProposal
	if editedAtom != nil || editedProc != nil {
		actionName = "edit_accept"
		sup, editedProp, err := revBuildEditProposals(original, editedAtom, editedProc, nowUS)
		if err != nil {
			return nil, err
		}
		editedOrigSup = &sup
		editedNewProp = &editedProp
		targetProposal = editedProp
		handledProposals[editedProp.ProposalID] = struct{}{}
	}

	st := &revAcceptState{
		tx:             tx,
		targetProposal: targetProposal,
		req:            req,
		auditID:        auditID,
		obsID:          obsID,
		msgHash:        msgHash,
		acceptedRevID:  model.NewRevisionID(),
		nowUS:          nowUS,
		intent: &model.WebAcceptanceIntent{
			ReviewedFrontier: digestFrontier,
			ReviewDigest:     reviewDigestBytes,
			AtomEdit:         req.AtomEdit,
			ProcedureEdit:    req.ProcedureEdit,
			Reauthorization:  reauthRef,
			KeepCoreAtom:     req.KeepCoreAtom,
		},
		editedOrigSup:     editedOrigSup,
		editedNewProp:     editedNewProp,
		changedTargets:    make(map[model.RevisionID]model.ProposalTargetID),
		supersededProcs:   make(map[model.RevisionID]struct{}),
		supportSeeds:      make(map[model.RevisionID]struct{}),
		excludeSuccessors: make(map[string]struct{}),
	}

	var outcome revAcceptOutcome
	switch targetProposal.Payload.Kind {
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

	audit := ProposalAcceptanceAudit{
		ReviewerIdentity:   "web_user",
		AcceptanceEventRef: auditID,
		AuthorityBasis: model.ProposalAcceptanceAuthority{
			Kind:                     model.AcceptanceAuthorityWebAcceptance,
			UserSourceObservationRef: obsID,
			AuthorizedScopeCeiling:   &outcome.ceilingScope,
			Intent:                   st.intent,
		},
	}
	validating, accepted, err := BuildAcceptedProposalTransition(targetProposal, st.acceptedRevID, outcome.acceptedTarget, audit, nowUS)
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

	if _, err := CascadeSupersedeProposalsTx(tx, st.changedTargets, st.supersededProcs, handledProposals, nowUS); err != nil {
		return nil, err
	}
	if _, _, err := revFanoutSupportPendingTx(tx, st.supportSeeds, st.excludeSuccessors, nowUS); err != nil {
		return nil, err
	}

	auditPayload := revAcceptAuditPayload{
		ProposalID:         original.ProposalID.String(),
		ExpectedRevisionID: original.ProposalRevisionID.String(),
		ReviewedFrontier:   digestFrontier,
		ExpectedDigest:     reviewDigestHex,
		AtomEdit:           req.AtomEdit,
		ProcedureEdit:      req.ProcedureEdit,
		Reauthorize:        req.Reauthorize,
		KeepCoreAtom:       req.KeepCoreAtom,
		AcceptedRevRef:     accepted.ProposalRevisionID.String(),
		MaterializedRef:    outcome.materializedRef,
	}
	if _, err := tx.InsertGovernanceAuditPayload(
		auditID, req.RequestID.String(), "web_user", actionName,
		string(original.TargetKind), original.ProposalID.String(), &reviewDigestHex, nowUS, auditPayload,
	); err != nil {
		return nil, err
	}

	return &ReviewActionResult{
		Status:             ReviewStatusApplied,
		CurrentRevisionRef: accepted.ProposalRevisionID.String(),
		AuditEventRef:      auditID,
	}, nil
}

func (s *ReviewService) acceptAtomTx(ctx context.Context, st *revAcceptState) (revAcceptOutcome, error) {
	tx := st.tx
	prop := st.targetProposal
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
		atom           model.Atom
		supMergedAtoms []model.Atom
		ceilingScope   model.Scope
		err            error
	)
	if pl.Operation == model.ProposalOpDeprecate {
		if baseAtom == nil || baseAtom.LifecycleStatus != model.AtomLifecycleActive {
			return revAcceptOutcome{conflict: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}}, nil
		}
		ceilingScope = baseAtom.Scope
		depScope := baseAtom.Scope
		st.intent.DeprecatedAtomScope = &depScope
		atom, err = revAtomDeprecationSuccessor(*baseAtom, model.NewRevisionID(), prop.ProposalID, st.acceptedRevID, st.nowUS)
		if err != nil {
			return revAcceptOutcome{}, err
		}
		st.changedTargets[baseAtom.RevisionID] = model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: baseAtom.AtomID}
		st.supportSeeds[baseAtom.RevisionID] = struct{}{}
		st.excludeSuccessors[baseAtom.RevisionID.String()] = struct{}{}
	} else {
		if pl.Operation == model.ProposalOpMerge {
			mergedAtoms, err := ValidateAtomMergeTx(tx, prop)
			if err != nil {
				return revAcceptOutcome{conflict: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}}, nil
			}
			for _, ma := range mergedAtoms {
				if ma.AtomID == baseAtom.AtomID {
					continue
				}
				supAt := max(st.nowUS, ma.CreatedAtUS)
				parent := ma.RevisionID
				supAtom := ma
				supAtom.RevisionID = model.NewRevisionID()
				supAtom.ParentRevisionID = &parent
				supAtom.LifecycleStatus = model.AtomLifecycleSuperseded
				supAtom.AcceptedProposalID = &prop.ProposalID
				supAtom.AcceptedProposalRevisionID = &st.acceptedRevID
				supAtom.CreatedAtUS = supAt
				if err := ma.ValidateSuccessor(supAtom); err != nil {
					return revAcceptOutcome{}, err
				}
				supMergedAtoms = append(supMergedAtoms, supAtom)
				st.changedTargets[ma.RevisionID] = model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: ma.AtomID}
				st.supportSeeds[ma.RevisionID] = struct{}{}
			}
		}

		draft := *pl.Draft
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
		valHash, err := draft.Value.ExactHash()
		if err != nil {
			return revAcceptOutcome{}, err
		}
		atomID := model.NewAtomID()
		var parentRev *model.RevisionID
		atomCreated := st.nowUS
		if baseAtom != nil {
			atomID = baseAtom.AtomID
			p := baseAtom.RevisionID
			parentRev = &p
			atomCreated = max(atomCreated, baseAtom.CreatedAtUS)
		}
		accRef := st.auditID
		atom = model.Atom{
			AtomID:                  atomID,
			RevisionID:              model.NewRevisionID(),
			ParentRevisionID:        parentRev,
			Kind:                    draft.Kind,
			EpistemicStatus:         draft.EpistemicStatus,
			LifecycleStatus:         model.AtomLifecycleActive,
			Authority:               model.AuthorityUserExplicit,
			Value:                   draft.Value,
			Scope:                   draft.Scope,
			ConditionIRVersion:      1,
			ApplicabilityExpr:       draft.ApplicabilityExpr,
			FutureCueLifecycleExprs: draft.FutureCueLifecycleExprs,
			ValidityInterval:        draft.ValidityInterval,
			Provenance:              revNormalizeProvenance(draft.Provenance),
			UserAuthorizationProvenance: &model.UserAuthorizationProvenance{
				Mode:                     model.UserAuthWebAcceptance,
				UserSourceObservationRef: st.obsID,
				SourceMessageHash:        st.msgHash,
				ExactValueHash:           valHash,
				AuthorizedScopeCeiling:   ceilingScope,
				AcceptanceEventRef:       &accRef,
			},
			SourceObservationRefs:      draft.SourceObservationRefs,
			EvidenceRefs:               draft.EvidenceRefs,
			SupersedesRevisionRefs:     draft.SupersedesRevisionRefs,
			SupportsRevisionRefs:       draft.SupportsRevisionRefs,
			ContradictsRevisionRefs:    draft.ContradictsRevisionRefs,
			AcceptedProposalID:         &prop.ProposalID,
			AcceptedProposalRevisionID: &st.acceptedRevID,
			CreatedAtUS:                atomCreated,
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
	if err := st.writeEditProposals(); err != nil {
		return revAcceptOutcome{}, err
	}
	for _, supAtom := range supMergedAtoms {
		if err := revUpsertAtomModel(tx, supAtom, nil); err != nil {
			return revAcceptOutcome{}, err
		}
	}
	if err := revUpsertAtomModel(tx, atom, atomSupState); err != nil {
		return revAcceptOutcome{}, err
	}
	if atom.Scope.Kind == model.ScopeGlobal && atom.LifecycleStatus == model.AtomLifecycleActive {
		appBytes, _ := codec.MarshalCanonical(atom.ApplicabilityExpr)
		if _, _, err := revCreateSupportContractTx(
			tx,
			atom.RevisionID.String(),
			atom.SupportsRevisionRefs,
			st.acceptedRevID,
			string(appBytes),
			ReviewSupportThreshold{MinimumSurvivingSupport: 1, RequireAuthorization: true},
			st.nowUS,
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
	prop := st.targetProposal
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
		ceilingScope := baseProc.Revision.Draft.Scope
		depScope := ceilingScope
		st.intent.DeprecatedProcedureScope = &depScope

		if err := st.writeEditProposals(); err != nil {
			return revAcceptOutcome{}, err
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
			ceilingScope:    ceilingScope,
		}, nil
	}

	var toSupersede []revProcedureWithState
	if pl.Operation == model.ProposalOpMerge {
		mergedProcs, err := ValidateProcedureMergeTx(tx, prop)
		if err != nil {
			return revAcceptOutcome{conflict: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}}, nil
		}
		toSupersede = mergedProcs
	} else if baseProc != nil {
		toSupersede = []revProcedureWithState{*baseProc}
	}

	draft := *pl.Draft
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

	if err := st.writeEditProposals(); err != nil {
		return revAcceptOutcome{}, err
	}
	replaceRefs := []string{st.acceptedRevID.String(), st.obsID.String()}
	for _, sp := range toSupersede {
		fromS := sp.PublicationState
		if _, err := revTransitionProcedureTx(
			tx, sp.Revision, &fromS, model.ProcedureSuperseded,
			model.ProcReasonReplaced, nil, sp.SupportState, replaceRefs, st.nowUS,
		); err != nil {
			return revAcceptOutcome{}, err
		}
		st.supersededProcs[sp.Revision.RevisionID] = struct{}{}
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
			tx,
			newRev.RevisionID.String(),
			newRev.Draft.SupportRevisionRefs,
			st.acceptedRevID,
			string(appBytes),
			ReviewSupportThreshold{MinimumSurvivingSupport: 1, RequireAuthorization: true},
			st.nowUS,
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
	pl := st.targetProposal.Payload.CoreMembership
	target, matRef, err := s.revExecuteCoreAcceptTx(
		ctx, st.tx, st.targetProposal, *pl, st.req, st.acceptedRevID, st.obsID, st.nowUS,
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
		tx,
		memberRevID.String(),
		[]model.RevisionID{cand.RevisionID},
		acceptedRevID,
		string(appBytes),
		ReviewSupportThreshold{MinimumSurvivingSupport: 1, RequireAuthorization: true},
		nowUS,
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
