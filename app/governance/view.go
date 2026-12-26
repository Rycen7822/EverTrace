package governance

import (
	"context"
	"errors"
	"slices"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/store"
)

type ProposalReviewQuery struct {
	ProposalID         model.RevisionProposalID
	ExpectedRevisionID model.RevisionID
	ExpectedFrontier   uint64 // Optional; ignored under 1-step revision-based review
	ExpectedDigest     string // Optional; ignored under 1-step revision-based review
}

type CoreConflictPair struct {
	Left  model.Atom `json:"left"`
	Right model.Atom `json:"right"`
}

type ProposalReviewView struct {
	Frontier                    uint64                          `json:"frontier"`
	Conflict                    bool                            `json:"conflict"`
	Missing                     bool                            `json:"missing"`
	AccessDenied                bool                            `json:"access_denied"`
	Proposal                    *model.RevisionProposal         `json:"proposal,omitempty"`
	BaseAtom                    *model.Atom                     `json:"base_atom,omitempty"`
	BaseProcedure               *model.ProcedureRevision        `json:"base_procedure,omitempty"`
	BaseProcedureState          model.ProcedurePublicationState `json:"base_procedure_state,omitempty"`
	BaseCoreMembership          *ReviewCoreMembership           `json:"base_core_membership,omitempty"`
	CoreAnchor                  *model.Atom                     `json:"core_anchor,omitempty"`
	CoreConflictPair            *CoreConflictPair               `json:"core_conflict_pair,omitempty"`
	Reauthorization             *model.ObjectReauthorizationRef `json:"reauthorization,omitempty"`
	ConfirmationDigest          string                          `json:"confirmation_digest,omitempty"`
	PlainAcceptEligible         bool                            `json:"plain_accept_eligible"`
	CanKeepCoreAtom             bool                            `json:"can_keep_core_atom"`
	WebAcceptAvailable          bool                            `json:"web_accept_available"`
	WebEditAvailable            bool                            `json:"web_edit_available"`
	WebDispositionAvailable     bool                            `json:"web_disposition_available"`
	WebSupportRepair            bool                            `json:"web_support_repair"`
	IsProcedureDeprecateNoDraft bool                            `json:"is_procedure_deprecate_no_draft"`
}

func (s *ReviewService) ReadProposalReview(ctx context.Context, q ProposalReviewQuery) (*ProposalReviewView, error) {
	if err := q.ProposalID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid proposal_id")
	}
	if err := q.ExpectedRevisionID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid expected_revision_id")
	}
	var view *ProposalReviewView
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		view, err = s.revInspectProposalTx(ctx, rx, q)
		return err
	})
	return view, err
}

func (s *ReviewService) revInspectProposalTx(ctx context.Context, r store.Reader, q ProposalReviewQuery) (*ProposalReviewView, error) {
	frontier, err := store.GetFrontier(r)
	if err != nil {
		return nil, err
	}
	g, ok := govStoreReader(r)
	if !ok {
		return &ProposalReviewView{Frontier: frontier, Missing: true}, nil
	}
	propRow, err := g.GetProposalByRef(q.ProposalID.String())
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return &ProposalReviewView{Frontier: frontier, Missing: true}, nil
		}
		return nil, err
	}
	if !propRow.IsCurrent || propRow.ProposalID != q.ProposalID.String() {
		return &ProposalReviewView{Frontier: frontier, Missing: true}, nil
	}
	prop, err := govDecodeStrict[model.RevisionProposal](propRow.PayloadJSON, "proposal "+q.ProposalID.String())
	if err != nil {
		return nil, err
	}
	if !prop.Status.IsOpen() && prop.Status != model.ProposalStatusDeferred {
		return &ProposalReviewView{Frontier: frontier, Missing: true}, nil
	}
	if prop.ProposalRevisionID != q.ExpectedRevisionID {
		return &ProposalReviewView{Frontier: frontier, Conflict: true}, nil
	}

	ok, err = s.revCanAccessProposalRow(ctx, r, *propRow, prop)
	if err != nil {
		return nil, err
	}
	if !ok {
		return &ProposalReviewView{Frontier: frontier, AccessDenied: true}, nil
	}

	out := &ProposalReviewView{
		Frontier: frontier,
		Proposal: &prop,
	}

	adm, reauthRef, err := revClassifyDeletionAdmission(r, prop)
	if err != nil {
		return nil, err
	}
	if adm == DeletionHistoricalConflict {
		out.Reauthorization = reauthRef
	}

	baseCurrent := true
	if prop.BaseRevisionID != nil && prop.TargetID != nil {
		switch prop.TargetID.Kind {
		case model.ProposalTargetAtom:
			a, isCur, err := revGetAtomByRevision(r, *prop.BaseRevisionID)
			if err != nil || !isCur || a.AtomID != prop.TargetID.AtomID {
				baseCurrent = false
			} else if ok, err := s.revCanAccessScope(ctx, r, a.Scope); err != nil {
				return nil, err
			} else if !ok {
				baseCurrent = false
			} else {
				out.BaseAtom = a
			}
		case model.ProposalTargetProcedure:
			pr, pub, isCur, err := revGetProcedureByRevision(r, *prop.BaseRevisionID)
			if err != nil || !isCur || pr.ProcedureID != prop.TargetID.ProcedureID {
				baseCurrent = false
			} else if ok, err := s.revCanAccessScope(ctx, r, pr.Draft.Scope); err != nil {
				return nil, err
			} else if !ok {
				baseCurrent = false
			} else {
				out.BaseProcedure = pr
				out.BaseProcedureState = pub
			}
		case model.ProposalTargetCoreMembership:
			cm, isCur, err := revGetCoreMembershipByRevision(r, *prop.BaseRevisionID)
			if err != nil || !isCur || cm.CoreMembershipID != prop.TargetID.CoreMembershipID || !cm.Active {
				baseCurrent = false
			} else if ok, err := s.revCanAccessScope(ctx, r, cm.ScopeIdentity.AsScope()); err != nil {
				return nil, err
			} else if !ok {
				baseCurrent = false
			} else {
				out.BaseCoreMembership = cm
			}
		}
	}

	open := prop.Status.IsOpen() && prop.Eligibility != model.EligibilityAutoEligibleFull
	canAccept := false

	switch prop.Payload.Kind {
	case model.ProposalTargetAtom:
		pl := prop.Payload.Atom
		switch pl.Operation {
		case model.ProposalOpCreate, model.ProposalOpReplace, model.ProposalOpReclassify:
			out.PlainAcceptEligible = open
			if pl.Draft != nil && pl.Draft.Scope.Kind == model.ScopeGlobal {
				supOK, err := s.revGlobalAtomSupportsCurrent(ctx, r, pl.Draft.SupportsRevisionRefs, s.revNowUS())
				if err != nil {
					return nil, err
				}
				canAccept = open && baseCurrent && supOK
				if pl.Operation == model.ProposalOpReplace && out.BaseAtom != nil &&
					!slices.Equal(out.BaseAtom.SupportsRevisionRefs, pl.Draft.SupportsRevisionRefs) {
					out.WebSupportRepair = canAccept
				}
			} else {
				canAccept = open && baseCurrent
			}
		case model.ProposalOpDeprecate:
			out.PlainAcceptEligible = open && baseCurrent && out.BaseAtom != nil && out.BaseAtom.LifecycleStatus == model.AtomLifecycleActive
			canAccept = out.PlainAcceptEligible
		}

	case model.ProposalTargetProcedure:
		pl := prop.Payload.Procedure
		switch pl.Operation {
		case model.ProposalOpCreate, model.ProposalOpReplace:
			out.PlainAcceptEligible = open
			if pl.Draft != nil && pl.Draft.Scope.Kind == model.ScopeGlobal {
				supOK, err := s.revGlobalAtomSupportsCurrent(ctx, r, pl.Draft.SupportRevisionRefs, s.revNowUS())
				if err != nil {
					return nil, err
				}
				canAccept = open && baseCurrent && supOK
				if pl.Operation == model.ProposalOpReplace && out.BaseProcedure != nil &&
					!slices.Equal(out.BaseProcedure.Draft.SupportRevisionRefs, pl.Draft.SupportRevisionRefs) {
					out.WebSupportRepair = canAccept
				}
			} else {
				canAccept = open && baseCurrent
			}
		case model.ProposalOpDeprecate:
			out.IsProcedureDeprecateNoDraft = true
			validPub := out.BaseProcedureState == model.ProcedureActiveProbationary ||
				out.BaseProcedureState == model.ProcedureActiveStable ||
				out.BaseProcedureState == model.ProcedureReviewHold ||
				out.BaseProcedureState == model.ProcedureSuspended
			out.PlainAcceptEligible = open && baseCurrent && out.BaseProcedure != nil && validPub
			canAccept = out.PlainAcceptEligible
		}

	case model.ProposalTargetCoreMembership:
		pl := prop.Payload.CoreMembership
		switch pl.Action {
		case model.CoreActionCreate:
			cand, err := s.revResolveCoreCandidate(ctx, r, pl.ScopeIdentity, pl.AtomRevisionID)
			if err != nil {
				return nil, err
			}
			alreadyActive, err := revAnyActiveCoreMember(r, pl.AtomRevisionID, nil)
			if err != nil {
				return nil, err
			}
			if cand != nil && !alreadyActive {
				out.CoreAnchor = cand
				out.PlainAcceptEligible = open
				canAccept = open
			}
		case model.CoreActionDeprecate:
			if out.BaseCoreMembership != nil && out.BaseCoreMembership.AtomRevisionID == pl.AtomRevisionID {
				a, isCur, err := revGetAtomByRevision(r, pl.AtomRevisionID)
				if err == nil && isCur && CoreScopePermitsAtom(pl.ScopeIdentity, *a) && a.Authority == model.AuthorityUserExplicit {
					if ok, err := s.revCanAccessScope(ctx, r, a.Scope); err != nil {
						return nil, err
					} else if ok {
						out.CoreAnchor = a
						out.PlainAcceptEligible = open && baseCurrent
						canAccept = out.PlainAcceptEligible
					}
				}
			}
		case model.CoreActionReplace:
			if out.BaseCoreMembership != nil && out.BaseCoreMembership.AtomRevisionID == pl.CurrentAtomRevisionID {
				oldAtom, oldCur, err1 := revGetAtomByRevision(r, pl.CurrentAtomRevisionID)
				newAtom, err2 := s.revResolveCoreCandidate(ctx, r, pl.ScopeIdentity, pl.ReplacementAtomRevisionID)
				alreadyActive, err3 := revAnyActiveCoreMember(r, pl.ReplacementAtomRevisionID, nil)
				if err2 != nil {
					return nil, err2
				}
				if err3 != nil {
					return nil, err3
				}
				if err1 == nil && oldCur && newAtom != nil && !alreadyActive &&
					CoreMatchesProtectedConflictPair(pl.ScopeIdentity, *oldAtom, *newAtom) {
					if ok, err := s.revCanAccessScope(ctx, r, oldAtom.Scope); err != nil {
						return nil, err
					} else if ok {
						out.CoreAnchor = oldAtom
						out.PlainAcceptEligible = open && baseCurrent
						canAccept = out.PlainAcceptEligible
					}
				}
			}
		case model.CoreActionDeclareConflict, model.CoreActionResolveConflict:
			left, lCur, errL := revGetAtomByRevision(r, pl.LeftAtomRevisionID)
			right, rCur, errR := revGetAtomByRevision(r, pl.RightAtomRevisionID)
			if errL == nil && errR == nil && lCur && rCur {
				okL, err := s.revCanAccessScope(ctx, r, left.Scope)
				if err != nil {
					return nil, err
				}
				okR, err := s.revCanAccessScope(ctx, r, right.Scope)
				if err != nil {
					return nil, err
				}
				if okL && okR && CoreMatchesProtectedConflictPair(pl.ScopeIdentity, *left, *right) {
					out.CoreConflictPair = &CoreConflictPair{Left: *left, Right: *right}
					if pl.Action == model.CoreActionDeclareConflict {
						out.PlainAcceptEligible = open
						canAccept = open
					} else {
						out.CanKeepCoreAtom = open
						canAccept = open
					}
				}
			}
		}
	}

	if adm == DeletionFixedSuppression {
		canAccept = false
	}

	out.WebAcceptAvailable = canAccept
	out.WebEditAvailable = canAccept && out.Reauthorization == nil && revCanEditProposal(prop) && !out.WebSupportRepair
	out.WebDispositionAvailable = open && baseCurrent
	return out, nil
}

func (s *ReviewService) revResolveCoreCandidate(
	ctx context.Context,
	r store.Reader,
	scope model.CoreScopeIdentity,
	revID model.RevisionID,
) (*model.Atom, error) {
	currentAtoms, err := revListCurrentAtoms(r)
	if err != nil {
		return nil, err
	}
	cand := CoreReviewableAtom(scope, revID, currentAtoms)
	if cand == nil || !cand.ValidityInterval.Contains(s.revNowUS()) {
		return nil, nil
	}
	if cand.Scope.Kind == model.ScopeGlobal {
		supState, err := revGetAtomSupportState(r, cand.RevisionID)
		if err != nil || supState == nil || *supState != string(SupportStateValid) {
			return nil, nil
		}
	}
	ok, err := s.revCanAccessScope(ctx, r, cand.Scope)
	if err != nil || !ok {
		return nil, err
	}
	return cand, nil
}

func (s *ReviewService) revGlobalAtomSupportsCurrent(
	ctx context.Context, r store.Reader, supportRefs []model.RevisionID, nowUS int64,
) (bool, error) {
	if len(supportRefs) == 0 {
		return false, nil
	}
	for _, ref := range supportRefs {
		a, isCur, err := revGetAtomByRevision(r, ref)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return false, nil
			}
			return false, err
		}
		if !isCur || a.LifecycleStatus != model.AtomLifecycleActive {
			return false, nil
		}
		del, err := store.IsObjectDeleted(r, "atom", a.AtomID.String())
		if err != nil {
			return false, err
		}
		if del || !a.ValidityInterval.Contains(nowUS) {
			return false, nil
		}
		if a.Scope.Kind == model.ScopeGlobal {
			supState, err := revGetAtomSupportState(r, a.RevisionID)
			if err != nil {
				return false, err
			}
			if supState != nil && *supState != string(SupportStateValid) {
				return false, nil
			}
		}
		if ok, err := s.revCanAccessScope(ctx, r, a.Scope); err != nil || !ok {
			return ok, err
		}
	}
	return true, nil
}

func revCanEditProposal(p model.RevisionProposal) bool {
	if !p.Status.IsOpen() || p.Eligibility == model.EligibilityAutoEligibleFull {
		return false
	}
	switch p.Payload.Kind {
	case model.ProposalTargetAtom:
		if p.Payload.Atom == nil || p.Payload.Atom.Draft == nil {
			return false
		}
		switch p.Operation {
		case model.ProposalOpCreate, model.ProposalOpReplace, model.ProposalOpReclassify:
			return p.Payload.Atom.Draft.Scope.IsLocal()
		}
	case model.ProposalTargetProcedure:
		if p.Payload.Procedure == nil || p.Payload.Procedure.Draft == nil {
			return false
		}
		switch p.Operation {
		case model.ProposalOpCreate, model.ProposalOpReplace:
			return true
		}
	}
	return false
}

func revApplyAtomEdit(prop model.RevisionProposal, edit model.WebAtomEdit) (*model.AtomDraft, error) {
	if !revCanEditProposal(prop) || prop.Payload.Kind != model.ProposalTargetAtom || prop.Payload.Atom == nil || prop.Payload.Atom.Draft == nil {
		return nil, model.NewError(model.ErrorInvalidInput, "proposal does not support atom editing")
	}
	orig := *prop.Payload.Atom.Draft
	edited := orig
	edited.Value.Text = edit.Text
	edited.Value.Subject = edit.Subject
	edited.Value.Predicate = edit.Predicate
	if edit.Object != nil {
		v := *edit.Object
		edited.Value.Object = &v
	} else {
		edited.Value.Object = nil
	}
	if err := edited.ValidateUnprivileged(); err != nil {
		return nil, err
	}
	if edited.Equal(orig) {
		return nil, model.NewError(model.ErrorInvalidInput, "edited atom content is unchanged")
	}
	return &edited, nil
}

func revApplyProcedureEdit(prop model.RevisionProposal, edit model.WebProcedureEdit) (*model.ProcedureDraft, error) {
	if !revCanEditProposal(prop) || prop.Payload.Kind != model.ProposalTargetProcedure ||
		prop.Payload.Procedure == nil || prop.Payload.Procedure.Draft == nil {
		return nil, model.NewError(model.ErrorInvalidInput, "proposal does not support procedure editing")
	}
	orig := *prop.Payload.Procedure.Draft
	edited := orig
	edited.Title = edit.Title
	edited.Summary = edit.Summary
	edited.Actions.Stages = codec.NonNilSlice[string](slices.Clone(edit.Stages))
	edited.Done = model.ProcedureDone{
		Success: codec.NonNilSlice[string](slices.Clone(edit.Done.Success)),
		Abort:   codec.NonNilSlice[string](slices.Clone(edit.Done.Abort)),
		Verify:  codec.NonNilSlice[string](slices.Clone(edit.Done.Verify)),
	}
	if err := edited.Validate(); err != nil {
		return nil, err
	}
	if edited.Equal(orig) {
		return nil, model.NewError(model.ErrorInvalidInput, "edited procedure content is unchanged")
	}
	return &edited, nil
}
