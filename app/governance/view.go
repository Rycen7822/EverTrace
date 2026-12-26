package governance

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"

	"evertrace/core/canonical"
	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
)

type ProposalReviewQuery struct {
	ProposalID         model.RevisionProposalID
	ExpectedRevisionID model.RevisionID
	ExpectedFrontier   uint64 // 0 = use current frontier; >0 tolerates proposal_seq <= ExpectedFrontier <= current_frontier
	ExpectedDigest     string
}

type RecheckProposalReq struct {
	ProposalID         model.RevisionProposalID
	ExpectedRevisionID model.RevisionID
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
	MergeAndAcceptEligible      bool                            `json:"merge_and_accept_eligible"`
	CanKeepCoreAtom             bool                            `json:"can_keep_core_atom"`
	WebAcceptAvailable          bool                            `json:"web_accept_available"`
	WebEditAvailable            bool                            `json:"web_edit_available"`
	WebDispositionAvailable     bool                            `json:"web_disposition_available"`
	WebSupportRepair            bool                            `json:"web_support_repair"`
	IsProcedureDeprecateNoDraft bool                            `json:"is_procedure_deprecate_no_draft"`
}

type AtomEditPreviewReq struct {
	ProposalID         model.RevisionProposalID
	ExpectedRevisionID model.RevisionID
	ExpectedFrontier   uint64
	Edit               model.WebAtomEdit
}

type ProcedureEditPreviewReq struct {
	ProposalID         model.RevisionProposalID
	ExpectedRevisionID model.RevisionID
	ExpectedFrontier   uint64
	Edit               model.WebProcedureEdit
}

type ProposalEditPreview struct {
	Frontier             uint64                   `json:"frontier"`
	ProposalID           model.RevisionProposalID `json:"proposal_id"`
	ProposalRevisionID   model.RevisionID         `json:"proposal_revision_id"`
	EditedAtomDraft      *model.AtomDraft         `json:"edited_atom_draft,omitempty"`
	EditedProcedureDraft *model.ProcedureDraft    `json:"edited_procedure_draft,omitempty"`
	ConfirmationDigest   string                   `json:"confirmation_digest"`
}

type ReviewDigestOptions struct {
	ActionKind      string
	EditedAtom      *model.AtomDraft
	EditedProcedure *model.ProcedureDraft
	Reauthorization *model.ObjectReauthorizationRef
	DeprecatedScope *model.Scope
}

func ComputeReviewDigest(frontier uint64, prop model.RevisionProposal, opts ReviewDigestOptions) (string, [32]byte, error) {
	if frontier == 0 {
		return "", [32]byte{}, model.NewError(model.ErrorInvalidInput, "review frontier must be > 0")
	}
	kind := opts.ActionKind
	if kind == "" {
		kind = "review"
	}
	baseVal := canonical.Null()
	if prop.BaseRevisionID != nil {
		baseVal = canonical.String(prop.BaseRevisionID.String())
	}
	entries := []canonical.MapEntry{
		canonical.Entry("action_kind", canonical.String(kind)),
		canonical.Entry("frontier", canonical.Uint64(frontier)),
		canonical.Entry("proposal_id", canonical.String(prop.ProposalID.String())),
		canonical.Entry("proposal_revision_id", canonical.String(prop.ProposalRevisionID.String())),
		canonical.Entry("fingerprint", canonical.Bytes(prop.Fingerprint[:])),
		canonical.Entry("base_revision_id", baseVal),
	}
	if opts.EditedAtom != nil {
		entries = append(entries, canonical.Entry("edited_atom", opts.EditedAtom.CanonicalValue()))
	}
	if opts.EditedProcedure != nil {
		entries = append(entries, canonical.Entry("edited_procedure", opts.EditedProcedure.CanonicalValue()))
	}
	if opts.Reauthorization != nil {
		entries = append(entries, canonical.Entry("reauthorization", canonical.Map(
			canonical.Entry("target_kind", canonical.String(string(opts.Reauthorization.Target.Kind))),
			canonical.Entry("target_ref", canonical.String(opts.Reauthorization.Target.ObjectRef())),
			canonical.Entry("deletion_generation", canonical.Uint64(opts.Reauthorization.DeletionGeneration)),
			canonical.Entry("purge_job_audit_ref", canonical.String(opts.Reauthorization.PurgeJobAuditRef)),
		)))
	}
	if opts.DeprecatedScope != nil {
		entries = append(entries, canonical.Entry("deprecated_scope", opts.DeprecatedScope.CanonicalValue()))
	}
	sum, err := canonical.SHA256("web_proposal_review_digest_v2", 2, canonical.Map(entries...))
	if err != nil {
		return "", [32]byte{}, err
	}
	return hex.EncodeToString(sum[:]), sum, nil
}

func (s *ReviewService) RecheckProposal(ctx context.Context, req RecheckProposalReq) (*ProposalReviewView, error) {
	return s.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         req.ProposalID,
		ExpectedRevisionID: req.ExpectedRevisionID,
		ExpectedFrontier:   0,
	})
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
	frontier, err := revGetFrontier(r)
	if err != nil {
		return nil, err
	}
	if q.ExpectedFrontier > 0 && frontier < q.ExpectedFrontier {
		return &ProposalReviewView{Frontier: frontier, Conflict: true}, nil
	}

	prop, propSeq, err := revGetCurrentProposal(r, q.ProposalID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return &ProposalReviewView{Frontier: frontier, Missing: true}, nil
		}
		return nil, err
	}
	if !prop.Status.IsOpen() && prop.Status != model.ProposalStatusDeferred {
		return &ProposalReviewView{Frontier: frontier, Missing: true}, nil
	}
	if prop.ProposalRevisionID != q.ExpectedRevisionID {
		return &ProposalReviewView{Frontier: frontier, Conflict: true}, nil
	}
	if q.ExpectedFrontier > 0 && q.ExpectedFrontier < uint64(propSeq) {
		return &ProposalReviewView{Frontier: frontier, Conflict: true}, nil
	}

	digestFrontier := revDigestFrontier(0, frontier)
	if q.ExpectedDigest != "" {
		digestFrontier = revDigestFrontier(q.ExpectedFrontier, frontier)
	}

	type propScopeCols struct{ repoID, wtID, taskID string }
	pCols, colErr := govQueryRow(r.Conn(), `
		SELECT COALESCE(repository_id, ''), COALESCE(worktree_id, ''), COALESCE(task_id, '')
		FROM proposals
		WHERE proposal_revision_id = ?
	`, func(stmt *sqlite3.Stmt) (propScopeCols, error) {
		return propScopeCols{
			repoID: stmt.ColumnText(0),
			wtID:   stmt.ColumnText(1),
			taskID: stmt.ColumnText(2),
		}, nil
	}, prop.ProposalRevisionID.String())
	if colErr != nil && !errors.Is(colErr, store.ErrNotFound) {
		return nil, colErr
	}
	ok, err := s.revCanAccessInboxProposal(ctx, r, pCols.repoID, pCols.wtID, pCols.taskID, *prop)
	if err != nil {
		return nil, err
	}
	if !ok {
		return &ProposalReviewView{Frontier: frontier, AccessDenied: true}, nil
	}

	out := &ProposalReviewView{
		Frontier: digestFrontier,
		Proposal: prop,
	}

	adm, reauthRef, err := revClassifyDeletionAdmission(r, *prop)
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
			} else {
				ok, err := s.revCanAccessScope(ctx, r, a.Scope)
				if err != nil {
					return nil, err
				}
				if !ok {
					baseCurrent = false
				} else {
					out.BaseAtom = a
				}
			}
		case model.ProposalTargetProcedure:
			pr, pub, isCur, err := revGetProcedureByRevision(r, *prop.BaseRevisionID)
			if err != nil || !isCur || pr.ProcedureID != prop.TargetID.ProcedureID {
				baseCurrent = false
			} else {
				ok, err := s.revCanAccessScope(ctx, r, pr.Draft.Scope)
				if err != nil {
					return nil, err
				}
				if !ok {
					baseCurrent = false
				} else {
					out.BaseProcedure = pr
					out.BaseProcedureState = pub
				}
			}
		case model.ProposalTargetCoreMembership:
			cm, isCur, err := revGetCoreMembershipByRevision(r, *prop.BaseRevisionID)
			if err != nil || !isCur || cm.CoreMembershipID != prop.TargetID.CoreMembershipID || !cm.Active {
				baseCurrent = false
			} else {
				ok, err := s.revCanAccessScope(ctx, r, cm.ScopeIdentity.AsScope())
				if err != nil {
					return nil, err
				}
				if !ok {
					baseCurrent = false
				} else {
					out.BaseCoreMembership = cm
				}
			}
		}
	}

	open := prop.Status.IsOpen() && prop.Eligibility != model.EligibilityAutoEligibleFull
	var digestOpts ReviewDigestOptions
	digestOpts.ActionKind = "review"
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
				if pl.Operation == model.ProposalOpReplace && out.BaseAtom != nil && !slices.Equal(out.BaseAtom.SupportsRevisionRefs, pl.Draft.SupportsRevisionRefs) {
					out.WebSupportRepair = canAccept
				}
			} else {
				canAccept = open && baseCurrent
			}
		case model.ProposalOpDeprecate:
			out.PlainAcceptEligible = open && baseCurrent && out.BaseAtom != nil && out.BaseAtom.LifecycleStatus == model.AtomLifecycleActive
			canAccept = out.PlainAcceptEligible
			if out.BaseAtom != nil {
				sc := out.BaseAtom.Scope
				digestOpts.ActionKind = "deprecate_atom"
				digestOpts.DeprecatedScope = &sc
			}
		case model.ProposalOpMerge:
			atoms, mErr := ValidateAtomMergeTx(r, *prop)
			mergeOK := open && baseCurrent && mErr == nil
			if mergeOK {
				for _, a := range atoms {
					ok, err := s.revCanAccessScope(ctx, r, a.Scope)
					if err != nil {
						return nil, err
					}
					if !ok {
						mergeOK = false
						break
					}
				}
			}
			if mergeOK && pl.Draft != nil && pl.Draft.Scope.Kind == model.ScopeGlobal {
				supOK, err := s.revGlobalAtomSupportsCurrent(ctx, r, pl.Draft.SupportsRevisionRefs, s.revNowUS())
				if err != nil {
					return nil, err
				}
				mergeOK = supOK
			}
			out.MergeAndAcceptEligible = mergeOK
			canAccept = mergeOK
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
			if out.BaseProcedure != nil {
				sc := out.BaseProcedure.Draft.Scope
				digestOpts.ActionKind = "deprecate_procedure"
				digestOpts.DeprecatedScope = &sc
			}
		case model.ProposalOpMerge:
			procs, mErr := ValidateProcedureMergeTx(r, *prop)
			mergeOK := open && baseCurrent && mErr == nil
			if mergeOK {
				for _, pr := range procs {
					ok, err := s.revCanAccessScope(ctx, r, pr.Revision.Draft.Scope)
					if err != nil {
						return nil, err
					}
					if !ok {
						mergeOK = false
						break
					}
				}
			}
			if mergeOK && pl.Draft != nil && pl.Draft.Scope.Kind == model.ScopeGlobal {
				supOK, err := s.revGlobalAtomSupportsCurrent(ctx, r, pl.Draft.SupportRevisionRefs, s.revNowUS())
				if err != nil {
					return nil, err
				}
				mergeOK = supOK
			}
			out.MergeAndAcceptEligible = mergeOK
			canAccept = mergeOK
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
					ok, err := s.revCanAccessScope(ctx, r, a.Scope)
					if err != nil {
						return nil, err
					}
					if ok {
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
					ok, err := s.revCanAccessScope(ctx, r, oldAtom.Scope)
					if err != nil {
						return nil, err
					}
					if ok {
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
						digestOpts.ActionKind = "resolve_core_conflict"
					}
				}
			}
		}
	}

	if out.Reauthorization != nil {
		digestOpts.ActionKind = "reauthorize"
		digestOpts.Reauthorization = out.Reauthorization
		if adm == DeletionFixedSuppression {
			canAccept = false
		}
	}

	digest, _, err := ComputeReviewDigest(digestFrontier, *prop, digestOpts)
	if err != nil {
		return nil, err
	}
	if q.ExpectedDigest != "" && q.ExpectedDigest != digest {
		return &ProposalReviewView{Frontier: frontier, Conflict: true}, nil
	}

	out.ConfirmationDigest = digest
	out.WebAcceptAvailable = canAccept
	out.WebEditAvailable = canAccept && out.Reauthorization == nil && revCanEditProposal(*prop) && !out.WebSupportRepair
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
	if cand == nil {
		return nil, nil
	}
	if !cand.ValidityInterval.Contains(s.revNowUS()) {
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
		del, err := revIsObjectDeleted(r, "atom", a.AtomID.String())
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
		ok, err := s.revCanAccessScope(ctx, r, a.Scope)
		if err != nil || !ok {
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
	if !revCanEditProposal(prop) || prop.Payload.Kind != model.ProposalTargetProcedure || prop.Payload.Procedure == nil || prop.Payload.Procedure.Draft == nil {
		return nil, model.NewError(model.ErrorInvalidInput, "proposal does not support procedure editing")
	}
	orig := *prop.Payload.Procedure.Draft
	if orig.StageAlignment != nil && !slices.Equal(edit.Stages, orig.Actions.Stages) {
		return nil, model.NewError(model.ErrorInvalidInput, "cannot modify stages when stage_alignment is set")
	}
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

func revDigestFrontier(requested, current uint64) uint64 {
	f := current
	if requested > 0 {
		f = requested
	}
	if f == 0 {
		return 1
	}
	return f
}

func (s *ReviewService) revPreviewProposalEdit(
	ctx context.Context,
	proposalID model.RevisionProposalID,
	expectedRevID model.RevisionID,
	expectedFrontier uint64,
	apply func(prop model.RevisionProposal) (ReviewDigestOptions, *model.AtomDraft, *model.ProcedureDraft, error),
) (*ProposalEditPreview, error) {
	var preview *ProposalEditPreview
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		view, err := s.revInspectProposalTx(ctx, rx, ProposalReviewQuery{
			ProposalID:         proposalID,
			ExpectedRevisionID: expectedRevID,
			ExpectedFrontier:   expectedFrontier,
		})
		if err != nil {
			return err
		}
		if view.Conflict || view.Missing || view.AccessDenied || view.Proposal == nil || !view.WebEditAvailable {
			return model.NewError(model.ErrorConflict, "proposal not editable at reviewed frontier")
		}
		opts, editedAtom, editedProc, err := apply(*view.Proposal)
		if err != nil {
			return err
		}
		digestFrontier := view.Frontier
		digest, _, err := ComputeReviewDigest(digestFrontier, *view.Proposal, opts)
		if err != nil {
			return err
		}
		preview = &ProposalEditPreview{
			Frontier:             digestFrontier,
			ProposalID:           view.Proposal.ProposalID,
			ProposalRevisionID:   view.Proposal.ProposalRevisionID,
			EditedAtomDraft:      editedAtom,
			EditedProcedureDraft: editedProc,
			ConfirmationDigest:   digest,
		}
		return nil
	})
	return preview, err
}

func (s *ReviewService) PreviewAtomEdit(ctx context.Context, req AtomEditPreviewReq) (*ProposalEditPreview, error) {
	return s.revPreviewProposalEdit(ctx, req.ProposalID, req.ExpectedRevisionID, req.ExpectedFrontier,
		func(prop model.RevisionProposal) (ReviewDigestOptions, *model.AtomDraft, *model.ProcedureDraft, error) {
			edited, err := revApplyAtomEdit(prop, req.Edit)
			if err != nil {
				return ReviewDigestOptions{}, nil, nil, err
			}
			return ReviewDigestOptions{ActionKind: "edit_atom", EditedAtom: edited}, edited, nil, nil
		})
}

func (s *ReviewService) PreviewProcedureEdit(ctx context.Context, req ProcedureEditPreviewReq) (*ProposalEditPreview, error) {
	return s.revPreviewProposalEdit(ctx, req.ProposalID, req.ExpectedRevisionID, req.ExpectedFrontier,
		func(prop model.RevisionProposal) (ReviewDigestOptions, *model.AtomDraft, *model.ProcedureDraft, error) {
			edited, err := revApplyProcedureEdit(prop, req.Edit)
			if err != nil {
				return ReviewDigestOptions{}, nil, nil, err
			}
			return ReviewDigestOptions{ActionKind: "edit_procedure", EditedProcedure: edited}, nil, edited, nil
		})
}
