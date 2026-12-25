package governance

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"

	"evertrace/internal/canonical"
	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

var errRevRetryFrontier = errors.New("governance: retry frontier")

// InboxQuery configures ReadInbox for pending or automatic review records.
type InboxQuery struct {
	Automatic          bool
	AfterProposalRevID string
	Limit              int
}

// InboxEntry is a single proposal item returned in the review inbox.
type InboxEntry struct {
	Proposal    model.RevisionProposal `json:"proposal"`
	ExplicitAdd bool                   `json:"explicit_add"`
	UpdatedSeq  int64                  `json:"updated_seq"`
}

// InboxPage is the paginated review inbox response.
type InboxPage struct {
	Frontier     uint64       `json:"frontier"`
	Items        []InboxEntry `json:"items"`
	HasMore      bool         `json:"has_more"`
	HasFailedJob bool         `json:"has_failed_job"`
}

// ReadInbox returns pending/deferred proposals (with explicit_add stably pinned
// first while preserving updated_seq DESC, proposal_revision_id DESC within each
// group) or newest-first automatic acceptance audit records.
func (s *ReviewService) ReadInbox(ctx context.Context, q InboxQuery) (*InboxPage, error) {
	limit := q.Limit
	if limit <= 0 || limit > 64 {
		limit = 64
	}
	var page *InboxPage
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		frontier, err := revGetFrontier(rx)
		if err != nil {
			return err
		}
		hasFailed, err := revHasFailedJob(rx)
		if err != nil {
			return err
		}
		if q.Automatic {
			rows, hasMore, err := rx.ListAutomaticAcceptanceRefs(q.AfterProposalRevID, limit)
			if err != nil {
				return err
			}
			items := make([]InboxEntry, 0, len(rows))
			for _, row := range rows {
				var p model.RevisionProposal
				if err := codec.UnmarshalStrict([]byte(row.PayloadJSON), &p); err != nil {
					return fmt.Errorf("%w: decode automatic proposal: %v", store.ErrStoreCorrupt, err)
				}
				items = append(items, InboxEntry{
					Proposal:    p,
					ExplicitAdd: revIsExplicitAddProposal(p),
					UpdatedSeq:  row.UpdatedSeq,
				})
			}
			page = &InboxPage{
				Frontier:     frontier,
				Items:        items,
				HasMore:      hasMore,
				HasFailedJob: hasFailed,
			}
			return nil
		}

		// Pending + Deferred inbox ordered newest-first, then stable-pin explicit_add first.
		stmt, _, err := rx.Conn().Prepare(`
			SELECT p.updated_seq, p.payload_json
			FROM proposals p
			WHERE p.is_current = 1
			  AND p.status IN ('pending', 'deferred')
			  AND (p.repository_id IS NULL OR NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = p.repository_id))
			  AND (p.target_id IS NULL OR NOT EXISTS (SELECT 1 FROM object_deletions od WHERE od.target_kind = p.target_kind AND od.target_id = p.target_id))
			ORDER BY p.updated_seq DESC, p.proposal_revision_id DESC
		`)
		if err != nil {
			return err
		}
		defer stmt.Close()

		all := make([]InboxEntry, 0)
		for stmt.Step() {
			seq := stmt.ColumnInt64(0)
			var p model.RevisionProposal
			if err := codec.UnmarshalStrict([]byte(stmt.ColumnText(1)), &p); err != nil {
				return fmt.Errorf("%w: decode inbox proposal: %v", store.ErrStoreCorrupt, err)
			}
			all = append(all, InboxEntry{
				Proposal:    p,
				ExplicitAdd: revIsExplicitAddProposal(p),
				UpdatedSeq:  seq,
			})
		}
		if err := stmt.Err(); err != nil {
			return err
		}

		// Stable sort: explicit_add (agent_claimed) pinned first; time-descending preserved inside each group.
		sort.SliceStable(all, func(i, j int) bool {
			return all[i].ExplicitAdd && !all[j].ExplicitAdd
		})

		start := 0
		if q.AfterProposalRevID != "" {
			found := false
			for i, it := range all {
				if it.Proposal.ProposalRevisionID.String() == q.AfterProposalRevID {
					start = i + 1
					found = true
					break
				}
			}
			if !found {
				return model.NewError(model.ErrorInvalidInput, "inbox cursor not found")
			}
		}
		rem := all[start:]
		hasMore := len(rem) > limit
		if hasMore {
			rem = rem[:limit]
		}
		page = &InboxPage{
			Frontier:     frontier,
			Items:        rem,
			HasMore:      hasMore,
			HasFailedJob: hasFailed,
		}
		return nil
	})
	return page, err
}

func revIsExplicitAddProposal(p model.RevisionProposal) bool {
	if p.Payload.Kind == model.ProposalTargetAtom && p.Payload.Atom != nil && p.Payload.Atom.Draft != nil {
		return slices.Contains(p.Payload.Atom.Draft.Provenance, model.ProvenanceAgentClaimed)
	}
	return false
}

func revHasFailedJob(r store.Reader) (bool, error) {
	stmt, _, err := r.Conn().Prepare(`SELECT 1 FROM jobs WHERE state = 'failed' LIMIT 1`)
	if err != nil {
		return false, err
	}
	defer stmt.Close()
	if stmt.Step() {
		return true, nil
	}
	return false, stmt.Err()
}

// --- Proposal Review, Recheck & Edit Preview ---

// ProposalReviewQuery queries a single open or deferred proposal for human review.
type ProposalReviewQuery struct {
	ProposalID         model.RevisionProposalID
	ExpectedRevisionID model.RevisionID
	ExpectedFrontier   uint64 // 0 = use current frontier; >0 tolerates proposal_seq <= ExpectedFrontier <= current_frontier
	ExpectedDigest     string // optional digest verification
}

// RecheckProposalReq re-reads a proposal at the current frontier and recalculates
// its confirmation_digest without mutating state.
type RecheckProposalReq struct {
	ProposalID         model.RevisionProposalID
	ExpectedRevisionID model.RevisionID
}

// CoreConflictPair holds both sides of an L3 Core conflict read atomically in one transaction.
type CoreConflictPair struct {
	Left  model.Atom `json:"left"`
	Right model.Atom `json:"right"`
}

// ProposalReviewView is the rich review state returned to the WebUI.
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

// AtomEditPreviewReq previews an atom content edit before confirmation.
type AtomEditPreviewReq struct {
	ProposalID         model.RevisionProposalID
	ExpectedRevisionID model.RevisionID
	ExpectedFrontier   uint64
	Edit               model.WebAtomEdit
}

// ProcedureEditPreviewReq previews a procedure content edit before confirmation.
type ProcedureEditPreviewReq struct {
	ProposalID         model.RevisionProposalID
	ExpectedRevisionID model.RevisionID
	ExpectedFrontier   uint64
	Edit               model.WebProcedureEdit
}

// ProposalEditPreview returns the validated edited draft and its fresh confirmation_digest.
type ProposalEditPreview struct {
	Frontier             uint64                   `json:"frontier"`
	ProposalID           model.RevisionProposalID `json:"proposal_id"`
	ProposalRevisionID   model.RevisionID         `json:"proposal_revision_id"`
	EditedAtomDraft      *model.AtomDraft         `json:"edited_atom_draft,omitempty"`
	EditedProcedureDraft *model.ProcedureDraft    `json:"edited_procedure_draft,omitempty"`
	ConfirmationDigest   string                   `json:"confirmation_digest"`
}

// ReviewDigestOptions specifies the action mode bound into a confirmation digest.
type ReviewDigestOptions struct {
	ActionKind      string // "review" | "deprecate_atom" | "deprecate_procedure" | "resolve_core_conflict" | "reauthorize" | "edit_atom" | "edit_procedure"
	EditedAtom      *model.AtomDraft
	EditedProcedure *model.ProcedureDraft
	Reauthorization *model.ObjectReauthorizationRef
	DeprecatedScope *model.Scope
}

// ComputeReviewDigest computes a deterministic ETC1 SHA-256 confirmation digest
// binding frontier, proposal identity/fingerprint, and optional edit/reauth inputs.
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

// RecheckProposal reads the proposal at the latest frontier and recalculates
// its confirmation_digest so stale UI tabs can re-confirm cleanly.
func (s *ReviewService) RecheckProposal(ctx context.Context, req RecheckProposalReq) (*ProposalReviewView, error) {
	return s.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         req.ProposalID,
		ExpectedRevisionID: req.ExpectedRevisionID,
		ExpectedFrontier:   0,
	})
}

// ReadProposalReview loads a proposal, base revision, core anchors/conflict pair,
// merge eligibility, edit eligibility, and confirmation digest inside one consistent read tx.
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
	// Tolerate active background ticks: proposal_seq <= expected_frontier <= current_frontier (commit f96f5d09).
	if q.ExpectedFrontier > 0 && q.ExpectedFrontier < uint64(propSeq) {
		return &ProposalReviewView{Frontier: frontier, Conflict: true}, nil
	}

	digestFrontier := frontier
	if q.ExpectedFrontier > 0 {
		digestFrontier = q.ExpectedFrontier
	}
	if digestFrontier == 0 {
		digestFrontier = 1
	}

	// Check scope access.
	if sc := revProposalScope(*prop); sc != nil {
		ok, err := s.revCanAccessScope(ctx, r, *sc)
		if err != nil {
			return nil, err
		}
		if !ok {
			return &ProposalReviewView{Frontier: frontier, AccessDenied: true}, nil
		}
	}

	out := &ProposalReviewView{
		Frontier: frontier,
		Proposal: prop,
	}

	// Check deletion admission for reauthorization requirement.
	adm, reauthRef, err := revClassifyDeletionAdmission(r, *prop)
	if err != nil {
		return nil, err
	}
	if adm == DeletionHistoricalConflict {
		out.Reauthorization = reauthRef
	}

	// Load base entity & verify base currentness.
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

	// Compute plain vs merge vs core vs edit eligibility.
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
				// Global creation or support replacement requires valid current support refs.
				supOK, err := revGlobalAtomSupportsCurrent(r, pl.Draft.SupportsRevisionRefs, s.revNowUS())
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
				// web_merge_accessible_at: every merged input MUST be accessible!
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
			out.MergeAndAcceptEligible = mergeOK
			canAccept = mergeOK
		}

	case model.ProposalTargetProcedure:
		pl := prop.Payload.Procedure
		switch pl.Operation {
		case model.ProposalOpCreate, model.ProposalOpReplace:
			out.PlainAcceptEligible = open
			canAccept = open && baseCurrent
			if pl.Operation == model.ProposalOpReplace && out.BaseProcedure != nil && pl.Draft != nil &&
				pl.Draft.Scope.Kind == model.ScopeGlobal &&
				!slices.Equal(out.BaseProcedure.Draft.SupportRevisionRefs, pl.Draft.SupportRevisionRefs) {
				out.WebSupportRepair = canAccept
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
			// Dual-side core_review_pair read atomically inside this single read tx!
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
	out.WebEditAvailable = open && baseCurrent && out.Reauthorization == nil && revCanEditProposal(*prop) && !out.WebSupportRepair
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

func revGlobalAtomSupportsCurrent(r store.Reader, supportRefs []model.RevisionID, nowUS int64) (bool, error) {
	if len(supportRefs) == 0 {
		return false, nil
	}
	for _, ref := range supportRefs {
		a, isCur, err := revGetAtomByRevision(r, ref)
		if err != nil || !isCur || a.LifecycleStatus != model.AtomLifecycleActive {
			return false, nil
		}
		del, err := revIsObjectDeleted(r, "atom", a.AtomID.String())
		if err != nil {
			return false, err
		}
		if del || !a.ValidityInterval.Contains(nowUS) {
			return false, nil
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
	// Scope, applicability, validity, provenance, refs, qualifiers, and critical_revision_refs stay verbatim!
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

// PreviewAtomEdit validates a content-only WebAtomEdit (preserving scope,
// provenance, and conditions) and returns the preview draft + fresh confirmation_digest.
func (s *ReviewService) PreviewAtomEdit(ctx context.Context, req AtomEditPreviewReq) (*ProposalEditPreview, error) {
	var preview *ProposalEditPreview
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		view, err := s.revInspectProposalTx(ctx, rx, ProposalReviewQuery{
			ProposalID:         req.ProposalID,
			ExpectedRevisionID: req.ExpectedRevisionID,
			ExpectedFrontier:   req.ExpectedFrontier,
		})
		if err != nil {
			return err
		}
		if view.Conflict || view.Missing || view.AccessDenied || view.Proposal == nil || !view.WebEditAvailable {
			return model.NewError(model.ErrorConflict, "proposal not editable at reviewed frontier")
		}
		edited, err := revApplyAtomEdit(*view.Proposal, req.Edit)
		if err != nil {
			return err
		}
		digestFrontier := view.Frontier
		if req.ExpectedFrontier > 0 {
			digestFrontier = req.ExpectedFrontier
		}
		if digestFrontier == 0 {
			digestFrontier = 1
		}
		digest, _, err := ComputeReviewDigest(digestFrontier, *view.Proposal, ReviewDigestOptions{
			ActionKind: "edit_atom",
			EditedAtom: edited,
		})
		if err != nil {
			return err
		}
		preview = &ProposalEditPreview{
			Frontier:           digestFrontier,
			ProposalID:         view.Proposal.ProposalID,
			ProposalRevisionID: view.Proposal.ProposalRevisionID,
			EditedAtomDraft:    edited,
			ConfirmationDigest: digest,
		}
		return nil
	})
	return preview, err
}

// PreviewProcedureEdit validates a content-only WebProcedureEdit (preserving
// scope, conditions, and evidence_refs) and returns the preview draft + fresh confirmation_digest.
func (s *ReviewService) PreviewProcedureEdit(ctx context.Context, req ProcedureEditPreviewReq) (*ProposalEditPreview, error) {
	var preview *ProposalEditPreview
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		view, err := s.revInspectProposalTx(ctx, rx, ProposalReviewQuery{
			ProposalID:         req.ProposalID,
			ExpectedRevisionID: req.ExpectedRevisionID,
			ExpectedFrontier:   req.ExpectedFrontier,
		})
		if err != nil {
			return err
		}
		if view.Conflict || view.Missing || view.AccessDenied || view.Proposal == nil || !view.WebEditAvailable {
			return model.NewError(model.ErrorConflict, "proposal not editable at reviewed frontier")
		}
		edited, err := revApplyProcedureEdit(*view.Proposal, req.Edit)
		if err != nil {
			return err
		}
		digestFrontier := view.Frontier
		if req.ExpectedFrontier > 0 {
			digestFrontier = req.ExpectedFrontier
		}
		if digestFrontier == 0 {
			digestFrontier = 1
		}
		digest, _, err := ComputeReviewDigest(digestFrontier, *view.Proposal, ReviewDigestOptions{
			ActionKind:      "edit_procedure",
			EditedProcedure: edited,
		})
		if err != nil {
			return err
		}
		preview = &ProposalEditPreview{
			Frontier:             digestFrontier,
			ProposalID:           view.Proposal.ProposalID,
			ProposalRevisionID:   view.Proposal.ProposalRevisionID,
			EditedProcedureDraft: edited,
			ConfirmationDigest:   digest,
		}
		return nil
	})
	return preview, err
}

// --- Web Accept, Merge-Accept, Edit-and-Accept, Core Conflict/Replace/Withdraw ---

// AcceptProposalReq carries all inputs for Web proposal acceptance.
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

// AcceptProposal executes Web Accept, Merge-Accept, Edit-and-Accept, Reauthorization,
// Support-Repair, or Core Membership Create/Replace/Withdraw/Conflict actions with:
//   - request_id UNIQUE idempotency via governance_audit_events (zero FS CAS ceremony);
//   - MAX_FRONTIER_RETRIES = 3 tolerating unrelated live background ticks;
//   - Pending -> Validating(reason=nil) -> Accepted FSM transition;
//   - cascading supersede of competing open proposals on modified bases.
func (s *ReviewService) AcceptProposal(ctx context.Context, req AcceptProposalReq) (*ReviewActionResult, error) {
	if err := req.RequestID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	if err := req.ProposalID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid proposal_id")
	}
	if err := req.ExpectedRevisionID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid expected_revision_id")
	}
	if req.AtomEdit != nil && req.ProcedureEdit != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "cannot supply both atom_edit and procedure_edit")
	}

	// Step 1: Idempotent replay check in governance_audit_events.
	if replay, handled, err := s.revCheckAcceptReplay(ctx, req); err != nil {
		return nil, err
	} else if handled {
		return replay, nil
	}

	// Step 2: Optimistic concurrency loop with MaxFrontierRetries = 3.
	for attempt := 0; attempt < MaxFrontierRetries; attempt++ {
		var readFrontier uint64
		var view *ProposalReviewView
		var editedAtom *model.AtomDraft
		var editedProc *model.ProcedureDraft
		var reviewDigestHex string
		var reviewDigestBytes [32]byte

		err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			var err error
			readFrontier, err = revGetFrontier(rx)
			if err != nil {
				return err
			}
			view, err = s.revInspectProposalTx(ctx, rx, ProposalReviewQuery{
				ProposalID:         req.ProposalID,
				ExpectedRevisionID: req.ExpectedRevisionID,
				ExpectedFrontier:   req.ReviewedFrontier,
			})
			return err
		})
		if err != nil {
			return nil, err
		}
		if view.Conflict {
			return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}, nil
		}
		if view.Missing || view.AccessDenied || view.Proposal == nil {
			return &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "web_acceptance_unavailable_for_proposal"}, nil
		}

		digestFrontier := req.ReviewedFrontier
		if digestFrontier == 0 {
			digestFrontier = readFrontier
			if digestFrontier == 0 {
				digestFrontier = 1
			}
		}

		if req.AtomEdit != nil || req.ProcedureEdit != nil {
			if !view.WebEditAvailable {
				return &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "web_acceptance_unavailable_for_proposal"}, nil
			}
			var opts ReviewDigestOptions
			if req.AtomEdit != nil {
				editedAtom, err = revApplyAtomEdit(*view.Proposal, *req.AtomEdit)
				if err != nil {
					return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "invalid_edit"}, nil
				}
				opts = ReviewDigestOptions{ActionKind: "edit_atom", EditedAtom: editedAtom}
			} else {
				editedProc, err = revApplyProcedureEdit(*view.Proposal, *req.ProcedureEdit)
				if err != nil {
					return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "invalid_edit"}, nil
				}
				opts = ReviewDigestOptions{ActionKind: "edit_procedure", EditedProcedure: editedProc}
			}
			reviewDigestHex, reviewDigestBytes, err = ComputeReviewDigest(digestFrontier, *view.Proposal, opts)
			if err != nil {
				return nil, err
			}
			if req.ExpectedDigest != "" && req.ExpectedDigest != reviewDigestHex {
				return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}, nil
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
			if req.ExpectedDigest != "" && req.ExpectedDigest != view.ConfirmationDigest {
				return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}, nil
			}
			reviewDigestHex = view.ConfirmationDigest
			rawSum, decErr := hex.DecodeString(reviewDigestHex)
			if decErr == nil && len(rawSum) == 32 {
				copy(reviewDigestBytes[:], rawSum)
			}
		}

		// Optional test hook to inject concurrent background ticks right before write tx!
		if s.revBeforeCommitHook != nil {
			s.revBeforeCommitHook(attempt)
		}

		var result *ReviewActionResult
		txErr := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
			// Check idempotency again inside serialized write tx.
			if existing, err := revFindAuditByRequestID(tx, req.RequestID.String()); err == nil && existing != nil {
				res, match := revMatchAcceptReplay(*existing, req)
				if match {
					result = res
					return nil
				}
				result = &ReviewActionResult{Status: ReviewStatusConflict, Reason: "idempotency_conflict"}
				return nil
			}

			// Note: WithWriteTx already bumped seq_counter by 1 for this tx, so the
			// pre-tx frontier is uint64(tx.Seq() - 1).
			preTxFrontier := uint64(tx.Seq() - 1)
			if preTxFrontier != readFrontier {
				// Another background tick committed between our read and this write tx!
				// Check if our proposal itself is still unchanged; if so, retry up to MaxFrontierRetries.
				curProp, curSeq, err := revGetCurrentProposal(tx, req.ProposalID)
				if err != nil || curProp.ProposalRevisionID != req.ExpectedRevisionID || !curProp.Status.IsOpen() {
					result = &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}
					return nil
				}
				if req.ReviewedFrontier > 0 && (req.ReviewedFrontier < uint64(curSeq) || req.ReviewedFrontier > preTxFrontier) {
					result = &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}
					return nil
				}
				if attempt+1 < MaxFrontierRetries {
					return errRevRetryFrontier
				}
				result = &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}
				return nil
			}

			// Re-verify proposal is still current & open inside the write tx.
			curProp, _, err := revGetCurrentProposal(tx, req.ProposalID)
			if err != nil || curProp.ProposalRevisionID != req.ExpectedRevisionID || !curProp.Status.IsOpen() {
				result = &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}
				return nil
			}

			var errExec error
			result, errExec = s.revExecuteAcceptTx(ctx, tx, *curProp, req, digestFrontier, reviewDigestHex, reviewDigestBytes, editedAtom, editedProc, view.Reauthorization)
			return errExec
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

func (s *ReviewService) revCheckAcceptReplay(ctx context.Context, req AcceptProposalReq) (*ReviewActionResult, bool, error) {
	var existing *store.GovernanceAuditEvent
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		ev, err := revFindAuditByRequestID(rx, req.RequestID.String())
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		existing = ev
		return err
	})
	if err != nil || existing == nil {
		return nil, false, err
	}
	res, match := revMatchAcceptReplay(*existing, req)
	if !match {
		return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "idempotency_conflict"}, true, nil
	}
	return res, true, nil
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
		saved.Reauthorize != req.Reauthorize {
		return nil, false
	}
	if req.ExpectedDigest != "" && saved.ExpectedDigest != req.ExpectedDigest {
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
	if (saved.KeepCoreAtom == nil) != (req.KeepCoreAtom == nil) ||
		(saved.KeepCoreAtom != nil && *saved.KeepCoreAtom != *req.KeepCoreAtom) {
		return nil, false
	}
	return &ReviewActionResult{
		Status:             ReviewStatusNoDelta,
		CurrentRevisionRef: saved.AcceptedRevRef,
		AuditEventRef:      ev.AuditID,
	}, true
}

func revWebAtomEditEqual(a, b model.WebAtomEdit) bool {
	if a.Text != b.Text || a.Subject != b.Subject || a.Predicate != b.Predicate {
		return false
	}
	if (a.Object == nil) != (b.Object == nil) {
		return false
	}
	return a.Object == nil || *a.Object == *b.Object
}

func revWebProcEditEqual(a, b model.WebProcedureEdit) bool {
	return a.Title == b.Title && a.Summary == b.Summary &&
		slices.Equal(a.Stages, b.Stages) && a.Done.Equal(b.Done)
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

	auditID, err := revNewAuditID()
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
	handledProposals := map[model.RevisionProposalID]struct{}{
		original.ProposalID: {},
	}
	actionName := "accept"
	if original.Operation == model.ProposalOpMerge {
		actionName = "merge"
	} else if original.TargetKind == model.ProposalTargetCoreMembership {
		actionName = "core_accept"
	}

	// Edit-and-Accept: atomically supersede original -> create user-authored edited proposal -> accept edited proposal!
	if editedAtom != nil || editedProc != nil {
		actionName = "edit_accept"
		sup, err := revStatusSuccessor(original, model.ProposalStatusSuperseded, nil, revStrPtr("human_edit_superseded"), nowUS)
		if err != nil {
			return nil, err
		}
		if err := revUpsertProposalModel(tx, sup, true, nowUS); err != nil {
			return nil, err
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
			return nil, err
		}
		if err := editedProp.Validate(); err != nil {
			return nil, err
		}
		if err := revUpsertProposalModel(tx, editedProp, true, nowUS); err != nil {
			return nil, err
		}
		targetProposal = editedProp
		handledProposals[editedProp.ProposalID] = struct{}{}
	}

	changedTargets := make(map[model.RevisionID]model.ProposalTargetID)
	supersededProcs := make(map[model.RevisionID]struct{})
	supportSeeds := make(map[model.RevisionID]struct{})
	excludeSuccessors := make(map[string]struct{})

	acceptedRevID := model.NewRevisionID()
	var acceptedTarget model.AcceptedProposalTarget
	var materializedRef string
	var ceilingScope model.Scope

	intent := &model.WebAcceptanceIntent{
		ReviewedFrontier: digestFrontier,
		ReviewDigest:     reviewDigestBytes,
		AtomEdit:         req.AtomEdit,
		ProcedureEdit:    req.ProcedureEdit,
		Reauthorization:  reauthRef,
		KeepCoreAtom:     req.KeepCoreAtom,
	}

	switch targetProposal.Payload.Kind {
	case model.ProposalTargetAtom:
		pl := targetProposal.Payload.Atom
		var baseAtom *model.Atom
		if targetProposal.TargetID != nil && targetProposal.BaseRevisionID != nil {
			a, _, err := revGetCurrentAtom(tx, targetProposal.TargetID.AtomID)
			if err != nil || a.RevisionID != *targetProposal.BaseRevisionID {
				return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}, nil
			}
			baseAtom = a
		}

		var atom model.Atom
		if pl.Operation == model.ProposalOpDeprecate {
			if baseAtom == nil || baseAtom.LifecycleStatus != model.AtomLifecycleActive {
				return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}, nil
			}
			ceilingScope = baseAtom.Scope
			depScope := baseAtom.Scope
			intent.DeprecatedAtomScope = &depScope
			atom, err = revAtomDeprecationSuccessor(*baseAtom, model.NewRevisionID(), targetProposal.ProposalID, acceptedRevID, nowUS)
			if err != nil {
				return nil, err
			}
			changedTargets[baseAtom.RevisionID] = model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: baseAtom.AtomID}
			supportSeeds[baseAtom.RevisionID] = struct{}{}
			excludeSuccessors[baseAtom.RevisionID.String()] = struct{}{}
		} else {
			if pl.Operation == model.ProposalOpMerge {
				mergedAtoms, err := ValidateAtomMergeTx(tx, targetProposal)
				if err != nil {
					return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}, nil
				}
				// Supersede non-base merged atoms so they are no longer active duplicates.
				for _, ma := range mergedAtoms {
					if ma.AtomID == baseAtom.AtomID {
						continue
					}
					supAt := nowUS
					if supAt < ma.CreatedAtUS {
						supAt = ma.CreatedAtUS
					}
					parent := ma.RevisionID
					supAtom := ma
					supAtom.RevisionID = model.NewRevisionID()
					supAtom.ParentRevisionID = &parent
					supAtom.LifecycleStatus = model.AtomLifecycleSuperseded
					supAtom.AcceptedProposalID = &targetProposal.ProposalID
					supAtom.AcceptedProposalRevisionID = &acceptedRevID
					supAtom.CreatedAtUS = supAt
					if err := ma.ValidateSuccessor(supAtom); err != nil {
						return nil, err
					}
					if err := revUpsertAtomModel(tx, supAtom, nil); err != nil {
						return nil, err
					}
					changedTargets[ma.RevisionID] = model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: ma.AtomID}
					supportSeeds[ma.RevisionID] = struct{}{}
				}
			}

			draft := *pl.Draft
			draft.EvidenceRefs = revNormalizeStrings(append(slices.Clone(draft.EvidenceRefs), targetProposal.EvidenceRefs...))
			draft.SourceObservationRefs = revNormalizeObservations(append(slices.Clone(draft.SourceObservationRefs), obsID))
			if baseAtom != nil {
				draft.SourceObservationRefs = revNormalizeObservations(append(slices.Clone(draft.SourceObservationRefs), baseAtom.SourceObservationRefs...))
				draft.EvidenceRefs = revNormalizeStrings(append(slices.Clone(draft.EvidenceRefs), baseAtom.EvidenceRefs...))
				draft.ContradictsRevisionRefs = revNormalizeRevisions(append(slices.Clone(draft.ContradictsRevisionRefs), baseAtom.ContradictsRevisionRefs...))
				// Preserve supports unless doing an explicit Global support replacement.
				if baseAtom.Scope.Kind != model.ScopeGlobal {
					draft.SupportsRevisionRefs = revNormalizeRevisions(append(slices.Clone(draft.SupportsRevisionRefs), baseAtom.SupportsRevisionRefs...))
				}
			}
			ceilingScope = draft.Scope
			valHash, err := draft.Value.ExactHash()
			if err != nil {
				return nil, err
			}
			atomID := model.NewAtomID()
			var parentRev *model.RevisionID
			if baseAtom != nil {
				atomID = baseAtom.AtomID
				p := baseAtom.RevisionID
				parentRev = &p
			}
			accRef := auditID
			atomCreated := nowUS
			if baseAtom != nil && atomCreated < baseAtom.CreatedAtUS {
				atomCreated = baseAtom.CreatedAtUS
			}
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
					UserSourceObservationRef: obsID,
					SourceMessageHash:        msgHash,
					ExactValueHash:           valHash,
					AuthorizedScopeCeiling:   ceilingScope,
					AcceptanceEventRef:       &accRef,
				},
				SourceObservationRefs:      draft.SourceObservationRefs,
				EvidenceRefs:               draft.EvidenceRefs,
				SupersedesRevisionRefs:     draft.SupersedesRevisionRefs,
				SupportsRevisionRefs:       draft.SupportsRevisionRefs,
				ContradictsRevisionRefs:    draft.ContradictsRevisionRefs,
				AcceptedProposalID:         &targetProposal.ProposalID,
				AcceptedProposalRevisionID: &acceptedRevID,
				CreatedAtUS:                atomCreated,
			}
			if baseAtom != nil {
				if err := baseAtom.ValidateSuccessor(atom); err != nil {
					return nil, err
				}
				changedTargets[baseAtom.RevisionID] = model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: baseAtom.AtomID}
				supportSeeds[baseAtom.RevisionID] = struct{}{}
			} else {
				if err := atom.Validate(); err != nil {
					return nil, err
				}
			}
		}

		var atomSupState *string
		if atom.Scope.Kind == model.ScopeGlobal && atom.LifecycleStatus == model.AtomLifecycleActive {
			supOK, err := revGlobalAtomSupportsCurrent(tx, atom.SupportsRevisionRefs, nowUS)
			if err != nil {
				return nil, err
			}
			if !supOK {
				return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "global_support_unavailable"}, nil
			}
			valid := string(SupportStateValid)
			atomSupState = &valid
		}
		if err := revUpsertAtomModel(tx, atom, atomSupState); err != nil {
			return nil, err
		}
		if atom.Scope.Kind == model.ScopeGlobal && atom.LifecycleStatus == model.AtomLifecycleActive {
			appBytes, _ := codec.MarshalCanonical(atom.ApplicabilityExpr)
			if _, _, err := revCreateSupportContractTx(
				tx,
				atom.RevisionID.String(),
				atom.SupportsRevisionRefs,
				acceptedRevID,
				string(appBytes),
				ReviewSupportThreshold{MinimumSurvivingSupport: 1, RequireAuthorization: true},
				nowUS,
			); err != nil {
				return nil, err
			}
		}

		structHash, err := revAtomSemanticStructureHash(atom)
		if err != nil {
			return nil, err
		}
		acceptedTarget = model.AcceptedProposalTarget{
			Kind:           model.AcceptedTargetAtom,
			AtomID:         atom.AtomID,
			AtomRevisionID: atom.RevisionID,
			StructureHash:  structHash,
		}
		materializedRef = atom.RevisionID.String()

	case model.ProposalTargetProcedure:
		pl := targetProposal.Payload.Procedure
		var baseProc *revProcedureWithState
		if targetProposal.TargetID != nil && targetProposal.BaseRevisionID != nil {
			cur, err := revGetCurrentProcedure(tx, targetProposal.TargetID.ProcedureID)
			if err != nil || cur.Revision.RevisionID != *targetProposal.BaseRevisionID {
				return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}, nil
			}
			baseProc = cur
		}

		switch pl.Operation {
		case model.ProposalOpDeprecate:
			if baseProc == nil {
				return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}, nil
			}
			validPub := baseProc.PublicationState == model.ProcedureActiveProbationary ||
				baseProc.PublicationState == model.ProcedureActiveStable ||
				baseProc.PublicationState == model.ProcedureReviewHold ||
				baseProc.PublicationState == model.ProcedureSuspended
			if !validPub {
				return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}, nil
			}
			ceilingScope = baseProc.Revision.Draft.Scope
			depScope := ceilingScope
			intent.DeprecatedProcedureScope = &depScope

			if err := revUpsertProcedureModel(tx, baseProc.Revision, model.ProcedureSuperseded, baseProc.SupportState); err != nil {
				return nil, err
			}
			evRefs := revNormalizeStrings(append(append(slices.Clone(targetProposal.EvidenceRefs), acceptedRevID.String()), obsID.String()))
			fromS := baseProc.PublicationState
			ev := model.ProcedureStateEvent{
				StateEventID:        model.NewRevisionID(),
				ProcedureRevisionID: baseProc.Revision.RevisionID,
				FromState:           &fromS,
				ToState:             model.ProcedureSuperseded,
				Reason:              model.ProcReasonManual,
				EvidenceRefs:        evRefs,
				CreatedAtUS:         nowUS,
			}
			if err := revUpsertProcedureStateEventModel(tx, ev); err != nil {
				return nil, err
			}
			supersededProcs[baseProc.Revision.RevisionID] = struct{}{}
			acceptedTarget = model.AcceptedProposalTarget{
				Kind:                model.AcceptedTargetProcedure,
				ProcedureID:         baseProc.Revision.ProcedureID,
				ProcedureRevisionID: baseProc.Revision.RevisionID,
			}
			materializedRef = baseProc.Revision.RevisionID.String()

		default:
			if pl.Operation == model.ProposalOpMerge {
				mergedProcs, err := ValidateProcedureMergeTx(tx, targetProposal)
				if err != nil {
					return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}, nil
				}
				for _, mp := range mergedProcs {
					if err := revUpsertProcedureModel(tx, mp.Revision, model.ProcedureSuperseded, mp.SupportState); err != nil {
						return nil, err
					}
					fromS := mp.PublicationState
					ev := model.ProcedureStateEvent{
						StateEventID:        model.NewRevisionID(),
						ProcedureRevisionID: mp.Revision.RevisionID,
						FromState:           &fromS,
						ToState:             model.ProcedureSuperseded,
						Reason:              model.ProcReasonReplaced,
						EvidenceRefs:        revNormalizeStrings([]string{acceptedRevID.String(), obsID.String()}),
						CreatedAtUS:         nowUS,
					}
					if err := revUpsertProcedureStateEventModel(tx, ev); err != nil {
						return nil, err
					}
					supersededProcs[mp.Revision.RevisionID] = struct{}{}
				}
			} else if baseProc != nil {
				if err := revUpsertProcedureModel(tx, baseProc.Revision, model.ProcedureSuperseded, baseProc.SupportState); err != nil {
					return nil, err
				}
				fromS := baseProc.PublicationState
				ev := model.ProcedureStateEvent{
					StateEventID:        model.NewRevisionID(),
					ProcedureRevisionID: baseProc.Revision.RevisionID,
					FromState:           &fromS,
					ToState:             model.ProcedureSuperseded,
					Reason:              model.ProcReasonReplaced,
					EvidenceRefs:        revNormalizeStrings([]string{acceptedRevID.String(), obsID.String()}),
					CreatedAtUS:         nowUS,
				}
				if err := revUpsertProcedureStateEventModel(tx, ev); err != nil {
					return nil, err
				}
				supersededProcs[baseProc.Revision.RevisionID] = struct{}{}
			}

			draft := *pl.Draft
			ceilingScope = draft.Scope
			procID := model.NewProcedureID()
			var parentRev *model.RevisionID
			gen := uint32(1)
			createdAt := nowUS
			if baseProc != nil {
				procID = baseProc.Revision.ProcedureID
				p := baseProc.Revision.RevisionID
				parentRev = &p
				gen = baseProc.Revision.RevisionGeneration + 1
				if createdAt < baseProc.Revision.CreatedAtUS {
					createdAt = baseProc.Revision.CreatedAtUS
				}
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
					return nil, err
				}
				changedTargets[baseProc.Revision.RevisionID] = model.ProposalTargetID{Kind: model.ProposalTargetProcedure, ProcedureID: procID}
			} else {
				if err := newRev.Validate(); err != nil {
					return nil, err
				}
			}

			var supState *string
			if newRev.Draft.Scope.Kind == model.ScopeGlobal {
				supOK, err := revGlobalAtomSupportsCurrent(tx, newRev.Draft.SupportRevisionRefs, nowUS)
				if err != nil {
					return nil, err
				}
				if !supOK {
					return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "global_support_unavailable"}, nil
				}
				v := string(SupportStateValid)
				supState = &v
			}
			if err := revUpsertProcedureModel(tx, newRev, model.ProcedureActiveProbationary, supState); err != nil {
				return nil, err
			}
			initEv := model.ProcedureStateEvent{
				StateEventID:        model.NewRevisionID(),
				ProcedureRevisionID: newRev.RevisionID,
				FromState:           nil,
				ToState:             model.ProcedureActiveProbationary,
				Reason:              model.ProcReasonAccepted,
				EvidenceRefs:        revNormalizeStrings([]string{acceptedRevID.String(), obsID.String()}),
				CreatedAtUS:         createdAt,
			}
			if err := revUpsertProcedureStateEventModel(tx, initEv); err != nil {
				return nil, err
			}
			if newRev.Draft.Scope.Kind == model.ScopeGlobal {
				appBytes, _ := codec.MarshalCanonical(newRev.Draft.ApplicabilityExpr)
				if _, _, err := revCreateSupportContractTx(
					tx,
					newRev.RevisionID.String(),
					newRev.Draft.SupportRevisionRefs,
					acceptedRevID,
					string(appBytes),
					ReviewSupportThreshold{MinimumSurvivingSupport: 1, RequireAuthorization: true},
					nowUS,
				); err != nil {
					return nil, err
				}
			}
			acceptedTarget = model.AcceptedProposalTarget{
				Kind:                model.AcceptedTargetProcedure,
				ProcedureID:         newRev.ProcedureID,
				ProcedureRevisionID: newRev.RevisionID,
			}
			materializedRef = newRev.RevisionID.String()
		}

	case model.ProposalTargetCoreMembership:
		pl := targetProposal.Payload.CoreMembership
		ceilingScope = pl.ScopeIdentity.AsScope()
		var coreErr error
		acceptedTarget, materializedRef, coreErr = s.revExecuteCoreAcceptTx(
			ctx, tx, targetProposal, *pl, req, acceptedRevID, obsID, nowUS,
			changedTargets, supportSeeds, excludeSuccessors,
		)
		if coreErr != nil {
			var domErr *model.DomainError
			if errors.As(coreErr, &domErr) && domErr.Code == model.ErrorConflict {
				return &ReviewActionResult{Status: ReviewStatusConflict, Reason: domErr.Message}, nil
			}
			return nil, coreErr
		}
	}

	// Transition proposal Pending -> Validating(reason=nil) -> Accepted!
	audit := ProposalAcceptanceAudit{
		ReviewerIdentity:   "web_user",
		AcceptanceEventRef: auditID,
		AuthorityBasis: model.ProposalAcceptanceAuthority{
			Kind:                     model.AcceptanceAuthorityWebAcceptance,
			UserSourceObservationRef: obsID,
			AuthorizedScopeCeiling:   &ceilingScope,
			Intent:                   intent,
		},
	}
	validating, accepted, err := BuildAcceptedProposalTransition(targetProposal, acceptedRevID, acceptedTarget, audit, nowUS)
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

	// Cascading supersede of competing open proposals on changed bases / merged procedures.
	if _, err := CascadeSupersedeProposalsTx(tx, changedTargets, supersededProcs, handledProposals, nowUS); err != nil {
		return nil, err
	}

	// Downstream support contract fanout (revalidation_pending + Global procedure review_hold).
	if _, _, err := revFanoutSupportPendingTx(tx, supportSeeds, excludeSuccessors, nowUS); err != nil {
		return nil, err
	}

	// Write governance_audit_events (request_id UNIQUE, zero FS CAS!).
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
		MaterializedRef:    materializedRef,
	}
	auditPayloadBytes, err := codec.MarshalCanonical(auditPayload)
	if err != nil {
		return nil, err
	}
	if _, err := tx.InsertGovernanceAuditEvent(store.GovernanceAuditEvent{
		AuditID:      auditID,
		RequestID:    req.RequestID.String(),
		Actor:        "web_user",
		Action:       actionName,
		TargetKind:   string(original.TargetKind),
		TargetID:     original.ProposalID.String(),
		ReviewDigest: &reviewDigestHex,
		OccurredAtUS: nowUS,
		PayloadJSON:  string(auditPayloadBytes),
	}); err != nil {
		return nil, err
	}

	return &ReviewActionResult{
		Status:             ReviewStatusApplied,
		CurrentRevisionRef: accepted.ProposalRevisionID.String(),
		AuditEventRef:      auditID,
	}, nil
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
		alreadyActive, err := revAnyActiveCoreMember(tx, pl.AtomRevisionID, nil)
		if err != nil {
			return model.AcceptedProposalTarget{}, "", err
		}
		if alreadyActive {
			return model.AcceptedProposalTarget{}, "", model.NewError(model.ErrorConflict, "core membership already active")
		}
		memberID := model.NewCoreMembershipID()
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
			CoreMembershipID:          memberID,
			MembershipRevisionID:      memberRevID,
			AtomRevisionID:            cand.RevisionID,
			ScopeIdentity:             pl.ScopeIdentity,
			SupportContractRef:        sc.SupportContractRevisionID,
			AuthorizationRevisionRefs: codec.NonNilSlice[model.RevisionID]{acceptedRevID},
			CreatedByAcceptanceRef:    acceptedRevID,
			Active:                    true,
		}
		if err := revUpsertCoreMembershipModel(tx, cm, nowUS); err != nil {
			return model.AcceptedProposalTarget{}, "", err
		}
		return model.AcceptedProposalTarget{
			Kind:                 model.AcceptedTargetCoreMembership,
			CoreMembershipID:     memberID,
			MembershipRevisionID: memberRevID,
		}, memberRevID.String(), nil

	case model.CoreActionDeprecate:
		if prop.BaseRevisionID == nil || prop.TargetID == nil || prop.TargetID.Kind != model.ProposalTargetCoreMembership {
			return model.AcceptedProposalTarget{}, "", model.NewError(model.ErrorConflict, "missing core membership base")
		}
		cm, isCur, err := revGetCoreMembershipByRevision(tx, *prop.BaseRevisionID)
		if err != nil || !isCur || !cm.Active || cm.CoreMembershipID != prop.TargetID.CoreMembershipID || cm.AtomRevisionID != pl.AtomRevisionID {
			return model.AcceptedProposalTarget{}, "", model.NewError(model.ErrorConflict, "core membership base changed")
		}
		atom, aCur, err := revGetAtomByRevision(tx, pl.AtomRevisionID)
		if err != nil || !aCur {
			return model.AcceptedProposalTarget{}, "", model.NewError(model.ErrorConflict, "core atom changed")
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
		changedTargets[atom.RevisionID] = model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: atom.AtomID}
		changedTargets[cm.MembershipRevisionID] = model.ProposalTargetID{Kind: model.ProposalTargetCoreMembership, CoreMembershipID: cm.CoreMembershipID}
		supportSeeds[atom.RevisionID] = struct{}{}
		supportSeeds[cm.MembershipRevisionID] = struct{}{}
		excludeSuccessors[cm.MembershipRevisionID.String()] = struct{}{}
		return model.AcceptedProposalTarget{
			Kind:                 model.AcceptedTargetCoreMembership,
			CoreMembershipID:     retiredCM.CoreMembershipID,
			MembershipRevisionID: retiredCM.MembershipRevisionID,
		}, retiredCM.MembershipRevisionID.String(), nil

	case model.CoreActionReplace:
		if prop.BaseRevisionID == nil || prop.TargetID == nil || prop.TargetID.Kind != model.ProposalTargetCoreMembership {
			return model.AcceptedProposalTarget{}, "", model.NewError(model.ErrorConflict, "missing core replace base")
		}
		cm, isCur, err := revGetCoreMembershipByRevision(tx, *prop.BaseRevisionID)
		if err != nil || !isCur || !cm.Active || cm.CoreMembershipID != prop.TargetID.CoreMembershipID || cm.AtomRevisionID != pl.CurrentAtomRevisionID {
			return model.AcceptedProposalTarget{}, "", model.NewError(model.ErrorConflict, "core membership base changed")
		}
		oldAtom, oldCur, err := revGetAtomByRevision(tx, pl.CurrentAtomRevisionID)
		if err != nil || !oldCur {
			return model.AcceptedProposalTarget{}, "", model.NewError(model.ErrorConflict, "old core atom changed")
		}
		newAtom, err := s.revResolveCoreCandidate(ctx, tx, pl.ScopeIdentity, pl.ReplacementAtomRevisionID)
		if err != nil {
			return model.AcceptedProposalTarget{}, "", err
		}
		if newAtom == nil || !CoreMatchesProtectedConflictPair(pl.ScopeIdentity, *oldAtom, *newAtom) {
			return model.AcceptedProposalTarget{}, "", model.NewError(model.ErrorConflict, "core replacement candidate invalid")
		}
		alreadyActive, err := revAnyActiveCoreMember(tx, newAtom.RevisionID, nil)
		if err != nil {
			return model.AcceptedProposalTarget{}, "", err
		}
		if alreadyActive {
			return model.AcceptedProposalTarget{}, "", model.NewError(model.ErrorConflict, "replacement atom already active in core")
		}
		withdrawnOld, err := revCoreWithdrawalSuccessor(*oldAtom, model.NewRevisionID(), obsID, nowUS)
		if err != nil {
			return model.AcceptedProposalTarget{}, "", err
		}
		if err := revUpsertAtomModel(tx, withdrawnOld, nil); err != nil {
			return model.AcceptedProposalTarget{}, "", err
		}

		newMemberRevID := model.NewRevisionID()
		appBytes, _ := codec.MarshalCanonical(newAtom.ApplicabilityExpr)
		sc, _, err := revCreateSupportContractTx(
			tx,
			newMemberRevID.String(),
			[]model.RevisionID{newAtom.RevisionID},
			acceptedRevID,
			string(appBytes),
			ReviewSupportThreshold{MinimumSurvivingSupport: 1, RequireAuthorization: true},
			nowUS,
		)
		if err != nil {
			return model.AcceptedProposalTarget{}, "", err
		}
		prevRev := cm.MembershipRevisionID
		replacedCM := ReviewCoreMembership{
			CoreMembershipID:               cm.CoreMembershipID,
			MembershipRevisionID:           newMemberRevID,
			AtomRevisionID:                 newAtom.RevisionID,
			ScopeIdentity:                  pl.ScopeIdentity,
			SupportContractRef:             sc.SupportContractRevisionID,
			AuthorizationRevisionRefs:      codec.NonNilSlice[model.RevisionID]{acceptedRevID},
			SupersedesMembershipRevisionID: &prevRev,
			CreatedByAcceptanceRef:         acceptedRevID,
			Active:                         true,
		}
		if err := revUpsertCoreMembershipModel(tx, replacedCM, nowUS); err != nil {
			return model.AcceptedProposalTarget{}, "", err
		}
		changedTargets[oldAtom.RevisionID] = model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: oldAtom.AtomID}
		changedTargets[cm.MembershipRevisionID] = model.ProposalTargetID{Kind: model.ProposalTargetCoreMembership, CoreMembershipID: cm.CoreMembershipID}
		supportSeeds[oldAtom.RevisionID] = struct{}{}
		supportSeeds[cm.MembershipRevisionID] = struct{}{}
		excludeSuccessors[cm.MembershipRevisionID.String()] = struct{}{}
		return model.AcceptedProposalTarget{
			Kind:                 model.AcceptedTargetCoreMembership,
			CoreMembershipID:     replacedCM.CoreMembershipID,
			MembershipRevisionID: replacedCM.MembershipRevisionID,
		}, replacedCM.MembershipRevisionID.String(), nil

	case model.CoreActionDeclareConflict:
		left, lCur, errL := revGetAtomByRevision(tx, pl.LeftAtomRevisionID)
		right, rCur, errR := revGetAtomByRevision(tx, pl.RightAtomRevisionID)
		if errL != nil || errR != nil || !lCur || !rCur || !CoreMatchesProtectedConflictPair(pl.ScopeIdentity, *left, *right) {
			return model.AcceptedProposalTarget{}, "", model.NewError(model.ErrorConflict, "core conflict pair not current")
		}
		// Automatically enqueue follow-up ResolveConflict proposal.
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
		changedTargets[loserAtom.RevisionID] = model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: loserAtom.AtomID}
		supportSeeds[loserAtom.RevisionID] = struct{}{}

		// Retire any active core memberships bound to the losing atom revision.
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
				changedTargets[m.MembershipRevisionID] = model.ProposalTargetID{Kind: model.ProposalTargetCoreMembership, CoreMembershipID: m.CoreMembershipID}
				supportSeeds[m.MembershipRevisionID] = struct{}{}
				excludeSuccessors[m.MembershipRevisionID.String()] = struct{}{}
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

// --- Web Reject & Defer (DisposeProposal) ---

// DisposeProposalReq rejects (WaitingOn == nil) or defers (WaitingOn != nil) an open proposal.
type DisposeProposalReq struct {
	RequestID          model.RequestID
	ReviewedFrontier   uint64
	ProposalID         model.RevisionProposalID
	ExpectedRevisionID model.RevisionID
	ExpectedDigest     string
	WaitingOn          *model.ProposalWaitingOn // nil = reject; non-nil = defer with 1 of 5 waiting_on reasons
}

type revDisposeAuditPayload struct {
	ProposalID         string                   `json:"proposal_id"`
	ExpectedRevisionID string                   `json:"expected_revision_id"`
	ReviewedFrontier   uint64                   `json:"reviewed_frontier"`
	ExpectedDigest     string                   `json:"expected_digest"`
	WaitingOn          *model.ProposalWaitingOn `json:"waiting_on,omitempty"`
	ResultRevRef       string                   `json:"result_revision_ref"`
}

func revValidWaitingOn(w model.ProposalWaitingOn) bool {
	switch w {
	case model.WaitingOnNewEvidence,
		model.WaitingOnTargetRevisionChange,
		model.WaitingOnObjectiveVerifier,
		model.WaitingOnConflictResolution,
		model.WaitingOnManualReview:
		return true
	default:
		return false
	}
}

// DisposeProposal rejects or defers an open proposal with MAX_FRONTIER_RETRIES=3
// and request_id idempotency via governance_audit_events. Rejecting activates the
// permanent suppression_key blocking identical re-emission.
func (s *ReviewService) DisposeProposal(ctx context.Context, req DisposeProposalReq) (*ReviewActionResult, error) {
	if err := req.RequestID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	if err := req.ProposalID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid proposal_id")
	}
	if err := req.ExpectedRevisionID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid expected_revision_id")
	}
	if req.WaitingOn != nil && !revValidWaitingOn(*req.WaitingOn) {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid waiting_on reason")
	}

	// Step 1: Idempotent replay check.
	if existing, err := s.revCheckDisposeReplay(ctx, req); err != nil {
		return nil, err
	} else if existing != nil {
		return existing, nil
	}

	nextStatus := model.ProposalStatusRejected
	reason := "web_rejected"
	actionName := "reject"
	var waitingSlice []model.ProposalWaitingOn
	if req.WaitingOn != nil {
		nextStatus = model.ProposalStatusDeferred
		reason = "web_deferred"
		actionName = "defer"
		waitingSlice = []model.ProposalWaitingOn{*req.WaitingOn}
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
			view, err = s.revInspectProposalTx(ctx, rx, ProposalReviewQuery{
				ProposalID:         req.ProposalID,
				ExpectedRevisionID: req.ExpectedRevisionID,
				ExpectedFrontier:   req.ReviewedFrontier,
				ExpectedDigest:     req.ExpectedDigest,
			})
			return err
		})
		if err != nil {
			return nil, err
		}
		if view.Conflict {
			return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}, nil
		}
		if view.Missing || view.AccessDenied || view.Proposal == nil || !view.WebDispositionAvailable {
			return &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "web_disposition_unavailable_for_proposal"}, nil
		}

		if s.revBeforeCommitHook != nil {
			s.revBeforeCommitHook(attempt)
		}

		var result *ReviewActionResult
		txErr := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
			if ev, err := revFindAuditByRequestID(tx, req.RequestID.String()); err == nil && ev != nil {
				res, match := revMatchDisposeReplay(*ev, req)
				if match {
					result = res
					return nil
				}
				result = &ReviewActionResult{Status: ReviewStatusConflict, Reason: "idempotency_conflict"}
				return nil
			}
			preTxFrontier := uint64(tx.Seq() - 1)
			if preTxFrontier != readFrontier {
				curProp, curSeq, err := revGetCurrentProposal(tx, req.ProposalID)
				if err != nil || curProp.ProposalRevisionID != req.ExpectedRevisionID || !curProp.Status.IsOpen() {
					result = &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}
					return nil
				}
				if req.ReviewedFrontier > 0 && (req.ReviewedFrontier < uint64(curSeq) || req.ReviewedFrontier > preTxFrontier) {
					result = &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}
					return nil
				}
				if attempt+1 < MaxFrontierRetries {
					return errRevRetryFrontier
				}
				result = &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}
				return nil
			}

			curProp, _, err := revGetCurrentProposal(tx, req.ProposalID)
			if err != nil || curProp.ProposalRevisionID != req.ExpectedRevisionID || !curProp.Status.IsOpen() {
				result = &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}
				return nil
			}

			nowUS := s.revNowUS()
			next, err := revStatusSuccessor(*curProp, nextStatus, waitingSlice, revStrPtr(reason), nowUS)
			if err != nil {
				return err
			}
			if err := revUpsertProposalModel(tx, next, true, nowUS); err != nil {
				return err
			}

			digest := view.ConfirmationDigest
			payload := revDisposeAuditPayload{
				ProposalID:         curProp.ProposalID.String(),
				ExpectedRevisionID: curProp.ProposalRevisionID.String(),
				ReviewedFrontier:   req.ReviewedFrontier,
				ExpectedDigest:     digest,
				WaitingOn:          req.WaitingOn,
				ResultRevRef:       next.ProposalRevisionID.String(),
			}
			auditID, _, err := revRecordAudit(tx, req.RequestID.String(), "web_user", actionName, string(curProp.TargetKind), curProp.ProposalID.String(), &digest, nowUS, payload)
			if err != nil {
				return err
			}
			result = &ReviewActionResult{
				Status:             ReviewStatusApplied,
				CurrentRevisionRef: next.ProposalRevisionID.String(),
				AuditEventRef:      auditID,
			}
			return nil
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

func (s *ReviewService) revCheckDisposeReplay(ctx context.Context, req DisposeProposalReq) (*ReviewActionResult, error) {
	var existing *store.GovernanceAuditEvent
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		ev, err := revFindAuditByRequestID(rx, req.RequestID.String())
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		existing = ev
		return err
	})
	if err != nil || existing == nil {
		return nil, err
	}
	res, match := revMatchDisposeReplay(*existing, req)
	if !match {
		return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "idempotency_conflict"}, nil
	}
	return res, nil
}

func revMatchDisposeReplay(ev store.GovernanceAuditEvent, req DisposeProposalReq) (*ReviewActionResult, bool) {
	if ev.Action != "reject" && ev.Action != "defer" {
		return nil, false
	}
	var saved revDisposeAuditPayload
	if err := codec.UnmarshalStrict([]byte(ev.PayloadJSON), &saved); err != nil {
		return nil, false
	}
	if saved.ProposalID != req.ProposalID.String() ||
		saved.ExpectedRevisionID != req.ExpectedRevisionID.String() {
		return nil, false
	}
	if req.ExpectedDigest != "" && saved.ExpectedDigest != req.ExpectedDigest {
		return nil, false
	}
	if (saved.WaitingOn == nil) != (req.WaitingOn == nil) ||
		(saved.WaitingOn != nil && *saved.WaitingOn != *req.WaitingOn) {
		return nil, false
	}
	return &ReviewActionResult{
		Status:             ReviewStatusNoDelta,
		CurrentRevisionRef: saved.ResultRevRef,
		AuditEventRef:      ev.AuditID,
	}, true
}

// --- Procedure Suspension & Negative Evidence Review Actions ---

// SuspendProcedureReq suspends a current procedure revision manually.
type SuspendProcedureReq struct {
	RequestID           model.RequestID
	ExpectedFrontier    uint64
	ProcedureRevisionID model.RevisionID
}

// SuspendProcedure manually transitions an active/review_hold procedure to Suspended.
func (s *ReviewService) SuspendProcedure(ctx context.Context, req SuspendProcedureReq) (*ReviewActionResult, error) {
	if err := req.RequestID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	if err := req.ProcedureRevisionID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid procedure_revision_id")
	}
	var res *ReviewActionResult
	err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if ev, err := revFindAuditByRequestID(tx, req.RequestID.String()); err == nil && ev != nil {
			if ev.Action == "procedure_suspend" && ev.TargetID == req.ProcedureRevisionID.String() {
				var saved struct {
					StateEventID string `json:"state_event_id"`
				}
				_ = codec.UnmarshalStrict([]byte(ev.PayloadJSON), &saved)
				res = &ReviewActionResult{
					Status:             ReviewStatusNoDelta,
					CurrentRevisionRef: saved.StateEventID,
					AuditEventRef:      ev.AuditID,
				}
				return nil
			}
			res = &ReviewActionResult{Status: ReviewStatusConflict, Reason: "idempotency_conflict"}
			return nil
		}

		pr, pub, isCur, err := revGetProcedureByRevision(tx, req.ProcedureRevisionID)
		if err != nil || !isCur {
			res = &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "procedure_suspend_unavailable"}
			return nil
		}
		ok, err := s.revCanAccessScope(ctx, tx, pr.Draft.Scope)
		if err != nil {
			return err
		}
		if !ok {
			res = &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "procedure_suspend_unavailable"}
			return nil
		}
		priorEv, err := revGetCurrentProcedureStateEvent(tx, pr.RevisionID)
		if err == nil && priorEv.ToState == model.ProcedureSuspended && priorEv.Reason == model.ProcReasonManual {
			res = &ReviewActionResult{
				Status:             ReviewStatusNoDelta,
				CurrentRevisionRef: priorEv.StateEventID.String(),
			}
			return nil
		}
		if pub != model.ProcedureActiveProbationary && pub != model.ProcedureActiveStable && pub != model.ProcedureReviewHold {
			res = &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "procedure_suspend_unavailable"}
			return nil
		}

		nowUS := s.revNowUS()
		stateEvID := model.NewRevisionID()
		fromS := pub
		evRefs := codec.NonNilSlice[string]{pr.RevisionID.String()}
		if priorEv != nil {
			evRefs = codec.NonNilSlice[string]{priorEv.StateEventID.String()}
		}
		ev := model.ProcedureStateEvent{
			StateEventID:        stateEvID,
			ProcedureRevisionID: pr.RevisionID,
			FromState:           &fromS,
			ToState:             model.ProcedureSuspended,
			Reason:              model.ProcReasonManual,
			EvidenceRefs:        evRefs,
			CreatedAtUS:         nowUS,
		}
		if err := revUpsertProcedureStateEventModel(tx, ev); err != nil {
			return err
		}
		if err := revUpsertProcedureModel(tx, *pr, model.ProcedureSuspended, nil); err != nil {
			return err
		}
		auditID, _, err := revRecordAudit(tx, req.RequestID.String(), "web_user", "procedure_suspend", "procedure", pr.RevisionID.String(), nil, nowUS, map[string]string{
			"procedure_id":          pr.ProcedureID.String(),
			"procedure_revision_id": pr.RevisionID.String(),
			"state_event_id":        stateEvID.String(),
		})
		if err != nil {
			return err
		}
		res = &ReviewActionResult{
			Status:             ReviewStatusApplied,
			CurrentRevisionRef: stateEvID.String(),
			AuditEventRef:      auditID,
		}
		return nil
	})
	return res, err
}

// NegativeReviewDecision is the Web review decision on procedure negative evidence.
type NegativeReviewDecision string

const (
	NegativeDecisionResolveAsIneffective NegativeReviewDecision = "resolve_as_ineffective"
	NegativeDecisionDismissAttribution   NegativeReviewDecision = "dismiss_attribution"
	NegativeDecisionConfirmHarm          NegativeReviewDecision = "confirm_harm"
)

// NegativeReviewReq resolves a pending ProcedureNegativeEvidence item.
type NegativeReviewReq struct {
	RequestID          model.RequestID
	NegativeEvidenceID model.ProcedureNegativeEvidenceID
	Decision           NegativeReviewDecision
}

// NegativeRevisionReq opens a Replace proposal for a procedure based on negative evidence.
type NegativeRevisionReq struct {
	RequestID          model.RequestID
	NegativeEvidenceID model.ProcedureNegativeEvidenceID
	Draft              model.ProcedureDraft
}

// ReviewNegativeEvidence applies a human decision to pending procedure negative
// evidence (confirming harm transitions the procedure to Suspended/ConfirmedHarm).
func (s *ReviewService) ReviewNegativeEvidence(ctx context.Context, req NegativeReviewReq) (*ReviewActionResult, error) {
	if err := req.RequestID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	if err := req.NegativeEvidenceID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid negative_evidence_id")
	}
	var newStatus string
	switch req.Decision {
	case NegativeDecisionResolveAsIneffective, NegativeDecisionDismissAttribution:
		newStatus = string(model.ProcNegReviewDismissed)
	case NegativeDecisionConfirmHarm:
		newStatus = string(model.ProcNegReviewUpheld)
	default:
		return nil, model.NewError(model.ErrorInvalidInput, "invalid negative review decision")
	}

	var res *ReviewActionResult
	err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if ev, err := revFindAuditByRequestID(tx, req.RequestID.String()); err == nil && ev != nil {
			if ev.Action == "negative_review" && ev.TargetID == req.NegativeEvidenceID.String() {
				var saved struct {
					ReviewID string                 `json:"review_id"`
					Decision NegativeReviewDecision `json:"decision"`
				}
				if codec.UnmarshalStrict([]byte(ev.PayloadJSON), &saved) == nil && saved.Decision == req.Decision {
					res = &ReviewActionResult{
						Status:             ReviewStatusNoDelta,
						CurrentRevisionRef: saved.ReviewID,
						AuditEventRef:      ev.AuditID,
					}
					return nil
				}
			}
			res = &ReviewActionResult{Status: ReviewStatusConflict, Reason: "idempotency_conflict"}
			return nil
		}

		stmt, _, err := tx.Conn().Prepare(`
			SELECT procedure_revision_id, task_id, repository_id, worktree_id, level, review_status, payload_json
			FROM procedure_negative_evidence WHERE negative_evidence_id = ?
		`)
		if err != nil {
			return err
		}
		stmt.BindText(1, req.NegativeEvidenceID.String())
		if !stmt.Step() {
			stepErr := stmt.Err()
			stmt.Close()
			if stepErr != nil {
				return stepErr
			}
			res = &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "negative_review_source_unavailable"}
			return nil
		}
		procRevStr := stmt.ColumnText(0)
		taskIDStr := stmt.ColumnText(1)
		var repoID, wtID *string
		if stmt.ColumnType(2) != 5 { // SQLITE_NULL == 5
			v := stmt.ColumnText(2)
			repoID = &v
		}
		if stmt.ColumnType(3) != 5 {
			v := stmt.ColumnText(3)
			wtID = &v
		}
		level := stmt.ColumnText(4)
		curStatus := stmt.ColumnText(5)
		payloadJSON := stmt.ColumnText(6)
		stmt.Close()

		if curStatus != string(model.ProcNegReviewPending) {
			res = &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}
			return nil
		}

		nowUS := s.revNowUS()
		reviewID := model.NewRevisionID()
		reviewJSONBytes, err := codec.MarshalCanonical(map[string]any{
			"review_event_id":      reviewID.String(),
			"negative_evidence_id": req.NegativeEvidenceID.String(),
			"decision":             req.Decision,
			"review_status":        newStatus,
			"reviewed_at_us":       nowUS,
		})
		if err != nil {
			return err
		}
		reviewIDStr := reviewID.String()
		reviewJSONStr := string(reviewJSONBytes)
		if err := tx.UpsertProcedureNegativeEvidence(store.ProcedureNegativeEvidence{
			NegativeEvidenceID:  req.NegativeEvidenceID.String(),
			ProcedureRevisionID: procRevStr,
			TaskID:              taskIDStr,
			RepositoryID:        repoID,
			WorktreeID:          wtID,
			Level:               level,
			ReviewStatus:        newStatus,
			LatestReviewID:      &reviewIDStr,
			PayloadJSON:         payloadJSON,
			LatestReviewJSON:    &reviewJSONStr,
		}); err != nil {
			return err
		}

		// Confirming harm suspends the associated current procedure revision with ConfirmedHarm!
		if req.Decision == NegativeDecisionConfirmHarm {
			if procRevID, parseErr := model.ParseRevisionID(procRevStr); parseErr == nil {
				if pr, pub, isCur, pErr := revGetProcedureByRevision(tx, procRevID); pErr == nil && isCur &&
					(pub == model.ProcedureActiveProbationary || pub == model.ProcedureActiveStable || pub == model.ProcedureReviewHold || pub == model.ProcedureSuspended) {
					fromS := pub
					ev := model.ProcedureStateEvent{
						StateEventID:        model.NewRevisionID(),
						ProcedureRevisionID: pr.RevisionID,
						FromState:           &fromS,
						ToState:             model.ProcedureSuspended,
						Reason:              model.ProcReasonConfirmedHarm,
						EvidenceRefs:        codec.NonNilSlice[string]{req.NegativeEvidenceID.String()},
						CreatedAtUS:         nowUS,
					}
					if err := revUpsertProcedureStateEventModel(tx, ev); err != nil {
						return err
					}
					if err := revUpsertProcedureModel(tx, *pr, model.ProcedureSuspended, nil); err != nil {
						return err
					}
				}
			}
		}

		auditID, _, err := revRecordAudit(tx, req.RequestID.String(), "web_user", "negative_review", "procedure_negative_evidence", req.NegativeEvidenceID.String(), nil, nowUS, map[string]any{
			"review_id": reviewIDStr,
			"decision":  req.Decision,
		})
		if err != nil {
			return err
		}
		res = &ReviewActionResult{
			Status:             ReviewStatusApplied,
			CurrentRevisionRef: reviewIDStr,
			AuditEventRef:      auditID,
		}
		return nil
	})
	return res, err
}

// RecordNegativeRevision creates a ManualRequired Procedure Replace proposal
// linked to a procedure_negative_evidence record (idempotent by request_id).
func (s *ReviewService) RecordNegativeRevision(ctx context.Context, req NegativeRevisionReq) (*ReviewActionResult, error) {
	if err := req.RequestID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	if err := req.NegativeEvidenceID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid negative_evidence_id")
	}
	if err := req.Draft.Validate(); err != nil {
		return nil, err
	}

	var res *ReviewActionResult
	err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if ev, err := revFindAuditByRequestID(tx, req.RequestID.String()); err == nil && ev != nil {
			if ev.Action == "negative_revision" && ev.TargetID == req.NegativeEvidenceID.String() {
				var saved struct {
					ProposalRevisionID string `json:"proposal_revision_id"`
				}
				_ = codec.UnmarshalStrict([]byte(ev.PayloadJSON), &saved)
				res = &ReviewActionResult{
					Status:             ReviewStatusNoDelta,
					CurrentRevisionRef: saved.ProposalRevisionID,
					AuditEventRef:      ev.AuditID,
				}
				return nil
			}
			res = &ReviewActionResult{Status: ReviewStatusConflict, Reason: "idempotency_conflict"}
			return nil
		}

		stmt, _, err := tx.Conn().Prepare(`SELECT procedure_revision_id FROM procedure_negative_evidence WHERE negative_evidence_id = ?`)
		if err != nil {
			return err
		}
		stmt.BindText(1, req.NegativeEvidenceID.String())
		if !stmt.Step() {
			stepErr := stmt.Err()
			stmt.Close()
			if stepErr != nil {
				return stepErr
			}
			res = &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "negative_revision_source_unavailable"}
			return nil
		}
		procRevStr := stmt.ColumnText(0)
		stmt.Close()

		procRevID, err := model.ParseRevisionID(procRevStr)
		if err != nil {
			return err
		}
		pr, _, isCur, err := revGetProcedureByRevision(tx, procRevID)
		if err != nil || !isCur {
			res = &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}
			return nil
		}
		draft := req.Draft
		targetID := model.ProposalTargetID{Kind: model.ProposalTargetProcedure, ProcedureID: pr.ProcedureID}
		baseRev := pr.RevisionID
		sub, err := s.SubmitProposalTx(tx, SubmitProposalRequest{
			TargetKind:       model.ProposalTargetProcedure,
			TargetID:         &targetID,
			BaseRevisionID:   &baseRev,
			Operation:        model.ProposalOpReplace,
			Payload:          model.ProposalPayload{Kind: model.ProposalTargetProcedure, Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpReplace, Draft: &draft}},
			EvidenceRefs:     []string{req.NegativeEvidenceID.String()},
			SourceCohortRefs: []string{req.NegativeEvidenceID.String()},
			Eligibility:      model.EligibilityManualRequired,
			CreatedBy:        model.ProposalCreatedByUser,
		})
		if err != nil {
			return err
		}
		if sub.Kind != SubmitOutcomeRevision || sub.Proposal == nil {
			res = &ReviewActionResult{Status: ReviewStatusNoDelta}
			return nil
		}
		nowUS := s.revNowUS()
		auditID, _, err := revRecordAudit(tx, req.RequestID.String(), "web_user", "negative_revision", "procedure_negative_evidence", req.NegativeEvidenceID.String(), nil, nowUS, map[string]string{
			"proposal_id":          sub.Proposal.ProposalID.String(),
			"proposal_revision_id": sub.Proposal.ProposalRevisionID.String(),
		})
		if err != nil {
			return err
		}
		res = &ReviewActionResult{
			Status:             ReviewStatusApplied,
			CurrentRevisionRef: sub.Proposal.ProposalRevisionID.String(),
			AuditEventRef:      auditID,
		}
		return nil
	})
	return res, err
}
