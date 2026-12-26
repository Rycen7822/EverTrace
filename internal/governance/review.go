package governance

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"

	"evertrace/internal/canonical"
	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/procedure"
	"evertrace/internal/store"
	"github.com/ncruces/go-sqlite3"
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
			items := make([]InboxEntry, 0, limit)
			hasMore := false
			cursor := q.AfterProposalRevID
			for {
				rows, rawMore, err := rx.ListAutomaticAcceptanceRefs(cursor, limit)
				if err != nil {
					return err
				}
				for _, row := range rows {
					var p model.RevisionProposal
					if err := codec.UnmarshalStrict([]byte(row.PayloadJSON), &p); err != nil {
						return fmt.Errorf("%w: decode automatic proposal: %v", store.ErrStoreCorrupt, err)
					}
					dbRepo, dbWt, dbTask := "", "", ""
					if row.RepositoryID != nil {
						dbRepo = *row.RepositoryID
					}
					if row.WorktreeID != nil {
						dbWt = *row.WorktreeID
					}
					if row.TaskID != nil {
						dbTask = *row.TaskID
					}
					ok, err := s.revCanAccessInboxProposal(ctx, rx, dbRepo, dbWt, dbTask, p)
					if err != nil {
						return err
					}
					if !ok {
						continue
					}
					if len(items) == limit {
						hasMore = true
						break
					}
					items = append(items, InboxEntry{
						Proposal:    p,
						ExplicitAdd: revIsExplicitAddProposal(p),
						UpdatedSeq:  row.UpdatedSeq,
					})
				}
				if hasMore || !rawMore || len(rows) == 0 {
					break
				}
				cursor = rows[len(rows)-1].ProposalRevisionID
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
		// Excludes scope-purged, user-disabled, and trust-revoked repositories
		// (direct, via worktree, or via the 6-table task closure).
		type rawInboxRow struct {
			entry  InboxEntry
			repoID string
			wtID   string
			taskID string
		}
		rawRows, err := govQueryAll(rx.Conn(), `
			SELECT p.updated_seq, p.payload_json, COALESCE(p.repository_id, ''),
			       COALESCE(p.worktree_id, ''), COALESCE(p.task_id, '')
			FROM proposals p
			WHERE p.is_current = 1
			  AND p.status IN ('pending', 'deferred')
			  AND (p.repository_id IS NULL OR (
			    NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = p.repository_id)
			    AND NOT EXISTS (SELECT 1 FROM repositories r WHERE r.repository_id = p.repository_id
			      AND (r.user_disabled = 1 OR r.trust_revoked = 1))
			  ))
			  AND (p.worktree_id IS NULL OR (
			    NOT EXISTS (SELECT 1 FROM worktrees w JOIN scope_purges sp ON sp.repository_id = w.repository_id
			      WHERE w.worktree_id = p.worktree_id AND w.is_current = 1)
			    AND NOT EXISTS (SELECT 1 FROM worktrees w JOIN repositories r ON r.repository_id = w.repository_id
			      WHERE w.worktree_id = p.worktree_id AND w.is_current = 1
			      AND (r.user_disabled = 1 OR r.trust_revoked = 1))
			  ))
			  AND (p.target_id IS NULL OR NOT EXISTS (SELECT 1 FROM object_deletions od
			    WHERE od.target_kind = p.target_kind AND od.target_id = p.target_id))
			ORDER BY p.updated_seq DESC, p.proposal_revision_id DESC
		`, func(stmt *sqlite3.Stmt) (rawInboxRow, error) {
			p, err := govDecodeStrict[model.RevisionProposal](stmt.ColumnText(1), "inbox proposal")
			return rawInboxRow{
				entry: InboxEntry{
					Proposal:    p,
					ExplicitAdd: revIsExplicitAddProposal(p),
					UpdatedSeq:  stmt.ColumnInt64(0),
				},
				repoID: stmt.ColumnText(2),
				wtID:   stmt.ColumnText(3),
				taskID: stmt.ColumnText(4),
			}, err
		})
		if err != nil {
			return err
		}
		all := make([]InboxEntry, 0, len(rawRows))
		for _, r := range rawRows {
			ok, err := s.revCanAccessInboxProposal(ctx, rx, r.repoID, r.wtID, r.taskID, r.entry.Proposal)
			if err != nil {
				return err
			}
			if ok {
				all = append(all, r.entry)
			}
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

func (s *ReviewService) revCanAccessInboxProposal(
	ctx context.Context, r store.Reader, dbRepoID, dbWtID, dbTaskID string, p model.RevisionProposal,
) (bool, error) {
	ok, err := s.revCanAccessScopeRefs(ctx, r, dbRepoID, dbWtID, dbTaskID)
	if err != nil || !ok {
		return ok, err
	}
	if sc := revProposalScope(p); sc != nil {
		ok, err := s.revCanAccessScope(ctx, r, *sc)
		if err != nil || !ok {
			return ok, err
		}
	}
	if p.BaseRevisionID != nil {
		switch p.TargetKind {
		case model.ProposalTargetAtom:
			if a, _, err := revGetAtomByRevision(r, *p.BaseRevisionID); err == nil && a != nil {
				return s.revCanAccessScope(ctx, r, a.Scope)
			}
		case model.ProposalTargetProcedure:
			if pr, _, _, err := revGetProcedureByRevision(r, *p.BaseRevisionID); err == nil && pr != nil {
				return s.revCanAccessScope(ctx, r, pr.Draft.Scope)
			}
		case model.ProposalTargetCoreMembership:
			if cm, _, err := revGetCoreMembershipByRevision(r, *p.BaseRevisionID); err == nil && cm != nil {
				return s.revCanAccessScope(ctx, r, cm.ScopeIdentity.AsScope())
			}
		}
	}
	return true, nil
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

	// Match Rust human_governance/review.rs (commit f96f5d09): when verifying a caller's
	// ExpectedDigest, hash at ExpectedFrontier (if > 0); when loading a fresh review view
	// (ExpectedDigest == ""), hash at the current snapshot frontier. Always return
	// out.Frontier == digestFrontier so Frontier and ConfirmationDigest never diverge
	// while preserving usage_after frontier-change detection on fresh detail reads.
	digestFrontier := revDigestFrontier(0, frontier)
	if q.ExpectedDigest != "" {
		digestFrontier = revDigestFrontier(q.ExpectedFrontier, frontier)
	}

	// Check scope access (DB columns, draft scope, and base revision via worktree & 6-table task closure).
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
		// Bind edit preview Frontier and ConfirmationDigest to the current snapshot frontier
		// returned by revInspectProposalTx (matching Rust read_proposal_review edit preview).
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

// PreviewAtomEdit validates a content-only WebAtomEdit (preserving scope,
// provenance, and conditions) and returns the preview draft + fresh confirmation_digest.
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

// PreviewProcedureEdit validates a content-only WebProcedureEdit (preserving
// scope, conditions, and evidence_refs) and returns the preview draft + fresh confirmation_digest.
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

// revRunProposalReviewTx executes a frontier-retryable (MaxFrontierRetries=3)
// idempotent review mutation shared by AcceptProposal and DisposeProposal.
func (s *ReviewService) revRunProposalReviewTx(
	ctx context.Context,
	reqID model.RequestID,
	query ProposalReviewQuery,
	matchReplay func(store.GovernanceAuditEvent) (*ReviewActionResult, bool),
	prepare func(view *ProposalReviewView, readFrontier uint64) (*ReviewActionResult, func(tx *store.Tx, curProp model.RevisionProposal) (*ReviewActionResult, error), error),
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

// AcceptProposal executes Web Accept, Merge-Accept, Edit-and-Accept, Reauthorization,
// Support-Repair, or Core Membership Create/Replace/Withdraw/Conflict actions with:
//   - request_id UNIQUE idempotency via governance_audit_events (zero FS CAS ceremony);
//   - MAX_FRONTIER_RETRIES = 3 tolerating unrelated live background ticks;
//   - Pending -> Validating(reason=nil) -> Accepted FSM transition;
//   - cascading supersede of competing open proposals on modified bases.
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
		func(view *ProposalReviewView, readFrontier uint64) (*ReviewActionResult, func(*store.Tx, model.RevisionProposal) (*ReviewActionResult, error), error) {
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
				return s.revExecuteAcceptTx(ctx, tx, curProp, req, digestFrontier, reviewDigestHex, reviewDigestBytes, editedAtom, editedProc, view.Reauthorization)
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

	// Edit-and-Accept: prepare original supersede + user-authored edited proposal in memory first
	// and defer persisting them until all target preconditions succeed.
	var editedOrigSup *model.RevisionProposal
	var editedNewProp *model.RevisionProposal
	if editedAtom != nil || editedProc != nil {
		actionName = "edit_accept"
		sup, err := revStatusSuccessor(original, model.ProposalStatusSuperseded, nil, opsPtr("human_edit_superseded"), nowUS)
		if err != nil {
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
		editedOrigSup = &sup
		editedNewProp = &editedProp
		targetProposal = editedProp
		handledProposals[editedProp.ProposalID] = struct{}{}
	}

	writeEditProposals := func() error {
		if editedOrigSup != nil {
			if err := revUpsertProposalModel(tx, *editedOrigSup, true, nowUS); err != nil {
				return err
			}
		}
		if editedNewProp != nil {
			if err := revUpsertProposalModel(tx, *editedNewProp, true, nowUS); err != nil {
				return err
			}
		}
		return nil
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
		var supMergedAtoms []model.Atom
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
				// Prepare superseded successors for non-base merged atoms in memory before writing.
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
					supMergedAtoms = append(supMergedAtoms, supAtom)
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
			supOK, err := s.revGlobalAtomSupportsCurrent(ctx, tx, atom.SupportsRevisionRefs, nowUS)
			if err != nil {
				return nil, err
			}
			if !supOK {
				return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "global_support_unavailable"}, nil
			}
			valid := string(SupportStateValid)
			atomSupState = &valid
		}
		if err := writeEditProposals(); err != nil {
			return nil, err
		}
		for _, supAtom := range supMergedAtoms {
			if err := revUpsertAtomModel(tx, supAtom, nil); err != nil {
				return nil, err
			}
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

			if err := writeEditProposals(); err != nil {
				return nil, err
			}
			fromS := baseProc.PublicationState
			evRefs := append(slices.Clone(targetProposal.EvidenceRefs), acceptedRevID.String(), obsID.String())
			if _, err := revTransitionProcedureTx(tx, baseProc.Revision, &fromS, model.ProcedureSuperseded, model.ProcReasonManual, nil, baseProc.SupportState, evRefs, nowUS); err != nil {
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
			var toSupersede []revProcedureWithState
			if pl.Operation == model.ProposalOpMerge {
				mergedProcs, err := ValidateProcedureMergeTx(tx, targetProposal)
				if err != nil {
					return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}, nil
				}
				toSupersede = mergedProcs
			} else if baseProc != nil {
				toSupersede = []revProcedureWithState{*baseProc}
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
				supOK, err := s.revGlobalAtomSupportsCurrent(ctx, tx, newRev.Draft.SupportRevisionRefs, nowUS)
				if err != nil {
					return nil, err
				}
				if !supOK {
					return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "global_support_unavailable"}, nil
				}
				v := string(SupportStateValid)
				supState = &v
			}

			if err := writeEditProposals(); err != nil {
				return nil, err
			}
			replaceRefs := []string{acceptedRevID.String(), obsID.String()}
			for _, sp := range toSupersede {
				fromS := sp.PublicationState
				if _, err := revTransitionProcedureTx(
					tx, sp.Revision, &fromS, model.ProcedureSuperseded,
					model.ProcReasonReplaced, nil, sp.SupportState, replaceRefs, nowUS,
				); err != nil {
					return nil, err
				}
				supersededProcs[sp.Revision.RevisionID] = struct{}{}
			}
			if _, err := revTransitionProcedureTx(tx, newRev, nil, model.ProcedureActiveProbationary, model.ProcReasonAccepted, nil, supState, replaceRefs, createdAt); err != nil {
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
	if _, err := govInsertAuditEvent(tx, auditID, req.RequestID.String(), "web_user", actionName, string(original.TargetKind), original.ProposalID.String(), &reviewDigestHex, nowUS, auditPayload); err != nil {
		return nil, err
	}

	return &ReviewActionResult{
		Status:             ReviewStatusApplied,
		CurrentRevisionRef: accepted.ProposalRevisionID.String(),
		AuditEventRef:      auditID,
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
		revMarkCoreWithdrawalTargets(loserAtom, nil, changedTargets, supportSeeds, excludeSuccessors)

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
	if req.WaitingOn != nil && !revValidWaitingOn(*req.WaitingOn) {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid waiting_on reason")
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

	return s.revRunProposalReviewTx(ctx, req.RequestID,
		ProposalReviewQuery{
			ProposalID:         req.ProposalID,
			ExpectedRevisionID: req.ExpectedRevisionID,
			ExpectedFrontier:   req.ReviewedFrontier,
			ExpectedDigest:     req.ExpectedDigest,
		},
		func(ev store.GovernanceAuditEvent) (*ReviewActionResult, bool) { return revMatchDisposeReplay(ev, req) },
		func(view *ProposalReviewView, _ uint64) (*ReviewActionResult, func(*store.Tx, model.RevisionProposal) (*ReviewActionResult, error), error) {
			if view.Missing || view.AccessDenied || view.Proposal == nil || !view.WebDispositionAvailable {
				return &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "web_disposition_unavailable_for_proposal"}, nil, nil
			}
			return nil, func(tx *store.Tx, curProp model.RevisionProposal) (*ReviewActionResult, error) {
				nowUS := s.revNowUS()
				next, err := revStatusSuccessor(curProp, nextStatus, waitingSlice, opsPtr(reason), nowUS)
				if err != nil {
					return nil, err
				}
				if err := revUpsertProposalModel(tx, next, true, nowUS); err != nil {
					return nil, err
				}
				digest := view.ConfirmationDigest
				payload := revDisposeAuditPayload{
					ProposalID:         curProp.ProposalID.String(),
					ExpectedRevisionID: curProp.ProposalRevisionID.String(),
					ReviewedFrontier:   view.Frontier,
					ExpectedDigest:     digest,
					WaitingOn:          req.WaitingOn,
					ResultRevRef:       next.ProposalRevisionID.String(),
				}
				auditID, _, err := revRecordAudit(tx, req.RequestID.String(), "web_user", actionName, string(curProp.TargetKind), curProp.ProposalID.String(), &digest, nowUS, payload)
				if err != nil {
					return nil, err
				}
				return &ReviewActionResult{
					Status:             ReviewStatusApplied,
					CurrentRevisionRef: next.ProposalRevisionID.String(),
					AuditEventRef:      auditID,
				}, nil
			}, nil
		},
	)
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
		saved.ExpectedRevisionID != req.ExpectedRevisionID.String() ||
		(req.ExpectedDigest != "" && saved.ExpectedDigest != req.ExpectedDigest) ||
		!govOptEqual(saved.WaitingOn, req.WaitingOn) {
		return nil, false
	}
	return &ReviewActionResult{
		Status:             ReviewStatusNoDelta,
		CurrentRevisionRef: saved.ResultRevRef,
		AuditEventRef:      ev.AuditID,
	}, true
}

func revTxIdempotentReplay(tx *store.Tx, reqID model.RequestID, action, targetID string, extractRef func(payloadJSON string) (string, bool)) (*ReviewActionResult, bool) {
	ev, err := revFindAuditByRequestID(tx, reqID.String())
	if err != nil || ev == nil {
		return nil, false
	}
	if ev.Action == action && ev.TargetID == targetID {
		if ref, ok := extractRef(ev.PayloadJSON); ok {
			return &ReviewActionResult{
				Status:             ReviewStatusNoDelta,
				CurrentRevisionRef: ref,
				AuditEventRef:      ev.AuditID,
			}, true
		}
	}
	return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "idempotency_conflict"}, true
}

type revNoopRollback struct {
	res *ReviewActionResult
}

func (e *revNoopRollback) Error() string { return "governance: review noop rollback" }

// revWithActionTx executes fn inside a serialized write transaction and rolls back
// without advancing store_meta.seq_counter whenever fn returns a *revNoopRollback
// OR any non-applied ReviewActionResult (idempotent replay, optimistic conflict,
// unavailable, or no_delta), making partial commits structurally impossible.
func (s *ReviewService) revWithActionTx(
	ctx context.Context,
	fn func(tx *store.Tx) (*ReviewActionResult, error),
) (*ReviewActionResult, error) {
	var res *ReviewActionResult
	err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		out, err := fn(tx)
		if err != nil {
			return err
		}
		if out == nil || out.Status != ReviewStatusApplied {
			return &revNoopRollback{res: out}
		}
		res = out
		return nil
	})
	var noop *revNoopRollback
	if errors.As(err, &noop) {
		return noop.res, nil
	}
	if err != nil {
		return nil, err
	}
	return res, nil
}

// --- Procedure Suspension & Negative Evidence Review Actions ---

// SuspendProcedureReq suspends a current procedure revision manually.
type SuspendProcedureReq struct {
	RequestID           model.RequestID
	ExpectedFrontier    uint64 // optional for direct Go callers (0 = unchecked); >0 requires exact frontier match
	ProcedureRevisionID model.RevisionID
}

type revSuspendAuditPayload struct {
	ProcedureID         string `json:"procedure_id"`
	ProcedureRevisionID string `json:"procedure_revision_id"`
	StateEventID        string `json:"state_event_id"`
	ExpectedFrontier    uint64 `json:"expected_frontier,omitempty"`
}

// SuspendProcedure manually transitions an active/review_hold procedure to Suspended.
func (s *ReviewService) SuspendProcedure(ctx context.Context, req SuspendProcedureReq) (*ReviewActionResult, error) {
	if err := req.RequestID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	if err := req.ProcedureRevisionID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid procedure_revision_id")
	}
	return s.revWithActionTx(ctx, func(tx *store.Tx) (*ReviewActionResult, error) {
		if replay, handled := revTxIdempotentReplay(tx, req.RequestID, "procedure_suspend", req.ProcedureRevisionID.String(), func(raw string) (string, bool) {
			var saved revSuspendAuditPayload
			if codec.UnmarshalStrict([]byte(raw), &saved) != nil {
				return "", false
			}
			if saved.ProcedureRevisionID != req.ProcedureRevisionID.String() || saved.ExpectedFrontier != req.ExpectedFrontier {
				return "", false
			}
			return saved.StateEventID, true
		}); handled {
			return nil, &revNoopRollback{res: replay}
		}

		preTxFrontier := uint64(tx.Seq() - 1)
		if req.ExpectedFrontier > 0 && preTxFrontier != req.ExpectedFrontier {
			return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}}
		}

		pr, pub, isCur, err := revGetProcedureByRevision(tx, req.ProcedureRevisionID)
		if errors.Is(err, store.ErrNotFound) || (err == nil && !isCur) {
			return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "procedure_suspend_unavailable"}}
		}
		if err != nil {
			return nil, err
		}
		ok, err := s.revCanAccessScope(ctx, tx, pr.Draft.Scope)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "procedure_suspend_unavailable"}}
		}
		priorEv, err := revGetCurrentProcedureStateEvent(tx, pr.RevisionID)
		if err == nil && priorEv.ToState == model.ProcedureSuspended && priorEv.Reason == model.ProcReasonManual {
			return nil, &revNoopRollback{res: &ReviewActionResult{
				Status:             ReviewStatusNoDelta,
				CurrentRevisionRef: priorEv.StateEventID.String(),
			}}
		}
		if pub != model.ProcedureActiveProbationary && pub != model.ProcedureActiveStable && pub != model.ProcedureReviewHold {
			return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "procedure_suspend_unavailable"}}
		}

		nowUS := s.revNowUS()
		fromS := pub
		evRefs := []string{pr.RevisionID.String()}
		if priorEv != nil {
			evRefs = []string{priorEv.StateEventID.String()}
		}
		stateEvID, err := revTransitionProcedureTx(tx, *pr, &fromS, model.ProcedureSuspended, model.ProcReasonManual, nil, nil, evRefs, nowUS)
		if err != nil {
			return nil, err
		}
		auditID, _, err := revRecordAudit(
			tx, req.RequestID.String(), "web_user", "procedure_suspend", "procedure",
			pr.RevisionID.String(), nil, nowUS, revSuspendAuditPayload{
				ProcedureID:         pr.ProcedureID.String(),
				ProcedureRevisionID: pr.RevisionID.String(),
				StateEventID:        stateEvID.String(),
				ExpectedFrontier:    req.ExpectedFrontier,
			})
		if err != nil {
			return nil, err
		}
		return &ReviewActionResult{
			Status:             ReviewStatusApplied,
			CurrentRevisionRef: stateEvID.String(),
			AuditEventRef:      auditID,
		}, nil
	})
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
	RequestID                model.RequestID
	ExpectedFrontier         uint64 // optional for direct Go callers (0 = unchecked); >0 requires exact frontier match
	NegativeEvidenceID       model.ProcedureNegativeEvidenceID
	ExpectedReviewRevisionID model.RevisionID // optional for direct Go callers ("" = unchecked); non-empty requires exact latest_review_id match
	Decision                 NegativeReviewDecision
}

// NegativeRevisionReq opens a Replace proposal for a procedure based on negative evidence.
type NegativeRevisionReq struct {
	RequestID                model.RequestID
	ExpectedFrontier         uint64 // optional for direct Go callers (0 = unchecked); >0 requires exact frontier match
	NegativeEvidenceID       model.ProcedureNegativeEvidenceID
	ExpectedReviewRevisionID model.RevisionID // optional for direct Go callers ("" = unchecked); non-empty requires exact latest_review_id match
	Draft                    model.ProcedureDraft
	UseCurrentDraft          bool // when true, derive Draft atomically from the negative evidence's current procedure revision
}

type revNegativeReviewAuditPayload struct {
	ReviewID                 string                 `json:"review_id"`
	Decision                 NegativeReviewDecision `json:"decision"`
	ExpectedFrontier         uint64                 `json:"expected_frontier,omitempty"`
	ExpectedReviewRevisionID string                 `json:"expected_review_revision_id,omitempty"`
}

type revNegativeRevisionAuditPayload struct {
	ProposalID               string `json:"proposal_id"`
	ProposalRevisionID       string `json:"proposal_revision_id"`
	ExpectedFrontier         uint64 `json:"expected_frontier,omitempty"`
	ExpectedReviewRevisionID string `json:"expected_review_revision_id,omitempty"`
	UseCurrentDraft          bool   `json:"use_current_draft,omitempty"`
	DraftDigest              string `json:"draft_digest,omitempty"`
}

func (s *ReviewService) revCanAccessNegativeEvidenceScope(
	ctx context.Context, r store.Reader, repoID, wtID *string, taskID, payloadJSON string,
) (bool, error) {
	var rStr, wStr string
	if repoID != nil {
		rStr = *repoID
	}
	if wtID != nil {
		wStr = *wtID
	}
	ok, err := s.revCanAccessScopeRefs(ctx, r, rStr, wStr, taskID)
	if err != nil || !ok {
		return ok, err
	}
	if payloadJSON != "" {
		var raw struct {
			LocalContext *struct {
				RepositoryID string `json:"repository_id"`
				WorktreeID   string `json:"worktree_id"`
			} `json:"local_context"`
		}
		if json.Unmarshal([]byte(payloadJSON), &raw) == nil && raw.LocalContext != nil {
			ok, err := s.revCanAccessScopeRefs(
				ctx, r, raw.LocalContext.RepositoryID, raw.LocalContext.WorktreeID, "",
			)
			if err != nil || !ok {
				return ok, err
			}
		}
	}
	return true, nil
}

func (s *ReviewService) revCloneAndProtectProcedureDraft(d model.ProcedureDraft) (model.ProcedureDraft, error) {
	raw, err := codec.MarshalCanonical(d)
	if err != nil {
		return model.ProcedureDraft{}, err
	}
	var cloned model.ProcedureDraft
	if err := codec.UnmarshalStrict(raw, &cloned); err != nil {
		return model.ProcedureDraft{}, err
	}
	revProtectProcedureDraft(&cloned, s.deviceKey)
	return cloned, nil
}

// ReviewNegativeEvidence applies a human decision to pending procedure negative
// evidence via internal/procedure's single-writer adjudication path inside the
// caller's transaction (canonical ProcedureNegativeReviewEvent latest_review_json,
// Rust v1 replay-proof enforcement for telemetry-backed records, ConfirmHarm ->
// Suspended/ConfirmedHarm, DismissAttribution -> lift non-global ReviewHold).
func (s *ReviewService) ReviewNegativeEvidence(ctx context.Context, req NegativeReviewReq) (*ReviewActionResult, error) {
	if err := req.RequestID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	if err := req.NegativeEvidenceID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid negative_evidence_id")
	}
	if req.ExpectedReviewRevisionID != "" {
		if err := req.ExpectedReviewRevisionID.Validate(); err != nil {
			return nil, model.NewError(model.ErrorInvalidInput, "invalid expected_review_revision_id")
		}
	}
	var procDecision procedure.NegativeReviewDecision
	switch req.Decision {
	case NegativeDecisionResolveAsIneffective:
		procDecision = procedure.ReviewDecisionResolveAsIneffective
	case NegativeDecisionDismissAttribution:
		procDecision = procedure.ReviewDecisionDismissAttribution
	case NegativeDecisionConfirmHarm:
		procDecision = procedure.ReviewDecisionConfirmHarm
	default:
		return nil, model.NewError(model.ErrorInvalidInput, "invalid negative review decision")
	}

	return s.revWithActionTx(ctx, func(tx *store.Tx) (*ReviewActionResult, error) {
		if replay, handled := revTxIdempotentReplay(tx, req.RequestID, "negative_review", req.NegativeEvidenceID.String(), func(raw string) (string, bool) {
			var saved revNegativeReviewAuditPayload
			if codec.UnmarshalStrict([]byte(raw), &saved) != nil {
				return "", false
			}
			if saved.Decision != req.Decision ||
				saved.ExpectedFrontier != req.ExpectedFrontier ||
				saved.ExpectedReviewRevisionID != req.ExpectedReviewRevisionID.String() {
				return "", false
			}
			return saved.ReviewID, true
		}); handled {
			return nil, &revNoopRollback{res: replay}
		}

		preTxFrontier := uint64(tx.Seq() - 1)
		if req.ExpectedFrontier > 0 && preTxFrontier != req.ExpectedFrontier {
			return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}}
		}

		negRow, err := govQueryRow(tx.Conn(), `
			SELECT procedure_revision_id, task_id, repository_id, worktree_id, level, review_status, latest_review_id, payload_json
			FROM procedure_negative_evidence WHERE negative_evidence_id = ?
		`, func(stmt *sqlite3.Stmt) (store.ProcedureNegativeEvidence, error) {
			return store.ProcedureNegativeEvidence{
				NegativeEvidenceID:  req.NegativeEvidenceID.String(),
				ProcedureRevisionID: stmt.ColumnText(0),
				TaskID:              stmt.ColumnText(1),
				RepositoryID:        govNullText(stmt, 2),
				WorktreeID:          govNullText(stmt, 3),
				Level:               stmt.ColumnText(4),
				ReviewStatus:        stmt.ColumnText(5),
				LatestReviewID:      govNullText(stmt, 6),
				PayloadJSON:         stmt.ColumnText(7),
			}, nil
		}, req.NegativeEvidenceID.String())
		if errors.Is(err, store.ErrNotFound) {
			if req.ExpectedReviewRevisionID != "" {
				return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}}
			}
			return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "negative_review_source_unavailable"}}
		}
		if err != nil {
			return nil, err
		}
		if req.ExpectedReviewRevisionID != "" {
			if negRow.LatestReviewID == nil || *negRow.LatestReviewID != req.ExpectedReviewRevisionID.String() {
				return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}}
			}
		}
		if negRow.ReviewStatus != string(model.ProcNegReviewPending) {
			return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}}
		}

		ok, err := s.revCanAccessNegativeEvidenceScope(
			ctx, tx, negRow.RepositoryID, negRow.WorktreeID, negRow.TaskID, negRow.PayloadJSON,
		)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, &revNoopRollback{
				res: &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "negative_review_source_unavailable"},
			}
		}

		if procRevID, parseErr := model.ParseRevisionID(negRow.ProcedureRevisionID); parseErr == nil {
			pr, _, _, pErr := revGetProcedureByRevision(tx, procRevID)
			if pErr != nil && !errors.Is(pErr, store.ErrNotFound) {
				return nil, pErr
			}
			if pErr == nil {
				ok, err := s.revCanAccessScope(ctx, tx, pr.Draft.Scope)
				if err != nil {
					return nil, err
				}
				if !ok {
					return nil, &revNoopRollback{
						res: &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "negative_review_source_unavailable"},
					}
				}
			}
		}

		nowUS := s.revNowUS()
		adj, err := procedure.AdjudicateNegativeReviewTx(tx, procedure.HumanNegativeReviewRequest{
			NegativeEvidenceID: req.NegativeEvidenceID,
			Decision:           procDecision,
			NowUS:              nowUS,
		})
		if errors.Is(err, procedure.ErrNegativeReviewProofUnavailable) {
			return nil, &revNoopRollback{
				res: &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "negative_review_proof_unavailable"},
			}
		}
		if errors.Is(err, procedure.ErrConflict) {
			return nil, &revNoopRollback{
				res: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"},
			}
		}
		if err != nil {
			return nil, err
		}
		reviewIDStr := adj.Review.ReviewEventID.String()

		auditID, _, err := revRecordAudit(
			tx, req.RequestID.String(), "web_user", "negative_review", "procedure_negative_evidence",
			req.NegativeEvidenceID.String(), nil, nowUS, revNegativeReviewAuditPayload{
				ReviewID:                 reviewIDStr,
				Decision:                 req.Decision,
				ExpectedFrontier:         req.ExpectedFrontier,
				ExpectedReviewRevisionID: req.ExpectedReviewRevisionID.String(),
			})
		if err != nil {
			return nil, err
		}
		return &ReviewActionResult{
			Status:             ReviewStatusApplied,
			CurrentRevisionRef: reviewIDStr,
			AuditEventRef:      auditID,
		}, nil
	})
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
	if req.ExpectedReviewRevisionID != "" {
		if err := req.ExpectedReviewRevisionID.Validate(); err != nil {
			return nil, model.NewError(model.ErrorInvalidInput, "invalid expected_review_revision_id")
		}
	}
	var protectedDraft model.ProcedureDraft
	var draftDigest string
	if !req.UseCurrentDraft {
		if err := req.Draft.Validate(); err != nil {
			return nil, err
		}
		var err error
		protectedDraft, err = s.revCloneAndProtectProcedureDraft(req.Draft)
		if err != nil {
			return nil, err
		}
		if err := protectedDraft.Validate(); err != nil {
			return nil, err
		}
		draftDigest, err = revAuthoringRequestDigest(protectedDraft)
		if err != nil {
			return nil, err
		}
	}

	return s.revWithActionTx(ctx, func(tx *store.Tx) (*ReviewActionResult, error) {
		if replay, handled := revTxIdempotentReplay(tx, req.RequestID, "negative_revision", req.NegativeEvidenceID.String(), func(raw string) (string, bool) {
			var saved revNegativeRevisionAuditPayload
			if codec.UnmarshalStrict([]byte(raw), &saved) != nil {
				return "", false
			}
			if saved.ExpectedFrontier != req.ExpectedFrontier ||
				saved.ExpectedReviewRevisionID != req.ExpectedReviewRevisionID.String() ||
				saved.UseCurrentDraft != req.UseCurrentDraft ||
				saved.DraftDigest != draftDigest {
				return "", false
			}
			return saved.ProposalRevisionID, true
		}); handled {
			return nil, &revNoopRollback{res: replay}
		}

		preTxFrontier := uint64(tx.Seq() - 1)
		if req.ExpectedFrontier > 0 && preTxFrontier != req.ExpectedFrontier {
			return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}}
		}

		type negRevisionMeta struct {
			procRevStr     string
			taskID         string
			repoID         *string
			wtID           *string
			latestReviewID *string
			payloadJSON    string
		}
		negMeta, err := govQueryRow(tx.Conn(), `
			SELECT procedure_revision_id, task_id, repository_id, worktree_id, latest_review_id, payload_json
			FROM procedure_negative_evidence WHERE negative_evidence_id = ?
		`, func(stmt *sqlite3.Stmt) (negRevisionMeta, error) {
			return negRevisionMeta{
				procRevStr:     stmt.ColumnText(0),
				taskID:         stmt.ColumnText(1),
				repoID:         govNullText(stmt, 2),
				wtID:           govNullText(stmt, 3),
				latestReviewID: govNullText(stmt, 4),
				payloadJSON:    stmt.ColumnText(5),
			}, nil
		}, req.NegativeEvidenceID.String())
		if errors.Is(err, store.ErrNotFound) {
			if req.ExpectedReviewRevisionID != "" {
				return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}}
			}
			return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "negative_revision_source_unavailable"}}
		}
		if err != nil {
			return nil, err
		}
		if req.ExpectedReviewRevisionID != "" {
			if negMeta.latestReviewID == nil || *negMeta.latestReviewID != req.ExpectedReviewRevisionID.String() {
				return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}}
			}
		}

		ok, err := s.revCanAccessNegativeEvidenceScope(
			ctx, tx, negMeta.repoID, negMeta.wtID, negMeta.taskID, negMeta.payloadJSON,
		)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "negative_revision_source_unavailable"}}
		}

		procRevID, err := model.ParseRevisionID(negMeta.procRevStr)
		if err != nil {
			return nil, err
		}
		pr, _, isCur, err := revGetProcedureByRevision(tx, procRevID)
		if errors.Is(err, store.ErrNotFound) {
			return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "negative_revision_source_unavailable"}}
		}
		if err != nil {
			return nil, err
		}
		if !isCur {
			return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}}
		}
		ok, err = s.revCanAccessScope(ctx, tx, pr.Draft.Scope)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "negative_revision_source_unavailable"}}
		}

		draft := protectedDraft
		propEvRefs := []string{req.NegativeEvidenceID.String()}
		propCohortRefs := []string{req.NegativeEvidenceID.String()}
		if req.UseCurrentDraft {
			telemetryBacked, extraEvRefs, srcCohortRefs, refErr := procedure.ResolveNegativeRevisionRefsTx(
				tx.ReadTx, req.NegativeEvidenceID,
			)
			if errors.Is(refErr, procedure.ErrNegativeReviewProofUnavailable) {
				return nil, &revNoopRollback{
					res: &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "negative_review_proof_unavailable"},
				}
			}
			if refErr != nil {
				return nil, refErr
			}
			draft = pr.Draft
			if telemetryBacked {
				merged := append(slices.Clone(pr.Draft.EvidenceRefs), extraEvRefs...)
				draft.EvidenceRefs = revNormalizeStrings(merged)
				propEvRefs = append([]string(nil), draft.EvidenceRefs...)
				propCohortRefs = srcCohortRefs
			}
			if err := draft.Validate(); err != nil {
				return nil, err
			}
		} else {
			ok, err := s.revCanAccessScope(ctx, tx, draft.Scope)
			if err != nil {
				return nil, err
			}
			if !ok {
				return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "negative_revision_source_unavailable"}}
			}
		}
		targetID := model.ProposalTargetID{Kind: model.ProposalTargetProcedure, ProcedureID: pr.ProcedureID}
		baseRev := pr.RevisionID
		sub, err := s.SubmitProposalTx(tx, SubmitProposalRequest{
			TargetKind:       model.ProposalTargetProcedure,
			TargetID:         &targetID,
			BaseRevisionID:   &baseRev,
			Operation:        model.ProposalOpReplace,
			Payload:          model.ProposalPayload{Kind: model.ProposalTargetProcedure, Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpReplace, Draft: &draft}},
			EvidenceRefs:     propEvRefs,
			SourceCohortRefs: propCohortRefs,
			Eligibility:      model.EligibilityManualRequired,
			CreatedBy:        model.ProposalCreatedByUser,
		})
		if err != nil {
			return nil, err
		}
		if sub.Kind != SubmitOutcomeRevision || sub.Proposal == nil {
			noDeltaRes := &ReviewActionResult{Status: ReviewStatusNoDelta}
			if sub.Proposal != nil {
				noDeltaRes.CurrentRevisionRef = sub.Proposal.ProposalRevisionID.String()
			}
			return nil, &revNoopRollback{res: noDeltaRes}
		}
		nowUS := s.revNowUS()
		auditID, _, err := revRecordAudit(
			tx, req.RequestID.String(), "web_user", "negative_revision", "procedure_negative_evidence",
			req.NegativeEvidenceID.String(), nil, nowUS, revNegativeRevisionAuditPayload{
				ProposalID:               sub.Proposal.ProposalID.String(),
				ProposalRevisionID:       sub.Proposal.ProposalRevisionID.String(),
				ExpectedFrontier:         req.ExpectedFrontier,
				ExpectedReviewRevisionID: req.ExpectedReviewRevisionID.String(),
				UseCurrentDraft:          req.UseCurrentDraft,
				DraftDigest:              draftDigest,
			})
		if err != nil {
			return nil, err
		}
		return &ReviewActionResult{
			Status:             ReviewStatusApplied,
			CurrentRevisionRef: sub.Proposal.ProposalRevisionID.String(),
			AuditEventRef:      auditID,
		}, nil
	})
}
