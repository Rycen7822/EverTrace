package governance

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/store"
	"github.com/ncruces/go-sqlite3"
)

// HumanCreationKind is the Web authoring atom kind ("constraint" or "claim").
type HumanCreationKind string

const (
	HumanCreateConstraint HumanCreationKind = "constraint"
	HumanCreateClaim      HumanCreationKind = "claim"
)

// CreationScopeCheck reports whether a target scope is valid and accessible for Web authoring.
type CreationScopeCheck struct {
	Available bool   `json:"available"`
	Frontier  uint64 `json:"frontier"`
	Reason    string `json:"reason,omitempty"`
}

// CreateAtomReq creates a User-authored ManualRequired Atom Create proposal (request_id idempotent).
type CreateAtomReq struct {
	RequestID        model.RequestID
	ExpectedFrontier uint64 // optional; 0 = any current frontier
	Scope            model.Scope
	Kind             HumanCreationKind
	Content          model.WebAtomEdit
}

// CorrectAtomReq proposes a User-authored Replace correction on an active local Atom,
// recording strong use in memory_vitality (request_id idempotent).
type CorrectAtomReq struct {
	RequestID        model.RequestID
	ExpectedFrontier uint64 // optional; 0 = any current frontier
	AtomID           model.AtomID
	BaseRevisionID   model.RevisionID
	Content          model.WebAtomEdit
}

// CreateProcedureSeedReq authors a repository-scoped Seeded Runbook / Procedure proposal
// (request_id idempotent, created_by=user, eligibility=manual_required).
type CreateProcedureSeedReq struct {
	RequestID        model.RequestID
	ExpectedFrontier uint64 // optional; 0 = any current frontier
	RepositoryID     model.RepositoryID
	Kind             model.ProcedureKind
	Title            string
	Description      string
	Stage            string
	Goals            []string
	Excludes         []string
	Stages           []string
}

type revAuthoringAuditPayload struct {
	Kind               string              `json:"kind"` // create_atom | correct_atom | seed_procedure
	ProposalID         string              `json:"proposal_id"`
	ProposalRevisionID string              `json:"proposal_revision_id"`
	Scope              model.Scope         `json:"scope"`
	AtomID             string              `json:"atom_id,omitempty"`
	BaseRevisionID     string              `json:"base_revision_id,omitempty"`
	AtomKind           HumanCreationKind   `json:"atom_kind,omitempty"`
	ProcKind           model.ProcedureKind `json:"proc_kind,omitempty"`
	Title              string              `json:"title,omitempty"`
	Text               string              `json:"text,omitempty"`
	RequestDigest      string              `json:"request_digest,omitempty"`
}

func revAuthoringRequestDigest(v any) (string, error) {
	raw, err := codec.MarshalCanonical(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// ReadCreationScope checks whether scope (Repository, Worktree, or non-terminal Task)
// currently exists and is accessible for Web proposal authoring.
func (s *ReviewService) ReadCreationScope(ctx context.Context, scope model.Scope) (*CreationScopeCheck, error) {
	if err := scope.Validate(); err != nil {
		return &CreationScopeCheck{Available: false, Reason: "invalid_scope"}, nil
	}
	var out *CreationScopeCheck
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		frontier, err := revGetFrontier(rx)
		if err != nil {
			return err
		}
		ok, reason, err := s.revCheckCreationScopeTx(ctx, rx, scope)
		if err != nil {
			return err
		}
		out = &CreationScopeCheck{
			Available: ok,
			Frontier:  frontier,
			Reason:    reason,
		}
		return nil
	})
	return out, err
}

func (s *ReviewService) revCheckCreationScopeTx(ctx context.Context, r store.Reader, scope model.Scope) (bool, string, error) {
	if err := scope.Validate(); err != nil {
		return false, "invalid_scope", nil
	}
	switch scope.Kind {
	case model.ScopeGlobal:
		return false, "global_scope_not_directly_authorable", nil
	case model.ScopeRepository:
		states, err := store.GetRepositoryGateStates(r, []string{scope.RepositoryID.String()})
		if err != nil {
			return false, "", err
		}
		st, found := states[scope.RepositoryID.String()]
		if st.Purged {
			return false, "repository_purged", nil
		}
		if !found || st.Repository == nil {
			return false, "repository_not_found", nil
		}
		if st.Repository.UserDisabled || st.Repository.TrustRevoked {
			return false, "repository_access_denied", nil
		}
		ok, err := s.revCanAccessScope(ctx, r, scope)
		if err != nil {
			return false, "", err
		}
		if !ok {
			return false, "repository_access_denied", nil
		}
		return true, "", nil
	case model.ScopeWorktree:
		ok, reason, err := s.revCheckCreationScopeTx(ctx, r, model.RepositoryScope(scope.RepositoryID))
		if err != nil || !ok {
			return ok, reason, err
		}
		type wtRow struct{ repoID, lifecycle string }
		wt, err := govQueryRow(r.Conn(), `SELECT repository_id, lifecycle FROM worktrees WHERE worktree_id = ? AND is_current = 1`, func(stmt *sqlite3.Stmt) (wtRow, error) {
			return wtRow{repoID: stmt.ColumnText(0), lifecycle: stmt.ColumnText(1)}, nil
		}, scope.WorktreeID.String())
		if err == store.ErrNotFound {
			return false, "worktree_not_found", nil
		}
		if err != nil {
			return false, "", err
		}
		if wt.repoID != scope.RepositoryID.String() {
			return false, "worktree_repository_mismatch", nil
		}
		if wt.lifecycle == "removed" || wt.lifecycle == "pruned" {
			return false, "worktree_inactive", nil
		}
		return true, "", nil
	case model.ScopeTask:
		lc, err := govQueryRow(r.Conn(), `SELECT lifecycle FROM tasks WHERE task_id = ? AND is_current = 1`, func(stmt *sqlite3.Stmt) (string, error) {
			return stmt.ColumnText(0), nil
		}, scope.TaskID.String())
		if err == store.ErrNotFound {
			return false, "task_not_found", nil
		}
		if err != nil {
			return false, "", err
		}
		if lc == "completed" || lc == "abandoned" || lc == "merged" || lc == "closed" {
			return false, "task_terminal", nil
		}
		ok, err := s.revCanAccessScope(ctx, r, scope)
		if err != nil {
			return false, "", err
		}
		if !ok {
			return false, "task_access_denied", nil
		}
		return true, "", nil
	default:
		return false, "unsupported_scope", nil
	}
}

func revAuthoredProposalID(requestID model.RequestID) (model.RevisionProposalID, error) {
	u, err := model.ParseUUIDv7(requestID.String())
	if err != nil {
		return "", model.NewError(model.ErrorInvalidInput, "request_id must be valid UUIDv7")
	}
	return model.RevisionProposalIDFromUUID(u)
}

type revAuthoredProposalStep struct {
	submitReq   SubmitProposalRequest
	audit       revAuthoringAuditPayload
	afterSubmit func(tx *store.Tx, nowUS int64) error
}

func (s *ReviewService) revRunAuthoredProposalTx(
	ctx context.Context,
	reqID model.RequestID,
	expectedFrontier uint64,
	action, targetKind string,
	matchReplay func(revAuthoringAuditPayload) bool,
	build func(tx *store.Tx, propID model.RevisionProposalID) (*revAuthoredProposalStep, *ReviewActionResult, int64, string, error),
) (*ReviewActionResult, error) {
	if err := reqID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	propID, err := revAuthoredProposalID(reqID)
	if err != nil {
		return nil, err
	}

	return s.revWithActionTx(ctx, func(tx *store.Tx) (*ReviewActionResult, error) {
		if ev, err := revFindAuditByRequestID(tx, reqID.String()); err == nil && ev != nil {
			var saved revAuthoringAuditPayload
			if ev.Action == action && codec.UnmarshalStrict([]byte(ev.PayloadJSON), &saved) == nil && matchReplay(saved) {
				return &ReviewActionResult{
					Status:             ReviewStatusNoDelta,
					CurrentRevisionRef: saved.ProposalRevisionID,
					AuditEventRef:      ev.AuditID,
				}, nil
			}
			return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "idempotency_conflict"}, nil
		}
		if expectedFrontier > 0 && uint64(tx.Seq()-1) < expectedFrontier {
			return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}, nil
		}

		step, early, nowUS, auditID, err := build(tx, propID)
		if err != nil {
			return nil, err
		}
		if early != nil {
			return early, nil
		}
		sub, err := s.SubmitProposalTx(tx, step.submitReq)
		if err != nil {
			return nil, err
		}
		if sub.Kind != SubmitOutcomeRevision || sub.Proposal == nil {
			return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "proposal_suppressed_or_duplicate"}, nil
		}
		if step.afterSubmit != nil {
			if err := step.afterSubmit(tx, nowUS); err != nil {
				return nil, err
			}
		}

		step.audit.Kind = action
		step.audit.ProposalID = sub.Proposal.ProposalID.String()
		step.audit.ProposalRevisionID = sub.Proposal.ProposalRevisionID.String()
		if _, err := govInsertAuditEvent(tx, auditID, reqID.String(), "web_user", action, targetKind, sub.Proposal.ProposalID.String(), nil, nowUS, step.audit); err != nil {
			return nil, err
		}
		return &ReviewActionResult{
			Status:             ReviewStatusApplied,
			CurrentRevisionRef: sub.Proposal.ProposalRevisionID.String(),
			AuditEventRef:      auditID,
		}, nil
	})
}

func (s *ReviewService) revNewAuthoredObservation(schemaTag string, reqID model.RequestID, extra string) (nowUS int64, auditID string, obsID model.SourceObservationID, err error) {
	nowUS = s.revNowUS()
	auditID, err = revNewAuditID()
	if err != nil {
		return 0, "", "", err
	}
	obsID, _, err = revDeriveAuditObservationID(schemaTag, auditID, reqID.String(), extra)
	return nowUS, auditID, obsID, err
}

// CreateAtom submits a User-authored Atom creation proposal (`constraint` or `claim`)
// scoped to Repository, Worktree, or Task. Retrying with the same request_id returns
// ReviewStatusNoDelta without creating a duplicate proposal.
func (s *ReviewService) CreateAtom(ctx context.Context, req CreateAtomReq) (*ReviewActionResult, error) {
	if err := req.RequestID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	if _, err := revAuthoredProposalID(req.RequestID); err != nil {
		return nil, err
	}
	var atomKind model.AtomKind
	var epistemic model.EpistemicStatus
	switch req.Kind {
	case HumanCreateConstraint:
		atomKind = model.AtomKindConstraint
		epistemic = model.EpistemicNotApplicable
	case HumanCreateClaim:
		atomKind = model.AtomKindClaim
		epistemic = model.EpistemicUnverified
	default:
		return nil, model.NewError(model.ErrorInvalidInput, "invalid human creation kind")
	}

	content := revProtectWebAtomEdit(req.Content, s.deviceKey)
	val := model.AtomValue{
		Text:                 content.Text,
		Subject:              content.Subject,
		Predicate:            content.Predicate,
		Object:               content.Object,
		Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
		CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
	if err := val.Validate(); err != nil {
		return &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "invalid_atom_proposal"}, nil
	}
	reqDigest, err := revAuthoringRequestDigest(struct {
		Action  string            `json:"action"`
		Scope   model.Scope       `json:"scope"`
		Kind    HumanCreationKind `json:"kind"`
		Content model.WebAtomEdit `json:"content"`
	}{
		Action:  "create_atom",
		Scope:   req.Scope,
		Kind:    req.Kind,
		Content: content,
	})
	if err != nil {
		return nil, err
	}

	return s.revRunAuthoredProposalTx(ctx, req.RequestID, req.ExpectedFrontier, "create_atom", "atom",
		func(saved revAuthoringAuditPayload) bool {
			return saved.Scope == req.Scope &&
				saved.AtomKind == req.Kind &&
				saved.Text == content.Text &&
				saved.RequestDigest == reqDigest
		},
		func(tx *store.Tx, propID model.RevisionProposalID) (*revAuthoredProposalStep, *ReviewActionResult, int64, string, error) {
			ok, _, err := s.revCheckCreationScopeTx(ctx, tx, req.Scope)
			if err != nil {
				return nil, nil, 0, "", err
			}
			if !ok {
				return nil, &ReviewActionResult{Status: ReviewStatusConflict, Reason: "creation_scope_unavailable"}, 0, "", nil
			}
			nowUS, auditID, obsID, err := s.revNewAuthoredObservation("governance_audit_create_atom_v1", req.RequestID, propID.String())
			if err != nil {
				return nil, nil, 0, "", err
			}
			draft := model.AtomDraft{
				Kind:                    atomKind,
				EpistemicStatus:         epistemic,
				Value:                   val,
				Scope:                   req.Scope,
				ApplicabilityExpr:       model.ApplicabilityAlways(),
				ValidityInterval:        model.ValidityInterval{ValidFromUS: nowUS},
				Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceUserAsserted},
				SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{obsID},
				EvidenceRefs:            codec.NonNilSlice[string]{obsID.String()},
				SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
				SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
				ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
			}
			return &revAuthoredProposalStep{
				submitReq: SubmitProposalRequest{
					TargetKind: model.ProposalTargetAtom,
					Operation:  model.ProposalOpCreate,
					Payload: model.ProposalPayload{
						Kind: model.ProposalTargetAtom,
						Atom: &model.AtomProposalPayload{
							Operation: model.ProposalOpCreate,
							Draft:     &draft,
						},
					},
					EvidenceRefs:           []string{obsID.String()},
					SourceCohortRefs:       []string{obsID.String()},
					Eligibility:            model.EligibilityManualRequired,
					CreatedBy:              model.ProposalCreatedByUser,
					ProposalID:             &propID,
					CheckDeletionAdmission: true,
				},
				audit: revAuthoringAuditPayload{
					Scope:         req.Scope,
					AtomKind:      req.Kind,
					Text:          content.Text,
					RequestDigest: reqDigest,
				},
			}, nil, nowUS, auditID, nil
		},
	)
}

// CorrectAtom submits a User-authored Replace proposal correcting an active local
// Atom and records strong use in memory_vitality (idempotent by request_id).
func (s *ReviewService) CorrectAtom(ctx context.Context, req CorrectAtomReq) (*ReviewActionResult, error) {
	if err := req.RequestID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	if err := req.AtomID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid atom_id")
	}
	if err := req.BaseRevisionID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid base_revision_id")
	}

	content := revProtectWebAtomEdit(req.Content, s.deviceKey)
	reqDigest, err := revAuthoringRequestDigest(struct {
		Action         string            `json:"action"`
		AtomID         string            `json:"atom_id"`
		BaseRevisionID string            `json:"base_revision_id"`
		Content        model.WebAtomEdit `json:"content"`
	}{
		Action:         "correct_atom",
		AtomID:         req.AtomID.String(),
		BaseRevisionID: req.BaseRevisionID.String(),
		Content:        content,
	})
	if err != nil {
		return nil, err
	}

	var updatedVitality *store.MemoryVitality
	res, err := s.revRunAuthoredProposalTx(ctx, req.RequestID, req.ExpectedFrontier, "correct_atom", "atom",
		func(saved revAuthoringAuditPayload) bool {
			return saved.AtomID == req.AtomID.String() &&
				saved.BaseRevisionID == req.BaseRevisionID.String() &&
				saved.Text == content.Text &&
				saved.RequestDigest == reqDigest
		},
		func(tx *store.Tx, propID model.RevisionProposalID) (*revAuthoredProposalStep, *ReviewActionResult, int64, string, error) {
			base, _, err := revGetCurrentAtom(tx, req.AtomID)
			if err != nil || base.RevisionID != req.BaseRevisionID {
				return nil, &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}, 0, "", nil
			}
			if base.LifecycleStatus != model.AtomLifecycleActive || !base.Scope.IsLocal() {
				return nil, &ReviewActionResult{Status: ReviewStatusConflict, Reason: "atom_not_correctable"}, 0, "", nil
			}
			ok, err := s.revCanAccessScope(ctx, tx, base.Scope)
			if err != nil {
				return nil, nil, 0, "", err
			}
			if !ok {
				return nil, &ReviewActionResult{Status: ReviewStatusConflict, Reason: "atom_access_denied"}, 0, "", nil
			}

			newVal := base.Value
			newVal.Text = content.Text
			newVal.Subject = content.Subject
			newVal.Predicate = content.Predicate
			if content.Object != nil {
				v := *content.Object
				newVal.Object = &v
			} else {
				newVal.Object = nil
			}
			if err := newVal.Validate(); err != nil || newVal.Equal(base.Value) {
				return nil, &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "invalid_atom_proposal"}, 0, "", nil
			}

			nowUS, auditID, obsID, err := s.revNewAuthoredObservation("governance_audit_correct_atom_v1", req.RequestID, base.RevisionID.String())
			if err != nil {
				return nil, nil, 0, "", err
			}
			epistemic := model.EpistemicUnverified
			if base.Kind.IsNormative() {
				epistemic = model.EpistemicNotApplicable
			}
			draft := model.AtomDraft{
				Kind:                    base.Kind,
				EpistemicStatus:         epistemic,
				Value:                   newVal,
				Scope:                   base.Scope,
				ApplicabilityExpr:       base.ApplicabilityExpr,
				FutureCueLifecycleExprs: base.FutureCueLifecycleExprs,
				ValidityInterval:        base.ValidityInterval,
				Provenance:              revNormalizeProvenance(append(slices.Clone(base.Provenance), model.ProvenanceUserAsserted)),
				SourceObservationRefs:   revNormalizeObservations(append(slices.Clone(base.SourceObservationRefs), obsID)),
				EvidenceRefs:            revNormalizeStrings(append(slices.Clone(base.EvidenceRefs), obsID.String())),
				SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{base.RevisionID},
				SupportsRevisionRefs:    base.SupportsRevisionRefs,
				ContradictsRevisionRefs: base.ContradictsRevisionRefs,
			}
			targetID := model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: base.AtomID}
			baseRev := base.RevisionID
			return &revAuthoredProposalStep{
				submitReq: SubmitProposalRequest{
					TargetKind:     model.ProposalTargetAtom,
					TargetID:       &targetID,
					BaseRevisionID: &baseRev,
					Operation:      model.ProposalOpReplace,
					Payload: model.ProposalPayload{
						Kind: model.ProposalTargetAtom,
						Atom: &model.AtomProposalPayload{
							Operation: model.ProposalOpReplace,
							Draft:     &draft,
						},
					},
					EvidenceRefs:           draft.EvidenceRefs,
					SourceCohortRefs:       []string{obsID.String()},
					Eligibility:            model.EligibilityManualRequired,
					CreatedBy:              model.ProposalCreatedByUser,
					ProposalID:             &propID,
					CheckDeletionAdmission: true,
				},
				audit: revAuthoringAuditPayload{
					Scope:          base.Scope,
					AtomID:         base.AtomID.String(),
					BaseRevisionID: base.RevisionID.String(),
					Text:           content.Text,
					RequestDigest:  reqDigest,
				},
				// Contract (§4.2 row 15 / webui-api §2.2): CorrectAtom records strong use in memory_vitality!
				afterSubmit: func(tx *store.Tx, atUS int64) error {
					v, err := tx.RecordStrongUse("atom", base.AtomID.String(), atUS, true, false)
					if err != nil {
						return err
					}
					updatedVitality = v
					return nil
				},
			}, nil, nowUS, auditID, nil
		},
	)
	if err == nil && res != nil && res.Status == ReviewStatusApplied && updatedVitality != nil {
		s.notifyVitalitySync(*updatedVitality)
	}
	return res, err
}

// CreateProcedureSeed creates a User-authored, repository-scoped Seeded Runbook /
// Procedure proposal (eligibility=manual_required, idempotent by request_id).
func (s *ReviewService) CreateProcedureSeed(ctx context.Context, req CreateProcedureSeedReq) (*ReviewActionResult, error) {
	if err := req.RequestID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	if err := req.RepositoryID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid repository_id")
	}
	if _, err := revAuthoredProposalID(req.RequestID); err != nil {
		return nil, err
	}

	title := strings.TrimSpace(revProtectString(req.Title, s.deviceKey))
	desc := strings.TrimSpace(revProtectString(req.Description, s.deviceKey))
	rawStage := strings.TrimSpace(revProtectString(req.Stage, s.deviceKey))
	rawStages := revProtectStrings(req.Stages, s.deviceKey)
	rawGoals := revProtectStrings(req.Goals, s.deviceKey)
	rawExcludes := revProtectStrings(req.Excludes, s.deviceKey)

	reqDigest, err := revAuthoringRequestDigest(struct {
		Action       string                    `json:"action"`
		RepositoryID string                    `json:"repository_id"`
		Kind         model.ProcedureKind       `json:"kind"`
		Title        string                    `json:"title"`
		Description  string                    `json:"description"`
		Stage        string                    `json:"stage"`
		Goals        codec.NonNilSlice[string] `json:"goals"`
		Excludes     codec.NonNilSlice[string] `json:"excludes"`
		Stages       codec.NonNilSlice[string] `json:"stages"`
	}{
		Action:       "seed_procedure",
		RepositoryID: req.RepositoryID.String(),
		Kind:         req.Kind,
		Title:        title,
		Description:  desc,
		Stage:        rawStage,
		Goals:        codec.NonNilSlice[string](rawGoals),
		Excludes:     codec.NonNilSlice[string](rawExcludes),
		Stages:       codec.NonNilSlice[string](rawStages),
	})
	if err != nil {
		return nil, err
	}

	stage := rawStage
	if stage == "" {
		stage = "implement"
	}
	stages := rawStages
	if len(stages) == 0 {
		stages = []string{"Review repository evidence and refine steps on next maintenance pass."}
	}
	goals := rawGoals
	if len(goals) == 0 && title != "" {
		goals = []string{title}
	}
	excludes := rawExcludes
	if excludes == nil {
		excludes = []string{}
	}

	buildDraft := func(sourceRef string) (model.ProcedureDraft, error) {
		draft := model.ProcedureDraft{
			Scope:   model.RepositoryScope(req.RepositoryID),
			Title:   title,
			Summary: desc,
			Kind:    req.Kind,
			When: model.ProcedureWhen{
				Goals:    codec.NonNilSlice[string](slices.Clone(goals)),
				Targets:  codec.NonNilSlice[string]{},
				Signals:  codec.NonNilSlice[string]{},
				Stage:    stage,
				Requires: codec.NonNilSlice[string]{},
				Excludes: codec.NonNilSlice[string](slices.Clone(excludes)),
			},
			ConditionIRVersion: 1,
			ApplicabilityExpr:  model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
			AvoidExpr:          model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
			CompletionExpr:     model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
			Actions: model.ProcedureActions{
				Stages:   codec.NonNilSlice[string](slices.Clone(stages)),
				Branches: codec.NonNilSlice[model.ProcedureBranch]{},
				Avoid:    codec.NonNilSlice[string]{},
			},
			Done: model.ProcedureDone{
				Success: codec.NonNilSlice[string]{"Procedure steps completed and verified in repository."},
				Abort:   codec.NonNilSlice[string]{"Stop if scope or preconditions do not match current task."},
				Verify:  codec.NonNilSlice[string]{"Run repository test or verification command."},
			},
			Pitfalls:            codec.NonNilSlice[string]{},
			EvidenceRefs:        codec.NonNilSlice[string]{sourceRef},
			SupportRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		}
		if err := draft.Validate(); err != nil {
			return model.ProcedureDraft{}, err
		}
		return draft, nil
	}

	// Pre-validate seed shape with placeholder observation ref.
	if _, err := buildDraft(model.SourceObservationIDFromDigest([32]byte{}).String()); err != nil {
		return &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "invalid_procedure_seed"}, nil
	}

	repoScope := model.RepositoryScope(req.RepositoryID)
	return s.revRunAuthoredProposalTx(ctx, req.RequestID, req.ExpectedFrontier, "seed_procedure", "procedure",
		func(saved revAuthoringAuditPayload) bool {
			return saved.Scope == repoScope &&
				saved.ProcKind == req.Kind &&
				saved.Title == title &&
				saved.RequestDigest == reqDigest
		},
		func(tx *store.Tx, propID model.RevisionProposalID) (*revAuthoredProposalStep, *ReviewActionResult, int64, string, error) {
			ok, _, err := s.revCheckCreationScopeTx(ctx, tx, repoScope)
			if err != nil {
				return nil, nil, 0, "", err
			}
			if !ok {
				return nil, &ReviewActionResult{Status: ReviewStatusConflict, Reason: "creation_scope_unavailable"}, 0, "", nil
			}
			nowUS, auditID, obsID, err := s.revNewAuthoredObservation("governance_audit_seed_procedure_v1", req.RequestID, propID.String())
			if err != nil {
				return nil, nil, 0, "", err
			}
			draft, err := buildDraft(obsID.String())
			if err != nil {
				return nil, &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "invalid_procedure_seed"}, 0, "", nil
			}
			return &revAuthoredProposalStep{
				submitReq: SubmitProposalRequest{
					TargetKind: model.ProposalTargetProcedure,
					Operation:  model.ProposalOpCreate,
					Payload: model.ProposalPayload{
						Kind: model.ProposalTargetProcedure,
						Procedure: &model.ProcedureProposalPayload{
							Operation: model.ProposalOpCreate,
							Draft:     &draft,
						},
					},
					EvidenceRefs:           []string{obsID.String()},
					SourceCohortRefs:       []string{obsID.String()},
					Eligibility:            model.EligibilityManualRequired,
					CreatedBy:              model.ProposalCreatedByUser,
					ProposalID:             &propID,
					CheckDeletionAdmission: true,
				},
				audit: revAuthoringAuditPayload{
					Scope:         repoScope,
					ProcKind:      req.Kind,
					Title:         title,
					RequestDigest: reqDigest,
				},
			}, nil, nowUS, auditID, nil
		},
	)
}
