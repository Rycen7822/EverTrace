package governance

import (
	"context"
	"slices"
	"strings"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/store"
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
		purged, err := revIsRepoPurged(r, scope.RepositoryID)
		if err != nil {
			return false, "", err
		}
		if purged {
			return false, "repository_purged", nil
		}
		userDisabled, trustRevoked, found, err := revGetRepoFlags(r, scope.RepositoryID)
		if err != nil {
			return false, "", err
		}
		if !found {
			return false, "repository_not_found", nil
		}
		if userDisabled || trustRevoked {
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
		stmt, _, err := r.Conn().Prepare(`SELECT repository_id, lifecycle FROM worktrees WHERE worktree_id = ? AND is_current = 1`)
		if err != nil {
			return false, "", err
		}
		defer stmt.Close()
		stmt.BindText(1, scope.WorktreeID.String())
		if !stmt.Step() {
			return false, "worktree_not_found", stmt.Err()
		}
		if stmt.ColumnText(0) != scope.RepositoryID.String() {
			return false, "worktree_repository_mismatch", nil
		}
		lc := stmt.ColumnText(1)
		if lc == "removed" || lc == "pruned" {
			return false, "worktree_inactive", nil
		}
		return true, "", nil
	case model.ScopeTask:
		stmt, _, err := r.Conn().Prepare(`SELECT lifecycle FROM tasks WHERE task_id = ? AND is_current = 1`)
		if err != nil {
			return false, "", err
		}
		defer stmt.Close()
		stmt.BindText(1, scope.TaskID.String())
		if !stmt.Step() {
			return false, "task_not_found", stmt.Err()
		}
		lc := stmt.ColumnText(0)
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

// CreateAtom submits a User-authored Atom creation proposal (`constraint` or `claim`)
// scoped to Repository, Worktree, or Task. Retrying with the same request_id returns
// ReviewStatusNoDelta without creating a duplicate proposal.
func (s *ReviewService) CreateAtom(ctx context.Context, req CreateAtomReq) (*ReviewActionResult, error) {
	if err := req.RequestID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	propID, err := revAuthoredProposalID(req.RequestID)
	if err != nil {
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

	val := model.AtomValue{
		Text:                 req.Content.Text,
		Subject:              req.Content.Subject,
		Predicate:            req.Content.Predicate,
		Object:               req.Content.Object,
		Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
		CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
	if err := val.Validate(); err != nil {
		return &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "invalid_atom_proposal"}, nil
	}

	var res *ReviewActionResult
	err = s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		// Idempotent replay check.
		if ev, err := revFindAuditByRequestID(tx, req.RequestID.String()); err == nil && ev != nil {
			var saved revAuthoringAuditPayload
			if ev.Action == "create_atom" &&
				codec.UnmarshalStrict([]byte(ev.PayloadJSON), &saved) == nil &&
				saved.Scope == req.Scope &&
				saved.AtomKind == req.Kind &&
				saved.Text == req.Content.Text {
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

		if req.ExpectedFrontier > 0 && uint64(tx.Seq()-1) < req.ExpectedFrontier {
			res = &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}
			return nil
		}
		ok, _, err := s.revCheckCreationScopeTx(ctx, tx, req.Scope)
		if err != nil {
			return err
		}
		if !ok {
			res = &ReviewActionResult{Status: ReviewStatusConflict, Reason: "creation_scope_unavailable"}
			return nil
		}

		nowUS := s.revNowUS()
		auditID, err := revNewAuditID()
		if err != nil {
			return err
		}
		obsID, _, err := revDeriveAuditObservationID("governance_audit_create_atom_v1", auditID, req.RequestID.String(), propID.String())
		if err != nil {
			return err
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
		sub, err := s.SubmitProposalTx(tx, SubmitProposalRequest{
			TargetKind:             model.ProposalTargetAtom,
			Operation:              model.ProposalOpCreate,
			Payload:                model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft}},
			EvidenceRefs:           []string{obsID.String()},
			SourceCohortRefs:       []string{obsID.String()},
			Eligibility:            model.EligibilityManualRequired,
			CreatedBy:              model.ProposalCreatedByUser,
			ProposalID:             &propID,
			CheckDeletionAdmission: true,
		})
		if err != nil {
			return err
		}
		if sub.Kind != SubmitOutcomeRevision || sub.Proposal == nil {
			res = &ReviewActionResult{Status: ReviewStatusConflict, Reason: "proposal_suppressed_or_duplicate"}
			return nil
		}

		payload := revAuthoringAuditPayload{
			Kind:               "create_atom",
			ProposalID:         sub.Proposal.ProposalID.String(),
			ProposalRevisionID: sub.Proposal.ProposalRevisionID.String(),
			Scope:              req.Scope,
			AtomKind:           req.Kind,
			Text:               req.Content.Text,
		}
		rawPayload, err := codec.MarshalCanonical(payload)
		if err != nil {
			return err
		}
		if _, err := tx.InsertGovernanceAuditEvent(store.GovernanceAuditEvent{
			AuditID:      auditID,
			RequestID:    req.RequestID.String(),
			Actor:        "web_user",
			Action:       "create_atom",
			TargetKind:   "atom",
			TargetID:     sub.Proposal.ProposalID.String(),
			OccurredAtUS: nowUS,
			PayloadJSON:  string(rawPayload),
		}); err != nil {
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
	propID, err := revAuthoredProposalID(req.RequestID)
	if err != nil {
		return nil, err
	}

	var res *ReviewActionResult
	err = s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if ev, err := revFindAuditByRequestID(tx, req.RequestID.String()); err == nil && ev != nil {
			var saved revAuthoringAuditPayload
			if ev.Action == "correct_atom" &&
				codec.UnmarshalStrict([]byte(ev.PayloadJSON), &saved) == nil &&
				saved.AtomID == req.AtomID.String() &&
				saved.BaseRevisionID == req.BaseRevisionID.String() &&
				saved.Text == req.Content.Text {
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

		if req.ExpectedFrontier > 0 && uint64(tx.Seq()-1) < req.ExpectedFrontier {
			res = &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}
			return nil
		}

		base, _, err := revGetCurrentAtom(tx, req.AtomID)
		if err != nil || base.RevisionID != req.BaseRevisionID {
			res = &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}
			return nil
		}
		if base.LifecycleStatus != model.AtomLifecycleActive || !base.Scope.IsLocal() {
			res = &ReviewActionResult{Status: ReviewStatusConflict, Reason: "atom_not_correctable"}
			return nil
		}
		ok, err := s.revCanAccessScope(ctx, tx, base.Scope)
		if err != nil {
			return err
		}
		if !ok {
			res = &ReviewActionResult{Status: ReviewStatusConflict, Reason: "atom_access_denied"}
			return nil
		}

		newVal := base.Value
		newVal.Text = req.Content.Text
		newVal.Subject = req.Content.Subject
		newVal.Predicate = req.Content.Predicate
		if req.Content.Object != nil {
			v := *req.Content.Object
			newVal.Object = &v
		} else {
			newVal.Object = nil
		}
		if err := newVal.Validate(); err != nil || newVal.Equal(base.Value) {
			res = &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "invalid_atom_proposal"}
			return nil
		}

		nowUS := s.revNowUS()
		auditID, err := revNewAuditID()
		if err != nil {
			return err
		}
		obsID, _, err := revDeriveAuditObservationID("governance_audit_correct_atom_v1", auditID, req.RequestID.String(), base.RevisionID.String())
		if err != nil {
			return err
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
		sub, err := s.SubmitProposalTx(tx, SubmitProposalRequest{
			TargetKind:             model.ProposalTargetAtom,
			TargetID:               &targetID,
			BaseRevisionID:         &baseRev,
			Operation:              model.ProposalOpReplace,
			Payload:                model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpReplace, Draft: &draft}},
			EvidenceRefs:           draft.EvidenceRefs,
			SourceCohortRefs:       []string{obsID.String()},
			Eligibility:            model.EligibilityManualRequired,
			CreatedBy:              model.ProposalCreatedByUser,
			ProposalID:             &propID,
			CheckDeletionAdmission: true,
		})
		if err != nil {
			return err
		}
		if sub.Kind != SubmitOutcomeRevision || sub.Proposal == nil {
			res = &ReviewActionResult{Status: ReviewStatusConflict, Reason: "proposal_suppressed_or_duplicate"}
			return nil
		}

		// Contract (§4.2 row 15 / webui-api §2.2): CorrectAtom records strong use in memory_vitality!
		if _, err := tx.RecordStrongUse("atom", base.AtomID.String(), nowUS, true, false); err != nil {
			return err
		}

		payload := revAuthoringAuditPayload{
			Kind:               "correct_atom",
			ProposalID:         sub.Proposal.ProposalID.String(),
			ProposalRevisionID: sub.Proposal.ProposalRevisionID.String(),
			Scope:              base.Scope,
			AtomID:             base.AtomID.String(),
			BaseRevisionID:     base.RevisionID.String(),
			Text:               req.Content.Text,
		}
		rawPayload, err := codec.MarshalCanonical(payload)
		if err != nil {
			return err
		}
		if _, err := tx.InsertGovernanceAuditEvent(store.GovernanceAuditEvent{
			AuditID:      auditID,
			RequestID:    req.RequestID.String(),
			Actor:        "web_user",
			Action:       "correct_atom",
			TargetKind:   "atom",
			TargetID:     sub.Proposal.ProposalID.String(),
			OccurredAtUS: nowUS,
			PayloadJSON:  string(rawPayload),
		}); err != nil {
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

// CreateProcedureSeed creates a User-authored, repository-scoped Seeded Runbook /
// Procedure proposal (eligibility=manual_required, idempotent by request_id).
func (s *ReviewService) CreateProcedureSeed(ctx context.Context, req CreateProcedureSeedReq) (*ReviewActionResult, error) {
	if err := req.RequestID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	if err := req.RepositoryID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid repository_id")
	}
	propID, err := revAuthoredProposalID(req.RequestID)
	if err != nil {
		return nil, err
	}

	buildDraft := func(sourceRef string) (model.ProcedureDraft, error) {
		title := strings.TrimSpace(req.Title)
		desc := strings.TrimSpace(req.Description)
		stage := strings.TrimSpace(req.Stage)
		if stage == "" {
			stage = "implement"
		}
		stages := req.Stages
		if len(stages) == 0 {
			stages = []string{"Review repository evidence and refine steps on next maintenance pass."}
		}
		goals := req.Goals
		if len(goals) == 0 && title != "" {
			goals = []string{title}
		}
		excludes := req.Excludes
		if excludes == nil {
			excludes = []string{}
		}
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
	var res *ReviewActionResult
	err = s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if ev, err := revFindAuditByRequestID(tx, req.RequestID.String()); err == nil && ev != nil {
			var saved revAuthoringAuditPayload
			if ev.Action == "seed_procedure" &&
				codec.UnmarshalStrict([]byte(ev.PayloadJSON), &saved) == nil &&
				saved.Scope == repoScope &&
				saved.ProcKind == req.Kind &&
				saved.Title == strings.TrimSpace(req.Title) {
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

		if req.ExpectedFrontier > 0 && uint64(tx.Seq()-1) < req.ExpectedFrontier {
			res = &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}
			return nil
		}
		ok, _, err := s.revCheckCreationScopeTx(ctx, tx, repoScope)
		if err != nil {
			return err
		}
		if !ok {
			res = &ReviewActionResult{Status: ReviewStatusConflict, Reason: "creation_scope_unavailable"}
			return nil
		}

		nowUS := s.revNowUS()
		auditID, err := revNewAuditID()
		if err != nil {
			return err
		}
		obsID, _, err := revDeriveAuditObservationID("governance_audit_seed_procedure_v1", auditID, req.RequestID.String(), propID.String())
		if err != nil {
			return err
		}
		draft, err := buildDraft(obsID.String())
		if err != nil {
			res = &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "invalid_procedure_seed"}
			return nil
		}

		sub, err := s.SubmitProposalTx(tx, SubmitProposalRequest{
			TargetKind:             model.ProposalTargetProcedure,
			Operation:              model.ProposalOpCreate,
			Payload:                model.ProposalPayload{Kind: model.ProposalTargetProcedure, Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft}},
			EvidenceRefs:           []string{obsID.String()},
			SourceCohortRefs:       []string{obsID.String()},
			Eligibility:            model.EligibilityManualRequired,
			CreatedBy:              model.ProposalCreatedByUser,
			ProposalID:             &propID,
			CheckDeletionAdmission: true,
		})
		if err != nil {
			return err
		}
		if sub.Kind != SubmitOutcomeRevision || sub.Proposal == nil {
			res = &ReviewActionResult{Status: ReviewStatusConflict, Reason: "proposal_suppressed_or_duplicate"}
			return nil
		}

		payload := revAuthoringAuditPayload{
			Kind:               "seed_procedure",
			ProposalID:         sub.Proposal.ProposalID.String(),
			ProposalRevisionID: sub.Proposal.ProposalRevisionID.String(),
			Scope:              repoScope,
			ProcKind:           req.Kind,
			Title:              strings.TrimSpace(req.Title),
		}
		rawPayload, err := codec.MarshalCanonical(payload)
		if err != nil {
			return err
		}
		if _, err := tx.InsertGovernanceAuditEvent(store.GovernanceAuditEvent{
			AuditID:      auditID,
			RequestID:    req.RequestID.String(),
			Actor:        "web_user",
			Action:       "seed_procedure",
			TargetKind:   "procedure",
			TargetID:     sub.Proposal.ProposalID.String(),
			OccurredAtUS: nowUS,
			PayloadJSON:  string(rawPayload),
		}); err != nil {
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
