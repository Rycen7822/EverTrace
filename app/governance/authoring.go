package governance

import (
	"context"
	"errors"
	"slices"
	"strings"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/store"
)

type HumanCreationKind string

const (
	HumanCreateConstraint HumanCreationKind = "constraint"
	HumanCreateClaim      HumanCreationKind = "claim"
)

type CreationScopeCheck struct {
	Available bool   `json:"available"`
	Frontier  uint64 `json:"frontier"`
	Reason    string `json:"reason,omitempty"`
}

type CreateAtomReq struct {
	RequestID        model.RequestID
	ExpectedFrontier uint64
	Scope            model.Scope
	Kind             HumanCreationKind
	Content          model.WebAtomEdit
}

type CorrectAtomReq struct {
	RequestID        model.RequestID
	ExpectedFrontier uint64
	AtomID           model.AtomID
	BaseRevisionID   model.RevisionID
	Content          model.WebAtomEdit
}

type CreateProcedureSeedReq struct {
	RequestID        model.RequestID
	ExpectedFrontier uint64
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
	Kind           string              `json:"kind"`
	RevisionID     string              `json:"revision_id"`
	Scope          model.Scope         `json:"scope"`
	AtomID         string              `json:"atom_id,omitempty"`
	BaseRevisionID string              `json:"base_revision_id,omitempty"`
	AtomKind       HumanCreationKind   `json:"atom_kind,omitempty"`
	Content        *model.WebAtomEdit  `json:"content,omitempty"`
	ProcKind       model.ProcedureKind `json:"proc_kind,omitempty"`
	Title          string              `json:"title,omitempty"`
	Description    string              `json:"description,omitempty"`
	Stage          string              `json:"stage,omitempty"`
	Goals          []string            `json:"goals,omitempty"`
	Excludes       []string            `json:"excludes,omitempty"`
	Stages         []string            `json:"stages,omitempty"`
}

func (s *ReviewService) ReadCreationScope(ctx context.Context, scope model.Scope) (*CreationScopeCheck, error) {
	if err := scope.Validate(); err != nil {
		return &CreationScopeCheck{Available: false, Reason: "invalid_scope"}, nil
	}
	var out *CreationScopeCheck
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		frontier, err := store.GetFrontier(rx)
		if err != nil {
			return err
		}
		ok, reason, err := s.revCheckCreationScopeTx(ctx, rx, scope)
		if err != nil {
			return err
		}
		out = &CreationScopeCheck{Available: ok, Frontier: frontier, Reason: reason}
		return nil
	})
	return out, err
}

func (s *ReviewService) revCheckCreationScopeTx(ctx context.Context, r store.Reader, scope model.Scope) (bool, string, error) {
	if err := scope.Validate(); err != nil {
		return false, "invalid_scope", nil
	}
	g, hasGetter := govStoreReader(r)
	switch scope.Kind {
	case model.ScopeGlobal:
		return false, "global_scope_not_directly_authorable", nil
	case model.ScopeRepository:
		st, err := store.LoadRepositoryGateState(r, scope.RepositoryID.String())
		if err != nil {
			return false, "", err
		}
		if st.Purged {
			return false, "repository_purged", nil
		}
		if st.Repository == nil {
			return false, "repository_not_found", nil
		}
		if st.Blocked() {
			return false, "repository_access_denied", nil
		}
		ok, err := s.revCanAccessScope(ctx, r, scope)
		if err != nil || !ok {
			return false, "repository_access_denied", err
		}
		return true, "", nil
	case model.ScopeWorktree:
		if ok, reason, err := s.revCheckCreationScopeTx(ctx, r, model.RepositoryScope(scope.RepositoryID)); err != nil || !ok {
			return ok, reason, err
		}
		if !hasGetter {
			return false, "worktree_not_found", nil
		}
		wt, err := g.GetCurrentWorktree(scope.WorktreeID.String())
		if errors.Is(err, store.ErrNotFound) {
			return false, "worktree_not_found", nil
		}
		if err != nil {
			return false, "", err
		}
		if wt.RepositoryID != scope.RepositoryID.String() {
			return false, "worktree_repository_mismatch", nil
		}
		if wt.Lifecycle == "removed" || wt.Lifecycle == "pruned" {
			return false, "worktree_inactive", nil
		}
		return true, "", nil
	case model.ScopeTask:
		if !hasGetter {
			return false, "task_not_found", nil
		}
		task, err := g.GetCurrentTask(scope.TaskID.String())
		if errors.Is(err, store.ErrNotFound) {
			return false, "task_not_found", nil
		}
		if err != nil {
			return false, "", err
		}
		switch task.Lifecycle {
		case "completed", "abandoned", "merged", "closed":
			return false, "task_terminal", nil
		}
		ok, err := s.revCanAccessScope(ctx, r, scope)
		if err != nil || !ok {
			return false, "task_access_denied", err
		}
		return true, "", nil
	default:
		return false, "unsupported_scope", nil
	}
}

func revBuildUserExplicitAtom(
	atomID model.AtomID,
	parentRev *model.RevisionID,
	draft model.AtomDraft,
	obsID model.SourceObservationID,
	msgHash [32]byte,
	auditID string,
	propID model.RevisionProposalID,
	propRevID model.RevisionID,
	createdAtUS int64,
) (model.Atom, error) {
	valHash, err := draft.Value.ExactHash()
	if err != nil {
		return model.Atom{}, err
	}
	accRef := auditID
	return model.Atom{
		AtomID:             atomID,
		RevisionID:         model.NewRevisionID(),
		ParentRevisionID:   parentRev,
		Kind:               draft.Kind,
		EpistemicStatus:    draft.EpistemicStatus,
		LifecycleStatus:    model.AtomLifecycleActive,
		Authority:          model.AuthorityUserExplicit,
		Value:              draft.Value,
		Scope:              draft.Scope,
		ConditionIRVersion: 1,
		ApplicabilityExpr:  draft.ApplicabilityExpr,
		ValidityInterval:   draft.ValidityInterval,
		Provenance:         revNormalizeProvenance(draft.Provenance),
		UserAuthorizationProvenance: &model.UserAuthorizationProvenance{
			Mode:                     model.UserAuthWebAcceptance,
			UserSourceObservationRef: obsID,
			SourceMessageHash:        msgHash,
			ExactValueHash:           valHash,
			AuthorizedScopeCeiling:   draft.Scope,
			AcceptanceEventRef:       &accRef,
		},
		SourceObservationRefs:      draft.SourceObservationRefs,
		EvidenceRefs:               draft.EvidenceRefs,
		SupersedesRevisionRefs:     draft.SupersedesRevisionRefs,
		SupportsRevisionRefs:       draft.SupportsRevisionRefs,
		ContradictsRevisionRefs:    draft.ContradictsRevisionRefs,
		AcceptedProposalID:         &propID,
		AcceptedProposalRevisionID: &propRevID,
		CreatedAtUS:                createdAtUS,
	}, nil
}

// CreateAtom directly authors an active user_explicit atom without self-proposal ceremony.
func (s *ReviewService) CreateAtom(ctx context.Context, req CreateAtomReq) (*ReviewActionResult, error) {
	if err := req.RequestID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	var atomKind model.AtomKind
	var epistemic model.EpistemicStatus
	switch req.Kind {
	case HumanCreateConstraint:
		atomKind, epistemic = model.AtomKindConstraint, model.EpistemicNotApplicable
	case HumanCreateClaim:
		atomKind, epistemic = model.AtomKindClaim, model.EpistemicUnverified
	default:
		return nil, model.NewError(model.ErrorInvalidInput, "invalid human creation kind")
	}

	content := revProtectWebAtomEdit(req.Content, s.deviceKey)
	val := model.AtomValue{
		Text: content.Text, Subject: content.Subject, Predicate: content.Predicate, Object: content.Object,
		Qualifiers: codec.NonNilSlice[model.SemanticQualifier]{}, CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
	if err := val.Validate(); err != nil {
		return &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "invalid_atom_proposal"}, nil
	}

	return s.revWithActionTx(ctx, func(tx *store.Tx) (*ReviewActionResult, error) {
		if replay, handled := revTxIdempotentReplay(tx, req.RequestID, "create_atom", "", func(raw string) (string, bool) {
			var saved revAuthoringAuditPayload
			if codec.UnmarshalStrict([]byte(raw), &saved) != nil ||
				saved.Scope != req.Scope || saved.AtomKind != req.Kind ||
				saved.Content == nil || !revWebAtomEditEqual(*saved.Content, content) {
				return "", false
			}
			return saved.RevisionID, true
		}); handled {
			return replay, nil
		}
		if req.ExpectedFrontier > 0 && uint64(tx.Seq()-1) < req.ExpectedFrontier {
			return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}, nil
		}
		if ok, _, err := s.revCheckCreationScopeTx(ctx, tx, req.Scope); err != nil {
			return nil, err
		} else if !ok {
			return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "creation_scope_unavailable"}, nil
		}

		nowUS := s.revNowUS()
		auditID, err := store.NewGovernanceAuditID()
		if err != nil {
			return nil, err
		}
		atomID := model.NewAtomID()
		obsID, msgHash, err := revDeriveAuditObservationID("governance_audit_create_atom_v1", auditID, req.RequestID.String(), atomID.String())
		if err != nil {
			return nil, err
		}
		draft := model.AtomDraft{
			Kind: atomKind, EpistemicStatus: epistemic, Value: val, Scope: req.Scope,
			ApplicabilityExpr: model.ApplicabilityAlways(), ValidityInterval: model.ValidityInterval{ValidFromUS: nowUS},
			Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceUserAsserted},
			SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{obsID},
			EvidenceRefs:            codec.NonNilSlice[string]{obsID.String()},
			SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
			SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
			ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		}
		atom, err := revBuildUserExplicitAtom(atomID, nil, draft, obsID, msgHash, auditID, model.NewRevisionProposalID(), model.NewRevisionID(), nowUS)
		if err != nil {
			return nil, err
		}
		if err := atom.Validate(); err != nil {
			return &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "invalid_atom_proposal"}, nil
		}
		if err := revUpsertAtomModel(tx, atom, nil); err != nil {
			return nil, err
		}
		if _, err := tx.InsertGovernanceAuditPayload(
			auditID, req.RequestID.String(), "web_user", "create_atom", "atom", atom.AtomID.String(), nil, nowUS,
			revAuthoringAuditPayload{
				Kind: "create_atom", RevisionID: atom.RevisionID.String(), Scope: req.Scope,
				AtomID: atom.AtomID.String(), AtomKind: req.Kind, Content: &content,
			},
		); err != nil {
			return nil, err
		}
		return &ReviewActionResult{Status: ReviewStatusApplied, CurrentRevisionRef: atom.RevisionID.String(), AuditEventRef: auditID}, nil
	})
}

// CorrectAtom directly writes a successor revision to a local active atom without self-proposal ceremony.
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
	var updatedVitality *store.MemoryVitality
	res, err := s.revWithActionTx(ctx, func(tx *store.Tx) (*ReviewActionResult, error) {
		if replay, handled := revTxIdempotentReplay(tx, req.RequestID, "correct_atom", req.AtomID.String(), func(raw string) (string, bool) {
			var saved revAuthoringAuditPayload
			if codec.UnmarshalStrict([]byte(raw), &saved) != nil ||
				saved.AtomID != req.AtomID.String() || saved.BaseRevisionID != req.BaseRevisionID.String() ||
				saved.Content == nil || !revWebAtomEditEqual(*saved.Content, content) {
				return "", false
			}
			return saved.RevisionID, true
		}); handled {
			return replay, nil
		}
		if req.ExpectedFrontier > 0 && uint64(tx.Seq()-1) < req.ExpectedFrontier {
			return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}, nil
		}
		base, _, err := revGetCurrentAtom(tx, req.AtomID)
		if err != nil || base.RevisionID != req.BaseRevisionID {
			return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}, nil
		}
		if base.LifecycleStatus != model.AtomLifecycleActive || !base.Scope.IsLocal() {
			return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "atom_not_correctable"}, nil
		}
		if ok, err := s.revCanAccessScope(ctx, tx, base.Scope); err != nil {
			return nil, err
		} else if !ok {
			return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "atom_access_denied"}, nil
		}

		newVal := base.Value
		newVal.Text, newVal.Subject, newVal.Predicate = content.Text, content.Subject, content.Predicate
		if content.Object != nil {
			newVal.Object = ptr(*content.Object)
		} else {
			newVal.Object = nil
		}
		if err := newVal.Validate(); err != nil || newVal.Equal(base.Value) {
			return &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "invalid_atom_proposal"}, nil
		}

		nowUS := max(s.revNowUS(), base.CreatedAtUS)
		auditID, err := store.NewGovernanceAuditID()
		if err != nil {
			return nil, err
		}
		obsID, msgHash, err := revDeriveAuditObservationID("governance_audit_correct_atom_v1", auditID, req.RequestID.String(), base.RevisionID.String())
		if err != nil {
			return nil, err
		}
		epistemic := model.EpistemicUnverified
		if base.Kind.IsNormative() {
			epistemic = model.EpistemicNotApplicable
		}
		draft := model.AtomDraft{
			Kind: base.Kind, EpistemicStatus: epistemic, Value: newVal, Scope: base.Scope,
			ApplicabilityExpr: base.ApplicabilityExpr, ValidityInterval: base.ValidityInterval,
			Provenance:              append(slices.Clone(base.Provenance), model.ProvenanceUserAsserted),
			SourceObservationRefs:   revNormalizeObservations(append(slices.Clone(base.SourceObservationRefs), obsID)),
			EvidenceRefs:            revNormalizeStrings(append(slices.Clone(base.EvidenceRefs), obsID.String())),
			SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{base.RevisionID},
			SupportsRevisionRefs:    base.SupportsRevisionRefs,
			ContradictsRevisionRefs: base.ContradictsRevisionRefs,
		}
		parentRev := base.RevisionID
		next, err := revBuildUserExplicitAtom(
			base.AtomID, &parentRev, draft, obsID, msgHash, auditID,
			model.NewRevisionProposalID(), model.NewRevisionID(), nowUS,
		)
		if err != nil {
			return nil, err
		}
		if err := base.ValidateSuccessor(next); err != nil {
			return nil, err
		}
		if err := revUpsertAtomModel(tx, next, nil); err != nil {
			return nil, err
		}
		changedTargets := map[model.RevisionID]model.ProposalTargetID{base.RevisionID: {Kind: model.ProposalTargetAtom, AtomID: base.AtomID}}
		if _, err := CascadeSupersedeProposalsTx(tx, changedTargets, nil, nil, nowUS); err != nil {
			return nil, err
		}
		if _, _, err := revFanoutSupportPendingTx(tx, map[model.RevisionID]struct{}{base.RevisionID: {}}, nil, nowUS); err != nil {
			return nil, err
		}
		v, err := tx.RecordStrongUse("atom", base.AtomID.String(), nowUS, true, false)
		if err != nil {
			return nil, err
		}
		updatedVitality = v

		if _, err := tx.InsertGovernanceAuditPayload(
			auditID, req.RequestID.String(), "web_user", "correct_atom", "atom", base.AtomID.String(), nil, nowUS,
			revAuthoringAuditPayload{
				Kind: "correct_atom", RevisionID: next.RevisionID.String(), Scope: base.Scope,
				AtomID: base.AtomID.String(), BaseRevisionID: base.RevisionID.String(), Content: &content,
			},
		); err != nil {
			return nil, err
		}
		return &ReviewActionResult{Status: ReviewStatusApplied, CurrentRevisionRef: next.RevisionID.String(), AuditEventRef: auditID}, nil
	})
	if err == nil && res != nil && res.Status == ReviewStatusApplied && updatedVitality != nil {
		s.notifyVitalitySync(*updatedVitality)
	}
	return res, err
}

// CreateProcedureSeed directly authors an active_probationary repository procedure without self-proposal ceremony.
func (s *ReviewService) CreateProcedureSeed(ctx context.Context, req CreateProcedureSeedReq) (*ReviewActionResult, error) {
	if err := req.RequestID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	if err := req.RepositoryID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid repository_id")
	}

	title := strings.TrimSpace(revProtectString(req.Title, s.deviceKey))
	desc := strings.TrimSpace(revProtectString(req.Description, s.deviceKey))
	rawStage := strings.TrimSpace(revProtectString(req.Stage, s.deviceKey))
	rawStages := revProtectStrings(req.Stages, s.deviceKey)
	rawGoals := revProtectStrings(req.Goals, s.deviceKey)
	rawExcludes := revProtectStrings(req.Excludes, s.deviceKey)

	stage, stages, goals, excludes := rawStage, rawStages, rawGoals, rawExcludes
	if stage == "" {
		stage = "implement"
	}
	if len(stages) == 0 {
		stages = []string{"Review repository evidence and refine steps."}
	}
	if len(goals) == 0 && title != "" {
		goals = []string{title}
	}
	if excludes == nil {
		excludes = []string{}
	}

	repoScope := model.RepositoryScope(req.RepositoryID)
	buildDraft := func(sourceRef string) (model.ProcedureDraft, error) {
		draft := model.ProcedureDraft{
			Scope: repoScope, Title: title, Summary: desc, Kind: req.Kind,
			When: model.ProcedureWhen{
				Goals: codec.NonNilSlice[string](slices.Clone(goals)), Targets: codec.NonNilSlice[string]{},
				Signals: codec.NonNilSlice[string]{}, Stage: stage, Requires: codec.NonNilSlice[string]{},
				Excludes: codec.NonNilSlice[string](slices.Clone(excludes)),
			},
			ConditionIRVersion: 1,
			ApplicabilityExpr:  model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
			AvoidExpr:          model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
			CompletionExpr:     model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
			Actions: model.ProcedureActions{
				Stages: codec.NonNilSlice[string](slices.Clone(stages)), Branches: codec.NonNilSlice[model.ProcedureBranch]{},
				Avoid: codec.NonNilSlice[string]{},
			},
			Done: model.ProcedureDone{
				Success: codec.NonNilSlice[string]{"Procedure steps completed and verified."},
				Abort:   codec.NonNilSlice[string]{"Stop if scope or preconditions do not match."},
				Verify:  codec.NonNilSlice[string]{"Run repository verification command."},
			},
			Pitfalls: codec.NonNilSlice[string]{}, EvidenceRefs: codec.NonNilSlice[string]{sourceRef},
			SupportRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		}
		return draft, draft.Validate()
	}
	if _, err := buildDraft(model.SourceObservationIDFromDigest([32]byte{}).String()); err != nil {
		return &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "invalid_procedure_seed"}, nil
	}

	return s.revWithActionTx(ctx, func(tx *store.Tx) (*ReviewActionResult, error) {
		if replay, handled := revTxIdempotentReplay(tx, req.RequestID, "seed_procedure", "", func(raw string) (string, bool) {
			var saved revAuthoringAuditPayload
			if codec.UnmarshalStrict([]byte(raw), &saved) != nil ||
				saved.Scope != repoScope || saved.ProcKind != req.Kind ||
				saved.Title != title || saved.Description != desc || saved.Stage != rawStage ||
				!slices.Equal(saved.Goals, rawGoals) || !slices.Equal(saved.Excludes, rawExcludes) || !slices.Equal(saved.Stages, rawStages) {
				return "", false
			}
			return saved.RevisionID, true
		}); handled {
			return replay, nil
		}
		if req.ExpectedFrontier > 0 && uint64(tx.Seq()-1) < req.ExpectedFrontier {
			return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}, nil
		}
		if ok, _, err := s.revCheckCreationScopeTx(ctx, tx, repoScope); err != nil {
			return nil, err
		} else if !ok {
			return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "creation_scope_unavailable"}, nil
		}

		nowUS := s.revNowUS()
		auditID, err := store.NewGovernanceAuditID()
		if err != nil {
			return nil, err
		}
		procID := model.NewProcedureID()
		obsID, _, err := revDeriveAuditObservationID("governance_audit_seed_procedure_v1", auditID, req.RequestID.String(), procID.String())
		if err != nil {
			return nil, err
		}
		draft, err := buildDraft(obsID.String())
		if err != nil {
			return &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "invalid_procedure_seed"}, nil
		}
		rev := model.ProcedureRevision{
			ProcedureID: procID, RevisionID: model.NewRevisionID(), RevisionGeneration: 1,
			Draft: draft, SourceWatermark: uint64(tx.Seq()), CreatedAtUS: nowUS,
		}
		if err := rev.Validate(); err != nil {
			return &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "invalid_procedure_seed"}, nil
		}
		if _, err := revTransitionProcedureTx(
			tx, rev, nil, model.ProcedureActiveProbationary,
			model.ProcReasonAccepted, nil, nil, []string{obsID.String()}, nowUS,
		); err != nil {
			return nil, err
		}
		if _, err := tx.InsertGovernanceAuditPayload(
			auditID, req.RequestID.String(), "web_user", "seed_procedure", "procedure", procID.String(), nil, nowUS,
			revAuthoringAuditPayload{
				Kind: "seed_procedure", RevisionID: rev.RevisionID.String(), Scope: repoScope, ProcKind: req.Kind,
				Title: title, Description: desc, Stage: rawStage, Goals: rawGoals, Excludes: rawExcludes, Stages: rawStages,
			},
		); err != nil {
			return nil, err
		}
		return &ReviewActionResult{Status: ReviewStatusApplied, CurrentRevisionRef: rev.RevisionID.String(), AuditEventRef: auditID}, nil
	})
}
