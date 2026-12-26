package web

import (
	"context"
	"slices"
	"strconv"

	"evertrace/app/governance"
	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/store"
)

type readInboxReq struct {
	Kind  string  `json:"kind"`
	After *string `json:"after,omitempty"`
	View  string  `json:"view,omitempty"`
}

type inboxItem struct {
	RowID             string               `json:"row_id"`
	CurrentRevisionID string               `json:"current_revision_id"`
	ObjectKind        string               `json:"object_kind"`
	ObjectID          string               `json:"object_id"`
	Proposal          *listProposalSummary `json:"proposal"`
	PillTone          string               `json:"pill_tone"`
	ExplicitAdd       bool                 `json:"explicit_add,omitempty"`
	SubtypeBadge      string               `json:"subtype_badge,omitempty"`
	Lifecycle         string               `json:"lifecycle"`
	Title             string               `json:"title"`
	Excerpt           string               `json:"excerpt,omitempty"`
	CreatedLabel      string               `json:"created_label,omitempty"`
}

func (s *Server) handleReadInbox(ctx context.Context, raw []byte) (any, error) {
	req, err := decodeStrictStruct[readInboxReq](raw)
	if err != nil {
		return nil, err
	}
	view := firstNonEmpty(req.View, "pending")
	if view != "pending" && view != "automatic" {
		return nil, errInvalidInput()
	}
	afterStr := derefStr(req.After)
	if req.After != nil && !validRef(afterStr) {
		return nil, errInvalidInput()
	}
	automatic := view == "automatic"
	surface := "inbox"
	if automatic {
		surface = "explorer"
	}

	page, err := s.review.ReadInbox(ctx, governance.InboxQuery{
		Automatic:          automatic,
		AfterProposalRevID: afterStr,
		Limit:              64,
	})
	if err != nil {
		return nil, err
	}

	items := make([]inboxItem, 0, len(page.Items))
	for _, entry := range page.Items {
		p := entry.Proposal
		prev := buildPreviewForProposal(p)
		created := firstNonEmpty(FormatUUID7Time(p.ProposalRevisionID.String(), false), FormatUUID7Time(p.ProposalID.String(), false))
		items = append(items, inboxItem{
			RowID:             "proposal:" + p.ProposalRevisionID.String(),
			CurrentRevisionID: p.ProposalRevisionID.String(),
			ObjectKind:        "revision_proposal_revision",
			ObjectID:          p.ProposalID.String(),
			Proposal: &listProposalSummary{
				Status: string(p.Status), Operation: string(p.Operation),
				Eligibility: string(p.Eligibility), TargetKind: string(p.TargetKind),
			},
			PillTone:     pillToneForKind("revision_proposal_revision", string(p.TargetKind)),
			ExplicitAdd:  entry.ExplicitAdd || prev.ExplicitAdd,
			SubtypeBadge: prev.Badge,
			Lifecycle:    string(p.Status),
			Title:        firstNonEmpty(prev.Title, ShortRef(p.ProposalID.String())),
			Excerpt:      prev.Excerpt,
			CreatedLabel: created,
		})
	}

	var nextCursor *string
	if page.HasMore && len(page.Items) > 0 {
		c := page.Items[len(page.Items)-1].Proposal.ProposalRevisionID.String()
		nextCursor = &c
	}
	return map[string]any{
		"surface":     surface,
		"automatic":   automatic,
		"items":       items,
		"frontier":    strconv.FormatUint(page.Frontier, 10),
		"next_cursor": nextCursor,
		"count":       len(items),
		"degraded":    page.HasFailedJob,
	}, nil
}

func (s *Server) handleReadProposalReviewDetail(ctx context.Context, proposalRef, revRef string) (any, error) {
	if !validPrefixedID(proposalRef, "proposal:") || !validUUID7(revRef) {
		return nil, errInvalidInput()
	}
	propID, err := model.ParseRevisionProposalID(proposalRef)
	if err != nil {
		return nil, errInvalidInput()
	}
	revID, err := model.ParseRevisionID(revRef)
	if err != nil {
		return nil, errInvalidInput()
	}
	view, err := s.review.ReadProposalReview(ctx, governance.ProposalReviewQuery{
		ProposalID:         propID,
		ExpectedRevisionID: revID,
	})
	if err != nil {
		return nil, err
	}
	if view.Conflict {
		return map[string]any{"conflict": true}, nil
	}
	if view.Proposal == nil {
		st := "missing"
		if view.AccessDenied {
			st = "access_denied"
		}
		return map[string]any{
			"found": false, "proposal_state": st, "frontier": strconv.FormatUint(view.Frontier, 10),
			"selection": nil,
		}, nil
	}

	p := view.Proposal
	var scopeDisplay, baseScopeDisplay string
	var srcDigests []sourceDigestPill
	_ = s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		srcDigests = enrichSourceDigestsTx(rx, p.EvidenceRefs)
		if p.Payload.Kind == model.ProposalTargetAtom && p.Payload.Atom != nil && p.Payload.Atom.Draft != nil {
			scopeDisplay = resolveScopeDisplayTx(rx, p.Payload.Atom.Draft.Scope)
		} else if p.Payload.Kind == model.ProposalTargetProcedure && p.Payload.Procedure != nil && p.Payload.Procedure.Draft != nil {
			scopeDisplay = resolveScopeDisplayTx(rx, p.Payload.Procedure.Draft.Scope)
		}
		if view.BaseAtom != nil {
			baseScopeDisplay = resolveScopeDisplayTx(rx, view.BaseAtom.Scope)
		} else if view.BaseProcedure != nil {
			baseScopeDisplay = resolveScopeDisplayTx(rx, view.BaseProcedure.Draft.Scope)
		}
		return nil
	})

	isExplicitAdd := p.Payload.Kind == model.ProposalTargetAtom &&
		p.Payload.Atom != nil && p.Payload.Atom.Draft != nil &&
		slices.Contains(p.Payload.Atom.Draft.Provenance, model.ProvenanceAgentClaimed)

	return map[string]any{
		"found":              true,
		"detail_kind":        "proposal_review",
		"proposal_state":     "ready",
		"frontier":           strconv.FormatUint(view.Frontier, 10),
		"proposal":           p,
		"fingerprint":        formatFingerprintHex(p.Fingerprint),
		"is_explicit_add":    isExplicitAdd,
		"scope_display":      scopeDisplay,
		"base_scope_display": baseScopeDisplay,
		"source_digests":     srcDigests,
		"base_atom":          view.BaseAtom,
		"base_procedure":     view.BaseProcedure,
		"core_anchor":        view.CoreAnchor,
		"core_conflict_pair": view.CoreConflictPair,
		"reauthorization":    view.Reauthorization,
		"accept_available":   view.WebAcceptAvailable,
		"edit_available":     view.WebEditAvailable,
		"dispose_available":  view.WebDispositionAvailable,
		"support_repair":     view.WebSupportRepair,
		"plain_accept":       view.PlainAcceptEligible,
		"selection":          detailSelection("proposal:"+revRef, revRef, proposalRef, "revision_proposal_revision", "inbox"),
	}, nil
}

type webAtomEditInput struct {
	Text      string  `json:"text"`
	Subject   string  `json:"subject"`
	Predicate string  `json:"predicate"`
	Object    *string `json:"object"`
}

func (e webAtomEditInput) toModel() model.WebAtomEdit {
	return model.WebAtomEdit{Text: e.Text, Subject: e.Subject, Predicate: e.Predicate, Object: e.Object}
}

type webProcedureEditInput struct {
	Title   string   `json:"title"`
	Summary string   `json:"summary"`
	Stages  []string `json:"stages"`
	Done    struct {
		Success []string `json:"success"`
		Abort   []string `json:"abort"`
		Verify  []string `json:"verify"`
	} `json:"done"`
}

func (e webProcedureEditInput) toModel() model.WebProcedureEdit {
	return model.WebProcedureEdit{
		Title: e.Title, Summary: e.Summary,
		Stages: codec.NonNilSlice[string](e.Stages),
		Done: model.ProcedureDone{
			Success: codec.NonNilSlice[string](e.Done.Success),
			Abort:   codec.NonNilSlice[string](e.Done.Abort),
			Verify:  codec.NonNilSlice[string](e.Done.Verify),
		},
	}
}

type proposalAcceptReq struct {
	RequestID     string                 `json:"request_id,omitempty"`
	ProposalID    string                 `json:"proposal_id"`
	Revision      string                 `json:"revision"`
	Frontier      *flexUint64            `json:"frontier,omitempty"`
	AtomEdit      *webAtomEditInput      `json:"atom_edit,omitempty"`
	ProcedureEdit *webProcedureEditInput `json:"procedure_edit,omitempty"`
	Reauthorize   bool                   `json:"reauthorize,omitempty"`
	KeepCoreAtom  *string                `json:"keep_core_atom,omitempty"`
}

func (s *Server) handleProposalAccept(ctx context.Context, raw []byte) (any, error) {
	req, err := decodeStrictStruct[proposalAcceptReq](raw)
	if err != nil {
		return nil, err
	}
	reqID := firstNonEmpty(req.RequestID, newUUIDv7String())
	if !validUUID7(reqID) || !validPrefixedID(req.ProposalID, "proposal:") || !validUUID7(req.Revision) {
		return nil, errInvalidInput()
	}
	if req.AtomEdit != nil && req.ProcedureEdit != nil {
		return nil, errInvalidInput()
	}
	if req.Reauthorize && (req.AtomEdit != nil || req.ProcedureEdit != nil || req.KeepCoreAtom != nil) {
		return nil, errInvalidInput()
	}
	var keepPtr *model.RevisionID
	if req.KeepCoreAtom != nil {
		if req.AtomEdit != nil || req.ProcedureEdit != nil || !validUUID7(*req.KeepCoreAtom) {
			return nil, errInvalidInput()
		}
		kID := model.RevisionID(*req.KeepCoreAtom)
		keepPtr = &kID
	}

	propID, revID := model.RevisionProposalID(req.ProposalID), model.RevisionID(req.Revision)
	var atomEdit *model.WebAtomEdit
	if req.AtomEdit != nil {
		m := req.AtomEdit.toModel()
		atomEdit = &m
	}
	var procEdit *model.WebProcedureEdit
	if req.ProcedureEdit != nil {
		m := req.ProcedureEdit.toModel()
		procEdit = &m
	}

	res, err := s.review.AcceptProposal(ctx, governance.AcceptProposalReq{
		RequestID:          model.RequestID(reqID),
		ProposalID:         propID,
		ExpectedRevisionID: revID,
		AtomEdit:           atomEdit,
		ProcedureEdit:      procEdit,
		Reauthorize:        req.Reauthorize,
		KeepCoreAtom:       keepPtr,
	})
	return formatActionResultJSON(res, err)
}

type proposalDispositionReq struct {
	RequestID  string      `json:"request_id,omitempty"`
	ProposalID string      `json:"proposal_id"`
	Revision   string      `json:"revision"`
	Frontier   *flexUint64 `json:"frontier,omitempty"`
	Decision   struct {
		Kind      string `json:"kind"`
		WaitingOn string `json:"waiting_on,omitempty"`
	} `json:"decision"`
}

func (s *Server) handleProposalDisposition(ctx context.Context, raw []byte) (any, error) {
	req, err := decodeStrictStruct[proposalDispositionReq](raw)
	if err != nil {
		return nil, err
	}
	reqID := firstNonEmpty(req.RequestID, newUUIDv7String())
	if !validUUID7(reqID) || !validPrefixedID(req.ProposalID, "proposal:") || !validUUID7(req.Revision) {
		return nil, errInvalidInput()
	}
	var waitingPtr *model.ProposalWaitingOn
	switch req.Decision.Kind {
	case "reject":
		if req.Decision.WaitingOn != "" {
			return nil, errInvalidInput()
		}
	case "defer":
		switch req.Decision.WaitingOn {
		case "new_evidence", "target_revision_change", "objective_verifier", "conflict_resolution", "manual_review":
			w := model.ProposalWaitingOn(req.Decision.WaitingOn)
			waitingPtr = &w
		default:
			return nil, errInvalidInput()
		}
	default:
		return nil, errInvalidInput()
	}

	propID, revID := model.RevisionProposalID(req.ProposalID), model.RevisionID(req.Revision)
	res, err := s.review.DisposeProposal(ctx, governance.DisposeProposalReq{
		RequestID:          model.RequestID(reqID),
		ProposalID:         propID,
		ExpectedRevisionID: revID,
		WaitingOn:          waitingPtr,
	})
	return formatActionResultJSON(res, err)
}

type procedureSuspendReq struct {
	RequestID string     `json:"request_id"`
	Revision  string     `json:"revision"`
	Frontier  flexUint64 `json:"frontier"`
}

func (s *Server) handleProcedureSuspend(ctx context.Context, raw []byte) (any, error) {
	req, err := decodeStrictStruct[procedureSuspendReq](raw)
	if err != nil {
		return nil, err
	}
	if !validUUID7(req.RequestID) || !validUUID7(req.Revision) || req.Frontier == 0 {
		return nil, errInvalidInput()
	}
	res, err := s.review.SuspendProcedure(ctx, governance.SuspendProcedureReq{
		RequestID:           model.RequestID(req.RequestID),
		ExpectedFrontier:    uint64(req.Frontier),
		ProcedureRevisionID: model.RevisionID(req.Revision),
	})
	return formatActionResultJSON(res, err)
}

type proposalCorrectionReq struct {
	RequestID      string           `json:"request_id,omitempty"`
	Frontier       *flexUint64      `json:"frontier,omitempty"`
	AtomID         string           `json:"atom_id"`
	BaseRevisionID string           `json:"base_revision_id"`
	Content        webAtomEditInput `json:"content"`
}

func (s *Server) handleProposalCorrection(ctx context.Context, raw []byte) (any, error) {
	req, err := decodeStrictStruct[proposalCorrectionReq](raw)
	if err != nil {
		return nil, err
	}
	reqID := firstNonEmpty(req.RequestID, newUUIDv7String())
	if !validUUID7(reqID) || !validPrefixedID(req.AtomID, "atom:") || !validUUID7(req.BaseRevisionID) {
		return nil, errInvalidInput()
	}
	frontier, err := s.resolveOptionalFrontier(ctx, req.Frontier)
	if err != nil {
		return nil, err
	}
	res, err := s.review.CorrectAtom(ctx, governance.CorrectAtomReq{
		RequestID:        model.RequestID(reqID),
		ExpectedFrontier: frontier,
		AtomID:           model.AtomID(req.AtomID),
		BaseRevisionID:   model.RevisionID(req.BaseRevisionID),
		Content:          req.Content.toModel(),
	})
	return formatActionResultJSON(res, err)
}

type creationScopeInput struct {
	Kind                 string `json:"kind"`
	TaskID               string `json:"task_id,omitempty"`
	RepositoryInstanceID string `json:"repository_instance_id,omitempty"`
	RepositoryID         string `json:"repository_id,omitempty"`
}

func (c creationScopeInput) toModel() (model.Scope, error) {
	switch c.Kind {
	case "task":
		if !validPrefixedID(c.TaskID, "task:") {
			return model.Scope{}, errInvalidInput()
		}
		return model.TaskScope(model.TaskID(c.TaskID)), nil
	case "repository":
		rid := firstNonEmpty(c.RepositoryInstanceID, c.RepositoryID)
		if !validPrefixedID(rid, "repo:") {
			return model.Scope{}, errInvalidInput()
		}
		return model.RepositoryScope(model.RepositoryID(rid)), nil
	default:
		return model.Scope{}, errInvalidInput()
	}
}

type proposalCreationReq struct {
	RequestID string             `json:"request_id,omitempty"`
	Frontier  *flexUint64        `json:"frontier,omitempty"`
	Kind      string             `json:"kind"`
	Scope     creationScopeInput `json:"scope"`
	Content   webAtomEditInput   `json:"content"`
}

func (s *Server) resolveOptionalFrontier(ctx context.Context, f *flexUint64) (uint64, error) {
	if f != nil {
		if *f == 0 {
			return 0, errInvalidInput()
		}
		return uint64(*f), nil
	}
	st, err := s.readCurrentState(ctx)
	if err != nil {
		return 0, err
	}
	return max(st.Frontier, 1), nil
}

func (s *Server) handleProposalCreation(ctx context.Context, raw []byte) (any, error) {
	req, err := decodeStrictStruct[proposalCreationReq](raw)
	if err != nil {
		return nil, err
	}
	reqID := firstNonEmpty(req.RequestID, newUUIDv7String())
	if !validUUID7(reqID) || (req.Kind != "constraint" && req.Kind != "claim") {
		return nil, errInvalidInput()
	}
	scope, err := req.Scope.toModel()
	if err != nil {
		return nil, err
	}
	frontier, err := s.resolveOptionalFrontier(ctx, req.Frontier)
	if err != nil {
		return nil, err
	}
	res, err := s.review.CreateAtom(ctx, governance.CreateAtomReq{
		RequestID:        model.RequestID(reqID),
		ExpectedFrontier: frontier,
		Scope:            scope,
		Kind:             governance.HumanCreationKind(req.Kind),
		Content:          req.Content.toModel(),
	})
	return formatActionResultJSON(res, err)
}
