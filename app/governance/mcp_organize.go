package governance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/storage/store"
)

type MCPOrganizeInput struct {
	V                uint32  `json:"v"`
	Op               string  `json:"op"`
	Target           string  `json:"target"`
	ExpectedRevision *string `json:"expected_revision"`
	Patch            any     `json:"patch"`
	Reason           string  `json:"reason"`
}

type revMCPOrganizeAuditPayload struct {
	ProposalID         string `json:"proposal_id"`
	ProposalRevisionID string `json:"proposal_revision_id"`
	Operation          string `json:"operation"`
	Target             string `json:"target"`
	ProposalStatus     string `json:"proposal_status,omitempty"`
	Completeness       string `json:"completeness,omitempty"`
	ItemScope          string `json:"item_scope,omitempty"`
	ScopeLabel         string `json:"scope_label,omitempty"`
	RequestDigest      string `json:"request_digest,omitempty"`
}

func revBuildMCPOrganizeOutcome(
	scopeLabel, itemScope, proposalID, proposalRevID, target, operation, propStatus, auditID, completeness string,
) (*MCPActionOutcome, error) {
	if propStatus == "" {
		propStatus = string(model.ProposalStatusPending)
	}
	if completeness == "" {
		completeness = "proposal_only"
	}
	detailsBytes, err := codec.MarshalCanonical(struct {
		Target    string `json:"target"`
		Operation string `json:"operation"`
		Status    string `json:"status"`
	}{
		Target:    target,
		Operation: operation,
		Status:    propStatus,
	})
	if err != nil {
		return nil, err
	}
	return &MCPActionOutcome{
		Status:       "ok",
		Scope:        scopeLabel,
		Freshness:    "current",
		Completeness: completeness,
		ProposalRef:  proposalID,
		AuditRef:     auditID,
		Warnings:     []string{"manual_review_required"},
		Items: []MCPActionOutcomeItem{
			{
				Kind:              "revision_proposal",
				ObjectRef:         proposalID,
				ObjectRevisionRef: proposalRevID,
				Scope:             itemScope,
				Authority:         "agent_inferred",
				ContentTrust:      model.ContentTrustAgentClaim,
				Text:              string(detailsBytes),
			},
		},
	}, nil
}

func (s *ReviewService) MCPOrganize(ctx context.Context, req MCPOrganizeRequest) (*MCPActionOutcome, error) {
	if err := req.RequestID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	scopeLabel := req.ScopeLabel
	if scopeLabel == "" {
		scopeLabel = revDefaultMCPScopeLabel(req.TaskID, req.RepositoryID, req.WorktreeID)
	}
	invalidOrg := func(reason string) *MCPActionOutcome {
		return revMCPErrorOutcome("invalid_input", scopeLabel, reason)
	}

	type rawOrganizeInput struct {
		V                uint32          `json:"v"`
		Op               string          `json:"op"`
		Target           string          `json:"target"`
		ExpectedRevision *string         `json:"expected_revision"`
		Patch            json.RawMessage `json:"patch"`
		Reason           string          `json:"reason"`
	}
	var rawParsed rawOrganizeInput
	if err := codec.UnmarshalStrict([]byte(req.Input), &rawParsed); err != nil {
		return invalidOrg("noncanonical_input"), nil
	}
	if rawParsed.V != 1 || len(rawParsed.Patch) == 0 {
		return invalidOrg("noncanonical_input"), nil
	}
	var patchVal any
	patchDec := json.NewDecoder(bytes.NewReader(rawParsed.Patch))
	patchDec.UseNumber()
	if err := patchDec.Decode(&patchVal); err != nil {
		return invalidOrg("noncanonical_input"), nil
	}
	if err := patchDec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return invalidOrg("noncanonical_input"), nil
	}
	parsed := MCPOrganizeInput{
		V:                rawParsed.V,
		Op:               rawParsed.Op,
		Target:           rawParsed.Target,
		ExpectedRevision: rawParsed.ExpectedRevision,
		Patch:            patchVal,
		Reason:           rawParsed.Reason,
	}
	reencoded, err := codec.MarshalCanonical(parsed)
	if err != nil || string(reencoded) != req.Input {
		return invalidOrg("noncanonical_input"), nil
	}

	if ContainsProtectedPatchKey(parsed.Patch) {
		return revMCPErrorOutcome("conflict", scopeLabel, "protected_patch_field"), nil
	}

	var op model.ProposalOperation
	switch parsed.Op {
	case "create":
		op = model.ProposalOpCreate
	case "replace":
		op = model.ProposalOpReplace
	case "merge":
		op = model.ProposalOpMerge
	case "split":
		op = model.ProposalOpSplit
	case "deprecate":
		op = model.ProposalOpDeprecate
	case "reclassify":
		op = model.ProposalOpReclassify
	default:
		return invalidOrg("unsupported_operation"), nil
	}

	targetKind, targetID, ok := revParseOrganizeTarget(parsed.Target, op, parsed.Patch)
	if !ok {
		return invalidOrg("invalid_target"), nil
	}

	var baseRev *model.RevisionID
	if parsed.ExpectedRevision != nil {
		rev, err := model.ParseRevisionID(*parsed.ExpectedRevision)
		if err != nil {
			return invalidOrg("invalid_expected_revision"), nil
		}
		baseRev = &rev
	}

	payload, ok := revBuildOrganizePayload(targetKind, op, parsed.Patch, parsed.Reason, s.deviceKey)
	if !ok {
		return invalidOrg("invalid_patch"), nil
	}

	protectedReason := revProtectString(parsed.Reason, s.deviceKey)
	var deprecatePatch string
	if op == model.ProposalOpDeprecate && targetKind != model.ProposalTargetCoreMembership {
		rawPatch, err := codec.MarshalCanonical(parsed.Patch)
		if err != nil {
			return nil, err
		}
		deprecatePatch = string(security.Protect(rawPatch, s.deviceKey).Protected)
	}
	reqDigest, err := revAuthoringRequestDigest(struct {
		Action           string                    `json:"action"`
		TaskID           *string                   `json:"task_id"`
		RepositoryID     *string                   `json:"repository_id"`
		WorktreeID       *string                   `json:"worktree_id"`
		CwdOnly          bool                      `json:"cwd_only"`
		Operation        string                    `json:"operation"`
		Target           string                    `json:"target"`
		TargetKind       string                    `json:"target_kind"`
		TargetID         *model.ProposalTargetID   `json:"target_id"`
		ExpectedRevision *string                   `json:"expected_revision"`
		Reason           string                    `json:"reason"`
		Payload          model.ProposalPayload     `json:"payload"`
		DeprecatePatch   string                    `json:"deprecate_patch,omitempty"`
		Refs             codec.NonNilSlice[string] `json:"refs"`
	}{
		Action:           "mcp_organize",
		TaskID:           revOptIDStr(req.TaskID),
		RepositoryID:     revOptIDStr(req.RepositoryID),
		WorktreeID:       revOptIDStr(req.WorktreeID),
		CwdOnly:          req.CwdOnly,
		Operation:        string(op),
		Target:           parsed.Target,
		TargetKind:       string(targetKind),
		TargetID:         targetID,
		ExpectedRevision: revOptIDStr(baseRev),
		Reason:           protectedReason,
		Payload:          payload,
		DeprecatePatch:   deprecatePatch,
		Refs:             revNormalizeStrings(revProtectStrings(req.Refs, s.deviceKey)),
	})
	if err != nil {
		return nil, err
	}

	return s.revWithMCPActionTx(ctx, func(tx *store.Tx) (*MCPActionOutcome, error) {
		denyOut, scopeErr := s.revValidateOrganizeAccessTx(ctx, tx, req, targetKind, targetID, payload, scopeLabel)
		if scopeErr != nil {
			return nil, scopeErr
		}
		if denyOut != nil {
			return denyOut, nil
		}

		if ev, err := revFindAuditByRequestID(tx, req.RequestID.String()); err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		} else if ev != nil {
			var saved revMCPOrganizeAuditPayload
			if ev.Action == "mcp_organize" &&
				codec.UnmarshalStrict([]byte(ev.PayloadJSON), &saved) == nil &&
				saved.RequestDigest != "" && saved.RequestDigest == reqDigest {
				replayScope := saved.ScopeLabel
				if replayScope == "" {
					replayScope = scopeLabel
				}
				replayed, rErr := revBuildMCPOrganizeOutcome(
					replayScope, saved.ItemScope, saved.ProposalID,
					saved.ProposalRevisionID, saved.Target, saved.Operation,
					saved.ProposalStatus, ev.AuditID, saved.Completeness,
				)
				if rErr != nil {
					return nil, rErr
				}
				return nil, &revMCPNoopRollback{out: replayed}
			}
			return revMCPErrorOutcome("conflict", scopeLabel, "idempotency_conflict"), nil
		}

		refs := req.Refs
		isCore := targetKind == model.ProposalTargetCoreMembership && payload.CoreMembership != nil
		if isCore {
			var membershipPair *[2]string
			if targetID != nil && targetID.Kind == model.ProposalTargetCoreMembership && baseRev != nil {
				membershipPair = &[2]string{targetID.CoreMembershipID.String(), baseRev.String()}
			}
			coreSources, reason, cErr := s.revValidateCoreOrganizeTx(ctx, tx, req, *payload.CoreMembership, membershipPair)
			if cErr != nil {
				return nil, cErr
			}
			if reason != "" {
				return invalidOrg(reason), nil
			}
			refs = coreSources
		} else {
			refs = revProtectStrings(refs, s.deviceKey)
		}

		sub, subErr := s.SubmitProposalTx(tx, SubmitProposalRequest{
			TargetKind:             targetKind,
			TargetID:               targetID,
			BaseRevisionID:         baseRev,
			Operation:              op,
			Payload:                payload,
			EvidenceRefs:           refs,
			SourceCohortRefs:       refs,
			Eligibility:            model.EligibilityManualRequired,
			CreatedBy:              model.ProposalCreatedByAgent,
			CheckDeletionAdmission: true,
		})
		if subErr != nil {
			var domErr *model.DomainError
			if errors.As(subErr, &domErr) && domErr.Code == model.ErrorConflict {
				return revMCPErrorOutcome("conflict", scopeLabel, "proposal_conflict"), nil
			}
			return invalidOrg("invalid_proposal"), nil
		}
		if sub.Kind != SubmitOutcomeRevision || sub.Proposal == nil {
			return nil, &revMCPNoopRollback{
				out: &MCPActionOutcome{
					Status:       "ok",
					Scope:        scopeLabel,
					Freshness:    "current",
					Completeness: "no_delta",
					Warnings:     []string{"proposal_no_delta"},
				},
			}
		}

		nowUS := s.revNowUS()
		if isCore && s.liveGlobalPromotion().CoreMembership == config.PromotionFullAuto &&
			payload.CoreMembership.Action == model.CoreActionCreate &&
			payload.CoreMembership.ScopeIdentity.Kind == model.ScopeGlobal {
			targetRev := sub.Proposal.ProposalRevisionID.String()
			jobID := model.NewJobID()
			budgetBytes, _ := codec.MarshalCanonical(map[string]any{
				"max_items":        1,
				"max_wall_time_ms": 1000,
			})
			if err := tx.UpsertJob(store.Job{
				JobID:             jobID.String(),
				IdempotencyKey:    "core_automatic_v1:" + targetRev,
				Kind:              "core_automatic_v1",
				TargetRevision:    targetRev,
				TargetWatermark:   tx.Seq(),
				TargetGeneration:  1,
				AlgorithmRevision: "core_automatic_v1",
				Priority:          0,
				State:             "queued",
				Attempt:           1,
				ConfigHash:        s.liveConfigHash(),
				BudgetJSON:        string(budgetBytes),
				OccurredAtUS:      nowUS,
			}); err != nil {
				return nil, err
			}
		}

		itemScope := ""
		if req.TaskID != nil {
			itemScope = req.TaskID.String()
		}
		completeness := "proposal_only"
		propID := sub.Proposal.ProposalID.String()
		propRevID := sub.Proposal.ProposalRevisionID.String()
		propStatus := string(sub.Proposal.Status)
		auditPayload := revMCPOrganizeAuditPayload{
			ProposalID:         propID,
			ProposalRevisionID: propRevID,
			Operation:          string(op),
			Target:             parsed.Target,
			ProposalStatus:     propStatus,
			Completeness:       completeness,
			ItemScope:          itemScope,
			ScopeLabel:         scopeLabel,
			RequestDigest:      reqDigest,
		}
		auditID, _, err := revRecordAudit(
			tx, req.RequestID.String(), "mcp_client", "mcp_organize",
			string(targetKind), propID, nil, nowUS, auditPayload,
		)
		if err != nil {
			return nil, err
		}

		return revBuildMCPOrganizeOutcome(
			scopeLabel, itemScope, propID, propRevID,
			parsed.Target, string(op), propStatus, auditID, completeness,
		)
	})
}

func (s *ReviewService) revValidateCoreOrganizeTx(
	ctx context.Context,
	tx *store.Tx,
	req MCPOrganizeRequest,
	pl model.CoreMembershipProposalPayload,
	membership *[2]string,
) (sources []string, failReason string, err error) {
	failFor := func() string {
		switch pl.Action {
		case model.CoreActionCreate:
			return "core_nomination_unavailable"
		case model.CoreActionDeprecate:
			return "core_removal_unavailable"
		case model.CoreActionReplace:
			return "core_replacement_unavailable"
		default:
			return "core_conflict_unavailable"
		}
	}
	if req.TaskID == nil || req.CwdOnly {
		return nil, failFor(), nil
	}
	if pl.ScopeIdentity.Kind == model.ScopeRepository {
		if req.RepositoryID == nil || *req.RepositoryID != pl.ScopeIdentity.RepositoryID {
			return nil, failFor(), nil
		}
	}
	if scopeOK, err := s.revCanAccessScope(ctx, tx, pl.ScopeIdentity.AsScope()); err != nil {
		return nil, "", err
	} else if !scopeOK {
		return nil, failFor(), nil
	}

	var first, second *model.Atom
	switch pl.Action {
	case model.CoreActionCreate:
		cand, err := s.revResolveCoreCandidate(ctx, tx, pl.ScopeIdentity, pl.AtomRevisionID)
		if err != nil {
			return nil, "", err
		}
		alreadyActive, err := revAnyActiveCoreMember(tx, pl.AtomRevisionID, nil)
		if err != nil {
			return nil, "", err
		}
		if cand == nil || alreadyActive {
			return nil, failFor(), nil
		}
		first = cand
	case model.CoreActionDeprecate:
		if membership == nil {
			return nil, failFor(), nil
		}
		cmRev, _ := model.ParseRevisionID(membership[1])
		cm, isCur, err := revGetCoreMembershipByRevision(tx, cmRev)
		if err != nil || !isCur || !cm.Active || cm.CoreMembershipID.String() != membership[0] || cm.AtomRevisionID != pl.AtomRevisionID || cm.ScopeIdentity != pl.ScopeIdentity {
			return nil, failFor(), nil
		}
		a, aCur, err := revGetAtomByRevision(tx, pl.AtomRevisionID)
		if err != nil || !aCur || !CoreScopePermitsAtom(pl.ScopeIdentity, *a) {
			return nil, failFor(), nil
		}
		first = a
	case model.CoreActionReplace:
		if membership == nil {
			return nil, failFor(), nil
		}
		cmRev, _ := model.ParseRevisionID(membership[1])
		cm, isCur, err := revGetCoreMembershipByRevision(tx, cmRev)
		if err != nil || !isCur || !cm.Active || cm.CoreMembershipID.String() != membership[0] || cm.AtomRevisionID != pl.CurrentAtomRevisionID || cm.ScopeIdentity != pl.ScopeIdentity {
			return nil, failFor(), nil
		}
		oldA, oCur, err := revGetAtomByRevision(tx, pl.CurrentAtomRevisionID)
		if err != nil || !oCur {
			return nil, failFor(), nil
		}
		newA, err := s.revResolveCoreCandidate(ctx, tx, pl.ScopeIdentity, pl.ReplacementAtomRevisionID)
		if err != nil {
			return nil, "", err
		}
		alreadyActive, err := revAnyActiveCoreMember(tx, pl.ReplacementAtomRevisionID, nil)
		if err != nil {
			return nil, "", err
		}
		if newA == nil || oldA.AtomID == newA.AtomID || alreadyActive || !CoreMatchesProtectedConflictPair(pl.ScopeIdentity, *oldA, *newA) {
			return nil, failFor(), nil
		}
		first, second = oldA, newA
	case model.CoreActionDeclareConflict, model.CoreActionResolveConflict:
		left, lCur, errL := revGetAtomByRevision(tx, pl.LeftAtomRevisionID)
		right, rCur, errR := revGetAtomByRevision(tx, pl.RightAtomRevisionID)
		if errL != nil || errR != nil || !lCur || !rCur || !CoreMatchesProtectedConflictPair(pl.ScopeIdentity, *left, *right) {
			return nil, failFor(), nil
		}
		known := CoreAdmitsWebConflict(pl.ScopeIdentity, *left, *right)
		if !known {
			props, err := revListCurrentProposals(tx)
			if err != nil {
				return nil, "", err
			}
			for _, p := range props {
				if p.Payload.Kind == model.ProposalTargetCoreMembership && p.Payload.CoreMembership != nil &&
					p.Payload.CoreMembership.Action == model.CoreActionDeclareConflict &&
					p.Payload.CoreMembership.LeftAtomRevisionID == left.RevisionID &&
					p.Payload.CoreMembership.RightAtomRevisionID == right.RevisionID {
					known = true
					break
				}
			}
		}
		declare := pl.Action == model.CoreActionDeclareConflict
		if declare == known {
			return nil, failFor(), nil
		}
		first, second = left, right
	default:
		return nil, failFor(), nil
	}

	sourceSet := make(map[string]struct{})
	for _, atom := range []*model.Atom{first, second} {
		if atom == nil {
			continue
		}
		if atomOK, err := s.revCanAccessScope(ctx, tx, atom.Scope); err != nil {
			return nil, "", err
		} else if !atomOK {
			return nil, failFor(), nil
		}
		if len(atom.SourceObservationRefs) == 0 ||
			atom.UserAuthorizationProvenance == nil ||
			atom.UserAuthorizationProvenance.Mode != model.UserAuthWebAcceptance ||
			atom.UserAuthorizationProvenance.AuthorizedScopeCeiling != atom.Scope {
			return nil, failFor(), nil
		}
		for _, obs := range atom.SourceObservationRefs {
			sourceSet[obs.String()] = struct{}{}
		}
	}
	for _, r := range req.Refs {
		if _, ok := sourceSet[r]; !ok {
			return nil, failFor(), nil
		}
	}
	out := make([]string, 0, len(sourceSet))
	for k := range sourceSet {
		out = append(out, k)
	}
	return revNormalizeStrings(out), "", nil
}

func (s *ReviewService) revValidateOrganizeAccessTx(
	ctx context.Context,
	tx *store.Tx,
	req MCPOrganizeRequest,
	targetKind model.ProposalTargetKind,
	targetID *model.ProposalTargetID,
	payload model.ProposalPayload,
	scopeLabel string,
) (*MCPActionOutcome, error) {
	if req.RepositoryID == nil && req.TaskID == nil {
		return revMCPErrorOutcome("scope_unresolved", scopeLabel, "scope_unresolved"), nil
	}
	if req.RepositoryID != nil {
		ok, err := s.revCanAccessScope(ctx, tx, model.RepositoryScope(*req.RepositoryID))
		if err != nil {
			return nil, err
		}
		if !ok {
			return revMCPErrorOutcome("untrusted", scopeLabel, "repository_read_restricted"), nil
		}
		if req.WorktreeID != nil {
			wtOK, err := s.revCanAccessScope(ctx, tx, model.WorktreeScope(*req.RepositoryID, *req.WorktreeID))
			if err != nil {
				return nil, err
			}
			if !wtOK {
				return revMCPErrorOutcome("untrusted", scopeLabel, "repository_read_restricted"), nil
			}
		}
	} else if req.WorktreeID != nil {
		wtOK, err := s.revCanAccessScope(ctx, tx, model.Scope{Kind: model.ScopeWorktree, WorktreeID: *req.WorktreeID})
		if err != nil {
			return nil, err
		}
		if !wtOK {
			return revMCPErrorOutcome("untrusted", scopeLabel, "repository_read_restricted"), nil
		}
	}
	if req.TaskID != nil {
		ok, err := s.revCanAccessScope(ctx, tx, model.TaskScope(*req.TaskID))
		if err != nil {
			return nil, err
		}
		if !ok {
			return revMCPErrorOutcome("untrusted", scopeLabel, "repository_read_restricted"), nil
		}
	}

	var scopes []model.Scope
	switch targetKind {
	case model.ProposalTargetAtom:
		if payload.Atom != nil {
			if payload.Atom.Draft != nil {
				scopes = append(scopes, payload.Atom.Draft.Scope)
			}
			for _, d := range payload.Atom.Drafts {
				scopes = append(scopes, d.Scope)
			}
			for _, revID := range payload.Atom.MergedRevisionRefs {
				a, _, err := revGetAtomByRevision(tx, revID)
				if err == nil {
					scopes = append(scopes, a.Scope)
				} else if !errors.Is(err, store.ErrNotFound) {
					return nil, err
				}
			}
		}
		if targetID != nil && targetID.Kind == model.ProposalTargetAtom {
			baseAtom, _, err := revGetCurrentAtom(tx, targetID.AtomID)
			if err == nil {
				scopes = append(scopes, baseAtom.Scope)
			} else if !errors.Is(err, store.ErrNotFound) {
				return nil, err
			}
		}
	case model.ProposalTargetProcedure:
		if payload.Procedure != nil {
			if payload.Procedure.Draft != nil {
				scopes = append(scopes, payload.Procedure.Draft.Scope)
			}
			for _, revID := range payload.Procedure.MergedRevisionRefs {
				pr, _, _, err := revGetProcedureByRevision(tx, revID)
				if err == nil {
					scopes = append(scopes, pr.Draft.Scope)
				} else if !errors.Is(err, store.ErrNotFound) {
					return nil, err
				}
			}
		}
		if targetID != nil && targetID.Kind == model.ProposalTargetProcedure {
			baseProc, err := revGetCurrentProcedure(tx, targetID.ProcedureID)
			if err == nil {
				scopes = append(scopes, baseProc.Revision.Draft.Scope)
			} else if !errors.Is(err, store.ErrNotFound) {
				return nil, err
			}
		}
	case model.ProposalTargetCoreMembership:
		return nil, nil
	}

	for _, sc := range scopes {
		if deny, err := s.revCheckOrganizeScopeTx(ctx, tx, req, sc, scopeLabel); err != nil || deny != nil {
			return deny, err
		}
	}
	return nil, nil
}

func (s *ReviewService) revCheckOrganizeScopeTx(
	ctx context.Context,
	tx *store.Tx,
	req MCPOrganizeRequest,
	sc model.Scope,
	scopeLabel string,
) (*MCPActionOutcome, error) {
	switch sc.Kind {
	case model.ScopeRepository:
		if req.RepositoryID == nil || *req.RepositoryID != sc.RepositoryID {
			return revMCPErrorOutcome("scope_unresolved", scopeLabel, "scope_unresolved"), nil
		}
	case model.ScopeWorktree:
		if req.RepositoryID == nil || *req.RepositoryID != sc.RepositoryID {
			return revMCPErrorOutcome("scope_unresolved", scopeLabel, "scope_unresolved"), nil
		}
		if req.WorktreeID != nil && *req.WorktreeID != sc.WorktreeID {
			return revMCPErrorOutcome("scope_unresolved", scopeLabel, "scope_unresolved"), nil
		}
	case model.ScopeTask:
		if req.TaskID == nil || *req.TaskID != sc.TaskID {
			return revMCPErrorOutcome("scope_unresolved", scopeLabel, "scope_unresolved"), nil
		}
	case model.ScopeGlobal:
	default:
		return revMCPErrorOutcome("scope_unresolved", scopeLabel, "scope_unresolved"), nil
	}
	ok, err := s.revCanAccessScope(ctx, tx, sc)
	if err != nil {
		return nil, err
	}
	if !ok {
		return revMCPErrorOutcome("untrusted", scopeLabel, "repository_read_restricted"), nil
	}
	return nil, nil
}

func revParseOrganizeTarget(target string, op model.ProposalOperation, patch any) (model.ProposalTargetKind, *model.ProposalTargetID, bool) {
	if target == "new" && op == model.ProposalOpCreate {
		if m, ok := patch.(map[string]any); ok {
			if _, hasAction := m["action"]; hasAction {
				return model.ProposalTargetCoreMembership, nil, true
			}
		}
		return model.ProposalTargetAtom, nil, true
	}
	if op == model.ProposalOpCreate {
		return "", nil, false
	}
	if id, err := model.ParseAtomID(target); err == nil {
		return model.ProposalTargetAtom, &model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: id}, true
	}
	if id, err := model.ParseProcedureID(target); err == nil {
		return model.ProposalTargetProcedure, &model.ProposalTargetID{Kind: model.ProposalTargetProcedure, ProcedureID: id}, true
	}
	if id, err := model.ParseCoreMembershipID(target); err == nil {
		return model.ProposalTargetCoreMembership, &model.ProposalTargetID{Kind: model.ProposalTargetCoreMembership, CoreMembershipID: id}, true
	}
	return "", nil, false
}

func revProtectString(raw string, key *security.DeviceKey) string {
	if raw == "" {
		return ""
	}
	res := security.Protect([]byte(raw), key)
	if len(res.Spans) == 0 {
		return raw
	}
	return string(res.Protected)
}

func revProtectStringPtr(raw *string, key *security.DeviceKey) *string {
	if raw == nil {
		return nil
	}
	v := revProtectString(*raw, key)
	return &v
}

func revProtectStrings(vals []string, key *security.DeviceKey) []string {
	if vals == nil {
		return nil
	}
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = revProtectString(v, key)
	}
	return out
}

func revProtectStringsInPlace(vals []string, key *security.DeviceKey) bool {
	changed := false
	for i := range vals {
		next := revProtectString(vals[i], key)
		if next != vals[i] {
			vals[i] = next
			changed = true
		}
	}
	return changed
}

func revProtectWebAtomEdit(edit model.WebAtomEdit, key *security.DeviceKey) model.WebAtomEdit {
	return model.WebAtomEdit{
		Text:      revProtectString(edit.Text, key),
		Subject:   revProtectString(edit.Subject, key),
		Predicate: revProtectString(edit.Predicate, key),
		Object:    revProtectStringPtr(edit.Object, key),
	}
}

func revProtectConstraintValue(v *model.ConstraintValue, key *security.DeviceKey) bool {
	if v == nil || v.Kind != model.ConstraintValueText {
		return false
	}
	next := revProtectString(v.Text, key)
	if next == v.Text {
		return false
	}
	v.Text = next
	return true
}

func revConstraintValuesStrictlySorted(vals []model.ConstraintValue) bool {
	for i := 1; i < len(vals); i++ {
		if vals[i-1].Compare(vals[i]) >= 0 {
			return false
		}
	}
	return true
}

func revProtectConstraintExpr(expr *model.ConstraintExpr, key *security.DeviceKey) {
	if expr == nil {
		return
	}
	switch expr.Op {
	case model.OpAll, model.OpAny:
		for i := range expr.Terms {
			revProtectConstraintExpr(&expr.Terms[i], key)
		}
	case model.OpNot:
		revProtectConstraintExpr(expr.Term, key)
	case model.OpEq:
		revProtectConstraintValue(&expr.Value, key)
	case model.OpIn:
		wasSorted := revConstraintValuesStrictlySorted(expr.Values)
		changed := false
		for i := range expr.Values {
			if revProtectConstraintValue(&expr.Values[i], key) {
				changed = true
			}
		}
		if changed && wasSorted {
			slices.SortFunc(expr.Values, func(a, b model.ConstraintValue) int {
				return a.Compare(b)
			})
			expr.Values = slices.Compact(expr.Values)
		}
	case model.OpTransitioned:
		revProtectConstraintValue(&expr.From, key)
		revProtectConstraintValue(&expr.To, key)
	}
}

func revProtectQualifier(q *model.SemanticQualifier, key *security.DeviceKey) bool {
	origName, origVal := q.Name, q.Value
	q.Name = revProtectString(q.Name, key)
	q.Value = revProtectString(q.Value, key)
	if pairJSON, err := codec.MarshalCanonical(map[string]string{q.Name: q.Value}); err == nil {
		res := security.Protect(pairJSON, key)
		if len(res.Spans) > 0 {
			var m map[string]string
			if err := json.Unmarshal(res.Protected, &m); err == nil {
				if v, ok := m[q.Name]; ok {
					q.Value = v
				}
			}
		}
	}
	return q.Name != origName || q.Value != origVal
}

func revQualifiersStrictlySorted(vals []model.SemanticQualifier) bool {
	for i := 1; i < len(vals); i++ {
		if vals[i-1].Compare(vals[i]) >= 0 {
			return false
		}
	}
	return true
}

func revProtectAtomValue(v *model.AtomValue, key *security.DeviceKey) {
	if v == nil {
		return
	}
	v.Text = revProtectString(v.Text, key)
	v.Subject = revProtectString(v.Subject, key)
	v.Predicate = revProtectString(v.Predicate, key)
	v.Object = revProtectStringPtr(v.Object, key)
	wasSorted := revQualifiersStrictlySorted(v.Qualifiers)
	changed := false
	for i := range v.Qualifiers {
		if revProtectQualifier(&v.Qualifiers[i], key) {
			changed = true
		}
	}
	if changed && wasSorted {
		slices.SortFunc(v.Qualifiers, func(a, b model.SemanticQualifier) int {
			return a.Compare(b)
		})
		v.Qualifiers = slices.Compact(v.Qualifiers)
	}
}

func revProtectAtomDraft(d *model.AtomDraft, key *security.DeviceKey) {
	if d == nil {
		return
	}
	revProtectAtomValue(&d.Value, key)
	if d.ApplicabilityExpr.Kind == model.ApplicabilityKindConstraint {
		revProtectConstraintExpr(d.ApplicabilityExpr.Constraint, key)
	}
	if d.FutureCueLifecycleExprs != nil {
		revProtectConstraintExpr(&d.FutureCueLifecycleExprs.SuppressExpr, key)
		revProtectConstraintExpr(&d.FutureCueLifecycleExprs.ResolveExpr, key)
	}
	wasSorted := revStrictlySorted(d.EvidenceRefs)
	if revProtectStringsInPlace(d.EvidenceRefs, key) && wasSorted {
		slices.Sort(d.EvidenceRefs)
		d.EvidenceRefs = slices.Compact(d.EvidenceRefs)
	}
}

func revProtectStepAlignment(st *model.ProcedureStepAlignment, key *security.DeviceKey) {
	if st == nil {
		return
	}
	revProtectConstraintExpr(&st.Entry, key)
	revProtectConstraintExpr(&st.Progress, key)
	revProtectConstraintExpr(&st.Completed, key)
}

func revProtectProcedureDraft(d *model.ProcedureDraft, key *security.DeviceKey) {
	if d == nil {
		return
	}
	d.Title = revProtectString(d.Title, key)
	d.Summary = revProtectString(d.Summary, key)
	revProtectStringsInPlace(d.When.Goals, key)
	revProtectStringsInPlace(d.When.Targets, key)
	revProtectStringsInPlace(d.When.Signals, key)
	d.When.Stage = revProtectString(d.When.Stage, key)
	revProtectStringsInPlace(d.When.Requires, key)
	revProtectStringsInPlace(d.When.Excludes, key)
	revProtectConstraintExpr(&d.ApplicabilityExpr, key)
	revProtectConstraintExpr(&d.AvoidExpr, key)
	revProtectConstraintExpr(&d.CompletionExpr, key)
	if d.StageAlignment != nil {
		for i := range d.StageAlignment.Main {
			revProtectStepAlignment(&d.StageAlignment.Main[i], key)
		}
		for i := range d.StageAlignment.Branches {
			for j := range d.StageAlignment.Branches[i].Steps {
				revProtectStepAlignment(&d.StageAlignment.Branches[i].Steps[j], key)
			}
		}
	}
	revProtectStringsInPlace(d.Actions.Stages, key)
	for i := range d.Actions.Branches {
		d.Actions.Branches[i].Label = revProtectString(d.Actions.Branches[i].Label, key)
		revProtectConstraintExpr(&d.Actions.Branches[i].Condition, key)
		revProtectStringsInPlace(d.Actions.Branches[i].Stages, key)
	}
	revProtectStringsInPlace(d.Actions.Avoid, key)
	revProtectStringsInPlace(d.Done.Success, key)
	revProtectStringsInPlace(d.Done.Abort, key)
	revProtectStringsInPlace(d.Done.Verify, key)
	revProtectStringsInPlace(d.Pitfalls, key)
	wasSorted := revStrictlySorted(d.EvidenceRefs)
	if revProtectStringsInPlace(d.EvidenceRefs, key) && wasSorted {
		slices.Sort(d.EvidenceRefs)
		d.EvidenceRefs = slices.Compact(d.EvidenceRefs)
	}
}

func revProtectAtomProposalPayload(pl *model.AtomProposalPayload, key *security.DeviceKey) {
	if pl == nil {
		return
	}
	revProtectAtomDraft(pl.Draft, key)
	for i := range pl.Drafts {
		revProtectAtomDraft(&pl.Drafts[i], key)
	}
	pl.Reason = revProtectString(pl.Reason, key)
}

func revProtectProcedureProposalPayload(pl *model.ProcedureProposalPayload, key *security.DeviceKey) {
	if pl == nil {
		return
	}
	revProtectProcedureDraft(pl.Draft, key)
	pl.Reason = revProtectString(pl.Reason, key)
}

func revDecodeOrganizePatch[T interface{ Validate() error }](
	op model.ProposalOperation,
	patch any,
	protect func(*T),
) (T, bool) {
	var out T
	m, ok := patch.(map[string]any)
	if !ok {
		return out, false
	}
	cp := make(map[string]any, len(m)+1)
	for k, v := range m {
		cp[k] = v
	}
	cp["operation"] = string(op)
	raw, err := codec.MarshalCanonical(cp)
	if err != nil {
		return out, false
	}
	if err := codec.UnmarshalStrict(raw, &out); err != nil {
		return out, false
	}
	if protect != nil {
		protect(&out)
	}
	if err := out.Validate(); err != nil {
		return out, false
	}
	return out, true
}

func revBuildOrganizePayload(
	kind model.ProposalTargetKind,
	op model.ProposalOperation,
	patch any,
	reason string,
	key *security.DeviceKey,
) (model.ProposalPayload, bool) {
	if reason == "" {
		return model.ProposalPayload{}, false
	}
	reason = revProtectString(reason, key)
	if reason == "" || len(reason) > 4096 || codec.HasControlRune(reason) {
		return model.ProposalPayload{}, false
	}

	switch kind {
	case model.ProposalTargetCoreMembership:
		m, ok := patch.(map[string]any)
		if !ok {
			return model.ProposalPayload{}, false
		}
		cp := make(map[string]any, len(m)+1)
		for k, v := range m {
			cp[k] = v
		}
		if op == model.ProposalOpDeprecate || op == model.ProposalOpReplace {
			if _, exists := cp["reason"]; exists {
				return model.ProposalPayload{}, false
			}
			cp["reason"] = reason
		}
		raw, err := codec.MarshalCanonical(cp)
		if err != nil {
			return model.ProposalPayload{}, false
		}
		var core model.CoreMembershipProposalPayload
		if err := codec.UnmarshalStrict(raw, &core); err != nil || core.Operation() != op {
			return model.ProposalPayload{}, false
		}
		core.Reason = revProtectString(core.Reason, key)
		if core.Action == model.CoreActionDeclareConflict || core.Action == model.CoreActionResolveConflict {
			if core.LeftAtomRevisionID == core.RightAtomRevisionID {
				return model.ProposalPayload{}, false
			}
			if core.LeftAtomRevisionID > core.RightAtomRevisionID {
				core.LeftAtomRevisionID, core.RightAtomRevisionID = core.RightAtomRevisionID, core.LeftAtomRevisionID
			}
		}
		if err := core.Validate(); err != nil {
			return model.ProposalPayload{}, false
		}
		return model.ProposalPayload{Kind: model.ProposalTargetCoreMembership, CoreMembership: &core}, true

	case model.ProposalTargetAtom:
		if op == model.ProposalOpDeprecate {
			pl := model.AtomProposalPayload{Operation: model.ProposalOpDeprecate, Reason: reason}
			if err := pl.Validate(); err != nil {
				return model.ProposalPayload{}, false
			}
			return model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &pl}, true
		}
		pl, ok := revDecodeOrganizePatch[model.AtomProposalPayload](op, patch, func(p *model.AtomProposalPayload) {
			revProtectAtomProposalPayload(p, key)
		})
		if !ok {
			return model.ProposalPayload{}, false
		}
		return model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &pl}, true

	case model.ProposalTargetProcedure:
		if op == model.ProposalOpDeprecate {
			pl := model.ProcedureProposalPayload{Operation: model.ProposalOpDeprecate, Reason: reason}
			if err := pl.Validate(); err != nil {
				return model.ProposalPayload{}, false
			}
			return model.ProposalPayload{Kind: model.ProposalTargetProcedure, Procedure: &pl}, true
		}
		pl, ok := revDecodeOrganizePatch[model.ProcedureProposalPayload](op, patch, func(p *model.ProcedureProposalPayload) {
			revProtectProcedureProposalPayload(p, key)
		})
		if !ok {
			return model.ProposalPayload{}, false
		}
		return model.ProposalPayload{Kind: model.ProposalTargetProcedure, Procedure: &pl}, true

	default:
		return model.ProposalPayload{}, false
	}
}

func revDefaultMCPScopeLabel(taskID *model.TaskID, repoID *model.RepositoryID, wtID *model.WorktreeID) string {
	if taskID != nil {
		return taskID.String()
	}
	if wtID != nil {
		return wtID.String()
	}
	if repoID != nil {
		return repoID.String()
	}
	return "unresolved"
}
