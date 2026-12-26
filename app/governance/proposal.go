package governance

import (
	"context"
	"errors"
	"slices"
	"strings"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
)

type DeletionAdmissionKind string

const (
	DeletionClear              DeletionAdmissionKind = "clear"
	DeletionFixedSuppression   DeletionAdmissionKind = "fixed_suppression"
	DeletionHistoricalConflict DeletionAdmissionKind = "historical_conflict"
)

type SubmitProposalRequest struct {
	TargetKind             model.ProposalTargetKind
	TargetID               *model.ProposalTargetID
	BaseRevisionID         *model.RevisionID
	Operation              model.ProposalOperation
	Payload                model.ProposalPayload
	EvidenceRefs           []string
	SourceCohortRefs       []string
	Eligibility            model.ProposalEligibility
	CreatedBy              model.ProposalCreatedBy
	ProposalID             *model.RevisionProposalID
	ProposalRevisionID     *model.RevisionID
	ReviewReason           *string
	CheckDeletionAdmission bool
}

type SubmitProposalOutcomeKind string

const (
	SubmitOutcomeRevision         SubmitProposalOutcomeKind = "revision"
	SubmitOutcomeNoDelta          SubmitProposalOutcomeKind = "no_delta"
	SubmitOutcomeFixedSuppression SubmitProposalOutcomeKind = "fixed_suppression"
)

type SubmitProposalOutcome struct {
	Kind               SubmitProposalOutcomeKind
	Proposal           *model.RevisionProposal
	HistoricalConflict bool
}

type ProposalAcceptanceAudit struct {
	ReviewerIdentity   string
	AcceptanceEventRef string
	AuthorityBasis     model.ProposalAcceptanceAuthority
}

func (s *ReviewService) SubmitProposal(ctx context.Context, req SubmitProposalRequest) (*SubmitProposalOutcome, error) {
	var out *SubmitProposalOutcome
	err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		var txErr error
		out, txErr = s.SubmitProposalTx(tx, req)
		return txErr
	})
	return out, err
}

func (s *ReviewService) SubmitProposalTx(tx *store.Tx, req SubmitProposalRequest) (*SubmitProposalOutcome, error) {
	evidenceRefs := revNormalizeStrings(req.EvidenceRefs)
	cohortRefs := revNormalizeStrings(req.SourceCohortRefs)
	if err := revValidateProposalTargetBase(tx, req); err != nil {
		return nil, err
	}

	propID := model.NewRevisionProposalID()
	if req.ProposalID != nil {
		propID = *req.ProposalID
	}
	propRevID := model.NewRevisionID()
	if req.ProposalRevisionID != nil {
		propRevID = *req.ProposalRevisionID
	}
	nowUS := s.revNowUS()

	candidate := model.RevisionProposal{
		ProposalID:         propID,
		ProposalRevisionID: propRevID,
		TargetKind:         req.TargetKind,
		TargetID:           req.TargetID,
		BaseRevisionID:     req.BaseRevisionID,
		Operation:          req.Operation,
		Payload:            req.Payload,
		EvidenceRefs:       evidenceRefs,
		SourceCohortRefs:   cohortRefs,
		Eligibility:        req.Eligibility,
		Status:             model.ProposalStatusPending,
		WaitingOn:          codec.NonNilSlice[model.ProposalWaitingOn]{},
		ReviewReason:       req.ReviewReason,
		CreatedBy:          req.CreatedBy,
		CreatedAtUS:        nowUS,
	}
	if err := candidate.Seal(); err != nil {
		return nil, err
	}
	if err := candidate.Validate(); err != nil {
		return nil, err
	}

	historicalConflict := false
	if req.CheckDeletionAdmission {
		adm, _, err := revClassifyDeletionAdmission(tx, candidate)
		if err != nil {
			return nil, err
		}
		switch adm {
		case DeletionFixedSuppression:
			return &SubmitProposalOutcome{Kind: SubmitOutcomeFixedSuppression}, nil
		case DeletionHistoricalConflict:
			historicalConflict = true
			candidate.Eligibility = model.EligibilityManualRequired
			candidate.ReviewReason = ptr("forgotten_object_historical_conflict")
			if err := candidate.Seal(); err != nil {
				return nil, err
			}
			if err := candidate.Validate(); err != nil {
				return nil, err
			}
		}
	}

	existing, err := revListCurrentProposals(tx)
	if err != nil {
		return nil, err
	}

	candSuppKey := candidate.SuppressionKey()
	var acceptedMatches int
	var openMatches []model.RevisionProposal
	for _, p := range existing {
		switch p.Status {
		case model.ProposalStatusRejected:
			if p.SuppressionKey() == candSuppKey {
				return &SubmitProposalOutcome{Kind: SubmitOutcomeNoDelta}, nil
			}
		case model.ProposalStatusAccepted:
			if p.Fingerprint == candidate.Fingerprint {
				acceptedMatches++
			}
		case model.ProposalStatusPending, model.ProposalStatusValidating, model.ProposalStatusDeferred:
			if p.Fingerprint == candidate.Fingerprint {
				openMatches = append(openMatches, p)
			}
		}
	}
	if acceptedMatches > 1 {
		return nil, model.NewError(model.ErrorConflict, "multiple accepted proposals share identical fingerprint")
	}
	if acceptedMatches == 1 {
		return &SubmitProposalOutcome{Kind: SubmitOutcomeNoDelta}, nil
	}
	if len(openMatches) > 1 {
		return nil, model.NewError(model.ErrorConflict, "multiple open proposals share identical fingerprint")
	}
	if len(openMatches) == 1 {
		cur := openMatches[0]
		if cur.Status == model.ProposalStatusDeferred {
			return &SubmitProposalOutcome{Kind: SubmitOutcomeNoDelta}, nil
		}
		allPresent := true
		for _, ref := range candidate.EvidenceRefs {
			if !slices.Contains(cur.EvidenceRefs, ref) {
				allPresent = false
				break
			}
		}
		if allPresent {
			return &SubmitProposalOutcome{Kind: SubmitOutcomeNoDelta}, nil
		}
		parentRev := cur.ProposalRevisionID
		mergedEvidence := revNormalizeStrings(append(slices.Clone(cur.EvidenceRefs), candidate.EvidenceRefs...))
		next := cur
		next.ProposalRevisionID = model.NewRevisionID()
		next.ParentProposalRevisionID = &parentRev
		next.EvidenceRefs = mergedEvidence
		if nowUS < cur.CreatedAtUS {
			nowUS = cur.CreatedAtUS
		}
		next.CreatedAtUS = nowUS
		if err := cur.ValidateSuccessor(next); err != nil {
			return nil, err
		}
		if err := revUpsertProposalModel(tx, next, true, nowUS); err != nil {
			return nil, err
		}
		return &SubmitProposalOutcome{
			Kind:               SubmitOutcomeRevision,
			Proposal:           &next,
			HistoricalConflict: historicalConflict,
		}, nil
	}

	if err := revUpsertProposalModel(tx, candidate, true, nowUS); err != nil {
		return nil, err
	}
	return &SubmitProposalOutcome{
		Kind:               SubmitOutcomeRevision,
		Proposal:           &candidate,
		HistoricalConflict: historicalConflict,
	}, nil
}

func BuildAcceptedProposalTransition(
	current model.RevisionProposal,
	acceptedRevID model.RevisionID,
	target model.AcceptedProposalTarget,
	audit ProposalAcceptanceAudit,
	occurredAtUS int64,
) (validating *model.RevisionProposal, accepted model.RevisionProposal, err error) {
	if occurredAtUS < current.CreatedAtUS {
		occurredAtUS = current.CreatedAtUS
	}
	parentRevID := current.ProposalRevisionID
	if current.Status == model.ProposalStatusPending {
		v := current
		v.ProposalRevisionID = model.NewRevisionID()
		v.ParentProposalRevisionID = &parentRevID
		v.Status = model.ProposalStatusValidating
		v.WaitingOn = codec.NonNilSlice[model.ProposalWaitingOn]{}
		v.ReviewReason = nil
		v.Acceptance = nil
		v.CreatedAtUS = occurredAtUS
		v.ReviewedAtUS = nil
		if err := current.ValidateSuccessor(v); err != nil {
			return nil, model.RevisionProposal{}, err
		}
		validating = &v
		parentRevID = v.ProposalRevisionID
	}

	reason := "manual_acceptance"
	switch audit.AuthorityBasis.Kind {
	case model.AcceptanceAuthorityObjectiveEvidence,
		model.AcceptanceAuthorityCoreAutomatic,
		model.AcceptanceAuthorityDeepDreamDescriptive:
		reason = "automatic_acceptance"
	}

	reviewedAt := occurredAtUS
	acc := current
	acc.ProposalRevisionID = acceptedRevID
	acc.ParentProposalRevisionID = &parentRevID
	acc.Status = model.ProposalStatusAccepted
	acc.WaitingOn = codec.NonNilSlice[model.ProposalWaitingOn]{}
	acc.ReviewReason = &reason
	acc.Acceptance = &model.ProposalAcceptance{
		ReviewerIdentity:           audit.ReviewerIdentity,
		AcceptanceEventRef:         audit.AcceptanceEventRef,
		ReviewedProposalRevisionID: current.ProposalRevisionID,
		ReviewedFingerprint:        current.Fingerprint,
		AcceptedTarget:             target,
		AuthorityBasis:             audit.AuthorityBasis,
		AcceptedAtUS:               occurredAtUS,
	}
	acc.CreatedAtUS = occurredAtUS
	acc.ReviewedAtUS = &reviewedAt

	if validating != nil {
		if err := validating.ValidateSuccessor(acc); err != nil {
			return nil, model.RevisionProposal{}, err
		}
	} else if err := current.ValidateSuccessor(acc); err != nil {
		return nil, model.RevisionProposal{}, err
	}
	return validating, acc, nil
}

func CascadeSupersedeProposalsTx(
	tx *store.Tx,
	changedTargets map[model.RevisionID]model.ProposalTargetID,
	supersededProcedures map[model.RevisionID]struct{},
	handledProposals map[model.RevisionProposalID]struct{},
	occurredAtUS int64,
) ([]model.RevisionProposal, error) {
	if len(changedTargets) == 0 && len(supersededProcedures) == 0 {
		return nil, nil
	}
	currentProps, err := revListCurrentProposals(tx)
	if err != nil {
		return nil, err
	}
	var superseded []model.RevisionProposal
	for _, prop := range currentProps {
		if !prop.Status.IsOpen() {
			continue
		}
		if _, done := handledProposals[prop.ProposalID]; done {
			continue
		}
		hit := false
		if prop.BaseRevisionID != nil {
			if target, ok := changedTargets[*prop.BaseRevisionID]; ok && prop.TargetID != nil && *prop.TargetID == target {
				hit = true
			}
			if !hit && prop.TargetKind == model.ProposalTargetProcedure {
				_, hit = supersededProcedures[*prop.BaseRevisionID]
			}
		}
		if !hit {
			continue
		}
		at := max(occurredAtUS, prop.CreatedAtUS)
		next, err := revStatusSuccessor(prop, model.ProposalStatusSuperseded, nil, ptr("base_revision_changed"), at)
		if err != nil {
			return nil, err
		}
		if err := revUpsertProposalModel(tx, next, true, at); err != nil {
			return nil, err
		}
		superseded = append(superseded, next)
	}
	return superseded, nil
}

func revValidateProposalTargetBase(r store.Reader, req SubmitProposalRequest) error {
	switch req.TargetKind {
	case model.ProposalTargetAtom:
		if req.Operation == model.ProposalOpCreate {
			if req.TargetID != nil || req.BaseRevisionID != nil {
				return model.NewError(model.ErrorInvalidInput, "create atom proposal must not carry target_id or base_revision_id")
			}
			return nil
		}
		if req.TargetID == nil || req.TargetID.Kind != model.ProposalTargetAtom || req.BaseRevisionID == nil {
			return model.NewError(model.ErrorInvalidInput, "non-create atom proposal requires atom target_id and base_revision_id")
		}
		atom, _, err := revGetCurrentAtom(r, req.TargetID.AtomID)
		if err != nil || atom.RevisionID != *req.BaseRevisionID {
			return model.NewError(model.ErrorConflict, "proposal base_revision_id does not match current atom revision")
		}
		return nil
	case model.ProposalTargetProcedure:
		if req.Operation == model.ProposalOpCreate {
			if req.TargetID != nil || req.BaseRevisionID != nil {
				return model.NewError(model.ErrorInvalidInput, "create procedure proposal must not carry target_id or base_revision_id")
			}
			return nil
		}
		if req.TargetID == nil || req.TargetID.Kind != model.ProposalTargetProcedure || req.BaseRevisionID == nil {
			return model.NewError(model.ErrorInvalidInput, "non-create procedure proposal requires procedure target_id and base_revision_id")
		}
		proc, err := revGetCurrentProcedure(r, req.TargetID.ProcedureID)
		if err != nil || proc.Revision.RevisionID != *req.BaseRevisionID {
			return model.NewError(model.ErrorConflict, "proposal base_revision_id does not match current procedure revision")
		}
		return nil
	default:
		return nil
	}
}

func revStatusSuccessor(
	current model.RevisionProposal,
	nextStatus model.ProposalStatus,
	waitingOn []model.ProposalWaitingOn,
	reason *string,
	atUS int64,
) (model.RevisionProposal, error) {
	if atUS < current.CreatedAtUS {
		atUS = current.CreatedAtUS
	}
	parent := current.ProposalRevisionID
	next := current
	next.ProposalRevisionID = model.NewRevisionID()
	next.ParentProposalRevisionID = &parent
	next.Status = nextStatus
	next.WaitingOn = govSortUnique(waitingOn)
	next.ReviewReason = reason
	next.Acceptance = nil
	next.CreatedAtUS = atUS
	if nextStatus.IsTerminal() {
		t := atUS
		next.ReviewedAtUS = &t
	} else {
		next.ReviewedAtUS = nil
	}
	if err := current.ValidateSuccessor(next); err != nil {
		return model.RevisionProposal{}, err
	}
	return next, nil
}

func revClassifyDeletionAdmission(r store.Reader, prop model.RevisionProposal) (DeletionAdmissionKind, *model.ObjectReauthorizationRef, error) {
	targetKind, guards, ok, err := model.DeriveProposalDeletionGuards(prop)
	if err != nil {
		return DeletionClear, nil, err
	}
	targetID := ""
	if prop.TargetID != nil {
		targetKind = string(prop.TargetID.Kind)
		targetID = prop.TargetID.String()
	}
	if !ok && targetID == "" {
		return DeletionClear, nil, nil
	}
	cohortHashes, err := revResolveCohortSuppressionHashes(r.Conn(), prop.SourceCohortRefs)
	if err != nil {
		return DeletionClear, nil, err
	}
	res, err := store.ClassifyDeletionAdmission(r, targetKind, targetID, guards, cohortHashes)
	if err != nil {
		return DeletionClear, nil, err
	}
	switch res.Kind {
	case store.DeletionAdmitBlockedDeleted, store.DeletionAdmitBlockedSuppressed:
		return DeletionFixedSuppression, nil, nil
	case store.DeletionAdmitHistoricalConflict:
		if res.MatchedDeletion == nil {
			return DeletionHistoricalConflict, nil, nil
		}
		m := res.MatchedDeletion
		var dt model.ObjectDeletionTarget
		switch model.ProposalTargetKind(m.TargetKind) {
		case model.ProposalTargetAtom:
			dt = model.ObjectDeletionTarget{Kind: model.ProposalTargetAtom, AtomID: model.AtomID(m.TargetID)}
		case model.ProposalTargetProcedure:
			dt = model.ObjectDeletionTarget{Kind: model.ProposalTargetProcedure, ProcedureID: model.ProcedureID(m.TargetID)}
		case model.ProposalTargetCoreMembership:
			dt = model.ObjectDeletionTarget{Kind: model.ProposalTargetCoreMembership, CoreMembershipID: model.CoreMembershipID(m.TargetID)}
		}
		auditRef := m.PurgeJobID
		if m.PurgeJobAuditRef != nil && *m.PurgeJobAuditRef != "" {
			auditRef = *m.PurgeJobAuditRef
		}
		return DeletionHistoricalConflict, &model.ObjectReauthorizationRef{
			Target:             dt,
			DeletionGeneration: uint64(m.DeletionGeneration),
			PurgeJobAuditRef:   auditRef,
		}, nil
	default:
		return DeletionClear, nil, nil
	}
}

func revResolveCohortSuppressionHashes(conn *sqlite3.Conn, refs []string) ([]string, error) {
	if conn == nil || len(refs) == 0 {
		return nil, nil
	}
	var hashes []string
	for _, ref := range refs {
		var query string
		switch {
		case strings.HasPrefix(ref, "obs:"):
			query = `SELECT COALESCE(suppression_ref_hash, '') FROM source_records WHERE source_observation_id = ? LIMIT 1`
		case strings.HasPrefix(ref, "src:"):
			query = `SELECT COALESCE(suppression_ref_hash, '') FROM source_records WHERE source_receipt_id = ? LIMIT 1`
		default:
			continue
		}
		h, err := sqlite.QueryOne(conn, query, func(stmt *sqlite3.Stmt) (string, error) {
			return stmt.ColumnText(0), nil
		}, ref)
		if errors.Is(err, sqlite.ErrNotFound) || h == "" {
			continue
		}
		if err != nil {
			return nil, err
		}
		hashes = append(hashes, h)
	}
	return hashes, nil
}
