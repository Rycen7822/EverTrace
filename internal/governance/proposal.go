package governance

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/store"
	"github.com/ncruces/go-sqlite3"
)

// ProposalSuppressionKey permanently suppresses re-emission of a rejected proposal
// matching Rust RevisionProposal::suppression_key() = (fingerprint, source_cohort_hash, base_revision_id).
type ProposalSuppressionKey struct {
	Fingerprint      [32]byte          `json:"fingerprint"`
	SourceCohortHash [32]byte          `json:"source_cohort_hash"`
	BaseRevisionID   *model.RevisionID `json:"base_revision_id,omitempty"`
}

// ComputeSuppressionKey derives the permanent suppression key for a sealed proposal.
func ComputeSuppressionKey(p model.RevisionProposal) ProposalSuppressionKey {
	var base *model.RevisionID
	if p.BaseRevisionID != nil {
		v := *p.BaseRevisionID
		base = &v
	}
	return ProposalSuppressionKey{
		Fingerprint:      p.Fingerprint,
		SourceCohortHash: p.SourceCohortHash,
		BaseRevisionID:   base,
	}
}

// Equal reports exact suppression key equality.
func (k ProposalSuppressionKey) Equal(other ProposalSuppressionKey) bool {
	return k.Fingerprint == other.Fingerprint &&
		k.SourceCohortHash == other.SourceCohortHash &&
		govOptEqual(k.BaseRevisionID, other.BaseRevisionID)
}

// String returns a deterministic hex representation of the suppression key.
func (k ProposalSuppressionKey) String() string {
	base := "none"
	if k.BaseRevisionID != nil {
		base = k.BaseRevisionID.String()
	}
	return hex.EncodeToString(k.Fingerprint[:]) + ":" + hex.EncodeToString(k.SourceCohortHash[:]) + ":" + base
}

// IsUserImmuneReason reports whether a review_reason belongs to an automated
// dreaming or mechanical forgetting job that MUST NEVER modify User-created proposals.
func IsUserImmuneReason(reason string) bool {
	return strings.HasPrefix(reason, "deep_dream_") ||
		strings.HasPrefix(reason, model.MechanicalForgettingReasonPrefix)
}

// DeletionAdmissionKind classifies a candidate proposal against object_deletions tombstones.
type DeletionAdmissionKind string

const (
	DeletionClear              DeletionAdmissionKind = "clear"
	DeletionFixedSuppression   DeletionAdmissionKind = "fixed_suppression"
	DeletionHistoricalConflict DeletionAdmissionKind = "historical_conflict"
)

// SubmitProposalRequest configures creating or deduplicating a RevisionProposal.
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
	ProposalID             *model.RevisionProposalID // optional deterministic identity
	ProposalRevisionID     *model.RevisionID         // optional deterministic revision
	ReviewReason           *string
	CheckDeletionAdmission bool
}

// SubmitProposalOutcomeKind classifies the result of SubmitProposal.
type SubmitProposalOutcomeKind string

const (
	SubmitOutcomeRevision         SubmitProposalOutcomeKind = "revision"
	SubmitOutcomeNoDelta          SubmitProposalOutcomeKind = "no_delta"
	SubmitOutcomeFixedSuppression SubmitProposalOutcomeKind = "fixed_suppression"
)

// SubmitProposalOutcome is returned by SubmitProposal / SubmitProposalTx.
type SubmitProposalOutcome struct {
	Kind               SubmitProposalOutcomeKind
	Proposal           *model.RevisionProposal
	HistoricalConflict bool
}

// ReviseProposalStatusRequest advances an existing proposal's status under FSM rules.
type ReviseProposalStatusRequest struct {
	ProposalID   model.RevisionProposalID
	NextStatus   model.ProposalStatus
	WaitingOn    []model.ProposalWaitingOn
	ReviewReason *string
}

// UpdatePendingProposalRequest evolves an Agent-created open or deferred proposal
// in-place during asset reconciliation / procedure distillation / deep dream.
type UpdatePendingProposalRequest struct {
	ProposalID            model.RevisionProposalID
	ExpectedRevisionID    *model.RevisionID
	Payload               model.ProposalPayload
	AddEvidenceRefs       []string
	AddSourceCohortRefs   []string
	ReviewReason          string // asset_extraction_v1 | procedure_distillation_v1 | deep_dream_v1
	WakeDeferredToPending bool
}

// ProposalAcceptanceAudit carries reviewer & authority metadata for Accepted transitions.
type ProposalAcceptanceAudit struct {
	ReviewerIdentity   string
	AcceptanceEventRef string
	AuthorityBasis     model.ProposalAcceptanceAuthority
}

// SubmitProposal submits a proposal inside a serialized write transaction,
// enforcing target/base validation, deletion admission (fixed suppression &
// historical conflict downgrade to ManualRequired), permanent rejection
// suppression_key, accepted fingerprint dedup, and open proposal evidence merging.
func (s *ReviewService) SubmitProposal(ctx context.Context, req SubmitProposalRequest) (*SubmitProposalOutcome, error) {
	var out *SubmitProposalOutcome
	err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		var txErr error
		out, txErr = s.SubmitProposalTx(tx, req)
		return txErr
	})
	return out, err
}

// SubmitProposalTx executes SubmitProposal within an active write transaction.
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
			candidate.ReviewReason = revStrPtr("forgotten_object_historical_conflict")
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

	candSuppKey := ComputeSuppressionKey(candidate)
	var acceptedMatches int
	var openMatches []model.RevisionProposal
	for _, p := range existing {
		switch p.Status {
		case model.ProposalStatusRejected:
			if ComputeSuppressionKey(p).Equal(candSuppKey) {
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

// ReviseProposalStatus transitions a proposal's status while enforcing the full
// FSM and hard User proposal immunity from deep_dream_* and dream_mechanical_*.
func (s *ReviewService) ReviseProposalStatus(ctx context.Context, req ReviseProposalStatusRequest) (*ReviewActionResult, error) {
	var res *ReviewActionResult
	err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		next, changed, err := s.ReviseProposalStatusTx(tx, req)
		if err != nil {
			return err
		}
		if !changed {
			res = &ReviewActionResult{
				Status:             ReviewStatusNoDelta,
				CurrentRevisionRef: next.ProposalRevisionID.String(),
			}
			return nil
		}
		res = &ReviewActionResult{
			Status:             ReviewStatusApplied,
			CurrentRevisionRef: next.ProposalRevisionID.String(),
		}
		return nil
	})
	return res, err
}

// ReviseProposalStatusTx executes ReviseProposalStatus within an active write transaction.
func (s *ReviewService) ReviseProposalStatusTx(tx *store.Tx, req ReviseProposalStatusRequest) (*model.RevisionProposal, bool, error) {
	cur, _, err := revGetCurrentProposal(tx, req.ProposalID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, false, model.NewError(model.ErrorNotFound, "proposal not found")
		}
		return nil, false, err
	}
	// Hard User proposal immunity: automated dreaming/forgetting MUST NEVER modify User proposals.
	if cur.CreatedBy == model.ProposalCreatedByUser && req.ReviewReason != nil && IsUserImmuneReason(*req.ReviewReason) {
		return nil, false, model.NewError(model.ErrorConflict, "automated dream or mechanical forgetting cannot modify user-created proposals")
	}

	waiting := govSortUnique(req.WaitingOn, false)
	if cur.Status == req.NextStatus &&
		slices.Equal(cur.WaitingOn, waiting) &&
		govOptEqual(cur.ReviewReason, req.ReviewReason) {
		return cur, false, nil
	}

	nowUS := s.revNowUS()
	if nowUS < cur.CreatedAtUS {
		nowUS = cur.CreatedAtUS
	}
	next, err := revStatusSuccessor(*cur, req.NextStatus, waiting, req.ReviewReason, nowUS)
	if err != nil {
		return nil, false, err
	}
	if err := revUpsertProposalModel(tx, next, true, nowUS); err != nil {
		return nil, false, err
	}
	return &next, true, nil
}

// UpdatePendingProposal updates an Agent-created open or deferred proposal in-place
// (e.g. from asset_extraction_v1, procedure_distillation_v1, or deep_dream_v1),
// strictly enforcing User proposal immunity, normative preservation, deletion
// admission (fixed suppression & historical conflict ManualRequired enforcement),
// permanent rejection suppression_key, and accepted/open fingerprint deduplication.
func (s *ReviewService) UpdatePendingProposal(ctx context.Context, req UpdatePendingProposalRequest) (*model.RevisionProposal, error) {
	if !model.IsAssetReconcileReason(&req.ReviewReason) {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid asset reconcile review_reason")
	}
	var updated *model.RevisionProposal
	err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		cur, _, err := revGetCurrentProposal(tx, req.ProposalID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return model.NewError(model.ErrorNotFound, "proposal not found")
			}
			return err
		}
		if cur.CreatedBy == model.ProposalCreatedByUser {
			return model.NewError(model.ErrorConflict, "automated reconciliation cannot mutate user-created proposals")
		}
		if req.ExpectedRevisionID != nil && cur.ProposalRevisionID != *req.ExpectedRevisionID {
			return model.NewError(model.ErrorConflict, "proposal revision changed")
		}
		nowUS := s.revNowUS()
		if nowUS < cur.CreatedAtUS {
			nowUS = cur.CreatedAtUS
		}
		parentRev := cur.ProposalRevisionID
		next := *cur
		next.ProposalRevisionID = model.NewRevisionID()
		next.ParentProposalRevisionID = &parentRev
		next.Payload = req.Payload
		next.EvidenceRefs = revNormalizeStrings(append(slices.Clone(cur.EvidenceRefs), req.AddEvidenceRefs...))
		next.SourceCohortRefs = revNormalizeStrings(append(slices.Clone(cur.SourceCohortRefs), req.AddSourceCohortRefs...))
		next.Eligibility = model.EligibilityManualRequired
		reason := req.ReviewReason
		next.ReviewReason = &reason
		next.CreatedAtUS = nowUS
		if cur.Status == model.ProposalStatusDeferred && req.WakeDeferredToPending {
			next.Status = model.ProposalStatusPending
			next.WaitingOn = codec.NonNilSlice[model.ProposalWaitingOn]{}
			next.ReviewedAtUS = nil
		}
		if err := next.Seal(); err != nil {
			return err
		}
		if err := cur.ValidateSuccessor(next); err != nil {
			return err
		}

		// Enforce deletion admission against object_deletions tombstones.
		adm, _, err := revClassifyDeletionAdmission(tx, next)
		if err != nil {
			return err
		}
		switch adm {
		case DeletionFixedSuppression:
			return model.NewError(model.ErrorConflict, "updated proposal suppressed by forgotten object deletion guard")
		case DeletionHistoricalConflict:
			next.Eligibility = model.EligibilityManualRequired
		}

		// Enforce permanent rejection suppression_key and accepted/open fingerprint dedup.
		existing, err := revListCurrentProposals(tx)
		if err != nil {
			return err
		}
		nextSuppKey := ComputeSuppressionKey(next)
		var rejectedMatch, acceptedMatch, openMatch bool
		for _, p := range existing {
			if p.ProposalID == next.ProposalID {
				continue
			}
			switch p.Status {
			case model.ProposalStatusRejected:
				if ComputeSuppressionKey(p).Equal(nextSuppKey) {
					rejectedMatch = true
				}
			case model.ProposalStatusAccepted:
				if p.Fingerprint == next.Fingerprint {
					acceptedMatch = true
				}
			case model.ProposalStatusPending, model.ProposalStatusValidating, model.ProposalStatusDeferred:
				if p.Fingerprint == next.Fingerprint {
					openMatch = true
				}
			}
		}
		if rejectedMatch {
			return model.NewError(model.ErrorConflict, "updated proposal matches rejected suppression_key")
		}
		if acceptedMatch {
			return model.NewError(model.ErrorConflict, "updated proposal matches accepted proposal fingerprint")
		}
		if openMatch {
			return model.NewError(model.ErrorConflict, "updated proposal duplicates existing open proposal fingerprint")
		}

		if err := revUpsertProposalModel(tx, next, true, nowUS); err != nil {
			return err
		}
		updated = &next
		return nil
	})
	return updated, err
}

// BuildAcceptedProposalTransition produces the required Pending -> Validating(reason=nil) -> Accepted
// proposal revision chain (commit 3975be48), ensuring reconciled pending proposals
// carrying review_reason (e.g. "asset_extraction_v1") transition cleanly.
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
	} else {
		if err := current.ValidateSuccessor(acc); err != nil {
			return nil, model.RevisionProposal{}, err
		}
	}
	return validating, acc, nil
}

// CascadeSupersedeProposalsTx atomically transitions every OTHER open
// (Pending/Validating) proposal whose base_revision_id (or procedure merge input)
// was modified or superseded to ProposalStatusSuperseded ("base_revision_changed").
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
		}
		if !hit && prop.TargetKind == model.ProposalTargetProcedure {
			if prop.BaseRevisionID != nil {
				if _, ok := supersededProcedures[*prop.BaseRevisionID]; ok {
					hit = true
				}
			}
			if !hit && prop.Payload.Procedure != nil && prop.Payload.Procedure.Operation == model.ProposalOpMerge {
				for _, ref := range prop.Payload.Procedure.MergedRevisionRefs {
					if _, ok := supersededProcedures[ref]; ok {
						hit = true
						break
					}
				}
			}
		}
		if !hit {
			continue
		}
		at := occurredAtUS
		if at < prop.CreatedAtUS {
			at = prop.CreatedAtUS
		}
		next, err := revStatusSuccessor(prop, model.ProposalStatusSuperseded, nil, revStrPtr("base_revision_changed"), at)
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

// ValidateAtomMergeTx verifies that an Atom Merge proposal references >= 2 distinct
// active current atoms of matching kind whose scopes contain draft.scope, with
// merged_revision_refs == draft.supersedes_revision_refs containing base_revision_id.
func ValidateAtomMergeTx(r store.Reader, prop model.RevisionProposal) ([]model.Atom, error) {
	if prop.TargetKind != model.ProposalTargetAtom ||
		prop.Operation != model.ProposalOpMerge ||
		prop.TargetID == nil || prop.TargetID.Kind != model.ProposalTargetAtom ||
		prop.BaseRevisionID == nil ||
		prop.Payload.Atom == nil || prop.Payload.Atom.Operation != model.ProposalOpMerge ||
		prop.Payload.Atom.Draft == nil {
		return nil, model.NewError(model.ErrorConflict, "invalid atom merge proposal")
	}
	draft := prop.Payload.Atom.Draft
	mergedRefs := prop.Payload.Atom.MergedRevisionRefs
	if !slices.Equal(mergedRefs, draft.SupersedesRevisionRefs) ||
		!slices.Contains(mergedRefs, *prop.BaseRevisionID) {
		return nil, model.NewError(model.ErrorConflict, "atom merge refs must match supersedes_revision_refs and include base")
	}
	baseAtom, _, err := revGetCurrentAtom(r, prop.TargetID.AtomID)
	if err != nil || baseAtom.RevisionID != *prop.BaseRevisionID {
		return nil, model.NewError(model.ErrorConflict, "atom merge base revision is stale")
	}
	distinctIDs := make(map[model.AtomID]struct{}, len(mergedRefs))
	atoms := make([]model.Atom, 0, len(mergedRefs))
	for _, revID := range mergedRefs {
		a, isCur, err := revGetAtomByRevision(r, revID)
		if err != nil || !isCur {
			return nil, model.NewError(model.ErrorConflict, "atom merge input revision not current")
		}
		if a.LifecycleStatus != model.AtomLifecycleActive ||
			a.Kind != draft.Kind ||
			!a.Scope.Contains(draft.Scope) {
			return nil, model.NewError(model.ErrorConflict, "atom merge input incompatible")
		}
		distinctIDs[a.AtomID] = struct{}{}
		atoms = append(atoms, *a)
	}
	if len(distinctIDs) < 2 {
		return nil, model.NewError(model.ErrorConflict, "atom merge requires at least 2 distinct active atoms")
	}
	return atoms, nil
}

// ValidateProcedureMergeTx verifies that a Procedure Merge proposal references >= 2
// distinct current procedures in ActiveProbationary|ActiveStable of matching kind
// whose scopes contain draft.scope, with base_revision_id in merged_revision_refs.
func ValidateProcedureMergeTx(r store.Reader, prop model.RevisionProposal) ([]revProcedureWithState, error) {
	if prop.TargetKind != model.ProposalTargetProcedure ||
		prop.Operation != model.ProposalOpMerge ||
		prop.TargetID == nil || prop.TargetID.Kind != model.ProposalTargetProcedure ||
		prop.BaseRevisionID == nil ||
		prop.Payload.Procedure == nil || prop.Payload.Procedure.Operation != model.ProposalOpMerge ||
		prop.Payload.Procedure.Draft == nil {
		return nil, model.NewError(model.ErrorConflict, "invalid procedure merge proposal")
	}
	draft := prop.Payload.Procedure.Draft
	mergedRefs := prop.Payload.Procedure.MergedRevisionRefs
	if len(mergedRefs) < 2 || !slices.Contains(mergedRefs, *prop.BaseRevisionID) {
		return nil, model.NewError(model.ErrorConflict, "procedure merge requires >= 2 refs including base")
	}
	distinctIDs := make(map[model.ProcedureID]struct{}, len(mergedRefs))
	procs := make([]revProcedureWithState, 0, len(mergedRefs))
	for _, revID := range mergedRefs {
		pr, pub, isCur, err := revGetProcedureByRevision(r, revID)
		if err != nil || !isCur {
			return nil, model.NewError(model.ErrorConflict, "procedure merge input revision not current")
		}
		if (pub != model.ProcedureActiveProbationary && pub != model.ProcedureActiveStable) ||
			pr.Draft.Kind != draft.Kind ||
			!pr.Draft.Scope.Contains(draft.Scope) ||
			(pr.RevisionID == *prop.BaseRevisionID && pr.ProcedureID != prop.TargetID.ProcedureID) {
			return nil, model.NewError(model.ErrorConflict, "procedure merge input incompatible")
		}
		distinctIDs[pr.ProcedureID] = struct{}{}
		procs = append(procs, revProcedureWithState{
			Revision:         *pr,
			PublicationState: pub,
			IsCurrent:        true,
		})
	}
	if len(distinctIDs) < 2 {
		return nil, model.NewError(model.ErrorConflict, "procedure merge requires at least 2 distinct active procedures")
	}
	return procs, nil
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
	next.WaitingOn = govSortUnique(waitingOn, false)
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

// ComputeAtomDeletionGuards computes the 4 content-free ETC1 SHA-256 object
// deletion guards for an Atom using the shared canonical model helper.
func ComputeAtomDeletionGuards(
	atomID model.AtomID,
	kind model.AtomKind,
	val model.AtomValue,
	scope model.Scope,
	sourceCohortRefs []string,
) (model.ObjectDeletionGuards, error) {
	return model.DeriveAtomDeletionGuards(atomID, kind, val, scope, sourceCohortRefs)
}

// ComputeProcedureDeletionGuards computes the 4 content-free ETC1 SHA-256 object
// deletion guards for a Procedure using the shared canonical model helper.
func ComputeProcedureDeletionGuards(
	procID model.ProcedureID,
	draft model.ProcedureDraft,
	sourceCohortRefs []string,
) (model.ObjectDeletionGuards, error) {
	return model.DeriveProcedureDeletionGuards(procID, draft, sourceCohortRefs)
}

// revClassifyDeletionAdmission compares a candidate proposal against object_deletions
// tombstones (4 content-free ETC1 SHA-256 guards) and suppression_hashes:
//   - Direct reference to a forgotten target -> FixedSuppression
//   - Root Create proposal with same (target_kind, semantic_kind_hash, scope_identity_hash):
//   - exact payload match OR exact source cohort guard match OR all cohort refs suppressed -> FixedSuppression
//   - otherwise (new content from fresh evidence in same kind+scope) -> HistoricalConflict
func revClassifyDeletionAdmission(r store.Reader, prop model.RevisionProposal) (DeletionAdmissionKind, *model.ObjectReauthorizationRef, error) {
	if prop.TargetID != nil {
		deleted, err := revIsObjectDeleted(r, string(prop.TargetID.Kind), prop.TargetID.String())
		if err != nil {
			return DeletionClear, nil, err
		}
		if deleted {
			return DeletionFixedSuppression, nil, nil
		}
	}

	targetKind, guards, ok, err := revProposalDeletionGuards(prop)
	if err != nil || !ok {
		return DeletionClear, nil, err
	}

	type deletionMatch struct {
		targetID                  string
		deletionGeneration        uint64
		purgeJobAuditRef          string
		canonicalPayloadHash      string
		sourceDerivationGuardHash string
		payloadJSON               string
	}
	var matches []deletionMatch
	if err := govForEachRow(r.Conn(), `
		SELECT target_id, deletion_generation, COALESCE(purge_job_audit_ref, purge_job_id),
		       canonical_payload_hash, source_derivation_guard_hash, payload_json
		FROM object_deletions
		WHERE target_kind = ?
		  AND semantic_kind_hash = ?
		  AND scope_identity_hash = ?
		ORDER BY recorded_at_us ASC, deletion_generation ASC, target_id ASC
	`, func(stmt *sqlite3.Stmt) error {
		matches = append(matches, deletionMatch{
			targetID:                  stmt.ColumnText(0),
			deletionGeneration:        uint64(stmt.ColumnInt64(1)),
			purgeJobAuditRef:          stmt.ColumnText(2),
			canonicalPayloadHash:      stmt.ColumnText(3),
			sourceDerivationGuardHash: stmt.ColumnText(4),
			payloadJSON:               stmt.ColumnText(5),
		})
		return nil
	}, targetKind, guards.SemanticKindHash, guards.ScopeIdentityHash); err != nil {
		return DeletionClear, nil, err
	}
	if len(matches) == 0 {
		return DeletionClear, nil, nil
	}

	cohortHashes, allHaveHash, err := revResolveCohortSuppressionHashes(r.Conn(), prop.SourceCohortRefs)
	if err != nil {
		return DeletionClear, nil, err
	}

	var conflictRef *model.ObjectReauthorizationRef
	for _, m := range matches {
		if m.canonicalPayloadHash == guards.CanonicalPayloadHash ||
			m.sourceDerivationGuardHash == guards.SourceDerivationGuardHash {
			return DeletionFixedSuppression, nil, nil
		}
		if allHaveHash && len(cohortHashes) > 0 {
			suppressed, err := revAllHashesSuppressedForTarget(r.Conn(), targetKind, m.targetID, m.payloadJSON, cohortHashes)
			if err != nil {
				return DeletionClear, nil, err
			}
			if suppressed {
				return DeletionFixedSuppression, nil, nil
			}
		}
		if conflictRef == nil {
			var dt model.ObjectDeletionTarget
			switch model.ProposalTargetKind(targetKind) {
			case model.ProposalTargetAtom:
				dt = model.ObjectDeletionTarget{Kind: model.ProposalTargetAtom, AtomID: model.AtomID(m.targetID)}
			case model.ProposalTargetProcedure:
				dt = model.ObjectDeletionTarget{Kind: model.ProposalTargetProcedure, ProcedureID: model.ProcedureID(m.targetID)}
			case model.ProposalTargetCoreMembership:
				dt = model.ObjectDeletionTarget{Kind: model.ProposalTargetCoreMembership, CoreMembershipID: model.CoreMembershipID(m.targetID)}
			}
			conflictRef = &model.ObjectReauthorizationRef{
				Target:             dt,
				DeletionGeneration: m.deletionGeneration,
				PurgeJobAuditRef:   m.purgeJobAuditRef,
			}
		}
	}
	if conflictRef != nil {
		return DeletionHistoricalConflict, conflictRef, nil
	}
	return DeletionClear, nil, nil
}

func revResolveCohortSuppressionHashes(conn *sqlite3.Conn, refs []string) ([]string, bool, error) {
	if len(refs) == 0 {
		return nil, false, nil
	}
	hashes := make([]string, 0, len(refs))
	for _, ref := range refs {
		var query string
		switch {
		case strings.HasPrefix(ref, "obs:"):
			query = `SELECT COALESCE(suppression_ref_hash, '') FROM source_records WHERE source_observation_id = ? LIMIT 1`
		case strings.HasPrefix(ref, "src:"):
			query = `SELECT COALESCE(suppression_ref_hash, '') FROM source_records WHERE source_receipt_id = ? LIMIT 1`
		default:
			return nil, false, nil
		}
		h, err := govQueryRow(conn, query, func(stmt *sqlite3.Stmt) (string, error) {
			return stmt.ColumnText(0), nil
		}, ref)
		if errors.Is(err, store.ErrNotFound) || h == "" {
			return nil, false, nil
		}
		if err != nil {
			return nil, false, err
		}
		hashes = append(hashes, h)
	}
	return hashes, true, nil
}

func revAllHashesSuppressedForTarget(conn *sqlite3.Conn, targetKind, targetID, payloadJSON string, cohortHashes []string) (bool, error) {
	targetHashes := make(map[string]struct{})
	var ledgerPayload struct {
		DefaultRetrievalSuppressionRefHashes []string `json:"default_retrieval_suppression_ref_hashes"`
	}
	if json.Unmarshal([]byte(payloadJSON), &ledgerPayload) == nil {
		for _, h := range ledgerPayload.DefaultRetrievalSuppressionRefHashes {
			if h != "" {
				targetHashes[h] = struct{}{}
			}
		}
	}
	if err := govForEachRow(conn, `
		SELECT ref_hash FROM suppression_hashes
		WHERE target_kind = ? AND target_id = ?
	`, func(stmt *sqlite3.Stmt) error {
		targetHashes[stmt.ColumnText(0)] = struct{}{}
		return nil
	}, targetKind, targetID); err != nil {
		return false, err
	}
	for _, h := range cohortHashes {
		if _, ok := targetHashes[h]; !ok {
			return false, nil
		}
	}
	return true, nil
}

func revProposalDeletionGuards(prop model.RevisionProposal) (string, model.ObjectDeletionGuards, bool, error) {
	return model.DeriveProposalDeletionGuards(prop)
}
