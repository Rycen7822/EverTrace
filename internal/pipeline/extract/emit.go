package extract

import (
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"slices"
	"strings"

	"evertrace/internal/codec"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/store"
	"github.com/ncruces/go-sqlite3"
)

// AdmissionDecision mirrors ObjectDeletionCandidateAdmission without importing internal/governance.
type AdmissionDecision uint8

const (
	AdmissionClear AdmissionDecision = iota
	AdmissionFixedSuppression
	AdmissionHistoricalConflict
)

type deletionRecord struct {
	row            store.ObjectDeletion
	exactRevisions map[string]struct{}
	suppHashes     map[string]struct{}
}

// DeletionAdmission evaluates proposal and source-ref suppression directly against
// SQLite object_deletions, suppression_hashes, and source_records.
type DeletionAdmission struct {
	deletions         []deletionRecord
	globalSuppHashes  map[string]struct{}
	obsSuppHash       map[string]string
	receiptToObs      map[string]string
	forgottenAtomIDs  map[string]struct{}
	forgottenAtomRevs map[string]struct{}
	forgottenProcIDs  map[string]struct{}
	forgottenProcRevs map[string]struct{}
}

// LoadDeletionAdmission loads permanent deletion tombstones, suppression hashes,
// and suppression_ref_hash mappings for candidateRefs (bounded <= 256).
func LoadDeletionAdmission(r store.Reader, candidateRefs []string) (*DeletionAdmission, error) {
	da := &DeletionAdmission{
		globalSuppHashes:  make(map[string]struct{}),
		obsSuppHash:       make(map[string]string),
		receiptToObs:      make(map[string]string),
		forgottenAtomIDs:  make(map[string]struct{}),
		forgottenAtomRevs: make(map[string]struct{}),
		forgottenProcIDs:  make(map[string]struct{}),
		forgottenProcRevs: make(map[string]struct{}),
	}

	// Load object_deletions.
	delStmt, _, err := r.Conn().Prepare(`
		SELECT target_kind, target_id, phase, deletion_generation, purge_job_id, purge_job_audit_ref,
		       semantic_kind_hash, canonical_payload_hash, scope_identity_hash, source_derivation_guard_hash,
		       exact_revision_ids_json, recorded_at_us, updated_seq, payload_json
		FROM object_deletions
	`)
	if err != nil {
		return nil, err
	}
	for delStmt.Step() {
		var rec store.ObjectDeletion
		rec.TargetKind = delStmt.ColumnText(0)
		rec.TargetID = delStmt.ColumnText(1)
		rec.Phase = delStmt.ColumnText(2)
		rec.DeletionGeneration = delStmt.ColumnInt64(3)
		rec.PurgeJobID = delStmt.ColumnText(4)
		if delStmt.ColumnType(5) != sqlite3.NULL {
			s := delStmt.ColumnText(5)
			rec.PurgeJobAuditRef = &s
		}
		rec.SemanticKindHash = delStmt.ColumnText(6)
		rec.CanonicalPayloadHash = delStmt.ColumnText(7)
		rec.ScopeIdentityHash = delStmt.ColumnText(8)
		rec.SourceDerivationGuardHash = delStmt.ColumnText(9)
		rec.ExactRevisionIDsJSON = delStmt.ColumnText(10)
		rec.RecordedAtUS = delStmt.ColumnInt64(11)
		rec.UpdatedSeq = delStmt.ColumnInt64(12)
		rec.PayloadJSON = delStmt.ColumnText(13)

		exactRevs := make(map[string]struct{})
		var revList []string
		if json.Unmarshal([]byte(rec.ExactRevisionIDsJSON), &revList) == nil {
			for _, rv := range revList {
				exactRevs[rv] = struct{}{}
			}
		}

		suppHashes := make(map[string]struct{})
		var ledgerPayload struct {
			DefaultRetrievalSuppressionRefHashes []string `json:"default_retrieval_suppression_ref_hashes"`
		}
		if json.Unmarshal([]byte(rec.PayloadJSON), &ledgerPayload) == nil {
			for _, h := range ledgerPayload.DefaultRetrievalSuppressionRefHashes {
				if h != "" {
					suppHashes[h] = struct{}{}
				}
			}
		}

		switch rec.TargetKind {
		case "atom":
			da.forgottenAtomIDs[rec.TargetID] = struct{}{}
			for rv := range exactRevs {
				da.forgottenAtomRevs[rv] = struct{}{}
			}
		case "procedure":
			da.forgottenProcIDs[rec.TargetID] = struct{}{}
			for rv := range exactRevs {
				da.forgottenProcRevs[rv] = struct{}{}
			}
		}

		da.deletions = append(da.deletions, deletionRecord{
			row:            rec,
			exactRevisions: exactRevs,
			suppHashes:     suppHashes,
		})
	}
	if err := delStmt.Err(); err != nil {
		delStmt.Close()
		return nil, err
	}
	delStmt.Close()

	// Load suppression_hashes.
	shStmt, _, err := r.Conn().Prepare(`SELECT ref_hash, target_kind, target_id FROM suppression_hashes`)
	if err != nil {
		return nil, err
	}
	suppByTarget := make(map[string]map[string]struct{})
	for shStmt.Step() {
		h := shStmt.ColumnText(0)
		tk := shStmt.ColumnText(1)
		tid := shStmt.ColumnText(2)
		da.globalSuppHashes[h] = struct{}{}
		key := tk + "\x00" + tid
		if suppByTarget[key] == nil {
			suppByTarget[key] = make(map[string]struct{})
		}
		suppByTarget[key][h] = struct{}{}
	}
	if err := shStmt.Err(); err != nil {
		shStmt.Close()
		return nil, err
	}
	shStmt.Close()

	for i := range da.deletions {
		key := da.deletions[i].row.TargetKind + "\x00" + da.deletions[i].row.TargetID
		for h := range suppByTarget[key] {
			da.deletions[i].suppHashes[h] = struct{}{}
		}
	}

	if len(da.deletions) == 0 && len(da.globalSuppHashes) == 0 {
		return da, nil
	}

	// Resolve source_records suppression_ref_hash for candidateRefs.
	obsIDs := make([]string, 0, len(candidateRefs))
	recIDs := make([]string, 0)
	for _, ref := range candidateRefs {
		if strings.HasPrefix(ref, "obs:") {
			obsIDs = append(obsIDs, ref)
		} else if strings.HasPrefix(ref, "src:") {
			recIDs = append(recIDs, ref)
		}
	}
	if err := da.loadSourceRecordHashes(r, "source_observation_id", sortedUniqueStrings(obsIDs)); err != nil {
		return nil, err
	}
	if err := da.loadSourceRecordHashes(r, "source_receipt_id", sortedUniqueStrings(recIDs)); err != nil {
		return nil, err
	}
	return da, nil
}

func (da *DeletionAdmission) loadSourceRecordHashes(r store.Reader, col string, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	for start := 0; start < len(ids); start += 64 {
		end := min(start+64, len(ids))
		chunk := ids[start:end]
		stmt, _, err := r.Conn().Prepare(
			`SELECT source_observation_id, source_receipt_id, suppression_ref_hash
			 FROM source_records WHERE ` + col + ` IN (` + sqlPlaceholders(len(chunk)) + `)`,
		)
		if err != nil {
			return err
		}
		for i, id := range chunk {
			stmt.BindText(i+1, id)
		}
		for stmt.Step() {
			obs := stmt.ColumnText(0)
			rec := stmt.ColumnText(1)
			da.receiptToObs[rec] = obs
			if stmt.ColumnType(2) != sqlite3.NULL {
				h := stmt.ColumnText(2)
				if h != "" {
					da.obsSuppHash[obs] = h
				}
			}
		}
		if err := stmt.Err(); err != nil {
			stmt.Close()
			return err
		}
		stmt.Close()
	}
	return nil
}

// SourceRefsSuppressed reports whether any ref in refs maps to a suppressed source hash.
func (da *DeletionAdmission) SourceRefsSuppressed(refs []string) bool {
	if da == nil || (len(da.deletions) == 0 && len(da.globalSuppHashes) == 0) {
		return false
	}
	for _, ref := range refs {
		obs := ref
		if strings.HasPrefix(ref, "src:") {
			mapped, ok := da.receiptToObs[ref]
			if !ok {
				continue
			}
			obs = mapped
		}
		h, ok := da.obsSuppHash[obs]
		if !ok || h == "" {
			continue
		}
		if _, found := da.globalSuppHashes[h]; found {
			return true
		}
		for i := range da.deletions {
			if _, found := da.deletions[i].suppHashes[h]; found {
				return true
			}
		}
	}
	return false
}

// ClassifyProposal evaluates whether proposal is Clear, FixedSuppression, or HistoricalConflict.
func (da *DeletionAdmission) ClassifyProposal(proposal model.RevisionProposal, baseAtom *model.Atom) (AdmissionDecision, error) {
	if da == nil || (len(da.deletions) == 0 && len(da.globalSuppHashes) == 0) {
		return AdmissionClear, nil
	}

	// 1. Check direct reference to any forgotten target or revision.
	if proposal.TargetID != nil {
		switch proposal.TargetID.Kind {
		case model.ProposalTargetAtom:
			if _, ok := da.forgottenAtomIDs[proposal.TargetID.AtomID.String()]; ok {
				return AdmissionFixedSuppression, nil
			}
		case model.ProposalTargetProcedure:
			if _, ok := da.forgottenProcIDs[proposal.TargetID.ProcedureID.String()]; ok {
				return AdmissionFixedSuppression, nil
			}
		}
	}
	if proposal.BaseRevisionID != nil {
		b := proposal.BaseRevisionID.String()
		if _, ok := da.forgottenAtomRevs[b]; ok {
			return AdmissionFixedSuppression, nil
		}
		if _, ok := da.forgottenProcRevs[b]; ok {
			return AdmissionFixedSuppression, nil
		}
	}
	if proposalIntroducesForgottenAtomRev(proposal, baseAtom, da.forgottenAtomRevs) {
		return AdmissionFixedSuppression, nil
	}

	// 2. For root Create proposals, derive content-free ObjectDeletionGuards and compare.
	if proposal.Operation != model.ProposalOpCreate || proposal.TargetID != nil || proposal.BaseRevisionID != nil {
		return AdmissionClear, nil
	}

	var (
		family           string
		semanticKind     string
		canonicalPayload string
		scopeIdentity    string
	)
	switch proposal.Payload.Kind {
	case model.ProposalTargetAtom:
		if proposal.Payload.Atom == nil || proposal.Payload.Atom.Operation != model.ProposalOpCreate || proposal.Payload.Atom.Draft == nil {
			return AdmissionClear, nil
		}
		draft := proposal.Payload.Atom.Draft
		digest, err := draft.SemanticDigest()
		if err != nil {
			return AdmissionClear, err
		}
		skBytes, err := codec.MarshalCanonical(draft.Kind)
		if err != nil {
			return AdmissionClear, err
		}
		scBytes, err := codec.MarshalCanonical(draft.Scope)
		if err != nil {
			return AdmissionClear, err
		}
		family = "atom"
		semanticKind = string(skBytes)
		canonicalPayload = hex.EncodeToString(digest[:])
		scopeIdentity = string(scBytes)

	case model.ProposalTargetProcedure:
		if proposal.Payload.Procedure == nil || proposal.Payload.Procedure.Operation != model.ProposalOpCreate || proposal.Payload.Procedure.Draft == nil {
			return AdmissionClear, nil
		}
		draft := proposal.Payload.Procedure.Draft
		plBytes, err := codec.MarshalCanonical(draft)
		if err != nil {
			return AdmissionClear, err
		}
		skBytes, err := codec.MarshalCanonical(draft.Kind)
		if err != nil {
			return AdmissionClear, err
		}
		scBytes, err := codec.MarshalCanonical(draft.Scope)
		if err != nil {
			return AdmissionClear, err
		}
		family = "procedure"
		semanticKind = string(skBytes)
		canonicalPayload = string(plBytes)
		scopeIdentity = string(scBytes)
	default:
		return AdmissionClear, nil
	}

	var familyDeletions []deletionRecord
	for _, rec := range da.deletions {
		if rec.row.TargetKind == family {
			familyDeletions = append(familyDeletions, rec)
		}
	}
	if len(familyDeletions) == 0 {
		return AdmissionClear, nil
	}

	dummyTarget, ok := targetFromDeletionRow(familyDeletions[0].row)
	if !ok {
		return AdmissionClear, nil
	}
	guards, err := model.DeriveObjectDeletionGuards(
		dummyTarget,
		semanticKind,
		[]string{canonicalPayload},
		scopeIdentity,
		proposal.SourceCohortRefs,
	)
	if err != nil {
		return AdmissionClear, err
	}

	// Collect per-ref suppression hashes for proposal.SourceCohortRefs.
	cohortHashes, allHaveHash := da.cohortSuppressionHashes(proposal.SourceCohortRefs)

	hasConflict := false
	for _, del := range familyDeletions {
		if guards.SemanticKindHash != del.row.SemanticKindHash ||
			guards.ScopeIdentityHash != del.row.ScopeIdentityHash {
			continue
		}
		exactPayload := guards.CanonicalPayloadHash == del.row.CanonicalPayloadHash
		sameSourceGuard := guards.SourceDerivationGuardHash == del.row.SourceDerivationGuardHash
		stableSuppressed := allHaveHash && len(cohortHashes) > 0
		if stableSuppressed {
			for _, h := range cohortHashes {
				if _, ok := del.suppHashes[h]; !ok {
					stableSuppressed = false
					break
				}
			}
		}
		if exactPayload || sameSourceGuard || stableSuppressed {
			return AdmissionFixedSuppression, nil
		}
		hasConflict = true
	}
	if hasConflict {
		return AdmissionHistoricalConflict, nil
	}
	return AdmissionClear, nil
}

func (da *DeletionAdmission) cohortSuppressionHashes(refs []string) ([]string, bool) {
	if len(refs) == 0 {
		return nil, false
	}
	hashes := make([]string, 0, len(refs))
	for _, ref := range refs {
		obs := ref
		if strings.HasPrefix(ref, "src:") {
			mapped, ok := da.receiptToObs[ref]
			if !ok {
				return nil, false
			}
			obs = mapped
		}
		h, ok := da.obsSuppHash[obs]
		if !ok || h == "" {
			return nil, false
		}
		hashes = append(hashes, h)
	}
	return hashes, true
}

func targetFromDeletionRow(row store.ObjectDeletion) (model.ObjectDeletionTarget, bool) {
	switch row.TargetKind {
	case "atom":
		id, err := model.ParseAtomID(row.TargetID)
		if err != nil {
			return model.ObjectDeletionTarget{}, false
		}
		return model.ObjectDeletionTarget{Kind: model.ProposalTargetAtom, AtomID: id}, true
	case "procedure":
		id, err := model.ParseProcedureID(row.TargetID)
		if err != nil {
			return model.ObjectDeletionTarget{}, false
		}
		return model.ObjectDeletionTarget{Kind: model.ProposalTargetProcedure, ProcedureID: id}, true
	case "core_membership":
		id, err := model.ParseCoreMembershipID(row.TargetID)
		if err != nil {
			return model.ObjectDeletionTarget{}, false
		}
		return model.ObjectDeletionTarget{Kind: model.ProposalTargetCoreMembership, CoreMembershipID: id}, true
	default:
		return model.ObjectDeletionTarget{}, false
	}
}

func proposalIntroducesForgottenAtomRev(
	proposal model.RevisionProposal,
	baseAtom *model.Atom,
	forgotten map[string]struct{},
) bool {
	if len(forgotten) == 0 || proposal.Payload.Kind != model.ProposalTargetAtom || proposal.Payload.Atom == nil {
		return false
	}
	baseRefs := make(map[string]struct{})
	if baseAtom != nil {
		for _, r := range baseAtom.SupersedesRevisionRefs {
			baseRefs[r.String()] = struct{}{}
		}
		for _, r := range baseAtom.SupportsRevisionRefs {
			baseRefs[r.String()] = struct{}{}
		}
		for _, r := range baseAtom.ContradictsRevisionRefs {
			baseRefs[r.String()] = struct{}{}
		}
	}
	check := func(refs []model.RevisionID) bool {
		for _, r := range refs {
			rs := r.String()
			if _, ok := forgotten[rs]; ok {
				if _, existed := baseRefs[rs]; !existed {
					return true
				}
			}
		}
		return false
	}
	pl := proposal.Payload.Atom
	if check(pl.MergedRevisionRefs) {
		return true
	}
	if pl.Draft != nil {
		if check(pl.Draft.SupersedesRevisionRefs) || check(pl.Draft.SupportsRevisionRefs) || check(pl.Draft.ContradictsRevisionRefs) {
			return true
		}
	}
	for _, d := range pl.Drafts {
		if check(d.SupersedesRevisionRefs) || check(d.SupportsRevisionRefs) || check(d.ContradictsRevisionRefs) {
			return true
		}
	}
	return false
}

// ProposalEmitter writes proposals directly into internal/store inside a single *store.Tx,
// enforcing deletion admission, rejection suppression, exact fingerprint dedup,
// in-place pending evolution (including Deferred -> Pending wake), and ManualRequired routing.
type ProposalEmitter struct {
	Tx                *store.Tx
	DeletionAdmission *DeletionAdmission
	OccurredAtUS      int64
	AlgorithmRevision string
	EvidenceDigests   []string
}

func NewProposalEmitter(
	tx *store.Tx,
	delAdmission *DeletionAdmission,
	occurredAtUS int64,
	algorithmRevision string,
	evidenceDigests []string,
) *ProposalEmitter {
	return &ProposalEmitter{
		Tx:                tx,
		DeletionAdmission: delAdmission,
		OccurredAtUS:      occurredAtUS,
		AlgorithmRevision: algorithmRevision,
		EvidenceDigests:   slices.Clone(evidenceDigests),
	}
}

type suppressionKey struct {
	fingerprint      [32]byte
	sourceCohortHash [32]byte
	baseRevisionID   string
}

func proposalSuppressionKey(p model.RevisionProposal) suppressionKey {
	var base string
	if p.BaseRevisionID != nil {
		base = p.BaseRevisionID.String()
	}
	return suppressionKey{
		fingerprint:      p.Fingerprint,
		sourceCohortHash: p.SourceCohortHash,
		baseRevisionID:   base,
	}
}

// SubmitProposal validates, checks deletion admission + dedup/suppression, and writes a new
// ManualRequired Agent proposal (or appends evidence to an existing open exact-fingerprint match).
func (e *ProposalEmitter) SubmitProposal(
	evidenceDigests []string,
	sourceRefs []string,
	targetKind model.ProposalTargetKind,
	targetID *model.ProposalTargetID,
	baseRevisionID *model.RevisionID,
	operation model.ProposalOperation,
	payload model.ProposalPayload,
) (bool, error) {
	evRefs := sortedUniqueStrings(evidenceDigests)
	cohortRefs := sortedUniqueStrings(sourceRefs)

	// Validate target & base existence when non-Create.
	var baseAtom *model.Atom
	var baseScope *model.Scope
	if operation != model.ProposalOpCreate {
		if targetID == nil || baseRevisionID == nil {
			return false, nil
		}
		switch targetKind {
		case model.ProposalTargetAtom:
			atom, err := LoadCurrentAtom(e.Tx, targetID.AtomID)
			if err != nil {
				return false, err
			}
			if atom == nil || atom.RevisionID != *baseRevisionID || atom.LifecycleStatus != model.AtomLifecycleActive {
				return false, nil
			}
			baseAtom = atom
			s := atom.Scope
			baseScope = &s
		case model.ProposalTargetProcedure:
			proc, err := LoadCurrentProcedure(e.Tx, targetID.ProcedureID)
			if err != nil {
				return false, err
			}
			if proc == nil || proc.RevisionID != *baseRevisionID {
				return false, nil
			}
			s := proc.Draft.Scope
			baseScope = &s
		}
	}

	candidate := model.RevisionProposal{
		ProposalID:         model.NewRevisionProposalID(),
		ProposalRevisionID: model.NewRevisionID(),
		TargetKind:         targetKind,
		TargetID:           targetID,
		BaseRevisionID:     baseRevisionID,
		Operation:          operation,
		Payload:            payload,
		EvidenceRefs:       codec.NonNilSlice[string](evRefs),
		SourceCohortRefs:   codec.NonNilSlice[string](cohortRefs),
		Eligibility:        model.EligibilityManualRequired,
		Status:             model.ProposalStatusPending,
		WaitingOn:          codec.NonNilSlice[model.ProposalWaitingOn]{},
		CreatedBy:          model.ProposalCreatedByAgent,
		CreatedAtUS:        e.OccurredAtUS,
	}
	if err := candidate.Seal(); err != nil {
		return false, nil
	}
	if err := candidate.Validate(); err != nil {
		slog.Warn("proposal candidate failed domain validation", "job_kind", e.AlgorithmRevision, "target_kind", targetKind, "error", err)
		return false, nil
	}

	if e.DeletionAdmission != nil {
		decision, err := e.DeletionAdmission.ClassifyProposal(candidate, baseAtom)
		if err != nil {
			return false, err
		}
		switch decision {
		case AdmissionFixedSuppression:
			return false, nil
		case AdmissionHistoricalConflict:
			reason := "forgotten_object_historical_conflict"
			candidate.Eligibility = model.EligibilityManualRequired
			candidate.ReviewReason = &reason
			if err := candidate.Seal(); err != nil {
				return false, nil
			}
			if err := candidate.Validate(); err != nil {
				return false, nil
			}
		}
	}

	// Load current proposals of targetKind for rejection suppression & fingerprint dedup.
	existingProps, err := loadCurrentProposalsByKind(e.Tx, targetKind)
	if err != nil {
		return false, err
	}
	candKey := proposalSuppressionKey(candidate)
	for _, existing := range existingProps {
		if existing.Status == model.ProposalStatusRejected && proposalSuppressionKey(existing) == candKey {
			return false, nil
		}
	}
	for _, existing := range existingProps {
		if existing.Status == model.ProposalStatusAccepted && existing.Fingerprint == candidate.Fingerprint {
			return false, nil
		}
	}
	for _, existing := range existingProps {
		if (existing.Status == model.ProposalStatusPending ||
			existing.Status == model.ProposalStatusValidating ||
			existing.Status == model.ProposalStatusDeferred) &&
			existing.Fingerprint == candidate.Fingerprint {
			if existing.Status == model.ProposalStatusDeferred {
				return false, nil
			}
			// If all evidence_refs are already present -> NoDelta.
			allPresent := true
			for _, ref := range candidate.EvidenceRefs {
				if !slices.Contains(existing.EvidenceRefs, ref) {
					allPresent = false
					break
				}
			}
			if allPresent {
				return false, nil
			}
			// Append new evidence_refs as a validated successor revision.
			next := cloneProposal(existing)
			next.ProposalRevisionID = model.NewRevisionID()
			parent := existing.ProposalRevisionID
			next.ParentProposalRevisionID = &parent
			next.CreatedAtUS = max(e.OccurredAtUS, existing.CreatedAtUS)
			next.EvidenceRefs = codec.NonNilSlice[string](MergeBoundedRefs(existing.EvidenceRefs, candidate.EvidenceRefs, MaxDomainRefs))
			if err := existing.ValidateSuccessor(next); err != nil {
				return false, nil
			}
			row, err := StoreProposalFromModelWithScope(next, baseScope, e.OccurredAtUS)
			if err != nil {
				return false, err
			}
			if err := e.Tx.UpsertProposal(row); err != nil {
				return false, err
			}
			return true, nil
		}
	}

	row, err := StoreProposalFromModelWithScope(candidate, baseScope, e.OccurredAtUS)
	if err != nil {
		return false, err
	}
	if err := e.Tx.UpsertProposal(row); err != nil {
		return false, err
	}
	return true, nil
}

// EmitPendingSuccessor evolves an Agent Pending|Validating|Deferred proposal in-place
// (waking Deferred -> Pending) and persists the new revision via tx.UpsertProposal.
func (e *ProposalEmitter) EmitPendingSuccessor(
	proposalID model.RevisionProposalID,
	updatedPayload *model.ProposalPayload,
	evidenceDigests []string,
	newSourceRefs []string,
) (*model.RevisionID, error) {
	existing, err := LoadCurrentProposal(e.Tx, proposalID)
	if err != nil {
		return nil, err
	}
	if existing == nil {
		return nil, nil
	}
	next, ok := BuildPendingReconcileSuccessor(
		*existing,
		updatedPayload,
		evidenceDigests,
		newSourceRefs,
		e.OccurredAtUS,
		e.AlgorithmRevision,
	)
	if !ok {
		return nil, nil
	}

	var baseAtom *model.Atom
	if next.BaseRevisionID != nil && next.TargetKind == model.ProposalTargetAtom {
		baseAtom, err = LoadAtomByRevision(e.Tx, *next.BaseRevisionID)
		if err != nil {
			return nil, err
		}
	}
	if e.DeletionAdmission != nil {
		decision, err := e.DeletionAdmission.ClassifyProposal(next, baseAtom)
		if err != nil {
			return nil, nil
		}
		switch decision {
		case AdmissionFixedSuppression:
			return nil, nil
		case AdmissionHistoricalConflict:
			next.Eligibility = model.EligibilityManualRequired
		}
	}

	row, err := StoreProposalFromModel(next, e.OccurredAtUS)
	if err != nil {
		return nil, err
	}
	if err := e.Tx.UpsertProposal(row); err != nil {
		return nil, err
	}
	revID := next.ProposalRevisionID
	return &revID, nil
}

// BuildPendingReconcileSuccessor builds a validated in-place successor for an open or
// deferred Agent proposal, waking Deferred -> Pending, merging evidence & source cohort refs,
// and recomputing SourceCohortHash + Fingerprint.
func BuildPendingReconcileSuccessor(
	existing model.RevisionProposal,
	updatedPayload *model.ProposalPayload,
	evidenceDigests []string,
	newSourceRefs []string,
	occurredAtUS int64,
	reviewReason string,
) (model.RevisionProposal, bool) {
	if (existing.Status != model.ProposalStatusPending &&
		existing.Status != model.ProposalStatusValidating &&
		existing.Status != model.ProposalStatusDeferred) ||
		existing.CreatedBy != model.ProposalCreatedByAgent ||
		occurredAtUS < existing.CreatedAtUS {
		return model.RevisionProposal{}, false
	}

	next := cloneProposal(existing)
	next.ProposalRevisionID = model.NewRevisionID()
	parent := existing.ProposalRevisionID
	next.ParentProposalRevisionID = &parent
	if existing.Status == model.ProposalStatusDeferred {
		next.Status = model.ProposalStatusPending
		next.WaitingOn = codec.NonNilSlice[model.ProposalWaitingOn]{}
		next.ReviewedAtUS = nil
	}
	next.CreatedAtUS = occurredAtUS
	next.Eligibility = model.EligibilityManualRequired
	reasonCopy := reviewReason
	next.ReviewReason = &reasonCopy
	next.EvidenceRefs = codec.NonNilSlice[string](
		MergeBoundedRefs(existing.EvidenceRefs, evidenceDigests, MaxDomainRefs),
	)

	if len(newSourceRefs) > 0 || updatedPayload != nil {
		cohortCap := MaxDomainRefs
		if reviewReason != llm.JobKindDeepDream {
			cohortCap = clampInt(len(existing.SourceCohortRefs), MaxProposalSourceRefs, MaxDomainRefs)
		}
		next.SourceCohortRefs = codec.NonNilSlice[string](
			MergeBoundedRefs(existing.SourceCohortRefs, newSourceRefs, cohortCap),
		)
	}

	if updatedPayload != nil {
		oldRefs, ok := payloadEvidenceRefs(existing.Payload)
		if !ok {
			return model.RevisionProposal{}, false
		}
		pl := cloneProposalPayload(*updatedPayload)
		newRefsPtr := payloadEvidenceRefsPtr(&pl)
		if newRefsPtr == nil {
			return model.RevisionProposal{}, false
		}
		refCap := MaxDomainRefs
		if reviewReason != llm.JobKindDeepDream {
			refCap = clampInt(len(oldRefs), MaxProposalSourceRefs, MaxDomainRefs)
		}
		*newRefsPtr = codec.NonNilSlice[string](MergeBoundedRefs(oldRefs, *newRefsPtr, refCap))
		next.Payload = pl
	}

	if err := next.Seal(); err != nil {
		return model.RevisionProposal{}, false
	}
	if err := existing.ValidateSuccessor(next); err != nil {
		return model.RevisionProposal{}, false
	}
	return next, true
}

func payloadEvidenceRefs(p model.ProposalPayload) ([]string, bool) {
	switch p.Kind {
	case model.ProposalTargetAtom:
		if p.Atom != nil && (p.Atom.Operation == model.ProposalOpCreate || p.Atom.Operation == model.ProposalOpReplace) && p.Atom.Draft != nil {
			return p.Atom.Draft.EvidenceRefs, true
		}
	case model.ProposalTargetProcedure:
		if p.Procedure != nil && p.Procedure.Draft != nil {
			return p.Procedure.Draft.EvidenceRefs, true
		}
	}
	return nil, false
}

func payloadEvidenceRefsPtr(p *model.ProposalPayload) *codec.NonNilSlice[string] {
	switch p.Kind {
	case model.ProposalTargetAtom:
		if p.Atom != nil && (p.Atom.Operation == model.ProposalOpCreate || p.Atom.Operation == model.ProposalOpReplace) && p.Atom.Draft != nil {
			return &p.Atom.Draft.EvidenceRefs
		}
	case model.ProposalTargetProcedure:
		if p.Procedure != nil && (p.Procedure.Operation == model.ProposalOpCreate || p.Procedure.Operation == model.ProposalOpReplace || p.Procedure.Operation == model.ProposalOpMerge) && p.Procedure.Draft != nil {
			return &p.Procedure.Draft.EvidenceRefs
		}
	}
	return nil
}

// StoreProposalFromModel converts a validated model.RevisionProposal into a store.Proposal row.
func StoreProposalFromModel(p model.RevisionProposal, occurredAtUS int64) (store.Proposal, error) {
	return StoreProposalFromModelWithScope(p, nil, occurredAtUS)
}

// StoreProposalFromModelWithScope converts a validated model.RevisionProposal into a store.Proposal row,
// using fallbackScope for payload variants (such as Deprecate) that do not embed a Draft.
func StoreProposalFromModelWithScope(p model.RevisionProposal, fallbackScope *model.Scope, occurredAtUS int64) (store.Proposal, error) {
	payloadBytes, err := codec.MarshalCanonical(p)
	if err != nil {
		return store.Proposal{}, err
	}
	var targetID *string
	if p.TargetID != nil {
		s := p.TargetID.String()
		targetID = &s
	}
	var baseRev *string
	if p.BaseRevisionID != nil {
		s := p.BaseRevisionID.String()
		baseRev = &s
	}
	var accAuth *string
	if p.Acceptance != nil {
		s := string(p.Acceptance.AuthorityBasis.Kind)
		accAuth = &s
	}
	scopeKind, repoID, wtID, taskID := extractProposalScopeCols(p, fallbackScope)

	return store.Proposal{
		ProposalRevisionID:  p.ProposalRevisionID.String(),
		ProposalID:          p.ProposalID.String(),
		IsCurrent:           true,
		TargetKind:          string(p.TargetKind),
		TargetID:            targetID,
		BaseRevisionID:      baseRev,
		Operation:           string(p.Operation),
		Status:              string(p.Status),
		CreatedBy:           string(p.CreatedBy),
		AcceptanceAuthority: accAuth,
		ReviewReason:        p.ReviewReason,
		ScopeKind:           scopeKind,
		RepositoryID:        repoID,
		WorktreeID:          wtID,
		TaskID:              taskID,
		CreatedAtUS:         p.CreatedAtUS,
		OccurredAtUS:        occurredAtUS,
		IngestedAtUS:        occurredAtUS,
		PayloadJSON:         string(payloadBytes),
	}, nil
}

func extractProposalScopeCols(p model.RevisionProposal, fallback *model.Scope) (scopeKind, repoID, wtID, taskID *string) {
	var scope *model.Scope
	switch p.Payload.Kind {
	case model.ProposalTargetAtom:
		if p.Payload.Atom != nil && p.Payload.Atom.Draft != nil {
			s := p.Payload.Atom.Draft.Scope
			scope = &s
		}
	case model.ProposalTargetProcedure:
		if p.Payload.Procedure != nil && p.Payload.Procedure.Draft != nil {
			s := p.Payload.Procedure.Draft.Scope
			scope = &s
		}
	case model.ProposalTargetCoreMembership:
		if p.Payload.CoreMembership != nil {
			s := p.Payload.CoreMembership.ScopeIdentity.AsScope()
			scope = &s
		}
	}
	if scope == nil {
		scope = fallback
	}
	if scope == nil {
		return nil, nil, nil, nil
	}
	sk := string(scope.Kind)
	scopeKind = &sk
	if scope.RepositoryID != "" {
		r := scope.RepositoryID.String()
		repoID = &r
	}
	if scope.WorktreeID != "" {
		w := scope.WorktreeID.String()
		wtID = &w
	}
	if scope.TaskID != "" {
		t := scope.TaskID.String()
		taskID = &t
	}
	return scopeKind, repoID, wtID, taskID
}

// LoadCurrentProposal fetches the current revision of proposalID from proposals.
func LoadCurrentProposal(r store.Reader, proposalID model.RevisionProposalID) (*model.RevisionProposal, error) {
	stmt, _, err := r.Conn().Prepare(`SELECT payload_json FROM proposals WHERE proposal_id = ? AND is_current = 1`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, proposalID.String())
	if !stmt.Step() {
		return nil, stmt.Err()
	}
	var p model.RevisionProposal
	if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &p); err != nil {
		return nil, err
	}
	return &p, nil
}

func loadCurrentProposalsByKind(r store.Reader, kind model.ProposalTargetKind) ([]model.RevisionProposal, error) {
	stmt, _, err := r.Conn().Prepare(`SELECT payload_json FROM proposals WHERE is_current = 1 AND target_kind = ?`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, string(kind))
	out := make([]model.RevisionProposal, 0)
	for stmt.Step() {
		var p model.RevisionProposal
		if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &p); err != nil {
			continue
		}
		out = append(out, p)
	}
	return out, stmt.Err()
}

// LoadCurrentAtom fetches the current revision of atomID from atoms.
func LoadCurrentAtom(r store.Reader, atomID model.AtomID) (*model.Atom, error) {
	stmt, _, err := r.Conn().Prepare(`SELECT payload_json FROM atoms WHERE atom_id = ? AND is_current = 1`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, atomID.String())
	if !stmt.Step() {
		return nil, stmt.Err()
	}
	var a model.Atom
	if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &a); err != nil {
		return nil, err
	}
	return &a, nil
}

// LoadAtomByRevision fetches a specific atom revision by revision_id.
func LoadAtomByRevision(r store.Reader, revID model.RevisionID) (*model.Atom, error) {
	stmt, _, err := r.Conn().Prepare(`SELECT payload_json FROM atoms WHERE revision_id = ?`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, revID.String())
	if !stmt.Step() {
		return nil, stmt.Err()
	}
	var a model.Atom
	if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &a); err != nil {
		return nil, err
	}
	return &a, nil
}

// LoadCurrentProcedure fetches the current revision of procedureID from procedures.
func LoadCurrentProcedure(r store.Reader, procID model.ProcedureID) (*model.ProcedureRevision, error) {
	stmt, _, err := r.Conn().Prepare(`SELECT payload_json FROM procedures WHERE procedure_id = ? AND is_current = 1`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, procID.String())
	if !stmt.Step() {
		return nil, stmt.Err()
	}
	var p model.ProcedureRevision
	if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &p); err != nil {
		return nil, err
	}
	return &p, nil
}

func cloneProposal(p model.RevisionProposal) model.RevisionProposal {
	out := p
	if p.ParentProposalRevisionID != nil {
		v := *p.ParentProposalRevisionID
		out.ParentProposalRevisionID = &v
	}
	if p.TargetID != nil {
		v := *p.TargetID
		out.TargetID = &v
	}
	if p.BaseRevisionID != nil {
		v := *p.BaseRevisionID
		out.BaseRevisionID = &v
	}
	out.Payload = cloneProposalPayload(p.Payload)
	out.EvidenceRefs = nonNilClone(p.EvidenceRefs)
	out.SourceCohortRefs = nonNilClone(p.SourceCohortRefs)
	out.WaitingOn = nonNilClone(p.WaitingOn)
	if p.ReviewReason != nil {
		v := *p.ReviewReason
		out.ReviewReason = &v
	}
	if p.ReviewedAtUS != nil {
		v := *p.ReviewedAtUS
		out.ReviewedAtUS = &v
	}
	return out
}

func cloneProposalPayload(p model.ProposalPayload) model.ProposalPayload {
	out := model.ProposalPayload{Kind: p.Kind}
	switch p.Kind {
	case model.ProposalTargetAtom:
		if p.Atom != nil {
			cp := *p.Atom
			if p.Atom.Draft != nil {
				d := CloneAtomDraft(*p.Atom.Draft)
				cp.Draft = &d
			}
			cp.MergedRevisionRefs = nonNilClone(p.Atom.MergedRevisionRefs)
			if len(p.Atom.Drafts) > 0 {
				cp.Drafts = make(codec.NonNilSlice[model.AtomDraft], len(p.Atom.Drafts))
				for i, d := range p.Atom.Drafts {
					cp.Drafts[i] = CloneAtomDraft(d)
				}
			}
			out.Atom = &cp
		}
	case model.ProposalTargetProcedure:
		if p.Procedure != nil {
			cp := *p.Procedure
			if p.Procedure.Draft != nil {
				d := CloneProcedureDraft(*p.Procedure.Draft)
				cp.Draft = &d
			}
			cp.MergedRevisionRefs = nonNilClone(p.Procedure.MergedRevisionRefs)
			out.Procedure = &cp
		}
	case model.ProposalTargetCoreMembership:
		if p.CoreMembership != nil {
			cp := *p.CoreMembership
			out.CoreMembership = &cp
		}
	}
	return out
}

// CloneProcedureDraft returns a deep copy of ProcedureDraft so patch mutations never alias slices.
func CloneProcedureDraft(d model.ProcedureDraft) model.ProcedureDraft {
	out := d
	out.When = model.ProcedureWhen{
		Goals:    nonNilClone(d.When.Goals),
		Targets:  nonNilClone(d.When.Targets),
		Signals:  nonNilClone(d.When.Signals),
		Stage:    d.When.Stage,
		Requires: nonNilClone(d.When.Requires),
		Excludes: nonNilClone(d.When.Excludes),
	}
	out.ApplicabilityExpr = cloneConstraintExpr(d.ApplicabilityExpr)
	out.AvoidExpr = cloneConstraintExpr(d.AvoidExpr)
	out.CompletionExpr = cloneConstraintExpr(d.CompletionExpr)
	branches := make(codec.NonNilSlice[model.ProcedureBranch], len(d.Actions.Branches))
	for i, b := range d.Actions.Branches {
		branches[i] = model.ProcedureBranch{
			Label:     b.Label,
			Condition: cloneConstraintExpr(b.Condition),
			Stages:    nonNilClone(b.Stages),
		}
	}
	out.Actions = model.ProcedureActions{
		Stages:   nonNilClone(d.Actions.Stages),
		Branches: branches,
		Avoid:    nonNilClone(d.Actions.Avoid),
	}
	out.Done = model.ProcedureDone{
		Success: nonNilClone(d.Done.Success),
		Abort:   nonNilClone(d.Done.Abort),
		Verify:  nonNilClone(d.Done.Verify),
	}
	out.Pitfalls = nonNilClone(d.Pitfalls)
	out.EvidenceRefs = nonNilClone(d.EvidenceRefs)
	out.SupportRevisionRefs = nonNilClone(d.SupportRevisionRefs)
	return out
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
