package extract

import (
	"encoding/json"
	"log/slog"
	"slices"
	"strings"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/memory/llm"
	"evertrace/memory/pipeline/textguard"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
)

type AdmissionDecision uint8

const (
	AdmissionClear AdmissionDecision = iota
	AdmissionFixedSuppression
	AdmissionHistoricalConflict
)

type DeletionGuardSpec struct {
	TargetKind                string
	SemanticKindHash          string
	CanonicalPayloadHash      string
	ScopeIdentityHash         string
	SourceDerivationGuardHash string
}

func MatchDeletionGuards(
	family string,
	guards model.ObjectDeletionGuards,
	extraSourceGuardHash string,
	deletions []DeletionGuardSpec,
	extraFixed func(idx int) bool,
) AdmissionDecision {
	hasConflict := false
	for i, del := range deletions {
		if del.TargetKind != family {
			continue
		}
		if guards.SemanticKindHash != del.SemanticKindHash ||
			guards.ScopeIdentityHash != del.ScopeIdentityHash {
			continue
		}
		if guards.CanonicalPayloadHash == del.CanonicalPayloadHash ||
			guards.SourceDerivationGuardHash == del.SourceDerivationGuardHash ||
			(extraSourceGuardHash != "" && extraSourceGuardHash == del.SourceDerivationGuardHash) ||
			(extraFixed != nil && extraFixed(i)) {
			return AdmissionFixedSuppression
		}
		hasConflict = true
	}
	if hasConflict {
		return AdmissionHistoricalConflict
	}
	return AdmissionClear
}

func MatchesObjectDeletionGuards(
	family string,
	guards model.ObjectDeletionGuards,
	hasCohort bool,
	deletions []DeletionGuardSpec,
) bool {
	for _, del := range deletions {
		if del.TargetKind != family {
			continue
		}
		if guards.SemanticKindHash != del.SemanticKindHash ||
			guards.ScopeIdentityHash != del.ScopeIdentityHash {
			continue
		}
		if guards.CanonicalPayloadHash == del.CanonicalPayloadHash {
			return true
		}
		if hasCohort && guards.SourceDerivationGuardHash == del.SourceDerivationGuardHash {
			return true
		}
	}
	return false
}

func ProposalHasDeletedRevisionRef(proposal model.RevisionProposal, isDeleted func(model.RevisionID) bool) bool {
	if proposal.Payload.Kind == model.ProposalTargetAtom && proposal.Payload.Atom != nil {
		pl := proposal.Payload.Atom
		for _, rev := range pl.MergedRevisionRefs {
			if isDeleted(rev) {
				return true
			}
		}
		if pl.Draft != nil {
			for _, rev := range slices.Concat(
				pl.Draft.SupersedesRevisionRefs,
				pl.Draft.SupportsRevisionRefs,
				pl.Draft.ContradictsRevisionRefs,
				pl.Draft.Value.CriticalRevisionRefs,
			) {
				if isDeleted(rev) {
					return true
				}
			}
		}
	}
	if proposal.Payload.Kind == model.ProposalTargetProcedure && proposal.Payload.Procedure != nil {
		pl := proposal.Payload.Procedure
		for _, rev := range pl.MergedRevisionRefs {
			if isDeleted(rev) {
				return true
			}
		}
		if pl.Draft != nil {
			for _, rev := range pl.Draft.SupportRevisionRefs {
				if isDeleted(rev) {
					return true
				}
			}
		}
	}
	return false
}

func BuildValidatedProcedureDraft(
	scope model.Scope,
	content llm.ProviderProcedureContent,
	evidenceRefs []string,
	supportRevisionRefs []model.RevisionID,
) (model.ProcedureDraft, bool) {
	if content.StageAlignment != nil {
		return model.ProcedureDraft{}, false
	}
	supportRevs := codec.NonNilSlice[model.RevisionID]{}
	if len(supportRevisionRefs) > 0 {
		supportRevs = codec.NonNilSlice[model.RevisionID](slices.Clone(supportRevisionRefs))
	}
	draft := model.ProcedureDraft{
		Scope:               scope,
		Title:               content.Title,
		Summary:             content.Summary,
		Kind:                content.ProcedureKind,
		When:                content.When,
		ConditionIRVersion:  1,
		ApplicabilityExpr:   content.ApplicabilityExpr,
		AvoidExpr:           content.AvoidExpr,
		CompletionExpr:      content.CompletionExpr,
		StageAlignment:      nil,
		Actions:             content.Actions,
		Done:                content.Done,
		Pitfalls:            codec.NonNilSlice[string](slices.Clone(content.Pitfalls)),
		EvidenceRefs:        codec.NonNilSlice[string](SortedUniqueStrings(evidenceRefs)),
		SupportRevisionRefs: supportRevs,
	}
	textguard.NormalizeProcedureDraft(&draft)
	if !textguard.ValidateProcedureContentQuality(draft) {
		return model.ProcedureDraft{}, false
	}
	if err := draft.Validate(); err != nil {
		return model.ProcedureDraft{}, false
	}
	return draft, true
}

type deletionRecord struct {
	row            store.ObjectDeletion
	exactRevisions map[string]struct{}
	suppHashes     map[string]struct{}
}

type DeletionAdmission struct {
	deletions         []deletionRecord
	guardSpecs        []DeletionGuardSpec
	globalSuppHashes  map[string]struct{}
	obsSuppHash       map[string]string
	receiptToObs      map[string]string
	forgottenAtomIDs  map[string]struct{}
	forgottenAtomRevs map[string]struct{}
	forgottenProcIDs  map[string]struct{}
	forgottenProcRevs map[string]struct{}
}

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

	if err := sqlite.ForEach(r.Conn(), `
		SELECT target_kind, target_id, phase, deletion_generation, purge_job_id, purge_job_audit_ref,
		       semantic_kind_hash, canonical_payload_hash, scope_identity_hash, source_derivation_guard_hash,
		       exact_revision_ids_json, recorded_at_us, updated_seq, payload_json
		FROM object_deletions
	`, func(delStmt *sqlite3.Stmt) error {
		rec := store.ObjectDeletion{
			TargetKind:                delStmt.ColumnText(0),
			TargetID:                  delStmt.ColumnText(1),
			Phase:                     delStmt.ColumnText(2),
			DeletionGeneration:        delStmt.ColumnInt64(3),
			PurgeJobID:                delStmt.ColumnText(4),
			PurgeJobAuditRef:          sqlite.ScanNullText(delStmt, 5),
			SemanticKindHash:          delStmt.ColumnText(6),
			CanonicalPayloadHash:      delStmt.ColumnText(7),
			ScopeIdentityHash:         delStmt.ColumnText(8),
			SourceDerivationGuardHash: delStmt.ColumnText(9),
			ExactRevisionIDsJSON:      delStmt.ColumnText(10),
			RecordedAtUS:              delStmt.ColumnInt64(11),
			UpdatedSeq:                delStmt.ColumnInt64(12),
			PayloadJSON:               delStmt.ColumnText(13),
		}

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
		da.guardSpecs = append(da.guardSpecs, DeletionGuardSpec{
			TargetKind:                rec.TargetKind,
			SemanticKindHash:          rec.SemanticKindHash,
			CanonicalPayloadHash:      rec.CanonicalPayloadHash,
			ScopeIdentityHash:         rec.ScopeIdentityHash,
			SourceDerivationGuardHash: rec.SourceDerivationGuardHash,
		})
		return nil
	}); err != nil {
		return nil, err
	}

	suppByTarget := make(map[string]map[string]struct{})
	if err := sqlite.ForEach(r.Conn(), `SELECT ref_hash, target_kind, target_id FROM suppression_hashes`, func(shStmt *sqlite3.Stmt) error {
		h := shStmt.ColumnText(0)
		da.globalSuppHashes[h] = struct{}{}
		key := shStmt.ColumnText(1) + "\x00" + shStmt.ColumnText(2)
		if suppByTarget[key] == nil {
			suppByTarget[key] = make(map[string]struct{})
		}
		suppByTarget[key][h] = struct{}{}
		return nil
	}); err != nil {
		return nil, err
	}

	for i := range da.deletions {
		key := da.deletions[i].row.TargetKind + "\x00" + da.deletions[i].row.TargetID
		for h := range suppByTarget[key] {
			da.deletions[i].suppHashes[h] = struct{}{}
		}
	}

	if len(da.deletions) == 0 && len(da.globalSuppHashes) == 0 {
		return da, nil
	}

	obsIDs := make([]string, 0, len(candidateRefs))
	recIDs := make([]string, 0)
	for _, ref := range candidateRefs {
		if strings.HasPrefix(ref, "obs:") {
			obsIDs = append(obsIDs, ref)
		} else if strings.HasPrefix(ref, "src:") {
			recIDs = append(recIDs, ref)
		}
	}
	if err := da.loadSourceRecordHashes(r, "source_observation_id", SortedUniqueStrings(obsIDs)); err != nil {
		return nil, err
	}
	if err := da.loadSourceRecordHashes(r, "source_receipt_id", SortedUniqueStrings(recIDs)); err != nil {
		return nil, err
	}
	return da, nil
}

func (da *DeletionAdmission) loadSourceRecordHashes(r store.Reader, col string, ids []string) error {
	for start := 0; start < len(ids); start += 64 {
		chunk := ids[start:min(start+64, len(ids))]
		if err := sqlite.ForEach(r.Conn(),
			`SELECT source_observation_id, source_receipt_id, suppression_ref_hash
			 FROM source_records WHERE `+col+` IN (`+sqlite.Placeholders(len(chunk))+`)`,
			func(stmt *sqlite3.Stmt) error {
				obs := stmt.ColumnText(0)
				da.receiptToObs[stmt.ColumnText(1)] = obs
				if h := sqlite.ScanNullText(stmt, 2); h != nil && *h != "" {
					da.obsSuppHash[obs] = *h
				}
				return nil
			},
			StringsToAny(chunk)...,
		); err != nil {
			return err
		}
	}
	return nil
}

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

func (da *DeletionAdmission) ClassifyProposal(proposal model.RevisionProposal, baseAtom *model.Atom) (AdmissionDecision, error) {
	if da == nil || (len(da.deletions) == 0 && len(da.globalSuppHashes) == 0) {
		return AdmissionClear, nil
	}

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

	family, guards, ok, err := model.DeriveProposalDeletionGuards(proposal)
	if err != nil {
		return AdmissionClear, err
	}
	if !ok {
		return AdmissionClear, nil
	}

	cohortHashes, allHaveHash := da.cohortSuppressionHashes(proposal.SourceCohortRefs)
	return MatchDeletionGuards(family, guards, "", da.guardSpecs, func(idx int) bool {
		if !allHaveHash || len(cohortHashes) == 0 {
			return false
		}
		for _, h := range cohortHashes {
			if _, ok := da.deletions[idx].suppHashes[h]; !ok {
				return false
			}
		}
		return true
	}), nil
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

func (e *ProposalEmitter) SubmitProposal(
	evidenceDigests []string,
	sourceRefs []string,
	targetKind model.ProposalTargetKind,
	targetID *model.ProposalTargetID,
	baseRevisionID *model.RevisionID,
	operation model.ProposalOperation,
	payload model.ProposalPayload,
) (bool, error) {
	evRefs := SortedUniqueStrings(evidenceDigests)
	cohortRefs := SortedUniqueStrings(sourceRefs)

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
		if e.DeletionAdmission.SourceRefsSuppressed(cohortRefs) {
			return false, nil
		}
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

	existingProps, err := loadCurrentProposalsByKind(e.Tx, targetKind)
	if err != nil {
		return false, err
	}
	candKey := candidate.SuppressionKey()
	for _, existing := range existingProps {
		if existing.Status == model.ProposalStatusRejected && existing.SuppressionKey() == candKey {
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
			next := cloneProposal(existing)
			next.ProposalRevisionID = model.NewRevisionID()
			parent := existing.ProposalRevisionID
			next.ParentProposalRevisionID = &parent
			next.CreatedAtUS = max(e.OccurredAtUS, existing.CreatedAtUS)
			next.EvidenceRefs = codec.NonNilSlice[string](MergeBoundedRefs(existing.EvidenceRefs, candidate.EvidenceRefs, MaxDomainRefs))
			if err := existing.ValidateSuccessor(next); err != nil {
				return false, nil
			}
			row, err := store.ProposalRowFromModel(next, baseScope, true, e.OccurredAtUS)
			if err != nil {
				return false, err
			}
			if err := e.Tx.UpsertProposal(row); err != nil {
				return false, err
			}
			return true, nil
		}
	}

	row, err := store.ProposalRowFromModel(candidate, baseScope, true, e.OccurredAtUS)
	if err != nil {
		return false, err
	}
	if err := e.Tx.UpsertProposal(row); err != nil {
		return false, err
	}
	return true, nil
}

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
		if e.DeletionAdmission.SourceRefsSuppressed(next.SourceCohortRefs) {
			return nil, nil
		}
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

	row, err := store.ProposalRowFromModel(next, nil, true, e.OccurredAtUS)
	if err != nil {
		return nil, err
	}
	if err := e.Tx.UpsertProposal(row); err != nil {
		return nil, err
	}
	revID := next.ProposalRevisionID
	return &revID, nil
}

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

	isDeepDream := reviewReason == llm.JobKindDeepDream || strings.HasPrefix(reviewReason, llm.JobKindDeepDream+":")
	if len(newSourceRefs) > 0 || updatedPayload != nil {
		cohortCap := MaxDomainRefs
		if !isDeepDream {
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
		pl := updatedPayload.Clone()
		newRefsPtr := payloadEvidenceRefsPtr(&pl)
		if newRefsPtr == nil {
			return model.RevisionProposal{}, false
		}
		refCap := MaxDomainRefs
		if !isDeepDream {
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
		if p.Procedure != nil && p.Procedure.Draft != nil &&
			(p.Procedure.Operation == model.ProposalOpCreate ||
				p.Procedure.Operation == model.ProposalOpReplace ||
				p.Procedure.Operation == model.ProposalOpMerge) {
			return &p.Procedure.Draft.EvidenceRefs
		}
	}
	return nil
}

func LoadCurrentProposal(r store.Reader, proposalID model.RevisionProposalID) (*model.RevisionProposal, error) {
	return loadJSONOne[model.RevisionProposal](r,
		`SELECT payload_json FROM proposals WHERE proposal_id = ? AND is_current = 1`,
		proposalID.String(),
	)
}

func loadCurrentProposalsByKind(r store.Reader, kind model.ProposalTargetKind) ([]model.RevisionProposal, error) {
	return loadJSONRows[model.RevisionProposal](r,
		`SELECT payload_json FROM proposals WHERE is_current = 1 AND target_kind = ?`,
		string(kind),
	)
}

func LoadCurrentAtom(r store.Reader, atomID model.AtomID) (*model.Atom, error) {
	return loadJSONOne[model.Atom](r,
		`SELECT payload_json FROM atoms WHERE atom_id = ? AND is_current = 1`,
		atomID.String(),
	)
}

func LoadAtomByRevision(r store.Reader, revID model.RevisionID) (*model.Atom, error) {
	return loadJSONOne[model.Atom](r,
		`SELECT payload_json FROM atoms WHERE revision_id = ?`,
		revID.String(),
	)
}

func LoadCurrentProcedure(r store.Reader, procID model.ProcedureID) (*model.ProcedureRevision, error) {
	return loadJSONOne[model.ProcedureRevision](r,
		`SELECT payload_json FROM procedures WHERE procedure_id = ? AND is_current = 1`,
		procID.String(),
	)
}

func cloneProposal(p model.RevisionProposal) model.RevisionProposal {
	out := p
	out.ParentProposalRevisionID = clonePtr(p.ParentProposalRevisionID)
	out.TargetID = clonePtr(p.TargetID)
	out.BaseRevisionID = clonePtr(p.BaseRevisionID)
	out.Payload = p.Payload.Clone()
	out.EvidenceRefs = nonNilClone(p.EvidenceRefs)
	out.SourceCohortRefs = nonNilClone(p.SourceCohortRefs)
	out.WaitingOn = nonNilClone(p.WaitingOn)
	out.ReviewReason = clonePtr(p.ReviewReason)
	out.ReviewedAtUS = clonePtr(p.ReviewedAtUS)
	return out
}

func clampInt(v, lo, hi int) int { return min(max(v, lo), hi) }
