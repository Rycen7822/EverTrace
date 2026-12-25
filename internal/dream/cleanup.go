package dream

import (
	"encoding/json"
	"log/slog"
	"slices"
	"sort"
	"strings"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/store"
	"evertrace/internal/textguard"
)

type preparedCleanupCall struct {
	Cluster pendingCluster
	Input   llm.DeepDreamCleanupInput
	ObsRefs []string
}

// dreamMutation represents an ordered write to be applied inside the single
// atomic SQLite commit transaction. Ordering is preserved strictly so that
// Accepted RevisionProposal ALWAYS precedes AtomRecorded!
type dreamMutationKind uint8

const (
	mutationProposal dreamMutationKind = iota
	mutationAtom
)

type dreamMutation struct {
	Kind     dreamMutationKind
	Proposal *model.RevisionProposal
	Atom     *model.Atom
}

type cleanupApplyCtx struct {
	Snap         *repoSnapshot
	Job          store.Job
	Dreaming     config.DreamingConfig
	RepoID       model.RepositoryID
	OccurredAtUS int64
}

type cleanupRunState struct {
	AcceptedAtoms    []model.Atom
	IgnoredProposals []ProposalRevRef
	RevivedProposals []ProposalRevRef
	NegativePairs    []NegativePair
}

func pendingMemberToPrompt(snap *repoSnapshot, m pendingMember) llm.DeepDreamPendingProposalItem {
	p := m.Proposal
	recurrence := snap.ProposalRecurrenceCount(p.ProposalID.String())
	if len(m.RecurredDigestRefs) > 0 && recurrence < 0xFFFF {
		recurrence++
	}

	var targetKind, title, text string
	var predicate *string
	var proc *llm.ProviderProcedureContent

	switch p.Payload.Kind {
	case model.ProposalTargetAtom:
		targetKind = "atom"
		if p.Payload.Atom != nil {
			pl := p.Payload.Atom
			switch pl.Operation {
			case model.ProposalOpCreate, model.ProposalOpReplace, model.ProposalOpMerge, model.ProposalOpReclassify:
				if pl.Draft != nil {
					title = pl.Draft.Value.Subject
					pred := pl.Draft.Value.Predicate
					predicate = &pred
					text = pl.Draft.Value.Text
				}
			case model.ProposalOpDeprecate:
				title = "deprecate"
				text = pl.Reason
			case model.ProposalOpSplit:
				title = "split"
			}
		}
	case model.ProposalTargetProcedure:
		targetKind = "procedure"
		if p.Payload.Procedure != nil {
			pl := p.Payload.Procedure
			if pl.Draft != nil {
				title = pl.Draft.Title
				text = pl.Draft.Summary
				pc := procedureContentFromDraft(*pl.Draft)
				proc = &pc
			} else {
				title = "deprecate"
				text = pl.Reason
			}
		}
	}

	return llm.DeepDreamPendingProposalItem{
		ProposalID:        p.ProposalID.String(),
		TargetKind:        targetKind,
		Operation:         strings.ToLower(string(p.Operation)),
		Scope:             m.Scope.label(),
		Kind:              m.KindLabel,
		Title:             title,
		Predicate:         predicate,
		Text:              text,
		Procedure:         proc,
		EvidenceRefs:      append([]string{}, p.EvidenceRefs...),
		SourceCohortRefs:  append([]string{}, p.SourceCohortRefs...),
		CreatedAtUS:       p.CreatedAtUS,
		PreviouslyAudited: m.AuditedUnchanged,
		RecurrenceCount:   recurrence,
	}
}

func prepareCleanupCall(snap *repoSnapshot, cluster pendingCluster, autoAcceptAllowed bool) preparedCleanupCall {
	clusterFeatures := make(map[string]struct{})
	citedRefs := make(map[string]struct{})
	for _, m := range cluster.Members {
		for k := range m.Features {
			clusterFeatures[k] = struct{}{}
		}
		for r := range m.Refs {
			citedRefs[r] = struct{}{}
		}
		for _, r := range proposalAllCitedRefs(m.Proposal) {
			citedRefs[r] = struct{}{}
		}
		for _, r := range m.RecurredDigestRefs {
			citedRefs[r] = struct{}{}
		}
	}

	digests, snippets, obsRefs := collectGroundedDigestsAndSnippets(snap, citedRefs, clusterFeatures, snap.RepoID)

	targetKindStr := "atom"
	if cluster.TargetKind == model.ProposalTargetProcedure {
		targetKindStr = "procedure"
	}

	type scoredActive struct {
		sim       float64
		createdAt int64
		item      llm.DeepDreamActiveContextItem
		citedRefs []string
	}
	var relatedScored []scoredActive
	switch cluster.TargetKind {
	case model.ProposalTargetAtom:
		for _, atom := range snap.Atoms {
			if atom.LifecycleStatus != model.AtomLifecycleActive {
				continue
			}
			aRepo, _, ok := scopeRepoAndWorktree(atom.Scope)
			if !ok || aRepo != snap.RepoID {
				continue
			}
			if isAtomExfilBlocked(snap, atom) {
				continue
			}
			sim := LexicalSimilarity(clusterFeatures, FeatureSet(atomSearchText(atom.Value)))
			if sim >= 0.12 || atom.Kind.IsNormative() {
				pred := atom.Value.Predicate
				relatedScored = append(relatedScored, scoredActive{
					sim:       sim,
					createdAt: atom.CreatedAtUS,
					item: llm.DeepDreamActiveContextItem{
						ID:          atom.AtomID.String(),
						TargetKind:  "atom",
						Kind:        strings.ToLower(string(atom.Kind)),
						Title:       atom.Value.Subject,
						Predicate:   &pred,
						Text:        atom.Value.Text,
						CreatedAtUS: atom.CreatedAtUS,
					},
					citedRefs: atomAllCitedRefs(atom),
				})
			}
		}
	case model.ProposalTargetProcedure:
		for _, active := range snap.ActiveProcs {
			if isProcExfilBlocked(snap, active.Revision) {
				continue
			}
			d := active.Revision.Draft
			sim := LexicalSimilarity(clusterFeatures, FeatureSet(procedureSearchText(d)))
			if sim >= 0.10 {
				relatedScored = append(relatedScored, scoredActive{
					sim:       sim,
					createdAt: active.Revision.CreatedAtUS,
					item: llm.DeepDreamActiveContextItem{
						ID:          active.Revision.ProcedureID.String(),
						TargetKind:  "procedure",
						Kind:        strings.ToLower(string(d.Kind)),
						Title:       d.Title,
						Text:        d.Summary,
						CreatedAtUS: active.Revision.CreatedAtUS,
					},
					citedRefs: procAllCitedRefs(active.Revision),
				})
			}
		}
	}
	sort.Slice(relatedScored, func(i, j int) bool {
		if relatedScored[i].sim != relatedScored[j].sim {
			return relatedScored[i].sim > relatedScored[j].sim
		}
		if relatedScored[i].createdAt != relatedScored[j].createdAt {
			return relatedScored[i].createdAt > relatedScored[j].createdAt
		}
		return relatedScored[i].item.ID < relatedScored[j].item.ID
	})
	if len(relatedScored) > MaxActiveContextItems {
		relatedScored = relatedScored[:MaxActiveContextItems]
	}
	obsRefSet := make(map[string]struct{}, len(obsRefs)+len(relatedScored)*2)
	for _, r := range obsRefs {
		obsRefSet[r] = struct{}{}
	}
	relatedActive := make([]llm.DeepDreamActiveContextItem, len(relatedScored))
	for i, s := range relatedScored {
		relatedActive[i] = s.item
		appendAdmissionSourceRefsWithDigests(snap, obsRefSet, s.citedRefs)
	}
	mergedObsRefs := make([]string, 0, len(obsRefSet))
	for r := range obsRefSet {
		mergedObsRefs = append(mergedObsRefs, r)
	}
	obsRefs = []string(sortedUniqueStrings(mergedObsRefs))

	hasDescriptiveAtom := false
	if cluster.TargetKind == model.ProposalTargetAtom {
		for _, m := range cluster.Members {
			if m.Proposal.Operation == model.ProposalOpCreate &&
				m.Proposal.Payload.Kind == model.ProposalTargetAtom &&
				m.Proposal.Payload.Atom != nil &&
				m.Proposal.Payload.Atom.Draft != nil &&
				m.Proposal.Payload.Atom.Draft.Kind.IsDescriptive() {
				hasDescriptiveAtom = true
				break
			}
		}
	}

	promptProposals := make([]llm.DeepDreamPendingProposalItem, len(cluster.Members))
	for i, m := range cluster.Members {
		promptProposals[i] = pendingMemberToPrompt(snap, m)
	}

	return preparedCleanupCall{
		Cluster: cluster,
		Input: llm.DeepDreamCleanupInput{
			RepositoryName:    snap.RepoDisplayName,
			TargetKind:        targetKindStr,
			Proposals:         promptProposals,
			RelatedActive:     relatedActive,
			Digests:           digests,
			EvidenceSnippets:  snippets,
			AutoAcceptAllowed: autoAcceptAllowed && hasDescriptiveAtom,
		},
		ObsRefs: obsRefs,
	}
}

func buildStatusTransition(
	existing model.RevisionProposal,
	status model.ProposalStatus,
	waitingOn []model.ProposalWaitingOn,
	reason string,
	occurredAtUS int64,
) (model.RevisionProposal, bool) {
	// User immunity: NEVER transition User proposals via deep_dream_*!
	if !existing.Status.IsOpen() ||
		existing.CreatedBy != model.ProposalCreatedByAgent ||
		occurredAtUS < existing.CreatedAtUS {
		return model.RevisionProposal{}, false
	}
	next := existing
	next.ProposalRevisionID = model.NewRevisionID()
	parentID := existing.ProposalRevisionID
	next.ParentProposalRevisionID = &parentID
	next.Status = status
	next.WaitingOn = codec.NonNilSlice[model.ProposalWaitingOn](slices.Clone(waitingOn))
	if next.WaitingOn == nil {
		next.WaitingOn = codec.NonNilSlice[model.ProposalWaitingOn]{}
	}
	r := reason
	next.ReviewReason = &r
	next.Acceptance = nil
	next.CreatedAtUS = occurredAtUS
	revAt := occurredAtUS
	next.ReviewedAtUS = &revAt
	if err := existing.ValidateSuccessor(next); err != nil {
		return model.RevisionProposal{}, false
	}
	return next, true
}

func buildPendingReconcileSuccessor(
	existing model.RevisionProposal,
	updatedPayload *model.ProposalPayload,
	evidenceDigests []string,
	newSourceRefs []string,
	occurredAtUS int64,
	reviewReason string,
) (model.RevisionProposal, bool) {
	if existing.CreatedBy != model.ProposalCreatedByAgent || occurredAtUS < existing.CreatedAtUS {
		return model.RevisionProposal{}, false
	}
	if !existing.Status.IsOpen() && existing.Status != model.ProposalStatusDeferred {
		return model.RevisionProposal{}, false
	}
	next := existing
	next.ProposalRevisionID = model.NewRevisionID()
	parentID := existing.ProposalRevisionID
	next.ParentProposalRevisionID = &parentID
	if existing.Status == model.ProposalStatusDeferred {
		next.Status = model.ProposalStatusPending
		next.WaitingOn = codec.NonNilSlice[model.ProposalWaitingOn]{}
		next.ReviewedAtUS = nil
	} else {
		next.WaitingOn = codec.NonNilSlice[model.ProposalWaitingOn](slices.Clone(existing.WaitingOn))
	}
	next.CreatedAtUS = occurredAtUS
	next.Eligibility = model.EligibilityManualRequired
	rr := reviewReason
	next.ReviewReason = &rr
	next.EvidenceRefs = mergeBoundedRefs(existing.EvidenceRefs, evidenceDigests, MaxDomainRefs)
	if len(newSourceRefs) > 0 || updatedPayload != nil {
		next.SourceCohortRefs = mergeBoundedRefs(existing.SourceCohortRefs, newSourceRefs, MaxDomainRefs)
	} else {
		next.SourceCohortRefs = codec.NonNilSlice[string](slices.Clone(existing.SourceCohortRefs))
	}
	if updatedPayload != nil {
		pl := cloneProposalPayload(*updatedPayload)
		oldRefs, okOld := payloadEvidenceRefs(existing.Payload)
		if !okOld {
			return model.RevisionProposal{}, false
		}
		if !mergePayloadEvidenceRefs(&pl, oldRefs, MaxDomainRefs) {
			return model.RevisionProposal{}, false
		}
		next.Payload = pl
	} else {
		next.Payload = cloneProposalPayload(existing.Payload)
	}
	if err := next.Seal(); err != nil {
		return model.RevisionProposal{}, false
	}
	if err := existing.ValidateSuccessor(next); err != nil {
		return model.RevisionProposal{}, false
	}
	return next, true
}

func cloneProposalPayload(p model.ProposalPayload) model.ProposalPayload {
	out := model.ProposalPayload{Kind: p.Kind}
	if p.Atom != nil {
		cp := *p.Atom
		if cp.Draft != nil {
			d := *cp.Draft
			d.EvidenceRefs = codec.NonNilSlice[string](slices.Clone(d.EvidenceRefs))
			d.SourceObservationRefs = codec.NonNilSlice[model.SourceObservationID](slices.Clone(d.SourceObservationRefs))
			d.Provenance = codec.NonNilSlice[model.AtomProvenance](slices.Clone(d.Provenance))
			d.SupersedesRevisionRefs = codec.NonNilSlice[model.RevisionID](slices.Clone(d.SupersedesRevisionRefs))
			d.SupportsRevisionRefs = codec.NonNilSlice[model.RevisionID](slices.Clone(d.SupportsRevisionRefs))
			d.ContradictsRevisionRefs = codec.NonNilSlice[model.RevisionID](slices.Clone(d.ContradictsRevisionRefs))
			cp.Draft = &d
		}
		cp.MergedRevisionRefs = codec.NonNilSlice[model.RevisionID](slices.Clone(cp.MergedRevisionRefs))
		out.Atom = &cp
	}
	if p.Procedure != nil {
		cp := *p.Procedure
		if cp.Draft != nil {
			d := *cp.Draft
			d.EvidenceRefs = codec.NonNilSlice[string](slices.Clone(d.EvidenceRefs))
			d.SupportRevisionRefs = codec.NonNilSlice[model.RevisionID](slices.Clone(d.SupportRevisionRefs))
			cp.Draft = &d
		}
		cp.MergedRevisionRefs = codec.NonNilSlice[model.RevisionID](slices.Clone(cp.MergedRevisionRefs))
		out.Procedure = &cp
	}
	if p.CoreMembership != nil {
		cp := *p.CoreMembership
		out.CoreMembership = &cp
	}
	return out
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

func mergePayloadEvidenceRefs(p *model.ProposalPayload, oldRefs []string, capLen int) bool {
	switch p.Kind {
	case model.ProposalTargetAtom:
		if p.Atom != nil && (p.Atom.Operation == model.ProposalOpCreate || p.Atom.Operation == model.ProposalOpReplace) && p.Atom.Draft != nil {
			p.Atom.Draft.EvidenceRefs = mergeBoundedRefs(oldRefs, p.Atom.Draft.EvidenceRefs, capLen)
			return true
		}
	case model.ProposalTargetProcedure:
		if p.Procedure != nil && p.Procedure.Draft != nil {
			p.Procedure.Draft.EvidenceRefs = mergeBoundedRefs(oldRefs, p.Procedure.Draft.EvidenceRefs, capLen)
			return true
		}
	}
	return false
}

func buildRefinedPayload(
	existing model.RevisionProposal,
	decision llm.DeepDreamCleanupDecision,
	extraDraftRefs []string,
) (*model.ProposalPayload, bool) {
	switch existing.Payload.Kind {
	case model.ProposalTargetAtom:
		if existing.Payload.Atom == nil || existing.Payload.Atom.Draft == nil {
			return nil, false
		}
		op := existing.Payload.Atom.Operation
		if op != model.ProposalOpCreate && op != model.ProposalOpReplace {
			return nil, false
		}
		base := *existing.Payload.Atom.Draft
		mergedRefs := mergeBoundedRefs(base.EvidenceRefs, extraDraftRefs, MaxDomainRefs)
		var nextDraft model.AtomDraft
		if decision.RefinedAtom != nil {
			var ok bool
			nextDraft, ok = buildRefinedAtomDraft(base, *decision.RefinedAtom, mergedRefs)
			if !ok {
				return nil, false
			}
		} else {
			nextDraft = base
			nextDraft.EvidenceRefs = mergedRefs
			if err := nextDraft.ValidateUnprivileged(); err != nil {
				return nil, false
			}
		}
		return &model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{
				Operation: op,
				Draft:     &nextDraft,
			},
		}, true

	case model.ProposalTargetProcedure:
		if existing.Payload.Procedure == nil || existing.Payload.Procedure.Draft == nil {
			return nil, false
		}
		op := existing.Payload.Procedure.Operation
		if op != model.ProposalOpCreate && op != model.ProposalOpReplace {
			return nil, false
		}
		base := *existing.Payload.Procedure.Draft
		mergedRefs := mergeBoundedRefs(base.EvidenceRefs, extraDraftRefs, MaxDomainRefs)
		var nextDraft model.ProcedureDraft
		if decision.RefinedProcedure != nil {
			var ok bool
			nextDraft, ok = buildRefinedProcedureDraft(base, *decision.RefinedProcedure, mergedRefs)
			if !ok {
				return nil, false
			}
		} else {
			nextDraft = base
			nextDraft.EvidenceRefs = mergedRefs
			if err := nextDraft.Validate(); err != nil {
				return nil, false
			}
		}
		return &model.ProposalPayload{
			Kind: model.ProposalTargetProcedure,
			Procedure: &model.ProcedureProposalPayload{
				Operation: op,
				Draft:     &nextDraft,
			},
		}, true
	}
	return nil, false
}

func payloadIsNormativeAtom(p model.ProposalPayload) bool {
	return p.Kind == model.ProposalTargetAtom &&
		p.Atom != nil &&
		p.Atom.Draft != nil &&
		p.Atom.Draft.Kind.IsNormative()
}

func payloadFullText(p model.ProposalPayload) (string, bool) {
	switch p.Kind {
	case model.ProposalTargetAtom:
		if p.Atom != nil && p.Atom.Draft != nil {
			return textguard.AtomFullText(p.Atom.Draft.Value), true
		}
	case model.ProposalTargetProcedure:
		if p.Procedure != nil && p.Procedure.Draft != nil {
			return textguard.ProcedureFullText(*p.Procedure.Draft), true
		}
	}
	return "", false
}

func payloadDraftRefs(p model.ProposalPayload) []string {
	switch p.Kind {
	case model.ProposalTargetAtom:
		if p.Atom != nil && p.Atom.Draft != nil {
			return p.Atom.Draft.EvidenceRefs
		}
	case model.ProposalTargetProcedure:
		if p.Procedure != nil && p.Procedure.Draft != nil {
			return p.Procedure.Draft.EvidenceRefs
		}
	}
	return nil
}

func refinePayloadPreservesSubstance(oldPl, newPl model.ProposalPayload) bool {
	switch {
	case oldPl.Kind == model.ProposalTargetAtom && newPl.Kind == model.ProposalTargetAtom:
		if oldPl.Atom == nil || newPl.Atom == nil || oldPl.Atom.Draft == nil || newPl.Atom.Draft == nil {
			return true
		}
		return !textguard.AtomRefineStripsAllAnchors(oldPl.Atom.Draft.Value, newPl.Atom.Draft.Value)
	case oldPl.Kind == model.ProposalTargetProcedure && newPl.Kind == model.ProposalTargetProcedure:
		if oldPl.Procedure == nil || newPl.Procedure == nil || oldPl.Procedure.Draft == nil || newPl.Procedure.Draft == nil {
			return true
		}
		return !textguard.ProcedureRewriteCollapsesContent(*oldPl.Procedure.Draft, *newPl.Procedure.Draft)
	default:
		return true
	}
}

func collectCorroboratingRefs(
	ctx *cleanupApplyCtx,
	proposal model.RevisionProposal,
	atomEvidenceRefs []string,
	atomObsRefs []model.SourceObservationID,
) ([]string, bool) {
	candSet := make(map[string]struct{}, len(proposal.EvidenceRefs)+len(proposal.SourceCohortRefs)+len(atomEvidenceRefs)+len(atomObsRefs))
	for _, r := range proposal.EvidenceRefs {
		candSet[r] = struct{}{}
	}
	for _, r := range proposal.SourceCohortRefs {
		candSet[r] = struct{}{}
	}
	for _, r := range atomEvidenceRefs {
		candSet[r] = struct{}{}
	}
	for _, obsID := range atomObsRefs {
		candSet[obsID.String()] = struct{}{}
	}

	validDigests := make(map[string]struct{})
	sessionsToObs := make(map[string][]string)

	for ref := range candSet {
		if digID, err := model.ParseSemanticDigestID(ref); err == nil {
			entry, ok := ctx.Snap.Digests[digID]
			if !ok {
				continue
			}
			d := entry.Digest
			if d.Status == model.DigestStatusRejectedInvalid || d.RepositoryID == nil || *d.RepositoryID != ctx.RepoID {
				continue
			}
			// FULL scan of d.SelectedDirectRefs (catches suppressed src:/obs: at any index, incl. >= 4!).
			if !DigestHasSuppressedDirectRef(ctx.Snap, d) {
				validDigests[ref] = struct{}{}
			}
			continue
		}
		if _, err := model.ParseSourceObservationID(ref); err == nil {
			if ctx.Snap.IsDirectRefExfilBlocked(ref) {
				continue
			}
			rec, ok := ctx.Snap.SourceByObs[ref]
			if !ok || rec.RepositoryID == nil || *rec.RepositoryID != ctx.RepoID {
				continue
			}
			sessionKey := rec.SourceSessionRef
			if sessionKey == "" {
				sessionKey = rec.SourceInstanceID
			}
			sessionsToObs[sessionKey] = append(sessionsToObs[sessionKey], ref)
		}
	}

	if len(validDigests) >= 2 {
		refs := make([]string, 0, len(validDigests))
		for r := range validDigests {
			refs = append(refs, r)
		}
		slices.Sort(refs)
		if len(refs) > MaxDomainRefs {
			refs = refs[:MaxDomainRefs]
		}
		return refs, true
	}

	if len(sessionsToObs) >= 2 {
		refs := make([]string, 0, len(sessionsToObs))
		for _, obsList := range sessionsToObs {
			slices.Sort(obsList)
			if len(obsList) > 0 {
				refs = append(refs, obsList[0])
			}
		}
		refs = []string(sortedUniqueStrings(refs))
		if len(refs) > MaxDomainRefs {
			refs = refs[:MaxDomainRefs]
		}
		if len(refs) >= 2 {
			return refs, true
		}
	}

	return nil, false
}

func evidenceExistsInSnapshot(snap *repoSnapshot, ref string) bool {
	if _, err := model.ParseSourceReceiptID(ref); err == nil {
		_, ok := snap.SourceByReceipt[ref]
		return ok
	}
	if _, err := model.ParseSourceObservationID(ref); err == nil {
		_, ok := snap.SourceByObs[ref]
		return ok
	}
	if digID, err := model.ParseSemanticDigestID(ref); err == nil {
		_, ok := snap.Digests[digID]
		return ok
	}
	if revID, err := model.ParseRevisionID(ref); err == nil {
		_, ok := snap.AtomRevisions[revID]
		return ok
	}
	if _, err := model.ParseResultEvidenceID(ref); err == nil {
		_, ok := snap.ResultEvidenceByID[ref]
		return ok
	}
	if _, err := model.ParseWorkArtifactID(ref); err == nil {
		_, ok := snap.ArtifactStatusByID[ref]
		return ok
	}
	return false
}

func objectiveEvidenceExistsInSnapshot(snap *repoSnapshot, ref string) bool {
	obsIsObjective := func(obsID string) bool {
		rec, ok := snap.SourceByObs[obsID]
		if !ok || rec.ObservationJSON == "" {
			return false
		}
		var obs struct {
			SourceRole   model.SourceRole   `json:"source_role"`
			ContentTrust model.ContentTrust `json:"content_trust"`
		}
		if json.Unmarshal([]byte(rec.ObservationJSON), &obs) != nil {
			return false
		}
		return (obs.SourceRole == model.SourceRoleTool || obs.SourceRole == model.SourceRoleHost) &&
			obs.ContentTrust == model.ContentTrustObserved
	}

	if _, err := model.ParseSourceReceiptID(ref); err == nil {
		if obsID, ok := snap.SourceByReceipt[ref]; ok {
			return obsIsObjective(obsID)
		}
		return false
	}
	if _, err := model.ParseSourceObservationID(ref); err == nil {
		return obsIsObjective(ref)
	}
	if _, err := model.ParseResultEvidenceID(ref); err == nil {
		info, ok := snap.ResultEvidenceByID[ref]
		return ok && info.Completeness == string(model.CompletenessComplete) && info.VerifierPass
	}
	if _, err := model.ParseWorkArtifactID(ref); err == nil {
		status, ok := snap.ArtifactStatusByID[ref]
		return ok && (status == "available" || status == "inline")
	}
	return false
}

// tryAutoAcceptDescriptive enforces the complete 10-case negative auto-accept
// matrix and emits [Accepted Proposal, Atom] in STRICT write order.
func tryAutoAcceptDescriptive(
	ctx *cleanupApplyCtx,
	proposal model.RevisionProposal,
	acceptedInRun *[]model.Atom,
) ([]dreamMutation, bool) {
	if !ctx.Dreaming.DeepAutoAcceptDescriptive {
		return nil, false
	}
	// Lease & clock check (case 10: expired lease).
	if ctx.Job.LeaseUntilUS == nil || ctx.OccurredAtUS >= *ctx.Job.LeaseUntilUS || ctx.OccurredAtUS < proposal.CreatedAtUS {
		return nil, false
	}
	// Cases 7, 8, 9: Procedure, non-Create (Replace/Merge/Deprecate), User proposals strictly blocked.
	if !proposal.Status.IsOpen() ||
		proposal.TargetKind != model.ProposalTargetAtom ||
		proposal.Operation != model.ProposalOpCreate ||
		proposal.TargetID != nil ||
		proposal.BaseRevisionID != nil ||
		proposal.CreatedBy != model.ProposalCreatedByAgent {
		return nil, false
	}
	if proposal.Payload.Kind != model.ProposalTargetAtom ||
		proposal.Payload.Atom == nil ||
		proposal.Payload.Atom.Operation != model.ProposalOpCreate ||
		proposal.Payload.Atom.Draft == nil {
		return nil, false
	}
	draft := *proposal.Payload.Atom.Draft

	// Cases 1 & 2: Constraint / Decision (normative atoms) strictly blocked!
	if !draft.Kind.IsValidAgentInferredDescriptiveEpistemic(draft.EpistemicStatus) {
		return nil, false
	}

	// Cases 3 & 4: Global & Task scopes strictly blocked (only Repository|Worktree matching repoID)!
	scopeRepo, _, ok := scopeRepoAndWorktree(draft.Scope)
	if !ok || scopeRepo != ctx.RepoID {
		return nil, false
	}

	// Case 10 (dangling refs): pre-flight verification prevents batch rollback.
	for _, obsID := range draft.SourceObservationRefs {
		if _, exists := ctx.Snap.SourceByObs[obsID.String()]; !exists {
			return nil, false
		}
	}
	for _, ref := range draft.EvidenceRefs {
		if !evidenceExistsInSnapshot(ctx.Snap, ref) {
			return nil, false
		}
	}
	for _, rev := range slices.Concat(draft.SupportsRevisionRefs, draft.SupersedesRevisionRefs, draft.ContradictsRevisionRefs) {
		if _, exists := ctx.Snap.AtomRevisions[rev]; !exists {
			return nil, false
		}
	}

	validPropRefs := make([]string, 0, len(proposal.EvidenceRefs))
	for _, ref := range proposal.EvidenceRefs {
		if evidenceExistsInSnapshot(ctx.Snap, ref) {
			validPropRefs = append(validPropRefs, ref)
		}
	}
	atomEvidenceRefs := mergeBoundedRefs(draft.EvidenceRefs, validPropRefs, MaxDomainRefs)
	if len(draft.SourceObservationRefs) == 0 && len(atomEvidenceRefs) == 0 {
		return nil, false
	}
	if draft.EpistemicStatus == model.EpistemicSupported {
		hasObjective := false
		for _, ref := range atomEvidenceRefs {
			if objectiveEvidenceExistsInSnapshot(ctx.Snap, ref) {
				hasObjective = true
				break
			}
		}
		if !hasObjective {
			return nil, false
		}
	}

	// Case 10 (tombstoned/suppressed targets or sources): require DeletionClear and no exfil block.
	if classifyProposalDeletion(ctx.Snap, proposal) != deletionClear || isProposalExfilBlocked(ctx.Snap, proposal) {
		return nil, false
	}

	// Case 5 (single digest / single session) & Case 10 (suppressed src:/obs:/rev inside digests):
	corroboratingRefs, ok := collectCorroboratingRefs(ctx, proposal, atomEvidenceRefs, draft.SourceObservationRefs)
	if !ok {
		return nil, false
	}

	// Case 6 (conflict with active atom or normative >=0.45 overlap or same-run accepted atom):
	for _, existing := range ctx.Snap.Atoms {
		if DeepDreamAtomConflicts(draft, existing) {
			return nil, false
		}
	}
	for _, existing := range *acceptedInRun {
		if DeepDreamAtomConflicts(draft, existing) {
			return nil, false
		}
	}

	jobID, err := model.ParseJobID(ctx.Job.JobID)
	if err != nil {
		return nil, false
	}
	acceptedPropRevID := model.NewRevisionID()
	propID := proposal.ProposalID
	atom := model.Atom{
		AtomID:                      model.NewAtomID(),
		RevisionID:                  model.NewRevisionID(),
		ParentRevisionID:            nil,
		Kind:                        draft.Kind,
		EpistemicStatus:             draft.EpistemicStatus,
		LifecycleStatus:             model.AtomLifecycleActive,
		Authority:                   model.AuthorityAgentInferred,
		Value:                       draft.Value,
		Scope:                       draft.Scope,
		ConditionIRVersion:          1,
		ApplicabilityExpr:           draft.ApplicabilityExpr,
		FutureCueLifecycleExprs:     draft.FutureCueLifecycleExprs,
		ValidityInterval:            draft.ValidityInterval,
		Provenance:                  codec.NonNilSlice[model.AtomProvenance](slices.Clone(draft.Provenance)),
		UserAuthorizationProvenance: nil,
		PolicyAuthorityProvenance:   nil,
		SourceObservationRefs:       codec.NonNilSlice[model.SourceObservationID](slices.Clone(draft.SourceObservationRefs)),
		EvidenceRefs:                atomEvidenceRefs,
		SupersedesRevisionRefs:      codec.NonNilSlice[model.RevisionID](slices.Clone(draft.SupersedesRevisionRefs)),
		SupportsRevisionRefs:        codec.NonNilSlice[model.RevisionID](slices.Clone(draft.SupportsRevisionRefs)),
		ContradictsRevisionRefs:     codec.NonNilSlice[model.RevisionID](slices.Clone(draft.ContradictsRevisionRefs)),
		AcceptedProposalID:          &propID,
		AcceptedProposalRevisionID:  &acceptedPropRevID,
		CreatedAtUS:                 ctx.OccurredAtUS,
	}
	if err := atom.Validate(); err != nil {
		return nil, false
	}
	structHash, err := atom.Draft().SemanticDigest()
	if err != nil {
		return nil, false
	}

	accepted := proposal
	accepted.ProposalRevisionID = acceptedPropRevID
	parentRev := proposal.ProposalRevisionID
	accepted.ParentProposalRevisionID = &parentRev
	accepted.Status = model.ProposalStatusAccepted
	accepted.Eligibility = model.EligibilityAutoEligible
	accepted.WaitingOn = codec.NonNilSlice[model.ProposalWaitingOn]{}
	autoReason := ReviewReasonAutoAccept
	accepted.ReviewReason = &autoReason
	revAt := ctx.OccurredAtUS
	accepted.ReviewedAtUS = &revAt
	accepted.Acceptance = &model.ProposalAcceptance{
		ReviewerIdentity:           Kind + ":" + jobID.String(),
		AcceptanceEventRef:         jobID.String(),
		ReviewedProposalRevisionID: proposal.ProposalRevisionID,
		ReviewedFingerprint:        proposal.Fingerprint,
		AcceptedTarget: model.AcceptedProposalTarget{
			Kind:           model.AcceptedTargetAtom,
			AtomID:         atom.AtomID,
			AtomRevisionID: atom.RevisionID,
			StructureHash:  structHash,
		},
		AuthorityBasis: model.ProposalAcceptanceAuthority{
			Kind:              model.AcceptanceAuthorityDeepDreamDescriptive,
			JobID:             jobID,
			CorroboratingRefs: codec.NonNilSlice[string](corroboratingRefs),
		},
		AcceptedAtUS: ctx.OccurredAtUS,
	}
	if err := proposal.ValidateSuccessor(accepted); err != nil {
		return nil, false
	}

	*acceptedInRun = append(*acceptedInRun, atom)

	// STRICT INVARIANT: Accepted RevisionProposal MUST be written BEFORE AtomRecorded!
	accCopy := accepted
	atomCopy := atom
	return []dreamMutation{
		{Kind: mutationProposal, Proposal: &accCopy},
		{Kind: mutationAtom, Atom: &atomCopy},
	}, true
}

func admitPendingSuccessor(ctx *cleanupApplyCtx, next *model.RevisionProposal) bool {
	switch classifyProposalDeletion(ctx.Snap, *next) {
	case deletionClear:
		return true
	case deletionFixedSuppression:
		return false
	case deletionHistoricalConflict:
		next.Eligibility = model.EligibilityManualRequired
		return true
	default:
		return false
	}
}

func currentUnchangedAgent(snap *repoSnapshot, m pendingMember) (model.RevisionProposal, bool) {
	live, ok := snap.Proposals[m.Proposal.ProposalID]
	if !ok {
		return model.RevisionProposal{}, false
	}
	if live.ProposalRevisionID != m.Proposal.ProposalRevisionID ||
		(!live.Status.IsOpen() && live.Status != model.ProposalStatusDeferred) ||
		live.CreatedBy != model.ProposalCreatedByAgent {
		return model.RevisionProposal{}, false
	}
	if isProposalExfilBlocked(snap, live) {
		return model.RevisionProposal{}, false
	}
	return live, true
}

type cleanupBatch struct {
	ctx               *cleanupApplyCtx
	cluster           pendingCluster
	memberByID        map[model.RevisionProposalID]pendingMember
	handled           map[model.RevisionProposalID]struct{}
	attemptedMerges   map[model.RevisionProposalID]struct{}
	mutations         []dreamMutation
	run               *cleanupRunState
	unmergedSurvivors []ProposalRevRef
}

func (b *cleanupBatch) finishSurvivor(next model.RevisionProposal, autoAcceptRecommended bool) {
	if autoAcceptRecommended {
		if muts, ok := tryAutoAcceptDescriptive(b.ctx, next, &b.run.AcceptedAtoms); ok {
			b.mutations = append(b.mutations, muts...)
			return
		}
	}
	b.unmergedSurvivors = append(b.unmergedSurvivors, ProposalRevRef{
		ProposalID: next.ProposalID,
		RevisionID: next.ProposalRevisionID,
	})
}

func (b *cleanupBatch) emitStatus(
	live model.RevisionProposal,
	status model.ProposalStatus,
	waitingOn []model.ProposalWaitingOn,
	reason *string,
) (model.RevisionID, bool) {
	next, ok := buildStatusTransition(live, status, waitingOn, formatReviewReason(reason), b.ctx.OccurredAtUS)
	if !ok {
		return "", false
	}
	b.handled[live.ProposalID] = struct{}{}
	cp := next
	b.mutations = append(b.mutations, dreamMutation{Kind: mutationProposal, Proposal: &cp})
	return next.ProposalRevisionID, true
}

func (b *cleanupBatch) applyMerge(
	member pendingMember,
	live model.RevisionProposal,
	decision llm.DeepDreamCleanupDecision,
) bool {
	if len(b.cluster.Members) < 2 {
		return false
	}
	b.attemptedMerges[live.ProposalID] = struct{}{}
	losers := make([]model.RevisionProposal, 0, len(decision.MergedProposalIDs))
	seenLosers := make(map[model.RevisionProposalID]struct{})
	for _, rawID := range decision.MergedProposalIDs {
		loserID, err := model.ParseRevisionProposalID(rawID)
		if err != nil || loserID == live.ProposalID {
			continue
		}
		b.attemptedMerges[loserID] = struct{}{}
		if _, done := b.handled[loserID]; done {
			continue
		}
		if _, dup := seenLosers[loserID]; dup {
			continue
		}
		seenLosers[loserID] = struct{}{}
		loserMember, ok := b.memberByID[loserID]
		if !ok {
			continue
		}
		if loserMember.Proposal.TargetKind != live.TargetKind || !member.Scope.contains(loserMember.Scope) {
			continue
		}
		if loserLive, ok := currentUnchangedAgent(b.ctx.Snap, loserMember); ok {
			losers = append(losers, loserLive)
		}
	}
	if len(losers) == 0 {
		return false
	}

	extraEvidence := append([]string{}, member.RecurredDigestRefs...)
	var extraCohort []string
	var extraDraftRefs []string
	hasNormativeLoser := false
	for _, loser := range losers {
		if payloadIsNormativeAtom(loser.Payload) {
			hasNormativeLoser = true
		}
		extraEvidence = append(extraEvidence, loser.EvidenceRefs...)
		extraCohort = append(extraCohort, loser.SourceCohortRefs...)
		extraDraftRefs = append(extraDraftRefs, payloadDraftRefs(loser.Payload)...)
	}

	updatedPayload, ok := buildRefinedPayload(live, decision, extraDraftRefs)
	if !ok {
		return false
	}
	if hasNormativeLoser && !payloadIsNormativeAtom(*updatedPayload) {
		return false
	}
	// Corrupted/lossy merge check: MUST NOT pollute deep_dream_negative_pairs!
	if newText, ok := payloadFullText(*updatedPayload); ok {
		oldTexts := make([]string, 0, 1+len(losers))
		if t, ok := payloadFullText(live.Payload); ok {
			oldTexts = append(oldTexts, t)
		}
		for _, loser := range losers {
			if t, ok := payloadFullText(loser.Payload); ok {
				oldTexts = append(oldTexts, t)
			}
		}
		missing := textguard.MissingMergeSpecifics(oldTexts, newText)
		if len(missing) > 0 {
			sample := missing
			if len(sample) > 6 {
				sample = sample[:6]
			}
			slog.Warn("rejected lossy deep dream proposal merge",
				"job_kind", Kind,
				"proposal_id", live.ProposalID.String(),
				"missing", sample,
			)
			// Return false WITHOUT recording keeper/losers in unmergedSurvivors!
			return false
		}
	}

	nextKeeper, ok := buildPendingReconcileSuccessor(live, updatedPayload, extraEvidence, extraCohort, b.ctx.OccurredAtUS, Kind)
	if !ok {
		return false
	}
	if !admitPendingSuccessor(b.ctx, &nextKeeper) {
		return false
	}

	supersededLosers := make([]model.RevisionProposal, 0, len(losers))
	for _, loserLive := range losers {
		if sup, ok := buildStatusTransition(loserLive, model.ProposalStatusSuperseded, nil, ReviewReasonMerged, b.ctx.OccurredAtUS); ok {
			supersededLosers = append(supersededLosers, sup)
		}
	}
	if len(supersededLosers) == 0 {
		return false
	}

	b.handled[live.ProposalID] = struct{}{}
	for _, sup := range supersededLosers {
		b.handled[sup.ProposalID] = struct{}{}
	}
	if live.Status == model.ProposalStatusDeferred {
		b.run.RevivedProposals = append(b.run.RevivedProposals, ProposalRevRef{
			ProposalID: live.ProposalID,
			RevisionID: nextKeeper.ProposalRevisionID,
		})
	}
	keeperCopy := nextKeeper
	b.mutations = append(b.mutations, dreamMutation{Kind: mutationProposal, Proposal: &keeperCopy})
	for i := range supersededLosers {
		supCopy := supersededLosers[i]
		b.mutations = append(b.mutations, dreamMutation{Kind: mutationProposal, Proposal: &supCopy})
	}
	b.finishSurvivor(nextKeeper, decision.AutoAcceptRecommended)
	return true
}

func applyCleanupDecisions(
	ctx *cleanupApplyCtx,
	cluster pendingCluster,
	output llm.DeepDreamCleanupOutput,
	run *cleanupRunState,
) ([]dreamMutation, int) {
	memberByID := make(map[model.RevisionProposalID]pendingMember, len(cluster.Members))
	for _, m := range cluster.Members {
		memberByID[m.Proposal.ProposalID] = m
	}
	batch := &cleanupBatch{
		ctx:             ctx,
		cluster:         cluster,
		memberByID:      memberByID,
		handled:         make(map[model.RevisionProposalID]struct{}),
		attemptedMerges: make(map[model.RevisionProposalID]struct{}),
		run:             run,
	}
	applied := 0

	for _, decision := range output.Decisions {
		propID, err := model.ParseRevisionProposalID(decision.ProposalID)
		if err != nil {
			continue
		}
		if _, done := batch.handled[propID]; done {
			continue
		}
		member, ok := batch.memberByID[propID]
		if !ok {
			continue
		}
		live, ok := currentUnchangedAgent(ctx.Snap, member)
		if !ok {
			continue
		}

		changed := false
		switch decision.Action {
		case llm.DreamCleanupKeep:
			batch.handled[propID] = struct{}{}
			if live.Status == model.ProposalStatusDeferred && len(member.RecurredDigestRefs) > 0 {
				if revived, ok := buildPendingReconcileSuccessor(live, nil, member.RecurredDigestRefs, nil, ctx.OccurredAtUS, Kind); ok &&
					admitPendingSuccessor(ctx, &revived) {
					batch.run.RevivedProposals = append(batch.run.RevivedProposals, ProposalRevRef{
						ProposalID: live.ProposalID,
						RevisionID: revived.ProposalRevisionID,
					})
					revCopy := revived
					batch.mutations = append(batch.mutations, dreamMutation{Kind: mutationProposal, Proposal: &revCopy})
					batch.finishSurvivor(revived, decision.AutoAcceptRecommended)
					changed = true
					break
				}
			}
			if decision.AutoAcceptRecommended {
				if muts, ok := tryAutoAcceptDescriptive(ctx, live, &batch.run.AcceptedAtoms); ok {
					batch.mutations = append(batch.mutations, muts...)
					changed = true
					break
				}
			}
			batch.run.IgnoredProposals = append(batch.run.IgnoredProposals, ProposalRevRef{
				ProposalID: live.ProposalID,
				RevisionID: live.ProposalRevisionID,
			})
			batch.unmergedSurvivors = append(batch.unmergedSurvivors, ProposalRevRef{
				ProposalID: live.ProposalID,
				RevisionID: live.ProposalRevisionID,
			})

		case llm.DreamCleanupRefine:
			updatedPayload, ok := buildRefinedPayload(live, decision, nil)
			if !ok {
				continue
			}
			if !refinePayloadPreservesSubstance(live.Payload, *updatedPayload) {
				slog.Warn("rejected destructive deep dream proposal refine",
					"job_kind", Kind,
					"proposal_id", live.ProposalID.String(),
				)
				continue
			}
			next, ok := buildPendingReconcileSuccessor(live, updatedPayload, member.RecurredDigestRefs, nil, ctx.OccurredAtUS, Kind)
			if !ok || !admitPendingSuccessor(ctx, &next) {
				continue
			}
			batch.handled[propID] = struct{}{}
			if live.Status == model.ProposalStatusDeferred {
				batch.run.RevivedProposals = append(batch.run.RevivedProposals, ProposalRevRef{
					ProposalID: live.ProposalID,
					RevisionID: next.ProposalRevisionID,
				})
			}
			nextCopy := next
			batch.mutations = append(batch.mutations, dreamMutation{Kind: mutationProposal, Proposal: &nextCopy})
			batch.finishSurvivor(next, decision.AutoAcceptRecommended)
			changed = true

		case llm.DreamCleanupMerge:
			changed = batch.applyMerge(member, live, decision)

		case llm.DreamCleanupReject:
			_, changed = batch.emitStatus(live, model.ProposalStatusRejected, nil, decision.Reason)

		case llm.DreamCleanupDefer:
			waiting := []model.ProposalWaitingOn{model.WaitingOnNewEvidence}
			if decision.DeferWaitingOn != nil && *decision.DeferWaitingOn == llm.DreamDeferConflictResolution {
				waiting = []model.ProposalWaitingOn{model.WaitingOnConflictResolution}
			}
			if nextRev, ok := batch.emitStatus(live, model.ProposalStatusDeferred, waiting, decision.Reason); ok {
				batch.unmergedSurvivors = append(batch.unmergedSurvivors, ProposalRevRef{
					ProposalID: live.ProposalID,
					RevisionID: nextRev,
				})
				changed = true
			} else if live.Status == model.ProposalStatusDeferred {
				batch.handled[propID] = struct{}{}
				batch.run.IgnoredProposals = append(batch.run.IgnoredProposals, ProposalRevRef{
					ProposalID: live.ProposalID,
					RevisionID: live.ProposalRevisionID,
				})
				batch.unmergedSurvivors = append(batch.unmergedSurvivors, ProposalRevRef{
					ProposalID: live.ProposalID,
					RevisionID: live.ProposalRevisionID,
				})
			}
		}

		if changed {
			applied++
		}
	}

	if len(cluster.Members) >= 2 && len(batch.unmergedSurvivors) >= 2 {
		filtered := make([]ProposalRevRef, 0, len(batch.unmergedSurvivors))
		for _, item := range batch.unmergedSurvivors {
			if _, attempted := batch.attemptedMerges[item.ProposalID]; attempted {
				continue
			}
			filtered = append(filtered, item)
		}
		if len(filtered) >= 2 {
			pushNegativePairs(
				&batch.run.NegativePairs,
				"proposal",
				filtered,
				func(_, _ ProposalRevRef) bool { return true },
				func(item ProposalRevRef) (string, string) {
					return item.ProposalID.String(), item.RevisionID.String()
				},
			)
		}
	}

	return batch.mutations, applied
}
