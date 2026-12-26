package dream

import (
	"log/slog"
	"slices"
	"sort"
	"strings"

	"evertrace/internal/codec"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/store"
	"evertrace/internal/textguard"
)

type activeCluster struct {
	TargetKind model.ProposalTargetKind // Atom or Procedure
	Atoms      []model.Atom
	Procedures []model.ProcedureRevision
}

type preparedActiveCall struct {
	Cluster activeCluster
	Input   llm.DeepDreamActiveInput
	ObsRefs []string
}

type activeApplyCtx struct {
	Snap         *repoSnapshot
	Job          store.Job
	RepoID       model.RepositoryID
	OccurredAtUS int64
}

type activeRunState struct {
	TargetedAtoms map[model.AtomID]struct{}
	TargetedProcs map[model.ProcedureID]struct{}
	NegativePairs []NegativePair
}

func newActiveRunState() *activeRunState {
	return &activeRunState{
		TargetedAtoms: make(map[model.AtomID]struct{}),
		TargetedProcs: make(map[model.ProcedureID]struct{}),
	}
}

func atomsOverlap(a model.Atom, fa map[string]struct{}, b model.Atom, fb map[string]struct{}) bool {
	return a.Kind == b.Kind &&
		(a.Scope.Contains(b.Scope) || b.Scope.Contains(a.Scope)) &&
		textguard.LexicalSimilarity(fa, fb) >= ActiveAtomSimilarity
}

func procsOverlap(a model.ProcedureRevision, fa map[string]struct{}, b model.ProcedureRevision, fb map[string]struct{}) bool {
	return a.Draft.Kind == b.Draft.Kind &&
		(a.Draft.Scope.Contains(b.Draft.Scope) || b.Draft.Scope.Contains(a.Draft.Scope)) &&
		textguard.LexicalSimilarity(fa, fb) >= ActiveProcSimilarity
}

type activeAtomEntry struct {
	atom  model.Atom
	seq   int64
	feats map[string]struct{}
}

type activeProcEntry struct {
	proc  model.ProcedureRevision
	seq   int64
	feats map[string]struct{}
}

type prioritizedActiveCluster struct {
	priority int
	cluster  activeCluster
}

func prepareActiveCalls(snap *repoSnapshot, remainingBudget int) []preparedActiveCall {
	if remainingBudget <= 0 || snap == nil {
		return nil
	}

	type digestFeats struct {
		digest model.SemanticDigest
		feats  map[string]struct{}
	}
	newDigests := make([]digestFeats, 0)
	for _, entry := range snap.Digests {
		if entry.Seq <= snap.LastRunSeq {
			continue
		}
		if DigestHasSuppressedDirectRef(snap, entry.Digest) {
			continue
		}
		newDigests = append(newDigests, digestFeats{
			digest: entry.Digest,
			feats:  digestFeatureSet(entry.Digest),
		})
	}
	hasNewDigests := len(newDigests) > 0

	activeAtoms := make([]activeAtomEntry, 0)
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
		if snap.IsDormant(atom.AtomID.String()) {
			continue
		}
		hasOpen := false
		for _, p := range snap.Proposals {
			if proposalAlreadyOpenForAtom(p, atom) {
				hasOpen = true
				break
			}
		}
		if hasOpen {
			continue
		}
		activeAtoms = append(activeAtoms, activeAtomEntry{
			atom:  atom,
			seq:   snap.AtomSeqs[atom.RevisionID],
			feats: textguard.FeatureSet(textguard.AtomSearchText(atom.Value)),
		})
	}
	sort.Slice(activeAtoms, func(i, j int) bool {
		return activeAtoms[i].atom.AtomID < activeAtoms[j].atom.AtomID
	})

	activeProcList := make([]activeProcEntry, 0)
	for _, active := range snap.ActiveProcs {
		if isProcExfilBlocked(snap, active.Revision) {
			continue
		}
		if snap.IsDormant(active.Revision.ProcedureID.String()) {
			continue
		}
		hasOpen := false
		for _, p := range snap.Proposals {
			if proposalAlreadyOpenForProcedure(p, active.Revision) {
				hasOpen = true
				break
			}
		}
		if hasOpen {
			continue
		}
		activeProcList = append(activeProcList, activeProcEntry{
			proc:  active.Revision,
			seq:   active.Seq,
			feats: textguard.FeatureSet(textguard.ProcedureSearchText(active.Revision.Draft)),
		})
	}
	sort.Slice(activeProcList, func(i, j int) bool {
		return activeProcList[i].proc.ProcedureID < activeProcList[j].proc.ProcedureID
	})

	var clusters []prioritizedActiveCluster

	// Overlapping active atoms.
	for _, idxs := range groupIndices(activeAtoms, func(a, b activeAtomEntry) bool {
		return atomsOverlap(a.atom, a.feats, b.atom, b.feats) &&
			!snap.IsNegativePair(
				"active_atom",
				a.atom.AtomID.String(),
				a.atom.RevisionID.String(),
				b.atom.AtomID.String(),
				b.atom.RevisionID.String(),
			)
	}) {
		if len(idxs) < 2 {
			continue
		}
		fresh := hasNewDigests
		if !fresh {
			for _, idx := range idxs {
				if activeAtoms[idx].seq > snap.LastRunSeq {
					fresh = true
					break
				}
			}
		}
		if !fresh {
			continue
		}
		capLen := min(len(idxs), MaxActiveClusterItems)
		group := make([]model.Atom, capLen)
		for i := 0; i < capLen; i++ {
			group[i] = activeAtoms[idxs[i]].atom
		}
		clusters = append(clusters, prioritizedActiveCluster{
			priority: len(group),
			cluster: activeCluster{
				TargetKind: model.ProposalTargetAtom,
				Atoms:      group,
			},
		})
	}

	// Overlapping active procedures.
	for _, idxs := range groupIndices(activeProcList, func(a, b activeProcEntry) bool {
		return procsOverlap(a.proc, a.feats, b.proc, b.feats) &&
			!snap.IsNegativePair(
				"active_procedure",
				a.proc.ProcedureID.String(),
				a.proc.RevisionID.String(),
				b.proc.ProcedureID.String(),
				b.proc.RevisionID.String(),
			)
	}) {
		if len(idxs) < 2 {
			continue
		}
		fresh := hasNewDigests
		if !fresh {
			for _, idx := range idxs {
				if activeProcList[idx].seq > snap.LastRunSeq {
					fresh = true
					break
				}
			}
		}
		if !fresh {
			continue
		}
		capLen := min(len(idxs), MaxActiveClusterItems)
		group := make([]model.ProcedureRevision, capLen)
		for i := 0; i < capLen; i++ {
			group[i] = activeProcList[idxs[i]].proc
		}
		clusters = append(clusters, prioritizedActiveCluster{
			priority: len(group),
			cluster: activeCluster{
				TargetKind: model.ProposalTargetProcedure,
				Procedures: group,
			},
		})
	}

	// Unhealthy procedure priority (highest priority = MaxActiveClusterItems + 1).
	clusteredProcs := make(map[model.ProcedureID]struct{})
	for _, c := range clusters {
		for _, p := range c.cluster.Procedures {
			clusteredProcs[p.ProcedureID] = struct{}{}
		}
	}
	unhealthyProcs := make([]model.ProcedureRevision, 0, MaxActiveClusterItems)
	for _, entry := range activeProcList {
		if len(unhealthyProcs) >= MaxActiveClusterItems {
			break
		}
		if _, already := clusteredProcs[entry.proc.ProcedureID]; already {
			continue
		}
		active, ok := snap.ActiveProcs[entry.proc.ProcedureID]
		if !ok || active.Usage == nil {
			continue
		}
		if active.Usage.HasActiveNegativeSignal() && active.Usage.LatestNegativeSeq > snap.LastRunSeq {
			unhealthyProcs = append(unhealthyProcs, entry.proc)
			clusteredProcs[entry.proc.ProcedureID] = struct{}{}
		}
	}
	if len(unhealthyProcs) > 0 {
		clusters = append(clusters, prioritizedActiveCluster{
			priority: MaxActiveClusterItems + 1,
			cluster: activeCluster{
				TargetKind: model.ProposalTargetProcedure,
				Procedures: unhealthyProcs,
			},
		})
	}

	// Stale procedures & stale atoms matching new digests.
	if hasNewDigests {
		staleProcs := make([]model.ProcedureRevision, 0, MaxActiveClusterItems)
		for _, entry := range activeProcList {
			if len(staleProcs) >= MaxActiveClusterItems {
				break
			}
			if _, already := clusteredProcs[entry.proc.ProcedureID]; already {
				continue
			}
			for _, d := range newDigests {
				if textguard.LexicalSimilarity(entry.feats, d.feats) >= StaleDigestSimilarity {
					staleProcs = append(staleProcs, entry.proc)
					break
				}
			}
		}
		if len(staleProcs) > 0 {
			clusters = append(clusters, prioritizedActiveCluster{
				priority: 1,
				cluster: activeCluster{
					TargetKind: model.ProposalTargetProcedure,
					Procedures: staleProcs,
				},
			})
		}

		clusteredAtoms := make(map[model.AtomID]struct{})
		for _, c := range clusters {
			for _, a := range c.cluster.Atoms {
				clusteredAtoms[a.AtomID] = struct{}{}
			}
		}
		staleAtoms := make([]model.Atom, 0, MaxActiveClusterItems)
		for _, entry := range activeAtoms {
			if len(staleAtoms) >= MaxActiveClusterItems {
				break
			}
			if _, already := clusteredAtoms[entry.atom.AtomID]; already {
				continue
			}
			for _, d := range newDigests {
				if textguard.LexicalSimilarity(entry.feats, d.feats) >= StaleDigestSimilarity {
					staleAtoms = append(staleAtoms, entry.atom)
					break
				}
			}
		}
		if len(staleAtoms) > 0 {
			clusters = append(clusters, prioritizedActiveCluster{
				priority: 1,
				cluster: activeCluster{
					TargetKind: model.ProposalTargetAtom,
					Atoms:      staleAtoms,
				},
			})
		}
	}

	sort.SliceStable(clusters, func(i, j int) bool {
		return clusters[i].priority > clusters[j].priority
	})
	if len(clusters) > remainingBudget {
		clusters = clusters[:remainingBudget]
	}

	calls := make([]preparedActiveCall, len(clusters))
	for i, c := range clusters {
		calls[i] = buildActiveCall(snap, c.cluster)
	}
	return calls
}

func buildActiveCall(snap *repoSnapshot, cluster activeCluster) preparedActiveCall {
	clusterFeatures := make(map[string]struct{})
	citedRefs := make(map[string]struct{})

	targetKind := "atom"
	var items []llm.DeepDreamActiveAssetItem

	switch cluster.TargetKind {
	case model.ProposalTargetAtom:
		targetKind = "atom"
		items = make([]llm.DeepDreamActiveAssetItem, len(cluster.Atoms))
		for i, atom := range cluster.Atoms {
			for k := range textguard.FeatureSet(textguard.AtomSearchText(atom.Value)) {
				clusterFeatures[k] = struct{}{}
			}
			for _, r := range atomAllCitedRefs(atom) {
				citedRefs[r] = struct{}{}
			}
			pred := atom.Value.Predicate
			items[i] = llm.DeepDreamActiveAssetItem{
				ID:           atom.AtomID.String(),
				RevisionID:   atom.RevisionID.String(),
				TargetKind:   "atom",
				Scope:        scopeLabel(atom.Scope),
				Kind:         strings.ToLower(string(atom.Kind)),
				Title:        atom.Value.Subject,
				Predicate:    &pred,
				Text:         atom.Value.Text,
				EvidenceRefs: append([]string{}, atom.EvidenceRefs...),
				CreatedAtUS:  atom.CreatedAtUS,
			}
		}
	case model.ProposalTargetProcedure:
		targetKind = "procedure"
		items = make([]llm.DeepDreamActiveAssetItem, len(cluster.Procedures))
		for i, proc := range cluster.Procedures {
			for k := range textguard.FeatureSet(textguard.ProcedureSearchText(proc.Draft)) {
				clusterFeatures[k] = struct{}{}
			}
			for _, r := range proc.Draft.EvidenceRefs {
				citedRefs[r] = struct{}{}
			}
			pc := procedureContentFromDraft(proc.Draft)
			var usageFB *llm.ProcedureUsageFeedback
			if active, ok := snap.ActiveProcs[proc.ProcedureID]; ok && active.Usage != nil {
				usageFB = active.Usage.ToLLMFeedback()
			}
			items[i] = llm.DeepDreamActiveAssetItem{
				ID:           proc.ProcedureID.String(),
				RevisionID:   proc.RevisionID.String(),
				TargetKind:   "procedure",
				Scope:        scopeLabel(proc.Draft.Scope),
				Kind:         strings.ToLower(string(proc.Draft.Kind)),
				Title:        proc.Draft.Title,
				Text:         proc.Draft.Summary,
				Procedure:    &pc,
				EvidenceRefs: append([]string{}, proc.Draft.EvidenceRefs...),
				CreatedAtUS:  proc.CreatedAtUS,
				Usage:        usageFB,
			}
		}
	}

	recentDigests, snippets, obsRefs := collectGroundedDigestsAndSnippets(snap, citedRefs, clusterFeatures, snap.RepoID)

	var latestEvidenceTimeUS int64
	for _, summary := range recentDigests {
		digID, err := model.ParseSemanticDigestID(summary.DigestID)
		if err != nil {
			continue
		}
		entry, ok := snap.Digests[digID]
		if !ok {
			continue
		}
		t := episodeEventTimeUS(snap, entry.Digest, entry.Digest.CreatedAtUS)
		if t > latestEvidenceTimeUS {
			latestEvidenceTimeUS = t
		}
	}
	for i := range items {
		items[i].IsNewerThanLatestEvidence = latestEvidenceTimeUS > 0 && items[i].CreatedAtUS > latestEvidenceTimeUS
	}

	return preparedActiveCall{
		Cluster: cluster,
		Input: llm.DeepDreamActiveInput{
			RepositoryName:       snap.RepoDisplayName,
			TargetKind:           targetKind,
			Items:                items,
			RecentDigests:        recentDigests,
			EvidenceSnippets:     snippets,
			LatestEvidenceTimeUS: latestEvidenceTimeUS,
		},
		ObsRefs: obsRefs,
	}
}

func selectOpEvidence(
	ctx *activeApplyCtx,
	op llm.DeepDreamActiveOp,
	fallbackRefs []string,
) (evidenceRefs []string, sourceRefs []string, citedTimeUS int64, ok bool) {
	var digestIDs []string
	validDirectRefs := make(map[string]struct{})
	var fallbackDirect []string
	var maxTimeUS int64

	for _, raw := range op.SupportingDigests {
		digID, err := model.ParseSemanticDigestID(raw)
		if err != nil {
			continue
		}
		entry, exists := ctx.Snap.Digests[digID]
		if !exists {
			continue
		}
		// Never allow suppressed digests to validate Stage 2 ops.
		if DigestHasSuppressedDirectRef(ctx.Snap, entry.Digest) {
			continue
		}
		digestIDs = append(digestIDs, raw)
		t := episodeEventTimeUS(ctx.Snap, entry.Digest, entry.Digest.CreatedAtUS)
		if t > maxTimeUS {
			maxTimeUS = t
		}
		for i, direct := range entry.Digest.SelectedDirectRefs {
			if ctx.Snap.IsDirectRefExfilBlocked(direct) {
				continue
			}
			validDirectRefs[direct] = struct{}{}
			if i < 4 {
				fallbackDirect = append(fallbackDirect, direct)
			}
		}
	}
	// Fail closed if LLM cited supporting_digests and NONE resolved in this repo!
	if len(op.SupportingDigests) > 0 && len(digestIDs) == 0 {
		return nil, nil, 0, false
	}
	digestIDs = []string(sortedUniqueStrings(digestIDs))

	cleanFallback := make([]string, 0, len(fallbackRefs))
	fallbackSet := make(map[string]struct{}, len(fallbackRefs))
	for _, r := range fallbackRefs {
		if ctx.Snap.IsDirectRefExfilBlocked(r) {
			continue
		}
		if digID, err := model.ParseSemanticDigestID(r); err == nil {
			if ctx.Snap.IsDigestSecondaryBlocked(digID) {
				continue
			}
			if dEntry, exists := ctx.Snap.Digests[digID]; exists && DigestHasSuppressedDirectRef(ctx.Snap, dEntry.Digest) {
				continue
			}
		}
		cleanFallback = append(cleanFallback, r)
		fallbackSet[r] = struct{}{}
	}
	for _, r := range op.SupportingRefs {
		if ctx.Snap.IsDirectRefExfilBlocked(r) {
			continue
		}
		t, hasRepoTime := sourceRefEventTimeInRepo(ctx.Snap, ctx.RepoID, r)
		_, inValidDirect := validDirectRefs[r]
		_, inFallback := fallbackSet[r]
		if inValidDirect || inFallback || hasRepoTime {
			sourceRefs = append(sourceRefs, r)
			if hasRepoTime && t > maxTimeUS {
				maxTimeUS = t
			}
		}
	}
	sourceRefs = []string(sortedUniqueStrings(sourceRefs))
	if len(sourceRefs) > MaxProposalSourceRefs {
		sourceRefs = sourceRefs[:MaxProposalSourceRefs]
	}
	if len(sourceRefs) == 0 {
		fallbackDirect = []string(sortedUniqueStrings(fallbackDirect))
		if len(fallbackDirect) > MaxProposalSourceRefs {
			fallbackDirect = fallbackDirect[:MaxProposalSourceRefs]
		}
		for _, r := range fallbackDirect {
			if t, hasRepoTime := sourceRefEventTimeInRepo(ctx.Snap, ctx.RepoID, r); hasRepoTime && t > maxTimeUS {
				maxTimeUS = t
			}
		}
		sourceRefs = fallbackDirect
	}
	if len(sourceRefs) == 0 {
		capLen := min(len(cleanFallback), MaxProposalSourceRefs)
		sourceRefs = []string(sortedUniqueStrings(cleanFallback[:capLen]))
	}
	if len(digestIDs) == 0 {
		evidenceRefs = slices.Clone(sourceRefs)
	} else {
		evidenceRefs = []string(mergeBoundedRefs(digestIDs, sourceRefs, MaxDomainRefs))
	}
	return evidenceRefs, sourceRefs, maxTimeUS, true
}

func validatedDeprecateReason(op llm.DeepDreamActiveOp, citedTimeUS, liveCreatedAtUS int64) (string, bool) {
	if citedTimeUS == 0 || citedTimeUS < liveCreatedAtUS {
		return "", false
	}
	if op.Reason == nil {
		return "", false
	}
	clean := textguard.SanitizeSingleLine(*op.Reason, 1024)
	if clean == "" {
		return "", false
	}
	return clean, true
}

func (ctx *activeApplyCtx) emitActiveProposal(
	mutations *[]dreamMutation,
	evidenceRefs []string,
	sourceRefs []string,
	targetID model.ProposalTargetID,
	baseRevID model.RevisionID,
	payload model.ProposalPayload,
) bool {
	prop := model.RevisionProposal{
		ProposalID:               model.NewRevisionProposalID(),
		ProposalRevisionID:       model.NewRevisionID(),
		ParentProposalRevisionID: nil,
		TargetKind:               payload.Kind,
		TargetID:                 &targetID,
		BaseRevisionID:           &baseRevID,
		Operation:                payload.Operation(),
		Payload:                  payload,
		EvidenceRefs:             sortedUniqueStrings(evidenceRefs),
		SourceCohortRefs:         sortedUniqueStrings(sourceRefs),
		Eligibility:              model.EligibilityManualRequired,
		Status:                   model.ProposalStatusPending,
		WaitingOn:                codec.NonNilSlice[model.ProposalWaitingOn]{},
		ReviewReason:             nil,
		CreatedBy:                model.ProposalCreatedByAgent,
		Acceptance:               nil,
		CreatedAtUS:              ctx.OccurredAtUS,
		ReviewedAtUS:             nil,
	}
	if len(prop.EvidenceRefs) > MaxDomainRefs {
		prop.EvidenceRefs = prop.EvidenceRefs[:MaxDomainRefs]
	}
	if len(prop.SourceCohortRefs) > MaxDomainRefs {
		prop.SourceCohortRefs = prop.SourceCohortRefs[:MaxDomainRefs]
	}
	if err := prop.Seal(); err != nil {
		return false
	}
	if err := prop.Validate(); err != nil {
		return false
	}
	if _, rejected := ctx.Snap.RejectedProposalKeys[prop.SuppressionKey()]; rejected {
		return false
	}
	if _, accepted := ctx.Snap.AcceptedProposalFPs[prop.Fingerprint]; accepted {
		return false
	}
	if _, dupFP := ctx.Snap.OpenProposalFPs[prop.Fingerprint]; dupFP {
		return false
	}
	if classifyProposalDeletion(ctx.Snap, prop) == deletionFixedSuppression || isProposalExfilBlocked(ctx.Snap, prop) {
		return false
	}
	if ctx.Snap.OpenProposalFPs == nil {
		ctx.Snap.OpenProposalFPs = make(map[[32]byte]struct{})
	}
	ctx.Snap.OpenProposalFPs[prop.Fingerprint] = struct{}{}
	cp := prop
	*mutations = append(*mutations, dreamMutation{Kind: mutationProposal, Proposal: &cp})
	return true
}

func applyActiveOps(
	ctx *activeApplyCtx,
	cluster activeCluster,
	output llm.DeepDreamActiveOutput,
	run *activeRunState,
) ([]dreamMutation, int) {
	ops := output.Ops
	if len(ops) > MaxActiveOpsPerCluster {
		ops = ops[:MaxActiveOpsPerCluster]
	}
	switch cluster.TargetKind {
	case model.ProposalTargetAtom:
		return applyActiveAtomOps(ctx, cluster.Atoms, ops, run)
	case model.ProposalTargetProcedure:
		return applyActiveProcedureOps(ctx, cluster.Procedures, ops, run)
	default:
		return nil, 0
	}
}

func applyActiveAtomOps(
	ctx *activeApplyCtx,
	clusterAtoms []model.Atom,
	ops []llm.DeepDreamActiveOp,
	run *activeRunState,
) ([]dreamMutation, int) {
	var mutations []dreamMutation
	applied := 0
	attemptedMerges := make(map[model.AtomID]struct{})
	byID := make(map[model.AtomID]model.Atom, len(clusterAtoms))
	for _, a := range clusterAtoms {
		byID[a.AtomID] = a
	}

	for _, op := range ops {
		if op.Action == llm.DreamActiveNoOp {
			continue
		}
		atomID, err := model.ParseAtomID(op.TargetID)
		if err != nil {
			continue
		}
		if op.Action == llm.DreamActiveMerge {
			attemptedMerges[atomID] = struct{}{}
			for _, raw := range op.MergeTargetIDs {
				if otherID, err := model.ParseAtomID(raw); err == nil {
					attemptedMerges[otherID] = struct{}{}
				}
			}
		}
		if _, already := run.TargetedAtoms[atomID]; already {
			continue
		}
		snapAtom, inCluster := byID[atomID]
		live, liveExists := ctx.Snap.Atoms[atomID]
		if !inCluster || !liveExists ||
			live.RevisionID != snapAtom.RevisionID ||
			live.LifecycleStatus != model.AtomLifecycleActive ||
			isAtomExfilBlocked(ctx.Snap, live) {
			continue
		}
		hasOpen := false
		for _, p := range ctx.Snap.Proposals {
			if proposalAlreadyOpenForAtom(p, live) {
				hasOpen = true
				break
			}
		}
		if hasOpen {
			continue
		}

		evidenceRefs, sourceRefs, citedTimeUS, ok := selectOpEvidence(ctx, op, live.EvidenceRefs)
		if !ok || len(evidenceRefs) == 0 || len(sourceRefs) == 0 {
			continue
		}
		target := model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: live.AtomID}

		switch op.Action {
		case llm.DreamActiveReplace:
			// Time monotonicity guard!
			if citedTimeUS == 0 || citedTimeUS < live.CreatedAtUS {
				continue
			}
			if op.RefinedAtom == nil {
				continue
			}
			baseDraft := live.Draft()
			mergedEv := mergeBoundedRefs(live.EvidenceRefs, sourceRefs, MaxDomainRefs)
			nextDraft, ok := buildRefinedAtomDraft(baseDraft, *op.RefinedAtom, mergedEv)
			if !ok {
				continue
			}
			if nextDraft.Value.Equal(live.Value) && nextDraft.Kind == live.Kind {
				continue
			}
			if textguard.AtomRefineStripsAllAnchors(live.Value, nextDraft.Value) {
				slog.Warn("rejected anchor-stripping deep dream active atom replace",
					"job_kind", Kind,
					"atom_id", live.AtomID.String(),
				)
				continue
			}
			pl := model.ProposalPayload{
				Kind: model.ProposalTargetAtom,
				Atom: &model.AtomProposalPayload{
					Operation: model.ProposalOpReplace,
					Draft:     &nextDraft,
				},
			}
			if pl.Validate(model.ProposalTargetAtom) == nil &&
				ctx.emitActiveProposal(&mutations, evidenceRefs, sourceRefs, target, live.RevisionID, pl) {
				run.TargetedAtoms[atomID] = struct{}{}
				applied++
			}

		case llm.DreamActiveMerge:
			if op.RefinedAtom == nil {
				continue
			}
			inputs := []model.Atom{live}
			seen := map[model.AtomID]struct{}{live.AtomID: {}}
			for _, raw := range op.MergeTargetIDs {
				otherID, err := model.ParseAtomID(raw)
				if err != nil {
					continue
				}
				if _, dup := seen[otherID]; dup {
					continue
				}
				if _, targeted := run.TargetedAtoms[otherID]; targeted {
					continue
				}
				seen[otherID] = struct{}{}
				snapOther, inC := byID[otherID]
				liveOther, exists := ctx.Snap.Atoms[otherID]
				if !inC || !exists ||
					liveOther.RevisionID != snapOther.RevisionID ||
					liveOther.LifecycleStatus != model.AtomLifecycleActive ||
					liveOther.Kind != live.Kind ||
					!liveOther.Scope.Contains(live.Scope) ||
					isAtomExfilBlocked(ctx.Snap, liveOther) {
					continue
				}
				otherOpen := false
				for _, p := range ctx.Snap.Proposals {
					if proposalAlreadyOpenForAtom(p, liveOther) {
						otherOpen = true
						break
					}
				}
				if otherOpen {
					continue
				}
				inputs = append(inputs, liveOther)
			}
			if len(inputs) < 2 {
				continue
			}
			revs := make([]model.RevisionID, len(inputs))
			mergedEv := codec.NonNilSlice[string](slices.Clone(sourceRefs))
			for i, a := range inputs {
				revs[i] = a.RevisionID
				mergedEv = mergeBoundedRefs(mergedEv, a.EvidenceRefs, MaxDomainRefs)
			}
			mergedRevRefs := sortedUniqueRevisions(revs)
			baseDraft := live.Draft()
			baseDraft.SupersedesRevisionRefs = mergedRevRefs
			nextDraft, ok := buildRefinedAtomDraft(baseDraft, *op.RefinedAtom, mergedEv)
			if !ok || nextDraft.Kind != live.Kind {
				continue
			}
			oldTexts := make([]string, len(inputs))
			for i, a := range inputs {
				oldTexts[i] = textguard.AtomFullText(a.Value)
			}
			newText := textguard.AtomFullText(nextDraft.Value)
			missing := textguard.MissingMergeSpecifics(oldTexts, newText)
			if len(missing) > 0 {
				slog.Warn("rejected lossy deep dream active atom merge",
					"job_kind", Kind,
					"atom_id", live.AtomID.String(),
					"missing", missing[:min(len(missing), 6)],
				)
				// Already recorded in attemptedMerges -> ZERO negative pair pollution!
				continue
			}
			nextDraft.SupersedesRevisionRefs = mergedRevRefs
			pl := model.ProposalPayload{
				Kind: model.ProposalTargetAtom,
				Atom: &model.AtomProposalPayload{
					Operation:          model.ProposalOpMerge,
					Draft:              &nextDraft,
					MergedRevisionRefs: mergedRevRefs,
				},
			}
			combinedEv := mergeBoundedRefs(mergedEv, evidenceRefs, MaxDomainRefs)
			if pl.Validate(model.ProposalTargetAtom) == nil &&
				ctx.emitActiveProposal(&mutations, combinedEv, sourceRefs, target, live.RevisionID, pl) {
				for _, a := range inputs {
					run.TargetedAtoms[a.AtomID] = struct{}{}
				}
				applied++
			}

		case llm.DreamActiveDeprecate:
			reason, ok := validatedDeprecateReason(op, citedTimeUS, live.CreatedAtUS)
			if !ok {
				continue
			}
			pl := model.ProposalPayload{
				Kind: model.ProposalTargetAtom,
				Atom: &model.AtomProposalPayload{
					Operation: model.ProposalOpDeprecate,
					Reason:    reason,
				},
			}
			if pl.Validate(model.ProposalTargetAtom) == nil &&
				ctx.emitActiveProposal(&mutations, evidenceRefs, sourceRefs, target, live.RevisionID, pl) {
				run.TargetedAtoms[atomID] = struct{}{}
				applied++
			}
		}
	}

	if len(clusterAtoms) >= 2 {
		type untouchedAtom struct {
			atom  model.Atom
			feats map[string]struct{}
		}
		var untouched []untouchedAtom
		for _, a := range clusterAtoms {
			if _, targeted := run.TargetedAtoms[a.AtomID]; targeted {
				continue
			}
			if _, attempted := attemptedMerges[a.AtomID]; attempted {
				continue
			}
			if live, ok := ctx.Snap.Atoms[a.AtomID]; ok && live.RevisionID == a.RevisionID {
				untouched = append(untouched, untouchedAtom{
					atom:  a,
					feats: textguard.FeatureSet(textguard.AtomSearchText(a.Value)),
				})
			}
		}
		pushNegativePairs(
			&run.NegativePairs,
			"active_atom",
			untouched,
			func(a, b untouchedAtom) bool {
				return atomsOverlap(a.atom, a.feats, b.atom, b.feats)
			},
			func(a untouchedAtom) (string, string) {
				return a.atom.AtomID.String(), a.atom.RevisionID.String()
			},
		)
	}

	return mutations, applied
}

func applyActiveProcedureOps(
	ctx *activeApplyCtx,
	clusterProcs []model.ProcedureRevision,
	ops []llm.DeepDreamActiveOp,
	run *activeRunState,
) ([]dreamMutation, int) {
	var mutations []dreamMutation
	applied := 0
	attemptedMerges := make(map[model.ProcedureID]struct{})
	byID := make(map[model.ProcedureID]model.ProcedureRevision, len(clusterProcs))
	for _, p := range clusterProcs {
		byID[p.ProcedureID] = p
	}

	for _, op := range ops {
		if op.Action == llm.DreamActiveNoOp {
			continue
		}
		procID, err := model.ParseProcedureID(op.TargetID)
		if err != nil {
			continue
		}
		if op.Action == llm.DreamActiveMerge {
			attemptedMerges[procID] = struct{}{}
			for _, raw := range op.MergeTargetIDs {
				if otherID, err := model.ParseProcedureID(raw); err == nil {
					attemptedMerges[otherID] = struct{}{}
				}
			}
		}
		if _, already := run.TargetedProcs[procID]; already {
			continue
		}
		snapProc, inCluster := byID[procID]
		liveEntry, liveExists := ctx.Snap.ActiveProcs[procID]
		if !inCluster || !liveExists {
			continue
		}
		live := liveEntry.Revision
		if live.RevisionID != snapProc.RevisionID || isProcExfilBlocked(ctx.Snap, live) {
			continue
		}
		hasOpen := false
		for _, p := range ctx.Snap.Proposals {
			if proposalAlreadyOpenForProcedure(p, live) {
				hasOpen = true
				break
			}
		}
		if hasOpen {
			continue
		}

		evidenceRefs, sourceRefs, citedTimeUS, ok := selectOpEvidence(ctx, op, live.Draft.EvidenceRefs)
		if !ok || len(evidenceRefs) == 0 || len(sourceRefs) == 0 {
			continue
		}
		target := model.ProposalTargetID{Kind: model.ProposalTargetProcedure, ProcedureID: live.ProcedureID}

		switch op.Action {
		case llm.DreamActiveReplace:
			// Time monotonicity guard!
			if citedTimeUS == 0 || citedTimeUS < live.CreatedAtUS {
				continue
			}
			if op.RefinedProcedure == nil {
				continue
			}
			mergedEv := mergeBoundedRefs(live.Draft.EvidenceRefs, sourceRefs, MaxDomainRefs)
			nextDraft, ok := buildRefinedProcedureDraft(live.Draft, *op.RefinedProcedure, mergedEv)
			if !ok {
				continue
			}
			if nextDraft.Equal(live.Draft) {
				continue
			}
			if textguard.ProcedureRewriteCollapsesContent(live.Draft, nextDraft) {
				slog.Warn("rejected collapsed deep dream active procedure replace",
					"job_kind", Kind,
					"procedure_id", live.ProcedureID.String(),
				)
				continue
			}
			pl := model.ProposalPayload{
				Kind: model.ProposalTargetProcedure,
				Procedure: &model.ProcedureProposalPayload{
					Operation: model.ProposalOpReplace,
					Draft:     &nextDraft,
				},
			}
			combinedEv := mergeBoundedRefs(mergedEv, evidenceRefs, MaxDomainRefs)
			if pl.Validate(model.ProposalTargetProcedure) == nil &&
				ctx.emitActiveProposal(&mutations, combinedEv, sourceRefs, target, live.RevisionID, pl) {
				run.TargetedProcs[procID] = struct{}{}
				applied++
			}

		case llm.DreamActiveMerge:
			if op.RefinedProcedure == nil {
				continue
			}
			inputs := []model.ProcedureRevision{live}
			seen := map[model.ProcedureID]struct{}{live.ProcedureID: {}}
			for _, raw := range op.MergeTargetIDs {
				otherID, err := model.ParseProcedureID(raw)
				if err != nil {
					continue
				}
				if _, dup := seen[otherID]; dup {
					continue
				}
				if _, targeted := run.TargetedProcs[otherID]; targeted {
					continue
				}
				seen[otherID] = struct{}{}
				snapOther, inC := byID[otherID]
				liveOtherEntry, exists := ctx.Snap.ActiveProcs[otherID]
				if !inC || !exists {
					continue
				}
				liveOther := liveOtherEntry.Revision
				if liveOther.RevisionID != snapOther.RevisionID ||
					liveOther.Draft.Kind != live.Draft.Kind ||
					!liveOther.Draft.Scope.Contains(live.Draft.Scope) ||
					isProcExfilBlocked(ctx.Snap, liveOther) {
					continue
				}
				otherOpen := false
				for _, p := range ctx.Snap.Proposals {
					if proposalAlreadyOpenForProcedure(p, liveOther) {
						otherOpen = true
						break
					}
				}
				if otherOpen {
					continue
				}
				inputs = append(inputs, liveOther)
			}
			if len(inputs) < 2 {
				continue
			}
			revs := make([]model.RevisionID, len(inputs))
			mergedEv := codec.NonNilSlice[string](slices.Clone(sourceRefs))
			for i, p := range inputs {
				revs[i] = p.RevisionID
				mergedEv = mergeBoundedRefs(mergedEv, p.Draft.EvidenceRefs, MaxDomainRefs)
			}
			mergedRevRefs := sortedUniqueRevisions(revs)
			nextDraft, ok := buildRefinedProcedureDraft(live.Draft, *op.RefinedProcedure, mergedEv)
			if !ok || nextDraft.Kind != live.Draft.Kind {
				continue
			}
			oldTexts := make([]string, len(inputs))
			for i, p := range inputs {
				oldTexts[i] = textguard.ProcedureFullText(p.Draft)
			}
			newText := textguard.ProcedureFullText(nextDraft)
			missing := textguard.MissingMergeSpecifics(oldTexts, newText)
			if len(missing) > 0 {
				slog.Warn("rejected lossy deep dream active procedure merge",
					"job_kind", Kind,
					"procedure_id", live.ProcedureID.String(),
					"missing", missing[:min(len(missing), 6)],
				)
				// Already recorded in attemptedMerges -> ZERO negative pair pollution!
				continue
			}
			pl := model.ProposalPayload{
				Kind: model.ProposalTargetProcedure,
				Procedure: &model.ProcedureProposalPayload{
					Operation:          model.ProposalOpMerge,
					Draft:              &nextDraft,
					MergedRevisionRefs: mergedRevRefs,
				},
			}
			combinedEv := mergeBoundedRefs(mergedEv, evidenceRefs, MaxDomainRefs)
			if pl.Validate(model.ProposalTargetProcedure) == nil &&
				ctx.emitActiveProposal(&mutations, combinedEv, sourceRefs, target, live.RevisionID, pl) {
				for _, p := range inputs {
					run.TargetedProcs[p.ProcedureID] = struct{}{}
				}
				applied++
			}

		case llm.DreamActiveDeprecate:
			reason, ok := validatedDeprecateReason(op, citedTimeUS, live.CreatedAtUS)
			if !ok {
				continue
			}
			pl := model.ProposalPayload{
				Kind: model.ProposalTargetProcedure,
				Procedure: &model.ProcedureProposalPayload{
					Operation: model.ProposalOpDeprecate,
					Reason:    reason,
				},
			}
			if pl.Validate(model.ProposalTargetProcedure) == nil &&
				ctx.emitActiveProposal(&mutations, evidenceRefs, sourceRefs, target, live.RevisionID, pl) {
				run.TargetedProcs[procID] = struct{}{}
				applied++
			}
		}
	}

	if len(clusterProcs) >= 2 {
		type untouchedProc struct {
			proc  model.ProcedureRevision
			feats map[string]struct{}
		}
		var untouched []untouchedProc
		for _, p := range clusterProcs {
			if _, targeted := run.TargetedProcs[p.ProcedureID]; targeted {
				continue
			}
			if _, attempted := attemptedMerges[p.ProcedureID]; attempted {
				continue
			}
			if liveEntry, ok := ctx.Snap.ActiveProcs[p.ProcedureID]; ok && liveEntry.Revision.RevisionID == p.RevisionID {
				untouched = append(untouched, untouchedProc{
					proc:  p,
					feats: textguard.FeatureSet(textguard.ProcedureSearchText(p.Draft)),
				})
			}
		}
		pushNegativePairs(
			&run.NegativePairs,
			"active_procedure",
			untouched,
			func(a, b untouchedProc) bool {
				return procsOverlap(a.proc, a.feats, b.proc, b.feats)
			},
			func(a untouchedProc) (string, string) {
				return a.proc.ProcedureID.String(), a.proc.RevisionID.String()
			},
		)
	}

	return mutations, applied
}
