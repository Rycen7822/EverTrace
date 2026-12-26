package dream

import (
	"log/slog"
	"slices"
	"sort"
	"strings"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/memory/llm"
	"evertrace/memory/pipeline/extract"
	"evertrace/memory/pipeline/textguard"
	"evertrace/storage/store"
)

type activeCluster struct {
	TargetKind model.ProposalTargetKind
	Atoms      []model.Atom
	Procedures []model.ProcedureRevision
}

type preparedActiveCall struct {
	Cluster activeCluster
	Input   llm.DeepDreamActiveInput
	ObsRefs []string
}

type activeApplyCtx struct {
	DB           *repoDB
	Emitter      *extract.ProposalEmitter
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

type activeItemEntry[T any] struct {
	item  T
	seq   int64
	feats map[string]struct{}
}

type activeDigestFeats struct {
	digest model.SemanticDigest
	feats  map[string]struct{}
}

type prioritizedActiveCluster struct {
	priority int
	cluster  activeCluster
}

func appendOverlappingClusters[T any](
	clusters *[]prioritizedActiveCluster,
	entries []activeItemEntry[T],
	scopeKind string,
	hasNewDigests bool,
	db *repoDB,
	overlap func(a, b activeItemEntry[T]) bool,
	idRev func(T) (string, string),
	buildCluster func([]T) activeCluster,
) {
	for _, idxs := range groupIndices(entries, func(a, b activeItemEntry[T]) bool {
		if !overlap(a, b) {
			return false
		}
		idA, revA := idRev(a.item)
		idB, revB := idRev(b.item)
		return !db.IsNegativePair(scopeKind, idA, revA, idB, revB)
	}) {
		if len(idxs) < 2 {
			continue
		}
		fresh := hasNewDigests
		if !fresh {
			for _, idx := range idxs {
				if entries[idx].seq > db.LastRunSeq {
					fresh = true
					break
				}
			}
		}
		if !fresh {
			continue
		}
		capLen := min(len(idxs), MaxActiveClusterItems)
		group := make([]T, capLen)
		for i := 0; i < capLen; i++ {
			group[i] = entries[idxs[i]].item
		}
		*clusters = append(*clusters, prioritizedActiveCluster{
			priority: len(group),
			cluster:  buildCluster(group),
		})
	}
}

func selectStaleActiveItems[T any, ID comparable](
	entries []activeItemEntry[T],
	already map[ID]struct{},
	idOf func(T) ID,
	newDigests []activeDigestFeats,
) []T {
	stale := make([]T, 0, MaxActiveClusterItems)
	for _, entry := range entries {
		if len(stale) >= MaxActiveClusterItems {
			break
		}
		if _, skip := already[idOf(entry.item)]; skip {
			continue
		}
		for _, d := range newDigests {
			if textguard.LexicalSimilarity(entry.feats, d.feats) >= StaleDigestSimilarity {
				stale = append(stale, entry.item)
				break
			}
		}
	}
	return stale
}

func prepareActiveCalls(db *repoDB, remainingBudget int) []preparedActiveCall {
	if remainingBudget <= 0 || db == nil {
		return nil
	}

	newDigests := make([]activeDigestFeats, 0)
	for _, entry := range db.listRepoDigests() {
		if entry.Seq <= db.LastRunSeq {
			continue
		}
		if DigestHasSuppressedDirectRef(db, entry.Digest) {
			continue
		}
		newDigests = append(newDigests, activeDigestFeats{
			digest: entry.Digest,
			feats:  digestFeatureSet(entry.Digest),
		})
	}
	hasNewDigests := len(newDigests) > 0

	activeAtoms := make([]activeItemEntry[model.Atom], 0)
	for _, row := range db.listActiveAtoms() {
		atom := row.Atom
		aRepo, _, ok := scopeRepoAndWorktree(atom.Scope)
		if !ok || aRepo != db.RepoID {
			continue
		}
		if isAtomExfilBlocked(db, atom) || db.IsDormant(atom.AtomID.String()) {
			continue
		}
		if db.hasOpenAtomProposal(atom) {
			continue
		}
		activeAtoms = append(activeAtoms, activeItemEntry[model.Atom]{
			item:  atom,
			seq:   row.Seq,
			feats: textguard.FeatureSet(textguard.AtomSearchText(atom.Value)),
		})
	}
	sort.Slice(activeAtoms, func(i, j int) bool {
		return activeAtoms[i].item.AtomID < activeAtoms[j].item.AtomID
	})

	activeProcList := make([]activeItemEntry[model.ProcedureRevision], 0)
	for _, active := range db.listActiveProcs() {
		if isProcExfilBlocked(db, active.Revision) || db.IsDormant(active.Revision.ProcedureID.String()) {
			continue
		}
		if db.hasOpenProcedureProposal(active.Revision) {
			continue
		}
		activeProcList = append(activeProcList, activeItemEntry[model.ProcedureRevision]{
			item:  active.Revision,
			seq:   active.Seq,
			feats: textguard.FeatureSet(textguard.ProcedureSearchText(active.Revision.Draft)),
		})
	}
	sort.Slice(activeProcList, func(i, j int) bool {
		return activeProcList[i].item.ProcedureID < activeProcList[j].item.ProcedureID
	})

	var clusters []prioritizedActiveCluster

	appendOverlappingClusters(
		&clusters, activeAtoms, "active_atom", hasNewDigests, db,
		func(a, b activeItemEntry[model.Atom]) bool {
			return atomsOverlap(a.item, a.feats, b.item, b.feats)
		},
		func(a model.Atom) (string, string) { return a.AtomID.String(), a.RevisionID.String() },
		func(group []model.Atom) activeCluster {
			return activeCluster{TargetKind: model.ProposalTargetAtom, Atoms: group}
		},
	)

	appendOverlappingClusters(
		&clusters, activeProcList, "active_procedure", hasNewDigests, db,
		func(a, b activeItemEntry[model.ProcedureRevision]) bool {
			return procsOverlap(a.item, a.feats, b.item, b.feats)
		},
		func(p model.ProcedureRevision) (string, string) { return p.ProcedureID.String(), p.RevisionID.String() },
		func(group []model.ProcedureRevision) activeCluster {
			return activeCluster{TargetKind: model.ProposalTargetProcedure, Procedures: group}
		},
	)

	clusteredProcs := make(map[model.ProcedureID]struct{})
	for _, c := range clusters {
		for _, p := range c.cluster.Procedures {
			clusteredProcs[p.ProcedureID] = struct{}{}
		}
	}

	if hasNewDigests {
		if staleProcs := selectStaleActiveItems(
			activeProcList, clusteredProcs,
			func(p model.ProcedureRevision) model.ProcedureID { return p.ProcedureID },
			newDigests,
		); len(staleProcs) > 0 {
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
		if staleAtoms := selectStaleActiveItems(
			activeAtoms, clusteredAtoms,
			func(a model.Atom) model.AtomID { return a.AtomID },
			newDigests,
		); len(staleAtoms) > 0 {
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
		calls[i] = buildActiveCall(db, c.cluster)
	}
	return calls
}

func buildActiveCall(db *repoDB, cluster activeCluster) preparedActiveCall {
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
		pubByProc := make(map[model.ProcedureID]model.ProcedurePublicationState)
		for _, ap := range db.listActiveProcs() {
			pubByProc[ap.Revision.ProcedureID] = ap.PublicationState
		}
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
			if pubState := pubByProc[proc.ProcedureID]; pubState != "" {
				pub := string(pubState)
				usageFB = &llm.ProcedureUsageFeedback{PublicationState: &pub}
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

	recentDigests, snippets, obsRefs := collectGroundedDigestsAndSnippets(db, citedRefs, clusterFeatures, db.RepoID)

	var latestEvidenceTimeUS int64
	for _, summary := range recentDigests {
		digID, err := model.ParseSemanticDigestID(summary.DigestID)
		if err != nil {
			continue
		}
		entry, ok := db.getDigest(digID)
		if !ok {
			continue
		}
		t := episodeEventTimeUS(db, entry.Digest, entry.Digest.CreatedAtUS)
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
			RepositoryName:       db.RepoDisplayName,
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
		entry, exists := ctx.DB.getDigest(digID)
		if !exists {
			continue
		}
		if DigestHasSuppressedDirectRef(ctx.DB, entry.Digest) {
			continue
		}
		digestIDs = append(digestIDs, raw)
		t := episodeEventTimeUS(ctx.DB, entry.Digest, entry.Digest.CreatedAtUS)
		if t > maxTimeUS {
			maxTimeUS = t
		}
		for i, direct := range entry.Digest.SelectedDirectRefs {
			if ctx.DB.IsDirectRefExfilBlocked(direct) {
				continue
			}
			validDirectRefs[direct] = struct{}{}
			if i < 4 {
				fallbackDirect = append(fallbackDirect, direct)
			}
		}
	}
	if len(op.SupportingDigests) > 0 && len(digestIDs) == 0 {
		return nil, nil, 0, false
	}
	digestIDs = []string(sortedUniqueStrings(digestIDs))

	cleanFallback := make([]string, 0, len(fallbackRefs))
	fallbackSet := make(map[string]struct{}, len(fallbackRefs))
	for _, r := range fallbackRefs {
		if ctx.DB.IsDirectRefExfilBlocked(r) {
			continue
		}
		if digID, err := model.ParseSemanticDigestID(r); err == nil {
			if ctx.DB.IsDigestSecondaryBlocked(digID) {
				continue
			}
			if dEntry, exists := ctx.DB.getDigest(digID); exists && DigestHasSuppressedDirectRef(ctx.DB, dEntry.Digest) {
				continue
			}
		}
		cleanFallback = append(cleanFallback, r)
		fallbackSet[r] = struct{}{}
	}
	for _, r := range op.SupportingRefs {
		if ctx.DB.IsDirectRefExfilBlocked(r) {
			continue
		}
		t, hasRepoTime := sourceRefEventTimeInRepo(ctx.DB, ctx.RepoID, r)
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
			if t, hasRepoTime := sourceRefEventTimeInRepo(ctx.DB, ctx.RepoID, r); hasRepoTime && t > maxTimeUS {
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
	evidenceRefs []string,
	sourceRefs []string,
	targetID model.ProposalTargetID,
	baseRevID model.RevisionID,
	payload model.ProposalPayload,
) (bool, error) {
	evRefs := []string(sortedUniqueStrings(evidenceRefs))
	if len(evRefs) > MaxDomainRefs {
		evRefs = evRefs[:MaxDomainRefs]
	}
	cohortRefs := []string(sortedUniqueStrings(sourceRefs))
	if len(cohortRefs) > MaxDomainRefs {
		cohortRefs = cohortRefs[:MaxDomainRefs]
	}
	probe := model.RevisionProposal{
		TargetKind:       payload.Kind,
		TargetID:         &targetID,
		BaseRevisionID:   &baseRevID,
		Operation:        payload.Operation(),
		Payload:          payload,
		EvidenceRefs:     codec.NonNilSlice[string](evRefs),
		SourceCohortRefs: codec.NonNilSlice[string](cohortRefs),
	}
	if classifyProposalDeletion(ctx.DB, probe) == deletionFixedSuppression || isProposalExfilBlocked(ctx.DB, probe) {
		return false, nil
	}
	return ctx.Emitter.SubmitProposal(evRefs, cohortRefs, payload.Kind, &targetID, &baseRevID, payload.Operation(), payload)
}

type activeTargetSpec[ID comparable, T any] struct {
	targetKind       model.ProposalTargetKind
	negPairScopeKind string
	parseID          func(string) (ID, error)
	idOf             func(T) ID
	revOf            func(T) model.RevisionID
	createdAtUS      func(T) int64
	evidenceRefs     func(T) []string
	targetID         func(ID) model.ProposalTargetID
	lookupLive       func(*repoDB, ID) (T, bool)
	isEligibleLive   func(*repoDB, T, T) bool
	hasOpenProposal  func(*repoDB, T) bool
	mergeCompatible  func(live, other T) bool
	buildReplace     func(live T, op llm.DeepDreamActiveOp, evidenceRefs, sourceRefs []string) (model.ProposalPayload, []string, bool)
	buildMerge       func(
		live T, inputs []T, op llm.DeepDreamActiveOp,
		mergedRevRefs codec.NonNilSlice[model.RevisionID], mergedEv codec.NonNilSlice[string],
	) (model.ProposalPayload, bool)
	buildDeprecate func(reason string) model.ProposalPayload
	features       func(T) map[string]struct{}
	overlaps       func(a T, fa map[string]struct{}, b T, fb map[string]struct{}) bool
	idRev          func(T) (string, string)
}

func applyActiveTargetOps[ID comparable, T any](
	ctx *activeApplyCtx,
	clusterItems []T,
	ops []llm.DeepDreamActiveOp,
	targeted map[ID]struct{},
	negPairs *[]NegativePair,
	spec activeTargetSpec[ID, T],
) (int, error) {
	applied := 0
	attemptedMerges := make(map[ID]struct{})
	byID := make(map[ID]T, len(clusterItems))
	for _, item := range clusterItems {
		byID[spec.idOf(item)] = item
	}

	for _, op := range ops {
		if op.Action == llm.DreamActiveNoOp {
			continue
		}
		itemID, err := spec.parseID(op.TargetID)
		if err != nil {
			continue
		}
		if op.Action == llm.DreamActiveMerge {
			attemptedMerges[itemID] = struct{}{}
			for _, raw := range op.MergeTargetIDs {
				if otherID, err := spec.parseID(raw); err == nil {
					attemptedMerges[otherID] = struct{}{}
				}
			}
		}
		if _, already := targeted[itemID]; already {
			continue
		}
		snapItem, inCluster := byID[itemID]
		live, liveExists := spec.lookupLive(ctx.DB, itemID)
		if !inCluster || !liveExists || !spec.isEligibleLive(ctx.DB, live, snapItem) || spec.hasOpenProposal(ctx.DB, live) {
			continue
		}

		evidenceRefs, sourceRefs, citedTimeUS, ok := selectOpEvidence(ctx, op, spec.evidenceRefs(live))
		if !ok || len(evidenceRefs) == 0 || len(sourceRefs) == 0 {
			continue
		}
		target := spec.targetID(itemID)

		switch op.Action {
		case llm.DreamActiveReplace:
			if citedTimeUS == 0 || citedTimeUS < spec.createdAtUS(live) {
				continue
			}
			pl, emitEv, ok := spec.buildReplace(live, op, evidenceRefs, sourceRefs)
			if !ok || pl.Validate(spec.targetKind) != nil {
				continue
			}
			emitted, err := ctx.emitActiveProposal(emitEv, sourceRefs, target, spec.revOf(live), pl)
			if err != nil {
				return applied, err
			}
			if emitted {
				targeted[itemID] = struct{}{}
				applied++
			}

		case llm.DreamActiveMerge:
			inputs := []T{live}
			seen := map[ID]struct{}{itemID: {}}
			for _, raw := range op.MergeTargetIDs {
				otherID, err := spec.parseID(raw)
				if err != nil {
					continue
				}
				if _, dup := seen[otherID]; dup {
					continue
				}
				if _, used := targeted[otherID]; used {
					continue
				}
				seen[otherID] = struct{}{}
				snapOther, inC := byID[otherID]
				liveOther, exists := spec.lookupLive(ctx.DB, otherID)
				if !inC || !exists ||
					!spec.isEligibleLive(ctx.DB, liveOther, snapOther) ||
					!spec.mergeCompatible(live, liveOther) ||
					spec.hasOpenProposal(ctx.DB, liveOther) {
					continue
				}
				inputs = append(inputs, liveOther)
			}
			if len(inputs) < 2 {
				continue
			}
			revs := make([]model.RevisionID, len(inputs))
			mergedEv := codec.NonNilSlice[string](slices.Clone(sourceRefs))
			for i, item := range inputs {
				revs[i] = spec.revOf(item)
				mergedEv = mergeBoundedRefs(mergedEv, spec.evidenceRefs(item), MaxDomainRefs)
			}
			mergedRevRefs := sortedUniqueRevisions(revs)
			pl, ok := spec.buildMerge(live, inputs, op, mergedRevRefs, mergedEv)
			if !ok || pl.Validate(spec.targetKind) != nil {
				continue
			}
			combinedEv := mergeBoundedRefs(mergedEv, evidenceRefs, MaxDomainRefs)
			emitted, err := ctx.emitActiveProposal(combinedEv, sourceRefs, target, spec.revOf(live), pl)
			if err != nil {
				return applied, err
			}
			if emitted {
				for _, item := range inputs {
					targeted[spec.idOf(item)] = struct{}{}
				}
				applied++
			}

		case llm.DreamActiveDeprecate:
			reason, ok := validatedDeprecateReason(op, citedTimeUS, spec.createdAtUS(live))
			if !ok {
				continue
			}
			pl := spec.buildDeprecate(reason)
			if pl.Validate(spec.targetKind) != nil {
				continue
			}
			emitted, err := ctx.emitActiveProposal(evidenceRefs, sourceRefs, target, spec.revOf(live), pl)
			if err != nil {
				return applied, err
			}
			if emitted {
				targeted[itemID] = struct{}{}
				applied++
			}
		}
	}

	if len(clusterItems) >= 2 {
		type untouchedItem struct {
			item  T
			feats map[string]struct{}
		}
		var untouched []untouchedItem
		for _, item := range clusterItems {
			id := spec.idOf(item)
			if _, used := targeted[id]; used {
				continue
			}
			if _, attempted := attemptedMerges[id]; attempted {
				continue
			}
			if live, ok := spec.lookupLive(ctx.DB, id); ok && spec.revOf(live) == spec.revOf(item) {
				untouched = append(untouched, untouchedItem{
					item:  item,
					feats: spec.features(item),
				})
			}
		}
		pushNegativePairs(
			negPairs,
			spec.negPairScopeKind,
			untouched,
			func(a, b untouchedItem) bool { return spec.overlaps(a.item, a.feats, b.item, b.feats) },
			func(a untouchedItem) (string, string) { return spec.idRev(a.item) },
		)
	}

	return applied, nil
}

var activeAtomSpec = activeTargetSpec[model.AtomID, model.Atom]{
	targetKind:       model.ProposalTargetAtom,
	negPairScopeKind: "active_atom",
	parseID:          model.ParseAtomID,
	idOf:             func(a model.Atom) model.AtomID { return a.AtomID },
	revOf:            func(a model.Atom) model.RevisionID { return a.RevisionID },
	createdAtUS:      func(a model.Atom) int64 { return a.CreatedAtUS },
	evidenceRefs:     func(a model.Atom) []string { return a.EvidenceRefs },
	targetID: func(id model.AtomID) model.ProposalTargetID {
		return model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: id}
	},
	lookupLive: func(db *repoDB, id model.AtomID) (model.Atom, bool) {
		return db.getCurrentAtom(id)
	},
	isEligibleLive: func(db *repoDB, live, snapItem model.Atom) bool {
		return live.RevisionID == snapItem.RevisionID &&
			live.LifecycleStatus == model.AtomLifecycleActive &&
			!isAtomExfilBlocked(db, live)
	},
	hasOpenProposal: func(db *repoDB, a model.Atom) bool { return db.hasOpenAtomProposal(a) },
	mergeCompatible: func(live, other model.Atom) bool {
		return other.Kind == live.Kind && other.Scope.Contains(live.Scope)
	},
	buildReplace: func(live model.Atom, op llm.DeepDreamActiveOp, evidenceRefs, sourceRefs []string) (model.ProposalPayload, []string, bool) {
		if op.RefinedAtom == nil {
			return model.ProposalPayload{}, nil, false
		}
		mergedEv := mergeBoundedRefs(live.EvidenceRefs, sourceRefs, MaxDomainRefs)
		nextDraft, ok := buildRefinedAtomDraft(live.Draft(), *op.RefinedAtom, mergedEv)
		if !ok || (nextDraft.Value.Equal(live.Value) && nextDraft.Kind == live.Kind) {
			return model.ProposalPayload{}, nil, false
		}
		if textguard.AtomRefineStripsAllAnchors(live.Value, nextDraft.Value) {
			slog.Warn("rejected anchor-stripping deep dream active atom replace",
				"job_kind", Kind, "atom_id", live.AtomID.String())
			return model.ProposalPayload{}, nil, false
		}
		return model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{Operation: model.ProposalOpReplace, Draft: &nextDraft},
		}, evidenceRefs, true
	},
	buildMerge: func(
		live model.Atom,
		inputs []model.Atom,
		op llm.DeepDreamActiveOp,
		mergedRevRefs codec.NonNilSlice[model.RevisionID],
		mergedEv codec.NonNilSlice[string],
	) (model.ProposalPayload, bool) {
		if op.RefinedAtom == nil {
			return model.ProposalPayload{}, false
		}
		baseDraft := live.Draft()
		baseDraft.SupersedesRevisionRefs = mergedRevRefs
		nextDraft, ok := buildRefinedAtomDraft(baseDraft, *op.RefinedAtom, mergedEv)
		if !ok || nextDraft.Kind != live.Kind {
			return model.ProposalPayload{}, false
		}
		oldTexts := make([]string, len(inputs))
		for i, a := range inputs {
			oldTexts[i] = textguard.AtomFullText(a.Value)
		}
		if missing := textguard.MissingMergeSpecifics(oldTexts, textguard.AtomFullText(nextDraft.Value)); len(missing) > 0 {
			slog.Warn("rejected lossy deep dream active atom merge",
				"job_kind", Kind, "atom_id", live.AtomID.String(), "missing", missing[:min(len(missing), 6)])
			return model.ProposalPayload{}, false
		}
		nextDraft.SupersedesRevisionRefs = mergedRevRefs
		return model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{
				Operation:          model.ProposalOpMerge,
				Draft:              &nextDraft,
				MergedRevisionRefs: mergedRevRefs,
			},
		}, true
	},
	buildDeprecate: func(reason string) model.ProposalPayload {
		return model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{Operation: model.ProposalOpDeprecate, Reason: reason},
		}
	},
	features: func(a model.Atom) map[string]struct{} { return textguard.FeatureSet(textguard.AtomSearchText(a.Value)) },
	overlaps: atomsOverlap,
	idRev:    func(a model.Atom) (string, string) { return a.AtomID.String(), a.RevisionID.String() },
}

var activeProcedureSpec = activeTargetSpec[model.ProcedureID, model.ProcedureRevision]{
	targetKind:       model.ProposalTargetProcedure,
	negPairScopeKind: "active_procedure",
	parseID:          model.ParseProcedureID,
	idOf:             func(p model.ProcedureRevision) model.ProcedureID { return p.ProcedureID },
	revOf:            func(p model.ProcedureRevision) model.RevisionID { return p.RevisionID },
	createdAtUS:      func(p model.ProcedureRevision) int64 { return p.CreatedAtUS },
	evidenceRefs:     func(p model.ProcedureRevision) []string { return p.Draft.EvidenceRefs },
	targetID: func(id model.ProcedureID) model.ProposalTargetID {
		return model.ProposalTargetID{Kind: model.ProposalTargetProcedure, ProcedureID: id}
	},
	lookupLive: func(db *repoDB, id model.ProcedureID) (model.ProcedureRevision, bool) {
		entry, ok := db.getCurrentActiveProc(id)
		return entry.Revision, ok
	},
	isEligibleLive: func(db *repoDB, live, snapItem model.ProcedureRevision) bool {
		return live.RevisionID == snapItem.RevisionID && !isProcExfilBlocked(db, live)
	},
	hasOpenProposal: func(db *repoDB, p model.ProcedureRevision) bool { return db.hasOpenProcedureProposal(p) },
	mergeCompatible: func(live, other model.ProcedureRevision) bool {
		return other.Draft.Kind == live.Draft.Kind && other.Draft.Scope.Contains(live.Draft.Scope)
	},
	buildReplace: func(
		live model.ProcedureRevision,
		op llm.DeepDreamActiveOp,
		evidenceRefs, sourceRefs []string,
	) (model.ProposalPayload, []string, bool) {
		if op.RefinedProcedure == nil {
			return model.ProposalPayload{}, nil, false
		}
		mergedEv := mergeBoundedRefs(live.Draft.EvidenceRefs, sourceRefs, MaxDomainRefs)
		nextDraft, ok := buildRefinedProcedureDraft(live.Draft, *op.RefinedProcedure, mergedEv)
		if !ok || nextDraft.Equal(live.Draft) {
			return model.ProposalPayload{}, nil, false
		}
		if textguard.ProcedureRewriteCollapsesContent(live.Draft, nextDraft) {
			slog.Warn("rejected collapsed deep dream active procedure replace",
				"job_kind", Kind, "procedure_id", live.ProcedureID.String())
			return model.ProposalPayload{}, nil, false
		}
		combinedEv := mergeBoundedRefs(mergedEv, evidenceRefs, MaxDomainRefs)
		return model.ProposalPayload{
			Kind:      model.ProposalTargetProcedure,
			Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpReplace, Draft: &nextDraft},
		}, combinedEv, true
	},
	buildMerge: func(
		live model.ProcedureRevision,
		inputs []model.ProcedureRevision,
		op llm.DeepDreamActiveOp,
		mergedRevRefs codec.NonNilSlice[model.RevisionID],
		mergedEv codec.NonNilSlice[string],
	) (model.ProposalPayload, bool) {
		if op.RefinedProcedure == nil {
			return model.ProposalPayload{}, false
		}
		nextDraft, ok := buildRefinedProcedureDraft(live.Draft, *op.RefinedProcedure, mergedEv)
		if !ok || nextDraft.Kind != live.Draft.Kind {
			return model.ProposalPayload{}, false
		}
		oldTexts := make([]string, len(inputs))
		for i, p := range inputs {
			oldTexts[i] = textguard.ProcedureFullText(p.Draft)
		}
		if missing := textguard.MissingMergeSpecifics(oldTexts, textguard.ProcedureFullText(nextDraft)); len(missing) > 0 {
			slog.Warn("rejected lossy deep dream active procedure merge",
				"job_kind", Kind, "procedure_id", live.ProcedureID.String(), "missing", missing[:min(len(missing), 6)])
			return model.ProposalPayload{}, false
		}
		return model.ProposalPayload{
			Kind: model.ProposalTargetProcedure,
			Procedure: &model.ProcedureProposalPayload{
				Operation:          model.ProposalOpMerge,
				Draft:              &nextDraft,
				MergedRevisionRefs: mergedRevRefs,
			},
		}, true
	},
	buildDeprecate: func(reason string) model.ProposalPayload {
		return model.ProposalPayload{
			Kind:      model.ProposalTargetProcedure,
			Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpDeprecate, Reason: reason},
		}
	},
	features: func(p model.ProcedureRevision) map[string]struct{} {
		return textguard.FeatureSet(textguard.ProcedureSearchText(p.Draft))
	},
	overlaps: procsOverlap,
	idRev:    func(p model.ProcedureRevision) (string, string) { return p.ProcedureID.String(), p.RevisionID.String() },
}

func applyActiveOps(
	ctx *activeApplyCtx,
	cluster activeCluster,
	output llm.DeepDreamActiveOutput,
	run *activeRunState,
) (int, error) {
	ops := output.Ops
	if len(ops) > MaxActiveOpsPerCluster {
		ops = ops[:MaxActiveOpsPerCluster]
	}
	switch cluster.TargetKind {
	case model.ProposalTargetAtom:
		return applyActiveTargetOps(ctx, cluster.Atoms, ops, run.TargetedAtoms, &run.NegativePairs, activeAtomSpec)
	case model.ProposalTargetProcedure:
		return applyActiveTargetOps(ctx, cluster.Procedures, ops, run.TargetedProcs, &run.NegativePairs, activeProcedureSpec)
	default:
		return 0, nil
	}
}
