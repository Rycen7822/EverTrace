package distill

import (
	"cmp"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/memory/llm"
	"evertrace/memory/pipeline/extract"
	"evertrace/memory/pipeline/textguard"
)

func ApplyProcedurePatchOps(
	base model.ProcedureDraft,
	ops []llm.ProcedurePatchOp,
	evidenceRefs []string,
) (model.ProcedureDraft, bool) {
	if len(ops) == 0 {
		return model.ProcedureDraft{}, false
	}
	next := base.Clone()
	for _, op := range ops {
		switch op.Op {
		case llm.PatchOpSetDescription:
			if s := strings.TrimSpace(op.Summary); s != "" {
				next.Summary = s
			}
		case llm.PatchOpAddWhenGoal:
			pushUniqueCapped(&next.When.Goals, op.Value, 8)
		case llm.PatchOpAddWhenSignal:
			pushUniqueCapped(&next.When.Signals, op.Value, 8)
		case llm.PatchOpAddWhenTarget:
			pushUniqueCapped(&next.When.Targets, op.Value, 8)
		case llm.PatchOpAddWhenRequire:
			pushUniqueCapped(&next.When.Requires, op.Value, 8)
		case llm.PatchOpAddWhenExclude:
			pushUniqueCapped(&next.When.Excludes, op.Value, 8)
		case llm.PatchOpReplaceStage:
			if op.Index >= 0 && op.Index < len(next.Actions.Stages) {
				if s := strings.TrimSpace(op.Stage); s != "" {
					next.Actions.Stages[op.Index] = s
				}
			} else {
				slog.Debug("skipped out-of-range replace_stage patch op",
					"index", op.Index, "stages_len", len(next.Actions.Stages))
			}
		case llm.PatchOpAppendStage:
			pushUniqueCapped(&next.Actions.Stages, op.Stage, 5)
		case llm.PatchOpAppendPitfall:
			pushUniqueCapped(&next.Pitfalls, op.Pitfall, 4)
		case llm.PatchOpAppendAvoid:
			pushUniqueCapped(&next.Actions.Avoid, op.Item, 8)
		case llm.PatchOpUpsertBranch:
			cleanLabel := strings.TrimSpace(op.Label)
			cleanStages := make(codec.NonNilSlice[string], 0, min(len(op.Stages), 5))
			for _, s := range op.Stages {
				if t := strings.TrimSpace(s); t != "" {
					cleanStages = append(cleanStages, t)
					if len(cleanStages) >= 5 {
						break
					}
				}
			}
			if cleanLabel == "" || len(cleanStages) == 0 {
				continue
			}
			updated := false
			for i := range next.Actions.Branches {
				if next.Actions.Branches[i].Label == cleanLabel {
					next.Actions.Branches[i].Stages = cleanStages
					updated = true
					break
				}
			}
			if !updated && len(next.Actions.Branches) < 8 {
				next.Actions.Branches = append(next.Actions.Branches, model.ProcedureBranch{
					Label:     cleanLabel,
					Condition: model.DefaultProcedureConstraintExpr(true),
					Stages:    cleanStages,
				})
			}
		}
	}
	next.EvidenceRefs = codec.NonNilSlice[string](sortedUniqueStrings(evidenceRefs))
	textguard.NormalizeProcedureDraft(&next)
	if next.Equal(base) || !textguard.ValidateProcedureContentQuality(next) {
		return model.ProcedureDraft{}, false
	}
	if err := next.Validate(); err != nil {
		return model.ProcedureDraft{}, false
	}
	return next, true
}

func BuildValidatedProcedureDraft(
	scope model.Scope,
	content llm.ProviderProcedureContent,
	evidenceRefs []string,
) (model.ProcedureDraft, bool) {
	if content.StageAlignment != nil {
		return model.ProcedureDraft{}, false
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
		EvidenceRefs:        codec.NonNilSlice[string](sortedUniqueStrings(evidenceRefs)),
		SupportRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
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

func PairTopicSimilarity(
	leftFeatures, rightFeatures map[string]struct{},
	leftVec, rightVec []float32,
) (score float64, threshold float64) {
	lex := textguard.LexicalSimilarity(leftFeatures, rightFeatures)
	if len(leftVec) > 0 && len(rightVec) > 0 {
		cos := max(extract.CosineSimilarity(leftVec, rightVec), 0.0)
		return 0.65*cos + 0.35*lex, TopicHybridThreshold
	}
	return lex, TopicLexicalThreshold
}

func SelectFocusedCluster(
	newBatch []RepoDigestEntry,
	history []RepoDigestEntry,
	existing []ExistingProcedureEntry,
	mode config.ProcedureDistillationMode,
	digestVecs map[string][]float32,
	existingVecs map[string][]float32,
) *FocusedCluster {
	if len(newBatch) == 0 || mode == config.ProcedureDistillationOff {
		return nil
	}

	matchedNew := make(map[int]struct{})
	matchedExisting := make(map[int]struct{})
	for ni, entry := range newBatch {
		nvec := digestVecs[entry.DigestID.String()]
		for ei, proc := range existing {
			evec := existingVecs[proc.CandidateID]
			sim, thresh := PairTopicSimilarity(entry.Features, proc.Features, nvec, evec)
			if sim >= thresh {
				matchedNew[ni] = struct{}{}
				matchedExisting[ei] = struct{}{}
			}
		}
	}
	if len(matchedNew) > 0 {
		focusedNew := make([]RepoDigestEntry, 0, len(matchedNew))
		for i := range newBatch {
			if _, ok := matchedNew[i]; ok {
				focusedNew = append(focusedNew, newBatch[i])
			}
		}
		focusedExisting := make([]ExistingProcedureEntry, 0, len(matchedExisting))
		for i := range existing {
			if _, ok := matchedExisting[i]; ok {
				focusedExisting = append(focusedExisting, existing[i])
			}
		}
		features := unionDigestFeatures(focusedNew)
		supporting := SelectSupportingDigests(history, focusedExisting, features)
		return &FocusedCluster{
			NewDigests:         focusedNew,
			SupportingDigests:  supporting,
			ExistingProcedures: SelectExistingForPrompt(focusedExisting, features),
		}
	}
	if mode == config.ProcedureDistillationSeededOnly {
		return nil
	}

	type poolItem struct {
		isNew bool
		entry RepoDigestEntry
	}
	histStart := 0
	if len(history) > MaxClusterHistoryDigests {
		histStart = len(history) - MaxClusterHistoryDigests
	}
	pool := make([]poolItem, 0, len(newBatch)+(len(history)-histStart))
	for _, e := range newBatch {
		pool = append(pool, poolItem{isNew: true, entry: e})
	}
	for _, e := range history[histStart:] {
		pool = append(pool, poolItem{isNew: false, entry: e})
	}

	n := len(pool)
	visited := make([]bool, n)
	var (
		hasBest      bool
		bestCompSize int
		bestNewCount int
		bestComp     []int
	)
	for start := 0; start < len(newBatch); start++ {
		if visited[start] {
			continue
		}
		queue := []int{start}
		visited[start] = true
		var comp []int
		for len(queue) > 0 {
			u := queue[len(queue)-1]
			queue = queue[:len(queue)-1]
			comp = append(comp, u)
			uVec := digestVecs[pool[u].entry.DigestID.String()]
			for v := 0; v < n; v++ {
				if visited[v] {
					continue
				}
				vVec := digestVecs[pool[v].entry.DigestID.String()]
				sim, thresh := PairTopicSimilarity(pool[u].entry.Features, pool[v].entry.Features, uVec, vVec)
				if sim >= thresh {
					visited[v] = true
					queue = append(queue, v)
				}
			}
		}
		hasSuccess := false
		newCount := 0
		for _, idx := range comp {
			if !pool[idx].entry.IsFailureOnly {
				hasSuccess = true
			}
			if pool[idx].isNew {
				newCount++
			}
		}
		if len(comp) >= MinCorroboratingDigestsAdd && hasSuccess {
			if !hasBest || len(comp) > bestCompSize || (len(comp) == bestCompSize && newCount > bestNewCount) {
				hasBest = true
				bestCompSize = len(comp)
				bestNewCount = newCount
				bestComp = comp
			}
		}
	}
	if !hasBest {
		return nil
	}

	slices.SortFunc(bestComp, func(a, b int) int {
		if c := cmp.Compare(pool[a].entry.Seq, pool[b].entry.Seq); c != 0 {
			return c
		}
		return strings.Compare(pool[a].entry.DigestID.String(), pool[b].entry.DigestID.String())
	})
	var focusedNew, focusedSupport []RepoDigestEntry
	for _, idx := range bestComp {
		if pool[idx].isNew {
			if len(focusedNew) < MaxBatchDigests {
				focusedNew = append(focusedNew, pool[idx].entry)
			}
		} else {
			if len(focusedSupport) < MaxSupportingDigests {
				focusedSupport = append(focusedSupport, pool[idx].entry)
			}
		}
	}
	if len(focusedNew) == 0 {
		return nil
	}
	features := unionDigestFeatures(focusedNew, focusedSupport)
	return &FocusedCluster{
		NewDigests:         focusedNew,
		SupportingDigests:  focusedSupport,
		ExistingProcedures: SelectExistingForPrompt(existing, features),
	}
}

func unionDigestFeatures(groups ...[]RepoDigestEntry) map[string]struct{} {
	out := make(map[string]struct{})
	for _, g := range groups {
		for _, e := range g {
			for k := range e.Features {
				out[k] = struct{}{}
			}
		}
	}
	return out
}

func SelectExistingForPrompt(existing []ExistingProcedureEntry, batchFeatures map[string]struct{}) []ExistingProcedureEntry {
	out := slices.Clone(existing)
	if len(out) <= MaxExistingProcedures {
		slices.SortFunc(out, func(a, b ExistingProcedureEntry) int {
			if c := cmp.Compare(b.CreatedAtUS, a.CreatedAtUS); c != 0 {
				return c
			}
			return strings.Compare(a.CandidateID, b.CandidateID)
		})
		return out
	}
	slices.SortFunc(out, func(a, b ExistingProcedureEntry) int {
		sa := textguard.LexicalSimilarity(batchFeatures, a.Features)
		sb := textguard.LexicalSimilarity(batchFeatures, b.Features)
		if c := cmp.Compare(sb, sa); c != 0 {
			return c
		}
		if c := cmp.Compare(b.CreatedAtUS, a.CreatedAtUS); c != 0 {
			return c
		}
		return strings.Compare(a.CandidateID, b.CandidateID)
	})
	return out[:MaxExistingProcedures]
}

func SelectSupportingDigests(
	history []RepoDigestEntry,
	existing []ExistingProcedureEntry,
	batchFeatures map[string]struct{},
) []RepoDigestEntry {
	if len(history) == 0 {
		return nil
	}
	lineage := make(map[string]struct{})
	for _, proc := range existing {
		for _, ref := range proc.EvidenceRefs {
			lineage[ref] = struct{}{}
		}
	}
	type ranked struct {
		inLineage bool
		sim       float64
		score     uint8
		entry     RepoDigestEntry
	}
	items := make([]ranked, 0, len(history))
	for _, entry := range history {
		_, inLin := lineage[entry.DigestID.String()]
		score := uint8(60)
		if entry.Digest.Application.OutcomeScore != nil {
			score = *entry.Digest.Application.OutcomeScore
		}
		items = append(items, ranked{
			inLineage: inLin,
			sim:       textguard.LexicalSimilarity(batchFeatures, entry.Features),
			score:     score,
			entry:     entry,
		})
	}
	slices.SortFunc(items, func(a, b ranked) int {
		if a.inLineage != b.inLineage {
			if a.inLineage {
				return -1
			}
			return 1
		}
		if c := cmp.Compare(b.sim, a.sim); c != 0 {
			return c
		}
		if c := cmp.Compare(b.score, a.score); c != 0 {
			return c
		}
		if c := cmp.Compare(b.entry.Seq, a.entry.Seq); c != 0 {
			return c
		}
		return strings.Compare(a.entry.DigestID.String(), b.entry.DigestID.String())
	})
	limit := min(len(items), MaxSupportingDigests)
	out := make([]RepoDigestEntry, limit)
	for i := 0; i < limit; i++ {
		out[i] = items[i].entry
	}
	return out
}

func SelectOpSourceRefs(
	citedDigests []string,
	citedRefs []string,
	digestMap map[string]*RepoDigestEntry,
) []string {
	valid := make(map[string]struct{})
	fallback := make([]string, 0)
	for _, sdig := range citedDigests {
		entry, ok := digestMap[sdig]
		if !ok {
			continue
		}
		for _, r := range entry.Digest.SelectedDirectRefs {
			valid[r] = struct{}{}
		}
		limit := min(len(entry.Digest.SelectedDirectRefs), FallbackRefsPerDigest)
		fallback = append(fallback, entry.Digest.SelectedDirectRefs[:limit]...)
	}

	chosen := make([]string, 0, len(citedRefs))
	for _, r := range citedRefs {
		if _, ok := valid[r]; ok {
			chosen = append(chosen, r)
		}
	}
	chosen = sortedUniqueStrings(chosen)
	if len(chosen) > extract.MaxProposalSourceRefs {
		chosen = chosen[:extract.MaxProposalSourceRefs]
	}
	if len(chosen) > 0 {
		return chosen
	}
	fallback = sortedUniqueStrings(fallback)
	if len(fallback) > extract.MaxProposalSourceRefs {
		fallback = fallback[:extract.MaxProposalSourceRefs]
	}
	return fallback
}

func CollectOpCandidateRefs(
	op llm.ProcedureDistillationOp,
	existingMap map[string]ExistingProcedureEntry,
	digestMap map[string]*RepoDigestEntry,
	newDigestIDs []string,
) []string {
	refs := make(map[string]struct{})
	cited := make([]string, 0, len(op.SupportingDigests))
	for _, id := range op.SupportingDigests {
		if _, ok := digestMap[id]; ok {
			cited = append(cited, id)
		}
	}
	cited = sortedUniqueStrings(cited)
	if len(cited) == 0 && op.Action != llm.DistillActionAdd {
		cited = slices.Clone(newDigestIDs)
	}
	if op.Action != llm.DistillActionSkip {
		for _, r := range SelectOpSourceRefs(cited, op.SupportingRefs, digestMap) {
			refs[r] = struct{}{}
		}
	}
	if op.TargetID != nil {
		if existing, ok := existingMap[*op.TargetID]; ok && existing.TargetKind == ExistingTargetPending && existing.PendingProp != nil {
			for _, r := range existing.PendingProp.SourceCohortRefs {
				refs[r] = struct{}{}
			}
		}
	}
	return slices.Sorted(maps.Keys(refs))
}

func ApplyDistillationOps(
	emitter *extract.ProposalEmitter,
	repoID model.RepositoryID,
	ops []llm.ProcedureDistillationOp,
	existingMap map[string]ExistingProcedureEntry,
	digestMap map[string]*RepoDigestEntry,
	newDigestIDs []string,
	latestEpisodeTimeUS int64,
) (int, []extract.CorroboratedProposal, error) {
	usedTargets := make(map[string]struct{})
	var corroborated []extract.CorroboratedProposal
	applied, err := ApplyDistillationOpsWithTargets(
		emitter,
		repoID,
		ops,
		existingMap,
		digestMap,
		newDigestIDs,
		latestEpisodeTimeUS,
		usedTargets,
		&corroborated,
	)
	return applied, corroborated, err
}

func ApplyDistillationOpsWithTargets(
	emitter *extract.ProposalEmitter,
	repoID model.RepositoryID,
	ops []llm.ProcedureDistillationOp,
	existingMap map[string]ExistingProcedureEntry,
	digestMap map[string]*RepoDigestEntry,
	newDigestIDs []string,
	latestEpisodeTimeUS int64,
	usedTargets map[string]struct{},
	corroborated *[]extract.CorroboratedProposal,
) (int, error) {
	applied := 0
	for _, op := range ops {
		citedDigests := make([]string, 0, len(op.SupportingDigests))
		for _, id := range op.SupportingDigests {
			if _, ok := digestMap[id]; ok {
				citedDigests = append(citedDigests, id)
			}
		}
		citedDigests = sortedUniqueStrings(citedDigests)

		switch op.Action {
		case llm.DistillActionSkip:
			if op.TargetID == nil {
				continue
			}
			tid := *op.TargetID
			if _, used := usedTargets[tid]; used {
				continue
			}
			digests := citedDigests
			if len(digests) == 0 {
				digests = slices.Clone(newDigestIDs)
			}
			if len(digests) == 0 {
				continue
			}
			existing, ok := existingMap[tid]
			if !ok || existing.TargetKind != ExistingTargetPending || existing.PendingProp == nil {
				continue
			}
			hasNewDigest := false
			for _, d := range digests {
				if !slices.Contains(existing.PendingProp.EvidenceRefs, d) {
					hasNewDigest = true
					break
				}
			}
			if !hasNewDigest {
				continue
			}
			nextRev, err := emitter.EmitPendingSuccessor(existing.PendingProp.ProposalID, nil, digests, nil)
			if err != nil {
				return applied, err
			}
			if nextRev != nil {
				*corroborated = append(*corroborated, extract.CorroboratedProposal{
					ProposalID: existing.PendingProp.ProposalID,
					RevisionID: *nextRev,
				})
				usedTargets[tid] = struct{}{}
				applied++
			}

		case llm.DistillActionAdd:
			if len(citedDigests) < MinCorroboratingDigestsAdd {
				slog.Info("blocked procedure distillation add without multi-digest corroboration",
					"repo", repoID, "cited", len(citedDigests))
				continue
			}
			hasSuccess := false
			for _, id := range citedDigests {
				if entry, ok := digestMap[id]; ok && !entry.IsFailureOnly {
					hasSuccess = true
					break
				}
			}
			if !hasSuccess {
				slog.Info("blocked procedure distillation add backed only by failed episodes", "repo", repoID)
				continue
			}
			if op.Procedure == nil {
				continue
			}
			sourceRefs := SelectOpSourceRefs(citedDigests, op.SupportingRefs, digestMap)
			if len(sourceRefs) == 0 {
				continue
			}
			draft, ok := BuildValidatedProcedureDraft(model.RepositoryScope(repoID), *op.Procedure, sourceRefs)
			if !ok {
				continue
			}
			draftCopy := draft.Clone()
			payload := model.ProposalPayload{
				Kind: model.ProposalTargetProcedure,
				Procedure: &model.ProcedureProposalPayload{
					Operation: model.ProposalOpCreate,
					Draft:     &draftCopy,
				},
			}
			okSubmit, err := emitter.SubmitProposal(
				citedDigests,
				sourceRefs,
				model.ProposalTargetProcedure,
				nil,
				nil,
				model.ProposalOpCreate,
				payload,
			)
			if err != nil {
				return applied, err
			}
			if okSubmit {
				applied++
			}

		case llm.DistillActionUpdate:
			if op.TargetID == nil {
				continue
			}
			tid := *op.TargetID
			if _, used := usedTargets[tid]; used {
				continue
			}
			existing, ok := existingMap[tid]
			if !ok {
				continue
			}
			if latestEpisodeTimeUS < existing.CreatedAtUS {
				slog.Warn("blocked procedure distillation update from older episode batch",
					"repo", repoID, "target", tid,
					"latest_episode_time_us", latestEpisodeTimeUS,
					"target_created_at_us", existing.CreatedAtUS)
				continue
			}
			digests := citedDigests
			if len(digests) == 0 {
				digests = slices.Clone(newDigestIDs)
			}
			sourceRefs := SelectOpSourceRefs(digests, op.SupportingRefs, digestMap)
			mergedRefs := extract.MergeBoundedRefs(existing.Draft.EvidenceRefs, sourceRefs, MaxDomainRefs)

			var (
				draft   model.ProcedureDraft
				draftOK bool
			)
			if len(op.PatchOps) > 0 {
				draft, draftOK = ApplyProcedurePatchOps(existing.Draft, op.PatchOps, mergedRefs)
			} else if op.Procedure != nil {
				draft, draftOK = BuildValidatedProcedureDraft(existing.Draft.Scope, *op.Procedure, mergedRefs)
				if draftOK && textguard.ProcedureRewriteCollapsesContent(existing.Draft, draft) {
					slog.Warn("blocked collapsing procedure full rewrite", "repo", repoID, "target", tid)
					draftOK = false
				}
			}
			if !draftOK {
				continue
			}

			var updated bool
			switch existing.TargetKind {
			case ExistingTargetPending:
				prop := existing.PendingProp
				if prop == nil || prop.Payload.Kind != model.ProposalTargetProcedure || prop.Payload.Procedure == nil {
					continue
				}
				var nextOp model.ProposalOperation
				switch prop.Payload.Procedure.Operation {
				case model.ProposalOpCreate:
					nextOp = model.ProposalOpCreate
				case model.ProposalOpReplace:
					nextOp = model.ProposalOpReplace
				default:
					continue
				}
				draftCopy := draft.Clone()
				nextPayload := model.ProposalPayload{
					Kind: model.ProposalTargetProcedure,
					Procedure: &model.ProcedureProposalPayload{
						Operation: nextOp,
						Draft:     &draftCopy,
					},
				}
				nextRev, err := emitter.EmitPendingSuccessor(prop.ProposalID, &nextPayload, digests, sourceRefs)
				if err != nil {
					return applied, err
				}
				if nextRev != nil {
					*corroborated = append(*corroborated, extract.CorroboratedProposal{
						ProposalID: prop.ProposalID,
						RevisionID: *nextRev,
					})
					updated = true
				}

			case ExistingTargetActive:
				procRev := existing.ActiveProc
				if procRev == nil {
					continue
				}
				draftCopy := draft.Clone()
				targetID := &model.ProposalTargetID{Kind: model.ProposalTargetProcedure, ProcedureID: procRev.ProcedureID}
				baseRev := procRev.RevisionID
				var err error
				updated, err = emitter.SubmitProposal(
					digests,
					sourceRefs,
					model.ProposalTargetProcedure,
					targetID,
					&baseRev,
					model.ProposalOpReplace,
					model.ProposalPayload{
						Kind: model.ProposalTargetProcedure,
						Procedure: &model.ProcedureProposalPayload{
							Operation: model.ProposalOpReplace,
							Draft:     &draftCopy,
						},
					},
				)
				if err != nil {
					return applied, err
				}
			}
			if updated {
				usedTargets[tid] = struct{}{}
				applied++
			}
		}
	}
	return applied, nil
}
