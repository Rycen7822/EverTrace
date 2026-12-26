package search

import (
	"sort"
	"strings"

	"evertrace/core/model"
	"evertrace/storage/store"
)

type VitalitySearchMode uint8

const (
	VitalityExcludeDormant VitalitySearchMode = iota
	VitalityOnlyDormant
)

type VitalitySearchOverlay struct {
	Mode    VitalitySearchMode
	Overlay VitalityOverlaySnapshot
}

func rowVitalityObjectID(doc store.SearchDoc) (string, bool) {
	kind := derefStr(doc.ObjectKind)
	if kind != "atom_revision" && kind != "procedure_revision" {
		return "", false
	}
	ref := derefStr(doc.SourceRef)
	if ref == "" {
		return "", false
	}
	return ref, true
}

func (v *VitalitySearchOverlay) Allows(doc store.SearchDoc) bool {
	if v == nil {
		return true
	}
	objID, ok := rowVitalityObjectID(doc)
	isDormant := false
	if ok && v.Overlay.DormantIDs != nil {
		_, isDormant = v.Overlay.DormantIDs[objID]
	}
	switch v.Mode {
	case VitalityExcludeDormant:
		return !isDormant
	case VitalityOnlyDormant:
		return isDormant
	default:
		return true
	}
}

func (v *VitalitySearchOverlay) FadeMultiplier(doc store.SearchDoc) float32 {
	if v == nil || v.Mode == VitalityOnlyDormant || v.Overlay.FadeBps == nil {
		return 1.0
	}
	objID, ok := rowVitalityObjectID(doc)
	if !ok {
		return 1.0
	}
	bps, found := v.Overlay.FadeBps[objID]
	if !found {
		return 1.0
	}
	if bps > 10_000 {
		bps = 10_000
	}
	return float32(bps) / 10_000.0
}

type RankedDoc struct {
	Doc     store.SearchDoc
	Origins map[string]struct{}
}

func MergeAndRank(
	exactRows []store.SearchDoc,
	ftsRows []store.SearchDoc,
	extraVectorRows []store.SearchDoc,
	vectorRanks map[string]int,
	atomObs map[string]map[string]struct{},
	vitality *VitalitySearchOverlay,
) []RankedDoc {
	type entry struct {
		doc       store.SearchDoc
		isExact   bool
		exactRank int
		hasFTS    bool
		ftsRank   int
		hasVec    bool
		vecRank   int
		origins   map[string]struct{}
	}

	entries := make(map[string]*entry, len(exactRows)+len(ftsRows)+len(extraVectorRows))

	for idx, row := range exactRows {
		id := derefStr(row.CandidateID)
		if id == "" {
			continue
		}
		origin := "exact"
		if row.RowVariant == SearchEvidenceSurface {
			origin = "evidence_exact"
		}
		vr, hasVec := vectorRanks[row.DocID]
		if existing, ok := entries[id]; ok {
			existing.isExact = true
			if idx < existing.exactRank {
				existing.exactRank = idx
			}
			if !existing.hasVec && hasVec {
				existing.hasVec = true
				existing.vecRank = vr
			}
			existing.origins[origin] = struct{}{}
			if hasVec {
				existing.origins["vector"] = struct{}{}
			}
		} else {
			origins := map[string]struct{}{origin: {}}
			if hasVec {
				origins["vector"] = struct{}{}
			}
			entries[id] = &entry{
				doc:       row,
				isExact:   true,
				exactRank: idx,
				hasVec:    hasVec,
				vecRank:   vr,
				origins:   origins,
			}
		}
	}

	for idx, row := range ftsRows {
		id := derefStr(row.CandidateID)
		if id == "" {
			continue
		}
		origin := "fts"
		if row.RowVariant == SearchEvidenceSurface {
			origin = "evidence_fts"
		}
		vr, hasVec := vectorRanks[row.DocID]
		if existing, ok := entries[id]; ok {
			if !existing.hasFTS || idx < existing.ftsRank {
				existing.hasFTS = true
				existing.ftsRank = idx
			}
			if !existing.hasVec && hasVec {
				existing.hasVec = true
				existing.vecRank = vr
			}
			existing.origins[origin] = struct{}{}
			if hasVec {
				existing.origins["vector"] = struct{}{}
			}
		} else {
			origins := map[string]struct{}{origin: {}}
			if hasVec {
				origins["vector"] = struct{}{}
			}
			entries[id] = &entry{
				doc:       row,
				isExact:   false,
				exactRank: int(^uint(0) >> 1),
				hasFTS:    true,
				ftsRank:   idx,
				hasVec:    hasVec,
				vecRank:   vr,
				origins:   origins,
			}
		}
	}

	for _, row := range extraVectorRows {
		id := derefStr(row.CandidateID)
		if id == "" {
			continue
		}
		vr, hasVec := vectorRanks[row.DocID]
		if existing, ok := entries[id]; ok {
			if !existing.hasVec && hasVec {
				existing.hasVec = true
				existing.vecRank = vr
			}
			existing.origins["vector"] = struct{}{}
		} else {
			entries[id] = &entry{
				doc:       row,
				isExact:   false,
				exactRank: int(^uint(0) >> 1),
				hasVec:    hasVec,
				vecRank:   vr,
				origins:   map[string]struct{}{"vector": {}},
			}
		}
	}

	ranked := make([]*entry, 0, len(entries))
	for _, e := range entries {
		ranked = append(ranked, e)
	}

	sort.Slice(ranked, func(i, j int) bool {
		a, b := ranked[i], ranked[j]
		if a.isExact != b.isExact {
			return a.isExact
		}
		if a.exactRank != b.exactRank {
			return a.exactRank < b.exactRank
		}
		sa := rrfScore(a.hasFTS, a.ftsRank, a.hasVec, a.vecRank)
		sb := rrfScore(b.hasFTS, b.ftsRank, b.hasVec, b.vecRank)
		if sa != sb {
			return sa > sb
		}
		return a.doc.DocID < b.doc.DocID
	})

	baseScores := make([]float32, len(ranked))
	nonExactRanks := make([]int, len(ranked))
	nonExactPos := 0
	for i, e := range ranked {
		baseScores[i] = rrfScore(e.hasFTS, e.ftsRank, e.hasVec, e.vecRank)
		if e.isExact {
			nonExactRanks[i] = -1
		} else {
			nonExactRanks[i] = nonExactPos
			nonExactPos++
		}
	}

	type epInfo struct {
		idx     int
		rank    int
		taskID  string
		digests map[string]struct{}
		obs     map[string]struct{}
	}
	var episodes []epInfo
	for i, e := range ranked {
		if derefStr(e.doc.ObjectKind) == "work_episode" {
			digests, obs := episodeLinkedTokens(e.doc.Text)
			r := nonExactRanks[i]
			if r < 0 {
				r = 0
			}
			episodes = append(episodes, epInfo{
				idx:     i,
				rank:    r,
				taskID:  derefStr(e.doc.TaskID),
				digests: digests,
				obs:     obs,
			})
		}
	}

	boosts := make([]float32, len(ranked))
	if len(episodes) > 0 {
		bestEpPartnerRank := make(map[int]int)
		for i, e := range ranked {
			kind := derefStr(e.doc.ObjectKind)
			if kind != "atom_revision" && kind != "semantic_digest" {
				continue
			}
			itemRank := nonExactRanks[i]
			if itemRank < 0 {
				itemRank = 0
			}
			candID := derefStr(e.doc.CandidateID)
			itemTask := derefStr(e.doc.TaskID)
			itemObs := atomObs[candID]

			bestEpRank := -1
			for _, ep := range episodes {
				linked := false
				switch kind {
				case "semantic_digest":
					if _, ok := ep.digests[candID]; ok && candID != "" {
						linked = true
					} else if itemTask != "" && itemTask == ep.taskID {
						linked = true
					}
				case "atom_revision":
					if setsOverlap(itemObs, ep.obs) {
						linked = true
					} else if itemTask != "" && itemTask == ep.taskID {
						linked = true
					}
				}
				if linked {
					if bestEpRank < 0 || ep.rank < bestEpRank {
						bestEpRank = ep.rank
					}
					if prev, exists := bestEpPartnerRank[ep.idx]; !exists || itemRank < prev {
						bestEpPartnerRank[ep.idx] = itemRank
					}
				}
			}
			if !e.isExact && bestEpRank >= 0 {
				boosts[i] = JointBoostWeight / (RRFK + float32(bestEpRank) + 1.0)
			}
		}
		for epIdx, partnerRank := range bestEpPartnerRank {
			if !ranked[epIdx].isExact {
				boosts[epIdx] = JointBoostWeight / (RRFK + float32(partnerRank) + 1.0)
			}
		}
	}

	fadeMultipliers := make([]float32, len(ranked))
	for i, e := range ranked {
		if e.isExact {
			fadeMultipliers[i] = 1.0
		} else {
			fadeMultipliers[i] = vitality.FadeMultiplier(e.doc)
		}
	}

	order := make([]int, len(ranked))
	for i := range order {
		order[i] = i
	}
	sort.Slice(order, func(i, j int) bool {
		a, b := order[i], order[j]
		if ranked[a].isExact != ranked[b].isExact {
			return ranked[a].isExact
		}
		if ranked[a].exactRank != ranked[b].exactRank {
			return ranked[a].exactRank < ranked[b].exactRank
		}
		sa := (baseScores[a] + boosts[a]) * fadeMultipliers[a]
		sb := (baseScores[b] + boosts[b]) * fadeMultipliers[b]
		if sa != sb {
			return sa > sb
		}
		return ranked[a].doc.DocID < ranked[b].doc.DocID
	})

	out := make([]RankedDoc, len(order))
	for i, idx := range order {
		out[i] = RankedDoc{
			Doc:     ranked[idx].doc,
			Origins: ranked[idx].origins,
		}
	}
	return out
}

func rrfScore(hasFTS bool, ftsRank int, hasVec bool, vecRank int) float32 {
	var score float32
	if hasFTS {
		score += 1.0 / (RRFK + float32(ftsRank) + 1.0)
	}
	if hasVec {
		score += 1.0 / (RRFK + float32(vecRank) + 1.0)
	}
	return score
}

func episodeLinkedTokens(text string) (digests map[string]struct{}, obs map[string]struct{}) {
	digests = make(map[string]struct{})
	obs = make(map[string]struct{})
	for _, tok := range strings.Fields(text) {
		cleaned := strings.Trim(tok, ",;.()[]\"'")
		if id, ok := strings.CutPrefix(cleaned, "digest:"); ok && id != "" {
			digests[id] = struct{}{}
		} else if strings.HasPrefix(cleaned, "sdig:") && len(cleaned) > 5 {
			digests[cleaned] = struct{}{}
		} else if strings.HasPrefix(cleaned, "obs:") && len(cleaned) > 4 {
			obs[cleaned] = struct{}{}
		}
	}
	return digests, obs
}

func setsOverlap(a, b map[string]struct{}) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	if len(a) > len(b) {
		a, b = b, a
	}
	for k := range a {
		if _, ok := b[k]; ok {
			return true
		}
	}
	return false
}

func SelectBucketedCandidates(
	filtered []SearchCandidate,
	resultLimit int,
	tokenBudget uint32,
	explicitKindFilter bool,
) (selected []SearchCandidate, omittedRefs map[string]struct{}, tokensUsed uint32) {
	omittedRefs = make(map[string]struct{})
	if resultLimit <= 0 || len(filtered) == 0 {
		for _, c := range filtered {
			omittedRefs[c.CandidateID] = struct{}{}
		}
		return []SearchCandidate{}, omittedRefs, 0
	}

	var order []int
	if explicitKindFilter || len(filtered) <= resultLimit {
		order = make([]int, len(filtered))
		for i := range filtered {
			order[i] = i
		}
	} else {
		order = make([]int, 0, len(filtered))
		seen := make([]bool, len(filtered))
		for i, c := range filtered {
			if c.IsExact() {
				seen[i] = true
				order = append(order, i)
			}
		}
		reserveFirst := func(pred func(SearchCandidate) bool) {
			if len(order) >= resultLimit {
				return
			}
			for i, c := range filtered {
				if !seen[i] && pred(c) {
					seen[i] = true
					order = append(order, i)
					return
				}
			}
		}
		reserveFirst(func(c SearchCandidate) bool { return c.ObjectKind == "atom_revision" })
		reserveFirst(func(c SearchCandidate) bool { return c.ObjectKind == "procedure_revision" })
		if resultLimit >= 3 {
			reserveFirst(func(c SearchCandidate) bool {
				return c.ObjectKind == "semantic_digest" || c.ObjectKind == "work_episode"
			})
		}
		for i, used := range seen {
			if !used {
				order = append(order, i)
			}
		}
	}

	selected = make([]SearchCandidate, 0, min(resultLimit, len(filtered)))
	for _, idx := range order {
		cand := filtered[idx]
		if len(selected) >= resultLimit {
			omittedRefs[cand.CandidateID] = struct{}{}
			continue
		}
		cost := estimateTokens(cand.Text)
		if uint64(tokensUsed)+uint64(cost) > uint64(tokenBudget) && len(selected) > 0 {
			omittedRefs[cand.CandidateID] = struct{}{}
			continue
		}
		tokensUsed += cost
		selected = append(selected, cand)
	}
	return selected, omittedRefs, tokensUsed
}

func TrimAuthorizedBucketed(
	authorized []SearchCandidate,
	keep int,
	omittedRefs map[string]struct{},
) []SearchCandidate {
	if keep <= 0 {
		for _, c := range authorized {
			omittedRefs[c.CandidateID] = struct{}{}
		}
		return []SearchCandidate{}
	}
	if len(authorized) <= keep {
		return authorized
	}

	picked := make([]int, 0, keep)
	seen := make([]bool, len(authorized))
	reserve := func(pred func(SearchCandidate) bool) {
		if len(picked) >= keep {
			return
		}
		for i, c := range authorized {
			if !seen[i] && pred(c) {
				seen[i] = true
				picked = append(picked, i)
				return
			}
		}
	}
	reserve(func(c SearchCandidate) bool { return c.IsExact() })
	reserve(func(c SearchCandidate) bool { return c.ObjectKind == "atom_revision" })
	reserve(func(c SearchCandidate) bool { return c.ObjectKind == "procedure_revision" })

	for i, used := range seen {
		if len(picked) >= keep {
			break
		}
		if !used {
			picked = append(picked, i)
		}
	}
	sort.Ints(picked)

	keepSet := make(map[int]struct{}, len(picked))
	for _, i := range picked {
		keepSet[i] = struct{}{}
	}
	kept := make([]SearchCandidate, 0, keep)
	for i, c := range authorized {
		if _, ok := keepSet[i]; ok {
			kept = append(kept, c)
		} else {
			omittedRefs[c.CandidateID] = struct{}{}
		}
	}
	return kept
}

func MarkConservativeConflicts(candidates []SearchCandidate, sctx SearchContext) bool {
	conflicted := false
	for _, ident := range sctx.QueryFacets.ExactIdentifiers {
		if ident == "" || model.ValidTargetReference(ident) {
			continue
		}
		var matching []int
		for i := range candidates {
			if strings.Contains(candidates[i].Text, ident) {
				matching = append(matching, i)
			}
		}
		if len(matching) <= 1 {
			continue
		}
		texts := make(map[string]struct{}, len(matching))
		refs := make(map[string]struct{}, len(matching))
		for _, idx := range matching {
			texts[candidates[idx].Text] = struct{}{}
			refs[candidates[idx].SourceRef] = struct{}{}
		}
		if len(texts) > 1 && len(refs) > 1 {
			conflicted = true
			for _, idx := range matching {
				candidates[idx].Conflicted = true
			}
		}
	}
	return conflicted
}
