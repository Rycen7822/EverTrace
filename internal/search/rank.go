package search

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"

	"evertrace/internal/model"
	"evertrace/internal/store"
	"github.com/ncruces/go-sqlite3"
)

// VitalitySearchMode selects whether dormant memories are hidden or targeted.
type VitalitySearchMode uint8

const (
	VitalityExcludeDormant VitalitySearchMode = iota
	VitalityOnlyDormant
)

// VitalitySearchOverlay applies vitality filtering & fade_bps scaling on hot search paths.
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

// Allows reports whether doc passes the overlay's dormant visibility mode.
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

// FadeMultiplier returns fade_bps / 10000.0 for fading non-exact items (1.0 in OnlyDormant).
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

// RankedDoc pairs a fused SearchDoc with its retrieval origins.
type RankedDoc struct {
	Doc     store.SearchDoc
	Origins map[string]struct{}
}

// MergeAndRank fuses exact-ID, FTS5, and SQ8 vector candidates:
//  1. Tier 1 (Exact): exact/evidence_exact ALWAYS precedes non-exact (fade = 1.0).
//  2. Tier 2 (RRF, k=60): 1/(60+ftsRank+1) + 1/(60+vecRank+1) (0-indexed ranks).
//  3. Episode <-> Atom/Digest joint boost (0.25 / (60+partnerNonExactRank+1))
//     strictly inside the non-exact tier.
//  4. Vitality fade multiplier (fade_bps / 10000) for non-exact items.
//  5. Deterministic tie-break by doc_id ASC.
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

// SelectBucketedCandidates prevents L0 evidence_surface spam from crowding out
// L2 atoms/procedures/digests when no explicit object_kind filter is set:
//  1. All exact-ID hits (`exact` / `evidence_exact`)
//  2. First `atom_revision`
//  3. First `procedure_revision`
//  4. First `semantic_digest | work_episode` (when resultLimit >= 3)
//  5. Remaining candidates in rank order respecting tokenBudget (always >= 1).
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

// TrimAuthorizedBucketed trims post-rerank authorized candidates to keep items
// while preserving representation for exact hits, atom_revision, and procedure_revision.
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

// MarkConservativeConflicts marks candidates conflicted when a non-ref exact
// identifier matches multiple distinct texts across multiple distinct source_refs.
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

// --- ProductionSearch Engine ---

// ProductionSearch executes deterministic Exact + FTS5 + SQ8 Vector hybrid search
// over a store.ReadTx with vitality overlay, joint boost, relation expansion,
// bucketed selection, and conflict detection.
type ProductionSearch struct {
	ProcedureRevisions         map[string]struct{}
	MethodProposalRevisions    map[string]struct{}
	ReadableRefs               map[string]struct{}
	ExpectedFrontier           *int64
	StateRevisions             map[string]struct{}
	IncludeRawSources          bool
	GlobalOnly                 bool
	AllowHistoricalWhenAny     bool
	ActiveRuleRevisions        map[string]struct{}
	InheritedGlobalConstraints map[string]struct{}
	Vitality                   *VitalitySearchOverlay
	Clock                      Clock
}

func NewProductionSearch() *ProductionSearch {
	return &ProductionSearch{
		Clock: SystemClock{},
	}
}

func (p *ProductionSearch) Clone() *ProductionSearch {
	cp := *p
	return &cp
}

func (p *ProductionSearch) Search(ctx context.Context, rx *store.ReadTx, sctx SearchContext) (*EngineResult, error) {
	return p.SearchWithEmbedding(ctx, rx, sctx, "", nil)
}

func (p *ProductionSearch) SearchWithEmbedding(
	ctx context.Context,
	rx *store.ReadTx,
	sctx SearchContext,
	embeddingModel string,
	queryEmbedding []float32,
) (*EngineResult, error) {
	if err := sctx.Validate(); err != nil {
		return nil, err
	}
	if rx == nil {
		return nil, ErrStore
	}
	clk := resolveClock(p.Clock)
	started := clk.Now()
	deadline := started.Add(time.Duration(sctx.Budget.LatencyUSRemaining) * time.Microsecond)

	if !sctx.Suppression.Available {
		return emptyUnknownEngineResult(sctx, 0, 0, "suppression_unavailable"), nil
	}
	if sctx.QueryFacets.Polarity == PolarityNegative {
		return emptyUnknownEngineResult(sctx, 0, 0, "query_polarity_unverified"), nil
	}
	if !clk.Now().Before(deadline) {
		sctx.Budget.LatencyUSRemaining = 0
		return emptyUnknownEngineResult(sctx, 0, 0, "search_deadline_exhausted"), nil
	}

	meta, err := rx.GetStoreMeta()
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) ||
			errors.Is(err, context.Canceled) ||
			errors.Is(err, sqlite3.INTERRUPT) {
			return nil, err
		}
		return nil, ErrStore
	}
	projectionFrontier := meta.SeqCounter
	authoritativeFrontier := meta.SeqCounter

	if p.ExpectedFrontier != nil && (*p.ExpectedFrontier != projectionFrontier || *p.ExpectedFrontier != authoritativeFrontier) {
		return emptyUnknownEngineResult(sctx, projectionFrontier, authoritativeFrontier, "search_projection_stale"), nil
	}

	degraded := make(map[string]struct{})
	if projectionFrontier < authoritativeFrontier {
		degraded["search_projection_stale"] = struct{}{}
	}
	if sctx.ProtectedQuery != sctx.RawQuery {
		degraded["query_redacted"] = struct{}{}
	}

	resultLimit := effectiveCandidateLimit(sctx)
	fetchLimit := resultLimit * MaxFetchMultiplier
	if fetchLimit < MinFetchLimit {
		fetchLimit = MinFetchLimit
	}
	if fetchLimit > MaxFetchLimit {
		fetchLimit = MaxFetchLimit
	}

	objectFilter := p.buildFilter(sctx, true)
	evidenceFilter, hasEvFilter := p.buildEvidenceFilter(sctx)

	// Channel 1: Exact-ID structured lookup.
	exactIDs := collectExactIdentifiers(sctx)
	var exactRows []store.SearchDoc
	if len(exactIDs) > 0 {
		if !clk.Now().Before(deadline) {
			sctx.Budget.LatencyUSRemaining = 0
			return emptyUnknownEngineResult(sctx, projectionFrontier, authoritativeFrontier, "search_deadline_exhausted"), nil
		}
		rows, err := QueryStructured(rx, exactIDs, objectFilter, fetchLimit)
		if err != nil {
			return nil, err
		}
		exactRows = append(exactRows, rows...)
		if hasEvFilter && clk.Now().Before(deadline) {
			evRows, err := QueryStructured(rx, exactIDs, evidenceFilter, fetchLimit)
			if err != nil {
				return nil, err
			}
			exactRows = append(exactRows, evRows...)
		}
	}

	// Channel 2: SQLite FTS5 lexical search (CJK bigrams + BM25 tie-break + instr()).
	queryText := strings.TrimSpace(sctx.ProtectedQuery)
	var ftsRows []store.SearchDoc
	if queryText != "" {
		if !clk.Now().Before(deadline) {
			sctx.Budget.LatencyUSRemaining = 0
			return emptyUnknownEngineResult(sctx, projectionFrontier, authoritativeFrontier, "fts_deadline_exhausted"), nil
		}
		hits, err := QueryFTS(rx, queryText, objectFilter, fetchLimit)
		if err != nil {
			return nil, err
		}
		for _, h := range hits {
			ftsRows = append(ftsRows, h.Doc)
		}
		if hasEvFilter && clk.Now().Before(deadline) {
			evHits, err := QueryFTS(rx, queryText, evidenceFilter, fetchLimit)
			if err != nil {
				return nil, err
			}
			for _, h := range evHits {
				ftsRows = append(ftsRows, h.Doc)
			}
		}
	}

	// Channel 3: Pure-Go SQ8 dense vector search with superset scope pre-filter.
	vectorRanks := make(map[string]int)
	var extraVectorRows []store.SearchDoc
	if embeddingModel != "" && len(queryEmbedding) > 0 && clk.Now().Before(deadline) {
		vecCtx, cancel := contextWithClockDeadline(ctx, deadline, clk)
		hits, vecErr := rx.SearchVectors(vecCtx, embeddingModel, queryEmbedding, objectFilter.ToVectorScopeFilter(), fetchLimit)
		cancel()
		if vecErr == nil && len(hits) > 0 {
			existingDocIDs := make(map[string]struct{}, len(exactRows)+len(ftsRows))
			for _, r := range exactRows {
				existingDocIDs[r.DocID] = struct{}{}
			}
			for _, r := range ftsRows {
				existingDocIDs[r.DocID] = struct{}{}
			}
			missingDocIDs := make([]string, 0, len(hits))
			for rank, hit := range hits {
				vectorRanks[hit.DocID] = rank
				if _, exists := existingDocIDs[hit.DocID]; !exists {
					missingDocIDs = append(missingDocIDs, hit.DocID)
				}
			}
			if len(missingDocIDs) > 0 && clk.Now().Before(deadline) {
				if rows, err := QueryByDocIDs(rx, missingDocIDs, objectFilter, fetchLimit); err == nil {
					extraVectorRows = append(extraVectorRows, rows...)
				}
				if hasEvFilter && clk.Now().Before(deadline) {
					if rows, err := QueryByDocIDs(rx, missingDocIDs, evidenceFilter, fetchLimit); err == nil {
						extraVectorRows = append(extraVectorRows, rows...)
					}
				}
			}
		}
	}

	// Load atom_from_source_observation edges when any work_episode is present for joint boost.
	hasEpisode := false
	for _, slice := range [][]store.SearchDoc{exactRows, ftsRows, extraVectorRows} {
		for _, r := range slice {
			if derefStr(r.ObjectKind) == "work_episode" {
				hasEpisode = true
				break
			}
		}
		if hasEpisode {
			break
		}
	}
	var atomObs map[string]map[string]struct{}
	if hasEpisode && clk.Now().Before(deadline) {
		atomIDSet := make(map[string]struct{})
		for _, slice := range [][]store.SearchDoc{exactRows, ftsRows, extraVectorRows} {
			for _, r := range slice {
				if derefStr(r.ObjectKind) == "atom_revision" {
					if cid := derefStr(r.CandidateID); cid != "" {
						atomIDSet[cid] = struct{}{}
					}
				}
			}
		}
		atomIDs := sortedSetKeys(atomIDSet)
		if len(atomIDs) > fetchLimit {
			atomIDs = atomIDs[:fetchLimit]
		}
		if edges, err := QueryAtomObservationEdges(rx, atomIDs, 64); err == nil {
			atomObs = edges
		}
	}

	// Apply vitality dormant visibility filter before RRF fusion.
	if p.Vitality != nil {
		exactRows = retainVitality(exactRows, p.Vitality)
		ftsRows = retainVitality(ftsRows, p.Vitality)
		extraVectorRows = retainVitality(extraVectorRows, p.Vitality)
	}

	merged := MergeAndRank(exactRows, ftsRows, extraVectorRows, vectorRanks, atomObs, p.Vitality)

	// Bounded 2-hop relation expansion.
	if len(sctx.QueryFacets.RelationRequirements) > 0 && sctx.Budget.HopsRemaining > 0 && len(merged) > 0 && clk.Now().Before(deadline) {
		seedSet := make(map[string]struct{})
		for _, m := range merged {
			if cid := derefStr(m.Doc.CandidateID); cid != "" {
				seedSet[cid] = struct{}{}
			}
			if sr := derefStr(m.Doc.SourceRef); sr != "" {
				seedSet[sr] = struct{}{}
			}
		}
		for _, anchor := range sctx.QueryFacets.TargetAnchors {
			if anchor != "" {
				seedSet[anchor] = struct{}{}
			}
		}
		seeds := sortedSetKeys(seedSet)
		if len(seeds) > 32 {
			seeds = seeds[:32]
		}
		if exp, err := ExpandRelations(rx, seeds, sctx.QueryFacets.RelationRequirements, sctx.Budget.HopsRemaining, fetchLimit); err == nil {
			if exp.Incomplete {
				degraded["retrieval_budget_exhausted"] = struct{}{}
			}
			if len(exp.NeighborRefs) > 0 && clk.Now().Before(deadline) {
				if relRows, err := QueryStructured(rx, exp.NeighborRefs, objectFilter, fetchLimit); err == nil {
					seen := make(map[string]struct{}, len(merged))
					for _, m := range merged {
						if cid := derefStr(m.Doc.CandidateID); cid != "" {
							seen[cid] = struct{}{}
						}
					}
					for _, r := range relRows {
						if p.Vitality != nil && !p.Vitality.Allows(r) {
							continue
						}
						cid := derefStr(r.CandidateID)
						if cid == "" {
							continue
						}
						if _, dup := seen[cid]; !dup {
							seen[cid] = struct{}{}
							merged = append(merged, RankedDoc{
								Doc:     r,
								Origins: map[string]struct{}{"typed_relation": {}},
							})
						}
					}
				}
			}
		}
	}

	// Post-filter suppression, exclusions, condition literals, and convert to SearchCandidate.
	type candWithDoc struct {
		doc  store.SearchDoc
		cand SearchCandidate
	}
	paired := make([]candWithDoc, 0, len(merged))
	for _, m := range merged {
		if isRowSuppressed(m.Doc, sctx.Suppression.RefHashes) || isRowExcluded(m.Doc, sctx) {
			continue
		}
		if !matchesConditionLiterals(m.Doc, sctx) {
			continue
		}
		if cand, ok := p.docToCandidate(m.Doc, m.Origins); ok {
			paired = append(paired, candWithDoc{doc: m.Doc, cand: cand})
		}
	}

	var filtered []SearchCandidate
	if len(sctx.QueryFacets.TemporalQualifiers) > 0 && len(paired) > 0 {
		quals := sctx.QueryFacets.TemporalQualifiers
		var valMap map[string]model.ValidityInterval
		if needsValidityLookup(quals) {
			revIDs := make([]string, 0, len(paired))
			for _, item := range paired {
				if item.cand.RowVariant == CandidateObject &&
					item.cand.ObjectKind == "atom_revision" {
					revIDs = append(revIDs, item.cand.CandidateID)
				}
			}
			valMap = loadAtomValidityMap(rx, revIDs)
		}
		var streamMap map[string]sourceStreamKey
		if refObs := collectSourceSeqRefs(quals); len(refObs) > 0 {
			lookupIDs := make([]string, 0, len(refObs)+len(paired))
			lookupIDs = append(lookupIDs, refObs...)
			for _, item := range paired {
				if item.cand.RowVariant == CandidateEvidenceSurface {
					if obs, ok := SourceTargetObservation(item.cand.SourceRef); ok {
						lookupIDs = append(lookupIDs, obs.String())
					} else if obs, ok := SourceTargetObservation(item.cand.CandidateID); ok {
						lookupIDs = append(lookupIDs, obs.String())
					}
				}
			}
			streamMap = loadSourceStreamMap(rx, lookupIDs)
		}
		filtered = make([]SearchCandidate, 0, len(paired))
		for _, item := range paired {
			if valMap != nil {
				if vi, ok := valMap[item.cand.CandidateID]; ok {
					cp := vi
					item.cand.ValidityInterval = &cp
				}
			}
			if !matchesTemporalQualifiers(item.doc, item.cand, quals, streamMap) {
				continue
			}
			filtered = append(filtered, item.cand)
		}
		applyTemporalOrdering(filtered, quals, sctx.QueryFacets.AnswerShape)
	} else {
		filtered = make([]SearchCandidate, len(paired))
		for i, item := range paired {
			filtered[i] = item.cand
		}
	}

	candidates, omittedRefs, tokensUsed := SelectBucketedCandidates(
		filtered,
		resultLimit,
		sctx.Budget.TokensRemaining,
		sctx.QueryFacets.ObjectKind != "",
	)

	// Graph contradiction detection + conservative literal conflict detection.
	atomCandIDs := make([]string, 0, len(candidates))
	for _, c := range candidates {
		if c.ObjectKind == "atom_revision" {
			atomCandIDs = append(atomCandIDs, c.CandidateID)
		}
	}
	anyConflict := false
	if len(atomCandIDs) >= 2 && clk.Now().Before(deadline) {
		if conflicts, err := DetectAtomConflicts(rx, atomCandIDs); err == nil && len(conflicts) > 0 {
			for i := range candidates {
				if _, ok := conflicts[candidates[i].CandidateID]; ok {
					candidates[i].Conflicted = true
					anyConflict = true
				}
			}
		}
	}
	if MarkConservativeConflicts(candidates, sctx) {
		anyConflict = true
	}

	elapsedUS := uint64(0)
	if el := clk.Now().Sub(started); el > 0 {
		elapsedUS = uint64(el / time.Microsecond)
	}
	remCandidates := uint32(0)
	if uint32(len(candidates)) < sctx.Budget.CandidatesRemaining {
		remCandidates = sctx.Budget.CandidatesRemaining - uint32(len(candidates))
	}
	remTokens := uint32(0)
	if tokensUsed < sctx.Budget.TokensRemaining {
		remTokens = sctx.Budget.TokensRemaining - tokensUsed
	}
	remLatency := uint64(0)
	if elapsedUS < sctx.Budget.LatencyUSRemaining {
		remLatency = sctx.Budget.LatencyUSRemaining - elapsedUS
	}

	completeness := CompletenessComplete
	if anyConflict {
		completeness = CompletenessConflicted
	} else if len(degraded) > 0 {
		completeness = CompletenessPartial
	}

	return &EngineResult{
		Layer:                 "A",
		Completeness:          completeness,
		ProjectionFrontier:    projectionFrontier,
		AuthoritativeFrontier: authoritativeFrontier,
		DegradedReasons:       degraded,
		Candidates:            candidates,
		OmittedRefs:           omittedRefs,
		Budget: RetrievalBudget{
			CandidatesRemaining: remCandidates,
			TokensRemaining:     remTokens,
			LatencyUSRemaining:  remLatency,
			HopsRemaining:       sctx.Budget.HopsRemaining,
			FollowUpsRemaining:  sctx.Budget.FollowUpsRemaining,
		},
	}, nil
}

func (p *ProductionSearch) buildFilter(sctx SearchContext, objectOnly bool) HardFilter {
	sourceRole, authority := sourceFilter(sctx.QueryFacets.SourceBoundary)

	var taskID, repoID, wtID string
	var boundRepoID, boundWtID string
	if sctx.QueryFacets.ScopeBoundary != nil {
		switch sctx.QueryFacets.ScopeBoundary.Kind {
		case ScopeBoundaryTask:
			taskID = sctx.QueryFacets.ScopeBoundary.TaskID.String()
			if sctx.RepositoryID != nil {
				boundRepoID = sctx.RepositoryID.String()
			}
			if sctx.WorktreeID != nil && sctx.TaskID == nil {
				boundWtID = sctx.WorktreeID.String()
			}
		case ScopeBoundaryRepository:
			repoID = sctx.QueryFacets.ScopeBoundary.RepositoryID.String()
		case ScopeBoundaryWorktree:
			wtID = sctx.QueryFacets.ScopeBoundary.WorktreeID.String()
			if sctx.RepositoryID != nil {
				boundRepoID = sctx.RepositoryID.String()
			}
		}
	} else {
		if sctx.TaskID != nil {
			taskID = sctx.TaskID.String()
		}
		if sctx.RepositoryID != nil {
			repoID = sctx.RepositoryID.String()
		}
		if sctx.WorktreeID != nil {
			wtID = sctx.WorktreeID.String()
		}
	}

	rawOnly := sctx.QueryFacets.ObjectKind == SearchEvidenceSurface
	var readableRefs map[string]struct{}
	if objectOnly && rawOnly {
		readableRefs = map[string]struct{}{}
	} else if p.ReadableRefs != nil {
		readableRefs = make(map[string]struct{}, len(p.ReadableRefs))
		for id := range p.ReadableRefs {
			_, obsErr := model.ParseSourceObservationID(id)
			isObs := obsErr == nil
			if isObs != objectOnly {
				readableRefs[id] = struct{}{}
			}
		}
	}

	reqKind := sctx.QueryFacets.ObjectKind
	if reqKind == SearchEvidenceSurface {
		reqKind = ""
	}
	var lifecycle string
	switch sctx.QueryFacets.LifecycleBoundary {
	case LifecycleActive:
		lifecycle = "active"
	case LifecycleTerminal:
		lifecycle = "terminal"
	case LifecycleAny:
		lifecycle = ""
	}
	var captureLabel string
	if sctx.QueryFacets.CaptureCompleteness != nil {
		captureLabel = string(*sctx.QueryFacets.CaptureCompleteness)
	}

	var (
		eventAsOf       *int64
		eventBefore     *int64
		eventAfter      *int64
		eventInterval   *[2]int64
		seqAtMost       *uint64
		seqBefore       *uint64
		seqAfter        *uint64
		valAsOf         *int64
		valStartsBefore *int64
		valStartsAfter  *int64
		valInterval     *[2]int64
		unsatisfiable   bool
	)
	for _, q := range sctx.QueryFacets.TemporalQualifiers {
		switch q.Kind {
		case QualifierEventTimeAsOf:
			minInt64Ptr(&eventAsOf, q.AtUS)
		case QualifierEventTimeBefore:
			minInt64Ptr(&eventBefore, q.AtUS)
		case QualifierEventTimeAfter:
			maxInt64Ptr(&eventAfter, q.AtUS)
		case QualifierEventTimeInterval:
			if !intersectInterval(&eventInterval, q.StartUS, q.EndUS) {
				unsatisfiable = true
			}
		case QualifierSourceSeqAtMost:
			minUint64Ptr(&seqAtMost, q.Sequence)
		case QualifierSourceSeqBefore:
			minUint64Ptr(&seqBefore, q.Sequence)
		case QualifierSourceSeqAfter:
			maxUint64Ptr(&seqAfter, q.Sequence)
		case QualifierValidityAsOf:
			v := q.AtUS
			valAsOf = &v
		case QualifierValidityStartsBefore:
			minInt64Ptr(&valStartsBefore, q.AtUS)
		case QualifierValidityStartsAfter:
			maxInt64Ptr(&valStartsAfter, q.AtUS)
		case QualifierValidityInterval:
			if !intersectInterval(&valInterval, q.StartUS, q.EndUS) {
				unsatisfiable = true
			}
		case QualifierOrderBy:
			// Ordering is applied post-filter; it does not narrow HardFilter.
		}
	}
	if unsatisfiable {
		readableRefs = map[string]struct{}{}
	}

	currentOnly := requiresCurrentObjects(sctx)
	if p.AllowHistoricalWhenAny &&
		(sctx.QueryFacets.TemporalMode == TemporalAny || sctx.QueryFacets.TemporalMode == TemporalUnknown) {
		currentOnly = false
	}

	return HardFilter{
		ReadableRefs:               readableRefs,
		ConditionLiterals:          sctx.QueryFacets.ConditionLiterals,
		ExcludedIdentifiers:        sctx.QueryFacets.ExplicitExclusions,
		ProcedureRevisions:         p.ProcedureRevisions,
		MethodProposalRevisions:    p.MethodProposalRevisions,
		RequestedObjectKind:        reqKind,
		StateRevisions:             p.StateRevisions,
		TaskID:                     taskID,
		RepositoryID:               repoID,
		WorktreeID:                 wtID,
		BoundRepositoryID:          boundRepoID,
		BoundWorktreeID:            boundWtID,
		InheritedGlobalConstraints: p.InheritedGlobalConstraints,
		SourceRole:                 sourceRole,
		CaptureCompleteness:        captureLabel,
		Authority:                  authority,
		Lifecycle:                  lifecycle,
		ObjectOnly:                 objectOnly,
		GlobalOnly:                 p.GlobalOnly,
		CurrentOnly:                currentOnly,
		ExcludeOpenWorkEpisodes:    objectOnly,
		SuppressedHashes:           sctx.Suppression.RefHashes,
		SuppressedRefs:             sctx.Suppression.RefHashes,
		ExcludeSuppressedDB:        true,
		EventTimeAsOf:              eventAsOf,
		EventTimeBefore:            eventBefore,
		EventTimeAfter:             eventAfter,
		EventTimeInterval:          eventInterval,
		SourceSeqAtMost:            seqAtMost,
		SourceSeqBefore:            seqBefore,
		SourceSeqAfter:             seqAfter,
		ValidityAsOf:               valAsOf,
		ValidityStartsBefore:       valStartsBefore,
		ValidityStartsAfter:        valStartsAfter,
		ValidityInterval:           valInterval,
	}
}

func (p *ProductionSearch) buildEvidenceFilter(sctx SearchContext) (HardFilter, bool) {
	if !p.IncludeRawSources || !allowsRawSources(sctx) {
		return HardFilter{}, false
	}
	if sctx.QueryFacets.SourceBoundary != nil {
		switch *sctx.QueryFacets.SourceBoundary {
		case SourceBoundaryProjectPolicy, SourceBoundaryObjectiveEvidence:
			return HardFilter{}, false
		}
	}
	f := p.buildFilter(sctx, false)
	f.CurrentOnly = false
	f.Lifecycle = ""
	f.Authority = ""
	f.RequestedObjectKind = ""
	f.ExcludeOpenWorkEpisodes = false
	f.EvidenceOnly = true
	f.SourceKind = ""
	f.SourceRole = ""
	if sctx.QueryFacets.SourceBoundary != nil {
		if _, label, ok := EvidenceSourceRole(*sctx.QueryFacets.SourceBoundary); ok {
			f.SourceRole = label
		}
	}
	return f, true
}

func (p *ProductionSearch) docToCandidate(doc store.SearchDoc, origins map[string]struct{}) (SearchCandidate, bool) {
	candID := derefStr(doc.CandidateID)
	sourceRef := derefStr(doc.SourceRef)
	if candID == "" || sourceRef == "" {
		return SearchCandidate{}, false
	}
	var variant SearchCandidateVariant
	switch doc.RowVariant {
	case SearchEvidenceSurface:
		variant = CandidateEvidenceSurface
	case "object":
		variant = CandidateObject
	default:
		return SearchCandidate{}, false
	}

	var cur *SearchCurrentness
	if variant == CandidateObject {
		v := CurrentnessCurrent
		if derefStr(doc.Currentness) == "historical" {
			v = CurrentnessHistorical
		}
		cur = &v
	}

	var semRes *SemanticResolution
	if p.ActiveRuleRevisions != nil {
		if _, active := p.ActiveRuleRevisions[candID]; active {
			st := NormativeActive
			semRes = &SemanticResolution{Normative: &st}
		}
	}

	var seqPtr, timePtr *int64
	if doc.SourceSequence != 0 || doc.RowVariant == SearchEvidenceSurface {
		v := doc.SourceSequence
		seqPtr = &v
	}
	if ts, ok := docEventTimeUS(doc); ok {
		v := ts
		timePtr = &v
	}

	return SearchCandidate{
		CandidateID:          candID,
		DocID:                doc.DocID,
		SourceSequence:       seqPtr,
		SourceTimeUS:         timePtr,
		SourceRef:            sourceRef,
		RowVariant:           variant,
		Currentness:          cur,
		ObjectKind:           derefStr(doc.ObjectKind),
		Text:                 doc.Text,
		SourceRole:           derefStr(doc.SourceRole),
		ContentTrust:         derefStr(doc.ContentTrust),
		CaptureCompleteness:  derefStr(doc.CaptureCompleteness),
		Authority:            derefStr(doc.Authority),
		RepositoryID:         derefStr(doc.RepositoryID),
		WorktreeID:           derefStr(doc.WorktreeID),
		TaskID:               derefStr(doc.TaskID),
		SuppressionRefHash:   derefStr(doc.SuppressionRefHash),
		RetrievalOrigins:     origins,
		InstructionAuthority: "none",
		Conflicted:           false,
		SemanticResolution:   semRes,
		EventTimeUS:          doc.EventTimeUS,
		RecordedAtUS:         doc.RecordedAtUS,
		TimeDomain:           doc.TimeDomain,
	}, true
}

func retainVitality(docs []store.SearchDoc, overlay *VitalitySearchOverlay) []store.SearchDoc {
	if overlay == nil || len(docs) == 0 {
		return docs
	}
	kept := docs[:0]
	for _, d := range docs {
		if overlay.Allows(d) {
			kept = append(kept, d)
		}
	}
	return kept
}

func collectExactIdentifiers(sctx SearchContext) []string {
	seen := make(map[string]struct{})
	out := make([]string, 0, len(sctx.QueryFacets.TargetAnchors)+len(sctx.QueryFacets.ExactIdentifiers))
	for _, list := range [][]string{sctx.QueryFacets.TargetAnchors, sctx.QueryFacets.ExactIdentifiers} {
		for _, id := range list {
			if id == "" {
				continue
			}
			if _, dup := seen[id]; !dup {
				seen[id] = struct{}{}
				out = append(out, id)
			}
		}
	}
	return out
}

func effectiveCandidateLimit(sctx SearchContext) int {
	limit := int(sctx.Budget.CandidatesRemaining)
	for _, c := range sctx.QueryFacets.QuantityConstraints {
		if c.Kind == QuantityResultLimit && int(c.Limit) < limit {
			limit = int(c.Limit)
		}
	}
	if limit > 32 {
		limit = 32
	}
	if limit < 0 {
		limit = 0
	}
	return limit
}

func requiresCurrentObjects(sctx SearchContext) bool {
	switch sctx.QueryFacets.TemporalMode {
	case TemporalCurrent:
		return true
	case TemporalAny, TemporalUnknown:
		return sctx.Intent != IntentHistoryLookup
	default:
		return false
	}
}

func allowsRawSources(sctx SearchContext) bool {
	if !sctx.QueryFacets.PermitsEvidenceSurfaces() || sctx.Intent == IntentHistoryLookup {
		return false
	}
	if sctx.QueryFacets.ObjectKind != "" && sctx.QueryFacets.ObjectKind != SearchEvidenceSurface {
		return false
	}
	for _, q := range sctx.QueryFacets.TemporalQualifiers {
		switch q.Kind {
		case QualifierValidityAsOf,
			QualifierValidityStartsBefore,
			QualifierValidityStartsAfter,
			QualifierValidityInterval:
			return false
		case QualifierOrderBy:
			if q.Domain == OrderByValidityStart {
				return false
			}
		case QualifierEventTimeAsOf:
			if sctx.QueryFacets.TemporalMode == TemporalAsOf &&
				sctx.QueryFacets.ObjectKind != SearchEvidenceSurface &&
				!hasExplicitSourceTarget(sctx) {
				return false
			}
		}
	}
	return sctx.QueryFacets.LifecycleBoundary != LifecycleTerminal
}

func hasExplicitSourceTarget(sctx SearchContext) bool {
	for _, ref := range sctx.QueryFacets.TargetAnchors {
		if isSourceTarget(ref) {
			return true
		}
	}
	for _, ref := range sctx.QueryFacets.ExactIdentifiers {
		if isSourceTarget(ref) {
			return true
		}
	}
	return false
}

func minInt64Ptr(dst **int64, val int64) {
	if *dst == nil || val < **dst {
		v := val
		*dst = &v
	}
}

func maxInt64Ptr(dst **int64, val int64) {
	if *dst == nil || val > **dst {
		v := val
		*dst = &v
	}
}

func minUint64Ptr(dst **uint64, val uint64) {
	if *dst == nil || val < **dst {
		v := val
		*dst = &v
	}
}

func maxUint64Ptr(dst **uint64, val uint64) {
	if *dst == nil || val > **dst {
		v := val
		*dst = &v
	}
}

func intersectInterval(dst **[2]int64, startUS, endUS int64) bool {
	if *dst == nil {
		iv := [2]int64{startUS, endUS}
		*dst = &iv
		return startUS < endUS
	}
	s, e := (*dst)[0], (*dst)[1]
	if startUS > s {
		s = startUS
	}
	if endUS < e {
		e = endUS
	}
	iv := [2]int64{s, e}
	*dst = &iv
	return s < e
}

func needsValidityLookup(quals []TemporalQualifier) bool {
	for _, q := range quals {
		switch q.Kind {
		case QualifierValidityAsOf,
			QualifierValidityStartsBefore,
			QualifierValidityStartsAfter,
			QualifierValidityInterval:
			return true
		case QualifierOrderBy:
			if q.Domain == OrderByValidityStart {
				return true
			}
		}
	}
	return false
}

func collectSourceSeqRefs(quals []TemporalQualifier) []string {
	var out []string
	for _, q := range quals {
		switch q.Kind {
		case QualifierSourceSeqAtMost, QualifierSourceSeqBefore, QualifierSourceSeqAfter:
			if q.SourceRef != "" {
				out = append(out, q.SourceRef.String())
			}
		}
	}
	return out
}

func matchesTemporalQualifiers(
	doc store.SearchDoc,
	cand SearchCandidate,
	quals []TemporalQualifier,
	streamMap map[string]sourceStreamKey,
) bool {
	for _, q := range quals {
		switch q.Kind {
		case QualifierOrderBy:
			continue
		case QualifierEventTimeAsOf:
			if ts, ok := docEventTimeUS(doc); !ok || ts > q.AtUS {
				return false
			}
		case QualifierEventTimeBefore:
			if ts, ok := docEventTimeUS(doc); !ok || ts >= q.AtUS {
				return false
			}
		case QualifierEventTimeAfter:
			if ts, ok := docEventTimeUS(doc); !ok || ts <= q.AtUS {
				return false
			}
		case QualifierEventTimeInterval:
			if ts, ok := docEventTimeUS(doc); !ok || ts < q.StartUS || ts >= q.EndUS {
				return false
			}
		case QualifierSourceSeqAtMost, QualifierSourceSeqBefore, QualifierSourceSeqAfter:
			if doc.RowVariant != SearchEvidenceSurface || doc.SourceSequence < 0 {
				return false
			}
			if !matchesSourceStream(q.SourceRef, cand, streamMap) {
				return false
			}
			seq := uint64(doc.SourceSequence)
			switch q.Kind {
			case QualifierSourceSeqAtMost:
				if seq > q.Sequence {
					return false
				}
			case QualifierSourceSeqBefore:
				if seq >= q.Sequence {
					return false
				}
			case QualifierSourceSeqAfter:
				if seq <= q.Sequence {
					return false
				}
			}
		case QualifierValidityAsOf:
			if cand.ValidityInterval == nil || !cand.ValidityInterval.Contains(q.AtUS) {
				return false
			}
		case QualifierValidityStartsBefore:
			if cand.ValidityInterval == nil || cand.ValidityInterval.ValidFromUS >= q.AtUS {
				return false
			}
		case QualifierValidityStartsAfter:
			if cand.ValidityInterval == nil || cand.ValidityInterval.ValidFromUS <= q.AtUS {
				return false
			}
		case QualifierValidityInterval:
			if cand.ValidityInterval == nil ||
				cand.ValidityInterval.ValidFromUS >= q.EndUS ||
				(cand.ValidityInterval.ValidUntilUS != nil &&
					*cand.ValidityInterval.ValidUntilUS <= q.StartUS) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func matchesSourceStream(
	refObs model.SourceObservationID,
	cand SearchCandidate,
	streamMap map[string]sourceStreamKey,
) bool {
	if refObs == "" {
		return true
	}
	refStream, hasRef := streamMap[refObs.String()]
	if !hasRef {
		return false
	}
	candObs, ok := SourceTargetObservation(cand.SourceRef)
	if !ok {
		candObs, ok = SourceTargetObservation(cand.CandidateID)
	}
	if !ok {
		return false
	}
	candStream, hasCand := streamMap[candObs.String()]
	if !hasCand {
		return false
	}
	return refStream == candStream
}

func applyTemporalOrdering(
	cands []SearchCandidate,
	quals []TemporalQualifier,
	shape *AnswerShape,
) {
	if len(cands) <= 1 {
		return
	}
	var domain TemporalOrdering
	for _, q := range quals {
		if q.Kind == QualifierOrderBy {
			domain = q.Domain
			break
		}
	}
	if domain == "" {
		return
	}
	desc := shape != nil && *shape == AnswerLatest
	coordOf := func(c SearchCandidate) (int64, bool) {
		switch domain {
		case OrderByEventTime:
			if c.SourceTimeUS != nil {
				return *c.SourceTimeUS, true
			}
		case OrderBySourceSequence:
			if c.SourceSequence != nil {
				return *c.SourceSequence, true
			}
		case OrderByValidityStart:
			if c.ValidityInterval != nil {
				return c.ValidityInterval.ValidFromUS, true
			}
		case OrderBySupersession:
			if c.SourceTimeUS != nil {
				return *c.SourceTimeUS, true
			}
			if c.EventTimeUS > 0 {
				return c.EventTimeUS, true
			}
			if c.RecordedAtUS > 0 {
				return c.RecordedAtUS, true
			}
		}
		return 0, false
	}
	sort.SliceStable(cands, func(i, j int) bool {
		ci, oki := coordOf(cands[i])
		cj, okj := coordOf(cands[j])
		if oki != okj {
			return oki
		}
		if oki && ci != cj {
			if desc {
				return ci > cj
			}
			return ci < cj
		}
		return cands[i].DocID < cands[j].DocID
	})
}

func sourceFilter(boundary *SourceBoundary) (sourceRole string, authority string) {
	if boundary == nil {
		return "", ""
	}
	switch *boundary {
	case SourceBoundaryUser:
		return "", "user_explicit"
	case SourceBoundaryAssistant, SourceBoundaryAgentInferred:
		return "", "agent_inferred"
	case SourceBoundaryImported:
		return "", "imported_claim"
	case SourceBoundaryProjectPolicy:
		return "", "project_policy"
	case SourceBoundaryObjectiveEvidence:
		return "", "objective_evidence"
	case SourceBoundaryTool:
		return "tool", ""
	case SourceBoundaryHost:
		return "host", ""
	default:
		return "", ""
	}
}

func isRowSuppressed(doc store.SearchDoc, suppressed map[string]struct{}) bool {
	if len(suppressed) == 0 {
		return false
	}
	if cid := derefStr(doc.CandidateID); cid != "" {
		if _, ok := suppressed[cid]; ok {
			return true
		}
	}
	if ref := derefStr(doc.SourceRef); ref != "" {
		if _, ok := suppressed[ref]; ok {
			return true
		}
	}
	if h := derefStr(doc.SuppressionRefHash); h != "" {
		if _, ok := suppressed[h]; ok {
			return true
		}
	}
	return false
}

func isRowExcluded(doc store.SearchDoc, sctx SearchContext) bool {
	if len(sctx.QueryFacets.ExplicitExclusions) == 0 {
		return false
	}
	lowerText := strings.ToLower(doc.Text)
	cid := derefStr(doc.CandidateID)
	ref := derefStr(doc.SourceRef)
	for _, ex := range sctx.QueryFacets.ExplicitExclusions {
		if ex == "" {
			continue
		}
		if cid == ex || ref == ex || strings.Contains(lowerText, strings.ToLower(ex)) {
			return true
		}
	}
	return false
}

func matchesConditionLiterals(doc store.SearchDoc, sctx SearchContext) bool {
	if len(sctx.QueryFacets.ConditionLiterals) == 0 {
		return true
	}
	for _, lit := range sctx.QueryFacets.ConditionLiterals {
		if lit == "" {
			continue
		}
		if !strings.Contains(doc.Text, lit) {
			return false
		}
	}
	return true
}

func emptyUnknownEngineResult(sctx SearchContext, projFrontier, authFrontier int64, reasons ...string) *EngineResult {
	deg := make(map[string]struct{}, len(reasons))
	for _, r := range reasons {
		deg[r] = struct{}{}
	}
	return &EngineResult{
		Layer:                 "A",
		Completeness:          CompletenessUnknown,
		ProjectionFrontier:    projFrontier,
		AuthoritativeFrontier: authFrontier,
		DegradedReasons:       deg,
		Candidates:            []SearchCandidate{},
		OmittedRefs:           map[string]struct{}{},
		Budget:                sctx.Budget,
	}
}
