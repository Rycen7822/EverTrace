package search

import (
	"cmp"
	"context"
	"errors"
	"sort"
	"strings"
	"time"

	"evertrace/core/model"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
)

type ProductionSearch struct {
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

	degraded := make(map[string]struct{})
	if sctx.ProtectedQuery != sctx.RawQuery {
		degraded["query_redacted"] = struct{}{}
	}

	resultLimit := effectiveCandidateLimit(sctx)
	fetchLimit := clampInt(resultLimit*MaxFetchMultiplier, MinFetchLimit, MaxFetchLimit)

	filter := p.buildFilter(sctx)
	laneLimit := fetchLimit
	if filter.IncludeEvidence && !filter.ObjectOnly && !filter.EvidenceOnly {
		laneLimit = fetchLimit * 2
	}

	exactIDs := collectExactIdentifiers(sctx)
	var exactRows []store.SearchDoc
	if len(exactIDs) > 0 {
		if !clk.Now().Before(deadline) {
			sctx.Budget.LatencyUSRemaining = 0
			return emptyUnknownEngineResult(sctx, projectionFrontier, authoritativeFrontier, "search_deadline_exhausted"), nil
		}
		rows, err := QueryStructured(rx, exactIDs, filter, laneLimit)
		if err != nil {
			return nil, err
		}
		exactRows = rows
	}

	queryText := strings.TrimSpace(sctx.ProtectedQuery)
	var ftsRows []store.SearchDoc
	if queryText != "" {
		if !clk.Now().Before(deadline) {
			sctx.Budget.LatencyUSRemaining = 0
			return emptyUnknownEngineResult(sctx, projectionFrontier, authoritativeFrontier, "fts_deadline_exhausted"), nil
		}
		hits, err := QueryFTS(rx, queryText, filter, laneLimit)
		if err != nil {
			return nil, err
		}
		ftsRows = make([]store.SearchDoc, len(hits))
		for i, h := range hits {
			ftsRows[i] = h.Doc
		}
	}

	vectorRanks := make(map[string]int)
	var extraVectorRows []store.SearchDoc
	if embeddingModel != "" && len(queryEmbedding) > 0 && clk.Now().Before(deadline) {
		vecCtx, cancel := contextWithClockDeadline(ctx, deadline, clk)
		hits, vecErr := rx.SearchVectors(vecCtx, embeddingModel, queryEmbedding, filter.ToVectorScopeFilter(), fetchLimit)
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
				if rows, err := QueryByDocIDs(rx, missingDocIDs, filter, laneLimit); err == nil {
					extraVectorRows = rows
				}
			}
		}
	}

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

	if p.Vitality != nil {
		exactRows = retainVitality(exactRows, p.Vitality)
		ftsRows = retainVitality(ftsRows, p.Vitality)
		extraVectorRows = retainVitality(extraVectorRows, p.Vitality)
	}

	merged := MergeAndRank(exactRows, ftsRows, extraVectorRows, vectorRanks, atomObs, p.Vitality)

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
				if relRows, err := QueryStructured(rx, exp.NeighborRefs, filter.WithObjectOnly(), fetchLimit); err == nil {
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

	type candWithDoc struct {
		doc  store.SearchDoc
		cand SearchCandidate
	}
	paired := make([]candWithDoc, 0, len(merged))
	for _, m := range merged {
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

func (p *ProductionSearch) buildFilter(sctx SearchContext) HardFilter {
	sourceRole, authority := sourceFilter(sctx.QueryFacets.SourceBoundary)

	var taskID, repoID, wtID, boundRepoID, boundWtID string
	if sb := sctx.QueryFacets.ScopeBoundary; sb != nil {
		switch sb.Kind {
		case ScopeBoundaryTask:
			taskID = sb.TaskID.String()
			if sctx.RepositoryID != nil {
				boundRepoID = sctx.RepositoryID.String()
			}
			if sctx.WorktreeID != nil && sctx.TaskID == nil {
				boundWtID = sctx.WorktreeID.String()
			}
		case ScopeBoundaryRepository:
			repoID = sb.RepositoryID.String()
		case ScopeBoundaryWorktree:
			wtID = sb.WorktreeID.String()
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

	includeEvidence := p.IncludeRawSources && allowsRawSources(sctx)
	var evSourceRole string
	if includeEvidence && sctx.QueryFacets.SourceBoundary != nil {
		switch *sctx.QueryFacets.SourceBoundary {
		case SourceBoundaryProjectPolicy, SourceBoundaryObjectiveEvidence:
			includeEvidence = false
		default:
			if _, label, ok := EvidenceSourceRole(*sctx.QueryFacets.SourceBoundary); ok {
				evSourceRole = label
			}
		}
	}

	reqKind := sctx.QueryFacets.ObjectKind
	evidenceOnly := false
	unsatisfiable := false
	if reqKind == SearchEvidenceSurface {
		reqKind = ""
		if includeEvidence {
			evidenceOnly = true
		} else {
			unsatisfiable = true
		}
	}

	var lifecycle string
	switch sctx.QueryFacets.LifecycleBoundary {
	case LifecycleActive:
		lifecycle = "active"
	case LifecycleTerminal:
		lifecycle = "terminal"
	}
	var captureLabel string
	if sctx.QueryFacets.CaptureCompleteness != nil {
		captureLabel = string(*sctx.QueryFacets.CaptureCompleteness)
	}

	var (
		eventAsOf, eventBefore, eventAfter        *int64
		eventInterval, valInterval                *[2]int64
		seqAtMost, seqBefore, seqAfter            *uint64
		valAsOf, valStartsBefore, valStartsAfter  *int64
	)
	for _, q := range sctx.QueryFacets.TemporalQualifiers {
		switch q.Kind {
		case QualifierEventTimeAsOf:
			updateMinPtr(&eventAsOf, q.AtUS)
		case QualifierEventTimeBefore:
			updateMinPtr(&eventBefore, q.AtUS)
		case QualifierEventTimeAfter:
			updateMaxPtr(&eventAfter, q.AtUS)
		case QualifierEventTimeInterval:
			if !intersectInterval(&eventInterval, q.StartUS, q.EndUS) {
				unsatisfiable = true
			}
		case QualifierSourceSeqAtMost:
			updateMinPtr(&seqAtMost, q.Sequence)
		case QualifierSourceSeqBefore:
			updateMinPtr(&seqBefore, q.Sequence)
		case QualifierSourceSeqAfter:
			updateMaxPtr(&seqAfter, q.Sequence)
		case QualifierValidityAsOf:
			v := q.AtUS
			valAsOf = &v
		case QualifierValidityStartsBefore:
			updateMinPtr(&valStartsBefore, q.AtUS)
		case QualifierValidityStartsAfter:
			updateMaxPtr(&valStartsAfter, q.AtUS)
		case QualifierValidityInterval:
			if !intersectInterval(&valInterval, q.StartUS, q.EndUS) {
				unsatisfiable = true
			}
		}
	}
	currentOnly := requiresCurrentObjects(sctx)
	if p.AllowHistoricalWhenAny &&
		(sctx.QueryFacets.TemporalMode == TemporalAny || sctx.QueryFacets.TemporalMode == TemporalUnknown) {
		currentOnly = false
	}

	return HardFilter{
		Unsatisfiable:              unsatisfiable,
		ConditionLiterals:          sctx.QueryFacets.ConditionLiterals,
		ExcludedIdentifiers:        sctx.QueryFacets.ExplicitExclusions,
		RequestedObjectKind:        reqKind,
		StateRevisions:             p.StateRevisions,
		TaskID:                     taskID,
		RepositoryID:               repoID,
		WorktreeID:                 wtID,
		BoundRepositoryID:          boundRepoID,
		BoundWorktreeID:            boundWtID,
		InheritedGlobalConstraints: p.InheritedGlobalConstraints,
		SourceRole:                 sourceRole,
		EvidenceSourceRole:         evSourceRole,
		CaptureCompleteness:        captureLabel,
		Authority:                  authority,
		Lifecycle:                  lifecycle,
		ObjectOnly:                 !includeEvidence,
		EvidenceOnly:               evidenceOnly,
		IncludeEvidence:            includeEvidence,
		GlobalOnly:                 p.GlobalOnly,
		CurrentOnly:                currentOnly,
		ExcludeOpenWorkEpisodes:    true,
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

func updateMinPtr[T cmp.Ordered](dst **T, val T) {
	if *dst == nil || val < **dst {
		v := val
		*dst = &v
	}
}

func updateMaxPtr[T cmp.Ordered](dst **T, val T) {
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
