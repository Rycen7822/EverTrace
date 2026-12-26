package search

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/security"
	"evertrace/internal/sqliteutil"
	"evertrace/internal/store"
	"github.com/ncruces/go-sqlite3"
)

// Service orchestrates EverTrace's hybrid Search, @due Recall, Get, and
// history:<file> code evolution operations using narrow decoupled interfaces
// for vitality, procedure routing, recall validation, and external LLM/Embed/Rerank.
type Service struct {
	Store            *store.Store
	Config           *config.Config
	DeviceKey        *security.DeviceKey
	SemanticClient   llm.SemanticClient
	EmbeddingClient  llm.EmbeddingClient
	RerankClient     llm.RerankClient
	QuotaLedger      llm.QuotaLedger
	Vitality         VitalityOverlay
	VitalityRecorder VitalityRecorder
	ProcedureRouter  ProcedureRouter
	RecallValidator  RecallNeedValidator
	Authorizer       ReadAuthorizer
	Clock            Clock
}

func (s *Service) effectiveConfig(reqCfg *config.Config) config.Config {
	if reqCfg != nil {
		return *reqCfg
	}
	if s.Config != nil {
		return *s.Config
	}
	return config.DefaultConfig()
}

func (s *Service) clock() Clock {
	return resolveClock(s.Clock)
}

func (s *Service) authorizer() ReadAuthorizer {
	if s.Authorizer != nil {
		return s.Authorizer
	}
	return &DefaultReadAuthorizer{}
}

// NormalSearchDeadlineBudget computes the deadline budget for Fast (750ms) vs
// Deep (`clamp(llm+embed+rerank, 750ms, 10s)`), matching Rust read.rs:21-60.
func NormalSearchDeadlineBudget(cfg config.Config, declaredMode *config.SearchMode) time.Duration {
	mode := cfg.Search.DefaultMode
	if declaredMode != nil {
		mode = *declaredMode
	}
	if mode != config.SearchModeDeep {
		return FastSearchDeadline
	}
	var totalSecs uint64
	if cfg.Llm.Enabled {
		totalSecs += cfg.Llm.Timeout.Seconds()
	}
	if cfg.Embedding.Enabled {
		totalSecs += cfg.Embedding.Timeout.Seconds()
	}
	if cfg.Rerank.Enabled {
		totalSecs += cfg.Rerank.Timeout.Seconds()
	}
	d := time.Duration(totalSecs) * time.Second
	if d < FastSearchDeadline {
		return FastSearchDeadline
	}
	if d > DeepSearchMaxDeadline {
		return DeepSearchMaxDeadline
	}
	return d
}

// Search executes hybrid Exact + FTS5 + SQ8 Vector retrieval with query
// protection, normative rule resolution, strictly post-authorization Deep
// Round-2 & Rerank, procedure routing/bridging, and zero-hit dormant fallback.
func (s *Service) Search(ctx context.Context, req SearchRequest) (*SearchResult, error) {
	if s.Store == nil {
		return nil, ErrStore
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if IsDueQuery(req.Input) {
		return s.SearchDue(ctx, DueRequest{
			RequestID: req.RequestID,
			Workspace: req.Workspace,
			Anchor:    req.Anchor,
		})
	}

	wsSpec, err := ParseWorkspaceSpec(req.Workspace)
	if err != nil {
		return emptySearchResult(req.RequestID, StatusInvalidInput, req.Workspace, CompletenessUnknown, "invalid_workspace"), nil
	}
	anchor := applyWorkspaceToAnchor(req.Anchor, wsSpec)
	scopeLabel := formatScopeLabel(wsSpec, anchor)

	// Reject unresolved passive non-@active scopes fail-closed.
	if wsSpec.Kind != WorkspaceActive && anchor.RepositoryID == nil && anchor.WorktreeID == nil {
		return emptySearchResult(req.RequestID, StatusScopeUnresolved, scopeLabel, CompletenessUnknown, "scope_unresolved"), nil
	}

	parsed, err := ParseQueryDSL(req.Input, req.Refs)
	if err != nil {
		return emptySearchResult(req.RequestID, StatusInvalidInput, scopeLabel, CompletenessUnknown, "invalid_search_filter"), nil
	}
	if parsed.IsHistory {
		return emptySearchResult(req.RequestID, StatusInvalidInput, scopeLabel, CompletenessUnknown, "use_get_for_history"), nil
	}

	cfg := s.effectiveConfig(req.Config)
	clk := s.clock()
	now := clk.Now()
	nowUS := clk.NowUS()

	var declaredMode *config.SearchMode
	if parsed.Filters != nil {
		declaredMode = parsed.Filters.Mode
	}
	budgetDur := NormalSearchDeadlineBudget(cfg, declaredMode)
	if req.DeadlineOverride > 0 {
		budgetDur = req.DeadlineOverride
	}
	deadline := now.Add(budgetDur)
	if !clk.Now().Before(deadline) {
		return emptySearchResult(req.RequestID, StatusPartial, scopeLabel, CompletenessPartial, "search_deadline_exhausted"), nil
	}

	filters := ExplicitSearchFilters{}
	if parsed.Filters != nil {
		filters = *parsed.Filters
	}
	effectiveMode := cfg.Search.DefaultMode
	if filters.Mode != nil {
		effectiveMode = *filters.Mode
	}

	finalLimit := clampInt(int(cfg.Search.FastCandidateLimit), 1, 10)
	baseTokenBudget := uint32(1_200)
	if effectiveMode == config.SearchModeDeep {
		finalLimit = clampInt(int(cfg.Search.DeepCandidateLimit), 1, 16)
		baseTokenBudget = 2_400
	}
	retrievalPoolLimit := finalLimit
	if cfg.Rerank.Enabled {
		topN := int(cfg.Rerank.TopN)
		if topN > retrievalPoolLimit {
			retrievalPoolLimit = topN
		}
		if retrievalPoolLimit > 32 {
			retrievalPoolLimit = 32
		}
	}
	retrievalTokenBudget := uint32((uint64(baseTokenBudget)*uint64(retrievalPoolLimit) + uint64(finalLimit) - 1) / uint64(finalLimit))
	if retrievalTokenBudget > 8_192 {
		retrievalTokenBudget = 8_192
	}

	scopeBoundary := filters.Scope
	if scopeBoundary == nil {
		if anchor.TaskID == nil {
			if anchor.WorktreeID != nil {
				sb := ScopeBoundary{Kind: ScopeBoundaryWorktree, WorktreeID: *anchor.WorktreeID}
				scopeBoundary = &sb
			} else if anchor.RepositoryID != nil {
				sb := ScopeBoundary{Kind: ScopeBoundaryRepository, RepositoryID: *anchor.RepositoryID}
				scopeBoundary = &sb
			}
		}
	}

	scopedRepo := anchor.RepositoryID

	// Build relation requirements and exact identifiers from DSL.
	var relReqs []string
	if parsed.AtomRelKind != "" {
		relReqs = append(relReqs, parsed.AtomRelKind)
	} else if parsed.WorkRelation != nil {
		relReqs = append(relReqs, parsed.WorkRelation.Kinds()...)
	}
	exactIDs := make([]string, 0, len(req.Refs)+len(parsed.ExactSlots))
	seenExact := make(map[string]struct{})
	for _, list := range [][]string{req.Refs, parsed.ExactSlots} {
		for _, id := range list {
			if id == "" {
				continue
			}
			if _, dup := seenExact[id]; !dup {
				seenExact[id] = struct{}{}
				exactIDs = append(exactIDs, id)
			}
		}
	}

	facets := DefaultQueryFacetSet()
	facets.CaptureCompleteness = filters.CaptureCompleteness
	if filters.Statement != nil {
		facets.StatementRole = *filters.Statement
	}
	facets.TargetAnchors = append([]string(nil), req.Refs...)
	facets.ExactIdentifiers = exactIDs
	facets.RelationRequirements = relReqs
	facets.ScopeBoundary = scopeBoundary
	facets.SourceBoundary = filters.Source
	if filters.Lifecycle != nil {
		facets.LifecycleBoundary = *filters.Lifecycle
	}
	if parsed.Temporal != nil {
		facets.TemporalMode = parsed.Temporal.Mode
		facets.TemporalQualifiers = []TemporalQualifier{parsed.Temporal.Qualifier}
		sh := parsed.Temporal.Shape
		facets.AnswerShape = &sh
	}
	facets.QuantityConstraints = []QuantityConstraint{
		{Kind: QuantityResultLimit, Limit: uint32(retrievalPoolLimit)},
	}
	if parsed.CountUnit != nil {
		facets.QuantityConstraints = append(facets.QuantityConstraints, QuantityConstraint{
			Kind: QuantityDistinctCount,
			Unit: *parsed.CountUnit,
		})
	}

	intent := req.Intent
	if intent == "" {
		intent = IntentStageAssistance
	}
	hops := uint8(1)
	if parsed.WorkRelation != nil {
		hops = 2
	}

	// Verify protected filters integrity BEFORE touching external APIs or DB channels.
	if !VerifyProtectedFilters(req.Input, parsed.Filters, s.DeviceKey) {
		return emptySearchResult(req.RequestID, StatusPartial, scopeLabel, CompletenessUnknown, "protected_facet_unverifiable"), nil
	}
	prepared, err := PrepareProtectedQuery(parsed.QueryText, facets, s.DeviceKey)
	if err != nil {
		return emptySearchResult(req.RequestID, StatusInvalidInput, scopeLabel, CompletenessUnknown, "invalid_query"), nil
	}

	auth := s.authorizer()

	// Phase 1 DB read: scope containment, repository gate check, suppression, vitality, rules.
	var (
		frontier        int64
		suppression     SuppressionSnapshot
		vitalitySnap    VitalityOverlaySnapshot
		activeRules     map[string]struct{}
		inheritedGlobal map[string]struct{}
		scopeCheck      searchScopeCheck
		phase1Overlay   searchOverlayWatermark
	)
	readCtx, cancelRead := contextWithClockDeadline(ctx, deadline, clk)
	err = s.Store.WithReadTx(readCtx, func(rx *store.ReadTx) error {
		meta, mErr := rx.GetStoreMeta()
		if mErr != nil {
			return mErr
		}
		frontier = meta.SeqCounter

		sc, scErr := resolveAndValidateSearchScope(
			readCtx, rx, wsSpec, &anchor, filters.Scope, auth,
		)
		if scErr != nil {
			return scErr
		}
		scopeCheck = sc
		scopedRepo = sc.scopedRepo
		if sc.authTimedOut || sc.scopeUnresolved || sc.repoBlocked || sc.scopeRejected {
			return nil
		}

		ov, ovErr := readSearchOverlayWatermark(rx)
		if ovErr != nil {
			return ovErr
		}
		phase1Overlay = ov

		supp, sErr := LoadCurrentSuppression(rx)
		if sErr != nil {
			return sErr
		}
		suppression = supp

		vSnap, vErr := loadEffectiveVitalityOverlay(rx, s.Vitality)
		if vErr != nil {
			return vErr
		}
		vitalitySnap = vSnap

		// Active normative rule resolution runs when no narrowing filter, no target anchors,
		// and query is not a bare target reference. Mode filter does NOT suppress this!
		if !filters.HasNarrowingFilters() && len(req.Refs) == 0 && !model.ValidTargetReference(strings.TrimSpace(parsed.QueryText)) {
			activeWS := wsSpec.Kind == WorkspaceActive
			rctx := CurrentRuleContext(rx, anchor, activeWS, prepared.Facets.TemporalMode, len(prepared.Facets.TemporalQualifiers) > 0, nowUS)
			ruleBudget := RetrievalBudget{
				CandidatesRemaining: uint32(retrievalPoolLimit),
				TokensRemaining:     retrievalTokenBudget,
				HopsRemaining:       1,
			}
			semRes := ScopedRuleSemantics(readCtx, rx, rctx, &ruleBudget, auth)
			if refs := semRes.ActiveReferences(); len(refs) > 0 {
				activeRules = make(map[string]struct{}, len(refs))
				for _, r := range refs {
					activeRules[r] = struct{}{}
				}
			}
			if len(semRes.InheritedGlobalConstraints) > 0 {
				inheritedGlobal = semRes.InheritedGlobalConstraints
			}
		}
		return nil
	})
	readCtxErr := readCtx.Err()
	cancelRead()
	if err != nil {
		if isSearchDeadlineErr(ctx, readCtxErr, err) {
			return emptySearchResult(
				req.RequestID, StatusPartial, scopeLabel, CompletenessPartial, "search_deadline_exhausted",
			), nil
		}
		return nil, err
	}
	if scopeCheck.authTimedOut {
		return emptySearchResult(req.RequestID, StatusPartial, scopeLabel, CompletenessPartial, "search_deadline_exhausted"), nil
	}
	if scopeCheck.scopeUnresolved {
		return emptySearchResult(req.RequestID, StatusScopeUnresolved, scopeLabel, CompletenessUnknown, "scope_unresolved"), nil
	}
	if scopeCheck.repoBlocked {
		return emptySearchResult(req.RequestID, StatusUntrusted, scopeLabel, CompletenessUnknown, "repository_read_restricted"), nil
	}
	if scopeCheck.scopeRejected {
		return emptySearchResult(req.RequestID, StatusInvalidInput, scopeLabel, CompletenessUnknown, "invalid_search_filter"), nil
	}

	// Optional pagination cursor verification against current frontier + canonical query binding.
	cursorBinding, bErr := searchCursorBindingHash(
		scopeLabel, prepared.Text, filters, prepared.Facets, req.Refs, intent, req.PageSize,
	)
	if bErr != nil {
		return emptySearchResult(
			req.RequestID, StatusInvalidInput, scopeLabel, CompletenessUnknown, "invalid_search_cursor",
		), nil
	}
	pageOffset := 0
	var (
		hasCursor      bool
		cursorFrontier int64
	)
	if req.Cursor != "" {
		cFrontier, cOffset, cBind, ok := DecodeSearchCursor(req.Cursor)
		if !ok || int64(cFrontier) != frontier || cBind != [16]byte(cursorBinding[:16]) {
			return emptySearchResult(req.RequestID, StatusInvalidInput, scopeLabel, CompletenessUnknown, "invalid_search_cursor"), nil
		}
		hasCursor = true
		cursorFrontier = int64(cFrontier)
		pageOffset = int(cOffset)
	}

	// Phase 2: Query embedding with 250ms local fallback reserve (silently falls back to FTS5!).
	queryEmbedding := EmbedSearchQuery(ctx, s.EmbeddingClient, cfg.Embedding, prepared.Text, deadline, clk)
	remAfterEmbed := deadline.Sub(clk.Now())
	if remAfterEmbed <= 0 {
		return emptySearchResult(req.RequestID, StatusPartial, scopeLabel, CompletenessPartial, "search_deadline_exhausted"), nil
	}

	searchCtx := SearchContext{
		Anchor:          anchor,
		Intent:          intent,
		RawQuery:        parsed.QueryText,
		ProtectedQuery:  prepared.Text,
		ProtectedFacets: prepared.ProtectedFacets,
		QueryFacets:     prepared.Facets,
		TaskID:          anchor.TaskID,
		RepositoryID:    anchor.RepositoryID,
		WorktreeID:      anchor.WorktreeID,
		Suppression:     suppression,
		Budget: RetrievalBudget{
			CandidatesRemaining: uint32(retrievalPoolLimit),
			TokensRemaining:     retrievalTokenBudget,
			LatencyUSRemaining:  max(uint64(remAfterEmbed/time.Microsecond), 1),
			HopsRemaining:       hops,
		},
	}

	engine := NewProductionSearch()
	engine.Clock = clk
	engine.IncludeRawSources = true
	engine.ActiveRuleRevisions = activeRules
	engine.InheritedGlobalConstraints = inheritedGlobal
	if len(vitalitySnap.DormantIDs) > 0 || len(vitalitySnap.FadeBps) > 0 {
		engine.Vitality = &VitalitySearchOverlay{
			Mode:    VitalityExcludeDormant,
			Overlay: vitalitySnap,
		}
	}

	// Phase 3: Round-1 local Exact + FTS5 + SQ8 Vector retrieval + STRICT Round-1 authorization!
	var (
		found              *EngineResult
		authorized         []SearchCandidate
		blockedCandidates  = make(map[string]struct{})
		round1AuthTimedOut bool
		cursorStale        bool
		phase3Watermark    searchContentWatermark
		phase3WatermarkOK  bool
	)
	r1Ctx, cancelR1 := contextWithClockDeadline(ctx, deadline, clk)
	err = s.Store.WithReadTx(r1Ctx, func(rx *store.ReadTx) error {
		if hasCursor {
			p3Meta, mErr := rx.GetStoreMeta()
			if mErr != nil {
				return mErr
			}
			if p3Meta.SeqCounter != cursorFrontier {
				cursorStale = true
				return nil
			}
		}

		// Refresh suppression and live DB vitality inside Phase 3 ReadTx so any
		// dormancy/suppression commits during Phase 2 HTTP embedding are observed.
		p3Supp, suppErr := LoadCurrentSuppression(rx)
		if suppErr != nil {
			return suppErr
		}
		suppression = p3Supp
		searchCtx.Suppression = p3Supp

		p3Vitality, vErr := loadEffectiveVitalityOverlay(rx, s.Vitality)
		if vErr != nil {
			return vErr
		}
		vitalitySnap = p3Vitality
		if len(vitalitySnap.DormantIDs) > 0 || len(vitalitySnap.FadeBps) > 0 {
			engine.Vitality = &VitalitySearchOverlay{
				Mode:    VitalityExcludeDormant,
				Overlay: vitalitySnap,
			}
		} else {
			engine.Vitality = nil
		}

		var sErr error
		found, sErr = engine.SearchWithEmbedding(r1Ctx, rx, searchCtx, cfg.Embedding.Model, queryEmbedding)
		if sErr != nil {
			return sErr
		}
		if hasCursor && found.Completeness != CompletenessUnknown &&
			found.ProjectionFrontier != cursorFrontier {
			cursorStale = true
			return nil
		}
		if found.Completeness != CompletenessUnknown {
			_, wm, wmErr := readStoreMetaFrontierAndWatermark(rx)
			if wmErr != nil {
				return wmErr
			}
			phase3Watermark = wm
			phase3WatermarkOK = true
		}
		if len(found.Candidates) == 0 {
			return nil
		}
		authCands, blocked, aErr := auth.AuthorizeCandidates(r1Ctx, rx, scopedRepo, found.Candidates)
		if aErr != nil {
			if errors.Is(aErr, ErrDeadlineExhausted) {
				round1AuthTimedOut = true
				return nil
			}
			return aErr
		}
		authorized = authCands
		for id := range blocked {
			blockedCandidates[id] = struct{}{}
		}
		return nil
	})
	r1CtxErr := r1Ctx.Err()
	cancelR1()
	if err != nil {
		if isSearchDeadlineErr(ctx, r1CtxErr, err) {
			return emptySearchResult(
				req.RequestID, StatusPartial, scopeLabel, CompletenessPartial, "search_deadline_exhausted",
			), nil
		}
		return nil, err
	}
	if cursorStale {
		return emptySearchResult(
			req.RequestID, StatusInvalidInput, scopeLabel, CompletenessUnknown, "invalid_search_cursor",
		), nil
	}
	if round1AuthTimedOut {
		return emptySearchResult(req.RequestID, StatusPartial, scopeLabel, CompletenessPartial, "search_deadline_exhausted"), nil
	}

	// Phase 4: STRICTLY POST-AUTHORIZATION Deep Round-2 (timeout preserves Round-1!).
	deepAllowed := effectiveMode == config.SearchModeDeep && found.Completeness != CompletenessUnknown
	if deepAllowed && s.SemanticClient != nil && cfg.Llm.Enabled && cfg.Search.DeepMaxRounds >= 2 {
		var r2CursorStale bool
		authorized, vitalitySnap, suppression, r2CursorStale = s.expandDeepRound2(
			ctx,
			engine,
			searchCtx,
			cfg,
			scopedRepo,
			deadline,
			authorized,
			found,
			blockedCandidates,
			hasCursor,
			cursorFrontier,
			vitalitySnap,
			suppression,
		)
		if r2CursorStale {
			return emptySearchResult(
				req.RequestID, StatusInvalidInput, scopeLabel, CompletenessUnknown, "invalid_search_cursor",
			), nil
		}
		searchCtx.Suppression = suppression
	}

	// Phase 5: STRICTLY POST-AUTHORIZATION Rerank + bucketed trim.
	if len(authorized) >= 2 && cfg.Rerank.Enabled && s.RerankClient != nil {
		authorized = RerankAuthorizedCandidates(ctx, s.RerankClient, cfg.Rerank, searchCtx.ProtectedQuery, authorized, deadline, clk)
	}
	authorized = TrimAuthorizedBucketed(authorized, finalLimit, found.OmittedRefs)
	for _, c := range authorized {
		delete(found.OmittedRefs, c.CandidateID)
	}
	found.Candidates = authorized

	// Phase 6: Classify items + Procedure bridging/routing (tracked or untracked).
	items := make([]ServiceItem, 0, len(found.Candidates))
	procRevSet := make(map[string]struct{})
	procRevToID := make(map[string]string)
	digestBridgeRefs := make(map[string]struct{})
	classificationOmitted := make(map[string]struct{})

	for _, cand := range found.Candidates {
		if cand.ObjectKind == "procedure_revision" {
			procRevSet[cand.CandidateID] = struct{}{}
			if cand.SourceRef != "" {
				procRevToID[cand.CandidateID] = cand.SourceRef
			}
			continue
		}
		if cand.ObjectKind == "semantic_digest" {
			digestBridgeRefs[cand.CandidateID] = struct{}{}
			if cand.SourceRef != "" {
				digestBridgeRefs[cand.SourceRef] = struct{}{}
			}
		}
		items = append(items, candidateToServiceItem(cand, scopeLabel, s.DeviceKey))
	}

	// Enrich digest bridge refs from semantic_digests.selected_direct_refs (up to 12) and route procedures.
	wroteStore := false
	if (len(procRevSet) > 0 || len(digestBridgeRefs) > 0) && s.ProcedureRouter != nil && clk.Now().Before(deadline) {
		procItems, omittedProcs, routedWrite, freshVit, freshSupp := s.routeOrMatchProcedures(
			ctx, deadline, frontier, anchor, scopedRepo, scopeBoundary, intent, searchCtx.ProtectedQuery,
			scopeLabel, cfg, procRevSet, procRevToID, digestBridgeRefs, vitalitySnap, suppression, auth, req.RequestID,
		)
		vitalitySnap = freshVit
		suppression = freshSupp
		searchCtx.Suppression = freshSupp
		wroteStore = routedWrite
		items = append(items, procItems...)
		for id := range omittedProcs {
			classificationOmitted[id] = struct{}{}
		}
	} else if len(procRevSet) > 0 && s.ProcedureRouter == nil {
		// When no ProcedureRouter is wired, refresh vitality/suppression/deletions after any
		// Phase 5 rerank HTTP call before emitting authorized procedure items cleanly.
		var liveProcCandidates []SearchCandidate
		for _, cand := range found.Candidates {
			if cand.ObjectKind == "procedure_revision" {
				liveProcCandidates = append(liveProcCandidates, cand)
			}
		}
		if clk.Now().Before(deadline) {
			p6Ctx, cancelP6 := contextWithClockDeadline(ctx, deadline, clk)
			_ = s.Store.WithReadTx(p6Ctx, func(rx *store.ReadTx) error {
				if vSnap, vErr := loadEffectiveVitalityOverlay(rx, s.Vitality); vErr == nil {
					vitalitySnap = vSnap
				}
				if supp, sErr := LoadCurrentSuppression(rx); sErr == nil {
					suppression = supp
					searchCtx.Suppression = supp
				}
				liveProcCandidates = filterLiveCandidates(rx, liveProcCandidates, vitalitySnap, suppression)
				return nil
			})
			cancelP6()
		}
		for _, cand := range liveProcCandidates {
			items = append(items, candidateToServiceItem(cand, scopeLabel, s.DeviceKey))
		}
	}

	if len(blockedCandidates) > 0 {
		found.DegradedReasons["source_read_restricted"] = struct{}{}
		kept := found.Candidates[:0]
		for _, c := range found.Candidates {
			if _, blk := blockedCandidates[c.CandidateID]; !blk {
				kept = append(kept, c)
			}
		}
		found.Candidates = kept
	}

	// Phase 7: Zero-hit OnlyDormant fallback (<= 3 items, raw_sources=false).
	dormantFallback := false
	if len(items) == 0 && len(vitalitySnap.DormantIDs) > 0 && clk.Now().Before(deadline) {
		fbItems, fbCands := s.runDormantFallback(ctx, engine, searchCtx, cfg, scopedRepo, scopeLabel, vitalitySnap, queryEmbedding, finalLimit, deadline)
		if len(fbItems) > 0 {
			items = fbItems
			found.Candidates = fbCands
			dormantFallback = true
		}
	}

	// Phase 8: Record weak hits (Top-3 active atom_revision / procedure_revision).
	weakHitsWritten := false
	if !dormantFallback && s.VitalityRecorder != nil && len(items) > 0 {
		var atomIDs, procIDs []string
		limit := min(len(items), 3)
		for i := 0; i < limit; i++ {
			it := items[i]
			if it.ObjectRef == "" {
				continue
			}
			if _, dormant := vitalitySnap.DormantIDs[it.ObjectRef]; dormant {
				continue
			}
			switch it.Kind {
			case "atom_revision":
				atomIDs = append(atomIDs, it.ObjectRef)
			case "procedure_revision":
				procIDs = append(procIDs, it.ObjectRef)
			}
		}
		if len(atomIDs) > 0 {
			if wErr := s.VitalityRecorder.RecordWeakHits(ctx, "atom", atomIDs, nowUS); wErr == nil {
				weakHitsWritten = true
			}
		}
		if len(procIDs) > 0 {
			if wErr := s.VitalityRecorder.RecordWeakHits(ctx, "procedure", procIDs, nowUS); wErr == nil {
				weakHitsWritten = true
			}
		}
	}

	// Refresh cursor/result frontier after Phase 3 and any read-side store writes
	// (e.g. RecordWeakHits or RouteTracked) so NextCursor stays valid on Page 2,
	// ONLY when no external content, access, deletion, purge, or dormancy mutation
	// committed since Phase 3 (or overlay drift since Phase 1).
	if found.ProjectionFrontier > frontier {
		frontier = found.ProjectionFrontier
	}
	if (weakHitsWritten || wroteStore) && phase3WatermarkOK &&
		phase3Watermark.overlay == phase1Overlay {
		latest, phase8Watermark, mErr := s.readStoreMetaFrontierAndWatermark(ctx)
		if mErr == nil && latest > frontier && phase8Watermark == phase3Watermark {
			frontier = latest
		}
	}

	// Apply optional offset/page pagination with 56-hex cursor.
	var nextCursor string
	if pageOffset > 0 || req.PageSize > 0 {
		if pageOffset >= len(items) {
			items = []ServiceItem{}
		} else {
			items = items[pageOffset:]
			if req.PageSize > 0 && len(items) > req.PageSize {
				items = items[:req.PageSize]
				nextCursor = EncodeSearchCursor(uint64(frontier), uint32(pageOffset+req.PageSize), cursorBinding)
			}
		}
	}

	cwdOnly := anchor.Strength == BindingCwdOnly
	res := buildSearchResult(
		req.RequestID, scopeLabel, frontier, cwdOnly, dormantFallback,
		found, items, classificationOmitted, blockedCandidates,
	)
	res.NextCursor = nextCursor
	if nextCursor != "" {
		res.Truncated = true
	}
	return res, nil
}

func (s *Service) expandDeepRound2(
	ctx context.Context,
	engine *ProductionSearch,
	baseCtx SearchContext,
	cfg config.Config,
	scopedRepo *model.RepositoryID,
	deadline time.Time,
	authorizedR1 []SearchCandidate,
	found *EngineResult,
	blockedCandidates map[string]struct{},
	hasCursor bool,
	cursorFrontier int64,
	vitalitySnap VitalityOverlaySnapshot,
	suppression SuppressionSnapshot,
) ([]SearchCandidate, VitalityOverlaySnapshot, SuppressionSnapshot, bool) {
	clk := s.clock()
	var usageSrc llm.DailyUsageSource
	if s.QuotaLedger != nil && s.Store != nil {
		usageSrc = storeDailyUsageAdapter{store: s.Store}
	}

	rewrittenQueries := RewriteDeepQueries(
		ctx,
		s.SemanticClient,
		s.QuotaLedger,
		usageSrc,
		cfg.Llm,
		cfg.Search,
		baseCtx.ProtectedQuery,
		authorizedR1,
		deadline,
		clk,
	)
	if len(rewrittenQueries) == 0 {
		// Even when RewriteDeepQueries returns sufficient/no rewrites, refresh vitality
		// & suppression (and re-check cursor frontier) after any Phase 4 HTTP call.
		if clk.Now().Before(deadline) {
			var (
				nextVit     = vitalitySnap
				nextSupp    = suppression
				nextR1      = authorizedR1
				cursorStale bool
			)
			callCtx, cancel := contextWithClockDeadline(ctx, deadline, clk)
			rErr := s.Store.WithReadTx(callCtx, func(rx *store.ReadTx) error {
				if hasCursor {
					r2Meta, mErr := rx.GetStoreMeta()
					if mErr != nil {
						return mErr
					}
					if r2Meta.SeqCounter != cursorFrontier {
						cursorStale = true
						return nil
					}
				}
				r2Supp, sErr := LoadCurrentSuppression(rx)
				if sErr != nil {
					return sErr
				}
				r2Vit, vErr := loadEffectiveVitalityOverlay(rx, s.Vitality)
				if vErr != nil {
					return vErr
				}
				nextSupp = r2Supp
				nextVit = r2Vit
				nextR1 = filterLiveCandidates(rx, authorizedR1, r2Vit, r2Supp)
				return nil
			})
			cancel()
			if cursorStale {
				return nil, vitalitySnap, suppression, true
			}
			if rErr == nil {
				dropRemovedOmittedRefs(authorizedR1, nextR1, found.OmittedRefs)
				authorizedR1 = nextR1
				vitalitySnap = nextVit
				suppression = nextSupp
				setEngineVitalityOverlay(engine, vitalitySnap)
			}
		}
		return authorizedR1, vitalitySnap, suppression, false
	}

	r1IDs := make(map[string]struct{}, len(authorizedR1))
	for _, c := range authorizedR1 {
		r1IDs[c.CandidateID] = struct{}{}
	}

	auth := s.authorizer()
	var round2Batches [][]SearchCandidate

	for _, rewritten := range rewrittenQueries {
		remaining := deadline.Sub(clk.Now())
		if remaining <= LocalFallbackReserve {
			break
		}
		r2Ctx, ok := PrepareRound2Context(baseCtx, rewritten, s.DeviceKey, uint64(remaining/time.Microsecond))
		if !ok {
			continue
		}
		r2Emb := EmbedSearchQuery(ctx, s.EmbeddingClient, cfg.Embedding, r2Ctx.ProtectedQuery, deadline, clk)
		remAfter := deadline.Sub(clk.Now())
		if remAfter <= 0 {
			// Round-2 timeout preserves already-authorized Round-1 hits!
			break
		}
		r2Ctx.Budget.LatencyUSRemaining = uint64(remAfter / time.Microsecond)

		var (
			r2Found     *EngineResult
			r2Auth      []SearchCandidate
			r2Blk       map[string]struct{}
			r2Supp      SuppressionSnapshot
			r2Vit       VitalityOverlaySnapshot
			nextR1      []SearchCandidate
			nextBatches [][]SearchCandidate
			timed       bool
			cursorStale bool
		)
		callCtx, cancel := contextWithClockDeadline(ctx, deadline, clk)
		rErr := s.Store.WithReadTx(callCtx, func(rx *store.ReadTx) error {
			if hasCursor {
				r2Meta, mErr := rx.GetStoreMeta()
				if mErr != nil {
					return mErr
				}
				if r2Meta.SeqCounter != cursorFrontier {
					cursorStale = true
					return nil
				}
			}

			// Refresh suppression and live DB vitality inside Round-2 ReadTx so any
			// dormancy, suppression, or deletion commits during Phase 4 HTTP calls are observed.
			var sErr error
			r2Supp, sErr = LoadCurrentSuppression(rx)
			if sErr != nil {
				return sErr
			}
			r2Ctx.Suppression = r2Supp

			var vErr error
			r2Vit, vErr = loadEffectiveVitalityOverlay(rx, s.Vitality)
			if vErr != nil {
				return vErr
			}
			r2Engine := engine.Clone()
			setEngineVitalityOverlay(r2Engine, r2Vit)

			nextR1 = filterLiveCandidates(rx, authorizedR1, r2Vit, r2Supp)
			if len(round2Batches) > 0 {
				nextBatches = make([][]SearchCandidate, 0, len(round2Batches))
				for _, b := range round2Batches {
					if kept := filterLiveCandidates(rx, b, r2Vit, r2Supp); len(kept) > 0 {
						nextBatches = append(nextBatches, kept)
					}
				}
			}

			var err error
			r2Found, err = r2Engine.SearchWithEmbedding(callCtx, rx, *r2Ctx, cfg.Embedding.Model, r2Emb)
			if err != nil {
				return err
			}
			if hasCursor && r2Found.Completeness != CompletenessUnknown &&
				r2Found.ProjectionFrontier != cursorFrontier {
				cursorStale = true
				return nil
			}
			if r2Found.Completeness == CompletenessUnknown || len(r2Found.Candidates) == 0 {
				return nil
			}
			a, blk, aErr := auth.AuthorizeCandidates(callCtx, rx, scopedRepo, r2Found.Candidates)
			if aErr != nil {
				if errors.Is(aErr, ErrDeadlineExhausted) {
					timed = true
					return nil
				}
				return aErr
			}
			r2Auth = a
			r2Blk = blk
			return nil
		})
		cancel()

		if cursorStale {
			return nil, vitalitySnap, suppression, true
		}
		if rErr != nil || timed || !clk.Now().Before(deadline) {
			// Never let a Round-2 timeout strip authorized Round-1 hits or emit false source_read_restricted.
			break
		}

		dropRemovedOmittedRefs(authorizedR1, nextR1, found.OmittedRefs)
		authorizedR1 = nextR1
		round2Batches = nextBatches
		vitalitySnap = r2Vit
		suppression = r2Supp
		baseCtx.Suppression = r2Supp
		setEngineVitalityOverlay(engine, vitalitySnap)

		if r2Found == nil || r2Found.Completeness == CompletenessUnknown {
			continue
		}
		for id := range r2Blk {
			if _, inR1 := r1IDs[id]; !inR1 {
				blockedCandidates[id] = struct{}{}
			}
		}
		for id := range r2Found.OmittedRefs {
			found.OmittedRefs[id] = struct{}{}
		}
		if len(r2Auth) > 0 {
			if r2Found.Completeness == CompletenessConflicted {
				found.Completeness = CompletenessConflicted
			}
			for _, c := range r2Auth {
				if c.Conflicted {
					found.Completeness = CompletenessConflicted
					break
				}
			}
			round2Batches = append(round2Batches, r2Auth)
		}
	}

	if len(round2Batches) == 0 {
		return authorizedR1, vitalitySnap, suppression, false
	}
	return FuseRoundCandidates(authorizedR1, round2Batches), vitalitySnap, suppression, false
}

func setEngineVitalityOverlay(engine *ProductionSearch, snap VitalityOverlaySnapshot) {
	if engine == nil {
		return
	}
	if len(snap.DormantIDs) > 0 || len(snap.FadeBps) > 0 {
		engine.Vitality = &VitalitySearchOverlay{
			Mode:    VitalityExcludeDormant,
			Overlay: snap,
		}
	} else {
		engine.Vitality = nil
	}
}

func filterLiveCandidates(
	rx *store.ReadTx,
	cands []SearchCandidate,
	vitalitySnap VitalityOverlaySnapshot,
	suppression SuppressionSnapshot,
) []SearchCandidate {
	if len(cands) == 0 {
		return cands
	}
	var conn *sqlite3.Conn
	if rx != nil {
		conn = rx.Conn()
	}
	kept := make([]SearchCandidate, 0, len(cands))
	for _, c := range cands {
		if isDormantOrSuppressedRef(c.SourceRef, vitalitySnap, suppression) ||
			isDormantOrSuppressedRef(c.CandidateID, vitalitySnap, suppression) ||
			isDormantOrSuppressedRef(c.DocID, vitalitySnap, suppression) {
			continue
		}
		if c.SuppressionRefHash != "" {
			if _, sup := suppression.RefHashes[c.SuppressionRefHash]; sup {
				continue
			}
		}
		if conn != nil {
			if isObjectDeleted(rx, c.ObjectKind, c.SourceRef) ||
				isObjectSuppressedInDB(conn, c.ObjectKind, c.SourceRef, c.CandidateID) {
				continue
			}
		}
		kept = append(kept, c)
	}
	return kept
}

func dropRemovedOmittedRefs(before, after []SearchCandidate, omitted map[string]struct{}) {
	if len(omitted) == 0 || len(before) == len(after) {
		return
	}
	keptIDs := make(map[string]struct{}, len(after))
	for _, c := range after {
		keptIDs[c.CandidateID] = struct{}{}
	}
	for _, c := range before {
		if _, ok := keptIDs[c.CandidateID]; !ok {
			delete(omitted, c.CandidateID)
		}
	}
}

func isObjectSuppressedInDB(conn *sqlite3.Conn, objectKind, objectID, revID string) bool {
	if conn == nil {
		return false
	}
	var targetKind string
	switch objectKind {
	case "atom_revision", "atom":
		targetKind = "atom"
	case "procedure_revision", "procedure":
		targetKind = "procedure"
	case "core_membership":
		targetKind = "core_membership"
	}
	if targetKind != "" && objectID != "" {
		stmt, _, err := conn.Prepare(
			`SELECT 1 FROM suppression_hashes WHERE target_kind = ? AND target_id = ? LIMIT 1`,
		)
		if err == nil {
			stmt.BindText(1, targetKind)
			stmt.BindText(2, objectID)
			found := stmt.Step()
			stmt.Close()
			if found {
				return true
			}
		}
	}
	if objectID != "" || revID != "" {
		stmt, _, err := conn.Prepare(`
			SELECT 1 FROM search_docs sd
			WHERE (sd.candidate_id = ? OR sd.source_ref = ?)
			  AND sd.suppression_ref_hash IS NOT NULL
			  AND EXISTS (SELECT 1 FROM suppression_hashes sh WHERE sh.ref_hash = sd.suppression_ref_hash)
			LIMIT 1
		`)
		if err == nil {
			stmt.BindText(1, revID)
			stmt.BindText(2, objectID)
			found := stmt.Step()
			stmt.Close()
			if found {
				return true
			}
		}
	}
	return false
}

func loadDeletedAndSuppressedProcIDs(conn *sqlite3.Conn) (map[string]struct{}, map[string]struct{}, error) {
	deleted := make(map[string]struct{})
	suppressed := make(map[string]struct{})
	if conn == nil {
		return deleted, suppressed, nil
	}
	delStmt, _, err := conn.Prepare(
		`SELECT target_id, exact_revision_ids_json FROM object_deletions WHERE target_kind = 'procedure'`,
	)
	if err != nil {
		return nil, nil, err
	}
	for delStmt.Step() {
		deleted[delStmt.ColumnText(0)] = struct{}{}
		var exactRevs []string
		if json.Unmarshal([]byte(delStmt.ColumnText(1)), &exactRevs) == nil {
			for _, rev := range exactRevs {
				if rev != "" {
					deleted[rev] = struct{}{}
				}
			}
		}
	}
	delErr := delStmt.Err()
	delStmt.Close()
	if delErr != nil {
		return nil, nil, delErr
	}

	supStmt, _, err := conn.Prepare(
		`SELECT target_id FROM suppression_hashes WHERE target_kind = 'procedure'`,
	)
	if err != nil {
		return nil, nil, err
	}
	for supStmt.Step() {
		suppressed[supStmt.ColumnText(0)] = struct{}{}
	}
	supErr := supStmt.Err()
	supStmt.Close()
	if supErr != nil {
		return nil, nil, supErr
	}
	return deleted, suppressed, nil
}

func (s *Service) runDormantFallback(
	ctx context.Context,
	baseEngine *ProductionSearch,
	baseCtx SearchContext,
	cfg config.Config,
	scopedRepo *model.RepositoryID,
	scopeLabel string,
	vitalitySnap VitalityOverlaySnapshot,
	queryEmbedding []float32,
	finalLimit int,
	deadline time.Time,
) ([]ServiceItem, []SearchCandidate) {
	clk := s.clock()
	rem := deadline.Sub(clk.Now())
	if rem <= 0 {
		return nil, nil
	}
	fbCtx := baseCtx.Clone()
	fbCtx.Budget.LatencyUSRemaining = max(uint64(rem/time.Microsecond), 1)

	fbEngine := baseEngine.Clone()
	fbEngine.IncludeRawSources = false
	fbEngine.Vitality = &VitalitySearchOverlay{
		Mode:    VitalityOnlyDormant,
		Overlay: vitalitySnap,
	}

	auth := s.authorizer()
	var fbAuth []SearchCandidate
	callCtx, cancel := contextWithClockDeadline(ctx, deadline, clk)
	_ = s.Store.WithReadTx(callCtx, func(rx *store.ReadTx) error {
		fbFound, err := fbEngine.SearchWithEmbedding(callCtx, rx, fbCtx, cfg.Embedding.Model, queryEmbedding)
		if err != nil || len(fbFound.Candidates) == 0 {
			return err
		}
		a, _, aErr := auth.AuthorizeCandidates(callCtx, rx, scopedRepo, fbFound.Candidates)
		if aErr != nil {
			return aErr
		}
		fbAuth = a
		return nil
	})
	cancel()

	if len(fbAuth) == 0 {
		return nil, nil
	}
	keep := min(finalLimit, DormantFallbackMaxItems)
	if len(fbAuth) > keep {
		fbAuth = fbAuth[:keep]
	}
	items := make([]ServiceItem, 0, len(fbAuth))
	for _, cand := range fbAuth {
		it := candidateToServiceItem(cand, scopeLabel, s.DeviceKey)
		it.Applicability = "dormant_fallback"
		items = append(items, it)
	}
	return items, fbAuth
}

func (s *Service) routeOrMatchProcedures(
	ctx context.Context,
	deadline time.Time,
	frontier int64,
	anchor QueryAnchor,
	scopedRepo *model.RepositoryID,
	scopeBoundary *ScopeBoundary,
	intent SearchIntent,
	protectedQuery string,
	scopeLabel string,
	cfg config.Config,
	procRevSet map[string]struct{},
	procRevToID map[string]string,
	digestBridgeRefs map[string]struct{},
	vitalitySnap VitalityOverlaySnapshot,
	suppression SuppressionSnapshot,
	auth ReadAuthorizer,
	requestID string,
) ([]ServiceItem, map[string]struct{}, bool, VitalityOverlaySnapshot, SuppressionSnapshot) {
	omitted := make(map[string]struct{})
	callCtx, cancel := contextWithClockDeadline(ctx, deadline, s.clock())
	defer cancel()

	var (
		procScope         procScopeContext
		deletedProcIDs    map[string]struct{}
		suppressedProcIDs map[string]struct{}
	)
	rxErr := s.Store.WithReadTx(callCtx, func(rx *store.ReadTx) error {
		// Refresh live DB vitality, suppression, and procedure deletions after Phase 5
		// external HTTP rerank so newly dormant/suppressed/deleted procedures NEVER leak.
		freshVit, vErr := loadEffectiveVitalityOverlay(rx, s.Vitality)
		if vErr != nil {
			return vErr
		}
		freshSupp, sErr := LoadCurrentSuppression(rx)
		if sErr != nil {
			return sErr
		}
		delIDs, supIDs, dErr := loadDeletedAndSuppressedProcIDs(rx.Conn())
		if dErr != nil {
			return dErr
		}
		vitalitySnap = freshVit
		suppression = freshSupp
		deletedProcIDs = delIDs
		suppressedProcIDs = supIDs

		sc, scErr := resolveProcScopeContext(callCtx, rx, anchor, scopedRepo, scopeBoundary)
		if scErr != nil {
			return scErr
		}
		procScope = sc

		// Enforce scopeBoundary and fresh vitality/suppression/deletion gates on Phase 3
		// procedure_revision candidates BEFORE bridging or calling RouteTracked/MatchUntracked.
		for revID := range procRevSet {
			knownProcID := procRevToID[revID]
			if isDormantOrSuppressedRef(revID, vitalitySnap, suppression) ||
				isDormantOrSuppressedRef(knownProcID, vitalitySnap, suppression) ||
				hasInSet(deletedProcIDs, revID) || hasInSet(deletedProcIDs, knownProcID) ||
				hasInSet(suppressedProcIDs, revID) || hasInSet(suppressedProcIDs, knownProcID) {
				delete(procRevSet, revID)
				continue
			}
			pRow, lookupErr := rx.GetProcedureByRef(revID)
			if lookupErr == nil {
				if !pRow.IsCurrent ||
					isDormantOrSuppressedRef(pRow.ProcedureID, vitalitySnap, suppression) ||
					hasInSet(deletedProcIDs, pRow.ProcedureID) ||
					hasInSet(suppressedProcIDs, pRow.ProcedureID) ||
					isObjectSuppressedInDB(rx.Conn(), "procedure", pRow.ProcedureID, revID) {
					delete(procRevSet, revID)
					continue
				}
				effRepo, okRepo := resolveProcedureRowEffectiveRepo(rx, pRow.RepositoryID, pRow.WorktreeID)
				if !okRepo || !procRowMatchesScope(pRow.ScopeKind, effRepo, pRow.WorktreeID, procScope) {
					delete(procRevSet, revID)
				}
			} else if errors.Is(lookupErr, store.ErrNotFound) {
				if isObjectSuppressedInDB(rx.Conn(), "procedure", knownProcID, revID) {
					delete(procRevSet, revID)
				}
			} else {
				delete(procRevSet, revID)
			}
		}

		// Collect up to 12 selected_direct_refs from each matched digest and bridge procedures
		// strictly within authorized, in-scope, non-dormant, non-deleted, non-suppressed procedures.
		if len(digestBridgeRefs) > 0 && len(procRevSet) < 2 {
			for digID := range digestBridgeRefs {
				if !strings.HasPrefix(digID, "sdig:") {
					continue
				}
				if d, err := rx.GetSemanticDigestByID(digID); err == nil {
					var parsed model.SemanticDigest
					if json.Unmarshal([]byte(d.PayloadJSON), &parsed) == nil {
						n := min(len(parsed.SelectedDirectRefs), 12)
						for i := 0; i < n; i++ {
							digestBridgeRefs[parsed.SelectedDirectRefs[i]] = struct{}{}
						}
					}
				}
			}
			room := 2 - len(procRevSet)
			if room <= 0 {
				return nil
			}
			authRevs, aErr := loadAuthorizedBridgeProcedureRevs(
				callCtx, rx, anchor, scopedRepo, scopeBoundary,
				cfg.Procedure.IncludeProbationary, vitalitySnap, suppression, auth,
			)
			if aErr != nil {
				return nil
			}
			bridged, bErr := s.ProcedureRouter.BridgeFromDigests(
				callCtx, rx, authRevs, digestBridgeRefs, room,
			)
			if bErr != nil {
				return nil
			}
			for _, revID := range bridged {
				if _, ok := authRevs[revID]; ok {
					procRevSet[revID] = struct{}{}
					continue
				}
				// Defense-in-depth: reject any revision persisted in SQLite that failed
				// authRevs (dormant, tombstoned, suppressed, or out-of-scope), while still
				// permitting purely in-memory stub routers that do not seed `procedures`.
				if _, lookupErr := rx.GetProcedureByRef(revID); lookupErr == nil {
					continue
				} else if !errors.Is(lookupErr, store.ErrNotFound) {
					continue
				}
				if isDormantOrSuppressedRef(revID, vitalitySnap, suppression) ||
					hasInSet(deletedProcIDs, revID) || hasInSet(suppressedProcIDs, revID) ||
					isObjectDeleted(rx, "procedure", revID) ||
					isObjectSuppressedInDB(rx.Conn(), "procedure", "", revID) {
					continue
				}
				procRevSet[revID] = struct{}{}
			}
		}
		return nil
	})
	if rxErr != nil {
		return nil, omitted, false, vitalitySnap, suppression
	}

	if len(procRevSet) == 0 {
		return nil, omitted, false, vitalitySnap, suppression
	}
	revList := sortedSetKeys(procRevSet)
	for _, id := range revList {
		omitted[id] = struct{}{}
	}

	var items []ServiceItem
	if anchor.WorkstreamID != nil && anchor.EpisodeRevisionID != nil {
		routeAnchor := anchor
		routeAnchor.RepositoryID = procScope.effRepo
		routeAnchor.WorktreeID = procScope.effWt
		routed, err := s.ProcedureRouter.RouteTracked(callCtx, TrackedRouteRequest{
			Frontier:            frontier,
			Anchor:              routeAnchor,
			Intent:              intent,
			ProtectedQuery:      protectedQuery,
			CandidateRevisions:  revList,
			IncludeProbationary: cfg.Procedure.IncludeProbationary,
			NowUS:               s.clock().NowUS(),
			RequestID:           requestID,
		})
		if err != nil {
			return nil, omitted, false, vitalitySnap, suppression
		}
		for _, item := range routed {
			pidStr := item.ProcedureID.String()
			revStr := item.RevisionID.String()
			if _, ok := procRevSet[revStr]; !ok ||
				isDormantOrSuppressedRef(pidStr, vitalitySnap, suppression) ||
				isDormantOrSuppressedRef(revStr, vitalitySnap, suppression) ||
				hasInSet(deletedProcIDs, pidStr) || hasInSet(deletedProcIDs, revStr) ||
				hasInSet(suppressedProcIDs, pidStr) || hasInSet(suppressedProcIDs, revStr) ||
				!procedureDraftMatchesScope(item.Draft, procScope) {
				delete(omitted, revStr)
				continue
			}
			apply := item.Decision == "APPLY"
			var actions *model.ProcedureActions
			var done *model.ProcedureDone
			if apply && !item.GuardrailOnly {
				actions = item.Actions
				done = item.Done
			}
			text, mErr := FormatProcedurePresentation(
				item.Draft,
				item.UpdatedAtUS,
				ProcedurePresentationMeta{
					Decision:      item.Decision,
					Reason:        item.Reason,
					GuardrailOnly: item.GuardrailOnly,
					UsageTracked:  true,
				},
				item.Avoid,
				item.Excludes,
				item.Pitfalls,
				actions,
				done,
			)
			if mErr != nil {
				continue
			}
			delete(omitted, revStr)
			appLabel := "defer"
			if apply {
				appLabel = "apply"
			}
			items = append(items, ServiceItem{
				Partition:            PartitionProcedure,
				Kind:                 "procedure_revision",
				ObjectRef:            pidStr,
				ObjectRevisionRef:    revStr,
				Scope:                scopeLabel,
				Applicability:        appLabel,
				Authority:            "none",
				ContentTrust:         model.ContentTrustUntrustedSourceContent,
				InstructionAuthority: model.InstructionAuthorityNone,
				Text:                 RedactOutputText(text, s.DeviceKey),
			})
		}
		return items, omitted, len(items) > 0, vitalitySnap, suppression
	}

	// Untracked skill delivery when no (workstream, episode) execution anchor exists.
	matched, err := s.ProcedureRouter.MatchUntracked(callCtx, UntrackedMatchRequest{
		Frontier:            frontier,
		RepositoryID:        procScope.effRepo,
		WorktreeID:          procScope.effWt,
		Intent:              intent,
		CandidateRevisions:  revList,
		IncludeProbationary: cfg.Procedure.IncludeProbationary,
	})
	if err != nil {
		return nil, omitted, false, vitalitySnap, suppression
	}
	if len(matched) > 2 {
		matched = matched[:2]
	}
	for _, rev := range matched {
		pidStr := rev.ProcedureID.String()
		revStr := rev.RevisionID.String()
		if _, ok := procRevSet[revStr]; !ok ||
			isDormantOrSuppressedRef(pidStr, vitalitySnap, suppression) ||
			isDormantOrSuppressedRef(revStr, vitalitySnap, suppression) ||
			hasInSet(deletedProcIDs, pidStr) || hasInSet(deletedProcIDs, revStr) ||
			hasInSet(suppressedProcIDs, pidStr) || hasInSet(suppressedProcIDs, revStr) ||
			!procedureDraftMatchesScope(&rev.Draft, procScope) {
			delete(omitted, revStr)
			continue
		}
		text, mErr := FormatDraftProcedurePresentation(rev.Draft, rev.CreatedAtUS, "scope_matched_untracked")
		if mErr != nil {
			continue
		}
		delete(omitted, revStr)
		items = append(items, ServiceItem{
			Partition:            PartitionProcedure,
			Kind:                 "procedure_revision",
			ObjectRef:            pidStr,
			ObjectRevisionRef:    revStr,
			Scope:                scopeLabel,
			Applicability:        "apply",
			Authority:            "none",
			ContentTrust:         model.ContentTrustUntrustedSourceContent,
			InstructionAuthority: model.InstructionAuthorityNone,
			Text:                 RedactOutputText(text, s.DeviceKey),
		})
	}
	return items, omitted, false, vitalitySnap, suppression
}

func hasInSet(m map[string]struct{}, key string) bool {
	if len(m) == 0 || key == "" {
		return false
	}
	_, ok := m[key]
	return ok
}

type procScopeContext struct {
	scopeBoundary *ScopeBoundary
	effRepo       *model.RepositoryID
	effWt         *model.WorktreeID
	anchor        QueryAnchor
	taskRepos     map[model.RepositoryID]struct{}
	taskWts       map[model.WorktreeID]struct{}
	taskInvalid   bool
}

func resolveProcScopeContext(
	ctx context.Context,
	rx *store.ReadTx,
	anchor QueryAnchor,
	scopedRepo *model.RepositoryID,
	scopeBoundary *ScopeBoundary,
) (procScopeContext, error) {
	effRepo := scopedRepo
	if effRepo == nil {
		effRepo = anchor.RepositoryID
	}
	sc := procScopeContext{
		scopeBoundary: scopeBoundary,
		effRepo:       effRepo,
		anchor:        anchor,
	}
	if scopeBoundary == nil {
		sc.effWt = anchor.WorktreeID
		return sc, nil
	}
	switch scopeBoundary.Kind {
	case ScopeBoundaryRepository:
		r := scopeBoundary.RepositoryID
		sc.effRepo = &r
		sc.effWt = nil
	case ScopeBoundaryWorktree:
		w := scopeBoundary.WorktreeID
		sc.effWt = &w
		if sc.effRepo == nil && rx != nil {
			if wt, err := rx.GetCurrentWorktree(w.String()); err == nil {
				if rid, pErr := model.ParseRepositoryID(wt.RepositoryID); pErr == nil {
					sc.effRepo = &rid
				}
			}
		}
	case ScopeBoundaryTask:
		if rx != nil {
			tRepos, tWts, tInv, err := resolveTaskScopeOwnership(ctx, rx, scopeBoundary.TaskID)
			if err != nil {
				return procScopeContext{}, err
			}
			sc.taskRepos = tRepos
			sc.taskWts = tWts
			sc.taskInvalid = tInv
			if sc.effRepo == nil && len(tRepos) == 1 {
				for r := range tRepos {
					rc := r
					sc.effRepo = &rc
				}
			}
		}
		if anchor.WorktreeID != nil {
			if len(sc.taskWts) == 0 {
				sc.effWt = anchor.WorktreeID
			} else if _, ok := sc.taskWts[*anchor.WorktreeID]; ok {
				sc.effWt = anchor.WorktreeID
			}
		}
		if sc.effWt == nil && len(sc.taskWts) == 1 {
			for w := range sc.taskWts {
				wc := w
				sc.effWt = &wc
			}
		}
	default:
		sc.effRepo = nil
		sc.effWt = nil
	}
	return sc, nil
}

func resolveProcedureRowEffectiveRepo(rx *store.ReadTx, repoID, wtID *string) (*string, bool) {
	if repoID != nil && *repoID != "" {
		return repoID, true
	}
	if wtID != nil && *wtID != "" {
		if rx == nil {
			return nil, false
		}
		wt, err := rx.GetCurrentWorktree(*wtID)
		if err != nil {
			return nil, false
		}
		if wt.RepositoryID != "" {
			ridStr := wt.RepositoryID
			return &ridStr, true
		}
	}
	return nil, true
}

func procRowMatchesScope(
	scopeKind string,
	effectiveRepo *string,
	wtID *string,
	sc procScopeContext,
) bool {
	var (
		rowRepo model.RepositoryID
		hasRepo bool
		rowWt   model.WorktreeID
		hasWt   bool
	)
	if effectiveRepo != nil && *effectiveRepo != "" {
		rid, err := model.ParseRepositoryID(*effectiveRepo)
		if err != nil {
			return false
		}
		rowRepo = rid
		hasRepo = true
	}
	if wtID != nil && *wtID != "" {
		wid, err := model.ParseWorktreeID(*wtID)
		if err != nil {
			return false
		}
		rowWt = wid
		hasWt = true
	}
	if scopeKind == string(model.ScopeRepository) && !hasRepo {
		return false
	}
	if scopeKind == string(model.ScopeWorktree) && (!hasWt || !hasRepo) {
		return false
	}
	isGlobal := (scopeKind == string(model.ScopeGlobal) || scopeKind == "") && !hasRepo && !hasWt
	if scopeKind == string(model.ScopeGlobal) && (hasRepo || hasWt) {
		return false
	}

	if sc.scopeBoundary != nil {
		switch sc.scopeBoundary.Kind {
		case ScopeBoundaryRepository:
			if isGlobal {
				return true
			}
			return hasRepo && rowRepo == sc.scopeBoundary.RepositoryID
		case ScopeBoundaryWorktree:
			if isGlobal {
				return true
			}
			if hasWt && rowWt != sc.scopeBoundary.WorktreeID {
				return false
			}
			if scopeKind == string(model.ScopeWorktree) &&
				(!hasWt || rowWt != sc.scopeBoundary.WorktreeID) {
				return false
			}
			if hasRepo {
				return sc.effRepo != nil && rowRepo == *sc.effRepo
			}
			return hasWt && rowWt == sc.scopeBoundary.WorktreeID
		case ScopeBoundaryTask:
			if sc.taskInvalid {
				return false
			}
			if isGlobal {
				return true
			}
			if !hasRepo && !hasWt {
				return false
			}
			if hasRepo {
				if sc.effRepo != nil && rowRepo != *sc.effRepo {
					return false
				}
				if len(sc.taskRepos) > 0 {
					if _, ok := sc.taskRepos[rowRepo]; !ok {
						return false
					}
				} else if sc.effRepo == nil {
					return false
				}
			}
			if hasWt {
				if sc.anchor.WorktreeID != nil && sc.anchor.TaskID == nil &&
					rowWt != *sc.anchor.WorktreeID {
					return false
				}
				if len(sc.taskWts) > 0 {
					if _, ok := sc.taskWts[rowWt]; !ok {
						return false
					}
				} else if sc.anchor.WorktreeID == nil || rowWt != *sc.anchor.WorktreeID {
					return false
				}
			}
			return true
		default:
			return false
		}
	}

	if isGlobal {
		return true
	}
	if sc.anchor.WorktreeID != nil && sc.anchor.TaskID == nil {
		if hasWt && rowWt != *sc.anchor.WorktreeID {
			return false
		}
	}
	if sc.effRepo != nil {
		return hasRepo && rowRepo == *sc.effRepo
	}
	if sc.anchor.WorkstreamID == nil && sc.anchor.EpisodeRevisionID == nil &&
		sc.anchor.TaskID == nil && sc.anchor.WorktreeID == nil {
		return false
	}
	return true
}

func procedureDraftMatchesScope(draft *model.ProcedureDraft, sc procScopeContext) bool {
	if draft == nil || draft.Scope.Kind == "" {
		return true
	}
	switch draft.Scope.Kind {
	case model.ScopeGlobal:
		return procRowMatchesScope(string(model.ScopeGlobal), nil, nil, sc)
	case model.ScopeRepository:
		r := draft.Scope.RepositoryID.String()
		return procRowMatchesScope(string(model.ScopeRepository), &r, nil, sc)
	case model.ScopeWorktree:
		r := draft.Scope.RepositoryID.String()
		w := draft.Scope.WorktreeID.String()
		return procRowMatchesScope(string(model.ScopeWorktree), &r, &w, sc)
	default:
		return false
	}
}

func isDormantOrSuppressedRef(
	ref string,
	vitalitySnap VitalityOverlaySnapshot,
	suppression SuppressionSnapshot,
) bool {
	if ref == "" {
		return false
	}
	if _, dormant := vitalitySnap.DormantIDs[ref]; dormant {
		return true
	}
	if _, sup := suppression.RefHashes[ref]; sup {
		return true
	}
	return false
}

func loadAuthorizedBridgeProcedureRevs(
	ctx context.Context,
	rx *store.ReadTx,
	anchor QueryAnchor,
	scopedRepo *model.RepositoryID,
	scopeBoundary *ScopeBoundary,
	includeProbationary bool,
	vitalitySnap VitalityOverlaySnapshot,
	suppression SuppressionSnapshot,
	auth ReadAuthorizer,
) (map[string]struct{}, error) {
	allowed := make(map[string]struct{})
	if rx == nil {
		return allowed, nil
	}
	procScope, scErr := resolveProcScopeContext(ctx, rx, anchor, scopedRepo, scopeBoundary)
	if scErr != nil {
		return nil, scErr
	}
	pubClause := `p.publication_state = 'active_stable'`
	if includeProbationary {
		pubClause = `p.publication_state IN ('active_stable', 'active_probationary')`
	}
	q := `SELECT p.revision_id, p.procedure_id, p.scope_kind, p.repository_id, p.worktree_id
		FROM procedures p
		WHERE p.is_current = 1
		  AND ` + pubClause + `
		  AND NOT EXISTS (
			SELECT 1 FROM memory_vitality mv
			WHERE mv.object_kind = 'procedure' AND mv.object_id = p.procedure_id AND mv.state = 'dormant'
		  )
		  AND NOT EXISTS (
			SELECT 1 FROM object_deletions od
			WHERE od.target_kind = 'procedure' AND od.target_id = p.procedure_id
		  )
		  AND NOT EXISTS (
			SELECT 1 FROM suppression_hashes sh
			WHERE (sh.target_kind = 'procedure' AND sh.target_id = p.procedure_id)
			   OR sh.ref_hash = p.procedure_id
			   OR sh.ref_hash = p.revision_id
		  )
		  AND NOT EXISTS (
			SELECT 1 FROM search_docs sd
			WHERE (sd.candidate_id = p.revision_id OR sd.source_ref = p.procedure_id)
			  AND sd.suppression_ref_hash IS NOT NULL
			  AND EXISTS (SELECT 1 FROM suppression_hashes sh WHERE sh.ref_hash = sd.suppression_ref_hash)
		  )`
	stmt, _, err := rx.Conn().Prepare(q)
	if err != nil {
		return nil, err
	}
	type procRow struct {
		revID     string
		procID    string
		scopeKind string
		repoID    *string
		wtID      *string
	}
	var rows []procRow
	for stmt.Step() {
		rows = append(rows, procRow{
			revID:     stmt.ColumnText(0),
			procID:    stmt.ColumnText(1),
			scopeKind: stmt.ColumnText(2),
			repoID:    sqliteutil.ScanNullText(stmt, 3),
			wtID:      sqliteutil.ScanNullText(stmt, 4),
		})
	}
	stepErr := stmt.Err()
	stmt.Close()
	if stepErr != nil {
		return nil, stepErr
	}

	for _, r := range rows {
		if isDormantOrSuppressedRef(r.procID, vitalitySnap, suppression) ||
			isDormantOrSuppressedRef(r.revID, vitalitySnap, suppression) {
			continue
		}
		effectiveRepo, okRepo := resolveProcedureRowEffectiveRepo(rx, r.repoID, r.wtID)
		if !okRepo {
			continue
		}
		if !procRowMatchesScope(r.scopeKind, effectiveRepo, r.wtID, procScope) {
			continue
		}
		if auth != nil {
			ok, aErr := auth.AuthorizeObject(
				ctx, rx, procScope.effRepo, "procedure_revision", r.procID, r.revID, effectiveRepo,
			)
			if aErr != nil || !ok {
				continue
			}
		}
		allowed[r.revID] = struct{}{}
	}
	return allowed, nil
}

// SearchDue executes `@due` active recall lookup with two-phase ledger state
// transition (`Claimed` -> `Returned` / `Unknown`) and supplemental retrieval
// while NEVER leaking unreviewed supplemental omitted_refs into next_refs.
func (s *Service) SearchDue(ctx context.Context, req DueRequest) (*SearchResult, error) {
	if s.Store == nil {
		return nil, ErrStore
	}
	if ctx == nil {
		ctx = context.Background()
	}
	wsSpec, _ := ParseWorkspaceSpec(req.Workspace)
	anchor := applyWorkspaceToAnchor(req.Anchor, wsSpec)
	scopeLabel := formatScopeLabel(wsSpec, anchor)

	if (anchor.Strength != BindingExactClaim && anchor.Strength != BindingConnectionScoped) ||
		anchor.SessionID == "" || anchor.ExecutionLaneID == nil || anchor.EpisodeRevisionID == nil {
		return emptySearchResult(req.RequestID, StatusScopeUnresolved, scopeLabel, CompletenessUnknown, "scope_unresolved"), nil
	}

	auth := s.authorizer()
	nowUS := s.clock().NowUS()

	var (
		frontier    int64
		repoBlocked bool
		matching    []model.RecallNeed
		validation  = RecallValidationOutcome{Kind: RecallValid}
	)
	err := s.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, mErr := rx.GetStoreMeta()
		if mErr != nil {
			return mErr
		}
		frontier = meta.SeqCounter

		blk, bErr := checkDueScopeBlocked(ctx, rx, auth, &anchor, nil)
		if bErr != nil {
			return bErr
		}
		if blk {
			repoBlocked = true
			return nil
		}

		stmt, _, pErr := rx.Conn().Prepare(`
			SELECT payload_json
			FROM recall_needs
			WHERE session_id = ?
			  AND execution_lane_id = ?
			  AND episode_revision_id = ?
			  AND obligation_state = 'active'
			ORDER BY updated_seq DESC, recall_need_id ASC
		`)
		if pErr != nil {
			return pErr
		}
		defer stmt.Close()
		stmt.BindText(1, anchor.SessionID)
		stmt.BindText(2, anchor.ExecutionLaneID.String())
		stmt.BindText(3, anchor.EpisodeRevisionID.String())

		for stmt.Step() {
			var need model.RecallNeed
			if jErr := json.Unmarshal([]byte(stmt.ColumnText(0)), &need); jErr != nil {
				continue
			}
			if need.ObligationState != model.RecallObligationActive {
				continue
			}
			if need.ObligationExpiresAtUS != nil && *need.ObligationExpiresAtUS <= nowUS {
				continue
			}
			isNotRetrieved := need.AgentResponse == model.RecallResponseNotRetrieved
			isIdempotentRetry := req.RequestID != "" && need.ActiveRetrievalRequestID != nil &&
				*need.ActiveRetrievalRequestID == req.RequestID &&
				(need.AgentResponse == model.RecallResponseRetrievalClaimed || need.AgentResponse == model.RecallResponseRetrievalReturned)
			if isNotRetrieved || isIdempotentRetry {
				matching = append(matching, need)
				if len(matching) >= 3 {
					break
				}
			}
		}
		if sErr := stmt.Err(); sErr != nil {
			return sErr
		}
		if len(matching) > 0 {
			blk, bErr := checkDueScopeBlocked(ctx, rx, auth, &anchor, matching)
			if bErr != nil {
				return bErr
			}
			if blk {
				repoBlocked = true
				return nil
			}
		}
		if len(matching) == 1 && s.RecallValidator != nil {
			vOut, vErr := s.RecallValidator.RevalidateForDelivery(ctx, rx, matching[0], nowUS)
			if vErr != nil {
				return vErr
			}
			validation = vOut
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if repoBlocked {
		return emptySearchResult(req.RequestID, StatusNoMatch, scopeLabel, CompletenessComplete, "repository_read_restricted"), nil
	}
	if len(matching) == 0 {
		return emptySearchResult(req.RequestID, StatusNoRecallNeeded, scopeLabel, CompletenessComplete), nil
	}
	if len(matching) > 1 {
		return emptySearchResult(req.RequestID, StatusScopeUnresolved, scopeLabel, CompletenessComplete, "ambiguous_recall_need"), nil
	}

	need := matching[0]
	switch validation.Kind {
	case RecallUnavailable:
		return emptySearchResult(req.RequestID, StatusNoRecallNeeded, scopeLabel, CompletenessComplete, "recall_need_not_current"), nil
	case RecallTerminal:
		_ = s.transitionRecallNeedTerminal(ctx, need.RecallNeedID, validation.TerminalState, nowUS)
		return emptySearchResult(req.RequestID, StatusNoRecallNeeded, scopeLabel, CompletenessComplete), nil
	}

	claimReqID := req.RequestID
	if claimReqID == "" {
		claimReqID = model.NewRequestID().String()
	}

	// Phase 1 ledger commit: Claimed (unless already Returned for idempotent replay).
	alreadyReturned := req.RequestID != "" && need.ActiveRetrievalRequestID != nil &&
		*need.ActiveRetrievalRequestID == claimReqID &&
		need.AgentResponse == model.RecallResponseRetrievalReturned
	if !alreadyReturned {
		liveNeed, outcome, err := s.updateRecallAgentResponse(
			ctx, anchor, need.RecallNeedID, model.RecallResponseRetrievalClaimed, claimReqID, nowUS,
		)
		if err != nil {
			return nil, err
		}
		switch outcome {
		case recallUpdateRepoRestricted:
			return emptySearchResult(
				req.RequestID, StatusNoMatch, scopeLabel, CompletenessComplete, "repository_read_restricted",
			), nil
		case recallUpdateNotClaimable:
			return emptySearchResult(req.RequestID, StatusNoRecallNeeded, scopeLabel, CompletenessComplete), nil
		case recallUpdateUnavailable:
			return emptySearchResult(req.RequestID, StatusNoRecallNeeded, scopeLabel, CompletenessComplete, "recall_need_not_current"), nil
		case recallUpdateAlreadyReturned:
			need = liveNeed
			alreadyReturned = true
		case recallUpdateCommitted:
			need = liveNeed
		}
	}

	// Build recall_brief + supplemental search (limit=2, tokens=600, 250ms, hops=0, procedures=empty).
	planBytes, err := json.Marshal(need.RecallPlan)
	if err != nil {
		if !alreadyReturned {
			_, _, _ = s.updateRecallAgentResponse(
				ctx, anchor, need.RecallNeedID, model.RecallResponseRetrievalUnknown, claimReqID, nowUS,
			)
		}
		return nil, err
	}
	firstSrc := ""
	if len(need.SourceRevisionIDs) > 0 {
		firstSrc = need.SourceRevisionIDs[0].String()
	}
	items := []ServiceItem{
		{
			Partition:            PartitionEvidence,
			Kind:                 "recall_brief",
			ObjectRef:            need.RecallNeedID.String(),
			ObjectRevisionRef:    need.RevisionID.String(),
			SourceRevisionRef:    firstSrc,
			Scope:                scopeLabel,
			Applicability:        "revalidated_current",
			Authority:            "derived_runtime_ledger",
			ContentTrust:         model.ContentTrustObserved,
			CaptureCompleteness:  "complete",
			InstructionAuthority: model.InstructionAuthorityNone,
			Text:                 RedactOutputText(string(planBytes), s.DeviceKey),
		},
	}

	exactIDs := make([]string, len(need.SourceRevisionIDs))
	for i, id := range need.SourceRevisionIDs {
		exactIDs[i] = id.String()
	}
	suppQuery := strings.Join(exactIDs, " ")
	var warnings []string
	completeness := CompletenessComplete

	if suppQuery != "" {
		suppEngine := NewProductionSearch()
		suppEngine.Clock = s.clock()
		suppEngine.ProcedureRevisions = map[string]struct{}{}
		suppCtx, cancelSupp := context.WithTimeout(ctx, 250*time.Millisecond)
		suppErr := s.Store.WithReadTx(suppCtx, func(rx *store.ReadTx) error {
			supp, sErr := LoadCurrentSuppression(rx)
			if sErr != nil {
				completeness = CompletenessPartial
				warnings = append(warnings, "recall_supplement_unavailable")
				return nil
			}
			f := DefaultQueryFacetSet()
			f.ExactIdentifiers = exactIDs
			f.QuantityConstraints = []QuantityConstraint{{Kind: QuantityResultLimit, Limit: 2}}
			found, fErr := suppEngine.Search(suppCtx, rx, SearchContext{
				Anchor:         anchor,
				Intent:         IntentFailureRecovery,
				RawQuery:       suppQuery,
				ProtectedQuery: suppQuery,
				QueryFacets:    f,
				TaskID:         anchor.TaskID,
				RepositoryID:   anchor.RepositoryID,
				WorktreeID:     anchor.WorktreeID,
				Suppression:    supp,
				Budget: RetrievalBudget{
					CandidatesRemaining: 2,
					TokensRemaining:     600,
					LatencyUSRemaining:  250_000,
					HopsRemaining:       0,
				},
			})
			if fErr != nil {
				completeness = CompletenessPartial
				warnings = append(warnings, "recall_supplement_unavailable")
				return nil
			}
			cands := found.Candidates
			if len(cands) > 2 {
				cands = cands[:2]
			}
			authCands, _, aErr := auth.AuthorizeCandidates(suppCtx, rx, anchor.RepositoryID, cands)
			if aErr != nil {
				completeness = CompletenessPartial
				return nil
			}
			for _, c := range authCands {
				items = append(items, candidateToServiceItem(c, scopeLabel, s.DeviceKey))
			}
			// Security invariant: NEVER copy unreviewed found.OmittedRefs into next_refs!
			if len(found.DegradedReasons) > 0 || len(found.OmittedRefs) > 0 || len(authCands) < len(cands) {
				completeness = CompletenessPartial
			}
			warnings = append(warnings, sortedSetKeys(found.DegradedReasons)...)
			return nil
		})
		suppCtxErr := suppCtx.Err()
		cancelSupp()
		if suppErr != nil || (ctx.Err() == nil && errors.Is(suppCtxErr, context.DeadlineExceeded)) {
			completeness = CompletenessPartial
			if !slices.Contains(warnings, "recall_supplement_unavailable") {
				warnings = append(warnings, "recall_supplement_unavailable")
			}
		}
	}

	// Phase 2 ledger commit: Returned.
	if !alreadyReturned {
		liveNeed, outcome, err := s.updateRecallAgentResponse(
			ctx, anchor, need.RecallNeedID, model.RecallResponseRetrievalReturned, claimReqID, nowUS,
		)
		if err != nil {
			return nil, err
		}
		switch outcome {
		case recallUpdateRepoRestricted:
			return emptySearchResult(
				req.RequestID, StatusNoMatch, scopeLabel, CompletenessComplete, "repository_read_restricted",
			), nil
		case recallUpdateNotClaimable:
			return emptySearchResult(req.RequestID, StatusNoRecallNeeded, scopeLabel, CompletenessComplete), nil
		case recallUpdateUnavailable:
			return emptySearchResult(req.RequestID, StatusNoRecallNeeded, scopeLabel, CompletenessComplete, "recall_need_not_current"), nil
		case recallUpdateCommitted, recallUpdateAlreadyReturned:
			need = liveNeed
			items[0].ObjectRevisionRef = need.RevisionID.String()
		}
	}

	nextRefs := append([]string(nil), need.RecallPlan.SupportingEvidenceRefs...)
	sort.Strings(nextRefs)
	nextRefs = dedupSorted(nextRefs)
	status := StatusOk
	if completeness != CompletenessComplete {
		status = StatusPartial
	}
	if warnings == nil {
		warnings = []string{}
	}
	return &SearchResult{
		RequestID:    req.RequestID,
		Status:       status,
		Scope:        scopeLabel,
		Freshness:    "current",
		Completeness: completeness,
		Items:        items,
		Warnings:     warnings,
		Truncated:    len(nextRefs) > 0,
		NextRefs:     nextRefs,
		Frontier:     frontier,
	}, nil
}

// Get retrieves full redacted detail for a ref (or `history:<file>` code edit
// chain), expanding the ±1 grounded provenance window (<= 4 × 800B, next_refs <= 8)
// for atom_revision and semantic_digest, truncating payloads > 8192B, and
// recording strong vitality use.
func (s *Service) Get(ctx context.Context, req GetRequest) (*GetResult, error) {
	if s.Store == nil {
		return nil, ErrStore
	}
	if ctx == nil {
		ctx = context.Background()
	}
	wsSpec, err := ParseWorkspaceSpec(req.Workspace)
	if err != nil {
		return emptyGetResult(req.RequestID, StatusInvalidInput, req.Workspace, CompletenessUnknown, "invalid_workspace"), nil
	}
	anchor := applyWorkspaceToAnchor(req.Anchor, wsSpec)
	scopeLabel := formatScopeLabel(wsSpec, anchor)

	// Reject unresolved passive non-@active scopes fail-closed.
	if wsSpec.Kind != WorkspaceActive && anchor.RepositoryID == nil && anchor.WorktreeID == nil {
		return emptyGetResult(
			req.RequestID, StatusScopeUnresolved, scopeLabel, CompletenessUnknown, "scope_unresolved",
		), nil
	}

	if fileQuery, isHistory := ParseHistoryQuery(req.Input); isHistory {
		return s.getCodeEvolutionChain(ctx, req.RequestID, anchor, scopeLabel, fileQuery)
	}

	identifier := strings.TrimSpace(req.Input)
	if identifier == "" {
		return emptyGetResult(req.RequestID, StatusInvalidInput, scopeLabel, CompletenessUnknown, "invalid_identifier"), nil
	}

	auth := s.authorizer()
	nowUS := s.clock().NowUS()

	var (
		obj             *resolvedObject
		scopeUnresolved bool
		notFound        bool
		restricted      bool
		forgottenSrc    bool
		windowItems     []ServiceItem
		overflowRefs    []string
	)
	err = s.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var sErr error
		scopeUnresolved, restricted, sErr = resolveGetScope(ctx, rx, &anchor, auth)
		if sErr != nil || scopeUnresolved || restricted {
			return sErr
		}
		var rErr error
		obj, rErr = resolveGetObject(rx, identifier)
		if rErr != nil {
			if errors.Is(rErr, store.ErrNotFound) {
				notFound = true
				return nil
			}
			return rErr
		}
		if obj.repoID == nil && obj.wtID != nil && *obj.wtID != "" {
			wtRepos, wtInv, wErr := resolveWorktreeRepoIDs(ctx, rx, []string{*obj.wtID})
			if wErr != nil {
				return wErr
			}
			if wtInv[*obj.wtID] {
				restricted = true
				return nil
			}
			rids := wtRepos[*obj.wtID]
			if len(rids) == 0 {
				if anchor.RepositoryID != nil {
					restricted = true
					return nil
				}
			} else if len(rids) == 1 {
				r := rids[0].String()
				obj.repoID = &r
			}
		}
		if anchor.RepositoryID != nil {
			if obj.repoID != nil && *obj.repoID != "" {
				objRepoID, pErr := model.ParseRepositoryID(*obj.repoID)
				if pErr != nil || objRepoID != *anchor.RepositoryID {
					restricted = true
					return nil
				}
			} else if obj.taskID != nil && *obj.taskID != "" {
				if tid, pErr := model.ParseTaskID(*obj.taskID); pErr == nil {
					taskRepos, _, tInv, tErr := resolveTaskScopeOwnership(ctx, rx, tid)
					if tErr != nil {
						return tErr
					}
					if tInv {
						restricted = true
						return nil
					}
					if len(taskRepos) > 0 {
						if _, ok := taskRepos[*anchor.RepositoryID]; !ok {
							restricted = true
							return nil
						}
					}
				}
			}
		}
		allowed, aErr := auth.AuthorizeObject(ctx, rx, anchor.RepositoryID, obj.kind, obj.objectRef, obj.revisionRef, obj.repoID)
		if aErr != nil {
			return aErr
		}
		if !allowed {
			restricted = true
			return nil
		}
		if obj.suppressionH != nil && isSuppressionHashPresent(rx.Conn(), *obj.suppressionH) {
			forgottenSrc = true
		}

		// Expand ±1 grounded evidence window for atom_revision and semantic_digest.
		if !forgottenSrc && (obj.kind == "atom_revision" || obj.kind == "semantic_digest") {
			var anchorObs []model.SourceObservationID
			var extraRefs []string
			if obj.atomObj != nil {
				anchorObs, extraRefs = extractAnchorObsFromAtom(*obj.atomObj)
			} else if obj.digestObj != nil {
				anchorObs, extraRefs = extractAnchorObsFromDigest(*obj.digestObj)
			}
			repoForWindow := anchor.RepositoryID
			if repoForWindow == nil && obj.repoID != nil {
				if rid, pErr := model.ParseRepositoryID(*obj.repoID); pErr == nil {
					repoForWindow = &rid
				}
			}
			wItems, oRefs, wErr := expandGroundedEvidenceWindow(ctx, rx, repoForWindow, scopeLabel, anchorObs, extraRefs, auth, s.DeviceKey)
			if wErr != nil {
				return wErr
			}
			windowItems = wItems
			overflowRefs = oRefs
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if scopeUnresolved {
		return emptyGetResult(
			req.RequestID, StatusScopeUnresolved, scopeLabel, CompletenessUnknown, "scope_unresolved",
		), nil
	}
	if restricted {
		return emptyGetResult(req.RequestID, StatusNotFound, scopeLabel, CompletenessComplete, "source_read_restricted"), nil
	}
	if notFound {
		return emptyGetResult(req.RequestID, StatusNotFound, scopeLabel, CompletenessComplete), nil
	}

	cleanPayload := RedactOutputText(obj.payloadText, s.DeviceKey)
	payloadOmitted := false
	if len(cleanPayload) > GetPayloadMaxBytes {
		cleanPayload = ""
		payloadOmitted = true
	}

	warnings := make([]string, 0, 2)
	if payloadOmitted {
		warnings = append(warnings, "payload_available_by_local_object_ref")
	}
	if forgottenSrc {
		warnings = append(warnings, "source_retained_object_forgotten")
	}

	// Strong vitality feedback (wakes dormant atoms/procedures unless source was forgotten).
	if !forgottenSrc && s.VitalityRecorder != nil && obj.objectRef != "" {
		switch obj.kind {
		case "atom_revision":
			_ = s.VitalityRecorder.RecordStrongUse(ctx, "atom", obj.objectRef, true, nowUS)
		case "procedure_revision":
			_ = s.VitalityRecorder.RecordStrongUse(ctx, "procedure", obj.objectRef, true, nowUS)
		}
	}

	items := make([]ServiceItem, 0, 1+len(windowItems))
	items = append(items, ServiceItem{
		Partition:            obj.partition,
		Kind:                 obj.kind,
		ObjectRef:            obj.objectRef,
		ObjectRevisionRef:    obj.revisionRef,
		SourceRevisionRef:    obj.sourceRevRef,
		Scope:                scopeLabel,
		Authority:            obj.authority,
		ContentTrust:         obj.contentTrust,
		CaptureCompleteness:  obj.completeness,
		InstructionAuthority: model.InstructionAuthorityNone,
		Text:                 cleanPayload,
	})
	items = append(items, windowItems...)

	if overflowRefs == nil {
		overflowRefs = []string{}
	}
	return &GetResult{
		RequestID:    req.RequestID,
		Status:       StatusOk,
		Scope:        scopeLabel,
		Freshness:    "current",
		Completeness: CompletenessComplete,
		Items:        items,
		Warnings:     warnings,
		Truncated:    payloadOmitted,
		NextRefs:     overflowRefs,
	}, nil
}

type searchScopeCheck struct {
	scopedRepo      *model.RepositoryID
	scopeUnresolved bool
	scopeRejected   bool
	repoBlocked     bool
	authTimedOut    bool
}

// resolveAndValidateSearchScope resolves any worktree-bound workspace to its owning
// repository, enforces BlockedRepositories on the bound workspace BEFORE validating
// explicit `; filter scope=` narrowing, rejects cross-workspace escapes or widenings
// fail-closed, and also validates the owning repository of any narrowed filter scope.
func resolveAndValidateSearchScope(
	ctx context.Context,
	rx *store.ReadTx,
	wsSpec WorkspaceSpec,
	anchor *QueryAnchor,
	filterScope *ScopeBoundary,
	auth ReadAuthorizer,
) (searchScopeCheck, error) {
	if anchor.RepositoryID == nil && anchor.WorktreeID != nil {
		wtStr := anchor.WorktreeID.String()
		wt, wErr := rx.GetCurrentWorktree(wtStr)
		if wErr != nil {
			if errors.Is(wErr, store.ErrNotFound) {
				if wsSpec.Kind == WorkspaceWorktree {
					return searchScopeCheck{scopeUnresolved: true}, nil
				}
				wtRepos, wtInv, rErr := resolveWorktreeRepoIDs(ctx, rx, []string{wtStr})
				if rErr != nil {
					if errors.Is(rErr, ErrDeadlineExhausted) {
						return searchScopeCheck{authTimedOut: true}, nil
					}
					return searchScopeCheck{}, rErr
				}
				if wtInv[wtStr] {
					return searchScopeCheck{repoBlocked: true}, nil
				}
				if len(wtRepos[wtStr]) == 1 {
					r := wtRepos[wtStr][0]
					anchor.RepositoryID = &r
				}
			} else {
				return searchScopeCheck{}, wErr
			}
		} else {
			if wsSpec.Kind == WorkspaceWorktree && wt.Lifecycle != "" && wt.Lifecycle != "active" {
				return searchScopeCheck{scopeUnresolved: true}, nil
			}
			if rid, pErr := model.ParseRepositoryID(wt.RepositoryID); pErr == nil {
				anchor.RepositoryID = &rid
			} else if wsSpec.Kind == WorkspaceWorktree {
				return searchScopeCheck{scopeUnresolved: true}, nil
			} else if wt.RepositoryID != "" {
				return searchScopeCheck{repoBlocked: true}, nil
			}
		}
	}

	checkBlocked := func(repoIDs []model.RepositoryID) (blocked bool, timedOut bool, err error) {
		if len(repoIDs) == 0 || auth == nil {
			return false, false, nil
		}
		blk, bErr := auth.BlockedRepositories(ctx, rx, repoIDs)
		if bErr != nil {
			if errors.Is(bErr, ErrDeadlineExhausted) {
				return false, true, nil
			}
			return false, false, bErr
		}
		return len(blk) > 0, false, nil
	}

	// Gate the bound workspace's owning repository FIRST so a disabled/revoked/purged
	// workspace can NEVER bypass StatusUntrusted via `; filter scope=repo:<trusted>`.
	if anchor.RepositoryID != nil {
		blk, timedOut, bErr := checkBlocked([]model.RepositoryID{*anchor.RepositoryID})
		if bErr != nil {
			return searchScopeCheck{}, bErr
		}
		if timedOut {
			return searchScopeCheck{authTimedOut: true}, nil
		}
		if blk {
			return searchScopeCheck{repoBlocked: true}, nil
		}
	}

	scopedRepo := anchor.RepositoryID

	// Resolve controlling repositories for anchor.TaskID (even when anchor.RepositoryID == nil)
	// across worktrees, workstreams, work_episodes, work_attempts, work_bindings, and tasks.
	var anchorTaskRepos map[model.RepositoryID]struct{}
	if anchor.TaskID != nil {
		tRepos, _, tInv, tErr := resolveTaskScopeOwnership(ctx, rx, *anchor.TaskID)
		if tErr != nil {
			if errors.Is(tErr, ErrDeadlineExhausted) {
				return searchScopeCheck{authTimedOut: true}, nil
			}
			return searchScopeCheck{}, tErr
		}
		if tInv {
			return searchScopeCheck{repoBlocked: true}, nil
		}
		anchorTaskRepos = tRepos
		if len(anchorTaskRepos) > 0 {
			repoList := sortedRepoIDKeys(anchorTaskRepos)
			blk, timedOut, bErr := checkBlocked(repoList)
			if bErr != nil {
				return searchScopeCheck{}, bErr
			}
			if timedOut {
				return searchScopeCheck{authTimedOut: true}, nil
			}
			if blk {
				return searchScopeCheck{repoBlocked: true}, nil
			}
			if anchor.RepositoryID != nil {
				if _, ok := anchorTaskRepos[*anchor.RepositoryID]; !ok {
					return searchScopeCheck{repoBlocked: true}, nil
				}
			} else if len(repoList) == 1 {
				r := repoList[0]
				scopedRepo = &r
			}
		}
	}

	if filterScope == nil {
		return searchScopeCheck{scopedRepo: scopedRepo}, nil
	}

	switch filterScope.Kind {
	case ScopeBoundaryRepository:
		fRepo := filterScope.RepositoryID
		if anchor.RepositoryID != nil && *anchor.RepositoryID != fRepo {
			return searchScopeCheck{scopeRejected: true}, nil
		}
		if len(anchorTaskRepos) > 0 {
			if _, ok := anchorTaskRepos[fRepo]; !ok {
				return searchScopeCheck{scopeRejected: true}, nil
			}
		}
		if anchor.WorktreeID != nil && anchor.TaskID == nil {
			return searchScopeCheck{scopeRejected: true}, nil
		}
		if anchor.RepositoryID == nil {
			blk, timedOut, bErr := checkBlocked([]model.RepositoryID{fRepo})
			if bErr != nil {
				return searchScopeCheck{}, bErr
			}
			if timedOut {
				return searchScopeCheck{authTimedOut: true}, nil
			}
			if blk {
				return searchScopeCheck{repoBlocked: true}, nil
			}
		}
		scopedRepo = &fRepo

	case ScopeBoundaryWorktree:
		fWt := filterScope.WorktreeID
		if anchor.WorktreeID != nil && anchor.TaskID == nil && *anchor.WorktreeID != fWt {
			return searchScopeCheck{scopeRejected: true}, nil
		}
		wt, wErr := rx.GetCurrentWorktree(fWt.String())
		if wErr != nil {
			if errors.Is(wErr, store.ErrNotFound) {
				if anchor.WorktreeID != nil && *anchor.WorktreeID == fWt {
					return searchScopeCheck{scopedRepo: scopedRepo}, nil
				}
				return searchScopeCheck{scopeRejected: true}, nil
			}
			return searchScopeCheck{}, wErr
		}
		if wt.Lifecycle != "" && wt.Lifecycle != "active" {
			return searchScopeCheck{scopeRejected: true}, nil
		}
		wtRepoID, pErr := model.ParseRepositoryID(wt.RepositoryID)
		if pErr != nil {
			return searchScopeCheck{scopeRejected: true}, nil
		}
		if anchor.RepositoryID != nil && *anchor.RepositoryID != wtRepoID {
			return searchScopeCheck{scopeRejected: true}, nil
		}
		if len(anchorTaskRepos) > 0 {
			if _, ok := anchorTaskRepos[wtRepoID]; !ok {
				return searchScopeCheck{scopeRejected: true}, nil
			}
		}
		if anchor.RepositoryID == nil {
			blk, timedOut, bErr := checkBlocked([]model.RepositoryID{wtRepoID})
			if bErr != nil {
				return searchScopeCheck{}, bErr
			}
			if timedOut {
				return searchScopeCheck{authTimedOut: true}, nil
			}
			if blk {
				return searchScopeCheck{repoBlocked: true}, nil
			}
		}
		scopedRepo = &wtRepoID

	case ScopeBoundaryTask:
		fTask := filterScope.TaskID
		if anchor.TaskID != nil && *anchor.TaskID != fTask {
			return searchScopeCheck{scopeRejected: true}, nil
		}
		taskRepos, taskWts, taskInv, tErr := resolveTaskScopeOwnership(ctx, rx, fTask)
		if tErr != nil {
			if errors.Is(tErr, ErrDeadlineExhausted) {
				return searchScopeCheck{authTimedOut: true}, nil
			}
			return searchScopeCheck{}, tErr
		}
		if taskInv {
			return searchScopeCheck{repoBlocked: true}, nil
		}
		if anchor.TaskID == nil {
			if anchor.RepositoryID != nil {
				if _, ok := taskRepos[*anchor.RepositoryID]; !ok {
					return searchScopeCheck{scopeRejected: true}, nil
				}
			}
			if anchor.WorktreeID != nil {
				if _, ok := taskWts[*anchor.WorktreeID]; !ok {
					return searchScopeCheck{scopeRejected: true}, nil
				}
			}
		}
		if len(taskRepos) > 0 {
			repoList := sortedRepoIDKeys(taskRepos)
			blk, timedOut, bErr := checkBlocked(repoList)
			if bErr != nil {
				return searchScopeCheck{}, bErr
			}
			if timedOut {
				return searchScopeCheck{authTimedOut: true}, nil
			}
			if blk {
				return searchScopeCheck{repoBlocked: true}, nil
			}
			if scopedRepo == nil && len(repoList) == 1 {
				r := repoList[0]
				scopedRepo = &r
			}
		}

	default:
		return searchScopeCheck{scopeRejected: true}, nil
	}

	return searchScopeCheck{scopedRepo: scopedRepo}, nil
}

func resolveTaskScopeOwnership(
	ctx context.Context,
	rx *store.ReadTx,
	taskID model.TaskID,
) (map[model.RepositoryID]struct{}, map[model.WorktreeID]struct{}, bool, error) {
	tStr := taskID.String()
	closures, err := ResolveTaskScopeClosure(ctx, rx, []string{tStr})
	if err != nil {
		return nil, nil, false, err
	}
	cl := closures[tStr]
	repos := cl.AllRepos
	if repos == nil {
		repos = make(map[model.RepositoryID]struct{})
	}
	wts := cl.Worktrees
	if wts == nil {
		wts = make(map[model.WorktreeID]struct{})
	}
	return repos, wts, cl.InvalidRepo, nil
}

// resolveGetScope resolves a worktree-only anchor to its owning repository and
// enforces BlockedRepositories (disabled / trust-revoked / purged) read gates
// across anchor.RepositoryID, anchor.WorktreeID, and anchor.TaskID closure.
func resolveGetScope(
	ctx context.Context,
	rx *store.ReadTx,
	anchor *QueryAnchor,
	auth ReadAuthorizer,
) (scopeUnresolved bool, restricted bool, err error) {
	if anchor.RepositoryID == nil && anchor.WorktreeID != nil {
		wt, wErr := rx.GetCurrentWorktree(anchor.WorktreeID.String())
		if wErr != nil {
			if errors.Is(wErr, store.ErrNotFound) {
				return true, false, nil
			}
			return false, false, wErr
		}
		if wt.Lifecycle != "" && wt.Lifecycle != "active" {
			return true, false, nil
		}
		rid, pErr := model.ParseRepositoryID(wt.RepositoryID)
		if pErr != nil {
			return true, false, nil
		}
		anchor.RepositoryID = &rid
	}
	checkRepos := make(map[model.RepositoryID]struct{})
	if anchor.RepositoryID != nil {
		checkRepos[*anchor.RepositoryID] = struct{}{}
	}
	if anchor.TaskID != nil {
		tRepos, _, tInv, tErr := resolveTaskScopeOwnership(ctx, rx, *anchor.TaskID)
		if tErr != nil {
			return false, false, tErr
		}
		if tInv {
			return false, true, nil
		}
		if anchor.RepositoryID != nil && len(tRepos) > 0 {
			if _, ok := tRepos[*anchor.RepositoryID]; !ok {
				return false, true, nil
			}
		}
		for rid := range tRepos {
			checkRepos[rid] = struct{}{}
		}
	}
	if len(checkRepos) > 0 && auth != nil {
		blocked, bErr := auth.BlockedRepositories(ctx, rx, sortedRepoIDKeys(checkRepos))
		if bErr != nil {
			return false, false, bErr
		}
		if len(blocked) > 0 {
			return false, true, nil
		}
	}
	return false, false, nil
}

func (s *Service) getCodeEvolutionChain(
	ctx context.Context,
	requestID string,
	anchor QueryAnchor,
	scopeLabel string,
	fileQuery string,
) (*GetResult, error) {
	if len(fileQuery) == 0 || len(fileQuery) > 256 {
		return emptyGetResult(requestID, StatusInvalidInput, scopeLabel, CompletenessComplete, "invalid_history_query"), nil
	}
	auth := s.authorizer()
	var (
		scopeUnresolved bool
		restricted      bool
		steps           []CodeEvolutionStep
	)
	err := s.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var sErr error
		scopeUnresolved, restricted, sErr = resolveGetScope(ctx, rx, &anchor, auth)
		if sErr != nil || scopeUnresolved || restricted {
			return sErr
		}
		var cErr error
		steps, cErr = collectCodeEvolutionChain(
			ctx, rx, anchor.RepositoryID, fileQuery, auth, s.DeviceKey, CodeEvolutionMaxSteps,
		)
		return cErr
	})
	if err != nil {
		return nil, err
	}
	if scopeUnresolved {
		return emptyGetResult(
			requestID, StatusScopeUnresolved, scopeLabel, CompletenessUnknown, "scope_unresolved",
		), nil
	}
	if restricted {
		return emptyGetResult(
			requestID, StatusNotFound, scopeLabel, CompletenessComplete, "source_read_restricted",
		), nil
	}
	if len(steps) == 0 {
		return emptyGetResult(requestID, StatusNoMatch, scopeLabel, CompletenessComplete), nil
	}

	nextRefs := make([]string, 0, min(len(steps), CodeEvolutionMaxNextRefs))
	for i := len(steps) - 1; i >= 0 && len(nextRefs) < CodeEvolutionMaxNextRefs; i-- {
		nextRefs = append(nextRefs, steps[i].ObsRef)
	}
	payloadBytes, err := json.Marshal(map[string]any{
		"file_query": fileQuery,
		"step_count": len(steps),
		"steps":      steps,
	})
	if err != nil {
		return nil, err
	}
	firstSrc := ""
	if len(nextRefs) > 0 {
		firstSrc = nextRefs[0]
	}
	return &GetResult{
		RequestID:    requestID,
		Status:       StatusOk,
		Scope:        scopeLabel,
		Freshness:    "current",
		Completeness: CompletenessComplete,
		Items: []ServiceItem{
			{
				Partition:            PartitionEvidence,
				Kind:                 "code_evolution_chain",
				ObjectRef:            "history:" + fileQuery,
				SourceRevisionRef:    firstSrc,
				Scope:                scopeLabel,
				ContentTrust:         model.ContentTrustObserved,
				CaptureCompleteness:  "complete",
				InstructionAuthority: model.InstructionAuthorityNone,
				Text:                 string(payloadBytes),
			},
		},
		Warnings:  []string{},
		Truncated: false,
		NextRefs:  nextRefs,
	}, nil
}

// --- Recall Ledger Write Helpers ---

type recallResponseUpdateOutcome uint8

const (
	recallUpdateCommitted recallResponseUpdateOutcome = iota
	recallUpdateAlreadyReturned
	recallUpdateNotClaimable
	recallUpdateUnavailable
	recallUpdateRepoRestricted
)

// checkDueScopeBlocked resolves controlling repositories via ResolveScopeClosure
// across BOTH anchor (RepositoryID, WorktreeID, TaskID, WorkstreamID,
// EpisodeRevisionID) AND every matched RecallNeed (RepositoryID, WorktreeID,
// TaskID, WorkstreamID, EpisodeRevisionID), returning true if any controlling
// repository is invalid, disabled, trust-revoked, or purged.
func checkDueScopeBlocked(
	ctx context.Context,
	rx *store.ReadTx,
	auth ReadAuthorizer,
	anchor *QueryAnchor,
	needs []model.RecallNeed,
) (bool, error) {
	var repoStrs, wtStrs, taskStrs []string
	var conn *sqlite3.Conn
	if rx != nil {
		conn = rx.Conn()
	}
	appendHints := func(kind, objID, revID string) error {
		if conn == nil || (objID == "" && revID == "") {
			return nil
		}
		rH, wH, tH, err := lookupObjectScopeHints(ctx, conn, kind, objID, revID)
		if err != nil {
			return err
		}
		repoStrs = append(repoStrs, rH...)
		wtStrs = append(wtStrs, wH...)
		taskStrs = append(taskStrs, tH...)
		return nil
	}

	if anchor != nil {
		if anchor.RepositoryID != nil {
			repoStrs = append(repoStrs, anchor.RepositoryID.String())
		}
		if anchor.WorktreeID != nil {
			wtStrs = append(wtStrs, anchor.WorktreeID.String())
		}
		if anchor.TaskID != nil {
			taskStrs = append(taskStrs, anchor.TaskID.String())
		}
		if anchor.EpisodeRevisionID != nil {
			if err := appendHints("work_episode", "", anchor.EpisodeRevisionID.String()); err != nil {
				return false, err
			}
		}
		if anchor.WorkstreamID != nil {
			if err := appendHints("workstream", anchor.WorkstreamID.String(), ""); err != nil {
				return false, err
			}
		}
	}

	for i := range needs {
		need := &needs[i]
		if need.RepositoryID != nil {
			repoStrs = append(repoStrs, need.RepositoryID.String())
		}
		if need.WorktreeID != nil {
			wtStrs = append(wtStrs, need.WorktreeID.String())
		}
		if need.TaskID != "" {
			taskStrs = append(taskStrs, need.TaskID.String())
		}
		if need.EpisodeRevisionID != "" {
			if err := appendHints("work_episode", "", need.EpisodeRevisionID.String()); err != nil {
				return false, err
			}
		}
		if need.WorkstreamID != "" {
			if err := appendHints("workstream", need.WorkstreamID.String(), ""); err != nil {
				return false, err
			}
		}
	}

	cl, err := ResolveScopeClosure(ctx, rx, repoStrs, wtStrs, taskStrs)
	if err != nil {
		return false, err
	}
	if cl.InvalidRepo {
		return true, nil
	}
	if len(cl.AllRepos) == 0 || auth == nil {
		return false, nil
	}
	blocked, err := auth.BlockedRepositories(ctx, rx, sortedRepoIDKeys(cl.AllRepos))
	if err != nil {
		return false, err
	}
	return len(blocked) > 0, nil
}

func retireRecallNeedTx(
	tx *store.Tx,
	row *store.RecallNeed,
	live model.RecallNeed,
	terminalState model.RecallObligationState,
	nowUS int64,
) error {
	if terminalState == "" || terminalState == model.RecallObligationActive {
		return ErrInvalidQuery
	}
	if row.ObligationState != string(model.RecallObligationActive) || live.ObligationState != model.RecallObligationActive {
		return nil
	}
	parent := live.RevisionID
	live.ParentRevisionID = &parent
	live.RevisionID = model.NewRevisionID()
	live.ObligationState = terminalState
	if err := live.Seal(); err != nil {
		return err
	}
	payload, err := json.Marshal(live)
	if err != nil {
		return err
	}
	updatedRow := *row
	updatedRow.RevisionID = live.RevisionID.String()
	updatedRow.ObligationState = string(terminalState)
	updatedRow.UpdatedSeq = 0
	updatedRow.PayloadJSON = string(payload)
	if err := tx.UpsertRecallNeed(updatedRow); err != nil {
		return err
	}
	reason := string(terminalState)
	_, err = tx.AppendRecallLedgerEvent(store.RecallLedgerEvent{
		RecallNeedID:     live.RecallNeedID.String(),
		EventKind:        "need_recorded",
		RetirementReason: &reason,
		OccurredAtUS:     nowUS,
		PayloadJSON:      string(payload),
	})
	return err
}

func (s *Service) updateRecallAgentResponse(
	ctx context.Context,
	anchor QueryAnchor,
	needID model.RecallNeedID,
	resp model.RecallAgentResponse,
	requestID string,
	nowUS int64,
) (model.RecallNeed, recallResponseUpdateOutcome, error) {
	var (
		updated model.RecallNeed
		outcome = recallUpdateCommitted
	)
	err := s.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
		row, err := tx.GetRecallNeed(needID.String())
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				outcome = recallUpdateNotClaimable
				return nil
			}
			return err
		}
		var live model.RecallNeed
		if err := json.Unmarshal([]byte(row.PayloadJSON), &live); err != nil {
			return ErrCorrupt
		}
		// Never resurrect or mutate a non-active need.
		if row.ObligationState != string(model.RecallObligationActive) || live.ObligationState != model.RecallObligationActive {
			outcome = recallUpdateNotClaimable
			return nil
		}

		rowMatchesReq := row.ActiveRetrievalRequestID != nil && *row.ActiveRetrievalRequestID == requestID
		liveMatchesReq := live.ActiveRetrievalRequestID != nil && *live.ActiveRetrievalRequestID == requestID
		ownedByReq := rowMatchesReq && liveMatchesReq

		switch resp {
		case model.RecallResponseRetrievalClaimed:
			blk, bErr := checkDueScopeBlocked(ctx, tx.ReadTx, s.authorizer(), &anchor, []model.RecallNeed{live})
			if bErr != nil {
				return bErr
			}
			if blk {
				outcome = recallUpdateRepoRestricted
				return nil
			}
			if live.ObligationExpiresAtUS != nil && *live.ObligationExpiresAtUS <= nowUS {
				if err := retireRecallNeedTx(tx, row, live, model.RecallObligationExpired, nowUS); err != nil {
					return err
				}
				outcome = recallUpdateNotClaimable
				return nil
			}
			if s.RecallValidator != nil {
				vOut, vErr := s.RecallValidator.RevalidateForDelivery(ctx, tx.ReadTx, live, nowUS)
				if vErr != nil {
					return vErr
				}
				switch vOut.Kind {
				case RecallUnavailable:
					outcome = recallUpdateUnavailable
					return nil
				case RecallTerminal:
					if err := retireRecallNeedTx(tx, row, live, vOut.TerminalState, nowUS); err != nil {
						return err
					}
					outcome = recallUpdateNotClaimable
					return nil
				}
			}
			if ownedByReq &&
				row.AgentResponse == string(model.RecallResponseRetrievalReturned) &&
				live.AgentResponse == model.RecallResponseRetrievalReturned {
				// Concurrent idempotent retry already completed Phase 2; never downgrade back to Claimed.
				updated = live
				outcome = recallUpdateAlreadyReturned
				return nil
			}
			if ownedByReq &&
				row.AgentResponse == string(model.RecallResponseRetrievalClaimed) &&
				live.AgentResponse == model.RecallResponseRetrievalClaimed {
				// Idempotent retry already holds Claimed for this exact request_id.
				updated = live
				outcome = recallUpdateCommitted
				return nil
			}
			if row.AgentResponse != string(model.RecallResponseNotRetrieved) ||
				live.AgentResponse != model.RecallResponseNotRetrieved ||
				row.ActiveRetrievalRequestID != nil ||
				live.ActiveRetrievalRequestID != nil {
				outcome = recallUpdateNotClaimable
				return nil
			}

		case model.RecallResponseRetrievalReturned:
			if !ownedByReq {
				outcome = recallUpdateNotClaimable
				return nil
			}
			blk, bErr := checkDueScopeBlocked(ctx, tx.ReadTx, s.authorizer(), &anchor, []model.RecallNeed{live})
			if bErr != nil {
				return bErr
			}
			if blk {
				outcome = recallUpdateRepoRestricted
				return nil
			}
			if row.AgentResponse == string(model.RecallResponseRetrievalReturned) &&
				live.AgentResponse == model.RecallResponseRetrievalReturned {
				// Idempotent replay already committed Returned for this request_id.
				updated = live
				outcome = recallUpdateAlreadyReturned
				return nil
			}
			if row.AgentResponse != string(model.RecallResponseRetrievalClaimed) ||
				live.AgentResponse != model.RecallResponseRetrievalClaimed {
				outcome = recallUpdateNotClaimable
				return nil
			}
			if live.ObligationExpiresAtUS != nil && *live.ObligationExpiresAtUS <= nowUS {
				if err := retireRecallNeedTx(tx, row, live, model.RecallObligationExpired, nowUS); err != nil {
					return err
				}
				outcome = recallUpdateNotClaimable
				return nil
			}
			if s.RecallValidator != nil {
				vOut, vErr := s.RecallValidator.RevalidateForDelivery(ctx, tx.ReadTx, live, nowUS)
				if vErr != nil {
					return vErr
				}
				switch vOut.Kind {
				case RecallUnavailable:
					outcome = recallUpdateUnavailable
					return nil
				case RecallTerminal:
					if err := retireRecallNeedTx(tx, row, live, vOut.TerminalState, nowUS); err != nil {
						return err
					}
					outcome = recallUpdateNotClaimable
					return nil
				}
			}

		case model.RecallResponseRetrievalUnknown:
			if !ownedByReq ||
				row.AgentResponse != string(model.RecallResponseRetrievalClaimed) ||
				live.AgentResponse != model.RecallResponseRetrievalClaimed {
				outcome = recallUpdateNotClaimable
				return nil
			}

		default:
			return ErrInvalidQuery
		}

		// Mutate only retrieval response fields on the fresh live row so concurrent
		// DeliveryState, ActivePresentationAttemptID, and RevisionID updates are preserved.
		reqCopy := requestID
		live.AgentResponse = resp
		live.ActiveRetrievalRequestID = &reqCopy
		payload, err := json.Marshal(live)
		if err != nil {
			return err
		}
		updatedRow := *row
		updatedRow.AgentResponse = string(resp)
		updatedRow.ActiveRetrievalRequestID = &reqCopy
		updatedRow.UpdatedSeq = 0
		updatedRow.PayloadJSON = string(payload)
		if err := tx.UpsertRecallNeed(updatedRow); err != nil {
			return err
		}
		evPayload, err := json.Marshal(map[string]any{
			"request_id":     requestID,
			"recall_need_id": live.RecallNeedID.String(),
			"agent_response": string(resp),
		})
		if err != nil {
			return err
		}
		if _, err := tx.AppendRecallLedgerEvent(store.RecallLedgerEvent{
			RecallNeedID: live.RecallNeedID.String(),
			EventKind:    "retrieval_outcome",
			OccurredAtUS: nowUS,
			PayloadJSON:  string(evPayload),
		}); err != nil {
			return err
		}
		updated = live
		outcome = recallUpdateCommitted
		return nil
	})
	return updated, outcome, err
}

func (s *Service) transitionRecallNeedTerminal(
	ctx context.Context,
	needID model.RecallNeedID,
	terminalState model.RecallObligationState,
	nowUS int64,
) error {
	if terminalState == "" || terminalState == model.RecallObligationActive {
		return ErrInvalidQuery
	}
	return s.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
		row, err := tx.GetRecallNeed(needID.String())
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil
			}
			return err
		}
		var live model.RecallNeed
		if err := json.Unmarshal([]byte(row.PayloadJSON), &live); err != nil {
			return ErrCorrupt
		}
		if row.ObligationState != string(model.RecallObligationActive) || live.ObligationState != model.RecallObligationActive {
			return nil
		}
		targetState := terminalState
		if s.RecallValidator != nil {
			vOut, vErr := s.RecallValidator.RevalidateForDelivery(ctx, tx.ReadTx, live, nowUS)
			if vErr != nil {
				return vErr
			}
			if vOut.Kind != RecallTerminal {
				return nil
			}
			targetState = vOut.TerminalState
		}
		return retireRecallNeedTx(tx, row, live, targetState, nowUS)
	})
}

// --- Result Assembly & Helpers ---

type storeDailyUsageAdapter struct {
	store *store.Store
}

func (a storeDailyUsageAdapter) DailyLLMUsage(ctx context.Context, nowUS int64, excludeJobID string) (llm.Usage, bool, error) {
	raw, has, err := a.store.ReadDailyLLMUsage(ctx, nowUS, excludeJobID)
	return llm.UsageFromDerivationQuota(raw), has, err
}

func candidateToServiceItem(c SearchCandidate, scopeLabel string, key *security.DeviceKey) ServiceItem {
	kind := c.ObjectKind
	if kind == "" {
		kind = string(c.RowVariant)
	}
	trust := model.ContentTrust(c.ContentTrust)
	if trust == "" {
		if c.RowVariant == CandidateEvidenceSurface {
			trust = model.ContentTrustObserved
		} else {
			trust = trustForAuthority(c.Authority)
		}
	}
	var app string
	if c.SemanticResolution != nil && c.SemanticResolution.Normative != nil {
		app = string(*c.SemanticResolution.Normative)
	}
	return ServiceItem{
		Partition:            partitionForKind(kind),
		Kind:                 kind,
		ObjectRef:            c.SourceRef,
		ObjectRevisionRef:    c.CandidateID,
		SourceRevisionRef:    c.SourceRef,
		Scope:                scopeLabel,
		Applicability:        app,
		Authority:            c.Authority,
		ContentTrust:         trust,
		CaptureCompleteness:  c.CaptureCompleteness,
		InstructionAuthority: model.InstructionAuthorityNone,
		Text:                 RedactOutputText(c.Text, key),
		Conflicted:           c.Conflicted,
	}
}

func buildSearchResult(
	requestID string,
	scopeLabel string,
	frontier int64,
	cwdOnly bool,
	dormantFallback bool,
	found *EngineResult,
	items []ServiceItem,
	classificationOmitted map[string]struct{},
	blockedCandidates map[string]struct{},
) *SearchResult {
	degraded := make(map[string]struct{}, len(found.DegradedReasons))
	for k := range found.DegradedReasons {
		degraded[k] = struct{}{}
	}
	for _, it := range items {
		if it.Authority == "project_policy" && it.Applicability == "support_unavailable" {
			degraded["project_policy_support_unavailable"] = struct{}{}
		}
	}

	trimmed := hasAnyKey(degraded,
		"search_access_window_exhausted",
		"evidence_channel_budget_exhausted",
		"retrieval_budget_exhausted",
		"relation_candidate_budget_exhausted",
		"relation_fanout_truncated",
	)
	unproven := trimmed ||
		found.Completeness == CompletenessUnknown ||
		found.Budget.LatencyUSRemaining == 0 ||
		hasAnyKey(degraded,
			"search_target_unresolved",
			"search_relation_unresolved",
			"descriptive_conflict_unresolved",
			"normative_supersession_unresolved",
			"normative_cohort_unresolved",
			"normative_resolution_incomplete",
			"search_exact_request_partial",
			"search_entity_list_partial",
			"search_bounded_operator_partial",
			"source_sequence_coverage_unverified",
			"search_access_unavailable",
			"search_deadline_exhausted",
			"source_read_restricted",
			"project_policy_support_unavailable",
			"read_access_frontier_changed",
		) ||
		found.ProjectionFrontier < found.AuthoritativeFrontier

	omitted := make(map[string]struct{}, len(found.OmittedRefs)+len(classificationOmitted))
	for k := range found.OmittedRefs {
		omitted[k] = struct{}{}
	}
	for k := range classificationOmitted {
		omitted[k] = struct{}{}
	}
	// Security invariant: blocked candidates MUST NEVER leak into next_refs!
	for blk := range blockedCandidates {
		delete(omitted, blk)
	}

	indexFailed := hasAnyKey(degraded,
		"fts_unavailable",
		"evidence_fts_unavailable",
		"evidence_structured_unavailable",
		"structured_channel_unavailable",
	)

	var status ServiceStatus
	switch {
	case unproven || len(omitted) > 0:
		status = StatusPartial
	case found.Completeness == CompletenessConflicted && len(found.Candidates) > 0:
		status = StatusConflict
	case indexFailed:
		status = StatusDegradedIndex
	case len(degraded) > 0:
		status = StatusPartial
	case len(items) == 0:
		status = StatusNoMatch
	default:
		status = StatusOk
	}

	completeness := found.Completeness
	if completeness == CompletenessComplete && (status == StatusPartial || status == StatusDegradedIndex) {
		completeness = CompletenessPartial
	}

	warnings := sortedSetKeys(degraded)
	if cwdOnly {
		warnings = append(warnings, "cwd_only_scope")
	}
	if dormantFallback {
		warnings = append(warnings, "dormant_fallback_results")
	}
	if warnings == nil {
		warnings = []string{}
	}

	nextRefs := sortedSetKeys(omitted)
	if len(nextRefs) > SearchMaxNextRefs {
		nextRefs = nextRefs[:SearchMaxNextRefs]
	}
	if nextRefs == nil {
		nextRefs = []string{}
	}

	freshness := "current"
	if found.ProjectionFrontier < found.AuthoritativeFrontier {
		freshness = "stale"
	}

	return &SearchResult{
		RequestID:    requestID,
		Status:       status,
		Scope:        scopeLabel,
		Freshness:    freshness,
		Completeness: completeness,
		Items:        items,
		Warnings:     warnings,
		Truncated:    trimmed || len(omitted) > 0,
		NextRefs:     nextRefs,
		Frontier:     frontier,
	}
}

func applyWorkspaceToAnchor(anchor QueryAnchor, ws WorkspaceSpec) QueryAnchor {
	out := anchor
	switch ws.Kind {
	case WorkspaceRepository:
		out.RepositoryID = ws.RepositoryID
		out.WorktreeID = nil
		out.TaskID = nil
		out.WorkstreamID = nil
		out.EpisodeRevisionID = nil
	case WorkspaceWorktree:
		if out.WorktreeID == nil || ws.WorktreeID == nil || *out.WorktreeID != *ws.WorktreeID {
			out.RepositoryID = nil
		}
		out.WorktreeID = ws.WorktreeID
		out.TaskID = nil
		out.WorkstreamID = nil
		out.EpisodeRevisionID = nil
	}
	return out
}

func formatScopeLabel(ws WorkspaceSpec, anchor QueryAnchor) string {
	switch ws.Kind {
	case WorkspaceRepository:
		if ws.RepositoryID != nil {
			return ws.RepositoryID.String()
		}
	case WorkspaceWorktree:
		if ws.WorktreeID != nil {
			return ws.WorktreeID.String()
		}
	case WorkspacePathHint:
		return ws.PathHint
	}
	if anchor.WorktreeID != nil {
		return anchor.WorktreeID.String()
	}
	if anchor.RepositoryID != nil {
		return anchor.RepositoryID.String()
	}
	if anchor.TaskID != nil {
		return anchor.TaskID.String()
	}
	return "@active"
}

func searchCursorBindingHash(
	scopeLabel string,
	protectedText string,
	filters ExplicitSearchFilters,
	facets QueryFacetSet,
	refs []string,
	intent SearchIntent,
	pageSize int,
) ([32]byte, error) {
	canonRefs := make([]string, 0, len(refs))
	for _, r := range refs {
		if r != "" {
			canonRefs = append(canonRefs, r)
		}
	}
	slices.Sort(canonRefs)
	canonRefs = dedupSorted(canonRefs)

	payload := struct {
		Scope    string                `json:"scope"`
		Text     string                `json:"text"`
		Filters  ExplicitSearchFilters `json:"filters"`
		Facets   QueryFacetSet         `json:"facets"`
		Refs     []string              `json:"refs"`
		Intent   SearchIntent          `json:"intent"`
		PageSize int                   `json:"page_size"`
	}{
		Scope:    scopeLabel,
		Text:     protectedText,
		Filters:  filters,
		Facets:   facets,
		Refs:     canonRefs,
		Intent:   intent,
		PageSize: pageSize,
	}
	raw, err := codec.MarshalCanonical(payload)
	if err != nil {
		return [32]byte{}, err
	}
	return CursorBindingHash("evertrace.search.cursor", raw), nil
}

func isSearchDeadlineErr(parentCtx context.Context, phaseCtxErr, err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrDeadlineExhausted) {
		return true
	}
	if parentCtx != nil && parentCtx.Err() != nil {
		return false
	}
	return errors.Is(phaseCtxErr, context.DeadlineExceeded) || errors.Is(err, sqlite3.INTERRUPT)
}

func emptySearchResult(requestID string, status ServiceStatus, scope string, comp RetrievalCompleteness, warnings ...string) *SearchResult {
	w := append([]string(nil), warnings...)
	if w == nil {
		w = []string{}
	}
	return &SearchResult{
		RequestID:    requestID,
		Status:       status,
		Scope:        scope,
		Freshness:    "current",
		Completeness: comp,
		Items:        []ServiceItem{},
		Warnings:     w,
		Truncated:    false,
		NextRefs:     []string{},
	}
}

func emptyGetResult(requestID string, status ServiceStatus, scope string, comp RetrievalCompleteness, warnings ...string) *GetResult {
	w := append([]string(nil), warnings...)
	if w == nil {
		w = []string{}
	}
	return &GetResult{
		RequestID:    requestID,
		Status:       status,
		Scope:        scope,
		Freshness:    "current",
		Completeness: comp,
		Items:        []ServiceItem{},
		Warnings:     w,
		Truncated:    false,
		NextRefs:     []string{},
	}
}

func hasAnyKey(m map[string]struct{}, keys ...string) bool {
	for _, k := range keys {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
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

func dedupSorted(in []string) []string {
	if len(in) <= 1 {
		return in
	}
	out := in[:1]
	for i := 1; i < len(in); i++ {
		if in[i] != in[i-1] {
			out = append(out, in[i])
		}
	}
	return out
}
