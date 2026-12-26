package search

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/memory/llm"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
)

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
	RecallLedger     RecallLedgerWriter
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

	if !VerifyProtectedFilters(req.Input, parsed.Filters, s.DeviceKey) {
		return emptySearchResult(req.RequestID, StatusPartial, scopeLabel, CompletenessUnknown, "protected_facet_unverifiable"), nil
	}
	prepared, err := PrepareProtectedQuery(parsed.QueryText, facets, s.DeviceKey)
	if err != nil {
		return emptySearchResult(req.RequestID, StatusInvalidInput, scopeLabel, CompletenessUnknown, "invalid_query"), nil
	}

	auth := s.authorizer()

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

	if len(authorized) >= 2 && cfg.Rerank.Enabled && s.RerankClient != nil {
		authorized = RerankAuthorizedCandidates(ctx, s.RerankClient, cfg.Rerank, searchCtx.ProtectedQuery, authorized, deadline, clk)
	}
	authorized = TrimAuthorizedBucketed(authorized, finalLimit, found.OmittedRefs)
	for _, c := range authorized {
		delete(found.OmittedRefs, c.CandidateID)
	}
	found.Candidates = authorized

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

	dormantFallback := false
	if len(items) == 0 && len(vitalitySnap.DormantIDs) > 0 && clk.Now().Before(deadline) {
		fbItems, fbCands := s.runDormantFallback(ctx, engine, searchCtx, cfg, scopedRepo, scopeLabel, vitalitySnap, queryEmbedding, finalLimit, deadline)
		if len(fbItems) > 0 {
			items = fbItems
			found.Candidates = fbCands
			dormantFallback = true
		}
	}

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
		usageSrc = llm.DailyUsageFunc(s.Store.ReadDailyLLMUsage)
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

type exclusionChecker struct {
	vitality          VitalityOverlaySnapshot
	suppression       SuppressionSnapshot
	deletedProcIDs    map[string]struct{}
	suppressedProcIDs map[string]struct{}
}

func (ec exclusionChecker) isDormantOrSuppressedRef(ref string) bool {
	if ref == "" {
		return false
	}
	if _, dormant := ec.vitality.DormantIDs[ref]; dormant {
		return true
	}
	if _, sup := ec.suppression.RefHashes[ref]; sup {
		return true
	}
	return false
}

func (ec exclusionChecker) isCandidateExcluded(rx *store.ReadTx, c SearchCandidate) bool {
	if ec.isDormantOrSuppressedRef(c.SourceRef) ||
		ec.isDormantOrSuppressedRef(c.CandidateID) ||
		ec.isDormantOrSuppressedRef(c.DocID) {
		return true
	}
	if c.SuppressionRefHash != "" {
		if _, sup := ec.suppression.RefHashes[c.SuppressionRefHash]; sup {
			return true
		}
	}
	if rx != nil {
		if isObjectDeleted(rx, c.ObjectKind, c.SourceRef) ||
			isObjectSuppressedInDB(rx.Conn(), c.ObjectKind, c.SourceRef, c.CandidateID) {
			return true
		}
	}
	return false
}

func (ec exclusionChecker) isProcedureExcluded(rx *store.ReadTx, procID, revID string, checkDB bool) bool {
	if ec.isDormantOrSuppressedRef(procID) || ec.isDormantOrSuppressedRef(revID) ||
		hasInSet(ec.deletedProcIDs, procID) || hasInSet(ec.deletedProcIDs, revID) ||
		hasInSet(ec.suppressedProcIDs, procID) || hasInSet(ec.suppressedProcIDs, revID) {
		return true
	}
	if checkDB && rx != nil {
		if (procID != "" && isObjectDeleted(rx, "procedure", procID)) ||
			(revID != "" && isObjectDeleted(rx, "procedure", revID)) ||
			isObjectSuppressedInDB(rx.Conn(), "procedure", procID, revID) {
			return true
		}
	}
	return false
}

func (ec exclusionChecker) isHashSuppressed(rx *store.ReadTx, hash *string) bool {
	if hash == nil || *hash == "" {
		return false
	}
	if _, sup := ec.suppression.RefHashes[*hash]; sup {
		return true
	}
	return rx != nil && isSuppressionHashPresent(rx.Conn(), *hash)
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
	ex := exclusionChecker{vitality: vitalitySnap, suppression: suppression}
	kept := make([]SearchCandidate, 0, len(cands))
	for _, c := range cands {
		if ex.isCandidateExcluded(rx, c) {
			continue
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
