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
	VitalityRecorder VitalityRecorder
	ProcedureRouter  ProcedureRouter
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

type searchExec struct {
	req                   SearchRequest
	wsSpec                WorkspaceSpec
	anchor                QueryAnchor
	scopeLabel            string
	parsed                *ParsedDSL
	cfg                   config.Config
	clk                   Clock
	nowUS                 int64
	deadline              time.Time
	filters               ExplicitSearchFilters
	effectiveMode         config.SearchMode
	finalLimit            int
	retrievalPoolLimit    int
	retrievalTokenBudget  uint32
	scopeBoundary         *ScopeBoundary
	intent                SearchIntent
	hops                  uint8
	prepared              *PreparedQuery
	phase1Seq             int64
	scopedRepo            *model.RepositoryID
	suppression           SuppressionSnapshot
	vitalitySnap          VitalityOverlaySnapshot
	activeRules           map[string]struct{}
	inheritedGlobal       map[string]struct{}
	cursorBinding         [32]byte
	hasCursor             bool
	cursorFrontier        int64
	pageOffset            int
	queryEmbedding        []float32
	searchCtx             SearchContext
	engine                *ProductionSearch
	found                 *EngineResult
	authorized            []SearchCandidate
	blockedCandidates     map[string]struct{}
	phase3Watermark       searchWatermark
	phase3WatermarkOK     bool
	items                 []ServiceItem
	classificationOmitted map[string]struct{}
	dormantFallback       bool
}

func (e *searchExec) empty(status ServiceStatus, comp RetrievalCompleteness, warning string) *SearchResult {
	return emptySearchResult(e.req.RequestID, status, e.scopeLabel, comp, warning)
}

func (s *Service) Search(ctx context.Context, req SearchRequest) (*SearchResult, error) {
	if s.Store == nil {
		return nil, ErrStore
	}
	if ctx == nil {
		ctx = context.Background()
	}

	exec := &searchExec{req: req, blockedCandidates: make(map[string]struct{})}
	if early := s.prepareSearchRequest(exec); early != nil {
		return early, nil
	}
	if early, err := s.loadSearchScopeAndCursor(ctx, exec); err != nil || early != nil {
		return early, err
	}
	if early, err := s.runFastRecallPhase(ctx, exec); err != nil || early != nil {
		return early, err
	}
	if early := s.runRerankAndProcedurePhase(ctx, exec); early != nil {
		return early, nil
	}
	return s.finalizeSearchCursorAndResponse(ctx, exec), nil
}

func (s *Service) prepareSearchRequest(e *searchExec) *SearchResult {
	wsSpec, err := ParseWorkspaceSpec(e.req.Workspace)
	if err != nil {
		return emptySearchResult(e.req.RequestID, StatusInvalidInput, e.req.Workspace, CompletenessUnknown, "invalid_workspace")
	}
	e.wsSpec = wsSpec
	e.anchor = applyWorkspaceToAnchor(e.req.Anchor, wsSpec)
	e.scopeLabel = formatScopeLabel(wsSpec, e.anchor)

	if wsSpec.Kind != WorkspaceActive && e.anchor.RepositoryID == nil && e.anchor.WorktreeID == nil {
		return e.empty(StatusScopeUnresolved, CompletenessUnknown, "scope_unresolved")
	}

	parsed, err := ParseQueryDSL(e.req.Input, e.req.Refs)
	if err != nil {
		return e.empty(StatusInvalidInput, CompletenessUnknown, "invalid_search_filter")
	}
	if parsed.IsHistory {
		return e.empty(StatusInvalidInput, CompletenessUnknown, "use_get_for_history")
	}
	e.parsed = parsed
	e.cfg = s.effectiveConfig(e.req.Config)
	e.clk = s.clock()
	now := e.clk.Now()
	e.nowUS = e.clk.NowUS()

	var declaredMode *config.SearchMode
	if parsed.Filters != nil {
		declaredMode = parsed.Filters.Mode
	}
	budgetDur := NormalSearchDeadlineBudget(e.cfg, declaredMode)
	if e.req.DeadlineOverride > 0 {
		budgetDur = e.req.DeadlineOverride
	}
	e.deadline = now.Add(budgetDur)
	if !e.clk.Now().Before(e.deadline) {
		return e.empty(StatusPartial, CompletenessPartial, "search_deadline_exhausted")
	}

	if parsed.Filters != nil {
		e.filters = *parsed.Filters
	}
	e.effectiveMode = e.cfg.Search.DefaultMode
	if e.filters.Mode != nil {
		e.effectiveMode = *e.filters.Mode
	}
	e.finalLimit, e.retrievalPoolLimit, e.retrievalTokenBudget = computeSearchLimits(e.cfg, e.effectiveMode)
	e.scopeBoundary = resolveDefaultScopeBoundary(e.filters.Scope, e.anchor)
	e.scopedRepo = e.anchor.RepositoryID
	facets := buildSearchFacets(e.req.Refs, parsed, e.filters, e.scopeBoundary, e.retrievalPoolLimit)

	e.intent = e.req.Intent
	if e.intent == "" {
		e.intent = IntentStageAssistance
	}
	e.hops = 1
	if parsed.WorkRelation != nil {
		e.hops = 2
	}

	if !VerifyProtectedFilters(e.req.Input, parsed.Filters, s.DeviceKey) {
		return e.empty(StatusPartial, CompletenessUnknown, "protected_facet_unverifiable")
	}
	prepared, err := PrepareProtectedQuery(parsed.QueryText, facets, s.DeviceKey)
	if err != nil {
		return e.empty(StatusInvalidInput, CompletenessUnknown, "invalid_query")
	}
	e.prepared = prepared
	return nil
}

func computeSearchLimits(cfg config.Config, effectiveMode config.SearchMode) (int, int, uint32) {
	finalLimit := clampInt(int(cfg.Search.FastCandidateLimit), 1, 10)
	baseTokenBudget := uint32(1_200)
	if effectiveMode == config.SearchModeDeep {
		finalLimit = clampInt(int(cfg.Search.DeepCandidateLimit), 1, 16)
		baseTokenBudget = 2_400
	}
	retrievalPoolLimit := finalLimit
	if cfg.Rerank.Enabled {
		retrievalPoolLimit = min(max(retrievalPoolLimit, int(cfg.Rerank.TopN)), 32)
	}
	scaled := (uint64(baseTokenBudget)*uint64(retrievalPoolLimit) + uint64(finalLimit) - 1) / uint64(finalLimit)
	return finalLimit, retrievalPoolLimit, min(uint32(scaled), 8_192)
}

func resolveDefaultScopeBoundary(explicit *ScopeBoundary, anchor QueryAnchor) *ScopeBoundary {
	if explicit != nil || anchor.TaskID != nil {
		return explicit
	}
	if anchor.WorktreeID != nil {
		sb := ScopeBoundary{Kind: ScopeBoundaryWorktree, WorktreeID: *anchor.WorktreeID}
		return &sb
	}
	if anchor.RepositoryID != nil {
		sb := ScopeBoundary{Kind: ScopeBoundaryRepository, RepositoryID: *anchor.RepositoryID}
		return &sb
	}
	return nil
}

func buildSearchFacets(
	refs []string,
	parsed *ParsedDSL,
	filters ExplicitSearchFilters,
	scopeBoundary *ScopeBoundary,
	retrievalPoolLimit int,
) QueryFacetSet {
	var relReqs []string
	if parsed.AtomRelKind != "" {
		relReqs = append(relReqs, parsed.AtomRelKind)
	} else if parsed.WorkRelation != nil {
		relReqs = append(relReqs, parsed.WorkRelation.Kinds()...)
	}
	exactIDs := make([]string, 0, len(refs)+len(parsed.ExactSlots))
	seenExact := make(map[string]struct{})
	for _, list := range [][]string{refs, parsed.ExactSlots} {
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
	facets.TargetAnchors = append([]string(nil), refs...)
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
	return facets
}

func (s *Service) loadSearchScopeAndCursor(ctx context.Context, e *searchExec) (*SearchResult, error) {
	auth := s.authorizer()
	var scopeCheck searchScopeCheck

	readCtx, cancelRead := contextWithClockDeadline(ctx, e.deadline, e.clk)
	err := s.Store.WithReadTx(readCtx, func(rx *store.ReadTx) error {
		meta, mErr := rx.GetStoreMeta()
		if mErr != nil {
			return mErr
		}
		e.phase1Seq = meta.SeqCounter

		sc, scErr := resolveAndValidateSearchScope(readCtx, rx, e.wsSpec, &e.anchor, e.filters.Scope, auth)
		if scErr != nil {
			return scErr
		}
		scopeCheck = sc
		e.scopedRepo = sc.scopedRepo
		if sc.authTimedOut || sc.scopeUnresolved || sc.repoBlocked || sc.scopeRejected {
			return nil
		}

		supp, sErr := LoadCurrentSuppression(rx)
		if sErr != nil {
			return sErr
		}
		e.suppression = supp

		vSnap, vErr := LoadVitalityOverlayFromDB(rx)
		if vErr != nil {
			return vErr
		}
		e.vitalitySnap = vSnap

		if !e.filters.HasNarrowingFilters() && len(e.req.Refs) == 0 &&
			!model.ValidTargetReference(strings.TrimSpace(e.parsed.QueryText)) {
			rctx := CurrentRuleContext(
				rx, e.anchor, e.wsSpec.Kind == WorkspaceActive,
				e.prepared.Facets.TemporalMode, len(e.prepared.Facets.TemporalQualifiers) > 0, e.nowUS,
			)
			ruleBudget := RetrievalBudget{
				CandidatesRemaining: uint32(e.retrievalPoolLimit),
				TokensRemaining:     e.retrievalTokenBudget,
				HopsRemaining:       1,
			}
			semRes := ScopedRuleSemantics(readCtx, rx, rctx, &ruleBudget, auth)
			if refs := semRes.ActiveReferences(); len(refs) > 0 {
				e.activeRules = make(map[string]struct{}, len(refs))
				for _, r := range refs {
					e.activeRules[r] = struct{}{}
				}
			}
			if len(semRes.InheritedGlobalConstraints) > 0 {
				e.inheritedGlobal = semRes.InheritedGlobalConstraints
			}
		}
		return nil
	})
	readCtxErr := readCtx.Err()
	cancelRead()
	if err != nil {
		if isSearchDeadlineErr(ctx, readCtxErr, err) {
			return e.empty(StatusPartial, CompletenessPartial, "search_deadline_exhausted"), nil
		}
		return nil, err
	}
	if early := scopeCheckEarlyResult(e, scopeCheck); early != nil {
		return early, nil
	}

	cursorBinding, bErr := searchCursorBindingHash(
		e.scopeLabel, e.prepared.Text, e.filters, e.prepared.Facets, e.req.Refs, e.intent, e.req.PageSize,
	)
	if bErr != nil {
		return e.empty(StatusInvalidInput, CompletenessUnknown, "invalid_search_cursor"), nil
	}
	e.cursorBinding = cursorBinding
	if e.req.Cursor != "" {
		cFrontier, cOffset, cBind, ok := DecodeSearchCursor(e.req.Cursor)
		if !ok || int64(cFrontier) != e.phase1Seq || cBind != [16]byte(cursorBinding[:16]) {
			return e.empty(StatusInvalidInput, CompletenessUnknown, "invalid_search_cursor"), nil
		}
		e.hasCursor = true
		e.cursorFrontier = int64(cFrontier)
		e.pageOffset = int(cOffset)
	}
	return nil, nil
}

func scopeCheckEarlyResult(e *searchExec, sc searchScopeCheck) *SearchResult {
	switch {
	case sc.authTimedOut:
		return e.empty(StatusPartial, CompletenessPartial, "search_deadline_exhausted")
	case sc.scopeUnresolved:
		return e.empty(StatusScopeUnresolved, CompletenessUnknown, "scope_unresolved")
	case sc.repoBlocked:
		return e.empty(StatusUntrusted, CompletenessUnknown, "repository_read_restricted")
	case sc.scopeRejected:
		return e.empty(StatusInvalidInput, CompletenessUnknown, "invalid_search_filter")
	default:
		return nil
	}
}

func isCursorStaleTx(rx *store.ReadTx, e *searchExec) (bool, error) {
	if !e.hasCursor {
		return false, nil
	}
	meta, err := rx.GetStoreMeta()
	if err != nil {
		return false, err
	}
	return meta.SeqCounter != e.cursorFrontier, nil
}

func (s *Service) runFastRecallPhase(ctx context.Context, e *searchExec) (*SearchResult, error) {
	e.queryEmbedding = EmbedSearchQuery(ctx, s.EmbeddingClient, e.cfg.Embedding, e.prepared.Text, e.deadline, e.clk)
	remAfterEmbed := e.deadline.Sub(e.clk.Now())
	if remAfterEmbed <= 0 {
		return e.empty(StatusPartial, CompletenessPartial, "search_deadline_exhausted"), nil
	}

	e.searchCtx = SearchContext{
		Anchor:          e.anchor,
		Intent:          e.intent,
		RawQuery:        e.parsed.QueryText,
		ProtectedQuery:  e.prepared.Text,
		ProtectedFacets: e.prepared.ProtectedFacets,
		QueryFacets:     e.prepared.Facets,
		TaskID:          e.anchor.TaskID,
		RepositoryID:    e.anchor.RepositoryID,
		WorktreeID:      e.anchor.WorktreeID,
		Suppression:     e.suppression,
		Budget: RetrievalBudget{
			CandidatesRemaining: uint32(e.retrievalPoolLimit),
			TokensRemaining:     e.retrievalTokenBudget,
			LatencyUSRemaining:  max(uint64(remAfterEmbed/time.Microsecond), 1),
			HopsRemaining:       e.hops,
		},
	}

	e.engine = NewProductionSearch()
	e.engine.Clock = e.clk
	e.engine.IncludeRawSources = true
	e.engine.ActiveRuleRevisions = e.activeRules
	e.engine.InheritedGlobalConstraints = e.inheritedGlobal
	setEngineVitalityOverlay(e.engine, e.vitalitySnap)

	auth := s.authorizer()
	var (
		round1AuthTimedOut bool
		cursorStale        bool
	)
	r1Ctx, cancelR1 := contextWithClockDeadline(ctx, e.deadline, e.clk)
	err := s.Store.WithReadTx(r1Ctx, func(rx *store.ReadTx) error {
		if stale, mErr := isCursorStaleTx(rx, e); mErr != nil || stale {
			cursorStale = stale
			return mErr
		}
		p3Supp, suppErr := LoadCurrentSuppression(rx)
		if suppErr != nil {
			return suppErr
		}
		e.suppression = p3Supp
		e.searchCtx.Suppression = p3Supp

		p3Vitality, vErr := LoadVitalityOverlayFromDB(rx)
		if vErr != nil {
			return vErr
		}
		e.vitalitySnap = p3Vitality
		setEngineVitalityOverlay(e.engine, e.vitalitySnap)

		var sErr error
		e.found, sErr = e.engine.SearchWithEmbedding(r1Ctx, rx, e.searchCtx, e.cfg.Embedding.Model, e.queryEmbedding)
		if sErr != nil {
			return sErr
		}
		if e.hasCursor && e.found.Completeness != CompletenessUnknown &&
			e.found.ProjectionFrontier != e.cursorFrontier {
			cursorStale = true
			return nil
		}
		if s.VitalityRecorder != nil && e.found.Completeness != CompletenessUnknown {
			wm, wmErr := readSearchWatermark(rx)
			if wmErr != nil {
				return wmErr
			}
			e.phase3Watermark = wm
			e.phase3WatermarkOK = true
		}
		if len(e.found.Candidates) == 0 {
			return nil
		}
		authCands, blocked, aErr := auth.AuthorizeCandidates(r1Ctx, rx, e.scopedRepo, e.found.Candidates)
		if aErr != nil {
			if errors.Is(aErr, ErrDeadlineExhausted) {
				round1AuthTimedOut = true
				return nil
			}
			return aErr
		}
		e.authorized = authCands
		for id := range blocked {
			e.blockedCandidates[id] = struct{}{}
		}
		return nil
	})
	r1CtxErr := r1Ctx.Err()
	cancelR1()
	if err != nil {
		if isSearchDeadlineErr(ctx, r1CtxErr, err) {
			return e.empty(StatusPartial, CompletenessPartial, "search_deadline_exhausted"), nil
		}
		return nil, err
	}
	if cursorStale {
		return e.empty(StatusInvalidInput, CompletenessUnknown, "invalid_search_cursor"), nil
	}
	if round1AuthTimedOut {
		return e.empty(StatusPartial, CompletenessPartial, "search_deadline_exhausted"), nil
	}
	return nil, nil
}

func (s *Service) runRerankAndProcedurePhase(ctx context.Context, e *searchExec) *SearchResult {
	deepAllowed := e.effectiveMode == config.SearchModeDeep && e.found.Completeness != CompletenessUnknown
	if deepAllowed && s.SemanticClient != nil && e.cfg.Llm.Enabled && e.cfg.Search.DeepMaxRounds >= 2 {
		if s.expandDeepRound2(ctx, e) {
			return e.empty(StatusInvalidInput, CompletenessUnknown, "invalid_search_cursor")
		}
		e.searchCtx.Suppression = e.suppression
	}

	if len(e.authorized) >= 2 && e.cfg.Rerank.Enabled && s.RerankClient != nil {
		e.authorized = RerankAuthorizedCandidates(
			ctx, s.RerankClient, e.cfg.Rerank, e.searchCtx.ProtectedQuery, e.authorized, e.deadline, e.clk,
		)
	}
	e.authorized = TrimAuthorizedBucketed(e.authorized, e.finalLimit, e.found.OmittedRefs)
	for _, c := range e.authorized {
		delete(e.found.OmittedRefs, c.CandidateID)
	}
	e.found.Candidates = e.authorized

	e.items = make([]ServiceItem, 0, len(e.found.Candidates))
	procRevSet := make(map[string]struct{})
	procRevToID := make(map[string]string)
	digestBridgeRefs := make(map[string]struct{})
	e.classificationOmitted = make(map[string]struct{})

	for _, cand := range e.found.Candidates {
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
		e.items = append(e.items, candidateToServiceItem(cand, e.scopeLabel, s.DeviceKey))
	}

	if (len(procRevSet) > 0 || len(digestBridgeRefs) > 0) &&
		s.ProcedureRouter != nil && e.clk.Now().Before(e.deadline) {
		procItems, omittedProcs, freshVit, freshSupp := s.routeOrMatchProcedures(
			ctx, e.deadline, e.phase1Seq, e.anchor, e.scopedRepo, e.scopeBoundary, e.intent,
			e.scopeLabel, e.cfg, procRevSet, procRevToID, digestBridgeRefs,
			e.vitalitySnap, e.suppression, s.authorizer(),
		)
		e.vitalitySnap = freshVit
		e.suppression = freshSupp
		e.searchCtx.Suppression = freshSupp
		e.items = append(e.items, procItems...)
		for id := range omittedProcs {
			e.classificationOmitted[id] = struct{}{}
		}
	} else if len(procRevSet) > 0 && s.ProcedureRouter == nil {
		e.items = append(e.items, s.collectLiveProcedureItems(ctx, e)...)
	}

	if len(e.blockedCandidates) > 0 {
		e.found.DegradedReasons["source_read_restricted"] = struct{}{}
		kept := e.found.Candidates[:0]
		for _, c := range e.found.Candidates {
			if _, blk := e.blockedCandidates[c.CandidateID]; !blk {
				kept = append(kept, c)
			}
		}
		e.found.Candidates = kept
	}

	if len(e.items) == 0 && len(e.vitalitySnap.DormantIDs) > 0 && e.clk.Now().Before(e.deadline) {
		s.runDormantFallback(ctx, e)
	}
	return nil
}

func (s *Service) collectLiveProcedureItems(ctx context.Context, e *searchExec) []ServiceItem {
	var liveProcCandidates []SearchCandidate
	for _, cand := range e.found.Candidates {
		if cand.ObjectKind == "procedure_revision" {
			liveProcCandidates = append(liveProcCandidates, cand)
		}
	}
	if e.clk.Now().Before(e.deadline) {
		p6Ctx, cancelP6 := contextWithClockDeadline(ctx, e.deadline, e.clk)
		_ = s.Store.WithReadTx(p6Ctx, func(rx *store.ReadTx) error {
			if vSnap, vErr := LoadVitalityOverlayFromDB(rx); vErr == nil {
				e.vitalitySnap = vSnap
			}
			if supp, sErr := LoadCurrentSuppression(rx); sErr == nil {
				e.suppression = supp
				e.searchCtx.Suppression = supp
			}
			liveProcCandidates = filterLiveCandidates(rx, liveProcCandidates, e.vitalitySnap, e.suppression)
			return nil
		})
		cancelP6()
	}
	items := make([]ServiceItem, 0, len(liveProcCandidates))
	for _, cand := range liveProcCandidates {
		items = append(items, candidateToServiceItem(cand, e.scopeLabel, s.DeviceKey))
	}
	return items
}

func (s *Service) finalizeSearchCursorAndResponse(ctx context.Context, e *searchExec) *SearchResult {
	frontier := max(e.phase1Seq, e.found.ProjectionFrontier)
	if !e.dormantFallback && s.VitalityRecorder != nil && len(e.items) > 0 {
		frontier = s.recordWeakHitsAndAdvanceFrontier(ctx, e, frontier)
	}

	items := e.items
	var nextCursor string
	if e.pageOffset > 0 || e.req.PageSize > 0 {
		if e.pageOffset >= len(items) {
			items = []ServiceItem{}
		} else {
			items = items[e.pageOffset:]
			if e.req.PageSize > 0 && len(items) > e.req.PageSize {
				items = items[:e.req.PageSize]
				nextCursor = EncodeSearchCursor(uint64(frontier), uint32(e.pageOffset+e.req.PageSize), e.cursorBinding)
			}
		}
	}

	res := buildSearchResult(
		e.req.RequestID, e.scopeLabel, frontier, e.anchor.Strength == BindingCwdOnly, e.dormantFallback,
		e.found, items, e.classificationOmitted, e.blockedCandidates,
	)
	res.NextCursor = nextCursor
	if nextCursor != "" {
		res.Truncated = true
	}
	return res
}

func (s *Service) expandDeepRound2(ctx context.Context, e *searchExec) bool {
	var usageSrc llm.DailyUsageSource
	if s.QuotaLedger != nil && s.Store != nil {
		usageSrc = llm.DailyUsageFunc(s.Store.ReadDailyLLMUsage)
	}

	rewrittenQueries := RewriteDeepQueries(
		ctx, s.SemanticClient, s.QuotaLedger, usageSrc,
		e.cfg.Llm, e.cfg.Search, e.searchCtx.ProtectedQuery, e.authorized, e.deadline, e.clk,
	)
	if len(rewrittenQueries) == 0 {
		if e.clk.Now().Before(e.deadline) {
			var (
				nextVit     = e.vitalitySnap
				nextSupp    = e.suppression
				nextR1      = e.authorized
				cursorStale bool
			)
			callCtx, cancel := contextWithClockDeadline(ctx, e.deadline, e.clk)
			rErr := s.Store.WithReadTx(callCtx, func(rx *store.ReadTx) error {
				if stale, mErr := isCursorStaleTx(rx, e); mErr != nil || stale {
					cursorStale = stale
					return mErr
				}
				r2Supp, sErr := LoadCurrentSuppression(rx)
				if sErr != nil {
					return sErr
				}
				r2Vit, vErr := LoadVitalityOverlayFromDB(rx)
				if vErr != nil {
					return vErr
				}
				nextSupp, nextVit = r2Supp, r2Vit
				nextR1 = filterLiveCandidates(rx, e.authorized, r2Vit, r2Supp)
				return nil
			})
			cancel()
			if cursorStale {
				return true
			}
			if rErr == nil {
				dropRemovedOmittedRefs(e.authorized, nextR1, e.found.OmittedRefs)
				e.authorized = nextR1
				e.vitalitySnap = nextVit
				e.suppression = nextSupp
				setEngineVitalityOverlay(e.engine, e.vitalitySnap)
			}
		}
		return false
	}

	r1IDs := make(map[string]struct{}, len(e.authorized))
	for _, c := range e.authorized {
		r1IDs[c.CandidateID] = struct{}{}
	}

	auth := s.authorizer()
	var round2Batches [][]SearchCandidate

	for _, rewritten := range rewrittenQueries {
		remaining := e.deadline.Sub(e.clk.Now())
		if remaining <= LocalFallbackReserve {
			break
		}
		r2Ctx, ok := PrepareRound2Context(e.searchCtx, rewritten, s.DeviceKey, uint64(remaining/time.Microsecond))
		if !ok {
			continue
		}
		r2Emb := EmbedSearchQuery(ctx, s.EmbeddingClient, e.cfg.Embedding, r2Ctx.ProtectedQuery, e.deadline, e.clk)
		remAfter := e.deadline.Sub(e.clk.Now())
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
		callCtx, cancel := contextWithClockDeadline(ctx, e.deadline, e.clk)
		rErr := s.Store.WithReadTx(callCtx, func(rx *store.ReadTx) error {
			if stale, mErr := isCursorStaleTx(rx, e); mErr != nil || stale {
				cursorStale = stale
				return mErr
			}

			var sErr error
			r2Supp, sErr = LoadCurrentSuppression(rx)
			if sErr != nil {
				return sErr
			}
			r2Ctx.Suppression = r2Supp

			var vErr error
			r2Vit, vErr = LoadVitalityOverlayFromDB(rx)
			if vErr != nil {
				return vErr
			}
			r2Engine := e.engine.Clone()
			setEngineVitalityOverlay(r2Engine, r2Vit)

			nextR1 = filterLiveCandidates(rx, e.authorized, r2Vit, r2Supp)
			if len(round2Batches) > 0 {
				nextBatches = make([][]SearchCandidate, 0, len(round2Batches))
				for _, b := range round2Batches {
					if kept := filterLiveCandidates(rx, b, r2Vit, r2Supp); len(kept) > 0 {
						nextBatches = append(nextBatches, kept)
					}
				}
			}

			var err error
			r2Found, err = r2Engine.SearchWithEmbedding(callCtx, rx, *r2Ctx, e.cfg.Embedding.Model, r2Emb)
			if err != nil {
				return err
			}
			if e.hasCursor && r2Found.Completeness != CompletenessUnknown &&
				r2Found.ProjectionFrontier != e.cursorFrontier {
				cursorStale = true
				return nil
			}
			if r2Found.Completeness == CompletenessUnknown || len(r2Found.Candidates) == 0 {
				return nil
			}
			a, blk, aErr := auth.AuthorizeCandidates(callCtx, rx, e.scopedRepo, r2Found.Candidates)
			if aErr != nil {
				if errors.Is(aErr, ErrDeadlineExhausted) {
					timed = true
					return nil
				}
				return aErr
			}
			r2Auth, r2Blk = a, blk
			return nil
		})
		cancel()

		if cursorStale {
			return true
		}
		if rErr != nil || timed || !e.clk.Now().Before(e.deadline) {
			break
		}

		dropRemovedOmittedRefs(e.authorized, nextR1, e.found.OmittedRefs)
		e.authorized = nextR1
		round2Batches = nextBatches
		e.vitalitySnap = r2Vit
		e.suppression = r2Supp
		e.searchCtx.Suppression = r2Supp
		setEngineVitalityOverlay(e.engine, e.vitalitySnap)

		if r2Found == nil || r2Found.Completeness == CompletenessUnknown {
			continue
		}
		for id := range r2Blk {
			if _, inR1 := r1IDs[id]; !inR1 {
				e.blockedCandidates[id] = struct{}{}
			}
		}
		for id := range r2Found.OmittedRefs {
			e.found.OmittedRefs[id] = struct{}{}
		}
		if len(r2Auth) > 0 {
			if r2Found.Completeness == CompletenessConflicted {
				e.found.Completeness = CompletenessConflicted
			}
			for _, c := range r2Auth {
				if c.Conflicted {
					e.found.Completeness = CompletenessConflicted
					break
				}
			}
			round2Batches = append(round2Batches, r2Auth)
		}
	}

	if len(round2Batches) > 0 {
		e.authorized = FuseRoundCandidates(e.authorized, round2Batches)
	}
	return false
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

func (s *Service) runDormantFallback(ctx context.Context, e *searchExec) {
	rem := e.deadline.Sub(e.clk.Now())
	if rem <= 0 {
		return
	}
	fbCtx := e.searchCtx.Clone()
	fbCtx.Budget.LatencyUSRemaining = max(uint64(rem/time.Microsecond), 1)

	fbEngine := e.engine.Clone()
	fbEngine.IncludeRawSources = false
	fbEngine.Vitality = &VitalitySearchOverlay{
		Mode:    VitalityOnlyDormant,
		Overlay: e.vitalitySnap,
	}

	auth := s.authorizer()
	var fbAuth []SearchCandidate
	callCtx, cancel := contextWithClockDeadline(ctx, e.deadline, e.clk)
	_ = s.Store.WithReadTx(callCtx, func(rx *store.ReadTx) error {
		fbFound, err := fbEngine.SearchWithEmbedding(callCtx, rx, fbCtx, e.cfg.Embedding.Model, e.queryEmbedding)
		if err != nil || len(fbFound.Candidates) == 0 {
			return err
		}
		a, _, aErr := auth.AuthorizeCandidates(callCtx, rx, e.scopedRepo, fbFound.Candidates)
		if aErr != nil {
			return aErr
		}
		fbAuth = a
		return nil
	})
	cancel()

	if len(fbAuth) == 0 {
		return
	}
	keep := min(e.finalLimit, DormantFallbackMaxItems)
	if len(fbAuth) > keep {
		fbAuth = fbAuth[:keep]
	}
	items := make([]ServiceItem, 0, len(fbAuth))
	for _, cand := range fbAuth {
		it := candidateToServiceItem(cand, e.scopeLabel, s.DeviceKey)
		it.Applicability = "dormant_fallback"
		items = append(items, it)
	}
	e.items = items
	e.found.Candidates = fbAuth
	e.dormantFallback = true
}
