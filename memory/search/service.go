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
	"evertrace/storage/sqlite"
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
	queryEmbedding        []float32
	searchCtx             SearchContext
	engine                *ProductionSearch
	found                 *EngineResult
	authorized            []SearchCandidate
	blockedCandidates     map[string]struct{}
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
	if early, err := s.loadSearchScope(ctx, exec); err != nil || early != nil {
		return early, err
	}
	if early, err := s.runFastRecallPhase(ctx, exec); err != nil || early != nil {
		return early, err
	}
	s.runRerankAndProcedurePhase(ctx, exec)
	return s.finalizeSearchResponse(ctx, exec), nil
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

func (s *Service) loadSearchScope(ctx context.Context, e *searchExec) (*SearchResult, error) {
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

func (s *Service) runFastRecallPhase(ctx context.Context, e *searchExec) (*SearchResult, error) {
	e.queryEmbedding = EmbedSearchQuery(ctx, s.EmbeddingClient, e.cfg.Embedding, e.prepared.Text, e.deadline, e.clk)
	remAfterEmbed := e.deadline.Sub(e.clk.Now())
	if remAfterEmbed <= 0 {
		return e.empty(StatusPartial, CompletenessPartial, "search_deadline_exhausted"), nil
	}

	e.searchCtx = SearchContext{
		Anchor:         e.anchor,
		Intent:         e.intent,
		RawQuery:       e.parsed.QueryText,
		ProtectedQuery: e.prepared.Text,
		QueryFacets:    e.prepared.Facets,
		TaskID:         e.anchor.TaskID,
		RepositoryID:   e.anchor.RepositoryID,
		WorktreeID:     e.anchor.WorktreeID,
		Suppression:    e.suppression,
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
		err                error
	)
	e.found, e.suppression, e.vitalitySnap, err = runEngineRetrievalTx(
		ctx, s.Store, e.engine, &e.searchCtx, e.cfg.Embedding.Model, e.queryEmbedding, nil, e.deadline, e.clk,
		func(r1Ctx context.Context, rx *store.ReadTx, found *EngineResult) error {
			if len(found.Candidates) == 0 {
				return nil
			}
			authCands, blocked, aErr := auth.AuthorizeCandidates(r1Ctx, rx, e.scopedRepo, found.Candidates)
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
		},
	)
	if err != nil {
		if errors.Is(err, ErrDeadlineExhausted) {
			return e.empty(StatusPartial, CompletenessPartial, "search_deadline_exhausted"), nil
		}
		return nil, err
	}
	if round1AuthTimedOut {
		return e.empty(StatusPartial, CompletenessPartial, "search_deadline_exhausted"), nil
	}
	return nil, nil
}

func (s *Service) runRerankAndProcedurePhase(ctx context.Context, e *searchExec) {
	deepAllowed := e.effectiveMode == config.SearchModeDeep && e.found.Completeness != CompletenessUnknown
	if deepAllowed && s.SemanticClient != nil && e.cfg.Llm.Enabled && e.cfg.Search.DeepMaxRounds >= 2 {
		s.expandDeepRound2(ctx, e)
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

func (s *Service) recordTopWeakHits(ctx context.Context, e *searchExec) {
	var atomIDs, procIDs []string
	for _, it := range e.items[:min(len(e.items), 3)] {
		if it.ObjectRef == "" {
			continue
		}
		if _, dormant := e.vitalitySnap.DormantIDs[it.ObjectRef]; dormant {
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
		_ = s.VitalityRecorder.RecordWeakHits(ctx, "atom", atomIDs, e.nowUS)
	}
	if len(procIDs) > 0 {
		_ = s.VitalityRecorder.RecordWeakHits(ctx, "procedure", procIDs, e.nowUS)
	}
}

func (s *Service) finalizeSearchResponse(ctx context.Context, e *searchExec) *SearchResult {
	if !e.dormantFallback && s.VitalityRecorder != nil && len(e.items) > 0 {
		s.recordTopWeakHits(ctx, e)
	}
	return buildSearchResult(
		e.req.RequestID, e.scopeLabel, e.anchor.Strength == BindingCwdOnly, e.dormantFallback,
		e.found, e.items, e.classificationOmitted, e.blockedCandidates,
	)
}

func (s *Service) expandDeepRound2(ctx context.Context, e *searchExec) {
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
				nextVit  = e.vitalitySnap
				nextSupp = e.suppression
				nextR1   = e.authorized
			)
			callCtx, cancel := contextWithClockDeadline(ctx, e.deadline, e.clk)
			rErr := s.Store.WithReadTx(callCtx, func(rx *store.ReadTx) error {
				r2Supp, r2Vit, lErr := loadSuppressionAndVitality(rx, nil)
				if lErr != nil {
					return lErr
				}
				nextSupp, nextVit = r2Supp, r2Vit
				nextR1 = filterLiveCandidates(rx, e.authorized, r2Vit, r2Supp)
				return nil
			})
			cancel()
			if rErr == nil {
				dropRemovedOmittedRefs(e.authorized, nextR1, e.found.OmittedRefs)
				e.authorized = nextR1
				e.vitalitySnap = nextVit
				e.suppression = nextSupp
				setEngineVitalityOverlay(e.engine, e.vitalitySnap)
			}
		}
		return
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
		)
		callCtx, cancel := contextWithClockDeadline(ctx, e.deadline, e.clk)
		rErr := s.Store.WithReadTx(callCtx, func(rx *store.ReadTx) error {
			var lErr error
			r2Supp, r2Vit, lErr = loadSuppressionAndVitality(rx, nil)
			if lErr != nil {
				return lErr
			}
			r2Ctx.Suppression = r2Supp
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
}

func runEngineRetrievalTx(
	ctx context.Context,
	st *store.Store,
	engine *ProductionSearch,
	sctx *SearchContext,
	embModel string,
	queryEmbedding []float32,
	extraSuppressed []string,
	deadline time.Time,
	clk Clock,
	afterSearch func(txCtx context.Context, rx *store.ReadTx, found *EngineResult) error,
) (*EngineResult, SuppressionSnapshot, VitalityOverlaySnapshot, error) {
	var (
		found *EngineResult
		supp  SuppressionSnapshot
		vSnap VitalityOverlaySnapshot
	)
	readCtx, cancel := contextWithClockDeadline(ctx, deadline, clk)
	err := st.WithReadTx(readCtx, func(rx *store.ReadTx) error {
		var lErr error
		supp, vSnap, lErr = loadSuppressionAndVitality(rx, extraSuppressed)
		if lErr != nil {
			return lErr
		}
		sctx.Suppression = supp
		setEngineVitalityOverlay(engine, vSnap)
		var sErr error
		found, sErr = engine.SearchWithEmbedding(readCtx, rx, *sctx, embModel, queryEmbedding)
		if sErr != nil {
			return sErr
		}
		if afterSearch != nil {
			return afterSearch(readCtx, rx, found)
		}
		return nil
	})
	readCtxErr := readCtx.Err()
	cancel()
	if err != nil {
		if isSearchDeadlineErr(ctx, readCtxErr, err) {
			return nil, supp, vSnap, ErrDeadlineExhausted
		}
		return nil, supp, vSnap, err
	}
	return found, supp, vSnap, nil
}

func loadSuppressionAndVitality(
	rx *store.ReadTx,
	extraSuppressed []string,
) (SuppressionSnapshot, VitalityOverlaySnapshot, error) {
	supp, err := LoadCurrentSuppression(rx)
	if err != nil {
		return SuppressionSnapshot{}, VitalityOverlaySnapshot{}, err
	}
	for _, h := range extraSuppressed {
		if h != "" {
			supp.RefHashes[h] = struct{}{}
		}
	}
	vSnap, err := LoadVitalityOverlayFromDB(rx)
	if err != nil {
		return SuppressionSnapshot{}, VitalityOverlaySnapshot{}, err
	}
	return supp, vSnap, nil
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
	return hasInSet(ec.vitality.DormantIDs, ref) || hasInSet(ec.suppression.RefHashes, ref)
}

func (ec exclusionChecker) isCandidateExcluded(rx *store.ReadTx, c SearchCandidate) bool {
	if ec.isDormantOrSuppressedRef(c.SourceRef) ||
		ec.isDormantOrSuppressedRef(c.CandidateID) ||
		ec.isDormantOrSuppressedRef(c.DocID) ||
		hasInSet(ec.suppression.RefHashes, c.SuppressionRefHash) {
		return true
	}
	return rx != nil && (isObjectDeleted(rx, c.ObjectKind, c.SourceRef) ||
		isObjectSuppressedInDB(rx.Conn(), c.ObjectKind, c.SourceRef, c.CandidateID))
}

func (ec exclusionChecker) isProcedureExcluded(rx *store.ReadTx, procID, revID string, checkDB bool) bool {
	if ec.isDormantOrSuppressedRef(procID) || ec.isDormantOrSuppressedRef(revID) ||
		hasInSet(ec.deletedProcIDs, procID) || hasInSet(ec.deletedProcIDs, revID) ||
		hasInSet(ec.suppressedProcIDs, procID) || hasInSet(ec.suppressedProcIDs, revID) {
		return true
	}
	if !checkDB || rx == nil {
		return false
	}
	return isObjectDeleted(rx, "procedure", procID) ||
		isObjectDeleted(rx, "procedure", revID) ||
		isObjectSuppressedInDB(rx.Conn(), "procedure", procID, revID)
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
		if !ex.isCandidateExcluded(rx, c) {
			kept = append(kept, c)
		}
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
	found := false
	if targetKind := deletionTargetKind(objectKind); targetKind != "" && objectID != "" {
		_ = sqlite.ForEach(conn,
			`SELECT 1 FROM suppression_hashes WHERE target_kind = ? AND target_id = ? LIMIT 1`,
			func(*sqlite3.Stmt) error { found = true; return nil }, targetKind, objectID)
		if found {
			return true
		}
	}
	if objectID != "" || revID != "" {
		_ = sqlite.ForEach(conn, `
			SELECT 1 FROM search_docs sd
			WHERE (sd.candidate_id = ? OR sd.source_ref = ?)
			  AND sd.suppression_ref_hash IS NOT NULL
			  AND EXISTS (SELECT 1 FROM suppression_hashes sh WHERE sh.ref_hash = sd.suppression_ref_hash)
			LIMIT 1`,
			func(*sqlite3.Stmt) error { found = true; return nil }, revID, objectID)
	}
	return found
}

func loadDeletedAndSuppressedProcIDs(conn *sqlite3.Conn) (map[string]struct{}, map[string]struct{}, error) {
	deleted := make(map[string]struct{})
	suppressed := make(map[string]struct{})
	if conn == nil {
		return deleted, suppressed, nil
	}
	err := sqlite.ForEach(conn,
		`SELECT target_id, exact_revision_ids_json FROM object_deletions WHERE target_kind = 'procedure'`,
		func(stmt *sqlite3.Stmt) error {
			deleted[stmt.ColumnText(0)] = struct{}{}
			var exactRevs []string
			if json.Unmarshal([]byte(stmt.ColumnText(1)), &exactRevs) == nil {
				for _, rev := range exactRevs {
					if rev != "" {
						deleted[rev] = struct{}{}
					}
				}
			}
			return nil
		})
	if err != nil {
		return nil, nil, err
	}
	err = sqlite.ForEach(conn,
		`SELECT target_id FROM suppression_hashes WHERE target_kind = 'procedure'`,
		func(stmt *sqlite3.Stmt) error {
			suppressed[stmt.ColumnText(0)] = struct{}{}
			return nil
		})
	if err != nil {
		return nil, nil, err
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
