package search

import (
	"context"
	"time"

	"evertrace/internal/config"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

const (
	humanSearchDefaultDeadline = 15 * time.Second
	humanSearchTokenBudget     = uint32(8_192)
	humanSearchMaxHops         = uint8(2)
)

// HumanSearchOptions configures hybrid human/WebUI retrieval backed by
// ProductionSearch (Exact + FTS5 + SQ8 Vector RRF + vitality fade + 2-hop
// relation expansion + temporal/validity/sequence + state revisions).
type HumanSearchOptions struct {
	Store           *store.Store
	ConfigProvider  func() config.Config // live config getter; nil uses DefaultConfig
	EmbeddingClient llm.EmbeddingClient  // optional; nil uses local Exact + FTS5 only
	Vitality        VitalityOverlay      // optional; nil reads memory_vitality in ReadTx
	Clock           Clock                // optional; nil uses SystemClock
}

// HumanSearchInput carries validated, secret-protected inputs for a single
// human/WebUI retrieval turn prior to post-retrieval authorization & reranking.
type HumanSearchInput struct {
	ProtectedQuery      string
	Facets              QueryFacetSet
	TaskID              *model.TaskID
	RepositoryID        *model.RepositoryID
	WorktreeID          *model.WorktreeID
	GlobalOnly          bool
	Limit               int
	SuppressedRefHashes []string
	StateRevisions      map[string]struct{} // nil when no record_states filter active
}

// HumanRetriever executes hybrid retrieval for human-oriented WebUI search
// directly through ProductionSearch, leaving authorization and post-auth
// reranking strictly in the caller's governance boundary.
type HumanRetriever struct {
	store          *store.Store
	configProvider func() config.Config
	embedding      llm.EmbeddingClient
	vitality       VitalityOverlay
	clock          Clock
}

// NewHumanRetriever builds a thread-safe HumanRetriever bound to opts.Store.
func NewHumanRetriever(opts HumanSearchOptions) *HumanRetriever {
	return &HumanRetriever{
		store:          opts.Store,
		configProvider: opts.ConfigProvider,
		embedding:      opts.EmbeddingClient,
		vitality:       opts.Vitality,
		clock:          opts.Clock,
	}
}

func (r *HumanRetriever) effectiveConfig() config.Config {
	if r != nil && r.configProvider != nil {
		return r.configProvider()
	}
	return config.DefaultConfig()
}

// Retrieve runs Exact + FTS5 + SQ8 Vector RRF + vitality fade + 2-hop relation
// expansion + temporal/validity/sequence + state-revision retrieval matching
// Rust v1 human_governance/searching.rs.
func (r *HumanRetriever) Retrieve(ctx context.Context, in HumanSearchInput) (*EngineResult, error) {
	if r == nil || r.store == nil {
		return nil, ErrStore
	}
	if ctx == nil {
		ctx = context.Background()
	}

	clk := resolveClock(r.clock)
	now := clk.Now()
	budget := humanSearchDefaultDeadline
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem < budget {
			budget = rem
		}
	}
	if budget <= 0 {
		return emptyUnknownEngineResult(SearchContext{}, 0, 0, "search_deadline_exhausted"), nil
	}
	deadline := now.Add(budget)

	limit := clampInt(in.Limit, 1, 32)
	facets := in.Facets.Clone()
	if facets.ParseStatus == "" {
		facets.ParseStatus = FacetParseComplete
	}
	if facets.Polarity == "" {
		facets.Polarity = PolarityPositive
	}
	if facets.StatementRole == "" {
		facets.StatementRole = StatementUnknown
	}
	if facets.TemporalMode == "" {
		facets.TemporalMode = TemporalAny
	}
	if facets.LifecycleBoundary == "" {
		facets.LifecycleBoundary = LifecycleAny
	}
	if len(facets.RelationRequirements) > 0 {
		facets.RelationRequirements = normalizeHumanRelationRequirements(facets.RelationRequirements)
	}
	if facets.ScopeBoundary == nil {
		switch {
		case in.TaskID != nil:
			sb := ScopeBoundary{Kind: ScopeBoundaryTask, TaskID: *in.TaskID}
			facets.ScopeBoundary = &sb
		case in.RepositoryID != nil:
			sb := ScopeBoundary{Kind: ScopeBoundaryRepository, RepositoryID: *in.RepositoryID}
			facets.ScopeBoundary = &sb
		case in.WorktreeID != nil:
			sb := ScopeBoundary{Kind: ScopeBoundaryWorktree, WorktreeID: *in.WorktreeID}
			facets.ScopeBoundary = &sb
		}
	}
	hasResultLimit := false
	for _, qc := range facets.QuantityConstraints {
		if qc.Kind == QuantityResultLimit {
			hasResultLimit = true
			break
		}
	}
	if !hasResultLimit {
		facets.QuantityConstraints = append(facets.QuantityConstraints, QuantityConstraint{
			Kind:  QuantityResultLimit,
			Limit: uint32(limit),
		})
	}

	// Fast-path empty state-revision filter without invoking external embedding.
	if in.StateRevisions != nil && len(in.StateRevisions) == 0 {
		var frontier int64
		readCtx, cancel := contextWithClockDeadline(ctx, deadline, clk)
		err := r.store.WithReadTx(readCtx, func(rx *store.ReadTx) error {
			meta, mErr := rx.GetStoreMeta()
			if mErr != nil {
				return mErr
			}
			frontier = meta.SeqCounter
			return nil
		})
		cancel()
		if err != nil {
			return nil, err
		}
		return &EngineResult{
			Layer:                 "A",
			Completeness:          CompletenessComplete,
			ProjectionFrontier:    frontier,
			AuthoritativeFrontier: frontier,
			DegradedReasons:       map[string]struct{}{},
			Candidates:            []SearchCandidate{},
			OmittedRefs:           map[string]struct{}{},
		}, nil
	}

	cfg := r.effectiveConfig()
	queryEmbedding := EmbedSearchQuery(ctx, r.embedding, cfg.Embedding, in.ProtectedQuery, deadline, clk)
	remAfterEmbed := deadline.Sub(clk.Now())
	if remAfterEmbed <= 0 {
		return emptyUnknownEngineResult(SearchContext{}, 0, 0, "search_deadline_exhausted"), nil
	}

	embModel := cfg.Embedding.Model
	if embModel == "" && r.embedding != nil {
		embModel = r.embedding.Model()
	}

	engine := NewProductionSearch()
	engine.Clock = clk
	engine.IncludeRawSources = true
	engine.GlobalOnly = in.GlobalOnly
	engine.StateRevisions = in.StateRevisions
	engine.AllowHistoricalWhenAny = true

	var engRes *EngineResult
	readCtx, cancelRead := contextWithClockDeadline(ctx, deadline, clk)
	err := r.store.WithReadTx(readCtx, func(rx *store.ReadTx) error {
		supp, sErr := LoadCurrentSuppression(rx)
		if sErr != nil {
			return sErr
		}
		for _, h := range in.SuppressedRefHashes {
			if h != "" {
				supp.RefHashes[h] = struct{}{}
			}
		}

		vSnap, vErr := loadEffectiveVitalityOverlay(rx, r.vitality)
		if vErr != nil {
			return vErr
		}
		if len(vSnap.DormantIDs) > 0 || len(vSnap.FadeBps) > 0 {
			engine.Vitality = &VitalitySearchOverlay{
				Mode:    VitalityExcludeDormant,
				Overlay: vSnap,
			}
		}

		sctx := SearchContext{
			Anchor: QueryAnchor{
				Strength:     BindingUnresolved,
				TaskID:       in.TaskID,
				RepositoryID: in.RepositoryID,
				WorktreeID:   in.WorktreeID,
			},
			Intent:         IntentStageAssistance,
			RawQuery:       in.ProtectedQuery,
			ProtectedQuery: in.ProtectedQuery,
			QueryFacets:    facets,
			TaskID:         in.TaskID,
			RepositoryID:   in.RepositoryID,
			WorktreeID:     in.WorktreeID,
			Suppression:    supp,
			Budget: RetrievalBudget{
				CandidatesRemaining: uint32(limit),
				TokensRemaining:     humanSearchTokenBudget,
				LatencyUSRemaining:  max(uint64(remAfterEmbed/time.Microsecond), 1),
				HopsRemaining:       humanSearchMaxHops,
				FollowUpsRemaining:  0,
			},
		}

		var eErr error
		engRes, eErr = engine.SearchWithEmbedding(readCtx, rx, sctx, embModel, queryEmbedding)
		return eErr
	})
	readCtxErr := readCtx.Err()
	cancelRead()
	if err != nil {
		if isSearchDeadlineErr(ctx, readCtxErr, err) {
			return emptyUnknownEngineResult(SearchContext{}, 0, 0, "search_deadline_exhausted"), nil
		}
		return nil, err
	}
	return engRes, nil
}

func normalizeHumanRelationRequirements(reqs []string) []string {
	seen := make(map[string]struct{}, len(reqs)*2)
	out := make([]string, 0, len(reqs)*2)
	add := func(k string) {
		if k == "" {
			return
		}
		if _, dup := seen[k]; !dup {
			seen[k] = struct{}{}
			out = append(out, k)
		}
	}
	for _, r := range reqs {
		add(r)
		switch r {
		case "procedure_to_usage":
			add(ProcedureUsageRelation)
		case "usage_to_verified_result":
			add(UsageOutcomeRelation)
		}
	}
	return out
}
