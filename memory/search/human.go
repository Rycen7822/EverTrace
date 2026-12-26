package search

import (
	"context"
	"errors"
	"time"

	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/memory/llm"
	"evertrace/storage/store"
)

const (
	humanSearchDefaultDeadline = 15 * time.Second
	humanSearchTokenBudget     = uint32(8_192)
	humanSearchMaxHops         = uint8(2)
)

type HumanSearchOptions struct {
	Store           *store.Store
	ConfigProvider  func() config.Config
	EmbeddingClient llm.EmbeddingClient
	Clock           Clock
}

type HumanSearchInput struct {
	ProtectedQuery      string
	Facets              QueryFacetSet
	TaskID              *model.TaskID
	RepositoryID        *model.RepositoryID
	WorktreeID          *model.WorktreeID
	GlobalOnly          bool
	Limit               int
	SuppressedRefHashes []string
	StateRevisions      map[string]struct{}
}

type HumanRetriever struct {
	store          *store.Store
	configProvider func() config.Config
	embedding      llm.EmbeddingClient
	clock          Clock
}

func NewHumanRetriever(opts HumanSearchOptions) *HumanRetriever {
	return &HumanRetriever{
		store:          opts.Store,
		configProvider: opts.ConfigProvider,
		embedding:      opts.EmbeddingClient,
		clock:          opts.Clock,
	}
}

func (r *HumanRetriever) effectiveConfig() config.Config {
	if r != nil && r.configProvider != nil {
		return r.configProvider()
	}
	return config.DefaultConfig()
}

func (r *HumanRetriever) Retrieve(ctx context.Context, in HumanSearchInput) (*EngineResult, error) {
	if r == nil || r.store == nil {
		return nil, ErrStore
	}
	if ctx == nil {
		ctx = context.Background()
	}

	clk := resolveClock(r.clock)
	budget := humanSearchDefaultDeadline
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem < budget {
			budget = rem
		}
	}
	if budget <= 0 {
		return emptyUnknownEngineResult(SearchContext{}, 0, 0, "search_deadline_exhausted"), nil
	}
	deadline := clk.Now().Add(budget)
	limit := clampInt(in.Limit, 1, 32)
	facets := normalizeHumanFacets(in, limit)

	if in.StateRevisions != nil && len(in.StateRevisions) == 0 {
		return r.emptyFrontierResult(ctx, deadline, clk)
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

	sctx := SearchContext{
		Anchor:         QueryAnchor{Strength: BindingUnresolved, TaskID: in.TaskID, RepositoryID: in.RepositoryID, WorktreeID: in.WorktreeID},
		Intent:         IntentStageAssistance,
		RawQuery:       in.ProtectedQuery,
		ProtectedQuery: in.ProtectedQuery,
		QueryFacets:    facets,
		TaskID:         in.TaskID,
		RepositoryID:   in.RepositoryID,
		WorktreeID:     in.WorktreeID,
		Budget: RetrievalBudget{
			CandidatesRemaining: uint32(limit),
			TokensRemaining:     humanSearchTokenBudget,
			LatencyUSRemaining:  max(uint64(remAfterEmbed/time.Microsecond), 1),
			HopsRemaining:       humanSearchMaxHops,
		},
	}

	engRes, _, _, err := runEngineRetrievalTx(
		ctx, r.store, engine, &sctx, embModel, queryEmbedding, in.SuppressedRefHashes, deadline, clk, nil,
	)
	if err != nil {
		if errors.Is(err, ErrDeadlineExhausted) {
			return emptyUnknownEngineResult(SearchContext{}, 0, 0, "search_deadline_exhausted"), nil
		}
		return nil, err
	}
	return engRes, nil
}

func normalizeHumanFacets(in HumanSearchInput, limit int) QueryFacetSet {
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
	for _, qc := range facets.QuantityConstraints {
		if qc.Kind == QuantityResultLimit {
			return facets
		}
	}
	facets.QuantityConstraints = append(facets.QuantityConstraints, QuantityConstraint{
		Kind:  QuantityResultLimit,
		Limit: uint32(limit),
	})
	return facets
}

func (r *HumanRetriever) emptyFrontierResult(ctx context.Context, deadline time.Time, clk Clock) (*EngineResult, error) {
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
