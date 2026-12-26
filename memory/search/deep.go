package search

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"time"

	"evertrace/core/config"
	"evertrace/core/security"
	"evertrace/memory/llm"
	"evertrace/memory/pipeline/textguard"
)

// EmbedSearchQuery reserves LocalFallbackReserve before deadline and returns nil on any
// disablement, tight deadline, timeout, or transport failure.
func EmbedSearchQuery(
	ctx context.Context,
	client llm.EmbeddingClient,
	cfg config.EmbeddingConfig,
	protectedQuery string,
	deadline time.Time,
	clock Clock,
) []float32 {
	query := strings.TrimSpace(protectedQuery)
	if !cfg.Enabled || client == nil || query == "" {
		return nil
	}
	clk := resolveClock(clock)
	remaining := deadline.Sub(clk.Now())
	embedBudget := remaining - LocalFallbackReserve
	if embedBudget <= 0 {
		return nil
	}
	if cfgTimeout := cfg.Timeout.Duration(); cfgTimeout > 0 && cfgTimeout < embedBudget {
		embedBudget = cfgTimeout
	}

	callCtx, cancel := context.WithTimeout(ctx, embedBudget)
	defer cancel()

	vecs, err := client.EmbedBatch(callCtx, []string{query})
	if err != nil || len(vecs) != 1 || len(vecs[0]) == 0 {
		return nil
	}
	return vecs[0]
}

func RewriteDeepQueries(
	ctx context.Context,
	semantic llm.SemanticClient,
	quota llm.QuotaLedger,
	usageSrc llm.DailyUsageSource,
	llmCfg config.LlmConfig,
	searchCfg config.SearchConfig,
	protectedQuery string,
	authorizedR1 []SearchCandidate,
	deadline time.Time,
	clock Clock,
) []string {
	query := strings.TrimSpace(protectedQuery)
	if !llmCfg.Enabled || semantic == nil || searchCfg.DeepMaxRounds < 2 || query == "" {
		return nil
	}
	clk := resolveClock(clock)
	remaining := deadline.Sub(clk.Now())
	llmWall := remaining - DeepRewriteSafetyMargin
	if llmWall <= 0 {
		return nil
	}

	maxSnippets := int(searchCfg.DeepCandidateLimit)
	if maxSnippets < 1 {
		maxSnippets = 1
	}
	if maxSnippets > 16 {
		maxSnippets = 16
	}
	if len(authorizedR1) < maxSnippets {
		maxSnippets = len(authorizedR1)
	}
	snippets := make([]llm.DeepSearchSnippet, 0, maxSnippets)
	for i := 0; i < maxSnippets; i++ {
		cand := authorizedR1[i]
		var objKind *string
		if cand.ObjectKind != "" {
			k := cand.ObjectKind
			objKind = &k
		}
		snippets = append(snippets, llm.DeepSearchSnippet{
			CandidateID: cand.CandidateID,
			ObjectKind:  objKind,
			Text:        textguard.TruncateUTF8(cand.Text, llm.DeepSearchSnippetMaxBytes),
		})
	}
	input := llm.DeepSearchRewriteInput{
		Query:          query,
		Round1Snippets: snippets,
	}

	maxOut := llmCfg.DailyOutputTokenBudget
	if maxOut == 0 || maxOut > llm.DeepSearchMaxOutputTokens {
		maxOut = llm.DeepSearchMaxOutputTokens
	}

	inputBytes := len(query)
	if encoded, err := json.Marshal(input); err == nil {
		inputBytes = len(encoded)
	}
	baseInputTokens := uint64((inputBytes + 3) / 4)
	if baseInputTokens < 1 {
		baseInputTokens = 1
	}

	reserveDeadline := deadline.Add(-DeepRewriteSafetyMargin)
	callCtx, cancel := context.WithTimeout(ctx, llmWall)
	defer cancel()

	var (
		resMu       sync.Mutex
		reservation *llm.DeepSearchReservation
	)
	defer func() {
		resMu.Lock()
		res := reservation
		reservation = nil
		resMu.Unlock()
		if res != nil {
			_ = res.AbortIfUnsettled()
		}
	}()

	admit := func(admitCtx context.Context) error {
		freshWall := reserveDeadline.Sub(clk.Now())
		if freshWall <= 0 {
			return llm.ErrTimeout
		}
		if quota == nil {
			return nil
		}
		wallCap := freshWall
		if cfgTimeout := llmCfg.Timeout.Duration(); cfgTimeout > 0 && cfgTimeout < wallCap {
			wallCap = cfgTimeout
		}
		need := llm.Usage{
			InputTokens:  baseInputTokens,
			OutputTokens: maxOut,
			Calls:        1,
			WallTimeUS:   uint64(wallCap / time.Microsecond),
		}
		res, err := quota.ReserveDeepSearch(admitCtx, usageSrc, llmCfg, need, reserveDeadline)
		if err != nil {
			return err
		}
		resMu.Lock()
		reservation = res
		resMu.Unlock()
		return nil
	}

	decision, usage, err := semantic.EvaluateDeepSearch(callCtx, input, maxOut, admit)

	resMu.Lock()
	res := reservation
	if res != nil && (!usage.IsZero() || err == nil) {
		reservation = nil
	}
	resMu.Unlock()
	if res != nil && (!usage.IsZero() || err == nil) {
		_ = res.Finish(usage)
	}

	if err != nil || decision.Sufficient {
		return nil
	}

	seen := map[string]struct{}{
		strings.ToLower(query): {},
	}
	rewritten := make([]string, 0, len(decision.RewrittenQueries))
	for _, raw := range decision.RewrittenQueries {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		lower := strings.ToLower(trimmed)
		if _, dup := seen[lower]; dup {
			continue
		}
		seen[lower] = struct{}{}
		rewritten = append(rewritten, trimmed)
		if len(rewritten) >= llm.DeepSearchMaxRewrites {
			break
		}
	}
	return rewritten
}

func PrepareRound2Context(
	base SearchContext,
	rewrittenQuery string,
	key *security.DeviceKey,
	remainingLatencyUS uint64,
) (*SearchContext, bool) {
	trimmed := strings.TrimSpace(rewrittenQuery)
	if trimmed == "" || remainingLatencyUS == 0 {
		return nil, false
	}
	facets := base.QueryFacets.Clone()
	facets.ExactIdentifiers = nil
	facets.TargetAnchors = nil

	prepared, err := PrepareProtectedQuery(trimmed, facets, key)
	if err != nil {
		return nil, false
	}
	next := base.Clone()
	next.RawQuery = trimmed
	next.ProtectedQuery = prepared.Text
	next.ProtectedFacets = prepared.ProtectedFacets
	next.QueryFacets = prepared.Facets
	next.Budget.LatencyUSRemaining = remainingLatencyUS
	return &next, true
}

func FuseRoundCandidates(round1 []SearchCandidate, round2Batches [][]SearchCandidate) []SearchCandidate {
	type entry struct {
		cand       SearchCandidate
		isExact    bool
		exactRank  int
		rrfScore   float32
		firstOrder int
	}

	entries := make(map[string]*entry, len(round1))
	orderCounter := 0

	insertBatch := func(batch []SearchCandidate, markDeepRewrite bool) {
		for rank, cand := range batch {
			origins := make(map[string]struct{}, len(cand.RetrievalOrigins)+1)
			for k := range cand.RetrievalOrigins {
				origins[k] = struct{}{}
			}
			if markDeepRewrite {
				origins["deep_rewrite"] = struct{}{}
			}
			cand.RetrievalOrigins = origins
			exact := cand.IsExact()
			score := 1.0 / (DeepRRFK + float32(rank) + 1.0)
			if existing, ok := entries[cand.CandidateID]; ok {
				if exact {
					existing.isExact = true
					if rank < existing.exactRank {
						existing.exactRank = rank
					}
				}
				existing.rrfScore += score
				for k := range origins {
					existing.cand.RetrievalOrigins[k] = struct{}{}
				}
				existing.cand.Conflicted = existing.cand.Conflicted || cand.Conflicted
				if existing.cand.SemanticResolution == nil {
					existing.cand.SemanticResolution = cand.SemanticResolution
				}
			} else {
				exRank := int(^uint(0) >> 1)
				if exact {
					exRank = rank
				}
				entries[cand.CandidateID] = &entry{
					cand:       cand,
					isExact:    exact,
					exactRank:  exRank,
					rrfScore:   score,
					firstOrder: orderCounter,
				}
				orderCounter++
			}
		}
	}

	insertBatch(round1, false)
	for _, batch := range round2Batches {
		insertBatch(batch, true)
	}

	fused := make([]*entry, 0, len(entries))
	for _, e := range entries {
		fused = append(fused, e)
	}
	sort.Slice(fused, func(i, j int) bool {
		a, b := fused[i], fused[j]
		if a.isExact != b.isExact {
			return a.isExact
		}
		if a.exactRank != b.exactRank {
			return a.exactRank < b.exactRank
		}
		if a.rrfScore != b.rrfScore {
			return a.rrfScore > b.rrfScore
		}
		return a.firstOrder < b.firstOrder
	})

	out := make([]SearchCandidate, len(fused))
	for i, e := range fused {
		out[i] = e.cand
	}
	return out
}
