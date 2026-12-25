package search

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"time"

	"evertrace/internal/config"
	"evertrace/internal/llm"
	"evertrace/internal/security"
)

// EmbedSearchQuery computes a single query embedding while strictly reserving
// LocalFallbackReserve (250ms) before deadline so a hanging or slow embedding
// endpoint NEVER starves local FTS5 search or candidate authorization.
// Any disablement, tight deadline, transport failure, or timeout falls back
// silently to nil with zero error propagation.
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

// RewriteDeepQueries evaluates whether ALREADY-AUTHORIZED Round-1 snippets
// sufficiently answer protectedQuery and, when insufficient within the remaining
// deadline (minus DeepRewriteSafetyMargin = 500ms) and shared daily LLM budget,
// returns up to 3 deduplicated rewritten queries.
//
// Quota accounting invariant:
//   - Quota reservation runs INSIDE the llm.AdmissionFunc callback AFTER pre-send
//     validation and AFTER acquiring the concurrency permit, so pre-send failures,
//     open circuits, and permit/admission timeouts charge 0 calls and 0 tokens.
//   - Provider-reported usage is settled even on invalid JSON schema responses.
//   - Output tokens are strictly capped at <= 512 (llm.DeepSearchMaxOutputTokens).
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
			Text:        truncateUTF8Bytes(cand.Text, llm.DeepSearchSnippetMaxBytes),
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
		// Settle provider-reported usage even when JSON schema parsing failed!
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

// PrepareRound2Context builds a secret-redacted Round-2 SearchContext inheriting
// every scope, filter, temporal, and suppression boundary from Round 1 while
// clearing exact_identifiers and target_anchors.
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

// FuseRoundCandidates deterministically deduplicates and fuses authorized Round-1
// and Round-2 candidate batches via RRF (k=60), strictly keeping exact-ID hits
// ahead of non-exact hits, merging retrieval origins (+ "deep_rewrite"), ORing
// Conflicted flags, and breaking ties by first-seen order.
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
