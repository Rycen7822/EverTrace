package search

import (
	"context"
	"strings"
	"time"

	"evertrace/internal/config"
	"evertrace/internal/llm"
)

// RerankAuthorizedCandidates performs strictly post-authorization reranking over
// redacted candidate text. Exact-ID hits always remain ahead of non-exact hits,
// RerankTailReserve (50ms) is reserved before deadline, documents are truncated
// UTF-8-safely to RerankDocMaxBytes (4096B), and any error/timeout/empty response
// silently falls back to the original ordering.
func RerankAuthorizedCandidates(
	ctx context.Context,
	client llm.RerankClient,
	cfg config.RerankConfig,
	protectedQuery string,
	candidates []SearchCandidate,
	deadline time.Time,
	clock Clock,
) []SearchCandidate {
	query := strings.TrimSpace(protectedQuery)
	if !cfg.Enabled || client == nil || query == "" || len(candidates) < 2 {
		return candidates
	}
	clk := resolveClock(clock)
	remaining := deadline.Sub(clk.Now())
	rerankBudget := remaining - RerankTailReserve
	if rerankBudget <= 0 {
		return candidates
	}

	exact := make([]SearchCandidate, 0, len(candidates))
	nonExact := make([]SearchCandidate, 0, len(candidates))
	for _, cand := range candidates {
		if cand.IsExact() {
			exact = append(exact, cand)
		} else {
			nonExact = append(nonExact, cand)
		}
	}
	if len(nonExact) < 2 {
		return candidates
	}

	topK := int(client.TopN())
	if topK <= 0 && cfg.TopN > 0 {
		topK = int(cfg.TopN)
	}
	if cfg.TopN > 0 && int(cfg.TopN) < topK {
		topK = int(cfg.TopN)
	}
	if topK <= 0 {
		return candidates
	}
	if topK > len(nonExact) {
		topK = len(nonExact)
	}

	docs := make([]string, topK)
	for i := 0; i < topK; i++ {
		docs[i] = truncateUTF8Bytes(nonExact[i].Text, RerankDocMaxBytes)
	}

	budget := rerankBudget
	if cfgTimeout := cfg.Timeout.Duration(); cfgTimeout > 0 && cfgTimeout < budget {
		budget = cfgTimeout
	}
	callCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	scores, err := client.Rerank(callCtx, query, docs, uint8(topK))
	if err != nil || len(scores) == 0 {
		return candidates
	}

	taken := make([]bool, topK)
	reranked := make([]SearchCandidate, 0, len(candidates))
	reranked = append(reranked, exact...)
	for _, sc := range scores {
		if sc.Index >= 0 && sc.Index < topK && !taken[sc.Index] {
			taken[sc.Index] = true
			reranked = append(reranked, nonExact[sc.Index])
		}
	}
	for i := 0; i < topK; i++ {
		if !taken[i] {
			reranked = append(reranked, nonExact[i])
		}
	}
	reranked = append(reranked, nonExact[topK:]...)
	return reranked
}
