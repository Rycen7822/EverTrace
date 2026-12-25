package llm

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"evertrace/internal/config"
)

// HTTPRerankClient calls remote (Cohere/Jina) or keyless local (TEI/vLLM) /rerank APIs.
type HTTPRerankClient struct {
	httpClient   *http.Client
	endpoint     string
	model        string
	apiKeyEnv    string
	envLookup    EnvLookup
	extraHeaders []extraHeader
	timeout      time.Duration
	topN         uint8
}

var _ RerankClient = (*HTTPRerankClient)(nil)

// NewRerankClient validates cfg and creates an HTTPRerankClient.
// api_key_env == "" is explicitly permitted for keyless local servers.
func NewRerankClient(cfg config.RerankConfig, opts ...ClientOption) (*HTTPRerankClient, error) {
	if !cfg.Enabled {
		return nil, ErrDisabled
	}
	if err := cfg.BaseURL.Validate(); err != nil {
		return nil, fmt.Errorf("%w: invalid rerank.base_url: %v", ErrInvalidConfig, err)
	}
	if strings.TrimSpace(cfg.Model) == "" || len(cfg.Model) > 256 {
		return nil, fmt.Errorf("%w: invalid rerank.model", ErrInvalidConfig)
	}
	if cfg.TopN < 1 || cfg.TopN > 32 {
		return nil, fmt.Errorf("%w: invalid rerank.top_n", ErrInvalidConfig)
	}
	extras, err := validateExtraHeaders(cfg.ExtraHeaders)
	if err != nil {
		return nil, err
	}

	var co clientOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&co)
		}
	}
	timeout := cfg.Timeout.Duration()
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	return &HTTPRerankClient{
		httpClient:   buildHTTPClient(timeout, co.transport),
		endpoint:     AppendEndpointSuffix(cfg.BaseURL.String(), "/rerank"),
		model:        cfg.Model,
		apiKeyEnv:    cfg.APIKeyEnv,
		envLookup:    resolveEnvLookup(co.envLookup),
		extraHeaders: extras,
		timeout:      timeout,
		topN:         cfg.TopN,
	}, nil
}

func (c *HTTPRerankClient) Endpoint() string       { return c.endpoint }
func (c *HTTPRerankClient) TopN() uint8            { return c.topN }
func (c *HTTPRerankClient) Timeout() time.Duration { return c.timeout }

// Rerank scores docs against query, supporting both remote Cohere/Jina
// (results[].relevance_score) and local TEI/vLLM (data[].score) response schemas.
// Pass topN == 0 to use the configured default TopN.
func (c *HTTPRerankClient) Rerank(ctx context.Context, query string, docs []string, topN uint8) ([]RerankScore, error) {
	if len(docs) == 0 {
		return []RerankScore{}, nil
	}
	effectiveTopN := int(topN)
	if effectiveTopN == 0 {
		effectiveTopN = int(c.topN)
	}
	if effectiveTopN < 1 {
		effectiveTopN = 1
	}
	if effectiveTopN > int(c.topN) {
		effectiveTopN = int(c.topN)
	}
	if effectiveTopN > len(docs) {
		effectiveTopN = len(docs)
	}

	payload := map[string]any{
		"model":     c.model,
		"query":     query,
		"documents": docs,
		"top_n":     effectiveTopN,
	}
	body, err := postBoundedJSON(
		ctx,
		c.httpClient,
		c.endpoint,
		c.apiKeyEnv,
		c.envLookup,
		c.extraHeaders,
		payload,
		RerankRequestMaxBytes,
		RerankResponseMaxBytes,
		c.timeout,
	)
	if err != nil {
		return nil, err
	}
	return parseRerankResponse(body, len(docs), effectiveTopN)
}

func parseRerankResponse(body []byte, docCount, topN int) ([]RerankScore, error) {
	if err := validateStrictJSON(body); err != nil {
		return nil, ErrSchema
	}
	if firstNonSpace(body) != '{' {
		return nil, ErrSchema
	}
	rootEntries, err := decodeStrictObjectEntries(body)
	if err != nil {
		return nil, ErrSchema
	}

	listRaw, ok := lookupEntry(rootEntries, "results")
	if !ok {
		listRaw, ok = lookupEntry(rootEntries, "data")
	}
	if !ok || firstNonSpace(listRaw) != '[' {
		return nil, ErrSchema
	}
	items, err := decodeArrayElements(listRaw)
	if err != nil {
		return nil, ErrSchema
	}

	seen := make(map[int]struct{}, len(items))
	scores := make([]RerankScore, 0, len(items))
	for _, itemRaw := range items {
		if firstNonSpace(itemRaw) != '{' {
			return nil, ErrSchema
		}
		entries, err := decodeStrictObjectEntries(itemRaw)
		if err != nil {
			return nil, ErrSchema
		}
		idxRaw, ok := lookupEntry(entries, "index")
		if !ok {
			return nil, ErrSchema
		}
		idx64, err := parseExactUint64(idxRaw)
		if err != nil || idx64 >= uint64(docCount) {
			return nil, ErrSchema
		}
		idx := int(idx64)
		if _, dup := seen[idx]; dup {
			return nil, ErrSchema
		}
		seen[idx] = struct{}{}

		scoreRaw, ok := lookupEntry(entries, "relevance_score")
		if !ok {
			scoreRaw, ok = lookupEntry(entries, "score")
		}
		if !ok {
			return nil, ErrSchema
		}
		f32, err := parseFiniteFloat32(scoreRaw)
		if err != nil {
			return nil, err
		}
		scores = append(scores, RerankScore{
			Index:          idx,
			RelevanceScore: f32,
		})
	}

	slices.SortFunc(scores, func(a, b RerankScore) int {
		if a.RelevanceScore > b.RelevanceScore {
			return -1
		}
		if a.RelevanceScore < b.RelevanceScore {
			return 1
		}
		if a.Index < b.Index {
			return -1
		}
		if a.Index > b.Index {
			return 1
		}
		return 0
	})
	if len(scores) > topN {
		scores = scores[:topN]
	}
	return scores, nil
}

func parseFiniteFloat32(raw []byte) (float32, error) {
	dec := jsontext.NewDecoder(
		bytes.NewReader(raw),
		jsontext.AllowInvalidUTF8(false),
	)
	tok, err := dec.ReadToken()
	if err != nil || tok.Kind() != jsontext.KindNumber {
		return 0, ErrSchema
	}
	f64, err := strconv.ParseFloat(tok.String(), 64)
	if err != nil {
		return 0, ErrSchema
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return 0, ErrSchema
	}
	f32 := float32(f64)
	if math.IsNaN(float64(f32)) || math.IsInf(float64(f32), 0) {
		return 0, ErrSchema
	}
	return f32, nil
}
