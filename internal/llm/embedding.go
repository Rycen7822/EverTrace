package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
)

// HTTPEmbeddingClient calls remote or keyless local (/embeddings) embedding APIs.
type HTTPEmbeddingClient struct {
	httpClient      *http.Client
	endpoint        string
	model           string
	apiKeyEnv       string
	envLookup       EnvLookup
	extraHeaders    []extraHeader
	dimensions      uint32
	sendDimensions  bool
	timeout         time.Duration
	batchSize       uint16
	dailyCallBudget uint32
}

var _ EmbeddingClient = (*HTTPEmbeddingClient)(nil)

// NewEmbeddingClient validates cfg and creates an HTTPEmbeddingClient.
// api_key_env == "" is explicitly permitted for keyless local servers (Ollama/TEI/vLLM).
func NewEmbeddingClient(cfg config.EmbeddingConfig, opts ...ClientOption) (*HTTPEmbeddingClient, error) {
	if !cfg.Enabled {
		return nil, ErrDisabled
	}
	if err := cfg.BaseURL.Validate(); err != nil {
		return nil, fmt.Errorf("%w: invalid embedding.base_url: %v", ErrInvalidConfig, err)
	}
	if strings.TrimSpace(cfg.Model) == "" || len(cfg.Model) > 256 {
		return nil, fmt.Errorf("%w: invalid embedding.model", ErrInvalidConfig)
	}
	if cfg.Dimensions < 64 || cfg.Dimensions > 4096 {
		return nil, fmt.Errorf("%w: invalid embedding.dimensions", ErrInvalidConfig)
	}
	if cfg.BatchSize < 1 || cfg.BatchSize > 64 {
		return nil, fmt.Errorf("%w: invalid embedding.batch_size", ErrInvalidConfig)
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
		timeout = 15 * time.Second
	}

	return &HTTPEmbeddingClient{
		httpClient:      buildHTTPClient(timeout, co.transport),
		endpoint:        AppendEndpointSuffix(cfg.BaseURL.String(), "/embeddings"),
		model:           cfg.Model,
		apiKeyEnv:       cfg.APIKeyEnv,
		envLookup:       resolveEnvLookup(co.envLookup),
		extraHeaders:    extras,
		dimensions:      cfg.Dimensions,
		sendDimensions:  cfg.SendDimensions,
		timeout:         timeout,
		batchSize:       cfg.BatchSize,
		dailyCallBudget: cfg.DailyCallBudget,
	}, nil
}

func (c *HTTPEmbeddingClient) Endpoint() string        { return c.endpoint }
func (c *HTTPEmbeddingClient) Model() string           { return c.model }
func (c *HTTPEmbeddingClient) Dimensions() uint32      { return c.dimensions }
func (c *HTTPEmbeddingClient) BatchSize() uint16       { return c.batchSize }
func (c *HTTPEmbeddingClient) DailyCallBudget() uint32 { return c.dailyCallBudget }
func (c *HTTPEmbeddingClient) Timeout() time.Duration  { return c.timeout }

// EmbedBatch embeds up to BatchSize texts in a single HTTP request, deduplicating
// identical texts on the wire and expanding the returned vectors back to original order.
func (c *HTTPEmbeddingClient) EmbedBatch(ctx context.Context, texts []string) ([][]float32, error) {
	if len(texts) == 0 {
		return [][]float32{}, nil
	}
	if len(texts) > int(c.batchSize) {
		return nil, ErrRequestOversize
	}

	// Deduplicate identical inputs on the wire while preserving first-seen order.
	unique := make([]string, 0, len(texts))
	seen := make(map[string]int, len(texts))
	origToUnique := make([]int, len(texts))
	for i, text := range texts {
		if idx, ok := seen[text]; ok {
			origToUnique[i] = idx
			continue
		}
		idx := len(unique)
		seen[text] = idx
		unique = append(unique, text)
		origToUnique[i] = idx
	}

	payload := map[string]any{
		"model": c.model,
		"input": unique,
	}
	if c.sendDimensions {
		payload["dimensions"] = c.dimensions
	}

	body, err := postBoundedJSON(
		ctx,
		c.httpClient,
		c.endpoint,
		c.apiKeyEnv,
		c.envLookup,
		c.extraHeaders,
		payload,
		EmbeddingRequestMaxBytes,
		EmbeddingResponseMaxBytes,
		c.timeout,
	)
	if err != nil {
		return nil, err
	}

	uniqueVecs, err := parseEmbeddingResponse(body, len(unique), int(c.dimensions))
	if err != nil {
		return nil, err
	}
	if len(unique) == len(texts) {
		return uniqueVecs, nil
	}

	out := make([][]float32, len(texts))
	used := make([]bool, len(unique))
	for i, uIdx := range origToUnique {
		if !used[uIdx] {
			used[uIdx] = true
			out[i] = uniqueVecs[uIdx]
		} else {
			out[i] = slices.Clone(uniqueVecs[uIdx])
		}
	}
	return out, nil
}

func parseEmbeddingResponse(body []byte, expectedCount, expectedDims int) ([][]float32, error) {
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
	dataRaw, ok := lookupEntry(rootEntries, "data")
	if !ok || firstNonSpace(dataRaw) != '[' {
		return nil, ErrSchema
	}
	items, err := decodeArrayElements(dataRaw)
	if err != nil || len(items) != expectedCount {
		return nil, ErrSchema
	}

	ordered := make([][]float32, expectedCount)
	seen := make([]bool, expectedCount)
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
		if err != nil || idx64 >= uint64(expectedCount) {
			return nil, ErrSchema
		}
		idx := int(idx64)
		if seen[idx] {
			return nil, ErrSchema
		}
		embRaw, ok := lookupEntry(entries, "embedding")
		if !ok || firstNonSpace(embRaw) != '[' {
			return nil, ErrSchema
		}
		nums, err := parseFiniteFloat32Array(embRaw, expectedDims)
		if err != nil {
			return nil, err
		}
		seen[idx] = true
		ordered[idx] = nums
	}
	for i := range seen {
		if !seen[i] {
			return nil, ErrSchema
		}
	}
	return ordered, nil
}

func parseFiniteFloat32Array(raw []byte, expectedDims int) ([]float32, error) {
	var nums []json.Number
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&nums); err != nil {
		return nil, ErrSchema
	}
	if len(nums) != expectedDims {
		return nil, ErrSchema
	}
	out := make([]float32, expectedDims)
	for i, n := range nums {
		f64, err := strconv.ParseFloat(string(n), 64)
		if err != nil {
			return nil, ErrSchema
		}
		f32 := float32(f64)
		if math.IsNaN(float64(f32)) || math.IsInf(float64(f32), 0) {
			return nil, ErrSchema
		}
		out[i] = f32
	}
	return out, nil
}

func postBoundedJSON(
	ctx context.Context,
	client *http.Client,
	endpoint string,
	apiKeyEnv string,
	envLookup EnvLookup,
	extraHeaders []extraHeader,
	payload any,
	maxRequestBytes int,
	maxResponseBytes int,
	timeout time.Duration,
) ([]byte, error) {
	var secret string
	if apiKeyEnv != "" {
		val, ok := envLookup(apiKeyEnv)
		if !ok || val == "" {
			return nil, ErrMissingSecret
		}
		secret = val
	}

	encoded, err := codec.MarshalCanonical(payload)
	if err != nil {
		return nil, ErrSchema
	}
	if len(encoded) > maxRequestBytes {
		return nil, ErrRequestOversize
	}

	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(callCtx, http.MethodPost, endpoint, bytes.NewReader(encoded))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTransport, err)
	}
	applyCommonHeaders(req, extraHeaders)
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}

	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(callCtx.Err(), context.DeadlineExceeded) {
			return nil, ErrTimeout
		}
		if errors.Is(callCtx.Err(), context.Canceled) && errors.Is(ctx.Err(), context.Canceled) {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: %v", ErrTransport, err)
	}
	defer drainAndClose(resp.Body)

	return readBoundedBody(callCtx, resp, maxResponseBytes)
}
