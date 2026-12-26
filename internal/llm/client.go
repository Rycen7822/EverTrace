package llm

import (
	"bytes"
	"context"
	jsonv1 "encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
)

type wireProtocol uint8

const (
	wireChatCompletions wireProtocol = iota
	wireResponses
	wireMessages
)

func providerWireSpec(provider string) (proto wireProtocol, path string, ok bool) {
	switch provider {
	case "openai_compatible":
		return wireChatCompletions, "chat/completions", true
	case "openai_responses":
		return wireResponses, "responses", true
	case "anthropic":
		return wireMessages, "messages", true
	default:
		return 0, "", false
	}
}

// ClientOption customizes an HTTPSemanticClient, HTTPEmbeddingClient, or HTTPRerankClient.
type ClientOption func(*clientOptions)

type clientOptions struct {
	clock     Clock
	circuit   *CircuitBreaker
	sem       *DynamicSemaphore
	transport http.RoundTripper
	envLookup EnvLookup
}

// WithClock overrides the clock used for circuit breaker and wall-time measurements.
func WithClock(c Clock) ClientOption {
	return func(o *clientOptions) { o.clock = c }
}

// WithCircuitBreaker injects a shared per-endpoint CircuitBreaker.
func WithCircuitBreaker(cb *CircuitBreaker) ClientOption {
	return func(o *clientOptions) { o.circuit = cb }
}

// WithSemaphore injects a shared hot-resizable DynamicSemaphore.
func WithSemaphore(sem *DynamicSemaphore) ClientOption {
	return func(o *clientOptions) { o.sem = sem }
}

// WithTransport injects a custom http.RoundTripper (CheckRedirect is always enforced).
func WithTransport(rt http.RoundTripper) ClientOption {
	return func(o *clientOptions) { o.transport = rt }
}

// WithEnvLookup overrides environment variable resolution for API keys (useful in tests).
func WithEnvLookup(fn EnvLookup) ClientOption {
	return func(o *clientOptions) { o.envLookup = fn }
}

// HTTPSemanticClient implements SemanticClient over HTTP for all 3 EverTrace LLM wire protocols.
type HTTPSemanticClient struct {
	httpClient      *http.Client
	protocol        wireProtocol
	endpoint        string
	model           string
	reasoningEffort *config.ReasoningEffort
	extraHeaders    []extraHeader
	apiKeyEnv       string
	envLookup       EnvLookup
	clock           Clock
	circuit         *CircuitBreaker
	sem             *DynamicSemaphore
	timeout         time.Duration
	maxOutputTokens uint64
	maxInputTokens  uint64
}

var _ SemanticClient = (*HTTPSemanticClient)(nil)

// NewSemanticClient validates cfg and builds an HTTPSemanticClient.
func NewSemanticClient(cfg config.LlmConfig, opts ...ClientOption) (*HTTPSemanticClient, error) {
	if !cfg.Enabled {
		return nil, ErrDisabled
	}
	proto, path, ok := providerWireSpec(cfg.Provider)
	if !ok {
		return nil, ErrDisabled
	}
	if err := cfg.BaseURL.Validate(); err != nil {
		return nil, fmt.Errorf("%w: invalid base_url: %v", ErrInvalidConfig, err)
	}
	if strings.TrimSpace(cfg.Model) == "" || len(cfg.Model) > 256 {
		return nil, fmt.Errorf("%w: invalid llm.model", ErrInvalidConfig)
	}
	if cfg.ReasoningEffort != nil && !cfg.ReasoningEffort.Valid() {
		return nil, fmt.Errorf("%w: invalid llm.reasoning_effort", ErrInvalidConfig)
	}
	if strings.TrimSpace(cfg.APIKeyEnv) == "" {
		return nil, fmt.Errorf("%w: empty llm.api_key_env", ErrInvalidConfig)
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
	clk := resolveClock(co.clock)
	cb := co.circuit
	if cb == nil {
		cb = NewCircuitBreaker(clk)
	}
	sem := co.sem
	if sem == nil {
		limit := cfg.MaxConcurrency
		if limit == 0 {
			limit = DefaultSemaphoreConcurrency
		}
		sem = NewDynamicSemaphore(limit)
	}

	timeout := cfg.Timeout.Duration()
	if timeout <= 0 {
		timeout = 90 * time.Second
	}

	maxOut := cfg.DailyOutputTokenBudget
	if maxOut == 0 {
		maxOut = ProviderOutputMaxTokens
	}
	if maxOut > ProviderOutputMaxTokens {
		maxOut = ProviderOutputMaxTokens
	}

	var maxIn uint64
	if cfg.UnlimitedTokenBudget || cfg.DailyInputTokenBudget == 0 {
		maxIn = ProviderRequestMaxBytes
	} else if cfg.DailyInputTokenBudget > ProviderRequestMaxBytes {
		maxIn = ProviderRequestMaxBytes
	} else {
		maxIn = cfg.DailyInputTokenBudget
	}

	var effortCopy *config.ReasoningEffort
	if cfg.ReasoningEffort != nil {
		v := *cfg.ReasoningEffort
		effortCopy = &v
	}

	endpoint := strings.TrimRight(cfg.BaseURL.String(), "/") + "/" + path
	return &HTTPSemanticClient{
		httpClient:      buildHTTPClient(timeout, co.transport),
		protocol:        proto,
		endpoint:        endpoint,
		model:           cfg.Model,
		reasoningEffort: effortCopy,
		extraHeaders:    extras,
		apiKeyEnv:       cfg.APIKeyEnv,
		envLookup:       resolveEnvLookup(co.envLookup),
		clock:           clk,
		circuit:         cb,
		sem:             sem,
		timeout:         timeout,
		maxOutputTokens: maxOut,
		maxInputTokens:  maxIn,
	}, nil
}

// Endpoint returns the resolved target URL for this client.
func (c *HTTPSemanticClient) Endpoint() string { return c.endpoint }

// CooldownRemaining returns remaining circuit-breaker cooldown for endpoint
// (or this client's own endpoint if endpoint == "").
func (c *HTTPSemanticClient) CooldownRemaining(endpoint string) time.Duration {
	if endpoint == "" {
		endpoint = c.endpoint
	}
	return c.circuit.CooldownRemaining(endpoint)
}

// ResetCircuitForReload resets the circuit breaker on config reload.
// Passing no endpoints clears the entire circuit table to avoid stale-key leaks.
func (c *HTTPSemanticClient) ResetCircuitForReload(endpoints ...string) {
	c.circuit.Reset(endpoints...)
}

// SetMaxConcurrency dynamically resizes the shared concurrency semaphore.
func (c *HTTPSemanticClient) SetMaxConcurrency(limit uint8) {
	c.sem.SetLimit(limit)
}

// --- 9 Active LLM Pipeline Operations ---

func (c *HTTPSemanticClient) DetectSessionBoundaries(
	ctx context.Context,
	in BoundaryInput,
	maxOut uint64,
	admit AdmissionFunc,
) (BoundaryDecision, Usage, error) {
	msgCount := len(in.Messages)
	if msgCount == 0 || msgCount > math.MaxUint32 {
		return BoundaryDecision{}, Usage{}, ErrSchema
	}
	cappedOut := minU64(maxOut, c.maxOutputTokens)
	if cappedOut == 0 {
		return BoundaryDecision{}, Usage{}, ErrSchema
	}
	inputJSON, err := encodeCompactJSON(in)
	if err != nil {
		return BoundaryDecision{}, Usage{}, ErrSchema
	}
	content, usage, err := c.completeJSONCapped(ctx, PromptSessionBoundary, inputJSON, cappedOut, admit)
	if err != nil {
		return BoundaryDecision{}, usage, err
	}
	decision, err := ParseSessionBoundaryOutput(content, uint32(msgCount), in.IsFinal)
	if err != nil {
		return BoundaryDecision{}, usage, err
	}
	return decision, usage, nil
}

func (c *HTTPSemanticClient) CompressToolChunk(
	ctx context.Context,
	items []ToolPreCompressItem,
	admit AdmissionFunc,
) ([]CompressedToolItem, Usage, error) {
	inputJSON, err := encodeCompactJSON(toolPreCompressRequest{
		Items: codec.NonNilSlice[ToolPreCompressItem](items),
	})
	if err != nil {
		return nil, Usage{}, ErrSchema
	}
	content, usage, err := c.completeJSON(ctx, PromptToolPreCompress, inputJSON, c.maxOutputTokens, admit)
	if err != nil {
		return nil, usage, err
	}
	parsed, err := ParseToolPreCompressOutput(content, items)
	if err != nil {
		return nil, usage, err
	}
	return parsed, usage, nil
}

func (c *HTTPSemanticClient) DeriveEpisodeSummary(
	ctx context.Context,
	in EpisodeTrajectoryInput,
	admit AdmissionFunc,
) (EpisodeSummary, Usage, error) {
	inputJSON, err := encodeCompactJSON(in)
	if err != nil {
		return EpisodeSummary{}, Usage{}, ErrSchema
	}
	content, usage, err := c.completeJSON(ctx, PromptEpisodeSummary, inputJSON, c.maxOutputTokens, admit)
	if err != nil {
		return EpisodeSummary{}, usage, err
	}
	summary, err := ParseEpisodeSummaryOutput(content)
	if err != nil {
		return EpisodeSummary{}, usage, err
	}
	return summary, usage, nil
}

func (c *HTTPSemanticClient) ExtractAssets(
	ctx context.Context,
	in AssetExtractionInput,
	maxOut uint64,
	admit AdmissionFunc,
) (AssetExtractionOutput, Usage, error) {
	inputJSON, err := encodeCompactJSON(in)
	if err != nil {
		return AssetExtractionOutput{}, Usage{}, ErrSchema
	}
	content, usage, err := c.completeJSON(ctx, PromptAssetExtraction, inputJSON, maxOut, admit)
	if err != nil {
		return AssetExtractionOutput{}, usage, err
	}
	out, err := ParseAssetExtractionOutput(content)
	if err != nil {
		return AssetExtractionOutput{}, usage, err
	}
	return out, usage, nil
}

func (c *HTTPSemanticClient) ReconcileAssets(
	ctx context.Context,
	in AssetReconcileInput,
	maxOut uint64,
	admit AdmissionFunc,
) (AssetReconcileOutput, Usage, error) {
	inputJSON, err := encodeCompactJSON(in)
	if err != nil {
		return AssetReconcileOutput{}, Usage{}, ErrSchema
	}
	content, usage, err := c.completeJSON(ctx, PromptAssetReconcile, inputJSON, maxOut, admit)
	if err != nil {
		return AssetReconcileOutput{}, usage, err
	}
	out, err := ParseAssetReconcileOutput(content)
	if err != nil {
		return AssetReconcileOutput{}, usage, err
	}
	return out, usage, nil
}

func (c *HTTPSemanticClient) DistillProcedures(
	ctx context.Context,
	in ProcedureDistillInput,
	maxOut uint64,
	admit AdmissionFunc,
) (ProcedureDistillOutput, Usage, error) {
	inputJSON, err := encodeCompactJSON(in)
	if err != nil {
		return ProcedureDistillOutput{}, Usage{}, ErrSchema
	}
	content, usage, err := c.completeJSON(ctx, PromptProcedureDistillation, inputJSON, maxOut, admit)
	if err != nil {
		return ProcedureDistillOutput{}, usage, err
	}
	out, err := ParseProcedureDistillationOutput(content)
	if err != nil {
		return ProcedureDistillOutput{}, usage, err
	}
	return out, usage, nil
}

func (c *HTTPSemanticClient) CleanupDeepDream(
	ctx context.Context,
	in DeepDreamCleanupInput,
	admit AdmissionFunc,
) (DeepDreamCleanupOutput, Usage, error) {
	inputJSON, err := encodeCompactJSON(in)
	if err != nil {
		return DeepDreamCleanupOutput{}, Usage{}, ErrSchema
	}
	content, usage, err := c.completeJSON(ctx, PromptDeepDreamCleanup, inputJSON, 4_096, admit)
	if err != nil {
		return DeepDreamCleanupOutput{}, usage, err
	}
	out, err := ParseDeepDreamCleanupOutput(content)
	if err != nil {
		return DeepDreamCleanupOutput{}, usage, err
	}
	return out, usage, nil
}

func (c *HTTPSemanticClient) InspectDeepDreamActive(
	ctx context.Context,
	in DeepDreamActiveInput,
	admit AdmissionFunc,
) (DeepDreamActiveOutput, Usage, error) {
	inputJSON, err := encodeCompactJSON(in)
	if err != nil {
		return DeepDreamActiveOutput{}, Usage{}, ErrSchema
	}
	content, usage, err := c.completeJSON(ctx, PromptDeepDreamActiveInspect, inputJSON, 4_096, admit)
	if err != nil {
		return DeepDreamActiveOutput{}, usage, err
	}
	out, err := ParseDeepDreamActiveInspectOutput(content)
	if err != nil {
		return DeepDreamActiveOutput{}, usage, err
	}
	return out, usage, nil
}

func (c *HTTPSemanticClient) EvaluateDeepSearch(
	ctx context.Context,
	in DeepSearchRewriteInput,
	maxOut uint64,
	admit AdmissionFunc,
) (DeepSearchRewriteDecision, Usage, error) {
	cappedOut := minU64(minU64(maxOut, DeepSearchMaxOutputTokens), c.maxOutputTokens)
	if strings.TrimSpace(in.Query) == "" || cappedOut == 0 {
		return DeepSearchRewriteDecision{}, Usage{}, ErrSchema
	}
	inputJSON, err := encodeCompactJSON(in)
	if err != nil {
		return DeepSearchRewriteDecision{}, Usage{}, ErrSchema
	}
	content, usage, err := c.completeJSONCapped(ctx, PromptDeepSearch, inputJSON, cappedOut, admit)
	if err != nil {
		return DeepSearchRewriteDecision{}, usage, err
	}
	decision, err := ParseDeepSearchOutput(content)
	if err != nil {
		return DeepSearchRewriteDecision{}, usage, err
	}
	return decision, usage, nil
}

// --- Core Wire Dispatch ---

// completeJSON gives reasoning models headroom up to ProviderOutputMaxTokens (16_384)
// by sending min(max(jobCap, c.maxOutputTokens), 16_384); visible output tokens
// are checked against the job budget afterwards with reasoning_tokens excluded.
func (c *HTTPSemanticClient) completeJSON(
	ctx context.Context,
	prompt string,
	inputJSON string,
	jobCap uint64,
	admit AdmissionFunc,
) (string, Usage, error) {
	limit := c.maxOutputTokens
	if jobCap > limit {
		limit = jobCap
	}
	if limit > ProviderOutputMaxTokens {
		limit = ProviderOutputMaxTokens
	}
	return c.completeJSONCapped(ctx, prompt, inputJSON, limit, admit)
}

// completeJSONCapped strictly honors the smaller token ceiling (used for
// session boundary detection <= 2048 and Deep Search rewrite <= 512).
func (c *HTTPSemanticClient) completeJSONCapped(
	ctx context.Context,
	prompt string,
	inputJSON string,
	limit uint64,
	admit AdmissionFunc,
) (string, Usage, error) {
	secret, ok := c.envLookup(c.apiKeyEnv)
	if !ok || secret == "" {
		return "", Usage{}, ErrMissingSecret
	}

	reqBody, err := buildCompleteJSONRequest(c.protocol, c.model, prompt, inputJSON, limit, c.reasoningEffort)
	if err != nil {
		return "", Usage{}, ErrSchema
	}
	if len(reqBody) > ProviderRequestMaxBytes || uint64(len(reqBody)) > c.maxInputTokens {
		return "", Usage{}, ErrRequestOversize
	}

	// Pre-semaphore circuit check: zero dial, zero slot, zero admission when tripped.
	if c.circuit.CooldownRemaining(c.endpoint) > 0 {
		return "", Usage{}, ErrTransport
	}

	callCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	started := c.clock.Now()
	permit, err := c.sem.Acquire(callCtx)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return "", Usage{}, ErrTimeout
		}
		return "", Usage{}, err
	}
	defer permit.Release()

	// Re-check circuit in case an in-flight peer tripped it while we waited for a permit.
	if c.circuit.CooldownRemaining(c.endpoint) > 0 {
		return "", Usage{}, ErrTransport
	}

	if admit != nil {
		if err := admit(callCtx); err != nil {
			return "", Usage{}, err
		}
	}

	httpReq, err := http.NewRequestWithContext(callCtx, http.MethodPost, c.endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return "", Usage{}, fmt.Errorf("%w: %v", ErrTransport, err)
	}
	applyCommonHeaders(httpReq, c.extraHeaders)
	switch c.protocol {
	case wireMessages:
		httpReq.Header.Set("x-api-key", secret)
		httpReq.Header.Set("anthropic-version", AnthropicVersion)
	default:
		httpReq.Header.Set("Authorization", "Bearer "+secret)
	}

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		if errors.Is(callCtx.Err(), context.Canceled) && errors.Is(ctx.Err(), context.Canceled) {
			return "", Usage{}, ctx.Err()
		}
		c.circuit.RecordTransportFailure(c.endpoint)
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(callCtx.Err(), context.DeadlineExceeded) {
			return "", Usage{}, ErrTimeout
		}
		return "", Usage{}, fmt.Errorf("%w: %v", ErrTransport, err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		retryAfter, _ := ParseRetryAfter(resp.Header)
		if cooldown, extended := c.circuit.RecordHTTPFailure(c.endpoint, resp.StatusCode, retryAfter); extended {
			slog.Warn(
				"llm provider returned non-success; pausing background llm tasks",
				"status", resp.StatusCode,
				"cooldown_secs", int64(cooldown/time.Second),
			)
		}
		return "", Usage{}, ErrNonSuccess
	}

	body, err := readBoundedBody(callCtx, resp, ProviderResponseMaxBytes)
	if err != nil {
		if errors.Is(callCtx.Err(), context.Canceled) && errors.Is(ctx.Err(), context.Canceled) {
			return "", Usage{}, ctx.Err()
		}
		if errors.Is(err, ErrTransport) || errors.Is(err, ErrTimeout) {
			c.circuit.RecordTransportFailure(c.endpoint)
		}
		return "", Usage{}, err
	}
	c.circuit.RecordSuccess(c.endpoint)

	content, inputTokens, outputTokens, err := extractResponseContent(c.protocol, body)
	if err != nil {
		return "", Usage{}, err
	}
	elapsed := c.clock.Now().Sub(started)
	var wallUS uint64
	if elapsed > 0 {
		wallUS = uint64(elapsed / time.Microsecond)
	}
	return content, Usage{
		InputTokens:  inputTokens,
		OutputTokens: outputTokens,
		Calls:        1,
		WallTimeUS:   wallUS,
	}, nil
}

// --- Wire Request Builder ---

func buildCompleteJSONRequest(
	proto wireProtocol,
	modelName string,
	prompt string,
	inputJSON string,
	limit uint64,
	effort *config.ReasoningEffort,
) ([]byte, error) {
	var payload map[string]any
	switch proto {
	case wireChatCompletions:
		payload = map[string]any{
			"model":           modelName,
			"stream":          false,
			"temperature":     0,
			"max_tokens":      limit,
			"response_format": map[string]string{"type": "json_object"},
			"messages": []map[string]string{
				{"role": "system", "content": prompt},
				{"role": "user", "content": inputJSON},
			},
		}
		if effort != nil {
			payload["reasoning_effort"] = effort.String()
		}
	case wireResponses:
		// Strictly NO "temperature" field; store=false; wire JSON suffix appended ONLY here.
		payload = map[string]any{
			"model":             modelName,
			"stream":            false,
			"store":             false,
			"instructions":      prompt + WireJSONSuffix,
			"input":             inputJSON,
			"text":              map[string]any{"format": map[string]string{"type": "json_object"}},
			"max_output_tokens": limit,
		}
		if effort != nil {
			payload["reasoning"] = map[string]string{"effort": effort.String()}
		}
	case wireMessages:
		// Strictly NO "temperature" field; NO Authorization header; wire JSON suffix appended ONLY here.
		payload = map[string]any{
			"model":      modelName,
			"stream":     false,
			"max_tokens": limit,
			"system":     prompt + WireJSONSuffix,
			"messages": []map[string]string{
				{"role": "user", "content": inputJSON},
			},
		}
		if effort != nil {
			payload["output_config"] = map[string]string{"effort": effort.String()}
		}
	default:
		return nil, ErrDisabled
	}
	return codec.MarshalCanonical(payload)
}

var compactWireMarshalOpts = jsonv2.JoinOptions(
	jsonv1.DefaultOptionsV1(),
	jsonv2.FormatNilSliceAsNull(false),
	jsonv2.Deterministic(true),
	jsonv1.FormatByteArrayAsArray(true),
	jsontext.EscapeForHTML(false),
	jsontext.EscapeForJS(false),
	jsontext.AllowInvalidUTF8(false),
)

func encodeCompactJSON(v any) (string, error) {
	b, err := jsonv2.Marshal(v, compactWireMarshalOpts)
	if err != nil {
		return "", err
	}
	return string(bytes.TrimSuffix(b, []byte{'\n'})), nil
}

// --- Wire Response Envelope Extraction & Token Accounting ---

func extractResponseContent(proto wireProtocol, body []byte) (string, uint64, uint64, error) {
	if err := validateStrictJSON(body); err != nil {
		return "", 0, 0, ErrSchema
	}
	if firstNonSpace(body) != '{' {
		return "", 0, 0, ErrSchema
	}
	rootEntries, err := decodeStrictObjectEntries(body)
	if err != nil {
		return "", 0, 0, ErrSchema
	}

	var content string
	switch proto {
	case wireChatCompletions:
		content, err = extractChatCompletionsContent(rootEntries)
	case wireResponses:
		content, err = extractResponsesContent(rootEntries)
	case wireMessages:
		content, err = extractAnthropicContent(rootEntries)
	default:
		return "", 0, 0, ErrSchema
	}
	if err != nil {
		return "", 0, 0, err
	}
	if len(content) > ProviderResponseMaxBytes {
		return "", 0, 0, ErrResponseOversize
	}
	if content == "" {
		return "", 0, 0, ErrSchema
	}

	usageRaw, ok := lookupEntry(rootEntries, "usage")
	if !ok || firstNonSpace(usageRaw) != '{' {
		return "", 0, 0, ErrSchema
	}
	usageEntries, err := decodeStrictObjectEntries(usageRaw)
	if err != nil {
		return "", 0, 0, ErrSchema
	}

	inputKey, outputKey := "input_tokens", "output_tokens"
	if proto == wireChatCompletions {
		inputKey, outputKey = "prompt_tokens", "completion_tokens"
	}
	inputRaw, ok := lookupEntry(usageEntries, inputKey)
	if !ok {
		return "", 0, 0, ErrSchema
	}
	inputTokens, err := parseExactUint64(inputRaw)
	if err != nil {
		return "", 0, 0, ErrSchema
	}
	outputRaw, ok := lookupEntry(usageEntries, outputKey)
	if !ok {
		return "", 0, 0, ErrSchema
	}
	rawOutputTokens, err := parseExactUint64(outputRaw)
	if err != nil {
		return "", 0, 0, ErrSchema
	}

	var reasoningTokens uint64
	switch proto {
	case wireChatCompletions:
		reasoningTokens = lookupNestedUint64(usageEntries, "completion_tokens_details", "reasoning_tokens")
	case wireResponses:
		reasoningTokens = lookupNestedUint64(usageEntries, "output_tokens_details", "reasoning_tokens")
	case wireMessages:
		// Anthropic reports cached input tokens separately; checked-add into billable input tokens.
		for _, cacheKey := range []string{"cache_creation_input_tokens", "cache_read_input_tokens"} {
			if raw, exists := lookupEntry(usageEntries, cacheKey); exists {
				extra, err := parseExactUint64(raw)
				if err != nil {
					return "", 0, 0, ErrSchema
				}
				if math.MaxUint64-inputTokens < extra {
					return "", 0, 0, ErrSchema
				}
				inputTokens += extra
			}
		}
	}

	// Exclude internal reasoning tokens from billable visible output tokens.
	outputTokens := rawOutputTokens
	if reasoningTokens > 0 && reasoningTokens < rawOutputTokens {
		outputTokens = rawOutputTokens - reasoningTokens
	}
	return content, inputTokens, outputTokens, nil
}

func extractChatCompletionsContent(root []objEntry) (string, error) {
	choicesRaw, ok := lookupEntry(root, "choices")
	if !ok || firstNonSpace(choicesRaw) != '[' {
		return "", ErrSchema
	}
	choices, err := decodeArrayElements(choicesRaw)
	if err != nil || len(choices) != 1 || firstNonSpace(choices[0]) != '{' {
		return "", ErrSchema
	}
	choiceEntries, err := decodeStrictObjectEntries(choices[0])
	if err != nil {
		return "", ErrSchema
	}
	// Reject truncated/filtered/tool-call choices when finish_reason is non-null.
	if frRaw, hasFR := lookupEntry(choiceEntries, "finish_reason"); hasFR && !bytes.Equal(bytes.TrimSpace(frRaw), []byte("null")) {
		fr, err := parseStrictString(frRaw)
		if err != nil || fr != "stop" {
			return "", ErrSchema
		}
	}
	msgRaw, ok := lookupEntry(choiceEntries, "message")
	if !ok || firstNonSpace(msgRaw) != '{' {
		return "", ErrSchema
	}
	msgEntries, err := decodeStrictObjectEntries(msgRaw)
	if err != nil {
		return "", ErrSchema
	}
	if refusalRaw, hasRef := lookupEntry(msgEntries, "refusal"); hasRef && !bytes.Equal(bytes.TrimSpace(refusalRaw), []byte("null")) {
		refStr, err := parseStrictString(refusalRaw)
		if err != nil || refStr != "" {
			return "", ErrSchema
		}
	}
	if tcRaw, hasTC := lookupEntry(msgEntries, "tool_calls"); hasTC && !bytes.Equal(bytes.TrimSpace(tcRaw), []byte("null")) {
		tcs, err := decodeArrayElements(tcRaw)
		if err != nil || len(tcs) > 0 {
			return "", ErrSchema
		}
	}
	contentRaw, ok := lookupEntry(msgEntries, "content")
	if !ok {
		return "", ErrSchema
	}
	content, err := parseStrictString(contentRaw)
	if err != nil {
		return "", ErrSchema
	}
	return content, nil
}

func extractResponsesContent(root []objEntry) (string, error) {
	statusRaw, ok := lookupEntry(root, "status")
	if !ok {
		return "", ErrSchema
	}
	status, err := parseStrictString(statusRaw)
	if err != nil || status != "completed" {
		return "", ErrSchema
	}
	if errRaw, hasErr := lookupEntry(root, "error"); hasErr && !bytes.Equal(bytes.TrimSpace(errRaw), []byte("null")) {
		return "", ErrSchema
	}
	outputRaw, ok := lookupEntry(root, "output")
	if !ok || firstNonSpace(outputRaw) != '[' {
		return "", ErrSchema
	}
	items, err := decodeArrayElements(outputRaw)
	if err != nil {
		return "", ErrSchema
	}
	var sb strings.Builder
	for _, itemRaw := range items {
		if firstNonSpace(itemRaw) != '{' {
			return "", ErrSchema
		}
		itemEntries, err := decodeStrictObjectEntries(itemRaw)
		if err != nil {
			return "", ErrSchema
		}
		typRaw, ok := lookupEntry(itemEntries, "type")
		if !ok {
			return "", ErrSchema
		}
		typ, err := parseStrictString(typRaw)
		if err != nil {
			return "", ErrSchema
		}
		switch typ {
		case "reasoning":
			continue
		case "message":
			roleRaw, okRole := lookupEntry(itemEntries, "role")
			stRaw, okSt := lookupEntry(itemEntries, "status")
			if !okRole || !okSt {
				return "", ErrSchema
			}
			role, err1 := parseStrictString(roleRaw)
			st, err2 := parseStrictString(stRaw)
			if err1 != nil || err2 != nil || role != "assistant" || st != "completed" {
				return "", ErrSchema
			}
			blocksRaw, ok := lookupEntry(itemEntries, "content")
			if !ok {
				return "", ErrSchema
			}
			if err := appendTextBlocks(&sb, blocksRaw, "output_text", nil); err != nil {
				return "", err
			}
		default:
			return "", ErrSchema
		}
	}
	return sb.String(), nil
}

func extractAnthropicContent(root []objEntry) (string, error) {
	typRaw, ok1 := lookupEntry(root, "type")
	roleRaw, ok2 := lookupEntry(root, "role")
	stopRaw, ok3 := lookupEntry(root, "stop_reason")
	if !ok1 || !ok2 || !ok3 {
		return "", ErrSchema
	}
	typ, err1 := parseStrictString(typRaw)
	role, err2 := parseStrictString(roleRaw)
	stopReason, err3 := parseStrictString(stopRaw)
	if err1 != nil || err2 != nil || err3 != nil ||
		typ != "message" || role != "assistant" || stopReason != "end_turn" {
		return "", ErrSchema
	}
	if sdRaw, hasSD := lookupEntry(root, "stop_details"); hasSD && firstNonSpace(sdRaw) == '{' {
		sdEntries, err := decodeStrictObjectEntries(sdRaw)
		if err != nil {
			return "", ErrSchema
		}
		if sdTypeRaw, ok := lookupEntry(sdEntries, "type"); ok {
			if sdType, err := parseStrictString(sdTypeRaw); err == nil && sdType == "refusal" {
				return "", ErrSchema
			}
		}
	}
	blocksRaw, ok := lookupEntry(root, "content")
	if !ok {
		return "", ErrSchema
	}
	var sb strings.Builder
	if err := appendTextBlocks(&sb, blocksRaw, "text", []string{"thinking", "redacted_thinking"}); err != nil {
		return "", err
	}
	return sb.String(), nil
}

func appendTextBlocks(sb *strings.Builder, blocksRaw []byte, expectedType string, skipTypes []string) error {
	if firstNonSpace(blocksRaw) != '[' {
		return ErrSchema
	}
	blocks, err := decodeArrayElements(blocksRaw)
	if err != nil {
		return ErrSchema
	}
	for _, blockRaw := range blocks {
		if firstNonSpace(blockRaw) != '{' {
			return ErrSchema
		}
		entries, err := decodeStrictObjectEntries(blockRaw)
		if err != nil {
			return ErrSchema
		}
		typRaw, ok := lookupEntry(entries, "type")
		if !ok {
			return ErrSchema
		}
		typ, err := parseStrictString(typRaw)
		if err != nil {
			return ErrSchema
		}
		skip := false
		for _, s := range skipTypes {
			if typ == s {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		if typ != expectedType {
			return ErrSchema
		}
		textRaw, ok := lookupEntry(entries, "text")
		if !ok {
			return ErrSchema
		}
		part, err := parseStrictString(textRaw)
		if err != nil {
			return ErrSchema
		}
		if sb.Len()+len(part) > ProviderResponseMaxBytes {
			return ErrResponseOversize
		}
		sb.WriteString(part)
	}
	return nil
}

func lookupEntry(entries []objEntry, key string) ([]byte, bool) {
	for i := range entries {
		if entries[i].key == key {
			return entries[i].val, true
		}
	}
	return nil, false
}

func parseStrictString(raw []byte) (string, error) {
	var s string
	if err := codec.UnmarshalStrict(raw, &s); err != nil {
		return "", ErrSchema
	}
	return s, nil
}

func parseExactUint64(raw []byte) (uint64, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return 0, ErrSchema
	}
	for _, b := range trimmed {
		if b < '0' || b > '9' {
			return 0, ErrSchema
		}
	}
	v, err := strconv.ParseUint(string(trimmed), 10, 64)
	if err != nil {
		return 0, ErrSchema
	}
	return v, nil
}

func lookupNestedUint64(entries []objEntry, parentKey, childKey string) uint64 {
	parentRaw, ok := lookupEntry(entries, parentKey)
	if !ok || firstNonSpace(parentRaw) != '{' {
		return 0
	}
	parentEntries, err := decodeStrictObjectEntries(parentRaw)
	if err != nil {
		return 0
	}
	childRaw, ok := lookupEntry(parentEntries, childKey)
	if !ok {
		return 0
	}
	v, err := parseExactUint64(childRaw)
	if err != nil {
		return 0
	}
	return v
}

func minU64(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return b
}
