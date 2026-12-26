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
	"strings"
	"time"

	"evertrace/core/codec"
	"evertrace/core/config"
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

type ClientOption func(*clientOptions)

type clientOptions struct {
	clock     Clock
	circuit   *CircuitBreaker
	sem       *DynamicSemaphore
	transport http.RoundTripper
	envLookup EnvLookup
}

func WithClock(c Clock) ClientOption {
	return func(o *clientOptions) { o.clock = c }
}

func WithCircuitBreaker(cb *CircuitBreaker) ClientOption {
	return func(o *clientOptions) { o.circuit = cb }
}

func WithSemaphore(sem *DynamicSemaphore) ClientOption {
	return func(o *clientOptions) { o.sem = sem }
}

func WithTransport(rt http.RoundTripper) ClientOption {
	return func(o *clientOptions) { o.transport = rt }
}

func WithEnvLookup(fn EnvLookup) ClientOption {
	return func(o *clientOptions) { o.envLookup = fn }
}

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

func (c *HTTPSemanticClient) Endpoint() string { return c.endpoint }

// CooldownRemaining defaults to this client's own endpoint when endpoint is empty.
func (c *HTTPSemanticClient) CooldownRemaining(endpoint string) time.Duration {
	if endpoint == "" {
		endpoint = c.endpoint
	}
	return c.circuit.CooldownRemaining(endpoint)
}

// ResetCircuitForReload clears the named endpoints, or the entire circuit table when none are passed.
func (c *HTTPSemanticClient) ResetCircuitForReload(endpoints ...string) {
	c.circuit.Reset(endpoints...)
}

func (c *HTTPSemanticClient) SetMaxConcurrency(limit uint8) {
	c.sem.SetLimit(limit)
}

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

// Reasoning models spend max_tokens/max_output_tokens on hidden chain-of-thought; grant headroom up to
// ProviderOutputMaxTokens so JSON responses do not truncate.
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
		// OpenAI Responses reasoning models reject temperature; store defaults to true server-side;
		// json_object mode requires a JSON instruction in instructions.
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
		// Anthropic thinking/effort requests reject temperature, authenticate via x-api-key (not Authorization),
		// and lack a json_object wire mode.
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

type wireTextBlock struct {
	Type *string `json:"type"`
	Text *string `json:"text"`
}

func extractResponseContent(proto wireProtocol, body []byte) (string, uint64, uint64, error) {
	var (
		content         string
		inputTokens     uint64
		rawOutputTokens uint64
		reasoningTokens uint64
		err             error
	)
	switch proto {
	case wireChatCompletions:
		content, inputTokens, rawOutputTokens, reasoningTokens, err = extractChatCompletions(body)
	case wireResponses:
		content, inputTokens, rawOutputTokens, reasoningTokens, err = extractResponses(body)
	case wireMessages:
		content, inputTokens, rawOutputTokens, err = extractAnthropic(body)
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
	// OpenAI completion_tokens/output_tokens include reasoning_tokens; subtract them to bill visible output.
	outputTokens := rawOutputTokens
	if reasoningTokens > 0 && reasoningTokens < rawOutputTokens {
		outputTokens = rawOutputTokens - reasoningTokens
	}
	return content, inputTokens, outputTokens, nil
}

func extractChatCompletions(body []byte) (string, uint64, uint64, uint64, error) {
	var resp struct {
		Choices *[]*struct {
			FinishReason *string `json:"finish_reason"`
			Message      *struct {
				Content   *string           `json:"content"`
				Refusal   *string           `json:"refusal"`
				ToolCalls *[]jsontext.Value `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
		Usage *struct {
			PromptTokens            *uint64        `json:"prompt_tokens"`
			CompletionTokens        *uint64        `json:"completion_tokens"`
			CompletionTokensDetails jsontext.Value `json:"completion_tokens_details"`
		} `json:"usage"`
	}
	if err := unmarshalWireStrict(body, &resp); err != nil {
		return "", 0, 0, 0, ErrSchema
	}
	if resp.Choices == nil || len(*resp.Choices) != 1 || (*resp.Choices)[0] == nil {
		return "", 0, 0, 0, ErrSchema
	}
	choice := (*resp.Choices)[0]
	if choice.FinishReason != nil && *choice.FinishReason != "stop" {
		return "", 0, 0, 0, ErrSchema
	}
	msg := choice.Message
	if msg == nil || msg.Content == nil {
		return "", 0, 0, 0, ErrSchema
	}
	if msg.Refusal != nil && *msg.Refusal != "" {
		return "", 0, 0, 0, ErrSchema
	}
	if msg.ToolCalls != nil && len(*msg.ToolCalls) > 0 {
		return "", 0, 0, 0, ErrSchema
	}
	if resp.Usage == nil || resp.Usage.PromptTokens == nil || resp.Usage.CompletionTokens == nil {
		return "", 0, 0, 0, ErrSchema
	}
	return *msg.Content, *resp.Usage.PromptTokens, *resp.Usage.CompletionTokens,
		nestedReasoningTokens(resp.Usage.CompletionTokensDetails), nil
}

func extractResponses(body []byte) (string, uint64, uint64, uint64, error) {
	var resp struct {
		Status *string        `json:"status"`
		Error  jsontext.Value `json:"error"`
		Output *[]*struct {
			Type    *string           `json:"type"`
			Role    *string           `json:"role"`
			Status  *string           `json:"status"`
			Content *[]*wireTextBlock `json:"content"`
		} `json:"output"`
		Usage *struct {
			InputTokens         *uint64        `json:"input_tokens"`
			OutputTokens        *uint64        `json:"output_tokens"`
			OutputTokensDetails jsontext.Value `json:"output_tokens_details"`
		} `json:"usage"`
	}
	if err := unmarshalWireStrict(body, &resp); err != nil {
		return "", 0, 0, 0, ErrSchema
	}
	if resp.Status == nil || *resp.Status != "completed" || resp.Output == nil {
		return "", 0, 0, 0, ErrSchema
	}
	if len(resp.Error) > 0 && !bytes.Equal(bytes.TrimSpace(resp.Error), []byte("null")) {
		return "", 0, 0, 0, ErrSchema
	}
	var sb strings.Builder
	for _, item := range *resp.Output {
		if item == nil || item.Type == nil {
			return "", 0, 0, 0, ErrSchema
		}
		switch *item.Type {
		case "reasoning":
			continue
		case "message":
			if item.Role == nil || *item.Role != "assistant" ||
				item.Status == nil || *item.Status != "completed" ||
				item.Content == nil {
				return "", 0, 0, 0, ErrSchema
			}
			if err := appendWireTextBlocks(&sb, *item.Content, "output_text", nil); err != nil {
				return "", 0, 0, 0, err
			}
		default:
			return "", 0, 0, 0, ErrSchema
		}
	}
	if resp.Usage == nil || resp.Usage.InputTokens == nil || resp.Usage.OutputTokens == nil {
		return "", 0, 0, 0, ErrSchema
	}
	return sb.String(), *resp.Usage.InputTokens, *resp.Usage.OutputTokens,
		nestedReasoningTokens(resp.Usage.OutputTokensDetails), nil
}

func extractAnthropic(body []byte) (string, uint64, uint64, error) {
	var resp struct {
		Type        *string           `json:"type"`
		Role        *string           `json:"role"`
		StopReason  *string           `json:"stop_reason"`
		StopDetails jsontext.Value    `json:"stop_details"`
		Content     *[]*wireTextBlock `json:"content"`
		Usage       *struct {
			InputTokens              *uint64 `json:"input_tokens"`
			OutputTokens             *uint64 `json:"output_tokens"`
			CacheCreationInputTokens *uint64 `json:"cache_creation_input_tokens"`
			CacheReadInputTokens     *uint64 `json:"cache_read_input_tokens"`
		} `json:"usage"`
	}
	if err := unmarshalWireStrict(body, &resp); err != nil {
		return "", 0, 0, ErrSchema
	}
	if resp.Type == nil || *resp.Type != "message" ||
		resp.Role == nil || *resp.Role != "assistant" ||
		resp.StopReason == nil || *resp.StopReason != "end_turn" ||
		resp.Content == nil {
		return "", 0, 0, ErrSchema
	}
	if len(resp.StopDetails) > 0 {
		var sd struct {
			Type *string `json:"type"`
		}
		if unmarshalWireStrict(resp.StopDetails, &sd) == nil && sd.Type != nil && *sd.Type == "refusal" {
			return "", 0, 0, ErrSchema
		}
	}
	var sb strings.Builder
	if err := appendWireTextBlocks(&sb, *resp.Content, "text", []string{"thinking", "redacted_thinking"}); err != nil {
		return "", 0, 0, err
	}
	if resp.Usage == nil || resp.Usage.InputTokens == nil || resp.Usage.OutputTokens == nil {
		return "", 0, 0, ErrSchema
	}
	inputTokens := *resp.Usage.InputTokens
	// Anthropic reports cached input tokens separately; checked-add into billable input tokens.
	for _, extra := range []*uint64{resp.Usage.CacheCreationInputTokens, resp.Usage.CacheReadInputTokens} {
		if extra != nil {
			if math.MaxUint64-inputTokens < *extra {
				return "", 0, 0, ErrSchema
			}
			inputTokens += *extra
		}
	}
	return sb.String(), inputTokens, *resp.Usage.OutputTokens, nil
}

func appendWireTextBlocks(sb *strings.Builder, blocks []*wireTextBlock, expectedType string, skipTypes []string) error {
	for _, blk := range blocks {
		if blk == nil || blk.Type == nil {
			return ErrSchema
		}
		typ := *blk.Type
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
		if typ != expectedType || blk.Text == nil {
			return ErrSchema
		}
		if sb.Len()+len(*blk.Text) > ProviderResponseMaxBytes {
			return ErrResponseOversize
		}
		sb.WriteString(*blk.Text)
	}
	return nil
}

func nestedReasoningTokens(raw jsontext.Value) uint64 {
	if len(raw) == 0 {
		return 0
	}
	var details struct {
		ReasoningTokens *uint64 `json:"reasoning_tokens"`
	}
	if unmarshalWireStrict(raw, &details) == nil && details.ReasoningTokens != nil {
		return *details.ReasoningTokens
	}
	return 0
}

func minU64(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return b
}
