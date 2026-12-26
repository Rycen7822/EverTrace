package llm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"evertrace/internal/buildinfo"
	"evertrace/internal/config"
	"evertrace/internal/model"
)

const (
	ProviderRequestMaxBytes   = 512 * 1024
	ProviderResponseMaxBytes  = 512 * 1024
	EmbeddingRequestMaxBytes  = 512 * 1024
	EmbeddingResponseMaxBytes = 8 * 1024 * 1024
	RerankRequestMaxBytes     = 256 * 1024
	RerankResponseMaxBytes    = 256 * 1024

	ProviderOutputMaxTokens     uint64 = 16_384
	SingleHopSchemaVersion      uint32 = 2
	DeepSearchMaxRewrites              = 3
	DeepSearchRewriteMaxBytes          = 256
	DeepSearchSnippetMaxBytes          = 512
	DeepSearchMaxOutputTokens   uint64 = 512
	SynthesisJobMaxInputTokens  uint64 = 100_000
	SynthesisJobMaxOutputTokens uint64 = 8_192

	UTCDayUS int64 = 86_400_000_000

	AnthropicVersion = "2023-06-01"

	// WireJSONSuffix is appended ONLY at wire request-build time for
	// openai_responses (instructions) and anthropic (system), NEVER for
	// openai_compatible and NEVER inside prompt_hash.
	WireJSONSuffix = "\nReturn only a JSON object, without Markdown fences."

	DefaultSemaphoreConcurrency uint8 = 4
)

var (
	ErrDisabled         = errors.New("llm: provider is disabled")
	ErrMissingSecret    = errors.New("llm: provider credential is unavailable")
	ErrRequestOversize  = errors.New("llm: request exceeds byte or token budget")
	ErrResponseOversize = errors.New("llm: response exceeds byte bound")
	ErrTimeout          = errors.New("llm: request timed out")
	ErrTransport        = errors.New("llm: transport failed or circuit open")
	ErrNonSuccess       = errors.New("llm: provider returned non-success HTTP status")
	ErrSchema           = errors.New("llm: provider response schema is invalid")
	ErrInvalidConfig    = errors.New("llm: invalid provider configuration")
	ErrBudgetExhausted  = errors.New("llm: daily quota budget exhausted")
)

// Clock abstracts wall time for deterministic circuit-breaker, quota, and retry tests.
type Clock interface {
	Now() time.Time
	NowUS() int64
}

// SystemClock implements Clock using time.Now().
type SystemClock struct{}

func (SystemClock) Now() time.Time { return time.Now() }
func (SystemClock) NowUS() int64   { return time.Now().UnixMicro() }

func resolveClock(c Clock) Clock {
	if c == nil {
		return SystemClock{}
	}
	return c
}

// Usage records token, call, and wall-time consumption for LLM operations.
type Usage struct {
	InputTokens  uint64 `json:"input_tokens"`
	OutputTokens uint64 `json:"output_tokens"`
	Calls        uint32 `json:"calls"`
	WallTimeUS   uint64 `json:"wall_time_us"`
}

func (u Usage) IsZero() bool {
	return u.InputTokens == 0 && u.OutputTokens == 0 && u.Calls == 0 && u.WallTimeUS == 0
}

func (u Usage) ToDerivationQuotaUsage() model.DerivationQuotaUsage {
	return model.DerivationQuotaUsage{
		InputTokens:  u.InputTokens,
		OutputTokens: u.OutputTokens,
		Calls:        u.Calls,
		WallTimeUS:   u.WallTimeUS,
	}
}

func UsageFromDerivationQuota(u model.DerivationQuotaUsage) Usage {
	return Usage{
		InputTokens:  u.InputTokens,
		OutputTokens: u.OutputTokens,
		Calls:        u.Calls,
		WallTimeUS:   u.WallTimeUS,
	}
}

// AdmissionFunc runs after acquiring a DynamicSemaphore permit and immediately
// before sending an outbound HTTP request, preventing stale/deleted targets
// from causing network egress or charging Deep Search quota before dispatch.
type AdmissionFunc func(ctx context.Context) error

// SemanticClient is the unified LLM gateway supporting all 3 wire protocols
// (openai_compatible, openai_responses, anthropic), bounded I/O, lenient JSON
// normalization, per-endpoint circuit breaking, and dynamic concurrency.
type SemanticClient interface {
	DetectSessionBoundaries(ctx context.Context, in BoundaryInput, maxOut uint64, admit AdmissionFunc) (BoundaryDecision, Usage, error)
	CompressToolChunk(ctx context.Context, items []ToolPreCompressItem, admit AdmissionFunc) ([]CompressedToolItem, Usage, error)
	DeriveEpisodeSummary(ctx context.Context, in EpisodeTrajectoryInput, admit AdmissionFunc) (EpisodeSummary, Usage, error)
	ExtractAssets(ctx context.Context, in AssetExtractionInput, maxOut uint64, admit AdmissionFunc) (AssetExtractionOutput, Usage, error)
	ReconcileAssets(ctx context.Context, in AssetReconcileInput, maxOut uint64, admit AdmissionFunc) (AssetReconcileOutput, Usage, error)
	DistillProcedures(ctx context.Context, in ProcedureDistillInput, maxOut uint64, admit AdmissionFunc) (ProcedureDistillOutput, Usage, error)
	CleanupDeepDream(ctx context.Context, in DeepDreamCleanupInput, admit AdmissionFunc) (DeepDreamCleanupOutput, Usage, error)
	InspectDeepDreamActive(ctx context.Context, in DeepDreamActiveInput, admit AdmissionFunc) (DeepDreamActiveOutput, Usage, error)
	EvaluateDeepSearch(ctx context.Context, in DeepSearchRewriteInput, maxOut uint64, admit AdmissionFunc) (DeepSearchRewriteDecision, Usage, error)
	CooldownRemaining(endpoint string) time.Duration
	ResetCircuitForReload(endpoints ...string)
	SetMaxConcurrency(limit uint8)
}

// EmbeddingClient embeds batches of text against remote or keyless local endpoints.
type EmbeddingClient interface {
	EmbedBatch(ctx context.Context, texts []string) ([][]float32, error)
	Model() string
	Dimensions() uint32
	BatchSize() uint16
}

// RerankScore represents a single reranked document index and score.
type RerankScore struct {
	Index          int
	RelevanceScore float32
}

// RerankClient reranks candidate documents against remote or keyless local endpoints.
type RerankClient interface {
	Rerank(ctx context.Context, query string, docs []string, topN uint8) ([]RerankScore, error)
	TopN() uint8
}

// DailyUsageSource reads committed derivation_runs usage and unsettled LLM job
// reservations for the UTC day containing nowUS.
type DailyUsageSource interface {
	DailyLLMUsage(ctx context.Context, nowUS int64, excludeJobID string) (usage Usage, hasInFlightLeased bool, err error)
}

// QuotaLedger coordinates the SQLite main ledger and atomic 0600 sidecar ledger
// (runtime/interactive_llm_daily_usage.json) under one UTC daily budget.
type QuotaLedger interface {
	CanAdmitLocked(ctx context.Context, src DailyUsageSource, cfg config.LlmConfig, need Usage, nowUS int64) (allowed bool, hasInFlightLeased bool, err error)
	CanAdmitJobLocked(ctx context.Context, src DailyUsageSource, cfg config.LlmConfig, need Usage, nowUS int64, excludeJobID string) (allowed bool, hasInFlightLeased bool, err error)
	ReserveDeepSearch(ctx context.Context, src DailyUsageSource, cfg config.LlmConfig, need Usage, reserveDeadline time.Time) (*DeepSearchReservation, error)
	RecordExtraUsage(ctx context.Context, used Usage, nowUS int64) error
	ReloadDayIfNeeded(nowUS int64) error
	InteractiveUsage(nowUS int64) Usage
}

// EnvLookup resolves an environment variable name to its value.
type EnvLookup func(key string) (string, bool)

func resolveEnvLookup(fn EnvLookup) EnvLookup {
	if fn == nil {
		return os.LookupEnv
	}
	return fn
}

type extraHeader struct {
	name  string
	value string
}

// validateExtraHeaders enforces EverTrace's strict extra_headers policy:
// max 16 headers, key <= 64 RFC token bytes (case-insensitive unique), value
// <= 256 trimmed printable ASCII bytes, and forbids all 11 protected headers.
func validateExtraHeaders(headers map[string]string) ([]extraHeader, error) {
	if len(headers) > 16 {
		return nil, fmt.Errorf("%w: extra_headers exceeds max 16", ErrInvalidConfig)
	}
	seen := make(map[string]struct{}, len(headers))
	out := make([]extraHeader, 0, len(headers))
	for name, value := range headers {
		if len(name) == 0 || len(name) > 64 || !allHTTPHeaderTokens(name) {
			return nil, fmt.Errorf("%w: invalid extra header name %q", ErrInvalidConfig, name)
		}
		if len(value) == 0 || len(value) > 256 || strings.TrimSpace(value) != value || !allPrintableASCII(value) {
			return nil, fmt.Errorf("%w: invalid extra header value for %q", ErrInvalidConfig, name)
		}
		lower := strings.ToLower(name)
		if isForbiddenExtraHeader(lower) {
			return nil, fmt.Errorf("%w: forbidden extra header %q", ErrInvalidConfig, name)
		}
		if _, dup := seen[lower]; dup {
			return nil, fmt.Errorf("%w: duplicate extra header %q", ErrInvalidConfig, name)
		}
		seen[lower] = struct{}{}
		out = append(out, extraHeader{name: name, value: value})
	}
	return out, nil
}

func isForbiddenExtraHeader(lower string) bool {
	switch lower {
	case "authorization",
		"proxy-authorization",
		"x-api-key",
		"api-key",
		"cookie",
		"host",
		"content-type",
		"content-length",
		"transfer-encoding",
		"connection",
		"anthropic-version":
		return true
	default:
		return false
	}
}

func allHTTPHeaderTokens(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') {
			continue
		}
		switch b {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		default:
			return false
		}
	}
	return true
}

func allPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7E {
			return false
		}
	}
	return true
}

// AppendEndpointSuffix appends suffix (e.g. "/embeddings" or "/rerank") to baseURL
// unless the trimmed baseURL already ends with suffix.
func AppendEndpointSuffix(baseURL, suffix string) string {
	trimmed := strings.TrimRight(baseURL, "/")
	if strings.HasSuffix(trimmed, suffix) {
		return trimmed
	}
	return trimmed + suffix
}

func buildHTTPClient(timeout time.Duration, transport http.RoundTripper) *http.Client {
	connectTimeout := timeout
	if connectTimeout <= 0 || connectTimeout > 30*time.Second {
		connectTimeout = 30 * time.Second
	}
	if transport == nil {
		dialer := &net.Dialer{
			Timeout:   connectTimeout,
			KeepAlive: 30 * time.Second,
		}
		transport = &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           dialer.DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          32,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   connectTimeout,
			ExpectContinueTimeout: 1 * time.Second,
		}
	}
	return &http.Client{
		Transport: transport,
		// Authentication headers MUST NEVER follow 3xx redirects to another origin.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func readBoundedBody(ctx context.Context, resp *http.Response, maxBytes int) ([]byte, error) {
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, ErrNonSuccess
	}
	if resp.ContentLength > int64(maxBytes) {
		return nil, ErrResponseOversize
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxBytes)+1))
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, ErrTimeout
		}
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: %v", ErrTransport, err)
	}
	if len(data) > maxBytes {
		return nil, ErrResponseOversize
	}
	return data, nil
}

func drainAndClose(body io.ReadCloser) {
	if body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(body, 64*1024))
	_ = body.Close()
}

func applyCommonHeaders(req *http.Request, extras []extraHeader) {
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", buildinfo.UserAgent())
	for _, h := range extras {
		req.Header.Set(h.name, h.value)
	}
}
