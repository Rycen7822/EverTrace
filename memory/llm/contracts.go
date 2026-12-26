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

	"evertrace/core/buildinfo"
	"evertrace/core/config"
	"evertrace/core/model"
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

	// WireJSONSuffix is appended only at wire-build time for openai_responses and anthropic
	// so prompt_hash stays wire-protocol-agnostic.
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

type Clock interface {
	Now() time.Time
	NowUS() int64
}

type SystemClock struct{}

func (SystemClock) Now() time.Time { return time.Now() }
func (SystemClock) NowUS() int64   { return time.Now().UnixMicro() }

type FuncClock func() time.Time

var _ Clock = FuncClock(nil)

func (f FuncClock) Now() time.Time {
	if f == nil {
		return time.Now()
	}
	return f()
}

func (f FuncClock) NowUS() int64 { return f.Now().UnixMicro() }

func resolveClock(c Clock) Clock {
	if c == nil {
		return SystemClock{}
	}
	return c
}

type Usage = model.DerivationQuotaUsage

// AdmissionFunc runs after semaphore permit acquisition and immediately before HTTP egress; an error aborts.
type AdmissionFunc func(ctx context.Context) error

type SemanticClient interface {
	DetectSessionBoundaries(ctx context.Context, in BoundaryInput, maxOut uint64, admit AdmissionFunc) (BoundaryDecision, Usage, error)
	CompressToolChunk(ctx context.Context, items []ToolPreCompressItem, admit AdmissionFunc) ([]CompressedToolItem, Usage, error)
	DeriveEpisodeSummary(ctx context.Context, in EpisodeTrajectoryInput, admit AdmissionFunc) (EpisodeSummary, Usage, error)
	ReconcileAssets(ctx context.Context, in AssetReconcileInput, maxOut uint64, admit AdmissionFunc) (AssetReconcileOutput, Usage, error)
	DistillProcedures(ctx context.Context, in ProcedureDistillInput, maxOut uint64, admit AdmissionFunc) (ProcedureDistillOutput, Usage, error)
	CleanupDeepDream(ctx context.Context, in DeepDreamCleanupInput, admit AdmissionFunc) (DeepDreamCleanupOutput, Usage, error)
	InspectDeepDreamActive(ctx context.Context, in DeepDreamActiveInput, admit AdmissionFunc) (DeepDreamActiveOutput, Usage, error)
	EvaluateDeepSearch(ctx context.Context, in DeepSearchRewriteInput, maxOut uint64, admit AdmissionFunc) (DeepSearchRewriteDecision, Usage, error)
	CooldownRemaining(endpoint string) time.Duration
	ResetCircuitForReload(endpoints ...string)
	SetMaxConcurrency(limit uint8)
}

type EmbeddingClient interface {
	EmbedBatch(ctx context.Context, texts []string) ([][]float32, error)
	Model() string
	Dimensions() uint32
	BatchSize() uint16
}

type RerankScore struct {
	Index          int
	RelevanceScore float32
}

type RerankClient interface {
	Rerank(ctx context.Context, query string, docs []string, topN uint8) ([]RerankScore, error)
	TopN() uint8
}

type DailyUsageSource interface {
	DailyLLMUsage(ctx context.Context, nowUS int64, excludeJobID string) (usage Usage, hasInFlightLeased bool, err error)
}

type QuotaLedger interface {
	CanAdmitLocked(
		ctx context.Context, src DailyUsageSource, cfg config.LlmConfig, need Usage, nowUS int64,
	) (allowed bool, hasInFlightLeased bool, err error)
	CanAdmitJobLocked(
		ctx context.Context, src DailyUsageSource, cfg config.LlmConfig, need Usage, nowUS int64, excludeJobID string,
	) (allowed bool, hasInFlightLeased bool, err error)
	ReserveDeepSearch(
		ctx context.Context, src DailyUsageSource, cfg config.LlmConfig, need Usage, reserveDeadline time.Time,
	) (*DeepSearchReservation, error)
	RecordExtraUsage(ctx context.Context, used Usage, nowUS int64) error
	ReloadDayIfNeeded(nowUS int64) error
	InteractiveUsage(nowUS int64) Usage
}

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

func validateExtraHeaders(headers map[string]string) ([]extraHeader, error) {
	if err := config.ValidateExtraHeaders(headers, "extra_headers"); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	out := make([]extraHeader, 0, len(headers))
	for name, value := range headers {
		out = append(out, extraHeader{name: name, value: value})
	}
	return out, nil
}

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
		// Refuse 3xx redirects so net/http never forwards x-api-key, Authorization, or extra_headers across origins.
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
