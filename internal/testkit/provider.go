//go:build linux

package testkit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"evertrace/internal/codec"
)

// CapturedRequest records every incoming HTTP request received by a ProviderStub
// or DynamicProviderStub for assertions.
type CapturedRequest struct {
	Method    string
	Path      string
	RawQuery  string
	Headers   http.Header
	Body      []byte
	Timestamp time.Time
}

// Header returns the first value for header name (case-insensitive).
func (r CapturedRequest) Header(name string) string {
	return r.Headers.Get(name)
}

// BodyString returns the raw request body as a string.
func (r CapturedRequest) BodyString() string {
	return string(r.Body)
}

// BodyJSON unmarshals the captured request body into a JSON object map.
func (r CapturedRequest) BodyJSON(t testing.TB) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(r.Body, &out); err != nil {
		t.Fatalf("CapturedRequest.BodyJSON(%s %s): %v\nbody=%s", r.Method, r.Path, err, string(r.Body))
	}
	return out
}

// StubResponse specifies how a mock provider HTTP endpoint answers a request.
type StubResponse struct {
	// StatusCode defaults to 200 when zero.
	StatusCode int
	// Headers are set on the HTTP response before WriteHeader.
	Headers map[string]string
	// Body is written verbatim if non-empty (takes precedence over JSON and OversizeBytes).
	Body []byte
	// JSON is marshaled via codec.MarshalCanonical when Body is empty.
	JSON any
	// Delay sleeps (aborting early on client cancel or server Close) before responding.
	Delay time.Duration
	// Hang blocks until the client cancels/times out or the stub server closes.
	Hang bool
	// OversizeBytes, when > 0 and Body is empty, synthesizes a valid JSON payload
	// of at least OversizeBytes bytes (for testing 512 KiB / 8 MiB / 256 KiB ceilings).
	OversizeBytes int
}

// RerankStubScore pairs a document index with a relevance score for mock Rerank responses.
type RerankStubScore struct {
	Index int
	Score float32
}

// JSONResponse builds a StubResponse with status and raw JSON body.
func JSONResponse(status int, body string) StubResponse {
	return StubResponse{
		StatusCode: status,
		Headers:    map[string]string{"Content-Type": "application/json"},
		Body:       []byte(body),
	}
}

// OpenAIChatResponse builds a valid `/chat/completions` JSON response.
func OpenAIChatResponse(contentJSON string, promptTokens, completionTokens, reasoningTokens uint64) StubResponse {
	usage := map[string]any{
		"prompt_tokens":     promptTokens,
		"completion_tokens": completionTokens,
	}
	if reasoningTokens > 0 {
		usage["completion_tokens_details"] = map[string]any{
			"reasoning_tokens": reasoningTokens,
		}
	}
	return StubResponse{
		StatusCode: http.StatusOK,
		Headers:    map[string]string{"Content-Type": "application/json"},
		JSON: map[string]any{
			"choices": []map[string]any{
				{
					"finish_reason": "stop",
					"message": map[string]any{
						"role":    "assistant",
						"content": contentJSON,
					},
				},
			},
			"usage": usage,
		},
	}
}

// OpenAIResponsesResponse builds a valid `/responses` JSON response.
func OpenAIResponsesResponse(contentJSON string, inputTokens, outputTokens, reasoningTokens uint64) StubResponse {
	usage := map[string]any{
		"input_tokens":  inputTokens,
		"output_tokens": outputTokens,
	}
	if reasoningTokens > 0 {
		usage["output_tokens_details"] = map[string]any{
			"reasoning_tokens": reasoningTokens,
		}
	}
	return StubResponse{
		StatusCode: http.StatusOK,
		Headers:    map[string]string{"Content-Type": "application/json"},
		JSON: map[string]any{
			"status": "completed",
			"output": []map[string]any{
				{
					"type":   "message",
					"role":   "assistant",
					"status": "completed",
					"content": []map[string]any{
						{"type": "output_text", "text": contentJSON},
					},
				},
			},
			"usage": usage,
		},
	}
}

// AnthropicMessagesResponse builds a valid Anthropic `/messages` JSON response.
func AnthropicMessagesResponse(contentJSON string, inputTokens, outputTokens, cacheCreation, cacheRead uint64) StubResponse {
	usage := map[string]any{
		"input_tokens":  inputTokens,
		"output_tokens": outputTokens,
	}
	if cacheCreation > 0 {
		usage["cache_creation_input_tokens"] = cacheCreation
	}
	if cacheRead > 0 {
		usage["cache_read_input_tokens"] = cacheRead
	}
	return StubResponse{
		StatusCode: http.StatusOK,
		Headers:    map[string]string{"Content-Type": "application/json"},
		JSON: map[string]any{
			"type":        "message",
			"role":        "assistant",
			"stop_reason": "end_turn",
			"content": []map[string]any{
				{"type": "text", "text": contentJSON},
			},
			"usage": usage,
		},
	}
}

// EmbeddingResponse builds an OpenAI-compatible `/embeddings` JSON response.
func EmbeddingResponse(vecs [][]float32) StubResponse {
	data := make([]map[string]any, len(vecs))
	for i, vec := range vecs {
		data[i] = map[string]any{
			"index":     i,
			"embedding": vec,
		}
	}
	return StubResponse{
		StatusCode: http.StatusOK,
		Headers:    map[string]string{"Content-Type": "application/json"},
		JSON: map[string]any{
			"data": data,
		},
	}
}

// RerankCohereResponse builds a Cohere/Jina schema `/rerank` response
// (`results[].relevance_score`).
func RerankCohereResponse(scores []RerankStubScore) StubResponse {
	results := make([]map[string]any, len(scores))
	for i, s := range scores {
		results[i] = map[string]any{
			"index":           s.Index,
			"relevance_score": s.Score,
		}
	}
	return StubResponse{
		StatusCode: http.StatusOK,
		Headers:    map[string]string{"Content-Type": "application/json"},
		JSON: map[string]any{
			"results": results,
		},
	}
}

// RerankTEIResponse builds a TEI/vLLM schema `/rerank` response (`data[].score`).
func RerankTEIResponse(scores []RerankStubScore) StubResponse {
	data := make([]map[string]any, len(scores))
	for i, s := range scores {
		data[i] = map[string]any{
			"index": s.Index,
			"score": s.Score,
		}
	}
	return StubResponse{
		StatusCode: http.StatusOK,
		Headers:    map[string]string{"Content-Type": "application/json"},
		JSON: map[string]any{
			"data": data,
		},
	}
}

// FaultResponse builds an HTTP error response (e.g. 401, 402, 403, 429, 503)
// with an optional Retry-After header.
func FaultResponse(status int, retryAfter string) StubResponse {
	headers := map[string]string{"Content-Type": "application/json"}
	if retryAfter != "" {
		headers["Retry-After"] = retryAfter
	}
	return StubResponse{
		StatusCode: status,
		Headers:    headers,
		Body:       []byte(fmt.Sprintf(`{"error":{"status":%d,"message":"injected fault"}}`, status)),
	}
}

// RedirectResponse builds a 3xx redirect response (to verify CheckRedirect rejection).
func RedirectResponse(status int, location string) StubResponse {
	if status == 0 {
		status = http.StatusFound
	}
	return StubResponse{
		StatusCode: status,
		Headers: map[string]string{
			"Location": location,
		},
		Body: []byte(`{"redirect":true}`),
	}
}

// HangingResponse blocks until the client times out/cancels or the stub closes.
func HangingResponse() StubResponse {
	return StubResponse{Hang: true}
}

// SlowResponse wraps resp with a context-aware Delay before writing the response.
func SlowResponse(delay time.Duration, resp StubResponse) StubResponse {
	resp.Delay = delay
	return resp
}

// OversizedResponse synthesizes a JSON response payload of at least sizeBytes bytes.
func OversizedResponse(sizeBytes int) StubResponse {
	return StubResponse{
		StatusCode:    http.StatusOK,
		Headers:       map[string]string{"Content-Type": "application/json"},
		OversizeBytes: sizeBytes,
	}
}

// ProviderStub is a deterministic FIFO-queued mock HTTP server for LLM,
// Embedding, and Rerank endpoints with full request capture and hang-safe Close.
type ProviderStub struct {
	server *httptest.Server

	stopOnce sync.Once
	stopCh   chan struct{}

	mu       sync.Mutex
	queue    []StubResponse
	fallback *StubResponse
	requests []CapturedRequest
}

// NewProviderStub starts a local httptest.Server preloaded with responses and
// automatically closes it cleanly on t.Cleanup (unblocking any hanging handlers).
func NewProviderStub(t testing.TB, responses ...StubResponse) *ProviderStub {
	t.Helper()
	ps := &ProviderStub{
		stopCh: make(chan struct{}),
		queue:  append([]StubResponse(nil), responses...),
	}
	ps.server = httptest.NewServer(http.HandlerFunc(ps.serveHTTP))
	t.Cleanup(ps.Close)
	return ps
}

// URL returns the server root URL (e.g. `http://127.0.0.1:43210`).
func (p *ProviderStub) URL() string { return p.server.URL }

// BaseURL returns `p.URL() + suffix` (e.g. `p.BaseURL("/v1")`).
func (p *ProviderStub) BaseURL(suffix string) string {
	if suffix == "" {
		return p.server.URL
	}
	if !strings.HasPrefix(suffix, "/") {
		suffix = "/" + suffix
	}
	return p.server.URL + suffix
}

// Close unblocks any in-flight hanging/slow requests and shuts down httptest.Server.
func (p *ProviderStub) Close() {
	p.stopOnce.Do(func() {
		close(p.stopCh)
		p.server.Close()
	})
}

// Enqueue appends scripted responses to the FIFO queue.
func (p *ProviderStub) Enqueue(responses ...StubResponse) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.queue = append(p.queue, responses...)
}

// SetFallback configures a fallback response used whenever the FIFO queue is empty.
func (p *ProviderStub) SetFallback(resp StubResponse) {
	p.mu.Lock()
	defer p.mu.Unlock()
	cp := resp
	p.fallback = &cp
}

// Requests returns a snapshot copy of all captured requests.
func (p *ProviderStub) Requests() []CapturedRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]CapturedRequest, len(p.requests))
	copy(out, p.requests)
	return out
}

// RequestCount returns the total number of requests received.
func (p *ProviderStub) RequestCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.requests)
}

// LastRequest returns the most recently captured request.
func (p *ProviderStub) LastRequest() (CapturedRequest, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.requests) == 0 {
		return CapturedRequest{}, false
	}
	return p.requests[len(p.requests)-1], true
}

// Reset clears captured requests and queued responses.
func (p *ProviderStub) Reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.queue = nil
	p.requests = nil
}

func (p *ProviderStub) serveHTTP(w http.ResponseWriter, r *http.Request) {
	capReq := captureHTTPRequest(r)

	p.mu.Lock()
	p.requests = append(p.requests, capReq)
	var resp StubResponse
	if len(p.queue) > 0 {
		resp = p.queue[0]
		p.queue = p.queue[1:]
	} else if p.fallback != nil {
		resp = *p.fallback
	} else {
		resp = StubResponse{
			StatusCode: http.StatusInternalServerError,
			Headers:    map[string]string{"Content-Type": "application/json"},
			Body:       []byte(`{"error":"provider stub queue exhausted"}`),
		}
	}
	p.mu.Unlock()

	writeStubResponse(w, r, resp, p.stopCh)
}

// DynamicProviderHandler computes a StubResponse dynamically for each captured
// request. stop is closed when the stub shuts down so handlers can unblock.
type DynamicProviderHandler func(req CapturedRequest, stop <-chan struct{}) StubResponse

// DynamicProviderStub is a callback-driven mock HTTP server for complex routing,
// path-based LLM + Embedding + Rerank multiplexing, and dynamic fault injection.
type DynamicProviderStub struct {
	server *httptest.Server

	stopOnce sync.Once
	stopCh   chan struct{}

	mu       sync.Mutex
	handler  DynamicProviderHandler
	requests []CapturedRequest
}

// NewDynamicProviderStub starts a local httptest.Server backed by handler and
// registers hang-safe Close on t.Cleanup.
func NewDynamicProviderStub(t testing.TB, handler DynamicProviderHandler) *DynamicProviderStub {
	t.Helper()
	ds := &DynamicProviderStub{
		stopCh:  make(chan struct{}),
		handler: handler,
	}
	ds.server = httptest.NewServer(http.HandlerFunc(ds.serveHTTP))
	t.Cleanup(ds.Close)
	return ds
}

// URL returns the server root URL.
func (d *DynamicProviderStub) URL() string { return d.server.URL }

// BaseURL returns `d.URL() + suffix`.
func (d *DynamicProviderStub) BaseURL(suffix string) string {
	if suffix == "" {
		return d.server.URL
	}
	if !strings.HasPrefix(suffix, "/") {
		suffix = "/" + suffix
	}
	return d.server.URL + suffix
}

// SetHandler swaps the dynamic request handler safely under a mutex.
func (d *DynamicProviderStub) SetHandler(handler DynamicProviderHandler) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.handler = handler
}

// Requests returns a snapshot copy of all captured requests.
func (d *DynamicProviderStub) Requests() []CapturedRequest {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]CapturedRequest, len(d.requests))
	copy(out, d.requests)
	return out
}

// RequestCount returns the total number of requests received.
func (d *DynamicProviderStub) RequestCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.requests)
}

// Reset clears captured requests.
func (d *DynamicProviderStub) Reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.requests = nil
}

// Close unblocks any in-flight hanging/slow requests and shuts down httptest.Server.
func (d *DynamicProviderStub) Close() {
	d.stopOnce.Do(func() {
		close(d.stopCh)
		d.server.Close()
	})
}

func (d *DynamicProviderStub) serveHTTP(w http.ResponseWriter, r *http.Request) {
	capReq := captureHTTPRequest(r)

	d.mu.Lock()
	d.requests = append(d.requests, capReq)
	h := d.handler
	d.mu.Unlock()

	if h == nil {
		writeStubResponse(w, r, FaultResponse(http.StatusNotImplemented, ""), d.stopCh)
		return
	}
	resp := h(capReq, d.stopCh)
	writeStubResponse(w, r, resp, d.stopCh)
}

func captureHTTPRequest(r *http.Request) CapturedRequest {
	body, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	return CapturedRequest{
		Method:    r.Method,
		Path:      r.URL.Path,
		RawQuery:  r.URL.RawQuery,
		Headers:   r.Header.Clone(),
		Body:      body,
		Timestamp: time.Now().UTC(),
	}
}

func writeStubResponse(w http.ResponseWriter, r *http.Request, resp StubResponse, stopCh <-chan struct{}) {
	if resp.Hang {
		select {
		case <-r.Context().Done():
			return
		case <-stopCh:
			return
		}
	}
	if resp.Delay > 0 {
		timer := time.NewTimer(resp.Delay)
		select {
		case <-timer.C:
		case <-r.Context().Done():
			timer.Stop()
			return
		case <-stopCh:
			timer.Stop()
			return
		}
	}

	status := resp.StatusCode
	if status == 0 {
		status = http.StatusOK
	}
	hasCT := false
	for k, v := range resp.Headers {
		if strings.EqualFold(k, "Content-Type") {
			hasCT = true
		}
		w.Header().Set(k, v)
	}
	if !hasCT {
		w.Header().Set("Content-Type", "application/json")
	}

	var body []byte
	switch {
	case len(resp.Body) > 0:
		body = resp.Body
	case resp.JSON != nil:
		var err error
		body, err = codec.MarshalCanonical(resp.JSON)
		if err != nil {
			status = http.StatusInternalServerError
			body = []byte(`{"error":"stub marshal failed"}`)
		}
	case resp.OversizeBytes > 0:
		prefix := []byte(`{"pad":"`)
		suffix := []byte(`"}`)
		padLen := resp.OversizeBytes - len(prefix) - len(suffix)
		if padLen < 1 {
			padLen = 1
		}
		var b bytes.Buffer
		b.Grow(len(prefix) + padLen + len(suffix))
		b.Write(prefix)
		b.Write(bytes.Repeat([]byte("x"), padLen))
		b.Write(suffix)
		body = b.Bytes()
	}

	w.WriteHeader(status)
	if len(body) > 0 {
		_, _ = w.Write(body)
	}
}
