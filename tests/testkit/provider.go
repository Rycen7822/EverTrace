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

	"evertrace/core/codec"
)

type CapturedRequest struct {
	Method    string
	Path      string
	RawQuery  string
	Headers   http.Header
	Body      []byte
	Timestamp time.Time
}

func (r CapturedRequest) Header(name string) string {
	return r.Headers.Get(name)
}

func (r CapturedRequest) BodyString() string {
	return string(r.Body)
}

func (r CapturedRequest) BodyJSON(t testing.TB) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(r.Body, &out); err != nil {
		t.Fatalf("CapturedRequest.BodyJSON(%s %s): %v\nbody=%s", r.Method, r.Path, err, string(r.Body))
	}
	return out
}

type StubResponse struct {
	StatusCode    int
	Headers       map[string]string
	Body          []byte
	JSON          any
	Delay         time.Duration
	Hang          bool
	OversizeBytes int
}

type RerankStubScore struct {
	Index int
	Score float32
}

func JSONResponse(status int, body string) StubResponse {
	return StubResponse{
		StatusCode: status,
		Headers:    map[string]string{"Content-Type": "application/json"},
		Body:       []byte(body),
	}
}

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

func HangingResponse() StubResponse {
	return StubResponse{Hang: true}
}

func SlowResponse(delay time.Duration, resp StubResponse) StubResponse {
	resp.Delay = delay
	return resp
}

type ProviderStub struct {
	*DynamicProviderStub

	mu       sync.Mutex
	queue    []StubResponse
	fallback *StubResponse
}

func NewProviderStub(t testing.TB, responses ...StubResponse) *ProviderStub {
	t.Helper()
	ps := &ProviderStub{
		queue: append([]StubResponse(nil), responses...),
	}
	ps.DynamicProviderStub = NewDynamicProviderStub(t, ps.nextResponse)
	return ps
}

func (p *ProviderStub) Enqueue(responses ...StubResponse) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.queue = append(p.queue, responses...)
}

func (p *ProviderStub) SetFallback(resp StubResponse) {
	p.mu.Lock()
	defer p.mu.Unlock()
	cp := resp
	p.fallback = &cp
}

func (p *ProviderStub) Reset() {
	p.mu.Lock()
	p.queue = nil
	p.mu.Unlock()
	p.DynamicProviderStub.Reset()
}

func (p *ProviderStub) nextResponse(_ CapturedRequest, _ <-chan struct{}) StubResponse {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.queue) > 0 {
		resp := p.queue[0]
		p.queue = p.queue[1:]
		return resp
	}
	if p.fallback != nil {
		return *p.fallback
	}
	return StubResponse{
		StatusCode: http.StatusInternalServerError,
		Headers:    map[string]string{"Content-Type": "application/json"},
		Body:       []byte(`{"error":"provider stub queue exhausted"}`),
	}
}

type DynamicProviderHandler func(req CapturedRequest, stop <-chan struct{}) StubResponse

type DynamicProviderStub struct {
	server *httptest.Server

	stopOnce sync.Once
	stopCh   chan struct{}

	mu       sync.Mutex
	handler  DynamicProviderHandler
	requests []CapturedRequest
}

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

func (d *DynamicProviderStub) URL() string { return d.server.URL }

func (d *DynamicProviderStub) BaseURL(suffix string) string {
	if suffix == "" {
		return d.server.URL
	}
	if !strings.HasPrefix(suffix, "/") {
		suffix = "/" + suffix
	}
	return d.server.URL + suffix
}

func (d *DynamicProviderStub) SetHandler(handler DynamicProviderHandler) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.handler = handler
}

func (d *DynamicProviderStub) Requests() []CapturedRequest {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]CapturedRequest, len(d.requests))
	copy(out, d.requests)
	return out
}

func (d *DynamicProviderStub) RequestCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.requests)
}

func (d *DynamicProviderStub) LastRequest() (CapturedRequest, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.requests) == 0 {
		return CapturedRequest{}, false
	}
	return d.requests[len(d.requests)-1], true
}

func (d *DynamicProviderStub) Reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.requests = nil
}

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
