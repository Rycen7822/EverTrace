//go:build linux

package testkit

import (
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

func (r CapturedRequest) BodyString() string { return string(r.Body) }

type StubResponse struct {
	StatusCode int
	Headers    map[string]string
	Body       []byte
	JSON       any
}

type RerankStubScore struct {
	Index int
	Score float32
}

func OpenAIChatResponse(contentJSON string, promptTokens, completionTokens, reasoningTokens uint64) StubResponse {
	usage := map[string]any{
		"prompt_tokens":     promptTokens,
		"completion_tokens": completionTokens,
	}
	if reasoningTokens > 0 {
		usage["completion_tokens_details"] = map[string]any{"reasoning_tokens": reasoningTokens}
	}
	return StubResponse{
		StatusCode: http.StatusOK,
		Headers:    map[string]string{"Content-Type": "application/json"},
		JSON: map[string]any{
			"choices": []map[string]any{{
				"finish_reason": "stop",
				"message":       map[string]any{"role": "assistant", "content": contentJSON},
			}},
			"usage": usage,
		},
	}
}

func EmbeddingResponse(vecs [][]float32) StubResponse {
	data := make([]map[string]any, len(vecs))
	for i, vec := range vecs {
		data[i] = map[string]any{"index": i, "embedding": vec}
	}
	return StubResponse{
		StatusCode: http.StatusOK,
		Headers:    map[string]string{"Content-Type": "application/json"},
		JSON:       map[string]any{"data": data},
	}
}

func RerankCohereResponse(scores []RerankStubScore) StubResponse {
	results := make([]map[string]any, len(scores))
	for i, s := range scores {
		results[i] = map[string]any{"index": s.Index, "relevance_score": s.Score}
	}
	return StubResponse{
		StatusCode: http.StatusOK,
		Headers:    map[string]string{"Content-Type": "application/json"},
		JSON:       map[string]any{"results": results},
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

func (d *DynamicProviderStub) RequestCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.requests)
}

func (d *DynamicProviderStub) Close() {
	d.stopOnce.Do(func() {
		close(d.stopCh)
		d.server.Close()
	})
}

func (d *DynamicProviderStub) serveHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	capReq := CapturedRequest{
		Method:    r.Method,
		Path:      r.URL.Path,
		RawQuery:  r.URL.RawQuery,
		Headers:   r.Header.Clone(),
		Body:      body,
		Timestamp: time.Now().UTC(),
	}

	d.mu.Lock()
	d.requests = append(d.requests, capReq)
	h := d.handler
	d.mu.Unlock()

	if h == nil {
		writeStubResponse(w, FaultResponse(http.StatusNotImplemented, ""))
		return
	}
	writeStubResponse(w, h(capReq, d.stopCh))
}

func writeStubResponse(w http.ResponseWriter, resp StubResponse) {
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
	}

	w.WriteHeader(status)
	if len(body) > 0 {
		_, _ = w.Write(body)
	}
}
