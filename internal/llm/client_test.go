package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/internal/config"
)

func testEnv(kv map[string]string) EnvLookup {
	return func(k string) (string, bool) {
		v, ok := kv[k]
		return v, ok
	}
}

func mustTestBaseURL(t *testing.T, raw string) config.ValidatedBaseUrl {
	t.Helper()
	u, err := config.ParseBaseURL(raw)
	if err != nil {
		t.Fatalf("ParseBaseURL(%q): %v", raw, err)
	}
	return u
}

func mustTestDur(t *testing.T, s string) config.DurationValue {
	t.Helper()
	d, err := config.ParseDuration(s)
	if err != nil {
		t.Fatalf("ParseDuration(%q): %v", s, err)
	}
	return d
}

func TestLLMWireProtocolsAndSecurity(t *testing.T) {
	t.Parallel()

	t.Run("openai_compatible_wire_reasoning_exclusion_truncation_and_extra_headers", func(t *testing.T) {
		var sawAuth, sawExtra, sawUA string
		var sawBody map[string]any
		var mode atomic.Int32

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/chat/completions" {
				t.Errorf("unexpected path %s", r.URL.Path)
			}
			sawAuth = r.Header.Get("Authorization")
			sawExtra = r.Header.Get("X-Session-Id")
			sawUA = r.Header.Get("User-Agent")
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &sawBody)

			w.Header().Set("Content-Type", "application/json")
			switch mode.Load() {
			case 0:
				// Normal + reasoning_tokens exclusion (12000 - 10800 = 1200).
				_, _ = w.Write([]byte(`{
					"choices": [{
						"finish_reason": "stop",
						"message": {
							"role": "assistant",
							"content": "{\"approach\":\"1. Tested\",\"key_insight\":\"Works\",\"outcome_score\":90,\"completeness\":\"complete\",\"atoms\":[]}"
						}
					}],
					"usage": {
						"prompt_tokens": 500,
						"completion_tokens": 12000,
						"completion_tokens_details": {"reasoning_tokens": 10800}
					}
				}`))
			case 1:
				// Truncated finish_reason="length" -> ErrSchema.
				_, _ = w.Write([]byte(`{
					"choices": [{
						"finish_reason": "length",
						"message": {"role": "assistant", "content": "{\"completeness\":\"complete\"}"}
					}],
					"usage": {"prompt_tokens": 10, "completion_tokens": 10}
				}`))
			}
		}))
		defer srv.Close()

		effort := config.ReasoningEffortHigh
		cfg := config.DefaultConfig().Llm
		cfg.Provider = "openai_compatible"
		cfg.BaseURL = mustTestBaseURL(t, srv.URL+"/v1")
		cfg.Model = "gpt-5-mini"
		cfg.ReasoningEffort = &effort
		cfg.ExtraHeaders = map[string]string{"x-session-id": "sess-42"}
		cfg.APIKeyEnv = "TEST_KEY"

		client, err := NewSemanticClient(cfg, WithEnvLookup(testEnv(map[string]string{"TEST_KEY": "sk-secret"})))
		if err != nil {
			t.Fatalf("NewSemanticClient: %v", err)
		}

		in := EpisodeTrajectoryInput{
			ConversationStartTime: FormatPromptTimestamp(1_796_469_600_000_000),
			Messages: []EpisodeTrajectoryItem{
				{Idx: 0, Role: "user", Timestamp: FormatPromptTimestamp(1_796_469_600_000_000), Text: "Check tests"},
			},
		}
		summary, usage, err := client.DeriveEpisodeSummary(context.Background(), in, nil)
		if err != nil {
			t.Fatalf("DeriveEpisodeSummary: %v", err)
		}
		if sawAuth != "Bearer sk-secret" || sawExtra != "sess-42" || !strings.HasPrefix(sawUA, "evertrace/") {
			t.Fatalf("unexpected headers: auth=%q extra=%q ua=%q", sawAuth, sawExtra, sawUA)
		}
		if sawBody["temperature"] != float64(0) || sawBody["reasoning_effort"] != "high" {
			t.Fatalf("unexpected request fields: %+v", sawBody)
		}
		if sawBody["max_tokens"] != float64(ProviderOutputMaxTokens) {
			t.Fatalf("expected 16384 ceiling for DeriveEpisodeSummary, got %v", sawBody["max_tokens"])
		}
		msgs := sawBody["messages"].([]any)
		sysContent := msgs[0].(map[string]any)["content"].(string)
		userContent := msgs[1].(map[string]any)["content"].(string)
		if sysContent != PromptEpisodeSummary || strings.Contains(sysContent, WireJSONSuffix) {
			t.Fatalf("openai_compatible system prompt must be verbatim without WireJSONSuffix")
		}
		// User content must be raw compact JSON (zero prose wrapper).
		if !strings.HasPrefix(userContent, "{") || !strings.HasSuffix(userContent, "}") {
			t.Fatalf("expected raw compact JSON user content, got %q", userContent)
		}
		if usage.InputTokens != 500 || usage.OutputTokens != 1200 || usage.Calls != 1 {
			t.Fatalf("unexpected usage (reasoning tokens must be excluded): %+v", usage)
		}
		if summary.OutcomeScore == nil || *summary.OutcomeScore != 90 {
			t.Fatalf("unexpected summary: %+v", summary)
		}

		// Verify truncated choice (finish_reason="length") rejected as ErrSchema.
		mode.Store(1)
		if _, _, err := client.DeriveEpisodeSummary(context.Background(), in, nil); !errors.Is(err, ErrSchema) {
			t.Fatalf("expected ErrSchema on finish_reason=length, got %v", err)
		}
	})

	t.Run("openai_responses_no_temperature_store_false_suffix_reasoning_and_refusal", func(t *testing.T) {
		var sawBody map[string]any
		var mode atomic.Int32

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/responses" {
				t.Errorf("unexpected path %s", r.URL.Path)
			}
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &sawBody)
			w.Header().Set("Content-Type", "application/json")
			switch mode.Load() {
			case 0:
				// Skips reasoning item, joins output_text blocks, excludes reasoning_tokens.
				_, _ = w.Write([]byte(`{
					"status": "completed",
					"error": null,
					"output": [
						{"type": "reasoning", "summary": []},
						{
							"type": "message",
							"role": "assistant",
							"status": "completed",
							"content": [
								{"type": "output_text", "text": "{\"segments\":[{\"end_msg_idx\":1,\"phase_kind\":\"verify\","},
								{"type": "output_text", "text": "\"phase_label\":\"Verify\",\"local_goal\":\"Check\"}],\"tail_start_msg_idx\":1}"}
							]
						}
					],
					"usage": {
						"input_tokens": 300,
						"output_tokens": 500,
						"output_tokens_details": {"reasoning_tokens": 420}
					}
				}`))
			case 1:
				// Refusal -> ErrSchema.
				_, _ = w.Write([]byte(`{
					"status": "completed",
					"error": null,
					"output": [{"type":"message","role":"assistant","status":"completed","content":[{"type":"refusal","refusal":"no"}]}],
					"usage": {"input_tokens": 10, "output_tokens": 10}
				}`))
			case 2:
				// Incomplete -> ErrSchema.
				_, _ = w.Write([]byte(`{
					"status": "incomplete",
					"error": null,
					"output": [],
					"usage": {"input_tokens": 10, "output_tokens": 10}
				}`))
			}
		}))
		defer srv.Close()

		effort := config.ReasoningEffortMedium
		cfg := config.DefaultConfig().Llm
		cfg.Provider = "openai_responses"
		cfg.BaseURL = mustTestBaseURL(t, srv.URL+"/v1")
		cfg.ReasoningEffort = &effort
		cfg.APIKeyEnv = "TEST_KEY"

		client, err := NewSemanticClient(cfg, WithEnvLookup(testEnv(map[string]string{"TEST_KEY": "sk-resp"})))
		if err != nil {
			t.Fatalf("NewSemanticClient: %v", err)
		}

		in := BoundaryInput{
			SessionID: "s1",
			IsFinal:   true,
			Messages:  []BoundaryMessageInput{{Idx: 0, Role: "user", Timestamp: FormatPromptTimestamp(0), Text: "Run test"}},
		}
		decision, usage, err := client.DetectSessionBoundaries(context.Background(), in, 1024, nil)
		if err != nil {
			t.Fatalf("DetectSessionBoundaries: %v", err)
		}
		if _, hasTemp := sawBody["temperature"]; hasTemp {
			t.Fatalf("openai_responses MUST NOT send temperature")
		}
		if sawBody["store"] != false {
			t.Fatalf("openai_responses must set store=false")
		}
		if sawBody["max_output_tokens"] != float64(1024) {
			t.Fatalf("DetectSessionBoundaries must strictly cap max_output_tokens=1024, got %v", sawBody["max_output_tokens"])
		}
		if sawBody["instructions"] != PromptSessionBoundary+WireJSONSuffix {
			t.Fatalf("openai_responses instructions must append WireJSONSuffix")
		}
		reasoningObj := sawBody["reasoning"].(map[string]any)
		if reasoningObj["effort"] != "medium" {
			t.Fatalf("unexpected reasoning effort: %+v", reasoningObj)
		}
		if usage.InputTokens != 300 || usage.OutputTokens != 80 {
			t.Fatalf("unexpected usage: %+v", usage)
		}
		if len(decision.Segments) != 1 || decision.TailStartMsgIdx != 1 {
			t.Fatalf("unexpected decision: %+v", decision)
		}

		mode.Store(1)
		if _, _, err := client.DetectSessionBoundaries(context.Background(), in, 1024, nil); !errors.Is(err, ErrSchema) {
			t.Fatalf("expected ErrSchema on refusal, got %v", err)
		}
		mode.Store(2)
		if _, _, err := client.DetectSessionBoundaries(context.Background(), in, 1024, nil); !errors.Is(err, ErrSchema) {
			t.Fatalf("expected ErrSchema on incomplete, got %v", err)
		}
	})

	t.Run("anthropic_headers_no_auth_no_temp_thinking_cache_checked_add_and_tool_use", func(t *testing.T) {
		var sawAuth, sawAPIKey, sawVersion string
		var sawBody map[string]any
		var mode atomic.Int32

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/messages" {
				t.Errorf("unexpected path %s", r.URL.Path)
			}
			sawAuth = r.Header.Get("Authorization")
			sawAPIKey = r.Header.Get("x-api-key")
			sawVersion = r.Header.Get("anthropic-version")
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &sawBody)
			w.Header().Set("Content-Type", "application/json")
			switch mode.Load() {
			case 0:
				// Thinking + redacted_thinking skipped, cache tokens checked-added: 100 + 40 + 60 = 200.
				_, _ = w.Write([]byte(`{
					"type": "message",
					"role": "assistant",
					"stop_reason": "end_turn",
					"content": [
						{"type": "thinking", "thinking": "internal"},
						{"type": "redacted_thinking", "data": "opaque"},
						{"type": "text", "text": "{\"sufficient\":false,\"rewritten_queries\":[\"sqlite fts5\"]}"}
					],
					"usage": {
						"input_tokens": 100,
						"cache_creation_input_tokens": 40,
						"cache_read_input_tokens": 60,
						"output_tokens": 25
					}
				}`))
			case 1:
				// Cache token u64::MAX overflow -> ErrSchema!
				_, _ = fmt.Fprintf(w, `{
					"type": "message",
					"role": "assistant",
					"stop_reason": "end_turn",
					"content": [{"type": "text", "text": "{\"sufficient\":true,\"rewritten_queries\":[]}"}],
					"usage": {"input_tokens": 1, "cache_read_input_tokens": %d, "output_tokens": 5}
				}`, uint64(math.MaxUint64))
			case 2:
				// tool_use -> ErrSchema!
				_, _ = w.Write([]byte(`{
					"type": "message",
					"role": "assistant",
					"stop_reason": "end_turn",
					"content": [{"type": "tool_use", "id": "1", "name": "bash", "input": {}}],
					"usage": {"input_tokens": 10, "output_tokens": 5}
				}`))
			case 3:
				// stop_details.type == "refusal" -> ErrSchema!
				_, _ = w.Write([]byte(`{
					"type": "message",
					"role": "assistant",
					"stop_reason": "end_turn",
					"stop_details": {"type": "refusal"},
					"content": [{"type": "text", "text": "{\"sufficient\":true,\"rewritten_queries\":[]}"}],
					"usage": {"input_tokens": 10, "output_tokens": 5}
				}`))
			}
		}))
		defer srv.Close()

		effort := config.ReasoningEffortLow
		cfg := config.DefaultConfig().Llm
		cfg.Provider = "anthropic"
		cfg.BaseURL = mustTestBaseURL(t, srv.URL+"/v1")
		cfg.ReasoningEffort = &effort
		cfg.APIKeyEnv = "ANTHROPIC_KEY"

		client, err := NewSemanticClient(cfg, WithEnvLookup(testEnv(map[string]string{"ANTHROPIC_KEY": "sk-ant-123"})))
		if err != nil {
			t.Fatalf("NewSemanticClient: %v", err)
		}

		in := DeepSearchRewriteInput{
			Query:          "fts5 cjk",
			Round1Snippets: []DeepSearchSnippet{{CandidateID: "atom:1", Text: "snippet"}},
		}
		// maxOut=2048 must be strictly clamped to DeepSearchMaxOutputTokens (512).
		dec, usage, err := client.EvaluateDeepSearch(context.Background(), in, 2048, nil)
		if err != nil {
			t.Fatalf("EvaluateDeepSearch: %v", err)
		}
		if sawAuth != "" {
			t.Fatalf("anthropic MUST NOT send Authorization header, got %q", sawAuth)
		}
		if sawAPIKey != "sk-ant-123" || sawVersion != "2023-06-01" {
			t.Fatalf("unexpected anthropic headers: x-api-key=%q version=%q", sawAPIKey, sawVersion)
		}
		if _, hasTemp := sawBody["temperature"]; hasTemp {
			t.Fatalf("anthropic MUST NOT send temperature")
		}
		if sawBody["max_tokens"] != float64(512) {
			t.Fatalf("EvaluateDeepSearch must clamp max_tokens to 512, got %v", sawBody["max_tokens"])
		}
		if sawBody["system"] != PromptDeepSearch+WireJSONSuffix {
			t.Fatalf("anthropic system prompt must append WireJSONSuffix")
		}
		if sawBody["output_config"].(map[string]any)["effort"] != "low" {
			t.Fatalf("expected output_config.effort=low")
		}
		if usage.InputTokens != 200 || usage.OutputTokens != 25 {
			t.Fatalf("expected checked-add cache tokens input=200 output=25, got %+v", usage)
		}
		if dec.Sufficient || len(dec.RewrittenQueries) != 1 || dec.RewrittenQueries[0] != "sqlite fts5" {
			t.Fatalf("unexpected deep search decision: %+v", dec)
		}

		for _, tc := range []struct {
			m    int32
			name string
		}{
			{1, "cache overflow"},
			{2, "tool_use"},
			{3, "refusal"},
		} {
			mode.Store(tc.m)
			if _, _, err := client.EvaluateDeepSearch(context.Background(), in, 512, nil); !errors.Is(err, ErrSchema) {
				t.Errorf("%s: expected ErrSchema, got %v", tc.name, err)
			}
		}
	})

	t.Run("redirect_rejection_11_forbidden_headers_admission_and_streaming_512kib_cap", func(t *testing.T) {
		// 1. All 11 forbidden extra_headers rejected case-insensitively.
		forbidden := []string{
			"Authorization", "proxy-authorization", "X-API-Key", "api-key",
			"Cookie", "Host", "Content-Type", "content-length",
			"Transfer-Encoding", "Connection", "Anthropic-Version",
		}
		for _, h := range forbidden {
			cfg := config.DefaultConfig().Llm
			cfg.ExtraHeaders = map[string]string{h: "evil"}
			if _, err := NewSemanticClient(cfg); !errors.Is(err, ErrInvalidConfig) {
				t.Errorf("expected ErrInvalidConfig for forbidden LLM header %q, got %v", h, err)
			}
			ecfg := config.DefaultConfig().Embedding
			ecfg.Enabled = true
			ecfg.ExtraHeaders = map[string]string{h: "evil"}
			if _, err := NewEmbeddingClient(ecfg); !errors.Is(err, ErrInvalidConfig) {
				t.Errorf("expected ErrInvalidConfig for forbidden Embedding header %q, got %v", h, err)
			}
			rcfg := config.DefaultConfig().Rerank
			rcfg.Enabled = true
			rcfg.ExtraHeaders = map[string]string{h: "evil"}
			if _, err := NewRerankClient(rcfg); !errors.Is(err, ErrInvalidConfig) {
				t.Errorf("expected ErrInvalidConfig for forbidden Rerank header %q, got %v", h, err)
			}
		}

		// 2. 302 redirect NEVER followed (secret target server receives 0 hits).
		var targetHits atomic.Int32
		stolenTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			targetHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer stolenTarget.Close()

		redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, stolenTarget.URL+"/steal", http.StatusFound)
		}))
		defer redirSrv.Close()

		for _, proto := range []string{"openai_compatible", "openai_responses", "anthropic"} {
			cfg := config.DefaultConfig().Llm
			cfg.Provider = proto
			cfg.BaseURL = mustTestBaseURL(t, redirSrv.URL+"/v1")
			cfg.APIKeyEnv = "TEST_KEY"
			c, err := NewSemanticClient(cfg, WithEnvLookup(testEnv(map[string]string{"TEST_KEY": "top-secret"})))
			if err != nil {
				t.Fatalf("NewSemanticClient(%s): %v", proto, err)
			}
			_, _, err = c.EvaluateDeepSearch(context.Background(), DeepSearchRewriteInput{Query: "q"}, 256, nil)
			if !errors.Is(err, ErrNonSuccess) {
				t.Fatalf("%s redirect: expected ErrNonSuccess, got %v", proto, err)
			}
		}
		if targetHits.Load() != 0 {
			t.Fatalf("redirect target was contacted %d times — credential leak!", targetHits.Load())
		}

		// 3. Pre-HTTP AdmissionFunc aborts before any network egress.
		var httpHits atomic.Int32
		admitSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			httpHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer admitSrv.Close()

		cfg := config.DefaultConfig().Llm
		cfg.BaseURL = mustTestBaseURL(t, admitSrv.URL+"/v1")
		cfg.APIKeyEnv = "TEST_KEY"
		c, err := NewSemanticClient(cfg, WithEnvLookup(testEnv(map[string]string{"TEST_KEY": "k"})))
		if err != nil {
			t.Fatalf("NewSemanticClient: %v", err)
		}
		errAborted := errors.New("stale target")
		_, _, err = c.EvaluateDeepSearch(context.Background(), DeepSearchRewriteInput{Query: "q"}, 256, func(context.Context) error {
			return errAborted
		})
		if !errors.Is(err, errAborted) || httpHits.Load() != 0 {
			t.Fatalf("expected admission abort with 0 HTTP hits, got err=%v hits=%d", err, httpHits.Load())
		}

		// 4. Chunked streaming 512 KiB+1 response cap (no Content-Length header!).
		oversizeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			flusher, _ := w.(http.Flusher)
			chunk := strings.Repeat("x", 64*1024)
			for i := 0; i < 9; i++ { // 576 KiB > 512 KiB
				_, _ = io.WriteString(w, chunk)
				if flusher != nil {
					flusher.Flush()
				}
			}
		}))
		defer oversizeSrv.Close()

		cfg.BaseURL = mustTestBaseURL(t, oversizeSrv.URL+"/v1")
		c2, err := NewSemanticClient(cfg, WithEnvLookup(testEnv(map[string]string{"TEST_KEY": "k"})))
		if err != nil {
			t.Fatalf("NewSemanticClient: %v", err)
		}
		_, _, err = c2.EvaluateDeepSearch(context.Background(), DeepSearchRewriteInput{Query: "q"}, 256, nil)
		if !errors.Is(err, ErrResponseOversize) {
			t.Fatalf("expected ErrResponseOversize on >512KiB chunked response, got %v", err)
		}

		// 5. Request oversize (>512 KiB even with UnlimitedTokenBudget=true).
		cfg.UnlimitedTokenBudget = true
		c3, err := NewSemanticClient(cfg, WithEnvLookup(testEnv(map[string]string{"TEST_KEY": "k"})))
		if err != nil {
			t.Fatalf("NewSemanticClient: %v", err)
		}
		huge := DeepSearchRewriteInput{Query: strings.Repeat("a", ProviderRequestMaxBytes)}
		if _, _, err := c3.EvaluateDeepSearch(context.Background(), huge, 256, nil); !errors.Is(err, ErrRequestOversize) {
			t.Fatalf("expected ErrRequestOversize even under UnlimitedTokenBudget, got %v", err)
		}
	})
}

func TestEmbeddingClientRemoteKeylessDedupAnd8MiBCap(t *testing.T) {
	t.Parallel()

	if got := AppendEndpointSuffix("http://127.0.0.1:8080/v1/", "/embeddings"); got != "http://127.0.0.1:8080/v1/embeddings" {
		t.Fatalf("AppendEndpointSuffix=%q", got)
	}
	if got := AppendEndpointSuffix("http://127.0.0.1:8080/v1/embeddings", "/embeddings"); got != "http://127.0.0.1:8080/v1/embeddings" {
		t.Fatalf("AppendEndpointSuffix double-appended: %q", got)
	}

	var mode atomic.Int32
	var lastAuth string
	var lastBody map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastAuth = r.Header.Get("Authorization")
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &lastBody)
		w.Header().Set("Content-Type", "application/json")

		vec64 := func(v float64) []float64 {
			out := make([]float64, 64)
			for i := range out {
				out[i] = v
			}
			return out
		}
		switch mode.Load() {
		case 0:
			// Out-of-order response for 2 unique texts (from 3 input texts with duplicate).
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{"index": 1, "embedding": vec64(2.5)},
					{"index": 0, "embedding": vec64(1.25)},
				},
			})
		case 1:
			// Non-finite f32 overflow (1e308).
			bad := vec64(0.1)
			bad[0] = 1e308
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{"index": 0, "embedding": bad}},
			})
		case 2:
			// Wrong dimension.
			_, _ = w.Write([]byte(`{"data":[{"index":0,"embedding":[0.1,0.2]}]}`))
		case 3:
			// 302 redirect rejected.
			http.Redirect(w, r, "http://127.0.0.1:1/steal", http.StatusFound)
		case 4:
			// Chunked > 8 MiB response -> ErrResponseOversize.
			flusher, _ := w.(http.Flusher)
			chunk := strings.Repeat("a", 1024*1024)
			for i := 0; i < 9; i++ {
				_, _ = io.WriteString(w, chunk)
				if flusher != nil {
					flusher.Flush()
				}
			}
		case 5:
			// Slow response for timeout test.
			select {
			case <-r.Context().Done():
			case <-time.After(2 * time.Second):
			}
		}
	}))
	defer srv.Close()

	// Disabled config rejected.
	disabledCfg := config.DefaultConfig().Embedding
	if _, err := NewEmbeddingClient(disabledCfg); !errors.Is(err, ErrDisabled) {
		t.Fatalf("expected ErrDisabled, got %v", err)
	}

	// Keyless local server with send_dimensions=false + dedup batching.
	cfg := config.DefaultConfig().Embedding
	cfg.Enabled = true
	cfg.BaseURL = mustTestBaseURL(t, srv.URL+"/v1/embeddings")
	cfg.APIKeyEnv = ""
	cfg.Dimensions = 64
	cfg.SendDimensions = false
	cfg.BatchSize = 4
	cfg.Timeout = mustTestDur(t, "1s")

	client, err := NewEmbeddingClient(cfg)
	if err != nil {
		t.Fatalf("NewEmbeddingClient: %v", err)
	}
	vecs, err := client.EmbedBatch(context.Background(), []string{"alpha", "beta", "alpha"})
	if err != nil {
		t.Fatalf("EmbedBatch: %v", err)
	}
	if lastAuth != "" {
		t.Fatalf("keyless embedding must not send Authorization, got %q", lastAuth)
	}
	if _, hasDims := lastBody["dimensions"]; hasDims {
		t.Fatalf("send_dimensions=false must omit dimensions from payload")
	}
	sentInputs := lastBody["input"].([]any)
	if len(sentInputs) != 2 || sentInputs[0] != "alpha" || sentInputs[1] != "beta" {
		t.Fatalf("expected deduplicated [alpha, beta] on wire, got %+v", sentInputs)
	}
	if len(vecs) != 3 || vecs[0][0] != 1.25 || vecs[1][0] != 2.5 || vecs[2][0] != 1.25 {
		t.Fatalf("unexpected expanded vectors: len=%d vals=(%v,%v,%v)", len(vecs), vecs[0][0], vecs[1][0], vecs[2][0])
	}
	// Mutating vecs[0] must NOT alias vecs[2].
	vecs[0][0] = 99
	if vecs[2][0] != 1.25 {
		t.Fatalf("deduped vector slices must not alias")
	}

	// Batch size > BatchSize rejected.
	if _, err := client.EmbedBatch(context.Background(), []string{"1", "2", "3", "4", "5"}); !errors.Is(err, ErrRequestOversize) {
		t.Fatalf("expected ErrRequestOversize for >batch_size, got %v", err)
	}

	// Error cases.
	for _, tc := range []struct {
		m    int32
		want error
	}{
		{1, ErrSchema},
		{2, ErrSchema},
		{3, ErrNonSuccess},
		{4, ErrResponseOversize},
		{5, ErrTimeout},
	} {
		mode.Store(tc.m)
		if _, err := client.EmbedBatch(context.Background(), []string{"x"}); !errors.Is(err, tc.want) {
			t.Errorf("mode %d: got err=%v, want %v", tc.m, err, tc.want)
		}
	}

	// Remote with missing env key -> ErrMissingSecret.
	cfg.APIKeyEnv = "UNSET_EMBED_SECRET"
	remoteClient, err := NewEmbeddingClient(cfg, WithEnvLookup(testEnv(nil)))
	if err != nil {
		t.Fatalf("NewEmbeddingClient remote: %v", err)
	}
	if _, err := remoteClient.EmbedBatch(context.Background(), []string{"x"}); !errors.Is(err, ErrMissingSecret) {
		t.Fatalf("expected ErrMissingSecret, got %v", err)
	}
}

func TestEmbeddingClientRejectsNonNumericVectorTokens(t *testing.T) {
	t.Parallel()

	const dims = 64
	buildVecJSON := func(fill string, overrides map[int]string) string {
		parts := make([]string, dims)
		for i := range parts {
			parts[i] = fill
		}
		for idx, tok := range overrides {
			parts[idx] = tok
		}
		return `{"data":[{"index":0,"embedding":[` + strings.Join(parts, ",") + `]}]}`
	}

	var responseBody atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, responseBody.Load().(string))
	}))
	defer srv.Close()

	cfg := config.DefaultConfig().Embedding
	cfg.Enabled = true
	cfg.BaseURL = mustTestBaseURL(t, srv.URL+"/v1/embeddings")
	cfg.APIKeyEnv = ""
	cfg.Dimensions = dims
	cfg.BatchSize = 4
	cfg.Timeout = mustTestDur(t, "1s")

	client, err := NewEmbeddingClient(cfg)
	if err != nil {
		t.Fatalf("NewEmbeddingClient: %v", err)
	}

	// Valid finite numeric array with integer, negative, zero, and scientific tokens.
	responseBody.Store(buildVecJSON("0.25", map[int]string{
		0: "-1.5",
		1: "0",
		2: "-0",
		3: "2.5e-2",
		4: "3.4e38",
	}))
	vecs, err := client.EmbedBatch(context.Background(), []string{"ok"})
	if err != nil {
		t.Fatalf("EmbedBatch valid numeric array: %v", err)
	}
	if len(vecs) != 1 || len(vecs[0]) != dims || vecs[0][0] != -1.5 || vecs[0][3] != float32(2.5e-2) || vecs[0][63] != 0.25 {
		t.Fatalf("unexpected decoded vector: len=%d first=%v", len(vecs), vecs[0][:5])
	}

	rejected := []struct {
		name string
		body string
	}{
		{name: "all_string_numbers", body: buildVecJSON(`"0.25"`, nil)},
		{name: "single_string_number", body: buildVecJSON("0.25", map[int]string{63: `"0.25"`})},
		{name: "string_nan", body: buildVecJSON("0.25", map[int]string{0: `"NaN"`})},
		{name: "string_infinity", body: buildVecJSON("0.25", map[int]string{0: `"Infinity"`})},
		{name: "bool_true", body: buildVecJSON("0.25", map[int]string{0: "true"})},
		{name: "bool_false", body: buildVecJSON("0.25", map[int]string{1: "false"})},
		{name: "null_element", body: buildVecJSON("0.25", map[int]string{2: "null"})},
		{name: "object_element", body: buildVecJSON("0.25", map[int]string{3: "{}"})},
		{name: "array_element", body: buildVecJSON("0.25", map[int]string{4: "[0.25]"})},
		{name: "float32_pos_inf", body: buildVecJSON("0.25", map[int]string{5: "1e39"})},
		{name: "float32_neg_inf", body: buildVecJSON("0.25", map[int]string{6: "-1e39"})},
		{name: "float64_overflow", body: buildVecJSON("0.25", map[int]string{7: "1e309"})},
		{name: "raw_nan_token", body: buildVecJSON("0.25", map[int]string{8: "NaN"})},
		{name: "raw_inf_token", body: buildVecJSON("0.25", map[int]string{9: "Infinity"})},
	}

	for _, tc := range rejected {
		responseBody.Store(tc.body)
		if _, err := client.EmbedBatch(context.Background(), []string{"x"}); !errors.Is(err, ErrSchema) {
			t.Errorf("%s: got err=%v, want %v", tc.name, err, ErrSchema)
		}
	}

	// Direct parseFiniteFloat32 edge checks (trailing tokens, invalid JSON number syntax).
	for _, raw := range []string{`"0.25"`, `null`, `true`, `{}`, `[]`, `0.25 0.5`, `+0.25`, `01`, `1e39`, `NaN`} {
		if _, err := parseFiniteFloat32([]byte(raw)); !errors.Is(err, ErrSchema) {
			t.Errorf("parseFiniteFloat32(%s): got err=%v, want %v", raw, err, ErrSchema)
		}
	}
}

func TestRerankClientDualSchemaKeylessAnd256KiBCap(t *testing.T) {
	t.Parallel()

	var mode atomic.Int32
	var lastAuth string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		switch mode.Load() {
		case 0:
			// Cohere/Jina schema: results[].relevance_score with tie-breaking on index ASC.
			_, _ = w.Write([]byte(`{
				"results": [
					{"index": 2, "relevance_score": 0.75},
					{"index": 0, "relevance_score": 0.75},
					{"index": 1, "relevance_score": 0.95}
				]
			}`))
		case 1:
			// TEI/vLLM local schema: data[].score.
			_, _ = w.Write([]byte(`{
				"data": [
					{"index": 0, "score": 0.1},
					{"index": 2, "score": 0.8},
					{"index": 1, "score": 0.4}
				]
			}`))
		case 2:
			// Duplicate index -> ErrSchema.
			_, _ = w.Write([]byte(`{"results":[{"index":0,"relevance_score":0.9},{"index":0,"relevance_score":0.8}]}`))
		case 3:
			// Non-finite score (1e308) -> ErrSchema.
			_, _ = w.Write([]byte(`{"results":[{"index":0,"relevance_score":1e308}]}`))
		case 4:
			// Out-of-bounds index -> ErrSchema.
			_, _ = w.Write([]byte(`{"results":[{"index":9,"relevance_score":0.5}]}`))
		case 5:
			// Chunked > 256 KiB -> ErrResponseOversize.
			flusher, _ := w.(http.Flusher)
			chunk := strings.Repeat("b", 64*1024)
			for i := 0; i < 5; i++ { // 320 KiB > 256 KiB
				_, _ = io.WriteString(w, chunk)
				if flusher != nil {
					flusher.Flush()
				}
			}
		case 6:
			// 302 redirect -> ErrNonSuccess.
			http.Redirect(w, r, "http://127.0.0.1:1/steal", http.StatusFound)
		}
	}))
	defer srv.Close()

	cfg := config.DefaultConfig().Rerank
	cfg.Enabled = true
	cfg.BaseURL = mustTestBaseURL(t, srv.URL+"/v1")
	cfg.APIKeyEnv = "RERANK_KEY"
	cfg.TopN = 2
	cfg.Timeout = mustTestDur(t, "2s")

	docs := []string{"d0", "d1", "d2"}

	// Remote Cohere/Jina schema.
	remoteClient, err := NewRerankClient(cfg, WithEnvLookup(testEnv(map[string]string{"RERANK_KEY": "rr-secret"})))
	if err != nil {
		t.Fatalf("NewRerankClient remote: %v", err)
	}
	scores, err := remoteClient.Rerank(context.Background(), "query", docs, 0)
	if err != nil {
		t.Fatalf("Rerank remote: %v", err)
	}
	if lastAuth != "Bearer rr-secret" {
		t.Fatalf("expected Bearer auth, got %q", lastAuth)
	}
	// Sorted (score DESC, index ASC) truncated to topN=2: idx 1 (0.95), idx 0 (0.75) beats idx 2 (0.75).
	if len(scores) != 2 || scores[0].Index != 1 || scores[1].Index != 0 {
		t.Fatalf("unexpected Cohere/Jina rerank order: %+v", scores)
	}

	// Keyless local TEI/vLLM schema.
	cfg.BaseURL = mustTestBaseURL(t, srv.URL+"/rerank")
	cfg.APIKeyEnv = ""
	localClient, err := NewRerankClient(cfg)
	if err != nil {
		t.Fatalf("NewRerankClient local: %v", err)
	}
	mode.Store(1)
	scores, err = localClient.Rerank(context.Background(), "query", docs, 2)
	if err != nil {
		t.Fatalf("Rerank local: %v", err)
	}
	if lastAuth != "" {
		t.Fatalf("keyless rerank must not send Authorization, got %q", lastAuth)
	}
	if len(scores) != 2 || scores[0].Index != 2 || scores[1].Index != 1 {
		t.Fatalf("unexpected TEI/vLLM rerank order: %+v", scores)
	}

	for _, tc := range []struct {
		m    int32
		want error
	}{
		{2, ErrSchema},
		{3, ErrSchema},
		{4, ErrSchema},
		{5, ErrResponseOversize},
		{6, ErrNonSuccess},
	} {
		mode.Store(tc.m)
		if _, err := localClient.Rerank(context.Background(), "query", docs, 2); !errors.Is(err, tc.want) {
			t.Errorf("mode %d: got %v, want %v", tc.m, err, tc.want)
		}
	}
}

func TestSemanticClientAllRemainingMethodsRoundTrip(t *testing.T) {
	t.Parallel()

	var step atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var req map[string]any
		if err := json.Unmarshal(raw, &req); err != nil {
			t.Errorf("invalid request JSON: %v", err)
		}
		msgs := req["messages"].([]any)
		userMsg := msgs[1].(map[string]any)["content"].(string)
		if !strings.HasPrefix(userMsg, "{") || !strings.HasSuffix(userMsg, "}") {
			t.Errorf("expected raw compact JSON user payload without prose wrapper, got %q", userMsg)
		}
		// Nil required slice fields must serialize as [] (never null) on the wire.
		if strings.Contains(userMsg, `"groups":null`) || strings.Contains(userMsg, `"proposals":null`) || strings.Contains(userMsg, `"items":null`) {
			t.Errorf("required slice serialized as null instead of []: %s", userMsg)
		}

		var content string
		switch step.Add(1) {
		case 1: // CompressToolChunk happy path
			content = `{"compressed_items":[{"idx":2,"text":"short2"},{"idx":5,"text":"short5"}]}`
		case 2: // CompressToolChunk idx mismatch -> ErrSchema
			content = `{"compressed_items":[{"idx":5,"text":"wrong-order"},{"idx":2,"text":"wrong-order"}]}`
		case 3: // ExtractAssets
			content = `{"atoms":[{"atom_kind":"fact","value":{"text":"Use atomic mv","subject":"deploy","predicate":"uses","object":null},"applicability_expr":{"kind":"always"},"supporting_refs":["obs:1"]}]}`
		case 4: // ReconcileAssets
			content = `{"ops":[{"draft_idx":0,"action":"add","target_id":null,"merged_value":null,"reason":"distinct"}]}`
		case 5: // DistillProcedures
			content = `{"ops":[{"action":"skip","target_id":"proc:1","supporting_digests":["sdig:1"],"supporting_refs":[],"procedure":null,"patch_ops":[],"reason":"covered"}]}`
		case 6: // CleanupDeepDream
			content = `{"decisions":[{"action":"keep","proposal_id":"prop:1","auto_accept_recommended":true}]}`
		case 7: // InspectDeepDreamActive
			content = `{"ops":[{"action":"no_op","target_id":"atom:1"}]}`
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": content}},
			},
			"usage": map[string]any{"prompt_tokens": 50, "completion_tokens": 15},
		})
	}))
	defer srv.Close()

	cfg := config.DefaultConfig().Llm
	cfg.BaseURL = mustTestBaseURL(t, srv.URL+"/v1")
	cfg.APIKeyEnv = "K"
	client, err := NewSemanticClient(cfg, WithEnvLookup(testEnv(map[string]string{"K": "sk"})))
	if err != nil {
		t.Fatalf("NewSemanticClient: %v", err)
	}

	toolItems := []ToolPreCompressItem{
		{Idx: 2, Role: "tool_call", Text: "big call"},
		{Idx: 5, Role: "tool_result", Text: "big result"},
	}
	gotTools, u, err := client.CompressToolChunk(context.Background(), toolItems, nil)
	if err != nil || len(gotTools) != 2 || gotTools[0].Idx != 2 || u.InputTokens != 50 {
		t.Fatalf("CompressToolChunk: got=(%+v,%+v,%v)", gotTools, u, err)
	}
	if _, _, err := client.CompressToolChunk(context.Background(), toolItems, nil); !errors.Is(err, ErrSchema) {
		t.Fatalf("CompressToolChunk idx mismatch: expected ErrSchema, got %v", err)
	}

	ext, _, err := client.ExtractAssets(context.Background(), AssetExtractionInput{EpisodeLabel: "l", EpisodeGoal: "g"}, 4096, nil)
	if err != nil || len(ext.Atoms) != 1 {
		t.Fatalf("ExtractAssets: %+v %v", ext, err)
	}

	rec, _, err := client.ReconcileAssets(context.Background(), AssetReconcileInput{}, 1536, nil)
	if err != nil || len(rec.Ops) != 1 || rec.Ops[0].Action != ReconcileActionAdd {
		t.Fatalf("ReconcileAssets: %+v %v", rec, err)
	}

	dis, _, err := client.DistillProcedures(context.Background(), ProcedureDistillInput{}, 4096, nil)
	if err != nil || len(dis.Ops) != 1 || dis.Ops[0].Action != DistillActionSkip {
		t.Fatalf("DistillProcedures: %+v %v", dis, err)
	}

	cln, _, err := client.CleanupDeepDream(context.Background(), DeepDreamCleanupInput{TargetKind: "atom"}, nil)
	if err != nil || len(cln.Decisions) != 1 || !cln.Decisions[0].AutoAcceptRecommended {
		t.Fatalf("CleanupDeepDream: %+v %v", cln, err)
	}

	act, _, err := client.InspectDeepDreamActive(context.Background(), DeepDreamActiveInput{TargetKind: "atom"}, nil)
	if err != nil || len(act.Ops) != 1 || act.Ops[0].Action != DreamActiveNoOp {
		t.Fatalf("InspectDeepDreamActive: %+v %v", act, err)
	}
}
