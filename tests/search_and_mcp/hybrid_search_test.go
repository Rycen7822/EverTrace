//go:build linux

package search_and_mcp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/internal/config"
	"evertrace/internal/governance"
	"evertrace/internal/ipc"
	"evertrace/internal/llm"
	"evertrace/internal/mcpsvc"
	"evertrace/internal/model"
	"evertrace/internal/repo"
	"evertrace/internal/search"
	"evertrace/internal/store"
	"evertrace/internal/testkit"
	"evertrace/internal/vector"
)

func testEnvLookup(key string) (string, bool) {
	if key == "TEST_API_KEY" {
		return "sk-test-local-stub-token", true
	}
	return "", false
}

func hybridConfig(baseURL string, fastLimit uint8, rerankEnabled bool) config.Config {
	cfg := config.DefaultConfig()
	u := mustBaseURL(baseURL)
	cfg.Embedding.Enabled = true
	cfg.Embedding.BaseURL = u
	cfg.Embedding.Model = "mock-embed-v1"
	cfg.Embedding.APIKeyEnv = "TEST_API_KEY"
	cfg.Embedding.Dimensions = testVecDims
	cfg.Embedding.Timeout = mustDurationSec(5)

	cfg.Rerank.Enabled = rerankEnabled
	cfg.Rerank.BaseURL = u
	cfg.Rerank.Model = "mock-rerank-v1"
	cfg.Rerank.APIKeyEnv = "TEST_API_KEY"
	cfg.Rerank.TopN = 8
	cfg.Rerank.Timeout = mustDurationSec(5)

	cfg.Search.FastCandidateLimit = fastLimit
	cfg.Search.DeepCandidateLimit = 6
	cfg.Search.DeepMaxRounds = 2
	return cfg
}

// TestHybridCrossLingualSQ8PostGateRerankLimitsAndSilentFallback mirrors
// Rust hybrid_search.rs:441 and verifies T-19 / T-33:
//   - Cross-lingual SQ8 recall ("显存爆了" -> English "CUDA out of memory") via MCP & WebUI
//   - Denied/untrusted repository rows NEVER reach external /rerank HTTP payloads (MCP & WebUI)
//   - Rerank promotes winner to rank 0 and honors fast_candidate_limit=4 and hot-reloaded =2
//   - Silent FTS5 fallback when embedding + rerank return HTTP 500
func TestHybridCrossLingualSQ8PostGateRerankLimitsAndSilentFallback(t *testing.T) {
	h := newSearchHarness(t)
	ctx := context.Background()
	nowUS := h.clk.NowUS()

	// Mark repoB untrusted in Codex config so rows in repoB MUST be blocked before Rerank!
	writeCodexTrustConfig(t, h.codexDir, map[string]string{
		h.repoAPath: "trusted",
		h.repoBPath: "untrusted",
	})
	h.auth = repo.NewCurrentConfigAuthority(h.codexDir, "", "")

	// Seed 5 authorized atoms in repoA + 1 unauthorized row in repoB AND 1 suppressed evidence_surface in repoA.
	type seedSpec struct {
		key  string
		text string
	}
	authorizedSpecs := []seedSpec{
		{"oom", "CUDA out of memory during batch_size=64"},
		{"tune-1", "gpu memory tuning baseline batch 32"},
		{"tune-2", "gpu memory tuning checkpoint grad"},
		{"tune-3", "gpu memory tuning fp16 cast"},
		{"tune-4", "gpu memory tuning WINNER_RERANK_SIGNAL batch 16 passes"},
	}

	revByKey := make(map[string]string, len(authorizedSpecs))
	docByKey := make(map[string]string, len(authorizedSpecs))
	for i, spec := range authorizedSpecs {
		_, revID, docID := h.seedRepoAtom(
			h.repoA, "gpu-"+spec.key, "records", spec.text,
			model.AtomKindFact, model.AuthorityUserExplicit,
			nowUS+int64(i+1), nil,
		)
		revByKey[spec.key] = revID.String()
		docByKey[spec.key] = docID
	}

	// Seed unauthorized candidate in untrusted repoB and a suppressed surface in repoA with SECRET_FORBIDDEN_ROW.
	_, deniedRepoRev, deniedRepoDoc := h.seedRepoAtom(
		h.repoB, "denied-repo", "records", "gpu memory tuning SECRET_FORBIDDEN_ROW CUDA out of memory",
		model.AtomKindFact, model.AuthorityUserExplicit, nowUS+10, nil,
	)
	suppHash := "supp-hash-forbidden-hybrid"
	deniedSurfObs, deniedSurfDoc := h.seedEvidenceSurface(
		&h.repoA, &h.wtA, "denied-surf", 99,
		"gpu memory tuning SECRET_FORBIDDEN_ROW CUDA out of memory",
		nowUS+11, &suppHash,
	)
	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		stmt, _, err := tx.Conn().Prepare(`INSERT INTO suppression_hashes (ref_hash, target_kind, target_id) VALUES (?, 'atom', 'atom:denied')`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, suppHash)
		stmt.Step()
		return stmt.Err()
	}); err != nil {
		t.Fatalf("insert suppression hash: %v", err)
	}

	// Upsert SQ8 vectors directly into unified SQLite + SQ8Index:
	//   axis 0 = OOM / cross-lingual Chinese "显存爆了" + denied rows
	//   axis 1 = gpu memory tuning rows
	vecEntries := []vector.UpsertEntry{
		{
			DocID:       docByKey["oom"],
			ContentHash: "h:oom",
			ObjectKind:  "atom_revision",
			RepoID:      h.repoA.String(),
			Embedding:   unitVec(testVecDims, 0),
		},
		{
			DocID:       deniedRepoDoc,
			ContentHash: "h:denied-repo",
			ObjectKind:  "atom_revision",
			RepoID:      h.repoB.String(),
			Embedding:   unitVec(testVecDims, 0),
		},
		{
			DocID:       deniedSurfDoc,
			ContentHash: "h:denied-surf",
			ObjectKind:  search.SearchEvidenceSurface,
			RepoID:      h.repoA.String(),
			Embedding:   unitVec(testVecDims, 0),
		},
	}
	for _, k := range []string{"tune-1", "tune-2", "tune-3", "tune-4"} {
		vecEntries = append(vecEntries, vector.UpsertEntry{
			DocID:       docByKey[k],
			ContentHash: "h:" + k,
			ObjectKind:  "atom_revision",
			RepoID:      h.repoA.String(),
			Embedding:   unitVec(testVecDims, 1),
		})
	}
	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertVectors("mock-embed-v1", testVecDims, vecEntries, nowUS+20)
	}); err != nil {
		t.Fatalf("UpsertVectors: %v", err)
	}

	var (
		failAll      atomic.Bool
		rerankMu     sync.Mutex
		rerankBodies []string
	)
	stub := testkit.NewDynamicProviderStub(t, func(req testkit.CapturedRequest, _ <-chan struct{}) testkit.StubResponse {
		if failAll.Load() {
			return testkit.FaultResponse(http.StatusInternalServerError, "")
		}
		switch {
		case strings.HasSuffix(req.Path, "/embeddings"):
			body := req.BodyString()
			if strings.Contains(body, "显存爆了") || strings.Contains(body, "CUDA") {
				return testkit.EmbeddingResponse([][]float32{unitVec(testVecDims, 0)})
			}
			return testkit.EmbeddingResponse([][]float32{unitVec(testVecDims, 1)})

		case strings.HasSuffix(req.Path, "/rerank"):
			bodyStr := req.BodyString()
			rerankMu.Lock()
			rerankBodies = append(rerankBodies, bodyStr)
			rerankMu.Unlock()

			var payload struct {
				Query     string   `json:"query"`
				Documents []string `json:"documents"`
			}
			_ = json.Unmarshal(req.Body, &payload)
			scores := make([]testkit.RerankStubScore, len(payload.Documents))
			for i, doc := range payload.Documents {
				sc := float32(0.10 + float32(i)*0.01)
				if (strings.Contains(payload.Query, "显存爆了") || strings.Contains(payload.Query, "CUDA")) && strings.Contains(doc, "CUDA out of memory") {
					sc = 0.99
				} else if strings.Contains(doc, "WINNER_RERANK_SIGNAL") {
					sc = 0.95
				}
				scores[i] = testkit.RerankStubScore{Index: i, Score: sc}
			}
			return testkit.RerankCohereResponse(scores)

		default:
			return testkit.FaultResponse(http.StatusNotFound, "")
		}
	})

	cfgFast4 := hybridConfig(stub.BaseURL("/v1"), 4, true)
	embClient, err := llm.NewEmbeddingClient(cfgFast4.Embedding, llm.WithEnvLookup(testEnvLookup))
	if err != nil {
		t.Fatalf("NewEmbeddingClient: %v", err)
	}
	rerankClient, err := llm.NewRerankClient(cfgFast4.Rerank, llm.WithEnvLookup(testEnvLookup))
	if err != nil {
		t.Fatalf("NewRerankClient: %v", err)
	}

	mcpSvc, err := mcpsvc.NewActionService(mcpsvc.ServiceConfig{
		Store:           h.st,
		Bindings:        h.bindings,
		Config:          &cfgFast4,
		DeviceKey:       h.key,
		ReadAuthority:   h.auth,
		Vitality:        h.forg,
		EmbeddingClient: embClient,
		RerankClient:    rerankClient,
		Clock:           h.clk.Now,
	})
	if err != nil {
		t.Fatalf("NewActionService: %v", err)
	}

	effFast4, err := config.NewEffectiveConfig(cfgFast4)
	if err != nil {
		t.Fatalf("NewEffectiveConfig: %v", err)
	}
	opsSvc, err := governance.NewOpsService(h.st, governance.OpsServiceOptions{
		Config:        effFast4,
		ReadAuthority: h.auth,
		SearchBackend: &hybridOpsSearchBackend{
			st:        h.st,
			cfg:       cfgFast4,
			embClient: embClient,
			clk:       h.clk,
		},
		RerankFunc: makeRerankFunc(rerankClient),
		Clock:      h.clk.Now,
	})
	if err != nil {
		t.Fatalf("NewOpsService: %v", err)
	}

	// 1. Cross-lingual recall ("显存爆了" -> English "CUDA out of memory") via MCP & WebUI.
	mcpZH, err := mcpSvc.Handle(ctx, mcpsvc.McpRequest{
		ConnectionID: "conn-hybrid",
		RequestID:    model.NewRequestID(),
		Action:       model.McpActionSearch,
		Workspace:    h.repoA.String(),
		Input:        "显存爆了",
		ClientCwd:    h.repoAPath,
	})
	if err != nil {
		t.Fatalf("MCP cross-lingual search: %v", err)
	}
	if mcpZH.Envelope.Status != ipc.McpStatusOk && mcpZH.Envelope.Status != ipc.McpStatusPartial {
		t.Fatalf("unexpected MCP cross-lingual status: %+v", mcpZH.Envelope)
	}
	zhRevs := collectEnvelopeRevs(mcpZH.Envelope)
	if !slices.Contains(zhRevs, revByKey["oom"]) {
		t.Fatalf("expected cross-lingual SQ8 hit %s, got %v", revByKey["oom"], zhRevs)
	}
	if slices.Contains(zhRevs, deniedRepoRev.String()) || slices.Contains(zhRevs, deniedSurfObs.String()) {
		t.Fatalf("denied/suppressed row leaked into cross-lingual MCP result: %v", zhRevs)
	}

	repoSel := governance.MemoryScopeSelection{Kind: governance.ScopeSelectionRepository, RepositoryID: &h.repoA}
	webZH, err := opsSvc.Search(ctx, governance.HumanSearchRequest{
		Text:      "显存爆了",
		Selection: repoSel,
		Limit:     8,
	})
	if err != nil {
		t.Fatalf("WebUI cross-lingual search: %v", err)
	}
	foundWebOOM := false
	for _, c := range webZH.Result.Candidates {
		if c.CandidateID == revByKey["oom"] {
			foundWebOOM = true
		}
		if c.CandidateID == deniedRepoRev.String() || c.CandidateID == deniedSurfObs.String() {
			t.Fatalf("denied/suppressed row leaked into WebUI result: %+v", c)
		}
	}
	if !foundWebOOM {
		t.Fatalf("WebUI OpsService must recall cross-lingual SQ8 hit %s, got %+v", revByKey["oom"], webZH.Result.Candidates)
	}

	// 2. Strictly post-gate Rerank + fast_candidate_limit=4 (and hot-reloaded =2).
	rerankMu.Lock()
	rerankBodies = nil
	rerankMu.Unlock()

	mcpRerank, err := mcpSvc.Handle(ctx, mcpsvc.McpRequest{
		ConnectionID: "conn-hybrid",
		RequestID:    model.NewRequestID(),
		Action:       model.McpActionSearch,
		Workspace:    h.repoA.String(),
		Input:        "gpu memory tuning",
		ClientCwd:    h.repoAPath,
	})
	if err != nil {
		t.Fatalf("MCP rerank search: %v", err)
	}
	rerankRevs := collectEnvelopeRevs(mcpRerank.Envelope)
	if len(rerankRevs) != 4 {
		t.Fatalf("expected fast_candidate_limit=4 items, got %d (%v)", len(rerankRevs), rerankRevs)
	}
	if rerankRevs[0] != revByKey["tune-4"] {
		t.Fatalf("rerank winner %s must be rank 0, got %v", revByKey["tune-4"], rerankRevs)
	}
	rerankMu.Lock()
	capturedMCP := slices.Clone(rerankBodies)
	rerankBodies = nil
	rerankMu.Unlock()
	if len(capturedMCP) == 0 {
		t.Fatalf("expected /rerank HTTP call for MCP search")
	}
	for _, body := range capturedMCP {
		if strings.Contains(body, "SECRET_FORBIDDEN_ROW") {
			t.Fatalf("SECURITY VIOLATION: denied row leaked to MCP /rerank HTTP body: %s", body)
		}
	}

	// WebUI OpsService search across ScopeSelectionAll MUST ALSO strip untrusted repoB & suppressed rows BEFORE Rerank!
	webAll, err := opsSvc.Search(ctx, governance.HumanSearchRequest{
		Text:      "gpu memory tuning",
		Selection: governance.MemoryScopeSelection{Kind: governance.ScopeSelectionAll},
		Limit:     8,
	})
	if err != nil {
		t.Fatalf("WebUI rerank search: %v", err)
	}
	if len(webAll.Result.Candidates) == 0 || webAll.Result.Candidates[0].CandidateID != revByKey["tune-4"] {
		t.Fatalf("WebUI search must promote rerank winner %s to rank 0, got %+v", revByKey["tune-4"], webAll.Result.Candidates)
	}
	for _, c := range webAll.Result.Candidates {
		if c.CandidateID == deniedRepoRev.String() || c.CandidateID == deniedSurfObs.String() {
			t.Fatalf("denied/suppressed row returned in WebUI search: %+v", c)
		}
	}
	rerankMu.Lock()
	capturedWeb := slices.Clone(rerankBodies)
	rerankMu.Unlock()
	if len(capturedWeb) == 0 {
		t.Fatalf("expected /rerank HTTP call for WebUI search")
	}
	for _, body := range capturedWeb {
		if strings.Contains(body, "SECRET_FORBIDDEN_ROW") {
			t.Fatalf("SECURITY VIOLATION: denied row leaked to WebUI /rerank HTTP body: %s", body)
		}
	}

	// Verify hot-reloaded smaller fast_candidate_limit=2.
	cfgFast2 := hybridConfig(stub.BaseURL("/v1"), 2, true)
	mcpSvc.UpdateConfig(cfgFast2, [32]byte{2})
	limited, err := mcpSvc.Handle(ctx, mcpsvc.McpRequest{
		ConnectionID: "conn-hybrid",
		RequestID:    model.NewRequestID(),
		Action:       model.McpActionSearch,
		Workspace:    h.repoA.String(),
		Input:        "gpu memory tuning",
		ClientCwd:    h.repoAPath,
	})
	if err != nil {
		t.Fatalf("MCP fast_candidate_limit=2: %v", err)
	}
	if got := len(collectEnvelopeRevs(limited.Envelope)); got != 2 {
		t.Fatalf("expected hot-reloaded fast_candidate_limit=2 items, got %d", got)
	}

	// 3. Silent fallback to FTS5 when both embedding & rerank fail with HTTP 500.
	failAll.Store(true)
	fallbackMCP, err := mcpSvc.Handle(ctx, mcpsvc.McpRequest{
		ConnectionID: "conn-hybrid",
		RequestID:    model.NewRequestID(),
		Action:       model.McpActionSearch,
		Workspace:    h.repoA.String(),
		Input:        "CUDA out of memory",
		ClientCwd:    h.repoAPath,
	})
	if err != nil {
		t.Fatalf("MCP 500 fallback: %v", err)
	}
	if !slices.Contains(collectEnvelopeRevs(fallbackMCP.Envelope), revByKey["oom"]) {
		t.Fatalf("FTS5 fallback must recall English atom on provider HTTP 500: %+v", fallbackMCP.Envelope)
	}
	if slices.Contains(fallbackMCP.Envelope.Warnings, "source_read_restricted") {
		t.Fatalf("HTTP 500 fallback must not emit false source_read_restricted: %v", fallbackMCP.Envelope.Warnings)
	}

	fallbackWeb, err := opsSvc.Search(ctx, governance.HumanSearchRequest{
		Text:      "CUDA out of memory",
		Selection: repoSel,
		Limit:     8,
	})
	if err != nil {
		t.Fatalf("WebUI 500 fallback: %v", err)
	}
	foundFallbackWeb := false
	for _, c := range fallbackWeb.Result.Candidates {
		if c.CandidateID == revByKey["oom"] {
			foundFallbackWeb = true
		}
	}
	if !foundFallbackWeb {
		t.Fatalf("WebUI must silently fall back to FTS5 on HTTP 500: %+v", fallbackWeb.Result)
	}
}

// TestHangingEmbeddingSilentFTS5FallbackAndDeepRound2Isolation mirrors Rust
// hybrid_search.rs:874 (T-33 / Trap #7):
//   - Case A: Hanging /embeddings (15s timeout vs 750ms Fast MCP) silently falls back to FTS5
//     WITHOUT starving auth into a false "source_read_restricted" warning.
//   - Case B: Hanging /embeddings under WebUI OpsService falls back to FTS5 without false warning.
//   - Case C: Deep Mode gets realistic >750ms budget so 900ms LLM rewrite executes, AND
//     hanging Round-2 /embeddings preserves authorized Round-1 hits cleanly without
//     retroactive stripping or spurious "source_read_restricted".
func TestHangingEmbeddingSilentFTS5FallbackAndDeepRound2Isolation(t *testing.T) {
	h := newSearchHarness(t)
	ctx := context.Background()
	nowUS := time.Now().UTC().UnixMicro()

	_, oomRev, _ := h.seedRepoAtom(
		h.repoA, "gpu-oom", "warns", "CUDA out of memory during batch_size=64",
		model.AtomKindFailure, model.AuthorityUserExplicit, nowUS, nil,
	)
	oomRevStr := oomRev.String()

	// Stub 1: always hangs /embeddings until canceled or stub closes.
	hangStub := testkit.NewDynamicProviderStub(t, func(_ testkit.CapturedRequest, _ <-chan struct{}) testkit.StubResponse {
		return testkit.HangingResponse()
	})
	hangURL := mustBaseURL(hangStub.BaseURL("/v1"))
	hangCfg := config.DefaultConfig()
	hangCfg.Embedding.Enabled = true
	hangCfg.Embedding.BaseURL = hangURL
	hangCfg.Embedding.Model = "mock-embed-v1"
	hangCfg.Embedding.APIKeyEnv = "TEST_API_KEY"
	hangCfg.Embedding.Dimensions = testVecDims
	hangCfg.Embedding.Timeout = mustDurationSec(15)
	hangCfg.Rerank.Enabled = false

	hangEmb, err := llm.NewEmbeddingClient(hangCfg.Embedding, llm.WithEnvLookup(testEnvLookup))
	if err != nil {
		t.Fatal(err)
	}

	// Use real wall clock here because Search deadlines measure real HTTP stall duration.
	realBindings, err := mcpsvc.NewBindingAuthority(h.key)
	if err != nil {
		t.Fatal(err)
	}
	mcpHang, err := mcpsvc.NewActionService(mcpsvc.ServiceConfig{
		Store:           h.st,
		Bindings:        realBindings,
		Config:          &hangCfg,
		DeviceKey:       h.key,
		ReadAuthority:   h.auth,
		EmbeddingClient: hangEmb,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Case A: Fast MCP (750ms budget vs hanging embedding) -> FTS5 hit, zero false source_read_restricted.
	mcpRes, err := mcpHang.Handle(ctx, mcpsvc.McpRequest{
		ConnectionID: "conn-hang-fast",
		RequestID:    model.NewRequestID(),
		Action:       model.McpActionSearch,
		Workspace:    h.repoA.String(),
		Input:        "CUDA out of memory",
		ClientCwd:    h.repoAPath,
	})
	if err != nil {
		t.Fatalf("MCP hanging embedding: %v", err)
	}
	if !slices.Contains(collectEnvelopeRevs(mcpRes.Envelope), oomRevStr) {
		t.Fatalf("hanging embedding must still return FTS5 hit via MCP: %+v", mcpRes.Envelope)
	}
	if slices.Contains(mcpRes.Envelope.Warnings, "source_read_restricted") {
		t.Fatalf("hanging embedding must NOT starve auth into source_read_restricted: %v", mcpRes.Envelope.Warnings)
	}

	// Case B: WebUI OpsService (1s ctx timeout vs hanging embedding) -> FTS5 hit, zero false source_read_restricted.
	effHang, err := config.NewEffectiveConfig(hangCfg)
	if err != nil {
		t.Fatal(err)
	}
	opsHang, err := governance.NewOpsService(h.st, governance.OpsServiceOptions{
		Config:        effHang,
		ReadAuthority: h.auth,
		SearchBackend: &hybridOpsSearchBackend{
			st:        h.st,
			cfg:       hangCfg,
			embClient: hangEmb,
			clk:       search.SystemClock{},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	webCtx, cancelWeb := context.WithTimeout(ctx, 1200*time.Millisecond)
	defer cancelWeb()
	webRes, err := opsHang.Search(webCtx, governance.HumanSearchRequest{
		Text:      "CUDA out of memory",
		Selection: governance.MemoryScopeSelection{Kind: governance.ScopeSelectionRepository, RepositoryID: &h.repoA},
		Limit:     8,
	})
	if err != nil {
		t.Fatalf("WebUI hanging embedding: %v", err)
	}
	foundWeb := false
	for _, c := range webRes.Result.Candidates {
		if c.CandidateID == oomRevStr {
			foundWeb = true
		}
	}
	if !foundWeb {
		t.Fatalf("WebUI hanging embedding must fall back to FTS5: %+v", webRes.Result)
	}
	if slices.Contains(webRes.Result.DegradedReasons, "source_read_restricted") {
		t.Fatalf("WebUI hanging embedding must NOT emit source_read_restricted: %v", webRes.Result.DegradedReasons)
	}

	// Case C: Deep Mode with 900ms LLM rewrite (> Fast's 750ms) + hanging Round-2 /embeddings.
	var llmCalls atomic.Int32
	deepStub := testkit.NewDynamicProviderStub(t, func(req testkit.CapturedRequest, _ <-chan struct{}) testkit.StubResponse {
		switch {
		case strings.HasSuffix(req.Path, "/chat/completions"):
			llmCalls.Add(1)
			return testkit.SlowResponse(
				900*time.Millisecond,
				testkit.OpenAIChatResponse(
					`{"sufficient":false,"rewritten_queries":["CUDA out of memory batch_size"]}`,
					25, 14, 0,
				),
			)
		case strings.HasSuffix(req.Path, "/embeddings"):
			if strings.Contains(req.BodyString(), "batch_size") {
				// Round-2 embedding hangs past Deep Mode's 2s+1s=3s deadline!
				return testkit.HangingResponse()
			}
			return testkit.EmbeddingResponse([][]float32{unitVec(testVecDims, 0)})
		default:
			return testkit.FaultResponse(http.StatusNotFound, "")
		}
	})
	deepURL := mustBaseURL(deepStub.BaseURL("/v1"))
	deepCfg := config.DefaultConfig()
	deepCfg.Llm.Enabled = true
	deepCfg.Llm.Provider = "openai_compatible"
	deepCfg.Llm.BaseURL = deepURL
	deepCfg.Llm.Model = "mock-llm"
	deepCfg.Llm.APIKeyEnv = "TEST_API_KEY"
	deepCfg.Llm.Timeout = mustDurationSec(2)
	deepCfg.Embedding.Enabled = true
	deepCfg.Embedding.BaseURL = deepURL
	deepCfg.Embedding.Model = "mock-embed-v1"
	deepCfg.Embedding.APIKeyEnv = "TEST_API_KEY"
	deepCfg.Embedding.Dimensions = testVecDims
	deepCfg.Embedding.Timeout = mustDurationSec(1)
	deepCfg.Rerank.Enabled = false

	semClient, err := llm.NewSemanticClient(deepCfg.Llm, llm.WithEnvLookup(testEnvLookup))
	if err != nil {
		t.Fatal(err)
	}
	deepEmb, err := llm.NewEmbeddingClient(deepCfg.Embedding, llm.WithEnvLookup(testEnvLookup))
	if err != nil {
		t.Fatal(err)
	}
	quota, err := llm.NewQuotaLedger(h.env.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	mcpDeep, err := mcpsvc.NewActionService(mcpsvc.ServiceConfig{
		Store:           h.st,
		Bindings:        realBindings,
		Config:          &deepCfg,
		DeviceKey:       h.key,
		ReadAuthority:   h.auth,
		SemanticClient:  semClient,
		EmbeddingClient: deepEmb,
		QuotaLedger:     quota,
	})
	if err != nil {
		t.Fatal(err)
	}

	deepRes, err := mcpDeep.Handle(ctx, mcpsvc.McpRequest{
		ConnectionID: "conn-deep-r2-hang",
		RequestID:    model.NewRequestID(),
		Action:       model.McpActionSearch,
		Workspace:    h.repoA.String(),
		Input:        "CUDA out of memory; filter mode=deep",
		ClientCwd:    h.repoAPath,
	})
	if err != nil {
		t.Fatalf("Deep mode search: %v", err)
	}
	if got := llmCalls.Load(); got != 1 {
		t.Fatalf("deep mode must get >750ms budget so 900ms LLM rewrite executes once, got %d", got)
	}
	if !slices.Contains(collectEnvelopeRevs(deepRes.Envelope), oomRevStr) {
		t.Fatalf("Round-2 embedding timeout must preserve authorized Round-1 hit %s, got %+v", oomRevStr, deepRes.Envelope)
	}
	if slices.Contains(deepRes.Envelope.Warnings, "source_read_restricted") {
		t.Fatalf("Round-2 timeout must NEVER emit false source_read_restricted: %v", deepRes.Envelope.Warnings)
	}
}
