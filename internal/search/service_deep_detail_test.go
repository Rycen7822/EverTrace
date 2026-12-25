package search

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/security"
	"evertrace/internal/store"
)

type staticVitality struct {
	mu       sync.Mutex
	snap     VitalityOverlaySnapshot
	weakHits []string
	strong   []string
}

func (v *staticVitality) OverlaySnapshot() VitalityOverlaySnapshot {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.snap
}

func (v *staticVitality) RecordWeakHits(_ context.Context, kind string, ids []string, _ int64) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, id := range ids {
		v.weakHits = append(v.weakHits, kind+":"+id)
	}
	return nil
}

func (v *staticVitality) RecordStrongUse(_ context.Context, kind, id string, _ bool, _ int64) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.strong = append(v.strong, kind+":"+id)
	return nil
}

type stubProcedureRouter struct {
	mu             sync.Mutex
	bridged        []string
	lastBridgeRefs map[string]struct{}
	tracked        []RoutedProcedureItem
	untracked      []model.ProcedureRevision
	bridgeN        atomic.Int32
	trackedN       atomic.Int32
	untrackN       atomic.Int32
}

func (r *stubProcedureRouter) BridgeFromDigests(_ context.Context, _ *store.ReadTx, _, digestRefs map[string]struct{}, limit int) ([]string, error) {
	r.bridgeN.Add(1)
	r.mu.Lock()
	r.lastBridgeRefs = make(map[string]struct{}, len(digestRefs))
	for k := range digestRefs {
		r.lastBridgeRefs[k] = struct{}{}
	}
	r.mu.Unlock()
	if len(r.bridged) > limit {
		return r.bridged[:limit], nil
	}
	return r.bridged, nil
}

func (r *stubProcedureRouter) RouteTracked(_ context.Context, _ TrackedRouteRequest) ([]RoutedProcedureItem, error) {
	r.trackedN.Add(1)
	return r.tracked, nil
}

func (r *stubProcedureRouter) MatchUntracked(_ context.Context, _ UntrackedMatchRequest) ([]model.ProcedureRevision, error) {
	r.untrackN.Add(1)
	return r.untracked, nil
}

func seedRepo(t *testing.T, st *store.Store, id model.RepositoryID, disabled, revoked bool) {
	t.Helper()
	err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertRepository(store.Repository{
			RepositoryID:       id.String(),
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CurrentPath:        "/tmp/" + id.String(),
			UserDisabled:       disabled,
			TrustRevoked:       revoked,
			RecordedAtUS:       1_000,
			PayloadJSON:        `{}`,
		})
	})
	if err != nil {
		t.Fatalf("seedRepo: %v", err)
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

func mustTestDuration(t *testing.T, s string) config.DurationValue {
	t.Helper()
	d, err := config.ParseDuration(s)
	if err != nil {
		t.Fatalf("ParseDuration(%q): %v", s, err)
	}
	return d
}

// TestHangingEmbeddingFallsBackToFTS5WithZeroFalseSourceReadRestricted verifies
// that a hanging embedding endpoint (15s timeout vs 750ms Fast deadline) stops
// >= 250ms before deadline, falls back silently to FTS5, and NEVER emits a
// false "source_read_restricted" warning.
func TestHangingEmbeddingFallsBackToFTS5WithZeroFalseSourceReadRestricted(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	repoID := model.NewRepositoryID()
	repoStr := repoID.String()
	seedRepo(t, st, repoID, false, false)

	oomRev := model.NewRevisionID().String()
	oomAtom := model.NewAtomID().String()
	err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		doc := makeSearchDoc(oomRev, "atom_revision", "CUDA out of memory during batch_size=64", &repoStr, nil)
		doc.SourceRef = strPtr(oomAtom)
		_, err := tx.UpsertSearchDoc(doc)
		return err
	})
	if err != nil {
		t.Fatalf("seed oom: %v", err)
	}

	var embedHits atomic.Int32
	stopCh := make(chan struct{})
	hangSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		embedHits.Add(1)
		select {
		case <-stopCh:
			return
		case <-r.Context().Done():
			return
		case <-time.After(10 * time.Second):
		}
	}))
	defer func() {
		close(stopCh)
		hangSrv.Close()
	}()

	cfg := config.DefaultConfig()
	cfg.Embedding.Enabled = true
	cfg.Embedding.BaseURL = mustTestBaseURL(t, hangSrv.URL+"/v1")
	cfg.Embedding.APIKeyEnv = ""
	cfg.Embedding.Dimensions = 64
	cfg.Embedding.Timeout = mustTestDuration(t, "15s")
	cfg.Rerank.Enabled = false

	embedClient, err := llm.NewEmbeddingClient(cfg.Embedding)
	if err != nil {
		t.Fatalf("NewEmbeddingClient: %v", err)
	}

	// Sub-check A: Tight deadline <= 250ms skips HTTP immediately (0 hits).
	if vec := EmbedSearchQuery(ctx, embedClient, cfg.Embedding, "CUDA out of memory", time.Now().Add(150*time.Millisecond), nil); vec != nil {
		t.Fatalf("expected nil embedding under LocalFallbackReserve")
	}
	if embedHits.Load() != 0 {
		t.Fatalf("expected 0 HTTP hits when remaining <= 250ms, got %d", embedHits.Load())
	}

	// Sub-check B: Full Service.Search in Fast mode (750ms deadline) returns FTS5 hit
	// with ZERO false "source_read_restricted" warning!
	svc := &Service{
		Store:           st,
		Config:          &cfg,
		EmbeddingClient: embedClient,
	}
	start := time.Now()
	res, err := svc.Search(ctx, SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: repoID.String(),
		Input:     "CUDA out of memory",
	})
	if err != nil {
		t.Fatalf("Service.Search: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed > 1200*time.Millisecond {
		t.Fatalf("hanging embedder overran Fast deadline: elapsed=%v", elapsed)
	}
	if len(res.Items) == 0 || res.Items[0].ObjectRevisionRef != oomRev {
		t.Fatalf("hanging embedding must fall back to FTS5 hit %s, got %+v", oomRev, res)
	}
	if slices.Contains(res.Warnings, "source_read_restricted") {
		t.Fatalf("hanging embedding emitted FALSE source_read_restricted warning: %v", res.Warnings)
	}
	if embedHits.Load() < 1 {
		t.Fatalf("expected hanging embed server to be attempted once")
	}
}

// TestPostAuthDeepRound2AndRerankIsolationAndRound2TimeoutImmunity proves:
// 1. Forbidden/blocked rows NEVER appear in Deep Round-2 LLM or Rerank HTTP bodies or NextRefs.
// 2. Rerank keeps exact-ID hits ahead of reordered non-exact hits and falls back silently on HTTP 500.
// 3. Round-2 hanging embedding timeout NEVER strips authorized Round-1 hits or emits false source_read_restricted.
func TestPostAuthDeepRound2AndRerankIsolationAndRound2TimeoutImmunity(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()

	repoOK := model.NewRepositoryID()
	repoBlocked := model.NewRepositoryID()
	seedRepo(t, st, repoOK, false, false)
	seedRepo(t, st, repoBlocked, true, false) // user_disabled=true!

	okStr := repoOK.String()
	blkStr := repoBlocked.String()

	revExact := model.NewRevisionID().String()
	revR1 := model.NewRevisionID().String()
	revR2 := model.NewRevisionID().String()
	revForbidden := model.NewRevisionID().String()

	err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		docs := []store.SearchDoc{
			makeSearchDoc(revExact, "atom_revision", "exact anchor canary", &okStr, nil),
			makeSearchDoc(revR1, "atom_revision", "alpha database retry backoff sqlite", &okStr, nil),
			makeSearchDoc(revR2, "atom_revision", "sqlite busy_timeout mitigation pattern", &okStr, nil),
			makeSearchDoc(revForbidden, "atom_revision", "alpha SECRET_FORBIDDEN_ROW should never egress", &blkStr, nil),
		}
		for _, d := range docs {
			if _, err := tx.UpsertSearchDoc(d); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seed docs: %v", err)
	}

	var (
		mu              sync.Mutex
		llmBodies       []string
		rerankBodies    []string
		hangRound2Embed atomic.Bool
		rerankFail      atomic.Bool
	)
	stopCh := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		bodyStr := string(bodyBytes)

		switch {
		case strings.HasSuffix(r.URL.Path, "/chat/completions"):
			mu.Lock()
			llmBodies = append(llmBodies, bodyStr)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"stop","message":{"content":"{\"sufficient\":false,\"rewritten_queries\":[\"sqlite busy_timeout mitigation\"]}"}}],"usage":{"prompt_tokens":20,"completion_tokens":12}}`))

		case strings.HasSuffix(r.URL.Path, "/rerank"):
			mu.Lock()
			rerankBodies = append(rerankBodies, bodyStr)
			mu.Unlock()
			if rerankFail.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{}`))
				return
			}
			// Score the busy_timeout doc highest so Rerank moves revR2 ahead of revR1!
			var req struct {
				Documents []string `json:"documents"`
			}
			_ = json.Unmarshal(bodyBytes, &req)
			var results []map[string]any
			for i, doc := range req.Documents {
				score := 0.20
				if strings.Contains(doc, "busy_timeout") {
					score = 0.99
				}
				results = append(results, map[string]any{
					"index":           i,
					"relevance_score": score,
				})
			}
			respBytes, _ := json.Marshal(map[string]any{"results": results})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(respBytes)

		case strings.HasSuffix(r.URL.Path, "/embeddings"):
			if hangRound2Embed.Load() && strings.Contains(bodyStr, "busy_timeout") {
				select {
				case <-stopCh:
					return
				case <-r.Context().Done():
					return
				case <-time.After(10 * time.Second):
				}
				return
			}
			vec := make([]float32, 64)
			vec[0] = 1.0
			respBytes, _ := json.Marshal(map[string]any{
				"data": []map[string]any{{"index": 0, "embedding": vec}},
			})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(respBytes)
		}
	}))
	defer func() {
		close(stopCh)
		srv.Close()
	}()

	envLookup := func(k string) (string, bool) { return "test-secret-key", true }
	baseURL := mustTestBaseURL(t, srv.URL+"/v1")

	cfg := config.DefaultConfig()
	cfg.Llm.Enabled = true
	cfg.Llm.Provider = "openai_compatible"
	cfg.Llm.BaseURL = baseURL
	cfg.Llm.Model = "test-model"
	cfg.Llm.APIKeyEnv = "TEST_KEY"
	cfg.Llm.Timeout = mustTestDuration(t, "2s")
	cfg.Rerank.Enabled = true
	cfg.Rerank.BaseURL = baseURL
	cfg.Rerank.Model = "test-rerank"
	cfg.Rerank.APIKeyEnv = ""
	cfg.Rerank.TopN = 6
	cfg.Rerank.Timeout = mustTestDuration(t, "2s")
	cfg.Embedding.Enabled = true
	cfg.Embedding.BaseURL = baseURL
	cfg.Embedding.Model = "test-embed"
	cfg.Embedding.APIKeyEnv = ""
	cfg.Embedding.Dimensions = 64
	cfg.Embedding.Timeout = mustTestDuration(t, "1s")
	cfg.Search.DeepMaxRounds = 2
	cfg.Search.DeepCandidateLimit = 6

	semClient, err := llm.NewSemanticClient(cfg.Llm, llm.WithEnvLookup(envLookup))
	if err != nil {
		t.Fatalf("NewSemanticClient: %v", err)
	}
	rrClient, err := llm.NewRerankClient(cfg.Rerank)
	if err != nil {
		t.Fatalf("NewRerankClient: %v", err)
	}
	embClient, err := llm.NewEmbeddingClient(cfg.Embedding)
	if err != nil {
		t.Fatalf("NewEmbeddingClient: %v", err)
	}

	svc := &Service{
		Store:           st,
		Config:          &cfg,
		SemanticClient:  semClient,
		RerankClient:    rrClient,
		EmbeddingClient: embClient,
	}

	// Case 1: Unscoped @active search returns both ok & forbidden docs from FTS5,
	// Authorization MUST block revForbidden BEFORE LLM rewrite & Rerank!
	res, err := svc.Search(ctx, SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: "@active",
		Input:     "alpha; filter mode=deep",
		Refs:      []string{revExact},
	})
	if err != nil {
		t.Fatalf("Deep Search: %v", err)
	}
	// Exact hit MUST stay #0 even after Round-2 fusion and Rerank!
	if len(res.Items) < 3 || res.Items[0].ObjectRevisionRef != revExact {
		t.Fatalf("expected exact hit #0=%s and >=3 items (R1+R2), got %+v", revExact, res.Items)
	}
	// Round-2 found revR2 and Rerank moved revR2 ahead of revR1!
	if res.Items[1].ObjectRevisionRef != revR2 {
		t.Fatalf("expected reranked R2 hit #1=%s, got %+v", revR2, res.Items)
	}
	// Verify SECRET_FORBIDDEN_ROW NEVER appeared in LLM prompt, Rerank body, Items, or NextRefs!
	mu.Lock()
	if len(llmBodies) == 0 || len(rerankBodies) == 0 {
		t.Fatalf("expected both LLM and Rerank calls, got llm=%d rerank=%d", len(llmBodies), len(rerankBodies))
	}
	for _, b := range llmBodies {
		if strings.Contains(b, "SECRET_FORBIDDEN_ROW") {
			t.Fatalf("SECURITY VIOLATION: forbidden row leaked into Deep Round-2 LLM body!")
		}
	}
	for _, b := range rerankBodies {
		if strings.Contains(b, "SECRET_FORBIDDEN_ROW") {
			t.Fatalf("SECURITY VIOLATION: forbidden row leaked into Rerank HTTP body!")
		}
	}
	mu.Unlock()
	for _, it := range res.Items {
		if it.ObjectRevisionRef == revForbidden || strings.Contains(it.Text, "SECRET_FORBIDDEN_ROW") {
			t.Fatalf("SECURITY VIOLATION: forbidden row appeared in Items!")
		}
	}
	if slices.Contains(res.NextRefs, revForbidden) {
		t.Fatalf("SECURITY VIOLATION: blocked candidate leaked into NextRefs: %v", res.NextRefs)
	}

	// Case 2: Rerank HTTP 500 silently falls back without failing search, preserving pre-rerank order (revR1 ahead of revR2).
	rerankFail.Store(true)
	resFallback, err := svc.Search(ctx, SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: repoOK.String(),
		Input:     "alpha; filter mode=deep",
		Refs:      []string{revExact},
	})
	if err != nil || len(resFallback.Items) < 3 || resFallback.Items[0].ObjectRevisionRef != revExact || resFallback.Items[1].ObjectRevisionRef != revR1 {
		t.Fatalf("rerank HTTP 500 fallback failed: res=%+v err=%v", resFallback, err)
	}
	rerankFail.Store(false)

	// Case 3: Round-2 embedding hangs past deadline -> MUST preserve authorized Round-1 hit
	// with ZERO false "source_read_restricted" warning!
	hangRound2Embed.Store(true)
	resTimeout, err := svc.Search(ctx, SearchRequest{
		RequestID:        model.NewRequestID().String(),
		Workspace:        repoOK.String(),
		Input:            "alpha; filter mode=deep",
		DeadlineOverride: 1100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Round-2 timeout search err: %v", err)
	}
	foundR1 := false
	for _, it := range resTimeout.Items {
		if it.ObjectRevisionRef == revR1 {
			foundR1 = true
		}
	}
	if !foundR1 {
		t.Fatalf("Round-2 timeout must preserve authorized Round-1 hit %s, got %+v", revR1, resTimeout)
	}
	if slices.Contains(resTimeout.Warnings, "source_read_restricted") {
		t.Fatalf("Round-2 timeout must NEVER emit false source_read_restricted: %v", resTimeout.Warnings)
	}
}

// TestDeepSearchAdmissionGatedDailyQuota verifies:
// - Pre-send MissingSecret charges 0 calls/tokens.
// - Semaphore queue timeout charges 0 calls/tokens.
// - Invalid JSON schema response STILL settles provider-reported tokens & enforces max_tokens <= 512.
// - Daily call budget persists across NewQuotaLedger restart and denies further calls with 0 HTTP hits.
func TestDeepSearchAdmissionGatedDailyQuota(t *testing.T) {
	dataDir := t.TempDir()
	ledger, err := llm.NewQuotaLedger(dataDir)
	if err != nil {
		t.Fatalf("NewQuotaLedger: %v", err)
	}

	var (
		hits         atomic.Int32
		capMu        sync.Mutex
		maxTokensLog []uint64
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		body, _ := io.ReadAll(r.Body)
		var parsed map[string]any
		if json.Unmarshal(body, &parsed) == nil {
			if mt, ok := parsed["max_tokens"].(float64); ok {
				capMu.Lock()
				maxTokensLog = append(maxTokensLog, uint64(mt))
				capMu.Unlock()
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			// Invalid JSON schema content, valid provider token usage!
			_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"stop","message":{"content":"not-valid-json"}}],"usage":{"prompt_tokens":25,"completion_tokens":15}}`))
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"stop","message":{"content":"{\"sufficient\":false,\"rewritten_queries\":[\"CUDA out of memory\",\"CUDA out of memory\"]}"}}],"usage":{"prompt_tokens":30,"completion_tokens":10}}`))
	}))
	defer srv.Close()

	llmCfg := config.DefaultConfig().Llm
	llmCfg.Enabled = true
	llmCfg.Provider = "openai_compatible"
	llmCfg.BaseURL = mustTestBaseURL(t, srv.URL+"/v1")
	llmCfg.Model = "test-model"
	llmCfg.APIKeyEnv = "TEST_DEEP_KEY"
	llmCfg.Timeout = mustTestDuration(t, "2s")
	llmCfg.DailyCallBudget = 2
	llmCfg.MaxConcurrency = 1

	searchCfg := config.DefaultConfig().Search
	searchCfg.DeepMaxRounds = 2
	r1 := []SearchCandidate{{CandidateID: "c1", ObjectKind: "atom_revision", Text: "partial snippet"}}
	nowUS := time.Now().UnixMicro()

	// 1. Pre-send failure (MissingSecret) -> 0 HTTP hits, 0 quota charged.
	missingClient, err := llm.NewSemanticClient(llmCfg, llm.WithEnvLookup(func(string) (string, bool) { return "", false }))
	if err != nil {
		t.Fatalf("missingClient: %v", err)
	}
	if qs := RewriteDeepQueries(context.Background(), missingClient, ledger, nil, llmCfg, searchCfg, "显存爆了", r1, time.Now().Add(5*time.Second), nil); len(qs) != 0 {
		t.Fatalf("expected empty on MissingSecret, got %v", qs)
	}
	if hits.Load() != 0 || !ledger.InteractiveUsage(nowUS).IsZero() {
		t.Fatalf("pre-send failure charged quota! hits=%d usage=%+v", hits.Load(), ledger.InteractiveUsage(nowUS))
	}

	// 2. Semaphore queue timeout -> 0 HTTP hits, 0 quota charged.
	sem := llm.NewDynamicSemaphore(1)
	held, err := sem.Acquire(context.Background())
	if err != nil {
		t.Fatalf("sem.Acquire: %v", err)
	}
	semClient, err := llm.NewSemanticClient(
		llmCfg,
		llm.WithSemaphore(sem),
		llm.WithEnvLookup(func(string) (string, bool) { return "secret", true }),
	)
	if err != nil {
		t.Fatalf("semClient: %v", err)
	}
	if qs := RewriteDeepQueries(context.Background(), semClient, ledger, nil, llmCfg, searchCfg, "显存爆了", r1, time.Now().Add(620*time.Millisecond), nil); len(qs) != 0 {
		t.Fatalf("expected empty on semaphore timeout, got %v", qs)
	}
	held.Release()
	if hits.Load() != 0 || !ledger.InteractiveUsage(nowUS).IsZero() {
		t.Fatalf("semaphore timeout charged quota! hits=%d usage=%+v", hits.Load(), ledger.InteractiveUsage(nowUS))
	}

	// 3. Call 1: Invalid JSON schema still settles 25 in / 15 out / 1 call and caps max_tokens=512.
	if qs := RewriteDeepQueries(context.Background(), semClient, ledger, nil, llmCfg, searchCfg, "显存爆了", r1, time.Now().Add(5*time.Second), nil); len(qs) != 0 {
		t.Fatalf("expected empty on invalid schema, got %v", qs)
	}
	u1 := ledger.InteractiveUsage(nowUS)
	if u1.Calls != 1 || u1.InputTokens != 25 || u1.OutputTokens != 15 {
		t.Fatalf("expected settled usage after invalid schema (1,25,15), got %+v", u1)
	}

	// 4. Call 2: Valid deduplicated rewrite exhausts daily_call_budget=2.
	qs2 := RewriteDeepQueries(context.Background(), semClient, ledger, nil, llmCfg, searchCfg, "显存爆了", r1, time.Now().Add(5*time.Second), nil)
	if len(qs2) != 1 || qs2[0] != "CUDA out of memory" {
		t.Fatalf("expected deduplicated [CUDA out of memory], got %v", qs2)
	}
	capMu.Lock()
	if len(maxTokensLog) != 2 || maxTokensLog[0] != 512 || maxTokensLog[1] != 512 {
		t.Fatalf("expected strict 512 max_tokens cap on both calls, got %v", maxTokensLog)
	}
	capMu.Unlock()

	// 5. Call 3: Denied by quota with 0 HTTP hits (even after reopening ledger from disk!).
	reopened, err := llm.NewQuotaLedger(dataDir)
	if err != nil {
		t.Fatalf("reopen NewQuotaLedger: %v", err)
	}
	if qs3 := RewriteDeepQueries(context.Background(), semClient, reopened, nil, llmCfg, searchCfg, "显存爆了", r1, time.Now().Add(5*time.Second), nil); len(qs3) != 0 {
		t.Fatalf("expected empty after daily budget exhausted, got %v", qs3)
	}
	if hits.Load() != 2 {
		t.Fatalf("expected 0 extra HTTP hits after budget exhausted, got %d", hits.Load())
	}
}

func TestZeroHitOnlyDormantFallbackAndVitalityRecording(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	repoID := model.NewRepositoryID()
	repoStr := repoID.String()
	seedRepo(t, st, repoID, false, false)

	dormantIDs := make(map[string]struct{})
	err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		// Seed 5 dormant atoms and 1 raw evidence surface.
		for i := 0; i < 5; i++ {
			rev := model.NewRevisionID().String()
			atomID := model.NewAtomID().String()
			dormantIDs[atomID] = struct{}{}
			d := makeSearchDoc(rev, "atom_revision", fmt.Sprintf("dormant memory item %d archive", i), &repoStr, nil)
			d.SourceRef = strPtr(atomID)
			if _, err := tx.UpsertSearchDoc(d); err != nil {
				return err
			}
		}
		ev := store.SearchDoc{
			DocID:                 "ev:1",
			RowVariant:            SearchEvidenceSurface,
			CandidateID:           strPtr("ev:1"),
			SourceRef:             strPtr(model.SourceObservationIDFromDigest([32]byte{0x44}).String()),
			SourceKind:            strPtr(SearchEvidenceSurface),
			InstructionAuthority:  "none",
			ContentTrust:          strPtr("observed"),
			CaptureCompleteness:   strPtr("complete"),
			RepositoryID:          &repoStr,
			Text:                  "unrelated raw evidence turn",
			TimeDomain:            "recorded",
			RetrievalCompleteness: "complete",
		}
		_, err := tx.UpsertSearchDoc(ev)
		return err
	})
	if err != nil {
		t.Fatalf("seed dormant: %v", err)
	}

	vit := &staticVitality{snap: VitalityOverlaySnapshot{DormantIDs: dormantIDs}}
	cfg := config.DefaultConfig()
	cfg.Search.FastCandidateLimit = 10
	svc := &Service{
		Store:            st,
		Config:           &cfg,
		Vitality:         vit,
		VitalityRecorder: vit,
	}

	// Query matching only dormant atoms (NOT the raw evidence surface because "item" isn't in ev).
	res, err := svc.Search(ctx, SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: repoID.String(),
		Input:     "dormant memory item",
	})
	if err != nil {
		t.Fatalf("Search dormant fallback: %v", err)
	}
	if len(res.Items) != DormantFallbackMaxItems {
		t.Fatalf("expected <= %d dormant fallback items, got %d", DormantFallbackMaxItems, len(res.Items))
	}
	for _, it := range res.Items {
		if it.Applicability != "dormant_fallback" {
			t.Fatalf("expected applicability=dormant_fallback, got %+v", it)
		}
	}
	if !slices.Contains(res.Warnings, "dormant_fallback_results") {
		t.Fatalf("missing dormant_fallback_results warning: %v", res.Warnings)
	}
	// Weak hits MUST NOT be recorded for dormant fallback results!
	if len(vit.weakHits) != 0 {
		t.Fatalf("dormant fallback must NOT record weak hits: %v", vit.weakHits)
	}
	// Verify OnlyDormant overlay never allows raw evidence surfaces even if their text matches.
	if (&VitalitySearchOverlay{Mode: VitalityOnlyDormant, Overlay: vit.snap}).Allows(store.SearchDoc{
		DocID:      "ev:match",
		RowVariant: SearchEvidenceSurface,
		Text:       "dormant memory item",
	}) {
		t.Fatalf("VitalityOnlyDormant must reject raw evidence_surface rows")
	}
}

func TestHistoryCodeEvolutionChainAndGetGroundedEvidenceWindow(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	repoID := model.NewRepositoryID()
	repoStr := repoID.String()
	seedRepo(t, st, repoID, false, false)

	var rawKey [security.DeviceKeyLength]byte
	rawKey[0] = 2
	key, err := security.DeviceKeyFromBytes(2, rawKey)
	if err != nil {
		t.Fatalf("DeviceKeyFromBytes: %v", err)
	}

	// Seed 15 successful edit surfaces + 2 failed edits for history:<file>,
	// plus a stream of 8 message turns for Get ±1 window testing!
	var obsIDs [10]model.SourceObservationID
	for i := range obsIDs {
		var d [32]byte
		d[0] = byte(i + 1)
		obsIDs[i] = model.SourceObservationIDFromDigest(d)
	}

	err = st.WithWriteTx(ctx, func(tx *store.Tx) error {
		// 14 successful edits for router.go (should cap at latest 12 steps, next_refs <= 8).
		for i := 0; i < 14; i++ {
			var d [32]byte
			d[0] = 0xa0
			d[1] = byte(i + 1)
			oID := model.SourceObservationIDFromDigest(d)
			rID := model.SourceReceiptIDFromDigest(d)
			surf := fmt.Sprintf("edit_file internal/router.go step %d change api_key=super_secret_key_999999999", i+1)
			if err := tx.UpsertSourceRecord(store.SourceRecord{
				SourceObservationID:  oID.String(),
				SourceReceiptID:      rID.String(),
				SourceInstanceID:     "hist-stream",
				SourceRevision:       "rev1",
				SourceRecordIdentity: fmt.Sprintf("rec-%d", i),
				SourceSessionRef:     "sess-hist",
				SourceKind:           "codex_session_jsonl",
				ObservationRole:      "tool",
				ArchiveMode:          "exact",
				SourceSequence:       int64(i + 1),
				CasRef:               model.CasIDFromDigest(d).String(),
				ProtectedLength:      int64(len(surf)),
				OriginalLength:       int64(len(surf)),
				EventTimeUS:          int64(1_700_000_000_000_000 + i*1_000_000),
				RecordedAtUS:         int64(1_700_000_000_000_000 + i*1_000_000),
				RepositoryID:         &repoStr,
				SurfaceText:          &surf,
				ReceiptJSON:          `{}`,
				ObservationJSON:      `{}`,
			}); err != nil {
				return err
			}
		}
		// Failed edit MUST be excluded by failure markers!
		failD := [32]byte{0xf0}
		failSurf := "apply_patch internal/router.go patch failed: not found in the file"
		if err := tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID:  model.SourceObservationIDFromDigest(failD).String(),
			SourceReceiptID:      model.SourceReceiptIDFromDigest(failD).String(),
			SourceInstanceID:     "hist-stream",
			SourceRevision:       "rev1",
			SourceRecordIdentity: "rec-fail",
			SourceSessionRef:     "sess-hist",
			SourceKind:           "codex_session_jsonl",
			ObservationRole:      "tool",
			ArchiveMode:          "exact",
			SourceSequence:       99,
			CasRef:               model.CasIDFromDigest(failD).String(),
			ProtectedLength:      int64(len(failSurf)),
			OriginalLength:       int64(len(failSurf)),
			EventTimeUS:          1_700_000_999_000_000,
			RecordedAtUS:         1_700_000_999_000_000,
			RepositoryID:         &repoStr,
			SurfaceText:          &failSurf,
			ReceiptJSON:          `{}`,
			ObservationJSON:      `{}`,
		}); err != nil {
			return err
		}

		// Seed 8 sequential message turns (seq 1..8) for ±1 provenance window testing.
		for seq := 1; seq <= 8; seq++ {
			oID := obsIDs[seq]
			var rDig [32]byte
			rDig[0] = 0x50
			rDig[1] = byte(seq)
			longSuffix := strings.Repeat("x", 900) // > 800B to verify UTF-8 truncation!
			surf := fmt.Sprintf("turn-%d context %s", seq, longSuffix)
			if err := tx.UpsertSourceRecord(store.SourceRecord{
				SourceObservationID:  oID.String(),
				SourceReceiptID:      model.SourceReceiptIDFromDigest(rDig).String(),
				SourceInstanceID:     "msg-stream",
				SourceRevision:       "v1",
				SourceRecordIdentity: fmt.Sprintf("msg-%d", seq),
				SourceSessionRef:     "sess-msg",
				SourceKind:           "codex_session_jsonl",
				ObservationRole:      "message",
				ArchiveMode:          "exact",
				SourceSequence:       int64(seq),
				CasRef:               model.CasIDFromDigest(rDig).String(),
				ProtectedLength:      int64(len(surf)),
				OriginalLength:       int64(len(surf)),
				EventTimeUS:          int64(seq * 1000),
				RecordedAtUS:         int64(seq * 1000),
				RepositoryID:         &repoStr,
				SurfaceText:          &surf,
				ReceiptJSON:          `{}`,
				ObservationJSON:      `{}`,
			}); err != nil {
				return err
			}
		}

		// Seed an Atom referencing seq 3 and seq 6 (so anchors={3,6}, ±1 neighbors={2,4,5,7} -> 6 total:
		// 4 inlined <= 800B each, 2 overflow + extra sdig refs into next_refs <= 8!).
		atomID := model.NewAtomID()
		revID := model.NewRevisionID()
		srcObs := codec.NonNilSlice[model.SourceObservationID]{obsIDs[3], obsIDs[6]}
		slices.Sort(srcObs)
		atomObj := model.Atom{
			AtomID:                atomID,
			RevisionID:            revID,
			Kind:                  model.AtomKindFact,
			EpistemicStatus:       model.EpistemicUnverified,
			LifecycleStatus:       model.AtomLifecycleActive,
			Authority:             model.AuthorityAgentInferred,
			Value:                 model.AtomValue{Subject: "SQLite", Predicate: "mode", Text: "Use WAL mode with api_key=leak_me_1234567890", Qualifiers: codec.NonNilSlice[model.SemanticQualifier]{}, CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{}},
			Scope:                 model.RepositoryScope(repoID),
			ConditionIRVersion:    1,
			ApplicabilityExpr:     model.ApplicabilityAlways(),
			ValidityInterval:      model.ValidityInterval{ValidFromUS: 1},
			Provenance:            codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed},
			SourceObservationRefs: srcObs,
			EvidenceRefs:          codec.NonNilSlice[string]{"sdig:0194b838-1b7c-7000-8000-000000000001"},
			CreatedAtUS:           100,
		}
		payloadBytes, err := json.Marshal(atomObj)
		if err != nil {
			return err
		}
		return tx.UpsertAtom(store.Atom{
			RevisionID:      revID.String(),
			AtomID:          atomID.String(),
			IsCurrent:       true,
			Kind:            "fact",
			ScopeKind:       "repository",
			RepositoryID:    &repoStr,
			LifecycleStatus: "active",
			EpistemicStatus: "unverified",
			Authority:       "agent_inferred",
			Subject:         "SQLite",
			Predicate:       "mode",
			Text:            atomObj.Value.Text,
			CreatedAtUS:     100,
			OccurredAtUS:    100,
			IngestedAtUS:    100,
			PayloadJSON:     string(payloadBytes),
		})
	})
	if err != nil {
		t.Fatalf("seed history/get: %v", err)
	}

	vit := &staticVitality{}
	svc := &Service{
		Store:            st,
		DeviceKey:        key,
		VitalityRecorder: vit,
	}

	// 1. Test `history:router.go`
	histRes, err := svc.Get(ctx, GetRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: repoID.String(),
		Input:     "history:router.go",
	})
	if err != nil {
		t.Fatalf("Get history: %v", err)
	}
	if histRes.Status != StatusOk || len(histRes.Items) != 1 || histRes.Items[0].Kind != "code_evolution_chain" {
		t.Fatalf("unexpected history result: %+v", histRes)
	}
	if strings.Contains(histRes.Items[0].Text, "super_secret_key_999999999") {
		t.Fatalf("secret leaked in history snippet!")
	}
	var chain struct {
		StepCount int                 `json:"step_count"`
		Steps     []CodeEvolutionStep `json:"steps"`
	}
	if err := json.Unmarshal([]byte(histRes.Items[0].Text), &chain); err != nil {
		t.Fatalf("unmarshal history payload: %v", err)
	}
	if chain.StepCount != CodeEvolutionMaxSteps || len(chain.Steps) != CodeEvolutionMaxSteps {
		t.Fatalf("expected %d latest steps (excluding failed edit), got %d", CodeEvolutionMaxSteps, chain.StepCount)
	}
	// Latest 12 of 14 means steps 3..14!
	if !strings.Contains(chain.Steps[0].Snippet, "step 3 ") || !strings.Contains(chain.Steps[11].Snippet, "step 14 ") {
		t.Fatalf("expected latest 12 steps (3..14), got first=%q last=%q", chain.Steps[0].Snippet, chain.Steps[11].Snippet)
	}
	if len(histRes.NextRefs) != CodeEvolutionMaxNextRefs {
		t.Fatalf("expected %d next_refs, got %d", CodeEvolutionMaxNextRefs, len(histRes.NextRefs))
	}

	// 2. Test `Get` on Atom -> ±1 provenance window (<= 4 × 800B, next_refs <= 8, output redaction, strong use!).
	var atomIDStr string
	_ = st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		stmt, _, _ := rx.Conn().Prepare(`SELECT atom_id FROM atoms LIMIT 1`)
		defer stmt.Close()
		if stmt.Step() {
			atomIDStr = stmt.ColumnText(0)
		}
		return nil
	})
	getRes, err := svc.Get(ctx, GetRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: repoID.String(),
		Input:     atomIDStr,
	})
	if err != nil {
		t.Fatalf("Get atom: %v", err)
	}
	if getRes.Status != StatusOk {
		t.Fatalf("expected StatusOk, got %+v", getRes)
	}
	if strings.Contains(getRes.Items[0].Text, "leak_me_1234567890") {
		t.Fatalf("secret leaked in Get atom output!")
	}
	// 1 primary atom item + 4 inlined evidence_surface items!
	if len(getRes.Items) != 1+GetMaxEvidenceItems {
		t.Fatalf("expected 1 primary + %d evidence window items, got %d", GetMaxEvidenceItems, len(getRes.Items))
	}
	for i := 1; i < len(getRes.Items); i++ {
		if getRes.Items[i].Kind != SearchEvidenceSurface {
			t.Fatalf("item %d expected evidence_surface, got %s", i, getRes.Items[i].Kind)
		}
		// 800B + "..." = 803B max.
		if len(getRes.Items[i].Text) > GetEvidenceSnippetBytes+3 {
			t.Fatalf("evidence window item %d exceeded 800B cap: len=%d", i, len(getRes.Items[i].Text))
		}
	}
	// Overflowed ±1 neighbors + sdig ref go into NextRefs (<= 8), and seq 1 & seq 8 (outside ±1 of {3,6}) MUST NOT appear!
	if len(getRes.NextRefs) == 0 || len(getRes.NextRefs) > GetMaxNextRefs {
		t.Fatalf("expected 1..=%d next_refs, got %v", GetMaxNextRefs, getRes.NextRefs)
	}
	for _, it := range getRes.Items[1:] {
		if it.ObjectRef == obsIDs[1].String() || it.ObjectRef == obsIDs[8].String() {
			t.Fatalf("turn outside ±1 window leaked into evidence items: %s", it.ObjectRef)
		}
	}
	if len(vit.strong) != 1 || vit.strong[0] != "atom:"+atomIDStr {
		t.Fatalf("expected strong vitality use recorded for atom, got %v", vit.strong)
	}

	// 3. Test Get payload > 8192B truncation.
	bigRev := model.NewRevisionID().String()
	bigAtom := model.NewAtomID().String()
	bigText := strings.Repeat("Z", GetPayloadMaxBytes+500)
	_ = st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertAtom(store.Atom{
			RevisionID: bigRev, AtomID: bigAtom, IsCurrent: true,
			Kind: "fact", ScopeKind: "repository", RepositoryID: &repoStr,
			LifecycleStatus: "active", EpistemicStatus: "unverified", Authority: "agent_inferred",
			Subject: "big", Predicate: "blob", Text: "big",
			CreatedAtUS: 10, OccurredAtUS: 10, IngestedAtUS: 10,
			PayloadJSON: bigText,
		})
	})
	bigRes, err := svc.Get(ctx, GetRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: repoID.String(),
		Input:     bigAtom,
	})
	if err != nil {
		t.Fatalf("Get big atom: %v", err)
	}
	if !bigRes.Truncated || bigRes.Items[0].Text != "" || !slices.Contains(bigRes.Warnings, "payload_available_by_local_object_ref") {
		t.Fatalf("expected >8192B payload truncation, got %+v", bigRes)
	}
}

func TestNormativeResolutionPrecedenceAndSupersessionAndCore(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	taskID := model.NewTaskID()
	repoStr := repoID.String()
	wtStr := wtID.String()
	taskStr := taskID.String()

	// 1. Repository policy rule vs Task user_explicit rule with identical NormativeKey -> Task shadows Repo!
	repoRuleRev := model.NewRevisionID()
	repoRuleAtom := model.NewAtomID()
	taskRuleRev := model.NewRevisionID()
	taskRuleAtom := model.NewAtomID()

	// 2. Explicit atom_supersedes: newer rule explicitly supersedes older rule!
	oldRuleRev := model.NewRevisionID()
	oldRuleAtom := model.NewAtomID()
	newRuleRev := model.NewRevisionID()
	newRuleAtom := model.NewAtomID()

	// 3. Global L3 Core membership with valid support_contract -> Active + InheritedGlobalConstraints!
	coreRev := model.NewRevisionID()
	coreAtom := model.NewAtomID()
	coreMemRev := model.NewRevisionID()
	coreMemID := model.NewCoreMembershipID()
	scRev := model.NewRevisionID()

	err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		upsert := func(a model.Atom, repo, wt, task *string) error {
			b, _ := json.Marshal(a)
			return tx.UpsertAtom(store.Atom{
				RevisionID: a.RevisionID.String(), AtomID: a.AtomID.String(), IsCurrent: true,
				Kind: string(a.Kind), ScopeKind: string(a.Scope.Kind),
				RepositoryID: repo, WorktreeID: wt, TaskID: task,
				LifecycleStatus: "active", EpistemicStatus: "not_applicable", Authority: string(a.Authority),
				Subject: a.Value.Subject, Predicate: a.Value.Predicate, Text: a.Value.Text,
				CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: string(b),
			})
		}

		// Same NormativeKey ("formatter", "must_use")
		if err := upsert(model.Atom{
			AtomID: repoRuleAtom, RevisionID: repoRuleRev, Kind: model.AtomKindConstraint,
			EpistemicStatus: model.EpistemicNotApplicable, LifecycleStatus: model.AtomLifecycleActive,
			Authority: model.AuthorityProjectPolicy, Scope: model.RepositoryScope(repoID),
			ApplicabilityExpr: model.ApplicabilityAlways(), ValidityInterval: model.ValidityInterval{ValidFromUS: 1},
			Value: model.AtomValue{Subject: "formatter", Predicate: "must_use", Text: "Use prettier"},
		}, &repoStr, nil, nil); err != nil {
			return err
		}
		if err := upsert(model.Atom{
			AtomID: taskRuleAtom, RevisionID: taskRuleRev, Kind: model.AtomKindConstraint,
			EpistemicStatus: model.EpistemicNotApplicable, LifecycleStatus: model.AtomLifecycleActive,
			Authority: model.AuthorityUserExplicit, Scope: model.TaskScope(taskID),
			ApplicabilityExpr: model.ApplicabilityAlways(), ValidityInterval: model.ValidityInterval{ValidFromUS: 1},
			Value: model.AtomValue{Subject: "formatter", Predicate: "must_use", Text: "Use gofmt for this task"},
		}, nil, nil, &taskStr); err != nil {
			return err
		}

		// Supersession pair (different subjects, explicit atom_supersedes edge new -> old)
		if err := upsert(model.Atom{
			AtomID: oldRuleAtom, RevisionID: oldRuleRev, Kind: model.AtomKindDecision,
			EpistemicStatus: model.EpistemicNotApplicable, LifecycleStatus: model.AtomLifecycleActive,
			Authority: model.AuthorityUserExplicit, Scope: model.WorktreeScope(repoID, wtID),
			ApplicabilityExpr: model.ApplicabilityAlways(), ValidityInterval: model.ValidityInterval{ValidFromUS: 1},
			Value: model.AtomValue{Subject: "driver", Predicate: "choice", Text: "Use legacy driver"},
		}, &repoStr, &wtStr, nil); err != nil {
			return err
		}
		if err := upsert(model.Atom{
			AtomID: newRuleAtom, RevisionID: newRuleRev, Kind: model.AtomKindDecision,
			EpistemicStatus: model.EpistemicNotApplicable, LifecycleStatus: model.AtomLifecycleActive,
			Authority: model.AuthorityUserExplicit, Scope: model.WorktreeScope(repoID, wtID),
			ApplicabilityExpr: model.ApplicabilityAlways(), ValidityInterval: model.ValidityInterval{ValidFromUS: 1},
			Value: model.AtomValue{Subject: "driver_v2", Predicate: "choice", Text: "Use ncruces sqlite"},
		}, &repoStr, &wtStr, nil); err != nil {
			return err
		}
		if err := tx.UpsertRelation(store.Relation{
			RelationKind: AtomSupersedesRel,
			SourceID:     newRuleRev.String(),
			TargetID:     oldRuleRev.String(),
		}); err != nil {
			return err
		}

		// L3 Core global constraint with valid support contract
		if err := upsert(model.Atom{
			AtomID: coreAtom, RevisionID: coreRev, Kind: model.AtomKindConstraint,
			EpistemicStatus: model.EpistemicNotApplicable, LifecycleStatus: model.AtomLifecycleActive,
			Authority: model.AuthorityUserExplicit, Scope: model.GlobalScope(),
			ApplicabilityExpr: model.ApplicabilityAlways(), ValidityInterval: model.ValidityInterval{ValidFromUS: 1},
			Value: model.AtomValue{Subject: "security", Predicate: "forbid", Text: "Never log secrets"},
		}, nil, nil, nil); err != nil {
			return err
		}
		validState := "valid"
		if err := tx.UpsertSupportContract(store.SupportContract{
			SupportContractRevisionID: scRev.String(),
			SuccessorRef:              coreRev.String(),
			ValidationState:           &validState,
			ContractJSON:              `{}`,
		}); err != nil {
			return err
		}
		return tx.UpsertCoreMembership(store.CoreMembership{
			MembershipRevisionID: coreMemRev.String(),
			CoreMembershipID:     coreMemID.String(),
			IsCurrent:            true,
			ScopeKind:            "global",
			AtomRevisionID:       coreRev.String(),
			SupportContractRef:   scRev.String(),
			Active:               true,
			PayloadJSON:          `{}`,
		})
	})
	if err != nil {
		t.Fatalf("seed normative: %v", err)
	}

	err = st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		rctx := ResolverContext{
			TaskID:                     &taskID,
			RepositoryID:               &repoID,
			WorktreeID:                 &wtID,
			NowUS:                      500,
			GloballySupportedRevisions: map[model.RevisionID]struct{}{},
		}
		budget := RetrievalBudget{CandidatesRemaining: 16, TokensRemaining: 4000, HopsRemaining: 1}
		sem := ScopedRuleSemantics(ctx, rx, rctx, &budget, nil)

		active := sem.ActiveReferences()
		if !slices.Contains(active, taskRuleRev.String()) {
			t.Fatalf("task rule should be active: %v", active)
		}
		if slices.Contains(active, repoRuleRev.String()) {
			t.Fatalf("weaker repo rule with same NormativeKey must be shadowed: %v", active)
		}
		if !slices.Contains(active, newRuleRev.String()) {
			t.Fatalf("superseding rule should be active: %v", active)
		}
		if slices.Contains(active, oldRuleRev.String()) {
			t.Fatalf("explicitly superseded rule must be shadowed: %v", active)
		}
		if !slices.Contains(active, coreRev.String()) {
			t.Fatalf("valid L3 Core global constraint should be active: %v", active)
		}
		if _, ok := sem.InheritedGlobalConstraints[coreRev.String()]; !ok {
			t.Fatalf("expected L3 Core global constraint in InheritedGlobalConstraints")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("ScopedRuleSemantics: %v", err)
	}
}

func TestSearchDueAndProcedureRoutingAndConcurrentRace(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	repoID := model.NewRepositoryID()
	repoStr := repoID.String()
	seedRepo(t, st, repoID, false, false)

	laneID := model.NewExecutionLaneID()
	taskID := model.NewTaskID()
	wsID := model.NewWorkstreamID()
	epRevID := model.NewRevisionID()
	needID := model.NewRecallNeedID()
	needRevID := model.NewRevisionID()
	srcRevID := model.NewRevisionID()
	extraRevID := model.NewRevisionID()

	// Seed recall_need + 2 matching docs so supplemental search has omitted_refs that MUST NOT leak into next_refs!
	plan := model.RecallPlan{
		Reason:                 "Check WAL rule before editing",
		OpenLoops:              codec.NonNilSlice[string]{"verify wal mode"},
		SupportingEvidenceRefs: codec.NonNilSlice[string]{"obs:1111111111111111111111111111111111111111111111111111111111111111"},
	}
	need := model.RecallNeed{
		RecallNeedID:            needID,
		RevisionID:              needRevID,
		TriggerFamily:           model.TriggerProspectiveObligation,
		SourceRevisionIDs:       codec.NonNilSlice[model.RevisionID]{srcRevID},
		SessionID:               "sess-due",
		ExecutionLaneID:         laneID,
		TaskID:                  taskID,
		WorkstreamID:            wsID,
		EpisodeRevisionID:       epRevID,
		RepositoryID:            &repoID,
		BoundaryEventRef:        "evt-1",
		TriggerState:            model.RecallTriggerState{PhaseKind: model.PhaseImplement, VerifierState: model.VerifierUnverified},
		SourceWatermark:         1,
		RecallPlan:              plan,
		DeliveryState:           model.RecallDeliveryEmitted,
		AgentResponse:           model.RecallResponseNotRetrieved,
		ObligationState:         model.RecallObligationActive,
		CreatedAtUS:             100,
		PresentationExpiresAtUS: 9_999_999_999_999_999,
	}
	_ = need.Seal()
	needBytes, _ := json.Marshal(need)

	procID := model.NewProcedureID()
	procRevID := model.NewRevisionID()
	procDraft := model.ProcedureDraft{
		Scope:              model.RepositoryScope(repoID),
		Title:              "WAL Recovery Procedure",
		Summary:            "Recover SQLite WAL safely",
		Kind:               model.ProcedureKindWorkflow,
		When:               model.ProcedureWhen{Stage: "implement"},
		ConditionIRVersion: 1,
		ApplicabilityExpr:  model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
		AvoidExpr:          model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
		CompletionExpr:     model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
		Actions:            model.ProcedureActions{Stages: codec.NonNilSlice[string]{"Check PRAGMA synchronous", "Run integrity check"}},
		Done:               model.ProcedureDone{Success: codec.NonNilSlice[string]{"integrity_check ok"}, Abort: codec.NonNilSlice[string]{"corrupt"}, Verify: codec.NonNilSlice[string]{"go test"}},
		EvidenceRefs:       codec.NonNilSlice[string]{"sdig:1"},
	}

	err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertRecallNeed(store.RecallNeed{
			RecallNeedID:      needID.String(),
			RevisionID:        needRevID.String(),
			SessionID:         "sess-due",
			ExecutionLaneID:   laneID.String(),
			TaskID:            taskID.String(),
			WorkstreamID:      wsID.String(),
			EpisodeRevisionID: epRevID.String(),
			RepositoryID:      &repoStr,
			ObligationState:   "active",
			DeliveryState:     "emitted",
			AgentResponse:     "not_retrieved",
			PayloadJSON:       string(needBytes),
		}); err != nil {
			return err
		}
		if _, err := tx.UpsertSearchDoc(makeSearchDoc(srcRevID.String(), "atom_revision", "WAL rule supplemental text", &repoStr, nil)); err != nil {
			return err
		}
		if _, err := tx.UpsertSearchDoc(makeSearchDoc(extraRevID.String(), "atom_revision", srcRevID.String()+" extra unreviewed doc", &repoStr, nil)); err != nil {
			return err
		}
		procDoc := makeSearchDoc(procRevID.String(), "procedure_revision", "WAL recovery procedure runbook", &repoStr, nil)
		procDoc.SourceRef = strPtr(procID.String())
		_, err := tx.UpsertSearchDoc(procDoc)
		return err
	})
	if err != nil {
		t.Fatalf("seed due/proc: %v", err)
	}

	router := &stubProcedureRouter{
		untracked: []model.ProcedureRevision{{
			ProcedureID: procID, RevisionID: procRevID, RevisionGeneration: 1,
			Draft: procDraft, SourceWatermark: 1, CreatedAtUS: 1_700_000_000_000_000,
		}},
		tracked: []RoutedProcedureItem{{
			ProcedureID: procID, RevisionID: procRevID, Decision: "APPLY", Reason: "applicable",
			UsageTracked: true, Draft: &procDraft, UpdatedAtUS: 1_700_000_000_000_000,
			Actions: &procDraft.Actions, Done: &procDraft.Done,
		}},
	}
	svc := &Service{Store: st, ProcedureRouter: router}

	// 1. @due with unresolved anchor -> ScopeUnresolved.
	unres, err := svc.Search(ctx, SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: "@active",
		Input:     "@due",
	})
	if err != nil || unres.Status != StatusScopeUnresolved {
		t.Fatalf("expected ScopeUnresolved for unanchored @due, got %+v err=%v", unres, err)
	}

	// 2. @due with ExactClaim anchor -> Claimed -> Returned, next_refs ONLY from supporting_evidence_refs!
	dueReqID := model.NewRequestID().String()
	dueRes, err := svc.Search(ctx, SearchRequest{
		RequestID: dueReqID,
		Workspace: "@active",
		Input:     "@due",
		Anchor: QueryAnchor{
			Strength:          BindingExactClaim,
			SessionID:         "sess-due",
			ExecutionLaneID:   &laneID,
			TaskID:            &taskID,
			WorkstreamID:      &wsID,
			EpisodeRevisionID: &epRevID,
			RepositoryID:      &repoID,
		},
	})
	if err != nil {
		t.Fatalf("@due search: %v", err)
	}
	if len(dueRes.Items) == 0 || dueRes.Items[0].Kind != "recall_brief" {
		t.Fatalf("expected recall_brief as first @due item, got %+v", dueRes)
	}
	if len(dueRes.NextRefs) != 1 || dueRes.NextRefs[0] != plan.SupportingEvidenceRefs[0] {
		t.Fatalf("next_refs must ONLY contain supporting_evidence_refs, got %v", dueRes.NextRefs)
	}

	// 3. Untracked vs Tracked procedure routing.
	findProcItem := func(items []ServiceItem) (ServiceItem, bool) {
		for _, it := range items {
			if it.Kind == "procedure_revision" {
				return it, true
			}
		}
		return ServiceItem{}, false
	}

	untrackedRes, err := svc.Search(ctx, SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: repoID.String(),
		Input:     "WAL recovery procedure",
	})
	if err != nil || router.untrackN.Load() != 1 {
		t.Fatalf("expected untracked procedure match, got err=%v count=%d", err, router.untrackN.Load())
	}
	untrackedProc, ok := findProcItem(untrackedRes.Items)
	if !ok || !strings.Contains(untrackedProc.Text, `"usage_tracked":false`) ||
		!strings.Contains(untrackedProc.Text, `"scope_matched_untracked"`) {
		t.Fatalf("untracked procedure payload mismatch: ok=%v items=%+v", ok, untrackedRes.Items)
	}

	trackedRes, err := svc.Search(ctx, SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: "@active",
		Input:     "WAL recovery procedure",
		Anchor: QueryAnchor{
			Strength:          BindingExactClaim,
			WorkstreamID:      &wsID,
			EpisodeRevisionID: &epRevID,
			RepositoryID:      &repoID,
		},
	})
	if err != nil || router.trackedN.Load() != 1 {
		t.Fatalf("expected tracked procedure route, got err=%v count=%d", err, router.trackedN.Load())
	}
	trackedProc, ok := findProcItem(trackedRes.Items)
	if !ok || !strings.Contains(trackedProc.Text, `"usage_tracked":true`) {
		t.Fatalf("tracked procedure payload mismatch: ok=%v items=%+v", ok, trackedRes.Items)
	}

	// 4. Concurrent -race stress test across Search + Get + WriteTx.
	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for iter := 0; iter < 5; iter++ {
				_, _ = svc.Search(ctx, SearchRequest{
					RequestID: model.NewRequestID().String(),
					Workspace: repoID.String(),
					Input:     "WAL rule",
				})
				_, _ = svc.Get(ctx, GetRequest{
					RequestID: model.NewRequestID().String(),
					Workspace: repoID.String(),
					Input:     srcRevID.String(),
				})
			}
		}(g)
	}
	wg.Wait()
}

func TestServicePaginationProtectedFilterMismatchAndDigestBridgeAndDigestGet(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	repoID := model.NewRepositoryID()
	repoStr := repoID.String()
	seedRepo(t, st, repoID, false, false)

	var rawKey [security.DeviceKeyLength]byte
	rawKey[0] = 7
	key, err := security.DeviceKeyFromBytes(7, rawKey)
	if err != nil {
		t.Fatalf("DeviceKeyFromBytes: %v", err)
	}

	// Seed 4 atoms for pagination + 1 semantic_digest with selected_direct_refs + 3 turns for ±1 digest Get window.
	var obs [3]model.SourceObservationID
	for i := range obs {
		var d [32]byte
		d[0] = 0x55
		d[1] = byte(i + 1)
		obs[i] = model.SourceObservationIDFromDigest(d)
	}
	sdigID := model.NewSemanticDigestID()
	epID := model.NewWorkEpisodeID()
	epStr := epID.String()
	procID := model.NewProcedureID()
	procRevID := model.NewRevisionID()
	sdigPayload := model.SemanticDigest{
		SemanticDigestID:   sdigID,
		EpisodeID:          &epID,
		RepositoryID:       &repoID,
		CreatedAtUS:        1_700_000_000_000_000,
		Status:             model.DigestStatusDeterministicOnly,
		SelectedDirectRefs: codec.NonNilSlice[string]{obs[1].String()},
	}
	sdigJSON, _ := json.Marshal(sdigPayload)

	err = st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for i := 0; i < 4; i++ {
			rev := model.NewRevisionID().String()
			if _, err := tx.UpsertSearchDoc(makeSearchDoc(rev, "atom_revision", fmt.Sprintf("pagination canary item %d", i), &repoStr, nil)); err != nil {
				return err
			}
		}
		for i := 0; i < 3; i++ {
			var d [32]byte
			d[0] = 0x55
			d[1] = byte(i + 1)
			rID := model.SourceReceiptIDFromDigest(d)
			surf := fmt.Sprintf("digest stream turn %d", i+1)
			if err := tx.UpsertSourceRecord(store.SourceRecord{
				SourceObservationID:  obs[i].String(),
				SourceReceiptID:      rID.String(),
				SourceInstanceID:     "digest-stream",
				SourceRevision:       "rev1",
				SourceRecordIdentity: fmt.Sprintf("dig-rec-%d", i),
				SourceSessionRef:     "sess-dig",
				SourceKind:           "codex_session_jsonl",
				ObservationRole:      string(model.ObservationRoleMessage),
				ArchiveMode:          "exact",
				SourceSequence:       int64(i + 1),
				CasRef:               model.CasIDFromDigest(d).String(),
				ProtectedLength:      int64(len(surf)),
				OriginalLength:       int64(len(surf)),
				EventTimeUS:          int64((i + 1) * 1000),
				RecordedAtUS:         int64((i + 1) * 1000),
				RepositoryID:         &repoStr,
				SurfaceText:          &surf,
				ReceiptJSON:          `{}`,
				ObservationJSON:      `{}`,
			}); err != nil {
				return err
			}
		}
		if err := tx.UpsertSemanticDigest(store.SemanticDigest{
			SemanticDigestID: sdigID.String(),
			EpisodeID:        &epStr,
			Status:           "current",
			TriggerKind:      "episode_closed",
			FromWatermark:    1,
			ToWatermark:      3,
			RepositoryID:     &repoStr,
			CreatedAtUS:      1_700_000_000_000_000,
			OccurredAtUS:     1_700_000_000_000_000,
			IngestedAtUS:     1_700_000_000_000_000,
			PayloadJSON:      string(sdigJSON),
		}); err != nil {
			return err
		}
		sdigDoc := makeSearchDoc(sdigID.String(), "semantic_digest", "bridge digest summary for retry backoff", &repoStr, nil)
		sdigDoc.SourceRef = strPtr(sdigID.String())
		_, err := tx.UpsertSearchDoc(sdigDoc)
		return err
	})
	if err != nil {
		t.Fatalf("seed pagination/digest: %v", err)
	}

	procDraft := model.ProcedureDraft{
		Scope:              model.RepositoryScope(repoID),
		Title:              "Bridged Backoff Procedure",
		Summary:            "Triggered via digest bridge",
		Kind:               model.ProcedureKindWorkflow,
		When:               model.ProcedureWhen{Stage: "implement"},
		ConditionIRVersion: 1,
		ApplicabilityExpr:  model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
		AvoidExpr:          model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
		CompletionExpr:     model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
		Actions:            model.ProcedureActions{Stages: codec.NonNilSlice[string]{"Apply exponential backoff"}},
		Done:               model.ProcedureDone{Success: codec.NonNilSlice[string]{"ok"}, Abort: codec.NonNilSlice[string]{"abort"}, Verify: codec.NonNilSlice[string]{"verify"}},
		EvidenceRefs:       codec.NonNilSlice[string]{sdigID.String()},
	}
	router := &stubProcedureRouter{
		bridged: []string{procRevID.String()},
		untracked: []model.ProcedureRevision{{
			ProcedureID: procID, RevisionID: procRevID, RevisionGeneration: 1,
			Draft: procDraft, SourceWatermark: 1, CreatedAtUS: 1_700_000_000_000_000,
		}},
	}
	cfg := config.DefaultConfig()
	cfg.Search.FastCandidateLimit = 10
	svc := &Service{
		Store:           st,
		Config:          &cfg,
		DeviceKey:       key,
		ProcedureRouter: router,
	}

	// 1. 56-hex cursor pagination round-trip + tamper rejection.
	p1, err := svc.Search(ctx, SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: repoID.String(),
		Input:     "pagination canary",
		PageSize:  2,
	})
	if err != nil || len(p1.Items) != 2 || len(p1.NextCursor) != 56 {
		t.Fatalf("page 1 failed: items=%d cursor=%q err=%v", len(p1.Items), p1.NextCursor, err)
	}
	p2, err := svc.Search(ctx, SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: repoID.String(),
		Input:     "pagination canary",
		PageSize:  2,
		Cursor:    p1.NextCursor,
	})
	if err != nil || len(p2.Items) != 2 || p2.NextCursor != "" {
		t.Fatalf("page 2 failed: items=%d nextCursor=%q err=%v", len(p2.Items), p2.NextCursor, err)
	}
	if p1.Items[0].ObjectRevisionRef == p2.Items[0].ObjectRevisionRef {
		t.Fatalf("page 2 repeated page 1 items")
	}
	tampered := "ff" + p1.NextCursor[2:]
	badCur, err := svc.Search(ctx, SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: repoID.String(),
		Input:     "pagination canary",
		PageSize:  2,
		Cursor:    tampered,
	})
	if err != nil || badCur.Status != StatusInvalidInput || !slices.Contains(badCur.Warnings, "invalid_search_cursor") {
		t.Fatalf("tampered cursor must fail with StatusInvalidInput: %+v err=%v", badCur, err)
	}

	// 2. VerifyProtectedFilters mismatch via Service.Search -> StatusPartial + protected_facet_unverifiable.
	// An unclosed quoted secret assignment spans across "; filter source=user", so security.Protect
	// redacts the filter clause and VerifyProtectedFilters fails closed!
	quotedSecretInput := `find api_key="sk_live_secret_000111222; filter source=user`
	unverifiable, err := svc.Search(ctx, SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: repoID.String(),
		Input:     quotedSecretInput,
	})
	if err != nil {
		t.Fatalf("VerifyProtectedFilters search err: %v", err)
	}
	if unverifiable.Status != StatusPartial || !slices.Contains(unverifiable.Warnings, "protected_facet_unverifiable") {
		t.Fatalf("expected StatusPartial + protected_facet_unverifiable, got %+v", unverifiable)
	}
	badFilterRes, err := svc.Search(ctx, SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: repoID.String(),
		Input:     "find secret; filter source=user api_key=sk_live_secret_000111222",
	})
	if err != nil {
		t.Fatalf("secret in filter err: %v", err)
	}
	if badFilterRes.Status != StatusInvalidInput {
		t.Fatalf("unknown key in filter must be invalid_search_filter, got %+v", badFilterRes)
	}

	// 3. Digest-to-Procedure bridging in Service.Search!
	bridgeRes, err := svc.Search(ctx, SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: repoID.String(),
		Input:     "bridge digest summary",
	})
	if err != nil {
		t.Fatalf("digest bridge search err: %v", err)
	}
	if router.bridgeN.Load() != 1 {
		t.Fatalf("expected BridgeFromDigests to be invoked once, got %d", router.bridgeN.Load())
	}
	router.mu.Lock()
	_, sawDirectRef := router.lastBridgeRefs[obs[1].String()]
	router.mu.Unlock()
	if !sawDirectRef {
		t.Fatalf("BridgeFromDigests must receive selected_direct_refs from semantic_digest")
	}
	foundBridgedProc := false
	for _, it := range bridgeRes.Items {
		if it.Kind == "procedure_revision" && it.ObjectRevisionRef == procRevID.String() {
			foundBridgedProc = true
		}
	}
	if !foundBridgedProc {
		t.Fatalf("bridged procedure missing from search items: %+v", bridgeRes.Items)
	}

	// 4. Service.Get on semantic_digest expands ±1 grounded evidence window around obs[1] (turns 1, 2, 3)!
	getDigest, err := svc.Get(ctx, GetRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: repoID.String(),
		Input:     sdigID.String(),
	})
	if err != nil || getDigest.Status != StatusOk || len(getDigest.Items) != 4 {
		t.Fatalf("Get semantic_digest expected 1 primary + 3 ±1 evidence items, got %+v err=%v", getDigest, err)
	}
	var evTexts []string
	for _, it := range getDigest.Items[1:] {
		if it.Kind != SearchEvidenceSurface {
			t.Fatalf("expected evidence_surface kind, got %s", it.Kind)
		}
		evTexts = append(evTexts, it.Text)
	}
	joinedEv := strings.Join(evTexts, "\n")
	if !strings.Contains(joinedEv, "digest stream turn 1") ||
		!strings.Contains(joinedEv, "digest stream turn 2") ||
		!strings.Contains(joinedEv, "digest stream turn 3") {
		t.Fatalf("Get semantic_digest missing ±1 evidence window turns: %s", joinedEv)
	}
}
