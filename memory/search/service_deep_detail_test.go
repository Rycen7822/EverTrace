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

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/memory/llm"
	"evertrace/storage/store"
)

type staticVitality struct {
	mu       sync.Mutex
	weakHits []string
	strong   []string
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
	untracked      []model.ProcedureRevision
	bridgeN        atomic.Int32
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

func (r *stubProcedureRouter) MatchUntracked(_ context.Context, _ UntrackedMatchRequest) ([]model.ProcedureRevision, error) {
	r.untrackN.Add(1)
	return r.untracked, nil
}

func seedRepo(t *testing.T, st *store.Store, id model.RepositoryID, disabled, revoked bool) {
	t.Helper()
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertRepository(store.Repository{
			RepositoryID: id.String(), RepositoryRevision: 1, ObjectFormat: "sha1",
			CurrentPath: "/tmp/" + id.String(), UserDisabled: disabled, TrustRevoked: revoked,
			RecordedAtUS: 1_000, PayloadJSON: `{}`,
		})
	}); err != nil {
		t.Fatalf("seedRepo: %v", err)
	}
}

func seedSourceTurn(
	tx *store.Tx, obsID model.SourceObservationID, recID model.SourceReceiptID, casID model.CasID,
	inst, rev, ident, sess, role string, seq, tsUS int64, repoStr, surf string,
) error {
	return tx.UpsertSourceRecord(store.SourceRecord{
		SourceObservationID: obsID.String(), SourceReceiptID: recID.String(),
		SourceInstanceID: inst, SourceRevision: rev, SourceRecordIdentity: ident, SourceSessionRef: sess,
		SourceKind: "codex_session_jsonl", ObservationRole: role, ArchiveMode: "exact", SourceSequence: seq,
		CasRef: casID.String(), ProtectedLength: int64(len(surf)), OriginalLength: int64(len(surf)),
		EventTimeUS: tsUS, RecordedAtUS: tsUS, RepositoryID: &repoStr, SurfaceText: &surf,
		ReceiptJSON: `{}`, ObservationJSON: `{}`,
	})
}

func makeTestProcDraft(repoID model.RepositoryID, title, summary string, stages, evRefs []string) model.ProcedureDraft {
	return model.ProcedureDraft{
		Scope: model.RepositoryScope(repoID), Title: title, Summary: summary, Kind: model.ProcedureKindWorkflow,
		When: model.ProcedureWhen{Stage: "implement"}, ConditionIRVersion: 1,
		ApplicabilityExpr: model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
		AvoidExpr:         model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
		CompletionExpr:    model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
		Actions:           model.ProcedureActions{Stages: codec.NonNilSlice[string](stages)},
		Done: model.ProcedureDone{
			Success: codec.NonNilSlice[string]{"ok"}, Abort: codec.NonNilSlice[string]{"abort"}, Verify: codec.NonNilSlice[string]{"verify"},
		},
		EvidenceRefs: codec.NonNilSlice[string](evRefs),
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

func TestHangingEmbeddingFallsBackToFTS5WithZeroFalseSourceReadRestricted(t *testing.T) {
	st, _ := openTestStore(t)
	ctx, repoID := context.Background(), model.NewRepositoryID()
	repoStr := repoID.String()
	seedRepo(t, st, repoID, false, false)

	oomRev, oomAtom := model.NewRevisionID().String(), model.NewAtomID().String()
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		doc := makeSearchDoc(oomRev, "atom_revision", "CUDA out of memory during batch_size=64", &repoStr, nil)
		doc.SourceRef = strPtr(oomAtom)
		_, err := tx.UpsertSearchDoc(doc)
		return err
	}); err != nil {
		t.Fatalf("seed oom: %v", err)
	}

	var embedHits atomic.Int32
	stopCh := make(chan struct{})
	hangSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		embedHits.Add(1)
		select {
		case <-stopCh:
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
	}))
	defer func() {
		close(stopCh)
		hangSrv.Close()
	}()

	cfg := config.DefaultConfig()
	cfg.Embedding.Enabled, cfg.Embedding.BaseURL = true, mustTestBaseURL(t, hangSrv.URL+"/v1")
	cfg.Embedding.APIKeyEnv, cfg.Embedding.Dimensions, cfg.Embedding.Timeout = "", 64, mustTestDuration(t, "15s")
	cfg.Rerank.Enabled = false

	embedClient, err := llm.NewEmbeddingClient(cfg.Embedding)
	if err != nil {
		t.Fatalf("NewEmbeddingClient: %v", err)
	}
	if vec := EmbedSearchQuery(ctx, embedClient, cfg.Embedding, "CUDA out of memory", time.Now().Add(150*time.Millisecond), nil); vec != nil ||
		embedHits.Load() != 0 {
		t.Fatalf("expected nil embedding & 0 HTTP hits under LocalFallbackReserve, hits=%d", embedHits.Load())
	}

	svc := &Service{Store: st, Config: &cfg, EmbeddingClient: embedClient}
	start := time.Now()
	res, err := svc.Search(ctx, SearchRequest{RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: "CUDA out of memory"})
	if err != nil {
		t.Fatalf("Service.Search: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 1200*time.Millisecond {
		t.Fatalf("hanging embedder overran Fast deadline: elapsed=%v", elapsed)
	}
	if len(res.Items) == 0 || res.Items[0].ObjectRevisionRef != oomRev ||
		slices.Contains(res.Warnings, "source_read_restricted") || embedHits.Load() < 1 {
		t.Fatalf("hanging embedding fallback mismatch: res=%+v hits=%d", res, embedHits.Load())
	}
}

func TestPostAuthDeepRound2AndRerankIsolationAndRound2TimeoutImmunity(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	repoOK, repoBlocked := model.NewRepositoryID(), model.NewRepositoryID()
	seedRepo(t, st, repoOK, false, false)
	seedRepo(t, st, repoBlocked, true, false)

	okStr, blkStr := repoOK.String(), repoBlocked.String()
	revExact, revR1, revR2, revForbidden := model.NewRevisionID().String(), model.NewRevisionID().String(),
		model.NewRevisionID().String(), model.NewRevisionID().String()

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, d := range []store.SearchDoc{
			makeSearchDoc(revExact, "atom_revision", "exact anchor canary", &okStr, nil),
			makeSearchDoc(revR1, "atom_revision", "alpha database retry backoff sqlite", &okStr, nil),
			makeSearchDoc(revR2, "atom_revision", "sqlite busy_timeout mitigation pattern", &okStr, nil),
			makeSearchDoc(revForbidden, "atom_revision", "alpha SECRET_FORBIDDEN_ROW should never egress", &blkStr, nil),
		} {
			if _, err := tx.UpsertSearchDoc(d); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed docs: %v", err)
	}

	var mu sync.Mutex
	var llmBodies, rerankBodies []string
	var hangRound2Embed, rerankFail atomic.Bool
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
			_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"stop","message":` +
				`{"content":"{\"sufficient\":false,\"rewritten_queries\":[\"sqlite busy_timeout mitigation\"]}"}}],` +
				`"usage":{"prompt_tokens":20,"completion_tokens":12}}`))
		case strings.HasSuffix(r.URL.Path, "/rerank"):
			mu.Lock()
			rerankBodies = append(rerankBodies, bodyStr)
			mu.Unlock()
			if rerankFail.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{}`))
				return
			}
			var req struct {
				Documents []string `json:"documents"`
			}
			_ = json.Unmarshal(bodyBytes, &req)
			results := make([]map[string]any, len(req.Documents))
			for i, doc := range req.Documents {
				score := 0.20
				if strings.Contains(doc, "busy_timeout") {
					score = 0.99
				}
				results[i] = map[string]any{"index": i, "relevance_score": score}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		case strings.HasSuffix(r.URL.Path, "/embeddings"):
			if hangRound2Embed.Load() && strings.Contains(bodyStr, "busy_timeout") {
				select {
				case <-stopCh:
				case <-r.Context().Done():
				case <-time.After(10 * time.Second):
				}
				return
			}
			vec := make([]float32, 64)
			vec[0] = 1.0
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"index": 0, "embedding": vec}}})
		}
	}))
	defer func() {
		close(stopCh)
		srv.Close()
	}()

	baseURL := mustTestBaseURL(t, srv.URL+"/v1")
	cfg := config.DefaultConfig()
	cfg.Llm.Enabled, cfg.Llm.Provider, cfg.Llm.BaseURL = true, "openai_compatible", baseURL
	cfg.Llm.Model, cfg.Llm.APIKeyEnv, cfg.Llm.Timeout = "test-model", "TEST_KEY", mustTestDuration(t, "2s")
	cfg.Rerank.Enabled, cfg.Rerank.BaseURL, cfg.Rerank.Model = true, baseURL, "test-rerank"
	cfg.Rerank.APIKeyEnv, cfg.Rerank.TopN, cfg.Rerank.Timeout = "", 6, mustTestDuration(t, "2s")
	cfg.Embedding.Enabled, cfg.Embedding.BaseURL, cfg.Embedding.Model = true, baseURL, "test-embed"
	cfg.Embedding.APIKeyEnv, cfg.Embedding.Dimensions, cfg.Embedding.Timeout = "", 64, mustTestDuration(t, "1s")
	cfg.Search.DeepMaxRounds, cfg.Search.DeepCandidateLimit = 2, 6

	semClient, err := llm.NewSemanticClient(cfg.Llm, llm.WithEnvLookup(func(string) (string, bool) { return "test-secret-key", true }))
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
	svc := &Service{Store: st, Config: &cfg, SemanticClient: semClient, RerankClient: rrClient, EmbeddingClient: embClient}

	res, err := svc.Search(ctx, SearchRequest{
		RequestID: model.NewRequestID().String(), Workspace: "@active", Input: "alpha; filter mode=deep", Refs: []string{revExact},
	})
	if err != nil || len(res.Items) < 3 || res.Items[0].ObjectRevisionRef != revExact || res.Items[1].ObjectRevisionRef != revR2 {
		t.Fatalf("Deep Search mismatch: res=%+v err=%v", res, err)
	}
	mu.Lock()
	if len(llmBodies) == 0 || len(rerankBodies) == 0 {
		t.Fatalf("expected both LLM and Rerank calls, got llm=%d rerank=%d", len(llmBodies), len(rerankBodies))
	}
	for _, b := range append(slices.Clone(llmBodies), rerankBodies...) {
		if strings.Contains(b, "SECRET_FORBIDDEN_ROW") {
			t.Fatalf("SECURITY VIOLATION: forbidden row leaked into outbound HTTP body!")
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

	rerankFail.Store(true)
	if resFallback, err := svc.Search(ctx, SearchRequest{
		RequestID: model.NewRequestID().String(), Workspace: okStr, Input: "alpha; filter mode=deep", Refs: []string{revExact},
	}); err != nil || len(resFallback.Items) < 3 || resFallback.Items[0].ObjectRevisionRef != revExact ||
		resFallback.Items[1].ObjectRevisionRef != revR1 {
		t.Fatalf("rerank HTTP 500 fallback failed: res=%+v err=%v", resFallback, err)
	}
	rerankFail.Store(false)

	hangRound2Embed.Store(true)
	resTimeout, err := svc.Search(ctx, SearchRequest{
		RequestID: model.NewRequestID().String(), Workspace: okStr, Input: "alpha; filter mode=deep",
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
	if !foundR1 || slices.Contains(resTimeout.Warnings, "source_read_restricted") {
		t.Fatalf("Round-2 timeout must preserve R1 hit without false warning: %+v", resTimeout)
	}
}

func TestDeepSearchAdmissionGatedDailyQuota(t *testing.T) {
	dataDir := t.TempDir()
	ledger, err := llm.NewQuotaLedger(dataDir)
	if err != nil {
		t.Fatalf("NewQuotaLedger: %v", err)
	}

	var hits atomic.Int32
	var capMu sync.Mutex
	var maxTokensLog []uint64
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
			_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"stop","message":{"content":"not-valid-json"}}],` +
				`"usage":{"prompt_tokens":25,"completion_tokens":15}}`))
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"stop","message":` +
			`{"content":"{\"sufficient\":false,\"rewritten_queries\":[\"CUDA out of memory\",\"CUDA out of memory\"]}"}}],` +
			`"usage":{"prompt_tokens":30,"completion_tokens":10}}`))
	}))
	defer srv.Close()

	llmCfg := config.DefaultConfig().Llm
	llmCfg.Enabled, llmCfg.Provider, llmCfg.BaseURL = true, "openai_compatible", mustTestBaseURL(t, srv.URL+"/v1")
	llmCfg.Model, llmCfg.APIKeyEnv, llmCfg.Timeout = "test-model", "TEST_DEEP_KEY", mustTestDuration(t, "2s")
	llmCfg.DailyCallBudget, llmCfg.MaxConcurrency = 2, 1

	searchCfg := config.DefaultConfig().Search
	searchCfg.DeepMaxRounds = 2
	r1, nowUS := []SearchCandidate{{CandidateID: "c1", ObjectKind: "atom_revision", Text: "partial snippet"}}, time.Now().UnixMicro()

	missingClient, err := llm.NewSemanticClient(llmCfg, llm.WithEnvLookup(func(string) (string, bool) { return "", false }))
	if err != nil {
		t.Fatal(err)
	}
	if qs := RewriteDeepQueries(context.Background(), missingClient, ledger, nil, llmCfg, searchCfg, "显存爆了", r1,
		time.Now().Add(5*time.Second), nil); len(qs) != 0 || hits.Load() != 0 || !ledger.InteractiveUsage(nowUS).IsZero() {
		t.Fatalf("pre-send failure mismatch: qs=%v hits=%d usage=%+v", qs, hits.Load(), ledger.InteractiveUsage(nowUS))
	}

	sem := llm.NewDynamicSemaphore(1)
	held, err := sem.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	semClient, err := llm.NewSemanticClient(llmCfg, llm.WithSemaphore(sem),
		llm.WithEnvLookup(func(string) (string, bool) { return "secret", true }))
	if err != nil {
		t.Fatal(err)
	}
	if qs := RewriteDeepQueries(context.Background(), semClient, ledger, nil, llmCfg, searchCfg, "显存爆了", r1,
		time.Now().Add(620*time.Millisecond), nil); len(qs) != 0 {
		t.Fatalf("expected empty on semaphore timeout, got %v", qs)
	}
	held.Release()
	if hits.Load() != 0 || !ledger.InteractiveUsage(nowUS).IsZero() {
		t.Fatalf("semaphore timeout charged quota! hits=%d usage=%+v", hits.Load(), ledger.InteractiveUsage(nowUS))
	}

	if qs := RewriteDeepQueries(context.Background(), semClient, ledger, nil, llmCfg, searchCfg, "显存爆了", r1,
		time.Now().Add(5*time.Second), nil); len(qs) != 0 {
		t.Fatalf("expected empty on invalid schema, got %v", qs)
	}
	if u1 := ledger.InteractiveUsage(nowUS); u1.Calls != 1 || u1.InputTokens != 25 || u1.OutputTokens != 15 {
		t.Fatalf("expected settled usage (1,25,15), got %+v", u1)
	}
	if qs2 := RewriteDeepQueries(context.Background(), semClient, ledger, nil, llmCfg, searchCfg, "显存爆了", r1,
		time.Now().Add(5*time.Second), nil); len(qs2) != 1 || qs2[0] != "CUDA out of memory" {
		t.Fatalf("expected deduplicated [CUDA out of memory], got %v", qs2)
	}
	capMu.Lock()
	if len(maxTokensLog) != 2 || maxTokensLog[0] != 512 || maxTokensLog[1] != 512 {
		t.Fatalf("expected strict 512 max_tokens cap on both calls, got %v", maxTokensLog)
	}
	capMu.Unlock()

	reopened, err := llm.NewQuotaLedger(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if qs3 := RewriteDeepQueries(context.Background(), semClient, reopened, nil, llmCfg, searchCfg, "显存爆了", r1,
		time.Now().Add(5*time.Second), nil); len(qs3) != 0 || hits.Load() != 2 {
		t.Fatalf("expected budget exhausted with 0 extra hits: qs=%v hits=%d", qs3, hits.Load())
	}
}

func TestZeroHitOnlyDormantFallbackAndVitalityRecording(t *testing.T) {
	st, _ := openTestStore(t)
	ctx, repoID := context.Background(), model.NewRepositoryID()
	repoStr := repoID.String()
	seedRepo(t, st, repoID, false, false)

	dormantIDs := make(map[string]struct{})
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for i := 0; i < 5; i++ {
			rev, atomID := model.NewRevisionID().String(), model.NewAtomID().String()
			dormantIDs[atomID] = struct{}{}
			d := makeSearchDoc(rev, "atom_revision", fmt.Sprintf("dormant memory item %d archive", i), &repoStr, nil)
			d.SourceRef = strPtr(atomID)
			if _, err := tx.UpsertSearchDoc(d); err != nil {
				return err
			}
			if err := tx.UpsertMemoryVitality(store.MemoryVitality{
				ObjectKind: "atom", ObjectID: atomID, State: "dormant", FadeMultiplierBPS: 10_000, UpdatedAtUS: 1_000,
			}); err != nil {
				return err
			}
		}
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID: "ev:1", RowVariant: SearchEvidenceSurface, CandidateID: strPtr("ev:1"),
			SourceRef: strPtr(model.SourceObservationIDFromDigest([32]byte{0x44}).String()), SourceKind: strPtr(SearchEvidenceSurface),
			InstructionAuthority: "none", ContentTrust: strPtr("observed"), CaptureCompleteness: strPtr("complete"),
			RepositoryID: &repoStr, Text: "unrelated raw evidence turn", TimeDomain: "recorded", RetrievalCompleteness: "complete",
		})
		return err
	}); err != nil {
		t.Fatalf("seed dormant: %v", err)
	}

	vit := &staticVitality{}
	cfg := config.DefaultConfig()
	cfg.Search.FastCandidateLimit = 10
	svc := &Service{Store: st, Config: &cfg, VitalityRecorder: vit}

	res, err := svc.Search(ctx, SearchRequest{RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: "dormant memory item"})
	if err != nil || len(res.Items) != DormantFallbackMaxItems || !slices.Contains(res.Warnings, "dormant_fallback_results") || len(vit.weakHits) != 0 {
		t.Fatalf("dormant fallback mismatch: res=%+v weakHits=%v err=%v", res, vit.weakHits, err)
	}
	for _, it := range res.Items {
		if it.Applicability != "dormant_fallback" {
			t.Fatalf("expected applicability=dormant_fallback, got %+v", it)
		}
	}
	if (&VitalitySearchOverlay{Mode: VitalityOnlyDormant, Overlay: VitalityOverlaySnapshot{DormantIDs: dormantIDs}}).Allows(store.SearchDoc{
		DocID: "ev:match", RowVariant: SearchEvidenceSurface, Text: "dormant memory item",
	}) {
		t.Fatalf("VitalityOnlyDormant must reject raw evidence_surface rows")
	}
}

func TestHistoryCodeEvolutionChainAndGetGroundedEvidenceWindow(t *testing.T) {
	st, _ := openTestStore(t)
	ctx, repoID := context.Background(), model.NewRepositoryID()
	repoStr := repoID.String()
	seedRepo(t, st, repoID, false, false)

	var rawKey [security.DeviceKeyLength]byte
	rawKey[0] = 2
	key, err := security.DeviceKeyFromBytes(2, rawKey)
	if err != nil {
		t.Fatalf("DeviceKeyFromBytes: %v", err)
	}

	var obsIDs [10]model.SourceObservationID
	for i := range obsIDs {
		var d [32]byte
		d[0] = byte(i + 1)
		obsIDs[i] = model.SourceObservationIDFromDigest(d)
	}
	atomID := model.NewAtomID()
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for i := 0; i < 14; i++ {
			d := [32]byte{0xa0, byte(i + 1)}
			surf := fmt.Sprintf("edit_file internal/router.go step %d change api_key=super_secret_key_999999999", i+1)
			ts := int64(1_700_000_000_000_000 + i*1_000_000)
			if err := seedSourceTurn(tx, model.SourceObservationIDFromDigest(d), model.SourceReceiptIDFromDigest(d), model.CasIDFromDigest(d),
				"hist-stream", "rev1", fmt.Sprintf("rec-%d", i), "sess-hist", "tool", int64(i+1), ts, repoStr, surf); err != nil {
				return err
			}
		}
		failD := [32]byte{0xf0}
		if err := seedSourceTurn(tx, model.SourceObservationIDFromDigest(failD), model.SourceReceiptIDFromDigest(failD),
			model.CasIDFromDigest(failD), "hist-stream", "rev1", "rec-fail", "sess-hist", "tool", 99, 1_700_000_999_000_000, repoStr,
			"apply_patch internal/router.go patch failed: not found in the file"); err != nil {
			return err
		}
		for seq := 1; seq <= 8; seq++ {
			rDig := [32]byte{0x50, byte(seq)}
			surf := fmt.Sprintf("turn-%d context %s", seq, strings.Repeat("x", 900))
			if err := seedSourceTurn(tx, obsIDs[seq], model.SourceReceiptIDFromDigest(rDig), model.CasIDFromDigest(rDig),
				"msg-stream", "v1", fmt.Sprintf("msg-%d", seq), "sess-msg", "message", int64(seq), int64(seq*1000), repoStr, surf); err != nil {
				return err
			}
		}

		revID := model.NewRevisionID()
		srcObs := codec.NonNilSlice[model.SourceObservationID]{obsIDs[3], obsIDs[6]}
		slices.Sort(srcObs)
		atomObj := model.Atom{
			AtomID: atomID, RevisionID: revID, Kind: model.AtomKindFact, EpistemicStatus: model.EpistemicUnverified,
			LifecycleStatus: model.AtomLifecycleActive, Authority: model.AuthorityAgentInferred,
			Value: model.AtomValue{
				Subject: "SQLite", Predicate: "mode", Text: "Use WAL mode with api_key=leak_me_1234567890",
				Qualifiers: codec.NonNilSlice[model.SemanticQualifier]{}, CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
			},
			Scope: model.RepositoryScope(repoID), ConditionIRVersion: 1, ApplicabilityExpr: model.ApplicabilityAlways(),
			ValidityInterval: model.ValidityInterval{ValidFromUS: 1}, Provenance: codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed},
			SourceObservationRefs: srcObs, EvidenceRefs: codec.NonNilSlice[string]{"sdig:0194b838-1b7c-7000-8000-000000000001"}, CreatedAtUS: 100,
		}
		payloadBytes, err := json.Marshal(atomObj)
		if err != nil {
			return err
		}
		return tx.UpsertAtom(store.Atom{
			RevisionID: revID.String(), AtomID: atomID.String(), IsCurrent: true, Kind: "fact", ScopeKind: "repository",
			RepositoryID: &repoStr, LifecycleStatus: "active", EpistemicStatus: "unverified", Authority: "agent_inferred",
			Subject: "SQLite", Predicate: "mode", Text: atomObj.Value.Text,
			CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: string(payloadBytes),
		})
	}); err != nil {
		t.Fatalf("seed history/get: %v", err)
	}

	vit := &staticVitality{}
	svc := &Service{Store: st, DeviceKey: key, VitalityRecorder: vit}

	histRes, err := svc.Get(ctx, GetRequest{RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: "history:router.go"})
	if err != nil || histRes.Status != StatusOk || len(histRes.Items) != 1 || histRes.Items[0].Kind != "code_evolution_chain" ||
		strings.Contains(histRes.Items[0].Text, "super_secret_key_999999999") {
		t.Fatalf("unexpected history result: %+v err=%v", histRes, err)
	}
	var chain struct {
		StepCount int                 `json:"step_count"`
		Steps     []CodeEvolutionStep `json:"steps"`
	}
	if err := json.Unmarshal([]byte(histRes.Items[0].Text), &chain); err != nil {
		t.Fatalf("unmarshal history payload: %v", err)
	}
	if chain.StepCount != CodeEvolutionMaxSteps || len(chain.Steps) != CodeEvolutionMaxSteps ||
		!strings.Contains(chain.Steps[0].Snippet, "step 3 ") || !strings.Contains(chain.Steps[11].Snippet, "step 14 ") ||
		len(histRes.NextRefs) != CodeEvolutionMaxNextRefs {
		t.Fatalf("history chain mismatch: count=%d nextRefs=%d", chain.StepCount, len(histRes.NextRefs))
	}

	getRes, err := svc.Get(ctx, GetRequest{RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: atomID.String()})
	if err != nil || getRes.Status != StatusOk || strings.Contains(getRes.Items[0].Text, "leak_me_1234567890") ||
		len(getRes.Items) != 1+GetMaxEvidenceItems || len(getRes.NextRefs) == 0 || len(getRes.NextRefs) > GetMaxNextRefs ||
		len(vit.strong) != 1 || vit.strong[0] != "atom:"+atomID.String() {
		t.Fatalf("Get atom mismatch: res=%+v strong=%v err=%v", getRes, vit.strong, err)
	}
	for _, it := range getRes.Items[1:] {
		if it.Kind != SearchEvidenceSurface || len(it.Text) > GetEvidenceSnippetBytes+3 ||
			it.ObjectRef == obsIDs[1].String() || it.ObjectRef == obsIDs[8].String() {
			t.Fatalf("unexpected evidence window item: %+v", it)
		}
	}

	bigAtom := model.NewAtomID().String()
	_ = st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertAtom(store.Atom{
			RevisionID: model.NewRevisionID().String(), AtomID: bigAtom, IsCurrent: true, Kind: "fact", ScopeKind: "repository",
			RepositoryID: &repoStr, LifecycleStatus: "active", EpistemicStatus: "unverified", Authority: "agent_inferred",
			Subject: "big", Predicate: "blob", Text: "big", CreatedAtUS: 10, OccurredAtUS: 10, IngestedAtUS: 10,
			PayloadJSON: strings.Repeat("Z", GetPayloadMaxBytes+500),
		})
	})
	if bigRes, err := svc.Get(ctx, GetRequest{RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: bigAtom}); err != nil ||
		!bigRes.Truncated || bigRes.Items[0].Text != "" || !slices.Contains(bigRes.Warnings, "payload_available_by_local_object_ref") {
		t.Fatalf("expected >8192B payload truncation, got %+v err=%v", bigRes, err)
	}
}

func TestNormativeResolutionPrecedenceAndSupersessionAndCore(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	repoID, wtID, taskID := model.NewRepositoryID(), model.NewWorktreeID(), model.NewTaskID()
	repoStr, wtStr, taskStr := repoID.String(), wtID.String(), taskID.String()

	repoRuleRev, taskRuleRev, oldRuleRev, newRuleRev, coreRev := model.NewRevisionID(), model.NewRevisionID(),
		model.NewRevisionID(), model.NewRevisionID(), model.NewRevisionID()
	scRev := model.NewRevisionID()

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		upsert := func(rev model.RevisionID, kind model.AtomKind, auth model.AtomAuthority, sc model.Scope,
			subj, pred, txt string, repo, wt, task *string) error {
			a := model.Atom{
				AtomID: model.NewAtomID(), RevisionID: rev, Kind: kind, EpistemicStatus: model.EpistemicNotApplicable,
				LifecycleStatus: model.AtomLifecycleActive, Authority: auth, Scope: sc,
				ApplicabilityExpr: model.ApplicabilityAlways(), ValidityInterval: model.ValidityInterval{ValidFromUS: 1},
				Value: model.AtomValue{Subject: subj, Predicate: pred, Text: txt},
			}
			b, _ := json.Marshal(a)
			return tx.UpsertAtom(store.Atom{
				RevisionID: rev.String(), AtomID: a.AtomID.String(), IsCurrent: true, Kind: string(kind), ScopeKind: string(sc.Kind),
				RepositoryID: repo, WorktreeID: wt, TaskID: task, LifecycleStatus: "active", EpistemicStatus: "not_applicable",
				Authority: string(auth), Subject: subj, Predicate: pred, Text: txt,
				CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: string(b),
			})
		}
		for _, err := range []error{
			upsert(repoRuleRev, model.AtomKindConstraint, model.AuthorityProjectPolicy, model.RepositoryScope(repoID),
				"formatter", "must_use", "Use prettier", &repoStr, nil, nil),
			upsert(taskRuleRev, model.AtomKindConstraint, model.AuthorityUserExplicit, model.TaskScope(taskID),
				"formatter", "must_use", "Use gofmt for this task", nil, nil, &taskStr),
			upsert(oldRuleRev, model.AtomKindDecision, model.AuthorityUserExplicit, model.WorktreeScope(repoID, wtID),
				"driver", "choice", "Use legacy driver", &repoStr, &wtStr, nil),
			upsert(newRuleRev, model.AtomKindDecision, model.AuthorityUserExplicit, model.WorktreeScope(repoID, wtID),
				"driver_v2", "choice", "Use ncruces sqlite", &repoStr, &wtStr, nil),
			tx.UpsertRelation(store.Relation{RelationKind: AtomSupersedesRel, SourceID: newRuleRev.String(), TargetID: oldRuleRev.String()}),
			upsert(coreRev, model.AtomKindConstraint, model.AuthorityUserExplicit, model.GlobalScope(),
				"security", "forbid", "Never log secrets", nil, nil, nil),
		} {
			if err != nil {
				return err
			}
		}
		validState := "valid"
		if err := tx.UpsertSupportContract(store.SupportContract{
			SupportContractRevisionID: scRev.String(), SuccessorRef: coreRev.String(), ValidationState: &validState, ContractJSON: `{}`,
		}); err != nil {
			return err
		}
		return tx.UpsertCoreMembership(store.CoreMembership{
			MembershipRevisionID: model.NewRevisionID().String(), CoreMembershipID: model.NewCoreMembershipID().String(),
			IsCurrent: true, ScopeKind: "global", AtomRevisionID: coreRev.String(), SupportContractRef: scRev.String(),
			Active: true, PayloadJSON: `{}`,
		})
	}); err != nil {
		t.Fatalf("seed normative: %v", err)
	}

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		rctx := ResolverContext{
			TaskID: &taskID, RepositoryID: &repoID, WorktreeID: &wtID, NowUS: 500,
			GloballySupportedRevisions: map[model.RevisionID]struct{}{},
		}
		budget := RetrievalBudget{CandidatesRemaining: 16, TokensRemaining: 4000, HopsRemaining: 1}
		sem := ScopedRuleSemantics(ctx, rx, rctx, &budget, nil)
		active := sem.ActiveReferences()
		if !slices.Contains(active, taskRuleRev.String()) || slices.Contains(active, repoRuleRev.String()) ||
			!slices.Contains(active, newRuleRev.String()) || slices.Contains(active, oldRuleRev.String()) ||
			!slices.Contains(active, coreRev.String()) {
			t.Fatalf("normative resolution mismatch: active=%v", active)
		}
		if _, ok := sem.InheritedGlobalConstraints[coreRev.String()]; !ok {
			t.Fatalf("expected L3 Core global constraint in InheritedGlobalConstraints")
		}
		return nil
	}); err != nil {
		t.Fatalf("ScopedRuleSemantics: %v", err)
	}
}

func TestSearchProcedureRoutingAndConcurrentRace(t *testing.T) {
	st, _ := openTestStore(t)
	ctx, repoID := context.Background(), model.NewRepositoryID()
	repoStr := repoID.String()
	seedRepo(t, st, repoID, false, false)

	srcRevID, procID, procRevID := model.NewRevisionID(), model.NewProcedureID(), model.NewRevisionID()
	procDraft := makeTestProcDraft(repoID, "WAL Recovery Procedure", "Recover SQLite WAL safely",
		[]string{"Check PRAGMA synchronous", "Run integrity check"}, []string{"sdig:1"})

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if _, err := tx.UpsertSearchDoc(makeSearchDoc(srcRevID.String(), "atom_revision", "WAL rule supplemental text", &repoStr, nil)); err != nil {
			return err
		}
		procDoc := makeSearchDoc(procRevID.String(), "procedure_revision", "WAL recovery procedure runbook", &repoStr, nil)
		procDoc.SourceRef = strPtr(procID.String())
		_, err := tx.UpsertSearchDoc(procDoc)
		return err
	}); err != nil {
		t.Fatalf("seed proc: %v", err)
	}

	router := &stubProcedureRouter{
		untracked: []model.ProcedureRevision{{
			ProcedureID: procID, RevisionID: procRevID, RevisionGeneration: 1,
			Draft: procDraft, SourceWatermark: 1, CreatedAtUS: 1_700_000_000_000_000,
		}},
	}
	svc := &Service{Store: st, ProcedureRouter: router}

	untrackedRes, err := svc.Search(ctx, SearchRequest{RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: "WAL recovery procedure"})
	if err != nil || router.untrackN.Load() != 1 {
		t.Fatalf("expected untracked procedure match, got err=%v count=%d", err, router.untrackN.Load())
	}
	foundProc := false
	for _, it := range untrackedRes.Items {
		if it.Kind == "procedure_revision" && strings.Contains(it.Text, `"usage_tracked":false`) &&
			strings.Contains(it.Text, `"scope_matched_untracked"`) {
			foundProc = true
		}
	}
	if !foundProc {
		t.Fatalf("untracked procedure payload mismatch: %+v", untrackedRes.Items)
	}

	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for iter := 0; iter < 5; iter++ {
				_, _ = svc.Search(ctx, SearchRequest{RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: "WAL rule"})
				_, _ = svc.Get(ctx, GetRequest{RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: srcRevID.String()})
			}
		}()
	}
	wg.Wait()
}

func TestServicePaginationProtectedFilterMismatchAndDigestBridgeAndDigestGet(t *testing.T) {
	st, _ := openTestStore(t)
	ctx, repoID := context.Background(), model.NewRepositoryID()
	repoStr := repoID.String()
	seedRepo(t, st, repoID, false, false)

	var rawKey [security.DeviceKeyLength]byte
	rawKey[0] = 7
	key, err := security.DeviceKeyFromBytes(7, rawKey)
	if err != nil {
		t.Fatalf("DeviceKeyFromBytes: %v", err)
	}

	var obs [3]model.SourceObservationID
	for i := range obs {
		obs[i] = model.SourceObservationIDFromDigest([32]byte{0x55, byte(i + 1)})
	}
	sdigID, epID, procID, procRevID := model.NewSemanticDigestID(), model.NewWorkEpisodeID(), model.NewProcedureID(), model.NewRevisionID()
	epStr := epID.String()
	sdigJSON, _ := json.Marshal(model.SemanticDigest{
		SemanticDigestID: sdigID, EpisodeID: &epID, RepositoryID: &repoID,
		CreatedAtUS: 1_700_000_000_000_000, Status: model.DigestStatusDeterministicOnly,
		SelectedDirectRefs: codec.NonNilSlice[string]{obs[1].String()},
	})
	procDraft := makeTestProcDraft(repoID, "Bridged Backoff Procedure", "Triggered via digest bridge",
		[]string{"Apply exponential backoff"}, []string{sdigID.String()})
	procRev := model.ProcedureRevision{
		ProcedureID: procID, RevisionID: procRevID, RevisionGeneration: 1, Draft: procDraft, SourceWatermark: 1, CreatedAtUS: 1_700_000_000_000_000,
	}
	procJSON, _ := json.Marshal(procRev)

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for i := 0; i < 4; i++ {
			if _, err := tx.UpsertSearchDoc(makeSearchDoc(model.NewRevisionID().String(), "atom_revision",
				fmt.Sprintf("pagination canary item %d", i), &repoStr, nil)); err != nil {
				return err
			}
		}
		for i := 0; i < 3; i++ {
			d := [32]byte{0x55, byte(i + 1)}
			if err := seedSourceTurn(tx, obs[i], model.SourceReceiptIDFromDigest(d), model.CasIDFromDigest(d),
				"digest-stream", "rev1", fmt.Sprintf("dig-rec-%d", i), "sess-dig", string(model.ObservationRoleMessage),
				int64(i+1), int64((i+1)*1000), repoStr, fmt.Sprintf("digest stream turn %d", i+1)); err != nil {
				return err
			}
		}
		if err := tx.UpsertSemanticDigest(store.SemanticDigest{
			SemanticDigestID: sdigID.String(), EpisodeID: &epStr, Status: "current", TriggerKind: "episode_closed",
			FromWatermark: 1, ToWatermark: 3, RepositoryID: &repoStr, CreatedAtUS: 1_700_000_000_000_000,
			OccurredAtUS: 1_700_000_000_000_000, IngestedAtUS: 1_700_000_000_000_000, PayloadJSON: string(sdigJSON),
		}); err != nil {
			return err
		}
		sdigDoc := makeSearchDoc(sdigID.String(), "semantic_digest", "bridge digest summary for retry backoff", &repoStr, nil)
		sdigDoc.SourceRef = strPtr(sdigID.String())
		if _, err := tx.UpsertSearchDoc(sdigDoc); err != nil {
			return err
		}
		return tx.UpsertProcedure(store.Procedure{
			RevisionID: procRevID.String(), ProcedureID: procID.String(), IsCurrent: true,
			ScopeKind: string(model.ScopeRepository), RepositoryID: &repoStr, PublicationState: string(model.ProcedureActiveStable),
			Title: procDraft.Title, Summary: procDraft.Summary, CreatedAtUS: procRev.CreatedAtUS,
			OccurredAtUS: procRev.CreatedAtUS, IngestedAtUS: procRev.CreatedAtUS, PayloadJSON: string(procJSON),
		})
	}); err != nil {
		t.Fatalf("seed pagination/digest: %v", err)
	}

	router := &stubProcedureRouter{bridged: []string{procRevID.String()}, untracked: []model.ProcedureRevision{procRev}}
	cfg := config.DefaultConfig()
	cfg.Search.FastCandidateLimit = 10
	svc := &Service{Store: st, Config: &cfg, DeviceKey: key, ProcedureRouter: router}

	p1, err := svc.Search(ctx, SearchRequest{RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: "pagination canary", PageSize: 2})
	if err != nil || len(p1.Items) != 2 || len(p1.NextCursor) != 56 {
		t.Fatalf("page 1 failed: %+v err=%v", p1, err)
	}
	p2, err := svc.Search(ctx, SearchRequest{
		RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: "pagination canary", PageSize: 2, Cursor: p1.NextCursor,
	})
	if err != nil || len(p2.Items) != 2 || p2.NextCursor != "" || p1.Items[0].ObjectRevisionRef == p2.Items[0].ObjectRevisionRef {
		t.Fatalf("page 2 failed: %+v err=%v", p2, err)
	}
	if badCur, err := svc.Search(ctx, SearchRequest{
		RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: "pagination canary", PageSize: 2, Cursor: "ff" + p1.NextCursor[2:],
	}); err != nil || badCur.Status != StatusInvalidInput || !slices.Contains(badCur.Warnings, "invalid_search_cursor") {
		t.Fatalf("tampered cursor must fail: %+v err=%v", badCur, err)
	}

	if unverifiable, err := svc.Search(ctx, SearchRequest{
		RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: `find api_key="sk_live_secret_000111222; filter source=user`,
	}); err != nil || unverifiable.Status != StatusPartial || !slices.Contains(unverifiable.Warnings, "protected_facet_unverifiable") {
		t.Fatalf("expected StatusPartial + protected_facet_unverifiable, got %+v err=%v", unverifiable, err)
	}
	if badFilterRes, err := svc.Search(ctx, SearchRequest{
		RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: "find secret; filter source=user api_key=sk_live_secret_000111222",
	}); err != nil || badFilterRes.Status != StatusInvalidInput {
		t.Fatalf("unknown key in filter must be StatusInvalidInput, got %+v err=%v", badFilterRes, err)
	}

	bridgeRes, err := svc.Search(ctx, SearchRequest{RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: "bridge digest summary"})
	if err != nil || router.bridgeN.Load() != 1 {
		t.Fatalf("digest bridge search failed: calls=%d err=%v", router.bridgeN.Load(), err)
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

	getDigest, err := svc.Get(ctx, GetRequest{RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: sdigID.String()})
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
	for _, want := range []string{"digest stream turn 1", "digest stream turn 2", "digest stream turn 3"} {
		if !strings.Contains(joinedEv, want) {
			t.Fatalf("Get semantic_digest missing %q in %s", want, joinedEv)
		}
	}
}
