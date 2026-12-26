//go:build linux

package search_test

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/app/mcp"
	"evertrace/app/ops"
	"evertrace/app/scheduler"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/hosts/adapter"
	adaptercodex "evertrace/hosts/adapter/codex"
	"evertrace/hosts/importer"
	"evertrace/hosts/ingest"
	"evertrace/hosts/repo"
	"evertrace/memory/llm"
	"evertrace/storage/store"
	"evertrace/storage/vector"
	"evertrace/tests/memtest"
	"evertrace/tests/testkit"
)

func codexMsgLine(ts, role, text string) map[string]any {
	ct := "input_text"
	if role == "assistant" {
		ct = "output_text"
	}
	return map[string]any{
		"timestamp": ts, "type": "response_item",
		"payload": map[string]any{
			"type": "message", "role": role,
			"content": []map[string]any{{"type": ct, "text": text}},
		},
	}
}

func TestEndToEndPipelineHybridSearchAndPurgeZeroResidue(t *testing.T) {
	env := testkit.NewEnv(t)
	ctx := context.Background()

	workspaceDir := filepath.Join(env.Root, "repo")
	headSHA := testkit.InitGitRepo(t, workspaceDir).CommitFile(t, "README.md", []byte("wiring smoke\n"), "init")

	codexDir := filepath.Join(env.Root, "codex")
	sessionsRoot := filepath.Join(codexDir, "sessions")
	datedDir := filepath.Join(sessionsRoot, "2026", "09", "11")
	testkit.Mkdir700(t, datedDir)
	writeCodexTrustConfig(t, codexDir, map[string]string{workspaceDir: "trusted"})

	const (
		sessionA       = "019d0000-0000-7000-8000-0000000003e1"
		sessionRevoked = "019d0000-0000-7000-8000-0000000003e3"
		tailMarker     = "CUDA_OOM_TAIL_MARKER_BATCH128"
	)
	longLog := "train.py batch=128 " + strings.Repeat("pad_0123456789 ", 420) + " " + tailMarker

	memtest.WriteCodexRolloutJSONL(t, filepath.Join(datedDir, "rollout-2026-09-11T00-00-00-"+sessionA+".jsonl"), []map[string]any{
		{
			"timestamp": "2026-09-11T00:00:00Z", "type": "session_meta",
			"payload": map[string]any{"id": sessionA, "session_id": sessionA, "cwd": workspaceDir, "git": map[string]any{"commit_hash": headSHA}},
		},
		codexMsgLine("2026-09-11T00:00:01Z", "user", "Fix mutex deadlock with canonical lock ordering."),
		codexMsgLine("2026-09-11T00:00:02Z", "assistant", "Canonical lock ordering fixed the deadlock."),
		codexMsgLine("2026-09-11T00:00:03Z", "user", "Run batch=128 throughput test."),
		codexMsgLine("2026-09-11T00:00:04Z", "assistant", "batch=128 hit CUDA out of memory.\n"+longLog),
	})
	memtest.WriteCodexRolloutJSONL(t, filepath.Join(datedDir, "rollout-2026-09-11T00-20-00-"+sessionRevoked+".jsonl"), []map[string]any{
		{
			"timestamp": "2026-09-11T00:20:00Z", "type": "session_meta",
			"payload": map[string]any{"id": sessionRevoked, "session_id": sessionRevoked, "cwd": workspaceDir, "git": map[string]any{"commit_hash": headSHA}},
		},
		codexMsgLine("2026-09-11T00:20:01Z", "user", "FORBIDDEN_REVOKED_SESSION canonical lock ordering"),
	})

	var (
		deepRewriteCalls atomic.Int32
		rerankCalls      atomic.Int32
		tailPreserved    atomic.Bool
		failAll          atomic.Bool
	)
	stub := testkit.NewDynamicProviderStub(t, func(req testkit.CapturedRequest, _ <-chan struct{}) testkit.StubResponse {
		if failAll.Load() {
			return testkit.FaultResponse(http.StatusInternalServerError, "")
		}
		if body := req.BodyString(); strings.Contains(body, "FORBIDDEN_REVOKED_SESSION") || strings.Contains(body, sessionRevoked) {
			t.Errorf("revoked session leaked to provider on %s", req.Path)
		}
		switch {
		case strings.HasSuffix(req.Path, "/chat/completions"):
			var cr struct {
				Messages []struct{ Role, Content string } `json:"messages"`
			}
			_ = json.Unmarshal(req.Body, &cr)
			var sysP, usrP string
			for _, m := range cr.Messages {
				if m.Role == "system" {
					sysP = m.Content
				} else if m.Role == "user" {
					usrP = m.Content
				}
			}
			if strings.Contains(usrP, `"messages"`) && strings.Contains(usrP, `"is_final"`) {
				var bIn struct {
					Messages []struct{ Idx uint32 } `json:"messages"`
				}
				_ = json.Unmarshal([]byte(usrP), &bIn)
				n := uint32(max(len(bIn.Messages), 2))
				raw, _ := json.Marshal(map[string]any{
					"segments": []map[string]any{
						{"end_msg_idx": n / 2, "phase_label": "lock-fix", "phase_kind": "implement", "local_goal": "Fix deadlock"},
						{"end_msg_idx": n, "phase_label": "oom-run", "phase_kind": "execute", "local_goal": "Test batch 128"},
					},
					"tail_start_msg_idx": n,
				})
				return testkit.OpenAIChatResponse(string(raw), 60, 40, 0)
			}
			if strings.Contains(sysP, "rewritten_queries") || strings.Contains(usrP, "死锁") {
				deepRewriteCalls.Add(1)
				return testkit.OpenAIChatResponse(`{"sufficient":false,"rewritten_queries":["canonical lock ordering"]}`, 20, 10, 0)
			}
			if strings.Contains(usrP, tailMarker) {
				tailPreserved.Store(true)
			}
			var traj struct {
				EpisodeLabel string `json:"episode_label"`
			}
			_ = json.Unmarshal([]byte(usrP), &traj)
			insight := "Canonical lock ordering resolved mutex deadlock"
			if traj.EpisodeLabel == "oom-run" {
				insight = "batch=128 crashed with CUDA out of memory"
			}
			raw, _ := json.Marshal(map[string]any{
				"key_insight": insight, "approach": insight, "has_exploration": true, "has_user_correction": false,
				"progress_delta": []any{}, "decision_delta": []any{}, "failed_routes": []any{},
				"resolved_items": []any{}, "open_loops": []any{}, "outcome_delta": []any{},
				"omissions": []any{}, "completeness": "complete", "outcome_score": 80, "atoms": []any{},
			})
			return testkit.OpenAIChatResponse(string(raw), 50, 30, 0)

		case strings.HasSuffix(req.Path, "/embeddings"):
			var rawEmb struct {
				Input json.RawMessage `json:"input"`
			}
			_ = json.Unmarshal(req.Body, &rawEmb)
			var inputs []string
			if json.Unmarshal(rawEmb.Input, &inputs) != nil {
				var single string
				if json.Unmarshal(rawEmb.Input, &single) == nil {
					inputs = []string{single}
				}
			}
			vecs := make([][]float32, len(inputs))
			for i, txt := range inputs {
				switch {
				case strings.Contains(txt, "显存") || strings.Contains(txt, "CUDA"):
					vecs[i] = memtest.UnitVec(testVecDims, 0)
				case strings.Contains(txt, "死锁") || strings.Contains(txt, "canonical lock"):
					vecs[i] = memtest.UnitVec(testVecDims, 1)
				default:
					vecs[i] = memtest.UnitVec(testVecDims, 2)
				}
			}
			return testkit.EmbeddingResponse(vecs)

		case strings.HasSuffix(req.Path, "/rerank"):
			rerankCalls.Add(1)
			var rReq struct {
				Query     string   `json:"query"`
				Documents []string `json:"documents"`
			}
			_ = json.Unmarshal(req.Body, &rReq)
			scores := make([]testkit.RerankStubScore, len(rReq.Documents))
			for i, d := range rReq.Documents {
				sc := float32(0.2)
				if strings.Contains(rReq.Query, "显存") && strings.Contains(d, "CUDA") {
					sc = 0.99
				} else if strings.Contains(d, "canonical lock") {
					sc = 0.98
				}
				scores[i] = testkit.RerankStubScore{Index: i, Score: sc}
			}
			return testkit.RerankCohereResponse(scores)

		default:
			return testkit.FaultResponse(http.StatusNotFound, "")
		}
	})

	baseURL := memtest.MustBaseURL(t, stub.BaseURL("/v1"))
	cfg := config.DefaultConfig()
	cfg.Runtime.DataDir = env.DataDir
	cfg.Llm.Enabled, cfg.Llm.Provider, cfg.Llm.BaseURL = true, "openai_compatible", baseURL
	cfg.Llm.Model, cfg.Llm.APIKeyEnv, cfg.Llm.Timeout = "mock-llm", "TEST_API_KEY", memtest.MustDurationSec(t, 5)
	cfg.Embedding.Enabled, cfg.Embedding.BaseURL = true, baseURL
	cfg.Embedding.Model, cfg.Embedding.APIKeyEnv = "mock-emb", "TEST_API_KEY"
	cfg.Embedding.Dimensions, cfg.Embedding.BatchSize = testVecDims, 16
	cfg.Embedding.DailyCallBudget, cfg.Embedding.Timeout = 100, memtest.MustDurationSec(t, 5)
	cfg.Rerank.Enabled, cfg.Rerank.BaseURL, cfg.Rerank.Model = true, baseURL, "mock-rerank"
	cfg.Rerank.APIKeyEnv, cfg.Rerank.TopN, cfg.Rerank.Timeout = "TEST_API_KEY", 8, memtest.MustDurationSec(t, 5)
	cfg.Search.FastCandidateLimit, cfg.Search.DeepCandidateLimit, cfg.Search.DeepMaxRounds = 4, 6, 2
	cfg.Segmentation.BatchMessages, cfg.Segmentation.QuietWindow, cfg.Segmentation.MaxBufferMessages = 4, memtest.MustDurationSec(t, 60), 16
	cfg.Dreaming.IdleAfter, cfg.Dreaming.MaxLlmTasksPerRun, cfg.Dreaming.DeepEnabled = memtest.MustDurationSec(t, 300), 8, false
	effCfg, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig: %v", err)
	}

	clk := testkit.NewFakeClock(time.Now().UTC())
	vecIdx := vector.NewIndex(vector.WithClock(clk.Now))
	st := memtest.OpenStore(t, env.DataDir, store.WithVectorIndex(vecIdx), store.WithClock(clk.Now))
	devKey, err := security.NewDeviceKeyStore(env.KeysDir).LoadOrCreate()
	if err != nil {
		t.Fatalf("LoadOrCreate key: %v", err)
	}
	readAuth := repo.NewCurrentConfigAuthority(codexDir, "", "")
	impDeps := &importer.Dependencies{
		Store: st, DeviceKey: devKey, Ingest: ingest.NewService(st, devKey, ingest.WithClock(clk.Now)),
		Authority: readAuth, Policy: cfg.SessionImport, ConfigHash: effCfg.Hash(),
		Adapters:      map[adapter.HostKind]adapter.HostAdapter{adapter.HostCodex: adaptercodex.New()},
		RootsProvider: func() []importer.CatalogRoot {
			return []importer.CatalogRoot{{HostKind: adapter.HostCodex, RootPath: sessionsRoot, State: importer.RootStateReady}}
		},
		Clock:         clk.Now, HomeDir: env.HomeDir,
	}
	catalogSvc, importWorker, importAdmin := importer.NewCatalogService(impDeps), importer.NewImportWorker(impDeps), importer.NewAdmin(impDeps)
	if stats, err := catalogSvc.Refresh(ctx); err != nil || stats.Scanned != 2 {
		t.Fatalf("catalog.Refresh: stats=%+v err=%v", stats, err)
	}

	var keyA, keyRevoked string
	var repoID model.RepositoryID
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		page, err := rx.ListSourceCatalog(store.SourceCatalogQuery{Limit: 10})
		if err != nil {
			return err
		}
		for _, s := range page.Items {
			switch s.SessionID {
			case sessionA:
				keyA = s.SourceKey
				if s.ResolvedRepositoryID != nil {
					repoID, _ = model.ParseRepositoryID(*s.ResolvedRepositoryID)
				}
			case sessionRevoked:
				keyRevoked = s.SourceKey
			}
		}
		return nil
	}); err != nil || keyA == "" || keyRevoked == "" || repoID == "" {
		t.Fatalf("catalog lookup failed: keyA=%q keyRev=%q repo=%q err=%v", keyA, keyRevoked, repoID, err)
	}

	if _, err := importAdmin.QueueImport(ctx, model.NewRequestID().String(), []string{keyA, keyRevoked}); err != nil {
		t.Fatalf("QueueImport: %v", err)
	}
	if _, err := importAdmin.RevokeAccess(ctx, model.NewRequestID().String(), []string{keyRevoked}); err != nil {
		t.Fatalf("RevokeAccess: %v", err)
	}

	circuit, sem := llm.NewCircuitBreaker(clk), llm.NewDynamicSemaphore(cfg.Llm.MaxConcurrency)
	quota, err := llm.NewQuotaLedger(env.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	semClient, _ := llm.NewSemanticClient(
		cfg.Llm, llm.WithClock(clk), llm.WithCircuitBreaker(circuit),
		llm.WithSemaphore(sem), llm.WithEnvLookup(testEnvLookup),
	)
	embClient, _ := llm.NewEmbeddingClient(cfg.Embedding, llm.WithEnvLookup(testEnvLookup))
	rerankClient, _ := llm.NewRerankClient(cfg.Rerank, llm.WithEnvLookup(testEnvLookup))
	sched, err := scheduler.New(scheduler.Options{
		Store: st, Config: effCfg, Clock: clk, LLMClient: semClient, EmbeddingClient: embClient,
		CircuitBreaker: circuit, Semaphore: sem, QuotaLedger: quota, Catalog: catalogSvc, Importer: importWorker,
	})
	if err != nil {
		t.Fatalf("scheduler.New: %v", err)
	}
	drain := func() {
		for range 24 {
			out, err := sched.RunOnce(ctx)
			if err != nil {
				t.Fatalf("RunOnce: %v", err)
			}
			if out.Progress.Completed == 0 && !out.Progress.Retryable {
				break
			}
		}
	}
	drain()
	clk.Advance(6 * time.Minute)
	drain()

	if !tailPreserved.Load() {
		t.Fatalf("expected >6 KiB tail marker %q preserved into synthesis input", tailMarker)
	}

	bindings, _ := mcp.NewBindingAuthority(devKey, mcp.WithBindingClock(clk.Now))
	mcpSvc, err := mcp.NewService(mcp.ServiceConfig{
		Store: st, Bindings: bindings, Config: &cfg, ConfigHash: effCfg.Hash(), DeviceKey: devKey,
		ReadAuthority: readAuth, SemanticClient: semClient, EmbeddingClient: embClient,
		RerankClient: rerankClient, QuotaLedger: quota, Clock: clk.Now,
	})
	if err != nil {
		t.Fatalf("mcp.NewService: %v", err)
	}

	fastRes, err := mcpSvc.Handle(ctx, mcp.Request{
		ConnectionID: "c1", RequestID: model.NewRequestID(), Action: model.McpActionSearch,
		Workspace: repoID.String(), Input: "显存爆了", ClientCwd: workspaceDir,
	})
	if err != nil || !strings.Contains(strings.Join(collectEnvelopeTexts(fastRes.Envelope), "\n"), "CUDA") {
		t.Fatalf("cross-lingual fast search failed: env=%+v err=%v", fastRes.Envelope, err)
	}

	deepRes, err := mcpSvc.Handle(ctx, mcp.Request{
		ConnectionID: "c1", RequestID: model.NewRequestID(), Action: model.McpActionSearch,
		Workspace: repoID.String(), Input: "死锁怎么修; filter mode=deep", ClientCwd: workspaceDir,
	})
	if err != nil || deepRewriteCalls.Load() == 0 || rerankCalls.Load() == 0 {
		t.Fatalf("deep search wiring failed: rewrite=%d rerank=%d err=%v", deepRewriteCalls.Load(), rerankCalls.Load(), err)
	}
	if !strings.Contains(strings.ToLower(strings.Join(collectEnvelopeTexts(deepRes.Envelope), "\n")), "canonical lock") {
		t.Fatalf("deep search missing canonical lock digest: %+v", deepRes.Envelope)
	}

	failAll.Store(true)
	fbRes, err := mcpSvc.Handle(ctx, mcp.Request{
		ConnectionID: "c1", RequestID: model.NewRequestID(), Action: model.McpActionSearch,
		Workspace: repoID.String(), Input: "canonical lock ordering; filter mode=deep", ClientCwd: workspaceDir,
	})
	if err != nil || !strings.Contains(strings.ToLower(strings.Join(collectEnvelopeTexts(fbRes.Envelope), "\n")), "canonical lock") {
		t.Fatalf("FTS5 fallback on HTTP 500 failed: env=%+v err=%v", fbRes.Envelope, err)
	}

	var repoDocIDs []string
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`SELECT doc_id FROM search_docs WHERE repository_id = ?`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, repoID.String())
		for stmt.Step() {
			repoDocIDs = append(repoDocIDs, stmt.ColumnText(0))
		}
		return stmt.Err()
	}); err != nil || len(repoDocIDs) == 0 {
		t.Fatalf("expected indexed docs before purge: count=%d err=%v", len(repoDocIDs), err)
	}

	opsSvc, err := ops.NewService(st, ops.Options{Config: effCfg, ReadAuthority: readAuth, Clock: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	preview, err := opsSvc.PurgePreview(ctx, repoID, 1)
	if err != nil {
		t.Fatalf("PurgePreview: %v", err)
	}
	if _, err := opsSvc.PurgeRepository(ctx, ops.PurgeRepositoryRequest{
		RepositoryID: repoID, RepositoryConfirmation: repoID.String(), ExpectedRepositoryRevision: 1,
		ExpectedDeletionGeneration: preview.Preview.DeletionGeneration, ExpectedFrontier: preview.Frontier,
		RequestID: model.NewRequestID(),
	}); err != nil {
		t.Fatalf("PurgeRepository: %v", err)
	}

	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := memtest.OpenStore(t, env.DataDir, store.WithVectorIndex(vector.NewIndex(vector.WithClock(clk.Now))), store.WithClock(clk.Now))
	if err := reopened.WithReadTx(ctx, func(rx *store.ReadTx) error {
		if purged, err := rx.IsRepositoryPurged(repoID.String()); err != nil || !purged {
			t.Fatalf("expected purged tombstone: purged=%v err=%v", purged, err)
		}
		if hits, err := rx.SearchVectors(ctx, cfg.Embedding.Model, memtest.UnitVec(testVecDims, 0), vector.ScopeFilter{}, 16); err != nil {
			return err
		} else {
			for _, h := range hits {
				if slices.Contains(repoDocIDs, h.DocID) {
					t.Fatalf("reopened vector index leaked purged doc %s", h.DocID)
				}
			}
		}
		if docs, fts, ok, err := rx.CheckFTSParity(); err != nil || !ok {
			t.Fatalf("FTS5 parity failed after purge: docs=%d fts=%d ok=%v err=%v", docs, fts, ok, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("post-purge verify: %v", err)
	}
}
