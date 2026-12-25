//go:build linux

package search_and_mcp_test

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

	"evertrace/internal/adapter"
	adaptercodex "evertrace/internal/adapter/codex"
	"evertrace/internal/config"
	"evertrace/internal/governance"
	"evertrace/internal/importer"
	"evertrace/internal/ingest"
	"evertrace/internal/ipc"
	"evertrace/internal/llm"
	"evertrace/internal/mcpsvc"
	"evertrace/internal/model"
	"evertrace/internal/repo"
	"evertrace/internal/scheduler"
	"evertrace/internal/security"
	"evertrace/internal/store"
	"evertrace/internal/testkit"
	"evertrace/internal/vector"
)

const oomTailMarker = "CUDA_OOM_TAIL_MARKER_BATCH128_SCORELESS"

func writeCodexRolloutJSONL(t *testing.T, path string, lines []map[string]any) {
	t.Helper()
	var b strings.Builder
	for _, line := range lines {
		raw, err := json.Marshal(line)
		if err != nil {
			t.Fatalf("marshal rollout line: %v", err)
		}
		b.Write(raw)
		b.WriteByte('\n')
	}
	testkit.WriteFile600(t, path, []byte(b.String()))
}

func codexMsgLine(ts, role, text string) map[string]any {
	contentType := "input_text"
	if role == "assistant" {
		contentType = "output_text"
	}
	return map[string]any{
		"timestamp": ts,
		"type":      "response_item",
		"payload": map[string]any{
			"type": "message",
			"role": role,
			"content": []map[string]any{
				{"type": contentType, "text": text},
			},
		},
	}
}

func codexToolOutputLine(ts, output string) map[string]any {
	return map[string]any{
		"timestamp": ts,
		"type":      "response_item",
		"payload": map[string]any{
			"type":    "function_call_output",
			"call_id": "call-oom-1",
			"output":  output,
		},
	}
}

// TestPhase3EndToEndCodingAndAutoresearchSixDecisionQualityCriteria ports Rust's
// phase3_decision_quality.rs:548 end-to-end across EverTrace Go v2's real
// git repo, Codex session catalog + import worker, 5-lane BackgroundScheduler
// (segmentation -> single-hop synthesis -> SQ8 vector backfill), SessionEpisodes,
// MCP Fast & Deep cross-lingual recall + post-gate rerank, silent HTTP 500
// fallback, and hard repository purge with zero live & offline vector residual.
func TestPhase3EndToEndCodingAndAutoresearchSixDecisionQualityCriteria(t *testing.T) {
	env := testkit.NewEnv(t)
	ctx := context.Background()

	workspaceDir := filepath.Join(env.Root, "repo")
	gitRepo := testkit.InitGitRepo(t, workspaceDir)
	headSHA := gitRepo.CommitFile(t, "README.md", []byte("phase3 repo\n"), "initial")

	codexDir := filepath.Join(env.Root, "codex")
	sessionsRoot := filepath.Join(codexDir, "sessions")
	datedDir := filepath.Join(sessionsRoot, "2026", "09", "11")
	testkit.Mkdir700(t, datedDir)
	writeCodexTrustConfig(t, codexDir, map[string]string{
		workspaceDir: "trusted",
	})

	const (
		sessionA       = "019d0000-0000-7000-8000-0000000003e1"
		sessionB       = "019d0000-0000-7000-8000-0000000003e2"
		sessionRevoked = "019d0000-0000-7000-8000-0000000003e3"
	)

	// Build >6 KiB OOM tool output whose tail carries the exact CUDA OOM marker (Criterion 3).
	longOOMLog := "Starting train.py batch_size=128 " +
		strings.Repeat("step_warmup_progress_padding_0123456789 ", 160) +
		" " + oomTailMarker + " — scoreless crash, no valid val_bpb"
	if len(longOOMLog) <= 6000 {
		t.Fatalf("expected >6 KiB OOM log, got %d", len(longOOMLog))
	}

	writeCodexRolloutJSONL(t, filepath.Join(datedDir, "rollout-2026-09-11T00-00-00-"+sessionA+".jsonl"), []map[string]any{
		{
			"timestamp": "2026-09-11T00:00:00Z",
			"type":      "session_meta",
			"payload":   map[string]any{"id": sessionA, "session_id": sessionA, "cwd": workspaceDir, "git": map[string]any{"commit_hash": headSHA}},
		},
		codexMsgLine("2026-09-11T00:00:01Z", "user", "Reproduce mutex deadlock in crates/store/src/lock.rs and test a lock-free queue."),
		codexMsgLine("2026-09-11T00:00:02Z", "assistant", "Tried lock-free queue in crates/store/src/lock.rs; cargo test lock_race failed, reverted."),
		codexMsgLine("2026-09-11T00:00:03Z", "user", "Switch to canonical lock ordering (lock_a before lock_b) and draft scripts/bench_helper.py."),
		codexMsgLine("2026-09-11T00:00:04Z", "assistant", "Canonical lock ordering passed cargo test lock_order (verified-passing). scripts/bench_helper.py written-untested."),
		codexMsgLine("2026-09-11T00:00:05Z", "user", "Run autoresearch exp1: lr=1e-3 on eval_v1 and batch_size=128 throughput test."),
		codexToolOutputLine("2026-09-11T00:00:06Z", longOOMLog),
		codexMsgLine("2026-09-11T00:00:07Z", "assistant", "lr=1e-3 degraded val_bpb from 1.210 to 1.265 on eval_v1; batch_size=128 crashed with scoreless OOM.\n"+longOOMLog),
		codexMsgLine("2026-09-11T00:00:08Z", "user", "Try lr=3e-4 cosine warmup on eval_v1 and compare against eval_v2 run (1.120)."),
		codexMsgLine("2026-09-11T00:00:09Z", "assistant", "lr=3e-4 cosine warmup improved eval_v1 val_bpb 1.210 -> 1.178. eval_v2 changed dataset/eval protocol so not directly comparable."),
	})

	writeCodexRolloutJSONL(t, filepath.Join(datedDir, "rollout-2026-09-11T00-00-00-"+sessionB+".jsonl"), []map[string]any{
		{
			"timestamp": "2026-09-11T00:00:00Z",
			"type":      "session_meta",
			"payload":   map[string]any{"id": sessionB, "session_id": sessionB, "cwd": workspaceDir, "git": map[string]any{"commit_hash": headSHA}},
		},
		codexMsgLine("2026-09-11T00:00:01Z", "user", "New session B: check prior GPU memory and lock history in this repository."),
		codexMsgLine("2026-09-11T00:00:02Z", "assistant", "Ready to query EverTrace memory for prior episodes."),
	})

	writeCodexRolloutJSONL(t, filepath.Join(datedDir, "rollout-2026-09-11T00-20-00-"+sessionRevoked+".jsonl"), []map[string]any{
		{
			"timestamp": "2026-09-11T00:20:00Z",
			"type":      "session_meta",
			"payload":   map[string]any{"id": sessionRevoked, "session_id": sessionRevoked, "cwd": workspaceDir, "git": map[string]any{"commit_hash": headSHA}},
		},
		codexMsgLine("2026-09-11T00:20:01Z", "user", "FORBIDDEN_UNAPPROVED_SESSION CUDA out of memory canonical lock ordering"),
	})

	var (
		boundaryCalls            atomic.Int32
		synthesisCalls           atomic.Int32
		embedCalls               atomic.Int32
		deepRewriteCalls         atomic.Int32
		rerankCalls              atomic.Int32
		tailPreservedInSynthesis atomic.Bool
		failAll                  atomic.Bool
	)

	stub := testkit.NewDynamicProviderStub(t, func(req testkit.CapturedRequest, _ <-chan struct{}) testkit.StubResponse {
		if failAll.Load() {
			return testkit.FaultResponse(http.StatusInternalServerError, "")
		}
		body := req.BodyString()
		if strings.Contains(body, "FORBIDDEN_UNAPPROVED_SESSION") || strings.Contains(body, sessionRevoked) {
			t.Errorf("SECURITY VIOLATION: revoked session leaked to external provider on %s", req.Path)
		}

		switch {
		case strings.HasSuffix(req.Path, "/chat/completions"):
			var chatReq struct {
				Messages []struct {
					Role    string `json:"role"`
					Content string `json:"content"`
				} `json:"messages"`
			}
			_ = json.Unmarshal(req.Body, &chatReq)
			var sysPrompt, userPrompt string
			for _, m := range chatReq.Messages {
				if m.Role == "system" {
					sysPrompt = m.Content
				} else if m.Role == "user" {
					userPrompt = m.Content
				}
			}

			// 1. Session boundary detection (segmentation).
			if strings.Contains(userPrompt, `"messages"`) && strings.Contains(userPrompt, `"is_final"`) {
				boundaryCalls.Add(1)
				var bIn struct {
					SessionID string `json:"session_id"`
					Messages  []struct {
						Idx  uint32 `json:"idx"`
						Text string `json:"text"`
					} `json:"messages"`
				}
				_ = json.Unmarshal([]byte(userPrompt), &bIn)
				n := uint32(len(bIn.Messages))
				if strings.Contains(bIn.SessionID, sessionA) && n >= 4 {
					// Session A: split into 4 episodes (coding failed, coding verified, exp1 OOM/degrade, exp2 non-comparable)
					// by scanning message boundaries dynamically so segment indices always match bIn.Messages!
					var c1End, c2End, c3End uint32
					for i, m := range bIn.Messages {
						switch {
						case c1End == 0 && strings.Contains(m.Text, "Switch to canonical lock ordering"):
							c1End = uint32(i)
						case c2End == 0 && strings.Contains(m.Text, "Run autoresearch exp1"):
							c2End = uint32(i)
						case c3End == 0 && strings.Contains(m.Text, "Try lr=3e-4"):
							c3End = uint32(i)
						}
					}
					if c1End == 0 || c2End <= c1End || c3End <= c2End || c3End >= n {
						c1End = 1
						c2End = 2
						c3End = 3
					}
					respObj := map[string]any{
						"segments": []map[string]any{
							{"end_msg_idx": c1End, "phase_label": "lock-free-reverted", "phase_kind": "analyze", "local_goal": "Test lock-free queue for mutex deadlock"},
							{"end_msg_idx": c2End, "phase_label": "canonical-lock-order", "phase_kind": "implement", "local_goal": "Implement canonical lock ordering and bench_helper.py"},
							{"end_msg_idx": c3End, "phase_label": "autoresearch-exp1-oom", "phase_kind": "execute", "local_goal": "Run exp1 lr=1e-3 and batch_size=128 throughput test"},
							{"end_msg_idx": n, "phase_label": "autoresearch-exp2-eval", "phase_kind": "verify", "local_goal": "Compare lr=3e-4 eval_v1 against eval_v2"},
						},
						"tail_start_msg_idx": n,
					}
					raw, _ := json.Marshal(respObj)
					return testkit.OpenAIChatResponse(string(raw), 120, 80, 0)
				}
				// Session B: single episode.
				respObj := map[string]any{
					"segments": []map[string]any{
						{"end_msg_idx": max(n, uint32(1)), "phase_label": "session-b-check", "phase_kind": "analyze", "local_goal": "Check prior GPU memory and lock history"},
					},
					"tail_start_msg_idx": max(n, uint32(1)),
				}
				raw, _ := json.Marshal(respObj)
				return testkit.OpenAIChatResponse(string(raw), 40, 30, 0)
			}

			// 2. Deep Search query sufficiency & rewrite.
			if strings.Contains(sysPrompt, "rewritten_queries") || strings.Contains(userPrompt, "上次那个死锁怎么修的") {
				deepRewriteCalls.Add(1)
				return testkit.OpenAIChatResponse(
					`{"sufficient":false,"rewritten_queries":["canonical lock ordering","lock-free queue"]}`,
					35, 18, 0,
				)
			}

			// 3. Episode single-hop synthesis (L1 SemanticDigest).
			synthesisCalls.Add(1)
			if strings.Contains(userPrompt, oomTailMarker) {
				tailPreservedInSynthesis.Store(true)
			}
			var trajIn struct {
				EpisodeLabel string `json:"episode_label"`
			}
			_ = json.Unmarshal([]byte(userPrompt), &trajIn)
			var digestObj map[string]any
			switch trajIn.EpisodeLabel {
			case "lock-free-reverted":
				digestObj = map[string]any{
					"key_insight":         "Reverted lock-free queue after lock_race failure",
					"approach":            "Tried lock-free queue in crates/store/src/lock.rs; cargo test lock_race failed and change was reverted.",
					"has_exploration":     true,
					"has_user_correction": false,
					"progress_delta":      []any{},
					"decision_delta":      []any{},
					"failed_routes":       []map[string]any{{"label": "lock_free_queue", "value": "lock-free queue reverted after cargo test lock_race failed", "evidence_indices": []int{0}}},
					"resolved_items":      []any{},
					"open_loops":          []any{},
					"outcome_delta":       []map[string]any{{"label": "reverted", "value": "reverted lock-free queue", "evidence_indices": []int{0}}},
					"omissions":           []any{},
					"completeness":        "complete",
					"outcome_score":       45,
					"atoms":               []any{},
				}
			case "canonical-lock-order":
				digestObj = map[string]any{
					"key_insight":         "canonical lock ordering verified-passing; bench_helper.py written-untested",
					"approach":            "canonical lock ordering (lock_a before lock_b) verified-passing via cargo test lock_order. scripts/bench_helper.py written-untested.",
					"has_exploration":     true,
					"has_user_correction": false,
					"progress_delta":      []any{},
					"decision_delta":      []map[string]any{{"label": "lock_ordering", "value": "canonical lock ordering (lock_a before lock_b) verified-passing", "evidence_indices": []int{0}}},
					"failed_routes":       []any{},
					"resolved_items":      []any{},
					"open_loops":          []any{},
					"outcome_delta":       []map[string]any{{"label": "verified", "value": "canonical lock ordering verified-passing; scripts/bench_helper.py written-untested", "evidence_indices": []int{0}}},
					"omissions":           []any{},
					"completeness":        "complete",
					"outcome_score":       85,
					"atoms":               []any{},
				}
			case "autoresearch-exp1-oom":
				digestObj = map[string]any{
					"key_insight":         "CUDA out of memory (batch_size=128 scoreless); exp1 lr=1e-3 val_bpb degraded 1.265",
					"approach":            "exp1 lr=1e-3 measured degradation val_bpb 1.210 -> 1.265 on eval_v1; batch_size=128 crashed with scoreless CUDA out of memory.",
					"has_exploration":     true,
					"has_user_correction": false,
					"progress_delta":      []any{},
					"decision_delta":      []any{},
					"failed_routes":       []map[string]any{{"label": "batch_size_128", "value": "batch_size=128 scoreless CUDA out of memory crash", "evidence_indices": []int{0}}},
					"resolved_items":      []any{},
					"open_loops":          []any{},
					"outcome_delta":       []map[string]any{{"label": "degradation", "value": "lr=1e-3 measured degradation on eval_v1 val_bpb 1.210 -> 1.265", "evidence_indices": []int{0}}},
					"omissions":           []any{},
					"completeness":        "complete",
					"outcome_score":       40,
					"atoms":               []any{},
				}
			case "autoresearch-exp2-eval":
				digestObj = map[string]any{
					"key_insight":         "lr=3e-4 improved eval_v1 val_bpb to 1.178; eval_v2 non-comparable",
					"approach":            "lr=3e-4 cosine warmup improved eval_v1 val_bpb from 1.210 to 1.178. eval_v2 protocol changed and is not directly comparable.",
					"has_exploration":     true,
					"has_user_correction": false,
					"progress_delta":      []any{},
					"decision_delta":      []map[string]any{{"label": "lr_3e4", "value": "adopt lr=3e-4 cosine warmup on eval_v1", "evidence_indices": []int{0}}},
					"failed_routes":       []any{},
					"resolved_items":      []any{},
					"open_loops":          []any{},
					"outcome_delta":       []map[string]any{{"label": "improvement", "value": "eval_v1 val_bpb improved 1.210 -> 1.178", "evidence_indices": []int{0}}},
					"omissions":           []map[string]any{{"category": "non_comparable_baseline", "reason": "eval_v2 changed dataset/eval protocol and is not directly comparable to eval_v1"}},
					"completeness":        "complete",
					"outcome_score":       82,
					"atoms":               []any{},
				}
			default:
				digestObj = map[string]any{
					"key_insight":         "Session B memory lookup setup",
					"approach":            "New session B ready to query prior GPU memory and lock history.",
					"has_exploration":     false,
					"has_user_correction": false,
					"progress_delta":      []any{},
					"decision_delta":      []any{},
					"failed_routes":       []any{},
					"resolved_items":      []any{},
					"open_loops":          []any{},
					"outcome_delta":       []any{},
					"omissions":           []any{},
					"completeness":        "complete",
					"outcome_score":       50,
					"atoms":               []any{},
				}
			}
			raw, _ := json.Marshal(digestObj)
			return testkit.OpenAIChatResponse(string(raw), 100, 60, 0)

		case strings.HasSuffix(req.Path, "/embeddings"):
			embedCalls.Add(1)
			var rawEmb struct {
				Input json.RawMessage `json:"input"`
			}
			_ = json.Unmarshal(req.Body, &rawEmb)
			var inputs []string
			if err := json.Unmarshal(rawEmb.Input, &inputs); err != nil {
				var single string
				if err2 := json.Unmarshal(rawEmb.Input, &single); err2 == nil {
					inputs = []string{single}
				}
			}
			vecs := make([][]float32, len(inputs))
			for i, txt := range inputs {
				switch {
				case strings.Contains(txt, "显存爆了") || strings.Contains(txt, "CUDA out of memory") || strings.Contains(txt, "OOM"):
					vecs[i] = unitVec(testVecDims, 0)
				case strings.Contains(txt, "死锁") || strings.Contains(txt, "canonical lock") || strings.Contains(txt, "lock-free") || strings.Contains(txt, "bench_helper"):
					vecs[i] = unitVec(testVecDims, 1)
				default:
					vecs[i] = unitVec(testVecDims, 2)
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
			isOOMQuery := strings.Contains(rReq.Query, "显存") || strings.Contains(rReq.Query, "CUDA") || strings.Contains(rReq.Query, "OOM")
			scores := make([]testkit.RerankStubScore, len(rReq.Documents))
			for i, d := range rReq.Documents {
				sc := float32(0.15)
				if isOOMQuery {
					if strings.Contains(d, "CUDA out of memory") || strings.Contains(d, "OOM") {
						sc = 0.99
					}
				} else {
					if strings.Contains(d, "canonical lock ordering") {
						sc = 0.98
					} else if strings.Contains(d, "lock-free queue") {
						sc = 0.92
					} else if strings.Contains(d, "CUDA out of memory") {
						sc = 0.40
					}
				}
				scores[i] = testkit.RerankStubScore{Index: i, Score: sc}
			}
			return testkit.RerankCohereResponse(scores)

		default:
			return testkit.FaultResponse(http.StatusNotFound, "")
		}
	})

	baseURL := mustBaseURL(stub.BaseURL("/v1"))
	cfg := config.DefaultConfig()
	cfg.Runtime.DataDir = env.DataDir
	cfg.Llm.Enabled = true
	cfg.Llm.Provider = "openai_compatible"
	cfg.Llm.BaseURL = baseURL
	cfg.Llm.Model = "mock-llm-v1"
	cfg.Llm.APIKeyEnv = "TEST_API_KEY"
	cfg.Llm.Timeout = mustDurationSec(5)
	cfg.Embedding.Enabled = true
	cfg.Embedding.BaseURL = baseURL
	cfg.Embedding.Model = "mock-embed-v1"
	cfg.Embedding.APIKeyEnv = "TEST_API_KEY"
	cfg.Embedding.Dimensions = testVecDims
	cfg.Embedding.BatchSize = 16
	cfg.Embedding.DailyCallBudget = 100
	cfg.Embedding.Timeout = mustDurationSec(5)
	cfg.Rerank.Enabled = true
	cfg.Rerank.BaseURL = baseURL
	cfg.Rerank.Model = "mock-rerank-v1"
	cfg.Rerank.APIKeyEnv = "TEST_API_KEY"
	cfg.Rerank.TopN = 8
	cfg.Rerank.Timeout = mustDurationSec(5)
	cfg.Search.FastCandidateLimit = 4
	cfg.Search.DeepCandidateLimit = 6
	cfg.Search.DeepMaxRounds = 2
	cfg.Segmentation.BatchMessages = 4
	cfg.Segmentation.QuietWindow = mustDurationSec(60)
	cfg.Segmentation.MaxBufferMessages = 16
	cfg.Dreaming.IdleAfter = mustDurationSec(300)
	cfg.Dreaming.MaxLlmTasksPerRun = 8
	cfg.Dreaming.DeepEnabled = false
	effCfg, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig: %v", err)
	}

	clk := testkit.NewFakeClock(time.Now().UTC())
	vecIdx := vector.NewIndex(vector.WithClock(clk.Now))
	st, err := store.Open(env.DataDir, store.WithVectorIndex(vecIdx), store.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	devKey, err := security.NewDeviceKeyStore(env.KeysDir).LoadOrCreate()
	if err != nil {
		t.Fatalf("LoadOrCreate key: %v", err)
	}
	readAuth := repo.NewCurrentConfigAuthority(codexDir, "", "")
	ingestSvc := ingest.NewService(st, devKey, ingest.WithClock(clk.Now))

	impDeps := &importer.Dependencies{
		Store:      st,
		DeviceKey:  devKey,
		Ingest:     ingestSvc,
		Authority:  readAuth,
		Policy:     cfg.SessionImport,
		ConfigHash: effCfg.Hash(),
		Adapters: map[adapter.HostKind]adapter.HostAdapter{
			adapter.HostCodex: adaptercodex.New(),
		},
		RootsProvider: func() []importer.CatalogRoot {
			return []importer.CatalogRoot{
				{
					HostKind: adapter.HostCodex,
					RootPath: sessionsRoot,
					State:    importer.RootStateReady,
				},
			}
		},
		Clock:   clk.Now,
		HomeDir: env.HomeDir,
	}
	catalogSvc := importer.NewCatalogService(impDeps)
	t.Cleanup(func() { _ = catalogSvc.Close() })
	importWorker := importer.NewImportWorker(impDeps)
	importAdmin := importer.NewAdmin(impDeps)

	refreshStats, err := catalogSvc.Refresh(ctx)
	if err != nil {
		t.Fatalf("catalog.Refresh: %v", err)
	}
	if refreshStats.Scanned != 3 {
		t.Fatalf("expected 3 scanned rollout sessions, got %+v", refreshStats)
	}

	// Discover the 3 cataloged source keys & resolved repository ID.
	var (
		keyA, keyB, keyRevoked string
		repoID                 model.RepositoryID
	)
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		page, err := rx.ListSourceCatalog(store.SourceCatalogQuery{Limit: 20})
		if err != nil {
			return err
		}
		for _, s := range page.Items {
			switch s.SessionID {
			case sessionA:
				keyA = s.SourceKey
				if s.ResolvedRepositoryID != nil {
					rid, pErr := model.ParseRepositoryID(*s.ResolvedRepositoryID)
					if pErr != nil {
						return pErr
					}
					repoID = rid
				}
			case sessionB:
				keyB = s.SourceKey
			case sessionRevoked:
				keyRevoked = s.SourceKey
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("ListSourceCatalog: %v", err)
	}
	if keyA == "" || keyB == "" || keyRevoked == "" || repoID == "" {
		t.Fatalf("missing cataloged sessions or repoID: A=%q B=%q Rev=%q repo=%q", keyA, keyB, keyRevoked, repoID)
	}

	// Approve sessionA and sessionB; Queue then explicitly Revoke sessionRevoked (Criterion 6).
	if res, err := importAdmin.QueueImport(ctx, model.NewRequestID().String(), []string{keyA, keyB}); err != nil || len(res.Changed) != 2 {
		t.Fatalf("QueueImport A+B failed: %+v err=%v", res, err)
	}
	if _, err := importAdmin.QueueImport(ctx, model.NewRequestID().String(), []string{keyRevoked}); err != nil {
		t.Fatalf("QueueImport revoked: %v", err)
	}
	if res, err := importAdmin.RevokeAccess(ctx, model.NewRequestID().String(), []string{keyRevoked}); err != nil || res.Status != importer.AdminStatusRevoked {
		t.Fatalf("RevokeAccess revoked failed: %+v err=%v", res, err)
	}

	circuit := llm.NewCircuitBreaker(clk)
	sem := llm.NewDynamicSemaphore(cfg.Llm.MaxConcurrency)
	quota, err := llm.NewQuotaLedger(env.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	semClient, err := llm.NewSemanticClient(cfg.Llm, llm.WithClock(clk), llm.WithCircuitBreaker(circuit), llm.WithSemaphore(sem), llm.WithEnvLookup(testEnvLookup))
	if err != nil {
		t.Fatal(err)
	}
	embClient, err := llm.NewEmbeddingClient(cfg.Embedding, llm.WithEnvLookup(testEnvLookup))
	if err != nil {
		t.Fatal(err)
	}
	rerankClient, err := llm.NewRerankClient(cfg.Rerank, llm.WithEnvLookup(testEnvLookup))
	if err != nil {
		t.Fatal(err)
	}

	sched, err := scheduler.New(scheduler.Options{
		Store:           st,
		Config:          effCfg,
		Clock:           clk,
		LLMClient:       semClient,
		EmbeddingClient: embClient,
		CircuitBreaker:  circuit,
		Semaphore:       sem,
		QuotaLedger:     quota,
		Catalog:         catalogSvc,
		Importer:        importWorker,
	})
	if err != nil {
		t.Fatalf("scheduler.New: %v", err)
	}

	// Phase A: Drain queued imports and session segmentation.
	for tick := 0; tick < 20; tick++ {
		out, err := sched.RunOnce(ctx)
		if err != nil {
			t.Fatalf("RunOnce(import) tick %d: %v", tick, err)
		}
		if out.Progress.Completed == 0 && !out.Progress.Retryable {
			break
		}
	}

	// Cross idle_after threshold (300s) so Synthesis + Embedding backfill drain all digests & SQ8 vectors.
	clk.Advance(6 * time.Minute)
	for tick := 0; tick < 24; tick++ {
		out, err := sched.RunOnce(ctx)
		if err != nil {
			t.Fatalf("RunOnce(synthesis) tick %d: %v", tick, err)
		}
		if out.Progress.Completed == 0 && !out.Progress.Retryable {
			break
		}
	}

	// -------------------------------------------------------------------------
	// CRITERION 1: SessionEpisodes timeline + strict 1:1 session_id isolation
	// -------------------------------------------------------------------------
	var epsA, epsB, epsRev *store.SessionEpisodesPage
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var rErr error
		if epsA, rErr = rx.ListSessionEpisodes(store.SessionEpisodesQuery{SessionID: sessionA, Descending: false, Limit: 20}); rErr != nil {
			return rErr
		}
		if epsB, rErr = rx.ListSessionEpisodes(store.SessionEpisodesQuery{SessionID: sessionB, Descending: false, Limit: 20}); rErr != nil {
			return rErr
		}
		epsRev, rErr = rx.ListSessionEpisodes(store.SessionEpisodesQuery{SessionID: sessionRevoked, Descending: false, Limit: 20})
		return rErr
	}); err != nil {
		t.Fatalf("ListSessionEpisodes: %v", err)
	}

	if len(epsA.Items) != 4 {
		t.Fatalf("Criterion 1: sessionA must auto-segment into 4 episodes, got %d (boundary=%d synth=%d embed=%d)",
			len(epsA.Items), boundaryCalls.Load(), synthesisCalls.Load(), embedCalls.Load())
	}
	if len(epsB.Items) != 1 {
		t.Fatalf("Criterion 1: sessionB must have 1 episode, got %d", len(epsB.Items))
	}
	if len(epsRev.Items) != 0 {
		t.Fatalf("Criterion 1 & 6: revoked session must have 0 episodes, got %d", len(epsRev.Items))
	}

	tasksA := make(map[string]struct{})
	streamsA := make(map[string]struct{})
	for i, card := range epsA.Items {
		if len(card.Digests) == 0 {
			t.Fatalf("Criterion 1: sessionA episode %d missing SemanticDigest", i)
		}
		tasksA[card.Episode.TaskID] = struct{}{}
		streamsA[card.Episode.WorkstreamID] = struct{}{}
	}
	tasksB := make(map[string]struct{})
	streamsB := make(map[string]struct{})
	for _, card := range epsB.Items {
		tasksB[card.Episode.TaskID] = struct{}{}
		streamsB[card.Episode.WorkstreamID] = struct{}{}
	}
	if len(tasksA) != 1 || len(streamsA) != 1 || len(tasksB) != 1 || len(streamsB) != 1 {
		t.Fatalf("Criterion 1: expected 1:1 Task/Workstream per session, A=(%d,%d) B=(%d,%d)",
			len(tasksA), len(streamsA), len(tasksB), len(streamsB))
	}
	for tid := range tasksA {
		if _, overlap := tasksB[tid]; overlap {
			t.Fatalf("Criterion 1: sessionA and sessionB must have strictly isolated Task IDs (shared %s)", tid)
		}
	}
	for wid := range streamsA {
		if _, overlap := streamsB[wid]; overlap {
			t.Fatalf("Criterion 1: sessionA and sessionB must have strictly isolated Workstream IDs (shared %s)", wid)
		}
	}

	// -------------------------------------------------------------------------
	// CRITERION 3 (4 KiB tail preservation) & CRITERION 4 (non-comparable honesty)
	// -------------------------------------------------------------------------
	if !tailPreservedInSynthesis.Load() {
		t.Fatalf("Criterion 3: head+tail truncation must preserve >6 KiB OOM tail marker %q in synthesis input", oomTailMarker)
	}
	var ep3Digest, ep4Digest model.SemanticDigest
	var ep4RawJSON string
	var foundEp3, foundEp4 bool
	for _, card := range epsA.Items {
		var epObj model.WorkEpisode
		if err := json.Unmarshal([]byte(card.Episode.PayloadJSON), &epObj); err != nil {
			t.Fatalf("unmarshal episode: %v", err)
		}
		switch epObj.PhaseContract.PhaseLabel {
		case "autoresearch-exp1-oom":
			if err := json.Unmarshal([]byte(card.Digests[0].PayloadJSON), &ep3Digest); err != nil {
				t.Fatalf("unmarshal ep3 digest: %v", err)
			}
			foundEp3 = true
		case "autoresearch-exp2-eval":
			if err := json.Unmarshal([]byte(card.Digests[0].PayloadJSON), &ep4Digest); err != nil {
				t.Fatalf("unmarshal ep4 digest: %v", err)
			}
			ep4RawJSON = card.Digests[0].PayloadJSON
			foundEp4 = true
		}
	}
	if !foundEp3 || !foundEp4 {
		t.Fatalf("missing expected labeled episodes in sessionA (foundEp3=%v foundEp4=%v)", foundEp3, foundEp4)
	}
	hasOOMFailed := false
	for _, fr := range ep3Digest.Application.FailedRoutes {
		if strings.Contains(fr.Value, "scoreless CUDA out of memory") {
			hasOOMFailed = true
		}
	}
	if !hasOOMFailed {
		t.Fatalf("Criterion 3: ep3 must distinguish scoreless OOM crash in failed_routes: %+v", ep3Digest.Application.FailedRoutes)
	}
	hasMeasuredDegrade := false
	for _, od := range ep3Digest.Application.OutcomeDelta {
		if strings.Contains(od.Value, "measured degradation") && strings.Contains(od.Value, "1.265") {
			hasMeasuredDegrade = true
		}
	}
	if !hasMeasuredDegrade {
		t.Fatalf("Criterion 3: ep3 must distinguish measured degradation 1.265: %+v", ep3Digest.Application.OutcomeDelta)
	}
	hasNonComparable := false
	for _, om := range ep4Digest.Application.Omissions {
		if om.Category == "non_comparable_baseline" && strings.Contains(om.Reason, "eval_v2") {
			hasNonComparable = true
		}
	}
	if !hasNonComparable {
		t.Fatalf("Criterion 4: ep4 must honestly disclose non-comparable eval_v2 protocol shift: omissions=%+v digest=%s", ep4Digest.Application.Omissions, ep4RawJSON)
	}
	if strings.Contains(ep4RawJSON, "%") {
		t.Fatalf("Criterion 4: ep4 must not fabricate percentage improvements across non-comparable baselines: %s", ep4RawJSON)
	}

	// -------------------------------------------------------------------------
	// CRITERION 2 & CRITERION 5: Cross-session & cross-lingual Fast + Deep recall
	// -------------------------------------------------------------------------
	bindings, err := mcpsvc.NewBindingAuthority(devKey, mcpsvc.WithBindingClock(clk.Now))
	if err != nil {
		t.Fatal(err)
	}
	mcpSvc, err := mcpsvc.NewActionService(mcpsvc.ServiceConfig{
		Store:           st,
		Bindings:        bindings,
		Config:          &cfg,
		ConfigHash:      effCfg.Hash(),
		DeviceKey:       devKey,
		ReadAuthority:   readAuth,
		SemanticClient:  semClient,
		EmbeddingClient: embClient,
		RerankClient:    rerankClient,
		QuotaLedger:     quota,
		Clock:           clk.Now,
	})
	if err != nil {
		t.Fatalf("NewActionService: %v", err)
	}

	// Fast cross-lingual query ("显存爆了") -> recalls English CUDA OOM digest!
	fastOOM, err := mcpSvc.Handle(ctx, mcpsvc.McpRequest{
		ConnectionID: "conn-session-b",
		RequestID:    model.NewRequestID(),
		Action:       model.McpActionSearch,
		Workspace:    repoID.String(),
		Input:        "显存爆了",
		ClientCwd:    workspaceDir,
	})
	if err != nil {
		t.Fatalf("Fast cross-lingual search: %v", err)
	}
	if fastOOM.Envelope.Status != ipc.McpStatusOk && fastOOM.Envelope.Status != ipc.McpStatusPartial {
		t.Fatalf("unexpected fast OOM status: %+v", fastOOM.Envelope)
	}
	fastJoined := strings.Join(collectEnvelopeTexts(fastOOM.Envelope), "\n")
	if !strings.Contains(fastJoined, "CUDA out of memory") && !strings.Contains(fastJoined, "OOM") {
		t.Fatalf("Criterion 5: cross-lingual Fast search must recall CUDA OOM digest, got:\n%s", fastJoined)
	}

	// Deep cross-session query ("上次那个死锁怎么修的; filter mode=deep") -> LLM rewrite + Round-2 + post-gate Rerank!
	rewriteBefore := deepRewriteCalls.Load()
	deepDeadlock, err := mcpSvc.Handle(ctx, mcpsvc.McpRequest{
		ConnectionID: "conn-session-b",
		RequestID:    model.NewRequestID(),
		Action:       model.McpActionSearch,
		Workspace:    repoID.String(),
		Input:        "上次那个死锁怎么修的; filter mode=deep",
		ClientCwd:    workspaceDir,
	})
	if err != nil {
		t.Fatalf("Deep search: %v", err)
	}
	if deepRewriteCalls.Load() <= rewriteBefore {
		t.Fatalf("Criterion 5: deep mode must invoke LLM sufficiency/rewrite step")
	}
	if rerankCalls.Load() == 0 {
		t.Fatalf("Criterion 5: post-gate rerank must run on authorized candidates")
	}
	// Hydrate recalled refs via MCP `get` (Input: ref) to inspect full semantic digest details (Criterion 2 & 5).
	collectWithGet := func(env *ipc.McpResultEnvelope) string {
		t.Helper()
		parts := collectEnvelopeTexts(env)
		seen := make(map[string]struct{})
		var refs []string
		for _, it := range append(append([]ipc.McpItem(nil), env.Items.Evidence...), env.Items.NormativeConstraints...) {
			if it.ObjectRef != nil && *it.ObjectRef != "" {
				if _, ok := seen[*it.ObjectRef]; !ok {
					seen[*it.ObjectRef] = struct{}{}
					refs = append(refs, *it.ObjectRef)
				}
			}
		}
		for _, ref := range refs {
			got, gErr := mcpSvc.Handle(ctx, mcpsvc.McpRequest{
				ConnectionID: "conn-session-b",
				RequestID:    model.NewRequestID(),
				Action:       model.McpActionGet,
				Workspace:    repoID.String(),
				Input:        ref,
				ClientCwd:    workspaceDir,
			})
			if gErr != nil {
				t.Fatalf("MCP get(%s): %v", ref, gErr)
			}
			parts = append(parts, collectEnvelopeTexts(got.Envelope)...)
		}
		return strings.ToLower(strings.Join(parts, "\n"))
	}
	deepJoined := collectWithGet(deepDeadlock.Envelope)
	if !strings.Contains(deepJoined, "canonical lock ordering") || !strings.Contains(deepJoined, "verified-passing") {
		t.Fatalf("Criterion 2 & 5: deep search must recall verified-passing canonical lock ordering fix (env=%+v):\n%s", deepDeadlock.Envelope, deepJoined)
	}
	if !strings.Contains(deepJoined, "written-untested") {
		t.Fatalf("Criterion 2: deep search must preserve written-untested distinction for bench_helper.py:\n%s", deepJoined)
	}
	if !strings.Contains(deepJoined, "reverted") || !strings.Contains(deepJoined, "lock-free queue") {
		t.Fatalf("Criterion 2 & 5: deep search must recall reverted lock-free queue failed route:\n%s", deepJoined)
	}

	// -------------------------------------------------------------------------
	// CRITERION 6A: Silent FTS5 fallback when LLM + Embedding + Rerank return 500
	// -------------------------------------------------------------------------
	failAll.Store(true)
	fallbackDeep, err := mcpSvc.Handle(ctx, mcpsvc.McpRequest{
		ConnectionID: "conn-session-b",
		RequestID:    model.NewRequestID(),
		Action:       model.McpActionSearch,
		Workspace:    repoID.String(),
		Input:        "canonical lock ordering; filter mode=deep",
		ClientCwd:    workspaceDir,
	})
	if err != nil {
		t.Fatalf("Fallback deep search: %v", err)
	}
	if !strings.Contains(collectWithGet(fallbackDeep.Envelope), "canonical lock ordering") {
		t.Fatalf("Criterion 6A: deep mode must silently fall back to FTS5 on HTTP 500: %+v", fallbackDeep.Envelope)
	}

	// -------------------------------------------------------------------------
	// CRITERION 6B: Repository hard-purge leaves ZERO residual in SQLite, FTS5 & SQ8 vectors (live + reopened)
	// -------------------------------------------------------------------------
	var repoDocIDs []string
	var vecHashesBefore map[string]string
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
		if err := stmt.Err(); err != nil {
			return err
		}
		vecHashesBefore, err = rx.ExistingVectorHashes(cfg.Embedding.Model, testVecDims, repoDocIDs)
		return err
	}); err != nil {
		t.Fatalf("inspect pre-purge docs/vectors: %v", err)
	}
	if len(repoDocIDs) == 0 || len(vecHashesBefore) == 0 {
		t.Fatalf("Criterion 6B: expected backfilled search_docs (%d) and SQ8 vectors (%d) before purge",
			len(repoDocIDs), len(vecHashesBefore))
	}

	opsSvc, err := governance.NewOpsService(st, governance.OpsServiceOptions{
		Config:        effCfg,
		ReadAuthority: readAuth,
		Clock:         clk.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	preview, err := opsSvc.PurgePreview(ctx, repoID, 1)
	if err != nil {
		t.Fatalf("PurgePreview: %v", err)
	}
	if _, err := opsSvc.PurgeRepository(ctx, governance.PurgeRepositoryRequest{
		RepositoryID:               repoID,
		RepositoryConfirmation:     repoID.String(),
		ExpectedRepositoryRevision: 1,
		ExpectedDeletionGeneration: preview.Preview.DeletionGeneration,
		ExpectedFrontier:           preview.Frontier,
		RequestID:                  model.NewRequestID(),
	}); err != nil {
		t.Fatalf("PurgeRepository: %v", err)
	}

	// Verify ZERO live SQLite search_docs, FTS5, and SQ8 vector residuals.
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		purged, err := rx.IsRepositoryPurged(repoID.String())
		if err != nil || !purged {
			t.Fatalf("expected scope_purges tombstone for %s (purged=%v err=%v)", repoID, purged, err)
		}
		hashesAfter, err := rx.ExistingVectorHashes(cfg.Embedding.Model, testVecDims, repoDocIDs)
		if err != nil {
			return err
		}
		if len(hashesAfter) != 0 {
			t.Fatalf("Criterion 6B: live SQ8 vectors must retain 0 purged entries, got %v", hashesAfter)
		}
		hits, err := rx.SearchVectors(ctx, cfg.Embedding.Model, unitVec(testVecDims, 0), vector.ScopeFilter{}, 16)
		if err != nil {
			return err
		}
		for _, hit := range hits {
			if slices.Contains(repoDocIDs, hit.DocID) {
				t.Fatalf("Criterion 6B: live vector search returned purged doc %s", hit.DocID)
			}
		}
		docsCount, ftsCount, ok, err := rx.CheckFTSParity()
		if err != nil || !ok {
			t.Fatalf("FTS5 parity failed after purge: docs=%d fts=%d ok=%v err=%v", docsCount, ftsCount, ok, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("post-purge live verify: %v", err)
	}

	// Close and reopen store from disk to verify ZERO residual vectors persist on disk!
	if err := st.Close(); err != nil {
		t.Fatalf("close store before offline check: %v", err)
	}
	reopenedVec := vector.NewIndex(vector.WithClock(clk.Now))
	reopened, err := store.Open(env.DataDir, store.WithVectorIndex(reopenedVec), store.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer reopened.Close()
	if err := reopened.WithReadTx(ctx, func(rx *store.ReadTx) error {
		hits, err := rx.SearchVectors(ctx, cfg.Embedding.Model, unitVec(testVecDims, 0), vector.ScopeFilter{}, 16)
		if err != nil {
			return err
		}
		for _, hit := range hits {
			if slices.Contains(repoDocIDs, hit.DocID) {
				t.Fatalf("Criterion 6B: reopened SQ8 vector index leaked purged doc %s", hit.DocID)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("reopened vector check: %v", err)
	}
}
