package search_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"

	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/memory/forgetting"
	"evertrace/memory/llm"
	"evertrace/memory/procedure"
	"evertrace/memory/search"
	"evertrace/storage/store"
	"evertrace/tests/memtest"
)

type realForgettingVitality struct{ eng *forgetting.Engine }

func (v *realForgettingVitality) RecordWeakHits(ctx context.Context, kind string, ids []string, nowUS int64) error {
	return v.eng.RecordWeakHits(ctx, kind, ids, nowUS)
}
func (v *realForgettingVitality) RecordStrongUse(ctx context.Context, kind, id string, wakeDormant bool, nowUS int64) error {
	return v.eng.RecordStrongUse(ctx, kind, id, wakeDormant, nowUS)
}

func newRealVitality(t *testing.T, st *store.Store) *realForgettingVitality {
	t.Helper()
	eng, err := forgetting.New(st)
	if err != nil {
		t.Fatalf("forgetting.New: %v", err)
	}
	return &realForgettingVitality{eng: eng}
}

func markVitalityDormant(ctx context.Context, st *store.Store, kind, id string, atUS int64) error {
	return st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertMemoryVitality(store.MemoryVitality{
			ObjectKind: kind, ObjectID: id, State: "dormant",
			DormantAtUS: &atUS, DormantReason: memtest.StrPtr("idle_expired"), FadeMultiplierBPS: 10_000, UpdatedAtUS: atUS,
		})
	})
}

func forgetPhaseAtom(ctx context.Context, st *store.Store, atomID, revID, text, repoStr string, atUS int64) error {
	guards, err := model.DeriveObjectDeletionGuards(
		model.ObjectDeletionTarget{Kind: model.ProposalTargetAtom, AtomID: model.AtomID(atomID)},
		"fact", []string{text}, repoStr, nil,
	)
	if err != nil {
		return err
	}
	_, err = st.ForgetObject(ctx, store.ForgetObjectRequest{
		TargetKind: "atom", TargetID: atomID, Guards: guards, ExactRevisionIDs: []string{revID}, RecordedAtUS: atUS,
	})
	return err
}

func seedPhaseAtom(t *testing.T, st *store.Store, repoID model.RepositoryID, subject, text string, ts int64) (atomID, revID string) {
	t.Helper()
	aid, rid := model.NewAtomID(), model.NewRevisionID()
	memtest.SeedAtomWithSearchDoc(t, st, aid, rid, "repository", &repoID, subject, text, ts)
	return aid.String(), rid.String()
}

func startHookRerankServer(t *testing.T, onFirstCall func() error) (*llm.HTTPRerankClient, config.RerankConfig, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Documents []string `json:"documents"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if calls.Add(1) == 1 && onFirstCall != nil {
			errCh := make(chan error, 1)
			go func() { errCh <- onFirstCall() }()
			if err := <-errCh; err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		}
		results := make([]map[string]any, len(body.Documents))
		for i := range body.Documents {
			results[i] = map[string]any{"index": i, "relevance_score": float32(len(body.Documents) - i)}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	t.Cleanup(srv.Close)

	rcfg := config.RerankConfig{
		Enabled: true, BaseURL: memtest.MustBaseURL(t, srv.URL), Model: "test-rerank", TopN: 8, Timeout: memtest.MustDurationSec(t, 2),
	}
	client, err := llm.NewRerankClient(rcfg)
	if err != nil {
		t.Fatalf("NewRerankClient: %v", err)
	}
	return client, rcfg, &calls
}

type hookSemanticClient struct {
	llm.SemanticClient
	rewritten []string
	onEval    func(ctx context.Context) error
	calls     atomic.Int32
}

func (c *hookSemanticClient) EvaluateDeepSearch(
	ctx context.Context, _ llm.DeepSearchRewriteInput, _ uint64, admit llm.AdmissionFunc,
) (llm.DeepSearchRewriteDecision, llm.Usage, error) {
	c.calls.Add(1)
	if admit != nil {
		if err := admit(ctx); err != nil {
			return llm.DeepSearchRewriteDecision{}, llm.Usage{}, err
		}
	}
	if c.onEval != nil {
		if err := c.onEval(ctx); err != nil {
			return llm.DeepSearchRewriteDecision{}, llm.Usage{}, err
		}
	}
	return llm.DeepSearchRewriteDecision{
		Sufficient: len(c.rewritten) == 0, RewrittenQueries: slices.Clone(c.rewritten),
	}, llm.Usage{Calls: 1, InputTokens: 10, OutputTokens: 10}, nil
}

type hookEmbeddingClient struct {
	modelName string
	dims      uint32
	onEmbed   func(ctx context.Context) error
	calls     atomic.Int32
}

func (c *hookEmbeddingClient) EmbedBatch(ctx context.Context, texts []string) ([][]float32, error) {
	c.calls.Add(1)
	if c.onEmbed != nil {
		if err := c.onEmbed(ctx); err != nil {
			return nil, err
		}
	}
	out := make([][]float32, len(texts))
	for i := range texts {
		out[i] = memtest.UnitVec(int(c.dims), 0)
	}
	return out, nil
}
func (c *hookEmbeddingClient) Model() string      { return c.modelName }
func (c *hookEmbeddingClient) Dimensions() uint32 { return c.dims }
func (c *hookEmbeddingClient) BatchSize() uint16  { return 8 }

func assertDormantUntouched(t *testing.T, ctx context.Context, st *store.Store, kind string, ids ...string) {
	t.Helper()
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		for _, id := range ids {
			mv, err := rx.GetMemoryVitality(kind, id)
			if err != nil {
				return err
			}
			if mv.State != "dormant" || mv.WeakStreak != 0 || mv.LastWeakHitAtUS != 0 {
				t.Fatalf("dormant %s %s received weak hit or mutated: %+v", kind, id, mv)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("verify memory_vitality: %v", err)
	}
}

func TestSearchPhase1To3DormancyAndSuppressionTOCTOU(t *testing.T) {
	ctx := context.Background()
	st := memtest.OpenStore(t, filepath.Join(t.TempDir(), "evertrace.sqlite"))
	repoID := model.NewRepositoryID()
	repoStr := repoID.String()
	memtest.SeedRepository(t, st, repoID, "/tmp/"+repoStr, 1, 1_000)

	keepAtomID, _ := seedPhaseAtom(t, st, repoID, "p13-keep", "r3_dormant_toctou_canary active keep", 10_000)
	dormantAtomID, _ := seedPhaseAtom(t, st, repoID, "p13-dormant", "r3_dormant_toctou_canary turns dormant", 10_001)
	suppressAtomID, suppressRevID := seedPhaseAtom(t, st, repoID, "p13-suppress", "r3_dormant_toctou_canary turns suppressed", 10_002)

	var mutatedOnce atomic.Bool
	embedClient := &hookEmbeddingClient{
		modelName: "test-embed", dims: 4,
		onEmbed: func(callCtx context.Context) error {
			if !mutatedOnce.CompareAndSwap(false, true) {
				return nil
			}
			if err := markVitalityDormant(callCtx, st, "atom", dormantAtomID, 20_000); err != nil {
				return err
			}
			return forgetPhaseAtom(callCtx, st, suppressAtomID, suppressRevID, "r3_dormant_toctou_canary turns suppressed", repoStr, 20_000)
		},
	}

	cfg := config.DefaultConfig()
	cfg.Search.FastCandidateLimit = 10
	cfg.Embedding = config.EmbeddingConfig{Enabled: true, Model: "test-embed", Dimensions: 4, Timeout: memtest.MustDurationSec(t, 2)}
	svc := &search.Service{Store: st, Config: &cfg, EmbeddingClient: embedClient, VitalityRecorder: newRealVitality(t, st)}

	res, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: "r3_dormant_toctou_canary",
	})
	if err != nil || !mutatedOnce.Load() || res.Status != search.StatusOk || len(res.Items) != 1 || res.Items[0].ObjectRef != keepAtomID {
		t.Fatalf("expected only keepAtomID (%s), got res=%+v mutated=%v err=%v", keepAtomID, res, mutatedOnce.Load(), err)
	}
	assertDormantUntouched(t, ctx, st, "atom", dormantAtomID)
}

func TestSearchPhase4DeepRound2DormantAndSuppressedTOCTOU(t *testing.T) {
	ctx := context.Background()
	st := memtest.OpenStore(t, filepath.Join(t.TempDir(), "evertrace.sqlite"))
	repoID := model.NewRepositoryID()
	repoStr := repoID.String()
	memtest.SeedRepository(t, st, repoID, "/tmp/"+repoStr, 1, 1_000)

	keepR1ID, _ := seedPhaseAtom(t, st, repoID, "r4-r1-keep", "r4_deep_r2_dorm_r1 active survivor", 10_000)
	r1TurnDormantID, _ := seedPhaseAtom(t, st, repoID, "r4-r1-dorm", "r4_deep_r2_dorm_r1 becomes dormant in phase 4", 10_001)
	r2TurnDormantID, _ := seedPhaseAtom(t, st, repoID, "r4-r2-dorm", "r4_deep_r2_rewrite_target becomes dormant in phase 4", 10_002)
	r2TurnSuppID, r2TurnSuppRev := seedPhaseAtom(t, st, repoID, "r4-r2-supp", "r4_deep_r2_rewrite_target becomes suppressed in phase 4", 10_003)

	var mutated atomic.Bool
	semClient := &hookSemanticClient{
		rewritten: []string{"r4_deep_r2_rewrite_target"},
		onEval: func(callCtx context.Context) error {
			if !mutated.CompareAndSwap(false, true) {
				return nil
			}
			for _, id := range []string{r1TurnDormantID, r2TurnDormantID} {
				if err := markVitalityDormant(callCtx, st, "atom", id, 20_000); err != nil {
					return err
				}
			}
			return forgetPhaseAtom(callCtx, st, r2TurnSuppID, r2TurnSuppRev,
				"r4_deep_r2_rewrite_target becomes suppressed in phase 4", repoStr, 20_000)
		},
	}

	cfg := config.DefaultConfig()
	cfg.Search.DefaultMode, cfg.Search.DeepMaxRounds, cfg.Search.DeepCandidateLimit = config.SearchModeDeep, 2, 10
	cfg.Llm.Enabled, cfg.Llm.Model, cfg.Llm.Timeout = true, "test-semantic", memtest.MustDurationSec(t, 2)
	svc := &search.Service{Store: st, Config: &cfg, SemanticClient: semClient, VitalityRecorder: newRealVitality(t, st)}

	res, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: "r4_deep_r2_dorm_r1; filter mode=deep",
	})
	if err != nil || !mutated.Load() || res.Status != search.StatusOk || len(res.Items) != 1 || res.Items[0].ObjectRef != keepR1ID {
		t.Fatalf("expected only keepR1ID (%s), got res=%+v mutated=%v err=%v", keepR1ID, res, mutated.Load(), err)
	}
	assertDormantUntouched(t, ctx, st, "atom", r1TurnDormantID, r2TurnDormantID)
}

func TestSearchPhase6PostRerankDormantProcedureTOCTOU(t *testing.T) {
	ctx := context.Background()
	st := memtest.OpenStore(t, filepath.Join(t.TempDir(), "evertrace.sqlite"))
	repoID := model.NewRepositoryID()
	repoStr := repoID.String()
	memtest.SeedRepository(t, st, repoID, "/tmp/"+repoStr, 1, 1_000)

	procDormID, _, procDormRev, procDormJSON := makeScopeTestProcedure(model.RepositoryScope(repoID), "POST_RERANK_DORMANT_PROC", nil)
	procDelID, procDelRevID, procDelRev, procDelJSON := makeScopeTestProcedure(model.RepositoryScope(repoID), "POST_RERANK_DELETED_PROC", nil)
	keepAtomID, _ := seedPhaseAtom(t, st, repoID, "r4-p6-atom", "r4_p6_rerank_proc_canary surviving atom", 10_000)

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		seedScopeTestProcedure(t, tx, procDormRev, procDormJSON, "r4_p6_rerank_proc_canary turns dormant", 10_001)
		seedScopeTestProcedure(t, tx, procDelRev, procDelJSON, "r4_p6_rerank_proc_canary turns deleted", 10_002)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	router := &spyRealProcedureRouter{procSvc: procedure.NewService(st, procedure.WithIncludeProbationary(true))}
	rrClient, rcfg, rrCalls := startHookRerankServer(t, func() error {
		if err := markVitalityDormant(ctx, st, "procedure", procDormID.String(), 20_000); err != nil {
			return err
		}
		guards, err := model.DeriveObjectDeletionGuards(
			model.ObjectDeletionTarget{Kind: model.ProposalTargetProcedure, ProcedureID: procDelID},
			"workflow", []string{procDelRev.Draft.Title, procDelRev.Draft.Summary}, repoStr, nil,
		)
		if err != nil {
			return err
		}
		_, err = st.ForgetObject(ctx, store.ForgetObjectRequest{
			TargetKind: "procedure", TargetID: procDelID.String(), Guards: guards,
			ExactRevisionIDs: []string{procDelRevID.String()}, RecordedAtUS: 20_000,
		})
		return err
	})

	cfg := config.DefaultConfig()
	cfg.Search.FastCandidateLimit, cfg.Rerank = 10, rcfg
	svc := &search.Service{
		Store: st, Config: &cfg, RerankClient: rrClient, VitalityRecorder: newRealVitality(t, st), ProcedureRouter: router,
	}

	res, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: "r4_p6_rerank_proc_canary",
	})
	if err != nil || rrCalls.Load() != 1 || res.Status != search.StatusOk || len(res.Items) != 1 || res.Items[0].ObjectRef != keepAtomID {
		t.Fatalf("post-rerank proc TOCTOU mismatch: res=%+v calls=%d err=%v", res, rrCalls.Load(), err)
	}
	assertDormantUntouched(t, ctx, st, "procedure", procDormID.String())
}
