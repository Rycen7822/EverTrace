package search_test

import (
	"context"
	"slices"
	"sync/atomic"
	"testing"

	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/memory/llm"
	"evertrace/memory/procedure"
	"evertrace/memory/search"
	"evertrace/storage/store"
)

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

func newEnabledDeepConfig(t *testing.T) config.Config {
	t.Helper()
	timeout, err := config.ParseDuration("2s")
	if err != nil {
		t.Fatalf("ParseDuration: %v", err)
	}
	cfg := config.DefaultConfig()
	cfg.Search.DefaultMode, cfg.Search.DeepMaxRounds, cfg.Search.DeepCandidateLimit = config.SearchModeDeep, 2, 10
	cfg.Llm.Enabled, cfg.Llm.Model, cfg.Llm.Timeout = true, "test-semantic", timeout
	return cfg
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
		vec := make([]float32, c.dims)
		if c.dims > 0 {
			vec[0] = 1
		}
		out[i] = vec
	}
	return out, nil
}
func (c *hookEmbeddingClient) Model() string      { return c.modelName }
func (c *hookEmbeddingClient) Dimensions() uint32 { return c.dims }
func (c *hookEmbeddingClient) BatchSize() uint16  { return 8 }

func newEnabledEmbedConfig(t *testing.T) config.EmbeddingConfig {
	t.Helper()
	timeout, err := config.ParseDuration("2s")
	if err != nil {
		t.Fatalf("ParseDuration: %v", err)
	}
	return config.EmbeddingConfig{Enabled: true, Model: "test-embed", Dimensions: 4, Timeout: timeout}
}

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

func TestSearchPhase1To3CursorFrontierTOCTOU(t *testing.T) {
	ctx, st := context.Background(), openCursorTestStore(t)
	repoStr := model.NewRepositoryID().String()
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		upsertCursorRepo(t, tx, repoStr, 1, false, 1_000)
		seedCursorTestAtom(t, tx, repoStr, "p13-1", "r3_phase13_cursor_canary alpha", 10_000)
		seedCursorTestAtom(t, tx, repoStr, "p13-2", "r3_phase13_cursor_canary beta", 10_001)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var armInsert atomic.Bool
	embedClient := &hookEmbeddingClient{
		modelName: "test-embed", dims: 4,
		onEmbed: func(callCtx context.Context) error {
			if !armInsert.CompareAndSwap(true, false) {
				return nil
			}
			return st.WithWriteTx(callCtx, func(tx *store.Tx) error {
				seedCursorTestAtom(t, tx, repoStr, "p13-concurrent",
					"r3_phase13_cursor_canary r3_phase13_cursor_canary concurrent write", 10_002)
				return nil
			})
		},
	}

	cfg := config.DefaultConfig()
	cfg.Search.FastCandidateLimit, cfg.Embedding = 10, newEnabledEmbedConfig(t)
	svc := &search.Service{Store: st, Config: &cfg, EmbeddingClient: embedClient, VitalityRecorder: newRealVitality(t, st)}

	p1, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: "r3_phase13_cursor_canary", PageSize: 1,
	})
	if err != nil || p1.Status != search.StatusOk || len(p1.Items) != 1 || len(p1.NextCursor) != 56 {
		t.Fatalf("page 1 invalid: %+v err=%v", p1, err)
	}

	armInsert.Store(true)
	seqBeforeP2 := readMetaSeq(t, st)
	p2, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: "r3_phase13_cursor_canary", PageSize: 1, Cursor: p1.NextCursor,
	})
	if err != nil || embedClient.calls.Load() != 2 || p2.Status != search.StatusInvalidInput || len(p2.Items) != 0 ||
		!slices.Contains(p2.Warnings, "invalid_search_cursor") || readMetaSeq(t, st) != seqBeforeP2+1 {
		t.Fatalf("page 2 TOCTOU mismatch: p2=%+v calls=%d seqAfter=%d err=%v", p2, embedClient.calls.Load(), readMetaSeq(t, st), err)
	}
}

func TestSearchPhase8WatermarkGuardsTasksAndBindings(t *testing.T) {
	for _, table := range []string{"work_bindings", "tasks"} {
		t.Run(table, func(t *testing.T) {
			ctx, st := context.Background(), openCursorTestStore(t)
			repo0, repoDis := model.NewRepositoryID().String(), model.NewRepositoryID().String()
			taskID, wsID := model.NewTaskID().String(), model.NewWorkstreamID().String()

			if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
				upsertCursorRepo(t, tx, repo0, 1, false, 1_000)
				upsertCursorRepo(t, tx, repoDis, 1, true, 1_000)
				if err := tx.UpsertTask(store.Task{
					RevisionID: model.NewRevisionID().String(), TaskID: taskID, IsCurrent: true, Lifecycle: "active",
					CanonicalGoal: "watermark closure task", CreatedAtUS: 1_000, OccurredAtUS: 1_000, IngestedAtUS: 1_000, PayloadJSON: `{}`,
				}); err != nil {
					return err
				}
				taskAtomID, taskRevID := model.NewAtomID().String(), model.NewRevisionID().String()
				kind, currentness, lifecycle := "atom_revision", "current", "active"
				trust, completeness, authority := string(model.ContentTrustUserStatement), "complete", string(model.AuthorityUserExplicit)
				taskText := "r3_wm_closure_canary r3_wm_closure_canary task item"
				if err := tx.UpsertAtom(store.Atom{
					RevisionID: taskRevID, AtomID: taskAtomID, IsCurrent: true, Kind: string(model.AtomKindClaim),
					ScopeKind: string(model.ScopeTask), TaskID: &taskID, LifecycleStatus: string(model.AtomLifecycleActive),
					EpistemicStatus: string(model.EpistemicUnverified), Authority: authority, Subject: "wm-task", Predicate: "notes",
					Text: taskText, CreatedAtUS: 10_000, OccurredAtUS: 10_000, IngestedAtUS: 10_000, PayloadJSON: `{}`,
				}); err != nil {
					return err
				}
				if _, err := tx.UpsertSearchDoc(store.SearchDoc{
					DocID: taskRevID, RowVariant: "object", CandidateID: &taskRevID, ObjectKind: &kind, Currentness: &currentness,
					SourceRef: &taskAtomID, TaskID: &taskID, ContentTrust: &trust, CaptureCompleteness: &completeness,
					Authority: &authority, Lifecycle: &lifecycle, InstructionAuthority: string(model.InstructionAuthorityNone),
					Text: taskText, EventTimeUS: 10_000, RecordedAtUS: 10_000,
				}); err != nil {
					return err
				}
				seedCursorTestAtom(t, tx, repo0, "wm-repo0", "r3_wm_closure_canary repo0 item", 10_001)
				return nil
			}); err != nil {
				t.Fatal(err)
			}

			rrClient, rcfg, rrCalls := startHookRerankServer(t, func() error {
				return st.WithWriteTx(ctx, func(tx *store.Tx) error {
					if table == "work_bindings" {
						recID := model.NewWorkBindingRevisionID().String()
						return tx.UpsertWorkBinding(store.WorkBinding{
							RecordID: recID, RecordKind: "work_binding", ObjectID: model.NewOperationID().String(),
							RevisionID: recID, Generation: 1, IsCurrent: true, PrimaryTaskID: &taskID,
							PrimaryWorkstreamID: &wsID, RepositoryID: &repoDis, ResolutionState: "resolved",
							RecordedAtUS: 20_000, PayloadJSON: `{}`,
						})
					}
					return tx.UpsertTask(store.Task{
						RevisionID: model.NewRevisionID().String(), TaskID: taskID, IsCurrent: true, Lifecycle: "active",
						CanonicalGoal: "watermark closure task updated", CreatedAtUS: 1_000, OccurredAtUS: 20_000, IngestedAtUS: 20_000,
						PayloadJSON: `{"scope_memberships":[{"repository_instance_id":"` + repoDis + `"}]}`,
					})
				})
			})

			cfg := config.DefaultConfig()
			cfg.Search.FastCandidateLimit, cfg.Rerank = 10, rcfg
			svc := &search.Service{Store: st, Config: &cfg, RerankClient: rrClient, VitalityRecorder: newRealVitality(t, st)}

			seqBeforeP1 := readMetaSeq(t, st)
			p1, err := svc.Search(ctx, search.SearchRequest{
				RequestID: model.NewRequestID().String(), Workspace: "@active", Input: "r3_wm_closure_canary", PageSize: 1,
			})
			seqAfterP1 := readMetaSeq(t, st)
			if err != nil || rrCalls.Load() != 1 || seqAfterP1 < seqBeforeP1+2 || p1.Status != search.StatusOk ||
				len(p1.Items) != 1 || len(p1.NextCursor) != 56 || p1.Frontier != seqBeforeP1 {
				t.Fatalf("%s page 1 mismatch: p1=%+v before=%d after=%d calls=%d err=%v",
					table, p1, seqBeforeP1, seqAfterP1, rrCalls.Load(), err)
			}
			if p2, err := svc.Search(ctx, search.SearchRequest{
				RequestID: model.NewRequestID().String(), Workspace: "@active", Input: "r3_wm_closure_canary", PageSize: 1, Cursor: p1.NextCursor,
			}); err != nil || p2.Status != search.StatusInvalidInput || len(p2.Items) != 0 ||
				!slices.Contains(p2.Warnings, "invalid_search_cursor") {
				t.Fatalf("%s: expected invalid_search_cursor on Page 2, got %+v err=%v", table, p2, err)
			}
		})
	}
}

func TestSearchPhase1To3DormancyAndSuppressionTOCTOU(t *testing.T) {
	t.Run("db_vitality", func(t *testing.T) {
		ctx, st := context.Background(), openCursorTestStore(t)
		repoStr := model.NewRepositoryID().String()
		var keepAtomID, dormantAtomID, suppressAtomID, suppressRevID string
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			upsertCursorRepo(t, tx, repoStr, 1, false, 1_000)
			keepAtomID, _ = seedCursorTestAtom(t, tx, repoStr, "p13-keep", "r3_dormant_toctou_canary active keep", 10_000)
			dormantAtomID, _ = seedCursorTestAtom(t, tx, repoStr, "p13-dormant", "r3_dormant_toctou_canary turns dormant", 10_001)
			suppressAtomID, suppressRevID = seedCursorTestAtom(t, tx, repoStr, "p13-suppress", "r3_dormant_toctou_canary turns suppressed", 10_002)
			return nil
		}); err != nil {
			t.Fatal(err)
		}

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
				return forgetCursorAtom(callCtx, st, suppressAtomID, suppressRevID, "r3_dormant_toctou_canary turns suppressed", repoStr, 20_000)
			},
		}

		cfg := config.DefaultConfig()
		cfg.Search.FastCandidateLimit, cfg.Embedding = 10, newEnabledEmbedConfig(t)
		svc := &search.Service{Store: st, Config: &cfg, EmbeddingClient: embedClient, VitalityRecorder: newRealVitality(t, st)}

		res, err := svc.Search(ctx, search.SearchRequest{
			RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: "r3_dormant_toctou_canary",
		})
		if err != nil || !mutatedOnce.Load() || res.Status != search.StatusOk || len(res.Items) != 1 || res.Items[0].ObjectRef != keepAtomID {
			t.Fatalf("expected only keepAtomID (%s), got res=%+v mutated=%v err=%v", keepAtomID, res, mutatedOnce.Load(), err)
		}
		assertDormantUntouched(t, ctx, st, "atom", dormantAtomID)
	})
}

func TestSearchPhase4DeepRound2DormantAndSuppressedTOCTOU(t *testing.T) {
	ctx, st := context.Background(), openCursorTestStore(t)
	repoStr := model.NewRepositoryID().String()
	var keepR1ID, r1TurnDormantID, r2TurnDormantID, r2TurnSuppID, r2TurnSuppRev string
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		upsertCursorRepo(t, tx, repoStr, 1, false, 1_000)
		keepR1ID, _ = seedCursorTestAtom(t, tx, repoStr, "r4-r1-keep", "r4_deep_r2_dorm_r1 active survivor", 10_000)
		r1TurnDormantID, _ = seedCursorTestAtom(t, tx, repoStr, "r4-r1-dorm", "r4_deep_r2_dorm_r1 becomes dormant in phase 4", 10_001)
		r2TurnDormantID, _ = seedCursorTestAtom(t, tx, repoStr, "r4-r2-dorm", "r4_deep_r2_rewrite_target becomes dormant in phase 4", 10_002)
		r2TurnSuppID, r2TurnSuppRev = seedCursorTestAtom(t, tx, repoStr, "r4-r2-supp", "r4_deep_r2_rewrite_target becomes suppressed in phase 4", 10_003)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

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
			return forgetCursorAtom(callCtx, st, r2TurnSuppID, r2TurnSuppRev,
				"r4_deep_r2_rewrite_target becomes suppressed in phase 4", repoStr, 20_000)
		},
	}

	cfg := newEnabledDeepConfig(t)
	svc := &search.Service{Store: st, Config: &cfg, SemanticClient: semClient, VitalityRecorder: newRealVitality(t, st)}

	res, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: "r4_deep_r2_dorm_r1; filter mode=deep",
	})
	if err != nil || !mutated.Load() || res.Status != search.StatusOk || len(res.Items) != 1 || res.Items[0].ObjectRef != keepR1ID {
		t.Fatalf("expected only keepR1ID (%s), got res=%+v mutated=%v err=%v", keepR1ID, res, mutated.Load(), err)
	}
	assertDormantUntouched(t, ctx, st, "atom", r1TurnDormantID, r2TurnDormantID)
}

func TestSearchPhase4DeepRound2StaleCursorFrontierTOCTOU(t *testing.T) {
	ctx, st := context.Background(), openCursorTestStore(t)
	repoStr := model.NewRepositoryID().String()
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		upsertCursorRepo(t, tx, repoStr, 1, false, 1_000)
		seedCursorTestAtom(t, tx, repoStr, "r4-cur-1", "r4_deep_cur_r1 first item", 10_000)
		seedCursorTestAtom(t, tx, repoStr, "r4-cur-2", "r4_deep_cur_r1 second item", 10_001)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var armPostFrontierInsert atomic.Bool
	semClient := &hookSemanticClient{
		rewritten: []string{"r4_deep_cur_post_frontier"},
		onEval: func(callCtx context.Context) error {
			if !armPostFrontierInsert.CompareAndSwap(true, false) {
				return nil
			}
			return st.WithWriteTx(callCtx, func(tx *store.Tx) error {
				seedCursorTestAtom(t, tx, repoStr, "r4-cur-post",
					"r4_deep_cur_post_frontier post frontier inserted during page 2 phase 4", 20_000)
				return nil
			})
		},
	}

	cfg := newEnabledDeepConfig(t)
	svc := &search.Service{Store: st, Config: &cfg, SemanticClient: semClient, VitalityRecorder: newRealVitality(t, st)}

	p1, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: "r4_deep_cur_r1; filter mode=deep", PageSize: 1,
	})
	if err != nil || p1.Status != search.StatusOk || len(p1.Items) != 1 || len(p1.NextCursor) != 56 {
		t.Fatalf("page 1 invalid: %+v err=%v", p1, err)
	}

	armPostFrontierInsert.Store(true)
	seqBeforeP2 := readMetaSeq(t, st)
	p2, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: "r4_deep_cur_r1; filter mode=deep", PageSize: 1, Cursor: p1.NextCursor,
	})
	if err != nil || semClient.calls.Load() != 2 || p2.Status != search.StatusInvalidInput || len(p2.Items) != 0 ||
		!slices.Contains(p2.Warnings, "invalid_search_cursor") || readMetaSeq(t, st) != seqBeforeP2+1 {
		t.Fatalf("Deep page 2 TOCTOU mismatch: p2=%+v calls=%d seqAfter=%d err=%v", p2, semClient.calls.Load(), readMetaSeq(t, st), err)
	}
}

func TestSearchPhase6PostRerankDormantProcedureTOCTOU(t *testing.T) {
	ctx, st := context.Background(), openCursorTestStore(t)
	repoID := model.NewRepositoryID()
	repoStr := repoID.String()
	procDormID, _, procDormRev, procDormJSON := makeScopeTestProcedure(model.RepositoryScope(repoID), "POST_RERANK_DORMANT_PROC", nil)
	procDelID, procDelRevID, procDelRev, procDelJSON := makeScopeTestProcedure(model.RepositoryScope(repoID), "POST_RERANK_DELETED_PROC", nil)

	var keepAtomID string
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		upsertCursorRepo(t, tx, repoStr, 1, false, 1_000)
		keepAtomID, _ = seedCursorTestAtom(t, tx, repoStr, "r4-p6-atom", "r4_p6_rerank_proc_canary surviving atom", 10_000)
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
