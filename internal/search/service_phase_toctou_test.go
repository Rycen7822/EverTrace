package search_test

import (
	"context"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"

	"evertrace/internal/config"
	"evertrace/internal/forgetting"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/procedure"
	"evertrace/internal/search"
	"evertrace/internal/store"
)

type hookSemanticClient struct {
	llm.SemanticClient
	rewritten []string
	onEval    func(ctx context.Context) error
	calls     atomic.Int32
}

func (c *hookSemanticClient) EvaluateDeepSearch(
	ctx context.Context,
	_ llm.DeepSearchRewriteInput,
	_ uint64,
	admit llm.AdmissionFunc,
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
		Sufficient:       len(c.rewritten) == 0,
		RewrittenQueries: slices.Clone(c.rewritten),
	}, llm.Usage{Calls: 1, InputTokens: 10, OutputTokens: 10}, nil
}

func newEnabledDeepConfig(t *testing.T) config.Config {
	t.Helper()
	timeout, err := config.ParseDuration("2s")
	if err != nil {
		t.Fatalf("ParseDuration: %v", err)
	}
	cfg := config.DefaultConfig()
	cfg.Search.DefaultMode = config.SearchModeDeep
	cfg.Search.DeepMaxRounds = 2
	cfg.Search.DeepCandidateLimit = 10
	cfg.Llm.Enabled = true
	cfg.Llm.Model = "test-semantic"
	cfg.Llm.Timeout = timeout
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
	return config.EmbeddingConfig{
		Enabled:    true,
		Model:      "test-embed",
		Dimensions: 4,
		Timeout:    timeout,
	}
}

// TestSearchPhase1To3CursorFrontierTOCTOU verifies R3-BUG-021 (#1066 Repro 1):
// if a concurrent writer commits and advances store_meta.seq_counter during
// Phase 2 (EmbedSearchQuery) between Phase 1 and Phase 3, Page 2 MUST abort in
// Phase 3 and return StatusInvalidInput with invalid_search_cursor rather than
// slicing against the mutated corpus.
func TestSearchPhase1To3CursorFrontierTOCTOU(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "evertrace.sqlite"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	repoStr := model.NewRepositoryID().String()
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repoStr,
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CurrentPath:        "/tmp/" + repoStr,
			RecordedAtUS:       1_000,
			PayloadJSON:        `{}`,
		}); err != nil {
			return err
		}
		seedCursorTestAtom(t, tx, repoStr, "p13-1", "r3_phase13_cursor_canary alpha", 10_000)
		seedCursorTestAtom(t, tx, repoStr, "p13-2", "r3_phase13_cursor_canary beta", 10_001)
		return nil
	}); err != nil {
		t.Fatalf("seed fixture: %v", err)
	}

	eng, err := forgetting.New(st)
	if err != nil {
		t.Fatalf("forgetting.New: %v", err)
	}
	vit := &realForgettingVitality{eng: eng}

	var armInsert atomic.Bool
	embedClient := &hookEmbeddingClient{
		modelName: "test-embed",
		dims:      4,
		onEmbed: func(callCtx context.Context) error {
			if !armInsert.CompareAndSwap(true, false) {
				return nil
			}
			return st.WithWriteTx(callCtx, func(tx *store.Tx) error {
				seedCursorTestAtom(
					t, tx, repoStr, "p13-concurrent",
					"r3_phase13_cursor_canary r3_phase13_cursor_canary concurrent write",
					10_002,
				)
				return nil
			})
		},
	}

	cfg := config.DefaultConfig()
	cfg.Search.FastCandidateLimit = 10
	cfg.Embedding = newEnabledEmbedConfig(t)

	svc := &search.Service{
		Store:            st,
		Config:           &cfg,
		EmbeddingClient:  embedClient,
		Vitality:         vit,
		VitalityRecorder: vit,
	}

	// Page 1 succeeds and emits NextCursor at current post-RecordWeakHits frontier F.
	p1, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: repoStr,
		Input:     "r3_phase13_cursor_canary",
		PageSize:  1,
	})
	if err != nil {
		t.Fatalf("page 1 err: %v", err)
	}
	if p1.Status != search.StatusOk || len(p1.Items) != 1 || len(p1.NextCursor) != 56 {
		t.Fatalf("page 1 invalid: %+v", p1)
	}

	// Arm concurrent atom insert during Page 2's Phase 2 EmbedSearchQuery.
	armInsert.Store(true)
	seqBeforeP2 := readMetaSeq(t, st)
	p2, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: repoStr,
		Input:     "r3_phase13_cursor_canary",
		PageSize:  1,
		Cursor:    p1.NextCursor,
	})
	if err != nil {
		t.Fatalf("page 2 err: %v", err)
	}
	if embedClient.calls.Load() != 2 {
		t.Fatalf("expected 2 embed calls, got %d", embedClient.calls.Load())
	}
	if p2.Status != search.StatusInvalidInput || len(p2.Items) != 0 ||
		!slices.Contains(p2.Warnings, "invalid_search_cursor") {
		t.Fatalf("expected StatusInvalidInput/invalid_search_cursor on Page 2, got %+v", p2)
	}
	// Verify Page 2 did NOT record weak hits after aborting in Phase 3
	// (only the single concurrent WithWriteTx bumped store_meta.seq_counter by +1).
	seqAfterP2 := readMetaSeq(t, st)
	if seqAfterP2 != seqBeforeP2+1 {
		t.Fatalf("unexpected seq after aborted page 2: before=%d after=%d, want %d",
			seqBeforeP2, seqAfterP2, seqBeforeP2+1)
	}
}

// TestSearchPhase8WatermarkGuardsTasksAttemptsAndBindings verifies R3-BUG-021 (#1066 Repro 2):
// concurrent mutations to work_bindings, tasks, or work_attempts during Phase 5 rerank
// MUST prevent Phase 8 from advancing NextCursor past Phase 3's frontier, eliminating
// silent torn drops across pages when a task becomes linked to a disabled repository.
func TestSearchPhase8WatermarkGuardsTasksAttemptsAndBindings(t *testing.T) {
	cases := []string{"work_bindings", "tasks", "work_attempts"}
	for _, table := range cases {
		t.Run(table, func(t *testing.T) {
			ctx := context.Background()
			st, err := store.Open(filepath.Join(t.TempDir(), "evertrace.sqlite"))
			if err != nil {
				t.Fatalf("store.Open: %v", err)
			}
			t.Cleanup(func() { _ = st.Close() })

			repo0 := model.NewRepositoryID().String()
			repoDis := model.NewRepositoryID().String()
			taskID := model.NewTaskID().String()
			wsID := model.NewWorkstreamID().String()

			if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
				if err := tx.UpsertRepository(store.Repository{
					RepositoryID:       repo0,
					RepositoryRevision: 1,
					ObjectFormat:       "sha1",
					CurrentPath:        "/tmp/" + repo0,
					RecordedAtUS:       1_000,
					PayloadJSON:        `{}`,
				}); err != nil {
					return err
				}
				if err := tx.UpsertRepository(store.Repository{
					RepositoryID:       repoDis,
					RepositoryRevision: 1,
					ObjectFormat:       "sha1",
					CurrentPath:        "/tmp/" + repoDis,
					UserDisabled:       true,
					RecordedAtUS:       1_000,
					PayloadJSON:        `{}`,
				}); err != nil {
					return err
				}
				if err := tx.UpsertTask(store.Task{
					RevisionID:    model.NewRevisionID().String(),
					TaskID:        taskID,
					IsCurrent:     true,
					Lifecycle:     "active",
					CanonicalGoal: "watermark closure task",
					CreatedAtUS:   1_000,
					OccurredAtUS:  1_000,
					IngestedAtUS:  1_000,
					PayloadJSON:   `{}`,
				}); err != nil {
					return err
				}

				// Seed task-scoped atom (higher FTS density so it ranks #1 on Page 1).
				taskAtomID := model.NewAtomID().String()
				taskRevID := model.NewRevisionID().String()
				kind := "atom_revision"
				currentness := "current"
				lifecycle := "active"
				trust := string(model.ContentTrustUserStatement)
				completeness := "complete"
				authority := string(model.AuthorityUserExplicit)
				taskText := "r3_wm_closure_canary r3_wm_closure_canary task item"
				if err := tx.UpsertAtom(store.Atom{
					RevisionID:      taskRevID,
					AtomID:          taskAtomID,
					IsCurrent:       true,
					Kind:            string(model.AtomKindClaim),
					ScopeKind:       string(model.ScopeTask),
					TaskID:          &taskID,
					LifecycleStatus: string(model.AtomLifecycleActive),
					EpistemicStatus: string(model.EpistemicUnverified),
					Authority:       authority,
					Subject:         "wm-task",
					Predicate:       "notes",
					Text:            taskText,
					CreatedAtUS:     10_000,
					OccurredAtUS:    10_000,
					IngestedAtUS:    10_000,
					PayloadJSON:     `{}`,
				}); err != nil {
					return err
				}
				if _, err := tx.UpsertSearchDoc(store.SearchDoc{
					DocID:                taskRevID,
					RowVariant:           "object",
					CandidateID:          &taskRevID,
					ObjectKind:           &kind,
					Currentness:          &currentness,
					SourceRef:            &taskAtomID,
					TaskID:               &taskID,
					ContentTrust:         &trust,
					CaptureCompleteness:  &completeness,
					Authority:            &authority,
					Lifecycle:            &lifecycle,
					InstructionAuthority: string(model.InstructionAuthorityNone),
					Text:                 taskText,
					EventTimeUS:          10_000,
					RecordedAtUS:         10_000,
				}); err != nil {
					return err
				}

				// Seed repo0-scoped atom (ranks #2 on Page 1; would be torn-dropped if Page 2 accepted a forged cursor).
				seedCursorTestAtom(t, tx, repo0, "wm-repo0", "r3_wm_closure_canary repo0 item", 10_001)
				return nil
			}); err != nil {
				t.Fatalf("seed %s fixture: %v", table, err)
			}

			rrClient, rcfg, rrCalls := startHookRerankServer(t, func() error {
				return st.WithWriteTx(ctx, func(tx *store.Tx) error {
					switch table {
					case "work_bindings":
						recID := model.NewWorkBindingRevisionID().String()
						return tx.UpsertWorkBinding(store.WorkBinding{
							RecordID:            recID,
							RecordKind:          "work_binding",
							ObjectID:            model.NewOperationID().String(),
							RevisionID:          recID,
							Generation:          1,
							IsCurrent:           true,
							PrimaryTaskID:       &taskID,
							PrimaryWorkstreamID: &wsID,
							RepositoryID:        &repoDis,
							ResolutionState:     "resolved",
							RecordedAtUS:        20_000,
							PayloadJSON:         `{}`,
						})
					case "tasks":
						return tx.UpsertTask(store.Task{
							RevisionID:    model.NewRevisionID().String(),
							TaskID:        taskID,
							IsCurrent:     true,
							Lifecycle:     "active",
							CanonicalGoal: "watermark closure task updated",
							CreatedAtUS:   1_000,
							OccurredAtUS:  20_000,
							IngestedAtUS:  20_000,
							PayloadJSON:   `{"scope_memberships":[{"repository_instance_id":"` + repoDis + `"}]}`,
						})
					case "work_attempts":
						return tx.UpsertWorkAttempt(store.WorkAttempt{
							RevisionID:      model.NewRevisionID().String(),
							AttemptID:       model.NewAttemptID().String(),
							IsCurrent:       true,
							TaskID:          taskID,
							WorkstreamID:    wsID,
							RepositoryID:    &repoDis,
							LifecycleStatus: "active",
							PayloadJSON:     `{}`,
						})
					default:
						return nil
					}
				})
			})

			eng, err := forgetting.New(st)
			if err != nil {
				t.Fatalf("forgetting.New: %v", err)
			}
			vit := &realForgettingVitality{eng: eng}
			cfg := config.DefaultConfig()
			cfg.Search.FastCandidateLimit = 10
			cfg.Rerank = rcfg

			svc := &search.Service{
				Store:            st,
				Config:           &cfg,
				RerankClient:     rrClient,
				Vitality:         vit,
				VitalityRecorder: vit,
			}

			seqBeforeP1 := readMetaSeq(t, st)
			p1, err := svc.Search(ctx, search.SearchRequest{
				RequestID: model.NewRequestID().String(),
				Workspace: "@active",
				Input:     "r3_wm_closure_canary",
				PageSize:  1,
			})
			if err != nil {
				t.Fatalf("%s page 1 err: %v", table, err)
			}
			seqAfterP1 := readMetaSeq(t, st)
			if rrCalls.Load() != 1 {
				t.Fatalf("%s: expected 1 rerank call, got %d", table, rrCalls.Load())
			}
			if seqAfterP1 < seqBeforeP1+2 {
				t.Fatalf("%s: expected concurrent write + RecordWeakHits seq bumps: before=%d after=%d",
					table, seqBeforeP1, seqAfterP1)
			}
			if p1.Status != search.StatusOk || len(p1.Items) != 1 || len(p1.NextCursor) != 56 {
				t.Fatalf("%s page 1 invalid: %+v", table, p1)
			}
			if p1.Frontier != seqBeforeP1 {
				t.Fatalf("%s page 1 frontier=%d, want Phase 3 pre-write snapshot=%d (post=%d)",
					table, p1.Frontier, seqBeforeP1, seqAfterP1)
			}

			// Page 2 MUST reject the stale cursor rather than accepting a forged post-write
			// frontier and silently dropping repo0Atom!
			p2, err := svc.Search(ctx, search.SearchRequest{
				RequestID: model.NewRequestID().String(),
				Workspace: "@active",
				Input:     "r3_wm_closure_canary",
				PageSize:  1,
				Cursor:    p1.NextCursor,
			})
			if err != nil {
				t.Fatalf("%s page 2 err: %v", table, err)
			}
			if p2.Status != search.StatusInvalidInput || len(p2.Items) != 0 ||
				!slices.Contains(p2.Warnings, "invalid_search_cursor") {
				t.Fatalf("%s: expected invalid_search_cursor on Page 2, got %+v", table, p2)
			}
		})
	}
}

// TestSearchPhase1To3DormancyAndSuppressionTOCTOU verifies R3-BUG-021 (#1066 Repro 3):
// when an atom transitions to dormant in memory_vitality (or is forgotten in
// suppression_hashes) during Phase 2 HTTP embedding between Phase 1 and Phase 3,
// Phase 3 MUST refresh live DB vitality and suppression inside its ReadTx,
// exclude the dormant/suppressed atom, and record ZERO weak hits on it.
func TestSearchPhase1To3DormancyAndSuppressionTOCTOU(t *testing.T) {
	for _, withInMemOverlay := range []bool{true, false} {
		name := "db_only_vitality"
		if withInMemOverlay {
			name = "stale_in_memory_vitality_overlay"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			st, err := store.Open(filepath.Join(t.TempDir(), "evertrace.sqlite"))
			if err != nil {
				t.Fatalf("store.Open: %v", err)
			}
			t.Cleanup(func() { _ = st.Close() })

			repoStr := model.NewRepositoryID().String()
			var keepAtomID, dormantAtomID, suppressAtomID, suppressRevID string
			if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
				if err := tx.UpsertRepository(store.Repository{
					RepositoryID:       repoStr,
					RepositoryRevision: 1,
					ObjectFormat:       "sha1",
					CurrentPath:        "/tmp/" + repoStr,
					RecordedAtUS:       1_000,
					PayloadJSON:        `{}`,
				}); err != nil {
					return err
				}
				keepAtomID, _ = seedCursorTestAtom(
					t, tx, repoStr, "p13-keep", "r3_dormant_toctou_canary active keep", 10_000,
				)
				dormantAtomID, _ = seedCursorTestAtom(
					t, tx, repoStr, "p13-dormant", "r3_dormant_toctou_canary turns dormant", 10_001,
				)
				suppressAtomID, suppressRevID = seedCursorTestAtom(
					t, tx, repoStr, "p13-suppress", "r3_dormant_toctou_canary turns suppressed", 10_002,
				)
				return nil
			}); err != nil {
				t.Fatalf("seed fixture: %v", err)
			}

			eng, err := forgetting.New(st)
			if err != nil {
				t.Fatalf("forgetting.New: %v", err)
			}
			vit := &realForgettingVitality{eng: eng}

			var mutatedOnce atomic.Bool
			embedClient := &hookEmbeddingClient{
				modelName: "test-embed",
				dims:      4,
				onEmbed: func(callCtx context.Context) error {
					if !mutatedOnce.CompareAndSwap(false, true) {
						return nil
					}
					// Directly mark dormantAtomID dormant in SQLite memory_vitality WITHOUT
					// syncing eng's in-memory overlay, AND forget suppressAtomID.
					dormAt := int64(20_000)
					reason := "idle_expired"
					if err := st.WithWriteTx(callCtx, func(tx *store.Tx) error {
						return tx.UpsertMemoryVitality(store.MemoryVitality{
							ObjectKind:        "atom",
							ObjectID:          dormantAtomID,
							State:             "dormant",
							DormantAtUS:       &dormAt,
							DormantReason:     &reason,
							FadeMultiplierBPS: 10_000,
							UpdatedAtUS:       20_000,
						})
					}); err != nil {
						return err
					}
					guards, gErr := model.DeriveObjectDeletionGuards(
						model.ObjectDeletionTarget{
							Kind:   model.ProposalTargetAtom,
							AtomID: model.AtomID(suppressAtomID),
						},
						"claim",
						[]string{"r3_dormant_toctou_canary turns suppressed"},
						repoStr,
						nil,
					)
					if gErr != nil {
						return gErr
					}
					_, fErr := st.ForgetObject(callCtx, store.ForgetObjectRequest{
						TargetKind:       "atom",
						TargetID:         suppressAtomID,
						Guards:           guards,
						ExactRevisionIDs: []string{suppressRevID},
						RecordedAtUS:     20_000,
					})
					return fErr
				},
			}

			cfg := config.DefaultConfig()
			cfg.Search.FastCandidateLimit = 10
			cfg.Embedding = newEnabledEmbedConfig(t)

			svc := &search.Service{
				Store:            st,
				Config:           &cfg,
				EmbeddingClient:  embedClient,
				VitalityRecorder: vit,
			}
			if withInMemOverlay {
				svc.Vitality = vit
			}

			res, err := svc.Search(ctx, search.SearchRequest{
				RequestID: model.NewRequestID().String(),
				Workspace: repoStr,
				Input:     "r3_dormant_toctou_canary",
			})
			if err != nil {
				t.Fatalf("Search err: %v", err)
			}
			if !mutatedOnce.Load() {
				t.Fatalf("expected Phase 2 embed hook to run")
			}
			if res.Status != search.StatusOk || len(res.Items) != 1 || res.Items[0].ObjectRef != keepAtomID {
				t.Fatalf("expected only keepAtomID (%s), got status=%s items=%+v warnings=%v",
					keepAtomID, res.Status, res.Items, res.Warnings)
			}
			for _, it := range res.Items {
				if it.ObjectRef == dormantAtomID {
					t.Fatalf("dormant atom leaked into normal search results: %+v", it)
				}
				if it.ObjectRef == suppressAtomID {
					t.Fatalf("suppressed atom leaked into normal search results: %+v", it)
				}
			}

			// Verify ZERO weak hits were recorded on dormantAtomID (state remains dormant, weak_streak == 0).
			if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
				mv, gErr := rx.GetMemoryVitality("atom", dormantAtomID)
				if gErr != nil {
					return gErr
				}
				if mv.State != "dormant" || mv.WeakStreak != 0 || mv.LastWeakHitAtUS != 0 {
					t.Fatalf("dormant atom received weak hit or mutated: %+v", mv)
				}
				return nil
			}); err != nil {
				t.Fatalf("verify memory_vitality: %v", err)
			}
		})
	}
}

// TestSearchPhase4DeepRound2DormantAndSuppressedTOCTOU verifies R4-BUG-009 (#1120 Vector 1):
// when atoms (both Round-1 and Round-2 candidates) transition to dormant in memory_vitality
// or are forgotten during Phase 4 external HTTP RewriteDeepQueries, expandDeepRound2 MUST
// refresh vitality and suppression inside Round-2's ReadTx, exclude newly dormant/suppressed
// Round-2 candidates, re-filter Round-1 candidates, and record ZERO weak hits on them.
func TestSearchPhase4DeepRound2DormantAndSuppressedTOCTOU(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "evertrace.sqlite"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	repoStr := model.NewRepositoryID().String()
	var keepR1ID, r1TurnDormantID, r2TurnDormantID, r2TurnSuppID, r2TurnSuppRev string
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repoStr,
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CurrentPath:        "/tmp/" + repoStr,
			RecordedAtUS:       1_000,
			PayloadJSON:        `{}`,
		}); err != nil {
			return err
		}
		keepR1ID, _ = seedCursorTestAtom(
			t, tx, repoStr, "r4-r1-keep", "r4_deep_r2_dorm_r1 active survivor", 10_000,
		)
		r1TurnDormantID, _ = seedCursorTestAtom(
			t, tx, repoStr, "r4-r1-dorm", "r4_deep_r2_dorm_r1 becomes dormant in phase 4", 10_001,
		)
		r2TurnDormantID, _ = seedCursorTestAtom(
			t, tx, repoStr, "r4-r2-dorm", "r4_deep_r2_rewrite_target becomes dormant in phase 4", 10_002,
		)
		r2TurnSuppID, r2TurnSuppRev = seedCursorTestAtom(
			t, tx, repoStr, "r4-r2-supp", "r4_deep_r2_rewrite_target becomes suppressed in phase 4", 10_003,
		)
		return nil
	}); err != nil {
		t.Fatalf("seed deep r2 dormant fixture: %v", err)
	}

	eng, err := forgetting.New(st)
	if err != nil {
		t.Fatalf("forgetting.New: %v", err)
	}
	vit := &realForgettingVitality{eng: eng}

	var mutated atomic.Bool
	semClient := &hookSemanticClient{
		rewritten: []string{"r4_deep_r2_rewrite_target"},
		onEval: func(callCtx context.Context) error {
			if !mutated.CompareAndSwap(false, true) {
				return nil
			}
			dormAt := int64(20_000)
			reason := "idle_expired"
			if err := st.WithWriteTx(callCtx, func(tx *store.Tx) error {
				for _, id := range []string{r1TurnDormantID, r2TurnDormantID} {
					if err := tx.UpsertMemoryVitality(store.MemoryVitality{
						ObjectKind:        "atom",
						ObjectID:          id,
						State:             "dormant",
						DormantAtUS:       &dormAt,
						DormantReason:     &reason,
						FadeMultiplierBPS: 10_000,
						UpdatedAtUS:       20_000,
					}); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				return err
			}
			guards, gErr := model.DeriveObjectDeletionGuards(
				model.ObjectDeletionTarget{
					Kind:   model.ProposalTargetAtom,
					AtomID: model.AtomID(r2TurnSuppID),
				},
				"claim",
				[]string{"r4_deep_r2_rewrite_target becomes suppressed in phase 4"},
				repoStr,
				nil,
			)
			if gErr != nil {
				return gErr
			}
			_, fErr := st.ForgetObject(callCtx, store.ForgetObjectRequest{
				TargetKind:       "atom",
				TargetID:         r2TurnSuppID,
				Guards:           guards,
				ExactRevisionIDs: []string{r2TurnSuppRev},
				RecordedAtUS:     20_000,
			})
			return fErr
		},
	}

	cfg := newEnabledDeepConfig(t)
	svc := &search.Service{
		Store:            st,
		Config:           &cfg,
		SemanticClient:   semClient,
		Vitality:         vit, // stale in-memory overlay intentionally NOT synced
		VitalityRecorder: vit,
	}

	res, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: repoStr,
		Input:     "r4_deep_r2_dorm_r1; filter mode=deep",
	})
	if err != nil {
		t.Fatalf("Search err: %v", err)
	}
	if !mutated.Load() {
		t.Fatalf("expected Phase 4 semantic hook to run")
	}
	if res.Status != search.StatusOk || len(res.Items) != 1 || res.Items[0].ObjectRef != keepR1ID {
		t.Fatalf("expected only keepR1ID (%s), got status=%s items=%+v warnings=%v",
			keepR1ID, res.Status, res.Items, res.Warnings)
	}
	for _, it := range res.Items {
		if it.ObjectRef == r1TurnDormantID || it.ObjectRef == r2TurnDormantID || it.ObjectRef == r2TurnSuppID {
			t.Fatalf("dormant/suppressed atom leaked into Deep search results: %+v", it)
		}
	}
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		for _, id := range []string{r1TurnDormantID, r2TurnDormantID} {
			mv, gErr := rx.GetMemoryVitality("atom", id)
			if gErr != nil {
				return gErr
			}
			if mv.State != "dormant" || mv.WeakStreak != 0 || mv.LastWeakHitAtUS != 0 {
				t.Fatalf("dormant atom %s received weak hit or mutated: %+v", id, mv)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("verify memory_vitality: %v", err)
	}
}

// TestSearchPhase4DeepRound2StaleCursorFrontierTOCTOU verifies R4-BUG-009 (#1120 Vector 2):
// in SearchModeDeep with req.Cursor != "", if a concurrent writer commits at cursorFrontier+1
// during Phase 4 external HTTP RewriteDeepQueries, expandDeepRound2 MUST abort with
// StatusInvalidInput / invalid_search_cursor instead of fusing post-frontier Round-2 hits.
func TestSearchPhase4DeepRound2StaleCursorFrontierTOCTOU(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "evertrace.sqlite"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	repoStr := model.NewRepositoryID().String()
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repoStr,
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CurrentPath:        "/tmp/" + repoStr,
			RecordedAtUS:       1_000,
			PayloadJSON:        `{}`,
		}); err != nil {
			return err
		}
		seedCursorTestAtom(t, tx, repoStr, "r4-cur-1", "r4_deep_cur_r1 first item", 10_000)
		seedCursorTestAtom(t, tx, repoStr, "r4-cur-2", "r4_deep_cur_r1 second item", 10_001)
		return nil
	}); err != nil {
		t.Fatalf("seed deep cursor fixture: %v", err)
	}

	eng, err := forgetting.New(st)
	if err != nil {
		t.Fatalf("forgetting.New: %v", err)
	}
	vit := &realForgettingVitality{eng: eng}

	var armPostFrontierInsert atomic.Bool
	semClient := &hookSemanticClient{
		rewritten: []string{"r4_deep_cur_post_frontier"},
		onEval: func(callCtx context.Context) error {
			if !armPostFrontierInsert.CompareAndSwap(true, false) {
				return nil
			}
			return st.WithWriteTx(callCtx, func(tx *store.Tx) error {
				seedCursorTestAtom(
					t, tx, repoStr, "r4-cur-post",
					"r4_deep_cur_post_frontier post frontier inserted during page 2 phase 4",
					20_000,
				)
				return nil
			})
		},
	}

	cfg := newEnabledDeepConfig(t)
	svc := &search.Service{
		Store:            st,
		Config:           &cfg,
		SemanticClient:   semClient,
		Vitality:         vit,
		VitalityRecorder: vit,
	}

	p1, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: repoStr,
		Input:     "r4_deep_cur_r1; filter mode=deep",
		PageSize:  1,
	})
	if err != nil {
		t.Fatalf("page 1 err: %v", err)
	}
	if p1.Status != search.StatusOk || len(p1.Items) != 1 || len(p1.NextCursor) != 56 {
		t.Fatalf("page 1 invalid: %+v", p1)
	}

	armPostFrontierInsert.Store(true)
	seqBeforeP2 := readMetaSeq(t, st)
	p2, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: repoStr,
		Input:     "r4_deep_cur_r1; filter mode=deep",
		PageSize:  1,
		Cursor:    p1.NextCursor,
	})
	if err != nil {
		t.Fatalf("page 2 err: %v", err)
	}
	if semClient.calls.Load() != 2 {
		t.Fatalf("expected 2 semantic calls across p1+p2, got %d", semClient.calls.Load())
	}
	if p2.Status != search.StatusInvalidInput || len(p2.Items) != 0 ||
		!slices.Contains(p2.Warnings, "invalid_search_cursor") {
		t.Fatalf("expected StatusInvalidInput/invalid_search_cursor on Page 2, got %+v", p2)
	}
	// Verify Page 2 aborted in Phase 4 without recording weak hits (only the single concurrent insert ran).
	seqAfterP2 := readMetaSeq(t, st)
	if seqAfterP2 != seqBeforeP2+1 {
		t.Fatalf("unexpected seq after aborted Deep page 2: before=%d after=%d, want %d",
			seqBeforeP2, seqAfterP2, seqBeforeP2+1)
	}
}

// TestSearchPhase6PostRerankDormantProcedureTOCTOU verifies R4-BUG-009 (#1120 Vector 3):
// when a procedure transitions to dormant (or is deleted in object_deletions) during Phase 5
// external HTTP RerankAuthorizedCandidates, Phase 6 routeOrMatchProcedures MUST refresh
// live DB vitality, suppression, and object_deletions, NEVER emit the dormant/deleted
// procedure as an active APPLY item, and NEVER record weak hits on it in Phase 8.
func TestSearchPhase6PostRerankDormantProcedureTOCTOU(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "evertrace.sqlite"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	repoID := model.NewRepositoryID()
	repoStr := repoID.String()
	procDormID, _, procDormRev, procDormJSON := makeScopeTestProcedure(
		model.RepositoryScope(repoID), "POST_RERANK_DORMANT_PROC", nil,
	)
	procDelID, procDelRevID, procDelRev, procDelJSON := makeScopeTestProcedure(
		model.RepositoryScope(repoID), "POST_RERANK_DELETED_PROC", nil,
	)

	var keepAtomID string
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repoStr,
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CurrentPath:        "/tmp/" + repoStr,
			RecordedAtUS:       1_000,
			PayloadJSON:        `{}`,
		}); err != nil {
			return err
		}
		keepAtomID, _ = seedCursorTestAtom(
			t, tx, repoStr, "r4-p6-atom", "r4_p6_rerank_proc_canary surviving atom", 10_000,
		)
		seedScopeTestProcedure(t, tx, procDormRev, procDormJSON, "r4_p6_rerank_proc_canary turns dormant", 10_001)
		seedScopeTestProcedure(t, tx, procDelRev, procDelJSON, "r4_p6_rerank_proc_canary turns deleted", 10_002)
		return nil
	}); err != nil {
		t.Fatalf("seed phase 6 post-rerank fixture: %v", err)
	}

	eng, err := forgetting.New(st)
	if err != nil {
		t.Fatalf("forgetting.New: %v", err)
	}
	vit := &realForgettingVitality{eng: eng}
	procSvc := procedure.NewService(st, procedure.WithIncludeProbationary(true))
	router := &spyRealProcedureRouter{procSvc: procSvc}

	rrClient, rcfg, rrCalls := startHookRerankServer(t, func() error {
		dormAt := int64(20_000)
		reason := "idle_expired"
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			return tx.UpsertMemoryVitality(store.MemoryVitality{
				ObjectKind:        "procedure",
				ObjectID:          procDormID.String(),
				State:             "dormant",
				DormantAtUS:       &dormAt,
				DormantReason:     &reason,
				FadeMultiplierBPS: 10_000,
				UpdatedAtUS:       20_000,
			})
		}); err != nil {
			return err
		}
		guards, gErr := model.DeriveObjectDeletionGuards(
			model.ObjectDeletionTarget{
				Kind:        model.ProposalTargetProcedure,
				ProcedureID: procDelID,
			},
			"workflow",
			[]string{procDelRev.Draft.Title, procDelRev.Draft.Summary},
			repoStr,
			nil,
		)
		if gErr != nil {
			return gErr
		}
		_, fErr := st.ForgetObject(ctx, store.ForgetObjectRequest{
			TargetKind:       "procedure",
			TargetID:         procDelID.String(),
			Guards:           guards,
			ExactRevisionIDs: []string{procDelRevID.String()},
			RecordedAtUS:     20_000,
		})
		return fErr
	})

	cfg := config.DefaultConfig()
	cfg.Search.FastCandidateLimit = 10
	cfg.Rerank = rcfg

	svc := &search.Service{
		Store:            st,
		Config:           &cfg,
		RerankClient:     rrClient,
		Vitality:         vit, // stale in-memory overlay intentionally NOT synced
		VitalityRecorder: vit,
		ProcedureRouter:  router,
	}

	res, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: repoStr,
		Input:     "r4_p6_rerank_proc_canary",
	})
	if err != nil {
		t.Fatalf("Search err: %v", err)
	}
	if rrCalls.Load() != 1 {
		t.Fatalf("expected 1 rerank call, got %d", rrCalls.Load())
	}
	if res.Status != search.StatusOk || len(res.Items) != 1 || res.Items[0].ObjectRef != keepAtomID {
		t.Fatalf("expected only keepAtomID (%s), got res=%+v", keepAtomID, res)
	}
	for _, it := range res.Items {
		if it.Kind == "procedure_revision" || it.ObjectRef == procDormID.String() ||
			it.ObjectRef == procDelID.String() {
			t.Fatalf("dormant/deleted procedure leaked post-rerank: %+v", it)
		}
	}
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		mv, gErr := rx.GetMemoryVitality("procedure", procDormID.String())
		if gErr != nil {
			return gErr
		}
		if mv.State != "dormant" || mv.WeakStreak != 0 || mv.LastWeakHitAtUS != 0 {
			t.Fatalf("dormant procedure received weak hit or mutated: %+v", mv)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify procedure memory_vitality: %v", err)
	}
}
