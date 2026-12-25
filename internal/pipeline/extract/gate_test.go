package extract_test

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/internal/config"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/extract"
	"evertrace/internal/sqliteutil"
	"evertrace/internal/store"
)

func seedRepoRow(t *testing.T, tx *store.Tx, repo model.RepositoryID, ino int64, disabled, revoked bool) {
	t.Helper()
	if err := tx.UpsertRepository(store.Repository{
		RepositoryID:       repo.String(),
		RepositoryRevision: 1,
		ObjectFormat:       "sha1",
		CommonDirDev:       1,
		CommonDirIno:       ino,
		CurrentPath:        "/workspace/repo-" + repo.String(),
		UserDisabled:       disabled,
		TrustRevoked:       revoked,
		RecordedAtUS:       1_000,
		PayloadJSON:        `{}`,
	}); err != nil {
		t.Fatalf("UpsertRepository: %v", err)
	}
}

func seedScopePurgeRow(t *testing.T, tx *store.Tx, repo model.RepositoryID, gen int64) {
	t.Helper()
	if err := sqliteutil.Exec(tx.Conn(),
		`INSERT INTO scope_purges (
			repository_id, repository_revision, stage, confirmation_frontier,
			deletion_generation, next_ordinal, purge_job_id, recorded_at_us, updated_seq, payload_json
		) VALUES (?, 1, 'purged', 1, ?, 0, 'job-purge', 5000, 1, '{}')`,
		repo.String(), gen,
	); err != nil {
		t.Fatalf("insert scope_purges: %v", err)
	}
}

func seedSuppressionHash(t *testing.T, tx *store.Tx, refHash, targetKind, targetID string) {
	t.Helper()
	if err := sqliteutil.Exec(tx.Conn(),
		`INSERT OR IGNORE INTO suppression_hashes (ref_hash, target_kind, target_id) VALUES (?, ?, ?)`,
		refHash, targetKind, targetID,
	); err != nil {
		t.Fatalf("insert suppression_hashes: %v", err)
	}
}

func countProposals(t *testing.T, st *store.Store) int {
	t.Helper()
	var n int
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`SELECT COUNT(*) FROM proposals`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		if stmt.Step() {
			n = int(stmt.ColumnInt64(0))
		}
		return stmt.Err()
	}); err != nil {
		t.Fatalf("count proposals: %v", err)
	}
	return n
}

func TestExtractAccessAndSuppressionGatesWithNilAdmit(t *testing.T) {
	ctx := context.Background()
	cfgHash := [32]byte{0x44}
	makeCfg := func() config.Config {
		cfg := config.DefaultConfig()
		cfg.Llm.Enabled = true
		cfg.Llm.Model = "test-model"
		cfg.Embedding.Enabled = true
		cfg.Embedding.Model = "embed-test"
		cfg.Embedding.Dimensions = 4
		return cfg
	}

	type blockMode struct {
		name  string
		apply func(t *testing.T, tx *store.Tx, repo model.RepositoryID, suppHash string, delAtom model.AtomID)
	}
	modes := []blockMode{
		{
			name: "user_disabled",
			apply: func(t *testing.T, tx *store.Tx, repo model.RepositoryID, _ string, _ model.AtomID) {
				seedRepoRow(t, tx, repo, 10, true, false)
			},
		},
		{
			name: "trust_revoked",
			apply: func(t *testing.T, tx *store.Tx, repo model.RepositoryID, _ string, _ model.AtomID) {
				seedRepoRow(t, tx, repo, 10, false, true)
			},
		},
		{
			name: "scope_purges",
			apply: func(t *testing.T, tx *store.Tx, repo model.RepositoryID, _ string, _ model.AtomID) {
				seedScopePurgeRow(t, tx, repo, 1)
			},
		},
		{
			name: "suppression_hashes",
			apply: func(t *testing.T, tx *store.Tx, _ model.RepositoryID, suppHash string, _ model.AtomID) {
				seedSuppressionHash(t, tx, suppHash, "atom", model.NewAtomID().String())
			},
		},
		{
			name: "object_deletions",
			apply: func(t *testing.T, tx *store.Tx, _ model.RepositoryID, _ string, delAtom model.AtomID) {
				if _, err := tx.ForgetObject(store.ForgetObjectRequest{
					TargetKind:   "atom",
					TargetID:     delAtom.String(),
					RecordedAtUS: 12_000,
					Guards: model.ObjectDeletionGuards{
						SemanticKindHash:          strings.Repeat("1", 64),
						CanonicalPayloadHash:      strings.Repeat("2", 64),
						ScopeIdentityHash:         strings.Repeat("3", 64),
						SourceDerivationGuardHash: strings.Repeat("4", 64),
					},
				}); err != nil {
					t.Fatalf("ForgetObject: %v", err)
				}
			},
		},
	}

	for _, tc := range modes {
		for _, schemaVer := range []uint32{model.SingleHopSchemaVersion, 1} {
			subName := tc.name + "_v2"
			if schemaVer == 1 {
				subName = tc.name + "_v1"
			}
			t.Run("PreHTTP_"+subName, func(t *testing.T) {
				st := openTestStore(t)
				cfg := makeCfg()
				repo := model.NewRepositoryID()
				obs := makeObsID(0x51)
				rec := makeReceiptID(0x51)
				suppHash := strings.Repeat("a", 64)
				delAtom := model.NewAtomID()

				if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
					seedRepoRow(t, tx, repo, 10, false, false)
					seedSourceSurface(t, tx, obs, rec, repo, 9_000, "Private repo secret token", &suppHash)
					seedActiveAtom(t, tx, repo, model.AtomKindFact, "Retry policy",
						"Use bounded exponential retry backoff on transient errors", 5_000, obs)

					refs := []string{obs.String()}
					if tc.name == "object_deletions" {
						refs = append(refs, delAtom.String())
					}
					ep := makeClosedEpisode(&repo)
					var cands []model.SemanticCandidate
					if schemaVer >= model.SingleHopSchemaVersion {
						d := makeAtomDraft(repo, model.AtomKindFact, "Retry policy",
							"Use bounded exponential retry backoff in workers", obs.String())
						cands = []model.SemanticCandidate{{
							Kind:        model.CandidateKindAtomProposal,
							AtomPayload: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &d},
						}}
					}
					dig := makeDigest(ep, schemaVer, u8Ptr(90), boolPtr(true), boolPtr(false), refs, cands)
					seedEpisodeAndDigest(t, tx, ep, dig)
					return nil
				}); err != nil {
					t.Fatal(err)
				}

				var embedCalls atomic.Int32
				embClient := &fakeEmbeddingClient{
					model: "embed-test",
					dim:   4,
					fn: func(_ context.Context, texts []string) ([][]float32, error) {
						embedCalls.Add(1)
						out := make([][]float32, len(texts))
						for i := range texts {
							out[i] = []float32{1, 0, 0, 0}
						}
						return out, nil
					},
				}
				client := &fakeSemanticClient{
					extractFn: func(context.Context, llm.AssetExtractionInput, uint64, llm.AdmissionFunc) (
						llm.AssetExtractionOutput, llm.Usage, error,
					) {
						return llm.AssetExtractionOutput{
							Atoms: []llm.ProviderExtractedAtom{{
								AtomKind: model.AtomKindFact,
								Value: llm.ProviderAtomValue{
									Subject:   "Retry policy",
									Predicate: "requires",
									Text:      "Use bounded exponential retry backoff in workers",
								},
								ApplicabilityExpr: model.ApplicabilityAlways(),
								SupportingRefs:    []string{obs.String()},
							}},
						}, llm.Usage{Calls: 1}, nil
					},
					reconcileFn: func(context.Context, llm.AssetReconcileInput, uint64, llm.AdmissionFunc) (
						llm.AssetReconcileOutput, llm.Usage, error,
					) {
						return llm.AssetReconcileOutput{
							Ops: []llm.AssetReconcileOp{{DraftIdx: 0, Action: llm.ReconcileActionAdd}},
						}, llm.Usage{Calls: 1}, nil
					},
				}
				svc := extract.NewService(st, client, embClient, nil, fixedClock(20_000))

				// Plan a job BEFORE blocking so we also prove pre-queued jobs fail IsCurrent & Execute with 0 HTTP calls.
				plannedBefore, err := svc.PlanJobs(ctx, cfg, cfgHash, time.Minute, 4, 20_000)
				if err != nil || len(plannedBefore) != 1 {
					t.Fatalf("PlanJobs before block: len=%d err=%v", len(plannedBefore), err)
				}

				// Apply block condition (user_disabled / trust_revoked / scope_purges / suppression_hashes / object_deletions).
				if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
					tc.apply(t, tx, repo, suppHash, delAtom)
					return nil
				}); err != nil {
					t.Fatal(err)
				}

				// 1. PlanJobs MUST emit 0 jobs!
				plannedAfter, err := svc.PlanJobs(ctx, cfg, cfgHash, time.Minute, 4, 21_000)
				if err != nil || len(plannedAfter) != 0 {
					t.Fatalf("expected 0 planned jobs after %s, got len=%d err=%v", tc.name, len(plannedAfter), err)
				}

				// 2. IsCurrent MUST return false!
				cur, err := svc.IsCurrent(ctx, plannedBefore[0])
				if err != nil || cur {
					t.Fatalf("expected IsCurrent=false after %s, got cur=%v err=%v", tc.name, cur, err)
				}

				// 3. Execute with admit == nil MUST fail with ErrBaseConflict, 0 HTTP/embed calls, 0 proposals!
				out, err := svc.Execute(ctx, plannedBefore[0], cfg, 22_000, nil)
				if !errors.Is(err, extract.ErrBaseConflict) {
					t.Fatalf("expected ErrBaseConflict after %s, got %v", tc.name, err)
				}
				if client.extractCalls.Load() != 0 || client.reconcileCalls.Load() != 0 || embedCalls.Load() != 0 {
					t.Fatalf("expected 0 outbound calls after %s, got extract=%d reconcile=%d embed=%d",
						tc.name, client.extractCalls.Load(), client.reconcileCalls.Load(), embedCalls.Load())
				}
				if out.CreatedProposals != 0 || countProposals(t, st) != 0 {
					t.Fatalf("expected 0 committed proposals after %s, got out=%d db=%d",
						tc.name, out.CreatedProposals, countProposals(t, st))
				}
			})
		}

		// Mid-flight block during ReconcileAssets HTTP call MUST abort commit with ErrBaseConflict and 0 proposals!
		t.Run("MidFlightDuringHTTP_"+tc.name, func(t *testing.T) {
			st := openTestStore(t)
			cfg := makeCfg()
			repo := model.NewRepositoryID()
			obs := makeObsID(0x52)
			rec := makeReceiptID(0x52)
			suppHash := strings.Repeat("b", 64)
			delAtom := model.NewAtomID()

			if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
				seedRepoRow(t, tx, repo, 11, false, false)
				seedSourceSurface(t, tx, obs, rec, repo, 9_000, "Retry backoff snippet", &suppHash)
				seedActiveAtom(t, tx, repo, model.AtomKindFact, "Retry policy",
					"Use bounded exponential retry backoff on transient errors", 5_000, obs)

				refs := []string{obs.String()}
				if tc.name == "object_deletions" {
					refs = append(refs, delAtom.String())
				}
				ep := makeClosedEpisode(&repo)
				d := makeAtomDraft(repo, model.AtomKindFact, "Retry policy",
					"Use bounded exponential retry backoff in workers", obs.String())
				dig := makeDigest(ep, model.SingleHopSchemaVersion, u8Ptr(90), boolPtr(true), boolPtr(false), refs,
					[]model.SemanticCandidate{{
						Kind:        model.CandidateKindAtomProposal,
						AtomPayload: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &d},
					}},
				)
				seedEpisodeAndDigest(t, tx, ep, dig)
				return nil
			}); err != nil {
				t.Fatal(err)
			}

			client := &fakeSemanticClient{
				reconcileFn: func(context.Context, llm.AssetReconcileInput, uint64, llm.AdmissionFunc) (
					llm.AssetReconcileOutput, llm.Usage, error,
				) {
					if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
						tc.apply(t, tx, repo, suppHash, delAtom)
						return nil
					}); err != nil {
						t.Errorf("mid-flight mutate (%s): %v", tc.name, err)
					}
					return llm.AssetReconcileOutput{
						Ops: []llm.AssetReconcileOp{{DraftIdx: 0, Action: llm.ReconcileActionAdd}},
					}, llm.Usage{InputTokens: 50, OutputTokens: 10, Calls: 1}, nil
				},
			}
			svc := extract.NewService(st, client, nil, nil, fixedClock(20_000))
			jobs, err := svc.PlanJobs(ctx, cfg, cfgHash, time.Minute, 4, 20_000)
			if err != nil || len(jobs) != 1 {
				t.Fatalf("PlanJobs: len=%d err=%v", len(jobs), err)
			}
			out, err := svc.Execute(ctx, jobs[0], cfg, 21_000, nil)
			if client.reconcileCalls.Load() != 1 {
				t.Fatalf("expected 1 mid-flight ReconcileAssets call for %s, got %d",
					tc.name, client.reconcileCalls.Load())
			}
			if !errors.Is(err, extract.ErrBaseConflict) {
				t.Fatalf("expected ErrBaseConflict on mid-flight %s, got %v", tc.name, err)
			}
			if out.CreatedProposals != 0 || countProposals(t, st) != 0 {
				t.Fatalf("expected 0 committed proposals on mid-flight %s, got out=%d db=%d",
					tc.name, out.CreatedProposals, countProposals(t, st))
			}
		})
	}

	// Mid-flight disable during EmbedBatch MUST block ReconcileAssets (0 reconcile calls, 0 proposals).
	t.Run("MidFlightDuringEmbedBlocksReconcile", func(t *testing.T) {
		st := openTestStore(t)
		cfg := makeCfg()
		repo := model.NewRepositoryID()
		obs := makeObsID(0x53)
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			seedRepoRow(t, tx, repo, 12, false, false)
			seedSourceSurface(t, tx, obs, makeReceiptID(0x53), repo, 9_000, "Retry backoff", nil)
			seedActiveAtom(t, tx, repo, model.AtomKindFact, "Retry policy",
				"Use bounded exponential retry backoff on transient errors", 5_000, obs)
			ep := makeClosedEpisode(&repo)
			d := makeAtomDraft(repo, model.AtomKindFact, "Retry policy",
				"Use bounded exponential retry backoff in workers", obs.String())
			dig := makeDigest(ep, model.SingleHopSchemaVersion, u8Ptr(90), boolPtr(true), boolPtr(false),
				[]string{obs.String()}, []model.SemanticCandidate{{
					Kind:        model.CandidateKindAtomProposal,
					AtomPayload: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &d},
				}},
			)
			seedEpisodeAndDigest(t, tx, ep, dig)
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		embClient := &fakeEmbeddingClient{
			model: "embed-test",
			dim:   4,
			fn: func(_ context.Context, texts []string) ([][]float32, error) {
				_ = st.WithWriteTx(ctx, func(tx *store.Tx) error {
					seedRepoRow(t, tx, repo, 12, true, false)
					return nil
				})
				out := make([][]float32, len(texts))
				for i := range texts {
					out[i] = []float32{1, 0, 0, 0}
				}
				return out, nil
			},
		}
		client := &fakeSemanticClient{}
		svc := extract.NewService(st, client, embClient, nil, fixedClock(20_000))
		jobs, err := svc.PlanJobs(ctx, cfg, cfgHash, time.Minute, 4, 20_000)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("PlanJobs: len=%d err=%v", len(jobs), err)
		}
		if _, err := svc.Execute(ctx, jobs[0], cfg, 21_000, nil); !errors.Is(err, extract.ErrBaseConflict) {
			t.Fatalf("expected ErrBaseConflict after mid-embed disable, got %v", err)
		}
		if client.reconcileCalls.Load() != 0 {
			t.Fatalf("expected 0 ReconcileAssets calls after mid-embed disable, got %d", client.reconcileCalls.Load())
		}
		if countProposals(t, st) != 0 {
			t.Fatalf("expected 0 committed proposals, got %d", countProposals(t, st))
		}
	})

	// Mutation landing AFTER Phase 4 admission and BEFORE Phase 5 WithWriteTx MUST STILL abort with 0 proposals.
	t.Run("WriteTxLockReverifiesAfterPostHTTPCheck", func(t *testing.T) {
		st := openTestStore(t)
		cfg := makeCfg()
		cfg.Embedding.Enabled = false
		repo := model.NewRepositoryID()
		obs := makeObsID(0x59)
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			seedRepoRow(t, tx, repo, 19, false, false)
			seedSourceSurface(t, tx, obs, makeReceiptID(0x59), repo, 9_000, "WriteTx race", nil)
			ep := makeClosedEpisode(&repo)
			d := makeAtomDraft(repo, model.AtomKindFact, "WriteTx guard",
				"Verify access gates inside WithWriteTx under write lock", obs.String())
			dig := makeDigest(ep, model.SingleHopSchemaVersion, u8Ptr(90), boolPtr(true), boolPtr(false),
				[]string{obs.String()}, []model.SemanticCandidate{{
					Kind:        model.CandidateKindAtomProposal,
					AtomPayload: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &d},
				}},
			)
			seedEpisodeAndDigest(t, tx, ep, dig)
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		client := &fakeSemanticClient{}
		svc := extract.NewService(st, client, nil, nil, fixedClock(20_000))
		jobs, err := svc.PlanJobs(ctx, cfg, cfgHash, time.Minute, 4, 20_000)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("PlanJobs: len=%d err=%v", len(jobs), err)
		}
		// Simulate a race right after Phase 4 passes its DB check, just before Phase 5 acquires the write lock.
		admitMutate := func(context.Context, []string) error {
			return st.WithWriteTx(ctx, func(tx *store.Tx) error {
				seedRepoRow(t, tx, repo, 19, false, true)
				return nil
			})
		}
		out, err := svc.Execute(ctx, jobs[0], cfg, 21_000, admitMutate)
		if !errors.Is(err, extract.ErrBaseConflict) {
			t.Fatalf("expected ErrBaseConflict from Phase 5 WithWriteTx, got %v", err)
		}
		if out.CreatedProposals != 0 || countProposals(t, st) != 0 {
			t.Fatalf("expected 0 proposals from Phase 5 WithWriteTx abort, got out=%d db=%d",
				out.CreatedProposals, countProposals(t, st))
		}
	})

	// Suppressed observation referenced ONLY via src:<receipt> MUST also plan 0 jobs and abort with 0 HTTP calls.
	t.Run("SuppressedViaSourceReceiptRef", func(t *testing.T) {
		st := openTestStore(t)
		cfg := makeCfg()
		repo := model.NewRepositoryID()
		obs := makeObsID(0x71)
		rec := makeReceiptID(0x71)
		suppHash := strings.Repeat("7", 64)

		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			seedRepoRow(t, tx, repo, 31, false, false)
			seedSourceSurface(t, tx, obs, rec, repo, 9_000, "Secret receipt payload", &suppHash)
			ep := makeClosedEpisode(&repo)
			d := makeAtomDraft(repo, model.AtomKindFact, "Receipt secret",
				"Confidential detail backed only by receipt ref", rec.String())
			dig := makeDigest(ep, model.SingleHopSchemaVersion, u8Ptr(90), boolPtr(true), boolPtr(false),
				[]string{rec.String()}, []model.SemanticCandidate{{
					Kind:        model.CandidateKindAtomProposal,
					AtomPayload: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &d},
				}},
			)
			seedEpisodeAndDigest(t, tx, ep, dig)
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		client := &fakeSemanticClient{}
		svc := extract.NewService(st, client, nil, nil, fixedClock(20_000))
		jobs, err := svc.PlanJobs(ctx, cfg, cfgHash, time.Minute, 4, 20_000)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("PlanJobs before receipt suppression: len=%d err=%v", len(jobs), err)
		}
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			seedSuppressionHash(t, tx, suppHash, "atom", model.NewAtomID().String())
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if after, err := svc.PlanJobs(ctx, cfg, cfgHash, time.Minute, 4, 21_000); err != nil || len(after) != 0 {
			t.Fatalf("expected 0 planned jobs after receipt suppression, got len=%d err=%v", len(after), err)
		}
		if _, err := svc.Execute(ctx, jobs[0], cfg, 22_000, nil); !errors.Is(err, extract.ErrBaseConflict) {
			t.Fatalf("expected ErrBaseConflict after receipt suppression, got %v", err)
		}
		if client.extractCalls.Load() != 0 || client.reconcileCalls.Load() != 0 || countProposals(t, st) != 0 {
			t.Fatalf("expected 0 calls & 0 proposals after receipt suppression")
		}
	})

	// Secondary blocked repo and suppressed candidate atoms MUST NEVER be sent to LLM/Embedding,
	// while authorized active repo content plans, reconciles, and commits normally.
	t.Run("SecondaryBlockedRepoExcludedAndActiveRepoSucceeds", func(t *testing.T) {
		st := openTestStore(t)
		cfg := makeCfg()
		activeRepo := model.NewRepositoryID()
		blockedRepo := model.NewRepositoryID()
		obsClean := makeObsID(0x61)
		obsBlockedRepo := makeObsID(0x62)
		obsSuppressed := makeObsID(0x63)
		suppHash := strings.Repeat("d", 64)

		var cleanAtom model.Atom
		var leakedAtom, suppAtom model.Atom
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			seedRepoRow(t, tx, activeRepo, 20, false, false)
			seedRepoRow(t, tx, blockedRepo, 21, true, false)
			seedSourceSurface(t, tx, obsClean, makeReceiptID(0x61), activeRepo, 9_000, "Clean active snippet", nil)
			seedSourceSurface(t, tx, obsBlockedRepo, makeReceiptID(0x62), blockedRepo, 9_000, "Blocked repo secret", nil)
			seedSourceSurface(t, tx, obsSuppressed, makeReceiptID(0x63), activeRepo, 9_000, "Suppressed secret", &suppHash)
			seedSuppressionHash(t, tx, suppHash, "atom", model.NewAtomID().String())

			cleanAtom = seedActiveAtom(t, tx, activeRepo, model.AtomKindFact, "WAL checkpoint policy",
				"Use bounded WAL checkpoint interval for activeRepo", 4_000, obsClean)
			leakedAtom = seedActiveAtom(t, tx, activeRepo, model.AtomKindFact, "WAL checkpoint secret",
				"CONFIDENTIAL_BLOCKED_REPO_ATOM WAL checkpoint", 4_000, obsBlockedRepo)
			suppAtom = seedActiveAtom(t, tx, activeRepo, model.AtomKindFact, "WAL checkpoint suppressed",
				"CONFIDENTIAL_SUPPRESSED_ATOM WAL checkpoint", 4_000, obsSuppressed)

			// Digest 1 in activeRepo references obs from blockedRepo -> MUST NOT be planned!
			epBad := makeClosedEpisode(&activeRepo)
			dBad := makeAtomDraft(activeRepo, model.AtomKindFact, "Cross repo leak",
				"Leaked fact from blocked secondary repo", obsBlockedRepo.String())
			digBad := makeDigest(epBad, model.SingleHopSchemaVersion, u8Ptr(90), boolPtr(true), boolPtr(false),
				[]string{obsBlockedRepo.String()}, []model.SemanticCandidate{{
					Kind:        model.CandidateKindAtomProposal,
					AtomPayload: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &dBad},
				}},
			)
			seedEpisodeAndDigest(t, tx, epBad, digBad)

			// Digest 2 in activeRepo is completely authorized and clean!
			epGood := makeClosedEpisode(&activeRepo)
			dGood := makeAtomDraft(activeRepo, model.AtomKindFact, "WAL checkpoint policy",
				"Use bounded WAL checkpoint interval in background worker", obsClean.String())
			digGood := makeDigest(epGood, model.SingleHopSchemaVersion, u8Ptr(92), boolPtr(true), boolPtr(false),
				[]string{obsClean.String()}, []model.SemanticCandidate{{
					Kind:        model.CandidateKindAtomProposal,
					AtomPayload: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &dGood},
				}},
			)
			seedEpisodeAndDigest(t, tx, epGood, digGood)
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		client := &fakeSemanticClient{
			reconcileFn: func(_ context.Context, in llm.AssetReconcileInput, _ uint64, _ llm.AdmissionFunc) (
				llm.AssetReconcileOutput, llm.Usage, error,
			) {
				for _, g := range in.Groups {
					for _, c := range g.Candidates {
						if c.CandidateID == leakedAtom.AtomID.String() || c.CandidateID == suppAtom.AtomID.String() {
							t.Errorf("blocked/suppressed candidate leaked to ReconcileAssets: %+v", c)
						}
						if strings.Contains(c.Text, "CONFIDENTIAL_") {
							t.Errorf("confidential candidate text leaked to ReconcileAssets: %q", c.Text)
						}
					}
				}
				return llm.AssetReconcileOutput{
					Ops: []llm.AssetReconcileOp{{DraftIdx: 0, Action: llm.ReconcileActionAdd}},
				}, llm.Usage{InputTokens: 60, OutputTokens: 20, Calls: 1}, nil
			},
		}
		var embedCalls atomic.Int32
		embClient := &fakeEmbeddingClient{
			model: "embed-test",
			dim:   4,
			fn: func(_ context.Context, texts []string) ([][]float32, error) {
				embedCalls.Add(1)
				for _, txt := range texts {
					if strings.Contains(txt, "CONFIDENTIAL_") || strings.Contains(txt, "Cross repo leak") {
						t.Errorf("blocked/suppressed text leaked to EmbedBatch: %q", txt)
					}
				}
				out := make([][]float32, len(texts))
				for i := range texts {
					out[i] = []float32{1, 0, 0, 0}
				}
				return out, nil
			},
		}

		svc := extract.NewService(st, client, embClient, nil, fixedClock(25_000))
		jobs, err := svc.PlanJobs(ctx, cfg, cfgHash, time.Minute, 10, 25_000)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("expected exactly 1 job (clean digest only), got len=%d err=%v", len(jobs), err)
		}
		out, err := svc.Execute(ctx, jobs[0], cfg, 26_000, nil)
		if err != nil {
			t.Fatalf("authorized active repo Execute failed: %v", err)
		}
		if out.CreatedProposals != 1 || countProposals(t, st) != 1 {
			t.Fatalf("expected 1 committed proposal for active repo, got out=%d db=%d",
				out.CreatedProposals, countProposals(t, st))
		}
		if embedCalls.Load() != 1 || client.reconcileCalls.Load() != 1 {
			t.Fatalf("expected 1 embed + 1 reconcile call for active repo, got embed=%d reconcile=%d",
				embedCalls.Load(), client.reconcileCalls.Load())
		}
		if client.lastReconcileIn == nil || len(client.lastReconcileIn.Groups) != 1 ||
			len(client.lastReconcileIn.Groups[0].Candidates) != 1 ||
			client.lastReconcileIn.Groups[0].Candidates[0].CandidateID != cleanAtom.AtomID.String() {
			t.Fatalf("expected only cleanAtom in ReconcileAssets candidates, got %+v", client.lastReconcileIn)
		}
	})
}
