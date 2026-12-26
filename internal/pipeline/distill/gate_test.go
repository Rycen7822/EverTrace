package distill_test

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/distill"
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

func seedSourceRecord(
	t *testing.T,
	tx *store.Tx,
	obsID model.SourceObservationID,
	seed uint16,
	repoID model.RepositoryID,
	eventTimeUS int64,
	text string,
	suppHash *string,
) {
	t.Helper()
	var rd [32]byte
	rd[0] = 0x55
	rd[30] = byte(seed >> 8)
	rd[31] = byte(seed & 0xff)
	recID := model.SourceReceiptIDFromDigest(rd)

	span, err := model.DeriveEvidenceSpanHash(obsID, 1, text)
	if err != nil {
		t.Fatalf("DeriveEvidenceSpanHash: %v", err)
	}
	spanHex := hex.EncodeToString(span[:])
	surf := model.EvidenceSurface{
		SourceObservationRef:    obsID,
		CanonicalizationVersion: 1,
		ProjectionGeneration:    1,
		ContentTrust:            model.ContentTrustUserStatement,
		InstructionAuthority:    model.InstructionAuthorityNone,
		SourceSequence:          1,
		CaptureCompleteness:     model.CaptureCompletenessComplete,
		EventTimeUS:             eventTimeUS,
		RecordedAtUS:            eventTimeUS,
		SpanHash:                spanHex,
		ProtectedText:           text,
	}
	surfBytes, err := codec.MarshalCanonical(surf)
	if err != nil {
		t.Fatalf("MarshalCanonical: %v", err)
	}
	surfJSON := string(surfBytes)
	repoStr := repoID.String()
	if err := tx.UpsertSourceRecord(store.SourceRecord{
		SourceObservationID:  obsID.String(),
		SourceReceiptID:      recID.String(),
		SourceInstanceID:     "si-1",
		SourceRevision:       "rev-1",
		SourceRecordIdentity: obsID.String(),
		SourceSessionRef:     "sess-1",
		SourceKind:           "codex_session_jsonl",
		ObservationRole:      "message",
		ArchiveMode:          "external_indexed",
		SourceSequence:       1,
		CasRef:               "cas:0000000000000000000000000000000000000000000000000000000000000001",
		ProtectedLength:      int64(len(text)),
		OriginalLength:       int64(len(text)),
		EventTimeUS:          eventTimeUS,
		RecordedAtUS:         eventTimeUS,
		RepositoryID:         &repoStr,
		SurfaceText:          &text,
		SurfaceSpanHash:      &spanHex,
		SuppressionRefHash:   suppHash,
		ReceiptJSON:          `{}`,
		ObservationJSON:      `{}`,
		SurfaceJSON:          &surfJSON,
	}); err != nil {
		t.Fatalf("UpsertSourceRecord: %v", err)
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

func TestDistillAccessAndSuppressionGatesWithNilAdmit(t *testing.T) {
	ctx := context.Background()
	cfgHash := [32]byte{0x7A}
	makeCfg := func() config.Config {
		cfg := config.DefaultConfig()
		cfg.Llm.Enabled = true
		cfg.Llm.Model = "test-model"
		cfg.Embedding.Enabled = true
		cfg.Embedding.Model = "embed-test"
		cfg.Embedding.Dimensions = 4
		cfg.Dreaming.ProcedureDistillationMode = config.ProcedureDistillationClusteredAuto
		return cfg
	}

	type blockMode struct {
		name  string
		apply func(t *testing.T, tx *store.Tx, repo model.RepositoryID, suppHash string, delProc model.ProcedureID)
	}
	modes := []blockMode{
		{
			name: "user_disabled",
			apply: func(t *testing.T, tx *store.Tx, repo model.RepositoryID, _ string, _ model.ProcedureID) {
				seedRepoRow(t, tx, repo, 30, true, false)
			},
		},
		{
			name: "trust_revoked",
			apply: func(t *testing.T, tx *store.Tx, repo model.RepositoryID, _ string, _ model.ProcedureID) {
				seedRepoRow(t, tx, repo, 30, false, true)
			},
		},
		{
			name: "scope_purges",
			apply: func(t *testing.T, tx *store.Tx, repo model.RepositoryID, _ string, _ model.ProcedureID) {
				seedScopePurgeRow(t, tx, repo, 1)
			},
		},
		{
			name: "suppression_hashes",
			apply: func(t *testing.T, tx *store.Tx, _ model.RepositoryID, suppHash string, _ model.ProcedureID) {
				seedSuppressionHash(t, tx, suppHash, "procedure", model.NewProcedureID().String())
			},
		},
		{
			name: "object_deletions",
			apply: func(t *testing.T, tx *store.Tx, _ model.RepositoryID, _ string, delProc model.ProcedureID) {
				if _, err := tx.ForgetObject(store.ForgetObjectRequest{
					TargetKind:   "procedure",
					TargetID:     delProc.String(),
					RecordedAtUS: 15_000,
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
		t.Run("PreHTTP_"+tc.name, func(t *testing.T) {
			st := openTestStore(t)
			cfg := makeCfg()
			repo := model.NewRepositoryID()
			obs1, obs2, obs3 := makeObsID(101), makeObsID(102), makeObsID(103)
			suppHash := strings.Repeat("e", 64)
			delProc := model.NewProcedureID()

			if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
				seedRepoRow(t, tx, repo, 30, false, false)
				seedSourceRecord(t, tx, obs1, 101, repo, 10_000, "Private staging build secret", &suppHash)
				seedSourceRecord(t, tx, obs2, 102, repo, 11_000, "Private staging verify", nil)
				seedSourceRecord(t, tx, obs3, 103, repo, 12_000, "Private staging swap", nil)
				return nil
			}); err != nil {
				t.Fatal(err)
			}

			refs1 := []string{obs1.String()}
			if tc.name == "object_deletions" {
				refs1 = append(refs1, delProc.String())
			}
			_, d1 := seedSignalDigest(t, st, repo, 85, "Release build staging",
				"Build release artifact in staging_dir with checksum", "1. Build in staging_dir", refs1, 10_000)
			_, d2 := seedSignalDigest(t, st, repo, 88, "Release verify staging",
				"Verify staging_dir checksum before atomic swap", "1. Verify checksum in staging_dir",
				[]string{obs2.String()}, 11_000)
			_, _ = seedSignalDigest(t, st, repo, 90, "Release swap staging",
				"Swap verified staging_dir binary atomically", "1. Swap staging_dir binary",
				[]string{obs3.String()}, 12_000)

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
				distillFn: func(context.Context, llm.ProcedureDistillInput, uint64, llm.AdmissionFunc) (
					llm.ProcedureDistillOutput, llm.Usage, error,
				) {
					proc := sampleProcedureContent("Safe Staging Release")
					return llm.ProcedureDistillOutput{
						Ops: []llm.ProcedureDistillationOp{{
							Action:            llm.DistillActionAdd,
							SupportingDigests: []string{d1.SemanticDigestID.String(), d2.SemanticDigestID.String()},
							SupportingRefs:    []string{obs1.String(), obs2.String()},
							Procedure:         &proc,
						}},
					}, llm.Usage{Calls: 1}, nil
				},
			}
			svc := distill.NewService(st, client, embClient, fixedClock(20_000))

			plannedBefore, err := svc.PlanJobs(ctx, cfg, cfgHash, time.Minute, 4, 20_000)
			if err != nil || len(plannedBefore) != 1 {
				t.Fatalf("PlanJobs before block: len=%d err=%v", len(plannedBefore), err)
			}

			if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
				tc.apply(t, tx, repo, suppHash, delProc)
				return nil
			}); err != nil {
				t.Fatal(err)
			}

			// 1. PlanJobs MUST return 0 jobs!
			plannedAfter, err := svc.PlanJobs(ctx, cfg, cfgHash, time.Minute, 4, 21_000)
			if err != nil || len(plannedAfter) != 0 {
				t.Fatalf("expected 0 planned jobs after %s, got len=%d err=%v", tc.name, len(plannedAfter), err)
			}

			// 2. IsCurrent MUST return false!
			cur, err := svc.IsCurrent(ctx, plannedBefore[0])
			if err != nil || cur {
				t.Fatalf("expected IsCurrent=false after %s, got cur=%v err=%v", tc.name, cur, err)
			}

			// 3. Execute with admit == nil MUST abort with ErrBaseConflict, 0 HTTP/embed calls, 0 proposals!
			out, err := svc.Execute(ctx, plannedBefore[0], cfg, 22_000, nil)
			if !errors.Is(err, distill.ErrBaseConflict) {
				t.Fatalf("expected ErrBaseConflict after %s, got %v", tc.name, err)
			}
			if client.distillCalls.Load() != 0 || embedCalls.Load() != 0 {
				t.Fatalf("expected 0 outbound calls after %s, got distill=%d embed=%d",
					tc.name, client.distillCalls.Load(), embedCalls.Load())
			}
			if out.AppliedCount != 0 || countProposals(t, st) != 0 {
				t.Fatalf("expected 0 committed proposals after %s, got out=%d db=%d",
					tc.name, out.AppliedCount, countProposals(t, st))
			}
		})

		// Mid-flight block during DistillProcedures HTTP call MUST abort commit with ErrBaseConflict and 0 proposals!
		t.Run("MidFlightDuringHTTP_"+tc.name, func(t *testing.T) {
			st := openTestStore(t)
			cfg := makeCfg()
			repo := model.NewRepositoryID()
			obs1, obs2, obs3 := makeObsID(201), makeObsID(202), makeObsID(203)
			suppHash := strings.Repeat("f", 64)
			delProc := model.NewProcedureID()

			if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
				seedRepoRow(t, tx, repo, 31, false, false)
				seedSourceRecord(t, tx, obs1, 201, repo, 10_000, "Staging build", &suppHash)
				seedSourceRecord(t, tx, obs2, 202, repo, 11_000, "Staging verify", nil)
				seedSourceRecord(t, tx, obs3, 203, repo, 12_000, "Staging swap", nil)
				return nil
			}); err != nil {
				t.Fatal(err)
			}

			refs1 := []string{obs1.String()}
			if tc.name == "object_deletions" {
				refs1 = append(refs1, delProc.String())
			}
			_, d1 := seedSignalDigest(t, st, repo, 85, "Release build staging",
				"Build release artifact in staging_dir with checksum", "1. Build in staging_dir", refs1, 10_000)
			_, d2 := seedSignalDigest(t, st, repo, 88, "Release verify staging",
				"Verify staging_dir checksum before atomic swap", "1. Verify checksum in staging_dir",
				[]string{obs2.String()}, 11_000)
			_, _ = seedSignalDigest(t, st, repo, 90, "Release swap staging",
				"Swap verified staging_dir binary atomically", "1. Swap staging_dir binary",
				[]string{obs3.String()}, 12_000)

			client := &fakeSemanticClient{
				distillFn: func(context.Context, llm.ProcedureDistillInput, uint64, llm.AdmissionFunc) (
					llm.ProcedureDistillOutput, llm.Usage, error,
				) {
					if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
						tc.apply(t, tx, repo, suppHash, delProc)
						return nil
					}); err != nil {
						t.Errorf("mid-flight mutate (%s): %v", tc.name, err)
					}
					proc := sampleProcedureContent("Safe Staging Release")
					return llm.ProcedureDistillOutput{
						Ops: []llm.ProcedureDistillationOp{{
							Action:            llm.DistillActionAdd,
							SupportingDigests: []string{d1.SemanticDigestID.String(), d2.SemanticDigestID.String()},
							SupportingRefs:    []string{obs1.String(), obs2.String()},
							Procedure:         &proc,
						}},
					}, llm.Usage{InputTokens: 100, OutputTokens: 40, Calls: 1}, nil
				},
			}
			svc := distill.NewService(st, client, nil, fixedClock(20_000))
			jobs, err := svc.PlanJobs(ctx, cfg, cfgHash, time.Minute, 4, 20_000)
			if err != nil || len(jobs) != 1 {
				t.Fatalf("PlanJobs: len=%d err=%v", len(jobs), err)
			}
			out, err := svc.Execute(ctx, jobs[0], cfg, 21_000, nil)
			if client.distillCalls.Load() != 1 {
				t.Fatalf("expected 1 mid-flight DistillProcedures call for %s, got %d",
					tc.name, client.distillCalls.Load())
			}
			if !errors.Is(err, distill.ErrBaseConflict) {
				t.Fatalf("expected ErrBaseConflict on mid-flight %s, got %v", tc.name, err)
			}
			if out.AppliedCount != 0 || countProposals(t, st) != 0 {
				t.Fatalf("expected 0 committed proposals on mid-flight %s, got out=%d db=%d",
					tc.name, out.AppliedCount, countProposals(t, st))
			}
		})
	}

	// Mid-flight disable during EmbedBatch MUST block DistillProcedures (0 distill calls, 0 proposals).
	t.Run("MidFlightDuringEmbedBlocksDistill", func(t *testing.T) {
		st := openTestStore(t)
		cfg := makeCfg()
		repo := model.NewRepositoryID()
		obs1, obs2, obs3 := makeObsID(301), makeObsID(302), makeObsID(303)
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			seedRepoRow(t, tx, repo, 32, false, false)
			seedSourceRecord(t, tx, obs1, 301, repo, 10_000, "Staging build", nil)
			seedSourceRecord(t, tx, obs2, 302, repo, 11_000, "Staging verify", nil)
			seedSourceRecord(t, tx, obs3, 303, repo, 12_000, "Staging swap", nil)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		seedSignalDigest(t, st, repo, 85, "Release build staging",
			"Build release artifact in staging_dir", "1. Build in staging_dir", []string{obs1.String()}, 10_000)
		seedSignalDigest(t, st, repo, 88, "Release verify staging",
			"Verify staging_dir checksum", "1. Verify staging_dir", []string{obs2.String()}, 11_000)
		seedSignalDigest(t, st, repo, 90, "Release swap staging",
			"Swap verified staging_dir binary", "1. Swap staging_dir", []string{obs3.String()}, 12_000)

		embClient := &fakeEmbeddingClient{
			model: "embed-test",
			dim:   4,
			fn: func(_ context.Context, texts []string) ([][]float32, error) {
				_ = st.WithWriteTx(ctx, func(tx *store.Tx) error {
					seedRepoRow(t, tx, repo, 32, false, true)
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
		svc := distill.NewService(st, client, embClient, fixedClock(20_000))
		jobs, err := svc.PlanJobs(ctx, cfg, cfgHash, time.Minute, 4, 20_000)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("PlanJobs: len=%d err=%v", len(jobs), err)
		}
		if _, err := svc.Execute(ctx, jobs[0], cfg, 21_000, nil); !errors.Is(err, distill.ErrBaseConflict) {
			t.Fatalf("expected ErrBaseConflict after mid-embed revoke, got %v", err)
		}
		if client.distillCalls.Load() != 0 {
			t.Fatalf("expected 0 DistillProcedures calls after mid-embed revoke, got %d", client.distillCalls.Load())
		}
		if countProposals(t, st) != 0 {
			t.Fatalf("expected 0 committed proposals, got %d", countProposals(t, st))
		}
	})

	// Mutation landing AFTER Phase 5 admission and BEFORE Phase 6 WithWriteTx MUST STILL abort with 0 proposals.
	t.Run("WriteTxLockReverifiesAfterPostHTTPCheck", func(t *testing.T) {
		st := openTestStore(t)
		cfg := makeCfg()
		cfg.Embedding.Enabled = false
		repo := model.NewRepositoryID()
		obs1, obs2, obs3 := makeObsID(351), makeObsID(352), makeObsID(353)
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			seedRepoRow(t, tx, repo, 35, false, false)
			seedSourceRecord(t, tx, obs1, 351, repo, 10_000, "Staging build", nil)
			seedSourceRecord(t, tx, obs2, 352, repo, 11_000, "Staging verify", nil)
			seedSourceRecord(t, tx, obs3, 353, repo, 12_000, "Staging swap", nil)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		_, d1 := seedSignalDigest(t, st, repo, 85, "Release build staging",
			"Build release artifact in staging_dir", "1. Build in staging_dir", []string{obs1.String()}, 10_000)
		_, d2 := seedSignalDigest(t, st, repo, 88, "Release verify staging",
			"Verify staging_dir checksum", "1. Verify staging_dir", []string{obs2.String()}, 11_000)
		seedSignalDigest(t, st, repo, 90, "Release swap staging",
			"Swap verified staging_dir binary", "1. Swap staging_dir", []string{obs3.String()}, 12_000)

		var httpDone atomic.Bool
		client := &fakeSemanticClient{
			distillFn: func(context.Context, llm.ProcedureDistillInput, uint64, llm.AdmissionFunc) (
				llm.ProcedureDistillOutput, llm.Usage, error,
			) {
				httpDone.Store(true)
				proc := sampleProcedureContent("Safe Staging Release")
				return llm.ProcedureDistillOutput{
					Ops: []llm.ProcedureDistillationOp{{
						Action:            llm.DistillActionAdd,
						SupportingDigests: []string{d1.SemanticDigestID.String(), d2.SemanticDigestID.String()},
						SupportingRefs:    []string{obs1.String(), obs2.String()},
						Procedure:         &proc,
					}},
				}, llm.Usage{InputTokens: 100, OutputTokens: 40, Calls: 1}, nil
			},
		}
		svc := distill.NewService(st, client, nil, fixedClock(20_000))
		jobs, err := svc.PlanJobs(ctx, cfg, cfgHash, time.Minute, 4, 20_000)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("PlanJobs: len=%d err=%v", len(jobs), err)
		}
		// Mutate repo right after Phase 5 DB check passes, right before Phase 6 WithWriteTx!
		admitMutate := func(context.Context, []string) error {
			if !httpDone.Load() {
				return nil
			}
			return st.WithWriteTx(ctx, func(tx *store.Tx) error {
				seedRepoRow(t, tx, repo, 35, true, false)
				return nil
			})
		}
		out, err := svc.Execute(ctx, jobs[0], cfg, 21_000, admitMutate)
		if !errors.Is(err, distill.ErrBaseConflict) {
			t.Fatalf("expected ErrBaseConflict from Phase 6 WithWriteTx, got %v", err)
		}
		if out.AppliedCount != 0 || countProposals(t, st) != 0 {
			t.Fatalf("expected 0 proposals from Phase 6 WithWriteTx abort, got out=%d db=%d",
				out.AppliedCount, countProposals(t, st))
		}
	})

	// Secondary blocked repo digests/procedures and suppressed existing procedures MUST NEVER
	// be embedded or sent to DistillProcedures, while authorized active repos distill normally.
	t.Run("SecondaryBlockedExcludedAndActiveRepoSucceeds", func(t *testing.T) {
		st := openTestStore(t)
		cfg := makeCfg()
		activeRepo := model.NewRepositoryID()
		blockedRepo := model.NewRepositoryID()
		obs1, obs2, obs3 := makeObsID(401), makeObsID(402), makeObsID(403)
		obsBlocked := makeObsID(404)
		obsSupp := makeObsID(405)
		suppHash := strings.Repeat("9", 64)

		var cleanProc model.ProcedureRevision
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			seedRepoRow(t, tx, activeRepo, 40, false, false)
			seedRepoRow(t, tx, blockedRepo, 41, false, true)
			seedSourceRecord(t, tx, obs1, 401, activeRepo, 10_000, "Clean staging build", nil)
			seedSourceRecord(t, tx, obs2, 402, activeRepo, 11_000, "Clean staging verify", nil)
			seedSourceRecord(t, tx, obs3, 403, activeRepo, 12_000, "Clean staging swap", nil)
			seedSourceRecord(t, tx, obsBlocked, 404, blockedRepo, 12_500, "Blocked repo secret", nil)
			seedSourceRecord(t, tx, obsSupp, 405, activeRepo, 12_600, "Suppressed secret", &suppHash)
			seedSuppressionHash(t, tx, suppHash, "procedure", model.NewProcedureID().String())

			cleanProc = seedActiveProcedure(t, tx, activeRepo, "Authorized Staging Release",
				model.ProcedureActiveProbationary, 5_000, obs1.String())
			seedActiveProcedure(t, tx, activeRepo, "CONFIDENTIAL_BLOCKED_REPO_PROC",
				model.ProcedureActiveProbationary, 5_000, obsBlocked.String())
			seedActiveProcedure(t, tx, activeRepo, "CONFIDENTIAL_SUPPRESSED_PROC",
				model.ProcedureActiveProbationary, 5_000, obsSupp.String())
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		// Seed 1 digest touching blockedRepo + 3 clean digests in activeRepo!
		seedSignalDigest(t, st, activeRepo, 90, "CONFIDENTIAL_BLOCKED_DIGEST",
			"CONFIDENTIAL_BLOCKED_INSIGHT staging_dir", "1. Secret", []string{obsBlocked.String()}, 9_000)
		_, d1 := seedSignalDigest(t, st, activeRepo, 85, "Authorized Staging Release build",
			"Build release artifact in staging_dir with checksum", "1. Build in staging_dir",
			[]string{obs1.String()}, 10_000)
		_, d2 := seedSignalDigest(t, st, activeRepo, 88, "Authorized Staging Release verify",
			"Verify staging_dir checksum before atomic swap", "1. Verify checksum in staging_dir",
			[]string{obs2.String()}, 11_000)
		_, _ = seedSignalDigest(t, st, activeRepo, 90, "Authorized Staging Release swap",
			"Swap verified staging_dir binary atomically", "1. Swap staging_dir binary",
			[]string{obs3.String()}, 12_000)

		var embedCalls atomic.Int32
		embClient := &fakeEmbeddingClient{
			model: "embed-test",
			dim:   4,
			fn: func(_ context.Context, texts []string) ([][]float32, error) {
				embedCalls.Add(1)
				for _, txt := range texts {
					if strings.Contains(txt, "CONFIDENTIAL_") {
						t.Errorf("blocked/suppressed content leaked to EmbedBatch: %q", txt)
					}
				}
				out := make([][]float32, len(texts))
				for i := range texts {
					out[i] = []float32{1, 0, 0, 0}
				}
				return out, nil
			},
		}
		client := &fakeSemanticClient{
			distillFn: func(_ context.Context, in llm.ProcedureDistillInput, _ uint64, _ llm.AdmissionFunc) (
				llm.ProcedureDistillOutput, llm.Usage, error,
			) {
				for _, d := range in.NewDigests {
					if strings.Contains(d.EpisodeLabel, "CONFIDENTIAL_") {
						t.Errorf("blocked digest leaked to DistillProcedures: %+v", d)
					}
				}
				for _, p := range in.ExistingProcedures {
					if strings.Contains(p.Title, "CONFIDENTIAL_") {
						t.Errorf("blocked/suppressed procedure leaked to DistillProcedures: %+v", p)
					}
				}
				proc := sampleProcedureContent("Verified Staging Release Procedure")
				return llm.ProcedureDistillOutput{
					Ops: []llm.ProcedureDistillationOp{{
						Action:            llm.DistillActionAdd,
						SupportingDigests: []string{d1.SemanticDigestID.String(), d2.SemanticDigestID.String()},
						SupportingRefs:    []string{obs1.String(), obs2.String()},
						Procedure:         &proc,
					}},
				}, llm.Usage{InputTokens: 120, OutputTokens: 50, Calls: 1}, nil
			},
		}

		svc := distill.NewService(st, client, embClient, fixedClock(25_000))
		jobs, err := svc.PlanJobs(ctx, cfg, cfgHash, time.Minute, 10, 25_000)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("expected 1 job for active repo, got len=%d err=%v", len(jobs), err)
		}
		out, err := svc.Execute(ctx, jobs[0], cfg, 26_000, nil)
		if err != nil {
			t.Fatalf("authorized active repo Execute failed: %v", err)
		}
		if out.AppliedCount != 1 || countProposals(t, st) != 1 {
			t.Fatalf("expected 1 committed procedure proposal, got out=%d db=%d",
				out.AppliedCount, countProposals(t, st))
		}
		if embedCalls.Load() != 1 || client.distillCalls.Load() != 1 {
			t.Fatalf("expected 1 embed + 1 distill call, got embed=%d distill=%d",
				embedCalls.Load(), client.distillCalls.Load())
		}
		if client.lastInput == nil || len(client.lastInput.ExistingProcedures) != 1 ||
			client.lastInput.ExistingProcedures[0].CandidateID != cleanProc.ProcedureID.String() {
			t.Fatalf("expected only cleanProc in DistillProcedures existing list, got %+v", client.lastInput)
		}
	})
}
