package distill_test

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/memory/llm"
	"evertrace/memory/pipeline/distill"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
)

func seedRepoRow(t *testing.T, tx *store.Tx, repo model.RepositoryID, ino int64, disabled, revoked bool) {
	t.Helper()
	if err := tx.UpsertRepository(store.Repository{
		RepositoryID: repo.String(), RepositoryRevision: 1, ObjectFormat: "sha1",
		CommonDirDev: 1, CommonDirIno: ino, CurrentPath: "/workspace/repo-" + repo.String(),
		UserDisabled: disabled, TrustRevoked: revoked, RecordedAtUS: 1_000, PayloadJSON: `{}`,
	}); err != nil {
		t.Fatalf("UpsertRepository: %v", err)
	}
}

func seedSourceRecord(
	t *testing.T, tx *store.Tx, obsID model.SourceObservationID, seed uint16,
	repoID model.RepositoryID, eventTimeUS int64, text string, suppHash *string,
) {
	t.Helper()
	var rd [32]byte
	rd[0], rd[30], rd[31] = 0x55, byte(seed>>8), byte(seed&0xff)
	recID := model.SourceReceiptIDFromDigest(rd)

	span, err := model.DeriveEvidenceSpanHash(obsID, 1, text)
	if err != nil {
		t.Fatalf("DeriveEvidenceSpanHash: %v", err)
	}
	spanHex := hex.EncodeToString(span[:])
	surf := model.EvidenceSurface{
		SourceObservationRef: obsID, CanonicalizationVersion: 1, ProjectionGeneration: 1,
		ContentTrust: model.ContentTrustUserStatement, InstructionAuthority: model.InstructionAuthorityNone,
		SourceSequence: 1, CaptureCompleteness: model.CaptureCompletenessComplete,
		EventTimeUS: eventTimeUS, RecordedAtUS: eventTimeUS, SpanHash: spanHex, ProtectedText: text,
	}
	surfBytes, err := codec.MarshalCanonical(surf)
	if err != nil {
		t.Fatalf("MarshalCanonical: %v", err)
	}
	surfJSON, repoStr := string(surfBytes), repoID.String()
	if err := tx.UpsertSourceRecord(store.SourceRecord{
		SourceObservationID: obsID.String(), SourceReceiptID: recID.String(), SourceInstanceID: "si-1",
		SourceRevision: "rev-1", SourceRecordIdentity: obsID.String(), SourceSessionRef: "sess-1",
		SourceKind: "codex_session_jsonl", ObservationRole: "message", ArchiveMode: "external_indexed",
		SourceSequence: 1, CasRef: "cas:0000000000000000000000000000000000000000000000000000000000000001",
		ProtectedLength: int64(len(text)), OriginalLength: int64(len(text)),
		EventTimeUS: eventTimeUS, RecordedAtUS: eventTimeUS, RepositoryID: &repoStr,
		SurfaceText: &text, SurfaceSpanHash: &spanHex, SuppressionRefHash: suppHash,
		ReceiptJSON: `{}`, ObservationJSON: `{}`, SurfaceJSON: &surfJSON,
	}); err != nil {
		t.Fatalf("UpsertSourceRecord: %v", err)
	}
}

func seedScopePurgeRow(t *testing.T, tx *store.Tx, repo model.RepositoryID, gen int64) {
	t.Helper()
	if err := sqlite.Exec(tx.Conn(),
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
	if err := sqlite.Exec(tx.Conn(),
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

func makeConstEmbed(calls *atomic.Int32, before func(texts []string)) *fakeEmbeddingClient {
	return &fakeEmbeddingClient{
		model: "embed-test", dim: 4,
		fn: func(_ context.Context, texts []string) ([][]float32, error) {
			if calls != nil {
				calls.Add(1)
			}
			if before != nil {
				before(texts)
			}
			out := make([][]float32, len(texts))
			for i := range texts {
				out[i] = []float32{1, 0, 0, 0}
			}
			return out, nil
		},
	}
}

func seedStagingCluster(
	t *testing.T, st *store.Store, repo model.RepositoryID,
	baseSeed uint16, ino int64, suppHash *string, extraRef string,
) ([]model.SemanticDigestID, []string) {
	t.Helper()
	obs1, obs2, obs3 := makeObsID(baseSeed), makeObsID(baseSeed+1), makeObsID(baseSeed+2)
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		seedRepoRow(t, tx, repo, ino, false, false)
		seedSourceRecord(t, tx, obs1, baseSeed, repo, 10_000, "Private staging build secret", suppHash)
		seedSourceRecord(t, tx, obs2, baseSeed+1, repo, 11_000, "Private staging verify", nil)
		seedSourceRecord(t, tx, obs3, baseSeed+2, repo, 12_000, "Private staging swap", nil)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	refs1 := []string{obs1.String()}
	if extraRef != "" {
		refs1 = append(refs1, extraRef)
	}
	_, d1 := seedSignalDigest(t, st, repo, 85, "Release build staging",
		"Build release artifact in staging_dir with checksum", "1. Build in staging_dir", refs1, 10_000)
	_, d2 := seedSignalDigest(t, st, repo, 88, "Release verify staging",
		"Verify staging_dir checksum before atomic swap", "1. Verify checksum in staging_dir", []string{obs2.String()}, 11_000)
	seedSignalDigest(t, st, repo, 90, "Release swap staging",
		"Swap verified staging_dir binary atomically", "1. Swap staging_dir binary", []string{obs3.String()}, 12_000)
	return []model.SemanticDigestID{d1.SemanticDigestID, d2.SemanticDigestID}, []string{obs1.String(), obs2.String()}
}

func TestDistillAccessAndSuppressionGatesWithNilAdmit(t *testing.T) {
	ctx, cfgHash := context.Background(), [32]byte{0x7A}

	modes := []struct {
		name  string
		apply func(t *testing.T, tx *store.Tx, repo model.RepositoryID, suppHash string, delProc model.ProcedureID)
	}{
		{"user_disabled", func(t *testing.T, tx *store.Tx, repo model.RepositoryID, _ string, _ model.ProcedureID) {
			seedRepoRow(t, tx, repo, 30, true, false)
		}},
		{"trust_revoked", func(t *testing.T, tx *store.Tx, repo model.RepositoryID, _ string, _ model.ProcedureID) {
			seedRepoRow(t, tx, repo, 30, false, true)
		}},
		{"scope_purges", func(t *testing.T, tx *store.Tx, repo model.RepositoryID, _ string, _ model.ProcedureID) {
			seedScopePurgeRow(t, tx, repo, 1)
		}},
		{"suppression_hashes", func(t *testing.T, tx *store.Tx, _ model.RepositoryID, suppHash string, _ model.ProcedureID) {
			seedSuppressionHash(t, tx, suppHash, "procedure", model.NewProcedureID().String())
		}},
		{"object_deletions", func(t *testing.T, tx *store.Tx, _ model.RepositoryID, _ string, delProc model.ProcedureID) {
			if _, err := tx.ForgetObject(store.ForgetObjectRequest{
				TargetKind: "procedure", TargetID: delProc.String(), RecordedAtUS: 15_000,
				Guards: model.ObjectDeletionGuards{
					SemanticKindHash: strings.Repeat("1", 64), CanonicalPayloadHash: strings.Repeat("2", 64),
					ScopeIdentityHash: strings.Repeat("3", 64), SourceDerivationGuardHash: strings.Repeat("4", 64),
				},
			}); err != nil {
				t.Fatalf("ForgetObject: %v", err)
			}
		}},
	}

	for _, tc := range modes {
		t.Run("PreHTTP_"+tc.name, func(t *testing.T) {
			st, cfg, repo := openTestStore(t), makeDistillCfg(true), model.NewRepositoryID()
			suppHash, delProc, extraRef := strings.Repeat("e", 64), model.NewProcedureID(), ""
			if tc.name == "object_deletions" {
				extraRef = delProc.String()
			}
			digIDs, obsRefs := seedStagingCluster(t, st, repo, 101, 30, &suppHash, extraRef)

			var embedCalls atomic.Int32
			client := &fakeSemanticClient{
				distillFn: makeDistillAddFn("Safe Staging Release", digIDs, obsRefs, llm.Usage{Calls: 1}, nil),
			}
			svc := distill.NewService(st, client, makeConstEmbed(&embedCalls, nil), fixedClock(20_000))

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
			if plannedAfter, err := svc.PlanJobs(ctx, cfg, cfgHash, time.Minute, 4, 21_000); err != nil || len(plannedAfter) != 0 {
				t.Fatalf("expected 0 planned jobs after %s, got len=%d err=%v", tc.name, len(plannedAfter), err)
			}
			if cur, err := svc.IsCurrent(ctx, plannedBefore[0]); err != nil || cur {
				t.Fatalf("expected IsCurrent=false after %s, got cur=%v err=%v", tc.name, cur, err)
			}
			out, err := svc.Execute(ctx, plannedBefore[0], cfg, 22_000, nil)
			if !errors.Is(err, distill.ErrBaseConflict) {
				t.Fatalf("expected ErrBaseConflict after %s, got %v", tc.name, err)
			}
			if client.distillCalls.Load() != 0 || embedCalls.Load() != 0 || out.AppliedCount != 0 || countProposals(t, st) != 0 {
				t.Fatalf("blocked %s leaked calls/commits: distill=%d embed=%d out=%d db=%d",
					tc.name, client.distillCalls.Load(), embedCalls.Load(), out.AppliedCount, countProposals(t, st))
			}
		})

		t.Run("MidFlightDuringHTTP_"+tc.name, func(t *testing.T) {
			st, cfg, repo := openTestStore(t), makeDistillCfg(true), model.NewRepositoryID()
			suppHash, delProc, extraRef := strings.Repeat("f", 64), model.NewProcedureID(), ""
			if tc.name == "object_deletions" {
				extraRef = delProc.String()
			}
			digIDs, obsRefs := seedStagingCluster(t, st, repo, 201, 31, &suppHash, extraRef)

			client := &fakeSemanticClient{
				distillFn: makeDistillAddFn(
					"Safe Staging Release", digIDs, obsRefs,
					llm.Usage{InputTokens: 100, OutputTokens: 40, Calls: 1},
					func() {
						if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
							tc.apply(t, tx, repo, suppHash, delProc)
							return nil
						}); err != nil {
							t.Errorf("mid-flight mutate (%s): %v", tc.name, err)
						}
					},
				),
			}
			svc := distill.NewService(st, client, nil, fixedClock(20_000))
			jobs, err := svc.PlanJobs(ctx, cfg, cfgHash, time.Minute, 4, 20_000)
			if err != nil || len(jobs) != 1 {
				t.Fatalf("PlanJobs: len=%d err=%v", len(jobs), err)
			}
			out, err := svc.Execute(ctx, jobs[0], cfg, 21_000, nil)
			if client.distillCalls.Load() != 1 || !errors.Is(err, distill.ErrBaseConflict) ||
				out.AppliedCount != 0 || countProposals(t, st) != 0 {
				t.Fatalf("mid-flight %s mismatch: calls=%d err=%v out=%d db=%d",
					tc.name, client.distillCalls.Load(), err, out.AppliedCount, countProposals(t, st))
			}
		})
	}

	t.Run("MidFlightDuringEmbedBlocksDistill", func(t *testing.T) {
		st, cfg, repo := openTestStore(t), makeDistillCfg(true), model.NewRepositoryID()
		seedStagingCluster(t, st, repo, 301, 32, nil, "")
		embClient := makeConstEmbed(nil, func([]string) {
			_ = st.WithWriteTx(ctx, func(tx *store.Tx) error {
				seedRepoRow(t, tx, repo, 32, false, true)
				return nil
			})
		})
		client := &fakeSemanticClient{}
		svc := distill.NewService(st, client, embClient, fixedClock(20_000))
		jobs, err := svc.PlanJobs(ctx, cfg, cfgHash, time.Minute, 4, 20_000)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("PlanJobs: len=%d err=%v", len(jobs), err)
		}
		if _, err := svc.Execute(ctx, jobs[0], cfg, 21_000, nil); !errors.Is(err, distill.ErrBaseConflict) {
			t.Fatalf("expected ErrBaseConflict after mid-embed revoke, got %v", err)
		}
		if client.distillCalls.Load() != 0 || countProposals(t, st) != 0 {
			t.Fatalf("expected 0 distill calls and 0 proposals, got calls=%d db=%d", client.distillCalls.Load(), countProposals(t, st))
		}
	})

	t.Run("WriteTxLockReverifiesAfterPostHTTPCheck", func(t *testing.T) {
		st, cfg, repo := openTestStore(t), makeDistillCfg(false), model.NewRepositoryID()
		digIDs, obsRefs := seedStagingCluster(t, st, repo, 351, 35, nil, "")
		var httpDone atomic.Bool
		client := &fakeSemanticClient{
			distillFn: makeDistillAddFn("Safe Staging Release", digIDs, obsRefs,
				llm.Usage{InputTokens: 100, OutputTokens: 40, Calls: 1}, func() { httpDone.Store(true) }),
		}
		svc := distill.NewService(st, client, nil, fixedClock(20_000))
		jobs, err := svc.PlanJobs(ctx, cfg, cfgHash, time.Minute, 4, 20_000)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("PlanJobs: len=%d err=%v", len(jobs), err)
		}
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
		if !errors.Is(err, distill.ErrBaseConflict) || out.AppliedCount != 0 || countProposals(t, st) != 0 {
			t.Fatalf("Phase 6 WithWriteTx abort mismatch: err=%v out=%d db=%d", err, out.AppliedCount, countProposals(t, st))
		}
	})

	t.Run("SecondaryBlockedExcludedAndActiveRepoSucceeds", func(t *testing.T) {
		st, cfg := openTestStore(t), makeDistillCfg(true)
		activeRepo, blockedRepo := model.NewRepositoryID(), model.NewRepositoryID()
		obs1, obs2, obs3 := makeObsID(401), makeObsID(402), makeObsID(403)
		obsBlocked, obsSupp := makeObsID(404), makeObsID(405)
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

		seedSignalDigest(t, st, activeRepo, 90, "CONFIDENTIAL_BLOCKED_DIGEST",
			"CONFIDENTIAL_BLOCKED_INSIGHT staging_dir", "1. Secret", []string{obsBlocked.String()}, 9_000)
		_, d1 := seedSignalDigest(t, st, activeRepo, 85, "Authorized Staging Release build",
			"Build release artifact in staging_dir with checksum", "1. Build in staging_dir", []string{obs1.String()}, 10_000)
		_, d2 := seedSignalDigest(t, st, activeRepo, 88, "Authorized Staging Release verify",
			"Verify staging_dir checksum before atomic swap", "1. Verify checksum in staging_dir", []string{obs2.String()}, 11_000)
		seedSignalDigest(t, st, activeRepo, 90, "Authorized Staging Release swap",
			"Swap verified staging_dir binary atomically", "1. Swap staging_dir binary", []string{obs3.String()}, 12_000)

		var embedCalls atomic.Int32
		embClient := makeConstEmbed(&embedCalls, func(texts []string) {
			for _, txt := range texts {
				if strings.Contains(txt, "CONFIDENTIAL_") {
					t.Errorf("blocked/suppressed content leaked to EmbedBatch: %q", txt)
				}
			}
		})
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
		out, err := svc.Execute(ctx, leaseTestJob(t, st, jobs[0]), cfg, 26_000, nil)
		if err != nil {
			t.Fatalf("authorized active repo Execute failed: %v", err)
		}
		if out.AppliedCount != 1 || countProposals(t, st) != 1 || embedCalls.Load() != 1 || client.distillCalls.Load() != 1 {
			t.Fatalf("active repo result mismatch: out=%d db=%d embed=%d distill=%d",
				out.AppliedCount, countProposals(t, st), embedCalls.Load(), client.distillCalls.Load())
		}
		if client.lastInput == nil || len(client.lastInput.ExistingProcedures) != 1 ||
			client.lastInput.ExistingProcedures[0].CandidateID != cleanProc.ProcedureID.String() {
			t.Fatalf("expected only cleanProc in DistillProcedures existing list, got %+v", client.lastInput)
		}
	})
}
