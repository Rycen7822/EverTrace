package extract_test

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/core/model"
	"evertrace/memory/llm"
	"evertrace/memory/pipeline/extract"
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

func makeConstEmbed(calls *atomic.Int32, before func([]string)) *fakeEmbeddingClient {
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

func seedGateDigest(
	t *testing.T, st *store.Store, repo model.RepositoryID, ino int64, seed byte,
	surfText string, suppHash *string, withActiveAtom bool, extraRef string,
) {
	t.Helper()
	obs, rec := makeObsID(seed), makeReceiptID(seed)
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		seedRepoRow(t, tx, repo, ino, false, false)
		seedSourceSurface(t, tx, obs, rec, repo, 9_000, surfText, suppHash)
		if withActiveAtom {
			seedActiveAtom(t, tx, repo, model.AtomKindFact, "Retry policy",
				"Use bounded exponential retry backoff on transient errors", 5_000, obs)
		}
		refs := []string{obs.String()}
		if extraRef != "" {
			refs = append(refs, extraRef)
		}
		ep := makeClosedEpisode(&repo)
		d := makeAtomDraft(repo, model.AtomKindFact, "Retry policy",
			"Use bounded exponential retry backoff in workers", obs.String())
		dig := makeDigest(ep, model.SingleHopSchemaVersion, u8Ptr(90), boolPtr(true), boolPtr(false),
			refs, []model.SemanticCandidate{atomCandidate(d)})
		seedEpisodeAndDigest(t, tx, ep, dig)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestExtractAccessAndSuppressionGatesWithNilAdmit(t *testing.T) {
	ctx, cfgHash := context.Background(), [32]byte{0x44}
	modes := []struct {
		name  string
		apply func(t *testing.T, tx *store.Tx, repo model.RepositoryID, suppHash string, delAtom model.AtomID)
	}{
		{"user_disabled", func(t *testing.T, tx *store.Tx, repo model.RepositoryID, _ string, _ model.AtomID) {
			seedRepoRow(t, tx, repo, 10, true, false)
		}},
		{"trust_revoked", func(t *testing.T, tx *store.Tx, repo model.RepositoryID, _ string, _ model.AtomID) {
			seedRepoRow(t, tx, repo, 10, false, true)
		}},
		{"scope_purges", func(t *testing.T, tx *store.Tx, repo model.RepositoryID, _ string, _ model.AtomID) {
			seedScopePurgeRow(t, tx, repo, 1)
		}},
		{"suppression_hashes", func(t *testing.T, tx *store.Tx, _ model.RepositoryID, suppHash string, _ model.AtomID) {
			seedSuppressionHash(t, tx, suppHash, "atom", model.NewAtomID().String())
		}},
		{"object_deletions", func(t *testing.T, tx *store.Tx, _ model.RepositoryID, _ string, delAtom model.AtomID) {
			if _, err := tx.ForgetObject(store.ForgetObjectRequest{
				TargetKind: "atom", TargetID: delAtom.String(), RecordedAtUS: 12_000, Guards: testDeletionGuards("1"),
			}); err != nil {
				t.Fatalf("ForgetObject: %v", err)
			}
		}},
	}

	for _, tc := range modes {
		t.Run("PreHTTP_"+tc.name, func(t *testing.T) {
			st, cfg, repo := openTestStore(t), makeExtractCfg(true, 4), model.NewRepositoryID()
			suppHash, delAtom, extraRef := strings.Repeat("a", 64), model.NewAtomID(), ""
			if tc.name == "object_deletions" {
				extraRef = delAtom.String()
			}
			seedGateDigest(t, st, repo, 10, 0x51, "Private repo secret token", &suppHash, true, extraRef)

			var embedCalls atomic.Int32
			client := &fakeSemanticClient{
				reconcileFn: func(context.Context, llm.AssetReconcileInput, uint64, llm.AdmissionFunc) (
					llm.AssetReconcileOutput, llm.Usage, error,
				) {
					return llm.AssetReconcileOutput{Ops: []llm.AssetReconcileOp{{DraftIdx: 0, Action: llm.ReconcileActionAdd}}},
						llm.Usage{Calls: 1}, nil
				},
			}
			svc := extract.NewService(st, client, makeConstEmbed(&embedCalls, nil), fixedClock(20_000))

			plannedBefore, err := svc.PlanJobs(ctx, cfg, cfgHash, time.Minute, 4, 20_000)
			if err != nil || len(plannedBefore) != 1 {
				t.Fatalf("PlanJobs before block: len=%d err=%v", len(plannedBefore), err)
			}
			if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
				tc.apply(t, tx, repo, suppHash, delAtom)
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
			if !errors.Is(err, extract.ErrBaseConflict) || client.reconcileCalls.Load() != 0 || embedCalls.Load() != 0 ||
				out.CreatedProposals != 0 || countProposals(t, st) != 0 {
				t.Fatalf("blocked %s leaked calls/commits: err=%v reconcile=%d embed=%d out=%d db=%d",
					tc.name, err, client.reconcileCalls.Load(), embedCalls.Load(), out.CreatedProposals, countProposals(t, st))
			}
		})

		t.Run("MidFlightDuringHTTP_"+tc.name, func(t *testing.T) {
			st, cfg, repo := openTestStore(t), makeExtractCfg(true, 4), model.NewRepositoryID()
			suppHash, delAtom, extraRef := strings.Repeat("b", 64), model.NewAtomID(), ""
			if tc.name == "object_deletions" {
				extraRef = delAtom.String()
			}
			seedGateDigest(t, st, repo, 11, 0x52, "Retry backoff snippet", &suppHash, true, extraRef)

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
					return llm.AssetReconcileOutput{Ops: []llm.AssetReconcileOp{{DraftIdx: 0, Action: llm.ReconcileActionAdd}}},
						llm.Usage{InputTokens: 50, OutputTokens: 10, Calls: 1}, nil
				},
			}
			svc := extract.NewService(st, client, nil, fixedClock(20_000))
			jobs, err := svc.PlanJobs(ctx, cfg, cfgHash, time.Minute, 4, 20_000)
			if err != nil || len(jobs) != 1 {
				t.Fatalf("PlanJobs: len=%d err=%v", len(jobs), err)
			}
			out, err := svc.Execute(ctx, jobs[0], cfg, 21_000, nil)
			if client.reconcileCalls.Load() != 1 || !errors.Is(err, extract.ErrBaseConflict) ||
				out.CreatedProposals != 0 || countProposals(t, st) != 0 {
				t.Fatalf("mid-flight %s mismatch: calls=%d err=%v out=%d db=%d",
					tc.name, client.reconcileCalls.Load(), err, out.CreatedProposals, countProposals(t, st))
			}
		})
	}

	t.Run("MidFlightDuringEmbedBlocksReconcile", func(t *testing.T) {
		st, cfg, repo := openTestStore(t), makeExtractCfg(true, 4), model.NewRepositoryID()
		seedGateDigest(t, st, repo, 12, 0x53, "Retry backoff", nil, true, "")
		embClient := makeConstEmbed(nil, func([]string) {
			_ = st.WithWriteTx(ctx, func(tx *store.Tx) error {
				seedRepoRow(t, tx, repo, 12, true, false)
				return nil
			})
		})
		client := &fakeSemanticClient{}
		svc := extract.NewService(st, client, embClient, fixedClock(20_000))
		jobs, err := svc.PlanJobs(ctx, cfg, cfgHash, time.Minute, 4, 20_000)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("PlanJobs: len=%d err=%v", len(jobs), err)
		}
		if _, err := svc.Execute(ctx, jobs[0], cfg, 21_000, nil); !errors.Is(err, extract.ErrBaseConflict) ||
			client.reconcileCalls.Load() != 0 || countProposals(t, st) != 0 {
			t.Fatalf("mid-embed disable mismatch: err=%v calls=%d db=%d", err, client.reconcileCalls.Load(), countProposals(t, st))
		}
	})

	t.Run("WriteTxLockReverifiesAfterPostHTTPCheck", func(t *testing.T) {
		st, cfg, repo := openTestStore(t), makeExtractCfg(false, 0), model.NewRepositoryID()
		seedGateDigest(t, st, repo, 19, 0x59, "WriteTx race", nil, false, "")
		svc := extract.NewService(st, &fakeSemanticClient{}, nil, fixedClock(20_000))
		jobs, err := svc.PlanJobs(ctx, cfg, cfgHash, time.Minute, 4, 20_000)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("PlanJobs: len=%d err=%v", len(jobs), err)
		}
		admitMutate := func(context.Context, []string) error {
			return st.WithWriteTx(ctx, func(tx *store.Tx) error {
				seedRepoRow(t, tx, repo, 19, false, true)
				return nil
			})
		}
		out, err := svc.Execute(ctx, jobs[0], cfg, 21_000, admitMutate)
		if !errors.Is(err, extract.ErrBaseConflict) || out.CreatedProposals != 0 || countProposals(t, st) != 0 {
			t.Fatalf("Phase 5 WithWriteTx abort mismatch: err=%v out=%d db=%d", err, out.CreatedProposals, countProposals(t, st))
		}
	})

	t.Run("SuppressedViaSourceReceiptRef", func(t *testing.T) {
		st, cfg, repo := openTestStore(t), makeExtractCfg(true, 4), model.NewRepositoryID()
		obs, rec, suppHash := makeObsID(0x71), makeReceiptID(0x71), strings.Repeat("7", 64)
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			seedRepoRow(t, tx, repo, 31, false, false)
			seedSourceSurface(t, tx, obs, rec, repo, 9_000, "Secret receipt payload", &suppHash)
			ep := makeClosedEpisode(&repo)
			d := makeAtomDraft(repo, model.AtomKindFact, "Receipt secret",
				"Confidential detail backed only by receipt ref", rec.String())
			dig := makeDigest(ep, model.SingleHopSchemaVersion, u8Ptr(90), boolPtr(true), boolPtr(false),
				[]string{rec.String()}, []model.SemanticCandidate{atomCandidate(d)})
			seedEpisodeAndDigest(t, tx, ep, dig)
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		client := &fakeSemanticClient{}
		svc := extract.NewService(st, client, nil, fixedClock(20_000))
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
		if _, err := svc.Execute(ctx, jobs[0], cfg, 22_000, nil); !errors.Is(err, extract.ErrBaseConflict) ||
			client.reconcileCalls.Load() != 0 || countProposals(t, st) != 0 {
			t.Fatalf("receipt suppression mismatch: err=%v calls=%d db=%d", err, client.reconcileCalls.Load(), countProposals(t, st))
		}
	})

	t.Run("SecondaryBlockedRepoExcludedAndActiveRepoSucceeds", func(t *testing.T) {
		st, cfg := openTestStore(t), makeExtractCfg(true, 4)
		activeRepo, blockedRepo := model.NewRepositoryID(), model.NewRepositoryID()
		obsClean, obsBlockedRepo, obsSuppressed := makeObsID(0x61), makeObsID(0x62), makeObsID(0x63)
		suppHash := strings.Repeat("d", 64)

		var cleanAtom, leakedAtom, suppAtom model.Atom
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

			epBad := makeClosedEpisode(&activeRepo)
			dBad := makeAtomDraft(activeRepo, model.AtomKindFact, "Cross repo leak",
				"Leaked fact from blocked secondary repo", obsBlockedRepo.String())
			seedEpisodeAndDigest(t, tx, epBad, makeDigest(epBad, model.SingleHopSchemaVersion, u8Ptr(90), boolPtr(true), boolPtr(false),
				[]string{obsBlockedRepo.String()}, []model.SemanticCandidate{atomCandidate(dBad)}))

			epGood := makeClosedEpisode(&activeRepo)
			dGood := makeAtomDraft(activeRepo, model.AtomKindFact, "WAL checkpoint policy",
				"Use bounded WAL checkpoint interval in background worker", obsClean.String())
			seedEpisodeAndDigest(t, tx, epGood, makeDigest(epGood, model.SingleHopSchemaVersion, u8Ptr(92), boolPtr(true), boolPtr(false),
				[]string{obsClean.String()}, []model.SemanticCandidate{atomCandidate(dGood)}))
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
						if c.CandidateID == leakedAtom.AtomID.String() || c.CandidateID == suppAtom.AtomID.String() ||
							strings.Contains(c.Text, "CONFIDENTIAL_") {
							t.Errorf("blocked/suppressed candidate leaked to ReconcileAssets: %+v", c)
						}
					}
				}
				return llm.AssetReconcileOutput{Ops: []llm.AssetReconcileOp{{DraftIdx: 0, Action: llm.ReconcileActionAdd}}},
					llm.Usage{InputTokens: 60, OutputTokens: 20, Calls: 1}, nil
			},
		}
		var embedCalls atomic.Int32
		embClient := makeConstEmbed(&embedCalls, func(texts []string) {
			for _, txt := range texts {
				if strings.Contains(txt, "CONFIDENTIAL_") || strings.Contains(txt, "Cross repo leak") {
					t.Errorf("blocked/suppressed text leaked to EmbedBatch: %q", txt)
				}
			}
		})

		svc := extract.NewService(st, client, embClient, fixedClock(25_000))
		jobs, err := svc.PlanJobs(ctx, cfg, cfgHash, time.Minute, 10, 25_000)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("expected exactly 1 job (clean digest only), got len=%d err=%v", len(jobs), err)
		}
		out, err := svc.Execute(ctx, leaseTestJob(t, st, jobs[0]), cfg, 26_000, nil)
		if err != nil {
			t.Fatalf("authorized active repo Execute failed: %v", err)
		}
		if out.CreatedProposals != 1 || countProposals(t, st) != 1 || embedCalls.Load() != 1 || client.reconcileCalls.Load() != 1 {
			t.Fatalf("active repo result mismatch: out=%d db=%d embed=%d reconcile=%d",
				out.CreatedProposals, countProposals(t, st), embedCalls.Load(), client.reconcileCalls.Load())
		}
		if client.lastReconcileIn == nil || len(client.lastReconcileIn.Groups) != 1 ||
			len(client.lastReconcileIn.Groups[0].Candidates) != 1 ||
			client.lastReconcileIn.Groups[0].Candidates[0].CandidateID != cleanAtom.AtomID.String() {
			t.Fatalf("expected only cleanAtom in ReconcileAssets candidates, got %+v", client.lastReconcileIn)
		}
	})
}

func testDeletionGuards(seed string) model.ObjectDeletionGuards {
	return model.ObjectDeletionGuards{
		SemanticKindHash:          strings.Repeat(seed, 64),
		CanonicalPayloadHash:      strings.Repeat("2", 64),
		ScopeIdentityHash:         strings.Repeat("3", 64),
		SourceDerivationGuardHash: strings.Repeat("4", 64),
	}
}

type fourRepos struct {
	active, disabled, revoked, purged             model.RepositoryID
	activeStr, disabledStr, revokedStr, purgedStr string
}

func seedFourRepos(t *testing.T, tx *store.Tx, baseIno int64) fourRepos {
	t.Helper()
	r := fourRepos{
		active: model.NewRepositoryID(), disabled: model.NewRepositoryID(),
		revoked: model.NewRepositoryID(), purged: model.NewRepositoryID(),
	}
	r.activeStr, r.disabledStr = r.active.String(), r.disabled.String()
	r.revokedStr, r.purgedStr = r.revoked.String(), r.purged.String()
	seedRepoRow(t, tx, r.active, baseIno, false, false)
	seedRepoRow(t, tx, r.disabled, baseIno+1, true, false)
	seedRepoRow(t, tx, r.revoked, baseIno+2, false, true)
	seedRepoRow(t, tx, r.purged, baseIno+3, false, false)
	seedScopePurgeRow(t, tx, r.purged, 1)
	return r
}

func assertRefBlockedCases(t *testing.T, st *store.Store, outerRepo *model.RepositoryID, cases []struct {
	ref  string
	want bool
}) {
	t.Helper()
	for _, tc := range cases {
		var blocked bool
		if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
			var err error
			blocked, err = extract.RefsBlockedInDB(rx, outerRepo, []string{tc.ref})
			return err
		}); err != nil {
			t.Fatalf("RefsBlockedInDB(%q): %v", tc.ref, err)
		}
		if blocked != tc.want {
			t.Fatalf("RefsBlockedInDB(%q) = %v, want %v", tc.ref, blocked, tc.want)
		}
	}
}

func TestRefsBlockedInDBCoreProposalAndDigestRefs(t *testing.T) {
	ctx := context.Background()

	t.Run("CoreMembershipRef", func(t *testing.T) {
		st := openTestStore(t)
		var r fourRepos
		ids := make([]model.CoreMembershipID, 6)
		for i := range ids {
			ids[i] = model.NewCoreMembershipID()
		}
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			r = seedFourRepos(t, tx, 101)
			activeAtom := seedActiveAtom(t, tx, r.active, model.AtomKindFact, "Active", "Active core atom", 1_000)
			disabledAtom := seedActiveAtom(t, tx, r.disabled, model.AtomKindFact, "Disabled", "Disabled core atom", 1_000)
			specs := []struct {
				scope string
				repo  *string
				rev   model.RevisionID
			}{
				{"repository", &r.activeStr, activeAtom.RevisionID},
				{"repository", &r.activeStr, activeAtom.RevisionID},
				{"repository", &r.disabledStr, activeAtom.RevisionID},
				{"repository", &r.revokedStr, activeAtom.RevisionID},
				{"repository", &r.purgedStr, activeAtom.RevisionID},
				{"global", nil, disabledAtom.RevisionID},
			}
			for i, sp := range specs {
				if err := tx.UpsertCoreMembership(store.CoreMembership{
					MembershipRevisionID: model.NewRevisionID().String(), CoreMembershipID: ids[i].String(),
					IsCurrent: true, ScopeKind: sp.scope, RepositoryID: sp.repo, AtomRevisionID: sp.rev.String(),
					SupportContractRef: "sc:" + ids[i].String(), Active: true,
					OccurredAtUS: 2_000, IngestedAtUS: 2_000, PayloadJSON: `{}`,
				}); err != nil {
					return err
				}
			}
			_, err := tx.ForgetObject(store.ForgetObjectRequest{
				TargetKind: "core_membership", TargetID: ids[1].String(), RecordedAtUS: 3_000, Guards: testDeletionGuards("a"),
			})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		assertRefBlockedCases(t, st, &r.active, []struct {
			ref  string
			want bool
		}{
			{ids[0].String(), false}, {ids[1].String(), true}, {ids[2].String(), true},
			{ids[3].String(), true}, {ids[4].String(), true}, {ids[5].String(), true},
		})
	})

	t.Run("ProposalRef", func(t *testing.T) {
		st := openTestStore(t)
		var r fourRepos
		ids := make([]model.RevisionProposalID, 6)
		for i := range ids {
			ids[i] = model.NewRevisionProposalID()
		}
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			r = seedFourRepos(t, tx, 201)
			delAtomStr, delCoreStr := model.NewAtomID().String(), model.NewCoreMembershipID().String()
			for _, req := range []store.ForgetObjectRequest{
				{TargetKind: "atom", TargetID: delAtomStr, RecordedAtUS: 3_000, Guards: testDeletionGuards("b")},
				{TargetKind: "core_membership", TargetID: delCoreStr, RecordedAtUS: 3_001, Guards: testDeletionGuards("c")},
			} {
				if _, err := tx.ForgetObject(req); err != nil {
					return err
				}
			}
			scopeKind := "repository"
			specs := []struct {
				kind   string
				target *string
				repo   *string
			}{
				{"atom", nil, &r.activeStr}, {"atom", nil, &r.disabledStr},
				{"atom", nil, &r.revokedStr}, {"atom", nil, &r.purgedStr},
				{"atom", &delAtomStr, &r.activeStr}, {"core_membership", &delCoreStr, &r.activeStr},
			}
			for i, sp := range specs {
				if err := tx.UpsertProposal(store.Proposal{
					ProposalRevisionID: model.NewRevisionID().String(), ProposalID: ids[i].String(), IsCurrent: true,
					TargetKind: sp.kind, TargetID: sp.target, Operation: "create", Status: "pending", CreatedBy: "extract",
					ScopeKind: &scopeKind, RepositoryID: sp.repo,
					CreatedAtUS: 2_000, OccurredAtUS: 2_000, IngestedAtUS: 2_000, PayloadJSON: `{}`,
				}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		assertRefBlockedCases(t, st, &r.active, []struct {
			ref  string
			want bool
		}{
			{ids[0].String(), false}, {ids[1].String(), true}, {ids[2].String(), true},
			{ids[3].String(), true}, {ids[4].String(), true}, {ids[5].String(), true},
		})
	})

	t.Run("SemanticDigestRef", func(t *testing.T) {
		st := openTestStore(t)
		var r fourRepos
		ids := make([]model.SemanticDigestID, 4)
		for i := range ids {
			ids[i] = model.NewSemanticDigestID()
		}
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			r = seedFourRepos(t, tx, 301)
			repos := []*string{&r.activeStr, &r.disabledStr, &r.revokedStr, &r.purgedStr}
			for i, repo := range repos {
				if err := tx.UpsertSemanticDigest(store.SemanticDigest{
					SemanticDigestID: ids[i].String(), Status: string(model.DigestStatusLLMEnriched),
					TriggerKind: string(model.DigestTriggerEpisodeFinal), FromWatermark: 0, ToWatermark: 10,
					RepositoryID: repo, CreatedAtUS: 2_000, OccurredAtUS: 2_000, IngestedAtUS: 2_000, PayloadJSON: `{}`,
				}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		assertRefBlockedCases(t, st, &r.active, []struct {
			ref  string
			want bool
		}{
			{ids[0].String(), false}, {ids[1].String(), true}, {ids[2].String(), true}, {ids[3].String(), true},
		})
	})
}
