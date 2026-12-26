//go:build linux

package governance_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"evertrace/app/governance"
	"evertrace/app/ops"
	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/storage/store"
	"evertrace/storage/vector"
	"evertrace/tests/memtest"
	"evertrace/tests/testkit"
)

func TestRepoPurgeSharedCASAcrossSegmentsBlockerAsymmetryAndVectorZeroResidue(t *testing.T) {
	t.Parallel()
	env := testkit.NewEnv(t)
	clk := testkit.NewFakeClock(time.Date(2026, 9, 12, 10, 0, 0, 0, time.UTC))
	vecIdx := vector.NewIndex(vector.WithClock(clk.Now))
	st, err := store.Open(env.DataDir, store.WithVectorIndex(vecIdx), store.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() {
		_ = st.Close()
		_ = vecIdx.Close()
	})

	cfg := config.DefaultConfig()
	cfg.Runtime.DataDir = env.DataDir
	effCfg, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig: %v", err)
	}
	reviewSvc := governance.NewReviewService(st, governance.WithReviewClock(clk.Now))
	opsSvc, err := ops.NewService(st, ops.Options{Config: effCfg, Clock: clk.Now})
	if err != nil {
		t.Fatalf("ops.NewService: %v", err)
	}

	ctx := context.Background()
	nowUS := clk.NowUS()
	repoTarget, repoSurvivor := model.NewRepositoryID(), model.NewRepositoryID()
	repoTargetStr, repoSurvivorStr := repoTarget.String(), repoSurvivor.String()
	memtest.SeedRepository(t, st, repoTarget, "/workspace/purge-target", 101, nowUS)
	memtest.SeedRepository(t, st, repoSurvivor, "/workspace/purge-survivor", 102, nowUS)
	memtest.SeedWorktree(t, st, model.NewWorktreeID(), repoTarget, "/workspace/purge-target", nowUS)

	rAtomID, rAtomRev := model.NewAtomID(), model.NewRevisionID()
	sAtomID, sAtomRev := model.NewAtomID(), model.NewRevisionID()
	memtest.SeedAtomWithSearchDoc(t, st, rAtomID, rAtomRev, "repository", &repoTarget, "repo-purge", "fact inside purged repo", nowUS)
	memtest.SeedAtomWithSearchDoc(t, st, sAtomID, sAtomRev, "repository", &repoSurvivor, "survivor", "fact inside survivor repo", nowUS)

	obsRepo := model.SourceObservationID("obs:" + memtest.SHA256Hex("obs-repo-purge"))
	srcRepo := "src:" + obsRepo.String()[4:]
	sharedCASRef := "cas:" + memtest.SHA256Hex("shared-cas-blob")
	exclCASRef := "cas:" + memtest.SHA256Hex("excl-cas-blob")

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID: obsRepo.String(), SourceReceiptID: srcRepo,
			SourceInstanceID: "si:pt", SourceRevision: "r1", SourceRecordIdentity: "pt-0",
			SourceSessionRef: "sess-pt", SourceKind: "codex_session", ObservationRole: "user",
			ArchiveMode: "exact", SourceSequence: 1, CasRef: exclCASRef,
			EventTimeUS: nowUS, RecordedAtUS: nowUS, RepositoryID: &repoTargetStr,
			ReceiptJSON: `{}`, ObservationJSON: `{}`,
		}); err != nil {
			return err
		}
		for i := 0; i < 70; i++ {
			idHash := memtest.SHA256Hex(fmt.Sprintf("seg-shared-%d", i))
			ownerRepo := repoTargetStr
			if i == 69 {
				ownerRepo = repoSurvivorStr
			}
			if err := tx.UpsertSourceRecord(store.SourceRecord{
				SourceObservationID: "obs:" + idHash, SourceReceiptID: "src:" + idHash,
				SourceInstanceID: "si:shared", SourceRevision: "r1", SourceRecordIdentity: fmt.Sprintf("sh-%d", i),
				SourceSessionRef: fmt.Sprintf("sess-sh-%d", i), SourceKind: "codex_session", ObservationRole: "user",
				ArchiveMode: "exact", SourceSequence: int64(i + 2), CasRef: sharedCASRef,
				EventTimeUS: nowUS, RecordedAtUS: nowUS, RepositoryID: &ownerRepo,
				ReceiptJSON: `{}`, ObservationJSON: `{}`,
			}); err != nil {
				return err
			}
		}
		return tx.UpsertVectors("emb-purge", 4, []vector.UpsertEntry{
			{DocID: rAtomRev.String(), ContentHash: "h-rt", ObjectKind: "atom_revision", RepoID: repoTargetStr, Embedding: memtest.UnitVec(4, 2)},
			{DocID: sAtomRev.String(), ContentHash: "h-rs", ObjectKind: "atom_revision", RepoID: repoSurvivorStr, Embedding: memtest.UnitVec(4, 3)},
		}, nowUS)
	}); err != nil {
		t.Fatalf("seed repo purge fixtures: %v", err)
	}

	localDraft := model.AtomDraft{
		Kind: model.AtomKindFact, EpistemicStatus: model.EpistemicUnverified,
		Scope:                 model.Scope{Kind: model.ScopeRepository, RepositoryID: repoTarget},
		Value:                 model.AtomValue{Subject: "local", Predicate: "notes", Text: "repo local pending proposal"},
		ApplicabilityExpr:     model.ApplicabilityAlways(),
		Provenance:            codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed},
		SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{obsRepo},
		EvidenceRefs:          codec.NonNilSlice[string]{srcRepo},
	}
	if _, err := reviewSvc.SubmitProposal(ctx, governance.SubmitProposalRequest{
		TargetKind: model.ProposalTargetAtom, Operation: model.ProposalOpCreate,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &localDraft},
		},
		EvidenceRefs:     []string{srcRepo},
		SourceCohortRefs: []string{srcRepo},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	}); err != nil {
		t.Fatalf("SubmitProposal(repo-local): %v", err)
	}

	prevLocalOnly, err := opsSvc.PurgePreview(ctx, repoTarget, 1)
	if err != nil || prevLocalOnly.Preview == nil {
		t.Fatalf("PurgePreview(local-only): %+v err=%v", prevLocalOnly, err)
	}
	if prevLocalOnly.Preview.RepositoryDerivedGlobalDependencyCount != 0 || len(prevLocalOnly.Preview.Blockers) != 0 {
		t.Fatalf("repo-local pending proposal MUST NOT block repo purge: %+v", prevLocalOnly.Preview)
	}
	if prevLocalOnly.Preview.SharedCasRetainedCount != 1 || prevLocalOnly.Preview.PlannedExclusiveCasCount != 1 {
		t.Fatalf("shared CAS across >64 segments must retain sharedCASRef (shared=1, excl=1), got %+v", prevLocalOnly.Preview)
	}

	globalDraft := localDraft
	globalDraft.Scope = model.Scope{Kind: model.ScopeGlobal}
	globalDraft.Value = model.AtomValue{Subject: "global-derived", Predicate: "notes", Text: "global proposal from repoTarget"}
	globalPropSub, err := reviewSvc.SubmitProposal(ctx, governance.SubmitProposalRequest{
		TargetKind: model.ProposalTargetAtom, Operation: model.ProposalOpCreate,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &globalDraft},
		},
		EvidenceRefs:     []string{srcRepo},
		SourceCohortRefs: []string{srcRepo},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil {
		t.Fatalf("SubmitProposal(global-derived): %v", err)
	}

	prevBlocked, err := opsSvc.PurgePreview(ctx, repoTarget, 1)
	if err != nil || prevBlocked.Preview == nil || prevBlocked.PermitsPending ||
		prevBlocked.Preview.RepositoryDerivedGlobalDependencyCount == 0 ||
		len(prevBlocked.Preview.Blockers) == 0 || prevBlocked.Preview.Blockers[0] != ops.BlockerRepoDerivedGlobalDep {
		t.Fatalf("pending repo-derived Global proposal MUST block repo purge, got %+v err=%v", prevBlocked, err)
	}
	blockedPurge, err := opsSvc.PurgeRepository(ctx, ops.PurgeRepositoryRequest{
		RepositoryID:               repoTarget,
		RepositoryConfirmation:     repoTarget.String(),
		ExpectedRepositoryRevision: 1,
		ExpectedDeletionGeneration: prevBlocked.Preview.DeletionGeneration,
		ExpectedFrontier:           prevBlocked.Frontier,
		RequestID:                  model.NewRequestID(),
	})
	if err != nil || blockedPurge.Status != ipc.HumanActionUnavailable {
		t.Fatalf("blocked repo purge must return Unavailable, got %+v err=%v", blockedPurge, err)
	}

	gView, err := reviewSvc.ReadProposalReview(ctx, governance.ProposalReviewQuery{
		ProposalID:         globalPropSub.Proposal.ProposalID,
		ExpectedRevisionID: globalPropSub.Proposal.ProposalRevisionID,
	})
	if err != nil {
		t.Fatalf("ReadProposalReview: %v", err)
	}
	dispRes, err := reviewSvc.DisposeProposal(ctx, governance.DisposeProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   gView.Frontier,
		ProposalID:         globalPropSub.Proposal.ProposalID,
		ExpectedRevisionID: globalPropSub.Proposal.ProposalRevisionID,
		ExpectedDigest:     gView.ConfirmationDigest,
	})
	if err != nil || dispRes.Status != governance.ReviewStatusApplied {
		t.Fatalf("DisposeProposal: %+v err=%v", dispRes, err)
	}

	prevClean, err := opsSvc.PurgePreview(ctx, repoTarget, 1)
	if err != nil || !prevClean.PermitsPending || prevClean.Preview == nil || len(prevClean.Preview.Blockers) != 0 {
		t.Fatalf("expected clean PurgePreview after disposing global proposal, got %+v err=%v", prevClean, err)
	}
	purgeRes, err := opsSvc.PurgeRepository(ctx, ops.PurgeRepositoryRequest{
		RepositoryID:               repoTarget,
		RepositoryConfirmation:     repoTarget.String(),
		ExpectedRepositoryRevision: 1,
		ExpectedDeletionGeneration: prevClean.Preview.DeletionGeneration,
		ExpectedFrontier:           prevClean.Frontier,
		RequestID:                  model.NewRequestID(),
	})
	if err != nil || purgeRes.Status != ipc.HumanActionApplied {
		t.Fatalf("PurgeRepository failed: %+v err=%v", purgeRes, err)
	}

	checkPostPurge := func(s *store.Store) {
		t.Helper()
		if err := s.WithReadTx(ctx, func(rx *store.ReadTx) error {
			if purged, err := rx.IsRepositoryPurged(repoTargetStr); err != nil || !purged {
				t.Fatalf("scope_purges tombstone missing: purged=%v err=%v", purged, err)
			}
			if _, err := rx.GetCurrentAtom(rAtomID.String()); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("purged repo atom still present: %v", err)
			}
			if _, err := rx.GetCurrentAtom(sAtomID.String()); err != nil {
				t.Fatalf("survivor repo atom missing: %v", err)
			}
			if cnt := memtest.CountSQLRows(t, rx.Conn(),
				`SELECT COUNT(*) FROM source_records WHERE cas_ref = ? AND repository_id = ?`,
				sharedCASRef, repoSurvivorStr); cnt != 1 {
				t.Fatalf("survivor shared CAS source_record missing: cnt=%d", cnt)
			}
			if cnt := memtest.CountSQLRows(t, rx.Conn(),
				`SELECT COUNT(*) FROM search_vectors WHERE doc_id = ?`, rAtomRev.String()); cnt != 0 {
				t.Fatalf("purged repo vector leaked: cnt=%d", cnt)
			}
			hits, err := rx.SearchVectors(ctx, "emb-purge", memtest.UnitVec(4, 2), vector.ScopeFilter{}, 16)
			if err != nil {
				return err
			}
			for _, hit := range hits {
				if hit.DocID == rAtomRev.String() {
					t.Fatalf("vector search leaked purged doc %s", hit.DocID)
				}
			}
			if docs, fts, ok, err := rx.CheckFTSParity(); err != nil || !ok || docs != fts {
				t.Fatalf("FTS parity mismatch post-purge: docs=%d fts=%d ok=%v err=%v", docs, fts, ok, err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	checkPostPurge(st)

	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	_ = vecIdx.Close()
	reopenedVec := vector.NewIndex(vector.WithClock(clk.Now))
	defer reopenedVec.Close()
	reopenedSt := memtest.OpenStore(t, env.DataDir, store.WithVectorIndex(reopenedVec), store.WithClock(clk.Now))
	checkPostPurge(reopenedSt)
}
