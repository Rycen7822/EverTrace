//go:build linux

package governance_and_ops_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/governance"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/store"
	"evertrace/internal/vector"
)

func TestHardPurgeObjectAndRepoBlockerAsymmetrySharedCASAndZeroResidualVectors(t *testing.T) {
	h := newGovHarness(t)
	ctx := context.Background()
	nowUS := h.clk.NowUS()

	// === PART 1: Two-phase Object Forget (atom + shared/exclusive source + global cascade + core_membership retention + zero vectors) ===
	repoObj := model.NewRepositoryID()
	repoObjStr := repoObj.String()
	h.seedRepo(repoObj, "/workspace/obj-purge", 1, false, false)

	atomDel := model.NewAtomID()
	revDel := model.NewRevisionID()
	h.seedAtom(atomDel, revDel, "repository", &repoObj, "user_explicit", "secret-delete", "forget this memory")

	atomKeep := model.NewAtomID()
	revKeep := model.NewRevisionID()
	h.seedAtom(atomKeep, revKeep, "repository", &repoObj, "user_explicit", "keep-sibling", "surviving sibling memory")

	globalProc := model.NewProcedureID()
	globalProcRev := model.NewRevisionID()
	h.seedProcedure(globalProc, globalProcRev, "global", nil, "active_stable", "Global Deploy", "Depends on atomDel")

	obsExcl := "obs:" + hex.EncodeToString(func() []byte { s := sha256.Sum256([]byte("obs-excl-1")); return s[:] }())
	obsShared := "obs:" + hex.EncodeToString(func() []byte { s := sha256.Sum256([]byte("obs-shared-1")); return s[:] }())
	hashExcl := hex.EncodeToString(func() []byte { s := sha256.Sum256([]byte("hash-excl")); return s[:] }())
	hashShared := hex.EncodeToString(func() []byte { s := sha256.Sum256([]byte("hash-shared")); return s[:] }())

	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, sr := range []store.SourceRecord{
			{
				SourceObservationID: obsExcl, SourceReceiptID: "src:" + obsExcl[4:],
				SourceInstanceID: "si:obj", SourceRevision: "r1", SourceRecordIdentity: "u1",
				SourceSessionRef: "s-obj", SourceKind: "codex_session", ObservationRole: "user",
				ArchiveMode: "external_indexed", SourceSequence: 1, CasRef: "cas:excl",
				EventTimeUS: nowUS, RecordedAtUS: nowUS, RepositoryID: &repoObjStr,
				SuppressionRefHash: &hashExcl, ReceiptJSON: `{}`, ObservationJSON: `{}`,
			},
			{
				SourceObservationID: obsShared, SourceReceiptID: "src:" + obsShared[4:],
				SourceInstanceID: "si:obj", SourceRevision: "r1", SourceRecordIdentity: "u2",
				SourceSessionRef: "s-obj", SourceKind: "codex_session", ObservationRole: "user",
				ArchiveMode: "external_indexed", SourceSequence: 2, CasRef: "cas:shared",
				EventTimeUS: nowUS, RecordedAtUS: nowUS, RepositoryID: &repoObjStr,
				SuppressionRefHash: &hashShared, ReceiptJSON: `{}`, ObservationJSON: `{}`,
			},
		} {
			if err := tx.UpsertSourceRecord(sr); err != nil {
				return err
			}
		}
		for _, rel := range []store.Relation{
			{RelationKind: "atom_from_source_observation", SourceID: revDel.String(), TargetID: obsExcl},
			{RelationKind: "atom_from_source_observation", SourceID: revDel.String(), TargetID: obsShared},
			{RelationKind: "atom_from_source_observation", SourceID: revKeep.String(), TargetID: obsShared},
		} {
			if err := tx.UpsertRelation(rel); err != nil {
				return err
			}
		}
		scID := "sc:" + model.NewRevisionID().String()
		if err := tx.UpsertSupportContract(store.SupportContract{
			SupportContractRevisionID: scID,
			SuccessorRef:              globalProcRev.String(),
			DependencyGeneration:      1,
			ValidationState:           strPtr("valid"),
			ContractJSON:              fmt.Sprintf(`{"dependency_refs":[%q]}`, revDel.String()),
		}); err != nil {
			return err
		}
		if err := tx.UpsertRelation(store.Relation{RelationKind: "support_contract_depends_on", SourceID: scID, TargetID: revDel.String()}); err != nil {
			return err
		}
		return tx.UpsertVectors("emb-purge", 4, []vector.UpsertEntry{
			{DocID: revDel.String(), ContentHash: "h-del", ObjectKind: "atom_revision", RepoID: repoObjStr, Embedding: unitVec(4, 0)},
			{DocID: revKeep.String(), ContentHash: "h-keep", ObjectKind: "atom_revision", RepoID: repoObjStr, Embedding: unitVec(4, 1)},
		}, nowUS)
	}); err != nil {
		t.Fatalf("seed object forget graph: %v", err)
	}

	target := model.ObjectDeletionTarget{Kind: model.ProposalTargetAtom, AtomID: atomDel}
	fPrev, err := h.opsSvc.ForgetPreview(ctx, target)
	if err != nil || fPrev.Status != governance.DeletionPreviewAvailable || fPrev.Preview == nil {
		t.Fatalf("ForgetPreview: %+v err=%v", fPrev, err)
	}
	if fPrev.Preview.SuppressedSourceCount != 1 || fPrev.Preview.SharedSourceCount != 1 ||
		fPrev.Preview.DownstreamSupportRevalidationCount != 1 || fPrev.Preview.DependentProcedureReviewHoldCount != 1 {
		t.Fatalf("unexpected ForgetPreview counts: %+v", fPrev.Preview)
	}

	// Mismatched exact_revision_ids -> Conflict.
	badForget, err := h.opsSvc.ForgetObject(ctx, governance.ForgetObjectRequest{
		Target:                     target,
		ExpectedRevisionIDs:        []model.RevisionID{model.NewRevisionID()},
		ExpectedDeletionGeneration: fPrev.Preview.DeletionGeneration,
		ExpectedFrontier:           fPrev.Frontier,
		RequestID:                  model.NewRequestID(),
	})
	if err != nil || badForget.Status != ipc.HumanActionConflict {
		t.Fatalf("mismatched revisions expected Conflict, got %+v err=%v", badForget, err)
	}

	// Exact phase-2 ForgetObject -> Applied.
	okForget, err := h.opsSvc.ForgetObject(ctx, governance.ForgetObjectRequest{
		Target:                     target,
		ExpectedRevisionIDs:        fPrev.Preview.ExactRevisionIDs,
		ExpectedDeletionGeneration: fPrev.Preview.DeletionGeneration,
		ExpectedFrontier:           fPrev.Frontier,
		RequestID:                  model.NewRequestID(),
	})
	if err != nil || okForget.Status != ipc.HumanActionApplied {
		t.Fatalf("ForgetObject failed: %+v err=%v", okForget, err)
	}

	// Verify zero live residuals for atomDel, shared source NOT suppressed, downstream Global proc in review_hold.
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		if _, err := rx.GetCurrentAtom(atomDel.String()); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("forgotten atom still exists: %v", err)
		}
		if cnt := countSQLRows(t, rx.Conn(), `SELECT COUNT(*) FROM search_vectors WHERE doc_id = ?`, revDel.String()); cnt != 0 {
			t.Fatalf("forgotten atom leaked %d vectors", cnt)
		}
		if cnt := countSQLRows(t, rx.Conn(), `SELECT COUNT(*) FROM suppression_hashes WHERE ref_hash = ?`, hashExcl); cnt != 1 {
			t.Fatalf("exclusive suppression hash missing")
		}
		if cnt := countSQLRows(t, rx.Conn(), `SELECT COUNT(*) FROM suppression_hashes WHERE ref_hash = ?`, hashShared); cnt != 0 {
			t.Fatalf("shared suppression hash was wrongly suppressed")
		}
		p, err := rx.GetCurrentProcedure(globalProc.String())
		if err != nil || p.PublicationState != "review_hold" {
			t.Fatalf("downstream global procedure must enter review_hold, got %+v err=%v", p, err)
		}
		if docs, fts, ok, err := rx.CheckFTSParity(); err != nil || !ok || docs != fts {
			t.Fatalf("FTS parity mismatch post-forget: docs=%d fts=%d ok=%v err=%v", docs, fts, ok, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Repeat forget returns NoDelta; core_membership forget retains underlying atom!
	repForget, err := h.opsSvc.ForgetObject(ctx, governance.ForgetObjectRequest{
		Target:                     target,
		ExpectedRevisionIDs:        fPrev.Preview.ExactRevisionIDs,
		ExpectedDeletionGeneration: fPrev.Preview.DeletionGeneration + 1,
		ExpectedFrontier:           h.frontier(),
		RequestID:                  model.NewRequestID(),
	})
	if err != nil || repForget.Status != ipc.HumanActionNoDelta {
		t.Fatalf("repeat forget expected NoDelta, got %+v err=%v", repForget, err)
	}

	coreID := model.NewCoreMembershipID()
	coreRev := model.NewRevisionID()
	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertCoreMembership(store.CoreMembership{
			MembershipRevisionID: coreRev.String(), CoreMembershipID: coreID.String(),
			IsCurrent: true, ScopeKind: "repository", RepositoryID: &repoObjStr,
			AtomRevisionID: revKeep.String(), SupportContractRef: "sc:core-keep",
			Active: true, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
		})
	}); err != nil {
		t.Fatal(err)
	}
	cmTarget := model.ObjectDeletionTarget{Kind: model.ProposalTargetCoreMembership, CoreMembershipID: coreID}
	cmPrev, err := h.opsSvc.ForgetPreview(ctx, cmTarget)
	if err != nil || !cmPrev.CoreMembershipAtomRetained || cmPrev.Preview == nil {
		t.Fatalf("core_membership ForgetPreview: %+v err=%v", cmPrev, err)
	}
	cmRes, err := h.opsSvc.ForgetObject(ctx, governance.ForgetObjectRequest{
		Target:                     cmTarget,
		ExpectedRevisionIDs:        cmPrev.Preview.ExactRevisionIDs,
		ExpectedDeletionGeneration: cmPrev.Preview.DeletionGeneration,
		ExpectedFrontier:           cmPrev.Frontier,
		RequestID:                  model.NewRequestID(),
	})
	if err != nil || cmRes.Status != ipc.HumanActionApplied {
		t.Fatalf("ForgetObject core_membership: %+v err=%v", cmRes, err)
	}
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		if _, err := rx.GetCurrentAtom(atomKeep.String()); err != nil {
			t.Fatalf("underlying atom deleted by core_membership forget: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// === PART 2: Repository Purge — Blocker Asymmetry (pending repo-derived Global proposal vs repo-local),
	//             >64 Shared CAS Segments, Zero-Residual Live & Offline Reopened Vectors ===
	repoTarget := model.NewRepositoryID()
	repoTargetStr := repoTarget.String()
	repoSurvivor := model.NewRepositoryID()
	repoSurvivorStr := repoSurvivor.String()
	h.seedRepo(repoTarget, "/workspace/purge-target", 1, false, false)
	h.seedRepo(repoSurvivor, "/workspace/purge-survivor", 1, false, false)
	wtTarget := model.NewWorktreeID()
	h.seedWorktree(wtTarget, repoTarget, "active", "/workspace/purge-target")

	rAtomID := model.NewAtomID()
	rAtomRev := model.NewRevisionID()
	h.seedAtom(rAtomID, rAtomRev, "repository", &repoTarget, "user_explicit", "repo-purge-fact", "fact inside purged repo")

	sAtomID := model.NewAtomID()
	sAtomRev := model.NewRevisionID()
	h.seedAtom(sAtomID, sAtomRev, "repository", &repoSurvivor, "user_explicit", "survivor-fact", "fact inside survivor repo")

	// Seed 70 (>64 page boundary!) source records with a shared CAS blob referenced by BOTH repoTarget and repoSurvivor,
	// plus an exclusive CAS blob referenced ONLY by repoTarget, plus vectors for both repos!
	obsRepo := model.SourceObservationID("obs:" + hex.EncodeToString(func() []byte { s := sha256.Sum256([]byte("obs-repo-purge")); return s[:] }()))
	srcRepo := "src:" + obsRepo.String()[4:]
	sharedCASRef := "cas:" + hex.EncodeToString(func() []byte { s := sha256.Sum256([]byte("shared-cas-blob")); return s[:] }())
	exclCASRef := "cas:" + hex.EncodeToString(func() []byte { s := sha256.Sum256([]byte("excl-cas-blob")); return s[:] }())

	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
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
		// 70 records (>64) spanning repoTarget & repoSurvivor sharing sharedCASRef!
		for i := 0; i < 70; i++ {
			idHash := hex.EncodeToString(func() []byte { s := sha256.Sum256([]byte(fmt.Sprintf("seg-shared-%d", i))); return s[:] }())
			ownerRepo := repoTargetStr
			if i == 69 {
				ownerRepo = repoSurvivorStr // survivor reference past index 64!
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
			{DocID: rAtomRev.String(), ContentHash: "h-rt", ObjectKind: "atom_revision", RepoID: repoTargetStr, Embedding: unitVec(4, 2)},
			{DocID: sAtomRev.String(), ContentHash: "h-rs", ObjectKind: "atom_revision", RepoID: repoSurvivorStr, Embedding: unitVec(4, 3)},
		}, nowUS)
	}); err != nil {
		t.Fatalf("seed repo purge fixtures: %v", err)
	}

	// 2a. Pending repo-local proposal referencing obsRepo MUST NOT block repoTarget purge!
	localDraft := model.AtomDraft{
		Kind:                  model.AtomKindFact,
		EpistemicStatus:       model.EpistemicUnverified,
		Scope:                 model.Scope{Kind: model.ScopeRepository, RepositoryID: repoTarget},
		Value:                 model.AtomValue{Subject: "local", Predicate: "notes", Text: "repo local pending proposal"},
		ApplicabilityExpr:     model.ApplicabilityAlways(),
		Provenance:            codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed},
		SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{obsRepo},
		EvidenceRefs:          codec.NonNilSlice[string]{srcRepo},
	}
	if _, err := h.reviewSvc.SubmitProposal(ctx, governance.SubmitProposalRequest{
		TargetKind:       model.ProposalTargetAtom,
		Operation:        model.ProposalOpCreate,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &localDraft}},
		EvidenceRefs:     []string{srcRepo},
		SourceCohortRefs: []string{srcRepo},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	}); err != nil {
		t.Fatalf("SubmitProposal(repo-local): %v", err)
	}

	prevLocalOnly, err := h.opsSvc.PurgePreview(ctx, repoTarget, 1)
	if err != nil || prevLocalOnly.Preview == nil {
		t.Fatalf("PurgePreview(local-only): %+v err=%v", prevLocalOnly, err)
	}
	if prevLocalOnly.Preview.RepositoryDerivedGlobalDependencyCount != 0 || len(prevLocalOnly.Preview.Blockers) != 0 {
		t.Fatalf("repo-local pending proposal MUST NOT block repo purge: %+v", prevLocalOnly.Preview)
	}
	if prevLocalOnly.Preview.SharedCasRetainedCount != 1 || prevLocalOnly.Preview.PlannedExclusiveCasCount != 1 {
		t.Fatalf("shared CAS across >64 segments must retain sharedCASRef (shared=1, excl=1), got %+v", prevLocalOnly.Preview)
	}

	// 2b. Pending repo-derived Global proposal MUST block repo purge with repository_derived_global_dependency (Trap #21)!
	globalDraft := model.AtomDraft{
		Kind:                  model.AtomKindFact,
		EpistemicStatus:       model.EpistemicUnverified,
		Scope:                 model.Scope{Kind: model.ScopeGlobal},
		Value:                 model.AtomValue{Subject: "global-derived", Predicate: "notes", Text: "global pending proposal derived from repoTarget"},
		ApplicabilityExpr:     model.ApplicabilityAlways(),
		Provenance:            codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed},
		SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{obsRepo},
		EvidenceRefs:          codec.NonNilSlice[string]{srcRepo},
	}
	globalPropSub, err := h.reviewSvc.SubmitProposal(ctx, governance.SubmitProposalRequest{
		TargetKind:       model.ProposalTargetAtom,
		Operation:        model.ProposalOpCreate,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &globalDraft}},
		EvidenceRefs:     []string{srcRepo},
		SourceCohortRefs: []string{srcRepo},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil {
		t.Fatalf("SubmitProposal(global-derived): %v", err)
	}

	prevBlocked, err := h.opsSvc.PurgePreview(ctx, repoTarget, 1)
	if err != nil || prevBlocked.Preview == nil {
		t.Fatalf("PurgePreview(blocked): %+v err=%v", prevBlocked, err)
	}
	if prevBlocked.PermitsPending || prevBlocked.Preview.RepositoryDerivedGlobalDependencyCount == 0 ||
		len(prevBlocked.Preview.Blockers) == 0 || prevBlocked.Preview.Blockers[0] != governance.BlockerRepoDerivedGlobalDep {
		t.Fatalf("pending repo-derived Global proposal MUST block repo purge (Trap #21), got %+v", prevBlocked)
	}
	blockedPurge, err := h.opsSvc.PurgeRepository(ctx, governance.PurgeRepositoryRequest{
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

	// Wrong repository_confirmation rejected with invalid_input.
	if _, err := h.opsSvc.PurgeRepository(ctx, governance.PurgeRepositoryRequest{
		RepositoryID:               repoTarget,
		RepositoryConfirmation:     "wrong-repo-id",
		ExpectedRepositoryRevision: 1,
		ExpectedDeletionGeneration: prevBlocked.Preview.DeletionGeneration,
		ExpectedFrontier:           prevBlocked.Frontier,
		RequestID:                  model.NewRequestID(),
	}); err == nil {
		t.Fatal("mismatched repository_confirmation must fail")
	}

	// Reject/dispose the pending Global proposal -> blocker clears and PurgeRepository succeeds!
	gView, err := h.reviewSvc.ReadProposalReview(ctx, governance.ProposalReviewQuery{
		ProposalID:         globalPropSub.Proposal.ProposalID,
		ExpectedRevisionID: globalPropSub.Proposal.ProposalRevisionID,
	})
	if err != nil {
		t.Fatalf("ReadProposalReview(globalProp): %v", err)
	}
	dispRes, err := h.reviewSvc.DisposeProposal(ctx, governance.DisposeProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   gView.Frontier,
		ProposalID:         globalPropSub.Proposal.ProposalID,
		ExpectedRevisionID: globalPropSub.Proposal.ProposalRevisionID,
		ExpectedDigest:     gView.ConfirmationDigest,
		WaitingOn:          nil,
	})
	if err != nil || dispRes.Status != governance.ReviewStatusApplied {
		t.Fatalf("DisposeProposal(globalProp): %+v err=%v", dispRes, err)
	}

	prevClean, err := h.opsSvc.PurgePreview(ctx, repoTarget, 1)
	if err != nil || !prevClean.PermitsPending || prevClean.Preview == nil || len(prevClean.Preview.Blockers) != 0 {
		t.Fatalf("expected clean PurgePreview after disposing global proposal, got %+v err=%v", prevClean, err)
	}
	purgeRes, err := h.opsSvc.PurgeRepository(ctx, governance.PurgeRepositoryRequest{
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

	// Verify ZERO live residuals for repoTarget, surviving repoSurvivor + shared CAS record intact!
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
			// Shared CAS source record in repoSurvivor (index 69) MUST survive!
			if cnt := countSQLRows(t, rx.Conn(), `SELECT COUNT(*) FROM source_records WHERE cas_ref = ? AND repository_id = ?`, sharedCASRef, repoSurvivorStr); cnt != 1 {
				t.Fatalf("survivor shared CAS source_record missing: cnt=%d", cnt)
			}
			if cnt := countSQLRows(t, rx.Conn(), `SELECT COUNT(*) FROM search_vectors WHERE doc_id = ?`, rAtomRev.String()); cnt != 0 {
				t.Fatalf("purged repo vector leaked: cnt=%d", cnt)
			}
			hits, err := rx.SearchVectors(ctx, "emb-purge", unitVec(4, 2), vector.ScopeFilter{}, 16)
			if err != nil {
				return err
			}
			for _, hit := range hits {
				if hit.DocID == rAtomRev.String() || hit.DocID == revDel.String() {
					t.Fatalf("vector search leaked purged/forgotten doc %s", hit.DocID)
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
	checkPostPurge(h.st)

	// Repeat purge -> NoDelta (no resurrection on replay!).
	repPurge, err := h.opsSvc.PurgeRepository(ctx, governance.PurgeRepositoryRequest{
		RepositoryID:               repoTarget,
		RepositoryConfirmation:     repoTarget.String(),
		ExpectedRepositoryRevision: 1,
		ExpectedDeletionGeneration: prevClean.Preview.DeletionGeneration + 1,
		ExpectedFrontier:           h.frontier(),
		RequestID:                  model.NewRequestID(),
	})
	if err != nil || repPurge.Status != ipc.HumanActionNoDelta {
		t.Fatalf("repeat repo purge expected NoDelta, got %+v err=%v", repPurge, err)
	}

	// Offline reopen from disk MUST still show ZERO purged/forgotten vector & SQLite residuals!
	if err := h.st.Close(); err != nil {
		t.Fatal(err)
	}
	reopenedVec := vector.NewIndex(vector.WithClock(h.clk.Now))
	reopenedSt, err := store.Open(h.env.DataDir, store.WithVectorIndex(reopenedVec), store.WithClock(h.clk.Now))
	if err != nil {
		t.Fatalf("reopen store post-purge: %v", err)
	}
	h.st = reopenedSt
	h.vecIdx = reopenedVec
	checkPostPurge(reopenedSt)
}

func TestHumanGovernanceAtomicReviewInboxOrderingCascadeAndIdempotency(t *testing.T) {
	h := newGovHarness(t)
	ctx := context.Background()

	repoID := model.NewRepositoryID()
	h.seedRepo(repoID, "/workspace/gov-review", 1, false, false)
	repoScope := model.Scope{Kind: model.ScopeRepository, RepositoryID: repoID}

	mkObs := func(tag string) model.SourceObservationID {
		s := sha256.Sum256([]byte(tag))
		return model.SourceObservationID("obs:" + hex.EncodeToString(s[:]))
	}
	obs1 := mkObs("rev-obs-1")
	obs2 := mkObs("rev-obs-2")

	// 1. Inbox ordering: explicit_add (agent_claimed) pinned ahead of regular user proposal + HasFailedJob detection.
	addDraft := model.AtomDraft{
		Kind: model.AtomKindConstraint, EpistemicStatus: model.EpistemicNotApplicable, Scope: repoScope,
		Value: model.AtomValue{Subject: "build", Predicate: "requires", Text: "Use GOTOOLCHAIN=local."},
		ApplicabilityExpr: model.ApplicabilityAlways(),
		Provenance: codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed},
		SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{obs1},
		EvidenceRefs: codec.NonNilSlice[string]{obs1.String()},
	}
	addSub, err := h.reviewSvc.SubmitProposal(ctx, governance.SubmitProposalRequest{
		TargetKind: model.ProposalTargetAtom, Operation: model.ProposalOpCreate,
		Payload: model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &addDraft}},
		EvidenceRefs: []string{obs1.String()}, SourceCohortRefs: []string{obs1.String()},
		Eligibility: model.EligibilityManualRequired, CreatedBy: model.ProposalCreatedByAgent,
	})
	if err != nil {
		t.Fatalf("SubmitProposal(explicit_add): %v", err)
	}

	regDraft := model.AtomDraft{
		Kind: model.AtomKindFact, EpistemicStatus: model.EpistemicUnverified, Scope: repoScope,
		Value: model.AtomValue{Subject: "db", Predicate: "uses", Text: "SQLite WAL mode."},
		ApplicabilityExpr: model.ApplicabilityAlways(),
		Provenance: codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceUserAsserted},
		SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{obs2},
		EvidenceRefs: codec.NonNilSlice[string]{obs2.String()},
	}
	regSub, err := h.reviewSvc.SubmitProposal(ctx, governance.SubmitProposalRequest{
		TargetKind: model.ProposalTargetAtom, Operation: model.ProposalOpCreate,
		Payload: model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &regDraft}},
		EvidenceRefs: []string{obs2.String()}, SourceCohortRefs: []string{obs2.String()},
		Eligibility: model.EligibilityManualRequired, CreatedBy: model.ProposalCreatedByUser,
	})
	if err != nil {
		t.Fatalf("SubmitProposal(regular): %v", err)
	}

	// Attach a failed job to regSub so HasFailedJob == true.
	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		j := makeQueuedJob("validation_v1", "fail:"+regSub.Proposal.ProposalRevisionID.String(), regSub.Proposal.ProposalRevisionID.String(), 0, tx.Seq(), 1, h.effCfg.Hash(), nil, `{}`, h.clk.NowUS())
		j.State = "failed"
		return tx.UpsertJob(j)
	}); err != nil {
		t.Fatal(err)
	}

	inbox, err := h.reviewSvc.ReadInbox(ctx, governance.InboxQuery{})
	if err != nil || len(inbox.Items) != 2 || !inbox.HasFailedJob {
		t.Fatalf("unexpected inbox: %+v err=%v", inbox, err)
	}
	if inbox.Items[0].Proposal.ProposalID != addSub.Proposal.ProposalID || !inbox.Items[0].ExplicitAdd {
		t.Fatalf("explicit_add must be pinned first in inbox, got %+v", inbox.Items[0])
	}

	// 2. Atomic AcceptProposal writes UserExplicit atom + governance_audit_events AND ZERO synthetic source_records!
	view, err := h.reviewSvc.ReadProposalReview(ctx, governance.ProposalReviewQuery{
		ProposalID:         addSub.Proposal.ProposalID,
		ExpectedRevisionID: addSub.Proposal.ProposalRevisionID,
	})
	if err != nil || !view.WebAcceptAvailable {
		t.Fatalf("ReadProposalReview: %+v err=%v", view, err)
	}

	// Stale non-zero frontier (< proposal_seq) AND mismatched ExpectedDigest MUST return ReviewStatusConflict!
	if staleRes, err := h.reviewSvc.AcceptProposal(ctx, governance.AcceptProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   1, // strictly < proposal's updated_seq
		ProposalID:         addSub.Proposal.ProposalID,
		ExpectedRevisionID: addSub.Proposal.ProposalRevisionID,
		ExpectedDigest:     view.ConfirmationDigest,
	}); err != nil || staleRes.Status != governance.ReviewStatusConflict {
		t.Fatalf("stale frontier (< propSeq) expected ReviewStatusConflict, got %+v err=%v", staleRes, err)
	}
	if badDigRes, err := h.reviewSvc.AcceptProposal(ctx, governance.AcceptProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   view.Frontier,
		ProposalID:         addSub.Proposal.ProposalID,
		ExpectedRevisionID: addSub.Proposal.ProposalRevisionID,
		ExpectedDigest:     "0000000000000000000000000000000000000000000000000000000000000000",
	}); err != nil || badDigRes.Status != governance.ReviewStatusConflict {
		t.Fatalf("mismatched ExpectedDigest expected ReviewStatusConflict, got %+v err=%v", badDigRes, err)
	}

	acceptReqID := model.NewRequestID()
	accRes, err := h.reviewSvc.AcceptProposal(ctx, governance.AcceptProposalReq{
		RequestID:          acceptReqID,
		ReviewedFrontier:   view.Frontier,
		ProposalID:         addSub.Proposal.ProposalID,
		ExpectedRevisionID: addSub.Proposal.ProposalRevisionID,
		ExpectedDigest:     view.ConfirmationDigest,
	})
	if err != nil || accRes.Status != governance.ReviewStatusApplied || accRes.CurrentRevisionRef == "" {
		t.Fatalf("AcceptProposal failed: %+v err=%v", accRes, err)
	}
	var acceptedAtomID model.AtomID
	var acceptedAtomRev model.RevisionID
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`SELECT atom_id, revision_id, authority FROM atoms WHERE repository_id = ? AND subject = 'build' AND is_current = 1`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, repoID.String())
		if !stmt.Step() {
			return fmt.Errorf("accepted atom for repo %s not found", repoID)
		}
		acceptedAtomID = model.AtomID(stmt.ColumnText(0))
		acceptedAtomRev = model.RevisionID(stmt.ColumnText(1))
		if stmt.ColumnText(2) != string(model.AuthorityUserExplicit) {
			t.Fatalf("accepted atom authority = %s, want user_explicit", stmt.ColumnText(2))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Idempotent replay with same request_id returns ReviewStatusNoDelta with identical AuditEventRef!
	replayRes, err := h.reviewSvc.AcceptProposal(ctx, governance.AcceptProposalReq{
		RequestID:          acceptReqID,
		ReviewedFrontier:   view.Frontier,
		ProposalID:         addSub.Proposal.ProposalID,
		ExpectedRevisionID: addSub.Proposal.ProposalRevisionID,
		ExpectedDigest:     view.ConfirmationDigest,
	})
	if err != nil || replayRes.Status != governance.ReviewStatusNoDelta || replayRes.AuditEventRef != accRes.AuditEventRef {
		t.Fatalf("idempotent AcceptProposal replay failed: %+v want audit=%s err=%v", replayRes, accRes.AuditEventRef, err)
	}

	// Verify 0 synthetic source_records and 1 governance_audit_events row.
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		if cnt := countSQLRows(t, rx.Conn(), `SELECT COUNT(*) FROM source_records`); cnt != 0 {
			t.Fatalf("Web acceptance wrote %d synthetic source_records", cnt)
		}
		if cnt := countSQLRows(t, rx.Conn(), `SELECT COUNT(*) FROM governance_audit_events WHERE action = 'accept'`); cnt != 1 {
			t.Fatalf("expected 1 accept audit event, got %d", cnt)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 3. Competing proposal cascade: deprecating atom supersedes competing Replace proposal with base_revision_changed!
	targetID := model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: acceptedAtomID}
	baseRev := acceptedAtomRev
	compDraft := addDraft
	compDraft.Value.Text = "Competing edit text."
	compSub, err := h.reviewSvc.SubmitProposal(ctx, governance.SubmitProposalRequest{
		TargetKind: model.ProposalTargetAtom, TargetID: &targetID, BaseRevisionID: &baseRev,
		Operation: model.ProposalOpReplace,
		Payload: model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpReplace, Draft: &compDraft}},
		EvidenceRefs: []string{obs1.String()}, SourceCohortRefs: []string{obs1.String()},
		Eligibility: model.EligibilityManualRequired, CreatedBy: model.ProposalCreatedByAgent,
	})
	if err != nil {
		t.Fatal(err)
	}
	depSub, err := h.reviewSvc.SubmitProposal(ctx, governance.SubmitProposalRequest{
		TargetKind: model.ProposalTargetAtom, TargetID: &targetID, BaseRevisionID: &baseRev,
		Operation: model.ProposalOpDeprecate,
		Payload: model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpDeprecate, Reason: "Obsolete rule"}},
		EvidenceRefs: []string{obs1.String()}, SourceCohortRefs: []string{obs1.String()},
		Eligibility: model.EligibilityManualRequired, CreatedBy: model.ProposalCreatedByAgent,
	})
	if err != nil {
		t.Fatal(err)
	}
	depView, err := h.reviewSvc.ReadProposalReview(ctx, governance.ProposalReviewQuery{
		ProposalID:         depSub.Proposal.ProposalID,
		ExpectedRevisionID: depSub.Proposal.ProposalRevisionID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res, err := h.reviewSvc.AcceptProposal(ctx, governance.AcceptProposalReq{
		RequestID: model.NewRequestID(), ReviewedFrontier: depView.Frontier,
		ProposalID: depSub.Proposal.ProposalID, ExpectedRevisionID: depSub.Proposal.ProposalRevisionID,
		ExpectedDigest: depView.ConfirmationDigest,
	}); err != nil || res.Status != governance.ReviewStatusApplied {
		t.Fatalf("deprecate AcceptProposal: %+v err=%v", res, err)
	}
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		if cnt := countSQLRows(t, rx.Conn(), `SELECT COUNT(*) FROM proposals WHERE proposal_id = ? AND is_current = 1 AND status = 'superseded'`, compSub.Proposal.ProposalID.String()); cnt != 1 {
			t.Fatalf("competing proposal must cascade to superseded, cnt=%d", cnt)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
