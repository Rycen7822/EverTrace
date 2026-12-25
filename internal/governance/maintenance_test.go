package governance

import (
	"context"
	"fmt"
	"testing"

	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

func TestMaintenanceRepositoryAccessOverviewAndTransitions(t *testing.T) {
	env := newOpsTestEnv(t)
	ctx := context.Background()
	nowUS := env.nowUS()

	repoA := opsMustRepoID(t)
	repoB := opsMustRepoID(t)
	opsSeedRepo(t, env.store, repoA, "/workspace/repo-a", 1, false, false, nowUS)
	opsSeedRepo(t, env.store, repoB, "/workspace/repo-b", 1, false, false, nowUS)

	// Seed 2 active/missing worktrees + 1 archived (terminal) worktree on repoA.
	wt1 := opsMustWorktreeID(t)
	wt2 := opsMustWorktreeID(t)
	wtArchived := opsMustWorktreeID(t)
	opsSeedWorktree(t, env.store, wt1, repoA, "active", "/workspace/repo-a", 1, nowUS)
	opsSeedWorktree(t, env.store, wt2, repoA, "missing", "/workspace/repo-a-wt2", 1, nowUS)
	opsSeedWorktree(t, env.store, wtArchived, repoA, "archived", "/workspace/repo-a-old", 1, nowUS)

	// Seed 10 capability inventories on repoA to verify top-8 cap & DESC ordering.
	invJobIDs := make([]model.JobID, 10)
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		for i := 0; i < 10; i++ {
			jid := opsMustJobID(t)
			invJobIDs[i] = jid
			if err := tx.UpsertCapabilityInventory(store.CapabilityInventory{
				JobID:              jid.String(),
				RepositoryID:       repoA.String(),
				WorktreeID:         wt1.String(),
				Cwd:                "/workspace/repo-a",
				RepositoryRevision: 1,
				SnapshotCasRef:     "blake3:0000",
				RecordedAtUS:       nowUS + int64(i)*1000,
				PayloadJSON:        `{}`,
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed inventories: %v", err)
	}

	// Overview: page size 1 tests cursor pagination + repository_id DESC order.
	page1, err := env.svc.RepositoryAccessOverview(ctx, nil, 1)
	if err != nil {
		t.Fatalf("RepositoryAccessOverview page1: %v", err)
	}
	if len(page1.Items) != 1 || page1.NextCursor == nil {
		t.Fatalf("expected 1 item + next cursor, got len=%d next=%v", len(page1.Items), page1.NextCursor)
	}
	page2, err := env.svc.RepositoryAccessOverview(ctx, page1.NextCursor, 10)
	if err != nil {
		t.Fatalf("RepositoryAccessOverview page2: %v", err)
	}
	if len(page2.Items) != 1 || page2.NextCursor != nil {
		t.Fatalf("expected 1 remaining item + nil cursor, got len=%d next=%v", len(page2.Items), page2.NextCursor)
	}
	if page1.Items[0].RepositoryID.String() <= page2.Items[0].RepositoryID.String() {
		t.Fatalf("expected repository_id DESC order, got %s then %s", page1.Items[0].RepositoryID, page2.Items[0].RepositoryID)
	}

	// Full overview checks repoA active worktrees (2, excluding archived) & capped 8 inventory refs.
	ovAll, err := env.svc.RepositoryAccessOverview(ctx, nil, 10)
	if err != nil {
		t.Fatalf("RepositoryAccessOverview all: %v", err)
	}
	var itemA *RepoAccessEntry
	for i := range ovAll.Items {
		if ovAll.Items[i].RepositoryID == repoA {
			itemA = &ovAll.Items[i]
		}
	}
	if itemA == nil {
		t.Fatalf("repoA not found in overview")
	}
	if len(itemA.Worktrees) != 2 {
		t.Fatalf("expected 2 non-terminal worktrees, got %d", len(itemA.Worktrees))
	}
	if len(itemA.LatestInventoryRefs) != 8 || itemA.LatestInventoryRefs[0].JobID != invJobIDs[9] {
		t.Fatalf("expected 8 inventory refs starting with latest (%s), got %+v", invJobIDs[9], itemA.LatestInventoryRefs)
	}

	// Stale frontier -> Conflict.
	conflictRes, err := env.svc.SetRepositoryAccess(ctx, RepoAccessRequest{
		RepositoryID:               repoA,
		Action:                     ipc.RepositoryAccessDisable,
		ExpectedRepositoryRevision: 1,
		ExpectedFrontier:           0, // stale!
		RequestID:                  opsMustRequestID(t),
	})
	if err != nil {
		t.Fatalf("SetRepositoryAccess stale: %v", err)
	}
	if conflictRes.Status != ipc.HumanActionConflict {
		t.Fatalf("expected Conflict on stale frontier, got %+v", conflictRes)
	}

	// Rescan without WorktreeID MUST fail with invalid_input.
	_, err = env.svc.SetRepositoryAccess(ctx, RepoAccessRequest{
		RepositoryID:               repoA,
		Action:                     ipc.RepositoryAccessRescan,
		ExpectedRepositoryRevision: 1,
		ExpectedFrontier:           env.frontier(),
		RequestID:                  opsMustRequestID(t),
	})
	opsAssertDomainErr(t, err, model.ErrorInvalidInput)

	// Rescan while enabled enqueues capability_inventory:scan: job for wt1.
	rescanRes, err := env.svc.SetRepositoryAccess(ctx, RepoAccessRequest{
		RepositoryID:               repoA,
		Action:                     ipc.RepositoryAccessRescan,
		WorktreeID:                 &wt1,
		ExpectedRepositoryRevision: 1,
		ExpectedFrontier:           env.frontier(),
		RequestID:                  opsMustRequestID(t),
	})
	if err != nil || rescanRes.Status != ipc.HumanActionApplied {
		t.Fatalf("rescan while enabled failed: (%+v, %v)", rescanRes, err)
	}
	ovAfterRescan, err := env.svc.RepositoryAccessOverview(ctx, nil, 10)
	if err != nil {
		t.Fatalf("overview after rescan: %v", err)
	}
	for _, it := range ovAfterRescan.Items {
		if it.RepositoryID == repoA && len(it.ActiveInventoryJobs) != 1 {
			t.Fatalf("expected 1 active inventory job after rescan(wt1), got %d", len(it.ActiveInventoryJobs))
		}
	}

	// Repeat rescan for same wt1 with different request_id deduplicates -> NoDelta.
	dupRescan, err := env.svc.SetRepositoryAccess(ctx, RepoAccessRequest{
		RepositoryID:               repoA,
		Action:                     ipc.RepositoryAccessRescan,
		WorktreeID:                 &wt1,
		ExpectedRepositoryRevision: 1,
		ExpectedFrontier:           env.frontier(),
		RequestID:                  opsMustRequestID(t),
	})
	if err != nil || dupRescan.Status != ipc.HumanActionNoDelta {
		t.Fatalf("expected NoDelta on duplicate rescan, got (%+v, %v)", dupRescan, err)
	}

	// Disable repoA -> increments revision to 2, sets user_disabled=true, revokes active inventory jobs!
	fBeforeDisable := env.frontier()
	disReqID := opsMustRequestID(t)
	disRes, err := env.svc.SetRepositoryAccess(ctx, RepoAccessRequest{
		RepositoryID:               repoA,
		Action:                     ipc.RepositoryAccessDisable,
		ExpectedRepositoryRevision: 1,
		ExpectedFrontier:           fBeforeDisable,
		RequestID:                  disReqID,
	})
	if err != nil || disRes.Status != ipc.HumanActionApplied {
		t.Fatalf("disable repoA failed: (%+v, %v)", disRes, err)
	}

	// Idempotent replay with same request_id + same payload succeeds even though frontier advanced.
	replayRes, err := env.svc.SetRepositoryAccess(ctx, RepoAccessRequest{
		RepositoryID:               repoA,
		Action:                     ipc.RepositoryAccessDisable,
		ExpectedRepositoryRevision: 1,
		ExpectedFrontier:           fBeforeDisable,
		RequestID:                  disReqID,
	})
	if err != nil || replayRes.Status != ipc.HumanActionApplied || *replayRes.AuditEventRef != *disRes.AuditEventRef {
		t.Fatalf("expected idempotent replay, got (%+v, %v)", replayRes, err)
	}

	// Same request_id with DIFFERENT payload -> ErrorIdempotencyConflict.
	_, err = env.svc.SetRepositoryAccess(ctx, RepoAccessRequest{
		RepositoryID:               repoA,
		Action:                     ipc.RepositoryAccessEnable,
		WorktreeID:                 &wt1,
		ExpectedRepositoryRevision: 2,
		ExpectedFrontier:           env.frontier(),
		RequestID:                  disReqID,
	})
	opsAssertDomainErr(t, err, model.ErrorIdempotencyConflict)

	// Verify active inventory jobs were revoked on disable, and rescan is refused while disabled.
	ovAfterDisable, err := env.svc.RepositoryAccessOverview(ctx, nil, 10)
	if err != nil {
		t.Fatalf("overview after disable: %v", err)
	}
	for _, it := range ovAfterDisable.Items {
		if it.RepositoryID == repoA {
			if !it.UserDisabled || it.RepositoryRevision != 2 || len(it.ActiveInventoryJobs) != 0 {
				t.Fatalf("expected disabled rev=2 activeJobs=0, got %+v", it)
			}
		}
	}

	rescanDisabled, err := env.svc.SetRepositoryAccess(ctx, RepoAccessRequest{
		RepositoryID:               repoA,
		Action:                     ipc.RepositoryAccessRescan,
		WorktreeID:                 &wt1,
		ExpectedRepositoryRevision: 2,
		ExpectedFrontier:           env.frontier(),
		RequestID:                  opsMustRequestID(t),
	})
	if err != nil || rescanDisabled.Status != ipc.HumanActionUnavailable {
		t.Fatalf("expected Unavailable rescanning disabled repo, got (%+v, %v)", rescanDisabled, err)
	}

	// Enable repoA enqueues capability_inventory:enable: job for wt1 while keeping
	// user_disabled=true until the inventory scan completes (revalidation security gate).
	enReqID := opsMustRequestID(t)
	enRes, err := env.svc.SetRepositoryAccess(ctx, RepoAccessRequest{
		RepositoryID:               repoA,
		Action:                     ipc.RepositoryAccessEnable,
		WorktreeID:                 &wt1,
		ExpectedRepositoryRevision: 2,
		ExpectedFrontier:           env.frontier(),
		RequestID:                  enReqID,
	})
	if err != nil || enRes.Status != ipc.HumanActionApplied || enRes.CurrentRevisionRef == nil || *enRes.CurrentRevisionRef != enReqID.String() {
		t.Fatalf("enable repoA failed: (%+v, %v)", enRes, err)
	}
	ovAfterEnable, err := env.svc.RepositoryAccessOverview(ctx, nil, 10)
	if err != nil {
		t.Fatalf("overview after enable: %v", err)
	}
	for _, it := range ovAfterEnable.Items {
		if it.RepositoryID == repoA {
			if !it.UserDisabled || it.RepositoryRevision != 2 || len(it.ActiveInventoryJobs) != 1 || it.ActiveInventoryJobs[0].String() != enReqID.String() {
				t.Fatalf("expected pending-enable rev=2 user_disabled=true activeJobs=[%s], got %+v", enReqID, it)
			}
		}
	}
	// Duplicate enable for same worktree deduplicates -> NoDelta.
	dupEnable, err := env.svc.SetRepositoryAccess(ctx, RepoAccessRequest{
		RepositoryID:               repoA,
		Action:                     ipc.RepositoryAccessEnable,
		WorktreeID:                 &wt1,
		ExpectedRepositoryRevision: 2,
		ExpectedFrontier:           env.frontier(),
		RequestID:                  opsMustRequestID(t),
	})
	if err != nil || dupEnable.Status != ipc.HumanActionNoDelta {
		t.Fatalf("expected NoDelta on duplicate enable, got (%+v, %v)", dupEnable, err)
	}
}

func TestMaintenanceTwoPhaseForgetObjectAndCoreMembershipRetention(t *testing.T) {
	env := newOpsTestEnv(t)
	ctx := context.Background()
	nowUS := env.nowUS()

	repoID := opsMustRepoID(t)
	repoStr := repoID.String()
	opsSeedRepo(t, env.store, repoID, "/workspace/forget", 1, false, false, nowUS)

	// Seed target atom + surviving atom sharing one source observation + one unshared observation.
	atomTarget := opsMustAtomID(t)
	revTarget := opsMustRevisionID(t)
	aTarget := opsSeedAtom(t, env.store, atomTarget, revTarget, "repository", &repoID, "user_explicit", "forget-me", "sensitive memory", "", nowUS)
	opsSeedSearchDocForAtom(t, env.store, aTarget)

	atomSurvivor := opsMustAtomID(t)
	revSurvivor := opsMustRevisionID(t)
	aSurv := opsSeedAtom(t, env.store, atomSurvivor, revSurvivor, "repository", &repoID, "user_explicit", "keep-me", "surviving memory", "", nowUS)
	opsSeedSearchDocForAtom(t, env.store, aSurv)

	// Downstream Global procedure & support contract depending on revTarget.
	globalProcID := opsMustProcID(t)
	globalProcRev := opsMustRevisionID(t)
	opsSeedProcedure(t, env.store, globalProcID, globalProcRev, "global", nil, "active_stable", "Global Proc", "Depends on atom", "", nowUS)

	obsUnshared := "obs:" + opsMustUUIDv7(t)
	obsShared := "obs:" + opsMustUUIDv7(t)
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID: obsUnshared, SourceReceiptID: "rec:" + opsMustUUIDv7(t),
			SourceInstanceID: "si:f", SourceRevision: "r1", SourceRecordIdentity: "u1",
			SourceSessionRef: "s1", SourceKind: "codex_session", ObservationRole: "user",
			ArchiveMode: "external_indexed", SourceSequence: 1, CasRef: "blake3:11",
			EventTimeUS: nowUS, RecordedAtUS: nowUS, RepositoryID: &repoStr,
			SuppressionRefHash: opsPtr("hash-unshared"),
			ReceiptJSON:        `{}`, ObservationJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID: obsShared, SourceReceiptID: "rec:" + opsMustUUIDv7(t),
			SourceInstanceID: "si:f", SourceRevision: "r1", SourceRecordIdentity: "u2",
			SourceSessionRef: "s1", SourceKind: "codex_session", ObservationRole: "user",
			ArchiveMode: "external_indexed", SourceSequence: 2, CasRef: "blake3:22",
			EventTimeUS: nowUS, RecordedAtUS: nowUS, RepositoryID: &repoStr,
			SuppressionRefHash: opsPtr("hash-shared"),
			ReceiptJSON:        `{}`, ObservationJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertRelation(store.Relation{RelationKind: "atom_from_source_observation", SourceID: revTarget.String(), TargetID: obsUnshared}); err != nil {
			return err
		}
		if err := tx.UpsertRelation(store.Relation{RelationKind: "atom_from_source_observation", SourceID: revTarget.String(), TargetID: obsShared}); err != nil {
			return err
		}
		if err := tx.UpsertRelation(store.Relation{RelationKind: "atom_from_source_observation", SourceID: revSurvivor.String(), TargetID: obsShared}); err != nil {
			return err
		}
		scID := "sc:" + opsMustUUIDv7(t)
		if err := tx.UpsertSupportContract(store.SupportContract{
			SupportContractRevisionID: scID,
			SuccessorRef:              globalProcRev.String(),
			ValidationState:           opsPtr("valid"),
			ContractJSON:              fmt.Sprintf(`{"dependency_refs":[%q]}`, revTarget.String()),
		}); err != nil {
			return err
		}
		return tx.UpsertRelation(store.Relation{RelationKind: "support_contract_depends_on", SourceID: scID, TargetID: revTarget.String()})
	}); err != nil {
		t.Fatalf("seed forget graph: %v", err)
	}

	target := model.ObjectDeletionTarget{Kind: model.ProposalTargetAtom, AtomID: atomTarget}

	// Phase 1: Preview
	preview, err := env.svc.ForgetPreview(ctx, target)
	if err != nil {
		t.Fatalf("ForgetPreview: %v", err)
	}
	if preview.Status != DeletionPreviewAvailable || preview.Preview == nil {
		t.Fatalf("expected available preview, got %+v", preview)
	}
	if preview.Preview.SuppressedSourceCount != 1 || preview.Preview.SharedSourceCount != 1 {
		t.Fatalf("expected suppressed=1 shared=1, got %+v", preview.Preview)
	}
	if preview.Preview.DownstreamSupportRevalidationCount != 1 || preview.Preview.DependentProcedureReviewHoldCount != 1 {
		t.Fatalf("expected downstream contracts=1 procs=1, got %+v", preview.Preview)
	}

	// Phase 2 with mismatched expected_revision_ids -> Conflict.
	badRes, err := env.svc.ForgetObject(ctx, ForgetObjectRequest{
		Target:                     target,
		ExpectedRevisionIDs:        []model.RevisionID{opsMustRevisionID(t)},
		ExpectedDeletionGeneration: preview.Preview.DeletionGeneration,
		ExpectedFrontier:           preview.Frontier,
		RequestID:                  opsMustRequestID(t),
	})
	if err != nil || badRes.Status != ipc.HumanActionConflict {
		t.Fatalf("expected Conflict for mismatched revisions, got (%+v, %v)", badRes, err)
	}

	// Phase 2 exact execution -> Applied!
	okRes, err := env.svc.ForgetObject(ctx, ForgetObjectRequest{
		Target:                     target,
		ExpectedRevisionIDs:        preview.Preview.ExactRevisionIDs,
		ExpectedDeletionGeneration: preview.Preview.DeletionGeneration,
		ExpectedFrontier:           preview.Frontier,
		RequestID:                  opsMustRequestID(t),
	})
	if err != nil || okRes.Status != ipc.HumanActionApplied {
		t.Fatalf("ForgetObject failed: (%+v, %v)", okRes, err)
	}

	// Verify store state: atom removed, unshared suppressed, shared NOT suppressed, Global procedure -> review_hold!
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		if _, err := rx.GetCurrentAtom(atomTarget.String()); err == nil {
			t.Fatal("forgotten atom still exists in atoms table")
		}
		dels, err := rx.ListObjectDeletions()
		if err != nil {
			return err
		}
		foundDel := false
		for _, d := range dels {
			if d.TargetKind == "atom" && d.TargetID == atomTarget.String() {
				foundDel = true
			}
		}
		if !foundDel {
			t.Fatalf("expected object_deletions tombstone for %s", atomTarget)
		}
		supps, err := rx.ListSuppressionHashes()
		if err != nil {
			return err
		}
		suppSet := make(map[string]struct{}, len(supps))
		for _, s := range supps {
			suppSet[s.RefHash] = struct{}{}
		}
		if _, ok := suppSet["hash-unshared"]; !ok {
			t.Fatalf("expected hash-unshared suppressed, got %v", supps)
		}
		if _, ok := suppSet["hash-shared"]; ok {
			t.Fatalf("expected hash-shared NOT suppressed (survivor holds it), got %v", supps)
		}
		p, err := rx.GetCurrentProcedure(globalProcID.String())
		if err != nil {
			return err
		}
		if p.PublicationState != "review_hold" {
			t.Fatalf("expected downstream global procedure cascaded to review_hold, got %s", p.PublicationState)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify forget state: %v", err)
	}

	// Repeat forget returns NoDelta.
	repeatRes, err := env.svc.ForgetObject(ctx, ForgetObjectRequest{
		Target:                     target,
		ExpectedRevisionIDs:        preview.Preview.ExactRevisionIDs,
		ExpectedDeletionGeneration: preview.Preview.DeletionGeneration + 1,
		ExpectedFrontier:           env.frontier(),
		RequestID:                  opsMustRequestID(t),
	})
	if err != nil || repeatRes.Status != ipc.HumanActionNoDelta {
		t.Fatalf("expected NoDelta on repeat forget, got (%+v, %v)", repeatRes, err)
	}

	// Core membership forget retains underlying atom!
	coreID := opsMustCoreID(t)
	coreRev := opsMustRevisionID(t)
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertCoreMembership(store.CoreMembership{
			MembershipRevisionID: coreRev.String(),
			CoreMembershipID:     coreID.String(),
			IsCurrent:            true,
			ScopeKind:            "repository",
			RepositoryID:         &repoStr,
			AtomRevisionID:       revSurvivor.String(),
			SupportContractRef:   "sc:core",
			Active:               true,
			OccurredAtUS:         nowUS,
			IngestedAtUS:         nowUS,
			PayloadJSON:          `{}`,
		})
	}); err != nil {
		t.Fatalf("seed core membership: %v", err)
	}
	cmTarget := model.ObjectDeletionTarget{Kind: model.ProposalTargetCoreMembership, CoreMembershipID: coreID}
	cmPreview, err := env.svc.ForgetPreview(ctx, cmTarget)
	if err != nil {
		t.Fatalf("ForgetPreview core_membership: %v", err)
	}
	if !cmPreview.CoreMembershipAtomRetained || cmPreview.Preview == nil {
		t.Fatalf("expected CoreMembershipAtomRetained=true, got %+v", cmPreview)
	}
	cmRes, err := env.svc.ForgetObject(ctx, ForgetObjectRequest{
		Target:                     cmTarget,
		ExpectedRevisionIDs:        cmPreview.Preview.ExactRevisionIDs,
		ExpectedDeletionGeneration: cmPreview.Preview.DeletionGeneration,
		ExpectedFrontier:           cmPreview.Frontier,
		RequestID:                  opsMustRequestID(t),
	})
	if err != nil || cmRes.Status != ipc.HumanActionApplied {
		t.Fatalf("ForgetObject core_membership failed: (%+v, %v)", cmRes, err)
	}
	// Surviving atom MUST still exist!
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		if _, err := rx.GetCurrentAtom(atomSurvivor.String()); err != nil {
			t.Fatalf("underlying atom was erroneously deleted on core_membership forget: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify atom retained: %v", err)
	}
}

func TestMaintenanceTwoPhasePurgeRepositoryBlockersAndConfirmation(t *testing.T) {
	env := newOpsTestEnv(t)
	ctx := context.Background()
	nowUS := env.nowUS()

	repoTarget := opsMustRepoID(t)
	opsSeedRepo(t, env.store, repoTarget, "/workspace/purge-me", 1, false, false, nowUS)
	wtID := opsMustWorktreeID(t)
	opsSeedWorktree(t, env.store, wtID, repoTarget, "active", "/workspace/purge-me", 1, nowUS)

	atomID := opsMustAtomID(t)
	atomRev := opsMustRevisionID(t)
	a := opsSeedAtom(t, env.store, atomID, atomRev, "repository", &repoTarget, "user_explicit", "repo-fact", "fact to purge", "", nowUS)
	opsSeedSearchDocForAtom(t, env.store, a)

	// Add a Global atom depending on repoTarget's atom -> creates repository_derived_global_dependency blocker!
	globalAtomID := opsMustAtomID(t)
	globalAtomRev := opsMustRevisionID(t)
	opsSeedAtom(t, env.store, globalAtomID, globalAtomRev, "global", nil, "user_explicit", "global-fact", "depends on repo", "", nowUS)
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertRelation(store.Relation{
			RelationKind: "atom_derived_from",
			SourceID:     globalAtomRev.String(),
			TargetID:     atomRev.String(),
		})
	}); err != nil {
		t.Fatalf("seed blocker relation: %v", err)
	}

	// Phase 1: Preview shows blocker and PermitsPending == false.
	blockedPrev, err := env.svc.PurgePreview(ctx, repoTarget, 1)
	if err != nil {
		t.Fatalf("PurgePreview blocked: %v", err)
	}
	if blockedPrev.PermitsPending || blockedPrev.Preview == nil || len(blockedPrev.Preview.Blockers) == 0 {
		t.Fatalf("expected blocked preview, got %+v", blockedPrev)
	}
	if blockedPrev.Preview.Blockers[0] != BlockerRepoDerivedGlobalDep {
		t.Fatalf("expected repository_derived_global_dependency blocker, got %+v", blockedPrev.Preview.Blockers)
	}

	// Phase 2 rejects mismatched repository_confirmation with invalid_input.
	_, err = env.svc.PurgeRepository(ctx, PurgeRepositoryRequest{
		RepositoryID:               repoTarget,
		RepositoryConfirmation:     "wrong-confirmation",
		ExpectedRepositoryRevision: 1,
		ExpectedDeletionGeneration: blockedPrev.Preview.DeletionGeneration,
		ExpectedFrontier:           blockedPrev.Frontier,
		RequestID:                  opsMustRequestID(t),
	})
	opsAssertDomainErr(t, err, model.ErrorInvalidInput)

	// Phase 2 refuses blocked repo with Unavailable.
	blockedRes, err := env.svc.PurgeRepository(ctx, PurgeRepositoryRequest{
		RepositoryID:               repoTarget,
		RepositoryConfirmation:     repoTarget.String(),
		ExpectedRepositoryRevision: 1,
		ExpectedDeletionGeneration: blockedPrev.Preview.DeletionGeneration,
		ExpectedFrontier:           blockedPrev.Frontier,
		RequestID:                  opsMustRequestID(t),
	})
	if err != nil || blockedRes.Status != ipc.HumanActionUnavailable {
		t.Fatalf("expected Unavailable on blocked purge, got (%+v, %v)", blockedRes, err)
	}

	// Remove blocker relation -> now PurgePreview succeeds and PurgeRepository executes!
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.DeleteRelation("atom_derived_from", globalAtomRev.String(), atomRev.String())
	}); err != nil {
		t.Fatalf("delete blocker relation: %v", err)
	}

	cleanPrev, err := env.svc.PurgePreview(ctx, repoTarget, 1)
	if err != nil {
		t.Fatalf("PurgePreview clean: %v", err)
	}
	if !cleanPrev.PermitsPending || cleanPrev.Preview == nil || len(cleanPrev.Preview.Blockers) != 0 || cleanPrev.Preview.AffectedAtomCount != 1 {
		t.Fatalf("unexpected clean PurgePreview: %+v", cleanPrev)
	}

	purgeRes, err := env.svc.PurgeRepository(ctx, PurgeRepositoryRequest{
		RepositoryID:               repoTarget,
		RepositoryConfirmation:     repoTarget.String(),
		ExpectedRepositoryRevision: 1,
		ExpectedDeletionGeneration: cleanPrev.Preview.DeletionGeneration,
		ExpectedFrontier:           cleanPrev.Frontier,
		RequestID:                  opsMustRequestID(t),
	})
	if err != nil || purgeRes.Status != ipc.HumanActionApplied {
		t.Fatalf("PurgeRepository failed: (%+v, %v)", purgeRes, err)
	}

	// Verify closure deleted & scope_purges tombstone written.
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		if purged, err := rx.IsRepositoryPurged(repoTarget.String()); err != nil || !purged {
			t.Fatalf("expected scope_purges tombstone, got (%v, %v)", purged, err)
		}
		if _, err := rx.GetCurrentAtom(atomID.String()); err == nil {
			t.Fatal("purged repo atom still exists")
		}
		return nil
	}); err != nil {
		t.Fatalf("verify purge state: %v", err)
	}

	// Repeat purge -> NoDelta.
	repeatPurge, err := env.svc.PurgeRepository(ctx, PurgeRepositoryRequest{
		RepositoryID:               repoTarget,
		RepositoryConfirmation:     repoTarget.String(),
		ExpectedRepositoryRevision: 1,
		ExpectedDeletionGeneration: cleanPrev.Preview.DeletionGeneration + 1,
		ExpectedFrontier:           env.frontier(),
		RequestID:                  opsMustRequestID(t),
	})
	if err != nil || repeatPurge.Status != ipc.HumanActionNoDelta {
		t.Fatalf("expected NoDelta on already-purged repo, got (%+v, %v)", repeatPurge, err)
	}
}

func TestMaintenanceWakeMemoryAndMaintenanceJobEnqueue(t *testing.T) {
	env := newOpsTestEnv(t)
	ctx := context.Background()
	nowUS := env.nowUS()

	atomID := opsMustAtomID(t)
	atomRev := opsMustRevisionID(t)
	opsSeedAtom(t, env.store, atomID, atomRev, "global", nil, "user_explicit", "dormant-atom", "wake me up", "", nowUS)

	procID := opsMustProcID(t)
	procRev := opsMustRevisionID(t)
	opsSeedProcedure(t, env.store, procID, procRev, "global", nil, "active_stable", "Dormant Proc", "wake me too", "", nowUS)

	// Mark both dormant in memory_vitality with existing strong_use_count=3 and weak_streak=4.
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, pair := range [][2]string{{"atom", atomID.String()}, {"procedure", procID.String()}} {
			if err := tx.UpsertMemoryVitality(store.MemoryVitality{
				ObjectKind:        pair[0],
				ObjectID:          pair[1],
				State:             "dormant",
				StrongUseCount:    3,
				WeakStreak:        4,
				DormantAtUS:       opsPtr(nowUS - 10_000),
				DormantReason:     opsPtr("idle_expired"),
				FadeMultiplierBPS: 0,
				UpdatedAtUS:       nowUS - 10_000,
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed dormant vitality: %v", err)
	}

	// core_membership MUST be rejected with invalid_input!
	_, err := env.svc.WakeMemory(ctx, WakeMemoryRequest{
		Target:           model.ObjectDeletionTarget{Kind: model.ProposalTargetCoreMembership, CoreMembershipID: opsMustCoreID(t)},
		ExpectedFrontier: env.frontier(),
		RequestID:        opsMustRequestID(t),
	})
	opsAssertDomainErr(t, err, model.ErrorInvalidInput)

	// 1-click wake dormant atom & procedure -> active, fade=10000, weak_streak=0, strong_use_count UNCHANGED (3)!
	targets := []struct {
		kind   string
		id     string
		target model.ObjectDeletionTarget
	}{
		{"atom", atomID.String(), model.ObjectDeletionTarget{Kind: model.ProposalTargetAtom, AtomID: atomID}},
		{"procedure", procID.String(), model.ObjectDeletionTarget{Kind: model.ProposalTargetProcedure, ProcedureID: procID}},
	}
	for _, tc := range targets {
		wRes, err := env.svc.WakeMemory(ctx, WakeMemoryRequest{
			Target:           tc.target,
			ExpectedFrontier: env.frontier(),
			RequestID:        opsMustRequestID(t),
		})
		if err != nil || wRes.Status != ipc.HumanActionApplied {
			t.Fatalf("WakeMemory(%s) failed: (%+v, %v)", tc.kind, wRes, err)
		}
		if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			v, err := rx.GetMemoryVitality(tc.kind, tc.id)
			if err != nil {
				return err
			}
			if v.State != "active" || v.FadeMultiplierBPS != 10000 || v.WeakStreak != 0 || v.ManualWakeAtUS == 0 || v.StrongUseCount != 3 {
				t.Fatalf("unexpected woken vitality for %s: %+v", tc.kind, v)
			}
			return nil
		}); err != nil {
			t.Fatalf("check woken vitality: %v", err)
		}
	}

	// Waking a forgotten atom MUST return Unavailable ("memory_forgotten").
	atomTarget := model.ObjectDeletionTarget{Kind: model.ProposalTargetAtom, AtomID: atomID}
	prev, err := env.svc.ForgetPreview(ctx, atomTarget)
	if err != nil {
		t.Fatalf("ForgetPreview: %v", err)
	}
	if _, err := env.svc.ForgetObject(ctx, ForgetObjectRequest{
		Target:                     atomTarget,
		ExpectedRevisionIDs:        prev.Preview.ExactRevisionIDs,
		ExpectedDeletionGeneration: prev.Preview.DeletionGeneration,
		ExpectedFrontier:           prev.Frontier,
		RequestID:                  opsMustRequestID(t),
	}); err != nil {
		t.Fatalf("ForgetObject: %v", err)
	}
	wakeForgotten, err := env.svc.WakeMemory(ctx, WakeMemoryRequest{
		Target:           atomTarget,
		ExpectedFrontier: env.frontier(),
		RequestID:        opsMustRequestID(t),
	})
	if err != nil || wakeForgotten.Status != ipc.HumanActionUnavailable {
		t.Fatalf("expected Unavailable waking forgotten atom, got (%+v, %v)", wakeForgotten, err)
	}

	// Maintenance job enqueueing: create_backup, verify_backup (requires backup_job_id), collect_garbage, compact.
	_, err = env.svc.EnqueueMaintenanceJob(ctx, MaintenanceJobRequest{
		JobKind:          MaintenanceJobVerifyBackup,
		ExpectedFrontier: env.frontier(),
		RequestID:        opsMustRequestID(t),
	})
	opsAssertDomainErr(t, err, model.ErrorInvalidInput)

	bkJobID := opsMustJobID(t)
	for _, req := range []MaintenanceJobRequest{
		{JobKind: MaintenanceJobCreateBackup, RequestID: opsMustRequestID(t)},
		{JobKind: MaintenanceJobVerifyBackup, BackupJobID: &bkJobID, RequestID: opsMustRequestID(t)},
		{JobKind: MaintenanceJobCollectGarbage, RequestID: opsMustRequestID(t)},
		{JobKind: MaintenanceJobCompact, RequestID: opsMustRequestID(t)},
	} {
		req.ExpectedFrontier = env.frontier()
		res, err := env.svc.EnqueueMaintenanceJob(ctx, req)
		if err != nil || res.Status != ipc.HumanActionApplied {
			t.Fatalf("EnqueueMaintenanceJob(%s) failed: (%+v, %v)", req.JobKind, res, err)
		}
		// Replay same request_id returns Applied idempotently!
		replay, err := env.svc.EnqueueMaintenanceJob(ctx, req)
		if err != nil || replay.Status != ipc.HumanActionApplied || *replay.AuditEventRef != *res.AuditEventRef {
			t.Fatalf("EnqueueMaintenanceJob(%s) replay failed: (%+v, %v)", req.JobKind, replay, err)
		}
	}
}
