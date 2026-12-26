package governance

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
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
	var syncedVitalities []store.MemoryVitality
	env.svc.SetVitalitySyncHook(func(v store.MemoryVitality) {
		// Opening WithReadTx inside the hook proves it runs strictly post-commit (outside WriteTx).
		if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			persisted, err := rx.GetMemoryVitality(v.ObjectKind, v.ObjectID)
			if err != nil {
				return err
			}
			if persisted.State != "active" || persisted.ManualWakeAtUS != v.ManualWakeAtUS {
				t.Errorf("hook observed uncommitted vitality: hook=%+v db=%+v", v, persisted)
			}
			return nil
		}); err != nil {
			t.Errorf("post-commit ReadTx inside VitalitySyncHook failed: %v", err)
		}
		syncedVitalities = append(syncedVitalities, v)
	})

	targets := []struct {
		kind   string
		id     string
		target model.ObjectDeletionTarget
	}{
		{"atom", atomID.String(), model.ObjectDeletionTarget{Kind: model.ProposalTargetAtom, AtomID: atomID}},
		{"procedure", procID.String(), model.ObjectDeletionTarget{Kind: model.ProposalTargetProcedure, ProcedureID: procID}},
	}
	var firstWakeReq WakeMemoryRequest
	for i, tc := range targets {
		wReq := WakeMemoryRequest{
			Target:           tc.target,
			ExpectedFrontier: env.frontier(),
			RequestID:        opsMustRequestID(t),
		}
		if i == 0 {
			firstWakeReq = wReq
		}
		wRes, err := env.svc.WakeMemory(ctx, wReq)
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
	if len(syncedVitalities) != 2 ||
		syncedVitalities[0].ObjectID != atomID.String() || syncedVitalities[0].StrongUseCount != 3 ||
		syncedVitalities[1].ObjectID != procID.String() || syncedVitalities[1].StrongUseCount != 3 {
		t.Fatalf("expected 2 post-commit vitality sync callbacks, got %+v", syncedVitalities)
	}
	// Idempotent replay MUST NOT re-invoke VitalitySyncHook.
	if replayRes, err := env.svc.WakeMemory(ctx, firstWakeReq); err != nil || replayRes.Status != ipc.HumanActionApplied {
		t.Fatalf("WakeMemory replay failed: (%+v, %v)", replayRes, err)
	}
	if len(syncedVitalities) != 2 {
		t.Fatalf("expected VitalitySyncHook NOT called on idempotent replay, got %d calls", len(syncedVitalities))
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
	if len(syncedVitalities) != 2 {
		t.Fatalf("expected VitalitySyncHook NOT called for forgotten atom, got %d calls", len(syncedVitalities))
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

// TestMaintenanceRepoDerivedGlobalProposalBlocksRepositoryPurge verifies Trap #21
// (Rust maintenance.rs:1173 repository_derived_global_proposal_blocks_repository_purge):
//   - repo-local pending proposals under ScopeRepository(R1) do NOT block purging R1
//   - unrelated pending Global proposals referencing another repo R2 do NOT block R1
//   - pending Global atom/procedure proposals referencing R1's obs:/src:/atom/procedure/
//     work_episode/semantic_digest DO increment RepositoryDerivedGlobalDependencyCount,
//     add BlockerRepoDerivedGlobalDep (PermitsPending == false), and cause
//     PurgeRepository to return HumanActionUnavailable while preserving the proposals.
func TestMaintenanceRepoDerivedGlobalProposalBlocksRepositoryPurge(t *testing.T) {
	env := newOpsTestEnv(t)
	ctx := context.Background()
	nowUS := env.nowUS()

	revSvc := NewReviewService(env.store, WithReviewClock(func() time.Time {
		return time.UnixMicro(env.nowUS())
	}))

	repo1 := opsMustRepoID(t)
	repo2 := opsMustRepoID(t)
	repo1Str := repo1.String()
	repo2Str := repo2.String()
	opsSeedRepo(t, env.store, repo1, "/workspace/repo-r1", 1, false, false, nowUS)
	opsSeedRepo(t, env.store, repo2, "/workspace/repo-r2", 1, false, false, nowUS)

	obsR1 := model.SourceObservationIDFromDigest(revTestHash(0x11))
	srcR1 := model.SourceReceiptIDFromDigest(revTestHash(0x12))
	obsR2 := model.SourceObservationIDFromDigest(revTestHash(0x21))
	srcR2 := model.SourceReceiptIDFromDigest(revTestHash(0x22))
	obsGlobal := model.SourceObservationIDFromDigest(revTestHash(0x31))

	taskR1 := model.NewTaskID()
	wsR1 := model.NewWorkstreamID()
	epR1 := model.NewWorkEpisodeID()
	epR1Rev := opsMustRevisionID(t)
	digR1 := model.NewSemanticDigestID()

	atomR1ID := opsMustAtomID(t)
	atomR1Rev := opsMustRevisionID(t)
	opsSeedAtom(t, env.store, atomR1ID, atomR1Rev, "repository", &repo1, "user_explicit", "r1-fact", "repo1 fact", "", nowUS)

	procR1ID := opsMustProcID(t)
	procR1Rev := opsMustRevisionID(t)
	opsSeedProcedure(t, env.store, procR1ID, procR1Rev, "repository", &repo1, "active_stable", "R1 Proc", "repo1 proc", "", nowUS)

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID: obsR1.String(), SourceReceiptID: srcR1.String(),
			SourceInstanceID: "si:r1", SourceRevision: "r1", SourceRecordIdentity: "u1",
			SourceSessionRef: "s1", SourceKind: "codex_session", ObservationRole: "user",
			ArchiveMode: "external_indexed", SourceSequence: 1, CasRef: "blake3:11",
			EventTimeUS: nowUS, RecordedAtUS: nowUS, RepositoryID: &repo1Str,
			ReceiptJSON: `{}`, ObservationJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID: obsR2.String(), SourceReceiptID: srcR2.String(),
			SourceInstanceID: "si:r2", SourceRevision: "r1", SourceRecordIdentity: "u2",
			SourceSessionRef: "s2", SourceKind: "codex_session", ObservationRole: "user",
			ArchiveMode: "external_indexed", SourceSequence: 1, CasRef: "blake3:22",
			EventTimeUS: nowUS, RecordedAtUS: nowUS, RepositoryID: &repo2Str,
			ReceiptJSON: `{}`, ObservationJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: epR1Rev.String(), EpisodeID: epR1.String(), IsCurrent: true,
			TaskID: taskR1.String(), WorkstreamID: wsR1.String(), RepositoryID: &repo1Str,
			LifecycleStatus: "open", BoundaryStatus: "confirmed",
			SourceWatermark: 1, SemanticWatermark: 1,
			OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		return tx.UpsertSemanticDigest(store.SemanticDigest{
			SemanticDigestID: digR1.String(), EpisodeID: opsPtr(epR1.String()),
			Status: "accepted", TriggerKind: "episode_close",
			FromWatermark: 0, ToWatermark: 1, RepositoryID: &repo1Str,
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS,
			PayloadJSON: `{}`,
		})
	}); err != nil {
		t.Fatalf("seed R1/R2 fixtures: %v", err)
	}

	makeAtomDraft := func(scope model.Scope, subj, text string, obsRefs []model.SourceObservationID, evRefs []string, supportRevs []model.RevisionID) model.AtomDraft {
		return model.AtomDraft{
			Kind:            model.AtomKindFact,
			EpistemicStatus: model.EpistemicUnverified,
			Value: model.AtomValue{
				Text:                 text,
				Subject:              subj,
				Predicate:            "states",
				Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
				CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
			},
			Scope:                   scope,
			ApplicabilityExpr:       model.ApplicabilityAlways(),
			ValidityInterval:        model.ValidityInterval{ValidFromUS: 1_000_000},
			Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed},
			SourceObservationRefs:   revNormalizeObservations(obsRefs),
			EvidenceRefs:            revNormalizeStrings(evRefs),
			SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
			SupportsRevisionRefs:    revNormalizeRevisions(supportRevs),
			ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		}
	}
	makeProcDraft := func(scope model.Scope, title string, supportRefs []model.RevisionID, evRefs []string) model.ProcedureDraft {
		return model.ProcedureDraft{
			Scope:   scope,
			Title:   title,
			Summary: "summary for " + title,
			Kind:    model.ProcedureKindWorkflow,
			When: model.ProcedureWhen{
				Goals:    codec.NonNilSlice[string]{title},
				Targets:  codec.NonNilSlice[string]{},
				Signals:  codec.NonNilSlice[string]{},
				Stage:    "implement",
				Requires: codec.NonNilSlice[string]{},
				Excludes: codec.NonNilSlice[string]{},
			},
			ConditionIRVersion: 1,
			ApplicabilityExpr:  model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
			AvoidExpr:          model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
			CompletionExpr:     model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
			Actions: model.ProcedureActions{
				Stages:   codec.NonNilSlice[string]{"Step 1: run"},
				Branches: codec.NonNilSlice[model.ProcedureBranch]{},
				Avoid:    codec.NonNilSlice[string]{},
			},
			Done: model.ProcedureDone{
				Success: codec.NonNilSlice[string]{"passed"},
				Abort:   codec.NonNilSlice[string]{"failed"},
				Verify:  codec.NonNilSlice[string]{"go test"},
			},
			Pitfalls:            codec.NonNilSlice[string]{},
			EvidenceRefs:        revNormalizeStrings(evRefs),
			SupportRevisionRefs: revNormalizeRevisions(supportRefs),
		}
	}

	// 1. Repo-local pending proposal under ScopeRepository(R1) MUST NOT block purging R1.
	localDraft := makeAtomDraft(model.RepositoryScope(repo1), "local-fact", "local evidence", []model.SourceObservationID{obsR1}, []string{srcR1.String()}, nil)
	if sub, err := revSvc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:       model.ProposalTargetAtom,
		Operation:        model.ProposalOpCreate,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &localDraft}},
		EvidenceRefs:     []string{srcR1.String()},
		SourceCohortRefs: []string{srcR1.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	}); err != nil || sub.Kind != SubmitOutcomeRevision {
		t.Fatalf("submit local proposal: (%+v, %v)", sub, err)
	}

	// Unrelated pending Global proposal referencing R2 MUST NOT block purging R1.
	r2GlobalDraft := makeAtomDraft(model.GlobalScope(), "r2-global", "derived from r2 only", []model.SourceObservationID{obsR2}, []string{srcR2.String()}, nil)
	r2GlobalSub, err := revSvc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:       model.ProposalTargetAtom,
		Operation:        model.ProposalOpCreate,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &r2GlobalDraft}},
		EvidenceRefs:     []string{srcR2.String()},
		SourceCohortRefs: []string{srcR2.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil || r2GlobalSub.Kind != SubmitOutcomeRevision || r2GlobalSub.Proposal == nil {
		t.Fatalf("submit R2 global proposal: (%+v, %v)", r2GlobalSub, err)
	}

	localPrev, err := env.svc.PurgePreview(ctx, repo1, 1)
	if err != nil {
		t.Fatalf("PurgePreview(repo1, local only): %v", err)
	}
	if !localPrev.PermitsPending || localPrev.Preview == nil ||
		localPrev.Preview.RepositoryDerivedGlobalDependencyCount != 0 ||
		slices.Contains(localPrev.Preview.Blockers, BlockerRepoDerivedGlobalDep) {
		t.Fatalf("expected clean PurgePreview with only local/R2 proposals, got %+v (preview=%+v)", localPrev, localPrev.Preview)
	}

	// 2. Pending Global atom proposal referencing R1's obs:/src: MUST block PurgePreview & PurgeRepository.
	globalAtomDraft := makeAtomDraft(model.GlobalScope(), "global-from-r1", "derived from r1", []model.SourceObservationID{obsR1}, []string{srcR1.String()}, nil)
	globalAtomSub, err := revSvc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:       model.ProposalTargetAtom,
		Operation:        model.ProposalOpCreate,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &globalAtomDraft}},
		EvidenceRefs:     []string{srcR1.String()},
		SourceCohortRefs: []string{srcR1.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil || globalAtomSub.Kind != SubmitOutcomeRevision || globalAtomSub.Proposal == nil {
		t.Fatalf("submit global atom proposal: (%+v, %v)", globalAtomSub, err)
	}

	blockedPrev, err := env.svc.PurgePreview(ctx, repo1, 1)
	if err != nil {
		t.Fatalf("PurgePreview(repo1, global atom proposal): %v", err)
	}
	if blockedPrev.PermitsPending || blockedPrev.Preview == nil ||
		blockedPrev.Preview.RepositoryDerivedGlobalDependencyCount != 1 ||
		!slices.Contains(blockedPrev.Preview.Blockers, BlockerRepoDerivedGlobalDep) {
		t.Fatalf("expected blocked PurgePreview(count=1), got %+v (preview=%+v)", blockedPrev, blockedPrev.Preview)
	}

	blockedRes, err := env.svc.PurgeRepository(ctx, PurgeRepositoryRequest{
		RepositoryID:               repo1,
		RepositoryConfirmation:     repo1Str,
		ExpectedRepositoryRevision: 1,
		ExpectedDeletionGeneration: blockedPrev.Preview.DeletionGeneration,
		ExpectedFrontier:           blockedPrev.Frontier,
		RequestID:                  opsMustRequestID(t),
	})
	if err != nil || blockedRes.Status != ipc.HumanActionUnavailable {
		t.Fatalf("expected HumanActionUnavailable on blocked PurgeRepository, got (%+v, %v)", blockedRes, err)
	}
	// Verify repo1 is NOT purged and the pending Global proposal is preserved.
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		if purged, err := rx.IsRepositoryPurged(repo1Str); err != nil || purged {
			t.Fatalf("blocked repo1 must not be purged: (%v, %v)", purged, err)
		}
		prop, _, err := revGetCurrentProposal(rx, globalAtomSub.Proposal.ProposalID)
		if err != nil || prop.Status != model.ProposalStatusPending {
			t.Fatalf("pending global proposal must be preserved, got (%+v, %v)", prop, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify blocked state: %v", err)
	}

	// Rejecting the pending Global atom proposal clears that blocker.
	if _, err := revSvc.ReviseProposalStatus(ctx, ReviseProposalStatusRequest{
		ProposalID:   globalAtomSub.Proposal.ProposalID,
		NextStatus:   model.ProposalStatusRejected,
		ReviewReason: revStrPtr("rejected_before_purge"),
	}); err != nil {
		t.Fatalf("reject global atom proposal: %v", err)
	}

	// 3. Pending Global procedure proposal referencing R1's atom revision + pending Global atom proposals
	// referencing R1's procedure, work_episode, and semantic_digest MUST each increment the blocker count.
	globalProcDraft := makeProcDraft(model.GlobalScope(), "Global Proc From R1", []model.RevisionID{atomR1Rev}, []string{srcR1.String()})
	globalProcSub, err := revSvc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:       model.ProposalTargetProcedure,
		Operation:        model.ProposalOpCreate,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetProcedure, Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpCreate, Draft: &globalProcDraft}},
		EvidenceRefs:     []string{srcR1.String()},
		SourceCohortRefs: []string{srcR1.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil || globalProcSub.Kind != SubmitOutcomeRevision || globalProcSub.Proposal == nil {
		t.Fatalf("submit global procedure proposal: (%+v, %v)", globalProcSub, err)
	}

	epGlobalDraft := makeAtomDraft(model.GlobalScope(), "ep-global", "derived from r1 episode", []model.SourceObservationID{obsGlobal}, []string{epR1.String()}, nil)
	epGlobalSub, err := revSvc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:       model.ProposalTargetAtom,
		Operation:        model.ProposalOpCreate,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &epGlobalDraft}},
		EvidenceRefs:     []string{epR1.String()},
		SourceCohortRefs: []string{epR1.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil || epGlobalSub.Kind != SubmitOutcomeRevision || epGlobalSub.Proposal == nil {
		t.Fatalf("submit episode-ref global proposal: (%+v, %v)", epGlobalSub, err)
	}

	digGlobalDraft := makeAtomDraft(model.GlobalScope(), "dig-global", "derived from r1 digest", []model.SourceObservationID{obsGlobal}, []string{digR1.String()}, nil)
	digGlobalSub, err := revSvc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:       model.ProposalTargetAtom,
		Operation:        model.ProposalOpCreate,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &digGlobalDraft}},
		EvidenceRefs:     []string{digR1.String()},
		SourceCohortRefs: []string{digR1.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil || digGlobalSub.Kind != SubmitOutcomeRevision || digGlobalSub.Proposal == nil {
		t.Fatalf("submit digest-ref global proposal: (%+v, %v)", digGlobalSub, err)
	}

	procRefDraft := makeAtomDraft(model.GlobalScope(), "proc-ref-global", "derived from r1 proc", []model.SourceObservationID{obsGlobal}, []string{procR1ID.String()}, nil)
	procRefSub, err := revSvc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:       model.ProposalTargetAtom,
		Operation:        model.ProposalOpCreate,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &procRefDraft}},
		EvidenceRefs:     []string{procR1ID.String()},
		SourceCohortRefs: []string{procR1ID.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil || procRefSub.Kind != SubmitOutcomeRevision || procRefSub.Proposal == nil {
		t.Fatalf("submit proc-ref global proposal: (%+v, %v)", procRefSub, err)
	}

	multiPrev, err := env.svc.PurgePreview(ctx, repo1, 1)
	if err != nil {
		t.Fatalf("PurgePreview(repo1, 4 global proposals): %v", err)
	}
	if multiPrev.PermitsPending || multiPrev.Preview == nil ||
		multiPrev.Preview.RepositoryDerivedGlobalDependencyCount != 4 ||
		!slices.Contains(multiPrev.Preview.Blockers, BlockerRepoDerivedGlobalDep) {
		t.Fatalf("expected count=4 blocked preview, got %+v (preview=%+v)", multiPrev, multiPrev.Preview)
	}

	blockedProcRes, err := env.svc.PurgeRepository(ctx, PurgeRepositoryRequest{
		RepositoryID:               repo1,
		RepositoryConfirmation:     repo1Str,
		ExpectedRepositoryRevision: 1,
		ExpectedDeletionGeneration: multiPrev.Preview.DeletionGeneration,
		ExpectedFrontier:           multiPrev.Frontier,
		RequestID:                  opsMustRequestID(t),
	})
	if err != nil || blockedProcRes.Status != ipc.HumanActionUnavailable {
		t.Fatalf("expected Unavailable with pending Global procedure/episode/digest proposals, got (%+v, %v)", blockedProcRes, err)
	}

	// Reject all 4 R1-derived Global proposals -> PurgePreview becomes clean and PurgeRepository succeeds,
	// while R2's unrelated pending Global proposal remains untouched.
	for _, pid := range []model.RevisionProposalID{
		globalProcSub.Proposal.ProposalID,
		epGlobalSub.Proposal.ProposalID,
		digGlobalSub.Proposal.ProposalID,
		procRefSub.Proposal.ProposalID,
	} {
		if _, err := revSvc.ReviseProposalStatus(ctx, ReviseProposalStatusRequest{
			ProposalID:   pid,
			NextStatus:   model.ProposalStatusRejected,
			ReviewReason: revStrPtr("cleared"),
		}); err != nil {
			t.Fatalf("reject proposal %s: %v", pid, err)
		}
	}

	cleanPrev, err := env.svc.PurgePreview(ctx, repo1, 1)
	if err != nil {
		t.Fatalf("PurgePreview(repo1, cleared): %v", err)
	}
	if !cleanPrev.PermitsPending || cleanPrev.Preview == nil || cleanPrev.Preview.RepositoryDerivedGlobalDependencyCount != 0 {
		t.Fatalf("expected clean PurgePreview after clearing global proposals, got %+v (preview=%+v)", cleanPrev, cleanPrev.Preview)
	}

	purgeRes, err := env.svc.PurgeRepository(ctx, PurgeRepositoryRequest{
		RepositoryID:               repo1,
		RepositoryConfirmation:     repo1Str,
		ExpectedRepositoryRevision: 1,
		ExpectedDeletionGeneration: cleanPrev.Preview.DeletionGeneration,
		ExpectedFrontier:           cleanPrev.Frontier,
		RequestID:                  opsMustRequestID(t),
	})
	if err != nil || purgeRes.Status != ipc.HumanActionApplied {
		t.Fatalf("PurgeRepository(repo1) after clearing blockers failed: (%+v, %v)", purgeRes, err)
	}
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		prop, _, err := revGetCurrentProposal(rx, r2GlobalSub.Proposal.ProposalID)
		if err != nil || prop.Status != model.ProposalStatusPending {
			t.Fatalf("unrelated R2 global proposal must remain pending, got (%+v, %v)", prop, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify R2 proposal preserved: %v", err)
	}
}

// TestMaintenanceRepoDerivedGlobalSemanticObjectsBlockRepositoryPurge verifies
// active Global procedures, core_memberships, and support_contracts derived from R1
// block PurgePreview & PurgeRepository (while repo-local core_membership + contract do not).
func TestMaintenanceRepoDerivedGlobalSemanticObjectsBlockRepositoryPurge(t *testing.T) {
	env := newOpsTestEnv(t)
	ctx := context.Background()
	nowUS := env.nowUS()

	repo1 := opsMustRepoID(t)
	repo1Str := repo1.String()
	opsSeedRepo(t, env.store, repo1, "/workspace/repo-sem", 1, false, false, nowUS)

	atomR1ID := opsMustAtomID(t)
	atomR1Rev := opsMustRevisionID(t)
	opsSeedAtom(t, env.store, atomR1ID, atomR1Rev, "repository", &repo1, "user_explicit", "r1-base", "base atom", "", nowUS)

	// Repo-local core_membership + owned support_contract MUST NOT block purging R1.
	localCoreID := opsMustCoreID(t)
	localCoreRev := opsMustRevisionID(t)
	localSCID := opsMustRevisionID(t)
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertCoreMembership(store.CoreMembership{
			MembershipRevisionID: localCoreRev.String(),
			CoreMembershipID:     localCoreID.String(),
			IsCurrent:            true,
			ScopeKind:            "repository",
			RepositoryID:         &repo1Str,
			AtomRevisionID:       atomR1Rev.String(),
			SupportContractRef:   localSCID.String(),
			Active:               true,
			OccurredAtUS:         nowUS,
			IngestedAtUS:         nowUS,
			PayloadJSON:          `{}`,
		}); err != nil {
			return err
		}
		return tx.UpsertSupportContract(store.SupportContract{
			SupportContractRevisionID: localSCID.String(),
			SuccessorRef:              localCoreRev.String(),
			ValidationState:           opsPtr("valid"),
			ContractJSON:              fmt.Sprintf(`{"successor_revision_or_membership_ref":%q,"support_revision_refs":[%q]}`, localCoreRev.String(), atomR1Rev.String()),
		})
	}); err != nil {
		t.Fatalf("seed local core_membership + support_contract: %v", err)
	}

	localPrev, err := env.svc.PurgePreview(ctx, repo1, 1)
	if err != nil {
		t.Fatalf("PurgePreview(local core): %v", err)
	}
	if !localPrev.PermitsPending || localPrev.Preview == nil || localPrev.Preview.RepositoryDerivedGlobalDependencyCount != 0 {
		t.Fatalf("repo-local core_membership + contract must not block purge, got %+v (preview=%+v)", localPrev, localPrev.Preview)
	}

	// Add:
	// 1. Active Global procedure referencing atomR1Rev in draft.support_revision_refs (+ owned support_contract -> still counted once!)
	// 2. Active Global core_membership referencing atomR1Rev
	// 3. Standalone Global support_contract referencing atomR1Rev
	globalProcID := opsMustProcID(t)
	globalProcRev := opsMustRevisionID(t)
	procSCID := opsMustRevisionID(t)
	opsSeedProcedure(t, env.store, globalProcID, globalProcRev, "global", nil, "active_stable", "Global Proc", "uses r1 atom",
		fmt.Sprintf(`{"procedure_id":%q,"revision_id":%q,"draft":{"support_revision_refs":[%q]}}`, globalProcID.String(), globalProcRev.String(), atomR1Rev.String()), nowUS)

	globalCoreID := opsMustCoreID(t)
	globalCoreRev := opsMustRevisionID(t)
	globalCoreSCID := opsMustRevisionID(t)
	standaloneSCID := opsMustRevisionID(t)
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertSupportContract(store.SupportContract{
			SupportContractRevisionID: procSCID.String(),
			SuccessorRef:              globalProcRev.String(),
			ValidationState:           opsPtr("valid"),
			ContractJSON:              fmt.Sprintf(`{"successor_revision_or_membership_ref":%q,"support_revision_refs":[%q]}`, globalProcRev.String(), atomR1Rev.String()),
		}); err != nil {
			return err
		}
		if err := tx.UpsertCoreMembership(store.CoreMembership{
			MembershipRevisionID: globalCoreRev.String(),
			CoreMembershipID:     globalCoreID.String(),
			IsCurrent:            true,
			ScopeKind:            "global",
			AtomRevisionID:       atomR1Rev.String(),
			SupportContractRef:   globalCoreSCID.String(),
			Active:               true,
			OccurredAtUS:         nowUS,
			IngestedAtUS:         nowUS,
			PayloadJSON:          `{}`,
		}); err != nil {
			return err
		}
		return tx.UpsertSupportContract(store.SupportContract{
			SupportContractRevisionID: standaloneSCID.String(),
			SuccessorRef:              opsMustRevisionID(t).String(),
			ValidationState:           opsPtr("valid"),
			ContractJSON:              fmt.Sprintf(`{"support_revision_refs":[%q]}`, atomR1Rev.String()),
		})
	}); err != nil {
		t.Fatalf("seed global semantic blockers: %v", err)
	}

	blockedPrev, err := env.svc.PurgePreview(ctx, repo1, 1)
	if err != nil {
		t.Fatalf("PurgePreview(global semantic objects): %v", err)
	}
	if blockedPrev.PermitsPending || blockedPrev.Preview == nil ||
		blockedPrev.Preview.RepositoryDerivedGlobalDependencyCount != 3 ||
		!slices.Contains(blockedPrev.Preview.Blockers, BlockerRepoDerivedGlobalDep) {
		t.Fatalf("expected blocked preview count=3 (global proc + global core + standalone sc), got %+v (preview=%+v)", blockedPrev, blockedPrev.Preview)
	}

	blockedRes, err := env.svc.PurgeRepository(ctx, PurgeRepositoryRequest{
		RepositoryID:               repo1,
		RepositoryConfirmation:     repo1Str,
		ExpectedRepositoryRevision: 1,
		ExpectedDeletionGeneration: blockedPrev.Preview.DeletionGeneration,
		ExpectedFrontier:           blockedPrev.Frontier,
		RequestID:                  opsMustRequestID(t),
	})
	if err != nil || blockedRes.Status != ipc.HumanActionUnavailable {
		t.Fatalf("expected Unavailable on global semantic object blockers, got (%+v, %v)", blockedRes, err)
	}
}

func TestMaintenanceConfigReloadNoABBADeadlock(t *testing.T) {
	ctx := context.Background()

	setupFixture := func(
		t *testing.T,
		applyHook func(*config.EffectiveConfig),
		commitHook func(context.Context, *store.Store, config.ReloadAudit) error,
		clockFn func() time.Time,
	) (*store.Store, *config.Manager, *OpsService, string, *config.EffectiveConfig) {
		t.Helper()
		base := t.TempDir()
		dataDir := filepath.Join(base, "data")
		if err := os.MkdirAll(dataDir, 0o700); err != nil {
			t.Fatalf("mkdir dataDir: %v", err)
		}
		if err := os.Chmod(dataDir, 0o700); err != nil {
			t.Fatalf("chmod dataDir: %v", err)
		}
		cfgPath := filepath.Join(base, "config.toml")
		cfg := config.DefaultConfig()
		cfg.Runtime.DataDir = dataDir
		initial, err := config.NewEffectiveConfig(cfg)
		if err != nil {
			t.Fatalf("NewEffectiveConfig: %v", err)
		}
		raw, err := initial.ToTOML()
		if err != nil {
			t.Fatalf("ToTOML: %v", err)
		}
		if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
			t.Fatalf("WriteFile config.toml: %v", err)
		}

		st, err := store.OpenWriter(dataDir)
		if err != nil {
			t.Fatalf("OpenWriter: %v", err)
		}

		hooks := config.ManagerHooks{
			ApplyConfig: applyHook,
			CommitAudit: func(c context.Context, audit config.ReloadAudit) error {
				if commitHook != nil {
					return commitHook(c, st, audit)
				}
				return st.WithWriteTx(c, func(tx *store.Tx) error {
					return tx.UpdateConfigAudit(int64(audit.ConfigVersion), audit.EffectiveConfigHash, nil, nil)
				})
			},
		}
		mgr, err := config.NewManager(cfgPath, initial, hooks)
		if err != nil {
			_ = st.Close()
			t.Fatalf("NewManager: %v", err)
		}
		svc, err := NewOpsService(st, OpsServiceOptions{
			Config:        initial,
			ConfigManager: mgr,
			Clock:         clockFn,
		})
		if err != nil {
			_ = st.Close()
			t.Fatalf("NewOpsService: %v", err)
		}
		return st, mgr, svc, cfgPath, initial
	}

	writeNextConfig := func(t *testing.T, cfgPath string, base *config.EffectiveConfig, budget uint32) *config.EffectiveConfig {
		t.Helper()
		nextCfg := base.Config()
		nextCfg.Search.GetTokenBudget = budget
		nextEff, err := config.NewEffectiveConfig(nextCfg)
		if err != nil {
			t.Fatalf("NewEffectiveConfig next: %v", err)
		}
		nextRaw, err := nextEff.ToTOML()
		if err != nil {
			t.Fatalf("ToTOML next: %v", err)
		}
		if err := os.WriteFile(cfgPath, []byte(nextRaw), 0o600); err != nil {
			t.Fatalf("WriteFile next config: %v", err)
		}
		return nextEff
	}

	t.Run("enqueue_maintenance_job_barrier", func(t *testing.T) {
		opsInWriteTx := make(chan struct{})
		reloadInAdmission := make(chan struct{})
		var opsOnce, reloadOnce sync.Once
		fixedNow := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

		st, mgr, svc, cfgPath, initial := setupFixture(
			t,
			func(_ *config.EffectiveConfig) {
				reloadOnce.Do(func() { close(reloadInAdmission) })
			},
			nil,
			func() time.Time {
				opsOnce.Do(func() {
					close(opsInWriteTx)
					select {
					case <-reloadInAdmission:
					case <-time.After(2 * time.Second):
					}
				})
				return fixedNow
			},
		)

		nextEff := writeNextConfig(t, cfgPath, initial, 321)
		rs, err := svc.ReadState(ctx)
		if err != nil {
			_ = st.Close()
			t.Fatalf("ReadState: %v", err)
		}

		reqID := opsMustRequestID(t)
		opsDone := make(chan error, 1)
		reloadDone := make(chan error, 1)

		go func() {
			res, err := svc.EnqueueMaintenanceJob(ctx, MaintenanceJobRequest{
				RequestID:        reqID,
				ExpectedFrontier: rs.Frontier,
				JobKind:          MaintenanceJobCreateBackup,
				Actor:            "cli_admin",
			})
			if err != nil {
				opsDone <- err
				return
			}
			if res.Status != ipc.HumanActionApplied {
				opsDone <- fmt.Errorf("unexpected enqueue status: %+v", res)
				return
			}
			opsDone <- nil
		}()

		go func() {
			select {
			case <-opsInWriteTx:
			case <-time.After(2 * time.Second):
				reloadDone <- errors.New("timed out waiting for ops tx entry")
				return
			}
			res, err := mgr.Reload(ctx, config.ReloadSourceCli)
			if err != nil {
				reloadDone <- err
				return
			}
			if res.Outcome != config.ReloadOutcomeApplied || res.ActiveHash != nextEff.Hash() {
				reloadDone <- fmt.Errorf("unexpected reload result: %+v", res)
				return
			}
			reloadDone <- nil
		}()

		deadline := time.After(2 * time.Second)
		for i := 0; i < 2; i++ {
			select {
			case err := <-opsDone:
				if err != nil {
					t.Fatalf("EnqueueMaintenanceJob failed: %v", err)
				}
			case err := <-reloadDone:
				if err != nil {
					t.Fatalf("Reload failed: %v", err)
				}
			case <-deadline:
				t.Fatalf("ABBA deadlock detected between config.Manager.Reload and OpsService.EnqueueMaintenanceJob")
			}
		}
		defer func() { _ = st.Close() }()

		if got := mgr.Admit().Hash(); got != nextEff.Hash() {
			t.Fatalf("post-reload Admit hash mismatch: got %x want %x", got, nextEff.Hash())
		}
		var job *store.Job
		if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			var getErr error
			job, getErr = rx.GetJob(reqID.String())
			return getErr
		}); err != nil {
			t.Fatalf("GetJob: %v", err)
		}
		if job.ConfigHash != initial.Hash() {
			t.Fatalf("job ConfigHash = %x, want pre-reload admitted %x", job.ConfigHash, initial.Hash())
		}
	})

	t.Run("set_repository_access_barrier", func(t *testing.T) {
		opsInWriteTx := make(chan struct{})
		reloadInAdmission := make(chan struct{})
		var armed atomic.Bool
		var opsOnce, reloadOnce sync.Once
		fixedNow := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

		st, mgr, svc, cfgPath, initial := setupFixture(
			t,
			func(_ *config.EffectiveConfig) {
				if armed.Load() {
					reloadOnce.Do(func() { close(reloadInAdmission) })
				}
			},
			nil,
			func() time.Time {
				if armed.Load() {
					opsOnce.Do(func() {
						close(opsInWriteTx)
						select {
						case <-reloadInAdmission:
						case <-time.After(2 * time.Second):
						}
					})
				}
				return fixedNow
			},
		)

		repoID := opsMustRepoID(t)
		wtID := opsMustWorktreeID(t)
		opsSeedRepo(t, st, repoID, "/workspace/abba-repo", 1, false, false, fixedNow.UnixMicro())
		opsSeedWorktree(t, st, wtID, repoID, "active", "/workspace/abba-repo", 1, fixedNow.UnixMicro())

		nextEff := writeNextConfig(t, cfgPath, initial, 654)
		rs, err := svc.ReadState(ctx)
		if err != nil {
			_ = st.Close()
			t.Fatalf("ReadState: %v", err)
		}

		armed.Store(true)
		reqID := opsMustRequestID(t)
		opsDone := make(chan error, 1)
		reloadDone := make(chan error, 1)

		go func() {
			res, err := svc.SetRepositoryAccess(ctx, RepoAccessRequest{
				RequestID:                  reqID,
				ExpectedFrontier:           rs.Frontier,
				RepositoryID:               repoID,
				ExpectedRepositoryRevision: 1,
				Action:                     ipc.RepositoryAccessRescan,
				WorktreeID:                 &wtID,
				Actor:                      "cli_admin",
			})
			if err != nil {
				opsDone <- err
				return
			}
			if res.Status != ipc.HumanActionApplied {
				opsDone <- fmt.Errorf("unexpected repo access status: %+v", res)
				return
			}
			opsDone <- nil
		}()

		go func() {
			select {
			case <-opsInWriteTx:
			case <-time.After(2 * time.Second):
				reloadDone <- errors.New("timed out waiting for repo access tx entry")
				return
			}
			res, err := mgr.Reload(ctx, config.ReloadSourceCli)
			if err != nil {
				reloadDone <- err
				return
			}
			if res.Outcome != config.ReloadOutcomeApplied || res.ActiveHash != nextEff.Hash() {
				reloadDone <- fmt.Errorf("unexpected reload result: %+v", res)
				return
			}
			reloadDone <- nil
		}()

		deadline := time.After(2 * time.Second)
		for i := 0; i < 2; i++ {
			select {
			case err := <-opsDone:
				if err != nil {
					t.Fatalf("SetRepositoryAccess failed: %v", err)
				}
			case err := <-reloadDone:
				if err != nil {
					t.Fatalf("Reload failed: %v", err)
				}
			case <-deadline:
				t.Fatalf("ABBA deadlock detected between config.Manager.Reload and OpsService.SetRepositoryAccess")
			}
		}
		defer func() { _ = st.Close() }()

		if got := mgr.Admit().Hash(); got != nextEff.Hash() {
			t.Fatalf("post-reload Admit hash mismatch: got %x want %x", got, nextEff.Hash())
		}
		var job *store.Job
		if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			var getErr error
			job, getErr = rx.GetJob(reqID.String())
			return getErr
		}); err != nil {
			t.Fatalf("GetJob: %v", err)
		}
		if job.ConfigHash != initial.Hash() {
			t.Fatalf("job ConfigHash = %x, want pre-reload admitted %x", job.ConfigHash, initial.Hash())
		}
	})

	t.Run("in_flight_reload_rollback_gating", func(t *testing.T) {
		inCommitAudit := make(chan struct{})
		releaseAudit := make(chan struct{})
		var auditOnce sync.Once
		errAuditFail := errors.New("simulated audit failure")

		st, mgr, svc, cfgPath, initial := setupFixture(
			t,
			nil,
			func(_ context.Context, _ *store.Store, audit config.ReloadAudit) error {
				if audit.Outcome == config.ReloadOutcomeApplied {
					auditOnce.Do(func() { close(inCommitAudit) })
					<-releaseAudit
					return errAuditFail
				}
				return nil
			},
			func() time.Time { return time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC) },
		)
		defer func() { _ = st.Close() }()

		_ = writeNextConfig(t, cfgPath, initial, 777)
		rs, err := svc.ReadState(ctx)
		if err != nil {
			t.Fatalf("ReadState: %v", err)
		}

		reloadDone := make(chan error, 1)
		go func() {
			_, err := mgr.Reload(ctx, config.ReloadSourceCli)
			reloadDone <- err
		}()
		<-inCommitAudit

		reqID := opsMustRequestID(t)
		opsDone := make(chan error, 1)
		go func() {
			res, err := svc.EnqueueMaintenanceJob(ctx, MaintenanceJobRequest{
				RequestID:        reqID,
				ExpectedFrontier: rs.Frontier,
				JobKind:          MaintenanceJobCreateBackup,
				Actor:            "cli_admin",
			})
			if err != nil {
				opsDone <- err
				return
			}
			if res.Status != ipc.HumanActionApplied {
				opsDone <- fmt.Errorf("unexpected status after rollback: %+v", res)
				return
			}
			opsDone <- nil
		}()

		// EnqueueMaintenanceJob must wait for admission gating rather than observing the uncommitted reload hash.
		select {
		case err := <-opsDone:
			t.Fatalf("EnqueueMaintenanceJob completed before in-flight reload commit/rollback (err=%v)", err)
		case <-time.After(30 * time.Millisecond):
		}

		close(releaseAudit)
		if err := <-reloadDone; !errors.Is(err, errAuditFail) {
			t.Fatalf("expected simulated audit error, got %v", err)
		}
		if err := <-opsDone; err != nil {
			t.Fatalf("EnqueueMaintenanceJob after rollback failed: %v", err)
		}

		var job *store.Job
		if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			var getErr error
			job, getErr = rx.GetJob(reqID.String())
			return getErr
		}); err != nil {
			t.Fatalf("GetJob: %v", err)
		}
		if job.ConfigHash != initial.Hash() {
			t.Fatalf("job stamped with rolled-back config hash: got %x want %x", job.ConfigHash, initial.Hash())
		}
	})

	t.Run("concurrent_stress", func(t *testing.T) {
		st, mgr, svc, cfgPath, initial := setupFixture(t, nil, nil, nil)
		defer func() { _ = st.Close() }()

		repoID := opsMustRepoID(t)
		wtID := opsMustWorktreeID(t)
		nowUS := time.Now().UnixMicro()
		opsSeedRepo(t, st, repoID, "/workspace/stress-repo", 1, false, false, nowUS)
		opsSeedWorktree(t, st, wtID, repoID, "active", "/workspace/stress-repo", 1, nowUS)

		const iters = 25
		var wg sync.WaitGroup
		wg.Add(4)

		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				_ = writeNextConfig(t, cfgPath, initial, uint32(100+i))
				_, _ = mgr.Reload(ctx, config.ReloadSourceCli)
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				rs, err := svc.ReadState(ctx)
				if err != nil {
					continue
				}
				_, _ = svc.EnqueueMaintenanceJob(ctx, MaintenanceJobRequest{
					RequestID:        opsMustRequestID(t),
					ExpectedFrontier: rs.Frontier,
					JobKind:          MaintenanceJobCreateBackup,
					Actor:            "cli_admin",
				})
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				rs, err := svc.ReadState(ctx)
				if err != nil {
					continue
				}
				_, _ = svc.SetRepositoryAccess(ctx, RepoAccessRequest{
					RequestID:                  opsMustRequestID(t),
					ExpectedFrontier:           rs.Frontier,
					RepositoryID:               repoID,
					ExpectedRepositoryRevision: 1,
					Action:                     ipc.RepositoryAccessRescan,
					WorktreeID:                 &wtID,
					Actor:                      "cli_admin",
				})
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < iters*4; i++ {
				_ = mgr.Admit().Hash()
			}
		}()

		done := make(chan struct{})
		go func() {
			wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("concurrent config reload + governance maintenance stress deadlocked")
		}
	})
}

func TestMaintenanceWakeMemoryRejectsPurgedWorktreeAndTaskClosure(t *testing.T) {
	env := newOpsTestEnv(t)
	ctx := context.Background()
	nowUS := env.nowUS()

	const (
		repoActive = model.RepositoryID("repo:01984000-0000-7000-8000-000000000001")
		repoPurged = model.RepositoryID("repo:01984000-0000-7000-8000-000000000002")
		wtActive   = model.WorktreeID("wt:01984000-0000-7000-8000-000000000001")
		wtPurged   = model.WorktreeID("wt:01984000-0000-7000-8000-000000000002")
	)

	type wakeCase struct {
		name    string
		kind    model.ProposalTargetKind
		atomID  model.AtomID
		procID  model.ProcedureID
		taskID  model.TaskID
		purged  bool
		wtOnly  bool
		payload string
	}
	cases := []wakeCase{
		{
			name: "active_task_ws", kind: model.ProposalTargetAtom, atomID: opsMustAtomID(t),
			taskID: "task:01984000-0000-7000-8000-000000000101",
		},
		{name: "purged_wt_atom", kind: model.ProposalTargetAtom, atomID: opsMustAtomID(t), purged: true, wtOnly: true},
		{name: "purged_wt_proc", kind: model.ProposalTargetProcedure, procID: opsMustProcID(t), purged: true, wtOnly: true},
		{
			name: "purged_task_ws", kind: model.ProposalTargetAtom, atomID: opsMustAtomID(t),
			taskID: "task:01984000-0000-7000-8000-000000000102", purged: true,
		},
		{
			name: "purged_task_ep", kind: model.ProposalTargetAtom, atomID: opsMustAtomID(t),
			taskID: "task:01984000-0000-7000-8000-000000000103", purged: true,
		},
		{
			name: "purged_task_att_wt", kind: model.ProposalTargetAtom, atomID: opsMustAtomID(t),
			taskID: "task:01984000-0000-7000-8000-000000000104", purged: true,
		},
		{
			name: "purged_task_binding", kind: model.ProposalTargetAtom, atomID: opsMustAtomID(t),
			taskID: "task:01984000-0000-7000-8000-000000000105", purged: true,
		},
		{
			name: "purged_task_payload_repo", kind: model.ProposalTargetAtom, atomID: opsMustAtomID(t),
			taskID: "task:01984000-0000-7000-8000-000000000106", purged: true,
			payload: fmt.Sprintf(`{"scope_memberships":[{"repository_instance_id":%q}]}`, repoPurged.String()),
		},
		{
			name: "purged_task_payload_wt", kind: model.ProposalTargetAtom, atomID: opsMustAtomID(t),
			taskID: "task:01984000-0000-7000-8000-000000000107", purged: true,
			payload: fmt.Sprintf(`{"scope_memberships":[{"worktree_instance_ids":[%q]}]}`, wtPurged.String()),
		},
	}

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		for i, r := range []struct {
			id  model.RepositoryID
			wt  model.WorktreeID
			ino int64
		}{
			{repoActive, wtActive, 71},
			{repoPurged, wtPurged, 72},
		} {
			if err := tx.UpsertRepository(store.Repository{
				RepositoryID: r.id.String(), RepositoryRevision: 1, ObjectFormat: "sha1",
				CommonDirDev: 1, CommonDirIno: r.ino, CurrentPath: fmt.Sprintf("/wake/r-%d", i+1),
				RecordedAtUS: nowUS, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
			p := fmt.Sprintf("/wake/r-%d", i+1)
			if err := tx.UpsertWorktree(store.Worktree{
				WorktreeID: r.wt.String(), WorktreeRevision: 1, IsCurrent: true,
				RepositoryID: r.id.String(), Kind: "main", Lifecycle: "active",
				CurrentPath: &p, RecordedAtUS: nowUS, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
		}
		if err := opsExecSQL(tx.Conn(), `
			INSERT INTO scope_purges (
				repository_id, repository_revision, stage, confirmation_frontier,
				deletion_generation, next_ordinal, purge_job_id, recorded_at_us, updated_seq, payload_json
			) VALUES (?, 1, 'purged', 1, 1, 0, 'job:wake-purge-1', ?, 10, '{}')
		`, repoPurged.String(), nowUS); err != nil {
			return err
		}

		rAct, rPurg, wPurg := repoActive.String(), repoPurged.String(), wtPurged.String()
		for _, tc := range cases {
			if tc.taskID != "" {
				pl := tc.payload
				if pl == "" {
					pl = `{}`
				}
				tStr := tc.taskID.String()
				if err := tx.UpsertTask(store.Task{
					RevisionID: model.NewRevisionID().String(), TaskID: tStr, IsCurrent: true,
					Lifecycle: "active", CanonicalGoal: "goal-" + tc.name, CreatedAtUS: nowUS,
					OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: pl,
				}); err != nil {
					return err
				}
				switch tc.name {
				case "active_task_ws":
					if err := tx.UpsertWorkstream(store.Workstream{
						RevisionID: model.NewRevisionID().String(), WorkstreamID: model.NewWorkstreamID().String(),
						IsCurrent: true, TaskID: tStr, RepositoryID: &rAct, Status: "active", PayloadJSON: `{}`,
					}); err != nil {
						return err
					}
				case "purged_task_ws":
					if err := tx.UpsertWorkstream(store.Workstream{
						RevisionID: model.NewRevisionID().String(), WorkstreamID: model.NewWorkstreamID().String(),
						IsCurrent: true, TaskID: tStr, RepositoryID: &rPurg, Status: "active", PayloadJSON: `{}`,
					}); err != nil {
						return err
					}
				case "purged_task_ep":
					if err := tx.UpsertWorkEpisode(store.WorkEpisode{
						RevisionID: model.NewRevisionID().String(), EpisodeID: model.NewWorkEpisodeID().String(),
						IsCurrent: true, TaskID: tStr, WorkstreamID: model.NewWorkstreamID().String(),
						RepositoryID: &rPurg, LifecycleStatus: "closed", BoundaryStatus: "confirmed",
						SourceWatermark: 1, SemanticWatermark: 1, OccurredAtUS: nowUS, IngestedAtUS: nowUS,
						PayloadJSON: `{}`,
					}, "sess-wake-purged"); err != nil {
						return err
					}
				case "purged_task_att_wt":
					if err := tx.UpsertWorkAttempt(store.WorkAttempt{
						RevisionID: model.NewRevisionID().String(), AttemptID: "att:" + model.NewRevisionID().String(),
						IsCurrent: true, TaskID: tStr, WorkstreamID: model.NewWorkstreamID().String(),
						WorktreeID: &wPurg, LifecycleStatus: "failed", PayloadJSON: `{}`,
					}); err != nil {
						return err
					}
				case "purged_task_binding":
					if err := tx.UpsertWorkBinding(store.WorkBinding{
						RecordID: "wb:wake-purged", RecordKind: "work_binding", ObjectID: "wbobj:wake-purged",
						RevisionID: model.NewRevisionID().String(), Generation: 1, IsCurrent: true,
						PrimaryTaskID: &tStr, RepositoryID: &rPurg, ResolutionState: "resolved",
						RecordedAtUS: nowUS, PayloadJSON: `{}`,
					}); err != nil {
						return err
					}
				}
			}

			var objKind, objID string
			if tc.kind == model.ProposalTargetAtom {
				objKind, objID = "atom", tc.atomID.String()
				a := store.Atom{
					RevisionID: opsMustRevisionID(t).String(), AtomID: objID, IsCurrent: true,
					Kind: "fact", ScopeKind: "task", LifecycleStatus: "active",
					EpistemicStatus: "supported", Authority: "user_explicit",
					Subject: "sub-" + tc.name, Predicate: "is", Text: "text-" + tc.name,
					CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
				}
				if tc.wtOnly {
					a.ScopeKind = "worktree"
					a.WorktreeID = &wPurg
				} else {
					tStr := tc.taskID.String()
					a.TaskID = &tStr
				}
				if err := tx.UpsertAtom(a); err != nil {
					return err
				}
			} else {
				objKind, objID = "procedure", tc.procID.String()
				if err := tx.UpsertProcedure(store.Procedure{
					RevisionID: opsMustRevisionID(t).String(), ProcedureID: objID, IsCurrent: true,
					ScopeKind: "worktree", WorktreeID: &wPurg, PublicationState: "active_stable",
					Title: "Proc " + tc.name, Summary: "summary",
					CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
				}); err != nil {
					return err
				}
			}
			if err := tx.UpsertMemoryVitality(store.MemoryVitality{
				ObjectKind: objKind, ObjectID: objID, State: "dormant",
				StrongUseCount: 1, WeakStreak: 3, DormantAtUS: opsPtr(nowUS - 5_000),
				DormantReason: opsPtr("idle_expired"), FadeMultiplierBPS: 0, UpdatedAtUS: nowUS - 5_000,
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed wake purge closure fixtures: %v", err)
	}

	for _, tc := range cases {
		var target model.ObjectDeletionTarget
		var objKind, objID string
		if tc.kind == model.ProposalTargetAtom {
			target = model.ObjectDeletionTarget{Kind: model.ProposalTargetAtom, AtomID: tc.atomID}
			objKind, objID = "atom", tc.atomID.String()
		} else {
			target = model.ObjectDeletionTarget{Kind: model.ProposalTargetProcedure, ProcedureID: tc.procID}
			objKind, objID = "procedure", tc.procID.String()
		}
		res, err := env.svc.WakeMemory(ctx, WakeMemoryRequest{
			Target:           target,
			ExpectedFrontier: env.frontier(),
			RequestID:        opsMustRequestID(t),
		})
		if err != nil {
			t.Fatalf("%s WakeMemory error: %v", tc.name, err)
		}
		if tc.purged {
			if res.Status != ipc.HumanActionUnavailable || res.Reason == nil || *res.Reason != "memory_forgotten" ||
				res.CurrentRevisionRef != nil {
				t.Fatalf("%s must return Unavailable(memory_forgotten) without rev ref, got %+v", tc.name, res)
			}
		} else {
			if res.Status != ipc.HumanActionApplied {
				t.Fatalf("%s expected Applied on active task, got %+v", tc.name, res)
			}
		}
		if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			v, err := rx.GetMemoryVitality(objKind, objID)
			if err != nil {
				return err
			}
			wantState := "active"
			if tc.purged {
				wantState = "dormant"
			}
			if v.State != wantState {
				t.Fatalf("%s vitality state=%s want %s", tc.name, v.State, wantState)
			}
			return nil
		}); err != nil {
			t.Fatalf("%s inspect vitality: %v", tc.name, err)
		}
	}
}

func TestMaintenancePurgePreviewAndExecuteEnforceSixTableTaskClosureBlockers(t *testing.T) {
	ctx := context.Background()

	// Subtest 1: work_bindings-linked task-scoped atom supporting a live Global atom MUST block
	// PurgePreview & PurgeRepository with BlockerRepoDerivedGlobalDep (no physical deletion!).
	t.Run("work_bindings_task_atom_global_dep_blocker", func(t *testing.T) {
		env := newOpsTestEnv(t)
		nowUS := env.nowUS()
		repo1 := model.RepositoryID("repo:01985000-0000-7000-8000-000000000001")
		task1 := model.TaskID("task:01985000-0000-7000-8000-000000000101")
		tAtomID, tAtomRev := opsMustAtomID(t), opsMustRevisionID(t)
		gAtomID, gAtomRev := opsMustAtomID(t), opsMustRevisionID(t)

		if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
			if err := tx.UpsertRepository(store.Repository{
				RepositoryID: repo1.String(), RepositoryRevision: 1, ObjectFormat: "sha1",
				CommonDirDev: 1, CommonDirIno: 81, CurrentPath: "/p6/r1",
				RecordedAtUS: nowUS, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
			r1Str, t1Str := repo1.String(), task1.String()
			if err := tx.UpsertTask(store.Task{
				RevisionID: model.NewRevisionID().String(), TaskID: t1Str, IsCurrent: true,
				Lifecycle: "active", CanonicalGoal: "wb-task", CreatedAtUS: nowUS,
				OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
			if err := tx.UpsertWorkBinding(store.WorkBinding{
				RecordID: "wb:p6-1", RecordKind: "work_binding", ObjectID: "wbobj:p6-1",
				RevisionID: model.NewRevisionID().String(), Generation: 1, IsCurrent: true,
				PrimaryTaskID: &t1Str, RepositoryID: &r1Str, ResolutionState: "resolved",
				RecordedAtUS: nowUS, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
			if err := tx.UpsertAtom(store.Atom{
				RevisionID: tAtomRev.String(), AtomID: tAtomID.String(), IsCurrent: true,
				Kind: "fact", ScopeKind: "task", TaskID: &t1Str,
				LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
				Subject: "sub", Predicate: "is", Text: "task-scoped support atom",
				CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
			gPayload := fmt.Sprintf(`{"supports_revision_refs":[%q]}`, tAtomRev.String())
			if err := tx.UpsertAtom(store.Atom{
				RevisionID: gAtomRev.String(), AtomID: gAtomID.String(), IsCurrent: true,
				Kind: "fact", ScopeKind: "global",
				LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
				Subject: "glob", Predicate: "is", Text: "global atom backed by wb task atom",
				CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: gPayload,
			}); err != nil {
				return err
			}
			return nil
		}); err != nil {
			t.Fatalf("seed work_bindings global dep: %v", err)
		}

		prev, err := env.svc.PurgePreview(ctx, repo1, 1)
		if err != nil {
			t.Fatalf("PurgePreview: %v", err)
		}
		if prev.PermitsPending || prev.Preview == nil ||
			prev.Preview.AffectedAtomCount < 1 ||
			prev.Preview.RepositoryDerivedGlobalDependencyCount < 1 ||
			!slices.Contains(prev.Preview.Blockers, BlockerRepoDerivedGlobalDep) {
			t.Fatalf("expected BlockerRepoDerivedGlobalDep on wb task atom, got %+v (preview=%+v)", prev, prev.Preview)
		}
		res, err := env.svc.PurgeRepository(ctx, PurgeRepositoryRequest{
			RepositoryID:               repo1,
			RepositoryConfirmation:     repo1.String(),
			ExpectedRepositoryRevision: 1,
			ExpectedDeletionGeneration: prev.Preview.DeletionGeneration,
			ExpectedFrontier:           prev.Frontier,
			RequestID:                  opsMustRequestID(t),
		})
		if err != nil || res.Status != ipc.HumanActionUnavailable {
			t.Fatalf("PurgeRepository must refuse blocked wb task global dep, got (%+v, %v)", res, err)
		}
		// Verify task-scoped support atom was NOT physically deleted!
		if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			if _, err := rx.GetCurrentAtom(tAtomID.String()); err != nil {
				t.Fatalf("task-scoped support atom was deleted despite blocker: %v", err)
			}
			return nil
		}); err != nil {
			t.Fatalf("check task atom survival: %v", err)
		}
	})

	// Subtest 2: scope_memberships-linked task-scoped atom supporting a live Global atom MUST block.
	t.Run("scope_memberships_task_atom_global_dep_blocker", func(t *testing.T) {
		env := newOpsTestEnv(t)
		nowUS := env.nowUS()
		repo1 := model.RepositoryID("repo:01985000-0000-7000-8000-000000000002")
		wt1 := model.WorktreeID("wt:01985000-0000-7000-8000-000000000002")
		task1 := model.TaskID("task:01985000-0000-7000-8000-000000000102")
		tAtomID, tAtomRev := opsMustAtomID(t), opsMustRevisionID(t)
		gAtomID, gAtomRev := opsMustAtomID(t), opsMustRevisionID(t)

		if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
			if err := tx.UpsertRepository(store.Repository{
				RepositoryID: repo1.String(), RepositoryRevision: 1, ObjectFormat: "sha1",
				CommonDirDev: 1, CommonDirIno: 82, CurrentPath: "/p6/r2",
				RecordedAtUS: nowUS, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
			p := "/p6/r2"
			if err := tx.UpsertWorktree(store.Worktree{
				WorktreeID: wt1.String(), WorktreeRevision: 1, IsCurrent: true,
				RepositoryID: repo1.String(), Kind: "main", Lifecycle: "active",
				CurrentPath: &p, RecordedAtUS: nowUS, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
			t1Str := task1.String()
			smPayload := fmt.Sprintf(`{"scope_memberships":[{"worktree_instance_ids":[%q]}]}`, wt1.String())
			if err := tx.UpsertTask(store.Task{
				RevisionID: model.NewRevisionID().String(), TaskID: t1Str, IsCurrent: true,
				Lifecycle: "active", CanonicalGoal: "sm-task", CreatedAtUS: nowUS,
				OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: smPayload,
			}); err != nil {
				return err
			}
			if err := tx.UpsertAtom(store.Atom{
				RevisionID: tAtomRev.String(), AtomID: tAtomID.String(), IsCurrent: true,
				Kind: "fact", ScopeKind: "task", TaskID: &t1Str,
				LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
				Subject: "sub", Predicate: "is", Text: "scope-membership task support atom",
				CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
			gPayload := fmt.Sprintf(`{"supports_revision_refs":[%q]}`, tAtomRev.String())
			return tx.UpsertAtom(store.Atom{
				RevisionID: gAtomRev.String(), AtomID: gAtomID.String(), IsCurrent: true,
				Kind: "fact", ScopeKind: "global",
				LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
				Subject: "glob", Predicate: "is", Text: "global atom backed by sm task atom",
				CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: gPayload,
			})
		}); err != nil {
			t.Fatalf("seed scope_memberships global dep: %v", err)
		}

		prev, err := env.svc.PurgePreview(ctx, repo1, 1)
		if err != nil {
			t.Fatalf("PurgePreview: %v", err)
		}
		if prev.PermitsPending || prev.Preview == nil ||
			prev.Preview.RepositoryDerivedGlobalDependencyCount < 1 ||
			!slices.Contains(prev.Preview.Blockers, BlockerRepoDerivedGlobalDep) {
			t.Fatalf("expected BlockerRepoDerivedGlobalDep on sm task atom, got %+v (preview=%+v)", prev, prev.Preview)
		}
	})

	// Subtest 3: cross-repo tasks linked via work_bindings, scope_memberships, and work_artifacts
	// MUST trigger BlockerCrossScopeDependency, while already-purged other repos MUST NOT block!
	for _, mode := range []string{"work_bindings", "scope_memberships", "work_artifacts", "other_already_purged"} {
		t.Run("cross_scope_"+mode, func(t *testing.T) {
			env := newOpsTestEnv(t)
			nowUS := env.nowUS()
			repo1 := model.RepositoryID("repo:01985000-0000-7000-8000-000000000011")
			repo2 := model.RepositoryID("repo:01985000-0000-7000-8000-000000000012")
			taskShared := model.TaskID("task:01985000-0000-7000-8000-000000000201")

			if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
				for i, rid := range []model.RepositoryID{repo1, repo2} {
					if err := tx.UpsertRepository(store.Repository{
						RepositoryID: rid.String(), RepositoryRevision: 1, ObjectFormat: "sha1",
						CommonDirDev: 1, CommonDirIno: int64(90 + i), CurrentPath: fmt.Sprintf("/cross/%d", i),
						RecordedAtUS: nowUS, PayloadJSON: `{}`,
					}); err != nil {
						return err
					}
				}
				r1Str, r2Str, tStr := repo1.String(), repo2.String(), taskShared.String()
				payload := `{}`
				if mode == "scope_memberships" {
					payload = fmt.Sprintf(
						`{"scope_memberships":[{"repository_instance_id":%q},{"repository_instance_id":%q}]}`,
						r1Str, r2Str,
					)
				}
				if err := tx.UpsertTask(store.Task{
					RevisionID: model.NewRevisionID().String(), TaskID: tStr, IsCurrent: true,
					Lifecycle: "active", CanonicalGoal: "cross-" + mode, CreatedAtUS: nowUS,
					OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: payload,
				}); err != nil {
					return err
				}
				switch mode {
				case "work_bindings", "other_already_purged":
					if err := tx.UpsertWorkBinding(store.WorkBinding{
						RecordID: "wb:cross-1", RecordKind: "work_binding", ObjectID: "wbobj:cross-1",
						RevisionID: model.NewRevisionID().String(), Generation: 1, IsCurrent: true,
						PrimaryTaskID: &tStr, RepositoryID: &r1Str, ResolutionState: "resolved",
						RecordedAtUS: nowUS, PayloadJSON: `{}`,
					}); err != nil {
						return err
					}
					if err := tx.UpsertWorkBinding(store.WorkBinding{
						RecordID: "wb:cross-2", RecordKind: "work_binding", ObjectID: "wbobj:cross-2",
						RevisionID: model.NewRevisionID().String(), Generation: 1, IsCurrent: true,
						PrimaryTaskID: &tStr, RepositoryID: &r2Str, ResolutionState: "resolved",
						RecordedAtUS: nowUS, PayloadJSON: `{}`,
					}); err != nil {
						return err
					}
					if mode == "other_already_purged" {
						if err := opsExecSQL(tx.Conn(), `
							INSERT INTO scope_purges (
								repository_id, repository_revision, stage, confirmation_frontier,
								deletion_generation, next_ordinal, purge_job_id, recorded_at_us, updated_seq, payload_json
							) VALUES (?, 1, 'purged', 1, 1, 0, 'job:cross-purge-r2', ?, 10, '{}')
						`, r2Str, nowUS); err != nil {
							return err
						}
					}
				case "work_artifacts":
					if err := tx.UpsertWorkArtifact(store.WorkArtifact{
						RevisionID: model.NewRevisionID().String(), WorkArtifactID: "wart:cross-1",
						IsCurrent: true, PayloadStatus: "inline", RepositoryID: &r1Str, TaskID: &tStr,
						CreatedAtUS: nowUS, PayloadJSON: `{}`,
					}); err != nil {
						return err
					}
					if err := tx.UpsertWorkArtifact(store.WorkArtifact{
						RevisionID: model.NewRevisionID().String(), WorkArtifactID: "wart:cross-2",
						IsCurrent: true, PayloadStatus: "inline", RepositoryID: &r2Str, TaskID: &tStr,
						CreatedAtUS: nowUS, PayloadJSON: `{}`,
					}); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				t.Fatalf("seed cross_scope_%s: %v", mode, err)
			}

			prev, err := env.svc.PurgePreview(ctx, repo1, 1)
			if err != nil {
				t.Fatalf("PurgePreview(%s): %v", mode, err)
			}
			wantBlocked := mode != "other_already_purged"
			hasCross := prev.Preview != nil && slices.Contains(prev.Preview.Blockers, BlockerCrossScopeDependency)
			if wantBlocked && (prev.PermitsPending || !hasCross) {
				t.Fatalf("%s expected BlockerCrossScopeDependency, got %+v (preview=%+v)", mode, prev, prev.Preview)
			}
			if !wantBlocked && (!prev.PermitsPending || hasCross) {
				t.Fatalf("%s expected clean preview (other repo purged), got %+v (preview=%+v)", mode, prev, prev.Preview)
			}
		})
	}
}
