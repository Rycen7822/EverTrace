package ops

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

	"evertrace/app/governance"
	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/storage/store"
)

func maintWriteTx(t *testing.T, st *store.Store, fn func(tx *store.Tx) error) {
	t.Helper()
	if err := st.WithWriteTx(context.Background(), fn); err != nil {
		t.Fatalf("WithWriteTx: %v", err)
	}
}

func maintReadTx(t *testing.T, st *store.Store, fn func(rx *store.ReadTx) error) {
	t.Helper()
	if err := st.WithReadTx(context.Background(), fn); err != nil {
		t.Fatalf("WithReadTx: %v", err)
	}
}

func revGetCurrentProposal(rx *store.ReadTx, id model.RevisionProposalID) (*model.RevisionProposal, bool, error) {
	row, err := rx.GetProposalByRef(id.String())
	if errors.Is(err, store.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var prop model.RevisionProposal
	if err := codec.UnmarshalStrict([]byte(row.PayloadJSON), &prop); err != nil {
		return nil, false, err
	}
	return &prop, true, nil
}

func seedSourceRecord(
	tx *store.Tx,
	obsID, recID, instID, ident, sessRef, casRef string,
	seq int64,
	repoID, suppHash *string,
	nowUS int64,
) error {
	return tx.UpsertSourceRecord(store.SourceRecord{
		SourceObservationID: obsID, SourceReceiptID: recID,
		SourceInstanceID: instID, SourceRevision: "r1", SourceRecordIdentity: ident,
		SourceSessionRef: sessRef, SourceKind: "codex_session", ObservationRole: "user",
		ArchiveMode: "external_indexed", SourceSequence: seq, CasRef: casRef,
		EventTimeUS: nowUS, RecordedAtUS: nowUS, RepositoryID: repoID,
		SuppressionRefHash: suppHash, ReceiptJSON: `{}`, ObservationJSON: `{}`,
	})
}

func seedCoreMembership(
	tx *store.Tx,
	coreID model.CoreMembershipID,
	coreRev model.RevisionID,
	repoID *model.RepositoryID,
	atomRev model.RevisionID,
	scRef string,
	nowUS int64,
) error {
	scopeKind := "global"
	scopeJSON := `{"kind":"global"}`
	var repoStr *string
	if repoID != nil {
		scopeKind = "repository"
		s := repoID.String()
		repoStr = &s
		b, _ := codec.MarshalCanonical(model.RepositoryCoreScope(*repoID))
		scopeJSON = string(b)
	}
	return tx.UpsertCoreMembership(store.CoreMembership{
		MembershipRevisionID: coreRev.String(), CoreMembershipID: coreID.String(),
		IsCurrent: true, ScopeKind: scopeKind, RepositoryID: repoStr,
		AtomRevisionID: atomRev.String(), SupportContractRef: scRef, Active: true,
		OccurredAtUS: nowUS, IngestedAtUS: nowUS,
		PayloadJSON: fmt.Sprintf(
			`{"core_membership_id":%q,"membership_revision_id":%q,"atom_revision_id":%q,"scope_identity":%s,"active":true}`,
			coreID.String(), coreRev.String(), atomRev.String(), scopeJSON,
		),
	})
}

func seedSupportContract(tx *store.Tx, scID, succRef, contractJSON string) error {
	return tx.UpsertSupportContract(store.SupportContract{
		SupportContractRevisionID: scID,
		SuccessorRef:              succRef,
		ValidationState:           opsPtr("valid"),
		ContractJSON:              contractJSON,
	})
}

func seedDormantVitality(tx *store.Tx, kind, id string, strongUse, weakStreak int64, updatedUS int64) error {
	return tx.UpsertMemoryVitality(store.MemoryVitality{
		ObjectKind: kind, ObjectID: id, State: "dormant",
		StrongUseCount: strongUse, WeakStreak: weakStreak,
		DormantAtUS: opsPtr(updatedUS), DormantReason: opsPtr("idle_expired"),
		FadeMultiplierBPS: 0, UpdatedAtUS: updatedUS,
	})
}

func seedTaskRow(tx *store.Tx, taskID model.TaskID, goal, payload string, nowUS int64) error {
	if payload == "" {
		payload = `{}`
	}
	return tx.UpsertTask(store.Task{
		RevisionID: model.NewRevisionID().String(), TaskID: taskID.String(), IsCurrent: true,
		Lifecycle: "active", CanonicalGoal: goal, CreatedAtUS: nowUS,
		OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: payload,
	})
}

func seedWorkBindingRow(tx *store.Tx, recID, objID, taskID, repoID string, nowUS int64) error {
	return tx.UpsertWorkBinding(store.WorkBinding{
		RecordID: recID, RecordKind: "work_binding", ObjectID: objID,
		RevisionID: model.NewRevisionID().String(), Generation: 1, IsCurrent: true,
		PrimaryTaskID: &taskID, RepositoryID: &repoID, ResolutionState: "resolved",
		RecordedAtUS: nowUS, PayloadJSON: `{}`,
	})
}

func seedScopedAtomRow(
	tx *store.Tx,
	atomID model.AtomID,
	revID model.RevisionID,
	scopeKind string,
	taskID, wtID *string,
	subject, text, payload string,
	nowUS int64,
) error {
	if payload == "" {
		payload = `{}`
	}
	return tx.UpsertAtom(store.Atom{
		RevisionID: revID.String(), AtomID: atomID.String(), IsCurrent: true,
		Kind: "fact", ScopeKind: scopeKind, TaskID: taskID, WorktreeID: wtID,
		LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
		Subject: subject, Predicate: "is", Text: text,
		CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: payload,
	})
}

func seedScopePurged(tx *store.Tx, repoID, jobID string, nowUS int64) error {
	return opsExecSQL(tx.Conn(), `
		INSERT INTO scope_purges (
			repository_id, repository_revision, stage, confirmation_frontier,
			deletion_generation, next_ordinal, purge_job_id, recorded_at_us, updated_seq, payload_json
		) VALUES (?, 1, 'purged', 1, 1, 0, ?, ?, 10, '{}')
	`, repoID, jobID, nowUS)
}

func mustSetRepoAccess(t *testing.T, svc *Service, req RepoAccessRequest, wantStatus ipc.HumanActionStatus) *ipc.HumanActionResult {
	t.Helper()
	res, err := svc.SetRepositoryAccess(context.Background(), req)
	if err != nil || res.Status != wantStatus {
		t.Fatalf("SetRepositoryAccess(%s) = (%+v, %v), want status %s", req.Action, res, err, wantStatus)
	}
	return res
}

func mustFindRepoOverview(t *testing.T, svc *Service, repoID model.RepositoryID) RepoAccessEntry {
	t.Helper()
	ov, err := svc.RepositoryAccessOverview(context.Background(), nil, 10)
	if err != nil {
		t.Fatalf("RepositoryAccessOverview: %v", err)
	}
	for _, it := range ov.Items {
		if it.RepositoryID == repoID {
			return it
		}
	}
	t.Fatalf("repo %s not found in overview", repoID)
	return RepoAccessEntry{}
}

func mustPurgeRepo(
	t *testing.T,
	svc *Service,
	repoID model.RepositoryID,
	rev uint32,
	delGen uint64,
	frontier uint64,
	wantStatus ipc.HumanActionStatus,
) {
	t.Helper()
	res, err := svc.PurgeRepository(context.Background(), PurgeRepositoryRequest{
		RepositoryID:               repoID,
		RepositoryConfirmation:     repoID.String(),
		ExpectedRepositoryRevision: rev,
		ExpectedDeletionGeneration: delGen,
		ExpectedFrontier:           frontier,
		RequestID:                  opsMustRequestID(t),
	})
	if err != nil || res.Status != wantStatus {
		t.Fatalf("PurgeRepository(%s) = (%+v, %v), want status %s", repoID, res, err, wantStatus)
	}
}

func mustJobConfigHash(t *testing.T, st *store.Store, reqID model.RequestID) [32]byte {
	t.Helper()
	var job *store.Job
	maintReadTx(t, st, func(rx *store.ReadTx) error {
		var err error
		job, err = rx.GetJob(reqID.String())
		return err
	})
	return job.ConfigHash
}

func TestMaintenanceRepositoryAccessOverviewAndTransitions(t *testing.T) {
	env := newOpsTestEnv(t)
	ctx := context.Background()
	nowUS := env.nowUS()

	repoA, repoB := opsMustRepoID(t), opsMustRepoID(t)
	opsSeedRepo(t, env.store, repoA, "/workspace/repo-a", 1, false, false, nowUS)
	opsSeedRepo(t, env.store, repoB, "/workspace/repo-b", 1, false, false, nowUS)

	wt1, wt2, wtArchived := opsMustWorktreeID(t), opsMustWorktreeID(t), opsMustWorktreeID(t)
	opsSeedWorktree(t, env.store, wt1, repoA, "active", "/workspace/repo-a", 1, nowUS)
	opsSeedWorktree(t, env.store, wt2, repoA, "missing", "/workspace/repo-a-wt2", 1, nowUS)
	opsSeedWorktree(t, env.store, wtArchived, repoA, "archived", "/workspace/repo-a-old", 1, nowUS)

	invJobIDs := make([]model.JobID, 10)
	maintWriteTx(t, env.store, func(tx *store.Tx) error {
		for i := range invJobIDs {
			invJobIDs[i] = opsMustJobID(t)
			if err := tx.UpsertCapabilityInventory(store.CapabilityInventory{
				JobID: invJobIDs[i].String(), RepositoryID: repoA.String(), WorktreeID: wt1.String(),
				Cwd: "/workspace/repo-a", RepositoryRevision: 1, SnapshotCasRef: "blake3:0000",
				RecordedAtUS: nowUS + int64(i)*1000, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
		}
		return nil
	})

	page1, err := env.svc.RepositoryAccessOverview(ctx, nil, 1)
	if err != nil || len(page1.Items) != 1 || page1.NextCursor == nil {
		t.Fatalf("page1 = (%+v, %v), want 1 item + next cursor", page1, err)
	}
	page2, err := env.svc.RepositoryAccessOverview(ctx, page1.NextCursor, 10)
	if err != nil || len(page2.Items) != 1 || page2.NextCursor != nil {
		t.Fatalf("page2 = (%+v, %v), want 1 item + nil cursor", page2, err)
	}
	if page1.Items[0].RepositoryID.String() <= page2.Items[0].RepositoryID.String() {
		t.Fatalf("expected repository_id DESC order, got %s then %s", page1.Items[0].RepositoryID, page2.Items[0].RepositoryID)
	}

	itemA := mustFindRepoOverview(t, env.svc, repoA)
	if len(itemA.Worktrees) != 2 {
		t.Fatalf("expected 2 non-terminal worktrees, got %d", len(itemA.Worktrees))
	}
	if len(itemA.LatestInventoryRefs) != 8 || itemA.LatestInventoryRefs[0].JobID != invJobIDs[9] {
		t.Fatalf("expected 8 inventory refs starting with latest (%s), got %+v", invJobIDs[9], itemA.LatestInventoryRefs)
	}

	mustSetRepoAccess(t, env.svc, RepoAccessRequest{
		RepositoryID: repoA, Action: ipc.RepositoryAccessDisable,
		ExpectedRepositoryRevision: 1, ExpectedFrontier: 0, RequestID: opsMustRequestID(t),
	}, ipc.HumanActionConflict)

	_, err = env.svc.SetRepositoryAccess(ctx, RepoAccessRequest{
		RepositoryID: repoA, Action: ipc.RepositoryAccessRescan,
		ExpectedRepositoryRevision: 1, ExpectedFrontier: env.frontier(), RequestID: opsMustRequestID(t),
	})
	opsAssertDomainErr(t, err, model.ErrorInvalidInput)

	mustSetRepoAccess(t, env.svc, RepoAccessRequest{
		RepositoryID: repoA, Action: ipc.RepositoryAccessRescan, WorktreeID: &wt1,
		ExpectedRepositoryRevision: 1, ExpectedFrontier: env.frontier(), RequestID: opsMustRequestID(t),
	}, ipc.HumanActionApplied)
	if got := mustFindRepoOverview(t, env.svc, repoA); len(got.ActiveInventoryJobs) != 1 {
		t.Fatalf("expected 1 active inventory job after rescan(wt1), got %d", len(got.ActiveInventoryJobs))
	}

	mustSetRepoAccess(t, env.svc, RepoAccessRequest{
		RepositoryID: repoA, Action: ipc.RepositoryAccessRescan, WorktreeID: &wt1,
		ExpectedRepositoryRevision: 1, ExpectedFrontier: env.frontier(), RequestID: opsMustRequestID(t),
	}, ipc.HumanActionNoDelta)

	fBeforeDisable := env.frontier()
	disReqID := opsMustRequestID(t)
	disReq := RepoAccessRequest{
		RepositoryID: repoA, Action: ipc.RepositoryAccessDisable,
		ExpectedRepositoryRevision: 1, ExpectedFrontier: fBeforeDisable, RequestID: disReqID,
	}
	disRes := mustSetRepoAccess(t, env.svc, disReq, ipc.HumanActionApplied)
	if replay := mustSetRepoAccess(t, env.svc, disReq, ipc.HumanActionApplied); *replay.AuditEventRef != *disRes.AuditEventRef {
		t.Fatalf("expected idempotent replay audit ref %q, got %+v", *disRes.AuditEventRef, replay)
	}

	_, err = env.svc.SetRepositoryAccess(ctx, RepoAccessRequest{
		RepositoryID: repoA, Action: ipc.RepositoryAccessEnable, WorktreeID: &wt1,
		ExpectedRepositoryRevision: 2, ExpectedFrontier: env.frontier(), RequestID: disReqID,
	})
	opsAssertDomainErr(t, err, model.ErrorIdempotencyConflict)

	if it := mustFindRepoOverview(t, env.svc, repoA); !it.UserDisabled || it.RepositoryRevision != 2 || len(it.ActiveInventoryJobs) != 0 {
		t.Fatalf("expected disabled rev=2 activeJobs=0, got %+v", it)
	}

	mustSetRepoAccess(t, env.svc, RepoAccessRequest{
		RepositoryID: repoA, Action: ipc.RepositoryAccessRescan, WorktreeID: &wt1,
		ExpectedRepositoryRevision: 2, ExpectedFrontier: env.frontier(), RequestID: opsMustRequestID(t),
	}, ipc.HumanActionUnavailable)

	enReqID := opsMustRequestID(t)
	enRes := mustSetRepoAccess(t, env.svc, RepoAccessRequest{
		RepositoryID: repoA, Action: ipc.RepositoryAccessEnable, WorktreeID: &wt1,
		ExpectedRepositoryRevision: 2, ExpectedFrontier: env.frontier(), RequestID: enReqID,
	}, ipc.HumanActionApplied)
	if enRes.CurrentRevisionRef == nil || *enRes.CurrentRevisionRef != enReqID.String() {
		t.Fatalf("enable repoA CurrentRevisionRef mismatch: %+v", enRes)
	}
	if it := mustFindRepoOverview(t, env.svc, repoA); !it.UserDisabled || it.RepositoryRevision != 2 ||
		len(it.ActiveInventoryJobs) != 1 || it.ActiveInventoryJobs[0].String() != enReqID.String() {
		t.Fatalf("expected pending-enable rev=2 user_disabled=true activeJobs=[%s], got %+v", enReqID, it)
	}
	mustSetRepoAccess(t, env.svc, RepoAccessRequest{
		RepositoryID: repoA, Action: ipc.RepositoryAccessEnable, WorktreeID: &wt1,
		ExpectedRepositoryRevision: 2, ExpectedFrontier: env.frontier(), RequestID: opsMustRequestID(t),
	}, ipc.HumanActionNoDelta)
}

func TestMaintenanceTwoPhaseForgetObjectAndCoreMembershipRetention(t *testing.T) {
	env := newOpsTestEnv(t)
	ctx := context.Background()
	nowUS := env.nowUS()

	repoID := opsMustRepoID(t)
	repoStr := repoID.String()
	opsSeedRepo(t, env.store, repoID, "/workspace/forget", 1, false, false, nowUS)

	atomTarget, revTarget := opsMustAtomID(t), opsMustRevisionID(t)
	opsSeedSearchDocForAtom(t, env.store,
		opsSeedAtom(t, env.store, atomTarget, revTarget, "repository", &repoID, "user_explicit", "forget-me", "sensitive memory", "", nowUS))

	atomSurvivor, revSurvivor := opsMustAtomID(t), opsMustRevisionID(t)
	opsSeedSearchDocForAtom(t, env.store,
		opsSeedAtom(t, env.store, atomSurvivor, revSurvivor, "repository", &repoID, "user_explicit", "keep-me", "surviving memory", "", nowUS))

	globalProcID, globalProcRev := opsMustProcID(t), opsMustRevisionID(t)
	opsSeedProcedure(t, env.store, globalProcID, globalProcRev, "global", nil, "active_stable", "Global Proc", "Depends on atom", "", nowUS)

	obsUnshared, obsShared := "obs:"+opsMustUUIDv7(t), "obs:"+opsMustUUIDv7(t)
	maintWriteTx(t, env.store, func(tx *store.Tx) error {
		if err := seedSourceRecord(
			tx, obsUnshared, "rec:"+opsMustUUIDv7(t), "si:f", "u1", "s1", "blake3:11", 1,
			&repoStr, opsPtr("hash-unshared"), nowUS,
		); err != nil {
			return err
		}
		if err := seedSourceRecord(
			tx, obsShared, "rec:"+opsMustUUIDv7(t), "si:f", "u2", "s1", "blake3:22", 2,
			&repoStr, opsPtr("hash-shared"), nowUS,
		); err != nil {
			return err
		}
		for _, rel := range []store.Relation{
			{RelationKind: "atom_from_source_observation", SourceID: revTarget.String(), TargetID: obsUnshared},
			{RelationKind: "atom_from_source_observation", SourceID: revTarget.String(), TargetID: obsShared},
			{RelationKind: "atom_from_source_observation", SourceID: revSurvivor.String(), TargetID: obsShared},
		} {
			if err := tx.UpsertRelation(rel); err != nil {
				return err
			}
		}
		scID := "sc:" + opsMustUUIDv7(t)
		if err := seedSupportContract(tx, scID, globalProcRev.String(), fmt.Sprintf(`{"dependency_refs":[%q]}`, revTarget.String())); err != nil {
			return err
		}
		return tx.UpsertRelation(store.Relation{RelationKind: "support_contract_depends_on", SourceID: scID, TargetID: revTarget.String()})
	})

	target := model.ObjectDeletionTarget{Kind: model.ProposalTargetAtom, AtomID: atomTarget}
	preview, err := env.svc.ForgetPreview(ctx, target)
	if err != nil || preview.Status != DeletionPreviewAvailable || preview.Preview == nil {
		t.Fatalf("ForgetPreview = (%+v, %v), want available", preview, err)
	}
	if preview.Preview.SuppressedSourceCount != 1 || preview.Preview.SharedSourceCount != 1 ||
		preview.Preview.DownstreamSupportRevalidationCount != 1 || preview.Preview.DependentProcedureReviewHoldCount != 1 {
		t.Fatalf("unexpected ForgetPreview counts: %+v", preview.Preview)
	}

	if res, err := env.svc.ForgetObject(ctx, ForgetObjectRequest{
		Target: target, ExpectedRevisionIDs: []model.RevisionID{opsMustRevisionID(t)},
		ExpectedDeletionGeneration: preview.Preview.DeletionGeneration, ExpectedFrontier: preview.Frontier, RequestID: opsMustRequestID(t),
	}); err != nil || res.Status != ipc.HumanActionConflict {
		t.Fatalf("expected Conflict for mismatched revisions, got (%+v, %v)", res, err)
	}

	if res, err := env.svc.ForgetObject(ctx, ForgetObjectRequest{
		Target: target, ExpectedRevisionIDs: preview.Preview.ExactRevisionIDs,
		ExpectedDeletionGeneration: preview.Preview.DeletionGeneration, ExpectedFrontier: preview.Frontier, RequestID: opsMustRequestID(t),
	}); err != nil || res.Status != ipc.HumanActionApplied {
		t.Fatalf("ForgetObject failed: (%+v, %v)", res, err)
	}

	maintReadTx(t, env.store, func(rx *store.ReadTx) error {
		if _, err := rx.GetCurrentAtom(atomTarget.String()); err == nil {
			t.Fatal("forgotten atom still exists in atoms table")
		}
		dels, err := rx.ListObjectDeletions()
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(dels, func(d store.ObjectDeletion) bool {
			return d.TargetKind == "atom" && d.TargetID == atomTarget.String()
		}) {
			t.Fatalf("expected object_deletions tombstone for %s", atomTarget)
		}
		supps, err := rx.ListSuppressionHashes()
		if err != nil {
			return err
		}
		hasHash := func(h string) bool {
			return slices.ContainsFunc(supps, func(s store.SuppressionHash) bool { return s.RefHash == h })
		}
		if !hasHash("hash-unshared") || hasHash("hash-shared") {
			t.Fatalf("unexpected suppression hashes (want hash-unshared only): %v", supps)
		}
		p, err := rx.GetCurrentProcedure(globalProcID.String())
		if err != nil {
			return err
		}
		if p.PublicationState != "review_hold" {
			t.Fatalf("expected downstream global procedure cascaded to review_hold, got %s", p.PublicationState)
		}
		return nil
	})

	if res, err := env.svc.ForgetObject(ctx, ForgetObjectRequest{
		Target: target, ExpectedRevisionIDs: preview.Preview.ExactRevisionIDs,
		ExpectedDeletionGeneration: preview.Preview.DeletionGeneration + 1, ExpectedFrontier: env.frontier(), RequestID: opsMustRequestID(t),
	}); err != nil || res.Status != ipc.HumanActionNoDelta {
		t.Fatalf("expected NoDelta on repeat forget, got (%+v, %v)", res, err)
	}

	coreID, coreRev := opsMustCoreID(t), opsMustRevisionID(t)
	maintWriteTx(t, env.store, func(tx *store.Tx) error {
		return seedCoreMembership(tx, coreID, coreRev, &repoID, revSurvivor, "sc:core", nowUS)
	})
	cmTarget := model.ObjectDeletionTarget{Kind: model.ProposalTargetCoreMembership, CoreMembershipID: coreID}
	cmPreview, err := env.svc.ForgetPreview(ctx, cmTarget)
	if err != nil || !cmPreview.CoreMembershipAtomRetained || cmPreview.Preview == nil {
		t.Fatalf("ForgetPreview core_membership = (%+v, %v), want CoreMembershipAtomRetained=true", cmPreview, err)
	}
	if res, err := env.svc.ForgetObject(ctx, ForgetObjectRequest{
		Target: cmTarget, ExpectedRevisionIDs: cmPreview.Preview.ExactRevisionIDs,
		ExpectedDeletionGeneration: cmPreview.Preview.DeletionGeneration, ExpectedFrontier: cmPreview.Frontier, RequestID: opsMustRequestID(t),
	}); err != nil || res.Status != ipc.HumanActionApplied {
		t.Fatalf("ForgetObject core_membership failed: (%+v, %v)", res, err)
	}
	maintReadTx(t, env.store, func(rx *store.ReadTx) error {
		if _, err := rx.GetCurrentAtom(atomSurvivor.String()); err != nil {
			t.Fatalf("underlying atom was erroneously deleted on core_membership forget: %v", err)
		}
		return nil
	})
}

func TestMaintenanceTwoPhasePurgeRepositoryBlockersAndConfirmation(t *testing.T) {
	env := newOpsTestEnv(t)
	ctx := context.Background()
	nowUS := env.nowUS()

	repoTarget, wtID := opsMustRepoID(t), opsMustWorktreeID(t)
	opsSeedRepo(t, env.store, repoTarget, "/workspace/purge-me", 1, false, false, nowUS)
	opsSeedWorktree(t, env.store, wtID, repoTarget, "active", "/workspace/purge-me", 1, nowUS)

	atomID, atomRev := opsMustAtomID(t), opsMustRevisionID(t)
	opsSeedSearchDocForAtom(t, env.store,
		opsSeedAtom(t, env.store, atomID, atomRev, "repository", &repoTarget, "user_explicit", "repo-fact", "fact to purge", "", nowUS))

	globalAtomID, globalAtomRev := opsMustAtomID(t), opsMustRevisionID(t)
	opsSeedAtom(t, env.store, globalAtomID, globalAtomRev, "global", nil, "user_explicit", "global-fact", "depends on repo", "", nowUS)
	maintWriteTx(t, env.store, func(tx *store.Tx) error {
		return tx.UpsertRelation(store.Relation{RelationKind: "atom_derived_from", SourceID: globalAtomRev.String(), TargetID: atomRev.String()})
	})

	blockedPrev, err := env.svc.PurgePreview(ctx, repoTarget, 1)
	if err != nil || blockedPrev.PermitsPending || blockedPrev.Preview == nil ||
		len(blockedPrev.Preview.Blockers) == 0 || blockedPrev.Preview.Blockers[0] != BlockerRepoDerivedGlobalDep {
		t.Fatalf("expected repository_derived_global_dependency blocker, got (%+v, %v)", blockedPrev, err)
	}

	_, err = env.svc.PurgeRepository(ctx, PurgeRepositoryRequest{
		RepositoryID: repoTarget, RepositoryConfirmation: "wrong-confirmation",
		ExpectedRepositoryRevision: 1, ExpectedDeletionGeneration: blockedPrev.Preview.DeletionGeneration,
		ExpectedFrontier: blockedPrev.Frontier, RequestID: opsMustRequestID(t),
	})
	opsAssertDomainErr(t, err, model.ErrorInvalidInput)

	mustPurgeRepo(t, env.svc, repoTarget, 1, blockedPrev.Preview.DeletionGeneration, blockedPrev.Frontier, ipc.HumanActionUnavailable)

	maintWriteTx(t, env.store, func(tx *store.Tx) error {
		return tx.DeleteRelation("atom_derived_from", globalAtomRev.String(), atomRev.String())
	})

	cleanPrev, err := env.svc.PurgePreview(ctx, repoTarget, 1)
	if err != nil || !cleanPrev.PermitsPending || cleanPrev.Preview == nil ||
		len(cleanPrev.Preview.Blockers) != 0 || cleanPrev.Preview.AffectedAtomCount != 1 {
		t.Fatalf("unexpected clean PurgePreview: (%+v, %v)", cleanPrev, err)
	}

	mustPurgeRepo(t, env.svc, repoTarget, 1, cleanPrev.Preview.DeletionGeneration, cleanPrev.Frontier, ipc.HumanActionApplied)
	maintReadTx(t, env.store, func(rx *store.ReadTx) error {
		if purged, err := rx.IsRepositoryPurged(repoTarget.String()); err != nil || !purged {
			t.Fatalf("expected scope_purges tombstone, got (%v, %v)", purged, err)
		}
		if _, err := rx.GetCurrentAtom(atomID.String()); err == nil {
			t.Fatal("purged repo atom still exists")
		}
		return nil
	})

	mustPurgeRepo(t, env.svc, repoTarget, 1, cleanPrev.Preview.DeletionGeneration+1, env.frontier(), ipc.HumanActionNoDelta)
}

func TestMaintenanceWakeMemoryAndMaintenanceJobEnqueue(t *testing.T) {
	env := newOpsTestEnv(t)
	ctx := context.Background()
	nowUS := env.nowUS()

	atomID, atomRev := opsMustAtomID(t), opsMustRevisionID(t)
	opsSeedAtom(t, env.store, atomID, atomRev, "global", nil, "user_explicit", "dormant-atom", "wake me up", "", nowUS)
	procID, procRev := opsMustProcID(t), opsMustRevisionID(t)
	opsSeedProcedure(t, env.store, procID, procRev, "global", nil, "active_stable", "Dormant Proc", "wake me too", "", nowUS)

	maintWriteTx(t, env.store, func(tx *store.Tx) error {
		for _, pair := range [][2]string{{"atom", atomID.String()}, {"procedure", procID.String()}} {
			if err := seedDormantVitality(tx, pair[0], pair[1], 3, 4, nowUS-10_000); err != nil {
				return err
			}
		}
		return nil
	})

	_, err := env.svc.WakeMemory(ctx, WakeMemoryRequest{
		Target:           model.ObjectDeletionTarget{Kind: model.ProposalTargetCoreMembership, CoreMembershipID: opsMustCoreID(t)},
		ExpectedFrontier: env.frontier(),
		RequestID:        opsMustRequestID(t),
	})
	opsAssertDomainErr(t, err, model.ErrorInvalidInput)

	var syncedVitalities []store.MemoryVitality
	env.svc.SetVitalitySyncHook(func(v store.MemoryVitality) {
		maintReadTx(t, env.store, func(rx *store.ReadTx) error {
			persisted, err := rx.GetMemoryVitality(v.ObjectKind, v.ObjectID)
			if err != nil {
				return err
			}
			if persisted.State != "active" || persisted.ManualWakeAtUS != v.ManualWakeAtUS {
				t.Errorf("hook observed uncommitted vitality: hook=%+v db=%+v", v, persisted)
			}
			return nil
		})
		syncedVitalities = append(syncedVitalities, v)
	})

	var firstWakeReq WakeMemoryRequest
	for i, tc := range []struct {
		kind   string
		id     string
		target model.ObjectDeletionTarget
	}{
		{"atom", atomID.String(), model.ObjectDeletionTarget{Kind: model.ProposalTargetAtom, AtomID: atomID}},
		{"procedure", procID.String(), model.ObjectDeletionTarget{Kind: model.ProposalTargetProcedure, ProcedureID: procID}},
	} {
		wReq := WakeMemoryRequest{Target: tc.target, ExpectedFrontier: env.frontier(), RequestID: opsMustRequestID(t)}
		if i == 0 {
			firstWakeReq = wReq
		}
		if wRes, err := env.svc.WakeMemory(ctx, wReq); err != nil || wRes.Status != ipc.HumanActionApplied {
			t.Fatalf("WakeMemory(%s) failed: (%+v, %v)", tc.kind, wRes, err)
		}
		maintReadTx(t, env.store, func(rx *store.ReadTx) error {
			v, err := rx.GetMemoryVitality(tc.kind, tc.id)
			if err != nil {
				return err
			}
			if v.State != "active" || v.FadeMultiplierBPS != 10000 || v.WeakStreak != 0 || v.ManualWakeAtUS == 0 || v.StrongUseCount != 3 {
				t.Fatalf("unexpected woken vitality for %s: %+v", tc.kind, v)
			}
			return nil
		})
	}
	if len(syncedVitalities) != 2 ||
		syncedVitalities[0].ObjectID != atomID.String() || syncedVitalities[0].StrongUseCount != 3 ||
		syncedVitalities[1].ObjectID != procID.String() || syncedVitalities[1].StrongUseCount != 3 {
		t.Fatalf("expected 2 post-commit vitality sync callbacks, got %+v", syncedVitalities)
	}
	if replayRes, err := env.svc.WakeMemory(ctx, firstWakeReq); err != nil || replayRes.Status != ipc.HumanActionApplied {
		t.Fatalf("WakeMemory replay failed: (%+v, %v)", replayRes, err)
	}
	if len(syncedVitalities) != 2 {
		t.Fatalf("expected VitalitySyncHook NOT called on idempotent replay, got %d calls", len(syncedVitalities))
	}

	atomTarget := model.ObjectDeletionTarget{Kind: model.ProposalTargetAtom, AtomID: atomID}
	prev, err := env.svc.ForgetPreview(ctx, atomTarget)
	if err != nil {
		t.Fatalf("ForgetPreview: %v", err)
	}
	if _, err := env.svc.ForgetObject(ctx, ForgetObjectRequest{
		Target: atomTarget, ExpectedRevisionIDs: prev.Preview.ExactRevisionIDs,
		ExpectedDeletionGeneration: prev.Preview.DeletionGeneration, ExpectedFrontier: prev.Frontier, RequestID: opsMustRequestID(t),
	}); err != nil {
		t.Fatalf("ForgetObject: %v", err)
	}
	if wakeForgotten, err := env.svc.WakeMemory(ctx, WakeMemoryRequest{
		Target: atomTarget, ExpectedFrontier: env.frontier(), RequestID: opsMustRequestID(t),
	}); err != nil || wakeForgotten.Status != ipc.HumanActionUnavailable {
		t.Fatalf("expected Unavailable waking forgotten atom, got (%+v, %v)", wakeForgotten, err)
	}
	if len(syncedVitalities) != 2 {
		t.Fatalf("expected VitalitySyncHook NOT called for forgotten atom, got %d calls", len(syncedVitalities))
	}

	_, err = env.svc.EnqueueMaintenanceJob(ctx, MaintenanceJobRequest{
		JobKind: MaintenanceJobVerifyBackup, ExpectedFrontier: env.frontier(), RequestID: opsMustRequestID(t),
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
		if replay, err := env.svc.EnqueueMaintenanceJob(ctx, req); err != nil ||
			replay.Status != ipc.HumanActionApplied || *replay.AuditEventRef != *res.AuditEventRef {
			t.Fatalf("EnqueueMaintenanceJob(%s) replay failed: (%+v, %v)", req.JobKind, replay, err)
		}
	}
}

func TestMaintenanceRepoDerivedGlobalProposalBlocksRepositoryPurge(t *testing.T) {
	env := newOpsTestEnv(t)
	ctx := context.Background()
	nowUS := env.nowUS()
	revSvc := governance.NewReviewService(env.store, governance.WithReviewClock(func() time.Time {
		return time.UnixMicro(env.nowUS())
	}))

	repo1, repo2 := opsMustRepoID(t), opsMustRepoID(t)
	repo1Str, repo2Str := repo1.String(), repo2.String()
	opsSeedRepo(t, env.store, repo1, "/workspace/repo-r1", 1, false, false, nowUS)
	opsSeedRepo(t, env.store, repo2, "/workspace/repo-r2", 1, false, false, nowUS)

	obsR1 := model.SourceObservationIDFromDigest(revTestHash(0x11))
	srcR1 := model.SourceReceiptIDFromDigest(revTestHash(0x12))
	obsR2 := model.SourceObservationIDFromDigest(revTestHash(0x21))
	srcR2 := model.SourceReceiptIDFromDigest(revTestHash(0x22))
	obsGlobal := model.SourceObservationIDFromDigest(revTestHash(0x31))

	taskR1, wsR1, digR1 := model.NewTaskID(), model.NewWorkstreamID(), model.NewSemanticDigestID()
	epR1, epR1Rev := model.NewWorkEpisodeID(), opsMustRevisionID(t)
	atomR1ID, atomR1Rev := opsMustAtomID(t), opsMustRevisionID(t)
	opsSeedAtom(t, env.store, atomR1ID, atomR1Rev, "repository", &repo1, "user_explicit", "r1-fact", "repo1 fact", "", nowUS)
	procR1ID, procR1Rev := opsMustProcID(t), opsMustRevisionID(t)
	opsSeedProcedure(t, env.store, procR1ID, procR1Rev, "repository", &repo1, "active_stable", "R1 Proc", "repo1 proc", "", nowUS)

	maintWriteTx(t, env.store, func(tx *store.Tx) error {
		if err := seedSourceRecord(tx, obsR1.String(), srcR1.String(), "si:r1", "u1", "s1", "blake3:11", 1, &repo1Str, nil, nowUS); err != nil {
			return err
		}
		if err := seedSourceRecord(tx, obsR2.String(), srcR2.String(), "si:r2", "u2", "s2", "blake3:22", 1, &repo2Str, nil, nowUS); err != nil {
			return err
		}
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: epR1Rev.String(), EpisodeID: epR1.String(), IsCurrent: true,
			TaskID: taskR1.String(), WorkstreamID: wsR1.String(), RepositoryID: &repo1Str,
			LifecycleStatus: "open", BoundaryStatus: "confirmed", SourceWatermark: 1, SemanticWatermark: 1,
			OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		return tx.UpsertSemanticDigest(store.SemanticDigest{
			SemanticDigestID: digR1.String(), EpisodeID: opsPtr(epR1.String()),
			Status: "accepted", TriggerKind: "episode_close", FromWatermark: 0, ToWatermark: 1,
			RepositoryID: &repo1Str, CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
		})
	})

	submitAtomProp := func(scope model.Scope, subj, text string, obs model.SourceObservationID, evRef string) model.RevisionProposalID {
		t.Helper()
		draft := model.AtomDraft{
			Kind: model.AtomKindFact, EpistemicStatus: model.EpistemicUnverified,
			Value: model.AtomValue{
				Text: text, Subject: subj, Predicate: "states",
				Qualifiers: codec.NonNilSlice[model.SemanticQualifier]{}, CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
			},
			Scope: scope, ApplicabilityExpr: model.ApplicabilityAlways(), ValidityInterval: model.ValidityInterval{ValidFromUS: 1_000_000},
			Provenance:            codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed},
			SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{obs}, EvidenceRefs: codec.NonNilSlice[string]{evRef},
			SupersedesRevisionRefs: codec.NonNilSlice[model.RevisionID]{}, SupportsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
			ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		}
		sub, err := revSvc.SubmitProposal(ctx, governance.SubmitProposalRequest{
			TargetKind: model.ProposalTargetAtom, Operation: model.ProposalOpCreate,
			Payload: model.ProposalPayload{
				Kind: model.ProposalTargetAtom,
				Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft},
			},
			EvidenceRefs: []string{evRef}, SourceCohortRefs: []string{evRef},
			Eligibility: model.EligibilityManualRequired, CreatedBy: model.ProposalCreatedByAgent,
		})
		if err != nil || sub.Kind != governance.SubmitOutcomeRevision || sub.Proposal == nil {
			t.Fatalf("submit atom proposal %q: (%+v, %v)", subj, sub, err)
		}
		return sub.Proposal.ProposalID
	}

	submitProcProp := func(scope model.Scope, title string, supportRev model.RevisionID, evRef string) model.RevisionProposalID {
		t.Helper()
		draft := model.ProcedureDraft{
			Scope: scope, Title: title, Summary: "summary for " + title, Kind: model.ProcedureKindWorkflow,
			When: model.ProcedureWhen{
				Goals: codec.NonNilSlice[string]{title}, Targets: codec.NonNilSlice[string]{}, Signals: codec.NonNilSlice[string]{},
				Stage: "implement", Requires: codec.NonNilSlice[string]{}, Excludes: codec.NonNilSlice[string]{},
			},
			ConditionIRVersion: 1,
			ApplicabilityExpr:  model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
			AvoidExpr:          model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
			CompletionExpr:     model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
			Actions: model.ProcedureActions{
				Stages: codec.NonNilSlice[string]{"Step 1: run"}, Branches: codec.NonNilSlice[model.ProcedureBranch]{}, Avoid: codec.NonNilSlice[string]{},
			},
			Done: model.ProcedureDone{
				Success: codec.NonNilSlice[string]{"passed"}, Abort: codec.NonNilSlice[string]{"failed"}, Verify: codec.NonNilSlice[string]{"go test"},
			},
			Pitfalls: codec.NonNilSlice[string]{}, EvidenceRefs: codec.NonNilSlice[string]{evRef},
			SupportRevisionRefs: codec.NonNilSlice[model.RevisionID]{supportRev},
		}
		sub, err := revSvc.SubmitProposal(ctx, governance.SubmitProposalRequest{
			TargetKind: model.ProposalTargetProcedure, Operation: model.ProposalOpCreate,
			Payload: model.ProposalPayload{
				Kind:      model.ProposalTargetProcedure,
				Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft},
			},
			EvidenceRefs: []string{evRef}, SourceCohortRefs: []string{evRef},
			Eligibility: model.EligibilityManualRequired, CreatedBy: model.ProposalCreatedByAgent,
		})
		if err != nil || sub.Kind != governance.SubmitOutcomeRevision || sub.Proposal == nil {
			t.Fatalf("submit proc proposal %q: (%+v, %v)", title, sub, err)
		}
		return sub.Proposal.ProposalID
	}

	rejectProposal := func(pid model.RevisionProposalID, reason string) {
		t.Helper()
		if _, err := revSvc.ReviseProposalStatus(ctx, governance.ReviseProposalStatusRequest{
			ProposalID: pid, NextStatus: model.ProposalStatusRejected, ReviewReason: opsPtr(reason),
		}); err != nil {
			t.Fatalf("reject proposal %s: %v", pid, err)
		}
	}

	assertPurgePreviewDeps := func(label string, wantPermits bool, wantDepCount uint32) *PurgePreviewResult {
		t.Helper()
		prev, err := env.svc.PurgePreview(ctx, repo1, 1)
		if err != nil || prev.Preview == nil {
			t.Fatalf("PurgePreview(%s): (%+v, %v)", label, prev, err)
		}
		hasBlocker := slices.Contains(prev.Preview.Blockers, BlockerRepoDerivedGlobalDep)
		if prev.PermitsPending != wantPermits || prev.Preview.RepositoryDerivedGlobalDependencyCount != wantDepCount || hasBlocker == wantPermits {
			t.Fatalf("PurgePreview(%s) = %+v (preview=%+v), want permits=%v deps=%d", label, prev, prev.Preview, wantPermits, wantDepCount)
		}
		return prev
	}

	_ = submitAtomProp(model.RepositoryScope(repo1), "local-fact", "local evidence", obsR1, srcR1.String())
	r2GlobalPID := submitAtomProp(model.GlobalScope(), "r2-global", "derived from r2 only", obsR2, srcR2.String())
	assertPurgePreviewDeps("local_and_r2_only", true, 0)

	globalAtomPID := submitAtomProp(model.GlobalScope(), "global-from-r1", "derived from r1", obsR1, srcR1.String())
	blockedPrev := assertPurgePreviewDeps("global_atom", false, 1)
	mustPurgeRepo(t, env.svc, repo1, 1, blockedPrev.Preview.DeletionGeneration, blockedPrev.Frontier, ipc.HumanActionUnavailable)

	maintReadTx(t, env.store, func(rx *store.ReadTx) error {
		if purged, err := rx.IsRepositoryPurged(repo1Str); err != nil || purged {
			t.Fatalf("blocked repo1 must not be purged: (%v, %v)", purged, err)
		}
		if prop, _, err := revGetCurrentProposal(rx, globalAtomPID); err != nil || prop.Status != model.ProposalStatusPending {
			t.Fatalf("pending global proposal must be preserved, got (%+v, %v)", prop, err)
		}
		return nil
	})
	rejectProposal(globalAtomPID, "rejected_before_purge")

	pids := []model.RevisionProposalID{
		submitProcProp(model.GlobalScope(), "Global Proc From R1", atomR1Rev, srcR1.String()),
		submitAtomProp(model.GlobalScope(), "ep-global", "derived from r1 episode", obsGlobal, epR1.String()),
		submitAtomProp(model.GlobalScope(), "dig-global", "derived from r1 digest", obsGlobal, digR1.String()),
		submitAtomProp(model.GlobalScope(), "proc-ref-global", "derived from r1 proc", obsGlobal, procR1ID.String()),
	}
	multiPrev := assertPurgePreviewDeps("four_global_proposals", false, 4)
	mustPurgeRepo(t, env.svc, repo1, 1, multiPrev.Preview.DeletionGeneration, multiPrev.Frontier, ipc.HumanActionUnavailable)

	for _, pid := range pids {
		rejectProposal(pid, "cleared")
	}
	cleanPrev := assertPurgePreviewDeps("cleared", true, 0)
	mustPurgeRepo(t, env.svc, repo1, 1, cleanPrev.Preview.DeletionGeneration, cleanPrev.Frontier, ipc.HumanActionApplied)

	maintReadTx(t, env.store, func(rx *store.ReadTx) error {
		if prop, _, err := revGetCurrentProposal(rx, r2GlobalPID); err != nil || prop.Status != model.ProposalStatusPending {
			t.Fatalf("unrelated R2 global proposal must remain pending, got (%+v, %v)", prop, err)
		}
		return nil
	})
}

func TestMaintenanceRepoDerivedGlobalSemanticObjectsBlockRepositoryPurge(t *testing.T) {
	env := newOpsTestEnv(t)
	ctx := context.Background()
	nowUS := env.nowUS()

	repo1 := opsMustRepoID(t)
	opsSeedRepo(t, env.store, repo1, "/workspace/repo-sem", 1, false, false, nowUS)

	atomR1ID, atomR1Rev := opsMustAtomID(t), opsMustRevisionID(t)
	opsSeedAtom(t, env.store, atomR1ID, atomR1Rev, "repository", &repo1, "user_explicit", "r1-base", "base atom", "", nowUS)

	localCoreID, localCoreRev, localSCID := opsMustCoreID(t), opsMustRevisionID(t), opsMustRevisionID(t)
	maintWriteTx(t, env.store, func(tx *store.Tx) error {
		if err := seedCoreMembership(tx, localCoreID, localCoreRev, &repo1, atomR1Rev, localSCID.String(), nowUS); err != nil {
			return err
		}
		return seedSupportContract(tx, localSCID.String(), localCoreRev.String(),
			fmt.Sprintf(`{"successor_revision_or_membership_ref":%q,"support_revision_refs":[%q]}`, localCoreRev.String(), atomR1Rev.String()))
	})

	localPrev, err := env.svc.PurgePreview(ctx, repo1, 1)
	if err != nil || !localPrev.PermitsPending || localPrev.Preview == nil || localPrev.Preview.RepositoryDerivedGlobalDependencyCount != 0 {
		t.Fatalf("repo-local core_membership + contract must not block purge, got (%+v, %v)", localPrev, err)
	}

	globalProcID, globalProcRev, procSCID := opsMustProcID(t), opsMustRevisionID(t), opsMustRevisionID(t)
	opsSeedProcedure(t, env.store, globalProcID, globalProcRev, "global", nil, "active_stable", "Global Proc", "uses r1 atom",
		fmt.Sprintf(`{"procedure_id":%q,"revision_id":%q,"draft":{"support_revision_refs":[%q]}}`,
			globalProcID.String(), globalProcRev.String(), atomR1Rev.String()), nowUS)

	globalCoreID, globalCoreRev, globalCoreSCID, standaloneSCID := opsMustCoreID(t), opsMustRevisionID(t), opsMustRevisionID(t), opsMustRevisionID(t)
	maintWriteTx(t, env.store, func(tx *store.Tx) error {
		if err := seedSupportContract(tx, procSCID.String(), globalProcRev.String(),
			fmt.Sprintf(`{"successor_revision_or_membership_ref":%q,"support_revision_refs":[%q]}`, globalProcRev.String(), atomR1Rev.String())); err != nil {
			return err
		}
		if err := seedCoreMembership(tx, globalCoreID, globalCoreRev, nil, atomR1Rev, globalCoreSCID.String(), nowUS); err != nil {
			return err
		}
		return seedSupportContract(tx, standaloneSCID.String(), opsMustRevisionID(t).String(),
			fmt.Sprintf(`{"support_revision_refs":[%q]}`, atomR1Rev.String()))
	})

	blockedPrev, err := env.svc.PurgePreview(ctx, repo1, 1)
	if err != nil || blockedPrev.PermitsPending || blockedPrev.Preview == nil ||
		blockedPrev.Preview.RepositoryDerivedGlobalDependencyCount != 3 ||
		!slices.Contains(blockedPrev.Preview.Blockers, BlockerRepoDerivedGlobalDep) {
		t.Fatalf("expected blocked preview count=3 (global proc + global core + standalone sc), got (%+v, %v)", blockedPrev, err)
	}
	mustPurgeRepo(t, env.svc, repo1, 1, blockedPrev.Preview.DeletionGeneration, blockedPrev.Frontier, ipc.HumanActionUnavailable)
}

func TestMaintenanceConfigReloadNoABBADeadlock(t *testing.T) {
	ctx := context.Background()
	fixedNow := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	setupFixture := func(
		t *testing.T,
		applyHook func(*config.EffectiveConfig),
		commitHook func(context.Context, *store.Store, config.ReloadAudit) error,
		clockFn func() time.Time,
	) (*store.Store, *config.Manager, *Service, string, *config.EffectiveConfig) {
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
		mgr, err := config.NewManager(cfgPath, initial, config.ManagerHooks{
			ApplyConfig: applyHook,
			CommitAudit: func(c context.Context, audit config.ReloadAudit) error {
				if commitHook != nil {
					return commitHook(c, st, audit)
				}
				return st.WithWriteTx(c, func(tx *store.Tx) error {
					return tx.UpdateConfigAudit(int64(audit.ConfigVersion), audit.EffectiveConfigHash, nil, nil)
				})
			},
		})
		if err != nil {
			_ = st.Close()
			t.Fatalf("NewManager: %v", err)
		}
		svc, err := NewService(st, Options{Config: initial, ConfigManager: mgr, Clock: clockFn})
		if err != nil {
			_ = st.Close()
			t.Fatalf("NewService: %v", err)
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

	runBarrierCase := func(
		t *testing.T,
		budget uint32,
		setup func(st *store.Store) func(svc *Service, reqID model.RequestID, frontier uint64) error,
	) {
		t.Helper()
		opsInWriteTx := make(chan struct{})
		reloadInAdmission := make(chan struct{})
		var armed atomic.Bool
		var opsOnce, reloadOnce sync.Once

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

		opFn := setup(st)
		nextEff := writeNextConfig(t, cfgPath, initial, budget)
		rs, err := svc.ReadState(ctx)
		if err != nil {
			_ = st.Close()
			t.Fatalf("ReadState: %v", err)
		}

		armed.Store(true)
		reqID := opsMustRequestID(t)
		opsDone := make(chan error, 1)
		reloadDone := make(chan error, 1)
		go func() { opsDone <- opFn(svc, reqID, rs.Frontier) }()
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
					t.Fatalf("ops barrier call failed: %v", err)
				}
			case err := <-reloadDone:
				if err != nil {
					t.Fatalf("Reload failed: %v", err)
				}
			case <-deadline:
				t.Fatalf("ABBA deadlock detected between config.Manager.Reload and ops write")
			}
		}
		defer func() { _ = st.Close() }()

		if got := mgr.Admit().Hash(); got != nextEff.Hash() {
			t.Fatalf("post-reload Admit hash mismatch: got %x want %x", got, nextEff.Hash())
		}
		if got := mustJobConfigHash(t, st, reqID); got != initial.Hash() {
			t.Fatalf("job ConfigHash = %x, want pre-reload admitted %x", got, initial.Hash())
		}
	}

	t.Run("enqueue_maintenance_job_barrier", func(t *testing.T) {
		runBarrierCase(t, 321, func(_ *store.Store) func(*Service, model.RequestID, uint64) error {
			return func(svc *Service, reqID model.RequestID, frontier uint64) error {
				res, err := svc.EnqueueMaintenanceJob(ctx, MaintenanceJobRequest{
					RequestID: reqID, ExpectedFrontier: frontier, JobKind: MaintenanceJobCreateBackup, Actor: "cli_admin",
				})
				if err != nil {
					return err
				}
				if res.Status != ipc.HumanActionApplied {
					return fmt.Errorf("unexpected enqueue status: %+v", res)
				}
				return nil
			}
		})
	})

	t.Run("set_repository_access_barrier", func(t *testing.T) {
		runBarrierCase(t, 654, func(st *store.Store) func(*Service, model.RequestID, uint64) error {
			repoID, wtID := opsMustRepoID(t), opsMustWorktreeID(t)
			opsSeedRepo(t, st, repoID, "/workspace/abba-repo", 1, false, false, fixedNow.UnixMicro())
			opsSeedWorktree(t, st, wtID, repoID, "active", "/workspace/abba-repo", 1, fixedNow.UnixMicro())
			return func(svc *Service, reqID model.RequestID, frontier uint64) error {
				res, err := svc.SetRepositoryAccess(ctx, RepoAccessRequest{
					RequestID: reqID, ExpectedFrontier: frontier, RepositoryID: repoID,
					ExpectedRepositoryRevision: 1, Action: ipc.RepositoryAccessRescan, WorktreeID: &wtID, Actor: "cli_admin",
				})
				if err != nil {
					return err
				}
				if res.Status != ipc.HumanActionApplied {
					return fmt.Errorf("unexpected repo access status: %+v", res)
				}
				return nil
			}
		})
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
			func() time.Time { return fixedNow },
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
				RequestID: reqID, ExpectedFrontier: rs.Frontier, JobKind: MaintenanceJobCreateBackup, Actor: "cli_admin",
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
		if got := mustJobConfigHash(t, st, reqID); got != initial.Hash() {
			t.Fatalf("job stamped with rolled-back config hash: got %x want %x", got, initial.Hash())
		}
	})

	t.Run("concurrent_stress", func(t *testing.T) {
		st, mgr, svc, cfgPath, initial := setupFixture(t, nil, nil, nil)
		defer func() { _ = st.Close() }()

		repoID, wtID := opsMustRepoID(t), opsMustWorktreeID(t)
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
				if rs, err := svc.ReadState(ctx); err == nil {
					_, _ = svc.EnqueueMaintenanceJob(ctx, MaintenanceJobRequest{
						RequestID: opsMustRequestID(t), ExpectedFrontier: rs.Frontier, JobKind: MaintenanceJobCreateBackup, Actor: "cli_admin",
					})
				}
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				if rs, err := svc.ReadState(ctx); err == nil {
					_, _ = svc.SetRepositoryAccess(ctx, RepoAccessRequest{
						RequestID: opsMustRequestID(t), ExpectedFrontier: rs.Frontier, RepositoryID: repoID,
						ExpectedRepositoryRevision: 1, Action: ipc.RepositoryAccessRescan, WorktreeID: &wtID, Actor: "cli_admin",
					})
				}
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

	cases := []struct {
		name    string
		kind    model.ProposalTargetKind
		atomID  model.AtomID
		procID  model.ProcedureID
		taskID  model.TaskID
		purged  bool
		wtOnly  bool
		payload string
	}{
		{name: "active_task_ws", kind: model.ProposalTargetAtom, atomID: opsMustAtomID(t), taskID: "task:01984000-0000-7000-8000-000000000101"},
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

	maintWriteTx(t, env.store, func(tx *store.Tx) error {
		for i, r := range []struct {
			id  model.RepositoryID
			wt  model.WorktreeID
			ino int64
		}{{repoActive, wtActive, 71}, {repoPurged, wtPurged, 72}} {
			p := fmt.Sprintf("/wake/r-%d", i+1)
			if err := tx.UpsertRepository(store.Repository{
				RepositoryID: r.id.String(), RepositoryRevision: 1, ObjectFormat: "sha1",
				CommonDirDev: 1, CommonDirIno: r.ino, CurrentPath: p, RecordedAtUS: nowUS, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
			if err := tx.UpsertWorktree(store.Worktree{
				WorktreeID: r.wt.String(), WorktreeRevision: 1, IsCurrent: true,
				RepositoryID: r.id.String(), Kind: "main", Lifecycle: "active",
				CurrentPath: &p, RecordedAtUS: nowUS, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
		}
		if err := seedScopePurged(tx, repoPurged.String(), "job:wake-purge-1", nowUS); err != nil {
			return err
		}

		rAct, rPurg, wPurg := repoActive.String(), repoPurged.String(), wtPurged.String()
		for _, tc := range cases {
			if tc.taskID != "" {
				tStr := tc.taskID.String()
				if err := seedTaskRow(tx, tc.taskID, "goal-"+tc.name, tc.payload, nowUS); err != nil {
					return err
				}
				switch tc.name {
				case "active_task_ws", "purged_task_ws":
					rid := &rPurg
					if tc.name == "active_task_ws" {
						rid = &rAct
					}
					if err := tx.UpsertWorkstream(store.Workstream{
						RevisionID: model.NewRevisionID().String(), WorkstreamID: model.NewWorkstreamID().String(),
						IsCurrent: true, TaskID: tStr, RepositoryID: rid, Status: "active", PayloadJSON: `{}`,
					}); err != nil {
						return err
					}
				case "purged_task_ep":
					if err := tx.UpsertWorkEpisode(store.WorkEpisode{
						RevisionID: model.NewRevisionID().String(), EpisodeID: model.NewWorkEpisodeID().String(),
						IsCurrent: true, TaskID: tStr, WorkstreamID: model.NewWorkstreamID().String(),
						RepositoryID: &rPurg, LifecycleStatus: "closed", BoundaryStatus: "confirmed",
						SourceWatermark: 1, SemanticWatermark: 1, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
					}, "sess-wake-purged"); err != nil {
						return err
					}
				case "purged_task_binding":
					if err := seedWorkBindingRow(tx, "wb:wake-purged", "wbobj:wake-purged", tStr, rPurg, nowUS); err != nil {
						return err
					}
				}
			}

			var objKind, objID string
			if tc.kind == model.ProposalTargetAtom {
				objKind, objID = "atom", tc.atomID.String()
				scopeKind := "task"
				var taskPtr, wtPtr *string
				if tc.wtOnly {
					scopeKind, wtPtr = "worktree", &wPurg
				} else {
					tStr := tc.taskID.String()
					taskPtr = &tStr
				}
				if err := seedScopedAtomRow(tx, tc.atomID, opsMustRevisionID(t), scopeKind, taskPtr, wtPtr,
					"sub-"+tc.name, "text-"+tc.name, "", nowUS); err != nil {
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
			if err := seedDormantVitality(tx, objKind, objID, 1, 3, nowUS-5_000); err != nil {
				return err
			}
		}
		return nil
	})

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
			Target: target, ExpectedFrontier: env.frontier(), RequestID: opsMustRequestID(t),
		})
		if err != nil {
			t.Fatalf("%s WakeMemory error: %v", tc.name, err)
		}
		if tc.purged {
			if res.Status != ipc.HumanActionUnavailable || res.Reason == nil || *res.Reason != "memory_forgotten" || res.CurrentRevisionRef != nil {
				t.Fatalf("%s must return Unavailable(memory_forgotten) without rev ref, got %+v", tc.name, res)
			}
		} else if res.Status != ipc.HumanActionApplied {
			t.Fatalf("%s expected Applied on active task, got %+v", tc.name, res)
		}
		maintReadTx(t, env.store, func(rx *store.ReadTx) error {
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
		})
	}
}

func TestMaintenancePurgePreviewAndExecuteEnforceSixTableTaskClosureBlockers(t *testing.T) {
	ctx := context.Background()

	globalDepCases := []struct {
		name              string
		repoID            model.RepositoryID
		wtID              model.WorktreeID
		taskID            model.TaskID
		ino               int64
		path              string
		viaScopeMembers   bool
		verifyExecuteDeny bool
	}{
		{
			name:              "work_bindings_task_atom_global_dep_blocker",
			repoID:            "repo:01985000-0000-7000-8000-000000000001",
			taskID:            "task:01985000-0000-7000-8000-000000000101",
			ino:               81,
			path:              "/p6/r1",
			verifyExecuteDeny: true,
		},
		{
			name:            "scope_memberships_task_atom_global_dep_blocker",
			repoID:          "repo:01985000-0000-7000-8000-000000000002",
			wtID:            "wt:01985000-0000-7000-8000-000000000002",
			taskID:          "task:01985000-0000-7000-8000-000000000102",
			ino:             82,
			path:            "/p6/r2",
			viaScopeMembers: true,
		},
	}
	for _, tc := range globalDepCases {
		t.Run(tc.name, func(t *testing.T) {
			env := newOpsTestEnv(t)
			nowUS := env.nowUS()
			tAtomID, tAtomRev := opsMustAtomID(t), opsMustRevisionID(t)
			gAtomID, gAtomRev := opsMustAtomID(t), opsMustRevisionID(t)
			tStr, rStr := tc.taskID.String(), tc.repoID.String()

			maintWriteTx(t, env.store, func(tx *store.Tx) error {
				if err := tx.UpsertRepository(store.Repository{
					RepositoryID: rStr, RepositoryRevision: 1, ObjectFormat: "sha1",
					CommonDirDev: 1, CommonDirIno: tc.ino, CurrentPath: tc.path, RecordedAtUS: nowUS, PayloadJSON: `{}`,
				}); err != nil {
					return err
				}
				taskPayload := `{}`
				if tc.viaScopeMembers {
					if err := tx.UpsertWorktree(store.Worktree{
						WorktreeID: tc.wtID.String(), WorktreeRevision: 1, IsCurrent: true,
						RepositoryID: rStr, Kind: "main", Lifecycle: "active",
						CurrentPath: opsPtr(tc.path), RecordedAtUS: nowUS, PayloadJSON: `{}`,
					}); err != nil {
						return err
					}
					taskPayload = fmt.Sprintf(`{"scope_memberships":[{"worktree_instance_ids":[%q]}]}`, tc.wtID.String())
				}
				if err := seedTaskRow(tx, tc.taskID, tc.name, taskPayload, nowUS); err != nil {
					return err
				}
				if !tc.viaScopeMembers {
					if err := seedWorkBindingRow(tx, "wb:p6-1", "wbobj:p6-1", tStr, rStr, nowUS); err != nil {
						return err
					}
				}
				if err := seedScopedAtomRow(tx, tAtomID, tAtomRev, "task", &tStr, nil, "sub", "task support atom", "", nowUS); err != nil {
					return err
				}
				return seedScopedAtomRow(tx, gAtomID, gAtomRev, "global", nil, nil, "glob", "global atom backed by task atom",
					fmt.Sprintf(`{"supports_revision_refs":[%q]}`, tAtomRev.String()), nowUS)
			})

			prev, err := env.svc.PurgePreview(ctx, tc.repoID, 1)
			if err != nil || prev.PermitsPending || prev.Preview == nil ||
				prev.Preview.RepositoryDerivedGlobalDependencyCount < 1 ||
				!slices.Contains(prev.Preview.Blockers, BlockerRepoDerivedGlobalDep) {
				t.Fatalf("expected BlockerRepoDerivedGlobalDep, got (%+v, %v)", prev, err)
			}
			if tc.verifyExecuteDeny {
				if prev.Preview.AffectedAtomCount < 1 {
					t.Fatalf("expected AffectedAtomCount >= 1, got %+v", prev.Preview)
				}
				mustPurgeRepo(t, env.svc, tc.repoID, 1, prev.Preview.DeletionGeneration, prev.Frontier, ipc.HumanActionUnavailable)
				maintReadTx(t, env.store, func(rx *store.ReadTx) error {
					if _, err := rx.GetCurrentAtom(tAtomID.String()); err != nil {
						t.Fatalf("task-scoped support atom was deleted despite blocker: %v", err)
					}
					return nil
				})
			}
		})
	}

	for _, mode := range []string{"work_bindings", "scope_memberships", "other_already_purged"} {
		t.Run("cross_scope_"+mode, func(t *testing.T) {
			env := newOpsTestEnv(t)
			nowUS := env.nowUS()
			repo1 := model.RepositoryID("repo:01985000-0000-7000-8000-000000000011")
			repo2 := model.RepositoryID("repo:01985000-0000-7000-8000-000000000012")
			taskShared := model.TaskID("task:01985000-0000-7000-8000-000000000201")
			r1Str, r2Str, tStr := repo1.String(), repo2.String(), taskShared.String()

			maintWriteTx(t, env.store, func(tx *store.Tx) error {
				for i, rid := range []model.RepositoryID{repo1, repo2} {
					if err := tx.UpsertRepository(store.Repository{
						RepositoryID: rid.String(), RepositoryRevision: 1, ObjectFormat: "sha1",
						CommonDirDev: 1, CommonDirIno: int64(90 + i), CurrentPath: fmt.Sprintf("/cross/%d", i),
						RecordedAtUS: nowUS, PayloadJSON: `{}`,
					}); err != nil {
						return err
					}
				}
				payload := `{}`
				if mode == "scope_memberships" {
					payload = fmt.Sprintf(`{"scope_memberships":[{"repository_instance_id":%q},{"repository_instance_id":%q}]}`, r1Str, r2Str)
				}
				if err := seedTaskRow(tx, taskShared, "cross-"+mode, payload, nowUS); err != nil {
					return err
				}
				if mode != "scope_memberships" {
					if err := seedWorkBindingRow(tx, "wb:cross-1", "wbobj:cross-1", tStr, r1Str, nowUS); err != nil {
						return err
					}
					if err := seedWorkBindingRow(tx, "wb:cross-2", "wbobj:cross-2", tStr, r2Str, nowUS); err != nil {
						return err
					}
					if mode == "other_already_purged" {
						return seedScopePurged(tx, r2Str, "job:cross-purge-r2", nowUS)
					}
				}
				return nil
			})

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
