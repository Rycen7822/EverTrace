package governance

import (
	"context"
	"fmt"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

func TestReviewInboxAndProposalReviewEnforceTaskClosureAccess(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	nowUS := env.clock.Add(100)
	obs := revTestObs(0x91)

	const (
		repoActive   = model.RepositoryID("repo:01981000-0000-7000-8000-000000000001")
		repoDisabled = model.RepositoryID("repo:01981000-0000-7000-8000-000000000002")
		repoRevoked  = model.RepositoryID("repo:01981000-0000-7000-8000-000000000003")
		repoPurged   = model.RepositoryID("repo:01981000-0000-7000-8000-000000000004")

		wtActive   = model.WorktreeID("wt:01981000-0000-7000-8000-000000000001")
		wtDisabled = model.WorktreeID("wt:01981000-0000-7000-8000-000000000002")
		wtRevoked  = model.WorktreeID("wt:01981000-0000-7000-8000-000000000003")
		wtPurged   = model.WorktreeID("wt:01981000-0000-7000-8000-000000000004")
	)

	type taskSpec struct {
		name    string
		taskID  model.TaskID
		blocked bool
	}
	specs := []taskSpec{
		{"active_ws", "task:01981000-0000-7000-8000-000000000101", false},
		{"workstream_revoked", "task:01981000-0000-7000-8000-000000000102", true},
		{"episode_disabled", "task:01981000-0000-7000-8000-000000000103", true},
		{"attempt_wt_revoked", "task:01981000-0000-7000-8000-000000000104", true},
		{"binding_wt_disabled", "task:01981000-0000-7000-8000-000000000105", true},
		{"payload_membership_purged", "task:01981000-0000-7000-8000-000000000106", true},
		{"payload_wt_disabled", "task:01981000-0000-7000-8000-000000000107", true},
	}

	type seededProposal struct {
		spec    taskSpec
		pendID  model.RevisionProposalID
		pendRev model.RevisionID
		autoID  model.RevisionProposalID
		depID   model.RevisionProposalID
		depRev  model.RevisionID
	}
	seeded := make([]seededProposal, len(specs))

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		repos := []struct {
			id       model.RepositoryID
			wt       model.WorktreeID
			disabled bool
			revoked  bool
			ino      int64
		}{
			{repoActive, wtActive, false, false, 11},
			{repoDisabled, wtDisabled, true, false, 12},
			{repoRevoked, wtRevoked, false, true, 13},
			{repoPurged, wtPurged, false, false, 14},
		}
		for i, r := range repos {
			if err := tx.UpsertRepository(store.Repository{
				RepositoryID: r.id.String(), RepositoryRevision: 1, ObjectFormat: "sha1",
				CommonDirDev: 1, CommonDirIno: r.ino, CurrentPath: fmt.Sprintf("/gov/r-%d", i+1),
				UserDisabled: r.disabled, TrustRevoked: r.revoked, RecordedAtUS: nowUS, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
			p := fmt.Sprintf("/gov/r-%d", i+1)
			if err := tx.UpsertWorktree(store.Worktree{
				WorktreeID: r.wt.String(), WorktreeRevision: 1, IsCurrent: true,
				RepositoryID: r.id.String(), Kind: "main", Lifecycle: "active",
				CurrentPath: &p, RecordedAtUS: nowUS, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
		}
		stmt, _, err := tx.Conn().Prepare(`
			INSERT INTO scope_purges (
				repository_id, repository_revision, stage, confirmation_frontier,
				deletion_generation, next_ordinal, purge_job_id, recorded_at_us, updated_seq, payload_json
			) VALUES (?, 1, 'purged', 1, 1, 0, 'job:gov-purge-1', ?, 10, '{}')
		`)
		if err != nil {
			return err
		}
		stmt.BindText(1, repoPurged.String())
		stmt.BindInt64(2, nowUS)
		if err := stmt.Exec(); err != nil {
			stmt.Close()
			return err
		}
		stmt.Close()

		for i, sp := range specs {
			payload := `{}`
			switch sp.name {
			case "payload_membership_purged":
				payload = fmt.Sprintf(`{"scope_memberships":[{"repository_instance_id":%q}]}`, repoPurged.String())
			case "payload_wt_disabled":
				payload = fmt.Sprintf(`{"scope_memberships":[{"worktree_instance_ids":[%q]}]}`, wtDisabled.String())
			}
			if err := tx.UpsertTask(store.Task{
				RevisionID: model.NewRevisionID().String(), TaskID: sp.taskID.String(), IsCurrent: true,
				Lifecycle: "active", CanonicalGoal: "goal-" + sp.name, CreatedAtUS: nowUS,
				OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: payload,
			}); err != nil {
				return err
			}

			rAct := repoActive.String()
			rRev := repoRevoked.String()
			rDis := repoDisabled.String()
			wRev := wtRevoked.String()
			wDis := wtDisabled.String()
			tStr := sp.taskID.String()

			switch sp.name {
			case "active_ws":
				if err := tx.UpsertWorkstream(store.Workstream{
					RevisionID: model.NewRevisionID().String(), WorkstreamID: model.NewWorkstreamID().String(),
					IsCurrent: true, TaskID: tStr, RepositoryID: &rAct, Status: "active", PayloadJSON: `{}`,
				}); err != nil {
					return err
				}
			case "workstream_revoked":
				if err := tx.UpsertWorkstream(store.Workstream{
					RevisionID: model.NewRevisionID().String(), WorkstreamID: model.NewWorkstreamID().String(),
					IsCurrent: true, TaskID: tStr, RepositoryID: &rRev, Status: "active", PayloadJSON: `{}`,
				}); err != nil {
					return err
				}
			case "episode_disabled":
				if err := tx.UpsertWorkEpisode(store.WorkEpisode{
					RevisionID: model.NewRevisionID().String(), EpisodeID: model.NewWorkEpisodeID().String(),
					IsCurrent: true, TaskID: tStr, WorkstreamID: model.NewWorkstreamID().String(),
					RepositoryID: &rDis, LifecycleStatus: "closed", BoundaryStatus: "confirmed",
					SourceWatermark: 5, SemanticWatermark: 5, OccurredAtUS: nowUS, IngestedAtUS: nowUS,
					PayloadJSON: `{}`,
				}, "sess-ep-dis"); err != nil {
					return err
				}
			case "attempt_wt_revoked":
				if err := tx.UpsertWorkAttempt(store.WorkAttempt{
					RevisionID: model.NewRevisionID().String(), AttemptID: "att:" + model.NewRevisionID().String(),
					IsCurrent: true, TaskID: tStr, WorkstreamID: model.NewWorkstreamID().String(),
					WorktreeID: &wRev, LifecycleStatus: "failed", PayloadJSON: `{}`,
				}); err != nil {
					return err
				}
			case "binding_wt_disabled":
				if err := tx.UpsertWorkBinding(store.WorkBinding{
					RecordID: "wb:gov-5", RecordKind: "work_binding", ObjectID: "wbobj:gov-5",
					RevisionID: model.NewRevisionID().String(), Generation: 1, IsCurrent: true,
					PrimaryTaskID: &tStr, WorktreeID: &wDis, ResolutionState: "resolved",
					RecordedAtUS: nowUS, PayloadJSON: `{}`,
				}); err != nil {
					return err
				}
			}

			sc := model.TaskScope(sp.taskID)
			// Base task-scoped atom for deprecate proposal coverage.
			baseAtom := revTestUserWebAtom(
				t, model.AtomKindFact, model.EpistemicSupported, sc, "sub-"+sp.name, "is", "base-"+sp.name, nil, nil,
			)
			if err := revUpsertAtomModel(tx, baseAtom, nil); err != nil {
				return err
			}

			// Pending create proposal (task-scoped: repository_id=NULL, worktree_id=NULL, task_id=T).
			pendDraft := env.atomDraft(model.AtomKindFact, sc, "pend-"+sp.name, "is", "body-"+sp.name, obs)
			pendID := model.NewRevisionProposalID()
			pendRev := model.NewRevisionID()
			pendProp := model.RevisionProposal{
				ProposalID: pendID, ProposalRevisionID: pendRev,
				TargetKind: model.ProposalTargetAtom, Operation: model.ProposalOpCreate,
				Status: model.ProposalStatusPending, Eligibility: model.EligibilityManualRequired,
				CreatedBy: model.ProposalCreatedByAgent, CreatedAtUS: nowUS + int64(i),
				EvidenceRefs:     codec.NonNilSlice[string]{obs.String()},
				SourceCohortRefs: codec.NonNilSlice[string]{obs.String()},
				Payload: model.ProposalPayload{
					Kind: model.ProposalTargetAtom,
					Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &pendDraft},
				},
			}
			if err := revUpsertProposalModel(tx, pendProp, true, nowUS+int64(i)); err != nil {
				return err
			}

			// Pending deprecate proposal targeting the task-scoped atom (no Draft; task_id via base).
			depID := model.NewRevisionProposalID()
			depRev := model.NewRevisionID()
			baseRev := baseAtom.RevisionID
			targetID := model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: baseAtom.AtomID}
			depProp := model.RevisionProposal{
				ProposalID: depID, ProposalRevisionID: depRev,
				TargetKind: model.ProposalTargetAtom, TargetID: &targetID, BaseRevisionID: &baseRev,
				Operation: model.ProposalOpDeprecate,
				Status:    model.ProposalStatusPending, Eligibility: model.EligibilityManualRequired,
				CreatedBy: model.ProposalCreatedByAgent, CreatedAtUS: nowUS + int64(i) + 100,
				EvidenceRefs:     codec.NonNilSlice[string]{obs.String()},
				SourceCohortRefs: codec.NonNilSlice[string]{obs.String()},
				Payload: model.ProposalPayload{
					Kind: model.ProposalTargetAtom,
					Atom: &model.AtomProposalPayload{Operation: model.ProposalOpDeprecate, Reason: "stale"},
				},
			}
			// Upsert with NULL DB scope columns to prove BaseRevisionID + task closure still gates it.
			rawDep, err := codec.MarshalCanonical(depProp)
			if err != nil {
				return err
			}
			baseRevStr := baseRev.String()
			targetStr := baseAtom.AtomID.String()
			if err := tx.UpsertProposal(store.Proposal{
				ProposalRevisionID: depRev.String(), ProposalID: depID.String(), IsCurrent: true,
				TargetKind: "atom", TargetID: &targetStr, BaseRevisionID: &baseRevStr,
				Operation: "deprecate", Status: "pending", CreatedBy: "agent",
				CreatedAtUS: nowUS + int64(i) + 100, OccurredAtUS: nowUS + int64(i) + 100,
				IngestedAtUS: nowUS + int64(i) + 100, PayloadJSON: string(rawDep),
			}); err != nil {
				return err
			}

			// Automatic-accepted task-scoped proposal.
			autoDraft := env.atomDraft(model.AtomKindFact, sc, "auto-"+sp.name, "is", "auto-body-"+sp.name, obs)
			autoID := model.NewRevisionProposalID()
			autoRev := model.NewRevisionID()
			autoProp := model.RevisionProposal{
				ProposalID: autoID, ProposalRevisionID: autoRev,
				TargetKind: model.ProposalTargetAtom, Operation: model.ProposalOpCreate,
				Status: model.ProposalStatusAccepted, Eligibility: model.EligibilityAutoEligibleFull,
				CreatedBy: model.ProposalCreatedBySystem, CreatedAtUS: nowUS + int64(i) + 200,
				EvidenceRefs:     codec.NonNilSlice[string]{obs.String()},
				SourceCohortRefs: codec.NonNilSlice[string]{obs.String()},
				Payload: model.ProposalPayload{
					Kind: model.ProposalTargetAtom,
					Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &autoDraft},
				},
				Acceptance: &model.ProposalAcceptance{
					ReviewerIdentity:           "deep_dream",
					AcceptanceEventRef:         "auto:" + autoRev.String(),
					AcceptedAtUS:               nowUS + int64(i) + 200,
					ReviewedProposalRevisionID: autoRev,
					AuthorityBasis: model.ProposalAcceptanceAuthority{
						Kind: model.AcceptanceAuthorityDeepDreamDescriptive,
					},
					AcceptedTarget: model.AcceptedProposalTarget{
						Kind:           model.AcceptedTargetAtom,
						AtomID:         baseAtom.AtomID,
						AtomRevisionID: baseAtom.RevisionID,
					},
				},
			}
			if err := revUpsertProposalModel(tx, autoProp, true, nowUS+int64(i)+200); err != nil {
				return err
			}

			seeded[i] = seededProposal{
				spec: sp, pendID: pendID, pendRev: pendRev, autoID: autoID, depID: depID, depRev: depRev,
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed governance task closure fixtures: %v", err)
	}

	// 1. ReadInbox(pending): must return ONLY active_ws pend + active_ws dep (2 items).
	pendPage, err := env.svc.ReadInbox(ctx, InboxQuery{Automatic: false, Limit: 64})
	if err != nil {
		t.Fatalf("ReadInbox(pending): %v", err)
	}
	if len(pendPage.Items) != 2 {
		t.Fatalf("ReadInbox(pending) expected 2 active items, got %d: %+v", len(pendPage.Items), pendPage.Items)
	}
	for _, it := range pendPage.Items {
		pid := it.Proposal.ProposalID
		if pid != seeded[0].pendID && pid != seeded[0].depID {
			t.Fatalf("ReadInbox(pending) leaked blocked task proposal %s", pid)
		}
	}

	// 2. ReadInbox(automatic): must return ONLY active_ws auto (1 item).
	autoPage, err := env.svc.ReadInbox(ctx, InboxQuery{Automatic: true, Limit: 64})
	if err != nil {
		t.Fatalf("ReadInbox(automatic): %v", err)
	}
	if len(autoPage.Items) != 1 || autoPage.Items[0].Proposal.ProposalID != seeded[0].autoID {
		t.Fatalf("ReadInbox(automatic) expected only active_ws auto proposal, got %+v", autoPage.Items)
	}

	// 3. ReadProposalReview: active succeeds; EVERY blocked task proposal (create & deprecate) is AccessDenied!
	for _, s := range seeded {
		viewPend, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
			ProposalID: s.pendID, ExpectedRevisionID: s.pendRev,
		})
		if err != nil {
			t.Fatalf("ReadProposalReview(%s pend): %v", s.spec.name, err)
		}
		if viewPend.AccessDenied != s.spec.blocked {
			t.Fatalf("%s pend AccessDenied=%v want %v", s.spec.name, viewPend.AccessDenied, s.spec.blocked)
		}

		viewDep, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
			ProposalID: s.depID, ExpectedRevisionID: s.depRev,
		})
		if err != nil {
			t.Fatalf("ReadProposalReview(%s dep): %v", s.spec.name, err)
		}
		if viewDep.AccessDenied != s.spec.blocked {
			t.Fatalf("%s dep AccessDenied=%v want %v", s.spec.name, viewDep.AccessDenied, s.spec.blocked)
		}
	}
}

func TestReviewServiceScopeAccessNilCheckerEnforcesTaskAndWorktreeClosure(t *testing.T) {
	// Production daemon constructs ReviewService with s.access == nil.
	env := newRevTestEnv(t)
	if env.svc.access != nil {
		t.Fatalf("expected nil access checker in production-like test env")
	}
	ctx := context.Background()
	nowUS := env.clock.Add(200)

	const (
		repoActive   = model.RepositoryID("repo:01981000-0000-7000-8000-000000000201")
		repoDisabled = model.RepositoryID("repo:01981000-0000-7000-8000-000000000202")
		repoRevoked  = model.RepositoryID("repo:01981000-0000-7000-8000-000000000203")
		repoPurged   = model.RepositoryID("repo:01981000-0000-7000-8000-000000000204")

		wtActive   = model.WorktreeID("wt:01981000-0000-7000-8000-000000000201")
		wtDisabled = model.WorktreeID("wt:01981000-0000-7000-8000-000000000202")
		wtRevoked  = model.WorktreeID("wt:01981000-0000-7000-8000-000000000203")
		wtPurged   = model.WorktreeID("wt:01981000-0000-7000-8000-000000000204")
	)

	type taskCase struct {
		name    string
		taskID  model.TaskID
		blocked bool
		atom    model.Atom
	}
	cases := []taskCase{
		{name: "active_ws", taskID: "task:01981000-0000-7000-8000-000000000301", blocked: false},
		{name: "ws_disabled", taskID: "task:01981000-0000-7000-8000-000000000302", blocked: true},
		{name: "episode_revoked", taskID: "task:01981000-0000-7000-8000-000000000303", blocked: true},
		{name: "attempt_wt_disabled", taskID: "task:01981000-0000-7000-8000-000000000304", blocked: true},
		{name: "binding_revoked", taskID: "task:01981000-0000-7000-8000-000000000305", blocked: true},
		{name: "payload_purged", taskID: "task:01981000-0000-7000-8000-000000000306", blocked: true},
	}

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		repos := []struct {
			id       model.RepositoryID
			wt       model.WorktreeID
			disabled bool
			revoked  bool
			ino      int64
		}{
			{repoActive, wtActive, false, false, 21},
			{repoDisabled, wtDisabled, true, false, 22},
			{repoRevoked, wtRevoked, false, true, 23},
			{repoPurged, wtPurged, false, false, 24},
		}
		for i, r := range repos {
			if err := tx.UpsertRepository(store.Repository{
				RepositoryID: r.id.String(), RepositoryRevision: 1, ObjectFormat: "sha1",
				CommonDirDev: 1, CommonDirIno: r.ino, CurrentPath: fmt.Sprintf("/gov/r3-%d", i+1),
				UserDisabled: r.disabled, TrustRevoked: r.revoked, RecordedAtUS: nowUS, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
			p := fmt.Sprintf("/gov/r3-%d", i+1)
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
			) VALUES (?, 1, 'purged', 1, 1, 0, 'job:gov-purge-r3', ?, 10, '{}')
		`, repoPurged.String(), nowUS); err != nil {
			return err
		}

		rAct := repoActive.String()
		rDis := repoDisabled.String()
		rRev := repoRevoked.String()
		wDis := wtDisabled.String()
		for i := range cases {
			tc := &cases[i]
			payload := `{}`
			if tc.name == "payload_purged" {
				payload = fmt.Sprintf(`{"scope_memberships":[{"repository_instance_id":%q}]}`, repoPurged.String())
			}
			if err := tx.UpsertTask(store.Task{
				RevisionID: model.NewRevisionID().String(), TaskID: tc.taskID.String(), IsCurrent: true,
				Lifecycle: "active", CanonicalGoal: "goal-" + tc.name, CreatedAtUS: nowUS,
				OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: payload,
			}); err != nil {
				return err
			}
			tStr := tc.taskID.String()
			switch tc.name {
			case "active_ws":
				if err := tx.UpsertWorkstream(store.Workstream{
					RevisionID: model.NewRevisionID().String(), WorkstreamID: model.NewWorkstreamID().String(),
					IsCurrent: true, TaskID: tStr, RepositoryID: &rAct, Status: "active", PayloadJSON: `{}`,
				}); err != nil {
					return err
				}
			case "ws_disabled":
				if err := tx.UpsertWorkstream(store.Workstream{
					RevisionID: model.NewRevisionID().String(), WorkstreamID: model.NewWorkstreamID().String(),
					IsCurrent: true, TaskID: tStr, RepositoryID: &rDis, Status: "active", PayloadJSON: `{}`,
				}); err != nil {
					return err
				}
			case "episode_revoked":
				if err := tx.UpsertWorkEpisode(store.WorkEpisode{
					RevisionID: model.NewRevisionID().String(), EpisodeID: model.NewWorkEpisodeID().String(),
					IsCurrent: true, TaskID: tStr, WorkstreamID: model.NewWorkstreamID().String(),
					RepositoryID: &rRev, LifecycleStatus: "closed", BoundaryStatus: "confirmed",
					SourceWatermark: 5, SemanticWatermark: 5, OccurredAtUS: nowUS, IngestedAtUS: nowUS,
					PayloadJSON: `{}`,
				}, "sess-r3-rev"); err != nil {
					return err
				}
			case "attempt_wt_disabled":
				if err := tx.UpsertWorkAttempt(store.WorkAttempt{
					RevisionID: model.NewRevisionID().String(), AttemptID: "att:" + model.NewRevisionID().String(),
					IsCurrent: true, TaskID: tStr, WorkstreamID: model.NewWorkstreamID().String(),
					WorktreeID: &wDis, LifecycleStatus: "failed", PayloadJSON: `{}`,
				}); err != nil {
					return err
				}
			case "binding_revoked":
				if err := tx.UpsertWorkBinding(store.WorkBinding{
					RecordID: "wb:r3-rev", RecordKind: "work_binding", ObjectID: "wbobj:r3-rev",
					RevisionID: model.NewRevisionID().String(), Generation: 1, IsCurrent: true,
					PrimaryTaskID: &tStr, RepositoryID: &rRev, ResolutionState: "resolved",
					RecordedAtUS: nowUS, PayloadJSON: `{}`,
				}); err != nil {
					return err
				}
			}

			tc.atom = revTestUserWebAtom(
				t, model.AtomKindFact, model.EpistemicSupported, model.TaskScope(tc.taskID),
				"sub-"+tc.name, "is", "original-"+tc.name, nil, nil,
			)
			if err := revUpsertAtomModel(tx, tc.atom, nil); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed nil-access fixtures: %v", err)
	}

	// Verify ScopeWorktree without RepositoryID resolves via worktrees table when s.access == nil.
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		wtChecks := []struct {
			wt      model.WorktreeID
			allowed bool
		}{
			{wtActive, true},
			{wtDisabled, false},
			{wtRevoked, false},
			{wtPurged, false},
		}
		for _, wc := range wtChecks {
			ok, err := env.svc.revCanAccessScope(ctx, rx, model.Scope{Kind: model.ScopeWorktree, WorktreeID: wc.wt})
			if err != nil {
				return err
			}
			if ok != wc.allowed {
				t.Fatalf("revCanAccessScope(WorktreeID=%s) = %v, want %v", wc.wt, ok, wc.allowed)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("worktree scope check tx: %v", err)
	}

	for _, tc := range cases {
		taskScope := model.TaskScope(tc.taskID)
		tid := tc.taskID

		// 1. ReadCreationScope(TaskScope)
		chk, err := env.svc.ReadCreationScope(ctx, taskScope)
		if err != nil {
			t.Fatalf("%s ReadCreationScope: %v", tc.name, err)
		}
		if chk.Available == tc.blocked {
			t.Fatalf("%s ReadCreationScope Available=%v reason=%s want %v",
				tc.name, chk.Available, chk.Reason, !tc.blocked)
		}

		// 2. CreateAtom(TaskScope)
		createRes, err := env.svc.CreateAtom(ctx, CreateAtomReq{
			RequestID: model.NewRequestID(),
			Scope:     taskScope,
			Kind:      HumanCreateClaim,
			Content:   model.WebAtomEdit{Subject: "s", Predicate: "p", Text: "create-" + tc.name},
		})
		if err != nil {
			t.Fatalf("%s CreateAtom: %v", tc.name, err)
		}
		wantCreate := ReviewStatusApplied
		if tc.blocked {
			wantCreate = ReviewStatusConflict
		}
		if createRes.Status != wantCreate {
			t.Fatalf("%s CreateAtom status=%s reason=%s want %s",
				tc.name, createRes.Status, createRes.Reason, wantCreate)
		}

		// 3. CorrectAtom(task-scoped atom)
		corrRes, err := env.svc.CorrectAtom(ctx, CorrectAtomReq{
			RequestID:      model.NewRequestID(),
			AtomID:         tc.atom.AtomID,
			BaseRevisionID: tc.atom.RevisionID,
			Content:        model.WebAtomEdit{Subject: "sub-" + tc.name, Predicate: "is", Text: "fixed-" + tc.name},
		})
		if err != nil {
			t.Fatalf("%s CorrectAtom: %v", tc.name, err)
		}
		wantCorr := ReviewStatusApplied
		if tc.blocked {
			wantCorr = ReviewStatusConflict
		}
		if corrRes.Status != wantCorr {
			t.Fatalf("%s CorrectAtom status=%s reason=%s want %s",
				tc.name, corrRes.Status, corrRes.Reason, wantCorr)
		}

		// 4. MCPAdd(TaskID, RepositoryID=nil)
		addOut, err := env.svc.MCPAdd(ctx, MCPAddRequest{
			RequestID: model.NewRequestID(),
			TaskID:    &tid,
			Input:     "Remember: task rule for " + tc.name,
		})
		if err != nil {
			t.Fatalf("%s MCPAdd: %v", tc.name, err)
		}
		if tc.blocked && addOut.Status == "ok" {
			t.Fatalf("%s MCPAdd must fail closed on blocked task, got %+v", tc.name, addOut)
		}
		if !tc.blocked && addOut.Status != "ok" {
			t.Fatalf("%s MCPAdd expected ok on active task, got %+v", tc.name, addOut)
		}

		// 5. MCPOrganize(TaskID, RepositoryID=nil, deprecate task atom)
		expRev := tc.atom.RevisionID.String()
		orgInput, err := codec.MarshalCanonical(MCPOrganizeInput{
			V:                1,
			Op:               "deprecate",
			Target:           tc.atom.AtomID.String(),
			ExpectedRevision: &expRev,
			Patch:            map[string]any{},
			Reason:           "cleanup",
		})
		if err != nil {
			t.Fatalf("%s marshal organize input: %v", tc.name, err)
		}
		orgOut, err := env.svc.MCPOrganize(ctx, MCPOrganizeRequest{
			RequestID: model.NewRequestID(),
			TaskID:    &tid,
			Input:     string(orgInput),
			Refs:      []string{tc.atom.SourceObservationRefs[0].String()},
		})
		if err != nil {
			t.Fatalf("%s MCPOrganize: %v", tc.name, err)
		}
		if tc.blocked && orgOut.Status != "untrusted" {
			t.Fatalf("%s MCPOrganize must fail closed with untrusted on blocked task, got %+v", tc.name, orgOut)
		}
		if !tc.blocked && orgOut.Status != "ok" {
			t.Fatalf("%s MCPOrganize expected ok on active task, got %+v", tc.name, orgOut)
		}
	}

	// 6. MCPAdd with active RepositoryID + blocked TaskID or blocked WorktreeID must also fail closed.
	rAct := repoActive
	blockedTid := cases[1].taskID
	blockedWt := wtDisabled
	if out, err := env.svc.MCPAdd(ctx, MCPAddRequest{
		RequestID:    model.NewRequestID(),
		RepositoryID: &rAct,
		TaskID:       &blockedTid,
		Input:        "Remember: active repo with blocked task must fail.",
	}); err != nil || out.Status == "ok" {
		t.Fatalf("MCPAdd(activeRepo + blockedTask) must fail closed, got out=%+v err=%v", out, err)
	}
	if out, err := env.svc.MCPAdd(ctx, MCPAddRequest{
		RequestID:    model.NewRequestID(),
		RepositoryID: &rAct,
		WorktreeID:   &blockedWt,
		Input:        "Remember: active repo with blocked worktree must fail.",
	}); err != nil || out.Status == "ok" {
		t.Fatalf("MCPAdd(activeRepo + blockedWorktree) must fail closed, got out=%+v err=%v", out, err)
	}
}
