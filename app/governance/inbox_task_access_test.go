package governance

import (
	"context"
	"fmt"
	"testing"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/store"
)

type closureTaskSpec struct {
	name    string
	taskID  model.TaskID
	blocked bool
	wire    string // "ws_active"|"ws_revoked"|"ws_disabled"|"ep_disabled"|"ep_revoked"|"bind_wt_dis"|"bind_rev"|"payload_purged"|"payload_wt_dis"
	atom    model.Atom
}

type closureFixture struct {
	repoActive, repoDisabled, repoRevoked, repoPurged model.RepositoryID
	wtActive, wtDisabled, wtRevoked, wtPurged         model.WorktreeID
}

func seedClosureFixture(t *testing.T, env *revTestEnv, baseIno int64, specs []closureTaskSpec) closureFixture {
	t.Helper()
	ctx := context.Background()
	nowUS := env.clock.Add(100)
	f := closureFixture{
		repoActive: model.NewRepositoryID(), repoDisabled: model.NewRepositoryID(),
		repoRevoked: model.NewRepositoryID(), repoPurged: model.NewRepositoryID(),
		wtActive: model.NewWorktreeID(), wtDisabled: model.NewWorktreeID(),
		wtRevoked: model.NewWorktreeID(), wtPurged: model.NewWorktreeID(),
	}
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		for i, r := range []struct {
			id                model.RepositoryID
			wt                model.WorktreeID
			disabled, revoked bool
		}{
			{f.repoActive, f.wtActive, false, false},
			{f.repoDisabled, f.wtDisabled, true, false},
			{f.repoRevoked, f.wtRevoked, false, true},
			{f.repoPurged, f.wtPurged, false, false},
		} {
			p := fmt.Sprintf("/gov/r-%d-%d", baseIno, i+1)
			if err := tx.UpsertRepository(store.Repository{
				RepositoryID: r.id.String(), RepositoryRevision: 1, ObjectFormat: "sha1",
				CommonDirDev: 1, CommonDirIno: baseIno + int64(i), CurrentPath: p,
				UserDisabled: r.disabled, TrustRevoked: r.revoked, RecordedAtUS: nowUS, PayloadJSON: `{}`,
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
		if err := opsExecSQL(tx.Conn(), `
			INSERT INTO scope_purges (
				repository_id, repository_revision, stage, confirmation_frontier,
				deletion_generation, next_ordinal, purge_job_id, recorded_at_us, updated_seq, payload_json
			) VALUES (?, 1, 'purged', 1, 1, 0, ?, ?, 10, '{}')
		`, f.repoPurged.String(), model.NewJobID().String(), nowUS); err != nil {
			return err
		}

		rAct, rDis, rRev, wDis := f.repoActive.String(), f.repoDisabled.String(), f.repoRevoked.String(), f.wtDisabled.String()
		for i := range specs {
			sp := &specs[i]
			payload := `{}`
			switch sp.wire {
			case "payload_purged":
				payload = fmt.Sprintf(`{"scope_memberships":[{"repository_instance_id":%q}]}`, f.repoPurged.String())
			case "payload_wt_dis":
				payload = fmt.Sprintf(`{"scope_memberships":[{"worktree_instance_ids":[%q]}]}`, wDis)
			}
			if err := tx.UpsertTask(store.Task{
				RevisionID: model.NewRevisionID().String(), TaskID: sp.taskID.String(), IsCurrent: true,
				Lifecycle: "active", CanonicalGoal: "goal-" + sp.name, CreatedAtUS: nowUS,
				OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: payload,
			}); err != nil {
				return err
			}
			tStr := sp.taskID.String()
			var err error
			switch sp.wire {
			case "ws_active", "ws_revoked", "ws_disabled":
				repoPtr := &rAct
				if sp.wire == "ws_revoked" {
					repoPtr = &rRev
				} else if sp.wire == "ws_disabled" {
					repoPtr = &rDis
				}
				err = tx.UpsertWorkstream(store.Workstream{
					RevisionID: model.NewRevisionID().String(), WorkstreamID: model.NewWorkstreamID().String(),
					IsCurrent: true, TaskID: tStr, RepositoryID: repoPtr, Status: "active", PayloadJSON: `{}`,
				})
			case "ep_disabled", "ep_revoked":
				repoPtr, sess := &rDis, "sess-ep-dis"
				if sp.wire == "ep_revoked" {
					repoPtr, sess = &rRev, "sess-ep-rev"
				}
				err = tx.UpsertWorkEpisode(store.WorkEpisode{
					RevisionID: model.NewRevisionID().String(), EpisodeID: model.NewWorkEpisodeID().String(),
					IsCurrent: true, TaskID: tStr, WorkstreamID: model.NewWorkstreamID().String(),
					RepositoryID: repoPtr, LifecycleStatus: "closed", BoundaryStatus: "confirmed",
					SourceWatermark: 5, SemanticWatermark: 5, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
				}, sess)
			case "bind_wt_dis":
				err = tx.UpsertWorkBinding(store.WorkBinding{
					RecordID: "wb:gov-wt", RecordKind: "work_binding", ObjectID: "wbobj:gov-wt",
					RevisionID: model.NewRevisionID().String(), Generation: 1, IsCurrent: true,
					PrimaryTaskID: &tStr, WorktreeID: &wDis, ResolutionState: "resolved", RecordedAtUS: nowUS, PayloadJSON: `{}`,
				})
			case "bind_rev":
				err = tx.UpsertWorkBinding(store.WorkBinding{
					RecordID: "wb:gov-rev", RecordKind: "work_binding", ObjectID: "wbobj:gov-rev",
					RevisionID: model.NewRevisionID().String(), Generation: 1, IsCurrent: true,
					PrimaryTaskID: &tStr, RepositoryID: &rRev, ResolutionState: "resolved", RecordedAtUS: nowUS, PayloadJSON: `{}`,
				})
			}
			if err != nil {
				return err
			}
			sp.atom = revTestUserWebAtom(
				t, model.AtomKindFact, model.EpistemicSupported, model.TaskScope(sp.taskID),
				"sub-"+sp.name, "is", "base-"+sp.name, nil, nil,
			)
			if err := revUpsertAtomModel(tx, sp.atom, nil); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seedClosureFixture: %v", err)
	}
	return f
}

func TestReviewInboxAndProposalReviewEnforceTaskClosureAccess(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	obs := revTestObs(0x91)

	specs := []closureTaskSpec{
		{name: "active_ws", taskID: model.NewTaskID(), blocked: false, wire: "ws_active"},
		{name: "workstream_revoked", taskID: model.NewTaskID(), blocked: true, wire: "ws_revoked"},
		{name: "episode_disabled", taskID: model.NewTaskID(), blocked: true, wire: "ep_disabled"},
		{name: "binding_wt_disabled", taskID: model.NewTaskID(), blocked: true, wire: "bind_wt_dis"},
		{name: "payload_membership_purged", taskID: model.NewTaskID(), blocked: true, wire: "payload_purged"},
		{name: "payload_wt_disabled", taskID: model.NewTaskID(), blocked: true, wire: "payload_wt_dis"},
	}
	seedClosureFixture(t, env, 11, specs)

	type seededProposal struct {
		spec    closureTaskSpec
		pendID  model.RevisionProposalID
		pendRev model.RevisionID
		autoID  model.RevisionProposalID
		depID   model.RevisionProposalID
		depRev  model.RevisionID
	}
	seeded := make([]seededProposal, len(specs))
	nowUS := env.clock.Add(100)

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		for i, sp := range specs {
			sc := model.TaskScope(sp.taskID)
			pendDraft := env.atomDraft(model.AtomKindFact, sc, "pend-"+sp.name, "is", "body-"+sp.name, obs)
			pendID, pendRev := model.NewRevisionProposalID(), model.NewRevisionID()
			if err := revUpsertProposalModel(tx, model.RevisionProposal{
				ProposalID: pendID, ProposalRevisionID: pendRev, TargetKind: model.ProposalTargetAtom, Operation: model.ProposalOpCreate,
				Status: model.ProposalStatusPending, Eligibility: model.EligibilityManualRequired, CreatedBy: model.ProposalCreatedByAgent,
				CreatedAtUS: nowUS + int64(i), EvidenceRefs: codec.NonNilSlice[string]{obs.String()},
				SourceCohortRefs: codec.NonNilSlice[string]{obs.String()},
				Payload: model.ProposalPayload{
					Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &pendDraft},
				},
			}, true, nowUS+int64(i)); err != nil {
				return err
			}

			depID, depRev, baseRev := model.NewRevisionProposalID(), model.NewRevisionID(), sp.atom.RevisionID
			targetID := model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: sp.atom.AtomID}
			depProp := model.RevisionProposal{
				ProposalID: depID, ProposalRevisionID: depRev, TargetKind: model.ProposalTargetAtom,
				TargetID: &targetID, BaseRevisionID: &baseRev,
				Operation: model.ProposalOpDeprecate, Status: model.ProposalStatusPending,
				Eligibility: model.EligibilityManualRequired, CreatedBy: model.ProposalCreatedByAgent,
				CreatedAtUS: nowUS + int64(i) + 100, EvidenceRefs: codec.NonNilSlice[string]{obs.String()},
				SourceCohortRefs: codec.NonNilSlice[string]{obs.String()},
				Payload: model.ProposalPayload{
					Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpDeprecate, Reason: "stale"},
				},
			}
			rawDep, _ := codec.MarshalCanonical(depProp)
			baseRevStr, targetStr := baseRev.String(), sp.atom.AtomID.String()
			if err := tx.UpsertProposal(store.Proposal{
				ProposalRevisionID: depRev.String(), ProposalID: depID.String(), IsCurrent: true,
				TargetKind: "atom", TargetID: &targetStr, BaseRevisionID: &baseRevStr,
				Operation: "deprecate", Status: "pending", CreatedBy: "agent",
				CreatedAtUS: nowUS + int64(i) + 100, OccurredAtUS: nowUS + int64(i) + 100,
				IngestedAtUS: nowUS + int64(i) + 100, PayloadJSON: string(rawDep),
			}); err != nil {
				return err
			}

			autoDraft := env.atomDraft(model.AtomKindFact, sc, "auto-"+sp.name, "is", "auto-body-"+sp.name, obs)
			autoID, autoRev := model.NewRevisionProposalID(), model.NewRevisionID()
			if err := revUpsertProposalModel(tx, model.RevisionProposal{
				ProposalID: autoID, ProposalRevisionID: autoRev, TargetKind: model.ProposalTargetAtom, Operation: model.ProposalOpCreate,
				Status: model.ProposalStatusAccepted, Eligibility: model.EligibilityAutoEligibleFull,
				CreatedBy: model.ProposalCreatedBySystem, CreatedAtUS: nowUS + int64(i) + 200,
				EvidenceRefs: codec.NonNilSlice[string]{obs.String()}, SourceCohortRefs: codec.NonNilSlice[string]{obs.String()},
				Payload: model.ProposalPayload{
					Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &autoDraft},
				},
				Acceptance: &model.ProposalAcceptance{
					ReviewerIdentity: "deep_dream", AcceptanceEventRef: "auto:" + autoRev.String(),
					AcceptedAtUS: nowUS + int64(i) + 200, ReviewedProposalRevisionID: autoRev,
					AuthorityBasis: model.ProposalAcceptanceAuthority{Kind: model.AcceptanceAuthorityDeepDreamDescriptive},
					AcceptedTarget: model.AcceptedProposalTarget{
						Kind: model.AcceptedTargetAtom, AtomID: sp.atom.AtomID, AtomRevisionID: sp.atom.RevisionID,
					},
				},
			}, true, nowUS+int64(i)+200); err != nil {
				return err
			}
			seeded[i] = seededProposal{spec: sp, pendID: pendID, pendRev: pendRev, autoID: autoID, depID: depID, depRev: depRev}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed proposals: %v", err)
	}

	pendPage, err := env.svc.ReadInbox(ctx, InboxQuery{Automatic: false, Limit: 64})
	if err != nil || len(pendPage.Items) != 2 {
		t.Fatalf("ReadInbox(pending) expected 2 active items, got %+v err=%v", pendPage, err)
	}
	for _, it := range pendPage.Items {
		if it.Proposal.ProposalID != seeded[0].pendID && it.Proposal.ProposalID != seeded[0].depID {
			t.Fatalf("ReadInbox(pending) leaked blocked task proposal %s", it.Proposal.ProposalID)
		}
	}

	autoPage, err := env.svc.ReadInbox(ctx, InboxQuery{Automatic: true, Limit: 64})
	if err != nil || len(autoPage.Items) != 1 || autoPage.Items[0].Proposal.ProposalID != seeded[0].autoID {
		t.Fatalf("ReadInbox(automatic) expected only active_ws auto proposal, got %+v err=%v", autoPage, err)
	}

	for _, s := range seeded {
		for _, pair := range [][2]any{{"pend", [2]any{s.pendID, s.pendRev}}, {"dep", [2]any{s.depID, s.depRev}}} {
			ids := pair[1].([2]any)
			v, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
				ProposalID: ids[0].(model.RevisionProposalID), ExpectedRevisionID: ids[1].(model.RevisionID),
			})
			if err != nil || v.AccessDenied != s.spec.blocked {
				t.Fatalf("%s %s AccessDenied=%v want %v (err=%v)", s.spec.name, pair[0], v.AccessDenied, s.spec.blocked, err)
			}
		}
	}
}

func TestReviewServiceScopeAccessNilCheckerEnforcesTaskAndWorktreeClosure(t *testing.T) {
	env := newRevTestEnv(t)
	if env.svc.access != nil {
		t.Fatalf("expected nil access checker")
	}
	ctx := context.Background()

	cases := []closureTaskSpec{
		{name: "active_ws", taskID: model.NewTaskID(), blocked: false, wire: "ws_active"},
		{name: "ws_disabled", taskID: model.NewTaskID(), blocked: true, wire: "ws_disabled"},
		{name: "episode_revoked", taskID: model.NewTaskID(), blocked: true, wire: "ep_revoked"},
		{name: "binding_revoked", taskID: model.NewTaskID(), blocked: true, wire: "bind_rev"},
		{name: "payload_purged", taskID: model.NewTaskID(), blocked: true, wire: "payload_purged"},
	}
	f := seedClosureFixture(t, env, 21, cases)

	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		for _, wc := range []struct {
			wt      model.WorktreeID
			allowed bool
		}{{f.wtActive, true}, {f.wtDisabled, false}, {f.wtRevoked, false}, {f.wtPurged, false}} {
			if ok, err := env.svc.revCanAccessScope(ctx, rx, model.Scope{Kind: model.ScopeWorktree, WorktreeID: wc.wt}); err != nil || ok != wc.allowed {
				return fmt.Errorf("revCanAccessScope(%s) = (%v, %v), want %v", wc.wt, ok, err, wc.allowed)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	for _, tc := range cases {
		taskScope := model.TaskScope(tc.taskID)
		tid := tc.taskID

		if chk, err := env.svc.ReadCreationScope(ctx, taskScope); err != nil || chk.Available == tc.blocked {
			t.Fatalf("%s ReadCreationScope = (%+v, %v), want available=%v", tc.name, chk, err, !tc.blocked)
		}
		wantStatus := ReviewStatusApplied
		if tc.blocked {
			wantStatus = ReviewStatusConflict
		}
		if res, err := env.svc.CreateAtom(ctx, CreateAtomReq{
			RequestID: model.NewRequestID(), Scope: taskScope, Kind: HumanCreateClaim,
			Content: model.WebAtomEdit{Subject: "s", Predicate: "p", Text: "create-" + tc.name},
		}); err != nil || res.Status != wantStatus {
			t.Fatalf("%s CreateAtom = (%+v, %v), want %s", tc.name, res, err, wantStatus)
		}
		corrRes, err := env.svc.CorrectAtom(ctx, CorrectAtomReq{
			RequestID: model.NewRequestID(), AtomID: tc.atom.AtomID, BaseRevisionID: tc.atom.RevisionID,
			Content: model.WebAtomEdit{Subject: "sub-" + tc.name, Predicate: "is", Text: "fixed-" + tc.name},
		})
		if err != nil || corrRes.Status != wantStatus {
			t.Fatalf("%s CorrectAtom = (%+v, %v), want %s", tc.name, corrRes, err, wantStatus)
		}
		addOut := env.runMCPAdd(MCPAddRequest{TaskID: &tid, Input: "Remember: task rule for " + tc.name})
		if (tc.blocked && addOut.Status == "ok") || (!tc.blocked && addOut.Status != "ok") {
			t.Fatalf("%s MCPAdd = %+v (blocked=%v)", tc.name, addOut, tc.blocked)
		}

		expRev := tc.atom.RevisionID.String()
		if !tc.blocked {
			expRev = corrRes.CurrentRevisionRef
		}
		orgOut := env.runMCPOrganize(MCPOrganizeRequest{
			TaskID: &tid, Input: env.orgInput("deprecate", tc.atom.AtomID.String(), &expRev, map[string]any{}, "cleanup"),
			Refs: []string{tc.atom.SourceObservationRefs[0].String()},
		})
		if (tc.blocked && orgOut.Status != "untrusted") || (!tc.blocked && orgOut.Status != "ok") {
			t.Fatalf("%s MCPOrganize = %+v (blocked=%v)", tc.name, orgOut, tc.blocked)
		}
	}

	rAct, blockedTid, blockedWt := f.repoActive, cases[1].taskID, f.wtDisabled
	if out := env.runMCPAdd(MCPAddRequest{RepositoryID: &rAct, TaskID: &blockedTid, Input: "Remember: blocked task."}); out.Status == "ok" {
		t.Fatalf("MCPAdd(activeRepo + blockedTask) must fail closed, got %+v", out)
	}
	if out := env.runMCPAdd(MCPAddRequest{RepositoryID: &rAct, WorktreeID: &blockedWt, Input: "Remember: blocked wt."}); out.Status == "ok" {
		t.Fatalf("MCPAdd(activeRepo + blockedWorktree) must fail closed, got %+v", out)
	}
}
