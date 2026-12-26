package search

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

func assertRecallNeedUnchangedNotRetrieved(t *testing.T, st *store.Store, needID model.RecallNeedID) {
	t.Helper()
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		row, err := rx.GetRecallNeed(needID.String())
		if err != nil {
			return err
		}
		if row.ObligationState != string(model.RecallObligationActive) {
			t.Fatalf("obligation_state = %q, want active", row.ObligationState)
		}
		if row.AgentResponse != string(model.RecallResponseNotRetrieved) {
			t.Fatalf("agent_response = %q, want not_retrieved (zero state advance)", row.AgentResponse)
		}
		if row.ActiveRetrievalRequestID != nil {
			t.Fatalf("active_retrieval_request_id = %q, want nil", *row.ActiveRetrievalRequestID)
		}
		stmt, _, err := rx.Conn().Prepare(
			`SELECT COUNT(*) FROM recall_ledger_events WHERE recall_need_id = ? AND event_kind = 'retrieval_outcome'`,
		)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, needID.String())
		if stmt.Step() && stmt.ColumnInt64(0) != 0 {
			t.Fatalf("expected 0 retrieval_outcome events, got %d", stmt.ColumnInt64(0))
		}
		return stmt.Err()
	}); err != nil {
		t.Fatalf("assertRecallNeedUnchangedNotRetrieved: %v", err)
	}
}

func seedPurgedRepo(t *testing.T, st *store.Store, repoID model.RepositoryID) {
	t.Helper()
	rStr := repoID.String()
	seedRepo(t, st, repoID, false, false)
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		stmt, _, pErr := tx.Conn().Prepare(`
			INSERT INTO scope_purges (
				repository_id, repository_revision, stage, confirmation_frontier,
				deletion_generation, next_ordinal, purge_job_id, recorded_at_us, updated_seq, payload_json
			) VALUES (?, 1, 'purged', 1, 1, 0, 'job:test-scope-purge', 2000, 1, '{}')
		`)
		if pErr != nil {
			return pErr
		}
		defer stmt.Close()
		stmt.BindText(1, rStr)
		return stmt.Exec()
	}); err != nil {
		t.Fatalf("seedPurgedRepo: %v", err)
	}
}

// TestSearchDueBlocksRevokedDisabledPurgedViaNeedAndAnchorClosure verifies R3-BUG-020 (#1065 Repro 1):
// SearchDue with @active anchor carrying ONLY (SessionID, ExecutionLaneID, EpisodeRevisionID),
// OR worktree-only anchor, OR a RecallNeed whose repo ownership comes solely from its 6-table
// task closure MUST return StatusNoMatch + repository_read_restricted, 0 items, and zero state advance.
func TestSearchDueBlocksRevokedDisabledPurgedViaNeedAndAnchorClosure(t *testing.T) {
	ctx := context.Background()

	// 1. Anchor has ONLY (SessionID, ExecutionLaneID, EpisodeRevisionID) — RepositoryID=nil,
	// WorktreeID=nil, TaskID=nil — while matched RecallNeed owns a revoked/disabled/purged repo.
	for _, mode := range []string{"trust_revoked", "user_disabled", "scope_purges"} {
		t.Run("active_session_anchor_"+mode, func(t *testing.T) {
			f := seedDueTOCTOUFixture(t)
			switch mode {
			case "trust_revoked":
				seedRepo(t, f.st, f.repoID, false, true)
			case "user_disabled":
				seedRepo(t, f.st, f.repoID, true, false)
			case "scope_purges":
				seedPurgedRepo(t, f.st, f.repoID)
			}

			svc := &Service{
				Store: f.st,
				Clock: fixedTestClock{nowUS: f.nowUS},
			}
			res, err := svc.SearchDue(ctx, DueRequest{
				RequestID: model.NewRequestID().String(),
				Workspace: "@active",
				Anchor: QueryAnchor{
					Strength:          BindingExactClaim,
					SessionID:         f.need.SessionID,
					ExecutionLaneID:   &f.laneID,
					EpisodeRevisionID: &f.epRevID,
				},
			})
			if err != nil {
				t.Fatalf("SearchDue(%s) err: %v", mode, err)
			}
			if res.Status != StatusNoMatch || len(res.Items) != 0 ||
				!slices.Contains(res.Warnings, "repository_read_restricted") {
				t.Fatalf("SearchDue(%s) = %+v, want StatusNoMatch/0 items/repository_read_restricted", mode, res)
			}
			assertRecallNeedUnchangedNotRetrieved(t, f.st, f.need.RecallNeedID)
		})
	}

	// 2. Worktree-only anchor (RepositoryID=nil, WorktreeID=wt) on a blocked repo via worktrees.
	t.Run("worktree_only_anchor_blocked", func(t *testing.T) {
		f := seedDueTOCTOUFixture(t)
		blockedRepo := model.NewRepositoryID()
		seedRepo(t, f.st, blockedRepo, true, false)
		wtID := model.NewWorktreeID()
		if err := f.st.WithWriteTx(ctx, func(tx *store.Tx) error {
			return tx.UpsertWorktree(store.Worktree{
				WorktreeID:       wtID.String(),
				WorktreeRevision: 1,
				IsCurrent:        true,
				RepositoryID:     blockedRepo.String(),
				Kind:             "main",
				Lifecycle:        "active",
				RecordedAtUS:     f.nowUS,
				PayloadJSON:      `{}`,
			})
		}); err != nil {
			t.Fatalf("seed worktree: %v", err)
		}

		svc := &Service{
			Store: f.st,
			Clock: fixedTestClock{nowUS: f.nowUS},
		}
		res, err := svc.SearchDue(ctx, DueRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: "@active",
			Anchor: QueryAnchor{
				Strength:          BindingExactClaim,
				SessionID:         f.need.SessionID,
				ExecutionLaneID:   &f.laneID,
				EpisodeRevisionID: &f.epRevID,
				WorktreeID:        &wtID,
			},
		})
		if err != nil {
			t.Fatalf("SearchDue(wt) err: %v", err)
		}
		if res.Status != StatusNoMatch || len(res.Items) != 0 ||
			!slices.Contains(res.Warnings, "repository_read_restricted") {
			t.Fatalf("SearchDue(wt) = %+v, want StatusNoMatch/0 items/repository_read_restricted", res)
		}
		assertRecallNeedUnchangedNotRetrieved(t, f.st, f.need.RecallNeedID)
	})

	// 3. RecallNeed has RepositoryID=nil, WorktreeID=nil, and ownership comes ONLY from need.TaskID
	// via work_bindings / tasks.payload_json.scope_memberships -> worktrees.repository_id!
	t.Run("need_task_closure_only_blocked", func(t *testing.T) {
		st, _ := openTestStore(t)
		blockedRepo := model.NewRepositoryID()
		seedRepo(t, st, blockedRepo, false, true)
		wtID := model.NewWorktreeID()
		laneID := model.NewExecutionLaneID()
		taskID := model.NewTaskID()
		wsID := model.NewWorkstreamID()
		epRevID := model.NewRevisionID()
		srcRev := model.NewRevisionID()
		nowUS := int64(1_700_000_000_000_000)

		need := model.RecallNeed{
			RecallNeedID:       model.NewRecallNeedID(),
			RevisionID:         model.NewRevisionID(),
			TriggerFamily:      model.TriggerExplicitOrRecovery,
			SourceRevisionIDs:  codec.NonNilSlice[model.RevisionID]{srcRev},
			MatchedContractIDs: codec.NonNilSlice[[32]byte]{},
			SessionID:          "sess-task-closure",
			ExecutionLaneID:    laneID,
			TaskID:             taskID,
			WorkstreamID:       wsID,
			EpisodeRevisionID:  epRevID,
			RepositoryID:       nil,
			WorktreeID:         nil,
			BoundaryEventRef:   "ep:1:compact:1",
			TriggerState: model.RecallTriggerState{
				PhaseKind:       model.PhaseImplement,
				VerifierState:   model.VerifierPassed,
				AttemptIDs:      codec.NonNilSlice[model.AttemptID]{},
				ScopeEffectRefs: codec.NonNilSlice[model.ScopeEffectID]{},
			},
			SourceWatermark: 1,
			RecallPlan: model.RecallPlan{
				Reason:                  string(model.TriggerExplicitOrRecovery),
				NormativeConstraintRefs: codec.NonNilSlice[string]{},
				RelevantEpisodeRevision: &epRevID,
				OpenLoops:               codec.NonNilSlice[string]{"private task loop"},
				StaleDeliveredObjects:   codec.NonNilSlice[string]{},
				SupportingEvidenceRefs:  codec.NonNilSlice[string]{"obs:1"},
			},
			DeliveryState:           model.RecallDeliveryDetected,
			AgentResponse:           model.RecallResponseNotRetrieved,
			ObligationState:         model.RecallObligationActive,
			CreatedAtUS:             nowUS - 1000,
			PresentationExpiresAtUS: nowUS + 30_000_000,
		}
		if err := need.Seal(); err != nil {
			t.Fatalf("seal need: %v", err)
		}
		needJSON, _ := json.Marshal(need)
		tStr := taskID.String()

		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			if err := tx.UpsertWorktree(store.Worktree{
				WorktreeID:       wtID.String(),
				WorktreeRevision: 1,
				IsCurrent:        true,
				RepositoryID:     blockedRepo.String(),
				Kind:             "main",
				Lifecycle:        "active",
				RecordedAtUS:     nowUS,
				PayloadJSON:      `{}`,
			}); err != nil {
				return err
			}
			if err := tx.UpsertTask(store.Task{
				RevisionID:    model.NewRevisionID().String(),
				TaskID:        tStr,
				IsCurrent:     true,
				Lifecycle:     "active",
				CanonicalGoal: "private task",
				CreatedAtUS:   nowUS,
				OccurredAtUS:  nowUS,
				IngestedAtUS:  nowUS,
				PayloadJSON:   `{"scope_memberships":[{"worktree_instance_ids":["` + wtID.String() + `"]}]}`,
			}); err != nil {
				return err
			}
			return tx.UpsertRecallNeed(store.RecallNeed{
				RecallNeedID:      need.RecallNeedID.String(),
				RevisionID:        need.RevisionID.String(),
				SessionID:         need.SessionID,
				ExecutionLaneID:   need.ExecutionLaneID.String(),
				TaskID:            tStr,
				WorkstreamID:      need.WorkstreamID.String(),
				EpisodeRevisionID: need.EpisodeRevisionID.String(),
				ObligationState:   string(need.ObligationState),
				DeliveryState:     string(need.DeliveryState),
				AgentResponse:     string(need.AgentResponse),
				PayloadJSON:       string(needJSON),
			})
		}); err != nil {
			t.Fatalf("seed task closure need: %v", err)
		}

		svc := &Service{
			Store: st,
			Clock: fixedTestClock{nowUS: nowUS},
		}
		res, err := svc.SearchDue(ctx, DueRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: "@active",
			Anchor: QueryAnchor{
				Strength:          BindingExactClaim,
				SessionID:         need.SessionID,
				ExecutionLaneID:   &laneID,
				EpisodeRevisionID: &epRevID,
			},
		})
		if err != nil {
			t.Fatalf("SearchDue(task closure) err: %v", err)
		}
		if res.Status != StatusNoMatch || len(res.Items) != 0 ||
			!slices.Contains(res.Warnings, "repository_read_restricted") {
			t.Fatalf("SearchDue(task closure) = %+v, want StatusNoMatch/0 items/repository_read_restricted", res)
		}
		assertRecallNeedUnchangedNotRetrieved(t, st, need.RecallNeedID)
	})
}

type dueMidDeliveryHookAuth struct {
	inner            DefaultReadAuthorizer
	onAuthorizeCands func()
}

func (a *dueMidDeliveryHookAuth) BlockedRepositories(
	ctx context.Context,
	rx *store.ReadTx,
	repoIDs []model.RepositoryID,
) (map[model.RepositoryID]struct{}, error) {
	return a.inner.BlockedRepositories(ctx, rx, repoIDs)
}

func (a *dueMidDeliveryHookAuth) AuthorizeCandidates(
	ctx context.Context,
	rx *store.ReadTx,
	repoCtx *model.RepositoryID,
	candidates []SearchCandidate,
) ([]SearchCandidate, map[string]struct{}, error) {
	if a.onAuthorizeCands != nil {
		a.onAuthorizeCands()
	}
	return a.inner.AuthorizeCandidates(ctx, rx, repoCtx, candidates)
}

func (a *dueMidDeliveryHookAuth) AuthorizeObject(
	ctx context.Context,
	rx *store.ReadTx,
	repoCtx *model.RepositoryID,
	objectKind, objectID, revisionID string,
	docRepoID *string,
) (bool, error) {
	return a.inner.AuthorizeObject(ctx, rx, repoCtx, objectKind, objectID, revisionID, docRepoID)
}

// TestSearchDueMidDeliveryRevokeTOCTOU verifies R3-BUG-020 (#1065):
// if a repository becomes disabled/revoked between Phase 1 (Claimed) and Phase 2
// (Returned) of SearchDue, Phase 2 MUST reject with StatusNoMatch +
// repository_read_restricted, leak 0 items, and NEVER commit RetrievalReturned.
func TestSearchDueMidDeliveryRevokeTOCTOU(t *testing.T) {
	ctx := context.Background()
	f := seedDueTOCTOUFixture(t)

	// Revoke the repo mid-delivery during supplemental search (between Phase 1 Claimed and Phase 2 Returned).
	var revokedOnce bool
	auth := &dueMidDeliveryHookAuth{
		onAuthorizeCands: func() {
			if revokedOnce {
				return
			}
			revokedOnce = true
			seedRepo(t, f.st, f.repoID, false, true)
		},
	}

	svc := &Service{
		Store:      f.st,
		Authorizer: auth,
		Clock:      fixedTestClock{nowUS: f.nowUS},
	}
	res, err := svc.SearchDue(ctx, DueRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: "@active",
		Anchor: QueryAnchor{
			Strength:          BindingExactClaim,
			SessionID:         f.need.SessionID,
			ExecutionLaneID:   &f.laneID,
			EpisodeRevisionID: &f.epRevID,
		},
	})
	if err != nil {
		t.Fatalf("SearchDue(mid-delivery revoke) err: %v", err)
	}
	if !revokedOnce {
		t.Fatalf("expected mid-delivery revoke hook to fire during supplemental search")
	}
	if res.Status != StatusNoMatch || len(res.Items) != 0 ||
		!slices.Contains(res.Warnings, "repository_read_restricted") {
		t.Fatalf("SearchDue(mid-delivery revoke) = %+v, want StatusNoMatch/0 items/repository_read_restricted", res)
	}

	if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		row, err := rx.GetRecallNeed(f.need.RecallNeedID.String())
		if err != nil {
			return err
		}
		if row.AgentResponse == string(model.RecallResponseRetrievalReturned) {
			t.Fatalf("Phase 2 MUST NOT commit RetrievalReturned after mid-delivery revoke")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
