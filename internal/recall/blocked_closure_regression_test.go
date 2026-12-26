package recall_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/hostwire"
	"evertrace/internal/model"
	"evertrace/internal/recall"
	"evertrace/internal/store"
)

func seedBlockedRepoState(
	t *testing.T,
	st *store.Store,
	repoID model.RepositoryID,
	mode string,
	nowUS int64,
) {
	t.Helper()
	ctx := context.Background()
	rStr := repoID.String()
	err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		switch mode {
		case "user_disabled":
			return tx.UpsertRepository(store.Repository{
				RepositoryID:       rStr,
				RepositoryRevision: 2,
				ObjectFormat:       "sha1",
				CurrentPath:        "/tmp/" + rStr,
				UserDisabled:       true,
				RecordedAtUS:       nowUS,
				PayloadJSON:        `{}`,
			})
		case "trust_revoked":
			return tx.UpsertRepository(store.Repository{
				RepositoryID:       rStr,
				RepositoryRevision: 2,
				ObjectFormat:       "sha1",
				CurrentPath:        "/tmp/" + rStr,
				TrustRevoked:       true,
				RecordedAtUS:       nowUS,
				PayloadJSON:        `{}`,
			})
		case "scope_purges":
			if err := tx.UpsertRepository(store.Repository{
				RepositoryID:       rStr,
				RepositoryRevision: 1,
				ObjectFormat:       "sha1",
				CurrentPath:        "/tmp/" + rStr,
				RecordedAtUS:       nowUS,
				PayloadJSON:        `{}`,
			}); err != nil {
				return err
			}
			stmt, _, pErr := tx.Conn().Prepare(`
				INSERT INTO scope_purges (
					repository_id, repository_revision, stage, confirmation_frontier,
					deletion_generation, next_ordinal, purge_job_id, recorded_at_us, updated_seq, payload_json
				) VALUES (?, 1, 'purged', 1, 1, 0, 'job:test-scope-purge', ?, 1, '{}')
			`)
			if pErr != nil {
				return pErr
			}
			defer stmt.Close()
			stmt.BindText(1, rStr)
			stmt.BindInt64(2, nowUS)
			return stmt.Exec()
		default:
			t.Fatalf("unknown block mode %q", mode)
			return nil
		}
	})
	if err != nil {
		t.Fatalf("seedBlockedRepoState(%s): %v", mode, err)
	}
}

type nullEpisodeContextOpts struct {
	wsRepo          *model.RepositoryID
	wsWt            *model.WorktreeID
	epWt            *model.WorktreeID
	worktreeRepoMap map[model.WorktreeID]model.RepositoryID
	attemptRepo     *model.RepositoryID
	bindingRepo     *model.RepositoryID
	taskPayloadJSON string
}

func seedNullEpisodeRepoContext(
	t *testing.T,
	f *recallFixture,
	cp recall.CheckpointRecord,
	opts nullEpisodeContextOpts,
) {
	t.Helper()
	lane := recall.LaneRecord{
		ExecutionLaneID:    f.laneID,
		HostSessionID:      f.session,
		HostLaneKey:        f.laneKey,
		Status:             "active",
		AdapterManifestIDs: []string{f.manifest},
		OperationIDs:       []model.OperationID{f.opID},
	}
	laneJSON, _ := json.Marshal(lane)

	ws := recall.WorkstreamRecord{
		WorkstreamID:     f.wsID,
		TaskID:           f.taskID,
		Status:           "active",
		RepositoryID:     opts.wsRepo,
		WorktreeID:       opts.wsWt,
		ExecutionLaneIDs: []model.ExecutionLaneID{f.laneID},
		ActiveEpisodeID:  &f.epID,
	}
	wsJSON, _ := json.Marshal(ws)

	ep := model.WorkEpisode{
		EpisodeID:            f.epID,
		RevisionID:           f.epRev,
		RevisionGeneration:   1,
		TaskID:               f.taskID,
		WorkstreamID:         f.wsID,
		RepositoryInstanceID: nil, // explicitly NULL!
		WorktreeInstanceID:   opts.epWt,
		PhaseContract:        cp.PhaseContract,
		LifecycleStatus:      model.EpisodeOpen,
		BoundaryStatus:       model.BoundaryProvisional,
		SourceWatermark:      cp.SourceWatermark,
		SemanticWatermark:    cp.SourceWatermark,
		SessionIDs:           codec.NonNilSlice[string]{f.session},
		ExecutionLaneIDs:     codec.NonNilSlice[model.ExecutionLaneID]{f.laneID},
		CheckpointRefs:       codec.NonNilSlice[string]{cp.StableKey()},
		CaptureSummary:       model.DefaultCaptureSummary(),
	}
	epJSON, _ := json.Marshal(ep)

	bind := recall.BindingRecord{
		WorkBindingRevisionID: f.bindID,
		OperationID:           f.opID,
		AssignmentStatus:      "resolved",
		PrimaryTaskID:         &f.taskID,
		PrimaryWorkstreamID:   &f.wsID,
		EpisodeID:             &f.epID,
	}
	bindJSON, _ := json.Marshal(bind)

	var wsRepoStr, wsWtStr, epWtStr, bindRepoStr *string
	if opts.wsRepo != nil {
		s := opts.wsRepo.String()
		wsRepoStr = &s
	}
	if opts.wsWt != nil {
		s := opts.wsWt.String()
		wsWtStr = &s
	}
	if opts.epWt != nil {
		s := opts.epWt.String()
		epWtStr = &s
	}
	if opts.bindingRepo != nil {
		s := opts.bindingRepo.String()
		bindRepoStr = &s
	}
	taskJSON := opts.taskPayloadJSON
	if taskJSON == "" {
		taskJSON = `{}`
	}
	tStr := f.taskID.String()
	wsStr := f.wsID.String()
	epStr := f.epID.String()
	cpJSON, _ := json.Marshal(cp)

	err := f.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		for wtID, rID := range opts.worktreeRepoMap {
			if err := tx.UpsertWorktree(store.Worktree{
				WorktreeID:       wtID.String(),
				WorktreeRevision: 1,
				IsCurrent:        true,
				RepositoryID:     rID.String(),
				Kind:             "main",
				Lifecycle:        "active",
				RecordedAtUS:     f.nowUS,
				PayloadJSON:      `{}`,
			}); err != nil {
				return err
			}
		}
		if err := tx.UpsertCaptureLane(store.CaptureLane{
			ExecutionLaneID: f.laneID.String(),
			LaneRevision:    1,
			Status:          "active",
			LaneJSON:        string(laneJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertTask(store.Task{
			RevisionID:    model.NewRevisionID().String(),
			TaskID:        tStr,
			IsCurrent:     true,
			Lifecycle:     "active",
			CanonicalGoal: "null episode repo recall test",
			CreatedAtUS:   f.nowUS,
			OccurredAtUS:  f.nowUS,
			IngestedAtUS:  f.nowUS,
			PayloadJSON:   taskJSON,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkstream(store.Workstream{
			RevisionID:   model.NewRevisionID().String(),
			WorkstreamID: wsStr,
			IsCurrent:    true,
			TaskID:       tStr,
			RepositoryID: wsRepoStr,
			WorktreeID:   wsWtStr,
			Status:       "active",
			PayloadJSON:  string(wsJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID:        f.epRev.String(),
			EpisodeID:         epStr,
			IsCurrent:         true,
			TaskID:            tStr,
			WorkstreamID:      wsStr,
			RepositoryID:      nil,
			WorktreeID:        epWtStr,
			LifecycleStatus:   "open",
			BoundaryStatus:    "provisional",
			SourceWatermark:   int64(cp.SourceWatermark),
			SemanticWatermark: int64(cp.SourceWatermark),
			OccurredAtUS:      f.nowUS,
			IngestedAtUS:      f.nowUS,
			PayloadJSON:       string(epJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkCheckpoint(store.WorkCheckpoint{
			CheckpointKey:     cp.StableKey(),
			EpisodeRevisionID: f.epRev.String(),
			PayloadJSON:       string(cpJSON),
		}); err != nil {
			return err
		}
		if opts.attemptRepo != nil {
			aRepoStr := opts.attemptRepo.String()
			if err := tx.UpsertWorkAttempt(store.WorkAttempt{
				RevisionID:      model.NewRevisionID().String(),
				AttemptID:       model.NewAttemptID().String(),
				IsCurrent:       true,
				TaskID:          tStr,
				WorkstreamID:    wsStr,
				EpisodeID:       &epStr,
				RepositoryID:    &aRepoStr,
				LifecycleStatus: "active",
				PayloadJSON:     `{}`,
			}); err != nil {
				return err
			}
		}
		return tx.UpsertWorkBinding(store.WorkBinding{
			RecordID:            f.bindID.String(),
			RecordKind:          "work_binding",
			ObjectID:            f.opID.String(),
			RevisionID:          f.bindID.String(),
			Generation:          1,
			IsCurrent:           true,
			PrimaryTaskID:       &tStr,
			PrimaryWorkstreamID: &wsStr,
			EpisodeID:           &epStr,
			RepositoryID:        bindRepoStr,
			ResolutionState:     "resolved",
			RecordedAtUS:        f.nowUS,
			PayloadJSON:         string(bindJSON),
		})
	})
	if err != nil {
		t.Fatalf("seedNullEpisodeRepoContext: %v", err)
	}
}

// TestRecallWorkerAndCueServiceBlockNullEpisodeRepoAcrossClosure verifies R3-BUG-020 (#1065 Repro 2):
// even when work_episodes.repository_id IS NULL, a disabled/revoked/purged repository reachable via
// workstream, worktree -> worktrees.repository_id, work_attempts, work_bindings, or
// tasks.payload_json.scope_memberships MUST prevent Worker.ProcessBatch from writing active
// RecallNeeds, prevent publishCuesLocked from publishing cues, deny CueService.Authorize, and
// make RevalidateNeedForDelivery return ValidityUnavailable.
func TestRecallWorkerAndCueServiceBlockNullEpisodeRepoAcrossClosure(t *testing.T) {
	ctx := context.Background()

	type vectorCase struct {
		name      string
		blockMode string
		buildOpts func(f *recallFixture, blockedRepo model.RepositoryID) nullEpisodeContextOpts
	}
	cases := []vectorCase{
		{
			name:      "workstream_repo_user_disabled",
			blockMode: "user_disabled",
			buildOpts: func(f *recallFixture, blockedRepo model.RepositoryID) nullEpisodeContextOpts {
				return nullEpisodeContextOpts{wsRepo: &blockedRepo, wsWt: &f.wtID, epWt: &f.wtID}
			},
		},
		{
			name:      "workstream_repo_trust_revoked",
			blockMode: "trust_revoked",
			buildOpts: func(f *recallFixture, blockedRepo model.RepositoryID) nullEpisodeContextOpts {
				return nullEpisodeContextOpts{wsRepo: &blockedRepo}
			},
		},
		{
			name:      "workstream_repo_scope_purged",
			blockMode: "scope_purges",
			buildOpts: func(f *recallFixture, blockedRepo model.RepositoryID) nullEpisodeContextOpts {
				return nullEpisodeContextOpts{wsRepo: &blockedRepo}
			},
		},
		{
			name:      "episode_worktree_to_worktrees_repo",
			blockMode: "user_disabled",
			buildOpts: func(f *recallFixture, blockedRepo model.RepositoryID) nullEpisodeContextOpts {
				return nullEpisodeContextOpts{
					epWt:            &f.wtID,
					worktreeRepoMap: map[model.WorktreeID]model.RepositoryID{f.wtID: blockedRepo},
				}
			},
		},
		{
			name:      "workstream_worktree_to_worktrees_repo",
			blockMode: "trust_revoked",
			buildOpts: func(f *recallFixture, blockedRepo model.RepositoryID) nullEpisodeContextOpts {
				return nullEpisodeContextOpts{
					wsWt:            &f.wtID,
					worktreeRepoMap: map[model.WorktreeID]model.RepositoryID{f.wtID: blockedRepo},
				}
			},
		},
		{
			name:      "task_work_attempts_repo",
			blockMode: "user_disabled",
			buildOpts: func(_ *recallFixture, blockedRepo model.RepositoryID) nullEpisodeContextOpts {
				return nullEpisodeContextOpts{attemptRepo: &blockedRepo}
			},
		},
		{
			name:      "task_work_bindings_repo",
			blockMode: "trust_revoked",
			buildOpts: func(_ *recallFixture, blockedRepo model.RepositoryID) nullEpisodeContextOpts {
				return nullEpisodeContextOpts{bindingRepo: &blockedRepo}
			},
		},
		{
			name:      "task_scope_memberships_direct_repo",
			blockMode: "scope_purges",
			buildOpts: func(_ *recallFixture, blockedRepo model.RepositoryID) nullEpisodeContextOpts {
				return nullEpisodeContextOpts{
					taskPayloadJSON: `{"scope_memberships":[{"repository_instance_id":"` +
						blockedRepo.String() + `"}]}`,
				}
			},
		},
		{
			name:      "task_scope_memberships_transitive_worktree",
			blockMode: "user_disabled",
			buildOpts: func(_ *recallFixture, blockedRepo model.RepositoryID) nullEpisodeContextOpts {
				wt := model.NewWorktreeID()
				return nullEpisodeContextOpts{
					worktreeRepoMap: map[model.WorktreeID]model.RepositoryID{wt: blockedRepo},
					taskPayloadJSON: `{"scope_memberships":[{"worktree_instance_ids":["` +
						wt.String() + `"]}]}`,
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newRecallFixture(t)
			blockedRepo := f.repoID
			cp := f.makeCheckpoint(1, model.VerifierPassed, model.CheckpointCompact, []string{"sensitive loop"})

			// Phase A: repo ALREADY blocked -> ProcessBatch must write 0 needs and publish 0 cues.
			seedNullEpisodeRepoContext(t, f, cp, tc.buildOpts(f, blockedRepo))
			seedBlockedRepoState(t, f.st, blockedRepo, tc.blockMode, f.nowUS)

			rt := makeRuntimeSnapshot(t, f.dataDir, 90, f.manifest, hostwire.RecallCueGateActive)
			w, err := recall.NewWorker(recall.WorkerConfig{
				Store:   f.st,
				DataDir: f.dataDir,
				Runtime: rt,
				Clock:   func() int64 { return f.nowUS },
			})
			if err != nil {
				t.Fatalf("NewWorker: %v", err)
			}
			if err := w.ProcessBatch(ctx, true); err != nil {
				t.Fatalf("ProcessBatch(blocked): %v", err)
			}
			if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
				ctxs, err := recall.LoadCurrentContexts(rx, 8)
				if err != nil {
					return err
				}
				if len(ctxs) != 1 {
					t.Fatalf("expected 1 context, got %d", len(ctxs))
				}
				if len(ctxs[0].Needs) != 0 {
					t.Fatalf("expected 0 active needs for blocked repo (%s), got %d", tc.name, len(ctxs[0].Needs))
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if got := len(w.RuntimeSnapshot().RecallCues); got != 0 {
				t.Fatalf("expected 0 published cues for blocked repo (%s), got %d", tc.name, got)
			}

			// Phase B: repo initially trusted -> need & cue created -> then repo becomes blocked ->
			// CueService.Authorize MUST deny, RevalidateNeedForDelivery MUST return ValidityUnavailable,
			// and subsequent ProcessBatch MUST clear published cues.
			f2 := newRecallFixture(t)
			repo2 := f2.repoID
			cp2 := f2.makeCheckpoint(1, model.VerifierPassed, model.CheckpointCompact, []string{"secret loop"})
			seedNullEpisodeRepoContext(t, f2, cp2, tc.buildOpts(f2, repo2))
			if err := f2.st.WithWriteTx(ctx, func(tx *store.Tx) error {
				return tx.UpsertRepository(store.Repository{
					RepositoryID:       repo2.String(),
					RepositoryRevision: 1,
					ObjectFormat:       "sha1",
					CurrentPath:        "/tmp/" + repo2.String(),
					RecordedAtUS:       f2.nowUS,
					PayloadJSON:        `{}`,
				})
			}); err != nil {
				t.Fatalf("seed trusted repo2: %v", err)
			}

			rt2 := makeRuntimeSnapshot(t, f2.dataDir, 91, f2.manifest, hostwire.RecallCueGateActive)
			w2, err := recall.NewWorker(recall.WorkerConfig{
				Store:   f2.st,
				DataDir: f2.dataDir,
				Runtime: rt2,
				Clock:   func() int64 { return f2.nowUS },
			})
			if err != nil {
				t.Fatalf("NewWorker(2): %v", err)
			}
			if err := w2.ProcessBatch(ctx, true); err != nil {
				t.Fatalf("ProcessBatch(trusted): %v", err)
			}
			snap, err := hostwire.LoadRuntimeSnapshot(hostwire.SnapshotPath(f2.dataDir))
			if err != nil || len(snap.RecallCues) != 1 {
				t.Fatalf("expected 1 cue while trusted, err=%v cues=%d", err, len(snap.RecallCues))
			}
			cue, err := recall.FromHostwireCue(snap.RecallCues[0])
			if err != nil {
				t.Fatalf("FromHostwireCue: %v", err)
			}
			var activeNeed model.RecallNeed
			if err := f2.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
				ctxs, err := recall.LoadCurrentContexts(rx, 8)
				if err != nil || len(ctxs) != 1 || len(ctxs[0].Needs) != 1 {
					t.Fatalf("expected 1 active need while trusted, err=%v ctxs=%+v", err, ctxs)
				}
				activeNeed = ctxs[0].Needs[0]
				return nil
			}); err != nil {
				t.Fatal(err)
			}

			// Now block the repo without touching work_episodes (repository_id remains NULL).
			seedBlockedRepoState(t, f2.st, repo2, tc.blockMode, f2.nowUS+10)

			// 1. CueService.Authorize MUST deny even though cue is still in hook-runtime-v1.json!
			cueSvc := recall.NewCueService(recall.CueServiceConfig{
				Store:             f2.st,
				Gate:              hostwire.RecallCueGateActive,
				AdapterManifestID: f2.manifest,
				RuntimeGeneration: 91,
				DataDir:           f2.dataDir,
				Clock:             func() int64 { return f2.nowUS + 20 },
			})
			if _, err := cueSvc.Authorize(ctx, recall.CueAuthorizeRequest{Snapshot: cue}); !errors.Is(err, recall.ErrInvalidInput) {
				t.Fatalf("CueService.Authorize(%s) err=%v, want ErrInvalidInput", tc.name, err)
			}

			// 2. RevalidateNeedForDelivery MUST return ValidityUnavailable (NOT Valid or Terminal).
			if err := f2.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
				val, err := recall.RevalidateNeedForDelivery(
					ctx, rx, activeNeed, recall.DefaultSourceReadabilityChecker{}, f2.nowUS+20,
				)
				if err != nil {
					return err
				}
				if val.Kind != recall.ValidityUnavailable {
					t.Fatalf("RevalidateNeedForDelivery(%s) = %+v, want ValidityUnavailable", tc.name, val)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}

			// 3. Subsequent Worker.ProcessBatch MUST withdraw published cues.
			if err := w2.ProcessBatch(ctx, false); err != nil {
				t.Fatalf("ProcessBatch(post-block): %v", err)
			}
			if got := len(w2.RuntimeSnapshot().RecallCues); got != 0 {
				t.Fatalf("expected 0 published cues after block (%s), got %d", tc.name, got)
			}
		})
	}
}

type stubBlockedRepoChecker struct {
	blocked map[model.RepositoryID]struct{}
}

func (s stubBlockedRepoChecker) BlockedRepositories(
	_ context.Context,
	_ *store.ReadTx,
	repoIDs []model.RepositoryID,
) (map[model.RepositoryID]struct{}, error) {
	out := make(map[model.RepositoryID]struct{})
	for _, id := range repoIDs {
		if _, ok := s.blocked[id]; ok {
			out[id] = struct{}{}
		}
	}
	return out, nil
}

func TestRevalidateNeedForDeliveryWithCheckerAndAliasClosure(t *testing.T) {
	f := newRecallFixture(t)
	ctx := context.Background()
	aliasRepo := f.repoID
	cp := f.makeCheckpoint(1, model.VerifierPassed, model.CheckpointCompact, []string{"alias loop"})

	seedNullEpisodeRepoContext(t, f, cp, nullEpisodeContextOpts{
		taskPayloadJSON: `{"scope_memberships":[{"repository_id":"` + aliasRepo.String() + `"}]}`,
	})
	if err := f.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertRepository(store.Repository{
			RepositoryID:       aliasRepo.String(),
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CurrentPath:        "/tmp/" + aliasRepo.String(),
			RecordedAtUS:       f.nowUS,
			PayloadJSON:        `{}`,
		})
	}); err != nil {
		t.Fatal(err)
	}

	rt := makeRuntimeSnapshot(t, f.dataDir, 101, f.manifest, hostwire.RecallCueGateActive)
	w, err := recall.NewWorker(recall.WorkerConfig{
		Store:   f.st,
		DataDir: f.dataDir,
		Runtime: rt,
		Clock:   func() int64 { return f.nowUS },
	})
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}
	if err := w.ProcessBatch(ctx, true); err != nil {
		t.Fatalf("ProcessBatch: %v", err)
	}

	var activeNeed model.RecallNeed
	if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		ctxs, err := recall.LoadCurrentContexts(rx, 8)
		if err != nil || len(ctxs) != 1 || len(ctxs[0].Needs) != 1 {
			t.Fatalf("expected 1 active need, err=%v ctxs=%+v", err, ctxs)
		}
		activeNeed = ctxs[0].Needs[0]

		// Default checker allows trusted aliasRepo -> ValidityValid.
		valOK, err := recall.RevalidateNeedForDelivery(
			ctx, rx, activeNeed, recall.DefaultSourceReadabilityChecker{}, f.nowUS+5,
		)
		if err != nil {
			return err
		}
		if valOK.Kind != recall.ValidityValid {
			t.Fatalf("default checker got %+v, want ValidityValid", valOK)
		}
		// Pluggable checker blocking aliasRepo MUST reject via ValidityUnavailable.
		valBlk, err := recall.RevalidateNeedForDeliveryWithChecker(
			ctx, rx, activeNeed, recall.DefaultSourceReadabilityChecker{},
			stubBlockedRepoChecker{blocked: map[model.RepositoryID]struct{}{aliasRepo: {}}},
			f.nowUS+5,
		)
		if err != nil {
			return err
		}
		if valBlk.Kind != recall.ValidityUnavailable {
			t.Fatalf("pluggable checker blocking aliasRepo got %+v, want ValidityUnavailable", valBlk)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestRecallLedgerRecordAgentResponseAndTerminal(t *testing.T) {
	f := newRecallFixture(t)
	ctx := context.Background()
	cp := f.makeCheckpoint(1, model.VerifierPassed, model.CheckpointCompact, []string{"ledger loop"})
	seedNullEpisodeRepoContext(t, f, cp, nullEpisodeContextOpts{
		taskPayloadJSON: `{"scope_memberships":[{"repository_instance_id":"` + f.repoID.String() + `"}]}`,
	})
	if err := f.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertRepository(store.Repository{
			RepositoryID: f.repoID.String(), RepositoryRevision: 1, ObjectFormat: "sha1",
			CurrentPath: "/tmp/" + f.repoID.String(), RecordedAtUS: f.nowUS, PayloadJSON: `{}`,
		})
	}); err != nil {
		t.Fatal(err)
	}
	rt := makeRuntimeSnapshot(t, f.dataDir, 102, f.manifest, hostwire.RecallCueGateActive)
	w, err := recall.NewWorker(recall.WorkerConfig{
		Store: f.st, DataDir: f.dataDir, Runtime: rt, Clock: func() int64 { return f.nowUS },
	})
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}
	if err := w.ProcessBatch(ctx, true); err != nil {
		t.Fatalf("ProcessBatch: %v", err)
	}

	var activeNeed model.RecallNeed
	if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		ctxs, err := recall.LoadCurrentContexts(rx, 8)
		if err != nil || len(ctxs) != 1 || len(ctxs[0].Needs) != 1 {
			t.Fatalf("expected 1 active need, err=%v", err)
		}
		activeNeed = ctxs[0].Needs[0]
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	reqID := model.NewRequestID().String()
	// 1. Blocked scope denies Claimed.
	_, outBlk, err := recall.RecordAgentResponse(
		ctx, f.st, activeNeed.RecallNeedID, model.RecallResponseRetrievalClaimed, reqID, f.nowUS+5,
		recall.LedgerTransitionOpts{
			ScopeBlocked: func(context.Context, *store.ReadTx, model.RecallNeed) (bool, error) { return true, nil },
		},
	)
	if err != nil || outBlk != recall.ResponseRepoRestricted {
		t.Fatalf("blocked claim = (%v, %v), want ResponseRepoRestricted", outBlk, err)
	}
	// 2. Valid Claimed -> idempotent Claimed -> Returned -> idempotent AlreadyReturned.
	_, outC1, err := recall.RecordAgentResponse(
		ctx, f.st, activeNeed.RecallNeedID, model.RecallResponseRetrievalClaimed, reqID, f.nowUS+6,
		recall.LedgerTransitionOpts{},
	)
	if err != nil || outC1 != recall.ResponseCommitted {
		t.Fatalf("claim = (%v, %v), want ResponseCommitted", outC1, err)
	}
	_, outR1, err := recall.RecordAgentResponse(
		ctx, f.st, activeNeed.RecallNeedID, model.RecallResponseRetrievalReturned, reqID, f.nowUS+7,
		recall.LedgerTransitionOpts{},
	)
	if err != nil || outR1 != recall.ResponseCommitted {
		t.Fatalf("return = (%v, %v), want ResponseCommitted", outR1, err)
	}
	_, outR2, err := recall.RecordAgentResponse(
		ctx, f.st, activeNeed.RecallNeedID, model.RecallResponseRetrievalClaimed, reqID, f.nowUS+8,
		recall.LedgerTransitionOpts{},
	)
	if err != nil || outR2 != recall.ResponseAlreadyReturned {
		t.Fatalf("idempotent replay = (%v, %v), want ResponseAlreadyReturned", outR2, err)
	}
	// 3. TransitionNeedTerminal retires the active need atomically.
	if err := recall.TransitionNeedTerminal(
		ctx, f.st, activeNeed.RecallNeedID, model.RecallObligationSuperseded, f.nowUS+9, nil,
	); err != nil {
		t.Fatalf("TransitionNeedTerminal: %v", err)
	}
	if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		row, err := rx.GetRecallNeed(activeNeed.RecallNeedID.String())
		if err != nil {
			return err
		}
		if row.ObligationState != string(model.RecallObligationSuperseded) {
			t.Fatalf("ObligationState = %q, want superseded", row.ObligationState)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
