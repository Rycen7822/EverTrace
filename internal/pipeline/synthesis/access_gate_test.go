package synthesis_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/segment"
	"evertrace/internal/pipeline/synthesis"
	"evertrace/internal/store"
)

type repoBlockKind int

const (
	blockDisabled repoBlockKind = iota
	blockRevoked
	blockPurged
)

func (k repoBlockKind) String() string {
	switch k {
	case blockDisabled:
		return "user_disabled"
	case blockRevoked:
		return "trust_revoked"
	case blockPurged:
		return "scope_purges"
	default:
		return "unknown"
	}
}

func seedRepoRow(
	t *testing.T,
	tx *store.Tx,
	repoID model.RepositoryID,
	disabled, revoked bool,
	nowUS int64,
) {
	t.Helper()
	if err := tx.UpsertRepository(store.Repository{
		RepositoryID:       repoID.String(),
		RepositoryRevision: 1,
		ObjectFormat:       "sha1",
		CommonDirDev:       1,
		CommonDirIno:       100,
		CurrentPath:        "/tmp/repo/" + repoID.String(),
		UserDisabled:       disabled,
		TrustRevoked:       revoked,
		RecordedAtUS:       nowUS,
		PayloadJSON:        `{}`,
	}); err != nil {
		t.Fatalf("upsert repository: %v", err)
	}
}

func applyRepoBlockTx(
	t *testing.T,
	tx *store.Tx,
	repoID model.RepositoryID,
	kind repoBlockKind,
	nowUS int64,
) {
	t.Helper()
	switch kind {
	case blockDisabled:
		seedRepoRow(t, tx, repoID, true, false, nowUS)
	case blockRevoked:
		seedRepoRow(t, tx, repoID, false, true, nowUS)
	case blockPurged:
		seedRepoRow(t, tx, repoID, false, false, nowUS)
		stmt, _, err := tx.Conn().Prepare(`
			INSERT OR REPLACE INTO scope_purges (
				repository_id, repository_revision, stage, confirmation_frontier,
				deletion_generation, next_ordinal, purge_job_id, terminal_audit_ref,
				recorded_at_us, updated_seq, payload_json
			) VALUES (?, 1, 'purged', 1, ?, 0, ?, ?, ?, ?, '{}')
		`)
		if err != nil {
			t.Fatalf("prepare scope_purges insert: %v", err)
		}
		jobID := model.NewJobID().String()
		stmt.BindText(1, repoID.String())
		stmt.BindInt64(2, tx.Seq()+1000)
		stmt.BindText(3, jobID)
		stmt.BindText(4, jobID)
		stmt.BindInt64(5, nowUS)
		stmt.BindInt64(6, tx.Seq())
		if err := stmt.Exec(); err != nil {
			stmt.Close()
			t.Fatalf("exec scope_purges insert: %v", err)
		}
		stmt.Close()
	}
}

func seedWorktreeRow(
	t *testing.T,
	tx *store.Tx,
	wtID model.WorktreeID,
	repoID model.RepositoryID,
	nowUS int64,
) {
	t.Helper()
	if err := tx.UpsertWorktree(store.Worktree{
		WorktreeID:       wtID.String(),
		WorktreeRevision: 1,
		IsCurrent:        true,
		RepositoryID:     repoID.String(),
		Kind:             "main",
		Lifecycle:        "active",
		RecordedAtUS:     nowUS,
		PayloadJSON:      `{}`,
	}); err != nil {
		t.Fatalf("upsert worktree: %v", err)
	}
}

func seedNullableRecord(
	t *testing.T,
	tx *store.Tx,
	sessionID, inst string,
	seq, tsUS int64,
	repoID *model.RepositoryID,
	wtID *model.WorktreeID,
	taskID *model.TaskID,
	suppHash *string,
	obsRole model.ObservationRole,
	text, obsJSON string,
) model.SourceObservationID {
	t.Helper()
	obsID, srcID := deriveObs(t, inst, "r1", fmt.Sprintf("%s:%d:%s", sessionID, seq, obsRole))
	if obsJSON == "" {
		obsJSON = `{}`
	}
	var rStr, wStr, tStr *string
	if repoID != nil {
		s := repoID.String()
		rStr = &s
	}
	if wtID != nil {
		s := wtID.String()
		wStr = &s
	}
	if taskID != nil {
		s := taskID.String()
		tStr = &s
	}
	if err := tx.UpsertSourceRecord(store.SourceRecord{
		SourceObservationID:  obsID.String(),
		SourceReceiptID:      srcID.String(),
		SourceInstanceID:     inst,
		SourceRevision:       "r1",
		SourceRecordIdentity: fmt.Sprintf("rec:%d", seq),
		SourceSessionRef:     sessionID,
		SourceKind:           string(model.EvidenceSourceCodexSessionJSONL),
		ObservationRole:      string(obsRole),
		ArchiveMode:          "external_indexed",
		SourceSequence:       seq,
		CasRef:               "cas:test",
		ProtectedLength:      int64(len(text)),
		OriginalLength:       int64(len(text)),
		EventTimeUS:          tsUS,
		RecordedAtUS:         tsUS,
		RepositoryID:         rStr,
		WorktreeID:           wStr,
		TaskID:               tStr,
		SurfaceText:          strPtr(text),
		SuppressionRefHash:   suppHash,
		ReceiptJSON:          `{}`,
		ObservationJSON:      obsJSON,
	}); err != nil {
		t.Fatalf("seed nullable record: %v", err)
	}
	return obsID
}

func seedNullableClosedEpisode(
	t *testing.T,
	tx *store.Tx,
	sessionID string,
	taskID model.TaskID,
	wsID model.WorkstreamID,
	repoID *model.RepositoryID,
	wtID *model.WorktreeID,
	wm uint64,
	label, goal string,
	obsRefs []model.SourceObservationID,
	occurredUS int64,
) model.WorkEpisode {
	t.Helper()
	sorted := append([]model.SourceObservationID(nil), obsRefs...)
	for i := 0; i < len(sorted); i++ {
		for j := i + 1; j < len(sorted); j++ {
			if sorted[i] > sorted[j] {
				sorted[i], sorted[j] = sorted[j], sorted[i]
			}
		}
	}
	epID, err := segment.DeterministicSessionEpisodeID(sessionID, sorted[0], sorted[len(sorted)-1])
	if err != nil {
		t.Fatal(err)
	}
	ep := model.WorkEpisode{
		EpisodeID:            epID,
		RevisionID:           model.NewRevisionID(),
		RevisionGeneration:   1,
		TaskID:               taskID,
		WorkstreamID:         wsID,
		RepositoryInstanceID: repoID,
		WorktreeInstanceID:   wtID,
		PhaseContract: model.PhaseContract{
			LocalGoal:               goal,
			PhaseKind:               model.PhaseImplement,
			PhaseLabel:              label,
			PrimaryTargets:          codec.NonNilSlice[string]{},
			EntryConditions:         codec.NonNilSlice[string]{},
			AcceptanceBoundary:      "done",
			ExpectedStateTransition: "done",
		},
		LifecycleStatus:       model.EpisodeClosed,
		BoundaryStatus:        model.BoundaryConfirmed,
		SourceWatermark:       wm,
		SemanticWatermark:     0,
		ConfirmationWatermark: wm,
		SessionIDs:            codec.NonNilSlice[string]{sessionID},
		PendingSemanticDelta: &model.PendingSemanticInterval{
			AfterWatermark:   0,
			ThroughWatermark: wm,
		},
		CaptureSummary:        model.DefaultCaptureSummary(),
		SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID](sorted),
	}
	if err := ep.Validate(); err != nil {
		t.Fatalf("episode validate: %v", err)
	}
	raw, err := codec.MarshalCanonical(ep)
	if err != nil {
		t.Fatal(err)
	}
	var rStr, wStr *string
	if repoID != nil {
		s := repoID.String()
		rStr = &s
	}
	if wtID != nil {
		s := wtID.String()
		wStr = &s
	}
	if err := tx.UpsertWorkEpisode(store.WorkEpisode{
		RevisionID:        ep.RevisionID.String(),
		EpisodeID:         ep.EpisodeID.String(),
		IsCurrent:         true,
		TaskID:            ep.TaskID.String(),
		WorkstreamID:      ep.WorkstreamID.String(),
		RepositoryID:      rStr,
		WorktreeID:        wStr,
		LifecycleStatus:   string(ep.LifecycleStatus),
		BoundaryStatus:    string(ep.BoundaryStatus),
		SourceWatermark:   int64(ep.SourceWatermark),
		SemanticWatermark: 0,
		OccurredAtUS:      occurredUS,
		IngestedAtUS:      occurredUS,
		PayloadJSON:       string(raw),
	}, sessionID); err != nil {
		t.Fatalf("upsert nullable episode: %v", err)
	}
	return ep
}

func makeLeasedSynthesisJob(
	t *testing.T,
	cfg config.Config,
	cfgHash [32]byte,
	ep model.WorkEpisode,
	nowUS int64,
) store.Job {
	t.Helper()
	budget, err := synthesis.SynthesisBudget(cfg.Llm, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	budgetBytes, err := codec.MarshalCanonical(budget)
	if err != nil {
		t.Fatal(err)
	}
	modelID := cfg.Llm.Model
	leaseUntil := nowUS + int64(time.Minute/time.Microsecond)
	return store.Job{
		JobID:             model.NewJobID().String(),
		IdempotencyKey:    fmt.Sprintf("%s:%s:%d:%d", synthesis.JobKind, ep.RevisionID, ep.SemanticWatermark, ep.SourceWatermark),
		Kind:              synthesis.JobKind,
		TargetRevision:    ep.RevisionID.String(),
		TargetWatermark:   int64(ep.SourceWatermark),
		TargetGeneration:  int64(ep.RevisionGeneration),
		AlgorithmRevision: synthesis.JobKind,
		ModelID:           &modelID,
		Priority:          0,
		State:             "leased",
		Attempt:           1,
		LeaseUntilUS:      &leaseUntil,
		ConfigHash:        cfgHash,
		BudgetJSON:        string(budgetBytes),
		OccurredAtUS:      nowUS,
	}
}

func assertZeroSynthesisArtifacts(t *testing.T, st *store.Store) {
	t.Helper()
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		for _, tbl := range []string{"semantic_digests", "search_docs", "derivation_runs"} {
			stmt, _, err := rx.Conn().Prepare(`SELECT COUNT(*) FROM ` + tbl)
			if err != nil {
				return err
			}
			var n int64
			if stmt.Step() {
				n = stmt.ColumnInt64(0)
			}
			stepErr := stmt.Err()
			stmt.Close()
			if stepErr != nil {
				return stepErr
			}
			if n != 0 {
				t.Fatalf("expected 0 rows in %s, got %d", tbl, n)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("verify zero synthesis artifacts: %v", err)
	}
}

func validSummaryResponseJSON() string {
	return `{
		"approach": "1. Investigated issue and ran verification.",
		"key_insight": "Gate must reject blocked controlling repos before commit.",
		"outcome_score": 88,
		"has_exploration": false,
		"has_user_correction": false,
		"decision_delta": [],
		"failed_routes": [],
		"outcome_delta": [{"label":"Result","value":"ok","evidence_indices":[2]}],
		"open_loops": [],
		"resolved_items": [],
		"progress_delta": [{"label":"Work","value":"done","evidence_indices":[0]}],
		"omissions": [],
		"completeness": "complete",
		"atoms": []
	}`
}

func TestAccessGate_NullRepoEpisodeBlockedSourcesWorktreeSessionsTaskClosure(t *testing.T) {
	ctx := context.Background()
	nowUS := int64(300_000_000)
	var cfgHash [32]byte
	cfgHash[0] = 0x91

	type linkCase struct {
		name  string
		setup func(
			t *testing.T,
			tx *store.Tx,
			sess, inst string,
			blockedRepo model.RepositoryID,
			blockedWT model.WorktreeID,
			taskID model.TaskID,
			wsID model.WorkstreamID,
		) model.WorkEpisode
	}

	seedRichObs := func(
		t *testing.T,
		tx *store.Tx,
		sess, inst string,
		recRepo *model.RepositoryID,
		recWT *model.WorktreeID,
	) []model.SourceObservationID {
		t.Helper()
		o1 := seedNullableRecord(t, tx, sess, inst, 1, nowUS-30_000_000, recRepo, recWT, nil, nil,
			model.ObservationRoleMessage,
			codexUserJSON("Analyze the full authentication implementation and check all access gates carefully"), "")
		o2 := seedNullableRecord(t, tx, sess, inst, 2, nowUS-20_000_000, recRepo, recWT, nil, nil,
			model.ObservationRoleOther,
			codexToolCallJSON("run_command", `{"command":"go test ./internal/pipeline/synthesis/..."}`),
			`{"source_role":"tool","content_trust":"observed"}`)
		o3 := seedNullableRecord(t, tx, sess, inst, 3, nowUS-10_000_000, recRepo, recWT, nil, nil,
			model.ObservationRoleOther,
			codexToolOutJSON("exit_code=0 ok evertrace/internal/pipeline/synthesis"),
			`{"source_role":"tool","content_trust":"observed"}`)
		return []model.SourceObservationID{o1, o2, o3}
	}

	cases := []linkCase{
		{
			name: "source_records_repository_id",
			setup: func(t *testing.T, tx *store.Tx, sess, inst string, bRepo model.RepositoryID,
				_ model.WorktreeID, taskID model.TaskID, wsID model.WorkstreamID) model.WorkEpisode {
				obs := seedRichObs(t, tx, sess, inst, &bRepo, nil)
				return seedNullableClosedEpisode(t, tx, sess, taskID, wsID, nil, nil, 10,
					"NullRepoSrcRepo", "Fix auth gate", obs, nowUS-10_000_000)
			},
		},
		{
			name: "source_records_worktree_id",
			setup: func(t *testing.T, tx *store.Tx, sess, inst string, bRepo model.RepositoryID,
				bWT model.WorktreeID, taskID model.TaskID, wsID model.WorkstreamID) model.WorkEpisode {
				seedWorktreeRow(t, tx, bWT, bRepo, nowUS-40_000_000)
				obs := seedRichObs(t, tx, sess, inst, nil, &bWT)
				return seedNullableClosedEpisode(t, tx, sess, taskID, wsID, nil, nil, 10,
					"NullRepoSrcWT", "Fix auth gate", obs, nowUS-10_000_000)
			},
		},
		{
			name: "source_records_session_resolved_repo",
			setup: func(t *testing.T, tx *store.Tx, sess, inst string, bRepo model.RepositoryID,
				_ model.WorktreeID, taskID model.TaskID, wsID model.WorkstreamID) model.WorkEpisode {
				rStr := bRepo.String()
				if err := tx.UpsertSession(store.Session{
					SourceKey:               inst,
					SessionID:               sess,
					SourceInstanceID:        &inst,
					Revision:                1,
					SourcePath:              "/tmp/" + sess + ".jsonl",
					SourceFormat:            "codex_jsonl",
					SourceRevision:          "r1",
					SourceFingerprint:       "fp-" + sess,
					MetadataState:           "indexed",
					BodyState:               "imported",
					WorkspaceResolutionKind: "repository",
					ResolvedRepositoryID:    &rStr,
					UpdatedAtUS:             nowUS,
					MetadataJSON:            `{}`,
				}); err != nil {
					t.Fatalf("upsert session: %v", err)
				}
				obs := seedRichObs(t, tx, sess, inst, nil, nil)
				return seedNullableClosedEpisode(t, tx, sess, taskID, wsID, nil, nil, 10,
					"NullRepoSessRepo", "Fix auth gate", obs, nowUS-10_000_000)
			},
		},
		{
			name: "source_records_session_worktree",
			setup: func(t *testing.T, tx *store.Tx, sess, inst string, bRepo model.RepositoryID,
				bWT model.WorktreeID, taskID model.TaskID, wsID model.WorkstreamID) model.WorkEpisode {
				seedWorktreeRow(t, tx, bWT, bRepo, nowUS-40_000_000)
				wStr := bWT.String()
				if err := tx.UpsertSession(store.Session{
					SourceKey:               sess,
					SessionID:               sess,
					Revision:                1,
					SourcePath:              "/tmp/" + sess + ".jsonl",
					SourceFormat:            "codex_jsonl",
					SourceRevision:          "r1",
					SourceFingerprint:       "fp-" + sess,
					MetadataState:           "indexed",
					BodyState:               "imported",
					WorkspaceResolutionKind: "repository",
					ProspectiveWorktreeID:   &wStr,
					UpdatedAtUS:             nowUS,
					MetadataJSON:            `{}`,
				}); err != nil {
					t.Fatalf("upsert session: %v", err)
				}
				obs := seedRichObs(t, tx, sess, inst, nil, nil)
				return seedNullableClosedEpisode(t, tx, sess, taskID, wsID, nil, nil, 10,
					"NullRepoSessWT", "Fix auth gate", obs, nowUS-10_000_000)
			},
		},
		{
			name: "episode_worktree_id",
			setup: func(t *testing.T, tx *store.Tx, sess, inst string, bRepo model.RepositoryID,
				bWT model.WorktreeID, taskID model.TaskID, wsID model.WorkstreamID) model.WorkEpisode {
				seedWorktreeRow(t, tx, bWT, bRepo, nowUS-40_000_000)
				obs := seedRichObs(t, tx, sess, inst, nil, nil)
				return seedNullableClosedEpisode(t, tx, sess, taskID, wsID, nil, &bWT, 10,
					"NullRepoEpWT", "Fix auth gate", obs, nowUS-10_000_000)
			},
		},
		{
			name: "task_closure_workstreams",
			setup: func(t *testing.T, tx *store.Tx, sess, inst string, bRepo model.RepositoryID,
				_ model.WorktreeID, taskID model.TaskID, wsID model.WorkstreamID) model.WorkEpisode {
				rStr := bRepo.String()
				if err := tx.UpsertWorkstream(store.Workstream{
					RevisionID:   model.NewRevisionID().String(),
					WorkstreamID: wsID.String(),
					IsCurrent:    true,
					TaskID:       taskID.String(),
					RepositoryID: &rStr,
					Status:       "active",
					PayloadJSON:  `{}`,
				}); err != nil {
					t.Fatalf("upsert workstream: %v", err)
				}
				obs := seedRichObs(t, tx, sess, inst, nil, nil)
				return seedNullableClosedEpisode(t, tx, sess, taskID, wsID, nil, nil, 10,
					"TaskWS", "Fix auth gate", obs, nowUS-10_000_000)
			},
		},
		{
			name: "task_closure_sibling_work_episode",
			setup: func(t *testing.T, tx *store.Tx, sess, inst string, bRepo model.RepositoryID,
				bWT model.WorktreeID, taskID model.TaskID, wsID model.WorkstreamID) model.WorkEpisode {
				sibObs := seedNullableRecord(t, tx, sess+"-sib", inst+"-sib", 1, nowUS-45_000_000,
					&bRepo, &bWT, nil, nil, model.ObservationRoleMessage, codexUserJSON("sibling"), "")
				_ = seedNullableClosedEpisode(t, tx, sess+"-sib", taskID, wsID, &bRepo, &bWT, 5,
					"Sibling", "Sibling ep", []model.SourceObservationID{sibObs}, nowUS-45_000_000)
				obs := seedRichObs(t, tx, sess, inst, nil, nil)
				return seedNullableClosedEpisode(t, tx, sess, taskID, wsID, nil, nil, 10,
					"TaskSibEp", "Fix auth gate", obs, nowUS-10_000_000)
			},
		},
		{
			name: "task_closure_work_attempts",
			setup: func(t *testing.T, tx *store.Tx, sess, inst string, bRepo model.RepositoryID,
				_ model.WorktreeID, taskID model.TaskID, wsID model.WorkstreamID) model.WorkEpisode {
				rStr := bRepo.String()
				if err := tx.UpsertWorkAttempt(store.WorkAttempt{
					RevisionID:      model.NewRevisionID().String(),
					AttemptID:       model.NewAttemptID().String(),
					IsCurrent:       true,
					TaskID:          taskID.String(),
					WorkstreamID:    wsID.String(),
					RepositoryID:    &rStr,
					LifecycleStatus: "completed",
					PayloadJSON:     `{}`,
				}); err != nil {
					t.Fatalf("upsert work_attempt: %v", err)
				}
				obs := seedRichObs(t, tx, sess, inst, nil, nil)
				return seedNullableClosedEpisode(t, tx, sess, taskID, wsID, nil, nil, 10,
					"TaskAttempt", "Fix auth gate", obs, nowUS-10_000_000)
			},
		},
		{
			name: "task_closure_work_bindings",
			setup: func(t *testing.T, tx *store.Tx, sess, inst string, bRepo model.RepositoryID,
				_ model.WorktreeID, taskID model.TaskID, wsID model.WorkstreamID) model.WorkEpisode {
				tStr := taskID.String()
				rStr := bRepo.String()
				if err := tx.UpsertWorkBinding(store.WorkBinding{
					RecordID:        "wb:" + model.NewRevisionID().String(),
					RecordKind:      "work_binding",
					ObjectID:        "wb-obj-1",
					RevisionID:      model.NewRevisionID().String(),
					Generation:      1,
					IsCurrent:       true,
					PrimaryTaskID:   &tStr,
					RepositoryID:    &rStr,
					ResolutionState: "resolved",
					RecordedAtUS:    nowUS - 35_000_000,
					PayloadJSON:     `{}`,
				}); err != nil {
					t.Fatalf("upsert work_binding: %v", err)
				}
				obs := seedRichObs(t, tx, sess, inst, nil, nil)
				return seedNullableClosedEpisode(t, tx, sess, taskID, wsID, nil, nil, 10,
					"TaskBinding", "Fix auth gate", obs, nowUS-10_000_000)
			},
		},
		{
			name: "task_closure_tasks_scope_memberships_worktree",
			setup: func(t *testing.T, tx *store.Tx, sess, inst string, bRepo model.RepositoryID,
				bWT model.WorktreeID, taskID model.TaskID, wsID model.WorkstreamID) model.WorkEpisode {
				seedWorktreeRow(t, tx, bWT, bRepo, nowUS-40_000_000)
				payload := fmt.Sprintf(`{"scope_memberships":[{"worktree_instance_ids":[%q]}]}`, bWT.String())
				if err := tx.UpsertTask(store.Task{
					RevisionID:    model.NewRevisionID().String(),
					TaskID:        taskID.String(),
					IsCurrent:     true,
					Lifecycle:     "active",
					CanonicalGoal: "Check task scope memberships",
					CreatedAtUS:   nowUS - 40_000_000,
					OccurredAtUS:  nowUS - 40_000_000,
					IngestedAtUS:  nowUS - 40_000_000,
					PayloadJSON:   payload,
				}); err != nil {
					t.Fatalf("upsert task: %v", err)
				}
				obs := seedRichObs(t, tx, sess, inst, nil, nil)
				return seedNullableClosedEpisode(t, tx, sess, taskID, wsID, nil, nil, 10,
					"TaskScopeWT", "Fix auth gate", obs, nowUS-10_000_000)
			},
		},
	}

	for _, bk := range []repoBlockKind{blockDisabled, blockRevoked, blockPurged} {
		for _, tc := range cases {
			t.Run(bk.String()+"/"+tc.name, func(t *testing.T) {
				st := openTestStore(t)
				blockedRepo := model.NewRepositoryID()
				blockedWT := model.NewWorktreeID()
				taskID := model.NewTaskID()
				wsID := model.NewWorkstreamID()

				var ep model.WorkEpisode
				if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
					applyRepoBlockTx(t, tx, blockedRepo, bk, nowUS-50_000_000)
					ep = tc.setup(t, tx, "sess-"+tc.name, "inst-"+tc.name, blockedRepo, blockedWT, taskID, wsID)
					return nil
				}); err != nil {
					t.Fatal(err)
				}

				var httpCalls atomic.Int32
				client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
					httpCalls.Add(1)
					writeChatJSON(w, validSummaryResponseJSON(), 200, 80)
				})

				// 1. PlanJobs MUST return 0 jobs.
				planned, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, 5*time.Minute, nowUS, 8)
				if err != nil {
					t.Fatalf("PlanJobs err: %v", err)
				}
				if len(planned) != 0 {
					t.Fatalf("PlanJobs planned %d job(s) for blocked %s/%s, want 0", len(planned), bk, tc.name)
				}

				// 2. Direct ExecuteJob with admit == nil MUST abort with ErrBaseConflict, 0 HTTP, 0 artifacts.
				leased := makeLeasedSynthesisJob(t, cfg, cfgHash, ep, nowUS)
				if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
					return tx.UpsertJob(leased)
				}); err != nil {
					t.Fatal(err)
				}
				_, err = synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, leased, cfgHash, 5*time.Minute, nowUS, nil)
				if !errors.Is(err, synthesis.ErrBaseConflict) {
					t.Fatalf("ExecuteJob err = %v, want ErrBaseConflict", err)
				}
				if got := httpCalls.Load(); got != 0 {
					t.Fatalf("expected 0 outbound LLM HTTP calls, got %d", got)
				}
				assertZeroSynthesisArtifacts(t, st)
			})
		}
	}
}

func TestAccessGate_TrivialMicroEpisodeBlockedRepoAndWriteTxTOCTOU(t *testing.T) {
	ctx := context.Background()
	nowUS := int64(310_000_000)
	var cfgHash [32]byte
	cfgHash[0] = 0x92

	for _, bk := range []repoBlockKind{blockDisabled, blockRevoked, blockPurged} {
		t.Run("PreBlocked/"+bk.String(), func(t *testing.T) {
			st := openTestStore(t)
			repoID := model.NewRepositoryID()
			wtID := model.NewWorktreeID()
			taskID := model.NewTaskID()
			wsID := model.NewWorkstreamID()

			var ep model.WorkEpisode
			if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
				applyRepoBlockTx(t, tx, repoID, bk, nowUS-50_000_000)
				o1 := seedRecord(t, tx, "sess-micro-blk", "inst-mb", 1, nowUS-20_000_000,
					repoID, wtID, model.ObservationRoleMessage, codexUserJSON("ok"), "", nil)
				o2 := seedRecord(t, tx, "sess-micro-blk", "inst-mb", 2, nowUS-10_000_000,
					repoID, wtID, model.ObservationRoleMessage, codexAgentJSON("done"), "", nil)
				ep = seedClosedEpisode(t, tx, "sess-micro-blk", taskID, wsID, repoID, wtID, 10,
					"Micro", "Short note", nil, []model.SourceObservationID{o1, o2}, nowUS-10_000_000)
				return nil
			}); err != nil {
				t.Fatal(err)
			}

			var httpCalls atomic.Int32
			client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
				httpCalls.Add(1)
				http.Error(w, "unexpected HTTP", http.StatusInternalServerError)
			})

			planned, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, 5*time.Minute, nowUS, 8)
			if err != nil || len(planned) != 0 {
				t.Fatalf("PlanJobs for blocked micro-episode: len=%d err=%v, want 0", len(planned), err)
			}

			leased := makeLeasedSynthesisJob(t, cfg, cfgHash, ep, nowUS)
			if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
				return tx.UpsertJob(leased)
			}); err != nil {
				t.Fatal(err)
			}

			_, err = synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, leased, cfgHash, 5*time.Minute, nowUS, nil)
			if !errors.Is(err, synthesis.ErrBaseConflict) {
				t.Fatalf("ExecuteJob blocked micro-episode err = %v, want ErrBaseConflict", err)
			}
			if httpCalls.Load() != 0 {
				t.Fatalf("expected 0 HTTP calls, got %d", httpCalls.Load())
			}
			assertZeroSynthesisArtifacts(t, st)
		})

		// Prove commitTrivialMicroEpisode re-verifies inside its own WithWriteTx!
		t.Run("WriteTxTOCTOU/"+bk.String(), func(t *testing.T) {
			st := openTestStore(t)
			repoID := model.NewRepositoryID()
			wtID := model.NewWorktreeID()
			taskID := model.NewTaskID()
			wsID := model.NewWorkstreamID()

			if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
				seedRepoRow(t, tx, repoID, false, false, nowUS-50_000_000)
				o1 := seedRecord(t, tx, "sess-micro-race", "inst-mr", 1, nowUS-20_000_000,
					repoID, wtID, model.ObservationRoleMessage, codexUserJSON("hi"), "", nil)
				_ = seedClosedEpisode(t, tx, "sess-micro-race", taskID, wsID, repoID, wtID, 10,
					"MicroRace", "Short note", nil, []model.SourceObservationID{o1}, nowUS-10_000_000)
				return nil
			}); err != nil {
				t.Fatal(err)
			}

			client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "unexpected HTTP", http.StatusInternalServerError)
			})
			planned, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, 5*time.Minute, nowUS, 8)
			if err != nil || len(planned) != 1 {
				t.Fatalf("PlanJobs allowed micro-episode: len=%d err=%v", len(planned), err)
			}
			leased := planned[0]
			leased.State = "leased"
			leaseUntil := nowUS + int64(time.Minute/time.Microsecond)
			leased.LeaseUntilUS = &leaseUntil
			if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
				return tx.UpsertJob(leased)
			}); err != nil {
				t.Fatal(err)
			}

			// Flip repo to blocked INSIDE admitCheck right before returning nil,
			// so only commitTrivialMicroEpisode's WithWriteTx gate can stop the commit!
			admitMutate := func(admitCtx context.Context, _ []string) error {
				return st.WithWriteTx(admitCtx, func(tx *store.Tx) error {
					applyRepoBlockTx(t, tx, repoID, bk, nowUS)
					return nil
				})
			}

			_, err = synthesis.ExecuteJob(
				ctx, st, client, nil, nil, cfg, leased, cfgHash, 5*time.Minute, nowUS, admitMutate,
			)
			if !errors.Is(err, synthesis.ErrBaseConflict) {
				t.Fatalf("commitTrivialMicroEpisode TOCTOU err = %v, want ErrBaseConflict", err)
			}
			assertZeroSynthesisArtifacts(t, st)
		})
	}
}

func TestAccessGate_RetryFailedJobsExcludesBlockedReposAndSuppressedObs(t *testing.T) {
	ctx := context.Background()
	nowUS := int64(320_000_000)
	var cfgHash [32]byte
	cfgHash[0] = 0x93

	for _, bk := range []repoBlockKind{blockDisabled, blockRevoked, blockPurged} {
		for _, nullEpRepo := range []bool{false, true} {
			name := bk.String()
			if nullEpRepo {
				name += "/null_repo_via_source"
			} else {
				name += "/direct_repo"
			}
			t.Run(name, func(t *testing.T) {
				st := openTestStore(t)
				repoID := model.NewRepositoryID()
				wtID := model.NewWorktreeID()
				taskID := model.NewTaskID()
				wsID := model.NewWorkstreamID()

				if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
					seedRepoRow(t, tx, repoID, false, false, nowUS-50_000_000)
					o1 := seedNullableRecord(t, tx, "sess-retry", "inst-retry", 1, nowUS-30_000_000,
						&repoID, &wtID, nil, nil, model.ObservationRoleMessage,
						codexUserJSON("Investigate synthesis failure retry behavior when repo access changes"), "")
					o2 := seedNullableRecord(t, tx, "sess-retry", "inst-retry", 2, nowUS-20_000_000,
						&repoID, &wtID, nil, nil, model.ObservationRoleOther,
						codexToolCallJSON("run_command", `{"command":"go test ./..."}`),
						`{"source_role":"tool","content_trust":"observed"}`)
					o3 := seedNullableRecord(t, tx, "sess-retry", "inst-retry", 3, nowUS-10_000_000,
						&repoID, &wtID, nil, nil, model.ObservationRoleOther,
						codexToolOutJSON("ok"), `{"source_role":"tool","content_trust":"observed"}`)
					var epRepo *model.RepositoryID
					var epWT *model.WorktreeID
					if !nullEpRepo {
						epRepo = &repoID
						epWT = &wtID
					}
					_ = seedNullableClosedEpisode(t, tx, "sess-retry", taskID, wsID, epRepo, epWT, 10,
						"Retry", "Retry access gate", []model.SourceObservationID{o1, o2, o3}, nowUS-10_000_000)
					return nil
				}); err != nil {
					t.Fatal(err)
				}

				client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
					http.Error(w, "upstream 503", http.StatusServiceUnavailable)
				})
				planned, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, 5*time.Minute, nowUS, 8)
				if err != nil || len(planned) != 1 {
					t.Fatalf("PlanJobs: len=%d err=%v", len(planned), err)
				}
				leased := planned[0]
				leased.State = "leased"
				leaseUntil := nowUS + int64(time.Minute/time.Microsecond)
				leased.LeaseUntilUS = &leaseUntil
				if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
					return tx.UpsertJob(leased)
				}); err != nil {
					t.Fatal(err)
				}

				failOut, err := synthesis.ExecuteJob(
					ctx, st, client, nil, nil, cfg, leased, cfgHash, 5*time.Minute, nowUS, nil,
				)
				if err != nil || failOut.Job.State != "failed" || failOut.Job.BackoffUntilUS == nil {
					t.Fatalf("expected failed job with backoff, got out=%+v err=%v", failOut, err)
				}
				retryTime := *failOut.Job.BackoffUntilUS + 1

				// Confirm retryable while repo is still allowed.
				if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
					retries, err := synthesis.RetryFailedJobs(rx, cfg.Llm, cfgHash, 5*time.Minute, retryTime, 8)
					if err != nil || len(retries) != 1 {
						t.Fatalf("expected 1 retry while allowed, got len=%d err=%v", len(retries), err)
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}

				// Now block repo and verify RetryFailedJobs re-queues 0 jobs!
				if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
					applyRepoBlockTx(t, tx, repoID, bk, retryTime)
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
					retries, err := synthesis.RetryFailedJobs(rx, cfg.Llm, cfgHash, 5*time.Minute, retryTime, 8)
					if err != nil {
						return err
					}
					if len(retries) != 0 {
						t.Fatalf("RetryFailedJobs re-queued %d job(s) for blocked %s, want 0", len(retries), name)
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestAccessGate_MidFlightBlockAbortsPhaseCCommitTx(t *testing.T) {
	ctx := context.Background()
	nowUS := int64(330_000_000)
	var cfgHash [32]byte
	cfgHash[0] = 0x94

	seedAllowedRich := func(t *testing.T, st *store.Store, sess string, nullEpRepo bool) model.RepositoryID {
		t.Helper()
		repoID := model.NewRepositoryID()
		wtID := model.NewWorktreeID()
		taskID := model.NewTaskID()
		wsID := model.NewWorkstreamID()
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			seedRepoRow(t, tx, repoID, false, false, nowUS-50_000_000)
			o1 := seedNullableRecord(t, tx, sess, "inst-mid", 1, nowUS-30_000_000,
				&repoID, &wtID, nil, nil, model.ObservationRoleMessage,
				codexUserJSON("Verify mid-flight disable/revoke/purge aborts Phase C commit cleanly"), "")
			o2 := seedNullableRecord(t, tx, sess, "inst-mid", 2, nowUS-20_000_000,
				&repoID, &wtID, nil, nil, model.ObservationRoleOther,
				codexToolCallJSON("run_command", `{"command":"go test -race ./internal/pipeline/synthesis/..."}`),
				`{"source_role":"tool","content_trust":"observed"}`)
			o3 := seedNullableRecord(t, tx, sess, "inst-mid", 3, nowUS-10_000_000,
				&repoID, &wtID, nil, nil, model.ObservationRoleOther,
				codexToolOutJSON("exit_code=0 ok"), `{"source_role":"tool","content_trust":"observed"}`)
			var epRepo *model.RepositoryID
			var epWT *model.WorktreeID
			if !nullEpRepo {
				epRepo = &repoID
				epWT = &wtID
			}
			_ = seedNullableClosedEpisode(t, tx, sess, taskID, wsID, epRepo, epWT, 10,
				"MidFlight", "Abort commit on mid-flight block",
				[]model.SourceObservationID{o1, o2, o3}, nowUS-10_000_000)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return repoID
	}

	for _, bk := range []repoBlockKind{blockDisabled, blockRevoked, blockPurged} {
		// 1. Mid-HTTP disable/revoke/purge with admit == nil (production daemon wiring).
		t.Run("MidHTTP/"+bk.String(), func(t *testing.T) {
			st := openTestStore(t)
			repoID := seedAllowedRich(t, st, "sess-midhttp-"+bk.String(), true)

			client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
				if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
					applyRepoBlockTx(t, tx, repoID, bk, nowUS)
					return nil
				}); err != nil {
					t.Errorf("mid-HTTP block failed: %v", err)
				}
				writeChatJSON(w, validSummaryResponseJSON(), 200, 80)
			})

			planned, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, 5*time.Minute, nowUS, 8)
			if err != nil || len(planned) != 1 {
				t.Fatalf("PlanJobs: len=%d err=%v", len(planned), err)
			}
			leased := planned[0]
			leased.State = "leased"
			leaseUntil := nowUS + int64(time.Minute/time.Microsecond)
			leased.LeaseUntilUS = &leaseUntil
			if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
				return tx.UpsertJob(leased)
			}); err != nil {
				t.Fatal(err)
			}

			_, err = synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, leased, cfgHash, 5*time.Minute, nowUS, nil)
			if !errors.Is(err, synthesis.ErrBaseConflict) {
				t.Fatalf("mid-HTTP %s err = %v, want ErrBaseConflict", bk, err)
			}
			assertZeroSynthesisArtifacts(t, st)
		})

		// 2. Post-HTTP-check / Pre-Phase-C-WriteTx TOCTOU: mutate inside the final
		//    admitCheck right before returning nil, proving Phase C WithWriteTx stops it!
		t.Run("PhaseCWriteTxTOCTOU/"+bk.String(), func(t *testing.T) {
			st := openTestStore(t)
			repoID := seedAllowedRich(t, st, "sess-phasec-"+bk.String(), false)

			var httpDone atomic.Bool
			client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
				httpDone.Store(true)
				writeChatJSON(w, validSummaryResponseJSON(), 200, 80)
			})

			planned, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, 5*time.Minute, nowUS, 8)
			if err != nil || len(planned) != 1 {
				t.Fatalf("PlanJobs: len=%d err=%v", len(planned), err)
			}
			leased := planned[0]
			leased.State = "leased"
			leaseUntil := nowUS + int64(time.Minute/time.Microsecond)
			leased.LeaseUntilUS = &leaseUntil
			if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
				return tx.UpsertJob(leased)
			}); err != nil {
				t.Fatal(err)
			}

			admitMutateAfterHTTP := func(admitCtx context.Context, _ []string) error {
				if !httpDone.Load() {
					return nil
				}
				return st.WithWriteTx(admitCtx, func(tx *store.Tx) error {
					applyRepoBlockTx(t, tx, repoID, bk, nowUS)
					return nil
				})
			}

			_, err = synthesis.ExecuteJob(
				ctx, st, client, nil, nil, cfg, leased, cfgHash, 5*time.Minute, nowUS, admitMutateAfterHTTP,
			)
			if !errors.Is(err, synthesis.ErrBaseConflict) {
				t.Fatalf("Phase C WriteTx TOCTOU %s err = %v, want ErrBaseConflict", bk, err)
			}
			assertZeroSynthesisArtifacts(t, st)
		})
	}
}

func TestAccessGate_SuppressionHashesAndObjectDeletionsBlockAllPaths(t *testing.T) {
	ctx := context.Background()
	nowUS := int64(340_000_000)
	var cfgHash [32]byte
	cfgHash[0] = 0x95

	for _, mode := range []string{"suppression_hashes", "object_deletions", "session_revoked"} {
		t.Run(mode, func(t *testing.T) {
			st := openTestStore(t)
			repoID := model.NewRepositoryID()
			wtID := model.NewWorktreeID()
			taskID := model.NewTaskID()
			wsID := model.NewWorkstreamID()

			var ep model.WorkEpisode
			var obs1 model.SourceObservationID
			if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
				seedRepoRow(t, tx, repoID, false, false, nowUS-50_000_000)
				obs1 = seedNullableRecord(t, tx, "sess-"+mode, "inst-"+mode, 1, nowUS-30_000_000,
					&repoID, &wtID, nil, nil, model.ObservationRoleMessage,
					codexUserJSON("Verify suppressed observations and deleted tombstones block synthesis"), "")
				o2 := seedNullableRecord(t, tx, "sess-"+mode, "inst-"+mode, 2, nowUS-20_000_000,
					&repoID, &wtID, nil, nil, model.ObservationRoleOther,
					codexToolCallJSON("run_command", `{"command":"go test ./..."}`),
					`{"source_role":"tool","content_trust":"observed"}`)
				o3 := seedNullableRecord(t, tx, "sess-"+mode, "inst-"+mode, 3, nowUS-10_000_000,
					&repoID, &wtID, nil, nil, model.ObservationRoleOther,
					codexToolOutJSON("ok"), `{"source_role":"tool","content_trust":"observed"}`)
				ep = seedNullableClosedEpisode(t, tx, "sess-"+mode, taskID, wsID, &repoID, &wtID, 10,
					"Suppressed", "Must block suppressed obs",
					[]model.SourceObservationID{obs1, o2, o3}, nowUS-10_000_000)

				sum := sha256.Sum256([]byte("evertrace.suppression_ref.v1:" + obs1.String()))
				obsHash := hex.EncodeToString(sum[:])

				switch mode {
				case "suppression_hashes":
					stmt, _, err := tx.Conn().Prepare(`
						INSERT INTO suppression_hashes (ref_hash, target_kind, target_id)
						VALUES (?, 'atom', ?)
					`)
					if err != nil {
						return err
					}
					stmt.BindText(1, obsHash)
					stmt.BindText(2, model.NewAtomID().String())
					err = stmt.Exec()
					stmt.Close()
					return err

				case "object_deletions":
					payload, _ := json.Marshal(map[string]any{
						"default_retrieval_suppression_ref_hashes": []string{obsHash},
					})
					stmt, _, err := tx.Conn().Prepare(`
						INSERT INTO object_deletions (
							target_kind, target_id, phase, deletion_generation,
							purge_job_id, purge_job_audit_ref, semantic_kind_hash,
							canonical_payload_hash, scope_identity_hash,
							source_derivation_guard_hash, exact_revision_ids_json,
							recorded_at_us, updated_seq, payload_json
						) VALUES (
							'atom', ?, 'purged', 1, ?, ?, 'h1', 'h2', 'h3', 'h4', '[]', ?, ?, ?
						)
					`)
					if err != nil {
						return err
					}
					jobID := model.NewJobID().String()
					stmt.BindText(1, model.NewAtomID().String())
					stmt.BindText(2, jobID)
					stmt.BindText(3, jobID)
					stmt.BindInt64(4, nowUS)
					stmt.BindInt64(5, tx.Seq())
					stmt.BindText(6, string(payload))
					err = stmt.Exec()
					stmt.Close()
					return err

				case "session_revoked":
					revoked := "revoked"
					inst := "inst-" + mode
					return tx.UpsertSession(store.Session{
						SourceKey:               inst,
						SessionID:               "sess-" + mode,
						SourceInstanceID:        &inst,
						Revision:                1,
						SourcePath:              "/tmp/revoked.jsonl",
						SourceFormat:            "codex_jsonl",
						SourceRevision:          "r1",
						SourceFingerprint:       "fp-rev",
						MetadataState:           "indexed",
						BodyState:               "blocked_unapproved",
						AccessDecision:          &revoked,
						WorkspaceResolutionKind: "repository",
						UpdatedAtUS:             nowUS,
						MetadataJSON:            `{}`,
					})
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}

			var httpCalls atomic.Int32
			client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
				httpCalls.Add(1)
				writeChatJSON(w, validSummaryResponseJSON(), 200, 80)
			})

			planned, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, 5*time.Minute, nowUS, 8)
			if err != nil || len(planned) != 0 {
				t.Fatalf("PlanJobs for %s: len=%d err=%v, want 0", mode, len(planned), err)
			}

			leased := makeLeasedSynthesisJob(t, cfg, cfgHash, ep, nowUS)
			if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
				return tx.UpsertJob(leased)
			}); err != nil {
				t.Fatal(err)
			}
			_, err = synthesis.ExecuteJob(ctx, st, client, nil, nil, cfg, leased, cfgHash, 5*time.Minute, nowUS, nil)
			if !errors.Is(err, synthesis.ErrBaseConflict) {
				t.Fatalf("ExecuteJob for %s err = %v, want ErrBaseConflict", mode, err)
			}
			if httpCalls.Load() != 0 {
				t.Fatalf("expected 0 HTTP calls for %s, got %d", mode, httpCalls.Load())
			}
			assertZeroSynthesisArtifacts(t, st)
		})
	}
}
