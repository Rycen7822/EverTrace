package synthesis_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/memory/pipeline/synthesis"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
)

type repoBlockKind int

const (
	blockDisabled repoBlockKind = iota
	blockRevoked
	blockPurged
)

func (k repoBlockKind) String() string {
	return [...]string{"user_disabled", "trust_revoked", "scope_purges"}[k]
}

func seedRepoRow(t *testing.T, tx *store.Tx, repoID model.RepositoryID, disabled, revoked bool, nowUS int64) {
	t.Helper()
	if err := tx.UpsertRepository(store.Repository{
		RepositoryID: repoID.String(), RepositoryRevision: 1, ObjectFormat: "sha1",
		CommonDirDev: 1, CommonDirIno: 100, CurrentPath: "/tmp/repo/" + repoID.String(),
		UserDisabled: disabled, TrustRevoked: revoked, RecordedAtUS: nowUS, PayloadJSON: `{}`,
	}); err != nil {
		t.Fatalf("upsert repository: %v", err)
	}
}

func applyRepoBlockTx(t *testing.T, tx *store.Tx, repoID model.RepositoryID, kind repoBlockKind, nowUS int64) {
	t.Helper()
	switch kind {
	case blockDisabled:
		seedRepoRow(t, tx, repoID, true, false, nowUS)
	case blockRevoked:
		seedRepoRow(t, tx, repoID, false, true, nowUS)
	case blockPurged:
		seedRepoRow(t, tx, repoID, false, false, nowUS)
		jobID := model.NewJobID().String()
		if err := sqlite.Exec(tx.Conn(), `
			INSERT OR REPLACE INTO scope_purges (
				repository_id, repository_revision, stage, confirmation_frontier,
				deletion_generation, next_ordinal, purge_job_id, terminal_audit_ref,
				recorded_at_us, updated_seq, payload_json
			) VALUES (?, 1, 'purged', 1, ?, 0, ?, ?, ?, ?, '{}')`,
			repoID.String(), tx.Seq()+1000, jobID, jobID, nowUS, tx.Seq(),
		); err != nil {
			t.Fatalf("insert scope_purges: %v", err)
		}
	}
}

func seedWorktreeRow(t *testing.T, tx *store.Tx, wtID model.WorktreeID, repoID model.RepositoryID, nowUS int64) {
	t.Helper()
	if err := tx.UpsertWorktree(store.Worktree{
		WorktreeID: wtID.String(), WorktreeRevision: 1, IsCurrent: true,
		RepositoryID: repoID.String(), Kind: "main", Lifecycle: "active", RecordedAtUS: nowUS, PayloadJSON: `{}`,
	}); err != nil {
		t.Fatalf("upsert worktree: %v", err)
	}
}

func seedRichObsTx(
	t *testing.T, tx *store.Tx, sess, inst, prompt string,
	recRepo *model.RepositoryID, recWT *model.WorktreeID, nowUS int64,
) []model.SourceObservationID {
	t.Helper()
	o1 := seedNullableRecord(t, tx, sess, inst, 1, nowUS-30_000_000, recRepo, recWT, nil, nil,
		model.ObservationRoleMessage, codexUserJSON(prompt), "", nil)
	o2 := seedNullableRecord(t, tx, sess, inst, 2, nowUS-20_000_000, recRepo, recWT, nil, nil,
		model.ObservationRoleOther, codexToolCallJSON("run_command", `{"command":"go test ./memory/pipeline/synthesis/..."}`),
		`{"source_role":"tool","content_trust":"observed"}`, nil)
	o3 := seedNullableRecord(t, tx, sess, inst, 3, nowUS-10_000_000, recRepo, recWT, nil, nil,
		model.ObservationRoleOther, codexToolOutJSON("exit_code=0 ok evertrace/memory/pipeline/synthesis"),
		`{"source_role":"tool","content_trust":"observed"}`, nil)
	return []model.SourceObservationID{o1, o2, o3}
}

func makeLeasedSynthesisJob(t *testing.T, cfg config.Config, cfgHash [32]byte, ep model.WorkEpisode, nowUS int64) store.Job {
	t.Helper()
	budget, err := synthesis.SynthesisBudget(cfg.Llm, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	budgetBytes, err := codec.MarshalCanonical(budget)
	if err != nil {
		t.Fatal(err)
	}
	modelID, leaseUntil := cfg.Llm.Model, nowUS+int64(time.Minute/time.Microsecond)
	return store.Job{
		JobID:          model.NewJobID().String(),
		IdempotencyKey: fmt.Sprintf("%s:%s:%d:%d", synthesis.JobKind, ep.RevisionID, ep.SemanticWatermark, ep.SourceWatermark),
		Kind:           synthesis.JobKind, TargetRevision: ep.RevisionID.String(),
		TargetWatermark: int64(ep.SourceWatermark), TargetGeneration: int64(ep.RevisionGeneration),
		AlgorithmRevision: synthesis.JobKind, ModelID: &modelID, Priority: 0, State: "leased",
		Attempt: 1, LeaseUntilUS: &leaseUntil, ConfigHash: cfgHash, BudgetJSON: string(budgetBytes), OccurredAtUS: nowUS,
	}
}

func assertZeroSynthesisArtifacts(t *testing.T, st *store.Store) {
	t.Helper()
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		for _, tbl := range []string{"semantic_digests", "search_docs", "derivation_runs"} {
			n, err := sqlite.QuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM `+tbl)
			if err != nil {
				return err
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

func assertEpisodeBlocked(t *testing.T, st *store.Store, ep model.WorkEpisode, cfgHash [32]byte, nowUS int64) {
	t.Helper()
	ctx := context.Background()
	var httpCalls atomic.Int32
	client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
		httpCalls.Add(1)
		writeChatJSON(w, validSummaryResponseJSON(), 200, 80)
	})
	if planned, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, 5*time.Minute, nowUS, 8); err != nil || len(planned) != 0 {
		t.Fatalf("PlanJobs blocked: len=%d err=%v, want 0", len(planned), err)
	}
	leased := makeLeasedSynthesisJob(t, cfg, cfgHash, ep, nowUS)
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error { return tx.UpsertJob(leased) }); err != nil {
		t.Fatal(err)
	}
	if _, err := synthesis.ExecuteJob(ctx, st, client, nil, cfg, leased, cfgHash, nowUS, nil); !errors.Is(err, synthesis.ErrBaseConflict) ||
		httpCalls.Load() != 0 {
		t.Fatalf("ExecuteJob blocked: err=%v calls=%d", err, httpCalls.Load())
	}
	assertZeroSynthesisArtifacts(t, st)
}

func validSummaryResponseJSON() string {
	return `{"approach":"1. Investigated issue and ran verification.",` +
		`"key_insight":"Gate must reject blocked controlling repos before commit.",` +
		`"outcome_score":88,"has_exploration":false,"has_user_correction":false,"decision_delta":[],` +
		`"failed_routes":[],"outcome_delta":[{"label":"Result","value":"ok","evidence_indices":[2]}],` +
		`"open_loops":[],"resolved_items":[],"progress_delta":[{"label":"Work","value":"done","evidence_indices":[0]}],` +
		`"omissions":[],"completeness":"complete","atoms":[]}`
}

func TestAccessGate_NullRepoEpisodeBlockedClosures(t *testing.T) {
	ctx, nowUS, cfgHash := context.Background(), int64(300_000_000), [32]byte{0x91}
	prompt := "Analyze the full authentication implementation and check all access gates carefully"

	cases := []struct {
		name  string
		kind  repoBlockKind
		setup func(*testing.T, *store.Tx, string, string, model.RepositoryID, model.WorktreeID, model.TaskID, model.WorkstreamID) model.WorkEpisode
	}{
		{"source_records_repo", blockDisabled, func(t *testing.T, tx *store.Tx, sess, inst string, bRepo model.RepositoryID,
			_ model.WorktreeID, taskID model.TaskID, wsID model.WorkstreamID) model.WorkEpisode {
			obs := seedRichObsTx(t, tx, sess, inst, prompt, &bRepo, nil, nowUS)
			return seedNullableClosedEpisode(t, tx, sess, taskID, wsID, nil, nil, 10, "NullRepoSrcRepo", "Fix auth gate", nil, obs, nowUS-10_000_000)
		}},
		{"source_records_session_resolved_repo", blockRevoked, func(t *testing.T, tx *store.Tx, sess, inst string, bRepo model.RepositoryID,
			_ model.WorktreeID, taskID model.TaskID, wsID model.WorkstreamID) model.WorkEpisode {
			rStr := bRepo.String()
			if err := tx.UpsertSession(store.Session{
				SourceKey: inst, SessionID: sess, SourceInstanceID: &inst, Revision: 1,
				SourcePath: "/tmp/" + sess + ".jsonl", SourceFormat: "codex_jsonl", SourceRevision: "r1", SourceFingerprint: "fp-" + sess,
				MetadataState: "indexed", BodyState: "imported", WorkspaceResolutionKind: "repository",
				ResolvedRepositoryID: &rStr, UpdatedAtUS: nowUS, MetadataJSON: `{}`,
			}); err != nil {
				t.Fatalf("upsert session: %v", err)
			}
			obs := seedRichObsTx(t, tx, sess, inst, prompt, nil, nil, nowUS)
			return seedNullableClosedEpisode(t, tx, sess, taskID, wsID, nil, nil, 10, "NullRepoSessRepo", "Fix auth gate", nil, obs, nowUS-10_000_000)
		}},
		{"episode_worktree_id", blockPurged, func(t *testing.T, tx *store.Tx, sess, inst string, bRepo model.RepositoryID,
			bWT model.WorktreeID, taskID model.TaskID, wsID model.WorkstreamID) model.WorkEpisode {
			seedWorktreeRow(t, tx, bWT, bRepo, nowUS-40_000_000)
			obs := seedRichObsTx(t, tx, sess, inst, prompt, nil, nil, nowUS)
			return seedNullableClosedEpisode(t, tx, sess, taskID, wsID, nil, &bWT, 10, "NullRepoEpWT", "Fix auth gate", nil, obs, nowUS-10_000_000)
		}},
		{"task_closure_workstream_payload", blockDisabled, func(t *testing.T, tx *store.Tx, sess, inst string, bRepo model.RepositoryID,
			bWT model.WorktreeID, taskID model.TaskID, wsID model.WorkstreamID) model.WorkEpisode {
			seedWorktreeRow(t, tx, bWT, bRepo, nowUS-40_000_000)
			if err := tx.UpsertWorkstream(store.Workstream{
				RevisionID: model.NewRevisionID().String(), WorkstreamID: wsID.String(), IsCurrent: true,
				TaskID: taskID.String(), Status: "active",
				PayloadJSON: fmt.Sprintf(`{"worktree_instance_ids":[%q]}`, bWT.String()),
			}); err != nil {
				t.Fatalf("upsert workstream: %v", err)
			}
			obs := seedRichObsTx(t, tx, sess, inst, prompt, nil, nil, nowUS)
			return seedNullableClosedEpisode(t, tx, sess, taskID, wsID, nil, nil, 10, "TaskWS", "Fix auth gate", nil, obs, nowUS-10_000_000)
		}},
		{"task_closure_work_bindings", blockPurged, func(t *testing.T, tx *store.Tx, sess, inst string, bRepo model.RepositoryID,
			_ model.WorktreeID, taskID model.TaskID, wsID model.WorkstreamID) model.WorkEpisode {
			tStr, rStr := taskID.String(), bRepo.String()
			if err := tx.UpsertWorkBinding(store.WorkBinding{
				RecordID: "wb:" + model.NewRevisionID().String(), RecordKind: "work_binding", ObjectID: "wb-obj-1",
				RevisionID: model.NewRevisionID().String(), Generation: 1, IsCurrent: true, PrimaryTaskID: &tStr,
				RepositoryID: &rStr, ResolutionState: "resolved", RecordedAtUS: nowUS - 35_000_000, PayloadJSON: `{}`,
			}); err != nil {
				t.Fatalf("upsert work_binding: %v", err)
			}
			obs := seedRichObsTx(t, tx, sess, inst, prompt, nil, nil, nowUS)
			return seedNullableClosedEpisode(t, tx, sess, taskID, wsID, nil, nil, 10, "TaskBinding", "Fix auth gate", nil, obs, nowUS-10_000_000)
		}},
	}

	for _, tc := range cases {
		t.Run(tc.kind.String()+"/"+tc.name, func(t *testing.T) {
			st := openTestStore(t)
			bRepo, bWT, taskID, wsID := model.NewRepositoryID(), model.NewWorktreeID(), model.NewTaskID(), model.NewWorkstreamID()
			var ep model.WorkEpisode
			if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
				applyRepoBlockTx(t, tx, bRepo, tc.kind, nowUS-50_000_000)
				ep = tc.setup(t, tx, "sess-"+tc.name, "inst-"+tc.name, bRepo, bWT, taskID, wsID)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			assertEpisodeBlocked(t, st, ep, cfgHash, nowUS)
		})
	}
}

func TestAccessGate_TrivialMicroEpisodeWriteTxTOCTOU(t *testing.T) {
	ctx, nowUS, cfgHash := context.Background(), int64(310_000_000), [32]byte{0x92}
	st := openTestStore(t)
	repoID, wtID, taskID, wsID := model.NewRepositoryID(), model.NewWorktreeID(), model.NewTaskID(), model.NewWorkstreamID()
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		seedRepoRow(t, tx, repoID, false, false, nowUS-50_000_000)
		o1 := seedRecord(t, tx, "sess-micro-race", "inst-mr", 1, nowUS-20_000_000, repoID, wtID,
			model.ObservationRoleMessage, codexUserJSON("hi"), "", nil)
		seedClosedEpisode(t, tx, "sess-micro-race", taskID, wsID, repoID, wtID, 10,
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
	leased := leaseJobAt(t, st, planned[0], 0, nowUS+int64(time.Minute/time.Microsecond))
	admitMutate := func(admitCtx context.Context, _ []string) error {
		return st.WithWriteTx(admitCtx, func(tx *store.Tx) error {
			applyRepoBlockTx(t, tx, repoID, blockDisabled, nowUS)
			return nil
		})
	}
	if _, err = synthesis.ExecuteJob(ctx, st, client, nil, cfg, leased, cfgHash, nowUS, admitMutate); !errors.Is(err, synthesis.ErrBaseConflict) {
		t.Fatalf("commitTrivialMicroEpisode TOCTOU err = %v, want ErrBaseConflict", err)
	}
	assertZeroSynthesisArtifacts(t, st)
}

func seedAllowedRichAccessFixture(
	t *testing.T, st *store.Store, sess, inst, prompt, label, goal string, nullEpRepo bool, nowUS int64,
) model.RepositoryID {
	t.Helper()
	repoID, wtID, taskID, wsID := model.NewRepositoryID(), model.NewWorktreeID(), model.NewTaskID(), model.NewWorkstreamID()
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		seedRepoRow(t, tx, repoID, false, false, nowUS-50_000_000)
		obs := seedRichObsTx(t, tx, sess, inst, prompt, &repoID, &wtID, nowUS)
		var epRepo *model.RepositoryID
		var epWT *model.WorktreeID
		if !nullEpRepo {
			epRepo, epWT = &repoID, &wtID
		}
		seedNullableClosedEpisode(t, tx, sess, taskID, wsID, epRepo, epWT, 10, label, goal, nil, obs, nowUS-10_000_000)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return repoID
}

func TestAccessGate_RetryAndMidFlightBlockAbortCommit(t *testing.T) {
	ctx, nowUS, cfgHash := context.Background(), int64(320_000_000), [32]byte{0x93}

	t.Run("RetryFailedJobsExcludesBlocked", func(t *testing.T) {
		st := openTestStore(t)
		repoID := seedAllowedRichAccessFixture(t, st, "sess-retry", "inst-retry",
			"Investigate synthesis failure retry behavior when repo access changes",
			"Retry", "Retry access gate", true, nowUS)
		client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "upstream 503", http.StatusServiceUnavailable)
		})
		planned, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, 5*time.Minute, nowUS, 8)
		if err != nil || len(planned) != 1 {
			t.Fatalf("PlanJobs: len=%d err=%v", len(planned), err)
		}
		leased := leaseJobAt(t, st, planned[0], 0, nowUS+int64(time.Minute/time.Microsecond))
		failOut, err := synthesis.ExecuteJob(ctx, st, client, nil, cfg, leased, cfgHash, nowUS, nil)
		if err != nil || failOut.Job.State != "failed" || failOut.Job.BackoffUntilUS == nil {
			t.Fatalf("expected failed job with backoff, got out=%+v err=%v", failOut, err)
		}
		retryTime := *failOut.Job.BackoffUntilUS + 1
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			applyRepoBlockTx(t, tx, repoID, blockRevoked, retryTime)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			if retries, err := synthesis.RetryFailedJobs(rx, cfg.Llm, cfgHash, 5*time.Minute, retryTime, 8); err != nil || len(retries) != 0 {
				t.Fatalf("RetryFailedJobs re-queued %d job(s) for blocked repo, err=%v", len(retries), err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("MidHTTPAndPhaseCTOCTOU", func(t *testing.T) {
		st := openTestStore(t)
		repoID := seedAllowedRichAccessFixture(t, st, "sess-midhttp", "inst-mid",
			"Verify mid-flight purge aborts Phase C commit cleanly",
			"MidFlight", "Abort commit on mid-flight block", true, nowUS)
		client, cfg := newMockLLMClient(t, func(w http.ResponseWriter, r *http.Request) {
			_ = st.WithWriteTx(ctx, func(tx *store.Tx) error {
				applyRepoBlockTx(t, tx, repoID, blockPurged, nowUS)
				return nil
			})
			writeChatJSON(w, validSummaryResponseJSON(), 200, 80)
		})
		planned, err := synthesis.PlanJobs(ctx, st, cfg, cfgHash, 5*time.Minute, nowUS, 8)
		if err != nil || len(planned) != 1 {
			t.Fatalf("PlanJobs: len=%d err=%v", len(planned), err)
		}
		leased := leaseJobAt(t, st, planned[0], 0, nowUS+int64(time.Minute/time.Microsecond))
		if _, err = synthesis.ExecuteJob(ctx, st, client, nil, cfg, leased, cfgHash, nowUS, nil); !errors.Is(err, synthesis.ErrBaseConflict) {
			t.Fatalf("mid-HTTP purge err = %v, want ErrBaseConflict", err)
		}
		assertZeroSynthesisArtifacts(t, st)
	})
}

func TestAccessGate_SuppressionHashesAndObjectDeletionsBlockAllPaths(t *testing.T) {
	ctx, nowUS, cfgHash := context.Background(), int64(340_000_000), [32]byte{0x95}

	for _, mode := range []string{"suppression_hashes", "object_deletions", "session_revoked"} {
		t.Run(mode, func(t *testing.T) {
			st := openTestStore(t)
			repoID, wtID, taskID, wsID := model.NewRepositoryID(), model.NewWorktreeID(), model.NewTaskID(), model.NewWorkstreamID()

			var ep model.WorkEpisode
			if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
				seedRepoRow(t, tx, repoID, false, false, nowUS-50_000_000)
				obs := seedRichObsTx(t, tx, "sess-"+mode, "inst-"+mode,
					"Verify suppressed observations and deleted tombstones block synthesis", &repoID, &wtID, nowUS)
				ep = seedNullableClosedEpisode(t, tx, "sess-"+mode, taskID, wsID, &repoID, &wtID, 10,
					"Suppressed", "Must block suppressed obs", nil, obs, nowUS-10_000_000)

				sum := sha256.Sum256([]byte("evertrace.suppression_ref.v1:" + obs[0].String()))
				obsHash := hex.EncodeToString(sum[:])

				switch mode {
				case "suppression_hashes":
					return sqlite.Exec(tx.Conn(),
						`INSERT INTO suppression_hashes (ref_hash, target_kind, target_id) VALUES (?, 'atom', ?)`,
						obsHash, model.NewAtomID().String(),
					)
				case "object_deletions":
					payload := mustJSON(map[string]any{"default_retrieval_suppression_ref_hashes": []string{obsHash}})
					jobID := model.NewJobID().String()
					return sqlite.Exec(tx.Conn(), `
						INSERT INTO object_deletions (
							target_kind, target_id, phase, deletion_generation, purge_job_id, purge_job_audit_ref,
							semantic_kind_hash, canonical_payload_hash, scope_identity_hash, source_derivation_guard_hash,
							exact_revision_ids_json, recorded_at_us, updated_seq, payload_json
						) VALUES ('atom', ?, 'purged', 1, ?, ?, 'h1', 'h2', 'h3', 'h4', '[]', ?, ?, ?)`,
						model.NewAtomID().String(), jobID, jobID, nowUS, tx.Seq(), payload,
					)
				case "session_revoked":
					revoked, inst := "revoked", "inst-"+mode
					return tx.UpsertSession(store.Session{
						SourceKey: inst, SessionID: "sess-" + mode, SourceInstanceID: &inst, Revision: 1,
						SourcePath: "/tmp/revoked.jsonl", SourceFormat: "codex_jsonl", SourceRevision: "r1", SourceFingerprint: "fp-rev",
						MetadataState: "indexed", BodyState: "blocked_unapproved", AccessDecision: &revoked,
						WorkspaceResolutionKind: "repository", UpdatedAtUS: nowUS, MetadataJSON: `{}`,
					})
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			assertEpisodeBlocked(t, st, ep, cfgHash, nowUS)
		})
	}
}
