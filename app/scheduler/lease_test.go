package scheduler

import (
	"context"
	"fmt"
	"testing"
	"time"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/memory/pipeline/distill"
	"evertrace/memory/pipeline/dream"
	"evertrace/storage/store"
	"evertrace/tests/memtest"
)

func TestFinishJob_AttemptAndLeaseFencingPreventsStaleWorkerClobber(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 26, 5, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	effCfg := config.DefaultEffectiveConfig()
	cfg, cfgHash := effCfg.Config(), effCfg.Hash()
	sched, err := New(Options{Store: st, Config: effCfg, Clock: clk})
	if err != nil {
		t.Fatalf("New scheduler: %v", err)
	}

	job := makeQueuedJob(JobKindSessionImport, "bk:fence-reclaim", "obs:1", 5, 1, 1, cfgHash, nil, "")
	upsertJobsTx(t, st, job)

	claimA, err := sched.ClaimJob(context.Background(), job, cfg, cfgHash, nil, clk.NowUS())
	if err != nil || claimA == nil || claimA.Attempt != 2 || claimA.State != "leased" {
		t.Fatalf("Worker A claim: (%+v, %v)", claimA, err)
	}

	clk.Advance(10 * time.Second)
	if rec, err := RecoverOrphanedLeases(context.Background(), st, clk.NowUS()); err != nil || rec != 1 {
		t.Fatalf("RecoverOrphanedLeases: rec=%d err=%v", rec, err)
	}
	_ = sched.FinishJob(context.Background(), *claimA, "failed", "source_unavailable", nil, clk.NowUS())
	requeued := mustGetJob(t, st, job.JobID)
	if requeued.State != "queued" || requeued.Attempt != 3 || requeued.TerminalJSON != nil {
		t.Fatalf("stale Worker A clobbered requeued job: %+v", requeued)
	}

	claimB, err := sched.ClaimJob(context.Background(), *requeued, cfg, cfgHash, nil, clk.NowUS())
	if err != nil || claimB == nil || claimB.Attempt != 4 || claimB.State != "leased" {
		t.Fatalf("Worker B claim: (%+v, %v)", claimB, err)
	}
	for _, outcome := range []string{"failed", "succeeded"} {
		_ = sched.FinishJob(context.Background(), *claimA, outcome, "source_unavailable", nil, clk.NowUS())
		live := mustGetJob(t, st, job.JobID)
		if live.State != "leased" || live.Attempt != 4 || !equalOptionalInt64(live.LeaseUntilUS, claimB.LeaseUntilUS) {
			t.Fatalf("stale Worker A (%s) clobbered live Worker B lease: %+v", outcome, live)
		}
	}
	if err := sched.FinishJob(context.Background(), *claimB, "succeeded", "completed", nil, clk.NowUS()); err != nil {
		t.Fatalf("Worker B FinishJob: %v", err)
	}
	if done := mustGetJob(t, st, job.JobID); done.State != "succeeded" || done.Attempt != 4 || done.LeaseUntilUS != nil {
		t.Fatalf("expected Worker B succeeded terminal row, got %+v", done)
	}

	// Same attempt with distinct lease_until_us token must also fence stale FinishJob.
	job2 := makeQueuedJob(JobKindCoreAutomatic, "core:fence-token", "core:2", 1, 1, 1, cfgHash, nil, "")
	upsertJobsTx(t, st, job2)
	claim2A, _ := sched.ClaimJob(context.Background(), job2, cfg, cfgHash, nil, clk.NowUS())
	newLeaseUntil := clk.NowUS() + 30_000_000
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.Conn().Exec(fmt.Sprintf(`UPDATE jobs SET lease_until_us = %d WHERE job_id = '%s'`, newLeaseUntil, job2.JobID))
	}); err != nil {
		t.Fatal(err)
	}
	_ = sched.FinishJob(context.Background(), *claim2A, "failed", "source_unavailable", nil, clk.NowUS())
	if live2 := mustGetJob(t, st, job2.JobID); live2.State != "leased" || *live2.LeaseUntilUS != newLeaseUntil {
		t.Fatalf("mismatched lease_until_us clobbered live lease: %+v", live2)
	}
}

func TestLeaseCurrency_BlocksDisabledRevokedPurgedAndSuppressedTargets(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 26, 7, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	effCfg := makeTestEffectiveConfig(t, "http://127.0.0.1:9999/v1", 2)
	cfg, cfgHash, nowUS, ctx := effCfg.Config(), effCfg.Hash(), clk.NowUS(), context.Background()
	modelName := cfg.Llm.Model

	sched, err := New(Options{Store: st, Config: effCfg, Clock: clk})
	if err != nil {
		t.Fatalf("New scheduler: %v", err)
	}

	repoDisabled, repoRevoked := model.NewRepositoryID(), model.NewRepositoryID()
	repoPurged, repoActive := model.NewRepositoryID(), model.NewRepositoryID()
	wtDisabled, taskBoundRevoked := model.NewWorktreeID(), model.NewTaskID()
	obsBlockedRepo := model.SourceObservationIDFromDigest([32]byte{11})
	obsSuppressed := model.SourceObservationIDFromDigest([32]byte{12})
	obsClean := model.SourceObservationIDFromDigest([32]byte{13})

	type jobCase struct {
		name      string
		job       store.Job
		wantAllow bool
	}
	var cases []jobCase

	seedEpDig := func(
		tx *store.Tx, repo *model.RepositoryID, wt *model.WorktreeID,
		task model.TaskID, obs *model.SourceObservationID, semWM uint64,
	) (model.WorkEpisode, model.SemanticDigest) {
		var delta *model.PendingSemanticInterval
		if semWM == 0 {
			delta = &model.PendingSemanticInterval{AfterWatermark: 0, ThroughWatermark: 1}
		}
		var obsList []model.SourceObservationID
		if obs != nil {
			obsList = []model.SourceObservationID{*obs}
		}
		ep := makeClosedEpisode(repo, wt, task, obsList, nil, 1, semWM, delta, "implement fix", "build")
		ep.SessionIDs = codec.NonNilSlice[string]{"sess-lease-1"}
		draft := makeAtomDraft(repoActive, obsClean, model.AtomKindDecision, "lease", "Chose clean approach", nowUS)
		draft.Scope = model.GlobalScope()
		if obs != nil {
			draft.EvidenceRefs = codec.NonNilSlice[string]{obs.String()}
		}
		dig := makeEnrichedDigest(ep, repo, wt, obs, "gpt-test", cfgHash, 1, nowUS, nil, nil, []model.SemanticCandidate{{
			Kind: model.CandidateKindAtomProposal, AtomPayload: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft},
		}})
		dig.Application.OutcomeDelta = codec.NonNilSlice[model.SemanticStructuredDelta]{
			{Label: "outcome", Value: "verified outcome", DirectRefs: dig.SelectedDirectRefs},
		}
		dig.Application.DecisionDelta = codec.NonNilSlice[model.SemanticStructuredDelta]{
			{Label: "decision", Value: "chose clean approach", DirectRefs: dig.SelectedDirectRefs},
		}
		ep.SemanticDigestRefs = codec.NonNilSlice[string]{dig.SemanticDigestID.String()}
		if err := seedEpisodeTx(tx, ep, nowUS, "sess-lease-1"); err != nil {
			t.Fatal(err)
		}
		if err := seedDigestTx(tx, dig); err != nil {
			t.Fatal(err)
		}
		return ep, dig
	}

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		seedRepoRow(t, tx, repoDisabled.String(), 301, true, false, nowUS)
		seedRepoRow(t, tx, repoRevoked.String(), 302, false, true, nowUS)
		seedRepoRow(t, tx, repoPurged.String(), 303, false, false, nowUS)
		seedRepoRow(t, tx, repoActive.String(), 304, false, false, nowUS)
		seedWorktreeRow(t, tx, wtDisabled.String(), repoDisabled.String(), nowUS)
		if err := tx.Conn().Exec(`INSERT INTO scope_purges (repository_id, repository_revision, stage, ` +
			`confirmation_frontier, deletion_generation, next_ordinal, purge_job_id, recorded_at_us, updated_seq, payload_json) ` +
			`VALUES ('` + repoPurged.String() + `', 1, 'purged', 1, 1, 0, 'job:purge-lease', 100, 1, '{}')`); err != nil {
			return err
		}
		if err := tx.UpsertWorkstream(store.Workstream{
			RevisionID: model.NewRevisionID().String(), WorkstreamID: model.NewWorkstreamID().String(),
			IsCurrent: true, TaskID: taskBoundRevoked.String(), RepositoryID: memtest.StrPtr(repoRevoked.String()),
			Status: "active", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		disStr, actStr := repoDisabled.String(), repoActive.String()
		_ = seedSourceRecTx(tx, obsBlockedRepo, "inst-blk", "r1", "sess-blk", model.ObservationRoleOther, 1, nowUS, &disStr, nil, nil, nil, "", "", "")
		_ = seedSourceRecTx(tx, obsSuppressed, "inst-sup", "r2", "sess-sup", model.ObservationRoleOther,
			1, nowUS, &actStr, nil, nil, memtest.StrPtr("lease-sup-hash"), "", "", "")
		_ = seedSourceRecTx(tx, obsClean, "inst-ok", "r3", "sess-ok", model.ObservationRoleOther, 1, nowUS, &actStr, nil, nil, nil, "", "", "")
		if err := tx.Conn().Exec(`INSERT INTO suppression_hashes (ref_hash, target_kind, target_id) ` +
			`VALUES ('lease-sup-hash', 'atom', 'atom:dead')`); err != nil {
			return err
		}

		repoSupDist, repoSupSyn := model.NewRepositoryID(), model.NewRepositoryID()
		seedRepoRow(t, tx, repoSupDist.String(), 306, false, false, nowUS)
		seedRepoRow(t, tx, repoSupSyn.String(), 307, false, false, nowUS)

		for range distill.MinNewDigestsInitial {
			seedEpDig(tx, &repoSupDist, nil, "", &obsSuppressed, 1)
		}
		for _, r := range []model.RepositoryID{repoDisabled, repoRevoked, repoPurged, repoActive} {
			for range distill.MinNewDigestsInitial {
				seedEpDig(tx, &r, nil, "", &obsClean, 1)
			}
		}
		for _, tc := range []struct {
			name string
			repo model.RepositoryID
			ok   bool
		}{
			{"distill/user_disabled", repoDisabled, false},
			{"distill/trust_revoked", repoRevoked, false},
			{"distill/scope_purges", repoPurged, false},
			{"distill/suppressed_obs", repoSupDist, false},
			{"distill/active_ok", repoActive, true},
		} {
			j := makeQueuedJob(JobKindProcedureDistillation, distill.IdempotencyKey(tc.repo, 999999),
				tc.repo.String(), 2, 999999, 1, cfgHash, &modelName, `{"max_wall_time_ms":60000}`)
			_ = tx.UpsertJob(j)
			cases = append(cases, jobCase{tc.name, j, tc.ok})
		}

		for _, tc := range []struct {
			name string
			repo *model.RepositoryID
			wt   *model.WorktreeID
			task model.TaskID
			obs  *model.SourceObservationID
			ok   bool
		}{
			{"synthesis/user_disabled", &repoDisabled, nil, "", &obsClean, false},
			{"synthesis/trust_revoked", &repoRevoked, nil, "", &obsClean, false},
			{"synthesis/scope_purges", &repoPurged, nil, "", &obsClean, false},
			{"synthesis/nullrepo_wt_disabled", nil, &wtDisabled, "", &obsClean, false},
			{"synthesis/nullrepo_task_revoked", nil, nil, taskBoundRevoked, &obsClean, false},
			{"synthesis/nullrepo_source_blocked", nil, nil, "", &obsBlockedRepo, false},
			{"synthesis/suppressed_obs", &repoSupSyn, nil, "", &obsSuppressed, false},
			{"synthesis/active_ok", &repoActive, nil, "", &obsClean, true},
		} {
			ep, _ := seedEpDig(tx, tc.repo, tc.wt, tc.task, tc.obs, 0)
			j := makeQueuedJob(JobKindSemanticSynthesis, "semantic_synthesis_v1:"+ep.RevisionID.String(),
				ep.RevisionID.String(), 0, 1, 1, cfgHash, &modelName, `{"max_wall_time_ms":60000}`)
			_ = tx.UpsertJob(j)
			cases = append(cases, jobCase{tc.name, j, tc.ok})
		}

		for _, tc := range []struct {
			name string
			repo model.RepositoryID
			ok   bool
		}{
			{"dream/user_disabled", repoDisabled, false},
			{"dream/trust_revoked", repoRevoked, false},
			{"dream/scope_purges", repoPurged, false},
			{"dream/active_ok", repoActive, true},
		} {
			j := makeQueuedJob(JobKindDeepDream, dream.ManualKeyPrefix+tc.repo.String()+":lease-test",
				tc.repo.String(), dream.ManualPriority, 999999, 1, cfgHash, &modelName, `{"max_wall_time_ms":60000}`)
			_ = tx.UpsertJob(j)
			cases = append(cases, jobCase{tc.name, j, tc.ok})
		}
		return nil
	}); err != nil {
		t.Fatalf("seed lease fixtures: %v", err)
	}

	schedWithDream, _ := New(Options{Store: st, Config: effCfg, Clock: clk, Dream: dream.NewService(st, nil, dream.Options{Clock: clk})})
	for _, tc := range []struct {
		name string
		repo model.RepositoryID
		ok   bool
	}{
		{"dream_wired/user_disabled", repoDisabled, false},
		{"dream_wired/trust_revoked", repoRevoked, false},
		{"dream_wired/scope_purges", repoPurged, false},
		{"dream_wired/active_ok", repoActive, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := makeQueuedJob(JobKindDeepDream, dream.ManualKeyPrefix+tc.repo.String()+":wired",
				tc.repo.String(), dream.ManualPriority, 999999, 1, cfgHash, &modelName, `{"max_wall_time_ms":60000}`)
			var cur bool
			_ = st.WithReadTx(ctx, func(rx *store.ReadTx) error {
				var err error
				cur, err = schedWithDream.jobTargetIsCurrentInReader(rx, j, cfg, cfgHash)
				return err
			})
			if cur != tc.ok {
				t.Fatalf("jobTargetIsCurrentInReader(%s) = %v, want %v", tc.name, cur, tc.ok)
			}
		})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claimed, err := sched.ClaimJob(ctx, tc.job, cfg, cfgHash, nil, nowUS)
			if err != nil {
				t.Fatalf("ClaimJob(%s): %v", tc.name, err)
			}
			if tc.wantAllow && (claimed == nil || claimed.State != "leased") {
				t.Fatalf("expected %s leased, got %+v", tc.name, claimed)
			}
			if !tc.wantAllow {
				if claimed != nil {
					t.Fatalf("blocked job %s MUST NOT be leased, got %+v", tc.name, claimed)
				}
				if live := mustGetJob(t, st, tc.job.JobID); live.State != "failed" {
					t.Fatalf("expected blocked job %s marked failed, got %+v", tc.name, live)
				}
			}
		})
	}
}
