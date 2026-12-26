package scheduler

import (
	"context"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/dream"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/distill"
	"evertrace/internal/pipeline/extract"
	"evertrace/internal/store"
)

func TestFinishJob_AttemptAndLeaseFencingPreventsStaleWorkerClobber(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 26, 5, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	effCfg := config.DefaultEffectiveConfig()
	cfg := effCfg.Config()
	cfgHash := effCfg.Hash()

	sched, err := New(Options{
		Store:  st,
		Config: effCfg,
		Clock:  clk,
	})
	if err != nil {
		t.Fatalf("New scheduler: %v", err)
	}

	// Case 1 (BUG-054 exact repro): Worker A claims (attempt=2) -> lease expires ->
	// RecoverExpiredLeases requeues (attempt=3) -> Worker B claims (attempt=4) ->
	// stale Worker A calls FinishJob (failed or succeeded) -> MUST be a no-op!
	job := makeQueuedJob(JobKindCaptureReconciliation, "cap:fence-reclaim", "obs:1", 5, 1, 1, cfgHash, nil, "")
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(job)
	}); err != nil {
		t.Fatalf("seed job: %v", err)
	}

	claimA, err := sched.ClaimJob(context.Background(), job, cfg, cfgHash, nil, clk.NowUS())
	if err != nil || claimA == nil || claimA.Attempt != 2 || claimA.State != "leased" {
		t.Fatalf("expected Worker A claim at attempt=2, got (%+v, %v)", claimA, err)
	}

	// Expire Worker A's lease and recover it (attempt=3, state=queued).
	clk.Advance(10 * time.Second)
	recovered, err := RecoverExpiredLeases(context.Background(), st, clk.NowUS())
	if err != nil || recovered != 1 {
		t.Fatalf("RecoverExpiredLeases: recovered=%d err=%v", recovered, err)
	}

	// Stale Worker A finishing while job is requeued (attempt=3, state=queued) MUST be a no-op!
	if err := sched.FinishJob(context.Background(), *claimA, "failed", "source_unavailable", nil, clk.NowUS()); err != nil {
		t.Fatalf("stale FinishJob while queued: %v", err)
	}
	requeued := mustGetJob(t, st, job.JobID)
	if requeued.State != "queued" || requeued.Attempt != 3 || requeued.TerminalJSON != nil {
		t.Fatalf("stale Worker A clobbered requeued job: %+v", requeued)
	}

	// Worker B claims the recovered job (attempt=4, state=leased, newer lease_until_us).
	claimB, err := sched.ClaimJob(context.Background(), *requeued, cfg, cfgHash, nil, clk.NowUS())
	if err != nil || claimB == nil || claimB.Attempt != 4 || claimB.State != "leased" {
		t.Fatalf("expected Worker B claim at attempt=4, got (%+v, %v)", claimB, err)
	}

	// Stale Worker A attempts BOTH failed and succeeded FinishJob -> MUST NOT clobber Worker B!
	for _, outcome := range []string{"failed", "succeeded"} {
		if err := sched.FinishJob(context.Background(), *claimA, outcome, "source_unavailable", nil, clk.NowUS()); err != nil {
			t.Fatalf("stale Worker A FinishJob(%s): %v", outcome, err)
		}
		live := mustGetJob(t, st, job.JobID)
		if live.State != "leased" || live.Attempt != 4 || live.TerminalJSON != nil ||
			!equalOptionalInt64(live.LeaseUntilUS, claimB.LeaseUntilUS) {
			t.Fatalf("BUG-054 REGRESSION: stale Worker A (%s) clobbered live Worker B lease: %+v", outcome, live)
		}
	}

	// Live Worker B finishes cleanly -> transitions to succeeded.
	if err := sched.FinishJob(context.Background(), *claimB, "succeeded", "completed", nil, clk.NowUS()); err != nil {
		t.Fatalf("Worker B FinishJob: %v", err)
	}
	done := mustGetJob(t, st, job.JobID)
	if done.State != "succeeded" || done.Attempt != 4 || done.LeaseUntilUS != nil {
		t.Fatalf("expected Worker B succeeded terminal row, got %+v", done)
	}

	// Case 2: Same attempt number but different lease_until_us token (e.g. store-level
	// ResetLeasedJobsToQueued + LeaseNextJob preserving attempt) MUST still fence out stale worker!
	job2 := makeQueuedJob(JobKindSupportClosure, "sc:fence-token", "sc:2", 1, 1, 1, cfgHash, nil, "")
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(job2)
	}); err != nil {
		t.Fatalf("seed job2: %v", err)
	}
	claim2A, err := sched.ClaimJob(context.Background(), job2, cfg, cfgHash, nil, clk.NowUS())
	if err != nil || claim2A == nil {
		t.Fatalf("ClaimJob(job2): (%+v, %v)", claim2A, err)
	}

	// Simulate lease token change at the same attempt (ResetLeasedJobsToQueued + LeaseNextJob).
	clk.Advance(1 * time.Second)
	newLeaseUntil := clk.NowUS() + 30_000_000
	var claim2B *store.Job
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if _, err := tx.ResetLeasedJobsToQueued(); err != nil {
			return err
		}
		var err error
		claim2B, err = tx.LeaseNextJob(clk.NowUS(), newLeaseUntil, []string{JobKindSupportClosure})
		return err
	}); err != nil {
		t.Fatalf("reset + re-lease job2: %v", err)
	}
	if claim2B.Attempt != claim2A.Attempt || equalOptionalInt64(claim2B.LeaseUntilUS, claim2A.LeaseUntilUS) {
		t.Fatalf("expected same attempt with distinct lease_until_us; A=%+v B=%+v", claim2A, claim2B)
	}

	if err := sched.FinishJob(context.Background(), *claim2A, "failed", "source_unavailable", nil, clk.NowUS()); err != nil {
		t.Fatalf("stale FinishJob(claim2A): %v", err)
	}
	live2 := mustGetJob(t, st, job2.JobID)
	if live2.State != "leased" || !equalOptionalInt64(live2.LeaseUntilUS, claim2B.LeaseUntilUS) {
		t.Fatalf("stale worker with mismatched lease_until_us clobbered live lease: %+v", live2)
	}

	// Case 3: Queued snapshot FinishJob MUST NOT clobber a job that was concurrently leased.
	job3 := makeQueuedJob(JobKindCaptureReconciliation, "cap:queued-race", "obs:3", 5, 1, 1, cfgHash, nil, "")
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(job3)
	}); err != nil {
		t.Fatalf("seed job3: %v", err)
	}
	claim3, err := sched.ClaimJob(context.Background(), job3, cfg, cfgHash, nil, clk.NowUS())
	if err != nil || claim3 == nil {
		t.Fatalf("ClaimJob(job3): (%+v, %v)", claim3, err)
	}
	if err := sched.FinishJob(context.Background(), job3, "failed", "stale_generation", nil, clk.NowUS()); err != nil {
		t.Fatalf("FinishJob(stale queued snapshot): %v", err)
	}
	live3 := mustGetJob(t, st, job3.JobID)
	if live3.State != "leased" || live3.Attempt != claim3.Attempt {
		t.Fatalf("stale queued snapshot clobbered live lease: %+v", live3)
	}
}

func seedLeaseTestEpisodeAndDigest(
	t *testing.T,
	tx *store.Tx,
	repoID *model.RepositoryID,
	wtID *model.WorktreeID,
	taskID model.TaskID,
	obsID *model.SourceObservationID,
	lifecycle model.EpisodeLifecycle,
	semWM uint64,
	nowUS int64,
) (model.WorkEpisode, model.SemanticDigest) {
	t.Helper()
	epID := model.NewWorkEpisodeID()
	epRev := model.NewRevisionID()
	wsID := model.NewWorkstreamID()
	digID := model.NewSemanticDigestID()

	var obsRefs codec.NonNilSlice[model.SourceObservationID]
	var directRefs codec.NonNilSlice[string]
	if obsID != nil {
		obsRefs = codec.NonNilSlice[model.SourceObservationID]{*obsID}
		directRefs = codec.NonNilSlice[string]{obsID.String()}
	}
	var pendingDelta *model.PendingSemanticInterval
	if semWM < 1 {
		pendingDelta = &model.PendingSemanticInterval{
			AfterWatermark:   0,
			ThroughWatermark: 1,
		}
	}
	ep := model.WorkEpisode{
		EpisodeID:             epID,
		RevisionID:            epRev,
		RevisionGeneration:    1,
		TaskID:                taskID,
		WorkstreamID:          wsID,
		RepositoryInstanceID:  repoID,
		WorktreeInstanceID:    wtID,
		PhaseContract:         model.PhaseContract{PhaseLabel: "build", LocalGoal: "implement fix"},
		LifecycleStatus:       lifecycle,
		BoundaryStatus:        model.BoundaryConfirmed,
		SourceWatermark:       1,
		SemanticWatermark:     semWM,
		ConfirmationWatermark: 1,
		CaptureWatermark:      1,
		SessionIDs:            codec.NonNilSlice[string]{"sess-lease-1"},
		PendingSemanticDelta:  pendingDelta,
		CaptureSummary:        model.DefaultCaptureSummary(),
		SemanticDigestRefs:    codec.NonNilSlice[string]{digID.String()},
		SourceObservationRefs: obsRefs,
	}
	epRaw, err := codec.MarshalCanonical(ep)
	if err != nil {
		t.Fatalf("marshal episode: %v", err)
	}
	var repoStr, wtStr *string
	if repoID != nil {
		s := repoID.String()
		repoStr = &s
	}
	if wtID != nil {
		s := wtID.String()
		wtStr = &s
	}
	if err := tx.UpsertWorkEpisode(store.WorkEpisode{
		RevisionID:        epRev.String(),
		EpisodeID:         epID.String(),
		IsCurrent:         true,
		TaskID:            taskID.String(),
		WorkstreamID:      wsID.String(),
		RepositoryID:      repoStr,
		WorktreeID:        wtStr,
		LifecycleStatus:   string(lifecycle),
		BoundaryStatus:    string(model.BoundaryConfirmed),
		SourceWatermark:   1,
		SemanticWatermark: int64(semWM),
		OccurredAtUS:      nowUS,
		IngestedAtUS:      nowUS,
		PayloadJSON:       string(epRaw),
	}, "sess-lease-1"); err != nil {
		t.Fatalf("UpsertWorkEpisode: %v", err)
	}

	epWM := uint64(1)
	digest := model.SemanticDigest{
		SemanticDigestID:             digID,
		EpisodeID:                    &epID,
		EpisodeRevisionID:            &epRev,
		TaskID:                       &taskID,
		RepositoryID:                 repoID,
		WorktreeID:                   wtID,
		FromWatermark:                0,
		ToWatermark:                  1,
		EpisodeSourceWatermark:       &epWM,
		EpisodeConfirmationWatermark: &epWM,
		Trigger:                      model.DigestTriggerEpisodeFinal,
		SelectedDirectRefs:           directRefs,
		Application: model.SemanticDigestApplication{
			Completeness: model.CompletenessComplete,
			OutcomeDelta: codec.NonNilSlice[model.SemanticStructuredDelta]{
				{Label: "outcome", Value: "verified outcome", DirectRefs: directRefs},
			},
			DecisionDelta: codec.NonNilSlice[model.SemanticStructuredDelta]{
				{Label: "decision", Value: "chose clean approach", DirectRefs: directRefs},
			},
		},
		ModelID:           "gpt-test",
		SchemaVersion:     1,
		AlgorithmRevision: "semantic_synthesis_v1",
		Status:            model.DigestStatusLLMEnriched,
		CreatedAtUS:       nowUS,
	}
	digRaw, err := codec.MarshalCanonical(digest)
	if err != nil {
		t.Fatalf("marshal digest: %v", err)
	}
	epIDStr := epID.String()
	taskStr := taskID.String()
	if err := tx.UpsertSemanticDigest(store.SemanticDigest{
		SemanticDigestID: digID.String(),
		EpisodeID:        &epIDStr,
		Status:           string(model.DigestStatusLLMEnriched),
		TriggerKind:      string(model.DigestTriggerEpisodeFinal),
		FromWatermark:    0,
		ToWatermark:      1,
		RepositoryID:     repoStr,
		WorktreeID:       wtStr,
		TaskID:           &taskStr,
		CreatedAtUS:      nowUS,
		OccurredAtUS:     nowUS,
		IngestedAtUS:     nowUS,
		PayloadJSON:      string(digRaw),
	}); err != nil {
		t.Fatalf("UpsertSemanticDigest: %v", err)
	}
	return ep, digest
}

func TestLeaseCurrency_BlocksDisabledRevokedPurgedAndSuppressedTargets(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 26, 7, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	effCfg := makeTestEffectiveConfig(t, "http://127.0.0.1:9999/v1", 2)
	cfg := effCfg.Config()
	cfgHash := effCfg.Hash()
	nowUS := clk.NowUS()
	ctx := context.Background()

	sched, err := New(Options{Store: st, Config: effCfg, Clock: clk})
	if err != nil {
		t.Fatalf("New scheduler: %v", err)
	}

	repoDisabled := model.NewRepositoryID()
	repoRevoked := model.NewRepositoryID()
	repoPurged := model.NewRepositoryID()
	repoActive := model.NewRepositoryID()

	wtDisabled := model.NewWorktreeID()
	taskBoundRevoked := model.NewTaskID()

	obsBlockedRepo := model.SourceObservationIDFromDigest([32]byte{11})
	srcBlockedRepo := model.SourceReceiptIDFromDigest([32]byte{11})
	obsSuppressed := model.SourceObservationIDFromDigest([32]byte{12})
	srcSuppressed := model.SourceReceiptIDFromDigest([32]byte{12})
	obsClean := model.SourceObservationIDFromDigest([32]byte{13})
	srcClean := model.SourceReceiptIDFromDigest([32]byte{13})

	type jobCase struct {
		name      string
		job       store.Job
		wantAllow bool
	}
	var cases []jobCase
	modelName := cfg.Llm.Model

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		seedBackfillRepo(t, tx, repoDisabled.String(), 301, true, false, nowUS)
		seedBackfillRepo(t, tx, repoRevoked.String(), 302, false, true, nowUS)
		seedBackfillRepo(t, tx, repoPurged.String(), 303, false, false, nowUS)
		seedBackfillRepo(t, tx, repoActive.String(), 304, false, false, nowUS)
		seedBackfillWorktree(t, tx, wtDisabled.String(), repoDisabled.String(), nowUS)

		if err := tx.Conn().Exec(`
			INSERT INTO scope_purges (
				repository_id, repository_revision, stage, confirmation_frontier,
				deletion_generation, next_ordinal, purge_job_id, recorded_at_us, updated_seq, payload_json
			) VALUES ('` + repoPurged.String() + `', 1, 'purged', 1, 1, 0, 'job:purge-lease', 100, 1, '{}')
		`); err != nil {
			return err
		}

		// Task bound via workstreams to repoRevoked.
		revStr := repoRevoked.String()
		if err := tx.UpsertWorkstream(store.Workstream{
			RevisionID: model.NewRevisionID().String(), WorkstreamID: model.NewWorkstreamID().String(),
			IsCurrent: true, TaskID: taskBoundRevoked.String(), RepositoryID: &revStr,
			Status: "active", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		// Source records: one on disabled repo, one suppressed, one clean.
		disStr := repoDisabled.String()
		actStr := repoActive.String()
		if err := tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID: obsBlockedRepo.String(), SourceReceiptID: srcBlockedRepo.String(),
			SourceInstanceID: "inst-blk", SourceRevision: "r1", SourceRecordIdentity: "rec-1",
			SourceSessionRef: "sess-blk", SourceKind: "codex_rollout", ObservationRole: "user",
			ArchiveMode: "redacted", SourceSequence: 1, CasRef: "cas-1",
			ProtectedLength: 10, OriginalLength: 10, EventTimeUS: nowUS, RecordedAtUS: nowUS,
			RepositoryID: &disStr, ReceiptJSON: `{}`, ObservationJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID: obsSuppressed.String(), SourceReceiptID: srcSuppressed.String(),
			SourceInstanceID: "inst-sup", SourceRevision: "r1", SourceRecordIdentity: "rec-2",
			SourceSessionRef: "sess-sup", SourceKind: "codex_rollout", ObservationRole: "user",
			ArchiveMode: "redacted", SourceSequence: 1, CasRef: "cas-2",
			ProtectedLength: 10, OriginalLength: 10, EventTimeUS: nowUS, RecordedAtUS: nowUS,
			RepositoryID: &actStr, SuppressionRefHash: strPtr("lease-sup-hash"),
			ReceiptJSON: `{}`, ObservationJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID: obsClean.String(), SourceReceiptID: srcClean.String(),
			SourceInstanceID: "inst-ok", SourceRevision: "r1", SourceRecordIdentity: "rec-3",
			SourceSessionRef: "sess-ok", SourceKind: "codex_rollout", ObservationRole: "user",
			ArchiveMode: "redacted", SourceSequence: 1, CasRef: "cas-3",
			ProtectedLength: 10, OriginalLength: 10, EventTimeUS: nowUS, RecordedAtUS: nowUS,
			RepositoryID: &actStr, ReceiptJSON: `{}`, ObservationJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.Conn().Exec(
			`INSERT INTO suppression_hashes (ref_hash, target_kind, target_id) VALUES ('lease-sup-hash', 'atom', 'atom:dead')`,
		); err != nil {
			return err
		}

		// --- 1. asset_extraction_v1 cases ---
		repoSupExt := model.NewRepositoryID()
		seedBackfillRepo(t, tx, repoSupExt.String(), 305, false, false, nowUS)
		for _, tc := range []struct {
			name      string
			repo      *model.RepositoryID
			obs       *model.SourceObservationID
			wantAllow bool
		}{
			{"extract/user_disabled", &repoDisabled, &obsClean, false},
			{"extract/trust_revoked", &repoRevoked, &obsClean, false},
			{"extract/scope_purges", &repoPurged, &obsClean, false},
			{"extract/suppressed_obs", &repoSupExt, &obsSuppressed, false},
			{"extract/active_ok", &repoActive, &obsClean, true},
		} {
			ep, dig := seedLeaseTestEpisodeAndDigest(
				t, tx, tc.repo, nil, model.NewTaskID(), tc.obs, model.EpisodeClosed, 1, nowUS,
			)
			j := makeQueuedJob(
				JobKindAssetExtraction, extract.IdempotencyKey(dig.SemanticDigestID),
				ep.RevisionID.String(), 1, 1, 1, cfgHash, &modelName, `{"max_wall_time_ms":60000}`,
			)
			if err := tx.UpsertJob(j); err != nil {
				return err
			}
			cases = append(cases, jobCase{name: tc.name, job: j, wantAllow: tc.wantAllow})
		}

		// --- 2. procedure_distillation_v1 cases ---
		// Seed at least distill.MinNewDigestsInitial digests per repo so active_ok
		// satisfies the initial batch threshold and blocked cases test access gates.
		repoSupDist := model.NewRepositoryID()
		seedBackfillRepo(t, tx, repoSupDist.String(), 306, false, false, nowUS)
		for i := 0; i < distill.MinNewDigestsInitial; i++ {
			seedLeaseTestEpisodeAndDigest(
				t, tx, &repoSupDist, nil, model.NewTaskID(), &obsSuppressed, model.EpisodeClosed, 1, nowUS,
			)
		}
		for _, r := range []model.RepositoryID{repoDisabled, repoRevoked, repoPurged, repoActive} {
			for i := 1; i < distill.MinNewDigestsInitial; i++ {
				seedLeaseTestEpisodeAndDigest(
					t, tx, &r, nil, model.NewTaskID(), &obsClean, model.EpisodeClosed, 1, nowUS,
				)
			}
		}
		for _, tc := range []struct {
			name      string
			repo      model.RepositoryID
			wantAllow bool
		}{
			{"distill/user_disabled", repoDisabled, false},
			{"distill/trust_revoked", repoRevoked, false},
			{"distill/scope_purges", repoPurged, false},
			{"distill/suppressed_obs", repoSupDist, false},
			{"distill/active_ok", repoActive, true},
		} {
			j := makeQueuedJob(
				JobKindProcedureDistillation, distill.IdempotencyKey(tc.repo, 999999),
				tc.repo.String(), 2, 999999, 1, cfgHash, &modelName, `{"max_wall_time_ms":60000}`,
			)
			if err := tx.UpsertJob(j); err != nil {
				return err
			}
			cases = append(cases, jobCase{name: tc.name, job: j, wantAllow: tc.wantAllow})
		}

		// --- 3. semantic_synthesis_v1 cases ---
		repoSupSyn := model.NewRepositoryID()
		seedBackfillRepo(t, tx, repoSupSyn.String(), 307, false, false, nowUS)
		for _, tc := range []struct {
			name      string
			repo      *model.RepositoryID
			wt        *model.WorktreeID
			task      model.TaskID
			obs       *model.SourceObservationID
			wantAllow bool
		}{
			{"synthesis/user_disabled", &repoDisabled, nil, model.NewTaskID(), &obsClean, false},
			{"synthesis/trust_revoked", &repoRevoked, nil, model.NewTaskID(), &obsClean, false},
			{"synthesis/scope_purges", &repoPurged, nil, model.NewTaskID(), &obsClean, false},
			{"synthesis/nullrepo_wt_disabled", nil, &wtDisabled, model.NewTaskID(), &obsClean, false},
			{"synthesis/nullrepo_task_revoked", nil, nil, taskBoundRevoked, &obsClean, false},
			{"synthesis/nullrepo_source_blocked", nil, nil, model.NewTaskID(), &obsBlockedRepo, false},
			{"synthesis/suppressed_obs", &repoSupSyn, nil, model.NewTaskID(), &obsSuppressed, false},
			{"synthesis/active_ok", &repoActive, nil, model.NewTaskID(), &obsClean, true},
		} {
			ep, _ := seedLeaseTestEpisodeAndDigest(
				t, tx, tc.repo, tc.wt, tc.task, tc.obs, model.EpisodeClosed, 0, nowUS,
			)
			j := makeQueuedJob(
				JobKindSemanticSynthesis, "semantic_synthesis_v1:"+ep.RevisionID.String(),
				ep.RevisionID.String(), 0, 1, 1, cfgHash, &modelName, `{"max_wall_time_ms":60000}`,
			)
			if err := tx.UpsertJob(j); err != nil {
				return err
			}
			cases = append(cases, jobCase{name: tc.name, job: j, wantAllow: tc.wantAllow})
		}

		// --- 4. deep_dream_v1 cases (must fail closed even when s.dream == nil!) ---
		for _, tc := range []struct {
			name      string
			repo      model.RepositoryID
			wantAllow bool
		}{
			{"dream/user_disabled", repoDisabled, false},
			{"dream/trust_revoked", repoRevoked, false},
			{"dream/scope_purges", repoPurged, false},
			{"dream/active_ok", repoActive, true},
		} {
			j := makeQueuedJob(
				JobKindDeepDream, dream.ManualKeyPrefix+tc.repo.String()+":lease-test",
				tc.repo.String(), dream.ManualPriority, 999999, 1, cfgHash, &modelName, `{"max_wall_time_ms":60000}`,
			)
			if err := tx.UpsertJob(j); err != nil {
				return err
			}
			cases = append(cases, jobCase{name: tc.name, job: j, wantAllow: tc.wantAllow})
		}
		return nil
	}); err != nil {
		t.Fatalf("seed lease currency fixtures: %v", err)
	}

	// Also verify JobKindDeepDream currency fails closed when s.dream IS wired.
	dreamSvc := dream.NewService(st, nil, dream.Options{Clock: clk})
	schedWithDream, err := New(Options{Store: st, Config: effCfg, Clock: clk, Dream: dreamSvc})
	if err != nil {
		t.Fatalf("New scheduler with dream: %v", err)
	}
	for _, tc := range []struct {
		name      string
		repo      model.RepositoryID
		wantAllow bool
	}{
		{"dream_wired/user_disabled", repoDisabled, false},
		{"dream_wired/trust_revoked", repoRevoked, false},
		{"dream_wired/scope_purges", repoPurged, false},
		{"dream_wired/active_ok", repoActive, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := makeQueuedJob(
				JobKindDeepDream, dream.ManualKeyPrefix+tc.repo.String()+":lease-wired",
				tc.repo.String(), dream.ManualPriority, 999999, 1, cfgHash, &modelName, `{"max_wall_time_ms":60000}`,
			)
			var cur bool
			if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
				var cErr error
				cur, cErr = schedWithDream.jobTargetIsCurrentInReader(rx, j, cfg, cfgHash)
				return cErr
			}); err != nil {
				t.Fatalf("jobTargetIsCurrentInReader(%s): %v", tc.name, err)
			}
			if cur != tc.wantAllow {
				t.Fatalf("jobTargetIsCurrentInReader(%s) = %v, want %v", tc.name, cur, tc.wantAllow)
			}
		})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var cur bool
			if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
				var cErr error
				cur, cErr = sched.jobTargetIsCurrentInReader(rx, tc.job, cfg, cfgHash)
				return cErr
			}); err != nil {
				t.Fatalf("jobTargetIsCurrentInReader: %v", err)
			}
			if cur != tc.wantAllow {
				t.Fatalf("jobTargetIsCurrentInReader(%s) = %v, want %v", tc.name, cur, tc.wantAllow)
			}

			claimed, err := sched.ClaimJob(ctx, tc.job, cfg, cfgHash, nil, nowUS)
			if err != nil {
				t.Fatalf("ClaimJob(%s): %v", tc.name, err)
			}
			if tc.wantAllow {
				if claimed == nil || claimed.State != "leased" {
					t.Fatalf("expected %s leased, got %+v", tc.name, claimed)
				}
			} else {
				if claimed != nil {
					t.Fatalf("blocked job %s MUST NOT be leased, got %+v", tc.name, claimed)
				}
				live := mustGetJob(t, st, tc.job.JobID)
				if live.State != "failed" {
					t.Fatalf("expected blocked job %s marked failed/stale_generation, got %+v", tc.name, live)
				}
			}
		})
	}
}
