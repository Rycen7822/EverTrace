package scheduler

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/dream"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/distill"
	"evertrace/internal/pipeline/extract"
	"evertrace/internal/store"
)

func seedScheduledDreamFixtureJob(
	t *testing.T,
	st *store.Store,
	svc *dream.Service,
	cfg config.Config,
	cfgHash [32]byte,
	nowUS int64,
) store.Job {
	t.Helper()
	repo := model.NewRepositoryID()
	wt := model.NewWorktreeID()
	obs := newTestObsID("dream-sched-obs-1")
	repoStr := repo.String()
	wtStr := wt.String()
	oldUS := nowUS - int64(2*time.Hour/time.Microsecond)

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repoStr,
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CommonDirDev:       1,
			CommonDirIno:       1,
			CurrentPath:        "/workspace/dream-sched-repo",
			RecordedAtUS:       oldUS,
			PayloadJSON:        `{}`,
		}); err != nil {
			return err
		}
		surf := "Observation grounding scheduled deep dream retry test"
		if err := tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID:  obs.String(),
			SourceReceiptID:      model.SourceReceiptIDFromDigest(sha256.Sum256([]byte(obs.String()))).String(),
			SourceInstanceID:     "src-dream-sched",
			SourceRevision:       "r1",
			SourceRecordIdentity: "rec-dream-sched-1",
			SourceSessionRef:     "sess-dream-sched",
			SourceKind:           string(model.EvidenceSourceCodexSessionJSONL),
			ObservationRole:      string(model.ObservationRoleOther),
			ArchiveMode:          "exact",
			SourceSequence:       1,
			EventTimeUS:          oldUS,
			RecordedAtUS:         oldUS,
			RepositoryID:         &repoStr,
			WorktreeID:           &wtStr,
			SurfaceText:          &surf,
			ReceiptJSON:          `{"source_role":"tool","content_trust":"observed"}`,
			ObservationJSON:      `{"text":"Observation grounding scheduled deep dream retry test"}`,
		}); err != nil {
			return err
		}

		draft := model.AtomDraft{
			Kind:            model.AtomKindClaim,
			EpistemicStatus: model.EpistemicUnverified,
			Value: model.AtomValue{
				Subject:              "dream_retry",
				Predicate:            "requires",
				Text:                 "Retry failed transient scheduled deep_dream_v1 jobs after backoff.",
				Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
				CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
			},
			Scope:                   model.RepositoryScope(repo),
			ApplicabilityExpr:       model.ApplicabilityAlways(),
			ValidityInterval:        model.ValidityInterval{ValidFromUS: oldUS},
			Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceLlmDerived},
			SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{obs},
			EvidenceRefs:            codec.NonNilSlice[string]{obs.String()},
			SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
			SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
			ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		}
		prop := model.RevisionProposal{
			ProposalID:         model.NewRevisionProposalID(),
			ProposalRevisionID: model.NewRevisionID(),
			TargetKind:         model.ProposalTargetAtom,
			Operation:          model.ProposalOpCreate,
			Payload: model.ProposalPayload{
				Kind: model.ProposalTargetAtom,
				Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft},
			},
			EvidenceRefs:     codec.NonNilSlice[string]{obs.String()},
			SourceCohortRefs: codec.NonNilSlice[string]{obs.String()},
			Eligibility:      model.EligibilityManualRequired,
			Status:           model.ProposalStatusPending,
			WaitingOn:        codec.NonNilSlice[model.ProposalWaitingOn]{},
			CreatedBy:        model.ProposalCreatedByAgent,
			CreatedAtUS:      oldUS,
		}
		if err := prop.Seal(); err != nil {
			return err
		}
		row, err := store.ProposalRowFromModel(prop, nil, true, oldUS)
		if err != nil {
			return err
		}
		return tx.UpsertProposal(row)
	}); err != nil {
		t.Fatalf("seed scheduled dream fixture: %v", err)
	}

	jobs, err := svc.PlanScheduled(context.Background(), cfg, cfgHash, nowUS, 4)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("dream.PlanScheduled: len=%d err=%v", len(jobs), err)
	}
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		jobs[0].UpdatedSeq = tx.Seq()
		return tx.UpsertJob(jobs[0])
	}); err != nil {
		t.Fatal(err)
	}
	return jobs[0]
}

func writeChatCompletionJSON(w http.ResponseWriter, content string) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"choices": []map[string]any{
			{"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": content}},
		},
		"usage": map[string]any{"prompt_tokens": 32, "completion_tokens": 12},
	})
}

func TestRunOnce_RetriesFailedTransientNonSynthesisLLMJobs(t *testing.T) {
	cases := []struct {
		name           string
		kind           string
		manualDream    bool
		deepEnabled    bool
		maxTasksPerRun uint8
		failByDrop     bool
		okJSON         string
	}{
		{
			name:           "asset_extraction_v1_503_then_200",
			kind:           JobKindAssetExtraction,
			deepEnabled:    true,
			maxTasksPerRun: 8,
			okJSON:         `{"ops":[{"draft_idx":0,"action":"add","target_id":null,"merged_value":null,"reason":"distinct"}]}`,
		},
		{
			name:           "procedure_distillation_v1_503_then_200",
			kind:           JobKindProcedureDistillation,
			deepEnabled:    true,
			maxTasksPerRun: 8,
			okJSON:         `{"ops":[]}`,
		},
		{
			name:           "deep_dream_v1_scheduled_transport_then_200",
			kind:           JobKindDeepDream,
			manualDream:    false,
			deepEnabled:    true,
			maxTasksPerRun: 8,
			failByDrop:     true,
			okJSON:         `{"decisions":[]}`,
		},
		{
			name:           "deep_dream_v1_manual_when_deep_disabled",
			kind:           JobKindDeepDream,
			manualDream:    true,
			deepEnabled:    false,
			maxTasksPerRun: 0,
			failByDrop:     true,
			okJSON:         `{"decisions":[]}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if hits.Add(1) == 1 {
					if tc.failByDrop {
						if hj, ok := w.(http.Hijacker); ok {
							conn, _, err := hj.Hijack()
							if err == nil {
								_ = conn.Close()
								return
							}
						}
					}
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = w.Write([]byte(`{"error":"transient upstream 503"}`))
					return
				}
				writeChatCompletionJSON(w, tc.okJSON)
			}))
			defer srv.Close()

			clk := newFakeClock(time.Date(2026, 12, 26, 6, 0, 0, 0, time.UTC))
			st := openTestStore(t, clk)

			cfg := makeTestEffectiveConfig(t, srv.URL+"/v1", 2).Config()
			cfg.Dreaming.DeepEnabled = tc.deepEnabled
			cfg.Dreaming.DeepMinDelta = 1
			cfg.Dreaming.MaxLlmTasksPerRun = tc.maxTasksPerRun
			cfg.Dreaming.ProcedureDistillationMode = config.ProcedureDistillationClusteredAuto
			effCfg, err := config.NewEffectiveConfig(cfg)
			if err != nil {
				t.Fatalf("NewEffectiveConfig: %v", err)
			}
			cfgHash := effCfg.Hash()

			cb := llm.NewCircuitBreaker(clk)
			sem := llm.NewDynamicSemaphore(2)
			client, err := llm.NewSemanticClient(
				cfg.Llm,
				llm.WithClock(clk),
				llm.WithCircuitBreaker(cb),
				llm.WithSemaphore(sem),
				llm.WithEnvLookup(func(k string) (string, bool) {
					if k == cfg.Llm.APIKeyEnv {
						return "test-secret", true
					}
					return "", false
				}),
			)
			if err != nil {
				t.Fatalf("NewSemanticClient: %v", err)
			}

			extSvc := extract.NewService(st, client, nil, clk)
			distSvc := distill.NewService(st, client, nil, clk)
			dreamSvc := dream.NewService(st, client, dream.Options{Clock: clk})

			var job store.Job
			switch tc.kind {
			case JobKindAssetExtraction:
				job = seedExtractFixtureJob(t, st, extSvc, cfg, cfgHash, clk.NowUS())
			case JobKindProcedureDistillation:
				job = seedDistillFixtureJob(t, st, distSvc, cfg, cfgHash, clk.NowUS())
			case JobKindDeepDream:
				if tc.manualDream {
					job = seedDreamFixtureJob(t, st, dreamSvc, cfg, cfgHash, clk.NowUS())
				} else {
					job = seedScheduledDreamFixtureJob(t, st, dreamSvc, cfg, cfgHash, clk.NowUS())
				}
			}

			sched, err := New(Options{
				Store:          st,
				Config:         effCfg,
				Clock:          clk,
				LLMClient:      client,
				CircuitBreaker: cb,
				Semaphore:      sem,
				Extract:        extSvc,
				Distill:        distSvc,
				Dream:          dreamSvc,
			})
			if err != nil {
				t.Fatalf("New scheduler: %v", err)
			}

			// Tick 1: transient failure -> failed/source_unavailable with future backoff.
			if _, err := sched.RunOnce(context.Background()); err != nil {
				t.Fatalf("Tick 1 RunOnce: %v", err)
			}
			afterFail := mustGetJob(t, st, job.JobID)
			if afterFail.State != "failed" {
				t.Fatalf("expected state=failed after transient failure, got %q", afterFail.State)
			}
			audit, ok := DecodeTerminalAudit(afterFail.TerminalJSON)
			if !ok || audit.Reason != "source_unavailable" {
				t.Fatalf("expected failed/source_unavailable, got raw=%v audit=%+v", afterFail.TerminalJSON, audit)
			}
			if afterFail.BackoffUntilUS == nil || *afterFail.BackoffUntilUS <= clk.NowUS() {
				t.Fatalf("expected future backoff_until_us, got %v (now=%d)", afterFail.BackoffUntilUS, clk.NowUS())
			}
			if afterFail.Attempt != 2 {
				t.Fatalf("expected attempt=2 after first failed claim, got %d", afterFail.Attempt)
			}
			if gotHits := hits.Load(); gotHits != 1 {
				t.Fatalf("expected 1 HTTP hit on Tick 1, got %d", gotHits)
			}

			// ComputeNextWakeAt MUST schedule a wake at backoff_until_us so the daemon wakes to retry!
			wakeAt, err := sched.ComputeNextWakeAt(context.Background(), false)
			if err != nil {
				t.Fatalf("ComputeNextWakeAt: %v", err)
			}
			wantWake := time.UnixMicro(*afterFail.BackoffUntilUS).UTC()
			if wakeAt.After(wantWake.Add(time.Millisecond)) || wakeAt.Before(wantWake.Add(-time.Millisecond)) {
				t.Fatalf("ComputeNextWakeAt = %v, want ~%v (backoff_until_us)", wakeAt.UTC(), wantWake)
			}

			// Tick before backoff expires MUST NOT retry early.
			clk.Advance(time.Second)
			if _, err := sched.RunOnce(context.Background()); err != nil {
				t.Fatalf("Pre-backoff RunOnce: %v", err)
			}
			if still := mustGetJob(t, st, job.JobID); still.State != "failed" || hits.Load() != 1 {
				t.Fatalf("job retried before backoff expiry: state=%q hits=%d", still.State, hits.Load())
			}

			// Advance past backoff -> RunOnce MUST re-queue and succeed!
			clk.Advance(10 * time.Minute)
			if _, err := sched.RunOnce(context.Background()); err != nil {
				t.Fatalf("Retry RunOnce: %v", err)
			}
			afterRetry := mustGetJob(t, st, job.JobID)
			if afterRetry.State != "succeeded" {
				t.Fatalf("R2-BUG-046 REGRESSION (%s): expected state=succeeded after retry, got state=%q term=%v",
					tc.kind, afterRetry.State, afterRetry.TerminalJSON)
			}
			if afterRetry.Attempt != 4 {
				t.Fatalf("expected attempt=4 after requeue(+1)+claim(+1), got %d", afterRetry.Attempt)
			}
			if afterRetry.UpdatedSeq <= afterFail.UpdatedSeq {
				t.Fatalf("expected updated_seq to advance: fail=%d retry=%d", afterFail.UpdatedSeq, afterRetry.UpdatedSeq)
			}
			if gotHits := hits.Load(); gotHits != 2 {
				t.Fatalf("expected 2 total HTTP hits (1 fail + 1 retry), got %d", gotHits)
			}
		})
	}
}

func TestRetryFailedNonSynthesisLLMJobs_GuardsAndComputeNextWakeAt(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 26, 7, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)

	effCfg := makeTestEffectiveConfig(t, "http://127.0.0.1:9999/v1", 2)
	cfg := effCfg.Config()
	cfg.Dreaming.DeepEnabled = false
	cfg.Dreaming.ProcedureDistillationMode = config.ProcedureDistillationClusteredAuto
	var err error
	effCfg, err = config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig: %v", err)
	}
	cfgHash := effCfg.Hash()
	otherHash := sha256.Sum256([]byte("other-config"))
	modelID := cfg.Llm.Model
	otherModel := "other-model"
	nowUS := clk.NowUS()
	pastBackoff := nowUS - 1_000_000
	futureBackoff := nowUS + 15_000_000

	termTransient := EncodeTerminalAudit("failed", "source_unavailable", nil)
	termUnsupported := EncodeTerminalAudit("failed", "unsupported", nil)

	makeFailed := func(kind, idem, target string, gen, attempt int64, hash [32]byte, mid *string, backoff *int64, term string) store.Job {
		j := makeQueuedJob(kind, idem, target, 2, 1, gen, hash, mid, `{"max_wall_time_ms":60000}`)
		j.State = "failed"
		j.Attempt = attempt
		j.BackoffUntilUS = backoff
		j.TerminalJSON = &term
		return j
	}

	repoBusy := model.NewRepositoryID().String()
	repoManual := model.NewRepositoryID().String()
	repoSched := model.NewRepositoryID().String()
	repoDistOK := model.NewRepositoryID().String()

	// Eligible for immediate retry (pastBackoff):
	segOK := makeFailed(JobKindSessionSegmentation, "seg:ok", "sess:1", 1, 2, cfgHash, &modelID, &pastBackoff, termTransient)
	extOK := makeFailed(JobKindAssetExtraction, "ext:ok", "rev:1", 1, 2, cfgHash, &modelID, &pastBackoff, termTransient)
	distOK := makeFailed(JobKindProcedureDistillation, "dist:ok", repoDistOK, 1, 2, cfgHash, &modelID, &pastBackoff, termTransient)
	dreamManOK := makeFailed(
		JobKindDeepDream, dream.ManualKeyPrefix+repoManual+":r1", repoManual,
		1, 2, cfgHash, &modelID, &pastBackoff, termTransient,
	)

	// Ineligible rows (MUST NOT be retried):
	dreamSchedDisabled := makeFailed(JobKindDeepDream, "deep_dream_v1:sched:1", repoSched, 1, 2, cfgHash, &modelID, &pastBackoff, termTransient)
	exhausted := makeFailed(JobKindAssetExtraction, "ext:exhausted", "rev:2", 1, MaxLLMAttempts, cfgHash, &modelID, &pastBackoff, termTransient)
	unsupported := makeFailed(JobKindAssetExtraction, "ext:unsupported", "rev:3", 1, 2, cfgHash, &modelID, &pastBackoff, termUnsupported)
	staleHash := makeFailed(JobKindAssetExtraction, "ext:stale-hash", "rev:4", 1, 2, otherHash, &modelID, &pastBackoff, termTransient)
	wrongModel := makeFailed(JobKindAssetExtraction, "ext:wrong-model", "rev:5", 1, 2, cfgHash, &otherModel, &pastBackoff, termTransient)
	supOld := makeFailed(JobKindAssetExtraction, "ext:sup", "rev:6", 1, 2, cfgHash, &modelID, &pastBackoff, termTransient)
	supNew := makeQueuedJob(JobKindAssetExtraction, "ext:sup", "rev:6b", 2, 2, 2, cfgHash, &modelID, `{"max_wall_time_ms":60000}`)
	supNew.State = "succeeded"
	distBusyActive := makeQueuedJob(JobKindProcedureDistillation, "dist:busy:new", repoBusy, 2, 2, 1, cfgHash, &modelID, `{"max_wall_time_ms":60000}`)
	distBusyFailed := makeFailed(JobKindProcedureDistillation, "dist:busy:old", repoBusy, 1, 2, cfgHash, &modelID, &pastBackoff, termTransient)

	all := []store.Job{
		segOK, extOK, distOK, dreamManOK,
		dreamSchedDisabled, exhausted, unsupported, staleHash, wrongModel,
		supOld, supNew, distBusyActive, distBusyFailed,
	}
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		for _, j := range all {
			j.UpdatedSeq = tx.Seq()
			if err := tx.UpsertJob(j); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed guard jobs: %v", err)
	}
	prevSeqExt := mustGetJob(t, st, extOK.JobID).UpdatedSeq

	n, err := retryFailedNonSynthesisLLMJobs(context.Background(), st, cfg, cfgHash, nowUS, PerLaneLimit)
	if err != nil {
		t.Fatalf("retryFailedNonSynthesisLLMJobs: %v", err)
	}
	if n != 4 {
		t.Fatalf("expected exactly 4 eligible jobs retried, got %d", n)
	}

	for _, id := range []string{segOK.JobID, extOK.JobID, distOK.JobID, dreamManOK.JobID} {
		got := mustGetJob(t, st, id)
		if got.State != "queued" || got.Attempt != 3 || got.BackoffUntilUS != nil || got.TerminalJSON != nil {
			t.Fatalf("expected job %s requeued cleanly, got %+v", id, got)
		}
	}
	if got := mustGetJob(t, st, extOK.JobID); got.UpdatedSeq <= prevSeqExt {
		t.Fatalf("expected updated_seq to advance on requeue: prev=%d got=%d", prevSeqExt, got.UpdatedSeq)
	}

	for _, id := range []string{
		dreamSchedDisabled.JobID, exhausted.JobID, unsupported.JobID,
		staleHash.JobID, wrongModel.JobID, supOld.JobID, distBusyFailed.JobID,
	} {
		got := mustGetJob(t, st, id)
		if got.State != "failed" || got.Attempt != mustInitialAttempt(id, exhausted.JobID) {
			t.Fatalf("ineligible job %s must remain failed, got state=%q attempt=%d", id, got.State, got.Attempt)
		}
	}

	// Verify ComputeNextWakeAt ignores non-retryable/disabled/exhausted/superseded future backoffs
	// and wakes ONLY for an eligible retryable failed job (while respecting circuit cooldown).
	stWake := openTestStore(t, clk)
	cb := llm.NewCircuitBreaker(clk)
	sched, err := New(Options{
		Store:          stWake,
		Config:         effCfg,
		Clock:          clk,
		CircuitBreaker: cb,
	})
	if err != nil {
		t.Fatalf("New scheduler: %v", err)
	}

	ineligibleFuture := []store.Job{
		makeFailed(JobKindDeepDream, "dd:sched:fut", repoSched, 1, 2, cfgHash, &modelID, &futureBackoff, termTransient),
		makeFailed(JobKindAssetExtraction, "ext:exh:fut", "rev:f1", 1, MaxLLMAttempts, cfgHash, &modelID, &futureBackoff, termTransient),
		makeFailed(JobKindAssetExtraction, "ext:unsup:fut", "rev:f2", 1, 2, cfgHash, &modelID, &futureBackoff, termUnsupported),
		makeFailed(JobKindAssetExtraction, "ext:sup:fut", "rev:f3", 1, 2, cfgHash, &modelID, &futureBackoff, termTransient),
		func() store.Job {
			j := makeQueuedJob(JobKindAssetExtraction, "ext:sup:fut", "rev:f3b", 2, 2, 2, cfgHash, &modelID, `{"max_wall_time_ms":60000}`)
			j.State = "succeeded"
			return j
		}(),
	}
	if err := stWake.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		for _, j := range ineligibleFuture {
			j.UpdatedSeq = tx.Seq()
			if err := tx.UpsertJob(j); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed ineligible future jobs: %v", err)
	}

	wakeNone, err := sched.ComputeNextWakeAt(context.Background(), false)
	if err != nil {
		t.Fatalf("ComputeNextWakeAt(ineligible): %v", err)
	}
	if wakeNone.Sub(clk.Now()) < time.Hour {
		t.Fatalf("ineligible failed jobs triggered spurious early wake: %v", wakeNone.Sub(clk.Now()))
	}

	// Add an eligible retryable failed asset_extraction_v1 with 15s backoff -> wakes in 15s!
	eligibleFuture := makeFailed(JobKindAssetExtraction, "ext:ok:fut", "rev:f4", 1, 2, cfgHash, &modelID, &futureBackoff, termTransient)
	if err := stWake.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		eligibleFuture.UpdatedSeq = tx.Seq()
		return tx.UpsertJob(eligibleFuture)
	}); err != nil {
		t.Fatalf("seed eligible future job: %v", err)
	}

	wakeEligible, err := sched.ComputeNextWakeAt(context.Background(), false)
	if err != nil {
		t.Fatalf("ComputeNextWakeAt(eligible): %v", err)
	}
	if d := wakeEligible.Sub(clk.Now()); d < 14*time.Second || d > 16*time.Second {
		t.Fatalf("expected ~15s wake for retryable failed asset_extraction_v1, got %v", d)
	}

	// Open LLM circuit breaker (60s cooldown) -> short 15s synthesis backoff MUST be suppressed!
	endpoint, _ := llm.LLMEndpointForConfig(cfg.Llm)
	cb.RecordHTTPFailure(endpoint, http.StatusTooManyRequests, 0)
	wakeCooldown, err := sched.ComputeNextWakeAt(context.Background(), false)
	if err != nil {
		t.Fatalf("ComputeNextWakeAt(cooldown): %v", err)
	}
	if d := wakeCooldown.Sub(clk.Now()); d < 59*time.Second {
		t.Fatalf("expected circuit cooldown (>=59s) to suppress 15s failed LLM backoff, got %v", d)
	}
}

func mustInitialAttempt(id, exhaustedID string) int64 {
	if id == exhaustedID {
		return MaxLLMAttempts
	}
	return 2
}
