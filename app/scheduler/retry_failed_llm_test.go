package scheduler

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/memory/llm"
	"evertrace/memory/pipeline/dream"
	"evertrace/storage/store"
)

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
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if hits.Add(1) == 1 {
					if tc.failByDrop {
						if hj, ok := w.(http.Hijacker); ok {
							if conn, _, err := hj.Hijack(); err == nil {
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
			})

			h := newLLMPoolHarness(t, time.Date(2026, 12, 26, 6, 0, 0, 0, time.UTC), handler, func(cfg *config.Config) {
				cfg.Dreaming.DeepEnabled = tc.deepEnabled
				cfg.Dreaming.DeepMinDelta = 1
				cfg.Dreaming.MaxLlmTasksPerRun = tc.maxTasksPerRun
			})
			job := h.seedJob(tc.kind, "retry", tc.manualDream)

			if _, err := h.sched.RunOnce(context.Background()); err != nil {
				t.Fatalf("Tick 1 RunOnce: %v", err)
			}
			afterFail := mustGetJob(t, h.st, job.JobID)
			if afterFail.State != "failed" {
				t.Fatalf("expected state=failed after transient failure, got %q", afterFail.State)
			}
			audit, ok := store.DecodeTerminalAudit(afterFail.TerminalJSON)
			if !ok || audit.Reason != "source_unavailable" {
				t.Fatalf("expected failed/source_unavailable, got raw=%v audit=%+v", afterFail.TerminalJSON, audit)
			}
			if afterFail.BackoffUntilUS == nil || *afterFail.BackoffUntilUS <= h.clk.NowUS() {
				t.Fatalf("expected future backoff_until_us, got %v (now=%d)", afterFail.BackoffUntilUS, h.clk.NowUS())
			}
			if afterFail.Attempt != 2 {
				t.Fatalf("expected attempt=2 after first failed claim, got %d", afterFail.Attempt)
			}
			if gotHits := hits.Load(); gotHits != 1 {
				t.Fatalf("expected 1 HTTP hit on Tick 1, got %d", gotHits)
			}

			wakeAt, err := h.sched.ComputeNextWakeAt(context.Background(), false)
			if err != nil {
				t.Fatalf("ComputeNextWakeAt: %v", err)
			}
			wantWake := time.UnixMicro(*afterFail.BackoffUntilUS).UTC()
			if wakeAt.After(wantWake.Add(time.Millisecond)) || wakeAt.Before(wantWake.Add(-time.Millisecond)) {
				t.Fatalf("ComputeNextWakeAt = %v, want ~%v (backoff_until_us)", wakeAt.UTC(), wantWake)
			}

			h.clk.Advance(time.Second)
			if _, err := h.sched.RunOnce(context.Background()); err != nil {
				t.Fatalf("Pre-backoff RunOnce: %v", err)
			}
			if still := mustGetJob(t, h.st, job.JobID); still.State != "failed" || hits.Load() != 1 {
				t.Fatalf("job retried before backoff expiry: state=%q hits=%d", still.State, hits.Load())
			}

			h.clk.Advance(10 * time.Minute)
			if _, err := h.sched.RunOnce(context.Background()); err != nil {
				t.Fatalf("Retry RunOnce: %v", err)
			}
			afterRetry := mustGetJob(t, h.st, job.JobID)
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

	cfg := makeTestEffectiveConfig(t, "http://127.0.0.1:9999/v1", 2).Config()
	cfg.Dreaming.DeepEnabled = false
	cfg.Dreaming.ProcedureDistillationMode = config.ProcedureDistillationClusteredAuto
	effCfg, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig: %v", err)
	}
	cfgHash := effCfg.Hash()
	otherHash := sha256.Sum256([]byte("other-config"))
	modelID, otherModel := cfg.Llm.Model, "other-model"
	nowUS := clk.NowUS()
	pastBackoff, futureBackoff := nowUS-1_000_000, nowUS+15_000_000

	termTransient := store.EncodeTerminalAudit("failed", "source_unavailable", nil)
	termUnsupported := store.EncodeTerminalAudit("failed", "unsupported", nil)

	makeFailed := func(kind, idem, target string, gen, attempt int64, hash [32]byte, mid *string, backoff *int64, term string) store.Job {
		j := makeQueuedJob(kind, idem, target, 2, 1, gen, hash, mid, `{"max_wall_time_ms":60000}`)
		j.State = "failed"
		j.Attempt = attempt
		j.BackoffUntilUS = backoff
		j.TerminalJSON = &term
		return j
	}
	makeSucceeded := func(kind, idem, target string, gen int64) store.Job {
		j := makeQueuedJob(kind, idem, target, 2, 2, gen, cfgHash, &modelID, `{"max_wall_time_ms":60000}`)
		j.State = "succeeded"
		return j
	}
	upsertBatch := func(dst *store.Store, jobs ...store.Job) {
		t.Helper()
		if err := dst.WithWriteTx(context.Background(), func(tx *store.Tx) error {
			for _, j := range jobs {
				j.UpdatedSeq = tx.Seq()
				if err := tx.UpsertJob(j); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatalf("seed jobs: %v", err)
		}
	}

	repoBusy := model.NewRepositoryID().String()
	repoManual := model.NewRepositoryID().String()
	repoSched := model.NewRepositoryID().String()
	repoDistOK := model.NewRepositoryID().String()

	segOK := makeFailed(JobKindSessionSegmentation, "seg:ok", "sess:1", 1, 2, cfgHash, &modelID, &pastBackoff, termTransient)
	extOK := makeFailed(JobKindAssetExtraction, "ext:ok", "rev:1", 1, 2, cfgHash, &modelID, &pastBackoff, termTransient)
	distOK := makeFailed(JobKindProcedureDistillation, "dist:ok", repoDistOK, 1, 2, cfgHash, &modelID, &pastBackoff, termTransient)
	dreamManOK := makeFailed(
		JobKindDeepDream, dream.ManualKeyPrefix+repoManual+":r1", repoManual,
		1, 2, cfgHash, &modelID, &pastBackoff, termTransient,
	)

	dreamSchedDisabled := makeFailed(JobKindDeepDream, "deep_dream_v1:sched:1", repoSched, 1, 2, cfgHash, &modelID, &pastBackoff, termTransient)
	exhausted := makeFailed(JobKindAssetExtraction, "ext:exhausted", "rev:2", 1, MaxLLMAttempts, cfgHash, &modelID, &pastBackoff, termTransient)
	unsupported := makeFailed(JobKindAssetExtraction, "ext:unsupported", "rev:3", 1, 2, cfgHash, &modelID, &pastBackoff, termUnsupported)
	staleHash := makeFailed(JobKindAssetExtraction, "ext:stale-hash", "rev:4", 1, 2, otherHash, &modelID, &pastBackoff, termTransient)
	wrongModel := makeFailed(JobKindAssetExtraction, "ext:wrong-model", "rev:5", 1, 2, cfgHash, &otherModel, &pastBackoff, termTransient)
	supOld := makeFailed(JobKindAssetExtraction, "ext:sup", "rev:6", 1, 2, cfgHash, &modelID, &pastBackoff, termTransient)
	supNew := makeSucceeded(JobKindAssetExtraction, "ext:sup", "rev:6b", 2)
	distBusyActive := makeQueuedJob(JobKindProcedureDistillation, "dist:busy:new", repoBusy, 2, 2, 1, cfgHash, &modelID, `{"max_wall_time_ms":60000}`)
	distBusyFailed := makeFailed(JobKindProcedureDistillation, "dist:busy:old", repoBusy, 1, 2, cfgHash, &modelID, &pastBackoff, termTransient)

	upsertBatch(st,
		segOK, extOK, distOK, dreamManOK,
		dreamSchedDisabled, exhausted, unsupported, staleHash, wrongModel,
		supOld, supNew, distBusyActive, distBusyFailed,
	)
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
		wantAttempt := int64(2)
		if id == exhausted.JobID {
			wantAttempt = MaxLLMAttempts
		}
		if got.State != "failed" || got.Attempt != wantAttempt {
			t.Fatalf("ineligible job %s must remain failed, got state=%q attempt=%d", id, got.State, got.Attempt)
		}
	}

	stWake := openTestStore(t, clk)
	cb := llm.NewCircuitBreaker(clk)
	sched, err := New(Options{Store: stWake, Config: effCfg, Clock: clk, CircuitBreaker: cb})
	if err != nil {
		t.Fatalf("New scheduler: %v", err)
	}

	upsertBatch(stWake,
		makeFailed(JobKindDeepDream, "dd:sched:fut", repoSched, 1, 2, cfgHash, &modelID, &futureBackoff, termTransient),
		makeFailed(JobKindAssetExtraction, "ext:exh:fut", "rev:f1", 1, MaxLLMAttempts, cfgHash, &modelID, &futureBackoff, termTransient),
		makeFailed(JobKindAssetExtraction, "ext:unsup:fut", "rev:f2", 1, 2, cfgHash, &modelID, &futureBackoff, termUnsupported),
		makeFailed(JobKindAssetExtraction, "ext:sup:fut", "rev:f3", 1, 2, cfgHash, &modelID, &futureBackoff, termTransient),
		makeSucceeded(JobKindAssetExtraction, "ext:sup:fut", "rev:f3b", 2),
	)

	wakeNone, err := sched.ComputeNextWakeAt(context.Background(), false)
	if err != nil {
		t.Fatalf("ComputeNextWakeAt(ineligible): %v", err)
	}
	if wakeNone.Sub(clk.Now()) < time.Hour {
		t.Fatalf("ineligible failed jobs triggered spurious early wake: %v", wakeNone.Sub(clk.Now()))
	}

	upsertBatch(stWake,
		makeFailed(JobKindAssetExtraction, "ext:ok:fut", "rev:f4", 1, 2, cfgHash, &modelID, &futureBackoff, termTransient),
	)

	wakeEligible, err := sched.ComputeNextWakeAt(context.Background(), false)
	if err != nil {
		t.Fatalf("ComputeNextWakeAt(eligible): %v", err)
	}
	if d := wakeEligible.Sub(clk.Now()); d < 14*time.Second || d > 16*time.Second {
		t.Fatalf("expected ~15s wake for retryable failed asset_extraction_v1, got %v", d)
	}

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
