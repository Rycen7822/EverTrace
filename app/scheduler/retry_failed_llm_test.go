package scheduler

import (
	"context"
	"crypto/sha256"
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
		{"procedure_distillation_v1_503_then_200", JobKindProcedureDistillation, false, true, 8, false, `{"ops":[]}`},
		{"deep_dream_v1_scheduled_transport_then_200", JobKindDeepDream, false, true, 8, true, `{"decisions":[]}`},
		{"deep_dream_v1_manual_when_deep_disabled", JobKindDeepDream, true, false, 0, true, `{"decisions":[]}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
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
			audit, ok := store.DecodeTerminalAudit(afterFail.TerminalJSON)
			if afterFail.State != "failed" || !ok || audit.Reason != "source_unavailable" ||
				afterFail.BackoffUntilUS == nil || *afterFail.BackoffUntilUS <= h.clk.NowUS() ||
				afterFail.Attempt != 2 || hits.Load() != 1 {
				t.Fatalf("Tick 1 unexpected state: job=%+v audit=%+v hits=%d", afterFail, audit, hits.Load())
			}

			wakeAt, err := h.sched.ComputeNextWakeAt(context.Background(), false)
			if err != nil {
				t.Fatalf("ComputeNextWakeAt: %v", err)
			}
			wantWake := time.UnixMicro(*afterFail.BackoffUntilUS).UTC()
			if wakeAt.After(wantWake.Add(time.Millisecond)) || wakeAt.Before(wantWake.Add(-time.Millisecond)) {
				t.Fatalf("ComputeNextWakeAt = %v, want ~%v", wakeAt.UTC(), wantWake)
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
			if afterRetry.State != "succeeded" || afterRetry.Attempt != 4 || afterRetry.UpdatedSeq <= afterFail.UpdatedSeq || hits.Load() != 2 {
				t.Fatalf("retry failed (%s): job=%+v hits=%d", tc.kind, afterRetry, hits.Load())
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
		t.Fatal(err)
	}
	cfgHash, otherHash := effCfg.Hash(), sha256.Sum256([]byte("other-config"))
	modelID, otherModel := cfg.Llm.Model, "other-model"
	nowUS := clk.NowUS()
	pastBackoff, futureBackoff := nowUS-1_000_000, nowUS+15_000_000
	termTransient := store.EncodeTerminalAudit("failed", "source_unavailable", nil)
	termUnsupported := store.EncodeTerminalAudit("failed", "unsupported", nil)

	makeFailed := func(kind, idem, target string, gen, attempt int64, hash [32]byte, mid *string, backoff *int64, term string) store.Job {
		j := makeQueuedJob(kind, idem, target, 2, 1, gen, hash, mid, `{"max_wall_time_ms":60000}`)
		j.State, j.Attempt, j.BackoffUntilUS, j.TerminalJSON = "failed", attempt, backoff, &term
		return j
	}
	makeSucceeded := func(kind, idem, target string, gen int64) store.Job {
		j := makeQueuedJob(kind, idem, target, 2, 2, gen, cfgHash, &modelID, `{"max_wall_time_ms":60000}`)
		j.State = "succeeded"
		return j
	}

	repoBusy, repoManual := model.NewRepositoryID().String(), model.NewRepositoryID().String()
	repoSched, repoDistOK := model.NewRepositoryID().String(), model.NewRepositoryID().String()
	eligible := []store.Job{
		makeFailed(JobKindSessionSegmentation, "seg:ok", "sess:1", 1, 2, cfgHash, &modelID, &pastBackoff, termTransient),
		makeFailed(JobKindProcedureDistillation, "dist:ok", repoDistOK, 1, 2, cfgHash, &modelID, &pastBackoff, termTransient),
		makeFailed(JobKindDeepDream, dream.ManualKeyPrefix+repoManual+":r1", repoManual, 1, 2, cfgHash, &modelID, &pastBackoff, termTransient),
	}
	ineligible := []store.Job{
		makeFailed(JobKindDeepDream, "deep_dream_v1:sched:1", repoSched, 1, 2, cfgHash, &modelID, &pastBackoff, termTransient),
		makeFailed(JobKindSessionSegmentation, "seg:exhausted", "sess:2", 1, MaxLLMAttempts, cfgHash, &modelID, &pastBackoff, termTransient),
		makeFailed(JobKindSessionSegmentation, "seg:unsupported", "sess:3", 1, 2, cfgHash, &modelID, &pastBackoff, termUnsupported),
		makeFailed(JobKindSessionSegmentation, "seg:stale-hash", "sess:4", 1, 2, otherHash, &modelID, &pastBackoff, termTransient),
		makeFailed(JobKindSessionSegmentation, "seg:wrong-model", "sess:5", 1, 2, cfgHash, &otherModel, &pastBackoff, termTransient),
		makeFailed(JobKindSessionSegmentation, "seg:sup", "sess:6", 1, 2, cfgHash, &modelID, &pastBackoff, termTransient),
		makeFailed(JobKindProcedureDistillation, "dist:busy:old", repoBusy, 1, 2, cfgHash, &modelID, &pastBackoff, termTransient),
	}
	upsertJobsTx(t, st, append(append(eligible, ineligible...),
		makeSucceeded(JobKindSessionSegmentation, "seg:sup", "sess:6b", 2),
		makeQueuedJob(JobKindProcedureDistillation, "dist:busy:new", repoBusy, 2, 2, 1, cfgHash, &modelID, `{"max_wall_time_ms":60000}`),
	)...)

	n, err := retryFailedNonSynthesisLLMJobs(context.Background(), st, cfg, cfgHash, nowUS, PerLaneLimit)
	if err != nil || n != len(eligible) {
		t.Fatalf("retryFailedNonSynthesisLLMJobs: n=%d err=%v (want %d)", n, err, len(eligible))
	}
	for _, j := range eligible {
		if got := mustGetJob(t, st, j.JobID); got.State != "queued" || got.Attempt != 3 || got.BackoffUntilUS != nil || got.TerminalJSON != nil {
			t.Fatalf("expected %s requeued cleanly, got %+v", j.IdempotencyKey, got)
		}
	}
	for _, j := range ineligible {
		if got := mustGetJob(t, st, j.JobID); got.State != "failed" || got.Attempt != j.Attempt {
			t.Fatalf("ineligible %s must remain failed, got %+v", j.IdempotencyKey, got)
		}
	}

	// ComputeNextWakeAt honors eligible failed backoff and suppresses during open cooldown.
	stWake := openTestStore(t, clk)
	cb := llm.NewCircuitBreaker(clk)
	sched, _ := New(Options{Store: stWake, Config: effCfg, Clock: clk, CircuitBreaker: cb})
	upsertJobsTx(t, stWake,
		makeFailed(JobKindDeepDream, "dd:sched:fut", repoSched, 1, 2, cfgHash, &modelID, &futureBackoff, termTransient),
		makeFailed(JobKindSessionSegmentation, "seg:exh:fut", "sess:f1", 1, MaxLLMAttempts, cfgHash, &modelID, &futureBackoff, termTransient),
		makeFailed(JobKindSessionSegmentation, "seg:unsup:fut", "sess:f2", 1, 2, cfgHash, &modelID, &futureBackoff, termUnsupported),
		makeFailed(JobKindSessionSegmentation, "seg:sup:fut", "sess:f3", 1, 2, cfgHash, &modelID, &futureBackoff, termTransient),
		makeSucceeded(JobKindSessionSegmentation, "seg:sup:fut", "sess:f3b", 2),
	)
	if wake, err := sched.ComputeNextWakeAt(context.Background(), false); err != nil || wake.Sub(clk.Now()) < time.Hour {
		t.Fatalf("ineligible failed jobs triggered spurious wake: %v err=%v", wake.Sub(clk.Now()), err)
	}
	upsertJobsTx(t, stWake, makeFailed(JobKindSessionSegmentation, "seg:ok:fut", "sess:f4", 1, 2, cfgHash, &modelID, &futureBackoff, termTransient))
	wake, err := sched.ComputeNextWakeAt(context.Background(), false)
	if err != nil || wake.Sub(clk.Now()) < 14*time.Second || wake.Sub(clk.Now()) > 16*time.Second {
		t.Fatalf("expected ~15s wake for retryable failed job, got %v err=%v", wake.Sub(clk.Now()), err)
	}
	endpoint, _ := llm.LLMEndpointForConfig(cfg.Llm)
	cb.RecordHTTPFailure(endpoint, http.StatusTooManyRequests, 0)
	if wake, err := sched.ComputeNextWakeAt(context.Background(), false); err != nil || wake.Sub(clk.Now()) < 59*time.Second {
		t.Fatalf("expected cooldown >=59s to suppress 15s failed backoff, got %v err=%v", wake.Sub(clk.Now()), err)
	}
}
