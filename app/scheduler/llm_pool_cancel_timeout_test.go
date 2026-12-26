package scheduler

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"testing"
	"time"

	"evertrace/core/config"
	"evertrace/memory/pipeline/synthesis"
	"evertrace/storage/store"
)

var allLLMPoolKinds = []string{
	JobKindSemanticSynthesis,
	JobKindProcedureDistillation,
	JobKindDeepDream,
	JobKindSessionSegmentation,
}

func newBlockingLLMPoolHarness(t *testing.T, now time.Time) (*llmPoolHarness, <-chan struct{}) {
	t.Helper()
	var reqOnce sync.Once
	reqStarted := make(chan struct{})
	unblock := make(chan struct{})
	h := newLLMPoolHarness(t, now, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		reqOnce.Do(func() { close(reqStarted) })
		select {
		case <-r.Context().Done():
		case <-unblock:
		}
	}), nil)
	t.Cleanup(func() { close(unblock) })
	return h, reqStarted
}

func TestLLMPool_MidHTTPCancelReleasesLeaseToQueued(t *testing.T) {
	for _, kind := range allLLMPoolKinds {
		t.Run(kind, func(t *testing.T) {
			h, reqStarted := newBlockingLLMPoolHarness(t, time.Date(2026, 12, 25, 16, 0, 0, 0, time.UTC))
			job := h.seedJob(kind, "cancel-syn", true)

			runCtx, cancel := context.WithCancel(context.Background())
			go func() {
				select {
				case <-reqStarted:
				case <-time.After(3 * time.Second):
				}
				cancel()
			}()

			if _, err := h.sched.dispatchSynthesisJobs(runCtx, []store.Job{job}, h.cfg, h.cfgHash, nil, time.Minute); err != nil {
				t.Fatalf("dispatchSynthesisJobs: %v", err)
			}
			select {
			case <-reqStarted:
			default:
				t.Fatalf("expected outbound LLM HTTP request to start before cancel")
			}

			live, _, hasLeased := h.readJobAndUsage(job.JobID)
			if live.State != "queued" || live.LeaseUntilUS != nil || live.TerminalJSON != nil || live.BackoffUntilUS != nil || hasLeased {
				t.Fatalf("cancel (%s): want clean queued row without lease/terminal/backoff, got %+v hasLeased=%v", kind, live, hasLeased)
			}
		})
	}
}

func TestLLMPool_MidHTTPDeadlineExceededReleasesLeaseWithBackoff(t *testing.T) {
	for _, kind := range allLLMPoolKinds {
		t.Run(kind, func(t *testing.T) {
			h, reqStarted := newBlockingLLMPoolHarness(t, time.Date(2026, 12, 25, 17, 0, 0, 0, time.UTC))
			job := h.seedJob(kind, "timeout-syn", true)

			prog, err := h.sched.dispatchSynthesisJobs(context.Background(), []store.Job{job}, h.cfg, h.cfgHash, nil, 300*time.Millisecond)
			if err != nil || !prog.Retryable {
				t.Fatalf("dispatchSynthesisJobs(%s): prog=%+v err=%v", kind, prog, err)
			}
			select {
			case <-reqStarted:
			default:
				t.Fatalf("expected outbound LLM HTTP request to start before deadline")
			}

			live, usage, hasLeased := h.readJobAndUsage(job.JobID)
			audit, ok := store.DecodeTerminalAudit(live.TerminalJSON)
			if live.State != "failed" || live.LeaseUntilUS != nil || !ok || audit.Reason != "source_unavailable" ||
				live.BackoffUntilUS == nil || *live.BackoffUntilUS <= h.clk.NowUS() || hasLeased {
				t.Fatalf("timeout (%s): unexpected job state=%q lease=%v audit=%+v backoff=%v hasLeased=%v",
					kind, live.State, live.LeaseUntilUS, audit, live.BackoffUntilUS, hasLeased)
			}

			if kind == JobKindSemanticSynthesis {
				if usage.InputTokens != 0 || usage.Calls != 0 {
					t.Fatalf("timed-out synthesis job must release reservation, got usage=%+v", usage)
				}
				var retries []store.Job
				if err := h.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
					var rErr error
					retries, rErr = synthesis.RetryFailedJobs(rx, h.cfg.Llm, h.cfgHash, time.Minute, *live.BackoffUntilUS+1, 4)
					return rErr
				}); err != nil {
					t.Fatal(err)
				}
				if len(retries) != 1 || retries[0].JobID != job.JobID || retries[0].State != "queued" {
					t.Fatalf("expected timed-out synthesis job retryable after backoff, got %+v", retries)
				}
			}
		})
	}
}

func TestLLMPool_ReleaseCanceledLeaseFencesStaleAttempt(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	effCfg := config.DefaultEffectiveConfig()
	m := effCfg.Config().Llm.Model

	jobA := makeQueuedJob(JobKindSemanticSynthesis, "syn:stale-cancel", "rev:1", 0, 1, 1, effCfg.Hash(), &m, `{"max_wall_time_ms":60000}`)
	jobA.State, jobA.Attempt = "leased", 2
	leaseA := clk.NowUS() + int64(time.Minute/time.Microsecond)
	jobA.LeaseUntilUS = &leaseA

	jobB := jobA
	jobB.Attempt = 4
	leaseB := clk.NowUS() + int64(2*time.Minute/time.Microsecond)
	jobB.LeaseUntilUS = &leaseB
	upsertJobsTx(t, st, jobB)

	sched, err := New(Options{Store: st, Config: effCfg, Clock: clk})
	if err != nil {
		t.Fatalf("New scheduler: %v", err)
	}
	if err := sched.releaseCanceledLease(jobA, clk.NowUS()); err != nil {
		t.Fatalf("releaseCanceledLease: %v", err)
	}
	got := mustGetJob(t, st, jobA.JobID)
	if got.State != "leased" || got.Attempt != 4 || got.LeaseUntilUS == nil || *got.LeaseUntilUS != leaseB {
		b, _ := json.Marshal(got)
		t.Fatalf("stale releaseCanceledLease clobbered live Worker B: %s", string(b))
	}
}
