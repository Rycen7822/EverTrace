package llm

import (
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/internal/config"
	"evertrace/internal/model"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(t time.Time) *fakeClock { return &fakeClock{now: t.UTC()} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) NowUS() int64 {
	return c.Now().UnixMicro()
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func TestCircuitBreakerBackoffReloadAndZeroShotShortCircuit(t *testing.T) {
	t.Parallel()

	clk := newFakeClock(time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC))
	cb := NewCircuitBreaker(clk)

	// 1. 401/402/403: immediate trip [300s, 900s, 1800s], ignoring Retry-After.
	for _, status := range []int{401, 402, 403} {
		ep := "https://api.example/v1/" + http.StatusText(status)
		d1, ok1 := cb.RecordHTTPFailure(ep, status, 15*time.Second)
		if !ok1 || d1 != 300*time.Second {
			t.Fatalf("status %d strike 1: got (%v, %v), want (300s, true)", status, d1, ok1)
		}
		d2, ok2 := cb.RecordHTTPFailure(ep, status, 15*time.Second)
		if !ok2 || d2 != 900*time.Second {
			t.Fatalf("status %d strike 2: got (%v, %v), want (900s, true)", status, d2, ok2)
		}
		d3, ok3 := cb.RecordHTTPFailure(ep, status, 15*time.Second)
		if !ok3 || d3 != 1800*time.Second {
			t.Fatalf("status %d strike 3: got (%v, %v), want (1800s, true)", status, d3, ok3)
		}
		// Strike 4 at same instant must NOT shorten or re-extend beyond 1800s.
		if _, ok4 := cb.RecordHTTPFailure(ep, status, 15*time.Second); ok4 {
			t.Fatalf("status %d strike 4 at same timestamp should not re-extend", status)
		}
		cb.RecordSuccess(ep)
		if rem := cb.CooldownRemaining(ep); rem != 0 {
			t.Fatalf("status %d expected cleared after 2xx, got %v", status, rem)
		}
	}

	// 2. 429: immediate trip [60s, 300s, 900s], honors Retry-After clamped [10s, 1800s].
	ep429 := "https://api.example/v1/chat/completions"
	hdr := http.Header{}
	hdr.Set("Retry-After", "120")
	ra, ok := ParseRetryAfter(hdr)
	if !ok || ra != 120*time.Second {
		t.Fatalf("ParseRetryAfter(120) = (%v, %v)", ra, ok)
	}
	if d, tripped := cb.RecordHTTPFailure(ep429, 429, ra); !tripped || d != 120*time.Second {
		t.Fatalf("429 with Retry-After=120: got (%v, %v), want (120s, true)", d, tripped)
	}
	// Retry-After > 1800s clamps to 1800s; Retry-After < 10s clamps to 10s (and max(tier, 10s)=60s).
	hdr.Set("Retry-After", "99999")
	if raMax, ok := ParseRetryAfter(hdr); !ok || raMax != 1800*time.Second {
		t.Fatalf("ParseRetryAfter(99999) = (%v, %v), want 1800s", raMax, ok)
	}
	hdr.Set("Retry-After", "2")
	if raMin, ok := ParseRetryAfter(hdr); !ok || raMin != 10*time.Second {
		t.Fatalf("ParseRetryAfter(2) = (%v, %v), want 10s", raMin, ok)
	}

	// 3. 5xx & transport: 3-strike [60s, 300s, 900s].
	ep503 := "https://api.example/v1/responses"
	if _, tripped := cb.RecordHTTPFailure(ep503, 503, 0); tripped || cb.CooldownRemaining(ep503) != 0 {
		t.Fatalf("503 strike 1 must not trip")
	}
	if _, tripped := cb.RecordHTTPFailure(ep503, 503, 0); tripped || cb.CooldownRemaining(ep503) != 0 {
		t.Fatalf("503 strike 2 must not trip")
	}
	if d, tripped := cb.RecordHTTPFailure(ep503, 503, 0); !tripped || d != 60*time.Second {
		t.Fatalf("503 strike 3: got (%v, %v), want (60s, true)", d, tripped)
	}
	if d, tripped := cb.RecordTransportFailure(ep503); !tripped || d != 300*time.Second {
		t.Fatalf("strike 4: got (%v, %v), want (300s, true)", d, tripped)
	}
	if d, tripped := cb.RecordTransportFailure(ep503); !tripped || d != 900*time.Second {
		t.Fatalf("strike 5: got (%v, %v), want (900s, true)", d, tripped)
	}

	// 4. Config reload Reset() clears ALL stale endpoints (no map leak!).
	if cb.EntryCount() != 2 {
		t.Fatalf("expected 2 entries before reset, got %d", cb.EntryCount())
	}
	cb.Reset()
	if cb.EntryCount() != 0 || cb.CooldownRemaining(ep429) != 0 || cb.CooldownRemaining(ep503) != 0 {
		t.Fatalf("Reset() must clear all endpoints")
	}

	// 5. End-to-end 100x 402 storm test: only 1 HTTP call sent, next 99 short-circuit before semaphore & admission!
	var httpHits, admitHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		w.WriteHeader(http.StatusPaymentRequired)
	}))
	defer srv.Close()

	cfg := config.DefaultConfig().Llm
	cfg.BaseURL = mustTestBaseURL(t, srv.URL+"/v1")
	cfg.APIKeyEnv = "K"
	client, err := NewSemanticClient(
		cfg,
		WithClock(clk),
		WithCircuitBreaker(cb),
		WithEnvLookup(testEnv(map[string]string{"K": "secret"})),
	)
	if err != nil {
		t.Fatalf("NewSemanticClient: %v", err)
	}
	for i := 0; i < 100; i++ {
		_, _, err := client.EvaluateDeepSearch(context.Background(), DeepSearchRewriteInput{Query: "q"}, 256, func(context.Context) error {
			admitHits.Add(1)
			return nil
		})
		if i == 0 && !errors.Is(err, ErrNonSuccess) {
			t.Fatalf("call 0 expected ErrNonSuccess, got %v", err)
		}
		if i > 0 && !errors.Is(err, ErrTransport) {
			t.Fatalf("call %d expected ErrTransport short-circuit, got %v", i, err)
		}
	}
	if httpHits.Load() != 1 || admitHits.Load() != 1 {
		t.Fatalf("expected exactly 1 HTTP & 1 admission across 100 calls during 402 cooldown, got http=%d admit=%d", httpHits.Load(), admitHits.Load())
	}
	if rem := client.CooldownRemaining(""); rem != 300*time.Second {
		t.Fatalf("expected 300s cooldown remaining, got %v", rem)
	}

	// Config reload reset immediately restores calls.
	client.ResetCircuitForReload()
	if rem := client.CooldownRemaining(""); rem != 0 {
		t.Fatalf("expected 0 cooldown after ResetCircuitForReload, got %v", rem)
	}
}

func TestDynamicSemaphoreHotResizeUnderRace(t *testing.T) {
	t.Parallel()

	// 1. Exact deterministic resize invariant: shrinking keeps in-flight permits in same counter.
	sem := NewDynamicSemaphore(2)
	p1, err := sem.Acquire(context.Background())
	if err != nil {
		t.Fatalf("acquire p1: %v", err)
	}
	p2, err := sem.Acquire(context.Background())
	if err != nil {
		t.Fatalf("acquire p2: %v", err)
	}
	sem.SetLimit(1)
	p1.Release()

	// Still 1 in use with limit 1 -> must block until context expires.
	shortCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	if _, err := sem.Acquire(shortCtx); !errors.Is(err, context.DeadlineExceeded) {
		cancel()
		t.Fatalf("expected DeadlineExceeded while inUse==limit==1, got %v", err)
	}
	cancel()

	p2.Release()
	// Idempotent double release must not corrupt inUse!
	p2.Release()

	p3, err := sem.Acquire(context.Background())
	if err != nil {
		t.Fatalf("acquire p3: %v", err)
	}
	sem.SetLimit(2)
	p4, err := sem.Acquire(context.Background())
	if err != nil {
		t.Fatalf("acquire p4 after SetLimit(2): %v", err)
	}
	p3.Release()
	p4.Release()
	if sem.InUse() != 0 {
		t.Fatalf("expected InUse=0, got %d", sem.InUse())
	}

	// 2. High-concurrency -race stress test with live SetLimit(4 -> 1 -> 4 -> 2 -> 4).
	stress := NewDynamicSemaphore(0) // defaults to 4
	if stress.Limit() != 4 {
		t.Fatalf("default semaphore limit=%d, want 4", stress.Limit())
	}
	var wg sync.WaitGroup
	var completed atomic.Int32
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ctx, c := context.WithTimeout(context.Background(), 2*time.Second)
			defer c()
			p, err := stress.Acquire(ctx)
			if err != nil {
				t.Errorf("worker %d acquire failed: %v", id, err)
				return
			}
			time.Sleep(time.Millisecond)
			p.Release()
			completed.Add(1)
		}(i)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for _, lim := range []uint8{1, 3, 2, 4, 1, 4} {
			stress.SetLimit(lim)
			time.Sleep(2 * time.Millisecond)
		}
	}()
	wg.Wait()
	if completed.Load() != 32 || stress.InUse() != 0 {
		t.Fatalf("stress mismatch: completed=%d inUse=%d", completed.Load(), stress.InUse())
	}
}

func TestQuotaLedgerDualSQLiteAtomic0600RAIIAndDeferFix(t *testing.T) {
	t.Parallel()

	day1 := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	clk := newFakeClock(day1)
	dataDir := t.TempDir()

	ledger, err := NewQuotaLedger(dataDir, WithQuotaClock(clk))
	if err != nil {
		t.Fatalf("NewQuotaLedger: %v", err)
	}

	// Storage-decoupled DailyUsageSource adapter (SQLite aggregation tested in internal/store).
	// Represents run:today (10k/1k/1/2s) + leased_peer (100k/8192/1/60s) + ext_fail (16384/4096/2/30s).
	src := NewDerivationDailyUsageSource(func(_ context.Context, _ int64, excludeJobID string) (model.DerivationQuotaUsage, bool, error) {
		hasLeased := excludeJobID != "job:leased_peer"
		return model.DerivationQuotaUsage{
			InputTokens:  126_384,
			OutputTokens: 13_288,
			Calls:        4,
			WallTimeUS:   92_000_000,
		}, hasLeased, nil
	})

	sqlUsage, hasLeased, err := src.DailyLLMUsage(context.Background(), clk.NowUS(), "job:candidate")
	if err != nil {
		t.Fatalf("DailyLLMUsage: %v", err)
	}
	if !hasLeased {
		t.Fatalf("expected hasInFlightLeased=true for leased peer job")
	}
	if sqlUsage.InputTokens != 126_384 || sqlUsage.OutputTokens != 13_288 || sqlUsage.Calls != 4 || sqlUsage.WallTimeUS != 92_000_000 {
		t.Fatalf("unexpected daily usage: %+v", sqlUsage)
	}

	// Commit 800d3a56 defer_llm_budget check: budget 150k -> candidate needing 100k is denied
	// with hasInFlightLeased=true so scheduler does NOT park until UTC midnight!
	cfg := config.DefaultConfig().Llm
	cfg.DailyInputTokenBudget = 150_000
	cfg.DailyCallBudget = math.MaxUint32 // 4294967295 uint32 overflow check!
	allowed, peerLeased, err := ledger.CanAdmitJobLocked(context.Background(), src, cfg, Usage{InputTokens: 100_000, Calls: 1}, clk.NowUS(), "job:candidate")
	if err != nil {
		t.Fatalf("CanAdmitJobLocked: %v", err)
	}
	if allowed || !peerLeased {
		t.Fatalf("expected (allowed=false, hasInFlightLeased=true), got (%v, %v)", allowed, peerLeased)
	}

	// Verify uint32 DailyCallBudget == math.MaxUint32 arithmetic (no wrap-around!).
	if !QuotaAllowsAdditional(cfg, Usage{Calls: 1}, Usage{Calls: 1}) {
		t.Fatalf("MaxUint32 DailyCallBudget must allow 1+1")
	}
	if QuotaAllowsAdditional(cfg, Usage{Calls: math.MaxUint32}, Usage{Calls: 1}) {
		t.Fatalf("MaxUint32 + 1 must NOT wrap around and succeed")
	}
	// UnlimitedTokenBudget skips token checks but STILL enforces DailyCallBudget and DailyWallTimeBudget.
	unlimCfg := cfg
	unlimCfg.UnlimitedTokenBudget = true
	unlimCfg.DailyCallBudget = 5
	if !QuotaAllowsAdditional(unlimCfg, Usage{InputTokens: 1_000_000, Calls: 4}, Usage{InputTokens: 1_000_000, Calls: 1}) {
		t.Fatalf("UnlimitedTokenBudget should skip token limit")
	}
	if QuotaAllowsAdditional(unlimCfg, Usage{Calls: 5}, Usage{Calls: 1}) {
		t.Fatalf("UnlimitedTokenBudget must still enforce DailyCallBudget")
	}

	// RAII DeepSearchReservation: Finish vs AbortIfUnsettled + atomic 0600 persistence.
	cfg.DailyInputTokenBudget = 500_000
	res1, err := ledger.ReserveDeepSearch(context.Background(), src, cfg, Usage{InputTokens: 4000, OutputTokens: 512, Calls: 1, WallTimeUS: 5_000_000}, clk.Now().Add(2*time.Second))
	if err != nil {
		t.Fatalf("ReserveDeepSearch res1: %v", err)
	}
	if res1.Reserved().WallTimeUS != 2_000_000 {
		t.Fatalf("expected WallTimeUS capped to deadline 2s, got %d", res1.Reserved().WallTimeUS)
	}
	// Verify file permissions: dir 0700, file 0600.
	dirInfo, err := os.Stat(filepath.Dir(ledger.QuotaPath()))
	if err != nil || dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("runtime dir mode=%v err=%v, want 0700", dirInfo.Mode().Perm(), err)
	}
	fileInfo, err := os.Stat(ledger.QuotaPath())
	if err != nil || fileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("quota file mode=%v err=%v, want 0600", fileInfo.Mode().Perm(), err)
	}

	if err := res1.Finish(Usage{InputTokens: 1200, OutputTokens: 150, Calls: 1, WallTimeUS: 400_000}); err != nil {
		t.Fatalf("res1.Finish: %v", err)
	}
	// Deferred AbortIfUnsettled after Finish must be a no-op!
	_ = res1.AbortIfUnsettled()

	// Unfinished reservation settled via AbortIfUnsettled charges reserved tokens + actual elapsed wall time.
	res2, err := ledger.ReserveDeepSearch(context.Background(), src, cfg, Usage{InputTokens: 3000, OutputTokens: 400, Calls: 1, WallTimeUS: 5_000_000}, time.Time{})
	if err != nil {
		t.Fatalf("ReserveDeepSearch res2: %v", err)
	}
	clk.Advance(250 * time.Millisecond)
	if err := res2.AbortIfUnsettled(); err != nil {
		t.Fatalf("res2.AbortIfUnsettled: %v", err)
	}

	// Non-synthesis claim settlement hook (released vs non-released).
	if err := SettleNonSynthesisUsage(context.Background(), ledger, JobKindDeepDream, "succeeded", "", Usage{InputTokens: 500, OutputTokens: 100, Calls: 1, WallTimeUS: 100_000}, Usage{InputTokens: 24_576, OutputTokens: 4_096, Calls: 1}, clk.NowUS()); err != nil {
		t.Fatalf("SettleNonSynthesisUsage released: %v", err)
	}
	// Unreleased failed job where spent <= reserved records 0 extra (no double-counting).
	if err := SettleNonSynthesisUsage(context.Background(), ledger, JobKindDeepDream, "failed", "source_unavailable", Usage{InputTokens: 500, OutputTokens: 100, Calls: 1, WallTimeUS: 100_000}, Usage{InputTokens: 24_576, OutputTokens: 4_096, Calls: 1, WallTimeUS: 1_000_000}, clk.NowUS()); err != nil {
		t.Fatalf("SettleNonSynthesisUsage unreleased: %v", err)
	}

	gotInteractive := ledger.InteractiveUsage(clk.NowUS())
	// 1200 + 3000 + 500 = 4700 in; 150 + 400 + 100 = 650 out; 1 + 1 + 1 = 3 calls; 400ms + 250ms + 100ms = 750ms.
	if gotInteractive.InputTokens != 4700 || gotInteractive.OutputTokens != 650 || gotInteractive.Calls != 3 || gotInteractive.WallTimeUS != 750_000 {
		t.Fatalf("unexpected interactive usage: %+v", gotInteractive)
	}

	// Reload from disk simulates daemon restart on same UTC day.
	reloaded, err := NewQuotaLedger(dataDir, WithQuotaClock(clk))
	if err != nil {
		t.Fatalf("NewQuotaLedger reload: %v", err)
	}
	if u := reloaded.InteractiveUsage(clk.NowUS()); u != gotInteractive {
		t.Fatalf("reloaded usage=%+v, want %+v", u, gotInteractive)
	}

	// UTC midnight rollover clears sidecar usage automatically.
	clk.Advance(24 * time.Hour)
	if u := reloaded.InteractiveUsage(clk.NowUS()); !u.IsZero() {
		t.Fatalf("expected zero usage after UTC day rollover, got %+v", u)
	}

	// Symlink refusal on quota file.
	symDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(symDir, "runtime"), 0o700)
	target := filepath.Join(symDir, "outside.json")
	_ = os.WriteFile(target, []byte("untouched"), 0o600)
	_ = os.Symlink(target, filepath.Join(symDir, "runtime", interactiveLLMQuotaFilename))
	symLedger, err := NewQuotaLedger(symDir, WithQuotaClock(clk))
	if err != nil {
		t.Fatalf("NewQuotaLedger symlink dir: %v", err)
	}
	if err := symLedger.RecordExtraUsage(context.Background(), Usage{InputTokens: 10, Calls: 1}, clk.NowUS()); err == nil {
		t.Fatalf("expected error refusing to overwrite symlink quota file")
	}
	if raw, _ := os.ReadFile(target); string(raw) != "untouched" {
		t.Fatalf("symlink target was modified!")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type errReadCloser struct {
	err error
}

func (e errReadCloser) Read([]byte) (int, error) { return 0, e.err }
func (e errReadCloser) Close() error             { return nil }

type blockingReadCloser struct {
	ctx    context.Context
	onRead chan struct{}
	once   sync.Once
}

func (b *blockingReadCloser) Read(p []byte) (int, error) {
	b.once.Do(func() { close(b.onRead) })
	<-b.ctx.Done()
	return 0, b.ctx.Err()
}

func (b *blockingReadCloser) Close() error { return nil }

func assertRoundTripStatus(t *testing.T, base http.RoundTripper, count *atomic.Int32) http.RoundTripper {
	t.Helper()
	return roundTripFunc(func(req *http.Request) (*http.Response, error) {
		resp, err := base.RoundTrip(req)
		if err != nil {
			t.Errorf("expected 200 OK headers before mid-body failure, RoundTrip failed early: %v", err)
			return nil, err
		}
		if resp.StatusCode == http.StatusOK {
			count.Add(1)
		}
		return resp, nil
	})
}

func TestCircuitBreakerMidBodyFailuresPreserveAndTrip(t *testing.T) {
	t.Parallel()

	const validDeepSearchBody = `{
		"choices": [{
			"finish_reason": "stop",
			"message": {"role": "assistant", "content": "{\"sufficient\":true,\"rewritten_queries\":[]}"}
		}],
		"usage": {"prompt_tokens": 10, "completion_tokens": 5}
	}`

	newTestClient := func(
		t *testing.T, baseURL string, clk *fakeClock, cb *CircuitBreaker,
		timeout time.Duration, rt http.RoundTripper,
	) *HTTPSemanticClient {
		t.Helper()
		cfg := config.DefaultConfig().Llm
		cfg.BaseURL = mustTestBaseURL(t, baseURL)
		cfg.APIKeyEnv = "K"
		opts := []ClientOption{
			WithClock(clk),
			WithCircuitBreaker(cb),
			WithEnvLookup(testEnv(map[string]string{"K": "secret"})),
		}
		if rt != nil {
			opts = append(opts, WithTransport(rt))
		}
		c, err := NewSemanticClient(cfg, opts...)
		if err != nil {
			t.Fatalf("NewSemanticClient: %v", err)
		}
		if timeout > 0 {
			c.timeout = timeout
		}
		return c
	}

	t.Run("midbody_tcp_drop_trips_circuit_and_escalates", func(t *testing.T) {
		t.Parallel()

		var httpHits, admitHits, ok200Count atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			httpHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", "512")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"choices":[`))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			panic(http.ErrAbortHandler)
		}))
		defer srv.Close()

		clk := newFakeClock(time.Date(2026, 12, 25, 13, 0, 0, 0, time.UTC))
		cb := NewCircuitBreaker(clk)
		client := newTestClient(t, srv.URL+"/v1", clk, cb, 2*time.Second, assertRoundTripStatus(t, srv.Client().Transport, &ok200Count))
		admit := func(context.Context) error {
			admitHits.Add(1)
			return nil
		}

		for strike := 1; strike <= 3; strike++ {
			_, _, err := client.EvaluateDeepSearch(context.Background(), DeepSearchRewriteInput{Query: "q"}, 256, admit)
			if !errors.Is(err, ErrTransport) {
				t.Fatalf("strike %d: expected ErrTransport, got %v", strike, err)
			}
			rem := client.CooldownRemaining("")
			if strike < 3 && rem != 0 {
				t.Fatalf("strike %d: expected 0 cooldown before 3rd strike, got %v", strike, rem)
			}
			if strike == 3 && rem != 60*time.Second {
				t.Fatalf("strike 3: expected 60s cooldown, got %v", rem)
			}
		}
		if ok200Count.Load() != 3 {
			t.Fatalf("expected 3 HTTP 200 header responses before mid-body drops, got %d", ok200Count.Load())
		}

		// 4th call must short-circuit before admission & HTTP dial.
		_, _, err := client.EvaluateDeepSearch(context.Background(), DeepSearchRewriteInput{Query: "q"}, 256, admit)
		if !errors.Is(err, ErrTransport) {
			t.Fatalf("call 4: expected ErrTransport short-circuit, got %v", err)
		}
		if httpHits.Load() != 3 || admitHits.Load() != 3 {
			t.Fatalf("expected 3 HTTP & 3 admit calls before short-circuit, got http=%d admit=%d", httpHits.Load(), admitHits.Load())
		}

		// After cooldown expires, next mid-body drop escalates to 300s.
		clk.Advance(61 * time.Second)
		_, _, err = client.EvaluateDeepSearch(context.Background(), DeepSearchRewriteInput{Query: "q"}, 256, admit)
		if !errors.Is(err, ErrTransport) {
			t.Fatalf("strike 4: expected ErrTransport, got %v", err)
		}
		if rem := client.CooldownRemaining(""); rem != 300*time.Second {
			t.Fatalf("strike 4: expected 300s escalated cooldown, got %v", rem)
		}
	})

	t.Run("midbody_stall_timeout_trips_circuit", func(t *testing.T) {
		t.Parallel()

		unblock := make(chan struct{})
		var httpHits, ok200Count atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			httpHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"choices":[`))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			select {
			case <-r.Context().Done():
			case <-unblock:
			}
		}))
		defer srv.Close()
		defer close(unblock)

		clk := newFakeClock(time.Date(2026, 12, 25, 13, 10, 0, 0, time.UTC))
		cb := NewCircuitBreaker(clk)
		client := newTestClient(t, srv.URL+"/v1", clk, cb, 60*time.Millisecond, assertRoundTripStatus(t, srv.Client().Transport, &ok200Count))

		for strike := 1; strike <= 3; strike++ {
			_, _, err := client.EvaluateDeepSearch(context.Background(), DeepSearchRewriteInput{Query: "q"}, 256, nil)
			if !errors.Is(err, ErrTimeout) {
				t.Fatalf("strike %d: expected ErrTimeout, got %v", strike, err)
			}
			rem := client.CooldownRemaining("")
			if strike < 3 && rem != 0 {
				t.Fatalf("strike %d: expected 0 cooldown before 3rd strike, got %v", strike, rem)
			}
			if strike == 3 && rem != 60*time.Second {
				t.Fatalf("strike 3: expected 60s cooldown, got %v", rem)
			}
		}
		if ok200Count.Load() != 3 {
			t.Fatalf("expected 3 HTTP 200 header responses before mid-body stalls, got %d", ok200Count.Load())
		}

		// 4th call short-circuits immediately without hitting the server.
		_, _, err := client.EvaluateDeepSearch(context.Background(), DeepSearchRewriteInput{Query: "q"}, 256, nil)
		if !errors.Is(err, ErrTransport) {
			t.Fatalf("call 4: expected ErrTransport short-circuit, got %v", err)
		}
		if httpHits.Load() != 3 {
			t.Fatalf("expected 3 HTTP calls before short-circuit, got %d", httpHits.Load())
		}
	})

	t.Run("midbody_failure_and_caller_cancel_preserve_prior_failure_streak", func(t *testing.T) {
		t.Parallel()

		// mode: 0 = 503, 1 = 200 mid-body TCP drop, 2 = 200 stall (for timeout), 3 = valid 200, 4 = 200 oversize
		var mode, ok200Count atomic.Int32
		unblock := make(chan struct{})

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch mode.Load() {
			case 0:
				w.WriteHeader(http.StatusServiceUnavailable)
			case 1:
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Length", "512")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"choices":[`))
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				panic(http.ErrAbortHandler)
			case 2:
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"choices":[`))
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				select {
				case <-r.Context().Done():
				case <-unblock:
				}
			case 3:
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, validDeepSearchBody)
			case 4:
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Length", "1048576")
				w.WriteHeader(http.StatusOK)
			}
		}))
		defer srv.Close()
		defer close(unblock)

		clk := newFakeClock(time.Date(2026, 12, 25, 13, 20, 0, 0, time.UTC))
		cb := NewCircuitBreaker(clk)
		client := newTestClient(t, srv.URL+"/v1", clk, cb, 80*time.Millisecond, assertRoundTripStatus(t, srv.Client().Transport, &ok200Count))

		// A. 2x 503 + 1x 200 mid-body TCP drop -> immediately trips 60s (prior streak not reset).
		mode.Store(0)
		for i := 0; i < 2; i++ {
			if _, _, err := client.EvaluateDeepSearch(context.Background(), DeepSearchRewriteInput{Query: "q"}, 256, nil); !errors.Is(err, ErrNonSuccess) {
				t.Fatalf("503 #%d: got %v, want ErrNonSuccess", i+1, err)
			}
		}
		if client.CooldownRemaining("") != 0 {
			t.Fatalf("expected 0 cooldown after 2x 503")
		}
		mode.Store(1)
		if _, _, err := client.EvaluateDeepSearch(context.Background(), DeepSearchRewriteInput{Query: "q"}, 256, nil); !errors.Is(err, ErrTransport) {
			t.Fatalf("mid-body drop after 2x 503: got %v, want ErrTransport", err)
		}
		if rem := client.CooldownRemaining(""); rem != 60*time.Second {
			t.Fatalf("mid-body drop after 2x 503 must trip 60s cooldown, got %v", rem)
		}

		// B. 2x 503 + 1x 200 mid-body timeout -> immediately trips 60s.
		client.ResetCircuitForReload()
		mode.Store(0)
		for i := 0; i < 2; i++ {
			if _, _, err := client.EvaluateDeepSearch(context.Background(), DeepSearchRewriteInput{Query: "q"}, 256, nil); !errors.Is(err, ErrNonSuccess) {
				t.Fatalf("503 #%d: got %v, want ErrNonSuccess", i+1, err)
			}
		}
		mode.Store(2)
		if _, _, err := client.EvaluateDeepSearch(context.Background(), DeepSearchRewriteInput{Query: "q"}, 256, nil); !errors.Is(err, ErrTimeout) {
			t.Fatalf("mid-body stall after 2x 503: got %v, want ErrTimeout", err)
		}
		if rem := client.CooldownRemaining(""); rem != 60*time.Second {
			t.Fatalf("mid-body stall after 2x 503 must trip 60s cooldown, got %v", rem)
		}

		// C. Caller-initiated context.Canceled deterministically inside readBoundedBody
		// neither trips circuit nor resets prior streak.
		client.ResetCircuitForReload()
		inBodyRead := make(chan struct{})
		var cancelMode atomic.Int32
		cancelRT := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if cancelMode.Load() == 0 {
				return &http.Response{
					StatusCode: http.StatusServiceUnavailable,
					Header:     make(http.Header),
					Body:       http.NoBody,
					Request:    req,
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       &blockingReadCloser{ctx: req.Context(), onRead: inBodyRead},
				Request:    req,
			}, nil
		})
		cancelClient := newTestClient(t, srv.URL+"/v1", clk, cb, 2*time.Second, cancelRT)
		cancelMode.Store(0)
		for i := 0; i < 2; i++ {
			if _, _, err := cancelClient.EvaluateDeepSearch(
				context.Background(), DeepSearchRewriteInput{Query: "q"}, 256, nil,
			); !errors.Is(err, ErrNonSuccess) {
				t.Fatalf("503 #%d: got %v, want ErrNonSuccess", i+1, err)
			}
		}
		cancelMode.Store(1)
		callCtx, cancel := context.WithCancel(context.Background())
		go func() {
			<-inBodyRead
			cancel()
		}()
		_, _, err := cancelClient.EvaluateDeepSearch(callCtx, DeepSearchRewriteInput{Query: "q"}, 256, nil)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("caller mid-body cancel: got %v, want context.Canceled", err)
		}
		if rem := cancelClient.CooldownRemaining(""); rem != 0 {
			t.Fatalf("caller mid-body cancel must not trip circuit, got cooldown=%v", rem)
		}
		// One more 503 must trip immediately (proving the 200 OK headers did NOT reset the 2 prior 503s).
		cancelMode.Store(0)
		if _, _, err := cancelClient.EvaluateDeepSearch(
			context.Background(), DeepSearchRewriteInput{Query: "q"}, 256, nil,
		); !errors.Is(err, ErrNonSuccess) {
			t.Fatalf("503 after cancel: got %v, want ErrNonSuccess", err)
		}
		if rem := cancelClient.CooldownRemaining(""); rem != 60*time.Second {
			t.Fatalf("503 after caller mid-body cancel must preserve prior streak and trip 60s, got %v", rem)
		}

		// D. 200 oversize response neither trips circuit nor resets prior streak.
		client.ResetCircuitForReload()
		mode.Store(0)
		for i := 0; i < 2; i++ {
			if _, _, err := client.EvaluateDeepSearch(context.Background(), DeepSearchRewriteInput{Query: "q"}, 256, nil); !errors.Is(err, ErrNonSuccess) {
				t.Fatalf("503 #%d: got %v, want ErrNonSuccess", i+1, err)
			}
		}
		mode.Store(4)
		if _, _, err := client.EvaluateDeepSearch(
			context.Background(), DeepSearchRewriteInput{Query: "q"}, 256, nil,
		); !errors.Is(err, ErrResponseOversize) {
			t.Fatalf("oversize 200: got %v, want ErrResponseOversize", err)
		}
		if rem := client.CooldownRemaining(""); rem != 0 {
			t.Fatalf("oversize 200 must not trip circuit, got cooldown=%v", rem)
		}
		mode.Store(0)
		if _, _, err := client.EvaluateDeepSearch(context.Background(), DeepSearchRewriteInput{Query: "q"}, 256, nil); !errors.Is(err, ErrNonSuccess) {
			t.Fatalf("503 after oversize: got %v, want ErrNonSuccess", err)
		}
		if rem := client.CooldownRemaining(""); rem != 60*time.Second {
			t.Fatalf("503 after oversize 200 must preserve prior streak and trip 60s, got %v", rem)
		}

		// E. Completed 200 body read DOES reset prior failure streak.
		client.ResetCircuitForReload()
		mode.Store(0)
		for i := 0; i < 2; i++ {
			if _, _, err := client.EvaluateDeepSearch(context.Background(), DeepSearchRewriteInput{Query: "q"}, 256, nil); !errors.Is(err, ErrNonSuccess) {
				t.Fatalf("503 #%d: got %v, want ErrNonSuccess", i+1, err)
			}
		}
		mode.Store(3)
		if _, _, err := client.EvaluateDeepSearch(context.Background(), DeepSearchRewriteInput{Query: "q"}, 256, nil); err != nil {
			t.Fatalf("valid 200: unexpected err=%v", err)
		}
		mode.Store(1)
		for i := 0; i < 2; i++ {
			if _, _, err := client.EvaluateDeepSearch(context.Background(), DeepSearchRewriteInput{Query: "q"}, 256, nil); !errors.Is(err, ErrTransport) {
				t.Fatalf("drop #%d after reset: got %v, want ErrTransport", i+1, err)
			}
			if rem := client.CooldownRemaining(""); rem != 0 {
				t.Fatalf("drop #%d after reset must not trip yet, got %v", i+1, rem)
			}
		}
		if _, _, err := client.EvaluateDeepSearch(context.Background(), DeepSearchRewriteInput{Query: "q"}, 256, nil); !errors.Is(err, ErrTransport) {
			t.Fatalf("drop #3 after reset: got %v, want ErrTransport", err)
		}
		if rem := client.CooldownRemaining(""); rem != 60*time.Second {
			t.Fatalf("drop #3 after reset must trip 60s, got %v", rem)
		}
	})

	t.Run("spurious_transport_canceled_midbody_counts_as_transport_failure", func(t *testing.T) {
		t.Parallel()

		rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       errReadCloser{err: context.Canceled},
				Request:    req,
			}, nil
		})
		clk := newFakeClock(time.Date(2026, 12, 25, 13, 30, 0, 0, time.UTC))
		cb := NewCircuitBreaker(clk)
		client := newTestClient(t, "http://127.0.0.1:1/v1", clk, cb, time.Second, rt)

		for strike := 1; strike <= 3; strike++ {
			_, _, err := client.EvaluateDeepSearch(context.Background(), DeepSearchRewriteInput{Query: "q"}, 256, nil)
			if !errors.Is(err, ErrTransport) {
				t.Fatalf("strike %d: expected ErrTransport on spurious body context.Canceled, got %v", strike, err)
			}
		}
		if rem := client.CooldownRemaining(""); rem != 60*time.Second {
			t.Fatalf("expected 60s cooldown after 3 spurious body cancels, got %v", rem)
		}
	})
}
