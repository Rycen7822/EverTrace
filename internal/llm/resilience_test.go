package llm

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/ext/fts5"

	"evertrace/internal/config"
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

func openTestSchemaDB(t *testing.T) *sqlite3.Conn {
	t.Helper()
	conn, err := sqlite3.Open(":memory:")
	if err != nil {
		t.Fatalf("sqlite3.Open: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := fts5.Register(conn); err != nil {
		t.Fatalf("fts5.Register: %v", err)
	}

	schemaBytes, err := os.ReadFile(filepath.Join("..", "store", "schema_v2_final.sql"))
	if err != nil {
		t.Fatalf("read schema_v2_final.sql: %v", err)
	}
	if err := conn.Exec(string(schemaBytes)); err != nil {
		t.Fatalf("exec schema_v2_final.sql: %v", err)
	}
	return conn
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

	conn := openTestSchemaDB(t)
	src := NewSQLiteDailyUsageSource(conn)

	// Insert 1 derivation_run today (10k in, 1k out, 1 call, 2s wall) and 1 yesterday (must be ignored).
	insertRun := func(id string, atUS int64, usageJSON string) {
		t.Helper()
		stmt, _, err := conn.Prepare(
			`INSERT INTO derivation_runs (derivation_run_id, to_watermark, status, created_at_us, updated_seq, usage_json, payload_json)
			 VALUES (?, 1, 'succeeded', ?, 1, ?, '{}')`,
		)
		if err != nil {
			t.Fatalf("prepare insertRun: %v", err)
		}
		defer stmt.Close()
		stmt.BindText(1, id)
		stmt.BindInt64(2, atUS)
		stmt.BindText(3, usageJSON)
		if err := stmt.Exec(); err != nil {
			t.Fatalf("exec insertRun: %v", err)
		}
	}
	insertRun("run:yesterday", clk.NowUS()-UTCDayUS, `{"input_tokens":999999,"output_tokens":999999,"calls":99,"wall_time_us":99999999}`)
	insertRun("run:today", clk.NowUS(), `{"input_tokens":10000,"output_tokens":1000,"calls":1,"wall_time_us":2000000}`)

	insertJob := func(id, kind, state, budgetJSON, termJSON string, atUS int64) {
		t.Helper()
		stmt, _, err := conn.Prepare(
			`INSERT INTO jobs (job_id, idempotency_key, kind, target_revision, target_watermark, target_generation,
			                   algorithm_revision, model_id, priority, state, attempt, config_hash, budget_json, terminal_json, occurred_at_us, updated_seq)
			 VALUES (?, ?, ?, 'rev:1', 1, 1, 'v1', 'model-1', 0, ?, 1, zeroblob(32), ?, NULLIF(?, ''), ?, 1)`,
		)
		if err != nil {
			t.Fatalf("prepare insertJob: %v", err)
		}
		defer stmt.Close()
		stmt.BindText(1, id)
		stmt.BindText(2, "key:"+id)
		stmt.BindText(3, kind)
		stmt.BindText(4, state)
		stmt.BindText(5, budgetJSON)
		stmt.BindText(6, termJSON)
		stmt.BindInt64(7, atUS)
		if err := stmt.Exec(); err != nil {
			t.Fatalf("exec insertJob: %v", err)
		}
	}

	budget100k := `{"max_input_tokens":100000,"max_output_tokens":8192,"max_calls":1,"max_wall_time_ms":60000}`
	// Cross-midnight leased job from yesterday STILL carries over today!
	insertJob("job:leased_peer", JobKindSemanticSynthesis, "leased", budget100k, "", clk.NowUS()-UTCDayUS)
	// Succeeded non-synthesis job releases SQLite reservation (Commit 800d3a56).
	insertJob("job:dd_ok", JobKindDeepDream, "succeeded", budget100k, "", clk.NowUS())
	// Failed(stale_generation) non-synthesis job also releases reservation (Commit 800d3a56).
	insertJob("job:ext_stale", JobKindAssetExtraction, "failed", budget100k, `{"reason":"stale_generation"}`, clk.NowUS())
	// Failed(source_unavailable) non-synthesis job retains worst-case reservation for today.
	insertJob("job:ext_fail", JobKindAssetExtraction, "failed", `{"max_input_tokens":16384,"max_output_tokens":4096,"max_calls":2,"max_wall_time_ms":30000}`, `{"reason":"source_unavailable"}`, clk.NowUS())

	// Expected SQLite usage: run:today (10k/1k/1/2s) + leased_peer (100k/8192/1/60s) + ext_fail (16384/4096/2/30s).
	sqlUsage, hasLeased, err := src.DailyLLMUsage(context.Background(), clk.NowUS(), "job:candidate")
	if err != nil {
		t.Fatalf("DailyLLMUsage: %v", err)
	}
	if !hasLeased {
		t.Fatalf("expected hasInFlightLeased=true for leased peer job")
	}
	if sqlUsage.InputTokens != 126_384 || sqlUsage.OutputTokens != 13_288 || sqlUsage.Calls != 4 || sqlUsage.WallTimeUS != 92_000_000 {
		t.Fatalf("unexpected SQLite daily usage: %+v", sqlUsage)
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
