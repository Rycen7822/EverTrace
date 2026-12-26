package llm

import (
	"context"
	"errors"
	"math"
	"sync"
	"testing"
	"time"

	"evertrace/core/config"
	"evertrace/storage/store"
)

func openQuotaTestStore(t *testing.T, clk Clock) *store.Store {
	t.Helper()
	st, err := store.Open(t.TempDir(), store.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestStoreQuotaLedgerRolloverAdmissionAndDeepSearchRAII(t *testing.T) {
	t.Parallel()

	dayD := time.Date(2026, 12, 25, 23, 59, 59, 0, time.UTC)
	dayD1 := time.Date(2026, 12, 26, 0, 0, 1, 0, time.UTC)
	dayD2 := time.Date(2026, 12, 27, 0, 0, 1, 0, time.UTC)

	clk := newFakeClock(dayD1)
	st := openQuotaTestStore(t, clk)
	ledger := NewStoreQuotaLedger(st, WithQuotaClock(clk))

	ctx := context.Background()
	cfg := config.DefaultConfig().Llm
	cfg.DailyCallBudget = 5
	cfg.DailyInputTokenBudget = 10_000
	cfg.DailyOutputTokenBudget = 5_000

	extraD1 := Usage{InputTokens: 500, OutputTokens: 100, Calls: 1, WallTimeUS: 250_000}
	if err := ledger.RecordExtraUsage(ctx, extraD1, dayD1.UnixMicro()); err != nil {
		t.Fatalf("RecordExtraUsage: %v", err)
	}

	resNeed := Usage{InputTokens: 300, OutputTokens: 50, Calls: 1, WallTimeUS: 100_000}
	res1, err := ledger.ReserveDeepSearch(ctx, nil, cfg, resNeed, clk.Now().Add(2*time.Second))
	if err != nil {
		t.Fatalf("ReserveDeepSearch: %v", err)
	}
	if got, want := ledger.InteractiveUsage(dayD1.UnixMicro()), AddUsage(extraD1, resNeed); got != want {
		t.Fatalf("InteractiveUsage = %+v, want %+v", got, want)
	}
	if stale := ledger.InteractiveUsage(dayD.UnixMicro()); !stale.IsZero() {
		t.Fatalf("stale day usage = %+v, want zero", stale)
	}

	// Budget enforcement includes committed + reserved.
	if ok, _, err := ledger.CanAdmitJobLocked(ctx, nil, cfg, Usage{Calls: 4}, dayD1.UnixMicro(), ""); err != nil || ok {
		t.Fatalf("expected budget denied for 4 more calls when 2 used/reserved")
	}

	// Finish settles actual usage and releases reservation.
	if err := res1.Finish(Usage{InputTokens: 120, OutputTokens: 20, Calls: 1, WallTimeUS: 40_000}); err != nil {
		t.Fatalf("res1.Finish: %v", err)
	}
	_ = res1.AbortIfUnsettled()

	// AbortIfUnsettled charges reserved tokens and elapsed wall time.
	res2, err := ledger.ReserveDeepSearch(ctx, nil, cfg, Usage{InputTokens: 200, OutputTokens: 40, Calls: 1, WallTimeUS: 5_000_000}, time.Time{})
	if err != nil {
		t.Fatalf("ReserveDeepSearch res2: %v", err)
	}
	clk.Advance(250 * time.Millisecond)
	if err := res2.AbortIfUnsettled(); err != nil {
		t.Fatalf("res2.AbortIfUnsettled: %v", err)
	}

	wantTotal := Usage{InputTokens: 820, OutputTokens: 160, Calls: 3, WallTimeUS: 540_000}
	if got := ledger.InteractiveUsage(dayD1.UnixMicro()); got != wantTotal {
		t.Fatalf("settled usage = %+v, want %+v", got, wantTotal)
	}

	// Fresh tracker over the same SQLite store sees persisted counters.
	reloaded := NewStoreQuotaLedger(st, WithQuotaClock(clk))
	if got := reloaded.InteractiveUsage(dayD1.UnixMicro()); got != wantTotal {
		t.Fatalf("reloaded SQLite usage = %+v, want %+v", got, wantTotal)
	}

	// UTC midnight rollover starts fresh.
	clk.Advance(24 * time.Hour)
	if got := reloaded.InteractiveUsage(dayD2.UnixMicro()); !got.IsZero() {
		t.Fatalf("next UTC day usage = %+v, want zero", got)
	}
	if _, err := reloaded.ReserveDeepSearch(ctx, nil, cfg, resNeed, clk.Now().Add(-time.Second)); !errors.Is(err, ErrTimeout) {
		t.Fatalf("expired deadline = %v, want ErrTimeout", err)
	}

	// Overflow & UnlimitedTokenBudget checks.
	cfg.DailyCallBudget = math.MaxUint32
	if QuotaAllowsAdditional(cfg, Usage{Calls: math.MaxUint32}, Usage{Calls: 1}) {
		t.Fatalf("MaxUint32 + 1 must not wrap")
	}
	cfg.UnlimitedTokenBudget = true
	cfg.DailyCallBudget = 5
	if !QuotaAllowsAdditional(cfg, Usage{InputTokens: 1_000_000, Calls: 4}, Usage{InputTokens: 1_000_000, Calls: 1}) {
		t.Fatalf("UnlimitedTokenBudget should skip token limits")
	}
	if QuotaAllowsAdditional(cfg, Usage{Calls: 5}, Usage{Calls: 1}) {
		t.Fatalf("UnlimitedTokenBudget must still enforce DailyCallBudget")
	}
}

func TestStoreQuotaLedgerConcurrentReservations(t *testing.T) {
	t.Parallel()

	clk := newFakeClock(time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC))
	st := openQuotaTestStore(t, clk)
	ledger := NewStoreQuotaLedger(st, WithQuotaClock(clk))

	cfg := config.DefaultConfig().Llm
	cfg.DailyCallBudget = 4
	cfg.DailyInputTokenBudget = 100_000
	cfg.DailyOutputTokenBudget = 50_000

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		admitted int
		denied   int
	)
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := ledger.ReserveDeepSearch(context.Background(), nil, cfg, Usage{InputTokens: 100, OutputTokens: 10, Calls: 1, WallTimeUS: 1000}, time.Time{})
			mu.Lock()
			if err == nil {
				admitted++
			} else if errors.Is(err, ErrBudgetExhausted) {
				denied++
			}
			mu.Unlock()
			if res != nil {
				_ = res.Finish(Usage{InputTokens: 100, OutputTokens: 10, Calls: 1, WallTimeUS: 1000})
			}
		}()
	}
	wg.Wait()
	if admitted != 4 || denied != 6 {
		t.Fatalf("concurrent admission = (%d admitted, %d denied), want (4, 6)", admitted, denied)
	}
}
