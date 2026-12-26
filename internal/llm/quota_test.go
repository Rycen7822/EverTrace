package llm

import (
	"bytes"
	"context"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
)

func readPersistedQuota(t *testing.T, path string) (persistedInteractiveUsage, []byte) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read quota file %s: %v", path, err)
	}
	var got persistedInteractiveUsage
	if err := codec.UnmarshalStrict(raw, &got); err != nil {
		t.Fatalf("unmarshal quota file: %v", err)
	}
	return got, raw
}

func TestFileQuotaLedgerMonotonicUTCMidnightRollover(t *testing.T) {
	t.Parallel()

	dayD := time.Date(2026, 12, 25, 23, 59, 59, 0, time.UTC)
	dayD1 := time.Date(2026, 12, 26, 0, 0, 1, 0, time.UTC)
	dayD2 := time.Date(2026, 12, 27, 0, 0, 1, 0, time.UTC)

	dayDUS := dayD.UnixMicro()
	dayD1US := dayD1.UnixMicro()
	dayD2US := dayD2.UnixMicro()

	clk := newFakeClock(dayD1)
	dataDir := t.TempDir()
	ledger, err := NewQuotaLedger(dataDir, WithQuotaClock(clk))
	if err != nil {
		t.Fatalf("NewQuotaLedger: %v", err)
	}

	ctx := context.Background()
	cfg := config.DefaultConfig().Llm
	cfg.DailyCallBudget = 5
	cfg.DailyInputTokenBudget = 10_000
	cfg.DailyOutputTokenBudget = 5_000

	extraD1 := Usage{
		InputTokens:  500,
		OutputTokens: 100,
		Calls:        1,
		WallTimeUS:   250_000,
	}
	if err := ledger.RecordExtraUsage(ctx, extraD1, dayD1US); err != nil {
		t.Fatalf("RecordExtraUsage(dayD1): %v", err)
	}

	resNeedD1 := Usage{
		InputTokens:  300,
		OutputTokens: 50,
		Calls:        1,
		WallTimeUS:   100_000,
	}
	resD1, err := ledger.ReserveDeepSearch(ctx, nil, cfg, resNeedD1, time.Time{})
	if err != nil {
		t.Fatalf("ReserveDeepSearch(dayD1): %v", err)
	}

	wantActiveD1 := AddUsage(extraD1, resNeedD1)
	if got := ledger.InteractiveUsage(dayD1US); got != wantActiveD1 {
		t.Fatalf("initial dayD1 usage=%+v, want %+v", got, wantActiveD1)
	}
	diskBefore, rawBefore := readPersistedQuota(t, ledger.QuotaPath())
	if diskBefore.UTCDay != UTCDay(dayD1US) || diskBefore.Calls != wantActiveD1.Calls ||
		diskBefore.InputTokens != wantActiveD1.InputTokens {
		t.Fatalf("unexpected persisted dayD1 quota: %+v", diskBefore)
	}

	// 1. Stale InteractiveUsage(dayD) returns Usage{} without mutating dayD1.
	if stale := ledger.InteractiveUsage(dayDUS); !stale.IsZero() {
		t.Fatalf("InteractiveUsage(stale dayD)=%+v, want zero", stale)
	}
	if got := ledger.InteractiveUsage(dayD1US); got != wantActiveD1 {
		t.Fatalf("dayD1 usage wiped after stale InteractiveUsage: got %+v, want %+v", got, wantActiveD1)
	}

	// 2. Stale ReloadDayIfNeeded(dayD) is a no-op and preserves dayD1 counters.
	if err := ledger.ReloadDayIfNeeded(dayDUS); err != nil {
		t.Fatalf("ReloadDayIfNeeded(stale dayD): %v", err)
	}
	if got := ledger.InteractiveUsage(dayD1US); got != wantActiveD1 {
		t.Fatalf("dayD1 usage wiped after stale ReloadDayIfNeeded: got %+v, want %+v", got, wantActiveD1)
	}

	// 3. Stale CanAdmitJobLocked/CanAdmitLocked(dayD) never wipes dayD1 counters.
	var queriedDayD int64
	staleSrc := DailyUsageFunc(func(_ context.Context, nowUS int64, _ string) (Usage, bool, error) {
		queriedDayD = UTCDay(nowUS)
		return Usage{InputTokens: 100, Calls: 1}, true, nil
	})
	allowed, hasLeased, err := ledger.CanAdmitJobLocked(ctx, staleSrc, cfg, Usage{Calls: 1}, dayDUS, "job:stale")
	if err != nil {
		t.Fatalf("CanAdmitJobLocked(stale dayD): %v", err)
	}
	if !allowed || !hasLeased || queriedDayD != UTCDay(dayDUS) {
		t.Fatalf("unexpected stale CanAdmitJobLocked result: allowed=%v hasLeased=%v day=%d",
			allowed, hasLeased, queriedDayD)
	}
	if got := ledger.InteractiveUsage(dayD1US); got != wantActiveD1 {
		t.Fatalf("dayD1 usage wiped after stale CanAdmitJobLocked: got %+v, want %+v", got, wantActiveD1)
	}

	// Verify dayD1 budget is still strictly enforced (2 calls used -> +4 exceeds cap 5).
	allowedD1, _, err := ledger.CanAdmitLocked(ctx, nil, cfg, Usage{Calls: 4}, dayD1US)
	if err != nil {
		t.Fatalf("CanAdmitLocked(dayD1): %v", err)
	}
	if allowedD1 {
		t.Fatalf("expected dayD1 admission denial when 2+4 > DailyCallBudget(5)")
	}

	// 4. Stale RecordExtraUsage(dayD) is a no-op: neither mutates memory nor overwrites file.
	staleExtra := Usage{InputTokens: 9999, OutputTokens: 888, Calls: 3, WallTimeUS: 777_000}
	if err := ledger.RecordExtraUsage(ctx, staleExtra, dayDUS); err != nil {
		t.Fatalf("RecordExtraUsage(stale dayD): %v", err)
	}
	if got := ledger.InteractiveUsage(dayD1US); got != wantActiveD1 {
		t.Fatalf("dayD1 usage altered by stale RecordExtraUsage: got %+v, want %+v", got, wantActiveD1)
	}
	_, rawAfterStaleExtra := readPersistedQuota(t, ledger.QuotaPath())
	if !bytes.Equal(rawBefore, rawAfterStaleExtra) {
		t.Fatalf("sidecar file modified by stale RecordExtraUsage:\nbefore=%s\nafter=%s",
			rawBefore, rawAfterStaleExtra)
	}

	// 5. Stale clock during ReserveDeepSearch clamps to dayD1 without wiping dayD1
	//    or leaking reservations.
	clk.Advance(-2 * time.Second) // rewind clock back to dayD (23:59:59)
	if UTCDay(clk.NowUS()) != UTCDay(dayDUS) {
		t.Fatalf("expected rewound clock on dayD")
	}

	var observedReserveDay int64
	reserveSrc := DailyUsageFunc(func(_ context.Context, nowUS int64, _ string) (Usage, bool, error) {
		observedReserveDay = UTCDay(nowUS)
		return Usage{}, false, nil
	})
	tightCfg := cfg
	tightCfg.DailyCallBudget = 2 // dayD1 already holds 2 calls (1 committed + 1 reserved)
	if _, err := ledger.ReserveDeepSearch(ctx, reserveSrc, tightCfg, Usage{Calls: 1}, time.Time{}); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("expected ErrBudgetExhausted against preserved dayD1 budget, got %v", err)
	}
	if observedReserveDay != UTCDay(dayD1US) {
		t.Fatalf("ReserveDeepSearch queried day=%d, want dayD1=%d", observedReserveDay, UTCDay(dayD1US))
	}
	if got := ledger.InteractiveUsage(dayD1US); got != wantActiveD1 {
		t.Fatalf("dayD1 usage altered after denied stale ReserveDeepSearch: got %+v, want %+v", got, wantActiveD1)
	}

	// When dayD1 has capacity, ReserveDeepSearch reserves on dayD1 and settles cleanly.
	resNeedStale := Usage{InputTokens: 200, OutputTokens: 30, Calls: 1, WallTimeUS: 50_000}
	resStale, err := ledger.ReserveDeepSearch(ctx, reserveSrc, cfg, resNeedStale, time.Time{})
	if err != nil {
		t.Fatalf("ReserveDeepSearch(stale clock with dayD1 headroom): %v", err)
	}
	if resStale.utcDay != UTCDay(dayD1US) {
		t.Fatalf("resStale.utcDay=%d, want dayD1=%d", resStale.utcDay, UTCDay(dayD1US))
	}
	if got := ledger.InteractiveUsage(dayD1US); got != AddUsage(wantActiveD1, resNeedStale) {
		t.Fatalf("dayD1 usage after stale-clock reserve=%+v, want %+v", got, AddUsage(wantActiveD1, resNeedStale))
	}
	diskMid, _ := readPersistedQuota(t, ledger.QuotaPath())
	if diskMid.UTCDay != UTCDay(dayD1US) {
		t.Fatalf("sidecar utc_day=%d after stale-clock reserve, want %d", diskMid.UTCDay, UTCDay(dayD1US))
	}

	actualStale := Usage{InputTokens: 120, OutputTokens: 20, Calls: 1, WallTimeUS: 40_000}
	if err := resStale.Finish(actualStale); err != nil {
		t.Fatalf("resStale.Finish: %v", err)
	}
	actualD1 := Usage{InputTokens: 250, OutputTokens: 40, Calls: 1, WallTimeUS: 80_000}
	if err := resD1.Finish(actualD1); err != nil {
		t.Fatalf("resD1.Finish: %v", err)
	}

	wantFinalD1 := AddUsage(extraD1, AddUsage(actualStale, actualD1))
	if got := ledger.InteractiveUsage(dayD1US); got != wantFinalD1 {
		t.Fatalf("final dayD1 usage=%+v, want %+v", got, wantFinalD1)
	}
	ledger.stateMu.Lock()
	leakedReserved := ledger.reserved
	ledger.stateMu.Unlock()
	if !leakedReserved.IsZero() {
		t.Fatalf("expected zero leaked reserved usage after settlements, got %+v", leakedReserved)
	}

	// 6. Reload from disk preserves dayD1 even when first queried with stale dayD.
	reloaded, err := NewQuotaLedger(dataDir, WithQuotaClock(clk))
	if err != nil {
		t.Fatalf("NewQuotaLedger reload: %v", err)
	}
	if stale := reloaded.InteractiveUsage(dayDUS); !stale.IsZero() {
		t.Fatalf("reloaded InteractiveUsage(stale dayD)=%+v, want zero", stale)
	}
	if got := reloaded.InteractiveUsage(dayD1US); got != wantFinalD1 {
		t.Fatalf("reloaded dayD1 usage=%+v, want %+v", got, wantFinalD1)
	}

	// 7. Forward rollover to dayD2 clears counters cleanly; dayD1 is now stale.
	if err := reloaded.ReloadDayIfNeeded(dayD2US); err != nil {
		t.Fatalf("ReloadDayIfNeeded(dayD2): %v", err)
	}
	if got := reloaded.InteractiveUsage(dayD2US); !got.IsZero() {
		t.Fatalf("expected zero usage on new dayD2, got %+v", got)
	}
	if err := reloaded.RecordExtraUsage(ctx, Usage{InputTokens: 77, Calls: 1}, dayD1US); err != nil {
		t.Fatalf("RecordExtraUsage(stale dayD1 after dayD2): %v", err)
	}
	if got := reloaded.InteractiveUsage(dayD2US); !got.IsZero() {
		t.Fatalf("stale dayD1 RecordExtraUsage polluted dayD2: %+v", got)
	}
}

func TestFileQuotaLedgerReserveDeepSearchRetriesOnConcurrentDayRollover(t *testing.T) {
	t.Parallel()

	dayD := time.Date(2026, 12, 25, 23, 59, 59, 0, time.UTC)
	dayD1 := time.Date(2026, 12, 26, 0, 0, 1, 0, time.UTC)
	dayD1US := dayD1.UnixMicro()

	clk := newFakeClock(dayD)
	ledger, err := NewQuotaLedger(t.TempDir(), WithQuotaClock(clk))
	if err != nil {
		t.Fatalf("NewQuotaLedger: %v", err)
	}

	cfg := config.DefaultConfig().Llm
	cfg.DailyCallBudget = 5
	cfg.DailyInputTokenBudget = 10_000
	cfg.DailyOutputTokenBudget = 5_000

	extraD1 := Usage{InputTokens: 600, OutputTokens: 80, Calls: 1, WallTimeUS: 120_000}
	var calls int
	var seenDays []int64
	src := DailyUsageFunc(func(ctx context.Context, nowUS int64, _ string) (Usage, bool, error) {
		calls++
		seenDays = append(seenDays, UTCDay(nowUS))
		if calls == 1 {
			// Simulate another goroutine crossing UTC midnight while ReserveDeepSearch
			// reads SQLite usage for dayD.
			clk.Advance(2 * time.Second)
			if err := ledger.RecordExtraUsage(ctx, extraD1, dayD1US); err != nil {
				return Usage{}, false, err
			}
			return Usage{InputTokens: 9_000, Calls: 4}, false, nil // dayD SQLite usage
		}
		return Usage{InputTokens: 100, Calls: 1}, false, nil // dayD1 SQLite usage
	})

	need := Usage{InputTokens: 400, OutputTokens: 50, Calls: 1, WallTimeUS: 90_000}
	res, err := ledger.ReserveDeepSearch(context.Background(), src, cfg, need, time.Time{})
	if err != nil {
		t.Fatalf("ReserveDeepSearch across midnight rollover: %v", err)
	}
	if calls != 2 || len(seenDays) != 2 || seenDays[0] != UTCDay(dayD.UnixMicro()) || seenDays[1] != UTCDay(dayD1US) {
		t.Fatalf("expected 2 DailyLLMUsage calls [dayD, dayD1], got calls=%d days=%v", calls, seenDays)
	}
	if res.utcDay != UTCDay(dayD1US) {
		t.Fatalf("res.utcDay=%d, want dayD1=%d", res.utcDay, UTCDay(dayD1US))
	}
	if got := ledger.InteractiveUsage(dayD1US); got != AddUsage(extraD1, need) {
		t.Fatalf("dayD1 usage=%+v, want %+v", got, AddUsage(extraD1, need))
	}

	actual := Usage{InputTokens: 250, OutputTokens: 30, Calls: 1, WallTimeUS: 45_000}
	if err := res.Finish(actual); err != nil {
		t.Fatalf("res.Finish: %v", err)
	}
	if got := ledger.InteractiveUsage(dayD1US); got != AddUsage(extraD1, actual) {
		t.Fatalf("settled dayD1 usage=%+v, want %+v", got, AddUsage(extraD1, actual))
	}
	ledger.stateMu.Lock()
	leaked := ledger.reserved
	ledger.stateMu.Unlock()
	if !leaked.IsZero() {
		t.Fatalf("expected zero leaked reserved usage, got %+v", leaked)
	}

	// Retry path when dayD2 rollover happens during DailyLLMUsage and dayD2 is already at cap.
	dayD2 := time.Date(2026, 12, 27, 0, 0, 1, 0, time.UTC)
	dayD2US := dayD2.UnixMicro()
	extraD2 := Usage{InputTokens: 900, Calls: 1}
	retryCalls := 0
	exhaustedSrc := DailyUsageFunc(func(ctx context.Context, nowUS int64, _ string) (Usage, bool, error) {
		retryCalls++
		if retryCalls == 1 {
			clk.Advance(24 * time.Hour)
			if err := ledger.RecordExtraUsage(ctx, extraD2, dayD2US); err != nil {
				return Usage{}, false, err
			}
			return Usage{}, false, nil
		}
		return Usage{Calls: 4}, false, nil // dayD2 SQLite (4) + extraD2 (1) == cap 5
	})
	if _, err := ledger.ReserveDeepSearch(context.Background(), exhaustedSrc, cfg, need, time.Time{}); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("expected ErrBudgetExhausted after rollover retry, got %v", err)
	}
	if retryCalls != 2 {
		t.Fatalf("expected 2 DailyLLMUsage calls on exhausted rollover retry, got %d", retryCalls)
	}
	if got := ledger.InteractiveUsage(dayD2US); got != extraD2 {
		t.Fatalf("dayD2 committed usage altered after exhausted retry: got %+v, want %+v", got, extraD2)
	}
}

func TestFileQuotaLedgerPreEpochAndZeroDayMonotonicity(t *testing.T) {
	t.Parallel()

	dayNeg2US := -2*UTCDayUS + 1_000
	dayNeg1US := -1*UTCDayUS + 1_000
	dayZeroUS := int64(1_000)

	ledger, err := NewQuotaLedger(t.TempDir())
	if err != nil {
		t.Fatalf("NewQuotaLedger: %v", err)
	}

	ctx := context.Background()
	uNeg1 := Usage{InputTokens: 42, Calls: 1}
	if err := ledger.RecordExtraUsage(ctx, uNeg1, dayNeg1US); err != nil {
		t.Fatalf("RecordExtraUsage(day -1): %v", err)
	}
	if got := ledger.InteractiveUsage(dayNeg1US); got != uNeg1 {
		t.Fatalf("day -1 usage=%+v, want %+v", got, uNeg1)
	}
	if stale := ledger.InteractiveUsage(dayNeg2US); !stale.IsZero() {
		t.Fatalf("stale day -2 usage=%+v, want zero", stale)
	}
	if got := ledger.InteractiveUsage(dayNeg1US); got != uNeg1 {
		t.Fatalf("day -1 usage wiped by day -2: got %+v, want %+v", got, uNeg1)
	}
	if got := ledger.InteractiveUsage(dayZeroUS); !got.IsZero() {
		t.Fatalf("expected forward rollover to day 0 to clear counters, got %+v", got)
	}
}

func TestFileQuotaLedgerConcurrentMidnightRolloverStress(t *testing.T) {
	t.Parallel()

	dayD := time.Date(2026, 12, 25, 23, 59, 59, 0, time.UTC)
	dayD1 := time.Date(2026, 12, 26, 0, 0, 1, 0, time.UTC)
	dayD2 := time.Date(2026, 12, 27, 0, 0, 1, 0, time.UTC)
	dayDUS := dayD.UnixMicro()
	dayD1US := dayD1.UnixMicro()
	dayD2US := dayD2.UnixMicro()

	clk := newFakeClock(dayD1)
	ledger, err := NewQuotaLedger(t.TempDir(), WithQuotaClock(clk))
	if err != nil {
		t.Fatalf("NewQuotaLedger: %v", err)
	}

	ctx := context.Background()
	cfg := config.DefaultConfig().Llm
	cfg.DailyCallBudget = 100_000
	cfg.DailyInputTokenBudget = 100_000_000
	cfg.DailyOutputTokenBudget = 100_000_000

	base := Usage{InputTokens: 500, OutputTokens: 50, Calls: 1, WallTimeUS: 100_000}
	if err := ledger.RecordExtraUsage(ctx, base, dayD1US); err != nil {
		t.Fatalf("seed dayD1: %v", err)
	}

	// Phase 1: hammer ledger concurrently with stale dayD probes/writes and live dayD1
	// extra usage + reservations. Day D+1 counters must never wipe below base and
	// final totals must match the exact committed sum with zero reservation leak.
	const (
		staleWorkers   = 8
		dayD1ExtraWrk  = 4
		dayD1ResWrk    = 4
		itersPerWorker = 25
	)

	var expectedCalls atomic.Uint64
	var expectedIn atomic.Uint64
	expectedCalls.Store(uint64(base.Calls))
	expectedIn.Store(base.InputTokens)

	var wg sync.WaitGroup
	for i := 0; i < staleWorkers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < itersPerWorker; j++ {
				if u := ledger.InteractiveUsage(dayDUS); !u.IsZero() {
					t.Errorf("stale worker %d iter %d: InteractiveUsage(dayD)=%+v, want zero", id, j, u)
					return
				}
				if err := ledger.ReloadDayIfNeeded(dayDUS); err != nil {
					t.Errorf("stale ReloadDayIfNeeded: %v", err)
					return
				}
				if _, _, err := ledger.CanAdmitJobLocked(ctx, nil, cfg, Usage{Calls: 1}, dayDUS, ""); err != nil {
					t.Errorf("stale CanAdmitJobLocked: %v", err)
					return
				}
				if err := ledger.RecordExtraUsage(ctx, Usage{InputTokens: 777, Calls: 2}, dayDUS); err != nil {
					t.Errorf("stale RecordExtraUsage: %v", err)
					return
				}
				if cur := ledger.InteractiveUsage(dayD1US); cur.Calls < base.Calls || cur.InputTokens < base.InputTokens {
					t.Errorf("dayD1 usage regressed below base! cur=%+v base=%+v", cur, base)
					return
				}
			}
		}(i)
	}

	for i := 0; i < dayD1ExtraWrk; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < itersPerWorker; j++ {
				u := Usage{InputTokens: 10, Calls: 1}
				if err := ledger.RecordExtraUsage(ctx, u, dayD1US); err != nil {
					t.Errorf("dayD1 RecordExtraUsage: %v", err)
					return
				}
				expectedCalls.Add(uint64(u.Calls))
				expectedIn.Add(u.InputTokens)
			}
		}()
	}

	for i := 0; i < dayD1ResWrk; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < itersPerWorker; j++ {
				need := Usage{InputTokens: 30, Calls: 1, WallTimeUS: 10_000}
				res, err := ledger.ReserveDeepSearch(ctx, nil, cfg, need, time.Time{})
				if err != nil {
					t.Errorf("dayD1 ReserveDeepSearch: %v", err)
					return
				}
				if (id+j)%2 == 0 {
					actual := Usage{InputTokens: 20, Calls: 1}
					if err := res.Finish(actual); err != nil {
						t.Errorf("res.Finish: %v", err)
						return
					}
					expectedCalls.Add(uint64(actual.Calls))
					expectedIn.Add(actual.InputTokens)
				} else {
					if err := res.AbortIfUnsettled(); err != nil {
						t.Errorf("res.AbortIfUnsettled: %v", err)
						return
					}
					expectedCalls.Add(uint64(need.Calls))
					expectedIn.Add(need.InputTokens)
				}
			}
		}(i)
	}

	wg.Wait()

	gotD1 := ledger.InteractiveUsage(dayD1US)
	if uint64(gotD1.Calls) != expectedCalls.Load() || gotD1.InputTokens != expectedIn.Load() {
		t.Fatalf("phase 1 dayD1 mismatch: got %+v, want calls=%d in=%d",
			gotD1, expectedCalls.Load(), expectedIn.Load())
	}
	ledger.stateMu.Lock()
	leakedD1 := ledger.reserved
	ledger.stateMu.Unlock()
	if !leakedD1.IsZero() {
		t.Fatalf("phase 1 leaked reserved usage: %+v", leakedD1)
	}
	persistedD1, _ := readPersistedQuota(t, ledger.QuotaPath())
	if persistedD1.UTCDay != UTCDay(dayD1US) ||
		uint64(persistedD1.Calls) != expectedCalls.Load() ||
		persistedD1.InputTokens != expectedIn.Load() {
		t.Fatalf("phase 1 persisted mismatch: %+v", persistedD1)
	}

	// Phase 2: concurrent forward rollover to dayD2 alongside stale dayD/dayD1 traffic.
	clk.Advance(24 * time.Hour)
	var wg2 sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg2.Add(1)
		go func(id int) {
			defer wg2.Done()
			for j := 0; j < 20; j++ {
				switch (id + j) % 4 {
				case 0:
					_ = ledger.InteractiveUsage(dayDUS)
					_ = ledger.InteractiveUsage(dayD1US)
				case 1:
					_ = ledger.ReloadDayIfNeeded(dayD1US)
					_ = ledger.ReloadDayIfNeeded(dayD2US)
				case 2:
					_ = ledger.RecordExtraUsage(ctx, Usage{InputTokens: 5, Calls: 1}, dayD1US)
					_ = ledger.RecordExtraUsage(ctx, Usage{InputTokens: 7, Calls: 1}, dayD2US)
				case 3:
					res, err := ledger.ReserveDeepSearch(ctx, nil, cfg, Usage{InputTokens: 15, Calls: 1}, time.Time{})
					if err != nil {
						t.Errorf("phase 2 ReserveDeepSearch: %v", err)
						return
					}
					if err := res.Finish(Usage{InputTokens: 11, Calls: 1}); err != nil {
						t.Errorf("phase 2 Finish: %v", err)
						return
					}
				}
			}
		}(i)
	}
	wg2.Wait()

	if u := ledger.InteractiveUsage(dayD1US); !u.IsZero() {
		t.Fatalf("phase 2 stale dayD1 should return zero after dayD2 rollover, got %+v", u)
	}
	ledger.stateMu.Lock()
	leakedD2 := ledger.reserved
	ledger.stateMu.Unlock()
	if !leakedD2.IsZero() {
		t.Fatalf("phase 2 leaked reserved usage: %+v", leakedD2)
	}
	persistedD2, _ := readPersistedQuota(t, ledger.QuotaPath())
	if persistedD2.UTCDay != UTCDay(dayD2US) {
		t.Fatalf("phase 2 persisted utc_day=%d, want dayD2=%d", persistedD2.UTCDay, UTCDay(dayD2US))
	}
	if persistedD2.Calls == 0 {
		t.Fatalf("phase 2 dayD2 usage unexpectedly zero after concurrent dayD2 writes")
	}
}

func TestLLMJobBudgetBuildersAndDecoders(t *testing.T) {
	t.Parallel()

	cfg := config.DefaultConfig().Llm
	cfg.Timeout = mustTestDur(t, "90s")
	cfg.DailyWallTimeBudget = mustTestDur(t, "120s")
	cfg.DailyInputTokenBudget = 50_000
	cfg.DailyOutputTokenBudget = 2_000

	// CappedWallTimeMs takes min(timeout, maxWallTime, dailyWallTime).
	ms, err := CappedWallTimeMs(cfg, 45*time.Second)
	if err != nil || ms != 45_000 {
		t.Fatalf("CappedWallTimeMs(45s)=(%d, %v), want (45000, nil)", ms, err)
	}
	// Caller maxWallTime <= 0 falls back to min(timeout, dailyWallTime).
	ms, err = CappedWallTimeMs(cfg, 0)
	if err != nil || ms != 90_000 {
		t.Fatalf("CappedWallTimeMs(0)=(%d, %v), want (90000, nil)", ms, err)
	}
	// DailyWallTimeBudget tighter than timeout caps the result.
	tightCfg := cfg
	tightCfg.DailyWallTimeBudget = mustTestDur(t, "30s")
	ms, err = CappedWallTimeMs(tightCfg, 60*time.Second)
	if err != nil || ms != 30_000 {
		t.Fatalf("CappedWallTimeMs(tight daily)=(%d, %v), want (30000, nil)", ms, err)
	}
	// Non-positive resulting wall time returns ErrInvalidConfig.
	if _, err := CappedWallTimeMs(cfg, 500*time.Microsecond); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("CappedWallTimeMs(<1ms) err=%v, want ErrInvalidConfig", err)
	}
	zeroCfg := cfg
	zeroCfg.Timeout = config.DurationValue{}
	if _, err := CappedWallTimeMs(zeroCfg, 30*time.Second); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("CappedWallTimeMs(timeout=0) err=%v, want ErrInvalidConfig", err)
	}

	// BuildLLMJobBudget clamps token caps into [1, cap] against cfg daily limits.
	b, err := BuildLLMJobBudget(cfg, 60*time.Second, 8, 256*1024, 24_576, 4_096, 2)
	if err != nil {
		t.Fatalf("BuildLLMJobBudget: %v", err)
	}
	if b.MaxItems == nil || *b.MaxItems != 8 ||
		b.MaxBytes == nil || *b.MaxBytes != 256*1024 ||
		b.MaxInputTokens == nil || *b.MaxInputTokens != 24_576 ||
		b.MaxOutputTokens == nil || *b.MaxOutputTokens != 2_000 ||
		b.MaxCalls == nil || *b.MaxCalls != 2 ||
		b.MaxWallTimeMs != 60_000 {
		t.Fatalf("unexpected BuildLLMJobBudget result: %+v", b)
	}
	zeroTokCfg := cfg
	zeroTokCfg.DailyInputTokenBudget = 0
	zeroTokCfg.DailyOutputTokenBudget = 0
	bZero, err := BuildLLMJobBudget(zeroTokCfg, 0, 1, 1024, 16_384, 4_096, 1)
	if err != nil {
		t.Fatalf("BuildLLMJobBudget(zero token budgets): %v", err)
	}
	if *bZero.MaxInputTokens != 1 || *bZero.MaxOutputTokens != 1 {
		t.Fatalf("expected token lower clamp to 1, got in=%d out=%d", *bZero.MaxInputTokens, *bZero.MaxOutputTokens)
	}

	// DecodeJobBudget handles empty, valid, and malformed payloads.
	emptyBudget, err := DecodeJobBudget("")
	if err != nil || emptyBudget != (JobBudget{}) {
		t.Fatalf("DecodeJobBudget(\"\")=(%+v, %v), want zero", emptyBudget, err)
	}
	decoded, err := DecodeJobBudget(`{"max_output_tokens":1536,"max_wall_time_ms":30000}`)
	if err != nil || decoded.MaxOutputTokens == nil || *decoded.MaxOutputTokens != 1536 || decoded.MaxWallTimeMs != 30_000 {
		t.Fatalf("DecodeJobBudget(valid)=(%+v, %v)", decoded, err)
	}
	if _, err := DecodeJobBudget("{not-json"); err == nil {
		t.Fatalf("DecodeJobBudget(malformed) expected error")
	}

	// BudgetMaxOutputTokens extracts positive cap and falls back otherwise.
	if got := BudgetMaxOutputTokens(`{"max_output_tokens":1536}`, 4096); got != 1536 {
		t.Fatalf("BudgetMaxOutputTokens(valid)=%d, want 1536", got)
	}
	for _, tc := range []string{"", "{}", `{"max_output_tokens":0}`, "{bad"} {
		if got := BudgetMaxOutputTokens(tc, 4096); got != 4096 {
			t.Fatalf("BudgetMaxOutputTokens(%q)=%d, want fallback 4096", tc, got)
		}
	}

	// QuotaLedger interface exposes InteractiveUsage directly without concrete assertion.
	var ql QuotaLedger
	ledger, err := NewQuotaLedger(t.TempDir())
	if err != nil {
		t.Fatalf("NewQuotaLedger: %v", err)
	}
	ql = ledger
	nowUS := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC).UnixMicro()
	if err := ql.RecordExtraUsage(context.Background(), Usage{InputTokens: 42, Calls: 1}, nowUS); err != nil {
		t.Fatalf("RecordExtraUsage: %v", err)
	}
	if got := ql.InteractiveUsage(nowUS); got.InputTokens != 42 || got.Calls != 1 {
		t.Fatalf("QuotaLedger.InteractiveUsage=%+v, want in=42 calls=1", got)
	}
}
