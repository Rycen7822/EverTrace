package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"evertrace/core/model"
)

func TestReadDailyLLMUsageAndSQLiteExtraQuota(t *testing.T) {
	t.Parallel()

	st, err := Open(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	nowUS := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC).UnixMicro()
	budget100k := `{"max_input_tokens":100000,"max_output_tokens":8192,"max_calls":1,"max_wall_time_ms":60000}`
	modelID := "model-1"

	if err := st.WithWriteTx(context.Background(), func(tx *Tx) error {
		if err := tx.UpsertDerivationRun(DerivationRun{
			DerivationRunID: "run:yesterday", ToWatermark: 1, Status: "succeeded",
			CreatedAtUS: nowUS - dailyUsageUTCDayUS,
			UsageJSON:   `{"input_tokens":999999,"output_tokens":999999,"calls":99,"wall_time_us":99999999}`,
			PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertDerivationRun(DerivationRun{
			DerivationRunID: "run:today", ToWatermark: 1, Status: "succeeded",
			CreatedAtUS: nowUS,
			UsageJSON:   `{"input_tokens":10000,"output_tokens":1000,"calls":1,"wall_time_us":2000000}`,
			PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		seedJob := func(id, kind, state, budget string, atUS int64) error {
			return tx.UpsertJob(Job{
				JobID: id, IdempotencyKey: "key:" + id, Kind: kind,
				TargetRevision: "rev:1", TargetWatermark: 1, TargetGeneration: 1,
				AlgorithmRevision: "v1", ModelID: &modelID, State: state,
				Attempt: 1, BudgetJSON: budget, OccurredAtUS: atUS,
			})
		}
		if err := seedJob("job:leased_peer", "semantic_synthesis_v1", "leased", budget100k, nowUS-dailyUsageUTCDayUS); err != nil {
			return err
		}
		if err := seedJob("job:dd_ok", "deep_dream_v1", "succeeded", budget100k, nowUS); err != nil {
			return err
		}
		return seedJob("job:ext_fail", "procedure_distillation_v1", "failed", budget100k, nowUS)
	}); err != nil {
		t.Fatalf("seed daily usage fixtures: %v", err)
	}

	usage, hasLeased, err := st.ReadDailyLLMUsage(context.Background(), nowUS, "job:candidate")
	if err != nil || !hasLeased ||
		usage.InputTokens != 110_000 || usage.OutputTokens != 9_192 || usage.Calls != 2 || usage.WallTimeUS != 62_000_000 {
		t.Fatalf("ReadDailyLLMUsage = (%+v, %v, %v)", usage, hasLeased, err)
	}

	selfUsage, selfExcluded, err := st.ReadDailyLLMUsage(context.Background(), nowUS, "job:leased_peer")
	if err != nil || selfExcluded ||
		selfUsage.InputTokens != 10_000 || selfUsage.OutputTokens != 1_000 || selfUsage.Calls != 1 || selfUsage.WallTimeUS != 2_000_000 {
		t.Fatalf("ReadDailyLLMUsage(exclude self) = (%+v, %v, %v)", selfUsage, selfExcluded, err)
	}

	delta := model.DerivationQuotaUsage{InputTokens: 500, OutputTokens: 100, Calls: 1, WallTimeUS: 250_000}
	if err := st.AddDailyExtraLLMUsage(context.Background(), nowUS, delta); err != nil {
		t.Fatalf("AddDailyExtraLLMUsage: %v", err)
	}
	if err := st.AddDailyExtraLLMUsage(context.Background(), nowUS, delta); err != nil {
		t.Fatalf("AddDailyExtraLLMUsage 2: %v", err)
	}
	got, err := st.ReadDailyExtraLLMUsage(context.Background(), nowUS)
	if err != nil || got.InputTokens != 1000 || got.OutputTokens != 200 || got.Calls != 2 || got.WallTimeUS != 500_000 {
		t.Fatalf("ReadDailyExtraLLMUsage = (%+v, %v)", got, err)
	}
	// Stale previous day is ignored and does not wipe current day.
	if err := st.AddDailyExtraLLMUsage(context.Background(), nowUS-dailyUsageUTCDayUS, delta); err != nil {
		t.Fatal(err)
	}
	if prev, _ := st.ReadDailyExtraLLMUsage(context.Background(), nowUS-dailyUsageUTCDayUS); !prev.IsZero() {
		t.Fatalf("expected zero for previous day, got %+v", prev)
	}
	// Next UTC day starts clean.
	nextDayUS := nowUS + dailyUsageUTCDayUS
	if next, _ := st.ReadDailyExtraLLMUsage(context.Background(), nextDayUS); !next.IsZero() {
		t.Fatalf("expected zero for next UTC day, got %+v", next)
	}
	if err := st.AddDailyExtraLLMUsage(context.Background(), nextDayUS, delta); err != nil {
		t.Fatal(err)
	}
	if next, _ := st.ReadDailyExtraLLMUsage(context.Background(), nextDayUS); next != delta {
		t.Fatalf("next day extra = %+v, want %+v", next, delta)
	}
}
