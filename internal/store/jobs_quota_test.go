package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestReadDailyLLMUsageLedgerAndDeferFix(t *testing.T) {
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
		// 1 derivation_run yesterday (ignored) + 1 today (10k in, 1k out, 1 call, 2s wall).
		if err := tx.UpsertDerivationRun(DerivationRun{
			DerivationRunID: "run:yesterday",
			ToWatermark:     1,
			Status:          "succeeded",
			CreatedAtUS:     nowUS - dailyUsageUTCDayUS,
			UsageJSON:       `{"input_tokens":999999,"output_tokens":999999,"calls":99,"wall_time_us":99999999}`,
			PayloadJSON:     `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertDerivationRun(DerivationRun{
			DerivationRunID: "run:today",
			ToWatermark:     1,
			Status:          "succeeded",
			CreatedAtUS:     nowUS,
			UsageJSON:       `{"input_tokens":10000,"output_tokens":1000,"calls":1,"wall_time_us":2000000}`,
			PayloadJSON:     `{}`,
		}); err != nil {
			return err
		}

		seedJob := func(id, kind, state, budget string, term *string, atUS int64) error {
			return tx.UpsertJob(Job{
				JobID:             id,
				IdempotencyKey:    "key:" + id,
				Kind:              kind,
				TargetRevision:    "rev:1",
				TargetWatermark:   1,
				TargetGeneration:  1,
				AlgorithmRevision: "v1",
				ModelID:           &modelID,
				State:             state,
				Attempt:           1,
				BudgetJSON:        budget,
				TerminalJSON:      term,
				OccurredAtUS:      atUS,
			})
		}

		// Cross-midnight leased job carries over today.
		if err := seedJob("job:leased_peer", "semantic_synthesis_v1", "leased", budget100k, nil, nowUS-dailyUsageUTCDayUS); err != nil {
			return err
		}
		// Succeeded non-synthesis job releases SQLite reservation (Commit 800d3a56).
		if err := seedJob("job:dd_ok", "deep_dream_v1", "succeeded", budget100k, nil, nowUS); err != nil {
			return err
		}
		// Failed(stale_generation) non-synthesis job releases reservation (Commit 800d3a56).
		if err := seedJob("job:ext_stale", "asset_extraction_v1", "failed", budget100k, strPtr(`{"reason":"stale_generation"}`), nowUS); err != nil {
			return err
		}
		// Failed(source_unavailable) non-synthesis job retains worst-case reservation for today.
		return seedJob("job:ext_fail", "asset_extraction_v1", "failed",
			`{"max_input_tokens":16384,"max_output_tokens":4096,"max_calls":2,"max_wall_time_ms":30000}`,
			strPtr(`{"reason":"source_unavailable"}`), nowUS)
	}); err != nil {
		t.Fatalf("seed daily usage fixtures: %v", err)
	}

	// Expected: run:today (10k/1k/1/2s) + leased_peer (100k/8192/1/60s) + ext_fail (16384/4096/2/30s).
	usage, hasLeased, err := st.ReadDailyLLMUsage(context.Background(), nowUS, "job:candidate")
	if err != nil {
		t.Fatalf("Store.ReadDailyLLMUsage: %v", err)
	}
	if !hasLeased {
		t.Fatalf("expected hasInFlightLeased=true for leased peer job")
	}
	if usage.InputTokens != 126_384 || usage.OutputTokens != 13_288 || usage.Calls != 4 || usage.WallTimeUS != 92_000_000 {
		t.Fatalf("unexpected SQLite daily usage: %+v", usage)
	}

	// Excluding the only leased job omits its reservation from total AND flips hasInFlightLeased to false.
	// Expected: run:today (10k/1k/1/2s) + ext_fail (16384/4096/2/30s) = 26384/5096/3/32s.
	selfUsage, selfExcluded, err := st.ReadDailyLLMUsage(context.Background(), nowUS, "job:leased_peer")
	if err != nil {
		t.Fatalf("Store.ReadDailyLLMUsage(exclude self): %v", err)
	}
	if selfExcluded {
		t.Fatalf("expected hasInFlightLeased=false when the only leased job is excluded")
	}
	if selfUsage.InputTokens != 26_384 || selfUsage.OutputTokens != 5_096 || selfUsage.Calls != 3 || selfUsage.WallTimeUS != 32_000_000 {
		t.Fatalf("expected excludeJobID own leased reservation excluded, got: %+v", selfUsage)
	}

	// Add a SECOND concurrent leased job: excluding job:leased_peer must still count
	// job:leased_peer_2's reservation and keep hasInFlightLeased=true!
	if err := st.WithWriteTx(context.Background(), func(tx *Tx) error {
		return tx.UpsertJob(Job{
			JobID:             "job:leased_peer_2",
			IdempotencyKey:    "key:job:leased_peer_2",
			Kind:              "semantic_synthesis_v1",
			TargetRevision:    "rev:2",
			TargetWatermark:   1,
			TargetGeneration:  1,
			AlgorithmRevision: "v1",
			ModelID:           &modelID,
			State:             "leased",
			Attempt:           1,
			BudgetJSON:        `{"max_input_tokens":50000,"max_output_tokens":4096,"max_calls":1,"max_wall_time_ms":20000}`,
			OccurredAtUS:      nowUS,
		})
	}); err != nil {
		t.Fatalf("seed second leased peer: %v", err)
	}

	// Expected when excluding job:leased_peer: run:today (10k/1k/1/2s) + ext_fail (16384/4096/2/30s)
	// + job:leased_peer_2 (50k/4096/1/20s) = 76384/9192/4/52s, hasInFlightLeased=true.
	peerUsage, peerInFlight, err := st.ReadDailyLLMUsage(context.Background(), nowUS, "job:leased_peer")
	if err != nil {
		t.Fatalf("Store.ReadDailyLLMUsage(exclude peer 1 with peer 2 leased): %v", err)
	}
	if !peerInFlight {
		t.Fatalf("expected hasInFlightLeased=true when a second leased job is present")
	}
	if peerUsage.InputTokens != 76_384 || peerUsage.OutputTokens != 9_192 || peerUsage.Calls != 4 || peerUsage.WallTimeUS != 52_000_000 {
		t.Fatalf("expected second concurrent leased peer counted while excluding self, got: %+v", peerUsage)
	}

	// With empty excludeJobID, both leased jobs are counted.
	allUsage, allInFlight, err := st.ReadDailyLLMUsage(context.Background(), nowUS, "")
	if err != nil {
		t.Fatalf("Store.ReadDailyLLMUsage(empty exclude): %v", err)
	}
	if !allInFlight {
		t.Fatalf("expected hasInFlightLeased=true with empty excludeJobID")
	}
	if allUsage.InputTokens != 176_384 || allUsage.OutputTokens != 17_384 || allUsage.Calls != 5 || allUsage.WallTimeUS != 112_000_000 {
		t.Fatalf("expected both leased jobs counted with empty excludeJobID, got: %+v", allUsage)
	}
}
