package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"

	"evertrace/core/model"
	"evertrace/storage/sqlite"
	"github.com/ncruces/go-sqlite3"
)

const (
	dailyUsageUTCDayUS        int64  = 86_400_000_000
	dailyUsageMaxInputTokens  uint64 = 100_000
	dailyUsageMaxOutputTokens uint64 = 8_192
	dailyUsageKindSynthesis          = "semantic_synthesis_v1"

	llmBudgetJobKindsSQL = `'semantic_synthesis_v1', 'session_episode_segmentation_v1', ` +
		`'asset_extraction_v1', 'procedure_distillation_v1', 'deep_dream_v1'`
)

func UTCDayBoundsUS(nowUS int64) (start, end int64) {
	day := nowUS / dailyUsageUTCDayUS
	if nowUS%dailyUsageUTCDayUS < 0 {
		day--
	}
	start = day * dailyUsageUTCDayUS
	end = int64(math.MaxInt64)
	if day < math.MaxInt64/dailyUsageUTCDayUS {
		end = (day + 1) * dailyUsageUTCDayUS
	}
	return start, end
}

// ReadDailyLLMUsage returns reservation-inclusive UTC-day quota admission spend and whether another leased LLM job is in flight.
// A non-empty excludeJobID omits that leased job from both the usage sum and the in-flight flag.
func ReadDailyLLMUsage(
	ctx context.Context,
	conn *sqlite3.Conn,
	nowUS int64,
	excludeJobID string,
) (model.DerivationQuotaUsage, bool, error) {
	if conn == nil {
		return model.DerivationQuotaUsage{}, false, errors.New("store: nil sqlite connection")
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return model.DerivationQuotaUsage{}, false, err
		}
		old := conn.SetInterrupt(ctx)
		defer conn.SetInterrupt(old)
	}

	dayStart, dayEnd := UTCDayBoundsUS(nowUS)

	var total model.DerivationQuotaUsage
	if err := sqlite.ForEach(conn,
		`SELECT usage_json FROM derivation_runs WHERE created_at_us >= ? AND created_at_us < ?`,
		func(stmt *sqlite3.Stmt) error {
			var u model.DerivationQuotaUsage
			if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &u); err != nil {
				return fmt.Errorf("store: decode derivation_runs usage_json: %w", err)
			}
			total = AddQuotaUsage(total, u)
			return nil
		},
		dayStart, dayEnd,
	); err != nil {
		return model.DerivationQuotaUsage{}, false, fmt.Errorf("store: derivation_runs daily usage: %w", err)
	}

	hasInFlightLeased := false
	if err := sqlite.ForEach(conn, `
		SELECT job_id, kind, state, budget_json, terminal_json, occurred_at_us
		FROM jobs
		WHERE model_id IS NOT NULL
		  AND kind IN (`+llmBudgetJobKindsSQL+`)
		  AND (state = 'leased' OR (occurred_at_us >= ? AND occurred_at_us < ?))`,
		func(stmt *sqlite3.Stmt) error {
			jobID, kind, state, budgetJSON := stmt.ColumnText(0), stmt.ColumnText(1), stmt.ColumnText(2), stmt.ColumnText(3)
			terminalJSON, occurredAt := sqlite.ScanNullText(stmt, 4), stmt.ColumnInt64(5)
			if state == "leased" {
				if excludeJobID != "" && jobID == excludeJobID {
					return nil
				}
				hasInFlightLeased = true
			} else if occurredAt < dayStart || occurredAt >= dayEnd || state != "failed" ||
				kind == dailyUsageKindSynthesis || (terminalJSON != nil && jobTerminalReasonReleasesClaim(*terminalJSON)) {
				return nil
			}
			res, err := decodeClaimReservation(budgetJSON)
			if err != nil {
				return err
			}
			total = AddQuotaUsage(total, res)
			return nil
		},
		dayStart, dayEnd,
	); err != nil {
		return model.DerivationQuotaUsage{}, false, fmt.Errorf("store: jobs daily usage: %w", err)
	}
	return total, hasInFlightLeased, nil
}

func (r *ReadTx) ReadDailyLLMUsage(ctx context.Context, nowUS int64, excludeJobID string) (model.DerivationQuotaUsage, bool, error) {
	if ctx == nil {
		ctx = r.ctx
	}
	return ReadDailyLLMUsage(ctx, r.conn, nowUS, excludeJobID)
}

func (s *Store) ReadDailyLLMUsage(ctx context.Context, nowUS int64, excludeJobID string) (model.DerivationQuotaUsage, bool, error) {
	var (
		usage    model.DerivationQuotaUsage
		inFlight bool
	)
	err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		var rErr error
		usage, inFlight, rErr = rx.ReadDailyLLMUsage(ctx, nowUS, excludeJobID)
		return rErr
	})
	return usage, inFlight, err
}

func decodeClaimReservation(raw string) (model.DerivationQuotaUsage, error) {
	var b struct {
		MaxInputTokens  *uint64 `json:"max_input_tokens"`
		MaxOutputTokens *uint64 `json:"max_output_tokens"`
		MaxCalls        *uint32 `json:"max_calls"`
		MaxWallTimeMs   uint64  `json:"max_wall_time_ms"`
	}
	if err := json.Unmarshal([]byte(raw), &b); err != nil {
		return model.DerivationQuotaUsage{}, fmt.Errorf("store: decode job budget_json: %w", err)
	}
	u := model.DerivationQuotaUsage{WallTimeUS: math.MaxUint64}
	if b.MaxInputTokens != nil {
		u.InputTokens = min(*b.MaxInputTokens, dailyUsageMaxInputTokens)
	}
	if b.MaxOutputTokens != nil {
		u.OutputTokens = min(*b.MaxOutputTokens, dailyUsageMaxOutputTokens)
	}
	if b.MaxCalls != nil {
		u.Calls = *b.MaxCalls
	}
	if b.MaxWallTimeMs <= math.MaxUint64/1_000 {
		u.WallTimeUS = b.MaxWallTimeMs * 1_000
	}
	return u, nil
}

func jobTerminalReasonReleasesClaim(raw string) bool {
	var term struct {
		Reason string `json:"reason"`
	}
	return raw != "" && json.Unmarshal([]byte(raw), &term) == nil &&
		(term.Reason == "stale_generation" || term.Reason == "unsupported")
}

func AddQuotaUsage(a, b model.DerivationQuotaUsage) model.DerivationQuotaUsage {
	sat64 := func(x, y uint64) uint64 {
		if math.MaxUint64-x < y {
			return math.MaxUint64
		}
		return x + y
	}
	calls := uint32(math.MaxUint32)
	if math.MaxUint32-a.Calls >= b.Calls {
		calls = a.Calls + b.Calls
	}
	return model.DerivationQuotaUsage{
		InputTokens:  sat64(a.InputTokens, b.InputTokens),
		OutputTokens: sat64(a.OutputTokens, b.OutputTokens),
		Calls:        calls,
		WallTimeUS:   sat64(a.WallTimeUS, b.WallTimeUS),
	}
}
