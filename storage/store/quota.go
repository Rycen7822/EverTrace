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

	llmBudgetJobKindsSQL = `'semantic_synthesis_v1', 'session_episode_segmentation_v1', ` +
		`'procedure_distillation_v1', 'deep_dream_v1'`
)

func UTCDay(nowUS int64) int64 {
	day := nowUS / dailyUsageUTCDayUS
	if nowUS%dailyUsageUTCDayUS < 0 {
		day--
	}
	return day
}

func UTCDayBoundsUS(nowUS int64) (start, end int64) {
	day := UTCDay(nowUS)
	start = day * dailyUsageUTCDayUS
	end = int64(math.MaxInt64)
	if day < math.MaxInt64/dailyUsageUTCDayUS {
		end = (day + 1) * dailyUsageUTCDayUS
	}
	return start, end
}

// ReadDailyLLMUsage returns reservation-inclusive UTC-day quota spend (derivation_runs + leased jobs)
// and whether another leased LLM job is in flight. A non-empty excludeJobID omits that leased job.
func (r *ReadTx) ReadDailyLLMUsage(
	ctx context.Context,
	nowUS int64,
	excludeJobID string,
) (model.DerivationQuotaUsage, bool, error) {
	if r == nil || r.conn == nil {
		return model.DerivationQuotaUsage{}, false, errors.New("store: nil sqlite connection")
	}
	if ctx == nil {
		ctx = r.ctx
	}
	conn := r.conn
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
		SELECT job_id, budget_json FROM jobs
		WHERE model_id IS NOT NULL AND state = 'leased'
		  AND kind IN (`+llmBudgetJobKindsSQL+`)`,
		func(stmt *sqlite3.Stmt) error {
			if excludeJobID != "" && stmt.ColumnText(0) == excludeJobID {
				return nil
			}
			hasInFlightLeased = true
			res, err := decodeClaimReservation(stmt.ColumnText(1))
			if err != nil {
				return err
			}
			total = AddQuotaUsage(total, res)
			return nil
		},
	); err != nil {
		return model.DerivationQuotaUsage{}, false, fmt.Errorf("store: jobs daily usage: %w", err)
	}
	return total, hasInFlightLeased, nil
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

func (r *ReadTx) ReadDailyExtraLLMUsage(nowUS int64) (model.DerivationQuotaUsage, error) {
	if r == nil || r.conn == nil {
		return model.DerivationQuotaUsage{}, errors.New("store: nil sqlite connection")
	}
	type row struct {
		day int64
		u   model.DerivationQuotaUsage
	}
	got, err := sqlite.QueryOne(r.conn, `
		SELECT quota_utc_day, quota_input_tokens, quota_output_tokens, quota_calls, quota_wall_time_us
		FROM store_meta WHERE id = 1
	`, func(stmt *sqlite3.Stmt) (row, error) {
		return row{
			day: stmt.ColumnInt64(0),
			u: model.DerivationQuotaUsage{
				InputTokens:  uint64(max(stmt.ColumnInt64(1), 0)),
				OutputTokens: uint64(max(stmt.ColumnInt64(2), 0)),
				Calls:        uint32(max(stmt.ColumnInt64(3), 0)),
				WallTimeUS:   uint64(max(stmt.ColumnInt64(4), 0)),
			},
		}, nil
	})
	if errors.Is(err, sqlite.ErrNotFound) || (err == nil && got.day != UTCDay(nowUS)) {
		return model.DerivationQuotaUsage{}, nil
	}
	return got.u, err
}

func (s *Store) ReadDailyExtraLLMUsage(ctx context.Context, nowUS int64) (model.DerivationQuotaUsage, error) {
	var u model.DerivationQuotaUsage
	err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		var rErr error
		u, rErr = rx.ReadDailyExtraLLMUsage(nowUS)
		return rErr
	})
	return u, err
}

func (tx *Tx) AddDailyExtraLLMUsage(nowUS int64, delta model.DerivationQuotaUsage) error {
	if delta.IsZero() {
		return nil
	}
	day := UTCDay(nowUS)
	type row struct {
		day int64
		u   model.DerivationQuotaUsage
	}
	cur, err := sqlite.QueryOne(tx.conn, `
		SELECT quota_utc_day, quota_input_tokens, quota_output_tokens, quota_calls, quota_wall_time_us
		FROM store_meta WHERE id = 1
	`, func(stmt *sqlite3.Stmt) (row, error) {
		return row{
			day: stmt.ColumnInt64(0),
			u: model.DerivationQuotaUsage{
				InputTokens:  uint64(max(stmt.ColumnInt64(1), 0)),
				OutputTokens: uint64(max(stmt.ColumnInt64(2), 0)),
				Calls:        uint32(max(stmt.ColumnInt64(3), 0)),
				WallTimeUS:   uint64(max(stmt.ColumnInt64(4), 0)),
			},
		}, nil
	})
	if err != nil {
		return err
	}
	if cur.day > 0 && day < cur.day {
		return nil
	}
	next := delta
	if day == cur.day {
		next = AddQuotaUsage(cur.u, delta)
	}
	return execSQL(tx.conn, `
		UPDATE store_meta SET
			quota_utc_day = ?, quota_input_tokens = ?, quota_output_tokens = ?,
			quota_calls = ?, quota_wall_time_us = ?
		WHERE id = 1
	`, day, int64(min(next.InputTokens, uint64(math.MaxInt64))),
		int64(min(next.OutputTokens, uint64(math.MaxInt64))),
		int64(next.Calls),
		int64(min(next.WallTimeUS, uint64(math.MaxInt64))))
}

func (s *Store) AddDailyExtraLLMUsage(ctx context.Context, nowUS int64, delta model.DerivationQuotaUsage) error {
	if delta.IsZero() {
		return nil
	}
	return s.WithWriteTx(ctx, func(tx *Tx) error {
		return tx.AddDailyExtraLLMUsage(nowUS, delta)
	})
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
