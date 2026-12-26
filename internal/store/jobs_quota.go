package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"

	"evertrace/internal/model"
	"evertrace/internal/sqliteutil"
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

// UTCDayBoundsUS returns the inclusive start and exclusive end microsecond
// timestamps of the UTC calendar day containing nowUS, guarding against
// negative timestamps and int64 overflow.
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

// ReadDailyLLMUsage aggregates the SQLite main ledger for the UTC day of nowUS:
// derivation_runs actual usage + leased LLM job reservations (including cross-midnight
// carry-over) + unsettled failed non-synthesis LLM jobs (Commit 800d3a56).
// When excludeJobID is non-empty, a leased row matching excludeJobID is excluded
// from both total and hasInFlightLeased so an already-leased job checking its own
// remaining daily budget does not double-count its own worst-case claim reservation.
//
// Note: this computes reservation-inclusive quota admission spend; callers
// reporting observed actual spend (e.g. diagnostics) should reuse UTCDayBoundsUS
// and AddQuotaUsage rather than substituting ReadDailyLLMUsage.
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
	if err := sqliteutil.ForEach(conn,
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
	if err := sqliteutil.ForEach(conn, `
		SELECT job_id, kind, state, budget_json, terminal_json, occurred_at_us
		FROM jobs
		WHERE model_id IS NOT NULL
		  AND kind IN (` + llmBudgetJobKindsSQL + `)
		  AND (state = 'leased' OR (occurred_at_us >= ? AND occurred_at_us < ?))`,
		func(stmt *sqlite3.Stmt) error {
			jobID, kind, state, budgetJSON := stmt.ColumnText(0), stmt.ColumnText(1), stmt.ColumnText(2), stmt.ColumnText(3)
			terminalJSON, occurredAt := sqliteutil.ScanNullText(stmt, 4), stmt.ColumnInt64(5)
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

// ReadDailyLLMUsage aggregates daily LLM usage within r's read transaction.
func (r *ReadTx) ReadDailyLLMUsage(ctx context.Context, nowUS int64, excludeJobID string) (model.DerivationQuotaUsage, bool, error) {
	if ctx == nil {
		ctx = r.ctx
	}
	return ReadDailyLLMUsage(ctx, r.conn, nowUS, excludeJobID)
}

// ReadDailyLLMUsage opens a short ReadTx and aggregates daily LLM usage from SQLite.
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

// AddQuotaUsage returns the saturating sum of two DerivationQuotaUsage values.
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
