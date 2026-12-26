package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sync"
	"time"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/storage/store"
)

const (
	JobKindSemanticSynthesis     = "semantic_synthesis_v1"
	JobKindSessionSegmentation   = "session_episode_segmentation_v1"
	JobKindProcedureDistillation = "procedure_distillation_v1"
	JobKindDeepDream             = "deep_dream_v1"
)

func IsLLMJobKind(kind string) bool {
	switch kind {
	case JobKindSemanticSynthesis, JobKindSessionSegmentation,
		JobKindProcedureDistillation, JobKindDeepDream:
		return true
	default:
		return false
	}
}

type JobBudget struct {
	MaxItems        *uint32 `json:"max_items,omitempty"`
	MaxBytes        *uint64 `json:"max_bytes,omitempty"`
	MaxInputTokens  *uint64 `json:"max_input_tokens,omitempty"`
	MaxOutputTokens *uint64 `json:"max_output_tokens,omitempty"`
	MaxCalls        *uint32 `json:"max_calls,omitempty"`
	MaxWallTimeMs   uint64  `json:"max_wall_time_ms"`
}

func CappedWallTimeMs(cfg config.LlmConfig, maxWallTime time.Duration) (uint64, error) {
	timeoutMs := satMulU64(cfg.Timeout.Seconds(), 1_000)
	dailyMs := satMulU64(cfg.DailyWallTimeBudget.Seconds(), 1_000)
	wallMs := uint64(math.MaxUint64)
	if maxWallTime > 0 {
		wallMs = uint64(maxWallTime / time.Millisecond)
	}
	ms := min(timeoutMs, min(wallMs, dailyMs))
	if ms == 0 {
		return 0, fmt.Errorf("%w: wall time budget must be positive", ErrInvalidConfig)
	}
	return ms, nil
}

func BuildLLMJobBudget(
	cfg config.LlmConfig,
	maxWallTime time.Duration,
	maxItems uint32,
	maxBytes uint64,
	maxInCap, maxOutCap uint64,
	maxCalls uint32,
) (JobBudget, error) {
	maxWallMs, err := CappedWallTimeMs(cfg, maxWallTime)
	if err != nil {
		return JobBudget{}, err
	}
	inTok := clampU64(cfg.DailyInputTokenBudget, 1, maxInCap)
	outTok := clampU64(cfg.DailyOutputTokenBudget, 1, maxOutCap)
	return JobBudget{
		MaxItems: &maxItems, MaxBytes: &maxBytes,
		MaxInputTokens: &inTok, MaxOutputTokens: &outTok,
		MaxCalls: &maxCalls, MaxWallTimeMs: maxWallMs,
	}, nil
}

func DecodeJobBudget(raw string) (JobBudget, error) {
	if raw == "" {
		return JobBudget{}, nil
	}
	var b JobBudget
	if err := json.Unmarshal([]byte(raw), &b); err != nil {
		return JobBudget{}, err
	}
	return b, nil
}

func BudgetMaxOutputTokens(budgetJSON string, fallback uint64) uint64 {
	if b, err := DecodeJobBudget(budgetJSON); err == nil && b.MaxOutputTokens != nil && *b.MaxOutputTokens > 0 {
		return *b.MaxOutputTokens
	}
	return fallback
}

func ClaimReservation(budget JobBudget) Usage {
	var inTok, outTok uint64
	var calls uint32
	if budget.MaxInputTokens != nil {
		inTok = min(*budget.MaxInputTokens, SynthesisJobMaxInputTokens)
	}
	if budget.MaxOutputTokens != nil {
		outTok = min(*budget.MaxOutputTokens, SynthesisJobMaxOutputTokens)
	}
	if budget.MaxCalls != nil {
		calls = *budget.MaxCalls
	}
	return Usage{
		InputTokens: inTok, OutputTokens: outTok,
		Calls: calls, WallTimeUS: satMulU64(budget.MaxWallTimeMs, 1_000),
	}
}

func UTCDay(nowUS int64) int64 { return divEuclid(nowUS, UTCDayUS) }

func NextUTCMidnightUS(nowUS int64) int64 {
	if day := UTCDay(nowUS); day < math.MaxInt64/UTCDayUS {
		return (day + 1) * UTCDayUS
	}
	return math.MaxInt64
}

func DailyWallTimeBudgetUS(cfg config.LlmConfig) uint64 {
	return satMulU64(cfg.DailyWallTimeBudget.Seconds(), 1_000_000)
}

func AddUsage(a, b Usage) Usage {
	return Usage{
		InputTokens:  codec.SatAddU64(a.InputTokens, b.InputTokens),
		OutputTokens: codec.SatAddU64(a.OutputTokens, b.OutputTokens),
		Calls:        satAddU32(a.Calls, b.Calls),
		WallTimeUS:   codec.SatAddU64(a.WallTimeUS, b.WallTimeUS),
	}
}

func SubUsage(a, b Usage) Usage {
	return Usage{
		InputTokens:  satSubU64(a.InputTokens, b.InputTokens),
		OutputTokens: satSubU64(a.OutputTokens, b.OutputTokens),
		Calls:        satSubU32(a.Calls, b.Calls),
		WallTimeUS:   satSubU64(a.WallTimeUS, b.WallTimeUS),
	}
}

func QuotaAllowsAdditional(cfg config.LlmConfig, current, reserve Usage) bool {
	if uint64(current.Calls)+uint64(reserve.Calls) > uint64(cfg.DailyCallBudget) {
		return false
	}
	if math.MaxUint64-current.WallTimeUS < reserve.WallTimeUS ||
		current.WallTimeUS+reserve.WallTimeUS > DailyWallTimeBudgetUS(cfg) {
		return false
	}
	if cfg.UnlimitedTokenBudget {
		return true
	}
	return math.MaxUint64-current.InputTokens >= reserve.InputTokens &&
		current.InputTokens+reserve.InputTokens <= cfg.DailyInputTokenBudget &&
		math.MaxUint64-current.OutputTokens >= reserve.OutputTokens &&
		current.OutputTokens+reserve.OutputTokens <= cfg.DailyOutputTokenBudget
}

func QuotaHasPreCallCapacity(cfg config.LlmConfig, current Usage, estimatedInput uint64) bool {
	if current.Calls >= cfg.DailyCallBudget || current.WallTimeUS >= DailyWallTimeBudgetUS(cfg) {
		return false
	}
	if cfg.UnlimitedTokenBudget {
		return true
	}
	return codec.SatAddU64(current.InputTokens, estimatedInput) <= cfg.DailyInputTokenBudget &&
		current.OutputTokens < cfg.DailyOutputTokenBudget
}

type DailyUsageFunc func(ctx context.Context, nowUS int64, excludeJobID string) (Usage, bool, error)

func (f DailyUsageFunc) DailyLLMUsage(ctx context.Context, nowUS int64, excludeJobID string) (Usage, bool, error) {
	return f(ctx, nowUS, excludeJobID)
}

type QuotaOption func(*QuotaTracker)

func WithQuotaClock(c Clock) QuotaOption {
	return func(t *QuotaTracker) {
		if c != nil {
			t.clock = c
		}
	}
}

type quotaBackend interface {
	readExtra(ctx context.Context, nowUS int64) (Usage, error)
	addExtra(ctx context.Context, nowUS int64, delta Usage) error
}

type sqliteQuotaBackend struct{ st *store.Store }

func (b sqliteQuotaBackend) readExtra(ctx context.Context, nowUS int64) (Usage, error) {
	return b.st.ReadDailyExtraLLMUsage(ctx, nowUS)
}

func (b sqliteQuotaBackend) addExtra(ctx context.Context, nowUS int64, delta Usage) error {
	return b.st.AddDailyExtraLLMUsage(ctx, nowUS, delta)
}

type fileQuotaBackend struct{ path string }

type fileQuotaRec struct {
	Day int64 `json:"utc_day"`
	Usage
}

func (b fileQuotaBackend) readExtra(_ context.Context, nowUS int64) (Usage, error) {
	raw, err := os.ReadFile(b.path)
	if err != nil {
		return Usage{}, nil
	}
	var rec fileQuotaRec
	if json.Unmarshal(raw, &rec) != nil || rec.Day != UTCDay(nowUS) {
		return Usage{}, nil
	}
	return rec.Usage, nil
}

func (b fileQuotaBackend) addExtra(ctx context.Context, nowUS int64, delta Usage) error {
	cur, _ := b.readExtra(ctx, nowUS)
	rec := fileQuotaRec{Day: UTCDay(nowUS), Usage: AddUsage(cur, delta)}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(b.path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(b.path, raw, 0o600)
}

type QuotaTracker struct {
	admissionMu sync.Mutex
	stateMu     sync.Mutex
	clock       Clock
	backend     quotaBackend
	reservedDay int64
	reserved    Usage
}

var _ QuotaLedger = (*QuotaTracker)(nil)

func NewStoreQuotaLedger(st *store.Store, opts ...QuotaOption) *QuotaTracker {
	t := &QuotaTracker{clock: SystemClock{}}
	if st != nil {
		t.backend = sqliteQuotaBackend{st: st}
	}
	for _, opt := range opts {
		if opt != nil {
			opt(t)
		}
	}
	return t
}

// NewQuotaLedger keeps a minimal dir-backed compatibility shim for standalone tests without a *store.Store.
func NewQuotaLedger(dataDir string, opts ...QuotaOption) (*QuotaTracker, error) {
	if dataDir == "" {
		return nil, fmt.Errorf("%w: empty dataDir for QuotaLedger", ErrInvalidConfig)
	}
	t := &QuotaTracker{
		clock:   SystemClock{},
		backend: fileQuotaBackend{path: filepath.Join(dataDir, "runtime", "interactive_llm_daily_usage.json")},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(t)
		}
	}
	return t, nil
}

func (t *QuotaTracker) WithAdmissionLock(fn func() error) error {
	t.admissionMu.Lock()
	defer t.admissionMu.Unlock()
	return fn()
}

func (t *QuotaTracker) InteractiveUsage(nowUS int64) Usage {
	day := UTCDay(nowUS)
	var committed Usage
	if t.backend != nil {
		if u, err := t.backend.readExtra(context.Background(), nowUS); err == nil {
			committed = u
		}
	}
	t.stateMu.Lock()
	res := Usage{}
	if t.reservedDay == day {
		res = t.reserved
	}
	t.stateMu.Unlock()
	return AddUsage(committed, res)
}

func (t *QuotaTracker) CanAdmitJobLocked(
	ctx context.Context,
	src DailyUsageSource,
	cfg config.LlmConfig,
	need Usage,
	nowUS int64,
	excludeJobID string,
) (bool, bool, error) {
	t.admissionMu.Lock()
	defer t.admissionMu.Unlock()

	var persisted Usage
	var hasInFlightLeased bool
	if src != nil {
		var err error
		persisted, hasInFlightLeased, err = src.DailyLLMUsage(ctx, nowUS, excludeJobID)
		if err != nil {
			return false, false, err
		}
	}
	current := AddUsage(persisted, t.InteractiveUsage(nowUS))
	return QuotaAllowsAdditional(cfg, current, need), hasInFlightLeased, nil
}

func (t *QuotaTracker) RecordExtraUsage(ctx context.Context, used Usage, nowUS int64) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if used.IsZero() || t.backend == nil {
		return nil
	}
	t.stateMu.Lock()
	defer t.stateMu.Unlock()
	return t.backend.addExtra(ctx, nowUS, used)
}

func (t *QuotaTracker) ReserveDeepSearch(
	ctx context.Context,
	src DailyUsageSource,
	cfg config.LlmConfig,
	need Usage,
	reserveDeadline time.Time,
) (*DeepSearchReservation, error) {
	now := t.clock.Now()
	if !reserveDeadline.IsZero() {
		rem := reserveDeadline.Sub(now)
		if rem <= 0 {
			return nil, ErrTimeout
		}
		capDur := rem
		if cfgTimeout := cfg.Timeout.Duration(); cfgTimeout > 0 && cfgTimeout < capDur {
			capDur = cfgTimeout
		}
		capUS := uint64(capDur / time.Microsecond)
		if need.WallTimeUS == 0 || need.WallTimeUS > capUS {
			need.WallTimeUS = capUS
		}
	}

	t.admissionMu.Lock()
	defer t.admissionMu.Unlock()

	nowUS := t.clock.NowUS()
	day := UTCDay(nowUS)

	var persisted Usage
	if src != nil {
		var err error
		persisted, _, err = src.DailyLLMUsage(ctx, nowUS, "")
		if err != nil {
			return nil, err
		}
	}
	var committed Usage
	if t.backend != nil {
		var err error
		committed, err = t.backend.readExtra(ctx, nowUS)
		if err != nil {
			return nil, err
		}
	}

	t.stateMu.Lock()
	defer t.stateMu.Unlock()
	if t.reservedDay != day {
		t.reservedDay = day
		t.reserved = Usage{}
	}
	current := AddUsage(persisted, AddUsage(committed, t.reserved))
	if !QuotaAllowsAdditional(cfg, current, need) {
		return nil, ErrBudgetExhausted
	}
	t.reserved = AddUsage(t.reserved, need)
	return &DeepSearchReservation{tracker: t, utcDay: day, nowUS: nowUS, reserved: need, started: now}, nil
}

type DeepSearchReservation struct {
	mu       sync.Mutex
	tracker  *QuotaTracker
	utcDay   int64
	nowUS    int64
	reserved Usage
	started  time.Time
	settled  bool
}

func (r *DeepSearchReservation) Reserved() Usage {
	if r == nil {
		return Usage{}
	}
	return r.reserved
}

func (r *DeepSearchReservation) Finish(actual Usage) error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	if r.settled {
		r.mu.Unlock()
		return nil
	}
	r.settled = true
	r.mu.Unlock()
	if actual.Calls == 0 {
		actual.Calls = 1
	}
	return r.settle(actual)
}

func (r *DeepSearchReservation) AbortIfUnsettled() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	if r.settled {
		r.mu.Unlock()
		return nil
	}
	r.settled = true
	r.mu.Unlock()
	elapsed := r.tracker.clock.Now().Sub(r.started)
	var elapsedUS uint64
	if elapsed > 0 {
		elapsedUS = uint64(elapsed / time.Microsecond)
	}
	calls := max(r.reserved.Calls, 1)
	return r.settle(Usage{
		InputTokens: r.reserved.InputTokens, OutputTokens: r.reserved.OutputTokens,
		Calls: calls, WallTimeUS: elapsedUS,
	})
}

func (r *DeepSearchReservation) settle(actual Usage) error {
	t := r.tracker
	t.stateMu.Lock()
	defer t.stateMu.Unlock()
	if t.reservedDay == r.utcDay {
		t.reserved = SubUsage(t.reserved, r.reserved)
	}
	if t.backend != nil && !actual.IsZero() {
		return t.backend.addExtra(context.Background(), r.nowUS, actual)
	}
	return nil
}

func satSubU64(a, b uint64) uint64 {
	if a <= b {
		return 0
	}
	return a - b
}

func satMulU64(a, b uint64) uint64 {
	if a == 0 || b == 0 {
		return 0
	}
	if a > math.MaxUint64/b {
		return math.MaxUint64
	}
	return a * b
}

func satAddU32(a, b uint32) uint32 {
	if math.MaxUint32-a < b {
		return math.MaxUint32
	}
	return a + b
}

func satSubU32(a, b uint32) uint32 {
	if a <= b {
		return 0
	}
	return a - b
}

func clampU64(v, lo, hi uint64) uint64 { return min(max(v, lo), hi) }
