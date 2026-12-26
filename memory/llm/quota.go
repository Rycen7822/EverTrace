package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/sys/unix"

	"evertrace/core/codec"
	"evertrace/core/config"
)

const interactiveLLMQuotaFilename = "interactive_llm_daily_usage.json"

const (
	JobKindSemanticSynthesis     = "semantic_synthesis_v1"
	JobKindSessionSegmentation   = "session_episode_segmentation_v1"
	JobKindAssetExtraction       = "asset_extraction_v1"
	JobKindProcedureDistillation = "procedure_distillation_v1"
	JobKindDeepDream             = "deep_dream_v1"
)

func IsLLMJobKind(kind string) bool {
	switch kind {
	case JobKindSemanticSynthesis,
		JobKindSessionSegmentation,
		JobKindAssetExtraction,
		JobKindProcedureDistillation,
		JobKindDeepDream:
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
	maxInCap uint64,
	maxOutCap uint64,
	maxCalls uint32,
) (JobBudget, error) {
	maxWallMs, err := CappedWallTimeMs(cfg, maxWallTime)
	if err != nil {
		return JobBudget{}, err
	}
	items := maxItems
	bytes := maxBytes
	inTok := clampU64(cfg.DailyInputTokenBudget, 1, maxInCap)
	outTok := clampU64(cfg.DailyOutputTokenBudget, 1, maxOutCap)
	calls := maxCalls
	return JobBudget{
		MaxItems:        &items,
		MaxBytes:        &bytes,
		MaxInputTokens:  &inTok,
		MaxOutputTokens: &outTok,
		MaxCalls:        &calls,
		MaxWallTimeMs:   maxWallMs,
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
	if budgetJSON == "" {
		return fallback
	}
	if b, err := DecodeJobBudget(budgetJSON); err == nil && b.MaxOutputTokens != nil && *b.MaxOutputTokens > 0 {
		return *b.MaxOutputTokens
	}
	return fallback
}

func ClaimReservation(budget JobBudget) Usage {
	var inTok uint64
	if budget.MaxInputTokens != nil {
		inTok = minU64(*budget.MaxInputTokens, SynthesisJobMaxInputTokens)
	}
	var outTok uint64
	if budget.MaxOutputTokens != nil {
		outTok = minU64(*budget.MaxOutputTokens, SynthesisJobMaxOutputTokens)
	}
	var calls uint32
	if budget.MaxCalls != nil {
		calls = *budget.MaxCalls
	}
	return Usage{
		InputTokens:  inTok,
		OutputTokens: outTok,
		Calls:        calls,
		WallTimeUS:   satMulU64(budget.MaxWallTimeMs, 1_000),
	}
}

func JobTerminalReleasesClaim(kind, state, terminalReason string) bool {
	if !IsLLMJobKind(kind) {
		return false
	}
	if state == "succeeded" && kind != JobKindSemanticSynthesis {
		return true
	}
	if state == "failed" && (terminalReason == "stale_generation" || terminalReason == "unsupported") {
		return true
	}
	return false
}

func SettleNonSynthesisUsage(
	ctx context.Context,
	ledger QuotaLedger,
	kind, state, terminalReason string,
	spent, reserved Usage,
	nowUS int64,
) error {
	if ledger == nil {
		return nil
	}
	toRecord := spent
	if !JobTerminalReleasesClaim(kind, state, terminalReason) {
		toRecord = SubUsage(spent, reserved)
	}
	if toRecord.IsZero() {
		return nil
	}
	return ledger.RecordExtraUsage(ctx, toRecord, nowUS)
}

func UTCDay(nowUS int64) int64 {
	return divEuclid(nowUS, UTCDayUS)
}

func NextUTCMidnightUS(nowUS int64) int64 {
	day := UTCDay(nowUS)
	if day >= math.MaxInt64/UTCDayUS {
		return math.MaxInt64
	}
	return (day + 1) * UTCDayUS
}

func DailyWallTimeBudgetUS(cfg config.LlmConfig) uint64 {
	return satMulU64(cfg.DailyWallTimeBudget.Seconds(), 1_000_000)
}

func AddUsage(a, b Usage) Usage {
	return Usage{
		InputTokens:  satAddU64(a.InputTokens, b.InputTokens),
		OutputTokens: satAddU64(a.OutputTokens, b.OutputTokens),
		Calls:        satAddU32(a.Calls, b.Calls),
		WallTimeUS:   satAddU64(a.WallTimeUS, b.WallTimeUS),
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
	if math.MaxUint64-current.InputTokens < reserve.InputTokens ||
		current.InputTokens+reserve.InputTokens > cfg.DailyInputTokenBudget {
		return false
	}
	if math.MaxUint64-current.OutputTokens < reserve.OutputTokens ||
		current.OutputTokens+reserve.OutputTokens > cfg.DailyOutputTokenBudget {
		return false
	}
	return true
}

func QuotaHasPreCallCapacity(cfg config.LlmConfig, current Usage, estimatedInput uint64) bool {
	if current.Calls >= cfg.DailyCallBudget || current.WallTimeUS >= DailyWallTimeBudgetUS(cfg) {
		return false
	}
	if cfg.UnlimitedTokenBudget {
		return true
	}
	return satAddU64(current.InputTokens, estimatedInput) <= cfg.DailyInputTokenBudget &&
		current.OutputTokens < cfg.DailyOutputTokenBudget
}

type DailyUsageFunc func(ctx context.Context, nowUS int64, excludeJobID string) (Usage, bool, error)

func (f DailyUsageFunc) DailyLLMUsage(ctx context.Context, nowUS int64, excludeJobID string) (Usage, bool, error) {
	return f(ctx, nowUS, excludeJobID)
}

type persistedInteractiveUsage struct {
	UTCDay       int64  `json:"utc_day"`
	InputTokens  uint64 `json:"input_tokens"`
	OutputTokens uint64 `json:"output_tokens"`
	Calls        uint32 `json:"calls"`
	WallTimeUS   uint64 `json:"wall_time_us"`
}

type QuotaOption func(*FileQuotaLedger)

func WithQuotaClock(c Clock) QuotaOption {
	return func(l *FileQuotaLedger) {
		if c != nil {
			l.clock = c
		}
	}
}

type FileQuotaLedger struct {
	admissionMu    sync.Mutex
	stateMu        sync.Mutex
	clock          Clock
	quotaPath      string
	dayInitialized bool
	utcDay         int64
	committed      Usage
	reserved       Usage
}

var _ QuotaLedger = (*FileQuotaLedger)(nil)

func NewQuotaLedger(dataDir string, opts ...QuotaOption) (*FileQuotaLedger, error) {
	if dataDir == "" {
		return nil, fmt.Errorf("%w: empty dataDir for QuotaLedger", ErrInvalidConfig)
	}
	l := &FileQuotaLedger{
		clock:     SystemClock{},
		quotaPath: filepath.Join(dataDir, "runtime", interactiveLLMQuotaFilename),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(l)
		}
	}
	l.loadExisting()
	return l, nil
}

func (l *FileQuotaLedger) QuotaPath() string { return l.quotaPath }

func (l *FileQuotaLedger) loadExisting() {
	info, err := os.Lstat(l.quotaPath)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return
	}
	fd, err := unix.Open(l.quotaPath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	f := os.NewFile(uintptr(fd), l.quotaPath)
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, 64*1024))
	if err != nil {
		return
	}
	var persisted persistedInteractiveUsage
	if err := codec.UnmarshalStrict(data, &persisted); err != nil {
		return
	}
	l.utcDay = persisted.UTCDay
	l.dayInitialized = true
	l.committed = Usage{
		InputTokens:  persisted.InputTokens,
		OutputTokens: persisted.OutputTokens,
		Calls:        persisted.Calls,
		WallTimeUS:   persisted.WallTimeUS,
	}
}

func (l *FileQuotaLedger) syncDayLocked(utcDay int64) bool {
	if !l.dayInitialized {
		l.utcDay = utcDay
		l.dayInitialized = true
		l.committed = Usage{}
		l.reserved = Usage{}
		return true
	}
	if utcDay < l.utcDay {
		return false
	}
	if utcDay > l.utcDay {
		l.utcDay = utcDay
		l.committed = Usage{}
		l.reserved = Usage{}
	}
	return true
}

func dayStartUS(day int64) int64 {
	if day > math.MaxInt64/UTCDayUS {
		return math.MaxInt64
	}
	if day < math.MinInt64/UTCDayUS {
		return math.MinInt64
	}
	return day * UTCDayUS
}

func (l *FileQuotaLedger) persistLocked() error {
	parent := filepath.Dir(l.quotaPath)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(parent, 0o700)

	if pInfo, err := os.Lstat(parent); err != nil || pInfo.Mode()&os.ModeSymlink != 0 || !pInfo.IsDir() {
		return errors.New("llm: runtime directory is symlink or invalid")
	}
	if info, err := os.Lstat(l.quotaPath); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return errors.New("llm: refusing to overwrite symlink quota file")
	}

	total := AddUsage(l.committed, l.reserved)
	payload := persistedInteractiveUsage{
		UTCDay:       l.utcDay,
		InputTokens:  total.InputTokens,
		OutputTokens: total.OutputTokens,
		Calls:        total.Calls,
		WallTimeUS:   total.WallTimeUS,
	}
	data, err := codec.MarshalCanonical(payload)
	if err != nil {
		return err
	}

	tmpID, err := uuid.NewV7()
	if err != nil {
		tmpID = uuid.New()
	}
	tmpPath := filepath.Join(parent, "."+interactiveLLMQuotaFilename+"."+tmpID.String()+".tmp")
	fd, err := unix.Open(tmpPath, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmpPath)

	writeErr := func() error {
		if _, err := f.Write(data); err != nil {
			return err
		}
		if err := f.Chmod(0o600); err != nil {
			return err
		}
		return f.Sync()
	}()
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		_ = os.Remove(tmpPath)
		if writeErr != nil {
			return writeErr
		}
		return closeErr
	}
	if err := os.Rename(tmpPath, l.quotaPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func (l *FileQuotaLedger) ReloadDayIfNeeded(nowUS int64) error {
	day := UTCDay(nowUS)
	l.stateMu.Lock()
	l.syncDayLocked(day)
	l.stateMu.Unlock()
	return nil
}

func (l *FileQuotaLedger) InteractiveUsage(nowUS int64) Usage {
	day := UTCDay(nowUS)
	l.stateMu.Lock()
	defer l.stateMu.Unlock()
	if !l.syncDayLocked(day) {
		return Usage{}
	}
	return AddUsage(l.committed, l.reserved)
}

func (l *FileQuotaLedger) WithAdmissionLock(fn func() error) error {
	l.admissionMu.Lock()
	defer l.admissionMu.Unlock()
	return fn()
}

func (l *FileQuotaLedger) CanAdmitLocked(
	ctx context.Context,
	src DailyUsageSource,
	cfg config.LlmConfig,
	need Usage,
	nowUS int64,
) (bool, bool, error) {
	return l.CanAdmitJobLocked(ctx, src, cfg, need, nowUS, "")
}

func (l *FileQuotaLedger) CanAdmitJobLocked(
	ctx context.Context,
	src DailyUsageSource,
	cfg config.LlmConfig,
	need Usage,
	nowUS int64,
	excludeJobID string,
) (bool, bool, error) {
	l.admissionMu.Lock()
	defer l.admissionMu.Unlock()

	var persisted Usage
	var hasInFlightLeased bool
	if src != nil {
		var err error
		persisted, hasInFlightLeased, err = src.DailyLLMUsage(ctx, nowUS, excludeJobID)
		if err != nil {
			return false, false, err
		}
	}

	interactive := l.InteractiveUsage(nowUS)
	current := AddUsage(persisted, interactive)
	allowed := QuotaAllowsAdditional(cfg, current, need)
	return allowed, hasInFlightLeased, nil
}

// ReserveDeepSearch holds quota until settled; callers must defer res.AbortIfUnsettled() and call res.Finish.
// Non-zero reserveDeadline caps need.WallTimeUS to min(remaining, cfg.Timeout).
func (l *FileQuotaLedger) ReserveDeepSearch(
	ctx context.Context,
	src DailyUsageSource,
	cfg config.LlmConfig,
	need Usage,
	reserveDeadline time.Time,
) (*DeepSearchReservation, error) {
	now := l.clock.Now()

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

	l.admissionMu.Lock()
	defer l.admissionMu.Unlock()

	nowUS := l.clock.NowUS()
	day := UTCDay(nowUS)

	for {
		l.stateMu.Lock()
		if l.dayInitialized && day < l.utcDay {
			day = l.utcDay
			nowUS = dayStartUS(day)
		}
		l.stateMu.Unlock()

		var persisted Usage
		if src != nil {
			var err error
			persisted, _, err = src.DailyLLMUsage(ctx, nowUS, "")
			if err != nil {
				return nil, err
			}
		}

		l.stateMu.Lock()
		if !l.syncDayLocked(day) {
			day = l.utcDay
			nowUS = dayStartUS(day)
			l.stateMu.Unlock()
			if ctx != nil {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
			}
			continue
		}
		current := AddUsage(persisted, AddUsage(l.committed, l.reserved))
		if !QuotaAllowsAdditional(cfg, current, need) {
			l.stateMu.Unlock()
			return nil, ErrBudgetExhausted
		}
		l.reserved = AddUsage(l.reserved, need)
		if err := l.persistLocked(); err != nil {
			l.reserved = SubUsage(l.reserved, need)
			l.stateMu.Unlock()
			return nil, err
		}
		l.stateMu.Unlock()

		return &DeepSearchReservation{
			ledger:   l,
			utcDay:   day,
			reserved: need,
			started:  now,
		}, nil
	}
}

func (l *FileQuotaLedger) RecordExtraUsage(ctx context.Context, used Usage, nowUS int64) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if used.IsZero() {
		return nil
	}
	day := UTCDay(nowUS)
	l.stateMu.Lock()
	defer l.stateMu.Unlock()
	if !l.syncDayLocked(day) {
		return nil
	}
	l.committed = AddUsage(l.committed, used)
	return l.persistLocked()
}

type DeepSearchReservation struct {
	mu       sync.Mutex
	ledger   *FileQuotaLedger
	utcDay   int64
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

// AbortIfUnsettled conservatively charges reserved tokens and elapsed wall time if Finish was not called.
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

	elapsed := r.ledger.clock.Now().Sub(r.started)
	var elapsedUS uint64
	if elapsed > 0 {
		elapsedUS = uint64(elapsed / time.Microsecond)
	}
	calls := r.reserved.Calls
	if calls == 0 {
		calls = 1
	}
	return r.settle(Usage{
		InputTokens:  r.reserved.InputTokens,
		OutputTokens: r.reserved.OutputTokens,
		Calls:        calls,
		WallTimeUS:   elapsedUS,
	})
}

func (r *DeepSearchReservation) settle(actual Usage) error {
	l := r.ledger
	l.stateMu.Lock()
	defer l.stateMu.Unlock()
	if !l.dayInitialized || l.utcDay != r.utcDay {
		return nil
	}
	l.reserved = SubUsage(l.reserved, r.reserved)
	l.committed = AddUsage(l.committed, actual)
	return l.persistLocked()
}

func satAddU64(a, b uint64) uint64 {
	if math.MaxUint64-a < b {
		return math.MaxUint64
	}
	return a + b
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

func clampU64(v, lo, hi uint64) uint64 {
	return min(max(v, lo), hi)
}
