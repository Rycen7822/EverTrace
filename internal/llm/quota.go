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
	"github.com/ncruces/go-sqlite3"
	"golang.org/x/sys/unix"

	"evertrace/internal/codec"
	"evertrace/internal/config"
)

const interactiveLLMQuotaFilename = "interactive_llm_daily_usage.json"

// Active Go v2 LLM job kinds (retired phase_refinement_v1 and procedure_review_v1 omitted).
const (
	JobKindSemanticSynthesis     = "semantic_synthesis_v1"
	JobKindSessionSegmentation   = "session_episode_segmentation_v1"
	JobKindAssetExtraction       = "asset_extraction_v1"
	JobKindProcedureDistillation = "procedure_distillation_v1"
	JobKindDeepDream             = "deep_dream_v1"
)

// IsLLMJobKind reports whether kind is one of the 5 active LLM job kinds.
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

// JobBudget mirrors the budget_json stored in SQLite jobs rows.
type JobBudget struct {
	MaxItems        *uint32 `json:"max_items,omitempty"`
	MaxBytes        *uint64 `json:"max_bytes,omitempty"`
	MaxInputTokens  *uint64 `json:"max_input_tokens,omitempty"`
	MaxOutputTokens *uint64 `json:"max_output_tokens,omitempty"`
	MaxCalls        *uint32 `json:"max_calls,omitempty"`
	MaxWallTimeMs   uint64  `json:"max_wall_time_ms"`
}

// ClaimReservation computes the worst-case daily quota reservation held while
// an LLM job claim is unsettled, matching Rust synthesis.rs:claim_reservation.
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

// JobTerminalReleasesClaim reports whether a non-synthesis or failed LLM job's
// terminal state releases its SQLite worst-case claim reservation (Commit 800d3a56):
//   - Non-synthesis LLM jobs (asset_extraction, procedure_distillation, deep_dream,
//     session_episode_segmentation) entering "succeeded" release their claim.
//   - Any LLM job entering "failed" with terminal reason "stale_generation" or
//     "unsupported" releases its claim.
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

// SettleNonSynthesisUsage records actual usage for a finished non-synthesis LLM job
// (e.g., deep_dream_v1, asset_extraction_v1, procedure_distillation_v1, segmentation):
// if the terminal state releases its SQLite worst-case reservation, full spent is
// recorded in the sidecar ledger; otherwise only SubUsage(spent, reserved) is
// recorded to prevent double-counting.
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

// --- UTC Day & Saturating Quota Math ---

// UTCDay returns the Euclidean UTC day index for nowUS.
func UTCDay(nowUS int64) int64 {
	return divEuclid(nowUS, UTCDayUS)
}

// UTCDayStartUS returns the inclusive UTC midnight start (microseconds) for nowUS.
func UTCDayStartUS(nowUS int64) int64 {
	return UTCDay(nowUS) * UTCDayUS
}

// NextUTCMidnightUS returns the next UTC 00:00:00 boundary (microseconds) strictly after nowUS.
func NextUTCMidnightUS(nowUS int64) int64 {
	day := UTCDay(nowUS)
	if day >= math.MaxInt64/UTCDayUS {
		return math.MaxInt64
	}
	return (day + 1) * UTCDayUS
}

// DailyWallTimeBudgetUS converts cfg.DailyWallTimeBudget into microseconds (saturating).
func DailyWallTimeBudgetUS(cfg config.LlmConfig) uint64 {
	return satMulU64(cfg.DailyWallTimeBudget.Seconds(), 1_000_000)
}

// AddUsage computes saturating sum of two Usage values.
func AddUsage(a, b Usage) Usage {
	return Usage{
		InputTokens:  satAddU64(a.InputTokens, b.InputTokens),
		OutputTokens: satAddU64(a.OutputTokens, b.OutputTokens),
		Calls:        satAddU32(a.Calls, b.Calls),
		WallTimeUS:   satAddU64(a.WallTimeUS, b.WallTimeUS),
	}
}

// SubUsage computes saturating difference (a - b).
func SubUsage(a, b Usage) Usage {
	return Usage{
		InputTokens:  satSubU64(a.InputTokens, b.InputTokens),
		OutputTokens: satSubU64(a.OutputTokens, b.OutputTokens),
		Calls:        satSubU32(a.Calls, b.Calls),
		WallTimeUS:   satSubU64(a.WallTimeUS, b.WallTimeUS),
	}
}

// QuotaWithinBudget checks whether usage is within cfg's daily limits.
// DailyCallBudget is uint32 (supporting 4294967295 / u32::MAX with zero overflow).
// When UnlimitedTokenBudget == true, token caps are skipped while call and wall-time
// budgets remain strictly enforced.
func QuotaWithinBudget(cfg config.LlmConfig, usage Usage) bool {
	if usage.Calls > cfg.DailyCallBudget {
		return false
	}
	if usage.WallTimeUS > DailyWallTimeBudgetUS(cfg) {
		return false
	}
	if cfg.UnlimitedTokenBudget {
		return true
	}
	return usage.InputTokens <= cfg.DailyInputTokenBudget &&
		usage.OutputTokens <= cfg.DailyOutputTokenBudget
}

// QuotaAllowsAdditional checks whether current + reserve fits within cfg's daily budget
// using overflow-safe arithmetic (safe even when DailyCallBudget == math.MaxUint32).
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

// QuotaHasPreCallCapacity reports whether at least one more call with estimatedInput
// tokens can still start under cfg's daily budget.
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

// --- SQLite Main Ledger Reader ---

type sqliteDailyUsageSource struct {
	conn *sqlite3.Conn
}

// NewSQLiteDailyUsageSource wraps a *sqlite3.Conn as a DailyUsageSource.
func NewSQLiteDailyUsageSource(conn *sqlite3.Conn) DailyUsageSource {
	return sqliteDailyUsageSource{conn: conn}
}

func (s sqliteDailyUsageSource) DailyLLMUsage(ctx context.Context, nowUS int64, excludeJobID string) (Usage, bool, error) {
	return ReadSQLiteDailyLLMUsage(ctx, s.conn, nowUS, excludeJobID)
}

// ReadSQLiteDailyLLMUsage aggregates the SQLite main ledger for the UTC day of nowUS:
//  1. Sums actual derivation_runs usage for [dayStartUS, dayEndUS).
//  2. Adds ClaimReservation for all currently Leased LLM jobs (including cross-midnight
//     carry-over where occurred_at_us < dayStartUS) and reports hasInFlightLeased=true
//     if any LLM job (excluding excludeJobID) is currently Leased.
//  3. Adds ClaimReservation for today's unsettled failed non-synthesis LLM jobs
//     (jobs whose terminal reason does not release their claim).
//  4. Releases claims for succeeded non-synthesis LLM jobs and failed(stale_generation|unsupported)
//     jobs (Commit 800d3a56).
func ReadSQLiteDailyLLMUsage(ctx context.Context, conn *sqlite3.Conn, nowUS int64, excludeJobID string) (Usage, bool, error) {
	if conn == nil {
		return Usage{}, false, errors.New("llm: nil sqlite connection")
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return Usage{}, false, err
		}
		old := conn.SetInterrupt(ctx)
		defer conn.SetInterrupt(old)
	}

	dayStart := UTCDayStartUS(nowUS)
	dayEnd := NextUTCMidnightUS(nowUS)

	var total Usage
	runStmt, _, err := conn.Prepare(
		`SELECT usage_json FROM derivation_runs WHERE created_at_us >= ? AND created_at_us < ?`,
	)
	if err != nil {
		return Usage{}, false, fmt.Errorf("llm: prepare derivation_runs daily usage: %w", err)
	}
	defer runStmt.Close()
	runStmt.BindInt64(1, dayStart)
	runStmt.BindInt64(2, dayEnd)
	for runStmt.Step() {
		var u Usage
		if err := json.Unmarshal([]byte(runStmt.ColumnText(0)), &u); err != nil {
			return Usage{}, false, fmt.Errorf("llm: decode derivation_runs usage_json: %w", err)
		}
		total = AddUsage(total, u)
	}
	if err := runStmt.Err(); err != nil {
		return Usage{}, false, fmt.Errorf("llm: step derivation_runs daily usage: %w", err)
	}

	jobStmt, _, err := conn.Prepare(
		`SELECT job_id, kind, state, budget_json, terminal_json, occurred_at_us
		 FROM jobs
		 WHERE model_id IS NOT NULL
		   AND kind IN (
		     'semantic_synthesis_v1',
		     'session_episode_segmentation_v1',
		     'asset_extraction_v1',
		     'procedure_distillation_v1',
		     'deep_dream_v1'
		   )
		   AND (state = 'leased' OR (occurred_at_us >= ? AND occurred_at_us < ?))`,
	)
	if err != nil {
		return Usage{}, false, fmt.Errorf("llm: prepare jobs daily usage: %w", err)
	}
	defer jobStmt.Close()
	jobStmt.BindInt64(1, dayStart)
	jobStmt.BindInt64(2, dayEnd)

	hasInFlightLeased := false
	for jobStmt.Step() {
		jobID := jobStmt.ColumnText(0)
		kind := jobStmt.ColumnText(1)
		state := jobStmt.ColumnText(2)
		budgetJSON := jobStmt.ColumnText(3)
		var terminalJSON string
		if jobStmt.ColumnType(4) != sqlite3.NULL {
			terminalJSON = jobStmt.ColumnText(4)
		}
		occurredAt := jobStmt.ColumnInt64(5)

		if state == "leased" {
			if excludeJobID == "" || jobID != excludeJobID {
				hasInFlightLeased = true
			}
			budget, err := decodeJobBudget(budgetJSON)
			if err != nil {
				return Usage{}, false, err
			}
			total = AddUsage(total, ClaimReservation(budget))
			continue
		}

		// Non-leased jobs only affect the current UTC day if they occurred today.
		if occurredAt < dayStart || occurredAt >= dayEnd {
			continue
		}
		if state != "failed" || kind == JobKindSemanticSynthesis {
			// Queued jobs have no active lease; succeeded non-synthesis jobs settle via
			// RecordExtraUsage (800d3a56); synthesis runs settle via derivation_runs.
			continue
		}
		reason := extractTerminalReason(terminalJSON)
		if JobTerminalReleasesClaim(kind, state, reason) {
			continue
		}
		budget, err := decodeJobBudget(budgetJSON)
		if err != nil {
			return Usage{}, false, err
		}
		total = AddUsage(total, ClaimReservation(budget))
	}
	if err := jobStmt.Err(); err != nil {
		return Usage{}, false, fmt.Errorf("llm: step jobs daily usage: %w", err)
	}
	return total, hasInFlightLeased, nil
}

func decodeJobBudget(raw string) (JobBudget, error) {
	var b JobBudget
	if err := json.Unmarshal([]byte(raw), &b); err != nil {
		return JobBudget{}, fmt.Errorf("llm: decode job budget_json: %w", err)
	}
	return b, nil
}

func extractTerminalReason(raw string) string {
	if raw == "" {
		return ""
	}
	var term struct {
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal([]byte(raw), &term); err != nil {
		return ""
	}
	return term.Reason
}

// --- Sidecar Interactive & Extra Daily Ledger ---

type persistedInteractiveUsage struct {
	UTCDay       int64  `json:"utc_day"`
	InputTokens  uint64 `json:"input_tokens"`
	OutputTokens uint64 `json:"output_tokens"`
	Calls        uint32 `json:"calls"`
	WallTimeUS   uint64 `json:"wall_time_us"`
}

// QuotaOption configures a FileQuotaLedger.
type QuotaOption func(*FileQuotaLedger)

// WithQuotaClock overrides the clock used by FileQuotaLedger and DeepSearchReservation.
func WithQuotaClock(c Clock) QuotaOption {
	return func(l *FileQuotaLedger) {
		if c != nil {
			l.clock = c
		}
	}
}

// FileQuotaLedger manages both admission serialization and the atomic 0600
// sidecar ledger at <data_dir>/runtime/interactive_llm_daily_usage.json.
type FileQuotaLedger struct {
	admissionMu sync.Mutex
	stateMu     sync.Mutex
	clock       Clock
	quotaPath   string
	utcDay      int64
	committed   Usage
	reserved    Usage
}

var _ QuotaLedger = (*FileQuotaLedger)(nil)

// NewQuotaLedger loads (without following symlinks) or initializes a FileQuotaLedger
// persisted at <dataDir>/runtime/interactive_llm_daily_usage.json.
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

// QuotaPath returns the filesystem path of the sidecar quota JSON file.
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
	l.committed = Usage{
		InputTokens:  persisted.InputTokens,
		OutputTokens: persisted.OutputTokens,
		Calls:        persisted.Calls,
		WallTimeUS:   persisted.WallTimeUS,
	}
}

func (l *FileQuotaLedger) syncDayLocked(utcDay int64) {
	if l.utcDay != utcDay {
		l.utcDay = utcDay
		l.committed = Usage{}
		l.reserved = Usage{}
	}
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

// ReloadDayIfNeeded clears sidecar counters if nowUS falls in a different UTC day.
func (l *FileQuotaLedger) ReloadDayIfNeeded(nowUS int64) error {
	day := UTCDay(nowUS)
	l.stateMu.Lock()
	l.syncDayLocked(day)
	l.stateMu.Unlock()
	return nil
}

// InteractiveUsage returns the current sidecar (committed + reserved) usage for nowUS's UTC day.
func (l *FileQuotaLedger) InteractiveUsage(nowUS int64) Usage {
	day := UTCDay(nowUS)
	l.stateMu.Lock()
	l.syncDayLocked(day)
	total := AddUsage(l.committed, l.reserved)
	l.stateMu.Unlock()
	return total
}

// WithAdmissionLock executes fn while holding the serialized LLM quota admission mutex.
func (l *FileQuotaLedger) WithAdmissionLock(fn func() error) error {
	l.admissionMu.Lock()
	defer l.admissionMu.Unlock()
	return fn()
}

// CanAdmitLocked checks whether SQLite usage + sidecar usage + need fits within
// cfg's daily budget under the admission mutex, and reports whether any LLM job
// is currently Leased (so defer_llm_budget avoids parking until UTC midnight).
func (l *FileQuotaLedger) CanAdmitLocked(
	ctx context.Context,
	src DailyUsageSource,
	cfg config.LlmConfig,
	need Usage,
	nowUS int64,
) (bool, bool, error) {
	return l.CanAdmitJobLocked(ctx, src, cfg, need, nowUS, "")
}

// CanAdmitJobLocked is like CanAdmitLocked but excludes excludeJobID when checking
// whether any OTHER LLM job is currently Leased (Commit 800d3a56 defer_llm_budget).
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

// ReserveDeepSearch atomically checks combined daily usage and reserves quota for
// an interactive Deep Search LLM rewrite call. Callers MUST pair with:
//
//	defer res.AbortIfUnsettled()
//	...
//	res.Finish(actualUsage)
//
// If reserveDeadline is non-zero, need.WallTimeUS is capped by min(remainingDeadline, cfg.Timeout).
func (l *FileQuotaLedger) ReserveDeepSearch(
	ctx context.Context,
	src DailyUsageSource,
	cfg config.LlmConfig,
	need Usage,
	reserveDeadline time.Time,
) (*DeepSearchReservation, error) {
	now := l.clock.Now()
	nowUS := l.clock.NowUS()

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

	var persisted Usage
	if src != nil {
		var err error
		persisted, _, err = src.DailyLLMUsage(ctx, nowUS, "")
		if err != nil {
			return nil, err
		}
	}

	day := UTCDay(nowUS)
	l.stateMu.Lock()
	defer l.stateMu.Unlock()

	l.syncDayLocked(day)
	current := AddUsage(persisted, AddUsage(l.committed, l.reserved))
	if !QuotaAllowsAdditional(cfg, current, need) {
		return nil, ErrBudgetExhausted
	}
	l.reserved = AddUsage(l.reserved, need)
	if err := l.persistLocked(); err != nil {
		l.reserved = SubUsage(l.reserved, need)
		return nil, err
	}

	return &DeepSearchReservation{
		ledger:   l,
		utcDay:   day,
		reserved: need,
		started:  now,
	}, nil
}

// RecordExtraUsage records actual consumption from non-synthesis background LLM jobs
// (segmentation, extraction, distillation, deep_dream) into the sidecar daily ledger.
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
	l.syncDayLocked(day)
	l.committed = AddUsage(l.committed, used)
	return l.persistLocked()
}

// DeepSearchReservation is an RAII-style quota reservation for Deep Search Round-2.
// Always pair creation with `defer res.AbortIfUnsettled()`.
type DeepSearchReservation struct {
	mu       sync.Mutex
	ledger   *FileQuotaLedger
	utcDay   int64
	reserved Usage
	started  time.Time
	settled  bool
}

// Reserved returns the reserved usage amount held by this reservation.
func (r *DeepSearchReservation) Reserved() Usage {
	if r == nil {
		return Usage{}
	}
	return r.reserved
}

// Finish settles the reservation with actual observed LLM usage.
// Calling Finish more than once (or after AbortIfUnsettled) is a no-op.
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

// AbortIfUnsettled settles an unfinished reservation conservatively (charging
// the reserved token estimates + 1 call + actual elapsed wall time), mirroring
// Rust DeepSearchLlmReservation::drop. Intended for `defer res.AbortIfUnsettled()`.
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
	if l.utcDay != r.utcDay {
		return nil
	}
	l.reserved = SubUsage(l.reserved, r.reserved)
	l.committed = AddUsage(l.committed, actual)
	return l.persistLocked()
}

// --- Saturating Arithmetic Helpers ---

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
