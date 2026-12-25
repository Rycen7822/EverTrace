package llm

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"evertrace/internal/config"
)

const (
	CircuitFailureThreshold = 3
	RetryAfterMin           = 10 * time.Second
	RetryAfterMax           = 1800 * time.Second
)

var (
	defaultCooldownTiers   = [3]time.Duration{60 * time.Second, 300 * time.Second, 900 * time.Second}
	hardQuotaCooldownTiers = [3]time.Duration{300 * time.Second, 900 * time.Second, 1800 * time.Second}
)

type circuitEntry struct {
	consecutiveFailures uint32
	hasCooldown         bool
	cooldownUntil       time.Time
}

// CircuitBreaker tracks per-endpoint HTTP/transport failure backoff.
//
// Backoff policy (commit 642e259f):
//   - HTTP 401/402/403 (auth / hard quota): immediate trip [300s, 900s, 1800s], ignores Retry-After.
//   - HTTP 429 (rate limit): immediate trip [60s, 300s, 900s], honors Retry-After clamped to [10s, 1800s].
//   - Other non-2xx (5xx, 400, 302, ...) or transport/timeout errors: 3-strike [60s, 300s, 900s].
//   - Any HTTP 2xx or config reload Reset() immediately clears the endpoint's breaker state.
type CircuitBreaker struct {
	mu      sync.Mutex
	clock   Clock
	entries map[string]*circuitEntry
}

// NewCircuitBreaker constructs a per-endpoint CircuitBreaker using clock (or SystemClock if nil).
func NewCircuitBreaker(clock Clock) *CircuitBreaker {
	return &CircuitBreaker{
		clock:   resolveClock(clock),
		entries: make(map[string]*circuitEntry),
	}
}

// CooldownRemaining returns the remaining cooldown duration for endpoint, or 0 if clear.
func (cb *CircuitBreaker) CooldownRemaining(endpoint string) time.Duration {
	if cb == nil || endpoint == "" {
		return 0
	}
	now := cb.clock.Now()
	cb.mu.Lock()
	defer cb.mu.Unlock()

	entry, ok := cb.entries[endpoint]
	if !ok || !entry.hasCooldown {
		return 0
	}
	if !entry.cooldownUntil.After(now) {
		return 0
	}
	return entry.cooldownUntil.Sub(now)
}

// RecordHTTPFailure records a non-2xx HTTP status for endpoint.
// Returns (duration, true) only when the cooldown was newly tripped or monotonically extended.
func (cb *CircuitBreaker) RecordHTTPFailure(endpoint string, status int, retryAfter time.Duration) (time.Duration, bool) {
	if cb == nil || endpoint == "" {
		return 0, false
	}
	return cb.recordFailure(endpoint, &status, retryAfter)
}

// RecordTransportFailure records a network/timeout error for endpoint.
// Returns (duration, true) only when the cooldown was newly tripped or monotonically extended.
func (cb *CircuitBreaker) RecordTransportFailure(endpoint string) (time.Duration, bool) {
	if cb == nil || endpoint == "" {
		return 0, false
	}
	return cb.recordFailure(endpoint, nil, 0)
}

func (cb *CircuitBreaker) recordFailure(endpoint string, status *int, retryAfter time.Duration) (time.Duration, bool) {
	now := cb.clock.Now()
	cb.mu.Lock()
	defer cb.mu.Unlock()

	entry, ok := cb.entries[endpoint]
	if !ok {
		entry = &circuitEntry{}
		cb.entries[endpoint] = entry
	}
	if entry.consecutiveFailures < ^uint32(0) {
		entry.consecutiveFailures++
	}

	var cooldown time.Duration
	var hasDuration bool
	if status != nil {
		switch *status {
		case http.StatusUnauthorized, http.StatusPaymentRequired, http.StatusForbidden:
			cooldown = immediateTierCooldown(hardQuotaCooldownTiers, entry.consecutiveFailures)
			hasDuration = true
		case http.StatusTooManyRequests:
			tier := immediateTierCooldown(defaultCooldownTiers, entry.consecutiveFailures)
			if retryAfter > 0 {
				clamped := clampRetryAfter(retryAfter)
				if clamped > tier {
					tier = clamped
				}
			}
			cooldown = tier
			hasDuration = true
		default:
			cooldown, hasDuration = thresholdTierCooldown(entry.consecutiveFailures)
		}
	} else {
		cooldown, hasDuration = thresholdTierCooldown(entry.consecutiveFailures)
	}
	if !hasDuration {
		return 0, false
	}

	candidate := now.Add(cooldown)
	if !entry.hasCooldown || candidate.After(entry.cooldownUntil) {
		entry.hasCooldown = true
		entry.cooldownUntil = candidate
		return cooldown, true
	}
	return 0, false
}

// RecordSuccess resets the circuit state for endpoint after a completed HTTP 2xx response.
func (cb *CircuitBreaker) RecordSuccess(endpoint string) {
	if cb == nil || endpoint == "" {
		return
	}
	cb.mu.Lock()
	delete(cb.entries, endpoint)
	cb.mu.Unlock()
}

// Reset clears circuit state for the named endpoints, or clears ALL endpoints
// (preventing stale-key leaks across base_url/provider reloads) when none are given.
func (cb *CircuitBreaker) Reset(endpoints ...string) {
	if cb == nil {
		return
	}
	cb.mu.Lock()
	if len(endpoints) == 0 {
		clear(cb.entries)
	} else {
		for _, ep := range endpoints {
			delete(cb.entries, ep)
		}
	}
	cb.mu.Unlock()
}

// EntryCount returns the number of tracked endpoints (useful for verifying reload cleanup).
func (cb *CircuitBreaker) EntryCount() int {
	if cb == nil {
		return 0
	}
	cb.mu.Lock()
	n := len(cb.entries)
	cb.mu.Unlock()
	return n
}

// ParseRetryAfter parses an integer-seconds Retry-After HTTP header, clamped to [10s, 1800s].
func ParseRetryAfter(h http.Header) (time.Duration, bool) {
	if h == nil {
		return 0, false
	}
	raw := strings.TrimSpace(h.Get("Retry-After"))
	if raw == "" {
		return 0, false
	}
	secs, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0, false
	}
	minS := uint64(RetryAfterMin / time.Second)
	maxS := uint64(RetryAfterMax / time.Second)
	if secs < minS {
		secs = minS
	} else if secs > maxS {
		secs = maxS
	}
	return time.Duration(secs) * time.Second, true
}

// LLMEndpointForConfig resolves the exact LLM endpoint URL for cfg.
func LLMEndpointForConfig(cfg config.LlmConfig) (string, bool) {
	if !cfg.Enabled {
		return "", false
	}
	var path string
	switch cfg.Provider {
	case "openai_compatible":
		path = "chat/completions"
	case "openai_responses":
		path = "responses"
	case "anthropic":
		path = "messages"
	default:
		return "", false
	}
	base := strings.TrimRight(cfg.BaseURL.String(), "/")
	if base == "" {
		return "", false
	}
	return base + "/" + path, true
}

func immediateTierCooldown(tiers [3]time.Duration, failures uint32) time.Duration {
	if failures == 0 {
		return tiers[0]
	}
	idx := int(failures - 1)
	if idx >= len(tiers) {
		idx = len(tiers) - 1
	}
	return tiers[idx]
}

func thresholdTierCooldown(failures uint32) (time.Duration, bool) {
	if failures < CircuitFailureThreshold {
		return 0, false
	}
	idx := int(failures - CircuitFailureThreshold)
	if idx >= len(defaultCooldownTiers) {
		idx = len(defaultCooldownTiers) - 1
	}
	return defaultCooldownTiers[idx], true
}

func clampRetryAfter(d time.Duration) time.Duration {
	if d < RetryAfterMin {
		return RetryAfterMin
	}
	if d > RetryAfterMax {
		return RetryAfterMax
	}
	return d
}
