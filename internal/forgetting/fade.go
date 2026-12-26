package forgetting

import (
	"math"
	"math/bits"

	"evertrace/internal/config"
)

// ComputeFadeBps computes the linear fade multiplier in basis points
// within [10000 - min(maxPenaltyPct, 50)*100, 10000].
//
// Uses exact 128-bit unsigned arithmetic (math/bits.Mul64 + bits.Div64) to match
// Rust's u128 linear curve without overflow for arbitrary synthetic timestamps.
func ComputeFadeBps(effectiveIdleUS, fadeAfterUS, dormantAfterUS int64, maxPenaltyPct uint8) uint16 {
	cappedPct := maxPenaltyPct
	if cappedPct > MaxFadePenaltyPct {
		cappedPct = MaxFadePenaltyPct
	}
	maxPenaltyBps := uint16(cappedPct) * 100
	if maxPenaltyBps == 0 || effectiveIdleUS <= fadeAfterUS {
		return FullFadeBps
	}
	span := satSubInt64(dormantAfterUS, fadeAfterUS)
	if span <= 0 || effectiveIdleUS >= dormantAfterUS {
		return satSubU16(FullFadeBps, maxPenaltyBps)
	}
	elapsed := uint64(effectiveIdleUS - fadeAfterUS)
	hi, lo := bits.Mul64(elapsed, uint64(maxPenaltyBps))
	quo, _ := bits.Div64(hi, lo, uint64(span))
	if quo > uint64(maxPenaltyBps) {
		quo = uint64(maxPenaltyBps)
	}
	return satSubU16(FullFadeBps, uint16(quo))
}

// FadePenaltyPct returns the rounded integer penalty percentage corresponding to fadeBps.
func FadePenaltyPct(fadeBps uint16) uint8 {
	if fadeBps >= FullFadeBps {
		return 0
	}
	diff := uint32(FullFadeBps - fadeBps)
	pct := (diff + 50) / 100
	if pct > uint32(MaxFadePenaltyPct) {
		return MaxFadePenaltyPct
	}
	return uint8(pct)
}

func minPenaltyBpsForPct(maxPenaltyPct uint8) uint16 {
	cappedPct := maxPenaltyPct
	if cappedPct > MaxFadePenaltyPct {
		cappedPct = MaxFadePenaltyPct
	}
	return satSubU16(FullFadeBps, uint16(cappedPct)*100)
}

func durationToUS(d config.DurationValue) int64 {
	return secsToUS(d.Seconds())
}

func secsToUS(seconds uint64) int64 {
	const maxSecs = uint64(math.MaxInt64) / 1_000_000
	if seconds >= maxSecs {
		return math.MaxInt64
	}
	return int64(seconds * 1_000_000)
}

func satSubInt64(a, b int64) int64 {
	if b > 0 && a < math.MinInt64+b {
		return math.MinInt64
	}
	if b < 0 && a > math.MaxInt64+b {
		return math.MaxInt64
	}
	return a - b
}

func satSubNonNegInt64(a, b int64) int64 {
	if a <= b {
		return 0
	}
	return satSubInt64(a, b)
}

func satMulInt64(a, b int64) int64 {
	if a <= 0 || b <= 0 {
		return 0
	}
	if a > math.MaxInt64/b {
		return math.MaxInt64
	}
	return a * b
}

func satSubU16(a, b uint16) uint16 {
	if b >= a {
		return 0
	}
	return a - b
}

func clampFadeBps(v int64) uint16 {
	if v <= 0 {
		return 0
	}
	if v >= int64(FullFadeBps) {
		return FullFadeBps
	}
	return uint16(v)
}
