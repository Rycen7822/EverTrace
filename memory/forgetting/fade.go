package forgetting

import (
	"math"
	"math/bits"

	"evertrace/core/config"
)

func ComputeFadeBps(effectiveIdleUS, fadeAfterUS, dormantAfterUS int64, maxPenaltyPct uint8) uint16 {
	maxPenaltyBps := uint16(min(maxPenaltyPct, MaxFadePenaltyPct)) * 100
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
	return satSubU16(FullFadeBps, uint16(min(quo, uint64(maxPenaltyBps))))
}

func FadePenaltyPct(fadeBps uint16) uint8 {
	if fadeBps >= FullFadeBps {
		return 0
	}
	pct := (uint32(FullFadeBps-fadeBps) + 50) / 100
	return uint8(min(pct, uint32(MaxFadePenaltyPct)))
}

func minPenaltyBpsForPct(maxPenaltyPct uint8) uint16 {
	return satSubU16(FullFadeBps, uint16(min(maxPenaltyPct, MaxFadePenaltyPct))*100)
}

func durationToUS(d config.DurationValue) int64 {
	const maxSecs = uint64(math.MaxInt64) / 1_000_000
	if secs := d.Seconds(); secs < maxSecs {
		return int64(secs * 1_000_000)
	}
	return math.MaxInt64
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
