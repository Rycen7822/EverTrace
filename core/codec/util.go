package codec

import (
	"math"
	"slices"
	"unicode"
)

func IsLowerHex(s string, exactLen int) bool {
	if exactLen < 0 || len(s) != exactLen {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func HasControlRune(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func DedupSortedStrings(vals []string) []string {
	if len(vals) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		if v != "" {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return []string{}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func SatAddU64(a, b uint64) uint64 {
	if math.MaxUint64-a < b {
		return math.MaxUint64
	}
	return a + b
}
