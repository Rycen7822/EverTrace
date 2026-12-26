package codec

import (
	"math"
	"slices"
	"strings"
	"testing"
)

func TestIsLowerHex(t *testing.T) {
	hex64 := strings.Repeat("0123456789abcdef", 4)
	cases := []struct {
		s        string
		exactLen int
		want     bool
	}{
		{hex64, 64, true},
		{hex64[:63], 64, false},
		{strings.ToUpper(hex64), 64, false},
		{"deadbeef", 8, true},
		{"deadbeeG", 8, false},
		{"", 0, true},
		{"a", -1, false},
	}
	for _, tc := range cases {
		if got := IsLowerHex(tc.s, tc.exactLen); got != tc.want {
			t.Fatalf("IsLowerHex(%q, %d) = %v, want %v", tc.s, tc.exactLen, got, tc.want)
		}
	}
}

func TestHasControlRune(t *testing.T) {
	if HasControlRune("hello world 界") {
		t.Fatalf("unexpected control rune in clean text")
	}
	for _, bad := range []string{"\x00", "a\nb", "a\tb", "a\x7fb", "a\u0085b"} {
		if !HasControlRune(bad) {
			t.Fatalf("expected control rune in %q", bad)
		}
	}
}

func TestDedupSortedStrings(t *testing.T) {
	in := []string{"c", "", "a", "b", "a", ""}
	orig := slices.Clone(in)
	got := DedupSortedStrings(in)
	if !slices.Equal(got, []string{"a", "b", "c"}) {
		t.Fatalf("got %v, want [a b c]", got)
	}
	if !slices.Equal(in, orig) {
		t.Fatalf("input slice mutated: %v", in)
	}
	if empty := DedupSortedStrings(nil); empty == nil || len(empty) != 0 {
		t.Fatalf("nil input should yield non-nil empty slice, got %#v", empty)
	}
	if onlyEmpty := DedupSortedStrings([]string{"", ""}); onlyEmpty == nil || len(onlyEmpty) != 0 {
		t.Fatalf("empty strings should yield non-nil empty slice, got %#v", onlyEmpty)
	}
}

func TestSatAddU64(t *testing.T) {
	if got := SatAddU64(10, 25); got != 35 {
		t.Fatalf("SatAddU64(10, 25) = %d, want 35", got)
	}
	if got := SatAddU64(math.MaxUint64-2, 5); got != math.MaxUint64 {
		t.Fatalf("SatAddU64 overflow = %d, want MaxUint64", got)
	}
	if got := SatAddU64(math.MaxUint64, math.MaxUint64); got != math.MaxUint64 {
		t.Fatalf("SatAddU64 max+max = %d, want MaxUint64", got)
	}
}
