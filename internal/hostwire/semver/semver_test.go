package semver_test

import (
	"slices"
	"strings"
	"testing"

	"evertrace/internal/hostwire/semver"
)

func TestStrictSemverValidation(t *testing.T) {
	for _, good := range []string{
		"1.8.0",
		"0.0.1",
		"2.10.3-rc.1",
		"1.8.0-beta.2+sha.abcdef",
		"1.8.0+20261204",
		"1.0.0-0",
		"1.0.0-0a",
		"1.0.0+001",
	} {
		if !semver.IsValid(good) {
			t.Errorf("expected valid semver %q", good)
		}
	}

	for _, bad := range []string{
		"",
		"v1.8.0",
		"codex-cli 0.154.0",
		"1.8",
		"1.8.0.1",
		"01.8.0",
		"1.08.0",
		"1.8.00",
		"1.8.0-01",
		"1.8.0-",
		"1.8.0+",
		"1.8.0-alpha..1",
		"1.8.0\n",
		"1.8.0 extra",
		"1.8.0+" + strings.Repeat("a", 60), // > 64 bytes
	} {
		if semver.IsValid(bad) {
			t.Errorf("expected invalid semver %q", bad)
		}
	}
}

func TestSemverPrecedenceComparison(t *testing.T) {
	ordered := []string{
		"1.0.0-1",
		"1.0.0-2",
		"1.0.0-10",
		"1.0.0-alpha",
		"1.0.0-alpha.1",
		"1.0.0-alpha.beta",
		"1.0.0-beta",
		"1.0.0-beta.2",
		"1.0.0-beta.11",
		"1.0.0-rc.1",
		"1.0.0",
		"2.9.0",
		"2.38.0-rc.1",
		"2.38.0",
		"10.0.0",
	}
	mustParse := func(s string) semver.Version {
		t.Helper()
		v, err := semver.Parse(s)
		if err != nil {
			t.Fatalf("Parse(%q) err: %v", s, err)
		}
		return v
	}
	for i := 0; i < len(ordered)-1; i++ {
		cmp := semver.Compare(mustParse(ordered[i]), mustParse(ordered[i+1]))
		if cmp >= 0 {
			t.Errorf("expected %q < %q, got %d", ordered[i], ordered[i+1], cmp)
		}
	}

	// Build metadata ignored in SemVer precedence.
	if cmp := semver.Compare(mustParse("2.38.0+aaa"), mustParse("2.38.0+zzz")); cmp != 0 {
		t.Fatalf("build metadata comparison = %d, want 0", cmp)
	}

	// AGY language_server descending sort order.
	raw := []string{"2.9.0", "2.38.0-rc.1", "2.38.0+a", "2.38.0+b"}
	parsed := make([]semver.Version, len(raw))
	for i, s := range raw {
		v, err := semver.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		parsed[i] = v
	}
	slices.SortFunc(parsed, semver.CompareDescWithTieBreak)
	want := []string{"2.38.0+b", "2.38.0+a", "2.38.0-rc.1", "2.9.0"}
	for i, w := range want {
		if parsed[i].Raw != w {
			t.Fatalf("sorted[%d] = %q, want %q", i, parsed[i].Raw, w)
		}
	}
}
