// Package semver provides strict SemVer 2.0.0 parsing, validation, and
// precedence comparison shared by Pi and AGY host probes and managed
// language_server upgrade resolution.
package semver

import (
	"errors"
	"strings"
	"unicode"
)

// MaxVersionBytes matches Rust MAX_VERSION_BYTES (64).
const MaxVersionBytes = 64

// ErrInvalidVersion is returned when a string does not conform to strict SemVer.
var ErrInvalidVersion = errors.New("semver: invalid version")

// Version is a parsed strict SemVer 2.0.0 version (MAJOR.MINOR.PATCH[-pre][+build]).
type Version struct {
	Raw        string
	Major      string
	Minor      string
	Patch      string
	Prerelease []string
	Build      string
}

// String returns the original canonical version string.
func (v Version) String() string {
	return v.Raw
}

// IsValid reports whether value is a strict SemVer 2.0.0 string within 64 bytes
// with no control characters and no leading zeros on numeric core or prerelease
// identifiers.
func IsValid(value string) bool {
	_, err := Parse(value)
	return err == nil
}

// Parse validates and parses a strict SemVer 2.0.0 version string.
func Parse(value string) (Version, error) {
	if value == "" || len(value) > MaxVersionBytes {
		return Version{}, ErrInvalidVersion
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return Version{}, ErrInvalidVersion
		}
	}

	withoutBuild := value
	var build string
	if head, tail, ok := strings.Cut(value, "+"); ok {
		if !validIdentifiers(tail, false) {
			return Version{}, ErrInvalidVersion
		}
		withoutBuild = head
		build = tail
	}

	core := withoutBuild
	var prerelease []string
	if head, tail, ok := strings.Cut(withoutBuild, "-"); ok {
		if !validIdentifiers(tail, true) {
			return Version{}, ErrInvalidVersion
		}
		core = head
		prerelease = strings.Split(tail, ".")
	}

	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return Version{}, ErrInvalidVersion
	}
	if !validNumeric(parts[0]) || !validNumeric(parts[1]) || !validNumeric(parts[2]) {
		return Version{}, ErrInvalidVersion
	}

	return Version{
		Raw:        value,
		Major:      parts[0],
		Minor:      parts[1],
		Patch:      parts[2],
		Prerelease: prerelease,
		Build:      build,
	}, nil
}

// Compare compares two parsed Versions according to SemVer 2.0.0 precedence
// rules (build metadata is ignored). Returns -1, 0, or +1.
func Compare(a, b Version) int {
	if c := cmpNumericStr(a.Major, b.Major); c != 0 {
		return c
	}
	if c := cmpNumericStr(a.Minor, b.Minor); c != 0 {
		return c
	}
	if c := cmpNumericStr(a.Patch, b.Patch); c != 0 {
		return c
	}
	switch {
	case len(a.Prerelease) == 0 && len(b.Prerelease) == 0:
		return 0
	case len(a.Prerelease) == 0:
		return 1
	case len(b.Prerelease) == 0:
		return -1
	}

	limit := min(len(a.Prerelease), len(b.Prerelease))
	for i := 0; i < limit; i++ {
		x, y := a.Prerelease[i], b.Prerelease[i]
		xNum := isAllDigits(x)
		yNum := isAllDigits(y)
		var c int
		switch {
		case xNum && yNum:
			c = cmpNumericStr(x, y)
		case xNum && !yNum:
			c = -1
		case !xNum && yNum:
			c = 1
		default:
			c = strings.Compare(x, y)
		}
		if c != 0 {
			return c
		}
	}
	switch {
	case len(a.Prerelease) > len(b.Prerelease):
		return 1
	case len(a.Prerelease) < len(b.Prerelease):
		return -1
	default:
		return 0
	}
}

// CompareStrings compares two valid SemVer strings according to SemVer 2.0.0
// precedence, matching AGY's compare_semver (including comparing arbitrary-width
// numeric identifiers without integer overflow).
func CompareStrings(a, b string) (int, error) {
	va, err := Parse(a)
	if err != nil {
		return 0, err
	}
	vb, err := Parse(b)
	if err != nil {
		return 0, err
	}
	return Compare(va, vb), nil
}

// CompareDescWithTieBreak orders newer SemVer strings first, breaking SemVer
// precedence ties (e.g., differing build metadata) by reverse lexical order,
// matching evertrace-agy resolve_agy_managed_language_servers.
func CompareDescWithTieBreak(a, b Version) int {
	if c := Compare(b, a); c != 0 {
		return c
	}
	return strings.Compare(b.Raw, a.Raw)
}

func validNumeric(part string) bool {
	if part == "" || !isAllDigits(part) {
		return false
	}
	return len(part) == 1 || part[0] != '0'
}

func validIdentifiers(value string, rejectLeadingZeroNumeric bool) bool {
	if value == "" {
		return false
	}
	start := 0
	for {
		dot := strings.IndexByte(value[start:], '.')
		var ident string
		if dot < 0 {
			ident = value[start:]
		} else {
			ident = value[start : start+dot]
		}
		if ident == "" {
			return false
		}
		allDigits := true
		for i := 0; i < len(ident); i++ {
			b := ident[i]
			isDigit := b >= '0' && b <= '9'
			isAlpha := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
			if !isDigit && !isAlpha && b != '-' {
				return false
			}
			if !isDigit {
				allDigits = false
			}
		}
		if rejectLeadingZeroNumeric && allDigits && len(ident) > 1 && ident[0] == '0' {
			return false
		}
		if dot < 0 {
			return true
		}
		start += dot + 1
	}
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func cmpNumericStr(a, b string) int {
	if len(a) < len(b) {
		return -1
	}
	if len(a) > len(b) {
		return 1
	}
	return strings.Compare(a, b)
}
