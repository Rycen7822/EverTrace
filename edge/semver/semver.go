package semver

import (
	"cmp"
	"errors"
	"strings"
)

const MaxVersionBytes = 64

var ErrInvalidVersion = errors.New("semver: invalid version")

type Version struct {
	Raw        string
	Major      string
	Minor      string
	Patch      string
	Prerelease []string
	Build      string
}

func (v Version) String() string { return v.Raw }

func IsValid(value string) bool {
	_, err := Parse(value)
	return err == nil
}

func Parse(value string) (Version, error) {
	if value == "" || len(value) > MaxVersionBytes {
		return Version{}, ErrInvalidVersion
	}
	core, build, hasBuild := strings.Cut(value, "+")
	if hasBuild && !validIdentifiers(build, false) {
		return Version{}, ErrInvalidVersion
	}
	core, pre, hasPre := strings.Cut(core, "-")
	var prerelease []string
	if hasPre {
		if !validIdentifiers(pre, true) {
			return Version{}, ErrInvalidVersion
		}
		prerelease = strings.Split(pre, ".")
	}
	parts := strings.Split(core, ".")
	if len(parts) != 3 || !validNumeric(parts[0]) || !validNumeric(parts[1]) || !validNumeric(parts[2]) {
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

func Compare(a, b Version) int {
	if c := cmp.Or(cmpNum(a.Major, b.Major), cmpNum(a.Minor, b.Minor), cmpNum(a.Patch, b.Patch)); c != 0 {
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
	for i := range min(len(a.Prerelease), len(b.Prerelease)) {
		x, y := a.Prerelease[i], b.Prerelease[i]
		xn, yn := isAllDigits(x), isAllDigits(y)
		var c int
		switch {
		case xn && yn:
			c = cmpNum(x, y)
		case xn != yn:
			if xn {
				c = -1
			} else {
				c = 1
			}
		default:
			c = strings.Compare(x, y)
		}
		if c != 0 {
			return c
		}
	}
	return cmp.Compare(len(a.Prerelease), len(b.Prerelease))
}

func CompareDescWithTieBreak(a, b Version) int {
	return cmp.Or(Compare(b, a), strings.Compare(b.Raw, a.Raw))
}

func validNumeric(s string) bool { return isAllDigits(s) && (len(s) == 1 || s[0] != '0') }

func validIdentifiers(s string, noLeadingZero bool) bool {
	if s == "" {
		return false
	}
	for ident := range strings.SplitSeq(s, ".") {
		if ident == "" {
			return false
		}
		allDigits := true
		for i := range len(ident) {
			b := ident[i]
			digit := b >= '0' && b <= '9'
			alpha := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
			if !digit && !alpha && b != '-' {
				return false
			}
			allDigits = allDigits && digit
		}
		if noLeadingZero && allDigits && len(ident) > 1 && ident[0] == '0' {
			return false
		}
	}
	return true
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func cmpNum(a, b string) int { return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b)) }
