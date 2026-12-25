package codex

import (
	"math"

	"evertrace/internal/hostwire/jsonscan"
)

// SourceTimeProvenance records offset and representation precision of a parsed
// external source timestamp (without claiming wall-clock accuracy).
type SourceTimeProvenance struct {
	UTCOffsetSeconds int32
	PrecisionUs      uint32
	UncertaintyUs    *uint32
}

// ParsedSourceTime is a normalized microsecond Unix timestamp paired with its
// format provenance.
type ParsedSourceTime struct {
	TimestampUs int64
	Provenance  SourceTimeProvenance
}

// SourceTimeUs parses a strict RFC3339 timestamp and returns Unix microseconds.
func SourceTimeUs(value string) (int64, bool) {
	parsed, ok := ParseSourceTime(value)
	if !ok {
		return 0, false
	}
	return parsed.TimestampUs, true
}

// ParseEpochMillis normalizes a non-negative epoch-millisecond timestamp into
// ParsedSourceTime with 1000us precision, rejecting negative values and overflow.
func ParseEpochMillis(ms int64) (ParsedSourceTime, bool) {
	if ms < 0 || ms > math.MaxInt64/1_000 {
		return ParsedSourceTime{}, false
	}
	return ParsedSourceTime{
		TimestampUs: ms * 1_000,
		Provenance: SourceTimeProvenance{
			UTCOffsetSeconds: 0,
			PrecisionUs:      1_000,
			UncertaintyUs:    nil,
		},
	}, true
}

// ParseSourceTime strictly parses an ASCII RFC3339 timestamp in the exact form
// `YYYY-MM-DDTHH:MM:SS[.f{1,6}](Z|[+-]HH:MM)` matching evertrace-codex/src/source_time.rs:43-135.
//
// Strict rejections:
//   - non-ASCII or length outside 20..=32
//   - `-00:00` offset
//   - trailing dot without fractional digits (`.Z`)
//   - more than 6 fractional digits (nanosecond precision rejected)
//   - years outside 1970..=9999 or invalid calendar/leap dates
//   - negative resulting Unix microseconds
func ParseSourceTime(value string) (ParsedSourceTime, bool) {
	n := len(value)
	if n < 20 || n > 32 {
		return ParsedSourceTime{}, false
	}
	for i := 0; i < n; i++ {
		if value[i] >= 0x80 {
			return ParsedSourceTime{}, false
		}
	}

	var (
		localEnd      int
		offsetSeconds int32
	)
	if value[n-1] == 'Z' {
		localEnd = n - 1
		offsetSeconds = 0
	} else {
		split := n - 6
		if split < 19 {
			return ParsedSourceTime{}, false
		}
		offset := value[split:]
		var sign int32
		switch offset[0] {
		case '+':
			sign = 1
		case '-':
			if offset == "-00:00" {
				return ParsedSourceTime{}, false
			}
			sign = -1
		default:
			return ParsedSourceTime{}, false
		}
		if offset[3] != ':' {
			return ParsedSourceTime{}, false
		}
		oh, ok1 := asciiDigit2(offset, 1)
		om, ok2 := asciiDigit2(offset, 4)
		if !ok1 || !ok2 || oh < 0 || oh >= 24 || om < 0 || om >= 60 {
			return ParsedSourceTime{}, false
		}
		localEnd = split
		offsetSeconds = sign * int32(oh*3600+om*60)
	}

	local := value[:localEnd]
	if len(local) < 19 ||
		local[4] != '-' ||
		local[7] != '-' ||
		local[10] != 'T' ||
		local[13] != ':' ||
		local[16] != ':' {
		return ParsedSourceTime{}, false
	}

	var frac string
	switch {
	case len(local) == 19:
		frac = ""
	case local[19] == '.' && len(local) >= 21 && len(local) <= 26:
		frac = local[20:]
	default:
		return ParsedSourceTime{}, false
	}

	year, okY := asciiDigit4(local, 0)
	month, okMo := asciiDigit2(local, 5)
	day, okD := asciiDigit2(local, 8)
	hour, okH := asciiDigit2(local, 11)
	minute, okMi := asciiDigit2(local, 14)
	second, okS := asciiDigit2(local, 17)
	if !okY || !okMo || !okD || !okH || !okMi || !okS {
		return ParsedSourceTime{}, false
	}

	leap := year%4 == 0 && (year%100 != 0 || year%400 == 0)
	months := [12]int64{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
	if leap {
		months[1] = 29
	}
	if year < 1970 || year > 9999 ||
		month < 1 || month > 12 ||
		day < 1 || day > months[month-1] ||
		hour < 0 || hour >= 24 ||
		minute < 0 || minute >= 60 ||
		second < 0 || second >= 60 {
		return ParsedSourceTime{}, false
	}

	var micros int64
	for i := 0; i < len(frac); i++ {
		d := frac[i] - '0'
		if d > 9 {
			return ParsedSourceTime{}, false
		}
		micros = micros*10 + int64(d)
	}
	precisionUs := uint32(1)
	for i := len(frac); i < 6; i++ {
		precisionUs *= 10
	}
	micros *= int64(precisionUs)

	leapDays := func(y int64) int64 { return y/4 - y/100 + y/400 }
	var monthDays int64
	for i := int64(0); i < month-1; i++ {
		monthDays += months[i]
	}
	days := 365*(year-1970) + leapDays(year-1) - leapDays(1969) + monthDays + day - 1
	timestampUs := ((days*24+hour)*3600+minute*60+second)*1_000_000 + micros - int64(offsetSeconds)*1_000_000
	if timestampUs < 0 {
		return ParsedSourceTime{}, false
	}

	return ParsedSourceTime{
		TimestampUs: timestampUs,
		Provenance: SourceTimeProvenance{
			UTCOffsetSeconds: offsetSeconds,
			PrecisionUs:      precisionUs,
			UncertaintyUs:    nil,
		},
	}, true
}

// RecordSourceTimeField reads a fixed top-level RFC3339 timestamp field from a
// JSONL record without building a DOM.
func RecordSourceTimeField(data []byte, field string) (ParsedSourceTime, bool) {
	raw, ok := jsonscan.ExtractRootStringField(data, field)
	if !ok {
		return ParsedSourceTime{}, false
	}
	return ParseSourceTime(raw)
}

// RecordSourceTime reads the fixed `"timestamp"` field from a Codex JSONL record.
func RecordSourceTime(data []byte) (ParsedSourceTime, bool) {
	return RecordSourceTimeField(data, "timestamp")
}

func asciiDigit2(s string, offset int) (int64, bool) {
	if offset+2 > len(s) {
		return 0, false
	}
	a := s[offset] - '0'
	b := s[offset+1] - '0'
	if a > 9 || b > 9 {
		return 0, false
	}
	return int64(a)*10 + int64(b), true
}

func asciiDigit4(s string, offset int) (int64, bool) {
	hi, ok1 := asciiDigit2(s, offset)
	lo, ok2 := asciiDigit2(s, offset+2)
	if !ok1 || !ok2 {
		return 0, false
	}
	return hi*100 + lo, true
}
