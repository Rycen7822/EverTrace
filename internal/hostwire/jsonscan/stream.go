package jsonscan

import (
	"bytes"
	"io"
)

// StreamFieldStatus describes the outcome of reading an optional string or null
// field from a TopLevelStream.
type StreamFieldStatus uint8

const (
	StreamFieldString StreamFieldStatus = iota
	StreamFieldNull
	StreamFieldTooLong
	StreamFieldTruncated
	StreamFieldMalformed
)

// TopLevelStream provides bounded-memory, zero-DOM streaming access to values
// inside a top-level JSON object scanned by ScanTopLevelObjectStream.
type TopLevelStream struct {
	r          io.Reader
	buf        [32 * 1024]byte
	off        int
	n          int
	eof        bool
	sourceDone bool
	readErr    bool
	hitCap     bool
	bytesRead  int64
	maxBytes   int64
	keyScratch []byte
	valScratch []byte
}

func (s *TopLevelStream) fill() bool {
	if s.off < s.n {
		return true
	}
	if s.eof || s.sourceDone {
		s.eof = true
		return false
	}
	if s.maxBytes > 0 && s.bytesRead >= s.maxBytes {
		s.hitCap = true
		s.eof = true
		return false
	}
	want := len(s.buf)
	if s.maxBytes > 0 {
		rem := s.maxBytes - s.bytesRead
		if rem < int64(want) {
			want = int(rem)
		}
	}
	for retries := 0; retries < 16; retries++ {
		n, err := s.r.Read(s.buf[:want])
		if n > 0 {
			s.off = 0
			s.n = n
			s.bytesRead += int64(n)
			if err != nil {
				s.sourceDone = true
				if err != io.EOF {
					s.readErr = true
				}
			}
			return true
		}
		if err != nil {
			s.sourceDone = true
			if err != io.EOF {
				s.readErr = true
			}
			s.eof = true
			return false
		}
	}
	s.eof = true
	return false
}

// PeekByte returns the next unread byte without consuming it, or (0, false) at EOF/cap.
func (s *TopLevelStream) PeekByte() (byte, bool) {
	if s.off >= s.n && !s.fill() {
		return 0, false
	}
	return s.buf[s.off], true
}

func (s *TopLevelStream) skipWS() {
	for {
		for s.off < s.n {
			switch s.buf[s.off] {
			case ' ', '\t', '\n', '\r':
				s.off++
			default:
				return
			}
		}
		if !s.fill() {
			return
		}
	}
}

func (s *TopLevelStream) skipJSONString() bool {
	c, ok := s.PeekByte()
	if !ok || c != '"' {
		return false
	}
	s.off++ // consume opening '"'
	inEscape := false
	for {
		if s.off >= s.n && !s.fill() {
			return false
		}
		if inEscape {
			s.off++
			inEscape = false
			continue
		}
		chunk := s.buf[s.off:s.n]
		q := bytes.IndexByte(chunk, '"')
		b := bytes.IndexByte(chunk, '\\')
		if b >= 0 && (q < 0 || b < q) {
			if b+1 < len(chunk) {
				s.off += b + 2
			} else {
				s.off += b + 1
				inEscape = true
			}
			continue
		}
		if q >= 0 {
			s.off += q + 1
			return true
		}
		s.off = s.n
	}
}

func (s *TopLevelStream) readJSONStringBounded(dst []byte, maxRaw int) (raw []byte, escaped bool, tooLong bool, ok bool) {
	c, has := s.PeekByte()
	if !has || c != '"' {
		return nil, false, false, false
	}
	s.off++ // consume opening '"'
	raw = dst[:0]
	inEscape := false
	for {
		if s.off >= s.n && !s.fill() {
			return nil, false, tooLong, false
		}
		if inEscape {
			ch := s.buf[s.off]
			s.off++
			inEscape = false
			if !tooLong {
				if len(raw)+1 > maxRaw {
					tooLong = true
				} else {
					raw = append(raw, ch)
				}
			}
			continue
		}
		chunk := s.buf[s.off:s.n]
		q := bytes.IndexByte(chunk, '"')
		b := bytes.IndexByte(chunk, '\\')
		if b >= 0 && (q < 0 || b < q) {
			escaped = true
			var seg []byte
			if b+1 < len(chunk) {
				seg = chunk[:b+2]
				s.off += b + 2
			} else {
				seg = chunk[:b+1]
				s.off += b + 1
				inEscape = true
			}
			if !tooLong {
				if len(raw)+len(seg) > maxRaw {
					tooLong = true
				} else {
					raw = append(raw, seg...)
				}
			}
			continue
		}
		if q >= 0 {
			seg := chunk[:q]
			s.off += q + 1
			if !tooLong {
				if len(raw)+len(seg) > maxRaw {
					tooLong = true
				} else {
					raw = append(raw, seg...)
				}
			}
			return raw, escaped, tooLong, true
		}
		if !tooLong {
			if len(raw)+len(chunk) > maxRaw {
				tooLong = true
			} else {
				raw = append(raw, chunk...)
			}
		}
		s.off = s.n
	}
}

// SkipValue skips one JSON value (string, object, array, or primitive) in O(1)
// memory without building a DOM.
func (s *TopLevelStream) SkipValue() bool {
	c, ok := s.PeekByte()
	if !ok {
		return false
	}
	switch c {
	case '"':
		return s.skipJSONString()
	case '{', '[':
		depth := 0
		for {
			if s.off >= s.n && !s.fill() {
				return false
			}
			switch s.buf[s.off] {
			case '"':
				if !s.skipJSONString() {
					return false
				}
			case '{', '[':
				depth++
				s.off++
			case '}', ']':
				s.off++
				depth--
				if depth == 0 {
					return true
				}
			default:
				s.off++
			}
		}
	default:
		consumed := false
		for {
			if s.off >= s.n && !s.fill() {
				return consumed
			}
			b := s.buf[s.off]
			if b == ',' || b == '}' || b == ']' || b == ' ' || b == '\t' || b == '\n' || b == '\r' {
				return consumed
			}
			consumed = true
			s.off++
		}
	}
}

// SkipFieldValue skips the current field value and returns the matching FieldStep.
func (s *TopLevelStream) SkipFieldValue() FieldStep {
	if s.SkipValue() {
		return StepContinue
	}
	if s.eof {
		return StepStop
	}
	return StepAbort
}

// ReadOptString reads a JSON string literal (up to maxRaw encoded bytes) or
// JSON null literal. If the string exceeds maxRaw bytes, the remainder of the
// string is skipped in O(1) memory and StreamFieldTooLong is returned.
func (s *TopLevelStream) ReadOptString(maxRaw int) (string, StreamFieldStatus) {
	c, ok := s.PeekByte()
	if !ok {
		return "", StreamFieldTruncated
	}
	if c == '"' {
		raw, escaped, tooLong, ok := s.readJSONStringBounded(s.valScratch, maxRaw)
		if !ok {
			if s.eof {
				return "", StreamFieldTruncated
			}
			return "", StreamFieldMalformed
		}
		s.valScratch = raw[:0]
		if tooLong {
			return "", StreamFieldTooLong
		}
		decoded, valid := DecodeString(raw, RawStr{Start: 0, End: len(raw), Escaped: escaped})
		if !valid {
			return "", StreamFieldMalformed
		}
		return decoded, StreamFieldString
	}
	if c == 'n' {
		const lit = "null"
		for i := 0; i < len(lit); i++ {
			b, ok := s.PeekByte()
			if !ok {
				return "", StreamFieldTruncated
			}
			if b != lit[i] {
				return "", StreamFieldMalformed
			}
			s.off++
		}
		return "", StreamFieldNull
	}
	return "", StreamFieldMalformed
}

// ScanTopLevelObjectStream scans top-level `"key": value` entries of a JSON
// object from r in O(1) auxiliary memory, reading at most maxBytes bytes when
// maxBytes > 0. Keys longer than 256 raw bytes are skipped in O(1) memory and
// delivered to onField with keyTooLong=true.
func ScanTopLevelObjectStream(
	r io.Reader,
	maxBytes int64,
	onField func(key string, keyTooLong bool, stream *TopLevelStream) FieldStep,
) ScanOutcome {
	const maxKeyRawBytes = 256
	s := &TopLevelStream{r: r, maxBytes: maxBytes}
	s.skipWS()
	c, ok := s.PeekByte()
	if !ok || c != '{' {
		return ScanMalformed
	}
	s.off++
	expectComma := false
	for {
		s.skipWS()
		c, ok = s.PeekByte()
		if !ok {
			return ScanTruncated
		}
		switch c {
		case '}':
			s.off++
			s.skipWS()
			if _, more := s.PeekByte(); !more {
				return ScanClosed
			}
			return ScanMalformed
		case ',':
			if !expectComma {
				return ScanMalformed
			}
			s.off++
			s.skipWS()
			c, ok = s.PeekByte()
			if !ok {
				return ScanTruncated
			}
			if c == '}' {
				return ScanMalformed
			}
		default:
			if expectComma {
				return ScanMalformed
			}
		}
		if c != '"' {
			return ScanMalformed
		}
		rawKey, escaped, tooLong, ok := s.readJSONStringBounded(s.keyScratch, maxKeyRawBytes)
		if !ok {
			if s.eof {
				return ScanTruncated
			}
			return ScanMalformed
		}
		s.keyScratch = rawKey[:0]
		var key string
		if !tooLong {
			var valid bool
			key, valid = DecodeString(rawKey, RawStr{Start: 0, End: len(rawKey), Escaped: escaped})
			if !valid {
				return ScanMalformed
			}
		}
		s.skipWS()
		c, ok = s.PeekByte()
		if !ok {
			return ScanTruncated
		}
		if c != ':' {
			return ScanMalformed
		}
		s.off++
		s.skipWS()
		if _, ok := s.PeekByte(); !ok {
			return ScanTruncated
		}
		switch onField(key, tooLong, s) {
		case StepContinue:
		case StepStop:
			return ScanStopped
		case StepAbort:
			return ScanMalformed
		}
		expectComma = true
	}
}
